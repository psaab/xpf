package lb

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	agentSyncWireVersion          uint8 = 1
	agentSyncMultipartWireVersion uint8 = 2

	// MaxAgentSyncParts caps the number of frames in one multipart LB
	// health-agent HA sync snapshot (#20747).
	MaxAgentSyncParts = 256

	// maxAgentSyncAssemblyAge bounds how long an incomplete multipart LB
	// health-agent assembly may remain open before being discarded (#20747).
	maxAgentSyncAssemblyAge = 30 * time.Second
)

var agentSyncPartIDGen atomic.Uint64

// ReplicatedBackendSpec is one health-agent backend override carried in an HA
// peer replication snapshot (#20174).
type ReplicatedBackendSpec struct {
	Address    string `json:"address"`
	Weight     uint16 `json:"weight"`
	TargetPort uint16 `json:"target_port,omitempty"`
	MAC        string `json:"mac,omitempty"`
}

// ReplicatedAgentEntry captures one live health agent's identity, remaining
// lease duration, and per-VIP backend overlays for HA peer replication (#20174).
type ReplicatedAgentEntry struct {
	Name        string                             `json:"name"`
	TTLSeconds  int                                `json:"ttl_seconds"`
	RemainingMS int64                              `json:"remaining_ms"`
	Backends    map[string][]ReplicatedBackendSpec `json:"backends,omitempty"`
}

// AgentSyncSnapshot is a full-set snapshot of locally-managed live health
// agents replicated to the HA peer over the authenticated cluster sync channel
// so RG failover preserves drained/removed backends until their original lease
// deadline without resurrecting static seeds (#20174).
//
// Small snapshots omit PartID/PartIndex/PartTotal (single-frame full set).
// Oversized snapshots exceeding the per-frame HA sync budget split across
// PartTotal >= 2 ordered frames sharing a non-zero PartID and are committed
// atomically by AgentSyncAssembler only once all parts arrive (#20747).
type AgentSyncSnapshot struct {
	Version   uint8                  `json:"version"`
	Seq       uint64                 `json:"seq"`
	PartID    uint64                 `json:"part_id,omitempty"`
	PartIndex int                    `json:"part_index,omitempty"`
	PartTotal int                    `json:"part_total,omitempty"`
	Agents    []ReplicatedAgentEntry `json:"agents,omitempty"`
}

// SetOnAgentStateChange installs a callback invoked outside m.mu whenever
// locally-owned health-agent registrations, backend overlays, or expirations
// change (#20174).
func (m *Manager) SetOnAgentStateChange(fn func(AgentSyncSnapshot)) {
	m.mu.Lock()
	m.onAgentChange = fn
	m.mu.Unlock()
}

// SetOnAgentStateNotify installs a lightweight notification-only callback
// invoked outside m.mu whenever locally-owned health-agent state changes,
// avoiding eager full-snapshot sorting and backend copying on every renewal
// when the consumer exports latest state asynchronously on a worker (#20777).
func (m *Manager) SetOnAgentStateNotify(fn func()) {
	m.mu.Lock()
	m.onAgentNotify = fn
	m.mu.Unlock()
}

// LocalAgentExportCount returns the cumulative number of full local agent
// snapshots exported by this manager (#20777).
func (m *Manager) LocalAgentExportCount() uint64 {
	return m.agentExportCount.Load()
}

// ExportLocalAgentState returns a deterministic full-set snapshot of all live
// locally-owned health agents with their exact remaining lease durations
// relative to the local clock (#20174).
func (m *Manager) ExportLocalAgentState() AgentSyncSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exportLocalAgentStateLocked(false)
}

func (m *Manager) exportLocalAgentStateLocked(bumpSeq bool) AgentSyncSnapshot {
	m.agentExportCount.Add(1)
	if bumpSeq {
		m.agentSyncSeq++
	}
	now := m.now()
	snap := AgentSyncSnapshot{
		Version: agentSyncWireVersion,
		Seq:     m.agentSyncSeq,
	}
	names := make([]string, 0, len(m.agents))
	for name, a := range m.agents {
		if a == nil || a.replicated {
			continue
		}
		if !a.deadline.IsZero() && !a.deadline.After(now) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return snap
	}
	snap.Agents = make([]ReplicatedAgentEntry, 0, len(names))
	for _, name := range names {
		a := m.agents[name]
		ttlSec := int(a.ttl / time.Second)
		if ttlSec <= 0 {
			ttlSec = DefaultAgentTTLSeconds
		}
		var remMS int64
		if !a.deadline.IsZero() {
			rem := a.deadline.Sub(now)
			if rem <= 0 {
				continue
			}
			remMS = rem.Milliseconds()
			if remMS <= 0 {
				remMS = 1
			}
		} else {
			remMS = int64(ttlSec) * 1000
		}
		entry := ReplicatedAgentEntry{
			Name:        name,
			TTLSeconds:  ttlSec,
			RemainingMS: remMS,
		}
		if len(a.backends) > 0 {
			entry.Backends = make(map[string][]ReplicatedBackendSpec, len(a.backends))
			for vipName, bes := range a.backends {
				cp := make([]ReplicatedBackendSpec, len(bes))
				for i, b := range bes {
					cp[i] = ReplicatedBackendSpec{
						Address:    b.Address,
						Weight:     b.Weight,
						TargetPort: b.TargetPort,
						MAC:        b.MAC,
					}
				}
				entry.Backends[vipName] = cp
			}
		}
		snap.Agents = append(snap.Agents, entry)
	}
	return snap
}

func (m *Manager) notifyAgentChange() {
	m.mu.Lock()
	snapCB := m.onAgentChange
	notifyCB := m.onAgentNotify
	if snapCB == nil && notifyCB == nil {
		m.mu.Unlock()
		return
	}
	m.agentSyncSeq++
	var snap AgentSyncSnapshot
	if snapCB != nil {
		snap = m.exportLocalAgentStateLocked(false)
	}
	m.mu.Unlock()
	if snapCB != nil {
		snapCB(snap)
	}
	if notifyCB != nil {
		notifyCB()
	}
}

type validatedReplicatedAgent struct {
	name      string
	ttl       time.Duration
	remaining time.Duration
	backends  map[string][]agentBackendSpec
}

// ValidatePeerAgentState performs stateless validation of an incoming complete
// HA peer health-agent snapshot without acquiring any locks or touching
// dataplane IPC, so SessionSync.receiveLoop can reject malformed payloads
// before refreshing peer liveness (#20174).
func ValidatePeerAgentState(snap AgentSyncSnapshot) error {
	_, err := parsePeerAgentState(snap)
	return err
}

// ValidatePeerAgentStatePart performs stateless validation of either a
// single-frame complete snapshot (Version=1, PartTotal=0) or one bounded
// fragment of a multipart AgentSyncSnapshot (Version=2, PartTotal>=2) (#20747).
// Requiring Version=2 on multipart frames ensures pre-#20747 HA peers reject
// partial frames cleanly rather than applying each part as a full-set wipe.
func ValidatePeerAgentStatePart(snap AgentSyncSnapshot) error {
	if snap.PartTotal == 0 {
		if snap.PartID != 0 || snap.PartIndex != 0 {
			return fmt.Errorf("single-frame LB agent sync snapshot must not set part_id=%d part_index=%d",
				snap.PartID, snap.PartIndex)
		}
		_, err := parsePeerAgentState(snap)
		return err
	}
	if snap.Version != agentSyncMultipartWireVersion {
		return fmt.Errorf("multipart LB agent sync requires version %d, got %d",
			agentSyncMultipartWireVersion, snap.Version)
	}
	if snap.PartID == 0 {
		return fmt.Errorf("multipart LB agent sync snapshot requires non-zero part_id")
	}
	if snap.PartTotal < 2 || snap.PartTotal > MaxAgentSyncParts {
		return fmt.Errorf("multipart LB agent sync part_total %d out of range [2..%d]",
			snap.PartTotal, MaxAgentSyncParts)
	}
	if snap.PartIndex < 0 || snap.PartIndex >= snap.PartTotal {
		return fmt.Errorf("multipart LB agent sync part_index %d out of range [0..%d)",
			snap.PartIndex, snap.PartTotal)
	}
	_, err := parsePeerAgentEntries(agentSyncWireVersion, snap.Agents)
	return err
}

func parsePeerAgentState(snap AgentSyncSnapshot) ([]validatedReplicatedAgent, error) {
	if snap.PartID != 0 || snap.PartIndex != 0 || snap.PartTotal != 0 {
		return nil, fmt.Errorf("unreassembled multipart LB agent sync snapshot (part %d/%d id=%d)",
			snap.PartIndex, snap.PartTotal, snap.PartID)
	}
	return parsePeerAgentEntries(snap.Version, snap.Agents)
}

func parsePeerAgentEntries(version uint8, agents []ReplicatedAgentEntry) ([]validatedReplicatedAgent, error) {
	if version != agentSyncWireVersion {
		return nil, fmt.Errorf("unsupported LB agent sync version %d", version)
	}
	if len(agents) > MaxAgents {
		return nil, fmt.Errorf("too many replicated LB agents (%d > max %d)", len(agents), MaxAgents)
	}
	parsed := make([]validatedReplicatedAgent, 0, len(agents))
	seenAgents := make(map[string]struct{}, len(agents))
	for _, ae := range agents {
		if err := ValidateAgentName(ae.Name); err != nil {
			return nil, fmt.Errorf("replicated agent %q: %w", ae.Name, err)
		}
		if _, dup := seenAgents[ae.Name]; dup {
			return nil, fmt.Errorf("duplicate replicated agent %q", ae.Name)
		}
		seenAgents[ae.Name] = struct{}{}
		if ae.TTLSeconds <= 0 || ae.TTLSeconds > MaxAgentTTLSeconds {
			return nil, fmt.Errorf("replicated agent %q has invalid ttl_seconds %d", ae.Name, ae.TTLSeconds)
		}
		if ae.RemainingMS <= 0 {
			continue
		}
		ttl := time.Duration(ae.TTLSeconds) * time.Second
		maxRemMS := int64(ae.TTLSeconds) * 1000
		remMS := ae.RemainingMS
		if remMS > maxRemMS {
			remMS = maxRemMS
		}
		rem := time.Duration(remMS) * time.Millisecond
		backends := make(map[string][]agentBackendSpec, len(ae.Backends))
		for vipName, bes := range ae.Backends {
			if len(bes) > MaxBackendsPerVIP {
				return nil, fmt.Errorf("replicated agent %q vip %q exceeds max backends (%d > %d)",
					ae.Name, vipName, len(bes), MaxBackendsPerVIP)
			}
			specs := make([]agentBackendSpec, 0, len(bes))
			for _, b := range bes {
				addr, err := netip.ParseAddr(strings.TrimSpace(b.Address))
				if err != nil || addr.Zone() != "" {
					return nil, fmt.Errorf("replicated agent %q vip %q backend %q invalid IP", ae.Name, vipName, b.Address)
				}
				mac := strings.TrimSpace(b.MAC)
				if mac != "" {
					hw, err := net.ParseMAC(mac)
					if err != nil || len(hw) != 6 {
						return nil, fmt.Errorf("replicated agent %q vip %q backend %q invalid MAC %q", ae.Name, vipName, b.Address, b.MAC)
					}
					mac = hw.String()
				}
				specs = append(specs, agentBackendSpec{
					Address:    addr.Unmap().String(),
					Weight:     b.Weight,
					TargetPort: b.TargetPort,
					MAC:        mac,
				})
			}
			if len(specs) > 0 {
				backends[vipName] = specs
			}
		}
		parsed = append(parsed, validatedReplicatedAgent{
			name:      ae.Name,
			ttl:       ttl,
			remaining: rem,
			backends:  backends,
		})
	}
	return parsed, nil
}

// ImportPeerAgentState applies a full-set health-agent snapshot replicated from
// the HA peer (#20174).
func (m *Manager) ImportPeerAgentState(snap AgentSyncSnapshot) error {
	return m.ImportPeerAgentStateAt(snap, time.Time{})
}

// ImportPeerAgentStateAt applies a full-set health-agent snapshot replicated
// from the HA peer, deducting any elapsed queue delay since receivedAt so
// async worker handoff never extends a peer lease deadline. Overlays for VIPs
// not yet installed by async config-sync are retained on the replicated agent
// until SetConfig commits them or the lease expires (#20174).
func (m *Manager) ImportPeerAgentStateAt(snap AgentSyncSnapshot, receivedAt time.Time) error {
	parsed, err := parsePeerAgentState(snap)
	if err != nil {
		return err
	}

	m.mu.Lock()
	now := m.now()
	var queueElapsed time.Duration
	if !receivedAt.IsZero() && now.After(receivedAt) {
		queueElapsed = now.Sub(receivedAt)
	}
	// Remove all previously replicated peer agents (preserving live local ones).
	for name, a := range m.agents {
		if a == nil || a.replicated {
			delete(m.agents, name)
		}
	}
	for _, va := range parsed {
		rem := va.remaining - queueElapsed
		if rem <= 0 {
			continue
		}
		if cur, exists := m.agents[va.name]; exists && cur != nil && !cur.replicated {
			if cur.deadline.IsZero() || cur.deadline.After(now) {
				// Live locally-registered agent keeps local authority.
				continue
			}
		}
		if len(m.agents) >= MaxAgents {
			break
		}
		// Retain overlays for VIPs not yet in m.cfg.VIPs so overlays arriving
		// ahead of async configApplyLoop activate immediately once SetConfig
		// installs the VIP; filter IP family mismatches for VIPs already known.
		filtered := make(map[string][]agentBackendSpec, len(va.backends))
		for vipName, bes := range va.backends {
			if m.cfg != nil && m.cfg.VIPs != nil {
				if vip, ok := m.cfg.VIPs[vipName]; ok && vip != nil {
					if vipAddr, err := netip.ParseAddr(strings.TrimSpace(vip.Address)); err == nil {
						vipIs4 := vipAddr.Unmap().Is4()
						var kept []agentBackendSpec
						for _, b := range bes {
							if ba, err := netip.ParseAddr(b.Address); err == nil && ba.Unmap().Is4() == vipIs4 {
								kept = append(kept, b)
							}
						}
						if len(kept) > 0 {
							filtered[vipName] = kept
						}
						continue
					}
				}
			}
			filtered[vipName] = bes
		}
		m.agents[va.name] = &agentEntry{
			ttl:        va.ttl,
			deadline:   now.Add(rem),
			backends:   filtered,
			replicated: true,
		}
	}
	m.mu.Unlock()

	return m.syncProgram(false)
}

// MarshalAgentSyncFrames encodes snap into one single-frame JSON payload when
// it fits within maxFrameBytes, or deterministically splits large valid overlay
// sets into ordered multipart frames (each <= maxFrameBytes) tagged with a
// unique PartID and (PartIndex, PartTotal) (#20747).
func MarshalAgentSyncFrames(snap AgentSyncSnapshot, maxFrameBytes int) ([][]byte, error) {
	if maxFrameBytes <= 0 {
		return nil, fmt.Errorf("invalid maxFrameBytes %d", maxFrameBytes)
	}
	single := AgentSyncSnapshot{
		Version: snap.Version,
		Seq:     snap.Seq,
		Agents:  snap.Agents,
	}
	raw, err := json.Marshal(single)
	if err != nil {
		return nil, err
	}
	if len(raw) <= maxFrameBytes {
		return [][]byte{raw}, nil
	}

	type agentPartItem struct {
		agent    ReplicatedAgentEntry
		vipName  string
		backends []ReplicatedBackendSpec
		estBytes int
	}

	// Reserve conservative headroom for envelope JSON fields (version, seq,
	// part_id, part_index, part_total, agents array brackets).
	const envelopeReserve = 192
	if maxFrameBytes <= envelopeReserve+128 {
		return nil, fmt.Errorf("maxFrameBytes %d too small for multipart LB agent sync envelope", maxFrameBytes)
	}
	softLimit := maxFrameBytes - envelopeReserve

	var items []agentPartItem
	for _, ae := range snap.Agents {
		nameJSON, merr := json.Marshal(ae.Name)
		if merr != nil {
			return nil, merr
		}
		agentOverhead := len(nameJSON) + 96
		if len(ae.Backends) == 0 {
			items = append(items, agentPartItem{
				agent:    ReplicatedAgentEntry{Name: ae.Name, TTLSeconds: ae.TTLSeconds, RemainingMS: ae.RemainingMS},
				estBytes: agentOverhead,
			})
			continue
		}
		vipNames := make([]string, 0, len(ae.Backends))
		for vn := range ae.Backends {
			vipNames = append(vipNames, vn)
		}
		sort.Strings(vipNames)
		emittedAny := false
		for _, vn := range vipNames {
			bes := ae.Backends[vn]
			if len(bes) == 0 {
				continue
			}
			vipJSON, merr := json.Marshal(vn)
			if merr != nil {
				return nil, merr
			}
			vipOverhead := len(vipJSON) + 16
			// Sub-slice backends if a single VIP slice alone would exceed softLimit.
			for start := 0; start < len(bes); {
				end := len(bes)
				for {
					chunk := bes[start:end]
					chunkJSON, merr := json.Marshal(chunk)
					if merr != nil {
						return nil, merr
					}
					itemSize := agentOverhead + vipOverhead + len(chunkJSON)
					if itemSize <= softLimit {
						items = append(items, agentPartItem{
							agent:    ReplicatedAgentEntry{Name: ae.Name, TTLSeconds: ae.TTLSeconds, RemainingMS: ae.RemainingMS},
							vipName:  vn,
							backends: chunk,
							estBytes: itemSize,
						})
						emittedAny = true
						start = end
						break
					}
					if end-start <= 1 {
						return nil, fmt.Errorf("single backend for agent %q vip %q exceeds frame cap %d",
							ae.Name, vn, maxFrameBytes)
					}
					end = start + (end-start)/2
				}
			}
		}
		if !emittedAny {
			items = append(items, agentPartItem{
				agent:    ReplicatedAgentEntry{Name: ae.Name, TTLSeconds: ae.TTLSeconds, RemainingMS: ae.RemainingMS},
				estBytes: agentOverhead,
			})
		}
	}

	buildPartSnapshot := func(batch []agentPartItem) AgentSyncSnapshot {
		byName := make(map[string]*ReplicatedAgentEntry)
		var order []string
		for _, it := range batch {
			entry, ok := byName[it.agent.Name]
			if !ok {
				cp := ReplicatedAgentEntry{
					Name:        it.agent.Name,
					TTLSeconds:  it.agent.TTLSeconds,
					RemainingMS: it.agent.RemainingMS,
				}
				if it.vipName != "" {
					cp.Backends = make(map[string][]ReplicatedBackendSpec)
				}
				byName[it.agent.Name] = &cp
				order = append(order, it.agent.Name)
				entry = &cp
			}
			if it.vipName != "" {
				if entry.Backends == nil {
					entry.Backends = make(map[string][]ReplicatedBackendSpec)
				}
				entry.Backends[it.vipName] = append(entry.Backends[it.vipName], it.backends...)
			}
		}
		agents := make([]ReplicatedAgentEntry, 0, len(order))
		for _, name := range order {
			agents = append(agents, *byName[name])
		}
		return AgentSyncSnapshot{
			Version: snap.Version,
			Seq:     snap.Seq,
			Agents:  agents,
		}
	}

	var parts []AgentSyncSnapshot
	var cur []agentPartItem
	curEst := 0
	for _, it := range items {
		if len(cur) > 0 && curEst+it.estBytes > softLimit {
			parts = append(parts, buildPartSnapshot(cur))
			cur = nil
			curEst = 0
		}
		cur = append(cur, it)
		curEst += it.estBytes
	}
	if len(cur) > 0 {
		parts = append(parts, buildPartSnapshot(cur))
	}

	if len(parts) < 2 {
		return nil, fmt.Errorf("oversized LB agent snapshot (%d bytes > cap %d) could not be split", len(raw), maxFrameBytes)
	}
	if len(parts) > MaxAgentSyncParts {
		return nil, fmt.Errorf("LB agent snapshot requires %d parts, exceeding max %d", len(parts), MaxAgentSyncParts)
	}

	partID := agentSyncPartIDGen.Add(1)
	frames := make([][]byte, 0, len(parts))
	for i := range parts {
		parts[i].Version = agentSyncMultipartWireVersion
		parts[i].PartID = partID
		parts[i].PartIndex = i
		parts[i].PartTotal = len(parts)
		frame, merr := json.Marshal(parts[i])
		if merr != nil {
			return nil, merr
		}
		if len(frame) > maxFrameBytes {
			return nil, fmt.Errorf("multipart LB agent frame %d/%d length %d exceeds cap %d",
				i, len(parts), len(frame), maxFrameBytes)
		}
		frames = append(frames, frame)
	}
	return frames, nil
}

type agentSyncAssembly struct {
	partID          uint64
	seq             uint64
	partTotal       int
	nextIndex       int
	firstReceivedAt time.Time
	agents          map[string]*ReplicatedAgentEntry
	order           []string
}

// AgentSyncAssembler reassembles bounded multipart LB health-agent snapshots
// atomically so partial or interrupted deliveries never mutate lb.Manager state
// (#20747). At most one in-flight assembly is retained at a time.
type AgentSyncAssembler struct {
	mu     sync.Mutex
	active *agentSyncAssembly
}

// NewAgentSyncAssembler creates a fresh multipart LB health-agent assembler.
func NewAgentSyncAssembler() *AgentSyncAssembler {
	return &AgentSyncAssembler{}
}

// Reset discards any incomplete multipart assembly without committing it.
func (a *AgentSyncAssembler) Reset() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.active = nil
	a.mu.Unlock()
}

// HasPending reports whether an incomplete multipart assembly is currently
// buffered (primarily for lifecycle and disconnect tests, #20747).
func (a *AgentSyncAssembler) HasPending() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	pending := a.active != nil
	a.mu.Unlock()
	return pending
}

// Add validates and incorporates one decoded AgentSyncSnapshot frame. For
// single-frame snapshots or the final part of a valid ordered multipart
// snapshot, it returns complete=true with the complete reassembled snapshot and
// the arrival timestamp of part 0 so reassembly latency never extends peer lease
// deadlines (#20747).
func (a *AgentSyncAssembler) Add(snap AgentSyncSnapshot, receivedAt time.Time) (AgentSyncSnapshot, time.Time, bool, error) {
	if err := ValidatePeerAgentStatePart(snap); err != nil {
		if snap.PartID != 0 {
			a.mu.Lock()
			if a.active != nil && a.active.partID == snap.PartID {
				a.active = nil
			}
			a.mu.Unlock()
		}
		return AgentSyncSnapshot{}, time.Time{}, false, err
	}

	a.mu.Lock()
	if snap.PartTotal == 0 {
		a.active = nil
		a.mu.Unlock()
		return snap, receivedAt, true, nil
	}

	if snap.PartIndex == 0 {
		a.active = &agentSyncAssembly{
			partID:          snap.PartID,
			seq:             snap.Seq,
			partTotal:       snap.PartTotal,
			nextIndex:       0,
			firstReceivedAt: receivedAt,
			agents:          make(map[string]*ReplicatedAgentEntry),
		}
	} else {
		cur := a.active
		if cur == nil ||
			cur.partID != snap.PartID ||
			cur.seq != snap.Seq ||
			cur.partTotal != snap.PartTotal ||
			cur.nextIndex != snap.PartIndex {
			a.active = nil
			a.mu.Unlock()
			return AgentSyncSnapshot{}, time.Time{}, false, fmt.Errorf(
				"unexpected LB agent sync part %d/%d (id=%d seq=%d)",
				snap.PartIndex, snap.PartTotal, snap.PartID, snap.Seq)
		}
		if !cur.firstReceivedAt.IsZero() && !receivedAt.IsZero() && receivedAt.Sub(cur.firstReceivedAt) > maxAgentSyncAssemblyAge {
			a.active = nil
			a.mu.Unlock()
			return AgentSyncSnapshot{}, time.Time{}, false, fmt.Errorf(
				"expired multipart LB agent sync assembly (id=%d age=%s > max %s)",
				snap.PartID, receivedAt.Sub(cur.firstReceivedAt), maxAgentSyncAssemblyAge)
		}
	}

	cur := a.active
	for _, ae := range snap.Agents {
		existing, ok := cur.agents[ae.Name]
		if ok {
			if existing.TTLSeconds != ae.TTLSeconds {
				a.active = nil
				a.mu.Unlock()
				return AgentSyncSnapshot{}, time.Time{}, false, fmt.Errorf(
					"conflicting ttl_seconds for multipart replicated agent %q", ae.Name)
			}
			if ae.RemainingMS < existing.RemainingMS {
				existing.RemainingMS = ae.RemainingMS
			}
			for vipName, bes := range ae.Backends {
				if existing.Backends == nil {
					existing.Backends = make(map[string][]ReplicatedBackendSpec)
				}
				if len(existing.Backends[vipName])+len(bes) > MaxBackendsPerVIP {
					a.active = nil
					a.mu.Unlock()
					return AgentSyncSnapshot{}, time.Time{}, false, fmt.Errorf(
						"multipart replicated agent %q vip %q exceeds max backends (%d > %d)",
						ae.Name, vipName, len(existing.Backends[vipName])+len(bes), MaxBackendsPerVIP)
				}
				existing.Backends[vipName] = append(existing.Backends[vipName], bes...)
			}
			continue
		}
		if len(cur.agents) >= MaxAgents {
			a.active = nil
			a.mu.Unlock()
			return AgentSyncSnapshot{}, time.Time{}, false, fmt.Errorf(
				"multipart replicated LB agents exceed max %d", MaxAgents)
		}
		cp := ReplicatedAgentEntry{
			Name:        ae.Name,
			TTLSeconds:  ae.TTLSeconds,
			RemainingMS: ae.RemainingMS,
		}
		if len(ae.Backends) > 0 {
			cp.Backends = make(map[string][]ReplicatedBackendSpec, len(ae.Backends))
			for vipName, bes := range ae.Backends {
				cp.Backends[vipName] = append([]ReplicatedBackendSpec(nil), bes...)
			}
		}
		cur.agents[ae.Name] = &cp
		cur.order = append(cur.order, ae.Name)
	}

	cur.nextIndex++
	if cur.nextIndex < cur.partTotal {
		a.mu.Unlock()
		return AgentSyncSnapshot{}, time.Time{}, false, nil
	}

	agents := make([]ReplicatedAgentEntry, 0, len(cur.order))
	for _, name := range cur.order {
		agents = append(agents, *cur.agents[name])
	}
	assembled := AgentSyncSnapshot{
		Version: agentSyncWireVersion,
		Seq:     cur.seq,
		Agents:  agents,
	}
	firstRecv := cur.firstReceivedAt
	a.active = nil
	a.mu.Unlock()

	if err := ValidatePeerAgentState(assembled); err != nil {
		return AgentSyncSnapshot{}, time.Time{}, false, err
	}
	return assembled, firstRecv, true, nil
}
