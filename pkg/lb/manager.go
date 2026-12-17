package lb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// ErrTooManyBackends is wrapped when SyncBackends rejects a backend slice
// larger than MaxBackendsPerVIP before mutating agent state (#20603).
var ErrTooManyBackends = errors.New("too many backends")

const (
	// DefaultAgentTTLSeconds is applied when an agent registers without specifying a TTL.
	DefaultAgentTTLSeconds = 30
	// MaxAgentTTLSeconds bounds lease duration to avoid Duration overflow.
	MaxAgentTTLSeconds = 86400
	// MaxAgents caps concurrent registered health agents to prevent memory DoS.
	MaxAgents = 64
	// MaxBackendsPerVIP caps per-agent backends pushed for a single VIP.
	MaxBackendsPerVIP = 1024
	// MaxAgentNameLen caps agent identifier length.
	MaxAgentNameLen = 128

	leaseSweepInterval = 1 * time.Second
)

// PushFunc delivers the compiled effective LB program to the dataplane.
type PushFunc func(Program) error

// StatsFunc reads live dataplane counters from userspace-dp.
type StatsFunc func() (*DataplaneStats, error)

// IfIndexResolver resolves an optional configured interface name to a Linux ifindex.
type IfIndexResolver func(ifname string) int32

type agentEntry struct {
	ttl        time.Duration
	deadline   time.Time // zero means no TTL expiry
	backends   map[string][]agentBackendSpec
	replicated bool // true when imported from HA peer (#20174)
}

type agentBackendSpec struct {
	Address    string
	Weight     uint16
	TargetPort uint16 // 0 = omitted by agent (inherit current static seed TargetPort)
	MAC        string // "" = omitted by agent (inherit current static seed MAC)
}

// ValidateAgentName enforces a strict identifier charset `^[A-Za-z0-9._-]{1,128}$`
// and rejects path-traversal segments `.` and `..` as well as surrounding whitespace.
func ValidateAgentName(name string) error {
	if len(name) == 0 || len(name) > MaxAgentNameLen {
		return fmt.Errorf("agent name must be 1..%d characters", MaxAgentNameLen)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid agent name %q", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("agent name %q contains invalid character %q", name, c)
		}
	}
	return nil
}

// Manager coordinates committed `services load-balancer` VIP definitions,
// static backend seeds, and TTL-leased external health-agent backend sets.
//
// When one or more live health agents have synced backends for a VIP, their
// merged backend set governs that VIP (preserving static seed metadata such as
// target-port or static MAC when omitted by the agent). When all health agents
// for a VIP expire or unregister, the VIP cleanly falls back to its configured
// static backend seeds so a dead health agent fails safe rather than blackholing
// traffic.
//
// Lock ordering: `pushMu` serializes dataplane `pushFn` calls outside `mu` so
// concurrent mutations never push out-of-order programs and `lastDigest` is
// committed ONLY after `pushFn` succeeds. `ifIndexResolve` is always invoked
// outside `mu`.
type Manager struct {
	mu                sync.Mutex
	pushMu            sync.Mutex
	cfg               *config.LoadBalancerConfig
	agents            map[string]*agentEntry
	pushFn            PushFunc
	statsFn           StatsFunc
	ifIndexResolve    IfIndexResolver
	onAgentChange     func(AgentSyncSnapshot)
	onAgentNotify     func()
	agentSyncSeq      uint64
	agentExportCount  atomic.Uint64
	programBuildCount atomic.Uint64
	lastDigest        string
	syncPending       bool
	dnatDrainPending  bool
	nowFn             func() time.Time

	stopCh  chan struct{}
	stopped chan struct{}
	started bool
}

// New creates a new load-balancer manager.
func New(pushFn PushFunc, statsFn StatsFunc) *Manager {
	return &Manager{
		agents:  make(map[string]*agentEntry),
		pushFn:  pushFn,
		statsFn: statsFn,
		nowFn:   time.Now,
	}
}

// SetIfIndexResolver configures optional interface-name -> ifindex resolution.
func (m *Manager) SetIfIndexResolver(fn IfIndexResolver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ifIndexResolve = fn
}

// Start begins the background health-agent lease expiry loop.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.stopCh = make(chan struct{})
	m.stopped = make(chan struct{})
	stopCh := m.stopCh
	stopped := m.stopped
	m.mu.Unlock()

	go func() {
		defer close(stopped)
		ticker := time.NewTicker(leaseSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				m.expireNow()
			}
		}
	}()
}

// Stop halts the background lease expiry loop and waits for exit.
func (m *Manager) Stop() {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return
	}
	stopCh := m.stopCh
	stopped := m.stopped
	m.started = false
	m.mu.Unlock()

	close(stopCh)
	<-stopped
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// SetConfig updates committed VIP definitions from config commit and pushes
// the effective program to the dataplane if changed.
func (m *Manager) SetConfig(cfg *config.LoadBalancerConfig) error {
	m.mu.Lock()
	m.cfg = cloneConfig(cfg)
	// Prune agent entries for VIPs that were deleted from config or whose
	// address family changed so incompatible overlays never poison the whole
	// dataplane program (#19720).
	if m.cfg == nil || len(m.cfg.VIPs) == 0 {
		for _, a := range m.agents {
			if a.replicated {
				continue
			}
			clear(a.backends)
		}
	} else {
		m.dnatDrainPending = true
		for _, a := range m.agents {
			for vipName, bes := range a.backends {
				vip, ok := m.cfg.VIPs[vipName]
				if !ok || vip == nil {
					if !a.replicated {
						delete(a.backends, vipName)
					}
					continue
				}
				vipAddr, err := netip.ParseAddr(strings.TrimSpace(vip.Address))
				if err != nil {
					delete(a.backends, vipName)
					continue
				}
				vipAddr = vipAddr.Unmap()
				var kept []agentBackendSpec
				for _, b := range bes {
					beAddr, err := netip.ParseAddr(strings.TrimSpace(b.Address))
					if err != nil {
						continue
					}
					if beAddr.Unmap().Is4() == vipAddr.Is4() {
						kept = append(kept, b)
					}
				}
				if len(kept) == 0 {
					delete(a.backends, vipName)
				} else if len(kept) != len(bes) {
					a.backends[vipName] = kept
				}
			}
		}
	}
	m.mu.Unlock()

	return m.syncProgram(false)
}

// ForceSync pushes the current effective program unconditionally (e.g., after
// userspace-dp helper restart/reconcile).
func (m *Manager) ForceSync() error {
	return m.syncProgram(true)
}

// RegisterAgent creates or refreshes a health agent's TTL lease.
// If ttlSeconds == 0, DefaultAgentTTLSeconds is used; negative or oversized TTL is rejected.
func (m *Manager) RegisterAgent(name string, ttlSeconds int) error {
	if err := ValidateAgentName(name); err != nil {
		return err
	}
	if ttlSeconds < 0 || ttlSeconds > MaxAgentTTLSeconds {
		return fmt.Errorf("ttl_seconds must be in 0..%d", MaxAgentTTLSeconds)
	}
	if ttlSeconds == 0 {
		ttlSeconds = DefaultAgentTTLSeconds
	}
	m.mu.Lock()
	now := m.now()
	a := m.agents[name]
	reconcileExpired := false
	if a == nil {
		if len(m.agents) >= MaxAgents {
			for expName, expAgent := range m.agents {
				if !expAgent.deadline.IsZero() && now.After(expAgent.deadline) {
					if len(expAgent.backends) > 0 {
						reconcileExpired = true
					}
					delete(m.agents, expName)
				}
			}
			if reconcileExpired {
				m.syncPending = true
			}
			if len(m.agents) >= MaxAgents {
				m.mu.Unlock()
				if reconcileExpired {
					_ = m.syncProgram(false)
				}
				return fmt.Errorf("maximum number of load-balancer health agents (%d) reached", MaxAgents)
			}
		}
		a = &agentEntry{backends: make(map[string][]agentBackendSpec)}
		m.agents[name] = a
	} else if !a.deadline.IsZero() && now.After(a.deadline) {
		// Treat registration after lease expiry (before the background sweep)
		// as a fresh agent incarnation: discard stale backend overlays and
		// reconcile affected VIPs back to live agents or static seeds (#19721).
		reconcileExpired = len(a.backends) > 0
		a = &agentEntry{backends: make(map[string][]agentBackendSpec)}
		m.agents[name] = a
		if reconcileExpired {
			m.syncPending = true
		}
	}
	a.ttl = time.Duration(ttlSeconds) * time.Second
	a.deadline = now.Add(a.ttl)
	a.replicated = false
	m.mu.Unlock()

	var syncErr error
	if reconcileExpired {
		syncErr = m.syncProgram(false)
	}
	m.notifyAgentChange()
	return syncErr
}

// UnregisterAgent withdraws an agent and everything it pushed, falling back
// any affected VIPs to static seeds or other live agents.
func (m *Manager) UnregisterAgent(name string) error {
	if err := ValidateAgentName(name); err != nil {
		return err
	}
	m.mu.Lock()
	if _, ok := m.agents[name]; !ok {
		m.mu.Unlock()
		return &AgentNotFoundError{Agent: name}
	}
	delete(m.agents, name)
	m.mu.Unlock()

	err := m.syncProgram(false)
	m.notifyAgentChange()
	return err
}

// SyncBackends declaratively replaces one agent's backend list for one VIP.
// An empty slice withdraws this agent's backends for that VIP. Any valid sync
// refreshes the agent's lease deadline.
func (m *Manager) SyncBackends(agentName, vipName string, backends []BackendInput) error {
	if err := ValidateAgentName(agentName); err != nil {
		return err
	}
	if len(backends) > MaxBackendsPerVIP {
		return fmt.Errorf("%w (%d > max %d)", ErrTooManyBackends, len(backends), MaxBackendsPerVIP)
	}
	m.mu.Lock()
	now := m.now()
	a := m.agents[agentName]
	if a == nil {
		m.mu.Unlock()
		return &AgentNotFoundError{Agent: agentName}
	}
	if !a.deadline.IsZero() && now.After(a.deadline) {
		delete(m.agents, agentName)
		m.syncPending = true
		m.mu.Unlock()
		_ = m.syncProgram(false)
		return &AgentNotFoundError{Agent: agentName}
	}
	if m.cfg == nil || m.cfg.VIPs == nil {
		m.mu.Unlock()
		return &VIPNotFoundError{VIP: vipName}
	}
	vip, ok := m.cfg.VIPs[vipName]
	if !ok {
		m.mu.Unlock()
		return &VIPNotFoundError{VIP: vipName}
	}
	vipAddr, err := netip.ParseAddr(vip.Address)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("invalid VIP %q address %q: %w", vipName, vip.Address, err)
	}
	vipAddr = vipAddr.Unmap()

	entries := make([]agentBackendSpec, 0, len(backends))
	for _, b := range backends {
		addr, err := netip.ParseAddr(strings.TrimSpace(b.Address))
		if err != nil {
			m.mu.Unlock()
			return fmt.Errorf("backend %q is not a valid IP address", b.Address)
		}
		if addr.Zone() != "" {
			m.mu.Unlock()
			return fmt.Errorf("backend %q must not carry a zone", b.Address)
		}
		addr = addr.Unmap()
		if addr.Is4() != vipAddr.Is4() {
			m.mu.Unlock()
			return fmt.Errorf("backend %q (%s) does not match vip %q (%s)",
				b.Address, familyName(addr), vipName, familyName(vipAddr))
		}
		mac := strings.TrimSpace(b.MAC)
		if mac != "" {
			hw, err := net.ParseMAC(mac)
			if err != nil || len(hw) != 6 {
				m.mu.Unlock()
				return fmt.Errorf("backend %q has invalid MAC %q", b.Address, b.MAC)
			}
			mac = hw.String()
		}
		weight := b.Weight
		if b.Drain {
			weight = 0
		}
		// Store only the agent's explicit overrides; omitted fields inherit dynamically
		// from the current committed static seed at snapshot time (#19719).
		entries = append(entries, agentBackendSpec{
			Address:    addr.String(),
			Weight:     weight,
			TargetPort: b.TargetPort,
			MAC:        mac,
		})
	}

	if len(entries) == 0 {
		delete(a.backends, vipName)
	} else {
		a.backends[vipName] = entries
	}
	if a.ttl > 0 {
		a.deadline = now.Add(a.ttl)
	}
	a.replicated = false
	m.mu.Unlock()

	err = m.syncProgram(false)
	m.notifyAgentChange()
	return err
}

// ExpireAt withdraws all health agents whose lease deadline is before `now`,
// falling back affected VIPs cleanly to static backend seeds. Also retries any
// previously failed expiry push. Returns the number of expired agents.
func (m *Manager) ExpireAt(now time.Time) int {
	m.mu.Lock()
	expired, localExpired, needSync := m.expireLocked(now)
	m.mu.Unlock()

	if needSync {
		_ = m.syncProgram(false)
	}
	if localExpired > 0 {
		m.notifyAgentChange()
	}
	return expired
}

// expireNow samples the manager clock while holding m.mu so background reaper
// ticks serialize strictly against RegisterAgent / SyncBackends (#19721).
func (m *Manager) expireNow() int {
	m.mu.Lock()
	expired, localExpired, needSync := m.expireLocked(m.now())
	m.mu.Unlock()

	if needSync {
		_ = m.syncProgram(false)
	}
	if localExpired > 0 {
		m.notifyAgentChange()
	}
	return expired
}

func (m *Manager) expireLocked(now time.Time) (int, int, bool) {
	expired := 0
	localExpired := 0
	for name, a := range m.agents {
		if !a.deadline.IsZero() && now.After(a.deadline) {
			if !a.replicated {
				localExpired++
			}
			delete(m.agents, name)
			expired++
		}
	}
	if expired > 0 {
		m.syncPending = true
	}
	return expired, localExpired, m.syncPending
}

// Agents returns a sorted snapshot of registered health agents.
func (m *Manager) Agents() []AgentInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AgentInfo, 0, len(m.agents))
	for name, a := range m.agents {
		info := AgentInfo{
			Name:       name,
			TTLSeconds: int(a.ttl.Seconds()),
			VIPs:       len(a.backends),
		}
		if !a.deadline.IsZero() {
			info.ExpiresAt = a.deadline.UTC().Format(time.RFC3339)
		}
		for _, bes := range a.backends {
			info.Backends += len(bes)
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// EffectiveProgram returns a pure snapshot of the currently effective LB program
// without mutating digest state or holding `m.mu` across ifindex resolution.
func (m *Manager) EffectiveProgram() Program {
	return m.snapshotEffectiveProgram().prog
}

func canonicalLBAddr(s string) string {
	trimmed := strings.TrimSpace(s)
	if parsed, err := netip.ParseAddr(trimmed); err == nil {
		return parsed.Unmap().String()
	}
	return trimmed
}

type vipStatsKey struct {
	name     string
	address  string
	protocol string
	port     uint16
	mode     string
}

func makeVIPStatsKey(name, addr, proto string, port uint16, mode string) vipStatsKey {
	return vipStatsKey{
		name:     name,
		address:  canonicalLBAddr(addr),
		protocol: strings.ToLower(strings.TrimSpace(proto)),
		port:     port,
		mode:     strings.ToLower(strings.TrimSpace(mode)),
	}
}

// State returns the full observability snapshot combining configured VIPs,
// effective backends, agent count, and live dataplane counters.
func (m *Manager) State() StateSnapshot {
	// #19822: sample program, sources, and live agent count under one m.mu
	// lock and single clock sample; keep ifindex resolution and stats RPC
	// strictly outside m.mu.
	es := m.snapshotEffectiveProgram()
	prog := es.prog
	sources := es.sources

	var dpStats *DataplaneStats
	statsOK := false
	drainPending := es.dnatDrainPending
	if es.statsFn != nil && (len(prog.VIPs) > 0 || drainPending) {
		if s, err := es.statsFn(); err == nil && s != nil {
			dpStats = s
			statsOK = true
		}
	}

	type backendStatsKey struct {
		vip        vipStatsKey
		address    string
		targetPort uint16
	}
	desiredVIPKeys := make(map[vipStatsKey]struct{}, len(prog.VIPs))
	for _, pv := range prog.VIPs {
		desiredVIPKeys[makeVIPStatsKey(pv.Name, pv.Address, pv.Protocol, pv.Port, pv.Mode)] = struct{}{}
	}

	dpCounters := make(map[backendStatsKey]DataplaneBackendStat)
	var dnatActive uint64
	if statsOK && dpStats != nil {
		// #19820: join only compatible measured VIP + backend identities. If the
		// helper still serves a VIP tuple outside the desired program (e.g. a
		// failed or in-flight replacement) or is still empty after a failed
		// initial push, treat dataplane measurements as unavailable rather than
		// inheriting old counters or printing false zeros.
		staleProgram := es.syncPending && len(prog.VIPs) > 0 && len(dpStats.VIPs) == 0
		for _, vs := range dpStats.VIPs {
			vk := makeVIPStatsKey(vs.Name, vs.Address, vs.Protocol, vs.Port, vs.Mode)
			if _, ok := desiredVIPKeys[vk]; !ok {
				staleProgram = true
				continue
			}
			for _, bs := range vs.Backends {
				bk := backendStatsKey{
					vip:        vk,
					address:    canonicalLBAddr(bs.Address),
					targetPort: bs.TargetPort,
				}
				dpCounters[bk] = bs
			}
		}
		if staleProgram {
			statsOK = false
		} else {
			dnatActive = dpStats.DNATSessionsActive
			// Once the last VIP has been withdrawn and the helper confirms
			// zero residual DNAT reverse sessions, clear dnatDrainPending so
			// idle zero-VIP scrapes return to making zero RPCs (#20653).
			if len(prog.VIPs) == 0 && dnatActive == 0 && drainPending {
				m.mu.Lock()
				if m.cfg == nil || len(m.cfg.VIPs) == 0 {
					m.dnatDrainPending = false
					drainPending = false
				}
				m.mu.Unlock()
			}
		}
	}

	snap := StateSnapshot{
		Enabled:            len(prog.VIPs) > 0,
		DataplaneStatsOK:   statsOK,
		DNATDrainPending:   len(prog.VIPs) == 0 && drainPending,
		DNATSessionsActive: dnatActive,
		AgentsActive:       es.agentCount,
		VIPs:               make([]VIPState, 0, len(prog.VIPs)),
	}
	for _, pv := range prog.VIPs {
		vk := makeVIPStatsKey(pv.Name, pv.Address, pv.Protocol, pv.Port, pv.Mode)
		vs := VIPState{
			Name:            pv.Name,
			Address:         pv.Address,
			Protocol:        pv.Protocol,
			Port:            pv.Port,
			Mode:            pv.Mode,
			EncapSource:     pv.EncapSource,
			SNATSource:      pv.SNATSource,
			RedundancyGroup: int(pv.RedundancyGroup),
			Source:          sources[pv.Name],
			Backends:        make([]BackendState, 0, len(pv.Backends)),
		}
		for _, pb := range pv.Backends {
			be := BackendState{
				Address:          pb.Address,
				Weight:           pb.Weight,
				TargetPort:       pb.TargetPort,
				Drained:          pb.Weight == 0,
				StatsUnavailable: true,
			}
			if statsOK {
				bk := backendStatsKey{
					vip:        vk,
					address:    canonicalLBAddr(pb.Address),
					targetPort: pb.TargetPort,
				}
				if st, found := dpCounters[bk]; found {
					be.StatsUnavailable = false
					be.Packets = st.Packets
					be.Bytes = st.Bytes
					be.Connections = st.Connections
				}
			}
			vs.Backends = append(vs.Backends, be)
		}
		snap.VIPs = append(snap.VIPs, vs)
	}
	return snap
}

// syncProgram serializes dataplane pushes under `pushMu`, resolves interface
// indexes outside `mu`, and updates `lastDigest` ONLY after `pushFn` succeeds.
func (m *Manager) syncProgram(force bool) error {
	m.pushMu.Lock()
	defer m.pushMu.Unlock()

	prog := m.snapshotEffectiveProgram().prog
	digest := programDigest(prog)

	m.mu.Lock()
	pushFn := m.pushFn
	changed := force || digest != m.lastDigest
	if !changed {
		m.syncPending = false
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	if pushFn != nil {
		if err := pushFn(prog); err != nil {
			m.mu.Lock()
			// Invalidate lastDigest because the dataplane/userspace cache state is
			// uncertain after a failed push (userspace.Manager.SyncLB caches `prog`
			// before I/O). Reverting desired state back to the previously acknowledged
			// program MUST still push so withdrawn updates are never replayed (#19717).
			m.lastDigest = ""
			m.syncPending = true
			m.mu.Unlock()
			return &DataplanePushError{Err: err}
		}
	}

	m.mu.Lock()
	m.lastDigest = digest
	m.syncPending = false
	m.mu.Unlock()
	return nil
}

type effectiveSnapshot struct {
	prog             Program
	sources          map[string]string
	agentCount       int
	statsFn          StatsFunc
	syncPending      bool
	dnatDrainPending bool
}

// snapshotEffectiveProgram builds the current Program purely (no mutation of
// lastDigest), captures the consistent filtered live-agent count under the same
// lock and clock sample (#19822), and resolves configured backend interface
// names OUTSIDE m.mu.
func (m *Manager) snapshotEffectiveProgram() effectiveSnapshot {
	m.programBuildCount.Add(1)
	m.mu.Lock()
	now := m.now()
	cfgCopy := cloneConfig(m.cfg)
	agentCopies := make(map[string]map[string][]agentBackendSpec, len(m.agents))
	ifaceSet := make(map[string]struct{})
	for name, a := range m.agents {
		if !a.deadline.IsZero() && now.After(a.deadline) {
			continue
		}
		mcopy := make(map[string][]agentBackendSpec, len(a.backends))
		for vipName, bes := range a.backends {
			mcopy[vipName] = append([]agentBackendSpec(nil), bes...)
		}
		agentCopies[name] = mcopy
	}
	agentCount := len(agentCopies)
	if cfgCopy != nil {
		for _, v := range cfgCopy.VIPs {
			if v == nil {
				continue
			}
			for _, b := range v.Backends {
				if b != nil && b.Interface != "" {
					ifaceSet[b.Interface] = struct{}{}
				}
			}
		}
	}
	resolver := m.ifIndexResolve
	statsFn := m.statsFn
	syncPending := m.syncPending
	dnatDrainPending := m.dnatDrainPending
	m.mu.Unlock()

	// Resolve Linux ifindexes outside m.mu so netlink calls never block LB state locks.
	ifIndexes := make(map[string]int32, len(ifaceSet))
	if resolver != nil {
		for iface := range ifaceSet {
			ifIndexes[iface] = resolver(iface)
		}
	}

	prog, sources := buildProgramPure(cfgCopy, agentCopies, ifIndexes)
	return effectiveSnapshot{
		prog:             prog,
		sources:          sources,
		agentCount:       agentCount,
		statsFn:          statsFn,
		syncPending:      syncPending,
		dnatDrainPending: dnatDrainPending,
	}
}

func buildProgramPure(
	cfg *config.LoadBalancerConfig,
	agents map[string]map[string][]agentBackendSpec,
	ifIndexes map[string]int32,
) (Program, map[string]string) {
	sources := make(map[string]string)
	if cfg == nil || len(cfg.VIPs) == 0 {
		return Program{}, sources
	}

	vipNames := make([]string, 0, len(cfg.VIPs))
	for name := range cfg.VIPs {
		vipNames = append(vipNames, name)
	}
	sort.Strings(vipNames)

	type vipTupleKey struct {
		addr  string
		proto string
		port  uint16
	}
	seenTuples := make(map[vipTupleKey]struct{}, len(vipNames))

	prog := Program{
		VIPs: make([]ProgramVIP, 0, len(vipNames)),
	}
	for _, name := range vipNames {
		vip := cfg.VIPs[name]
		if vip == nil || vip.Address == "" || vip.Protocol == "" || vip.Port < 1 || vip.Port > 65535 {
			continue
		}
		canonAddr := strings.TrimSpace(vip.Address)
		if parsed, err := netip.ParseAddr(canonAddr); err == nil {
			canonAddr = parsed.Unmap().String()
		}
		canonProto := strings.ToLower(strings.TrimSpace(vip.Protocol))
		tk := vipTupleKey{addr: canonAddr, proto: canonProto, port: uint16(vip.Port)}
		if _, dup := seenTuples[tk]; dup {
			// Skip duplicate canonical service tuples (e.g. from lenient config loads)
			// so userspace-dp does not reject the entire LbSyncRequest (#19722).
			continue
		}
		seenTuples[tk] = struct{}{}
		merged, src := effectiveBackendsForVIPPure(name, vip, agents, ifIndexes)
		sources[name] = src
		prog.VIPs = append(prog.VIPs, ProgramVIP{
			Name:            vip.Name,
			Address:         canonAddr,
			Protocol:        canonProto,
			Port:            uint16(vip.Port),
			Mode:            vip.Mode,
			EncapSource:     vip.EncapSource,
			SNATSource:      vip.SNATSource,
			RedundancyGroup: int32(vip.RedundancyGroup),
			Backends:        merged,
		})
	}
	return prog, sources
}

func effectiveBackendsForVIPPure(
	vipName string,
	vip *config.LoadBalancerVIP,
	agents map[string]map[string][]agentBackendSpec,
	ifIndexes map[string]int32,
) ([]ProgramBackend, string) {
	vipAddr, vipAddrErr := netip.ParseAddr(strings.TrimSpace(vip.Address))
	if vipAddrErr == nil {
		vipAddr = vipAddr.Unmap()
	}

	seedByAddr := make(map[string]*config.LoadBalancerBackend, len(vip.Backends))
	for _, sb := range vip.Backends {
		if sb != nil {
			seedByAddr[sb.Address] = sb
		}
	}

	var fromAgents []ProgramBackend
	for _, aBackends := range agents {
		if bes := aBackends[vipName]; len(bes) > 0 {
			for _, b := range bes {
				if vipAddrErr == nil {
					beAddr, err := netip.ParseAddr(strings.TrimSpace(b.Address))
					if err != nil || beAddr.Unmap().Is4() != vipAddr.Is4() {
						continue
					}
				}
				tp := b.TargetPort
				mac := b.MAC
				var iface string
				if seed := seedByAddr[b.Address]; seed != nil {
					if tp == 0 {
						tp = uint16(seed.TargetPort)
					}
					if mac == "" {
						mac = seed.MAC
					}
					iface = seed.Interface
				}
				fromAgents = append(fromAgents, ProgramBackend{
					Address:       b.Address,
					Weight:        b.Weight,
					TargetPort:    tp,
					MAC:           mac,
					EgressIfIndex: ifIndexes[iface],
				})
			}
		}
	}
	if len(fromAgents) > 0 {
		// Impose a total order across every effective ProgramBackend field so
		// randomized Go map iteration over agents can never flip metadata or
		// flap programDigest when two agents tie on (Address, Weight) (#19718).
		sort.Slice(fromAgents, func(i, j int) bool {
			ai, _ := netip.ParseAddr(fromAgents[i].Address)
			aj, _ := netip.ParseAddr(fromAgents[j].Address)
			if ai != aj {
				return ai.Less(aj)
			}
			if fromAgents[i].Weight != fromAgents[j].Weight {
				return fromAgents[i].Weight < fromAgents[j].Weight
			}
			if fromAgents[i].TargetPort != fromAgents[j].TargetPort {
				return fromAgents[i].TargetPort < fromAgents[j].TargetPort
			}
			if fromAgents[i].MAC != fromAgents[j].MAC {
				return fromAgents[i].MAC < fromAgents[j].MAC
			}
			return fromAgents[i].EgressIfIndex < fromAgents[j].EgressIfIndex
		})
		deduped := make([]ProgramBackend, 0, len(fromAgents))
		seen := make(map[string]struct{}, len(fromAgents))
		for _, b := range fromAgents {
			if _, dup := seen[b.Address]; dup {
				continue
			}
			seen[b.Address] = struct{}{}
			deduped = append(deduped, b)
		}
		return deduped, "health-agent"
	}

	if len(vip.Backends) == 0 {
		return nil, "empty"
	}
	out := make([]ProgramBackend, 0, len(vip.Backends))
	for _, b := range vip.Backends {
		out = append(out, ProgramBackend{
			Address:       b.Address,
			Weight:        b.EffectiveWeight(),
			TargetPort:    uint16(b.TargetPort),
			MAC:           b.MAC,
			EgressIfIndex: ifIndexes[b.Interface],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		ai, _ := netip.ParseAddr(out[i].Address)
		aj, _ := netip.ParseAddr(out[j].Address)
		return ai.Less(aj)
	})
	return out, "static-seed"
}

func programDigest(p Program) string {
	b, _ := json.Marshal(p)
	return string(b)
}

func familyName(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

func cloneConfig(cfg *config.LoadBalancerConfig) *config.LoadBalancerConfig {
	if cfg == nil {
		return nil
	}
	out := &config.LoadBalancerConfig{
		VIPs: make(map[string]*config.LoadBalancerVIP, len(cfg.VIPs)),
	}
	for k, v := range cfg.VIPs {
		if v == nil {
			continue
		}
		vc := *v
		if len(v.Backends) > 0 {
			vc.Backends = make([]*config.LoadBalancerBackend, len(v.Backends))
			for i, b := range v.Backends {
				bc := *b
				vc.Backends[i] = &bc
			}
		}
		out.VIPs[k] = &vc
	}
	return out
}
