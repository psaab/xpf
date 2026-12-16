package userspace

// Control-socket wire shapes and Manager RPC methods for intent-based weighted
// forwarding groups and BGP/BMP eligibility sync (#19579).

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/forwarding"
)

// LeaseExportRequest is the #16589 paging window for the lease exports.
// Paged distinguishes a caller that will follow continuations from a
// pre-#16589 caller that sent no lease_export at all.
type LeaseExportRequest struct {
	Paged  bool   `json:"paged"`
	Cursor string `json:"cursor,omitempty"`
	Max    uint32 `json:"max,omitempty"`
}

// ForwardingGroupsInstallRequest carries the compiled forwarding groups and
// policies for the `forwarding_groups_install` control verb.
type ForwardingGroupsInstallRequest struct {
	Groups   []ForwardingGroupWire  `json:"groups,omitempty"`
	Policies []ForwardingPolicyWire `json:"policies,omitempty"`
}

// ForwardingGroupWire describes one named forwarding group on the wire.
type ForwardingGroupWire struct {
	Name         string                      `json:"name"`
	FallbackDrop bool                        `json:"fallback_drop"`
	Gated        bool                        `json:"gated"`
	Members      []ForwardingGroupMemberWire `json:"members,omitempty"`
}

// ForwardingGroupMemberWire describes one forwarding-group egress member.
type ForwardingGroupMemberWire struct {
	ID        uint16 `json:"id"`
	Name      string `json:"name"`
	NextHop   string `json:"next_hop,omitempty"`
	Interface string `json:"interface,omitempty"`
	Weight    uint16 `json:"weight"`
	Live      bool   `json:"live"`
	Eligible  bool   `json:"eligible"`
	EligTab   uint8  `json:"elig_tab"`
	EligBit   uint32 `json:"elig_bit"`
}

// ForwardingPolicyWire describes one forwarding policy attached to ingress interfaces.
type ForwardingPolicyWire struct {
	Name       string                     `json:"name"`
	Interfaces []string                   `json:"interfaces,omitempty"`
	Terms      []ForwardingPolicyTermWire `json:"terms,omitempty"`
}

// ForwardingPolicyTermWire describes one match/action term in a forwarding policy.
type ForwardingPolicyTermWire struct {
	Name        string        `json:"name"`
	SrcPrefixes []string      `json:"src_prefixes,omitempty"`
	DstPrefixes []string      `json:"dst_prefixes,omitempty"`
	Protocols   WireUint8List `json:"protocols,omitempty"`
	SrcPorts    []string      `json:"src_ports,omitempty"`
	DstPorts    []string      `json:"dst_ports,omitempty"`
	AppIDs      []uint32      `json:"app_ids,omitempty"`
	GroupIndex  int32         `json:"group_index"`
}

// ForwardingGroupsEligRequest carries one routing table's BGP/BMP eligibility
// trie entries for the `forwarding_groups_elig` control verb.
type ForwardingGroupsEligRequest struct {
	TableID uint8                          `json:"table_id"`
	State   string                         `json:"state"`
	Entries []ForwardingGroupEligEntryWire `json:"entries,omitempty"`
}

// ForwardingGroupEligEntryWire maps one CIDR prefix to its 31-bit peer mask.
type ForwardingGroupEligEntryWire struct {
	Prefix string `json:"prefix"`
	Mask   uint32 `json:"mask"`
}

// ForwardingGroupsStatsResponse carries dataplane counters returned by
// `forwarding_groups_stats`.
type ForwardingGroupsStatsResponse struct {
	Redecided     uint64                           `json:"redecided"`
	AppResteered  uint64                           `json:"app_resteered"`
	AppRewalks    uint64                           `json:"app_rewalks"`
	NoMemberDrops uint64                           `json:"no_member_drops"`
	Groups        []ForwardingGroupStatsWire       `json:"groups,omitempty"`
	Members       []ForwardingGroupMemberStatsWire `json:"members,omitempty"`
	Terms         []ForwardingGroupTermStatsWire   `json:"terms,omitempty"`
}

// ForwardingGroupStatsWire holds per-group dataplane counters.
type ForwardingGroupStatsWire struct {
	Name      string `json:"name"`
	Hits      uint64 `json:"hits"`
	Fallbacks uint64 `json:"fallbacks"`
	Drops     uint64 `json:"drops"`
}

// ForwardingGroupMemberStatsWire holds per-member dataplane counters.
type ForwardingGroupMemberStatsWire struct {
	ID    uint16 `json:"id"`
	Pkts  uint64 `json:"pkts"`
	Bytes uint64 `json:"bytes"`
}

// ForwardingGroupTermStatsWire holds per-policy-term dataplane counters (#20273).
type ForwardingGroupTermStatsWire struct {
	Policy string `json:"policy"`
	Term   string `json:"term"`
	Hits   uint64 `json:"hits"`
}

func formatPortRangeWire(r forwarding.PortRange) string {
	if r.Max == 0 || r.Max == r.Min {
		return fmt.Sprintf("%d", r.Min)
	}
	return fmt.Sprintf("%d-%d", r.Min, r.Max)
}

type forwardingGroupsEligCacheEntry struct {
	req        *ForwardingGroupsEligRequest
	desiredGen uint64
	ackedGen   uint64
	pending    bool
}

type forwardingGroupsReplayCache struct {
	hasProgram        bool
	programReq        *ForwardingGroupsInstallRequest
	programDesiredGen uint64
	programAckedGen   uint64
	programPending    bool

	elig map[uint8]*forwardingGroupsEligCacheEntry
}

func (m *Manager) ensureForwardingGroupsCacheLocked() *forwardingGroupsReplayCache {
	if m.fwdGroupsCache == nil {
		m.fwdGroupsCache = &forwardingGroupsReplayCache{
			elig: make(map[uint8]*forwardingGroupsEligCacheEntry),
		}
	}
	return m.fwdGroupsCache
}

// ForwardingGroupsSyncGenerations reports the desired/acknowledged forwarding
// group program generations, whether program replay is pending, and how many
// eligibility tables still have pending replay (#19652).
func (m *Manager) ForwardingGroupsSyncGenerations() (desired, acked uint64, programPending bool, pendingEligTables int) {
	if m == nil {
		return 0, 0, false, 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.fwdGroupsCache
	if c == nil {
		return 0, 0, false, 0
	}
	for _, entry := range c.elig {
		if entry.pending {
			pendingEligTables++
		}
	}
	return c.programDesiredGen, c.programAckedGen, c.programPending, pendingEligTables
}

// resetForwardingGroupsHelperAckLocked clears the departed/fresh helper's
// acknowledgement generations and marks every cached eligibility table and the
// cached program pending replay after the replacement helper resolves
// interfaces via apply_snapshot (#19652). Caller holds m.mu.
func (m *Manager) resetForwardingGroupsHelperAckLocked() {
	c := m.fwdGroupsCache
	if c == nil {
		return
	}
	c.programAckedGen = 0
	c.programPending = c.hasProgram
	for _, entry := range c.elig {
		entry.ackedGen = 0
		entry.pending = true
	}
}

// helperReadyForForwardingGroupsLocked reports whether the live helper can
// resolve interface names for forwarding_groups_install / replay (#19652).
// In production this requires both a running helper and a published snapshot
// (publishedSnapshot != 0). Unit tests that install controlRequestHook without
// a helper process (m.proc == nil) dispatch immediately for wire-format checks.
// Caller holds m.mu.
func (m *Manager) helperReadyForForwardingGroupsLocked() bool {
	if m.controlRequestHook != nil {
		if m.proc == nil {
			return true
		}
		return m.publishedSnapshot != 0
	}
	return m.proc != nil && m.proc.Process != nil && m.publishedSnapshot != 0
}

func (m *Manager) forwardingGroupsDispatchLocked(req ControlRequest) (*ControlResponse, error) {
	if m.controlRequestHook != nil {
		if err := m.controlRequestHook(req, nil); err != nil {
			if strings.Contains(err.Error(), unknownVerbPrefix) {
				return &ControlResponse{OK: true}, nil
			}
			return nil, err
		}
		return &ControlResponse{OK: true}, nil
	}
	if m.proc == nil || m.proc.Process == nil {
		return nil, nil
	}
	resp, err := m.requestDetailedLocked(req)
	if err != nil {
		if strings.Contains(err.Error(), unknownVerbPrefix) {
			// Rolling upgrade against a pre-#19579 helper degrades cleanly.
			return &ControlResponse{OK: true}, nil
		}
		return nil, err
	}
	return &resp, nil
}

// replayPendingForwardingGroupsEligLocked flushes any unacknowledged BGP/BMP
// eligibility tables in ascending table ID order. On the first RPC error it
// retains remaining pending bits as retry debt and returns the error (#19652).
// Caller holds m.mu.
func (m *Manager) replayPendingForwardingGroupsEligLocked() error {
	c := m.fwdGroupsCache
	if c == nil || !m.helperReadyForForwardingGroupsLocked() {
		return nil
	}
	var pendingTables []uint8
	for tableID, entry := range c.elig {
		if entry.pending {
			pendingTables = append(pendingTables, tableID)
		}
	}
	if len(pendingTables) == 0 {
		return nil
	}
	slices.Sort(pendingTables)
	for _, tableID := range pendingTables {
		entry := c.elig[tableID]
		if entry == nil || !entry.pending {
			continue
		}
		_, err := m.forwardingGroupsDispatchLocked(ControlRequest{
			Type:                 "forwarding_groups_elig",
			SuppressStatus:       true,
			ForwardingGroupsElig: entry.req,
		})
		if err != nil {
			slog.Debug("userspace: forwarding-group eligibility replay failed; retaining retry debt",
				"table_id", tableID, "generation", entry.desiredGen, "err", err)
			return err
		}
		entry.ackedGen = entry.desiredGen
		entry.pending = false
	}
	return nil
}

func isEmptyForwardingGroupsProgram(req *ForwardingGroupsInstallRequest) bool {
	return req == nil || (len(req.Groups) == 0 && len(req.Policies) == 0)
}

// replayPendingForwardingGroupsLocked replays any unacknowledged BGP/BMP
// eligibility tables (in ascending table ID order) followed by the cached
// forwarding-group program once the helper has resolved interfaces via
// apply_snapshot (#19652). Any failed RPC retains its pending bit as retry
// debt for subsequent status ticks. Caller holds m.mu.
func (m *Manager) replayPendingForwardingGroupsLocked() {
	c := m.fwdGroupsCache
	if c == nil || !m.helperReadyForForwardingGroupsLocked() {
		return
	}
	if err := m.replayPendingForwardingGroupsEligLocked(); err != nil {
		return
	}
	if c.hasProgram && c.programPending {
		_, err := m.forwardingGroupsDispatchLocked(ControlRequest{
			Type:                    "forwarding_groups_install",
			SuppressStatus:          true,
			ForwardingGroupsInstall: c.programReq,
		})
		if err != nil {
			slog.Debug("userspace: forwarding-group program replay failed; retaining retry debt",
				"generation", c.programDesiredGen, "err", err)
			return
		}
		c.programAckedGen = c.programDesiredGen
		c.programPending = false
		if isEmptyForwardingGroupsProgram(c.programReq) {
			c.hasProgram = false
			c.programReq = nil
		}
	}
}

func (m *Manager) forwardingGroupsDispatch(req ControlRequest) (*ControlResponse, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	hook := m.controlRequestHook
	hasProc := m.proc != nil && m.proc.Process != nil
	controlSocket := m.cfg.ControlSocket
	m.mu.Unlock()

	if hook == nil && !hasProc {
		return nil, nil
	}
	if hook != nil {
		if err := hook(req, nil); err != nil {
			if strings.Contains(err.Error(), unknownVerbPrefix) {
				return nil, nil
			}
			return nil, err
		}
		return &ControlResponse{OK: true}, nil
	}
	resp, err := m.requestDetailedAtSocket(req, controlSocket)
	if err != nil {
		if strings.Contains(err.Error(), unknownVerbPrefix) {
			// Rolling upgrade against a pre-#19579 helper degrades cleanly.
			return nil, nil
		}
		return nil, err
	}
	return &resp, nil
}

// InstallForwardingGroups pushes the compiled forwarding groups and policies
// into the running userspace helper via `forwarding_groups_install` (#19579).
func (m *Manager) InstallForwardingGroups(spec forwarding.ProgramDataplaneSpec) error {
	payload := &ForwardingGroupsInstallRequest{
		Groups:   make([]ForwardingGroupWire, 0, len(spec.Groups)),
		Policies: make([]ForwardingPolicyWire, 0, len(spec.Policies)),
	}
	for _, g := range spec.Groups {
		gw := ForwardingGroupWire{
			Name:         g.Name,
			FallbackDrop: g.FallbackDrop,
			Gated:        g.Gated,
			Members:      make([]ForwardingGroupMemberWire, 0, len(g.Members)),
		}
		for _, mem := range g.Members {
			gw.Members = append(gw.Members, ForwardingGroupMemberWire{
				ID:        mem.ID,
				Name:      mem.Name,
				NextHop:   mem.NextHop,
				Interface: mem.Interface,
				Weight:    mem.Weight,
				Live:      mem.Live,
				Eligible:  mem.Eligible,
				EligTab:   mem.EligTab,
				EligBit:   mem.EligBit,
			})
		}
		payload.Groups = append(payload.Groups, gw)
	}
	for _, p := range spec.Policies {
		pw := ForwardingPolicyWire{
			Name:       p.Name,
			Interfaces: append([]string(nil), p.Interfaces...),
			Terms:      make([]ForwardingPolicyTermWire, 0, len(p.Terms)),
		}
		for _, t := range p.Terms {
			appIDs := append([]uint32(nil), t.AppIDs...)
			if len(appIDs) == 0 && len(t.Applications) > 0 {
				seen := make(map[uint32]struct{}, len(t.Applications))
				for _, appName := range t.Applications {
					if id, ok := appid.ResolveAppIDByName(nil, appName); ok && id != 0 {
						u := uint32(id)
						if _, dup := seen[u]; !dup {
							seen[u] = struct{}{}
							appIDs = append(appIDs, u)
						}
					}
				}
				if len(appIDs) == 0 {
					// Fail closed: preserve non-empty app constraint on wire (#19645).
					appIDs = []uint32{forwarding.UnmatchedAppIDSentinel}
				}
			}
			tw := ForwardingPolicyTermWire{
				Name:        t.Name,
				SrcPrefixes: append([]string(nil), t.SrcPrefixes...),
				DstPrefixes: append([]string(nil), t.DstPrefixes...),
				Protocols:   WireUint8List(append([]uint8(nil), t.Protocols...)),
				AppIDs:      appIDs,
				GroupIndex:  int32(t.GroupIndex),
			}
			for _, pr := range t.SrcPorts {
				tw.SrcPorts = append(tw.SrcPorts, formatPortRangeWire(pr))
			}
			for _, pr := range t.DstPorts {
				tw.DstPorts = append(tw.DstPorts, formatPortRangeWire(pr))
			}
			pw.Terms = append(pw.Terms, tw)
		}
		payload.Policies = append(payload.Policies, pw)
	}
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	isEmpty := isEmptyForwardingGroupsProgram(payload)
	if isEmpty && (m.fwdGroupsCache == nil || !m.fwdGroupsCache.hasProgram) {
		if !m.helperReadyForForwardingGroupsLocked() {
			return nil
		}
		_, err := m.forwardingGroupsDispatchLocked(ControlRequest{
			Type:                    "forwarding_groups_install",
			SuppressStatus:          true,
			ForwardingGroupsInstall: payload,
		})
		return err
	}
	c := m.ensureForwardingGroupsCacheLocked()
	c.hasProgram = true
	c.programReq = payload
	c.programDesiredGen++
	c.programPending = true
	if !m.helperReadyForForwardingGroupsLocked() {
		return nil
	}
	// Flush any pending eligibility debt before activating the program so a
	// direct InstallForwardingGroups never enables gated groups ahead of
	// unacknowledged BMP eligibility tables (#19652).
	if err := m.replayPendingForwardingGroupsEligLocked(); err != nil {
		return err
	}
	_, err := m.forwardingGroupsDispatchLocked(ControlRequest{
		Type:                    "forwarding_groups_install",
		SuppressStatus:          true,
		ForwardingGroupsInstall: payload,
	})
	if err != nil {
		return err
	}
	c.programAckedGen = c.programDesiredGen
	c.programPending = false
	if isEmpty {
		c.hasProgram = false
		c.programReq = nil
	}
	return nil
}

// UpdateForwardingGroupsElig pushes a routing table's BGP/BMP eligibility trie
// entries into the running userspace helper via `forwarding_groups_elig` (#19579).
func (m *Manager) UpdateForwardingGroupsElig(tableIdx uint8, state forwarding.EligState, raw []forwarding.EligPrefixEntry) error {
	entries := make([]ForwardingGroupEligEntryWire, 0, len(raw))
	for _, e := range raw {
		entries = append(entries, ForwardingGroupEligEntryWire{
			Prefix: e.Prefix.String(),
			Mask:   e.Mask,
		})
	}
	payload := &ForwardingGroupsEligRequest{
		TableID: tableIdx,
		State:   state.String(),
		Entries: entries,
	}
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.ensureForwardingGroupsCacheLocked()
	entry := c.elig[tableIdx]
	if entry == nil {
		entry = &forwardingGroupsEligCacheEntry{}
		c.elig[tableIdx] = entry
	}
	entry.req = payload
	entry.desiredGen++
	entry.pending = true
	if !m.helperReadyForForwardingGroupsLocked() {
		return nil
	}
	_, err := m.forwardingGroupsDispatchLocked(ControlRequest{
		Type:                 "forwarding_groups_elig",
		SuppressStatus:       true,
		ForwardingGroupsElig: payload,
	})
	if err != nil {
		return err
	}
	entry.ackedGen = entry.desiredGen
	entry.pending = false
	return nil
}

// ForwardingGroupsStats reads live dataplane counters from the running userspace
// helper via `forwarding_groups_stats` (#19579).
func (m *Manager) ForwardingGroupsStats() (*forwarding.DataplaneStatsOverlay, error) {
	resp, err := m.forwardingGroupsDispatch(ControlRequest{
		Type:           "forwarding_groups_stats",
		SuppressStatus: true,
	})
	if err != nil || resp == nil || resp.ForwardingGroupsStats == nil {
		return nil, err
	}
	st := resp.ForwardingGroupsStats
	ov := &forwarding.DataplaneStatsOverlay{
		Redecided:    st.Redecided,
		AppResteered: st.AppResteered,
		NoMember:     st.NoMemberDrops,
		Groups:       make(map[string]forwarding.GroupCounterOverlay, len(st.Groups)),
		Members:      make(map[uint16]forwarding.MemberCounterOverlay, len(st.Members)),
		Terms:        make(map[string]uint64, len(st.Terms)),
	}
	for _, g := range st.Groups {
		ov.Groups[g.Name] = forwarding.GroupCounterOverlay{
			Decisions: g.Hits,
			Fallbacks: g.Fallbacks,
			Drops:     g.Drops,
		}
	}
	for _, mem := range st.Members {
		ov.Members[mem.ID] = forwarding.MemberCounterOverlay{
			Packets: mem.Pkts,
			Bytes:   mem.Bytes,
		}
	}
	for _, term := range st.Terms {
		ov.Terms[term.Policy+"/"+term.Term] = term.Hits
	}
	return ov, nil
}
