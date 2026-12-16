package forwarding

// Observability snapshots and dataplane export specs for forwarding groups (#19579).

// MemberSnapshot is the observability view of one group member.
type MemberSnapshot struct {
	ID           uint16 `json:"id"`
	Name         string `json:"name"`
	NextHop      string `json:"next_hop,omitempty"`
	Interface    string `json:"interface,omitempty"`
	Weight       uint16 `json:"weight"`
	ConfigWeight uint16 `json:"config_weight"`
	Admin        string `json:"admin"`
	AdminReason  string `json:"admin_reason,omitempty"`
	Health       string `json:"health"`
	HealthReason string `json:"health_reason,omitempty"`
	State        string `json:"state"`
	SharePct     int    `json:"share_pct"`
	SharePct6    int    `json:"share_pct6"`
	Buckets      int    `json:"buckets"`
	Buckets6     int    `json:"buckets6"`
	Packets      uint64 `json:"packets"`
	Bytes        uint64 `json:"bytes"`
	EligBound    bool   `json:"elig_bound"`
	EligTarget   string `json:"elig_target,omitempty"`
	EligBinding  string `json:"elig_binding,omitempty"`
	Coverage     string `json:"coverage,omitempty"`
	Coverage6    string `json:"coverage6,omitempty"`
	EligState    string `json:"elig_state,omitempty"`
}

// GroupSnapshot is the observability view of one forwarding group.
type GroupSnapshot struct {
	Name              string           `json:"name"`
	Table             string           `json:"table"`
	Fallback          string           `json:"fallback"`
	BGPEligibility    bool             `json:"bgp_eligibility"`
	DegradedWeightPct uint8            `json:"degraded_weight_pct"`
	EligState         string           `json:"elig_state,omitempty"`
	Decisions         uint64           `json:"decisions"`
	Fallbacks         uint64           `json:"fallbacks"`
	Drops             uint64           `json:"drops"`
	Members           []MemberSnapshot `json:"members"`
}

// TermSnapshot is the observability view of one forwarding policy term.
type TermSnapshot struct {
	Policy string `json:"policy"`
	Term   string `json:"term"`
	Group  string `json:"group"`
	Hits   uint64 `json:"hits"`
}

// PolicySnapshot is the observability view of one forwarding policy.
type PolicySnapshot struct {
	Name       string         `json:"name"`
	Interfaces []string       `json:"interfaces,omitempty"`
	Terms      []TermSnapshot `json:"terms"`
}

// StateSnapshot is the full observability snapshot returned by REST, CLI, and Prometheus.
type StateSnapshot struct {
	Enabled      bool             `json:"enabled"`
	Groups       []GroupSnapshot  `json:"groups,omitempty"`
	Policies     []PolicySnapshot `json:"policies,omitempty"`
	Redecided    uint64           `json:"redecided"`
	AppResteered uint64           `json:"app_resteered"`
	NoMember     uint64           `json:"no_member"`
}

// Dataplane export specs pushed to userspace-dp via control RPC.
type MemberDataplaneSpec struct {
	ID        uint16
	Name      string
	NextHop   string
	Interface string
	Weight    uint16
	Live      bool
	Eligible  bool
	EligTab   uint8
	EligBit   uint32
}

type GroupDataplaneSpec struct {
	Name         string
	FallbackDrop bool
	Gated        bool
	EligTab      uint8
	Members      []MemberDataplaneSpec
}

type TermDataplaneSpec struct {
	Name         string
	SrcPrefixes  []string
	DstPrefixes  []string
	Protocols    []uint8
	SrcPorts     []PortRange
	DstPorts     []PortRange
	Applications []string
	AppIDs       []uint32
	GroupIndex   int // -1 for fib
}

type PolicyDataplaneSpec struct {
	Name       string
	Interfaces []string
	Terms      []TermDataplaneSpec
}

type ProgramDataplaneSpec struct {
	Groups   []GroupDataplaneSpec
	Policies []PolicyDataplaneSpec
}

// DataplaneSpec returns the current compiled program ready for RPC installation.
func (m *Manager) DataplaneSpec() ProgramDataplaneSpec {
	return buildProgramDataplaneSpec(m.program.Load())
}

// TableIndexOf returns the dataplane eligibility table index for a routing table.
func (m *Manager) TableIndexOf(table string) uint8 {
	if table == "" {
		table = DefaultTable
	}
	prog := m.program.Load()
	if prog == nil {
		return 0
	}
	return prog.TableIndex[table]
}

// EligibilitySnapshot returns the raw entries and state for a routing table.
func (m *Manager) EligibilitySnapshot(table string) (uint8, []EligPrefixEntry, EligState) {
	if table == "" {
		table = DefaultTable
	}
	m.mu.RLock()
	ev := m.eligViews[table]
	prog := m.program.Load()
	m.mu.RUnlock()
	tabIdx := uint8(0)
	if prog != nil {
		tabIdx = prog.TableIndex[table]
	}
	if ev == nil {
		return tabIdx, nil, EligOff
	}
	return tabIdx, ev.Table.Entries(), ev.State
}

func buildProgramDataplaneSpec(prog *compiledProgram) ProgramDataplaneSpec {
	if prog == nil {
		return ProgramDataplaneSpec{}
	}
	out := ProgramDataplaneSpec{
		Groups:   make([]GroupDataplaneSpec, 0, len(prog.Groups)),
		Policies: make([]PolicyDataplaneSpec, 0, len(prog.Policies)),
	}
	for gi := range prog.Groups {
		g := &prog.Groups[gi]
		gs := GroupDataplaneSpec{
			Name:         g.Name,
			FallbackDrop: g.FallbackDrop,
			Gated:        g.Gated,
			EligTab:      g.EligTabIdx,
			Members:      make([]MemberDataplaneSpec, 0, len(g.Members)),
		}
		for mi := range g.Members {
			cm := &g.Members[mi]
			nh := ""
			if cm.NextHop.IsValid() {
				nh = cm.NextHop.String()
			}
			gs.Members = append(gs.Members, MemberDataplaneSpec{
				ID:        cm.ID,
				Name:      cm.Name,
				NextHop:   nh,
				Interface: cm.Interface,
				Weight:    cm.EffWeight,
				Live:      cm.Live,
				Eligible:  cm.Eligible,
				EligTab:   cm.EligTabIdx,
				EligBit:   cm.EligBit,
			})
		}
		out.Groups = append(out.Groups, gs)
	}
	for pi := range prog.Policies {
		p := &prog.Policies[pi]
		ps := PolicyDataplaneSpec{
			Name:       p.Name,
			Interfaces: append([]string(nil), p.Interfaces...),
			Terms:      make([]TermDataplaneSpec, 0, len(p.Terms)),
		}
		for ti := range p.Terms {
			t := &p.Terms[ti]
			appIDs := append([]uint32(nil), t.AppIDs...)
			if t.Unmatched {
				appIDs = []uint32{UnmatchedAppIDSentinel}
			}
			ts := TermDataplaneSpec{
				Name:         t.Name,
				Protocols:    append([]uint8(nil), t.Protocols...),
				SrcPorts:     append([]PortRange(nil), t.SrcPorts...),
				DstPorts:     append([]PortRange(nil), t.DstPorts...),
				Applications: append([]string(nil), t.AppNames...),
				AppIDs:       appIDs,
				GroupIndex:   t.GroupIndex,
			}
			for _, pfx := range t.SrcPrefixes {
				ts.SrcPrefixes = append(ts.SrcPrefixes, pfx.String())
			}
			for _, pfx := range t.DstPrefixes {
				ts.DstPrefixes = append(ts.DstPrefixes, pfx.String())
			}
			ps.Terms = append(ps.Terms, ts)
		}
		out.Policies = append(out.Policies, ps)
	}
	return out
}

// MemberInterfaces returns the deduplicated list of configured egress member
// interface names directly from the lock-free compiled program snapshot without
// acquiring locks or issuing any dataplane RPC.
func (m *Manager) MemberInterfaces() []string {
	prog := m.program.Load()
	if prog == nil || len(prog.Groups) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for gi := range prog.Groups {
		for mi := range prog.Groups[gi].Members {
			iface := prog.Groups[gi].Members[mi].Interface
			if iface == "" {
				continue
			}
			if _, ok := seen[iface]; !ok {
				seen[iface] = struct{}{}
				out = append(out, iface)
			}
		}
	}
	return out
}

// State returns a complete observability snapshot, merging live dataplane
// counters when a dataplane stats reader is registered and forwarding groups
// or policies are configured.
func (m *Manager) State() StateSnapshot {
	prog := m.program.Load()
	if prog == nil {
		return StateSnapshot{}
	}

	enabled := len(prog.Groups) > 0 || len(prog.Policies) > 0

	var dpOverlay *DataplaneStatsOverlay
	if enabled {
		m.mu.RLock()
		dpStatsFn := m.dpStatsFn
		m.mu.RUnlock()
		if dpStatsFn != nil {
			dpOverlay = dpStatsFn()
		}
	}

	out := StateSnapshot{
		Enabled:      enabled,
		Redecided:    m.redecided.Load(),
		AppResteered: m.appSteer.Load(),
		NoMember:     m.noMember.Load(),
	}
	if dpOverlay != nil {
		out.Redecided += dpOverlay.Redecided
		out.AppResteered += dpOverlay.AppResteered
		out.NoMember += dpOverlay.NoMember
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	for gi := range prog.Groups {
		g := &prog.Groups[gi]
		fb := string(FallbackFIB)
		if g.FallbackDrop {
			fb = string(FallbackDrop)
		}
		ev := m.eligViews[g.Table]
		eligStateStr := ""
		if g.Gated {
			if ev != nil {
				eligStateStr = ev.State.String()
			} else {
				eligStateStr = EligPending.String()
			}
		}

		gs := GroupSnapshot{
			Name:              g.Name,
			Table:             g.Table,
			Fallback:          fb,
			BGPEligibility:    g.Gated,
			DegradedWeightPct: g.DegradedWeightPct,
			EligState:         eligStateStr,
		}
		if gc := m.groupCnt[g.Name]; gc != nil {
			gs.Decisions = gc.decisions.Load()
			gs.Fallbacks = gc.fallbacks.Load()
			gs.Drops = gc.drops.Load()
		}
		if dpOverlay != nil {
			if dg, ok := dpOverlay.Groups[g.Name]; ok {
				gs.Decisions += dg.Decisions
				gs.Fallbacks += dg.Fallbacks
				gs.Drops += dg.Drops
			}
		}

		counts4, total4 := memberShareCounts(g.Gated, g.Buckets4, g.Sel4, g.SelW4)
		counts6, total6 := memberShareCounts(g.Gated, g.Buckets6, g.Sel6, g.SelW6)

		for mi := range g.Members {
			cm := &g.Members[mi]
			ms := MemberSnapshot{
				ID:           cm.ID,
				Name:         cm.Name,
				Interface:    cm.Interface,
				Weight:       cm.EffWeight,
				ConfigWeight: cm.ConfigWeight,
				Admin:        cm.Admin.String(),
				AdminReason:  cm.AdminReason,
				Health:       cm.Health.String(),
				HealthReason: cm.HealthReason,
				State:        cm.State.String(),
				Buckets:      counts4[cm.ID],
				Buckets6:     counts6[cm.ID],
				EligBound:    cm.EligBound,
			}
			if cm.NextHop.IsValid() {
				ms.NextHop = cm.NextHop.String()
			}
			if total4 > 0 {
				ms.SharePct = (counts4[cm.ID] * 100) / total4
			}
			if total6 > 0 {
				ms.SharePct6 = (counts6[cm.ID] * 100) / total6
			}
			if mc := m.memberCnt[cm.ID]; mc != nil {
				ms.Packets = mc.packets.Load()
				ms.Bytes = mc.bytes.Load()
			}
			if dpOverlay != nil {
				if dm, ok := dpOverlay.Members[cm.ID]; ok {
					ms.Packets += dm.Packets
					ms.Bytes += dm.Bytes
				}
			}
			if cm.EligBound {
				ms.EligTarget = cm.EligTarget.String()
				if cm.EligExplicit {
					ms.EligBinding = "explicit"
				} else {
					ms.EligBinding = "inferred"
				}
				ms.EligState = eligStateStr
				var tab *EligTable
				if ev != nil {
					tab = ev.Table
				}
				ms.Coverage = tab.CoverageOf(cm.EligBit, false).String()
				ms.Coverage6 = tab.CoverageOf(cm.EligBit, true).String()
			}
			gs.Members = append(gs.Members, ms)
		}
		out.Groups = append(out.Groups, gs)
	}

	for pi := range prog.Policies {
		p := &prog.Policies[pi]
		ps := PolicySnapshot{
			Name:       p.Name,
			Interfaces: append([]string(nil), p.Interfaces...),
		}
		for _, t := range p.Terms {
			ts := TermSnapshot{
				Policy: p.Name,
				Term:   t.Name,
				Group:  t.GroupName,
			}
			if ts.Group == "" {
				ts.Group = "fib"
			}
			if tc := m.termCnt[p.Name+"/"+t.Name]; tc != nil {
				ts.Hits = tc.hits.Load()
			}
			ps.Terms = append(ps.Terms, ts)
		}
		out.Policies = append(out.Policies, ps)
	}

	return out
}

func memberShareCounts(gated bool, buckets, sel, selW []uint16) (map[uint16]int, int) {
	counts := make(map[uint16]int)
	total := 0
	if gated {
		for i, id := range sel {
			w := 1
			if i < len(selW) && selW[i] > 0 {
				w = int(selW[i])
			}
			counts[id] += w
			total += w
		}
		return counts, total
	}
	for _, id := range buckets {
		counts[id]++
		total++
	}
	return counts, total
}
