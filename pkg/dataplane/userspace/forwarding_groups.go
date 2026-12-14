package userspace

// Control-socket wire shapes and Manager RPC methods for intent-based weighted
// forwarding groups and BGP/BMP eligibility sync (#19579).

import (
	"fmt"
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

func formatPortRangeWire(r forwarding.PortRange) string {
	if r.Max == 0 || r.Max == r.Min {
		return fmt.Sprintf("%d", r.Min)
	}
	return fmt.Sprintf("%d-%d", r.Min, r.Max)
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
	_, err := m.forwardingGroupsDispatch(ControlRequest{
		Type:                    "forwarding_groups_install",
		SuppressStatus:          true,
		ForwardingGroupsInstall: payload,
	})
	return err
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
	_, err := m.forwardingGroupsDispatch(ControlRequest{
		Type:           "forwarding_groups_elig",
		SuppressStatus: true,
		ForwardingGroupsElig: &ForwardingGroupsEligRequest{
			TableID: tableIdx,
			State:   state.String(),
			Entries: entries,
		},
	})
	return err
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
	return ov, nil
}
