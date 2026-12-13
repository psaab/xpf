package api

import (
	"net/http"
	"sort"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// MPLSLabelInfo represents one LFIB entry and its live counters on GET /api/v1/state/mpls.
type MPLSLabelInfo struct {
	InLabel   uint32   `json:"in_label"`
	Action    string   `json:"action"`
	OutLabels []uint32 `json:"out_labels,omitempty"`
	NextHops  []string `json:"next_hops,omitempty"`
	Payload   string   `json:"payload,omitempty"`
	Table     string   `json:"table,omitempty"`
	TableID   uint32   `json:"table_id,omitempty"`
	TTLMode   string   `json:"ttl_mode,omitempty"`
	Source    string   `json:"source,omitempty"`
	Packets   uint64   `json:"packets"`
	Bytes     uint64   `json:"bytes"`
}

// MPLSLSPInfo summarizes a configured static LSP on GET /api/v1/state/mpls.
type MPLSLSPInfo struct {
	Name      string   `json:"name"`
	To        string   `json:"to,omitempty"`
	NextHop   string   `json:"next_hop,omitempty"`
	Interface string   `json:"interface,omitempty"`
	OutLabels []uint32 `json:"out_labels,omitempty"`
	TTLMode   string   `json:"ttl_mode,omitempty"`
}

// MPLSDropCounters reports per-reason MPLS dataplane drops.
type MPLSDropCounters struct {
	TTLExpired        uint64 `json:"ttl_expired"`
	UnknownLabel      uint64 `json:"unknown_label"`
	Malformed         uint64 `json:"malformed"`
	StackDepth        uint64 `json:"stack_depth"`
	ReservedLabel     uint64 `json:"reserved_label"`
	DisabledInterface uint64 `json:"disabled_interface"`
	MTUExceeded       uint64 `json:"mtu_exceeded"`
	UnresolvedNexthop uint64 `json:"unresolved_nexthop"`
	Multicast         uint64 `json:"multicast"`
	HAStandby         uint64 `json:"ha_standby"`
}

// MPLSStateResponse is the response body for GET /api/v1/state/mpls.
type MPLSStateResponse struct {
	Enabled           bool             `json:"enabled"`
	Interfaces        []string         `json:"interfaces"`
	Labels            []MPLSLabelInfo  `json:"labels"`
	LSPs              []MPLSLSPInfo    `json:"lsps,omitempty"`
	SwitchedPackets   uint64           `json:"switched_packets"`
	SwitchedBytes     uint64           `json:"switched_bytes"`
	ImposedPackets    uint64           `json:"imposed_packets"`
	ImposedBytes      uint64           `json:"imposed_bytes"`
	DisposedV4Packets uint64           `json:"disposed_v4_packets"`
	DisposedV6Packets uint64           `json:"disposed_v6_packets"`
	DisposedBytes     uint64           `json:"disposed_bytes"`
	Drops             MPLSDropCounters `json:"drops"`
}

func gatherMPLSState(cfg *config.Config, status *dpuserspace.ProcessStatus) MPLSStateResponse {
	resp := MPLSStateResponse{
		Interfaces: []string{},
		Labels:     []MPLSLabelInfo{},
	}
	ifaceSet := make(map[string]struct{})
	labelMap := make(map[uint32]MPLSLabelInfo)

	mergeConfiguredMPLSState(cfg, &resp, ifaceSet, labelMap)
	mergeLiveMPLSState(status, &resp, ifaceSet, labelMap)

	if len(ifaceSet) > 0 || len(labelMap) > 0 || len(resp.LSPs) > 0 {
		resp.Enabled = true
	}
	for name := range ifaceSet {
		resp.Interfaces = append(resp.Interfaces, name)
	}
	sort.Strings(resp.Interfaces)

	for _, info := range labelMap {
		resp.Labels = append(resp.Labels, info)
	}
	sort.Slice(resp.Labels, func(i, j int) bool {
		return resp.Labels[i].InLabel < resp.Labels[j].InLabel
	})
	return resp
}

func mergeConfiguredMPLSState(
	cfg *config.Config,
	resp *MPLSStateResponse,
	ifaceSet map[string]struct{},
	labelMap map[uint32]MPLSLabelInfo,
) {
	if cfg == nil || cfg.Protocols.MPLS == nil {
		return
	}
	for _, iface := range cfg.Protocols.MPLS.Interfaces {
		if iface != "" {
			ifaceSet[iface] = struct{}{}
		}
	}
	for _, lr := range cfg.Protocols.MPLS.LabelRoutes {
		if lr == nil {
			continue
		}
		src := lr.Source
		if src == "" {
			src = "static"
		}
		labelMap[lr.InLabel] = MPLSLabelInfo{
			InLabel:   lr.InLabel,
			Action:    lr.Action,
			OutLabels: append([]uint32(nil), lr.OutLabels...),
			NextHops:  append([]string(nil), lr.NextHops...),
			Payload:   lr.Payload,
			Table:     lr.Table,
			TTLMode:   lr.TTLMode,
			Source:    src,
		}
	}
	for _, lsp := range cfg.Protocols.MPLS.LSPs {
		if lsp == nil {
			continue
		}
		resp.LSPs = append(resp.LSPs, MPLSLSPInfo{
			Name:      lsp.Name,
			To:        lsp.To,
			NextHop:   lsp.NextHop,
			Interface: lsp.Interface,
			OutLabels: append([]uint32(nil), lsp.OutLabels...),
			TTLMode:   lsp.TTLMode,
		})
	}
}

func mergeLiveMPLSState(
	status *dpuserspace.ProcessStatus,
	resp *MPLSStateResponse,
	ifaceSet map[string]struct{},
	labelMap map[uint32]MPLSLabelInfo,
) {
	if status == nil || status.MPLS == nil {
		return
	}
	ms := status.MPLS
	resp.Enabled = resp.Enabled || ms.Enabled
	for _, iface := range ms.Interfaces {
		if iface != "" {
			ifaceSet[iface] = struct{}{}
		}
	}
	for _, row := range ms.Labels {
		labelMap[row.InLabel] = MPLSLabelInfo{
			InLabel:   row.InLabel,
			Action:    row.Action,
			OutLabels: append([]uint32(nil), row.OutLabels...),
			NextHops:  append([]string(nil), row.NextHops...),
			Payload:   row.Payload,
			Table:     row.Table,
			TableID:   row.TableID,
			TTLMode:   row.TTLMode,
			Source:    row.Source,
			Packets:   row.Packets,
			Bytes:     row.Bytes,
		}
	}
	resp.SwitchedPackets = ms.SwitchedPackets
	resp.SwitchedBytes = ms.SwitchedBytes
	resp.ImposedPackets = ms.ImposedPackets
	resp.ImposedBytes = ms.ImposedBytes
	resp.DisposedV4Packets = ms.DisposedV4Packets
	resp.DisposedV6Packets = ms.DisposedV6Packets
	resp.DisposedBytes = ms.DisposedBytes
	resp.Drops = MPLSDropCounters{
		TTLExpired:        ms.TTLExpiredDrops,
		UnknownLabel:      ms.UnknownLabelDrops,
		Malformed:         ms.MalformedDrops,
		StackDepth:        ms.StackDepthDrops,
		ReservedLabel:     ms.ReservedLabelDrops,
		DisabledInterface: ms.DisabledIfaceDrops,
		MTUExceeded:       ms.MTUExceededDrops,
		UnresolvedNexthop: ms.UnresolvedNexthopDrops,
		Multicast:         ms.MulticastDrops,
		HAStandby:         ms.HAStandbyDrops,
	}
}

// GET /api/v1/state/mpls — MPLS enablement, interfaces, LFIB label table, LSPs, and counters.
func (s *Server) stateMPLSHandler(w http.ResponseWriter, _ *http.Request) {
	var cfg *config.Config
	if s.store != nil {
		cfg = s.store.ActiveConfig()
	}
	status := fetchUserspaceStatus(s.dp)
	writeOK(w, gatherMPLSState(cfg, status))
}
