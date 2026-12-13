package mgmtview

import (
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/routing"
)

// FetchLiveMPLSStatus queries the active userspace dataplane backend (if any)
// for its current live MPLS LFIB status and counters.
func FetchLiveMPLSStatus(dp any) *dpuserspace.MplsStatusSnapshot {
	if dp == nil {
		return nil
	}
	provider, ok := Probe(dp).(interface {
		Status() (dpuserspace.ProcessStatus, error)
	})
	if !ok {
		return nil
	}
	st, err := provider.Status()
	if err != nil {
		return nil
	}
	return st.MPLS
}

// MPLSDisplayFromStatus projects a live `MplsStatusSnapshot` into CLI/gRPC
// display rows and an aggregate counters summary.
func MPLSDisplayFromStatus(live *dpuserspace.MplsStatusSnapshot) ([]routing.MPLSLabelRow, *routing.MPLSCountersSummary) {
	if live == nil {
		return nil, nil
	}
	rows := make([]routing.MPLSLabelRow, 0, len(live.Labels))
	for _, r := range live.Labels {
		rows = append(rows, routing.MPLSLabelRow{
			InLabel:   r.InLabel,
			Action:    r.Action,
			OutLabels: append([]uint32(nil), r.OutLabels...),
			NextHops:  append([]string(nil), r.NextHops...),
			Payload:   r.Payload,
			Table:     r.Table,
			TTLMode:   r.TTLMode,
			Source:    r.Source,
			Packets:   r.Packets,
			Bytes:     r.Bytes,
		})
	}
	summary := &routing.MPLSCountersSummary{
		SwitchedPackets:   live.SwitchedPackets,
		SwitchedBytes:     live.SwitchedBytes,
		ImposedPackets:    live.ImposedPackets,
		ImposedBytes:      live.ImposedBytes,
		DisposedV4Packets: live.DisposedV4Packets,
		DisposedV6Packets: live.DisposedV6Packets,
		DisposedBytes:     live.DisposedBytes,
		DropsTotal: live.TTLExpiredDrops + live.UnknownLabelDrops + live.MalformedDrops +
			live.StackDepthDrops + live.ReservedLabelDrops + live.DisabledIfaceDrops +
			live.MTUExceededDrops + live.UnresolvedNexthopDrops + live.MulticastDrops +
			live.HAStandbyDrops,
	}
	return rows, summary
}
