package monitoriface

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/vishvananda/netlink"
)

// UserspaceSummaryIndex holds per-interface compact userspace traffic sums
// built in a single linear pass over ProcessStatus.Bindings (#20875). Summary
// polls use this index instead of calling AggregateUserspaceSnapshot per row
// (which otherwise scans every binding once per interface, O(I*B), and builds
// single-view diagnostic slices that summary rendering never uses).
type UserspaceSummaryIndex struct {
	helperEnabled      bool
	forwardingArmed    bool
	neighborGeneration uint64
	lastSnapshotGen    uint64
	byInterface        map[string]*UserspaceSnapshot
	bindingsVisited    int
}

// BuildUserspaceSummaryIndex indexes status.Bindings by kernel interface name
// in one traversal (#20875).
func BuildUserspaceSummaryIndex(status dpuserspace.ProcessStatus) *UserspaceSummaryIndex {
	idx := &UserspaceSummaryIndex{
		helperEnabled:      status.Enabled,
		forwardingArmed:    status.ForwardingArmed,
		neighborGeneration: status.NeighborGeneration,
		lastSnapshotGen:    status.LastSnapshotGeneration,
		byInterface:        make(map[string]*UserspaceSnapshot),
	}
	for _, binding := range status.Bindings {
		idx.bindingsVisited++
		snap := idx.byInterface[binding.Interface]
		if snap == nil {
			snap = &UserspaceSnapshot{
				HelperEnabled:      idx.helperEnabled,
				ForwardingArmed:    idx.forwardingArmed,
				NeighborGeneration: idx.neighborGeneration,
				LastSnapshotGen:    idx.lastSnapshotGen,
			}
			idx.byInterface[binding.Interface] = snap
		}
		snap.Bindings++
		if binding.Ready {
			snap.ReadyBindings++
		}
		if binding.Bound {
			snap.BoundBindings++
		}
		if binding.XSKRegistered {
			snap.XSKRegistered++
		}
		if binding.ZeroCopy {
			snap.ZeroCopyBindings++
		}
		snap.RxPackets += binding.RXPackets
		snap.RxBytes += binding.RXBytes
		snap.TxPackets += binding.TXPackets
		snap.TxBytes += binding.TXBytes
	}
	return idx
}

// Lookup returns the compact UserspaceSnapshot for kernelName in O(1) time.
func (idx *UserspaceSummaryIndex) Lookup(kernelName string) *UserspaceSnapshot {
	if idx == nil {
		return nil
	}
	if snap, ok := idx.byInterface[kernelName]; ok {
		cp := *snap
		return &cp
	}
	return &UserspaceSnapshot{
		HelperEnabled:      idx.helperEnabled,
		ForwardingArmed:    idx.forwardingArmed,
		NeighborGeneration: idx.neighborGeneration,
		LastSnapshotGen:    idx.lastSnapshotGen,
		StatusNote:         fmt.Sprintf("no userspace bindings or exceptions matched %s", kernelName),
	}
}

func readSnapshotWithUserspace(counterReader CounterReader, kernelName string, userspace *UserspaceSnapshot) (Snapshot, error) {
	iface, err := net.InterfaceByName(kernelName)
	if err != nil {
		return Snapshot{}, fmt.Errorf("interface %s: %w", kernelName, err)
	}
	snap := Snapshot{
		Timestamp:  time.Now(),
		KernelName: kernelName,
		Userspace:  userspace,
	}

	dpReadOK := false
	if counterReader != nil && counterReader.IsLoaded() {
		if ctrs, err := counterReader.ReadInterfaceCounters(iface.Index); err == nil {
			dpReadOK = true
			snap.RxBytes = ctrs.RxBytes
			snap.TxBytes = ctrs.TxBytes
			snap.RxPkts = ctrs.RxPackets
			snap.TxPkts = ctrs.TxPackets
		} else if !errors.Is(err, ErrInterfaceCountersNotApplicable) {
			// #7422 row 10: without this the fields stay 0 and render as a
			// genuinely idle interface.
			// #19373/#19503: ErrInterfaceCountersNotApplicable marks a
			// design-unbound kernel-path netdev or logical child, where kernel
			// link statistics below are authoritative rather than a read error.
			snap.DataplaneCountersNote = err.Error()
		}
	}

	if dpReadOK && counterReaderIncludesUserspace(counterReader, snap.Userspace) {
		snap.DataplaneCountersIncludeUserspace = true
	}

	link, err := netlink.LinkByName(kernelName)
	if err != nil {
		// #7422 row 10: a failed link lookup left every error/drop counter at
		// zero, which reads as a healthy interface rather than an unread one.
		snap.KernelStatsNote = err.Error()
	}
	if err == nil {
		if stats := link.Attrs().Statistics; stats != nil {
			snap.RxErrors = stats.RxErrors
			snap.TxErrors = stats.TxErrors
			snap.RxDrops = stats.RxDropped
			snap.TxDrops = stats.TxDropped
			snap.RxFrame = stats.RxFrameErrors
			snap.TxCarrier = stats.TxCarrierErrors
			snap.Collisions = stats.Collisions
			if !snap.DataplaneCountersIncludeUserspace && snap.RxBytes == 0 && snap.TxBytes == 0 {
				snap.RxBytes = stats.RxBytes
				snap.TxBytes = stats.TxBytes
				snap.RxPkts = stats.RxPackets
				snap.TxPkts = stats.TxPackets
			}
		} else {
			// The link resolved but carries no statistics block. Distinct from
			// a failed lookup and equally invisible in the rendered zeros.
			snap.KernelStatsNote = "link carries no statistics"
		}
	}

	return snap, nil
}

// ReadSummarySnapshot reads one interface snapshot using a prebuilt per-poll
// UserspaceSummaryIndex so summary ticks do not rescan ProcessStatus.Bindings
// per interface (#20875).
func ReadSummarySnapshot(counterReader CounterReader, index *UserspaceSummaryIndex, statusErr error, kernelName string) (Snapshot, error) {
	var userspace *UserspaceSnapshot
	switch {
	case statusErr != nil:
		userspace = &UserspaceSnapshot{StatusNote: statusErr.Error()}
	case index != nil:
		userspace = index.Lookup(kernelName)
	}
	return readSnapshotWithUserspace(counterReader, kernelName, userspace)
}

// ReadSummarySnapshots reads all summary interfaces for a single poll tick,
// invoking statusReader at most once and building one UserspaceSummaryIndex so
// bindings are traversed once per poll regardless of interface count (#20875).
func ReadSummarySnapshots(counterReader CounterReader, statusReader StatusReader, names []string, kernelNames map[string]string) map[string]*Snapshot {
	var (
		index     *UserspaceSummaryIndex
		statusErr error
	)
	if statusReader != nil && len(names) > 0 {
		status, err := statusReader()
		if err != nil {
			statusErr = err
		} else {
			index = BuildUserspaceSummaryIndex(status)
		}
	}
	snaps := make(map[string]*Snapshot, len(names))
	for _, name := range names {
		snap, err := ReadSummarySnapshot(counterReader, index, statusErr, kernelNames[name])
		if err != nil {
			continue
		}
		snapCopy := snap
		snaps[name] = &snapCopy
	}
	return snaps
}

func summaryRowDeltas(curr, prev *Snapshot) trafficDeltas {
	if curr == nil {
		return trafficDeltas{}
	}
	if prev == nil {
		if curr.DataplaneCountersNote != "" {
			return trafficDeltas{
				rxPktsReset:  true,
				txPktsReset:  true,
				rxBytesReset: true,
				txBytesReset: true,
			}
		}
		return trafficDeltas{}
	}
	return snapshotTrafficDeltas(curr, prev)
}

func writeSummaryDataplaneNote(w io.Writer, names []string, snaps, prevSnaps map[string]*Snapshot) {
	var affected []string
	for _, name := range names {
		snap := snaps[name]
		prev := prevSnaps[name]
		if (snap != nil && snap.DataplaneCountersNote != "") || (prev != nil && prev.DataplaneCountersNote != "") {
			affected = append(affected, name)
		}
	}
	if len(affected) == 0 {
		return
	}
	fmt.Fprintf(w, "\n  Note: dataplane counters unavailable for %s (rendered as n/a; NOT a zero-traffic measurement)\n",
		strings.Join(affected, ", "))
}
