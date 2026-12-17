package userspace

// Counter bridging for the userspace dataplane: aggregates the helper's
// per-binding counters from a status poll and pushes the deltas into the BPF
// global-counter / NAT-rule / per-zone offset maps the CLI, gRPC, REST and
// Prometheus read surfaces already consume.

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/psaab/xpf/pkg/dataplane"
)

// ErrInterfaceCountersNotApplicable aliases dataplane.ErrInterfaceCountersNotApplicable
// so operator packages that already depend on pkg/dataplane/userspace
// (such as pkg/monitoriface) can classify design-unbound kernel-path and
// logical-child interface counter reads via errors.Is without adding a
// direct import of root pkg/dataplane (#19373).
var ErrInterfaceCountersNotApplicable = dataplane.ErrInterfaceCountersNotApplicable

type userspaceCounterSnapshot struct {
	rxPackets         uint64
	txPackets         uint64
	forwardPackets    uint64
	sessionCreates    uint64
	sessionExpires    uint64
	policyDenied      uint64
	hostInboundDenied uint64
	unknownVLANDrops  uint64
	dstMACDrops       uint64
	screenDrops       uint64
	// #3343: per-screen-reason drop tallies, indexed by the
	// dataplane.ScreenReasonCounters ordinal. Summed across bindings and pushed
	// into each reason's GlobalCtrScreen* counter so the per-reason
	// screen-statistics surfaces are no longer stuck at 0.
	screenReasonDrops          [dataplane.ScreenReasonDropCount]uint64
	synCookieSent              uint64
	synCookieValid             uint64
	synCookieInvalid           uint64
	synCookieActiveBudgetDrops uint64
	synCookieBypass            uint64
	snatPackets                uint64
	dnatPackets                uint64
	nat64Translations          uint64
	// #4477: source-NAT allocation failures, summed across bindings. Pushed
	// into dataplane.GlobalCtrNATAllocFail; also a term of the aggregate
	// "Packets dropped" total pushed into dataplane.GlobalCtrDrops.
	natAllocFail uint64
	// #13274 (D1-02): binding-derived global counter totals.
	flowCacheHits   uint64
	flowCacheMisses uint64
	localDelivery   uint64
	fabricFwdDrops  uint64
}

// totalDrops (#4477) is the aggregate "Packets dropped" figure surfaced by
// GlobalCtrDrops. It sums the firewall's ENFORCEMENT drops — policy denies,
// screen/IDS drops, host-inbound admission denies, unknown-VLAN rejects,
// destination-MAC rejects, and source-NAT allocation failures. These are
// exactly the six breakdown lines rendered beneath "Packets dropped" in
// `show security flow statistics`, so the aggregate equals the sum of its parts
// (a total-with-breakdown, not a double count into any single reason's own
// index). Before #4477 GlobalCtrDrops
// was never written and printed a false, always-0 value.
//
// #4508: this is ENFORCEMENT drops only, NOT the literal total of every packet
// the dataplane discards. Deliberately EXCLUDED (counted elsewhere or not
// folded here), so "Packets dropped" UNDERCOUNTS total discards:
//   - no-route / missing-neighbor drops — bumped as route_miss_packets /
//     neighbor_miss_packets and surfaced separately as "Route misses:" in the
//     helper status (see pkg/dataplane/userspace/format/status.go);
//   - fabric-forwarding drops (dataplane.GlobalCtrFabricFwdDrop, idx 32);
//   - VLAN-push failures (dataplane.GlobalCtrVlanPushFail, idx 40);
//   - UMEM slice drops, which have no GlobalCtrDrops contribution;
//   - NAT64 fail-closed drops (distinct from source-NAT alloc failure).
//
// If a true total is ever wanted, extend this sum to include those indices —
// but keep the display label verbatim for vSRX parity. Doc: the "Packets
// dropped" scope caveat in docs/junos-cli-reference.md.
func (s userspaceCounterSnapshot) totalDrops() uint64 {
	return s.policyDenied + s.screenDrops + s.hostInboundDenied +
		s.unknownVLANDrops + s.dstMACDrops + s.natAllocFail
}

// sumBindingCounters aggregates counters across all bindings in a status response.
func sumBindingCounters(status *ProcessStatus) userspaceCounterSnapshot {
	var s userspaceCounterSnapshot
	for i := range status.Bindings {
		b := &status.Bindings[i]
		s.rxPackets += b.RXPackets
		s.txPackets += b.TXPackets
		s.forwardPackets += b.ForwardCandidatePkts
		s.sessionCreates += b.SessionCreates
		s.sessionExpires += b.SessionExpires
		s.policyDenied += b.PolicyDeniedPackets
		s.hostInboundDenied += b.HostInboundDeniedPackets
		s.unknownVLANDrops += b.UnknownVLANDropped
		s.dstMACDrops += b.DstMACDropped
		s.screenDrops += b.ScreenDrops
		// #3343: sum each per-reason ordinal. The Rust helper always sends a
		// fixed-length array, but guard the length so a short/old wire payload
		// (or an over-length future one) cannot panic the status poll.
		for i := 0; i < len(b.ScreenReasonDrops) && i < dataplane.ScreenReasonDropCount; i++ {
			s.screenReasonDrops[i] += b.ScreenReasonDrops[i]
		}
		s.synCookieSent += b.SYNCookieSynAckSent
		s.synCookieValid += b.SYNCookieAckValid
		s.synCookieInvalid += b.SYNCookieAckInvalid
		s.synCookieActiveBudgetDrops += b.SYNCookieActiveBudgetDrops
		s.synCookieBypass += b.SYNCookieBypass
		s.snatPackets += b.SNATPackets
		s.dnatPackets += b.DNATPackets
		s.nat64Translations += b.Nat64Translations
		s.natAllocFail += b.NatAllocFail
		s.flowCacheHits += b.FlowCacheHits
		s.flowCacheMisses += b.FlowCacheMisses
		s.localDelivery += b.LocalDeliveryPackets
		s.fabricFwdDrops += b.FabricRedirectUnsendableDrops
	}
	return s
}

// childBindingRow returns a copy of the retained snapshot row for ifindex
// when that row is a logical child of a different physical netdev
// (ParentIfindex > 0 and != ifindex), or nil when no such row exists.
// Unit-0 rows that collapse onto the parent netdev (ParentIfindex ==
// Ifindex) are not children: they share the parent's kernel ifindex and
// are served by the direct binding.
//
// #16646: this identifies a child row whose traffic is carried only by a
// parent binding; ReadInterfaceCounters must not return the parent
// aggregate as the child's own counters.
func (m *Manager) childBindingRow(ifindex int) *InterfaceSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastSnapshot == nil {
		return nil
	}
	for i := range m.lastSnapshot.Interfaces {
		row := &m.lastSnapshot.Interfaces[i]
		if row.Ifindex == ifindex && row.ParentIfindex > 0 && row.ParentIfindex != ifindex {
			cp := *row
			return &cp
		}
	}
	return nil
}

// BindingIfindexScope is an immutable lock-free snapshot of the physical
// netdev ifindexes bound (or planned to be bound) to userspace AF_XDP and the
// snapshot-recorded logical child -> parent ifindex mapping (#19458). Callers
// must treat the returned maps as read-only.
type BindingIfindexScope struct {
	BoundParents         map[int]struct{}
	ChildParentByIfindex map[int]int
}

// snapshotExpectedBindingIfindexes returns the set of physical netdev
// ifindexes for which snap plans an AF_XDP binding, mirroring the Rust
// planner (replan_queues) and Go's buildUserspaceIngressIfindexes /
// UserspaceBoundLinuxInterfaces allowlist.
//
// Logical children (ParentIfindex > 0 && ParentIfindex != Ifindex) are
// classified earlier by childBindingRow: their AF_XDP bind target is their
// physical parent, never their own ifindex.
func snapshotExpectedBindingIfindexes(snap *ConfigSnapshot) map[int]struct{} {
	if snap == nil {
		return nil
	}
	refused := buildUserspaceRefusedNetdevs(snap)
	var out map[int]struct{}
	add := func(idx int) {
		if idx <= 0 {
			return
		}
		if out == nil {
			out = make(map[int]struct{})
		}
		out[idx] = struct{}{}
	}
	for i := range snap.Interfaces {
		iface := snap.Interfaces[i]
		if iface.Zone == "" || userspaceSkipsIngressInterface(iface) {
			continue
		}
		// Distinct VLAN child: AF_XDP binds the parent physical netdev (#2917).
		if iface.VLANID != 0 && ((iface.ParentLinuxName != "" && iface.ParentLinuxName != iface.LinuxName) ||
			(iface.ParentIfindex > 0 && iface.ParentIfindex != iface.Ifindex)) {
			if refused.refusesNetdev(iface.ParentLinuxName, iface.ParentIfindex) {
				continue
			}
			target := iface.ParentIfindex
			if target <= 0 && !iface.LogicalOnly {
				target = iface.Ifindex
			}
			add(target)
			continue
		}
		if refused.refusesNetdev(iface.LinuxName, iface.Ifindex) {
			continue
		}
		if !iface.LogicalOnly {
			add(iface.Ifindex)
		}
	}
	for i := range snap.Fabrics {
		fab := snap.Fabrics[i]
		if fab.ParentIfindex <= 0 || fab.ParentLinuxName == "" {
			continue
		}
		if refused.refusesNetdev(fab.ParentLinuxName, fab.ParentIfindex) {
			continue
		}
		add(fab.ParentIfindex)
	}
	return out
}

// snapshotExpectsBindingForIfindex reports whether snap plans an AF_XDP
// binding whose BindingStatus.Ifindex equals ifindex.
func snapshotExpectsBindingForIfindex(snap *ConfigSnapshot, ifindex int) bool {
	if snap == nil || ifindex <= 0 {
		return false
	}
	_, ok := snapshotExpectedBindingIfindexes(snap)[ifindex]
	return ok
}

func buildBindingIfindexScope(snap *ConfigSnapshot) *BindingIfindexScope {
	if snap == nil {
		return nil
	}
	parents := snapshotExpectedBindingIfindexes(snap)
	var children map[int]int
	addChild := func(childIdx, parentIdx int) {
		if childIdx <= 0 || parentIdx <= 0 || childIdx == parentIdx {
			return
		}
		if children == nil {
			children = make(map[int]int)
		}
		children[childIdx] = parentIdx
	}
	for i := range snap.Interfaces {
		row := &snap.Interfaces[i]
		if !row.LogicalOnly && row.Ifindex > 0 && row.ParentIfindex > 0 && row.ParentIfindex != row.Ifindex {
			addChild(row.Ifindex, row.ParentIfindex)
		}
	}
	for i := range snap.Fabrics {
		fab := &snap.Fabrics[i]
		if fab.OverlayIfindex > 0 && fab.ParentIfindex > 0 && fab.OverlayIfindex != fab.ParentIfindex {
			addChild(fab.OverlayIfindex, fab.ParentIfindex)
		}
	}
	if len(parents) == 0 && len(children) == 0 {
		return nil
	}
	return &BindingIfindexScope{
		BoundParents:         parents,
		ChildParentByIfindex: children,
	}
}

// publishBindingIfindexViewLocked atomically publishes the immutable AF_XDP
// parent/child ifindex view derived from m.lastSnapshot and clears any prior
// Close/Teardown latch. Caller holds m.mu.
func (m *Manager) publishBindingIfindexViewLocked() {
	if m == nil {
		return
	}
	m.bindingViewCleared = false
	m.bindingIfindexView.Store(buildBindingIfindexScope(m.lastSnapshot))
}

// publishBindingIfindexViewIfActiveLocked refreshes bindingIfindexView from
// m.lastSnapshot only while the manager is not latched cleared by Close or
// Teardown, preventing retained-only folds (m.proc == nil) from resurrecting
// torn-down AF_XDP bindings (#19458). Caller holds m.mu.
func (m *Manager) publishBindingIfindexViewIfActiveLocked() {
	if m == nil || m.bindingViewCleared {
		return
	}
	m.bindingIfindexView.Store(buildBindingIfindexScope(m.lastSnapshot))
}

// clearBindingIfindexViewLocked clears bindingIfindexView and latches it off
// across Close/Teardown until a live apply/publish re-arms it. Caller holds m.mu.
func (m *Manager) clearBindingIfindexViewLocked() {
	if m == nil {
		return
	}
	m.bindingViewCleared = true
	m.bindingIfindexView.Store(nil)
}

// BindingIfindexScope returns the current lock-free view of userspace
// AF_XDP-bound physical parent ifindexes (union of the retained ConfigSnapshot
// plan and live cached helper BindingStatus entries) plus snapshot-recorded
// logical child -> parent ifindex mappings (#19458). Callers must treat the
// returned maps as read-only.
func (m *Manager) BindingIfindexScope() BindingIfindexScope {
	if m == nil {
		return BindingIfindexScope{}
	}
	snapView := m.bindingIfindexView.Load()
	statusView := m.helperStatusView.Load()

	var out BindingIfindexScope
	if snapView != nil {
		out.ChildParentByIfindex = snapView.ChildParentByIfindex
		if len(snapView.BoundParents) > 0 {
			out.BoundParents = snapView.BoundParents
		}
	}
	if statusView != nil && len(statusView.Bindings) > 0 {
		copied := false
		for i := range statusView.Bindings {
			idx := statusView.Bindings[i].Ifindex
			if idx <= 0 {
				continue
			}
			if _, ok := out.BoundParents[idx]; ok {
				continue
			}
			if !copied {
				merged := make(map[int]struct{}, len(out.BoundParents)+len(statusView.Bindings))
				for k := range out.BoundParents {
					merged[k] = struct{}{}
				}
				out.BoundParents = merged
				copied = true
			}
			out.BoundParents[idx] = struct{}{}
		}
	}
	return out
}

// unboundIfindexBindingExpectation reports whether m has a retained config
// snapshot and, if so, whether that snapshot expects an AF_XDP binding for
// ifindex.
func (m *Manager) unboundIfindexBindingExpectation(ifindex int) (hasSnapshot bool, expectedBinding bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastSnapshot == nil {
		return false, false
	}
	return true, snapshotExpectsBindingForIfindex(m.lastSnapshot, ifindex)
}

// ReadInterfaceCounters returns the helper's per-interface traffic counters,
// aggregating all queue bindings. Unavailable helper status must not be
// represented as an authoritative zero.
//
// #15656/#16646/#19503: a VLAN subinterface's kernel ifindex never appears as
// a BindingStatus.Ifindex — the helper binds the parent physical netdev and
// exports only per-physical-queue counters, with no per-(ifindex,vlan)
// breakdown. Exact matching therefore returned success+zero for every tagged
// unit (#15656), and resolving the child to the parent returned the parent's
// whole trunk aggregate under every sibling unit's label (#16646), so
// Prometheus (which dedupes by kernel ifindex) emitted the parent traffic N+1
// times. Until the helper exports per-VLAN counters, any logical child row
// (ParentIfindex set and distinct from its own ifindex) — VLAN-tagged or not,
// disabled or unzoned included (H5-03 cohort) — returns an error wrapping
// dataplane.ErrInterfaceCountersNotApplicable rather than the parent total or
// an authoritative zero.
//
// Likewise, when helper status and the retained config snapshot are available,
// any positive ifindex that the snapshot does not plan an AF_XDP binding for
// (e.g., fxp*, em*, lo*, fab*, tunnels, unzoned/refused netdevs) returns an
// error wrapping dataplane.ErrInterfaceCountersNotApplicable so Prometheus
// omits its samples without bumping xpf_interface_counter_read_errors_total.
// Genuine failures — unavailable or stale helper status, snapshot not ready,
// or an expected AF_XDP binding missing from helper status — return
// non-sentinel errors so alerting fires. A genuinely idle bound interface
// (including a unit-0 row collapsed onto its parent netdev,
// ParentIfindex == Ifindex) still matches directly and returns its real zero.
func (m *Manager) ReadInterfaceCounters(ifindex int) (dataplane.InterfaceCounterValue, error) {
	status, ok := m.CachedStatus()
	if !ok {
		return dataplane.InterfaceCounterValue{}, errors.New("userspace interface counters unavailable: helper status not available")
	}
	if status.HelperStatusStale {
		return dataplane.InterfaceCounterValue{}, errors.New("userspace interface counters unavailable: helper status stale")
	}
	// A logical child has no per-child counter source: fail closed before
	// any direct-match shortcut, so a stray binding row for the child
	// ifindex cannot resurrect the parent-total lie (#16646).
	if row := m.childBindingRow(ifindex); row != nil {
		return dataplane.InterfaceCounterValue{}, fmt.Errorf("%w: no per-interface counters for logical child %s (ifindex %d, parent ifindex %d)",
			dataplane.ErrInterfaceCountersNotApplicable, row.Name, ifindex, row.ParentIfindex)
	}
	var total dataplane.InterfaceCounterValue
	matched := false
	for i := range status.Bindings {
		b := &status.Bindings[i]
		if b.Ifindex != ifindex {
			continue
		}
		matched = true
		total.RxPackets += b.RXPackets
		total.RxBytes += b.RXBytes
		total.TxPackets += b.TXPackets
		total.TxBytes += b.TXBytes
	}
	if matched {
		return total, nil
	}
	if ifindex <= 0 {
		return total, nil
	}
	hasSnap, expected := m.unboundIfindexBindingExpectation(ifindex)
	if !hasSnap {
		return dataplane.InterfaceCounterValue{}, fmt.Errorf("userspace interface counters unavailable: no binding covers ifindex %d (snapshot not ready)", ifindex)
	}
	if expected {
		return dataplane.InterfaceCounterValue{}, fmt.Errorf("userspace interface counters unavailable: expected AF_XDP binding missing for ifindex %d", ifindex)
	}
	return dataplane.InterfaceCounterValue{}, fmt.Errorf("%w: no AF_XDP binding covers ifindex %d",
		dataplane.ErrInterfaceCountersNotApplicable, ifindex)
}

// syncBPFCountersPreIncrementObserver is a test-only seam: it fires inside
// syncBPFCountersLocked after the delta baseline has advanced
// (prevBindingCounters = cur) but BEFORE the IncrementGlobalCounter loop
// applies those deltas to the offset map. It is nil in production (the only
// runtime cost is a nil check on the 1/s counter sync). The #5098 review-fold
// atomicity test uses it to drive a concurrent ClearAllCounters through the
// exact window a status poll can be interrupted at, proving the clear cannot
// leave a residual in the just-reset offset.
var syncBPFCountersPreIncrementObserver func()

// syncBPFCountersLocked computes counter deltas since the last status poll
// and writes them into the BPF global_counters per-CPU array map.
// This ensures that packets forwarded by the userspace helper (which bypass
// the BPF pipeline) are reflected in ReadGlobalCounter results.
func (m *Manager) syncBPFCountersLocked(status *ProcessStatus) {
	cur := sumBindingCounters(status)
	prev := m.prevBindingCounters
	m.prevBindingCounters = cur

	// On the first poll (prev is all zeros) the entire cumulative count
	// becomes the delta. This is correct — the helper has been counting
	// since launch, and none of those packets appeared in BPF counters.
	type counterDelta struct {
		index uint32
		delta uint64
	}

	deltas := []counterDelta{
		{dataplane.GlobalCtrRxPackets, safeDelta(cur.rxPackets, prev.rxPackets)},
		{dataplane.GlobalCtrTxPackets, safeDelta(cur.txPackets, prev.txPackets)},
		{dataplane.GlobalCtrSessionsNew, safeDelta(cur.sessionCreates, prev.sessionCreates)},
		{dataplane.GlobalCtrSessionsClosed, safeDelta(cur.sessionExpires, prev.sessionExpires)},
		// #4477/#10498: GlobalCtrDrops includes the enforcement/admission
		// reasons below; named VLAN/MAC deltas also get dedicated indices.
		{dataplane.GlobalCtrDrops, safeDelta(cur.totalDrops(), prev.totalDrops())},
		{dataplane.GlobalCtrNATAllocFail, safeDelta(cur.natAllocFail, prev.natAllocFail)},
		{dataplane.GlobalCtrPolicyDeny, safeDelta(cur.policyDenied, prev.policyDenied)},
		// #3326: surface host-inbound admission denies into the counter the CLI,
		// gRPC status, REST, and Prometheus collector already read
		// (GlobalCtrHostInboundDeny). The Rust helper counts each host-inbound
		// drop per-binding; this delta-push mirrors the policy-deny plumbing so
		// host-inbound enforcement is observable (was always 0 before #3326).
		{dataplane.GlobalCtrHostInboundDeny, safeDelta(cur.hostInboundDenied, prev.hostInboundDenied)},
		{dataplane.GlobalCtrUnknownVLANDrops, safeDelta(cur.unknownVLANDrops, prev.unknownVLANDrops)},
		{dataplane.GlobalCtrDstMACDrops, safeDelta(cur.dstMACDrops, prev.dstMACDrops)},
		{dataplane.GlobalCtrScreenDrops, safeDelta(cur.screenDrops, prev.screenDrops)},
		// Challenge decisions are not "sent" until the worker admits a
		// SYN-ACK reply into bounded TX. Secret-unavailable and reply
		// budget drops remain userspace-local diagnostics.
		{dataplane.GlobalCtrSyncookieSent, safeDelta(cur.synCookieSent, prev.synCookieSent)},
		{dataplane.GlobalCtrSyncookieValid, safeDelta(cur.synCookieValid, prev.synCookieValid)},
		{dataplane.GlobalCtrSyncookieInvalid, safeDelta(cur.synCookieInvalid, prev.synCookieInvalid)},
		{dataplane.GlobalCtrSyncookieActiveBudget, safeDelta(cur.synCookieActiveBudgetDrops, prev.synCookieActiveBudgetDrops)},
		{dataplane.GlobalCtrSyncookieBypass, safeDelta(cur.synCookieBypass, prev.synCookieBypass)},
		// #2161: surface NAT64 translations into the global counter the CLI,
		// gRPC status, and Prometheus collector already read
		// (GlobalCtrNAT64Xlate). The Rust helper counts each v6<->v4 xlate
		// per-binding; this delta-push mirrors the snat/dnat plumbing so
		// `show security flow statistics` reflects live NAT64 translation.
		{dataplane.GlobalCtrNAT64Xlate, safeDelta(cur.nat64Translations, prev.nat64Translations)},
		// #13274 (D1-02): restore sourced userspace values to the legacy
		// global counters consumed by REST, Prometheus, CLI and gRPC. Flush,
		// invalidation, TC egress and successful fabric redirect have no
		// userspace source and must not be inferred from other event counts.
		{dataplane.GlobalCtrFlowCacheHit, safeDelta(cur.flowCacheHits, prev.flowCacheHits)},
		{dataplane.GlobalCtrFlowCacheMiss, safeDelta(cur.flowCacheMisses, prev.flowCacheMisses)},
		{dataplane.GlobalCtrHostInbound, safeDelta(cur.localDelivery, prev.localDelivery)},
		{dataplane.GlobalCtrFabricFwdDrop, safeDelta(cur.fabricFwdDrops, prev.fabricFwdDrops)},
	}

	// #3343: push each per-screen-reason drop delta into its GlobalCtrScreen*
	// index, mirroring the aggregate GlobalCtrScreenDrops / SYN-cookie plumbing
	// above. Without this every per-reason counter the CLI/gRPC/REST/Prometheus
	// screen-statistics surfaces read stayed at 0 even while the aggregate rose
	// under attack. Ordinal i maps to dataplane.ScreenReasonCounters[i].Index.
	for i := range dataplane.ScreenReasonCounters {
		deltas = append(deltas, counterDelta{
			index: dataplane.ScreenReasonCounters[i].Index,
			delta: safeDelta(cur.screenReasonDrops[i], prev.screenReasonDrops[i]),
		})
	}

	if syncBPFCountersPreIncrementObserver != nil {
		syncBPFCountersPreIncrementObserver()
	}

	for _, d := range deltas {
		if d.delta == 0 {
			continue
		}
		if err := m.bpfShim.IncrementGlobalCounter(d.index, d.delta); err != nil {
			slog.Debug("userspace: failed to increment BPF global counter",
				"index", d.index, "delta", d.delta, "err", err)
		}
	}

	// #2218 / #20901: mirror the helper's per-rule SNAT/DNAT/static-NAT
	// translation hit counters into the bpfShim offset map by replacing the
	// entire map on each authoritative status snapshot (matching
	// ReplaceZoneCounterOffsets) so IDs pruned by Rust do not accumulate
	// unboundedly in Go. Skip replacement on incomplete/zero-PID status
	// responses so prior offsets are preserved.
	if status != nil && (status.PID != 0 || len(status.NATRuleCounters) > 0 || len(status.Bindings) > 0 || len(status.ZoneTrafficCounters) > 0) {
		natRows := make(map[uint32]dataplane.CounterValue, len(status.NATRuleCounters))
		for i := range status.NATRuleCounters {
			c := &status.NATRuleCounters[i]
			if c.CounterID == 0 {
				continue
			}
			natRows[uint32(c.CounterID)] = dataplane.CounterValue{
				Packets: c.Packets,
				Bytes:   c.Bytes,
			}
		}
		m.bpfShim.ReplaceNATRuleCounterOffsets(natRows)
	}

	// #3651: mirror the helper's pre-summed per-zone traffic totals into the
	// bpfShim zone-counter offset map so Manager.ReadZoneCounters (and thus
	// `show security zones` Traffic statistics, REST /security/zones, and the
	// Prometheus collector) reports live per-zone volume instead of
	// ErrCounterNotPopulated ("not available"). The helper reports cumulative
	// totals keyed by the stable zone id.
	//
	// REPLACE the whole map rather than setting row by row. The published block
	// is a complete sparse set rebuilt each poll, so a zone that disappears from
	// it must disappear here too: a per-row SetZoneCounterOffset can only add or
	// overwrite, which strands the last value of any zone the helper stops
	// reporting and leaves every read surface serving a FROZEN total. That is
	// reachable in normal operation — a zone pushed past the helper's hot-path
	// slot capacity by a later config keeps its retained totals but stops being
	// counted, so its row drops out while the zone stays configured. See
	// ReplaceZoneCounterOffsets for the full disappearance taxonomy.
	zoneRows := make(map[uint32][2]dataplane.CounterValue, len(status.ZoneTrafficCounters))
	for i := range status.ZoneTrafficCounters {
		z := &status.ZoneTrafficCounters[i]
		zoneRows[z.ZoneID] = [2]dataplane.CounterValue{
			{Packets: z.IngressPackets, Bytes: z.IngressBytes},
			{Packets: z.EgressPackets, Bytes: z.EgressBytes},
		}
	}
	m.bpfShim.ReplaceZoneCounterOffsets(zoneRows)

	// #3651: the same mirror for the helper's pre-summed per-zone FLOOD-event
	// totals, so Manager.ReadFloodCounters (and thus `show security screen
	// ids-option statistics`) reports live SYN/ICMP/UDP flood-event counts
	// instead of ErrCounterNotPopulated ("not available"). Only the three counts
	// are sourced; FloodState's legacy WindowStart/SynproxyActive fields
	// belonged to the deleted eBPF rate-limiter state and stay zero.
	//
	// REPLACE the whole map rather than setting row by row, for the identical
	// reason as the traffic block above: the published set is complete and
	// rebuilt each poll, so a zone that disappears from it must disappear here
	// too. A per-row SetFloodCounterOffset can only add or overwrite, which
	// strands the last value of any zone the helper stops reporting and leaves
	// the screen-statistics surface serving a FROZEN flood count. That is
	// reachable in normal operation — a zone pushed past the helper's slot
	// capacity by a later config keeps its retained counts but stops being
	// counted, so its row drops out while the zone stays configured. See
	// ReplaceFloodCounterOffsets for the full disappearance taxonomy.
	floodRows := make(map[uint32]dataplane.FloodState, len(status.ZoneFloodCounters))
	for i := range status.ZoneFloodCounters {
		f := &status.ZoneFloodCounters[i]
		floodRows[f.ZoneID] = dataplane.FloodState{
			SynCount:  f.SynFloodEvents,
			ICMPCount: f.ICMPFloodEvents,
			UDPCount:  f.UDPFloodEvents,
		}
	}
	m.bpfShim.ReplaceFloodCounterOffsets(floodRows)
}

// safeDelta returns cur - prev. On counter reset (prev > cur), returns cur
// as the delta so counters don't undercount after helper restarts.
func safeDelta(cur, prev uint64) uint64 {
	if cur < prev {
		return cur // counter reset: treat current cumulative as delta
	}
	return cur - prev
}
