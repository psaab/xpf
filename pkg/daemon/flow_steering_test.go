package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"golang.org/x/sys/unix"
)

type fakeSteerRule struct {
	iface string
	tuple flowSteerTuple
	queue uint32
}

type fakeNICCall struct {
	op     string // "probe", "enable", "add", "delete"
	iface  string
	ruleID uint32
	tuple  flowSteerTuple
	queue  uint32
}

// fakeFlowSteerNIC deterministically emulates native SIOCETHTOOL hardware
// ntuple operations and sysfs queue counts for balancer unit testing without
// root privileges or real NICs.
type fakeFlowSteerNIC struct {
	mu               sync.Mutex
	queues           map[string]int
	queueErrs        map[string]error
	probeStatus      map[string]flowSteerProbeStatus
	probeErr         map[string]error
	probeNeedsEnable map[string]bool
	ntupleOwned      map[string]bool
	disableErr       error
	addErr           error
	delErr           error
	onCall           func(ctx context.Context, call fakeNICCall) // optional hook (called unlocked)
	nextRuleID       uint32
	calls            []fakeNICCall
	activeRules      map[string]map[uint32]fakeSteerRule // iface -> ruleID -> rule
}

func newFakeFlowSteerNIC() *fakeFlowSteerNIC {
	return &fakeFlowSteerNIC{
		queues:           make(map[string]int),
		queueErrs:        make(map[string]error),
		probeStatus:      make(map[string]flowSteerProbeStatus),
		probeErr:         make(map[string]error),
		probeNeedsEnable: make(map[string]bool),
		ntupleOwned:      make(map[string]bool),
		nextRuleID:       100,
		activeRules:      make(map[string]map[uint32]fakeSteerRule),
	}
}

func (f *fakeFlowSteerNIC) setSupported(iface string, queues int, needsEnable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queues[iface] = queues
	f.probeStatus[iface] = flowSteerProbeSupported
	f.probeNeedsEnable[iface] = needsEnable
}

func (f *fakeFlowSteerNIC) probeAndEnableNtuple(
	ctx context.Context,
	iface string,
	preEnableCheck func() bool,
) (flowSteerProbeStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return flowSteerProbeTransientFail, ctx.Err()
	}

	call := fakeNICCall{op: "probe", iface: iface}
	f.mu.Lock()
	hook := f.onCall
	f.mu.Unlock()
	if hook != nil {
		hook(ctx, call)
		if ctx != nil && ctx.Err() != nil {
			return flowSteerProbeTransientFail, ctx.Err()
		}
	}

	f.mu.Lock()
	f.calls = append(f.calls, call)
	needsEnable := f.probeNeedsEnable[iface]
	status, ok := f.probeStatus[iface]
	err := f.probeErr[iface]
	f.mu.Unlock()

	if !ok {
		if err != nil {
			if isEthtoolPermanentUnsupportedErr(err) {
				return flowSteerProbeUnsupportedPermanent, err
			}
			return flowSteerProbeTransientFail, err
		}
		return flowSteerProbeUnsupportedPermanent, unix.EOPNOTSUPP
	}

	if needsEnable {
		if preEnableCheck != nil && !preEnableCheck() {
			return flowSteerProbeTransientFail, context.Canceled
		}
		f.mu.Lock()
		f.calls = append(f.calls, fakeNICCall{op: "enable", iface: iface})
		f.probeNeedsEnable[iface] = false
		if status == flowSteerProbeSupported {
			f.ntupleOwned[iface] = true
		}
		f.mu.Unlock()
	}
	return status, err
}

func (f *fakeFlowSteerNIC) addRule(
	ctx context.Context,
	iface string,
	tuple flowSteerTuple,
	queue uint32,
) (uint32, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}

	call := fakeNICCall{op: "add", iface: iface, tuple: tuple, queue: queue}
	f.mu.Lock()
	hook := f.onCall
	f.mu.Unlock()
	if hook != nil {
		hook(ctx, call)
		if ctx != nil && ctx.Err() != nil {
			return 0, ctx.Err()
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	if f.addErr != nil {
		return 0, f.addErr
	}
	id := f.nextRuleID
	f.nextRuleID++
	if f.activeRules[iface] == nil {
		f.activeRules[iface] = make(map[uint32]fakeSteerRule)
	}
	f.activeRules[iface][id] = fakeSteerRule{iface: iface, tuple: tuple, queue: queue}
	return id, nil
}

func (f *fakeFlowSteerNIC) deleteRule(ctx context.Context, iface string, ruleID uint32) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	call := fakeNICCall{op: "delete", iface: iface, ruleID: ruleID}
	f.mu.Lock()
	hook := f.onCall
	f.mu.Unlock()
	if hook != nil {
		hook(ctx, call)
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	if f.delErr != nil {
		return f.delErr
	}
	if m := f.activeRules[iface]; m != nil {
		delete(m, ruleID)
	}
	return nil
}

func (f *fakeFlowSteerNIC) ntupleEnabledByUs(iface string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ntupleOwned[iface]
}

func (f *fakeFlowSteerNIC) disableNtuple(ctx context.Context, iface string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakeNICCall{op: "disable", iface: iface})
	if f.disableErr != nil {
		return f.disableErr
	}
	delete(f.ntupleOwned, iface)
	f.probeNeedsEnable[iface] = true
	return nil
}

func (f *fakeFlowSteerNIC) readRule(ctx context.Context, iface string, ruleID uint32) (flowSteerTuple, uint32, bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return flowSteerTuple{}, 0, false, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.activeRules[iface][ruleID]
	if !ok {
		return flowSteerTuple{}, 0, false, nil
	}
	return r.tuple, r.queue, true, nil
}

func (f *fakeFlowSteerNIC) readQueueCount(iface string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.queueErrs[iface]; err != nil {
		return 0, err
	}
	return f.queues[iface], nil
}

func (f *fakeFlowSteerNIC) snapshotCalls() []fakeNICCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeNICCall(nil), f.calls...)
}

func (f *fakeFlowSteerNIC) activeRuleIDs(iface string) []uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []uint32
	for id := range f.activeRules[iface] {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func makeBoundBindings(iface string, numQueues int) []dpuserspace.BindingStatus {
	out := make([]dpuserspace.BindingStatus, 0, numQueues)
	for q := 0; q < numQueues; q++ {
		out = append(out, dpuserspace.BindingStatus{
			Slot:      uint32(q),
			QueueID:   uint32(q),
			WorkerID:  uint32(q),
			Interface: iface,
			Bound:     true,
			ZeroCopy:  true,
		})
	}
	return out
}

func makeTCP4Row(iface string, queueID uint32, srcPort, dstPort uint16, bytes uint64) dpuserspace.FlowWorkerStatus {
	return dpuserspace.FlowWorkerStatus{
		Slot:          queueID,
		QueueID:       queueID,
		WorkerID:      queueID,
		Interface:     iface,
		EgressIfindex: 5,
		TxIfindex:     5,
		SessionKey: dpuserspace.FlowTupleStatus{
			AddrFamily: unix.AF_INET,
			Protocol:   unix.IPPROTO_TCP,
			SrcIP:      "10.0.1.10",
			DstIP:      "10.0.2.20",
			SrcPort:    srcPort,
			DstPort:    dstPort,
		},
		ObservedBytes: bytes,
	}
}

func healthyStatus(bindings []dpuserspace.BindingStatus, rows []dpuserspace.FlowWorkerStatus) dpuserspace.ProcessStatus {
	return dpuserspace.ProcessStatus{
		PID:           1001,
		CtrlEnabled:   true,
		Bindings:      bindings,
		FlowWorkerMap: rows,
	}
}

func uint64Ptr(v uint64) *uint64 { return &v }

// Compile-time pin: production userspace dataplane adapter must satisfy the
// live Status() probe consumed by userspaceDataplaneStatus.
var _ userspaceStatusProvider = (*dpuserspace.LegacyDataPlaneAdapter)(nil)

func TestFlowSteering_CapabilityProbe_OffEnablesAndCaches(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 6, true)

	statusPolls := 0
	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		statusPolls++
		return healthyStatus(makeBoundBindings("ge-0-0-1", 6), nil), nil
	})
	b.Reconcile(true, 6, []string{"ge-0-0-1"})

	b.tick(context.Background())
	calls := nic.snapshotCalls()
	wantCalls := []fakeNICCall{
		{op: "probe", iface: "ge-0-0-1"},
		{op: "enable", iface: "ge-0-0-1"},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("probe calls = %+v, want %+v", calls, wantCalls)
	}
	if statusPolls != 1 {
		t.Fatalf("statusPolls = %d, want 1", statusPolls)
	}

	// Second tick must reuse cached capability with zero additional probe calls.
	b.tick(context.Background())
	if got := len(nic.snapshotCalls()); got != len(wantCalls) {
		t.Fatalf("second tick issued unexpected NIC calls: %+v", nic.snapshotCalls())
	}
	if statusPolls != 2 {
		t.Fatalf("statusPolls = %d, want 2", statusPolls)
	}
}

func TestFlowSteering_CapabilityProbe_AlreadyOnSkipsEnable(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 6, false)

	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return healthyStatus(makeBoundBindings("ge-0-0-1", 6), nil), nil
	})
	b.Reconcile(true, 6, []string{"ge-0-0-1"})
	b.tick(context.Background())

	want := []fakeNICCall{{op: "probe", iface: "ge-0-0-1"}}
	if got := nic.snapshotCalls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %+v, want %+v", got, want)
	}
}

func TestFlowSteering_CapabilityProbe_PermanentUnsupportedAndTransientRetryBackoff(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.queues["virt0"] = 4
	nic.queues["broken0"] = 4
	nic.queues["missing0"] = 4
	nic.queues["flaky0"] = 4
	nic.probeStatus["virt0"] = flowSteerProbeUnsupportedPermanent
	nic.probeStatus["broken0"] = flowSteerProbeUnsupportedPermanent
	nic.probeErr["broken0"] = unix.EOPNOTSUPP
	nic.probeErr["flaky0"] = unix.EBUSY // transient!

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	statusPolls := 0
	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		statusPolls++
		return healthyStatus(makeBoundBindings("flaky0", 4), nil), nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 4, []string{"virt0", "broken0", "missing0", "flaky0"})

	b.tick(context.Background())
	if statusPolls != 0 {
		t.Fatalf("expected 0 status polls before any interface is supported, got %d", statusPolls)
	}
	for _, c := range nic.snapshotCalls() {
		if c.op == "enable" || c.op == "add" {
			t.Fatalf("failed/unsupported interfaces must never enable or add rules: %+v", c)
		}
	}

	// Within 2s backoff, flaky0 must NOT retry and permanent-unsupported interfaces must NOT retry.
	callsAfterFirst := len(nic.snapshotCalls())
	now = now.Add(1 * time.Second)
	b.tick(context.Background())
	if got := len(nic.snapshotCalls()); got != callsAfterFirst {
		t.Fatalf("probe retried before backoff elapsed: %+v", nic.snapshotCalls()[callsAfterFirst:])
	}

	// After 2s backoff, flaky0 recovers and probes cleanly; virt0/broken0/missing0 stay permanently skipped.
	nic.mu.Lock()
	delete(nic.probeErr, "flaky0")
	nic.probeStatus["flaky0"] = flowSteerProbeSupported
	nic.mu.Unlock()

	now = now.Add(2 * time.Second)
	b.tick(context.Background())
	newCalls := nic.snapshotCalls()[callsAfterFirst:]
	wantRetry := []fakeNICCall{{op: "probe", iface: "flaky0"}}
	if !reflect.DeepEqual(newCalls, wantRetry) {
		t.Fatalf("post-backoff retry calls = %+v, want %+v", newCalls, wantRetry)
	}
	if statusPolls != 1 {
		t.Fatalf("statusPolls after flaky0 recovery = %d, want 1", statusPolls)
	}
}

// FAIL-ON-REVERT (Seat 2 Finding 4): reproduces the live 6-core ConnectX-6
// [1, 2, 3, 6, 0, 0] iperf3 -P 12 RSS skew, verifies single-tick convergence to
// [2, 2, 2, 2, 2, 2], AND injects a +5 MB old-queue tail delta on Tick 3 along
// with brand-new target-queue rows to prove migration grace pins the flow to
// targetQueue with ZERO overshoot.
func TestFlowSteering_Skew123600_ConvergesInOneTickWithOldQueueTailDeltaNoOvershoot(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 6, false)

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	initialQueue := []uint32{0, 1, 1, 2, 2, 2, 3, 3, 3, 3, 3, 3}
	basePort := uint16(40000)
	const bytesPerTick = uint64(25_000_000) // 800 Mbps over 250ms

	var currentStatus dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return currentStatus, nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 6, []string{"ge-0-0-1"})

	buildRows := func(queues []uint32, mult uint64) []dpuserspace.FlowWorkerStatus {
		rows := make([]dpuserspace.FlowWorkerStatus, len(queues))
		for i, q := range queues {
			rows[i] = makeTCP4Row("ge-0-0-1", q, basePort+uint16(i), 5201, bytesPerTick*mult)
		}
		return rows
	}

	// Tick 1: baseline.
	currentStatus = healthyStatus(makeBoundBindings("ge-0-0-1", 6), buildRows(initialQueue, 1))
	currentStatus.HelperStatusObservationSequence = 1
	b.tick(context.Background())
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
		t.Fatalf("tick 1 (baseline) must install 0 rules, got %v", ids)
	}

	// Tick 2 (+250ms): all 12 flows at 800 Mbps -> 5 moves in ONE tick.
	now = now.Add(250 * time.Millisecond)
	currentStatus = healthyStatus(makeBoundBindings("ge-0-0-1", 6), buildRows(initialQueue, 2))
	currentStatus.HelperStatusObservationSequence = 2
	b.tick(context.Background())

	idsAfterTick2 := nic.activeRuleIDs("ge-0-0-1")
	if len(idsAfterTick2) != 5 {
		t.Fatalf("want exactly 5 rules in 1 tick for [1,2,3,6,0,0]->[2,2,2,2,2,2], got %d: %+v",
			len(idsAfterTick2), nic.snapshotCalls())
	}

	postSteerQueue := append([]uint32(nil), initialQueue...)
	b.stateMu.Lock()
	for tuple, rule := range b.managedRules["ge-0-0-1"] {
		postSteerQueue[int(tuple.srcPort-basePort)] = rule.targetQueue
	}
	b.stateMu.Unlock()

	counts := make([]int, 6)
	for _, q := range postSteerQueue {
		counts[q]++
	}
	if want := []int{2, 2, 2, 2, 2, 2}; !reflect.DeepEqual(counts, want) {
		t.Fatalf("post-tick-2 queue counts = %v, want %v", counts, want)
	}

	// Tick 3 (+250ms): steered flows STILL show a +5 MB tail delta (160 Mbps > 50 Mbps!)
	// on their OLD queue alongside brand-new rows on their TARGET queues. Grace
	// pinning must attribute them strictly to targetQueue -> ZERO overshoot!
	now = now.Add(250 * time.Millisecond)
	var tick3Rows []dpuserspace.FlowWorkerStatus
	for i := range postSteerQueue {
		if postSteerQueue[i] == initialQueue[i] {
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", postSteerQueue[i], basePort+uint16(i), 5201, bytesPerTick*3))
		} else {
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", initialQueue[i], basePort+uint16(i), 5201, bytesPerTick*2+5_000_000))
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", postSteerQueue[i], basePort+uint16(i), 5201, bytesPerTick))
		}
	}
	currentStatus = healthyStatus(makeBoundBindings("ge-0-0-1", 6), tick3Rows)
	currentStatus.HelperStatusObservationSequence = 3
	b.tick(context.Background())

	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 5 {
		t.Fatalf("tick 3 old-queue tail delta caused overshoot: got %d rules, want 5; calls=%+v",
			len(ids), nic.snapshotCalls())
	}

	// Tick 4 (+250ms): old rows aged out, all 12 flows growing on balanced queues.
	now = now.Add(250 * time.Millisecond)
	tick4Rows := make([]dpuserspace.FlowWorkerStatus, len(postSteerQueue))
	for i, q := range postSteerQueue {
		mult := uint64(4)
		if q != initialQueue[i] {
			mult = 2
		}
		tick4Rows[i] = makeTCP4Row("ge-0-0-1", q, basePort+uint16(i), 5201, bytesPerTick*mult)
	}
	currentStatus = healthyStatus(makeBoundBindings("ge-0-0-1", 6), tick4Rows)
	currentStatus.HelperStatusObservationSequence = 4
	b.tick(context.Background())

	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 5 {
		t.Fatalf("tick 4 steady balanced changed rule count: got %d, want 5", len(ids))
	}
}

// FAIL-ON-REVERT (Seats 1 & 3 Finding 1): Manager.Status() caches snapshots at
// 1 Hz. Four 250ms ticks observing the SAME HelperStatusObservationSequence
// must deduplicate so (a) a 20 Mbps mouse flow over 1s is NOT inflated 4x to
// 80 Mbps, (b) absent rules are NOT GC'd after 1 cached snapshot, and (c)
// migration grace is measured in distinct snapshots (>=3) / 3.5s.
func TestFlowSteering_Cached1HzStatusDedup_NoRateInflationNoPrematureGC(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 2, false)

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return status, nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 2, []string{"ge-0-0-1"})

	// Snapshot seq=1 at t=0: two 20 Mbps mice (2.5 MB/s) on Q0.
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, 41001, 5201, 2_500_000),
		makeTCP4Row("ge-0-0-1", 0, 41002, 5201, 2_500_000),
	})
	status.HelperStatusMeasurementSequence = uint64Ptr(1)
	b.tick(context.Background())

	// Three more 250ms ticks see the EXACT SAME cached snapshot seq=1.
	for i := 0; i < 3; i++ {
		now = now.Add(250 * time.Millisecond)
		b.tick(context.Background())
	}

	// Snapshot seq=2 at t=1.00: +2.5 MB over 1.0s = 20 Mbps (< 50 Mbps threshold!).
	now = now.Add(250 * time.Millisecond)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, 41001, 5201, 5_000_000),
		makeTCP4Row("ge-0-0-1", 0, 41002, 5201, 5_000_000),
	})
	status.HelperStatusMeasurementSequence = uint64Ptr(2)
	b.tick(context.Background())

	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
		t.Fatalf("1 Hz cached status dedup failed: 20 Mbps mice falsely inflated to elephant: rules=%v", ids)
	}

	// Install a managed rule (two 100 Mbps elephants at seq=3,4) and verify 6
	// ticks of the SAME empty snapshot seq=5 count as only 1 missed snapshot!
	now = now.Add(time.Second)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, 41101, 5201, 20_000_000),
		makeTCP4Row("ge-0-0-1", 0, 41102, 5201, 20_000_000),
	})
	status.HelperStatusMeasurementSequence = uint64Ptr(3)
	b.tick(context.Background())

	now = now.Add(time.Second)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, 41101, 5201, 40_000_000),
		makeTCP4Row("ge-0-0-1", 0, 41102, 5201, 40_000_000),
	})
	status.HelperStatusMeasurementSequence = uint64Ptr(4)
	b.tick(context.Background())
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("expected 1 elephant rule installed, got %v", ids)
	}

	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
	status.HelperStatusMeasurementSequence = uint64Ptr(5)
	for i := 0; i < 6; i++ {
		now = now.Add(250 * time.Millisecond)
		b.tick(context.Background())
	}
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("duplicate cached snapshot seq=5 prematurely GC'd rule: active=%v", ids)
	}

	// 3 more DISTINCT empty snapshots (seq=6, 7, 8) reach 4 total missed snapshots -> GC fires!
	for seq := uint64(6); seq <= 8; seq++ {
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
		status.HelperStatusMeasurementSequence = uint64Ptr(seq)
		b.tick(context.Background())
	}
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
		t.Fatalf("after 4 distinct missed snapshots rule must be GC'd, still active: %v", ids)
	}
}

// FAIL-ON-REVERT (Seats 1 & 3 Finding 1 + Finding 8): stale, unarmed, link_cycle
// (both "link_cycle" and manager_status.go's "RETH MAC link cycle in flight"),
// and truncated snapshots must skip GC and rebalancing; truncated snapshots must
// preserve b.prevBytes for omitted flows; cached deny rows must be skipped.
func TestFlowSteering_StaleUnarmedLinkCycleTruncatedAndDenyGuards(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 2, false)

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return status, nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 2, []string{"ge-0-0-1"})

	const stepBytes = uint64(20_000_000)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, 42001, 5201, stepBytes),
		makeTCP4Row("ge-0-0-1", 0, 42002, 5201, stepBytes),
	})
	status.HelperStatusObservationSequence = 1
	b.tick(context.Background())

	now = now.Add(time.Second)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, 42001, 5201, stepBytes*2),
		makeTCP4Row("ge-0-0-1", 0, 42002, 5201, stepBytes*2),
	})
	status.HelperStatusObservationSequence = 2
	b.tick(context.Background())
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("expected 1 rule installed, got %v", ids)
	}

	// 1. Stale snapshots (5 distinct empty snapshots) must NOT GC.
	for i := uint64(3); i <= 7; i++ {
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
		status.HelperStatusStale = true
		status.HelperStatusObservationSequence = i
		b.tick(context.Background())
	}
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("stale snapshots must not GC rules: active=%v", ids)
	}

	// 2. Unarmed (!CtrlEnabled), "link_cycle", and "RETH MAC link cycle in flight"
	// (even with CtrlEnabled=true) must NOT GC.
	for i := uint64(8); i <= 12; i++ {
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
		status.CtrlEnabled = false
		status.CtrlHoldReasons = []string{"link_cycle"}
		status.HelperStatusObservationSequence = i
		b.tick(context.Background())
	}
	for i := uint64(13); i <= 17; i++ {
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
		status.CtrlEnabled = true
		status.CtrlHoldReasons = []string{"RETH MAC link cycle in flight"}
		status.HelperStatusObservationSequence = i
		b.tick(context.Background())
	}
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("link_cycle/RETH link cycle/unarmed snapshots must not GC rules: active=%v", ids)
	}

	// 3. Truncated snapshots (5 distinct empty snapshots) must NOT GC and must NOT wipe prevBytes.
	b.stateMu.Lock()
	prevBeforeTrunc := len(b.prevBytes)
	b.stateMu.Unlock()
	if prevBeforeTrunc == 0 {
		t.Fatal("expected non-empty prevBytes before truncation test")
	}
	for i := uint64(18); i <= 22; i++ {
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
		status.FlowWorkerMapTruncated = true
		status.HelperStatusObservationSequence = i
		b.tick(context.Background())
	}
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("truncated snapshots must not GC rules: active=%v", ids)
	}
	b.stateMu.Lock()
	prevAfterTrunc := len(b.prevBytes)
	b.stateMu.Unlock()
	if prevAfterTrunc != prevBeforeTrunc {
		t.Fatalf("truncated snapshot wiped prevBytes: before=%d after=%d", prevBeforeTrunc, prevAfterTrunc)
	}

	// 4. Cached deny/discard rows (EgressIfindex==0 && TxIfindex==0) must be ignored.
	var steeredPort uint16 = 42001
	var unsteeredPort uint16 = 42002
	b.stateMu.Lock()
	for tup := range b.managedRules["ge-0-0-1"] {
		steeredPort = tup.srcPort
		if steeredPort == 42002 {
			unsteeredPort = 42001
		}
	}
	b.stateMu.Unlock()
	denyRow := func(port uint16, bytes uint64) dpuserspace.FlowWorkerStatus {
		r := makeTCP4Row("ge-0-0-1", 0, port, 5201, bytes)
		r.EgressIfindex = 0
		r.TxIfindex = 0
		return r
	}
	now = now.Add(time.Second)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, unsteeredPort, 5201, stepBytes*3),
		makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*3),
		denyRow(49901, stepBytes),
		denyRow(49902, stepBytes),
		denyRow(49903, stepBytes),
	})
	status.HelperStatusObservationSequence = 23
	b.tick(context.Background())
	now = now.Add(time.Second)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, unsteeredPort, 5201, stepBytes*4),
		makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*4),
		denyRow(49901, stepBytes*2),
		denyRow(49902, stepBytes*2),
		denyRow(49903, stepBytes*2),
	})
	status.HelperStatusObservationSequence = 24
	b.tick(context.Background())
	if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("cached deny rows (egress==0, tx==0) must not trigger steer rules, got %v", ids)
	}
}

// FAIL-ON-REVERT (Seat 2 Finding 5): homogeneous [2, 1] flows MUST NOT trigger
// cpuSkew ping-pong, while heterogeneous [2, 1] flows MUST pick the best-fit
// (smaller) elephant that satisfies the 0.85 hysteresis bound, and MUST wait
// for a fresh 1 Hz WorkerRuntime epoch before making another cpuSkew move on
// those queues.
func TestFlowSteering_CPUSkew_HomogeneousNoPingPong_HeterogeneousBestFit_AndEpochGuard(t *testing.T) {
	t.Run("homogeneous_2_1_zero_ping_pong", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		const oneGbpsBytes = uint64(125_000_000)
		rows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
			return []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-1", 0, 41001, 5201, oneGbpsBytes*mult),
				makeTCP4Row("ge-0-0-1", 0, 41002, 5201, oneGbpsBytes*mult),
				makeTCP4Row("ge-0-0-1", 1, 41003, 5201, oneGbpsBytes*mult),
			}
		}
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), rows(1))
		status.WorkerRuntime = []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
			{WorkerID: 1, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
		}
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), rows(2))
		status.WorkerRuntime = []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 2_000_000_000, ActiveNS: 1_000_000_000}, // 90%
			{WorkerID: 1, WallNS: 2_000_000_000, ActiveNS: 500_000_000},   // 40%
		}
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
			t.Fatalf("homogeneous [2,1] must not ping-pong under cpuSkew, got rules=%v", ids)
		}
	})

	t.Run("heterogeneous_2_1_picks_best_fit_and_respects_cpu_epoch", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 3, false)

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 3, []string{"ge-0-0-1"})

		rows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
			return []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-1", 0, 41001, 5201, 225_000_000*mult),
				makeTCP4Row("ge-0-0-1", 0, 41002, 5201, 75_000_000*mult),
				makeTCP4Row("ge-0-0-1", 1, 41003, 5201, 50_000_000*mult),
				makeTCP4Row("ge-0-0-1", 2, 41004, 5201, 50_000_000*mult),
			}
		}

		status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), rows(1))
		status.WorkerRuntime = []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
			{WorkerID: 1, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
			{WorkerID: 2, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
		}
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), rows(2))
		status.WorkerRuntime = []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 2_000_000_000, ActiveNS: 1_000_000_000}, // 90%
			{WorkerID: 1, WallNS: 2_000_000_000, ActiveNS: 650_000_000},   // 55%
			{WorkerID: 2, WallNS: 2_000_000_000, ActiveNS: 400_000_000},   // 30%
		}
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		ids := nic.activeRuleIDs("ge-0-0-1")
		if len(ids) != 1 {
			t.Fatalf("expected 1 best-fit cpuSkew rule, got %d (%+v)", len(ids), nic.snapshotCalls())
		}
		rule := nic.activeRules["ge-0-0-1"][ids[0]]
		if rule.tuple.srcPort != 41002 {
			t.Fatalf("expected best-fit smaller flow port 41002 (0.6G), got rule=%+v", rule)
		}
		if rule.queue != 2 {
			t.Fatalf("expected CPU tie-break to steer to queue 2 (30%% < 55%%), got rule=%+v", rule)
		}

		// Without advancing WorkerRuntime.WallNS (same workerCPUEpoch), epoch guard blocks another move!
		now = now.Add(250 * time.Millisecond)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 41001, 5201, 225_000_000*3),
			makeTCP4Row("ge-0-0-1", 0, 41005, 5201, 75_000_000*2),
			makeTCP4Row("ge-0-0-1", 1, 41003, 5201, 50_000_000*3),
			makeTCP4Row("ge-0-0-1", 2, 41004, 5201, 50_000_000*3),
			makeTCP4Row("ge-0-0-1", 2, 41002, 5201, 75_000_000*2),
		})
		status.WorkerRuntime = []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 2_000_000_000, ActiveNS: 1_000_000_000},
			{WorkerID: 1, WallNS: 2_000_000_000, ActiveNS: 650_000_000},
			{WorkerID: 2, WallNS: 2_000_000_000, ActiveNS: 400_000_000},
		}
		status.HelperStatusObservationSequence = 3
		b.tick(context.Background())

		now = now.Add(250 * time.Millisecond)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 41001, 5201, 225_000_000*4),
			makeTCP4Row("ge-0-0-1", 0, 41005, 5201, 75_000_000*4),
			makeTCP4Row("ge-0-0-1", 1, 41003, 5201, 50_000_000*4),
			makeTCP4Row("ge-0-0-1", 2, 41004, 5201, 50_000_000*4),
			makeTCP4Row("ge-0-0-1", 2, 41002, 5201, 75_000_000*3),
		})
		status.WorkerRuntime = []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 2_000_000_000, ActiveNS: 1_000_000_000},
			{WorkerID: 1, WallNS: 2_000_000_000, ActiveNS: 650_000_000},
			{WorkerID: 2, WallNS: 2_000_000_000, ActiveNS: 400_000_000},
		}
		status.HelperStatusObservationSequence = 4
		b.tick(context.Background())

		if got := nic.activeRuleIDs("ge-0-0-1"); len(got) != 1 {
			t.Fatalf("workerCPUEpoch guard must prevent second cpuSkew move on Q0 before WallNS advances, got %v", got)
		}
	})
}

// FAIL-ON-REVERT (Seats 1 & 2 Finding 6): worker shrink 6->2 purges rules
// targeting queues >= 2, runtime Bound:false purges rules targeting unbound
// queues, and !sawAnyBinding fails closed (zero rules installed).
func TestFlowSteering_WorkerShrink_RuntimeUnbindPurge_AndFailClosedMissingBindings(t *testing.T) {
	t.Run("missing_bindings_fails_closed", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 4, false)

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 4, []string{"ge-0-0-1"})

		status = healthyStatus(makeBoundBindings("ge-0-0-2", 4), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 49001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 49002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(250 * time.Millisecond)
		status = healthyStatus(makeBoundBindings("ge-0-0-2", 4), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 49001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 49002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
			t.Fatalf("!sawAnyBinding must fail closed and install 0 rules, got %v", ids)
		}
	})

	t.Run("worker_shrink_6_to_2_and_runtime_unbind_purge", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 6, false)
		nic.activeRules["ge-0-0-1"] = map[uint32]fakeSteerRule{
			101: {iface: "ge-0-0-1", queue: 1},
			104: {iface: "ge-0-0-1", queue: 4},
			105: {iface: "ge-0-0-1", queue: 5},
			999: {iface: "ge-0-0-1", queue: 0}, // external
		}

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 6, []string{"ge-0-0-1"})
		b.stateMu.Lock()
		b.ifaceProbe["ge-0-0-1"] = flowSteerProbeEntry{status: flowSteerProbeSupported}
		b.managedRules["ge-0-0-1"] = map[flowSteerTuple]*managedFlowRule{
			{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40001, dstPort: 5201}: {ruleID: 101, targetQueue: 1, steeredAt: now},
			{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40004, dstPort: 5201}: {ruleID: 104, targetQueue: 4, steeredAt: now},
			{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40005, dstPort: 5201}: {ruleID: 105, targetQueue: 5, steeredAt: now},
		}
		b.stateMu.Unlock()

		// Shrink workers 6 -> 2: Reconcile queues deletes for 104 and 105 (targetQueue >= 2), keeps 101!
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, 40001, 5201, 1000),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{101, 999}) {
			t.Fatalf("after worker shrink 6->2 active rules = %v, want [101 999]", got)
		}

		// Runtime unbind: queue 1 flips Bound=false -> rule 101 MUST be purged!
		now = now.Add(time.Second)
		status = healthyStatus([]dpuserspace.BindingStatus{
			{Slot: 0, QueueID: 0, WorkerID: 0, Interface: "ge-0-0-1", Bound: true},
			{Slot: 1, QueueID: 1, WorkerID: 1, Interface: "ge-0-0-1", Bound: false},
		}, []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, 40001, 5201, 2000),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("after runtime Bound=false on Q1 active rules = %v, want only external [999]", got)
		}
	})
}

// FAIL-ON-REVERT (Seats 1, 2 & 3 Finding 7 + rollback retry debt):
// ENOSPC breaks move loop & backs off interface, EOPNOTSUPP on addRule disables
// interface permanently, ENOENT on replace proceeds cleanly, transient delete
// errors retry up to 5x, and transient rollback delete failure on !committed
// retains retry debt via executeDeletesOffLock.
func TestFlowSteering_ErrorBackoff_UnparseableID_ENOENTReplace_AndDeleteRetryDebt(t *testing.T) {
	t.Run("enospc_breaks_loop_and_backs_off", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 4, false)
		nic.addErr = unix.ENOSPC

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 4, []string{"ge-0-0-1"})

		makeRows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
			return []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes*mult),
				makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes*mult),
				makeTCP4Row("ge-0-0-1", 0, 40003, 5201, stepBytes*mult),
				makeTCP4Row("ge-0-0-1", 0, 40004, 5201, stepBytes*mult),
			}
		}
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 4), makeRows(1))
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 4), makeRows(2))
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		addCalls := 0
		for _, c := range nic.snapshotCalls() {
			if c.op == "add" {
				addCalls++
			}
		}
		if addCalls != 1 {
			t.Fatalf("ENOSPC must break move loop on 1st failure, got %d add calls", addCalls)
		}

		// Within 10s ENOSPC backoff, subsequent snapshot must attempt 0 adds.
		now = now.Add(2 * time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 4), makeRows(3))
		status.HelperStatusObservationSequence = 3
		b.tick(context.Background())

		addCallsAfter := 0
		for _, c := range nic.snapshotCalls() {
			if c.op == "add" {
				addCallsAfter++
			}
		}
		if addCallsAfter != 1 {
			t.Fatalf("ENOSPC backoff failed: attempted %d add calls within backoff window", addCallsAfter)
		}
	})

	t.Run("eopnotsupp_on_add_disables_interface", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)
		nic.addErr = unix.EOPNOTSUPP

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		// Interface must now be marked permanently unsupported so tick 3 makes 0 NIC calls.
		callsAfter := len(nic.snapshotCalls())
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes*3),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes*3),
		})
		status.HelperStatusObservationSequence = 3
		b.tick(context.Background())
		if got := len(nic.snapshotCalls()); got != callsAfter {
			t.Fatalf("EOPNOTSUPP on addRule must disable interface permanently, got extra calls: %+v",
				nic.snapshotCalls()[callsAfter:])
		}
	})

	t.Run("enoent_replace_proceeds_and_transient_delete_retries", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		oldTime := now.Add(-10 * time.Second)
		b.stateMu.Lock()
		b.ifaceProbe["ge-0-0-1"] = flowSteerProbeEntry{status: flowSteerProbeSupported}
		b.managedRules["ge-0-0-1"] = map[flowSteerTuple]*managedFlowRule{
			{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40001, dstPort: 5201}: {ruleID: 500, targetQueue: 1, steeredAt: oldTime},
			{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40002, dstPort: 5201}: {ruleID: 501, targetQueue: 1, steeredAt: oldTime},
		}
		b.stateMu.Unlock()

		nic.delErr = unix.ENOENT

		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, 40001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 1, 40002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, 40001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 1, 40002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
			t.Fatalf("ENOENT on old-rule delete must allow replacement insert, active=%v calls=%+v",
				ids, nic.snapshotCalls())
		}

		// Transient delete retry debt (EBUSY).
		nic.mu.Lock()
		nic.delErr = unix.EBUSY
		nic.mu.Unlock()

		b.Reconcile(false, 2, []string{"ge-0-0-1"})
		b.tick(context.Background())

		b.stateMu.Lock()
		pending := len(b.pendingDeletes)
		b.stateMu.Unlock()
		if pending == 0 {
			t.Fatal("transient EBUSY delete failure must retain retry debt in pendingDeletes")
		}

		nic.mu.Lock()
		nic.delErr = nil
		nic.mu.Unlock()
		now = now.Add(time.Second)
		b.tick(context.Background())

		b.stateMu.Lock()
		pendingAfter := len(b.pendingDeletes)
		b.stateMu.Unlock()
		if pendingAfter != 0 {
			t.Fatalf("pendingDeletes did not drain after transient EBUSY cleared: %d", pendingAfter)
		}
		if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
			t.Fatalf("expected all managed rules deleted after retry succeeded, active=%v", ids)
		}
	})

	t.Run("rollback_transient_delete_error_retains_retry_debt", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		var b *flowSteeringBalancer
		nic.onCall = func(_ context.Context, call fakeNICCall) {
			if call.op == "add" {
				// Mutate config while addRule is in flight so commitInstalledRule
				// returns false and triggers rollback; inject EBUSY on rollback delete!
				nic.mu.Lock()
				nic.delErr = unix.EBUSY
				nic.mu.Unlock()
				b.Reconcile(false, 2, []string{"ge-0-0-1"})
			}
		}
		b = newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		// Rollback hit EBUSY -> rule must be retained in pendingDeletes, NOT leaked!
		b.stateMu.Lock()
		pending := len(b.pendingDeletes)
		b.stateMu.Unlock()
		if pending != 1 {
			t.Fatalf("transient rollback delete error must keep retry debt in pendingDeletes, got %d", pending)
		}

		// Clear EBUSY and advance past delete retry backoff -> rollback rule drains cleanly!
		nic.mu.Lock()
		nic.delErr = nil
		nic.mu.Unlock()
		now = now.Add(time.Second)
		b.tick(context.Background())

		if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
			t.Fatalf("expected rolled-back rule deleted after EBUSY cleared, active=%v", ids)
		}
	})
}

// FAIL-ON-REVERT (Seats 2 & 3 Finding 8): multi-VRF duplicate baseKey rows sum
// ObservedBytes before diffing, and post-grace ineffective rules (traffic still
// arriving exclusively on queueID != targetQueue) are evicted and backed off.
func TestFlowSteering_MultiVRFBaselineSummingAndPostGraceIneffectiveRuleEviction(t *testing.T) {
	t.Run("multi_vrf_duplicate_basekey_sums_before_diff", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-2", 2, false)

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-2"})

		makeRows := func(v80Bytes uint64) []dpuserspace.FlowWorkerStatus {
			return []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-2.80", 0, 44001, 5201, v80Bytes),
				makeTCP4Row("ge-0-0-2.90", 0, 44001, 5201, 1_000_000),
				makeTCP4Row("ge-0-0-2.80", 0, 44002, 5201, v80Bytes),
			}
		}

		status = healthyStatus(makeBoundBindings("ge-0-0-2", 2), makeRows(10_000_000))
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-2", 2), makeRows(20_000_000))
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if ids := nic.activeRuleIDs("ge-0-0-2"); len(ids) != 1 {
			t.Fatalf("multi-VRF duplicate baseKey summing failed: want 1 steer rule, got %v", ids)
		}
	})

	t.Run("post_grace_ineffective_rule_evicted_and_backed_off", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		for seq := uint64(1); seq <= 2; seq++ {
			if seq > 1 {
				now = now.Add(time.Second)
			}
			status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-1", 0, 44001, 5201, stepBytes*seq),
				makeTCP4Row("ge-0-0-1", 0, 44002, 5201, stepBytes*seq),
			})
			status.HelperStatusObservationSequence = seq
			b.tick(context.Background())
		}
		if ids := nic.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
			t.Fatalf("expected 1 rule installed, got %v", ids)
		}
		var steeredPort uint16
		b.stateMu.Lock()
		for tup := range b.managedRules["ge-0-0-1"] {
			steeredPort = tup.srcPort
		}
		b.stateMu.Unlock()

		for seq := uint64(3); seq <= 6; seq++ {
			now = now.Add(time.Second)
			status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-1", 0, 44001, 5201, stepBytes*seq),
				makeTCP4Row("ge-0-0-1", 0, 44002, 5201, stepBytes*seq),
			})
			status.HelperStatusObservationSequence = seq
			b.tick(context.Background())
		}

		b.stateMu.Lock()
		steeredTuple := flowSteerTuple{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: steeredPort, dstPort: 5201}
		_, stillManaged := b.managedRules["ge-0-0-1"][steeredTuple]
		backoffUntil, backedOff := b.ineffectiveUntil["ge-0-0-1"][steeredTuple]
		b.stateMu.Unlock()
		if stillManaged {
			t.Fatalf("ineffective rule for port %d was not evicted after migration grace", steeredPort)
		}
		if !backedOff || !backoffUntil.After(now) {
			t.Fatalf("evicted ineffective tuple port %d missing backoff (backedOff=%v until=%v now=%v)",
				steeredPort, backedOff, backoffUntil, now)
		}
	})
}

func TestFlowSteering_CooldownPreventsOscillationAndReplacesOldRuleAfterExpiry(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 3, false)

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	const stepBytes = uint64(20_000_000)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return status, nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 3, []string{"ge-0-0-1"})

	status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, 42001, 5201, stepBytes),
		makeTCP4Row("ge-0-0-1", 0, 42002, 5201, stepBytes),
		makeTCP4Row("ge-0-0-1", 2, 42003, 5201, stepBytes),
	})
	status.HelperStatusObservationSequence = 1
	b.tick(context.Background())

	now = now.Add(250 * time.Millisecond)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, 42001, 5201, stepBytes*2),
		makeTCP4Row("ge-0-0-1", 0, 42002, 5201, stepBytes*2),
		makeTCP4Row("ge-0-0-1", 2, 42003, 5201, stepBytes*2),
	})
	status.HelperStatusObservationSequence = 2
	b.tick(context.Background())

	ids := nic.activeRuleIDs("ge-0-0-1")
	if len(ids) != 1 {
		t.Fatalf("expected 1 initial steer rule, got %v", ids)
	}
	firstRuleID := ids[0]
	var steeredPort uint16
	b.stateMu.Lock()
	for tuple := range b.managedRules["ge-0-0-1"] {
		steeredPort = tuple.srcPort
	}
	b.stateMu.Unlock()

	now = now.Add(500 * time.Millisecond)
	b.stateMu.Lock()
	b.managedRules["ge-0-0-1"][flowSteerTuple{
		flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 42099, dstPort: 5201,
	}] = &managedFlowRule{ruleID: 900, targetQueue: 1, steeredAt: now, steeredSnap: 2}
	b.stateMu.Unlock()
	nic.activeRules["ge-0-0-1"][900] = fakeSteerRule{iface: "ge-0-0-1", queue: 1}

	status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes),
		makeTCP4Row("ge-0-0-1", 1, 42099, 5201, stepBytes),
	})
	status.HelperStatusObservationSequence = 3
	b.tick(context.Background())

	now = now.Add(250 * time.Millisecond)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*2),
		makeTCP4Row("ge-0-0-1", 1, 42099, 5201, stepBytes*2),
	})
	status.HelperStatusObservationSequence = 4
	b.tick(context.Background())

	if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{firstRuleID, 900}) {
		t.Fatalf("cooldown violated! active rules = %v, want [%d 900]", got, firstRuleID)
	}

	callsBefore := len(nic.snapshotCalls())
	now = now.Add(5 * time.Second)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*40),
		makeTCP4Row("ge-0-0-1", 1, 42099, 5201, stepBytes*40),
	})
	status.HelperStatusObservationSequence = 5
	b.tick(context.Background())

	newCalls := nic.snapshotCalls()[callsBefore:]
	if len(newCalls) != 2 {
		t.Fatalf("post-cooldown re-steer want 2 NIC calls (delete old + add new), got %+v", newCalls)
	}
	if newCalls[0].op != "delete" || newCalls[0].iface != "ge-0-0-1" || newCalls[0].ruleID != firstRuleID {
		t.Fatalf("first call must delete old rule %d, got %+v", firstRuleID, newCalls[0])
	}
	if newCalls[1].op != "add" || newCalls[1].iface != "ge-0-0-1" {
		t.Fatalf("second call must insert replacement rule, got %+v", newCalls[1])
	}
}

func TestFlowSteering_MaxRuleCap128Enforced(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 4, false)

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return status, nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 4, []string{"ge-0-0-1"})

	b.stateMu.Lock()
	b.managedRules["ge-0-0-1"] = make(map[flowSteerTuple]*managedFlowRule, flowSteerMaxRulesPerIface)
	var baseRows []dpuserspace.FlowWorkerStatus
	for i := 0; i < flowSteerMaxRulesPerIface-1; i++ {
		port := uint16(30000 + i)
		tup := flowSteerTuple{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: port, dstPort: 5201}
		b.managedRules["ge-0-0-1"][tup] = &managedFlowRule{ruleID: uint32(1000 + i), targetQueue: 1, steeredAt: now, steeredSnap: 1}
		baseRows = append(baseRows, makeTCP4Row("ge-0-0-1", 1, port, 5201, 1000))
	}
	b.stateMu.Unlock()

	const stepBytes = uint64(20_000_000)
	tickRows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
		rows := append([]dpuserspace.FlowWorkerStatus(nil), baseRows...)
		for i := 0; i < 4; i++ {
			rows = append(rows, makeTCP4Row("ge-0-0-1", 0, uint16(45000+i), 5201, stepBytes*mult))
		}
		return rows
	}

	status = healthyStatus(makeBoundBindings("ge-0-0-1", 4), tickRows(1))
	status.HelperStatusObservationSequence = 1
	b.tick(context.Background())

	now = now.Add(250 * time.Millisecond)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 4), tickRows(2))
	status.HelperStatusObservationSequence = 2
	b.tick(context.Background())

	b.stateMu.Lock()
	ruleCount := len(b.managedRules["ge-0-0-1"])
	b.stateMu.Unlock()
	if ruleCount != flowSteerMaxRulesPerIface {
		t.Fatalf("managed rule count = %d, want capped at %d", ruleCount, flowSteerMaxRulesPerIface)
	}
	if added := len(nic.activeRuleIDs("ge-0-0-1")); added != 1 {
		t.Fatalf("expected exactly 1 newly installed rule to reach cap 128, got %d", added)
	}
}

func TestFlowSteering_VLANSubinterfaceMapsToParentWithoutVLANArg(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-2", 2, false)

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return status, nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 2, []string{"ge-0-0-2"})

	const stepBytes = uint64(20_000_000)
	makeRows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
		return []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-2.80", 0, 46001, 5201, stepBytes*mult),
			makeTCP4Row("ge-0-0-2.80", 0, 46002, 5201, stepBytes*mult),
		}
	}
	status = healthyStatus(makeBoundBindings("ge-0-0-2", 2), makeRows(1))
	status.HelperStatusObservationSequence = 1
	b.tick(context.Background())

	now = now.Add(250 * time.Millisecond)
	status = healthyStatus(makeBoundBindings("ge-0-0-2", 2), makeRows(2))
	status.HelperStatusObservationSequence = 2
	b.tick(context.Background())

	ids := nic.activeRuleIDs("ge-0-0-2")
	if len(ids) != 1 {
		t.Fatalf("expected 1 rule on parent physical netdev ge-0-0-2, got %v", ids)
	}
	rule := nic.activeRules["ge-0-0-2"][ids[0]]
	if rule.iface != "ge-0-0-2" {
		t.Fatalf("rule must target physical parent ge-0-0-2, got %+v", rule)
	}
	// Verify binary encoding sets zero FLOW_EXT / vlan_tci bytes.
	buf, err := encodeRxNFCInsert(rule.tuple, rule.queue, ids[0])
	if err != nil {
		t.Fatalf("encodeRxNFCInsert error: %v", err)
	}
	if ft := binary.NativeEndian.Uint32(buf[ethtoolFSFlowTypeOff : ethtoolFSFlowTypeOff+4]); ft != ethtoolTCPV4Flow {
		t.Fatalf("encoded flow_type = 0x%x, want TCP_V4_FLOW without FLOW_EXT", ft)
	}
}

func TestFlowSteering_AllFourFlowTypesAndTupleValidation(t *testing.T) {
	cases := []struct {
		name         string
		input        dpuserspace.FlowTupleStatus
		wantOK       bool
		wantFlowType uint32
		wantSrcIP    string
		wantDstIP    string
	}{
		{
			name: "tcp4",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
				SrcIP: "10.0.61.102", DstIP: "172.16.80.200", SrcPort: 45120, DstPort: 5201,
			},
			wantOK: true, wantFlowType: ethtoolTCPV4Flow,
			wantSrcIP: "10.0.61.102", wantDstIP: "172.16.80.200",
		},
		{
			name: "udp4",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET, Protocol: unix.IPPROTO_UDP,
				SrcIP: "192.0.2.1", DstIP: "198.51.100.2", SrcPort: 50000, DstPort: 5201,
			},
			wantOK: true, wantFlowType: ethtoolUDPV4Flow,
			wantSrcIP: "192.0.2.1", wantDstIP: "198.51.100.2",
		},
		{
			name: "tcp6",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET6, Protocol: unix.IPPROTO_TCP,
				SrcIP: "2001:db8:0:0::1", DstIP: "2001:db8:1::2", SrcPort: 55000, DstPort: 5201,
			},
			wantOK: true, wantFlowType: ethtoolTCPV6Flow,
			wantSrcIP: "2001:db8::1", wantDstIP: "2001:db8:1::2",
		},
		{
			name: "udp6",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET6, Protocol: unix.IPPROTO_UDP,
				SrcIP: "fd00::10", DstIP: "fd00::20", SrcPort: 60000, DstPort: 5201,
			},
			wantOK: true, wantFlowType: ethtoolUDPV6Flow,
			wantSrcIP: "fd00::10", wantDstIP: "fd00::20",
		},
		{
			name: "reject_icmp",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET, Protocol: unix.IPPROTO_ICMP,
				SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1, DstPort: 1,
			},
			wantOK: false,
		},
		{
			name: "reject_zero_port",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
				SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 0, DstPort: 5201,
			},
			wantOK: false,
		},
		{
			name: "reject_unspecified_v4",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
				SrcIP: "0.0.0.0", DstIP: "10.0.0.2", SrcPort: 1234, DstPort: 5201,
			},
			wantOK: false,
		},
		{
			name: "reject_unspecified_v6",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET6, Protocol: unix.IPPROTO_UDP,
				SrcIP: "::", DstIP: "2001:db8::2", SrcPort: 1234, DstPort: 5201,
			},
			wantOK: false,
		},
		{
			name: "reject_family_mismatch",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET6, Protocol: unix.IPPROTO_TCP,
				SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1234, DstPort: 5201,
			},
			wantOK: false,
		},
		{
			name: "reject_v4_mapped_v6",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: unix.AF_INET6, Protocol: unix.IPPROTO_TCP,
				SrcIP: "::ffff:10.0.0.1", DstIP: "::ffff:10.0.0.2", SrcPort: 1234, DstPort: 5201,
			},
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tup, ok := parseFlowSteerTuple(tc.input)
			if ok != tc.wantOK {
				t.Fatalf("parseFlowSteerTuple(%+v) ok = %v, want %v", tc.input, ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if tup.srcIP != tc.wantSrcIP || tup.dstIP != tc.wantDstIP {
				t.Fatalf("canonical IPs = (%s, %s), want (%s, %s)", tup.srcIP, tup.dstIP, tc.wantSrcIP, tc.wantDstIP)
			}
			buf, err := encodeRxNFCInsert(tup, 3, 100)
			if err != nil {
				t.Fatalf("encodeRxNFCInsert error: %v", err)
			}
			if got := binary.NativeEndian.Uint32(buf[ethtoolFSFlowTypeOff : ethtoolFSFlowTypeOff+4]); got != tc.wantFlowType {
				t.Fatalf("encoded flow_type = 0x%x, want 0x%x", got, tc.wantFlowType)
			}
			if got := binary.NativeEndian.Uint64(buf[ethtoolFSRingCookieOff : ethtoolFSRingCookieOff+8]); got != 3 {
				t.Fatalf("encoded ring_cookie = %d, want 3", got)
			}
		})
	}
}

func TestFlowSteering_KillSwitchInterfaceRemovalAndStopDeleteOnlyOwnedRules(t *testing.T) {
	setup := func(t *testing.T) (*fakeFlowSteerNIC, *flowSteeringBalancer, uint32, uint32) {
		t.Helper()
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)
		nic.setSupported("ge-0-0-2", 2, false)
		nic.activeRules["ge-0-0-1"] = map[uint32]fakeSteerRule{999: {iface: "ge-0-0-1"}}
		nic.activeRules["ge-0-0-2"] = map[uint32]fakeSteerRule{998: {iface: "ge-0-0-2"}}

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1", "ge-0-0-2"})

		makeStatus := func(mult uint64) dpuserspace.ProcessStatus {
			bindings := append(makeBoundBindings("ge-0-0-1", 2), makeBoundBindings("ge-0-0-2", 2)...)
			s := healthyStatus(bindings, []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-1", 0, 47001, 5201, stepBytes*mult),
				makeTCP4Row("ge-0-0-1", 0, 47002, 5201, stepBytes*mult),
				makeTCP4Row("ge-0-0-2", 0, 48001, 5201, stepBytes*mult),
				makeTCP4Row("ge-0-0-2", 0, 48002, 5201, stepBytes*mult),
			})
			s.HelperStatusObservationSequence = mult
			return s
		}
		status = makeStatus(1)
		b.tick(context.Background())
		now = now.Add(250 * time.Millisecond)
		status = makeStatus(2)
		b.tick(context.Background())

		ids1 := nic.activeRuleIDs("ge-0-0-1")
		ids2 := nic.activeRuleIDs("ge-0-0-2")
		if len(ids1) != 2 || len(ids2) != 2 {
			t.Fatalf("setup failed: active rules ge-0-0-1=%v ge-0-0-2=%v", ids1, ids2)
		}
		return nic, b, ids1[0], ids2[0]
	}

	t.Run("rss_disabled_kill_switch", func(t *testing.T) {
		nic, b, _, _ := setup(t)
		b.Reconcile(false, 2, []string{"ge-0-0-1", "ge-0-0-2"})
		b.tick(context.Background())
		if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("ge-0-0-1 active rules = %v, want only external [999]", got)
		}
		if got := nic.activeRuleIDs("ge-0-0-2"); !reflect.DeepEqual(got, []uint32{998}) {
			t.Fatalf("ge-0-0-2 active rules = %v, want only external [998]", got)
		}
	})

	t.Run("workers_reduced_to_1", func(t *testing.T) {
		nic, b, _, _ := setup(t)
		b.Reconcile(true, 1, []string{"ge-0-0-1", "ge-0-0-2"})
		b.tick(context.Background())
		if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("workers=1 ge-0-0-1 active rules = %v, want [999]", got)
		}
		if got := nic.activeRuleIDs("ge-0-0-2"); !reflect.DeepEqual(got, []uint32{998}) {
			t.Fatalf("workers=1 ge-0-0-2 active rules = %v, want [998]", got)
		}
	})

	t.Run("interface_removed_from_allowlist", func(t *testing.T) {
		nic, b, owned1, _ := setup(t)
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.tick(context.Background())
		if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{owned1, 999}) {
			t.Fatalf("retained ge-0-0-1 active rules = %v, want [%d 999]", got, owned1)
		}
		if got := nic.activeRuleIDs("ge-0-0-2"); !reflect.DeepEqual(got, []uint32{998}) {
			t.Fatalf("removed ge-0-0-2 active rules = %v, want only external [998]", got)
		}
	})

	t.Run("stop_cleans_up_and_joins_goroutine", func(t *testing.T) {
		nic, b, _, _ := setup(t)
		b.tickInterval = 5 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		b.Start(ctx)
		time.Sleep(20 * time.Millisecond)

		b.Stop()
		b.Stop() // idempotent

		if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("after Stop ge-0-0-1 active rules = %v, want [999]", got)
		}
		if got := nic.activeRuleIDs("ge-0-0-2"); !reflect.DeepEqual(got, []uint32{998}) {
			t.Fatalf("after Stop ge-0-0-2 active rules = %v, want [998]", got)
		}
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.tick(context.Background())
		if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("late Reconcile/tick after Stop modified rules: %v", got)
		}
	})
}

// FAIL-ON-REVERT (Seats 1 & 3 Findings 2 & 3):
//  1. Reconcile() MUST NOT block when tick() is stuck inside an ioctl call
//     (proving stateMu is never held across I/O so applySem cannot wedge).
//  2. stopFlowSteeringWithBudget(0) MUST return false immediately and latch
//     shutdown so Run()'s subsequent defer d.stopFlowSteering() is a 0 ns no-op (#19108).
func TestFlowSteering_NonBlockingReconcileAndBoundedShutdown19108(t *testing.T) {
	inIoctl := make(chan struct{}, 1)
	releaseIoctl := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(releaseIoctl) }) }
	t.Cleanup(unblock)

	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 2, false)
	nic.onCall = func(ctx context.Context, _ fakeNICCall) {
		select {
		case inIoctl <- struct{}{}:
		default:
		}
		select {
		case <-releaseIoctl:
		case <-ctx.Done():
		}
	}

	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil), nil
	})
	b.tickInterval = 5 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := &Daemon{
		daemonCtx:    ctx,
		flowSteering: b,
	}
	d.reconcileFlowSteering(true, 2, []string{"ge-0-0-1"})

	select {
	case <-inIoctl:
	case <-time.After(time.Second):
		t.Fatal("background goroutine never entered NIC ioctl")
	}

	reconcileStart := time.Now()
	d.reconcileFlowSteering(false, 2, []string{"ge-0-0-1"})
	if elapsed := time.Since(reconcileStart); elapsed > 50*time.Millisecond {
		t.Fatalf("Reconcile() blocked for %v while ioctl was in flight (stateMu held across I/O!)", elapsed)
	}

	stopStart := time.Now()
	if ok := d.stopFlowSteeringWithBudget(0); ok {
		t.Fatal("stopFlowSteeringWithBudget(0) returned true with exhausted budget")
	}
	d.stopFlowSteering()
	if elapsed := time.Since(stopStart); elapsed > 50*time.Millisecond {
		t.Fatalf("stopFlowSteeringWithBudget(0) + deferred stopFlowSteering took %v (#19108)", elapsed)
	}
	unblock()
}

// FAIL-ON-REVERT (Seats 2 & 3 Finding 8): dataplane.Unwrap resolves wrapped
// userspace adapters in userspaceDataplaneStatus, and nil/unarmed safety holds.
type fakeLiveUnwrapperDP struct {
	dataplane.RuntimeDataPlane
	inner any
}

func (w fakeLiveUnwrapperDP) Unwrap() any { return w.inner }

type fakeUserspaceStatusOnly struct {
	status dpuserspace.ProcessStatus
}

func (f fakeUserspaceStatusOnly) Status() (dpuserspace.ProcessStatus, error) {
	return f.status, nil
}

func TestDaemonFlowSteeringLifecycle_UnwrapAndBootstrapSafety(t *testing.T) {
	var nilDaemon *Daemon
	if _, err := nilDaemon.userspaceDataplaneStatus(); !errors.Is(err, errFlowSteerNoUserspaceDP) {
		t.Fatalf("nil daemon status err = %v, want errFlowSteerNoUserspaceDP", err)
	}
	nilDaemon.reconcileFlowSteering(true, 6, []string{"ge-0-0-1"})
	nilDaemon.cancelFlowSteering()
	nilDaemon.stopFlowSteering()

	d := &Daemon{}
	wantStatus := dpuserspace.ProcessStatus{PID: 4242, CtrlEnabled: true}
	d.dpCell.Store(&dpSlot{v: fakeLiveUnwrapperDP{inner: fakeUserspaceStatusOnly{status: wantStatus}}})
	gotStatus, err := d.userspaceDataplaneStatus()
	if err != nil {
		t.Fatalf("userspaceDataplaneStatus via dataplane.Unwrap failed: %v", err)
	}
	if gotStatus.PID != 4242 || !gotStatus.CtrlEnabled {
		t.Fatalf("userspaceDataplaneStatus = %+v, want PID=4242 CtrlEnabled=true", gotStatus)
	}

	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 2, false)
	nic.activeRules["ge-0-0-1"] = map[uint32]fakeSteerRule{
		101: {iface: "ge-0-0-1", queue: 1},
		999: {iface: "ge-0-0-1", queue: 0},
	}

	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return dpuserspace.ProcessStatus{}, errFlowSteerNoUserspaceDP
	})
	b.tickInterval = 5 * time.Millisecond
	b.managedRules["ge-0-0-1"] = map[flowSteerTuple]*managedFlowRule{
		{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40000, dstPort: 5201}: {
			ruleID: 101, targetQueue: 1, steeredAt: time.Now(),
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.daemonCtx = ctx
	d.flowSteering = b

	d.reconcileFlowSteering(true, 2, []string{"ge-0-0-1"})
	d.cancelFlowSteering()
	d.stopFlowSteering()

	if got := nic.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
		t.Fatalf("stopFlowSteering active rules = %v, want only external [999]", got)
	}
	d.reconcileFlowSteering(true, 2, []string{"ge-0-0-1"})
	if d.flowSteering != nil {
		t.Fatal("reconcileFlowSteering must stay latched nil after stopFlowSteering")
	}
}

func TestFlowSteering_MidProbeDisablePreventsEthtoolKAndConcurrentStopJoins(t *testing.T) {
	t.Run("mid_probe_disable_prevents_sfeatures", func(t *testing.T) {
		// Use the real ioctlFlowSteerNIC wired to fakeEthtoolKernel to verify
		// end-to-end that Reconcile(false) landing during GFEATURES aborts
		// BEFORE ETHTOOL_SFEATURES!
		k := newMlx5FakeKernel(false)
		var b *flowSteeringBalancer
		k.onIoctl = func(cmd uint32, _ string, _ []byte) error {
			if cmd == ethtoolGFeatures {
				b.Reconcile(false, 2, []string{"ge-0-0-1"})
			}
			return nil
		}
		nic := &ioctlFlowSteerNIC{
			ioctlFn:      k.handle,
			queueCountFn: func(string) (int, error) { return 2, nil },
		}

		b = newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil), nil
		})
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.tick(context.Background())

		if slices.Contains(k.cmds, uint32(ethtoolSFeatures)) {
			t.Fatalf("ETHTOOL_SFEATURES must not run after Reconcile(false) mid-probe: cmds=%#x", k.cmds)
		}
		if k.active[38] {
			t.Fatal("rx-ntuple-filter must stay off after mid-probe Reconcile(false)")
		}
	})

	t.Run("concurrent_stop_both_wait_for_goroutine_exit", func(t *testing.T) {
		inIoctl := make(chan struct{}, 1)
		release := make(chan struct{})
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)
		nic.onCall = func(_ context.Context, _ fakeNICCall) {
			select {
			case inIoctl <- struct{}{}:
			default:
			}
			<-release // deliberately ignores ctx so goroutine stays alive until release!
		}

		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil), nil
		})
		b.tickInterval = 5 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.Start(ctx)

		select {
		case <-inIoctl:
		case <-time.After(time.Second):
			t.Fatal("goroutine did not enter NIC ioctl")
		}

		done1 := make(chan bool, 1)
		done2 := make(chan bool, 1)
		go func() { done1 <- b.StopWithBudget(time.Second) }()
		go func() { done2 <- b.StopWithBudget(time.Second) }()

		select {
		case <-done1:
			t.Fatal("caller 1 returned before goroutine exited")
		case <-done2:
			t.Fatal("caller 2 returned before goroutine exited")
		case <-time.After(30 * time.Millisecond):
		}

		close(release)
		if !<-done1 || !<-done2 {
			t.Fatal("expected both concurrent StopWithBudget callers to succeed once goroutine exits")
		}
	})
}

func TestDaemonFlowSteering_BootstrapDisarmAndApplyTailNilDataplaneGate(t *testing.T) {
	nic := newFakeFlowSteerNIC()
	nic.setSupported("ge-0-0-1", 2, false)
	nic.activeRules["ge-0-0-1"] = map[uint32]fakeSteerRule{101: {iface: "ge-0-0-1", queue: 1}}

	b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
		return dpuserspace.ProcessStatus{}, errFlowSteerNoUserspaceDP
	})
	b.Reconcile(true, 2, []string{"ge-0-0-1"})
	b.stateMu.Lock()
	b.managedRules["ge-0-0-1"] = map[flowSteerTuple]*managedFlowRule{
		{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40000, dstPort: 5201}: {
			ruleID: 101, targetQueue: 1, steeredAt: time.Now(),
		},
	}
	b.stateMu.Unlock()

	d := &Daemon{flowSteering: b}
	d.reconcileFlowSteering(false, 0, nil)
	b.tick(context.Background())

	if got := nic.activeRuleIDs("ge-0-0-1"); len(got) != 0 {
		t.Fatalf("bootstrap disarm did not delete managed rules: %v", got)
	}
	if d.flowSteeringStopped {
		t.Fatal("bootstrap disarm must NOT permanently latch flowSteeringStopped")
	}

	d2 := &Daemon{}
	d2.reconcileFlowSteering(true && d2.dataplane() != nil, 6, []string{"ge-0-0-1"})
	if d2.flowSteering != nil {
		t.Fatal("reconcileFlowSteering with nil dataplane must not allocate/start balancer")
	}
}
