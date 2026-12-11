package daemon

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// fakeFlowSteerExecutor deterministically emulates ethtool -k/-K/-n/-N and
// sysfs queue counts for unit testing without invoking the real binary.
type fakeFlowSteerExecutor struct {
	mu          sync.Mutex
	queues      map[string]int
	queueErrs   map[string]error
	ethtoolK    map[string][]byte
	ethtoolKErr map[string]error
	setNtuple   map[string]error
	ethtoolN    map[string][]byte
	ethtoolNErr map[string]error
	addOut      []byte // optional override for -N add stdout
	addErr      error
	delOut      []byte // optional override for -N delete stdout
	delErr      error
	onRun       func(ctx context.Context, args []string) // optional hook (called unlocked)
	nextRuleID  uint32
	calls       [][]string
	activeRules map[string]map[uint32][]string // iface -> ruleID -> args
}

func newFakeFlowSteerExecutor() *fakeFlowSteerExecutor {
	return &fakeFlowSteerExecutor{
		queues:      make(map[string]int),
		queueErrs:   make(map[string]error),
		ethtoolK:    make(map[string][]byte),
		ethtoolKErr: make(map[string]error),
		setNtuple:   make(map[string]error),
		ethtoolN:    make(map[string][]byte),
		ethtoolNErr: make(map[string]error),
		nextRuleID:  100,
		activeRules: make(map[string]map[uint32][]string),
	}
}

func (f *fakeFlowSteerExecutor) runEthtool(ctx context.Context, args ...string) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	f.mu.Lock()
	hook := f.onRun
	f.mu.Unlock()
	if hook != nil {
		hook(ctx, args)
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	cp := append([]string(nil), args...)
	f.calls = append(f.calls, cp)

	if len(args) < 2 {
		return nil, fmt.Errorf("short ethtool argv: %v", args)
	}
	flag, iface := args[0], args[1]
	switch flag {
	case "-k":
		if err := f.ethtoolKErr[iface]; err != nil {
			return nil, err
		}
		if out, ok := f.ethtoolK[iface]; ok {
			return out, nil
		}
		return nil, &exec.Error{Name: "ethtool", Err: exec.ErrNotFound}
	case "-K":
		if err := f.setNtuple[iface]; err != nil {
			return []byte("Cannot change ntuple-filters"), err
		}
		f.ethtoolK[iface] = []byte("Features for " + iface + ":\nntuple-filters: on\n")
		return nil, nil
	case "-n":
		if err := f.ethtoolNErr[iface]; err != nil {
			return []byte("Cannot get RX classification rules: Operation not supported"), err
		}
		if out, ok := f.ethtoolN[iface]; ok {
			return out, nil
		}
		return []byte("6 RX rings available\nTotal 0 rules\n"), nil
	case "-N":
		if len(args) >= 4 && args[2] == "delete" {
			if f.delErr != nil {
				out := f.delOut
				if len(out) == 0 {
					out = []byte("delete failed")
				}
				return out, f.delErr
			}
			id64, err := strconv.ParseUint(args[3], 10, 32)
			if err != nil {
				return nil, err
			}
			if m := f.activeRules[iface]; m != nil {
				delete(m, uint32(id64))
			}
			return nil, nil
		}
		if f.addErr != nil {
			out := f.addOut
			if len(out) == 0 {
				out = []byte("rmgr: Cannot insert RX class rule: Invalid argument")
			}
			return out, f.addErr
		}
		id := f.nextRuleID
		f.nextRuleID++
		if f.activeRules[iface] == nil {
			f.activeRules[iface] = make(map[uint32][]string)
		}
		f.activeRules[iface][id] = cp
		if f.addOut != nil {
			return f.addOut, nil
		}
		return []byte(fmt.Sprintf("Added rule with ID %d\n", id)), nil
	default:
		return nil, fmt.Errorf("unexpected ethtool flag %q", flag)
	}
}

func (f *fakeFlowSteerExecutor) readQueueCount(iface string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.queueErrs[iface]; err != nil {
		return 0, err
	}
	return f.queues[iface], nil
}

func (f *fakeFlowSteerExecutor) snapshotCalls() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = append([]string(nil), c...)
	}
	return out
}

func (f *fakeFlowSteerExecutor) activeRuleIDs(iface string) []uint32 {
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
			AddrFamily: syscall.AF_INET,
			Protocol:   syscall.IPPROTO_TCP,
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
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 6
	execer.ethtoolK["ge-0-0-1"] = []byte("Features for ge-0-0-1:\nrx-checksumming: on\nntuple-filters: off\nreceive-hashing: on\n")

	statusPolls := 0
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
		statusPolls++
		return healthyStatus(makeBoundBindings("ge-0-0-1", 6), nil), nil
	})
	b.Reconcile(true, 6, []string{"ge-0-0-1"})

	b.tick(context.Background())
	calls := execer.snapshotCalls()
	wantCalls := [][]string{
		{"-k", "ge-0-0-1"},
		{"-K", "ge-0-0-1", "ntuple", "on"},
		{"-n", "ge-0-0-1"},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("probe calls = %v, want %v", calls, wantCalls)
	}
	if statusPolls != 1 {
		t.Fatalf("statusPolls = %d, want 1", statusPolls)
	}

	// Second tick must reuse cached capability with zero additional probe calls.
	b.tick(context.Background())
	if got := len(execer.snapshotCalls()); got != len(wantCalls) {
		t.Fatalf("second tick issued unexpected ethtool calls: %v", execer.snapshotCalls())
	}
	if statusPolls != 2 {
		t.Fatalf("statusPolls = %d, want 2", statusPolls)
	}
}

func TestFlowSteering_CapabilityProbe_AlreadyOnSkipsEnable(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 6
	execer.ethtoolK["ge-0-0-1"] = []byte("Features for ge-0-0-1:\nntuple-filters: on\n")

	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
		return healthyStatus(makeBoundBindings("ge-0-0-1", 6), nil), nil
	})
	b.Reconcile(true, 6, []string{"ge-0-0-1"})
	b.tick(context.Background())

	want := [][]string{
		{"-k", "ge-0-0-1"},
		{"-n", "ge-0-0-1"},
	}
	if got := execer.snapshotCalls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestFlowSteering_CapabilityProbe_PermanentUnsupportedAndTransientRetryBackoff(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["virt0"] = 4
	execer.queues["broken0"] = 4
	execer.queues["missing0"] = 4
	execer.queues["flaky0"] = 4
	execer.ethtoolK["virt0"] = []byte("Features for virt0:\nntuple-filters: off [fixed]\n")
	execer.ethtoolK["broken0"] = []byte("Features for broken0:\nntuple-filters: on\n")
	execer.ethtoolNErr["broken0"] = syscall.EOPNOTSUPP
	execer.ethtoolKErr["flaky0"] = syscall.EBUSY // transient!

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	statusPolls := 0
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
		statusPolls++
		return healthyStatus(makeBoundBindings("flaky0", 4), nil), nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 4, []string{"virt0", "broken0", "missing0", "flaky0"})

	b.tick(context.Background())
	if statusPolls != 0 {
		t.Fatalf("expected 0 status polls before any interface is supported, got %d", statusPolls)
	}
	for _, c := range execer.snapshotCalls() {
		if c[0] == "-K" || c[0] == "-N" {
			t.Fatalf("failed/unsupported interfaces must never run -K or -N: %v", c)
		}
	}

	// Within 2s backoff, flaky0 must NOT retry and permanent-unsupported interfaces must NOT retry.
	callsAfterFirst := len(execer.snapshotCalls())
	now = now.Add(1 * time.Second)
	b.tick(context.Background())
	if got := len(execer.snapshotCalls()); got != callsAfterFirst {
		t.Fatalf("probe retried before backoff elapsed: %v", execer.snapshotCalls()[callsAfterFirst:])
	}

	// After 2s backoff, flaky0 recovers and probes cleanly; virt0/broken0/missing0 stay permanently skipped.
	execer.mu.Lock()
	delete(execer.ethtoolKErr, "flaky0")
	execer.ethtoolK["flaky0"] = []byte("Features for flaky0:\nntuple-filters: on\n")
	execer.mu.Unlock()

	now = now.Add(2 * time.Second)
	b.tick(context.Background())
	newCalls := execer.snapshotCalls()[callsAfterFirst:]
	wantRetry := [][]string{{"-k", "flaky0"}, {"-n", "flaky0"}}
	if !reflect.DeepEqual(newCalls, wantRetry) {
		t.Fatalf("post-backoff retry calls = %v, want %v", newCalls, wantRetry)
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
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 6
	execer.ethtoolK["ge-0-0-1"] = []byte("Features for ge-0-0-1:\nntuple-filters: on\n")

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	initialQueue := []uint32{0, 1, 1, 2, 2, 2, 3, 3, 3, 3, 3, 3}
	basePort := uint16(40000)
	const bytesPerTick = uint64(25_000_000) // 800 Mbps over 250ms

	var currentStatus dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
		t.Fatalf("tick 1 (baseline) must install 0 rules, got %v", ids)
	}

	// Tick 2 (+250ms): all 12 flows at 800 Mbps -> 5 moves in ONE tick.
	now = now.Add(250 * time.Millisecond)
	currentStatus = healthyStatus(makeBoundBindings("ge-0-0-1", 6), buildRows(initialQueue, 2))
	currentStatus.HelperStatusObservationSequence = 2
	b.tick(context.Background())

	idsAfterTick2 := execer.activeRuleIDs("ge-0-0-1")
	if len(idsAfterTick2) != 5 {
		t.Fatalf("want exactly 5 rules in 1 tick for [1,2,3,6,0,0]->[2,2,2,2,2,2], got %d: %v",
			len(idsAfterTick2), execer.snapshotCalls())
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
	// on their OLD queue (stale 65ms flow-cache publish + ethtool latency) alongside
	// brand-new rows (first baseline) on their TARGET queues. Grace pinning must
	// attribute them strictly to targetQueue -> ZERO overshoot!
	now = now.Add(250 * time.Millisecond)
	var tick3Rows []dpuserspace.FlowWorkerStatus
	for i := range postSteerQueue {
		if postSteerQueue[i] == initialQueue[i] {
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", postSteerQueue[i], basePort+uint16(i), 5201, bytesPerTick*3))
		} else {
			// +5 MB tail delta on old queue!
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", initialQueue[i], basePort+uint16(i), 5201, bytesPerTick*2+5_000_000))
			// Brand-new row on steered target queue (no prior baseline yet).
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", postSteerQueue[i], basePort+uint16(i), 5201, bytesPerTick))
		}
	}
	currentStatus = healthyStatus(makeBoundBindings("ge-0-0-1", 6), tick3Rows)
	currentStatus.HelperStatusObservationSequence = 3
	b.tick(context.Background())

	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 5 {
		t.Fatalf("tick 3 old-queue tail delta caused overshoot: got %d rules, want 5; calls=%v",
			len(ids), execer.snapshotCalls())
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

	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 5 {
		t.Fatalf("tick 4 steady balanced changed rule count: got %d, want 5", len(ids))
	}
}

// FAIL-ON-REVERT (Seats 1 & 3 Finding 1): Manager.Status() caches snapshots at
// 1 Hz. Four 250ms ticks observing the SAME HelperStatusObservationSequence
// must deduplicate so (a) a 20 Mbps mouse flow over 1s is NOT inflated 4x to
// 80 Mbps, (b) absent rules are NOT GC'd after 1 cached snapshot, and (c)
// migration grace is measured in distinct snapshots (>=3) / 3.5s.
func TestFlowSteering_Cached1HzStatusDedup_NoRateInflationNoPrematureGC(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 2
	execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

	// Three more 250ms ticks see the EXACT SAME cached snapshot seq=1 (t=0.25, 0.50, 0.75).
	// Without dedup, b.prevBytes.at would advance to t=0.75 and seq=2 at t=1.00 would
	// divide 1s of bytes (2.5 MB) by 0.25s = 80 Mbps (false elephant!).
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

	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
		t.Fatalf("1 Hz cached status dedup failed: 20 Mbps mice falsely inflated to elephant: rules=%v", ids)
	}

	// Now install a managed rule (using two 100 Mbps elephants at seq=3,4) and verify
	// 4 ticks of the SAME empty snapshot seq=5 count as only 1 missed snapshot, NOT 4!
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
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("expected 1 elephant rule installed, got %v", ids)
	}

	// Single empty snapshot seq=5 observed across 6 consecutive 250ms ticks -> must
	// count as ONLY 1 missed snapshot (rule MUST survive!).
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
	status.HelperStatusMeasurementSequence = uint64Ptr(5)
	for i := 0; i < 6; i++ {
		now = now.Add(250 * time.Millisecond)
		b.tick(context.Background())
	}
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("duplicate cached snapshot seq=5 prematurely GC'd rule: active=%v", ids)
	}

	// 3 more DISTINCT empty snapshots (seq=6, 7, 8) reach 4 total missed snapshots -> GC fires!
	for seq := uint64(6); seq <= 8; seq++ {
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
		status.HelperStatusMeasurementSequence = uint64Ptr(seq)
		b.tick(context.Background())
	}
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
		t.Fatalf("after 4 distinct missed snapshots rule must be GC'd, still active: %v", ids)
	}
}

// FAIL-ON-REVERT (Seats 1 & 3 Finding 1 + Finding 8): stale, unarmed, link_cycle,
// and truncated snapshots must skip GC and rebalancing; truncated snapshots must
// preserve b.prevBytes for omitted flows; cached deny rows must be skipped.
func TestFlowSteering_StaleUnarmedLinkCycleTruncatedAndDenyGuards(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 2
	execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
		return status, nil
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 2, []string{"ge-0-0-1"})

	// Seed 1 managed rule so we can verify GC is suppressed across guarded states.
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
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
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
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("stale snapshots must not GC rules: active=%v", ids)
	}

	// 2. Unarmed (!CtrlEnabled) and link_cycle snapshots (5 distinct each) must NOT GC.
	for i := uint64(8); i <= 12; i++ {
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
		status.CtrlEnabled = false
		status.CtrlHoldReasons = []string{"link_cycle"}
		status.HelperStatusObservationSequence = i
		b.tick(context.Background())
	}
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
		t.Fatalf("link_cycle/unarmed snapshots must not GC rules: active=%v", ids)
	}

	// 3. Truncated snapshots (5 distinct empty snapshots) must NOT GC and must NOT wipe prevBytes.
	b.stateMu.Lock()
	prevBeforeTrunc := len(b.prevBytes)
	b.stateMu.Unlock()
	if prevBeforeTrunc == 0 {
		t.Fatal("expected non-empty prevBytes before truncation test")
	}
	for i := uint64(13); i <= 17; i++ {
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
		status.FlowWorkerMapTruncated = true
		status.HelperStatusObservationSequence = i
		b.tick(context.Background())
	}
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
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
	status.HelperStatusObservationSequence = 18
	b.tick(context.Background())
	now = now.Add(time.Second)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 0, unsteeredPort, 5201, stepBytes*4),
		makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*4),
		denyRow(49901, stepBytes*2),
		denyRow(49902, stepBytes*2),
		denyRow(49903, stepBytes*2),
	})
	status.HelperStatusObservationSequence = 19
	b.tick(context.Background())
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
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
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 2
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		// All 3 flows are equal 1 Gbps (125 MB/s): Q0=[1G, 1G] (sum=2G, 90% CPU),
		// Q1=[1G] (sum=1G, 40% CPU). Moving 1G -> Q1 gives 2G >= 0.85*2G -> NO move!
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

		if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
			t.Fatalf("homogeneous [2,1] must not ping-pong under cpuSkew, got rules=%v", ids)
		}
	})

	t.Run("heterogeneous_2_1_picks_best_fit_and_respects_cpu_epoch", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 3
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 3, []string{"ge-0-0-1"})

		// Q0: port 41001 = 1.8 Gbps (225 MB/s), port 41002 = 0.6 Gbps (75 MB/s) -> sum 2.4G, 90% CPU.
		// Q1: port 41003 = 0.4 Gbps (50 MB/s) -> 55% CPU.
		// Q2: port 41004 = 0.4 Gbps (50 MB/s) -> 30% CPU (lowest CPU tie-break!).
		// Hysteresis 0.85 * 2.4G = 2.04G:
		//   - moving 1.8G -> Q2 gives 2.2G >= 2.04G (REJECTED)
		//   - moving 0.6G -> Q2 gives 1.0G < 2.04G (BEST-FIT! peak 1.8G < 2.4G)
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

		ids := execer.activeRuleIDs("ge-0-0-1")
		if len(ids) != 1 {
			t.Fatalf("expected 1 best-fit cpuSkew rule, got %d (%v)", len(ids), execer.snapshotCalls())
		}
		argv := execer.activeRules["ge-0-0-1"][ids[0]]
		if !slices.Contains(argv, "41002") {
			t.Fatalf("expected best-fit smaller flow port 41002 (0.6G), got argv=%v", argv)
		}
		if argv[len(argv)-1] != "2" {
			t.Fatalf("expected CPU tie-break to steer to queue 2 (30%% < 55%%), got argv=%v", argv)
		}

		// Without advancing WorkerRuntime.WallNS (same workerCPUEpoch), even if
		// another [2,1] CPU imbalance appears on Q0 -> Q1, epoch guard blocks it!
		now = now.Add(250 * time.Millisecond)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 41001, 5201, 225_000_000*3),
			makeTCP4Row("ge-0-0-1", 0, 41005, 5201, 75_000_000*2),
			makeTCP4Row("ge-0-0-1", 1, 41003, 5201, 50_000_000*3),
			makeTCP4Row("ge-0-0-1", 2, 41004, 5201, 50_000_000*3),
			makeTCP4Row("ge-0-0-1", 2, 41002, 5201, 75_000_000*2),
		})
		status.WorkerRuntime = []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 2_000_000_000, ActiveNS: 1_000_000_000}, // unchanged WallNS!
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
			{WorkerID: 0, WallNS: 2_000_000_000, ActiveNS: 1_000_000_000}, // STILL unchanged!
			{WorkerID: 1, WallNS: 2_000_000_000, ActiveNS: 650_000_000},
			{WorkerID: 2, WallNS: 2_000_000_000, ActiveNS: 400_000_000},
		}
		status.HelperStatusObservationSequence = 4
		b.tick(context.Background())

		if got := execer.activeRuleIDs("ge-0-0-1"); len(got) != 1 {
			t.Fatalf("workerCPUEpoch guard must prevent second cpuSkew move on Q0 before WallNS advances, got %v", got)
		}
	})
}

// FAIL-ON-REVERT (Seats 1 & 2 Finding 6): worker shrink 6->2 purges rules
// targeting queues >= 2, runtime Bound:false purges rules targeting unbound
// queues, and !sawAnyBinding fails closed (zero rules installed).
func TestFlowSteering_WorkerShrink_RuntimeUnbindPurge_AndFailClosedMissingBindings(t *testing.T) {
	t.Run("missing_bindings_fails_closed", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 4
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 4, []string{"ge-0-0-1"})

		// Bindings present for a DIFFERENT iface (or empty): ge-0-0-1 has !sawAnyBinding -> fail closed!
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

		if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
			t.Fatalf("!sawAnyBinding must fail closed and install 0 rules, got %v", ids)
		}
	})

	t.Run("worker_shrink_6_to_2_and_runtime_unbind_purge", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 6
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")
		execer.activeRules["ge-0-0-1"] = map[uint32][]string{
			101: {"q1"},
			104: {"q4"},
			105: {"q5"},
			999: {"external"},
		}

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

		if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{101, 999}) {
			t.Fatalf("after worker shrink 6->2 active rules = %v, want [101 999]", got)
		}

		// Runtime unbind: queue 1 flips Bound=false -> rule 101 MUST be purged even though <2 queues remain!
		now = now.Add(time.Second)
		status = healthyStatus([]dpuserspace.BindingStatus{
			{Slot: 0, QueueID: 0, WorkerID: 0, Interface: "ge-0-0-1", Bound: true},
			{Slot: 1, QueueID: 1, WorkerID: 1, Interface: "ge-0-0-1", Bound: false},
		}, []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, 40001, 5201, 2000),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("after runtime Bound=false on Q1 active rules = %v, want only external [999]", got)
		}
	})
}

// FAIL-ON-REVERT (Seats 1, 2 & 3 Finding 7): ENOSPC breaks move loop & backs
// off interface, unparseable Added rule ID disables interface to prevent leaks,
// ENOENT on replace proceeds cleanly, and transient delete errors retry up to 5x.
func TestFlowSteering_ErrorBackoff_UnparseableID_ENOENTReplace_AndDeleteRetryDebt(t *testing.T) {
	t.Run("enospc_breaks_loop_and_backs_off", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 4
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")
		execer.addErr = syscall.ENOSPC
		execer.addOut = []byte("rmgr: Cannot insert RX class rule: No space left on device")

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

		// Must have stopped after the FIRST ENOSPC failure (not attempted all 3 moves!).
		addCalls := 0
		for _, c := range execer.snapshotCalls() {
			if c[0] == "-N" && c[2] == "flow-type" {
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
		for _, c := range execer.snapshotCalls() {
			if c[0] == "-N" && c[2] == "flow-type" {
				addCallsAfter++
			}
		}
		if addCallsAfter != 1 {
			t.Fatalf("ENOSPC backoff failed: attempted %d add calls within backoff window", addCallsAfter)
		}
	})

	t.Run("unparseable_rule_id_disables_interface", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 2
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")
		execer.addOut = []byte("ok\n") // rc=0 but no "Added rule with ID <N>"!

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

		// Interface must now be marked permanently unsupported so tick 3 leaks zero rules!
		callsAfter := len(execer.snapshotCalls())
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes*3),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes*3),
		})
		status.HelperStatusObservationSequence = 3
		b.tick(context.Background())
		if got := len(execer.snapshotCalls()); got != callsAfter {
			t.Fatalf("unparseable rule ID must disable interface to prevent leaks, got extra calls: %v",
				execer.snapshotCalls()[callsAfter:])
		}
	})

	t.Run("enoent_replace_proceeds_and_transient_delete_retries", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 2
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		// Pre-seed two expired-cooldown rules on Q1 (rule 500 already gone -> ENOENT on delete).
		oldTime := now.Add(-10 * time.Second)
		b.stateMu.Lock()
		b.ifaceProbe["ge-0-0-1"] = flowSteerProbeEntry{status: flowSteerProbeSupported}
		b.managedRules["ge-0-0-1"] = map[flowSteerTuple]*managedFlowRule{
			{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40001, dstPort: 5201}: {ruleID: 500, targetQueue: 1, steeredAt: oldTime},
			{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40002, dstPort: 5201}: {ruleID: 501, targetQueue: 1, steeredAt: oldTime},
		}
		b.stateMu.Unlock()

		execer.delErr = syscall.ENOENT
		execer.delOut = []byte("rmgr: Cannot delete RX class rule: No such file or directory")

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

		// ENOENT on delete must be treated as already-absent and allow inserting replacement rule!
		if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
			t.Fatalf("ENOENT on old-rule delete must allow replacement insert, active=%v calls=%v",
				ids, execer.snapshotCalls())
		}

		// Now test transient delete retry debt (EBUSY): disable queues deletes,
		// fails with EBUSY once, retains retry debt, succeeds after EBUSY clears!
		execer.mu.Lock()
		execer.delErr = syscall.EBUSY
		execer.delOut = []byte("Device or resource busy")
		execer.mu.Unlock()

		b.Reconcile(false, 2, []string{"ge-0-0-1"})
		b.tick(context.Background())

		b.stateMu.Lock()
		pending := len(b.pendingDeletes)
		b.stateMu.Unlock()
		if pending == 0 {
			t.Fatal("transient EBUSY delete failure must retain retry debt in pendingDeletes")
		}

		// Clear EBUSY and advance past delete retry backoff -> drains cleanly!
		execer.mu.Lock()
		execer.delErr = nil
		execer.delOut = nil
		execer.mu.Unlock()
		now = now.Add(time.Second)
		b.tick(context.Background())

		b.stateMu.Lock()
		pendingAfter := len(b.pendingDeletes)
		b.stateMu.Unlock()
		if pendingAfter != 0 {
			t.Fatalf("pendingDeletes did not drain after transient EBUSY cleared: %d", pendingAfter)
		}
		if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
			t.Fatalf("expected all managed rules deleted after retry succeeded, active=%v", ids)
		}
	})
}

// FAIL-ON-REVERT (Seats 2 & 3 Finding 8): multi-VRF duplicate baseKey rows sum
// ObservedBytes before diffing, and post-grace ineffective rules (traffic still
// arriving exclusively on queueID != targetQueue) are evicted and backed off.
func TestFlowSteering_MultiVRFBaselineSummingAndPostGraceIneffectiveRuleEviction(t *testing.T) {
	t.Run("multi_vrf_duplicate_basekey_sums_before_diff", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-2"] = 2
		execer.ethtoolK["ge-0-0-2"] = []byte("ntuple-filters: on\n")

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-2"})

		// Two co-parented VLAN rows with identical (ge-0-0-2, q=0, slot=0, tuple):
		// VLAN 80 grows 10 MB/s (80 Mbps), VLAN 90 stays static at 1 MB.
		// Without summing, VLAN 90 would overwrite VLAN 80's baseline and mask its rate!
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

		if ids := execer.activeRuleIDs("ge-0-0-2"); len(ids) != 1 {
			t.Fatalf("multi-VRF duplicate baseKey summing failed: want 1 steer rule, got %v", ids)
		}
	})

	t.Run("post_grace_ineffective_rule_evicted_and_backed_off", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 2
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		// Install rule steering 44001 or 44002 from Q0 -> Q1.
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
		if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 1 {
			t.Fatalf("expected 1 rule installed, got %v", ids)
		}
		var steeredPort uint16
		b.stateMu.Lock()
		for tup := range b.managedRules["ge-0-0-1"] {
			steeredPort = tup.srcPort
		}
		b.stateMu.Unlock()

		// Advance past 3.5s / 3 distinct snapshots while BOTH flows stubbornly stay on Q0
		// (simulating decapped GRE/WG inner tuple that outer-header ntuple cannot match!).
		for seq := uint64(3); seq <= 6; seq++ {
			now = now.Add(time.Second)
			status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
				makeTCP4Row("ge-0-0-1", 0, 44001, 5201, stepBytes*seq),
				makeTCP4Row("ge-0-0-1", 0, 44002, 5201, stepBytes*seq),
			})
			status.HelperStatusObservationSequence = seq
			b.tick(context.Background())
		}

		// The ineffective rule for steeredPort must have been evicted and put on backoff
		// (it may have tried steering the OTHER port 44002/44001, which is fine — steeredPort
		// itself MUST be in ineffectiveUntil and NOT currently managed!).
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
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 3
	execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	const stepBytes = uint64(20_000_000)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

	ids := execer.activeRuleIDs("ge-0-0-1")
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
	execer.activeRules["ge-0-0-1"][900] = []string{"-N", "ge-0-0-1", "synthetic"}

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

	if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{firstRuleID, 900}) {
		t.Fatalf("cooldown violated! active rules = %v, want [%d 900]", got, firstRuleID)
	}

	callsBefore := len(execer.snapshotCalls())
	now = now.Add(5 * time.Second)
	status = healthyStatus(makeBoundBindings("ge-0-0-1", 3), []dpuserspace.FlowWorkerStatus{
		makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*40),
		makeTCP4Row("ge-0-0-1", 1, 42099, 5201, stepBytes*40),
	})
	status.HelperStatusObservationSequence = 5
	b.tick(context.Background())

	newCalls := execer.snapshotCalls()[callsBefore:]
	if len(newCalls) != 2 {
		t.Fatalf("post-cooldown re-steer want 2 ethtool calls (delete old + add new), got %v", newCalls)
	}
	if !reflect.DeepEqual(newCalls[0], []string{"-N", "ge-0-0-1", "delete", strconv.FormatUint(uint64(firstRuleID), 10)}) {
		t.Fatalf("first call must delete old rule %d, got %v", firstRuleID, newCalls[0])
	}
	if newCalls[1][0] != "-N" || newCalls[1][2] != "flow-type" {
		t.Fatalf("second call must insert replacement rule, got %v", newCalls[1])
	}
}

func TestFlowSteering_MaxRuleCap128Enforced(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 4
	execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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
	if added := len(execer.activeRuleIDs("ge-0-0-1")); added != 1 {
		t.Fatalf("expected exactly 1 newly installed rule to reach cap 128, got %d", added)
	}
}

func TestFlowSteering_VLANSubinterfaceMapsToParentWithoutVLANArg(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-2"] = 2
	execer.ethtoolK["ge-0-0-2"] = []byte("ntuple-filters: on\n")

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

	ids := execer.activeRuleIDs("ge-0-0-2")
	if len(ids) != 1 {
		t.Fatalf("expected 1 rule on parent physical netdev ge-0-0-2, got %v", ids)
	}
	argv := execer.activeRules["ge-0-0-2"][ids[0]]
	if argv[1] != "ge-0-0-2" {
		t.Fatalf("rule must target physical parent ge-0-0-2, got %v", argv)
	}
	for _, tok := range argv {
		if strings.EqualFold(tok, "vlan") {
			t.Fatalf("mlx5_core rejects vlan arg in ethtool -N; argv must never include vlan: %v", argv)
		}
	}
}

func TestFlowSteering_AllFourFlowTypesAndTupleValidation(t *testing.T) {
	cases := []struct {
		name     string
		input    dpuserspace.FlowTupleStatus
		wantOK   bool
		wantArgs []string
	}{
		{
			name: "tcp4",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET, Protocol: syscall.IPPROTO_TCP,
				SrcIP: "10.0.61.102", DstIP: "172.16.80.200", SrcPort: 45120, DstPort: 5201,
			},
			wantOK: true,
			wantArgs: []string{
				"-N", "ge-0-0-1", "flow-type", "tcp4",
				"src-ip", "10.0.61.102", "dst-ip", "172.16.80.200",
				"src-port", "45120", "dst-port", "5201", "action", "3",
			},
		},
		{
			name: "udp4",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET, Protocol: syscall.IPPROTO_UDP,
				SrcIP: "192.0.2.1", DstIP: "198.51.100.2", SrcPort: 50000, DstPort: 5201,
			},
			wantOK: true,
			wantArgs: []string{
				"-N", "ge-0-0-1", "flow-type", "udp4",
				"src-ip", "192.0.2.1", "dst-ip", "198.51.100.2",
				"src-port", "50000", "dst-port", "5201", "action", "3",
			},
		},
		{
			name: "tcp6",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET6, Protocol: syscall.IPPROTO_TCP,
				SrcIP: "2001:db8:0:0::1", DstIP: "2001:db8:1::2", SrcPort: 55000, DstPort: 5201,
			},
			wantOK: true,
			wantArgs: []string{
				"-N", "ge-0-0-1", "flow-type", "tcp6",
				"src-ip", "2001:db8::1", "dst-ip", "2001:db8:1::2",
				"src-port", "55000", "dst-port", "5201", "action", "3",
			},
		},
		{
			name: "udp6",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET6, Protocol: syscall.IPPROTO_UDP,
				SrcIP: "fd00::10", DstIP: "fd00::20", SrcPort: 60000, DstPort: 5201,
			},
			wantOK: true,
			wantArgs: []string{
				"-N", "ge-0-0-1", "flow-type", "udp6",
				"src-ip", "fd00::10", "dst-ip", "fd00::20",
				"src-port", "60000", "dst-port", "5201", "action", "3",
			},
		},
		{
			name: "reject_icmp",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET, Protocol: syscall.IPPROTO_ICMP,
				SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1, DstPort: 1,
			},
			wantOK: false,
		},
		{
			name: "reject_zero_port",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET, Protocol: syscall.IPPROTO_TCP,
				SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 0, DstPort: 5201,
			},
			wantOK: false,
		},
		{
			name: "reject_unspecified_v4",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET, Protocol: syscall.IPPROTO_TCP,
				SrcIP: "0.0.0.0", DstIP: "10.0.0.2", SrcPort: 1234, DstPort: 5201,
			},
			wantOK: false,
		},
		{
			name: "reject_unspecified_v6",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET6, Protocol: syscall.IPPROTO_UDP,
				SrcIP: "::", DstIP: "2001:db8::2", SrcPort: 1234, DstPort: 5201,
			},
			wantOK: false,
		},
		{
			name: "reject_family_mismatch",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET6, Protocol: syscall.IPPROTO_TCP,
				SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1234, DstPort: 5201,
			},
			wantOK: false,
		},
		{
			name: "reject_v4_mapped_v6",
			input: dpuserspace.FlowTupleStatus{
				AddrFamily: syscall.AF_INET6, Protocol: syscall.IPPROTO_TCP,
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
			gotArgs := buildEthtoolSteerArgs("ge-0-0-1", tup, 3)
			if !reflect.DeepEqual(gotArgs, tc.wantArgs) {
				t.Fatalf("argv = %v, want %v", gotArgs, tc.wantArgs)
			}
		})
	}
}

func TestFlowSteering_KillSwitchInterfaceRemovalAndStopDeleteOnlyOwnedRules(t *testing.T) {
	setup := func(t *testing.T) (*fakeFlowSteerExecutor, *flowSteeringBalancer, uint32, uint32) {
		t.Helper()
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 2
		execer.queues["ge-0-0-2"] = 2
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")
		execer.ethtoolK["ge-0-0-2"] = []byte("ntuple-filters: on\n")
		execer.activeRules["ge-0-0-1"] = map[uint32][]string{999: {"external"}}
		execer.activeRules["ge-0-0-2"] = map[uint32][]string{998: {"external"}}

		now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

		ids1 := execer.activeRuleIDs("ge-0-0-1")
		ids2 := execer.activeRuleIDs("ge-0-0-2")
		if len(ids1) != 2 || len(ids2) != 2 {
			t.Fatalf("setup failed: active rules ge-0-0-1=%v ge-0-0-2=%v", ids1, ids2)
		}
		return execer, b, ids1[0], ids2[0]
	}

	t.Run("rss_disabled_kill_switch", func(t *testing.T) {
		execer, b, _, _ := setup(t)
		b.Reconcile(false, 2, []string{"ge-0-0-1", "ge-0-0-2"})
		b.tick(context.Background()) // drain pendingDeletes off-lock
		if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("ge-0-0-1 active rules = %v, want only external [999]", got)
		}
		if got := execer.activeRuleIDs("ge-0-0-2"); !reflect.DeepEqual(got, []uint32{998}) {
			t.Fatalf("ge-0-0-2 active rules = %v, want only external [998]", got)
		}
	})

	t.Run("workers_reduced_to_1", func(t *testing.T) {
		execer, b, _, _ := setup(t)
		b.Reconcile(true, 1, []string{"ge-0-0-1", "ge-0-0-2"})
		b.tick(context.Background())
		if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("workers=1 ge-0-0-1 active rules = %v, want [999]", got)
		}
		if got := execer.activeRuleIDs("ge-0-0-2"); !reflect.DeepEqual(got, []uint32{998}) {
			t.Fatalf("workers=1 ge-0-0-2 active rules = %v, want [998]", got)
		}
	})

	t.Run("interface_removed_from_allowlist", func(t *testing.T) {
		execer, b, owned1, _ := setup(t)
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.tick(context.Background())
		if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{owned1, 999}) {
			t.Fatalf("retained ge-0-0-1 active rules = %v, want [%d 999]", got, owned1)
		}
		if got := execer.activeRuleIDs("ge-0-0-2"); !reflect.DeepEqual(got, []uint32{998}) {
			t.Fatalf("removed ge-0-0-2 active rules = %v, want only external [998]", got)
		}
	})

	t.Run("stop_cleans_up_and_joins_goroutine", func(t *testing.T) {
		execer, b, _, _ := setup(t)
		b.tickInterval = 5 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		b.Start(ctx)
		time.Sleep(20 * time.Millisecond)

		b.Stop()
		b.Stop() // idempotent

		if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("after Stop ge-0-0-1 active rules = %v, want [999]", got)
		}
		if got := execer.activeRuleIDs("ge-0-0-2"); !reflect.DeepEqual(got, []uint32{998}) {
			t.Fatalf("after Stop ge-0-0-2 active rules = %v, want [998]", got)
		}
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.tick(context.Background())
		if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("late Reconcile/tick after Stop modified rules: %v", got)
		}
	})
}

// FAIL-ON-REVERT (Seats 1 & 3 Findings 2 & 3):
//  1. Reconcile() MUST NOT block when tick() is stuck inside an ethtool call
//     (proving stateMu is never held across subprocesses so applySem cannot wedge).
//  2. stopFlowSteeringWithBudget(0) MUST return false immediately and latch
//     shutdown so Run()'s subsequent defer d.stopFlowSteering() is a 0 ns no-op (#19108).
func TestFlowSteering_NonBlockingReconcileAndBoundedShutdown19108(t *testing.T) {
	inEthtool := make(chan struct{}, 1)
	releaseEthtool := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(releaseEthtool) }) }
	t.Cleanup(unblock)

	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 2
	execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")
	execer.onRun = func(ctx context.Context, args []string) {
		select {
		case inEthtool <- struct{}{}:
		default:
		}
		select {
		case <-releaseEthtool:
		case <-ctx.Done():
		}
	}

	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

	// Wait for the background goroutine to block inside runEthtool.
	select {
	case <-inEthtool:
	case <-time.After(time.Second):
		t.Fatal("background goroutine never entered runEthtool")
	}

	// 1. Reconcile() under applySem must return immediately without blocking on ethtool!
	reconcileStart := time.Now()
	d.reconcileFlowSteering(false, 2, []string{"ge-0-0-1"})
	if elapsed := time.Since(reconcileStart); elapsed > 50*time.Millisecond {
		t.Fatalf("Reconcile() blocked for %v while ethtool was in flight (stateMu held across I/O!)", elapsed)
	}

	// 2. Budget==0 stopFlowSteeringWithBudget must return false in ~0ns and latch
	// so Run()'s defensive defer d.stopFlowSteering() does not re-wait (#19108).
	stopStart := time.Now()
	if ok := d.stopFlowSteeringWithBudget(0); ok {
		t.Fatal("stopFlowSteeringWithBudget(0) returned true with exhausted budget")
	}
	d.stopFlowSteering() // simulates Run()'s defer after runShutdownSequence timed out!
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

	// Wrapped RuntimeDataPlane implementing dataplane.LiveUnwrapper must resolve!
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

	// Inject fake balancer and verify cancelFlowSteering + stopFlowSteering clean up.
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 2
	execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")
	execer.activeRules["ge-0-0-1"] = map[uint32][]string{101: {"managed"}, 999: {"external"}}

	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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

	if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
		t.Fatalf("stopFlowSteering active rules = %v, want only external [999]", got)
	}
	d.reconcileFlowSteering(true, 2, []string{"ge-0-0-1"})
	if d.flowSteering != nil {
		t.Fatal("reconcileFlowSteering must stay latched nil after stopFlowSteering")
	}
}

func TestFlowSteering_MidProbeDisablePreventsEthtoolKAndConcurrentStopJoins(t *testing.T) {
	t.Run("mid_probe_disable_prevents_ethtool_K", func(t *testing.T) {
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 2
		execer.ethtoolK["ge-0-0-1"] = []byte("Features for ge-0-0-1:\nntuple-filters: off\n")

		var b *flowSteeringBalancer
		execer.onRun = func(ctx context.Context, args []string) {
			if len(args) >= 2 && args[0] == "-k" {
				// Simulate Reconcile(false) landing while `ethtool -k` is in flight!
				b.Reconcile(false, 2, []string{"ge-0-0-1"})
			}
		}

		b = newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
			return healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil), nil
		})
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.tick(context.Background())

		for _, c := range execer.snapshotCalls() {
			if c[0] == "-K" {
				t.Fatalf("ethtool -K ntuple on must not run after Reconcile(false) mid-probe: %v", execer.snapshotCalls())
			}
		}
	})

	t.Run("concurrent_stop_both_wait_for_goroutine_exit", func(t *testing.T) {
		inEthtool := make(chan struct{}, 1)
		release := make(chan struct{})
		execer := newFakeFlowSteerExecutor()
		execer.queues["ge-0-0-1"] = 2
		execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")
		execer.onRun = func(ctx context.Context, args []string) {
			select {
			case inEthtool <- struct{}{}:
			default:
			}
			<-release // deliberately ignores ctx so goroutine stays alive until release!
		}

		b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
			return healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil), nil
		})
		b.tickInterval = 5 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.Start(ctx)

		select {
		case <-inEthtool:
		case <-time.After(time.Second):
			t.Fatal("goroutine did not enter runEthtool")
		}

		done1 := make(chan bool, 1)
		done2 := make(chan bool, 1)
		go func() { done1 <- b.StopWithBudget(time.Second) }()
		go func() { done2 <- b.StopWithBudget(time.Second) }()

		// Neither StopWithBudget caller may return before the goroutine actually exits!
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
	// Verify bootstrap.go calls reconcileFlowSteering(false, 0, nil) cleanly
	// without panicking or latching flowSteeringStopped (so re-enable works after
	// exiting bootstrap).
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 2
	execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")
	execer.activeRules["ge-0-0-1"] = map[uint32][]string{101: {"managed"}}

	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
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
	// Disarm as enterBootstrapModeWithLifeline does:
	d.reconcileFlowSteering(false, 0, nil)
	b.tick(context.Background())

	if got := execer.activeRuleIDs("ge-0-0-1"); len(got) != 0 {
		t.Fatalf("bootstrap disarm did not delete managed rules: %v", got)
	}
	if d.flowSteeringStopped {
		t.Fatal("bootstrap disarm must NOT permanently latch flowSteeringStopped")
	}

	// Verify daemon_apply_tail.go nil-dataplane gate: calling reconcileFlowSteering
	// with enabled=(true && d.dataplane()!=nil) when d.dataplane()==nil keeps
	// flowSteering nil on a fresh Daemon.
	d2 := &Daemon{}
	d2.reconcileFlowSteering(true && d2.dataplane() != nil, 6, []string{"ge-0-0-1"})
	if d2.flowSteering != nil {
		t.Fatal("reconcileFlowSteering with nil dataplane must not allocate/start balancer")
	}
}
