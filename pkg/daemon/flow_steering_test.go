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
	addErr      error
	delErr      error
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

func (f *fakeFlowSteerExecutor) runEthtool(args ...string) ([]byte, error) {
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
			return []byte("Cannot get RX classification rules"), err
		}
		if out, ok := f.ethtoolN[iface]; ok {
			return out, nil
		}
		return []byte("6 RX rings available\nTotal 0 rules\n"), nil
	case "-N":
		if len(args) >= 4 && args[2] == "delete" {
			if f.delErr != nil {
				return []byte("delete failed"), f.delErr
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
			return []byte("rmgr: Cannot insert RX class rule: Invalid argument"), f.addErr
		}
		id := f.nextRuleID
		f.nextRuleID++
		if f.activeRules[iface] == nil {
			f.activeRules[iface] = make(map[uint32][]string)
		}
		f.activeRules[iface][id] = cp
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
		Slot:      queueID,
		QueueID:   queueID,
		WorkerID:  queueID,
		Interface: iface,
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

func TestFlowSteering_CapabilityProbe_OffEnablesAndCaches(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 6
	execer.ethtoolK["ge-0-0-1"] = []byte("Features for ge-0-0-1:\nrx-checksumming: on\nntuple-filters: off\nreceive-hashing: on\n")

	statusPolls := 0
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
		statusPolls++
		return dpuserspace.ProcessStatus{Bindings: makeBoundBindings("ge-0-0-1", 6)}, nil
	})
	b.Reconcile(true, 6, []string{"ge-0-0-1"})

	b.tick()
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
	b.tick()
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
		return dpuserspace.ProcessStatus{}, nil
	})
	b.Reconcile(true, 6, []string{"ge-0-0-1"})
	b.tick()

	want := [][]string{
		{"-k", "ge-0-0-1"},
		{"-n", "ge-0-0-1"},
	}
	if got := execer.snapshotCalls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestFlowSteering_CapabilityProbe_FixedOffAndUnsupportedSkipCleanly(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["virt0"] = 4
	execer.queues["broken0"] = 4
	execer.queues["missing0"] = 4
	execer.ethtoolK["virt0"] = []byte("Features for virt0:\nntuple-filters: off [fixed]\n")
	execer.ethtoolK["broken0"] = []byte("Features for broken0:\nntuple-filters: on\n")
	execer.ethtoolNErr["broken0"] = errors.New("EOPNOTSUPP")
	// missing0 has no ethtoolK entry → returns exec.ErrNotFound.

	statusPolls := 0
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
		statusPolls++
		return dpuserspace.ProcessStatus{}, nil
	})
	b.Reconcile(true, 4, []string{"virt0", "broken0", "missing0"})

	b.tick()
	if statusPolls != 0 {
		t.Fatalf("unsupported interfaces must skip Status() poll, got %d polls", statusPolls)
	}
	for _, c := range execer.snapshotCalls() {
		if c[0] == "-K" || c[0] == "-N" {
			t.Fatalf("unsupported interfaces must never run -K or -N: %v", c)
		}
	}

	// Subsequent ticks must be complete no-ops (cached unsupported).
	callsAfterFirst := len(execer.snapshotCalls())
	b.tick()
	b.tick()
	if got := len(execer.snapshotCalls()); got != callsAfterFirst {
		t.Fatalf("subsequent ticks re-probed unsupported interfaces: %v", execer.snapshotCalls())
	}
	if statusPolls != 0 {
		t.Fatalf("subsequent ticks polled Status() with zero supported interfaces: %d", statusPolls)
	}
}

// FAIL-ON-REVERT: reproduces the live 6-core ConnectX-6 [1, 2, 3, 6, 0, 0]
// iperf3 -P 12 RSS skew and verifies single-tick convergence to [2, 2, 2, 2, 2, 2]
// with zero overshoot on subsequent migration ticks.
func TestFlowSteering_Skew123600_ConvergesTo222222InOneTick(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 6
	execer.ethtoolK["ge-0-0-1"] = []byte("Features for ge-0-0-1:\nntuple-filters: on\n")

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	// Initial distribution across queues 0..5: [1, 2, 3, 6, 0, 0] = 12 flows.
	initialQueue := []uint32{
		0,
		1, 1,
		2, 2, 2,
		3, 3, 3, 3, 3, 3,
	}
	basePort := uint16(40000)
	// 25 MB per 250ms tick = 800 Mbps per elephant (well above 50 Mbps threshold).
	const bytesPerTick = uint64(25_000_000)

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

	// Tick 1: record baselines (no delta yet, zero steer writes).
	currentStatus = dpuserspace.ProcessStatus{
		Bindings:      makeBoundBindings("ge-0-0-1", 6),
		FlowWorkerMap: buildRows(initialQueue, 1),
	}
	b.tick()
	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
		t.Fatalf("tick 1 (baseline) must install 0 rules, got %v", ids)
	}

	// Tick 2 (+250ms): all 12 flows measured at 800 Mbps -> must plan 5 moves in ONE tick.
	now = now.Add(250 * time.Millisecond)
	currentStatus = dpuserspace.ProcessStatus{
		Bindings:      makeBoundBindings("ge-0-0-1", 6),
		FlowWorkerMap: buildRows(initialQueue, 2),
	}
	b.tick()

	idsAfterTick2 := execer.activeRuleIDs("ge-0-0-1")
	if len(idsAfterTick2) != 5 {
		t.Fatalf("want exactly 5 rules installed in 1 tick for [1,2,3,6,0,0]->[2,2,2,2,2,2], got %d: calls=%v",
			len(idsAfterTick2), execer.snapshotCalls())
	}

	// Apply hardware ntuple rules to simulate real NIC steering after tick 2.
	postSteerQueue := append([]uint32(nil), initialQueue...)
	b.stateMu.Lock()
	for tuple, rule := range b.managedRules["ge-0-0-1"] {
		idx := int(tuple.srcPort - basePort)
		postSteerQueue[idx] = rule.targetQueue
	}
	b.stateMu.Unlock()

	counts := make([]int, 6)
	for _, q := range postSteerQueue {
		counts[q]++
	}
	wantCounts := []int{2, 2, 2, 2, 2, 2}
	if !reflect.DeepEqual(counts, wantCounts) {
		t.Fatalf("post-tick-2 queue counts = %v, want %v", counts, wantCounts)
	}

	// Tick 3 (+250ms): steered flows arrive on their new queues for the FIRST time
	// (no prior baseline on the new queue yet), while old flow-cache entries linger
	// frozen on the old queues. Migration grace must prevent any overshoot!
	now = now.Add(250 * time.Millisecond)
	var tick3Rows []dpuserspace.FlowWorkerStatus
	for i := range postSteerQueue {
		if postSteerQueue[i] == initialQueue[i] {
			// Unmoved flow keeps growing on its original queue.
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", postSteerQueue[i], basePort+uint16(i), 5201, bytesPerTick*3))
		} else {
			// Frozen stale row on old queue + brand-new row on steered queue.
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", initialQueue[i], basePort+uint16(i), 5201, bytesPerTick*2))
			tick3Rows = append(tick3Rows, makeTCP4Row("ge-0-0-1", postSteerQueue[i], basePort+uint16(i), 5201, bytesPerTick))
		}
	}
	currentStatus = dpuserspace.ProcessStatus{
		Bindings:      makeBoundBindings("ge-0-0-1", 6),
		FlowWorkerMap: tick3Rows,
	}
	b.tick()

	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 5 {
		t.Fatalf("tick 3 (post-migration settle) overshot: got %d rules, want 5; calls=%v",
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
	currentStatus = dpuserspace.ProcessStatus{
		Bindings:      makeBoundBindings("ge-0-0-1", 6),
		FlowWorkerMap: tick4Rows,
	}
	b.tick()

	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 5 {
		t.Fatalf("tick 4 (steady balanced) changed rule count: got %d, want 5", len(ids))
	}
}

func TestFlowSteering_MiceFlowsBelow50MbpsIgnored(t *testing.T) {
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

	// 4 flows all on queue 0, each moving 300 KB / 250ms = 9.6 Mbps (< 50 Mbps).
	makeRows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
		return []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 50001, 443, 300_000*mult),
			makeTCP4Row("ge-0-0-1", 0, 50002, 443, 300_000*mult),
			makeTCP4Row("ge-0-0-1", 0, 50003, 443, 300_000*mult),
			makeTCP4Row("ge-0-0-1", 0, 50004, 443, 300_000*mult),
		}
	}
	status = dpuserspace.ProcessStatus{Bindings: makeBoundBindings("ge-0-0-1", 4), FlowWorkerMap: makeRows(1)}
	b.tick()

	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{Bindings: makeBoundBindings("ge-0-0-1", 4), FlowWorkerMap: makeRows(2)}
	b.tick()

	if ids := execer.activeRuleIDs("ge-0-0-1"); len(ids) != 0 {
		t.Fatalf("mice flows (<50 Mbps) must not trigger ethtool -N rules, got %v", ids)
	}
}

func TestFlowSteering_CPUSaturationAndTieBreak(t *testing.T) {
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

	// Queue 0 has 2 elephants (90% CPU), Queue 1 has 1 elephant (55% CPU),
	// Queue 2 has 1 elephant (30% CPU). maxCount-minCount == 1, so only the
	// CPU-saturation rule triggers, and tie-breaking must pick Queue 2 (30% < 55%).
	rows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
		return []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 41001, 5201, 20_000_000*mult),
			makeTCP4Row("ge-0-0-1", 0, 41002, 5201, 20_000_000*mult),
			makeTCP4Row("ge-0-0-1", 1, 41003, 5201, 20_000_000*mult),
			makeTCP4Row("ge-0-0-1", 2, 41004, 5201, 20_000_000*mult),
		}
	}

	// Tick 1: baseline runtime & bytes.
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 3),
		WorkerRuntime: []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
			{WorkerID: 1, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
			{WorkerID: 2, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
		},
		FlowWorkerMap: rows(1),
	}
	b.tick()

	// Tick 2: WallNS advances 1s; Worker 0=90%, Worker 1=55%, Worker 2=30%.
	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 3),
		WorkerRuntime: []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 2_000_000_000, ActiveNS: 1_000_000_000}, // +0.90
			{WorkerID: 1, WallNS: 2_000_000_000, ActiveNS: 650_000_000},   // +0.55
			{WorkerID: 2, WallNS: 2_000_000_000, ActiveNS: 400_000_000},   // +0.30
		},
		FlowWorkerMap: rows(2),
	}
	b.tick()

	ids := execer.activeRuleIDs("ge-0-0-1")
	if len(ids) != 1 {
		t.Fatalf("expected 1 CPU-assisted steer rule, got %d (calls=%v)", len(ids), execer.snapshotCalls())
	}
	ruleArgs := execer.activeRules["ge-0-0-1"][ids[0]]
	if ruleArgs[len(ruleArgs)-1] != "2" {
		t.Fatalf("expected CPU tie-break to steer to queue 2 (30%% CPU < 55%%), got argv %v", ruleArgs)
	}
}

func TestFlowSteering_CooldownPreventsOscillationAndReplacesOldRuleAfterExpiry(t *testing.T) {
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

	// Start with 2 elephants on Q0, 1 on Q2, 0 on Q1 -> moves 1 elephant from Q0 -> Q1.
	const stepBytes = uint64(20_000_000)
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 3),
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 42001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 42002, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 2, 42003, 5201, stepBytes),
		},
	}
	b.tick()
	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 3),
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 42001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 42002, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 2, 42003, 5201, stepBytes*2),
		},
	}
	b.tick()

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

	// Now suppose ONLY that steered flow plus a second in-cooldown managed flow
	// sit on Q1 (count=2) while Q2 becomes empty (count=0) — within 5s cooldown,
	// the steered flow MUST NOT be re-steered!
	// Pre-seed baseline on Q1 for steeredPort and a second managed flow 42099.
	now = now.Add(500 * time.Millisecond) // 0.5s since steer (< 5s cooldown)
	b.stateMu.Lock()
	b.managedRules["ge-0-0-1"][flowSteerTuple{
		flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 42099, dstPort: 5201,
	}] = &managedFlowRule{ruleID: 900, targetQueue: 1, steeredAt: now}
	b.stateMu.Unlock()
	execer.activeRules["ge-0-0-1"][900] = []string{"-N", "ge-0-0-1", "synthetic"}

	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 3),
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 1, 42099, 5201, stepBytes),
		},
	}
	b.tick()

	now = now.Add(250 * time.Millisecond) // 0.75s since steer (< 5s cooldown)
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 3),
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 1, 42099, 5201, stepBytes*2),
		},
	}
	b.tick()

	// Both flows on Q1 are within 5s cooldown -> must still have exact rule IDs [firstRuleID, 900].
	if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{firstRuleID, 900}) {
		t.Fatalf("cooldown violated! active rules = %v, want [%d 900]", got, firstRuleID)
	}

	// Advance past 5s cooldown: now Q1 (2 elephants) vs Q0 (0 elephants) MUST
	// delete the old rule BEFORE installing the new rule.
	callsBefore := len(execer.snapshotCalls())
	now = now.Add(5 * time.Second)
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 3),
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*40),
			makeTCP4Row("ge-0-0-1", 1, 42099, 5201, stepBytes*40),
		},
	}
	b.tick()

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

func TestFlowSteering_RuleGarbageCollectionAfterFourMissedTicks(t *testing.T) {
	execer := newFakeFlowSteerExecutor()
	execer.queues["ge-0-0-1"] = 2
	execer.ethtoolK["ge-0-0-1"] = []byte("ntuple-filters: on\n")

	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	var status dpuserspace.ProcessStatus
	var statusErr error
	b := newFlowSteeringBalancer(execer, func() (dpuserspace.ProcessStatus, error) {
		return status, statusErr
	})
	b.nowFn = func() time.Time { return now }
	b.Reconcile(true, 2, []string{"ge-0-0-1"})

	// Create 2 elephants on Q0, 0 on Q1 -> 1 rule installed.
	const stepBytes = uint64(20_000_000)
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 2),
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 43001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 43002, 5201, stepBytes),
		},
	}
	b.tick()
	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 2),
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 43001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 43002, 5201, stepBytes*2),
		},
	}
	b.tick()

	ids := execer.activeRuleIDs("ge-0-0-1")
	if len(ids) != 1 {
		t.Fatalf("expected 1 rule installed, got %v", ids)
	}
	ruleID := ids[0]

	// All flows disappear from FlowWorkerMap.
	status = dpuserspace.ProcessStatus{
		Bindings:      makeBoundBindings("ge-0-0-1", 2),
		FlowWorkerMap: nil,
	}

	// Missed ticks 1, 2, 3 must keep the rule alive.
	for miss := 1; miss <= 3; miss++ {
		now = now.Add(250 * time.Millisecond)
		b.tick()
		if got := execer.activeRuleIDs("ge-0-0-1"); len(got) != 1 {
			t.Fatalf("missedTick %d deleted rule prematurely: active=%v", miss, got)
		}
	}

	// A transient Status() error must NOT increment missedTicks or delete the rule.
	statusErr = errors.New("socket timeout")
	now = now.Add(250 * time.Millisecond)
	b.tick()
	if got := execer.activeRuleIDs("ge-0-0-1"); len(got) != 1 {
		t.Fatalf("transient Status() error must not trigger GC: active=%v", got)
	}
	statusErr = nil

	// Missed tick 4 must delete the managed rule via `ethtool -N ge-0-0-1 delete <id>`.
	now = now.Add(250 * time.Millisecond)
	b.tick()
	if got := execer.activeRuleIDs("ge-0-0-1"); len(got) != 0 {
		t.Fatalf("missedTick 4 must GC rule %d, still active: %v", ruleID, got)
	}

	wantDel := []string{"-N", "ge-0-0-1", "delete", strconv.FormatUint(uint64(ruleID), 10)}
	calls := execer.snapshotCalls()
	if !reflect.DeepEqual(calls[len(calls)-1], wantDel) {
		t.Fatalf("last ethtool call = %v, want %v", calls[len(calls)-1], wantDel)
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

	// Pre-populate 127 existing active managed rules (plus their seen rows on Q1
	// so GC keeps them alive) and put 4 new unmanaged elephants on Q0 (Q2/Q3 empty).
	// Only ONE new rule may be added (reaching cap 128), never 129+.
	b.stateMu.Lock()
	b.managedRules["ge-0-0-1"] = make(map[flowSteerTuple]*managedFlowRule, flowSteerMaxRulesPerIface)
	var baseRows []dpuserspace.FlowWorkerStatus
	for i := 0; i < flowSteerMaxRulesPerIface-1; i++ {
		port := uint16(30000 + i)
		tup := flowSteerTuple{
			flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: port, dstPort: 5201,
		}
		b.managedRules["ge-0-0-1"][tup] = &managedFlowRule{
			ruleID:      uint32(1000 + i),
			targetQueue: 1,
			steeredAt:   now,
		}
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

	status = dpuserspace.ProcessStatus{Bindings: makeBoundBindings("ge-0-0-1", 4), FlowWorkerMap: tickRows(1)}
	b.tick()

	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{Bindings: makeBoundBindings("ge-0-0-1", 4), FlowWorkerMap: tickRows(2)}
	b.tick()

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
	// Allowlist contains the physical parent netdev (from UserspaceBoundLinuxInterfaces).
	b.Reconcile(true, 2, []string{"ge-0-0-2"})

	const stepBytes = uint64(20_000_000)
	makeRows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
		return []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-2.80", 0, 46001, 5201, stepBytes*mult),
			makeTCP4Row("ge-0-0-2.80", 0, 46002, 5201, stepBytes*mult),
		}
	}
	status = dpuserspace.ProcessStatus{
		Bindings:      makeBoundBindings("ge-0-0-2", 2),
		FlowWorkerMap: makeRows(1),
	}
	b.tick()

	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{
		Bindings:      makeBoundBindings("ge-0-0-2", 2),
		FlowWorkerMap: makeRows(2),
	}
	b.tick()

	ids := execer.activeRuleIDs("ge-0-0-2")
	if len(ids) != 1 {
		t.Fatalf("expected 1 rule on parent physical netdev ge-0-0-2, got %v (calls=%v)", ids, execer.snapshotCalls())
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
		// External operator-owned rule 999 must NEVER be deleted by the balancer.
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
			return dpuserspace.ProcessStatus{
				Bindings: bindings,
				FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
					makeTCP4Row("ge-0-0-1", 0, 47001, 5201, stepBytes*mult),
					makeTCP4Row("ge-0-0-1", 0, 47002, 5201, stepBytes*mult),
					makeTCP4Row("ge-0-0-2", 0, 48001, 5201, stepBytes*mult),
					makeTCP4Row("ge-0-0-2", 0, 48002, 5201, stepBytes*mult),
				},
			}
		}
		status = makeStatus(1)
		b.tick()
		now = now.Add(250 * time.Millisecond)
		status = makeStatus(2)
		b.tick()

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
		// Late Reconcile after Stop must be a no-op.
		b.Reconcile(true, 2, []string{"ge-0-0-1"})
		b.tick()
		if got := execer.activeRuleIDs("ge-0-0-1"); !reflect.DeepEqual(got, []uint32{999}) {
			t.Fatalf("late Reconcile/tick after Stop modified rules: %v", got)
		}
	})
}

func TestFlowSteering_NeverSteersToUnboundQueue(t *testing.T) {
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

	// Only queues 0 and 1 are Bound; queues 2 and 3 are NOT bound.
	bindings := []dpuserspace.BindingStatus{
		{Slot: 0, QueueID: 0, WorkerID: 0, Interface: "ge-0-0-1", Bound: true},
		{Slot: 1, QueueID: 1, WorkerID: 1, Interface: "ge-0-0-1", Bound: true},
		{Slot: 2, QueueID: 2, WorkerID: 2, Interface: "ge-0-0-1", Bound: false},
		{Slot: 3, QueueID: 3, WorkerID: 3, Interface: "ge-0-0-1", Bound: false},
	}

	makeRows := func(mult uint64) []dpuserspace.FlowWorkerStatus {
		return []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 49001, 5201, stepBytes*mult),
			makeTCP4Row("ge-0-0-1", 0, 49002, 5201, stepBytes*mult),
			makeTCP4Row("ge-0-0-1", 0, 49003, 5201, stepBytes*mult),
			makeTCP4Row("ge-0-0-1", 0, 49004, 5201, stepBytes*mult),
		}
	}
	status = dpuserspace.ProcessStatus{Bindings: bindings, FlowWorkerMap: makeRows(1)}
	b.tick()
	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{Bindings: bindings, FlowWorkerMap: makeRows(2)}
	b.tick()

	ids := execer.activeRuleIDs("ge-0-0-1")
	if len(ids) != 2 {
		t.Fatalf("expected 2 moves (Q0:4->2, Q1:0->2), got %d rules: %v", len(ids), execer.snapshotCalls())
	}
	for _, id := range ids {
		argv := execer.activeRules["ge-0-0-1"][id]
		if gotQ := argv[len(argv)-1]; gotQ != "1" {
			t.Fatalf("must steer ONLY to bound queue 1, never unbound queues 2/3; got argv=%v", argv)
		}
	}
}

func TestDaemonFlowSteeringLifecycle_NilAndShutdownSafety(t *testing.T) {
	// Nil daemon safety.
	var nilDaemon *Daemon
	if _, err := nilDaemon.userspaceDataplaneStatus(); !errors.Is(err, errFlowSteerNoUserspaceDP) {
		t.Fatalf("nil daemon status err = %v, want errFlowSteerNoUserspaceDP", err)
	}
	nilDaemon.reconcileFlowSteering(true, 6, []string{"ge-0-0-1"})
	nilDaemon.cancelFlowSteering()
	nilDaemon.stopFlowSteering()

	// Daemon without userspace dataplane returns errFlowSteerNoUserspaceDP cleanly.
	d := &Daemon{}
	if _, err := d.userspaceDataplaneStatus(); !errors.Is(err, errFlowSteerNoUserspaceDP) {
		t.Fatalf("empty daemon status err = %v, want errFlowSteerNoUserspaceDP", err)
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
	// Post-stop reconcile must be latched and do nothing.
	d.reconcileFlowSteering(true, 2, []string{"ge-0-0-1"})
	if d.flowSteering != nil {
		t.Fatal("reconcileFlowSteering must stay latched nil after stopFlowSteering")
	}
}

// Compile-time pin: production userspace dataplane adapter must satisfy the
// live Status() probe consumed by userspaceDataplaneStatus.
var _ userspaceStatusProvider = (*dpuserspace.LegacyDataPlaneAdapter)(nil)

func TestFlowSteering_MissedTicksResetOnReappearanceAndKeep1HzWorkerCPU(t *testing.T) {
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

	// Tick 1: baseline bytes + runtime.
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 2),
		WorkerRuntime: []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
			{WorkerID: 1, WallNS: 1_000_000_000, ActiveNS: 100_000_000},
		},
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 44001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 44002, 5201, stepBytes),
		},
	}
	b.tick()

	// Tick 2: runtime updates (W0=85%, W1=20%), 1 rule installed.
	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{
		Bindings: makeBoundBindings("ge-0-0-1", 2),
		WorkerRuntime: []dpuserspace.WorkerRuntimeStatus{
			{WorkerID: 0, WallNS: 2_000_000_000, ActiveNS: 950_000_000},
			{WorkerID: 1, WallNS: 2_000_000_000, ActiveNS: 300_000_000},
		},
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 44001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 44002, 5201, stepBytes*2),
		},
	}
	b.tick()

	ids := execer.activeRuleIDs("ge-0-0-1")
	if len(ids) != 1 {
		t.Fatalf("expected 1 rule installed, got %v", ids)
	}
	var steeredPort uint16
	b.stateMu.Lock()
	for tup := range b.managedRules["ge-0-0-1"] {
		steeredPort = tup.srcPort
	}
	b.stateMu.Unlock()

	// Miss 3 ticks with unchanged WallNS (intermediate 250ms ticks between 1Hz publishes).
	for i := 0; i < 3; i++ {
		now = now.Add(250 * time.Millisecond)
		status = dpuserspace.ProcessStatus{
			Bindings:      makeBoundBindings("ge-0-0-1", 2),
			WorkerRuntime: status.WorkerRuntime, // WallNS unchanged!
			FlowWorkerMap: nil,
		}
		b.tick()
	}

	// Verify lastWorkerCPU survived unchanged WallNS ticks.
	b.stateMu.Lock()
	cpu0 := b.lastWorkerCPU[0]
	cpu1 := b.lastWorkerCPU[1]
	b.stateMu.Unlock()
	if cpu0 < 0.84 || cpu0 > 0.86 || cpu1 < 0.19 || cpu1 > 0.21 {
		t.Fatalf("1Hz WorkerRuntime CPU utilization lost on intermediate ticks: cpu0=%v cpu1=%v", cpu0, cpu1)
	}

	// Flow reappears on tick 4 -> must reset missedTicks to 0 and keep rule alive!
	now = now.Add(250 * time.Millisecond)
	status = dpuserspace.ProcessStatus{
		Bindings:      makeBoundBindings("ge-0-0-1", 2),
		WorkerRuntime: status.WorkerRuntime,
		FlowWorkerMap: []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*3),
		},
	}
	b.tick()
	if got := execer.activeRuleIDs("ge-0-0-1"); len(got) != 1 {
		t.Fatalf("reappearance must reset missedTicks and retain rule, active=%v", got)
	}

	// Subsequent 3 misses must still keep rule alive (since counter reset to 0).
	for i := 0; i < 3; i++ {
		now = now.Add(250 * time.Millisecond)
		status = dpuserspace.ProcessStatus{
			Bindings:      makeBoundBindings("ge-0-0-1", 2),
			FlowWorkerMap: nil,
		}
		b.tick()
	}
	if got := execer.activeRuleIDs("ge-0-0-1"); len(got) != 1 {
		t.Fatalf("3 misses after reset must not delete rule, active=%v", got)
	}
}
