package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/ipsec"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/natpoolalarm"
	"github.com/psaab/xpf/pkg/rpm"
)

// budgetTestHA19108 implements dataplane.HAController with optional blocking
// and call recording so #19108 tests can simulate both hung and healthy
// rg_active / ha_watchdog clears without real BPF maps.
type budgetTestHA19108 struct {
	dataplane.HAController

	blockCh   <-chan struct{}
	mu        sync.Mutex
	rgClears  []int
	watchdogs []int
	onClear   func(rgID int)
}

func (h *budgetTestHA19108) SetRGActive(ctx context.Context, rgID int, active bool) error {
	if h.blockCh != nil {
		select {
		case <-h.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !active {
		h.mu.Lock()
		h.rgClears = append(h.rgClears, rgID)
		h.mu.Unlock()
		if h.onClear != nil {
			h.onClear(rgID)
		}
	}
	return nil
}

func (h *budgetTestHA19108) SetHAWatchdog(ctx context.Context, rgID int, timestamp uint64) error {
	if h.blockCh != nil {
		select {
		case <-h.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	h.mu.Lock()
	h.watchdogs = append(h.watchdogs, rgID)
	h.mu.Unlock()
	return nil
}

// budgetTestDP19108 implements dataplane.RuntimeDataPlane for #19108 shutdown
// budget and priority tests.
type budgetTestDP19108 struct {
	dataplane.RuntimeDataPlane

	ha             *budgetTestHA19108
	teardownGate   <-chan struct{}
	mu             sync.Mutex
	teardownCalls  int
	closeCalls     int
	onTeardown     func()
	controlBounded bool
}

func (d *budgetTestDP19108) Start(context.Context) error { return nil }
func (d *budgetTestDP19108) HA() dataplane.HAController  { return d.ha }
func (d *budgetTestDP19108) BeginControlShutdown() {
	d.mu.Lock()
	d.controlBounded = true
	d.mu.Unlock()
}
func (d *budgetTestDP19108) Close() error { d.mu.Lock(); d.closeCalls++; d.mu.Unlock(); return nil }
func (d *budgetTestDP19108) Teardown() error {
	if d.teardownGate != nil {
		<-d.teardownGate
	}
	d.mu.Lock()
	d.teardownCalls++
	d.mu.Unlock()
	if d.onTeardown != nil {
		d.onTeardown()
	}
	return nil
}

func haClusterConfigBody19108() string {
	return `
chassis {
    cluster {
        cluster-id 1;
        control-interface em0;
        peer-address 10.99.0.2;
        node 0;
        authentication-key "cyaLE6jUXcHqZBB6xSJP7CVc5S9dHRBAtF5vTBqFEss=";
        redundancy-group 0 {
            node 0 priority 200;
            node 1 priority 100;
        }
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
`
}

// TestShutdownTotalBudgetStrictlyBelowSystemdTimeoutStopSec19108 pins the
// production shutdown budget constant directly against TimeoutStopSec parsed
// from test/incus/xpfd.service, ensuring the daemon's overall shutdown ceiling
// always retains explicit headroom below systemd's SIGKILL deadline and that
// heavy Tier 2 HA steps keep realistic budgets (#19108).
func TestShutdownTotalBudgetStrictlyBelowSystemdTimeoutStopSec19108(t *testing.T) {
	const unitPath = "../../test/incus/xpfd.service"
	b, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read %s: %v", unitPath, err)
	}
	m := regexp.MustCompile(`(?m)^TimeoutStopSec=(\d+)`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatalf("no TimeoutStopSec=<N> found in %s", unitPath)
	}
	secs, err := strconv.Atoi(m[1])
	if err != nil || secs <= 0 {
		t.Fatalf("invalid TimeoutStopSec %q in %s: %v", m[1], unitPath, err)
	}
	timeoutStopSec := time.Duration(secs) * time.Second

	if shutdownTotalBudget <= 0 {
		t.Fatalf("shutdownTotalBudget = %v, must be positive", shutdownTotalBudget)
	}
	if shutdownSystemdMargin < 2*time.Second {
		t.Fatalf("shutdownSystemdMargin = %v, want >= 2s", shutdownSystemdMargin)
	}
	if shutdownTotalBudget >= timeoutStopSec {
		t.Errorf("shutdownTotalBudget (%v) must be strictly less than TimeoutStopSec (%v) in %s",
			shutdownTotalBudget, timeoutStopSec, unitPath)
	}
	if maxAllowed := timeoutStopSec - shutdownSystemdMargin; shutdownTotalBudget > maxAllowed {
		t.Errorf("shutdownTotalBudget (%v) exceeds TimeoutStopSec - margin (%v - %v = %v)",
			shutdownTotalBudget, timeoutStopSec, shutdownSystemdMargin, maxAllowed)
	}
	if shutdownTier1Max+shutdownHACriticalReserve != shutdownTotalBudget {
		t.Errorf("Tier 1 max (%v) + HA reserve (%v) = %v, want shutdownTotalBudget (%v)",
			shutdownTier1Max, shutdownHACriticalReserve,
			shutdownTier1Max+shutdownHACriticalReserve, shutdownTotalBudget)
	}
	if shutdownTier2Max > shutdownHACriticalReserve {
		t.Errorf("Tier 2 HA-critical caps sum to %v, exceeding guaranteed HA reserve %v; "+
			"worst-case Tier 1 + early Tier 2 hangs could starve later HA steps",
			shutdownTier2Max, shutdownHACriticalReserve)
	}
	if shutdownTier1Max+shutdownTier2Max > shutdownTotalBudget {
		t.Errorf("Tier 1 (%v) + Tier 2 (%v) = %v exceeds shutdownTotalBudget (%v)",
			shutdownTier1Max, shutdownTier2Max, shutdownTier1Max+shutdownTier2Max, shutdownTotalBudget)
	}
	// Realistic minimums for Tier 2 heavyweights:
	//   - dataplane-stop must cover userspace.Manager.stopLocked()'s 2s+2s+Kill lifecycle
	//   - kea-shutdown must cover stopping kea-dhcp4/6 units (#6787)
	//   - frr-stop must cover #19083 owed static-NHT settlement (2s exec)
	if shutdownDataplaneStopCap < 4200*time.Millisecond {
		t.Errorf("shutdownDataplaneStopCap = %v, want >= 4.2s to cover userspace 2s+2s+Kill stopLocked",
			shutdownDataplaneStopCap)
	}
	if shutdownKeaStopCap < 2500*time.Millisecond {
		t.Errorf("shutdownKeaStopCap = %v, want >= 2.5s for Kea unit stop (#6787)", shutdownKeaStopCap)
	}
	if shutdownFRRStopCap < 2500*time.Millisecond {
		t.Errorf("shutdownFRRStopCap = %v, want >= 2.5s for FRR #19083 settle", shutdownFRRStopCap)
	}
}

// TestShutdownBudgetClampAndReserve19108 pins clampBudget and reserve math.
func TestShutdownBudgetClampAndReserve19108(t *testing.T) {
	cases := []struct {
		name      string
		remaining time.Duration
		stepCap   time.Duration
		want      time.Duration
	}{
		{"cap smaller than remaining", 10 * time.Second, 2 * time.Second, 2 * time.Second},
		{"cap larger than remaining", 500 * time.Millisecond, 2 * time.Second, 500 * time.Millisecond},
		{"zero remaining", 0, 2 * time.Second, 0},
		{"negative remaining", -time.Second, 2 * time.Second, 0},
		{"zero cap", 5 * time.Second, 0, 0},
		{"negative cap", 5 * time.Second, -time.Second, 0},
	}
	for _, tc := range cases {
		if got := clampBudget(tc.remaining, tc.stepCap); got != tc.want {
			t.Errorf("clampBudget(%v, %v) [%s] = %v, want %v",
				tc.remaining, tc.stepCap, tc.name, got, tc.want)
		}
	}

	// Reserve enforcement: a Tier 1 step must never dip into the Tier 2 reserve.
	b := &shutdownBudget{
		total:    shutdownTotalBudget,
		deadline: time.Now().Add(shutdownHACriticalReserve - 100*time.Millisecond),
	}
	if got := b.stepBudget(shutdownApplyDrainCap, shutdownHACriticalReserve); got != 0 {
		t.Errorf("stepBudget with remaining below reserve = %v, want 0", got)
	}
	// Tier 2 (reserve=0) still sees full remaining budget.
	if got := b.stepBudget(shutdownRGClearCap, 0); got != shutdownRGClearCap {
		t.Errorf("Tier 2 stepBudget with reserve=0 = %v, want %v", got, shutdownRGClearCap)
	}
}

// TestRunShutdownSequenceCompletesWithinTotalBudgetWhenAllStepsHang19108 drives
// the REAL runShutdownSequence with a short injected budget (170ms) while every
// major step hangs simultaneously (applySem, run wg, rg_active, Kea, FRR #19083
// owed NHT rebind, schedulerWg, pinRetryWg, dataplane Teardown, flowRetry.wg,
// aggWg, ipsecRebindWg, snmpWg, slogHandler; hung DHCP Quiesce is covered by
// TestRunShutdownSequenceBoundsHungDHCPQuiesce19108) and proves the sequence
// finishes within the overall budget instead of summing 37+3N s or blocking
// forever.
func TestRunShutdownSequenceCompletesWithinTotalBudgetWhenAllStepsHang19108(t *testing.T) {
	seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, haClusterConfigBody19108())

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblockAll := func() { releaseOnce.Do(func() { close(release) }) }
	var blockerWg sync.WaitGroup

	// Park a fake blocker on any WaitGroup, released cleanly in t.Cleanup.
	parkWG := func(wg *sync.WaitGroup) {
		wg.Add(1)
		blockerWg.Add(1)
		go func() {
			defer blockerWg.Done()
			defer wg.Done()
			<-release
		}()
	}

	// Real Kea manager whose `systemctl stop` hangs until release.
	keaRec := newKeaRecorder6787()
	keaDir := t.TempDir()
	kea := dhcpserver.NewManagerForTesting(
		filepath.Join(keaDir, "kea-dhcp4.conf"),
		filepath.Join(keaDir, "kea-dhcp6.conf"),
		func(args ...string) error {
			if len(args) >= 1 && args[0] == "stop" {
				<-release
			}
			return keaRec.run(args...)
		},
		keaRec.isActive,
	)
	if err := kea.Apply(servingDHCPConfig6787()); err != nil {
		t.Fatalf("precondition kea.Apply: %v", err)
	}

	// Real FRR manager with an owed #19083 static NHT rebind gated on release.
	frrRec := &frr.RecordingExecutor{}
	frrMgr := frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), frrRec)
	if err := frrMgr.ApplyFull(&frr.FullConfig{ClusterMode: true}); err != nil {
		t.Fatalf("precondition frr.ApplyFull: %v", err)
	}
	frrRec.ConfigBatchGate = release
	frrMgr.RequestStaticNHTReeval19083()

	// Real cluster manager with an alive peer.
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(store.ActiveConfig().Chassis.Cluster)
	alivePeer18540(cm)

	// Real gated syslog handler whose collector hangs until release.
	syslogConn := &gatedSyslogConn16083{gate: make(chan struct{})}
	syslogClient := logging.NewSyslogClientWithConn(syslogConn, "tcp")
	slogHandler := logging.NewSyslogSlogHandler(slog.NewTextHandler(io.Discard, nil))
	slogHandler.SetClients([]*logging.SyslogClient{syslogClient})

	daemonCtx, cancelDaemon := context.WithCancel(context.Background())
	_, applyCancel := context.WithCancel(context.Background())

	dp := &budgetTestDP19108{
		ha:           &budgetTestHA19108{blockCh: release},
		teardownGate: release,
	}
	snmpWg := &sync.WaitGroup{}
	const injectedBudget = 170 * time.Millisecond
	d := &Daemon{
		store:                  store,
		applySem:               semaphore.NewWeighted(1),
		applyCancel:            applyCancel,
		daemonCtx:              daemonCtx,
		dhcpServer:             kea,
		cluster:                cm,
		frr:                    frrMgr,
		snmpWg:                 snmpWg,
		slogHandler:            slogHandler,
		shutdownBudgetOverride: injectedBudget,
	}
	d.setDataplane(dp)
	d.dataplaneArmed.Store(true)

	// Hold applySem so Tier 1's drain hangs for its full clamped allowance.
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("precondition applySem.Acquire: %v", err)
	}

	// Hang run wg + every background loop WaitGroup.
	var runWg sync.WaitGroup
	parkWG(&runWg)
	parkWG(&d.schedulerWg)
	parkWG(&d.pinRetryWg)
	parkWG(&d.flowRetry.wg)
	parkWG(&d.aggWg)
	parkWG(&d.ipsecRebindWg)
	parkWG(snmpWg)

	t.Cleanup(func() {
		unblockAll()
		syslogConn.release()
		d.applySem.Release(1)
		blockerWg.Wait()
		cancelDaemon()
		applyCancel()
	})

	sentinel := errors.New("shutdown-all-hung-sentinel-19108")
	start := time.Now()
	gotErr := d.runShutdownSequence(context.Background(), &runWg, func() {}, sentinel)
	elapsed := time.Since(start)

	if !errors.Is(gotErr, sentinel) {
		t.Fatalf("runShutdownSequence returned %v, want sentinel %v", gotErr, sentinel)
	}
	// With 170ms total budget, worst-case even under heavy scheduler jitter
	// must finish far below 600ms (whereas unbudgeted waits hang indefinitely
	// or sum to 37+3N seconds).
	const upperBound = 600 * time.Millisecond
	if elapsed > upperBound {
		t.Fatalf("runShutdownSequence took %v against %v total budget (upper bound %v): "+
			"steps are not bounded by one shared shutdown deadline (#19108)",
			elapsed, injectedBudget, upperBound)
	}
	dp.mu.Lock()
	bounded := dp.controlBounded
	dp.mu.Unlock()
	if !bounded {
		t.Error("BeginControlShutdown did not run before blocked steps (#8526)")
	}
}

// TestRunShutdownSequenceRunsHACriticalStepsBeforeLowPriorityJoins19108 proves
// two structural guarantees simultaneously:
//  1. Even when Tier 1 (applySem + run wg) hangs and burns its entire pre-fence
//     allowance, HA-critical steps (transit close, rg_active clear, Kea stop,
//     planned-shutdown resign, cluster stop, FRR #19083 static-NHT settle,
//     dataplane Teardown) STILL execute and complete inside the guaranteed
//     Tier 2 reserve.
//  2. Every HA-critical step executes STRICTLY BEFORE any Tier 3 non-critical
//     join (flow-export retry, aggregator, IPsec rebind, SNMP, flow/IPFIX
//     exporters, host-tunable restore), and hanging Tier 3 joins cannot push
//     total shutdown past the budget.
func TestRunShutdownSequenceRunsHACriticalStepsBeforeLowPriorityJoins19108(t *testing.T) {
	v4, v6, fakeNft := seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, haClusterConfigBody19108())

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblockAll := func() { releaseOnce.Do(func() { close(release) }) }
	var blockerWg sync.WaitGroup
	parkWG := func(wg *sync.WaitGroup) {
		wg.Add(1)
		blockerWg.Add(1)
		go func() {
			defer blockerWg.Done()
			defer wg.Done()
			<-release
		}()
	}

	var orderMu sync.Mutex
	var stepOrder []string
	stepCompleted := make(map[string]bool)
	recordStep := func(step string, completed bool) {
		orderMu.Lock()
		stepOrder = append(stepOrder, step)
		if completed {
			stepCompleted[step] = true
		}
		orderMu.Unlock()
	}

	// Real Kea manager (fast stop, records completion).
	keaRec := newKeaRecorder6787()
	keaDir := t.TempDir()
	kea := dhcpserver.NewManagerForTesting(
		filepath.Join(keaDir, "kea-dhcp4.conf"),
		filepath.Join(keaDir, "kea-dhcp6.conf"),
		keaRec.run,
		keaRec.isActive,
	)
	if err := kea.Apply(servingDHCPConfig6787()); err != nil {
		t.Fatalf("precondition kea.Apply: %v", err)
	}

	// Real FRR manager with an owed #19083 static NHT rebind that settles
	// cleanly during Tier 2's FRR stop.
	frrRec := &frr.RecordingExecutor{}
	frrMgr := frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), frrRec)
	if err := frrMgr.ApplyFull(&frr.FullConfig{ClusterMode: true}); err != nil {
		t.Fatalf("precondition frr.ApplyFull: %v", err)
	}
	frrMgr.RequestStaticNHTReeval19083()

	// Real cluster manager with alive peer so ResignForPlannedShutdown acts.
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(store.ActiveConfig().Chassis.Cluster)
	alivePeer18540(cm)

	daemonCtx, cancelDaemon := context.WithCancel(context.Background())
	_, applyCancel := context.WithCancel(context.Background())

	haCtrl := &budgetTestHA19108{}
	dp := &budgetTestDP19108{ha: haCtrl}
	snmpWg := &sync.WaitGroup{}
	// 1.7s (1/10th of 17s) gives every Tier 2 step >= 15ms–450ms headroom
	// under -race (no tiny-slice flake) while total runtime stays ~0.5s.
	const injectedBudget = 1700 * time.Millisecond
	d := &Daemon{
		store:                  store,
		applySem:               semaphore.NewWeighted(1),
		applyCancel:            applyCancel,
		daemonCtx:              daemonCtx,
		dhcpServer:             kea,
		cluster:                cm,
		frr:                    frrMgr,
		snmpWg:                 snmpWg,
		shutdownBudgetOverride: injectedBudget,
		shutdownStepObserver:   recordStep,
	}
	d.setDataplane(dp)
	d.dataplaneArmed.Store(true)

	// Hang Tier 1 (applySem + run wg) so Tier 1 burns its full pre-fence cap.
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("precondition applySem.Acquire: %v", err)
	}
	var runWg sync.WaitGroup
	parkWG(&runWg)

	// Hang Tier 3 background joins so Tier 3 burns its caps.
	parkWG(&d.flowRetry.wg)
	parkWG(&d.aggWg)
	parkWG(&d.ipsecRebindWg)
	parkWG(snmpWg)

	t.Cleanup(func() {
		unblockAll()
		d.applySem.Release(1)
		blockerWg.Wait()
		cm.Stop()
		frrMgr.Stop()
		cancelDaemon()
		applyCancel()
	})

	sentinel := errors.New("shutdown-priority-sentinel-19108")
	start := time.Now()
	gotErr := d.runShutdownSequence(context.Background(), &runWg, func() {}, sentinel)
	elapsed := time.Since(start)

	if !errors.Is(gotErr, sentinel) {
		t.Fatalf("runShutdownSequence returned %v, want sentinel %v", gotErr, sentinel)
	}
	if elapsed > injectedBudget+500*time.Millisecond {
		t.Fatalf("runShutdownSequence took %v against %v budget despite Tier 3 hangs", elapsed, injectedBudget)
	}

	// 1. Verify every HA-critical action COMPLETED despite hung Tier 1.
	if d.DataplaneArmed() {
		t.Error("HA fail-closed stop left dataplaneArmed=true (#9686)")
	}
	assertTransitForwarding(t, v4, v6, "0", "after HA fail-closed stop")
	if len(fakeNft.barrierCalls) == 0 || fakeNft.barrierCalls[0] != "install" {
		t.Errorf("transit barrier calls = %v, want [install]", fakeNft.barrierCalls)
	}
	haCtrl.mu.Lock()
	rgClears := append([]int(nil), haCtrl.rgClears...)
	watchdogs := append([]int(nil), haCtrl.watchdogs...)
	haCtrl.mu.Unlock()
	if len(rgClears) != 2 {
		t.Errorf("SetRGActive(false) cleared %d RGs (%v), want 2 (#19093)", len(rgClears), rgClears)
	}
	if len(watchdogs) != 2 {
		t.Errorf("SetHAWatchdog(0) cleared %d RGs (%v), want 2", len(watchdogs), watchdogs)
	}
	if keaRec.anyActive() {
		t.Errorf("Kea units remained active after HA shutdown (#6787): calls=%v", keaRec.snapshot())
	}
	if all, _ := hasPlannedShutdownDebt18540(cm); !all {
		t.Error("cluster did not resign all RGs during HA shutdown (#18540)")
	}
	dp.mu.Lock()
	teardowns := dp.teardownCalls
	dp.mu.Unlock()
	if teardowns != 1 {
		t.Errorf("dataplane Teardown() calls = %d, want 1", teardowns)
	}

	// 2. Verify STRICT priority order: every Tier 2 HA-critical step ran and
	// completed BEFORE every Tier 3 non-critical join.
	orderMu.Lock()
	pos := make(map[string]int, len(stepOrder))
	for i, s := range stepOrder {
		if _, exists := pos[s]; !exists {
			pos[s] = i
		}
	}
	snapshotOrder := append([]string(nil), stepOrder...)
	orderMu.Unlock()

	haCriticalSteps := []string{
		"transit-close",
		"rg-active-clear",
		"kea-shutdown",
		"cluster-resign",
		"cluster-stop",
		"frr-stop",
		"dataplane-stop",
	}
	lowPrioritySteps := []string{
		"flow-export-retry-stop",
		"aggregator-stop",
		"ipsec-rebind-stop",
		"snmp-teardown",
		"flow-exporter-stop",
		"ipfix-exporter-stop",
		"restore-step0-tunables",
	}

	maxHA := -1
	for _, s := range haCriticalSteps {
		idx, ok := pos[s]
		if !ok {
			t.Fatalf("HA-critical step %q never executed; order=%v", s, snapshotOrder)
		}
		if !stepCompleted[s] {
			t.Errorf("HA-critical step %q did not complete within its guaranteed reserve; order=%v",
				s, snapshotOrder)
		}
		if idx > maxHA {
			maxHA = idx
		}
	}
	for _, s := range lowPrioritySteps {
		idx, ok := pos[s]
		if !ok {
			t.Fatalf("low-priority step %q was never reached in observer; order=%v", s, snapshotOrder)
		}
		if idx < maxHA {
			t.Errorf("low-priority step %q (pos %d) ran BEFORE an HA-critical step (last HA pos %d); order=%v",
				s, idx, maxHA, snapshotOrder)
		}
	}
}

// TestRunShutdownSequenceDeferredLoopStopsDoNotReWaitAfterTimeout19108 pins
// that once runShutdownSequence has latched and timed out on hung background
// loops, Run()'s defensive defer calls return immediately instead of re-waiting
// another 3s+3s+3s+unbounded past TimeoutStopSec.
func TestRunShutdownSequenceDeferredLoopStopsDoNotReWaitAfterTimeout19108(t *testing.T) {
	seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, "system {\n    host-name fw19108;\n}\n")

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblockAll := func() { releaseOnce.Do(func() { close(release) }) }
	var blockerWg sync.WaitGroup
	parkWG := func(wg *sync.WaitGroup) {
		wg.Add(1)
		blockerWg.Add(1)
		go func() {
			defer blockerWg.Done()
			defer wg.Done()
			<-release
		}()
	}

	daemonCtx, cancelDaemon := context.WithCancel(context.Background())
	d := &Daemon{
		store:                  store,
		applySem:               semaphore.NewWeighted(1),
		daemonCtx:              daemonCtx,
		shutdownBudgetOverride: 85 * time.Millisecond,
	}
	parkWG(&d.pinRetryWg)
	parkWG(&d.schedulerWg)
	parkWG(&d.flowRetry.wg)
	parkWG(&d.aggWg)
	parkWG(&d.ipsecRebindWg)

	t.Cleanup(func() {
		unblockAll()
		blockerWg.Wait()
		cancelDaemon()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var runWg sync.WaitGroup
	if err := d.runShutdownSequence(ctx, &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}

	// Simulate Run()'s defensive defers after runShutdownSequence returns.
	start := time.Now()
	d.stopPinRetryLoop()
	d.stopPolicySchedulerLoopWithContext(ctx)
	d.stopIPsecRebindLoop()
	d.stopFlowExportRetryLoop()
	d.stopAggregator()
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("Run's deferred loop stops re-waited %v after runShutdownSequence already latched them (#19108)",
			elapsed)
	}
}

// TestRunShutdownSequenceBoundsHungDHCPQuiesce19108 pins Blocking Fix #1a:
// dhcp.Manager.Quiesce() previously ran an unbounded m.recompileWG.Wait() in
// Tier 0. With QuiesceBegin (Tier 0) + WaitRecompileTimeout (Tier 1), a wedged
// DHCP recompile callback cannot hang shutdown past its Tier 1 allowance.
func TestRunShutdownSequenceBoundsHungDHCPQuiesce19108(t *testing.T) {
	restoreDebounce := dhcp.SetRecompileDebounceForTesting(5 * time.Millisecond)
	defer restoreDebounce()
	seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, "system {\n    host-name fw-dhcp-19108;\n}\n")

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }

	mgr, err := dhcp.New(t.TempDir(), func() {
		close(entered)
		<-release
	}, func() {})
	if err != nil {
		t.Fatalf("dhcp.New: %v", err)
	}
	t.Cleanup(func() {
		unblock()
		mgr.Close()
	})

	if err := mgr.CommitLeaseForTesting("fxp0", dhcp.AFInet, &dhcp.Lease{}, nil); err != nil {
		t.Fatalf("CommitLeaseForTesting: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("fixture: DHCP recompile callback never started")
	}

	daemonCtx, cancelDaemon := context.WithCancel(context.Background())
	t.Cleanup(cancelDaemon)
	d := &Daemon{
		store:                  store,
		applySem:               semaphore.NewWeighted(1),
		daemonCtx:              daemonCtx,
		dhcp:                   mgr,
		shutdownBudgetOverride: 170 * time.Millisecond,
	}

	var runWg sync.WaitGroup
	start := time.Now()
	if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}
	elapsed := time.Since(start)
	if !mgr.Quiesced() {
		t.Error("runShutdownSequence did not latch dhcp.Manager.Quiesced()")
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("runShutdownSequence took %v with a hung DHCP callback; Quiesce join is not bounded (#19108)", elapsed)
	}
}

// TestRunShutdownSequenceLatchesPolicySchedulerEvenWhenBudgetExhausted19108 pins
// Blocking Fix #1b: even if the remaining shutdown budget hits 0 BEFORE
// policy-scheduler-stop runs, runShutdownSequence still latches
// schedulerStopped=true and cancels schedulerCancel (bounding only
// schedulerWg.Wait to 0ms) so Run()'s defensive defer cannot hang on an
// unbounded schedulerWg.Wait().
func TestRunShutdownSequenceLatchesPolicySchedulerEvenWhenBudgetExhausted19108(t *testing.T) {
	seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, "system {\n    host-name fw-sched-19108;\n}\n")

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	var blockerWg sync.WaitGroup

	schedCtx, schedCancel := context.WithCancel(context.Background())
	daemonCtx, cancelDaemon := context.WithCancel(context.Background())

	// Use an ultra-short budget (15ms) and burn all of it in Tier 1 (applySem
	// + runWg) + Tier 2's transit-close / pin-retry so remaining == 0 when
	// policy-scheduler-stop runs.
	d := &Daemon{
		store:                  store,
		applySem:               semaphore.NewWeighted(1),
		daemonCtx:              daemonCtx,
		schedulerCancel:        schedCancel,
		shutdownBudgetOverride: 15 * time.Millisecond,
	}
	d.schedulerWg.Add(1)
	blockerWg.Add(1)
	go func() {
		defer blockerWg.Done()
		defer d.schedulerWg.Done()
		<-release
	}()
	d.pinRetryWg.Add(1)
	blockerWg.Add(1)
	go func() {
		defer blockerWg.Done()
		defer d.pinRetryWg.Done()
		<-release
	}()
	// Sleep inside observer on pin-retry-stop to deterministically exhaust the
	// 15ms budget right before policy-scheduler-stop runs.
	d.shutdownStepObserver = func(step string, _ bool) {
		if step == "pin-retry-stop" {
			time.Sleep(25 * time.Millisecond)
		}
	}

	t.Cleanup(func() {
		unblock()
		blockerWg.Wait()
		cancelDaemon()
		schedCancel()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	var runWg sync.WaitGroup
	start := time.Now()
	if err := d.runShutdownSequence(ctx, &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("runShutdownSequence took %v with exhausted budget and blocked schedulerWg", elapsed)
	}
	if !d.schedulerStopped.Load() {
		t.Fatal("schedulerStopped was not latched when budget hit 0 (#19108)")
	}
	if schedCtx.Err() == nil {
		t.Fatal("schedulerCancel was not called when budget hit 0 (#19108)")
	}

	// Run()'s defensive defer must now return immediately instead of hanging.
	deferStart := time.Now()
	d.stopPolicySchedulerLoopWithContext(ctx)
	if elapsed := time.Since(deferStart); elapsed > 20*time.Millisecond {
		t.Fatalf("Run's deferred stopPolicySchedulerLoopWithContext blocked %v after exhausted-budget shutdown", elapsed)
	}
}

// TestRunShutdownSequenceFencesEventEngineAndIPsecRebindBeforeTier219108 pins
// Blocking Fix #2: RPM, eventEngine, natPoolAlarm, and ipsecRebindRetryLoop
// must be cancelled/fenced in Tier 0 (strictly BEFORE Tier 2 HA teardown) so
// Tier 2's own VIP/FRR/dataplane teardown cannot trip RPM -> eventEngine ->
// commitAndApply or let ipsecRebindRetryLoop fire mid-shutdown.
func TestRunShutdownSequenceFencesEventEngineAndIPsecRebindBeforeTier219108(t *testing.T) {
	seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, haClusterConfigBody19108())

	daemonCtx, cancelDaemon := context.WithCancel(context.Background())
	t.Cleanup(cancelDaemon)

	rpmMgr := rpm.New()
	var rpmTransitions atomic.Int32
	rpmMgr.SetTransitionCallback(func(rpm.Transition) { rpmTransitions.Add(1) })

	var rebindAppliesDuringTier2 atomic.Int32
	var inTier2 atomic.Bool
	var tier2WitnessChecked atomic.Bool
	var rpmCallbackClearedBeforeTier2 atomic.Bool
	var fenceActiveBeforeTier2 atomic.Bool
	var rebindRefusedDuringTier2 atomic.Bool

	d := &Daemon{
		store:                 store,
		applySem:              semaphore.NewWeighted(1),
		daemonCtx:             daemonCtx,
		rpm:                   rpmMgr,
		ipsec:                 ipsec.New(),
		ipsecRebindActiveCfg:  func() *config.Config { return dhcpBoundIPsecConfig() },
		ipsecRebindRetryEvery: 2 * time.Millisecond,
	}
	d.initEventEngine()
	// Arm a real event-options policy so if BeginShutdown + fence were absent,
	// HandleEvent during Tier 2 would trigger a real commitAndApply!
	d.reconcileEventOptions(&config.Config{
		EventOptions: []*config.EventPolicy{{
			Name:         "shutdown-fence-19108",
			Events:       []string{"ping_test_failed"},
			ThenCommands: []string{"set system host-name mutated-during-shutdown"},
			PlantClass:   "super-user",
		}},
	})
	// Arm a NAT pool alarm monitor to confirm cancelNATPoolAlarm runs in Tier 0.
	alarmMon := natpoolalarm.New(func() natpoolalarm.View { return natpoolalarm.View{Available: true} }, func(int, string) {})
	alarmMon.Start()
	d.natPoolAlarm.Store(alarmMon)

	d.ipsecApply = func(*config.Config) error {
		if inTier2.Load() {
			rebindAppliesDuringTier2.Add(1)
		}
		return errors.New("charon down")
	}

	// Arm the IPsec rebind retry loop and confirm it ticks before shutdown.
	var preShutdownTicks atomic.Int32
	origApply := d.ipsecApply
	d.ipsecApply = func(c *config.Config) error {
		preShutdownTicks.Add(1)
		return origApply(c)
	}
	func() {
		if err := d.applySem.Acquire(context.Background(), 1); err != nil {
			t.Fatalf("acquire applySem: %v", err)
		}
		defer d.applySem.Release(1)
		d.reapplyIPsecLocked(dhcpBoundIPsecConfig())
	}()
	waitFor(t, 2*time.Second, "ipsec rebind loop to tick before shutdown", func() bool {
		return preShutdownTicks.Load() >= 2
	})

	// Tier 2 witness: executes inside dp.Teardown() (during Tier 2, BEFORE Tier 3).
	dp := &budgetTestDP19108{
		ha: &budgetTestHA19108{},
		onTeardown: func() {
			inTier2.Store(true)
			defer inTier2.Store(false)
			tier2WitnessChecked.Store(true)
			rpmCallbackClearedBeforeTier2.Store(!rpmMgr.HasEventCallback())
			fenceActiveBeforeTier2.Store(d.applyFencedForBackground())
			// Attempt a direct tryIPsecRebindRetry during Tier 2: must refuse and disarm.
			rebindRefusedDuringTier2.Store(d.tryIPsecRebindRetry(context.Background()))
			// Trigger an RPM event into eventEngine during Tier 2: must not start a commit.
			d.eventEngine.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "p1", TestName: "t1"})
			// Hold briefly so any uncancelled 2ms rebind ticker or event worker would fire.
			time.Sleep(20 * time.Millisecond)
		},
	}
	d.setDataplane(dp)
	d.dataplaneArmed.Store(true)

	var runWg sync.WaitGroup
	if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}

	if !tier2WitnessChecked.Load() {
		t.Fatal("fixture: Tier 2 dp.Teardown witness never executed")
	}
	if !rpmCallbackClearedBeforeTier2.Load() {
		t.Error("rpm event callback was still wired during Tier 2 teardown (#19108)")
	}
	if !fenceActiveBeforeTier2.Load() {
		t.Error("background-apply fence was not active during Tier 2 teardown (#19108)")
	}
	if !rebindRefusedDuringTier2.Load() {
		t.Error("tryIPsecRebindRetry did not refuse when background applies were fenced (#19108)")
	}
	if got := rebindAppliesDuringTier2.Load(); got != 0 {
		t.Errorf("ipsecRebindRetryLoop fired %d apply call(s) during Tier 2 teardown; must be cancelled/fenced in Tier 0 (#19108)", got)
	}
	if cfg := store.ActiveConfig(); cfg != nil && cfg.System.HostName == "mutated-during-shutdown" {
		t.Fatal("eventEngine committed a configuration change during Tier 2 teardown (#19108)")
	}
}

// TestRunShutdownSequenceResetMarksHandoffDirtyWhenDataplaneStopTimesOut19108
// pins Blocking Fix #3: if dataplane-stop times out during a factory-reset
// shutdown, runShutdownSequence must NOT sweep and pretend the helper is gone —
// it must mark the reset handoff dirty fail-closed (#10769, #19108).
func TestRunShutdownSequenceResetMarksHandoffDirtyWhenDataplaneStopTimesOut19108(t *testing.T) {
	seamTransitClose9686(t)
	root := t.TempDir()
	origFlag := configstore.ResetHandoffPath
	configstore.ResetHandoffPath = filepath.Join(root, "run", "xpf", "reset-handoff.json")
	if err := os.MkdirAll(filepath.Dir(configstore.ResetHandoffPath), 0o755); err != nil {
		t.Fatalf("mkdir reset handoff dir: %v", err)
	}
	t.Cleanup(func() { configstore.ResetHandoffPath = origFlag })

	store, err := configstore.New(filepath.Join(root, "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet("set system dataplane-type userspace\n"); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	// Block Close() (standalone reset takes hitless Close arm) until release
	// so dataplane-stop times out.
	dp := &blockingCloseDP19108{gate: release}
	daemonCtx, cancelDaemon := context.WithCancel(context.Background())
	t.Cleanup(cancelDaemon)
	d := &Daemon{
		store:                  store,
		applySem:               semaphore.NewWeighted(1),
		daemonCtx:              daemonCtx,
		shutdownBudgetOverride: 85 * time.Millisecond,
	}
	d.setDataplane(dp)
	d.enterResetGeneration()

	var runWg sync.WaitGroup
	if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}

	_, dirty, _, present, err := configstore.ReadResetHandoff()
	if err != nil || !present || dirty == "" {
		t.Fatalf("reset handoff must be marked dirty when dataplane-stop times out: dirty=%q present=%v err=%v",
			dirty, present, err)
	}
	if !strings.Contains(dirty, configstore.ResetHandoffReasonHelper) {
		t.Errorf("dirty reason %q does not name helper timeout (%q)", dirty, configstore.ResetHandoffReasonHelper)
	}
	if err := configstore.CheckResetHandoff(); !errors.Is(err, configstore.ErrResetHandoffDirty) {
		t.Fatalf("CheckResetHandoff() = %v, want ErrResetHandoffDirty", err)
	}
}

type blockingCloseDP19108 struct {
	dataplane.RuntimeDataPlane
	gate <-chan struct{}
}

func (d *blockingCloseDP19108) Start(context.Context) error { return nil }
func (d *blockingCloseDP19108) Close() error                { <-d.gate; return nil }
func (d *blockingCloseDP19108) Teardown() error             { <-d.gate; return nil }

// TestRunShutdownSequenceResetMarksHandoffDirtyWhenSweepSkippedOrTimedOut19108
// pins the fail-closed #10769/#19108 guard when dataplane-stop SUCCEEDS
// (dataplaneStopped == true) but reset-helper-state-sweep itself is skipped or
// times out because the remaining shutdown budget is exhausted: shutdown must
// synchronously mark the reset handoff dirty rather than silently leaving an
// unswept helper state file behind.
func TestRunShutdownSequenceResetMarksHandoffDirtyWhenSweepSkippedOrTimedOut19108(t *testing.T) {
	seamTransitClose9686(t)
	root := t.TempDir()
	origFlag := configstore.ResetHandoffPath
	configstore.ResetHandoffPath = filepath.Join(root, "run", "xpf", "reset-handoff.json")
	if err := os.MkdirAll(filepath.Dir(configstore.ResetHandoffPath), 0o755); err != nil {
		t.Fatalf("mkdir reset handoff dir: %v", err)
	}
	t.Cleanup(func() { configstore.ResetHandoffPath = origFlag })

	stateFile := filepath.Join(root, "run", "xpf", "userspace-state.json")
	if err := os.WriteFile(stateFile, []byte(`{"residue":true}`), 0o600); err != nil {
		t.Fatalf("seed helper state file: %v", err)
	}
	store, err := configstore.New(filepath.Join(root, "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	setCfg := "set system dataplane-type userspace\nset system dataplane state-file " + stateFile + "\n"
	if _, err := store.LoadSet(setCfg); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()

	dp := &budgetTestDP19108{ha: &budgetTestHA19108{}}
	daemonCtx, cancelDaemon := context.WithCancel(context.Background())
	t.Cleanup(cancelDaemon)

	var dataplaneCompleted atomic.Bool
	var sweepObserved atomic.Bool
	var sweepCompleted atomic.Bool
	const injectedBudget = 30 * time.Millisecond
	d := &Daemon{
		store:                  store,
		applySem:               semaphore.NewWeighted(1),
		daemonCtx:              daemonCtx,
		shutdownBudgetOverride: injectedBudget,
		shutdownStepObserver: func(step string, completed bool) {
			switch step {
			case "dataplane-stop":
				dataplaneCompleted.Store(completed)
				// Exhaust the remaining shutdown budget right after
				// dataplane-stop succeeds so reset-helper-state-sweep sees 0
				// remaining budget and is skipped (sweepOK == false).
				time.Sleep(injectedBudget + 15*time.Millisecond)
			case "reset-helper-state-sweep":
				sweepObserved.Store(true)
				sweepCompleted.Store(completed)
			}
		},
	}
	d.setDataplane(dp)
	d.enterResetGeneration()

	var runWg sync.WaitGroup
	if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}

	if !dataplaneCompleted.Load() {
		t.Fatal("fixture: dataplane-stop did not succeed; this test covers dataplaneStopped==true with sweepOK==false")
	}
	if !sweepObserved.Load() || sweepCompleted.Load() {
		t.Fatalf("fixture: reset-helper-state-sweep observed=%v completed=%v, want observed=true completed=false",
			sweepObserved.Load(), sweepCompleted.Load())
	}
	_, dirty, _, present, err := configstore.ReadResetHandoff()
	if err != nil || !present || dirty == "" {
		t.Fatalf("reset handoff must be marked dirty when reset-helper-state-sweep is skipped/timed out: dirty=%q present=%v err=%v",
			dirty, present, err)
	}
	if !strings.Contains(dirty, configstore.ResetHandoffReasonHelper) || !strings.Contains(dirty, "timed out or skipped") {
		t.Errorf("dirty reason %q does not identify helper sweep timeout/skip", dirty)
	}
	if err := configstore.CheckResetHandoff(); !errors.Is(err, configstore.ErrResetHandoffDirty) {
		t.Fatalf("CheckResetHandoff() = %v, want ErrResetHandoffDirty", err)
	}
}

// TestRunShutdownSequenceHungFRRWithdrawBoundedByFRRStopCap19108 pins that a
// hung #19109/#19122 graceful FRR withdrawal batch is strictly bounded by
// shutdownFRRStopCap (zero budget increase) and never starves subsequent Tier 2
// HA-critical steps (such as dataplane-stop).
func TestRunShutdownSequenceHungFRRWithdrawBoundedByFRRStopCap19108(t *testing.T) {
	seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, haWithdrawConfigBody19109(false))
	cfg := store.ActiveConfig()

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	t.Cleanup(cm.Stop)
	alivePeer18540(cm)
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)

	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })
	frrRec := &frr.RecordingExecutor{
		ShutdownBatchGate: gate,
	}
	frrMgr := frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), frrRec)
	t.Cleanup(frrMgr.Stop)

	dp := &budgetTestDP19108{ha: &budgetTestHA19108{}}
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	t.Cleanup(daemonCancel)

	var frrObserved, frrCompleted, dpCompleted atomic.Bool
	const injectedBudget = 340 * time.Millisecond // frr-stop scales to ~50ms
	d := &Daemon{
		store:                  store,
		applySem:               semaphore.NewWeighted(1),
		daemonCtx:              daemonCtx,
		cluster:                cm,
		frr:                    frrMgr,
		shutdownBudgetOverride: injectedBudget,
		shutdownStepObserver: func(step string, completed bool) {
			switch step {
			case "frr-stop":
				frrObserved.Store(true)
				frrCompleted.Store(completed)
			case "dataplane-stop":
				dpCompleted.Store(completed)
			}
		},
	}
	d.setDataplane(dp)
	if err := frrMgr.ApplyFull(d.assembleFRRConfig(cfg, nil)); err != nil {
		t.Fatalf("precondition ApplyFull: %v", err)
	}

	start := time.Now()
	var runWg sync.WaitGroup
	if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("runShutdownSequence took %v with hung FRR withdrawal, expected prompt bound within %v", elapsed, injectedBudget)
	}
	if !frrObserved.Load() {
		t.Fatal("frr-stop step was never observed")
	}
	if got := frrRec.ShutdownBatchesSnapshot(); len(got) != 1 {
		t.Fatalf("ShutdownBatches = %d, want 1", len(got))
	}
	if len(frrRec.ShutdownBatchCtxCanceled) != 1 || frrRec.ShutdownBatchCtxCanceled[0] {
		t.Errorf("ShutdownBatchCtxCanceled = %v, want [false]", frrRec.ShutdownBatchCtxCanceled)
	}
	if len(frrRec.ShutdownBatchHasDeadline) != 1 || !frrRec.ShutdownBatchHasDeadline[0] {
		t.Errorf("ShutdownBatchHasDeadline = %v, want [true]", frrRec.ShutdownBatchHasDeadline)
	}
	if !dpCompleted.Load() {
		t.Error("hung FRR withdrawal starved dataplane-stop")
	}
	// Because ShutdownBatchGate selects on ctx.Done(), the withdrawal batch
	// cancels right at frrBudget (so frr-stop may report either timed-out or
	// just-returned on cancellation); the crucial invariant is bounded wall time
	// and dataplane-stop completion.
	_ = frrCompleted.Load()
}
