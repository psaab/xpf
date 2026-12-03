package daemon

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"
)

// Compile-time wiring proofs (#19118): the production runtime adapter published
// to the daemon (and its underlying Manager) MUST carry every narrow capability
// that evaluateArmCoverage / rearmDataplaneFromApply consults.
var _ armCoverageSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
var _ helperSupervisorStateSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
var _ helperElectionReadinessSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
var _ helperExitSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
var _ memberShimVerdictSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
var _ xskLivenessSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
var _ xskLivenessSource = (*dpuserspace.Manager)(nil)

// applyRearmDP19118 models a userspace runtime dataplane with controllable
// arm-coverage summary, attached XDP link count, helper supervisor state,
// #18697/#18685 helper election readiness, #18791 unexpected exit signal,
// #19110/#19140 member-shim verdict, and lock-free XSK liveness proof.
type applyRearmDP19118 struct {
	dataplane.RuntimeDataPlane
	mu                 sync.Mutex
	uncovered          int
	total              int
	ran                bool
	seen               bool
	attachedLinks      int
	running            atomic.Bool
	crashLooping       atomic.Bool
	notReady           atomic.Bool
	exitedUnexpectedly atomic.Bool
	xskProven          atomic.Bool
	memberVerdict      dpuserspace.DataMemberShimVerdict
	memberVerdictOK    bool
	startErr           error
	applyResult        *dataplane.ApplyResult
	applyErr           error
	workerArmDebtCalls int
}

func newApplyRearmDP19118() *applyRearmDP19118 {
	dp := &applyRearmDP19118{
		RuntimeDataPlane: &armedRecorderDP{},
		total:            2,
		ran:              true,
		seen:             true,
		attachedLinks:    2,
	}
	dp.running.Store(true)
	dp.xskProven.Store(true)
	return dp
}

func (f *applyRearmDP19118) Start(_ context.Context) error { return f.startErr }

func (f *applyRearmDP19118) ApplyConfig(_ context.Context, _ *config.Config) (*dataplane.ApplyResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applyResult, f.applyErr
}

func (f *applyRearmDP19118) RecordDeferredWorkerArmDebt() {
	f.mu.Lock()
	f.workerArmDebtCalls++
	f.mu.Unlock()
}

func (f *applyRearmDP19118) setCoverage(uncovered, total int, ran, seen bool) {
	f.mu.Lock()
	f.uncovered = uncovered
	f.total = total
	f.ran = ran
	f.seen = seen
	f.mu.Unlock()
}

func (f *applyRearmDP19118) setAttachedLinks(n int) {
	f.mu.Lock()
	f.attachedLinks = n
	f.mu.Unlock()
}

func (f *applyRearmDP19118) setMemberVerdict(v dpuserspace.DataMemberShimVerdict, ok bool) {
	f.mu.Lock()
	f.memberVerdict = v
	f.memberVerdictOK = ok
	f.mu.Unlock()
}

func (f *applyRearmDP19118) ArmCoverageSummary() (int, int, bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.uncovered, f.total, f.ran, f.seen
}

func (f *applyRearmDP19118) AttachedXDPLinkCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attachedLinks
}

func (f *applyRearmDP19118) SetAttachedLinksObserver(func()) {}

func (f *applyRearmDP19118) HelperSupervisorState() (bool, bool) {
	return f.running.Load(), f.crashLooping.Load()
}

func (f *applyRearmDP19118) SetHelperSupervisorObserver(func()) {}

func (f *applyRearmDP19118) HelperElectionNotReady() bool {
	return f.notReady.Load()
}

func (f *applyRearmDP19118) HelperExitedUnexpectedly() bool {
	return f.exitedUnexpectedly.Load()
}

func (f *applyRearmDP19118) XSKLivenessProven() bool {
	return f.xskProven.Load()
}

func (f *applyRearmDP19118) DataMemberShimVerdict() (dpuserspace.DataMemberShimVerdict, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.memberVerdict, f.memberVerdictOK
}

func newApplyRearmCluster19118(t *testing.T) *cluster.Manager {
	t.Helper()
	m := cluster.NewManager(0, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200}},
			{ID: 1, NodePriorities: map[int]int{0: 200}},
		},
	})
	return m
}

func rgHasArmDebt19118(t *testing.T, m *cluster.Manager, rgID int) bool {
	t.Helper()
	for _, state := range m.GroupStates() {
		if state.GroupID != rgID {
			continue
		}
		for _, iface := range state.MonitorFails {
			if iface == cluster.DataplaneArmMonitorIface {
				return true
			}
		}
		return false
	}
	t.Fatalf("redundancy group %d not found", rgID)
	return false
}

// TestPublishedUserspaceDataplaneSatisfiesXSKLiveness19118 verifies that the
// daemon's real buildRuntimeDataPlane("") output exposes xskLivenessSource and
// fails closed (false) on a fresh dataplane.
func TestPublishedUserspaceDataplaneSatisfiesXSKLiveness19118(t *testing.T) {
	dp, err := buildRuntimeDataPlane("")
	if err != nil {
		t.Fatalf("buildRuntimeDataPlane(\"\"): %v", err)
	}
	src, ok := any(dp).(xskLivenessSource)
	if !ok {
		t.Fatalf("production runtime type %T does not satisfy xskLivenessSource", dp)
	}
	if src.XSKLivenessProven() {
		t.Fatal("freshly constructed production dataplane reported XSKLivenessProven=true, want false")
	}
}

// TestApplyDisarmRearmsOnCompletedFullApply19118 is the primary #19118 defect
// cell (RED at master): an apply-stage arm-coverage failure disarms the node,
// closes transit, and puts DataplaneArmMonitorIface debt on every RG. A later
// full apply that proves complete coverage with a healthy/ready helper and
// proven XSK liveness MUST re-arm the node ("apply-recovered"), re-open
// kernel transit with the armed forward fence, and clear arm debt on all RGs.
func TestApplyDisarmRearmsOnCompletedFullApply19118(t *testing.T) {
	v4, v6 := withTempTransitForwardSysctls(t, "0")
	fence := withBarrierRecorder(t)
	cm := newApplyRearmCluster19118(t)
	dp := newApplyRearmDP19118()

	d := &Daemon{cluster: cm}
	d.setDataplane(dp)
	d.markDataplaneArmed("boot")

	// Precondition: healthy boot armed state with full RG weight and open transit.
	if !d.DataplaneArmed() {
		t.Fatal("precondition: daemon must start armed")
	}
	assertTransitForwarding(t, v4, v6, "1", "after healthy boot arm")
	if rgWeight(t, cm, 0) != 255 || rgWeight(t, cm, 1) != 255 {
		t.Fatalf("precondition: RG weights = (%d, %d), want (255, 255)",
			rgWeight(t, cm, 0), rgWeight(t, cm, 1))
	}

	// Step 1: transient boot apply XDP attach failure -> uncovered surface disarms.
	dp.setCoverage(1, 2, true, true)
	fence.barrierCalls = nil
	fence.fenceCalls10302 = nil
	d.applyKernelTuning(&config.Config{})

	if d.DataplaneArmed() {
		t.Fatal("apply-stage uncovered surface must disarm the node")
	}
	assertTransitForwarding(t, v4, v6, "0", "after apply-stage coverage disarm")
	if got := lastBarrierCall(fence); got != "install" {
		t.Fatalf("unarmed transit barrier = %q, want install", got)
	}
	if !rgHasArmDebt19118(t, cm, 0) || !rgHasArmDebt19118(t, cm, 1) {
		t.Fatal("apply-stage disarm must install DataplaneArmMonitorIface debt on all RGs")
	}
	if rgWeight(t, cm, 0) != 1 || rgWeight(t, cm, 1) != 1 {
		t.Fatalf("disarmed RG weights = (%d, %d), want (1, 1)",
			rgWeight(t, cm, 0), rgWeight(t, cm, 1))
	}

	// Step 2: later full apply completes with full coverage + healthy helper +
	// proven XSK liveness (also verify DataMemberShimUnverified does NOT block).
	dp.setCoverage(0, 2, true, true)
	dp.setMemberVerdict(dpuserspace.DataMemberShimVerdict{
		Checked: true,
		Members: []dpuserspace.DataMemberShimState{
			{LinuxName: "ge-0-0-1", ConfigName: "ge-0/0/1", Status: dpuserspace.DataMemberShimUnverified},
		},
	}, true)
	fence.barrierCalls = nil
	fence.fenceCalls10302 = nil
	d.applyKernelTuning(&config.Config{})

	if !d.DataplaneArmed() {
		t.Fatal("completed apply with full coverage, healthy helper, and proven XSK liveness must re-arm (#19118)")
	}
	assertTransitForwarding(t, v4, v6, "1", "after apply-boundary re-arm")
	if got := lastFenceCall10302(fence); got != "install" {
		t.Fatalf("armed forward fence after re-arm = %q, want install", got)
	}
	if rgHasArmDebt19118(t, cm, 0) || rgHasArmDebt19118(t, cm, 1) {
		t.Fatal("apply-boundary re-arm must clear DataplaneArmMonitorIface debt on all RGs")
	}
	if rgWeight(t, cm, 0) != 255 || rgWeight(t, cm, 1) != 255 {
		t.Fatalf("re-armed RG weights = (%d, %d), want (255, 255)",
			rgWeight(t, cm, 0), rgWeight(t, cm, 1))
	}
}

// TestApplyCoverageDisarmCannotDowngradeNonApplyOrigin19118 pins that a
// concurrent or subsequent markDataplaneArmFailedWithOrigin(dataplaneDisarmApplyCoverage, ...)
// can NEVER downgrade an existing Start/boot, NotArmed, RxVlan, or never-armed
// (None) state into an apply-recoverable origin.
func TestApplyCoverageDisarmCannotDowngradeNonApplyOrigin19118(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(d *Daemon)
		wantOrigin dataplaneDisarmOrigin
	}{
		{
			name: "start_or_fatal",
			setup: func(d *Daemon) {
				d.markDataplaneArmFailed("boot: dataplane start failed", "restart xpfd", errors.New("start failed"))
			},
			wantOrigin: dataplaneDisarmStartOrFatal,
		},
		{
			name: "deliberate_not_armed",
			setup: func(d *Daemon) {
				d.markDataplaneNotArmed("shutdown", "stopping")
			},
			wantOrigin: dataplaneDisarmNotArmed,
		},
		{
			name: "rxvlan_quarantine",
			setup: func(d *Daemon) {
				d.markDataplaneArmed("boot")
				d.transitGateMu.Lock()
				d.dataplaneArmed.Store(false)
				d.dataplaneDisarmOrigin.Store(uint32(dataplaneDisarmRxVlan))
				d.transitGateMu.Unlock()
			},
			wantOrigin: dataplaneDisarmRxVlan,
		},
		{
			name:       "never_armed_none",
			setup:      func(_ *Daemon) {},
			wantOrigin: dataplaneDisarmNone,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withTempTransitForwardSysctls(t, "0")
			withBarrierRecorder(t)
			dp := newApplyRearmDP19118()
			dp.setCoverage(0, 2, true, true)
			d := &Daemon{}
			d.setDataplane(dp)
			tc.setup(d)

			// Simulate a racing apply-coverage disarm arriving after the non-apply disarm.
			d.markDataplaneArmFailedWithOrigin(dataplaneDisarmApplyCoverage, "apply", "re-apply", errors.New("uncovered"))

			if got := dataplaneDisarmOrigin(d.dataplaneDisarmOrigin.Load()); got != tc.wantOrigin {
				t.Fatalf("%s: disarm origin downgraded to %v, want %v", tc.name, got, tc.wantOrigin)
			}
			// A subsequent clean apply MUST NOT re-arm.
			d.applyKernelTuning(&config.Config{})
			if d.DataplaneArmed() {
				t.Fatalf("%s: apply re-armed after attempted origin downgrade", tc.name)
			}
		})
	}
}

// TestStartFailureStaysStrictlyOneWayLatched19118 is Control 1: a disarm from
// a boot/Start failure (or deliberate not-armed / never-armed / rxvlan
// quarantine) MUST stay strictly one-way latched even when a later apply sees
// complete coverage, a healthy helper, and proven XSK liveness.
func TestStartFailureStaysStrictlyOneWayLatched19118(t *testing.T) {
	cases := []struct {
		name   string
		disarm func(d *Daemon, dp *applyRearmDP19118)
	}{
		{
			name: "boot_start_failure_direct",
			disarm: func(d *Daemon, _ *applyRearmDP19118) {
				d.markDataplaneArmFailed("boot: dataplane start failed", "restart xpfd", errors.New("shim load failed"))
			},
		},
		{
			name: "boot_start_failure_via_armBootDataplane",
			disarm: func(d *Daemon, dp *applyRearmDP19118) {
				dp.startErr = errors.New("LoadUserspaceShim failed")
				d.armBootDataplane(dp)
				// Even if a dataplane cell were somehow populated again, Start failure stays latched.
				d.setDataplane(dp)
			},
		},
		{
			name: "bootstrap_exit_start_failure",
			disarm: func(d *Daemon, _ *applyRearmDP19118) {
				d.markDataplaneArmFailed("bootstrap exit: dataplane start failed", "restart xpfd", errors.New("start failed"))
			},
		},
		{
			name: "deliberate_not_armed",
			disarm: func(d *Daemon, _ *applyRearmDP19118) {
				d.markDataplaneNotArmed("shutdown", "daemon stopping")
			},
		},
		{
			name: "never_armed_zero_daemon",
			disarm: func(_ *Daemon, _ *applyRearmDP19118) {
				// Never armed; dataplaneArmed is false and origin is dataplaneDisarmNone.
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6 := withTempTransitForwardSysctls(t, "1")
			fence := withBarrierRecorder(t)
			cm := newApplyRearmCluster19118(t)
			dp := newApplyRearmDP19118()
			dp.setCoverage(0, 2, true, true)

			d := &Daemon{cluster: cm}
			d.setDataplane(dp)
			tc.disarm(d, dp)

			if d.DataplaneArmed() {
				t.Fatal("precondition: daemon must be disarmed")
			}

			fence.fenceCalls10302 = nil
			d.applyKernelTuning(&config.Config{})

			if d.DataplaneArmed() {
				t.Fatalf("%s: later full apply erroneously re-armed a non-apply disarm", tc.name)
			}
			assertTransitForwarding(t, v4, v6, "0", "after non-apply disarm + later apply")
			if len(fence.fenceCalls10302) != 0 {
				t.Fatalf("%s: armed fence must not be installed while latched disarmed: %v", tc.name, fence.fenceCalls10302)
			}
		})
	}
}

// TestRealRxVlanQuarantineOverridesApplyDisarmOrigin19118 drives the REAL
// quarantineRxVlanBinding path starting from an active dataplaneDisarmApplyCoverage
// disarm (across both the barrier-failure branch and the no-detach-capability
// branch). Deleting the dataplaneDisarmRxVlan stores in rxvlan_audit_11446.go
// deterministically REDs this test.
func TestRealRxVlanQuarantineOverridesApplyDisarmOrigin19118(t *testing.T) {
	for _, tc := range []struct {
		name        string
		barrierFail bool
	}{
		{"no_detach_capability_branch", false},
		{"barrier_install_failure_branch", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6 := withTempTransitForwardSysctls(t, "0")
			fence := withBarrierRecorder(t)
			if tc.barrierFail {
				fence.barrierInstall = func() error { return errors.New("nft barrier install failed") }
			}

			store := storeWithPlainVLANParents11446(t)
			oldByName := rxVlanAuditLinkByName
			rxVlanAuditLinkByName = func(name string) (netlink.Link, error) {
				return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 40, Name: name, Flags: net.FlagUp}}, nil
			}
			t.Cleanup(func() { rxVlanAuditLinkByName = oldByName })

			oldDown := rxVlanAuditLinkSetDown
			rxVlanAuditLinkSetDown = func(netlink.Link) error { return nil }
			t.Cleanup(func() { rxVlanAuditLinkSetDown = oldDown })

			dp := newApplyRearmDP19118()
			d := &Daemon{
				store:    store,
				applySem: semaphore.NewWeighted(1),
			}
			d.setDataplane(dp)
			d.markDataplaneArmed("boot")

			// Enter apply-stage disarm first.
			dp.setCoverage(1, 2, true, true)
			d.applyKernelTuning(&config.Config{})
			if d.DataplaneArmed() || dataplaneDisarmOrigin(d.dataplaneDisarmOrigin.Load()) != dataplaneDisarmApplyCoverage {
				t.Fatalf("precondition: want apply-disarmed, armed=%v origin=%v",
					d.DataplaneArmed(), dataplaneDisarmOrigin(d.dataplaneDisarmOrigin.Load()))
			}

			// Now real rxvlan quarantine fires (applyRearmDP19118 has no DetachXDP
			// method, or barrier fails when tc.barrierFail is true).
			state := newRxVlanAuditState()
			quarantined, _ := d.quarantineRxVlanBinding(context.Background(), "ge-0-0-0", state)
			if !quarantined || !state.transitSuppressed {
				t.Fatalf("precondition: expected quarantine with transitSuppressed, got quarantined=%v suppressed=%v",
					quarantined, state.transitSuppressed)
			}
			if got := dataplaneDisarmOrigin(d.dataplaneDisarmOrigin.Load()); got != dataplaneDisarmRxVlan {
				t.Fatalf("quarantineRxVlanBinding left origin=%v, want dataplaneDisarmRxVlan", got)
			}

			// Clear barrier fault and restore full coverage: an apply MUST NOT bypass rxvlan quarantine.
			fence.barrierInstall = nil
			dp.setCoverage(0, 2, true, true)
			d.applyKernelTuning(&config.Config{})
			if d.DataplaneArmed() {
				t.Fatalf("%s: apply bypassed active rxvlan quarantine and re-armed", tc.name)
			}
			assertTransitForwarding(t, v4, v6, "0", tc.name)
		})
	}
}

// TestApplyDisarmDoesNotRearmOnIncompleteOrFailedApply19118 is Control 2:
// an apply-stage disarm must stay disarmed if a later apply has incomplete
// coverage, empty coverage (total == 0), unknown coverage, zero attached XDP
// links, or a failed dataplane apply phase.
func TestApplyDisarmDoesNotRearmOnIncompleteOrFailedApply19118(t *testing.T) {
	cases := []struct {
		name          string
		uncovered     int
		total         int
		ran, seen     bool
		attachedLinks int
		dataplaneOK   bool
	}{
		{"incomplete_coverage", 1, 2, true, true, 2, true},
		{"empty_zero_surfaces", 0, 0, true, true, 2, true},
		{"unknown_not_seen", 0, 0, false, false, 2, true},
		{"unknown_not_ran", 0, 2, false, true, 2, true},
		{"zero_attached_xdp_links", 0, 2, true, true, 0, true},
		{"complete_coverage_but_dataplane_apply_failed", 0, 2, true, true, 2, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6 := withTempTransitForwardSysctls(t, "0")
			withBarrierRecorder(t)
			cm := newApplyRearmCluster19118(t)
			dp := newApplyRearmDP19118()

			d := &Daemon{cluster: cm}
			d.setDataplane(dp)
			d.markDataplaneArmed("boot")

			// Disarm via apply-stage coverage failure.
			dp.setCoverage(1, 2, true, true)
			d.applyKernelTuning(&config.Config{})
			if d.DataplaneArmed() {
				t.Fatal("precondition: apply-stage failure must disarm")
			}

			// Later apply with degraded/incomplete condition.
			dp.setCoverage(tc.uncovered, tc.total, tc.ran, tc.seen)
			dp.setAttachedLinks(tc.attachedLinks)
			d.applyKernelTuningWithDataplaneOK(&config.Config{}, tc.dataplaneOK)

			if d.DataplaneArmed() {
				t.Fatalf("%s: daemon re-armed without a valid completed full-coverage apply", tc.name)
			}
			assertTransitForwarding(t, v4, v6, "0", tc.name)
			if !rgHasArmDebt19118(t, cm, 1) {
				t.Fatalf("%s: arm debt cleared while still disarmed", tc.name)
			}
		})
	}
}

// TestApplyDisarmDoesNotRearmWhenHelperOrXSKUnready19118 is Control 3:
// an apply-stage disarm with complete coverage MUST stay disarmed if the helper
// supervisor is not running, is crash-looping, reports #18697/#18685 election
// not-ready, reports #18791 unexpected exit (inside restart grace), has not
// proven XSK liveness, or reports #19110 DataMemberShimMissing. Once all
// preconditions recover, the next apply recovers cleanly.
func TestApplyDisarmDoesNotRearmWhenHelperOrXSKUnready19118(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(dp *applyRearmDP19118)
	}{
		{
			name:   "helper_not_running",
			mutate: func(dp *applyRearmDP19118) { dp.running.Store(false) },
		},
		{
			name: "helper_crash_looping",
			mutate: func(dp *applyRearmDP19118) {
				dp.running.Store(false)
				dp.crashLooping.Store(true)
			},
		},
		{
			name:   "helper_running_but_crash_looping",
			mutate: func(dp *applyRearmDP19118) { dp.crashLooping.Store(true) },
		},
		{
			name:   "helper_election_not_ready_18697_18685",
			mutate: func(dp *applyRearmDP19118) { dp.notReady.Store(true) },
		},
		{
			name:   "helper_exited_unexpectedly_18791_grace",
			mutate: func(dp *applyRearmDP19118) { dp.exitedUnexpectedly.Store(true) },
		},
		{
			name:   "xsk_liveness_not_proven",
			mutate: func(dp *applyRearmDP19118) { dp.xskProven.Store(false) },
		},
		{
			name: "member_shim_missing_19110",
			mutate: func(dp *applyRearmDP19118) {
				dp.setMemberVerdict(dpuserspace.DataMemberShimVerdict{
					Checked: true,
					Members: []dpuserspace.DataMemberShimState{
						{LinuxName: "ge-0-0-1", ConfigName: "ge-0/0/1", Status: dpuserspace.DataMemberShimMissing},
					},
				}, true)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6 := withTempTransitForwardSysctls(t, "0")
			withBarrierRecorder(t)
			cm := newApplyRearmCluster19118(t)
			dp := newApplyRearmDP19118()

			d := &Daemon{cluster: cm}
			d.setDataplane(dp)
			d.markDataplaneArmed("boot")

			// Disarm via apply-stage coverage failure.
			dp.setCoverage(1, 2, true, true)
			d.applyKernelTuning(&config.Config{})
			if d.DataplaneArmed() {
				t.Fatal("precondition: apply-stage failure must disarm")
			}

			// Coverage recovers, but helper/XSK/member-shim gate is not ready.
			dp.setCoverage(0, 2, true, true)
			tc.mutate(dp)
			d.applyKernelTuning(&config.Config{})

			if d.DataplaneArmed() {
				t.Fatalf("%s: daemon re-armed while precondition was unmet", tc.name)
			}
			assertTransitForwarding(t, v4, v6, "0", tc.name)
			if !rgHasArmDebt19118(t, cm, 1) {
				t.Fatalf("%s: arm debt cleared while still disarmed", tc.name)
			}

			// Once all preconditions become healthy, the next apply boundary recovers.
			dp.running.Store(true)
			dp.crashLooping.Store(false)
			dp.notReady.Store(false)
			dp.exitedUnexpectedly.Store(false)
			dp.xskProven.Store(true)
			dp.setMemberVerdict(dpuserspace.DataMemberShimVerdict{
				Checked: true,
				Members: []dpuserspace.DataMemberShimState{
					{LinuxName: "ge-0-0-1", ConfigName: "ge-0/0/1", Status: dpuserspace.DataMemberShimAttached},
				},
			}, true)
			d.applyKernelTuning(&config.Config{})

			if !d.DataplaneArmed() {
				t.Fatalf("%s: daemon failed to re-arm after preconditions became healthy", tc.name)
			}
			assertTransitForwarding(t, v4, v6, "1", tc.name+" recovered")
			if rgHasArmDebt19118(t, cm, 1) || rgWeight(t, cm, 1) != 255 {
				t.Fatalf("%s: arm debt did not clear after recovery (weight=%d)", tc.name, rgWeight(t, cm, 1))
			}
		})
	}
}

// TestApplyRecoveredWithFailingArmedFenceKeepsTransitClosedAndDebt19118 pins
// that when apply-boundary re-arm fires while armed forward-fence installation
// fails, DataplaneArmed() becomes true (observability) while kernel transit
// stays fail-closed (sysctls=0, unconditional barrier restored) and
// DataplaneArmMonitorIface debt stays installed on every RG.
func TestApplyRecoveredWithFailingArmedFenceKeepsTransitClosedAndDebt19118(t *testing.T) {
	v4, v6 := withTempTransitForwardSysctls(t, "0")
	fence := withBarrierRecorder(t)
	cm := newApplyRearmCluster19118(t)
	dp := newApplyRearmDP19118()

	d := &Daemon{cluster: cm}
	d.setDataplane(dp)
	d.markDataplaneArmed("boot")

	// Disarm via apply-stage coverage failure.
	dp.setCoverage(1, 2, true, true)
	d.applyKernelTuning(&config.Config{})
	if d.DataplaneArmed() {
		t.Fatal("precondition: apply-stage failure must disarm")
	}

	// Coverage + helper + XSK recover, but armed forward-fence install fails.
	dp.setCoverage(0, 2, true, true)
	fence.fenceInstall10302 = func(xnft.ForwardFenceSpec) error { return errors.New("kernel says no") }
	fence.barrierCalls = nil
	d.applyKernelTuning(&config.Config{})

	if !d.DataplaneArmed() {
		t.Fatal("apply-recovered with failing fence must still set DataplaneArmed()=true (matches #7191/#10302)")
	}
	assertTransitForwarding(t, v4, v6, "0", "after apply-recovered with failing armed fence")
	if got := lastBarrierCall(fence); got != "install" {
		t.Fatalf("unconditional barrier after armed-fence install failure = %q, want install", got)
	}
	if !rgHasArmDebt19118(t, cm, 0) || !rgHasArmDebt19118(t, cm, 1) {
		t.Fatal("arm debt must remain on all RGs when armed-fence install fails")
	}
	if rgWeight(t, cm, 0) != 1 || rgWeight(t, cm, 1) != 1 {
		t.Fatalf("RG weights with failing armed fence = (%d, %d), want (1, 1)",
			rgWeight(t, cm, 0), rgWeight(t, cm, 1))
	}
}

// TestNonApplyDiagnosticTickNeverRearms19118 is Control 4: the #9725 transit
// gate tick (reassertTransitGate and the periodic transitGateLoop) MUST NEVER
// re-arm an apply-disarmed node even when coverage, helper health, and XSK
// liveness are all green. Only the apply boundary owns re-arming.
func TestNonApplyDiagnosticTickNeverRearms19118(t *testing.T) {
	v4, v6 := withTempTransitForwardSysctls(t, "0")
	withBarrierRecorder(t)
	oldInterval := transitGateTickInterval
	transitGateTickInterval = 5 * time.Millisecond
	t.Cleanup(func() { transitGateTickInterval = oldInterval })

	cm := newApplyRearmCluster19118(t)
	dp := newApplyRearmDP19118()
	d := &Daemon{cluster: cm}
	d.setDataplane(dp)
	d.markDataplaneArmed("boot")

	// Disarm at apply boundary.
	dp.setCoverage(1, 2, true, true)
	d.applyKernelTuning(&config.Config{})
	if d.DataplaneArmed() {
		t.Fatal("precondition: apply-stage failure must disarm")
	}

	// Coverage, helper, and XSK are now all green, but NO apply runs.
	dp.setCoverage(0, 2, true, true)
	d.reassertTransitGate("xdp-link-tick")
	d.reassertTransitGate("xdp-link-event")

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	d.startTransitGateLoop(ctx, &wg)
	time.Sleep(30 * time.Millisecond)
	cancel()
	wg.Wait()

	if d.DataplaneArmed() {
		t.Fatal("#9725 diagnostic tick re-armed the node without an apply boundary (#19118)")
	}
	assertTransitForwarding(t, v4, v6, "0", "after #9725 ticks without an apply")
	if !rgHasArmDebt19118(t, cm, 1) {
		t.Fatal("#9725 diagnostic tick cleared arm debt while still disarmed")
	}
}

// TestNonUserspaceRuntimeApplyRearmWorks19118 pins that a runtime without
// helperSupervisorStateSource / xskLivenessSource (non-userspace / minimal
// coverage-only runtime) still disarms on incomplete coverage and re-arms on
// complete coverage at the apply boundary.
func TestNonUserspaceRuntimeApplyRearmWorks19118(t *testing.T) {
	v4, v6 := withTempTransitForwardSysctls(t, "0")
	withBarrierRecorder(t)
	cm := newApplyRearmCluster19118(t)
	dp := &fakeCoverageDP{uncovered: 1, total: 2, ran: true, seen: true}

	d := &Daemon{cluster: cm}
	d.setDataplane(dp)
	d.markDataplaneArmed("boot")

	d.applyKernelTuning(&config.Config{})
	if d.DataplaneArmed() {
		t.Fatal("precondition: incomplete coverage must disarm")
	}
	assertTransitForwarding(t, v4, v6, "0", "non-userspace disarmed")

	dp.uncovered = 0
	d.applyKernelTuning(&config.Config{})
	if !d.DataplaneArmed() {
		t.Fatal("non-userspace runtime with complete coverage must re-arm at apply boundary")
	}
	assertTransitForwarding(t, v4, v6, "1", "non-userspace re-armed")
	if rgHasArmDebt19118(t, cm, 1) || rgWeight(t, cm, 1) != 255 {
		t.Fatalf("non-userspace RG weight = %d, want 255", rgWeight(t, cm, 1))
	}
}

// TestConfigApplyRetryDrivesRearmAfterDelayedXSKLiveness19118 verifies the
// real-world #9811 + #19118 interaction: when a #9811 retry re-attaches all
// interfaces and clears config-apply debt BEFORE XSK liveness finishes
// proving, the node stays disarmed without churning applies until every
// precondition is satisfied, and the next #9811 retry tick drives one full
// apply to re-arm cleanly (and then idles). A Start-disarmed node NEVER
// triggers that retry.
func TestConfigApplyRetryDrivesRearmAfterDelayedXSKLiveness19118(t *testing.T) {
	v4, v6 := withTempTransitForwardSysctls(t, "0")
	withBarrierRecorder(t)

	s, _ := newRollbackTestStore(t)
	cm := newApplyRearmCluster19118(t)
	dp := newApplyRearmDP19118()
	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    s,
		cluster:  cm,
	}
	d.setDataplane(dp)
	d.markDataplaneArmed("boot")

	// Simulate boot apply failing attach and latching both apply-disarm and #9811 debt.
	dp.setCoverage(1, 2, true, true)
	dp.xskProven.Store(false)
	d.applyKernelTuningWithDataplaneOK(&config.Config{}, false)
	d.noteConfigApplyResult(errors.New("create link: file exists"))
	if d.DataplaneArmed() {
		t.Fatal("precondition: boot attach failure must disarm")
	}

	applies := 0
	origReassert := configApplyReassertFn
	t.Cleanup(func() { configApplyReassertFn = origReassert })
	configApplyReassertFn = func(d *Daemon) error {
		applies++
		// Model a full apply reaching its apply tail with dataplaneOK=true.
		d.applyKernelTuningWithDataplaneOK(&config.Config{}, true)
		return nil
	}

	// Retry #1 (t=30s): attach succeeds (coverage complete), config debt clears,
	// but XSK liveness is still probing (false) -> must stay disarmed.
	dp.setCoverage(0, 2, true, true)
	d.reassertConfigApplyOnce(context.Background())
	if applies != 1 {
		t.Fatalf("applies after retry #1 = %d, want 1", applies)
	}
	if owed, _, _ := d.ConfigApplyDebt(); owed {
		t.Fatal("config apply debt should be discharged once retry #1 succeeded")
	}
	if d.DataplaneArmed() {
		t.Fatal("node must stay disarmed while XSK liveness is not yet proven")
	}

	// No-churn matrix while configApplyOwed()==false: each unmet precondition
	// individually keeps applyRearmReady()==false and runs 0 applies.
	dp.xskProven.Store(true)
	for _, tc := range []struct {
		name   string
		breakP func()
		fixP   func()
	}{
		{"incomplete_coverage", func() { dp.setCoverage(1, 2, true, true) }, func() { dp.setCoverage(0, 2, true, true) }},
		{"empty_coverage", func() { dp.setCoverage(0, 0, true, true) }, func() { dp.setCoverage(0, 2, true, true) }},
		{"zero_attached_links", func() { dp.setAttachedLinks(0) }, func() { dp.setAttachedLinks(2) }},
		{"helper_down", func() { dp.running.Store(false) }, func() { dp.running.Store(true) }},
		{"helper_crash_looping", func() { dp.crashLooping.Store(true) }, func() { dp.crashLooping.Store(false) }},
		{"helper_not_ready", func() { dp.notReady.Store(true) }, func() { dp.notReady.Store(false) }},
		{"helper_exited_unexpectedly", func() { dp.exitedUnexpectedly.Store(true) }, func() { dp.exitedUnexpectedly.Store(false) }},
		{"xsk_not_proven", func() { dp.xskProven.Store(false) }, func() { dp.xskProven.Store(true) }},
		{"member_shim_missing", func() {
			dp.setMemberVerdict(dpuserspace.DataMemberShimVerdict{
				Checked: true,
				Members: []dpuserspace.DataMemberShimState{{LinuxName: "ge-0-0-1", Status: dpuserspace.DataMemberShimMissing}},
			}, true)
		}, func() {
			dp.setMemberVerdict(dpuserspace.DataMemberShimVerdict{}, false)
		}},
	} {
		tc.breakP()
		d.reassertConfigApplyOnce(context.Background())
		if applies != 1 {
			t.Fatalf("no-churn violation for %s: applies=%d, want 1", tc.name, applies)
		}
		tc.fixP()
	}

	// All preconditions satisfied: next retry tick drives one full apply and
	// re-arms through the apply boundary.
	d.reassertConfigApplyOnce(context.Background())
	if applies != 2 {
		t.Fatalf("applies after all preconditions met = %d, want 2", applies)
	}
	if !d.DataplaneArmed() {
		t.Fatal("node must re-arm once retry drives full apply after XSK liveness proven")
	}
	assertTransitForwarding(t, v4, v6, "1", "after delayed-XSK #9811 re-arm")
	if rgHasArmDebt19118(t, cm, 1) || rgWeight(t, cm, 1) != 255 {
		t.Fatalf("RG1 weight after delayed-XSK re-arm = %d, want 255", rgWeight(t, cm, 1))
	}

	// Subsequent ticks are no-ops once armed.
	d.reassertConfigApplyOnce(context.Background())
	if applies != 2 {
		t.Fatalf("applies after already re-armed = %d, want 2 (idle)", applies)
	}

	// Control: a Start-disarmed node must NEVER trigger reassertConfigApplyOnce.
	d.markDataplaneArmFailed("boot: dataplane start failed", "restart xpfd", errors.New("start failed"))
	d.reassertConfigApplyOnce(context.Background())
	if applies != 2 {
		t.Fatalf("Start-disarmed node triggered reassertConfigApplyOnce (applies=%d, want 2)", applies)
	}
	if d.DataplaneArmed() {
		t.Fatal("Start-disarmed node must remain disarmed")
	}
}

// TestApplyTailWiringGatesRearmOnDataplaneErrorAndDeferredPublish19118 drives
// the real applyTailReconcilesWithContext and reapplyAfterDeferredMAC paths:
//   - phase.Dataplane != nil withholds re-arm;
//   - withDataplaneRearmBlocked(ctx) (SnapshotPublishDeferred / failed
//     reapplyAfterDeferredMAC) withholds re-arm even when phase.Dataplane == nil;
//   - reapplyAfterDeferredMAC returns rearmBlocked=true on ApplyConfig error or
//     SnapshotPublishDeferred, and rearmBlocked=false on a clean synchronous
//     re-apply;
//   - clean applyTailReconciles re-arms, opens transit, and clears RG arm debt.
func TestApplyTailWiringGatesRearmOnDataplaneErrorAndDeferredPublish19118(t *testing.T) {
	v4, v6 := withTempTransitForwardSysctls(t, "0")
	withBarrierRecorder(t)

	f := newCredentialTailFixture6790(t)
	cm := newApplyRearmCluster19118(t)
	dp := newApplyRearmDP19118()
	f.d.cluster = cm
	f.d.setDataplane(dp)
	f.d.markDataplaneArmed("boot")

	// Disarm via apply-stage coverage failure.
	dp.setCoverage(1, 2, true, true)
	_ = f.d.applyTailReconciles(f.cfg, applyPhaseErrors{Dataplane: errors.New("xdp attach failed")})
	if f.d.DataplaneArmed() {
		t.Fatal("precondition: failed apply with uncovered surface must disarm")
	}

	// 1. phase.Dataplane != nil blocks re-arm even with green coverage/helper/XSK.
	dp.setCoverage(0, 2, true, true)
	err := f.d.applyTailReconciles(f.cfg, applyPhaseErrors{Dataplane: errors.New("helper publish failed")})
	if err == nil {
		t.Fatal("applyTailReconciles must surface phase.Dataplane error")
	}
	if f.d.DataplaneArmed() {
		t.Fatal("applyTailReconciles re-armed despite non-nil phase.Dataplane")
	}
	assertTransitForwarding(t, v4, v6, "0", "after applyTailReconciles with phase.Dataplane != nil")

	// 2. reapplyAfterDeferredMAC return contract: error -> blocked, deferred ->
	// blocked, synchronous clean -> unblocked.
	dp.applyErr = errors.New("helper socket timeout")
	dp.applyResult = nil
	if !f.d.reapplyAfterDeferredMAC(f.cfg) {
		t.Fatal("reapplyAfterDeferredMAC with ApplyConfig error must return rearmBlocked=true")
	}
	dp.applyErr = nil
	dp.applyResult = &dataplane.ApplyResult{Generation: 5, SnapshotPublishDeferred: true}
	if !f.d.reapplyAfterDeferredMAC(f.cfg) {
		t.Fatal("reapplyAfterDeferredMAC with SnapshotPublishDeferred=true must return rearmBlocked=true")
	}
	dp.applyResult = &dataplane.ApplyResult{Generation: 6, SnapshotPublishDeferred: false}
	if f.d.reapplyAfterDeferredMAC(f.cfg) {
		t.Fatal("synchronous clean reapplyAfterDeferredMAC must return rearmBlocked=false")
	}

	// 3. applyTailReconcilesWithContext with withDataplaneRearmBlocked(ctx)
	// (SnapshotPublishDeferred or failed deferred-MAC replay) withholds re-arm
	// even when phase.Dataplane == nil.
	if err := f.d.applyTailReconcilesWithContext(withDataplaneRearmBlocked(context.Background()), f.cfg, applyPhaseErrors{}); err != nil {
		t.Fatalf("deferred applyTailReconcilesWithContext failed: %v", err)
	}
	if f.d.DataplaneArmed() {
		t.Fatal("applyTailReconcilesWithContext re-armed despite DataplaneRearmBlocked (SnapshotPublishDeferred)")
	}
	assertTransitForwarding(t, v4, v6, "0", "after deferred-publish applyTailReconcilesWithContext")

	// 4. Clean synchronous applyTailReconciles completes and re-arms.
	if err := f.d.applyTailReconciles(f.cfg, applyPhaseErrors{}); err != nil {
		t.Fatalf("clean applyTailReconciles failed: %v", err)
	}
	if !f.d.DataplaneArmed() {
		t.Fatal("clean applyTailReconciles did not re-arm apply-disarmed node")
	}
	assertTransitForwarding(t, v4, v6, "1", "after clean applyTailReconciles")
	if rgHasArmDebt19118(t, cm, 1) || rgWeight(t, cm, 1) != 255 {
		t.Fatalf("RG1 weight after clean applyTailReconciles = %d, want 255", rgWeight(t, cm, 1))
	}
}
