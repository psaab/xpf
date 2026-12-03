package userspace

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// #19176: per-RG scoping of the RETH data-member takeover-readiness reasons
// (missing/unverified XDP shim and unintended generic XDP), while keeping
// truly node-global gates node-global and failing closed for any member whose
// owning RG cannot be determined.

type multiRGFixture19176 struct {
	m     *Manager
	k     *fakeKernel19110
	cfg   *config.Config
	progA *ebpf.Program
	prog  *ebpf.Program
	pmu   sync.Mutex
}

// twoRGConfig19176 returns a cluster node0 config with:
//   - RG1 <- reth0 (local ge-0/0/0, remote ge-7/0/0)
//   - RG2 <- reth1 (local ge-0/0/1, remote ge-7/0/1)
func twoRGConfig19176() *config.Config {
	cfg := &config.Config{}
	cfg.Chassis.Cluster = &config.ClusterConfig{
		NodeID: 0,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"reth0":    {Name: "reth0", RedundancyGroup: 1},
		"ge-0/0/0": {Name: "ge-0/0/0", RedundantParent: "reth0"},
		"ge-7/0/0": {Name: "ge-7/0/0", RedundantParent: "reth0"},
		"reth1":    {Name: "reth1", RedundancyGroup: 2},
		"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth1"},
		"ge-7/0/1": {Name: "ge-7/0/1", RedundantParent: "reth1"},
	}
	return cfg
}

func newMultiRGFixture19176(t *testing.T, cfg *config.Config, devs map[string]*fakeDev19110) *multiRGFixture19176 {
	t.Helper()
	progA := &ebpf.Program{}
	k := &fakeKernel19110{
		devs:   devs,
		onLook: map[string]func(){},
		ids:    map[*ebpf.Program]uint32{progA: shimProg19110},
		now:    time.Unix(1_800_000_000, 0),
	}
	oldState, oldID, oldNow := memberXDPStateFn, programIDFn, memberNow
	memberXDPStateFn, programIDFn, memberNow = k.state, k.programID, k.clock
	t.Cleanup(func() { memberXDPStateFn, programIDFn, memberNow = oldState, oldID, oldNow })

	oldIdx := ifindexByNameFn
	ifindexByNameFn = func(name string) (int, error) {
		st, err := k.state(name)
		return st.Ifindex, err
	}
	t.Cleanup(func() { ifindexByNameFn = oldIdx })

	f := &multiRGFixture19176{k: k, progA: progA, prog: progA, cfg: cfg}
	m := New()
	m.clusterHA = true
	m.bpfShim = dataplane.New()
	m.entryProgramHook = func() *ebpf.Program {
		f.pmu.Lock()
		defer f.pmu.Unlock()
		return f.prog
	}
	m.refreshGenericDataMembers(cfg)
	m.mu.Lock()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 1}}
	m.lastStatus = ProcessStatus{
		Enabled:         true,
		ForwardingArmed: true,
		Capabilities:    UserspaceCapabilities{ForwardingSupported: true},
	}
	m.setModeLocked(ModeUserspaceCompat)
	m.xskLivenessProven = true
	m.eventStream = boundEventStream(t)
	m.mu.Unlock()
	f.m = m
	return f
}

// Per-RG scoping of missing and unverified RETH data members: a broken or
// unverified RG2 member blocks RG2 and the node-wide query/metric, while RG1
// (whose own member is healthy and verified) remains takeover-ready.
func TestMissingDataMemberScopedPerRG19176(t *testing.T) {
	devs := map[string]*fakeDev19110{
		"ge-0-0-0": {ifindex: 29, prog: shimProg19110},
		"ge-0-0-1": {ifindex: 30, prog: shimProg19110},
	}
	f := newMultiRGFixture19176(t, twoRGConfig19176(), devs)
	f.m.observeDataMembers()

	if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 1); !ready {
		t.Fatalf("healthy fixture RG1 not ready: %v", reasons)
	}
	if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 2); !ready {
		t.Fatalf("healthy fixture RG2 not ready: %v", reasons)
	}

	// Break RG2's member (not-attached, foreign-program, absent).
	for _, tc := range []struct {
		name string
		set  func()
		want string
	}{
		{"not-attached", func() { f.k.set("ge-0-0-1", 30, 0) }, "not-attached"},
		{"foreign-program", func() { f.k.set("ge-0-0-1", 30, shimProg19110+1) }, "foreign-program"},
		{"absent", func() {
			f.k.mu.Lock()
			delete(f.k.devs, "ge-0-0-1")
			f.k.mu.Unlock()
		}, "absent"},
	} {
		t.Run("missing/"+tc.name, func(t *testing.T) {
			tc.set()
			f.m.observeDataMembers()

			if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 1); !ready {
				t.Fatalf("RG1 blocked by broken RG2 member (%s): %v", tc.name, reasons)
			}
			ready2, reasons2 := f.m.TakeoverReadyForPeerRG(true, 2)
			r2, ok2 := missingReasonIn19110(reasons2)
			if ready2 || !ok2 || !strings.Contains(r2, "ge-0-0-1") || !strings.Contains(r2, tc.want) {
				t.Fatalf("RG2 = (%v, %v), want not-ready naming ge-0-0-1 (%s)", ready2, reasons2, tc.want)
			}
			// Adapter passthrough matches Manager.
			adapter := NewLegacyDataPlaneAdapter(f.m)
			if ready, reasons := adapter.TakeoverReadyForPeerRG(true, 1); !ready {
				t.Fatalf("adapter RG1 = false (%v), want true", reasons)
			}
			if ready, _ := adapter.TakeoverReadyForPeerRG(true, 2); ready {
				t.Fatalf("adapter RG2 = true, want false")
			}
			// Node-wide queries & metrics still report the broken member.
			if ready, _ := f.m.TakeoverReadyForPeer(true); ready {
				t.Fatal("node-wide TakeoverReadyForPeer(true) = true with broken RG2 member")
			}
			if !slices.Contains(f.m.HATakeoverReadiness().Blockers, HATakeoverBlockerXDPMissingDataMember) {
				t.Fatal("HATakeoverReadiness().Blockers missing xdp_missing_data_member")
			}
			// Lone owner (peerAlive=false) stays ready for RG2.
			if ready, reasons := f.m.TakeoverReadyForPeerRG(false, 2); !ready {
				t.Fatalf("lone owner RG2 blocked: %v", reasons)
			}
		})
	}

	// Single-member lookup failure -> RG2 unverified (not ready), RG1 still ready.
	t.Run("unverified-single-member-lookup-failure", func(t *testing.T) {
		f.k.set("ge-0-0-1", 30, shimProg19110)
		inner := memberXDPStateFn
		memberXDPStateFn = func(name string) (memberXDPState, error) {
			if name == "ge-0-0-1" {
				return memberXDPState{}, errors.New("netlink: receive timeout")
			}
			return inner(name)
		}
		t.Cleanup(func() { memberXDPStateFn = inner })

		f.m.observeDataMembers()
		if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 1); !ready {
			t.Fatalf("RG1 blocked when only RG2 member lookup failed: %v", reasons)
		}
		ready2, reasons2 := f.m.TakeoverReadyForPeerRG(true, 2)
		r2, ok2 := missingReasonIn19110(reasons2)
		if ready2 || !ok2 || !strings.Contains(r2, "ge-0-0-1") || !strings.Contains(r2, "unverified") {
			t.Fatalf("RG2 = (%v, %v), want unverified for ge-0-0-1", ready2, reasons2)
		}
	})

	// Stale verdict affects every member -> both RG1 and RG2 not ready.
	t.Run("stale-verdict-blocks-all-rgs", func(t *testing.T) {
		f.k.set("ge-0-0-1", 30, shimProg19110)
		f.m.observeDataMembers()
		f.k.advance(memberVerdictMaxAge + time.Second)
		for _, rgID := range []int{1, 2} {
			ready, reasons := f.m.TakeoverReadyForPeerRG(true, rgID)
			if ready {
				t.Fatalf("RG%d ready under stale verdict, want not ready", rgID)
			}
			if _, ok := missingReasonIn19110(reasons); !ok {
				t.Fatalf("RG%d reasons %v missing missing-member reason", rgID, reasons)
			}
		}
	})
}

// Multiple RETHs sharing RG1: breaking one of RG1's members blocks RG1 only
// while RG2 stays ready.
func TestMultipleRETHsOnSameRGScoped19176(t *testing.T) {
	cfg := twoRGConfig19176()
	cfg.Interfaces.Interfaces["reth2"] = &config.InterfaceConfig{Name: "reth2", RedundancyGroup: 1}
	cfg.Interfaces.Interfaces["ge-0/0/2"] = &config.InterfaceConfig{Name: "ge-0/0/2", RedundantParent: "reth2"}
	cfg.Interfaces.Interfaces["ge-7/0/2"] = &config.InterfaceConfig{Name: "ge-7/0/2", RedundantParent: "reth2"}
	devs := map[string]*fakeDev19110{
		"ge-0-0-0": {ifindex: 29, prog: shimProg19110},
		"ge-0-0-1": {ifindex: 30, prog: shimProg19110},
		"ge-0-0-2": {ifindex: 31, prog: 0}, // second RG1 member unattached
	}
	f := newMultiRGFixture19176(t, cfg, devs)
	f.m.observeDataMembers()

	if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 1); ready || !strings.Contains(strings.Join(reasons, ";"), "ge-0-0-2") {
		t.Fatalf("RG1 = (%v, %v), want not-ready naming ge-0-0-2", ready, reasons)
	}
	if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 2); !ready {
		t.Fatalf("RG2 blocked by broken RG1 member ge-0-0-2: %v", reasons)
	}
}

// Per-RG scoping of F4 unintended generic XDP: a generic RG2 member blocks RG2
// and node-wide metrics, while native RG1 stays takeover-ready.
func TestGenericDataMemberScopedPerRG19176(t *testing.T) {
	devs := map[string]*fakeDev19110{
		"ge-0-0-0": {ifindex: 29, prog: shimProg19110},
		"ge-0-0-1": {ifindex: 30, prog: shimProg19110},
	}
	f := newMultiRGFixture19176(t, twoRGConfig19176(), devs)
	f.m.unintendedGenericXDPHook = func() map[int]string {
		return map[int]string{30: "invalid argument"}
	}
	f.m.observeDataMembers()

	if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 1); !ready {
		t.Fatalf("RG1 blocked by unintended-generic RG2 member: %v", reasons)
	}
	ready2, reasons2 := f.m.TakeoverReadyForPeerRG(true, 2)
	r2, ok2 := hasGenericReason19110(reasons2)
	if ready2 || !ok2 || !strings.Contains(r2, "ge-0-0-1") {
		t.Fatalf("RG2 = (%v, %v), want generic reason for ge-0-0-1", ready2, reasons2)
	}
	if !slices.Contains(f.m.HATakeoverReadiness().Blockers, HATakeoverBlockerXDPGenericDataMember) {
		t.Fatal("HATakeoverReadiness().Blockers missing xdp_generic_data_member")
	}
}

// Fail-closed: a configured RETH data member whose owning RG cannot be
// determined (missing RETH stanza or RedundancyGroup == 0) blocks ALL data RGs
// when broken/unverified/generic, and does NOT block unrelated RGs when healthy.
func TestUnknownRGMemberFailsClosedToAllDataRGs19176(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(cfg *config.Config)
	}{
		{
			name: "missing-reth-stanza",
			setup: func(cfg *config.Config) {
				cfg.Interfaces.Interfaces["ge-0/0/2"] = &config.InterfaceConfig{
					Name: "ge-0/0/2", RedundantParent: "reth9",
				}
			},
		},
		{
			name: "reth-rg-zero",
			setup: func(cfg *config.Config) {
				cfg.Interfaces.Interfaces["reth9"] = &config.InterfaceConfig{
					Name: "reth9", RedundancyGroup: 0,
				}
				cfg.Interfaces.Interfaces["ge-0/0/2"] = &config.InterfaceConfig{
					Name: "ge-0/0/2", RedundantParent: "reth9",
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := twoRGConfig19176()
			tc.setup(cfg)
			devs := map[string]*fakeDev19110{
				"ge-0-0-0": {ifindex: 29, prog: shimProg19110},
				"ge-0-0-1": {ifindex: 30, prog: shimProg19110},
				"ge-0-0-2": {ifindex: 31, prog: shimProg19110},
			}
			f := newMultiRGFixture19176(t, cfg, devs)
			f.m.observeDataMembers()

			// Published verdict marks ge-0-0-2 as RGUnknown.
			v, ok := f.m.DataMemberShimVerdict()
			if !ok {
				t.Fatal("expected published verdict")
			}
			var foundUnknown bool
			for _, mem := range v.Members {
				if mem.LinuxName == "ge-0-0-2" {
					foundUnknown = mem.RGUnknown
				}
			}
			if !foundUnknown {
				t.Fatalf("expected ge-0-0-2 RGUnknown=true in verdict %+v", v.Members)
			}

			// Healthy unknown-RG member does not block RG1 when RG2 breaks.
			f.k.set("ge-0-0-1", 30, 0)
			f.m.observeDataMembers()
			if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 1); !ready {
				t.Fatalf("RG1 blocked when only RG2 member is broken and unknown-RG member is healthy: %v", reasons)
			}

			// Missing unknown-RG member fails closed for ALL data RGs.
			f.k.set("ge-0-0-1", 30, shimProg19110)
			f.k.set("ge-0-0-2", 31, 0)
			f.m.observeDataMembers()
			for _, rgID := range []int{1, 2} {
				ready, reasons := f.m.TakeoverReadyForPeerRG(true, rgID)
				r, has := missingReasonIn19110(reasons)
				if ready || !has || !strings.Contains(r, "ge-0-0-2") {
					t.Fatalf("RG%d = (%v, %v), want fail-closed not-ready naming ge-0-0-2", rgID, ready, reasons)
				}
			}

			// Unintended generic XDP on unknown-RG member also fails closed for ALL data RGs.
			f.k.set("ge-0-0-2", 31, shimProg19110)
			f.m.observeDataMembers()
			f.m.unintendedGenericXDPHook = func() map[int]string {
				return map[int]string{31: "invalid argument"}
			}
			for _, rgID := range []int{1, 2} {
				ready, reasons := f.m.TakeoverReadyForPeerRG(true, rgID)
				r, has := hasGenericReason19110(reasons)
				if ready || !has || !strings.Contains(r, "ge-0-0-2") {
					t.Fatalf("RG%d generic = (%v, %v), want fail-closed not-ready naming ge-0-0-2", rgID, ready, reasons)
				}
			}
		})
	}
}

// Truly node-global reasons (helper down, forwarding unarmed, XSK liveness
// unproven/failed, unpublished snapshot, unbound event stream, unresolved
// fabric) continue to withhold EVERY data RG even when all RETH members have
// healthy XDP shims.
func TestNodeGlobalReasonsStillBlockAllDataRGs19176(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(m *Manager)
		needle string
	}{
		{
			name:   "helper-down",
			mutate: func(m *Manager) { m.proc = nil },
			needle: "helper not running",
		},
		{
			name:   "not-enabled",
			mutate: func(m *Manager) { m.lastStatus.Enabled = false },
			needle: "not enabled",
		},
		{
			name:   "forwarding-not-armed",
			mutate: func(m *Manager) { m.lastStatus.ForwardingArmed = false },
			needle: "not armed",
		},
		{
			name:   "xsk-liveness-failed",
			mutate: func(m *Manager) { m.xskLivenessFailed = true },
			needle: "liveness failed",
		},
		{
			name:   "xsk-liveness-unproven",
			mutate: func(m *Manager) { m.xskLivenessProven = false },
			needle: "liveness not proven",
		},
		{
			name: "snapshot-unpublished",
			mutate: func(m *Manager) {
				m.pendingFullSnapshotMetadata = true
				m.lastSnapshot = &ConfigSnapshot{Generation: 5}
				m.publishedSnapshot = 4
			},
			needle: "unpublished",
		},
		{
			name:   "event-stream-unbound",
			mutate: func(m *Manager) { m.eventStream = nil },
			needle: "event stream listener not bound",
		},
		{
			name: "fabric-peer-unresolved",
			mutate: func(m *Manager) {
				m.lastSnapshot = &ConfigSnapshot{
					Config: &config.Config{
						Chassis: config.ChassisConfig{
							Cluster: &config.ClusterConfig{FabricInterface: "fab0"},
						},
					},
					Fabrics: []FabricSnapshot{{Name: "fab0", ParentIfindex: 10}},
				}
			},
			needle: "fabric peer unresolved",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			devs := map[string]*fakeDev19110{
				"ge-0-0-0": {ifindex: 29, prog: shimProg19110},
				"ge-0-0-1": {ifindex: 30, prog: shimProg19110},
			}
			f := newMultiRGFixture19176(t, twoRGConfig19176(), devs)
			f.m.observeDataMembers()

			f.m.mu.Lock()
			tc.mutate(f.m)
			f.m.mu.Unlock()

			for _, rgID := range []int{1, 2} {
				ready, reasons := f.m.TakeoverReadyForPeerRG(true, rgID)
				if ready {
					t.Fatalf("%s: RG%d reported ready=true, want false", tc.name, rgID)
				}
				if !strings.Contains(strings.Join(reasons, "; "), tc.needle) {
					t.Fatalf("%s: RG%d reasons %v do not contain %q", tc.name, rgID, reasons, tc.needle)
				}
			}
		})
	}
}

// Seat 1 fold (a): when two config stanzas resolve to the SAME Linux netdev
// (e.g. ge-0/0/1 disabled under reth0/RG1, ge-0-0-1 enabled under reth1/RG2),
// disabled merges fail-closed (AND) so the shared netdev is NOT excluded and a
// broken shim blocks BOTH RG1 and RG2. Control: when both stanzas are disabled,
// the shared netdev is excluded.
func TestSharedLinuxNameDisabledMergeFailClosed19176(t *testing.T) {
	t.Run("one-enabled-blocks-both-rgs", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Chassis.Cluster = &config.ClusterConfig{
			NodeID: 0,
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
				{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
			},
		}
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"reth0":    {Name: "reth0", RedundancyGroup: 1},
			"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth0", Disable: true},
			"reth1":    {Name: "reth1", RedundancyGroup: 2},
			"ge-0-0-1": {Name: "ge-0-0-1", RedundantParent: "reth1", Disable: false},
		}
		devs := map[string]*fakeDev19110{
			"ge-0-0-1": {ifindex: 30, prog: 0}, // unattached
		}
		f := newMultiRGFixture19176(t, cfg, devs)
		f.m.observeDataMembers()

		for _, rgID := range []int{1, 2} {
			ready, reasons := f.m.TakeoverReadyForPeerRG(true, rgID)
			if ready || !strings.Contains(strings.Join(reasons, ";"), "ge-0-0-1") {
				t.Fatalf("RG%d = (%v, %v), want not-ready naming ge-0-0-1 (fail-closed disabled merge)", rgID, ready, reasons)
			}
		}
	})

	t.Run("all-disabled-excluded", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Chassis.Cluster = &config.ClusterConfig{
			NodeID: 0,
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
				{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
			},
		}
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"reth0":    {Name: "reth0", RedundancyGroup: 1},
			"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth0", Disable: true},
			"reth1":    {Name: "reth1", RedundancyGroup: 2},
			"ge-0-0-1": {Name: "ge-0-0-1", RedundantParent: "reth1", Disable: true},
		}
		devs := map[string]*fakeDev19110{
			"ge-0-0-1": {ifindex: 30, prog: 0},
		}
		f := newMultiRGFixture19176(t, cfg, devs)
		f.m.observeDataMembers()

		for _, rgID := range []int{1, 2} {
			if ready, reasons := f.m.TakeoverReadyForPeerRG(true, rgID); !ready {
				t.Fatalf("RG%d = false (%v), want ready when every stanza for ge-0-0-1 is disabled", rgID, reasons)
			}
		}
	})
}

// Seat 1 fold (b): structural non-reth* pair (bond0 -> RG1) and declared-dotted
// RETH (p.0 -> RG1) resolve via RethRGOwners/RefRGFromOwners and scope per RG.
func TestStructuralNonRethAndDeclaredDottedRGScoping19176(t *testing.T) {
	for _, tc := range []struct {
		name     string
		parentIf string
	}{
		{"structural-bond0", "bond0"},
		{"declared-dotted-p.0", "p.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Chassis.Cluster = &config.ClusterConfig{
				NodeID: 0,
				RedundancyGroups: []*config.RedundancyGroup{
					{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
					{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
				},
			}
			cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
				tc.parentIf: {Name: tc.parentIf, RedundancyGroup: 1},
				"ge-0/0/0":  {Name: "ge-0/0/0", RedundantParent: tc.parentIf},
				"ge-7/0/0":  {Name: "ge-7/0/0", RedundantParent: tc.parentIf},
				"reth1":     {Name: "reth1", RedundancyGroup: 2},
				"ge-0/0/1":  {Name: "ge-0/0/1", RedundantParent: "reth1"},
				"ge-7/0/1":  {Name: "ge-7/0/1", RedundantParent: "reth1"},
			}
			devs := map[string]*fakeDev19110{
				"ge-0-0-0": {ifindex: 29, prog: 0}, // RG1 broken
				"ge-0-0-1": {ifindex: 30, prog: shimProg19110},
			}
			f := newMultiRGFixture19176(t, cfg, devs)
			f.m.observeDataMembers()

			if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 1); ready || !strings.Contains(strings.Join(reasons, ";"), "ge-0-0-0") {
				t.Fatalf("%s: RG1 = (%v, %v), want not-ready naming ge-0-0-0", tc.name, ready, reasons)
			}
			if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 2); !ready {
				t.Fatalf("%s: RG2 blocked by %s RG1 member: %v", tc.name, tc.parentIf, reasons)
			}
		})
	}
}

// Seat 1 fold (c): RGUnknown overrides a non-empty RGs list so deleting
// `|| m.rgUnknown` or `|| s.RGUnknown` is killed immediately.
func TestRGUnknownWithPopulatedRGsStillFailsClosed19176(t *testing.T) {
	st := DataMemberShimState{LinuxName: "ge-0-0-0", RGs: []int{1}, RGUnknown: true}
	if !st.AppliesToRG(2) {
		t.Fatal("DataMemberShimState{RGs:[1], RGUnknown:true}.AppliesToRG(2) = false, want true")
	}
	dm := dataMember{linuxName: "ge-0-0-0", rgs: []int{1}, rgUnknown: true}
	if !dm.appliesToRG(2) {
		t.Fatal("dataMember{rgs:[1], rgUnknown:true}.appliesToRG(2) = false, want true")
	}
	// End-to-end: one netdev mapped to BOTH RG1 (reth0) and an unmapped reth9.
	cfg := twoRGConfig19176()
	cfg.Interfaces.Interfaces["ge-0-0-0"] = &config.InterfaceConfig{
		Name: "ge-0-0-0", RedundantParent: "reth9",
	}
	devs := map[string]*fakeDev19110{
		"ge-0-0-0": {ifindex: 29, prog: 0},
		"ge-0-0-1": {ifindex: 30, prog: shimProg19110},
	}
	f := newMultiRGFixture19176(t, cfg, devs)
	f.m.observeDataMembers()
	if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 2); ready || !strings.Contains(strings.Join(reasons, ";"), "ge-0-0-0") {
		t.Fatalf("RG2 = (%v, %v), want fail-closed not-ready naming ge-0-0-0 (known RG1 + unknown reth9)", ready, reasons)
	}
}

// Seat 1 fold (d): DataMemberShimVerdict() deep-copies each member's RGs slice
// so caller mutations cannot corrupt the published atomic snapshot.
func TestDataMemberShimVerdictDeepCopiesRGs19176(t *testing.T) {
	devs := map[string]*fakeDev19110{
		"ge-0-0-0": {ifindex: 29, prog: shimProg19110},
		"ge-0-0-1": {ifindex: 30, prog: shimProg19110},
	}
	f := newMultiRGFixture19176(t, twoRGConfig19176(), devs)
	f.m.observeDataMembers()

	v1, ok := f.m.DataMemberShimVerdict()
	if !ok || len(v1.Members) == 0 || len(v1.Members[0].RGs) == 0 {
		t.Fatalf("setup: expected verdict with RGs, got ok=%v members=%+v", ok, v1.Members)
	}
	origRG := v1.Members[0].RGs[0]
	v1.Members[0].RGs[0] = 999

	v2, ok := f.m.DataMemberShimVerdict()
	if !ok || v2.Members[0].RGs[0] != origRG {
		t.Fatalf("mutating returned RGs corrupted published verdict: got %v, want %d", v2.Members[0].RGs, origRG)
	}
}

// Seat 1 fold (e): genericDataMemberReasonsForRGLocked fails closed when
// genericDataMemberCfg is nil while genericDataMemberNames is non-empty.
func TestGenericDataMemberNilConfigFailsClosed19176(t *testing.T) {
	m := New()
	m.clusterHA = true
	m.unintendedGenericXDPHook = func() map[int]string {
		return map[int]string{30: "invalid argument"}
	}
	m.mu.Lock()
	m.genericDataMemberCfg = nil
	m.genericDataMemberNames = map[int]string{30: "ge-0-0-1"}
	reasons1 := m.genericDataMemberReasonsForRGLocked(true, 1)
	reasons2 := m.genericDataMemberReasonsForRGLocked(true, 2)
	m.mu.Unlock()

	if r, ok := hasGenericReason19110(reasons1); !ok || !strings.Contains(r, "ge-0-0-1") {
		t.Fatalf("RG1 with nil genericDataMemberCfg = %v, want fail-closed generic reason for ge-0-0-1", reasons1)
	}
	if r, ok := hasGenericReason19110(reasons2); !ok || !strings.Contains(r, "ge-0-0-1") {
		t.Fatalf("RG2 with nil genericDataMemberCfg = %v, want fail-closed generic reason for ge-0-0-1", reasons2)
	}
}
