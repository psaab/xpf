package daemon

import (
	"bytes"
	"github.com/vishvananda/netlink"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// The acceptance cell from the issue, against the kernel: a member whose master
// is stripped outside an apply is bound again by the pass, with the real
// routing.Manager and real netlink. It reuses the fabric half's netns helper,
// and skips without CAP_NET_ADMIN.
func TestRIMemberIsReBoundInTheKernel_9813(t *testing.T) {
	enterPrivateNetns9813(t)
	vrf := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue"}, Table: 100}
	if err := netlink.LinkAdd(vrf); err != nil {
		if os.Getenv("XPF_REQUIRE_NETNS") != "" {
			t.Fatalf("cannot create a VRF device in this netns (is the vrf module loaded?): %v (XPF_REQUIRE_NETNS is set)", err)
		}
		t.Skipf("cannot create a VRF device in this netns (is the vrf module loaded?): %v", err)
	}
	if err := netlink.LinkSetUp(vrf); err != nil {
		t.Fatalf("vrf up: %v", err)
	}
	member := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-5"}}
	if err := netlink.LinkAdd(member); err != nil {
		if os.Getenv("XPF_REQUIRE_NETNS") != "" {
			t.Fatalf("cannot create a dummy member in this netns: %v (XPF_REQUIRE_NETNS is set)", err)
		}
		t.Skipf("cannot create a dummy member in this netns: %v", err)
	}
	if err := netlink.LinkSetUp(member); err != nil {
		t.Fatalf("member up: %v", err)
	}
	rt, err := routing.New()
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	d := &Daemon{routing: rt, linkByNameFn: netlink.LinkByName}

	master := func(what string) {
		t.Helper()
		m, err := netlink.LinkByName("ge-0-0-5")
		if err != nil {
			t.Fatalf("%s: member absent: %v", what, err)
		}
		v, err := netlink.LinkByName("vrf-blue")
		if err != nil {
			t.Fatalf("%s: vrf-blue absent: %v", what, err)
		}
		if m.Attrs().MasterIndex != v.Attrs().Index {
			t.Fatalf("#9813: %s, the member's master index is %d, want vrf-blue (%d). A member outside "+
				"its VRF forwards in the DEFAULT table until the next apply of any kind",
				what, m.Attrs().MasterIndex, v.Attrs().Index)
		}
	}

	// The apply's bind, then an out-of-band strip with no apply to repair it.
	d.rebindRIMembersOutsideTheirVRF(blueCfg9813())
	master("after the first pass bound a member the apply left unbound")

	live, err := netlink.LinkByName("ge-0-0-5")
	if err != nil {
		t.Fatalf("member: %v", err)
	}
	if err := netlink.LinkSetNoMaster(live); err != nil {
		t.Fatalf("nomaster: %v", err)
	}
	d.rebindRIMembersOutsideTheirVRF(blueCfg9813())
	master("after an out-of-band nomaster and one pass")

	// CONTROL: a second pass over a healthy member must be a no-op, not a
	// re-bind — the property the Info-logging cost rests on.
	before, err := netlink.LinkByName("ge-0-0-5")
	if err != nil {
		t.Fatalf("member: %v", err)
	}
	if got := d.riMembersOutsideTheirVRF(blueCfg9813()); len(got) != 0 {
		t.Errorf("a member already in its VRF (master %d) is reported as drifted: %v",
			before.Attrs().MasterIndex, got)
	}
}

// #12059: the real bind and reassert paths must target the local physical
// member of a bondless RETH, which is the only corresponding kernel device.
func TestRethRIMemberBindsLocalPhysicalInKernel12059(t *testing.T) {
	enterPrivateNetns9813(t)
	vrf := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue"}, Table: 100}
	if err := netlink.LinkAdd(vrf); err != nil {
		if os.Getenv("XPF_REQUIRE_NETNS") != "" {
			t.Fatalf("cannot create a VRF device in this netns (is the vrf module loaded?): %v (XPF_REQUIRE_NETNS is set)", err)
		}
		t.Skipf("cannot create a VRF device in this netns (is the vrf module loaded?): %v", err)
	}
	if err := netlink.LinkSetUp(vrf); err != nil {
		t.Fatalf("vrf up: %v", err)
	}
	member := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-2"}}
	if err := netlink.LinkAdd(member); err != nil {
		if os.Getenv("XPF_REQUIRE_NETNS") != "" {
			t.Fatalf("cannot create a dummy RETH member in this netns: %v (XPF_REQUIRE_NETNS is set)", err)
		}
		t.Skipf("cannot create a dummy RETH member in this netns: %v", err)
	}
	if err := netlink.LinkSetUp(member); err != nil {
		t.Fatalf("member up: %v", err)
	}
	rt, err := routing.New()
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	d := &Daemon{routing: rt, linkByNameFn: netlink.LinkByName}
	cfg := &config.Config{}
	cfg.Chassis.Cluster = &config.ClusterConfig{NodeID: 0}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0"},
		"ge-7/0/2": {Name: "ge-7/0/2", RedundantParent: "reth0"},
		"reth0":    {Name: "reth0"},
	}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{{
		Name: "blue", InstanceType: "vrf", TableID: 100, Interfaces: []string{"reth0"},
	}}

	checkMaster := func(action string) {
		t.Helper()
		link, err := netlink.LinkByName("ge-0-0-2")
		if err != nil {
			t.Fatalf("%s: local RETH member absent: %v", action, err)
		}
		liveVRF, err := netlink.LinkByName("vrf-blue")
		if err != nil {
			t.Fatalf("%s: vrf-blue absent: %v", action, err)
		}
		if got, want := link.Attrs().MasterIndex, liveVRF.Attrs().Index; got != want {
			t.Fatalf("%s: local RETH member master = %d, want vrf-blue (%d)",
				action, got, want)
		}
	}

	d.bindRoutingInstanceMembers(cfg)
	checkMaster("after apply bind")
	live, err := netlink.LinkByName("ge-0-0-2")
	if err != nil {
		t.Fatalf("local RETH member: %v", err)
	}
	if err := netlink.LinkSetNoMaster(live); err != nil {
		t.Fatalf("strip member master: %v", err)
	}
	d.rebindRIMembersOutsideTheirVRF(cfg)
	checkMaster("after reassert")
}

// #9813 tenant half: a routing-instance list member re-created or unbound
// outside an apply is bound back into its VRF without waiting for the next
// apply. The cells drive the pure pass, as the #6805 cells drive the apply's
// bind loop; the store/applySem wrapper is pinned separately below.

// riVRFDaemon9813 is a daemon whose links come from ops and whose routing
// manager binds through ops.
func riVRFDaemon9813(ops *bindRecorderOps) *Daemon {
	return &Daemon{
		routing:      routing.NewManagerWithLinkOpsForTest(ops),
		linkByNameFn: ops.LinkByName,
	}
}

// linkWithMaster9813 makes a device exist in the fake table with a master index.
func linkWithMaster9813(ops *bindRecorderOps, name string, index, master int) {
	attrs := netlink.LinkAttrs{Name: name, Index: index, Flags: net.FlagUp, MasterIndex: master}
	if strings.HasPrefix(name, "vrf-") {
		ops.links[name] = &netlink.Vrf{LinkAttrs: attrs}
		return
	}
	ops.links[name] = &netlink.Dummy{LinkAttrs: attrs}
}

// blueCfg9813 is one vrf instance with a physical list member.
func blueCfg9813() *config.Config {
	cfg := &config.Config{}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{{
		Name: "blue", InstanceType: "vrf", TableID: 100, Interfaces: []string{"ge-0/0/5"},
	}}
	return cfg
}

func rethRIMemberConfig12059() *config.Config {
	cfg := &config.Config{}
	cfg.Chassis.Cluster = &config.ClusterConfig{NodeID: 0}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0"},
		"ge-7/0/2": {Name: "ge-7/0/2", RedundantParent: "reth0"},
		"reth0": {
			Name: "reth0",
			Units: map[int]*config.InterfaceUnit{
				50: {Number: 50, VlanID: 50},
				80: {Number: 80, VlanID: 180},
			},
		},
	}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{{
		Name: "blue", InstanceType: "vrf", TableID: 100, Interfaces: []string{"reth0"},
	}}
	return cfg
}

// The bind loop and reassert desired set must use the same RETH-to-local
// physical mapping. Otherwise bind names an absent reth* netdev, then stale
// cleanup considers the actually enslaved physical RETH member unclaimed.
func TestRethRIMemberBindAndStaleDesiredSetUsePhysicalDevice12059(t *testing.T) {
	cfg := rethRIMemberConfig12059()
	wantBinds := []string{
		"ge-0-0-2->vrf-blue",
		"ge-0-0-2.50->vrf-blue",
		"ge-0-0-2.180->vrf-blue",
	}

	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	for i, name := range []string{"ge-0-0-2", "ge-0-0-2.50", "ge-0-0-2.180"} {
		linkWithMaster9813(ops, name, 10+i, 0)
	}
	d := riVRFDaemon9813(ops)
	d.bindRoutingInstanceMembers(cfg)
	if got := ops.recorded(); !reflect.DeepEqual(got, wantBinds) {
		t.Fatalf("apply binds = %v, want local RETH member binds %v", got, wantBinds)
	}

	// A drifted physical unit is re-bound through exactly the same desired key.
	reassertOps := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(reassertOps, "vrf-blue", 77, 0)
	linkWithMaster9813(reassertOps, "ge-0-0-2", 10, 0)
	linkWithMaster9813(reassertOps, "ge-0-0-2.50", 11, 0)
	linkWithMaster9813(reassertOps, "ge-0-0-2.180", 12, 0)
	reassertDaemon := riVRFDaemon9813(reassertOps)
	drift := reassertDaemon.riMembersOutsideTheirVRF(cfg)
	if len(drift) != 3 {
		t.Fatalf("reassert candidates = %+v, want three local physical devices", drift)
	}
	reassertDaemon.rebindRIMembersOutsideTheirVRF(cfg)
	if got := reassertOps.recorded(); !reflect.DeepEqual(got, wantBinds) {
		t.Fatalf("reassert binds = %v, want local RETH member binds %v", got, wantBinds)
	}

	// Physical devices already enslaved to the RETH's VRF are desired members,
	// not stale slaves to detach.
	enslavedOps := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(enslavedOps, "vrf-blue", 77, 0)
	linkWithMaster9813(enslavedOps, "ge-0-0-2", 10, 77)
	linkWithMaster9813(enslavedOps, "ge-0-0-2.50", 11, 77)
	linkWithMaster9813(enslavedOps, "ge-0-0-2.180", 12, 77)
	enslavedDaemon := riVRFDaemon9813(enslavedOps)
	if got := enslavedDaemon.riMembersOutsideTheirVRF(cfg); len(got) != 0 {
		t.Fatalf("already-enslaved physical RETH members were marked stale: %+v", got)
	}
}

func TestRIMemberOutsideItsVRFIsReBound_9813(t *testing.T) {
	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	linkWithMaster9813(ops, "ge-0-0-5", 10, 0) // out of band: nomaster
	d := riVRFDaemon9813(ops)

	d.rebindRIMembersOutsideTheirVRF(blueCfg9813())

	got := ops.recorded()
	if len(got) != 1 || got[0] != "ge-0-0-5->vrf-blue" {
		t.Fatalf("#9813: a member outside its VRF drew %v binds, want [ge-0-0-5->vrf-blue]. Nothing "+
			"re-asserts list-member VRF membership between applies, so the member forwards in the "+
			"DEFAULT table until the next apply of any kind", got)
	}
}

func TestRIMemberAlreadyInItsVRFIsLeftAlone_9813(t *testing.T) {
	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	linkWithMaster9813(ops, "ge-0-0-5", 10, 77) // already a member
	d := riVRFDaemon9813(ops)

	// Three reassert ticks on a healthy single-RI member must not issue any
	// LinkSetMaster calls.
	for range 3 {
		d.rebindRIMembersOutsideTheirVRF(blueCfg9813())
	}

	if got := ops.recorded(); len(got) != 0 {
		t.Errorf("a member already in its VRF drew %v binds; a healthy reassert tick must not "+
			"issue LinkSetMaster calls", got)
	}
}

// #11060: a legacy tolerant-load config can still contain one Linux device
// claimed by two RIs. Reassert must leave the ambiguous key alone rather than
// alternating its master between the VRFs on successive ticks.
func TestRIMemberReassertSkipsMultiClaimedKey11060(t *testing.T) {
	cfg := &config.Config{Interfaces: config.InterfacesConfig{
		Interfaces: map[string]*config.InterfaceConfig{
			"ge-0/0/5": {Name: "ge-0/0/5", Units: map[int]*config.InterfaceUnit{
				0: {Number: 0},
			}},
		},
	}}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{
		{Name: "blue", InstanceType: "vrf", TableID: 100, Interfaces: []string{"ge-0/0/5"}},
		{Name: "red", InstanceType: "vrf", TableID: 101, Interfaces: []string{"ge-0/0/5.0"}},
	}
	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	linkWithMaster9813(ops, "vrf-red", 78, 0)
	linkWithMaster9813(ops, "ge-0-0-5", 10, 0)
	d := riVRFDaemon9813(ops)

	if got := d.riMembersOutsideTheirVRF(cfg); len(got) != 0 {
		t.Fatalf("multi-claimed device reported as drifted: %v, want none (#11060)", got)
	}
	for range 3 {
		d.rebindRIMembersOutsideTheirVRF(cfg)
	}
	if got := ops.recorded(); len(got) != 0 {
		t.Fatalf("three ticks re-bound multi-claimed device: %v, want no LinkSetMaster calls (#11060)", got)
	}
}

func compileLenientRIMemberConflict11060(t *testing.T) *config.Config {
	t.Helper()
	tree := &config.ConfigTree{}
	for _, line := range []string{
		"set interfaces ge-0/0/5 unit 0 family inet address 192.0.2.1/24",
		"set routing-instances blue instance-type virtual-router",
		"set routing-instances blue interface ge-0/0/5",
		"set routing-instances red instance-type virtual-router",
		"set routing-instances red interface ge-0/0/5.0",
	} {
		path, err := config.ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	if len(cfg.QuarantinedRIMemberDeviceConflicts) != 1 ||
		cfg.QuarantinedRIMemberDeviceConflicts[0].LinuxName != "ge-0-0-5" {
		t.Fatalf("fixture did not compile into the expected quarantine: %+v",
			cfg.QuarantinedRIMemberDeviceConflicts)
	}
	return cfg
}

func TestRIMemberTolerantQuarantineDetachesPreviouslyMasteredDevice11060(t *testing.T) {
	cfg := compileLenientRIMemberConflict11060(t)
	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	linkWithMaster9813(ops, "vrf-red", 78, 0)
	linkWithMaster9813(ops, "ge-0-0-5", 10, 77)
	d := riVRFDaemon9813(ops)

	// The ordinary apply path sees only sanitized membership plus quarantine
	// evidence; it must still remove the stale blue master.
	d.bindRoutingInstanceMembers(cfg)
	if got := ops.unboundRecorded(); len(got) != 1 || got[0] != "ge-0-0-5" {
		t.Fatalf("apply detach calls = %v, want [ge-0-0-5]", got)
	}
	if got := ops.links["ge-0-0-5"].Attrs().MasterIndex; got != 0 {
		t.Fatalf("apply left quarantined device mastered by %d, want default context", got)
	}

	// If networkd or another apply stage re-enslaves it, periodic reassertion
	// must detach again rather than treating the sanitized config as unowned.
	ops.links["ge-0-0-5"].Attrs().MasterIndex = 77
	d.rebindRIMembersOutsideTheirVRF(cfg)
	if got := ops.unboundRecorded(); len(got) != 2 || got[1] != "ge-0-0-5" {
		t.Fatalf("reassert detach calls = %v, want a second [ge-0-0-5]", got)
	}

	// A quarantine must not detach an unrelated master just because its device
	// name remains in the metadata.
	ops.links["ge-0-0-5"].Attrs().MasterIndex = 99
	d.bindRoutingInstanceMembers(cfg)
	if got := ops.unboundRecorded(); len(got) != 2 {
		t.Fatalf("quarantine detached unrelated master 99: %v", got)
	}
	if got := ops.links["ge-0-0-5"].Attrs().MasterIndex; got != 99 {
		t.Fatalf("unrelated master changed to %d, want 99", got)
	}
	if got := ops.recorded(); len(got) != 0 {
		t.Fatalf("quarantined device was also bound: %v", got)
	}
}
func TestRIMemberApplySkipsCrossSpelledDeviceConflictAndLogsAlarm11060(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"ge-0/0/5": {Name: "ge-0/0/5", Units: map[int]*config.InterfaceUnit{
				10: {Number: 10, VlanID: 100},
			}},
		}},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "blue", InstanceType: "vrf", Interfaces: []string{"ge-0/0/5.10"}},
			{Name: "red", InstanceType: "vrf", Interfaces: []string{"ge-0-0-5.10"}},
		},
	}
	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	addLink6805(ops, "vrf-blue")
	addLink6805(ops, "vrf-red")
	addLink6805(ops, "ge-0-0-5.100")
	d := &Daemon{routing: routing.NewManagerWithLinkOpsForTest(ops)}

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	d.bindRoutingInstanceMembers(cfg)

	if got := ops.recorded(); len(got) != 0 {
		t.Fatalf("cross-spelled dual-claimed device was bound: %v", got)
	}
	for _, want := range []string{
		"ERROR", "routing-instance interface device has conflicting ownership",
		"ge-0-0-5.100", "blue", "red",
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("loud conflict alarm %q omits %q", logs.String(), want)
		}
	}
}

func TestRIMemberReassertSkipsForwardingInstancesAndAbsentMembers_9813(t *testing.T) {
	cfg := &config.Config{}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{
		{Name: "fwd", InstanceType: "forwarding", TableID: 101, Interfaces: []string{"ge-0/0/6"}},
		{Name: "blue", InstanceType: "vrf", TableID: 100, Interfaces: []string{"ge-0/0/7"}},
	}
	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	linkWithMaster9813(ops, "vrf-fwd", 78, 0)
	linkWithMaster9813(ops, "ge-0-0-6", 11, 0) // a forwarding instance has no VRF membership
	// ge-0-0-7 is absent: a member this chassis does not have.
	d := riVRFDaemon9813(ops)

	// The property is the DRIFTED SET, not the bind count: a bind attempt against
	// an absent link records nothing, so asserting only on binds cannot tell a
	// skipped member from one that was reported and then failed to bind.
	if got := d.riMembersOutsideTheirVRF(cfg); len(got) != 0 {
		t.Errorf("reported %v as drifted; a forwarding instance's member has no VRF device, and a "+
			"member absent on this chassis must not be reported — step 0a already treats absence as "+
			"best-effort, and reporting it would re-try it loudly on every tick", got)
	}

	d.rebindRIMembersOutsideTheirVRF(cfg)

	if got := ops.recorded(); len(got) != 0 {
		t.Errorf("binds = %v, want none: a forwarding instance's member has no VRF, and an absent "+
			"member must stay quiet rather than be re-tried loudly on every tick", got)
	}
}

func TestRIMemberReassertLeavesAStanzaTunnelToTheTunnelManager_9813(t *testing.T) {
	cfg := &config.Config{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"gr-0/0/0": {
			Name: "gr-0/0/0",
			Tunnel: &config.TunnelConfig{
				Name: "gr-0-0-0", Mode: "gre", Source: "10.0.0.1", Destination: "10.0.0.2",
				RoutingInstance: "blue",
			},
			Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
		},
	}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{{
		Name: "blue", InstanceType: "vrf", TableID: 100, Interfaces: []string{"gr-0/0/0.0"},
	}}
	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	linkWithMaster9813(ops, "gr-0-0-0", 12, 0)
	d := riVRFDaemon9813(ops)

	// CONTROL: the fixture's tunnel must actually be collected, or the skip
	// below is vacuous — a tunnel with no usable endpoints is dropped entirely.
	if !tunnelsWithTheirOwnRIStanza(cfg)["gr-0-0-0"] {
		t.Fatal("fixture: the stanza tunnel was not collected, so this cell would pass with the skip removed")
	}
	applied := collectAppliedTunnels(cfg)
	if len(applied) != 1 || applied[0].RoutingInstance != "blue" || applied[0].RIListMember != "" {
		t.Fatalf("tunnel manager scope = %+v, want stanza blue and no list claim", applied)
	}

	// Step 0a and the periodic loop both leave the stanza-owned device to the
	// tunnel manager; only that manager may record the blue claim.
	d.bindRoutingInstanceMembers(cfg)
	d.rebindRIMembersOutsideTheirVRF(cfg)

	if got := ops.recorded(); len(got) != 0 {
		t.Errorf("#9813: the loop bound %v, but a tunnel with its own routing-instance stanza is the "+
			"tunnel manager's claim (reconcileVRFClaimLocked case 1, recorded in appliedRI). Binding it "+
			"here moves the master with the claim bookkeeping left behind", got)
	}
}

func compileLenientGREStanzaConflict11060(t *testing.T) *config.Config {
	t.Helper()
	tree := &config.ConfigTree{}
	for _, line := range []string{
		"set system dataplane-type userspace",
		"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
		"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
		"set interfaces gr-0/0/0 tunnel routing-instance destination blue",
		"set routing-instances blue instance-type virtual-router",
		"set routing-instances red instance-type virtual-router",
		"set routing-instances red interface gr-0/0/0",
	} {
		path, err := config.ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	if len(cfg.QuarantinedRIMemberDeviceConflicts) != 1 ||
		cfg.QuarantinedRIMemberDeviceConflicts[0].LinuxName != "gr-0-0-0" {
		t.Fatalf("fixture did not compile into the expected quarantine: %+v",
			cfg.QuarantinedRIMemberDeviceConflicts)
	}
	return cfg
}

func TestTolerantTunnelStanzaConflictMatchesKernelDefaultScope11060(t *testing.T) {
	cfg := compileLenientGREStanzaConflict11060(t)
	tunnels := collectAppliedTunnels(cfg)
	if len(tunnels) != 1 || tunnels[0].RoutingInstance != "" || tunnels[0].RIListMember != "" {
		t.Fatalf("tolerant tunnel apply scope = %+v, want unscoped stanza and list claim", tunnels)
	}

	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	linkWithMaster9813(ops, "vrf-red", 78, 0)
	linkWithMaster9813(ops, "gr-0-0-0", 12, 77)
	d := riVRFDaemon9813(ops)

	// Apply-time list binding detaches stale ownership, then the tunnel manager
	// must preserve default routing because tolerant compilation removed both
	// competing scopes from the object it receives.
	d.bindRoutingInstanceMembers(cfg)
	if err := d.routing.ApplyTunnels(tunnels); err != nil {
		t.Fatalf("ApplyTunnels: %v", err)
	}
	if got := ops.links["gr-0-0-0"].Attrs().MasterIndex; got != 0 {
		t.Fatalf("kernel link master = %d after apply, want default context", got)
	}
	if got := ops.recorded(); len(got) != 0 {
		t.Fatalf("kernel list/tunnel managers rebound quarantined device: %v", got)
	}

	// A later re-enslavement is removed by the periodic owner as well.
	ops.links["gr-0-0-0"].Attrs().MasterIndex = 77
	d.rebindRIMembersOutsideTheirVRF(cfg)
	if got := ops.links["gr-0-0-0"].Attrs().MasterIndex; got != 0 {
		t.Fatalf("periodic reassert left quarantined link master at %d", got)
	}
	if got := ops.unboundRecorded(); len(got) != 2 || got[1] != "gr-0-0-0" {
		t.Fatalf("periodic detach calls = %v, want a second gr-0-0-0", got)
	}
}

func compileLenientTaggedTrunkConflict11060(t *testing.T) *config.Config {
	t.Helper()
	tree := &config.ConfigTree{}
	for _, line := range []string{
		"set interfaces ge-0/0/5 unit 10 vlan-id 100",
		"set interfaces ge-0/0/5 unit 20 vlan-id 200",
		"set routing-instances blue instance-type virtual-router",
		"set routing-instances blue interface ge-0/0/5",
		"set routing-instances red instance-type virtual-router",
		"set routing-instances red interface ge-0/0/5.10",
	} {
		path, err := config.ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	if len(cfg.QuarantinedRIMemberPrimaryClaims) != 1 {
		t.Fatalf("expected one uncontested tagged-trunk primary claim, got %+v",
			cfg.QuarantinedRIMemberPrimaryClaims)
	}
	return cfg
}

func TestRIMemberApplyPreservesTaggedTrunkPrimaryAfterSiblingQuarantine11060(t *testing.T) {
	cfg := compileLenientTaggedTrunkConflict11060(t)
	ops := &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	linkWithMaster9813(ops, "vrf-blue", 77, 0)
	linkWithMaster9813(ops, "ge-0-0-5", 10, 0)
	linkWithMaster9813(ops, "ge-0-0-5.200", 11, 0)
	d := riVRFDaemon9813(ops)

	d.bindRoutingInstanceMembers(cfg)
	got := make(map[string]bool)
	for _, bind := range ops.recorded() {
		got[bind] = true
	}
	if len(got) != 2 || !got["ge-0-0-5->vrf-blue"] || !got["ge-0-0-5.200->vrf-blue"] {
		t.Fatalf("kernel binds = %v, want uncontested primary and VLAN 200 only", ops.recorded())
	}
}

// Run must start the loop, or every cell above passes while nothing re-asserts
// anything in production.
func TestRunStartsTheRIMemberVRFReassertLoop_9813(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "daemon_run.go", nil, 0)
	if err != nil {
		t.Fatalf("parse daemon_run.go: %v", err)
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "riMemberVRFReassertLoop" {
			found = true
		}
		return true
	})
	if !found {
		t.Error("#9813: Run does not start riMemberVRFReassertLoop, so nothing re-asserts " +
			"routing-instance member VRF membership between applies")
	}
}

// The #4001 discipline, pinned the way the #6791 loop pins it: a tick that binds
// on a config read outside applySem can act on a pre-commit snapshot.
func TestRIMemberReassertTakesApplySemBeforeActing_9813(t *testing.T) {
	src := stripLineComments6791(readDaemonSource(t, "ri_member_vrf_reassert_9813.go"))
	body, ok := fabricFuncBody6791(src, "reassertRIMemberVRFOnce")
	if !ok {
		t.Fatal("could not locate reassertRIMemberVRFOnce")
	}
	acq := strings.Index(body, "d.acquireApplyForBackground(")
	if acq < 0 {
		t.Fatalf("reassertRIMemberVRFOnce does not acquire applySem via acquireApplyForBackground; a tick can then bind a member a " +
			"concurrent commit just removed from its instance (#4001)")
	}
	if !strings.Contains(body, "defer permit.Release()") {
		t.Errorf("reassertRIMemberVRFOnce acquires applySem without releasing it")
	}
	act := strings.Index(body, "d.rebindRIMembersOutsideTheirVRF(")
	if act < 0 {
		t.Fatal("could not find the binding pass")
	}
	if act < acq {
		t.Errorf("reassertRIMemberVRFOnce binds BEFORE acquiring applySem; the config it acts on can be " +
			"a pre-commit snapshot (#4001)")
	}
}

func TestTunnelStanzaOwnerUsesCompiledModeOverrideDevice11060(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"wg0": {
				Name:   "wg0",
				Tunnel: &config.TunnelConfig{Name: "wg0", Mode: "wireguard"},
				Units: map[int]*config.InterfaceUnit{
					3: {
						Number: 3,
						Tunnel: &config.TunnelConfig{
							Name: "wg0u3", Mode: "gre", Source: "192.0.2.1", Destination: "192.0.2.2", RoutingInstance: "blue",
						},
					},
				},
			},
		}},
	}
	owners := tunnelsWithTheirOwnRIStanza(cfg)
	if !owners["wg0u3"] || owners["wg0"] {
		t.Fatalf("stanza-owned devices = %v, want only the mode-overriding unit device wg0u3", owners)
	}
}
