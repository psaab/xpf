package userspace

import (
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// #8994: pkg/config/types.go asks, in a NOTE, that ResolveKernelIfName,
// snapshotLinuxName and resolveJunosIfName be "kept in sync". A comment cannot
// detect drift. This measures whether they actually agree, and pins the one
// place they do not.
//
// WHAT THE MEASUREMENT FOUND, which is narrower than the NOTE implies:
//
//   - resolveJunosIfName is not a third derivation at all. It is literally
//     `config.LinuxIfName(cfg.ResolveReth(ifName))` -- an alias that cannot
//     drift from the expression it is.
//   - For TUNNEL units the other two are also one value: snapshotLinuxName
//     consults cfg.TunnelNameMap(), which is populated from unit.Tunnel.Name,
//     which is what routing keys on. #8995 was filed on that supposed
//     divergence and closed as refuted.
//   - They DO disagree in one reachable case, below.
//
// THE DIVERGENCE. ResolveKernelIfName picks its arm by splitting the ref on
// ".", so a ref that NAMES A DECLARED INTERFACE containing a dot is parsed as
// a unit ref instead. When a tunnel unit publishes a TunnelNameMap entry under
// that same string, the dotted arm consumes the TUNNEL's device and the two
// subsystems name one configured interface differently:
//
//	interface AUTHORED "gr-0/0/0.0"  +  gr-0/0/0 unit 0 carrying a tunnel
//	  ResolveKernelIfName("gr-0/0/0.0") -> "gr-0-0-0"     (the tunnel device)
//	  snapshotLinuxName(..., ifc, nil)  -> "gr-0-0-0.0"   (the interface itself)
//
// The config COMPILES, so an operator can author it.
//
// THE DIVERGENCE IS NOW FIXED and this cell asserts the set is EMPTY.
//
// It landed first as a known-bad ratchet pinning that one row, deliberately
// mutation-tested in BOTH directions -- and the mutant that APPLIED the fix
// was what proved the fix worked before it was written for real. The fix
// (ResolveKernelIfNameWith: a ref naming a DECLARED interface takes the bare
// arm) then shrank the set to empty, which reddened the ratchet exactly as it
// was designed to, and the expectation moved rather than being loosened.
//
// A red here now means the two derivations have separated again: a tunnel's
// kernel device named one thing by routing and another by the dataplane, which
// is the orphan-device shape. The corpus KEEPS the collision case (a declared
// `gr-0/0/0.0` alongside a tunnel unit publishing that same TunnelNameMap key)
// because that is the row the fix exists for -- removing it would leave a
// green cell measuring nothing.
func TestResolverAgreement8994(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, l := range []string{
		"set interfaces gr-0/0/0 unit 0 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 0 tunnel source 10.0.0.1",
		"set interfaces gr-0/0/0 unit 0 tunnel destination 10.0.0.2",
		"set interfaces ge-0/0/4 unit 0 family inet address 10.9.0.1/24",
		// Declared with a dot, NO colliding tunnel entry -- the control that
		// shows the dot alone is not what causes the divergence.
		"set interfaces ip-0/0/9.0 unit 0 family inet address 10.9.1.1/24",
		// Declared with a dot AND colliding with gr-0/0/0 unit 0's map entry.
		"set interfaces gr-0/0/0.0 unit 0 family inet address 10.9.2.1/24",
		// #19437: structural RETH owner not spelled reth* (bare, unit 0, VLAN unit)
		// plus a plain non-RETH control.
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key test-cluster-psk-8994",
		"set chassis cluster reth-count 2",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent bond0",
		"set interfaces bond0 redundant-ether-options redundancy-group 1",
		"set interfaces bond0 vlan-tagging",
		"set interfaces bond0 unit 0 family inet address 10.9.3.1/24",
		"set interfaces bond0 unit 50 vlan-id 50 family inet address 10.9.50.1/24",
		"set interfaces bond1 unit 0 family inet address 10.9.4.1/24",
		// #19339: tagged units with unit != vlan-id, unit 0 with vlan-id > 0,
		// and swapped unit/vlan pairs pinned across ResolveKernelIfName,
		// snapshotLinuxName, and routing.ResolveProbeInterface.
		"set interfaces ge-0/0/7 vlan-tagging",
		"set interfaces ge-0/0/7 unit 0 vlan-id 100 family inet address 10.9.100.1/24",
		"set interfaces ge-0/0/7 unit 5 vlan-id 80 family inet address 10.9.80.1/24",
		"set interfaces ge-0/0/7 unit 80 vlan-id 5 family inet address 10.9.5.1/24",
	} {
		path, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		tree.SetPath(path)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("corpus must COMPILE for this to be a reachable divergence: %v", err)
	}

	// Only refs that name a DECLARED interface are compared. Handing
	// snapshotLinuxName a nil iface makes it return LinuxIfName(ref) by its
	// first line, which manufactures a "divergence" the dataplane can never
	// produce -- it always iterates real (ifName, iface, unit) triples. An
	// earlier draft of this cell reported two such rows as findings.
	rethMap := cfg.RethToPhysical()
	var diverged []string
	var compared int
	for ref, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		compared++
		viaConfig := cfg.ResolveKernelIfName(ref)
		viaDataplane := snapshotLinuxName(cfg, ref, ifc, nil)
		viaProbe := routing.ResolveProbeInterface(ref, rethMap, cfg)
		if viaConfig != viaDataplane || viaConfig != viaProbe {
			diverged = append(diverged, ref+": config="+viaConfig+" dataplane="+viaDataplane+" probe="+viaProbe)
		}
	}
	sort.Strings(diverged)

	if compared < 4 {
		t.Fatalf("#8994: compared only %d declared interfaces, want >= 4 — the corpus "+
			"stopped compiling and this cell is measuring less than it claims", compared)
	}
	if len(diverged) != 0 {
		t.Errorf("#8994: ResolveKernelIfName and snapshotLinuxName disagree on %d "+
			"declared interface(s):\n  %s\n\n"+
			"They must name the same kernel device for the same configured interface. "+
			"A ref that NAMES a declared interface takes the bare arm in "+
			"ResolveKernelIfNameWith precisely so a dotted authored name is not re-read "+
			"as a unit ref and resolved onto some other device — reverting that arm "+
			"reproduces exactly this. The NOTE in pkg/config/types.go asks for these to "+
			"be kept in step and cannot detect it; this cell can.",
			len(diverged), strings.Join(diverged, "\n  "))
	}

	// #19437/#19339: verify the structural non-reth* owner and tagged
	// unit != vlan-id / unit 0 vlan-id > 0 / swapped unit-vlan pairs agree
	// across ResolveKernelIfName, snapshotLinuxName, and ResolveProbeInterface.
	bond0 := cfg.Interfaces.Interfaces["bond0"]
	ge7 := cfg.Interfaces.Interfaces["ge-0/0/7"]
	ge4 := cfg.Interfaces.Interfaces["ge-0/0/4"]
	for _, tc := range []struct {
		ref   string
		base  string
		iface *config.InterfaceConfig
		unit  *config.InterfaceUnit
		want  string
	}{
		{"bond0", "bond0", bond0, nil, "ge-0-0-1"},
		{"bond0.0", "bond0", bond0, bond0.Units[0], "ge-0-0-1"},
		{"bond0.50", "bond0", bond0, bond0.Units[50], "ge-0-0-1.50"},
		{"ge-0/0/4.0", "ge-0/0/4", ge4, ge4.Units[0], "ge-0-0-4"},
		{"ge-0/0/7.0", "ge-0/0/7", ge7, ge7.Units[0], "ge-0-0-7.100"},
		{"ge-0/0/7.5", "ge-0/0/7", ge7, ge7.Units[5], "ge-0-0-7.80"},
		{"ge-0/0/7.80", "ge-0/0/7", ge7, ge7.Units[80], "ge-0-0-7.5"},
	} {
		if got := cfg.ResolveKernelIfName(tc.ref); got != tc.want {
			t.Errorf("#19437/#19339: ResolveKernelIfName(%q) = %q, want %q", tc.ref, got, tc.want)
		}
		if got := snapshotLinuxName(cfg, tc.base, tc.iface, tc.unit); got != tc.want {
			t.Errorf("#19437/#19339: snapshotLinuxName(%s, unit=%v) = %q, want %q", tc.base, tc.unit, got, tc.want)
		}
		if got := routing.ResolveProbeInterface(tc.ref, rethMap, cfg); got != tc.want {
			t.Errorf("#19339: ResolveProbeInterface(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}
	bond1 := cfg.Interfaces.Interfaces["bond1"]
	if got := cfg.ResolveKernelIfName("bond1"); got != "bond1" {
		t.Errorf("#19437: plain bond1 ResolveKernelIfName = %q, want bond1", got)
	}
	if got := snapshotLinuxName(cfg, "bond1", bond1, nil); got != "bond1" {
		t.Errorf("#19437: plain bond1 snapshotLinuxName = %q, want bond1", got)
	}
	if got := routing.ResolveProbeInterface("bond1", rethMap, cfg); got != "bond1" {
		t.Errorf("#19339: plain bond1 ResolveProbeInterface = %q, want bond1", got)
	}
}

// TestResolverAgreementDeclaredUnit9821 extends TestResolverAgreement8994's
// empty-divergence property from bare declared names to UNIT refs: for the
// same configured (interface, unit), ResolveKernelIfName(ref) must equal
// snapshotLinuxName(cfg, base, ifc, unit) — including vlan-numbered,
// unit-0-collapsed, padded, and tunneled units on dotted bases (#9821 #11).
// Struct-built: only configured (not derived) names are compared, except
// where noted.
func TestResolverAgreementDeclaredUnit9821(t *testing.T) {
	cfg := &config.Config{Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
		"ge-0/0/5.0": {Name: "ge-0/0/5.0", Units: map[int]*config.InterfaceUnit{
			0:  {Number: 0},
			1:  {Number: 1},
			7:  {Number: 7},
			10: {Number: 10, VlanID: 100},
		}},
		"ge-0/0/6": {Name: "ge-0/0/6", Units: map[int]*config.InterfaceUnit{
			0: {Number: 0},
			3: {Number: 3, Tunnel: &config.TunnelConfig{Name: "utun9"}},
		}},
		"gr-0/0/9.0": {
			Name:   "gr-0/0/9.0",
			Tunnel: &config.TunnelConfig{Source: "10.0.0.1", Destination: "10.0.0.2"},
			Units:  map[int]*config.InterfaceUnit{1: {Number: 1}},
		},
	}}}
	cases := []struct{ ref, base string }{
		{"ge-0/0/5.0.0", "ge-0/0/5.0"},  // unit-0 collapse onto the dotted base device
		{"ge-0/0/5.0.1", "ge-0/0/5.0"},  // plain numbered unit of a dotted base
		{"ge-0/0/5.0.01", "ge-0/0/5.0"}, // padded spelling, same unit
		{"ge-0/0/5.0.7", "ge-0/0/5.0"},  // untagged non-zero unit
		{"ge-0/0/5.0.10", "ge-0/0/5.0"}, // vlan-id wins over unit number
		{"ge-0/0/6.0", "ge-0/0/6"},      // undotted controls
		{"ge-0/0/6.3", "ge-0/0/6"},      // per-unit tunnel device (assigned name)
		{"gr-0/0/9.0.1", "gr-0/0/9.0"},  // interface-level tunnel shared device
		{"gr-0/0/9.0.01", "gr-0/0/9.0"}, // padded ref onto the shared tunnel
	}
	var diverged []string
	for _, tc := range cases {
		ifc := cfg.Interfaces.Interfaces[tc.base]
		if ifc == nil {
			t.Fatalf("fixture lacks declared %q", tc.base)
		}
		// The unit under test is the LAST dot segment (padded spellings fold
		// onto the canonical unit, #5878).
		unitTok := tc.ref[len(tc.base)+1:]
		unitNum, err := strconv.Atoi(unitTok)
		if err != nil {
			t.Fatalf("fixture ref %q has non-numeric unit %q", tc.ref, unitTok)
		}
		unit := ifc.Units[unitNum]
		if unit == nil {
			t.Fatalf("fixture lacks unit %d on %q", unitNum, tc.base)
		}
		viaConfig := cfg.ResolveKernelIfName(tc.ref)
		viaDataplane := snapshotLinuxName(cfg, tc.base, ifc, unit)
		viaProbe := routing.ResolveProbeInterface(tc.ref, cfg.RethToPhysical(), cfg)
		if viaConfig != viaDataplane || viaConfig != viaProbe {
			diverged = append(diverged, tc.ref+": config="+viaConfig+" dataplane="+viaDataplane+" probe="+viaProbe)
		}
	}
	sort.Strings(diverged)
	if len(diverged) != 0 {
		t.Errorf("#9821: ResolveKernelIfName and snapshotLinuxName disagree on %d unit ref(s):\n  %s",
			len(diverged), strings.Join(diverged, "\n  "))
	}
}

// TestResolverTunnelCollisionIsDifferentObjects9821 pins the BOTH-declared
// tunnel-collision shape as two correct answers, not a divergence: the
// AUTHORED ref names the declared dotted interface, while the STRUCTURAL
// (interface, unit) pair names the tunnel device. Conflating them (in
// either direction) is the Codex-F1 failure; distinguishing them is the
// #8994 doctrine this cohort extends.
func TestResolverTunnelCollisionIsDifferentObjects9821(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, l := range []string{
		"set interfaces gr-0/0/0 unit 0 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 0 tunnel source 10.0.0.1",
		"set interfaces gr-0/0/0 unit 0 tunnel destination 10.0.0.2",
		"set interfaces gr-0/0/0.0 unit 0 family inet address 10.9.2.1/24",
	} {
		path, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		tree.SetPath(path)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("corpus must COMPILE for this to be reachable: %v", err)
	}
	authored := cfg.ResolveKernelIfName("gr-0/0/0.0")
	if authored != "gr-0-0-0.0" {
		t.Errorf("authored ResolveKernelIfName(gr-0/0/0.0) = %q, want the declared device gr-0-0-0.0", authored)
	}
	grIface := cfg.Interfaces.Interfaces["gr-0/0/0"]
	if grIface == nil || grIface.Units[0] == nil {
		t.Fatal("corpus lost gr-0/0/0 unit 0")
	}
	structural := snapshotLinuxName(cfg, "gr-0/0/0", grIface, grIface.Units[0])
	if structural != "gr-0-0-0" {
		t.Errorf("structural snapshotLinuxName(gr-0/0/0 unit 0) = %q, want the tunnel device gr-0-0-0", structural)
	}
	if authored == structural {
		t.Errorf("authored (%q) and structural (%q) agree — the test no longer distinguishes the two objects", authored, structural)
	}
}
