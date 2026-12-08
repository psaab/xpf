package routing

import (
	"fmt"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// fakeProbePinOps is an in-memory probePinOps double. The fail* hooks
// inject per-call failures keyed by rule priority / route table so the
// #1895 per-pin install-result tests can break exactly one pin.
type fakeProbePinOps struct {
	rules        []netlink.Rule
	routes       []netlink.Route
	links        map[string]int // name → ifindex
	failRuleAdd  map[int]error  // rule priority → error
	failRouteAdd map[int]error  // route table → error
	failRuleDel  map[int]error  // rule priority → error (rollback failure)
	ruleDelCalls int

	// #4822: dump-failure injection for clear()'s RuleList/RouteListFiltered
	// error-aggregation test.
	failRuleList          map[int]error // family → error
	failRouteListFiltered map[int]error // table → error
}

func (f *fakeProbePinOps) RuleAdd(r *netlink.Rule) error {
	if err, ok := f.failRuleAdd[r.Priority]; ok {
		return err
	}
	f.rules = append(f.rules, *r)
	return nil
}

func (f *fakeProbePinOps) RuleDel(r *netlink.Rule) error {
	f.ruleDelCalls++
	if err, ok := f.failRuleDel[r.Priority]; ok {
		return err
	}
	for i := range f.rules {
		if f.rules[i].Priority == r.Priority && f.rules[i].Family == r.Family {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("rule not found: prio %d", r.Priority)
}

func (f *fakeProbePinOps) RuleList(family int) ([]netlink.Rule, error) {
	if err, ok := f.failRuleList[family]; ok {
		return nil, err
	}
	var out []netlink.Rule
	for _, r := range f.rules {
		if r.Family == family {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeProbePinOps) RouteAdd(r *netlink.Route) error {
	if err, ok := f.failRouteAdd[r.Table]; ok {
		return err
	}
	f.routes = append(f.routes, *r)
	return nil
}

func (f *fakeProbePinOps) RouteDel(r *netlink.Route) error {
	for i := range f.routes {
		if f.routes[i].Table == r.Table && f.routes[i].Dst.String() == r.Dst.String() {
			f.routes = append(f.routes[:i], f.routes[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("route not found: table %d", r.Table)
}

func (f *fakeProbePinOps) RouteListFiltered(family int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
	if err, ok := f.failRouteListFiltered[filter.Table]; ok {
		return nil, err
	}
	var out []netlink.Route
	for _, r := range f.routes {
		if r.Table != filter.Table {
			continue
		}
		isV6 := r.Dst != nil && r.Dst.IP.To4() == nil
		if (family == unix.AF_INET6) != isV6 {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeProbePinOps) LinkByName(name string) (netlink.Link, error) {
	idx, ok := f.links[name]
	if !ok {
		return nil, fmt.Errorf("link %q not found", name)
	}
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
}

func rpmConfigWithPins() *config.RPMConfig {
	return &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
			// Same target via two uplinks — the normal dual-WAN pattern
			// (#1827 §4.2.4 named test).
			"via-a": {Name: "via-a", Target: "1.1.1.1", NextHop: "172.16.50.1", DestinationInterface: "reth0.50"},
			"via-b": {Name: "via-b", Target: "1.1.1.1", NextHop: "172.16.80.1", DestinationInterface: "reth0.80"},
			"plain": {Name: "plain", Target: "8.8.8.8"},
		}},
		"AUX": {Name: "AUX", Tests: map[string]*config.RPMTest{
			"v6": {Name: "v6", Target: "2001:db8::1", NextHop: "fe80::1", DestinationInterface: "ge-0/0/3.0"},
		}},
	}}
}

func TestBuildProbePinsDeterministicAssignment(t *testing.T) {
	rethMap := map[string]string{"reth0": "ge-0/0/2"}
	pins := BuildProbePins(rpmConfigWithPins(), rethMap, nil)
	if len(pins) != 3 {
		t.Fatalf("len(pins) = %d, want 3 (only next-hop tests pinned)", len(pins))
	}
	// Sorted probe then test order: AUX/v6, WAN/via-a, WAN/via-b.
	wantKeys := []string{"AUX/v6", "WAN/via-a", "WAN/via-b"}
	for i, pin := range pins {
		if pin.TestKey != wantKeys[i] {
			t.Fatalf("pins[%d].TestKey = %q, want %q", i, pin.TestKey, wantKeys[i])
		}
		if pin.Index != i {
			t.Fatalf("pins[%d].Index = %d, want %d", i, pin.Index, i)
		}
		if got, want := pin.Mark, uint32(config.ProbeFwmarkBase+i); got != want {
			t.Fatalf("pins[%d].Mark = %#x, want %#x", i, got, want)
		}
		if got, want := pin.Table, config.ProbeTableBase+i; got != want {
			t.Fatalf("pins[%d].Table = %d, want %d", i, got, want)
		}
		if got, want := pin.Priority, config.ProbeRulePriorityBase+i; got != want {
			t.Fatalf("pins[%d].Priority = %d, want %d", i, got, want)
		}
	}

	// Same target via two uplinks gets DISTINCT tables and marks.
	if pins[1].Target != pins[2].Target {
		t.Fatalf("test setup: targets differ")
	}
	if pins[1].Table == pins[2].Table || pins[1].Mark == pins[2].Mark {
		t.Fatalf("same-target pins must use distinct tables/marks: %+v vs %+v", pins[1], pins[2])
	}

	// Interface resolution: RETH VLAN unit + plain Junos unit name.
	if got, want := pins[1].Interface, "ge-0-0-2.50"; got != want {
		t.Fatalf("pins[1].Interface = %q, want %q", got, want)
	}
	if got, want := pins[0].Interface, "ge-0-0-3"; got != want {
		t.Fatalf("pins[0].Interface = %q, want %q", got, want)
	}

	// Determinism: a second build yields the same assignment.
	again := BuildProbePins(rpmConfigWithPins(), rethMap, nil)
	for i := range pins {
		if pins[i] != again[i] {
			t.Fatalf("assignment not deterministic at %d: %+v vs %+v", i, pins[i], again[i])
		}
	}
}

func TestBuildProbePinsCap(t *testing.T) {
	cfg := &config.RPMConfig{Probes: map[string]*config.RPMProbe{}}
	probe := &config.RPMProbe{Name: "big", Tests: map[string]*config.RPMTest{}}
	for i := 0; i < config.ProbeTableCount+5; i++ {
		name := fmt.Sprintf("t%03d", i)
		probe.Tests[name] = &config.RPMTest{
			Name: name, Target: "1.1.1.1", NextHop: "10.0.0.1", DestinationInterface: "ge-0/0/0",
		}
	}
	cfg.Probes["big"] = probe
	pins := BuildProbePins(cfg, nil, nil)
	if len(pins) != config.ProbeTableCount {
		t.Fatalf("len(pins) = %d, want capped at %d", len(pins), config.ProbeTableCount)
	}
}

func TestProbePinApplyProgramsRulesAndRoutes(t *testing.T) {
	ops := &fakeProbePinOps{links: map[string]int{
		"ge-0-0-2.50": 11, "ge-0-0-2.80": 12, "ge-0-0-3": 13,
	}}
	p := &probePinManager{ops: ops}
	rethMap := map[string]string{"reth0": "ge-0/0/2"}
	pins := BuildProbePins(rpmConfigWithPins(), rethMap, nil)

	if failed := p.Apply(pins); len(failed) != 0 {
		t.Fatalf("Apply reported failures: %v", failed)
	}
	if len(ops.rules) != 3 {
		t.Fatalf("len(rules) = %d, want 3", len(ops.rules))
	}
	if len(ops.routes) != 3 {
		t.Fatalf("len(routes) = %d, want 3", len(ops.routes))
	}
	for i, pin := range pins {
		r := ops.rules[i]
		if r.Mark != pin.Mark || r.Table != pin.Table || r.Priority != pin.Priority {
			t.Fatalf("rule[%d] = %+v, want mark/table/prio from %+v", i, r, pin)
		}
		rt := ops.routes[i]
		if rt.Table != pin.Table {
			t.Fatalf("route[%d].Table = %d, want %d", i, rt.Table, pin.Table)
		}
		if rt.Flags&int(netlink.FLAG_ONLINK) == 0 {
			t.Fatalf("route[%d] missing onlink flag", i)
		}
		if !rt.Gw.Equal(net.ParseIP(pin.NextHop)) {
			t.Fatalf("route[%d].Gw = %v, want %v", i, rt.Gw, pin.NextHop)
		}
		ones, bits := rt.Dst.Mask.Size()
		if ones != bits {
			t.Fatalf("route[%d] not a host route: /%d of %d", i, ones, bits)
		}
	}
}

func TestProbePinClearRemovesOnlyBand(t *testing.T) {
	// Band/table cleanup on restart (#1827 §4.2.4 named test): stale
	// pins from a crashed daemon are flushed; unrelated rules/routes in
	// other bands are untouched.
	_, stale1, _ := net.ParseCIDR("1.1.1.1/32")
	_, stale2, _ := net.ParseCIDR("2001:db8::1/128")
	_, other, _ := net.ParseCIDR("10.0.0.0/8")
	ops := &fakeProbePinOps{
		links: map[string]int{},
		rules: []netlink.Rule{
			{Priority: config.ProbeRulePriorityBase, Family: unix.AF_INET, Table: config.ProbeTableBase},
			{Priority: config.ProbeRulePriorityBase + 7, Family: unix.AF_INET6, Table: config.ProbeTableBase + 7},
			{Priority: config.NextTableRulePriorityBase, Family: unix.AF_INET, Table: 101}, // next-table band
			{Priority: config.PBRRulePriorityBase, Family: unix.AF_INET, Table: 102},       // PBR band
		},
		routes: []netlink.Route{
			{Table: config.ProbeTableBase, Dst: stale1},
			{Table: config.ProbeTableBase + 7, Dst: stale2},
			{Table: 254, Dst: other},
		},
	}
	p := &probePinManager{ops: ops}
	if err := p.clear(); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if len(ops.rules) != 2 {
		t.Fatalf("len(rules) = %d, want 2 (out-of-band preserved): %+v", len(ops.rules), ops.rules)
	}
	for _, r := range ops.rules {
		if r.Priority >= config.ProbeRulePriorityBase && r.Priority < config.ProbeRulePriorityBase+config.ProbeTableCount {
			t.Fatalf("band rule survived clear: %+v", r)
		}
	}
	if len(ops.routes) != 1 || ops.routes[0].Table != 254 {
		t.Fatalf("probe-table routes not flushed (or main-table route lost): %+v", ops.routes)
	}
}

// TestProbePinClearReportsRuleListFailure is the #4822 RED-on-revert guard:
// a RuleList dump failure must make clear() return a non-nil error instead
// of being silently swallowed. Before the fix, clear() unconditionally
// returned nil even when every family's dump failed, so Apply()'s
// slog.Warn("failed to clear probe pin band", ...) — the only observable
// signal of an incomplete band clear — could never fire.
func TestProbePinClearReportsRuleListFailure(t *testing.T) {
	ops := &fakeProbePinOps{
		links:        map[string]int{},
		failRuleList: map[int]error{unix.AF_INET: fmt.Errorf("injected ENOBUFS")},
	}
	p := &probePinManager{ops: ops}
	if err := p.clear(); err == nil {
		t.Fatal("clear() = nil error, want non-nil after an injected RuleList failure")
	}
}

// TestProbePinClearReportsRouteListFilteredFailure is the #4822
// RED-on-revert guard for the RouteListFiltered dump-failure path,
// mirroring TestProbePinClearReportsRuleListFailure above.
func TestProbePinClearReportsRouteListFilteredFailure(t *testing.T) {
	ops := &fakeProbePinOps{
		links:                 map[string]int{},
		failRouteListFiltered: map[int]error{config.ProbeTableBase: fmt.Errorf("injected ENOBUFS")},
	}
	p := &probePinManager{ops: ops}
	if err := p.clear(); err == nil {
		t.Fatal("clear() = nil error, want non-nil after an injected RouteListFiltered failure")
	}
}

// TestProbePinClearStillReclaimsOnPartialDumpFailure asserts the fix does
// not regress the #1827/AGY r2-3 startup-cleanup goal: when only ONE
// family's RuleList fails, the OTHER family's band is still cleared (and
// clear() still reports the partial failure via a non-nil error) — an
// aggregated error must not turn back into a silent early return that skips
// remaining, healthy families.
func TestProbePinClearStillReclaimsOnPartialDumpFailure(t *testing.T) {
	_, stale, _ := net.ParseCIDR("2001:db8::1/128")
	ops := &fakeProbePinOps{
		links:        map[string]int{},
		failRuleList: map[int]error{unix.AF_INET: fmt.Errorf("injected ENOBUFS")},
		rules: []netlink.Rule{
			{Priority: config.ProbeRulePriorityBase, Family: unix.AF_INET6, Table: config.ProbeTableBase},
		},
		routes: []netlink.Route{
			{Table: config.ProbeTableBase, Dst: stale},
		},
	}
	p := &probePinManager{ops: ops}
	err := p.clear()
	if err == nil {
		t.Fatal("clear() = nil error, want non-nil (AF_INET RuleList failed)")
	}
	if len(ops.rules) != 0 {
		t.Fatalf("AF_INET6 band rule survived a partial (AF_INET-only) dump failure: %+v", ops.rules)
	}
}

func TestResolveProbeInterface(t *testing.T) {
	rethMap := map[string]string{"reth0": "ge-0/0/2"}
	cases := []struct{ in, want string }{
		{"", ""},
		{"reth0.50", "ge-0-0-2.50"},
		{"reth0.0", "ge-0-0-2"},
		{"reth0", "ge-0-0-2"},
		{"ge-0/0/3.0", "ge-0-0-3"},
		{"ge-0/0/3.80", "ge-0-0-3.80"},
		{"fxp0", "fxp0"},
	}
	for _, c := range cases {
		if got := ResolveProbeInterface(c.in, rethMap, nil); got != c.want {
			t.Fatalf("ResolveProbeInterface(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestResolveProbeInterfaceAndBuildPinsVlanID19339 pins #19339: when a
// logical unit's vlan-id differs from its unit number (including unit 0
// with vlan-id > 0 and swapped unit/vlan pairs), both ResolveProbeInterface
// and BuildProbePins must resolve via cfg.ResolveKernelIfName rather than
// appending the unit number or stripping ".0".
func TestResolveProbeInterfaceAndBuildPinsVlanID19339(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:        "ge-0/0/1",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, VlanID: 100},
						5:  {Number: 5, VlanID: 80},
						80: {Number: 80, VlanID: 5},
					},
				},
				"ge-0/0/2": {
					Name:            "ge-0/0/2",
					RedundantParent: "reth0",
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
				"reth0": {
					Name:        "reth0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, VlanID: 100},
						5:  {Number: 5, VlanID: 80},
						80: {Number: 80, VlanID: 5},
					},
				},
				"ge-0/0/5.0": {
					Name:        "ge-0/0/5.0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						10: {Number: 10, VlanID: 200},
					},
				},
			},
		},
	}
	rethMap := cfg.RethToPhysical()

	cases := []struct {
		name string
		ref  string
		want string
	}{
		{"unit 5 vlan-id 80", "ge-0/0/1.5", "ge-0-0-1.80"},
		{"swapped unit 80 vlan-id 5", "ge-0/0/1.80", "ge-0-0-1.5"},
		{"unit 0 vlan-id 100 not stripped", "ge-0/0/1.0", "ge-0-0-1.100"},
		{"untagged unit 0 collapses to parent", "ge-0/0/3.0", "ge-0-0-3"},
		{"reth unit 5 vlan-id 80", "reth0.5", "ge-0-0-2.80"},
		{"reth swapped unit 80 vlan-id 5", "reth0.80", "ge-0-0-2.5"},
		{"reth unit 0 vlan-id 100", "reth0.0", "ge-0-0-2.100"},
		{"declared dotted interface exact", "ge-0/0/5.0", "ge-0-0-5.0"},
		{"declared dotted interface tagged unit", "ge-0/0/5.0.10", "ge-0-0-5.0.200"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			canonical := cfg.ResolveKernelIfName(tc.ref)
			if canonical != tc.want {
				t.Fatalf("fixture sanity: ResolveKernelIfName(%q) = %q, want %q", tc.ref, canonical, tc.want)
			}
			if got := ResolveProbeInterface(tc.ref, rethMap, cfg); got != canonical {
				t.Fatalf("ResolveProbeInterface(%q) = %q, want %q (cfg.ResolveKernelIfName)", tc.ref, got, canonical)
			}
		})
	}

	// Explicit rethMap override preserves the unit.VlanID suffix resolved from cfg.
	if got := ResolveProbeInterface("reth0.5", map[string]string{"reth0": "ge-0/0/7"}, cfg); got != "ge-0-0-7.80" {
		t.Fatalf("ResolveProbeInterface with rethMap override = %q, want ge-0-0-7.80", got)
	}

	// BuildProbePins must emit cfg.ResolveKernelIfName devices for every pinned test.
	rpmCfg := &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
			"u0-v100": {Name: "u0-v100", Target: "1.1.1.1", NextHop: "192.0.2.1", DestinationInterface: "ge-0/0/1.0"},
			"u5-v80":  {Name: "u5-v80", Target: "1.1.1.1", NextHop: "192.0.2.2", DestinationInterface: "ge-0/0/1.5"},
			"u80-v5":  {Name: "u80-v5", Target: "1.1.1.1", NextHop: "192.0.2.3", DestinationInterface: "ge-0/0/1.80"},
			"reth-u5": {Name: "reth-u5", Target: "1.1.1.1", NextHop: "192.0.2.4", DestinationInterface: "reth0.5"},
			"reth-u0": {Name: "reth-u0", Target: "1.1.1.1", NextHop: "192.0.2.5", DestinationInterface: "reth0.0"},
			"untag":   {Name: "untag", Target: "1.1.1.1", NextHop: "192.0.2.6", DestinationInterface: "ge-0/0/3.0"},
		}},
	}}
	pins := BuildProbePins(rpmCfg, rethMap, cfg)
	wantByKey := map[string]string{
		"WAN/reth-u0": "ge-0-0-2.100",
		"WAN/reth-u5": "ge-0-0-2.80",
		"WAN/u0-v100": "ge-0-0-1.100",
		"WAN/u5-v80":  "ge-0-0-1.80",
		"WAN/u80-v5":  "ge-0-0-1.5",
		"WAN/untag":   "ge-0-0-3",
	}
	if len(pins) != len(wantByKey) {
		t.Fatalf("len(pins) = %d, want %d", len(pins), len(wantByKey))
	}
	for _, pin := range pins {
		if want := wantByKey[pin.TestKey]; pin.Interface != want {
			t.Errorf("pin %s Interface = %q, want %q (#19339)", pin.TestKey, pin.Interface, want)
		}
	}

	// #7173 fail-closed: a remote-only RETH (no local physical member) keeps
	// its unresolved RETH base with the resolved unit.VlanID suffix rather
	// than stripping ".0" or returning "" (ENODEV holds the probe).
	remoteCfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth1": {
					Name:        "reth1",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, VlanID: 100},
						5: {Number: 5, VlanID: 80},
					},
				},
			},
		},
	}
	if got := ResolveProbeInterface("reth1.5", remoteCfg.RethToPhysical(), remoteCfg); got != "reth1.80" {
		t.Fatalf("remote-only RETH reth1.5 = %q, want reth1.80 (#7173 fail-closed)", got)
	}
	if got := ResolveProbeInterface("reth1.0", remoteCfg.RethToPhysical(), remoteCfg); got != "reth1.100" {
		t.Fatalf("remote-only RETH reth1.0 = %q, want reth1.100 (#7173 fail-closed)", got)
	}
}

// TestRPMDestinationInterfaceAcceptedParityWithResolveProbeInterface19339 pins
// 100% parity between strict CompileConfig acceptance and runtime
// routing.ResolveProbeInterface across every accepted interface class: tagged
// units (unit != vlan-id, unit 0 vlan-id > 0, swapped pairs), untagged unit 0,
// RETH & structural RETH, ae0, declared dotted interfaces, bridge-bound
// irb.10 / irb.010 (-> br-bd10), per-unit tunnels, unitless interface-level
// tunnels (wg0/wg0.0/wg0.00 -> wg0, gr-0/0/1/gr-0/0/1.0 -> gr-0-0-1), and
// bound IPsec st* tunnels.
func TestRPMDestinationInterfaceAcceptedParityWithResolveProbeInterface19339(t *testing.T) {
	baseLines := []string{
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 0 vlan-id 100 family inet address 192.0.2.1/24",
		"set interfaces ge-0/0/1 unit 5 vlan-id 80 family inet address 192.0.2.5/24",
		"set interfaces ge-0/0/1 unit 80 vlan-id 5 family inet address 192.0.2.80/24",
		"set interfaces ge-0/0/3 unit 0 family inet address 198.51.100.1/24",
		"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 unit 0 vlan-id 100 family inet address 203.0.113.1/24",
		"set interfaces reth0 unit 5 vlan-id 80 family inet address 203.0.113.5/24",
		"set interfaces ge-0/0/7 gigether-options redundant-parent bond0",
		"set interfaces bond0 vlan-tagging",
		"set interfaces bond0 unit 0 family inet address 198.18.1.1/24",
		"set interfaces bond0 unit 5 vlan-id 55 family inet address 198.18.5.1/24",
		"set interfaces ge-0/0/8 gigether-options redundant-parent lag/0",
		"set interfaces lag/0 vlan-tagging",
		"set interfaces lag/0 unit 0 family inet address 198.18.2.1/24",
		"set interfaces lag/0 unit 5 vlan-id 65 family inet address 198.18.6.1/24",
		"set interfaces ae0 vlan-tagging",
		"set interfaces ae0 unit 5 vlan-id 75 family inet address 198.18.7.1/24",
		"set interfaces ge-0/0/5.0 vlan-tagging",
		"set interfaces ge-0/0/5.0 unit 10 vlan-id 200 family inet address 198.18.0.1/24",
		"set interfaces ge-0/0/6.0 unit 0 family inet address 198.18.0.6/24",
		"set interfaces irb unit 10 family inet address 10.10.10.1/24",
		"set bridge-domains bd10 vlan-id 10",
		"set bridge-domains bd10 routing-interface irb.10",
		"set interfaces gr-0/0/0 unit 0 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 0 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/0 unit 0 tunnel destination 198.51.100.9",
		"set interfaces gr-0/0/0 unit 1 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 1 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/0 unit 1 tunnel destination 198.51.100.10",
		"set interfaces gr-0/0/1 tunnel mode gre",
		"set interfaces gr-0/0/1 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/1 tunnel destination 198.51.100.11",
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key 21a8e89546569ec63441fbc82a72e6a59c0528cb39896d0adf84e77c4758e6b3",
		"set interfaces wg0 tunnel wireguard peer 258ca6d9d6515c4e5b2166b183d9cd1efacfb2ee6d1337cf525843c940b022ff allowed-ips 10.100.0.0/24",
		"set security ipsec vpn vpn0 bind-interface st0.0",
		"set security ipsec vpn vpn0 gateway 198.51.100.9",
		"set security ipsec vpn vpn0 pre-shared-key ascii-text test-secret-19339",
		"set security ipsec vpn vpn1 bind-interface st1",
		"set security ipsec vpn vpn1 gateway 198.51.100.10",
		"set security ipsec vpn vpn1 pre-shared-key ascii-text test-secret-19339",
	}

	cases := []struct {
		ref     string
		wantDev string
	}{
		{"ge-0/0/1.0", "ge-0-0-1.100"},
		{"ge-0/0/1.5", "ge-0-0-1.80"},
		{"ge-0/0/1.80", "ge-0-0-1.5"},
		{"ge-0/0/3.0", "ge-0-0-3"},
		{"ge-0/0/3", "ge-0-0-3"},
		{"ge-0-0-1.5", "ge-0-0-1.80"},
		{"reth0.0", "ge-0-0-2.100"},
		{"reth0.5", "ge-0-0-2.80"},
		{"bond0", "ge-0-0-7"},
		{"bond0.5", "ge-0-0-7.55"},
		{"lag/0", "ge-0-0-8"},
		{"lag/0.5", "ge-0-0-8.65"},
		{"lag-0.5", "ge-0-0-8.65"},
		{"ae0.5", "ae0.75"},
		{"ge-0/0/6.0", "ge-0-0-6.0"},
		{"ge-0/0/6.00", "ge-0-0-6.0"},
		{"ge-0/0/5.0.10", "ge-0-0-5.0.200"},
		{"irb.10", "br-bd10"},
		{"irb.010", "br-bd10"},
		{"gr-0/0/0", "gr-0-0-0"},
		{"gr-0/0/0.0", "gr-0-0-0"},
		{"gr-0/0/0.1", "gr-0-0-0u1"},
		{"gr-0/0/1", "gr-0-0-1"},
		{"gr-0/0/1.0", "gr-0-0-1"},
		{"gr-0/0/1.00", "gr-0-0-1"},
		{"gr-0-0-1.0", "gr-0-0-1"},
		{"wg0", "wg0"},
		{"wg0.0", "wg0"},
		{"wg0.00", "wg0"},
		{"st0.0", "st0.0"},
		{"st1", "st1"},
		{"st1.0", "st1"},
	}

	for _, tc := range cases {
		t.Run(tc.ref, func(t *testing.T) {
			tree := &config.ConfigTree{}
			for _, l := range append(append([]string(nil), baseLines...),
				"set services rpm probe WAN test t target 1.1.1.1",
				"set services rpm probe WAN test t destination-interface "+tc.ref,
			) {
				path, err := config.ParseSetCommand(l)
				if err != nil {
					t.Fatalf("parse %q: %v", l, err)
				}
				tree.SetPath(path)
			}
			cfg, err := config.CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig(%q) failed: %v", tc.ref, err)
			}
			rethMap := cfg.RethToPhysical()
			tunMap := cfg.TunnelNameMap()
			got := ResolveProbeInterface(tc.ref, rethMap, cfg)
			gotWith := ResolveProbeInterfaceWith(tc.ref, rethMap, cfg, tunMap)
			canonical := cfg.ResolveKernelIfName(tc.ref)
			if got != tc.wantDev || gotWith != tc.wantDev || got != canonical {
				t.Fatalf("parity mismatch for %q: ResolveProbeInterface=%q ResolveProbeInterfaceWith=%q ResolveKernelIfName=%q want=%q",
					tc.ref, got, gotWith, canonical, tc.wantDev)
			}
		})
	}
}

// --- #1895: per-pin install results + rollback ---

// twoPinConfig returns a config with exactly two pinned tests sharing
// one probe: index 0 = WAN/a (prio 50, table 7000), index 1 = WAN/b
// (prio 51, table 7001).
func twoPinConfig() *config.RPMConfig {
	return &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
			"a": {Name: "a", Target: "1.1.1.1", NextHop: "10.0.0.1", DestinationInterface: "ge-0/0/1"},
			"b": {Name: "b", Target: "9.9.9.9", NextHop: "10.0.1.1", DestinationInterface: "ge-0/0/2"},
		}},
	}}
}

func TestProbePinApplyRuleAddFailureReported(t *testing.T) {
	ops := &fakeProbePinOps{
		links:       map[string]int{"ge-0-0-1": 11, "ge-0-0-2": 12},
		failRuleAdd: map[int]error{config.ProbeRulePriorityBase: fmt.Errorf("EBUSY")},
	}
	p := &probePinManager{ops: ops}
	pins := BuildProbePins(twoPinConfig(), nil, nil)

	failed := p.Apply(pins)
	if len(failed) != 1 {
		t.Fatalf("failed = %v, want exactly WAN/a", failed)
	}
	if err, ok := failed["WAN/a"]; !ok || err == nil {
		t.Fatalf("WAN/a missing from failed map: %v", failed)
	}
	// The failed pin must leave nothing installed; the healthy pin must
	// be fully installed.
	if len(ops.rules) != 1 || ops.rules[0].Priority != config.ProbeRulePriorityBase+1 {
		t.Fatalf("rules = %+v, want only WAN/b's rule", ops.rules)
	}
	if len(ops.routes) != 1 || ops.routes[0].Table != config.ProbeTableBase+1 {
		t.Fatalf("routes = %+v, want only WAN/b's route", ops.routes)
	}
}

func TestProbePinApplyRouteAddFailureRollsBackRule(t *testing.T) {
	ops := &fakeProbePinOps{
		links:        map[string]int{"ge-0-0-1": 11, "ge-0-0-2": 12},
		failRouteAdd: map[int]error{config.ProbeTableBase + 1: fmt.Errorf("ENETUNREACH")},
	}
	p := &probePinManager{ops: ops}
	pins := BuildProbePins(twoPinConfig(), nil, nil)

	failed := p.Apply(pins)
	if len(failed) != 1 {
		t.Fatalf("failed = %v, want exactly WAN/b", failed)
	}
	if err, ok := failed["WAN/b"]; !ok || err == nil {
		t.Fatalf("WAN/b missing from failed map: %v", failed)
	}
	// Partial install must not persist: WAN/b's fwmark rule was added
	// before RouteAdd failed and must be rolled back, leaving only
	// WAN/a's rule+route.
	if len(ops.rules) != 1 || ops.rules[0].Priority != config.ProbeRulePriorityBase {
		t.Fatalf("rules = %+v, want only WAN/a's rule (WAN/b rolled back)", ops.rules)
	}
	if ops.ruleDelCalls == 0 {
		t.Fatal("RuleDel was never called for the rollback")
	}
	if len(ops.routes) != 1 || ops.routes[0].Table != config.ProbeTableBase {
		t.Fatalf("routes = %+v, want only WAN/a's route", ops.routes)
	}
}

func TestProbePinApplyMissingLinkReported(t *testing.T) {
	// Only WAN/a's egress link exists (boot ordering / RETH churn).
	ops := &fakeProbePinOps{links: map[string]int{"ge-0-0-1": 11}}
	p := &probePinManager{ops: ops}
	pins := BuildProbePins(twoPinConfig(), nil, nil)

	failed := p.Apply(pins)
	if len(failed) != 1 {
		t.Fatalf("failed = %v, want exactly WAN/b", failed)
	}
	if _, ok := failed["WAN/b"]; !ok {
		t.Fatalf("WAN/b missing from failed map: %v", failed)
	}
	if len(ops.rules) != 1 || len(ops.routes) != 1 {
		t.Fatalf("healthy pin not fully installed: rules=%+v routes=%+v", ops.rules, ops.routes)
	}
}

func TestProbePinApplyInvalidAddressReported(t *testing.T) {
	cfg := &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
			"bad": {Name: "bad", Target: "not-an-ip", NextHop: "10.0.0.1", DestinationInterface: "ge-0/0/1"},
		}},
	}}
	ops := &fakeProbePinOps{links: map[string]int{"ge-0-0-1": 11}}
	p := &probePinManager{ops: ops}

	failed := p.Apply(BuildProbePins(cfg, nil, nil))
	if len(failed) != 1 {
		t.Fatalf("failed = %v, want exactly WAN/bad", failed)
	}
	if _, ok := failed["WAN/bad"]; !ok {
		t.Fatalf("WAN/bad missing from failed map: %v", failed)
	}
	if len(ops.rules) != 0 || len(ops.routes) != 0 {
		t.Fatalf("nothing should be installed: rules=%+v routes=%+v", ops.rules, ops.routes)
	}
}

func TestProbePinApplyRecoveryClearsFailure(t *testing.T) {
	// First apply fails (missing link); after the link appears, a
	// re-apply returns no failures and fully installs the pin.
	ops := &fakeProbePinOps{links: map[string]int{"ge-0-0-1": 11}}
	p := &probePinManager{ops: ops}
	pins := BuildProbePins(twoPinConfig(), nil, nil)

	if failed := p.Apply(pins); len(failed) != 1 {
		t.Fatalf("first apply: failed = %v, want 1", failed)
	}
	ops.links["ge-0-0-2"] = 12
	if failed := p.Apply(pins); len(failed) != 0 {
		t.Fatalf("re-apply after link appeared: failed = %v, want none", failed)
	}
	if len(ops.rules) != 2 || len(ops.routes) != 2 {
		t.Fatalf("both pins must be installed: rules=%+v routes=%+v", ops.rules, ops.routes)
	}
}

func TestProbePinApplyRollbackFailureStillReportsFailed(t *testing.T) {
	// RouteAdd fails AND the rollback RuleDel fails: the pin must still
	// be reported failed (the probe holds — safe direction); the stale
	// rule is logged and left for the next band clear() to sweep.
	ops := &fakeProbePinOps{
		links:        map[string]int{"ge-0-0-1": 11, "ge-0-0-2": 12},
		failRouteAdd: map[int]error{config.ProbeTableBase + 1: fmt.Errorf("ENETUNREACH")},
		failRuleDel:  map[int]error{config.ProbeRulePriorityBase + 1: fmt.Errorf("EBUSY")},
	}
	p := &probePinManager{ops: ops}
	pins := BuildProbePins(twoPinConfig(), nil, nil)

	failed := p.Apply(pins)
	if _, ok := failed["WAN/b"]; !ok || len(failed) != 1 {
		t.Fatalf("failed = %v, want exactly WAN/b despite rollback failure", failed)
	}
	// The stale rule remains (rollback failed) — documented best-effort;
	// the next Apply's clear() sweeps the whole band.
	if len(ops.rules) != 2 {
		t.Fatalf("rules = %+v, want WAN/a's rule plus WAN/b's stale rule", ops.rules)
	}
	ops.failRuleDel = nil
	ops.failRouteAdd = nil
	if failed := p.Apply(pins); len(failed) != 0 {
		t.Fatalf("re-apply after recovery: failed = %v, want none (clear sweeps stale rule)", failed)
	}
	if len(ops.rules) != 2 || len(ops.routes) != 2 {
		t.Fatalf("re-apply must converge to exactly 2 rules + 2 routes: %+v / %+v", ops.rules, ops.routes)
	}
}

// RuleAddDSCP satisfies ruleOps. These domains (probe pins / rib-group leaks /
// reconcile) never emit a DSCP selector, so a call here means a rule was routed
// down the wrong path — fail loudly rather than silently accepting it.
func (f *fakeProbePinOps) RuleAddDSCP(*netlink.Rule, uint8) error {
	return fmt.Errorf("unexpected RuleAddDSCP: this domain emits no DSCP selectors")
}
