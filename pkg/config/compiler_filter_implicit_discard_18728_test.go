package config

import (
	"strings"
	"testing"
)

// #18728: FirewallFilterHasCatchAll decides BOTH the commit warning and the
// runtime implicit final discard (the dataplane snapshot's synthetic term and
// the lo0 kernel drop), so it must count every term that ends evaluation for
// every packet reaching it. The pre-#18728 predicate counted only
// accept/discard/reject; that under-count was harmless for a warning but
// would now ADD a discard after a filter that already terminates everything.

func TestFirewallFilterHasCatchAllRefined18728(t *testing.T) {
	for _, tc := range []struct {
		name  string
		terms []*FirewallFilterTerm
		want  bool
	}{
		{"no terms", nil, false},
		{"all nil terms", []*FirewallFilterTerm{nil, nil}, false},
		{"unconstrained accept", []*FirewallFilterTerm{{Name: "a", Action: FilterActionAccept}}, true},
		{"unconstrained discard", []*FirewallFilterTerm{{Name: "d", Action: FilterActionDiscard}}, true},
		{"unconstrained reject", []*FirewallFilterTerm{{Name: "r", Action: FilterActionReject}}, true},
		// Modifier-only terminates as implicit accept (#14632).
		{"unconstrained count only", []*FirewallFilterTerm{{Name: "c", Count: "all"}}, true},
		{"unconstrained log only", []*FirewallFilterTerm{{Name: "l", Log: true}}, true},
		{"unconstrained forwarding-class only", []*FirewallFilterTerm{{Name: "fc", ForwardingClass: "ef"}}, true},
		// A routing-instance term terminates on the routing decision.
		{"unconstrained routing-instance", []*FirewallFilterTerm{{Name: "ri", RoutingInstance: "blue"}}, true},
		// A terminal action wins over a contradictory next-term bit (#5142).
		{"accept with next term", []*FirewallFilterTerm{{Name: "a", Action: FilterActionAccept, NextTerm: true}}, true},
		// The routing-instance term terminates even with next term (#9140).
		{"routing-instance with next term", []*FirewallFilterTerm{{Name: "ri", RoutingInstance: "blue", NextTerm: true}}, true},
		// Only an authored `then { ...; next term; }` with no action falls through.
		{"count then next term", []*FirewallFilterTerm{{Name: "c", Count: "c", NextTerm: true}}, false},
		{"constrained accept", []*FirewallFilterTerm{{Name: "a", Protocols: []string{"tcp"}, Action: FilterActionAccept}}, false},
		{"constrained count only", []*FirewallFilterTerm{{Name: "c", DestinationPorts: []string{"179"}, Count: "bgp"}}, false},
		{"catch-all after allowlist", []*FirewallFilterTerm{
			{Name: "ssh", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: FilterActionAccept},
			{Name: "default", Action: FilterActionAccept},
		}, true},
		{"fall-through then catch-all", []*FirewallFilterTerm{
			{Name: "mark", Count: "m", NextTerm: true},
			{Name: "default", Action: FilterActionDiscard},
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FirewallFilterHasCatchAll(&FirewallFilter{Name: "f", Terms: tc.terms})
			if got != tc.want {
				t.Fatalf("FirewallFilterHasCatchAll = %v, want %v", got, tc.want)
			}
		})
	}
	if FirewallFilterHasCatchAll(nil) {
		t.Fatal("a nil filter has no catch-all")
	}
}

// The commit warning follows the refined predicate: silent for a
// modifier-only or routing-instance catch-all, and it says what now happens.
func TestFilterNoCatchAllWarningRefinedAndWorded18728(t *testing.T) {
	cfg := compileSetLinesT(t, []string{
		"set system dataplane-type userspace",
		"set firewall family inet filter allow term ssh from protocol tcp",
		"set firewall family inet filter allow term ssh from destination-port 22",
		"set firewall family inet filter allow term ssh then accept",
		"set firewall family inet filter count-all term c then count all",
		"set firewall family inet filter mark-next term m then count m",
		"set firewall family inet filter mark-next term m then next term",
		"set interfaces ge-0-0-0 unit 0 family inet filter input allow",
		"set interfaces ge-0-0-1 unit 0 family inet filter input count-all",
		"set interfaces ge-0-0-2 unit 0 family inet filter input mark-next",
	})
	warnings := ValidateConfig(cfg)
	got := hasNoCatchAllWarn(warnings, "allow")
	if got == "" {
		t.Fatalf("expected the #18728 warning for allowlist %q, got %v", "allow", warnings)
	}
	for _, want := range []string{"unmatched traffic is discarded", "implicit-discard", "then accept", "#18728"} {
		if !strings.Contains(got, want) {
			t.Errorf("warning %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "xpf accepts traffic matching no term") {
		t.Errorf("warning still describes the pre-#18728 implicit accept: %q", got)
	}
	if w := hasNoCatchAllWarn(warnings, "count-all"); w != "" {
		t.Errorf("modifier-only unconstrained term is a catch-all (#14632 implicit accept); unexpected warning %q", w)
	}
	if hasNoCatchAllWarn(warnings, "mark-next") == "" {
		t.Errorf("`then { count; next term; }` falls through and is not a catch-all; expected a warning, got %v", warnings)
	}
}

// The lo0 implicit-discard exemption: "lo" always; the cluster control link
// and fabric only when a chassis cluster names them; never fxp0. Bare em0/fab0
// on a standalone node are not proof of a cluster role (#11068).
func TestLo0ImplicitDiscardExemptNetdevs18728(t *testing.T) {
	ifaces := map[string]*InterfaceConfig{
		"em0":  {Name: "em0", Units: map[int]*InterfaceUnit{0: {Number: 0}}},
		"fab0": {Name: "fab0", FabricMembers: []string{"ge-0/0/0"}},
		"fxp0": {Name: "fxp0", Units: map[int]*InterfaceUnit{0: {Number: 0}}},
	}
	standalone := &Config{}
	standalone.Interfaces.Interfaces = ifaces
	if got := Lo0ImplicitDiscardExemptNetdevs(standalone); len(got) != 1 || got[0] != "lo" {
		t.Fatalf("standalone exempt = %v, want [lo]", got)
	}
	if got := Lo0ImplicitDiscardExemptNetdevs(nil); len(got) != 1 || got[0] != "lo" {
		t.Fatalf("nil config exempt = %v, want [lo]", got)
	}
	cluster := &Config{}
	cluster.Interfaces.Interfaces = ifaces
	cluster.Chassis.Cluster = &ClusterConfig{ControlInterface: "em0"}
	got := Lo0ImplicitDiscardExemptNetdevs(cluster)
	want := []string{"lo", "em0", "fab0", "ge-0-0-0"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("cluster exempt = %v, want %v", got, want)
	}
	for _, n := range got {
		if strings.HasPrefix(n, "fxp0") {
			t.Fatalf("fxp0 must not be exempt from the lo0 implicit discard: %v", got)
		}
	}
}

// The synthetic term's name is reserved: an authored `implicit-discard` term
// is warned about (on any filter, attached or not), once per filter, and an
// ordinary name is not.
func TestImplicitDiscardTermNameReserved18728(t *testing.T) {
	cfg := compileSetLinesT(t, []string{
		"set system dataplane-type userspace",
		"set firewall family inet filter clash term implicit-discard from destination-port 23",
		"set firewall family inet filter clash term implicit-discard then accept",
		"set firewall family inet filter clash term default then accept",
		"set firewall family inet6 filter clash6 term implicit-discard then discard",
		"set firewall family inet filter fine term web from destination-port 443",
		"set firewall family inet filter fine term web then accept",
	})
	var got []string
	for _, w := range ValidateConfig(cfg) {
		if strings.Contains(w, "reserved for the synthetic Junos implicit final discard") {
			got = append(got, w)
		}
	}
	if len(got) != 2 {
		t.Fatalf("want one reserved-name warning per clashing filter (2), got %d: %q", len(got), got)
	}
	for _, want := range []string{`filter "clash" term "implicit-discard"`, `inet6 filter "clash6"`} {
		found := false
		for _, w := range got {
			if strings.Contains(w, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("no warning containing %q in %q", want, got)
		}
	}
	if ImplicitDiscardTermName != "implicit-discard" {
		t.Fatalf("ImplicitDiscardTermName = %q", ImplicitDiscardTermName)
	}
}

// #18728 incident: the required set is resolved from the cluster ROLES, and
// the validator fails closed on an empty name or a missing role netdev. The
// lab-shaped node1 config (control-interface em0, fab1 over ge-7/0/0, plus
// fab0 over ge-0/0/0 for the peer) yields an exemption that satisfies it.
func TestLo0ImplicitDiscardRequiredAndValidate18728(t *testing.T) {
	cfg := &Config{}
	cfg.Chassis.Cluster = &ClusterConfig{ControlInterface: "em0"}
	cfg.Interfaces.Interfaces = map[string]*InterfaceConfig{
		"em0":  {Name: "em0", Units: map[int]*InterfaceUnit{0: {Number: 0}}},
		"fab0": {Name: "fab0", FabricMembers: []string{"ge-0/0/0"}},
		"fab1": {Name: "fab1", FabricMembers: []string{"ge-7/0/0"}},
		"fxp0": {Name: "fxp0", Units: map[int]*InterfaceUnit{0: {Number: 0}}},
	}
	req := Lo0ImplicitDiscardRequiredNetdevs(cfg)
	want := "lo,em0,fab0,fab1,ge-0-0-0,ge-7-0-0"
	if strings.Join(req, ",") != want {
		t.Fatalf("required = %v, want %s", req, want)
	}
	if err := ValidateLo0ImplicitDiscardExempt(Lo0ImplicitDiscardExemptNetdevs(cfg), req); err != nil {
		t.Fatalf("the rendered exemption must satisfy the role requirement: %v", err)
	}
	for _, bad := range [][]string{
		{"lo", "em0", "fab0", "fab1", "ge-0-0-0"},                 // fabric member of node1 missing
		{"lo", "fab0", "fab1", "ge-0-0-0", "ge-7-0-0"},            // control link missing
		{"lo", "em0", "", "fab0", "fab1", "ge-0-0-0", "ge-7-0-0"}, // empty name
	} {
		if err := ValidateLo0ImplicitDiscardExempt(bad, req); err == nil {
			t.Errorf("exemption %q must be refused", bad)
		}
	}
	if got := Lo0ImplicitDiscardRequiredNetdevs(&Config{}); strings.Join(got, ",") != "lo" {
		t.Fatalf("standalone required = %v, want [lo]", got)
	}
}

// TestLo0InputV6WarningOmitsResolvedVRFLocalCaveat18786: #18786 exempts
// locally generated IPv6 VRF traffic via an output-hook mark, so the pre-#18786
// caveat warning that lo0 input-v6 drops VRF-local IPv6 self-traffic is retired
// while the standard no-catch-all warning remains active on all hooks.
func TestLo0InputV6WarningOmitsResolvedVRFLocalCaveat18786(t *testing.T) {
	cfg := compileSetLinesT(t, []string{
		"set system dataplane-type userspace",
		"set firewall family inet filter lo4 term ssh from destination-port 22",
		"set firewall family inet filter lo4 term ssh then accept",
		"set firewall family inet6 filter lo6 term ssh from destination-port 22",
		"set firewall family inet6 filter lo6 term ssh then accept",
		"set firewall family inet6 filter in6 term web from destination-port 443",
		"set firewall family inet6 filter in6 term web then accept",
		"set interfaces lo0 unit 0 family inet filter input lo4",
		"set interfaces lo0 unit 0 family inet6 filter input lo6",
		"set interfaces ge-0-0-0 unit 0 family inet6 filter input in6",
	})
	warnings := ValidateConfig(cfg)
	const retiredCaveat = "also discards IPv6 the firewall sends to its own address inside a VRF"
	for _, name := range []string{"lo4", "lo6", "in6"} {
		w := hasNoCatchAllWarn(warnings, name)
		if w == "" {
			t.Fatalf("no no-catch-all warning for %s: %v", name, warnings)
		}
		if strings.Contains(w, retiredCaveat) {
			t.Errorf("%s warning must not carry the retired IPv6 VRF-local caveat (#18786): %q", name, w)
		}
	}
}

// #18729: HostInboundLifelineSet adds synthetic "<ref>.0" logical aliases even
// for unit refs (e.g. "ge-0/0/10.1000" -> "ge-0/0/10.1000.0" = 16 bytes >
// IFNAMSIZ-1). Lo0ImplicitDiscardExemptNetdevs must strip synthetic
// unit-on-unit ".0" aliases so only real Linux netdevs (<= 15 bytes) reach
// InstallLo0 and `show firewall`.
func TestLo0ImplicitDiscardExemptNetdevsNoPhantomUnit018729(t *testing.T) {
	t.Run("fabric-and-fabric1-and-slash-control", func(t *testing.T) {
		cfg := &Config{}
		cfg.Chassis.Cluster = &ClusterConfig{
			ControlInterface: "ge-0/0/0",
			FabricInterface:  "fab0",
			Fabric1Interface: "fab1",
		}
		cfg.Interfaces.Interfaces = map[string]*InterfaceConfig{
			"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*InterfaceUnit{0: {Number: 0}}},
			"fab0":     {Name: "fab0"},
			"fab1":     {Name: "fab1"},
		}
		got := Lo0ImplicitDiscardExemptNetdevs(cfg)
		want := []string{"lo", "fab0", "fab1", "ge-0-0-0"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("exempt = %v, want %v", got, want)
		}
		if err := ValidateLo0ImplicitDiscardExempt(got, Lo0ImplicitDiscardRequiredNetdevs(cfg)); err != nil {
			t.Fatalf("ValidateLo0ImplicitDiscardExempt: %v", err)
		}
	})

	t.Run("14-byte-vlan-unit-control-no-phantom-dot0", func(t *testing.T) {
		for _, declared := range []bool{true, false} {
			cfg := &Config{}
			cfg.Chassis.Cluster = &ClusterConfig{
				ControlInterface: "ge-0/0/10.1000",
				FabricInterface:  "fab0",
			}
			if declared {
				cfg.Interfaces.Interfaces = map[string]*InterfaceConfig{
					"ge-0/0/10": {Name: "ge-0/0/10", Units: map[int]*InterfaceUnit{
						1000: {Number: 1000, VlanID: 1000},
					}},
					"fab0": {Name: "fab0"},
				}
			}
			got := Lo0ImplicitDiscardExemptNetdevs(cfg)
			want := []string{"lo", "fab0", "ge-0-0-10.1000"}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("declared=%v exempt = %v, want %v (no phantom .0 alias)", declared, got, want)
			}
			for _, dev := range got {
				if len(dev) > 15 {
					t.Errorf("declared=%v netdev %q exceeds IFNAMSIZ-1 (len=%d)", declared, dev, len(dev))
				}
			}
			if err := ValidateLo0ImplicitDiscardExempt(got, Lo0ImplicitDiscardRequiredNetdevs(cfg)); err != nil {
				t.Fatalf("declared=%v ValidateLo0ImplicitDiscardExempt: %v", declared, err)
			}
		}
	})

	t.Run("unit0-spelled-control-no-phantom-dot0", func(t *testing.T) {
		cfg := &Config{}
		cfg.Chassis.Cluster = &ClusterConfig{ControlInterface: "em0.0"}
		cfg.Interfaces.Interfaces = map[string]*InterfaceConfig{
			"em0": {Name: "em0", Units: map[int]*InterfaceUnit{0: {Number: 0}}},
		}
		got := Lo0ImplicitDiscardExemptNetdevs(cfg)
		want := []string{"lo", "em0"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("exempt = %v, want %v", got, want)
		}
	})
}
