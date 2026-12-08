package frr

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// extractInterfaceBlock19365 returns the rendered `interface <name>` stanza
// containing marker (or the first block for name when marker is empty).
func extractInterfaceBlock19365(rendered, name, marker string) string {
	header := "interface " + name + "\n"
	rest := rendered
	for {
		idx := strings.Index(rest, header)
		if idx < 0 {
			return ""
		}
		block := rest[idx:]
		end := strings.Index(block, "\nexit\n")
		if end >= 0 {
			block = block[:end+len("\nexit\n")]
		}
		if marker == "" || strings.Contains(block, marker) {
			return block
		}
		rest = rest[idx+len(header):]
	}
}

// TestOSPFv3PointToPointUnitFallbackAndExplicitOverride19365 pins #19365
// OSPFv3 network-type rendering across unit-level fallback, explicit
// interface-type override (broadcast/p2p/p2mp), VRF scope, tolerant invalid
// omission, and disable suppression.
func TestOSPFv3PointToPointUnitFallbackAndExplicitOverride19365(t *testing.T) {
	fc := &FullConfig{
		InterfacePointToPoint: map[string]bool{
			"ge-0-0-0":    true, // unit p2p -> fallback ipv6 ospf6 network point-to-point
			"ge-0-0-1":    true, // unit p2p + explicit broadcast -> explicit wins
			"ge-0-0-5.50": true, // VRF unit p2p -> fallback in VRF
			"ge-0-0-6.60": true, // VRF unit p2p + explicit broadcast -> explicit wins
		},
		OSPFv3: &config.OSPFv3Config{
			RouterID: "10.0.0.1",
			Areas: []*config.OSPFv3Area{{
				ID: "0.0.0.0",
				Interfaces: []*config.OSPFv3Interface{
					{Name: "ge-0-0-0"},
					{Name: "ge-0-0-1", NetworkType: "broadcast"},
					{Name: "ge-0-0-2", NetworkType: "p2p"},
					{Name: "ge-0-0-3", NetworkType: "p2mp"},
					{Name: "ge-0-0-4", NetworkType: "non-broadcast"}, // invalid for ospf6d
					{Name: "ge-0-0-7"},                               // neither unit p2p nor explicit
					{Name: "ge-0-0-8", Disable: true, NetworkType: "point-to-point"},
				},
			}},
		},
		Instances: []InstanceConfig{{
			Name: "BLUE", VRFName: "vrf-BLUE", TableID: 101,
			OSPFv3: &config.OSPFv3Config{
				RouterID: "10.0.0.2",
				Areas: []*config.OSPFv3Area{{
					ID: "0.0.0.1",
					Interfaces: []*config.OSPFv3Interface{
						{Name: "ge-0-0-5.50"},
						{Name: "ge-0-0-6.60", NetworkType: "broadcast"},
					},
				}},
			},
		}},
	}

	rendered := New().buildManagedSection(fc)

	blk0 := extractInterfaceBlock19365(rendered, "ge-0-0-0", "ipv6 ospf6 area")
	if !strings.Contains(blk0, " ipv6 ospf6 network point-to-point\n") {
		t.Errorf("ge-0-0-0 unit p2p fallback missing ipv6 ospf6 network point-to-point:\n%s", blk0)
	}

	blk1 := extractInterfaceBlock19365(rendered, "ge-0-0-1", "ipv6 ospf6 area")
	if !strings.Contains(blk1, " ipv6 ospf6 network broadcast\n") {
		t.Errorf("ge-0-0-1 explicit broadcast missing:\n%s", blk1)
	}
	if strings.Contains(blk1, "ipv6 ospf6 network point-to-point") {
		t.Errorf("ge-0-0-1 explicit broadcast must override unit p2p:\n%s", blk1)
	}

	blk2 := extractInterfaceBlock19365(rendered, "ge-0-0-2", "ipv6 ospf6 area")
	if !strings.Contains(blk2, " ipv6 ospf6 network point-to-point\n") {
		t.Errorf("ge-0-0-2 explicit p2p alias must render canonical point-to-point:\n%s", blk2)
	}

	blk3 := extractInterfaceBlock19365(rendered, "ge-0-0-3", "ipv6 ospf6 area")
	if !strings.Contains(blk3, " ipv6 ospf6 network point-to-multipoint\n") {
		t.Errorf("ge-0-0-3 explicit p2mp alias must render canonical point-to-multipoint:\n%s", blk3)
	}

	blk4 := extractInterfaceBlock19365(rendered, "ge-0-0-4", "ipv6 ospf6 area")
	if strings.Contains(blk4, "ipv6 ospf6 network") {
		t.Errorf("ge-0-0-4 invalid ospf6d network type must be omitted:\n%s", blk4)
	}

	blk5 := extractInterfaceBlock19365(rendered, "ge-0-0-5.50", "ipv6 ospf6 area")
	if !strings.Contains(blk5, " ipv6 ospf6 network point-to-point\n") {
		t.Errorf("VRF ge-0-0-5.50 unit p2p fallback missing:\n%s", blk5)
	}

	blk6 := extractInterfaceBlock19365(rendered, "ge-0-0-6.60", "ipv6 ospf6 area")
	if !strings.Contains(blk6, " ipv6 ospf6 network broadcast\n") || strings.Contains(blk6, "ipv6 ospf6 network point-to-point") {
		t.Errorf("VRF ge-0-0-6.60 explicit broadcast must override unit p2p:\n%s", blk6)
	}

	blk7 := extractInterfaceBlock19365(rendered, "ge-0-0-7", "ipv6 ospf6 area")
	if strings.Contains(blk7, "ipv6 ospf6 network") {
		t.Errorf("ge-0-0-7 without p2p or explicit type must not emit ipv6 ospf6 network:\n%s", blk7)
	}

	if extractInterfaceBlock19365(rendered, "ge-0-0-8", "ipv6 ospf6") != "" {
		t.Errorf("disabled OSPFv3 interface ge-0-0-8 must emit nothing:\n%s", rendered)
	}

	// Whole-protocol disable suppresses all OSPFv3 network lines.
	disabled := *fc
	disabledV3 := *fc.OSPFv3
	disabledV3.Disable = true
	disabled.OSPFv3 = &disabledV3
	disabled.Instances = nil
	if got := New().buildManagedSection(&disabled); strings.Contains(got, "ipv6 ospf6 network") {
		t.Errorf("disabled OSPFv3 protocol must emit zero ipv6 ospf6 network lines:\n%s", got)
	}
}

// TestISISPointToPointUnitFallbackExplicitAndLoopbackSafety19365 pins #19365
// IS-IS point-to-point rendering across unit-level fallback, explicit
// `protocols isis interface <if> point-to-point`, VRF scope, passive circuits,
// loopback safety (`lo`/`lo0`/`lo0.0`), and disabled/fail-closed suppression.
func TestISISPointToPointUnitFallbackExplicitAndLoopbackSafety19365(t *testing.T) {
	fc := &FullConfig{
		InterfacePointToPoint: map[string]bool{
			"ge-0-0-0":    true, // unit p2p -> isis network point-to-point
			"ge-0-0-4.40": true, // VRF unit p2p -> isis network point-to-point
			"lo":          true, // loopback -> MUST NOT emit isis network point-to-point
			"lo0":         true, // loopback -> MUST NOT emit isis network point-to-point
		},
		ISIS: &config.ISISConfig{
			NET:   "49.0001.0100.0000.0001.00",
			Level: "level-2",
			Interfaces: []*config.ISISInterface{
				{Name: "ge-0-0-0"},
				{Name: "ge-0-0-1", PointToPoint: true},
				{Name: "ge-0-0-2", PointToPoint: true, Passive: true},
				{Name: "ge-0-0-3"},
				{Name: "lo", PointToPoint: true, Passive: true},
				{Name: "lo0", PointToPoint: true, Passive: true},
				{Name: "lo0.5", PointToPoint: true, Passive: true},
				{Name: "ge-0-0-8", Disable: true, PointToPoint: true},
			},
		},
		Instances: []InstanceConfig{{
			Name: "RED", VRFName: "vrf-RED", TableID: 102,
			ISIS: &config.ISISConfig{
				NET:   "49.0001.0100.0000.0002.00",
				Level: "level-1-2",
				Interfaces: []*config.ISISInterface{
					{Name: "ge-0-0-4.40"},
					{Name: "ge-0-0-5.50", PointToPoint: true},
				},
			},
		}},
	}

	rendered := New().buildManagedSection(fc)

	for _, name := range []string{"ge-0-0-0", "ge-0-0-1", "ge-0-0-2", "ge-0-0-4.40", "ge-0-0-5.50"} {
		blk := extractInterfaceBlock19365(rendered, name, "ip router isis")
		if blk == "" {
			t.Fatalf("missing IS-IS block for %s:\n%s", name, rendered)
		}
		if !strings.Contains(blk, " isis network point-to-point\n") {
			t.Errorf("%s missing isis network point-to-point:\n%s", name, blk)
		}
		// #15203 YANG ordering: `ip router isis` MUST precede `isis network point-to-point`.
		if strings.Index(blk, " ip router isis ") > strings.Index(blk, " isis network point-to-point\n") {
			t.Errorf("%s emitted isis network point-to-point before ip router isis:\n%s", name, blk)
		}
	}

	blk2 := extractInterfaceBlock19365(rendered, "ge-0-0-2", "ip router isis")
	if !strings.Contains(blk2, " isis passive\n") {
		t.Errorf("ge-0-0-2 missing isis passive:\n%s", blk2)
	}

	blk3 := extractInterfaceBlock19365(rendered, "ge-0-0-3", "ip router isis")
	if strings.Contains(blk3, "isis network point-to-point") {
		t.Errorf("ge-0-0-3 without p2p must not emit isis network point-to-point:\n%s", blk3)
	}

	// FRR isisd rejects `isis network point-to-point` on loopback interfaces.
	for _, lo := range []string{"lo", "lo0", "lo0.5"} {
		blk := extractInterfaceBlock19365(rendered, lo, "ip router isis")
		if blk == "" {
			t.Fatalf("missing IS-IS block for loopback %s:\n%s", lo, rendered)
		}
		if strings.Contains(blk, "isis network point-to-point") {
			t.Errorf("loopback %s must NOT emit isis network point-to-point (isisd rejects it):\n%s", lo, blk)
		}
	}

	if extractInterfaceBlock19365(rendered, "ge-0-0-8", "ip router isis") != "" {
		t.Errorf("disabled IS-IS interface ge-0-0-8 must emit nothing:\n%s", rendered)
	}

	// Whole-protocol disable suppresses all IS-IS network lines.
	disabled := *fc
	disabledISIS := *fc.ISIS
	disabledISIS.Disable = true
	disabled.ISIS = &disabledISIS
	disabled.Instances = nil
	if got := New().buildManagedSection(&disabled); strings.Contains(got, "isis network point-to-point") {
		t.Errorf("disabled IS-IS protocol must emit zero isis network point-to-point lines:\n%s", got)
	}
}

// TestPointToPointScopedNoInactiveDaemonEmission19365 pins #15203 YANG safety
// and OSPFv2 backward compatibility: unit-level point-to-point on an interface
// not enrolled in OSPFv3 or IS-IS must never emit `ipv6 ospf6` or `isis`
// interface directives, while preserving OSPFv2's `ip ospf network point-to-point`.
func TestPointToPointScopedNoInactiveDaemonEmission19365(t *testing.T) {
	t.Run("no ospf3 or isis configured", func(t *testing.T) {
		fc := &FullConfig{
			InterfacePointToPoint: map[string]bool{"ge-0-0-9": true},
		}
		rendered := New().buildManagedSection(fc)
		if !strings.Contains(rendered, "interface ge-0-0-9\n ip ospf network point-to-point\n") {
			t.Errorf("OSPFv2 interface-settings p2p regressed:\n%s", rendered)
		}
		if strings.Contains(rendered, "ipv6 ospf6") {
			t.Errorf("inactive ospf6d must receive zero ipv6 ospf6 lines:\n%s", rendered)
		}
		if strings.Contains(rendered, "isis ") {
			t.Errorf("inactive isisd must receive zero isis lines:\n%s", rendered)
		}
	})

	t.Run("unenrolled p2p interface beside enrolled ospf3 and isis", func(t *testing.T) {
		fc := &FullConfig{
			InterfacePointToPoint: map[string]bool{
				"ge-0-0-0": true, // enrolled
				"ge-0-0-9": true, // NOT enrolled in ospf3 or isis
			},
			OSPFv3: &config.OSPFv3Config{
				RouterID: "10.0.0.1",
				Areas:    []*config.OSPFv3Area{{ID: "0.0.0.0", Interfaces: []*config.OSPFv3Interface{{Name: "ge-0-0-0"}}}},
			},
			ISIS: &config.ISISConfig{
				NET:        "49.0001.0100.0000.0001.00",
				Level:      "level-2",
				Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
			},
		}
		rendered := New().buildManagedSection(fc)
		if extractInterfaceBlock19365(rendered, "ge-0-0-9", "ipv6 ospf6") != "" {
			t.Errorf("unenrolled ge-0-0-9 must not emit ipv6 ospf6 lines:\n%s", rendered)
		}
		if extractInterfaceBlock19365(rendered, "ge-0-0-9", "isis") != "" {
			t.Errorf("unenrolled ge-0-0-9 must not emit isis lines:\n%s", rendered)
		}
		if extractInterfaceBlock19365(rendered, "ge-0-0-0", "ipv6 ospf6 network point-to-point") == "" {
			t.Errorf("enrolled ge-0-0-0 missing ipv6 ospf6 network point-to-point:\n%s", rendered)
		}
		if extractInterfaceBlock19365(rendered, "ge-0-0-0", "isis network point-to-point") == "" {
			t.Errorf("enrolled ge-0-0-0 missing isis network point-to-point:\n%s", rendered)
		}
	})
}

// TestEndToEndCompileToFRRPointToPoint19365 verifies the full Junos -> compiler
// -> FullConfig (with ResolveKernelIfName) -> FRR render pipeline for OSPFv3
// and IS-IS point-to-point across global and VRF scopes.
func TestEndToEndCompileToFRRPointToPoint19365(t *testing.T) {
	src := `
interfaces {
	ge-0/0/0 {
		unit 0 {
			point-to-point;
			family inet { address 10.0.0.1/30; }
			family inet6 { address 2001:db8:0::1/64; }
			family iso;
		}
	}
	ge-0/0/1 {
		unit 0 {
			point-to-point;
			family inet6 { address 2001:db8:1::1/64; }
		}
	}
	ge-0/0/2 {
		vlan-tagging;
		unit 50 {
			vlan-id 50;
			point-to-point;
			family inet6 { address 2001:db8:50::1/64; }
			family iso;
		}
	}
	ge-0/0/3 {
		unit 0 {
			family inet6 { address 2001:db8:3::1/64; }
			family iso;
		}
	}
}
protocols {
	ospf3 {
		router-id 10.0.0.1;
		area 0.0.0.0 {
			interface ge-0/0/0.0;
			interface ge-0/0/1.0 {
				interface-type broadcast;
			}
			interface ge-0/0/3.0 {
				interface-type p2p;
			}
		}
	}
	isis {
		net 49.0001.0100.0000.0001.00;
		interface ge-0/0/0.0;
		interface ge-0/0/3.0 {
			point-to-point;
		}
	}
}
routing-instances {
	BLUE {
		instance-type virtual-router;
		interface ge-0/0/2.50;
		protocols {
			ospf3 {
				router-id 10.0.0.2;
				area 0.0.0.0 {
					interface ge-0/0/2.50;
				}
			}
			isis {
				net 49.0001.0100.0000.0002.00;
				interface ge-0/0/2.50;
			}
		}
	}
}
`
	tree, perrs := config.NewParser(src).Parse()
	if len(perrs) > 0 {
		t.Fatalf("parse: %v", perrs)
	}
	if err := config.SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate: %v", err)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	ifaceP2P := make(map[string]bool)
	for name, ifc := range cfg.Interfaces.Interfaces {
		for unitNum, unit := range ifc.Units {
			if unit != nil && unit.PointToPoint {
				ifaceP2P[cfg.ResolveKernelIfName(fmt.Sprintf("%s.%d", name, unitNum))] = true
			}
		}
	}
	fc := &FullConfig{
		OSPFv3:                cfg.Protocols.OSPFv3,
		ISIS:                  cfg.Protocols.ISIS,
		InterfacePointToPoint: ifaceP2P,
		IfNameResolver:        cfg.ResolveKernelIfName,
	}
	for _, ri := range cfg.RoutingInstances {
		fc.Instances = append(fc.Instances, InstanceConfig{
			Name:    ri.Name,
			VRFName: "vrf-" + ri.Name,
			TableID: ri.TableID,
			OSPFv3:  ri.OSPFv3,
			ISIS:    ri.ISIS,
		})
	}

	rendered := New().buildManagedSection(fc)
	checks := []struct {
		iface  string
		marker string
		want   string
		forbid string
	}{
		{"ge-0-0-0", "ipv6 ospf6 area", " ipv6 ospf6 network point-to-point\n", ""},
		{"ge-0-0-1", "ipv6 ospf6 area", " ipv6 ospf6 network broadcast\n", "ipv6 ospf6 network point-to-point"},
		{"ge-0-0-3", "ipv6 ospf6 area", " ipv6 ospf6 network point-to-point\n", ""},
		{"ge-0-0-2.50", "ipv6 ospf6 area", " ipv6 ospf6 network point-to-point\n", ""},
		{"ge-0-0-0", "ip router isis", " isis network point-to-point\n", ""},
		{"ge-0-0-3", "ip router isis", " isis network point-to-point\n", ""},
		{"ge-0-0-2.50", "ip router isis", " isis network point-to-point\n", ""},
	}
	for _, tc := range checks {
		blk := extractInterfaceBlock19365(rendered, tc.iface, tc.marker)
		if blk == "" {
			t.Errorf("missing %s block (%s):\n%s", tc.iface, tc.marker, rendered)
			continue
		}
		if !strings.Contains(blk, tc.want) {
			t.Errorf("%s (%s) missing %q:\n%s", tc.iface, tc.marker, tc.want, blk)
		}
		if tc.forbid != "" && strings.Contains(blk, tc.forbid) {
			t.Errorf("%s (%s) must not contain %q:\n%s", tc.iface, tc.marker, tc.forbid, blk)
		}
	}
}
