package config

import (
	"slices"
	"strings"
	"testing"
)

func TestCompileMPLSConfigEndToEnd19577(t *testing.T) {
	sets := []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
		"set interfaces ge-0/0/0 unit 0 family mpls",
		"set routing-instances cust-a instance-type virtual-router",
		"set protocols mpls interface ge-0/0/1.0",
		"set protocols mpls label-switched-path lsp-core to 10.255.0.2",
		"set protocols mpls label-switched-path lsp-core next-hop 10.0.0.2",
		"set protocols mpls label-switched-path lsp-core label 1000",
		"set protocols mpls label-switched-path lsp-core label 2000",
		"set protocols mpls label-switched-path lsp-core ttl-mode uniform",
		"set mpls label-route 100 swap 200",
		"set mpls label-route 100 next-hop 10.0.0.2",
		"set mpls label-route 300 php",
		"set mpls label-route 300 next-hop 10.0.0.2",
		"set mpls label-route 300 payload ipv4",
		"set mpls label-route 400 swap 3",
		"set mpls label-route 400 next-hop 10.0.0.2",
		"set mpls label-route 500 vrf cust-a",
		"set mpls label-route 500 payload ipv4",
		"set routing-options static route 192.0.2.0/24 next-hop 10.0.0.2",
		"set routing-options static route 192.0.2.0/24 label 1000",
		"set routing-options static route 192.0.2.0/24 label 5000",
		// Fused `next-hop <gw> label <n>` tail must not corrupt the gateway IP.
		"set routing-options static route 198.51.100.0/24 next-hop 10.0.0.2 label 2500",
	}

	cfg, err := CompileConfig(flatTreeFromSets(t, sets...))
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}

	if cfg.Interfaces.Interfaces["ge-0/0/0"] == nil ||
		cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0] == nil ||
		!cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0].FamilyMPLS {
		t.Fatalf("expected ge-0/0/0 unit 0 FamilyMPLS=true")
	}

	mpls := cfg.Protocols.MPLS
	if mpls == nil {
		t.Fatalf("expected cfg.Protocols.MPLS != nil")
	}
	wantIfaces := []string{"ge-0/0/0.0", "ge-0/0/1.0"}
	if !slices.Equal(mpls.Interfaces, wantIfaces) {
		t.Fatalf("MPLS.Interfaces = %v, want %v", mpls.Interfaces, wantIfaces)
	}
	if len(mpls.LSPs) != 1 || mpls.LSPs[0].Name != "lsp-core" ||
		!slices.Equal(mpls.LSPs[0].OutLabels, []uint32{1000, 2000}) {
		t.Fatalf("unexpected LSPs: %+v", mpls.LSPs)
	}
	if len(mpls.LabelRoutes) != 4 {
		t.Fatalf("expected 4 label routes, got %d: %+v", len(mpls.LabelRoutes), mpls.LabelRoutes)
	}
	if mpls.LabelRoutes[0].InLabel != 100 || mpls.LabelRoutes[0].Action != "swap" ||
		!slices.Equal(mpls.LabelRoutes[0].OutLabels, []uint32{200}) {
		t.Fatalf("unexpected route[0]: %+v", mpls.LabelRoutes[0])
	}
	if mpls.LabelRoutes[1].InLabel != 300 || mpls.LabelRoutes[1].Action != "php" {
		t.Fatalf("unexpected route[1]: %+v", mpls.LabelRoutes[1])
	}
	if mpls.LabelRoutes[2].InLabel != 400 || mpls.LabelRoutes[2].Action != "php" || len(mpls.LabelRoutes[2].OutLabels) != 0 {
		t.Fatalf("expected swap 3 to normalize to php, got %+v", mpls.LabelRoutes[2])
	}
	if mpls.LabelRoutes[3].InLabel != 500 || mpls.LabelRoutes[3].Action != "vrf-pop" || mpls.LabelRoutes[3].Table != "cust-a" {
		t.Fatalf("unexpected route[3]: %+v", mpls.LabelRoutes[3])
	}

	if len(cfg.RoutingOptions.StaticRoutes) != 2 {
		t.Fatalf("expected 2 static routes, got %d", len(cfg.RoutingOptions.StaticRoutes))
	}
	if !slices.Equal(cfg.RoutingOptions.StaticRoutes[0].Labels, []uint32{1000, 5000}) {
		t.Fatalf("unexpected static route[0] labels: %+v", cfg.RoutingOptions.StaticRoutes[0])
	}
	if len(cfg.RoutingOptions.StaticRoutes[1].NextHops) != 1 ||
		cfg.RoutingOptions.StaticRoutes[1].NextHops[0].Address != "10.0.0.2" ||
		!slices.Equal(cfg.RoutingOptions.StaticRoutes[1].Labels, []uint32{2500}) {
		t.Fatalf("fused static route next-hop/label corrupted: %+v", cfg.RoutingOptions.StaticRoutes[1])
	}
}

func TestCompileMPLSValidationGuards19577(t *testing.T) {
	cases := []struct {
		name string
		sets []string
		want string
	}{
		{
			name: "reserved_local_label",
			sets: []string{"set mpls label-route 3 swap 200", "set mpls label-route 3 next-hop 10.0.0.2"},
			want: "reserved",
		},
		{
			name: "reserved_out_label_router_alert",
			sets: []string{"set mpls label-route 100 swap 1", "set mpls label-route 100 next-hop 10.0.0.2"},
			want: "reserved",
		},
		{
			name: "implicit_null_in_imposition",
			sets: []string{"set routing-options static route 192.0.2.0/24 next-hop 10.0.0.2", "set routing-options static route 192.0.2.0/24 label 3"},
			want: "invalid MPLS imposition label",
		},
		{
			name: "invalid_static_route_label_not_silently_dropped",
			sets: []string{"set routing-options static route 192.0.2.0/24 next-hop 10.0.0.2", "set routing-options static route 192.0.2.0/24 label 9999999"},
			want: "invalid MPLS imposition label",
		},
		{
			name: "swap_without_nexthop_or_interface",
			sets: []string{"set mpls label-route 100 swap 200"},
			want: "at least one next-hop",
		},
		{
			name: "swap_interface_only_without_nexthop_19665",
			sets: []string{
				"set mpls label-route 100 swap 200",
				"set mpls label-route 100 interface ge-0/0/1.0",
			},
			want: "at least one next-hop",
		},
		{
			name: "php_interface_only_without_nexthop_19665",
			sets: []string{
				"set mpls label-route 300 php",
				"set mpls label-route 300 interface ge-0/0/1.0",
			},
			want: "at least one next-hop",
		},
		{
			name: "vrf_pop_undefined_instance",
			sets: []string{"set mpls label-route 500 vrf does-not-exist"},
			want: "not defined",
		},
		{
			name: "weight_count_mismatch",
			sets: []string{
				"set mpls label-route 100 swap 200",
				"set mpls label-route 100 next-hop 10.0.0.2",
				"set mpls label-route 100 weight 10",
				"set mpls label-route 100 weight 20",
			},
			want: "weight count",
		},
		{
			name: "invalid_nexthop_ip",
			sets: []string{
				"set mpls label-route 100 swap 200",
				"set mpls label-route 100 next-hop not-an-ip",
			},
			want: "invalid MPLS next-hop IP",
		},
		{
			name: "implicit_null_mixed_in_multi_label_stack",
			sets: []string{
				"set mpls label-route 100 swap 200",
				"set mpls label-route 100 swap 3",
				"set mpls label-route 100 next-hop 10.0.0.2",
			},
			want: "implicit-null label 3",
		},
		{
			name: "stack_depth_exceeds_max",
			sets: []string{
				"set mpls label-route 100 next-hop 10.0.0.2",
				"set mpls label-route 100 swap [ 101 102 103 104 105 106 107 108 109 110 111 112 113 ]",
			},
			want: "exceeds maximum",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileConfig(flatTreeFromSets(t, tc.sets...))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("case %s: got err=%v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestMPLSLSPDestinationPrefixStrictValidation19668(t *testing.T) {
	validSets := []string{
		"set protocols mpls label-switched-path lsp-v4-host to 10.255.0.2",
		"set protocols mpls label-switched-path lsp-v4-host next-hop 10.0.0.2",
		"set protocols mpls label-switched-path lsp-v4-host label 1001",
		"set protocols mpls label-switched-path lsp-v4-net to 198.51.100.0/24",
		"set protocols mpls label-switched-path lsp-v4-net next-hop 10.0.0.2",
		"set protocols mpls label-switched-path lsp-v4-net label 1002",
		"set protocols mpls label-switched-path lsp-v6-host to 2001:db8::2",
		"set protocols mpls label-switched-path lsp-v6-host next-hop 2001:db8:1::2",
		"set protocols mpls label-switched-path lsp-v6-host label 1003",
		"set protocols mpls label-switched-path lsp-v6-net to 2001:db8:cafe::/64",
		"set protocols mpls label-switched-path lsp-v6-net next-hop 2001:db8:1::2",
		"set protocols mpls label-switched-path lsp-v6-net label 1004",
	}
	tree := flatTreeFromSets(t, validSets...)
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate rejected valid LSP host/prefix destinations: %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig rejected valid LSP host/prefix destinations: %v", err)
	}
	if cfg.Protocols.MPLS == nil || len(cfg.Protocols.MPLS.LSPs) != 4 {
		t.Fatalf("expected 4 compiled LSPs, got %+v", cfg.Protocols.MPLS)
	}

	for _, bad := range []string{"not-an-ip", "198.51.100.0/33", "2001:db8::/129", "fe80::1%eth0"} {
		badTree := flatTreeFromSets(t,
			"set protocols mpls label-switched-path lsp-bad to "+bad,
			"set protocols mpls label-switched-path lsp-bad next-hop 10.0.0.2",
			"set protocols mpls label-switched-path lsp-bad label 1005",
		)
		if err := SchemaValidate(badTree); err == nil {
			t.Fatalf("SchemaValidate unexpectedly accepted invalid LSP destination %q", bad)
		}
		if _, err := CompileConfig(badTree); err == nil {
			t.Fatalf("CompileConfig unexpectedly accepted invalid LSP destination %q", bad)
		}
	}
}
