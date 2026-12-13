package config

import "testing"

func TestSourceNATPoolPBAExcludeAndCrossVRF19581(t *testing.T) {
	cmds := []string{
		"set routing-instances vrf-wan instance-type virtual-router",
		"set security nat source pool cgnat address 203.0.113.0/28",
		"set security nat source pool cgnat exclude 203.0.113.0/32",
		"set security nat source pool cgnat exclude 203.0.113.15/32",
		"set security nat source pool cgnat port range 10000 to 19999",
		"set security nat source pool cgnat port block-allocation block-size 64",
		"set security nat source pool cgnat port block-allocation maximum-blocks-per-host 4",
		"set security nat source pool cgnat port block-allocation active-block-timeout 600",
		"set security nat source pool cgnat port block-allocation block-hold-down 90",
		"set security nat source pool cgnat port-overloading-factor 4",
		"set security nat source pool cgnat routing-instance vrf-wan",
	}
	cfg, err := CompileConfig(buildTree(t, cmds))
	if err != nil {
		t.Fatalf("CompileConfigStrict failed: %v", err)
	}
	pool := cfg.Security.NAT.SourcePools["cgnat"]
	if pool == nil {
		t.Fatal("missing source pool cgnat")
	}
	if len(pool.ExcludeAddresses) != 2 ||
		pool.ExcludeAddresses[0] != "203.0.113.0/32" ||
		pool.ExcludeAddresses[1] != "203.0.113.15/32" {
		t.Fatalf("ExcludeAddresses = %#v", pool.ExcludeAddresses)
	}
	if pool.BlockAllocation == nil {
		t.Fatal("BlockAllocation is nil")
	}
	if pool.BlockAllocation.BlockSize != 64 ||
		pool.BlockAllocation.MaximumBlocksPerHost != 4 ||
		pool.BlockAllocation.ActiveBlockTimeout != 600 ||
		pool.BlockAllocation.BlockHoldDown != 90 {
		t.Fatalf("BlockAllocation = %+v", pool.BlockAllocation)
	}
	if pool.PortOverloadingFactor != 4 {
		t.Fatalf("PortOverloadingFactor = %d, want 4", pool.PortOverloadingFactor)
	}
	if pool.RoutingInstance != "vrf-wan" {
		t.Fatalf("RoutingInstance = %q, want vrf-wan", pool.RoutingInstance)
	}

	// Hierarchical block form with defaults (default block-size=64, max=8, hold-down=120).
	hier := `
security {
	nat {
		source {
			pool pba-def {
				address 198.51.100.0/29 exclude 198.51.100.0/32;
				port {
					block-allocation {
						active-block-timeout 300;
					}
				}
			}
		}
	}
}
`
	tree, parseErrs := NewParser(hier).Parse()
	if len(parseErrs) > 0 {
		t.Fatalf("parse hier: %v", parseErrs)
	}
	cfg2, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile hier: %v", err)
	}
	p2 := cfg2.Security.NAT.SourcePools["pba-def"]
	if p2 == nil || p2.BlockAllocation == nil {
		t.Fatalf("missing pba-def BlockAllocation: %+v", p2)
	}
	if p2.BlockAllocation.BlockSize != DefaultPBABlockSize ||
		p2.BlockAllocation.MaximumBlocksPerHost != DefaultPBAMaxBlocksPerHost ||
		p2.BlockAllocation.BlockHoldDown != DefaultPBABlockHoldDown ||
		p2.BlockAllocation.ActiveBlockTimeout != 300 {
		t.Fatalf("unexpected defaults: %+v", p2.BlockAllocation)
	}
	if len(p2.ExcludeAddresses) != 1 || p2.ExcludeAddresses[0] != "198.51.100.0/32" {
		t.Fatalf("inline exclude = %#v", p2.ExcludeAddresses)
	}
}

func TestSourceNATPoolCGNATStrictValidationRejectsInvalid19581(t *testing.T) {
	cases := []struct {
		name string
		cmds []string
	}{
		{
			name: "invalid_exclude_cidr",
			cmds: []string{
				"set security nat source pool p1 address 203.0.113.0/28",
				"set security nat source pool p1 exclude not-an-ip",
			},
		},
		{
			name: "inverted_exclude_range",
			cmds: []string{
				"set security nat source pool p1 address 203.0.113.0/28",
				"set security nat source pool p1 exclude 203.0.113.10 to 203.0.113.2",
			},
		},
		{
			name: "pba_with_deterministic",
			cmds: []string{
				"set security nat source pool p1 address 203.0.113.0/28",
				"set security nat source pool p1 port block-allocation block-size 64",
				"set security nat source pool p1 deterministic-nat host-address 100.64.0.0/24",
			},
		},
		{
			name: "pba_with_no_translation",
			cmds: []string{
				"set security nat source pool p1 address 203.0.113.0/28",
				"set security nat source pool p1 port no-translation",
				"set security nat source pool p1 port block-allocation block-size 64",
			},
		},
		{
			name: "pba_with_persistent_nat",
			cmds: []string{
				"set security nat source pool p1 address 203.0.113.0/28",
				"set security nat source pool p1 port block-allocation block-size 64",
				"set security nat source pool p1 persistent-nat permit any-remote-host",
			},
		},
		{
			name: "pba_block_size_exceeds_range",
			cmds: []string{
				"set security nat source pool p1 address 203.0.113.0/28",
				"set security nat source pool p1 port range 10000 to 10031",
				"set security nat source pool p1 port block-allocation block-size 64",
			},
		},
		{
			name: "invalid_port_overloading_factor",
			cmds: []string{
				"set security nat source pool p1 address 203.0.113.0/28",
				"set security nat source pool p1 port-overloading-factor 99",
			},
		},
		{
			name: "undefined_routing_instance",
			cmds: []string{
				"set security nat source pool p1 address 203.0.113.0/28",
				"set security nat source pool p1 routing-instance nonexistent-vrf",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CompileConfig(buildTree(t, tc.cmds)); err == nil {
				t.Fatalf("expected CompileConfigStrict error for %s, got nil", tc.name)
			}
		})
	}
}
