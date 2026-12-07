package config

import (
	"testing"
)

// #19447: a `firewall family any filter` dual-compiles into both FiltersInet
// and FiltersInet6 (via cloneFirewallFilter16001). Both arms must retain
// OriginFamily="any" so downstream policer compilers bind both arms to one
// shared bucket (1x aggregate CIR/burst) instead of two per-family buckets.
// Separately authored `family inet` and `family inet6` filters of the same
// name must keep OriginFamily="" and distinct per-family policer scopes.
func TestFirewallFilterFamilyAnyPreservesOriginFamily19447(t *testing.T) {
	tree := parseHierText(t, `
firewall {
    policer p1 {
        if-exceeding {
            bandwidth-limit 1m;
            burst-size-limit 15k;
        }
        then {
            discard;
        }
    }
    family any {
        filter shared-any {
            term meter {
                then {
                    policer p1;
                    accept;
                }
            }
        }
    }
    family inet {
        filter split-dual {
            term meter {
                then {
                    policer p1;
                    accept;
                }
            }
        }
    }
    family inet6 {
        filter split-dual {
            term meter {
                then {
                    policer p1;
                    accept;
                }
            }
        }
    }
}
`)
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	anyV4 := cfg.Firewall.FiltersInet["shared-any"]
	anyV6 := cfg.Firewall.FiltersInet6["shared-any"]
	if anyV4 == nil || anyV6 == nil {
		t.Fatalf("expected shared-any in both pools, got inet=%v inet6=%v", anyV4, anyV6)
	}
	if anyV4 == anyV6 {
		t.Fatal("expected distinct cloned FirewallFilter objects for inet and inet6 arms (#16001)")
	}
	if anyV4.OriginFamily != "any" || anyV6.OriginFamily != "any" {
		t.Fatalf("family any OriginFamily = (%q, %q), want (\"any\", \"any\")", anyV4.OriginFamily, anyV6.OriginFamily)
	}
	if got := anyV4.PolicerScopeFamily("inet"); got != "any" {
		t.Fatalf("family any inet PolicerScopeFamily = %q, want \"any\"", got)
	}
	if got := anyV6.PolicerScopeFamily("inet6"); got != "any" {
		t.Fatalf("family any inet6 PolicerScopeFamily = %q, want \"any\"", got)
	}

	splitV4 := cfg.Firewall.FiltersInet["split-dual"]
	splitV6 := cfg.Firewall.FiltersInet6["split-dual"]
	if splitV4 == nil || splitV6 == nil {
		t.Fatalf("expected split-dual in both pools, got inet=%v inet6=%v", splitV4, splitV6)
	}
	if splitV4.OriginFamily != "" || splitV6.OriginFamily != "" {
		t.Fatalf("separate inet/inet6 OriginFamily = (%q, %q), want (\"\", \"\")", splitV4.OriginFamily, splitV6.OriginFamily)
	}
	if got := splitV4.PolicerScopeFamily("inet"); got != "inet" {
		t.Fatalf("separate inet PolicerScopeFamily = %q, want \"inet\"", got)
	}
	if got := splitV6.PolicerScopeFamily("inet6"); got != "inet6" {
		t.Fatalf("separate inet6 PolicerScopeFamily = %q, want \"inet6\"", got)
	}
}

// #19447: flat-set `set firewall family any filter ...` must also preserve
// OriginFamily="any" on both compiled arms.
func TestFirewallFilterFamilyAnyFlatSetPreservesOriginFamily19447(t *testing.T) {
	tree := &ConfigTree{}
	for _, cmd := range []string{
		"set firewall policer p1 if-exceeding bandwidth-limit 1m",
		"set firewall policer p1 if-exceeding burst-size-limit 15k",
		"set firewall policer p1 then discard",
		"set firewall family any filter flat-any term t1 then policer p1",
		"set firewall family any filter flat-any term t1 then accept",
	} {
		path, err := ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	v4 := cfg.Firewall.FiltersInet["flat-any"]
	v6 := cfg.Firewall.FiltersInet6["flat-any"]
	if v4 == nil || v6 == nil {
		t.Fatalf("expected flat-any in both pools, got inet=%v inet6=%v", v4, v6)
	}
	if v4.OriginFamily != "any" || v6.OriginFamily != "any" {
		t.Fatalf("flat-set family any OriginFamily = (%q, %q), want (\"any\", \"any\")", v4.OriginFamily, v6.OriginFamily)
	}
}

// #19447 + #15997: on a tolerant load, a `family inet` filter and a `family any`
// filter with identical text that both reference a policer have DIFFERENT
// effective policing semantics (per-family vs shared dual-stack bucket), so
// the collision must remain quarantined rather than pruned as identical.
func TestFirewallFilterFamilyAnyVsInetPolicerCollisionNotPruned19447(t *testing.T) {
	tree := parseHierText(t, `
firewall {
    policer p1 {
        if-exceeding {
            bandwidth-limit 1m;
            burst-size-limit 15k;
        }
        then {
            discard;
        }
    }
    family inet {
        filter clash {
            term t1 {
                then {
                    policer p1;
                    accept;
                }
            }
        }
    }
    family any {
        filter clash {
            term t1 {
                then {
                    policer p1;
                    accept;
                }
            }
        }
    }
}
`)
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	if _, ok := cfg.Firewall.CollidingNames["clash"]; !ok {
		t.Fatalf("policer-carrying inet vs any collision must remain quarantined, got CollidingNames=%v", cfg.Firewall.CollidingNames)
	}
	if _, ok := cfg.Firewall.FiltersInet["clash"]; ok {
		t.Fatal("quarantined clash must be omitted from FiltersInet")
	}
	if _, ok := cfg.Firewall.FiltersInet6["clash"]; ok {
		t.Fatal("quarantined clash must be omitted from FiltersInet6")
	}
}

// #19447 + #11321: lenient member-FBF suppression of a dual-stack `family any`
// filter on a VRF-member unit must assign BOTH inet and inet6 arms the exact
// same synthetic `__xpf_11589_suppressed_N` clone name (with distinct per-pool
// FirewallFilter copies preserving OriginFamily="any") so Rust and eBPF keep
// one shared policer bucket instead of minting two per-family buckets.
// Separately authored `family inet` and `family inet6` filters of the same
// name must still receive distinct clone names.
func TestMemberFBFSuppressionFamilyAnySharesCloneName19447(t *testing.T) {
	tree := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                filter {
                    input shared-fbf;
                }
                address 10.0.0.1/24;
            }
            family inet6 {
                filter {
                    input shared-fbf;
                }
                address 2001:db8::1/64;
            }
        }
    }
    ge-0/0/1 {
        unit 0 {
            family inet {
                filter {
                    input split-fbf;
                }
                address 10.0.1.1/24;
            }
            family inet6 {
                filter {
                    input split-fbf;
                }
                address 2001:db8:1::1/64;
            }
        }
    }
}
routing-instances {
    vrf-a {
        instance-type virtual-router;
        interface ge-0/0/0.0;
        interface ge-0/0/1.0;
    }
    alt-table {
        instance-type forwarding;
    }
}
firewall {
    policer p1 {
        if-exceeding {
            bandwidth-limit 1m;
            burst-size-limit 15k;
        }
        then {
            discard;
        }
    }
    family any {
        filter shared-fbf {
            term steer {
                then {
                    policer p1;
                    routing-instance alt-table;
                }
            }
        }
    }
    family inet {
        filter split-fbf {
            term steer {
                then {
                    policer p1;
                    routing-instance alt-table;
                }
            }
        }
    }
    family inet6 {
        filter split-fbf {
            term steer {
                then {
                    policer p1;
                    routing-instance alt-table;
                }
            }
        }
    }
}
`)
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}

	u0 := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
	if u0.FilterInputV4 == "" || u0.FilterInputV4 == "shared-fbf" {
		t.Fatalf("expected suppressed clone on ge-0/0/0.0 inet, got %q", u0.FilterInputV4)
	}
	if u0.FilterInputV4 != u0.FilterInputV6 {
		t.Fatalf("family-any #11321 suppressed clone names diverged: inet=%q inet6=%q (must match so policer stays shared)",
			u0.FilterInputV4, u0.FilterInputV6)
	}
	cloneName := u0.FilterInputV4
	cloneV4 := cfg.Firewall.FiltersInet[cloneName]
	cloneV6 := cfg.Firewall.FiltersInet6[cloneName]
	if cloneV4 == nil || cloneV6 == nil {
		t.Fatalf("missing family-any clone %q in pools: inet=%v inet6=%v", cloneName, cloneV4, cloneV6)
	}
	if cloneV4 == cloneV6 {
		t.Fatal("family-any #11321 clones must remain distinct per-pool FirewallFilter structs (#16001)")
	}
	if cloneV4.OriginFamily != "any" || cloneV6.OriginFamily != "any" {
		t.Fatalf("family-any clone OriginFamily = (%q, %q), want (\"any\", \"any\")", cloneV4.OriginFamily, cloneV6.OriginFamily)
	}
	if src, _ := cloneV4.SuppressedMemberFBF11321(); src != "shared-fbf" {
		t.Fatalf("inet clone source = %q, want \"shared-fbf\"", src)
	}
	if src, _ := cloneV6.SuppressedMemberFBF11321(); src != "shared-fbf" {
		t.Fatalf("inet6 clone source = %q, want \"shared-fbf\"", src)
	}

	// Negative control: separately authored inet / inet6 filters keep distinct clone names.
	u1 := cfg.Interfaces.Interfaces["ge-0/0/1"].Units[0]
	if u1.FilterInputV4 == "" || u1.FilterInputV6 == "" || u1.FilterInputV4 == "split-fbf" || u1.FilterInputV6 == "split-fbf" {
		t.Fatalf("expected suppressed clones on ge-0/0/1.0, got inet=%q inet6=%q", u1.FilterInputV4, u1.FilterInputV6)
	}
	if u1.FilterInputV4 == u1.FilterInputV6 {
		t.Fatalf("separate inet/inet6 #11321 clones unexpectedly shared name %q", u1.FilterInputV4)
	}
}
