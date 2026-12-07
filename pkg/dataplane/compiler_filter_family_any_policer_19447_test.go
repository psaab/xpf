package dataplane

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19447: the retired-eBPF filter compiler must allocate ONE shared BPF
// policer slot for both the inet and inet6 arms of a `family any` filter term
// (OriginFamily=="any"), covering both single-rate and three-color policers,
// while keeping separately authored `family inet` and `family inet6` filters
// of the same name on independent slots.
func TestCompileFirewallFiltersFamilyAnySharesPolicerSlot19447(t *testing.T) {
	cfg := &config.Config{}
	cfg.Firewall.Policers = map[string]*config.PolicerConfig{
		"sr": {Name: "sr", BandwidthLimit: 8000, BurstSizeLimit: 1000},
	}
	cfg.Firewall.ThreeColorPolicers = map[string]*config.ThreeColorPolicerConfig{
		"tc": {Name: "tc", CIR: 16000, CBS: 2000, PBS: 4000, ColorBlind: true, ThenAction: "discard"},
	}
	mkTerms := func() []*config.FirewallFilterTerm {
		return []*config.FirewallFilterTerm{
			{Name: "t-sr", Action: config.FilterActionAccept, Policer: "sr"},
			{Name: "t-tc", Action: config.FilterActionAccept, Policer: "tc"},
		}
	}
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"shared-any": {Name: "shared-any", OriginFamily: "any", Terms: mkTerms()},
		"split-same": {Name: "split-same", Terms: []*config.FirewallFilterTerm{
			{Name: "t-sr", Action: config.FilterActionAccept, Policer: "sr"},
		}},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"shared-any": {Name: "shared-any", OriginFamily: "any", Terms: mkTerms()},
		"split-same": {Name: "split-same", Terms: []*config.FirewallFilterTerm{
			{Name: "t-sr", Action: config.FilterActionAccept, Policer: "sr"},
		}},
	}

	dp := &policerRecordingDP{}
	result := &CompileResult{}
	if err := compileFirewallFilters(dp, cfg, result); err != nil {
		t.Fatalf("compileFirewallFilters: %v", err)
	}

	// Expected BPF policer slots:
	// - shared-any/t-sr (shared by inet + inet6 under "any"): 1 slot
	// - shared-any/t-tc (shared by inet + inet6 under "any"): 1 slot
	// - split-same/t-sr (inet): 1 slot
	// - split-same/t-sr (inet6): 1 slot
	// Total = 4 slots (pre-fix allocated 6).
	if len(dp.policers) != 4 {
		t.Fatalf("programmed %d policer slots, want 4 (2 shared family-any + 2 independent split-same): %+v",
			len(dp.policers), dp.policers)
	}

	spanV4Any := result.filterSpans["inet:shared-any"]
	spanV6Any := result.filterSpans["inet6:shared-any"]
	spanV4Split := result.filterSpans["inet:split-same"]
	spanV6Split := result.filterSpans["inet6:split-same"]

	ruleAt := func(idx uint32) FilterRule {
		if int(idx) >= len(dp.rules) {
			t.Fatalf("missing rule at index %d (len=%d)", idx, len(dp.rules))
		}
		return dp.rules[idx]
	}

	v4AnySR := ruleAt(spanV4Any.RuleStart).PolicerID
	v6AnySR := ruleAt(spanV6Any.RuleStart).PolicerID
	if v4AnySR == 0 || v4AnySR != v6AnySR {
		t.Fatalf("family-any single-rate policer IDs = (v4=%d, v6=%d), want non-zero equal", v4AnySR, v6AnySR)
	}

	v4AnyTC := ruleAt(spanV4Any.RuleStart + 1).PolicerID
	v6AnyTC := ruleAt(spanV6Any.RuleStart + 1).PolicerID
	if v4AnyTC == 0 || v4AnyTC != v6AnyTC {
		t.Fatalf("family-any three-color policer IDs = (v4=%d, v6=%d), want non-zero equal", v4AnyTC, v6AnyTC)
	}
	if v4AnySR == v4AnyTC {
		t.Fatalf("distinct family-any terms aliased to one policer ID %d", v4AnySR)
	}

	// Negative control: separately authored inet and inet6 filters of the same
	// name must keep independent policer slots.
	v4Split := ruleAt(spanV4Split.RuleStart).PolicerID
	v6Split := ruleAt(spanV6Split.RuleStart).PolicerID
	if v4Split == 0 || v6Split == 0 || v4Split == v6Split {
		t.Fatalf("separate inet/inet6 policer IDs = (v4=%d, v6=%d), want distinct non-zero", v4Split, v6Split)
	}
}

// #19447 + #11321: a leniently suppressed dual-stack `family any` FBF+policer
// filter on a VRF-member unit compiles into one shared synthetic clone name
// across both pools and MUST allocate ONE shared BPF policer slot for both
// arms of the suppressed clone.
func TestCompileFirewallFiltersMemberFBFSuppressedFamilyAnySharesSlot19447(t *testing.T) {
	p := config.NewParser(`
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
}
routing-instances {
    vrf-a {
        instance-type virtual-router;
        interface ge-0/0/0.0;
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
}
`)
	tree, errs := p.Parse()
	if len(errs) != 0 {
		t.Fatalf("Parse errors: %v", errs)
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	u0 := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
	cloneName := u0.FilterInputV4
	if cloneName == "" || cloneName == "shared-fbf" || cloneName != u0.FilterInputV6 {
		t.Fatalf("expected shared #11321 clone name on both arms, got v4=%q v6=%q", u0.FilterInputV4, u0.FilterInputV6)
	}

	dp := &policerRecordingDP{}
	result := &CompileResult{}
	if err := compileFirewallFilters(dp, cfg, result); err != nil {
		t.Fatalf("compileFirewallFilters: %v", err)
	}
	// Expected slots: 1 for authored shared-any ("any:shared-fbf") + 1 for
	// suppressed dual-stack clone ("any:" + cloneName) = 2 total (not 3 or 4).
	if len(dp.policers) != 2 {
		t.Fatalf("programmed %d policer slots, want 2 (1 authored + 1 shared clone): %+v", len(dp.policers), dp.policers)
	}
	v4CloneRule := dp.rules[result.filterSpans["inet:"+cloneName].RuleStart]
	v6CloneRule := dp.rules[result.filterSpans["inet6:"+cloneName].RuleStart]
	if v4CloneRule.PolicerID == 0 || v4CloneRule.PolicerID != v6CloneRule.PolicerID {
		t.Fatalf("suppressed family-any clone policer IDs = (v4=%d, v6=%d), want equal non-zero",
			v4CloneRule.PolicerID, v6CloneRule.PolicerID)
	}
}
