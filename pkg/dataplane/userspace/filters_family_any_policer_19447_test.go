package userspace

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19447: buildFirewallFilterSnapshots must propagate OriginFamily="any" on
// both the inet and inet6 wire snapshots of a `family any` filter and omit
// origin_family for separately authored `family inet` / `family inet6` filters.
func TestBuildFirewallFilterSnapshotsPropagatesOriginFamily19447(t *testing.T) {
	cfg := &config.Config{}
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"shared-any": {
			Name:         "shared-any",
			OriginFamily: "any",
			Terms: []*config.FirewallFilterTerm{
				{Name: "t1", Action: config.FilterActionAccept, Policer: "p1"},
			},
		},
		"split-same": {
			Name: "split-same",
			Terms: []*config.FirewallFilterTerm{
				{Name: "t1", Action: config.FilterActionAccept, Policer: "p1"},
			},
		},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"shared-any": {
			Name:         "shared-any",
			OriginFamily: "any",
			Terms: []*config.FirewallFilterTerm{
				{Name: "t1", Action: config.FilterActionAccept, Policer: "p1"},
			},
		},
		"split-same": {
			Name: "split-same",
			Terms: []*config.FirewallFilterTerm{
				{Name: "t1", Action: config.FilterActionAccept, Policer: "p1"},
			},
		},
	}

	snaps := BuildFirewallFilterSnapshots(cfg)
	byKey := make(map[string]FirewallFilterSnapshot, len(snaps))
	for _, s := range snaps {
		byKey[s.Family+":"+s.Name] = s
	}

	for _, key := range []string{"inet:shared-any", "inet6:shared-any"} {
		snap, ok := byKey[key]
		if !ok {
			t.Fatalf("missing snapshot %q", key)
		}
		if snap.OriginFamily != "any" {
			t.Fatalf("%s OriginFamily = %q, want \"any\"", key, snap.OriginFamily)
		}
		wire, err := json.Marshal(snap)
		if err != nil {
			t.Fatalf("marshal %s: %v", key, err)
		}
		if !strings.Contains(string(wire), `"origin_family":"any"`) {
			t.Fatalf("%s wire JSON missing origin_family=\"any\": %s", key, wire)
		}
	}

	for _, key := range []string{"inet:split-same", "inet6:split-same"} {
		snap, ok := byKey[key]
		if !ok {
			t.Fatalf("missing snapshot %q", key)
		}
		if snap.OriginFamily != "" {
			t.Fatalf("%s OriginFamily = %q, want \"\"", key, snap.OriginFamily)
		}
		wire, err := json.Marshal(snap)
		if err != nil {
			t.Fatalf("marshal %s: %v", key, err)
		}
		if strings.Contains(string(wire), `"origin_family"`) {
			t.Fatalf("%s wire JSON should omit empty origin_family: %s", key, wire)
		}
	}
}

// #19447: a single Rust-published family-any policer status row (Family="any")
// indexes cleanly under Family="any" and aggregates ONCE without double-counting.
func TestThreeColorPolicerStatusIndexAndAggregateFamilyAny19447(t *testing.T) {
	status := &ProcessStatus{
		ThreeColorPolicerCounters: []ThreeColorPolicerStatus{
			{
				ID:           11,
				Name:         "p1",
				Family:       "any",
				FilterName:   "shared-any",
				TermName:     "meter",
				Mode:         "single-rate",
				ColorBlind:   true,
				GreenPackets: 7,
				GreenBytes:   700,
				RedPackets:   3,
				RedBytes:     300,
				DropPackets:  3,
				DropBytes:    300,
			},
		},
	}

	idx := BuildThreeColorPolicerStatusIndex(status)
	got, ok := idx[ThreeColorPolicerStatusKey{
		Family:     "any",
		FilterName: "shared-any",
		TermName:   "meter",
		Policer:    "p1",
	}]
	if !ok {
		t.Fatalf("missing family=any key in index: %+v", idx)
	}
	if got.GreenPackets != 7 || got.DropPackets != 3 {
		t.Fatalf("unexpected indexed counts: %+v", got)
	}
	if _, leak := idx[ThreeColorPolicerStatusKey{Family: "inet", FilterName: "shared-any", TermName: "meter", Policer: "p1"}]; leak {
		t.Fatalf("unexpected inet key minted for family-any row: %+v", idx)
	}

	agg := AggregateThreeColorPolicerCountersByName(status)
	if len(agg) != 1 {
		t.Fatalf("aggregate rows = %d, want 1: %+v", len(agg), agg)
	}
	if agg[0].GreenPackets != 7 || agg[0].GreenBytes != 700 || agg[0].DropPackets != 3 || agg[0].DropBytes != 300 {
		t.Fatalf("aggregate double-counted or dropped counts: %+v", agg[0])
	}
}

// #19447 + #11321 + #16464 RED-on-revert: a leniently suppressed `family any`
// FBF+policer filter on a VRF-member unit emits ONE shared clone name across
// both inet and inet6 snapshots (both carrying OriginFamily="any"), registers
// that clone under BuildCloneCounterFold16464(cfg)["any"][cloneName]==source,
// and folds the clone's Family="any" policer status row back into the authored
// filter in BuildThreeColorPolicerStatusIndexForConfig. Reverting the
// scopeFamily mirror in BuildCloneCounterFold16464 makes this test go RED.
func TestBuildCloneCounterFoldAndStatusIndexForFamilyAnyMemberFBF19447(t *testing.T) {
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
		t.Fatalf("expected shared family-any clone name on both arms, got v4=%q v6=%q", u0.FilterInputV4, u0.FilterInputV6)
	}

	// Both wire snapshots of the suppressed clone carry the shared clone name
	// and OriginFamily="any" so Rust binds them to one shared runtime.
	snaps := BuildFirewallFilterSnapshots(cfg)
	var cloneV4Snap, cloneV6Snap *FirewallFilterSnapshot
	for i := range snaps {
		if snaps[i].Name != cloneName {
			continue
		}
		if snaps[i].Family == "inet" {
			cloneV4Snap = &snaps[i]
		} else if snaps[i].Family == "inet6" {
			cloneV6Snap = &snaps[i]
		}
	}
	if cloneV4Snap == nil || cloneV6Snap == nil {
		t.Fatalf("missing suppressed clone %q in wire snapshots: v4=%v v6=%v", cloneName, cloneV4Snap, cloneV6Snap)
	}
	if cloneV4Snap.OriginFamily != "any" || cloneV6Snap.OriginFamily != "any" {
		t.Fatalf("suppressed clone wire OriginFamily = (%q, %q), want (\"any\", \"any\")",
			cloneV4Snap.OriginFamily, cloneV6Snap.OriginFamily)
	}

	// BuildCloneCounterFold16464 must map the clone under "any" -> "shared-fbf".
	fold := BuildCloneCounterFold16464(cfg)
	if got := fold["any"][cloneName]; got != "shared-fbf" {
		t.Fatalf("BuildCloneCounterFold16464(cfg)[\"any\"][%q] = %q, want \"shared-fbf\" (fold=%+v)",
			cloneName, got, fold)
	}

	// BuildThreeColorPolicerStatusIndexForConfig must fold the clone's
	// Family="any" policer status row into the authored "shared-fbf" key.
	status := &ProcessStatus{
		ThreeColorPolicerCounters: []ThreeColorPolicerStatus{
			{
				ID:           20,
				Name:         "p1",
				Family:       "any",
				FilterName:   "shared-fbf",
				TermName:     "steer",
				Mode:         "single-rate",
				ColorBlind:   true,
				GreenPackets: 5,
				GreenBytes:   500,
			},
			{
				ID:           21,
				Name:         "p1",
				Family:       "any",
				FilterName:   cloneName,
				TermName:     "steer",
				Mode:         "single-rate",
				ColorBlind:   true,
				GreenPackets: 12,
				GreenBytes:   1200,
				RedPackets:   2,
				RedBytes:     200,
				DropPackets:  2,
				DropBytes:    200,
			},
		},
	}

	idx := BuildThreeColorPolicerStatusIndexForConfig(status, cfg)
	folded, ok := idx[ThreeColorPolicerStatusKey{
		Family:     "any",
		FilterName: "shared-fbf",
		TermName:   "steer",
		Policer:    "p1",
	}]
	if !ok {
		t.Fatalf("missing folded family-any key in index: %+v", idx)
	}
	if folded.GreenPackets != 17 || folded.GreenBytes != 1700 || folded.DropPackets != 2 || folded.DropBytes != 200 {
		t.Fatalf("folded family-any clone counts = %+v, want green=17/1700 drop=2/200", folded)
	}
	if _, leaked := idx[ThreeColorPolicerStatusKey{
		Family:     "any",
		FilterName: cloneName,
		TermName:   "steer",
		Policer:    "p1",
	}]; leaked {
		t.Fatalf("clone name %q leaked unfolded into status index: %+v", cloneName, idx)
	}
}
