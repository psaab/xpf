package grpcapi

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

type schedulerCounterGRPCDP struct {
	*dataplane.Manager
	counters map[uint32]dataplane.CounterValue
}

func (d *schedulerCounterGRPCDP) IsLoaded() bool {
	return true
}

func (d *schedulerCounterGRPCDP) ReadPolicyCounters(policyID uint32) (dataplane.CounterValue, error) {
	return d.counters[policyID], nil
}

func newSchedulerCounterGRPCStore(t *testing.T) *configstore.Store {
	t.Helper()

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure() error = %v", err)
	}
	if err := store.LoadOverride(`
schedulers {
    scheduler workhours {
        daily;
    }
}
security {
    policy-stats {
        system-wide enable;
    }
    zones {
        security-zone dmz;
        security-zone trust;
        security-zone untrust;
    }
    policies {
        from-zone trust to-zone dmz {
            policy plain-allow {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
        from-zone trust to-zone untrust {
            policy scheduled-allow {
                match { source-address any; destination-address any; application any; }
                then { permit; count; }
                scheduler-name workhours;
            }
        }
        global {
            policy global-scheduled {
                match { source-address any; destination-address any; application any; }
                then { permit; count; }
                scheduler-name workhours;
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride() error = %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit() error = %v", err)
	}
	return store
}

func scheduledCounterGRPCPolicyID(t *testing.T, store *configstore.Store) uint32 {
	t.Helper()

	cfg := store.ActiveConfig()
	if cfg == nil {
		t.Fatal("ActiveConfig() = nil")
	}
	for setID, zpp := range cfg.Security.Policies {
		for ruleIndex, pol := range zpp.Policies {
			if zpp.FromZone == "trust" && zpp.ToZone == "untrust" && pol.Name == "scheduled-allow" {
				if setID == 0 {
					t.Fatalf("scheduled policy compiled in policy set 0; test needs a nonzero policy set")
				}
				return dpuserspace.PolicyCounterID(uint32(setID), uint32(ruleIndex))
			}
		}
	}
	t.Fatal("scheduled policy not found")
	return 0
}

func TestGetPoliciesExposesScheduledRuleCounters(t *testing.T) {
	store := newSchedulerCounterGRPCStore(t)
	policyID := scheduledCounterGRPCPolicyID(t, store)
	s := &Server{
		store: store,
		dp: &schedulerCounterGRPCDP{
			Manager: dataplane.New(),
			counters: map[uint32]dataplane.CounterValue{
				1:                                 {Packets: 99, Bytes: 9900},
				policyID:                          {Packets: 23, Bytes: 2300},
				dpuserspace.PolicyCounterID(2, 0): {Packets: 31, Bytes: 3100},
			},
		},
	}

	resp, err := s.GetPolicies(context.Background(), &pb.GetPoliciesRequest{})
	if err != nil {
		t.Fatalf("GetPolicies() error = %v", err)
	}
	for _, policy := range resp.GetPolicies() {
		if policy.GetFromZone() != "trust" || policy.GetToZone() != "untrust" {
			continue
		}
		for _, rule := range policy.GetRules() {
			if rule.GetName() != "scheduled-allow" {
				continue
			}
			if !rule.GetCount() {
				t.Fatal("scheduled-allow Count = false, want true")
			}
			if rule.GetHitPackets() != 23 || rule.GetHitBytes() != 2300 {
				t.Fatalf("scheduled-allow counters = %d packets/%d bytes, want 23/2300",
					rule.GetHitPackets(), rule.GetHitBytes())
			}
			return
		}
	}
	t.Fatal("scheduled-allow rule not found in gRPC response")
}

// newPolicyCounterGRPCStoreNoStats builds the same policy fixture as
// newSchedulerCounterGRPCStore but WITHOUT `policy-stats system-wide
// enable`, so the #2118 display gate must suppress the counters.
func newPolicyCounterGRPCStoreNoStats(t *testing.T) *configstore.Store {
	t.Helper()

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure() error = %v", err)
	}
	if err := store.LoadOverride(`
schedulers {
    scheduler workhours {
        daily;
    }
}
security {
    zones {
        security-zone dmz;
        security-zone trust;
        security-zone untrust;
    }
    policies {
        from-zone trust to-zone dmz {
            policy plain-allow {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
        from-zone trust to-zone untrust {
            policy scheduled-allow {
                match { source-address any; destination-address any; application any; }
                then { permit; count; }
                scheduler-name workhours;
            }
        }
        global {
            policy global-scheduled {
                match { source-address any; destination-address any; application any; }
                then { permit; count; }
                scheduler-name workhours;
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride() error = %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit() error = %v", err)
	}
	if cfg := store.ActiveConfig(); cfg == nil || cfg.Security.PolicyStatsEnabled {
		t.Fatal("test precondition: policy-stats must be disabled in this store")
	}
	return store
}

// TestGetPoliciesGatesCountersOnPolicyStats verifies the #2118 display
// gate AND the #3074 per-policy `then count` override on the structured
// gRPC GetPolicies response. With `policy-stats` OFF: a rule WITHOUT
// `then count` (plain-allow) reports 0/0 (the gate), while rules WITH
// `then count` (scheduled-allow, global-scheduled) report their live
// counts — `then count` opts a policy into per-policy counting
// independent of the system-wide knob. Before #3074 `then count` was
// inert and every rule read 0/0 with the knob off.
func TestGetPoliciesGatesCountersOnPolicyStats(t *testing.T) {
	store := newPolicyCounterGRPCStoreNoStats(t)
	policyID := scheduledCounterGRPCPolicyID(t, store)
	s := &Server{
		store: store,
		dp: &schedulerCounterGRPCDP{
			Manager: dataplane.New(),
			counters: map[uint32]dataplane.CounterValue{
				// plain-allow (no then count) occupies slot 0.
				0:                                 {Packets: 99, Bytes: 9900},
				policyID:                          {Packets: 23, Bytes: 2300},
				dpuserspace.PolicyCounterID(2, 0): {Packets: 31, Bytes: 3100},
			},
		},
	}

	resp, err := s.GetPolicies(context.Background(), &pb.GetPoliciesRequest{})
	if err != nil {
		t.Fatalf("GetPolicies() error = %v", err)
	}
	seen := map[string]bool{}
	for _, policy := range resp.GetPolicies() {
		for _, rule := range policy.GetRules() {
			seen[rule.GetName()] = true
			var wantP, wantB uint64
			switch rule.GetName() {
			case "scheduled-allow":
				wantP, wantB = 23, 2300 // #3074: then count exposed
			case "global-scheduled":
				wantP, wantB = 31, 3100 // #3074: then count exposed
			default:
				wantP, wantB = 0, 0 // no then count -> M4/#2118 gate
			}
			if rule.GetHitPackets() != wantP || rule.GetHitBytes() != wantB {
				t.Fatalf("policy %s->%s rule %q: counters = %d/%d, want %d/%d (policy-stats off)",
					policy.GetFromZone(), policy.GetToZone(), rule.GetName(),
					rule.GetHitPackets(), rule.GetHitBytes(), wantP, wantB)
			}
		}
	}
	for _, name := range []string{"plain-allow", "scheduled-allow", "global-scheduled"} {
		if !seen[name] {
			t.Fatalf("policy %q missing from GetPolicies response", name)
		}
	}
}

func TestGetPoliciesExposesGlobalScheduledRuleCounters(t *testing.T) {
	store := newSchedulerCounterGRPCStore(t)
	s := &Server{
		store: store,
		dp: &schedulerCounterGRPCDP{
			Manager: dataplane.New(),
			counters: map[uint32]dataplane.CounterValue{
				dpuserspace.PolicyCounterID(2, 0): {Packets: 31, Bytes: 3100},
			},
		},
	}

	resp, err := s.GetPolicies(context.Background(), &pb.GetPoliciesRequest{})
	if err != nil {
		t.Fatalf("GetPolicies() error = %v", err)
	}
	for _, policy := range resp.GetPolicies() {
		if policy.GetFromZone() != "*" || policy.GetToZone() != "*" {
			continue
		}
		for _, rule := range policy.GetRules() {
			if rule.GetName() != "global-scheduled" {
				continue
			}
			if !rule.GetCount() {
				t.Fatal("global-scheduled Count = false, want true")
			}
			if rule.GetHitPackets() != 31 || rule.GetHitBytes() != 3100 {
				t.Fatalf("global-scheduled counters = %d packets/%d bytes, want 31/3100",
					rule.GetHitPackets(), rule.GetHitBytes())
			}
			return
		}
	}
	t.Fatal("global-scheduled rule not found in gRPC response")
}
