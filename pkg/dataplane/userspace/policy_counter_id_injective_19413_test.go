package userspace

import (
	"errors"
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// Test19413_PolicyCounterIDInjectiveAndRoundTrip pins the #19413 counter-handle
// contract: PolicyCounterID must be strictly injective across all valid
// (policySetID, sliceIndex) coordinates up to MaxTotalPolicyRuleExpansion
// (65536, indices 0..65535) and MaxPolicySets (4096, plus global set), never
// collide with DefaultPolicySentinelID (0xFFFFFFFF), and round-trip identically
// through DecodePolicyCounterID.
//
// Fail-on-revert: restoring policySetID*256+sliceIndex collides
// PolicyCounterID(0, 256) == PolicyCounterID(1, 0) -> RED.
func Test19413_PolicyCounterIDInjectiveAndRoundTrip(t *testing.T) {
	sets := []uint32{0, 1, 2, 3, 255, 256, dataplane.MaxPolicySets - 1, dataplane.MaxPolicySets, policyCounterMaxSetID - 1}
	indices := []uint32{0, 1, 255, 256, 257, 511, 512, 1024, 32768, PolicyCounterRuleStride - 2, PolicyCounterRuleStride - 1}

	seen := make(map[uint32][2]uint32, len(sets)*len(indices))
	for _, s := range sets {
		for _, idx := range indices {
			id := PolicyCounterID(s, idx)
			if id == dataplane.DefaultPolicySentinelID {
				t.Fatalf("PolicyCounterID(%d, %d) collided with DefaultPolicySentinelID (0x%x)", s, idx, id)
			}
			if id == invalidPolicyCounterID {
				t.Fatalf("PolicyCounterID(%d, %d) collided with invalidPolicyCounterID (0x%x)", s, idx, id)
			}
			if prev, dup := seen[id]; dup {
				t.Fatalf("PolicyCounterID collision: (%d, %d) and (%d, %d) both encoded to 0x%x",
					prev[0], prev[1], s, idx, id)
			}
			seen[id] = [2]uint32{s, idx}

			gotSet, gotIdx, ok := DecodePolicyCounterID(id)
			if !ok || gotSet != s || gotIdx != idx {
				t.Fatalf("DecodePolicyCounterID(PolicyCounterID(%d, %d)=0x%x) = (%d, %d, %v), want (%d, %d, true)",
					s, idx, id, gotSet, gotIdx, ok, s, idx)
			}
		}
	}

	// Exhaustive single-set sweep up to MaxTotalPolicyRuleExpansion-1 (65535)
	// against set 1 index 0: zero collision across the entire 16-bit slice range.
	set1Zero := PolicyCounterID(1, 0)
	for idx := uint32(0); idx < MaxTotalPolicyRuleExpansion; idx++ {
		id := PolicyCounterID(0, idx)
		if id == set1Zero {
			t.Fatalf("PolicyCounterID(0, %d) == PolicyCounterID(1, 0) == 0x%x", idx, id)
		}
		gotSet, gotIdx, ok := DecodePolicyCounterID(id)
		if !ok || gotSet != 0 || gotIdx != idx {
			t.Fatalf("round-trip failed at (0, %d): got (%d, %d, %v)", idx, gotSet, gotIdx, ok)
		}
	}

	// Reserved / out-of-range handles never decode as valid policy coordinates
	// and never alias DefaultPolicySentinelID.
	if _, _, ok := DecodePolicyCounterID(dataplane.DefaultPolicySentinelID); ok {
		t.Fatal("DecodePolicyCounterID(DefaultPolicySentinelID) returned ok=true, want false")
	}
	for _, tc := range []struct {
		name string
		set  uint32
		idx  uint32
	}{
		{"sliceIndex==65536", 0, PolicyCounterRuleStride},
		{"sliceIndex>65536", 2, PolicyCounterRuleStride + 7},
		{"policySetID==0xFFFF", policyCounterMaxSetID, 0},
		{"both out of range", 0xFFFFFFFF, 0xFFFFFFFF},
	} {
		id := PolicyCounterID(tc.set, tc.idx)
		if id != invalidPolicyCounterID {
			t.Fatalf("%s: PolicyCounterID(%d, %d) = 0x%x, want invalidPolicyCounterID (0x%x)",
				tc.name, tc.set, tc.idx, id, invalidPolicyCounterID)
		}
		if id == dataplane.DefaultPolicySentinelID {
			t.Fatalf("%s: out-of-range handle collided with DefaultPolicySentinelID", tc.name)
		}
		if _, _, ok := DecodePolicyCounterID(id); ok {
			t.Fatalf("%s: DecodePolicyCounterID(0x%x) returned ok=true, want false", tc.name, id)
		}
	}
}

// buildAbove256PolicyFixture constructs the exact Test16560_PerSetCapRemoved
// topology (257 rules in lan->wan set 0, 1 rule in dmz->wan set 1, 257 rules in
// global set 2) plus helper-published counters for every rule (mirroring
// userspace-dp counter_snapshots, which publishes every rule including 0-hit
// rules) with distinct non-zero counts at the colliding >256 boundaries.
func buildAbove256PolicyFixture() (*config.Config, []PolicyRuleCounterStatus) {
	first := make([]*config.Policy, 0, 257)
	counters := make([]PolicyRuleCounterStatus, 0, 257+1+257+1)
	for i := 0; i < 257; i++ {
		name := fmt.Sprintf("rule-%d", i)
		first = append(first, &config.Policy{
			Name:   name,
			Match:  config.PolicyMatch{Applications: []string{"junos-ssh"}},
			Action: config.PolicyPermit,
		})
		pkts := uint64(i + 1)
		if i == 256 {
			pkts = 256001
		}
		counters = append(counters, PolicyRuleCounterStatus{
			RuleID:  stablePolicyRuleID("lan", "wan", name),
			Packets: pkts,
			Bytes:   pkts * 10,
		})
	}
	nextRule := &config.Policy{
		Name:   "next-set-rule",
		Match:  config.PolicyMatch{Applications: []string{"junos-ssh"}},
		Action: config.PolicyPermit,
	}
	counters = append(counters, PolicyRuleCounterStatus{
		RuleID:  stablePolicyRuleID("dmz", "wan", "next-set-rule"),
		Packets: 100001,
		Bytes:   1000010,
	})

	globals := make([]*config.Policy, 0, 257)
	for i := 0; i < 257; i++ {
		name := fmt.Sprintf("g%d", i)
		globals = append(globals, &config.Policy{
			Name:   name,
			Match:  config.PolicyMatch{Applications: []string{"junos-ssh"}},
			Action: config.PolicyPermit,
		})
		pkts := uint64(200000 + i + 1)
		if i == 256 {
			pkts = 225601
		}
		counters = append(counters, PolicyRuleCounterStatus{
			RuleID:  stablePolicyRuleID("junos-global", "junos-global", name),
			Packets: pkts,
			Bytes:   pkts * 10,
		})
	}
	counters = append(counters, PolicyRuleCounterStatus{
		RuleID:  dataplane.DefaultPolicyName,
		Packets: 999001,
		Bytes:   9990010,
	})

	cfg := &config.Config{
		Security: config.SecurityConfig{
			PolicyStatsEnabled: true,
			Policies: []*config.ZonePairPolicies{
				{FromZone: "lan", ToZone: "wan", Policies: first},
				{FromZone: "dmz", ToZone: "wan", Policies: []*config.Policy{nextRule}},
			},
			GlobalPolicies: globals,
		},
	}
	return cfg, counters
}

// Test19413_PolicyCountersNoCollisionAbove256 exercises both the bulk path
// (ReadAllPolicyCounters / NewPolicyCounterReader via LegacyDataPlaneAdapter)
// and the single-read fallback (ReadPolicyCounters / policyRuleIDForCounter) on
// the 257+1+257 topology from Test16560_PerSetCapRemoved.
//
// Fail-on-revert: with policySetID*256+sliceIndex:
//   - ReadAllPolicyCounters overwrites lan->wan/rule-256 (handle 256) with
//     dmz->wan/next-set-rule (handle 256);
//   - ReadPolicyCounters decodes handle 256 as (set 1, index 0) and returns
//     dmz->wan/next-set-rule's counter for lan->wan/rule-256;
//   - ReadPolicyCounters decodes global index 256 as (set 3, index 0) -> ""
//     and returns {0, 0}, nil instead of g256's counter (or unpublished error).
func Test19413_PolicyCountersNoCollisionAbove256(t *testing.T) {
	cfg, counters := buildAbove256PolicyFixture()
	m := New()
	m.SeedPolicyCountersStateForTest(cfg, counters)

	all, err := m.ReadAllPolicyCounters(cfg)
	if err != nil {
		t.Fatalf("ReadAllPolicyCounters: %v", err)
	}
	// 257 (lan->wan) + 1 (dmz->wan) + 257 (global) + 1 (default-policy) = 516 distinct entries.
	if want := 257 + 1 + 257 + 1; len(all) != want {
		t.Fatalf("ReadAllPolicyCounters returned %d distinct handles, want %d (collision lost entries)", len(all), want)
	}

	adapter := NewLegacyDataPlaneAdapter(m)
	fallbackCalled := 0
	bulkReader := NewPolicyCounterReader(adapter, cfg, func(id uint32) (dataplane.CounterValue, error) {
		fallbackCalled++
		return m.ReadPolicyCounters(id)
	})

	checks := []struct {
		name   string
		handle uint32
		want   dataplane.CounterValue
	}{
		{"lan->wan/rule-0", PolicyCounterID(0, 0), dataplane.CounterValue{Packets: 1, Bytes: 10}},
		{"lan->wan/rule-255", PolicyCounterID(0, 255), dataplane.CounterValue{Packets: 256, Bytes: 2560}},
		{"lan->wan/rule-256", PolicyCounterID(0, 256), dataplane.CounterValue{Packets: 256001, Bytes: 2560010}},
		{"dmz->wan/next-set-rule", PolicyCounterID(1, 0), dataplane.CounterValue{Packets: 100001, Bytes: 1000010}},
		{"global/g0", PolicyCounterID(2, 0), dataplane.CounterValue{Packets: 200001, Bytes: 2000010}},
		{"global/g255", PolicyCounterID(2, 255), dataplane.CounterValue{Packets: 200256, Bytes: 2002560}},
		{"global/g256", PolicyCounterID(2, 256), dataplane.CounterValue{Packets: 225601, Bytes: 2256010}},
		{"default-policy", dataplane.DefaultPolicySentinelID, dataplane.CounterValue{Packets: 999001, Bytes: 9990010}},
	}

	for _, tc := range checks {
		gotBulk, ok := all[tc.handle]
		if !ok {
			t.Fatalf("%s (handle 0x%x): missing from ReadAllPolicyCounters", tc.name, tc.handle)
		}
		if gotBulk != tc.want {
			t.Fatalf("%s ReadAllPolicyCounters = %+v, want %+v", tc.name, gotBulk, tc.want)
		}
		gotReader, err := bulkReader(tc.handle)
		if err != nil {
			t.Fatalf("%s NewPolicyCounterReader: %v", tc.name, err)
		}
		if gotReader != tc.want {
			t.Fatalf("%s NewPolicyCounterReader = %+v, want %+v", tc.name, gotReader, tc.want)
		}
		gotSingle, err := m.ReadPolicyCounters(tc.handle)
		if err != nil {
			t.Fatalf("%s ReadPolicyCounters: %v", tc.name, err)
		}
		if gotSingle != tc.want {
			t.Fatalf("%s ReadPolicyCounters = %+v, want %+v", tc.name, gotSingle, tc.want)
		}
	}
	if fallbackCalled != 0 {
		t.Fatalf("NewPolicyCounterReader invoked fallback %d times; want 0", fallbackCalled)
	}

	// Global-set rule at index 256 when unpublished must return
	// ErrPolicyCounterUnpublished on BOTH paths (not silent {0,0}, nil from
	// decoding past len(Policies)).
	mUnpub := New()
	mUnpub.SeedPolicyCountersStateForTest(cfg, nil)
	if got, err := mUnpub.ReadPolicyCounters(PolicyCounterID(2, 256)); !errors.Is(err, ErrPolicyCounterUnpublished) || got != (dataplane.CounterValue{}) {
		t.Fatalf("unpublished global/g256 ReadPolicyCounters = (%+v, %v), want ({0,0}, ErrPolicyCounterUnpublished)", got, err)
	}
	unpubReader := NewPolicyCounterReader(mUnpub, cfg, mUnpub.ReadPolicyCounters)
	if got, err := unpubReader(PolicyCounterID(2, 256)); !errors.Is(err, ErrPolicyCounterUnpublished) || got != (dataplane.CounterValue{}) {
		t.Fatalf("unpublished global/g256 bulk reader = (%+v, %v), want ({0,0}, ErrPolicyCounterUnpublished)", got, err)
	}
}
