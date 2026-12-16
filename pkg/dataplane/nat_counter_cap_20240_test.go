package dataplane

import (
	"errors"
	"fmt"
	"testing"
)

// TestReadNATRuleCounterZeroReturnsUnavailableAnd300RulesUnique20240 pins #20240:
//   - Compiling 300 distinct NAT rules assigns unique non-zero counter IDs to
//     every rule (no vestigial 256-entry cap).
//   - ReadNATRuleCounter(0) returns ErrNATRuleCounterUnavailable rather than
//     a healthy-looking (CounterValue{0,0}, nil).
func TestReadNATRuleCounterZeroReturnsUnavailableAnd300RulesUnique20240(t *testing.T) {
	result := &CompileResult{NATCounterIDs: make(map[string]uint32)}
	for i := 0; i < 300; i++ {
		id := assignNATCounterID(result, NATCounterTypeSource, "rs", fmt.Sprintf("rule-%03d", i))
		if id == 0 {
			t.Fatalf("rule-%03d received counter ID 0", i)
		}
	}
	finalizeNATCounterIDs(result)
	seen := make(map[uint32]string, 300)
	for k, id := range result.NATCounterIDs {
		if id == 0 {
			t.Fatalf("post-finalize key %q received counter ID 0", k)
		}
		if prev, dup := seen[id]; dup {
			t.Fatalf("post-finalize collision on id %d between %q and %q", id, prev, k)
		}
		seen[id] = k
	}

	m := New()
	if _, err := m.ReadNATRuleCounter(0); !errors.Is(err, ErrNATRuleCounterUnavailable) {
		t.Fatalf("ReadNATRuleCounter(0) err = %v, want ErrNATRuleCounterUnavailable", err)
	}
	m.SetNATRuleCounterOffset(12345, CounterValue{Packets: 42, Bytes: 4200})
	cnt, err := m.ReadNATRuleCounter(12345)
	if err != nil || cnt.Packets != 42 || cnt.Bytes != 4200 {
		t.Fatalf("ReadNATRuleCounter(12345) = (%+v, %v), want (42/4200, nil)", cnt, err)
	}
}
