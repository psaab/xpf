package dataplane

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf"
)

// #19317: GlobalCtrScreenDefaultSessionLimit (48) is a userspace-only counter
// (>= GlobalCtrMax == 48) so the pinned BPF `global_counters` map keeps
// MaxEntries == 48 (100% hitless `xpfd upgrade --rolling` on live clusters)
// while ReadGlobalCounter, ReadGlobalCounters, AllGlobalCounterIndexes, and
// ClearGlobalCounters serve and reset it cleanly.
func TestUserspaceOnlyDefaultSessionLimitCounterPreservesBPFABI19317(t *testing.T) {
	if GlobalCtrMax != 48 {
		t.Fatalf("GlobalCtrMax = %d, want 48 (must not cross live BPF pin ABI)", GlobalCtrMax)
	}
	if GlobalCtrScreenDefaultSessionLimit < GlobalCtrMax || GlobalCtrScreenDefaultSessionLimit >= GlobalCtrUserspaceMax {
		t.Fatalf("GlobalCtrScreenDefaultSessionLimit = %d must lie in [%d, %d)",
			GlobalCtrScreenDefaultSessionLimit, GlobalCtrMax, GlobalCtrUserspaceMax)
	}

	// AllGlobalCounterIndexes must include GlobalCtrScreenDefaultSessionLimit.
	found := false
	for _, idx := range AllGlobalCounterIndexes() {
		if idx == GlobalCtrScreenDefaultSessionLimit {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("AllGlobalCounterIndexes missing GlobalCtrScreenDefaultSessionLimit (%d)", GlobalCtrScreenDefaultSessionLimit)
	}

	// Unarmed manager must still enforce ErrDataplaneNotArmed for userspace-only indices.
	unarmed := New()
	if _, err := unarmed.ReadGlobalCounter(GlobalCtrScreenDefaultSessionLimit); !errors.Is(err, ErrDataplaneNotArmed) {
		t.Fatalf("unarmed ReadGlobalCounter(default-session-limit) err = %v, want ErrDataplaneNotArmed", err)
	}

	// Against a real 48-entry BPF global_counters map (exact production ABI),
	// ReadGlobalCounter(48) reads the userspace offset without indexing OOB.
	gc, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: GlobalCtrMax,
	})
	if err != nil {
		skipIfBPFUnavailable(t, "new 48-entry global_counters map", err)
	}
	t.Cleanup(func() { gc.Close() })

	m := &Manager{maps: map[string]*ebpf.Map{"global_counters": gc}}
	if err := m.IncrementGlobalCounter(GlobalCtrScreenDefaultSessionLimit, 37); err != nil {
		t.Fatalf("IncrementGlobalCounter: %v", err)
	}
	got, err := m.ReadGlobalCounter(GlobalCtrScreenDefaultSessionLimit)
	if err != nil {
		t.Fatalf("ReadGlobalCounter(default-session-limit) on 48-entry BPF map: %v", err)
	}
	if got != 37 {
		t.Fatalf("ReadGlobalCounter(default-session-limit) = %d, want 37", got)
	}

	snap := ReadGlobalCounters(m, GlobalCtrScreenSessionLimit, GlobalCtrScreenDefaultSessionLimit)
	if snap.Err != nil {
		t.Fatalf("ReadGlobalCounters err = %v", snap.Err)
	}
	if v, ok := snap.Value(GlobalCtrScreenDefaultSessionLimit); !ok || v != 37 {
		t.Fatalf("snap[default-session-limit] = (%d, %v), want (37, true)", v, ok)
	}
	if v, ok := snap.Value(GlobalCtrScreenSessionLimit); !ok || v != 0 {
		t.Fatalf("snap[session-limit] = (%d, %v), want (0, true) — default quota must not inflate configured screen counter", v, ok)
	}

	if err := m.ClearGlobalCounters(); err != nil {
		t.Fatalf("ClearGlobalCounters: %v", err)
	}
	got, err = m.ReadGlobalCounter(GlobalCtrScreenDefaultSessionLimit)
	if err != nil {
		t.Fatalf("ReadGlobalCounter post-clear: %v", err)
	}
	if got != 0 {
		t.Fatalf("ReadGlobalCounter post-clear = %d, want 0", got)
	}
}
