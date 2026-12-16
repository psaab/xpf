package forwarding

import (
	"net/netip"
	"sync/atomic"
	"testing"
)

// #20164 (X04-F2): Manager.RepushProgram must re-send the active compiled
// program to userspace-dp after interface link-refresh without requiring a
// full config commit, while remaining a safe no-op when no program is active.
func TestManagerRepushProgram_20164(t *testing.T) {
	mgr := NewManager()
	var pushes atomic.Int32
	mgr.SetDataplaneHooks(func(spec ProgramDataplaneSpec) {
		if len(spec.Groups) == 1 && len(spec.Policies) == 1 {
			pushes.Add(1)
		}
	}, nil, nil)

	// No program installed yet -> RepushProgram is a safe no-op.
	mgr.RepushProgram()
	if got := pushes.Load(); got != 0 {
		t.Fatalf("expected 0 pushes before ApplyConfig, got %d", got)
	}

	cfg := ProgramConfig{
		Groups: []GroupSpec{{
			Name:    "g1",
			Members: []MemberSpec{{Name: "m1", Interface: "ge-0/0/2.0", NextHop: netip.MustParseAddr("172.16.20.254"), Weight: 100}},
		}},
		Policies: []PolicySpec{{
			Name:       "p1",
			Interfaces: []string{"ge-0/0/1.0"},
			Terms:      []TermSpec{{Name: "t1", Group: "g1"}},
		}},
	}
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	before := pushes.Load()
	if before < 1 {
		t.Fatalf("expected initial push from ApplyConfig, got %d", before)
	}

	mgr.RepushProgram()
	if after := pushes.Load(); after != before+1 {
		t.Fatalf("expected RepushProgram to push once (%d -> %d), got %d", before, before+1, after)
	}
}
