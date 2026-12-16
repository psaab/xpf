package forwarding

import (
	"net/netip"
	"testing"
)

func TestStateOverlaysDataplaneTermHits20273(t *testing.T) {
	mgr := NewManager()
	cfg := ProgramConfig{
		Groups: []GroupSpec{
			{
				Name: "wan",
				Members: []MemberSpec{
					{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 100},
				},
			},
		},
		Policies: []PolicySpec{
			{
				Name:       "lan-steer",
				Interfaces: []string{"ge-0/0/1.0"},
				Terms: []TermSpec{
					{Name: "video", Protocols: []uint8{6}, Group: "wan"},
					{Name: "default", Group: "wan"},
					{Name: "unused"},
				},
			},
		},
	}
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	mgr.SetDataplaneHooks(nil, nil, func() *DataplaneStatsOverlay {
		return &DataplaneStatsOverlay{
			Redecided: 2,
			Groups: map[string]GroupCounterOverlay{
				"wan": {Decisions: 17, Fallbacks: 1, Drops: 0},
			},
			Terms: map[string]uint64{
				"lan-steer/video":   5,
				"lan-steer/default": 12,
			},
		}
	})

	st := mgr.State()
	if !st.Enabled {
		t.Fatalf("expected Enabled=true")
	}
	if len(st.Policies) != 1 || len(st.Policies[0].Terms) != 3 {
		t.Fatalf("unexpected policies snapshot: %+v", st.Policies)
	}
	terms := st.Policies[0].Terms
	if terms[0].Term != "video" || terms[0].Hits != 5 {
		t.Fatalf("term[0] = %+v, want video with 5 hits", terms[0])
	}
	if terms[1].Term != "default" || terms[1].Hits != 12 {
		t.Fatalf("term[1] = %+v, want default with 12 hits", terms[1])
	}
	if terms[2].Term != "unused" || terms[2].Group != "fib" || terms[2].Hits != 0 {
		t.Fatalf("term[2] = %+v, want unused/fib with 0 hits", terms[2])
	}
}
