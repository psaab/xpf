package forwarding

import (
	"errors"
	"net/netip"
	"testing"
)

func TestFlowHashVectors(t *testing.T) {
	// Pin exact vectors so Go pkg/forwarding and Rust userspace-dp agree bit-for-bit.
	const wantH4 uint32 = 0x875a32d3
	const wantH6 uint32 = 0x87ebc932

	h4 := FlowHash4(BE32Addr(netip.MustParseAddr("10.0.0.1")), BE32Addr(netip.MustParseAddr("198.51.100.2")), 6, true, 12345, 443)
	if h4 != wantH4 {
		t.Fatalf("FlowHash4 = %#08x, want %#08x", h4, wantH4)
	}
	h6 := FlowHash6(netip.MustParseAddr("2001:db8::1").As16(), netip.MustParseAddr("2001:db8::2").As16(), 17, true, 53000, 53)
	if h6 != wantH6 {
		t.Fatalf("FlowHash6 = %#08x, want %#08x", h6, wantH6)
	}
}

func TestBuildBucketsWeightedAndEqualNoSkew(t *testing.T) {
	buckets := BuildBuckets([]uint16{4, 5, 6}, []uint16{50, 30, 20})
	if len(buckets) < 64 {
		t.Fatalf("expected >=64 buckets, got %d", len(buckets))
	}
	counts := map[uint16]int{}
	for _, id := range buckets {
		counts[id]++
	}
	if counts[4] <= counts[5] || counts[5] <= counts[6] {
		t.Fatalf("unexpected weight ordering in buckets: %v", counts)
	}
	// Equal-weight 3-member group must NOT suffer 64%3 skew (exact len 3).
	eq3 := BuildBuckets([]uint16{4, 5, 6}, []uint16{10, 10, 10})
	if len(eq3) != 3 {
		t.Fatalf("equal-weight 3 members should produce exact len 3, got %d", len(eq3))
	}
	// >64 equal-weight members must all receive exact 1 slot each.
	ids := make([]uint16, 80)
	weights := make([]uint16, 80)
	for i := range ids {
		ids[i] = MemberBaseID + uint16(i)
		weights[i] = 1
	}
	eq := BuildBuckets(ids, weights)
	if len(eq) != 80 {
		t.Fatalf("expected exact 80 slots for 80 equal-weight members, got %d", len(eq))
	}
}

func TestManagerApplyConfigAtomicAndMixedFamilyGuard(t *testing.T) {
	mgr := NewManager()
	good := ProgramConfig{
		Groups: []GroupSpec{{
			Name:    "g1",
			Members: []MemberSpec{{Name: "m1", NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 10}},
		}},
		Policies: []PolicySpec{{
			Name:       "p1",
			Interfaces: []string{"ge-0/0/0.0"},
			Terms:      []TermSpec{{Name: "t1", Group: "g1"}},
		}},
	}
	if err := mgr.ApplyConfig(good); err != nil {
		t.Fatalf("ApplyConfig(good): %v", err)
	}

	// Invalid config (unknown group) MUST NOT overwrite m.cfg!
	bad := ProgramConfig{
		Policies: []PolicySpec{{
			Name:       "p-bad",
			Interfaces: []string{"ge-0/0/0.0"},
			Terms:      []TermSpec{{Name: "t1", Group: "missing-group"}},
		}},
	}
	if err := mgr.ApplyConfig(bad); err == nil {
		t.Fatalf("expected error for unknown group")
	}
	// Subsequent link-health update must still compile against `good`, not `bad`.
	mgr.SetLinkHealth("ge-0/0/0.0", true)
	if st := mgr.State(); len(st.Groups) != 1 || st.Groups[0].Name != "g1" {
		t.Fatalf("failed ApplyConfig mutated live state: %+v", st)
	}

	// Duplicate interface attachment must fail.
	dup := ProgramConfig{
		Groups: good.Groups,
		Policies: []PolicySpec{
			{Name: "p1", Interfaces: []string{"ge-0/0/0.0"}, Terms: []TermSpec{{Name: "t1", Group: "g1"}}},
			{Name: "p2", Interfaces: []string{"ge-0/0/0.0"}, Terms: []TermSpec{{Name: "t1", Group: "g1"}}},
		},
	}
	if err := mgr.ApplyConfig(dup); err == nil {
		t.Fatalf("expected error for duplicate interface policy attachment")
	}

	// Mixed v4/v6 in Explain rejects cleanly without panic.
	if _, err := mgr.Explain(ExplainRequest{
		Interface:  "ge-0/0/0.0",
		Src:        netip.MustParseAddr("10.0.0.1"),
		Dst:        netip.MustParseAddr("2001:db8::1"),
		Proto:      6,
		SrcPort:    1234,
		DstPort:    443,
		SrcPortSet: true,
	}); err == nil {
		t.Fatalf("expected error for mixed v4/v6 Explain")
	}
}

func TestManagerAdminDegradedDrainAndExplain(t *testing.T) {
	mgr := NewManager()
	cfg := ProgramConfig{
		Groups: []GroupSpec{
			{
				Name:              "wan-upstreams",
				RoutingTable:      DefaultTable,
				Fallback:          FallbackDrop,
				BGPEligibility:    true,
				DegradedWeightPct: 50,
				Members: []MemberSpec{
					{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 80},
					{Name: "isp-b", NextHop: netip.MustParseAddr("192.0.2.2"), Interface: "ge-0/0/1.0", Weight: 20},
					{Name: "isp-c", NextHop: netip.MustParseAddr("192.0.2.3"), Interface: "ge-0/0/2.0", Weight: 10, Drain: true},
				},
			},
		},
		Policies: []PolicySpec{
			{
				Name:       "lan-steer",
				Interfaces: []string{"ge-0/0/3.0"},
				Terms: []TermSpec{
					{
						Name:         "video-to-wan",
						DstPrefixes:  []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
						Protocols:    []uint8{6},
						Applications: []string{"youtube"},
						Group:        "wan-upstreams",
					},
					{
						Name:  "default-wan",
						Group: "wan-upstreams",
					},
				},
			},
		},
	}
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	ex, err := mgr.Explain(ExplainRequest{
		Interface:  "ge-0/0/3.0",
		Src:        netip.MustParseAddr("10.0.0.10"),
		Dst:        netip.MustParseAddr("203.0.113.5"),
		Proto:      6,
		SrcPort:    40000,
		DstPort:    443,
		SrcPortSet: true,
	})
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if ex.Decision != "drop" {
		t.Fatalf("Decision before eligibility = %q, want drop", ex.Decision)
	}

	targets := mgr.EligibilityTargets(DefaultTable)
	bitA := targets[netip.MustParseAddr("192.0.2.1")]
	bitB := targets[netip.MustParseAddr("192.0.2.2")]
	eb := NewEligBuilder(2)
	eb.Add(netip.MustParsePrefix("0.0.0.0/0"), bitA)
	eb.Add(netip.MustParsePrefix("203.0.113.0/24"), bitB)
	mgr.SetEligibility(DefaultTable, eb.Build(), EligFresh)

	// Both isp-a (via /0) and isp-b (via /24) must be candidates for 203.0.113.5!
	ex, err = mgr.Explain(ExplainRequest{
		Interface:   "ge-0/0/3.0",
		Src:         netip.MustParseAddr("10.0.0.10"),
		Dst:         netip.MustParseAddr("203.0.113.5"),
		Proto:       6,
		SrcPort:     40000,
		DstPort:     443,
		SrcPortSet:  true,
		Application: "youtube",
	})
	if err != nil {
		t.Fatalf("Explain with app: %v", err)
	}
	if ex.Term != "video-to-wan" || ex.Decision != "member" || !ex.Members[0].Candidate || !ex.Members[1].Candidate {
		t.Fatalf("expected both isp-a and isp-b eligible via covering /0 + /24, got %+v", ex)
	}

	// Config drain floor cannot be lifted by runtime enable; atomic UpdateMemberRuntime
	// must NOT mutate degraded state when returning 409 ErrConfigDrain!
	if err := mgr.SetMemberDegraded("wan-upstreams", "isp-c", true, "loss"); err != nil {
		t.Fatalf("SetMemberDegraded(isp-c): %v", err)
	}
	err = mgr.UpdateMemberRuntime("wan-upstreams", "isp-c", true, AdminEnabled, true, false, "", "")
	var drainErr ErrConfigDrain
	if !errors.As(err, &drainErr) {
		t.Fatalf("expected ErrConfigDrain for config-drained isp-c, got %v", err)
	}
	if st := mgr.State(); st.Groups[0].Members[2].Health != "degraded" {
		t.Fatalf("UpdateMemberRuntime partially cleared degraded on 409 conflict: %+v", st.Groups[0].Members[2])
	}
}

func TestManagerStateSkipsDPStatsWhenUnconfiguredAndMemberInterfacesLockFree(t *testing.T) {
	mgr := NewManager()
	dpCalls := 0
	mgr.SetDataplaneHooks(nil, nil, func() *DataplaneStatsOverlay {
		dpCalls++
		return &DataplaneStatsOverlay{Redecided: 7}
	})

	// Unconfigured manager must NOT invoke dpStatsFn on State() or MemberInterfaces().
	st := mgr.State()
	if st.Enabled || dpCalls != 0 {
		t.Fatalf("unconfigured State(): enabled=%v dpCalls=%d, want false / 0", st.Enabled, dpCalls)
	}
	if ifaces := mgr.MemberInterfaces(); len(ifaces) != 0 || dpCalls != 0 {
		t.Fatalf("unconfigured MemberInterfaces() = %v (dpCalls=%d), want empty / 0", ifaces, dpCalls)
	}

	// Configured manager: MemberInterfaces() stays zero-RPC; State() queries dpStatsFn.
	if err := mgr.ApplyConfig(ProgramConfig{
		Groups: []GroupSpec{{
			Name: "wan",
			Members: []MemberSpec{
				{Name: "a", Interface: "ge-0/0/1.0", NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 50},
				{Name: "b", Interface: "ge-0/0/2.0", NextHop: netip.MustParseAddr("192.0.2.2"), Weight: 50},
				{Name: "a2", Interface: "ge-0/0/1.0", NextHop: netip.MustParseAddr("192.0.2.3"), Weight: 10},
			},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	ifaces := mgr.MemberInterfaces()
	if dpCalls != 0 {
		t.Fatalf("MemberInterfaces() unexpectedly invoked dpStatsFn (%d calls)", dpCalls)
	}
	if len(ifaces) != 2 || ifaces[0] != "ge-0/0/1.0" || ifaces[1] != "ge-0/0/2.0" {
		t.Fatalf("MemberInterfaces() = %v, want [ge-0/0/1.0 ge-0/0/2.0]", ifaces)
	}
	st = mgr.State()
	if !st.Enabled || dpCalls != 1 || st.Redecided != 7 {
		t.Fatalf("configured State(): enabled=%v dpCalls=%d redecided=%d, want true / 1 / 7", st.Enabled, dpCalls, st.Redecided)
	}
}
