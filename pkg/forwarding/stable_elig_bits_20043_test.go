package forwarding

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestStableEligibilityBitsPreserveIncumbentsAndScrubRetired20043(t *testing.T) {
	mgr := NewManager()

	var events []string
	var lastEligEntries []EligPrefixEntry
	var lastProg ProgramDataplaneSpec
	mgr.SetDataplaneHooks(
		func(spec ProgramDataplaneSpec) {
			events = append(events, "prog")
			lastProg = spec
		},
		func(_ uint8, _ string, entries []EligPrefixEntry, _ EligState) {
			events = append(events, "elig")
			lastEligEntries = append([]EligPrefixEntry(nil), entries...)
		},
		nil,
	)

	peerA := netip.MustParseAddr("192.0.2.1")
	peerB := netip.MustParseAddr("192.0.2.2")
	peerC := netip.MustParseAddr("192.0.2.3")

	mkCfg := func(members ...MemberSpec) ProgramConfig {
		return ProgramConfig{
			Groups: []GroupSpec{{
				Name:           "isp",
				RoutingTable:   DefaultTable,
				BGPEligibility: true,
				Fallback:       FallbackDrop,
				Members:        members,
			}},
			Policies: []PolicySpec{{
				Name:       "p1",
				Interfaces: []string{"ge-0/0/1.0"},
				Terms:      []TermSpec{{Name: "t1", Group: "isp"}},
			}},
		}
	}

	// 1. Initial config with incumbents B and C (sorted after A).
	if err := mgr.ApplyConfig(mkCfg(
		MemberSpec{Name: "b", NextHop: peerB, Weight: 100},
		MemberSpec{Name: "c", NextHop: peerC, Weight: 100},
	)); err != nil {
		t.Fatalf("ApplyConfig(B,C): %v", err)
	}
	targets1 := mgr.EligibilityTargets(DefaultTable)
	bitB := targets1[peerB]
	bitC := targets1[peerC]
	if bitB == 0 || bitC == 0 || bitB == bitC {
		t.Fatalf("expected distinct nonzero bits for B and C, got %+v", targets1)
	}

	// Publish Fresh BMP eligibility table: 0.0.0.0/0 (setting All4) + 198.51.100.0/24 -> B,
	// 203.0.113.0/24 -> C.
	b := NewEligBuilder(3)
	b.Add(netip.MustParsePrefix("0.0.0.0/0"), bitB)
	b.Add(netip.MustParsePrefix("198.51.100.0/24"), bitB)
	b.Add(netip.MustParsePrefix("203.0.113.0/24"), bitC)
	mgr.SetEligibility(DefaultTable, b.Build(), EligFresh)

	// 2. Add lower-sorting peer A (< B < C): B and C MUST keep their exact bits
	// and retain all live eligibility prefixes with zero loss.
	if err := mgr.ApplyConfig(mkCfg(
		MemberSpec{Name: "a", NextHop: peerA, Weight: 100},
		MemberSpec{Name: "b", NextHop: peerB, Weight: 100},
		MemberSpec{Name: "c", NextHop: peerC, Weight: 100},
	)); err != nil {
		t.Fatalf("ApplyConfig(A,B,C): %v", err)
	}
	targets2 := mgr.EligibilityTargets(DefaultTable)
	if targets2[peerB] != bitB {
		t.Fatalf("incumbent peer B renumbered from %#x to %#x after adding earlier peer A", bitB, targets2[peerB])
	}
	if targets2[peerC] != bitC {
		t.Fatalf("incumbent peer C renumbered from %#x to %#x after adding earlier peer A", bitC, targets2[peerC])
	}
	bitA := targets2[peerA]
	if bitA == 0 || bitA == bitB || bitA == bitC {
		t.Fatalf("new peer A got invalid/colliding bit %#x (B=%#x C=%#x)", bitA, bitB, bitC)
	}

	exB, err := mgr.Explain(ExplainRequest{
		Interface:  "ge-0/0/1.0",
		Src:        netip.MustParseAddr("10.0.0.1"),
		Dst:        netip.MustParseAddr("198.51.100.5"),
		Proto:      6,
		SrcPort:    1234,
		SrcPortSet: true,
		DstPort:    443,
	})
	if err != nil || exB.Decision != "member" || exB.Member != "b" {
		t.Fatalf("incumbent B lost eligibility after adding A: err=%v ex=%+v", err, exB)
	}
	exC, err := mgr.Explain(ExplainRequest{
		Interface:  "ge-0/0/1.0",
		Src:        netip.MustParseAddr("10.0.0.1"),
		Dst:        netip.MustParseAddr("203.0.113.5"),
		Proto:      6,
		SrcPort:    1234,
		SrcPortSet: true,
		DstPort:    443,
	})
	if err != nil || exC.Decision != "member" {
		t.Fatalf("incumbent C lost eligibility after adding A: err=%v ex=%+v", err, exC)
	}
	var cCand bool
	for _, em := range exC.Members {
		if em.Name == "c" && em.Candidate {
			cCand = true
		}
	}
	if !cCand {
		t.Fatalf("expected incumbent C to remain candidate for 203.0.113.5, got %+v", exC.Members)
	}

	// 3. Remove B and fill all 31 slots so B's retired bit MUST be recycled for a
	// brand-new peer: verify scrubbed eligibility table is pushed BEFORE prog
	// and the new peer NEVER inherits B's old 198.51.100.0/24 prefix.
	var fullMembers []MemberSpec
	fullMembers = append(fullMembers,
		MemberSpec{Name: "a", NextHop: peerA, Weight: 100},
		MemberSpec{Name: "c", NextHop: peerC, Weight: 100},
	)
	for i := 4; i <= EligMaxTargets+1; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i))
		fullMembers = append(fullMembers, MemberSpec{Name: fmt.Sprintf("m%d", i), NextHop: ip, Weight: 100})
	}
	events = nil
	if err := mgr.ApplyConfig(mkCfg(fullMembers...)); err != nil {
		t.Fatalf("ApplyConfig(31 peers replacing B): %v", err)
	}
	// Eligibility scrub MUST be pushed before program install.
	if len(events) < 2 || events[len(events)-2] != "elig" || events[len(events)-1] != "prog" {
		t.Fatalf("expected elig pushed before prog on bit retirement/reuse, got events=%v", events)
	}
	// B's bit must be cleared from 198.51.100.0/24 in the pushed eligibility entries!
	for _, e := range lastEligEntries {
		if e.Prefix == netip.MustParsePrefix("198.51.100.0/24") && (e.Mask&bitB) != 0 {
			t.Fatalf("retired bit %#x was not cleared from 198.51.100.0/24 before reuse: mask=%#x", bitB, e.Mask)
		}
	}
	// No new peer reusing bitB may claim either 198.51.100.5 (/24) OR 8.8.8.8 (retired 0.0.0.0/0 All4)!
	for _, dstStr := range []string{"198.51.100.5", "8.8.8.8"} {
		exStale, err := mgr.Explain(ExplainRequest{
			Interface:  "ge-0/0/1.0",
			Src:        netip.MustParseAddr("10.0.0.1"),
			Dst:        netip.MustParseAddr(dstStr),
			Proto:      6,
			SrcPort:    1234,
			SrcPortSet: true,
			DstPort:    443,
		})
		if err != nil || exStale.Decision != "drop" {
			t.Fatalf("recycled bit aliased retired peer B route for dst %s: err=%v ex=%+v (lastProg groups=%d)", dstStr, err, exStale, len(lastProg.Groups))
		}
	}
	// Incumbent C still retains its exact bit and prefix!
	if mgr.EligibilityTargets(DefaultTable)[peerC] != bitC {
		t.Fatalf("incumbent C bit drifted after replacing B: got %#x want %#x", mgr.EligibilityTargets(DefaultTable)[peerC], bitC)
	}
}
