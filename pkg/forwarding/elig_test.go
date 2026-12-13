package forwarding

import (
	"net/netip"
	"testing"
)

func TestEligTrieCoveringPrefixORAndZeroDefault(t *testing.T) {
	// Covering-prefix OR-ing: Peer A advertises /0 (0b01), Peer B advertises
	// 203.0.113.0/24 (0b10), and a more-specific 203.0.113.128/25 has Peer C (0b100).
	// Peer A MUST remain eligible for every covered more-specific!
	b := NewEligBuilder(8)
	// Insert out of order to prove shortest-first sort.
	b.Add(netip.MustParsePrefix("203.0.113.128/25"), 0b100)
	b.Add(netip.MustParsePrefix("203.0.113.0/24"), 0b10)
	b.Add(netip.MustParsePrefix("198.51.100.0/24"), 0b01) // redundant subset of /0 -> pruned
	b.Add(netip.MustParsePrefix("0.0.0.0/0"), 0b01)

	tab := b.Build()
	if tab.Pruned != 1 {
		t.Fatalf("Pruned = %d, want 1", tab.Pruned)
	}
	if tab.Nets4 != 3 {
		t.Fatalf("Nets4 = %d, want 3", tab.Nets4)
	}
	if tab.v6 != nil {
		t.Fatalf("unused v6 trie should remain nil")
	}
	if tab.AllMask4 != 0b01 {
		t.Fatalf("AllMask4 = %b, want 0b01 (Peer A holds /0 everywhere)", tab.AllMask4)
	}
	if tab.AnyMask4 != 0b111 {
		t.Fatalf("AnyMask4 = %b, want 0b111", tab.AnyMask4)
	}

	cases := []struct {
		ip   string
		want uint32
	}{
		{"8.8.8.8", 0b001},
		{"198.51.100.42", 0b001},
		{"203.0.113.5", 0b011},
		{"203.0.113.200", 0b111},
	}
	for _, tc := range cases {
		got := tab.LookupAddr(netip.MustParseAddr(tc.ip))
		if got != tc.want {
			t.Errorf("LookupAddr(%s) = %b, want %b", tc.ip, got, tc.want)
		}
	}

	// Zero-mask /0 must NOT set AllMask4 to non-zero!
	bz := NewEligBuilder(2)
	bz.Add(netip.MustParsePrefix("0.0.0.0/0"), 0)
	bz.Add(netip.MustParsePrefix("203.0.113.0/24"), 0b01)
	tz := bz.Build()
	if tz.AllMask4 != 0 {
		t.Fatalf("zero-mask /0 produced AllMask4=%b, want 0", tz.AllMask4)
	}
	if tz.LookupAddr(netip.MustParseAddr("8.8.8.8")) != 0 {
		t.Fatalf("uncovered dst must return 0")
	}
	if tz.LookupAddr(netip.MustParseAddr("203.0.113.5")) != 0b01 {
		t.Fatalf("covered /24 must return 0b01")
	}
}

func TestEligTrieAllMaskAndV6(t *testing.T) {
	b := NewEligBuilder(4)
	b.Add(netip.MustParsePrefix("::/0"), 0b01)
	b.Add(netip.MustParsePrefix("2001:db8:abcd::/48"), 0b10)
	b.Add(netip.MustParsePrefix("2001:db8:abcd:1::/64"), 0b100)
	topBit := uint32(1) << (EligMaxTargets - 1)
	b.Add(netip.MustParsePrefix("10.0.0.0/8"), topBit)

	tab := b.Build()
	if tab.AllMask6 != 0b01 {
		t.Fatalf("AllMask6 = %b, want 01", tab.AllMask6)
	}
	if tab.AnyMask6 != 0b111 {
		t.Fatalf("AnyMask6 = %b, want 111", tab.AnyMask6)
	}
	if tab.AllMask4 != 0 {
		t.Fatalf("AllMask4 = %b, want 0 (no /0)", tab.AllMask4)
	}
	if got := tab.LookupAddr(netip.MustParseAddr("10.1.2.3")); got != topBit {
		t.Fatalf("topBit lookup = %x, want %x", got, topBit)
	}
	if got := tab.LookupAddr(netip.MustParseAddr("2001:db8:abcd::1")); got != 0b11 {
		t.Fatalf("v6 /48 lookup = %b, want 011", got)
	}
	if got := tab.LookupAddr(netip.MustParseAddr("2001:db8:abcd:1::1")); got != 0b111 {
		t.Fatalf("v6 /64 lookup = %b, want 111", got)
	}
	if got := tab.CoverageOf(0b01, true); got != EligCoverAll {
		t.Fatalf("CoverageOf(bit0, v6) = %v, want all", got)
	}
	if got := tab.CoverageOf(0b10, true); got != EligCoverPartial {
		t.Fatalf("CoverageOf(bit1, v6) = %v, want partial", got)
	}

	// ClearBits removes target bit immediately without retaining stale bits.
	cleared := tab.ClearBits(0b10)
	if got := cleared.LookupAddr(netip.MustParseAddr("2001:db8:abcd::1")); got != 0b01 {
		t.Fatalf("after ClearBits(0b10), lookup = %b, want 0b01", got)
	}
}
