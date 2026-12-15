package dhcpserver

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestMergeLeasesByAuthorityLinearParseScaling19893(t *testing.T) {
	origPrefix := parseLeaseScopePrefix
	origAddr := parseLeaseSyncAddr
	t.Cleanup(func() {
		parseLeaseScopePrefix = origPrefix
		parseLeaseSyncAddr = origAddr
	})

	var prefixParses atomic.Int64
	var addrParses atomic.Int64
	parseLeaseScopePrefix = func(s string) (netip.Prefix, error) {
		prefixParses.Add(1)
		return origPrefix(s)
	}
	parseLeaseSyncAddr = func(s string) (netip.Addr, error) {
		addrParses.Add(1)
		return origAddr(s)
	}

	measure := func(numScopes, leasesPerScope int) (cidrCount, ipCount int64) {
		localScopes := make([]LeaseScopeAuthority, 0, numScopes)
		peerScopes := make([]LeaseScopeAuthority, 0, numScopes)
		localLeases := make([]SyncLease, 0, numScopes*leasesPerScope)
		peerLeases := make([]SyncLease, 0, numScopes*leasesPerScope)

		for i := 0; i < numScopes; i++ {
			cidr := fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)
			rg := i + 1
			served := i%2 == 0
			localScopes = append(localScopes, LeaseScopeAuthority{
				Family: 4, CIDR: cidr, RGID: rg, Served: served,
			})
			peerScopes = append(peerScopes, LeaseScopeAuthority{
				Family: 4, CIDR: cidr, RGID: rg, Generation: 9, Served: true, Applied: true,
			})
			for j := 1; j <= leasesPerScope; j++ {
				localLeases = append(localLeases, SyncLease{
					Family: 4, Address: fmt.Sprintf("10.%d.%d.%d", i/250, i%250, j),
					ValidLife: 100, HWAddress: fmt.Sprintf("aa:%02x:%02x", i, j),
				})
				peerLeases = append(peerLeases, SyncLease{
					Family: 4, Address: fmt.Sprintf("10.%d.%d.%d", i/250, i%250, 100+j),
					ValidLife: 100, HWAddress: fmt.Sprintf("bb:%02x:%02x", i, j),
				})
			}
		}

		prefixParses.Store(0)
		addrParses.Store(0)
		got := mergeLeasesByAuthority(
			localLeases,
			LeaseSyncSnapshot{Received: true, Generation: 9, Leases: peerLeases, Scopes: peerScopes},
			4,
			LeaseSyncAuthority{Scopes: localScopes},
			true,
		)
		wantLen := (numScopes / 2) * 2 * leasesPerScope
		if len(got) != wantLen {
			t.Fatalf("merged len = %d, want %d (numScopes=%d, leasesPerScope=%d)", len(got), wantLen, numScopes, leasesPerScope)
		}
		return prefixParses.Load(), addrParses.Load()
	}

	cidr16, ip16 := measure(16, 4)
	cidr64, ip64 := measure(64, 4)

	// Strictly linear: each local scope + each peer scope parsed once (2*N).
	if cidr16 != 32 {
		t.Fatalf("#19893: cidr parses for 16 scopes = %d, want 32 (1 per local + 1 per peer)", cidr16)
	}
	if cidr64 != 128 {
		t.Fatalf("#19893: cidr parses for 64 scopes = %d, want 128 (4x of 16-scope count, not 16x quadratic)", cidr64)
	}
	// Each lease address parsed at most once across local + peer rows (2 * N * leasesPerScope).
	if ip16 != 16*4*2 {
		t.Fatalf("#19893: addr parses for 16*4*2 leases = %d, want %d", ip16, 16*4*2)
	}
	if ip64 != 64*4*2 {
		t.Fatalf("#19893: addr parses for 64*4*2 leases = %d, want %d", ip64, 64*4*2)
	}
}

func TestMergeLeasesByAuthorityIndexSemanticsEquivalence19893(t *testing.T) {
	t.Run("OverlappingPrefixLongestMatchWins", func(t *testing.T) {
		local := []SyncLease{
			{Family: 4, Address: "10.1.2.10", ValidLife: 100, HWAddress: "aa:01"}, // in /24 (served=true)
			{Family: 4, Address: "10.1.3.10", ValidLife: 100, HWAddress: "aa:02"}, // in /16 only (served=false)
		}
		peer := LeaseSyncSnapshot{
			Received:   true,
			Generation: 5,
			Leases: []SyncLease{
				{Family: 4, Address: "10.1.2.20", ValidLife: 100, HWAddress: "bb:01"},
				{Family: 4, Address: "10.1.3.20", ValidLife: 100, HWAddress: "bb:02"},
			},
			Scopes: []LeaseScopeAuthority{
				{Family: 4, CIDR: "10.1.0.0/16", RGID: 1, Generation: 5, Served: true, Applied: true},
				{Family: 4, CIDR: "10.1.2.0/24", RGID: 2, Generation: 5, Served: true, Applied: true},
			},
		}
		authority := LeaseSyncAuthority{Scopes: []LeaseScopeAuthority{
			{Family: 4, CIDR: "10.1.0.0/16", RGID: 1, Served: false},
			{Family: 4, CIDR: "10.1.2.0/24", RGID: 2, Served: true},
		}}
		got := mergeLeasesByAuthority(local, peer, 4, authority, true)
		if !containsLeaseAddress10170(got, "10.1.2.10") || !containsLeaseAddress10170(got, "10.1.2.20") {
			t.Fatalf("expected /24 served leases retained, got %#v", got)
		}
		if containsLeaseAddress10170(got, "10.1.3.10") || containsLeaseAddress10170(got, "10.1.3.20") {
			t.Fatalf("expected unserved /16-only leases excluded, got %#v", got)
		}
	})

	t.Run("DuplicateIdenticalLocalPrefixIsAmbiguousAndConservative", func(t *testing.T) {
		local := []SyncLease{
			{Family: 4, Address: "10.2.2.10", ValidLife: 100, HWAddress: "aa:01"},
		}
		peer := LeaseSyncSnapshot{
			Received:   true,
			Generation: 5,
			Leases: []SyncLease{
				{Family: 4, Address: "10.2.2.20", ValidLife: 100, HWAddress: "bb:01"},
			},
			Scopes: []LeaseScopeAuthority{
				{Family: 4, CIDR: "10.2.2.0/24", RGID: 1, Generation: 5, Served: true, Applied: true},
			},
		}
		// Non-canonical duplicate of same /24 prefix makes local scope ambiguous.
		authority := LeaseSyncAuthority{Scopes: []LeaseScopeAuthority{
			{Family: 4, CIDR: "10.2.2.0/24", RGID: 1, Served: false},
			{Family: 4, CIDR: "10.2.2.99/24", RGID: 1, Served: false},
		}}
		got := mergeLeasesByAuthority(local, peer, 4, authority, true)
		if len(got) != 2 {
			t.Fatalf("ambiguous duplicate local scope must keep conservative union, got %#v", got)
		}
	})

	t.Run("NegativeProofExcludesStalePeerRowsIncludingIPv6", func(t *testing.T) {
		local := []SyncLease{
			{Family: 6, Address: "2001:db8:1::10", ValidLife: 100, DUID: "01", IAID: 1},
		}
		peer := LeaseSyncSnapshot{
			Received:   true,
			Generation: 6,
			Leases: []SyncLease{
				{Family: 6, Address: "2001:db8:1::20", ValidLife: 100, DUID: "02", IAID: 1},
				{Family: 6, Address: "2001:db8:2::20", ValidLife: 100, DUID: "03", IAID: 1},
			},
			Scopes: []LeaseScopeAuthority{
				{Family: 6, CIDR: "2001:db8:1::/64", RGID: 1, Generation: 6, Served: false, Applied: false},
				{Family: 6, CIDR: "2001:db8:2::/64", RGID: 2, Generation: 6, Served: true, Applied: true},
			},
		}
		authority := LeaseSyncAuthority{Scopes: []LeaseScopeAuthority{
			{Family: 6, CIDR: "2001:db8:1::/64", RGID: 1, Served: true},
			{Family: 6, CIDR: "2001:db8:2::/64", RGID: 2, Served: true},
		}}
		got := mergeLeasesByAuthority(local, peer, 6, authority, true)
		if containsLeaseAddress10170(got, "2001:db8:1::20") {
			t.Fatalf("negative-proof peer lease survived exclusion: %#v", got)
		}
		if !containsLeaseAddress10170(got, "2001:db8:1::10") || !containsLeaseAddress10170(got, "2001:db8:2::20") {
			t.Fatalf("expected live local and positive-proof peer rows preserved, got %#v", got)
		}
	})
}
