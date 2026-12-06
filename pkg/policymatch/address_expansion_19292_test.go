package policymatch

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19292 (R1 Seat 2): a deep diamond address-set DAG over a wide IPv6
// range-address (~250 CIDRs) must expand in linear O(V+E) time with
// deduplicated prefixes and cache the parsed resolvedAddressToken on
// policyQuerySnapshot across concurrent Match calls while preserving exact
// FeedPublicationDebt accounting.
func TestDiamondAddressSetDAGBounded19292(t *testing.T) {
	lines := append(baseZoneLines19292(),
		// Wide IPv6 range expanding to many minimal-cover CIDRs.
		"set security address-book global address wide-v6 range-address 2001:db8:1::1 to 2001:db8:1:ffff:ffff:ffff:ffff:fffe",
		"set security address-book global address-set lvl-0 address wide-v6",
	)
	const depth = 24
	for i := 1; i <= depth; i++ {
		prevA := fmt.Sprintf("lvl-%da", i-1)
		prevB := fmt.Sprintf("lvl-%db", i-1)
		if i == 1 {
			lines = append(lines,
				"set security address-book global address-set lvl-1a address-set lvl-0",
				"set security address-book global address-set lvl-1b address-set lvl-0",
			)
			continue
		}
		curA := fmt.Sprintf("lvl-%da", i)
		curB := fmt.Sprintf("lvl-%db", i)
		lines = append(lines,
			fmt.Sprintf("set security address-book global address-set %s address-set %s", curA, prevA),
			fmt.Sprintf("set security address-book global address-set %s address-set %s", curA, prevB),
			fmt.Sprintf("set security address-book global address-set %s address-set %s", curB, prevA),
			fmt.Sprintf("set security address-book global address-set %s address-set %s", curB, prevB),
		)
	}
	root := fmt.Sprintf("lvl-%da", depth)
	lines = append(lines,
		"set security policies from-zone trust to-zone untrust policy deny-dag match source-address "+root,
		"set security policies from-zone trust to-zone untrust policy deny-dag match destination-address any",
		"set security policies from-zone trust to-zone untrust policy deny-dag match application any",
		"set security policies from-zone trust to-zone untrust policy deny-dag then deny",
		"set security policies from-zone trust to-zone untrust policy permit-all match source-address any",
		"set security policies from-zone trust to-zone untrust policy permit-all match destination-address any",
		"set security policies from-zone trust to-zone untrust policy permit-all match application any",
		"set security policies from-zone trust to-zone untrust policy permit-all then permit",
	)

	// Use lenient compile so the 24-level diamond DAG (above strict's depth-5
	// cap, reachable via lenient/peer-sync load) exercises Match directly.
	cfg := compileLenientConfig19292(t, lines)
	wantPrefixes := len(cfg.Security.AddressBook.Addresses["wide-v6"].UsableValues())
	if wantPrefixes < 32 {
		t.Fatalf("premise: wide-v6 range expected >=32 minimal CIDRs, got %d", wantPrefixes)
	}

	start := time.Now()
	res := Match(cfg, query19292("2001:db8:1::42", "2001:db8:2::10"))
	elapsed := time.Since(start)
	if res.ContentRejected || !res.Matched || res.Action != config.PolicyDeny || res.PolicyName != "deny-dag" {
		t.Fatalf("diamond DAG match failed: %+v", res)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("diamond DAG took %v (exponential walk regression)", elapsed)
	}

	// Verify snapshot tokenCache holds the deduplicated prefixes (not 2^depth copies).
	snap, hit := querySnapshotFor(cfg, nil)
	if !hit {
		t.Fatal("expected querySnapshotFor cache hit")
	}
	tok, ok := snap.loadToken(root)
	if !ok {
		t.Fatalf("expected snapshot tokenCache to contain %q", root)
	}
	if len(tok.v6nets) != wantPrefixes {
		t.Fatalf("deduped v6 prefix count = %d, want %d", len(tok.v6nets), wantPrefixes)
	}

	// Concurrent Match calls against the shared cached snapshot must be race-free.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			inRange := Match(cfg, query19292("2001:db8:1::99", "2001:db8:2::10"))
			if !inRange.Matched || inRange.Action != config.PolicyDeny || inRange.PolicyName != "deny-dag" {
				t.Errorf("goroutine %d in-range = %+v, want deny-dag", i, inRange)
			}
			outRange := Match(cfg, query19292("2001:db8:9::99", "2001:db8:2::10"))
			if !outRange.Matched || outRange.Action != config.PolicyPermit || outRange.PolicyName != "permit-all" {
				t.Errorf("goroutine %d out-range = %+v, want permit-all", i, outRange)
			}
		}(g)
	}
	wg.Wait()

	// FeedPublicationDebt accounting must remain exact on snapshot tokenCache hits.
	debtCfg := cfgWith(config.SecurityConfig{
		DefaultPolicy: config.PolicyDeny,
		AddressBook: &config.AddressBook{
			Addresses: map[string]*config.Address{
				"leaf": {Name: "leaf", Value: "198.51.100.1/32"},
			},
			AddressSets: map[string]*config.AddressSet{
				"outer": {Name: "outer", Addresses: []string{"leaf", "feed-member"}},
			},
		},
		DynamicAddress: config.DynamicAddressConfig{
			AddressBindings: map[string]*config.AddressBinding{
				"feed-member": {Name: "feed-member", FeedNames: []string{"threat-feed"}},
			},
		},
		Policies: []*config.ZonePairPolicies{
			zonePair("trust", "untrust", &config.Policy{
				Name:   "deny-outer",
				Action: config.PolicyDeny,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"outer"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
				},
			}),
		},
	}, config.ApplicationsConfig{})
	overlay := map[string][]string{"feed-member": {"198.51.100.2/32"}}
	// Warm the snapshot tokenCache WITHOUT debt.
	warm := Match(debtCfg, Query{
		FromZone: "trust", ToZone: "untrust", Protocol: "tcp",
		SrcIP: net.ParseIP("198.51.100.2"), DstIP: net.ParseIP("10.0.2.10"), DstPort: PortPtr(443),
		FeedOverlay: overlay,
	})
	if warm.FeedPublicationDebt || !warm.Matched || warm.Action != config.PolicyDeny {
		t.Fatalf("warm query without debt = %+v", warm)
	}
	// Query WITH debt hitting the warmed snapshot tokenCache must still report debt!
	withDebt := Match(debtCfg, Query{
		FromZone: "trust", ToZone: "untrust", Protocol: "tcp",
		SrcIP: net.ParseIP("198.51.100.2"), DstIP: net.ParseIP("10.0.2.10"), DstPort: PortPtr(443),
		FeedOverlay:         overlay,
		FeedPublicationDebt: map[string]bool{"threat-feed": true},
	})
	if !withDebt.FeedPublicationDebt || len(withDebt.FeedPublicationDebtNames) != 1 || withDebt.FeedPublicationDebtNames[0] != "threat-feed" {
		t.Fatalf("cached snapshot hit lost FeedPublicationDebt: %+v", withDebt)
	}
}

// #19292 (R1 Seats 1 & 2): descendant CollidingNames / UnknownMembers taint
// must collapse an enclosing AddressSet (even if feed-bound) to empty, while a
// nil AddressSets[name] slot must preserve live feed overlay prefixes.
func TestExpandBookTaintPropagationAndNilSetFeed19292(t *testing.T) {
	// nil cfg safety for isBookName and expandBookNameWithMemo.
	if isBookName(nil, nil, "missing") {
		t.Fatal("isBookName(nil, nil, missing) = true, want false")
	}
	if !isBookName(nil, map[string][]string{"live": {"192.0.2.1/32"}}, "live") {
		t.Fatal("isBookName(nil, overlay, live) = false, want true")
	}
	if got := expandBookNameWithMemo(nil, nil, "missing", nil, nil); len(got) != 0 {
		t.Fatalf("expandBookNameWithMemo(nil) = %v, want empty", got)
	}

	cfg := cfgWith(config.SecurityConfig{
		AddressBook: &config.AddressBook{
			CollidingNames: map[string]struct{}{"collided": {}},
			Addresses: map[string]*config.Address{
				"good": {Name: "good", Value: "10.0.1.10/32"},
			},
			AddressSets: map[string]*config.AddressSet{
				"nil-set":       nil,
				"bad-unknown":   {Name: "bad-unknown", Addresses: []string{"good"}, UnknownMembers: []string{"bogus-kw"}},
				"outer-unknown": {Name: "outer-unknown", Addresses: []string{"good"}, AddressSets: []string{"bad-unknown"}},
				"outer-collide": {Name: "outer-collide", Addresses: []string{"good", "collided"}},
			},
		},
	}, config.ApplicationsConfig{})

	overlay := map[string][]string{
		"nil-set":       {"198.51.100.5/32"},
		"outer-unknown": {"198.51.100.6/32"},
		"outer-collide": {"198.51.100.7/32"},
	}

	// Nil AddressSets[name] slot must preserve live feed overlay prefixes.
	if got := expandBookNameWithMemo(cfg, overlay, "nil-set", nil, nil); len(got) != 1 || got[0] != "198.51.100.5/32" {
		t.Fatalf("nil AddressSet slot wiped live feed overlay: got %v, want [198.51.100.5/32]", got)
	}
	// Descendant UnknownMembers taints enclosing set (even with live feed) to empty.
	if got := expandBookNameWithMemo(cfg, overlay, "outer-unknown", nil, nil); len(got) != 0 {
		t.Fatalf("descendant UnknownMembers did not taint outer set to empty: got %v", got)
	}
	// Descendant CollidingNames taints enclosing set (even with live feed) to empty.
	if got := expandBookNameWithMemo(cfg, overlay, "outer-collide", nil, nil); len(got) != 0 {
		t.Fatalf("descendant CollidingNames did not taint outer set to empty: got %v", got)
	}
}
