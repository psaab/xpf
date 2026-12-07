package policymatch

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #16687: the policymatch query-snapshot cache was keyed only on the
// config pointer (+ feed digest). An in-place DNS answer change on the
// same published pointer — the apply-path write this issue removes —
// left the cached query snapshot stale (serving stale token expansions or
// rejection verdicts across DNS transitions).
//
// FAIL-ON-REVERT: dropping the dnsDigest term from querySnapshotFor
// makes the after-recovery query below hit the pointer-keyed empty-DNS
// snapshot (snapAfter == snapBefore) and keep returning default-deny
// instead of allow-svc permit.

func dnsCacheConfig16687() *config.Config {
	return cfgWith(config.SecurityConfig{
		DefaultPolicy: config.PolicyDeny,
		AddressBook: &config.AddressBook{
			Addresses: map[string]*config.Address{
				"svc": {Name: "svc", DNSName: "svc.example.com"},
			},
		},
		Policies: []*config.ZonePairPolicies{
			zonePair("trust", "untrust", &config.Policy{
				Name: "allow-svc",
				Match: config.PolicyMatch{
					DestinationAddresses: []string{"svc"},
					Applications:         []string{"any"},
				},
				Action: config.PolicyPermit,
			}),
		},
	}, config.ApplicationsConfig{})
}

func TestPolicymatchCacheKeysOnDNSAnswers16687(t *testing.T) {
	cfg := dnsCacheConfig16687()
	q := Query{
		FromZone: "trust", ToZone: "untrust", Protocol: "tcp",
		SrcIP: net.ParseIP("10.0.1.5"), DstIP: net.ParseIP("198.51.100.20"), DstPort: PortPtr(443),
	}

	// #19445: authoritative-empty dns-name (no usable prefixes, not failed,
	// not unresolved) lowers cleanly to match-none (not ContentRejected), so
	// allow-svc matches nothing and traffic falls through to default-deny.
	before := Match(cfg, q)
	if before.ContentRejected || before.Matched || !before.DefaultUsed || before.Action != config.PolicyDeny {
		t.Fatalf("premise: authoritative-empty dns config must match nothing (default-deny), got %+v", before)
	}
	snapBefore, hit := querySnapshotFor(cfg, nil)
	if !hit {
		t.Fatal("premise: first Match must populate the query snapshot cache")
	}

	// In-place recovery on the SAME pointer (the pre-#16687 apply-path
	// write shape): the answer arrives without a new generation.
	svc := cfg.Security.AddressBook.Addresses["svc"]
	svc.DNSAddresses = []string{"198.51.100.20/32"}
	snapAfter, hit := querySnapshotFor(cfg, nil)
	if hit {
		t.Fatal("stale cache: querySnapshotFor hit after in-place DNS recovery on the same pointer (#16687)")
	}
	if snapAfter == snapBefore {
		t.Fatal("stale cache: querySnapshotFor returned prior empty-DNS snapshot after in-place recovery (#16687)")
	}

	after := Match(cfg, q)
	if after.ContentRejected {
		t.Fatalf("stale cache: ContentRejected=true after in-place DNS recovery on the same pointer; reasons=%v (#16687)", after.ContentRejectionReasons)
	}
	// #19292: policymatch expands address-book entries through
	// addr.UsableValues(), so after in-place DNS recovery the simulator must
	// BOTH clear ContentRejected and match the recovered allow-svc permit.
	if !after.Matched || after.Action != config.PolicyPermit || after.PolicyName != "allow-svc" {
		t.Fatalf("recovered config must match allow-svc permit via UsableValues, got %+v", after)
	}

	// Control: a fresh pointer with identical content agrees on both
	// acceptance and matched verdict.
	fresh := dnsCacheConfig16687()
	fresh.Security.AddressBook.Addresses["svc"].DNSAddresses = []string{"198.51.100.20/32"}
	if got := Match(fresh, q); got.ContentRejected || !got.Matched || got.Action != config.PolicyPermit || got.PolicyName != "allow-svc" {
		t.Fatalf("fresh-pointer control diverged: %+v", got)
	}

	// Reverse direction: withdrawing the answer on the same pointer must
	// select the empty-DNS snapshot (not after's cached permit snapshot) and
	// fall back to match-none default-deny.
	svc.DNSAddresses = nil
	if snapWithdrawn, _ := querySnapshotFor(cfg, nil); snapWithdrawn == snapAfter {
		t.Fatal("stale cache: querySnapshotFor reused recovered permit snapshot after in-place DNS withdrawal (#16687)")
	}
	withdrawn := Match(cfg, q)
	if withdrawn.ContentRejected || withdrawn.Matched || !withdrawn.DefaultUsed || withdrawn.Action != config.PolicyDeny {
		t.Fatalf("stale cache: expected default-deny after in-place DNS withdrawal on the same pointer; got %+v (#16687/#19445)", withdrawn)
	}
}

// TestDNSAnswersDigestDistinguishes16687 pins the digest itself:
// identical content digests equal (cache may hit), any answer or
// failure-flag change digests differ (cache must miss), and a DNS-less
// config is stable.
func TestDNSAnswersDigestDistinguishes16687(t *testing.T) {
	a := dnsCacheConfig16687()
	b := dnsCacheConfig16687()
	if config.DNSAnswersDigest(a) != config.DNSAnswersDigest(b) {
		t.Fatal("identical empty DNS state digested differently")
	}
	a.Security.AddressBook.Addresses["svc"].DNSAddresses = []string{"198.51.100.20/32"}
	if config.DNSAnswersDigest(a) == config.DNSAnswersDigest(b) {
		t.Fatal("answer change did not change the DNS digest")
	}
	b.Security.AddressBook.Addresses["svc"].DNSAddresses = []string{"198.51.100.20/32"}
	if config.DNSAnswersDigest(a) != config.DNSAnswersDigest(b) {
		t.Fatal("identical recovered DNS state digested differently")
	}
	b.Security.AddressBook.Addresses["svc"].DNSLookupFailed = true
	if config.DNSAnswersDigest(a) == config.DNSAnswersDigest(b) {
		t.Fatal("DNSLookupFailed change did not change the DNS digest")
	}
	b.Security.AddressBook.Addresses["svc"].DNSLookupFailed = false
	b.Security.AddressBook.Addresses["svc"].DNSUnresolved = true
	if config.DNSAnswersDigest(a) == config.DNSAnswersDigest(b) {
		t.Fatal("DNSUnresolved change did not change the DNS digest")
	}
	plain := cacheTestConfig11010(config.PolicyPermit)
	if config.DNSAnswersDigest(plain) != config.DNSAnswersDigest(cacheTestConfig11010(config.PolicyDeny)) {
		t.Fatal("DNS-less configs with different policies must share the empty DNS digest (policy is not DNS state)")
	}
	if config.DNSAnswersDigest(nil) == config.DNSAnswersDigest(a) {
		t.Fatal("nil config must not alias a populated DNS digest")
	}
}
