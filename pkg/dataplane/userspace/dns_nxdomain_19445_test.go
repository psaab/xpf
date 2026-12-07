package userspace

import (
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19445 — when an unscoped dns-name transitions to authoritative not-found
// (NXDOMAIN / NODATA, *net.DNSError{IsNotFound: true}), the userspace snapshot
// builder must lower it cleanly to an empty match-none address-book row
// without emitting __unsupported_address__ whole-snapshot refusal (so sibling
// policies remain active and the deleted IP is withdrawn from the dataplane),
// while preserving fail-closed excluded-deny lowering, #17722 quarantine when
// mixed with an unavailable DNS sibling (or static + expired-DNS set), non-
// blackhole SNAT/DNAT behavior, and __unsupported_address__ for tainted forms.
func TestDNSAuthoritativeNotFoundLowersMatchNoneWithoutRefusal19445(t *testing.T) {
	const fqdn = "gone-19445.example.invalid"
	t.Cleanup(config.SeedDNSAnswerCacheForTest(fqdn, "", nil))

	notFound := false
	restore := config.SetLookupAddressDNSNameForTest(func(name string) ([]string, error) {
		if notFound {
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		return []string{"203.0.113.77"}, nil
	})
	t.Cleanup(restore)

	cfg := dnsCfg16595(&config.Address{Name: "bad", DNSName: fqdn})
	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "trust", ToZone: "untrust", Policies: []*config.Policy{
			{
				Name: "permit-dyn",
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"bad"},
					Applications:         []string{"any"},
				},
				Action: config.PolicyPermit,
			},
			{
				Name: "deny-dyn",
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"bad"},
					Applications:         []string{"any"},
				},
				Action: config.PolicyDeny,
			},
			{
				Name: "deny-excl-dyn",
				Match: config.PolicyMatch{
					SourceAddresses:            []string{"good"},
					DestinationAddresses:       []string{"bad"},
					DestinationAddressExcluded: true,
					Applications:               []string{"good-tcp"},
				},
				Action: config.PolicyDeny,
			},
			{
				Name: "permit-excl-dyn",
				Match: config.PolicyMatch{
					SourceAddresses:            []string{"good"},
					DestinationAddresses:       []string{"bad"},
					DestinationAddressExcluded: true,
					Applications:               []string{"good-tcp"},
				},
				Action: config.PolicyPermit,
			},
			{
				Name: "permit-good",
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"good"},
					Applications:         []string{"good-tcp"},
				},
				Action: config.PolicyPermit,
			},
		}},
	}

	config.RefreshDNSAddressBooks(cfg)
	beforeSnap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("before buildSnapshot: %v", err)
	}
	beforeBookID := beforeSnap.Policies[0].DestinationBookIDs[0]
	beforeRow := bookRowByID19252(beforeSnap.AddressBooks, beforeBookID)
	if beforeRow == nil || !reflect.DeepEqual(beforeRow.PrefixesV4, []string{"203.0.113.77/32"}) {
		t.Fatalf("before row = %+v, want [203.0.113.77/32]", beforeRow)
	}

	// Transition to authoritative NXDOMAIN/NODATA.
	notFound = true
	refreshed := cfg.CloneForDNSRefresh()
	config.RefreshDNSAddressBooks(refreshed)
	addr := refreshed.Security.AddressBook.Addresses["bad"]
	if addr == nil || !addr.HasSuccessfulEmptyDNS() || addr.DNSLookupFailed || addr.DNSUnresolved {
		t.Fatalf("after NXDOMAIN addr = %+v, want HasSuccessfulEmptyDNS", addr)
	}

	if reasons := PolicyContentRejectionReasons(refreshed, nil); len(reasons) != 0 {
		t.Fatalf("NXDOMAIN triggered whole-snapshot PolicyContentRejectionReasons: %v", reasons)
	}
	afterSnap, err := buildSnapshot(refreshed, config.UserspaceConfig{}, 2, 0)
	if err != nil {
		t.Fatalf("after buildSnapshot: %v", err)
	}
	if len(afterSnap.Capabilities.PolicyContentRejected) != 0 {
		t.Fatalf("NXDOMAIN triggered PolicyContentRejected: %v", afterSnap.Capabilities.PolicyContentRejected)
	}
	raw, _ := json.Marshal(afterSnap.Policies)
	for _, sentinel := range []string{
		unsupportedAddressSentinel,
		unsupportedApplicationSentinel,
		dnsUnavailableSourceApplicationSentinel,
		dnsUnavailableDestinationApplicationSentinel,
	} {
		if strings.Contains(string(raw), sentinel) {
			t.Fatalf("NXDOMAIN policy snapshot unexpectedly emitted %q: %s", sentinel, raw)
		}
	}

	byName := make(map[string]PolicyRuleSnapshot, len(afterSnap.Policies))
	for _, r := range afterSnap.Policies {
		byName[r.Name] = r
	}

	for _, name := range []string{"permit-dyn", "deny-dyn"} {
		rule := byName[name]
		if len(rule.DestinationBookIDs) != 1 || len(rule.DestinationLiterals) != 0 || len(rule.DestinationAddresses) != 0 {
			t.Fatalf("%s must route via one empty v3 book ID, got %+v", name, rule)
		}
		row := bookRowByID19252(afterSnap.AddressBooks, rule.DestinationBookIDs[0])
		if row == nil || len(row.PrefixesV4) != 0 || len(row.PrefixesV6) != 0 {
			t.Fatalf("%s book row must be empty MatchNone, got %+v", name, row)
		}
		if rule.DestinationBookIDs[0] == beforeBookID {
			t.Fatalf("%s book ID did not change when NXDOMAIN withdrew 203.0.113.77/32", name)
		}
	}

	denyExcl := byName["deny-excl-dyn"]
	if denyExcl.DestinationAddressExcluded || len(denyExcl.DestinationBookIDs) != 0 ||
		!reflect.DeepEqual(denyExcl.DestinationLiterals, []string{"any"}) {
		t.Fatalf("deny-excl-dyn must lower to non-excluded any, got %+v", denyExcl)
	}
	permitExcl := byName["permit-excl-dyn"]
	if !permitExcl.DestinationAddressExcluded || len(permitExcl.DestinationBookIDs) != 1 || len(permitExcl.DestinationLiterals) != 0 {
		t.Fatalf("permit-excl-dyn must stay fail-closed empty excluded book row, got %+v", permitExcl)
	}
}

func TestDNSAuthoritativeNotFoundWithUnavailableSiblingQuarantines19445(t *testing.T) {
	cfg := dnsCfg16595(&config.Address{
		Name:            "bad",
		DNSName:         "servfail-19445.example.invalid",
		DNSLookupFailed: true,
	})
	ab := cfg.Security.AddressBook
	ab.Addresses["gone"] = &config.Address{
		Name:    "gone",
		DNSName: "gone-combo-19445.example.invalid",
	}
	ab.AddressSets = map[string]*config.AddressSet{
		"combo": {Name: "combo", Addresses: []string{"gone", "bad"}},
	}
	cfg.Security.Policies[0].Policies[0].Match.DestinationAddresses = []string{"combo"}

	rules, err := buildPolicySnapshots(cfg)
	if err != nil {
		t.Fatalf("buildPolicySnapshots: %v", err)
	}
	raw, _ := json.Marshal(rules[0])
	if !strings.Contains(string(raw), dnsUnavailableDestinationApplicationSentinel) {
		t.Fatalf("set mixing NXDOMAIN + failed DNS must apply #17722 per-rule quarantine, got %s", raw)
	}
	if strings.Contains(string(raw), unsupportedAddressSentinel) {
		t.Fatalf("set mixing NXDOMAIN + failed DNS must not emit whole-snapshot address sentinel, got %s", raw)
	}
	if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
		t.Fatalf("quarantined combo set must not block snapshot publication, got %v", reasons)
	}
}

// TestMixedStaticAndExpiredDNSAddressSetQuarantinesPerRule19445 pins the
// Seat-2 MAJOR fix: an address-set mixing a static CIDR with a stale-expired
// dns-name must trigger #17722 per-rule quarantine on DENY (and match only the
// static sibling on positive PERMIT), NEVER emitting whole-snapshot
// __unsupported_address__ refusal that would freeze the dataplane on expired
// IPs. Negative control: mixing with an unready dynamic feed still rejects
// whole-snapshot.
func TestMixedStaticAndExpiredDNSAddressSetQuarantinesPerRule19445(t *testing.T) {
	cfg := dnsCfg16595(&config.Address{
		Name:            "bad",
		DNSName:         "expired-mix-19445.example.invalid",
		DNSLookupFailed: true,
	})
	ab := cfg.Security.AddressBook
	ab.AddressSets = map[string]*config.AddressSet{
		"mixed-static-exp": {Name: "mixed-static-exp", Addresses: []string{"good", "bad"}},
	}
	cfg.Security.Policies[0].Policies[0].Match.DestinationAddresses = []string{"mixed-static-exp"}

	rules, err := buildPolicySnapshots(cfg)
	if err != nil {
		t.Fatalf("buildPolicySnapshots: %v", err)
	}
	raw, _ := json.Marshal(rules[0])
	if !strings.Contains(string(raw), dnsUnavailableDestinationApplicationSentinel) {
		t.Fatalf("mixed static+expired-DNS deny must apply #17722 per-rule quarantine, got %s", raw)
	}
	if strings.Contains(string(raw), unsupportedAddressSentinel) {
		t.Fatalf("mixed static+expired-DNS deny must not emit whole-snapshot __unsupported_address__, got %s", raw)
	}
	if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
		t.Fatalf("mixed static+expired-DNS deny blocked snapshot publication: %v", reasons)
	}

	// Positive PERMIT with mixed static+expired-DNS must emit no sentinel and
	// publish only the surviving static prefix.
	cfgPermit := dnsCfg16595(&config.Address{
		Name:            "bad",
		DNSName:         "expired-mix-permit-19445.example.invalid",
		DNSLookupFailed: true,
	})
	cfgPermit.Security.AddressBook.AddressSets = map[string]*config.AddressSet{
		"mixed-static-exp": {Name: "mixed-static-exp", Addresses: []string{"good", "bad"}},
	}
	cfgPermit.Security.Policies[0].Policies[0].Action = config.PolicyPermit
	cfgPermit.Security.Policies[0].Policies[0].Match.DestinationAddresses = []string{"mixed-static-exp"}
	snap, err := buildSnapshot(cfgPermit, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("buildSnapshot permit: %v", err)
	}
	if reasons := PolicyContentRejectionReasons(cfgPermit, nil); len(reasons) != 0 {
		t.Fatalf("mixed static+expired-DNS permit rejected: %v", reasons)
	}
	row := bookRowByID19252(snap.AddressBooks, snap.Policies[0].DestinationBookIDs[0])
	if row == nil || !reflect.DeepEqual(row.PrefixesV4, []string{"10.0.0.5/32"}) {
		t.Fatalf("mixed static+expired-DNS permit row = %+v, want [10.0.0.5/32]", row)
	}

	// Negative control: mixing expired-DNS with an unready dynamic-feed binding
	// (even with a same-named static entry) must still fail closed whole-snapshot.
	cfgFeed := dnsCfg16595(&config.Address{
		Name:            "bad",
		DNSName:         "expired-feed-19445.example.invalid",
		DNSLookupFailed: true,
	})
	cfgFeed.Security.AddressBook.Addresses["unready-feed"] = &config.Address{Name: "unready-feed", Value: "10.9.9.9/32"}
	cfgFeed.Security.DynamicAddress.AddressBindings = map[string]*config.AddressBinding{
		"unready-feed": {Name: "unready-feed", FeedNames: []string{"threat"}},
	}
	cfgFeed.Security.AddressBook.AddressSets = map[string]*config.AddressSet{
		"mixed-feed-exp": {Name: "mixed-feed-exp", Addresses: []string{"unready-feed", "bad"}},
	}
	cfgFeed.Security.Policies[0].Policies[0].Match.DestinationAddresses = []string{"mixed-feed-exp"}
	if reasons := PolicyContentRejectionReasons(cfgFeed, nil); len(reasons) == 0 {
		t.Fatal("mixed unready-feed + expired-DNS set must still fail closed whole-snapshot")
	}
}

// TestNATAuthoritativeEmptyAndExpiredDNSNoBlackhole19445 pins the Seat-2
// BLOCKER fix for SNAT and DNAT:
//   - authoritative NXDOMAIN/NODATA in SNAT/DNAT never poisons the closure:
//     pure-NXDOMAIN SNAT keeps constrained never-match fallback (NOT destAddrs=nil
//     wildcard drop!), and mixed {static, NXDOMAIN} SNAT/DNAT keeps enforcing the
//     healthy static sibling;
//   - stale-expired DNS on a translate SNAT rule uses the constrained never-match
//     fallback so unrelated subsequent SNAT rules stay reachable, while an `off`
//     exemption with expired DNS still fails closed via LenientMatchDropped.
func TestNATAuthoritativeEmptyAndExpiredDNSNoBlackhole19445(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust":   {Name: "trust", Interfaces: []string{"reth1"}},
		"untrust": {Name: "untrust", Interfaces: []string{"reth0.80"}},
	}
	cfg.Security.AddressBook = &config.AddressBook{
		Addresses: map[string]*config.Address{
			"static-dst": {Name: "static-dst", Value: "198.51.100.5/32"},
			"gone-dns":   {Name: "gone-dns", DNSName: "nat-gone-19445.example.invalid"},
			"exp-dns":    {Name: "exp-dns", DNSName: "nat-exp-19445.example.invalid", DNSLookupFailed: true},
		},
		AddressSets: map[string]*config.AddressSet{
			"mixed-gone": {Name: "mixed-gone", Addresses: []string{"static-dst", "gone-dns"}},
		},
	}
	cfg.Security.NAT.Source = []*config.NATRuleSet{
		{
			Name:     "rs-snat",
			FromZone: "trust",
			ToZone:   "untrust",
			Rules: []*config.NATRule{
				{
					Name:  "snat-gone",
					Match: config.NATMatch{SourceAddresses: []string{"10.0.0.0/24"}, DestinationAddressNames: []string{"gone-dns"}},
					Then:  config.NATThen{Type: config.NATSource, Interface: true},
				},
				{
					Name:  "snat-mixed-gone",
					Match: config.NATMatch{SourceAddresses: []string{"10.0.0.0/24"}, DestinationAddressNames: []string{"mixed-gone"}},
					Then:  config.NATThen{Type: config.NATSource, Interface: true},
				},
				{
					Name:  "snat-expired",
					Match: config.NATMatch{SourceAddresses: []string{"10.0.0.0/24"}, DestinationAddressNames: []string{"exp-dns"}},
					Then:  config.NATThen{Type: config.NATSource, Interface: true},
				},
				{
					Name:  "snat-expired-off",
					Match: config.NATMatch{SourceAddresses: []string{"10.0.0.0/24"}, DestinationAddressNames: []string{"exp-dns"}},
					Then:  config.NATThen{Type: config.NATSource, Off: true},
				},
				{
					Name:  "snat-fallback",
					Match: config.NATMatch{SourceAddresses: []string{"10.0.0.0/24"}, DestinationAddresses: []string{"0.0.0.0/0"}},
					Then:  config.NATThen{Type: config.NATSource, Interface: true},
				},
			},
		},
	}
	cfg.Security.NAT.Destination = &config.DestinationNATConfig{
		Pools: map[string]*config.NATPool{
			"dp": {Name: "dp", Address: "10.0.0.50/32"},
		},
		RuleSets: []*config.NATRuleSet{
			{
				Name:     "rs-dnat",
				FromZone: "untrust",
				Rules: []*config.NATRule{
					{
						Name:  "dnat-gone",
						Match: config.NATMatch{DestinationAddressName: "gone-dns"},
						Then:  config.NATThen{Type: config.NATDestination, PoolName: "dp"},
					},
					{
						Name:  "dnat-mixed-gone",
						Match: config.NATMatch{DestinationAddressName: "mixed-gone"},
						Then:  config.NATThen{Type: config.NATDestination, PoolName: "dp"},
					},
				},
			},
		},
	}

	snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("buildSnapshot: %v", err)
	}

	snatByName := make(map[string]SourceNATRuleSnapshot)
	for _, r := range snap.SourceNAT {
		snatByName[r.Name] = r
	}
	if r := snatByName["snat-gone"]; r.LenientMatchDropped || !reflect.DeepEqual(r.DestinationAddresses, []string{natUnresolvedAddressNamePrefix + "gone-dns"}) {
		t.Fatalf("snat-gone must use constrained match-none without LenientMatchDropped, got %+v", r)
	}
	if r := snatByName["snat-mixed-gone"]; r.LenientMatchDropped || !reflect.DeepEqual(r.DestinationAddresses, []string{"198.51.100.5/32"}) {
		t.Fatalf("snat-mixed-gone must preserve static sibling without poisoning, got %+v", r)
	}
	if r := snatByName["snat-expired"]; r.LenientMatchDropped || !reflect.DeepEqual(r.DestinationAddresses, []string{natUnresolvedAddressNamePrefix + "exp-dns"}) {
		t.Fatalf("snat-expired translate rule must not blackhole siblings via LenientMatchDropped, got %+v", r)
	}
	if r := snatByName["snat-expired-off"]; !r.LenientMatchDropped {
		t.Fatalf("snat-expired-off exemption must remain fail-closed LenientMatchDropped=true, got %+v", r)
	}
	if r := snatByName["snat-fallback"]; r.LenientMatchDropped {
		t.Fatalf("snat-fallback must stay clean, got %+v", r)
	}

	var foundMixedDNAT bool
	for _, d := range snap.DestinationNAT {
		switch d.Name {
		case "dnat-gone":
			if d.LenientMatchDropped {
				t.Fatalf("dnat-gone must not set LenientMatchDropped, got %+v", d)
			}
		case "dnat-mixed-gone":
			if d.DestinationAddress == "198.51.100.5" {
				foundMixedDNAT = true
				if d.LenientMatchDropped {
					t.Fatalf("dnat-mixed-gone static sibling poisoned by NXDOMAIN member: %+v", d)
				}
			}
		}
	}
	if !foundMixedDNAT {
		t.Fatalf("dnat-mixed-gone missing static sibling 198.51.100.5 entry: %+v", snap.DestinationNAT)
	}
}
