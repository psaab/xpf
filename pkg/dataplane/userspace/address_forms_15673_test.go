package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #15673: range/wildcard/dns address-book entries must publish ALL their
// usable prefixes in the wire book row, not just the first.

func TestAddressFormsPublishAllPrefixes15673(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.AddressBook = &config.AddressBook{
		Addresses: map[string]*config.Address{
			"rng":    {Name: "rng", ExpandedPrefixes: []string{"192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32"}},
			"dnsent": {Name: "dnsent", DNSName: "api.example.com", DNSAddresses: []string{"203.0.113.10/32", "2001:db8::10/128"}},
		},
		AddressSets: map[string]*config.AddressSet{},
	}
	books, nameToID, err := buildAddressBookTable(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = nameToID
	var rngRow *AddressBookSnapshot
	for i := range books {
		if books[i].Name == "rng" {
			rngRow = &books[i]
		}
	}
	// Names sharing content buckets may merge; fall back to prefix search.
	if rngRow == nil {
		for i := range books {
			if len(books[i].PrefixesV4) == 3 {
				rngRow = &books[i]
			}
		}
	}
	if rngRow == nil || len(rngRow.PrefixesV4) != 3 {
		t.Fatalf("range entry must publish 3 prefixes, got %+v", books)
	}
	foundV4, foundV6 := false, false
	for _, b := range books {
		for _, p := range b.PrefixesV4 {
			if p == "203.0.113.10/32" {
				foundV4 = true
			}
		}
		for _, p := range b.PrefixesV6 {
			if p == "2001:db8::10/128" {
				foundV6 = true
			}
		}
	}
	if !foundV4 || !foundV6 {
		t.Fatalf("dns entry prefixes not published: v4=%v v6=%v books=%+v", foundV4, foundV6, books)
	}
	// Live snapshot builder path: a policy referencing "rng" and "dnsent"
	// binds the rule's book IDs to the published AddressBooks rows carrying
	// every expanded prefix, with no fail-closed sentinel.
	cfg.Security.Policies = []*config.ZonePairPolicies{{
		FromZone: "trust",
		ToZone:   "untrust",
		Policies: []*config.Policy{{
			Name: "allow-forms",
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"rng"},
				DestinationAddresses: []string{"dnsent"},
				Applications:         []string{"any"},
			},
			Action: config.PolicyPermit,
		}},
	}}
	snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("buildSnapshot: %v", err)
	}
	if len(snap.Policies) != 1 {
		t.Fatalf("snapshot policies = %d, want 1", len(snap.Policies))
	}
	rule := snap.Policies[0]
	if len(rule.SourceBookIDs) != 1 || rule.SourceBookIDs[0] != nameToID["rng"] {
		t.Fatalf("rule SourceBookIDs = %v, want [%d]", rule.SourceBookIDs, nameToID["rng"])
	}
	if len(rule.DestinationBookIDs) != 1 || rule.DestinationBookIDs[0] != nameToID["dnsent"] {
		t.Fatalf("rule DestinationBookIDs = %v, want [%d]", rule.DestinationBookIDs, nameToID["dnsent"])
	}
	if len(rule.SourceLiterals) != 0 || len(rule.SourceAddresses) != 0 ||
		len(rule.DestinationLiterals) != 0 || len(rule.DestinationAddresses) != 0 {
		t.Fatalf("unexpected literals/legacy addrs on book-backed rule: src=(%v,%v) dst=(%v,%v)",
			rule.SourceLiterals, rule.SourceAddresses, rule.DestinationLiterals, rule.DestinationAddresses)
	}
	bookByID := make(map[uint32]AddressBookSnapshot, len(snap.AddressBooks))
	for _, b := range snap.AddressBooks {
		bookByID[b.ID] = b
	}
	if got := bookByID[rule.SourceBookIDs[0]]; len(got.PrefixesV4) != 3 {
		t.Fatalf("snapshot rng book row = %+v, want 3 v4 prefixes", got)
	}
	if got := bookByID[rule.DestinationBookIDs[0]]; len(got.PrefixesV4) != 1 || len(got.PrefixesV6) != 1 {
		t.Fatalf("snapshot dnsent book row = %+v, want 1 v4 + 1 v6 prefix", got)
	}
	// expandBookNameRecursive (NAT path) returns all.
	natVals, unknown := expandBookNameRecursive(cfg.Security.AddressBook, nil, nil, "dnsent", map[string]bool{}, 0)
	if unknown || len(natVals) != 2 {
		t.Fatalf("NAT expand dnsent = %v unknown=%v, want 2", natVals, unknown)
	}
}
