package userspace

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19252 — a family-scoped dns-name (ipv4-only / ipv6-only) whose successful
// DNS lookup yields zero records of the requested family must lower cleanly to
// documented match-none (empty address-book row, no __unsupported_address__
// whole-snapshot sentinel, empty PolicyContentRejectionReasons), while
// preserving #17722/#16595 fail-closed handling for genuine DNS-unavailable
// entries and __unsupported_address__ for truly unsupported/tainted forms.

func bookRowByID19252(books []AddressBookSnapshot, id uint32) *AddressBookSnapshot {
	for i := range books {
		if books[i].ID == id {
			return &books[i]
		}
	}
	return nil
}

func compileLenient19252(t *testing.T, body string) *config.Config {
	t.Helper()
	p := config.NewParser(body)
	tree, errs := p.Parse()
	if len(errs) > 0 {
		t.Fatalf("parse config: %v", errs)
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	return cfg
}

// TestSuccessfulFamilyEmptyDNSSeededCacheMatchNone19252 pins the primary #19252
// acceptance criterion: seeding SeedDNSAnswerCacheForTest("svc.example",
// "ipv6-only", nil) on a policy referencing that dns-name emits no
// unsupportedAddressSentinel, keeps PolicyContentRejectionReasons empty, and
// routes the rule to an empty address-book row (v3 MatchNone, never MatchAny).
func TestSuccessfulFamilyEmptyDNSSeededCacheMatchNone19252(t *testing.T) {
	restore := config.SeedDNSAnswerCacheForTest("svc.example", "ipv6-only", nil)
	t.Cleanup(restore)

	cfg := compileLenient19252(t, `
security {
	zones {
		security-zone trust {
			interfaces { reth1; }
		}
		security-zone untrust {
			interfaces { reth0.80; }
		}
	}
	address-book {
		global {
			address svc-v6 { dns-name svc.example { ipv6-only; } }
			address good 10.0.0.5/32;
		}
	}
	policies {
		from-zone trust to-zone untrust {
			policy allow-svc {
				match {
					source-address any;
					destination-address svc-v6;
					application any;
				}
				then { permit; }
			}
			policy allow-good {
				match {
					source-address any;
					destination-address good;
					application any;
				}
				then { permit; }
			}
		}
	}
}
`)

	addr := cfg.Security.AddressBook.Addresses["svc-v6"]
	if addr == nil || !addr.HasSuccessfulFamilyEmptyDNS() {
		t.Fatalf("precondition: svc-v6 must be successful family-empty, got %+v", addr)
	}

	rules, err := buildPolicySnapshots(cfg)
	if err != nil {
		t.Fatalf("buildPolicySnapshots: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(rules))
	}
	raw, _ := json.Marshal(rules)
	for _, sentinel := range []string{
		unsupportedAddressSentinel,
		unsupportedApplicationSentinel,
		dnsUnavailableSourceApplicationSentinel,
		dnsUnavailableDestinationApplicationSentinel,
	} {
		if strings.Contains(string(raw), sentinel) {
			t.Fatalf("successful family-empty dns-name must not emit %q: %s", sentinel, raw)
		}
	}
	if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
		t.Fatalf("PolicyContentRejectionReasons = %v, want empty", reasons)
	}

	snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("buildSnapshot: %v", err)
	}
	if len(snap.Capabilities.PolicyContentRejected) != 0 {
		t.Fatalf("PolicyContentRejected = %v, want empty", snap.Capabilities.PolicyContentRejected)
	}

	var allowSvc *PolicyRuleSnapshot
	for i := range snap.Policies {
		if snap.Policies[i].Name == "allow-svc" {
			allowSvc = &snap.Policies[i]
			break
		}
	}
	if allowSvc == nil {
		t.Fatal("allow-svc rule missing from snapshot")
	}
	// Must route via v3 DestinationBookIDs (non-empty -> Rust v3 MatchNone),
	// NEVER empty DestinationBookIDs+DestinationLiterals+DestinationAddresses
	// (which Rust legacy decoding would treat as MatchAny!).
	if len(allowSvc.DestinationBookIDs) != 1 || len(allowSvc.DestinationLiterals) != 0 || len(allowSvc.DestinationAddresses) != 0 {
		t.Fatalf("allow-svc must route via one empty v3 book ID, got bookIDs=%v literals=%v legacy=%v",
			allowSvc.DestinationBookIDs, allowSvc.DestinationLiterals, allowSvc.DestinationAddresses)
	}
	row := bookRowByID19252(snap.AddressBooks, allowSvc.DestinationBookIDs[0])
	if row == nil {
		t.Fatalf("book row %d missing from snapshot", allowSvc.DestinationBookIDs[0])
	}
	if len(row.PrefixesV4) != 0 || len(row.PrefixesV6) != 0 {
		t.Fatalf("family-empty dns-name book row must be empty (MatchNone), got v4=%v v6=%v", row.PrefixesV4, row.PrefixesV6)
	}
}

// TestSuccessfulFamilyEmptyDNSBothFamiliesAndActions19252 verifies both
// ipv4-only (AAAA-only answer) and ipv6-only (A-only answer) across permit,
// deny, and reject rules on both source and destination sides.
func TestSuccessfulFamilyEmptyDNSBothFamiliesAndActions19252(t *testing.T) {
	restore := config.SetLookupAddressDNSNameForTest(func(fqdn string) ([]string, error) {
		switch fqdn {
		case "v6only-19252.example":
			return []string{"2001:db8:cafe::10"}, nil
		case "v4only-19252.example":
			return []string{"198.51.100.10"}, nil
		default:
			return nil, errors.New("unexpected fqdn")
		}
	})
	t.Cleanup(restore)

	for _, tc := range []struct {
		name      string
		family    string
		fqdn      string
		action    config.PolicyAction
		srcTarget string
		dstTarget string
	}{
		{"ipv4-only AAAA-only permit dst", "ipv4-only", "v6only-19252.example", config.PolicyPermit, "any", "svc"},
		{"ipv4-only AAAA-only deny dst", "ipv4-only", "v6only-19252.example", config.PolicyDeny, "any", "svc"},
		{"ipv4-only AAAA-only reject src", "ipv4-only", "v6only-19252.example", config.PolicyReject, "svc", "any"},
		{"ipv6-only A-only permit dst", "ipv6-only", "v4only-19252.example", config.PolicyPermit, "any", "svc"},
		{"ipv6-only A-only deny dst", "ipv6-only", "v4only-19252.example", config.PolicyDeny, "any", "svc"},
		{"ipv6-only A-only reject src", "ipv6-only", "v4only-19252.example", config.PolicyReject, "svc", "any"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := dnsCfg16595(&config.Address{Name: "bad", DNSName: tc.fqdn, DNSFamily: tc.family})
			cfg.Security.AddressBook.Addresses["svc"] = cfg.Security.AddressBook.Addresses["bad"]
			delete(cfg.Security.AddressBook.Addresses, "bad")
			cfg.Security.AddressBook.Addresses["svc"].Name = "svc"
			cfg.Security.Policies = []*config.ZonePairPolicies{
				{FromZone: "trust", ToZone: "untrust", Policies: []*config.Policy{
					{
						Name: "p1",
						Match: config.PolicyMatch{
							SourceAddresses:      []string{tc.srcTarget},
							DestinationAddresses: []string{tc.dstTarget},
							Applications:         []string{"any"},
						},
						Action: tc.action,
					},
				}},
			}
			config.RefreshDNSAddressBooks(cfg)
			if !cfg.Security.AddressBook.Addresses["svc"].HasSuccessfulFamilyEmptyDNS() {
				t.Fatalf("expected successful family-empty after refresh, got %+v", cfg.Security.AddressBook.Addresses["svc"])
			}

			snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
			if err != nil {
				t.Fatalf("buildSnapshot: %v", err)
			}
			if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
				t.Fatalf("PolicyContentRejectionReasons = %v, want empty", reasons)
			}
			if len(snap.Capabilities.PolicyContentRejected) != 0 {
				t.Fatalf("PolicyContentRejected = %v, want empty", snap.Capabilities.PolicyContentRejected)
			}
			addrSentinels, appSentinels := countSentinels16595(snap.Policies)
			if addrSentinels != 0 || appSentinels != 0 {
				t.Fatalf("sentinels addr=%d app=%d, want 0", addrSentinels, appSentinels)
			}
			rule := snap.Policies[0]
			bookIDs := rule.DestinationBookIDs
			if tc.srcTarget == "svc" {
				bookIDs = rule.SourceBookIDs
			}
			if len(bookIDs) != 1 {
				t.Fatalf("expected 1 empty book ID on svc side, got %+v", rule)
			}
			row := bookRowByID19252(snap.AddressBooks, bookIDs[0])
			if row == nil || len(row.PrefixesV4) != 0 || len(row.PrefixesV6) != 0 {
				t.Fatalf("expected empty MatchNone book row, got %+v", row)
			}
		})
	}
}

// TestSuccessfulFamilyEmptyDNSMixedAddressSetMatchesValidCIDR19252 verifies
// that an address-set mixing a successful family-empty dns-name with a valid
// CIDR matches the valid CIDR only, without emitting any sentinel or rejecting
// the snapshot.
func TestSuccessfulFamilyEmptyDNSMixedAddressSetMatchesValidCIDR19252(t *testing.T) {
	cfg := dnsCfg16595(&config.Address{
		Name:      "svc-v6",
		DNSName:   "mixed-set-19252.example",
		DNSFamily: "ipv6-only",
	})
	ab := cfg.Security.AddressBook
	ab.Addresses["svc-v6"] = ab.Addresses["bad"]
	delete(ab.Addresses, "bad")
	ab.Addresses["net10"] = &config.Address{Name: "net10", Value: "10.0.0.0/24"}
	ab.AddressSets = map[string]*config.AddressSet{
		"mixed-set": {Name: "mixed-set", Addresses: []string{"svc-v6", "net10"}},
		"only-dns":  {Name: "only-dns", Addresses: []string{"svc-v6"}},
	}
	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "trust", ToZone: "untrust", Policies: []*config.Policy{
			{
				Name: "permit-mixed",
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"mixed-set"},
					Applications:         []string{"any"},
				},
				Action: config.PolicyPermit,
			},
			{
				Name: "deny-only-dns",
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"only-dns"},
					Applications:         []string{"any"},
				},
				Action: config.PolicyDeny,
			},
		}},
	}

	snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("buildSnapshot: %v", err)
	}
	if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
		t.Fatalf("PolicyContentRejectionReasons = %v, want empty", reasons)
	}
	if len(snap.Capabilities.PolicyContentRejected) != 0 {
		t.Fatalf("PolicyContentRejected = %v, want empty", snap.Capabilities.PolicyContentRejected)
	}

	var mixedRule, onlyDNSRule *PolicyRuleSnapshot
	for i := range snap.Policies {
		switch snap.Policies[i].Name {
		case "permit-mixed":
			mixedRule = &snap.Policies[i]
		case "deny-only-dns":
			onlyDNSRule = &snap.Policies[i]
		}
	}
	if mixedRule == nil || len(mixedRule.DestinationBookIDs) != 1 {
		t.Fatalf("permit-mixed missing book ID: %+v", mixedRule)
	}
	mixedRow := bookRowByID19252(snap.AddressBooks, mixedRule.DestinationBookIDs[0])
	if mixedRow == nil || !reflect.DeepEqual(mixedRow.PrefixesV4, []string{"10.0.0.0/24"}) || len(mixedRow.PrefixesV6) != 0 {
		t.Fatalf("mixed-set row = %+v, want v4=[10.0.0.0/24] v6=[]", mixedRow)
	}
	if onlyDNSRule == nil || len(onlyDNSRule.DestinationBookIDs) != 1 {
		t.Fatalf("deny-only-dns missing book ID: %+v", onlyDNSRule)
	}
	emptyRow := bookRowByID19252(snap.AddressBooks, onlyDNSRule.DestinationBookIDs[0])
	if emptyRow == nil || len(emptyRow.PrefixesV4) != 0 || len(emptyRow.PrefixesV6) != 0 {
		t.Fatalf("only-dns row = %+v, want empty MatchNone", emptyRow)
	}
}

// TestSuccessfulFamilyEmptyDNSExcludedRulesFailClosed19252 verifies excluded
// sides referencing a purely successful family-empty dns-name:
//   - DENY / REJECT lowers the excluded empty side to non-excluded `any`
//     (enforcing `addr ∉ ∅` fail-closed rather than letting Rust's #2008 empty
//     excluded guard turn DENY into match-none fail-open), while preserving the
//     opposite side, action, and application.
//   - PERMIT retains its empty book row with `*_excluded = true` so Rust's
//     #2008 guard keeps it match-none (fail-closed, never widening to permit-all).
//   - Mixed excluded sets (`{svc-v6, 10.0.0.0/24}`) retain normal exclusion.
func TestSuccessfulFamilyEmptyDNSExcludedRulesFailClosed19252(t *testing.T) {
	cfg := dnsCfg16595(&config.Address{
		Name:      "svc-v6",
		DNSName:   "excl-19252.example",
		DNSFamily: "ipv6-only",
	})
	ab := cfg.Security.AddressBook
	ab.Addresses["svc-v6"] = ab.Addresses["bad"]
	delete(ab.Addresses, "bad")
	ab.Addresses["net10"] = &config.Address{Name: "net10", Value: "10.0.0.0/24"}
	ab.AddressSets = map[string]*config.AddressSet{
		"mixed-set": {Name: "mixed-set", Addresses: []string{"svc-v6", "net10"}},
	}
	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "trust", ToZone: "untrust", Policies: []*config.Policy{
			{
				Name: "deny-excl-dst",
				Match: config.PolicyMatch{
					SourceAddresses:            []string{"good"},
					DestinationAddresses:       []string{"svc-v6"},
					DestinationAddressExcluded: true,
					Applications:               []string{"good-tcp"},
				},
				Action: config.PolicyDeny,
			},
			{
				Name: "reject-excl-src",
				Match: config.PolicyMatch{
					SourceAddresses:       []string{"svc-v6"},
					SourceAddressExcluded: true,
					DestinationAddresses:  []string{"good"},
					Applications:          []string{"good-tcp"},
				},
				Action: config.PolicyReject,
			},
			{
				Name: "permit-excl-dst",
				Match: config.PolicyMatch{
					SourceAddresses:            []string{"good"},
					DestinationAddresses:       []string{"svc-v6"},
					DestinationAddressExcluded: true,
					Applications:               []string{"good-tcp"},
				},
				Action: config.PolicyPermit,
			},
			{
				Name: "deny-excl-mixed",
				Match: config.PolicyMatch{
					SourceAddresses:            []string{"any"},
					DestinationAddresses:       []string{"mixed-set"},
					DestinationAddressExcluded: true,
					Applications:               []string{"any"},
				},
				Action: config.PolicyDeny,
			},
		}},
	}

	snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("buildSnapshot: %v", err)
	}
	if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
		t.Fatalf("PolicyContentRejectionReasons = %v, want empty", reasons)
	}
	if len(snap.Capabilities.PolicyContentRejected) != 0 {
		t.Fatalf("PolicyContentRejected = %v, want empty", snap.Capabilities.PolicyContentRejected)
	}

	byName := make(map[string]PolicyRuleSnapshot, len(snap.Policies))
	for _, r := range snap.Policies {
		byName[r.Name] = r
	}

	denyDst := byName["deny-excl-dst"]
	if denyDst.DestinationAddressExcluded || len(denyDst.DestinationBookIDs) != 0 ||
		!reflect.DeepEqual(denyDst.DestinationLiterals, []string{"any"}) {
		t.Fatalf("deny-excl-dst must lower purely family-empty excluded dst to non-excluded any, got %+v", denyDst)
	}
	if len(denyDst.SourceBookIDs) != 1 || denyDst.Action != string(policyActionDeny) {
		t.Fatalf("deny-excl-dst must preserve source and deny action, got %+v", denyDst)
	}

	rejectSrc := byName["reject-excl-src"]
	if rejectSrc.SourceAddressExcluded || len(rejectSrc.SourceBookIDs) != 0 ||
		!reflect.DeepEqual(rejectSrc.SourceLiterals, []string{"any"}) {
		t.Fatalf("reject-excl-src must lower purely family-empty excluded src to non-excluded any, got %+v", rejectSrc)
	}
	if len(rejectSrc.DestinationBookIDs) != 1 || rejectSrc.Action != string(policyActionReject) {
		t.Fatalf("reject-excl-src must preserve destination and reject action, got %+v", rejectSrc)
	}

	permitDst := byName["permit-excl-dst"]
	if !permitDst.DestinationAddressExcluded || len(permitDst.DestinationBookIDs) != 1 || len(permitDst.DestinationLiterals) != 0 {
		t.Fatalf("permit-excl-dst must keep empty book row + excluded=true (fail-closed MatchNone), got %+v", permitDst)
	}

	denyMixed := byName["deny-excl-mixed"]
	if !denyMixed.DestinationAddressExcluded || len(denyMixed.DestinationBookIDs) != 1 {
		t.Fatalf("deny-excl-mixed must keep excluded mixed-set book row, got %+v", denyMixed)
	}
	mixedRow := bookRowByID19252(snap.AddressBooks, denyMixed.DestinationBookIDs[0])
	if mixedRow == nil || !reflect.DeepEqual(mixedRow.PrefixesV4, []string{"10.0.0.0/24"}) {
		t.Fatalf("deny-excl-mixed row = %+v, want v4=[10.0.0.0/24]", mixedRow)
	}
}

// TestFamilyEmptyDNSRefreshWithdrawsStaleAddress19252 verifies that
// transitioning an ipv6-only dns-name from AAAA+A to A-only produces an
// accepted snapshot whose book row drops the withdrawn IPv6 address (and shifts
// the snapshot content hash so the dataplane republishes).
func TestFamilyEmptyDNSRefreshWithdrawsStaleAddress19252(t *testing.T) {
	ips := []string{"192.0.2.10", "2001:db8:cafe::55"}
	restore := config.SetLookupAddressDNSNameForTest(func(string) ([]string, error) {
		return append([]string(nil), ips...), nil
	})
	t.Cleanup(restore)

	cfg := dnsCfg16595(&config.Address{
		Name:      "bad",
		DNSName:   "withdraw-19252.example",
		DNSFamily: "ipv6-only",
	})
	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "trust", ToZone: "untrust", Policies: []*config.Policy{
			{
				Name: "permit-svc",
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"bad"},
					Applications:         []string{"any"},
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
	beforeRow := bookRowByID19252(beforeSnap.AddressBooks, beforeSnap.Policies[0].DestinationBookIDs[0])
	if beforeRow == nil || !reflect.DeepEqual(beforeRow.PrefixesV6, []string{"2001:db8:cafe::55/128"}) {
		t.Fatalf("before refresh row = %+v, want [2001:db8:cafe::55/128]", beforeRow)
	}

	// Withdraw AAAA: resolver now returns A-only cleanly (err == nil).
	ips = []string{"192.0.2.10"}
	refreshed := cfg.CloneForDNSRefresh()
	config.RefreshDNSAddressBooks(refreshed)

	if reasons := PolicyContentRejectionReasons(refreshed, nil); len(reasons) != 0 {
		t.Fatalf("refreshed PolicyContentRejectionReasons = %v, want empty", reasons)
	}
	afterSnap, err := buildSnapshot(refreshed, config.UserspaceConfig{}, 2, 0)
	if err != nil {
		t.Fatalf("after buildSnapshot: %v", err)
	}
	if len(afterSnap.Capabilities.PolicyContentRejected) != 0 {
		t.Fatalf("after PolicyContentRejected = %v, want empty", afterSnap.Capabilities.PolicyContentRejected)
	}
	if len(afterSnap.Policies[0].DestinationBookIDs) != 1 {
		t.Fatalf("after rule missing book ID: %+v", afterSnap.Policies[0])
	}
	afterRow := bookRowByID19252(afterSnap.AddressBooks, afterSnap.Policies[0].DestinationBookIDs[0])
	if afterRow == nil || len(afterRow.PrefixesV4) != 0 || len(afterRow.PrefixesV6) != 0 {
		t.Fatalf("after refresh row must drop withdrawn IPv6 (empty MatchNone), got %+v", afterRow)
	}
	if beforeSnap.Policies[0].DestinationBookIDs[0] == afterSnap.Policies[0].DestinationBookIDs[0] {
		t.Fatal("book ID did not change when withdrawn address emptied the row")
	}
}

// TestFamilyEmptyDNSNegativeControls19252 ensures #19252 does NOT weaken:
//   - #17722 per-rule quarantine for failed/cold-cache family-scoped DNS,
//   - #17722 per-rule quarantine for an address-set mixing family-empty DNS with
//     a failed/cold-cache DNS member,
//   - whole-snapshot __unsupported_address__ fail-closed for unscoped
//     successful-empty DNS, tainted mixed forms, or sets with undefined/tainted
//     siblings.
func TestFamilyEmptyDNSNegativeControls19252(t *testing.T) {
	t.Run("failed and cold-cache family-scoped DNS still quarantine on deny", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			addr *config.Address
		}{
			{"ipv6-only failed", &config.Address{Name: "bad", DNSName: "fail-v6-19252.example", DNSFamily: "ipv6-only", DNSLookupFailed: true}},
			{"ipv4-only unresolved", &config.Address{Name: "bad", DNSName: "cold-v4-19252.example", DNSFamily: "ipv4-only", DNSUnresolved: true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := dnsCfg16595(tc.addr)
				rules, err := buildPolicySnapshots(cfg)
				if err != nil {
					t.Fatalf("buildPolicySnapshots: %v", err)
				}
				raw, _ := json.Marshal(rules[0])
				if !strings.Contains(string(raw), dnsUnavailableDestinationApplicationSentinel) {
					t.Fatalf("expected #17722 quarantine marker for unavailable family-scoped DNS, got %s", raw)
				}
				if strings.Contains(string(raw), unsupportedAddressSentinel) {
					t.Fatalf("unavailable DNS must not emit address sentinel, got %s", raw)
				}
			})
		}
	})

	t.Run("address-set mixing family-empty and unavailable DNS quarantines on deny", func(t *testing.T) {
		cfg := dnsCfg16595(&config.Address{
			Name:            "bad",
			DNSName:         "unavail-combo-19252.example",
			DNSLookupFailed: true,
		})
		ab := cfg.Security.AddressBook
		ab.Addresses["svc-v6"] = &config.Address{
			Name:      "svc-v6",
			DNSName:   "empty-combo-19252.example",
			DNSFamily: "ipv6-only",
		}
		ab.AddressSets = map[string]*config.AddressSet{
			"combo": {Name: "combo", Addresses: []string{"svc-v6", "bad"}},
		}
		cfg.Security.Policies[0].Policies[0].Match.DestinationAddresses = []string{"combo"}

		rules, err := buildPolicySnapshots(cfg)
		if err != nil {
			t.Fatalf("buildPolicySnapshots: %v", err)
		}
		raw, _ := json.Marshal(rules[0])
		if !strings.Contains(string(raw), dnsUnavailableDestinationApplicationSentinel) {
			t.Fatalf("combo set with unavailable DNS sibling must quarantine, got %s", raw)
		}
		if strings.Contains(string(raw), unsupportedAddressSentinel) {
			t.Fatalf("combo set with valid family-empty + unavailable DNS must not emit address sentinel, got %s", raw)
		}
		if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
			t.Fatalf("quarantined combo set must not block snapshot publication, got %v", reasons)
		}
	})

	t.Run("tainted or dangling sets still emit unsupportedAddressSentinel", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			target string
		}{
			{"tainted mixed ipv6-only", "tainted-v6"},
			{"set family-empty + undefined", "set-dangler"},
			{"set family-empty + tainted", "set-tainted"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := dnsCfg16595(&config.Address{
					Name:      "bad",
					DNSName:   "empty-19252.example",
					DNSFamily: "ipv6-only",
				})
				ab := cfg.Security.AddressBook
				ab.Addresses["tainted-v6"] = &config.Address{
					Name:               "tainted-v6",
					Value:              "10.10.0.0/24",
					DNSName:            "tainted-v6-19252.example",
					DNSFamily:          "ipv6-only",
					UnimplementedForms: []string{"dns-name"},
				}
				ab.AddressSets = map[string]*config.AddressSet{
					"set-dangler": {Name: "set-dangler", Addresses: []string{"bad", "no-such-addr"}},
					"set-tainted": {Name: "set-tainted", Addresses: []string{"bad", "tainted-v6"}},
				}
				cfg.Security.Policies[0].Policies[0].Match.DestinationAddresses = []string{tc.target}

				rules, err := buildPolicySnapshots(cfg)
				if err != nil {
					t.Fatalf("buildPolicySnapshots: %v", err)
				}
				if !addressListHasSentinel(rules[0].DestinationLiterals) || !addressListHasSentinel(rules[0].DestinationAddresses) {
					t.Fatalf("expected unsupportedAddressSentinel for %s, got %+v", tc.name, rules[0])
				}
				reasons := PolicyContentRejectionReasons(cfg, nil)
				if len(reasons) == 0 || !strings.Contains(reasons[0], tc.target) {
					t.Fatalf("expected PolicyContentRejectionReasons naming %q, got %v", tc.target, reasons)
				}
			})
		}
	})

	// #19445: authoritative unscoped-empty DNS (NXDOMAIN / NODATA) and sets
	// combining it with family-empty DNS lower cleanly to empty match-none
	// rows instead of whole-snapshot __unsupported_address__ refusal.
	t.Run("authoritative unscoped-empty lowers cleanly without unsupportedAddressSentinel", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			target string
		}{
			{"unscoped authoritative-empty", "unscoped-empty"},
			{"set family-empty + unscoped-empty", "set-unscoped"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := dnsCfg16595(&config.Address{
					Name:      "bad",
					DNSName:   "empty-19252.example",
					DNSFamily: "ipv6-only",
				})
				ab := cfg.Security.AddressBook
				ab.Addresses["unscoped-empty"] = &config.Address{
					Name:    "unscoped-empty",
					DNSName: "unscoped-19252.example",
				}
				ab.AddressSets = map[string]*config.AddressSet{
					"set-unscoped": {Name: "set-unscoped", Addresses: []string{"bad", "unscoped-empty"}},
				}
				cfg.Security.Policies[0].Policies[0].Match.DestinationAddresses = []string{tc.target}

				rules, err := buildPolicySnapshots(cfg)
				if err != nil {
					t.Fatalf("buildPolicySnapshots: %v", err)
				}
				if addressListHasSentinel(rules[0].DestinationLiterals) || addressListHasSentinel(rules[0].DestinationAddresses) {
					t.Fatalf("unexpected unsupportedAddressSentinel for %s: %+v", tc.name, rules[0])
				}
				if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
					t.Fatalf("unexpected PolicyContentRejectionReasons for %s: %v", tc.name, reasons)
				}
			})
		}
	})
}

// #19252: DNSUnresolved must be part of DNSAnswersSnapshot / hybrid-guard
// comparison so a cold-cache unresolved entry and a resolved successful
// family-empty entry (both with empty prefixes and DNSLookupFailed=false) never
// compare equal and allow a stale DNSUnresolved config to overwrite a resolved
// snapshot during an HA failover / scheduler / route-overlay republish.
func TestHybridGuardSeesDNSUnresolvedChange19252(t *testing.T) {
	familyEmpty := dnsGuardConfig16606(nil)
	familyEmpty.Security.AddressBook.Addresses["svc"].DNSFamily = "ipv6-only"

	unresolved := dnsGuardConfig16606(nil)
	unresolved.Security.AddressBook.Addresses["svc"].DNSFamily = "ipv6-only"
	unresolved.Security.AddressBook.Addresses["svc"].DNSUnresolved = true

	if !routeOnlyPublishHybrid(unresolved, familyEmpty) {
		t.Fatal("routeOnlyPublishHybrid(unresolved, family-empty) = false, want true")
	}
	if configsContentEqual(unresolved, familyEmpty) {
		t.Fatal("configsContentEqual(unresolved, family-empty) = true, want false")
	}

	sameUnresolved := dnsGuardConfig16606(nil)
	sameUnresolved.Security.AddressBook.Addresses["svc"].DNSFamily = "ipv6-only"
	sameUnresolved.Security.AddressBook.Addresses["svc"].DNSUnresolved = true
	if routeOnlyPublishHybrid(sameUnresolved, unresolved) {
		t.Fatal("routeOnlyPublishHybrid(identical unresolved) = true, want false")
	}
	if !configsContentEqual(sameUnresolved, unresolved) {
		t.Fatal("configsContentEqual(identical unresolved) = false, want true")
	}
}

const dnsFamilyEmptyFixture19252 = "../../../testdata/dns_family_empty_19252.json"

// TestDNSFamilyEmptySnapshotFixtureFresh19252 pins the full ConfigSnapshot that
// Rust parses in userspace-dp/src/policy_tests.rs, proving cross-language wire
// parity for non-excluded permit/deny (MatchNone), excluded permit (MatchNone),
// excluded deny/reject (lowered to any), and mixed {family-empty, valid CIDR}.
func TestDNSFamilyEmptySnapshotFixtureFresh19252(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.DefaultPolicy = config.PolicyDeny
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust":         {Name: "trust", Interfaces: []string{"reth1"}},
		"z-permit":      {Name: "z-permit", Interfaces: []string{"reth0.80"}},
		"z-deny":        {Name: "z-deny", Interfaces: []string{"reth0.81"}},
		"z-excl-permit": {Name: "z-excl-permit", Interfaces: []string{"reth0.82"}},
		"z-excl-deny":   {Name: "z-excl-deny", Interfaces: []string{"reth0.83"}},
		"z-excl-reject": {Name: "z-excl-reject", Interfaces: []string{"reth0.84"}},
		"z-mixed":       {Name: "z-mixed", Interfaces: []string{"reth0.85"}},
	}
	cfg.Security.AddressBook = &config.AddressBook{
		Addresses: map[string]*config.Address{
			"svc-v6": {Name: "svc-v6", DNSName: "svc-fixture-19252.example", DNSFamily: "ipv6-only"},
			"net10":  {Name: "net10", Value: "10.0.0.0/24"},
		},
		AddressSets: map[string]*config.AddressSet{
			"mixed-set": {Name: "mixed-set", Addresses: []string{"svc-v6", "net10"}},
		},
	}
	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "trust", ToZone: "z-permit", Policies: []*config.Policy{
			{Name: "permit-empty", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"svc-v6"}, Applications: []string{"any"}}, Action: config.PolicyPermit},
		}},
		{FromZone: "trust", ToZone: "z-deny", Policies: []*config.Policy{
			{Name: "deny-empty", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"svc-v6"}, Applications: []string{"any"}}, Action: config.PolicyDeny},
			{Name: "permit-fallback", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}}, Action: config.PolicyPermit},
		}},
		{FromZone: "trust", ToZone: "z-excl-permit", Policies: []*config.Policy{
			{Name: "permit-excl-empty", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"svc-v6"}, DestinationAddressExcluded: true, Applications: []string{"any"}}, Action: config.PolicyPermit},
		}},
		{FromZone: "trust", ToZone: "z-excl-deny", Policies: []*config.Policy{
			{Name: "deny-excl-empty", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"svc-v6"}, DestinationAddressExcluded: true, Applications: []string{"any"}}, Action: config.PolicyDeny},
			{Name: "permit-after-excl-deny", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}}, Action: config.PolicyPermit},
		}},
		{FromZone: "trust", ToZone: "z-excl-reject", Policies: []*config.Policy{
			{Name: "reject-excl-empty", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"svc-v6"}, DestinationAddressExcluded: true, Applications: []string{"any"}}, Action: config.PolicyReject},
			{Name: "permit-after-excl-reject", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}}, Action: config.PolicyPermit},
		}},
		{FromZone: "trust", ToZone: "z-mixed", Policies: []*config.Policy{
			{Name: "permit-mixed", Match: config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"mixed-set"}, Applications: []string{"any"}}, Action: config.PolicyPermit},
		}},
	}
	if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
		t.Fatalf("fixture config must have no content rejections, got %v", reasons)
	}
	snapshot, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("buildSnapshot: %v", err)
	}
	if len(snapshot.Capabilities.PolicyContentRejected) != 0 {
		t.Fatalf("fixture snapshot PolicyContentRejected = %v, want empty", snapshot.Capabilities.PolicyContentRejected)
	}
	snapshot.GeneratedAt = time.Time{}
	got, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got = append(got, '\n')
	if os.Getenv("UPDATE_19252") == "1" {
		if err := os.WriteFile(dnsFamilyEmptyFixture19252, got, 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		return
	}
	want, err := os.ReadFile(dnsFamilyEmptyFixture19252)
	if err != nil {
		t.Fatalf("read fixture %s (generate with UPDATE_19252=1): %v", dnsFamilyEmptyFixture19252, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Go builder family-empty DNS snapshot drifted from %s; regenerate with UPDATE_19252=1 and rerun Go/Rust cells",
			dnsFamilyEmptyFixture19252)
	}
}
