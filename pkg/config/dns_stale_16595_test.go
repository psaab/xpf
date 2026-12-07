package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// #16595 — a transient dns-name lookup failure must not discard the last
// answer, must not depend on live DNS at strict commit, and must stay
// distinct from "name has no addresses" (a successful empty answer).

var errDNSDown16595 = errors.New("SERVFAIL")

func stubLookup16595(t *testing.T, fn func(string) ([]string, error)) {
	t.Helper()
	orig := lookupAddressDNSName
	lookupAddressDNSName = fn
	t.Cleanup(func() { lookupAddressDNSName = orig })
}

func TestDNSStaleWhileError16595(t *testing.T) {
	down := false
	stubLookup16595(t, func(string) ([]string, error) {
		if down {
			return nil, errDNSDown16595
		}
		return []string{"203.0.113.10"}, nil
	})
	cfg, err := CompileConfig(soleFormTree(t, `address partner-api { dns-name api.example.com; }`))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	// #16601: compile is cache-only; the initial answer arrives via the
	// off-lock refresh the daemon performs before apply.
	RefreshDNSAddressBooks(cfg)
	a := cfg.Security.AddressBook.Addresses["partner-api"]
	if got := a.UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.10/32"}) {
		t.Fatalf("initial UsableValues = %v", got)
	}
	down = true
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.10/32"}) {
		t.Fatalf("stale-while-error: UsableValues = %v, want last good retained", got)
	}
	if !a.DNSLookupFailed {
		t.Fatal("DNSLookupFailed must be set after a failed refresh")
	}
	// A successful empty answer replaces the stale answer and clears the flag.
	down = false
	orig := lookupAddressDNSName
	lookupAddressDNSName = func(string) ([]string, error) { return nil, nil }
	defer func() { lookupAddressDNSName = orig }()
	RefreshDNSAddressBooks(cfg)
	if a.DNSLookupFailed {
		t.Fatal("successful lookup must clear DNSLookupFailed")
	}
	if got := a.UsableValues(); len(got) != 0 {
		t.Fatalf("successful empty answer must replace stale: %v", got)
	}
}

func TestDNSLookupFailedDistinctFromEmpty16595(t *testing.T) {
	// #16601: resolveDNSAddressEntry is cache-only; a failed resolution
	// is recorded in the cache by RefreshDNSAddressBooks. Drive entries
	// through a one-entry config refresh.
	stubLookup16595(t, func(string) ([]string, error) { return nil, errDNSDown16595 })
	a := &Address{Name: "bad", DNSName: "bad.example.com"}
	cfgBad := &Config{}
	cfgBad.Security.AddressBook = &AddressBook{Addresses: map[string]*Address{"bad": a}}
	RefreshDNSAddressBooks(cfgBad)
	if !a.DNSLookupFailed {
		t.Fatal("failed first lookup must set DNSLookupFailed")
	}
	ab := &AddressBook{Addresses: map[string]*Address{"bad": a}}
	if !ab.DNSEntryLookupFailed("bad") {
		t.Fatal("DNSEntryLookupFailed must report the failed entry")
	}
	// Successful empty is NOT lookup-failed.
	a2 := &Address{Name: "empty", DNSName: "empty.example.com"}
	stubLookup16595(t, func(string) ([]string, error) { return nil, nil })
	cfgEmpty := &Config{}
	cfgEmpty.Security.AddressBook = &AddressBook{Addresses: map[string]*Address{"empty": a2}}
	RefreshDNSAddressBooks(cfgEmpty)
	ab.Addresses["empty"] = a2
	if ab.DNSEntryLookupFailed("empty") {
		t.Fatal("successful empty answer must not be lookup-failed")
	}
	ab.AddressSets = map[string]*AddressSet{"grp": {Name: "grp", Addresses: []string{"bad"}}}
	if !ab.DNSEntryLookupFailed("grp") {
		t.Fatal("nested failed member must taint the set closure")
	}
	// CloneForDNSRefresh preserves the flag.
	cfg := &Config{}
	cfg.Security.AddressBook = ab
	clone := cfg.CloneForDNSRefresh()
	if !clone.Security.AddressBook.Addresses["bad"].DNSLookupFailed {
		t.Fatal("clone must preserve DNSLookupFailed")
	}
}

func TestDNSColdCacheUnresolvedDistinctFromFailure17782(t *testing.T) {
	a := &Address{Name: "cold", DNSName: "cold-17782.example.invalid"}
	cfg := &Config{}
	cfg.Security.AddressBook = &AddressBook{Addresses: map[string]*Address{"cold": a}}
	resolveDNSAddressEntry(a)
	if !a.DNSUnresolved || a.DNSLookupFailed {
		t.Fatalf("cold cache state: unresolved=%t failed=%t, want unresolved only", a.DNSUnresolved, a.DNSLookupFailed)
	}
	if cfg.Security.AddressBook.DNSEntryLookupFailed("cold") {
		t.Fatal("cold-cache miss must not masquerade as a resolver failure")
	}
	if !cfg.Security.AddressBook.DNSEntryResolutionUnavailable("cold") {
		t.Fatal("cold-cache miss must remain unavailable to strict validation")
	}
	unresolvedDigest := DNSAnswersDigest(cfg)
	a.DNSUnresolved = false
	if DNSAnswersDigest(cfg) == unresolvedDigest {
		t.Fatal("unresolved-state change did not change the DNS answer digest")
	}
	a.DNSUnresolved = true

	stubLookup16595(t, func(string) ([]string, error) { return nil, nil })
	RefreshDNSAddressBooks(cfg)
	if a.DNSUnresolved || a.DNSLookupFailed {
		t.Fatalf("successful empty result: unresolved=%t failed=%t, want neither", a.DNSUnresolved, a.DNSLookupFailed)
	}
}

func TestZoneLocalFoldPreservesDNSUnresolved17782(t *testing.T) {
	tree := buildTree(t, []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust address-book address api dns-name cold-fold-17782.example.invalid",
	})
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("cold zone-local compile: %v", err)
	}
	folded := cfg.Security.AddressBook.Addresses["zone-local/trust/api"]
	if folded == nil || !folded.DNSUnresolved || folded.DNSLookupFailed {
		t.Fatalf("folded cold entry state = %+v, want unresolved without resolver-failed", folded)
	}
	if !cfg.Security.AddressBook.DNSEntryResolutionUnavailable("zone-local/trust/api") {
		t.Fatal("folded cold entry must remain unavailable to strict validation")
	}
	if cfg.Security.AddressBook.DNSEntryLookupFailed("zone-local/trust/api") {
		t.Fatal("folded cold entry must not be reported as a resolver failure")
	}
}

func TestZoneLocalFoldPreservesDNSLookupFailed17782(t *testing.T) {
	fqdn := "failed-fold-17782.example.invalid"
	seeded := &Address{Name: "failed", DNSName: fqdn}
	seedCfg := &Config{}
	seedCfg.Security.AddressBook = &AddressBook{Addresses: map[string]*Address{"failed": seeded}}
	stubLookup16595(t, func(string) ([]string, error) { return nil, errDNSDown16595 })
	RefreshDNSAddressBooks(seedCfg)
	if !seeded.DNSLookupFailed {
		t.Fatalf("seed failed lookup state = %+v, want lookup failed", seeded)
	}
	tree := buildTree(t, []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust address-book address api dns-name " + fqdn,
	})
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("failed zone-local compile: %v", err)
	}
	folded := cfg.Security.AddressBook.Addresses["zone-local/trust/api"]
	if folded == nil || !folded.DNSLookupFailed || folded.DNSUnresolved {
		t.Fatalf("folded failed entry state = %+v, want lookup failed without unresolved", folded)
	}
}

func TestStrictCommitWarnsNotRejectsWhenDNSDown16595(t *testing.T) {
	stubLookup16595(t, func(string) ([]string, error) { return nil, errDNSDown16595 })
	tree := buildTree(t, []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security address-book global address bad dns-name bad.example.com",
		"set security address-book global address good 10.0.0.5/32",
		"set security policies from-zone trust to-zone untrust policy block-bad match source-address any",
		"set security policies from-zone trust to-zone untrust policy block-bad match destination-address bad",
		"set security policies from-zone trust to-zone untrust policy block-bad match application any",
		"set security policies from-zone trust to-zone untrust policy block-bad then deny",
		"set security policies from-zone trust to-zone untrust policy allow-good match source-address any",
		"set security policies from-zone trust to-zone untrust policy allow-good match destination-address good",
		"set security policies from-zone trust to-zone untrust policy allow-good match application any",
		"set security policies from-zone trust to-zone untrust policy allow-good then permit",
	})
	probe := &Config{}
	probe.Security.AddressBook = &AddressBook{Addresses: map[string]*Address{"bad": {Name: "bad", DNSName: "bad.example.com"}}}
	RefreshDNSAddressBooks(probe)
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("strict commit must not depend on live DNS (#16595): %v", err)
	}
	warned := false
	for _, w := range ValidateConfig(cfg) {
		if strings.Contains(w, "bad") && strings.Contains(w, "lookup failed") &&
			strings.Contains(w, "no last-good address") {
			warned = true
		}
	}
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "lookup failed") && strings.Contains(w, "no last-good address") {
			warned = true
		}
	}
	// ValidateConfig and compile warnings both preserve the resolver-failure
	// diagnostic rather than reporting a successful empty answer.
	if !warned {
		t.Fatalf("failed DNS lookup must retain its distinct no-last-good warning; warnings=%v compile=%v", ValidateConfig(cfg), cfg.Warnings)
	}
	a := cfg.Security.AddressBook.Addresses["bad"]
	if a == nil || !a.DNSLookupFailed {
		t.Fatalf("bad entry must carry DNSLookupFailed, got %+v", a)
	}
}

func TestStrictCommitStillRejectsSuccessfulEmptyDNS16595(t *testing.T) {
	stubLookup16595(t, func(string) ([]string, error) { return nil, nil })
	probe := &Config{}
	probe.Security.AddressBook = &AddressBook{Addresses: map[string]*Address{"bad": {Name: "bad", DNSName: "bad.example.com"}}}
	RefreshDNSAddressBooks(probe)
	tree := buildTree(t, []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security address-book global address bad dns-name bad.example.com",
		"set security policies from-zone trust to-zone untrust policy block-bad match source-address any",
		"set security policies from-zone trust to-zone untrust policy block-bad match destination-address bad",
		"set security policies from-zone trust to-zone untrust policy block-bad match application any",
		"set security policies from-zone trust to-zone untrust policy block-bad then deny",
	})
	_, err := CompileConfig(tree)
	if err == nil || !strings.Contains(err.Error(), "does not fully resolve") {
		t.Fatalf("successful-empty dns-name must still reject strict, got %v", err)
	}
}

// #17721: a successful lookup that returns only addresses outside the
// entry's family (AAAA-only for an ipv4-only entry) is a runtime-empty
// success, distinct from a resolver failure. It contributes no prefixes
// and must not withdraw sibling static junos-host denies.
func TestJunosHostSiblingStaticSurvivesRuntimeEmptyDNS17721(t *testing.T) {
	stubLookup16595(t, func(string) ([]string, error) { return []string{"2001:db8::10"}, nil })
	cfg := jhTestConfig()
	cfg.Security.AddressBook.Addresses["dns-v4"] = &Address{Name: "dns-v4", DNSName: "v6only.example.com", DNSFamily: "ipv4-only"}
	refresh := &Config{}
	refresh.Security.AddressBook = cfg.Security.AddressBook
	RefreshDNSAddressBooks(refresh)
	a := cfg.Security.AddressBook.Addresses["dns-v4"]
	if a.DNSLookupFailed || a.DNSUnresolved || len(a.DNSAddresses) != 0 {
		t.Fatalf("runtime-empty success state = %+v, want no failed/unresolved flags and no prefixes", a)
	}
	var runtimeEmptyWarning bool
	for _, warning := range ValidateConfig(cfg) {
		if strings.Contains(warning, `"dns-v4"`) &&
			strings.Contains(warning, "resolved successfully") &&
			strings.Contains(warning, `"ipv4-only"`) {
			runtimeEmptyWarning = true
		}
		if strings.Contains(warning, "lookup failed") {
			t.Fatalf("successful family-empty DNS must not diagnose resolver failure: %s", warning)
		}
	}
	if !runtimeEmptyWarning {
		t.Fatalf("runtime-empty success diagnostic missing; warnings=%v", ValidateConfig(cfg))
	}
	cfg.Security.Policies = []*ZonePairPolicies{
		{FromZone: "untrust", ToZone: "junos-host", Policies: []*Policy{
			jhDeny("block-dns", []string{"dns-v4"}, []string{"any"}),
			jhDeny("block-static", []string{"bad-net"}, []string{"any"}),
		}},
	}
	// #19445: authoritative empty answers without a family filter
	// (NXDOMAIN / NODATA) must likewise preserve sibling static denies
	// rather than withdrawing the zone's entire junos-host DENY program.
	a.DNSFamily = ""
	unfiltered := BuildJunosHostDenyProjection(cfg)
	if len(unfiltered.Programs) != 1 || !unfiltered.Programs[0].Representable {
		t.Fatalf("authoritative unscoped-empty DNS must not withdraw the zone program (#19445): %+v", unfiltered.Programs)
	}
	if unfiltered.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-dns")] {
		t.Fatal("authoritative unscoped-empty DNS deny must not be marked rendered")
	}
	if !unfiltered.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-static")] {
		t.Fatal("sibling static deny must survive authoritative unscoped-empty DNS (#19445)")
	}
	a.DNSFamily = "ipv4-only"
	proj := BuildJunosHostDenyProjection(cfg)
	if len(proj.Programs) != 1 || !proj.Programs[0].Representable {
		t.Fatalf("runtime-empty DNS must not withdraw the zone program: %+v", proj.Programs)
	}
	prog := proj.Programs[0]
	foundStatic := false
	for _, rules := range [][]JunosHostDenyRule{prog.RulesV4, prog.RulesV6} {
		for _, r := range rules {
			for _, s := range r.Src {
				if s == "10.0.0.0/8" {
					foundStatic = true
				}
				if strings.Contains(s, "2001:db8") {
					t.Fatalf("family-empty DNS answer leaked into family rules: %+v", prog)
				}
			}
		}
	}
	if !foundStatic {
		t.Fatalf("sibling static deny missing after runtime-empty DNS: %+v", prog.RulesV4)
	}
	if proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-dns")] {
		t.Fatal("runtime-empty DNS deny emitted no rule and must retain its warning (not rendered)")
	}
	if !proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-static")] {
		t.Fatal("sibling static deny must be rendered")
	}
	// Failed-lookup control: unchanged.
	a.DNSLookupFailed = true
	proj = BuildJunosHostDenyProjection(cfg)
	if len(proj.Programs) != 1 || !proj.Programs[0].Representable {
		t.Fatalf("failed-lookup control changed: %+v", proj.Programs)
	}
	foundStatic = false
	for _, r := range proj.Programs[0].RulesV4 {
		for _, s := range r.Src {
			if s == "10.0.0.0/8" {
				foundStatic = true
			}
		}
	}
	if !foundStatic {
		t.Fatalf("failed-lookup control lost sibling static deny: %+v", proj.Programs[0].RulesV4)
	}
}

// #18842: a tainted mixed address (prefix + dns-name, #9524) and an address-set
// combining an unavailable dns-name with a statically invalid sibling must NOT
// masquerade as transient DNS-unavailable entries.
func TestTaintedMixedDNSAndStaticSiblingSetNotDNSUnavailable18842(t *testing.T) {
	ab := &AddressBook{
		Addresses: map[string]*Address{
			"cold": {
				Name:          "cold",
				DNSName:       "cold-18842.example.invalid",
				DNSUnresolved: true,
			},
			"failed": {
				Name:            "failed",
				DNSName:         "failed-18842.example.invalid",
				DNSLookupFailed: true,
			},
			"mixed-cold": {
				Name:               "mixed-cold",
				Value:              "10.10.0.0/24",
				DNSName:            "mixed-cold-18842.example.invalid",
				DNSUnresolved:      true,
				UnimplementedForms: []string{"dns-name"},
			},
			"mixed-failed": {
				Name:               "mixed-failed",
				Value:              "10.10.0.0/24",
				DNSName:            "mixed-failed-18842.example.invalid",
				DNSLookupFailed:    true,
				UnimplementedForms: []string{"dns-name"},
			},
			"collided-cold": {
				Name:          "collided-cold",
				DNSName:       "collided-18842.example.invalid",
				DNSUnresolved: true,
			},
		},
		AddressSets: map[string]*AddressSet{
			"pure-dns-set":     {Name: "pure-dns-set", Addresses: []string{"cold", "failed"}},
			"set-with-dangler": {Name: "set-with-dangler", Addresses: []string{"cold", "no-such-addr"}},
			"set-with-tainted": {Name: "set-with-tainted", Addresses: []string{"cold", "mixed-cold"}},
		},
		CollidingNames: map[string]struct{}{
			"collided-cold": {},
		},
	}

	for _, name := range []string{"mixed-cold", "mixed-failed", "collided-cold"} {
		if ab.DNSEntryLookupFailed(name) {
			t.Errorf("%s: tainted/colliding entry must not report DNSEntryLookupFailed", name)
		}
		if ab.DNSEntryResolutionUnavailable(name) {
			t.Errorf("%s: tainted/colliding entry must not report DNSEntryResolutionUnavailable", name)
		}
		if ab.DNSResolutionUnavailableOnly(name) {
			t.Errorf("%s: tainted/colliding entry must not report DNSResolutionUnavailableOnly", name)
		}
	}
	for _, setName := range []string{"set-with-dangler", "set-with-tainted"} {
		if ab.DNSResolutionUnavailableOnly(setName) {
			t.Errorf("%s: address-set with a static failure must not report DNSResolutionUnavailableOnly", setName)
		}
	}
	// Controls: pure untainted DNS entries and a pure DNS set stay unavailable-only.
	for _, name := range []string{"cold", "failed", "pure-dns-set"} {
		if !ab.DNSResolutionUnavailableOnly(name) {
			t.Errorf("control %s: pure unavailable DNS must still report DNSResolutionUnavailableOnly", name)
		}
	}

	// Strict commit AND validatePolicyMatchAddressSetMembersStrict directly
	// must reject a policy referencing an address-set that mixes a cold-cache
	// dns-name with an undefined member (must not bypass via
	// DNSEntryResolutionUnavailable).
	tree := buildTree(t, []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security address-book global address cold dns-name cold-set-18842.example.invalid",
		"set security address-book global address-set mixed-bad address cold",
		"set security address-book global address-set mixed-bad address missing-member",
		"set security policies from-zone trust to-zone untrust policy p1 match source-address mixed-bad",
		"set security policies from-zone trust to-zone untrust policy p1 match destination-address any",
		"set security policies from-zone trust to-zone untrust policy p1 match application any",
		"set security policies from-zone trust to-zone untrust policy p1 then deny",
	})
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "missing-member") {
		t.Fatalf("strict commit must reject address-set mixing cold DNS with undefined member naming missing-member; got %v", err)
	}
	lenientCfg, lerr := CompileConfigLenient(tree)
	if lerr != nil {
		t.Fatalf("lenient compile: %v", lerr)
	}
	if err := validatePolicyMatchAddressSetMembersStrict(lenientCfg, false); err == nil || !strings.Contains(err.Error(), "missing-member") {
		t.Fatalf("validatePolicyMatchAddressSetMembersStrict must reject set mixing cold DNS with undefined member; got %v", err)
	}

	// Empty member reference after a cold DNS member must still report the
	// static empty-member culprit rather than the cold DNS sibling.
	ab.AddressSets["set-with-empty"] = &AddressSet{Name: "set-with-empty", Addresses: []string{"cold", ""}}
	if cause, dnsOnly := policyMatchAddressBookResolution(ab, "set-with-empty"); dnsOnly || cause == nil || !strings.Contains(cause.Error(), "empty member reference") {
		t.Fatalf("set-with-empty: got cause=%v dnsOnly=%v, want static empty member reference error", cause, dnsOnly)
	}
}

// #18842: junos-host deny projection must treat a tainted mixed address
// (prefix + dns-name, #9524) as unrepresentable even when DNS is cold or
// failed — both when sole and when paired with a valid static sibling.
func TestJunosHostRejectsTaintedMixedDNSAddress18842(t *testing.T) {
	for _, tc := range []struct {
		name      string
		addr      *Address
		withSib   bool
		wantRepr  bool
		wantFound bool
	}{
		{
			name: "sole tainted mixed cold DNS",
			addr: &Address{
				Name:               "mixed",
				Value:              "10.10.0.0/24",
				DNSName:            "mixed-cold-18842.example.invalid",
				DNSUnresolved:      true,
				UnimplementedForms: []string{"dns-name"},
			},
			withSib:   false,
			wantRepr:  false,
			wantFound: false,
		},
		{
			name: "tainted mixed cold DNS with static sibling",
			addr: &Address{
				Name:               "mixed",
				Value:              "10.10.0.0/24",
				DNSName:            "mixed-cold-18842.example.invalid",
				DNSUnresolved:      true,
				UnimplementedForms: []string{"dns-name"},
			},
			withSib:   true,
			wantRepr:  false,
			wantFound: false,
		},
		{
			name: "tainted mixed failed DNS with static sibling",
			addr: &Address{
				Name:               "mixed",
				Value:              "10.10.0.0/24",
				DNSName:            "mixed-failed-18842.example.invalid",
				DNSLookupFailed:    true,
				UnimplementedForms: []string{"dns-name"},
			},
			withSib:   true,
			wantRepr:  false,
			wantFound: false,
		},
		{
			name: "control: pure untainted cold DNS with static sibling stays representable",
			addr: &Address{
				Name:          "mixed",
				DNSName:       "pure-cold-18842.example.invalid",
				DNSUnresolved: true,
			},
			withSib:   true,
			wantRepr:  true,
			wantFound: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := jhTestConfig()
			cfg.Security.AddressBook.Addresses["mixed"] = tc.addr
			if !tc.wantRepr {
				if _, _, _, _, ok := junosHostResolveAddrSet(cfg, []string{"mixed"}, nil); ok {
					t.Fatal("junosHostResolveAddrSet must return ok=false for tainted mixed DNS entry")
				}
			}
			policies := []*Policy{jhDeny("block-mixed", []string{"mixed"}, []string{"any"})}
			if tc.withSib {
				policies = append(policies, jhDeny("block-static", []string{"bad-net"}, []string{"any"}))
			}
			cfg.Security.Policies = []*ZonePairPolicies{
				{FromZone: "untrust", ToZone: "junos-host", Policies: policies},
			}
			proj := BuildJunosHostDenyProjection(cfg)
			if len(proj.Programs) != 1 {
				t.Fatalf("expected 1 program, got %d", len(proj.Programs))
			}
			prog := proj.Programs[0]
			if prog.Representable != tc.wantRepr {
				t.Fatalf("Representable = %v, want %v (prog=%+v)", prog.Representable, tc.wantRepr, prog)
			}
			if proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-mixed")] {
				t.Fatal("block-mixed must not be marked rendered")
			}
			if tc.withSib {
				if got := proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-static")]; got != tc.wantFound {
					t.Fatalf("block-static rendered = %v, want %v", got, tc.wantFound)
				}
			}
		})
	}
}
