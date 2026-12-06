package policymatch

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func compileStrictConfig19292(t *testing.T, lines []string) *config.Config {
	t.Helper()
	tr := &config.ConfigTree{}
	for _, l := range lines {
		p, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		if err := tr.SetPath(p); err != nil {
			t.Fatalf("setpath %q: %v", l, err)
		}
	}
	cfg, err := config.CompileConfig(tr)
	if err != nil {
		t.Fatalf("strict compile failed: %v", err)
	}
	return cfg
}

func compileLenientConfig19292(t *testing.T, lines []string) *config.Config {
	t.Helper()
	tr := &config.ConfigTree{}
	for _, l := range lines {
		p, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		if err := tr.SetPath(p); err != nil {
			t.Fatalf("setpath %q: %v", l, err)
		}
	}
	cfg, err := config.CompileConfigLenient(tr)
	if err != nil {
		t.Fatalf("lenient compile failed: %v", err)
	}
	return cfg
}

func baseZoneLines19292() []string {
	return []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
		"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
		"set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
		"set security zones security-zone trust interfaces ge-0/0/0.0",
		"set security zones security-zone untrust interfaces ge-0/0/1.0",
		"set security policies default-policy deny-all",
	}
}

func query19292(src, dst string) Query {
	return Query{
		FromZone:  "trust",
		ToZone:    "untrust",
		SrcIP:     net.ParseIP(src),
		DstIP:     net.ParseIP(dst),
		SrcFamily: config.NATAddrFamily(src),
		DstFamily: config.NATAddrFamily(dst),
		Protocol:  "tcp",
		SrcPort:   PortPtr(12345),
		DstPort:   PortPtr(443),
	}
}

// #19292: range-address entries compile into ExpandedPrefixes with Value == "".
// policymatch must enforce all expanded CIDRs across boundaries, interior IPs,
// excluded rules, nested address-sets (including cycles), and both IPv4/IPv6.
func TestRangeAddressMatching19292(t *testing.T) {
	lines := append(baseZoneLines19292(),
		"set security address-book global address r4 range-address 10.0.1.10 to 10.0.1.20",
		"set security address-book global address r6 range-address 2001:db8:1::10 to 2001:db8:1::20",
		"set security address-book global address r4-exc range-address 10.0.1.100 to 10.0.1.105",
		"set security address-book global address-set inner-set address r4",
		"set security address-book global address-set inner-set address r6",
		"set security address-book global address-set outer-set address-set inner-set",
		"set security policies from-zone trust to-zone untrust policy deny-range-set match source-address outer-set",
		"set security policies from-zone trust to-zone untrust policy deny-range-set match destination-address any",
		"set security policies from-zone trust to-zone untrust policy deny-range-set match application any",
		"set security policies from-zone trust to-zone untrust policy deny-range-set then deny",
		"set security policies from-zone trust to-zone untrust policy permit-except-r4 match source-address r4-exc",
		"set security policies from-zone trust to-zone untrust policy permit-except-r4 match source-address-excluded",
		"set security policies from-zone trust to-zone untrust policy permit-except-r4 match destination-address 10.0.2.50/32",
		"set security policies from-zone trust to-zone untrust policy permit-except-r4 match application any",
		"set security policies from-zone trust to-zone untrust policy permit-except-r4 then permit",
		"set security policies from-zone trust to-zone untrust policy permit-fallback match source-address any",
		"set security policies from-zone trust to-zone untrust policy permit-fallback match destination-address 10.0.2.10/32",
		"set security policies from-zone trust to-zone untrust policy permit-fallback match application any",
		"set security policies from-zone trust to-zone untrust policy permit-fallback then permit",
		"set security policies from-zone trust to-zone untrust policy permit-v6-fallback match source-address any",
		"set security policies from-zone trust to-zone untrust policy permit-v6-fallback match destination-address 2001:db8:2::10/128",
		"set security policies from-zone trust to-zone untrust policy permit-v6-fallback match application any",
		"set security policies from-zone trust to-zone untrust policy permit-v6-fallback then permit",
	)
	cfg := compileStrictConfig19292(t, lines)
	if cfg.Security.AddressBook.Addresses["r4"].Value != "" {
		t.Fatalf("premise: compiled range-address must leave Value empty, got %q", cfg.Security.AddressBook.Addresses["r4"].Value)
	}

	cases := []struct {
		name       string
		src, dst   string
		wantMatch  bool
		wantAction config.PolicyAction
		wantPolicy string
	}{
		{"v4 low boundary denied", "10.0.1.10", "10.0.2.10", true, config.PolicyDeny, "deny-range-set"},
		{"v4 interior denied", "10.0.1.15", "10.0.2.10", true, config.PolicyDeny, "deny-range-set"},
		{"v4 high boundary denied", "10.0.1.20", "10.0.2.10", true, config.PolicyDeny, "deny-range-set"},
		{"v4 below range permitted", "10.0.1.9", "10.0.2.10", true, config.PolicyPermit, "permit-fallback"},
		{"v4 above range permitted", "10.0.1.21", "10.0.2.10", true, config.PolicyPermit, "permit-fallback"},
		{"v6 low boundary denied", "2001:db8:1::10", "2001:db8:2::10", true, config.PolicyDeny, "deny-range-set"},
		{"v6 interior denied", "2001:db8:1::18", "2001:db8:2::10", true, config.PolicyDeny, "deny-range-set"},
		{"v6 high boundary denied", "2001:db8:1::20", "2001:db8:2::10", true, config.PolicyDeny, "deny-range-set"},
		{"v6 below range permitted", "2001:db8:1::f", "2001:db8:2::10", true, config.PolicyPermit, "permit-v6-fallback"},
		{"v6 above range permitted", "2001:db8:1::21", "2001:db8:2::10", true, config.PolicyPermit, "permit-v6-fallback"},
		{"excluded range interior falls through to default deny", "10.0.1.102", "10.0.2.50", false, config.PolicyDeny, ""},
		{"excluded range boundary falls through to default deny", "10.0.1.105", "10.0.2.50", false, config.PolicyDeny, ""},
		{"excluded range outside matches permit", "10.0.1.106", "10.0.2.50", true, config.PolicyPermit, "permit-except-r4"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Match(cfg, query19292(tc.src, tc.dst))
			if res.ContentRejected {
				t.Fatalf("unexpected ContentRejected: %v", res.ContentRejectionReasons)
			}
			if res.Matched != tc.wantMatch || res.Action != tc.wantAction || res.PolicyName != tc.wantPolicy {
				t.Fatalf("Match(%s->%s) = (matched=%v action=%v policy=%q), want (matched=%v action=%v policy=%q)",
					tc.src, tc.dst, res.Matched, res.Action, res.PolicyName,
					tc.wantMatch, tc.wantAction, tc.wantPolicy)
			}
		})
	}

	t.Run("cyclic address-set with range-address terminates and enforces range", func(t *testing.T) {
		cycCfg := compileLenientConfig19292(t, append(baseZoneLines19292(),
			"set security address-book global address r4 range-address 10.0.1.10 to 10.0.1.15",
			"set security address-book global address-set cyc-a address r4",
			"set security address-book global address-set cyc-a address-set cyc-b",
			"set security address-book global address-set cyc-b address-set cyc-a",
			"set security policies from-zone trust to-zone untrust policy deny-cyc match source-address cyc-a",
			"set security policies from-zone trust to-zone untrust policy deny-cyc match destination-address any",
			"set security policies from-zone trust to-zone untrust policy deny-cyc match application any",
			"set security policies from-zone trust to-zone untrust policy deny-cyc then deny",
			"set security policies from-zone trust to-zone untrust policy permit-all match source-address any",
			"set security policies from-zone trust to-zone untrust policy permit-all match destination-address any",
			"set security policies from-zone trust to-zone untrust policy permit-all match application any",
			"set security policies from-zone trust to-zone untrust policy permit-all then permit",
		))
		if res := Match(cycCfg, query19292("10.0.1.12", "10.0.2.10")); res.ContentRejected || !res.Matched || res.Action != config.PolicyDeny || res.PolicyName != "deny-cyc" {
			t.Fatalf("cyclic set with concrete range must deny in-range IP, got %+v", res)
		}
		if res := Match(cycCfg, query19292("10.0.1.99", "10.0.2.10")); res.ContentRejected || !res.Matched || res.Action != config.PolicyPermit || res.PolicyName != "permit-all" {
			t.Fatalf("cyclic set with concrete range must permit out-of-range IP, got %+v", res)
		}
	})
}

// #19292: wildcard-address entries use Junos polarity (#16544): set mask bits
// are care bits, 0 bits are don't-care. Contiguous masks enforce their CIDR
// (IPv4 & IPv6, positive, excluded, nested in address-set); non-contiguous
// masks are tainted in UnimplementedForms and fail closed (strict reject;
// lenient ContentRejected=true).
func TestWildcardAddressMatching19292(t *testing.T) {
	lines := append(baseZoneLines19292(),
		"set security address-book global address wc4 wildcard-address 10.1.2.99/255.255.255.0",
		"set security address-book global address wc6 wildcard-address 2001:db8:abcd::99/ffff:ffff:ffff::",
		"set security address-book global address wc4-host wildcard-address 10.1.9.7/255.255.255.255",
		"set security address-book global address-set wc-set address wc4",
		"set security address-book global address-set wc-set address wc6",
		"set security policies from-zone trust to-zone untrust policy deny-wc match source-address wc-set",
		"set security policies from-zone trust to-zone untrust policy deny-wc match destination-address any",
		"set security policies from-zone trust to-zone untrust policy deny-wc match application any",
		"set security policies from-zone trust to-zone untrust policy deny-wc then deny",
		"set security policies from-zone trust to-zone untrust policy permit-except-host match source-address wc4-host",
		"set security policies from-zone trust to-zone untrust policy permit-except-host match source-address-excluded",
		"set security policies from-zone trust to-zone untrust policy permit-except-host match destination-address 10.0.2.60/32",
		"set security policies from-zone trust to-zone untrust policy permit-except-host match application any",
		"set security policies from-zone trust to-zone untrust policy permit-except-host then permit",
		"set security policies from-zone trust to-zone untrust policy permit-v4 match source-address any-ipv4",
		"set security policies from-zone trust to-zone untrust policy permit-v4 match destination-address 10.0.2.10/32",
		"set security policies from-zone trust to-zone untrust policy permit-v4 match application any",
		"set security policies from-zone trust to-zone untrust policy permit-v4 then permit",
		"set security policies from-zone trust to-zone untrust policy permit-v6 match source-address any-ipv6",
		"set security policies from-zone trust to-zone untrust policy permit-v6 match destination-address 2001:db8:2::10/128",
		"set security policies from-zone trust to-zone untrust policy permit-v6 match application any",
		"set security policies from-zone trust to-zone untrust policy permit-v6 then permit",
	)
	cfg := compileStrictConfig19292(t, lines)

	cases := []struct {
		name       string
		src, dst   string
		wantMatch  bool
		wantAction config.PolicyAction
		wantPolicy string
	}{
		{"v4 /24 wildcard matches inside", "10.1.2.42", "10.0.2.10", true, config.PolicyDeny, "deny-wc"},
		{"v4 /24 wildcard misses outside", "10.1.3.42", "10.0.2.10", true, config.PolicyPermit, "permit-v4"},
		{"v6 /48 wildcard matches inside", "2001:db8:abcd:ffff::1", "2001:db8:2::10", true, config.PolicyDeny, "deny-wc"},
		{"v6 /48 wildcard misses outside", "2001:db8:abce::1", "2001:db8:2::10", true, config.PolicyPermit, "permit-v6"},
		{"v4 /32 excluded wildcard blocks exact host", "10.1.9.7", "10.0.2.60", false, config.PolicyDeny, ""},
		{"v4 /32 excluded wildcard permits neighbor", "10.1.9.8", "10.0.2.60", true, config.PolicyPermit, "permit-except-host"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Match(cfg, query19292(tc.src, tc.dst))
			if res.ContentRejected {
				t.Fatalf("unexpected ContentRejected: %v", res.ContentRejectionReasons)
			}
			if res.Matched != tc.wantMatch || res.Action != tc.wantAction || res.PolicyName != tc.wantPolicy {
				t.Fatalf("Match(%s->%s) = (matched=%v action=%v policy=%q), want (matched=%v action=%v policy=%q)",
					tc.src, tc.dst, res.Matched, res.Action, res.PolicyName,
					tc.wantMatch, tc.wantAction, tc.wantPolicy)
			}
		})
	}

	t.Run("non-contiguous wildcard mask fails closed", func(t *testing.T) {
		badLines := append(baseZoneLines19292(),
			"set security address-book global address wc-bad wildcard-address 10.1.2.3/255.0.255.0",
			"set security policies from-zone trust to-zone untrust policy deny-bad match source-address wc-bad",
			"set security policies from-zone trust to-zone untrust policy deny-bad match destination-address any",
			"set security policies from-zone trust to-zone untrust policy deny-bad match application any",
			"set security policies from-zone trust to-zone untrust policy deny-bad then deny",
			"set security policies from-zone trust to-zone untrust policy permit-all match source-address any",
			"set security policies from-zone trust to-zone untrust policy permit-all match destination-address any",
			"set security policies from-zone trust to-zone untrust policy permit-all match application any",
			"set security policies from-zone trust to-zone untrust policy permit-all then permit",
		)
		lenient := compileLenientConfig19292(t, badLines)
		res := Match(lenient, query19292("10.1.2.3", "10.0.2.10"))
		if !res.ContentRejected {
			t.Fatalf("non-contiguous wildcard must be ContentRejected (fail-closed), got %+v", res)
		}
	})
}

// #19292: resolved dns-name entries (dual-stack, ipv4-only, ipv6-only, nested
// in address-set, positive & excluded, and unavailable DNS quarantine #17722)
// must match in parity with the userspace dataplane.
func TestDNSNameAddressMatching19292(t *testing.T) {
	restoreDual := config.SeedDNSAnswerCacheForTest("dual-19292.example.test", "", []string{"198.51.100.10/32", "2001:db8:99::10/128"})
	defer restoreDual()
	restoreV4 := config.SeedDNSAnswerCacheForTest("v4only-19292.example.test", "ipv4-only", []string{"198.51.100.20/32"})
	defer restoreV4()
	restoreV6 := config.SeedDNSAnswerCacheForTest("v6only-19292.example.test", "ipv6-only", []string{"2001:db8:99::20/128"})
	defer restoreV6()

	lines := append(baseZoneLines19292(),
		"set security address-book global address dns-dual dns-name dual-19292.example.test",
		"set security address-book global address dns-v4 dns-name v4only-19292.example.test ipv4-only",
		"set security address-book global address dns-v6 dns-name v6only-19292.example.test ipv6-only",
		"set security address-book global address-set dns-set address dns-v4",
		"set security address-book global address-set dns-set address dns-v6",
		"set security policies from-zone trust to-zone untrust policy deny-dns-set match source-address any",
		"set security policies from-zone trust to-zone untrust policy deny-dns-set match destination-address dns-set",
		"set security policies from-zone trust to-zone untrust policy deny-dns-set match application any",
		"set security policies from-zone trust to-zone untrust policy deny-dns-set then deny",
		"set security policies from-zone trust to-zone untrust policy permit-except-dual match source-address any",
		"set security policies from-zone trust to-zone untrust policy permit-except-dual match destination-address dns-dual",
		"set security policies from-zone trust to-zone untrust policy permit-except-dual match destination-address-excluded",
		"set security policies from-zone trust to-zone untrust policy permit-except-dual match application any",
		"set security policies from-zone trust to-zone untrust policy permit-except-dual then permit",
	)
	cfg := compileStrictConfig19292(t, lines)

	cases := []struct {
		name       string
		src, dst   string
		wantMatch  bool
		wantAction config.PolicyAction
		wantPolicy string
	}{
		{"ipv4-only dns in address-set denied", "10.0.1.5", "198.51.100.20", true, config.PolicyDeny, "deny-dns-set"},
		{"ipv6-only dns in address-set denied", "2001:db8:1::5", "2001:db8:99::20", true, config.PolicyDeny, "deny-dns-set"},
		{"excluded dual-stack dns blocks v4 answer", "10.0.1.5", "198.51.100.10", false, config.PolicyDeny, ""},
		{"excluded dual-stack dns blocks v6 answer", "2001:db8:1::5", "2001:db8:99::10", false, config.PolicyDeny, ""},
		{"excluded dual-stack dns permits other v4", "10.0.1.5", "198.51.100.99", true, config.PolicyPermit, "permit-except-dual"},
		{"excluded dual-stack dns permits other v6", "2001:db8:1::5", "2001:db8:99::99", true, config.PolicyPermit, "permit-except-dual"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Match(cfg, query19292(tc.src, tc.dst))
			if res.ContentRejected {
				t.Fatalf("unexpected ContentRejected: %v", res.ContentRejectionReasons)
			}
			if res.Matched != tc.wantMatch || res.Action != tc.wantAction || res.PolicyName != tc.wantPolicy {
				t.Fatalf("Match(%s->%s) = (matched=%v action=%v policy=%q), want (matched=%v action=%v policy=%q)",
					tc.src, tc.dst, res.Matched, res.Action, res.PolicyName,
					tc.wantMatch, tc.wantAction, tc.wantPolicy)
			}
		})
	}

	t.Run("ipv4-only excludes v6 family and cross-family excluded matches", func(t *testing.T) {
		famCfg := compileStrictConfig19292(t, append(baseZoneLines19292(),
			"set security address-book global address dns-v4 dns-name v4only-19292.example.test ipv4-only",
			"set security policies from-zone trust to-zone untrust policy permit-v4-only match source-address any",
			"set security policies from-zone trust to-zone untrust policy permit-v4-only match destination-address dns-v4",
			"set security policies from-zone trust to-zone untrust policy permit-v4-only match application any",
			"set security policies from-zone trust to-zone untrust policy permit-v4-only then permit",
			"set security policies from-zone trust to-zone untrust policy permit-exc-v4 match source-address any",
			"set security policies from-zone trust to-zone untrust policy permit-exc-v4 match destination-address dns-v4",
			"set security policies from-zone trust to-zone untrust policy permit-exc-v4 match destination-address-excluded",
			"set security policies from-zone trust to-zone untrust policy permit-exc-v4 match application any",
			"set security policies from-zone trust to-zone untrust policy permit-exc-v4 then permit",
		))
		if res := Match(famCfg, query19292("10.0.1.5", "198.51.100.20")); !res.Matched || res.Action != config.PolicyPermit || res.PolicyName != "permit-v4-only" {
			t.Fatalf("v4 query against ipv4-only dns-name must match permit-v4-only, got %+v", res)
		}
		// Cross-family excluded (#3023): v6 query does not match positive v4-only
		// dns-v4, and on the excluded rule v4Empty==false so the v6 destination is
		// trivially not in the v4-only excluded set and matches permit-exc-v4.
		if res := Match(famCfg, query19292("2001:db8:1::5", "2001:db8:99::20")); !res.Matched || res.Action != config.PolicyPermit || res.PolicyName != "permit-exc-v4" {
			t.Fatalf("v6 query against ipv4-only excluded dns-name must match permit-exc-v4, got %+v", res)
		}
	})

	t.Run("unavailable DNS: positive permit match-none vs deny/excluded quarantined to deny (#17722)", func(t *testing.T) {
		unavailCfg := cfgWith(config.SecurityConfig{
			DefaultPolicy: config.PolicyDeny,
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"cold-dns": {Name: "cold-dns", DNSName: "cold-19292.example.invalid", DNSUnresolved: true},
					"fail-dns": {Name: "fail-dns", DNSName: "fail-19292.example.invalid", DNSLookupFailed: true},
					"ok-dst":   {Name: "ok-dst", Value: "10.0.2.88/32"},
				},
			},
			Policies: []*config.ZonePairPolicies{
				zonePair("trust", "untrust",
					&config.Policy{
						Name:   "permit-cold",
						Action: config.PolicyPermit,
						Match: config.PolicyMatch{
							SourceAddresses:      []string{"any"},
							DestinationAddresses: []string{"cold-dns"},
							Applications:         []string{"any"},
						},
					},
					&config.Policy{
						Name:   "deny-failed",
						Action: config.PolicyDeny,
						Match: config.PolicyMatch{
							SourceAddresses:      []string{"fail-dns"},
							DestinationAddresses: []string{"ok-dst"},
							Applications:         []string{"any"},
						},
					},
					&config.Policy{
						Name:   "permit-after",
						Action: config.PolicyPermit,
						Match: config.PolicyMatch{
							SourceAddresses:      []string{"any"},
							DestinationAddresses: []string{"any"},
							Applications:         []string{"any"},
						},
					},
				),
			},
		}, config.ApplicationsConfig{})

		// Positive permit with cold DNS does not match, so traffic to a
		// non-ok-dst destination falls through to permit-after (sibling survives).
		sibling := Match(unavailCfg, query19292("10.0.1.5", "10.0.2.99"))
		if sibling.ContentRejected || !sibling.Matched || sibling.Action != config.PolicyPermit || sibling.PolicyName != "permit-after" {
			t.Fatalf("sibling permit must survive per-rule DNS quarantine, got %+v", sibling)
		}
		// Traffic matching deny-failed's destination (ok-dst) MUST hit the
		// quarantined deny-failed rule instead of falling through to permit-after!
		quarantined := Match(unavailCfg, query19292("10.0.1.5", "10.0.2.88"))
		if quarantined.ContentRejected || !quarantined.Matched || quarantined.Action != config.PolicyDeny || quarantined.PolicyName != "deny-failed" {
			t.Fatalf("unavailable-DNS deny must quarantine to deny (not bypass to permit-after), got %+v", quarantined)
		}

		// Excluded permit with unavailable DNS is also quarantined to deny.
		excCfg := cfgWith(config.SecurityConfig{
			DefaultPolicy: config.PolicyPermit,
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"fail-dns": {Name: "fail-dns", DNSName: "fail-19292.example.invalid", DNSLookupFailed: true},
				},
			},
			Policies: []*config.ZonePairPolicies{
				zonePair("trust", "untrust", &config.Policy{
					Name:   "permit-exc-fail",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"fail-dns"},
						SourceAddressExcluded: true,
						DestinationAddresses:  []string{"10.0.2.77/32"},
						Applications:          []string{"any"},
					},
				}),
			},
		}, config.ApplicationsConfig{})
		excRes := Match(excCfg, query19292("10.0.1.5", "10.0.2.77"))
		if excRes.ContentRejected || !excRes.Matched || excRes.Action != config.PolicyDeny || excRes.PolicyName != "permit-exc-fail" {
			t.Fatalf("excluded permit with unavailable DNS must quarantine to deny, got %+v", excRes)
		}
	})
}
