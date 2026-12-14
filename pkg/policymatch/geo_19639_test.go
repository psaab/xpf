package policymatch

import (
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/geoip"
)

// #19639 (PM02): Policy simulation must evaluate GeoIP country and ASN
// constraints (including all four exclusions and fail-closed unknown-IP
// semantics) against an immutable, generation-identified GeoIP snapshot, or
// return GeoIPUnresolved when database data or query IP is unavailable.
func TestMatchGeoIPAndASNConstraints19639(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
	}
	cfg.Security.DefaultPolicy = config.PolicyDeny
	cfg.Security.Policies = []*config.ZonePairPolicies{
		{
			FromZone: "trust",
			ToZone:   "untrust",
			Policies: []*config.Policy{
				{
					Name:   "deny-ru-src",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
						SourceCountries:      []string{"RU"},
					},
				},
				{
					Name:   "permit-us-dst",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
						DestinationCountries: []string{"US"},
					},
				},
				{
					Name:   "deny-not-de-src",
					Action: config.PolicyReject,
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"any"},
						DestinationAddresses:  []string{"any"},
						Applications:          []string{"any"},
						SourceCountries:       []string{"DE"},
						SourceCountryExcluded: true,
					},
				},
				{
					Name:   "permit-asn-13335",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
						DestinationASNs:      []uint32{13335},
					},
				},
				{
					Name:   "deny-not-asn-64512",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
						SourceASNs:           []uint32{64512},
						SourceASNExcluded:    true,
					},
				},
				{
					Name:   "fallback-permit",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
					},
				},
			},
		},
	}

	snapV1 := NewGeoIPSnapshotFromTable(&geoip.TableSnapshot{
		Generation: 7,
		CountryV4: []geoip.CountryPrefixEntry{
			{Prefix: "198.51.100.0/24", Country: "US"},
			{Prefix: "203.0.113.0/24", Country: "RU"},
			{Prefix: "192.0.2.0/24", Country: "DE"},
			{Prefix: "192.0.2.128/25", Country: "FR"}, // more-specific LPM override
		},
		ASNV4: []geoip.ASNPrefixEntry{
			{Prefix: "192.0.2.0/24", ASN: 64512},
			{Prefix: "198.51.100.0/24", ASN: 13335},
			{Prefix: "203.0.113.0/24", ASN: 65000},
		},
	})

	q := func(src, dst string, g *GeoIPSnapshot) Query {
		return Query{
			FromZone: "trust",
			ToZone:   "untrust",
			SrcIP:    net.ParseIP(src),
			DstIP:    net.ParseIP(dst),
			Protocol: "tcp",
			DstPort:  PortPtr(443),
			GeoIP:    g,
		}
	}

	// 1. Unavailable DB -> GeoIPUnresolved (never definite match/default).
	resNoDB := Match(cfg, q("203.0.113.5", "198.51.100.5", nil))
	if resNoDB.Matched || resNoDB.DefaultUsed || !resNoDB.GeoIPUnresolved {
		t.Fatalf("nil GeoIP must yield GeoIPUnresolved without definite verdict: %+v", resNoDB)
	}
	if !strings.HasPrefix(resNoDB.DisplayAction(), GeoIPUnresolvedNotePrefix) {
		t.Fatalf("DisplayAction = %q, want prefix %q", resNoDB.DisplayAction(), GeoIPUnresolvedNotePrefix)
	}

	// 2. Omitted source-ip with loaded DB -> GeoIPUnresolved.
	resNoIP := Match(cfg, q("", "198.51.100.5", snapV1))
	if resNoIP.Matched || resNoIP.DefaultUsed || !resNoIP.GeoIPUnresolved {
		t.Fatalf("omitted src IP hitting source-country rule must be GeoIPUnresolved: %+v", resNoIP)
	}

	// 3. Positive source-country match (RU -> deny-ru-src) with generation 7.
	resRU := Match(cfg, q("203.0.113.5", "198.51.100.5", snapV1))
	if !resRU.Matched || resRU.PolicyName != "deny-ru-src" || resRU.Action != config.PolicyDeny || resRU.GeoIPGeneration != 7 {
		t.Fatalf("RU src verdict = %+v, want deny-ru-src gen=7", resRU)
	}

	// 4. Negative source-country (DE), positive destination-country (US -> permit-us-dst).
	resUS := Match(cfg, q("192.0.2.10", "198.51.100.5", snapV1))
	if !resUS.Matched || resUS.PolicyName != "permit-us-dst" || resUS.Action != config.PolicyPermit || resUS.GeoIPGeneration != 7 {
		t.Fatalf("DE->US verdict = %+v, want permit-us-dst gen=7", resUS)
	}

	// 5. LPM override: 192.0.2.200 is FR (not DE) -> matches deny-not-de-src (excluded DE)!
	resFR := Match(cfg, q("192.0.2.200", "10.9.9.9", snapV1))
	if !resFR.Matched || resFR.PolicyName != "deny-not-de-src" || resFR.Action != config.PolicyReject || resFR.GeoIPGeneration != 7 {
		t.Fatalf("FR->unknown verdict = %+v, want deny-not-de-src gen=7", resFR)
	}

	// 6. Unknown source IP (10.1.1.1, not in DB): fails closed in BOTH positive
	//    (deny-ru-src) AND excluded (deny-not-de-src, deny-not-asn-64512) modes,
	//    matching fallback-permit!
	resUnknown := Match(cfg, q("10.1.1.1", "10.2.2.2", snapV1))
	if !resUnknown.Matched || resUnknown.PolicyName != "fallback-permit" || resUnknown.GeoIPGeneration != 7 {
		t.Fatalf("unknown IP verdict = %+v, want fallback-permit (unknown fails closed in excluded modes too)", resUnknown)
	}

	// 7. Source is DE (passes deny-not-de-src), destination is unknown country
	//    but ASN 13335? Test ASN rule directly using DE src -> 198.51.100.5?
	//    For dst ASN 13335 without US country, build a second generation where
	//    198.51.100.0/24 moves to JP while keeping ASN 13335.
	snapV2 := NewGeoIPSnapshotFromTable(&geoip.TableSnapshot{
		Generation: 8,
		CountryV4: []geoip.CountryPrefixEntry{
			{Prefix: "198.51.100.0/24", Country: "JP"},
			{Prefix: "192.0.2.0/24", Country: "DE"},
		},
		ASNV4: []geoip.ASNPrefixEntry{
			{Prefix: "192.0.2.0/24", ASN: 64512},
			{Prefix: "198.51.100.0/24", ASN: 13335},
		},
	})
	resV2 := Match(cfg, q("192.0.2.10", "198.51.100.5", snapV2))
	if !resV2.Matched || resV2.PolicyName != "permit-asn-13335" || resV2.GeoIPGeneration != 8 {
		t.Fatalf("gen=8 DE->JP(AS13335) verdict = %+v, want permit-asn-13335 gen=8", resV2)
	}

	// 8. Country-only DB (HasASN=false) hitting permit-asn-13335 -> GeoIPUnresolved!
	countryOnly := NewGeoIPSnapshotFromTable(&geoip.TableSnapshot{
		Generation: 9,
		CountryV4: []geoip.CountryPrefixEntry{
			{Prefix: "192.0.2.0/24", Country: "DE"},
			{Prefix: "198.51.100.0/24", Country: "JP"},
		},
	})
	resNoASN := Match(cfg, q("192.0.2.10", "198.51.100.5", countryOnly))
	if resNoASN.Matched || resNoASN.DefaultUsed || !resNoASN.GeoIPUnresolved || resNoASN.GeoIPGeneration != 9 {
		t.Fatalf("country-only DB hitting ASN rule must be GeoIPUnresolved gen=9: %+v", resNoASN)
	}

	// 9. Destination country/ASN exclusion rules also evaluate accurately.
	cfgDstEx := &config.Config{}
	cfgDstEx.Security.Zones = cfg.Security.Zones
	cfgDstEx.Security.DefaultPolicy = config.PolicyDeny
	cfgDstEx.Security.Policies = []*config.ZonePairPolicies{{
		FromZone: "trust", ToZone: "untrust",
		Policies: []*config.Policy{
			{
				Name:   "deny-not-us-dst",
				Action: config.PolicyDeny,
				Match: config.PolicyMatch{
					SourceAddresses:            []string{"any"},
					DestinationAddresses:       []string{"any"},
					Applications:               []string{"any"},
					DestinationCountries:       []string{"US"},
					DestinationCountryExcluded: true,
				},
			},
			{
				Name:   "permit-not-asn-65000-dst",
				Action: config.PolicyPermit,
				Match: config.PolicyMatch{
					SourceAddresses:        []string{"any"},
					DestinationAddresses:   []string{"any"},
					Applications:           []string{"any"},
					DestinationASNs:        []uint32{65000},
					DestinationASNExcluded: true,
				},
			},
		},
	}}
	// Dst is RU -> matches deny-not-us-dst.
	rDstRU := Match(cfgDstEx, q("192.0.2.10", "203.0.113.5", snapV1))
	if !rDstRU.Matched || rDstRU.PolicyName != "deny-not-us-dst" {
		t.Fatalf("dst=RU verdict = %+v, want deny-not-us-dst", rDstRU)
	}
	// Dst is US + AS13335 -> skips deny-not-us-dst, matches permit-not-asn-65000-dst.
	rDstUS := Match(cfgDstEx, q("192.0.2.10", "198.51.100.5", snapV1))
	if !rDstUS.Matched || rDstUS.PolicyName != "permit-not-asn-65000-dst" {
		t.Fatalf("dst=US/AS13335 verdict = %+v, want permit-not-asn-65000-dst", rDstUS)
	}

	// 10. IPv6 LPM, transition ranges (6to4 / Teredo), deterministic last-wins
	//     tie-breaking, orphan-exclude, multi-dim short-circuiting, memoization,
	//     non-first-fragment GeoIP deny, and junos-host GeoIP rule.
	t.Run("v6-lpm-transition-ties-orphan-memo-frag-host", func(t *testing.T) {
		tbl := NewGeoIPSnapshotFromTable(&geoip.TableSnapshot{
			Generation: 55,
			CountryV4: []geoip.CountryPrefixEntry{
				{Prefix: "198.51.100.0/24", Country: "US"},
				{Prefix: "198.51.100.0/24", Country: "CA"}, // equal-length last-wins -> CA
			},
			CountryV6: []geoip.CountryPrefixEntry{
				{Prefix: "2001:db8::/32", Country: "DE"},
				{Prefix: "2001:db8:1::/48", Country: "FR"}, // more specific LPM -> FR
			},
			ASNV4: []geoip.ASNPrefixEntry{
				{Prefix: "198.51.100.0/24", ASN: 111},
				{Prefix: "198.51.100.0/24", ASN: 222}, // last-wins -> 222
			},
			ASNV6: []geoip.ASNPrefixEntry{
				{Prefix: "2001:db8::/32", ASN: 64512},
			},
		})
		// Equal-length tie-break last-wins: 198.51.100.5 -> CA, AS222.
		if cc, okC, asn, okA := tbl.Lookup(net.ParseIP("198.51.100.5")); !okC || cc != "CA" || !okA || asn != 222 {
			t.Fatalf("tie-break = (%q,%v,%d,%v), want (CA,true,222,true)", cc, okC, asn, okA)
		}
		// IPv6 LPM: 2001:db8:1::1 -> FR, AS64512.
		if cc, okC, asn, okA := tbl.Lookup(net.ParseIP("2001:db8:1::1")); !okC || cc != "FR" || !okA || asn != 64512 {
			t.Fatalf("v6 LPM = (%q,%v,%d,%v), want (FR,true,64512,true)", cc, okC, asn, okA)
		}
		// 6to4 transition (2002:c633:6405::1 embeds 198.51.100.5) -> CA, AS222.
		if cc, okC, asn, okA := tbl.Lookup(net.ParseIP("2002:c633:6405::1")); !okC || cc != "CA" || !okA || asn != 222 {
			t.Fatalf("6to4 transition = (%q,%v,%d,%v), want (CA,true,222,true)", cc, okC, asn, okA)
		}
		// Teredo transition (2001:0000:c633:6405::1 embeds 198.51.100.5) -> CA, AS222.
		if cc, okC, asn, okA := tbl.Lookup(net.ParseIP("2001:0000:c633:6405::1")); !okC || cc != "CA" || !okA || asn != 222 {
			t.Fatalf("Teredo transition = (%q,%v,%d,%v), want (CA,true,222,true)", cc, okC, asn, okA)
		}

		// Orphan-exclude (empty country list with excluded=true) fails closed
		// deterministically even without a DB (NOT GeoIPUnresolved).
		cfgOrphan := &config.Config{}
		cfgOrphan.Security.Zones = cfg.Security.Zones
		cfgOrphan.Security.DefaultPolicy = config.PolicyPermit
		cfgOrphan.Security.Policies = []*config.ZonePairPolicies{{
			FromZone: "trust", ToZone: "untrust",
			Policies: []*config.Policy{{
				Name:   "orphan-ex",
				Action: config.PolicyDeny,
				Match: config.PolicyMatch{
					SourceAddresses:       []string{"any"},
					DestinationAddresses:  []string{"any"},
					Applications:          []string{"any"},
					SourceCountryExcluded: true,
				},
			}},
		}}
		if r := Match(cfgOrphan, q("198.51.100.1", "192.0.2.1", nil)); r.GeoIPUnresolved || !r.DefaultUsed || r.Action != config.PolicyPermit {
			t.Fatalf("orphan exclude should fail closed and fall through to default permit: %+v", r)
		}

		// Same-rule multi-dimension short-circuit: country-only DB + rule with
		// source-country RU AND destination-asn 13335; srcIP is DE -> definite miss!
		cfgMulti := &config.Config{}
		cfgMulti.Security.Zones = cfg.Security.Zones
		cfgMulti.Security.DefaultPolicy = config.PolicyPermit
		cfgMulti.Security.Policies = []*config.ZonePairPolicies{{
			FromZone: "trust", ToZone: "untrust",
			Policies: []*config.Policy{{
				Name:   "ru-and-asn",
				Action: config.PolicyDeny,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
					SourceCountries:      []string{"RU"},
					DestinationASNs:      []uint32{13335},
				},
			}},
		}}
		if r := Match(cfgMulti, q("192.0.2.10", "198.51.100.5", countryOnly)); r.GeoIPUnresolved || !r.DefaultUsed {
			t.Fatalf("same-rule definite country miss must override missing ASN DB, got %+v", r)
		}

		// Memoization: 50 GeoIP rules must invoke Lookup at most 2 times (once src, once dst).
		var calls int
		countingSnap := &GeoIPSnapshot{
			Generation: 99,
			HasCountry: true,
			HasASN:     true,
			Lookup: func(ip net.IP) (string, bool, uint32, bool) {
				calls++
				return "US", true, 13335, true
			},
		}
		manyPols := make([]*config.Policy, 0, 50)
		for i := 0; i < 50; i++ {
			manyPols = append(manyPols, &config.Policy{
				Name:   "ru-only",
				Action: config.PolicyDeny,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
					SourceCountries:      []string{"RU"},
					DestinationCountries: []string{"RU"},
				},
			})
		}
		cfgMany := &config.Config{}
		cfgMany.Security.Zones = cfg.Security.Zones
		cfgMany.Security.DefaultPolicy = config.PolicyPermit
		cfgMany.Security.Policies = []*config.ZonePairPolicies{{FromZone: "trust", ToZone: "untrust", Policies: manyPols}}
		_ = Match(cfgMany, q("198.51.100.1", "192.0.2.1", countingSnap))
		if calls > 2 {
			t.Fatalf("GeoIP Lookup called %d times across 50 rules, want <= 2 (memoized)", calls)
		}

		// Non-first-fragment against port-bearing GeoIP deny:
		//   - src=DE (misses deny-ru-http) -> later permit MUST NOT be overridden!
		//   - src=RU (matches deny-ru-http) -> later permit IS overridden to FragmentAssociatedDeny!
		//   - GeoIP=nil -> returns GeoIPUnresolved (never fabricated permit or override)!
		cfgFrag := &config.Config{}
		cfgFrag.Security.Zones = cfg.Security.Zones
		cfgFrag.Security.DefaultPolicy = config.PolicyDeny
		cfgFrag.Security.Policies = []*config.ZonePairPolicies{{
			FromZone: "trust", ToZone: "untrust",
			Policies: []*config.Policy{
				{
					Name:   "deny-ru-http",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"junos-http"},
						SourceCountries:      []string{"RU"},
					},
				},
				{
					Name:   "permit-all",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
					},
				},
			},
		}}
		fragDE := q("192.0.2.10", "198.51.100.5", snapV1)
		fragDE.NonFirstFragment = true
		if r := Match(cfgFrag, fragDE); !r.Matched || r.PolicyName != "permit-all" || r.FragmentAssociatedDeny {
			t.Fatalf("non-first-frag DE must not be overridden by RU deny: %+v", r)
		}
		fragRU := q("203.0.113.5", "198.51.100.5", snapV1)
		fragRU.NonFirstFragment = true
		if r := Match(cfgFrag, fragRU); !r.Matched || !r.FragmentAssociatedDeny || r.PolicyName != "deny-ru-http" {
			t.Fatalf("non-first-frag RU must override to deny-ru-http: %+v", r)
		}
		fragNoDB := q("203.0.113.5", "198.51.100.5", nil)
		fragNoDB.NonFirstFragment = true
		if r := Match(cfgFrag, fragNoDB); r.Matched || !r.GeoIPUnresolved {
			t.Fatalf("non-first-frag with nil GeoIP must return GeoIPUnresolved: %+v", r)
		}

		// to-zone junos-host GeoIP rule: RU -> deny, DE -> HostInboundUnmatched, nil -> GeoIPUnresolved.
		cfgHost := &config.Config{}
		cfgHost.Security.Zones = cfg.Security.Zones
		cfgHost.Security.Policies = []*config.ZonePairPolicies{{
			FromZone: "trust", ToZone: JunosHostZone,
			Policies: []*config.Policy{{
				Name:   "host-deny-ru",
				Action: config.PolicyDeny,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
					SourceCountries:      []string{"RU"},
				},
			}},
		}}
		qHostRU := Query{FromZone: "trust", ToZone: JunosHostZone, SrcIP: net.ParseIP("203.0.113.5"), DstIP: net.ParseIP("10.0.0.1"), Protocol: "tcp", GeoIP: snapV1}
		if r := Match(cfgHost, qHostRU); !r.Matched || r.PolicyName != "host-deny-ru" || r.GeoIPGeneration != 7 {
			t.Fatalf("junos-host RU = %+v, want host-deny-ru gen=7", r)
		}
		qHostDE := qHostRU
		qHostDE.SrcIP = net.ParseIP("192.0.2.10")
		if r := Match(cfgHost, qHostDE); r.Matched || !r.HostInboundUnmatched || r.GeoIPGeneration != 7 {
			t.Fatalf("junos-host DE = %+v, want HostInboundUnmatched gen=7", r)
		}
		qHostNil := qHostRU
		qHostNil.GeoIP = nil
		if r := Match(cfgHost, qHostNil); r.Matched || r.HostInboundUnmatched || !r.GeoIPUnresolved {
			t.Fatalf("junos-host nil GeoIP = %+v, want GeoIPUnresolved", r)
		}
	})
}
