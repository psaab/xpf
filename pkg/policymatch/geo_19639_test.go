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
}
