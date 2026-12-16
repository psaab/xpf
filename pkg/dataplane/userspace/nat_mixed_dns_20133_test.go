package userspace

import (
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestNATTranslatePreservesStaticMembersOnUnavailableDNS20133 pins #20133
// across SNAT, NAT64, and DNAT:
//   - A mixed literal prefix + unavailable dns-name or mixed address-set
//     (static prefix + unavailable dns-name) preserves the static prefixes and
//     attaches the unresolved sentinel rather than collapsing the whole side
//     to never-match or poisoning DNAT to drop.
//   - Pure unavailable-DNS translate rules stay non-wildcard (only the sentinel).
//   - SNAT/DNAT `off` exemptions and real static poison remain fail-closed.
func TestNATTranslatePreservesStaticMembersOnUnavailableDNS20133(t *testing.T) {
	ab := &config.AddressBook{
		Addresses: map[string]*config.Address{
			"static-v4": {Name: "static-v4", Value: "10.10.0.0/24"},
			"static-v6": {Name: "static-v6", Value: "2001:db8:10::/48"},
			"vip-v4":    {Name: "vip-v4", Value: "198.51.100.10/32"},
			"dns-bad": {
				Name:            "dns-bad",
				DNSName:         "expired.example.test",
				DNSLookupFailed: true,
			},
		},
		AddressSets: map[string]*config.AddressSet{
			"mixed-v4": {
				Name:      "mixed-v4",
				Addresses: []string{"static-v4", "dns-bad"},
			},
			"mixed-v6": {
				Name:      "mixed-v6",
				Addresses: []string{"static-v6", "dns-bad"},
			},
			"mixed-vip": {
				Name:      "mixed-vip",
				Addresses: []string{"vip-v4", "dns-bad"},
			},
		},
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			AddressBook: ab,
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"snat-pool":  {Name: "snat-pool", Address: "203.0.113.10/32"},
					"nat64-pool": {Name: "nat64-pool", Address: "203.0.113.20/32"},
				},
				Source: []*config.NATRuleSet{
					{
						Name:     "rs-snat",
						FromZone: "trust",
						ToZone:   "untrust",
						Rules: []*config.NATRule{
							{
								Name: "mixed-literal-and-dns",
								Match: config.NATMatch{
									SourceAddresses:    []string{"10.1.0.0/24"},
									SourceAddressNames: []string{"mixed-v4"},
								},
								Then: config.NATThen{PoolName: "snat-pool"},
							},
							{
								Name: "pure-dns-bad",
								Match: config.NATMatch{
									SourceAddressNames: []string{"dns-bad"},
								},
								Then: config.NATThen{PoolName: "snat-pool"},
							},
							{
								Name: "off-exemption-dns-bad",
								Match: config.NATMatch{
									SourceAddresses:    []string{"10.2.0.0/24"},
									SourceAddressNames: []string{"dns-bad"},
								},
								Then: config.NATThen{Off: true},
							},
						},
					},
				},
				NAT64: []*config.NAT64RuleSet{
					{
						Name:               "nat64-mixed",
						Prefix:             "64:ff9b::/96",
						SourceAddresses:    []string{"2001:db8:1::/48"},
						SourceAddressNames: []string{"mixed-v6"},
						SourcePool:         "nat64-pool",
					},
					{
						Name:               "nat64-pure-dns-bad",
						Prefix:             "64:ff9b:1::/96",
						SourceAddressNames: []string{"dns-bad"},
						SourcePool:         "nat64-pool",
					},
				},
				Destination: &config.DestinationNATConfig{
					Pools: map[string]*config.NATPool{
						"dnat-pool": {Name: "dnat-pool", Address: "10.20.0.10/32"},
					},
					RuleSets: []*config.NATRuleSet{
						{
							Name:     "rs-dnat",
							FromZone: "untrust",
							Rules: []*config.NATRule{
								{
									Name: "dnat-mixed",
									Match: config.NATMatch{
										DestinationAddresses:    []string{"198.51.100.1/32"},
										DestinationAddressNames: []string{"mixed-vip"},
										SourceAddresses:         []string{"192.0.2.0/24"},
										SourceAddressNames:      []string{"mixed-v4"},
									},
									Then: config.NATThen{PoolName: "dnat-pool"},
								},
								{
									Name: "dnat-off-dns-bad",
									Match: config.NATMatch{
										DestinationAddresses: []string{"198.51.100.2/32"},
										SourceAddressNames:   []string{"dns-bad"},
									},
									Then: config.NATThen{Type: config.NATDestination, Off: true},
								},
							},
						},
					},
				},
			},
		},
	}

	// 1. SNAT checks
	snat := buildSourceNATSnapshots(cfg, nil)
	if len(snat) != 3 {
		t.Fatalf("len(snat) = %d, want 3", len(snat))
	}
	mixedSNAT := snat[0]
	if mixedSNAT.LenientMatchDropped {
		t.Fatal("mixed literal+static+unavailable-DNS SNAT rule must NOT set LenientMatchDropped")
	}
	if !slices.Contains(mixedSNAT.SourceAddresses, "10.1.0.0/24") ||
		!slices.Contains(mixedSNAT.SourceAddresses, "10.10.0.0/24") ||
		!slices.Contains(mixedSNAT.SourceAddresses, natUnresolvedAddressNamePrefix+"mixed-v4") {
		t.Fatalf("mixed SNAT SourceAddresses = %v, want literal 10.1.0.0/24 + static 10.10.0.0/24 + sentinel", mixedSNAT.SourceAddresses)
	}
	pureSNAT := snat[1]
	if pureSNAT.LenientMatchDropped {
		t.Fatal("pure unavailable-DNS translate SNAT must keep #19445 non-poisoned match-none sentinel")
	}
	if len(pureSNAT.SourceAddresses) != 1 || pureSNAT.SourceAddresses[0] != natUnresolvedAddressNamePrefix+"dns-bad" {
		t.Fatalf("pure unavailable-DNS SNAT SourceAddresses = %v, want sole sentinel", pureSNAT.SourceAddresses)
	}
	offSNAT := snat[2]
	if !offSNAT.LenientMatchDropped {
		t.Fatal("SNAT off exemption with unavailable DNS must remain fail-closed (LenientMatchDropped=true)")
	}

	// 2. NAT64 checks
	n64 := buildNAT64Snapshots(cfg)
	if len(n64) != 2 {
		t.Fatalf("len(n64) = %d, want 2", len(n64))
	}
	mixedN64 := n64[0]
	if !slices.Contains(mixedN64.SourceAddresses, "2001:db8:1::/48") ||
		!slices.Contains(mixedN64.SourceAddresses, "2001:db8:10::/48") ||
		!slices.Contains(mixedN64.SourceAddresses, natUnresolvedAddressNamePrefix+"mixed-v6") {
		t.Fatalf("mixed NAT64 SourceAddresses = %v, want literal + static + sentinel", mixedN64.SourceAddresses)
	}
	pureN64 := n64[1]
	if len(pureN64.SourceAddresses) != 1 || pureN64.SourceAddresses[0] != natUnresolvedAddressNamePrefix+"dns-bad" {
		t.Fatalf("pure unavailable-DNS NAT64 SourceAddresses = %v, want sole sentinel", pureN64.SourceAddresses)
	}

	// 3. DNAT checks
	dnat := buildDestinationNATSnapshots(cfg, nil)
	var mixedRows []DestinationNATRuleSnapshot
	var offRows []DestinationNATRuleSnapshot
	for _, r := range dnat {
		switch r.Name {
		case "dnat-mixed":
			mixedRows = append(mixedRows, r)
		case "dnat-off-dns-bad":
			offRows = append(offRows, r)
		}
	}
	if len(mixedRows) != 2 {
		t.Fatalf("dnat-mixed emitted %d rows, want 2 (198.51.100.1 + 198.51.100.10): %+v", len(mixedRows), mixedRows)
	}
	for _, r := range mixedRows {
		if r.LenientMatchDropped {
			t.Fatalf("dnat-mixed row %s wrongly poisoned (LenientMatchDropped=true)", r.DestinationAddress)
		}
		if !slices.Contains(r.SourceAddresses, "192.0.2.0/24") ||
			!slices.Contains(r.SourceAddresses, "10.10.0.0/24") ||
			!slices.Contains(r.SourceAddresses, natUnresolvedAddressNamePrefix+"mixed-v4") {
			t.Fatalf("dnat-mixed SourceAddresses = %v, want literal + static + sentinel", r.SourceAddresses)
		}
	}
	if len(offRows) != 1 || !offRows[0].LenientMatchDropped {
		t.Fatalf("dnat-off-dns-bad must remain fail-closed (LenientMatchDropped=true), got %+v", offRows)
	}
}
