package policymatch

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19293: policymatch must mirror #17722 per-rule DNS-unavailable quarantine
// across every side (source-only, destination-only, both-sides, excluded-side),
// action (deny, reject forced to deny, excluded permit forced to deny, positive
// permit match-none), tier (zone-pair, global, junos-host), non-first-fragment
// override, and same-pointer cache invalidation.

func TestDNSQuarantineAllSidesAndActions19293(t *testing.T) {
	cfg := cfgWith(config.SecurityConfig{
		DefaultPolicy: config.PolicyPermit,
		AddressBook: &config.AddressBook{
			Addresses: map[string]*config.Address{
				"cold":    {Name: "cold", DNSName: "cold-19293.example.invalid", DNSUnresolved: true},
				"failed":  {Name: "failed", DNSName: "fail-19293.example.invalid", DNSLookupFailed: true},
				"src-ok":  {Name: "src-ok", Value: "10.0.1.30/32"},
				"dst-ok":  {Name: "dst-ok", Value: "10.0.2.20/32"},
				"dst-exc": {Name: "dst-exc", Value: "10.0.2.50/32"},
				"dst-pos": {Name: "dst-pos", Value: "10.0.2.10/32"},
			},
		},
		Policies: []*config.ZonePairPolicies{
			zonePair("trust", "untrust",
				// Positive permit with unresolved DNS -> match-none (falls through).
				&config.Policy{
					Name:   "permit-cold-pos",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"cold"},
						DestinationAddresses: []string{"dst-pos"},
						Applications:         []string{"any"},
					},
				},
				// Source-only unresolved deny -> neutralizes source, preserves dst-ok.
				&config.Policy{
					Name:   "deny-cold-src",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"cold"},
						DestinationAddresses: []string{"dst-ok"},
						Applications:         []string{"any"},
					},
				},
				// Destination-only unresolved reject -> neutralizes dst, preserves src-ok, forces action to Deny.
				&config.Policy{
					Name:   "reject-cold-dst",
					Action: config.PolicyReject,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"src-ok"},
						DestinationAddresses: []string{"cold"},
						Applications:         []string{"any"},
					},
				},
				// Both-sides unresolved deny -> neutralizes both sides, preserves app (junos-ssh).
				&config.Policy{
					Name:   "deny-both-ssh",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"cold"},
						DestinationAddresses: []string{"failed"},
						Applications:         []string{"junos-ssh"},
					},
				},
				// Excluded-side permit with unresolved DNS -> quarantined to Deny, preserves dst-exc.
				&config.Policy{
					Name:   "permit-cold-exc",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"cold"},
						SourceAddressExcluded: true,
						DestinationAddresses:  []string{"dst-exc"},
						Applications:          []string{"any"},
					},
				},
			),
		},
	}, config.ApplicationsConfig{})

	cases := []struct {
		name       string
		src, dst   string
		dport      uint16
		wantMatch  bool
		wantAction config.PolicyAction
		wantPolicy string
	}{
		{"positive cold permit is match-none (falls through to default-permit)", "10.0.1.5", "10.0.2.10", 443, false, config.PolicyPermit, ""},
		{"source-only cold deny blocks before default-permit", "10.0.1.5", "10.0.2.20", 443, true, config.PolicyDeny, "deny-cold-src"},
		{"dest-only cold reject forces Deny on matching src", "10.0.1.30", "10.0.2.99", 443, true, config.PolicyDeny, "reject-cold-dst"},
		{"dest-only cold reject preserves src constraint", "10.0.1.31", "10.0.2.99", 443, false, config.PolicyPermit, ""},
		{"both-sides cold deny blocks matching app (ssh)", "10.0.1.99", "10.0.2.99", 22, true, config.PolicyDeny, "deny-both-ssh"},
		{"both-sides cold deny preserves app constraint (https)", "10.0.1.99", "10.0.2.99", 443, false, config.PolicyPermit, ""},
		{"excluded-side cold permit quarantines to Deny", "10.0.1.5", "10.0.2.50", 443, true, config.PolicyDeny, "permit-cold-exc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := query19292(tc.src, tc.dst)
			q.DstPort = PortPtr(tc.dport)
			res := Match(cfg, q)
			if res.ContentRejected {
				t.Fatalf("unexpected ContentRejected: %v", res.ContentRejectionReasons)
			}
			if res.Matched != tc.wantMatch || res.Action != tc.wantAction || res.PolicyName != tc.wantPolicy {
				t.Fatalf("Match(%s->%s:%d) = (matched=%v action=%v policy=%q), want (matched=%v action=%v policy=%q)",
					tc.src, tc.dst, tc.dport, res.Matched, res.Action, res.PolicyName,
					tc.wantMatch, tc.wantAction, tc.wantPolicy)
			}
		})
	}
}

func TestDNSQuarantineGlobalHostAndFragment19293(t *testing.T) {
	t.Run("global policy DNS quarantine", func(t *testing.T) {
		cfg := cfgWith(config.SecurityConfig{
			DefaultPolicy: config.PolicyPermit,
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"cold": {Name: "cold", DNSName: "cold-global-19293.example.invalid", DNSUnresolved: true},
				},
			},
			GlobalPolicies: []*config.Policy{
				{
					Name:   "global-deny-cold",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						FromZones:            []string{"trust"},
						ToZones:              []string{"untrust"},
						SourceAddresses:      []string{"cold"},
						DestinationAddresses: []string{"10.0.2.10/32"},
						Applications:         []string{"any"},
					},
				},
			},
		}, config.ApplicationsConfig{})

		res := Match(cfg, query19292("10.0.1.5", "10.0.2.10"))
		if res.ContentRejected || !res.Matched || !res.Global || res.Action != config.PolicyDeny || res.PolicyName != "global-deny-cold" {
			t.Fatalf("global DNS-quarantined deny failed: %+v", res)
		}
		ctrl := Match(cfg, query19292("10.0.1.5", "10.0.2.99"))
		if ctrl.ContentRejected || ctrl.Matched || ctrl.Action != config.PolicyPermit {
			t.Fatalf("global DNS-quarantined control dst should fall through to default-permit: %+v", ctrl)
		}
	})

	t.Run("junos-host zone-pair and global DNS quarantine", func(t *testing.T) {
		cfg := cfgWith(config.SecurityConfig{
			DefaultPolicy: config.PolicyDeny,
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"cold": {Name: "cold", DNSName: "cold-host-19293.example.invalid", DNSUnresolved: true},
				},
			},
			Policies: []*config.ZonePairPolicies{
				zonePair("trust", "junos-host", &config.Policy{
					Name:   "host-deny-cold",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"cold"},
						DestinationAddresses: []string{"10.0.1.1/32"},
						Applications:         []string{"junos-ssh"},
					},
				}),
			},
			GlobalPolicies: []*config.Policy{
				{
					Name:   "host-global-exc-cold",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						FromZones:             []string{"trust"},
						ToZones:               []string{"junos-host"},
						SourceAddresses:       []string{"cold"},
						SourceAddressExcluded: true,
						DestinationAddresses:  []string{"10.0.1.2/32"},
						Applications:          []string{"junos-https"},
					},
				},
			},
		}, config.ApplicationsConfig{})

		qHost := Query{
			FromZone: "trust", ToZone: "junos-host", Protocol: "tcp",
			SrcIP: net.ParseIP("10.0.1.50"), DstIP: net.ParseIP("10.0.1.1"),
			SrcPort: PortPtr(40000), DstPort: PortPtr(22),
		}
		res := Match(cfg, qHost)
		if res.ContentRejected || !res.Matched || res.Action != config.PolicyDeny || res.PolicyName != "host-deny-cold" {
			t.Fatalf("junos-host zone-pair DNS quarantine failed: %+v", res)
		}

		qGlobalHost := Query{
			FromZone: "trust", ToZone: "junos-host", Protocol: "tcp",
			SrcIP: net.ParseIP("10.0.1.50"), DstIP: net.ParseIP("10.0.1.2"),
			SrcPort: PortPtr(40000), DstPort: PortPtr(443),
		}
		resG := Match(cfg, qGlobalHost)
		if resG.ContentRejected || !resG.Matched || !resG.Global || resG.Action != config.PolicyDeny || resG.PolicyName != "host-global-exc-cold" {
			t.Fatalf("junos-host global excluded-permit DNS quarantine failed: %+v", resG)
		}

		// Non-first fragment hitting port-bearing quarantined host deny overrides local delivery!
		qHostFrag := qHost
		qHostFrag.NonFirstFragment = true
		qHostFrag.SrcPort, qHostFrag.DstPort = nil, nil
		resF := Match(cfg, qHostFrag)
		if resF.ContentRejected || !resF.Matched || !resF.FragmentAssociatedDeny || resF.Action != config.PolicyDeny || resF.PolicyName != "host-deny-cold" {
			t.Fatalf("junos-host non-first-fragment DNS quarantine failed: %+v", resF)
		}
	})

	t.Run("transit non-first-fragment DNS quarantine overrides later permit", func(t *testing.T) {
		cfg := cfgWith(config.SecurityConfig{
			DefaultPolicy: config.PolicyDeny,
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"cold": {Name: "cold", DNSName: "cold-frag-19293.example.invalid", DNSUnresolved: true},
				},
			},
			Policies: []*config.ZonePairPolicies{
				zonePair("trust", "untrust",
					&config.Policy{
						Name:   "exc-permit-cold-ssh",
						Action: config.PolicyPermit,
						Match: config.PolicyMatch{
							SourceAddresses:       []string{"cold"},
							SourceAddressExcluded: true,
							DestinationAddresses:  []string{"10.0.2.10/32"},
							Applications:          []string{"junos-ssh"},
						},
					},
					&config.Policy{
						Name:   "permit-all",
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

		q := Query{
			FromZone: "trust", ToZone: "untrust", Protocol: "tcp",
			SrcIP: net.ParseIP("10.0.1.5"), DstIP: net.ParseIP("10.0.2.10"),
			NonFirstFragment: true,
		}
		res := Match(cfg, q)
		if res.ContentRejected || !res.Matched || !res.FragmentAssociatedDeny || res.Action != config.PolicyDeny || res.PolicyName != "exc-permit-cold-ssh" {
			t.Fatalf("transit non-first-fragment DNS quarantine failed: %+v", res)
		}
		// Control: non-overlapping destination still permits.
		qCtrl := q
		qCtrl.DstIP = net.ParseIP("10.0.2.99")
		resCtrl := Match(cfg, qCtrl)
		if resCtrl.ContentRejected || !resCtrl.Matched || resCtrl.Action != config.PolicyPermit || resCtrl.PolicyName != "permit-all" {
			t.Fatalf("non-overlapping fragment control must permit, got %+v", resCtrl)
		}
	})
}

func TestDNSQuarantineCacheInvalidationSamePointer19293(t *testing.T) {
	cfg := cfgWith(config.SecurityConfig{
		DefaultPolicy: config.PolicyDeny,
		AddressBook: &config.AddressBook{
			Addresses: map[string]*config.Address{
				"svc": {Name: "svc", DNSName: "inv-19293.example.invalid", DNSAddresses: []string{"10.0.1.99/32"}},
			},
		},
		Policies: []*config.ZonePairPolicies{
			zonePair("trust", "untrust",
				&config.Policy{
					Name:   "deny-svc",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"svc"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
					},
				},
				&config.Policy{
					Name:   "permit-all",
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

	qOther := query19292("10.0.1.5", "10.0.2.10")
	// 1. Resolved to 10.0.1.99/32: 10.0.1.5 misses deny-svc and permits.
	if res := Match(cfg, qOther); !res.Matched || res.Action != config.PolicyPermit || res.PolicyName != "permit-all" {
		t.Fatalf("step 1 (resolved): want permit-all, got %+v", res)
	}

	// 2. Same-pointer transition to DNSLookupFailed with empty prefixes -> quarantined!
	svc := cfg.Security.AddressBook.Addresses["svc"]
	svc.DNSAddresses = nil
	svc.DNSLookupFailed = true
	if res := Match(cfg, qOther); res.ContentRejected || !res.Matched || res.Action != config.PolicyDeny || res.PolicyName != "deny-svc" {
		t.Fatalf("step 2 (lookup failed): stale snapshot skipped quarantine, got %+v", res)
	}

	// 3. Same-pointer recovery -> quarantine clears, 10.0.1.5 permits again.
	svc.DNSLookupFailed = false
	svc.DNSAddresses = []string{"10.0.1.99/32"}
	if res := Match(cfg, qOther); res.ContentRejected || !res.Matched || res.Action != config.PolicyPermit || res.PolicyName != "permit-all" {
		t.Fatalf("step 3 (recovered): stale quarantine lingered, got %+v", res)
	}

	// 4. Same-pointer transition to DNSUnresolved -> quarantined again!
	svc.DNSAddresses = nil
	svc.DNSUnresolved = true
	if res := Match(cfg, qOther); res.ContentRejected || !res.Matched || res.Action != config.PolicyDeny || res.PolicyName != "deny-svc" {
		t.Fatalf("step 4 (unresolved): stale snapshot skipped quarantine, got %+v", res)
	}
}
