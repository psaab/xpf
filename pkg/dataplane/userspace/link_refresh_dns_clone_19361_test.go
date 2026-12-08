package userspace

import (
	"reflect"
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

func dnsCloneLinkRefreshConfig19361() *config.Config {
	return &config.Config{
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"ge-0/0/0": {},
		}},
		Security: config.SecurityConfig{
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"svc": {
						Name:         "svc",
						DNSName:      "svc19361.example.com",
						DNSAddresses: []string{"10.0.0.1/32"},
					},
					"rng": {
						Name:             "rng",
						ExpandedPrefixes: []string{"192.0.2.0/30"},
						RangeSpec:        "192.0.2.0 to 192.0.2.3",
					},
				},
			},
			Screen: map[string]*config.ScreenProfile{
				"scr": {Name: "scr"},
			},
			Zones: map[string]*config.ZoneConfig{
				"trust": {Name: "trust", Interfaces: []string{"ge-0/0/0"}},
			},
		},
		Schedulers: map[string]*config.SchedulerConfig{
			"bh": {Name: "bh"},
		},
		Firewall: config.FirewallConfig{
			FiltersInet: map[string]*config.FirewallFilter{
				"f4": {Name: "f4", Terms: []*config.FirewallFilterTerm{{Name: "t1"}}},
			},
		},
	}
}

// TestInterfaceLinkRefreshAcceptsContentEqualDNSClone19361 pins #19361:
// RefreshInterfaceRowsForLink must accept the store's active base config when
// m.lastSnapshot.Config is a distinct content-equal DNS-resolved clone (as
// left behind by an unchanged-DNS background apply), rebuild/publish the
// interface row, attach XDP to the recreated ifindex, preserve resolved DNS
// state, and still refuse content-divergent stale configs.
//
// FAIL-ON-REVERT: restoring `cfg != current.Config` makes the content-equal
// DNS clone refresh return (false, nil) with zero publishes and zero attaches.
func TestInterfaceLinkRefreshAcceptsContentEqualDNSClone19361(t *testing.T) {
	prevLookup := linkByNameFn
	t.Cleanup(func() { linkByNameFn = prevLookup })
	linkByNameFn = func(name string) (netlink.Link, error) {
		return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: name, EncapType: "ether"}}, nil
	}

	base := dnsCloneLinkRefreshConfig19361()
	appliedClone := base.CloneForDNSRefresh()
	if appliedClone == base {
		t.Fatal("premise: CloneForDNSRefresh must produce a distinct config pointer")
	}

	m, requestCount, setLink := interfaceLinkRefreshManager11530(t, appliedClone, "ge-0-0-0", 17, 1500)
	m.appliedSnapshot = appliedSnapshot{Config: appliedClone, Generation: m.lastSnapshot.Generation}
	m.lastSnapshot.pmechInventoryConfig = appliedClone

	var attaches []int
	m.attachInterfaceXDPHook = func(ifindex int, forceGeneric bool) error {
		attaches = append(attaches, ifindex)
		return nil
	}

	// Refuse a stale config whose resolved DNS answer diverges from the
	// applied snapshot, even when live link state changes.
	staleDNS := base.CloneForDNSRefresh()
	staleDNS.Security.AddressBook.Addresses["svc"].DNSAddresses = []string{"10.9.9.9/32"}
	setLink(29, 9000)
	beforeRows := append([]InterfaceSnapshot(nil), m.lastSnapshot.Interfaces...)
	published, err := m.RefreshInterfaceRowsForLink(staleDNS, "ge-0-0-0")
	if err != nil || published || requestCount() != 0 || len(attaches) != 0 {
		t.Fatalf("DNS-divergent stale refresh = (%t, %v), requests=%d attaches=%v; want refused no-op",
			published, err, requestCount(), attaches)
	}
	if !reflect.DeepEqual(beforeRows, m.lastSnapshot.Interfaces) || m.lastSnapshot.Config != appliedClone {
		t.Fatalf("DNS-divergent stale refresh mutated retained snapshot: cfg=%p rows=%+v",
			m.lastSnapshot.Config, m.lastSnapshot.Interfaces)
	}

	// Refuse a stale config with genuinely divergent authored config.
	staleAuthored := base.CloneForDNSRefresh()
	staleAuthored.System.HostName = "stale-commit-19361"
	published, err = m.RefreshInterfaceRowsForLink(staleAuthored, "ge-0-0-0")
	if err != nil || published || requestCount() != 0 || len(attaches) != 0 {
		t.Fatalf("authored-divergent stale refresh = (%t, %v), requests=%d attaches=%v; want refused no-op",
			published, err, requestCount(), attaches)
	}
	if !reflect.DeepEqual(beforeRows, m.lastSnapshot.Interfaces) || m.lastSnapshot.Config != appliedClone {
		t.Fatalf("authored-divergent stale refresh mutated retained snapshot: cfg=%p rows=%+v",
			m.lastSnapshot.Config, m.lastSnapshot.Interfaces)
	}

	// Accept the store's base config pointer when it is content-equal to the
	// applied DNS clone: rebuild/publish the recreated row, attach XDP, and
	// preserve resolved DNS address-book state.
	published, err = m.RefreshInterfaceRowsForLink(base, "ge-0-0-0")
	if err != nil || !published {
		t.Fatalf("content-equal DNS clone refresh = (%t, %v), want publish (#19361)", published, err)
	}
	if got := requestCount(); got != 1 {
		t.Fatalf("apply_snapshot requests = %d, want 1", got)
	}
	if got := m.lastSnapshot.Interfaces; len(got) != 1 || got[0].Ifindex != 29 || got[0].MTU != 9000 ||
		got[0].Zone != "trust" || got[0].EgressZone != "trust" {
		t.Fatalf("rebuilt interface row = %+v, want ifindex=29 MTU=9000 trust/trust", got)
	}
	if !slices.Contains(attaches, 29) || slices.Contains(attaches, 17) {
		t.Fatalf("XDP attaches = %v, want recreated ifindex 29 and not old 17", attaches)
	}
	if m.lastSnapshot.Config != base || m.appliedSnapshot.Config != base {
		t.Fatalf("retained/applied configs = (%p, %p), want realigned to base %p",
			m.lastSnapshot.Config, m.appliedSnapshot.Config, base)
	}
	if m.lastSnapshot.pmechInventoryConfig != base {
		t.Fatalf("pmechInventoryConfig = %p, want preserved alignment to base %p",
			m.lastSnapshot.pmechInventoryConfig, base)
	}
	svc := m.lastSnapshot.Config.Security.AddressBook.Addresses["svc"]
	if svc == nil || !reflect.DeepEqual(svc.UsableValues(), []string{"10.0.0.1/32"}) {
		t.Fatalf("retained config DNS state = %+v, want resolved 10.0.0.1/32", svc)
	}
	foundBook := false
	for _, b := range m.lastSnapshot.AddressBooks {
		if b.Name == "svc" && reflect.DeepEqual(b.PrefixesV4, []string{"10.0.0.1/32"}) {
			foundBook = true
			break
		}
	}
	if !foundBook {
		t.Fatalf("retained snapshot AddressBooks lost resolved DNS entry svc=10.0.0.1/32: %+v",
			m.lastSnapshot.AddressBooks)
	}
}

// TestInterfaceLinkRefreshRefusesHelperVisibleNonJSONDivergence19361 pins
// #19361 R2: configs differing ONLY in helper-visible `json:"-"` fields (such
// as strict-commit range/wildcard Address.ExpandedPrefixes and
// ZoneConfig.Functional, plus tolerant quarantine/unresolvable markers) must
// NOT compare content-equal in configsContentEqual and must be refused by
// RefreshInterfaceRowsForLink even when live link state changes.
//
// FAIL-ON-REVERT: removing helperVisibleNonJSONDigest19361 from
// configsContentEqual makes every subtest below accept the divergent config
// and publish a hybrid snapshot.
func TestInterfaceLinkRefreshRefusesHelperVisibleNonJSONDivergence19361(t *testing.T) {
	prevLookup := linkByNameFn
	t.Cleanup(func() { linkByNameFn = prevLookup })
	linkByNameFn = func(name string) (netlink.Link, error) {
		return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: name, EncapType: "ether"}}, nil
	}

	cases := []struct {
		name   string
		mutate func(*config.Config)
	}{
		{
			name: "range_or_wildcard_expanded_prefixes",
			mutate: func(c *config.Config) {
				c.Security.AddressBook.Addresses["rng"].ExpandedPrefixes = []string{"192.0.2.0/29"}
			},
		},
		{
			name: "zone_functional_flag",
			mutate: func(c *config.Config) {
				c.Security.Zones["trust"].Functional = true
			},
		},
		{
			name: "address_oversized_range",
			mutate: func(c *config.Config) {
				c.Security.AddressBook.Addresses["rng"].OversizedRange = "invalid-range"
			},
		},
		{
			name: "address_duplicate_prefixes",
			mutate: func(c *config.Config) {
				c.Security.AddressBook.Addresses["rng"].DuplicatePrefixes = []string{"192.0.2.0/30", "198.51.100.0/30"}
			},
		},
		{
			name: "addressbook_colliding_names",
			mutate: func(c *config.Config) {
				c.Security.AddressBook.CollidingNames = map[string]struct{}{"rng": {}}
			},
		},
		{
			name: "zone_dropped_enforcement_child",
			mutate: func(c *config.Config) {
				c.Security.Zones["trust"].DroppedEnforcementChild = true
			},
		},
		{
			name: "zone_screen_profile_configured",
			mutate: func(c *config.Config) {
				c.Security.Zones["trust"].ScreenProfileConfigured = true
			},
		},
		{
			name: "screen_bad_numeric_unresolved",
			mutate: func(c *config.Config) {
				c.Security.Screen["scr"].BadNumericUnresolved = true
			},
		},
		{
			name: "scheduler_unresolvable",
			mutate: func(c *config.Config) {
				c.Schedulers["bh"].Unresolvable = true
			},
		},
		{
			name: "quarantined_routing_instances",
			mutate: func(c *config.Config) {
				c.QuarantinedRoutingInstances = []*config.RoutingInstanceConfig{{Name: "vr1", Interfaces: []string{"ge-0/0/0.0"}}}
			},
		},
		{
			name: "quarantined_ri_member_device_conflicts",
			mutate: func(c *config.Config) {
				c.QuarantinedRIMemberDeviceConflicts = []config.RoutingInstanceMemberDeviceConflict{{
					LinuxName: "ge-0-0-0",
					Claims:    []config.RoutingInstanceMemberClaim{{Instance: "vr1", Member: "ge-0/0/0.0"}},
				}}
			},
		},
		{
			name: "lenient_nat_undefined_zone_rule_sets",
			mutate: func(c *config.Config) {
				c.LenientNATUndefinedZoneRuleSets = map[config.NATRuleSetRef]bool{{Kind: "source", Name: "rs1"}: true}
			},
		},
		{
			name: "firewall_term_uncovered_family_except",
			mutate: func(c *config.Config) {
				c.Firewall.FiltersInet["f4"].Terms[0].UncoveredFamilyExcept16001 = true
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			applied := dnsCloneLinkRefreshConfig19361()
			m, requestCount, setLink := interfaceLinkRefreshManager11530(t, applied, "ge-0-0-0", 17, 1500)
			m.appliedSnapshot = appliedSnapshot{Config: applied, Generation: m.lastSnapshot.Generation}
			var attaches []int
			m.attachInterfaceXDPHook = func(ifindex int, _ bool) error {
				attaches = append(attaches, ifindex)
				return nil
			}

			divergent := applied.CloneForDNSRefresh()
			tc.mutate(divergent)
			if configsContentEqual(divergent, applied) {
				t.Fatalf("configsContentEqual(%s) = true, want false", tc.name)
			}

			setLink(29, 9000)
			beforeRows := append([]InterfaceSnapshot(nil), m.lastSnapshot.Interfaces...)
			published, err := m.RefreshInterfaceRowsForLink(divergent, "ge-0-0-0")
			if err != nil || published || requestCount() != 0 || len(attaches) != 0 {
				t.Fatalf("%s refresh = (%t, %v), requests=%d attaches=%v; want refused no-op",
					tc.name, published, err, requestCount(), attaches)
			}
			if !reflect.DeepEqual(beforeRows, m.lastSnapshot.Interfaces) || m.lastSnapshot.Config != applied {
				t.Fatalf("%s refresh mutated retained snapshot: cfg=%p rows=%+v",
					tc.name, m.lastSnapshot.Config, m.lastSnapshot.Interfaces)
			}
		})
	}
}
