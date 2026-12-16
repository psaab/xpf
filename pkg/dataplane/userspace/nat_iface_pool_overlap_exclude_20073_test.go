package userspace

import "testing"

// TestSnapshotInterfaceSNATPoolOverlapRespectsExcludes20073 pins #20073 on the
// runtime snapshot overlap detector:
//   - A pool covering an interface-mode egress address (e.g. DHCP-learned .1)
//     is NOT quarantined when .1 is listed in PoolExcludeAddresses.
//   - A non-excluded overlapping egress address (.2) still quarantines the pool.
//   - A malformed PoolExcludeAddresses entry fails closed (does not exempt).
func TestSnapshotInterfaceSNATPoolOverlapRespectsExcludes20073(t *testing.T) {
	makeSnap := func(ifaceIP string, excludes []string) *ConfigSnapshot {
		return &ConfigSnapshot{
			Interfaces: []InterfaceSnapshot{
				{
					Name:    "ge-0/0/1.0",
					Ifindex: 10,
					Zone:    "untrust",
					Addresses: []InterfaceAddressSnapshot{
						{Family: "inet", Address: ifaceIP},
					},
				},
			},
			SourceNAT: []SourceNATRuleSnapshot{
				{
					Name:          "r-iface",
					RuleSet:       "rs-iface",
					FromZone:      "trust",
					ToZone:        "untrust",
					InterfaceMode: true,
				},
				{
					Name:                 "r-pool",
					RuleSet:              "rs-pool",
					FromZone:             "trust",
					ToZone:               "untrust",
					PoolAddresses:        []string{"203.0.113.0/28"},
					PoolExcludeAddresses: excludes,
				},
			},
		}
	}

	// Excluded interface address .1 -> zero overlaps, pool stays usable.
	snapExcluded := makeSnap("203.0.113.1/28", []string{"203.0.113.1/32"})
	reportInterfaceSNATPoolOverlaps(snapExcluded)
	if snapExcluded.SourceNAT[1].PoolUnusable {
		t.Fatalf("excluded interface address wrongly quarantined pool: reason=%q", snapExcluded.SourceNAT[1].PoolUnusableReason)
	}

	// Non-excluded interface sibling .2 -> still detected and quarantined.
	snapSibling := makeSnap("203.0.113.2/28", []string{"203.0.113.1/32"})
	reportInterfaceSNATPoolOverlaps(snapSibling)
	if !snapSibling.SourceNAT[1].PoolUnusable {
		t.Fatal("non-excluded overlapping sibling .2 must still quarantine pool")
	}

	// Malformed exclusion entry -> fail closed (quarantine preserved).
	snapMalformed := makeSnap("203.0.113.1/28", []string{"not-an-ip"})
	reportInterfaceSNATPoolOverlaps(snapMalformed)
	if !snapMalformed.SourceNAT[1].PoolUnusable {
		t.Fatal("malformed PoolExcludeAddresses must fail closed and still quarantine overlap")
	}

	// Zone-scoped IPv6 and non-canonical prefixes must also fail closed in runtime overlap detection.
	for _, bad := range []string{
		"fe80::1%eth0 to fe80::3%eth0",
		"fe80::1%eth0",
		"203.0.113.1/+32",
		"203.0.113.0/024",
		"::ffff:203.0.113.1",
	} {
		snapBad := makeSnap("203.0.113.1/28", []string{"203.0.113.1/32", bad})
		reportInterfaceSNATPoolOverlaps(snapBad)
		if !snapBad.SourceNAT[1].PoolUnusable {
			t.Errorf("non-canonical/zone exclude %q must fail closed and quarantine runtime overlap", bad)
		}
	}
}
