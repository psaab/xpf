package userspace

import "testing"

// TestBuildUserspaceWGZoneAdmissionRejectsMappedAndCompatV6Source19237 verifies
// that buildUserspaceWGZoneMaps aligns with Rust's `canonical_wg_outer_source`
// (#19237 Fold 1): IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible
// (`::a.b.c.d`) IPv6 tunnel sources are NOT folded into IPv4 addresses via
// `net.ParseIP(...).To4()` and instead fail closed identically to unspecified
// sources, while native IPv4/IPv6 sources (including `::1`) keep working.
func TestBuildUserspaceWGZoneAdmissionRejectsMappedAndCompatV6Source19237(t *testing.T) {
	for _, rawSource := range []string{
		"::ffff:172.16.80.99",
		"::172.16.80.99",
		"::ffff:198.51.100.1",
		"0.0.0.0",
		"::",
	} {
		t.Run(rawSource, func(t *testing.T) {
			snap := wgAdmissionTestSnapshot("wan", "lan")
			snap.Interfaces[1].Addresses = append(snap.Interfaces[1].Addresses,
				InterfaceAddressSnapshot{Family: "inet", Address: "172.16.80.99/24"},
				InterfaceAddressSnapshot{Family: "inet6", Address: "2001:db8:80::1/64"},
			)
			snap.TunnelEndpoints[0].Source = rawSource

			plan, err := buildUserspaceWGZoneMaps(snap)
			if err != nil {
				t.Fatalf("buildUserspaceWGZoneMaps(%q): %v", rawSource, err)
			}
			if len(plan.admission) != 0 {
				t.Fatalf("#19237: mapped/compat/unspecified source %q must produce 0 admission entries (matching Rust canonical_wg_outer_source), got %+v",
					rawSource, plan.admission)
			}
		})
	}

	// Control: native IPv4 source 172.16.80.99 admits exact v4 + cross-family v6,
	// excluding non-source primary v4 198.51.100.1.
	ctrl := wgAdmissionTestSnapshot("wan", "lan")
	ctrl.Interfaces[1].Addresses = append(ctrl.Interfaces[1].Addresses,
		InterfaceAddressSnapshot{Family: "inet", Address: "172.16.80.99/24"},
		InterfaceAddressSnapshot{Family: "inet6", Address: "2001:db8:80::1/64"},
	)
	ctrl.TunnelEndpoints[0].Source = "172.16.80.99"
	plan, err := buildUserspaceWGZoneMaps(ctrl)
	if err != nil {
		t.Fatalf("buildUserspaceWGZoneMaps(control): %v", err)
	}
	if got := plan.admission[wgAdmissionTestKey(2, [4]byte{172, 16, 80, 99})]; got != 1 {
		t.Fatalf("control native v4 source admission = %d, want 1", got)
	}
	if _, ok := plan.admission[wgAdmissionTestKey(2, [4]byte{198, 51, 100, 1})]; ok {
		t.Fatal("control non-source primary v4 must remain excluded")
	}
	if got := plan.admission[wgAdmissionTestKeyV6(2, "2001:db8:80::1")]; got != 1 {
		t.Fatalf("control cross-family v6 admission = %d, want 1", got)
	}
}
