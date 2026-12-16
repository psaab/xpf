package grpcapi

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dhcp"
)

// TestBuildDHCPLeasesResponseZeroAddressNotInvalidPrefix20471 verifies that
// PD-only and stateless DHCPv6 leases with a zero netip.Prefix produce an
// empty Address string (matching standalone synthetic PD rows) instead of
// netip.Prefix{}.String() ("invalid Prefix"), while valid IA_NA leases keep
// their formatted prefix (#20471).
func TestBuildDHCPLeasesResponseZeroAddressNotInvalidPrefix20471(t *testing.T) {
	obtained := time.Unix(1_700_000_000, 0).UTC()
	pdPrefix := netip.MustParsePrefix("2001:db8:abcd::/56")
	ianaPrefix := netip.MustParsePrefix("2001:db8:1::10/128")

	leases := []*dhcp.Lease{
		{
			Interface: "ge-0-0-0",
			Family:    dhcp.AFInet6,
			// Zero Address: legitimate PD-only or stateless DHCPv6 lease.
			DNS:       []netip.Addr{netip.MustParseAddr("2001:4860:4860::8888"), {}},
			LeaseTime: time.Hour,
			Obtained:  obtained,
		},
		{
			Interface: "ge-0-0-1",
			Family:    dhcp.AFInet6,
			Address:   ianaPrefix,
			LeaseTime: time.Hour,
			Obtained:  obtained,
		},
	}
	pds := []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-0",
		Prefix:            pdPrefix,
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          obtained,
	}}

	resp := BuildDHCPLeasesResponse(leases, pds)
	if len(resp.Leases) != 2 {
		t.Fatalf("len(Leases) = %d, want 2", len(resp.Leases))
	}

	pdLease := resp.Leases[0]
	if pdLease.Address != "" {
		t.Fatalf("PD-only stored lease Address = %q, want empty string", pdLease.Address)
	}
	if len(pdLease.Dns) != 1 || pdLease.Dns[0] != "2001:4860:4860::8888" {
		t.Errorf("PD-only stored lease Dns = %v, want [2001:4860:4860::8888]", pdLease.Dns)
	}
	if len(pdLease.DelegatedPrefixes) != 1 || pdLease.DelegatedPrefixes[0].Prefix != pdPrefix.String() {
		t.Errorf("PD-only stored lease DelegatedPrefixes = %+v, want %q", pdLease.DelegatedPrefixes, pdPrefix.String())
	}

	ianaLease := resp.Leases[1]
	if ianaLease.Address != ianaPrefix.String() {
		t.Errorf("IA_NA lease Address = %q, want %q", ianaLease.Address, ianaPrefix.String())
	}
}
