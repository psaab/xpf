package frr

import (
	"strings"
	"testing"
)

// TestRenderDHCPv6PDDiscardRoutes19359 pins FRR rendering of RFC 7084 WPD-5
// blackhole/Null0 routes emitted by collectDHCPRoutes for live DHCPv6-PD
// delegations (#19359).
func TestRenderDHCPv6PDDiscardRoutes19359(t *testing.T) {
	fc := &FullConfig{
		Instances: []InstanceConfig{
			{Name: "isp-vrf", VRFName: "vrf-isp-vrf"},
			{Name: "fwd-ri", VRFName: "", TableID: 101},
		},
		DHCPRoutes: []DHCPRoute{
			{Destination: "2600:1234:1000::/56", IsIPv6: true, Discard: true},
			{Destination: "2600:1234:2000::1/56", IsIPv6: true, Discard: true, VRF: "isp-vrf"},
			{Destination: "2600:1234:3000::/48", IsIPv6: true, Discard: true, VRF: "fwd-ri"},
			// Fail-closed guards: never emit ::/0, invalid CIDR, or family mismatch.
			{Destination: "::/0", IsIPv6: true, Discard: true},
			{Destination: "not-a-prefix", IsIPv6: true, Discard: true},
			{Destination: "198.51.100.0/24", IsIPv6: true, Discard: true},
		},
	}

	var b strings.Builder
	renderDHCPDefaults(&b, fc)
	got := b.String()

	for _, want := range []string{
		"ipv6 route 2600:1234:1000::/56 Null0 200\n",
		"ipv6 route 2600:1234:2000::/56 Null0 200 vrf vrf-isp-vrf\n",
		"ipv6 route 2600:1234:3000::/48 Null0 200 table 101\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered DHCP routes missing %q:\n%s", want, got)
		}
	}
	for _, forbidden := range []string{
		"::/0 Null0",
		"not-a-prefix",
		"198.51.100.0/24",
	} {
		if strings.Contains(got, forbidden) {
			t.Errorf("rendered DHCP routes unexpectedly contain %q:\n%s", forbidden, got)
		}
	}
}
