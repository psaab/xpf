package networkd

import (
	"strings"
	"testing"
)

// TestGenerateNetwork_DHCPv6PDTargetKeepConfiguration19359 verifies that an
// update-router-advertisement target interface (DHCPv6PDTarget=true) emits
// KeepConfiguration=yes so networkctl reconfigure preserves xpf's PD-derived
// LAN IPv6 address (both finite-lifetime and permanent shapes, #19359/#14594).
func TestGenerateNetwork_DHCPv6PDTargetKeepConfiguration19359(t *testing.T) {
	cases := []struct {
		name string
		ifc  InterfaceConfig
		want string
	}{
		{
			name: "PD target with static IPv4 only",
			ifc: InterfaceConfig{
				Name:           "ge-0-0-1",
				Addresses:      []string{"192.168.10.1/24"},
				DHCPv6PDTarget: true,
			},
			want: "KeepConfiguration=yes\n",
		},
		{
			name: "PD target with no static addresses",
			ifc: InterfaceConfig{
				Name:           "ge-0-0-1",
				DHCPv6PDTarget: true,
			},
			want: "KeepConfiguration=yes\n",
		},
		{
			name: "PD target on RETH with KeepAddresses",
			ifc: InterfaceConfig{
				Name:           "ge-0-0-1.50",
				Addresses:      []string{"169.254.1.3/32"},
				KeepAddresses:  true,
				DHCPv6PDTarget: true,
			},
			want: "KeepConfiguration=yes\n",
		},
		{
			name: "plain non-PD LAN interface emits no KeepConfiguration",
			ifc: InterfaceConfig{
				Name:      "ge-0-0-2",
				Addresses: []string{"192.168.20.1/24"},
			},
			want: "",
		},
	}

	m := New()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := m.generateNetwork(tc.ifc)
			if tc.want == "" {
				if strings.Contains(got, "KeepConfiguration=") {
					t.Fatalf("unexpected KeepConfiguration in .network:\n%s", got)
				}
				return
			}
			if count := strings.Count(got, "KeepConfiguration="); count != 1 {
				t.Fatalf("KeepConfiguration count=%d, want 1 (%q):\n%s", count, tc.want, got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("generated .network missing %q:\n%s", tc.want, got)
			}
		})
	}
}
