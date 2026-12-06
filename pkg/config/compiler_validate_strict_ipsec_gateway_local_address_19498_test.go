package config

import (
	"strings"
	"testing"
)

// #19498: Two or more VPNs referencing one named IKE gateway fold into a single
// swanctl connection with one `local_addrs` setting (#15024). Strict commit
// must reject differing effective local-address values across members of one
// gateway (per-VPN override vs per-VPN override, gateway local-address,
// external-interface address, or unpinned), while tolerant load downgrades to a
// warning (#1960) so the pkg/ipsec render belt skips the conflicting sibling
// with a local-address mismatch diagnostic.
func TestIPsecSharedGatewayLocalAddress19498(t *testing.T) {
	if !lenientCompileOpts().lenientIPsecGatewayLocalAddress19498 {
		t.Fatal("lenientIPsecGatewayLocalAddress19498 is NOT registered in lenientCompileOpts() (#1960/#16166)")
	}

	base := func(extra ...string) []string {
		cmds := []string{
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike policy ike-pol pre-shared-key ascii-text shared-secret",
			"set security ike gateway gw-shared ike-policy ike-pol",
			"set security ike gateway gw-shared address 203.0.113.1",
			"set security ipsec vpn vpn-a ike gateway gw-shared",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-b ike gateway gw-shared",
			"set security ipsec vpn vpn-b bind-interface st0.1",
		}
		return append(cmds, extra...)
	}

	assertRejected := func(t *testing.T, cmds []string, wantSubstrings ...string) {
		t.Helper()
		_, err := CompileConfig(parseSetCommands(t, cmds...))
		if err == nil {
			t.Fatalf("strict commit must reject differing shared-gateway effective local-address")
		}
		for _, sub := range append([]string{"#19498", "gw-shared", "vpn-a", "vpn-b", "local-address"}, wantSubstrings...) {
			if !strings.Contains(err.Error(), sub) {
				t.Fatalf("strict error %q missing expected %q", err.Error(), sub)
			}
		}

		lenient, lerr := CompileConfigLenient(parseSetCommands(t, cmds...))
		if lerr != nil {
			t.Fatalf("tolerant path must not refuse: %v", lerr)
		}
		warned := false
		for _, w := range lenient.Warnings {
			if strings.Contains(w, "#19498") && strings.Contains(w, "local-address") {
				warned = true
			}
		}
		if !warned {
			t.Fatalf("tolerant path must warn with #19498 local-address diagnostic, warnings=%v", lenient.Warnings)
		}
		if lenient.Security.IPsec.VPNs["vpn-a"] == nil || lenient.Security.IPsec.VPNs["vpn-b"] == nil {
			t.Fatal("tolerant path must preserve both VPNs for the render belt")
		}
	}

	t.Run("two VPNs with different explicit IPv4 local-address are rejected", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-a local-address 198.51.100.1",
			"set security ipsec vpn vpn-b local-address 198.51.100.2",
		)
		assertRejected(t, cmds, "198.51.100.1", "198.51.100.2")
	})

	t.Run("two VPNs with different explicit IPv6 local-address are rejected", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-a local-address 2001:db8::1",
			"set security ipsec vpn vpn-b local-address 2001:db8::2",
		)
		assertRejected(t, cmds, "2001:db8::1", "2001:db8::2")
	})

	t.Run("explicit VPN local-address differing from gateway local-address is rejected", func(t *testing.T) {
		cmds := base(
			"set security ike gateway gw-shared local-address 198.51.100.1",
			"set security ipsec vpn vpn-b local-address 198.51.100.2",
		)
		assertRejected(t, cmds, "198.51.100.1", "198.51.100.2")
	})

	t.Run("explicit VPN local-address differing from external-interface static IP is rejected", func(t *testing.T) {
		cmds := base(
			"set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
			"set security ike gateway gw-shared external-interface ge-0/0/0.0",
			"set security ipsec vpn vpn-b local-address 198.51.100.2",
		)
		assertRejected(t, cmds, "ge-0/0/0.0", "198.51.100.1", "198.51.100.2")
	})

	t.Run("explicit VPN local-address differing from bare external-interface static IP is rejected", func(t *testing.T) {
		cmds := base(
			"set interfaces ge-0/0/0 vlan-tagging",
			"set interfaces ge-0/0/0 unit 10 vlan-id 10",
			"set interfaces ge-0/0/0 unit 10 family inet address 198.51.100.10/24",
			"set security ike gateway gw-shared external-interface ge-0/0/0",
			"set security ipsec vpn vpn-b local-address 198.51.100.20",
		)
		assertRejected(t, cmds, "ge-0/0/0", "198.51.100.10", "198.51.100.20")
	})

	t.Run("explicit VPN local-address vs runtime DHCP external-interface is rejected", func(t *testing.T) {
		cmds := base(
			"set interfaces ge-0/0/0 unit 0 family inet dhcp",
			"set security ike gateway gw-shared external-interface ge-0/0/0.0",
			"set security ipsec vpn vpn-b local-address 198.51.100.2",
		)
		assertRejected(t, cmds, "runtime-resolved external-interface", "ge-0/0/0.0", "198.51.100.2")
	})

	t.Run("explicit VPN local-address vs IPv6 DHCPv6 external-interface with IPv4 static is rejected", func(t *testing.T) {
		cmds := []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
			"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike policy ike-pol pre-shared-key ascii-text shared-secret",
			"set security ike gateway gw-shared ike-policy ike-pol",
			"set security ike gateway gw-shared address 2001:db8:ffff::1",
			"set security ike gateway gw-shared external-interface ge-0/0/0.0",
			"set security ipsec vpn vpn-a ike gateway gw-shared",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-b ike gateway gw-shared",
			"set security ipsec vpn vpn-b bind-interface st0.1",
			"set security ipsec vpn vpn-b local-address 198.51.100.1",
		}
		assertRejected(t, cmds, "runtime-resolved external-interface", "ge-0/0/0.0", "198.51.100.1")
	})

	t.Run("explicit VPN local-address vs IPv6 remote with IPv4-static-only external-interface is rejected", func(t *testing.T) {
		// PrepareConfig queries the live kernel for IPv6 (e.g. SLAAC or
		// fe80:: link-local) before any cross-family fallback, so an
		// IPv4-only external-interface on an IPv6 remote is runtime-resolved
		// even without dhcpv6-client.
		cmds := []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike policy ike-pol pre-shared-key ascii-text shared-secret",
			"set security ike gateway gw-shared ike-policy ike-pol",
			"set security ike gateway gw-shared address 2001:db8:ffff::1",
			"set security ike gateway gw-shared external-interface ge-0/0/0.0",
			"set security ipsec vpn vpn-a ike gateway gw-shared",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-b ike gateway gw-shared",
			"set security ipsec vpn vpn-b bind-interface st0.1",
			"set security ipsec vpn vpn-b local-address 198.51.100.1",
		}
		assertRejected(t, cmds, "runtime-resolved external-interface", "ge-0/0/0.0", "198.51.100.1")
	})

	t.Run("explicit VPN local-address vs unpinned gateway is rejected", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-b local-address 198.51.100.2",
		)
		assertRejected(t, cmds, "unpinned", "198.51.100.2")
	})

	t.Run("three members with distinct local addresses deterministically report first mismatch", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-a local-address 198.51.100.1",
			"set security ipsec vpn vpn-b local-address 198.51.100.2",
			"set security ipsec vpn vpn-c ike gateway gw-shared",
			"set security ipsec vpn vpn-c bind-interface st0.2",
			"set security ipsec vpn vpn-c local-address 198.51.100.3",
		)
		var firstMsg string
		for i := 0; i < 20; i++ {
			_, err := CompileConfig(parseSetCommands(t, cmds...))
			if err == nil || !strings.Contains(err.Error(), "#19498") ||
				!strings.Contains(err.Error(), `"vpn-a"`) || !strings.Contains(err.Error(), `"vpn-b"`) {
				t.Fatalf("iter %d: expected #19498 error naming vpn-a and vpn-b, got %v", i, err)
			}
			if i == 0 {
				firstMsg = err.Error()
			} else if err.Error() != firstMsg {
				t.Fatalf("iter %d: nondeterministic error:\n got: %s\nwant: %s", i, err.Error(), firstMsg)
			}
		}
	})

	t.Run("three members where third disagrees deterministically names first and third", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-a local-address 198.51.100.1",
			"set security ipsec vpn vpn-b local-address 198.51.100.1",
			"set security ipsec vpn vpn-c ike gateway gw-shared",
			"set security ipsec vpn vpn-c bind-interface st0.2",
			"set security ipsec vpn vpn-c local-address 198.51.100.3",
		)
		_, err := CompileConfig(parseSetCommands(t, cmds...))
		if err == nil || !strings.Contains(err.Error(), "#19498") ||
			!strings.Contains(err.Error(), `"vpn-a"`) || !strings.Contains(err.Error(), `"vpn-c"`) {
			t.Fatalf("expected #19498 error naming vpn-a and vpn-c, got %v", err)
		}
	})

	t.Run("matching effective local addresses on one gateway commit cleanly", func(t *testing.T) {
		cases := []struct {
			name  string
			extra []string
		}{
			{
				name: "both inherit gateway local-address",
				extra: []string{
					"set security ike gateway gw-shared local-address 198.51.100.1",
				},
			},
			{
				name: "both inherit static external-interface",
				extra: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
					"set security ike gateway gw-shared external-interface ge-0/0/0.0",
				},
			},
			{
				name: "both inherit DHCP external-interface",
				extra: []string{
					"set interfaces ge-0/0/0 unit 0 family inet dhcp",
					"set security ike gateway gw-shared external-interface ge-0/0/0.0",
				},
			},
			{
				name:  "both unpinned on gateway without local-address or external-interface",
				extra: nil,
			},
			{
				name: "both set identical explicit local-address overriding gateway default",
				extra: []string{
					"set security ike gateway gw-shared local-address 198.51.100.99",
					"set security ipsec vpn vpn-a local-address 198.51.100.1",
					"set security ipsec vpn vpn-b local-address 198.51.100.1",
				},
			},
			{
				name: "canonical IPv6 equivalence across explicit per-VPN local-address",
				extra: []string{
					"set security ipsec vpn vpn-a local-address 2001:db8:0::1",
					"set security ipsec vpn vpn-b local-address 2001:DB8::0001",
				},
			},
			{
				name: "canonical hostname equivalence across explicit per-VPN local-address",
				extra: []string{
					"set security ipsec vpn vpn-a local-address gw.example.com",
					"set security ipsec vpn vpn-b local-address GW.EXAMPLE.COM.",
				},
			},
			{
				name: "one VPN explicit local-address matching gateway local-address",
				extra: []string{
					"set security ike gateway gw-shared local-address 198.51.100.1",
					"set security ipsec vpn vpn-b local-address 198.51.100.1",
				},
			},
			{
				name: "one VPN explicit IPv6 local-address matching gateway IPv6 canonical form",
				extra: []string{
					"set security ike gateway gw-shared local-address 2001:db8::1",
					"set security ipsec vpn vpn-b local-address 2001:db8:0::1",
				},
			},
			{
				name: "one VPN explicit local-address matching external-interface configured primary IP",
				extra: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
					"set security ike gateway gw-shared external-interface ge-0/0/0.0",
					"set security ipsec vpn vpn-b local-address 198.51.100.1",
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := CompileConfig(parseSetCommands(t, base(tc.extra...)...)); err != nil {
					t.Fatalf("matching shared-gateway effective local addresses must commit: %v", err)
				}
			})
		}
	})

	t.Run("one VPN explicit IPv6 matching external-interface configured IPv6 primary commits", func(t *testing.T) {
		cmds := []string{
			"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike policy ike-pol pre-shared-key ascii-text shared-secret",
			"set security ike gateway gw-v6 ike-policy ike-pol",
			"set security ike gateway gw-v6 address 2001:db8:ffff::1",
			"set security ike gateway gw-v6 external-interface ge-0/0/0.0",
			"set security ipsec vpn vpn-a ike gateway gw-v6",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-b ike gateway gw-v6",
			"set security ipsec vpn vpn-b bind-interface st0.1",
			"set security ipsec vpn vpn-b local-address 2001:DB8:0::1",
		}
		if _, err := CompileConfig(parseSetCommands(t, cmds...)); err != nil {
			t.Fatalf("matching IPv6 external-interface + VPN override must commit: %v", err)
		}
	})

	t.Run("single VPN overriding gateway local-address and distinct gateways still commit", func(t *testing.T) {
		cmds := []string{
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike policy ike-pol pre-shared-key ascii-text shared-secret",
			"set security ike gateway gw-a ike-policy ike-pol",
			"set security ike gateway gw-a address 203.0.113.1",
			"set security ike gateway gw-a local-address 198.51.100.1",
			"set security ike gateway gw-b ike-policy ike-pol",
			"set security ike gateway gw-b address 203.0.113.2",
			"set security ike gateway gw-b local-address 198.51.100.2",
			"set security ipsec vpn vpn-a ike gateway gw-a",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-a local-address 198.51.100.10",
			"set security ipsec vpn vpn-b ike gateway gw-b",
			"set security ipsec vpn vpn-b bind-interface st0.1",
			"set security ipsec vpn vpn-b local-address 198.51.100.20",
		}
		if _, err := CompileConfig(parseSetCommands(t, cmds...)); err != nil {
			t.Fatalf("distinct gateways with different local-address must commit: %v", err)
		}
	})

	t.Run("malformed local-address on shared gateway is rejected by strict commit", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-a local-address 198.51.100.1",
			"set security ipsec vpn vpn-b local-address 10.0.0.999",
		)
		if _, err := CompileConfig(parseSetCommands(t, cmds...)); err == nil {
			t.Fatal("strict commit must reject malformed local-address on shared gateway")
		}
	})
}
