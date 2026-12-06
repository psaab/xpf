package config

import (
	"strings"
	"testing"
)

// #19271: VPNs sharing one named IKE gateway share ONE Phase-1 IKE SA and ONE
// swanctl secret (`secrets.<id>.secret` is a single value, never comma-split).
// Strict commit must reject differing effective PSKs across members of one
// gateway (never disclosing PSK material), while tolerant paths downgrade to a
// warning and keep the VPNs so the pkg/ipsec render belt skips the conflicting
// group without aborting boot.
func TestIPsecGroupedGatewayPSKMismatch19271(t *testing.T) {
	base := func(extra ...string) []string {
		cmds := []string{
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike gateway gw-shared ike-policy ike-pol",
			"set security ike gateway gw-shared address 203.0.113.1",
			"set security ipsec vpn vpn-a ike gateway gw-shared",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-b ike gateway gw-shared",
			"set security ipsec vpn vpn-b bind-interface st0.1",
		}
		return append(cmds, extra...)
	}

	assertRejected := func(t *testing.T, cmds []string, secrets ...string) {
		t.Helper()
		_, err := CompileConfig(parseSetCommands(t, cmds...))
		if err == nil || !strings.Contains(err.Error(), "#19271") ||
			!strings.Contains(err.Error(), "gw-shared") ||
			!strings.Contains(err.Error(), "vpn-a") ||
			!strings.Contains(err.Error(), "vpn-b") {
			t.Fatalf("commit must refuse differing gateway-group PSKs naming both VPNs, gateway, and #19271, got %v", err)
		}
		for _, secret := range secrets {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("diagnostic must never disclose PSK material (%q): %v", secret, err)
			}
		}

		lenient, lerr := CompileConfigLenient(parseSetCommands(t, cmds...))
		if lerr != nil {
			t.Fatalf("tolerant path must not refuse: %v", lerr)
		}
		warned := false
		for _, w := range lenient.Warnings {
			if strings.Contains(w, "#19271") {
				warned = true
			}
			for _, secret := range secrets {
				if strings.Contains(w, secret) {
					t.Fatalf("warning must never disclose PSK material (%q): %s", secret, w)
				}
			}
		}
		if !warned {
			t.Fatalf("tolerant path must warn with #19271, warnings=%v", lenient.Warnings)
		}
		if lenient.Security.IPsec.VPNs["vpn-a"] == nil || lenient.Security.IPsec.VPNs["vpn-b"] == nil {
			t.Fatal("tolerant path must keep both VPNs (render belt skips the conflicting group)")
		}
	}

	t.Run("differing per-VPN ASCII PSKs on one gateway are rejected", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-a pre-shared-key ascii-text secret-one-19271",
			"set security ipsec vpn vpn-b pre-shared-key ascii-text secret-two-19271",
		)
		assertRejected(t, cmds, "secret-one-19271", "secret-two-19271")
	})

	t.Run("per-VPN PSK override differing from ike-policy fallback is rejected", func(t *testing.T) {
		cmds := base(
			"set security ike policy ike-pol pre-shared-key ascii-text policy-key-19271",
			"set security ipsec vpn vpn-b pre-shared-key ascii-text override-key-19271",
		)
		assertRejected(t, cmds, "policy-key-19271", "override-key-19271")
	})

	t.Run("ascii-text 0x and hexadecimal with same digits on one gateway are rejected (#15991 parity)", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-a pre-shared-key ascii-text 0x61626364",
			"set security ipsec vpn vpn-b pre-shared-key hexadecimal 61626364",
		)
		assertRejected(t, cmds, "0x61626364", "61626364")
	})

	t.Run("junos $9$ PSK differing from plaintext PSK on one gateway is rejected", func(t *testing.T) {
		cmds := base(
			`set security ipsec vpn vpn-a pre-shared-key ascii-text "`+junos9Blob15051+`"`,
			"set security ipsec vpn vpn-b pre-shared-key ascii-text different-plain-key",
		)
		assertRejected(t, cmds, junos9Blob15051, junos9Plain15051, "different-plain-key")
	})

	t.Run("three members where third disagrees names first and third VPNs", func(t *testing.T) {
		cmds := base(
			"set security ipsec vpn vpn-a pre-shared-key ascii-text same-key",
			"set security ipsec vpn vpn-b pre-shared-key ascii-text same-key",
			"set security ipsec vpn vpn-c ike gateway gw-shared",
			"set security ipsec vpn vpn-c bind-interface st0.2",
			"set security ipsec vpn vpn-c pre-shared-key ascii-text third-key",
		)
		_, err := CompileConfig(parseSetCommands(t, cmds...))
		if err == nil || !strings.Contains(err.Error(), "#19271") ||
			!strings.Contains(err.Error(), "vpn-a") || !strings.Contains(err.Error(), "vpn-c") {
			t.Fatalf("expected #19271 error naming vpn-a and vpn-c, got %v", err)
		}
		if strings.Contains(err.Error(), "same-key") || strings.Contains(err.Error(), "third-key") {
			t.Fatalf("error must never leak secrets: %v", err)
		}
	})

	t.Run("matching effective PSKs on one gateway commit", func(t *testing.T) {
		cases := []struct {
			name  string
			extra []string
		}{
			{
				name: "both inherit ike-policy ASCII PSK",
				extra: []string{
					"set security ike policy ike-pol pre-shared-key ascii-text shared-pol-key",
				},
			},
			{
				name: "both inherit ike-policy hexadecimal PSK",
				extra: []string{
					"set security ike policy ike-pol pre-shared-key hexadecimal deadbeef",
				},
			},
			{
				name: "identical per-VPN ASCII PSKs",
				extra: []string{
					"set security ipsec vpn vpn-a pre-shared-key ascii-text same-ascii-key",
					"set security ipsec vpn vpn-b pre-shared-key ascii-text same-ascii-key",
				},
			},
			{
				name: "identical per-VPN ASCII 0x PSKs (#15991)",
				extra: []string{
					"set security ipsec vpn vpn-a pre-shared-key ascii-text 0x61626364",
					"set security ipsec vpn vpn-b pre-shared-key ascii-text 0x61626364",
				},
			},
			{
				name: "identical per-VPN hexadecimal PSKs with different hex case",
				extra: []string{
					"set security ipsec vpn vpn-a pre-shared-key hexadecimal deadbeef",
					"set security ipsec vpn vpn-b pre-shared-key hexadecimal DEADBEEF",
				},
			},
			{
				name: "per-VPN PSK matching ike-policy fallback PSK",
				extra: []string{
					"set security ike policy ike-pol pre-shared-key ascii-text shared-pol-key",
					"set security ipsec vpn vpn-b pre-shared-key ascii-text shared-pol-key",
				},
			},
			{
				name: "junos $9$ PSK decoding to same plaintext as sibling",
				extra: []string{
					`set security ipsec vpn vpn-a pre-shared-key ascii-text "` + junos9Blob15051 + `"`,
					"set security ipsec vpn vpn-b pre-shared-key ascii-text " + junos9Plain15051,
				},
			},
			{
				name: "hexadecimal 61626364 and ascii-text abcd have identical raw key bytes",
				extra: []string{
					"set security ipsec vpn vpn-a pre-shared-key hexadecimal 61626364",
					"set security ipsec vpn vpn-b pre-shared-key ascii-text abcd",
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := CompileConfig(parseSetCommands(t, base(tc.extra...)...)); err != nil {
					t.Fatalf("matching gateway-group PSKs must commit: %v", err)
				}
			})
		}
	})

	t.Run("distinct gateways with different PSKs and distinct peer identities still commit (#17772 control)", func(t *testing.T) {
		cmds := []string{
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike gateway gw-a ike-policy ike-pol",
			"set security ike gateway gw-a address 203.0.113.1",
			"set security ike gateway gw-b ike-policy ike-pol",
			"set security ike gateway gw-b address 203.0.113.2",
			"set security ipsec vpn vpn-a ike gateway gw-a",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-a pre-shared-key ascii-text secret-a",
			"set security ipsec vpn vpn-b ike gateway gw-b",
			"set security ipsec vpn vpn-b bind-interface st0.1",
			"set security ipsec vpn vpn-b pre-shared-key ascii-text secret-b",
		}
		if _, err := CompileConfig(parseSetCommands(t, cmds...)); err != nil {
			t.Fatalf("distinct gateways with distinct PSKs must commit: %v", err)
		}
	})

	t.Run("pubkey VPNs sharing one gateway are unaffected", func(t *testing.T) {
		cmds := []string{
			"set security ike proposal p1 authentication-method rsa-signatures",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike gateway gw-cert ike-policy ike-pol",
			"set security ike gateway gw-cert address 203.0.113.1",
			"set security ike gateway gw-cert local-certificate GwCert",
			"set security ipsec vpn vpn-a ike gateway gw-cert",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-b ike gateway gw-cert",
			"set security ipsec vpn vpn-b bind-interface st0.1",
		}
		if _, err := CompileConfig(parseSetCommands(t, cmds...)); err != nil {
			t.Fatalf("pubkey VPNs sharing one gateway must commit: %v", err)
		}
	})

	t.Run("precedence parity with #14139, #15027, and #15990", func(t *testing.T) {
		// Missing PSK on sibling must still report #14139.
		missing := base("set security ipsec vpn vpn-a pre-shared-key ascii-text good-key")
		if _, err := CompileConfig(parseSetCommands(t, missing...)); err == nil || !strings.Contains(err.Error(), "#14139") {
			t.Fatalf("missing sibling PSK must report #14139, got %v", err)
		}

		// Malformed hexadecimal PSK on sibling must still report #15027.
		badHex := base(
			"set security ipsec vpn vpn-a pre-shared-key ascii-text good-key",
			"set security ipsec vpn vpn-b pre-shared-key hexadecimal zzz",
		)
		if _, err := CompileConfig(parseSetCommands(t, badHex...)); err == nil || !strings.Contains(err.Error(), "#15027") {
			t.Fatalf("malformed hex sibling PSK must report #15027, got %v", err)
		}

		// Malformed $9$ PSK on sibling must still report #15990.
		badJ9 := base(
			"set security ipsec vpn vpn-a pre-shared-key ascii-text good-key",
			`set security ipsec vpn vpn-b pre-shared-key ascii-text "`+junos9Bad15051+`"`,
		)
		if _, err := CompileConfig(parseSetCommands(t, badJ9...)); err == nil || !strings.Contains(err.Error(), "#15990") {
			t.Fatalf("malformed $9$ sibling PSK must report #15990, got %v", err)
		}
	})
}
