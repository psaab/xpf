package config

import (
	"strings"
	"testing"
)

func compileIPsecLines19368(t *testing.T, lines []string, lenient bool) *Config {
	t.Helper()
	tree := &ConfigTree{}
	for _, line := range lines {
		path, err := ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	var (
		cfg *Config
		err error
	)
	if lenient {
		cfg, err = CompileConfigLenient(tree)
	} else {
		cfg, err = CompileConfig(tree)
	}
	if err != nil {
		t.Fatalf("compile (lenient=%v): %v", lenient, err)
	}
	return cfg
}

func hasMultiAddrPSKAdvisory(warnings []string) bool {
	for _, w := range warnings {
		if strings.Contains(w, "#19368") && strings.Contains(w, "remote-identity") {
			return true
		}
	}
	return false
}

func TestIPsecMultiAddrPSKAdvisory19368(t *testing.T) {
	base := func(extra ...string) []string {
		lines := []string{
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy pol1 proposals p1",
			"set security ike policy pol1 pre-shared-key ascii-text secret19368",
			"set security ike gateway gw1 ike-policy pol1",
			"set security ike gateway gw1 address 198.51.100.1",
			"set security ike gateway gw1 address 198.51.100.2",
			"set security ike gateway gw1 local-address 198.51.100.10",
			"set security ipsec proposal esp1 protocol esp",
			"set security ipsec proposal esp1 encryption-algorithm aes-256-cbc",
			"set security ipsec proposal esp1 authentication-algorithm hmac-sha-256-128",
			"set security ipsec policy epol1 proposals esp1",
			"set security ipsec vpn vpn1 bind-interface st0.0",
			"set security ipsec vpn vpn1 ike gateway gw1",
			"set security ipsec vpn vpn1 ike ipsec-policy epol1",
		}
		return append(lines, extra...)
	}

	t.Run("strict default dual-version multi-address PSK without remote-identity warns", func(t *testing.T) {
		cfg := compileIPsecLines19368(t, base(), false)
		if !hasMultiAddrPSKAdvisory(cfg.Warnings) {
			t.Fatalf("expected #19368 advisory warning, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("strict v2-only multi-address PSK without remote-identity warns", func(t *testing.T) {
		cfg := compileIPsecLines19368(t, base("set security ike gateway gw1 version v2-only"), false)
		if !hasMultiAddrPSKAdvisory(cfg.Warnings) {
			t.Fatalf("expected #19368 advisory warning on v2-only, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("lenient compile suppresses advisory", func(t *testing.T) {
		cfg := compileIPsecLines19368(t, base(), true)
		if hasMultiAddrPSKAdvisory(cfg.Warnings) {
			t.Fatalf("lenient compile must suppress #19368 advisory, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("explicit remote-identity stays silent", func(t *testing.T) {
		cfg := compileIPsecLines19368(t, base("set security ike gateway gw1 remote-identity hostname peer.example"), false)
		if hasMultiAddrPSKAdvisory(cfg.Warnings) {
			t.Fatalf("explicit remote-identity must not trigger #19368 advisory, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("v1-only stays silent", func(t *testing.T) {
		cfg := compileIPsecLines19368(t, base("set security ike gateway gw1 version v1-only"), false)
		if hasMultiAddrPSKAdvisory(cfg.Warnings) {
			t.Fatalf("v1-only gateway must not trigger #19368 advisory, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("responder-only vpn stays silent", func(t *testing.T) {
		cfg := compileIPsecLines19368(t, base("set security ipsec vpn vpn1 establish-tunnels responder-only"), false)
		if hasMultiAddrPSKAdvisory(cfg.Warnings) {
			t.Fatalf("responder-only VPN must not trigger #19368 advisory, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("single-address gateway stays silent", func(t *testing.T) {
		lines := []string{
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy pol1 proposals p1",
			"set security ike policy pol1 pre-shared-key ascii-text secret19368",
			"set security ike gateway gw1 ike-policy pol1",
			"set security ike gateway gw1 address 198.51.100.1",
			"set security ike gateway gw1 local-address 198.51.100.10",
			"set security ipsec proposal esp1 protocol esp",
			"set security ipsec proposal esp1 encryption-algorithm aes-256-cbc",
			"set security ipsec proposal esp1 authentication-algorithm hmac-sha-256-128",
			"set security ipsec policy epol1 proposals esp1",
			"set security ipsec vpn vpn1 bind-interface st0.0",
			"set security ipsec vpn vpn1 ike gateway gw1",
			"set security ipsec vpn vpn1 ike ipsec-policy epol1",
		}
		cfg := compileIPsecLines19368(t, lines, false)
		if hasMultiAddrPSKAdvisory(cfg.Warnings) {
			t.Fatalf("single-address gateway must not trigger #19368 advisory, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("certificate auth stays silent", func(t *testing.T) {
		lines := []string{
			"set security ike proposal p1 authentication-method rsa-signatures",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy pol1 proposals p1",
			"set security ike policy pol1 local-certificate gw-cert.pem",
			"set security ike gateway gw1 ike-policy pol1",
			"set security ike gateway gw1 address 198.51.100.1",
			"set security ike gateway gw1 address 198.51.100.2",
			"set security ike gateway gw1 local-address 198.51.100.10",
			"set security ipsec proposal esp1 protocol esp",
			"set security ipsec proposal esp1 encryption-algorithm aes-256-cbc",
			"set security ipsec proposal esp1 authentication-algorithm hmac-sha-256-128",
			"set security ipsec policy epol1 proposals esp1",
			"set security ipsec vpn vpn1 bind-interface st0.0",
			"set security ipsec vpn vpn1 ike gateway gw1",
			"set security ipsec vpn vpn1 ike ipsec-policy epol1",
		}
		cfg := compileIPsecLines19368(t, lines, false)
		if hasMultiAddrPSKAdvisory(cfg.Warnings) {
			t.Fatalf("pubkey gateway must not trigger #19368 advisory, got warnings=%v", cfg.Warnings)
		}
	})
}
