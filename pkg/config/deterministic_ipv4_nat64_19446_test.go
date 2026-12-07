package config

import (
	"fmt"
	"strings"
	"testing"
)

// #19446: an IPv4-host deterministic source-NAT pool (`host address <v4>/N`,
// mode 1) cannot enforce deterministic allocation for a `security nat nat64`
// rule-set — buildNAT64SnapshotsWithFeeds rejects IPv4 hosts in
// deterministicNAT64V6Fields and the Rust NAT64 dataplane silently falls back
// to round-robin PAT over the pool. Strict commit must reject referencing an
// IPv4-host deterministic pool from a nat64 rule-set; lenient load must retain
// the config (#1960 no-brick), surface the downgraded warning, AND emit the
// #4559 accepted-but-not-enforced advisory.

func ipv4DetPoolNAT64OnlyLines19446() []string {
	return []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source pool CGNAT-V4 address 203.0.113.1/32 to 203.0.113.4/32",
		"set security nat source pool CGNAT-V4 port range low 1024 high 65535",
		"set security nat source pool CGNAT-V4 port deterministic block-size 2016",
		"set security nat source pool CGNAT-V4 port deterministic host address 100.64.0.0/25",
		"set security nat nat64 rule-set rs64 prefix 64:ff9b::/96",
		"set security nat nat64 rule-set rs64 source-pool CGNAT-V4",
	}
}

func ipv4DetPoolDualRefLines19446() []string {
	return append(ipv4DetPoolNAT64OnlyLines19446(),
		"set security nat source rule-set rs4 from zone trust",
		"set security nat source rule-set rs4 to zone untrust",
		"set security nat source rule-set rs4 rule r1 match source-address 100.64.0.0/25",
		"set security nat source rule-set rs4 rule r1 then source-nat pool CGNAT-V4",
	)
}

func ipv4DetPoolSNATOnlyLines19446() []string {
	return []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source pool CGNAT-V4 address 203.0.113.1/32 to 203.0.113.4/32",
		"set security nat source pool CGNAT-V4 port range low 1024 high 65535",
		"set security nat source pool CGNAT-V4 port deterministic block-size 2016",
		"set security nat source pool CGNAT-V4 port deterministic host address 100.64.0.0/25",
		"set security nat source rule-set rs4 from zone trust",
		"set security nat source rule-set rs4 to zone untrust",
		"set security nat source rule-set rs4 rule r1 match source-address 100.64.0.0/25",
		"set security nat source rule-set rs4 rule r1 then source-nat pool CGNAT-V4",
	}
}

func ipv6DetPoolDualRefLines19446() []string {
	return append(napt64DeterministicLines("2001:db8::/64", true),
		"set security zones security-zone untrust",
		"set security nat source rule-set rs4 from zone trust",
		"set security nat source rule-set rs4 to zone untrust",
		"set security nat source rule-set rs4 rule r1 match source-address 100.64.0.0/25",
		"set security nat source rule-set rs4 rule r1 then source-nat pool CGNAT-POOL",
	)
}

// FAIL-ON-REVERT: on master an IPv4-host deterministic pool referenced only by
// a nat64 rule-set committed cleanly with no error and no advisory.
func TestDeterministicIPv4PoolReferencedOnlyByNAT64RejectedStrict19446(t *testing.T) {
	_, err := CompileConfig(buildTree(t, ipv4DetPoolNAT64OnlyLines19446()))
	if err == nil {
		t.Fatal("#19446: IPv4-host deterministic pool referenced by nat64 rule-set must be rejected on strict commit")
	}
	for _, want := range []string{"CGNAT-V4", "rs64", "nat64", "round-robin"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("#19446: strict reject must mention %q; got: %v", want, err)
		}
	}

	// Dual-referenced (SNAT + NAT64) must be rejected by the deterministic
	// gate itself (not merely by #5144 pool overlap), naming pool, rule-set,
	// and round-robin fallback.
	_, dualErr := CompileConfig(buildTree(t, ipv4DetPoolDualRefLines19446()))
	if dualErr == nil {
		t.Fatal("#19446: IPv4-host deterministic pool referenced by both SNAT and NAT64 must be rejected on strict commit")
	}
	for _, want := range []string{"CGNAT-V4", "rs64", "nat64", "round-robin"} {
		if !strings.Contains(dualErr.Error(), want) {
			t.Fatalf("#19446: dual-ref strict reject must come from deterministic gate and mention %q; got: %v", want, dualErr)
		}
	}

	// IPv4-mapped IPv6 deterministic host CIDR (bits==128 with ip.To4()!=nil)
	// cannot be enforced by deterministicNAT64V6Fields or pkg/nat and must be
	// rejected on strict commit.
	_, mappedErr := CompileConfig(buildTree(t, napt64DeterministicLines("::ffff:100.64.0.0/64", true)))
	if mappedErr == nil {
		t.Fatal("#19446: IPv4-mapped IPv6 deterministic host CIDR must be rejected on strict commit")
	}
	if !strings.Contains(mappedErr.Error(), "IPv4-mapped") {
		t.Fatalf("#19446: IPv4-mapped reject must explain the defect; got: %v", mappedErr)
	}
}

// FAIL-ON-REVERT: on lenient load (persisted / HA-synced config), the strict
// reject downgrades to a warning without bricking boot AND the #4559
// accepted-but-not-enforced advisory must fire (previously suppressed by
// reference-blind deterministicIPv4Enforced).
func TestDeterministicIPv4PoolReferencedOnlyByNAT64LenientAdvises19446(t *testing.T) {
	t.Run("nat64-only IPv4 host", func(t *testing.T) {
		cfg, err := CompileConfigLenient(buildTree(t, ipv4DetPoolNAT64OnlyLines19446()))
		if err != nil {
			t.Fatalf("#19446: lenient load must not brick boot; got: %v", err)
		}
		if !deterministicAdvisoryPresent(cfg) {
			t.Fatalf("#19446: lenient NAT64-only IPv4 deterministic pool must emit #4559 advisory; warnings: %v", cfg.Warnings)
		}
		foundDowngrade := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "CGNAT-V4") && strings.Contains(w, "rs64") {
				foundDowngrade = true
				break
			}
		}
		if !foundDowngrade {
			t.Fatalf("#19446: lenient load must preserve downgraded strict warning naming CGNAT-V4 and rs64; warnings: %v", cfg.Warnings)
		}
		if DeterministicPoolEnforced(cfg, "CGNAT-V4", cfg.Security.NAT.SourcePools["CGNAT-V4"]) {
			t.Fatal("#19446: DeterministicPoolEnforced must be false for NAT64-only IPv4-host deterministic pool")
		}
	})

	t.Run("dual-referenced IPv4 host", func(t *testing.T) {
		cfg, err := CompileConfigLenient(buildTree(t, ipv4DetPoolDualRefLines19446()))
		if err != nil {
			t.Fatalf("#19446: lenient load must not brick boot on dual-ref pool; got: %v", err)
		}
		if !deterministicAdvisoryPresent(cfg) {
			t.Fatalf("#19446: dual-referenced IPv4 deterministic pool must emit #4559 advisory; warnings: %v", cfg.Warnings)
		}
		if DeterministicPoolEnforced(cfg, "CGNAT-V4", cfg.Security.NAT.SourcePools["CGNAT-V4"]) {
			t.Fatal("#19446: DeterministicPoolEnforced must be false for dual-referenced IPv4-host deterministic pool")
		}
	})

	t.Run("dual-referenced IPv6 host", func(t *testing.T) {
		cfg, err := CompileConfigLenient(buildTree(t, ipv6DetPoolDualRefLines19446()))
		if err != nil {
			t.Fatalf("#19446: lenient load must not brick boot on dual-ref IPv6 pool; got: %v", err)
		}
		if !deterministicAdvisoryPresent(cfg) {
			t.Fatalf("#19446: dual-referenced IPv6 deterministic pool must emit #4559 advisory; warnings: %v", cfg.Warnings)
		}
		if DeterministicPoolEnforced(cfg, "CGNAT-POOL", cfg.Security.NAT.SourcePools["CGNAT-POOL"]) {
			t.Fatal("#19446: DeterministicPoolEnforced must be false for dual-referenced IPv6-host deterministic pool")
		}
	})

	t.Run("port no-translation plus deterministic on lenient load", func(t *testing.T) {
		lines := append(ipv4DetPoolSNATOnlyLines19446(),
			"set security nat source pool CGNAT-V4 port no-translation",
		)
		cfg, err := CompileConfigLenient(buildTree(t, lines))
		if err != nil {
			t.Fatalf("#19446: lenient load must not brick boot on port no-translation + deterministic; got: %v", err)
		}
		if !deterministicAdvisoryPresent(cfg) {
			t.Fatalf("#19446: lenient port no-translation + deterministic pool must emit #4559 advisory; warnings: %v", cfg.Warnings)
		}
		if DeterministicPoolEnforced(cfg, "CGNAT-V4", cfg.Security.NAT.SourcePools["CGNAT-V4"]) {
			t.Fatal("#19446: DeterministicPoolEnforced must be false when PortNoTranslation is set")
		}
	})
}

// FAIL-ON-REVERT: bidirectional NAT64 prefix installability parity between
// DeterministicPoolEnforced, ValidateConfig (#4559), and the dataplane.
func TestDeterministicNAT64PrefixInstallabilityParity19446(t *testing.T) {
	t.Run("mode-2 IPv6 pool with only malformed NAT64 prefix is NOT enforced", func(t *testing.T) {
		lines := append(napt64DeterministicLines("2001:db8::/64", false),
			"set security nat nat64 rule-set rs-bad prefix 64:ff9b::/64",
			"set security nat nat64 rule-set rs-bad source-pool CGNAT-POOL",
		)
		cfg, err := CompileConfigLenient(buildTree(t, lines))
		if err != nil {
			t.Fatalf("lenient load: %v", err)
		}
		if DeterministicPoolEnforced(cfg, "CGNAT-POOL", cfg.Security.NAT.SourcePools["CGNAT-POOL"]) {
			t.Fatal("#19446: ModeV6 pool with only non-/96 NAT64 prefix installs nothing and must NOT be enforced")
		}
		if !deterministicAdvisoryPresent(cfg) {
			t.Fatalf("#19446: ModeV6 pool with only malformed NAT64 prefix must emit #4559 advisory; warnings: %v", cfg.Warnings)
		}
	})

	t.Run("mode-2 IPv6 pool with earlier malformed and later installable /96 NAT64 prefix IS enforced", func(t *testing.T) {
		lines := append(napt64DeterministicLines("2001:db8::/64", false),
			"set security nat nat64 rule-set rs-bad prefix 64:ff9b::/64",
			"set security nat nat64 rule-set rs-bad source-pool CGNAT-POOL",
			"set security nat nat64 rule-set rs-ok prefix 64:ff9b::/96",
			"set security nat nat64 rule-set rs-ok source-pool CGNAT-POOL",
		)
		cfg, err := CompileConfigLenient(buildTree(t, lines))
		if err != nil {
			t.Fatalf("lenient load: %v", err)
		}
		if !DeterministicPoolEnforced(cfg, "CGNAT-POOL", cfg.Security.NAT.SourcePools["CGNAT-POOL"]) {
			t.Fatal("#19446: later installable /96 NAT64 rule-set must not be masked by earlier malformed rule-set")
		}
		if deterministicAdvisoryPresent(cfg) {
			t.Fatalf("#19446: ModeV6 pool with installable /96 NAT64 rule-set must not emit #4559 advisory; warnings: %v", cfg.Warnings)
		}
	})

	t.Run("mode-1 IPv4 pool with active SNAT and only malformed NAT64 prefix stays enforced", func(t *testing.T) {
		lines := append(ipv4DetPoolSNATOnlyLines19446(),
			"set security nat nat64 rule-set rs-bad prefix 64:ff9b::/64",
			"set security nat nat64 rule-set rs-bad source-pool CGNAT-V4",
		)
		cfg, err := CompileConfigLenient(buildTree(t, lines))
		if err != nil {
			t.Fatalf("lenient load: %v", err)
		}
		if !DeterministicPoolEnforced(cfg, "CGNAT-V4", cfg.Security.NAT.SourcePools["CGNAT-V4"]) {
			t.Fatal("#19446: ModeV4 pool with active SNAT and skipped malformed NAT64 prefix stays mode-1 enforced")
		}
		if deterministicAdvisoryPresent(cfg) {
			t.Fatalf("#19446: ModeV4 pool with active SNAT and skipped malformed NAT64 prefix must not emit #4559 advisory; warnings: %v", cfg.Warnings)
		}
	})

	t.Run("mode-1 IPv4 pool with active SNAT plus earlier malformed and later installable NAT64 prefix is NOT enforced", func(t *testing.T) {
		lines := append(ipv4DetPoolSNATOnlyLines19446(),
			"set security nat nat64 rule-set rs-bad prefix 64:ff9b::/64",
			"set security nat nat64 rule-set rs-bad source-pool CGNAT-V4",
			"set security nat nat64 rule-set rs-ok prefix 64:ff9b::/96",
			"set security nat nat64 rule-set rs-ok source-pool CGNAT-V4",
		)
		cfg, err := CompileConfigLenient(buildTree(t, lines))
		if err != nil {
			t.Fatalf("lenient load: %v", err)
		}
		if DeterministicPoolEnforced(cfg, "CGNAT-V4", cfg.Security.NAT.SourcePools["CGNAT-V4"]) {
			t.Fatal("#19446: later installable /96 NAT64 rule-set must disqualify ModeV4 even after an earlier malformed rule-set")
		}
		if !deterministicAdvisoryPresent(cfg) {
			t.Fatalf("#19446: ModeV4 pool with later installable NAT64 rule-set must emit #4559 advisory; warnings: %v", cfg.Warnings)
		}
	})
}

// FAIL-ON-REVERT: inactive source-NAT rules (Off, Interface, LenientMatchDropped,
// or SourceNATRuleExcludedReason != "") must NEVER mark SNAT=true in
// DeterministicPoolReferences.
func TestDeterministicPoolReferencesIgnoreInactiveSNATRules19446(t *testing.T) {
	cases := []struct {
		name string
		rule *NATRule
	}{
		{"then-off", &NATRule{Name: "r1", Then: NATThen{Off: true, PoolName: "p"}}},
		{"then-interface", &NATRule{Name: "r1", Then: NATThen{Interface: true, PoolName: "p"}}},
		{"lenient-match-dropped", &NATRule{Name: "r1", LenientMatchDropped: true, Then: NATThen{PoolName: "p"}}},
		{"excluded-unknown-match", &NATRule{Name: "r1", UnknownMatchLeaves: []string{"bogus"}, Then: NATThen{PoolName: "p"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Security.NAT.Source = []*NATRuleSet{{Name: "rs", Rules: []*NATRule{tc.rule}}}
			refs := DeterministicPoolReferences(cfg)
			if refs["p"].SNAT {
				t.Fatalf("#19446: %s rule must NOT mark SNAT=true; got %+v", tc.name, refs["p"])
			}
		})
	}
	// Control: an ordinary active pool rule marks SNAT=true.
	ctrl := &Config{}
	ctrl.Security.NAT.Source = []*NATRuleSet{{Name: "rs", Rules: []*NATRule{{Name: "r1", Then: NATThen{PoolName: "p"}}}}}
	if !DeterministicPoolReferences(ctrl)["p"].SNAT {
		t.Fatal("#19446 control: active source-NAT pool rule must mark SNAT=true")
	}
}

// FAIL-ON-REVERT: pool-level dataplane fallback conditions (degenerate
// BlockSize > portRange, unusable pool, zero v4 members, mode-2 subnet member,
// and mode-2 uint32 capacity overflow) must report DeterministicPoolEnforced == false.
func TestDeterministicPoolEnforcedPoolLevelFallbackChecks19446(t *testing.T) {
	v4Ref := DeterministicPoolRefState{SNAT: true}
	v6Ref := DeterministicPoolRefState{NAT64Any: true, NAT64Installable: true}

	t.Run("block-size exceeds port range", func(t *testing.T) {
		p := &NATPool{
			Name:      "p",
			Addresses: []string{"203.0.113.1"},
			PortLow:   2000,
			PortHigh:  2099, // 100 ports
			Deterministic: &DeterministicNATConfig{
				BlockSize:   200,
				HostAddress: "100.64.0.0/28",
			},
		}
		if DeterministicPoolEnforcedWithRef(p, v4Ref) {
			t.Fatal("#19446: BlockSize > portRange falls back to round-robin and must not report enforced")
		}
	})

	t.Run("unusable pool empty addresses", func(t *testing.T) {
		p := &NATPool{
			Name: "p",
			Deterministic: &DeterministicNATConfig{
				BlockSize:   512,
				HostAddress: "100.64.0.0/28",
			},
		}
		if DeterministicPoolEnforcedWithRef(p, v4Ref) {
			t.Fatal("#19446: unusable empty pool must not report enforced")
		}
	})

	t.Run("mode-1 pool with only IPv6 members", func(t *testing.T) {
		p := &NATPool{
			Name:      "p",
			Addresses: []string{"2001:db8::1"},
			Deterministic: &DeterministicNATConfig{
				BlockSize:   512,
				HostAddress: "100.64.0.0/28",
			},
		}
		if DeterministicPoolEnforcedWithRef(p, v4Ref) {
			t.Fatal("#19446: Mode 1 pool with zero IPv4 addresses must not report enforced")
		}
	})

	t.Run("mode-2 NAT64 pool with subnet external address", func(t *testing.T) {
		p := &NATPool{
			Name:      "p64",
			Addresses: []string{"203.0.113.0/28"},
			Deterministic: &DeterministicNATConfig{
				BlockSize:   512,
				HostAddress: "2001:db8::/64",
			},
		}
		if DeterministicPoolEnforcedWithRef(p, v6Ref) {
			t.Fatal("#19446: Mode 2 NAT64 pool with non-/32 external subnet skips rule and must not report enforced")
		}
	})

	t.Run("mode-2 NAT64 capacity overflow past uint32", func(t *testing.T) {
		addrs := make([]string, 66577)
		for i := range addrs {
			addrs[i] = fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		}
		p := &NATPool{
			Name:      "p64",
			Addresses: addrs,
			Deterministic: &DeterministicNATConfig{
				BlockSize:   1,
				HostAddress: "2001:db8::/32",
			},
		}
		if DeterministicPoolEnforcedWithRef(p, v6Ref) {
			t.Fatal("#19446: Mode 2 capacity > uint32 downgrades to round-robin and must not report enforced")
		}
	})
}

// FAIL-ON-REVERT: natPoolAlarmInapplicableWarnings must NOT emit the
// deterministic per-block advisory for a NAT64-only IPv4-host deterministic
// pool (which actually runs round-robin PAT and contradicts #4559).
func TestNATPoolAlarmInapplicableAgreesWithDeterministicEnforced19446(t *testing.T) {
	lines := append(ipv4DetPoolNAT64OnlyLines19446(),
		"set security nat source pool-utilization-alarm raise-threshold 85",
	)
	cfg, err := CompileConfigLenient(buildTree(t, lines))
	if err != nil {
		t.Fatalf("lenient load: %v", err)
	}
	if !deterministicAdvisoryPresent(cfg) {
		t.Fatalf("precondition: #4559 advisory must fire for NAT64-only IPv4 det pool; warnings: %v", cfg.Warnings)
	}
	if alarmWarns := natPoolAlarmInapplicableWarnings(cfg); len(alarmWarns) != 0 {
		t.Fatalf("#19446: NAT64-only IPv4 deterministic pool runs round-robin PAT and must not emit deterministic pool-utilization-alarm inapplicable warning; got: %v", alarmWarns)
	}
}

// CONTROLS: valid SNAT-referenced IPv4-host deterministic pool and valid
// NAT64-referenced IPv6-host deterministic pool both commit clean, emit no
// #4559 advisory, and report DeterministicPoolEnforced == true.
func TestDeterministicIPv4AndNAPT64PositiveControls19446(t *testing.T) {
	cfgV4, err := CompileConfig(buildTree(t, ipv4DetPoolSNATOnlyLines19446()))
	if err != nil {
		t.Fatalf("#19446 control: SNAT-referenced IPv4 deterministic pool must commit clean; got: %v", err)
	}
	if deterministicAdvisoryPresent(cfgV4) {
		t.Fatalf("#19446 control: SNAT-referenced IPv4 deterministic pool must not emit #4559 advisory; warnings: %v", cfgV4.Warnings)
	}
	if !DeterministicPoolEnforced(cfgV4, "CGNAT-V4", cfgV4.Security.NAT.SourcePools["CGNAT-V4"]) {
		t.Fatal("#19446 control: DeterministicPoolEnforced must be true for SNAT-referenced IPv4 deterministic pool")
	}

	cfgV6, err := CompileConfig(buildTree(t, napt64DeterministicLines("2001:db8::/64", true)))
	if err != nil {
		t.Fatalf("#19446 control: NAT64-referenced IPv6 deterministic pool must commit clean; got: %v", err)
	}
	if deterministicAdvisoryPresent(cfgV6) {
		t.Fatalf("#19446 control: NAT64-referenced IPv6 deterministic pool must not emit #4559 advisory; warnings: %v", cfgV6.Warnings)
	}
	if !DeterministicPoolEnforced(cfgV6, "CGNAT-POOL", cfgV6.Security.NAT.SourcePools["CGNAT-POOL"]) {
		t.Fatal("#19446 control: DeterministicPoolEnforced must be true for NAT64-referenced IPv6 deterministic pool")
	}
}
