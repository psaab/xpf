package config

import (
	"strings"
	"testing"
)

func TestFirewallPacketLengthCompileAndValidate19585(t *testing.T) {
	t.Run("valid-inet-inet6-single-and-ranges", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set firewall family inet filter f4 term t1 from packet-length 64",
			"set firewall family inet filter f4 term t1 from packet-length 512-1500",
			"set firewall family inet filter f4 term t1 then discard",
			"set firewall family inet6 filter f6 term t1 from packet-length 40-127",
			"set firewall family inet6 filter f6 term t1 then discard",
		)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig failed: %v", err)
		}
		t4 := cfg.Firewall.FiltersInet["f4"].Terms[0]
		if len(t4.PacketLengths) != 2 || t4.PacketLengths[0] != "64" || t4.PacketLengths[1] != "512-1500" {
			t.Fatalf("inet PacketLengths = %v, want [64 512-1500]", t4.PacketLengths)
		}
		t6 := cfg.Firewall.FiltersInet6["f6"].Terms[0]
		if len(t6.PacketLengths) != 1 || t6.PacketLengths[0] != "40-127" {
			t.Fatalf("inet6 PacketLengths = %v, want [40-127]", t6.PacketLengths)
		}
	})

	t.Run("hierarchical-bracket-list", func(t *testing.T) {
		src := `firewall {
			family inet {
				filter f4 {
					term t1 {
						from {
							packet-length [ 0-63 512 1400-1500 ];
						}
						then discard;
					}
				}
			}
		}`
		p := NewParser(src)
		tree, errs := p.Parse()
		if len(errs) > 0 {
			t.Fatalf("Parse failed: %v", errs)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig failed: %v", err)
		}
		got := cfg.Firewall.FiltersInet["f4"].Terms[0].PacketLengths
		want := []string{"0-63", "512", "1400-1500"}
		if len(got) != len(want) {
			t.Fatalf("PacketLengths = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("PacketLengths[%d] = %q, want %q", i, got[i], want[i])
			}
		}
	})

	for _, bad := range []string{"abc", "70000", "200-100", "+64", "-10", "64-"} {
		t.Run("invalid-"+bad, func(t *testing.T) {
			tree := parseSetCommands(t,
				"set firewall family inet filter f4 term t1 from packet-length "+bad,
				"set firewall family inet filter f4 term t1 then discard",
			)
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("invalid packet-length %q must be rejected at strict commit", bad)
			}
			// Lenient load preserves token on UnknownPacketLengths for fail-closed wire marker
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient must not hard-fail: %v", err)
			}
			if len(cfg.Firewall.FiltersInet["f4"].Terms[0].UnknownPacketLengths) == 0 {
				t.Fatalf("invalid packet-length %q not recorded in UnknownPacketLengths", bad)
			}
		})
	}
	t.Run("packet-length-only-term-is-not-catch-all", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set firewall family inet filter pktlen-only term t1 from packet-length 64-128",
			"set firewall family inet filter pktlen-only term t1 then accept",
		)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig failed: %v", err)
		}
		f := cfg.Firewall.FiltersInet["pktlen-only"]
		if FirewallFilterHasCatchAll(f) {
			t.Fatal("packet-length-only term MUST NOT be classified as a catch-all (would suppress #18728 implicit-discard)")
		}
		// Verify cloneFirewallFilter16001 deep-copies PacketLengths & UnknownPacketLengths
		f.Terms[0].UnknownPacketLengths = []string{"bad"}
		cloned := cloneFirewallFilter16001(f)
		cloned.Terms[0].PacketLengths[0] = "999"
		cloned.Terms[0].UnknownPacketLengths[0] = "mutated"
		if f.Terms[0].PacketLengths[0] != "64-128" || f.Terms[0].UnknownPacketLengths[0] != "bad" {
			t.Fatal("cloneFirewallFilter16001 aliased PacketLengths / UnknownPacketLengths slice")
		}
	})
}

func TestFirewallPpsPolicerCompileAndValidate19585(t *testing.T) {
	t.Run("valid-pps-discard-and-dscp", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set firewall policer syn-pps if-exceeding pps-limit 10k",
			"set firewall policer syn-pps if-exceeding burst-packets 500",
			"set firewall policer syn-pps then discard",
			"set firewall policer remark-pps if-exceeding pps-limit 5000",
			"set firewall policer remark-pps if-exceeding burst-packets 100",
			"set firewall policer remark-pps then dscp af11",
		)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig failed: %v", err)
		}
		p1 := cfg.Firewall.Policers["syn-pps"]
		if p1.PpsLimit != 10_000 || p1.BurstPackets != 500 || p1.BandwidthLimit != 0 || p1.BurstSizeLimit != 0 || p1.ThenAction != "discard" {
			t.Fatalf("syn-pps = %+v", p1)
		}
		p2 := cfg.Firewall.Policers["remark-pps"]
		if p2.PpsLimit != 5_000 || p2.BurstPackets != 100 || p2.ThenAction != "dscp af11" {
			t.Fatalf("remark-pps = %+v", p2)
		}
		// dscp remark IS enforced, so no inert-marking warning should be emitted for remark-pps
		for _, w := range ValidateConfig(cfg) {
			if strings.Contains(w, `"remark-pps"`) {
				t.Errorf("unexpected inert-marking warning for dscp remark policer: %s", w)
			}
		}
	})

	t.Run("reject-missing-burst-packets", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set firewall policer bad if-exceeding pps-limit 1000",
			"set firewall policer bad then discard",
		)
		if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "burst-packets") {
			t.Fatalf("expected missing burst-packets error, got %v", err)
		}
	})

	t.Run("reject-missing-pps-limit", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set firewall policer bad if-exceeding burst-packets 100",
			"set firewall policer bad then discard",
		)
		if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "pps-limit") {
			t.Fatalf("expected missing pps-limit error, got %v", err)
		}
	})

	t.Run("reject-mixed-byte-and-pps-limits", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set firewall policer mixed if-exceeding bandwidth-limit 1m",
			"set firewall policer mixed if-exceeding burst-size-limit 15k",
			"set firewall policer mixed if-exceeding pps-limit 1000",
			"set firewall policer mixed if-exceeding burst-packets 100",
			"set firewall policer mixed then discard",
		)
		if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "cannot mix") {
			t.Fatalf("expected mixed byte+pps mode error, got %v", err)
		}
	})

	t.Run("reject-conflicting-discard-and-dscp", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set firewall policer conflict if-exceeding pps-limit 1000",
			"set firewall policer conflict if-exceeding burst-packets 100",
			"set firewall policer conflict then discard",
			"set firewall policer conflict then dscp af11",
		)
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("expected conflict error when both discard and dscp are configured")
		}
	})

	for _, badDSCP := range []string{"bogus", "64", "-1", "af99"} {
		t.Run("reject-invalid-then-dscp-"+badDSCP, func(t *testing.T) {
			tree := parseSetCommands(t,
				"set firewall policer bad-dscp if-exceeding pps-limit 1000",
				"set firewall policer bad-dscp if-exceeding burst-packets 100",
				"set firewall policer bad-dscp then dscp "+badDSCP,
			)
			if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "then dscp") {
				t.Fatalf("expected invalid then dscp error for %q, got %v", badDSCP, err)
			}
			// Lenient load must NOT suppress the inert-marking warning for unresolvable DSCP
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient must not hard-fail: %v", err)
			}
			warned := false
			for _, w := range ValidateConfig(cfg) {
				if strings.Contains(w, `"bad-dscp"`) {
					warned = true
					break
				}
			}
			if !warned {
				t.Fatalf("expected inert-marking warning for unresolvable policer then dscp %q on lenient path", badDSCP)
			}
		})
	}

	t.Run("pps-validator-error-wording-not-byte-size", func(t *testing.T) {
		if err := ValidatePolicerPpsLimit("abc"); err == nil || strings.Contains(err.Error(), "byte-size") {
			t.Fatalf("ValidatePolicerPpsLimit error = %v (must reject and not mention byte-size)", err)
		}
		if err := ValidatePolicerBurstPackets("abc"); err == nil || strings.Contains(err.Error(), "byte-size") {
			t.Fatalf("ValidatePolicerBurstPackets error = %v (must reject and not mention byte-size)", err)
		}
	})
}
