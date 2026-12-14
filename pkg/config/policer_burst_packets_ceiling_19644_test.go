package config

import (
	"math"
	"strings"
	"testing"
)

// #19644: packet policer burst-packets ceiling (u32::MAX = 4294967295).
// ThreeColorPolicerHot packs two u32 buckets into one cache-line-isolated
// AtomicU64 (TOKEN_BYTE_CAP = u32::MAX). Rejecting bursts above u32::MAX at
// both schema and strict compile prevents silently shrinking an accepted
// configuration such as `burst-packets 5g` by 705,032,705 packets.
func TestPolicerBurstPacketsCeiling19644(t *testing.T) {
	t.Run("accepts-u32-max", func(t *testing.T) {
		for _, val := range []string{"4294967295", "4g"} {
			if err := ValidatePolicerBurstPackets(val); err != nil {
				t.Fatalf("ValidatePolicerBurstPackets(%q) unexpected error: %v", val, err)
			}
		}
		cmds := []string{
			"set firewall policer p-max if-exceeding pps-limit 1000",
			"set firewall policer p-max if-exceeding burst-packets 4294967295",
			"set firewall policer p-max then discard",
		}
		tree := parseSetCommands(t, cmds...)
		if err := SchemaValidate(tree); err != nil {
			t.Fatalf("SchemaValidate(u32::MAX) unexpected error: %v", err)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(u32::MAX) unexpected error: %v", err)
		}
		pol := cfg.Firewall.Policers["p-max"]
		if pol == nil || pol.BurstPackets != math.MaxUint32 {
			t.Fatalf("compiled BurstPackets = %v, want %d", pol, uint64(math.MaxUint32))
		}
	})

	for _, tc := range []struct {
		name string
		val  string
	}{
		{"u32-max-plus-1", "4294967296"},
		{"5g-decimal-suffix", "5g"},
	} {
		t.Run("rejects-"+tc.name, func(t *testing.T) {
			err := ValidatePolicerBurstPackets(tc.val)
			if err == nil {
				t.Fatalf("ValidatePolicerBurstPackets(%q) expected error, got nil", tc.val)
			}
			if strings.Contains(err.Error(), "byte-size") {
				t.Fatalf("ValidatePolicerBurstPackets(%q) error must not mention byte-size: %v", tc.val, err)
			}
			if !strings.Contains(err.Error(), "4294967295") {
				t.Fatalf("ValidatePolicerBurstPackets(%q) error should mention ceiling 4294967295: %v", tc.val, err)
			}

			tree := parseSetCommands(t,
				"set firewall policer p-over if-exceeding pps-limit 1000",
				"set firewall policer p-over if-exceeding burst-packets "+tc.val,
				"set firewall policer p-over then discard",
			)
			if err := SchemaValidate(tree); err == nil {
				t.Fatalf("SchemaValidate(%q) expected rejection, got nil", tc.val)
			}
			if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "4294967295") {
				t.Fatalf("CompileConfig(%q) expected ceiling error, got %v", tc.val, err)
			}

			// Lenient boot/sync path must downgrade rather than brick boot, and emit a warning.
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient(%q) must not hard-fail: %v", tc.val, err)
			}
			warned := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "4294967295") && strings.Contains(w, `"p-over"`) {
					warned = true
					break
				}
			}
			if !warned {
				t.Fatalf("CompileConfigLenient(%q) expected ceiling warning, got warnings=%v", tc.val, cfg.Warnings)
			}
		})
	}
}
