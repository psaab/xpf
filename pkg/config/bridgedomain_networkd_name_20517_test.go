package config

import (
	"strings"
	"testing"
)

func TestBridgeDomainNetworkdInvalidBytesRejectedAndQuarantined20517(t *testing.T) {
	// Percent, DEL, control bytes, and non-ASCII high bytes are rejected by
	// systemd-networkd's ifname_valid_full even when Linux dev_valid_name accepts them.
	invalidNames := []struct {
		label   string
		raw     string
		wantHex string
	}{
		{"percent", "lab%1", "0x25"},
		{"del-byte", "lab\x7f1", "0x7f"},
		{"ctrl-byte", "lab\x011", "0x01"},
		{"high-byte", "lab\xc3\xa9", "0xc3"},
	}

	for _, tc := range invalidNames {
		t.Run("validator-"+tc.label, func(t *testing.T) {
			dev, reason := bridgeDomainBridgeDeviceNameIssue(tc.raw)
			if reason == "" || !strings.Contains(reason, tc.wantHex) || !strings.Contains(reason, "#20517") {
				t.Fatalf("bridgeDomainBridgeDeviceNameIssue(%q) = (%q, %q), want %s and #20517", tc.raw, dev, reason, tc.wantHex)
			}
			if err := ValidateBridgeDomainName(tc.raw); err == nil || !strings.Contains(err.Error(), "#20517") {
				t.Fatalf("ValidateBridgeDomainName(%q) = %v, want #20517 error", tc.raw, err)
			}
		})
	}

	// Strict commit rejects unquoted `lab%1` (lexer accepts '%' in identifiers).
	tree := bridgeDomainTree16792(t, "lab%1")
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "br-lab%1") || !strings.Contains(err.Error(), "#20517") {
		t.Fatalf("strict CompileConfig(lab%%1) = %v, want br-lab%%1/#20517 error", err)
	}
	if _, err := CompileConfigForNode(tree, 0); err == nil || !strings.Contains(err.Error(), "#20517") {
		t.Fatalf("strict CompileConfigForNode(lab%%1) = %v, want #20517 error", err)
	}

	// Tolerant compile quarantines `lab%1` while keeping valid sibling `bd0`.
	mixed := bridgeDomainTree16792(t, "lab%1", "bd0")
	cfg, err := CompileConfigLenient(mixed)
	if err != nil {
		t.Fatalf("lenient compile must not brick: %v", err)
	}
	if len(cfg.BridgeDomains) != 1 || cfg.BridgeDomains[0].Name != "bd0" {
		t.Fatalf("lenient kept bridge domains = %+v, want only bd0", cfg.BridgeDomains)
	}
	if len(cfg.QuarantinedBridgeDomains) != 1 || cfg.QuarantinedBridgeDomains[0].Name != "lab%1" {
		t.Fatalf("lenient quarantined = %+v, want lab%%1", cfg.QuarantinedBridgeDomains)
	}
	foundWarn := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "br-lab%1") && strings.Contains(w, "QUARANTINED") && strings.Contains(w, "#20517") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("lenient compile missing quarantine warning for br-lab%%1; warnings=%v", cfg.Warnings)
	}

	// Controls: valid ASCII names up to 12 bytes remain accepted.
	for _, okName := range []string{"bd0", "lab-1_a.2", "abcdefghijkl"} {
		if dev, reason := bridgeDomainBridgeDeviceNameIssue(okName); reason != "" {
			t.Fatalf("valid name %q unexpectedly failed: dev=%q reason=%q", okName, dev, reason)
		}
		if err := ValidateBridgeDomainName(okName); err != nil {
			t.Fatalf("ValidateBridgeDomainName(%q) failed: %v", okName, err)
		}
	}
}
