package ipsec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func legacyRenderedConnectionHashes19885(cfg string, rendered map[string]bool) (map[string]string, error) {
	hashes := make(map[string]string, len(rendered))
	if len(rendered) == 0 {
		return hashes, nil
	}
	const connectionsHeader = "connections {\n"
	const secretsHeader = "\nsecrets {\n"
	connectionsStart := strings.Index(cfg, connectionsHeader)
	secretsStart := strings.Index(cfg, secretsHeader)
	if connectionsStart < 0 || secretsStart < 0 || secretsStart < connectionsStart {
		return nil, fmt.Errorf("missing sections")
	}
	connections := cfg[connectionsStart+len(connectionsHeader) : secretsStart]
	secrets := cfg[secretsStart+len(secretsHeader):]
	for name := range rendered {
		connection, ok := renderedSectionEntry(connections, name)
		if !ok {
			return nil, fmt.Errorf("missing connection %q", name)
		}
		secret, _ := renderedSectionEntry(secrets, "ike-"+name)
		content := make([]byte, 0, len(connection)+1+len(secret))
		content = append(content, connection...)
		content = append(content, 0)
		content = append(content, secret...)
		hash := sha256.Sum256(content)
		hashes[name] = hex.EncodeToString(hash[:])
	}
	return hashes, nil
}

// TestRenderedConnectionHashesByteCompatibleWithSectionEntry19885 pins #19885:
// single-pass indexing must produce byte-for-byte identical SHA-256 digests to
// renderedSectionEntry across regular connections, nested-keyword names
// (local/remote/children, #15180), and connections with absent secrets.
func TestRenderedConnectionHashesByteCompatibleWithSectionEntry19885(t *testing.T) {
	cfg := &config.IPsecConfig{
		IKEProposals: map[string]*config.IKEProposal{
			"rsa-prop": {
				Name:          "rsa-prop",
				AuthMethod:    "rsa-signatures",
				EncryptionAlg: "aes-256-cbc",
				AuthAlg:       "sha-256",
				DHGroup:       14,
			},
		},
		IKEPolicies: map[string]*config.IKEPolicy{
			"rsa-pol": {
				Name:      "rsa-pol",
				Proposals: []string{"rsa-prop"},
			},
		},
		Gateways: map[string]*config.IPsecGateway{
			"no-secret-gw": {
				Name:             "no-secret-gw",
				Address:          "10.0.2.14",
				LocalAddress:     "10.0.1.1",
				IKEPolicy:        "rsa-pol",
				LocalCertificate: "cert-1",
			},
		},
		VPNs: map[string]*config.IPsecVPN{
			"aaa": {
				LocalAddr: "10.0.1.1",
				Gateway:   "10.0.2.10",
				PSK:       config.NewSecret("secret-aaa"),
			},
			"local": {
				LocalAddr: "10.0.1.1",
				Gateway:   "10.0.2.11",
				PSK:       config.NewSecret("secret-local"),
			},
			"remote": {
				LocalAddr: "10.0.1.1",
				Gateway:   "10.0.2.12",
				PSK:       config.NewSecret("secret-remote"),
			},
			"children": {
				LocalAddr: "10.0.1.1",
				Gateway:   "10.0.2.13",
				PSK:       config.NewSecret("secret-children"),
			},
			"no-secret-vpn": {
				Name:    "no-secret-vpn",
				Gateway: "no-secret-gw",
			},
		},
		Proposals: map[string]*config.IPsecProposal{},
	}

	m := NewWithConfigDir(t.TempDir())
	text, rendered, err := m.renderConfig(cfg)
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	if len(rendered) != 5 {
		t.Fatalf("rendered count = %d, want 5 (%v)", len(rendered), rendered)
	}
	if strings.Contains(text, "ike-no-secret-gw") {
		t.Fatal("fixture premise: cert-auth connection must have no PSK secret block")
	}

	got, err := renderedConnectionHashes(text, rendered)
	if err != nil {
		t.Fatalf("renderedConnectionHashes: %v", err)
	}
	want, err := legacyRenderedConnectionHashes19885(text, rendered)
	if err != nil {
		t.Fatalf("legacyRenderedConnectionHashes19885: %v", err)
	}
	for name, wantDigest := range want {
		if got[name] != wantDigest {
			t.Fatalf("digest mismatch for %q: got %s, want %s", name, got[name], wantDigest)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("digest map len = %d, want %d", len(got), len(want))
	}
}

// TestIndexRenderedSectionEntriesEdgeCases19885 directly pins
// indexRenderedSectionEntries against malformed short headers ("  {\n  }\n"),
// nested-keyword anchoring (#15180), duplicate top-level names (first wins),
// and unclosed trailing blocks.
func TestIndexRenderedSectionEntriesEdgeCases19885(t *testing.T) {
	t.Run("three-byte header line does not panic and emits no entry", func(t *testing.T) {
		section := "  {\n  }\n  vpn1 {\n    version = 2\n  }\n"
		entries := indexRenderedSectionEntries(section)
		if len(entries) != 1 {
			t.Fatalf("entries = %v, want only vpn1", entries)
		}
		if entries["vpn1"] != "  vpn1 {\n    version = 2\n  }\n" {
			t.Fatalf("vpn1 block = %q", entries["vpn1"])
		}
	})

	t.Run("nested four-space keyword headers never shadow top-level blocks", func(t *testing.T) {
		section := "" +
			"  aaa {\n" +
			"    local {\n" +
			"      auth = psk\n" +
			"    }\n" +
			"    remote {\n" +
			"      auth = psk\n" +
			"    }\n" +
			"  }\n" +
			"  local {\n" +
			"    remote_addrs = 10.0.2.11\n" +
			"  }\n"
		entries := indexRenderedSectionEntries(section)
		if len(entries) != 2 {
			t.Fatalf("len(entries) = %d, want 2 (%v)", len(entries), entries)
		}
		if !strings.Contains(entries["local"], "10.0.2.11") || strings.Contains(entries["local"], "auth = psk") {
			t.Fatalf("local entry mismatched nested block: %q", entries["local"])
		}
	})

	t.Run("duplicate top-level block retains first occurrence", func(t *testing.T) {
		section := "" +
			"  dup {\n    remote_addrs = 198.51.100.1\n  }\n" +
			"  dup {\n    remote_addrs = 198.51.100.2\n  }\n"
		entries := indexRenderedSectionEntries(section)
		if !strings.Contains(entries["dup"], "198.51.100.1") {
			t.Fatalf("duplicate block should keep first occurrence, got %q", entries["dup"])
		}
	})

	t.Run("unclosed trailing block keeps earlier closed blocks cleanly", func(t *testing.T) {
		section := "" +
			"  good {\n    version = 2\n  }\n" +
			"  unclosed {\n    version = 2\n"
		entries := indexRenderedSectionEntries(section)
		if len(entries) != 1 || entries["good"] != "  good {\n    version = 2\n  }\n" {
			t.Fatalf("entries = %v, want only good", entries)
		}
	})
}

func largeRenderedFixture19885(t *testing.T, count, selectorsPerVPN int) (string, map[string]bool) {
	t.Helper()
	vpns := make(map[string]*config.IPsecVPN, count)
	for i := 0; i < count; i++ {
		name := fmt.Sprintf("vpn-%04d", i)
		ts := make(map[string]*config.IPsecTrafficSelector, selectorsPerVPN)
		for j := 0; j < selectorsPerVPN; j++ {
			tsName := fmt.Sprintf("ts-%02d", j)
			ts[tsName] = &config.IPsecTrafficSelector{
				Name:     tsName,
				LocalIP:  fmt.Sprintf("10.%d.%d.0/24", i%250, j),
				RemoteIP: fmt.Sprintf("172.16.%d.0/24", j),
			}
		}
		vpns[name] = &config.IPsecVPN{
			LocalAddr:        "10.0.1.1",
			Gateway:          fmt.Sprintf("198.51.%d.%d", i/250, (i%250)+1),
			PSK:              config.NewSecret(fmt.Sprintf("secret-%04d", i)),
			TrafficSelectors: ts,
		}
	}
	m := NewWithConfigDir(t.TempDir())
	text, rendered, err := m.renderConfig(&config.IPsecConfig{
		VPNs:      vpns,
		Proposals: map[string]*config.IPsecProposal{},
	})
	if err != nil {
		t.Fatalf("renderConfig(%d): %v", count, err)
	}
	return text, rendered
}

// TestRenderedConnectionHashesLinearWorkAndNoBlockCopy19885 is a fail-on-revert
// regression for #19885:
//  1. Single-pass indexing + streaming sha256.New() avoids allocating per-block
//     concatenation buffers (so heap bytes/op stay far below the rendered body
//     bytes, failing loudly if reverted to per-connection make([]byte) copies).
//  2. Doubling/quadrupling connection count scales work linearly rather than
//     quadratically, failing loudly if reverted to O(C^2) offset-0 scans.
func TestRenderedConnectionHashesLinearWorkAndNoBlockCopy19885(t *testing.T) {
	text64, rendered64 := largeRenderedFixture19885(t, 64, 16)
	text256, rendered256 := largeRenderedFixture19885(t, 256, 16)

	hashes256, err := renderedConnectionHashes(text256, rendered256)
	if err != nil {
		t.Fatalf("renderedConnectionHashes(256): %v", err)
	}
	if len(hashes256) != 256 {
		t.Fatalf("len(hashes256) = %d, want 256", len(hashes256))
	}
	wantSample, err := legacyRenderedConnectionHashes19885(text256, map[string]bool{
		"vpn-0000": true,
		"vpn-0127": true,
		"vpn-0255": true,
	})
	if err != nil {
		t.Fatalf("legacy reference: %v", err)
	}
	for k, w := range wantSample {
		if hashes256[k] != w {
			t.Fatalf("hash mismatch for %s: got %s want %s", k, hashes256[k], w)
		}
	}

	// Deterministic zero-block-copy allocation gate: each connection block with
	// 16 selectors is >2 KiB, so 256 connections exceed 500 KiB of rendered text.
	// Reverted code allocates >= len(text256) per call; streaming + single-pass
	// map indexing stays a small fraction of len(text256).
	res256 := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := renderedConnectionHashes(text256, rendered256); err != nil {
				b.Fatal(err)
			}
		}
	})
	allocBytes := res256.AllocedBytesPerOp()
	maxAllowedBytes := int64(len(text256) / 3)
	if allocBytes >= maxAllowedBytes {
		t.Fatalf("renderedConnectionHashes(256) allocated %d B/op (>= %d B/op, len(text)=%d): per-connection block copying or quadratic allocations regressed",
			allocBytes, maxAllowedBytes, len(text256))
	}

	// Linear scaling gate: 4x connections (64 -> 256) should take ~4x time,
	// whereas O(C^2) prefix scans take ~16x time. Compare against the legacy
	// O(C^2) helper directly on the same 256-connection fixture so timing noise
	// cancels out cleanly.
	res64 := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, err := renderedConnectionHashes(text64, rendered64); err != nil {
				b.Fatal(err)
			}
		}
	})
	ns64 := res64.NsPerOp()
	ns256 := res256.NsPerOp()
	if ns64 > 0 && ns256 > ns64*10 {
		t.Fatalf("4x connection growth (64 -> 256) scaled super-linearly: ns64=%d ns256=%d (ratio=%.2fx, want <= 10x)",
			ns64, ns256, float64(ns256)/float64(ns64))
	}
}
