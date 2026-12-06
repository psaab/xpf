package config

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/wgkey"
)

func wg19563HexToB64(t *testing.T, hexKey string) string {
	t.Helper()
	b64, err := wgkey.HexToBase64(hexKey)
	if err != nil {
		t.Fatalf("wgkey.HexToBase64(%q): %v", hexKey, err)
	}
	return b64
}

func wg19563B64ToHex(t *testing.T, b64Key string) string {
	t.Helper()
	raw, err := base64.StdEncoding.Strict().DecodeString(b64Key)
	if err != nil || len(raw) != wgkey.KeyLen {
		t.Fatalf("decode b64 %q: err=%v len=%d", b64Key, err, len(raw))
	}
	return hex.EncodeToString(raw)
}

// TestWireguardGeneratedBase64KeysRoundTripCommit verifies that the exact
// 44-char base64 keys emitted by `request security wireguard
// generate-private-key` (wgkey.Generate) and `show security wireguard
// public-key` (wgkey.HexToBase64) commit cleanly in both flat-set and
// hierarchical configs across private-key, peer, and preshared-key leaves,
// normalize to canonical 64-char lowercase hex for the dataplane wire, and
// survive Format/FormatSet round-trips.
func TestWireguardGeneratedBase64KeysRoundTripCommit(t *testing.T) {
	localKP, err := wgkey.Generate()
	if err != nil {
		t.Fatalf("wgkey.Generate local: %v", err)
	}
	peerKP, err := wgkey.Generate()
	if err != nil {
		t.Fatalf("wgkey.Generate peer: %v", err)
	}
	pskKP, err := wgkey.Generate()
	if err != nil {
		t.Fatalf("wgkey.Generate psk: %v", err)
	}

	wantPrivHex := wg19563B64ToHex(t, localKP.PrivateKey)
	wantPeerHex := wg19563B64ToHex(t, peerKP.PublicKey)
	wantPSKHex := wg19563B64ToHex(t, pskKP.PrivateKey)

	// Simulate `show security wireguard public-key` re-rendering hex -> base64.
	shownPeerB64 := wg19563HexToB64(t, wantPeerHex)
	if shownPeerB64 != peerKP.PublicKey {
		t.Fatalf("HexToBase64 round-trip mismatch: got %q want %q", shownPeerB64, peerKP.PublicKey)
	}

	// Quote keys that happen to begin with "//" (Junos line comment introducer).
	quoteIfComment := func(s string) string {
		if strings.HasPrefix(s, "//") {
			return `"` + s + `"`
		}
		return s
	}

	flatCmds := []string{
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key " + quoteIfComment(localKP.PrivateKey),
		"set interfaces wg0 tunnel wireguard peer " + quoteIfComment(shownPeerB64) + " allowed-ips 10.78.0.0/24",
		"set interfaces wg0 tunnel wireguard peer " + quoteIfComment(shownPeerB64) + " endpoint 198.51.100.10:51820",
		"set interfaces wg0 tunnel wireguard peer " + quoteIfComment(shownPeerB64) + " preshared-key " + quoteIfComment(pskKP.PrivateKey),
	}

	checkCompiled := func(t *testing.T, cfg *Config) {
		t.Helper()
		tc := wgTunnel(t, cfg, "wg0")
		if got := tc.WgLocalPrivkeyHex.Reveal(); got != wantPrivHex {
			t.Fatalf("WgLocalPrivkeyHex = %q, want %q", got, wantPrivHex)
		}
		if len(tc.WgPeers) != 1 {
			t.Fatalf("WgPeers = %d, want 1", len(tc.WgPeers))
		}
		p := tc.WgPeers[0]
		if p.PublicKeyHex != wantPeerHex {
			t.Fatalf("PublicKeyHex = %q, want %q", p.PublicKeyHex, wantPeerHex)
		}
		if got := p.PresharedKeyHex.Reveal(); got != wantPSKHex {
			t.Fatalf("PresharedKeyHex = %q, want %q", got, wantPSKHex)
		}
		if roundTrip := wg19563HexToB64(t, p.PublicKeyHex); roundTrip != peerKP.PublicKey {
			t.Fatalf("peer pubkey hex->base64 round-trip = %q, want %q", roundTrip, peerKP.PublicKey)
		}
	}

	t.Run("flat-set", func(t *testing.T) {
		tree := parseSetCommands(t, flatCmds...)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(flat-set base64) failed: %v", err)
		}
		checkCompiled(t, cfg)

		// Hierarchical Format() round-trip must re-parse and compile identically.
		hierTree, perrs := NewParser(tree.Format()).Parse()
		if len(perrs) > 0 {
			t.Fatalf("re-parse Format(): %v", perrs)
		}
		cfg2, err := CompileConfig(hierTree)
		if err != nil {
			t.Fatalf("CompileConfig(re-parsed Format()) failed: %v", err)
		}
		checkCompiled(t, cfg2)
	})

	t.Run("hierarchical", func(t *testing.T) {
		src := `interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + quoteIfComment(localKP.PrivateKey) + `;
                peer ` + quoteIfComment(shownPeerB64) + ` {
                    allowed-ips 10.78.0.0/24;
                    endpoint 198.51.100.10:51820;
                    preshared-key ` + quoteIfComment(pskKP.PrivateKey) + `;
                }
            }
        }
    }
}`
		tree, perrs := NewParser(src).Parse()
		if len(perrs) > 0 {
			t.Fatalf("Parse hierarchical: %v", perrs)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(hierarchical base64) failed: %v", err)
		}
		checkCompiled(t, cfg)
	})
}

// TestWireguardBase64KeyWithSpecialCharsAndLeadingSlashes verifies base64 keys
// containing '+', '/', '=', and keys starting with "//" (quoted in source,
// auto-quoted by bareKeySafe on Format/FormatSet) round-trip cleanly.
func TestWireguardBase64KeyWithSpecialCharsAndLeadingSlashes(t *testing.T) {
	// Key starting with 0xff, 0xf0 -> base64 starts with "//" and contains '+', '/', '='.
	slashPeerHex := "fff0fbefbe123456789abcdef0123456789abcdef0123456789abcdef0123456"
	slashPeerB64 := wg19563HexToB64(t, slashPeerHex)
	if !strings.HasPrefix(slashPeerB64, "//") {
		t.Fatalf("fixture must start with //, got %q", slashPeerB64)
	}
	// Key containing '+', '/', and '=' in the interior (safe unquoted).
	plusSlashPrivHex := "fbef3f7c123456789abcdef0123456789abcdef0123456789abcdef012345678"
	plusSlashPrivB64 := wg19563HexToB64(t, plusSlashPrivHex)
	if !strings.Contains(plusSlashPrivB64, "+") || !strings.Contains(plusSlashPrivB64, "/") || !strings.HasSuffix(plusSlashPrivB64, "=") {
		t.Fatalf("fixture must contain +, /, and =, got %q", plusSlashPrivB64)
	}
	slashPSKHex := "fff8ab3456789abcdef0123456789abcdef0123456789abcdef0123456789abc"
	slashPSKB64 := wg19563HexToB64(t, slashPSKHex)
	if !strings.HasPrefix(slashPSKB64, "//") {
		t.Fatalf("PSK fixture must start with //, got %q", slashPSKB64)
	}

	tree := parseSetCommands(t,
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key "+plusSlashPrivB64,
		`set interfaces wg0 tunnel wireguard peer "`+slashPeerB64+`" allowed-ips 10.78.0.0/24`,
		`set interfaces wg0 tunnel wireguard peer "`+slashPeerB64+`" preshared-key "`+slashPSKB64+`"`,
	)
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	tc := wgTunnel(t, cfg, "wg0")
	if tc.WgLocalPrivkeyHex.Reveal() != plusSlashPrivHex {
		t.Fatalf("private key = %q, want %q", tc.WgLocalPrivkeyHex.Reveal(), plusSlashPrivHex)
	}
	if len(tc.WgPeers) != 1 || tc.WgPeers[0].PublicKeyHex != slashPeerHex {
		t.Fatalf("peer = %+v, want pubkey %q", tc.WgPeers, slashPeerHex)
	}
	if tc.WgPeers[0].PresharedKeyHex.Reveal() != slashPSKHex {
		t.Fatalf("psk = %q, want %q", tc.WgPeers[0].PresharedKeyHex.Reveal(), slashPSKHex)
	}

	// Format() and FormatSet() must re-quote the "//"-prefixed keys so replay parses cleanly.
	formatted := tree.Format()
	if !strings.Contains(formatted, `"`+slashPeerB64+`"`) {
		t.Fatalf("Format() must quote //-prefixed peer key:\n%s", formatted)
	}
	reParsed, perrs := NewParser(formatted).Parse()
	if len(perrs) > 0 {
		t.Fatalf("re-parse Format() failed: %v\n%s", perrs, formatted)
	}
	if _, err := CompileConfig(reParsed); err != nil {
		t.Fatalf("CompileConfig(re-parsed) failed: %v", err)
	}
	setLines := strings.Split(strings.TrimSpace(tree.FormatSet()), "\n")
	if _, err := compileSet(t, setLines); err != nil {
		t.Fatalf("compileSet(FormatSet()) failed: %v\n%s", err, tree.FormatSet())
	}
}

// TestWireguardBase64AndHexCrossEncodingParity verifies mixed hex/base64
// configs, cross-encoding duplicate-peer rejection, cross-encoding unit
// identity-override equivalence, and apply-groups peer merging (both hex+base64
// alias merge and case-sensitive distinct base64 peers).
func TestWireguardBase64AndHexCrossEncodingParity(t *testing.T) {
	privHex := "9228c745ba1a1715ff6a7e7f078b4273e5729c3ac050d221da04752d93f58fc2"
	privB64 := wg19563HexToB64(t, privHex)
	otherPrivHex := "5a9303297e0c6babb14de8cfcc2a84491da7f760ec8bd9729494f71d17829980"
	otherPrivB64 := wg19563HexToB64(t, otherPrivHex)
	peerAHex := "2077fd1510f948a6bb4fac19bd890db6d14f2d73d67f07e8400a59e880a6f8db"
	peerAB64 := wg19563HexToB64(t, peerAHex)
	peerBHex := "258ca6d9d6515c4e5b2166b183d9cd1efacfb2ee6d1337cf525843c940b022ff"
	peerBB64 := wg19563HexToB64(t, peerBHex)
	pskHex := "d802c9a5b4653cb228ee5ab85724f67762b7d17a810ec09a61bc4520bb2d7973"
	pskB64 := wg19563HexToB64(t, pskHex)

	t.Run("mixed hex and base64 leaves commit clean", func(t *testing.T) {
		cfg, err := compileSet(t, []string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key " + privHex,
			"set interfaces wg0 tunnel wireguard peer " + peerAB64 + " allowed-ips 10.1.0.0/24",
			"set interfaces wg0 tunnel wireguard peer " + peerAB64 + " preshared-key " + pskB64,
			"set interfaces wg0 tunnel wireguard peer " + peerBHex + " allowed-ips 10.2.0.0/24",
			"set interfaces wg0 tunnel wireguard peer " + peerBHex + " preshared-key " + pskHex,
		})
		if err != nil {
			t.Fatalf("mixed hex/base64 config must commit: %v", err)
		}
		tc := wgTunnel(t, cfg, "wg0")
		if len(tc.WgPeers) != 2 {
			t.Fatalf("WgPeers = %d, want 2", len(tc.WgPeers))
		}
		if tc.WgPeers[0].PublicKeyHex != peerAHex || tc.WgPeers[1].PublicKeyHex != peerBHex {
			t.Fatalf("normalized peers = %+v, want %s and %s", tc.WgPeers, peerAHex, peerBHex)
		}
	})

	t.Run("duplicate peer across hex and base64 rejected", func(t *testing.T) {
		_, err := compileSet(t, []string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key " + privB64,
			"set interfaces wg0 tunnel wireguard peer " + peerAHex + " allowed-ips 10.1.0.0/24",
			"set interfaces wg0 tunnel wireguard peer " + peerAB64 + " allowed-ips 10.2.0.0/24",
		})
		if err == nil || !strings.Contains(err.Error(), "duplicate peer public key") {
			t.Fatalf("duplicate peer across hex and base64 must be rejected, got: %v", err)
		}
	})

	t.Run("unit restating same private-key in base64 accepted; different base64 rejected", func(t *testing.T) {
		if _, err := compileSet(t, []string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key " + privHex,
			"set interfaces wg0 tunnel wireguard peer " + peerAHex + " allowed-ips 10.1.0.0/24",
			"set interfaces wg0 unit 1 tunnel wireguard private-key " + privB64,
			"set interfaces wg0 unit 1 tunnel wireguard peer " + peerBB64 + " allowed-ips 10.2.0.0/24",
		}); err != nil {
			t.Fatalf("same private-key restated in base64 must not fail identity override: %v", err)
		}

		_, err := compileSet(t, []string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key " + privHex,
			"set interfaces wg0 tunnel wireguard peer " + peerAHex + " allowed-ips 10.1.0.0/24",
			"set interfaces wg0 unit 1 tunnel wireguard private-key " + otherPrivB64,
			"set interfaces wg0 unit 1 tunnel wireguard peer " + peerBB64 + " allowed-ips 10.2.0.0/24",
		})
		if err == nil || !strings.Contains(err.Error(), "private-key") {
			t.Fatalf("different base64 private-key on unit must fail identity override, got: %v", err)
		}
		if strings.Contains(err.Error(), otherPrivB64) || strings.Contains(err.Error(), otherPrivHex) {
			t.Fatalf("error leaked private key material: %v", err)
		}
	})

	t.Run("apply-groups merges hex and base64 alias of same peer", func(t *testing.T) {
		src := `groups {
    G {
        interfaces {
            wg0 {
                tunnel {
                    wireguard {
                        peer ` + peerAHex + ` {
                            endpoint 198.51.100.10:51820;
                        }
                    }
                }
            }
        }
    }
}
apply-groups G;
interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + privB64 + `;
                peer ` + peerAB64 + ` {
                    allowed-ips 10.1.0.0/24;
                }
            }
        }
    }
}`
		tree := parseHierText(t, src)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("apply-groups hex+base64 alias must merge cleanly: %v", err)
		}
		tc := wgTunnel(t, cfg, "wg0")
		if len(tc.WgPeers) != 1 || tc.WgPeers[0].PublicKeyHex != peerAHex {
			t.Fatalf("merged peers = %+v, want 1 peer %s", tc.WgPeers, peerAHex)
		}
		if tc.WgPeers[0].Endpoint != "198.51.100.10:51820" {
			t.Fatalf("merged peer endpoint = %q, want inherited endpoint", tc.WgPeers[0].Endpoint)
		}
	})

	t.Run("apply-groups keeps distinct case-variant base64 peers separate", func(t *testing.T) {
		// Construct two DIFFERENT 32-byte keys whose canonical base64 differs
		// ONLY in ASCII case of the first letter ('B' = 1 vs 'b' = 27), so
		// strings.ToLower(k1) == strings.ToLower(k2).
		k1Hex := "04d9dab116416940a490d8bab5d0dd921094f0a278dee3db867df8fbd2db6e16"
		k2Hex := "6cd9dab116416940a490d8bab5d0dd921094f0a278dee3db867df8fbd2db6e16"
		k1B64 := wg19563HexToB64(t, k1Hex)
		k2B64 := wg19563HexToB64(t, k2Hex)
		if k1B64 == k2B64 || !strings.EqualFold(k1B64, k2B64) {
			t.Fatalf("fixture invariant broken: k1=%q k2=%q must differ only in ASCII case", k1B64, k2B64)
		}

		src := `groups {
    G {
        interfaces {
            wg0 {
                tunnel {
                    wireguard {
                        peer ` + k1B64 + ` {
                            allowed-ips 10.10.0.0/24;
                        }
                    }
                }
            }
        }
    }
}
apply-groups G;
interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + privB64 + `;
                peer ` + k2B64 + ` {
                    allowed-ips 10.20.0.0/24;
                }
            }
        }
    }
}`
		tree := parseHierText(t, src)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("distinct case-variant base64 peers must both compile: %v", err)
		}
		tc := wgTunnel(t, cfg, "wg0")
		if len(tc.WgPeers) != 2 {
			t.Fatalf("WgPeers = %+v (len %d), want 2 distinct peers (base64 is case-sensitive)", tc.WgPeers, len(tc.WgPeers))
		}
		seen := map[string]bool{}
		for _, p := range tc.WgPeers {
			seen[p.PublicKeyHex] = true
		}
		if !seen[k1Hex] || !seen[k2Hex] {
			t.Fatalf("expected both %s and %s, got %+v", k1Hex, k2Hex, tc.WgPeers)
		}
	})
}

// TestWireguardDegenerateBase64KeysRejected verifies that degenerate keys
// authored in base64 (all-zero, repeated-byte, small-order points, and their
// bit-255 twins) are caught by the degenerate gate on private-key, peer, and
// preshared-key, without echoing secret material.
func TestWireguardDegenerateBase64KeysRejected(t *testing.T) {
	validPrivB64 := wg19563HexToB64(t, "9228c745ba1a1715ff6a7e7f078b4273e5729c3ac050d221da04752d93f58fc2")
	validPeerB64 := wg19563HexToB64(t, "2077fd1510f948a6bb4fac19bd890db6d14f2d73d67f07e8400a59e880a6f8db")

	degenHexes := []struct {
		name string
		hex  string
	}{
		{"all-zero", strings.Repeat("0", 64)},
		{"all-ff", strings.Repeat("f", 64)},
		{"all-aa", strings.Repeat("a", 64)},
		{"small-order u=1", "01" + strings.Repeat("0", 62)},
		{"small-order order-8", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"},
		{"bit-255 twin of u=1", "01" + strings.Repeat("0", 60) + "80"},
	}

	for _, dc := range degenHexes {
		b64 := wg19563HexToB64(t, dc.hex)
		t.Run("private-key/"+dc.name, func(t *testing.T) {
			_, err := compileSet(t, []string{
				"set interfaces wg0 tunnel mode wireguard",
				"set interfaces wg0 tunnel wireguard listen-port 51820",
				`set interfaces wg0 tunnel wireguard private-key "` + b64 + `"`,
				"set interfaces wg0 tunnel wireguard peer " + validPeerB64 + " allowed-ips 10.1.0.0/24",
			})
			if err == nil || !strings.Contains(err.Error(), "degenerate") {
				t.Fatalf("degenerate base64 private-key (%s) must be rejected as degenerate, got: %v", dc.name, err)
			}
			if strings.Contains(err.Error(), b64) || strings.Contains(err.Error(), dc.hex) {
				t.Fatalf("error echoed private-key material: %v", err)
			}
		})
		t.Run("peer/"+dc.name, func(t *testing.T) {
			_, err := compileSet(t, []string{
				"set interfaces wg0 tunnel mode wireguard",
				"set interfaces wg0 tunnel wireguard listen-port 51820",
				"set interfaces wg0 tunnel wireguard private-key " + validPrivB64,
				`set interfaces wg0 tunnel wireguard peer "` + b64 + `" allowed-ips 10.1.0.0/24`,
			})
			if err == nil || !strings.Contains(err.Error(), "degenerate") {
				t.Fatalf("degenerate base64 peer (%s) must be rejected as degenerate, got: %v", dc.name, err)
			}
		})
		t.Run("preshared-key/"+dc.name, func(t *testing.T) {
			_, err := compileSet(t, []string{
				"set interfaces wg0 tunnel mode wireguard",
				"set interfaces wg0 tunnel wireguard listen-port 51820",
				"set interfaces wg0 tunnel wireguard private-key " + validPrivB64,
				"set interfaces wg0 tunnel wireguard peer " + validPeerB64 + " allowed-ips 10.1.0.0/24",
				`set interfaces wg0 tunnel wireguard peer ` + validPeerB64 + ` preshared-key "` + b64 + `"`,
			})
			if err == nil || !strings.Contains(err.Error(), "degenerate") {
				t.Fatalf("degenerate base64 PSK (%s) must be rejected as degenerate, got: %v", dc.name, err)
			}
			if strings.Contains(err.Error(), b64) || strings.Contains(err.Error(), dc.hex) {
				t.Fatalf("error echoed PSK material: %v", err)
			}
		})
	}
}

// TestWireguardMalformedBase64AndNonCanonicalRejected verifies fail-closed
// rejection of malformed, wrong-length, URL-safe, unpadded, whitespace-tainted,
// and non-canonical-trailing-bit base64 encodings across all three key leaves.
func TestWireguardMalformedBase64AndNonCanonicalRejected(t *testing.T) {
	validPrivB64 := wg19563HexToB64(t, "9228c745ba1a1715ff6a7e7f078b4273e5729c3ac050d221da04752d93f58fc2")
	validPeerB64 := wg19563HexToB64(t, "2077fd1510f948a6bb4fac19bd890db6d14f2d73d67f07e8400a59e880a6f8db")

	// Build a 44-char base64 key with a NON-ZERO trailing padding bit (index 42).
	// For validPrivB64, byte 42 ends with 00 in its low 2 bits; bump its base64
	// sextet value by 1 so it decodes to the same 32 bytes under non-strict base64
	// but is non-canonical.
	nonCanonB64 := func() string {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		idx := strings.IndexByte(alphabet, validPrivB64[42])
		if idx < 0 || idx&0x03 != 0 {
			t.Fatalf("expected canonical 43rd char %q to have low 2 bits clear", validPrivB64[42])
		}
		return validPrivB64[:42] + string(alphabet[idx|1]) + "="
	}()

	// URL-safe base64 of a key containing '+'/'/'.
	rawForURL, err := hex.DecodeString("fbef3e7c123456789abcdef0123456789abcdef0123456789abcdef012345678")
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	urlSafeB64 := base64.URLEncoding.EncodeToString(rawForURL)
	if !strings.ContainsAny(urlSafeB64, "-_") {
		t.Fatalf("expected URL-safe base64 with - or _, got %q", urlSafeB64)
	}

	badKeys := []struct {
		name           string
		val            string
		hasControlChar bool
	}{
		{"unpadded 43-char base64", strings.TrimSuffix(validPrivB64, "="), false},
		{"non-canonical trailing padding bits", nonCanonB64, false},
		{"url-safe base64", urlSafeB64, false},
		{"31-byte base64 with double pad", base64.StdEncoding.EncodeToString(rawForURL[:31]), false},
		{"33-byte base64", base64.StdEncoding.EncodeToString(append(append([]byte(nil), rawForURL...), 0x42)), false},
		{"leading space around base64", " " + validPrivB64, false},
		{"trailing space around base64", validPrivB64 + " ", false},
		{"embedded newline in base64", validPrivB64[:20] + "\n" + validPrivB64[21:], true},
		{"0x-prefixed hex", "0x9228c745ba1a1715ff6a7e7f078b4273e5729c3ac050d221da04752d93f58fc2", false},
		{"64-char non-hex", strings.Repeat("zz", 32), false},
	}

	for _, bk := range badKeys {
		t.Run("private-key/"+bk.name, func(t *testing.T) {
			_, err := compileSet(t, []string{
				"set interfaces wg0 tunnel mode wireguard",
				"set interfaces wg0 tunnel wireguard listen-port 51820",
				`set interfaces wg0 tunnel wireguard private-key "` + strings.ReplaceAll(bk.val, "\n", `\n`) + `"`,
				"set interfaces wg0 tunnel wireguard peer " + validPeerB64 + " allowed-ips 10.1.0.0/24",
			})
			if err == nil {
				t.Fatalf("malformed private-key (%s) must be rejected", bk.name)
			}
			if !bk.hasControlChar && (!strings.Contains(err.Error(), "base64") || !strings.Contains(err.Error(), "hex")) {
				t.Errorf("error should mention both base64 and hex formats, got: %v", err)
			}
			if strings.Contains(err.Error(), bk.val) ||
				(bk.hasControlChar && strings.Contains(err.Error(), validPrivB64[:16])) {
				t.Errorf("error leaked malformed private-key material: %v", err)
			}
		})
		t.Run("peer/"+bk.name, func(t *testing.T) {
			_, err := compileSet(t, []string{
				"set interfaces wg0 tunnel mode wireguard",
				"set interfaces wg0 tunnel wireguard listen-port 51820",
				"set interfaces wg0 tunnel wireguard private-key " + validPrivB64,
				`set interfaces wg0 tunnel wireguard peer "` + strings.ReplaceAll(bk.val, "\n", `\n`) + `" allowed-ips 10.1.0.0/24`,
			})
			if err == nil {
				t.Fatalf("malformed peer pubkey (%s) must be rejected", bk.name)
			}
			if !bk.hasControlChar && !strings.Contains(err.Error(), "invalid public key") {
				t.Errorf("expected invalid public key error, got: %v", err)
			}
		})
		t.Run("preshared-key/"+bk.name, func(t *testing.T) {
			_, err := compileSet(t, []string{
				"set interfaces wg0 tunnel mode wireguard",
				"set interfaces wg0 tunnel wireguard listen-port 51820",
				"set interfaces wg0 tunnel wireguard private-key " + validPrivB64,
				"set interfaces wg0 tunnel wireguard peer " + validPeerB64 + " allowed-ips 10.1.0.0/24",
				`set interfaces wg0 tunnel wireguard peer ` + validPeerB64 + ` preshared-key "` + strings.ReplaceAll(bk.val, "\n", `\n`) + `"`,
			})
			if err == nil {
				t.Fatalf("malformed preshared-key (%s) must be rejected", bk.name)
			}
			if !bk.hasControlChar && !strings.Contains(err.Error(), "invalid preshared key") {
				t.Errorf("expected invalid preshared key error, got: %v", err)
			}
			if strings.Contains(err.Error(), bk.val) ||
				(bk.hasControlChar && strings.Contains(err.Error(), validPrivB64[:16])) {
				t.Errorf("error leaked malformed PSK material: %v", err)
			}
		})
	}

	t.Run("lenient load warns on malformed base64 without bricking", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key "+nonCanonB64,
			"set interfaces wg0 tunnel wireguard peer "+validPeerB64+" allowed-ips 10.1.0.0/24",
		)
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient compile must not brick on malformed base64 key: %v", err)
		}
		if cfg == nil || len(cfg.Warnings) == 0 {
			t.Fatalf("lenient compile must emit warning for malformed base64 key, got cfg=%v", cfg)
		}
		joined := strings.Join(cfg.Warnings, "\n")
		if !strings.Contains(joined, "private-key is invalid") {
			t.Fatalf("expected private-key warning, got: %s", joined)
		}
		if strings.Contains(joined, nonCanonB64) {
			t.Fatalf("lenient warning leaked malformed private-key material: %s", joined)
		}
	})
}

// TestWireguardDocUsesRealPrivateKeyLeaf guards against the stale operator doc
// bug in #19563 where docs/wireguard-interop.md told operators to paste into a
// non-existent `tunnel wireguard local-private-key` leaf.
func TestWireguardDocUsesRealPrivateKeyLeaf(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "wireguard-interop.md"))
	if err != nil {
		t.Fatalf("read docs/wireguard-interop.md: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "local-private-key") {
		t.Fatalf("docs/wireguard-interop.md still references non-existent leaf 'local-private-key'")
	}
	if !strings.Contains(text, "tunnel wireguard private-key") {
		t.Fatalf("docs/wireguard-interop.md must direct operators to 'tunnel wireguard private-key'")
	}
}

// TestWireguardPeerScopedApplyGroupsHexBase64Parity verifies that peer-scoped
// `apply-groups` (both interface-level and unit-level, hex->base64 and
// base64->hex) inherits peer attributes via walkGroupToContext and renders
// them in FormatInheritance(), while distinct case-sensitive base64 peers do
// not cross-inherit.
func TestWireguardPeerScopedApplyGroupsHexBase64Parity(t *testing.T) {
	privB64 := wg19563HexToB64(t, "9228c745ba1a1715ff6a7e7f078b4273e5729c3ac050d221da04752d93f58fc2")
	peerAHex := "2077fd1510f948a6bb4fac19bd890db6d14f2d73d67f07e8400a59e880a6f8db"
	peerAB64 := wg19563HexToB64(t, peerAHex)
	peerBHex := "258ca6d9d6515c4e5b2166b183d9cd1efacfb2ee6d1337cf525843c940b022ff"

	cases := []struct {
		name       string
		groupPeer  string
		inlinePeer string
		unitLevel  bool
	}{
		{"interface hex group -> base64 inline", peerAHex, peerAB64, false},
		{"interface base64 group -> hex inline", peerAB64, peerAHex, false},
		{"unit hex group -> base64 inline", peerAHex, peerAB64, true},
		{"unit base64 group -> hex inline", peerAB64, peerAHex, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var src string
			if !tc.unitLevel {
				src = `groups {
    G {
        interfaces {
            wg0 {
                tunnel {
                    wireguard {
                        peer ` + tc.groupPeer + ` {
                            endpoint 198.51.100.10:51820;
                            persistent-keepalive 25;
                        }
                    }
                }
            }
        }
    }
}
interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + privB64 + `;
                peer ` + tc.inlinePeer + ` {
                    apply-groups G;
                    allowed-ips 10.1.0.0/24;
                }
            }
        }
    }
}`
			} else {
				src = `groups {
    G {
        interfaces {
            wg0 {
                unit 1 {
                    tunnel {
                        wireguard {
                            peer ` + tc.groupPeer + ` {
                                endpoint 198.51.100.10:51820;
                                persistent-keepalive 25;
                            }
                        }
                    }
                }
            }
        }
    }
}
interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + privB64 + `;
                peer ` + peerBHex + ` {
                    allowed-ips 10.2.0.0/24;
                }
            }
        }
        unit 1 {
            tunnel {
                wireguard {
                    peer ` + tc.inlinePeer + ` {
                        apply-groups G;
                        allowed-ips 10.1.0.0/24;
                    }
                }
            }
        }
    }
}`
			}
			tree := parseHierText(t, src)
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			var peers []WgPeerConfig
			if !tc.unitLevel {
				peers = wgTunnel(t, cfg, "wg0").WgPeers
			} else {
				peers = cfg.Interfaces.Interfaces["wg0"].Units[1].Tunnel.WgPeers
			}
			var found *WgPeerConfig
			for i := range peers {
				if peers[i].PublicKeyHex == peerAHex {
					found = &peers[i]
					break
				}
			}
			if found == nil {
				t.Fatalf("expected peer %s in %+v", peerAHex, peers)
			}
			if found.Endpoint != "198.51.100.10:51820" || found.KeepaliveSecs != 25 {
				t.Fatalf("peer-scoped apply-groups dropped inherited attrs: got endpoint=%q keepalive=%d",
					found.Endpoint, found.KeepaliveSecs)
			}
			inh := tree.FormatInheritance()
			if !strings.Contains(inh, "198.51.100.10:51820") || !strings.Contains(inh, "was inherited from group 'G'") {
				t.Fatalf("FormatInheritance() missing inherited peer attrs:\n%s", inh)
			}
		})
	}

	t.Run("peer-scoped apply-groups keeps distinct case-variant base64 peers separate", func(t *testing.T) {
		k1Hex := "04d9dab116416940a490d8bab5d0dd921094f0a278dee3db867df8fbd2db6e16"
		k2Hex := "6cd9dab116416940a490d8bab5d0dd921094f0a278dee3db867df8fbd2db6e16"
		k1B64 := wg19563HexToB64(t, k1Hex)
		k2B64 := wg19563HexToB64(t, k2Hex)
		src := `groups {
    G {
        interfaces {
            wg0 {
                tunnel {
                    wireguard {
                        peer ` + k1B64 + ` {
                            endpoint 198.51.100.10:51820;
                        }
                    }
                }
            }
        }
    }
}
interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + privB64 + `;
                peer ` + k2B64 + ` {
                    apply-groups G;
                    allowed-ips 10.20.0.0/24;
                }
            }
        }
    }
}`
		tree := parseHierText(t, src)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		tc := wgTunnel(t, cfg, "wg0")
		if len(tc.WgPeers) != 1 || tc.WgPeers[0].PublicKeyHex != k2Hex {
			t.Fatalf("unexpected peers: %+v", tc.WgPeers)
		}
		if tc.WgPeers[0].Endpoint != "" {
			t.Fatalf("distinct case-variant base64 peer must not inherit endpoint %q", tc.WgPeers[0].Endpoint)
		}
	})
}

// TestWireguardApplyGroupsExceptUnitMergeAndCrossUnitDupParity covers:
//   - apply-groups-except veto across hex/base64 peer aliases (both directions),
//   - unit-level apply-groups hex/base64 peer alias merge,
//   - cross-unit duplicate peer detection across hex and base64 under an
//     interface-level WireGuard tunnel (validateMergedWireguardUnitPeers).
func TestWireguardApplyGroupsExceptUnitMergeAndCrossUnitDupParity(t *testing.T) {
	privB64 := wg19563HexToB64(t, "9228c745ba1a1715ff6a7e7f078b4273e5729c3ac050d221da04752d93f58fc2")
	peerAHex := "2077fd1510f948a6bb4fac19bd890db6d14f2d73d67f07e8400a59e880a6f8db"
	peerAB64 := wg19563HexToB64(t, peerAHex)
	peerBHex := "258ca6d9d6515c4e5b2166b183d9cd1efacfb2ee6d1337cf525843c940b022ff"

	for _, tc := range []struct {
		name       string
		groupPeer  string
		inlinePeer string
	}{
		{"hex group vetoed by base64 inline", peerAHex, peerAB64},
		{"base64 group vetoed by hex inline", peerAB64, peerAHex},
	} {
		t.Run("apply-groups-except/"+tc.name, func(t *testing.T) {
			src := `groups {
    G {
        interfaces {
            wg0 {
                tunnel {
                    wireguard {
                        peer ` + tc.groupPeer + ` {
                            endpoint 198.51.100.10:51820;
                            persistent-keepalive 25;
                        }
                    }
                }
            }
        }
    }
}
apply-groups G;
interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + privB64 + `;
                peer ` + tc.inlinePeer + ` {
                    apply-groups-except G;
                    allowed-ips 10.1.0.0/24;
                }
            }
        }
    }
}`
			tree := parseHierText(t, src)
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			tun := wgTunnel(t, cfg, "wg0")
			if len(tun.WgPeers) != 1 || tun.WgPeers[0].PublicKeyHex != peerAHex {
				t.Fatalf("expected 1 peer %s, got %+v", peerAHex, tun.WgPeers)
			}
			if tun.WgPeers[0].Endpoint != "" || tun.WgPeers[0].KeepaliveSecs != 0 {
				t.Fatalf("apply-groups-except failed to veto group peer alias: endpoint=%q keepalive=%d",
					tun.WgPeers[0].Endpoint, tun.WgPeers[0].KeepaliveSecs)
			}
		})
	}

	t.Run("unit-level apply-groups merges hex and base64 peer alias", func(t *testing.T) {
		src := `groups {
    G {
        interfaces {
            wg0 {
                unit 1 {
                    tunnel {
                        wireguard {
                            peer ` + peerAHex + ` {
                                endpoint 198.51.100.10:51820;
                                persistent-keepalive 30;
                            }
                        }
                    }
                }
            }
        }
    }
}
apply-groups G;
interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + privB64 + `;
                peer ` + peerBHex + ` {
                    allowed-ips 10.2.0.0/24;
                }
            }
        }
        unit 1 {
            tunnel {
                wireguard {
                    peer ` + peerAB64 + ` {
                        allowed-ips 10.1.0.0/24;
                        persistent-keepalive 15;
                    }
                }
            }
        }
    }
}`
		tree := parseHierText(t, src)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("unit-level apply-groups hex+base64 alias must merge cleanly: %v", err)
		}
		unitPeers := cfg.Interfaces.Interfaces["wg0"].Units[1].Tunnel.WgPeers
		var found *WgPeerConfig
		for i := range unitPeers {
			if unitPeers[i].PublicKeyHex == peerAHex {
				found = &unitPeers[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("missing merged unit peer %s in %+v", peerAHex, unitPeers)
		}
		if found.Endpoint != "198.51.100.10:51820" {
			t.Fatalf("merged unit peer endpoint = %q, want inherited endpoint", found.Endpoint)
		}
		if found.KeepaliveSecs != 15 {
			t.Fatalf("inline keepalive must override group keepalive: got %d, want 15", found.KeepaliveSecs)
		}
	})

	t.Run("cross-unit duplicate peer across hex and base64 rejected", func(t *testing.T) {
		_, err := compileSet(t, []string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key " + privB64,
			"set interfaces wg0 tunnel wireguard peer " + peerBHex + " allowed-ips 10.100.0.0/24",
			"set interfaces wg0 unit 1 tunnel wireguard peer " + peerAHex + " allowed-ips 10.1.0.0/24",
			"set interfaces wg0 unit 2 tunnel wireguard peer " + peerAB64 + " allowed-ips 10.2.0.0/24",
		})
		if err == nil || !strings.Contains(err.Error(), "duplicate peer public key") {
			t.Fatalf("cross-unit duplicate peer across hex and base64 must be rejected, got: %v", err)
		}
	})
}

// TestWireguardBase64SecretsRedactedInASTAndJSON verifies that base64-authored
// private-key and preshared-key leaves (including a //-prefixed base64 PSK)
// are redacted by RedactedClone Format/FormatSet and json.Marshal(cfg).
func TestWireguardBase64SecretsRedactedInASTAndJSON(t *testing.T) {
	privHex := "fbef3f7c123456789abcdef0123456789abcdef0123456789abcdef012345678"
	privB64 := wg19563HexToB64(t, privHex)
	peerHex := "2077fd1510f948a6bb4fac19bd890db6d14f2d73d67f07e8400a59e880a6f8db"
	peerB64 := wg19563HexToB64(t, peerHex)
	slashPSKHex := "fff8ab3456789abcdef0123456789abcdef0123456789abcdef0123456789abc"
	slashPSKB64 := wg19563HexToB64(t, slashPSKHex)

	tree := parseSetCommands(t,
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key "+privB64,
		"set interfaces wg0 tunnel wireguard peer "+peerB64+" allowed-ips 10.78.0.0/24",
		`set interfaces wg0 tunnel wireguard peer `+peerB64+` preshared-key "`+slashPSKB64+`"`,
	)
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	redacted := tree.RedactedClone()
	for label, rendered := range map[string]string{
		"RedactedClone.Format":    redacted.Format(),
		"RedactedClone.FormatSet": redacted.FormatSet(),
	} {
		for _, secret := range []string{privB64, privHex, slashPSKB64, slashPSKHex} {
			if strings.Contains(rendered, secret) {
				t.Fatalf("%s leaked WireGuard secret %q:\n%s", label, secret, rendered)
			}
		}
		if !strings.Contains(rendered, peerB64) {
			t.Fatalf("%s unexpectedly stripped non-secret peer pubkey %q:\n%s", label, peerB64, rendered)
		}
	}

	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal(cfg): %v", err)
	}
	jsonText := string(rawJSON)
	for _, secret := range []string{privB64, privHex, slashPSKB64, slashPSKHex} {
		if strings.Contains(jsonText, secret) {
			t.Fatalf("json.Marshal(cfg) leaked WireGuard secret %q", secret)
		}
	}
	if !strings.Contains(jsonText, peerHex) {
		t.Fatalf("json.Marshal(cfg) missing compiled peer pubkey %q", peerHex)
	}
}
