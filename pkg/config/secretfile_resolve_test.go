package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSecretFixture(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write secret %s: %v", name, err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod %s: %v", name, err)
	}
	return p
}

func TestSecretFileResolutionEndToEndAndNoLeak(t *testing.T) {
	dir := t.TempDir()

	// Valid 64-hex WireGuard private key, peer public key, and peer PSK.
	const (
		wgPrivHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
		wgPubHex  = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0"
		wgPskHex  = "f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f10"
		ikePSK    = "ipsec-ike-super-secret-psk-19589"
		bgpKey    = "bgp-md5-secret-key-19589"
		apiPass   = "api-basic-password-19589-superlong"
		apiToken  = "api-bearer-token-19589-superlong"
	)

	wgPrivFile := writeSecretFixture(t, dir, "wg-priv.key", wgPrivHex+"\n", 0o600)
	wgPskFile := writeSecretFixture(t, dir, "wg-psk.key", wgPskHex+"\n", 0o600)
	ikePSKFile := writeSecretFixture(t, dir, "ike.psk", ikePSK+"\n", 0o600)
	bgpKeyFile := writeSecretFixture(t, dir, "bgp.key", bgpKey+"\n", 0o600)
	apiPassFile := writeSecretFixture(t, dir, "api.pass", apiPass+"\n", 0o600)
	apiTokenFile := writeSecretFixture(t, dir, "api.token", apiToken+"\n", 0o600)

	cfgText := fmt.Sprintf(`
system {
    host-name secret-test;
    services {
        web-management {
            https {
                system-generated-certificate;
            }
            api-auth {
                class read-only;
                expires 2099-01-01;
                user ops {
                    password-file %q;
                    class super-user;
                    expires 2099-01-01;
                }
                key automation {
                    secret-file %q;
                    class operator;
                    expires 2099-01-01;
                }
            }
        }
    }
}
interfaces {
    wg0 {
        unit 0 {
            tunnel {
                mode wireguard;
                wireguard {
                    listen-port 51820;
                    private-key-file %q;
                    peer %s {
                        allowed-ips 10.99.0.2/32;
                        preshared-key-file %q;
                    }
                }
            }
            family inet {
                address 10.99.0.1/30;
            }
        }
    }
}
security {
    ike {
        policy ike-pol {
            mode main;
            proposal-set standard;
            pre-shared-key-file %q;
        }
    }
}
routing-options {
    autonomous-system 65001;
    router-id 192.0.2.1;
}
protocols {
    bgp {
        group ext {
            type external;
            peer-as 65002;
            authentication-key-file %q;
            neighbor 192.0.2.2;
        }
    }
}
`, apiPassFile, apiTokenFile, wgPrivFile, wgPubHex, wgPskFile, ikePSKFile, bgpKeyFile)

	tree, errs := NewParser(cfgText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse failed: %v", errs)
	}
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate failed: %v", err)
	}
	compiled, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}

	// Verify resolved secret values in compiled struct.
	wgUnit := compiled.Interfaces.Interfaces["wg0"].Units[0]
	if wgUnit == nil || wgUnit.Tunnel == nil {
		t.Fatal("missing compiled wg0.0 tunnel")
	}
	if got := wgUnit.Tunnel.WgLocalPrivkeyHex.Reveal(); got != wgPrivHex {
		t.Fatalf("WG privkey = %q, want %q", got, wgPrivHex)
	}
	if len(wgUnit.Tunnel.WgPeers) != 1 || wgUnit.Tunnel.WgPeers[0].PresharedKeyHex.Reveal() != wgPskHex {
		t.Fatalf("WG peer PSK mismatch: %+v", wgUnit.Tunnel.WgPeers)
	}
	if got := compiled.Security.IPsec.IKEPolicies["ike-pol"].PSK.Reveal(); got != ikePSK {
		t.Fatalf("IKE PSK = %q, want %q", got, ikePSK)
	}
	if compiled.Protocols.BGP == nil || len(compiled.Protocols.BGP.Neighbors) != 1 {
		t.Fatal("missing BGP neighbor")
	}
	if got := compiled.Protocols.BGP.Neighbors[0].AuthPassword.Reveal(); got != bgpKey {
		t.Fatalf("BGP auth key = %q, want %q", got, bgpKey)
	}
	auth := compiled.System.Services.WebManagement.APIAuth
	if auth == nil || len(auth.Users) != 1 {
		t.Fatalf("API user missing")
	}
	if !IsAPIAuthSecretHash(auth.Users[0].Password.Reveal()) {
		t.Fatalf("API user password must be stored as $xpf-bcrypt$ hash, got %q", auth.Users[0].Password.Reveal())
	}
	if !VerifyAPIAuthSecret(auth.Users[0].Password.Reveal(), apiPass) {
		t.Fatalf("API user password bcrypt verification failed")
	}
	if len(auth.Keys) != 1 {
		t.Fatalf("API key missing")
	}
	if !IsAPIAuthSecretHash(auth.Keys[0].Secret.Reveal()) {
		t.Fatalf("API key secret must be stored as $xpf-bcrypt$ hash, got %q", auth.Keys[0].Secret.Reveal())
	}
	if !VerifyAPIAuthSecret(auth.Keys[0].Secret.Reveal(), apiToken) {
		t.Fatalf("API key secret bcrypt verification failed")
	}

	// Verify NO display/API output leaks any resolved secret bytes.
	rawJSON, err := json.Marshal(compiled)
	if err != nil {
		t.Fatalf("json.Marshal(compiled): %v", err)
	}
	surfaces := map[string]string{
		"show-text":     tree.Format(),
		"show-set":      tree.FormatSet(),
		"show-redacted": tree.RedactedClone().Format(),
		"compiled-json": string(rawJSON),
	}
	secrets := []string{wgPrivHex, wgPskHex, ikePSK, bgpKey, apiPass, apiToken}
	for surfaceName, text := range surfaces {
		for _, sec := range secrets {
			if strings.Contains(text, sec) {
				t.Errorf("%s leaked resolved secret %q", surfaceName, sec)
			}
		}
	}
}

func TestSecretFileRejectsInsecureModeAndSymlink(t *testing.T) {
	dir := t.TempDir()

	worldReadable := writeSecretFixture(t, dir, "world.psk", "secret123\n", 0o644)
	cfgWorld := fmt.Sprintf(`
security {
    ike {
        policy p1 {
            mode main;
            proposal-set standard;
            pre-shared-key-file %q;
        }
    }
}
`, worldReadable)
	tree, errs := NewParser(cfgWorld).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("expected insecure permissions rejection, got: %v", err)
	}

	realFile := writeSecretFixture(t, dir, "real.key", "bgpsecret\n", 0o600)
	linkFile := filepath.Join(dir, "link.key")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	cfgSym := fmt.Sprintf(`
routing-options {
    autonomous-system 65001;
}
protocols {
    bgp {
        group g1 {
            peer-as 65002;
            authentication-key-file %q;
            neighbor 192.0.2.2;
        }
    }
}
`, linkFile)
	tree2, errs := NewParser(cfgSym).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	if _, err := CompileConfig(tree2); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("expected symlink rejection, got: %v", err)
	}
}

func TestSecretFileAPIAuthValidationAndMultiAPIKeyFiles(t *testing.T) {
	dir := t.TempDir()
	shortPass := writeSecretFixture(t, dir, "short.pass", "short\n", 0o600)
	cfgShort := fmt.Sprintf(`
system {
    services {
        web-management {
            https { system-generated-certificate; }
            api-auth {
                expires 2099-01-01;
                user ops {
                    password-file %q;
                    class super-user;
                    expires 2099-01-01;
                }
            }
        }
    }
}
`, shortPass)
	tree, errs := NewParser(cfgShort).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Fatalf("expected #10825 minimum-length rejection for short password-file, got: %v", err)
	}

	key1File := writeSecretFixture(t, dir, "k1.key", "api-key-one-valid-19589\n", 0o600)
	key2File := writeSecretFixture(t, dir, "k2.key", "api-key-two-valid-19589\n", 0o600)
	cfgMulti := fmt.Sprintf(`
system {
    services {
        web-management {
            https { system-generated-certificate; }
            api-auth {
                class read-only;
                expires 2099-01-01;
                api-key-file %q;
                api-key-file %q;
            }
        }
    }
}
`, key1File, key2File)
	tree2, errs := NewParser(cfgMulti).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse multi: %v", errs)
	}
	if err := SchemaValidate(tree2); err != nil {
		t.Fatalf("SchemaValidate multi api-key-file: %v", err)
	}
	compiled, err := CompileConfig(tree2)
	if err != nil {
		t.Fatalf("CompileConfig multi api-key-file: %v", err)
	}
	gotKeys := compiled.System.Services.WebManagement.APIAuth.APIKeys
	if len(gotKeys) != 2 {
		t.Fatalf("got %d API keys, want 2", len(gotKeys))
	}
	if !VerifyAPIAuthSecret(gotKeys[0].Reveal(), "api-key-one-valid-19589") ||
		!VerifyAPIAuthSecret(gotKeys[1].Reveal(), "api-key-two-valid-19589") {
		t.Fatalf("multi api-key-file bcrypt verification failed")
	}
}
