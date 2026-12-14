package client_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/client"
	"github.com/psaab/xpf/pkg/config"
)

// #19602: Client.GetConfig must decode real REST /api/v1/config responses
// containing populated redacted Secret fields (root, login, routing, IPsec,
// web-management API credentials, plus SNMP v1/v2c communities, trap-groups,
// and SNMPv3 USM users) into a read-only typed ActiveConfig projection without
// weakening config.Secret.UnmarshalJSON's ingest guard or revealing secret
// material.
func TestGetConfigDecodesPopulatedRedactedSecrets_19602(t *testing.T) {
	c, store := startSDKTestServer(t, nil, nil)
	defer c.Close()

	rootHash := "$6$testsalt1234$" + strings.Repeat("a", 86)
	loginHash := "$6$testsalt5678$" + strings.Repeat("b", 86)
	bgpKey := "bgp-secret-auth-key-19602"
	ikePSK := "ipsec-secret-psk-19602"
	apiPass := "api-user-secret-password-19602-strong"
	apiKey := "api-bearer-secret-token-19602-strong"
	snmpComm := "snmp-secret-community-19602"
	snmpTrap := "snmp-secret-trapgroup-19602"
	snmpV3Auth := "snmpv3-secret-auth-19602"
	snmpV3Priv := "snmpv3-secret-priv-19602"

	cfgWithSecrets := `
system {
    host-name secret-sdk-box;
    root-authentication {
        encrypted-password "` + rootHash + `";
    }
    login {
        user ops {
            class super-user;
            authentication {
                encrypted-password "` + loginHash + `";
            }
        }
    }
    services {
        web-management {
            api-auth {
                expires 2028-01-01;
                user apiops {
                    password "` + apiPass + `";
                }
                api-key "` + apiKey + `";
            }
        }
    }
}
snmp {
    location "dc-west-1";
    community "` + snmpComm + `" {
        authorization read-only;
        clients {
            10.10.0.0/24;
        }
    }
    trap-group "` + snmpTrap + `" {
        version v2;
        targets {
            10.10.0.50;
        }
    }
    v3 {
        usm {
            local-engine {
                user snmpv3ops {
                    authentication-sha256 {
                        authentication-password "` + snmpV3Auth + `";
                    }
                    privacy-aes128 {
                        privacy-password "` + snmpV3Priv + `";
                    }
                }
            }
        }
    }
}
interfaces {
    ge-0/0/0 {
        description "` + config.SecretRedacted + `";
        unit 0 {
            family inet {
                address 10.10.0.1/24;
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group ext {
            type external;
            authentication-key "` + bgpKey + `";
            neighbor 198.51.100.2 {
                peer-as 65002;
            }
        }
    }
}
security {
    ike {
        proposal p1 {
            authentication-method pre-shared-keys;
            dh-group group14;
            authentication-algorithm sha-256;
            encryption-algorithm aes-256-cbc;
        }
        policy pol1 {
            proposals p1;
            pre-shared-key ascii-text "` + ikePSK + `";
        }
        gateway gw1 {
            ike-policy pol1;
            address 203.0.113.10;
            external-interface ge-0/0/0.0;
        }
    }
}
routing-options {
    static {
        route 10.20.0.0/16 next-hop 10.10.0.254;
    }
}
`
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(cfgWithSecrets); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()

	ctx := context.Background()
	cfg, etag, err := c.GetConfig(ctx)
	if err != nil {
		t.Fatalf("#19602: GetConfig failed on config with populated Secret + SNMP fields: %v", err)
	}
	if etag == "" {
		t.Fatal("expected non-empty strong ETag from GetConfig")
	}

	// 1. Unrelated non-secret typed fields are preserved verbatim (including a
	// non-secret string whose value happens to be literal "<redacted>").
	if cfg.System.HostName != "secret-sdk-box" {
		t.Errorf("HostName = %q, want secret-sdk-box", cfg.System.HostName)
	}
	if got := cfg.Interfaces.Interfaces["ge-0/0/0"].Description; got != config.SecretRedacted {
		t.Errorf("non-secret interface description = %q, want %q preserved verbatim", got, config.SecretRedacted)
	}
	if cfg.Protocols.BGP == nil || cfg.Protocols.BGP.LocalAS != 65001 {
		t.Errorf("Protocols.BGP = %+v, want LocalAS 65001", cfg.Protocols.BGP)
	}
	if len(cfg.RoutingOptions.StaticRoutes) != 1 || cfg.RoutingOptions.StaticRoutes[0].Destination != "10.20.0.0/16" {
		t.Errorf("RoutingOptions.StaticRoutes = %+v, want 10.20.0.0/16", cfg.RoutingOptions.StaticRoutes)
	}

	// 2. SNMP wire-array projections decode cleanly with redacted Name cleared.
	if cfg.System.SNMP == nil || cfg.System.SNMP.Location != "dc-west-1" {
		t.Fatalf("System.SNMP = %+v, want Location dc-west-1", cfg.System.SNMP)
	}
	if len(cfg.SNMPCommunities) != 1 {
		t.Fatalf("#19602: SNMPCommunities len = %d, want 1", len(cfg.SNMPCommunities))
	}
	if cfg.SNMPCommunities[0].Name != "" || cfg.SNMPCommunities[0].Authorization != "read-only" {
		t.Errorf("SNMPCommunities[0] = %+v, want Name=\"\" Authorization=read-only", cfg.SNMPCommunities[0])
	}
	if len(cfg.SNMPCommunities[0].Clients) != 1 || cfg.SNMPCommunities[0].Clients[0].Prefix != "10.10.0.0/24" {
		t.Errorf("SNMPCommunities[0].Clients = %+v, want [10.10.0.0/24]", cfg.SNMPCommunities[0].Clients)
	}
	if len(cfg.SNMPTrapGroups) != 1 {
		t.Fatalf("#19602: SNMPTrapGroups len = %d, want 1", len(cfg.SNMPTrapGroups))
	}
	if cfg.SNMPTrapGroups[0].Name != "" || cfg.SNMPTrapGroups[0].Version != "v2" ||
		len(cfg.SNMPTrapGroups[0].Targets) != 1 || cfg.SNMPTrapGroups[0].Targets[0] != "10.10.0.50" {
		t.Errorf("SNMPTrapGroups[0] = %+v, want Name=\"\" Version=v2 Targets=[10.10.0.50]", cfg.SNMPTrapGroups[0])
	}
	if u := cfg.System.SNMP.V3Users["snmpv3ops"]; u == nil || u.AuthPassword.Reveal() != "" || u.PrivPassword.Reveal() != "" {
		t.Errorf("SNMP V3Users[snmpv3ops] = %+v, want non-nil with empty decoded Secrets", u)
	}

	// 3. Populated credentials are explicitly tracked in RedactedSecrets, while
	// embedded Secret fields stay empty (never ingesting "<redacted>").
	if !cfg.HasRedactedSecrets() {
		t.Fatal("expected HasRedactedSecrets() == true")
	}
	wantRedacted := []string{
		"System.RootAuthentication.EncryptedPassword",
		"System.Login.Users[0].EncryptedPassword",
		"System.Services.WebManagement.APIAuth.Users[0].Password",
		"System.Services.WebManagement.APIAuth.APIKeys[0]",
		"System.SNMP.Communities[0].Name",
		"System.SNMP.TrapGroups[0].Name",
		"System.SNMP.V3Users[snmpv3ops].AuthPassword",
		"System.SNMP.V3Users[snmpv3ops].PrivPassword",
		"Protocols.BGP.Neighbors[0].AuthPassword",
		"Security.IPsec.IKEPolicies[pol1].PSK",
	}
	for _, path := range wantRedacted {
		if !cfg.IsSecretRedacted(path) {
			t.Errorf("#19602: expected %q in RedactedSecrets, got %v", path, cfg.RedactedSecrets)
		}
	}
	if cfg.IsSecretRedacted("Interfaces.Interfaces[ge-0/0/0].Description") {
		t.Errorf("non-secret Description must not be recorded in RedactedSecrets")
	}
	if got := cfg.System.RootAuthentication.EncryptedPassword.Reveal(); got != "" {
		t.Errorf("RootAuthentication.EncryptedPassword.Reveal() = %q, want empty (never ingest sentinel or secret)", got)
	}

	// 4. No secret material appears anywhere in the raw HTTP JSON or decoded view.
	rawData, err := json.Marshal(store.ActiveConfig())
	if err != nil {
		t.Fatalf("json.Marshal(ActiveConfig): %v", err)
	}
	for _, secret := range []string{rootHash, loginHash, bgpKey, ikePSK, apiPass, apiKey, snmpComm, snmpTrap, snmpV3Auth, snmpV3Priv} {
		if strings.Contains(string(rawData), secret) {
			t.Fatalf("marshaled ActiveConfig leaked secret %q", secret)
		}
	}

	// 5. Control: direct json.Unmarshal of raw REST data into config.Config MUST
	// still fail closed via config.Secret.UnmarshalJSON (ingest guard intact).
	var direct config.Config
	if err := json.Unmarshal(rawData, &direct); err == nil {
		t.Fatal("#19602 control: direct json.Unmarshal into config.Config unexpectedly succeeded (Secret ingest guard weakened)")
	}

	// 6. Conditional GET with returned ETag yields 304 Not Modified.
	if _, _, err := c.GetConfig(ctx, client.IfNoneMatch(etag)); !client.IsNotModified(err) {
		t.Fatalf("If-None-Match status err = %v, want 304 Not Modified", err)
	}
}

// #19602: case-folded wire JSON keys must still produce canonical struct field
// paths in RedactedSecrets so IsSecretRedacted lookups remain deterministic.
func TestGetConfigCanonicalRedactedSecretPathsOnCaseFoldedJSON_19602(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"casefold-etag"`)
		_, _ = w.Write([]byte(`{"success":true,"data":{"system":{"hostname":"folded-box","rootauthentication":{"encryptedpassword":"<redacted>"},"snmp":{"communities":[{"name":"<redacted>","authorization":"read-only"}]}}}}`))
	}))
	defer srv.Close()

	c := client.New(srv.URL)
	defer c.Close()

	cfg, _, err := c.GetConfig(context.Background())
	if err != nil {
		t.Fatalf("GetConfig(case-folded): %v", err)
	}
	if cfg.System.HostName != "folded-box" {
		t.Errorf("HostName = %q, want folded-box", cfg.System.HostName)
	}
	if !cfg.IsSecretRedacted("System.RootAuthentication.EncryptedPassword") {
		t.Errorf("expected canonical path System.RootAuthentication.EncryptedPassword, got %v", cfg.RedactedSecrets)
	}
	if !cfg.IsSecretRedacted("System.SNMP.Communities[0].Name") {
		t.Errorf("expected canonical path System.SNMP.Communities[0].Name, got %v", cfg.RedactedSecrets)
	}
}
