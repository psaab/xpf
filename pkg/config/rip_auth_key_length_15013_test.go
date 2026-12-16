package config

import (
	"strings"
	"testing"
)

// #15013 (A12-01): a RIP `authentication-key` of 17+ characters bricks
// the FRR reload forever. FRR ripd accepts at most 16 characters for
// `ip rip authentication string <key>`; the schema leaf had no
// validator and no compiled gate bounded length, so a key17 config
// committed clean, rendered verbatim, and ripd rejected the line on
// every frr-reload (degraded retry that can never succeed).
//
// Strict (CompileConfig / CheckText via SchemaValidate) must reject
// key17 and accept key16, globally and per routing instance; lenient
// must warn-not-reject (#1960) so a persisted config still boots.

const (
	ripKey16_15013 = "1234567890123456"  // exactly 16
	ripKey17_15013 = "12345678901234567" // 17 — one over
)

func TestRIPAuthKeyLengthStrict15013(t *testing.T) {
	for _, tc := range []struct {
		name       string
		lines      []string
		wantStrict bool
	}{
		{"global key17 rejected", []string{
			"set protocols rip authentication-type md5",
			"set protocols rip authentication-key " + ripKey17_15013,
			"set protocols rip neighbor ge-0/0/1"}, false},
		{"global key16 accepted", []string{
			"set protocols rip authentication-type md5",
			"set protocols rip authentication-key " + ripKey16_15013,
			"set protocols rip neighbor ge-0/0/1"}, true},
		{"global key16 simple accepted", []string{
			"set protocols rip authentication-type simple",
			"set protocols rip authentication-key " + ripKey16_15013,
			"set protocols rip neighbor ge-0/0/1"}, true},
		{"global key1 accepted", []string{
			"set protocols rip authentication-type md5",
			"set protocols rip authentication-key x",
			"set protocols rip neighbor ge-0/0/1"}, true},
		{"routing-instance key17 rejected", []string{
			"set routing-instances VRF-A instance-type vrf",
			"set routing-instances VRF-A protocols rip authentication-type md5",
			"set routing-instances VRF-A protocols rip authentication-key " + ripKey17_15013,
			"set routing-instances VRF-A protocols rip neighbor ge-0/0/1"}, false},
		{"routing-instance key16 accepted", []string{
			"set routing-instances VRF-A instance-type vrf",
			"set routing-instances VRF-A protocols rip authentication-type md5",
			"set routing-instances VRF-A protocols rip authentication-key " + ripKey16_15013,
			"set routing-instances VRF-A protocols rip neighbor ge-0/0/1"}, true},
		// Control: neighbouring auth keys are NOT length-capped by this gate.
		{"isis key17 not capped here", []string{
			"set protocols isis authentication-type md5",
			"set protocols isis authentication-key " + ripKey17_15013}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, strictErr := CompileConfig(flatTreeFromSets(t, tc.lines...))
			if (strictErr == nil) != tc.wantStrict {
				t.Fatalf("strict accepted=%v, want %v (err=%v)", strictErr == nil, tc.wantStrict, strictErr)
			}
			if !tc.wantStrict {
				if !strings.Contains(strictErr.Error(), "authentication-key") {
					t.Errorf("refusal does not name authentication-key: %v", strictErr)
				}
				if !strings.Contains(strictErr.Error(), "16") {
					t.Errorf("refusal does not name the 16-character maximum: %v", strictErr)
				}
				// The error must not leak the key value.
				if strings.Contains(strictErr.Error(), ripKey17_15013) {
					t.Errorf("refusal leaks the key value: %v", strictErr)
				}
			}
			// Lenient always boots (#1960); over-long warns.
			lenientCfg, lenientErr := CompileConfigLenient(flatTreeFromSets(t, tc.lines...))
			if lenientErr != nil {
				t.Fatalf("lenient REJECTED — persisted config would fail to load (#1960): %v", lenientErr)
			}
			if !tc.wantStrict {
				var warned bool
				for _, w := range lenientCfg.Warnings {
					if strings.Contains(w, "authentication-key") && strings.Contains(w, "16") {
						warned = true
					}
					if strings.Contains(w, ripKey17_15013) {
						t.Errorf("lenient warning leaks the key value: %q", w)
					}
				}
				if !warned {
					t.Errorf("lenient accepted over-long key silently; warnings=%v", lenientCfg.Warnings)
				}
			}
		})
	}
}

// SchemaValidate is the CheckText/commit-check surface: it must reject
// key17 directly (the typed-leaf validator), not only via compilation.
func TestRIPAuthKeyLengthSchemaValidate15013(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lines   []string
		wantErr bool
	}{
		{"global key17", []string{
			"set protocols rip authentication-type md5",
			"set protocols rip authentication-key " + ripKey17_15013}, true},
		{"global key16", []string{
			"set protocols rip authentication-type md5",
			"set protocols rip authentication-key " + ripKey16_15013}, false},
		{"routing-instance key17", []string{
			"set routing-instances VRF-A instance-type vrf",
			"set routing-instances VRF-A protocols rip authentication-type md5",
			"set routing-instances VRF-A protocols rip authentication-key " + ripKey17_15013}, true},
		{"routing-instance key16", []string{
			"set routing-instances VRF-A instance-type vrf",
			"set routing-instances VRF-A protocols rip authentication-type md5",
			"set routing-instances VRF-A protocols rip authentication-key " + ripKey16_15013}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := flatTreeFromSets(t, tc.lines...)
			if _, err := CompileConfigLenient(tree); err != nil {
				t.Fatalf("lenient compile: %v", err)
			}
			err := SchemaValidate(tree)
			if (err != nil) != tc.wantErr {
				t.Fatalf("SchemaValidate err=%v, wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr && !strings.Contains(err.Error(), "16") {
				t.Errorf("SchemaValidate refusal does not name the 16 maximum: %v", err)
			}
		})
	}
}

// The validator unit: boundary and empty.
func TestValidateRIPAuthKeyLength15013(t *testing.T) {
	if err := ValidateRIPAuthKeyLength(ripKey16_15013); err != nil {
		t.Errorf("key16 rejected: %v", err)
	}
	if err := ValidateRIPAuthKeyLength(ripKey17_15013); err == nil {
		t.Error("key17 accepted by validator")
	}
	if err := ValidateRIPAuthKeyLength(""); err == nil {
		t.Error("empty key accepted by validator")
	}
	// Byte count, not runes (#20116): ripd checks strlen(password) <= 16.
	// 8 two-byte UTF-8 runes (16 bytes) is legal; 9 runes (18 bytes) is rejected.
	if err := ValidateRIPAuthKeyLength(strings.Repeat("é", 8)); err != nil {
		t.Errorf("16-byte multibyte key rejected: %v", err)
	}
	if err := ValidateRIPAuthKeyLength(strings.Repeat("é", 9)); err == nil {
		t.Error("18-byte multibyte key (9 runes) accepted by validator")
	} else if !strings.Contains(err.Error(), "18 bytes") {
		t.Errorf("multibyte rejection should name bytes, got: %v", err)
	}
	// Valid Junos $9$ blob (34 encoded chars -> 10 plaintext bytes) is accepted (#20116).
	if err := ValidateRIPAuthKeyLength(junos9Blob15051); err != nil {
		t.Errorf("valid $9$ RIP key (10-byte plaintext) rejected by validator: %v", err)
	}
}

// TestRIPAuthKeyJunos9AndMultibyteBytes_20116 verifies that SchemaValidate
// and strict CompileConfig measure decoded bytes: valid Junos $9$ RIP keys
// whose plaintext is <=16 bytes commit cleanly, while >16-byte multibyte keys
// (e.g. 9 'é' runes = 18 UTF-8 bytes) are rejected by both gates and warned
// on lenient load.
func TestRIPAuthKeyJunos9AndMultibyteBytes_20116(t *testing.T) {
	t.Run("valid_junos9_commits_global_and_vrf", func(t *testing.T) {
		for _, lines := range [][]string{
			{
				"set protocols rip authentication-type md5",
				"set protocols rip authentication-key \"" + junos9Blob15051 + "\"",
				"set protocols rip neighbor ge-0/0/1",
			},
			{
				"set routing-instances VRF-A instance-type vrf",
				"set routing-instances VRF-A protocols rip authentication-type md5",
				"set routing-instances VRF-A protocols rip authentication-key \"" + junos9Blob15051 + "\"",
				"set routing-instances VRF-A protocols rip neighbor ge-0/0/1",
			},
		} {
			tree := flatTreeFromSets(t, lines...)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate rejected valid $9$ RIP key: %v", err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig rejected valid $9$ RIP key: %v", err)
			}
			var got string
			if cfg.Protocols.RIP != nil {
				got = cfg.Protocols.RIP.AuthKey.Reveal()
			} else if len(cfg.RoutingInstances) > 0 && cfg.RoutingInstances[0].RIP != nil {
				got = cfg.RoutingInstances[0].RIP.AuthKey.Reveal()
			}
			if got != junos9Plain15051 {
				t.Fatalf("decoded RIP AuthKey = %q, want %q", got, junos9Plain15051)
			}
		}
	})

	t.Run("multibyte_18_bytes_rejected_strict_and_schema", func(t *testing.T) {
		key18 := strings.Repeat("é", 9) // 9 runes, 18 UTF-8 bytes
		tree := flatTreeFromSets(t,
			"set protocols rip authentication-type md5",
			`set protocols rip authentication-key "`+key18+`"`,
			"set protocols rip neighbor ge-0/0/1",
		)
		if err := SchemaValidate(tree); err == nil || !strings.Contains(err.Error(), "18 bytes") {
			t.Fatalf("SchemaValidate: got err=%v, want 18-byte rejection", err)
		}
		if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "18 bytes") {
			t.Fatalf("CompileConfig: got err=%v, want 18-byte rejection", err)
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient rejected: %v", err)
		}
		var warned bool
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "18 bytes") && strings.Contains(w, "16-byte") {
				warned = true
			}
		}
		if !warned {
			t.Fatalf("expected 18-byte warning on lenient compile, got %v", cfg.Warnings)
		}
	})

	t.Run("overlong_junos9_17_decoded_bytes_rejected_strict_and_schema", func(t *testing.T) {
		blob17 := encodeJunos9ForTest19296(t, strings.Repeat("a", 17))
		tree := flatTreeFromSets(t,
			"set protocols rip authentication-type md5",
			`set protocols rip authentication-key "`+blob17+`"`,
			"set protocols rip neighbor ge-0/0/1",
		)
		if err := SchemaValidate(tree); err == nil || !strings.Contains(err.Error(), "17 bytes") {
			t.Fatalf("SchemaValidate: got err=%v, want 17-byte rejection", err)
		}
		if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "17 bytes") {
			t.Fatalf("CompileConfig: got err=%v, want 17-byte rejection", err)
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient rejected: %v", err)
		}
		var warned bool
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "17 bytes") && strings.Contains(w, "16-byte") {
				warned = true
			}
		}
		if !warned {
			t.Fatalf("expected 17-byte warning on lenient compile, got %v", cfg.Warnings)
		}
	})
}
