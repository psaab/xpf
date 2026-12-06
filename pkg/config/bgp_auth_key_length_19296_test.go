package config

import (
	"strings"
	"testing"
)

// #19296: BGP authentication-key (>80 bytes) and IS-IS authentication-key
// (>254 bytes) must be rejected at strict commit (SchemaValidate and
// CompileConfig), downgraded to warnings on tolerant load/HA-sync (#1960)
// without disclosing the key, and counted in post-$9$-decode bytes (not
// runes or encoded blob length).

func encodeJunos9ForTest19296(t *testing.T, plain string) string {
	t.Helper()
	var out []byte
	out = append(out, junos9Magic...)
	// 'i' is in family 3 (junos9ExtraNum['i'] == 0), so no random salt bytes
	// follow the first character and encoding is deterministic.
	prev := byte('i')
	out = append(out, prev)
	for idx := 0; idx < len(plain); idx++ {
		decode := junos9Encoding[idx%len(junos9Encoding)]
		gaps := make([]byte, len(decode))
		rem := int(plain[idx])
		for j := len(decode) - 1; j >= 0; j-- {
			gaps[j] = byte(rem / decode[j])
			rem %= decode[j]
		}
		for _, g := range gaps {
			nextIdx := (junos9AlphaNum[prev] + int(g) + 1) % len(junos9NumAlpha)
			nb := junos9NumAlpha[nextIdx]
			out = append(out, nb)
			prev = nb
		}
	}
	encoded := string(out)
	got, err := DecodeJunos9Secret(encoded)
	if err != nil || got != plain {
		t.Fatalf("encodeJunos9ForTest19296 roundtrip failed: err=%v gotLen=%d wantLen=%d", err, len(got), len(plain))
	}
	return encoded
}

func TestBGPAuthKeyLengthStrictAndLenient19296(t *testing.T) {
	key80 := strings.Repeat("a", 80)
	key81 := strings.Repeat("b", 81)
	utf8_80 := strings.Repeat("é", 40) // 40 runes, 80 bytes
	utf8_82 := strings.Repeat("é", 41) // 41 runes, 82 bytes
	enc80 := encodeJunos9ForTest19296(t, key80)
	enc81 := encodeJunos9ForTest19296(t, key81)
	if len(enc80) <= MaxBGPAuthKeyLen {
		t.Fatalf("PREMISE: encoded 80-byte $9$ blob len=%d should exceed %d raw bytes", len(enc80), MaxBGPAuthKeyLen)
	}

	for _, tc := range []struct {
		name       string
		lines      []string
		wantStrict bool
		wantBytes  string
	}{
		{"neighbor 80 bytes accepted", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2 authentication-key " + key80,
		}, true, ""},
		{"neighbor 81 bytes rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2 authentication-key " + key81,
		}, false, "81 bytes"},
		{"group 80 bytes accepted", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G authentication-key " + key80,
			"set protocols bgp group G neighbor 10.0.0.2",
		}, true, ""},
		{"group 81 bytes inherited rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G authentication-key " + key81,
			"set protocols bgp group G neighbor 10.0.0.2",
		}, false, "81 bytes"},
		{"group 81 bytes with zero neighbors rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G authentication-key " + key81,
		}, false, "81 bytes"},
		{"group 81 bytes overridden by short neighbor key rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G authentication-key " + key81,
			"set protocols bgp group G neighbor 10.0.0.2 authentication-key shortkey",
		}, false, "81 bytes"},
		{"bgp top-level 80 bytes accepted", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp authentication-key " + key80,
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2",
		}, true, ""},
		{"bgp top-level 81 bytes inherited rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp authentication-key " + key81,
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2",
		}, false, "81 bytes"},
		{"bgp top-level 81 bytes with zero neighbors rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp authentication-key " + key81,
		}, false, "81 bytes"},
		{"bgp top-level 81 bytes overridden by short neighbor key rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp authentication-key " + key81,
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2 authentication-key shortkey",
		}, false, "81 bytes"},
		{"utf8 40 runes 80 bytes accepted", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2 authentication-key \"" + utf8_80 + "\"",
		}, true, ""},
		{"utf8 41 runes 82 bytes rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2 authentication-key \"" + utf8_82 + "\"",
		}, false, "82 bytes"},
		{"junos9 encoded 80-byte plaintext accepted", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2 authentication-key \"" + enc80 + "\"",
		}, true, ""},
		{"junos9 encoded 81-byte plaintext rejected", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2 authentication-key \"" + enc81 + "\"",
		}, false, "81 bytes"},
		{"routing-instance neighbor 81 bytes rejected", []string{
			"set routing-instances VR1 instance-type virtual-router",
			"set routing-instances VR1 protocols bgp local-as 65010",
			"set routing-instances VR1 protocols bgp group G peer-as 65011",
			"set routing-instances VR1 protocols bgp group G neighbor 10.0.0.2 authentication-key " + key81,
		}, false, "81 bytes"},
		{"routing-instance top-level 81 bytes zero neighbors rejected", []string{
			"set routing-instances VR1 instance-type virtual-router",
			"set routing-instances VR1 protocols bgp local-as 65010",
			"set routing-instances VR1 protocols bgp authentication-key " + key81,
		}, false, "81 bytes"},
		{"routing-instance neighbor 80 bytes accepted", []string{
			"set routing-instances VR1 instance-type virtual-router",
			"set routing-instances VR1 protocols bgp local-as 65010",
			"set routing-instances VR1 protocols bgp group G peer-as 65011",
			"set routing-instances VR1 protocols bgp group G neighbor 10.0.0.2 authentication-key " + key80,
		}, true, ""},
		{"apply-groups inherited 81 bytes rejected", []string{
			"set groups BGP-AUTH protocols bgp group G authentication-key " + key81,
			"set apply-groups BGP-AUTH",
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2",
		}, false, "81 bytes"},
		{"apply-groups inherited 80 bytes accepted", []string{
			"set groups BGP-AUTH protocols bgp group G authentication-key " + key80,
			"set apply-groups BGP-AUTH",
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2",
		}, true, ""},
		{"no auth control accepted", []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			"set protocols bgp group G neighbor 10.0.0.2",
		}, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := flatTreeFromSets(t, tc.lines...)
			// 1. SchemaValidate (strict CheckText/commit-check surface)
			sErr := SchemaValidate(tree)
			if (sErr == nil) != tc.wantStrict {
				t.Fatalf("SchemaValidate accepted=%v, want %v (err=%v)", sErr == nil, tc.wantStrict, sErr)
			}
			if !tc.wantStrict {
				for _, want := range []string{"80", tc.wantBytes, "19296"} {
					if !strings.Contains(sErr.Error(), want) {
						t.Errorf("SchemaValidate error missing %q: %v", want, sErr)
					}
				}
				for _, secret := range []string{key81, utf8_82, enc81} {
					if strings.Contains(sErr.Error(), secret) {
						t.Errorf("SchemaValidate error leaks key: %v", sErr)
					}
				}
			}

			// 2. CompileConfig (strict compiled backstop)
			_, strictErr := CompileConfig(flatTreeFromSets(t, tc.lines...))
			if (strictErr == nil) != tc.wantStrict {
				t.Fatalf("CompileConfig accepted=%v, want %v (err=%v)", strictErr == nil, tc.wantStrict, strictErr)
			}
			if !tc.wantStrict {
				for _, want := range []string{"80", tc.wantBytes, "19296"} {
					if !strings.Contains(strictErr.Error(), want) {
						t.Errorf("CompileConfig error missing %q: %v", want, strictErr)
					}
				}
				for _, secret := range []string{key81, utf8_82, enc81} {
					if strings.Contains(strictErr.Error(), secret) {
						t.Errorf("CompileConfig error leaks key: %v", strictErr)
					}
				}
			}

			// 3. CompileConfigLenient (tolerant load/HA-sync boots and warns)
			lenientCfg, lenientErr := CompileConfigLenient(flatTreeFromSets(t, tc.lines...))
			if lenientErr != nil {
				t.Fatalf("CompileConfigLenient rejected (#1960): %v", lenientErr)
			}
			var count19296 int
			for _, w := range lenientCfg.Warnings {
				if strings.Contains(w, "19296") {
					if !tc.wantStrict && !strings.Contains(w, tc.wantBytes) {
						t.Errorf("lenient #19296 warning missing %q: %q", tc.wantBytes, w)
					}
					count19296++
				}
				for _, secret := range []string{key81, utf8_82, enc81} {
					if strings.Contains(w, secret) {
						t.Errorf("lenient warning leaks key: %q", w)
					}
				}
			}
			wantCount := 0
			if !tc.wantStrict {
				wantCount = 1
			}
			if count19296 != wantCount {
				t.Errorf("lenient #19296 warning count=%d, want %d; warnings=%v", count19296, wantCount, lenientCfg.Warnings)
			}
		})
	}
}

func TestISISAuthKeyLengthStrictAndLenient19296(t *testing.T) {
	key254 := strings.Repeat("a", 254)
	key255 := strings.Repeat("b", 255)
	utf8_254 := strings.Repeat("é", 127) // 127 runes, 254 bytes
	utf8_256 := strings.Repeat("é", 128) // 128 runes, 256 bytes
	enc254 := encodeJunos9ForTest19296(t, key254)
	enc255 := encodeJunos9ForTest19296(t, key255)

	for _, tc := range []struct {
		name       string
		lines      []string
		wantStrict bool
		wantBytes  string
	}{
		{"global 254 bytes accepted", []string{
			"set protocols isis authentication-type md5",
			"set protocols isis authentication-key " + key254,
		}, true, ""},
		{"global 255 bytes rejected", []string{
			"set protocols isis authentication-type md5",
			"set protocols isis authentication-key " + key255,
		}, false, "255 bytes"},
		{"interface 254 bytes accepted", []string{
			"set protocols isis net 49.0001.0100.0000.0001.00",
			"set protocols isis interface ge-0/0/1.0 authentication-type md5",
			"set protocols isis interface ge-0/0/1.0 authentication-key " + key254,
		}, true, ""},
		{"interface 255 bytes rejected", []string{
			"set protocols isis net 49.0001.0100.0000.0001.00",
			"set protocols isis interface ge-0/0/1.0 authentication-type md5",
			"set protocols isis interface ge-0/0/1.0 authentication-key " + key255,
		}, false, "255 bytes"},
		{"utf8 127 runes 254 bytes accepted", []string{
			"set protocols isis authentication-type md5",
			"set protocols isis authentication-key \"" + utf8_254 + "\"",
		}, true, ""},
		{"utf8 128 runes 256 bytes rejected", []string{
			"set protocols isis authentication-type md5",
			"set protocols isis authentication-key \"" + utf8_256 + "\"",
		}, false, "256 bytes"},
		{"junos9 encoded 254-byte plaintext accepted", []string{
			"set protocols isis authentication-type md5",
			"set protocols isis authentication-key \"" + enc254 + "\"",
		}, true, ""},
		{"junos9 encoded 255-byte plaintext rejected", []string{
			"set protocols isis authentication-type md5",
			"set protocols isis authentication-key \"" + enc255 + "\"",
		}, false, "255 bytes"},
		{"routing-instance global 255 bytes rejected", []string{
			"set routing-instances VR1 instance-type virtual-router",
			"set routing-instances VR1 protocols isis authentication-type md5",
			"set routing-instances VR1 protocols isis authentication-key " + key255,
		}, false, "255 bytes"},
		{"routing-instance interface 255 bytes rejected", []string{
			"set routing-instances VR1 instance-type virtual-router",
			"set routing-instances VR1 protocols isis net 49.0001.0100.0000.0001.00",
			"set routing-instances VR1 protocols isis interface ge-0/0/1.0 authentication-type md5",
			"set routing-instances VR1 protocols isis interface ge-0/0/1.0 authentication-key " + key255,
		}, false, "255 bytes"},
		{"routing-instance interface 254 bytes accepted", []string{
			"set routing-instances VR1 instance-type virtual-router",
			"set routing-instances VR1 protocols isis net 49.0001.0100.0000.0001.00",
			"set routing-instances VR1 protocols isis interface ge-0/0/1.0 authentication-type md5",
			"set routing-instances VR1 protocols isis interface ge-0/0/1.0 authentication-key " + key254,
		}, true, ""},
		{"apply-groups inherited 255 bytes rejected", []string{
			"set groups ISIS-AUTH protocols isis authentication-type md5",
			"set groups ISIS-AUTH protocols isis authentication-key " + key255,
			"set apply-groups ISIS-AUTH",
		}, false, "255 bytes"},
		{"apply-groups inherited 254 bytes accepted", []string{
			"set groups ISIS-AUTH protocols isis authentication-type md5",
			"set groups ISIS-AUTH protocols isis authentication-key " + key254,
			"set apply-groups ISIS-AUTH",
		}, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := flatTreeFromSets(t, tc.lines...)
			sErr := SchemaValidate(tree)
			if (sErr == nil) != tc.wantStrict {
				t.Fatalf("SchemaValidate accepted=%v, want %v (err=%v)", sErr == nil, tc.wantStrict, sErr)
			}
			if !tc.wantStrict {
				for _, want := range []string{"254", tc.wantBytes, "19296"} {
					if !strings.Contains(sErr.Error(), want) {
						t.Errorf("SchemaValidate error missing %q: %v", want, sErr)
					}
				}
				for _, secret := range []string{key255, utf8_256, enc255} {
					if strings.Contains(sErr.Error(), secret) {
						t.Errorf("SchemaValidate error leaks key: %v", sErr)
					}
				}
			}

			_, strictErr := CompileConfig(flatTreeFromSets(t, tc.lines...))
			if (strictErr == nil) != tc.wantStrict {
				t.Fatalf("CompileConfig accepted=%v, want %v (err=%v)", strictErr == nil, tc.wantStrict, strictErr)
			}
			if !tc.wantStrict {
				for _, want := range []string{"254", tc.wantBytes, "19296"} {
					if !strings.Contains(strictErr.Error(), want) {
						t.Errorf("CompileConfig error missing %q: %v", want, strictErr)
					}
				}
				for _, secret := range []string{key255, utf8_256, enc255} {
					if strings.Contains(strictErr.Error(), secret) {
						t.Errorf("CompileConfig error leaks key: %v", strictErr)
					}
				}
			}

			lenientCfg, lenientErr := CompileConfigLenient(flatTreeFromSets(t, tc.lines...))
			if lenientErr != nil {
				t.Fatalf("CompileConfigLenient rejected (#1960): %v", lenientErr)
			}
			var count19296 int
			for _, w := range lenientCfg.Warnings {
				if strings.Contains(w, "19296") {
					if !tc.wantStrict && !strings.Contains(w, tc.wantBytes) {
						t.Errorf("lenient #19296 warning missing %q: %q", tc.wantBytes, w)
					}
					count19296++
				}
				for _, secret := range []string{key255, utf8_256, enc255} {
					if strings.Contains(w, secret) {
						t.Errorf("lenient warning leaks key: %q", w)
					}
				}
			}
			wantCount := 0
			if !tc.wantStrict {
				wantCount = 1
			}
			if count19296 != wantCount {
				t.Errorf("lenient #19296 warning count=%d, want %d; warnings=%v", count19296, wantCount, lenientCfg.Warnings)
			}
		})
	}
}

func TestBGPAndISISKeyLengthValidatorsAndOpts19296(t *testing.T) {
	if !lenientCompileOpts().lenientBGPAuthKeyLength19296 {
		t.Fatal("lenientBGPAuthKeyLength19296 not set in lenientCompileOpts()")
	}
	if !lenientCompileOpts().lenientISISAuthKeyLength19296 {
		t.Fatal("lenientISISAuthKeyLength19296 not set in lenientCompileOpts()")
	}
	if err := ValidateBGPAuthKeyLength(""); err == nil {
		t.Error("ValidateBGPAuthKeyLength accepted empty string")
	}
	if err := ValidateBGPAuthKeyLength(strings.Repeat("x", 80)); err != nil {
		t.Errorf("ValidateBGPAuthKeyLength rejected 80 bytes: %v", err)
	}
	if err := ValidateBGPAuthKeyLength(strings.Repeat("x", 81)); err == nil || !strings.Contains(err.Error(), "81 bytes") {
		t.Errorf("ValidateBGPAuthKeyLength(81) = %v, want 81-byte refusal", err)
	}
	if err := ValidateISISAuthKeyLength(""); err == nil {
		t.Error("ValidateISISAuthKeyLength accepted empty string")
	}
	if err := ValidateISISAuthKeyLength(strings.Repeat("x", 254)); err != nil {
		t.Errorf("ValidateISISAuthKeyLength rejected 254 bytes: %v", err)
	}
	if err := ValidateISISAuthKeyLength(strings.Repeat("x", 255)); err == nil || !strings.Contains(err.Error(), "255 bytes") {
		t.Errorf("ValidateISISAuthKeyLength(255) = %v, want 255-byte refusal", err)
	}
}

func TestBGPAndISISInactiveAndProvenanceAndSymbols19296(t *testing.T) {
	key81 := strings.Repeat("b", 81)
	key255 := strings.Repeat("c", 255)

	t.Run("inactive statements accepted cleanly", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"inactive bgp neighbor key >80B", `protocols { bgp { local-as 65001; group G { peer-as 65002; neighbor 10.0.0.2 { inactive: authentication-key "` + key81 + `"; } } } }`},
			{"inactive bgp top-level key >80B", `protocols { bgp { local-as 65001; inactive: authentication-key "` + key81 + `"; group G { peer-as 65002; neighbor 10.0.0.2; } } }`},
			{"inactive isis global key >254B", `protocols { isis { inactive: authentication-type md5; inactive: authentication-key "` + key255 + `"; } }`},
			{"inactive isis interface key >254B", `protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/1.0 { inactive: authentication-type md5; inactive: authentication-key "` + key255 + `"; } } }`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree, perrs := NewParser(tc.src).Parse()
				if len(perrs) > 0 {
					t.Fatalf("parse: %v", perrs)
				}
				if err := SchemaValidate(tree); err != nil {
					t.Fatalf("SchemaValidate rejected inactive statement: %v", err)
				}
				cfg, err := CompileConfig(tree)
				if err != nil {
					t.Fatalf("CompileConfig rejected inactive statement: %v", err)
				}
				for _, w := range cfg.Warnings {
					if strings.Contains(w, "19296") {
						t.Errorf("inactive statement drew #19296 warning: %q", w)
					}
				}
			})
		}
	})

	t.Run("Junos9Decoded $9$-prefixed plaintext not double-decoded", func(t *testing.T) {
		// Valid $9$ blob whose decoded plaintext itself starts with "$9$":
		// <=80B / <=254B must be accepted without re-decoding; >80B / >254B rejected.
		plainBGP80 := "$9$" + strings.Repeat("x", 77)    // 80 bytes
		plainBGP81 := "$9$" + strings.Repeat("x", 78)    // 81 bytes
		plainISIS254 := "$9$" + strings.Repeat("y", 251) // 254 bytes
		plainISIS255 := "$9$" + strings.Repeat("y", 252) // 255 bytes

		okTree := flatTreeFromSets(t,
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			`set protocols bgp group G neighbor 10.0.0.2 authentication-key "`+encodeJunos9ForTest19296(t, plainBGP80)+`"`,
			"set protocols isis authentication-type md5",
			`set protocols isis authentication-key "`+encodeJunos9ForTest19296(t, plainISIS254)+`"`,
		)
		if err := SchemaValidate(okTree); err != nil {
			t.Fatalf("SchemaValidate rejected $9$-encoded $9$-prefixed <=bound keys: %v", err)
		}
		if _, err := CompileConfig(okTree); err != nil {
			t.Fatalf("CompileConfig rejected $9$-encoded $9$-prefixed <=bound keys: %v", err)
		}

		badBGPTree := flatTreeFromSets(t,
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			`set protocols bgp group G neighbor 10.0.0.2 authentication-key "`+encodeJunos9ForTest19296(t, plainBGP81)+`"`,
		)
		if err := SchemaValidate(badBGPTree); err == nil || !strings.Contains(err.Error(), "81 bytes") {
			t.Fatalf("SchemaValidate BGP $9$-prefixed 81B = %v, want 81-byte refusal", err)
		}
		if _, err := CompileConfig(badBGPTree); err == nil || !strings.Contains(err.Error(), "81 bytes") {
			t.Fatalf("CompileConfig BGP $9$-prefixed 81B = %v, want 81-byte refusal", err)
		}

		badISISTree := flatTreeFromSets(t,
			"set protocols isis authentication-type md5",
			`set protocols isis authentication-key "`+encodeJunos9ForTest19296(t, plainISIS255)+`"`,
		)
		if err := SchemaValidate(badISISTree); err == nil || !strings.Contains(err.Error(), "255 bytes") {
			t.Fatalf("SchemaValidate IS-IS $9$-prefixed 255B = %v, want 255-byte refusal", err)
		}
		if _, err := CompileConfig(badISISTree); err == nil || !strings.Contains(err.Error(), "255 bytes") {
			t.Fatalf("CompileConfig IS-IS $9$-prefixed 255B = %v, want 255-byte refusal", err)
		}
	})

	t.Run("Junos9Undecodable malformed >bound blob on lenient emits #15051 only", func(t *testing.T) {
		badJ9BGP := "$9$" + strings.Repeat("!", 90)
		badJ9ISIS := "$9$" + strings.Repeat("!", 260)
		tree := flatTreeFromSets(t,
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			`set protocols bgp group G neighbor 10.0.0.2 authentication-key "`+badJ9BGP+`"`,
			"set protocols isis authentication-type md5",
			`set protocols isis authentication-key "`+badJ9ISIS+`"`,
		)
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		var saw15051 int
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "15051") {
				saw15051++
			}
			if strings.Contains(w, "19296") {
				t.Errorf("malformed $9$ blob drew spurious #19296 warning: %q", w)
			}
		}
		if saw15051 < 2 {
			t.Errorf("expected >=2 #15051 warnings, got %d; warnings=%v", saw15051, cfg.Warnings)
		}
	})

	t.Run("printable ASCII punctuation and leading digits accepted under ValueIdentifier", func(t *testing.T) {
		symKey := `0!@#$%^&*()-_=+[]|:,.?/~`
		tree := flatTreeFromSets(t,
			"set protocols bgp local-as 65001",
			"set protocols bgp group G peer-as 65002",
			`set protocols bgp group G neighbor 10.0.0.2 authentication-key "`+symKey+`"`,
			"set protocols isis authentication-type md5",
			`set protocols isis authentication-key "`+symKey+`"`,
		)
		if err := SchemaValidate(tree); err != nil {
			t.Fatalf("SchemaValidate rejected printable ASCII punctuation key: %v", err)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig rejected printable ASCII punctuation key: %v", err)
		}
		if got := cfg.Protocols.BGP.Neighbors[0].AuthPassword.Reveal(); got != symKey {
			t.Errorf("BGP key = %q, want %q", got, symKey)
		}
		if got := cfg.Protocols.ISIS.AuthKey.Reveal(); got != symKey {
			t.Errorf("IS-IS key = %q, want %q", got, symKey)
		}
	})

	t.Run("duplicate zero-neighbor BGP blocks dedupe lenient #19296 warning", func(t *testing.T) {
		src := `protocols {
			bgp { local-as 65001; authentication-key "` + key81 + `"; }
			bgp { authentication-key "` + key81 + `"; }
		}`
		tree, perrs := NewParser(src).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse: %v", perrs)
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		var count19296 int
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "19296") {
				count19296++
			}
		}
		if count19296 != 1 {
			t.Errorf("duplicate zero-neighbor bgp blocks emitted %d #19296 warnings, want 1; warnings=%v", count19296, cfg.Warnings)
		}
	})
}
