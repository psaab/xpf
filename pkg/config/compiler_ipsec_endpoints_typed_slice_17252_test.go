package config

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// TestIPsecGatewayAddressesTypedSliceAndProjection17252 verifies that
// IPsecGateway.Addresses captures every peer endpoint in authored order with
// duplicates dropped, keeps the deprecated Address projection equal to
// strings.Join(Addresses, ","), and deduplicates legacy fallback reads.
func TestIPsecGatewayAddressesTypedSliceAndProjection17252(t *testing.T) {
	base := []string{
		"set security ike proposal p1 authentication-method pre-shared-keys",
		"set security ike proposal p1 encryption-algorithm aes-256-cbc",
		"set security ike proposal p1 authentication-algorithm sha-256",
		"set security ike proposal p1 dh-group group14",
		"set security ike policy pol1 proposals p1",
		"set security ike policy pol1 pre-shared-key ascii-text secret",
		"set security ike gateway gw1 ike-policy pol1",
		"set security ike gateway gw1 local-address 198.51.100.10",
		"set security ipsec proposal esp1 protocol esp",
		"set security ipsec proposal esp1 encryption-algorithm aes-256-cbc",
		"set security ipsec proposal esp1 authentication-algorithm hmac-sha-256-128",
		"set security ipsec policy epol1 proposals esp1",
		"set security ipsec vpn vpn1 bind-interface st0.0",
		"set security ipsec vpn vpn1 ike gateway gw1",
		"set security ipsec vpn vpn1 ike ipsec-policy epol1",
	}

	cases := []struct {
		name      string
		addrLines []string
		want      []string
	}{
		{
			name: "repeated leaves deduped in authored order",
			addrLines: []string{
				"set security ike gateway gw1 address 203.0.113.2",
				"set security ike gateway gw1 address 198.51.100.1",
				"set security ike gateway gw1 address 203.0.113.2",
			},
			want: []string{"203.0.113.2", "198.51.100.1"},
		},
		{
			name: "bracket list deduped in authored order",
			addrLines: []string{
				"set security ike gateway gw1 address [ 198.51.100.9 2001:db8::1 198.51.100.9 ]",
			},
			want: []string{"198.51.100.9", "2001:db8::1"},
		},
		{
			name: "comma list and cross-container ike+ipsec gateway merge",
			addrLines: []string{
				"set security ike gateway gw1 address 198.51.100.1,198.51.100.2",
				"set security ipsec gateway gw1 address 198.51.100.2",
				"set security ipsec gateway gw1 address 198.51.100.3",
			},
			want: []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(append([]string(nil), base...), tc.addrLines...)
			cfg := compileSetStrict(t, lines...)
			gw := cfg.Security.IPsec.Gateways["gw1"]
			if gw == nil {
				t.Fatalf("gateway gw1 missing")
			}
			if !reflect.DeepEqual(gw.Addresses, tc.want) {
				t.Fatalf("gw.Addresses = %v, want %v", gw.Addresses, tc.want)
			}
			wantJoined := strings.Join(tc.want, ",")
			if gw.Address != wantJoined {
				t.Fatalf("gw.Address = %q, want strings.Join(Addresses, \",\") = %q", gw.Address, wantJoined)
			}
			if !reflect.DeepEqual(gw.EffectiveAddresses(), tc.want) {
				t.Fatalf("gw.EffectiveAddresses() = %v, want %v", gw.EffectiveAddresses(), tc.want)
			}
		})
	}

	t.Run("legacy Address fallback deduplicates and trims", func(t *testing.T) {
		gw := &IPsecGateway{Name: "legacy", Address: " 203.0.113.1 , 203.0.113.2 , 203.0.113.1 "}
		want := []string{"203.0.113.1", "203.0.113.2"}
		if got := gw.EffectiveAddresses(); !reflect.DeepEqual(got, want) {
			t.Fatalf("EffectiveAddresses() = %v, want %v", got, want)
		}
		if got := gw.AddressDisplay(); got != "203.0.113.1,203.0.113.2" {
			t.Fatalf("AddressDisplay() = %q, want %q", got, "203.0.113.1,203.0.113.2")
		}
	})
}

// TestIPsecVPNGatewayRefVsInlineEndpoints17252 verifies that compile-time
// resolution splits IPsecVPN.Gateway once into GatewayRef (defined gateway,
// independent of authoring order) vs InlineEndpoints (legacy inline endpoint
// list, authored order, deduped), leaving both empty for omitted or dangling
// gateway specs, plus fail-closed precedence and display helpers.
func TestIPsecVPNGatewayRefVsInlineEndpoints17252(t *testing.T) {
	t.Run("named gateway authored after vpn resolves GatewayRef", func(t *testing.T) {
		// VPN references gw1 BEFORE security ike gateway gw1 is declared.
		cfg := compileSetStrict(t,
			"set security ipsec proposal esp1 protocol esp",
			"set security ipsec proposal esp1 encryption-algorithm aes-256-cbc",
			"set security ipsec proposal esp1 authentication-algorithm hmac-sha-256-128",
			"set security ipsec policy epol1 proposals esp1",
			"set security ipsec vpn vpn1 bind-interface st0.0",
			"set security ipsec vpn vpn1 ike gateway gw1",
			"set security ipsec vpn vpn1 ike ipsec-policy epol1",
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy pol1 proposals p1",
			"set security ike policy pol1 pre-shared-key ascii-text secret",
			"set security ike gateway gw1 ike-policy pol1",
			"set security ike gateway gw1 address 198.51.100.1",
			"set security ike gateway gw1 local-address 198.51.100.10",
		)
		vpn := cfg.Security.IPsec.VPNs["vpn1"]
		if vpn == nil {
			t.Fatal("vpn1 missing")
		}
		if vpn.GatewayRef != "gw1" {
			t.Fatalf("vpn.GatewayRef = %q, want %q", vpn.GatewayRef, "gw1")
		}
		if len(vpn.InlineEndpoints) != 0 {
			t.Fatalf("vpn.InlineEndpoints = %v, want empty for named gateway", vpn.InlineEndpoints)
		}
		if vpn.Gateway != "gw1" {
			t.Fatalf("deprecated vpn.Gateway = %q, want %q", vpn.Gateway, "gw1")
		}
		gwName, gw, inline := cfg.Security.IPsec.ResolveVPNGateway(vpn)
		if gwName != "gw1" || gw == nil || len(inline) != 0 {
			t.Fatalf("ResolveVPNGateway = (%q, %v, %v), want (gw1, non-nil, nil)", gwName, gw, inline)
		}
	})

	t.Run("gateway literally named like an IP or FQDN takes precedence over inline parsing", func(t *testing.T) {
		lines := []string{
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy pol1 proposals p1",
			"set security ike policy pol1 pre-shared-key ascii-text secret",
			"set security ike gateway peer.example.com ike-policy pol1",
			"set security ike gateway peer.example.com address 198.51.100.55",
			"set security ike gateway peer.example.com local-address 198.51.100.10",
			"set security ipsec vpn v1 bind-interface st0.0",
			"set security ipsec vpn v1 ike gateway peer.example.com",
		}
		// Since #19435 validateIPsecSectionNamesStrict gates gateway names too
		// ('.' breaks strongSwan section parsing, docs/log/9495.md), so strict
		// commit refuses a dotted gateway name while tolerant load / peer-sync
		// keeps the persisted object and still gives it precedence over inline.
		tree := parseSetCommands(t, lines...)
		if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "security ike gateway") {
			t.Fatalf("strict commit must refuse dotted gateway name peer.example.com (#19435), got %v", err)
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		vpn := cfg.Security.IPsec.VPNs["v1"]
		if vpn == nil {
			t.Fatal("v1 missing")
		}
		if vpn.GatewayRef != "peer.example.com" {
			t.Fatalf("vpn.GatewayRef = %q, want %q (defined gateway wins over inline)", vpn.GatewayRef, "peer.example.com")
		}
		if len(vpn.InlineEndpoints) != 0 {
			t.Fatalf("vpn.InlineEndpoints = %v, want empty when gateway object matches name", vpn.InlineEndpoints)
		}
		gwName, gw, inline := cfg.Security.IPsec.ResolveVPNGateway(vpn)
		if gwName != "peer.example.com" || gw == nil || len(inline) != 0 {
			t.Fatalf("ResolveVPNGateway = (%q, %v, %v), want named gateway", gwName, gw, inline)
		}
	})

	t.Run("legacy inline endpoint list populates InlineEndpoints deduped", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set security ipsec vpn inline1 bind-interface st0.0",
			"set security ipsec vpn inline1 ike gateway 203.0.113.2,203.0.113.1,203.0.113.2",
			"set security ipsec vpn inline1 pre-shared-key ascii-text secret",
			"set security ipsec vpn inline1 local-address 198.51.100.10",
		)
		vpn := cfg.Security.IPsec.VPNs["inline1"]
		if vpn == nil {
			t.Fatal("inline1 missing")
		}
		if vpn.GatewayRef != "" {
			t.Fatalf("vpn.GatewayRef = %q, want empty for inline endpoint", vpn.GatewayRef)
		}
		want := []string{"203.0.113.2", "203.0.113.1"}
		if !reflect.DeepEqual(vpn.InlineEndpoints, want) {
			t.Fatalf("vpn.InlineEndpoints = %v, want %v", vpn.InlineEndpoints, want)
		}
		gwName, gw, inline := cfg.Security.IPsec.ResolveVPNGateway(vpn)
		if gwName != "" || gw != nil || !reflect.DeepEqual(inline, want) {
			t.Fatalf("ResolveVPNGateway = (%q, %v, %v), want (\"\", nil, %v)", gwName, gw, inline, want)
		}
	})

	t.Run("dangling gateway name leaves GatewayRef and InlineEndpoints empty on lenient load", func(t *testing.T) {
		tree := &ConfigTree{}
		for _, line := range []string{
			"set security ipsec vpn bad1 bind-interface st0.0",
			"set security ipsec vpn bad1 ike gateway no-such-gw",
			"set security ipsec vpn bad1 pre-shared-key ascii-text secret",
		} {
			path, err := ParseSetCommand(line)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", line, err)
			}
			if err := tree.SetPath(path); err != nil {
				t.Fatalf("SetPath(%q): %v", line, err)
			}
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		vpn := cfg.Security.IPsec.VPNs["bad1"]
		if vpn == nil {
			t.Fatal("bad1 missing")
		}
		if vpn.GatewayRef != "" || len(vpn.InlineEndpoints) != 0 {
			t.Fatalf("dangling gateway must leave GatewayRef/InlineEndpoints empty, got ref=%q inline=%v", vpn.GatewayRef, vpn.InlineEndpoints)
		}
		if vpn.Gateway != "no-such-gw" {
			t.Fatalf("deprecated vpn.Gateway = %q, want %q", vpn.Gateway, "no-such-gw")
		}
		gwName, gw, inline := cfg.Security.IPsec.ResolveVPNGateway(vpn)
		if gwName != "" || gw != nil || len(inline) != 0 {
			t.Fatalf("ResolveVPNGateway(dangling) = (%q, %v, %v), want empty", gwName, gw, inline)
		}
	})

	t.Run("missing GatewayRef fails closed without falling through to InlineEndpoints or Gateway", func(t *testing.T) {
		ipsec := &IPsecConfig{
			Gateways: map[string]*IPsecGateway{
				"real-gw": {Name: "real-gw", Addresses: []string{"198.51.100.1"}},
			},
		}
		vpn := &IPsecVPN{
			Name:            "v1",
			GatewayRef:      "missing-gw",
			InlineEndpoints: []string{"203.0.113.1"},
			Gateway:         "real-gw",
		}
		gwName, gw, inline := ipsec.ResolveVPNGateway(vpn)
		if gwName != "" || gw != nil || len(inline) != 0 {
			t.Fatalf("dangling GatewayRef must fail closed, got (%q, %v, %v)", gwName, gw, inline)
		}
		if got := vpn.RawGatewaySpec(); got != "missing-gw" {
			t.Fatalf("RawGatewaySpec() = %q, want %q", got, "missing-gw")
		}
	})

	t.Run("display helpers work with deprecated fields empty", func(t *testing.T) {
		gw := &IPsecGateway{Name: "gw", Addresses: []string{"198.51.100.1", "198.51.100.2"}}
		if got := gw.AddressDisplay(); got != "198.51.100.1,198.51.100.2" {
			t.Fatalf("AddressDisplay() = %q, want %q", got, "198.51.100.1,198.51.100.2")
		}
		vpnRef := &IPsecVPN{Name: "v1", GatewayRef: "gw"}
		if got := vpnRef.RawGatewaySpec(); got != "gw" {
			t.Fatalf("vpnRef.RawGatewaySpec() = %q, want %q", got, "gw")
		}
		if got := vpnRef.EffectiveGatewayDisplay(); got != "gw" {
			t.Fatalf("vpnRef.EffectiveGatewayDisplay() = %q, want %q", got, "gw")
		}
		vpnInline := &IPsecVPN{Name: "v2", InlineEndpoints: []string{"203.0.113.1", "203.0.113.2"}}
		if got := vpnInline.RawGatewaySpec(); got != "203.0.113.1,203.0.113.2" {
			t.Fatalf("vpnInline.RawGatewaySpec() = %q, want %q", got, "203.0.113.1,203.0.113.2")
		}
		if got := vpnInline.EffectiveGatewayDisplay(); got != "203.0.113.1,203.0.113.2" {
			t.Fatalf("vpnInline.EffectiveGatewayDisplay() = %q, want %q", got, "203.0.113.1,203.0.113.2")
		}
	})
}

// TestIPsecEndpointHelpersDoNotAliasBackingSlices17252 pins that mutating the
// slices returned by EffectiveAddresses and ResolveVPNGateway never corrupts
// the compiled IPsecGateway.Addresses or IPsecVPN.InlineEndpoints state.
func TestIPsecEndpointHelpersDoNotAliasBackingSlices17252(t *testing.T) {
	gw := &IPsecGateway{
		Name:      "gw",
		Addresses: []string{"198.51.100.1", "198.51.100.2"},
		Address:   "198.51.100.1,198.51.100.2",
	}
	gotAddrs := gw.EffectiveAddresses()
	gotAddrs[0] = "192.0.2.99"
	_ = append(gotAddrs, "192.0.2.100")
	if !reflect.DeepEqual(gw.Addresses, []string{"198.51.100.1", "198.51.100.2"}) {
		t.Fatalf("EffectiveAddresses aliased gw.Addresses: %v", gw.Addresses)
	}

	vpn := &IPsecVPN{
		Name:            "inline",
		InlineEndpoints: []string{"203.0.113.1", "203.0.113.2"},
	}
	ipsec := &IPsecConfig{VPNs: map[string]*IPsecVPN{"inline": vpn}}
	_, _, gotInline := ipsec.ResolveVPNGateway(vpn)
	gotInline[0] = "192.0.2.88"
	_ = append(gotInline, "192.0.2.89")
	if !reflect.DeepEqual(vpn.InlineEndpoints, []string{"203.0.113.1", "203.0.113.2"}) {
		t.Fatalf("ResolveVPNGateway aliased vpn.InlineEndpoints: %v", vpn.InlineEndpoints)
	}
}

// TestIPsecVPNMarshalJSONRedactsInlineEndpoints17252 pins that IPsecVPN.MarshalJSON
// leaves ordinary peer IPs/hostnames untouched, redacts credential-bearing URLs
// without mutating the backing slice, and covers both value and pointer forms.
func TestIPsecVPNMarshalJSONRedactsInlineEndpoints17252(t *testing.T) {
	const secret = "SECRET17252JSON"
	orig := []string{
		"198.51.100.1",
		"vpn.example.com",
		"https://user:" + secret + "@peer.example.com/ike?token=" + secret,
	}
	vpn := IPsecVPN{
		Name:            "site",
		InlineEndpoints: append([]string(nil), orig...),
	}
	for _, tc := range []struct {
		name string
		val  any
	}{
		{name: "value", val: vpn},
		{name: "pointer", val: &vpn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.val)
			if err != nil {
				t.Fatalf("json.Marshal(%s): %v", tc.name, err)
			}
			body := string(raw)
			if strings.Contains(body, secret) {
				t.Fatalf("json.Marshal(%s) leaked secret in %s", tc.name, body)
			}
			if !strings.Contains(body, `"198.51.100.1"`) || !strings.Contains(body, `"vpn.example.com"`) {
				t.Fatalf("json.Marshal(%s) unexpectedly altered ordinary endpoints: %s", tc.name, body)
			}
		})
	}
	if !reflect.DeepEqual(vpn.InlineEndpoints, orig) {
		t.Fatalf("MarshalJSON mutated vpn.InlineEndpoints: got %v, want %v", vpn.InlineEndpoints, orig)
	}
}

// TestIPsecPSKIdentityConflictsCommaLocalAddress17252 pins #17772 collision
// detection when a tolerant/direct struct carries a comma-separated localAddress
// whose second element matches another connection's peer-only PSK selector.
func TestIPsecPSKIdentityConflictsCommaLocalAddress17252(t *testing.T) {
	ipsec := &IPsecConfig{
		Gateways: map[string]*IPsecGateway{
			"gw-a": {
				Name:         "gw-a",
				Addresses:    []string{"198.51.100.20"},
				LocalAddress: "198.51.100.1",
			},
			"gw-b": {
				Name:         "gw-b",
				Addresses:    []string{"203.0.113.2"},
				LocalAddress: "198.51.100.2, 198.51.100.20",
			},
		},
		VPNs: map[string]*IPsecVPN{
			"vpn-a": {Name: "vpn-a", GatewayRef: "gw-a", PSK: NewSecret("secret-a")},
			"vpn-b": {Name: "vpn-b", GatewayRef: "gw-b", PSK: NewSecret("secret-b")},
		},
	}
	conflicts := IPsecPSKIdentityConflicts(ipsec)
	found := false
	for _, c := range conflicts {
		if c.Kind == "peer-selector-is-other-local-identity" && c.Identity == "198.51.100.20" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected peer-selector-is-other-local-identity conflict on comma-separated localAddress 198.51.100.20, got %+v", conflicts)
	}
}

// TestIPsecResponderIdentityWildcardInlineDiagnostic17252 pins that wildcard
// inline gateway spellings (%any, %any6, *, whitespace) report the #16845
// unspecified/wildcard diagnostic rather than the #16708 hostname diagnostic.
func TestIPsecResponderIdentityWildcardInlineDiagnostic17252(t *testing.T) {
	for _, raw := range []string{"%any", "%any6", "*", "   "} {
		t.Run("inline_"+strings.TrimSpace(raw), func(t *testing.T) {
			cfg := &Config{
				Security: SecurityConfig{
					IPsec: IPsecConfig{
						VPNs: map[string]*IPsecVPN{
							"site": {
								Name:    "site",
								Gateway: raw,
								PSK:     NewSecret("site-secret"),
							},
						},
					},
				},
			}
			err := validateIPsecResponderIdentityStrict(cfg)
			if err == nil {
				t.Fatalf("validateIPsecResponderIdentityStrict(%q) = nil, want #16845 error", raw)
			}
			if !strings.Contains(err.Error(), "#16845") {
				t.Fatalf("validateIPsecResponderIdentityStrict(%q) = %v, want #16845 wildcard diagnostic", raw, err)
			}
		})
	}
}

type splitEndpointGuardResult17252 struct {
	scanned     int
	sawAllowed  bool
	sawSentinel bool
	violations  []string
}

func scanSplitIPsecEndpointListRefs17252(roots []string, allowedPath, sentinelPath string) (splitEndpointGuardResult17252, error) {
	fset := token.NewFileSet()
	var res splitEndpointGuardResult17252
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			res.scanned++
			if path == allowedPath {
				res.sawAllowed = true
				return nil
			}
			if sentinelPath != "" && path == sentinelPath {
				res.sawSentinel = true
			}
			src, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			file, parseErr := parser.ParseFile(fset, path, src, parser.ParseComments)
			if parseErr != nil {
				return parseErr
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				rel = path
			}
			prefix := filepath.ToSlash(filepath.Join(filepath.Base(root), rel))
			ast.Inspect(file, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.Ident:
					if node.Name == "SplitIPsecEndpointList" {
						pos := fset.Position(node.Pos())
						res.violations = append(res.violations, prefix+":"+strconv.Itoa(pos.Line)+" (AST ident)")
					}
				case *ast.BasicLit:
					if node.Kind == token.STRING && strings.Contains(node.Value, "SplitIPsecEndpointList") {
						pos := fset.Position(node.Pos())
						res.violations = append(res.violations, prefix+":"+strconv.Itoa(pos.Line)+" (string literal)")
					}
				}
				return true
			})
			for _, cg := range file.Comments {
				if strings.Contains(cg.Text(), "SplitIPsecEndpointList") {
					pos := fset.Position(cg.Pos())
					res.violations = append(res.violations, prefix+":"+strconv.Itoa(pos.Line)+" (comment)")
				}
			}
			return nil
		})
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// TestNoSplitIPsecEndpointListOutsideCompilerIPsec17252 pins the #17252
// architectural invariant: SplitIPsecEndpointList must never be called or
// referenced in any non-test Go file under pkg/, cmd/, or internal/ outside
// pkg/config/compiler_ipsec.go, with a negative self-test on synthetic files.
func TestNoSplitIPsecEndpointListOutsideCompilerIPsec17252(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	roots := []string{
		filepath.Join(repoRoot, "pkg"),
		filepath.Join(repoRoot, "cmd"),
		filepath.Join(repoRoot, "internal"),
	}
	allowed := filepath.Join(repoRoot, "pkg", "config", "compiler_ipsec.go")
	sentinel := filepath.Join(repoRoot, "pkg", "ipsec", "policy.go")

	res, err := scanSplitIPsecEndpointListRefs17252(roots, allowed, sentinel)
	if err != nil {
		t.Fatalf("scan repo: %v", err)
	}
	if res.scanned == 0 || !res.sawAllowed || !res.sawSentinel {
		t.Fatalf("vacuous walk under %s (scanned=%d sawAllowed=%v sawSentinel=%v)",
			repoRoot, res.scanned, res.sawAllowed, res.sawSentinel)
	}
	if len(res.violations) > 0 {
		t.Fatalf("SplitIPsecEndpointList referenced outside pkg/config/compiler_ipsec.go (#17252):\n  %s",
			strings.Join(res.violations, "\n  "))
	}

	// Negative self-test: prove the guard catches var refs, qualified calls,
	// string literals, and comments outside the allowlist.
	t.Run("negative self-test catches synthetic violations", func(t *testing.T) {
		cases := []struct {
			name string
			src  string
		}{
			{
				name: "var-level reference",
				src:  "package p\nvar fn = SplitIPsecEndpointList\n",
			},
			{
				name: "qualified call",
				src:  "package p\nfunc f(s string) []string { return config.SplitIPsecEndpointList(s) }\n",
			},
			{
				name: "comment reference",
				src:  "package p\n// consumers split with SplitIPsecEndpointList\nvar x int\n",
			},
			{
				name: "string literal reference",
				src:  "package p\nconst s = \"SplitIPsecEndpointList\"\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "bad.go"), []byte(tc.src), 0o600); err != nil {
					t.Fatalf("write bad.go: %v", err)
				}
				got, err := scanSplitIPsecEndpointListRefs17252([]string{dir}, filepath.Join(dir, "compiler_ipsec.go"), "")
				if err != nil {
					t.Fatalf("scan synthetic dir: %v", err)
				}
				if len(got.violations) == 0 {
					t.Fatalf("expected violation for %s, got none", tc.name)
				}
			})
		}
	})
}
