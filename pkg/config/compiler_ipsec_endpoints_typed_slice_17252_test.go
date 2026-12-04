package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func compileSetLines17252(t *testing.T, lines []string) *Config {
	t.Helper()
	tree := &ConfigTree{}
	for _, line := range lines {
		path, err := ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	return cfg
}

// TestIPsecGatewayAddressesTypedSliceAndProjection17252 verifies that
// IPsecGateway.Addresses captures every peer endpoint in authored order with
// duplicates dropped, and keeps the deprecated Address projection equal to
// strings.Join(Addresses, ",").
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
			cfg := compileSetLines17252(t, lines)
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
}

// TestIPsecVPNGatewayRefVsInlineEndpoints17252 verifies that compile-time
// resolution splits IPsecVPN.Gateway once into GatewayRef (defined gateway,
// independent of authoring order) vs InlineEndpoints (legacy inline endpoint
// list, authored order, deduped), leaving both empty for omitted or dangling
// gateway specs.
func TestIPsecVPNGatewayRefVsInlineEndpoints17252(t *testing.T) {
	t.Run("named gateway authored after vpn resolves GatewayRef", func(t *testing.T) {
		// VPN references gw1 BEFORE security ike gateway gw1 is declared.
		cfg := compileSetLines17252(t, []string{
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
		})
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

	t.Run("legacy inline endpoint list populates InlineEndpoints deduped", func(t *testing.T) {
		cfg := compileSetLines17252(t, []string{
			"set security ipsec vpn inline1 bind-interface st0.0",
			"set security ipsec vpn inline1 ike gateway 203.0.113.2,203.0.113.1,203.0.113.2",
			"set security ipsec vpn inline1 pre-shared-key ascii-text secret",
			"set security ipsec vpn inline1 local-address 198.51.100.10",
		})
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
}

// TestNoSplitIPsecEndpointListOutsideCompilerIPsec17252 pins the #17252
// architectural invariant: SplitIPsecEndpointList must never be called or
// referenced in any non-test Go file under pkg/ outside
// pkg/config/compiler_ipsec.go.
func TestNoSplitIPsecEndpointListOutsideCompilerIPsec17252(t *testing.T) {
	pkgRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve pkg root: %v", err)
	}
	allowed := filepath.Join(pkgRoot, "config", "compiler_ipsec.go")
	fset := token.NewFileSet()
	var violations []string
	var scanned int

	err = filepath.WalkDir(pkgRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		scanned++
		if path == allowed {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		rel, _ := filepath.Rel(pkgRoot, path)
		file, parseErr := parser.ParseFile(fset, path, src, parser.ParseComments)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if ok && id.Name == "SplitIPsecEndpointList" {
				pos := fset.Position(id.Pos())
				violations = append(violations, filepath.ToSlash(rel)+":"+strings.TrimPrefix(pos.String(), path+":")+" (AST ident)")
			}
			return true
		})
		for _, cg := range file.Comments {
			if strings.Contains(cg.Text(), "SplitIPsecEndpointList") {
				pos := fset.Position(cg.Pos())
				violations = append(violations, filepath.ToSlash(rel)+":"+strings.TrimPrefix(pos.String(), path+":")+" (comment)")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", pkgRoot, err)
	}
	if scanned == 0 {
		t.Fatalf("vacuous walk under %s", pkgRoot)
	}
	if len(violations) > 0 {
		t.Fatalf("SplitIPsecEndpointList referenced outside pkg/config/compiler_ipsec.go (#17252):\n  %s",
			strings.Join(violations, "\n  "))
	}
}
