package dhcp

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestClasslessAdmitGateTableInvariants_17329(t *testing.T) {
	gates := ClasslessAdmitGates()
	wantOrder := []struct {
		name        string
		overridable bool
	}{
		{ClasslessGateFencedInventory, false},
		{ClasslessGateFenced, false},
		{ClasslessGateConnected, true},
		{ClasslessGateInventory, true},
		{ClasslessGateUnsafe, true},
		{ClasslessGateOperator, true},
		{ClasslessGateDynamic, true},
	}
	if len(gates) != len(wantOrder) {
		t.Fatalf("gate count = %d, want %d", len(gates), len(wantOrder))
	}
	seenOverridable := false
	for i, want := range wantOrder {
		g := gates[i]
		if g.Name != want.name || g.Overridable != want.overridable {
			t.Errorf("gate[%d] = {%q, overridable=%v}, want {%q, overridable=%v}",
				i, g.Name, g.Overridable, want.name, want.overridable)
		}
		if g.Overridable {
			seenOverridable = true
		} else if seenOverridable {
			t.Errorf("non-overridable gate %q appeared after an overridable gate", g.Name)
		}
		if g.Check == nil {
			t.Errorf("gate %q has nil Check", g.Name)
		}
	}
}

func TestClasslessPrefixCovers_17329(t *testing.T) {
	tests := []struct {
		name                  string
		p                     netip.Prefix
		l                     netip.Prefix
		allowEqualDefaultOnly bool
		want                  bool
	}{
		{
			name: "v4 equal prefix",
			p:    netip.MustParsePrefix("10.0.0.0/8"),
			l:    netip.MustParsePrefix("10.0.0.0/8"),
			want: true,
		},
		{
			name: "v4 broader covers more specific",
			p:    netip.MustParsePrefix("10.0.0.0/8"),
			l:    netip.MustParsePrefix("10.20.0.0/16"),
			want: true,
		},
		{
			name: "v4 learned broader than existing is not covered",
			p:    netip.MustParsePrefix("10.20.0.0/16"),
			l:    netip.MustParsePrefix("10.0.0.0/8"),
			want: false,
		},
		{
			name: "v4 operator default covers /1",
			p:    netip.MustParsePrefix("0.0.0.0/0"),
			l:    netip.MustParsePrefix("0.0.0.0/1"),
			want: true,
		},
		{
			name: "v4 operator default covers /16",
			p:    netip.MustParsePrefix("0.0.0.0/0"),
			l:    netip.MustParsePrefix("10.20.0.0/16"),
			want: true,
		},
		{
			name:                  "v4 dynamic default does not cover more specific",
			p:                     netip.MustParsePrefix("0.0.0.0/0"),
			l:                     netip.MustParsePrefix("10.20.0.0/16"),
			allowEqualDefaultOnly: true,
			want:                  false,
		},
		{
			name:                  "v6 dynamic default does not cover more specific",
			p:                     netip.MustParsePrefix("::/0"),
			l:                     netip.MustParsePrefix("2001:db8::/32"),
			allowEqualDefaultOnly: true,
			want:                  false,
		},
		{
			name:                  "v6 dynamic default covers equal explicit ::/0",
			p:                     netip.MustParsePrefix("::/0"),
			l:                     netip.MustParsePrefix("::/0"),
			allowEqualDefaultOnly: true,
			want:                  true,
		},
		{
			name: "cross-family v4 vs v6 never covers",
			p:    netip.MustParsePrefix("0.0.0.0/0"),
			l:    netip.MustParsePrefix("2001:db8::/32"),
			want: false,
		},
		{
			name: "invalid covering prefix returns false",
			p:    netip.Prefix{},
			l:    netip.MustParsePrefix("10.0.0.0/8"),
			want: false,
		},
		{
			name: "invalid learned prefix returns false",
			p:    netip.MustParsePrefix("10.0.0.0/8"),
			l:    netip.Prefix{},
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClasslessPrefixCovers(tc.p, tc.l, tc.allowEqualDefaultOnly)
			if got != tc.want {
				t.Fatalf("ClasslessPrefixCovers(%v, %v, %v) = %v, want %v",
					tc.p, tc.l, tc.allowEqualDefaultOnly, got, tc.want)
			}
		})
	}
}

func TestEvaluateClasslessAdmitEveryGateRow_17329(t *testing.T) {
	invErr := errors.New("inventory dump failed")
	fenceErr := errors.New("control link missing")

	tests := []struct {
		name             string
		facts            ClasslessAdmitFacts
		wantFalseAdmit   bool
		wantTrueAdmit    bool
		wantGate         string
		wantReason       string
		wantCovering     string
		wantTrueHitCount int
	}{
		{
			name: "fenced-inventory non-overridable",
			facts: ClasslessAdmitFacts{
				Learned:            netip.MustParsePrefix("198.51.100.0/24"),
				FencedInventoryErr: fenceErr,
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    false,
			wantGate:         ClasslessGateFencedInventory,
			wantReason:       fenceErr.Error(),
			wantTrueHitCount: 1,
		},
		{
			name: "fenced connected non-overridable even with connected overlap",
			facts: ClasslessAdmitFacts{
				Learned:   netip.MustParsePrefix("10.77.0.42/32"),
				Fenced:    []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
				Connected: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    false,
			wantGate:         ClasslessGateFenced,
			wantReason:       "10.77.0.0/24",
			wantCovering:     "10.77.0.0/24",
			wantTrueHitCount: 1,
		},
		{
			name: "connected subnet overridable",
			facts: ClasslessAdmitFacts{
				Learned:   netip.MustParsePrefix("192.0.2.42/32"),
				Connected: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateConnected,
			wantReason:       "192.0.2.0/24",
			wantCovering:     "192.0.2.0/24",
			wantTrueHitCount: 1,
		},
		{
			name: "inventory error overridable",
			facts: ClasslessAdmitFacts{
				Learned:      netip.MustParsePrefix("198.51.100.0/24"),
				InventoryErr: invErr,
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateInventory,
			wantReason:       invErr.Error(),
			wantTrueHitCount: 1,
		},
		{
			name: "unsafe broad /1 overridable",
			facts: ClasslessAdmitFacts{
				Learned: netip.MustParsePrefix("0.0.0.0/1"),
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateUnsafe,
			wantReason:       "broad",
			wantTrueHitCount: 1,
		},
		{
			name: "unsafe martian v4 loopback overridable",
			facts: ClasslessAdmitFacts{
				Learned: netip.MustParsePrefix("127.0.0.0/8"),
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateUnsafe,
			wantReason:       "martian",
			wantTrueHitCount: 1,
		},
		{
			name: "unsafe martian v6 link-local overridable",
			facts: ClasslessAdmitFacts{
				Learned: netip.MustParsePrefix("fe80::/64"),
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateUnsafe,
			wantReason:       "martian",
			wantTrueHitCount: 1,
		},
		{
			name: "operator static covers specific overridable",
			facts: ClasslessAdmitFacts{
				Learned:   netip.MustParsePrefix("10.20.0.0/16"),
				Operators: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateOperator,
			wantReason:       "10.0.0.0/8",
			wantCovering:     "10.0.0.0/8",
			wantTrueHitCount: 1,
		},
		{
			name: "dynamic RIB covers specific overridable",
			facts: ClasslessAdmitFacts{
				Learned: netip.MustParsePrefix("10.5.0.0/16"),
				Dynamic: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("10.0.0.0/8"),
				},
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateDynamic,
			wantReason:       "10.0.0.0/8",
			wantCovering:     "10.0.0.0/8",
			wantTrueHitCount: 1,
		},
		{
			name: "dynamic default does not cover specific route",
			facts: ClasslessAdmitFacts{
				Learned: netip.MustParsePrefix("198.51.100.0/24"),
				Dynamic: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			},
			wantFalseAdmit:   true,
			wantTrueAdmit:    true,
			wantTrueHitCount: 0,
		},
		{
			name: "multi-hit broad + operator emits both hits under trust=true",
			facts: ClasslessAdmitFacts{
				Learned:   netip.MustParsePrefix("0.0.0.0/1"),
				Operators: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateUnsafe,
			wantReason:       "broad",
			wantTrueHitCount: 2,
		},
		{
			name: "multi-hit inventory + broad emits both hits under trust=true and stops at inventory under trust=false",
			facts: ClasslessAdmitFacts{
				Learned:      netip.MustParsePrefix("::/0"),
				InventoryErr: invErr,
			},
			wantFalseAdmit:   false,
			wantTrueAdmit:    true,
			wantGate:         ClasslessGateInventory,
			wantReason:       invErr.Error(),
			wantTrueHitCount: 2,
		},
		{
			name: "clean route admitted under both trust=false and trust=true",
			facts: ClasslessAdmitFacts{
				Learned:   netip.MustParsePrefix("198.51.100.0/24"),
				Connected: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
				Operators: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
				Dynamic:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			},
			wantFalseAdmit:   true,
			wantTrueAdmit:    true,
			wantTrueHitCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vFalse := EvaluateClasslessAdmit(tc.facts, false)
			if vFalse.Admit != tc.wantFalseAdmit {
				t.Errorf("trust=false Admit = %v, want %v (verdict=%+v)", vFalse.Admit, tc.wantFalseAdmit, vFalse)
			}
			if vFalse.Gate != tc.wantGate {
				t.Errorf("trust=false Gate = %q, want %q", vFalse.Gate, tc.wantGate)
			}
			if vFalse.Reason != tc.wantReason {
				t.Errorf("trust=false Reason = %q, want %q", vFalse.Reason, tc.wantReason)
			}
			if tc.wantCovering != "" && vFalse.Covering.String() != tc.wantCovering {
				t.Errorf("trust=false Covering = %v, want %s", vFalse.Covering, tc.wantCovering)
			}

			vTrue := EvaluateClasslessAdmit(tc.facts, true)
			if vTrue.Admit != tc.wantTrueAdmit {
				t.Errorf("trust=true Admit = %v, want %v (verdict=%+v)", vTrue.Admit, tc.wantTrueAdmit, vTrue)
			}
			if vTrue.Gate != tc.wantGate {
				t.Errorf("trust=true Gate = %q, want %q", vTrue.Gate, tc.wantGate)
			}
			if len(vTrue.Hits) != tc.wantTrueHitCount {
				t.Errorf("trust=true len(Hits) = %d (%+v), want %d", len(vTrue.Hits), vTrue.Hits, tc.wantTrueHitCount)
			}
		})
	}
}

func TestTrustClasslessOverrideSingleReader_17329(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"true", false},
		{" 1 ", false},
		{"1", true},
	} {
		t.Run("val="+tc.val, func(t *testing.T) {
			t.Setenv(ClasslessTrustOverrideEnv, tc.val)
			if got := TrustClasslessOverride(); got != tc.want {
				t.Fatalf("TrustClasslessOverride(%q) = %v, want %v", tc.val, got, tc.want)
			}
		})
	}
}

// Mutation resistance: deleting the connected gate row from the canonical gate
// table must flip a connected-covered prefix from refused to admitted.
func TestDeleteConnectedGateRowMutation_17329(t *testing.T) {
	facts := ClasslessAdmitFacts{
		Learned:   netip.MustParsePrefix("192.0.2.42/32"),
		Connected: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
	if v := EvaluateClasslessAdmit(facts, false); v.Admit || v.Gate != ClasslessGateConnected {
		t.Fatalf("canonical table must refuse connected overlap: %+v", v)
	}
	withoutConnected := make([]ClasslessAdmitGate, 0, len(classlessAdmitGates)-1)
	for _, g := range classlessAdmitGates {
		if g.Name == ClasslessGateConnected {
			continue
		}
		withoutConnected = append(withoutConnected, g)
	}
	if v := evaluateClasslessAdmitWithGates(facts, false, withoutConnected); !v.Admit {
		t.Fatalf("mutated table without connected row still refused: %+v", v)
	}
}

// Fail-closed guarantees on invalid learned prefix and EvaluateClasslessAdmitGate (#17329).
func TestClasslessAdmitFailClosedInvalidPrefixAndGate_17329(t *testing.T) {
	t.Run("invalid learned prefix refused even under trust=true", func(t *testing.T) {
		for _, trust := range []bool{false, true} {
			v := EvaluateClasslessAdmit(ClasslessAdmitFacts{}, trust)
			if v.Admit || v.Gate != ClasslessGateInvalidPrefix || v.Reason != "invalid prefix" {
				t.Errorf("trust=%v EvaluateClasslessAdmit(invalid) = %+v, want non-overridable invalid-prefix refusal", trust, v)
			}
		}
	})

	t.Run("dhcpDefaultGatewayAcceptable refuses invalid Addr even under override", func(t *testing.T) {
		t.Setenv(ClasslessTrustOverrideEnv, "1")
		if dhcpDefaultGatewayAcceptable(netip.Addr{}, "option-3") {
			t.Fatal("dhcpDefaultGatewayAcceptable accepted invalid zero Addr under override")
		}
	})

	t.Run("EvaluateClasslessAdmitGate unknown gate fails closed even under trust=true", func(t *testing.T) {
		facts := ClasslessAdmitFacts{
			Learned: netip.MustParsePrefix("198.51.100.0/24"),
		}
		for _, trust := range []bool{false, true} {
			v := EvaluateClasslessAdmitGate("nonexistent-gate", facts, trust)
			if v.Admit || v.Gate != ClasslessGateUnknown || v.Reason != "unknown gate" {
				t.Errorf("trust=%v EvaluateClasslessAdmitGate(unknown) = %+v, want non-overridable unknown-gate refusal", trust, v)
			}
		}
	})

	t.Run("EvaluateClasslessAdmitGate preserves non-overridable fences before overridable gate", func(t *testing.T) {
		fenceErr := errors.New("control link missing")
		cases := []struct {
			name     string
			facts    ClasslessAdmitFacts
			wantGate string
		}{
			{
				name: "fenced prefix blocks even when requesting connected gate under trust=true",
				facts: ClasslessAdmitFacts{
					Learned:   netip.MustParsePrefix("10.77.0.42/32"),
					Fenced:    []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
					Connected: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
				},
				wantGate: ClasslessGateFenced,
			},
			{
				name: "fenced inventory error blocks even when requesting connected gate under trust=true",
				facts: ClasslessAdmitFacts{
					Learned:            netip.MustParsePrefix("198.51.100.0/24"),
					FencedInventoryErr: fenceErr,
				},
				wantGate: ClasslessGateFencedInventory,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				v := EvaluateClasslessAdmitGate(ClasslessGateConnected, tc.facts, true)
				if v.Admit || v.Gate != tc.wantGate {
					t.Fatalf("EvaluateClasslessAdmitGate(connected, trust=true) = %+v, want non-overridable refusal at %q", v, tc.wantGate)
				}
			})
		}
	})
}

// Acceptance census (#17329):
//   - zero `if ... trustClassless` branches across pkg/ and cmd/
//   - exactly 1 production string literal and 1 production env read
//     (os.Getenv / os.LookupEnv / syscall.Getenv) for
//     XPF_DHCP_TRUST_CLASSLESS_OVERRIDE outside *_test.go files
func TestClasslessAdmitSingleEnvSourceCensus_17329(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	trustBranchRE := regexp.MustCompile(`(?m)\bif\b[^\n{]*\btrustClassless\b`)

	var (
		branchHits  []string
		literalHits []string
		envReadHits []string
	)
	for _, rootName := range []string{"pkg", "cmd"} {
		absRoot := filepath.Join(repoRoot, rootName)
		err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") {
				return nil
			}
			src, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			rel, _ := filepath.Rel(repoRoot, p)
			rel = filepath.ToSlash(rel)

			// Check `if ... trustClassless` across ALL pkg/ and cmd/ Go files.
			if !strings.HasSuffix(p, "_test.go") && trustBranchRE.Match(src) {
				branchHits = append(branchHits, rel)
			}
			if strings.HasSuffix(p, "_test.go") {
				return nil
			}

			fset := token.NewFileSet()
			f, perr := parser.ParseFile(fset, p, src, 0)
			if perr != nil {
				return perr
			}
			osAliases := map[string]bool{}
			syscallAliases := map[string]bool{}
			for _, imp := range f.Imports {
				impPath, uerr := strconv.Unquote(imp.Path.Value)
				if uerr != nil {
					continue
				}
				local := filepath.Base(impPath)
				if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
					local = imp.Name.Name
				}
				switch impPath {
				case "os":
					osAliases[local] = true
				case "syscall":
					syscallAliases[local] = true
				}
			}

			ast.Inspect(f, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.BasicLit:
					if node.Kind == token.STRING {
						if unquoted, uerr := strconv.Unquote(node.Value); uerr == nil && unquoted == ClasslessTrustOverrideEnv {
							literalHits = append(literalHits, rel)
						}
					}
				case *ast.CallExpr:
					sel, ok := node.Fun.(*ast.SelectorExpr)
					if !ok || len(node.Args) != 1 {
						return true
					}
					pkgIdent, ok := sel.X.(*ast.Ident)
					if !ok {
						return true
					}
					isEnvCall := (osAliases[pkgIdent.Name] && (sel.Sel.Name == "Getenv" || sel.Sel.Name == "LookupEnv")) ||
						(syscallAliases[pkgIdent.Name] && sel.Sel.Name == "Getenv")
					if !isEnvCall {
						return true
					}
					switch arg := node.Args[0].(type) {
					case *ast.Ident:
						if arg.Name == "ClasslessTrustOverrideEnv" || arg.Name == "dhcpClasslessTrustOverrideEnv" {
							envReadHits = append(envReadHits, rel+":"+pkgIdent.Name+"."+sel.Sel.Name+"("+arg.Name+")")
						}
					case *ast.SelectorExpr:
						if arg.Sel.Name == "ClasslessTrustOverrideEnv" {
							envReadHits = append(envReadHits, rel+":"+pkgIdent.Name+"."+sel.Sel.Name+"("+arg.Sel.Name+")")
						}
					case *ast.BasicLit:
						if arg.Kind == token.STRING {
							if unquoted, uerr := strconv.Unquote(arg.Value); uerr == nil && unquoted == ClasslessTrustOverrideEnv {
								envReadHits = append(envReadHits, rel+":"+pkgIdent.Name+"."+sel.Sel.Name+"(literal)")
							}
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", absRoot, err)
		}
	}
	if len(branchHits) != 0 {
		t.Errorf("found forbidden `if ... trustClassless` branch(es): %v", branchHits)
	}
	if len(literalHits) != 1 || literalHits[0] != "pkg/dhcp/classless_admit.go" {
		t.Errorf("production string literals for %s = %v, want [pkg/dhcp/classless_admit.go]",
			ClasslessTrustOverrideEnv, literalHits)
	}
	if len(envReadHits) != 1 || envReadHits[0] != "pkg/dhcp/classless_admit.go:os.Getenv(ClasslessTrustOverrideEnv)" {
		t.Errorf("production env reads for %s = %v, want [pkg/dhcp/classless_admit.go:os.Getenv(ClasslessTrustOverrideEnv)]",
			ClasslessTrustOverrideEnv, envReadHits)
	}
}
