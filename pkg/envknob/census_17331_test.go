package envknob

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// allowedDeprecatedBPFRXAliases is the strict allowlist of retired BPFRX_*
// environment variable names that may still exist ONLY as a deprecated alias
// passed to envknob.PositiveIntWithAlias. No direct os.Getenv("BPFRX_...")
// or os.LookupEnv("BPFRX_...") call is permitted anywhere in non-test pkg/ or
// cmd/ code (#17331).
var allowedDeprecatedBPFRXAliases = map[string]bool{
	"BPFRX_NEIGHBOR_PROBE_MAX_TARGETS": true,
}

type envKnobSite struct {
	pos      string
	name     string
	viaAlias bool
	callee   string
}

// censusTraversalSentinels pins every known production file reading an XPF_ or
// BPFRX_ env knob so a broken directory walk can never silently report green.
var censusTraversalSentinels = []string{
	"pkg/upgrade/kernel_linux.go",
	"pkg/daemon/daemon.go",
	"pkg/daemon/daemon_neighbor_listener.go",
	"pkg/daemon/daemon_flow.go",
	"pkg/dhcp/dhcpv4.go",
	"pkg/frr/config_render.go",
	"pkg/nfqueue/pipeline_attest_10484.go",
	"cmd/shimverify/main.go",
}

func TestRuntimeEnvironmentInventoryCensus_17331(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err != nil {
		t.Fatalf("repo root %q missing go.mod: %v", repoRoot, err)
	}

	docPath := filepath.Join(repoRoot, "docs", "runtime-environment.md")
	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read %s: %v", docPath, err)
	}
	docText := string(docBytes)

	var sites []envKnobSite
	scanned := map[string]bool{}

	for _, relRoot := range []string{"pkg", "cmd"} {
		absRoot := filepath.Join(repoRoot, relRoot)
		// Group non-test .go files by directory so package-level string consts
		// declared in one file resolve when referenced in another file of the
		// same package.
		dirFiles := map[string][]string{}
		err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			dir := filepath.Dir(path)
			dirFiles[dir] = append(dirFiles[dir], path)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", absRoot, err)
		}

		for _, files := range dirFiles {
			fset := token.NewFileSet()
			parsed := make([]*ast.File, 0, len(files))
			pkgConsts := map[string]string{}
			for _, path := range files {
				f, perr := parser.ParseFile(fset, path, nil, 0)
				if perr != nil {
					t.Fatalf("parse %s: %v", path, perr)
				}
				parsed = append(parsed, f)
				if rel, rerr := filepath.Rel(repoRoot, path); rerr == nil {
					scanned[filepath.ToSlash(rel)] = true
				}
				collectStringConsts(f, pkgConsts)
			}
			for _, f := range parsed {
				sites = append(sites, scanEnvKnobCalls(fset, f, pkgConsts)...)
			}
		}
	}

	for _, sentinel := range censusTraversalSentinels {
		if !scanned[sentinel] {
			t.Fatalf("census walk never scanned sentinel %s", sentinel)
		}
	}

	// Also scan non-test Rust production files under userspace-dp/src for
	// std::env::var / std::env::var_os calls referencing XPF_ or BPFRX_.
	rustRoot := filepath.Join(repoRoot, "userspace-dp", "src")
	if st, serr := os.Stat(rustRoot); serr == nil && st.IsDir() {
		rustSites, rustScanned, rerr := scanRustEnvKnobs(repoRoot, rustRoot)
		if rerr != nil {
			t.Fatalf("scan Rust env knobs: %v", rerr)
		}
		if !rustScanned["userspace-dp/src/server/helpers/status.rs"] {
			t.Fatalf("Rust census walk never scanned userspace-dp/src/server/helpers/status.rs")
		}
		sites = append(sites, rustSites...)
	}

	if len(sites) == 0 {
		t.Fatal("census found zero XPF_/BPFRX_ env knob readers; scanner is broken")
	}

	violations := checkEnvKnobViolations(sites, docText)
	for _, v := range violations {
		t.Error(v)
	}
}

func collectStringConsts(f *ast.File, out map[string]string) {
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, ident := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				if val, ok := stringLiteral(vs.Values[i]); ok {
					out[ident.Name] = val
				}
			}
		}
	}
}

func stringLiteral(expr ast.Expr) (string, bool) {
	bl, ok := expr.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(bl.Value)
	if err != nil {
		return "", false
	}
	return v, true
}

func resolveStringArg(expr ast.Expr, consts map[string]string) (string, bool) {
	if s, ok := stringLiteral(expr); ok {
		return s, true
	}
	if id, ok := expr.(*ast.Ident); ok {
		if v, exists := consts[id.Name]; exists {
			return v, true
		}
	}
	return "", false
}

func isTrackedEnvPrefix(name string) bool {
	return strings.HasPrefix(name, "XPF_") || strings.HasPrefix(name, "BPFRX_")
}

func scanEnvKnobCalls(fset *token.FileSet, f *ast.File, pkgConsts map[string]string) []envKnobSite {
	// Include local consts declared inside function bodies too.
	allConsts := make(map[string]string, len(pkgConsts))
	for k, v := range pkgConsts {
		allConsts[k] = v
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if gd, ok := n.(*ast.GenDecl); ok && gd.Tok == token.CONST {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for i, ident := range vs.Names {
						if i < len(vs.Values) {
							if val, ok := stringLiteral(vs.Values[i]); ok {
								allConsts[ident.Name] = val
							}
						}
					}
				}
			}
		}
		return true
	})

	var sites []envKnobSite
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		pos := fset.Position(call.Pos()).String()
		switch fun := call.Fun.(type) {
		case *ast.SelectorExpr:
			pkgIdent, ok := fun.X.(*ast.Ident)
			if !ok {
				return true
			}
			callee := pkgIdent.Name + "." + fun.Sel.Name
			switch callee {
			case "os.Getenv", "os.LookupEnv":
				if len(call.Args) >= 1 {
					if name, ok := resolveStringArg(call.Args[0], allConsts); ok && isTrackedEnvPrefix(name) {
						sites = append(sites, envKnobSite{pos: pos, name: name, callee: callee})
					}
				}
			case "envknob.PositiveInt":
				if len(call.Args) >= 1 {
					if name, ok := resolveStringArg(call.Args[0], allConsts); ok && isTrackedEnvPrefix(name) {
						sites = append(sites, envKnobSite{pos: pos, name: name, callee: callee})
					}
				}
			case "envknob.PositiveIntWithAlias":
				if len(call.Args) >= 1 {
					if name, ok := resolveStringArg(call.Args[0], allConsts); ok && isTrackedEnvPrefix(name) {
						sites = append(sites, envKnobSite{pos: pos, name: name, callee: callee})
					}
				}
				if len(call.Args) >= 2 {
					if alias, ok := resolveStringArg(call.Args[1], allConsts); ok && isTrackedEnvPrefix(alias) {
						sites = append(sites, envKnobSite{pos: pos, name: alias, viaAlias: true, callee: callee})
					}
				}
			}
		case *ast.Ident:
			// Handles injected os.Getenv parameters such as cmd/shimverify's getenv(...).
			if fun.Name == "getenv" && len(call.Args) == 1 {
				if name, ok := resolveStringArg(call.Args[0], allConsts); ok && isTrackedEnvPrefix(name) {
					sites = append(sites, envKnobSite{pos: pos, name: name, callee: "getenv"})
				}
			}
		}
		return true
	})
	return sites
}

var rustEnvCallRE = regexp.MustCompile(`std::env::var(?:_os)?\(\s*"((?:XPF|BPFRX)_[A-Z0-9_]+)"\s*\)`)

func scanRustEnvKnobs(repoRoot, rustRoot string) ([]envKnobSite, map[string]bool, error) {
	var sites []envKnobSite
	scanned := map[string]bool{}
	err := filepath.WalkDir(rustRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.Contains(d.Name(), "test") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".rs") || strings.Contains(name, "test") || name == "goldens.rs" {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, _ := filepath.Rel(repoRoot, path)
		relSlash := filepath.ToSlash(rel)
		scanned[relSlash] = true

		// Production code precedes any top-level #[cfg(test)] mod block.
		lines := strings.Split(string(data), "\n")
		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "#[cfg(test)]" {
				break
			}
			if strings.HasPrefix(trimmed, "//") {
				continue
			}
			for _, m := range rustEnvCallRE.FindAllStringSubmatch(line, -1) {
				sites = append(sites, envKnobSite{
					pos:    relSlash + ":" + strconv.Itoa(idx+1),
					name:   m[1],
					callee: "std::env::var",
				})
			}
		}
		return nil
	})
	return sites, scanned, err
}

func checkEnvKnobViolations(sites []envKnobSite, docText string) []string {
	var violations []string
	for _, s := range sites {
		if strings.HasPrefix(s.name, "BPFRX_") {
			if !s.viaAlias || !allowedDeprecatedBPFRXAliases[s.name] {
				violations = append(violations, s.pos+": non-alias BPFRX_ env knob "+s.name+" via "+s.callee+" — new knobs must use the XPF_ prefix (#17331)")
			}
		}
		token := "`" + s.name + "`"
		if !strings.Contains(docText, token) {
			violations = append(violations, s.pos+": env knob "+s.name+" (via "+s.callee+") is not documented in docs/runtime-environment.md (#17331)")
		}
	}
	return violations
}

func TestEnvKnobCensusRejectsViolations_17331(t *testing.T) {
	const syntheticSrc = `package sample

import (
	"os"
	"github.com/psaab/xpf/pkg/envknob"
)

const (
	undocConst = "XPF_UNDOCUMENTED_CONST"
)

func f() {
	_ = os.Getenv("XPF_UNDOCUMENTED_KNOB")
	_ = os.Getenv(undocConst)
	_, _ = os.LookupEnv("XPF_UNDOCUMENTED_LOOKUP")
	_ = os.Getenv("BPFRX_DIRECT_FORBIDDEN")
	_ = envknob.PositiveInt("XPF_UNDOCUMENTED_INT", 1, 10)
	_ = envknob.PositiveIntWithAlias("XPF_DOCUMENTED_CANONICAL", "BPFRX_UNLISTED_ALIAS", 1, 10)
	_ = envknob.PositiveIntWithAlias("XPF_DOCUMENTED_CANONICAL", "BPFRX_NEIGHBOR_PROBE_MAX_TARGETS", 1, 10)
}
`
	const syntheticDoc = "| `XPF_DOCUMENTED_CANONICAL` | ... |\n| `BPFRX_NEIGHBOR_PROBE_MAX_TARGETS` | ... |\n"

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sample.go", syntheticSrc, 0)
	if err != nil {
		t.Fatalf("parse synthetic: %v", err)
	}
	consts := map[string]string{}
	collectStringConsts(f, consts)
	sites := scanEnvKnobCalls(fset, f, consts)
	violations := checkEnvKnobViolations(sites, syntheticDoc)
	joined := strings.Join(violations, "\n")

	wantSubstrings := []string{
		"XPF_UNDOCUMENTED_KNOB",
		"XPF_UNDOCUMENTED_CONST",
		"XPF_UNDOCUMENTED_LOOKUP",
		"non-alias BPFRX_ env knob BPFRX_DIRECT_FORBIDDEN",
		"XPF_UNDOCUMENTED_INT",
		"non-alias BPFRX_ env knob BPFRX_UNLISTED_ALIAS",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(joined, want) {
			t.Errorf("expected violation containing %q, got:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "XPF_DOCUMENTED_CANONICAL") || strings.Contains(joined, "BPFRX_NEIGHBOR_PROBE_MAX_TARGETS") {
		t.Errorf("documented canonical/allowlisted alias unexpectedly flagged:\n%s", joined)
	}
}
