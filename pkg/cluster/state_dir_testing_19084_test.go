package cluster

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const clusterStateDirPrefix19084 = "/var/lib/xpf"

// TestStateDirForTestingCoversEveryStatePath19084 pins SetStateDirForTesting
// to every durable /var/lib/xpf state path in pkg/cluster (#19084, #19102):
//   - verifies pkg/cluster's TestMain already redirected every state path away
//     from /var/lib/xpf before any test runs;
//   - verifies SetStateDirForTesting redirects every listed path into dir with
//     unique basenames and its restore closure restores every path;
//   - parses every non-test .go file in pkg/cluster with go/ast and rejects any
//     /var/lib/xpf path — direct literal, typed var, const, computed
//     filepath.Join/path.Join/string concatenation, or inline function-body
//     reference — that is not a package var listed in stateDirPathEntries, as
//     well as any repeated basename across redirected paths.
func TestStateDirForTestingCoversEveryStatePath19084(t *testing.T) {
	// 1. Prove pkg/cluster's TestMain actually called SetStateDirForTesting
	// before this test ran (not just our own call below).
	initial := StateDirPathsForTesting()
	if len(initial) == 0 {
		t.Fatal("StateDirPathsForTesting returned no paths")
	}
	for name, p := range initial {
		if p == "" || isUnderClusterStateDir19084(p) {
			t.Errorf("before test hook: %s = %q; pkg/cluster TestMain must redirect it via SetStateDirForTesting (#19102)", name, p)
		}
	}

	// 2. Prove SetStateDirForTesting redirects every entry under dir with
	// distinct basenames and restore() puts every one back.
	dir := t.TempDir()
	restore := SetStateDirForTesting(dir)
	afterSet := StateDirPathsForTesting()
	seenBase := make(map[string]string, len(afterSet))
	redirectedVars := make(map[string]bool, len(afterSet))
	for name, p := range afterSet {
		redirectedVars[name] = true
		if !strings.HasPrefix(p, dir+string(os.PathSeparator)) {
			t.Errorf("state path %s = %q is not under the test state dir %q", name, p, dir)
		}
		base := filepath.Base(p)
		if prev, dup := seenBase[base]; dup {
			t.Errorf("state path %s repeats basename %q already used by %s", name, base, prev)
		}
		seenBase[base] = name
	}
	restore()
	afterRestore := StateDirPathsForTesting()
	for name, want := range initial {
		if got := afterRestore[name]; got != want {
			t.Errorf("restore left %s = %q, want %q", name, got, want)
		}
	}

	// 3. AST audit of all non-test .go files in pkg/cluster.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sources := make(map[string]string, len(files))
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sources[f] = string(src)
	}
	found, problems := auditClusterStatePaths19084(sources, redirectedVars)
	for _, p := range problems {
		t.Error(p)
	}
	// Positive control: the AST scan must see every path SetStateDirForTesting covers.
	if found < len(redirectedVars) {
		t.Fatalf("AST scan found %d /var/lib/xpf state path declarations, want at least %d; the scan rotted", found, len(redirectedVars))
	}

	// 4. AST audit of pkg/cluster's TestMain hook wiring.
	tmSrc, err := os.ReadFile("testguard_testmain_18038_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range auditClusterTestMainHook19102(string(tmSrc)) {
		t.Error(p)
	}
}

func isUnderClusterStateDir19084(p string) bool {
	cleaned := path.Clean(filepath.ToSlash(p))
	return cleaned == clusterStateDirPrefix19084 || strings.HasPrefix(cleaned, clusterStateDirPrefix19084+"/")
}

func isClusterStateFile19084(p string) bool {
	cleaned := path.Clean(filepath.ToSlash(p))
	return strings.HasPrefix(cleaned, clusterStateDirPrefix19084+"/")
}

// collectPathImports19102 maps local import names in f to "path/filepath" or "path".
func collectPathImports19102(f *ast.File) map[string]string {
	out := make(map[string]string)
	for _, imp := range f.Imports {
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if pkgPath != "path/filepath" && pkgPath != "path" {
			continue
		}
		local := path.Base(pkgPath)
		if imp.Name != nil && imp.Name.Name != "" {
			local = imp.Name.Name
		}
		out[local] = pkgPath
	}
	return out
}

// evalStringExpr19102 statically evaluates string literals, package const
// references, string `+` concatenations, string conversions, and
// filepath.Join/path.Join calls.
func evalStringExpr19102(expr ast.Expr, consts map[string]string, pathImports map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalStringExpr19102(e.X, consts, pathImports)
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return s, true
	case *ast.Ident:
		v, ok := consts[e.Name]
		return v, ok
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, lok := evalStringExpr19102(e.X, consts, pathImports)
		right, rok := evalStringExpr19102(e.Y, consts, pathImports)
		if !lok || !rok {
			return "", false
		}
		return left + right, true
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Join" {
			if pkgIdent, ok := sel.X.(*ast.Ident); ok {
				if pkgPath, isPathPkg := pathImports[pkgIdent.Name]; isPathPkg {
					parts := make([]string, 0, len(e.Args))
					for _, arg := range e.Args {
						v, ok := evalStringExpr19102(arg, consts, pathImports)
						if !ok {
							return "", false
						}
						parts = append(parts, v)
					}
					if pkgPath == "path" {
						return path.Join(parts...), true
					}
					return filepath.ToSlash(filepath.Join(parts...)), true
				}
			}
		}
		// Typed string conversion like string("...") or statePath("...").
		if len(e.Args) == 1 {
			if _, isIdent := e.Fun.(*ast.Ident); isIdent {
				return evalStringExpr19102(e.Args[0], consts, pathImports)
			}
		}
	}
	return "", false
}

// auditClusterStatePaths19084 parses sources with go/ast and checks that every
// /var/lib/xpf state file path (direct literal, typed var, const, computed
// filepath.Join/path.Join/concat, or inline function-body path) is a package
// var in redirectedVars and that no two state paths share a basename.
func auditClusterStatePaths19084(sources map[string]string, redirectedVars map[string]bool) (int, []string) {
	fset := token.NewFileSet()
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)

	parsed := make(map[string]*ast.File, len(names))
	imports := make(map[string]map[string]string, len(names))
	var problems []string
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, sources[name], 0)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: parse error: %v", name, err))
			continue
		}
		parsed[name] = f
		imports[name] = collectPathImports19102(f)
	}

	// Pass 1: resolve package-level string constants (fixed point for chained consts).
	consts := make(map[string]string)
	for range 8 {
		changed := false
		for _, name := range names {
			f := parsed[name]
			if f == nil {
				continue
			}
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
					for i, id := range vs.Names {
						if i >= len(vs.Values) {
							continue
						}
						if v, ok := evalStringExpr19102(vs.Values[i], consts, imports[name]); ok {
							if prev, exists := consts[id.Name]; !exists || prev != v {
								consts[id.Name] = v
								changed = true
							}
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	// Pass 2: audit package-level vars/consts and function bodies.
	found := 0
	seenBasenames := make(map[string]string)
	seenVars := make(map[string]bool)

	for _, name := range names {
		f := parsed[name]
		if f == nil {
			continue
		}
		imp := imports[name]
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok != token.VAR && d.Tok != token.CONST {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, id := range vs.Names {
						if i >= len(vs.Values) {
							continue
						}
						v, ok := evalStringExpr19102(vs.Values[i], consts, imp)
						if !ok || !isClusterStateFile19084(v) {
							continue
						}
						found++
						base := path.Base(path.Clean(filepath.ToSlash(v)))
						if prev, dup := seenBasenames[base]; dup {
							problems = append(problems, fmt.Sprintf(
								"%s: state path %s (%q) repeats basename %q already used by %s; SetStateDirForTesting maps by filepath.Base",
								name, id.Name, v, base, prev))
						} else {
							seenBasenames[base] = id.Name
						}
						if d.Tok == token.CONST {
							problems = append(problems, fmt.Sprintf(
								"%s: const %s = %q cannot be redirected by SetStateDirForTesting; use a package var and register it in stateDirPathEntries",
								name, id.Name, v))
							continue
						}
						seenVars[id.Name] = true
						if !redirectedVars[id.Name] {
							problems = append(problems, fmt.Sprintf(
								"%s: state path var %s = %q is not redirected by SetStateDirForTesting",
								name, id.Name, v))
						}
					}
				}
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				// Inspect function bodies for inline /var/lib/xpf/... file paths
				// (skipping sub-expressions once an enclosing expression matches).
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if n == nil {
						return false
					}
					expr, ok := n.(ast.Expr)
					if !ok {
						return true
					}
					switch expr.(type) {
					case *ast.BasicLit, *ast.BinaryExpr, *ast.CallExpr:
						if v, ok := evalStringExpr19102(expr, consts, imp); ok && isClusterStateFile19084(v) {
							problems = append(problems, fmt.Sprintf(
								"%s: func %s references inline /var/lib/xpf path %q that SetStateDirForTesting cannot redirect",
								name, d.Name.Name, v))
							return false
						}
					}
					return true
				})
			}
		}
	}

	// Ensure every entry listed in SetStateDirForTesting actually exists in source.
	for varName := range redirectedVars {
		if !seenVars[varName] {
			problems = append(problems, fmt.Sprintf(
				"SetStateDirForTesting lists %s, but no package-level /var/lib/xpf/... var with that name was found",
				varName))
		}
	}

	return found, problems
}

func auditClusterTestMainHook19102(src string) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "testguard_testmain_18038_test.go", src, 0)
	if err != nil {
		return []string{fmt.Sprintf("parse TestMain: %v", err)}
	}
	var testMainBody *ast.BlockStmt
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Name.Name == "TestMain" {
			testMainBody = fn.Body
			break
		}
	}
	if testMainBody == nil {
		return []string{"pkg/cluster TestMain not found"}
	}
	setPos := token.NoPos
	runPos := token.NoPos
	ast.Inspect(testMainBody, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			if fun.Name == "SetStateDirForTesting" && setPos == token.NoPos {
				setPos = call.Pos()
			}
		case *ast.SelectorExpr:
			if fun.Sel.Name == "Run" && runPos == token.NoPos {
				runPos = call.Pos()
			}
		}
		return true
	})
	if setPos == token.NoPos {
		return []string{"pkg/cluster TestMain does not call SetStateDirForTesting"}
	}
	if runPos != token.NoPos && setPos > runPos {
		return []string{"pkg/cluster TestMain calls SetStateDirForTesting after m.Run()"}
	}
	return nil
}

// TestStateDirScanKillsMutants19102 pins the #19102 coverage-cell mutants:
// computed paths, typed declarations, const declarations, repeated basenames,
// inline function-body paths, unlisted vars, and removed TestMain hooks must
// each fail the audit.
func TestStateDirScanKillsMutants19102(t *testing.T) {
	baseSources := map[string]string{
		"a.go": `package cluster
var bootEpochPath = "/var/lib/xpf/ha-boot-epoch"
var peerEpochStatePath = "/var/lib/xpf/ha-peer-epoch"
`,
	}
	baseRedirected := map[string]bool{
		"bootEpochPath":      true,
		"peerEpochStatePath": true,
	}

	// Positive control: clean fixture passes with 0 problems.
	if found, probs := auditClusterStatePaths19084(baseSources, baseRedirected); found != 2 || len(probs) != 0 {
		t.Fatalf("clean control: found=%d problems=%v, want found=2 problems=nil", found, probs)
	}

	cases := []struct {
		name       string
		extraFile  string
		redirected map[string]bool
		wantSubstr string
	}{
		{
			name: "computed filepath.Join path",
			extraFile: `package cluster
import "path/filepath"
var computedPath = filepath.Join("/var", "lib", "xpf", "computed-state")
`,
			redirected: baseRedirected,
			wantSubstr: "computedPath",
		},
		{
			name: "computed string concat path",
			extraFile: `package cluster
var concatPath = "/var/lib/" + "xpf/concat-state"
`,
			redirected: baseRedirected,
			wantSubstr: "concatPath",
		},
		{
			name: "computed const prefix + filepath.Join",
			extraFile: `package cluster
import fp "path/filepath"
const xpfStateRoot = "/var/lib/xpf"
var joinedFromConst = fp.Join(xpfStateRoot, "from-const")
`,
			redirected: baseRedirected,
			wantSubstr: "joinedFromConst",
		},
		{
			name: "typed var declaration",
			extraFile: `package cluster
var typedPath string = "/var/lib/xpf/typed-state"
`,
			redirected: baseRedirected,
			wantSubstr: "typedPath",
		},
		{
			name: "const declaration",
			extraFile: `package cluster
const constPath = "/var/lib/xpf/const-state"
`,
			redirected: baseRedirected,
			wantSubstr: "const constPath",
		},
		{
			name: "repeated basename unlisted var",
			extraFile: `package cluster
var secondBootEpochPath = "/var/lib/xpf/sub/ha-boot-epoch"
`,
			redirected: baseRedirected,
			wantSubstr: "repeats basename",
		},
		{
			name: "repeated basename even if listed in SetStateDirForTesting",
			extraFile: `package cluster
var secondBootEpochPath = "/var/lib/xpf/sub/ha-boot-epoch"
`,
			redirected: map[string]bool{
				"bootEpochPath":       true,
				"peerEpochStatePath":  true,
				"secondBootEpochPath": true,
			},
			wantSubstr: "repeats basename",
		},
		{
			name: "inline path inside function body",
			extraFile: `package cluster
import "path/filepath"
func strayPath() string { return filepath.Join("/var", "lib", "xpf", "inline-state") }
`,
			redirected: baseRedirected,
			wantSubstr: "inline /var/lib/xpf path",
		},
		{
			name:       "var omitted from SetStateDirForTesting",
			extraFile:  "",
			redirected: map[string]bool{"bootEpochPath": true},
			wantSubstr: "peerEpochStatePath",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srcs := map[string]string{"a.go": baseSources["a.go"]}
			if tc.extraFile != "" {
				srcs["mut.go"] = tc.extraFile
			}
			_, probs := auditClusterStatePaths19084(srcs, tc.redirected)
			matched := false
			for _, p := range probs {
				if strings.Contains(p, tc.wantSubstr) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("mutant %q survived: problems=%v, want substring %q", tc.name, probs, tc.wantSubstr)
			}
		})
	}

	t.Run("removed SetStateDirForTesting from cluster TestMain", func(t *testing.T) {
		tmSrc, err := os.ReadFile("testguard_testmain_18038_test.go")
		if err != nil {
			t.Fatal(err)
		}
		if probs := auditClusterTestMainHook19102(string(tmSrc)); len(probs) != 0 {
			t.Fatalf("real TestMain failed hook audit: %v", probs)
		}
		mutated := strings.Replace(string(tmSrc), "_ = SetStateDirForTesting(dir)", "// removed", 1)
		if mutated == string(tmSrc) {
			t.Fatal("test setup: could not locate SetStateDirForTesting call in TestMain")
		}
		probs := auditClusterTestMainHook19102(mutated)
		if len(probs) == 0 {
			t.Fatal("mutant removing SetStateDirForTesting from pkg/cluster TestMain survived")
		}
	})
}
