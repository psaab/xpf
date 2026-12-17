package envknob

import (
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// allowedDeprecatedBPFRXAliases is the strict allowlist of retired BPFRX_*
// environment variable names that may still exist ONLY as a deprecated alias
// passed to envknob.*WithAlias. No direct os.Getenv("BPFRX_..."),
// os.LookupEnv("BPFRX_..."), or syscall.Getenv("BPFRX_...") call is permitted
// anywhere in non-test pkg/, cmd/, or userspace-dp/src/ code (#17331).
var allowedDeprecatedBPFRXAliases = map[string]bool{
	"BPFRX_NEIGHBOR_PROBE_MAX_TARGETS": true,
}

const (
	envknobImportPath = "github.com/psaab/xpf/pkg/envknob"
)

type envKnobSite struct {
	pos      string
	name     string
	viaAlias bool
	callee   string
}

// censusTraversalSentinels pins every known production Go file reading an XPF_
// or BPFRX_ env knob so a broken directory walk can never silently report green.
var censusTraversalSentinels = []string{
	"pkg/upgrade/kernel_linux.go",
	"pkg/daemon/daemon.go",
	"pkg/daemon/daemon_neighbor_listener.go",
	"pkg/daemon/daemon_flow.go",
	"pkg/dhcp/classless_admit.go",
	"pkg/dhcp/dhcpv4.go",
	"pkg/frr/config_render.go",
	"pkg/nfqueue/pipeline_attest_10484.go",
	"cmd/shimverify/main.go",
}

// rustTraversalSentinels pins key production Rust files under userspace-dp/src
// (including files with inline #[cfg(test)] blocks) so the walk cannot silently
// skip production Rust sources.
var rustTraversalSentinels = []string{
	"userspace-dp/src/server/helpers/status.rs",
	"userspace-dp/src/main.rs",
}

func TestRuntimeEnvironmentInventoryCensus_17331(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(repoRoot); rerr == nil {
		repoRoot = resolved
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err != nil {
		t.Fatalf("repo root %q missing go.mod: %v", repoRoot, err)
	}

	docPath := filepath.Join(repoRoot, "docs", "runtime-environment.md")
	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read %s: %v", docPath, err)
	}
	docKnobs := parseDocumentedEnvKnobs(string(docBytes))
	if len(docKnobs) == 0 {
		t.Fatalf("parsed zero inventory table entries from %s", docPath)
	}

	var sites []envKnobSite
	scanned := map[string]bool{}

	for _, relRoot := range []string{"pkg", "cmd"} {
		absRoot := filepath.Join(repoRoot, relRoot)
		// Group non-test .go files by directory so package-level string consts
		// declared in one file resolve when referenced in another file of the
		// same package.
		dirFiles := map[string][]string{}
		err := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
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
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") ||
				strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return nil
			}
			dir := filepath.Dir(p)
			dirFiles[dir] = append(dirFiles[dir], p)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", absRoot, err)
		}

		for _, files := range dirFiles {
			fset := token.NewFileSet()
			parsed := make([]*ast.File, 0, len(files))
			rawConsts := map[string]ast.Expr{}
			for _, p := range files {
				f, perr := parser.ParseFile(fset, p, nil, parser.ParseComments)
				if perr != nil {
					t.Fatalf("parse %s: %v", p, perr)
				}
				if hasIgnoreBuildConstraint(f) {
					continue
				}
				parsed = append(parsed, f)
				if rel, rerr := filepath.Rel(repoRoot, p); rerr == nil {
					scanned[filepath.ToSlash(rel)] = true
				}
				collectRawConsts(f, rawConsts)
			}
			pkgConsts := resolveConstMap(rawConsts, nil)
			for _, f := range parsed {
				sites = append(sites, scanEnvKnobCalls(fset, f, pkgConsts)...)
			}
		}
	}

	for _, sentinel := range censusTraversalSentinels {
		if !scanned[sentinel] {
			t.Fatalf("census walk never scanned Go sentinel %s", sentinel)
		}
	}

	// Scan non-test Rust production files under userspace-dp/src (fail closed if missing).
	rustRoot := filepath.Join(repoRoot, "userspace-dp", "src")
	st, serr := os.Stat(rustRoot)
	if serr != nil || !st.IsDir() {
		t.Fatalf("expected Rust source directory %s to exist (fail-closed): err=%v", rustRoot, serr)
	}
	rustSites, rustScanned, rerr := scanRustEnvKnobs(repoRoot, rustRoot)
	if rerr != nil {
		t.Fatalf("scan Rust env knobs: %v", rerr)
	}
	for _, sentinel := range rustTraversalSentinels {
		if !rustScanned[sentinel] {
			t.Fatalf("Rust census walk never scanned sentinel %s", sentinel)
		}
	}
	if len(rustSites) == 0 {
		t.Fatal("Rust census found zero XPF_/BPFRX_ env knob readers; scanner is broken")
	}
	sites = append(sites, rustSites...)

	if len(sites) == 0 {
		t.Fatal("census found zero XPF_/BPFRX_ env knob readers; scanner is broken")
	}

	violations := checkEnvKnobViolations(sites, docKnobs)
	for _, v := range violations {
		t.Error(v)
	}
}

// inventoryTableRowRE matches the first column of a markdown inventory table
// row naming an XPF_* or BPFRX_* variable (with an optional trailing qualifier
// such as "*(deprecated alias)*" before the column separator).
var inventoryTableRowRE = regexp.MustCompile(`(?m)^\|\s*` + "`" + `((?:XPF|BPFRX)_[A-Z0-9_]+)` + "`" + `(?:\s+[^|]*)?\|`)

func parseDocumentedEnvKnobs(docText string) map[string]bool {
	knobs := map[string]bool{}
	for _, m := range inventoryTableRowRE.FindAllStringSubmatch(docText, -1) {
		knobs[m[1]] = true
	}
	return knobs
}

func hasIgnoreBuildConstraint(f *ast.File) bool {
	for _, cg := range f.Comments {
		if cg.Pos() >= f.Package {
			break
		}
		for _, c := range cg.List {
			text := c.Text
			if constraint.IsGoBuild(text) || constraint.IsPlusBuild(text) {
				expr, err := constraint.Parse(text)
				if err != nil {
					continue
				}
				// Skip only files gated on the "ignore" build tag (i.e. false
				// when every tag except "ignore" is true, true when "ignore" is
				// also true).
				if !expr.Eval(func(tag string) bool { return tag != "ignore" }) &&
					expr.Eval(func(tag string) bool { return true }) {
					return true
				}
			}
		}
	}
	return false
}

func collectRawConsts(f *ast.File, out map[string]ast.Expr) {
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
				out[ident.Name] = vs.Values[i]
			}
		}
	}
}

func resolveConstMap(raw map[string]ast.Expr, parent map[string]string) map[string]string {
	resolved := make(map[string]string, len(parent)+len(raw))
	for k, v := range parent {
		resolved[k] = v
	}
	// Remove shadowed names from parent before resolving this scope's consts.
	for k := range raw {
		delete(resolved, k)
	}
	for range len(raw) + 1 {
		changed := false
		for name, expr := range raw {
			if _, done := resolved[name]; done {
				continue
			}
			if val, ok := evalStringExpr(expr, resolved); ok {
				resolved[name] = val
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return resolved
}

func evalStringExpr(expr ast.Expr, consts map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return v, true
	case *ast.Ident:
		v, ok := consts[e.Name]
		return v, ok
	case *ast.ParenExpr:
		return evalStringExpr(e.X, consts)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		lhs, okL := evalStringExpr(e.X, consts)
		rhs, okR := evalStringExpr(e.Y, consts)
		if okL && okR {
			return lhs + rhs, true
		}
	}
	return "", false
}

func isTrackedEnvPrefix(name string) bool {
	return strings.HasPrefix(name, "XPF_") || strings.HasPrefix(name, "BPFRX_")
}

type fileImports struct {
	byLocal map[string]string // local ident -> import path
	dotOS   bool
	dotSys  bool
	dotKnob bool
}

func collectImports(f *ast.File) fileImports {
	im := fileImports{byLocal: map[string]string{}}
	for _, spec := range f.Imports {
		impPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		if spec.Name != nil {
			switch spec.Name.Name {
			case "_":
				continue
			case ".":
				switch impPath {
				case "os":
					im.dotOS = true
				case "syscall":
					im.dotSys = true
				case envknobImportPath:
					im.dotKnob = true
				}
				continue
			default:
				im.byLocal[spec.Name.Name] = impPath
				continue
			}
		}
		im.byLocal[path.Base(impPath)] = impPath
	}
	return im
}

func scanEnvKnobCalls(fset *token.FileSet, f *ast.File, pkgConsts map[string]string) []envKnobSite {
	imports := collectImports(f)
	var sites []envKnobSite

	var walkNode func(n ast.Node, consts map[string]string)
	walkNode = func(n ast.Node, consts map[string]string) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.BlockStmt:
			// Scope local const declarations to this block so a later function
			// or inner block cannot clobber an earlier const of the same name.
			localRaw := map[string]ast.Expr{}
			for _, stmt := range node.List {
				if ds, ok := stmt.(*ast.DeclStmt); ok {
					if gd, ok := ds.Decl.(*ast.GenDecl); ok && gd.Tok == token.CONST {
						for _, spec := range gd.Specs {
							if vs, ok := spec.(*ast.ValueSpec); ok {
								for i, ident := range vs.Names {
									if i < len(vs.Values) {
										localRaw[ident.Name] = vs.Values[i]
									}
								}
							}
						}
					}
				}
			}
			scoped := consts
			if len(localRaw) > 0 {
				scoped = resolveConstMap(localRaw, consts)
			}
			for _, stmt := range node.List {
				walkNode(stmt, scoped)
			}
			return

		case *ast.CallExpr:
			sites = append(sites, inspectCallExpr(fset, node, imports, consts)...)
			// Continue descending into call arguments / nested function literals.
		}

		ast.Inspect(n, func(child ast.Node) bool {
			if child == nil || child == n {
				return true
			}
			switch child.(type) {
			case *ast.BlockStmt, *ast.CallExpr:
				walkNode(child, consts)
				return false
			}
			return true
		})
	}

	walkNode(f, pkgConsts)
	return sites
}

func inspectCallExpr(fset *token.FileSet, call *ast.CallExpr, imports fileImports, consts map[string]string) []envKnobSite {
	var sites []envKnobSite
	pos := fset.Position(call.Pos()).String()

	recordEnvKnobCall := func(fnName string, args []ast.Expr) {
		isAliasFn := strings.HasSuffix(fnName, "WithAlias")
		for idx, arg := range args {
			val, ok := evalStringExpr(arg, consts)
			if !ok || !isTrackedEnvPrefix(val) {
				continue
			}
			sites = append(sites, envKnobSite{
				pos:      pos,
				name:     val,
				viaAlias: isAliasFn && idx == 1,
				callee:   "envknob." + fnName,
			})
		}
	}

	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		pkgIdent, ok := fun.X.(*ast.Ident)
		if !ok {
			return nil
		}
		impPath, imported := imports.byLocal[pkgIdent.Name]
		if !imported {
			return nil
		}
		switch impPath {
		case "os":
			if (fun.Sel.Name == "Getenv" || fun.Sel.Name == "LookupEnv") && len(call.Args) >= 1 {
				if name, ok := evalStringExpr(call.Args[0], consts); ok && isTrackedEnvPrefix(name) {
					sites = append(sites, envKnobSite{pos: pos, name: name, callee: "os." + fun.Sel.Name})
				}
			}
		case "syscall":
			if fun.Sel.Name == "Getenv" && len(call.Args) >= 1 {
				if name, ok := evalStringExpr(call.Args[0], consts); ok && isTrackedEnvPrefix(name) {
					sites = append(sites, envKnobSite{pos: pos, name: name, callee: "syscall.Getenv"})
				}
			}
		case envknobImportPath:
			recordEnvKnobCall(fun.Sel.Name, call.Args)
		}
	case *ast.Ident:
		switch {
		case fun.Name == "getenv" && len(call.Args) == 1:
			// Handles injected os.Getenv parameters such as cmd/shimverify's getenv(...).
			if name, ok := evalStringExpr(call.Args[0], consts); ok && isTrackedEnvPrefix(name) {
				sites = append(sites, envKnobSite{pos: pos, name: name, callee: "getenv"})
			}
		case imports.dotOS && (fun.Name == "Getenv" || fun.Name == "LookupEnv") && len(call.Args) >= 1:
			if name, ok := evalStringExpr(call.Args[0], consts); ok && isTrackedEnvPrefix(name) {
				sites = append(sites, envKnobSite{pos: pos, name: name, callee: "os." + fun.Name})
			}
		case imports.dotSys && fun.Name == "Getenv" && len(call.Args) >= 1:
			if name, ok := evalStringExpr(call.Args[0], consts); ok && isTrackedEnvPrefix(name) {
				sites = append(sites, envKnobSite{pos: pos, name: name, callee: "syscall.Getenv"})
			}
		case imports.dotKnob:
			recordEnvKnobCall(fun.Name, call.Args)
		}
	}
	return sites
}

func isRustTestDir(name string) bool {
	return name == "tests" || name == "test_support" ||
		strings.HasSuffix(name, "_tests") || strings.HasSuffix(name, "_test")
}

func isRustTestFile(name string) bool {
	return name == "tests.rs" || name == "goldens.rs" ||
		strings.HasSuffix(name, "_tests.rs") || strings.HasSuffix(name, "_test.rs") ||
		strings.HasPrefix(name, "tests_") || strings.HasPrefix(name, "test_") ||
		strings.Contains(name, "_tests_") || strings.Contains(name, "_test_")
}

var (
	rustConstEnvRE = regexp.MustCompile(`const\s+([A-Z][A-Z0-9_]*)\s*:\s*&(?:'[a-z_]+\s+)?str\s*=\s*"((?:XPF|BPFRX)_[A-Z0-9_]+)"\s*;`)
	rustEnvCallRE  = regexp.MustCompile(`(?:std::)?env::var(?:_os)?\s*\(\s*(?:"((?:XPF|BPFRX)_[A-Z0-9_]+)"|([A-Z][A-Z0-9_]*))\s*\)`)
	rustCfgTestRE  = regexp.MustCompile(`^#\[\s*cfg\s*\(\s*test\s*\)\s*\]`)
)

func scanRustEnvKnobs(repoRoot, rustRoot string) ([]envKnobSite, map[string]bool, error) {
	var sites []envKnobSite
	scanned := map[string]bool{}
	err := filepath.WalkDir(rustRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if isRustTestDir(d.Name()) || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".rs") || isRustTestFile(name) {
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		rel, _ := filepath.Rel(repoRoot, p)
		relSlash := filepath.ToSlash(rel)
		scanned[relSlash] = true

		sites = append(sites, scanRustSource(relSlash, string(data))...)
		return nil
	})
	return sites, scanned, err
}

// rustLexicalScopes assigns each byte offset in prod (which has comments and
// #[cfg(test)] blocks blanked out) a lexical brace-scope ID and returns the
// parent pointer table so Rust `const` declarations resolve within their own
// lexical scope chain rather than colliding across unrelated functions (#20917).
func rustLexicalScopes(prod string) (scopeAt []int, parents []int) {
	n := len(prod)
	scopeAt = make([]int, n)
	parents = []int{-1}
	stack := []int{0}
	for i := 0; i < n; {
		cur := stack[len(stack)-1]
		scopeAt[i] = cur
		c := prod[i]
		if c == '"' {
			i++
			for i < n {
				scopeAt[i] = cur
				if prod[i] == '\\' && i+1 < n {
					i++
					scopeAt[i] = cur
					i++
					continue
				}
				if prod[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		}
		if c == 'r' && i+1 < n && (prod[i+1] == '#' || prod[i+1] == '"') {
			hashes := 0
			j := i + 1
			for j < n && prod[j] == '#' {
				hashes++
				j++
			}
			if j < n && prod[j] == '"' {
				for k := i; k <= j; k++ {
					scopeAt[k] = cur
				}
				i = j + 1
				for i < n {
					scopeAt[i] = cur
					if prod[i] == '"' {
						matched := true
						for h := 1; h <= hashes; h++ {
							if i+h >= n || prod[i+h] != '#' {
								matched = false
								break
							}
						}
						if matched {
							for h := 1; h <= hashes; h++ {
								scopeAt[i+h] = cur
							}
							i += hashes + 1
							break
						}
					}
					i++
				}
				continue
			}
		}
		if c == '\'' {
			// Skip char literals like '{' or '}' without misinterpreting lifetimes like 'static.
			if i+2 < n && prod[i+1] == '\\' {
				end := i + 3
				for end < n && prod[end] != '\'' && end-i < 10 {
					end++
				}
				if end < n && prod[end] == '\'' {
					for k := i; k <= end; k++ {
						scopeAt[k] = cur
					}
					i = end + 1
					continue
				}
			} else if i+2 < n && prod[i+2] == '\'' {
				scopeAt[i+1] = cur
				scopeAt[i+2] = cur
				i += 3
				continue
			}
		}
		if c == '{' {
			nextID := len(parents)
			parents = append(parents, cur)
			stack = append(stack, nextID)
			scopeAt[i] = nextID
		} else if c == '}' && len(stack) > 1 {
			stack = stack[:len(stack)-1]
		}
		i++
	}
	return scopeAt, parents
}

func scanRustSource(relPath, src string) []envKnobSite {
	prod := stripRustCfgTestAndComments(src)
	if len(prod) == 0 {
		return nil
	}
	scopeAt, parents := rustLexicalScopes(prod)

	// Map scopeID -> constName -> distinct values declared in that exact scope.
	scopeConsts := make([]map[string][]string, len(parents))
	for _, idx := range rustConstEnvRE.FindAllStringSubmatchIndex(prod, -1) {
		name := prod[idx[2]:idx[3]]
		val := prod[idx[4]:idx[5]]
		sc := scopeAt[idx[0]]
		if scopeConsts[sc] == nil {
			scopeConsts[sc] = map[string][]string{}
		}
		existing := scopeConsts[sc][name]
		dup := false
		for _, v := range existing {
			if v == val {
				dup = true
				break
			}
		}
		if !dup {
			scopeConsts[sc][name] = append(existing, val)
		}
	}

	resolveConst := func(pos int, ident string) []string {
		for sc := scopeAt[pos]; sc >= 0; sc = parents[sc] {
			if vals, ok := scopeConsts[sc][ident]; ok && len(vals) > 0 {
				return vals
			}
		}
		return nil
	}

	var sites []envKnobSite
	for _, idx := range rustEnvCallRE.FindAllStringSubmatchIndex(prod, -1) {
		var envNames []string
		if idx[2] >= 0 && idx[3] >= 0 {
			envNames = []string{prod[idx[2]:idx[3]]}
		} else if idx[4] >= 0 && idx[5] >= 0 {
			constIdent := prod[idx[4]:idx[5]]
			envNames = resolveConst(idx[0], constIdent)
			if len(envNames) == 0 {
				continue
			}
		} else {
			continue
		}
		line := 1 + strings.Count(prod[:idx[0]], "\n")
		for _, envName := range envNames {
			if !isTrackedEnvPrefix(envName) {
				continue
			}
			sites = append(sites, envKnobSite{
				pos:    relPath + ":" + strconv.Itoa(line),
				name:   envName,
				callee: "std::env::var",
			})
		}
	}
	return sites
}

// stripRustCfgTestAndComments removes Rust line/block comments and ONLY the
// single item/block annotated by each #[cfg(test)] attribute, preserving
// newlines so line numbers of all remaining production code stay exact.
func stripRustCfgTestAndComments(src string) string {
	out := []byte(src)
	n := len(src)

	blankRange := func(start, end int) {
		for k := start; k < end && k < n; k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
	}

	// skipLiteralOrComment advances past a comment or string/raw-string/char
	// literal starting at i. Returns (nextIdx, isComment, handled).
	skipLiteralOrComment := func(i int) (int, bool, bool) {
		if i+1 < n && src[i] == '/' && src[i+1] == '/' {
			j := i + 2
			for j < n && src[j] != '\n' {
				j++
			}
			return j, true, true
		}
		if i+1 < n && src[i] == '/' && src[i+1] == '*' {
			depth := 1
			j := i + 2
			for j < n && depth > 0 {
				if j+1 < n && src[j] == '/' && src[j+1] == '*' {
					depth++
					j += 2
					continue
				}
				if j+1 < n && src[j] == '*' && src[j+1] == '/' {
					depth--
					j += 2
					continue
				}
				j++
			}
			return j, true, true
		}
		// Raw string literal: r"...", r#"..."#, br"...", br#"..."#
		if (src[i] == 'r' || (src[i] == 'b' && i+1 < n && src[i+1] == 'r')) &&
			(i == 0 || !isRustIdentChar(src[i-1])) {
			j := i + 1
			if src[i] == 'b' {
				j++
			}
			hashes := 0
			for j < n && src[j] == '#' {
				hashes++
				j++
			}
			if j < n && src[j] == '"' {
				j++
				for j < n {
					if src[j] == '"' {
						k := j + 1
						matched := 0
						for matched < hashes && k < n && src[k] == '#' {
							matched++
							k++
						}
						if matched == hashes {
							return k, false, true
						}
					}
					j++
				}
				return n, false, true
			}
		}
		// Normal string literal: "..."
		if src[i] == '"' {
			j := i + 1
			for j < n {
				if src[j] == '\\' {
					j += 2
					continue
				}
				if src[j] == '"' {
					return j + 1, false, true
				}
				j++
			}
			return n, false, true
		}
		// Character literal ('a', '\n', '\'') — distinguish from lifetime ('a).
		if src[i] == '\'' {
			if i+2 < n && src[i+1] != '\\' && src[i+2] == '\'' {
				return i + 3, false, true
			}
			if i+1 < n && src[i+1] == '\\' {
				j := i + 2
				for j < n && j < i+12 {
					if src[j] == '\'' {
						return j + 1, false, true
					}
					j++
				}
			}
		}
		return i, false, false
	}

	skipWSAndComments := func(i int) int {
		for i < n {
			if src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n' {
				i++
				continue
			}
			if next, isComment, handled := skipLiteralOrComment(i); handled && isComment {
				i = next
				continue
			}
			break
		}
		return i
	}

	// skipAttribute skips one outer attribute #[...] starting at '#'.
	skipAttribute := func(i int) int {
		if i+1 >= n || src[i] != '#' || src[i+1] != '[' {
			return i
		}
		depth := 0
		j := i + 1
		for j < n {
			if next, _, handled := skipLiteralOrComment(j); handled {
				j = next
				continue
			}
			if src[j] == '[' {
				depth++
			} else if src[j] == ']' {
				depth--
				if depth == 0 {
					return j + 1
				}
			}
			j++
		}
		return n
	}

	for i := 0; i < n; {
		if next, isComment, handled := skipLiteralOrComment(i); handled {
			if isComment {
				blankRange(i, next)
			}
			i = next
			continue
		}

		if src[i] == '#' && i+1 < n && src[i+1] == '[' {
			if loc := rustCfgTestRE.FindStringIndex(src[i:]); loc != nil {
				itemStart := i
				j := i + loc[1]
				// Skip whitespace, comments, and any stacked #[...] attributes on the same item.
				for {
					j = skipWSAndComments(j)
					if j+1 < n && src[j] == '#' && src[j+1] == '[' {
						j = skipAttribute(j)
						continue
					}
					break
				}
				// Now skip the single annotated item (ending at ';' or matching '{ ... }',
				// or ',' at depth 0 for a #[cfg(test)] struct field / enum variant).
				braceDepth := 0
				parenDepth := 0
				bracketDepth := 0
				seenTopItemKW := false
				for j < n {
					if next, _, handled := skipLiteralOrComment(j); handled {
						j = next
						continue
					}
					ch := src[j]
					if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 && isRustIdentStart(ch) {
						k := j
						for k < n && isRustIdentChar(src[k]) {
							k++
						}
						kw := src[j:k]
						switch kw {
						case "fn", "mod", "impl", "trait", "use", "const", "static", "type", "struct", "enum", "where":
							seenTopItemKW = true
						}
						j = k
						continue
					}
					switch ch {
					case '(':
						parenDepth++
					case ')':
						if parenDepth > 0 {
							parenDepth--
						}
					case '[':
						bracketDepth++
					case ']':
						if bracketDepth > 0 {
							bracketDepth--
						}
					case '{':
						braceDepth++
					case '}':
						if braceDepth > 0 {
							braceDepth--
							if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
								j++
								goto doneItem
							}
						} else {
							// Reached enclosing block's closing brace (e.g. final field without trailing comma).
							goto doneItem
						}
					case ';':
						if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
							j++
							goto doneItem
						}
					case ',':
						if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 && !seenTopItemKW {
							j++
							goto doneItem
						}
					}
					j++
				}
			doneItem:
				blankRange(itemStart, j)
				i = j
				continue
			}
		}
		i++
	}
	return string(out)
}

func isRustIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isRustIdentChar(c byte) bool {
	return isRustIdentStart(c) || (c >= '0' && c <= '9')
}

func checkEnvKnobViolations(sites []envKnobSite, docKnobs map[string]bool) []string {
	var violations []string
	liveNames := map[string]bool{}
	for _, s := range sites {
		liveNames[s.name] = true
		if strings.HasPrefix(s.name, "BPFRX_") {
			if !s.viaAlias || !allowedDeprecatedBPFRXAliases[s.name] {
				violations = append(violations, s.pos+": non-alias BPFRX_ env knob "+s.name+" via "+s.callee+" — new knobs must use the XPF_ prefix (#17331)")
			}
		}
		if !docKnobs[s.name] {
			violations = append(violations, s.pos+": env knob "+s.name+" (via "+s.callee+") is not documented in docs/runtime-environment.md inventory table (#17331)")
		}
	}

	var stale []string
	for name := range docKnobs {
		if !liveNames[name] {
			stale = append(stale, name)
		}
	}
	sort.Strings(stale)
	for _, name := range stale {
		violations = append(violations, "docs/runtime-environment.md: stale inventory entry "+name+" has no non-test reader in pkg/, cmd/, or userspace-dp/src/ (#17331)")
	}
	return violations
}

func TestEnvKnobCensusRejectsViolations_17331(t *testing.T) {
	const syntheticGoSrc = `package sample

import (
	myos "os"
	mysys "syscall"
	myknob "github.com/psaab/xpf/pkg/envknob"
)

const (
	undocPrefix = "XPF_"
	undocConst  = undocPrefix + "UNDOCUMENTED_CONST"
	undocAlias  = undocConst
)

func first() {
	const scopedName = "XPF_SCOPED_UNDOC"
	_ = myos.Getenv(scopedName)
}

func second() {
	// Same local const name in a later function must not clobber first()'s const.
	const scopedName = "HOME"
	_ = myos.Getenv(scopedName)
}

func f() {
	_ = myos.Getenv("XPF_UNDOCUMENTED_KNOB")
	_ = myos.Getenv(undocAlias)
	_, _ = myos.LookupEnv("XPF_UNDOCUMENTED_LOOKUP")
	_, _ = mysys.Getenv("XPF_UNDOCUMENTED_SYSCALL")
	_ = myos.Getenv("BPFRX_DIRECT_FORBIDDEN")
	_ = myknob.PositiveInt("XPF_UNDOCUMENTED_INT", 1, 10)
	_ = myknob.PositiveIntWithAlias("XPF_DOCUMENTED_CANONICAL", "BPFRX_UNLISTED_ALIAS", 1, 10)
	_ = myknob.PositiveIntWithAlias("XPF_DOCUMENTED_CANONICAL", "BPFRX_NEIGHBOR_PROBE_MAX_TARGETS", 1, 10)
}
`
	const syntheticRustSrc = `
#[cfg(test)]
use std::env;

#[cfg(test)]
mod tests {
    fn test_only() {
        let _ = std::env::var_os("XPF_TEST_ONLY_SHOULD_NOT_FLAG");
    }
}

#[cfg(test)]
fn inline_test_helper() {
    let _ = std::env::var("XPF_INLINE_TEST_HELPER_OK");
}

const RUST_UNDOC_CONST: &str = "XPF_RUST_AFTER_CFGTEST_CONST";

pub fn prod_after_cfg_test() {
    let _ = std::env::var_os(
        "XPF_RUST_AFTER_CFGTEST_LITERAL"
    );
    let _ = env::var(RUST_UNDOC_CONST);
    let _ = std::env::var_os("BPFRX_RUST_FORBIDDEN");
    // std::env::var_os("XPF_COMMENTED_OUT_IGNORED")
}
`
	// Note: XPF_PROSE_ONLY_MENTION appears only in prose, NOT in a table row;
	// XPF_STALE_DOC_ENTRY appears in a table row with no code reader.
	const syntheticDoc = `Prose mentioning ` + "`XPF_UNDOCUMENTED_KNOB`" + ` outside a table must not count.

| Variable | Reader |
| --- | --- |
| ` + "`XPF_DOCUMENTED_CANONICAL`" + ` | sample.go |
| ` + "`BPFRX_NEIGHBOR_PROBE_MAX_TARGETS`" + ` *(deprecated alias)* | sample.go |
| ` + "`XPF_STALE_DOC_ENTRY`" + ` | deleted.go |
`
	docKnobs := parseDocumentedEnvKnobs(syntheticDoc)
	if docKnobs["XPF_UNDOCUMENTED_KNOB"] {
		t.Fatal("prose mention outside inventory table was mistakenly parsed as documented")
	}

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sample.go", syntheticGoSrc, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse synthetic Go: %v", err)
	}
	rawConsts := map[string]ast.Expr{}
	collectRawConsts(f, rawConsts)
	pkgConsts := resolveConstMap(rawConsts, nil)

	sites := scanEnvKnobCalls(fset, f, pkgConsts)
	sites = append(sites, scanRustSource("userspace-dp/src/sample.rs", syntheticRustSrc)...)

	violations := checkEnvKnobViolations(sites, docKnobs)
	joined := strings.Join(violations, "\n")

	wantSubstrings := []string{
		"XPF_SCOPED_UNDOC",
		"XPF_UNDOCUMENTED_KNOB",
		"XPF_UNDOCUMENTED_CONST",
		"XPF_UNDOCUMENTED_LOOKUP",
		"XPF_UNDOCUMENTED_SYSCALL",
		"non-alias BPFRX_ env knob BPFRX_DIRECT_FORBIDDEN",
		"XPF_UNDOCUMENTED_INT",
		"non-alias BPFRX_ env knob BPFRX_UNLISTED_ALIAS",
		"XPF_RUST_AFTER_CFGTEST_LITERAL",
		"XPF_RUST_AFTER_CFGTEST_CONST",
		"non-alias BPFRX_ env knob BPFRX_RUST_FORBIDDEN",
		"stale inventory entry XPF_STALE_DOC_ENTRY",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(joined, want) {
			t.Errorf("expected violation containing %q, got:\n%s", want, joined)
		}
	}
	for _, forbidden := range []string{
		"XPF_DOCUMENTED_CANONICAL",
		"BPFRX_NEIGHBOR_PROBE_MAX_TARGETS",
		"XPF_TEST_ONLY_SHOULD_NOT_FLAG",
		"XPF_INLINE_TEST_HELPER_OK",
		"XPF_COMMENTED_OUT_IGNORED",
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("unexpected violation for %q:\n%s", forbidden, joined)
		}
	}
}

// #20917: Two Rust functions in one file defining same-named local const KEY: &str
// must resolve independently by lexical scope in BOTH declaration orders so an
// undocumented XPF_ knob can never be shadowed out of the census by a later
// documented binding.
func TestScanRustSourceScopedSameNamedConsts20917(t *testing.T) {
	cases := []struct {
		name      string
		src       string
		wantLine  string
		wantUndoc string
	}{
		{
			name: "undoc_first_doc_second",
			src: `fn alpha() {
    const KEY: &str = "XPF_NEW_LIMIT";
    let _ = std::env::var(KEY);
}
fn beta() {
    const KEY: &str = "XPF_EXISTING_LIMIT";
    let _ = std::env::var(KEY);
}
`,
			wantLine:  "sample.rs:3",
			wantUndoc: "XPF_NEW_LIMIT",
		},
		{
			name: "doc_first_undoc_second",
			src: `fn beta() {
    const KEY: &str = "XPF_EXISTING_LIMIT";
    let _ = std::env::var(KEY);
}
fn alpha() {
    const KEY: &str = "XPF_NEW_LIMIT";
    let _ = std::env::var(KEY);
}
`,
			wantLine:  "sample.rs:7",
			wantUndoc: "XPF_NEW_LIMIT",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sites := scanRustSource("sample.rs", tc.src)
			// Documenting only XPF_EXISTING_LIMIT must yield exactly one violation
			// at XPF_NEW_LIMIT's actual reader location.
			onlyExisting := map[string]bool{"XPF_EXISTING_LIMIT": true}
			violations := checkEnvKnobViolations(sites, onlyExisting)
			if len(violations) != 1 {
				t.Fatalf("got %d violations (%v), want exactly 1", len(violations), violations)
			}
			if !strings.Contains(violations[0], tc.wantLine) || !strings.Contains(violations[0], tc.wantUndoc) {
				t.Fatalf("violation = %q, want pos %q and knob %q", violations[0], tc.wantLine, tc.wantUndoc)
			}

			// Documenting both must yield zero violations.
			both := map[string]bool{"XPF_EXISTING_LIMIT": true, "XPF_NEW_LIMIT": true}
			if got := checkEnvKnobViolations(sites, both); len(got) != 0 {
				t.Fatalf("documenting both still produced violations: %v", got)
			}
		})
	}
}
