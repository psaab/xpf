package docsref

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// uncachedCensusPackages14649 are the tree-reading census packages whose
// verdicts depend on inputs the go test cache does not hash: the working
// tree, the git index, and `git grep` output. See the #6626/#14649 comment
// above the -count=1 leg in the Makefile's test-go target.
var uncachedCensusPackages14649 = []string{
	// #19080: internal/testguard's RequireGitCheckout and its tests exec
	// `git` (rev-parse, init/add/commit).
	"./internal/testguard/",
	"./pkg/refactoraudit/",
	"./pkg/docsref/",
	"./pkg/memlockcensus/",
	// #15255 (A91-04): pkg/dataplane's eBPF-retirement canaries exec
	// `git ls-files` / `git archive HEAD` (legacy_bpf_manifest_canary,
	// userspace_xdp_manifest_launder). Index/HEAD are not cache inputs,
	// so a re-added legacy BPF source returned "ok (cached)".
	"./pkg/dataplane/",
	// #18642: pkg/upgrade/manifest's drift canary (#17101,
	// TestManagedBinaryDriftCanary) builds its census scope from
	// `git ls-files`. A newly tracked shell site holding a stale BINS=
	// list changes only the index, so the cached leg returned "ok".
	// #19002: pkg/config's cluster-key census (#18744,
	// TestNoTrackedFileCarriesARealClusterKey18744) builds its census
	// scope from `git ls-files`. A newly tracked *.conf/*.set/*.md file
	// carrying a real key changes only the index, so the cached leg
	// returned "ok" without running.
	"./pkg/config/",
	"./pkg/upgrade/manifest/",
}

// uncachedCensusMissing14649 returns the census packages that no recipe line
// of the Makefile's test-go target runs with -count=1.
//
// The property is per-package and per-line, not a file-wide string search:
// a package named only in a comment, or named on a cached invocation while
// -count=1 sits on a different line, is exactly the cached-pass bug wearing
// the shape of a fix (#6626's audit_canary lesson, applied to #14649).
func uncachedCensusMissing14649(mk string) []string {
	lines := strings.Split(mk, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "test-go:") {
			start = i
			break
		}
	}
	if start < 0 {
		return append([]string{}, uncachedCensusPackages14649...)
	}
	satisfied := map[string]bool{}
	for _, line := range lines[start+1:] {
		if line == "" {
			break // end of the test-go recipe block
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue // recipe comment lines prove nothing
		}
		if !strings.Contains(line, "-count=1") {
			continue
		}
		for _, pkg := range uncachedCensusPackages14649 {
			if strings.Contains(line, pkg) {
				satisfied[pkg] = true
			}
		}
	}
	var missing []string
	for _, pkg := range uncachedCensusPackages14649 {
		if !satisfied[pkg] {
			missing = append(missing, pkg)
		}
	}
	return missing
}

// TestMakefileRunsTreeCensusesUncached14649 binds the #14649 fix to the
// wiring that makes it live.
//
// Both this package and pkg/memlockcensus decide their verdicts from
// `git grep` over the tracked tree and read only the files it lists.
// Neither the cited/registered files (unless compiled into this package),
// the index, nor the grep output is a go test cache input, so under the
// plain ./... leg a new dangling citation or a new unregistered
// RemoveMemlock guard changes nothing the cache hashes: in a linked
// worktree `make test-go` returned "ok (cached)" for a tree carrying a
// new violation, even after `git add`, while -count=1 failed. Nothing
// inside Go can detect that from within a cached run — the test simply
// never executes — so the fix lives in the Makefile and this test guards
// the Makefile.
//
// FAIL-ON-REVERT: drop ./pkg/docsref/ or ./pkg/memlockcensus/ from the
// -count=1 leg of the test-go target, or drop -count=1 from that leg.
func TestMakefileRunsTreeCensusesUncached14649(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	if missing := uncachedCensusMissing14649(string(b)); len(missing) > 0 {
		t.Fatalf("#14649: the Makefile test-go target does not run %s with -count=1.\n\n"+
			"These packages read the tracked tree via git grep, which is not a go test "+
			"cache input, so on the cached ./... leg a new violation in a linked "+
			"worktree returns \"ok (cached)\" and the gate passes without running. "+
			"Add the package(s) to the -count=1 leg in test-go (see the #6626/#14649 "+
			"comment there).", strings.Join(missing, ", "))
	}
}

// TestUncachedCensusGuardRejectsStaleShapes14649 pins the guard itself:
// the shapes that look like the fix but leave a census cached must be
// reported missing, or the guard above would green on a reverted Makefile.
func TestUncachedCensusGuardRejectsStaleShapes14649(t *testing.T) {
	cases := []struct {
		name string
		mk   string
		want []string
	}{
		{
			name: "all seven uncached on one leg",
			mk: "test-go:\n" +
				"\tbash ./scripts/go-test-json.sh \"\" \"$(GO)\" -count=1 ./internal/testguard/ ./pkg/refactoraudit/ ./pkg/docsref/ ./pkg/memlockcensus/ ./pkg/dataplane/ ./pkg/config/ ./pkg/upgrade/manifest/\n\n",
			want: nil,
		},
		{
			name: "refactoraudit only is the pre-14649 shape",
			mk: "test-go:\n" +
				"\tbash ./scripts/go-test-json.sh \"\" \"$(GO)\" -count=1 ./pkg/refactoraudit/\n\n",
			want: []string{"./internal/testguard/", "./pkg/docsref/", "./pkg/memlockcensus/", "./pkg/dataplane/", "./pkg/config/", "./pkg/upgrade/manifest/"},
		},
		{
			name: "named without -count=1 is cached",
			mk: "test-go:\n" +
				"\tbash ./scripts/go-test-json.sh \"\" \"$(GO)\" ./internal/testguard/ ./pkg/refactoraudit/ ./pkg/docsref/ ./pkg/memlockcensus/ ./pkg/dataplane/ ./pkg/config/ ./pkg/upgrade/manifest/\n\n",
			want: []string{"./internal/testguard/", "./pkg/refactoraudit/", "./pkg/docsref/", "./pkg/memlockcensus/", "./pkg/dataplane/", "./pkg/config/", "./pkg/upgrade/manifest/"},
		},
		{
			name: "named only in a comment proves nothing",
			mk: "test-go:\n" +
				"\t# -count=1 ./internal/testguard/ ./pkg/refactoraudit/ ./pkg/docsref/ ./pkg/memlockcensus/ ./pkg/dataplane/ ./pkg/config/ ./pkg/upgrade/manifest/\n" +
				"\tbash ./scripts/go-test-json.sh \"\" \"$(GO)\" -count=1 ./pkg/refactoraudit/\n\n",
			want: []string{"./internal/testguard/", "./pkg/docsref/", "./pkg/memlockcensus/", "./pkg/dataplane/", "./pkg/config/", "./pkg/upgrade/manifest/"},
		},
		{
			name: "count1 on another line does not uncache this one",
			mk: "test-go:\n" +
				"\tbash ./scripts/go-test-json.sh \"\" \"$(GO)\" -count=1 ./pkg/refactoraudit/\n" +
				"\tbash ./scripts/go-test-json.sh \"\" \"$(GO)\" ./internal/testguard/ ./pkg/docsref/ ./pkg/memlockcensus/ ./pkg/dataplane/ ./pkg/config/ ./pkg/upgrade/manifest/\n\n",
			want: []string{"./internal/testguard/", "./pkg/docsref/", "./pkg/memlockcensus/", "./pkg/dataplane/", "./pkg/config/", "./pkg/upgrade/manifest/"},
		},
		{
			name: "no test-go target at all",
			mk:   "test:\n\t@true\n",
			want: []string{"./internal/testguard/", "./pkg/refactoraudit/", "./pkg/docsref/", "./pkg/memlockcensus/", "./pkg/dataplane/", "./pkg/config/", "./pkg/upgrade/manifest/"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := uncachedCensusMissing14649(tc.mk)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("uncachedCensusMissing14649 = %v, want %v", got, tc.want)
			}
		})
	}
}

// gitExecPackages15255 returns the sorted repo-relative package dirs
// whose tests exec git — every package whose verdict can change with the
// index/HEAD without any hashed input changing (#15255 A91-04). The census
// is derived from the Go AST (#18736), not a literal string match: it
// catches exec.Command("git", ...), exec.CommandContext(ctx, "git", ...),
// aliased os/exec imports, exec.Cmd{Path: ...}, os.StartProcess/syscall.Exec,
// const/var/LookPath/filepath.Join indirection, local closures, and
// package-local helper wrappers (including helpers defined in non-test .go
// files of the same package).
func gitExecPackages15255(root string) ([]string, error) {
	dirFiles := map[string][]string{}
	dirHasTest := map[string]bool{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			switch info.Name() {
			case ".git", "target", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		dir := filepath.Dir(path)
		dirFiles[dir] = append(dirFiles[dir], path)
		if strings.HasSuffix(path, "_test.go") {
			dirHasTest[dir] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out []string
	for dir, files := range dirFiles {
		if !dirHasTest[dir] {
			continue
		}
		execsGit, err := pkgTestsExecGit18736(files)
		if err != nil {
			return nil, err
		}
		if !execsGit {
			continue
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return nil, err
		}
		out = append(out, "./"+filepath.ToSlash(rel)+"/")
	}
	sort.Strings(out)
	return out, nil
}

type gitScanFile struct {
	path            string
	isTest          bool
	file            *ast.File
	execAliases     map[string]bool
	osAliases       map[string]bool
	syscallAliases  map[string]bool
	filepathAliases map[string]bool
	selfPkgAliases  map[string]bool
}

type gitScanFunc struct {
	name    string
	isTest  bool
	isMeth  bool
	file    *gitScanFile
	params  []string
	body    *ast.BlockStmt
	results int
}

func isGitBinaryString(s string) bool {
	return s == "git" || strings.HasSuffix(s, "/git")
}

func flattenParamNames(fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var names []string
	for _, field := range fl.List {
		if len(field.Names) == 0 {
			names = append(names, "")
			continue
		}
		for _, id := range field.Names {
			names = append(names, id.Name)
		}
	}
	return names
}

func parseImportAliases(f *ast.File, nonTestPkgName string) *gitScanFile {
	sf := &gitScanFile{
		file:            f,
		execAliases:     map[string]bool{},
		osAliases:       map[string]bool{},
		syscallAliases:  map[string]bool{},
		filepathAliases: map[string]bool{},
		selfPkgAliases:  map[string]bool{},
	}
	for _, imp := range f.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		local := ""
		if imp.Name != nil {
			local = imp.Name.Name
		} else {
			if idx := strings.LastIndex(importPath, "/"); idx >= 0 {
				local = importPath[idx+1:]
			} else {
				local = importPath
			}
		}
		if local == "_" {
			continue
		}
		switch importPath {
		case "os/exec":
			sf.execAliases[local] = true
		case "os":
			sf.osAliases[local] = true
		case "syscall":
			sf.syscallAliases[local] = true
		case "path/filepath":
			sf.filepathAliases[local] = true
		default:
			if nonTestPkgName != "" && (importPath == nonTestPkgName || strings.HasSuffix(importPath, "/"+nonTestPkgName)) {
				sf.selfPkgAliases[local] = true
			}
		}
	}
	return sf
}

func evalStringConst(expr ast.Expr, consts map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, err := strconv.Unquote(e.Value)
			return s, err == nil
		}
	case *ast.Ident:
		s, ok := consts[e.Name]
		return s, ok
	case *ast.ParenExpr:
		return evalStringConst(e.X, consts)
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			l, lok := evalStringConst(e.X, consts)
			r, rok := evalStringConst(e.Y, consts)
			if lok && rok {
				return l + r, true
			}
		}
	}
	return "", false
}

func isPkgCall(call *ast.CallExpr, aliases map[string]bool, fnName string) bool {
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		if id, ok := fun.X.(*ast.Ident); ok && aliases[id.Name] && fun.Sel.Name == fnName {
			return true
		}
	case *ast.Ident:
		if aliases["."] && fun.Name == fnName {
			return true
		}
	}
	return false
}

func isGitBinaryExpr(expr ast.Expr, sf *gitScanFile, gitNames map[string]bool, strConsts map[string]string, gitRetFuncs map[string]bool) bool {
	if s, ok := evalStringConst(expr, strConsts); ok {
		return isGitBinaryString(s)
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return isGitBinaryExpr(e.X, sf, gitNames, strConsts, gitRetFuncs)
	case *ast.Ident:
		return gitNames[e.Name]
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return isGitBinaryExpr(e.Y, sf, gitNames, strConsts, gitRetFuncs)
		}
	case *ast.CallExpr:
		if isPkgCall(e, sf.execAliases, "LookPath") && len(e.Args) >= 1 {
			return isGitBinaryExpr(e.Args[0], sf, gitNames, strConsts, gitRetFuncs)
		}
		if isPkgCall(e, sf.filepathAliases, "Join") && len(e.Args) >= 1 {
			return isGitBinaryExpr(e.Args[len(e.Args)-1], sf, gitNames, strConsts, gitRetFuncs)
		}
		if id, ok := e.Fun.(*ast.Ident); ok {
			if id.Name == "string" && len(e.Args) == 1 {
				return isGitBinaryExpr(e.Args[0], sf, gitNames, strConsts, gitRetFuncs)
			}
			if gitRetFuncs[id.Name] {
				return true
			}
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && sf.selfPkgAliases[id.Name] && gitRetFuncs[sel.Sel.Name] {
				return true
			}
		}
	}
	return false
}

// directExecCmdArg returns the command-name expression if call directly
// launches an external process via os/exec, os.StartProcess, or syscall.Exec.
func directExecCmdArg(call *ast.CallExpr, sf *gitScanFile) (ast.Expr, bool) {
	if isPkgCall(call, sf.execAliases, "Command") && len(call.Args) >= 1 {
		return call.Args[0], true
	}
	if isPkgCall(call, sf.execAliases, "CommandContext") && len(call.Args) >= 2 {
		return call.Args[1], true
	}
	if isPkgCall(call, sf.osAliases, "StartProcess") && len(call.Args) >= 1 {
		return call.Args[0], true
	}
	if isPkgCall(call, sf.syscallAliases, "Exec") && len(call.Args) >= 1 {
		return call.Args[0], true
	}
	return nil, false
}

// execCmdLitPathExpr returns the Path expression if cl is an exec.Cmd{...}
// composite literal.
func execCmdLitPathExpr(cl *ast.CompositeLit, sf *gitScanFile) (ast.Expr, bool) {
	isExecCmd := false
	switch t := cl.Type.(type) {
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok && sf.execAliases[id.Name] && t.Sel.Name == "Cmd" {
			isExecCmd = true
		}
	case *ast.Ident:
		if sf.execAliases["."] && t.Name == "Cmd" {
			isExecCmd = true
		}
	}
	if !isExecCmd {
		return nil, false
	}
	for i, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Path" {
				return kv.Value, true
			}
		} else if i == 0 {
			return elt, true
		}
	}
	return nil, false
}

// pkgTestsExecGit18736 reports whether any *_test.go file in files executes git
// directly, via a const/var/LookPath/closure indirection, or via a helper
// function in the same package directory.
func pkgTestsExecGit18736(files []string) (bool, error) {
	// Fast sound pre-filter: a package directory cannot reach os/exec,
	// os.StartProcess, or syscall.Exec unless at least one .go file in the
	// directory mentions one of those tokens.
	rawFiles := make([][]byte, len(files))
	hasExecToken := false
	for i, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			return false, err
		}
		rawFiles[i] = raw
		if !hasExecToken &&
			(bytes.Contains(raw, []byte(`"os/exec"`)) ||
				bytes.Contains(raw, []byte(`"syscall"`)) ||
				bytes.Contains(raw, []byte("StartProcess"))) {
			hasExecToken = true
		}
	}
	if !hasExecToken {
		return false, nil
	}

	fset := token.NewFileSet()
	parsed := make([]*ast.File, 0, len(files))
	nonTestPkgName := ""
	for i, path := range files {
		f, err := parser.ParseFile(fset, path, rawFiles[i], 0)
		if err != nil {
			return false, err
		}
		parsed = append(parsed, f)
		if !strings.HasSuffix(path, "_test.go") && nonTestPkgName == "" {
			nonTestPkgName = f.Name.Name
		}
	}

	scanFiles := make([]*gitScanFile, 0, len(files))
	var funcs []*gitScanFunc
	topFuncs := map[string][]*gitScanFunc{}
	methFuncs := map[string][]*gitScanFunc{}

	for i, f := range parsed {
		sf := parseImportAliases(f, nonTestPkgName)
		sf.path = files[i]
		sf.isTest = strings.HasSuffix(files[i], "_test.go")
		scanFiles = append(scanFiles, sf)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			gf := &gitScanFunc{
				name:   fd.Name.Name,
				isTest: sf.isTest,
				isMeth: fd.Recv != nil,
				file:   sf,
				params: flattenParamNames(fd.Type.Params),
				body:   fd.Body,
			}
			if fd.Type.Results != nil {
				gf.results = fd.Type.Results.NumFields()
			}
			funcs = append(funcs, gf)
			if gf.isMeth {
				methFuncs[gf.name] = append(methFuncs[gf.name], gf)
			} else {
				topFuncs[gf.name] = append(topFuncs[gf.name], gf)
			}
		}
	}

	// Phase 1: package-level string constants, git-binary vars, and functions
	// returning a git binary path (fixed point).
	strConsts := map[string]string{}
	pkgGitNames := map[string]bool{}
	gitRetFuncs := map[string]bool{}
	for changed := true; changed; {
		changed = false
		for _, sf := range scanFiles {
			for _, decl := range sf.file.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
					continue
				}
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for idx, name := range vs.Names {
						if name.Name == "_" {
							continue
						}
						var val ast.Expr
						if idx < len(vs.Values) {
							val = vs.Values[idx]
						} else if len(vs.Values) == 1 && idx == 0 {
							val = vs.Values[0]
						}
						if val == nil {
							continue
						}
						if s, ok := evalStringConst(val, strConsts); ok {
							if _, seen := strConsts[name.Name]; !seen {
								strConsts[name.Name] = s
								changed = true
							}
						}
						if isGitBinaryExpr(val, sf, pkgGitNames, strConsts, gitRetFuncs) {
							if !pkgGitNames[name.Name] {
								pkgGitNames[name.Name] = true
								changed = true
							}
						}
					}
				}
			}
		}
		for _, gf := range funcs {
			if gf.isMeth || gf.results == 0 || gitRetFuncs[gf.name] {
				continue
			}
			ast.Inspect(gf.body, func(n ast.Node) bool {
				ret, ok := n.(*ast.ReturnStmt)
				if !ok {
					return true
				}
				for _, res := range ret.Results {
					if isGitBinaryExpr(res, gf.file, pkgGitNames, strConsts, gitRetFuncs) {
						gitRetFuncs[gf.name] = true
						changed = true
						return false
					}
				}
				return true
			})
		}
	}

	// Phase 2: inter-procedural summary of which functions exec git
	// unconditionally (execsGit) and which parameter positions flow to an exec
	// command-name sink (cmdParamIdx).
	execsGit := map[*gitScanFunc]bool{}
	cmdParamIdx := map[*gitScanFunc]map[int]bool{}
	for _, gf := range funcs {
		cmdParamIdx[gf] = map[int]bool{}
	}

	resolveCallees := func(call *ast.CallExpr, sf *gitScanFile) []*gitScanFunc {
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			return topFuncs[fun.Name]
		case *ast.SelectorExpr:
			if id, ok := fun.X.(*ast.Ident); ok && sf.selfPkgAliases[id.Name] {
				return topFuncs[fun.Sel.Name]
			}
			return methFuncs[fun.Sel.Name]
		}
		return nil
	}

	// analyzeBlock evaluates a function or closure body given its parameter
	// names and enclosing git-name / outer-parameter-alias maps. Returns:
	//   - hitGit: body unconditionally execs git
	//   - ownHits: parameter indices of this block that flow to an exec sink
	//   - outerHits: parameter indices of the immediately enclosing block that
	//     flow to an exec sink through this nested closure
	var analyzeBlock func(body *ast.BlockStmt, sf *gitScanFile, params []string, outerGit map[string]bool, outerParamAlias map[string]int) (bool, map[int]bool, map[int]bool)
	analyzeBlock = func(body *ast.BlockStmt, sf *gitScanFile, params []string, outerGit map[string]bool, outerParamAlias map[string]int) (bool, map[int]bool, map[int]bool) {
		localGit := map[string]bool{}
		for k, v := range outerGit {
			localGit[k] = v
		}
		outerAliases := map[string]int{}
		for k, v := range outerParamAlias {
			outerAliases[k] = v
		}
		ownParams := map[string]int{}
		ownAliases := map[string]int{}
		for i, p := range params {
			if p != "" && p != "_" {
				ownParams[p] = i
				delete(localGit, p)
				delete(outerAliases, p)
			}
		}
		type closureSummary struct {
			execsGit  bool
			cmdIdx    map[int]bool
			outerHits map[int]bool
		}
		closures := map[string]closureSummary{}

		combinedOwnParamMap := func() map[string]int {
			m := map[string]int{}
			for k, v := range ownParams {
				m[k] = v
			}
			for k, v := range ownAliases {
				m[k] = v
			}
			return m
		}

		// Collect local variable bindings, parameter aliases, and local closures.
		ast.Inspect(body, func(n ast.Node) bool {
			if _, isLit := n.(*ast.FuncLit); isLit {
				return false // handled when bound or invoked
			}
			bind := func(name string, rhs ast.Expr) {
				if name == "_" || rhs == nil {
					return
				}
				if fl, ok := rhs.(*ast.FuncLit); ok {
					cGit, cIdx, cOuter := analyzeBlock(fl.Body, sf, flattenParamNames(fl.Type.Params), localGit, combinedOwnParamMap())
					closures[name] = closureSummary{execsGit: cGit, cmdIdx: cIdx, outerHits: cOuter}
					return
				}
				if isGitBinaryExpr(rhs, sf, localGit, strConsts, gitRetFuncs) {
					localGit[name] = true
				}
				if rid, ok := rhs.(*ast.Ident); ok {
					if idx, ok := ownParams[rid.Name]; ok {
						ownAliases[name] = idx
					} else if idx, ok := ownAliases[rid.Name]; ok {
						ownAliases[name] = idx
					} else if idx, ok := outerAliases[rid.Name]; ok {
						outerAliases[name] = idx
					}
				}
			}
			switch s := n.(type) {
			case *ast.AssignStmt:
				for i, lhs := range s.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok {
						continue
					}
					var rhs ast.Expr
					if i < len(s.Rhs) {
						rhs = s.Rhs[i]
					} else if len(s.Rhs) == 1 && i == 0 {
						rhs = s.Rhs[0]
					}
					bind(id.Name, rhs)
				}
			case *ast.ValueSpec:
				for i, id := range s.Names {
					var rhs ast.Expr
					if i < len(s.Values) {
						rhs = s.Values[i]
					} else if len(s.Values) == 1 && i == 0 {
						rhs = s.Values[0]
					}
					bind(id.Name, rhs)
				}
			}
			return true
		})

		hitGit := false
		ownHits := map[int]bool{}
		outerHits := map[int]bool{}
		checkCmdArg := func(arg ast.Expr) {
			if isGitBinaryExpr(arg, sf, localGit, strConsts, gitRetFuncs) {
				hitGit = true
			}
			if id, ok := arg.(*ast.Ident); ok {
				if idx, ok := ownParams[id.Name]; ok {
					ownHits[idx] = true
				} else if idx, ok := ownAliases[id.Name]; ok {
					ownHits[idx] = true
				} else if idx, ok := outerAliases[id.Name]; ok {
					outerHits[idx] = true
				}
			}
		}

		ast.Inspect(body, func(n ast.Node) bool {
			if fl, ok := n.(*ast.FuncLit); ok {
				// Analyze nested closures (e.g. t.Run("...", func(t *testing.T) { ... }))
				// directly so git exec inside subtests is attributed to the enclosing func.
				cGit, _, cOuter := analyzeBlock(fl.Body, sf, flattenParamNames(fl.Type.Params), localGit, combinedOwnParamMap())
				if cGit {
					hitGit = true
				}
				for idx := range cOuter {
					ownHits[idx] = true
				}
				return false
			}
			if cl, ok := n.(*ast.CompositeLit); ok {
				if pathExpr, ok := execCmdLitPathExpr(cl, sf); ok {
					checkCmdArg(pathExpr)
				}
				return true
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if cmdArg, ok := directExecCmdArg(call, sf); ok {
				checkCmdArg(cmdArg)
			}
			// Immediately invoked closure: func(bin string) { exec.Command(bin) }("git")
			if fl, ok := call.Fun.(*ast.FuncLit); ok {
				cGit, cIdx, cOuter := analyzeBlock(fl.Body, sf, flattenParamNames(fl.Type.Params), localGit, combinedOwnParamMap())
				if cGit {
					hitGit = true
				}
				for idx := range cOuter {
					ownHits[idx] = true
				}
				for idx := range cIdx {
					if idx < len(call.Args) {
						checkCmdArg(call.Args[idx])
					}
				}
			}
			// Local closure variable call: run("git", "status")
			if id, ok := call.Fun.(*ast.Ident); ok {
				if cs, ok := closures[id.Name]; ok {
					if cs.execsGit {
						hitGit = true
					}
					for idx := range cs.outerHits {
						ownHits[idx] = true
					}
					for idx := range cs.cmdIdx {
						if idx < len(call.Args) {
							checkCmdArg(call.Args[idx])
						}
					}
				}
			}
			// Package-local function / method calls
			for _, callee := range resolveCallees(call, sf) {
				if execsGit[callee] {
					hitGit = true
				}
				for idx := range cmdParamIdx[callee] {
					if idx < len(call.Args) {
						checkCmdArg(call.Args[idx])
					}
				}
			}
			return true
		})

		return hitGit, ownHits, outerHits
	}

	// Build reverse call graph so fixed-point propagation only revisits
	// callers of functions whose summary actually changed.
	callersOf := map[*gitScanFunc][]*gitScanFunc{}
	for _, gf := range funcs {
		seen := map[*gitScanFunc]bool{}
		ast.Inspect(gf.body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			for _, callee := range resolveCallees(call, gf.file) {
				if !seen[callee] {
					seen[callee] = true
					callersOf[callee] = append(callersOf[callee], gf)
				}
			}
			return true
		})
	}

	worklist := make([]*gitScanFunc, 0, len(funcs))
	inQueue := make(map[*gitScanFunc]bool, len(funcs))
	for _, gf := range funcs {
		worklist = append(worklist, gf)
		inQueue[gf] = true
	}
	for len(worklist) > 0 {
		gf := worklist[0]
		worklist = worklist[1:]
		delete(inQueue, gf)

		hitGit, hitParams, _ := analyzeBlock(gf.body, gf.file, gf.params, pkgGitNames, nil)
		updated := false
		if hitGit && !execsGit[gf] {
			execsGit[gf] = true
			updated = true
		}
		for idx := range hitParams {
			if !cmdParamIdx[gf][idx] {
				cmdParamIdx[gf][idx] = true
				updated = true
			}
		}
		if updated {
			for _, caller := range callersOf[gf] {
				if !inQueue[caller] {
					inQueue[caller] = true
					worklist = append(worklist, caller)
				}
			}
		}
	}

	// Any function in a *_test.go file that execs git flags the package.
	for _, gf := range funcs {
		if gf.isTest && execsGit[gf] {
			return true, nil
		}
	}
	// Also check package-level var initializers in *_test.go files.
	for _, sf := range scanFiles {
		if !sf.isTest {
			continue
		}
		var initHit bool
		for _, decl := range sf.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			ast.Inspect(gd, func(n ast.Node) bool {
				if initHit {
					return false
				}
				if cl, ok := n.(*ast.CompositeLit); ok {
					if pathExpr, ok := execCmdLitPathExpr(cl, sf); ok && isGitBinaryExpr(pathExpr, sf, pkgGitNames, strConsts, gitRetFuncs) {
						initHit = true
						return false
					}
				}
				if call, ok := n.(*ast.CallExpr); ok {
					if cmdArg, ok := directExecCmdArg(call, sf); ok && isGitBinaryExpr(cmdArg, sf, pkgGitNames, strConsts, gitRetFuncs) {
						initHit = true
						return false
					}
					for _, callee := range resolveCallees(call, sf) {
						if execsGit[callee] {
							initHit = true
							return false
						}
						for idx := range cmdParamIdx[callee] {
							if idx < len(call.Args) && isGitBinaryExpr(call.Args[idx], sf, pkgGitNames, strConsts, gitRetFuncs) {
								initHit = true
								return false
							}
						}
					}
				}
				return true
			})
		}
		if initHit {
			return true, nil
		}
	}
	return false, nil
}

// TestMakefileRunsTreeCensusesUncached15255 is the #15255 closure of
// the #14649 guard: the uncached leg must cover EVERY package whose
// tests exec git, derived by scanning the tree — not the three
// packages somebody remembered in 14649. pkg/dataplane's canaries
// (`git ls-files bpf/**`, `git archive HEAD`) were the escape: a
// re-added legacy BPF source changed only the index, the cached
// ./... leg returned "ok (cached)", and the retirement gate passed
// without running.
//
// FAIL-ON-REVERT: drop ./pkg/dataplane/ from the -count=1 leg, or
// add a git-execing *_test.go to any package outside the leg.
func TestMakefileRunsTreeCensusesUncached15255(t *testing.T) {
	root := repoRoot(t)
	want, err := gitExecPackages15255(root)
	if err != nil {
		t.Fatalf("scan tree for git-execing tests: %v", err)
	}
	if len(want) < 4 {
		t.Fatalf("only %v git-exec packages found — the scan is broken, so "+
			"the 'all covered' result below would be vacuous", want)
	}
	// The derived set and the pinned list must agree: a new git-exec
	// package forces an explicit addition here AND to the Makefile.
	pinned := append([]string{}, uncachedCensusPackages14649...)
	sort.Strings(pinned)
	if strings.Join(want, ",") != strings.Join(pinned, ",") {
		t.Fatalf("#15255: git-execing test packages %v do not match the pinned "+
			"uncached census list %v — add the new package to both "+
			"uncachedCensusPackages14649 and the Makefile -count=1 leg, or stop "+
			"execing git from its tests", want, pinned)
	}
	b, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	if missing := uncachedCensusMissing14649(string(b)); len(missing) > 0 {
		t.Fatalf("#15255: the Makefile test-go target does not run %s with -count=1, "+
			"so its git-driven canaries can pass from cache without running",
			strings.Join(missing, ", "))
	}
}

// TestGitExecPackages18736 pins the AST-based git-exec census against mutants
// that escaped the pre-#18736 literal `exec.Command("git"` scan:
//   - exec.CommandContext(ctx, "git", ...) (review seat K's mutant M-B)
//   - aliased os/exec imports
//   - const/var/exec.LookPath indirection
//   - package-local helper wrappers (in *_test.go and in non-test .go files)
//   - zero-arg helpers, local closures, nested t.Run closures, and exec.Cmd{Path}
//
// Plus negative controls proving comments, string literals, non-git commands,
// and unused non-test exec helpers do not trigger false positives.
func TestGitExecPackages18736(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{
			name: "direct exec.Command",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("os/exec"; "testing")
func TestA(t *testing.T) { _ = exec.Command("git", "status") }
`,
			},
			want: true,
		},
		{
			name: "exec.CommandContext mutant M-B",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("context"; "os/exec"; "testing")
func TestA(t *testing.T) { _ = exec.CommandContext(context.Background(), "git", "ls-files") }
`,
			},
			want: true,
		},
		{
			name: "aliased os/exec import",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("context"; osexec "os/exec"; "testing")
func TestA(t *testing.T) { _ = osexec.CommandContext(context.Background(), "git", "status") }
`,
			},
			want: true,
		},
		{
			name: "package const and var indirection",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("os/exec"; "testing")
const gitTool = "git"
var bin = gitTool
func TestA(t *testing.T) { _ = exec.Command(bin, "rev-parse", "HEAD") }
`,
			},
			want: true,
		},
		{
			name: "local LookPath indirection",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("context"; "os/exec"; "testing")
func TestA(t *testing.T) {
	bin, _ := exec.LookPath("git")
	_ = exec.CommandContext(context.Background(), bin, "status")
}
`,
			},
			want: true,
		},
		{
			name: "helper wrapper in test file",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("context"; "os/exec"; "testing")
func runTool(ctx context.Context, name string, args ...string) {
	_ = exec.CommandContext(ctx, name, args...)
}
func TestA(t *testing.T) { runTool(context.Background(), "git", "ls-files") }
`,
			},
			want: true,
		},
		{
			name: "helper wrapper in non-test file of same package",
			files: map[string]string{
				"pkg/m/exec.go": `package m
import ("context"; "os/exec")
func runCmd(ctx context.Context, name string, args ...string) {
	_ = exec.CommandContext(ctx, name, args...)
}
`,
				"pkg/m/a_test.go": `package m
import ("context"; "testing")
func TestA(t *testing.T) { runCmd(context.Background(), "git", "status") }
`,
			},
			want: true,
		},
		{
			name: "zero-arg git helper in non-test file called by test",
			files: map[string]string{
				"pkg/m/git.go": `package m
import "os/exec"
func checkRepo() { _ = exec.Command("git", "rev-parse", "--is-inside-work-tree") }
`,
				"pkg/m/a_test.go": `package m
import "testing"
func TestA(t *testing.T) { checkRepo() }
`,
			},
			want: true,
		},
		{
			name: "local closure helper",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("os/exec"; "testing")
func TestA(t *testing.T) {
	run := func(bin string, args ...string) { _ = exec.Command(bin, args...) }
	run("git", "status")
}
`,
			},
			want: true,
		},
		{
			name: "helper with nested t.Run closure",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("context"; "os/exec"; "testing")
func runSub(t *testing.T, bin string) {
	t.Run("sub", func(t *testing.T) {
		_ = exec.CommandContext(context.Background(), bin, "status")
	})
}
func TestA(t *testing.T) { runSub(t, "git") }
`,
			},
			want: true,
		},
		{
			name: "exec.Cmd composite literal with /usr/bin/git",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("os/exec"; "testing")
func TestA(t *testing.T) { _ = &exec.Cmd{Path: "/usr/bin/git", Args: []string{"git", "status"}} }
`,
			},
			want: true,
		},
		{
			name: "negative: non-git command",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("os/exec"; "testing")
func TestA(t *testing.T) { _ = exec.Command("bash", "-c", "true") }
`,
			},
			want: false,
		},
		{
			name: "negative: comment and string literal only",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import "testing"
// exec.Command("git", "status")
func TestA(t *testing.T) { _ = "exec.Command(\"git\", \"status\")" }
`,
			},
			want: false,
		},
		{
			name: "negative: generic non-test exec helper only called with bash",
			files: map[string]string{
				"pkg/m/exec.go": `package m
import ("context"; "os/exec")
func runCmd(ctx context.Context, name string, args ...string) {
	_ = exec.CommandContext(ctx, name, args...)
}
`,
				"pkg/m/a_test.go": `package m
import ("context"; "testing")
func TestA(t *testing.T) { runCmd(context.Background(), "bash", "-c", "true") }
`,
			},
			want: false,
		},
		{
			name: "negative: similarly named non-git binary",
			files: map[string]string{
				"pkg/m/a_test.go": `package m
import ("os/exec"; "testing")
func TestA(t *testing.T) { _ = exec.Command("git-credential-store", "get") }
`,
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range tc.files {
				full := filepath.Join(root, rel)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			got, err := gitExecPackages15255(root)
			if err != nil {
				t.Fatalf("gitExecPackages15255: %v", err)
			}
			want := []string(nil)
			if tc.want {
				want = []string{"./pkg/m/"}
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("gitExecPackages15255 = %v, want %v", got, want)
			}
		})
	}
}
