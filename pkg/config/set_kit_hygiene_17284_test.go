package config

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Permanent set-command test-kit hygiene guard (#17284, R4-Q56-02).
//
// Prevents two regressions across pkg/config/*_test.go:
//  1. Non-kit clones of parseSetCommands / compileSetStrict / compileSetLenient
//     in `package config` test files (variadic, []string, or single string; via
//     ParseSetCommand+SetPath, ParseSetCommandQuoted/Grouped+SetPathQuoted/Grouped,
//     ApplySetLine, or thin wrappers over the kit helpers).
//  2. Statement-form or blank-assigned SetPath / SetPathQuoted /
//     SetPathQuotedGrouped / ApplySetLine calls that discard the returned error
//     across all pkg/config/*_test.go files.

type setKitViolation struct {
	file   string
	line   int
	kind   string
	name   string
	detail string
}

func (v setKitViolation) String() string {
	return fmt.Sprintf("%s:%d: [%s] %s", v.file, v.line, v.kind, v.detail)
}

func scanSetKitHygieneFile(fset *token.FileSet, file *ast.File, filename string) (clones []setKitViolation, drops []setKitViolation) {
	base := filepath.Base(filename)

	// 1. Bare-statement and blank-assigned SetPath* / ApplySetLine error drops
	//    across ALL pkg/config/*_test.go (both package config and package config_test).
	ast.Inspect(file, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.ExprStmt:
			if call, ok := stmt.X.(*ast.CallExpr); ok {
				if fnName, ok := errorDropCallName(call); ok {
					pos := fset.Position(call.Pos())
					drops = append(drops, setKitViolation{
						file:   base,
						line:   pos.Line,
						kind:   "bare-error-drop",
						name:   fnName,
						detail: fmt.Sprintf("statement-form %s(...) discards returned error; use parseSetCommands/ApplySetLine or check the error", fnName),
					})
				}
			}
		case *ast.AssignStmt:
			if allBlankIdents(stmt.Lhs) && len(stmt.Rhs) == 1 {
				if call, ok := stmt.Rhs[0].(*ast.CallExpr); ok {
					if fnName, ok := errorDropCallName(call); ok {
						pos := fset.Position(call.Pos())
						drops = append(drops, setKitViolation{
							file:   base,
							line:   pos.Line,
							kind:   "blank-error-drop",
							name:   fnName,
							detail: fmt.Sprintf("blank-assigned %s(...) discards returned error; check the error or use parseSetCommands", fnName),
						})
					}
				}
			}
		}
		return true
	})

	// 2. Non-kit clones of parseSetCommands / compileSetStrict / compileSetLenient
	//    in `package config` test files (helpers_test.go is the canonical kit).
	if file.Name == nil || file.Name.Name != "config" || base == "helpers_test.go" {
		return clones, drops
	}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil {
			continue
		}
		name := fn.Name.Name
		if strings.HasPrefix(name, "Test") ||
			strings.HasPrefix(name, "Benchmark") ||
			strings.HasPrefix(name, "Example") ||
			strings.HasPrefix(name, "Fuzz") {
			continue
		}
		if kind, ok := classifySetKitClone(fn); ok {
			pos := fset.Position(fn.Pos())
			clones = append(clones, setKitViolation{
				file:   base,
				line:   pos.Line,
				kind:   kind,
				name:   name,
				detail: fmt.Sprintf("helper %s clones kit %s; delete it and call %s directly", name, kind, kind),
			})
		}
	}

	return clones, drops
}

func errorDropCallName(call *ast.CallExpr) (string, bool) {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		if fun.Name == "ApplySetLine" {
			return "ApplySetLine", true
		}
	case *ast.SelectorExpr:
		switch fun.Sel.Name {
		case "SetPath", "SetPathQuoted", "SetPathQuotedGrouped", "ApplySetLine":
			return fun.Sel.Name, true
		}
	}
	return "", false
}

func allBlankIdents(lhs []ast.Expr) bool {
	if len(lhs) == 0 {
		return false
	}
	for _, expr := range lhs {
		id, ok := expr.(*ast.Ident)
		if !ok || id.Name != "_" {
			return false
		}
	}
	return true
}

func isTestingTParam(expr ast.Expr) bool {
	switch t := expr.(type) {
	case *ast.StarExpr:
		sel, ok := t.X.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return ok && pkg.Name == "testing" && (sel.Sel.Name == "T" || sel.Sel.Name == "B")
	case *ast.SelectorExpr:
		pkg, ok := t.X.(*ast.Ident)
		return ok && pkg.Name == "testing" && t.Sel.Name == "TB"
	}
	return false
}

func isStringInputParam(expr ast.Expr) bool {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name == "string"
	case *ast.Ellipsis:
		id, ok := t.Elt.(*ast.Ident)
		return ok && id.Name == "string"
	case *ast.ArrayType:
		if t.Len != nil {
			return false
		}
		id, ok := t.Elt.(*ast.Ident)
		return ok && id.Name == "string"
	}
	return false
}

func ptrIdentName(expr ast.Expr) (string, bool) {
	star, ok := expr.(*ast.StarExpr)
	if !ok {
		return "", false
	}
	id, ok := star.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	return id.Name, true
}

// classifySetKitClone checks whether fn is a pure non-kit clone of
// parseSetCommands, compileSetStrict, or compileSetLenient.
//
// Helpers that inject hardcoded fixture lines, preprocess strings (TrimSpace,
// Split, Fields, append), call ExpandGroups or SchemaValidate, mutate fields
// (e.g. cfg.Warnings = nil), or return custom tuples/errors are NOT flagged.
func classifySetKitClone(fn *ast.FuncDecl) (string, bool) {
	if fn.Type.Params == nil || fn.Type.Results == nil {
		return "", false
	}
	// Flatten parameter types.
	var paramTypes []ast.Expr
	for _, field := range fn.Type.Params.List {
		n := len(field.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			paramTypes = append(paramTypes, field.Type)
		}
	}
	if len(paramTypes) != 2 || !isTestingTParam(paramTypes[0]) || !isStringInputParam(paramTypes[1]) {
		return "", false
	}
	// Flatten result types.
	var retTypes []ast.Expr
	for _, field := range fn.Type.Results.List {
		n := len(field.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			retTypes = append(retTypes, field.Type)
		}
	}
	if len(retTypes) != 1 {
		return "", false
	}
	retName, ok := ptrIdentName(retTypes[0])
	if !ok || (retName != "ConfigTree" && retName != "Config") {
		return "", false
	}

	var (
		hasParse         bool
		hasSetPath       bool
		hasApplyOrKit    bool
		hasCompileStrict bool
		hasCompileLen    bool
		disqualified     bool
	)

	// Record string literals that appear inside t.Fatal*/Error* calls so we
	// distinguish diagnostic messages from hardcoded fixture lines.
	diagLits := map[*ast.BasicLit]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "Fatal", "Fatalf", "Error", "Errorf":
			for _, arg := range call.Args {
				ast.Inspect(arg, func(an ast.Node) bool {
					if lit, ok := an.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						diagLits[lit] = true
					}
					return true
				})
			}
		}
		return true
	})

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if disqualified || n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if _, isSel := lhs.(*ast.SelectorExpr); isSel {
					// Mutating a field on the tree/config (e.g. c.Warnings = nil)
					// means the helper adds post-processing beyond the kit.
					disqualified = true
					return false
				}
			}
		case *ast.BranchStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.GoStmt, *ast.DeferStmt, *ast.FuncLit:
			// continue/break/switch/closure means non-trivial preprocessing or logic.
			disqualified = true
			return false
		case *ast.BinaryExpr:
			if node.Op == token.ADD {
				// String concatenation (e.g. prefixing a fixture) is not a pure clone.
				disqualified = true
				return false
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING && !diagLits[node] {
				// Hardcoded fixture string outside diagnostic formatting.
				disqualified = true
				return false
			}
		case *ast.CallExpr:
			var cname string
			switch fun := node.Fun.(type) {
			case *ast.Ident:
				cname = fun.Name
			case *ast.SelectorExpr:
				cname = fun.Sel.Name
			default:
				disqualified = true
				return false
			}
			switch cname {
			case "Helper", "Fatal", "Fatalf", "Error", "Errorf", "NewConfigTree", "new", "len":
				// allowed boilerplate
			case "ParseSetCommand", "ParseSetCommandQuoted", "ParseSetCommandGrouped", "ParseSetVerbGroupedClosed":
				hasParse = true
			case "SetPath", "SetPathQuoted", "SetPathQuotedGrouped":
				hasSetPath = true
			case "ApplySetLine", "parseSetCommands", "parseSetCommandsNilMask":
				hasApplyOrKit = true
			case "CompileConfig", "compileTreeStrictKit":
				hasCompileStrict = true
			case "CompileConfigLenient", "compileTreeLenientKit":
				hasCompileLen = true
			case "compileSetStrict":
				hasApplyOrKit = true
				hasCompileStrict = true
			case "compileSetLenient":
				hasApplyOrKit = true
				hasCompileLen = true
			default:
				disqualified = true
				return false
			}
		}
		return true
	})

	if disqualified {
		return "", false
	}
	hasLoader := hasApplyOrKit || (hasParse && hasSetPath)
	if !hasLoader {
		return "", false
	}
	if retName == "ConfigTree" {
		if hasCompileStrict || hasCompileLen {
			return "", false
		}
		return "parseSetCommands", true
	}
	if retName == "Config" {
		if hasCompileStrict && !hasCompileLen {
			return "compileSetStrict", true
		}
		if hasCompileLen && !hasCompileStrict {
			return "compileSetLenient", true
		}
	}
	return "", false
}

func TestNoSetCommandLoaderClones(t *testing.T) {
	t.Run("positive_control_catches_clones_and_bare_setpath", func(t *testing.T) {
		const syntheticBad = `package config

import "testing"

func cloneVariadic(t *testing.T, cmds ...string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range cmds {
		p, err := ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("parse %q: %v", cmd, err)
		}
		if err := tree.SetPath(p); err != nil {
			t.Fatalf("set %q: %v", cmd, err)
		}
	}
	return tree
}

func cloneSlice(t *testing.T, cmds []string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range cmds {
		if err := ApplySetLine(tree, cmd); err != nil {
			t.Fatalf("apply %q: %v", cmd, err)
		}
	}
	return tree
}

func cloneSingle(t *testing.T, cmd string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	if err := ApplySetLine(tree, cmd); err != nil {
		t.Fatalf("apply %q: %v", cmd, err)
	}
	return tree
}

func cloneCompileStrict(t *testing.T, cmds []string) *Config {
	t.Helper()
	tree := parseSetCommands(t, cmds...)
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return cfg
}

func cloneCompileStrictWrapper(t *testing.T, cmds ...string) *Config {
	t.Helper()
	return compileSetStrict(t, cmds...)
}

func cloneCompileLenient(t *testing.T, cmds ...string) *Config {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range cmds {
		p, err := ParseSetCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := tree.SetPath(p); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func cloneCompileLenientWrapper(t *testing.T, cmds []string) *Config {
	t.Helper()
	return compileSetLenient(t, cmds...)
}

func TestSyntheticDrops(t *testing.T) {
	tree := &ConfigTree{}
	p, err := ParseSetCommand("set system host-name fw")
	if err != nil {
		t.Fatal(err)
	}
	tree.SetPath(p)
	_ = tree.SetPath(p)
	ApplySetLine(tree, "set system host-name fw")
	_ = ApplySetLine(tree, "set system host-name fw")
	_, _ = tree.SetPath(p)
}

// Legitimate non-clones that MUST NOT be flagged:
func fixtureHelper(t *testing.T, extra ...string) *ConfigTree {
	t.Helper()
	cmds := append([]string{"set system host-name fw"}, extra...)
	return parseSetCommands(t, cmds...)
}

func prefixSingleHelper(t *testing.T, tail string) *ConfigTree {
	t.Helper()
	return parseSetCommands(t, "set system host-name "+tail)
}

func schemaCheckHelper(t *testing.T, cmds ...string) error {
	t.Helper()
	return SchemaValidate(parseSetCommands(t, cmds...))
}

func checkedSetPath(t *testing.T, path []string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	if err := tree.SetPath(path); err != nil {
		t.Fatal(err)
	}
	return tree
}

func postProcessLenient(t *testing.T, cmds ...string) *Config {
	t.Helper()
	cfg := compileSetLenient(t, cmds...)
	cfg.Warnings = nil
	return cfg
}
`
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "synthetic_test.go", syntheticBad, 0)
		if err != nil {
			t.Fatalf("parse synthetic source: %v", err)
		}
		clones, drops := scanSetKitHygieneFile(fset, file, "synthetic_test.go")

		var gotClones []string
		for _, v := range clones {
			gotClones = append(gotClones, v.kind+":"+v.name)
		}
		wantClones := []string{
			"parseSetCommands:cloneVariadic",
			"parseSetCommands:cloneSlice",
			"parseSetCommands:cloneSingle",
			"compileSetStrict:cloneCompileStrict",
			"compileSetStrict:cloneCompileStrictWrapper",
			"compileSetLenient:cloneCompileLenient",
			"compileSetLenient:cloneCompileLenientWrapper",
		}
		if !reflect.DeepEqual(gotClones, wantClones) {
			t.Fatalf("positive control clones =\n got %q\nwant %q", gotClones, wantClones)
		}

		var gotDrops []string
		for _, v := range drops {
			gotDrops = append(gotDrops, v.kind+":"+v.name)
		}
		wantDrops := []string{
			"bare-error-drop:SetPath",
			"blank-error-drop:SetPath",
			"bare-error-drop:ApplySetLine",
			"blank-error-drop:ApplySetLine",
			"blank-error-drop:SetPath",
		}
		if !reflect.DeepEqual(gotDrops, wantDrops) {
			t.Fatalf("positive control drops =\n got %q\nwant %q", gotDrops, wantDrops)
		}
	})

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	var allClones, allDrops []setKitViolation
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", name, err)
		}
		clones, drops := scanSetKitHygieneFile(fset, file, name)
		allClones = append(allClones, clones...)
		allDrops = append(allDrops, drops...)
	}

	sort.Slice(allClones, func(i, j int) bool {
		if allClones[i].file != allClones[j].file {
			return allClones[i].file < allClones[j].file
		}
		return allClones[i].line < allClones[j].line
	})
	sort.Slice(allDrops, func(i, j int) bool {
		if allDrops[i].file != allDrops[j].file {
			return allDrops[i].file < allDrops[j].file
		}
		return allDrops[i].line < allDrops[j].line
	})

	if len(allClones) > 0 {
		var b strings.Builder
		fmt.Fprintf(&b, "found %d non-kit set-command loader clone(s) in pkg/config/*_test.go:\n", len(allClones))
		for _, v := range allClones {
			fmt.Fprintf(&b, "  %s\n", v)
		}
		t.Error(b.String())
	}
	if len(allDrops) > 0 {
		var b strings.Builder
		fmt.Fprintf(&b, "found %d SetPath/ApplySetLine error-discarding call(s) in pkg/config/*_test.go:\n", len(allDrops))
		for _, v := range allDrops {
			fmt.Fprintf(&b, "  %s\n", v)
		}
		t.Error(b.String())
	}
}
