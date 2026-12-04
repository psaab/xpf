package refactoraudit

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// #17275 (R4-Q55-02): Same-package `<name>` / `<name><issue>` function or
// method twins leave the pre-fix or opposite contract on the short name,
// giving the next caller no way to choose between them by name. A fix that
// changes what callers must use must update or rename the old function rather
// than adding `<name><issue>` beside `<name>` in the same package.

// allowedSamePackageIssueSuffixTwins17275 lists the sole justified same-package
// `<name>` / `<name><issue>` pair on master. Keys are:
//
//	<pkgDir>:<base>/<twin>                  for free functions
//	<pkgDir>:(<Recv>).<base>/(<Recv>).<twin> for methods
//
// Bidirectional enforcement: an unallowlisted pair fails the gate, and a stale
// entry whose pair no longer exists also fails the gate so the allowlist stays
// exact and monotonic.
var allowedSamePackageIssueSuffixTwins17275 = map[string]string{
	"pkg/config:dhcpStaticBindingSchema/dhcpStaticBindingSchema9235": "schema_system.go defines the schema constructor while flat_run_residue_9235.go exposes a one-line SchemaRef resolver (refDHCPStaticBinding.resolve()) for the flat-run expander; explicitly allowlisted by #17275.",
}

// trailingIssueSuffixRe17275 peels a single trailing issue-number suffix (4+
// digits):
//   - `<stem><4+digits>` where `<stem>` ends in a non-digit, non-underscore
//     (e.g. `sortedKeys6800` -> `sortedKeys`, `isAllDigits15082` -> `isAllDigits`)
//   - `<stem>_<4+digits>` (e.g. `bgpPrefixLimitInet6_15010` -> `bgpPrefixLimitInet6`,
//     `foo_12345` -> `foo`)
//
// Requiring >=4 digits avoids false positives on legitimate non-issue suffixes
// such as `v4`/`v6`, `32`/`64` (`compileNAT64`, `resolveZoneName32`), or
// `SHA256`.
var trailingIssueSuffixRe17275 = regexp.MustCompile(`^(.*[^0-9_])(\d{4,})$|^(.*)_(\d{4,})$`)

type issueSuffixTwin17275 struct {
	Key      string
	PkgDir   string
	PkgName  string
	Recv     string
	BaseName string
	TwinName string
	BasePos  string
	TwinPos  string
}

type issueSuffixScanStats17275 struct {
	Packages int
	Files    int
}

func peelIssueSuffixStems17275(name string) []string {
	var stems []string
	cur := name
	for {
		m := trailingIssueSuffixRe17275.FindStringSubmatch(cur)
		if m == nil {
			break
		}
		stem := m[1]
		if stem == "" {
			stem = m[3]
		}
		if stem == "" {
			break
		}
		stems = append(stems, stem)
		cur = stem
	}
	return stems
}

func receiverBaseType17275(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	expr := recv.List[0].Type
	for {
		switch t := expr.(type) {
		case *ast.StarExpr:
			expr = t.X
		case *ast.ParenExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			return t.Name
		default:
			return fmt.Sprintf("%T", expr)
		}
	}
}

// isBuildIgnoreFile17275 reports whether raw begins with a `//go:build ignore`
// or `// +build ignore` build constraint before the package declaration.
func isBuildIgnoreFile17275(raw []byte) bool {
	for _, line := range bytes.Split(raw, []byte("\n")) {
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "package ") {
			return false
		}
		if trimmed == "//go:build ignore" || trimmed == "// +build ignore" {
			return true
		}
	}
	return false
}

func formatTwinKey17275(pkgDir, recv, baseName, twinName string) string {
	if recv == "" {
		return fmt.Sprintf("%s:%s/%s", pkgDir, baseName, twinName)
	}
	return fmt.Sprintf("%s:(%s).%s/(%s).%s", pkgDir, recv, baseName, recv, twinName)
}

func scanSamePackageIssueSuffixTwins17275(root string, subdirs []string) ([]issueSuffixTwin17275, issueSuffixScanStats17275, error) {
	type pkgKey struct {
		dir string
		pkg string
	}
	type declKey struct {
		recv string
		name string
	}

	declsByPkg := make(map[pkgKey]map[declKey]string)
	var stats issueSuffixScanStats17275
	fset := token.NewFileSet()

	for _, sub := range subdirs {
		subRoot := filepath.Join(root, sub)
		if _, err := os.Stat(subRoot); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, stats, fmt.Errorf("stat %s: %w", subRoot, err)
		}
		err := filepath.WalkDir(subRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				base := d.Name()
				if base == "testdata" || base == "vendor" || base == ".git" || strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if isBuildIgnoreFile17275(raw) {
				return nil
			}
			f, err := parser.ParseFile(fset, path, raw, 0)
			if err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			relFile, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relFile = filepath.ToSlash(relFile)
			relDir := filepath.ToSlash(filepath.Dir(relFile))
			pk := pkgKey{dir: relDir, pkg: f.Name.Name}
			if declsByPkg[pk] == nil {
				declsByPkg[pk] = make(map[declKey]string)
			}
			stats.Files++

			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name == nil {
					continue
				}
				fnName := fn.Name.Name
				if fnName == "init" || fnName == "_" {
					continue
				}
				dk := declKey{
					recv: receiverBaseType17275(fn.Recv),
					name: fnName,
				}
				pos := fset.Position(fn.Name.Pos())
				loc := fmt.Sprintf("%s:%d", relFile, pos.Line)
				if prev, exists := declsByPkg[pk][dk]; !exists || loc < prev {
					declsByPkg[pk][dk] = loc
				}
			}
			return nil
		})
		if err != nil {
			return nil, stats, fmt.Errorf("walk %s: %w", subRoot, err)
		}
	}

	stats.Packages = len(declsByPkg)
	var twins []issueSuffixTwin17275
	for pk, decls := range declsByPkg {
		for dk, twinPos := range decls {
			for _, stem := range peelIssueSuffixStems17275(dk.name) {
				basePos, exists := decls[declKey{recv: dk.recv, name: stem}]
				if !exists {
					continue
				}
				twins = append(twins, issueSuffixTwin17275{
					Key:      formatTwinKey17275(pk.dir, dk.recv, stem, dk.name),
					PkgDir:   pk.dir,
					PkgName:  pk.pkg,
					Recv:     dk.recv,
					BaseName: stem,
					TwinName: dk.name,
					BasePos:  basePos,
					TwinPos:  twinPos,
				})
			}
		}
	}
	sort.Slice(twins, func(i, j int) bool {
		if twins[i].Key != twins[j].Key {
			return twins[i].Key < twins[j].Key
		}
		return twins[i].TwinPos < twins[j].TwinPos
	})
	return twins, stats, nil
}

func checkSamePackageIssueSuffixTwins17275(twins []issueSuffixTwin17275, allowlist map[string]string) (unallowlisted []issueSuffixTwin17275, stale []string) {
	seen := make(map[string]bool, len(twins))
	for _, tw := range twins {
		seen[tw.Key] = true
		if reason, ok := allowlist[tw.Key]; !ok || strings.TrimSpace(reason) == "" {
			unallowlisted = append(unallowlisted, tw)
		}
	}
	for key := range allowlist {
		if !seen[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	return unallowlisted, stale
}

func TestNoSamePackageIssueSuffixTwins17275(t *testing.T) {
	root := repoRoot(t)
	twins, stats, err := scanSamePackageIssueSuffixTwins17275(root, []string{"pkg", "cmd", "internal"})
	if err != nil {
		t.Fatalf("scan same-package issue-suffix twins: %v", err)
	}
	if stats.Packages < 20 || stats.Files < 100 {
		t.Fatalf("scan looks vacuous: scanned %d packages / %d files under %s", stats.Packages, stats.Files, root)
	}

	unallowlisted, stale := checkSamePackageIssueSuffixTwins17275(twins, allowedSamePackageIssueSuffixTwins17275)
	for _, tw := range unallowlisted {
		t.Errorf("same-package issue-suffix twin %s (base %s, twin %s): "+
			"a fix that changes what callers must use must update or rename %q rather than adding %q beside it (#17275)",
			tw.Key, tw.BasePos, tw.TwinPos, tw.BaseName, tw.TwinName)
	}
	for _, key := range stale {
		t.Errorf("stale allowlist entry %q in allowedSamePackageIssueSuffixTwins17275: pair no longer exists; remove it", key)
	}
}

func TestSamePackageIssueSuffixTwinsGuardFalsifiable17275(t *testing.T) {
	writeFile := func(t *testing.T, root, rel, body string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	t.Run("detects synthetic twins across forms", func(t *testing.T) {
		tmp := t.TempDir()
		writeFile(t, tmp, "pkg/demo/base.go", `package demo

type Svc struct{}

func foo() {}
func parseV6() {}
func bar() {}
func (s *Svc) apply() {}
`)
		writeFile(t, tmp, "pkg/demo/twins.go", `package demo

func foo12345() {}
func parseV6_15010() {}
func bar1234_5678() {}
func (s Svc) apply12345() {}
`)

		twins, _, err := scanSamePackageIssueSuffixTwins17275(tmp, []string{"pkg", "cmd"})
		if err != nil {
			t.Fatalf("scan temp tree: %v", err)
		}
		unallowlisted, stale := checkSamePackageIssueSuffixTwins17275(twins, map[string]string{})
		if len(stale) != 0 {
			t.Fatalf("unexpected stale allowlist entries: %v", stale)
		}
		want := []string{
			"pkg/demo:(Svc).apply/(Svc).apply12345",
			"pkg/demo:bar/bar1234_5678",
			"pkg/demo:foo/foo12345",
			"pkg/demo:parseV6/parseV6_15010",
		}
		got := make([]string, 0, len(unallowlisted))
		for _, tw := range unallowlisted {
			got = append(got, tw.Key)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("unallowlisted twins mismatch:\ngot:  %v\nwant: %v", got, want)
		}
	})

	t.Run("ignores non-issue suffixes different receivers tests and build-ignore", func(t *testing.T) {
		tmp := t.TempDir()
		writeFile(t, tmp, "pkg/clean/clean.go", `package clean

type A struct{}
type B struct{}

func compileNAT() {}
func compileNAT64() {}
func resolveZoneName() {}
func resolveZoneName32() {}
func digest() {}
func digest256() {}
func parseIP() {}
func parseIPv4() {}
func parseIPv6() {}
func (A) run() {}
func (B) run12345() {}
func solo12345() {}
func helper() {}
`)
		writeFile(t, tmp, "pkg/clean/clean_test.go", `package clean

func helper12345() {}
`)
		writeFile(t, tmp, "pkg/clean/gen.go", `//go:build ignore

package clean

func helper99999() {}
`)
		writeFile(t, tmp, "pkg/clean/testdata/fixture.go", `package clean

func helper88888() {}
`)

		twins, _, err := scanSamePackageIssueSuffixTwins17275(tmp, []string{"pkg", "cmd"})
		if err != nil {
			t.Fatalf("scan clean tree: %v", err)
		}
		if len(twins) != 0 {
			t.Fatalf("expected 0 twins in clean tree, got %+v", twins)
		}
	})

	t.Run("flags stale allowlist entries", func(t *testing.T) {
		tmp := t.TempDir()
		writeFile(t, tmp, "pkg/clean/clean.go", `package clean

func onlyOne() {}
`)
		twins, _, err := scanSamePackageIssueSuffixTwins17275(tmp, []string{"pkg"})
		if err != nil {
			t.Fatalf("scan clean tree: %v", err)
		}
		unallowlisted, stale := checkSamePackageIssueSuffixTwins17275(twins, map[string]string{
			"pkg/clean:onlyOne/onlyOne12345": "stale entry",
		})
		if len(unallowlisted) != 0 {
			t.Fatalf("unexpected unallowlisted twins: %+v", unallowlisted)
		}
		if len(stale) != 1 || stale[0] != "pkg/clean:onlyOne/onlyOne12345" {
			t.Fatalf("expected stale entry pkg/clean:onlyOne/onlyOne12345, got %v", stale)
		}
	})
}
