package refactoraudit

import (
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
	"unicode"
)

// #17273 (R4-Q55-01): Go attaches the comment group immediately above a
// declaration to that declaration. Inserting a helper between an existing
// function's doc block and its declaration glues the owner's doc onto the
// inserted function (CONCAT), leaving the owner undocumented for `go doc`
// and hover readers while the helper carries two contracts.

type docAttachmentKind string

const (
	docAttachmentConcat docAttachmentKind = "CONCAT"
	docAttachmentOther  docAttachmentKind = "OTHER"
)

type docAttachmentFinding17273 struct {
	Kind        docAttachmentKind
	Key         string
	PkgDir      string
	PkgName     string
	File        string
	Line        int
	FuncName    string
	Recv        string
	FirstWord   string
	OwnerHasDoc bool
	OwnerLocs   []string
	FirstLine   string
	MatchLine   string
}

type docAttachmentScanStats17273 struct {
	Packages int
	Files    int
	Funcs    int
}

// allowedDocAttachmentOther17273 lists reviewed non-CONCAT functions whose
// leading doc word names a sibling wrapper function in the same package
// (where the wrapper already carries its own doc pointing to the helper,
// and the helper's doc describes the helper family rather than carrying two
// concatenated contracts).
//
// Bidirectional enforcement: an unallowlisted OTHER finding fails the gate,
// and a stale entry whose finding no longer exists also fails the gate.
// CONCAT findings are NEVER allowlisted.
var allowedDocAttachmentOther17273 = map[string]string{
	"pkg/api:(Server).httpLegPlanAt->httpLegPlan":                                                     "httpLegPlanAt/httpsLegPlanAt carry the shared leg-slot adoption doc while httpLegPlan/httpsLegPlan carry their own first-leg wrapper doc; reviewed under #17273.",
	"pkg/dataplane/userspace:buildFenceAddrSetsFromSnaps->BuildFenceAddrSets":                         "Snapshot-taking helper carrying the detailed fence-scope doc while BuildFenceAddrSets carries its own doc cross-referencing buildFenceAddrSetsFromSnaps; reviewed under #17273.",
	"pkg/dataplane/userspace:buildUnzonedHostInboundAddrsFromSnaps->BuildUnzonedHostInboundAddrs":     "Snapshot-taking helper carrying the detailed unzoned-address doc while BuildUnzonedHostInboundAddrs carries its own doc cross-referencing buildUnzonedHostInboundAddrsFromSnaps; reviewed under #17273.",
	"pkg/dataplane/userspace:forEachFirewallLocalAddrFromSnaps->forEachFirewallLocalAddr":             "Snapshot-taking helper carrying the detailed firewall-local walk doc while forEachFirewallLocalAddr carries its own doc cross-referencing forEachFirewallLocalAddrFromSnaps; reviewed under #17273.",
	"pkg/dataplane/userspace:hostInboundLifelineSharedAddrsFromSnaps->hostInboundLifelineSharedAddrs": "Snapshot-taking helper carrying the detailed lifeline-address doc while hostInboundLifelineSharedAddrs carries its own doc cross-referencing hostInboundLifelineSharedAddrsFromSnaps; reviewed under #17273.",
}

var (
	// Matches `(*Type).Method` or `(Type).Method` at start of a doc line.
	recvParenDotRe17273 = regexp.MustCompile(`^\(\s*\*?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\.\s*([A-Za-z_][A-Za-z0-9_]*)(?:$|[\s:,.;()\[\]{}])`)
	// Matches `(r *Type) Method` or `(r Type) Method` at start of a doc line.
	recvParamSpaceRe17273 = regexp.MustCompile(`^\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s+([A-Za-z_][A-Za-z0-9_]*)(?:$|[\s:,.;()\[\]{}])`)
	// Matches `Type.Method` at start of a doc line (only treated as a method ref
	// when Type is a receiver base type in the same package).
	recvTypeDotRe17273 = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)(?:$|[\s:,.;()\[\]{}])`)
)

func leadingGoIdent17273(line string) string {
	s := strings.TrimSpace(line)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if !unicode.IsLetter(runes[0]) && runes[0] != '_' {
		return ""
	}
	end := 1
	for end < len(runes) && (unicode.IsLetter(runes[end]) || unicode.IsDigit(runes[end]) || runes[end] == '_') {
		end++
	}
	if end < len(runes) {
		next := runes[end]
		if !unicode.IsSpace(next) && !strings.ContainsRune(":,.;()[]{}", next) {
			return ""
		}
	}
	return string(runes[:end])
}

// docLineLeadingRef17273 extracts an optional receiver base type and function
// or method identifier from the start of a doc line. It recognizes:
//   - `(*Type).Method` / `(Type).Method`
//   - `(ident *Type) Method` / `(ident Type) Method`
//   - `Type.Method` when `Type` is a receiver base type in the package
//   - plain `FuncName`
func docLineLeadingRef17273(line string, recvTypes map[string]bool) (recv, name string) {
	s := strings.TrimSpace(line)
	if s == "" {
		return "", ""
	}
	if strings.HasPrefix(s, "(") {
		if m := recvParenDotRe17273.FindStringSubmatch(s); m != nil {
			return m[1], m[2]
		}
		if m := recvParamSpaceRe17273.FindStringSubmatch(s); m != nil {
			return m[1], m[2]
		}
		return "", ""
	}
	if m := recvTypeDotRe17273.FindStringSubmatch(s); m != nil {
		if recvTypes[m[1]] {
			return m[1], m[2]
		}
		return "", ""
	}
	return "", leadingGoIdent17273(s)
}

func isPrefixBannerLine17273(line string) bool {
	s := strings.TrimSpace(line)
	if s == "" {
		return false
	}
	return strings.HasPrefix(s, "#") ||
		strings.HasPrefix(s, "---") ||
		strings.HasPrefix(s, "===") ||
		strings.HasPrefix(s, "NOTE:") ||
		strings.HasPrefix(s, "TODO")
}

func formatFuncDocKey17273(pkgDir, recv, fnName, firstWord string) string {
	if recv == "" {
		return fmt.Sprintf("%s:%s->%s", pkgDir, fnName, firstWord)
	}
	return fmt.Sprintf("%s:(%s).%s->%s", pkgDir, recv, fnName, firstWord)
}

func scanGluedFuncDocs17273(root string) ([]docAttachmentFinding17273, docAttachmentScanStats17273, error) {
	type pkgKey struct {
		dir string
		pkg string
	}
	type declRecord struct {
		file     string
		line     int
		name     string
		recv     string
		hasDoc   bool
		docLines []string
	}

	byPkg := make(map[pkgKey][]*declRecord)
	var stats docAttachmentScanStats17273
	fset := token.NewFileSet()

	skipDirs := map[string]bool{
		".git":          true,
		"vendor":        true,
		"testdata":      true,
		"userspace-dp":  true,
		"userspace-xdp": true,
		"debian":        true,
		"node_modules":  true,
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			base := d.Name()
			if skipDirs[base] || strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") {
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
		f, err := parser.ParseFile(fset, path, raw, parser.ParseComments)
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
		stats.Files++

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name == nil {
				continue
			}
			fnName := fn.Name.Name
			if fnName == "_" || fnName == "init" {
				continue
			}
			stats.Funcs++
			pos := fset.Position(fn.Name.Pos())
			rec := &declRecord{
				file:   relFile,
				line:   pos.Line,
				name:   fnName,
				recv:   receiverBaseType17275(fn.Recv),
				hasDoc: fn.Doc != nil && strings.TrimSpace(fn.Doc.Text()) != "",
			}
			if rec.hasDoc {
				rec.docLines = strings.Split(fn.Doc.Text(), "\n")
			}
			byPkg[pk] = append(byPkg[pk], rec)
		}
		return nil
	})
	if err != nil {
		return nil, stats, err
	}

	stats.Packages = len(byPkg)
	var findings []docAttachmentFinding17273

	for pk, recs := range byPkg {
		byName := make(map[string][]*declRecord, len(recs))
		recvTypes := make(map[string]bool)
		for _, rec := range recs {
			byName[rec.name] = append(byName[rec.name], rec)
			if rec.recv != "" {
				recvTypes[rec.recv] = true
			}
		}

		refMatchesSelf := func(refRecv, refName string, rec *declRecord) bool {
			if refName != rec.name {
				return false
			}
			return refRecv == "" || refRecv == rec.recv
		}

		matchingOwners := func(refRecv, refName string, rec *declRecord) []*declRecord {
			if refName == "" || refMatchesSelf(refRecv, refName, rec) {
				return nil
			}
			cands := byName[refName]
			if len(cands) == 0 {
				return nil
			}
			var out []*declRecord
			for _, o := range cands {
				if o == rec {
					continue
				}
				if refRecv != "" && o.recv != refRecv {
					continue
				}
				out = append(out, o)
			}
			return out
		}

		recordFinding := func(kind docAttachmentKind, rec *declRecord, ownerRecv, ownerName string, owners []*declRecord, firstLine, matchLine string) {
			ownerHasDoc := false
			ownerLocs := make([]string, 0, len(owners))
			for _, o := range owners {
				if o.hasDoc {
					ownerHasDoc = true
				}
				ownerLocs = append(ownerLocs, fmt.Sprintf("%s:%d", o.file, o.line))
			}
			sort.Strings(ownerLocs)
			targetLabel := ownerName
			if ownerRecv != "" && ownerName == rec.name {
				targetLabel = fmt.Sprintf("(%s).%s", ownerRecv, ownerName)
			}
			findings = append(findings, docAttachmentFinding17273{
				Kind:        kind,
				Key:         formatFuncDocKey17273(pk.dir, rec.recv, rec.name, targetLabel),
				PkgDir:      pk.dir,
				PkgName:     pk.pkg,
				File:        rec.file,
				Line:        rec.line,
				FuncName:    rec.name,
				Recv:        rec.recv,
				FirstWord:   targetLabel,
				OwnerHasDoc: ownerHasDoc,
				OwnerLocs:   ownerLocs,
				FirstLine:   firstLine,
				MatchLine:   matchLine,
			})
		}

		for _, rec := range recs {
			if !rec.hasDoc {
				continue
			}
			firstIdx := -1
			var firstLine string
			for i, ln := range rec.docLines {
				if trimmed := strings.TrimSpace(ln); trimmed != "" {
					firstIdx = i
					firstLine = trimmed
					break
				}
			}
			if firstIdx < 0 {
				continue
			}

			firstRecv, firstName := docLineLeadingRef17273(firstLine, recvTypes)

			// Locate the earliest non-indented line after firstIdx that starts
			// with this declaration's own name (plain or receiver-qualified).
			firstOwnIdx := -1
			var firstOwnLine string
			for i := firstIdx + 1; i < len(rec.docLines); i++ {
				rawLn := rec.docLines[i]
				if strings.HasPrefix(rawLn, " ") || strings.HasPrefix(rawLn, "\t") {
					continue
				}
				trimmed := strings.TrimSpace(rawLn)
				if trimmed == "" {
					continue
				}
				r, n := docLineLeadingRef17273(trimmed, recvTypes)
				if refMatchesSelf(r, n, rec) {
					firstOwnIdx = i
					firstOwnLine = trimmed
					break
				}
			}

			// Case 1: first non-empty doc line names another same-package func/method.
			if owners := matchingOwners(firstRecv, firstName, rec); len(owners) > 0 {
				kind := docAttachmentOther
				if firstOwnIdx >= 0 {
					kind = docAttachmentConcat
				}
				recordFinding(kind, rec, firstRecv, firstName, owners, firstLine, firstOwnLine)
				continue
			}

			// Case 2 (prefix-line bypass guard): when line 0 is a non-self
			// prefix (such as `#14707 ...` or a `---` banner) and a later line
			// starts with this declaration's own name at firstOwnIdx, check
			// non-indented paragraph-start lines before firstOwnIdx for another
			// same-package function whose owner is in the same file or
			// undocumented.
			if firstOwnIdx > firstIdx && !refMatchesSelf(firstRecv, firstName, rec) && isPrefixBannerLine17273(firstLine) {
				for i := firstIdx + 1; i < firstOwnIdx; i++ {
					rawLn := rec.docLines[i]
					if strings.HasPrefix(rawLn, " ") || strings.HasPrefix(rawLn, "\t") {
						continue
					}
					trimmed := strings.TrimSpace(rawLn)
					if trimmed == "" {
						continue
					}
					prevBlank := strings.TrimSpace(rec.docLines[i-1]) == ""
					if !prevBlank && i != firstIdx+1 {
						continue
					}
					candRecv, candName := docLineLeadingRef17273(trimmed, recvTypes)
					owners := matchingOwners(candRecv, candName, rec)
					if len(owners) == 0 {
						continue
					}
					sameFileOrUndoc := false
					for _, o := range owners {
						if o.file == rec.file || !o.hasDoc {
							sameFileOrUndoc = true
							break
						}
					}
					if sameFileOrUndoc {
						recordFinding(docAttachmentConcat, rec, candRecv, candName, owners, trimmed, firstOwnLine)
						break
					}
				}
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Kind != findings[j].Kind {
			return findings[i].Kind < findings[j].Kind
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].Key < findings[j].Key
	})

	return findings, stats, nil
}

func checkDocAttachmentFindings17273(findings []docAttachmentFinding17273, allowOther map[string]string) (concats []docAttachmentFinding17273, unallowlistedOther []docAttachmentFinding17273, stale []string) {
	seenOther := make(map[string]bool)
	for _, f := range findings {
		if f.Kind == docAttachmentConcat {
			concats = append(concats, f)
			continue
		}
		seenOther[f.Key] = true
		if reason, ok := allowOther[f.Key]; !ok || strings.TrimSpace(reason) == "" {
			unallowlistedOther = append(unallowlistedOther, f)
		}
	}
	for key := range allowOther {
		if !seenOther[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	return concats, unallowlistedOther, stale
}

func TestNoGluedFuncDocComments17273(t *testing.T) {
	root := repoRoot(t)
	findings, stats, err := scanGluedFuncDocs17273(root)
	if err != nil {
		t.Fatalf("scan glued func docs: %v", err)
	}
	if stats.Packages < 20 || stats.Files < 500 || stats.Funcs < 1000 {
		t.Fatalf("scan looks vacuous: scanned %d packages / %d files / %d funcs under %s", stats.Packages, stats.Files, stats.Funcs, root)
	}

	concats, unallowlistedOther, stale := checkDocAttachmentFindings17273(findings, allowedDocAttachmentOther17273)
	for _, f := range concats {
		t.Errorf("CONCAT glued doc %s at %s:%d (owner %s hasDoc=%v at %s): doc starts with %q and later starts %q — move %s's doc back above its declaration (#17273)",
			f.Key, f.File, f.Line, f.FirstWord, f.OwnerHasDoc, strings.Join(f.OwnerLocs, ","), f.FirstLine, f.MatchLine, f.FirstWord)
	}
	for _, f := range unallowlistedOther {
		t.Errorf("OTHER mis-attached doc %s at %s:%d (owner %s hasDoc=%v at %s): doc starts with %q — move the doc onto %s or add a reviewed justification to allowedDocAttachmentOther17273 (#17273)",
			f.Key, f.File, f.Line, f.FirstWord, f.OwnerHasDoc, strings.Join(f.OwnerLocs, ","), f.FirstLine, f.FirstWord)
	}
	for _, key := range stale {
		t.Errorf("stale allowlist entry %q in allowedDocAttachmentOther17273: finding no longer exists; remove it", key)
	}
}

func TestDocAttachmentGuardRejectsGluedCommentMutant17273(t *testing.T) {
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

	t.Run("rejects CONCAT glued comments same-file blank-separated cross-file and prefix-bannered", func(t *testing.T) {
		tmp := t.TempDir()
		writeFile(t, tmp, "pkg/demo/a.go", `package demo

type Service struct{}

// New creates a new Service and fails closed on store error.
// signalFatal records an unrecoverable daemon condition.
func (s *Service) signalFatal() {}

func New() *Service { return &Service{} }

// Log appends an entry and fsyncs the segment.
//
// Fence latches the journal shut during zeroize.
func (s *Service) Fence() {}

func (s *Service) Log() {}

// movedOwner extracts a value from the AST.
// helperStayingBehind parses a local field.
func helperStayingBehind() {}

// #14707: issue-prefixed context paragraph before the real owner doc.
//
// checkOwner adjudicates the config-mode read path.
// requireStore fails closed when no store is wired.
func (s *Service) requireStore() {}

func (s *Service) checkOwner() {}

// --- section banner ---
// bannerOwner handles the legacy route path.
// bannerHelper parses one option token.
func bannerHelper() {}

func bannerOwner() {}
`)
		writeFile(t, tmp, "pkg/demo/b.go", `package demo

func movedOwner() {}
`)

		findings, _, err := scanGluedFuncDocs17273(tmp)
		if err != nil {
			t.Fatalf("scan mutant tree: %v", err)
		}
		// CONCAT must never be allowlisted even if its key appears in allowOther.
		concats, unallowlistedOther, stale := checkDocAttachmentFindings17273(findings, map[string]string{
			"pkg/demo:(Service).signalFatal->New": "attempted bypass must fail",
		})
		if len(unallowlistedOther) != 0 {
			t.Fatalf("expected 0 OTHER findings, got %+v", unallowlistedOther)
		}
		if len(stale) != 1 || stale[0] != "pkg/demo:(Service).signalFatal->New" {
			t.Fatalf("expected CONCAT key in allowOther to be reported stale, got %v", stale)
		}
		got := make([]string, 0, len(concats))
		for _, c := range concats {
			got = append(got, c.Key)
		}
		sort.Strings(got)
		want := []string{
			"pkg/demo:(Service).Fence->Log",
			"pkg/demo:(Service).requireStore->checkOwner",
			"pkg/demo:(Service).signalFatal->New",
			"pkg/demo:bannerHelper->bannerOwner",
			"pkg/demo:helperStayingBehind->movedOwner",
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("CONCAT mutant detection mismatch:\ngot:  %v\nwant: %v", got, want)
		}
	})

	t.Run("detects receiver-qualified method docs and distinct receivers while allowing pointer-vs-value self docs", func(t *testing.T) {
		tmp := t.TempDir()
		writeFile(t, tmp, "pkg/demo/methods.go", `package demo

type Journal struct{}
type Other struct{}

// (*Journal).Append writes a record.
// (*Journal).Flush syncs the buffer.
func (j *Journal) Flush() {}

func (j *Journal) Append() {}

// (j *Journal) Rotate rolls the segment.
// (j *Journal) Close shuts down the journal.
func (j *Journal) Close() {}

func (j *Journal) Rotate() {}

// Journal.Tail reads the newest entries.
// Journal.Reset clears in-memory cursors.
func (j *Journal) Reset() {}

func (j *Journal) Tail() {}

// (*Other).Close closes the sibling client.
// (*Journal).CloseSibling closes the journal companion.
func (j *Journal) CloseSibling() {}

// (*Journal).Close closes the journal.
// (*Other).Close closes the other handle.
func (o *Other) Close() {}

// (j Journal) ValueSelfDoc documents a pointer-receiver method using value syntax.
func (j *Journal) ValueSelfDoc() {}

// (*Journal).PtrSelfDoc documents a value-receiver method using pointer syntax.
func (j Journal) PtrSelfDoc() {}
`)

		findings, _, err := scanGluedFuncDocs17273(tmp)
		if err != nil {
			t.Fatalf("scan receiver mutant tree: %v", err)
		}
		concats, unallowlistedOther, _ := checkDocAttachmentFindings17273(findings, map[string]string{})
		if len(unallowlistedOther) != 0 {
			t.Fatalf("expected 0 OTHER findings, got %+v", unallowlistedOther)
		}
		got := make([]string, 0, len(concats))
		for _, c := range concats {
			got = append(got, c.Key)
		}
		sort.Strings(got)
		want := []string{
			"pkg/demo:(Journal).Close->Rotate",
			"pkg/demo:(Journal).CloseSibling->Close",
			"pkg/demo:(Journal).Flush->Append",
			"pkg/demo:(Journal).Reset->Tail",
			"pkg/demo:(Other).Close->(Journal).Close",
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("receiver-qualified CONCAT mismatch:\ngot:  %v\nwant: %v", got, want)
		}
	})

	t.Run("enforces bidirectional OTHER allowlist non-empty reasons and ignores tests testdata and build-ignore", func(t *testing.T) {
		tmp := t.TempDir()
		writeFile(t, tmp, "pkg/demo/clean.go", `package demo

// New creates a new Service.
func New() {}

// helper is a properly documented helper that mentions New in prose.
func helper() {}

// exportedSibling documents the sibling wrapper without a second doc paragraph.
func helperWithOtherDoc() {}

// exportedSibling wraps helperWithOtherDoc.
func exportedSibling() {}
`)
		writeFile(t, tmp, "pkg/demo/clean_test.go", `package demo

// New glued in a test file is out of scope for production doc scan.
// testHelper does test work.
func testHelper() {}
`)
		writeFile(t, tmp, "pkg/demo/testdata/fixture.go", `package demo

// New glued in testdata is out of scope.
// fixtureHelper does fixture work.
func fixtureHelper() {}
`)
		writeFile(t, tmp, "pkg/demo/gen.go", `//go:build ignore

package demo

// New glued in a build-ignore generator is out of scope.
// genHelper does codegen work.
func genHelper() {}
`)

		findings, _, err := scanGluedFuncDocs17273(tmp)
		if err != nil {
			t.Fatalf("scan tree: %v", err)
		}
		concats, unallowlistedOther, stale := checkDocAttachmentFindings17273(findings, map[string]string{})
		if len(concats) != 0 {
			t.Fatalf("expected 0 CONCAT findings, got %+v", concats)
		}
		if len(stale) != 0 {
			t.Fatalf("expected 0 stale entries, got %v", stale)
		}
		if len(unallowlistedOther) != 1 || unallowlistedOther[0].Key != "pkg/demo:helperWithOtherDoc->exportedSibling" {
			t.Fatalf("expected 1 unallowlisted OTHER finding, got %+v", unallowlistedOther)
		}

		// Empty/whitespace-only reason string in allowOther MUST still reject.
		_, unallowlistedBlank, staleBlank := checkDocAttachmentFindings17273(findings, map[string]string{
			"pkg/demo:helperWithOtherDoc->exportedSibling": "   \t ",
		})
		if len(staleBlank) != 0 {
			t.Fatalf("expected 0 stale entries for whitespace reason, got %v", staleBlank)
		}
		if len(unallowlistedBlank) != 1 || unallowlistedBlank[0].Key != "pkg/demo:helperWithOtherDoc->exportedSibling" {
			t.Fatalf("expected whitespace-only allowOther reason to fail, got %+v", unallowlistedBlank)
		}

		// Exact allowlist passes; extra entry is flagged as stale.
		concats, unallowlistedOther, stale = checkDocAttachmentFindings17273(findings, map[string]string{
			"pkg/demo:helperWithOtherDoc->exportedSibling": "reviewed",
			"pkg/demo:gone->New":                           "stale",
		})
		if len(concats) != 0 || len(unallowlistedOther) != 0 {
			t.Fatalf("expected clean allowlisted check, got concats=%+v other=%+v", concats, unallowlistedOther)
		}
		if len(stale) != 1 || stale[0] != "pkg/demo:gone->New" {
			t.Fatalf("expected 1 stale entry, got %v", stale)
		}
	})
}
