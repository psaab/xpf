package docsref

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// #17336 (R4-Q62-01): Module READMEs, CLAUDE.md, and top-level docs/*.md cite
// Rust and Go source files by module-relative, crate-relative, or repo-root
// path (including own `## Files` ownership tables). File splits and moves
// previously left those citations dangling with no gate catching them.
//
// This ratchet resolves every backticked `[\w./-]+\.(rs|go)` citation (with
// optional `:N[-M]` line range or `::symbol` suffix) across live READMEs,
// CLAUDE.md, and top-level docs/*.md (excluding docs/{pr,log,issues,reviews,
// archived,research}/ and top-of-file `Status: HISTORICAL` docs) and enforces
// the three-arm ratchet contract from doc.go against
// testdata/known_dangling_source.txt.

const sourceBaselineFile = "testdata/known_dangling_source.txt"

var (
	sourceHistoricalBannerRe = regexp.MustCompile(`Status:\s*HISTORICAL`)
	sourceBacktickSpanRe     = regexp.MustCompile("`([^`\\n]+)`")
	sourceFileTokenRe        = regexp.MustCompile(`[A-Za-z0-9_./*-]+\.(?:rs|go)`)
)

var sourceExcludedPrefixes = []string{
	"docs/pr/",
	"docs/log/",
	"docs/issues/",
	"docs/reviews/",
	"docs/archived/",
	"docs/research/",
}

// repairedModuleReadmes17336 lists the 15 module READMEs repaired in #17336
// (R4-Q62-01); testdata/known_dangling_source.txt must hold ZERO rows for any
// of them.
var repairedModuleReadmes17336 = []string{
	"userspace-dp/README.md",
	"userspace-dp/src/afxdp/README.md",
	"userspace-dp/src/afxdp/binding_state/README.md",
	"userspace-dp/src/afxdp/coordinator/README.md",
	"userspace-dp/src/afxdp/cos/README.md",
	"userspace-dp/src/afxdp/forwarding/README.md",
	"userspace-dp/src/afxdp/frame/README.md",
	"userspace-dp/src/afxdp/session_glue/README.md",
	"userspace-dp/src/afxdp/tx/README.md",
	"userspace-dp/src/afxdp/worker/README.md",
	"userspace-dp/src/event_stream/README.md",
	"userspace-dp/src/filter/README.md",
	"userspace-dp/src/session/README.md",
	"pkg/natpoolalarm/README.md",
	"pkg/flowexport/README.md",
}

type sourceCitationKey struct {
	Doc   string
	Token string
}

func (k sourceCitationKey) String() string {
	return k.Doc + "\t" + k.Token
}

type sourceFileIndex struct {
	files  map[string]bool
	byBase map[string][]string
}

func newSourceFileIndex(allFiles []string) *sourceFileIndex {
	idx := &sourceFileIndex{
		files:  make(map[string]bool, len(allFiles)),
		byBase: make(map[string][]string, len(allFiles)),
	}
	for _, f := range allFiles {
		norm := path.Clean(filepath.ToSlash(f))
		if norm == "." || norm == "" {
			continue
		}
		if idx.files[norm] {
			continue
		}
		idx.files[norm] = true
		b := path.Base(norm)
		idx.byBase[b] = append(idx.byBase[b], norm)
	}
	return idx
}

func cleanSourceToken(tok string) string {
	return strings.TrimPrefix(tok, "./")
}

// resolveOwnDir requires a file listed in column 1 of a README's `## Files`
// table to resolve directly within that README's own directory (no repo-wide
// unique-basename fallback that could mask a deleted local file with an
// unrelated sibling elsewhere in the tree).
func (idx *sourceFileIndex) resolveOwnDir(doc, tok string) bool {
	c := cleanSourceToken(tok)
	dir := path.Dir(doc)
	var cand string
	if dir == "." {
		cand = path.Clean(c)
	} else {
		cand = path.Clean(dir + "/" + c)
	}
	return idx.files[cand]
}

// resolveGeneral resolves a source-path token in #17336's lookup order:
//  1. citing file's directory and each ancestor directory up to repo root
//  2. userspace-dp/src
//  3. userspace-dp/src/afxdp
//  4. repo root
//  5. unique-basename fallback (for bare filenames with a single match repo-wide)
func (idx *sourceFileIndex) resolveGeneral(doc, tok string) bool {
	c := cleanSourceToken(tok)
	dir := path.Dir(doc)
	for {
		var cand string
		if dir == "." || dir == "" {
			cand = path.Clean(c)
		} else {
			cand = path.Clean(dir + "/" + c)
		}
		if idx.files[cand] {
			return true
		}
		if dir == "." || dir == "" || dir == "/" {
			break
		}
		parent := path.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	for _, base := range []string{"userspace-dp/src", "userspace-dp/src/afxdp", ""} {
		var cand string
		if base == "" {
			cand = path.Clean(c)
		} else {
			cand = path.Clean(base + "/" + c)
		}
		if idx.files[cand] {
			return true
		}
	}
	if !strings.Contains(c, "/") && len(idx.byBase[c]) == 1 {
		return true
	}
	return false
}

// sourceRepoRoot locates the repository root without requiring `.git`, so the
// gate runs cleanly both in a git worktree and inside vm-test-run.sh without
// `--with-git`.
func sourceRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	for _, marker := range []string{"go.mod", "userspace-dp/Cargo.toml"} {
		if _, err := os.Stat(filepath.Join(root, marker)); err != nil {
			t.Fatalf("repo root %s missing expected marker %s: %v", root, marker, err)
		}
	}
	return root
}

// collectSourceRepoFiles lists repo-relative slash paths. When `.git` is
// present it uses `git ls-files -z` so untracked developer scratch files never
// pollute the gate; when `.git` is absent (vm-test-run.sh synced tree) it
// walks the synced workspace directly.
func collectSourceRepoFiles(t *testing.T, root string) []string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		cmd := exec.Command("git", "-C", root, "ls-files", "-z")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git ls-files in %s: %v", root, err)
		}
		parts := bytes.Split(out, []byte{0})
		files := make([]string, 0, len(parts))
		for _, p := range parts {
			if len(p) == 0 {
				continue
			}
			files = append(files, filepath.ToSlash(string(p)))
		}
		sort.Strings(files)
		return files
	}
	files, err := walkSourceTreeFiles(root)
	if err != nil {
		t.Fatalf("walk repo tree %s: %v", root, err)
	}
	return files
}

func walkSourceTreeFiles(root string) ([]string, error) {
	skipDirs := map[string]bool{
		".git":         true,
		".claude":      true,
		"target":       true,
		"vendor":       true,
		"node_modules": true,
	}
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func isSourceCitationTargetDoc(rel string) bool {
	rel = filepath.ToSlash(rel)
	if rel == "CLAUDE.md" {
		return true
	}
	if rel == "README.md" || strings.HasSuffix(rel, "/README.md") {
		for _, pref := range sourceExcludedPrefixes {
			if strings.HasPrefix(rel, pref) {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(rel, "docs/") && strings.HasSuffix(rel, ".md") && strings.Count(rel, "/") == 1 {
		return true
	}
	return false
}

func hasHistoricalStatusBanner(content string) bool {
	lines := strings.SplitN(content, "\n", 11)
	limit := len(lines)
	if limit > 10 {
		limit = 10
	}
	for i := 0; i < limit; i++ {
		if sourceHistoricalBannerRe.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

func isSourceTokenPreChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '_' || c == '.' || c == '/' || c == '*' || c == '-'
}

func isSourceTokenPostChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '_' || c == '.' || c == '/' || c == '-'
}

func extractSourceTokens(text string) []string {
	var out []string
	for _, spanMatch := range sourceBacktickSpanRe.FindAllStringSubmatch(text, -1) {
		span := spanMatch[1]
		for _, loc := range sourceFileTokenRe.FindAllStringIndex(span, -1) {
			s, e := loc[0], loc[1]
			if s > 0 && isSourceTokenPreChar(span[s-1]) {
				continue
			}
			if e < len(span) && isSourceTokenPostChar(span[e]) {
				continue
			}
			tok := span[s:e]
			if strings.Contains(tok, "*") || strings.Contains(tok, "..") || strings.HasPrefix(tok, "_") {
				continue
			}
			out = append(out, tok)
		}
	}
	return out
}

func loadSourceBaseline(t *testing.T, baselinePath string) map[sourceCitationKey]bool {
	t.Helper()
	b, err := os.ReadFile(baselinePath)
	if err != nil {
		t.Fatalf("read %s: %v", baselinePath, err)
	}
	set := make(map[sourceCitationKey]bool)
	for i, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		doc, tok, ok := strings.Cut(line, "\t")
		if !ok || strings.TrimSpace(doc) == "" || strings.TrimSpace(tok) == "" {
			t.Fatalf("%s:%d: malformed baseline row %q (want `<doc>\\t<token>`)", baselinePath, i+1, raw)
		}
		set[sourceCitationKey{Doc: strings.TrimSpace(doc), Token: strings.TrimSpace(tok)}] = true
	}
	return set
}

type sourceAuditResult struct {
	docsScanned      int
	historicalDocs   []string
	resolvedCount    int
	newDangling      []sourceCitationKey
	resolvedBaseline []sourceCitationKey
	uncitedBaseline  []sourceCitationKey
}

func sortSourceKeys(keys []sourceCitationKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Doc != keys[j].Doc {
			return keys[i].Doc < keys[j].Doc
		}
		return keys[i].Token < keys[j].Token
	})
}

func auditSourcePathCitations(root string, docs []string, allFiles []string, baseline map[sourceCitationKey]bool) (sourceAuditResult, error) {
	idx := newSourceFileIndex(allFiles)
	cited := make(map[sourceCitationKey]bool)
	dangling := make(map[sourceCitationKey]bool)
	var res sourceAuditResult

	for _, doc := range docs {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(doc)))
		if err != nil {
			return res, fmt.Errorf("read %s: %w", doc, err)
		}
		content := string(b)
		if hasHistoricalStatusBanner(content) {
			res.historicalDocs = append(res.historicalDocs, doc)
			continue
		}
		res.docsScanned++

		isReadme := doc == "README.md" || strings.HasSuffix(doc, "/README.md")
		inFence := false
		inFilesSection := false

		for _, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = !inFence
				continue
			}
			if inFence {
				continue
			}
			if isReadme && strings.HasPrefix(trimmed, "## ") {
				inFilesSection = strings.EqualFold(trimmed, "## files")
			}

			record := func(tok string, strictOwn bool) {
				k := sourceCitationKey{Doc: doc, Token: tok}
				cited[k] = true
				var ok bool
				if strictOwn {
					ok = idx.resolveOwnDir(doc, tok)
				} else {
					ok = idx.resolveGeneral(doc, tok)
				}
				if ok {
					res.resolvedCount++
				} else {
					dangling[k] = true
				}
			}

			if isReadme && inFilesSection && strings.HasPrefix(trimmed, "|") {
				parts := strings.SplitN(trimmed, "|", 3)
				if len(parts) == 3 {
					for _, tok := range extractSourceTokens(parts[1]) {
						record(tok, true)
					}
					for _, tok := range extractSourceTokens(parts[2]) {
						record(tok, false)
					}
					continue
				}
			}
			for _, tok := range extractSourceTokens(line) {
				record(tok, false)
			}
		}
	}

	for k := range dangling {
		if !baseline[k] {
			res.newDangling = append(res.newDangling, k)
		}
	}
	for k := range baseline {
		if !cited[k] {
			res.uncitedBaseline = append(res.uncitedBaseline, k)
			continue
		}
		if !dangling[k] {
			res.resolvedBaseline = append(res.resolvedBaseline, k)
		}
	}
	sortSourceKeys(res.newDangling)
	sortSourceKeys(res.resolvedBaseline)
	sortSourceKeys(res.uncitedBaseline)
	sort.Strings(res.historicalDocs)
	return res, nil
}

func targetSourceDocs(allFiles []string) []string {
	var docs []string
	for _, f := range allFiles {
		if isSourceCitationTargetDoc(f) {
			docs = append(docs, f)
		}
	}
	sort.Strings(docs)
	return docs
}

// TestNoNewDanglingSourcePathCitations enforces the #17336 (R4-Q62-01) ratchet:
// no live module README, CLAUDE.md, or top-level docs/*.md may introduce an
// unresolved `.rs` / `.go` source-path citation, and none of the 15 repaired
// module READMEs may carry a grandfathered row in known_dangling_source.txt.
//
// FAIL-ON-REVERT: rename `userspace-dp/src/afxdp/tx/rings.rs` (or cite a
// missing `.rs`/`.go` path in any tracked README/doc) without updating the
// citing doc and this test fails.
func TestNoNewDanglingSourcePathCitations(t *testing.T) {
	root := sourceRepoRoot(t)
	allFiles := collectSourceRepoFiles(t, root)
	docs := targetSourceDocs(allFiles)
	baseline := loadSourceBaseline(t, sourceBaselineFile)

	// Pin the #17336 acceptance invariant: zero baseline rows from any of the
	// 15 repaired module READMEs.
	repairedSet := make(map[string]bool, len(repairedModuleReadmes17336))
	for _, r := range repairedModuleReadmes17336 {
		repairedSet[r] = true
	}
	for k := range baseline {
		if repairedSet[k.Doc] {
			t.Errorf("#17336: %s must hold ZERO rows for repaired README %s (found %q)",
				sourceBaselineFile, k.Doc, k.Token)
		}
	}

	res, err := auditSourcePathCitations(root, docs, allFiles, baseline)
	if err != nil {
		t.Fatalf("audit source path citations: %v", err)
	}
	if res.docsScanned == 0 || res.resolvedCount == 0 {
		t.Fatalf("#17336: vacuous sweep (docsScanned=%d, resolvedCount=%d)",
			res.docsScanned, res.resolvedCount)
	}

	// Pin #17339: docs/afxdp-module-split.md carries a top-of-file
	// Status: HISTORICAL banner and is excluded cleanly as historical.
	foundHistoricalSplitDoc := false
	for _, h := range res.historicalDocs {
		if h == "docs/afxdp-module-split.md" {
			foundHistoricalSplitDoc = true
			break
		}
	}
	if !foundHistoricalSplitDoc {
		t.Errorf("#17339: docs/afxdp-module-split.md was not recognized as Status: HISTORICAL (historicalDocs=%v)",
			res.historicalDocs)
	}

	if len(res.newDangling) > 0 {
		var lines []string
		for _, k := range res.newDangling {
			lines = append(lines, fmt.Sprintf("%s -> %s", k.Doc, k.Token))
		}
		t.Errorf("#17336: %d NEW dangling source-path citation(s) — update the citing doc when splitting/moving a file (run `git grep -n '<file>' -- '*.md'`):\n  %s",
			len(lines), strings.Join(lines, "\n  "))
	}
}

// TestSourcePathBaselineNoResolvedOrUncited enforces the tightening arms of the
// #17336 ratchet: a baseline row that now resolves or is no longer cited must
// be removed from testdata/known_dangling_source.txt.
func TestSourcePathBaselineNoResolvedOrUncited(t *testing.T) {
	root := sourceRepoRoot(t)
	allFiles := collectSourceRepoFiles(t, root)
	docs := targetSourceDocs(allFiles)
	baseline := loadSourceBaseline(t, sourceBaselineFile)

	res, err := auditSourcePathCitations(root, docs, allFiles, baseline)
	if err != nil {
		t.Fatalf("audit source path citations: %v", err)
	}

	if len(res.resolvedBaseline) > 0 {
		var lines []string
		for _, k := range res.resolvedBaseline {
			lines = append(lines, k.String())
		}
		t.Errorf("#17336: %d baseline row(s) in %s now RESOLVE and must be removed:\n  %s",
			len(lines), sourceBaselineFile, strings.Join(lines, "\n  "))
	}
	if len(res.uncitedBaseline) > 0 {
		var lines []string
		for _, k := range res.uncitedBaseline {
			lines = append(lines, k.String())
		}
		t.Errorf("#17336: %d baseline row(s) in %s are NO LONGER CITED and must be removed:\n  %s",
			len(lines), sourceBaselineFile, strings.Join(lines, "\n  "))
	}
}

// TestSourcePathCitationsSelfTest pins the validator's fail-on-revert behavior
// without mutating the repository checkout.
func TestSourcePathCitationsSelfTest(t *testing.T) {
	t.Run("SimulatedRenameRingsRSFlagsTxReadme", func(t *testing.T) {
		root := sourceRepoRoot(t)
		allFiles := collectSourceRepoFiles(t, root)

		const orig = "userspace-dp/src/afxdp/tx/rings.rs"
		const renamed = "userspace-dp/src/afxdp/tx/rings2.rs"
		mutated := make([]string, 0, len(allFiles))
		replaced := false
		for _, f := range allFiles {
			if f == orig {
				mutated = append(mutated, renamed)
				replaced = true
			} else {
				mutated = append(mutated, f)
			}
		}
		if !replaced {
			t.Fatalf("premise broken: %s not present in repo file list", orig)
		}

		res, err := auditSourcePathCitations(
			root,
			[]string{"userspace-dp/src/afxdp/tx/README.md"},
			mutated,
			map[sourceCitationKey]bool{},
		)
		if err != nil {
			t.Fatalf("audit mutated tree: %v", err)
		}
		want := sourceCitationKey{Doc: "userspace-dp/src/afxdp/tx/README.md", Token: "rings.rs"}
		found := false
		for _, d := range res.newDangling {
			if d == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("simulated rename %s -> %s did not flag %v (got newDangling=%v)",
				orig, renamed, want, res.newDangling)
		}
	})

	t.Run("FixtureDocMissingRootPrefixedPathFails", func(t *testing.T) {
		dir := t.TempDir()
		writeFixture := func(rel, body string) {
			t.Helper()
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}
		writeFixture("userspace-dp/src/real.rs", "pub fn ok() {}\n")
		writeFixture("docs/fixture.md", "# Fixture\n\nSee `userspace-dp/src/real.rs` and `userspace-dp/src/does_not_exist.rs:12-20`.\n")

		allFiles, err := walkSourceTreeFiles(dir)
		if err != nil {
			t.Fatalf("walk fixture tree: %v", err)
		}
		res, err := auditSourcePathCitations(dir, targetSourceDocs(allFiles), allFiles, map[sourceCitationKey]bool{})
		if err != nil {
			t.Fatalf("audit fixture: %v", err)
		}
		want := sourceCitationKey{Doc: "docs/fixture.md", Token: "userspace-dp/src/does_not_exist.rs"}
		if len(res.newDangling) != 1 || res.newDangling[0] != want {
			t.Fatalf("expected exactly %v in newDangling, got %v", want, res.newDangling)
		}
		if res.resolvedCount != 1 {
			t.Fatalf("expected 1 resolved citation, got %d", res.resolvedCount)
		}
	})

	t.Run("HistoricalBannerExcluded", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "docs"), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		doc := "# Old Split Plan\n\n> Status: HISTORICAL (2026-03-28) — superseded\n\nStill mentions `userspace-dp/src/afxdp.rs`.\n"
		if err := os.WriteFile(filepath.Join(dir, "docs/old.md"), []byte(doc), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		allFiles, err := walkSourceTreeFiles(dir)
		if err != nil {
			t.Fatalf("walk: %v", err)
		}
		res, err := auditSourcePathCitations(dir, targetSourceDocs(allFiles), allFiles, map[sourceCitationKey]bool{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		if len(res.newDangling) != 0 {
			t.Fatalf("historical doc should not produce dangling citations, got %v", res.newDangling)
		}
		if len(res.historicalDocs) != 1 || res.historicalDocs[0] != "docs/old.md" {
			t.Fatalf("expected docs/old.md in historicalDocs, got %v", res.historicalDocs)
		}
	})

	t.Run("OwnFilesTableRejectsUnrelatedUniqueBasename", func(t *testing.T) {
		dir := t.TempDir()
		writeFixture := func(rel, body string) {
			t.Helper()
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}
		writeFixture("other/dispatch.rs", "pub fn unrelated() {}\n")
		writeFixture("tx/README.md", "# tx\n\n## Files\n\n| File | Purpose |\n|------|---------|\n| `dispatch.rs` | split into dispatch/ |\n")

		allFiles, err := walkSourceTreeFiles(dir)
		if err != nil {
			t.Fatalf("walk: %v", err)
		}
		res, err := auditSourcePathCitations(dir, targetSourceDocs(allFiles), allFiles, map[sourceCitationKey]bool{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		want := sourceCitationKey{Doc: "tx/README.md", Token: "dispatch.rs"}
		if len(res.newDangling) != 1 || res.newDangling[0] != want {
			t.Fatalf("expected own ## Files table to reject unrelated unique basename %v, got %v", want, res.newDangling)
		}
	})

	t.Run("BaselineRatchetDetectsResolvedAndUncited", func(t *testing.T) {
		dir := t.TempDir()
		writeFixture := func(rel, body string) {
			t.Helper()
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}
		writeFixture("pkg/foo/bar.go", "package foo\n")
		writeFixture("pkg/foo/README.md", "# foo\n\nUses `bar.go`.\n")

		allFiles, err := walkSourceTreeFiles(dir)
		if err != nil {
			t.Fatalf("walk: %v", err)
		}
		baseline := map[sourceCitationKey]bool{
			{Doc: "pkg/foo/README.md", Token: "bar.go"}:     true, // now resolves
			{Doc: "pkg/foo/README.md", Token: "removed.go"}: true, // no longer cited
		}
		res, err := auditSourcePathCitations(dir, targetSourceDocs(allFiles), allFiles, baseline)
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		if len(res.resolvedBaseline) != 1 || res.resolvedBaseline[0].Token != "bar.go" {
			t.Fatalf("expected bar.go in resolvedBaseline, got %v", res.resolvedBaseline)
		}
		if len(res.uncitedBaseline) != 1 || res.uncitedBaseline[0].Token != "removed.go" {
			t.Fatalf("expected removed.go in uncitedBaseline, got %v", res.uncitedBaseline)
		}
	})
}
