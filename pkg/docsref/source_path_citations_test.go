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

	"github.com/psaab/xpf/internal/testguard"
)

// #17336 (R4-Q62-01): Module READMEs, CLAUDE.md, and top-level docs/*.md cite
// Rust and Go source files by module-relative, crate-relative, or repo-root
// path (including own `## Files` / `## File layout` sections). File splits and
// moves previously left those citations dangling with no gate catching them.
//
// This ratchet resolves every backticked `[\w./-]+\.(rs|go)` citation (with
// optional `:N[-M]` line range or `::symbol` suffix) across live READMEs,
// CLAUDE.md, and top-level docs/*.md (excluding docs/{pr,log,issues,reviews,
// archived,research}/ and top-of-file `Status: HISTORICAL` docs) and enforces
// the three-arm ratchet contract from doc.go against
// testdata/known_dangling_source.txt.

const sourceBaselineFile = "testdata/known_dangling_source.txt"

var (
	sourceHistoricalBannerRe = regexp.MustCompile(`^\s*(?:>\s*)?(?:\*\*)?Status:\s*HISTORICAL\b`)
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

// repairedModuleReadmes17336 lists all 16 module READMEs repaired in #17336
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
	"userspace-dp/src/server/README.md",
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

func compareSourceKeys(a, b sourceCitationKey) int {
	if a.Doc < b.Doc {
		return -1
	}
	if a.Doc > b.Doc {
		return 1
	}
	if a.Token < b.Token {
		return -1
	}
	if a.Token > b.Token {
		return 1
	}
	return 0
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

func hasParentTraversal(c string) bool {
	return c == ".." || strings.HasPrefix(c, "../") || strings.Contains(c, "/../")
}

func resolveFromDirStrict(dir, c string) (string, bool) {
	var cand string
	if dir == "." || dir == "" {
		cand = path.Clean(c)
	} else {
		cand = path.Clean(dir + "/" + c)
	}
	if cand == ".." || strings.HasPrefix(cand, "../") {
		return "", false
	}
	return cand, true
}

// resolveOwnDir requires a file listed in column 1 of a README's `## Files` /
// `## File layout` table or bulleted list to resolve directly within that
// README's own directory (no repo-wide unique-basename fallback that could
// mask a deleted local file with an unrelated sibling elsewhere in the tree).
func (idx *sourceFileIndex) resolveOwnDir(doc, tok string) bool {
	c := cleanSourceToken(tok)
	cand, ok := resolveFromDirStrict(path.Dir(doc), c)
	if !ok {
		return false
	}
	return idx.files[cand]
}

// resolveGeneral resolves a source-path token in #17336's lookup order:
//  1. explicit parent-traversal paths (`../...`) resolve ONLY relative to the
//     citing file's directory (no ancestor walk, crate root, or basename fallback)
//  2. citing file's directory and each ancestor directory up to repo root
//  3. userspace-dp/src
//  4. userspace-dp/src/afxdp
//  5. unique-basename fallback (for bare filenames with a single match repo-wide)
func (idx *sourceFileIndex) resolveGeneral(doc, tok string) bool {
	c := cleanSourceToken(tok)
	if hasParentTraversal(c) {
		cand, ok := resolveFromDirStrict(path.Dir(doc), c)
		if !ok {
			return false
		}
		return idx.files[cand]
	}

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
	for _, base := range []string{"userspace-dp/src", "userspace-dp/src/afxdp"} {
		if idx.files[path.Clean(base+"/"+c)] {
			return true
		}
	}
	if !strings.Contains(c, "/") && len(idx.byBase[c]) == 1 {
		return true
	}
	return false
}

// sourceRepoRoot locates the repository root without requiring `.git`, so
// synthetic self-tests run cleanly in both no-git runner lanes and git
// checkouts. Live repo census tests additionally enforce
// testguard.RequireGitCheckout(t, root).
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

// collectGitTrackedLiveFiles returns sorted repo-relative slash paths of all
// git-tracked files that still exist in the working tree (excluding unstaged
// working-tree deletions via `git ls-files -z --deleted`).
func collectGitTrackedLiveFiles(t *testing.T, root string) []string {
	t.Helper()
	lsOut, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Fatalf("git ls-files in %s: %v", root, err)
	}
	delOut, err := exec.Command("git", "-C", root, "ls-files", "-z", "--deleted").Output()
	if err != nil {
		t.Fatalf("git ls-files --deleted in %s: %v", root, err)
	}
	deleted := make(map[string]bool)
	for _, p := range bytes.Split(delOut, []byte{0}) {
		if len(p) == 0 {
			continue
		}
		deleted[filepath.ToSlash(string(p))] = true
	}
	parts := bytes.Split(lsOut, []byte{0})
	files := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		rel := filepath.ToSlash(string(p))
		if deleted[rel] {
			continue
		}
		files = append(files, rel)
	}
	sort.Strings(files)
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

// updateFenceState updates CommonMark fenced-code-block state for one line and
// reports whether the line itself is a fence delimiter (and therefore skipped).
func updateFenceState(line string, fenceChar *byte, fenceLen *int) (isFenceLine bool) {
	stripped := strings.TrimLeft(line, " \t")
	if *fenceChar == 0 {
		if len(stripped) < 3 || (stripped[0] != '`' && stripped[0] != '~') {
			return false
		}
		ch := stripped[0]
		k := 0
		for k < len(stripped) && stripped[k] == ch {
			k++
		}
		if k < 3 {
			return false
		}
		info := stripped[k:]
		// CommonMark: backtick fence info strings may not contain backticks
		// (so inline ```code``` on one line is not an opening fence).
		if ch == '`' && strings.ContainsRune(info, '`') {
			return false
		}
		*fenceChar = ch
		*fenceLen = k
		return true
	}

	if len(stripped) >= *fenceLen && stripped[0] == *fenceChar {
		k := 0
		for k < len(stripped) && stripped[k] == *fenceChar {
			k++
		}
		if k >= *fenceLen && strings.TrimSpace(stripped[k:]) == "" {
			*fenceChar = 0
			*fenceLen = 0
			return true
		}
	}
	return false
}

// extractBacktickSpans extracts CommonMark inline code spans from a single
// line, matching multi-backtick delimiters by exact run length so a
// double-backtick span does not desynchronize subsequent `bar.rs` spans.
func extractBacktickSpans(line string) []string {
	var spans []string
	n := len(line)
	for i := 0; i < n; {
		if line[i] != '`' {
			i++
			continue
		}
		start := i
		for i < n && line[i] == '`' {
			i++
		}
		ticks := i - start
		found := -1
		for j := i; j < n; {
			if line[j] != '`' {
				j++
				continue
			}
			k := j
			for k < n && line[k] == '`' {
				k++
			}
			if k-j == ticks {
				found = j
				break
			}
			j = k
		}
		if found >= 0 {
			spans = append(spans, line[i:found])
			i = found + ticks
		}
	}
	return spans
}

func isSourceTokenPreChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '_' || c == '.' || c == '/' || c == '*' || c == '-'
}

func isSourceTokenPostChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '_' || c == '.' || c == '/' || c == '-'
}

func isExternalModuleOrURLToken(tok string) bool {
	if strings.Contains(tok, "//") {
		return true
	}
	if first, _, ok := strings.Cut(tok, "/"); ok {
		if first != "." && first != ".." && strings.Contains(first, ".") {
			return true
		}
	}
	return false
}

func extractSourceTokens(text string) []string {
	var out []string
	for _, span := range extractBacktickSpans(text) {
		for _, loc := range sourceFileTokenRe.FindAllStringIndex(span, -1) {
			s, e := loc[0], loc[1]
			if s > 0 && isSourceTokenPreChar(span[s-1]) {
				continue
			}
			if e < len(span) && isSourceTokenPostChar(span[e]) {
				continue
			}
			if s >= 3 && span[s-3:s] == "://" {
				continue
			}
			tok := span[s:e]
			if strings.Contains(tok, "*") || strings.Contains(tok, "...") ||
				strings.HasPrefix(tok, "_") || isExternalModuleOrURLToken(tok) {
				continue
			}
			out = append(out, tok)
		}
	}
	return out
}

// splitBulletLeadingFiles splits a `## Files` / `## File layout` bullet line
// (`- \`file.rs\` — description`) into its leading file-list portion (checked
// strictly in the README's own directory) and its trailing description.
func splitBulletLeadingFiles(trimmed string) (lead, tail string) {
	rest := strings.TrimLeft(trimmed[2:], " \t")
	if !strings.HasPrefix(rest, "`") {
		return "", trimmed
	}
	bestIdx := -1
	for _, sep := range []string{" — ", " -- ", " - ", ": "} {
		if idx := strings.Index(rest, sep); idx > 0 && (bestIdx < 0 || idx < bestIdx) {
			bestIdx = idx
		}
	}
	if bestIdx > 0 {
		return rest[:bestIdx], rest[bestIdx:]
	}
	return rest, ""
}

func parseSourceBaseline(body, name string) (map[sourceCitationKey]bool, error) {
	set := make(map[sourceCitationKey]bool)
	var prev sourceCitationKey
	havePrev := false

	for i, raw := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Count(raw, "\t") != 1 {
			return nil, fmt.Errorf("%s:%d: malformed baseline row %q (want exactly one TAB separating `<doc>\\t<token>`)", name, i+1, raw)
		}
		doc, tok, _ := strings.Cut(raw, "\t")
		if doc == "" || tok == "" || strings.TrimSpace(doc) != doc || strings.TrimSpace(tok) != tok {
			return nil, fmt.Errorf("%s:%d: malformed baseline row %q (unexpected empty field or whitespace)", name, i+1, raw)
		}
		k := sourceCitationKey{Doc: doc, Token: tok}
		if set[k] {
			return nil, fmt.Errorf("%s:%d: duplicate baseline row %q", name, i+1, k.String())
		}
		if havePrev && compareSourceKeys(prev, k) >= 0 {
			return nil, fmt.Errorf("%s:%d: baseline out of lexicographic order (%q after %q)", name, i+1, k.String(), prev.String())
		}
		set[k] = true
		prev = k
		havePrev = true
	}
	return set, nil
}

func loadSourceBaseline(t *testing.T, baselinePath string) map[sourceCitationKey]bool {
	t.Helper()
	b, err := os.ReadFile(baselinePath)
	if err != nil {
		t.Fatalf("read %s: %v", baselinePath, err)
	}
	set, err := parseSourceBaseline(string(b), baselinePath)
	if err != nil {
		t.Fatal(err)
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
		return compareSourceKeys(keys[i], keys[j]) < 0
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
		var fenceChar byte
		fenceLen := 0
		inFilesSection := false

		for _, line := range strings.Split(content, "\n") {
			if updateFenceState(line, &fenceChar, &fenceLen) || fenceChar != 0 {
				continue
			}
			trimmed := strings.TrimSpace(line)
			if isReadme && strings.HasPrefix(trimmed, "## ") {
				inFilesSection = strings.EqualFold(trimmed, "## files") ||
					strings.EqualFold(trimmed, "## file layout")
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
			if isReadme && inFilesSection && (strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ")) {
				lead, tail := splitBulletLeadingFiles(trimmed)
				if lead != "" {
					for _, tok := range extractSourceTokens(lead) {
						record(tok, true)
					}
					for _, tok := range extractSourceTokens(tail) {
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
// unresolved `.rs` / `.go` source-path citation, and none of the 16 repaired
// module READMEs may carry a grandfathered row in known_dangling_source.txt.
//
// Runs in git checkouts (`make test-git-leg`, #19080) so untracked developer
// scratch files never pollute the gate and working-tree deletions are caught
// immediately via `git ls-files --deleted`.
//
// FAIL-ON-REVERT: rename `userspace-dp/src/afxdp/tx/rings.rs` (or cite a
// missing `.rs`/`.go` path in any tracked README/doc) without updating the
// citing doc and this test fails.
func TestNoNewDanglingSourcePathCitations(t *testing.T) {
	root := sourceRepoRoot(t)
	testguard.RequireGitCheckout(t, root)
	allFiles := collectGitTrackedLiveFiles(t, root)
	docs := targetSourceDocs(allFiles)
	baseline := loadSourceBaseline(t, sourceBaselineFile)

	// Pin the #17336 acceptance invariant: zero baseline rows from any of the
	// 16 repaired module READMEs.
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
	testguard.RequireGitCheckout(t, root)
	allFiles := collectGitTrackedLiveFiles(t, root)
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
// without mutating the repository checkout. Runs in all lanes (with or without
// `.git`).
func TestSourcePathCitationsSelfTest(t *testing.T) {
	writeFixture := func(t *testing.T, dir, rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	t.Run("SimulatedRenameRingsRSFlagsTxReadme", func(t *testing.T) {
		root := sourceRepoRoot(t)
		txDir := filepath.Join(root, "userspace-dp/src/afxdp/tx")
		txFiles, err := walkSourceTreeFiles(txDir)
		if err != nil {
			t.Fatalf("walk tx dir: %v", err)
		}
		const orig = "userspace-dp/src/afxdp/tx/rings.rs"
		const renamed = "userspace-dp/src/afxdp/tx/rings2.rs"
		mutated := make([]string, 0, len(txFiles))
		replaced := false
		for _, rel := range txFiles {
			full := "userspace-dp/src/afxdp/tx/" + rel
			if full == orig {
				mutated = append(mutated, renamed)
				replaced = true
			} else {
				mutated = append(mutated, full)
			}
		}
		if !replaced {
			t.Fatalf("premise broken: %s not present under %s", orig, txDir)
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
		writeFixture(t, dir, "userspace-dp/src/real.rs", "pub fn ok() {}\n")
		writeFixture(t, dir, "docs/fixture.md", "# Fixture\n\nSee `userspace-dp/src/real.rs` and `userspace-dp/src/does_not_exist.rs:12-20`.\n")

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

	t.Run("RelativeParentPathResolution", func(t *testing.T) {
		dir := t.TempDir()
		writeFixture(t, dir, "pkg/api/metrics_test.go", "package api\n")
		writeFixture(t, dir, "pkg/natpoolalarm/README.md", "# natpoolalarm\n\nValid: `../api/metrics_test.go`.\nBroken: `../../api/metrics_test.go`.\nEllipsis ignored: `userspace-dp/.../foo.rs`.\n")

		allFiles, err := walkSourceTreeFiles(dir)
		if err != nil {
			t.Fatalf("walk: %v", err)
		}
		res, err := auditSourcePathCitations(dir, targetSourceDocs(allFiles), allFiles, map[sourceCitationKey]bool{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		want := sourceCitationKey{Doc: "pkg/natpoolalarm/README.md", Token: "../../api/metrics_test.go"}
		if len(res.newDangling) != 1 || res.newDangling[0] != want {
			t.Fatalf("expected broken ../../ path %v to fail and ../ path to pass, got newDangling=%v resolved=%d",
				want, res.newDangling, res.resolvedCount)
		}
		if res.resolvedCount != 1 {
			t.Fatalf("expected 1 resolved citation (../api/metrics_test.go), got %d", res.resolvedCount)
		}
	})

	t.Run("CodeFenceMultiBacktickAndExternalURLs", func(t *testing.T) {
		dir := t.TempDir()
		body := strings.Join([]string{
			"# Fence & Span Test",
			"",
			"````markdown",
			"```",
			"`inside_4tick_fence.rs`",
			"```",
			"````",
			"",
			"~~~text",
			"```",
			"`inside_tilde_fence.rs`",
			"~~~",
			"",
			"Double-tick ``inline `code` span`` followed by `real_missing.rs`.",
			"External URL `https://github.com/vishvananda/netlink/nl/nl_linux.go` and module `github.com/vishvananda/netlink/nl/nl_linux.go`.",
		}, "\n")
		writeFixture(t, dir, "docs/fences.md", body)

		allFiles, err := walkSourceTreeFiles(dir)
		if err != nil {
			t.Fatalf("walk: %v", err)
		}
		res, err := auditSourcePathCitations(dir, targetSourceDocs(allFiles), allFiles, map[sourceCitationKey]bool{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		want := sourceCitationKey{Doc: "docs/fences.md", Token: "real_missing.rs"}
		if len(res.newDangling) != 1 || res.newDangling[0] != want {
			t.Fatalf("expected only %v in newDangling, got %v", want, res.newDangling)
		}
	})

	t.Run("HistoricalBannerAnchoredAndTop10LinesOnly", func(t *testing.T) {
		dir := t.TempDir()
		writeFixture(t, dir, "docs/valid_hist.md", "# Old Split Plan\n\n> Status: HISTORICAL (2026-03-28) — superseded\n\nStill mentions `userspace-dp/src/afxdp.rs`.\n")
		writeFixture(t, dir, "docs/midline_prose.md", "# Live Doc\n\nSee Status: HISTORICAL note elsewhere, cites `userspace-dp/src/missing_midline.rs`.\n")
		writeFixture(t, dir, "docs/line11_hist.md", "# Live Doc\n2\n3\n4\n5\n6\n7\n8\n9\n10\n> Status: HISTORICAL on line 11\nCites `userspace-dp/src/missing_line11.rs`.\n")

		allFiles, err := walkSourceTreeFiles(dir)
		if err != nil {
			t.Fatalf("walk: %v", err)
		}
		res, err := auditSourcePathCitations(dir, targetSourceDocs(allFiles), allFiles, map[sourceCitationKey]bool{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		if len(res.historicalDocs) != 1 || res.historicalDocs[0] != "docs/valid_hist.md" {
			t.Fatalf("expected only docs/valid_hist.md in historicalDocs, got %v", res.historicalDocs)
		}
		want := []sourceCitationKey{
			{Doc: "docs/line11_hist.md", Token: "userspace-dp/src/missing_line11.rs"},
			{Doc: "docs/midline_prose.md", Token: "userspace-dp/src/missing_midline.rs"},
		}
		if len(res.newDangling) != len(want) || res.newDangling[0] != want[0] || res.newDangling[1] != want[1] {
			t.Fatalf("expected %v in newDangling, got %v", want, res.newDangling)
		}
	})

	t.Run("OwnFilesTableAndBulletedFileLayoutRejectUnrelatedUniqueBasename", func(t *testing.T) {
		dir := t.TempDir()
		writeFixture(t, dir, "other/dispatch.rs", "pub fn unrelated() {}\n")
		writeFixture(t, dir, "other/engine.rs", "pub fn unrelated_engine() {}\n")
		writeFixture(t, dir, "tx/README.md", "# tx\n\n## Files\n\n| File | Purpose |\n|------|---------|\n| `dispatch.rs` | split into dispatch/ |\n")
		writeFixture(t, dir, "filter/README.md", "# filter\n\n## File layout\n\n- `engine.rs` — split into engine/\n")

		allFiles, err := walkSourceTreeFiles(dir)
		if err != nil {
			t.Fatalf("walk: %v", err)
		}
		res, err := auditSourcePathCitations(dir, targetSourceDocs(allFiles), allFiles, map[sourceCitationKey]bool{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		want := []sourceCitationKey{
			{Doc: "filter/README.md", Token: "engine.rs"},
			{Doc: "tx/README.md", Token: "dispatch.rs"},
		}
		if len(res.newDangling) != len(want) || res.newDangling[0] != want[0] || res.newDangling[1] != want[1] {
			t.Fatalf("expected %v in newDangling, got %v", want, res.newDangling)
		}
	})

	t.Run("BaselineRatchetDetectsResolvedAndUncited", func(t *testing.T) {
		dir := t.TempDir()
		writeFixture(t, dir, "pkg/foo/bar.go", "package foo\n")
		writeFixture(t, dir, "pkg/foo/README.md", "# foo\n\nUses `bar.go`.\n")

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

	t.Run("BaselineParserRejectsDuplicatesUnsortedAndMalformed", func(t *testing.T) {
		badCases := []struct {
			name string
			body string
		}{
			{"duplicate", "a.md\tfoo.go\na.md\tfoo.go\n"},
			{"unsorted", "b.md\tfoo.go\na.md\tbar.go\n"},
			{"extra_tab", "a.md\tfoo.go\textra\n"},
			{"no_tab", "a.md foo.go\n"},
		}
		for _, tc := range badCases {
			if _, err := parseSourceBaseline(tc.body, tc.name); err == nil {
				t.Errorf("parseSourceBaseline(%s) succeeded, want error", tc.name)
			}
		}
	})
}
