package docsref

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// #17337 (R4-Q62-02): CLAUDE.md and docs/{architecture,critical-patterns,
// feature-coverage,network-topology}.md previously maintained two hand-kept
// copies of the same reference contract with no link or guard, causing
// bidirectional drift.
//
// Canonical home split enforced here (filesystem-only via sourceRepoRoot so
// the gate runs in both git and no-git runner lanes without skipping):
//   - Critical Patterns -> CLAUDE.md (docs/critical-patterns.md is a pointer)
//   - Code Layout       -> docs/architecture.md (0 pkg/cmd layout rows in CLAUDE.md)
//   - Feature Coverage  -> docs/feature-coverage.md (CLAUDE.md summarizes + links)
//   - Network Topology  -> docs/network-topology.md (CLAUDE.md summarizes + links)

var (
	// Flexible GFM table row whose first cell is a pkg/... or cmd/... path
	// (with or without backticks, arbitrary spacing, optional trailing pipe).
	codeLayoutPkgCmdRowRe17337 = regexp.MustCompile(`^\s*\|\s*` + "`?" + `((?:pkg|cmd)/[^\s` + "`" + `|]+)` + "`?" + `\s*\|([^|\n]*)(?:\|.*)?$`)
	fenceOpenRe17337           = regexp.MustCompile(`^[ \t]*(` + "`{3,}" + `|~{3,})(.*)$`)
	h2HeadingRe17337           = regexp.MustCompile(`^##\s+(.+?)\s*$`)
	h3HeadingRe17337           = regexp.MustCompile(`^###+\s+`)
	bulletItemRe17337          = regexp.MustCompile(`^\s*(?:[-*+]\s+|\d+\.\s+)`)
	tableLineRe17337           = regexp.MustCompile(`^\s*\|`)
	capabilityTableRe17337     = regexp.MustCompile(`(?im)^\s*\|\s*Capability\s*\|`)
	topoMapLineRe17337         = regexp.MustCompile(`(?m)^\s*enp\d+s\d+\s*(?:→|->)`)
	mirrorMarkerRe17337        = regexp.MustCompile(`(?i)<!--\s*/?\s*mirror:`)
)

type codeLayoutRow17337 struct {
	Path string
	Desc string
}

// isDirectoryLayoutPath17337 reports whether a pkg/... or cmd/... table cell
// looks like a directory row (e.g. `pkg/cmdtree/`, `pkg/cmdtree`,
// `pkg/dataplane/userspace/`) rather than a file citation such as
// `pkg/foo/README.md` or `pkg/config/schema.go` in a Required Reading table.
func isDirectoryLayoutPath17337(p string) bool {
	if strings.HasSuffix(p, "/") {
		return true
	}
	base := p
	if idx := strings.LastIndex(p, "/"); idx >= 0 {
		base = p[idx+1:]
	}
	return base != "" && !strings.Contains(base, ".")
}

func normalizeDirPath17337(p string) string {
	return strings.TrimSuffix(strings.TrimSpace(p), "/") + "/"
}

// walkUnfencedLines17337 invokes fn on each line outside CommonMark fenced
// code blocks (` ``` ` / `~~~`), returning true if any fenced block was seen.
func walkUnfencedLines17337(md string, fn func(line string)) bool {
	var (
		fenceChar byte
		fenceLen  int
		inFence   bool
		sawFence  bool
	)
	for _, raw := range strings.Split(md, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if m := fenceOpenRe17337.FindStringSubmatch(line); m != nil {
			tok, rest := m[1], m[2]
			if !inFence {
				if !(tok[0] == '`' && strings.Contains(rest, "`")) {
					inFence = true
					sawFence = true
					fenceChar = tok[0]
					fenceLen = len(tok)
					continue
				}
			} else if tok[0] == fenceChar && len(tok) >= fenceLen && strings.TrimSpace(rest) == "" {
				inFence = false
				continue
			}
		}
		if inFence {
			continue
		}
		fn(line)
	}
	return sawFence
}

// extractH2Section17337 returns the body (excluding the heading line itself)
// of the first `## ` section whose heading matches pred (outside fenced code
// blocks), up to the next `## ` heading or EOF.
func extractH2Section17337(md string, match func(heading string) bool) (string, bool) {
	var (
		fenceChar byte
		fenceLen  int
		inFence   bool
		capturing bool
		found     bool
		lines     []string
	)
	for _, raw := range strings.Split(md, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if m := fenceOpenRe17337.FindStringSubmatch(line); m != nil {
			tok, rest := m[1], m[2]
			if !inFence {
				if !(tok[0] == '`' && strings.Contains(rest, "`")) {
					inFence = true
					fenceChar = tok[0]
					fenceLen = len(tok)
					if capturing {
						lines = append(lines, line)
					}
					continue
				}
			} else if tok[0] == fenceChar && len(tok) >= fenceLen && strings.TrimSpace(rest) == "" {
				inFence = false
				if capturing {
					lines = append(lines, line)
				}
				continue
			}
		}
		if !inFence {
			if m := h2HeadingRe17337.FindStringSubmatch(line); m != nil {
				if capturing {
					break
				}
				if match(m[1]) {
					capturing = true
					found = true
					continue
				}
			}
		}
		if capturing {
			lines = append(lines, line)
		}
	}
	if !found {
		return "", false
	}
	return strings.Join(lines, "\n"), true
}

func parseCodeLayoutPkgCmdRows17337(md string) []codeLayoutRow17337 {
	var rows []codeLayoutRow17337
	walkUnfencedLines17337(md, func(line string) {
		m := codeLayoutPkgCmdRowRe17337.FindStringSubmatch(line)
		if m == nil {
			return
		}
		p := strings.TrimSpace(m[1])
		if !isDirectoryLayoutPath17337(p) {
			return
		}
		rows = append(rows, codeLayoutRow17337{
			Path: p,
			Desc: strings.TrimSpace(m[2]),
		})
	})
	return rows
}

func listTopLevelSubdirs17337(t *testing.T, root, parent string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, parent))
	if err != nil {
		t.Fatalf("readdir %s: %v", parent, err)
	}
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		dirs = append(dirs, parent+"/"+e.Name()+"/")
	}
	sort.Strings(dirs)
	return dirs
}

func checkCanonicalCodeLayout17337(claudeMD, archMD string, topDirs []string, dirExists func(string) bool) []string {
	var errs []string

	claudeRows := parseCodeLayoutPkgCmdRows17337(claudeMD)
	if len(claudeRows) > 0 {
		errs = append(errs, fmt.Sprintf("CLAUDE.md must have 0 pkg/cmd Code Layout table rows (docs/architecture.md is canonical), found %d (first: %s)", len(claudeRows), claudeRows[0].Path))
	}

	codeLayoutSection, ok := extractH2Section17337(archMD, func(h string) bool {
		return strings.EqualFold(strings.TrimSpace(h), "Code layout")
	})
	if !ok {
		errs = append(errs, "docs/architecture.md is missing `## Code layout` section")
		return errs
	}

	archRows := parseCodeLayoutPkgCmdRows17337(codeLayoutSection)
	if len(archRows) == 0 {
		errs = append(errs, "docs/architecture.md `## Code layout` has 0 pkg/cmd table rows — table missing or parser rotted")
		return errs
	}

	seen := make(map[string]string, len(archRows))
	for _, r := range archRows {
		norm := normalizeDirPath17337(r.Path)
		if _, dup := seen[norm]; dup {
			errs = append(errs, fmt.Sprintf("docs/architecture.md has duplicate Code Layout row for %q (raw %q)", norm, r.Path))
			continue
		}
		if r.Desc == "" {
			errs = append(errs, fmt.Sprintf("docs/architecture.md Code Layout row %q has empty description", r.Path))
		}
		seen[norm] = r.Desc
		if !dirExists(norm) {
			errs = append(errs, fmt.Sprintf("docs/architecture.md lists non-existent Code Layout directory %q", norm))
		}
	}

	var missing []string
	for _, d := range topDirs {
		if _, ok := seen[normalizeDirPath17337(d)]; !ok {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		errs = append(errs, fmt.Sprintf("docs/architecture.md Code Layout table is missing %d top-level pkg/cmd director(ies): %s", len(missing), strings.Join(missing, ", ")))
	}

	cmdtreeDesc, ok := seen["pkg/cmdtree/"]
	if !ok {
		errs = append(errs, "docs/architecture.md Code Layout table is missing `pkg/cmdtree/` row")
	} else {
		lower := strings.ToLower(cmdtreeDesc)
		if !strings.Contains(lower, "operational") {
			errs = append(errs, fmt.Sprintf("docs/architecture.md `pkg/cmdtree/` row must state \"operational\" (two-SSOT split #1319), got %q", cmdtreeDesc))
		}
		if strings.Contains(lower, "all cli command trees") {
			errs = append(errs, fmt.Sprintf("docs/architecture.md `pkg/cmdtree/` row still claims \"all CLI command trees\": %q", cmdtreeDesc))
		}
	}

	if !strings.Contains(claudeMD, "docs/architecture.md") {
		errs = append(errs, "CLAUDE.md must link to canonical docs/architecture.md")
	}
	return errs
}

func checkCanonicalCriticalPatterns17337(claudeMD, critMD string) []string {
	var errs []string

	keepForeignClaude := strings.Count(claudeMD, "KeepForeignStatic")
	if keepForeignClaude != 1 {
		errs = append(errs, fmt.Sprintf("CLAUDE.md must contain KeepForeignStatic exactly once in the surviving networkd bullet (no missing or duplicated copy), found %d", keepForeignClaude))
	}

	// Verify KeepForeignStatic and #14594 KeepConfiguration=yes co-live in the
	// surviving .network bullet line in CLAUDE.md.
	foundNetworkBullet := false
	for _, line := range strings.Split(claudeMD, "\n") {
		if strings.Contains(line, "KeepForeignStatic") {
			if strings.Contains(line, "KeepConfiguration=yes") && strings.Contains(line, "#14594") {
				foundNetworkBullet = true
			}
		}
	}
	if !foundNetworkBullet {
		errs = append(errs, "CLAUDE.md surviving networkd bullet must carry KeepForeignStatic alongside #14594 KeepConfiguration=yes")
	}

	if n := strings.Count(critMD, "KeepForeignStatic"); n != 0 {
		errs = append(errs, fmt.Sprintf("docs/critical-patterns.md must not duplicate KeepForeignStatic (CLAUDE.md is canonical), found %d", n))
	}
	if n := strings.Count(critMD, "KeepConfiguration="); n != 0 {
		errs = append(errs, fmt.Sprintf("docs/critical-patterns.md must not duplicate KeepConfiguration= rules (CLAUDE.md is canonical), found %d", n))
	}
	if !strings.Contains(critMD, "CLAUDE.md") {
		errs = append(errs, "docs/critical-patterns.md must link back to canonical CLAUDE.md")
	}
	if mirrorMarkerRe17337.MatchString(critMD) {
		errs = append(errs, "docs/critical-patterns.md must not carry mirror markers (CLAUDE.md owns Critical Patterns)")
	}

	h2Count := 0
	sawH3 := false
	sawTable := false
	staleHeadings := []string{
		"byte order",
		"c/go struct alignment",
		"parser dual ast",
		"bpf verifier",
		"tty detection",
		"interface management",
		"xdp on sr-iov",
		"chassis cluster",
		"shutdown",
	}
	sawFence := walkUnfencedLines17337(critMD, func(line string) {
		if m := h2HeadingRe17337.FindStringSubmatch(line); m != nil {
			h2Count++
			lower := strings.ToLower(m[1])
			for _, stale := range staleHeadings {
				if strings.Contains(lower, stale) {
					errs = append(errs, fmt.Sprintf("docs/critical-patterns.md must be a concise pointer to CLAUDE.md, but still contains duplicated section %q", line))
				}
			}
		}
		if h3HeadingRe17337.MatchString(line) {
			sawH3 = true
		}
		if tableLineRe17337.MatchString(line) {
			sawTable = true
		}
	})
	if h2Count > 1 {
		errs = append(errs, fmt.Sprintf("docs/critical-patterns.md pointer document may have at most 1 `## ` heading (topic index), found %d", h2Count))
	}
	if sawH3 {
		errs = append(errs, "docs/critical-patterns.md pointer document must not contain `### ` subheadings")
	}
	if sawFence {
		errs = append(errs, "docs/critical-patterns.md pointer document must not contain fenced code blocks")
	}
	if sawTable {
		errs = append(errs, "docs/critical-patterns.md pointer document must not contain markdown tables")
	}
	return errs
}

func checkPointerSectionConcise17337(sectionName, body string) []string {
	var errs []string
	var (
		sawBullet bool
		sawTable  bool
		sawH3     bool
	)
	sawFence := walkUnfencedLines17337(body, func(line string) {
		if bulletItemRe17337.MatchString(line) {
			sawBullet = true
		}
		if tableLineRe17337.MatchString(line) {
			sawTable = true
		}
		if h3HeadingRe17337.MatchString(line) {
			sawH3 = true
		}
	})
	if sawBullet {
		errs = append(errs, fmt.Sprintf("CLAUDE.md %s must remain a concise pointer section (no bullet lists)", sectionName))
	}
	if sawTable {
		errs = append(errs, fmt.Sprintf("CLAUDE.md %s must remain a concise pointer section (no markdown tables)", sectionName))
	}
	if sawFence {
		errs = append(errs, fmt.Sprintf("CLAUDE.md %s must remain a concise pointer section (no fenced code blocks)", sectionName))
	}
	if sawH3 {
		errs = append(errs, fmt.Sprintf("CLAUDE.md %s must remain a concise pointer section (no `### ` subheadings)", sectionName))
	}
	return errs
}

func checkCanonicalFeatureAndTopology17337(claudeMD, featMD, topoMD string) []string {
	var errs []string

	if !strings.Contains(claudeMD, "docs/feature-coverage.md") {
		errs = append(errs, "CLAUDE.md must point to canonical docs/feature-coverage.md")
	}
	featSection, ok := extractH2Section17337(claudeMD, func(h string) bool {
		return strings.EqualFold(strings.TrimSpace(h), "Feature Coverage")
	})
	if !ok {
		errs = append(errs, "CLAUDE.md is missing `## Feature Coverage` pointer section")
	} else {
		if !strings.Contains(featSection, "docs/feature-coverage.md") {
			errs = append(errs, "CLAUDE.md `## Feature Coverage` must point to docs/feature-coverage.md")
		}
		errs = append(errs, checkPointerSectionConcise17337("`## Feature Coverage`", featSection)...)
	}
	for _, dupBullet := range []string{"- **Firewall**:", "- **NAT**:", "- **Screen/IDS**:"} {
		if strings.Contains(claudeMD, dupBullet) {
			errs = append(errs, fmt.Sprintf("CLAUDE.md must not duplicate Feature Coverage bullet %q (docs/feature-coverage.md is canonical)", dupBullet))
		}
	}
	if capabilityTableRe17337.MatchString(claudeMD) {
		errs = append(errs, "CLAUDE.md must not duplicate the `| Capability |` matrix (docs/feature-coverage.md is canonical)")
	}
	if !strings.Contains(featMD, "strict-syn-check") || !strings.Contains(featMD, "#16479") {
		errs = append(errs, "docs/feature-coverage.md must retain the SYN-first TCP session-miss guard contract (#16479)")
	}

	if !strings.Contains(claudeMD, "docs/network-topology.md") {
		errs = append(errs, "CLAUDE.md must point to canonical docs/network-topology.md")
	}
	topoSection, ok := extractH2Section17337(claudeMD, func(h string) bool {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(h)), "network topology")
	})
	if !ok {
		errs = append(errs, "CLAUDE.md is missing `## Network Topology` pointer section")
	} else {
		if !strings.Contains(topoSection, "docs/network-topology.md") {
			errs = append(errs, "CLAUDE.md `## Network Topology` must point to docs/network-topology.md")
		}
		errs = append(errs, checkPointerSectionConcise17337("`## Network Topology`", topoSection)...)
	}
	if topoMapLineRe17337.MatchString(claudeMD) {
		errs = append(errs, "CLAUDE.md must not duplicate Network Topology interface map lines matching `enp<N>s<M> ->/→` (docs/network-topology.md is canonical)")
	}
	for _, required := range []string{"enp5s0  → fxp0", "enp8s0  → ge-0-0-1", "172.16.80.202", "#18576"} {
		if !strings.Contains(topoMD, required) {
			errs = append(errs, fmt.Sprintf("docs/network-topology.md is missing canonical topology detail %q", required))
		}
	}
	return errs
}

func TestCanonicalDocsSingleHome17337(t *testing.T) {
	root := sourceRepoRoot(t)

	readDoc := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(b)
	}

	claudeMD := readDoc("CLAUDE.md")
	archMD := readDoc("docs/architecture.md")
	critMD := readDoc("docs/critical-patterns.md")
	featMD := readDoc("docs/feature-coverage.md")
	topoMD := readDoc("docs/network-topology.md")

	topDirs := append(listTopLevelSubdirs17337(t, root, "cmd"), listTopLevelSubdirs17337(t, root, "pkg")...)
	if len(topDirs) == 0 {
		t.Fatal("#17337: found 0 cmd/pkg directories — sweep rotted")
	}

	dirExists := func(rel string) bool {
		st, err := os.Stat(filepath.Join(root, filepath.FromSlash(strings.TrimSuffix(rel, "/"))))
		return err == nil && st.IsDir()
	}

	var errs []string
	errs = append(errs, checkCanonicalCodeLayout17337(claudeMD, archMD, topDirs, dirExists)...)
	errs = append(errs, checkCanonicalCriticalPatterns17337(claudeMD, critMD)...)
	errs = append(errs, checkCanonicalFeatureAndTopology17337(claudeMD, featMD, topoMD)...)

	for _, e := range errs {
		t.Errorf("#17337: %s", e)
	}
}

// TestCanonicalDocsGuardFalsifiability17337 pins that each drift shape is
// actually caught by the guard helpers rather than passing vacuously.
func TestCanonicalDocsGuardFalsifiability17337(t *testing.T) {
	goodClaude := strings.Join([]string{
		"## Required Reading",
		"| File | When | What |",
		"|------|------|------|",
		"| `docs/architecture.md` | always | canonical layout |",
		"| `pkg/config/README.md` | config changes | legitimate file row, not a package directory row |",
		"",
		"## Critical Patterns to Know",
		"- KeepConfiguration=yes (#14594); KeepForeignStatic (#15061)",
		"- Inline rename example (enp7s0→ge-0-0-0) in prose stays permitted",
		"```",
		"| `pkg/fenced/` | inside fenced code block, ignored |",
		"```",
		"",
		"## Feature Coverage",
		"",
		"`docs/feature-coverage.md` is the canonical home.",
		"",
		"## Network Topology (Test Environments)",
		"",
		"`docs/network-topology.md` is the canonical home.",
	}, "\n")
	goodArch := strings.Join([]string{
		"## Overview",
		"Intro text.",
		"",
		"## Code layout",
		"| Path | Description |",
		"|------|-------------|",
		"| `cmd/xpfd/` | daemon |",
		"| `pkg/cmdtree/` | Single source of truth for the operational CLI command tree |",
	}, "\n")
	goodCrit := strings.Join([]string{
		"# xpf critical patterns",
		"",
		"Canonical source: [`../CLAUDE.md`](../CLAUDE.md).",
		"",
		"## Topics covered in CLAUDE.md",
		"- Byte Order",
	}, "\n")
	goodFeat := "SYN-first guard strict-syn-check (#16479)\n"
	goodTopo := "enp5s0  → fxp0\nenp8s0  → ge-0-0-1\n172.16.80.202 (#18576)\n"
	dirs := []string{"cmd/xpfd/", "pkg/cmdtree/"}
	exists := func(p string) bool { return p == "cmd/xpfd/" || p == "pkg/cmdtree/" }

	if errs := checkCanonicalCodeLayout17337(goodClaude, goodArch, dirs, exists); len(errs) != 0 {
		t.Fatalf("clean fixture failed code layout check: %v", errs)
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, goodCrit); len(errs) != 0 {
		t.Fatalf("clean fixture failed critical patterns check: %v", errs)
	}
	if errs := checkCanonicalFeatureAndTopology17337(goodClaude, goodFeat, goodTopo); len(errs) != 0 {
		t.Fatalf("clean fixture failed feature/topology check: %v", errs)
	}

	// Code Layout guard cells.
	if errs := checkCanonicalCodeLayout17337(goodClaude+"\n| `pkg/cmdtree/` | dup |\n", goodArch, dirs, exists); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md duplicates a pkg/ Code Layout row")
	}
	if errs := checkCanonicalCodeLayout17337(goodClaude+"\n|`pkg/foo/`|compact dup|\n", goodArch, dirs, exists); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md uses compact `|`pkg/foo/`|...|` GFM table formatting")
	}
	if errs := checkCanonicalCodeLayout17337(goodClaude+"\n| pkg/foo/ | unbackticked dup\n", goodArch, dirs, exists); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md uses unbackticked or no-trailing-pipe GFM row")
	}
	if errs := checkCanonicalCodeLayout17337(strings.ReplaceAll(goodClaude, "docs/architecture.md", "docs/other.md"), goodArch, dirs, exists); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md drops link to docs/architecture.md")
	}
	if errs := checkCanonicalCodeLayout17337(goodClaude, "## Overview\n| `cmd/xpfd/` | d |\n| `pkg/cmdtree/` | operational |\n", dirs, exists); len(errs) == 0 {
		t.Error("expected failure when docs/architecture.md omits `## Code layout` heading")
	}
	if errs := checkCanonicalCodeLayout17337(goodClaude, goodArch, append(dirs, "pkg/missing/"), exists); len(errs) == 0 {
		t.Error("expected failure when docs/architecture.md omits a top-level pkg/ directory")
	}
	if errs := checkCanonicalCodeLayout17337(goodClaude, goodArch+"\n| `pkg/cmdtree` | operational dup without slash |\n", dirs, exists); len(errs) == 0 {
		t.Error("expected failure when docs/architecture.md duplicates a normalized pkg/ path (with vs without trailing slash)")
	}
	emptyDescArch := strings.Replace(goodArch, "| `cmd/xpfd/` | daemon |", "| `cmd/xpfd/` |   |", 1)
	if errs := checkCanonicalCodeLayout17337(goodClaude, emptyDescArch, dirs, exists); len(errs) == 0 {
		t.Error("expected failure when docs/architecture.md has an empty Code Layout description")
	}
	if errs := checkCanonicalCodeLayout17337(goodClaude, goodArch+"\n| `pkg/deleted/` | stale |\n", dirs, exists); len(errs) == 0 {
		t.Error("expected failure when docs/architecture.md lists a non-existent directory")
	}
	staleCmdtree := strings.Replace(goodArch, "operational CLI command tree", "all CLI command trees", 1)
	if errs := checkCanonicalCodeLayout17337(goodClaude, staleCmdtree, dirs, exists); len(errs) == 0 {
		t.Error("expected failure when pkg/cmdtree/ reverts to \"all CLI command trees\"")
	}

	// Critical Patterns guard cells.
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, goodCrit+"\nKeepForeignStatic\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md duplicates KeepForeignStatic")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, goodCrit+"\nKeepConfiguration=static\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md duplicates KeepConfiguration=static")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, goodCrit+"\n### Interface Management\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md contains a `### ` subheading")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, goodCrit+"\n## Extra Section\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md has more than one `## ` heading")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, "# title\nCLAUDE.md\n## INTERFACE MANAGEMENT\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md has case-insensitive stale section heading")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, goodCrit+"\n```bash\necho hi\n```\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md contains a fenced code block")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, goodCrit+"\n| a | b |\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md contains a markdown table")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, goodCrit+"\n<!-- mirror:foo n=2 -->x<!-- /mirror:foo -->\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md contains a mirror marker")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude, "# no link\n"); len(errs) == 0 {
		t.Error("expected failure when docs/critical-patterns.md omits link back to CLAUDE.md")
	}
	if errs := checkCanonicalCriticalPatterns17337(goodClaude+"\n- KeepForeignStatic dup\n", goodCrit); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md duplicates KeepForeignStatic")
	}
	if errs := checkCanonicalCriticalPatterns17337("no networkd bullet", goodCrit); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md drops KeepForeignStatic")
	}
	separatedClaude := strings.Replace(goodClaude,
		"- KeepConfiguration=yes (#14594); KeepForeignStatic (#15061)",
		"- KeepConfiguration=yes (#14594)\n- KeepForeignStatic (#15061)", 1)
	if errs := checkCanonicalCriticalPatterns17337(separatedClaude, goodCrit); len(errs) == 0 {
		t.Error("expected failure when KeepForeignStatic is separated from #14594 KeepConfiguration=yes")
	}

	// Feature Coverage & Network Topology guard cells.
	if errs := checkCanonicalFeatureAndTopology17337(goodClaude+"\n- **Firewall**: dup\n", goodFeat, goodTopo); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md duplicates Feature Coverage bullets")
	}
	if errs := checkCanonicalFeatureAndTopology17337(goodClaude+"\n| Capability | Userspace |\n", goodFeat, goodTopo); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md duplicates `| Capability |` matrix")
	}
	if errs := checkCanonicalFeatureAndTopology17337(goodClaude+"\nenp5s0 -> fxp0\n", goodFeat, goodTopo); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md duplicates Network Topology `enp5s0 -> fxp0` map line")
	}
	bulletedFeat := strings.Replace(goodClaude,
		"`docs/feature-coverage.md` is the canonical home.",
		"`docs/feature-coverage.md` is the canonical home.\n- duplicated bullet", 1)
	if errs := checkCanonicalFeatureAndTopology17337(bulletedFeat, goodFeat, goodTopo); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md `## Feature Coverage` contains a bullet list")
	}
	fencedTopo := strings.Replace(goodClaude,
		"`docs/network-topology.md` is the canonical home.",
		"`docs/network-topology.md` is the canonical home.\n```\ntopology diagram\n```", 1)
	if errs := checkCanonicalFeatureAndTopology17337(fencedTopo, goodFeat, goodTopo); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md `## Network Topology` contains a fenced code block")
	}
	if errs := checkCanonicalFeatureAndTopology17337(strings.ReplaceAll(goodClaude, "docs/feature-coverage.md", "docs/other.md"), goodFeat, goodTopo); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md drops link to docs/feature-coverage.md")
	}
	if errs := checkCanonicalFeatureAndTopology17337(strings.ReplaceAll(goodClaude, "docs/network-topology.md", "docs/other.md"), goodFeat, goodTopo); len(errs) == 0 {
		t.Error("expected failure when CLAUDE.md drops link to docs/network-topology.md")
	}
}
