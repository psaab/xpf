package refactoraudit

import (
	"strings"
	"testing"
)

// TestTouchedAuditHandlesQuotedAndSpacePaths19834 pins #19834 (A36):
// under both Git's default core.quotePath=true and core.quotePath=false,
// non-ASCII and space-bearing paths (committed, staged, untracked, and
// 100% renamed) must survive Git enumeration, exclusion classification,
// rename/base-blob lookup, and NUL-framed Go parsing with exact 1:1
// agreement against the full heatmap generator.
func TestTouchedAuditHandlesQuotedAndSpacePaths19834(t *testing.T) {
	for _, quotePath := range []string{"true", "false"} {
		t.Run("core.quotePath="+quotePath, func(t *testing.T) {
			r := newFixtureRepo(t)
			r.git("config", "core.quotePath", quotePath)

			// Base commit on master: pre-existing files below and above floor.
			r.writeFile("pkg/x/plain.go", 1400)
			r.writeFile("pkg/x/café.go", 1400)
			r.writeFile("pkg/x/my module.go", 1400)
			r.writeFile("pkg/x/old_naïve.go", 1700)
			r.writeFile("pkg/x/old space.go", 1650)
			r.commit("base tree with non-ASCII and space paths")

			r.git("checkout", "-q", "-b", "feature")

			// Committed growths crossing [WATCH] floor (1500).
			r.writeFile("pkg/x/plain.go", 1610)
			r.writeFile("pkg/x/café.go", 1600)
			r.writeFile("pkg/x/my module.go", 1620)
			r.commit("grow committed audited files across watch floor")

			// Exact 100% renames (staged, uncommitted): must preserve base LOC
			// and must NOT cross a threshold.
			r.git("mv", "pkg/x/old_naïve.go", "pkg/x/new_naïve.go")
			r.git("mv", "pkg/x/old space.go", "pkg/x/new space.go")

			// Staged new non-ASCII file crossing floor.
			r.writeFile("pkg/x/staged_résumé.go", 1660)
			r.git("add", "--", "pkg/x/staged_résumé.go")

			// Untracked new non-ASCII and space-bearing files crossing floor.
			r.writeFile("pkg/x/newé.go", 1550)
			r.writeFile("pkg/x/untracked file.go", 1580)

			// Excluded non-ASCII and space-bearing test files (staged + untracked):
			// both full and touched audits must exclude every one of them.
			r.writeFile("pkg/x/café_test.go", 1800)
			r.git("add", "--", "pkg/x/café_test.go")
			r.writeFile("pkg/x/my module_test.go", 1800)
			r.writeFile("userspace-dp/src/tests_café.rs", 1800)

			// Full audit (-z) population.
			fullOut, fullErr, err := r.script(nil, "scripts/refactoring-audit.sh", "-z")
			if err != nil {
				t.Fatalf("refactoring-audit.sh -z failed: %v\nstderr:\n%s", err, fullErr)
			}
			fullRows := parseHeatmapNul(t, "fixture refactoring-audit.sh -z", fullOut)
			fullByPath := make(map[string]auditRow, len(fullRows))
			for _, row := range fullRows {
				fullByPath[row.path] = row
			}

			// Touched audit (-z) population.
			touched := r.touched("master")
			touchedByPath := make(map[string]touchedFile, len(touched))
			for _, f := range touched {
				touchedByPath[f.path] = f
			}

			want := map[string]touchedFile{
				"pkg/x/plain.go":          {path: "pkg/x/plain.go", baseLOC: 1400, headLOC: 1610},
				"pkg/x/café.go":           {path: "pkg/x/café.go", baseLOC: 1400, headLOC: 1600},
				"pkg/x/my module.go":      {path: "pkg/x/my module.go", baseLOC: 1400, headLOC: 1620},
				"pkg/x/new_naïve.go":      {path: "pkg/x/new_naïve.go", baseLOC: 1700, headLOC: 1700},
				"pkg/x/new space.go":      {path: "pkg/x/new space.go", baseLOC: 1650, headLOC: 1650},
				"pkg/x/staged_résumé.go":  {path: "pkg/x/staged_résumé.go", isNew: true, headLOC: 1660},
				"pkg/x/newé.go":           {path: "pkg/x/newé.go", isNew: true, headLOC: 1550},
				"pkg/x/untracked file.go": {path: "pkg/x/untracked file.go", isNew: true, headLOC: 1580},
			}

			if len(fullByPath) != len(want) {
				t.Fatalf("full audit population mismatch: got %d rows (%+v), want %d", len(fullByPath), fullRows, len(want))
			}
			if len(touchedByPath) != len(want) {
				t.Fatalf("touched audit population mismatch: got %d rows (%+v), want %d", len(touchedByPath), touched, len(want))
			}

			// Exact 1:1 join between full audit and touched audit.
			for p, wf := range want {
				fr, ok := fullByPath[p]
				if !ok {
					t.Errorf("full audit missing %q", p)
					continue
				}
				tf, ok := touchedByPath[p]
				if !ok {
					t.Errorf("touched audit dropped %q (present in full audit)", p)
					continue
				}
				if fr.loc != wf.headLOC {
					t.Errorf("full audit %q LOC = %d, want %d", p, fr.loc, wf.headLOC)
				}
				if tf != wf {
					t.Errorf("touched audit %q = %+v, want %+v", p, tf, wf)
				}
			}

			// Excluded paths must not leak into either audit.
			for _, excluded := range []string{
				"pkg/x/café_test.go",
				"pkg/x/my module_test.go",
				"userspace-dp/src/tests_café.rs",
			} {
				if _, ok := fullByPath[excluded]; ok {
					t.Errorf("excluded path %q leaked into full audit", excluded)
				}
				if _, ok := touchedByPath[excluded]; ok {
					t.Errorf("excluded path %q leaked into touched audit", excluded)
				}
			}

			// Threshold crossings: 6 grown/new files cross; the 2 exact renames do not.
			crossings := thresholdCrossings(touched)
			wantCrossings := []string{
				"pkg/x/café.go",
				"pkg/x/my module.go",
				"pkg/x/newé.go",
				"pkg/x/plain.go",
				"pkg/x/staged_résumé.go",
				"pkg/x/untracked file.go",
			}
			if len(crossings) != len(wantCrossings) {
				t.Fatalf("crossings count = %d (%+v), want %d (%v)", len(crossings), crossings, len(wantCrossings), wantCrossings)
			}
			for i, wp := range wantCrossings {
				if crossings[i].path != wp || crossings[i].tier != tierWatch {
					t.Errorf("crossing[%d] = %+v, want path=%q tier=%s", i, crossings[i], wp, tierWatch)
				}
			}

			// Default human-readable mode must also emit unquoted non-ASCII paths
			// under core.quotePath=true rather than dropping them.
			humanOut, humanErr, err := r.script([]string{"XPF_AUDIT_BASE_REF=master"},
				"scripts/refactoring-audit-touched.sh")
			if err != nil {
				t.Fatalf("refactoring-audit-touched.sh (human mode) failed: %v\nstderr:\n%s", err, humanErr)
			}
			for _, wantLine := range []string{
				"1400 1600 pkg/x/café.go",
				"1700 1700 pkg/x/new_naïve.go",
				"- 1660 pkg/x/staged_résumé.go",
				"- 1550 pkg/x/newé.go",
			} {
				if !strings.Contains(humanOut, wantLine+"\n") {
					t.Errorf("human mode missing %q in output:\n%s", wantLine, humanOut)
				}
			}
		})
	}
}

// TestParseTouchedNulFailsClosedAndDiagnosticQuoting19834 pins the fail-closed
// NUL tuple parser and selective diagnostic quoting (#19834).
func TestParseTouchedNulFailsClosedAndDiagnosticQuoting19834(t *testing.T) {
	// Valid cases: empty, non-ASCII, space, tab, and newline inside path.
	if got, err := parseTouchedNulRecords("empty", ""); err != nil || len(got) != 0 {
		t.Fatalf("empty input: got (%+v, %v), want (nil, nil)", got, err)
	}
	payload := "1400\t1600\tpkg/x/café.go\x00" +
		"-\t1550\tpkg/x/my\tweird path\nline2.go\x00"
	got, err := parseTouchedNulRecords("valid", payload)
	if err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d records, want 2: %+v", len(got), got)
	}
	if got[0] != (touchedFile{path: "pkg/x/café.go", baseLOC: 1400, headLOC: 1600}) {
		t.Errorf("record 0 = %+v", got[0])
	}
	if got[1] != (touchedFile{path: "pkg/x/my\tweird path\nline2.go", isNew: true, headLOC: 1550}) {
		t.Errorf("record 1 = %+v", got[1])
	}

	// Malformed inputs must fail closed.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"missing trailing NUL", "1400\t1600\tpkg/a.go"},
		{"too few fields", "1400 1600 pkg/a.go\x00"},
		{"empty path", "1400\t1600\t\x00"},
		{"bad base LOC", "abc\t1600\tpkg/a.go\x00"},
		{"bad head LOC", "1400\txyz\tpkg/a.go\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if recs, err := parseTouchedNulRecords(tc.name, tc.raw); err == nil {
				t.Fatalf("expected error for %s, got records %+v", tc.name, recs)
			}
		})
	}

	// Diagnostics stay unquoted for clean paths and quote whitespace/control paths.
	if got := formatDiagnosticPath("pkg/x/café.go"); got != "pkg/x/café.go" {
		t.Errorf("formatDiagnosticPath(café) = %q, want unquoted", got)
	}
	if got := formatDiagnosticPath("pkg/x/my module.go"); got != `"pkg/x/my module.go"` {
		t.Errorf("formatDiagnosticPath(space) = %q, want quoted", got)
	}
	if got := formatDiagnosticPath("pkg/x/a\tb.go"); got != `"pkg/x/a\tb.go"` {
		t.Errorf("formatDiagnosticPath(tab) = %q, want quoted", got)
	}
}
