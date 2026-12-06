package docsref

import (
	"fmt"
	"go/ast"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #16466 / #19568: CLAUDE.md (agent contract) and docs/feature-coverage.md
// (operator matrix) carry live HA-timing and config citations. #16466 checked
// only single-line backticked `.go` citations for `end <= EOF`, which let 10
// HA-timing `.go` ranges (12 sites), `docs/ha-cluster-userspace.conf:71-72`,
// and a wrapped `pkg/cluster/monitor.go` citation silently drift onto
// unrelated code and comments while the gate stayed green.
//
// This gate enforces two complementary invariants on CLAUDE.md and
// docs/feature-coverage.md (outside fenced code blocks; scoped to those two
// live contract docs because historical archives/docs/log/* quote past state):
//  1. Symbol-in-file citations (`Sym` in `path.go`, `path.go` `Sym`,
//     `leaf` in `path.conf`) are resolved via go/parser + go/ast for .go
//     files (strict declaration/receiver/call matching, never wildcarding
//     qualifiers or bare local idents) and via full-file comment-stripped
//     token matching for .conf files.
//  2. Any line-range citation (`path.ext:N[-M(,N-M)*]`, across .go/.conf/.rs/
//     .sh/etc., embedded or wrapped backtick spans, and unbackticked paths)
//     must resolve to an existing file with `1 <= start <= end <= lineCount`
//     AND must be semantically anchored so every anchor matches and EVERY
//     sub-range independently overlaps/contains an anchor.
//
// FAIL-ON-REVERT: restore any drifted HA-timing line range (e.g.
// `pkg/vrrp/instance_rx.go:151-173`, `pkg/vrrp/instance.go:770-807`,
// `docs/ha-cluster-userspace.conf:71-72`) or rename a cited Go symbol in
// CLAUDE.md or docs/feature-coverage.md and this test fails.

var sourceLineDocs16466 = []string{"CLAUDE.md", "docs/feature-coverage.md"}

func TestSourceLineCitationsResolve16466(t *testing.T) {
	root := sourceRepoRoot(t)

	staleCitations := []string{
		// #16466 stale ranges
		"compiler_system.go:3132",
		"compiler_system.go:3119",
		"heartbeat.go:1916",
		// #19568 drifted HA-timing and config ranges
		"ha-cluster-userspace.conf:71-72",
		"instance_rx.go:151-173",
		"instance_rx.go:155-173",
		"instance.go:770-807",
		"failover.go:447-450",
		"election.go:1021-1042",
		"daemon_run_bringup.go:260-273",
		"vrrp/manager.go:355-379",
		"daemon_run_shutdown.go:418-428",
		"cluster/manager.go:1026-1077",
		"daemon_ha_sync.go:170-206",
		"daemon_ha.go:782-824",
		"monitor.go:28-32,44-57",
		"monitor.go:28-57,",
	}

	requiredSymbols := []string{
		"compileChassis",
		"compiler_chassis.go",
		"DefaultHeartbeatInterval",
		"checkTimeout",
		"resignForShutdown",
		"handleBackupRx",
		"Manager.Stop",
		"syncSuppressesPeerTimeoutLocked",
		"heartbeat-interval",
		"heartbeat-threshold",
	}

	totalGoSyms := 0
	totalConfLeaves := 0
	for _, doc := range sourceLineDocs16466 {
		b, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatalf("read %s: %v", doc, err)
		}
		s := string(b)
		unfenced, _ := stripFencedCodePreserveLines19568(s)

		audit := validateSourceCitations19568(root, doc, s)
		t.Logf("#19568: %s: verified %d Go symbols, %d .conf leaves, %d line-range citations",
			doc, audit.GoSymbolsChecked, audit.ConfLeavesChecked, audit.LineCitationsChecked)
		for _, e := range audit.Errors {
			t.Error(e)
		}
		if audit.GoSymbolsChecked == 0 {
			t.Errorf("#19568: %s resolved 0 Go symbol citations — the sweep has rotted and this gate is vacuous", doc)
		}
		if audit.ConfLeavesChecked == 0 {
			t.Errorf("#19568: %s resolved 0 .conf leaf citations — config citation coverage has rotted", doc)
		}
		totalGoSyms += audit.GoSymbolsChecked
		totalConfLeaves += audit.ConfLeavesChecked

		for _, stale := range staleCitations {
			if strings.Contains(s, stale) {
				t.Errorf("#19568: %s still contains stale citation %q", doc, stale)
			}
		}
		for _, sym := range requiredSymbols {
			if !strings.Contains(unfenced, sym) {
				t.Errorf("#19568: %s lost required unfenced symbol citation %q — HA-timing evidence must name the symbol outside fenced blocks", doc, sym)
			}
		}
	}
	if totalGoSyms < 30 || totalConfLeaves < 4 {
		t.Fatalf("#19568: unexpectedly low citation coverage (go=%d, conf=%d) — parser may have rotted", totalGoSyms, totalConfLeaves)
	}
}

func locateGoDeclLines19568(t *testing.T, cache *citationCheckCache19568, rel, name string) (int, int) {
	t.Helper()
	p, err := cache.parseGo(rel)
	if err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	for _, decl := range p.file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name.Name == name {
				return p.fset.Position(d.Pos()).Line, p.fset.Position(d.End()).Line
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, id := range vs.Names {
						if id.Name == name {
							return p.fset.Position(vs.Pos()).Line, p.fset.Position(vs.End()).Line
						}
					}
				}
			}
		}
	}
	t.Fatalf("could not locate %s in %s", name, rel)
	return 0, 0
}

func assertSingleErrorContains19568(t *testing.T, res citationAuditResult19568, wantSubstrs ...string) {
	t.Helper()
	if len(res.Errors) != 1 {
		t.Fatalf("expected exactly 1 error, got %d:\n%s", len(res.Errors), strings.Join(res.Errors, "\n"))
	}
	for _, want := range wantSubstrs {
		if !strings.Contains(res.Errors[0], want) {
			t.Errorf("expected diagnostic containing %q, got:\n%s", want, res.Errors[0])
		}
	}
}

// TestSourceLineCitationAnchors19568 pins every failure mode of #19568 so a
// future refactor cannot silently weaken the gate back to `end <= EOF`.
func TestSourceLineCitationAnchors19568(t *testing.T) {
	root := sourceRepoRoot(t)
	cache := newCitationCheckCache19568(root)

	handleBackupStart, handleBackupEnd := locateGoDeclLines19568(t, cache, "pkg/vrrp/instance_rx.go", "handleBackupRx")
	monConstStart, monConstEnd := locateGoDeclLines19568(t, cache, "pkg/cluster/monitor.go", "DefaultMonitorFailThreshold")
	monCycleStart, monCycleEnd := locateGoDeclLines19568(t, cache, "pkg/cluster/monitor.go", "ipCycleTimeout")

	// Locate real call line of d.vrrpMgr.SetSyncHold in pkg/daemon/daemon_run_bringup.go.
	bringupParsed, err := cache.parseGo("pkg/daemon/daemon_run_bringup.go")
	if err != nil {
		t.Fatalf("parse pkg/daemon/daemon_run_bringup.go: %v", err)
	}
	var setSyncHoldCallLine int
	ast.Inspect(bringupParsed.file, func(n ast.Node) bool {
		if setSyncHoldCallLine != 0 || n == nil {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SetSyncHold" {
				setSyncHoldCallLine = bringupParsed.fset.Position(sel.Sel.Pos()).Line
				return false
			}
		}
		return true
	})
	if setSyncHoldCallLine == 0 {
		t.Fatal("could not locate SetSyncHold call in pkg/daemon/daemon_run_bringup.go")
	}

	// Locate real current lines of heartbeat-interval / heartbeat-threshold in
	// docs/ha-cluster-userspace.conf (comment-stripped).
	confLines, err := cache.strippedFileLines("docs/ha-cluster-userspace.conf")
	if err != nil {
		t.Fatalf("read docs/ha-cluster-userspace.conf: %v", err)
	}
	var hbIntLine, hbThreshLine int
	for i, line := range confLines {
		if strings.Contains(line, "heartbeat-interval") {
			hbIntLine = i + 1
		}
		if strings.Contains(line, "heartbeat-threshold") {
			hbThreshLine = i + 1
		}
	}
	if hbIntLine == 0 || hbThreshLine == 0 {
		t.Fatal("could not locate heartbeat-interval/heartbeat-threshold in docs/ha-cluster-userspace.conf")
	}
	hbLo, hbHi := min(hbIntLine, hbThreshLine), max(hbIntLine, hbThreshLine)

	t.Run("positive_anchored_go_range_passes", func(t *testing.T) {
		doc := fmt.Sprintf("- Backup RX (`vrrpInstance.handleBackupRx` in `pkg/vrrp/instance_rx.go:%d-%d`).\n", handleBackupStart, handleBackupEnd)
		res := validateSourceCitations19568(root, "fixture.md", doc)
		if len(res.Errors) != 0 || res.LineCitationsChecked != 1 {
			t.Fatalf("expected 0 errors and LineCitationsChecked=1, got checked=%d errors=%v", res.LineCitationsChecked, res.Errors)
		}
	})

	t.Run("negative_drifted_go_range_inside_eof_fails", func(t *testing.T) {
		doc := "- Backup RX (`handleBackupRx` in `pkg/vrrp/instance_rx.go:151-173`).\n"
		res := validateSourceCitations19568(root, "fixture.md", doc)
		if res.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", res.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, res, "pkg/vrrp/instance_rx.go:151-173", "handleBackupRx", "admitAndRecord")
	})

	t.Run("negative_drifted_manager_set_sync_hold_hits_stop_fails", func(t *testing.T) {
		doc := "- Sync hold (`Manager.SetSyncHold` in `pkg/vrrp/manager.go:355-379`).\n"
		res := validateSourceCitations19568(root, "fixture.md", doc)
		if res.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", res.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, res, "pkg/vrrp/manager.go:355-379", "Manager.SetSyncHold", "Manager.Stop")
	})

	t.Run("negative_sentence_anchored_drifted_go_range_fails", func(t *testing.T) {
		doc := "- `resignForShutdown` sends three priority-0 adverts (`pkg/vrrp/instance.go:770-807`).\n"
		res := validateSourceCitations19568(root, "fixture.md", doc)
		if res.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", res.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, res, "pkg/vrrp/instance.go:770-807", "resignForShutdown", "armMasterDownSafetyTimer")
	})

	t.Run("negative_incidental_ident_bypass_fails", func(t *testing.T) {
		cases := []struct {
			name string
			doc  string
			want []string
		}{
			{
				name: "go_handleBackupRx_with_incidental_Priority",
				doc:  "- `handleBackupRx` checks `Priority` and arms 1ms timer (`pkg/vrrp/instance_rx.go:151-173`).\n",
				want: []string{"pkg/vrrp/instance_rx.go:151-173", "handleBackupRx", "admitAndRecord"},
			},
			{
				name: "go_resignForShutdown_with_incidental_cfg",
				doc:  "- `resignForShutdown` reads `cfg` on shutdown (`pkg/vrrp/instance.go:770-807`).\n",
				want: []string{"pkg/vrrp/instance.go:770-807", "resignForShutdown", "armMasterDownSafetyTimer"},
			},
			{
				name: "conf_heartbeat_with_incidental_node0",
				doc:  "- On `node0`, `heartbeat-interval` is 200ms (`docs/ha-cluster-userspace.conf:1-10`).\n",
				want: []string{"docs/ha-cluster-userspace.conf:1-10", "heartbeat-interval", "does not appear as non-comment content"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := validateSourceCitations19568(root, "fixture.md", tc.doc)
				if res.LineCitationsChecked != 1 {
					t.Fatalf("expected LineCitationsChecked=1, got %d", res.LineCitationsChecked)
				}
				assertSingleErrorContains19568(t, res, tc.want...)
			})
		}
	})

	t.Run("qualifier_strictness_no_wildcard_and_real_field_resolution", func(t *testing.T) {
		// WrongType.Reset must NOT wildcard to masterDownTimer.Reset(...) in instance.go:770-807.
		res1 := validateSourceCitations19568(root, "fixture.md",
			"- Timer (`WrongType.Reset` in `pkg/vrrp/instance.go:770-807`).\n")
		if res1.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", res1.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, res1, "WrongType.Reset", "pkg/vrrp/instance.go:770-807")

		// cluster.Stop must NOT match receiver method func (m *Manager) Stop() in pkg/cluster/manager.go.
		res2 := validateSourceCitations19568(root, "fixture.md",
			"- Stop (`cluster.Stop` in `pkg/cluster/manager.go`).\n")
		if res2.GoSymbolsChecked != 1 {
			t.Fatalf("expected GoSymbolsChecked=1, got %d", res2.GoSymbolsChecked)
		}
		assertSingleErrorContains19568(t, res2, "cluster.Stop", "pkg/cluster/manager.go", "no matching declaration/call")

		// Positive control: Manager.SetSyncHold resolves d.vrrpMgr (*vrrp.Manager) in daemon_run_bringup.go.
		res3 := validateSourceCitations19568(root, "fixture.md",
			fmt.Sprintf("- Sync hold (`Manager.SetSyncHold` in `pkg/daemon/daemon_run_bringup.go:%d`).\n", setSyncHoldCallLine))
		if len(res3.Errors) != 0 || res3.LineCitationsChecked != 1 {
			t.Fatalf("expected real receiver-field call Manager.SetSyncHold to PASS, got checked=%d errors=%v", res3.LineCitationsChecked, res3.Errors)
		}
	})

	t.Run("negative_multirange_partial_drift_fails", func(t *testing.T) {
		// Sub-range 1 matches handleBackupRx, sub-range 2 drifted to admitAndRecord (151-173).
		goDoc := fmt.Sprintf("- Backup RX (`handleBackupRx` in `pkg/vrrp/instance_rx.go:%d-%d,151-173`).\n", handleBackupStart, handleBackupEnd)
		resGo := validateSourceCitations19568(root, "fixture.md", goDoc)
		if resGo.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", resGo.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resGo, "sub-range pkg/vrrp/instance_rx.go:151-173", "admitAndRecord")

		// Sub-range 1 matches heartbeat-interval, sub-range 2 drifted to comments (71-72).
		confDoc := fmt.Sprintf("- Heartbeat (`heartbeat-interval` in `docs/ha-cluster-userspace.conf:%d,71-72`).\n", hbIntLine)
		resConf := validateSourceCitations19568(root, "fixture.md", confDoc)
		if resConf.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", resConf.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resConf, "sub-range docs/ha-cluster-userspace.conf:71-72", "heartbeat-interval")
	})

	t.Run("negative_go_comment_only_range_fails", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.MkdirAll(filepath.Join(tmp, "pkg", "demo"), 0o755); err != nil {
			t.Fatal(err)
		}
		src := "package demo\n\n// handleBackupRx comment only\n// still a comment\nfunc handleBackupRx() {}\n"
		if err := os.WriteFile(filepath.Join(tmp, "pkg", "demo", "rx.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		bad := validateSourceCitations19568(tmp, "fixture.md", "- (`handleBackupRx` in `pkg/demo/rx.go:3-4`).\n")
		if bad.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", bad.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, bad, "pkg/demo/rx.go:3-4", "handleBackupRx", "does not overlap/appear in that range")

		good := validateSourceCitations19568(tmp, "fixture.md", "- (`handleBackupRx` in `pkg/demo/rx.go:5`).\n")
		if len(good.Errors) != 0 || good.LineCitationsChecked != 1 {
			t.Fatalf("expected real func line to PASS, got checked=%d errors=%v", good.LineCitationsChecked, good.Errors)
		}
	})

	t.Run("negative_bare_unbackticked_and_embedded_line_ranges_fail", func(t *testing.T) {
		cases := []struct {
			name string
			doc  string
			want []string
		}{
			{
				name: "bare_backticked",
				doc:  "- Planned failover uses peer transfer (`pkg/cluster/failover.go:447-450`).\n",
				want: []string{"bare unanchored", "pkg/cluster/failover.go:447-450"},
			},
			{
				name: "unbackticked_parens",
				doc:  "- Peer transfer (pkg/cluster/failover.go:447-450).\n",
				want: []string{"unbackticked bare line-range", "pkg/cluster/failover.go:447-450"},
			},
			{
				name: "unbackticked_bold_wrapped",
				doc:  "- See **pkg/vrrp/instance_rx.go:151-173** for backup RX.\n",
				want: []string{"unbackticked bare line-range", "pkg/vrrp/instance_rx.go:151-173"},
			},
			{
				name: "embedded_inside_backtick_span",
				doc:  "- Backup (`see pkg/vrrp/instance_rx.go:151-173 for details`).\n",
				want: []string{"bare unanchored", "pkg/vrrp/instance_rx.go:151-173"},
			},
			{
				name: "dot_slash_prefixed_backtick_span",
				doc:  "- Backup (`handleBackupRx` in `./pkg/vrrp/instance_rx.go:151-173`).\n",
				want: []string{"pkg/vrrp/instance_rx.go:151-173", "handleBackupRx", "admitAndRecord"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := validateSourceCitations19568(root, "fixture.md", tc.doc)
				if res.LineCitationsChecked != 1 {
					t.Fatalf("expected LineCitationsChecked=1, got %d", res.LineCitationsChecked)
				}
				assertSingleErrorContains19568(t, res, tc.want...)
			})
		}
	})

	t.Run("positive_and_negative_conf_ranges", func(t *testing.T) {
		posDoc := fmt.Sprintf("- Lab defaults (`heartbeat-interval`/`heartbeat-threshold` in `docs/ha-cluster-userspace.conf:%d-%d`).\n", hbLo, hbHi)
		posRes := validateSourceCitations19568(root, "fixture.md", posDoc)
		if len(posRes.Errors) != 0 || posRes.LineCitationsChecked != 1 {
			t.Fatalf("expected valid anchored .conf range to PASS, got checked=%d errors=%v", posRes.LineCitationsChecked, posRes.Errors)
		}

		// Exact #19568 drifted sentence-anchored .conf range (:71-72 comments).
		negSent := "- Configured with `set chassis cluster heartbeat-interval <ms>` and `heartbeat-threshold <n>` (`docs/ha-cluster-userspace.conf:71-72`).\n"
		resSent := validateSourceCitations19568(root, "fixture.md", negSent)
		if resSent.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", resSent.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resSent, "docs/ha-cluster-userspace.conf:71-72", "does not appear as non-comment content", "heartbeat-interval", "heartbeat-threshold")

		// Shifted direct-clause .conf range (:71-72 comments).
		negDirect := "- Lab defaults (`heartbeat-interval`/`heartbeat-threshold` in `docs/ha-cluster-userspace.conf:71-72`).\n"
		resDirect := validateSourceCitations19568(root, "fixture.md", negDirect)
		if resDirect.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", resDirect.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resDirect, "docs/ha-cluster-userspace.conf:71-72", "does not appear as non-comment content", "heartbeat-interval", "heartbeat-threshold")
	})

	t.Run("negative_out_of_bounds_and_malformed_ranges_fail", func(t *testing.T) {
		cases := []struct {
			name string
			doc  string
			want string
		}{
			{"end_past_eof", "- Heartbeat (`DefaultHeartbeatInterval` in `pkg/cluster/heartbeat.go:1-999999`).\n", "has only"},
			{"start_gt_end", "- Instance (`resignForShutdown` in `pkg/vrrp/instance.go:200-100`).\n", "inverted range"},
			{"start_zero", "- Instance (`resignForShutdown` in `pkg/vrrp/instance.go:0-10`).\n", "1-based"},
			{"missing_file", "- Missing (`Foo` in `pkg/nonexistent/missing_19568.go:1-5`).\n", "cites missing file"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := validateSourceCitations19568(root, "fixture.md", tc.doc)
				if res.LineCitationsChecked != 1 {
					t.Fatalf("expected LineCitationsChecked=1, got %d", res.LineCitationsChecked)
				}
				assertSingleErrorContains19568(t, res, tc.want)
			})
		}
	})

	t.Run("multiline_wrapped_backtick_citations", func(t *testing.T) {
		bareWrapped := "- Monitor budget (`pkg/cluster/monitor.go:28-57,\n  242-276,383-398,585-600`).\n"
		resBare := validateSourceCitations19568(root, "fixture.md", bareWrapped)
		if resBare.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", resBare.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resBare, "bare unanchored", "pkg/cluster/monitor.go")

		driftedWrapped := "- Monitor budget (`Monitor.ipCycleTimeout` in `pkg/cluster/monitor.go:28-57,\n  242-276,383-398,585-600`).\n"
		resDrifted := validateSourceCitations19568(root, "fixture.md", driftedWrapped)
		if resDrifted.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", resDrifted.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resDrifted, "Monitor.ipCycleTimeout", "does not overlap/appear in that range")

		// Positive wrapped multi-line anchored citation where every sub-range matches.
		validWrapped := fmt.Sprintf("- Monitor budget (`DefaultMonitorFailThreshold` and `Monitor.ipCycleTimeout` in `pkg/cluster/monitor.go:%d-%d,\n  %d-%d`).\n",
			monConstStart, monConstEnd, monCycleStart, monCycleEnd)
		resValid := validateSourceCitations19568(root, "fixture.md", validWrapped)
		if len(resValid.Errors) != 0 || resValid.LineCitationsChecked != 1 {
			t.Fatalf("expected valid wrapped multi-line citation to PASS, got checked=%d errors=%v", resValid.LineCitationsChecked, resValid.Errors)
		}
	})

	t.Run("negative_symbol_citation_drift_fails", func(t *testing.T) {
		cases := []struct {
			name     string
			doc      string
			wantGo   int
			wantConf int
			want     []string
		}{
			{
				name:   "missing_go_symbol",
				doc:    "- Resign (`doesNotExistSymbol19568` in `pkg/vrrp/instance.go`).\n",
				wantGo: 1,
				want:   []string{"doesNotExistSymbol19568", "pkg/vrrp/instance.go", "no matching declaration/call"},
			},
			{
				name:   "wrong_receiver_type",
				doc:    "- Stop (`WrongReceiver.Stop` in `pkg/cluster/manager.go`).\n",
				wantGo: 1,
				want:   []string{"WrongReceiver.Stop", "pkg/cluster/manager.go", "no matching declaration/call"},
			},
			{
				name:     "missing_conf_leaf",
				doc:      "- Config (`nonexistent-heartbeat-leaf` in `docs/ha-cluster-userspace.conf`).\n",
				wantConf: 1,
				want:     []string{"nonexistent-heartbeat-leaf", "docs/ha-cluster-userspace.conf", "does not appear as non-comment content"},
			},
			{
				name:   "file_then_missing_symbol",
				doc:    "- Agent (`pkg/snmp/agent.go` `doesNotExistHandler19568`).\n",
				wantGo: 1,
				want:   []string{"doesNotExistHandler19568", "pkg/snmp/agent.go", "no matching declaration/call"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := validateSourceCitations19568(root, "fixture.md", tc.doc)
				if res.GoSymbolsChecked != tc.wantGo || res.ConfLeavesChecked != tc.wantConf {
					t.Fatalf("unexpected counts: go=%d (want %d), conf=%d (want %d)",
						res.GoSymbolsChecked, tc.wantGo, res.ConfLeavesChecked, tc.wantConf)
				}
				assertSingleErrorContains19568(t, res, tc.want...)
			})
		}
	})

	t.Run("comment_stripping_conf_and_rust_line_ranges", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.MkdirAll(filepath.Join(tmp, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(tmp, "userspace-dp", "src"), 0o755); err != nil {
			t.Fatal(err)
		}
		conf := strings.Join([]string{
			"# heartbeat-interval 200;",     // line 1: # comment
			"// heartbeat-interval 200;",    // line 2: // comment
			"/* heartbeat-interval 200; */", // line 3: inline /* */ comment
			"/*",                            // line 4: multi-line block open
			"  heartbeat-interval 200;",     // line 5: inside multi-line /* */
			"*/",                            // line 6: multi-line block close
			`key "x/*not-a-comment*/";`,     // line 7: quoted string
			"heartbeat-interval 200;",       // line 8: real leaf
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(tmp, "docs", "sample.conf"), []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		rs := strings.Join([]string{
			"// target_fn() commented out",   // line 1: // comment
			"/* target_fn() inline block */", // line 2: /* */ comment
			"/*",                             // line 3: multi-line block open
			"fn target_fn() {}",              // line 4: inside multi-line /* */
			"*/",                             // line 5: multi-line block close
			"fn target_fn<'a>() {}",          // line 6: real Rust fn with lifetime
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(tmp, "userspace-dp", "src", "sample.rs"), []byte(rs), 0o644); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			doc  string
			want []string
		}{
			{"conf_hash", "- (`heartbeat-interval` in `docs/sample.conf:1`).\n", []string{"docs/sample.conf:1", "heartbeat-interval", "does not appear as non-comment content"}},
			{"conf_slash_slash", "- (`heartbeat-interval` in `docs/sample.conf:2`).\n", []string{"docs/sample.conf:2", "heartbeat-interval", "does not appear as non-comment content"}},
			{"conf_inline_block", "- (`heartbeat-interval` in `docs/sample.conf:3`).\n", []string{"docs/sample.conf:3", "heartbeat-interval", "does not appear as non-comment content"}},
			{"conf_multiline_block", "- (`heartbeat-interval` in `docs/sample.conf:5`).\n", []string{"docs/sample.conf:5", "heartbeat-interval", "does not appear as non-comment content"}},
			{"rs_slash_slash", "- (`target_fn` in `userspace-dp/src/sample.rs:1`).\n", []string{"userspace-dp/src/sample.rs:1", "target_fn", "does not appear as non-comment content"}},
			{"rs_inline_block", "- (`target_fn` in `userspace-dp/src/sample.rs:2`).\n", []string{"userspace-dp/src/sample.rs:2", "target_fn", "does not appear as non-comment content"}},
			{"rs_multiline_block", "- (`target_fn` in `userspace-dp/src/sample.rs:4`).\n", []string{"userspace-dp/src/sample.rs:4", "target_fn", "does not appear as non-comment content"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res := validateSourceCitations19568(tmp, "fixture.md", tc.doc)
				if res.LineCitationsChecked != 1 {
					t.Fatalf("expected LineCitationsChecked=1, got %d", res.LineCitationsChecked)
				}
				assertSingleErrorContains19568(t, res, tc.want...)
			})
		}

		posConf := validateSourceCitations19568(tmp, "fixture.md", "- (`heartbeat-interval` in `docs/sample.conf:8`).\n")
		if len(posConf.Errors) != 0 || posConf.LineCitationsChecked != 1 {
			t.Fatalf("expected real .conf line 8 to PASS, got checked=%d errors=%v", posConf.LineCitationsChecked, posConf.Errors)
		}
		posRs := validateSourceCitations19568(tmp, "fixture.md", "- (`target_fn` in `userspace-dp/src/sample.rs:6`).\n")
		if len(posRs.Errors) != 0 || posRs.LineCitationsChecked != 1 {
			t.Fatalf("expected real .rs line 6 to PASS, got checked=%d errors=%v", posRs.LineCitationsChecked, posRs.Errors)
		}
	})

	t.Run("fences_unclosed_strikethrough_and_line_preservation", func(t *testing.T) {
		closedDoc := strings.Join([]string{
			"```markdown",
			"`pkg/cluster/heartbeat.go:999999`",
			"`doesNotExist` in `pkg/vrrp/instance.go`",
			"```",
		}, "\n") + "\n"
		resClosed := validateSourceCitations19568(root, "fixture.md", closedDoc)
		if len(resClosed.Errors) != 0 || resClosed.LineCitationsChecked != 0 || resClosed.GoSymbolsChecked != 0 {
			t.Fatalf("expected fenced citations to be ignored (0 checked, 0 errors), got %+v", resClosed)
		}

		// Line numbering after a closed fence must match the real doc line number (line 6).
		afterFence := closedDoc + "\n- (`pkg/cluster/failover.go:447-450`).\n"
		resAfter := validateSourceCitations19568(root, "fixture.md", afterFence)
		if resAfter.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1 after fence, got %d", resAfter.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resAfter, "fixture.md:6", "bare unanchored")

		// Unclosed fence must fail rather than swallowing the rest of the file.
		unclosedDoc := "Intro\n```markdown\n`pkg/cluster/heartbeat.go:999999`\n"
		resUnclosed := validateSourceCitations19568(root, "fixture.md", unclosedDoc)
		assertSingleErrorContains19568(t, resUnclosed, "fixture.md:2", "unclosed fenced code block")

		// Inline ~~~strikethrough~~~ must NOT open a fence.
		strikeDoc := "~~~deprecated~~~ note\n- (`pkg/cluster/failover.go:447-450`).\n"
		resStrike := validateSourceCitations19568(root, "fixture.md", strikeDoc)
		if resStrike.LineCitationsChecked != 1 {
			t.Fatalf("expected citation after ~~~strikethrough~~~ to be checked, got %d", resStrike.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resStrike, "fixture.md:2", "bare unanchored")
	})

	t.Run("clause_boundaries_parens_in_backticks_and_tables", func(t *testing.T) {
		// Parentheses inside `resignForShutdown()` must not break enclosing-paren lookup.
		docParen := "- Calls `resignForShutdown()` on stop (`pkg/vrrp/instance.go:770-807`).\n"
		resParen := validateSourceCitations19568(root, "fixture.md", docParen)
		if resParen.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", resParen.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resParen, "resignForShutdown()", "pkg/vrrp/instance.go:770-807", "armMasterDownSafetyTimer")

		// A bare citation in table cell 2 must NOT borrow a symbol from table cell 1 across `|`.
		docTable := fmt.Sprintf("| `handleBackupRx` | `pkg/vrrp/instance_rx.go:%d-%d` |\n", handleBackupStart, handleBackupEnd)
		resTable := validateSourceCitations19568(root, "fixture.md", docTable)
		if resTable.LineCitationsChecked != 1 {
			t.Fatalf("expected LineCitationsChecked=1, got %d", resTable.LineCitationsChecked)
		}
		assertSingleErrorContains19568(t, resTable, "bare unanchored")
	})
}
