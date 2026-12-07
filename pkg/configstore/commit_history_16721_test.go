package configstore

import (
	"strings"
	"testing"
)

// #16721: `show system commit history` numbered rows oldest-first from
// 0, so row label k was the reverse of `rollback k`; confirmations
// wrote no journal row; and no <rollback pending> marker existed.
//
// RED on revert: restoring the oldest-first loop-index rendering (or
// dropping ListCommitHistoryRows' slot assignment / the commit_confirm
// journal writes) makes the label, confirm-row, and pending assertions
// below fail.

// commitHost16721 stages and commits a host-name change with a
// description, the probe's per-generation marker.
func commitHost16721(t *testing.T, s *Store, host, desc string) {
	t.Helper()
	if err := s.SetFromInput("system host-name " + host); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescription(desc); err != nil {
		t.Fatal(err)
	}
}

// slotOf16721 returns the rendered rollback slot for the row whose
// Detail == desc, or -2 when absent.
func slotOf16721(rows []CommitHistoryRow, desc string) int {
	for _, r := range rows {
		if r.Entry.Detail == desc {
			return r.RollbackSlot
		}
	}
	return -2
}

func TestCommitHistoryRollbackSlotLabels16721(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	// Four generations: set-one..set-four (probe shape from the issue).
	commitHost16721(t, s, "one", "set-one")
	commitHost16721(t, s, "two", "set-two")
	commitHost16721(t, s, "three", "set-three")
	commitHost16721(t, s, "four", "set-four")

	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("rows = %d, want 4", len(rows))
	}
	// Labels name the config generation `rollback k` restores: the
	// live commit (set-four, tree "four") is 0 = active; rollback 1
	// restores "three", the tree set-three produced, so set-three is
	// labelled 1; rollback 2 restores "two" (set-two, label 2);
	// rollback 3 restores "one" (set-one, label 3).
	wantSlots := map[string]int{"set-one": 3, "set-two": 2, "set-three": 1, "set-four": 0}
	for desc, want := range wantSlots {
		if got := slotOf16721(rows, desc); got != want {
			t.Errorf("slot(%q) = %d, want %d", desc, got, want)
		}
	}

	// Acceptance: row label k names the commit that `rollback k`
	// restores. rollback k stages that commit's own promoted tree:
	// label 1 = set-three, so rollback 1 stages host "three".
	byLabel := map[int]string{0: "set-four", 1: "set-three", 2: "set-two", 3: "set-one"}
	treeOf := map[string]string{"set-one": "one", "set-two": "two", "set-three": "three", "set-four": "four"}
	for k := 1; k <= 3; k++ {
		if err := s.Rollback(k); err != nil {
			t.Fatalf("rollback %d: %v", k, err)
		}
		staged := s.ShowCandidate()
		labelled := byLabel[k]
		if want := "host-name " + treeOf[labelled]; !strings.Contains(staged, want) {
			t.Errorf("rollback %d staged %q; commit labelled %d is %q, want its tree %q restored", k, staged, k, labelled, want)
		}
		if err := s.Rollback(0); err != nil {
			t.Fatal(err)
		}
	}

	// Rendered form: most-recent-first, label 0 on the newest row.
	out := RenderCommitHistory(rows, false)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("rendered lines = %d, want 4: %q", len(lines), out)
	}
	if !strings.Contains(lines[0], "set-four") || !strings.HasPrefix(lines[0], "   0  ") {
		t.Errorf("first rendered row must be slot 0 / set-four, got %q", lines[0])
	}
	if !strings.Contains(lines[3], "set-one") || !strings.HasPrefix(lines[3], "   3  ") {
		t.Errorf("last rendered row must be slot 3 / set-one, got %q", lines[3])
	}
}

func TestCommitConfirmJournaledWithPrincipal16721(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "base", "base-commit")
	if err := s.SetFromInput("system host-name confirmed"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	defer s.CancelConfirmTimerForTesting()
	if !s.IsConfirmPending() {
		t.Fatal("premise: window must be pending")
	}

	// While pending, the renderer shows <rollback pending>; the
	// commit_confirmed row matches the active-tree hash and has label 0.
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if out := RenderCommitHistory(rows, s.IsConfirmPending()); !strings.Contains(out, "<rollback pending>") {
		t.Errorf("pending render missing <rollback pending>: %q", out)
	}

	const principal = "source=peer-uid;uid=1001;user=ops;class=super-user;session=abcd"
	if err := s.ConfirmCommitPrincipalAs("", principal); err != nil {
		t.Fatalf("ConfirmCommitPrincipalAs: %v", err)
	}
	if s.IsConfirmPending() {
		t.Fatal("confirm must clear the window")
	}

	rows, err = s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	var confirm *JournalEntry
	for _, r := range rows {
		if r.Entry.Action == "commit_confirm" {
			confirm = r.Entry
			if r.RollbackSlot != -1 {
				t.Errorf("commit_confirm row got rollback slot %d, want none (-1)", r.RollbackSlot)
			}
		}
	}
	if confirm == nil {
		t.Fatalf("no commit_confirm journal row in %+v", rows)
	}
	if confirm.Principal != principal {
		t.Errorf("commit_confirm principal = %q, want %q", confirm.Principal, principal)
	}
	if confirm.ConfigHash == "" {
		t.Error("commit_confirm row must carry the active config hash")
	}
	// After confirmation the pending marker is gone.
	if out := RenderCommitHistory(rows, s.IsConfirmPending()); strings.Contains(out, "<rollback pending>") {
		t.Errorf("confirmed render still shows <rollback pending>: %q", out)
	}
	// commit_confirm appears in ListCommitHistory too.
	entries, err := s.ListCommitHistory(50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "commit_confirm" {
			found = true
		}
	}
	if !found {
		t.Error("ListCommitHistory must include commit_confirm rows")
	}
}

// Plain commit and demotion are confirmation paths too (#16721: "every
// confirmation path").
func TestCommitConfirmJournaledOnPlainCommitAndDemotion16721(t *testing.T) {
	confirmPrincipals := func(t *testing.T, s *Store) []string {
		t.Helper()
		rows, err := s.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatal(err)
		}
		var ps []string
		for _, r := range rows {
			if r.Entry.Action == "commit_confirm" {
				ps = append(ps, r.Entry.Principal)
			}
		}
		return ps
	}

	// Plain commit during a pending window.
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "base", "base")
	if err := s.SetFromInput("system host-name conf"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	defer s.CancelConfirmTimerForTesting()
	if err := s.SetFromInput("system host-name next"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescriptionAs("user:plain", "next"); err != nil {
		t.Fatal(err)
	}
	if ps := confirmPrincipals(t, s); len(ps) != 1 || ps[0] != "user:plain" {
		t.Errorf("plain-commit confirm principals = %v, want [user:plain]", ps)
	}

	// Demotion.
	s2 := newTestStore(t)
	if err := s2.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s2, "base", "base")
	if err := s2.SetFromInput("system host-name conf"); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	defer s2.CancelConfirmTimerForTesting()
	if !s2.ConfirmPendingOnDemotion() {
		t.Fatal("demotion must confirm the window")
	}
	if ps := confirmPrincipals(t, s2); len(ps) != 1 || ps[0] != "system:rg-demotion" {
		t.Errorf("demotion confirm principals = %v, want [system:rg-demotion]", ps)
	}

	// No pending window: no spurious confirm row.
	s3 := newTestStore(t)
	if err := s3.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s3, "only", "only")
	if ps := confirmPrincipals(t, s3); len(ps) != 0 {
		t.Errorf("no-window confirm principals = %v, want none", ps)
	}
}

// Interleaved non-slot rows (auto_rollback) must not shift slot labels.
func TestCommitHistorySlotSkipsAutoRollback16721(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "one", "set-one")
	if err := s.SetFromInput("system host-name two"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	gen := s.ConfirmGenForTesting()
	s.performAutoRollback(gen) // journals auto_rollback, reverts to "one"
	if got := s.ActiveConfig().System.HostName; got != "one" {
		t.Fatalf("premise: auto-rollback must revert to one, got %q", got)
	}
	commitHost16721(t, s, "three", "set-three")

	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	// Labels name the restored generation: set-three is live (0).
	// #19480: auto-rollback pushed the timed-out "two" tree onto the
	// rollback ladder (slot 1 at timeout, now shifted to slot 2 by
	// set-three). rollback 1 restores "one" (set-one, label 1), and
	// rollback 2 restores "two" (the timed-out commit_confirmed, label 2).
	// auto_rollback itself never gets a slot label.
	if got := slotOf16721(rows, "set-three"); got != 0 {
		t.Errorf("slot(set-three) = %d, want 0", got)
	}
	if got := slotOf16721(rows, "set-one"); got != 1 {
		t.Errorf("slot(set-one) = %d, want 1", got)
	}
	foundConfirmed := false
	for _, r := range rows {
		if r.Entry.Action == "auto_rollback" && r.RollbackSlot != -1 {
			t.Errorf("auto_rollback row got slot %d, want -1", r.RollbackSlot)
		}
		if r.Entry.Action == "commit_confirmed" {
			foundConfirmed = true
			if r.RollbackSlot != 2 {
				t.Errorf("timed-out commit_confirmed row got label %d, want 2", r.RollbackSlot)
			}
		}
	}
	if !foundConfirmed {
		t.Fatal("missing timed-out commit_confirmed row")
	}
	assertLabels17748(t, s)
	if err := s.Rollback(2); err != nil {
		t.Fatalf("rollback 2: %v", err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name two") {
		t.Errorf("rollback 2 staged %q, want timed-out host two", staged)
	}
	if err := s.Rollback(0); err != nil {
		t.Fatal(err)
	}
	out := RenderCommitHistory(rows, false)
	// auto_rollback row renders with a blank label.
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if strings.Contains(line, "auto_rollback") && !strings.HasPrefix(line, "     ") {
			t.Errorf("auto_rollback row must have blank label, got %q", line)
		}
	}
}

// assertLabels17748 verifies that each emitted label resolves to the
// config tree recorded by that commit row and that Rollback(label) stages
// the same tree. Unlabelled rows are allowed when their generation was
// synced or has rotated out of the journal/ladder intersection.
func assertLabels17748(t *testing.T, s *Store) {
	t.Helper()
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for _, row := range rows {
		k := row.RollbackSlot
		if k < 0 {
			continue
		}
		if row.Entry.ConfigHash == "" {
			t.Errorf("labelled row %q has empty ConfigHash", row.Entry.Detail)
			continue
		}
		if seen[k] {
			t.Errorf("duplicate rollback label %d", k)
		}
		seen[k] = true
		var gotHash string
		if k == 0 {
			gotHash = journalConfigHash(s.ActiveTree())
		} else {
			if err := s.Rollback(k); err != nil {
				t.Errorf("label %d is dangling: Rollback(%d): %v", k, k, err)
				continue
			}
			gotHash = journalConfigHash(s.candidate)
			if err := s.Rollback(0); err != nil {
				t.Fatal(err)
			}
		}
		if gotHash != row.Entry.ConfigHash {
			t.Errorf("label %d names %q hash %s, but rollback %d restores hash %s",
				k, row.Entry.Detail, row.Entry.ConfigHash, k, gotHash)
		}
	}
}

// #17748 / #19480: the timeout reverts active from confirmed C ("three") to B
// ("two") and pushes C onto the rollback ladder, leaving [C, B, A, empty].
// B is the live commit (label 0), the timed-out commit_confirmed C maps to
// rollback 1, rollback 2 holds pre-confirm B, and A belongs to retained slot 3.
func TestCommitHistoryLabelsAutoRollbackDeepLadder17748(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "one", "set-one")
	commitHost16721(t, s, "two", "set-two")
	if err := s.SetFromInput("system host-name three"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	gen := s.ConfirmGenForTesting()
	s.performAutoRollback(gen)
	if got := s.ActiveConfig().System.HostName; got != "two" {
		t.Fatalf("premise: active must revert to two, got %q", got)
	}
	if got := len(s.ListHistory()); got != 4 {
		t.Fatalf("premise: ladder depth = %d, want 4", got)
	}
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-two"); got != 0 {
		t.Errorf("#17748/#19480: slot(set-two) = %d, want 0 (active)", got)
	}
	if got := slotOf16721(rows, "set-one"); got != 3 {
		t.Errorf("#17748/#19480: slot(set-one) = %d, want 3", got)
	}
	foundConfirmed := false
	for _, r := range rows {
		if r.Entry.Action == "commit_confirmed" {
			foundConfirmed = true
			if r.RollbackSlot != 1 {
				t.Errorf("#19480: timed-out commit_confirmed slot = %d, want 1", r.RollbackSlot)
			}
		}
		if r.Entry.Action == "auto_rollback" && r.RollbackSlot != -1 {
			t.Errorf("auto_rollback slot = %d, want -1", r.RollbackSlot)
		}
	}
	if !foundConfirmed {
		t.Fatal("missing timed-out commit_confirmed row")
	}
	assertLabels17748(t, s)
	if err := s.Rollback(1); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name three") {
		t.Errorf("rollback 1 staged %q, want timed-out host three", staged)
	}
	if err := s.Rollback(2); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name two") {
		t.Errorf("rollback 2 staged %q, want pre-confirm host two", staged)
	}
	if err := s.Rollback(3); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name one") {
		t.Errorf("rollback 3 staged %q, want host one", staged)
	}
}

// #17748 RED-2: SyncApply pushes the prior active tree without a commit
// row. The remaining commit rows must retain their real ladder slots,
// not shift to 0/1 because the config_sync journal action is filtered.
func TestCommitHistoryLabelsSyncPush17748(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "one", "set-one")
	commitHost16721(t, s, "two", "set-two")
	if _, err := s.SyncApply("system {\n    host-name synced;\n}\n", nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	if got := len(s.ListHistory()); got != 3 {
		t.Fatalf("premise: ladder depth = %d, want 3", got)
	}
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-two"); got != 1 {
		t.Errorf("#17748: slot(set-two) = %d, want 1 (sync tree is live)", got)
	}
	if got := slotOf16721(rows, "set-one"); got != 2 {
		t.Errorf("#17748: slot(set-one) = %d, want 2", got)
	}
	assertLabels17748(t, s)
	if err := s.Rollback(1); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name two") {
		t.Errorf("rollback 1 staged %q, want host two (set-two is label 1)", staged)
	}
	if err := s.Rollback(0); err != nil {
		t.Fatal(err)
	}
	if err := s.Rollback(2); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name one") {
		t.Errorf("rollback 2 staged %q, want host one (set-one is label 2)", staged)
	}
	if err := s.Rollback(0); err != nil {
		t.Fatal(err)
	}
	// Control: applying the identical sync again must not push another slot.
	if _, err := s.SyncApply("system {\n    host-name synced;\n}\n", nil); err != nil {
		t.Fatalf("SyncApply control: %v", err)
	}
	if got := len(s.ListHistory()); got != 3 {
		t.Fatalf("control: ladder depth = %d, want 3 (equivalent sync pushes none)", got)
	}
	assertLabels17748(t, s)
}

// #17748 RED: after A, B, then a real SyncApply back to A's content,
// active A was produced by sync, not by the older commit row. That row
// belongs to retained slot 2; only the post-sync B row labels slot 1.
func TestCommitHistoryLabelsSyncRestoresOldHash17748(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "one", "set-one")
	commitHost16721(t, s, "two", "set-two")
	if _, err := s.SyncApply("system {\n    host-name one;\n}\n", nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	if got := s.ActiveConfig().System.HostName; got != "one" {
		t.Fatalf("premise: synced active host = %q, want one", got)
	}
	if got := len(s.ListHistory()); got != 3 {
		t.Fatalf("premise: changed sync ladder depth = %d, want 3", got)
	}
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-one"); got != 2 {
		t.Errorf("#17748: pre-sync set-one row = %d, want retained slot 2 (not active 0)", got)
	}
	if got := slotOf16721(rows, "set-two"); got != 1 {
		t.Errorf("#17748: set-two row = %d, want retained slot 1", got)
	}
	assertLabels17748(t, s)
	if err := s.Rollback(1); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name two") {
		t.Errorf("rollback 1 staged %q, want host two", staged)
	}
	if err := s.Rollback(0); err != nil {
		t.Fatal(err)
	}
	if err := s.Rollback(2); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name one") {
		t.Errorf("rollback 2 staged %q, want host one", staged)
	}
}

// A same-content SyncApply is a control: it does not create a new rollback
// generation and must not prevent the matching commit row from labeling 0.
func TestCommitHistoryLabelsEquivalentSync17748(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "one", "set-one")
	depth := len(s.ListHistory())
	if _, err := s.SyncApply("system {\n    host-name one;\n}\n", nil); err != nil {
		t.Fatalf("SyncApply control: %v", err)
	}
	if got := len(s.ListHistory()); got != depth {
		t.Fatalf("control: ladder depth = %d, want %d (equivalent sync pushes none)", got, depth)
	}
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-one"); got != 0 {
		t.Errorf("control: set-one label = %d, want 0", got)
	}
	assertLabels17748(t, s)
}

// #17748 / #19486 bounded-window control: the sync-pushed generation between B
// and D is absent from commit rows, and with limit=2 A is outside the bounded
// commit window. B must keep its actual retained slot 2 rather than being
// relabelled 1; with limit=3 the post-filter scan recovers all 3 commit rows
// despite the interleaved config_sync.
func TestCommitHistoryLabelsBoundedWindow17748(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "one", "set-one")
	commitHost16721(t, s, "two", "set-two")
	if _, err := s.SyncApply("system {\n    host-name synced;\n}\n", nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	commitHost16721(t, s, "four", "set-four")
	rows, err := s.ListCommitHistoryRows(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("bounded window rows(2) = %d, want 2", len(rows))
	}
	if got := slotOf16721(rows, "set-four"); got != 0 {
		t.Errorf("#17748: slot(set-four) = %d, want 0", got)
	}
	if got := slotOf16721(rows, "set-two"); got != 2 {
		t.Errorf("#17748: slot(set-two) = %d, want 2", got)
	}
	allThree, err := s.ListCommitHistoryRows(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(allThree) != 3 {
		t.Fatalf("#19486: post-filter rows(3) = %d, want 3 (config_sync must not consume a commit slot)", len(allThree))
	}
	if got := slotOf16721(allThree, "set-one"); got != 3 {
		t.Errorf("#17748: slot(set-one) = %d, want 3", got)
	}
	assertLabels17748(t, s)
	if err := s.Rollback(2); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name two") {
		t.Errorf("rollback 2 staged %q, want host two (set-two is label 2)", staged)
	}
}

// Repeated config hashes still map one-to-one in generation order: the
// newest matching commit is live and the older one is the retained slot 2.
func TestCommitHistoryLabelsDuplicateTrees17748(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "one", "set-one-first")
	commitHost16721(t, s, "two", "set-two")
	commitHost16721(t, s, "one", "set-one-again")
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-one-again"); got != 0 {
		t.Errorf("#17748: newest duplicate hash label = %d, want 0", got)
	}
	if got := slotOf16721(rows, "set-two"); got != 1 {
		t.Errorf("#17748: middle hash label = %d, want 1", got)
	}
	if got := slotOf16721(rows, "set-one-first"); got != 2 {
		t.Errorf("#17748: older duplicate hash label = %d, want 2", got)
	}
	assertLabels17748(t, s)
}

// #17748 / #19480: when a timed-out commit_confirmed shares a hash with an
// earlier commit (set-one), both generations are retained in the ladder:
// active=two (slot 0 = set-two), slot 1 = timed-out commit_confirmed ("one"),
// slot 2 = pre-confirm "two", slot 3 = surviving set-one ("one"). Neither
// row steals the other's slot.
func TestCommitHistoryAutoRollbackSuppressesDuplicateHash17748(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost16721(t, s, "one", "set-one")
	commitHost16721(t, s, "two", "set-two")
	if err := s.SetFromInput("system host-name one"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	s.performAutoRollback(s.ConfirmGenForTesting())
	if got := s.ActiveConfig().System.HostName; got != "two" {
		t.Fatalf("premise: timeout must restore set-two, got %q", got)
	}
	if got := len(s.ListHistory()); got != 4 {
		t.Fatalf("premise: ladder depth = %d, want 4", got)
	}

	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-one"); got != 3 {
		t.Errorf("#17748/#19480: surviving set-one row = %d, want slot 3", got)
	}
	if got := slotOf16721(rows, "set-two"); got != 0 {
		t.Errorf("#17748/#19480: live set-two row = %d, want slot 0", got)
	}
	foundConfirmed := false
	for _, row := range rows {
		if row.Entry.Action == "commit_confirmed" {
			foundConfirmed = true
			if row.RollbackSlot != 1 {
				t.Errorf("#19480: timed-out commit_confirmed row got slot %d, want 1", row.RollbackSlot)
			}
		}
		if row.Entry.Action == "auto_rollback" && row.RollbackSlot != -1 {
			t.Errorf("auto_rollback row got slot %d, want -1", row.RollbackSlot)
		}
	}
	if !foundConfirmed {
		t.Fatal("missing timed-out commit_confirmed row")
	}
	assertLabels17748(t, s)

	if err := s.Rollback(1); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name one") {
		t.Errorf("rollback 1 staged %q, want timed-out host one", staged)
	}
	if err := s.Rollback(2); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name two") {
		t.Errorf("rollback 2 staged %q, want pre-confirm host two", staged)
	}
	if err := s.Rollback(3); err != nil {
		t.Fatal(err)
	}
	if staged := s.ShowCandidate(); !strings.Contains(staged, "host-name one") {
		t.Errorf("rollback 3 staged %q, want surviving set-one host one", staged)
	}
}
