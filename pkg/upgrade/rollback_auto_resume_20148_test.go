package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #20148: `xpfd upgrade --rollback` (Runner.RollbackTo) resuming a preserved
// automatic forward-cut ROLLINGBACK journal (OperatorRollback=false) must
// honour AutoRollbackDBRestored (and legacy current==PreviousVersion adoption)
// instead of running the operator executeRollback path against
// RollbackDBRestored=false, which stopped the healthy already-rolled-back
// daemon and overwrote post-rollback commits with the stale cut snapshot.

func TestRollbackTo_PreservedAutoJournalBittedNoStopKeepsCommit20148(t *testing.T) {
	r, cfg, fs, commit, _ := seedPreservedAutoRollback16529(t, true)

	if err := r.RollbackTo("", RollbackOptions{}); err != nil {
		t.Fatalf("RollbackTo on preserved auto journal (bitted): %v", err)
	}
	assertNoStop16529(t, fs)

	live, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
	if err != nil {
		t.Fatalf("read live DB: %v", err)
	}
	if string(live) != commit {
		t.Fatalf("live DB overwritten by stale cut snapshot: got %q, want post-rollback commit %q", string(live), commit)
	}
	if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
		t.Errorf("journal not cleared after fast-path resume (err=%v)", serr)
	}
	if _, oerr := os.Stat(cfg.ConfigDBDir + ".old"); !os.IsNotExist(oerr) {
		t.Errorf("unexpected .old directory created by cross-flavour resume (err=%v)", oerr)
	}
}

func TestRollbackTo_PreservedAutoJournalLegacyNoStopKeepsCommit20148(t *testing.T) {
	r, cfg, fs, commit, _ := seedPreservedAutoRollback16529(t, false)

	if err := r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
		t.Fatalf("RollbackTo on preserved auto journal (legacy): %v", err)
	}
	assertNoStop16529(t, fs)

	live, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
	if err != nil {
		t.Fatalf("read live DB: %v", err)
	}
	if string(live) != commit {
		t.Fatalf("live DB overwritten on legacy auto journal resume: got %q, want %q", string(live), commit)
	}
	if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
		t.Errorf("journal not cleared after legacy fast-path resume (err=%v)", serr)
	}
}

func TestRollbackTo_PreservedAutoJournalUnhealthyRestartsWithoutReRestore20148(t *testing.T) {
	r, cfg, fs, commit, _ := seedPreservedAutoRollback16529(t, true)

	// First HelperHealthy probe (fast-path check) fails so full restart runs,
	// then post-StartUnit probe succeeds. DB must NOT be re-restored over commit.
	fs.healthFailVersions["1.0.0"] = true
	sys := &observeStartSys19394{fakeSystem: fs}
	sys.onStart = func(unit string) error {
		fs.healthFailVersions["1.0.0"] = false
		return fs.StartUnit(unit)
	}
	r.cfg.Sys = sys
	if err := r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
		t.Fatalf("RollbackTo restart on unhealthy auto journal: %v", err)
	}
	live, err := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
	if err != nil {
		t.Fatalf("read live DB: %v", err)
	}
	if string(live) != commit {
		t.Fatalf("live DB overwritten on unhealthy auto journal restart: got %q, want %q", string(live), commit)
	}
	if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
		t.Errorf("journal not cleared after healthy restart (err=%v)", serr)
	}
}

func TestRollbackTo_PreservedAutoJournalWrongTargetRefusesPreStop20148(t *testing.T) {
	r, cfg, fs, commit, _ := seedPreservedAutoRollback16529(t, true)

	err := r.RollbackTo("3.0.0", RollbackOptions{})
	if err == nil || !strings.Contains(err.Error(), "already targeting 1.0.0") {
		t.Fatalf("RollbackTo wrong target = %v, want mismatch refusal", err)
	}
	assertNoStop16529(t, fs)
	live, rerr := os.ReadFile(filepath.Join(cfg.ConfigDBDir, "active.json"))
	if rerr != nil || string(live) != commit {
		t.Fatalf("live DB mutated on refused wrong target: got %q (err=%v), want %q", string(live), rerr, commit)
	}
}
