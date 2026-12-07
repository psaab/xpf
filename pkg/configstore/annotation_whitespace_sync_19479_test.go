package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// #19479: irregular whitespace in annotate comments must not break Format()
// idempotence, trigger spurious rollback-history shifts on reverse HA sync,
// or raise false SyncDivergence alarms while an unshared mark is pending ACK.

func TestAnnotateWhitespaceTwoWaySyncNoShiftOrDivergence19479(t *testing.T) {
	cases := []struct {
		name    string
		comment string
		want    string
	}{
		{"double_spaces", "primary  fw   node", "primary fw node"},
		{"leading_trailing", "  padded note  ", "padded note"},
		{"whitespace_only", "   ", ""},
		{"unicode_nbsp", "edge\u00a0gw\u00a001", "edge gw 01"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			committer := newTestStore(t)
			peer := newTestStore(t)
			// Enable unshared-commit tracking on committer (cluster mode, ACK pending).
			committer.SetPeerReachableFn(func() bool { return true })

			if err := committer.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure: %v", err)
			}
			if err := committer.Set([]string{"system", "host-name", "fw1"}); err != nil {
				t.Fatalf("Set: %v", err)
			}
			if err := committer.Annotate([]string{"system"}, tc.comment); err != nil {
				t.Fatalf("Annotate(system): %v", err)
			}
			if err := committer.Annotate([]string{"system", "host-name"}, tc.comment); err != nil {
				t.Fatalf("Annotate(host-name): %v", err)
			}
			if _, err := committer.Commit(); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			committer.ExitConfigure()

			activeText := committer.ShowActive()
			if tc.want == "" {
				if strings.Contains(activeText, "/*") {
					t.Fatalf("whitespace-only annotation emitted comment in active text:\n%s", activeText)
				}
			} else if !strings.Contains(activeText, "/* "+tc.want+" */") {
				t.Fatalf("active text missing normalized annotation %q:\n%s", tc.want, activeText)
			}

			// Forward sync: committer -> peer.
			if _, err := peer.SyncApply(activeText, nil); err != nil {
				t.Fatalf("peer.SyncApply: %v", err)
			}
			peerText := peer.ShowActive()
			if peerText != activeText {
				t.Fatalf("peer active text diverged from committer:\npeer:\n%s\ncommitter:\n%s", peerText, activeText)
			}
			if !config.ConfigTreesEquivalentForSync(committer.ActiveTree(), peer.ActiveTree()) {
				t.Fatal("ConfigTreesEquivalentForSync(committer, peer) = false")
			}

			// Reverse sync: peer -> committer while committer's unshared mark is
			// still pending ACK (simulating failover before ACK). Must NOT push a
			// rollback history entry and must NOT trigger SyncDivergence.
			histBefore := len(committer.ListHistory())
			if _, err := committer.SyncApply(peerText, nil); err != nil {
				t.Fatalf("committer.SyncApply(reverse): %v", err)
			}
			if histAfter := len(committer.ListHistory()); histAfter != histBefore {
				t.Fatalf("reverse sync pushed spurious rollback history: before=%d after=%d", histBefore, histAfter)
			}
			if div, slot, hasDiv := committer.ConfigSyncDivergence(); hasDiv {
				t.Fatalf("reverse sync raised false SyncDivergence alarm (slot=%d): %+v", slot, div)
			}
			if alarm := committer.ConfigSyncDivergenceAlarm(); alarm != "" {
				t.Fatalf("reverse sync raised false alarm line: %q", alarm)
			}

			// Positive control: a genuinely different local unshared commit replaced
			// by an older peer config MUST still shift history and raise SyncDivergence.
			if err := committer.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure control: %v", err)
			}
			if err := committer.Set([]string{"system", "host-name", "fw-diverged"}); err != nil {
				t.Fatalf("Set control: %v", err)
			}
			if _, err := committer.Commit(); err != nil {
				t.Fatalf("Commit control: %v", err)
			}
			ctrlHistBefore := len(committer.ListHistory())
			if _, err := committer.SyncApply(peerText, nil); err != nil {
				t.Fatalf("SyncApply control: %v", err)
			}
			if len(committer.ListHistory()) != ctrlHistBefore+1 {
				t.Fatalf("positive control: genuine divergence did not push rollback history (before=%d after=%d)",
					ctrlHistBefore, len(committer.ListHistory()))
			}
			if _, _, hasDiv := committer.ConfigSyncDivergence(); !hasDiv {
				t.Fatal("positive control: genuine divergence did not raise SyncDivergence alarm")
			}
		})
	}
}

func TestAnnotateWhitespaceSyncApplyChassisPreserveNormalized19479(t *testing.T) {
	// RED-on-revert for config.NormalizeTreeAnnotations(tree) in Store.SyncApplyGated:
	// chassisPreserve injects irregular-whitespace and whitespace-only annotations
	// after NewParser already ran, so SyncApplyGated must normalize before
	// promoting, computing activeFormat, and persisting.
	peer := newTestStore(t)
	if _, err := peer.SyncApply("system {\n    host-name fw1;\n}\n", func(tree *config.ConfigTree) {
		tree.Children[0].Annotation = "  local  \u00a0  chassis  "
		tree.Children[0].Children[0].Annotation = "   "
	}); err != nil {
		t.Fatalf("peer.SyncApply(chassisPreserve): %v", err)
	}

	gotActive := peer.ActiveTree()
	if got := gotActive.Children[0].Annotation; got != "local chassis" {
		t.Fatalf("promoted container Annotation = %q, want %q", got, "local chassis")
	}
	if got := gotActive.Children[0].Children[0].Annotation; got != "" {
		t.Fatalf("promoted leaf whitespace-only Annotation = %q, want empty", got)
	}

	formatted := peer.ShowActive()
	reparsed, errs := config.NewParser(formatted).Parse()
	if len(errs) > 0 {
		t.Fatalf("reparse peer.ShowActive(): %v", errs)
	}
	if reparsed.Format() != formatted {
		t.Fatalf("Format()->Parse() not idempotent after chassisPreserve:\ngot:\n%s\nwant:\n%s",
			reparsed.Format(), formatted)
	}

	// Reverse SyncApply of peer's own canonical text must not push rollback history.
	histBefore := len(peer.ListHistory())
	if _, err := peer.SyncApply(formatted, nil); err != nil {
		t.Fatalf("reverse SyncApply: %v", err)
	}
	if len(peer.ListHistory()) != histBefore {
		t.Fatalf("reverse SyncApply shifted history: before=%d after=%d", histBefore, len(peer.ListHistory()))
	}
}

func TestAnnotateWhitespaceLegacyJSONLoadAndConfirmRecovery19479(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")

	// Build raw pre-#19479 active and prev trees with un-normalized annotations.
	rawActive, errs := config.NewParser("system {\n    host-name fw-new;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse active: %v", errs)
	}
	rawActive.Children[0].Annotation = "  double  space\u00a0sys  "
	rawActive.Children[0].Children[0].Annotation = "   "

	rawPrev, errs := config.NewParser("system {\n    host-name fw-prev;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse prev: %v", errs)
	}
	rawPrev.Children[0].Annotation = "prev  \u00a0  note"

	// Persist as a pre-#19479 build would: active.json + live confirm.json bound
	// to the RAW on-disk GuardedHash.
	s0 := newTestStoreAt(t, path)
	if err := s0.db.WriteActive(rawActive); err != nil {
		t.Fatalf("WriteActive: %v", err)
	}
	if err := s0.db.WriteConfirm(&confirmRecord{
		Deadline:    time.Now().Add(5 * time.Minute),
		ArmedAt:     time.Now().Add(-time.Second),
		PrevTree:    rawPrev,
		GuardedHash: guardedConfigHash(rawActive),
	}); err != nil {
		t.Fatalf("WriteConfirm: %v", err)
	}

	// Boot on the fixed build: Load must normalize active annotations AND keep
	// the live pending confirm record recognized via rawActiveHashOnDisk (#14168).
	loaded := newTestStoreAt(t, path)
	if err := loaded.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { loaded.CancelConfirmTimerForTesting() })
	if !loaded.IsConfirmPending() {
		t.Fatal("live confirm.json armed against pre-#19479 raw active hash was wrongly stale-dropped")
	}

	gotActive := loaded.ActiveTree()
	if gotActive.Children[0].Annotation != "double space sys" {
		t.Fatalf("loaded container Annotation = %q, want %q", gotActive.Children[0].Annotation, "double space sys")
	}
	if gotActive.Children[0].Children[0].Annotation != "" {
		t.Fatalf("loaded leaf whitespace-only Annotation = %q, want empty", gotActive.Children[0].Children[0].Annotation)
	}

	// Re-parse of loaded active Format() must be identical, and two-way SyncApply
	// must not shift rollback history.
	peer := newTestStore(t)
	if _, err := peer.SyncApply(loaded.ShowActive(), nil); err != nil {
		t.Fatalf("peer.SyncApply: %v", err)
	}
	histBefore := len(loaded.ListHistory())
	if _, err := loaded.SyncApply(peer.ShowActive(), nil); err != nil {
		t.Fatalf("loaded.SyncApply: %v", err)
	}
	if len(loaded.ListHistory()) != histBefore {
		t.Fatalf("reverse sync after legacy JSON load shifted history: before=%d after=%d",
			histBefore, len(loaded.ListHistory()))
	}

	// Isolate normalizePendingConfirmTree's changed=true return: when active.json
	// is ALREADY canonical (guardedNeedsRebind == false), a live confirm.json
	// carrying an unnormalized PrevTree must still be rebound on disk.
	pathPrevOnly := filepath.Join(t.TempDir(), "config-prev-only")
	cleanActive, errs := config.NewParser("system {\n    /* clean sys */\n    host-name fw-clean;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse cleanActive: %v", errs)
	}
	dirtyPrev, errs := config.NewParser("system {\n    host-name fw-prev;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse dirtyPrev: %v", errs)
	}
	dirtyPrev.Children[0].Annotation = "  dirty  \u00a0  prev  "
	sPrev0 := newTestStoreAt(t, pathPrevOnly)
	if err := sPrev0.db.WriteActive(cleanActive); err != nil {
		t.Fatalf("WriteActive clean: %v", err)
	}
	if err := sPrev0.db.WriteConfirm(&confirmRecord{
		Deadline:    time.Now().Add(5 * time.Minute),
		ArmedAt:     time.Now().Add(-time.Second),
		PrevTree:    dirtyPrev,
		GuardedHash: guardedConfigHash(cleanActive),
	}); err != nil {
		t.Fatalf("WriteConfirm dirtyPrev: %v", err)
	}
	prevLoaded := newTestStoreAt(t, pathPrevOnly)
	if err := prevLoaded.Load(); err != nil {
		t.Fatalf("Load prevOnly: %v", err)
	}
	t.Cleanup(func() { prevLoaded.CancelConfirmTimerForTesting() })
	if !prevLoaded.IsConfirmPending() {
		t.Fatal("prevOnly live confirm not pending")
	}
	persistedRec, err := prevLoaded.db.ReadConfirm()
	if err != nil || persistedRec == nil {
		t.Fatalf("ReadConfirm prevOnly: rec=%v err=%v", persistedRec, err)
	}
	if got := persistedRec.PrevTree.Children[0].Annotation; got != "dirty prev" {
		t.Fatalf("persisted confirm.json PrevTree Annotation = %q, want %q", got, "dirty prev")
	}

	// Confirm the expired recovery path normalizes PrevTree and avoids
	// overwriting GuardedHash on disk if writeActive(prevTree) fails degraded.
	pathExpiredDegraded := filepath.Join(t.TempDir(), "config-expired-degraded")
	rawHash := guardedConfigHash(rawActive)
	sExpDeg0 := newTestStoreAt(t, pathExpiredDegraded)
	if err := sExpDeg0.db.WriteActive(rawActive); err != nil {
		t.Fatalf("WriteActive expired degraded: %v", err)
	}
	if err := sExpDeg0.db.WriteConfirm(&confirmRecord{
		Deadline:    time.Now().Add(-time.Minute),
		ArmedAt:     time.Now().Add(-2 * time.Minute),
		PrevTree:    rawPrev,
		GuardedHash: rawHash,
	}); err != nil {
		t.Fatalf("WriteConfirm expired degraded: %v", err)
	}
	expDeg := newTestStoreAt(t, pathExpiredDegraded)
	expDeg.SetWriteActiveForTesting(func(*config.ConfigTree) error {
		return errors.New("simulated active write failure")
	})
	if err := expDeg.Load(); err != nil {
		t.Fatalf("Load expired degraded: %v", err)
	}
	t.Cleanup(func() { expDeg.Close() })
	if got := expDeg.ActiveTree().Children[0].Annotation; got != "prev note" {
		t.Fatalf("expired degraded rollback Annotation = %q, want %q", got, "prev note")
	}
	retainedRec, err := expDeg.db.ReadConfirm()
	if err != nil || retainedRec == nil {
		t.Fatalf("ReadConfirm after degraded expired rollback: rec=%v err=%v", retainedRec, err)
	}
	if retainedRec.GuardedHash != rawHash {
		t.Fatalf("expired confirm.json GuardedHash was overwritten before writeActive succeeded: got %q, want raw %q",
			retainedRec.GuardedHash, rawHash)
	}

	// Normal (non-degraded) expired recovery rolls back cleanly to normalized PrevTree.
	pathExpired := filepath.Join(t.TempDir(), "config-expired")
	sExp0 := newTestStoreAt(t, pathExpired)
	if err := sExp0.db.WriteActive(rawActive); err != nil {
		t.Fatalf("WriteActive expired: %v", err)
	}
	if err := sExp0.db.WriteConfirm(&confirmRecord{
		Deadline:    time.Now().Add(-time.Minute),
		ArmedAt:     time.Now().Add(-2 * time.Minute),
		PrevTree:    rawPrev,
		GuardedHash: guardedConfigHash(rawActive),
	}); err != nil {
		t.Fatalf("WriteConfirm expired: %v", err)
	}
	expired := newTestStoreAt(t, pathExpired)
	if err := expired.Load(); err != nil {
		t.Fatalf("Load expired: %v", err)
	}
	if expired.IsConfirmPending() {
		t.Fatal("expired confirm window remained pending")
	}
	if got := expired.ActiveTree().Children[0].Annotation; got != "prev note" {
		t.Fatalf("expired confirm rollback PrevTree Annotation = %q, want %q", got, "prev note")
	}

	// Live-rebound confirm.json followed by degraded timer PromoteRollback
	// (confirmResolvePendingPersist=true while active.json on disk still holds
	// rawActive): a subsequent CommitConfirmed must match the live-rebound
	// GuardedHash (H_norm) against normalizedDiskHash instead of rejecting.
	pathLiveDegraded := filepath.Join(t.TempDir(), "config-live-degraded")
	sLiveDeg0 := newTestStoreAt(t, pathLiveDegraded)
	if err := sLiveDeg0.db.WriteActive(rawActive); err != nil {
		t.Fatalf("WriteActive live degraded: %v", err)
	}
	if err := sLiveDeg0.db.WriteConfirm(&confirmRecord{
		Deadline:    time.Now().Add(5 * time.Minute),
		ArmedAt:     time.Now().Add(-time.Second),
		PrevTree:    rawPrev,
		GuardedHash: guardedConfigHash(rawActive),
	}); err != nil {
		t.Fatalf("WriteConfirm live degraded: %v", err)
	}
	liveDeg := newTestStoreAt(t, pathLiveDegraded)
	if err := liveDeg.Load(); err != nil {
		t.Fatalf("Load live degraded: %v", err)
	}
	t.Cleanup(func() {
		liveDeg.CancelConfirmTimerForTesting()
		liveDeg.Close()
	})
	if !liveDeg.IsConfirmPending() {
		t.Fatal("live degraded confirm not pending after Load")
	}
	// Fail writeActive during the timer-driven PromoteRollback so active.json
	// stays at rawActive on disk while confirm.json holds the rebound H_norm.
	liveDeg.SetWriteActiveForTesting(func(*config.ConfigTree) error {
		return errors.New("simulated pre-rename writeActive failure")
	})
	liveDeg.InvokeRollbackTimerForTesting(liveDeg.ConfirmGenForTesting())
	if !liveDeg.confirmResolvePendingPersist {
		t.Fatal("expected confirmResolvePendingPersist=true after failed PromoteRollback writeActive")
	}
	// Restore writeActive and run a follow-up CommitConfirmed; must succeed.
	liveDeg.SetWriteActiveForTesting(nil)
	if err := liveDeg.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure live degraded follow-up: %v", err)
	}
	if err := liveDeg.Set([]string{"system", "host-name", "fw-followup"}); err != nil {
		t.Fatalf("Set follow-up: %v", err)
	}
	if _, err := liveDeg.CommitConfirmed(5); err != nil {
		t.Fatalf("follow-up CommitConfirmed rejected live-rebound confirm.json against raw disk active: %v", err)
	}
}

func TestAnnotateWhitespaceUpgradePrepareRollbackCrashRecovery19479(t *testing.T) {
	// #19479 + #16064: upgrading from a pre-#19479 active.json (raw annotation
	// whitespace) with a valid rollback-meta.json + xpf.conf.1 must:
	//  (1) load xpf.conf.1 non-tombstoned with its original metadata on boot, and
	//  (2) keep prepareRollbackForCommit active on the FIRST post-upgrade commit
	//      so a crash between writeActive and saveRollbackFiles preserves
	//      xpf.conf.1 via #16064 instead of tombstoning it.
	path := filepath.Join(t.TempDir(), "xpf.conf")

	s0 := newTestStoreAt(t, path)
	rawGen1, errs := config.NewParser("system {\n    host-name fw1;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse rawGen1: %v", errs)
	}
	rawGen1.Children[0].Annotation = "  raw  \u00a0  active  "

	gen0, errs := config.NewParser("system {\n    host-name fw0;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse gen0: %v", errs)
	}
	s0.active = rawGen1
	if err := s0.db.WriteActive(rawGen1); err != nil {
		t.Fatalf("WriteActive rawGen1: %v", err)
	}
	s0.history.Push(&HistoryEntry{
		Config:    gen0,
		Timestamp: time.Now().Add(-time.Minute),
		Comment:   "commit-gen0",
	})
	s0.saveRollbackFiles()

	// Boot upgraded store: active is normalized in memory, rollback 1 survives
	// non-tombstoned with its sidecar comment, and loadRawActiveHash is armed.
	upgraded := newTestStoreAt(t, path)
	if err := upgraded.Load(); err != nil {
		t.Fatalf("Load upgraded: %v", err)
	}
	if got := upgraded.ActiveTree().Children[0].Annotation; got != "raw active" {
		t.Fatalf("upgraded active Annotation = %q, want %q", got, "raw active")
	}
	bootHistory := upgraded.ListHistory()
	if len(bootHistory) != 1 || bootHistory[0].Config == nil ||
		!strings.Contains(bootHistory[0].Config.Format(), "host-name fw0;") ||
		bootHistory[0].Comment != "commit-gen0" {
		t.Fatalf("boot rollback history not preserved intact: %+v", bootHistory)
	}

	// Inject crash right after writeActive(gen2), before saveRollbackFiles writes xpf.conf.1.
	oldRBWrite := rbWriteFileDurable
	t.Cleanup(func() { rbWriteFileDurable = oldRBWrite })
	killed := errors.New("simulated crash between writeActive and saveRollbackFiles")

	if err := upgraded.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := upgraded.Set([]string{"system", "host-name", "fw2"}); err != nil {
		t.Fatalf("Set fw2: %v", err)
	}
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
			if strings.HasPrefix(filepath.Base(p), "xpf.conf.") {
				panic(killed)
			}
			return oldRBWrite(p, data, perm, opts...)
		}
		_, _ = upgraded.CommitWithDescription("commit-gen2")
	}()
	rbWriteFileDurable = oldRBWrite
	if recovered == nil {
		t.Fatal("first post-upgrade commit did not reach the injected crash point")
	}

	// Reboot after crash: #16064 preparation must certify the skew and preserve
	// xpf.conf.1 (fw0) with its comment instead of tombstoning it.
	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load after crash: %v", err)
	}
	if !strings.Contains(restarted.ShowActive(), "host-name fw2;") {
		t.Fatalf("post-crash active did not advance to fw2:\n%s", restarted.ShowActive())
	}
	postCrashHistory := restarted.ListHistory()
	if len(postCrashHistory) == 0 || postCrashHistory[0].Config == nil ||
		!strings.Contains(postCrashHistory[0].Config.Format(), "host-name fw0;") {
		t.Fatalf("post-crash rollback slot 1 was tombstoned instead of preserved via #16064: %+v", postCrashHistory)
	}
	if postCrashHistory[0].Comment != "commit-gen0" {
		t.Fatalf("post-crash rollback slot 1 comment = %q, want %q", postCrashHistory[0].Comment, "commit-gen0")
	}
}

func TestAnnotateWhitespaceUpgradeUnsharedMarkRebind19479(t *testing.T) {
	// #19479 + #9530/#15142/#15212: when Store.Load normalizes pre-#19479
	// irregular annotation whitespace in active.json, a persisted unshared.json
	// bound to the raw on-disk digest must be rebound to the effective digest.
	makeRawActive := func(t *testing.T) *config.ConfigTree {
		t.Helper()
		raw, errs := config.NewParser("system {\n    host-name fw-local;\n}\n").Parse()
		if len(errs) > 0 {
			t.Fatalf("parse raw: %v", errs)
		}
		raw.Children[0].Annotation = "unshared  \u00a0  note"
		return raw
	}

	t.Run("divergent_peer_sync_still_alarms", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		raw := makeRawActive(t)
		rawDigest := activeTreeDigest(raw)
		seed := newTestStoreAt(t, path)
		if err := seed.db.WriteActive(raw); err != nil {
			t.Fatalf("WriteActive: %v", err)
		}
		if err := seed.db.WriteUnshared(&unsharedRecord{
			Digest: rawDigest,
			At:     time.Now().UTC().Add(-time.Minute),
		}); err != nil {
			t.Fatalf("WriteUnshared: %v", err)
		}

		s := newTestStoreAt(t, path)
		if err := s.Load(); err != nil {
			t.Fatalf("Load: %v", err)
		}
		normDigest := activeTreeDigest(s.ActiveTree())
		if normDigest == rawDigest {
			t.Fatal("setup invalid: raw and normalized digests did not differ")
		}
		if s.unshared == nil || s.unshared.Digest != normDigest {
			t.Fatalf("unshared mark not rebound to normalized digest: got %+v, want %q", s.unshared, normDigest)
		}

		// A genuinely different peer config must still raise SyncDivergence.
		if _, err := s.SyncApply("system {\n    host-name fw-peer-winner;\n}\n", nil); err != nil {
			t.Fatalf("SyncApply divergent: %v", err)
		}
		if _, _, hasDiv := s.ConfigSyncDivergence(); !hasDiv {
			t.Fatal("upgraded store failed to raise SyncDivergence on divergent peer sync")
		}
	})

	t.Run("push_and_ack_clears_rebound_unshared", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		raw := makeRawActive(t)
		seed := newTestStoreAt(t, path)
		if err := seed.db.WriteActive(raw); err != nil {
			t.Fatalf("WriteActive: %v", err)
		}
		if err := seed.db.WriteUnshared(&unsharedRecord{
			Digest: activeTreeDigest(raw),
			At:     time.Now().UTC().Add(-time.Minute),
		}); err != nil {
			t.Fatalf("WriteUnshared: %v", err)
		}

		s := newTestStoreAt(t, path)
		if err := s.Load(); err != nil {
			t.Fatalf("Load: %v", err)
		}
		s.NoteActivePushedAtGeneration(s.ShowActive(), 42)
		s.NotePeerConfigApplyAck(42)
		if s.unshared != nil {
			t.Fatalf("rebound unshared mark did not clear on push+ACK: %+v", s.unshared)
		}
		if diskRec, err := s.db.ReadUnshared(); err != nil || diskRec != nil {
			t.Fatalf("persisted unshared.json not removed after push+ACK: rec=%+v err=%v", diskRec, err)
		}
	})

	t.Run("persisted_discarded_rebound_to_bare_alarm", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		raw := makeRawActive(t)
		rawDigest := activeTreeDigest(raw)
		seed := newTestStoreAt(t, path)
		if err := seed.db.WriteActive(raw); err != nil {
			t.Fatalf("WriteActive: %v", err)
		}
		if err := seed.db.WriteUnshared(&unsharedRecord{
			Digest: "discarded-local-digest",
			At:     time.Now().UTC().Add(-2 * time.Minute),
			Discarded: &discardedRecord{
				DiscardedDigest: "discarded-local-digest",
				DiscardedAt:     time.Now().UTC().Add(-2 * time.Minute),
				AdoptedDigest:   rawDigest,
				At:              time.Now().UTC().Add(-time.Minute),
			},
		}); err != nil {
			t.Fatalf("WriteUnshared discarded: %v", err)
		}

		s := newTestStoreAt(t, path)
		if err := s.Load(); err != nil {
			t.Fatalf("Load discarded: %v", err)
		}
		normDigest := activeTreeDigest(s.ActiveTree())
		if s.unshared == nil || s.unshared.Digest != normDigest ||
			s.unshared.Discarded == nil || s.unshared.Discarded.AdoptedDigest != normDigest {
			t.Fatalf("persisted discarded record not rebound to bare normalized form: %+v", s.unshared)
		}
		if div, _, hasDiv := s.ConfigSyncDivergence(); !hasDiv || div.AdoptedDigest != normDigest {
			t.Fatalf("ConfigSyncDivergence after upgrade = (%+v, %v), want AdoptedDigest=%q", div, hasDiv, normDigest)
		}
	})
}

func TestAnnotateWhitespaceRollbackAndLoadSurfaces19479(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	const flatPayload = "set system host-name fw1\nannotate system \"  sys  \u00a0  note  \"\nannotate system host-name \"   \"\n"
	if _, err := s.LoadSet(flatPayload); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit 1: %v", err)
	}
	s.ExitConfigure()

	// Second commit pushes first generation to rollback 1 (written as Format() text).
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure 2: %v", err)
	}
	if err := s.Set([]string{"system", "host-name", "fw2"}); err != nil {
		t.Fatalf("Set fw2: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit 2: %v", err)
	}

	// Restart from disk so rollback 1 is re-parsed from its formatted text file.
	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load restarted: %v", err)
	}
	if err := restarted.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure restarted: %v", err)
	}
	if err := restarted.Rollback(1); err != nil {
		t.Fatalf("Rollback(1): %v", err)
	}
	if _, err := restarted.Commit(); err != nil {
		t.Fatalf("Commit rollback: %v", err)
	}

	// Rollback 1 (restored from formatted text) must match LoadOverride and
	// LoadMerge (both flat and hierarchical) with zero diff.
	wantText := restarted.ShowActive()
	if !strings.Contains(wantText, "/* sys note */") {
		t.Fatalf("rolled-back active missing canonical annotation:\n%s", wantText)
	}

	overrideStore := newTestStore(t)
	if err := overrideStore.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure override: %v", err)
	}
	if err := overrideStore.LoadOverride(flatPayload); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if diff := config.FormatCompare(restarted.ActiveTree(), overrideStore.candidate); diff != "" {
		t.Fatalf("LoadOverride diverged from rolled-back active:\n%s", diff)
	}

	mergeFlatStore := newTestStore(t)
	if err := mergeFlatStore.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure mergeFlat: %v", err)
	}
	if err := mergeFlatStore.LoadMerge(flatPayload); err != nil {
		t.Fatalf("LoadMerge flat: %v", err)
	}
	if diff := config.FormatCompare(restarted.ActiveTree(), mergeFlatStore.candidate); diff != "" {
		t.Fatalf("LoadMerge(flat) diverged from rolled-back active:\n%s", diff)
	}

	mergeHierStore := newTestStore(t)
	if err := mergeHierStore.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure mergeHier: %v", err)
	}
	if err := mergeHierStore.LoadMerge("/*  sys  \u00a0  note  */\nsystem {\n    /*   */\n    host-name fw1;\n}\n"); err != nil {
		t.Fatalf("LoadMerge hierarchical: %v", err)
	}
	if diff := config.FormatCompare(restarted.ActiveTree(), mergeHierStore.candidate); diff != "" {
		t.Fatalf("LoadMerge(hierarchical) diverged from rolled-back active:\n%s", diff)
	}
}
