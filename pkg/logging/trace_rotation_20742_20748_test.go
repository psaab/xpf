package logging

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestTraceRotateFailedReopenAdvancesGenerationForReplacement20742 verifies #20742:
// when a replacement TraceWriter opens the active inode before the old writer
// performs its final rotation, and the old writer's active->.1 rename succeeds
// but its fresh reopen fails, the shared rotation generation must already have
// advanced so the replacement reopens a fresh active file instead of appending
// to the rolled `.1` archive.
func TestTraceRotateFailedReopenAdvancesGenerationForReplacement20742(t *testing.T) {
	dir := t.TempDir()
	restore := SetTraceLogDirForTest(dir)
	defer restore()

	cfg := &config.FlowTraceoptions{
		File:      "handoff.log",
		FileSize:  config.FlowTraceMinFileSize,
		FileCount: 2,
		Flags:     []string{"basic-datapath"},
	}
	oldTW, err := NewTraceWriter(cfg)
	if err != nil {
		t.Fatalf("NewTraceWriter(old): %v", err)
	}
	defer oldTW.Close()

	// Replacement opens before old writer drains/rotates (matching daemon reload).
	newTW, err := NewTraceWriter(cfg)
	if err != nil {
		t.Fatalf("NewTraceWriter(new): %v", err)
	}
	defer newTW.Close()

	// Inject a single reopen failure inside oldTW's rotate() AFTER rename succeeds.
	reopenErr := errors.New("injected reopen ENOSPC")
	origOpen := traceOpenFileFn
	failOnce := true
	traceOpenFileFn = func(name string) (*os.File, error) {
		if failOnce {
			failOnce = false
			return nil, reopenErr
		}
		return origOpen(name)
	}
	t.Cleanup(func() { traceOpenFileFn = origOpen })

	// Force oldTW to rotate on its next write.
	oldTW.mu.Lock()
	oldTW.written = oldTW.maxSize
	oldTW.mu.Unlock()
	oldTW.HandleEvent(EventRecord{
		Time:     time.Now(),
		Type:     "SESSION_OPEN",
		Action:   "PERMIT",
		Protocol: "tcp",
		SrcAddr:  "10.1.0.1:1111",
		DstAddr:  "10.2.0.1:80",
	}, nil)
	oldTW.SyncForTest()
	if failOnce {
		t.Fatal("expected injected reopen failure to fire during oldTW rotation")
	}

	// Now write a distinct sentinel through the replacement writer.
	newTW.HandleEvent(EventRecord{
		Time:     time.Now(),
		Type:     "SESSION_OPEN",
		Action:   "PERMIT",
		Protocol: "tcp",
		SrcAddr:  "10.99.99.99:4444",
		DstAddr:  "10.88.88.88:443",
	}, nil)
	newTW.SyncForTest()

	activeData, err := os.ReadFile(filepath.Join(dir, "handoff.log"))
	if err != nil {
		t.Fatalf("read fresh active file: %v", err)
	}
	if !strings.Contains(string(activeData), "10.99.99.99:4444") {
		t.Fatalf("replacement sentinel missing from fresh active file: %q", string(activeData))
	}
	archData, err := os.ReadFile(filepath.Join(dir, "handoff.log.1"))
	if err != nil {
		t.Fatalf("read rolled .1 archive: %v", err)
	}
	if strings.Contains(string(archData), "10.99.99.99:4444") {
		t.Fatalf("replacement sentinel leaked into rolled .1 archive: %q", string(archData))
	}

	// Control: when primary rename itself fails (active file missing), generation
	// must NOT advance spuriously.
	ctrlDir := t.TempDir()
	restoreCtrl := SetTraceLogDirForTest(ctrlDir)
	defer restoreCtrl()
	ctrlTW, err := NewTraceWriter(cfg)
	if err != nil {
		t.Fatalf("NewTraceWriter(ctrl): %v", err)
	}
	defer ctrlTW.Close()
	genBefore := ctrlTW.lock.RotateGen()
	if err := os.Remove(filepath.Join(ctrlDir, "handoff.log")); err != nil {
		t.Fatal(err)
	}
	ctrlTW.mu.Lock()
	ctrlTW.lock.LockWrite()
	rotErr := ctrlTW.rotate()
	ctrlTW.lock.UnlockWrite()
	ctrlTW.mu.Unlock()
	if rotErr == nil {
		t.Fatal("expected failed-rename control error, got nil")
	}
	if got := ctrlTW.lock.RotateGen(); got != genBefore {
		t.Fatalf("failed-rename control advanced RotateGen from %d to %d", genBefore, got)
	}
}

// TestTraceFileCountReductionPrunesExcessArchives20748 verifies #20748:
// reducing FileCount from 6 to 2 prunes all owned numeric generations >= 2
// (leaving only active and .1), preserves unrelated similarly-prefixed names,
// surfaces removal errors, and leaves count increases intact.
func TestTraceFileCountReductionPrunesExcessArchives20748(t *testing.T) {
	dir := t.TempDir()
	restore := SetTraceLogDirForTest(dir)
	defer restore()

	const name = "series.log"
	// Seed active + .1..(.5) (6 generations) plus unrelated similarly-prefixed files.
	for i := 0; i <= 5; i++ {
		p := filepath.Join(dir, name)
		if i > 0 {
			p = fmt.Sprintf("%s.%d", p, i)
		}
		if err := os.WriteFile(p, []byte(fmt.Sprintf("gen-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unrelated := []string{
		filepath.Join(dir, name+".keep"),
		filepath.Join(dir, name+".3.bak"),
		filepath.Join(dir, name+".02"),
	}
	for _, p := range unrelated {
		if err := os.WriteFile(p, []byte("unrelated\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tw, err := NewTraceWriter(&config.FlowTraceoptions{
		File:      name,
		FileSize:  config.FlowTraceMinFileSize,
		FileCount: 2,
		Flags:     []string{"basic-datapath"},
	})
	if err != nil {
		t.Fatalf("NewTraceWriter(count=2): %v", err)
	}
	defer tw.Close()

	// Rotate twice under FileCount=2.
	for r := 0; r < 2; r++ {
		tw.mu.Lock()
		tw.written = tw.maxSize
		tw.mu.Unlock()
		tw.HandleEvent(EventRecord{
			Time:     time.Now(),
			Type:     "SESSION_OPEN",
			Action:   "PERMIT",
			Protocol: "tcp",
			SrcAddr:  fmt.Sprintf("10.10.0.%d:1000", r+1),
			DstAddr:  "10.10.1.1:80",
		}, nil)
		tw.SyncForTest()
	}

	// Only active and .1 may remain in the owned numeric series.
	for _, mustExist := range []string{filepath.Join(dir, name), filepath.Join(dir, name+".1")} {
		if _, err := os.Stat(mustExist); err != nil {
			t.Fatalf("expected %s to exist: %v", mustExist, err)
		}
	}
	for i := 2; i <= 5; i++ {
		p := fmt.Sprintf("%s.%d", filepath.Join(dir, name), i)
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("excess archive %s survived FileCount=2 reduction: err=%v", p, err)
		}
	}
	for _, p := range unrelated {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("unrelated file %s was unexpectedly removed: %v", p, err)
		}
	}

	// Surface removal failure when an excess archive cannot be removed.
	stale := filepath.Join(dir, name+".4")
	if err := os.WriteFile(stale, []byte("stuck\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rmErr := errors.New("injected archive remove EPERM")
	origRemove := traceRemoveFileFn
	traceRemoveFileFn = func(p string) error {
		if p == stale {
			return rmErr
		}
		return origRemove(p)
	}
	t.Cleanup(func() { traceRemoveFileFn = origRemove })

	failedBefore := tw.FailedRotations()
	tw.mu.Lock()
	tw.lock.LockWrite()
	err = tw.rotate()
	tw.lock.UnlockWrite()
	tw.mu.Unlock()
	if !errors.Is(err, rmErr) {
		t.Fatalf("rotate with failed excess prune error = %v, want %v", err, rmErr)
	}
	if tw.FailedRotations() <= failedBefore {
		t.Fatalf("failedRotations did not increment on prune error")
	}
	traceRemoveFileFn = origRemove
	_ = os.Remove(stale)

	// Control: increasing FileCount (2 -> 6) preserves existing .1 archive.
	tw.Close()
	twUp, err := NewTraceWriter(&config.FlowTraceoptions{
		File:      name,
		FileSize:  config.FlowTraceMinFileSize,
		FileCount: 6,
		Flags:     []string{"basic-datapath"},
	})
	if err != nil {
		t.Fatalf("NewTraceWriter(count=6): %v", err)
	}
	defer twUp.Close()
	if _, err := os.Stat(filepath.Join(dir, name+".1")); err != nil {
		t.Fatalf("count-increase control removed .1 archive: %v", err)
	}
}
