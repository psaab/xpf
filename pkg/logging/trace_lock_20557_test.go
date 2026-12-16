package logging

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestTraceFileLockCrossProcessHelper20557 is a helper entry point invoked as
// a child OS process by TestTraceFileLockCrossProcessAndRotation20557 to hold
// a real kernel flock across process boundaries. When invoked directly during
// ordinary `go test`, it returns immediately without skipping.
func TestTraceFileLockCrossProcessHelper20557(t *testing.T) {
	if os.Getenv("XPF_TRACE_LOCK_HELPER") != "1" {
		return
	}
	dir := os.Getenv("XPF_TRACE_LOCK_DIR")
	name := os.Getenv("XPF_TRACE_LOCK_NAME")
	restore := SetTraceLogDirForTest(dir)
	defer restore()

	tw, err := NewTraceWriter(&config.FlowTraceoptions{
		File:      name,
		FileSize:  config.FlowTraceMinFileSize,
		FileCount: 2,
		Flags:     []string{"basic-datapath"},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper NewTraceWriter failed: %v\n", err)
		os.Exit(2)
	}
	// Drive rotations through the real HandleEvent + SyncForTest path to prove
	// the sidecar flock remains held continuously across active-file renames
	// and reopens without bypassing TraceWriter synchronization.
	for r := 0; r < 3; r++ {
		tw.mu.Lock()
		tw.written = tw.maxSize
		tw.mu.Unlock()
		tw.HandleEvent(EventRecord{
			Time:     time.Now(),
			Type:     "SESSION_OPEN",
			Action:   "PERMIT",
			Protocol: "tcp",
			SrcAddr:  fmt.Sprintf("10.0.0.%d:1000", r+1),
			DstAddr:  "10.0.1.1:80",
		}, nil)
		tw.SyncForTest()
	}
	tw.HandleEvent(EventRecord{
		Time:     time.Now(),
		Type:     "SESSION_OPEN",
		Action:   "PERMIT",
		Protocol: "tcp",
		SrcAddr:  "10.0.0.99:9999",
		DstAddr:  "10.0.1.99:443",
	}, nil)
	tw.SyncForTest()

	// Signal parent that the lock is held and rotations succeeded, then hold
	// until parent closes stdin.
	fmt.Println("READY")
	_, _ = bufio.NewReader(os.Stdin).ReadBytes('\n')
	tw.Close()
}

// TestTraceFileLockCrossProcessAndRotation20557 verifies #20557 across OS
// processes: a TraceWriter holding flock in one process blocks concurrent
// TraceWriter and console-monitor locks on both the active basename and its
// `.N` archive generations (even after rotations), allows distinct basenames,
// preserves persistent records, and releases cleanly on Close.
func TestTraceFileLockCrossProcessAndRotation20557(t *testing.T) {
	dir := t.TempDir()
	restore := SetTraceLogDirForTest(dir)
	defer restore()

	cmd := exec.Command(os.Args[0], "-test.run=^TestTraceFileLockCrossProcessHelper20557$")
	cmd.Env = append(os.Environ(),
		"XPF_TRACE_LOCK_HELPER=1",
		"XPF_TRACE_LOCK_DIR="+dir,
		"XPF_TRACE_LOCK_NAME=flow.log",
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})

	readyCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		readyCh <- strings.TrimSpace(line)
	}()
	select {
	case line := <-readyCh:
		if line != "READY" {
			t.Fatalf("helper failed before READY: got %q stderr=%q", line, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for helper READY; stderr=%q", stderr.String())
	}

	// Cross-process contention: exact basename and `.1` archive generation must
	// both be refused for persistent and console writers alike.
	for _, target := range []string{"flow.log", "flow.log.1"} {
		if tw, err := NewTraceWriter(&config.FlowTraceoptions{File: target}); !errors.Is(err, ErrTraceFileLocked) {
			if tw != nil {
				tw.Close()
			}
			t.Fatalf("cross-process NewTraceWriter(%q) err = %v, want ErrTraceFileLocked", target, err)
		}
		if lock, err := AcquireConsoleTraceFileLock(dir, target); !errors.Is(err, ErrTraceFileLocked) {
			if lock != nil {
				_ = lock.Release()
			}
			t.Fatalf("cross-process AcquireConsoleTraceFileLock(%q) err = %v, want ErrTraceFileLocked", target, err)
		}
	}

	// Distinct basename must remain allowed while flow.log is locked.
	other, err := NewTraceWriter(&config.FlowTraceoptions{File: "distinct.log"})
	if err != nil {
		t.Fatalf("NewTraceWriter(distinct.log) failed while flow.log locked: %v", err)
	}
	other.Close()

	// Persistent records written by the child must remain intact on disk.
	activeData, err := os.ReadFile(filepath.Join(dir, "flow.log"))
	if err != nil || !strings.Contains(string(activeData), "10.0.0.99:9999") {
		t.Fatalf("child active trace record missing: err=%v data=%q", err, string(activeData))
	}
	archData, err := os.ReadFile(filepath.Join(dir, "flow.log.1"))
	if err != nil || !strings.Contains(string(archData), "10.0.0.3:1000") {
		t.Fatalf("child rotated archive record missing: err=%v data=%q", err, string(archData))
	}

	// Signal helper to close and exit; lock must release cleanly.
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper exit error: %v (stderr=%q)", err, stderr.String())
	}

	tw, err := NewTraceWriter(&config.FlowTraceoptions{File: "flow.log"})
	if err != nil {
		t.Fatalf("NewTraceWriter(flow.log) after helper close: %v", err)
	}
	tw.Close()
}

// TestTraceFileLockInProcessCrossOwnerAndReload20557 verifies in-process
// writer coordination, reload-across-rotation inode freshness, reserved prefix
// rejection, trailing-slash symlink refusal, empty-dir refusal, and
// symlinked-ancestor canonical key equivalence (#20557).
func TestTraceFileLockInProcessCrossOwnerAndReload20557(t *testing.T) {
	dir := t.TempDir()
	restore := SetTraceLogDirForTest(dir)
	defer restore()

	opts := &config.FlowTraceoptions{
		File:      "shared.log",
		FileSize:  config.FlowTraceMinFileSize,
		FileCount: 2,
		Flags:     []string{"basic-datapath"},
	}
	tw1, err := NewTraceWriter(opts)
	if err != nil {
		t.Fatalf("NewTraceWriter(1): %v", err)
	}

	// Console monitor is rejected on both exact name and `.1` archive name.
	for _, target := range []string{"shared.log", "shared.log.1"} {
		if lock, err := AcquireConsoleTraceFileLock(dir, target); !errors.Is(err, ErrTraceFileLocked) {
			if lock != nil {
				_ = lock.Release()
			}
			t.Fatalf("AcquireConsoleTraceFileLock(%q) while persistent active: err=%v, want ErrTraceFileLocked", target, err)
		}
	}

	// Reload-across-rotation: construct tw2 while tw1 is still live, then let
	// tw1 rotate shared.log -> shared.log.1 before closing. tw2 must detect
	// the rotation generation bump, reopen the fresh active shared.log, and
	// write its record there instead of into the rotated shared.log.1 inode.
	tw2, err := NewTraceWriter(opts)
	if err != nil {
		tw1.Close()
		t.Fatalf("NewTraceWriter(2 reload): %v", err)
	}
	tw1.mu.Lock()
	tw1.written = tw1.maxSize
	tw1.mu.Unlock()
	tw1.HandleEvent(EventRecord{
		Time:     time.Now(),
		Type:     "SESSION_OPEN",
		Action:   "PERMIT",
		Protocol: "tcp",
		SrcAddr:  "10.1.0.1:1111",
		DstAddr:  "10.1.0.2:80",
	}, nil)
	tw1.SyncForTest()
	tw1.Close()

	// Closing tw1 must keep the lock held by tw2 (no unlock gap).
	if lock, err := AcquireConsoleTraceFileLock(dir, "shared.log"); !errors.Is(err, ErrTraceFileLocked) {
		if lock != nil {
			_ = lock.Release()
		}
		tw2.Close()
		t.Fatalf("lock dropped during reload handoff after tw1.Close(): err=%v, want ErrTraceFileLocked", err)
	}

	// tw2's write must land in the fresh active shared.log, NOT shared.log.1.
	tw2.HandleEvent(EventRecord{
		Time:     time.Now(),
		Type:     "SESSION_OPEN",
		Action:   "PERMIT",
		Protocol: "tcp",
		SrcAddr:  "10.2.0.2:2222",
		DstAddr:  "10.2.0.3:443",
	}, nil)
	tw2.SyncForTest()
	tw2.Close()

	activeData, err := os.ReadFile(filepath.Join(dir, "shared.log"))
	if err != nil || !strings.Contains(string(activeData), "10.2.0.2:2222") {
		t.Fatalf("reloaded tw2 record missing from active shared.log (inode split?): err=%v data=%q", err, string(activeData))
	}
	archData, err := os.ReadFile(filepath.Join(dir, "shared.log.1"))
	if err != nil || !strings.Contains(string(archData), "10.1.0.1:1111") || strings.Contains(string(archData), "10.2.0.2:2222") {
		t.Fatalf("rotated archive shared.log.1 corrupted or received post-rotation tw2 write: err=%v data=%q", err, string(archData))
	}

	// Once tw2 closes, console monitor acquires cleanly and blocks both a
	// second console monitor and persistent NewTraceWriter.
	cLock, err := AcquireConsoleTraceFileLock(dir, "shared.log")
	if err != nil {
		t.Fatalf("AcquireConsoleTraceFileLock after tw2.Close(): %v", err)
	}
	if cLock2, err := AcquireConsoleTraceFileLock(dir, "shared.log"); !errors.Is(err, ErrTraceFileLocked) {
		if cLock2 != nil {
			_ = cLock2.Release()
		}
		_ = cLock.Release()
		t.Fatalf("second console lock succeeded while first held: err=%v, want ErrTraceFileLocked", err)
	}
	if tw3, err := NewTraceWriter(&config.FlowTraceoptions{File: "shared.log.1"}); !errors.Is(err, ErrTraceFileLocked) {
		if tw3 != nil {
			tw3.Close()
		}
		_ = cLock.Release()
		t.Fatalf("persistent NewTraceWriter(shared.log.1) succeeded while console lock held: err=%v, want ErrTraceFileLocked", err)
	}
	if err := cLock.Release(); err != nil {
		t.Fatalf("cLock.Release(): %v", err)
	}

	// Re-acquire after clean console release succeeds.
	tw4, err := NewTraceWriter(opts)
	if err != nil {
		t.Fatalf("NewTraceWriter after console release: %v", err)
	}
	tw4.Close()

	// Reserved lock prefix must be rejected for both exact and `.1` names.
	for _, bad := range []string{TraceLockFilePrefix + "flow.log", TraceLockFilePrefix + "flow.log.1"} {
		if tw, err := NewTraceWriter(&config.FlowTraceoptions{File: bad}); err == nil {
			tw.Close()
			t.Fatalf("NewTraceWriter(%q) succeeded, want reserved-prefix rejection", bad)
		}
		if lock, err := AcquireConsoleTraceFileLock(dir, bad); err == nil {
			_ = lock.Release()
			t.Fatalf("AcquireConsoleTraceFileLock(%q) succeeded, want reserved-prefix rejection", bad)
		}
	}

	// Symlink at sidecar lockfile path must fail closed (O_NOFOLLOW).
	decoy := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(decoy, []byte("x"), 0o600); err != nil {
		t.Fatalf("write decoy: %v", err)
	}
	symLock := filepath.Join(dir, TraceLockFilePrefix+"sym.log")
	if err := os.Symlink(decoy, symLock); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if tw, err := NewTraceWriter(&config.FlowTraceoptions{File: "sym.log"}); err == nil {
		tw.Close()
		t.Fatal("NewTraceWriter followed a symlinked sidecar lockfile; want O_NOFOLLOW refusal")
	}

	// Empty dir and trailing-slash symlink dir must both fail closed.
	if lock, err := AcquireConsoleTraceFileLock("", "flow.log"); err == nil {
		_ = lock.Release()
		t.Fatal("AcquireConsoleTraceFileLock empty dir succeeded; want rejection")
	}
	realTarget := t.TempDir()
	symDir := filepath.Join(t.TempDir(), "trace-symlink")
	if err := os.Symlink(realTarget, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if lock, err := AcquireConsoleTraceFileLock(symDir+"/", "flow.log"); err == nil {
		_ = lock.Release()
		t.Fatal("AcquireConsoleTraceFileLock followed trailing-slash symlink dir; want rejection")
	}

	// Symlinked-ancestor equivalence: realParent/sub and symParent/sub must
	// resolve to the same canonical registry key and block cross-owner access.
	realParent := t.TempDir()
	realSub := filepath.Join(realParent, "sub")
	if err := os.MkdirAll(realSub, 0o700); err != nil {
		t.Fatalf("mkdir realSub: %v", err)
	}
	symParent := filepath.Join(t.TempDir(), "parent-link")
	if err := os.Symlink(realParent, symParent); err != nil {
		t.Fatalf("symlink parent: %v", err)
	}
	aliasSub := filepath.Join(symParent, "sub")

	pLock, err := acquirePersistentTraceFileLock(realSub, "equiv.log")
	if err != nil {
		t.Fatalf("acquirePersistentTraceFileLock(realSub): %v", err)
	}
	defer func() { _ = pLock.Release() }()
	if cLock, err := AcquireConsoleTraceFileLock(aliasSub, "equiv.log"); !errors.Is(err, ErrTraceFileLocked) {
		if cLock != nil {
			_ = cLock.Release()
		}
		t.Fatalf("AcquireConsoleTraceFileLock via symlinked ancestor err=%v, want ErrTraceFileLocked", err)
	}
}
