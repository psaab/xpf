package testutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLeakProbeCleanPhase(t *testing.T) {
	probe := NewLeakProbe(LeakOptions{
		SettleTimeout:  200 * time.Millisecond,
		SettleInterval: 5 * time.Millisecond,
	})
	if runtime.GOOS == "linux" {
		if probe.Baseline().OpenFDs < 0 {
			t.Fatal("expected valid /proc/self/fd count on Linux")
		}
		if probe.Baseline().RSSBytes <= 0 {
			t.Fatalf("expected positive VmRSS on Linux, got %d", probe.Baseline().RSSBytes)
		}
	}
	rep := probe.Check()
	if rep.Leaked {
		t.Fatalf("unexpected leak: %s", rep.Detail())
	}
	if !strings.HasPrefix(rep.Detail(), "no resource leak detected") {
		t.Fatalf("unexpected non-leak Detail(): %s", rep.Detail())
	}
}

func TestLeakProbeCatchesIntentionalFDLeak(t *testing.T) {
	probe := NewLeakProbe(LeakOptions{
		SettleTimeout:  80 * time.Millisecond,
		SettleInterval: 10 * time.Millisecond,
	})
	if probe.Baseline().OpenFDs < 0 {
		t.Skip("/proc/self/fd unavailable")
	}

	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer f.Close()

	rep := probe.Check()
	if !rep.Leaked {
		t.Fatalf("expected FD leak to be detected: %s", rep.Delta)
	}
	if rep.Delta.OpenFDs < 1 {
		t.Fatalf("expected OpenFDs delta >= 1, got %d", rep.Delta.OpenFDs)
	}
	if !strings.Contains(rep.Detail(), os.DevNull) {
		t.Fatalf("expected leaked FD target %q in report:\n%s", os.DevNull, rep.Detail())
	}

	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	probe.AssertNoLeak(t)
}

//go:noinline
func leakUnreachableFile(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	// Deliberately discard f without calling Close(). If LeakProbe called
	// runtime.GC(), the *os.File finalizer would silently close this FD and
	// mask the leak.
	_ = f.Fd()
}

func TestLeakProbeCatchesUnreachableOSFileLeak(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc/self/fd required")
	}
	tmp := filepath.Join(t.TempDir(), "leaked-handle.txt")
	if err := os.WriteFile(tmp, []byte("x"), 0o600); err != nil {
		t.Fatalf("write temp: %v", err)
	}

	probe := NewLeakProbe(LeakOptions{
		SettleTimeout:  80 * time.Millisecond,
		SettleInterval: 10 * time.Millisecond,
	})
	if probe.Baseline().OpenFDs < 0 {
		t.Skip("/proc/self/fd unavailable")
	}

	leakUnreachableFile(t, tmp)

	rep := probe.Check()
	// Trigger GC only AFTER verifying the leak was caught so the test doesn't
	// leave the leaked FD open for subsequent tests.
	defer func() {
		runtime.GC()
		runtime.GC()
	}()

	if !rep.Leaked {
		t.Fatalf("LeakProbe failed to catch unreachable *os.File leak (GC finalizer masked it?): %s", rep.Detail())
	}
	if !strings.Contains(rep.Detail(), "leaked-handle.txt") {
		t.Fatalf("expected leaked file path in Detail():\n%s", rep.Detail())
	}
}

func TestLeakProbeFailsClosedOnProcError(t *testing.T) {
	base := Snapshot{
		Goroutines: 4,
		OpenFDs:    10,
		FDTargets:  map[int]string{3: "/dev/null"},
		RSSBytes:   64 << 20,
	}
	after := Snapshot{
		Goroutines: 4,
		OpenFDs:    -1,
		FDReadErr:  syscall.EMFILE,
		RSSBytes:   -1,
		RSSReadErr: errors.New("status unreadable"),
	}
	p := &LeakProbe{
		baseline: base,
		opts: LeakOptions{
			SettleTimeout:     20 * time.Millisecond,
			SettleInterval:    5 * time.Millisecond,
			MaxRSSGrowthBytes: 1 << 20,
		},
		sampler: func() Snapshot { return after },
	}
	rep := p.Check()
	if !rep.Leaked {
		t.Fatal("expected fail-closed Leaked=true on /proc/self/fd EMFILE error")
	}
	detail := rep.Detail()
	if !strings.Contains(detail, "fd probe error") || !strings.Contains(detail, "rss=n/a") {
		t.Fatalf("expected explicit probe error and rss=n/a in Detail():\n%s", detail)
	}
}

func TestLeakProbeDetectsRecycledFDAndOptions(t *testing.T) {
	base := Snapshot{
		Goroutines: 5,
		OpenFDs:    3,
		FDTargets:  map[int]string{3: "/tmp/old"},
		RSSBytes:   10 << 20,
	}
	after := Snapshot{
		Goroutines: 7,
		OpenFDs:    4,
		FDTargets:  map[int]string{3: "/tmp/new", 4: "/tmp/extra"},
		RSSBytes:   15 << 20,
	}
	delta := after.Since(base)
	if len(delta.ChangedFDs) != 1 || !strings.Contains(delta.ChangedFDs[0], "was /tmp/old") {
		t.Fatalf("expected recycled FD diff, got %v", delta.ChangedFDs)
	}
	if len(delta.NewFDs) != 1 || !strings.Contains(delta.NewFDs[0], "/tmp/extra") {
		t.Fatalf("expected new FD diff, got %v", delta.NewFDs)
	}
	if delta.Leaked(LeakOptions{SlackGoroutines: 2, SlackFDs: 1, MaxRSSGrowthBytes: 10 << 20}) {
		t.Fatal("expected slack options to permit delta within bounds")
	}
	if !delta.Leaked(LeakOptions{SlackGoroutines: 2, SlackFDs: 1, MaxRSSGrowthBytes: 2 << 20}) {
		t.Fatal("expected MaxRSSGrowthBytes=2MiB to reject 5MiB RSS growth")
	}
}

func TestLeakProbeCatchesIntentionalGoroutineLeak(t *testing.T) {
	probe := NewLeakProbe(LeakOptions{
		SettleTimeout:  80 * time.Millisecond,
		SettleInterval: 10 * time.Millisecond,
	})

	block := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		<-block
	}()
	<-started

	rep := probe.Check()
	if !rep.Leaked {
		close(block)
		t.Fatalf("expected goroutine leak to be detected: %s", rep.Delta)
	}
	if rep.Delta.Goroutines < 1 {
		close(block)
		t.Fatalf("expected Goroutines delta >= 1, got %d", rep.Delta.Goroutines)
	}
	if !strings.Contains(rep.GoroutineStacks, "TestLeakProbeCatchesIntentionalGoroutineLeak") {
		close(block)
		t.Fatalf("expected goroutine stack dump to include leaking test frame")
	}

	close(block)
	// Use a generous post-unblock settle window so -race scheduling never flakes.
	probe.opts.SettleTimeout = 500 * time.Millisecond
	probe.AssertNoLeak(t)
}

func TestLeakProbeSettleWindowWaitsForTransientGoroutine(t *testing.T) {
	probe := NewLeakProbe(LeakOptions{
		SettleTimeout:  500 * time.Millisecond,
		SettleInterval: 10 * time.Millisecond,
	})

	started := make(chan struct{})
	go func() {
		close(started)
		time.Sleep(40 * time.Millisecond)
	}()
	<-started

	probe.AssertNoLeak(t)
}
