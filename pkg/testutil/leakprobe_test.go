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
	if !delta.Leaked(LeakOptions{SlackGoroutines: 2, SlackFDs: 1, MaxRSSGrowthBytes: 10 << 20}) {
		t.Fatal("expected unallowed recycled FD + new FD (2 residual FDs) to exceed SlackFDs=1")
	}
	if delta.Leaked(LeakOptions{SlackGoroutines: 2, SlackFDs: 1, AllowChangedFDs: true, MaxRSSGrowthBytes: 10 << 20}) {
		t.Fatal("expected AllowChangedFDs + SlackFDs=1 to permit delta within bounds")
	}
	if !delta.Leaked(LeakOptions{SlackGoroutines: 2, SlackFDs: 1, AllowChangedFDs: true, MaxRSSGrowthBytes: 2 << 20}) {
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

func TestLeakProbeCatchesOffsettingFDCloseAndLeak20392(t *testing.T) {
	base := Snapshot{
		Goroutines: 4,
		OpenFDs:    2,
		FDTargets:  map[int]string{3: "/tmp/base-a", 4: "/tmp/base-b"},
		RSSBytes:   10 << 20,
	}

	// Case 1: 1 baseline FD closes while 1 distinct new FD leaks (net OpenFDs == 0).
	afterDistinct := Snapshot{
		Goroutines: 4,
		OpenFDs:    2,
		FDTargets:  map[int]string{4: "/tmp/base-b", 5: "/tmp/leaked"},
		RSSBytes:   10 << 20,
	}
	deltaDistinct := afterDistinct.Since(base)
	if deltaDistinct.OpenFDs != 0 {
		t.Fatalf("expected net OpenFDs == 0, got %d", deltaDistinct.OpenFDs)
	}
	if len(deltaDistinct.NewFDs) != 1 || len(deltaDistinct.ClosedFDs) != 1 {
		t.Fatalf("expected 1 NewFD and 1 ClosedFD, got new=%v closed=%v", deltaDistinct.NewFDs, deltaDistinct.ClosedFDs)
	}
	if !deltaDistinct.Leaked(DefaultLeakOptions()) {
		t.Fatal("expected offsetting baseline close + new FD leak to report Leaked=true")
	}

	// Case 2: 1 baseline FD closes and its FD number is recycled by a leaked FD (net OpenFDs == 0).
	afterRecycled := Snapshot{
		Goroutines: 4,
		OpenFDs:    2,
		FDTargets:  map[int]string{3: "/tmp/leaked-recycled", 4: "/tmp/base-b"},
		RSSBytes:   10 << 20,
	}
	deltaRecycled := afterRecycled.Since(base)
	if deltaRecycled.OpenFDs != 0 {
		t.Fatalf("expected net OpenFDs == 0, got %d", deltaRecycled.OpenFDs)
	}
	if len(deltaRecycled.ChangedFDs) != 1 {
		t.Fatalf("expected 1 ChangedFD, got %v", deltaRecycled.ChangedFDs)
	}
	if !deltaRecycled.Leaked(DefaultLeakOptions()) {
		t.Fatal("expected offsetting baseline close + recycled FD leak to report Leaked=true")
	}

	// Case 3: Pure baseline closure with no new or changed FDs must still pass.
	afterClosedOnly := Snapshot{
		Goroutines: 4,
		OpenFDs:    1,
		FDTargets:  map[int]string{4: "/tmp/base-b"},
		RSSBytes:   10 << 20,
	}
	if deltaClosed := afterClosedOnly.Since(base); deltaClosed.Leaked(DefaultLeakOptions()) {
		t.Fatalf("expected pure baseline closure without residual FDs to pass, got %+v", deltaClosed)
	}

	// Case 4: Legitimate persistent replacement explicitly exempted via AllowFDTarget passes,
	// while an unallowed target still triggers Leaked=true.
	allowRotated := LeakOptions{
		AllowFDTarget: func(target string) bool { return target == "/tmp/leaked-recycled" },
	}
	if deltaRecycled.Leaked(allowRotated) {
		t.Fatal("expected explicitly allowed FD replacement target to pass")
	}
	if !deltaDistinct.Leaked(allowRotated) {
		t.Fatal("expected unallowed new FD target to still fail")
	}

	// Case 4b: Legitimate net-new persistent FD (OpenFDs=+1, NewFDs=1) exempted
	// via AllowFDTarget must pass even with SlackFDs=0, while an additional
	// unallowed FD still fails (#20392).
	afterNetNewAllowed := Snapshot{
		Goroutines: 4,
		OpenFDs:    3,
		FDTargets:  map[int]string{3: "/tmp/base-a", 4: "/tmp/base-b", 5: "/tmp/persistent-wal"},
		RSSBytes:   10 << 20,
	}
	deltaNetNewAllowed := afterNetNewAllowed.Since(base)
	allowWAL := LeakOptions{
		AllowFDTarget: func(target string) bool { return target == "/tmp/persistent-wal" },
	}
	if deltaNetNewAllowed.Leaked(allowWAL) {
		t.Fatalf("expected AllowFDTarget to exempt net-new persistent FD with SlackFDs=0: %+v", deltaNetNewAllowed)
	}
	if !deltaNetNewAllowed.Leaked(DefaultLeakOptions()) {
		t.Fatal("expected net-new FD without AllowFDTarget to fail")
	}
	afterNetNewPlusExtra := Snapshot{
		Goroutines: 4,
		OpenFDs:    4,
		FDTargets:  map[int]string{3: "/tmp/base-a", 4: "/tmp/base-b", 5: "/tmp/persistent-wal", 6: "/tmp/leaked"},
		RSSBytes:   10 << 20,
	}
	if !afterNetNewPlusExtra.Since(base).Leaked(allowWAL) {
		t.Fatal("expected unallowed extra FD alongside allowed net-new FD to fail")
	}

	// Case 5: Live Linux FD probe where a baseline file closes and a distinct
	// file is left open (net OpenFDs == 0) must fail Check() and pass once closed.
	if runtime.GOOS == "linux" {
		dir := t.TempDir()
		basePath := filepath.Join(dir, "base.txt")
		leakPath := filepath.Join(dir, "leaked.txt")
		if err := os.WriteFile(basePath, []byte("a"), 0o600); err != nil {
			t.Fatalf("write base: %v", err)
		}
		if err := os.WriteFile(leakPath, []byte("b"), 0o600); err != nil {
			t.Fatalf("write leak: %v", err)
		}
		fBase, err := os.Open(basePath)
		if err != nil {
			t.Fatalf("open base: %v", err)
		}
		defer fBase.Close()

		probe := NewLeakProbe(LeakOptions{
			SettleTimeout:  60 * time.Millisecond,
			SettleInterval: 10 * time.Millisecond,
		})
		if probe.Baseline().OpenFDs >= 0 {
			if err := fBase.Close(); err != nil {
				t.Fatalf("close base: %v", err)
			}
			fLeak, err := os.Open(leakPath)
			if err != nil {
				t.Fatalf("open leak: %v", err)
			}
			defer fLeak.Close()

			rep := probe.Check()
			if !rep.Leaked {
				t.Fatalf("expected live zero-net-delta FD replacement leak to fail: %s", rep.Detail())
			}
			if !strings.Contains(rep.Detail(), "leaked.txt") {
				t.Fatalf("expected leaked.txt in report detail:\n%s", rep.Detail())
			}
			if err := fLeak.Close(); err != nil {
				t.Fatalf("close leak: %v", err)
			}
			probe.AssertNoLeak(t)
		}
	}
}
