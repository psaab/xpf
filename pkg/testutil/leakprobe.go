// Package testutil provides shared testing helpers for xpf, including the
// goroutine, open file-descriptor, and RSS leak probe used across daemon,
// config-reload, API-churn, and HA lifecycle tests.
package testutil

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Snapshot is a point-in-time process resource census.
type Snapshot struct {
	Goroutines int
	OpenFDs    int            // -1 if /proc/self/fd could not be read
	FDReadErr  error          // non-nil if /proc/self/fd read failed
	FDTargets  map[int]string // fd -> readlink target (Linux only)
	HeapAllocB uint64
	RSSBytes   int64 // -1 if /proc/self/status could not be read
	RSSReadErr error // non-nil if /proc/self/status read failed
}

// Delta is the resource change from a baseline Snapshot to a later one.
type Delta struct {
	Goroutines   int
	OpenFDs      int
	HeapAllocB   int64
	RSSBytes     int64
	NewFDs       []string // sorted "fd N -> target" entries opened since baseline
	ChangedFDs   []string // sorted "fd N -> new (was old)" recycled FD entries
	ClosedFDs    []string // sorted "fd N -> target" baseline entries closed since baseline
	FDProbeErr   error    // non-nil if /proc/self/fd succeeded at baseline but failed later
	RSSProbeErr  error    // non-nil if /proc/self/status succeeded at baseline but failed later
	RSSAvailable bool

	newFDTargets     []string
	changedFDTargets []string
}

// LeakOptions configures settle timing and tolerances for LeakProbe.Check.
type LeakOptions struct {
	SettleTimeout     time.Duration     // max time to poll for transient cleanup (default 500ms)
	SettleInterval    time.Duration     // poll interval during settle (default 10ms)
	SlackGoroutines   int               // allowed net goroutine growth (default 0)
	SlackFDs          int               // allowed net open-FD growth and unallowed residual new/changed FDs (default 0)
	AllowChangedFDs   bool              // if true, recycled FD numbers whose targets changed do not count as leaks
	AllowFDTarget     func(string) bool // optional predicate exempting expected persistent FD targets from leak checks
	MaxRSSGrowthBytes int64             // if > 0, fail if RSS grew by more than this
}

// DefaultLeakOptions returns strict zero-leak tolerances with a 500ms settle window.
func DefaultLeakOptions() LeakOptions {
	return LeakOptions{
		SettleTimeout:   500 * time.Millisecond,
		SettleInterval:  10 * time.Millisecond,
		SlackGoroutines: 0,
		SlackFDs:        0,
	}
}

func (o LeakOptions) normalized() LeakOptions {
	if o.SettleTimeout <= 0 {
		o.SettleTimeout = 500 * time.Millisecond
	}
	if o.SettleInterval <= 0 {
		o.SettleInterval = 10 * time.Millisecond
	}
	return o
}

// TakeSnapshot yields briefly to let already-returning goroutines finish
// without invoking runtime.GC() (forcing GC would trigger *os.File finalizers
// and silently mask real unclosed-FD leaks).
func TakeSnapshot() Snapshot {
	for i := 0; i < 2; i++ {
		runtime.Gosched()
		time.Sleep(2 * time.Millisecond)
	}
	return sampleNow()
}

func sampleNow() Snapshot {
	// Capture open FDs first, before any allocation or runtime introspection.
	fds, targets, fdErr := snapshotFDs()
	rss, rssErr := readRSSBytes()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return Snapshot{
		Goroutines: runtime.NumGoroutine(),
		OpenFDs:    fds,
		FDReadErr:  fdErr,
		FDTargets:  targets,
		HeapAllocB: ms.HeapAlloc,
		RSSBytes:   rss,
		RSSReadErr: rssErr,
	}
}

var (
	readProcFDDir  = os.ReadDir
	readProcFDLink = os.Readlink
)

func snapshotFDs() (int, map[int]string, error) {
	ents, err := readProcFDDir("/proc/self/fd")
	if err != nil {
		return -1, nil, err
	}
	targets := make(map[int]string, len(ents))
	for _, ent := range ents {
		fd, err := strconv.Atoi(ent.Name())
		if err != nil {
			continue
		}
		link, err := readProcFDLink(filepath.Join("/proc/self/fd", ent.Name()))
		if err != nil {
			// The ReadDir directory fd itself closes as ReadDir returns, and
			// short-lived descriptors may disappear between ReadDir and
			// Readlink. Ignore only disappearance (ENOENT/ErrNotExist); fail
			// closed on any unexpected lookup error (#20907).
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
				continue
			}
			return -1, nil, fmt.Errorf("readlink /proc/self/fd/%s: %w", ent.Name(), err)
		}
		targets[fd] = link
	}
	return len(targets), targets, nil
}

func readRSSBytes() (int64, error) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return -1, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err == nil {
				return kb * 1024, nil
			}
		}
	}
	if err := sc.Err(); err != nil {
		return -1, err
	}
	return -1, fmt.Errorf("VmRSS not found in /proc/self/status")
}

// Since computes the growth of s relative to base, including newly opened and
// recycled-target FDs. Fails closed if /proc/self/fd or /proc/self/status was
// readable at baseline but fails afterward (for example under EMFILE).
func (s Snapshot) Since(base Snapshot) Delta {
	d := Delta{
		Goroutines: s.Goroutines - base.Goroutines,
		HeapAllocB: int64(s.HeapAllocB) - int64(base.HeapAllocB),
	}

	if base.OpenFDs >= 0 {
		if s.OpenFDs < 0 {
			if s.FDReadErr != nil {
				d.FDProbeErr = s.FDReadErr
			} else {
				d.FDProbeErr = fmt.Errorf("/proc/self/fd unavailable after baseline")
			}
		} else {
			d.OpenFDs = s.OpenFDs - base.OpenFDs
			var added, changed, closed []int
			for fd, target := range s.FDTargets {
				prev, existed := base.FDTargets[fd]
				if !existed {
					added = append(added, fd)
				} else if prev != target {
					changed = append(changed, fd)
				}
			}
			for fd := range base.FDTargets {
				if _, stillOpen := s.FDTargets[fd]; !stillOpen {
					closed = append(closed, fd)
				}
			}
			sort.Ints(added)
			for _, fd := range added {
				target := s.FDTargets[fd]
				d.NewFDs = append(d.NewFDs, fmt.Sprintf("fd %d -> %s", fd, target))
				d.newFDTargets = append(d.newFDTargets, target)
			}
			sort.Ints(changed)
			for _, fd := range changed {
				target := s.FDTargets[fd]
				d.ChangedFDs = append(d.ChangedFDs, fmt.Sprintf("fd %d -> %s (was %s)", fd, target, base.FDTargets[fd]))
				d.changedFDTargets = append(d.changedFDTargets, target)
			}
			sort.Ints(closed)
			for _, fd := range closed {
				d.ClosedFDs = append(d.ClosedFDs, fmt.Sprintf("fd %d -> %s", fd, base.FDTargets[fd]))
			}
		}
	}

	if base.RSSBytes >= 0 {
		if s.RSSBytes < 0 {
			if s.RSSReadErr != nil {
				d.RSSProbeErr = s.RSSReadErr
			} else {
				d.RSSProbeErr = fmt.Errorf("/proc/self/status unavailable after baseline")
			}
		} else {
			d.RSSBytes = s.RSSBytes - base.RSSBytes
			d.RSSAvailable = true
		}
	}
	return d
}

// Leaked reports whether the delta violates the configured slack/RSS bounds,
// retains unallowed newly opened or recycled FDs (even when offsetting baseline
// FD closures hold net OpenFDs at or below zero, #20392), or failed closed on a
// post-phase /proc read error.
func (d Delta) Leaked(opts LeakOptions) bool {
	if d.FDProbeErr != nil {
		return true
	}
	if opts.MaxRSSGrowthBytes > 0 && d.RSSProbeErr != nil {
		return true
	}
	if d.Goroutines > opts.SlackGoroutines {
		return true
	}
	allowedNew, residual := d.fdCounts(opts)
	if d.OpenFDs-allowedNew > opts.SlackFDs {
		return true
	}
	if residual > opts.SlackFDs {
		return true
	}
	if opts.MaxRSSGrowthBytes > 0 && d.RSSAvailable && d.RSSBytes > opts.MaxRSSGrowthBytes {
		return true
	}
	return false
}

func (d Delta) fdCounts(opts LeakOptions) (allowedNew, residual int) {
	newTargets := d.newFDTargets
	if len(newTargets) != len(d.NewFDs) {
		newTargets = parseFormattedFDTargets(d.NewFDs, false)
	}
	for _, target := range newTargets {
		if opts.AllowFDTarget != nil && opts.AllowFDTarget(target) {
			allowedNew++
			continue
		}
		residual++
	}
	if !opts.AllowChangedFDs {
		changedTargets := d.changedFDTargets
		if len(changedTargets) != len(d.ChangedFDs) {
			changedTargets = parseFormattedFDTargets(d.ChangedFDs, true)
		}
		for _, target := range changedTargets {
			if opts.AllowFDTarget != nil && opts.AllowFDTarget(target) {
				continue
			}
			residual++
		}
	}
	return allowedNew, residual
}

func parseFormattedFDTargets(entries []string, hasWasSuffix bool) []string {
	out := make([]string, len(entries))
	for i, entry := range entries {
		target := entry
		if _, after, ok := strings.Cut(entry, " -> "); ok {
			target = after
		}
		if hasWasSuffix {
			if before, _, ok := strings.Cut(target, " (was "); ok {
				target = before
			}
		}
		out[i] = target
	}
	return out
}

func (d Delta) String() string {
	rssStr := "n/a"
	if d.RSSAvailable {
		rssStr = fmt.Sprintf("%+d KiB", d.RSSBytes/1024)
	}
	return fmt.Sprintf("goroutines %+d, open-fds %+d, heap %+d KiB, rss %s",
		d.Goroutines, d.OpenFDs, d.HeapAllocB/1024, rssStr)
}

func formatRSSKiB(rss int64) string {
	if rss < 0 {
		return "n/a"
	}
	return fmt.Sprintf("%d KiB", rss/1024)
}

// LeakReport holds the outcome of LeakProbe.Check.
type LeakReport struct {
	Before          Snapshot
	After           Snapshot
	Delta           Delta
	Leaked          bool
	GoroutineStacks string
}

// Detail formats a human-readable diagnostic report for test output.
func (r LeakReport) Detail() string {
	var b strings.Builder
	prefix := "no resource leak detected"
	if r.Leaked {
		prefix = "resource leak detected"
	}
	fmt.Fprintf(&b, "%s: %s (before: g=%d fd=%d rss=%s; after: g=%d fd=%d rss=%s)",
		prefix, r.Delta,
		r.Before.Goroutines, r.Before.OpenFDs, formatRSSKiB(r.Before.RSSBytes),
		r.After.Goroutines, r.After.OpenFDs, formatRSSKiB(r.After.RSSBytes),
	)
	if r.Delta.FDProbeErr != nil {
		fmt.Fprintf(&b, "\nfd probe error (fail-closed): %v", r.Delta.FDProbeErr)
	}
	if r.Delta.RSSProbeErr != nil {
		fmt.Fprintf(&b, "\nrss probe error (fail-closed): %v", r.Delta.RSSProbeErr)
	}
	if len(r.Delta.NewFDs) > 0 {
		b.WriteString("\nnewly opened file descriptors:\n  ")
		b.WriteString(strings.Join(r.Delta.NewFDs, "\n  "))
	}
	if len(r.Delta.ChangedFDs) > 0 {
		b.WriteString("\nchanged/recycled file descriptors:\n  ")
		b.WriteString(strings.Join(r.Delta.ChangedFDs, "\n  "))
	}
	if len(r.Delta.ClosedFDs) > 0 {
		b.WriteString("\nclosed baseline file descriptors:\n  ")
		b.WriteString(strings.Join(r.Delta.ClosedFDs, "\n  "))
	}
	if r.GoroutineStacks != "" {
		b.WriteString("\nlive goroutine stacks:\n")
		b.WriteString(r.GoroutineStacks)
	}
	return b.String()
}

// LeakProbe captures a baseline before a test phase and verifies resources
// return to baseline afterward.
type LeakProbe struct {
	baseline Snapshot
	opts     LeakOptions
	sampler  func() Snapshot
	nowFn    func() time.Time
	sleepFn  func(time.Duration)
}

// NewLeakProbe captures a baseline resource snapshot without triggering GC.
func NewLeakProbe(opts ...LeakOptions) *LeakProbe {
	cfg := DefaultLeakOptions()
	if len(opts) > 0 {
		cfg = opts[0].normalized()
	}
	return &LeakProbe{
		baseline: TakeSnapshot(),
		opts:     cfg,
		sampler:  sampleNow,
	}
}

// Baseline returns the initial Snapshot captured by NewLeakProbe.
func (p *LeakProbe) Baseline() Snapshot { return p.baseline }

// Check polls up to SettleTimeout (without invoking runtime.GC, so unreachable
// leaked *os.File descriptors are not silently closed by finalizers) until
// goroutine/FD/RSS counts settle within slack, returning a detailed LeakReport.
func (p *LeakProbe) Check() LeakReport {
	sample := p.sampler
	if sample == nil {
		sample = sampleNow
	}
	nowFn := p.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	sleepFn := p.sleepFn
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	deadline := nowFn().Add(p.opts.SettleTimeout)
	var after Snapshot
	var delta Delta
	for {
		runtime.Gosched()
		after = sample()
		delta = after.Since(p.baseline)
		if !delta.Leaked(p.opts) {
			return LeakReport{
				Before: p.baseline,
				After:  after,
				Delta:  delta,
				Leaked: false,
			}
		}
		// #20910: Bound each sleep by remaining deadline budget and never
		// admit a clean observation first obtained after SettleTimeout.
		remaining := deadline.Sub(nowFn())
		if remaining <= 0 {
			break
		}
		wait := p.opts.SettleInterval
		if wait > remaining {
			wait = remaining
		}
		sleepFn(wait)
		if nowFn().After(deadline) {
			break
		}
	}
	stacks := ""
	if delta.Goroutines > p.opts.SlackGoroutines {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		stacks = string(buf[:n])
	}
	return LeakReport{
		Before:          p.baseline,
		After:           after,
		Delta:           delta,
		Leaked:          true,
		GoroutineStacks: stacks,
	}
}

// AssertNoLeak fails t with a full FD and goroutine stack diff if Check detects
// a resource leak.
func (p *LeakProbe) AssertNoLeak(t testing.TB) {
	t.Helper()
	rep := p.Check()
	if rep.Leaked {
		t.Fatal(rep.Detail())
	}
}
