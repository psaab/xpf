package fwdstatus

// #10842: the sampler presented aged/held data as current. CPU windows
// anchored to the newest SAMPLE wall and ignored Snapshot.Now, so after
// a sampler stall the last pre-stall 5s/1m/5m windows rendered as
// current indefinitely. Worker telemetry misses held both counters and
// the dead interval was silently averaged into live windows.

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

// A snapshot whose newest sample is 30s old must render every window
// invalid — the pre-stall values are history, not current state.
func TestComputeCPUWindows_StaleSnapshotInvalid10842(t *testing.T) {
	base := time.Unix(2_000_000, 0)
	snap := buildSnapshot(base, 400, 500_000_000, 800_000_000, 2)
	snap.Now = base.Add(30 * time.Second) // sampler stalled 30s ago
	_, _, dValid, wValid := computeCPUWindows(snap)
	for i, label := range []string{"5s", "1m", "5m"} {
		if dValid[i] {
			t.Errorf("stale snapshot: daemon %s should be invalid", label)
		}
		if wValid[i] {
			t.Errorf("stale snapshot: worker %s should be invalid", label)
		}
	}
}

// Boundary: age == 2x interval is still usable, age > 2x is stale.
func TestComputeCPUWindows_StaleBoundary10842(t *testing.T) {
	base := time.Unix(2_000_000, 0)
	snap := buildSnapshot(base, 400, 500_000_000, 800_000_000, 2)
	snap.Now = base.Add(2 * SampleInterval)
	if _, _, dValid, _ := computeCPUWindows(snap); !dValid[CPUWindow5s] {
		t.Error("age == 2x interval: daemon 5s should still be valid")
	}
	snap.Now = base.Add(2*SampleInterval + time.Nanosecond)
	_, _, dValid, wValid := computeCPUWindows(snap)
	for i, label := range []string{"5s", "1m", "5m"} {
		if dValid[i] {
			t.Errorf("age > 2x interval: daemon %s should be invalid", label)
		}
		if wValid[i] {
			t.Errorf("age > 2x interval: worker %s should be invalid", label)
		}
	}
}

// A worker-telemetry miss inside an advancing window must invalidate
// the worker windows — not silently average the dead interval into a
// plausible-looking rate. The daemon window over the same span stays
// valid: /proc counters kept advancing through the miss.
func TestComputeCPUWindows_HeldWorkerSampleInvalidatesWorkerOnly10842(t *testing.T) {
	now := time.Now()
	acc := &countingAccessor{cachedHasVal: true}
	s := NewSampler(acc, fixedProcReader{})
	for i := 0; i < 10; i++ {
		acc.status.WorkerRuntime = []userspace.WorkerRuntimeStatus{{
			ThreadCPUNS: uint64(i+1) * 500_000_000,
			WallNS:      uint64(i+1) * 1_000_000_000,
		}}
		// Miss one tick inside the eventual 5s window span.
		acc.cachedHasVal = i != 7
		s.sample(now.Add(time.Duration(i-9) * time.Second))
	}
	snap := s.Snapshot()
	if len(snap.Samples) != 10 {
		t.Fatalf("snapshot has %d samples; want 10", len(snap.Samples))
	}
	_, _, dValid, wValid := computeCPUWindows(snap)
	if !dValid[CPUWindow5s] {
		t.Error("daemon 5s should stay valid across a worker-telemetry miss")
	}
	if wValid[CPUWindow5s] {
		t.Error("worker 5s spans a held sample: should be invalid, not an averaged rate")
	}
}

// The runtime USER_HZ value drives tick conversion, including kernels
// where it is not the common 100 Hz value.
func TestTicksToNanosUsesNon100HZ10842(t *testing.T) {
	if got := ticksToNanosAtHZ(250, 250); got != 1_000_000_000 {
		t.Errorf("250 ticks at 250 Hz = %d ns, want 1s", got)
	}
	if got := ticksToNanosAtHZ(100, 250); got != 400_000_000 {
		t.Errorf("100 ticks at 250 Hz = %d ns, want 400ms", got)
	}
	if got := ticksToNanos(uint64(userHZ)); got != 1_000_000_000 {
		t.Errorf("runtime USER_HZ (%d) conversion = %d ns, want 1s", userHZ, got)
	}
}

// /proc/self/statm reports resident pages, so heap accounting must use
// the runtime page size rather than retain a 4 KiB assumption.
func TestBuildHeapUsesRuntimePageSize10842(t *testing.T) {
	originalPageSize := systemPageSize
	systemPageSize = 16 * 1024
	defer func() { systemPageSize = originalPageSize }()

	proc := freshProcReader()
	proc.selfStatm.ResidentPages = 1
	proc.cgroupMax = uint64(systemPageSize * 100)
	fs, err := Build(nil, proc, time.Now(), SamplerSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	if !fs.HeapPercentValid || fs.HeapPercent != 1 {
		t.Errorf("heap = %v valid=%v with 16 KiB pages, want 1%% valid",
			fs.HeapPercent, fs.HeapPercentValid)
	}
}

func TestBuildRendersStaleCPUAsInvalidAndAnnotated10842(t *testing.T) {
	base := time.Unix(2_000_000, 0)
	snap := buildSnapshot(base, 400, 500_000_000, 800_000_000, 2)
	snap.Now = base.Add(30 * time.Second)
	fs, err := Build(nil, freshProcReader(), time.Now(), snap)
	if err != nil {
		t.Fatal(err)
	}
	if !fs.CPUDataStale {
		t.Fatal("Build did not mark the aged snapshot stale")
	}
	for i, valid := range fs.DaemonCPUWindowValid {
		if valid {
			t.Errorf("stale daemon window %d is still marked valid", i)
		}
	}
	out := Format(fs)
	if !contains(out, "Daemon CPU utilization") ||
		!contains(out, "(stale sample)") {
		t.Errorf("stale windows must render invalid with an explicit note:\n%s", out)
	}
}

func TestFormatAnnotatesBusyPollCPUFalsePositive10842(t *testing.T) {
	fs := &ForwardingStatus{WorkerCPUMode: CPUModeWorkers}
	if out := Format(fs); !contains(out, "busy-poll can show ~100% idle") {
		t.Errorf("userspace worker CPU row must annotate busy-poll false-positive:\n%s", out)
	}
}

func TestFormatAnnotatesApproximateSchedulerRate10842(t *testing.T) {
	fs := &ForwardingStatus{UserHZApprox: true}
	if out := Format(fs); !contains(out, "approx: assumes USER_HZ=100") {
		t.Errorf("fallback scheduler rate must be labeled approximate:\n%s", out)
	}
}

type advancingProcReader struct {
	ticks uint64
}

func (p *advancingProcReader) ReadSelfStat() (ProcSelfStat, error) {
	p.ticks += 10
	return ProcSelfStat{UtimeTicks: p.ticks, StimeTicks: 0, StartTimeTicks: 1000}, nil
}
func (*advancingProcReader) ReadSelfStatm() (ProcSelfStatm, error) { return ProcSelfStatm{}, nil }
func (*advancingProcReader) ReadStat() (ProcStat, error)           { return ProcStat{BootTime: 1}, nil }
func (*advancingProcReader) ReadMemInfo() (ProcMemInfo, error) {
	return ProcMemInfo{MemTotalBytes: 1 << 30}, nil
}
func (*advancingProcReader) ReadCgroupMemoryMax() (uint64, error) { return 0, nil }

// #19699: When CachedStatus returns ok=true with HelperStatusStale=true
// (e.g. helper status publication failed past 30s), the sampler must mark
// worker samples held without issuing a Status() RPC. Any worker CPU
// window intersecting the stale span (including a 1m window with earlier
// advancing observations) must be invalid, while daemon CPU windows stay
// valid. Once fresh publication resumes and fills a full window, worker
// CPU windows recover cleanly without resetting or fabricating counters.
func TestComputeCPUWindows_HelperStatusStaleInvalidatesWorkerAndRecovers19699(t *testing.T) {
	base := time.Unix(2_000_000, 0)
	acc := &countingAccessor{cachedHasVal: true}
	proc := &advancingProcReader{}
	s := NewSampler(acc, proc)

	var threadNs, wallNs uint64
	tick := 0
	// Phase 1: 65s of warm, healthy advancing telemetry (5s and 1m valid).
	for i := 0; i < 65; i++ {
		threadNs += 500_000_000
		wallNs += 1_000_000_000
		acc.status = userspace.ProcessStatus{
			PID:               4242,
			HelperStatusStale: false,
			WorkerRuntime:     []userspace.WorkerRuntimeStatus{{ThreadCPUNS: threadNs, WallNS: wallNs}},
		}
		s.sample(base.Add(time.Duration(tick) * time.Second))
		tick++
	}

	snapWarm := s.Snapshot()
	snapWarm.Now = base.Add(time.Duration(tick-1) * time.Second)
	_, wPctWarm, dValidWarm, wValidWarm := computeCPUWindows(snapWarm)
	if !dValidWarm[CPUWindow5s] || !dValidWarm[CPUWindow1m] {
		t.Fatalf("warm daemon windows should be valid: %+v", dValidWarm)
	}
	if !wValidWarm[CPUWindow5s] || !wValidWarm[CPUWindow1m] {
		t.Fatalf("warm worker windows should be valid: %+v", wValidWarm)
	}
	if wPctWarm[CPUWindow1m] < 49.0 || wPctWarm[CPUWindow1m] > 51.0 {
		t.Fatalf("warm worker 1m = %v%%, want ~50%%", wPctWarm[CPUWindow1m])
	}

	// Phase 2: 35s of HelperStatusStale=true with CachedStatus ok=true and
	// frozen counters. The 1m window still spans 25s of pre-stall advancing
	// counters, so without marking stale samples held, 1m would falsely
	// remain valid with the pre-stall rate.
	for i := 0; i < 35; i++ {
		acc.status = userspace.ProcessStatus{
			PID:               4242,
			HelperStatusStale: true,
			WorkerRuntime:     []userspace.WorkerRuntimeStatus{{ThreadCPUNS: threadNs, WallNS: wallNs}},
		}
		s.sample(base.Add(time.Duration(tick) * time.Second))
		tick++
	}

	if acc.statusCalls != 0 {
		t.Fatalf("Sampler must never call Status() RPC (#3970); got %d calls", acc.statusCalls)
	}

	snapStale := s.Snapshot()
	snapStale.Now = base.Add(time.Duration(tick-1) * time.Second)
	_, _, dValidStale, wValidStale := computeCPUWindows(snapStale)
	if !dValidStale[CPUWindow5s] || !dValidStale[CPUWindow1m] {
		t.Fatalf("daemon windows must remain valid during helper staleness: %+v", dValidStale)
	}
	if wValidStale[CPUWindow5s] || wValidStale[CPUWindow1m] || wValidStale[CPUWindow5m] {
		t.Fatalf("worker windows spanning HelperStatusStale must be invalid: %+v", wValidStale)
	}
	fsStale, err := Build(nil, freshProcReader(), base, snapStale)
	if err != nil {
		t.Fatalf("Build during stale phase: %v", err)
	}
	if fsStale.WorkerCPUWindowValid[CPUWindow1m] {
		t.Fatal("Build reported worker 1m window valid while HelperStatusStale was inside the window")
	}
	if !fsStale.DaemonCPUWindowValid[CPUWindow1m] {
		t.Fatal("Build invalidated daemon 1m window during HelperStatusStale")
	}

	// Phase 3: Fresh publication resumes with advancing counters (25% worker CPU).
	// After 6 fresh samples (spanning 5s), 5s recovers while 1m still intersects
	// the stale period and stays invalid.
	for i := 0; i < 6; i++ {
		threadNs += 250_000_000
		wallNs += 1_000_000_000
		acc.status = userspace.ProcessStatus{
			PID:               4242,
			HelperStatusStale: false,
			WorkerRuntime:     []userspace.WorkerRuntimeStatus{{ThreadCPUNS: threadNs, WallNS: wallNs}},
		}
		s.sample(base.Add(time.Duration(tick) * time.Second))
		tick++
	}
	snapRecover5s := s.Snapshot()
	snapRecover5s.Now = base.Add(time.Duration(tick-1) * time.Second)
	_, wPct5s, _, wValid5s := computeCPUWindows(snapRecover5s)
	if !wValid5s[CPUWindow5s] {
		t.Fatal("worker 5s should recover after 5s of fresh unheld samples")
	}
	if wPct5s[CPUWindow5s] < 24.0 || wPct5s[CPUWindow5s] > 26.0 {
		t.Fatalf("recovered worker 5s = %v%%, want ~25%%", wPct5s[CPUWindow5s])
	}
	if wValid5s[CPUWindow1m] {
		t.Fatal("worker 1m must remain invalid while it still intersects stale samples")
	}

	// Continue fresh samples until a full 1m window is clear of stale samples.
	for i := 0; i < 55; i++ {
		threadNs += 250_000_000
		wallNs += 1_000_000_000
		acc.status = userspace.ProcessStatus{
			PID:               4242,
			HelperStatusStale: false,
			WorkerRuntime:     []userspace.WorkerRuntimeStatus{{ThreadCPUNS: threadNs, WallNS: wallNs}},
		}
		s.sample(base.Add(time.Duration(tick) * time.Second))
		tick++
	}
	snapRecover1m := s.Snapshot()
	snapRecover1m.Now = base.Add(time.Duration(tick-1) * time.Second)
	_, wPct1m, _, wValid1m := computeCPUWindows(snapRecover1m)
	if !wValid1m[CPUWindow1m] {
		t.Fatal("worker 1m should recover after 60s of fresh unheld samples")
	}
	if wPct1m[CPUWindow1m] < 24.0 || wPct1m[CPUWindow1m] > 26.0 {
		t.Fatalf("recovered worker 1m = %v%%, want ~25%%", wPct1m[CPUWindow1m])
	}
}
