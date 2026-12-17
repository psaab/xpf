package fwdstatus

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// #20797: When a userspace StatusProvider returns an error, Build must retain
// userspace backend identity (CPUModeUserspaceUnavailable) so Format renders
// Unknown with unavailable worker telemetry rather than the retired eBPF text.
func TestBuildAndFormat_UserspaceStatusUnavailableNoEBPFText(t *testing.T) {
	dp := &fakeUserspaceDP{
		fakeDP: fakeDP{loaded: true},
		err:    errors.New("helper not yet started"),
	}
	fs, err := Build(dp, freshProcReader(), time.Now(), SamplerSnapshot{})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if fs.State != StateUnknown {
		t.Fatalf("State = %q, want Unknown", fs.State)
	}
	if fs.WorkerCPUMode != CPUModeUserspaceUnavailable {
		t.Fatalf("WorkerCPUMode = %v, want CPUModeUserspaceUnavailable", fs.WorkerCPUMode)
	}
	out := Format(fs)
	if strings.Contains(out, "eBPF path") {
		t.Fatalf("userspace Status() failure must not report eBPF path:\n%s", out)
	}
	if !strings.Contains(out, "unavailable") {
		t.Fatalf("expected unavailable worker telemetry in Format output:\n%s", out)
	}

	// Control: genuine non-StatusProvider legacy adapter keeps eBPF text.
	legacyFS, _ := Build(&fakeDP{loaded: true}, freshProcReader(), time.Now(), SamplerSnapshot{})
	if legacyFS.WorkerCPUMode != CPUModeEBPFNoWorkers {
		t.Fatalf("legacy WorkerCPUMode = %v, want CPUModeEBPFNoWorkers", legacyFS.WorkerCPUMode)
	}
	if legacyOut := Format(legacyFS); !strings.Contains(legacyOut, "eBPF path has no worker threads") {
		t.Fatalf("legacy backend should retain eBPF path label:\n%s", legacyOut)
	}
}

// #20625: After a long sampling gap (e.g. samples only at 0s and 90s), the
// 5s and 1m windows must NOT reuse the 0s predecessor and mislabel a 90s
// average as a 5s/1m rate. Adding properly spaced samples at 30s and 85s
// yields distinct, valid 1m and 5s rates.
func TestComputeCPUWindowsRejectsStaleWindowStartAfterGap(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

	// Only 0s and 90s samples: 45 CPU-seconds over 90s -> 50% over 90s, but
	// neither 5s (target 85s) nor 1m (target 30s) nor 5m has a valid start.
	gapSnap := SamplerSnapshot{
		Now: t0.Add(90 * time.Second),
		Samples: []cpuSample{
			{wall: t0, daemonCPUNs: 0, workerWallNs: 0, workerThreadNs: 0},
			{wall: t0.Add(90 * time.Second), daemonCPUNs: 45 * 1e9, workerWallNs: 90 * 1e9, workerThreadNs: 45 * 1e9},
		},
	}
	_, _, dValid, wValid := computeCPUWindows(gapSnap)
	for i := 0; i < numCPUWindows; i++ {
		if dValid[i] || wValid[i] {
			t.Fatalf("window %d unexpectedly valid after 90s gap: dValid=%v wValid=%v", i, dValid, wValid)
		}
	}

	// Add samples at 30s and 85s: trailing 5s is idle (0%), trailing 1m is 25%.
	coveredSnap := SamplerSnapshot{
		Now: t0.Add(90 * time.Second),
		Samples: []cpuSample{
			{wall: t0, daemonCPUNs: 0, workerWallNs: 0, workerThreadNs: 0},
			{wall: t0.Add(30 * time.Second), daemonCPUNs: 30 * 1e9, workerWallNs: 30 * 1e9, workerThreadNs: 30 * 1e9},
			{wall: t0.Add(85 * time.Second), daemonCPUNs: 45 * 1e9, workerWallNs: 85 * 1e9, workerThreadNs: 45 * 1e9},
			{wall: t0.Add(90 * time.Second), daemonCPUNs: 45 * 1e9, workerWallNs: 90 * 1e9, workerThreadNs: 45 * 1e9},
		},
	}
	dPct, wPct, dValid, wValid := computeCPUWindows(coveredSnap)
	if !dValid[CPUWindow5s] || !dValid[CPUWindow1m] || dValid[CPUWindow5m] {
		t.Fatalf("covered dValid = %v, want [true true false]", dValid)
	}
	if !wValid[CPUWindow5s] || !wValid[CPUWindow1m] || wValid[CPUWindow5m] {
		t.Fatalf("covered wValid = %v, want [true true false]", wValid)
	}
	if math.Abs(dPct[CPUWindow5s]-0.0) > 1e-6 || math.Abs(wPct[CPUWindow5s]-0.0) > 1e-6 {
		t.Fatalf("5s window = (daemon %.2f%%, worker %.2f%%), want (0%%, 0%%)", dPct[CPUWindow5s], wPct[CPUWindow5s])
	}
	if math.Abs(dPct[CPUWindow1m]-25.0) > 1e-6 || math.Abs(wPct[CPUWindow1m]-25.0) > 1e-6 {
		t.Fatalf("1m window = (daemon %.2f%%, worker %.2f%%), want (25%%, 25%%)", dPct[CPUWindow1m], wPct[CPUWindow1m])
	}
}

// #20802: A cgroup memory.max read/parse error must leave HeapPercentValid=false
// rather than falling back to host MemTotal and reporting an unqualified ratio.
// Confirmed "max" and finite limits must continue working.
func TestBuild_CgroupMemoryMaxErrorDoesNotFallbackToHostMemTotal(t *testing.T) {
	// 512 MiB RSS, 64 GiB host MemTotal.
	pages512MiB := uint64(512*1024*1024) / uint64(pageSize())
	const memTotal64GiB = 64 * 1024 * 1024 * 1024
	const cgroup1GiB = 1024 * 1024 * 1024

	// 1. Read error -> HeapPercentValid must be false (omitted).
	procErr := freshProcReader()
	procErr.selfStatm = ProcSelfStatm{ResidentPages: pages512MiB}
	procErr.memInfo = ProcMemInfo{MemTotalBytes: memTotal64GiB}
	procErr.cgroupErr = errors.New("permission denied reading memory.max")
	fsErr, err := Build(&fakeDP{loaded: true}, procErr, time.Now(), SamplerSnapshot{})
	if err != nil {
		t.Fatalf("Build(cgroup err): %v", err)
	}
	if fsErr.HeapPercentValid {
		t.Fatalf("HeapPercentValid=true (%.4f%%) on cgroup read error; want false (#20802)", fsErr.HeapPercent)
	}

	// 2. Confirmed unlimited (0, nil) -> falls back to host MemTotal (0.78125%).
	procMax := freshProcReader()
	procMax.selfStatm = ProcSelfStatm{ResidentPages: pages512MiB}
	procMax.memInfo = ProcMemInfo{MemTotalBytes: memTotal64GiB}
	procMax.cgroupMax = 0
	fsMax, _ := Build(&fakeDP{loaded: true}, procMax, time.Now(), SamplerSnapshot{})
	if !fsMax.HeapPercentValid || math.Abs(fsMax.HeapPercent-0.78125) > 0.01 {
		t.Fatalf("confirmed unlimited: valid=%v pct=%.5f, want true / ~0.78125", fsMax.HeapPercentValid, fsMax.HeapPercent)
	}

	// 3. Finite limit (1 GiB) -> 50%.
	procFinite := freshProcReader()
	procFinite.selfStatm = ProcSelfStatm{ResidentPages: pages512MiB}
	procFinite.memInfo = ProcMemInfo{MemTotalBytes: memTotal64GiB}
	procFinite.cgroupMax = cgroup1GiB
	fsFinite, _ := Build(&fakeDP{loaded: true}, procFinite, time.Now(), SamplerSnapshot{})
	if !fsFinite.HeapPercentValid || math.Abs(fsFinite.HeapPercent-50.0) > 0.01 {
		t.Fatalf("finite limit: valid=%v pct=%.5f, want true / 50.0", fsFinite.HeapPercentValid, fsFinite.HeapPercent)
	}

	// 4. OS reader helper: unreadable memory.max (directory instead of file) returns error;
	// explicit "max" returns (0, nil); finite number returns (N, nil).
	tmp := t.TempDir()
	procCg := filepath.Join(tmp, "cgroup")
	if err := os.WriteFile(procCg, []byte("0::/svc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cgRoot := filepath.Join(tmp, "sys")
	svcDir := filepath.Join(cgRoot, "svc")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Put a directory at memory.max so ReadFile fails with EISDIR (non-ENOENT error).
	if err := os.Mkdir(filepath.Join(svcDir, "memory.max"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readCgroupMemoryMaxFrom(procCg, cgRoot); err == nil {
		t.Fatal("readCgroupMemoryMaxFrom on unreadable memory.max returned nil error, want non-nil (#20802)")
	}
	_ = os.Remove(filepath.Join(svcDir, "memory.max"))
	if err := os.WriteFile(filepath.Join(svcDir, "memory.max"), []byte("max\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if v, err := readCgroupMemoryMaxFrom(procCg, cgRoot); err != nil || v != 0 {
		t.Fatalf("explicit max: (%d, %v), want (0, nil)", v, err)
	}
	if err := os.WriteFile(filepath.Join(svcDir, "memory.max"), []byte("1073741824\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if v, err := readCgroupMemoryMaxFrom(procCg, cgRoot); err != nil || v != cgroup1GiB {
		t.Fatalf("finite 1GiB: (%d, %v), want (%d, nil)", v, err, cgroup1GiB)
	}
}
