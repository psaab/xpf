package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// #20485: candidate package purge inside xpf-kernel-promote.service must be
// bounded comfortably inside TimeoutStartSec=120 (with DPkg::Lock::Timeout=0
// and graceful SIGTERM cancellation) so a slow purge or busy dpkg lock on an
// ordinary boot never triggers systemd's OnFailure reboot and always leaves
// retryable purge debt intact.

func TestKernelAptPurgeBudgetFitsWithinPromoteUnitTimeout20485(t *testing.T) {
	const unitTimeout = 120 * time.Second
	if kernelAptPurgeTimeout <= 0 || kernelAptPurgeGrace <= 0 {
		t.Fatalf("purge timeout/grace must be positive: timeout=%s grace=%s", kernelAptPurgeTimeout, kernelAptPurgeGrace)
	}
	if total := kernelAptPurgeTimeout + kernelAptPurgeGrace; total > 65*time.Second || total >= unitTimeout {
		t.Fatalf("worst-case purge bound %s (%s + %s) leaves insufficient headroom under promote unit TimeoutStartSec=%s",
			total, kernelAptPurgeTimeout, kernelAptPurgeGrace, unitTimeout)
	}
}

func TestPurgeCandidatePayloadBoundsSlowAptGetAndKillsProcessGroup20485(t *testing.T) {
	root := t.TempDir()
	const (
		knownGood = "6.14.0-10-generic"
		cand      = "6.14.0-11-generic"
	)
	modulesDir := filepath.Join(root, "lib", "modules", cand)
	if err := os.MkdirAll(modulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	argsLog := filepath.Join(root, "apt-args.txt")
	sigLog := filepath.Join(root, "apt-sig.txt")
	childPIDFile := filepath.Join(root, "child.pid")
	stub := filepath.Join(root, "fake-apt-get")
	// Spawn a real child that ignores SIGTERM (modeling a wedged dpkg/hook)
	// while the parent records SIGTERM and exits: process-group SIGKILL must
	// reap the child before PurgeCandidatePackages returns.
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argsLog + "'\n" +
		"sh -c 'trap \"\" TERM; echo $$ > \"" + childPIDFile + "\"; sleep 30' &\n" +
		"while [ ! -s '" + childPIDFile + "' ]; do sleep 0.01; done\n" +
		"trap 'printf SIGTERM > \"" + sigLog + "\"; exit 143' TERM\n" +
		"sleep 30 &\n" +
		"wait $!\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	origBin, origTimeout, origGrace := kernelAptGetBin, kernelAptPurgeTimeout, kernelAptPurgeGrace
	kernelAptGetBin = stub
	kernelAptPurgeTimeout = 200 * time.Millisecond
	kernelAptPurgeGrace = 300 * time.Millisecond
	t.Cleanup(func() {
		kernelAptGetBin = origBin
		kernelAptPurgeTimeout = origTimeout
		kernelAptPurgeGrace = origGrace
	})

	sys := &realKernelSystem{
		fsRoot:          root,
		runningKernelFn: func() (string, error) { return knownGood, nil },
		pkgInstalledFn:  func(pkg string) (bool, error) { return pkg == "linux-image-"+cand, nil },
		// aptGetFn nil: exercise the real bounded process-group path.
	}

	start := time.Now()
	err := sys.PurgeCandidatePackages(cand)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("PurgeCandidatePackages succeeded despite sleeping apt-get; want timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("PurgeCandidatePackages err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("PurgeCandidatePackages took %s, expected bounded cancellation near 200ms", elapsed)
	}

	rawArgs, aerr := os.ReadFile(argsLog)
	if aerr != nil {
		t.Fatalf("read apt args log: %v", aerr)
	}
	if !strings.Contains(string(rawArgs), "DPkg::Lock::Timeout=0") {
		t.Errorf("apt-get purge args missing DPkg::Lock::Timeout=0:\n%s", string(rawArgs))
	}
	rawSig, serr := os.ReadFile(sigLog)
	if serr != nil || strings.TrimSpace(string(rawSig)) != "SIGTERM" {
		t.Errorf("expected graceful SIGTERM before kill, got %q (err=%v)", string(rawSig), serr)
	}
	// Verify the spawned child process is dead (reaped by -pgid SIGKILL).
	rawPID, perr := os.ReadFile(childPIDFile)
	if perr != nil {
		t.Fatalf("read child pid file: %v", perr)
	}
	childPID, perr := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if perr != nil || childPID <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(rawPID), perr)
	}
	deadline := time.Now().Add(1 * time.Second)
	for {
		if kerr := syscall.Kill(childPID, 0); errors.Is(kerr, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
			t.Fatalf("orphaned child process %d survived apt-get purge timeout", childPID)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Candidate payload must NOT be swept when purge timed out.
	if _, serr := os.Stat(modulesDir); serr != nil {
		t.Errorf("/lib/modules/%s was swept despite timed-out purge: %v", cand, serr)
	}
}

type slowPruneKernelSys20485 struct {
	*fakeKernelSystem
	pruneErr error
}

func (s *slowPruneKernelSys20485) PruneInactiveSlot(slot, knownGood, cand string) error {
	if s.pruneErr != nil {
		return s.pruneErr
	}
	return s.fakeKernelSystem.PruneInactiveSlot(slot, knownGood, cand)
}

func TestOrdinaryBootSlowPurgeKeepsPruneOwedForRetryWithoutRevert20485(t *testing.T) {
	const (
		knownGood = "6.14.0-10-generic"
		cand      = "6.14.0-11-generic"
	)
	dir := t.TempDir()
	base := newFakeKernelSystem()
	base.running = knownGood
	base.selectors[SlotA] = knownGood
	base.selectors[SlotB] = knownGood
	fs := &slowPruneKernelSys20485{
		fakeKernelSystem: base,
		pruneErr:         context.DeadlineExceeded,
	}

	r, err := NewKernelRunner(KernelConfig{
		JournalPath: filepath.Join(dir, "kernel-upgrade.journal"),
		Sys:         fs,
	})
	if err != nil {
		t.Fatalf("NewKernelRunner: %v", err)
	}
	r.recordPruneOwed(&KernelJournal{
		InactiveSlot:     SlotB,
		CandidateVersion: cand,
		KnownGoodVersion: knownGood,
	})

	// Ordinary boot with timed-out purge: returns infra error (NOT Reverted, so
	// xpf-kernel-promote maps it to exit 0 without reboot) and retains debt.
	outcome, err := r.Promote()
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Promote() err = %v, want context.DeadlineExceeded", err)
	}
	if outcome.Outcome == RollOutcomeReverted {
		t.Fatal("ordinary-boot purge timeout must not set outcome.Outcome=reverted")
	}
	rec, rerr := r.readPruneOwed()
	if rerr != nil || rec.CandidateVersion != cand {
		t.Fatalf("prune-owed lost after purge timeout: rec=%+v err=%v", rec, rerr)
	}

	// Next ordinary boot retries and discharges the debt cleanly.
	fs.pruneErr = nil
	outcome, err = r.Promote()
	if err != nil {
		t.Fatalf("retry Promote() err = %v, want nil", err)
	}
	if outcome.Outcome == RollOutcomeReverted {
		t.Fatal("ordinary-boot retry must not set outcome.Outcome=reverted")
	}
	rec, rerr = r.readPruneOwed()
	if rerr != nil || rec.CandidateVersion != "" {
		t.Fatalf("prune-owed not cleared after successful retry: rec=%+v err=%v", rec, rerr)
	}
}
