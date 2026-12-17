package upgrade

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// #20485: ordinary-boot deferred candidate collection (settlePruneOwed) and
// revert-time candidate pruning run inside xpf-kernel-promote.service, whose
// TimeoutStartSec=120 triggers OnFailure=xpf-kernel-promote-failed.service
// (systemctl reboot). An unbounded `apt-get purge` (or slow pre/post
// dpkg-query calls or a contended dpkg lock) could overrun that 120s budget on
// a known-good forwarding boot, causing systemd to kill the unit mid-dpkg and
// reboot the box.
//
// Bound the entire purgeCandidatePayload pass with one shared deadline well
// below TimeoutStartSec=120:
//   - kernelAptPurgeBudget (55s) covers pre-purge dpkg-query, apt-get purge,
//     and post-purge dpkg-query together;
//   - pass `-o DPkg::Lock::Timeout=0` so a contended dpkg lock fails fast
//     without blocking or opening a partial dpkg transaction;
//   - run apt-get in its own process group (Setpgid: true), send SIGTERM to
//     -pgid first, and send SIGKILL to -pgid after kernelAptPurgeGrace (10s)
//     or after leader exit on cancellation so orphaned dpkg/hook children never
//     survive under RemainAfterExit=yes;
//   - worst-case wall-clock bound (55s + 10s = 65s) leaves 55s of headroom
//     inside TimeoutStartSec=120 so Promote() returns a non-zero infra error,
//     xpf-kernel-promote maps it to exit 0 (NO OnFailure reboot), and the
//     prune-owed sidecar stays intact for retry on the next ordinary boot.
var (
	kernelAptPurgeTimeout     = 55 * time.Second
	kernelAptPurgeGrace       = 10 * time.Second
	kernelAptGetBin           = "apt-get"
	kernelAptPurgeOutputLimit = 64 * 1024
)

// boundedTailBuffer drains unbounded child stdout/stderr streams while keeping
// at most limit trailing bytes and counting omitted prefix bytes (#20926).
type boundedTailBuffer struct {
	mu      sync.Mutex
	limit   int
	buf     []byte
	omitted int64
}

func newBoundedTailBuffer(limit int) *boundedTailBuffer {
	if limit <= 0 {
		limit = 64 * 1024
	}
	return &boundedTailBuffer{limit: limit}
}

func (b *boundedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if n == 0 {
		return 0, nil
	}
	if n >= b.limit {
		b.omitted += int64(len(b.buf) + (n - b.limit))
		b.buf = append(b.buf[:0], p[n-b.limit:]...)
		return n, nil
	}
	if excess := len(b.buf) + n - b.limit; excess > 0 {
		b.omitted += int64(excess)
		copy(b.buf, b.buf[excess:])
		b.buf = b.buf[:len(b.buf)-excess]
	}
	b.buf = append(b.buf, p...)
	return n, nil
}

func (b *boundedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	tail := strings.TrimSpace(string(b.buf))
	if b.omitted == 0 {
		return tail
	}
	if tail == "" {
		return fmt.Sprintf("... (%d bytes omitted)", b.omitted)
	}
	return fmt.Sprintf("... (%d bytes omitted) ...\n%s", b.omitted, tail)
}

func (s *realKernelSystem) pkgInstalledCtx(ctx context.Context, pkg string) (bool, error) {
	if s.pkgInstalledFn != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return s.pkgInstalledFn(pkg)
	}
	status, err := dpkgStatusWordCtx(ctx, pkg)
	if err != nil {
		return false, err
	}
	return dpkgStatusInstalled(status), nil
}

func dpkgStatusWordCtx(ctx context.Context, pkg string) (string, error) {
	callCtx, cancel := context.WithTimeout(ctx, kernelNVRAMTimeout)
	defer cancel()
	out, err := captureCmdContext(callCtx, "dpkg-query", "-W", "-f=${db:Status-Status}", pkg)
	if err != nil {
		if dpkgQueryAbsent(err) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func captureCmdContext(ctx context.Context, name string, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	out := newBoundedTailBuffer(kernelAptPurgeOutputLimit)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%s %s: timed out: %w (command error: %v, output: %s)",
				name, strings.Join(args, " "), ctx.Err(), err, strings.TrimSpace(out.String()))
		}
		return "", fmt.Errorf("%s %s: %w (output: %s)", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

func (s *realKernelSystem) aptGetPurgeCmd(ctx context.Context, args ...string) error {
	if s.aptGetFn != nil {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("apt-get %s: %w", strings.Join(args, " "), err)
		}
		return s.aptGetFn(args...)
	}
	return aptGetWithContext(ctx, kernelAptPurgeGrace, args...)
}

func aptGetWithContext(ctx context.Context, grace time.Duration, args ...string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("apt-get %s: budget expired before start: %w", strings.Join(args, " "), err)
	}
	cmd := exec.Command(kernelAptGetBin, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := newBoundedTailBuffer(kernelAptPurgeOutputLimit)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("apt-get %s: %w", strings.Join(args, " "), err)
	}
	pgid := cmd.Process.Pid

	waitDone := make(chan struct{})
	killerDone := make(chan struct{})
	go func() {
		defer close(killerDone)
		select {
		case <-ctx.Done():
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
			timer := time.NewTimer(grace)
			defer timer.Stop()
			select {
			case <-waitDone:
				// Leader exited after SIGTERM; reap any lingering children in
				// the process group before returning so nothing outlives the
				// unit under RemainAfterExit=yes.
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			case <-timer.C:
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
		case <-waitDone:
		}
	}()

	err := cmd.Wait()
	close(waitDone)
	<-killerDone

	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("apt-get %s: timed out (deferred for next boot): %w (command error: %v, output: %s)",
				strings.Join(args, " "), ctx.Err(), err, strings.TrimSpace(out.String()))
		}
		return fmt.Errorf("apt-get %s: %w (output: %s)", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	if ctx.Err() != nil {
		return fmt.Errorf("apt-get %s: timed out (deferred for next boot): %w", strings.Join(args, " "), ctx.Err())
	}
	return nil
}
