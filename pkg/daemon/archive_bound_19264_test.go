package daemon

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func waitPIDFile19264(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			s := strings.TrimSpace(string(raw))
			if s != "" {
				pid, parseErr := strconv.Atoi(s)
				if parseErr == nil && pid > 0 {
					return pid
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for PID file %s", path)
	return 0
}

func stageKnownHostsAndSource19264(t *testing.T, knownHostsLine string) (knownHosts, srcPath string) {
	t.Helper()
	dir := t.TempDir()
	knownHosts = filepath.Join(dir, "ssh_known_hosts")
	if err := os.WriteFile(knownHosts, []byte(knownHostsLine), 0o600); err != nil {
		t.Fatalf("write known hosts: %v", err)
	}
	oldKnownHosts := sshKnownHostsPath
	sshKnownHostsPath = knownHosts
	t.Cleanup(func() { sshKnownHostsPath = oldKnownHosts })

	srcPath = filepath.Join(dir, "xpf.conf")
	if err := os.WriteFile(srcPath, []byte("system { host-name bounded-19264; }\n"), 0o600); err != nil {
		t.Fatalf("write source config: %v", err)
	}
	return knownHosts, srcPath
}

// TestScpArchiveTransfer19264ProcessGroupKillsForkedChildOnCancel proves that
// cancelling scpArchiveTransfer sends SIGKILL to the entire process group
// (Setpgid + kill -pid), tearing down forked children (such as scp's ssh child)
// that inherit stdout/stderr pipes rather than leaving CombinedOutput blocked.
func TestScpArchiveTransfer19264ProcessGroupKillsForkedChildOnCancel(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	childPIDFile := filepath.Join(dir, "child.pid")
	script := `#!/bin/sh
sleep 60 &
child=$!
printf '%s\n' "$child" > "$FAKE_SCP_CHILD_PID"
wait "$child"
`
	if err := os.WriteFile(filepath.Join(binDir, "scp"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake scp: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_SCP_CHILD_PID", childPIDFile)

	_, srcPath := stageKnownHostsAndSource19264(t, "archive.example ssh-ed25519 trusted-key\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- scpArchiveTransfer(ctx, srcPath, "scp://archive.example:/configs")
	}()

	childPID := waitPIDFile19264(t, childPIDFile)
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

	if err := syscall.Kill(childPID, 0); err != nil {
		t.Fatalf("expected forked child pid %d to be alive before cancel: %v", childPID, err)
	}

	cancelAt := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("scpArchiveTransfer succeeded after cancellation, want error")
		}
		if elapsed := time.Since(cancelAt); elapsed > 2*time.Second {
			t.Fatalf("scpArchiveTransfer took %v after cancel; process-group kill should return promptly", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("scpArchiveTransfer hung after cancel (forked child held pipe open)")
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(childPID, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("forked child pid %d survived process-group kill after cancel", childPID)
}

// TestScpArchiveTransfer19264WaitDelayBoundsDetachedPipeHolder proves WaitDelay
// caps CombinedOutput's pipe-drain wait even when a grandchild escapes the
// process group (via setsid) while keeping stdout/stderr open.
func TestScpArchiveTransfer19264WaitDelayBoundsDetachedPipeHolder(t *testing.T) {
	oldWaitDelay := scpArchiveWaitDelay
	scpArchiveWaitDelay = 200 * time.Millisecond
	t.Cleanup(func() { scpArchiveWaitDelay = oldWaitDelay })

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	detachedPIDFile := filepath.Join(dir, "detached.pid")
	script := `#!/bin/sh
setsid sh -c 'printf "%s\n" "$$" > "$FAKE_SCP_DETACHED_PID"; exec sleep 30' </dev/null &
exec sleep 30
`
	if err := os.WriteFile(filepath.Join(binDir, "scp"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake scp: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_SCP_DETACHED_PID", detachedPIDFile)

	_, srcPath := stageKnownHostsAndSource19264(t, "archive.example ssh-ed25519 trusted-key\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- scpArchiveTransfer(ctx, srcPath, "scp://archive.example:/configs")
	}()

	detachedPID := waitPIDFile19264(t, detachedPIDFile)
	t.Cleanup(func() {
		_ = syscall.Kill(-detachedPID, syscall.SIGKILL)
		_ = syscall.Kill(detachedPID, syscall.SIGKILL)
	})

	cancelAt := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("scpArchiveTransfer succeeded after cancellation, want error")
		}
		if elapsed := time.Since(cancelAt); elapsed > 2*time.Second {
			t.Fatalf("scpArchiveTransfer took %v after cancel; WaitDelay=%v must bound pipe drain", elapsed, scpArchiveWaitDelay)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("scpArchiveTransfer hung past WaitDelay on detached pipe holder")
	}
}

// TestScpArchiveTransfer19264RealOpenSSHStalledTCPBounded exercises the real
// OpenSSH scp binary against a loopback TCP listener that accepts and never
// sends an SSH banner, proving cancellation kills both scp and its forked ssh
// child and closes the TCP socket promptly.
func TestScpArchiveTransfer19264RealOpenSSHStalledTCPBounded(t *testing.T) {
	if _, err := exec.LookPath("scp"); err != nil {
		t.Fatalf("real scp binary required on PATH: %v", err)
	}
	currentUser, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	knownLine := fmt.Sprintf("[127.0.0.1]:%d ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForStalledBannerTest000000000000000\n", port)
	_, srcPath := stageKnownHostsAndSource19264(t, knownLine)
	dest := fmt.Sprintf("scp://%s@127.0.0.1:%d/xpf.conf", currentUser.Username, port)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- scpArchiveTransfer(ctx, srcPath, dest)
	}()

	var conn net.Conn
	select {
	case conn = <-accepted:
		t.Cleanup(func() { _ = conn.Close() })
	case err := <-errCh:
		t.Fatalf("scpArchiveTransfer returned before connecting to stalled TCP listener: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("real scp/ssh never connected to loopback stalled TCP listener")
	}

	cancelAt := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("scpArchiveTransfer succeeded against stalled TCP listener, want error")
		}
		if elapsed := time.Since(cancelAt); elapsed > 3*time.Second {
			t.Fatalf("real scpArchiveTransfer took %v after cancel; want prompt process-group teardown", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("real scpArchiveTransfer hung after cancel against stalled TCP stream")
	}

	// Verify the forked ssh child was actually terminated (its TCP socket closes).
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	for {
		_, readErr := conn.Read(buf)
		if readErr != nil {
			if netErr, ok := readErr.(net.Error); ok && netErr.Timeout() {
				t.Fatalf("forked ssh child kept TCP connection open after cancel: %v", readErr)
			}
			break
		}
	}
}

// TestScpArchiveTransfer19264PreservesSecurityAndTimeoutFlags verifies the
// exact scp argv retains all #10298 host-key pinning / BatchMode / `--`
// guards alongside the new #19264 ConnectTimeout and ServerAlive bounds.
func TestScpArchiveTransfer19264PreservesSecurityAndTimeoutFlags(t *testing.T) {
	knownHosts, argsPath := stageFakeSCP10298(t)
	if err := os.WriteFile(knownHosts, []byte("archive.example ssh-ed25519 trusted-key\n"), 0o600); err != nil {
		t.Fatalf("write known hosts: %v", err)
	}
	srcPath := filepath.Join(t.TempDir(), "xpf.conf")
	if err := os.WriteFile(srcPath, []byte("system { host-name flags-19264; }\n"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dest := "scp://archive.example:/configs"
	t.Setenv("FAKE_SCP_PRESENTED_KEY", "trusted-key")

	if err := scpArchiveTransfer(context.Background(), srcPath, dest); err != nil {
		t.Fatalf("scpArchiveTransfer failed: %v", err)
	}
	raw, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("read captured argv: %v", err)
	}
	got := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	want := []string{
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=3",
		"--", srcPath, dest,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scp argv = %q, want %q", got, want)
	}
}

// TestRemoteArchive19264BlackholedSiteDoesNotStarveHealthySiteAndReassertBounded
// proves that:
//  1. Multiple debt-reassert ticks while a black-holed site is blocked do NOT
//     enqueue duplicate transfers or grow worker concurrency (single-flight).
//  2. Subsequent commits immediately deliver to healthy archive sites without
//     waiting on the black-holed site (no head-of-line starvation).
//  3. Multiple commits arriving while the black-holed site is blocked coalesce
//     into a single follow-up attempt carrying the latest active config.
func TestRemoteArchive19264BlackholedSiteDoesNotStarveHealthySiteAndReassertBounded(t *testing.T) {
	d, _, _, _ := storeWithHost(t, "commit-1")
	const blackholeSite = "scp://user@blackhole.example/archive/"
	const healthySite = "scp://user@healthy.example/archive/"

	if err := d.store.SetFromInput("system archival configuration transfer-on-commit"); err != nil {
		t.Fatalf("enable transfer-on-commit: %v", err)
	}
	if err := d.store.SetFromInput(`system archival configuration archive-sites "` + blackholeSite + `"`); err != nil {
		t.Fatalf("add blackhole site: %v", err)
	}
	if err := d.store.SetFromInput(`system archival configuration archive-sites "` + healthySite + `"`); err != nil {
		t.Fatalf("add healthy site: %v", err)
	}
	if _, err := d.store.Commit(); err != nil {
		t.Fatalf("commit initial archival config: %v", err)
	}

	var blackholeActive atomic.Int32
	var blackholeMaxConcurrent atomic.Int32
	var blackholeCalls atomic.Int32
	blackholeEntered := make(chan string, 8)
	releaseBlackhole := make(chan struct{})
	healthyUploaded := make(chan string, 8)

	d.archiveTransfer = func(_ context.Context, srcPath, dest string) error {
		data, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		if dest == healthySite {
			healthyUploaded <- string(data)
			return nil
		}
		callNum := blackholeCalls.Add(1)
		cur := blackholeActive.Add(1)
		for {
			prev := blackholeMaxConcurrent.Load()
			if cur <= prev || blackholeMaxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer blackholeActive.Add(-1)
		blackholeEntered <- string(data)
		if callNum == 1 {
			<-releaseBlackhole
			return errors.New("simulated blackhole timeout")
		}
		return nil
	}

	d.archiveConfig(d.store.ActiveConfig())

	select {
	case got := <-healthyUploaded:
		if !strings.Contains(got, "commit-1") {
			t.Fatalf("healthy site commit-1 upload = %q, want commit-1", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("healthy site did not complete commit-1 promptly")
	}
	select {
	case got := <-blackholeEntered:
		if !strings.Contains(got, "commit-1") {
			t.Fatalf("blackhole site commit-1 upload = %q, want commit-1", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blackhole site never started commit-1")
	}

	// Drive the debt-reassert loop across >6 ticks while blackholeSite is blocked.
	origInterval := remoteArchiveDebtReassertInterval
	t.Cleanup(func() { remoteArchiveDebtReassertInterval = origInterval })
	remoteArchiveDebtReassertInterval = 10 * time.Millisecond

	reassertCtx, cancelReassert := context.WithCancel(context.Background())
	reassertDone := make(chan struct{})
	go func() {
		d.remoteArchiveDebtReassertLoop(reassertCtx)
		close(reassertDone)
	}()
	t.Cleanup(func() {
		cancelReassert()
		<-reassertDone
	})

	// Explicit synchronous ticks plus real ticker ticks while blocked.
	for i := 0; i < 6; i++ {
		d.reassertRemoteArchiveDebtOnce(reassertCtx, 10*time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)

	if got := blackholeCalls.Load(); got != 1 {
		t.Fatalf("blackhole calls during blocked reassert ticks = %d, want 1 (single-flight)", got)
	}
	if got := blackholeMaxConcurrent.Load(); got != 1 {
		t.Fatalf("blackhole max concurrent transfers = %d, want 1", got)
	}

	// Commit 2 and Commit 3 while blackholeSite is STILL blocked on Commit 1.
	// Healthy site must receive both immediately without starvation.
	for _, host := range []string{"commit-2", "commit-3"} {
		if err := d.store.SetFromInput("system host-name " + host); err != nil {
			t.Fatalf("set host-name %s: %v", host, err)
		}
		if _, err := d.store.Commit(); err != nil {
			t.Fatalf("commit %s: %v", host, err)
		}
		d.archiveConfig(d.store.ActiveConfig())
		select {
		case got := <-healthyUploaded:
			if !strings.Contains(got, host) {
				t.Fatalf("healthy site upload = %q, want %s", got, host)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("healthy site starved by blackholed site on %s", host)
		}
	}

	if got := blackholeCalls.Load(); got != 1 {
		t.Fatalf("blackhole started overlapping transfer while blocked: calls = %d, want 1", got)
	}

	// Stop reassert loop before releasing so we observe exact coalesced follow-up.
	cancelReassert()
	<-reassertDone
	close(releaseBlackhole)

	select {
	case got := <-blackholeEntered:
		if !strings.Contains(got, "commit-3") || strings.Contains(got, "commit-1") {
			t.Fatalf("coalesced blackhole follow-up uploaded %q, want latest commit-3", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blackhole site never ran coalesced follow-up for commit-3")
	}

	waitRemoteArchiveStatus11806(t, d, 0, 1)
	if got := blackholeCalls.Load(); got != 2 {
		t.Fatalf("total blackhole attempts = %d, want 2 (initial + single coalesced commit-3)", got)
	}
	if got := blackholeMaxConcurrent.Load(); got != 1 {
		t.Fatalf("blackhole max concurrent transfers = %d, want 1", got)
	}
}

// TestRemoteArchive19264IdleReassertDoesNotSpawnOrTransfer proves that when no
// archive debt is pending, reassert ticks return immediately without invoking
// any transfer or allocating site lanes.
func TestRemoteArchive19264IdleReassertDoesNotSpawnOrTransfer(t *testing.T) {
	d, _, _, _ := storeWithHost(t, "idle-reassert")
	var calls atomic.Int32
	d.archiveTransfer = func(_ context.Context, _, _ string) error {
		calls.Add(1)
		return nil
	}
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		d.reassertRemoteArchiveDebtOnce(ctx, 10*time.Millisecond)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("idle reassert invoked %d transfers, want 0", got)
	}
	d.archiveDebt.mu.Lock()
	laneCount := len(d.archiveDebt.lanes)
	d.archiveDebt.mu.Unlock()
	if laneCount != 0 {
		t.Fatalf("idle reassert allocated %d site lanes, want 0", laneCount)
	}
}

// TestRemoteArchive19264ConsecutiveFailureBackoffThrottlesBlackhole proves
// repeated failures on a dead site back off exponentially so the reassert loop
// does not hammer a black-holed destination on every tick.
func TestRemoteArchive19264ConsecutiveFailureBackoffThrottlesBlackhole(t *testing.T) {
	// Pin pure backoff math including cap and overflow guard.
	const base = 30 * time.Second
	for _, tc := range []struct {
		failures uint32
		interval time.Duration
		want     time.Duration
	}{
		{0, base, 0},
		{1, base, 0},
		{2, base, 2 * base},
		{3, base, 4 * base},
		{4, base, 8 * base},
		{5, base, 16 * base},
		{99, base, 16 * base},
		{2, time.Duration(math.MaxInt64/2) + 1, time.Duration(math.MaxInt64)},
		{3, time.Duration(math.MaxInt64 / 2), time.Duration(math.MaxInt64)},
	} {
		if got := archiveRetryBackoff(tc.failures, tc.interval); got != tc.want {
			t.Errorf("archiveRetryBackoff(%d, %v) = %v, want %v", tc.failures, tc.interval, got, tc.want)
		}
	}

	d, _, _, _ := storeWithHost(t, "backoff-host")
	const site = "scp://user@dead.example/archive/"
	if err := d.store.SetFromInput("system archival configuration transfer-on-commit"); err != nil {
		t.Fatalf("enable transfer-on-commit: %v", err)
	}
	if err := d.store.SetFromInput(`system archival configuration archive-sites "` + site + `"`); err != nil {
		t.Fatalf("add dead site: %v", err)
	}
	if _, err := d.store.Commit(); err != nil {
		t.Fatalf("commit dead site: %v", err)
	}

	var calls atomic.Int32
	firstDone := make(chan struct{}, 1)
	secondDone := make(chan struct{}, 1)
	d.archiveTransfer = func(_ context.Context, _, _ string) error {
		switch calls.Add(1) {
		case 1:
			firstDone <- struct{}{}
		case 2:
			secondDone <- struct{}{}
		}
		return errors.New("connection timed out")
	}

	d.archiveConfig(d.store.ActiveConfig())
	select {
	case <-firstDone:
	case <-time.After(3 * time.Second):
		t.Fatal("initial transfer never ran")
	}
	waitRemoteArchiveStatus11806(t, d, 1, 1)

	origInterval := remoteArchiveDebtReassertInterval
	t.Cleanup(func() { remoteArchiveDebtReassertInterval = origInterval })
	remoteArchiveDebtReassertInterval = 20 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		d.remoteArchiveDebtReassertLoop(ctx)
		close(done)
	}()

	// First retry (after consecFailures==1, 0 cooldown) must fire promptly.
	select {
	case <-secondDone:
	case <-time.After(3 * time.Second):
		t.Fatal("first debt-reassert retry never ran")
	}
	// Let ~6 more ticks elapse under backoff (2x=40ms, 4x=80ms, ...).
	time.Sleep(120 * time.Millisecond)
	cancel()
	<-done

	// Wait for any in-flight worker to finish before asserting total calls.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d.archiveDebt.mu.Lock()
		lane := d.archiveDebt.lanes[site]
		running := lane != nil && lane.running
		d.archiveDebt.mu.Unlock()
		if !running {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	got := calls.Load()
	// After attempt #2 completes, 120ms @ 20ms interval (~6 raw ticks) allows
	// at most attempt #3 (40ms) and #4 (80ms), strictly below unthrottled 8+.
	if got > 5 {
		t.Fatalf("backoff failed to throttle repeated failures: got %d attempts across backoff window (interval=20ms)", got)
	}
}

// TestRemoteArchive19264ShutdownCancelTearsDownInFlightTransferAndTempFile
// proves daemon shutdown (fenceBackgroundApplies cancelling the construction-
// time backgroundApplyContext) promptly cancels in-flight archive transfers,
// cleans up the transient staging file, and exits the site worker goroutine
// without leaking or racing Daemon.Run()'s later write to applyCancelContext.
func TestRemoteArchive19264ShutdownCancelTearsDownInFlightTransferAndTempFile(t *testing.T) {
	d, _, _, _ := storeWithHost(t, "shutdown-archive")
	bgCtx, bgCancel := context.WithCancel(context.Background())
	d.backgroundApplyContext = bgCtx
	d.backgroundApplyCancel = bgCancel
	t.Cleanup(bgCancel)

	const site = "scp://user@slow.example/archive/"
	entered := make(chan string, 1)
	exited := make(chan error, 1)
	d.archiveTransfer = func(ctx context.Context, srcPath, _ string) error {
		entered <- srcPath
		<-ctx.Done()
		exited <- ctx.Err()
		return ctx.Err()
	}

	d.archiveToSites([]string{site})

	var stagedPath string
	select {
	case stagedPath = <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight archive transfer never started")
	}
	if _, err := os.Stat(stagedPath); err != nil {
		t.Fatalf("expected staged file %s to exist during transfer: %v", stagedPath, err)
	}

	d.fenceBackgroundApplies()

	select {
	case err := <-exited:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("transfer exit err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight archive transfer ignored fenceBackgroundApplies cancellation")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, statErr := os.Stat(stagedPath)
		d.archiveDebt.mu.Lock()
		lane := d.archiveDebt.lanes[site]
		running := lane != nil && lane.running
		d.archiveDebt.mu.Unlock()
		if os.IsNotExist(statErr) && !running {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("temp file %s or site worker leaked after shutdown cancellation", stagedPath)
}

// TestRemoteArchive19264StopArchiveTimerCancelsAndJoinsWorkers proves
// stopArchiveTimer cancels in-flight transfers, bounded-joins active archive
// workers so staged temp files are removed before stopArchiveTimer returns,
// and latches stopped so subsequent dispatches do not spawn new transfers.
func TestRemoteArchive19264StopArchiveTimerCancelsAndJoinsWorkers(t *testing.T) {
	d, _, _, _ := storeWithHost(t, "stop-timer-join")
	const site = "scp://user@join.example/archive/"

	entered := make(chan string, 1)
	var postStopCalls atomic.Int32
	d.archiveTransfer = func(ctx context.Context, srcPath, _ string) error {
		select {
		case entered <- srcPath:
		default:
			postStopCalls.Add(1)
		}
		<-ctx.Done()
		// Brief work after cancel to prove stopArchiveTimer waits for exit.
		time.Sleep(25 * time.Millisecond)
		return ctx.Err()
	}

	d.archiveToSites([]string{site})

	var stagedPath string
	select {
	case stagedPath = <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight archive transfer never started")
	}
	if _, err := os.Stat(stagedPath); err != nil {
		t.Fatalf("expected staged file %s to exist during transfer: %v", stagedPath, err)
	}

	d.stopArchiveTimer()

	// By the time stopArchiveTimer returns, the worker has been joined and
	// its defer os.RemoveAll(tmpDir) has already completed.
	if _, statErr := os.Stat(stagedPath); !os.IsNotExist(statErr) {
		t.Fatalf("staged file %s still exists after stopArchiveTimer returned (stat err=%v)", stagedPath, statErr)
	}
	d.archiveDebt.mu.Lock()
	lane := d.archiveDebt.lanes[site]
	running := lane != nil && lane.running
	stopped := d.archiveDebt.stopped
	d.archiveDebt.mu.Unlock()
	if running {
		t.Fatal("archive worker still running after stopArchiveTimer returned")
	}
	if !stopped {
		t.Fatal("stopArchiveTimer did not latch remoteArchiveDebt.stopped")
	}

	// Post-shutdown dispatches must be refused by the stopped latch.
	d.archiveToSites([]string{site})
	if got := postStopCalls.Load(); got != 0 {
		t.Fatalf("post-stop archiveToSites started %d transfers, want 0", got)
	}
}

// TestRemoteArchive19264RemovingSiteCancelsInFlightAndClearsDebt proves that
// removing an archive site via commit cancels its in-flight transfer, removes
// its debt, does not increment cumulative failure count on intentional
// withdrawal, and prevents the aborted transfer from re-arming debt.
func TestRemoteArchive19264RemovingSiteCancelsInFlightAndClearsDebt(t *testing.T) {
	d, _, _, _ := storeWithHost(t, "remove-site")
	const site = "scp://user@removed.example/archive/"

	entered := make(chan struct{}, 1)
	exited := make(chan error, 1)
	d.archiveTransfer = func(ctx context.Context, _, _ string) error {
		entered <- struct{}{}
		<-ctx.Done()
		exited <- ctx.Err()
		return ctx.Err()
	}

	cfg := &config.Config{}
	cfg.System.Archival = &config.ArchivalConfig{
		TransferOnCommit: true,
		ArchiveSites:     []string{site},
	}
	d.archiveConfig(cfg)

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("transfer to site never started")
	}

	// Commit with archival disabled/removed.
	d.archiveConfig(&config.Config{})

	select {
	case err := <-exited:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("withdrawn-site transfer err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("removing archive site did not cancel its in-flight transfer")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending, failures := d.RemoteArchiveStatus()
		d.archiveDebt.mu.Lock()
		lane := d.archiveDebt.lanes[site]
		running := lane != nil && lane.running
		d.archiveDebt.mu.Unlock()
		if pending == 0 && failures == 0 && !running {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	pending, failures := d.RemoteArchiveStatus()
	t.Fatalf("removed site left pending=%d failures=%d (want 0/0) or running worker", pending, failures)
}

// TestRemoteArchive19264PartialSiteDropKeepsRemainingSiteAndNoFailureIncrement
// proves dropping one of two archive sites while transfer-on-commit stays
// enabled cancels only the dropped site (without incrementing failure count)
// while the retained site continues uninterrupted.
func TestRemoteArchive19264PartialSiteDropKeepsRemainingSiteAndNoFailureIncrement(t *testing.T) {
	d, _, _, _ := storeWithHost(t, "partial-drop")
	const droppedSite = "scp://user@dropped.example/archive/"
	const keptSite = "scp://user@kept.example/archive/"

	droppedEntered := make(chan struct{}, 1)
	droppedExited := make(chan error, 1)
	keptEntered := make(chan struct{}, 2)
	releaseKept := make(chan struct{})
	keptDone := make(chan error, 2)

	d.archiveTransfer = func(ctx context.Context, _, dest string) error {
		if dest == droppedSite {
			droppedEntered <- struct{}{}
			<-ctx.Done()
			droppedExited <- ctx.Err()
			return ctx.Err()
		}
		keptEntered <- struct{}{}
		select {
		case <-releaseKept:
			keptDone <- nil
			return nil
		case <-ctx.Done():
			keptDone <- ctx.Err()
			return ctx.Err()
		}
	}

	cfgBoth := &config.Config{}
	cfgBoth.System.Archival = &config.ArchivalConfig{
		TransferOnCommit: true,
		ArchiveSites:     []string{droppedSite, keptSite},
	}
	d.archiveConfig(cfgBoth)

	select {
	case <-droppedEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("droppedSite never started")
	}
	select {
	case <-keptEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("keptSite never started")
	}

	// Drop only droppedSite while keeping keptSite active.
	cfgKept := &config.Config{}
	cfgKept.System.Archival = &config.ArchivalConfig{
		TransferOnCommit: true,
		ArchiveSites:     []string{keptSite},
	}
	d.archiveConfig(cfgKept)

	select {
	case err := <-droppedExited:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("droppedSite err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dropping one of two sites did not cancel the dropped site")
	}

	// keptSite must NOT have been cancelled.
	select {
	case err := <-keptDone:
		t.Fatalf("keptSite terminated prematurely on partial drop: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseKept)
	// Initial attempt + coalesced follow-up from cfgKept both succeed.
	for i := 0; i < 2; i++ {
		select {
		case err := <-keptDone:
			if err != nil {
				t.Fatalf("keptSite attempt %d failed: %v", i+1, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("keptSite attempt %d did not complete", i+1)
		}
	}
	waitRemoteArchiveStatus11806(t, d, 0, 0)
}

// TestRemoteArchive19264ConcurrentReassertDoesNotCancelNewlyCommittedSite
// guards against the control-plane race where reassertRemoteArchiveDebtOnce
// reads a stale ActiveConfig() without site B and runs retainArchiveSites
// after a concurrent commit has added site B and dispatched its transfer.
func TestRemoteArchive19264ConcurrentReassertDoesNotCancelNewlyCommittedSite(t *testing.T) {
	d, _, _, _ := storeWithHost(t, "reassert-race")
	const siteA = "scp://user@site-a.example/archive/"
	const siteB = "scp://user@site-b.example/archive/"

	if err := d.store.SetFromInput("system archival configuration transfer-on-commit"); err != nil {
		t.Fatalf("enable transfer-on-commit: %v", err)
	}
	if err := d.store.SetFromInput(`system archival configuration archive-sites "` + siteA + `"`); err != nil {
		t.Fatalf("configure siteA: %v", err)
	}
	if _, err := d.store.Commit(); err != nil {
		t.Fatalf("commit siteA: %v", err)
	}

	var siteBCanceled atomic.Int32
	siteBUploaded := make(chan struct{}, 8)
	d.archiveTransfer = func(ctx context.Context, _, dest string) error {
		if dest == siteA {
			// Hold siteA owed in pending debt across concurrent ticks.
			return errors.New("site-a unreachable")
		}
		// Give any concurrent stale reassert tick a window to cancel siteB.
		select {
		case <-ctx.Done():
			siteBCanceled.Add(1)
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
			siteBUploaded <- struct{}{}
			return nil
		}
	}

	d.archiveConfig(d.store.ActiveConfig())
	waitRemoteArchiveStatus11806(t, d, 1, 1)

	reassertCtx, cancelReassert := context.WithCancel(context.Background())
	reassertDone := make(chan struct{})
	go func() {
		defer close(reassertDone)
		for reassertCtx.Err() == nil {
			d.reassertRemoteArchiveDebtOnce(reassertCtx, time.Millisecond)
		}
	}()

	// Commit adding siteB while reassert ticks hammer continuously.
	if err := d.store.SetFromInput(`system archival configuration archive-sites "` + siteB + `"`); err != nil {
		t.Fatalf("add siteB: %v", err)
	}
	if _, err := d.store.Commit(); err != nil {
		t.Fatalf("commit siteB: %v", err)
	}
	d.archiveConfig(d.store.ActiveConfig())

	select {
	case <-siteBUploaded:
	case <-time.After(3 * time.Second):
		cancelReassert()
		<-reassertDone
		t.Fatal("newly committed siteB upload never completed (cancelled or wiped by concurrent reassert)")
	}

	cancelReassert()
	<-reassertDone

	if got := siteBCanceled.Load(); got != 0 {
		t.Fatalf("siteB transfer was cancelled %d times by concurrent reassert, want 0", got)
	}
	if pending := remoteArchivePendingSites11806(d); len(pending) != 1 || pending[0] != siteA {
		t.Fatalf("pending sites = %v, want [%s]", pending, siteA)
	}
}

// TestRemoteArchive19264PerSiteTimeoutBoundsHungTransfer exercises the default
// production path (d.archiveTransfer == nil -> scpArchiveTransfer) end-to-end
// with a shrunken scpArchiveTransferTimeout and a hanging fake scp that forks
// a sleeping child holding stderr open. It proves the per-site context timeout
// fires, kills the process group, records debt, and removes the temp copy.
func TestRemoteArchive19264PerSiteTimeoutBoundsHungTransfer(t *testing.T) {
	oldTimeout := scpArchiveTransferTimeout
	scpArchiveTransferTimeout = 200 * time.Millisecond
	t.Cleanup(func() { scpArchiveTransferTimeout = oldTimeout })

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	childPIDFile := filepath.Join(dir, "child.pid")
	srcPathFile := filepath.Join(dir, "src.path")
	script := `#!/bin/sh
# Capture the staged source path (second-to-last operand after --).
prev=""
for arg in "$@"; do
    prev_prev="$prev"
    prev="$arg"
done
printf '%s\n' "$prev_prev" > "$FAKE_SCP_SRC_PATH"
sleep 60 &
child=$!
printf '%s\n' "$child" > "$FAKE_SCP_CHILD_PID"
wait "$child"
`
	if err := os.WriteFile(filepath.Join(binDir, "scp"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake scp: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_SCP_CHILD_PID", childPIDFile)
	t.Setenv("FAKE_SCP_SRC_PATH", srcPathFile)

	knownHosts := filepath.Join(dir, "ssh_known_hosts")
	if err := os.WriteFile(knownHosts, []byte("archive.example ssh-ed25519 trusted-key\n"), 0o600); err != nil {
		t.Fatalf("write known hosts: %v", err)
	}
	oldKnownHosts := sshKnownHostsPath
	sshKnownHostsPath = knownHosts
	t.Cleanup(func() { sshKnownHostsPath = oldKnownHosts })

	d, _, _, _ := storeWithHost(t, "e2e-timeout-19264")
	d.archiveTransfer = nil // exercise default scpArchiveTransfer

	start := time.Now()
	d.archiveToSites([]string{"scp://archive.example:/configs"})

	childPID := waitPIDFile19264(t, childPIDFile)
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

	waitRemoteArchiveStatus11806(t, d, 1, 1)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("end-to-end hung archive took %v, want bounded near %v", elapsed, scpArchiveTransferTimeout)
	}

	// Forked child must be dead.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(childPID, 0); errors.Is(err, syscall.ESRCH) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(childPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("forked child pid %d survived per-site timeout (err=%v)", childPID, err)
	}

	// Transient staged config file must be removed once the timed-out attempt returns.
	rawSrc, err := os.ReadFile(srcPathFile)
	if err != nil {
		t.Fatalf("read staged src path: %v", err)
	}
	stagedPath := strings.TrimSpace(string(rawSrc))
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(stagedPath); os.IsNotExist(statErr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("staged temp config %s was not removed after timed-out transfer", stagedPath)
}
