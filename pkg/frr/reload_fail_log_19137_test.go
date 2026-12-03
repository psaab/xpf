package frr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type capturedLog19137 struct {
	level slog.Level
	msg   string
	attrs map[string]any
}

type captureSlogHandler19137 struct {
	mu      sync.Mutex
	records []capturedLog19137
}

func (h *captureSlogHandler19137) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureSlogHandler19137) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, capturedLog19137{
		level: r.Level,
		msg:   r.Message,
		attrs: attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *captureSlogHandler19137) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureSlogHandler19137) WithGroup(_ string) slog.Handler      { return h }

func (h *captureSlogHandler19137) snapshot() []capturedLog19137 {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedLog19137, len(h.records))
	copy(out, h.records)
	return out
}

func (h *captureSlogHandler19137) countLevel(lvl slog.Level) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if r.level == lvl {
			n++
		}
	}
	return n
}

func (h *captureSlogHandler19137) filter(lvl slog.Level, msg string) []capturedLog19137 {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []capturedLog19137
	for _, r := range h.records {
		if r.level == lvl && r.msg == msg {
			out = append(out, r)
		}
	}
	return out
}

func installLogCapture19137(t *testing.T) *captureSlogHandler19137 {
	t.Helper()
	h := &captureSlogHandler19137{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return h
}

func TestHardFRRReloadFailureLogRateLimited19137(t *testing.T) {
	logs := installLogCapture19137(t)

	var (
		mu      sync.Mutex
		curTime = time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
		primary = func(call int) error { return fmt.Errorf("2026-12-03 15:00:%02d,123 ERROR: frr-reload failed", call%60) }
	)

	fake := &fakeExecutor{
		vtyshLoadErr:  errors.New("exit status 1"),
		vtyshLoadResp: []byte("Exiting: failed to connect to any daemons.\n"),
	}
	fake.frrReloadPyHook = func(call int) error {
		mu.Lock()
		fn := primary
		mu.Unlock()
		if fn == nil {
			return nil
		}
		return fn(call)
	}

	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		frrConf:   filepath.Join(t.TempDir(), "frr.conf"),
		exec:      fake,
		mgrCtx:    ctx,
		mgrCancel: cancel,
		nowFn: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return curTime
		},
	}
	t.Cleanup(m.Stop)

	fc := &FullConfig{ClusterMode: true}

	// Attempt 1 (t=0s): first hard failure emits exactly 1 WARN.
	if err := m.ApplyFull(fc); err == nil {
		t.Fatal("attempt 1: expected hard reload error, got nil")
	}
	if got := logs.countLevel(slog.LevelWarn); got != 1 {
		t.Fatalf("after 1st hard failure: warn count = %d, want 1 (records=%+v)", got, logs.snapshot())
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed")); got != 1 {
		t.Fatalf("after 1st hard failure: FRR reload failed count = %d, want 1", got)
	}

	// Attempts 2..20 (t=3s..57s): 19 consecutive retries inside the 60s window
	// with varying frr-reload.py timestamps must NOT emit any additional WARN.
	for i := 2; i <= 20; i++ {
		mu.Lock()
		curTime = curTime.Add(3 * time.Second)
		mu.Unlock()
		if err := m.ApplyFull(fc); err == nil {
			t.Fatalf("attempt %d: expected hard reload error, got nil", i)
		}
	}
	if got := logs.countLevel(slog.LevelWarn); got != 1 {
		t.Fatalf("after 19 retries within 60s: warn count = %d, want 1", got)
	}
	if got := len(logs.filter(slog.LevelDebug, "FRR reload still failing (suppressed)")); got != 19 {
		t.Fatalf("suppressed debug count = %d, want 19", got)
	}

	// Attempt 21 (t=60s): interval elapsed -> emits periodic WARN with
	// failed_attempts=21 and suppressed=19.
	mu.Lock()
	curTime = curTime.Add(3 * time.Second) // t=60s
	mu.Unlock()
	if err := m.ApplyFull(fc); err == nil {
		t.Fatal("attempt 21: expected hard reload error, got nil")
	}
	if got := logs.countLevel(slog.LevelWarn); got != 2 {
		t.Fatalf("after 60s window elapsed: warn count = %d, want 2", got)
	}
	periodic := logs.filter(slog.LevelWarn, "FRR reload still failing")
	if len(periodic) != 1 {
		t.Fatalf("periodic WARN count = %d, want 1", len(periodic))
	}
	if periodic[0].attrs["failed_attempts"] != int64(21) || periodic[0].attrs["suppressed"] != int64(19) {
		t.Fatalf("periodic WARN attrs = %+v, want failed_attempts=21 suppressed=19", periodic[0].attrs)
	}

	// Attempts 22..23 (t=63s, 66s): suppressed again inside the new window.
	for i := 22; i <= 23; i++ {
		mu.Lock()
		curTime = curTime.Add(3 * time.Second)
		mu.Unlock()
		if err := m.ApplyFull(fc); err == nil {
			t.Fatalf("attempt %d: expected hard reload error, got nil", i)
		}
	}
	if got := logs.countLevel(slog.LevelWarn); got != 2 {
		t.Fatalf("after attempts 22-23: warn count = %d, want 2", got)
	}

	// Attempt 24 (t=69s): distinct failure class -> emits WARN immediately
	// carrying the 2 prior suppressed attempts.
	mu.Lock()
	curTime = curTime.Add(3 * time.Second)
	mu.Unlock()
	fake.mu.Lock()
	fake.vtyshLoadResp = []byte("% Unknown command: bad-syntax\n")
	fake.mu.Unlock()
	if err := m.ApplyFull(fc); err == nil {
		t.Fatal("attempt 24: expected hard reload error, got nil")
	}
	if got := logs.countLevel(slog.LevelWarn); got != 3 {
		t.Fatalf("after failure class change: warn count = %d, want 3", got)
	}
	changed := logs.filter(slog.LevelWarn, "FRR reload failed (failure class changed)")
	if len(changed) != 1 || changed[0].attrs["failed_attempts"] != int64(24) || changed[0].attrs["suppressed"] != int64(2) {
		t.Fatalf("changed WARN = %+v, want 1 record with failed_attempts=24 suppressed=2", changed)
	}

	// Attempt 25 (t=72s): same new error -> suppressed (1 trailing suppressed).
	mu.Lock()
	curTime = curTime.Add(3 * time.Second)
	mu.Unlock()
	if err := m.ApplyFull(fc); err == nil {
		t.Fatal("attempt 25: expected hard reload error, got nil")
	}
	if got := logs.countLevel(slog.LevelWarn); got != 3 {
		t.Fatalf("after attempt 25: warn count = %d, want 3", got)
	}

	// Recovery (t=75s): emits 1 INFO with failed_attempts=25, suppressed=1.
	mu.Lock()
	curTime = curTime.Add(3 * time.Second)
	primary = nil
	mu.Unlock()
	fake.mu.Lock()
	fake.vtyshLoadErr = nil
	fake.mu.Unlock()
	if err := m.ApplyFull(fc); err != nil {
		t.Fatalf("recovery ApplyFull: unexpected err: %v", err)
	}
	rec := logs.filter(slog.LevelInfo, "FRR reload recovered")
	if len(rec) != 1 || rec[0].attrs["failed_attempts"] != int64(25) || rec[0].attrs["suppressed"] != int64(1) {
		t.Fatalf("recovery INFO = %+v, want 1 record with failed_attempts=25 suppressed=1", rec)
	}

	// Fresh failure immediately after recovery (t=78s, same error class as before):
	// must log WARN immediately again.
	mu.Lock()
	curTime = curTime.Add(3 * time.Second)
	primary = func(call int) error { return errors.New("frr-reload failed again") }
	mu.Unlock()
	fake.mu.Lock()
	fake.vtyshLoadErr = errors.New("exit status 1")
	fake.mu.Unlock()
	if err := m.ApplyFull(fc); err == nil {
		t.Fatal("fresh failure after recovery: expected hard reload error, got nil")
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed")); got != 2 {
		t.Fatalf("fresh failure after recovery: FRR reload failed WARN count = %d, want 2", got)
	}
}

func TestHardFRRReloadFailureResetsOnDegradedRetryConvergence19137(t *testing.T) {
	logs := installLogCapture19137(t)

	var failPrimary atomic.Bool
	failPrimary.Store(true)

	fake := &fakeExecutor{
		vtyshLoadResp: []byte("vtysh down\n"),
		vtyshLoadErr:  errors.New("exit status 1"),
	}
	fake.frrReloadPyHook = func(_ int) error {
		if failPrimary.Load() {
			return errors.New("frr-reload down")
		}
		return nil
	}

	fixed := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		frrConf:   filepath.Join(t.TempDir(), "frr.conf"),
		exec:      fake,
		mgrCtx:    ctx,
		mgrCancel: cancel,
		nowFn:     func() time.Time { return fixed },
	}
	t.Cleanup(m.Stop)

	fc := &FullConfig{ClusterMode: true}
	if err := m.ApplyFull(fc); err == nil {
		t.Fatal("1st ApplyFull: expected error")
	}
	if err := m.ApplyFull(fc); err == nil {
		t.Fatal("2nd ApplyFull: expected error")
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed")); got != 1 {
		t.Fatalf("after 2 hard failures: warn count = %d, want 1", got)
	}

	// Background degraded retry converges.
	failPrimary.Store(false)
	if stop, _ := m.retryReloadOnce(context.Background()); !stop {
		t.Fatal("retryReloadOnce did not converge")
	}
	rec := logs.filter(slog.LevelInfo, "FRR reload recovered")
	if len(rec) != 1 || rec[0].attrs["failed_attempts"] != int64(2) || rec[0].attrs["suppressed"] != int64(1) {
		t.Fatalf("retry convergence recovery INFO = %+v, want failed_attempts=2 suppressed=1", rec)
	}

	// Fresh hard failure at the exact same timestamp must log WARN immediately.
	failPrimary.Store(true)
	if err := m.ApplyFull(fc); err == nil {
		t.Fatal("fresh ApplyFull after retry recovery: expected error")
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed")); got != 2 {
		t.Fatalf("fresh hard failure after retry recovery: warn count = %d, want 2", got)
	}
}

func TestHardFRRReloadFailureResetsOnDegradedFallback19137(t *testing.T) {
	logs := installLogCapture19137(t)

	fake := &fakeExecutor{
		vtyshLoadResp: []byte("vtysh down\n"),
		vtyshLoadErr:  errors.New("exit status 1"),
	}
	fake.frrReloadPyHook = func(_ int) error {
		return errors.New("frr-reload diff error")
	}

	fixed := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		frrConf:   filepath.Join(t.TempDir(), "frr.conf"),
		exec:      fake,
		mgrCtx:    ctx,
		mgrCancel: cancel,
		nowFn:     func() time.Time { return fixed },
	}
	t.Cleanup(m.Stop)

	fc := &FullConfig{ClusterMode: true}
	for i := 0; i < 3; i++ {
		if err := m.ApplyFull(fc); err == nil || errors.Is(err, ErrFRRReloadDegraded) {
			t.Fatalf("attempt %d: expected hard failure, got %v", i+1, err)
		}
	}
	if got := logs.countLevel(slog.LevelWarn); got != 1 {
		t.Fatalf("after 3 hard failures: warn count = %d, want 1", got)
	}

	// Additive fallback succeeds (degraded, no longer hard failure).
	fake.mu.Lock()
	fake.vtyshLoadErr = nil
	fake.mu.Unlock()
	if err := m.ApplyFull(fc); !errors.Is(err, ErrFRRReloadDegraded) {
		t.Fatalf("degraded apply: err = %v, want ErrFRRReloadDegraded", err)
	}
	rec := logs.filter(slog.LevelInfo, "FRR reload recovered")
	if len(rec) != 1 || rec[0].attrs["failed_attempts"] != int64(3) || rec[0].attrs["suppressed"] != int64(2) {
		t.Fatalf("degraded fallback recovery INFO = %+v, want failed_attempts=3 suppressed=2", rec)
	}
	if got := len(logs.filter(slog.LevelWarn, "frr-reload.py reload failed; fell back to additive vtysh -f")); got != 1 {
		t.Fatalf("degraded fallback WARN count = %d, want 1", got)
	}

	// Next hard failure starts a fresh episode and logs WARN immediately.
	fake.mu.Lock()
	fake.vtyshLoadErr = errors.New("exit status 1")
	fake.mu.Unlock()
	if err := m.ApplyFull(fc); err == nil || errors.Is(err, ErrFRRReloadDegraded) {
		t.Fatalf("fresh hard failure: err = %v, want hard error", err)
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed")); got != 2 {
		t.Fatalf("fresh hard failure WARN count = %d, want 2", got)
	}
}

func TestHardFRRReloadFailureLogConcurrentRace19137(t *testing.T) {
	logs := installLogCapture19137(t)

	var failing atomic.Bool
	failing.Store(true)

	fake := &fakeExecutor{
		vtyshLoadResp: []byte("concurrent vtysh fail\n"),
		vtyshLoadErr:  errors.New("exit status 1"),
	}
	fake.frrReloadPyHook = func(_ int) error {
		if failing.Load() {
			return errors.New("concurrent primary fail")
		}
		return nil
	}

	m := newRetryTestManager(t, fake,
		[]time.Duration{time.Millisecond, time.Millisecond},
		2*time.Millisecond,
	)
	fc := &FullConfig{ClusterMode: true}

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				_ = m.ApplyFull(fc)
			}
		}()
	}
	wg.Wait()

	// All 32 concurrent hard failures within the 1m window must produce only 1
	// "FRR reload failed" WARN (and 0 "FRR reload still failing" WARNs).
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed")); got != 1 {
		t.Fatalf("concurrent hard failures: FRR reload failed WARN count = %d, want 1", got)
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload still failing")); got != 0 {
		t.Fatalf("concurrent hard failures inside 60s: periodic WARN count = %d, want 0", got)
	}

	failing.Store(false)
	if err := m.ApplyFull(fc); err != nil {
		t.Fatalf("final recovery ApplyFull: %v", err)
	}
}

func TestClassifyReloadFailure19137(t *testing.T) {
	pyMissingExecErr := &os.PathError{
		Op:   "fork/exec",
		Path: frrReloadScript,
		Err:  syscall.ENOENT,
	}
	vtyshExit1 := errors.New("exit status 1")

	t.Run("exact_classes", func(t *testing.T) {
		tests := []struct {
			name string
			err  error
			want string
		}{
			{
				name: "nil",
				err:  nil,
				want: "",
			},
			{
				name: "static_nht_restore_held",
				err:  errors.New("FRR reload not started: restore static NHT binding: zebra unavailable"),
				want: "static-nht-restore-held",
			},
			{
				name: "standalone_qnh_overlay_reconcile",
				err:  errors.New("reconcile QNH metric overlays after full FRR reload: ospfd refused"),
				want: "qnh-overlay-reconcile",
			},
			{
				name: "standalone_timeout",
				err:  fmt.Errorf("reload wait: %w", context.DeadlineExceeded),
				want: "timeout",
			},
			{
				name: "standalone_canceled",
				err:  fmt.Errorf("reload wait: %w", context.Canceled),
				want: "canceled",
			},
			{
				name: "pytools_missing_vtysh_connect",
				err: &vtyshReloadHardError19137{
					vtyshErr: vtyshExit1,
					primary:  pyMissingExecErr,
					output:   "Exiting: failed to connect to any daemons.\n",
				},
				want: "pytools-missing:vtysh-reload:exit status 1:Exiting: failed to connect to any daemons.",
			},
			{
				name: "pytools_missing_vtysh_syntax",
				err: &vtyshReloadHardError19137{
					vtyshErr: vtyshExit1,
					primary:  pyMissingExecErr,
					output:   "% Unknown command: bad-route\n",
				},
				want: "pytools-missing:vtysh-reload:exit status 1:% Unknown command: bad-route",
			},
			{
				name: "pytools_missing_vtysh_timeout",
				err: &vtyshReloadHardError19137{
					vtyshErr: fmt.Errorf("vtysh -f: %w", context.DeadlineExceeded),
					primary:  pyMissingExecErr,
					output:   "",
				},
				want: "pytools-missing:vtysh-reload:timeout",
			},
			{
				name: "pytools_missing_vtysh_canceled",
				err: &vtyshReloadHardError19137{
					vtyshErr: fmt.Errorf("vtysh -f: %w", context.Canceled),
					primary:  pyMissingExecErr,
					output:   "",
				},
				want: "pytools-missing:vtysh-reload:canceled",
			},
			{
				name: "pytools_missing_standalone_qnh_reconcile",
				err: fmt.Errorf(
					"reconcile QNH metric overlays after additive reload: %w (primary frr-reload.py failed: %w)",
					errors.New("ospfd down"),
					pyMissingExecErr,
				),
				want: "pytools-missing:qnh-overlay-reconcile",
			},
			{
				name: "pytools_missing_vtysh_plus_qnh_combined",
				err: fmt.Errorf(
					"%w (additionally, reconciling QNH metric overlays after the failed reload: %w)",
					&vtyshReloadHardError19137{
						vtyshErr: vtyshExit1,
						primary:  pyMissingExecErr,
						output:   "Exiting: failed to connect to any daemons.\n",
					},
					errors.New("ospfd down"),
				),
				want: "pytools-missing:vtysh-reload:exit status 1:Exiting: failed to connect to any daemons.+qnh-overlay-reconcile",
			},
			{
				name: "primary_timeout_vtysh_connect",
				err: &vtyshReloadHardError19137{
					vtyshErr: vtyshExit1,
					primary:  fmt.Errorf("frr-reload.py: %w", context.DeadlineExceeded),
					output:   "Exiting: failed to connect to any daemons.\n",
				},
				want: "vtysh-reload:exit status 1:Exiting: failed to connect to any daemons.",
			},
			{
				name: "primary_timeout_vtysh_syntax",
				err: &vtyshReloadHardError19137{
					vtyshErr: vtyshExit1,
					primary:  fmt.Errorf("frr-reload.py: %w", context.DeadlineExceeded),
					output:   "% Unknown command: bad-route\n",
				},
				want: "vtysh-reload:exit status 1:% Unknown command: bad-route",
			},
			{
				name: "vtysh_only_without_qnh",
				err: &vtyshReloadHardError19137{
					vtyshErr: vtyshExit1,
					primary:  errors.New("frr-reload.py failed"),
					output:   "vtysh error\n",
				},
				want: "vtysh-reload:exit status 1:vtysh error",
			},
			{
				name: "vtysh_with_reconciling_qnh_overlay",
				err: fmt.Errorf(
					"%w (additionally, reconciling QNH metric overlays after the failed reload: %w)",
					&vtyshReloadHardError19137{
						vtyshErr: vtyshExit1,
						primary:  errors.New("frr-reload.py failed"),
						output:   "vtysh error\n",
					},
					errors.New("ospfd refused"),
				),
				want: "vtysh-reload:exit status 1:vtysh error+qnh-overlay-reconcile",
			},
			{
				name: "fsatomic_path_error_enospc",
				err: fmt.Errorf("write frr.conf: write temp file: %w", &os.PathError{
					Op:   "write",
					Path: "/etc/frr/.frr.conf.tmp-384729104",
					Err:  syscall.ENOSPC,
				}),
				want: "fs-error:write:" + syscall.ENOSPC.Error(),
			},
			{
				name: "fsatomic_path_error_eacces",
				err: fmt.Errorf("write frr.conf: write temp file: %w", &os.PathError{
					Op:   "write",
					Path: "/etc/frr/.frr.conf.tmp-991827364",
					Err:  syscall.EACCES,
				}),
				want: "fs-error:write:" + syscall.EACCES.Error(),
			},
			{
				name: "fsatomic_link_error_enospc",
				err: fmt.Errorf("write frr.conf: rename /etc/frr/.frr.conf.tmp-384729104 -> /etc/frr/frr.conf: %w", &os.LinkError{
					Op:  "rename",
					Old: "/etc/frr/.frr.conf.tmp-384729104",
					New: "/etc/frr/frr.conf",
					Err: syscall.ENOSPC,
				}),
				want: "fs-error:rename:" + syscall.ENOSPC.Error(),
			},
			{
				name: "fsatomic_link_error_eacces",
				err: fmt.Errorf("write frr.conf: rename /etc/frr/.frr.conf.tmp-991827364 -> /etc/frr/frr.conf: %w", &os.LinkError{
					Op:  "rename",
					Old: "/etc/frr/.frr.conf.tmp-991827364",
					New: "/etc/frr/frr.conf",
					Err: syscall.EACCES,
				}),
				want: "fs-error:rename:" + syscall.EACCES.Error(),
			},
			{
				name: "fallback_plain_temp_suffix_normalized",
				err:  errors.New("write frr.conf: write /etc/frr/.frr.conf.tmp-384729104: quota exceeded"),
				want: "write frr.conf: write /etc/frr/.frr.conf.tmp-*: quota exceeded",
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if got := ClassifyReloadFailure19137(tc.err); got != tc.want {
					t.Fatalf("ClassifyReloadFailure19137() = %q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("pytools_missing_distinct_hard_errors_never_collapse", func(t *testing.T) {
		errs := map[string]error{
			"connect": &vtyshReloadHardError19137{
				vtyshErr: vtyshExit1,
				primary:  pyMissingExecErr,
				output:   "Exiting: failed to connect to any daemons.\n",
			},
			"syntax": &vtyshReloadHardError19137{
				vtyshErr: vtyshExit1,
				primary:  pyMissingExecErr,
				output:   "% Unknown command: bad-route\n",
			},
			"timeout": &vtyshReloadHardError19137{
				vtyshErr: context.DeadlineExceeded,
				primary:  pyMissingExecErr,
			},
			"canceled": &vtyshReloadHardError19137{
				vtyshErr: context.Canceled,
				primary:  pyMissingExecErr,
			},
			"standalone_qnh": fmt.Errorf(
				"reconcile QNH metric overlays after additive reload: %w (primary frr-reload.py failed: %w)",
				errors.New("ospfd down"),
				pyMissingExecErr,
			),
			"vtysh_plus_qnh": fmt.Errorf(
				"%w (additionally, reconciling QNH metric overlays after the failed reload: %w)",
				&vtyshReloadHardError19137{
					vtyshErr: vtyshExit1,
					primary:  pyMissingExecErr,
					output:   "Exiting: failed to connect to any daemons.\n",
				},
				errors.New("ospfd down"),
			),
		}
		seen := make(map[string]string, len(errs))
		for name, err := range errs {
			cls := ClassifyReloadFailure19137(err)
			if prev, dup := seen[cls]; dup {
				t.Fatalf("pytools-missing errors %q and %q collapsed to same class %q", prev, name, cls)
			}
			seen[cls] = name
		}
	})

	t.Run("fsatomic_random_temp_names_same_errno_equal_different_errno_distinct", func(t *testing.T) {
		pathENOSPC1 := fmt.Errorf("write frr.conf: write temp file: %w", &os.PathError{
			Op:   "write",
			Path: "/etc/frr/.frr.conf.tmp-111111111",
			Err:  syscall.ENOSPC,
		})
		pathENOSPC2 := fmt.Errorf("write frr.conf: write temp file: %w", &os.PathError{
			Op:   "write",
			Path: "/etc/frr/.frr.conf.tmp-999999999",
			Err:  syscall.ENOSPC,
		})
		pathEACCES := fmt.Errorf("write frr.conf: write temp file: %w", &os.PathError{
			Op:   "write",
			Path: "/etc/frr/.frr.conf.tmp-555555555",
			Err:  syscall.EACCES,
		})
		if c1, c2 := ClassifyReloadFailure19137(pathENOSPC1), ClassifyReloadFailure19137(pathENOSPC2); c1 != c2 {
			t.Fatalf("PathError ENOSPC classes differed across random temp names: %q vs %q", c1, c2)
		}
		if c1, c2 := ClassifyReloadFailure19137(pathENOSPC1), ClassifyReloadFailure19137(pathEACCES); c1 == c2 {
			t.Fatalf("PathError ENOSPC and EACCES collapsed to same class %q", c1)
		}

		linkENOSPC1 := fmt.Errorf("write frr.conf: rename /etc/frr/.frr.conf.tmp-111111111 -> /etc/frr/frr.conf: %w", &os.LinkError{
			Op:  "rename",
			Old: "/etc/frr/.frr.conf.tmp-111111111",
			New: "/etc/frr/frr.conf",
			Err: syscall.ENOSPC,
		})
		linkENOSPC2 := fmt.Errorf("write frr.conf: rename /etc/frr/.frr.conf.tmp-999999999 -> /etc/frr/frr.conf: %w", &os.LinkError{
			Op:  "rename",
			Old: "/etc/frr/.frr.conf.tmp-999999999",
			New: "/etc/frr/frr.conf",
			Err: syscall.ENOSPC,
		})
		linkEACCES := fmt.Errorf("write frr.conf: rename /etc/frr/.frr.conf.tmp-555555555 -> /etc/frr/frr.conf: %w", &os.LinkError{
			Op:  "rename",
			Old: "/etc/frr/.frr.conf.tmp-555555555",
			New: "/etc/frr/frr.conf",
			Err: syscall.EACCES,
		})
		if c1, c2 := ClassifyReloadFailure19137(linkENOSPC1), ClassifyReloadFailure19137(linkENOSPC2); c1 != c2 {
			t.Fatalf("LinkError ENOSPC classes differed across random temp names: %q vs %q", c1, c2)
		}
		if c1, c2 := ClassifyReloadFailure19137(linkENOSPC1), ClassifyReloadFailure19137(linkEACCES); c1 == c2 {
			t.Fatalf("LinkError ENOSPC and EACCES collapsed to same class %q", c1)
		}

		// Plain fallback errors containing random .tmp-<digits> also stabilize.
		plain1 := errors.New("write frr.conf: sync /etc/frr/.frr.conf.tmp-123456: io error")
		plain2 := errors.New("write frr.conf: sync /etc/frr/.frr.conf.tmp-987654: io error")
		if c1, c2 := ClassifyReloadFailure19137(plain1), ClassifyReloadFailure19137(plain2); c1 != c2 {
			t.Fatalf("fallback .tmp-<digits> normalization failed: %q vs %q", c1, c2)
		}
	})

	t.Run("primary_timeout_does_not_mask_distinct_vtysh_errors", func(t *testing.T) {
		errA := &vtyshReloadHardError19137{
			vtyshErr: vtyshExit1,
			primary:  fmt.Errorf("frr-reload.py: %w", context.DeadlineExceeded),
			output:   "Exiting: failed to connect to any daemons.\n",
		}
		errB := &vtyshReloadHardError19137{
			vtyshErr: vtyshExit1,
			primary:  fmt.Errorf("frr-reload.py: %w", context.DeadlineExceeded),
			output:   "% Unknown command: bad-route\n",
		}
		cA, cB := ClassifyReloadFailure19137(errA), ClassifyReloadFailure19137(errB)
		if cA == "timeout" || cB == "timeout" {
			t.Fatalf("primary DeadlineExceeded masked vtysh errors: cA=%q cB=%q", cA, cB)
		}
		if cA == cB {
			t.Fatalf("distinct vtysh errors under primary timeout collapsed: %q", cA)
		}
	})

	t.Run("vtysh_only_vs_vtysh_plus_qnh_distinct", func(t *testing.T) {
		vtyshOnly := &vtyshReloadHardError19137{
			vtyshErr: vtyshExit1,
			primary:  errors.New("frr-reload.py failed"),
			output:   "vtysh error\n",
		}
		vtyshPlusQNH := fmt.Errorf(
			"%w (additionally, reconciling QNH metric overlays after the failed reload: %w)",
			vtyshOnly,
			errors.New("ospfd down"),
		)
		if c1, c2 := ClassifyReloadFailure19137(vtyshOnly), ClassifyReloadFailure19137(vtyshPlusQNH); c1 == c2 {
			t.Fatalf("vtysh-only and vtysh+QNH collapsed to same class %q", c1)
		}
	})

	t.Run("vtysh_reload_hard_error_dual_unwrap", func(t *testing.T) {
		sentinelVtysh := errors.New("vtysh sentinel")
		err := &vtyshReloadHardError19137{
			vtyshErr: fmt.Errorf("wrapped vtysh: %w", sentinelVtysh),
			primary:  fmt.Errorf("wrapped primary: %w", exec.ErrNotFound),
			output:   "vtysh stderr\n",
		}
		if !errors.Is(err, sentinelVtysh) {
			t.Fatal("errors.Is did not match vtyshErr through Unwrap() []error")
		}
		if !errors.Is(err, exec.ErrNotFound) {
			t.Fatal("errors.Is did not match primary through Unwrap() []error")
		}
		if !IsFRRReloadPyMissing(err) {
			t.Fatal("IsFRRReloadPyMissing did not match primary exec.ErrNotFound")
		}
		var target *vtyshReloadHardError19137
		wrapped := fmt.Errorf("outer: %w", err)
		if !errors.As(wrapped, &target) || target != err {
			t.Fatalf("errors.As did not unwrap *vtyshReloadHardError19137: got %v", target)
		}
		var pathErr *os.PathError
		errWithPathPrimary := &vtyshReloadHardError19137{
			vtyshErr: vtyshExit1,
			primary:  pyMissingExecErr,
			output:   "vtysh stderr\n",
		}
		if !errors.As(errWithPathPrimary, &pathErr) || pathErr != pyMissingExecErr {
			t.Fatalf("errors.As did not unwrap primary *os.PathError: got %v", pathErr)
		}
	})
}
