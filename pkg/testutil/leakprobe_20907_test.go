package testutil

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
	"testing"
	"time"
)

type fakeDirEntry string

func (f fakeDirEntry) Name() string               { return string(f) }
func (f fakeDirEntry) IsDir() bool                { return false }
func (f fakeDirEntry) Type() fs.FileMode          { return fs.ModeSymlink }
func (f fakeDirEntry) Info() (fs.FileInfo, error) { return nil, nil }

func TestSnapshotFDsFailsClosedOnUnexpectedReadlinkError20907(t *testing.T) {
	origDir, origLink := readProcFDDir, readProcFDLink
	t.Cleanup(func() {
		readProcFDDir = origDir
		readProcFDLink = origLink
	})

	t.Run("persistent_io_error_fails_closed", func(t *testing.T) {
		ioErr := errors.New("injected readlink EIO")
		readProcFDDir = func(string) ([]os.DirEntry, error) {
			return []os.DirEntry{fakeDirEntry("3"), fakeDirEntry("4"), fakeDirEntry("5")}, nil
		}
		readProcFDLink = func(p string) (string, error) {
			switch p {
			case "/proc/self/fd/3":
				return "pipe:[100]", nil
			case "/proc/self/fd/4":
				// Vanished dirfd: ENOENT must be ignored.
				return "", &os.PathError{Op: "readlink", Path: p, Err: syscall.ENOENT}
			default:
				// Persistent non-vanishment error on newly opened fd 5.
				return "", ioErr
			}
		}

		base := Snapshot{
			OpenFDs:   1,
			FDTargets: map[int]string{3: "pipe:[100]"},
		}
		p := &LeakProbe{
			baseline: base,
			opts: LeakOptions{
				SettleTimeout:  10 * time.Millisecond,
				SettleInterval: 5 * time.Millisecond,
			},
			sampler: func() Snapshot {
				fds, targets, fdErr := snapshotFDs()
				return Snapshot{
					OpenFDs:   fds,
					FDTargets: targets,
					FDReadErr: fdErr,
				}
			},
		}
		rep := p.Check()
		if !rep.Leaked {
			t.Fatal("persistent Readlink EIO on new descriptor produced clean LeakReport")
		}
		if !errors.Is(rep.Delta.FDProbeErr, ioErr) {
			t.Fatalf("FDProbeErr = %v, want wrapped %v", rep.Delta.FDProbeErr, ioErr)
		}
	})

	t.Run("vanished_dirfd_ignored_and_readable_new_fd_counted", func(t *testing.T) {
		readProcFDDir = func(string) ([]os.DirEntry, error) {
			return []os.DirEntry{fakeDirEntry("3"), fakeDirEntry("4"), fakeDirEntry("6")}, nil
		}
		readProcFDLink = func(p string) (string, error) {
			switch p {
			case "/proc/self/fd/3":
				return "pipe:[100]", nil
			case "/proc/self/fd/4":
				return "", os.ErrNotExist
			default:
				return "socket:[200]", nil
			}
		}
		fds, targets, err := snapshotFDs()
		if err != nil {
			t.Fatalf("unexpected error with vanished dirfd: %v", err)
		}
		if fds != 2 || targets[3] != "pipe:[100]" || targets[6] != "socket:[200]" {
			t.Fatalf("snapshotFDs() = (%d, %v), want 2 readable FDs (3, 6)", fds, targets)
		}
	})
}

func TestLeakProbeCheckHonorsSettleDeadline20910(t *testing.T) {
	t.Run("cleanup_after_deadline_not_admitted_and_sleep_bounded", func(t *testing.T) {
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		start := now
		var totalSlept time.Duration

		base := Snapshot{Goroutines: 10, OpenFDs: 5}
		p := &LeakProbe{
			baseline: base,
			opts: LeakOptions{
				SettleTimeout:  20 * time.Millisecond,
				SettleInterval: 100 * time.Millisecond,
			},
			nowFn: func() time.Time { return now },
			sleepFn: func(d time.Duration) {
				totalSlept += d
				now = now.Add(d)
			},
			sampler: func() Snapshot {
				// Cleanup happens at 60ms, well past the 20ms SettleTimeout.
				if now.Sub(start) >= 60*time.Millisecond {
					return Snapshot{Goroutines: 10, OpenFDs: 5}
				}
				return Snapshot{Goroutines: 11, OpenFDs: 5}
			},
		}

		rep := p.Check()
		if !rep.Leaked {
			t.Fatalf("cleanup at 60ms with 20ms timeout must report Leaked=true, got %+v", rep)
		}
		if totalSlept != 20*time.Millisecond {
			t.Fatalf("totalSlept = %v, want 20ms (must cap sleep to SettleTimeout, not 100ms interval)", totalSlept)
		}
	})

	t.Run("cleanup_within_deadline_passes", func(t *testing.T) {
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		start := now
		var totalSlept time.Duration

		base := Snapshot{Goroutines: 10, OpenFDs: 5}
		p := &LeakProbe{
			baseline: base,
			opts: LeakOptions{
				SettleTimeout:  20 * time.Millisecond,
				SettleInterval: 5 * time.Millisecond,
			},
			nowFn: func() time.Time { return now },
			sleepFn: func(d time.Duration) {
				totalSlept += d
				now = now.Add(d)
			},
			sampler: func() Snapshot {
				if now.Sub(start) >= 10*time.Millisecond {
					return Snapshot{Goroutines: 10, OpenFDs: 5}
				}
				return Snapshot{Goroutines: 11, OpenFDs: 5}
			},
		}

		rep := p.Check()
		if rep.Leaked {
			t.Fatalf("cleanup at 10ms within 20ms timeout must pass, got %+v", rep)
		}
		if totalSlept != 10*time.Millisecond {
			t.Fatalf("totalSlept = %v, want 10ms", totalSlept)
		}
	})
}
