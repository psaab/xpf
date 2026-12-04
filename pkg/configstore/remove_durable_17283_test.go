package configstore

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testlog"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestMigratedDurableDeleteSitesAbsentRetrySyncsDir_17283 pins #17283 (R4-Q27-01):
// every single-file durable-delete site in pkg/configstore routes through
// fsatomic.RemoveDurable and therefore honors the #5835 absent-retry rule:
//
//  1. Attempt 1 (file present, SyncDir fails): unlinks the file, calls SyncDir,
//     and propagates (or logs, for void best-effort sites) the SyncDir error.
//  2. Attempt 2 (file now ABSENT, SyncDir still fails): STILL calls SyncDir on
//     the parent directory and propagates (or logs) the SyncDir error — never
//     laundering an undurable deletion into success or "no rescue exists".
//  3. Attempt 3 (file absent, SyncDir succeeds): calls SyncDir and converges.
func TestMigratedDurableDeleteSitesAbsentRetrySyncsDir_17283(t *testing.T) {
	injectedSync := errors.New("injected SyncDir EIO (#17283)")

	type siteCase struct {
		name string
		// setup materializes the target file and returns its path plus the
		// delete invocation under test. If voidWarn is true, the delete site
		// does not return an error and logs the SyncDir failure at Warn level.
		setup    func(t *testing.T) (targetPath string, invoke func() error)
		voidWarn bool
		// wantHealedErrSubstr is non-empty when the healed absent retry still
		// reports an operator-facing absence error (DeleteRescueConfig).
		wantHealedErrSubstr string
	}

	cases := []siteCase{
		{
			name: "DB.DeleteConfirm",
			setup: func(t *testing.T) (string, func() error) {
				s := newTestStore(t)
				if err := s.db.WriteConfirm(&confirmRecord{Deadline: time.Now().Add(time.Minute)}); err != nil {
					t.Fatalf("WriteConfirm: %v", err)
				}
				return s.db.confirmPath(), s.db.DeleteConfirm
			},
		},
		{
			name: "DB.DeleteUnshared",
			setup: func(t *testing.T) (string, func() error) {
				s := newTestStore(t)
				if err := s.db.WriteUnshared(&unsharedRecord{Digest: "deadbeef"}); err != nil {
					t.Fatalf("WriteUnshared: %v", err)
				}
				return s.db.unsharedPath(), s.db.DeleteUnshared
			},
		},
		{
			name: "DB.DeleteFirstCommitHostAuthCloseout",
			setup: func(t *testing.T) (string, func() error) {
				s := newTestStore(t)
				if err := s.db.WriteFirstCommitHostAuthCloseout(1); err != nil {
					t.Fatalf("WriteFirstCommitHostAuthCloseout: %v", err)
				}
				return s.db.firstCommitHostAuthCloseoutPath(), s.db.DeleteFirstCommitHostAuthCloseout
			},
		},
		{
			name: "Store.ClearFirstCommitTeardown",
			setup: func(t *testing.T) (string, func() error) {
				s := newTestStore(t)
				s.mu.Lock()
				s.firstCommitTeardownGeneration = "gen-1"
				s.firstCommitTeardownRollbackHash = "hash-1"
				err := s.noteFirstCommitTeardownLocked()
				s.mu.Unlock()
				if err != nil {
					t.Fatalf("noteFirstCommitTeardownLocked: %v", err)
				}
				return firstCommitTeardownMarkerPath(s.db.dir), s.ClearFirstCommitTeardown
			},
		},
		{
			name: "ClearResetHandoff",
			setup: func(t *testing.T) (string, func() error) {
				prev := ResetHandoffPath
				ResetHandoffPath = filepath.Join(t.TempDir(), ".reset-handoff")
				t.Cleanup(func() { ResetHandoffPath = prev })
				if err := WriteResetHandoff("boot-17283", "", ""); err != nil {
					t.Fatalf("WriteResetHandoff: %v", err)
				}
				return ResetHandoffPath, ClearResetHandoff
			},
		},
		{
			name: "Store.DeleteRescueConfig",
			setup: func(t *testing.T) (string, func() error) {
				s := newTestStore(t)
				if _, err := s.SyncApply("system { host-name rescue-17283; }\n", nil); err != nil {
					t.Fatalf("SyncApply: %v", err)
				}
				if err := s.SaveRescueConfig(); err != nil {
					t.Fatalf("SaveRescueConfig: %v", err)
				}
				return s.rescuePath(), s.DeleteRescueConfig
			},
			wantHealedErrSubstr: "no rescue configuration exists",
		},
		{
			name: "Store.discardSupersededFirstCommitTeardownLocked",
			setup: func(t *testing.T) (string, func() error) {
				s := newTestStore(t)
				s.mu.Lock()
				s.everCommitted = true
				s.firstCommitTeardownGeneration = "gen-2"
				s.firstCommitTeardownRollbackHash = "hash-2"
				err := s.noteFirstCommitTeardownLocked()
				s.mu.Unlock()
				if err != nil {
					t.Fatalf("noteFirstCommitTeardownLocked: %v", err)
				}
				return firstCommitTeardownMarkerPath(s.db.dir), func() error {
					s.mu.Lock()
					// Re-arm flags on retry to model a restarted/repeated cleanup
					// attempt while the marker is absent on disk.
					s.firstCommitTeardownOwed = true
					s.firstCommitTeardownMarkerDurable = true
					s.everCommitted = true
					s.discardSupersededFirstCommitTeardownLocked("active-hash")
					s.mu.Unlock()
					return nil
				}
			},
			voidWarn: true,
		},
		{
			name: "Store.deleteAPIAuthMigrationStaging",
			setup: func(t *testing.T) (string, func() error) {
				s := newTestStore(t)
				stagingPath := s.apiAuthMigrationStagingPath()
				if err := fsatomic.WriteFileDurable(stagingPath, []byte(`{"version":1}`), 0600); err != nil {
					t.Fatalf("seed staging file: %v", err)
				}
				return stagingPath, func() error {
					s.deleteAPIAuthMigrationStaging()
					return nil
				}
			},
			voidWarn: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			targetPath, invoke := tc.setup(t)
			if _, err := os.Stat(targetPath); err != nil {
				t.Fatalf("setup target %s missing: %v", targetPath, err)
			}
			wantDir := filepath.Dir(targetPath)

			var logs *testlog.SyncBuffer
			if tc.voidWarn {
				logs = testlog.CaptureText(t, slog.LevelWarn)
			}

			failSync := true
			var syncedDirs []string
			t.Cleanup(fsatomic.SetAfterRemoveSyncDirForTesting(func(dir string) error {
				syncedDirs = append(syncedDirs, dir)
				if failSync {
					return injectedSync
				}
				return fsatomic.SyncDir(dir)
			}))

			// Attempt 1: file exists -> unlink succeeds, SyncDir fails.
			err1 := invoke()
			if _, statErr := os.Stat(targetPath); !os.IsNotExist(statErr) {
				t.Fatalf("attempt 1 must have unlinked %s, stat=%v", targetPath, statErr)
			}
			if len(syncedDirs) != 1 || syncedDirs[0] != wantDir {
				t.Fatalf("attempt 1 syncedDirs = %v, want [%s]", syncedDirs, wantDir)
			}
			if tc.voidWarn {
				if !strings.Contains(logs.String(), injectedSync.Error()) {
					t.Fatalf("attempt 1 must log SyncDir error %q, logs=%q", injectedSync.Error(), logs.String())
				}
				logs.Reset()
			} else if !errors.Is(err1, injectedSync) {
				t.Fatalf("attempt 1 err = %v, want errors.Is(_, %v)", err1, injectedSync)
			}

			// Attempt 2: file is now ABSENT -> retry MUST STILL call SyncDir
			// and return (or log) its error instead of treating ENOENT as done.
			err2 := invoke()
			if len(syncedDirs) != 2 || syncedDirs[1] != wantDir {
				t.Fatalf("attempt 2 (absent retry) must still sync %s; syncedDirs = %v", wantDir, syncedDirs)
			}
			if tc.voidWarn {
				if !strings.Contains(logs.String(), injectedSync.Error()) {
					t.Fatalf("attempt 2 (absent retry) must log SyncDir error %q, logs=%q", injectedSync.Error(), logs.String())
				}
				logs.Reset()
			} else if !errors.Is(err2, injectedSync) {
				t.Fatalf("attempt 2 (absent retry) err = %v, want errors.Is(_, %v)", err2, injectedSync)
			}

			// Attempt 3: SyncDir heals -> absent retry reaches SyncDir and converges.
			failSync = false
			err3 := invoke()
			if len(syncedDirs) != 3 || syncedDirs[2] != wantDir {
				t.Fatalf("attempt 3 (healed) must sync %s; syncedDirs = %v", wantDir, syncedDirs)
			}
			if tc.voidWarn {
				if strings.Contains(logs.String(), injectedSync.Error()) {
					t.Fatalf("attempt 3 (healed) logged unexpected sync error: %q", logs.String())
				}
			} else if tc.wantHealedErrSubstr != "" {
				if err3 == nil || !strings.Contains(err3.Error(), tc.wantHealedErrSubstr) {
					t.Fatalf("attempt 3 (healed) err = %v, want substring %q", err3, tc.wantHealedErrSubstr)
				}
			} else if err3 != nil {
				t.Fatalf("attempt 3 (healed) err = %v, want nil", err3)
			}
		})
	}
}
