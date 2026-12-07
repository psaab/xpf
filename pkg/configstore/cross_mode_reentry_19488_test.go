package configstore

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// #19488: cross-mode self-reentry (shared holder calling EnterConfigureExclusive,
// or exclusive holder calling EnterConfigureSession) previously missed the
// mode-specific self-check and fell through to reclaimStaleLockLocked().
// Past the 10-minute idle lease, the holder reclaimed its OWN lock, wiped its
// staged candidate (IsDirty() true -> false), deleted its reclaimedHolders
// mark, and returned nil. Even on a fresh lease it returned misleading
// ErrConfigLocked ("configuration is locked by another user").
//
// FAIL-ON-REVERT: removing the effectiveHolderLocked() check before
// reclaimStaleLockLocked in either EnterConfigureSession or
// enterConfigureExclusive turns both the stale-lease wipe tests and the
// fresh-lease distinct-error tests RED.

func TestCrossModeSelfReentryPreservesCandidateFreshAndStale19488(t *testing.T) {
	cases := []struct {
		name           string
		startExclusive bool
		stale          bool
		wantSubstr     string
	}{
		{"shared-to-exclusive/fresh", false, false, "currently shared; requested exclusive"},
		{"shared-to-exclusive/stale", false, true, "currently shared; requested exclusive"},
		{"exclusive-to-shared/fresh", true, false, "currently exclusive; requested shared"},
		{"exclusive-to-shared/stale", true, true, "currently exclusive; requested shared"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			const holder = "sess-19488"
			const stagedHost = "staged-host-19488"

			if tc.startExclusive {
				if err := s.EnterConfigureExclusive(holder); err != nil {
					t.Fatalf("EnterConfigureExclusive: %v", err)
				}
			} else {
				if err := s.EnterConfigureSession(holder); err != nil {
					t.Fatalf("EnterConfigureSession: %v", err)
				}
			}

			if err := s.SetFromInputAs(holder, "system host-name "+stagedHost); err != nil {
				t.Fatalf("SetFromInputAs: %v", err)
			}
			s.SetEditPath([]string{"system"})
			if !s.IsDirty() {
				t.Fatal("precondition: staged edit must mark candidate dirty")
			}
			epochBefore := s.HolderEpoch()
			s.mu.RLock()
			lockAtBefore := s.configLockAt
			s.mu.RUnlock()

			if tc.stale {
				backdateConfigLock(t, s, configLockLeaseTTL+time.Minute)
				s.mu.RLock()
				lockAtBefore = s.configLockAt
				s.mu.RUnlock()
			}

			var err error
			if tc.startExclusive {
				err = s.EnterConfigureSession(holder)
			} else {
				err = s.EnterConfigureExclusive(holder)
			}
			if !errors.Is(err, ErrConfigAlreadyInMode) {
				t.Fatalf("cross-mode re-entry err = %v, want ErrConfigAlreadyInMode", err)
			}
			if errors.Is(err, ErrConfigLocked) {
				t.Fatalf("cross-mode re-entry must not report misleading ErrConfigLocked: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("err = %q, want substring %q", err.Error(), tc.wantSubstr)
			}

			// Candidate, dirty bit, lock mode, holder, epoch, editPath, lease
			// timestamp, and reclaimedHolders must ALL remain untouched.
			if !s.IsDirty() {
				t.Fatal("cross-mode re-entry discarded staged edits (IsDirty=false)")
			}
			if got := s.ShowCandidateSet(); !strings.Contains(got, stagedHost) {
				t.Fatalf("candidate lost staged host %q:\n%s", stagedHost, got)
			}
			if gotHolder, locked := s.ConfigHolder(); !locked || gotHolder != holder {
				t.Fatalf("ConfigHolder() = (%q, %v), want (%q, true)", gotHolder, locked, holder)
			}
			if gotExcl := s.IsExclusiveLocked(); gotExcl != tc.startExclusive {
				t.Fatalf("IsExclusiveLocked() = %v, want %v", gotExcl, tc.startExclusive)
			}
			if gotEpoch := s.HolderEpoch(); gotEpoch != epochBefore {
				t.Fatalf("HolderEpoch() advanced from %d to %d on refused cross-mode call", epochBefore, gotEpoch)
			}
			if gotPath := strings.Join(s.GetEditPath(), " "); gotPath != "system" {
				t.Fatalf("editPath = %q, want %q", gotPath, "system")
			}
			s.mu.RLock()
			_, markedReclaimed := s.reclaimedHolders[holder]
			lockAtAfter := s.configLockAt
			s.mu.RUnlock()
			if markedReclaimed {
				t.Fatal("holder was marked in reclaimedHolders on refused cross-mode call")
			}
			if !lockAtAfter.Equal(lockAtBefore) {
				t.Fatalf("refused cross-mode call mutated configLockAt: before=%v after=%v", lockAtBefore, lockAtAfter)
			}

			// Subsequent mutation + commit by the original holder MUST succeed
			// and promote the staged edit (not an empty active clone).
			if err := s.SetFromInputAs(holder, "system domain-name keep-19488.example"); err != nil {
				t.Fatalf("SetFromInputAs after refused cross-mode call: %v", err)
			}
			authority, err := s.AuthorizeCommit(holder)
			if err != nil {
				t.Fatalf("AuthorizeCommit: %v", err)
			}
			_, gen, err := s.CompileCandidateGen()
			if err != nil {
				t.Fatalf("CompileCandidateGen: %v", err)
			}
			compiled, err := s.CommitWithDescriptionGenAs(authority, "commit after cross-mode refusal", gen)
			if err != nil {
				t.Fatalf("CommitWithDescriptionGenAs: %v", err)
			}
			if compiled.System.HostName != stagedHost {
				t.Fatalf("committed HostName = %q, want %q (staged edits were lost)", compiled.System.HostName, stagedHost)
			}
		})
	}
}

// Control: refusing cross-mode self-reentry past the idle lease MUST NOT refresh
// the idle lease, so a DIFFERENT session can still reclaim an actually expired
// idle lease (in both shared and exclusive directions).
func TestDifferentSessionStillReclaimsExpiredLeaseAfterCrossModeRefusal19488(t *testing.T) {
	for _, startExclusive := range []bool{false, true} {
		for _, intruderExclusive := range []bool{false, true} {
			name := "shared"
			if startExclusive {
				name = "exclusive"
			}
			if intruderExclusive {
				name += "-reclaimed-by-exclusive"
			} else {
				name += "-reclaimed-by-shared"
			}
			t.Run(name, func(t *testing.T) {
				s := newTestStore(t)
				if startExclusive {
					if err := s.EnterConfigureExclusive("sess-a"); err != nil {
						t.Fatalf("EnterConfigureExclusive(sess-a): %v", err)
					}
				} else {
					if err := s.EnterConfigureSession("sess-a"); err != nil {
						t.Fatalf("EnterConfigureSession(sess-a): %v", err)
					}
				}
				if err := s.SetFromInputAs("sess-a", "system host-name stale-a"); err != nil {
					t.Fatalf("SetFromInputAs: %v", err)
				}
				backdateConfigLock(t, s, configLockLeaseTTL+time.Minute)

				// Self cross-mode call is refused and must not refresh the lease.
				var selfErr error
				if startExclusive {
					selfErr = s.EnterConfigureSession("sess-a")
				} else {
					selfErr = s.EnterConfigureExclusive("sess-a")
				}
				if !errors.Is(selfErr, ErrConfigAlreadyInMode) {
					t.Fatalf("self cross-mode err = %v, want ErrConfigAlreadyInMode", selfErr)
				}

				// Different session MUST still reclaim the expired idle lease.
				var reclaimErr error
				if intruderExclusive {
					reclaimErr = s.EnterConfigureExclusive("sess-b")
				} else {
					reclaimErr = s.EnterConfigureSession("sess-b")
				}
				if reclaimErr != nil {
					t.Fatalf("different session reclaim after expired lease = %v, want nil", reclaimErr)
				}
				if holder, locked := s.ConfigHolder(); !locked || holder != "sess-b" {
					t.Fatalf("ConfigHolder() = (%q, %v), want (%q, true)", holder, locked, "sess-b")
				}
				if s.IsExclusiveLocked() != intruderExclusive {
					t.Fatalf("IsExclusiveLocked() = %v, want %v", s.IsExclusiveLocked(), intruderExclusive)
				}
				if s.IsDirty() {
					t.Fatal("reclaiming session inherited dirty candidate from expired holder")
				}
			})
		}
	}
}

// Control: exiting config mode cleanly allows the same session to enter the
// opposite mode, and anonymous internal EnterConfigure() past the idle lease
// still reclaims rather than matching ErrConfigAlreadyInMode.
func TestCrossModeSwitchAfterExitAndInternalReclaimControl19488(t *testing.T) {
	s := newTestStore(t)

	// Shared -> exit -> exclusive -> exit -> shared.
	if err := s.EnterConfigureSession("sess-switch"); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if !s.ExitConfigureSession("sess-switch") {
		t.Fatal("ExitConfigureSession(shared) returned false")
	}
	if err := s.EnterConfigureExclusive("sess-switch"); err != nil {
		t.Fatalf("EnterConfigureExclusive after exit: %v", err)
	}
	if !s.IsExclusiveLocked() {
		t.Fatal("expected exclusive lock after switching modes")
	}
	if !s.ExitConfigureSession("sess-switch") {
		t.Fatal("ExitConfigureSession(exclusive) returned false")
	}
	if err := s.EnterConfigureSession("sess-switch"); err != nil {
		t.Fatalf("EnterConfigureSession after exclusive exit: %v", err)
	}
	if s.IsExclusiveLocked() {
		t.Fatal("expected shared lock after switching back")
	}

	// Internal EnterConfigure() (sessionID == "") must still reclaim an expired
	// lock held by a named session.
	backdateConfigLock(t, s, configLockLeaseTTL+time.Minute)
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("internal EnterConfigure reclaim = %v, want nil", err)
	}
	if holder, locked := s.ConfigHolder(); !locked || holder != "" {
		t.Fatalf("ConfigHolder() after internal reclaim = (%q, %v), want (\"\", true)", holder, locked)
	}
}

// Race guard: concurrent cross-mode re-entry attempts alongside mutations on
// the same stale-aged session must never race or discard staged edits.
func TestCrossModeSelfReentryConcurrentRace19488(t *testing.T) {
	s := newTestStore(t)
	const holder = "sess-race-19488"
	if err := s.EnterConfigureSession(holder); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if err := s.SetFromInputAs(holder, "system host-name race-keep-19488"); err != nil {
		t.Fatalf("SetFromInputAs: %v", err)
	}
	backdateConfigLock(t, s, configLockLeaseTTL+time.Minute)

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				err := s.EnterConfigureExclusive(holder)
				if !errors.Is(err, ErrConfigAlreadyInMode) {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 20; j++ {
			_ = s.ShowCandidateSet()
			_ = s.IsDirty()
			_, _ = s.ConfigHolder()
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent cross-mode call returned unexpected error: %v", err)
	}
	if !s.IsDirty() {
		t.Fatal("concurrent cross-mode calls cleared dirty bit")
	}
	if got := s.ShowCandidateSet(); !strings.Contains(got, "race-keep-19488") {
		t.Fatalf("concurrent cross-mode calls wiped candidate:\n%s", got)
	}
}
