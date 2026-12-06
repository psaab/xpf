package eventengine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/rpm"
)

func newTestStore19262(t *testing.T, activeLines ...string) *configstore.Store {
	t.Helper()
	s, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	t.Cleanup(s.Close)
	if len(activeLines) > 0 {
		if err := s.EnterConfigure(); err != nil {
			t.Fatalf("seed EnterConfigure: %v", err)
		}
		for _, line := range activeLines {
			if err := s.SetFromInput(line); err != nil {
				t.Fatalf("seed SetFromInput(%q): %v", line, err)
			}
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("seed Commit: %v", err)
		}
		s.ExitConfigure()
	}
	return s
}

func superuserPolicy19262(name string, cmds ...string) []*config.EventPolicy {
	return []*config.EventPolicy{{
		Name:         name,
		Events:       []string{"ping_test_failed"},
		PlantClass:   config.EventPlantClassSuperuser,
		ThenCommands: cmds,
	}}
}

// #19262: while applyOnce is in flight (between ops/CommitCheck and
// CandidateEqualsActiveAs, and during commitAuthFn), the event engine must hold
// a real non-empty exclusive reserved holder so named gRPC/REST sessions
// cannot edit, load, delete, or rollback 0 the candidate mid-batch.
func TestEventEngineHoldsReservedExclusiveLockMidBatch19262(t *testing.T) {
	s := newTestStore19262(t, "system host-name initial-host")

	var (
		mu             sync.Mutex
		sawCheckHolder string
		sawCheckExcl   bool
		sawAuth        configstore.CommitAuthority
		mutatorErrs    []error
	)

	e := NewWithAuthority(s, func(_ context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
		mu.Lock()
		sawAuth = auth
		mu.Unlock()
		// Attempt named gRPC/REST mutations during commit window (simulating applySem wait).
		for _, sess := range []string{"conn-b", "rest-0123456789abcdef0123456789abcdef"} {
			if err := s.SetFromInputAsPlantClass(sess, config.EventPlantClassSuperuser, "system host-name hijacked-in-commit"); !errors.Is(err, configstore.ErrConfigLockedByOther) {
				mu.Lock()
				mutatorErrs = append(mutatorErrs, err)
				mu.Unlock()
			}
			if err := s.LoadMergeAsPlantClass(sess, config.EventPlantClassSuperuser, "set system host-name hijacked-merge"); !errors.Is(err, configstore.ErrConfigLockedByOther) {
				mu.Lock()
				mutatorErrs = append(mutatorErrs, err)
				mu.Unlock()
			}
			if err := s.RollbackAsPlantClass(sess, config.EventPlantClassSuperuser, 0); !errors.Is(err, configstore.ErrConfigLockedByOther) {
				mu.Lock()
				mutatorErrs = append(mutatorErrs, err)
				mu.Unlock()
			}
			if s.ExitConfigureSession(sess) {
				mu.Lock()
				mutatorErrs = append(mutatorErrs, errors.New("non-holder released system lock during commit"))
				mu.Unlock()
			}
		}
		_, gen, err := s.CompileCandidateGen()
		if err != nil {
			return nil, err
		}
		return s.CommitWithDescriptionGenAs(auth, comment, gen)
	})
	defer e.Close()

	e.beforeCandidateCheckFn = func() {
		holder, locked := s.ConfigHolder()
		excl := s.IsExclusiveLocked()
		mu.Lock()
		sawCheckHolder = holder
		sawCheckExcl = locked && excl
		mu.Unlock()

		// Attempt rollback 0 and set from named sessions right before CandidateEqualsActiveAs:
		// previously this reset candidate==active and silently suppressed remediation.
		for _, sess := range []string{"conn-b", "rest-fedcba9876543210fedcba9876543210"} {
			if err := s.RollbackAsPlantClass(sess, config.EventPlantClassSuperuser, 0); !errors.Is(err, configstore.ErrConfigLockedByOther) {
				mu.Lock()
				mutatorErrs = append(mutatorErrs, err)
				mu.Unlock()
			}
			if err := s.SetFromInputAsPlantClass(sess, config.EventPlantClassSuperuser, "system host-name hijacked-pre-check"); !errors.Is(err, configstore.ErrConfigLockedByOther) {
				mu.Lock()
				mutatorErrs = append(mutatorErrs, err)
				mu.Unlock()
			}
			if err := s.DeleteFromInputAsPlantClass(sess, config.EventPlantClassSuperuser, "system host-name"); !errors.Is(err, configstore.ErrConfigLockedByOther) {
				mu.Lock()
				mutatorErrs = append(mutatorErrs, err)
				mu.Unlock()
			}
		}
	}

	e.Apply(superuserPolicy19262("failover", "set system host-name remediated-by-engine"))
	e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "probe1"})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && e.Stats().Committed < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	st := e.Stats()
	if st.Committed != 1 || st.SkippedNoChange != 0 || st.Rejected != 0 {
		t.Fatalf("Stats() = %+v, want Committed=1 SkippedNoChange=0 Rejected=0", st)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawCheckExcl || !strings.HasPrefix(sawCheckHolder, configstore.EventEngineHolderPrefix) {
		t.Fatalf("mid-batch holder = (%q, excl=%v), want prefix %q exclusive=true",
			sawCheckHolder, sawCheckExcl, configstore.EventEngineHolderPrefix)
	}
	if !sawAuth.IsInternal() || sawAuth.JournalPrincipal() != configstore.EventEnginePrincipal || sawAuth.SessionID() != sawCheckHolder {
		t.Fatalf("commit authority = (internal=%v, principal=%q, session=%q), want (true, %q, %q)",
			sawAuth.IsInternal(), sawAuth.JournalPrincipal(), sawAuth.SessionID(), configstore.EventEnginePrincipal, sawCheckHolder)
	}
	if len(mutatorErrs) > 0 {
		t.Fatalf("unexpected non-ErrConfigLockedByOther outcomes from named sessions mid-batch: %v", mutatorErrs)
	}
	if active := s.ActiveConfig(); active == nil || active.System.HostName != "remediated-by-engine" {
		t.Fatalf("active host-name = %+v, want remediated-by-engine", active)
	}
	if entries, err := s.ListCommitHistory(0); err != nil || len(entries) == 0 || entries[len(entries)-1].Principal != configstore.EventEnginePrincipal {
		t.Fatalf("journal principal = %+v (err=%v), want %q", entries, err, configstore.EventEnginePrincipal)
	}

	// Post-release: lock must be clear so subsequent named sessions work normally.
	if holder, locked := s.ConfigHolder(); locked || holder != "" {
		t.Fatalf("post-commit ConfigHolder() = (%q, %v), want (\"\", false)", holder, locked)
	}
	if err := s.EnterConfigureSession("conn-b"); err != nil {
		t.Fatalf("post-commit EnterConfigureSession(conn-b): %v", err)
	}
	if err := s.SetFromInputAs("conn-b", "system host-name operator-followup"); err != nil {
		t.Fatalf("post-commit SetFromInputAs(conn-b): %v", err)
	}
	s.ExitConfigureSession("conn-b")
}

// #19262: if an operator force-clears the config lock mid-batch (or an
// internal mutation alters the candidate after staging), the event engine must
// NOT misclassify a replacement clean candidate as a no-op, must NOT promote
// another session's candidate under system:event-engine, must NOT release the
// successor's lock, and must NOT arm #16774 30s failureBackoff on transient
// lock eviction.
func TestEventEngineForceClearAndPostMintMutationRefused19262(t *testing.T) {
	t.Run("ForceClearBeforeCandidateCheckDoesNotSkipAsNoOp", func(t *testing.T) {
		s := newTestStore19262(t, "system host-name initial-host")
		e := New(s, nil)
		defer e.Close()
		var once sync.Once
		e.beforeCandidateCheckFn = func() {
			once.Do(func() {
				s.ForceExitConfigure()
				if err := s.EnterConfigureSession("conn-b"); err != nil {
					t.Errorf("successor EnterConfigureSession(conn-b): %v", err)
				}
			})
		}
		e.Apply(superuserPolicy19262("p1", "set system host-name engine-edit"))
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "p1"})

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Rejected < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		st := e.Stats()
		if st.Rejected != 1 || st.SkippedNoChange != 0 || st.Committed != 0 {
			t.Fatalf("Stats() = %+v, want Rejected=1 SkippedNoChange=0 Committed=0", st)
		}
		// Successor conn-b must still hold its config lock.
		if holder, locked := s.ConfigHolder(); !locked || holder != "conn-b" {
			t.Fatalf("ConfigHolder() = (%q, %v), want (\"conn-b\", true)", holder, locked)
		}
		// Eviction must NOT arm failureBackoff: releasing conn-b lets a follow-up event commit immediately.
		e.mu.Lock()
		failedAt := e.runtime["p1"].failedTrigger
		e.mu.Unlock()
		if !failedAt.IsZero() {
			t.Fatalf("failedTrigger = %v, want zero after transient lock eviction", failedAt)
		}
		s.ExitConfigureSession("conn-b")
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "p1"})
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Committed < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if e.Stats().Committed != 1 {
			t.Fatalf("follow-up event after eviction did not commit immediately: Stats=%+v", e.Stats())
		}
	})

	t.Run("ForceClearDuringCommitDoesNotPromoteSuccessorOrArmBackoff", func(t *testing.T) {
		s := newTestStore19262(t, "system host-name initial-host")
		var commitErr error
		var mu sync.Mutex
		var once sync.Once
		e := NewWithAuthority(s, func(_ context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
			once.Do(func() {
				s.ForceExitConfigure()
				if err := s.EnterConfigureSession("conn-b"); err != nil {
					t.Errorf("successor EnterConfigureSession(conn-b): %v", err)
				}
				if err := s.SetFromInputAs("conn-b", "system host-name conn-b-staged"); err != nil {
					t.Errorf("successor SetFromInputAs: %v", err)
				}
			})
			_, curGen, err := s.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			compiled, err := s.CommitWithDescriptionGenAs(auth, comment, curGen)
			mu.Lock()
			if commitErr == nil {
				commitErr = err
			}
			mu.Unlock()
			return compiled, err
		})
		defer e.Close()

		e.Apply(superuserPolicy19262("p2", "set system host-name engine-edit"))
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "p2"})

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Rejected < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		mu.Lock()
		gotErr := commitErr
		mu.Unlock()
		if !errors.Is(gotErr, configstore.ErrConfigHolderTurnover) {
			t.Fatalf("commit error after ForceExitConfigure = %v, want ErrConfigHolderTurnover", gotErr)
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "initial-host" {
			t.Fatalf("active host-name = %+v, want initial-host (conn-b candidate must not promote)", active)
		}
		if holder, locked := s.ConfigHolder(); !locked || holder != "conn-b" {
			t.Fatalf("ConfigHolder() = (%q, %v), want (\"conn-b\", true) (evicted engine must not release successor)", holder, locked)
		}
		// Transient holder turnover must NOT arm 30s failureBackoff.
		e.mu.Lock()
		failedAt := e.runtime["p2"].failedTrigger
		e.mu.Unlock()
		if !failedAt.IsZero() {
			t.Fatalf("failedTrigger = %v, want zero after ErrConfigHolderTurnover", failedAt)
		}
		s.ExitConfigureSession("conn-b")
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "p2"})
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Committed < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if e.Stats().Committed != 1 {
			t.Fatalf("follow-up event after turnover did not commit immediately: Stats=%+v", e.Stats())
		}
	})

	t.Run("InternalMutationAfterMintRefused", func(t *testing.T) {
		s := newTestStore19262(t, "system host-name initial-host")
		var commitErr error
		var mu sync.Mutex
		e := NewWithAuthority(s, func(_ context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
			if err := s.SetFromInput("system host-name internal-tamper"); err != nil {
				return nil, err
			}
			_, curGen, err := s.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			compiled, err := s.CommitWithDescriptionGenAs(auth, comment, curGen)
			mu.Lock()
			commitErr = err
			mu.Unlock()
			return compiled, err
		})
		defer e.Close()

		e.Apply(superuserPolicy19262("p3", "set system host-name engine-edit"))
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "p3"})

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Rejected < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		mu.Lock()
		gotErr := commitErr
		mu.Unlock()
		if !errors.Is(gotErr, configstore.ErrCommitCandidateChanged) {
			t.Fatalf("commit error after post-mint internal edit = %v, want ErrCommitCandidateChanged", gotErr)
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "initial-host" {
			t.Fatalf("active host-name = %+v, want initial-host", active)
		}
		if holder, locked := s.ConfigHolder(); locked || holder != "" {
			t.Fatalf("ConfigHolder() = (%q, %v), want (\"\", false) after failure teardown", holder, locked)
		}
	})
}

// #19262: RG0 demotion + SyncApplyGated mid-batch (both before
// CandidateEqualsActiveAs and during commitAuthFn) must surface
// ErrClusterReadOnly and preserve #10874 HA deferral without counting
// SkippedNoChange or arming failureBackoff.
func TestEventEngineHADemotionAndSyncMidBatchDefersCleanly19262(t *testing.T) {
	t.Run("BeforeCandidateCheck", func(t *testing.T) {
		s := newTestStore19262(t, "system host-name initial-host")
		e := New(s, nil)
		defer e.Close()

		demoted := make(chan struct{})
		var once sync.Once
		e.beforeCandidateCheckFn = func() {
			once.Do(func() {
				s.SetClusterReadOnly(true)
				if _, err := s.SyncApplyGated(context.Background(), "system { host-name synced-from-primary; }\n", nil, nil); err != nil {
					t.Errorf("SyncApplyGated: %v", err)
				}
				close(demoted)
			})
		}

		e.Apply(superuserPolicy19262("ha-pre", "set system host-name engine-remediated"))
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "ha-pre"})

		select {
		case <-demoted:
		case <-time.After(3 * time.Second):
			t.Fatal("beforeCandidateCheckFn did not fire")
		}
		// Wait until the worker parks on the closed HA publication gate.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.publishEnabled.Load() {
			time.Sleep(5 * time.Millisecond)
		}
		if e.publishEnabled.Load() {
			t.Fatal("worker did not defer on ErrClusterReadOnly after demotion+sync")
		}
		st := e.Stats()
		if st.Committed != 0 || st.SkippedNoChange != 0 || st.Rejected != 0 {
			t.Fatalf("while deferred Stats() = %+v, want all zero", st)
		}

		// Promote back to primary and reopen publication: deferred action commits.
		s.SetClusterReadOnly(false)
		e.SetPublishEnabled(true)
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Committed < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if e.Stats().Committed != 1 || e.Stats().Rejected != 0 || e.Stats().SkippedNoChange != 0 {
			t.Fatalf("post-promotion Stats() = %+v, want Committed=1 Rejected=0 SkippedNoChange=0", e.Stats())
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "engine-remediated" {
			t.Fatalf("active host-name = %+v, want engine-remediated", active)
		}
	})

	t.Run("DuringCommitAuthFn", func(t *testing.T) {
		s := newTestStore19262(t, "system host-name initial-host")
		demoted := make(chan struct{})
		var once sync.Once
		e := NewWithAuthority(s, func(_ context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
			once.Do(func() {
				s.SetClusterReadOnly(true)
				if _, err := s.SyncApplyGated(context.Background(), "system { host-name synced-from-primary; }\n", nil, nil); err != nil {
					t.Errorf("SyncApplyGated: %v", err)
				}
				close(demoted)
			})
			_, curGen, err := s.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return s.CommitWithDescriptionGenAs(auth, comment, curGen)
		})
		defer e.Close()

		e.Apply(superuserPolicy19262("ha-commit", "set system host-name engine-remediated"))
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "ha-commit"})

		select {
		case <-demoted:
		case <-time.After(3 * time.Second):
			t.Fatal("commitAuthFn did not fire")
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.publishEnabled.Load() {
			time.Sleep(5 * time.Millisecond)
		}
		if e.publishEnabled.Load() {
			t.Fatal("worker did not defer on ErrClusterReadOnly during commitAuthFn")
		}
		st := e.Stats()
		if st.Committed != 0 || st.SkippedNoChange != 0 || st.Rejected != 0 {
			t.Fatalf("while deferred Stats() = %+v, want all zero", st)
		}
		e.mu.Lock()
		failedAt := e.runtime["ha-commit"].failedTrigger
		e.mu.Unlock()
		if !failedAt.IsZero() {
			t.Fatalf("failedTrigger = %v, want zero on HA deferral", failedAt)
		}

		// Promote back to primary: deferred action replays and commits cleanly.
		s.SetClusterReadOnly(false)
		e.SetPublishEnabled(true)
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Committed < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if e.Stats().Committed != 1 || e.Stats().Rejected != 0 {
			t.Fatalf("post-promotion Stats() = %+v, want Committed=1 Rejected=0", e.Stats())
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "engine-remediated" {
			t.Fatalf("active host-name = %+v, want engine-remediated", active)
		}
	})
}

// #19262: a commit-confirmed timeout (PromoteRollback) firing mid-batch must
// never trick CandidateEqualsActiveAs into counting SkippedNoChange+cooldown
// and must never arm 30s failureBackoff.
func TestEventEnginePromoteRollbackMidBatchNoFalseNoOpOrBackoff19262(t *testing.T) {
	setupArmedStore := func(t *testing.T) *configstore.Store {
		t.Helper()
		s := newTestStore19262(t, "system host-name base-a")
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.SetFromInput("system host-name confirmed-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatal(err)
		}
		s.ExitConfigure()
		return s
	}

	t.Run("BeforeCandidateCheck", func(t *testing.T) {
		s := setupArmedStore(t)
		e := New(s, nil)
		defer e.Close()
		var once sync.Once
		e.beforeCandidateCheckFn = func() {
			once.Do(func() {
				if _, ok := s.PromoteRollback(s.ConfirmGenForTesting()); !ok {
					t.Error("PromoteRollback failed")
				}
			})
		}

		e.Apply(superuserPolicy19262("rb-pre", "set system host-name engine-remediated"))
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "rb-pre"})

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Rejected < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		st := e.Stats()
		if st.Rejected != 1 || st.SkippedNoChange != 0 || st.Committed != 0 {
			t.Fatalf("Stats() = %+v, want Rejected=1 SkippedNoChange=0 Committed=0", st)
		}
		e.mu.Lock()
		failedAt := e.runtime["rb-pre"].failedTrigger
		e.mu.Unlock()
		if !failedAt.IsZero() {
			t.Fatalf("failedTrigger = %v, want zero after PromoteRollback", failedAt)
		}
		// Immediate follow-up event must commit without waiting 30s.
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "rb-pre"})
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Committed < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if e.Stats().Committed != 1 {
			t.Fatalf("follow-up after PromoteRollback did not commit: Stats=%+v", e.Stats())
		}
	})

	t.Run("DuringCommitAuthFn", func(t *testing.T) {
		s := setupArmedStore(t)
		var once sync.Once
		var commitErr error
		var mu sync.Mutex
		e := NewWithAuthority(s, func(_ context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
			once.Do(func() {
				if _, ok := s.PromoteRollback(s.ConfirmGenForTesting()); !ok {
					t.Error("PromoteRollback failed")
				}
			})
			_, curGen, err := s.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			compiled, err := s.CommitWithDescriptionGenAs(auth, comment, curGen)
			mu.Lock()
			if commitErr == nil {
				commitErr = err
			}
			mu.Unlock()
			return compiled, err
		})
		defer e.Close()

		e.Apply(superuserPolicy19262("rb-commit", "set system host-name engine-remediated"))
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "rb-commit"})

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Rejected < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		mu.Lock()
		gotErr := commitErr
		mu.Unlock()
		if !errors.Is(gotErr, configstore.ErrCommitConfirmedRolledBack) {
			t.Fatalf("commit error after PromoteRollback = %v, want ErrCommitConfirmedRolledBack", gotErr)
		}
		e.mu.Lock()
		failedAt := e.runtime["rb-commit"].failedTrigger
		e.mu.Unlock()
		if !failedAt.IsZero() {
			t.Fatalf("failedTrigger = %v, want zero after ErrCommitConfirmedRolledBack", failedAt)
		}
		// Immediate follow-up event commits cleanly without 30s backoff.
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "rb-commit"})
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Committed < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if e.Stats().Committed != 1 {
			t.Fatalf("follow-up after PromoteRollback did not commit: Stats=%+v", e.Stats())
		}
	})
}

// #19262: error, cancellation, and panic inside applyOnce must always release
// the reserved system lock and discard the staged candidate cleanly.
func TestEventEngineReleasesLockOnErrorCancelAndPanic19262(t *testing.T) {
	t.Run("CommitError", func(t *testing.T) {
		s := newTestStore19262(t, "system host-name initial")
		var called atomic.Bool
		e := NewWithAuthority(s, func(context.Context, configstore.CommitAuthority, string) (*config.Config, error) {
			called.Store(true)
			return nil, context.Canceled
		})
		defer e.Close()
		e.Apply(superuserPolicy19262("p-err", "set system host-name partial"))
		e.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "p-err"})

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && e.Stats().Rejected < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if !called.Load() {
			t.Fatal("commit callback was never invoked")
		}
		st := e.Stats()
		if st.Rejected != 1 || st.Committed != 0 {
			t.Fatalf("Stats() = %+v, want Rejected=1 Committed=0", st)
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "initial" {
			t.Fatalf("active host-name = %+v, want initial", active)
		}
		if holder, locked := s.ConfigHolder(); locked || holder != "" {
			t.Fatalf("after commit cancel ConfigHolder() = (%q, %v), want (\"\", false)", holder, locked)
		}
		if cand := s.ShowCandidateSet(); cand != "" {
			t.Fatalf("candidate survived failed batch:\n%s", cand)
		}
	})

	t.Run("PanicReleasesLockAndDiscardsCandidate", func(t *testing.T) {
		s := newTestStore19262(t, "system host-name initial")
		e := NewWithAuthority(s, func(context.Context, configstore.CommitAuthority, string) (*config.Config, error) {
			panic("simulated commit callback panic")
		})
		defer e.Close()
		e.Apply(superuserPolicy19262("p-panic", "set system host-name panic-partial"))
		act := plannedAction{
			policyName: "p-panic",
			semRev:     e.semRev["p-panic"],
			plantClass: config.EventPlantClassSuperuser,
			event:      "ping_test_failed",
			ops:        []plannedOp{{setInput: "system host-name panic-partial", raw: "set system host-name panic-partial"}},
		}
		panicked := false
		func() {
			defer func() {
				if r := recover(); r != nil {
					panicked = true
				}
			}()
			_ = e.applyOnce(context.Background(), act)
		}()
		if !panicked {
			t.Fatal("expected panic from commit callback")
		}
		if holder, locked := s.ConfigHolder(); locked || holder != "" {
			t.Fatalf("after panic ConfigHolder() = (%q, %v), want (\"\", false)", holder, locked)
		}
		if cand := s.ShowCandidateSet(); cand != "" {
			t.Fatalf("candidate survived panic:\n%s", cand)
		}
		if err := s.EnterConfigureSession("conn-after-panic"); err != nil {
			t.Fatalf("subsequent EnterConfigureSession after panic: %v", err)
		}
		s.ExitConfigureSession("conn-after-panic")
	})
}
