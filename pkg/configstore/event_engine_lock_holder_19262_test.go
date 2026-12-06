package configstore

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19262: autonomous event-engine remediation must hold the config lock under
// a real, non-empty, exclusive reserved system holder identity rather than
// empty-holder EnterConfigure(). Leaving effectiveHolderLocked()=="" allowed
// any named gRPC/REST session to pass ensureHolderLocked mid-batch, inject
// edits that were later promoted as system:event-engine, or issue rollback 0
// to suppress remediation while arming cooldown.

func TestSystemExclusiveLockBlocksNamedSessionMutators19262(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(store.Close)

	// Exclusive mode must never admit an empty or whitespace-only holder, and
	// public EnterConfigureSession/EnterConfigureExclusive must reject the
	// reserved "system:" namespace and whitespace-only session IDs.
	for _, bad := range []string{"", "   ", "system:event-engine:spoof", " system:spoof"} {
		if err := store.EnterConfigureExclusive(bad); err == nil {
			t.Fatalf("EnterConfigureExclusive(%q) succeeded, want error", bad)
		}
	}
	for _, bad := range []string{"   ", "system:event-engine:spoof", " system:spoof"} {
		if err := store.EnterConfigureSession(bad); err == nil {
			t.Fatalf("EnterConfigureSession(%q) succeeded, want error", bad)
		}
	}
	if _, locked := store.ConfigHolder(); locked {
		t.Fatal("failed EnterConfigure* calls left lock held")
	}

	// NewSystemConfigHolder must normalize empty/bare prefixes to a safe system holder.
	for _, raw := range []string{"", "   ", "system:", "system:   "} {
		h := NewSystemConfigHolder(raw)
		if !strings.HasPrefix(h, ReservedSystemHolderPrefix+"internal:") {
			t.Fatalf("NewSystemConfigHolder(%q) = %q, want prefix %q", raw, h, ReservedSystemHolderPrefix+"internal:")
		}
	}

	holder, err := store.EnterConfigureSystem(EventEnginePrincipal)
	if err != nil {
		t.Fatalf("EnterConfigureSystem: %v", err)
	}
	if !strings.HasPrefix(holder, EventEngineHolderPrefix) {
		t.Fatalf("EnterConfigureSystem holder = %q, want prefix %q", holder, EventEngineHolderPrefix)
	}
	if got, locked := store.ConfigHolder(); !locked || got != holder {
		t.Fatalf("ConfigHolder() = (%q, %v), want (%q, true)", got, locked, holder)
	}
	if !store.IsExclusiveLocked() {
		t.Fatal("IsExclusiveLocked() = false, want true while system batch holds lock")
	}

	// Empty-holder EnterConfigureExclusive while locked (even past lease TTL)
	// must return the non-retryable validation error without reclaiming the lock.
	backdateConfigLock(t, store, configLockLeaseTTL+time.Minute)
	if err := store.EnterConfigureExclusive(""); err == nil || errors.Is(err, ErrConfigLocked) {
		t.Fatalf("EnterConfigureExclusive(\"\") while locked = %v, want non-ErrConfigLocked validation error", err)
	}
	if got, locked := store.ConfigHolder(); !locked || got != holder {
		t.Fatalf("empty EnterConfigureExclusive reclaimed lock: ConfigHolder() = (%q, %v), want (%q, true)", got, locked, holder)
	}

	// Stage a remediation edit under the system holder (also refreshes lease).
	if err := store.SetFromInputAsPlantClass(holder, config.EventPlantClassSuperuser, "system host-name event-remediated"); err != nil {
		t.Fatalf("SetFromInputAsPlantClass(system holder): %v", err)
	}
	before := store.ShowCandidateSet()
	stagedDiscard := store.RollbackDiscardGen()
	stagedGen := store.CandidateGeneration()

	// Named gRPC, REST, and local-CLI sessions must all be refused across
	// every mutation, rollback, check, and commit-authorize entry point.
	namedSessions := []string{
		"conn-b",
		"rest-0123456789abcdef0123456789abcdef",
		"local-cli",
	}
	for _, sess := range namedSessions {
		t.Run(sess, func(t *testing.T) {
			mutators := []struct {
				name string
				fn   func() error
			}{
				{"SetAs", func() error { return store.SetAs(sess, []string{"system", "host-name", "hijacked"}) }},
				{"SetFromInputAs", func() error { return store.SetFromInputAs(sess, "system host-name hijacked") }},
				{"SetFromInputAsPlantClass", func() error {
					return store.SetFromInputAsPlantClass(sess, config.EventPlantClassSuperuser, "system host-name hijacked")
				}},
				{"DeleteAs", func() error { return store.DeleteAs(sess, []string{"system", "host-name"}) }},
				{"DeleteAsGroupedPlantClass", func() error {
					return store.DeleteAsGroupedPlantClass(sess, config.EventPlantClassSuperuser, []string{"system", "host-name"}, nil)
				}},
				{"DeleteFromInputAsPlantClass", func() error {
					return store.DeleteFromInputAsPlantClass(sess, config.EventPlantClassSuperuser, "system host-name")
				}},
				{"DeactivateFromInputAsPlantClass", func() error {
					return store.DeactivateFromInputAsPlantClass(sess, config.EventPlantClassSuperuser, "system host-name")
				}},
				{"ActivateFromInputAsPlantClass", func() error {
					return store.ActivateFromInputAsPlantClass(sess, config.EventPlantClassSuperuser, "system host-name")
				}},
				{"CopyAsPlantClass", func() error {
					return store.CopyAsPlantClass(sess, config.EventPlantClassSuperuser, []string{"system", "host-name"}, []string{"system", "domain-name"})
				}},
				{"RenameAsPlantClass", func() error {
					return store.RenameAsPlantClass(sess, config.EventPlantClassSuperuser, []string{"system", "host-name"}, []string{"system", "domain-name"})
				}},
				{"InsertAsPlantClass", func() error {
					return store.InsertAsPlantClass(sess, config.EventPlantClassSuperuser, []string{"a"}, []string{"b"}, true)
				}},
				{"AnnotateAsPlantClass", func() error {
					return store.AnnotateAsPlantClass(sess, config.EventPlantClassSuperuser, []string{"system", "host-name"}, "hijacked")
				}},
				{"LoadOverrideAsPlantClass", func() error {
					return store.LoadOverrideAsPlantClass(sess, config.EventPlantClassSuperuser, "system { host-name hijacked; }")
				}},
				{"LoadMergeAsPlantClass", func() error {
					return store.LoadMergeAsPlantClass(sess, config.EventPlantClassSuperuser, "set system host-name hijacked")
				}},
				{"LoadSetAsPlantClass", func() error {
					_, e := store.LoadSetAsPlantClass(sess, config.EventPlantClassSuperuser, "set system host-name hijacked")
					return e
				}},
				{"LoadRescueAsPlantClass", func() error {
					return store.LoadRescueAsPlantClass(sess, config.EventPlantClassSuperuser)
				}},
				{"RollbackAs", func() error { return store.RollbackAs(sess, 0) }},
				{"RollbackAsPlantClass", func() error {
					return store.RollbackAsPlantClass(sess, config.EventPlantClassSuperuser, 0)
				}},
				{"CommitCheckAs", func() error { _, e := store.CommitCheckAs(sess); return e }},
				{"AuthorizeCommit", func() error { _, e := store.AuthorizeCommit(sess); return e }},
				{"AuthorizeCommitAs", func() error { _, e := store.AuthorizeCommitAs(sess, "user:mallory"); return e }},
				{"CandidateEqualsActiveAs", func() error { _, e := store.CandidateEqualsActiveAs(sess, stagedDiscard, stagedGen); return e }},
			}
			for _, m := range mutators {
				if err := m.fn(); !errors.Is(err, ErrConfigLockedByOther) {
					t.Errorf("%s(%q) = %v, want ErrConfigLockedByOther", m.name, sess, err)
				}
			}
			if err := store.EnterConfigureSession(sess); !errors.Is(err, ErrConfigLocked) {
				t.Errorf("EnterConfigureSession(%q) = %v, want ErrConfigLocked", sess, err)
			}
			if err := store.EnterConfigureExclusive(sess); !errors.Is(err, ErrConfigLocked) {
				t.Errorf("EnterConfigureExclusive(%q) = %v, want ErrConfigLocked", sess, err)
			}
			if store.ExitConfigureSession(sess) {
				t.Errorf("ExitConfigureSession(%q) released system holder lock", sess)
			}
		})
	}

	if after := store.ShowCandidateSet(); after != before {
		t.Fatalf("named session calls mutated system candidate:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// Releasing with the real system holder frees the lock for later sessions.
	if !store.ExitConfigureSession(holder) {
		t.Fatal("ExitConfigureSession(system holder) returned false")
	}
	if got, locked := store.ConfigHolder(); locked || got != "" {
		t.Fatalf("after release ConfigHolder() = (%q, %v), want (\"\", false)", got, locked)
	}
	if err := store.EnterConfigureSession("conn-b"); err != nil {
		t.Fatalf("post-release EnterConfigureSession(conn-b): %v", err)
	}
	if err := store.SetFromInputAs("conn-b", "system host-name after-release"); err != nil {
		t.Fatalf("post-release SetFromInputAs(conn-b): %v", err)
	}
}

func TestSystemCommitAuthorityPinsHolderEpochAndCandidateGen19262(t *testing.T) {
	t.Run("NormalPromotionAndControls", func(t *testing.T) {
		store, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(store.Close)

		// Bare or whitespace-after-prefix system holders are rejected.
		for _, bad := range []string{"", "system:", "system:   "} {
			if _, _, err := store.AuthorizeSystemCommitAs(bad, EventEnginePrincipal); !errors.Is(err, ErrConfigLockedByOther) {
				t.Fatalf("AuthorizeSystemCommitAs(%q) = %v, want ErrConfigLockedByOther", bad, err)
			}
		}

		// Non-system holder is refused by AuthorizeSystemCommitAs.
		if err := store.EnterConfigureExclusive("conn-b"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.AuthorizeSystemCommitAs("conn-b", EventEnginePrincipal); !errors.Is(err, ErrConfigLockedByOther) {
			t.Fatalf("AuthorizeSystemCommitAs(non-system) = %v, want ErrConfigLockedByOther", err)
		}
		store.ExitConfigureSession("conn-b")

		// A shared (non-exclusive) lock is refused even if configHolder somehow held a system ID.
		if err := store.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		store.mu.Lock()
		store.configHolder = "system:event-engine:shared-test"
		store.mu.Unlock()
		if _, _, err := store.AuthorizeSystemCommitAs("system:event-engine:shared-test", EventEnginePrincipal); !errors.Is(err, ErrConfigLockedByOther) {
			t.Fatalf("AuthorizeSystemCommitAs(shared non-exclusive) = %v, want ErrConfigLockedByOther", err)
		}
		store.ExitConfigure()

		holder, err := store.EnterConfigureSystem(EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}
		defer store.ExitConfigureSession(holder)

		discardGen := store.RollbackDiscardGen()
		unchanged, err := store.CandidateEqualsActiveAs(holder, discardGen, store.CandidateGeneration())
		if err != nil || !unchanged {
			t.Fatalf("CandidateEqualsActiveAs(clean) = (%v, %v), want (true, nil)", unchanged, err)
		}
		if err := store.SetFromInputAsPlantClass(holder, config.EventPlantClassSuperuser, "system host-name pinned-ok"); err != nil {
			t.Fatal(err)
		}
		unchanged, err = store.CandidateEqualsActiveAs(holder, discardGen, store.CandidateGeneration())
		if err != nil || unchanged {
			t.Fatalf("CandidateEqualsActiveAs(dirty) = (%v, %v), want (false, nil)", unchanged, err)
		}

		auth, gen, err := store.AuthorizeSystemCommitAs(holder, EventEnginePrincipal)
		if err != nil {
			t.Fatalf("AuthorizeSystemCommitAs: %v", err)
		}
		if !auth.IsInternal() {
			t.Fatal("system authority IsInternal() = false, want true")
		}
		if auth.JournalPrincipal() != EventEnginePrincipal {
			t.Fatalf("JournalPrincipal() = %q, want %q", auth.JournalPrincipal(), EventEnginePrincipal)
		}
		if auth.SessionID() != holder {
			t.Fatalf("SessionID() = %q, want %q", auth.SessionID(), holder)
		}
		if _, err := store.CommitWithDescriptionGenAs(auth, "remediation", gen); err != nil {
			t.Fatalf("CommitWithDescriptionGenAs: %v", err)
		}
		if got := hostName(t, store); got != "pinned-ok" {
			t.Fatalf("active host-name = %q, want pinned-ok", got)
		}
	})

	t.Run("ForceClearTurnoverRefusesPromotion", func(t *testing.T) {
		store, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(store.Close)

		holder, err := store.EnterConfigureSystem(EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}
		discardGen := store.RollbackDiscardGen()
		if err := store.SetFromInputAsPlantClass(holder, config.EventPlantClassSuperuser, "system host-name engine-work"); err != nil {
			t.Fatal(err)
		}
		stagedGen := store.CandidateGeneration()
		auth, _, err := store.AuthorizeSystemCommitAs(holder, EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}

		// Operator force-clears the lock and another session stages work.
		store.ForceExitConfigure()
		if err := store.EnterConfigureSession("conn-b"); err != nil {
			t.Fatal(err)
		}
		// Clean successor candidate must NOT look like a no-op to the evicted holder.
		if _, err := store.CandidateEqualsActiveAs(holder, discardGen, stagedGen); !errors.Is(err, ErrConfigLockedByOther) {
			t.Fatalf("CandidateEqualsActiveAs(evicted holder) = %v, want ErrConfigLockedByOther", err)
		}
		if err := store.SetFromInputAs("conn-b", "system host-name foreign-edit"); err != nil {
			t.Fatal(err)
		}
		_, curGen, err := store.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.CommitWithDescriptionGenAs(auth, "stale-remediation", curGen)
		if !errors.Is(err, ErrConfigHolderTurnover) {
			t.Fatalf("CommitWithDescriptionGenAs after turnover = %v, want ErrConfigHolderTurnover", err)
		}
		if errors.Is(err, ErrCandidateGenerationConflict) {
			t.Fatal("turnover must not be reported as ErrCandidateGenerationConflict")
		}
		if got := hostName(t, store); got == "foreign-edit" {
			t.Fatal("foreign edit was promoted under stale system authority")
		}
		// Evicted holder exiting must not release conn-b's lock.
		if store.ExitConfigureSession(holder) {
			t.Fatal("evicted holder released conn-b's lock")
		}
		if got, locked := store.ConfigHolder(); !locked || got != "conn-b" {
			t.Fatalf("ConfigHolder() = (%q, %v), want (\"conn-b\", true)", got, locked)
		}
	})

	t.Run("PostMintCandidateMutationRefusesPromotion", func(t *testing.T) {
		store, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(store.Close)

		holder, err := store.EnterConfigureSystem(EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}
		defer store.ExitConfigureSession(holder)
		if err := store.SetFromInputAsPlantClass(holder, config.EventPlantClassSuperuser, "system host-name engine-work"); err != nil {
			t.Fatal(err)
		}
		auth, _, err := store.AuthorizeSystemCommitAs(holder, EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}

		// Even an internal empty-session mutation after mint must invalidate promotion.
		if err := store.SetFromInput("system host-name internal-injected"); err != nil {
			t.Fatal(err)
		}
		_, newGen, err := store.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.CommitWithDescriptionGenAs(auth, "remediation", newGen)
		if !errors.Is(err, ErrCommitCandidateChanged) {
			t.Fatalf("CommitWithDescriptionGenAs after candidate change = %v, want ErrCommitCandidateChanged", err)
		}
		if errors.Is(err, ErrCandidateGenerationConflict) {
			t.Fatal("candidate change on pinned authority must not be reported as ErrCandidateGenerationConflict")
		}
		if got := hostName(t, store); got == "internal-injected" {
			t.Fatal("post-mint internal mutation was promoted under system authority")
		}
	})

	t.Run("HADemotionAndSyncApplyReturnsClusterReadOnly", func(t *testing.T) {
		store, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(store.Close)

		holder, err := store.EnterConfigureSystem(EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}
		defer store.ExitConfigureSession(holder)
		discardGen := store.RollbackDiscardGen()
		if err := store.SetFromInputAsPlantClass(holder, config.EventPlantClassSuperuser, "system host-name engine-work"); err != nil {
			t.Fatal(err)
		}
		stagedGen := store.CandidateGeneration()
		auth, _, err := store.AuthorizeSystemCommitAs(holder, EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}

		// RG0 demotion marks read-only and SyncApplyGated resets candidate.
		store.SetClusterReadOnly(true)
		if _, err := store.SyncApplyGated(context.Background(), "system { host-name synced-from-primary; }\n", nil, nil); err != nil {
			t.Fatalf("SyncApplyGated: %v", err)
		}
		if _, err := store.CandidateEqualsActiveAs(holder, discardGen, stagedGen); !errors.Is(err, ErrClusterReadOnly) {
			t.Fatalf("CandidateEqualsActiveAs after demotion+sync = %v, want ErrClusterReadOnly", err)
		}
		if _, _, err := store.AuthorizeSystemCommitAs(holder, EventEnginePrincipal); !errors.Is(err, ErrClusterReadOnly) {
			t.Fatalf("AuthorizeSystemCommitAs after demotion = %v, want ErrClusterReadOnly", err)
		}
		_, curGen, err := store.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CommitWithDescriptionGenAs(auth, "remediation", curGen); !errors.Is(err, ErrClusterReadOnly) {
			t.Fatalf("CommitWithDescriptionGenAs after demotion+sync = %v, want ErrClusterReadOnly (not ErrCommitCandidateChanged)", err)
		}
	})

	t.Run("PromoteRollbackInvalidatesCandidateCheckAndAuthority", func(t *testing.T) {
		store, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(store.Close)

		// Establish an initial active config and an armed commit-confirmed window.
		if err := store.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := store.LoadOverride("system { host-name base-a; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := store.LoadOverride("system { host-name confirmed-c; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.CommitConfirmed(5); err != nil {
			t.Fatal(err)
		}
		store.ExitConfigure()

		holder, err := store.EnterConfigureSystem(EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}
		defer store.ExitConfigureSession(holder)
		discardGen := store.RollbackDiscardGen()
		if err := store.SetFromInputAsPlantClass(holder, config.EventPlantClassSuperuser, "system host-name engine-work"); err != nil {
			t.Fatal(err)
		}
		stagedGen := store.CandidateGeneration()
		auth, _, err := store.AuthorizeSystemCommitAs(holder, EventEnginePrincipal)
		if err != nil {
			t.Fatal(err)
		}

		// Commit-confirmed timer fires and resets s.candidate = s.active.Clone().
		if _, ok := store.PromoteRollback(store.ConfirmGenForTesting()); !ok {
			t.Fatal("PromoteRollback failed")
		}
		if _, err := store.CandidateEqualsActiveAs(holder, discardGen, stagedGen); !errors.Is(err, ErrCommitConfirmedRolledBack) {
			t.Fatalf("CandidateEqualsActiveAs after PromoteRollback = %v, want ErrCommitConfirmedRolledBack", err)
		}
		_, curGen, err := store.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CommitWithDescriptionGenAs(auth, "remediation", curGen); !errors.Is(err, ErrCommitConfirmedRolledBack) {
			t.Fatalf("CommitWithDescriptionGenAs after PromoteRollback = %v, want ErrCommitConfirmedRolledBack", err)
		}
	})
}
