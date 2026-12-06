package cli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// #19071: local CLI config-lock-held refusals must return
// configstore.ErrConfigLockedByOther cleanly (no stuttering wrap and no
// "permission denied" authz prefix), so operators and tests can distinguish a
// held lock from an RBAC authorization denial across all three local CLI gates:
// dispatch, dispatchConfig, and handleCommit.
func TestCLIConfigLockRefusalDistinctFromAuthz_19071(t *testing.T) {
	assertCleanLockRefusal := func(t *testing.T, what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s under foreign lock succeeded, want ErrConfigLockedByOther", what)
		}
		if !errors.Is(err, configstore.ErrConfigLockedByOther) {
			t.Errorf("%s = %v; want errors.Is(ErrConfigLockedByOther)", what, err)
		}
		if err.Error() != configstore.ErrConfigLockedByOther.Error() {
			t.Errorf("%s = %q; want exact non-duplicated prose %q", what, err.Error(), configstore.ErrConfigLockedByOther.Error())
		}
		if strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Errorf("%s = %v; lock refusal must not read as 'permission denied' (#19071)", what, err)
		}
	}

	assertAuthzDenial := func(t *testing.T, what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s succeeded, want authz refusal", what)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Errorf("%s = %v; want 'permission denied'", what, err)
		}
		if errors.Is(err, configstore.ErrConfigLockedByOther) {
			t.Errorf("%s = %v; authz refusal must not wrap ErrConfigLockedByOther", what, err)
		}
	}

	// 1. Foreign session holds the lock: authorized super-user gets
	// ErrConfigLockedByOther (exact clean prose, NOT "permission denied")
	// across all three local CLI config-mutation entry points: stale-owned
	// dispatch (#19278), direct dispatchConfig, and direct handleCommit.
	store := storeInConfigMode14986(t, "exclusive")
	defer store.ExitConfigure()

	su := &CLI{store: store, userClass: "super-user"}
	for _, line := range []string{
		"set system host-name blocked-19071",
		"delete system host-name",
		"commit",
		"rollback 0",
	} {
		// Stale local config ownership (evicted by foreign holder): dispatch
		// rejects config-only mutations with clean ErrConfigLockedByOther.
		su.setConfigOwned(true)
		var err error
		captureStdout(t, func() { err = su.dispatch(line) })
		assertCleanLockRefusal(t, "super-user stale-owned dispatch("+line+")", err)
	}
	// Non-owning operational `configure` returns clean ErrConfigLocked without
	// "permission denied".
	var cfgErr error
	captureStdout(t, func() { cfgErr = su.dispatch("configure") })
	if cfgErr == nil || !errors.Is(cfgErr, configstore.ErrConfigLocked) || strings.Contains(strings.ToLower(cfgErr.Error()), "permission denied") {
		t.Errorf("super-user dispatch(configure) = %v; want clean ErrConfigLocked without permission denied", cfgErr)
	}

	// Direct dispatchConfig gate (cli_dispatch.go).
	var dcErr error
	captureStdout(t, func() { dcErr = su.dispatchConfig("set system host-name blocked-19071") })
	assertCleanLockRefusal(t, "super-user dispatchConfig(set)", dcErr)

	// Direct handleCommit gate (cli_config.go).
	assertCleanLockRefusal(t, "super-user handleCommit", su.handleCommit(nil))

	// 2. Unauthorized read-only caller gets "permission denied", NOT
	// ErrConfigLockedByOther — authz runs before the foreign-lock check at
	// every entry point (stale-owned dispatch, dispatchConfig, handleCommit,
	// and operational configure).
	ro := &CLI{store: store, userClass: "read-only"}
	for _, line := range []string{"set system host-name nope", "commit"} {
		ro.setConfigOwned(true)
		var err error
		captureStdout(t, func() { err = ro.dispatch(line) })
		assertAuthzDenial(t, "read-only stale-owned dispatch("+line+")", err)
	}
	captureStdout(t, func() { cfgErr = ro.dispatch("configure") })
	assertAuthzDenial(t, "read-only dispatch(configure)", cfgErr)
	captureStdout(t, func() { dcErr = ro.dispatchConfig("set system host-name nope") })
	assertAuthzDenial(t, "read-only dispatchConfig(set)", dcErr)
	assertAuthzDenial(t, "read-only handleCommit", ro.handleCommit(nil))

	// 3. Control: local CLI holding its own lock succeeds on set and commit.
	ownStore := newConfigStore(t, filepath.Join(t.TempDir(), "own-19071.conf"))
	own := &CLI{store: ownStore, userClass: "super-user"}
	var err error
	captureStdout(t, func() { err = own.dispatch("configure exclusive") })
	if err != nil {
		t.Fatalf("own configure exclusive: %v", err)
	}
	captureStdout(t, func() { err = own.dispatch("set system host-name own-19071") })
	if err != nil {
		t.Fatalf("own set: %v", err)
	}
	captureStdout(t, func() { err = own.dispatch("commit") })
	if err != nil {
		t.Fatalf("own commit: %v", err)
	}
	if got := ownStore.ActiveConfig().System.HostName; got != "own-19071" {
		t.Fatalf("active host-name = %q, want own-19071", got)
	}
}
