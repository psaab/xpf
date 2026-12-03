package cli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// #19071: local CLI config-lock-held refusals must wrap
// configstore.ErrConfigLockedByOther and must NOT carry the "permission denied"
// authz prefix, so operators and tests can distinguish a held lock from an RBAC
// authorization denial.
func TestCLIConfigLockRefusalDistinctFromAuthz_19071(t *testing.T) {
	// 1. Foreign session holds the lock: authorized super-user gets
	// ErrConfigLockedByOther, NOT "permission denied".
	store := storeInConfigMode14986(t, "exclusive")
	defer store.ExitConfigure()

	su := &CLI{store: store, userClass: "super-user"}
	for _, line := range []string{
		"set system host-name blocked-19071",
		"delete system host-name",
		"commit",
		"rollback 0",
	} {
		var err error
		captureStdout(t, func() { err = su.dispatch(line) })
		if err == nil {
			t.Fatalf("super-user dispatch(%q) under foreign lock succeeded, want ErrConfigLockedByOther", line)
		}
		if !errors.Is(err, configstore.ErrConfigLockedByOther) {
			t.Errorf("super-user dispatch(%q) = %v; want errors.Is(ErrConfigLockedByOther)", line, err)
		}
		if strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Errorf("super-user dispatch(%q) = %v; lock refusal must not read as 'permission denied' (#19071)", line, err)
		}
	}

	// Direct handleCommit under foreign lock must also wrap
	// ErrConfigLockedByOther without "permission denied".
	if err := su.handleCommit(nil); err == nil {
		t.Fatal("super-user handleCommit under foreign lock succeeded, want ErrConfigLockedByOther")
	} else {
		if !errors.Is(err, configstore.ErrConfigLockedByOther) {
			t.Errorf("super-user handleCommit = %v; want errors.Is(ErrConfigLockedByOther)", err)
		}
		if strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Errorf("super-user handleCommit = %v; lock refusal must not read as 'permission denied' (#19071)", err)
		}
	}

	// 2. Unauthorized read-only caller gets "permission denied", NOT
	// ErrConfigLockedByOther.
	ro := &CLI{store: store, userClass: "read-only"}
	for _, line := range []string{"set system host-name nope", "commit"} {
		var err error
		captureStdout(t, func() { err = ro.dispatch(line) })
		if err == nil {
			t.Fatalf("read-only dispatch(%q) succeeded, want authz refusal", line)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Errorf("read-only dispatch(%q) = %v; want 'permission denied'", line, err)
		}
		if errors.Is(err, configstore.ErrConfigLockedByOther) {
			t.Errorf("read-only dispatch(%q) = %v; authz refusal must not wrap ErrConfigLockedByOther", line, err)
		}
	}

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
