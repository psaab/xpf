package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// #19488: `run configure` / `run configure exclusive` / `run configure private`
// / `run configure shared` (and prefix forms like `run conf`) inside an active
// local CLI configuration session re-entered dispatchOperational ->
// EnterConfigure*/EnterConfigureSession; past the 10-minute idle lease,
// cross-mode re-entry reclaimed local-cli's own lock, silently discarded its
// staged candidate, and printed "Entering configuration mode...".
//
// FAIL-ON-REVERT: removing the `run configure` guard in dispatchConfig /
// dispatchOperational (and/or the configstore cross-mode guard) turns these
// tests RED.

func TestCLIRunConfigureRejectedInConfigMode19488(t *testing.T) {
	modes := []struct {
		name      string
		enterCmd  string
		exclusive bool
	}{
		{"from-shared", "configure", false},
		{"from-exclusive", "configure exclusive", true},
	}

	reentryCmds := []string{
		"run configure",
		"run configure exclusive",
		"run configure private",
		"run configure shared",
		"run conf",
		"run conf exclusive",
		"top run configure exclusive",
		"run configure | no-more",
	}

	for _, mode := range modes {
		for _, stale := range []bool{false, true} {
			suffix := "fresh"
			if stale {
				suffix = "stale-past-10m"
			}
			t.Run(mode.name+"/"+suffix, func(t *testing.T) {
				store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf-19488.conf"))
				c := &CLI{
					store:     store,
					userClass: "super-user",
					username:  "admin",
					hostname:  "fw1",
					version:   "xpf-19488",
				}

				var err error
				captureStdout(t, func() { err = c.dispatch(mode.enterCmd) })
				if err != nil {
					t.Fatalf("dispatch(%q): %v", mode.enterCmd, err)
				}
				const stagedHost = "staged-local-19488"
				captureStdout(t, func() { err = c.dispatch("set system host-name " + stagedHost) })
				if err != nil {
					t.Fatalf("set host-name: %v", err)
				}
				captureStdout(t, func() { err = c.dispatch("edit system") })
				if err != nil {
					t.Fatalf("edit system: %v", err)
				}

				if stale {
					if !store.BackdateConfigLockForTesting(11 * time.Minute) {
						t.Fatal("BackdateConfigLockForTesting returned false")
					}
				}

				for _, cmd := range reentryCmds {
					out := captureStdout(t, func() { err = c.dispatch(cmd) })
					if err == nil {
						t.Fatalf("dispatch(%q) succeeded (out=%q); want already-in-configuration-mode error", cmd, out)
					}
					if !strings.Contains(err.Error(), "already in configuration mode") {
						t.Errorf("dispatch(%q) err = %q, want 'already in configuration mode'", cmd, err.Error())
					}
					if strings.Contains(out, "Entering configuration mode") {
						t.Errorf("dispatch(%q) printed enter banner: %q", cmd, out)
					}
					if !store.IsDirty() {
						t.Fatalf("dispatch(%q) discarded staged edits (IsDirty=false)", cmd)
					}
					if got := store.ShowCandidateSet(); !strings.Contains(got, stagedHost) {
						t.Fatalf("dispatch(%q) wiped staged host %q:\n%s", cmd, stagedHost, got)
					}
					if got := strings.Join(store.GetEditPath(), " "); got != "system" {
						t.Fatalf("dispatch(%q) disturbed editPath = %q, want %q", cmd, got, "system")
					}
					if store.IsExclusiveLocked() != mode.exclusive {
						t.Fatalf("dispatch(%q) changed exclusive mode to %v, want %v", cmd, store.IsExclusiveLocked(), mode.exclusive)
					}
				}

				// Defense-in-depth: direct dispatchOperational("configure ...")
				// while local-cli holds the lock must also refuse.
				for _, directCmd := range []string{"configure", "configure exclusive"} {
					out := captureStdout(t, func() { err = c.dispatchOperational(directCmd) })
					if err == nil || !strings.Contains(err.Error(), "already in configuration mode") {
						t.Errorf("direct dispatchOperational(%q) = (%q, %v), want already-in-configuration-mode error", directCmd, out, err)
					}
				}

				// Legitimate `run` operational command still works inside config mode.
				out := captureStdout(t, func() { err = c.dispatch("run show version") })
				if err != nil || !strings.Contains(out, "xpf-19488") {
					t.Fatalf("run show version inside config mode = (%q, %v), want version output", out, err)
				}

				// Commit MUST promote the staged edit (not an unchanged active).
				captureStdout(t, func() { err = c.dispatch("commit") })
				if err != nil {
					t.Fatalf("commit after refused run configure: %v", err)
				}
				if got := store.ActiveConfig().System.HostName; got != stagedHost {
					t.Fatalf("committed ActiveConfig().System.HostName = %q, want %q", got, stagedHost)
				}

				// Normal exit + entering the opposite mode still works cleanly.
				captureStdout(t, func() { err = c.dispatch("top") })
				if err != nil {
					t.Fatalf("top: %v", err)
				}
				captureStdout(t, func() { err = c.dispatch("exit") })
				if err != nil {
					t.Fatalf("exit: %v", err)
				}
				nextEnter := "configure exclusive"
				if mode.exclusive {
					nextEnter = "configure"
				}
				captureStdout(t, func() { err = c.dispatch(nextEnter) })
				if err != nil {
					t.Fatalf("dispatch(%q) after exit: %v", nextEnter, err)
				}
				if store.IsExclusiveLocked() == mode.exclusive {
					t.Fatalf("IsExclusiveLocked() after switching mode = %v, want %v", store.IsExclusiveLocked(), !mode.exclusive)
				}
			})
		}
	}
}

// Ownerless EnterConfigure() test fixtures must also reject `run configure ...`
// in config mode without wiping the staged candidate.
func TestCLIRunConfigureRejectedInOwnerlessConfigFixture19488(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf-ownerless-19488.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.SetFromInput("system host-name ownerless-staged-19488"); err != nil {
		t.Fatalf("SetFromInput: %v", err)
	}
	c := &CLI{store: store, userClass: "super-user"}

	for _, cmd := range []string{"run configure", "run configure exclusive", "run conf"} {
		var err error
		out := captureStdout(t, func() { err = c.dispatch(cmd) })
		if err == nil || !strings.Contains(err.Error(), "already in configuration mode") {
			t.Fatalf("ownerless dispatch(%q) = (%q, %v), want already-in-configuration-mode error", cmd, out, err)
		}
	}
	if !store.IsDirty() || !strings.Contains(store.ShowCandidateSet(), "ownerless-staged-19488") {
		t.Fatalf("ownerless candidate lost after refused run configure: dirty=%v cand=%q", store.IsDirty(), store.ShowCandidateSet())
	}
}
