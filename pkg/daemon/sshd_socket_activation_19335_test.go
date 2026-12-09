package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/sync/semaphore"
)

// sshdSystemctlFixture19335 stubs runCommandTimeout (and the drop-in path /
// validator / appliance marker) while keeping sshdReloadCmd at its REAL
// production implementation so every test exercises the real systemd state
// probe + reload decision end-to-end (#19335).
type sshdSystemctlFixture19335 struct {
	dropInPath string

	showResp map[string]struct {
		out string
		err error
	}
	reloadErr   error
	reloadCalls []string
	showCalls   []string
	validates   int
}

func newSSHDSystemctlFixture19335(t *testing.T) *sshdSystemctlFixture19335 {
	t.Helper()
	dir := t.TempDir()
	f := &sshdSystemctlFixture19335{
		dropInPath: filepath.Join(dir, "sshd_config.d", "00-xpf.conf"),
		showResp: make(map[string]struct {
			out string
			err error
		}),
	}

	origPath := sshdConfPath
	origValidate := sshdValidateCmd
	origRun := runCommandTimeout
	origMarker := applianceMarkerFile
	t.Cleanup(func() {
		sshdConfPath = origPath
		sshdValidateCmd = origValidate
		runCommandTimeout = origRun
		applianceMarkerFile = origMarker
	})

	applianceMarkerFile = filepath.Join(dir, "appliance")
	if err := os.WriteFile(applianceMarkerFile, []byte("appliance\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sshdConfPath = f.dropInPath
	sshdValidateCmd = func() ([]byte, error) {
		f.validates++
		return nil, nil
	}
	runCommandTimeout = func(name string, args ...string) ([]byte, error) {
		if name != "systemctl" || len(args) < 2 {
			return nil, fmt.Errorf("unexpected command %q %v", name, args)
		}
		switch args[0] {
		case "show":
			unit := args[1]
			f.showCalls = append(f.showCalls, unit)
			resp, ok := f.showResp[unit]
			if !ok {
				return nil, fmt.Errorf("unexpected systemctl show for unit %q", unit)
			}
			return []byte(resp.out), resp.err
		case "reload":
			f.reloadCalls = append(f.reloadCalls, args[1])
			if f.reloadErr != nil {
				return []byte("ssh.service is not active, cannot reload."), f.reloadErr
			}
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected systemctl subcommand %v", args)
		}
	}

	return f
}

func (f *sshdSystemctlFixture19335) setUnit(unit, load, active, sub string) {
	f.showResp[unit] = struct {
		out string
		err error
	}{
		out: fmt.Sprintf("LoadState=%s\nActiveState=%s\nSubState=%s\n", load, active, sub),
	}
}

func (f *sshdSystemctlFixture19335) setUnitRaw(unit, out string, err error) {
	f.showResp[unit] = struct {
		out string
		err error
	}{out: out, err: err}
}

func (f *sshdSystemctlFixture19335) writeDropIn(t *testing.T, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(f.dropInPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.dropInPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *sshdSystemctlFixture19335) readDropIn(t *testing.T) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(f.dropInPath)
	if os.IsNotExist(err) {
		return "", false
	}
	if err != nil {
		t.Fatalf("read drop-in: %v", err)
	}
	return string(b), true
}

// TestApplySSHConfigSocketActivatedInactiveKeepsDropIn19335 is the headline
// RED-on-revert regression for #19335: on a socket-activated Ubuntu boot
// (ssh.socket listening, ssh.service inactive) or cleanly stopped sshd,
// systemctl reload sshd fails. applySSHConfig MUST NOT revert the sshd -t-
// validated 00-xpf.conf drop-in or latch reload debt.
func TestApplySSHConfigSocketActivatedInactiveKeepsDropIn19335(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*sshdSystemctlFixture19335)
		prior string
	}{
		{
			name: "socket-activated-no-prior",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnit("ssh.socket", "loaded", "active", "listening")
				f.reloadErr = errors.New("exit status 1")
			},
		},
		{
			name:  "socket-activated-replaces-permissive-prior",
			prior: buildSSHDConfig(&config.SSHServiceConfig{RootLogin: "allow"}),
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnit("ssh.socket", "loaded", "active", "listening")
				f.reloadErr = errors.New("exit status 1")
			},
		},
		{
			name: "socket-activated-ubuntu-no-sshd-alias",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "not-found", "inactive", "dead")
				f.setUnit("ssh.service", "loaded", "inactive", "dead")
				f.setUnit("ssh.socket", "loaded", "active", "listening")
				f.reloadErr = errors.New("exit status 1")
			},
		},
		{
			name: "cleanly-stopped-service-and-socket",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnit("ssh.socket", "loaded", "inactive", "dead")
				f.reloadErr = errors.New("exit status 1")
			},
		},
		{
			name: "socket-activated-with-stderr-warning-noise",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnitRaw("sshd.service", "Warning: some systemd notice\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n", nil)
				f.setUnit("ssh.socket", "loaded", "active", "listening")
				f.reloadErr = errors.New("exit status 1")
			},
		},
		{
			name: "cleanly-stopped-service-masked-socket",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnit("ssh.socket", "masked", "inactive", "dead")
				f.reloadErr = errors.New("exit status 1")
			},
		},
		{
			name: "cleanly-stopped-service-absent-socket",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnit("ssh.socket", "not-found", "inactive", "dead")
				f.reloadErr = errors.New("exit status 1")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSSHDSystemctlFixture19335(t)
			tc.setup(f)
			if tc.prior != "" {
				f.writeDropIn(t, tc.prior)
			}

			d := &Daemon{}
			cfg := sshConfig(&config.SSHServiceConfig{RootLogin: "deny"})
			want := buildSSHDConfig(cfg.System.Services.SSH)

			if err := d.applySSHConfig(cfg); err != nil {
				t.Fatalf("applySSHConfig returned error on inactive sshd: %v", err)
			}
			got, exists := f.readDropIn(t)
			if !exists || got != want {
				t.Fatalf("drop-in after apply = (exists=%v, %q), want %q — validated drop-in was reverted", exists, got, want)
			}
			if f.validates != 1 {
				t.Errorf("sshd -t validations = %d, want 1", f.validates)
			}
			if len(f.reloadCalls) != 0 {
				t.Errorf("systemctl reload called %v on inactive unit, want none", f.reloadCalls)
			}
			if d.sshdReloadOwed() {
				t.Error("sshdReloadOwed() = true on inactive unit, want false")
			}
			if fails := d.ManagedServiceReloadFailures()[svcReloadSSHD]; fails != 0 {
				t.Errorf("sshd reload failures = %d, want 0", fails)
			}
		})
	}

	t.Run("validation-failure-still-reverts-when-inactive", func(t *testing.T) {
		f := newSSHDSystemctlFixture19335(t)
		f.setUnit("sshd.service", "loaded", "inactive", "dead")
		f.setUnit("ssh.socket", "loaded", "active", "listening")
		prior := buildSSHDConfig(&config.SSHServiceConfig{RootLogin: "deny"})
		f.writeDropIn(t, prior)

		sshdValidateCmd = func() ([]byte, error) {
			f.validates++
			return []byte("bad cipher"), errors.New("exit status 255")
		}

		d := &Daemon{}
		if err := d.applySSHConfig(sshConfig(&config.SSHServiceConfig{
			RootLogin: "deny",
			Ciphers:   []string{"aes999-bogus"},
		})); err == nil {
			t.Fatal("validation failure returned nil, want error")
		}
		if got, ok := f.readDropIn(t); !ok || got != prior {
			t.Fatalf("validation failure did not revert drop-in on inactive sshd: got (%v, %q), want %q", ok, got, prior)
		}
		if len(f.showCalls) != 0 || len(f.reloadCalls) != 0 {
			t.Errorf("systemctl should not run after validation failure: show=%v reload=%v", f.showCalls, f.reloadCalls)
		}
	})
}

// TestApplySSHConfigRemovalOnSocketActivatedInactive19335 verifies the removal
// branch converges cleanly without error or reload debt when ssh.service is
// inactive and socket-activated.
func TestApplySSHConfigRemovalOnSocketActivatedInactive19335(t *testing.T) {
	f := newSSHDSystemctlFixture19335(t)
	f.setUnit("sshd.service", "loaded", "inactive", "dead")
	f.setUnit("ssh.socket", "loaded", "active", "listening")
	f.reloadErr = errors.New("exit status 1")
	f.writeDropIn(t, buildSSHDConfig(&config.SSHServiceConfig{RootLogin: "allow"}))

	d := &Daemon{}
	if err := d.applySSHConfig(sshConfig(nil)); err != nil {
		t.Fatalf("applySSHConfig removal on inactive socket-activated sshd = %v, want nil", err)
	}
	if got, exists := f.readDropIn(t); exists {
		t.Fatalf("drop-in still present after removal: %q", got)
	}
	if len(f.reloadCalls) != 0 {
		t.Errorf("systemctl reload called %v on inactive unit, want none", f.reloadCalls)
	}
	if d.sshdReloadOwed() {
		t.Error("sshdReloadOwed() = true after clean inactive removal, want false")
	}
	if fails := d.ManagedServiceReloadFailures()[svcReloadSSHD]; fails != 0 {
		t.Errorf("sshd reload failures = %d, want 0", fails)
	}
}

// TestApplySSHConfigActiveServiceReloadsAndRevertsOnFailure19335 pins both
// active-unit paths: an active unit reloads cleanly, and a genuine reload
// failure on an active unit STILL reverts 00-xpf.conf and latches #14693 debt.
func TestApplySSHConfigActiveServiceReloadsAndRevertsOnFailure19335(t *testing.T) {
	t.Run("active-reload-succeeds", func(t *testing.T) {
		f := newSSHDSystemctlFixture19335(t)
		f.setUnit("sshd.service", "loaded", "active", "running")

		d := &Daemon{}
		cfg := sshConfig(&config.SSHServiceConfig{RootLogin: "deny"})
		want := buildSSHDConfig(cfg.System.Services.SSH)

		if err := d.applySSHConfig(cfg); err != nil {
			t.Fatalf("applySSHConfig active reload: %v", err)
		}
		if got, ok := f.readDropIn(t); !ok || got != want {
			t.Fatalf("drop-in = (%v, %q), want %q", ok, got, want)
		}
		if !slices.Equal(f.reloadCalls, []string{"sshd"}) {
			t.Errorf("reload calls = %v, want [sshd]", f.reloadCalls)
		}
		if d.sshdReloadOwed() {
			t.Error("clean active reload must not owe debt")
		}
	})

	t.Run("active-ssh-service-fallback-reloads", func(t *testing.T) {
		f := newSSHDSystemctlFixture19335(t)
		f.setUnit("sshd.service", "not-found", "inactive", "dead")
		f.setUnit("ssh.service", "loaded", "active", "running")

		d := &Daemon{}
		cfg := sshConfig(&config.SSHServiceConfig{RootLogin: "deny"})
		if err := d.applySSHConfig(cfg); err != nil {
			t.Fatalf("applySSHConfig active ssh.service fallback: %v", err)
		}
		if !slices.Equal(f.reloadCalls, []string{"ssh.service"}) {
			t.Errorf("reload calls = %v, want [ssh.service]", f.reloadCalls)
		}
		if d.sshdReloadOwed() {
			t.Error("clean fallback reload must not owe debt")
		}
	})

	t.Run("reloading-service-reloads", func(t *testing.T) {
		f := newSSHDSystemctlFixture19335(t)
		f.setUnit("sshd.service", "loaded", "reloading", "reload")

		d := &Daemon{}
		cfg := sshConfig(&config.SSHServiceConfig{RootLogin: "deny"})
		if err := d.applySSHConfig(cfg); err != nil {
			t.Fatalf("applySSHConfig reloading service: %v", err)
		}
		if !slices.Equal(f.reloadCalls, []string{"sshd"}) {
			t.Errorf("reload calls = %v, want [sshd]", f.reloadCalls)
		}
		if d.sshdReloadOwed() {
			t.Error("clean reload of reloading unit must not owe debt")
		}
	})

	t.Run("empty-probe-output-falls-through-to-reload", func(t *testing.T) {
		f := newSSHDSystemctlFixture19335(t)
		f.setUnitRaw("sshd.service", "", nil)

		d := &Daemon{}
		cfg := sshConfig(&config.SSHServiceConfig{RootLogin: "deny"})
		if err := d.applySSHConfig(cfg); err != nil {
			t.Fatalf("empty probe output with working reload: %v", err)
		}
		if !slices.Equal(f.reloadCalls, []string{"sshd"}) {
			t.Errorf("reload calls = %v, want [sshd] fallthrough", f.reloadCalls)
		}

		// When the fallthrough reload fails, it still fails closed and reverts.
		f2 := newSSHDSystemctlFixture19335(t)
		f2.setUnitRaw("sshd.service", "   \n", nil)
		f2.reloadErr = errors.New("simulated reload failure")
		prior := buildSSHDConfig(&config.SSHServiceConfig{RootLogin: "allow"})
		f2.writeDropIn(t, prior)

		d2 := &Daemon{}
		if err := d2.applySSHConfig(cfg); err == nil {
			t.Fatal("empty probe output with failing reload returned nil, want error")
		}
		if got, ok := f2.readDropIn(t); !ok || got != prior {
			t.Fatalf("drop-in not reverted on fallthrough reload failure: (%v, %q)", ok, got)
		}
		if !d2.sshdReloadOwed() {
			t.Error("fallthrough reload failure must latch debt")
		}
	})

	t.Run("active-reload-fails-reverts-and-latches-debt", func(t *testing.T) {
		f := newSSHDSystemctlFixture19335(t)
		f.setUnit("sshd.service", "loaded", "active", "running")
		f.reloadErr = errors.New("simulated: Job for ssh.service failed")

		prior := buildSSHDConfig(&config.SSHServiceConfig{RootLogin: "allow"})
		f.writeDropIn(t, prior)

		d := &Daemon{}
		cfg := sshConfig(&config.SSHServiceConfig{RootLogin: "deny"})
		if err := d.applySSHConfig(cfg); err == nil {
			t.Fatal("active reload failure returned nil, want error")
		}
		if got, ok := f.readDropIn(t); !ok || got != prior {
			t.Fatalf("active reload failure did not revert drop-in: got (%v, %q), want %q", ok, got, prior)
		}
		if !d.sshdReloadOwed() {
			t.Error("active reload failure must latch #14693 reload debt")
		}
		if fails := d.ManagedServiceReloadFailures()[svcReloadSSHD]; fails != 1 {
			t.Errorf("sshd reload failures = %d, want 1", fails)
		}
	})
}

// TestApplySSHConfigFailClosedOnNonInactiveOrSystemdErrors19335 verifies that
// non-inactive / broken unit states and systemctl failures NEVER silently skip
// reload — they fail closed, revert the drop-in, and latch reload debt.
func TestApplySSHConfigFailClosedOnNonInactiveOrSystemdErrors19335(t *testing.T) {
	cases := []struct {
		name           string
		setup          func(*sshdSystemctlFixture19335)
		wantErrContain string
	}{
		{
			name: "service-failed",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "failed", "failed")
			},
		},
		{
			name: "service-activating",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "activating", "start")
			},
		},
		{
			name: "service-deactivating",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "deactivating", "stop")
			},
		},
		{
			name: "service-masked",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "masked", "inactive", "dead")
			},
		},
		{
			name: "both-units-not-found",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "not-found", "inactive", "dead")
				f.setUnit("ssh.service", "not-found", "inactive", "dead")
			},
		},
		{
			name: "ssh-service-fallback-malformed-output",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "not-found", "inactive", "dead")
				f.setUnitRaw("ssh.service", "ssh-fallback-garbage\n", nil)
			},
			wantErrContain: "unexpected systemctl show output for ssh.service",
		},
		{
			name: "systemctl-exec-error",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnitRaw("sshd.service", "", errors.New("exec: systemctl: permission denied"))
			},
		},
		{
			name: "service-malformed-output",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnitRaw("sshd.service", "unexpected garbage output\n", nil)
			},
		},
		{
			name: "socket-failed",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnit("ssh.socket", "loaded", "failed", "failed")
			},
		},
		{
			name: "socket-active-running-race",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnit("ssh.socket", "loaded", "active", "running")
			},
		},
		{
			name: "socket-probe-error",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnitRaw("ssh.socket", "", errors.New("dbus connection refused"))
			},
		},
		{
			name: "socket-malformed-output",
			setup: func(f *sshdSystemctlFixture19335) {
				f.setUnit("sshd.service", "loaded", "inactive", "dead")
				f.setUnitRaw("ssh.socket", "LoadState=loaded\n", nil)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSSHDSystemctlFixture19335(t)
			tc.setup(f)
			prior := buildSSHDConfig(&config.SSHServiceConfig{RootLogin: "allow"})
			f.writeDropIn(t, prior)

			d := &Daemon{}
			err := d.applySSHConfig(sshConfig(&config.SSHServiceConfig{RootLogin: "deny"}))
			if err == nil {
				t.Fatalf("case %s: applySSHConfig returned nil, want fail-closed error", tc.name)
			}
			if tc.wantErrContain != "" && !strings.Contains(err.Error(), tc.wantErrContain) {
				t.Errorf("case %s: err = %q, want substring %q", tc.name, err.Error(), tc.wantErrContain)
			}
			if got, ok := f.readDropIn(t); !ok || got != prior {
				t.Fatalf("case %s: drop-in not reverted on fail-closed error: got (%v, %q), want %q", tc.name, ok, got, prior)
			}
			if !d.sshdReloadOwed() {
				t.Errorf("case %s: fail-closed reload error must latch sshd reload debt", tc.name)
			}
			if len(f.reloadCalls) != 0 {
				t.Errorf("case %s: unexpected systemctl reload calls %v", tc.name, f.reloadCalls)
			}
		})
	}
}

// TestSSHDReassertAndBootCloseoutOnSocketActivatedInactive19335 verifies that
// the #14693 re-assert loop (live-store and store-less) plus the #12155 and
// #12169 boot-recovery closeout siblings all converge and clear debt when
// ssh.service is inactive and socket-activated.
func TestSSHDReassertAndBootCloseoutOnSocketActivatedInactive19335(t *testing.T) {
	t.Run("reassert-live-store-converges", func(t *testing.T) {
		f := newSSHDSystemctlFixture19335(t)
		f.setUnit("sshd.service", "loaded", "inactive", "dead")
		f.setUnit("ssh.socket", "loaded", "active", "listening")
		f.reloadErr = errors.New("exit status 1")

		d := &Daemon{
			applySem: semaphore.NewWeighted(1),
			store:    newConfigStore(t, filepath.Join(t.TempDir(), "config.db")),
		}
		denyCfg := commitSSHD14693(t, d, "deny")
		want := buildSSHDConfig(denyCfg.System.Services.SSH)
		f.writeDropIn(t, buildSSHDConfig(&config.SSHServiceConfig{RootLogin: "allow"}))
		d.noteSSHDReloadResult(errors.New("prior transient failure"))

		d.reassertServiceReloadDebtOnce(context.Background())

		if got, ok := f.readDropIn(t); !ok || got != want {
			t.Fatalf("reassert drop-in = (%v, %q), want %q", ok, got, want)
		}
		if d.sshdReloadOwed() {
			t.Error("reassert did not discharge sshd reload debt on inactive socket-activated unit")
		}
		if len(f.reloadCalls) != 0 {
			t.Errorf("unexpected systemctl reload calls %v", f.reloadCalls)
		}
	})

	t.Run("reassert-storeless-converges", func(t *testing.T) {
		f := newSSHDSystemctlFixture19335(t)
		f.setUnit("sshd.service", "loaded", "inactive", "dead")
		f.setUnit("ssh.socket", "loaded", "active", "listening")
		f.reloadErr = errors.New("exit status 1")

		d := &Daemon{applySem: semaphore.NewWeighted(1)}
		d.noteSSHDReloadResult(errors.New("prior transient failure"))

		d.reassertServiceReloadDebtOnce(context.Background())

		if f.validates != 1 {
			t.Errorf("storeless reassert validations = %d, want 1", f.validates)
		}
		if d.sshdReloadOwed() {
			t.Error("storeless reassert did not discharge debt on inactive socket-activated unit")
		}
		if len(f.reloadCalls) != 0 {
			t.Errorf("unexpected systemctl reload calls %v", f.reloadCalls)
		}
	})

	t.Run("first-commit-teardown-12155-converges", func(t *testing.T) {
		origReload := sshdReloadCmd
		_ = firstCommit12155FilesAndCommands(t)
		// Restore real production sshdReloadCmd (isolateFirstCommitRollbackHostAuth12169
		// stubs it out) and route systemctl through our socket-activated fixture.
		sshdReloadCmd = origReload
		t.Cleanup(func() { sshdReloadCmd = origReload })

		origRun := runCommandTimeout
		var showCalls []string
		var reloadCalls []string
		runCommandTimeout = func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 {
				switch args[0] {
				case "show":
					showCalls = append(showCalls, args[1])
					switch args[1] {
					case "sshd.service":
						return []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"), nil
					case "ssh.socket":
						return []byte("LoadState=loaded\nActiveState=active\nSubState=listening\n"), nil
					}
				case "reload":
					reloadCalls = append(reloadCalls, strings.Join(args, " "))
					return []byte("ssh.service is not active, cannot reload."), errors.New("exit status 1")
				}
			}
			return nil, nil
		}
		t.Cleanup(func() { runCommandTimeout = origRun })

		if err := os.WriteFile(sshdConfPath, []byte("# Managed by xpf\nPermitRootLogin yes\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		store, path := firstCommit12155ExpiredStore(t)
		d := &Daemon{
			store:    store,
			applySem: semaphore.NewWeighted(1),
			opts:     Options{ConfigFile: path, NoDataplane: true},
		}
		if err := d.applyRecoveredFirstCommitHostAuthCloseout(); err != nil {
			t.Fatalf("applyRecoveredFirstCommitHostAuthCloseout on inactive socket-activated sshd = %v, want nil", err)
		}
		if _, err := os.Stat(sshdConfPath); !os.IsNotExist(err) {
			t.Fatalf("drop-in still exists after #12155 closeout: %v", err)
		}
		if d.sshdReloadOwed() {
			t.Error("#12155 closeout left sshd reload debt on inactive socket-activated unit")
		}
		if !slices.Contains(showCalls, "sshd.service") || !slices.Contains(showCalls, "ssh.socket") {
			t.Errorf("#12155 closeout did not probe systemd via reloadSSHDService: showCalls=%v", showCalls)
		}
		if len(reloadCalls) != 0 {
			t.Errorf("unexpected systemctl reload calls %v", reloadCalls)
		}
	})

	t.Run("first-commit-closeout-replay-12169-converges", func(t *testing.T) {
		origReload := sshdReloadCmd
		isolateFirstCommitRollbackHostAuth12169(t)
		sshdReloadCmd = origReload
		t.Cleanup(func() { sshdReloadCmd = origReload })

		origRun := runCommandTimeout
		var showCalls []string
		var reloadCalls []string
		runCommandTimeout = func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 {
				switch args[0] {
				case "show":
					showCalls = append(showCalls, args[1])
					switch args[1] {
					case "sshd.service":
						return []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"), nil
					case "ssh.socket":
						return []byte("LoadState=loaded\nActiveState=active\nSubState=listening\n"), nil
					}
				case "reload":
					reloadCalls = append(reloadCalls, strings.Join(args, " "))
					return []byte("ssh.service is not active, cannot reload."), errors.New("exit status 1")
				}
			}
			return nil, nil
		}
		t.Cleanup(func() { runCommandTimeout = origRun })

		if err := os.WriteFile(sshdConfPath, []byte("# Managed by xpf\nPermitRootLogin yes\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		path := filepath.Join(t.TempDir(), "xpf.conf")
		configDBDir := filepath.Join(filepath.Dir(path), ".configdb")
		if err := os.MkdirAll(configDBDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(configDBDir, "first-commit-hostauth-closeout.json"),
			[]byte(`{"generation":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		store := newConfigStore(t, path)
		if rec, err := store.PendingFirstCommitHostAuthCloseout(); err != nil || rec == nil || rec.Generation != 1 {
			t.Fatalf("setup: PendingFirstCommitHostAuthCloseout = (%v, %v), want generation 1", rec, err)
		}
		d := &Daemon{
			store:    store,
			applySem: semaphore.NewWeighted(1),
			opts:     Options{ConfigFile: path, NoDataplane: true},
		}
		if err := d.replayFirstCommitHostAuthCloseout12169(); err != nil {
			t.Fatalf("replayFirstCommitHostAuthCloseout12169 = %v, want nil", err)
		}
		if _, err := os.Stat(sshdConfPath); !os.IsNotExist(err) {
			t.Fatalf("drop-in still exists after #12169 replay: %v", err)
		}
		if d.sshdReloadOwed() {
			t.Error("#12169 replay left sshd reload debt on inactive socket-activated unit")
		}
		if rec, err := store.PendingFirstCommitHostAuthCloseout(); err != nil || rec != nil {
			t.Fatalf("durable #12169 closeout record not cleared: rec=%v err=%v", rec, err)
		}
		if !slices.Contains(showCalls, "sshd.service") || !slices.Contains(showCalls, "ssh.socket") {
			t.Errorf("#12169 replay did not probe systemd via reloadSSHDService: showCalls=%v", showCalls)
		}
		if len(reloadCalls) != 0 {
			t.Errorf("unexpected systemctl reload calls %v", reloadCalls)
		}
	})
}

// TestReloadSSHDServicePreservesStaleOwnerSentinel19335 verifies that a
// #14969/#16830 host-auth supersession error returned from runCommandTimeout
// unwraps intact through reloadSSHDService so applySSHConfig's deferred
// rollback fence still recognizes it.
func TestReloadSSHDServicePreservesStaleOwnerSentinel19335(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sentinel error
	}{
		{name: "stale-owner-14969", sentinel: errHostAuthStaleOwner14969},
		{name: "completed-superseded-16830", sentinel: errHostAuthExecCompletedSuperseded16830},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSSHDSystemctlFixture19335(t)
			f.setUnitRaw("sshd.service", "", tc.sentinel)
			_, err := sshdReloadCmd()
			if !errors.Is(err, tc.sentinel) {
				t.Fatalf("sshdReloadCmd() err = %v, want errors.Is(_, %v)", err, tc.sentinel)
			}
		})
	}
}

// TestParseSystemdUnitShow19335 pins parseSystemdUnitShow19335 edge cases:
// reordered properties, CRLF endings, values containing '=', stderr noise,
// duplicate keys, empty/whitespace values, extra whitespace around '=', and
// missing properties.
func TestParseSystemdUnitShow19335(t *testing.T) {
	for _, tc := range []struct {
		name   string
		in     string
		want   systemdUnitState19335
		wantOK bool
	}{
		{
			name:   "standard",
			in:     "LoadState=loaded\nActiveState=inactive\nSubState=dead\n",
			want:   systemdUnitState19335{load: "loaded", active: "inactive", sub: "dead"},
			wantOK: true,
		},
		{
			name:   "reordered-properties",
			in:     "SubState=running\nLoadState=loaded\nActiveState=active\n",
			want:   systemdUnitState19335{load: "loaded", active: "active", sub: "running"},
			wantOK: true,
		},
		{
			name:   "crlf-line-endings",
			in:     "LoadState=loaded\r\nActiveState=active\r\nSubState=listening\r\n",
			want:   systemdUnitState19335{load: "loaded", active: "active", sub: "listening"},
			wantOK: true,
		},
		{
			name:   "value-containing-equals",
			in:     "LoadState=a=b\nActiveState=active\nSubState=running\n",
			want:   systemdUnitState19335{load: "a=b", active: "active", sub: "running"},
			wantOK: true,
		},
		{
			name:   "stderr-warning-noise",
			in:     "Warning: journald busy\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n",
			want:   systemdUnitState19335{load: "loaded", active: "inactive", sub: "dead"},
			wantOK: true,
		},
		{
			name:   "duplicate-key",
			in:     "LoadState=loaded\nLoadState=masked\nActiveState=active\nSubState=running\n",
			wantOK: false,
		},
		{
			name:   "empty-value",
			in:     "LoadState=\nActiveState=active\nSubState=running\n",
			wantOK: false,
		},
		{
			name:   "whitespace-only-value",
			in:     "LoadState=   \nActiveState=active\nSubState=running\n",
			wantOK: false,
		},
		{
			name:   "leading-whitespace-in-value",
			in:     "LoadState= loaded\nActiveState=active\nSubState=running\n",
			wantOK: false,
		},
		{
			name:   "extra-whitespace-around-equals",
			in:     "LoadState = loaded\nActiveState=active\nSubState=running\n",
			wantOK: false,
		},
		{
			name:   "missing-property",
			in:     "LoadState=loaded\nActiveState=active\n",
			wantOK: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseSystemdUnitShow19335(tc.in)
			if ok != tc.wantOK || (tc.wantOK && got != tc.want) {
				t.Fatalf("parseSystemdUnitShow19335(%q) = (%+v, %v), want (%+v, %v)",
					tc.in, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// TestReloadSSHDServiceAggregateTimeout19335 verifies that multi-step probing
// and reloading share a single aggregate deadline rather than granting each
// sequential systemctl invocation a fresh 15s timeout (#19335).
func TestReloadSSHDServiceAggregateTimeout19335(t *testing.T) {
	t.Run("expired-aggregate-budget-aborts-next-probe", func(t *testing.T) {
		origAgg, origStep := sshdReloadAggregateTimeout, sshdProbeStepTimeout
		t.Cleanup(func() {
			sshdReloadAggregateTimeout, sshdProbeStepTimeout = origAgg, origStep
		})
		sshdReloadAggregateTimeout = 40 * time.Millisecond
		sshdProbeStepTimeout = 30 * time.Millisecond

		origRun := runCommandTimeout
		t.Cleanup(func() { runCommandTimeout = origRun })
		var calls []string
		runCommandTimeout = func(name string, args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(append([]string{name}, args...), " "))
			time.Sleep(60 * time.Millisecond)
			return []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"), nil
		}

		_, err := reloadSSHDService()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("reloadSSHDService() err = %v, want context.DeadlineExceeded", err)
		}
		if len(calls) != 1 {
			t.Fatalf("systemctl calls = %d (%v), want 1 (aggregate deadline must prevent second probe)", len(calls), calls)
		}
	})

	t.Run("real-hung-systemctl-bounded-by-probe-timeout", func(t *testing.T) {
		origAgg, origStep := sshdReloadAggregateTimeout, sshdProbeStepTimeout
		t.Cleanup(func() {
			sshdReloadAggregateTimeout, sshdProbeStepTimeout = origAgg, origStep
		})
		sshdReloadAggregateTimeout = 200 * time.Millisecond
		sshdProbeStepTimeout = 100 * time.Millisecond

		dir := t.TempDir()
		fakeSystemctl := filepath.Join(dir, "systemctl")
		if err := os.WriteFile(fakeSystemctl, []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

		start := time.Now()
		_, err := reloadSSHDService()
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("reloadSSHDService() against hung systemctl returned nil, want timeout error")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("reloadSSHDService() took %v; probe timeout did not bound hung systemctl", elapsed)
		}
	})
}
