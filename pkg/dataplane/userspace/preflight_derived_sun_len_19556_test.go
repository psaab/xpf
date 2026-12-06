package userspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19556: preflightHelperPaths checked neither AF_UNIX sun_path lengths nor
// the derived userspace-dp-sessions.sock companion socket (distinctness and
// non-socket Lstat checks omitted it). A commit-check-green or lenient-loaded
// 81+ octet parent directory or session-socket collision therefore tore down
// the healthy running helper generation N before failing bind.

func makeSocketDirOfLen19556(t *testing.T, targetLen int) string {
	t.Helper()
	const prefix = "/run/xpf/"
	if targetLen < len(prefix) {
		t.Fatalf("targetLen %d < prefix len %d", targetLen, len(prefix))
	}
	dir := prefix + strings.Repeat("a", targetLen-len(prefix))
	if len(dir) != targetLen {
		t.Fatalf("len(dir) = %d, want %d", len(dir), targetLen)
	}
	return dir
}

func TestPreflightHelperPathsRejectsDerivedSunPathOverflow_19556(t *testing.T) {
	// 80-byte parent dir: userspace-dp-sessions.sock is 80+1+26 = 107B -> accepted.
	dir80 := makeSocketDirOfLen19556(t, 80)
	okCfg := config.UserspaceConfig{
		ControlSocket: filepath.Join(dir80, "userspace-dp.sock"),
		StateFile:     "/var/lib/xpf/state.json",
	}
	if err := preflightHelperPaths(okCfg); err != nil {
		t.Fatalf("preflightHelperPaths(80-byte dir) = %v, want nil", err)
	}

	cases := []struct {
		name    string
		cfg     config.UserspaceConfig
		wantSub string
	}{
		{
			name: "81-byte dir overflows userspace-dp-sessions.sock (108B)",
			cfg: config.UserspaceConfig{
				ControlSocket: filepath.Join(makeSocketDirOfLen19556(t, 81), "userspace-dp.sock"),
				StateFile:     "/var/lib/xpf/state.json",
			},
			wantSub: "userspace-dp-sessions.sock",
		},
		{
			name: "83-byte dir overflows userspace-dp-events.sock (108B) and sessions (110B)",
			cfg: config.UserspaceConfig{
				ControlSocket: filepath.Join(makeSocketDirOfLen19556(t, 83), "dp.sock"),
				StateFile:     "/var/lib/xpf/state.json",
			},
			wantSub: "sun_path",
		},
		{
			name: "control-socket itself over 107B",
			cfg: config.UserspaceConfig{
				ControlSocket: "/" + strings.Repeat("a", 107),
				StateFile:     "/var/lib/xpf/state.json",
			},
			wantSub: "sun_path",
		},
		{
			name: "explicit EventSocket over 107B",
			cfg: config.UserspaceConfig{
				ControlSocket: "/run/xpf/userspace-dp.sock",
				EventSocket:   "/" + strings.Repeat("e", 107),
				StateFile:     "/var/lib/xpf/state.json",
			},
			wantSub: "sun_path",
		},
		{
			name: "uncleaned control-socket pushes Rust rsplit_once session path over 107B",
			cfg: config.UserspaceConfig{
				// Clean dir is 79B (clean session = 106B), but raw Rust rsplit_once
				// yields <79B>/./userspace-dp-sessions.sock = 108B.
				ControlSocket: makeSocketDirOfLen19556(t, 79) + "/./dp.sock",
				StateFile:     "/var/lib/xpf/state.json",
			},
			wantSub: "sun_path",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := preflightHelperPaths(tc.cfg)
			if err == nil {
				t.Fatalf("preflightHelperPaths() = nil, want rejection mentioning %q", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("preflightHelperPaths() = %q, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestPreflightHelperPathsSessionSocketCollisionsAndNonSocket_19556(t *testing.T) {
	collisions := []struct {
		name string
		cfg  config.UserspaceConfig
	}{
		{
			name: "control-socket aliases derived session socket",
			cfg: config.UserspaceConfig{
				ControlSocket: "/run/xpf/userspace-dp-sessions.sock",
				StateFile:     "/run/xpf/state.json",
			},
		},
		{
			name: "state-file aliases derived session socket",
			cfg: config.UserspaceConfig{
				ControlSocket: "/run/xpf/userspace-dp.sock",
				StateFile:     "/run/xpf/userspace-dp-sessions.sock",
			},
		},
		{
			name: "explicit event socket aliases derived session socket",
			cfg: config.UserspaceConfig{
				ControlSocket: "/run/xpf/userspace-dp.sock",
				EventSocket:   "/run/xpf/userspace-dp-sessions.sock",
				StateFile:     "/run/xpf/state.json",
			},
		},
		{
			name: "state-file aliases derived event socket even with explicit EventSocket override",
			cfg: config.UserspaceConfig{
				ControlSocket: "/run/xpf/userspace-dp.sock",
				EventSocket:   "/run/xpf/custom-events.sock",
				StateFile:     "/run/xpf/userspace-dp-events.sock",
			},
		},
	}
	for _, tc := range collisions {
		t.Run(tc.name, func(t *testing.T) {
			err := preflightHelperPaths(tc.cfg)
			if err == nil {
				t.Fatal("preflightHelperPaths() = nil, want distinct-paths refusal")
			}
			if !strings.Contains(err.Error(), "distinct paths") {
				t.Errorf("preflightHelperPaths() = %q, want distinct-paths refusal", err)
			}
		})
	}

	t.Run("regular file at derived session socket rejected", func(t *testing.T) {
		dir := shortSocketDir(t)
		sessionSock := filepath.Join(dir, "userspace-dp-sessions.sock")
		if err := os.WriteFile(sessionSock, []byte("not a socket"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		cfg := config.UserspaceConfig{
			ControlSocket: filepath.Join(dir, "control.sock"),
			StateFile:     filepath.Join(dir, "state.json"),
		}
		err := preflightHelperPaths(cfg)
		if err == nil {
			t.Fatal("preflightHelperPaths() = nil with regular file at session socket, want refusal")
		}
		if !strings.Contains(err.Error(), "session socket") || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("preflightHelperPaths() = %q, want session socket regular-file refusal", err)
		}
	})
}

func TestEnsureProcessLockedSparesRunningGenerationOn19556Faults(t *testing.T) {
	dir := shortSocketDir(t)
	nonSocketSessionDir := shortSocketDir(t)
	if err := os.WriteFile(filepath.Join(nonSocketSessionDir, "userspace-dp-sessions.sock"), []byte("data"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// Keep the 81-byte parent dir under shortSocketDir(t) so even on revert
	// nothing is created under /run/xpf.
	padLen := 81 - len(dir) - 1
	if padLen < 1 {
		t.Fatalf("shortSocketDir %q already >= 80 bytes", dir)
	}
	dir81 := filepath.Join(dir, strings.Repeat("a", padLen))
	if len(dir81) != 81 {
		t.Fatalf("len(dir81) = %d, want 81", len(dir81))
	}

	cases := []struct {
		name string
		cfg  config.UserspaceConfig
	}{
		{
			name: "81-byte parent dir overflows derived session socket",
			cfg: config.UserspaceConfig{
				Binary:        "/bin/sleep",
				ControlSocket: filepath.Join(dir81, "userspace-dp.sock"),
				StateFile:     filepath.Join(dir, "state.json"),
			},
		},
		{
			name: "state-file collides with derived session socket",
			cfg: config.UserspaceConfig{
				Binary:        "/bin/sleep",
				ControlSocket: filepath.Join(dir, "userspace-dp.sock"),
				StateFile:     filepath.Join(dir, "userspace-dp-sessions.sock"),
			},
		},
		{
			name: "regular file occupies derived session socket",
			cfg: config.UserspaceConfig{
				Binary:        "/bin/sleep",
				ControlSocket: filepath.Join(nonSocketSessionDir, "userspace-dp.sock"),
				StateFile:     filepath.Join(nonSocketSessionDir, "state.json"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			running := exec.Command("/bin/sleep", "60")
			if err := running.Start(); err != nil {
				t.Fatalf("start stand-in helper: %v", err)
			}
			t.Cleanup(func() {
				_ = running.Process.Kill()
				_ = running.Wait()
			})

			m := New()
			m.proc = running
			m.mu.Lock()
			err := m.ensureProcessLocked(tc.cfg)
			m.mu.Unlock()

			if err == nil {
				t.Fatal("ensureProcessLocked() = nil, want preflight refusal")
			}
			if !strings.Contains(err.Error(), "previous generation left running") {
				t.Errorf("error = %q, want it to report previous generation left running", err)
			}
			if m.proc == nil {
				t.Fatal("running helper generation N was torn down")
			}
			if sigErr := m.proc.Process.Signal(syscall.Signal(0)); sigErr != nil {
				t.Fatalf("running helper generation N was killed: %v", sigErr)
			}
		})
	}
}

func TestEnsureProcessLockedFirstBringUpPreflightsDerivedSunLen_19556(t *testing.T) {
	dir := shortSocketDir(t)
	padLen := 81 - len(dir) - 1
	if padLen < 1 {
		t.Fatalf("shortSocketDir %q already >= 80 bytes", dir)
	}
	dir81 := filepath.Join(dir, strings.Repeat("a", padLen))
	m := New()
	cfg := config.UserspaceConfig{
		Binary:        "/bin/sleep",
		ControlSocket: filepath.Join(dir81, "userspace-dp.sock"),
		StateFile:     filepath.Join(dir, "state.json"),
	}
	m.mu.Lock()
	err := m.ensureProcessLocked(cfg)
	m.mu.Unlock()
	if err == nil {
		t.Fatal("ensureProcessLocked() = nil on first bring-up with 81-byte dir, want preflight refusal")
	}
	if !strings.Contains(err.Error(), "sun_path") {
		t.Errorf("error = %q, want sun_path refusal", err)
	}
	if m.proc != nil {
		t.Fatalf("helper spawned despite preflight refusal: %+v", m.proc)
	}
	if _, statErr := os.Stat(dir81); !os.IsNotExist(statErr) {
		t.Errorf("preflight failure must not create runtime dir %s (stat err=%v)", dir81, statErr)
	}
}
