package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// #19556: system dataplane control-socket was length-checked only for its own
// path, ignoring the four companion AF_UNIX sockets derived in
// filepath.Dir(control-socket) — especially userspace-dp-sessions.sock (26 B,
// failing Linux sun_path at parent dir >= 81 octets) and
// userspace-dp-events.sock (24 B, failing at dir >= 83 octets). It also missed
// control-socket self-collisions and state-file collisions with those derived
// sibling sockets.

func TestUnixSocketPathLimitMatchesKernelSunPath_19556(t *testing.T) {
	var raw syscall.RawSockaddrUnix
	want := len(raw.Path) - 1
	if maxUnixSocketPathLen != want {
		t.Fatalf("maxUnixSocketPathLen = %d, want sizeof(sockaddr_un.sun_path)-1 = %d",
			maxUnixSocketPathLen, want)
	}
	if MaxUnixSocketPathLen != want {
		t.Fatalf("MaxUnixSocketPathLen = %d, want %d", MaxUnixSocketPathLen, want)
	}
	// Prove on the live Linux kernel that 107 octets binds and 108 fails.
	dir, err := os.MkdirTemp("/tmp", "x19556")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p107 := filepath.Join(dir, strings.Repeat("s", MaxUnixSocketPathLen-len(dir)-1))
	if len(p107) != MaxUnixSocketPathLen {
		t.Fatalf("len(p107) = %d, want %d", len(p107), MaxUnixSocketPathLen)
	}
	ln, err := net.Listen("unix", p107)
	if err != nil {
		t.Fatalf("net.Listen(unix, 107B) = %v, want bind success", err)
	}
	_ = ln.Close()
	p108 := p107 + "x"
	if ln2, err := net.Listen("unix", p108); err == nil {
		_ = ln2.Close()
		t.Fatalf("net.Listen(unix, 108B) = nil, want bind failure")
	}
}

func makeDirOfLen19556(t *testing.T, targetLen int) string {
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

func TestControlSocketDerivedSunLenBoundary_19556(t *testing.T) {
	// Parent dir = 80 octets -> <dir>/userspace-dp-sessions.sock = 80+1+26 = 107
	// octets (exact Linux AF_UNIX sun_path ceiling). Must pass schema + strict compile.
	dir80 := makeDirOfLen19556(t, 80)
	atBoundary := filepath.Join(dir80, "userspace-dp.sock")
	if got := len(filepath.Join(dir80, "userspace-dp-sessions.sock")); got != 107 {
		t.Fatalf("fixture session socket len = %d, want 107", got)
	}
	if err := ValidateUnixSocketPath(atBoundary); err != nil {
		t.Fatalf("ValidateUnixSocketPath(80-byte dir) = %v, want accepted", err)
	}
	tree80 := parseSetCommands(t, "set system dataplane control-socket "+atBoundary)
	if err := SchemaValidate(tree80); err != nil {
		t.Fatalf("SchemaValidate(80-byte dir) = %v, want accepted", err)
	}
	if _, err := CompileConfig(tree80); err != nil {
		t.Fatalf("CompileConfig(80-byte dir) = %v, want accepted", err)
	}

	// Root directory (len 1) with a 106-byte basename is 107 octets total; its
	// derived /userspace-dp-sessions.sock is only 27 octets. Must remain accepted.
	rootAtLimit := "/" + strings.Repeat("a", 106)
	if err := ValidateUnixSocketPath(rootAtLimit); err != nil {
		t.Fatalf("ValidateUnixSocketPath(root 107-byte path) = %v, want accepted", err)
	}

	// Parent dir >= 81 octets pushes userspace-dp-sessions.sock to >= 108 octets
	// even while control-socket itself is <= 107 octets.
	for _, tc := range []struct {
		name      string
		dirLen    int
		base      string
		wantDeriv string
	}{
		{
			name:      "81-byte dir overflows userspace-dp-sessions.sock (108B)",
			dirLen:    81,
			base:      "userspace-dp.sock",
			wantDeriv: "userspace-dp-sessions.sock",
		},
		{
			name:      "83-byte dir overflows userspace-dp-events.sock (108B) and sessions (110B)",
			dirLen:    83,
			base:      "dp.sock",
			wantDeriv: "userspace-dp-sessions.sock",
		},
		{
			name:      "85-byte dir overflows reinject-complete.sock (108B)",
			dirLen:    85,
			base:      "dp.sock",
			wantDeriv: "userspace-dp-sessions.sock",
		},
		{
			name:      "87-byte dir overflows reinject-submit.sock (108B)",
			dirLen:    87,
			base:      "dp.sock",
			wantDeriv: "userspace-dp-sessions.sock",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := filepath.Join(makeDirOfLen19556(t, tc.dirLen), tc.base)
			if len(ctrl) > 107 {
				t.Fatalf("precondition failed: control-socket itself is %d > 107", len(ctrl))
			}
			if err := ValidateUnixSocketPath(ctrl); err == nil {
				t.Fatalf("ValidateUnixSocketPath(%q) = nil, want sun_path rejection", ctrl)
			} else if !strings.Contains(err.Error(), "sun_path") || !strings.Contains(err.Error(), tc.wantDeriv) {
				t.Errorf("ValidateUnixSocketPath(%q) = %q, want sun_path + %q", ctrl, err, tc.wantDeriv)
			}

			tree := parseSetCommands(t, "set system dataplane control-socket "+ctrl)
			if err := SchemaValidate(tree); err == nil {
				t.Fatalf("SchemaValidate(%q) = nil, want commit-check rejection", ctrl)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig(%q) = nil, want strict compile rejection", ctrl)
			}
			// #1960 no-brick: tolerant load / peer-sync must compile with a warning.
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient(%q) = %v, want no-brick tolerant load", ctrl, err)
			}
			joined := strings.Join(cfg.Warnings, "\n")
			if !strings.Contains(joined, "sun_path") {
				t.Errorf("CompileConfigLenient warnings = %q, want sun_path warning", joined)
			}
		})
	}
}

func TestControlSocketDerivedSiblingSelfCollision_19556(t *testing.T) {
	siblings := []string{
		"userspace-dp-sessions.sock",
		"userspace-dp-events.sock",
		"reinject-complete.sock",
		"reinject-submit.sock",
	}
	for _, base := range siblings {
		t.Run(base, func(t *testing.T) {
			ctrl := filepath.Join("/run/xpf", base)
			if err := ValidateUnixSocketPath(ctrl); err == nil {
				t.Fatalf("ValidateUnixSocketPath(%q) = nil, want self-collision rejection", ctrl)
			} else if !strings.Contains(err.Error(), base) {
				t.Errorf("ValidateUnixSocketPath(%q) = %q, want error naming %q", ctrl, err, base)
			}
			tree := parseSetCommands(t, "set system dataplane control-socket "+ctrl)
			if err := SchemaValidate(tree); err == nil {
				t.Fatalf("SchemaValidate(%q) = nil, want rejection", ctrl)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig(%q) = nil, want strict compile rejection", ctrl)
			}
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient(%q) = %v, want no-brick tolerant load", ctrl, err)
			}
			if len(cfg.Warnings) == 0 {
				t.Errorf("CompileConfigLenient(%q) emitted no warning", ctrl)
			}
		})
	}
}

func TestStateFileDerivedSiblingCollision_19556(t *testing.T) {
	siblings := []string{
		"userspace-dp-sessions.sock",
		"userspace-dp-events.sock",
		"reinject-complete.sock",
		"reinject-submit.sock",
	}
	for _, base := range siblings {
		t.Run("explicit control-socket/"+base, func(t *testing.T) {
			state := filepath.Join("/run/xpf", base)
			tree := parseSetCommands(t,
				"set system dataplane control-socket /run/xpf/userspace-dp.sock",
				"set system dataplane state-file "+state,
			)
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig accepted state-file %q colliding with derived %s", state, base)
			} else if !strings.Contains(err.Error(), base) {
				t.Errorf("CompileConfig error = %q, want it to name %q", err, base)
			}
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient = %v, want no-brick tolerant load", err)
			}
			if !strings.Contains(strings.Join(cfg.Warnings, "\n"), base) {
				t.Errorf("CompileConfigLenient warnings = %v, want warning naming %q", cfg.Warnings, base)
			}
		})

		t.Run("default control-socket/"+base, func(t *testing.T) {
			state := filepath.Join("/run/xpf", base)
			tree := parseSetCommands(t,
				"set system dataplane state-file "+state,
			)
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig accepted state-file %q colliding with default-dir derived %s", state, base)
			}
		})
	}
}

func TestValidateHelperStrictDirectStructBranches_19556(t *testing.T) {
	t.Run("state-file equals DefaultUserspaceControlSocket when ControlSocket unset", func(t *testing.T) {
		cfg := &Config{}
		cfg.System.UserspaceDataplane = &UserspaceConfig{
			StateFile: DefaultUserspaceControlSocket,
		}
		err := validateHelperStateFileStrict(cfg)
		if err == nil || !strings.Contains(err.Error(), "control-socket") {
			t.Fatalf("validateHelperStateFileStrict() = %v, want control-socket collision refusal", err)
		}
	})

	t.Run("state-file equals explicit EventSocket", func(t *testing.T) {
		cfg := &Config{}
		cfg.System.UserspaceDataplane = &UserspaceConfig{
			ControlSocket: "/run/xpf/userspace-dp.sock",
			EventSocket:   "/run/xpf/custom-events.sock",
			StateFile:     "/run/xpf/custom-events.sock",
		}
		err := validateHelperStateFileStrict(cfg)
		if err == nil || !strings.Contains(err.Error(), "event socket") {
			t.Fatalf("validateHelperStateFileStrict() = %v, want explicit event-socket collision refusal", err)
		}
	})

	t.Run("explicit EventSocket exceeds sun_path limit", func(t *testing.T) {
		cfg := &Config{}
		cfg.System.UserspaceDataplane = &UserspaceConfig{
			ControlSocket: "/run/xpf/userspace-dp.sock",
			EventSocket:   "/" + strings.Repeat("e", MaxUnixSocketPathLen),
		}
		err := validateHelperControlSocketStrict(cfg)
		if err == nil || !strings.Contains(err.Error(), "sun_path") || !strings.Contains(err.Error(), "event-socket") {
			t.Fatalf("validateHelperControlSocketStrict() = %v, want event-socket sun_path refusal", err)
		}
	})
}
