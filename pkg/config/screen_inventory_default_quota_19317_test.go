package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// #19317: pin lockstep between Go DefaultMaxSessionsPerSource and Rust
// session::DEFAULT_MAX_SESSIONS_PER_SOURCE so operator surfaces can never
// silently diverge from the dataplane's built-in quota.
func TestDefaultMaxSessionsPerSourceLockstepWithRust19317(t *testing.T) {
	src := filepath.Join("..", "..", "userspace-dp", "src", "session", "mod.rs")
	body, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	re := regexp.MustCompile(`(?m)pub\(crate\)\s+const\s+DEFAULT_MAX_SESSIONS_PER_SOURCE\s*:\s*u32\s*=\s*([0-9_]+)\s*;`)
	m := re.FindSubmatch(body)
	if m == nil {
		t.Fatalf("DEFAULT_MAX_SESSIONS_PER_SOURCE not found in %s", src)
	}
	rustVal, err := strconv.Atoi(strings.ReplaceAll(string(m[1]), "_", ""))
	if err != nil {
		t.Fatalf("parse Rust DEFAULT_MAX_SESSIONS_PER_SOURCE: %v", err)
	}
	if rustVal != DefaultMaxSessionsPerSource {
		t.Fatalf("Go DefaultMaxSessionsPerSource = %d, Rust = %d", DefaultMaxSessionsPerSource, rustVal)
	}
}

func TestDefaultSourceSessionLimitCompileAndValidate19317(t *testing.T) {
	t.Run("unset-uses-4096-default", func(t *testing.T) {
		cfg := compileSetStrict(t, "set security zones security-zone trust")
		if cfg.Security.Flow.DefaultSourceSessionLimitSet {
			t.Fatal("unset default-source-session-limit must leave Set=false")
		}
		if limit, enabled := EffectiveDefaultSourceSessionLimit(cfg); !enabled || limit != DefaultMaxSessionsPerSource {
			t.Fatalf("EffectiveDefaultSourceSessionLimit = (%d, %v), want (%d, true)", limit, enabled, DefaultMaxSessionsPerSource)
		}
	})

	t.Run("global-unlimited", func(t *testing.T) {
		cfg := compileSetStrict(t, "set security flow default-source-session-limit unlimited")
		if !cfg.Security.Flow.DefaultSourceSessionLimitSet || cfg.Security.Flow.DefaultSourceSessionLimit != 0 {
			t.Fatalf("got Set=%v Limit=%d, want Set=true Limit=0",
				cfg.Security.Flow.DefaultSourceSessionLimitSet, cfg.Security.Flow.DefaultSourceSessionLimit)
		}
		if limit, enabled := EffectiveDefaultSourceSessionLimit(cfg); enabled || limit != 0 {
			t.Fatalf("EffectiveDefaultSourceSessionLimit = (%d, %v), want (0, false)", limit, enabled)
		}
	})

	t.Run("global-override-numeric", func(t *testing.T) {
		cfg := compileSetStrict(t, "set security flow default-source-session-limit 16384")
		if !cfg.Security.Flow.DefaultSourceSessionLimitSet || cfg.Security.Flow.DefaultSourceSessionLimit != 16384 {
			t.Fatalf("got Set=%v Limit=%d, want Set=true Limit=16384",
				cfg.Security.Flow.DefaultSourceSessionLimitSet, cfg.Security.Flow.DefaultSourceSessionLimit)
		}
		if limit, enabled := EffectiveDefaultSourceSessionLimit(cfg); !enabled || limit != 16384 {
			t.Fatalf("EffectiveDefaultSourceSessionLimit = (%d, %v), want (16384, true)", limit, enabled)
		}
	})

	t.Run("per-profile-unlimited", func(t *testing.T) {
		cfg := compileSetStrict(t, "set security screen ids-option cgnat limit-session source-ip-based unlimited")
		p := cfg.Security.Screen["cgnat"]
		if p == nil || !p.LimitSession.SourceIPBasedUnlimited || p.LimitSession.SourceIPBased != 0 {
			t.Fatalf("profile cgnat LimitSession = %+v, want SourceIPBasedUnlimited=true, SourceIPBased=0", p)
		}
		if lim, src := EffectiveProfileSourceSessionLimit(p, cfg); lim != 0 || src != SourceSessionLimitUnlimited {
			t.Fatalf("EffectiveProfileSourceSessionLimit = (%d, %q), want (0, unlimited)", lim, src)
		}
	})

	t.Run("strict-rejects-zero-and-invalid", func(t *testing.T) {
		for _, bad := range []string{"0", "-5", "bogus", "4294967296"} {
			tree := &ConfigTree{}
			path, err := ParseSetCommand("set security flow default-source-session-limit " + bad)
			if err != nil {
				t.Fatalf("ParseSetCommand(%s): %v", bad, err)
			}
			if err := tree.SetPath(path); err != nil {
				t.Fatalf("SetPath(%s): %v", bad, err)
			}
			if err := SchemaValidate(tree); err == nil {
				t.Errorf("strict SchemaValidate accepted invalid default-source-session-limit %q, want error", bad)
			}
		}
	})
}

func TestScreenInventoryEffectiveSourceSessionLimit19317(t *testing.T) {
	baseProfile := &ScreenProfile{
		Name: "base",
		TCP:  TCPScreen{Land: true},
	}
	explicitProfile := &ScreenProfile{
		Name:         "explicit",
		TCP:          TCPScreen{Land: true},
		LimitSession: LimitSessionScreen{SourceIPBased: 250},
	}
	unlimitedProfile := &ScreenProfile{
		Name:         "cgnat",
		TCP:          TCPScreen{Land: true},
		LimitSession: LimitSessionScreen{SourceIPBasedUnlimited: true},
	}

	// Default config (4096 active): 0-threshold profile surfaces 4096 default, never "disabled".
	defaultCfg := &Config{}
	checks := ScreenChecksForConfig(baseProfile, defaultCfg)
	found := false
	for _, c := range checks {
		if c == ScreenCheckLimitSessionSource {
			found = true
		}
	}
	if !found {
		t.Fatalf("ScreenChecksForConfig(base, default) = %v, want %q present", checks, ScreenCheckLimitSessionSource)
	}
	th := ScreenThresholdsForConfig(baseProfile, defaultCfg)
	if th[ScreenCheckLimitSessionSource] != 4096 {
		t.Fatalf("ScreenThresholdsForConfig(base, default)[limit-session-source] = %d, want 4096", th[ScreenCheckLimitSessionSource])
	}
	list := ScreenEnabledCheckListForConfig(baseProfile, defaultCfg)
	if !strings.Contains(strings.Join(list, ","), "limit-session-source(default:4096/worker)") {
		t.Fatalf("ScreenEnabledCheckListForConfig(base, default) = %v, want default annotation", list)
	}
	val, def := FormatSourceSessionLimitDetailColumns(baseProfile, defaultCfg)
	if strings.Contains(val, "disabled") || val != "4096/worker" || def != "4096/worker" {
		t.Fatalf("FormatSourceSessionLimitDetailColumns(base, default) = (%q, %q), want (4096/worker, 4096/worker)", val, def)
	}

	// Explicit profile limit takes precedence over global default.
	if thExp := ScreenThresholdsForConfig(explicitProfile, defaultCfg); thExp[ScreenCheckLimitSessionSource] != 250 {
		t.Fatalf("explicit profile threshold = %d, want 250", thExp[ScreenCheckLimitSessionSource])
	}

	// Per-profile unlimited opts out while default stays 4096/worker.
	for _, c := range ScreenChecksForConfig(unlimitedProfile, defaultCfg) {
		if c == ScreenCheckLimitSessionSource {
			t.Fatalf("unlimited profile must not list %q in effective checks", ScreenCheckLimitSessionSource)
		}
	}
	uVal, uDef := FormatSourceSessionLimitDetailColumns(unlimitedProfile, defaultCfg)
	if uVal != "unlimited" || uDef != "4096/worker" {
		t.Fatalf("FormatSourceSessionLimitDetailColumns(unlimited, default) = (%q, %q), want (unlimited, 4096/worker)", uVal, uDef)
	}

	// Global unlimited disables default on 0-threshold profile, leaves explicit profile intact.
	unlimCfg := &Config{
		Security: SecurityConfig{
			Flow: FlowConfig{DefaultSourceSessionLimitSet: true, DefaultSourceSessionLimit: 0},
		},
	}
	for _, c := range ScreenChecksForConfig(baseProfile, unlimCfg) {
		if c == ScreenCheckLimitSessionSource {
			t.Fatalf("global unlimited must omit %q on 0-threshold profile", ScreenCheckLimitSessionSource)
		}
	}
	if thU := ScreenThresholdsForConfig(baseProfile, unlimCfg); thU[ScreenCheckLimitSessionSource] != 0 {
		t.Fatalf("global unlimited threshold on 0-threshold profile = %d, want absent", thU[ScreenCheckLimitSessionSource])
	}
	if thExpU := ScreenThresholdsForConfig(explicitProfile, unlimCfg); thExpU[ScreenCheckLimitSessionSource] != 250 {
		t.Fatalf("global unlimited must not suppress explicit profile threshold; got %d, want 250", thExpU[ScreenCheckLimitSessionSource])
	}
	if !strings.Contains(DefaultSourceSessionLimitLine(unlimCfg), "unlimited") {
		t.Fatalf("DefaultSourceSessionLimitLine(unlim) = %q, want 'unlimited'", DefaultSourceSessionLimitLine(unlimCfg))
	}
	if !strings.Contains(ZoneSourceSessionLimitLine(nil, defaultCfg), "4096") {
		t.Fatalf("ZoneSourceSessionLimitLine(nil, default) = %q, want 4096", ZoneSourceSessionLimitLine(nil, defaultCfg))
	}

	// Nil profile safety (#3476).
	if got := ScreenChecksForConfig(nil, defaultCfg); got != nil {
		t.Fatalf("ScreenChecksForConfig(nil) = %v, want nil", got)
	}
	if got := ScreenThresholdsForConfig(nil, defaultCfg); got != nil {
		t.Fatalf("ScreenThresholdsForConfig(nil) = %v, want nil", got)
	}

	// #19317/#16006: BadNumericUnresolved profile falls back to default quota
	// (Rust skips publishing unresolved profiles, so it must not claim unlimited).
	badUnresolved := &ScreenProfile{
		Name:                 "bad",
		BadNumericUnresolved: true,
		LimitSession:         LimitSessionScreen{SourceIPBasedUnlimited: true},
	}
	if lim, src := EffectiveProfileSourceSessionLimit(badUnresolved, defaultCfg); lim != 4096 || src != SourceSessionLimitDefault {
		t.Fatalf("BadNumericUnresolved profile = (%d, %q), want (4096, default)", lim, src)
	}
	if line := ZoneSourceSessionLimitLine(badUnresolved, unlimCfg); strings.Contains(line, "profile limit-session") {
		t.Fatalf("BadNumericUnresolved zone line must not claim profile unlimited; got %q", line)
	}

	// #19317: ScreenEnabledCheckListForConfig surfaces per-profile unlimited for
	// both unlimited-only and combined profiles.
	unlimOnly := &ScreenProfile{
		Name:         "cgnat-only",
		LimitSession: LimitSessionScreen{SourceIPBasedUnlimited: true},
	}
	if got := ScreenEnabledCheckListForConfig(unlimOnly, defaultCfg); len(got) != 1 || got[0] != "limit-session-source(unlimited)" {
		t.Fatalf("ScreenEnabledCheckListForConfig(unlimOnly) = %v, want [limit-session-source(unlimited)]", got)
	}
	if got := ScreenEnabledCheckListForConfig(unlimitedProfile, defaultCfg); !strings.Contains(strings.Join(got, ","), "limit-session-source(unlimited)") {
		t.Fatalf("ScreenEnabledCheckListForConfig(land+unlimited) = %v, want limit-session-source(unlimited)", got)
	}
}

// #19317: hierarchical parsing, Format()/FormatSet() round-trip, apply-groups,
// deactivate, delete, u32::MAX (4294967295) boundary, and strict error wording.
func TestDefaultSourceSessionLimitGrammarAndLifecycle19317(t *testing.T) {
	t.Run("hierarchical-roundtrip-and-u32max", func(t *testing.T) {
		input := `security {
    flow {
        default-source-session-limit 4294967295;
    }
    screen {
        ids-option cgnat {
            limit-session {
                source-ip-based unlimited;
            }
        }
    }
}
`
		tree, errs := NewParser(input).Parse()
		if len(errs) > 0 {
			t.Fatalf("Parse errors: %v", errs)
		}
		if err := SchemaValidate(tree); err != nil {
			t.Fatalf("SchemaValidate: %v", err)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		if !cfg.Security.Flow.DefaultSourceSessionLimitSet || cfg.Security.Flow.DefaultSourceSessionLimit != 4294967295 {
			t.Fatalf("u32::MAX compiled = (Set=%v, Limit=%d), want (true, 4294967295)",
				cfg.Security.Flow.DefaultSourceSessionLimitSet, cfg.Security.Flow.DefaultSourceSessionLimit)
		}
		if p := cfg.Security.Screen["cgnat"]; p == nil || !p.LimitSession.SourceIPBasedUnlimited {
			t.Fatalf("cgnat profile = %+v, want SourceIPBasedUnlimited=true", p)
		}

		// Format() round-trip
		formatted := tree.Format()
		tree2, errs2 := NewParser(formatted).Parse()
		if len(errs2) > 0 {
			t.Fatalf("re-parse Format() errors: %v\n%s", errs2, formatted)
		}
		cfg2, err := CompileConfig(tree2)
		if err != nil {
			t.Fatalf("re-compile Format(): %v", err)
		}
		if cfg2.Security.Flow.DefaultSourceSessionLimit != 4294967295 || !cfg2.Security.Screen["cgnat"].LimitSession.SourceIPBasedUnlimited {
			t.Fatalf("Format() round-trip drifted: flow=%+v screen=%+v", cfg2.Security.Flow, cfg2.Security.Screen["cgnat"])
		}

		// FormatSet() round-trip
		setOut := tree.FormatSet()
		tree3 := &ConfigTree{}
		for _, line := range strings.Split(strings.TrimSpace(setOut), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			path, err := ParseSetCommand(line)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", line, err)
			}
			if err := tree3.SetPath(path); err != nil {
				t.Fatalf("SetPath(%q): %v", line, err)
			}
		}
		cfg3, err := CompileConfig(tree3)
		if err != nil {
			t.Fatalf("re-compile FormatSet(): %v", err)
		}
		if cfg3.Security.Flow.DefaultSourceSessionLimit != 4294967295 || !cfg3.Security.Screen["cgnat"].LimitSession.SourceIPBasedUnlimited {
			t.Fatalf("FormatSet() round-trip drifted: flow=%+v screen=%+v", cfg3.Security.Flow, cfg3.Security.Screen["cgnat"])
		}
	})

	t.Run("apply-groups-inheritance", func(t *testing.T) {
		input := `groups {
    base-flow {
        security {
            flow {
                default-source-session-limit unlimited;
            }
        }
    }
}
apply-groups base-flow;
`
		tree, errs := NewParser(input).Parse()
		if len(errs) > 0 {
			t.Fatalf("Parse errors: %v", errs)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		if !cfg.Security.Flow.DefaultSourceSessionLimitSet || cfg.Security.Flow.DefaultSourceSessionLimit != 0 {
			t.Fatalf("apply-groups inheritance failed: Set=%v Limit=%d",
				cfg.Security.Flow.DefaultSourceSessionLimitSet, cfg.Security.Flow.DefaultSourceSessionLimit)
		}
	})

	t.Run("deactivate-and-delete-restore-4096-default", func(t *testing.T) {
		tree := &ConfigTree{}
		path, err := ParseSetCommand("set security flow default-source-session-limit unlimited")
		if err != nil {
			t.Fatalf("ParseSetCommand: %v", err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath: %v", err)
		}
		// Deactivate restores built-in 4096 default.
		if err := tree.DeactivatePath([]string{"security", "flow", "default-source-session-limit"}); err != nil {
			t.Fatalf("DeactivatePath: %v", err)
		}
		cfgDeact, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(deactivated): %v", err)
		}
		if lim, ok := EffectiveDefaultSourceSessionLimit(cfgDeact); !ok || lim != 4096 {
			t.Fatalf("deactivated limit = (%d, %v), want (4096, true)", lim, ok)
		}
		// Reactivate then delete restores built-in 4096 default.
		if err := tree.ActivatePath([]string{"security", "flow", "default-source-session-limit"}); err != nil {
			t.Fatalf("ActivatePath: %v", err)
		}
		if err := tree.DeletePath([]string{"security", "flow", "default-source-session-limit"}); err != nil {
			t.Fatalf("DeletePath: %v", err)
		}
		cfgDel, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(deleted): %v", err)
		}
		if lim, ok := EffectiveDefaultSourceSessionLimit(cfgDel); !ok || lim != 4096 {
			t.Fatalf("deleted limit = (%d, %v), want (4096, true)", lim, ok)
		}
	})

	t.Run("strict-screen-error-names-unlimited", func(t *testing.T) {
		tree := buildTree(t, []string{"set security screen ids-option s1 limit-session source-ip-based foo"})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("expected strict compile error for invalid limit-session source-ip-based")
		}
		if !strings.Contains(err.Error(), "unlimited") {
			t.Fatalf("strict error %q must mention 'unlimited'", err.Error())
		}
	})
}
