package cli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

const (
	activeHost19278         = "active-host-19278"
	activeZone19278         = "trust"
	candidateHost19278      = "foreign-wip-host-19278"
	candidateZone19278      = "secret-wip-zone-19278"
	candidateIfaceDesc19278 = "foreign-iface-canary-19278"
)

func seedStore19278(t *testing.T) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf-19278.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure(seed): %v", err)
	}
	cfg := strings.Join([]string{
		"set system host-name " + activeHost19278,
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		"set security zones security-zone " + activeZone19278 + " interfaces ge-0/0/0.0",
	}, "\n")
	if _, err := store.LoadSet(cfg); err != nil {
		t.Fatalf("LoadSet(seed): %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit(seed): %v", err)
	}
	store.ExitConfigure()
	return store
}

func stageForeignCandidate19278(t *testing.T, store *configstore.Store, mode, holder string) string {
	t.Helper()
	var actualHolder string
	switch mode {
	case "session":
		if err := store.EnterConfigureSession(holder); err != nil {
			t.Fatalf("EnterConfigureSession(%q): %v", holder, err)
		}
		actualHolder = holder
	case "exclusive":
		if err := store.EnterConfigureExclusive(holder); err != nil {
			t.Fatalf("EnterConfigureExclusive(%q): %v", holder, err)
		}
		actualHolder = holder
	case "system":
		h, err := store.EnterConfigureSystem(holder)
		if err != nil {
			t.Fatalf("EnterConfigureSystem(%q): %v", holder, err)
		}
		actualHolder = h
	default:
		t.Fatalf("unknown mode %q", mode)
	}
	if err := store.SetFromInputAs(actualHolder, "system host-name "+candidateHost19278); err != nil {
		t.Fatalf("SetFromInputAs(host-name): %v", err)
	}
	if err := store.SetFromInputAs(actualHolder, "security zones security-zone "+candidateZone19278+" description wip"); err != nil {
		t.Fatalf("SetFromInputAs(zone): %v", err)
	}
	if err := store.SetFromInputAs(actualHolder, "interfaces ge-0/0/0 description "+candidateIfaceDesc19278); err != nil {
		t.Fatalf("SetFromInputAs(interface description): %v", err)
	}
	return actualHolder
}

func TestCLIOperationalCommandsWorkUnderForeignConfigLock19278(t *testing.T) {
	holders := []struct {
		name   string
		mode   string
		holder string
	}{
		{"grpc-session", "session", "conn-foreign-19278"},
		{"rest-session", "session", "rest-foreign-19278"},
		{"exclusive-session", "exclusive", "conn-excl-19278"},
		{"system-event-engine", "system", configstore.EventEnginePrincipal},
	}

	for _, h := range holders {
		t.Run(h.name, func(t *testing.T) {
			store := seedStore19278(t)
			actualHolder := stageForeignCandidate19278(t, store, h.mode, h.holder)

			c := &CLI{
				store:     store,
				userClass: "super-user",
				username:  "admin",
				hostname:  "fw1",
				version:   "xpf-test-19278",
			}

			// 1. Prompt stays operational (>), never config (#).
			if got, want := c.promptForCurrentMode(), c.operationalPrompt(); got != want {
				t.Fatalf("promptForCurrentMode() = %q, want operational %q", got, want)
			}

			// 2. Operational `show version` works and does not fail with config path not found.
			var err error
			out := captureStdout(t, func() { err = c.dispatch("show version") })
			if err != nil {
				t.Fatalf("dispatch(show version): %v", err)
			}
			if !strings.Contains(out, "xpf-test-19278") {
				t.Errorf("show version missing version string:\n%s", out)
			}
			if strings.Contains(out, "configuration path not found") || strings.Contains(out, candidateHost19278) {
				t.Errorf("show version routed to config show:\n%s", out)
			}

			// 3. Operational `show interfaces` works (not config show of foreign candidate).
			out = captureStdout(t, func() { err = c.dispatch("show interfaces") })
			if err != nil {
				t.Fatalf("dispatch(show interfaces): %v", err)
			}
			if strings.Contains(out, "configuration path not found") ||
				strings.Contains(out, candidateHost19278) ||
				strings.Contains(out, candidateIfaceDesc19278) {
				t.Errorf("show interfaces routed to config show / leaked foreign candidate:\n%s", out)
			}

			// 4. Operational `show configuration` (including abbreviated and piped
			// forms) renders ACTIVE, never the foreign candidate.
			for _, showCfgLine := range []string{
				"show configuration",
				"sh configuration",
				"show configuration | match " + activeHost19278,
			} {
				out = captureStdout(t, func() { err = c.dispatch(showCfgLine) })
				if err != nil {
					t.Fatalf("dispatch(%q): %v", showCfgLine, err)
				}
				if !strings.Contains(out, activeHost19278) {
					t.Errorf("dispatch(%q) missing active host %q:\n%s", showCfgLine, activeHost19278, out)
				}
				if strings.Contains(out, candidateHost19278) || strings.Contains(out, candidateZone19278) {
					t.Errorf("dispatch(%q) leaked foreign candidate:\n%s", showCfgLine, out)
				}
			}
			out = captureStdout(t, func() { err = c.dispatch("show configuration | match " + candidateHost19278) })
			if err != nil {
				t.Fatalf("dispatch(show configuration | match candidate): %v", err)
			}
			if strings.Contains(out, candidateHost19278) {
				t.Errorf("piped show configuration leaked foreign candidate:\n%s", out)
			}
			out = captureStdout(t, func() { err = c.dispatch("sh version") })
			if err != nil || !strings.Contains(out, "xpf-test-19278") {
				t.Fatalf("dispatch(sh version) = (%q, %v), want version", out, err)
			}

			// 4b. `request chassis cluster failover` reaches the operational handler
			// (returns cluster-not-configured here, never ErrConfigLockedByOther).
			captureStdout(t, func() { err = c.dispatch("request chassis cluster failover redundancy-group 0 node 1") })
			if errors.Is(err, configstore.ErrConfigLockedByOther) || errors.Is(err, configstore.ErrConfigLocked) {
				t.Errorf("dispatch(request chassis cluster failover) hit config lock error: %v", err)
			}

			// 5. Bare `show`, `help`, `?`, `request`, `monitor`, `test`, `ping`, `traceroute` all dispatch operationally.
			for _, opLine := range []string{
				"show",
				"help",
				"?",
				"request",
				"request chassis cluster",
				"monitor",
				"test",
			} {
				out = captureStdout(t, func() { err = c.dispatch(opLine) })
				if err != nil {
					t.Errorf("dispatch(%q) under foreign lock = %v, want nil", opLine, err)
				}
				if strings.Contains(out, candidateHost19278) || strings.Contains(out, candidateZone19278) {
					t.Errorf("dispatch(%q) leaked foreign candidate:\n%s", opLine, out)
				}
			}
			for _, diagLine := range []string{"ping", "traceroute"} {
				captureStdout(t, func() { err = c.dispatch(diagLine) })
				if errors.Is(err, configstore.ErrConfigLockedByOther) || errors.Is(err, configstore.ErrConfigLocked) {
					t.Errorf("dispatch(%q) refused with config lock error: %v", diagLine, err)
				}
				if err != nil && strings.Contains(strings.ToLower(err.Error()), "permission denied") {
					t.Errorf("dispatch(%q) unexpectedly got permission denied: %v", diagLine, err)
				}
			}

			// 6. `exit` / `quit` returns errExit operationally (not ErrConfigLockedByOther).
			if err := c.dispatch("exit"); !errors.Is(err, errExit) {
				t.Errorf("dispatch(exit) under foreign lock = %v, want errExit", err)
			}

			// 7. `configure` / `configure exclusive` return clean ErrConfigLocked while foreign lock is active.
			for _, cfgCmd := range []string{"configure", "configure exclusive"} {
				captureStdout(t, func() { err = c.dispatch(cfgCmd) })
				if !errors.Is(err, configstore.ErrConfigLocked) {
					t.Errorf("dispatch(%q) under active foreign lock = %v, want ErrConfigLocked", cfgCmd, err)
				}
				if c.configOwnedNow() {
					t.Errorf("dispatch(%q) set configOwned after lock refusal", cfgCmd)
				}
			}
			if gotHolder, locked := store.ConfigHolder(); !locked || gotHolder != actualHolder {
				t.Fatalf("foreign lock disturbed before clear: (%q, %v), want (%q, true)", gotHolder, locked, actualHolder)
			}

			// 8. `clear system config-lock` clears the foreign lock cleanly!
			out = captureStdout(t, func() { err = c.dispatch("clear system config-lock") })
			if err != nil {
				t.Fatalf("dispatch(clear system config-lock): %v", err)
			}
			if !strings.Contains(out, actualHolder) {
				t.Errorf("clear system config-lock output missing holder %q:\n%s", actualHolder, out)
			}
			if store.InConfigMode() {
				t.Fatal("store still in config mode after clear system config-lock")
			}

			// 9. Immediately after clearing, `configure` succeeds and local config mode works end-to-end.
			captureStdout(t, func() { err = c.dispatch("configure") })
			if err != nil {
				t.Fatalf("dispatch(configure) after clear system config-lock: %v", err)
			}
			if got, want := c.promptForCurrentMode(), c.configPrompt(); got != want {
				t.Fatalf("prompt after own configure = %q, want config %q", got, want)
			}
			captureStdout(t, func() { err = c.dispatch("set system host-name local-own-19278") })
			if err != nil {
				t.Fatalf("own config set: %v", err)
			}
			out = captureStdout(t, func() { err = c.dispatch("show system host-name") })
			if err != nil || !strings.Contains(out, "local-own-19278") {
				t.Fatalf("own config show = (%q, %v), want local-own-19278", out, err)
			}
			out = captureStdout(t, func() { err = c.dispatch("run show version") })
			if err != nil || !strings.Contains(out, "xpf-test-19278") {
				t.Fatalf("own config run show version = (%q, %v), want version", out, err)
			}
			captureStdout(t, func() { err = c.dispatch("commit") })
			if err != nil {
				t.Fatalf("own config commit: %v", err)
			}
			if got := store.ActiveConfig().System.HostName; got != "local-own-19278" {
				t.Fatalf("active host-name after own commit = %q, want local-own-19278", got)
			}
			captureStdout(t, func() { err = c.dispatch("exit") })
			if err != nil {
				t.Fatalf("own config exit: %v", err)
			}
			if store.InConfigMode() || c.configOwnedNow() {
				t.Fatalf("still in config mode after own exit: inConfig=%v owned=%v", store.InConfigMode(), c.configOwnedNow())
			}
			if got, want := c.promptForCurrentMode(), c.operationalPrompt(); got != want {
				t.Fatalf("prompt after own exit = %q, want operational %q", got, want)
			}
		})
	}
}

func TestCLIForeignLockRBACAndCandidateIsolation19278(t *testing.T) {
	store := seedStore19278(t)
	stageForeignCandidate19278(t, store, "session", "conn-rbac-19278")

	// read-only: operational view works (active only!), non-view operational
	// commands are denied by operational RBAC (NOT ErrConfigLockedByOther /
	// PermConfig on ping!), and direct config-mode show is denied (#9324).
	ro := &CLI{store: store, userClass: "read-only", version: "xpf-ro-19278"}
	var err error
	out := captureStdout(t, func() { err = ro.dispatch("show version") })
	if err != nil || !strings.Contains(out, "xpf-ro-19278") {
		t.Fatalf("read-only show version = (%q, %v), want served", out, err)
	}
	out = captureStdout(t, func() { err = ro.dispatch("show configuration") })
	if err != nil || !strings.Contains(out, activeHost19278) {
		t.Fatalf("read-only show configuration = (%q, %v), want active config", out, err)
	}
	if strings.Contains(out, candidateHost19278) || strings.Contains(out, candidateZone19278) {
		t.Fatalf("read-only show configuration leaked foreign candidate:\n%s", out)
	}
	captureStdout(t, func() { err = ro.dispatch("ping") })
	if err != nil && (strings.Contains(strings.ToLower(err.Error()), "permission denied") || errors.Is(err, configstore.ErrConfigLockedByOther)) {
		t.Fatalf("read-only ping wrongly denied under foreign lock: %v", err)
	}
	for _, denied := range []string{"clear system config-lock", "request", "configure"} {
		captureStdout(t, func() { err = ro.dispatch(denied) })
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Errorf("read-only dispatch(%q) = %v, want permission denied", denied, err)
		}
		if errors.Is(err, configstore.ErrConfigLockedByOther) || errors.Is(err, configstore.ErrConfigLocked) {
			t.Errorf("read-only dispatch(%q) leaked lock error %v instead of authz denial", denied, err)
		}
	}
	// Direct dispatchConfig(show): read-only gets PermConfig denial; super-user
	// gets ErrConfigLockedByOther and never reads the foreign candidate.
	captureStdout(t, func() { err = ro.dispatchConfig("show") })
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
		t.Errorf("read-only dispatchConfig(show) = %v, want PermConfig permission denied", err)
	}
	su := &CLI{store: store, userClass: "super-user"}
	out = captureStdout(t, func() { err = su.dispatchConfig("show") })
	if !errors.Is(err, configstore.ErrConfigLockedByOther) {
		t.Errorf("super-user dispatchConfig(show) under foreign lock = %v, want ErrConfigLockedByOther", err)
	}
	if strings.Contains(out, candidateHost19278) || strings.Contains(out, candidateZone19278) {
		t.Errorf("super-user dispatchConfig(show) leaked foreign candidate:\n%s", out)
	}

	// operator: has PermView + PermClear + PermControl, NOT PermConfig.
	// Must be able to run ping, request, and clear system config-lock under
	// a foreign holder, while configure stays denied by PermConfig.
	op := &CLI{store: store, userClass: "operator", version: "xpf-op-19278"}
	captureStdout(t, func() { err = op.dispatch("configure") })
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
		t.Errorf("operator dispatch(configure) = %v, want permission denied", err)
	}
	out = captureStdout(t, func() { err = op.dispatch("request") })
	if err != nil {
		t.Errorf("operator dispatch(request) under foreign lock = %v, want allowed", err)
	}
	out = captureStdout(t, func() { err = op.dispatch("clear system config-lock") })
	if err != nil || !strings.Contains(out, "conn-rbac-19278") {
		t.Fatalf("operator clear system config-lock = (%q, %v), want lock cleared", out, err)
	}
	if store.InConfigMode() {
		t.Fatal("store still locked after operator clear system config-lock")
	}
}

func TestCLICompletionStaysOperationalUnderForeignLock19278(t *testing.T) {
	store := seedStore19278(t)
	stageForeignCandidate19278(t, store, "session", "conn-comp-19278")

	for _, class := range []string{"super-user", "read-only", "operator", ""} {
		t.Run("class="+class, func(t *testing.T) {
			c := &CLI{store: store, userClass: class}
			top := c.completeForHelp(nil, "")
			if !hasCandNamed(top, "show") {
				t.Errorf("class %q top-level completion under foreign lock missing operational 'show': %v", class, candNames(top))
			}
			for _, cfgVerb := range []string{"set", "delete", "commit", "rollback"} {
				if hasCandNamed(top, cfgVerb) {
					t.Errorf("class %q top-level completion under foreign lock offered config verb %q: %v", class, cfgVerb, candNames(top))
				}
			}
			if class == "read-only" {
				if hasCandNamed(top, "clear") || hasCandNamed(top, "configure") {
					t.Errorf("read-only top-level completion offered restricted operational verbs: %v", candNames(top))
				}
			}
			if class == "super-user" || class == "" {
				if !hasCandNamed(top, "clear") || !hasCandNamed(top, "configure") {
					t.Errorf("class %q top-level completion missing operational clear/configure: %v", class, candNames(top))
				}
			}

			// Operational `show configuration` dynamic values must come from
			// ActiveConfig, NEVER from the foreign session's candidate.
			zoneCands := c.completeForHelp([]string{"show", "configuration", "security", "zones", "security-zone"}, "")
			if !hasCandNamed(zoneCands, activeZone19278) {
				t.Errorf("class %q zone completion missing active zone %q: %v", class, activeZone19278, candNames(zoneCands))
			}
			if hasCandNamed(zoneCands, candidateZone19278) {
				t.Errorf("class %q zone completion leaked foreign candidate zone %q: %v", class, candidateZone19278, candNames(zoneCands))
			}
			cfg, _ := c.completionConfig()
			if cfg == nil || cfg.System.HostName != activeHost19278 {
				t.Errorf("class %q completionConfig() returned host %v, want active %q", class, cfg, activeHost19278)
			}
		})
	}

	// Stale local configOwned after foreign takeover also keeps operational
	// completion and allows operational `clear system config-lock`.
	stale := &CLI{store: store, userClass: "super-user"}
	stale.setConfigOwned(true)
	if got, want := stale.promptForCurrentMode(), stale.operationalPrompt(); got != want {
		t.Fatalf("stale-owned promptForCurrentMode() = %q, want operational %q", got, want)
	}
	staleTop := stale.completeForHelp(nil, "")
	if !hasCandNamed(staleTop, "clear") || hasCandNamed(staleTop, "set") {
		t.Errorf("stale-owned completion under foreign lock = %v, want operational commands", candNames(staleTop))
	}
	var clearErr error
	clearOut := captureStdout(t, func() { clearErr = stale.dispatch("clear system config-lock") })
	if clearErr != nil || !strings.Contains(clearOut, "conn-comp-19278") {
		t.Fatalf("stale-owned clear system config-lock = (%q, %v), want cleared", clearOut, clearErr)
	}
	if stale.configOwnedNow() || store.InConfigMode() {
		t.Fatalf("stale-owned clear left lock or ownership set: owned=%v inConfig=%v", stale.configOwnedNow(), store.InConfigMode())
	}

	// Control: once local console owns config mode, completion switches to config
	// mode and sees its own candidate values.
	local := &CLI{store: store, userClass: "super-user"}
	var err error
	captureStdout(t, func() { err = local.dispatch("configure") })
	if err != nil {
		t.Fatalf("local configure: %v", err)
	}
	captureStdout(t, func() { err = local.dispatch("set security zones security-zone own-zone-19278 description own") })
	if err != nil {
		t.Fatalf("local set own zone: %v", err)
	}
	topCfg := local.completeForHelp(nil, "")
	if !hasCandNamed(topCfg, "set") || !hasCandNamed(topCfg, "commit") {
		t.Errorf("own config mode top-level completion missing set/commit: %v", candNames(topCfg))
	}
	ownZones := local.completeForHelp([]string{"set", "security", "zones", "security-zone"}, "")
	if !hasCandNamed(ownZones, "own-zone-19278") {
		t.Errorf("own config mode completion missing own candidate zone: %v", candNames(ownZones))
	}
}

func TestCLIDowngradedOwnerCannotReadCandidateButCanExit19278(t *testing.T) {
	store := seedStore19278(t)
	c := &CLI{store: store, userClass: "super-user"}
	var err error
	captureStdout(t, func() { err = c.dispatch("configure") })
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	captureStdout(t, func() { err = c.dispatch("set system host-name downgraded-wip-19278") })
	if err != nil {
		t.Fatalf("set: %v", err)
	}

	// Simulate mid-session class downgrade (#16071): candidate reads and
	// mutations must both be refused with PermConfig, while `exit` still lets
	// the session leave configuration mode cleanly.
	c.SetUserClass("read-only")
	out := captureStdout(t, func() { err = c.dispatch("show") })
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
		t.Fatalf("downgraded read-only config-mode show = (%q, %v), want PermConfig denial", out, err)
	}
	if strings.Contains(out, "downgraded-wip-19278") {
		t.Fatalf("downgraded read-only config-mode show leaked candidate:\n%s", out)
	}
	captureStdout(t, func() { err = c.dispatch("set system host-name nope") })
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
		t.Fatalf("downgraded read-only set = %v, want PermConfig denial", err)
	}
	captureStdout(t, func() { err = c.dispatch("exit") })
	if err != nil {
		t.Fatalf("downgraded read-only exit = %v, want clean exit", err)
	}
	if store.InConfigMode() || c.configOwnedNow() {
		t.Fatalf("downgraded exit left config mode held: inConfig=%v owned=%v", store.InConfigMode(), c.configOwnedNow())
	}
}

func TestCLIExitConfigureTopNeverDestroysForeignLock19278(t *testing.T) {
	store := seedStore19278(t)
	actualHolder := stageForeignCandidate19278(t, store, "session", "conn-exit-race-19278")
	store.SetEditPath([]string{"security", "zones"})

	// Simulate concurrent race where configOwned flipped false before
	// exitConfigureTop() runs while a foreign session holds a dirty candidate.
	c := &CLI{store: store, userClass: "super-user"}
	var err error
	out := captureStdout(t, func() { err = c.exitConfigureTop() })
	if err != nil {
		t.Fatalf("exitConfigureTop() under foreign lock = %v, want nil", err)
	}
	if strings.Contains(out, "uncommitted changes will be discarded") {
		t.Errorf("exitConfigureTop() leaked foreign dirty warning: %q", out)
	}
	if !strings.Contains(out, "Configuration mode already exited") {
		t.Errorf("exitConfigureTop() output = %q, want already-exited notice", out)
	}
	if gotHolder, locked := store.ConfigHolder(); !locked || gotHolder != actualHolder {
		t.Fatalf("exitConfigureTop() destroyed foreign lock: (%q, %v), want (%q, true)", gotHolder, locked, actualHolder)
	}
	if got := store.ShowCandidateSet(); !strings.Contains(got, candidateHost19278) {
		t.Fatalf("exitConfigureTop() wiped foreign candidate:\n%s", got)
	}
	if got := strings.Join(store.GetEditPath(), " "); got != "security zones" {
		t.Fatalf("exitConfigureTop() wiped foreign editPath = %q, want %q", got, "security zones")
	}
}

func TestCLIStaleOwnedExitDoesNotTerminateConsole19278(t *testing.T) {
	for _, scenario := range []string{"foreign-takeover", "external-clear"} {
		for _, verb := range []string{"exit", "quit"} {
			t.Run(scenario+"/"+verb, func(t *testing.T) {
				store := seedStore19278(t)
				c := &CLI{store: store, userClass: "super-user"}
				var err error
				captureStdout(t, func() { err = c.dispatch("configure") })
				if err != nil || !c.configOwnedNow() {
					t.Fatalf("configure failed: err=%v owned=%v", err, c.configOwnedNow())
				}

				store.ForceExitConfigure()
				var foreignHolder string
				if scenario == "foreign-takeover" {
					foreignHolder = stageForeignCandidate19278(t, store, "session", "conn-stale-exit-19278")
				}

				// Stale-owned console still shows `#`; typing exit/quit must drop
				// back to operational mode (nil error), NOT return errExit (which
				// shuts down xpfd).
				out := captureStdout(t, func() { err = c.dispatch(verb) })
				if err != nil {
					t.Fatalf("stale-owned dispatch(%q) = %v, want nil (must not return errExit)", verb, err)
				}
				if !strings.Contains(out, "Configuration mode already exited") {
					t.Errorf("stale-owned dispatch(%q) output = %q, want already-exited notice", verb, out)
				}
				if c.configOwnedNow() {
					t.Fatalf("stale-owned dispatch(%q) left configOwned=true", verb)
				}
				if foreignHolder != "" {
					if gotHolder, locked := store.ConfigHolder(); !locked || gotHolder != foreignHolder {
						t.Fatalf("stale-owned dispatch(%q) disturbed foreign lock: (%q, %v)", verb, gotHolder, locked)
					}
				}

				// A subsequent exit/quit from the operational prompt MUST still return errExit.
				if err := c.dispatch(verb); !errors.Is(err, errExit) {
					t.Fatalf("second operational dispatch(%q) = %v, want errExit", verb, err)
				}
			})
		}
	}
}

func TestCLIStaleOwnedRunVerbReturnsLockError19278(t *testing.T) {
	store := seedStore19278(t)
	stageForeignCandidate19278(t, store, "session", "conn-run-19278")

	c := &CLI{store: store, userClass: "super-user"}
	c.setConfigOwned(true)
	var err error
	captureStdout(t, func() { err = c.dispatch("run show version") })
	if !errors.Is(err, configstore.ErrConfigLockedByOther) {
		t.Fatalf("stale-owned dispatch(run show version) = %v, want ErrConfigLockedByOther", err)
	}
	if c.configOwnedNow() {
		t.Fatal("stale-owned dispatch(run) left configOwned=true")
	}
}

func TestCLIHandleCommitAndDispatchConfigForeignGuardsNoRBAC19278(t *testing.T) {
	store := seedStore19278(t)
	actualHolder := stageForeignCandidate19278(t, store, "session", "conn-norbac-19278")
	store.SetEditPath([]string{"security"})

	// Even in unset-class (no-RBAC) mode with configOwned == false, direct
	// handleCommit and dispatchConfig mutations/edit-path writes MUST refuse
	// with ErrConfigLockedByOther and leave the foreign lock/candidate/editPath intact.
	c := &CLI{store: store, userClass: ""}
	if err := c.handleCommit(nil); !errors.Is(err, configstore.ErrConfigLockedByOther) {
		t.Fatalf("no-RBAC handleCommit under foreign lock = %v, want ErrConfigLockedByOther", err)
	}
	for _, line := range []string{
		"set system host-name pwned-19278",
		"edit interfaces",
		"top",
		"up",
	} {
		var err error
		captureStdout(t, func() { err = c.dispatchConfig(line) })
		if !errors.Is(err, configstore.ErrConfigLockedByOther) {
			t.Errorf("no-RBAC dispatchConfig(%q) under foreign lock = %v, want ErrConfigLockedByOther", line, err)
		}
	}
	if gotHolder, locked := store.ConfigHolder(); !locked || gotHolder != actualHolder {
		t.Fatalf("foreign lock disturbed: (%q, %v), want (%q, true)", gotHolder, locked, actualHolder)
	}
	if got := store.ShowCandidateSet(); strings.Contains(got, "pwned-19278") || !strings.Contains(got, candidateHost19278) {
		t.Fatalf("foreign candidate mutated:\n%s", got)
	}
	if got := strings.Join(store.GetEditPath(), " "); got != "security" {
		t.Fatalf("foreign editPath mutated = %q, want %q", got, "security")
	}
}
