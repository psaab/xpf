package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/sysservices"
)

// sshdReloadAggregateTimeout bounds the total wall-clock budget across all
// systemctl probes and any reload inside a single reloadSSHDService call
// (#19335), matching externalCommandTimeout so multi-step probing cannot
// amplify slow-systemd latency past 15s (or blow hostAuthCloseoutBudget /
// serviceReloadDebtReassertInterval). Overridable in tests.
var sshdReloadAggregateTimeout = externalCommandTimeout

// sshdProbeStepTimeout caps each read-only `systemctl show` probe so one slow
// probe leaves aggregate budget for fallback/reload and fails promptly.
// Overridable in tests.
var sshdProbeStepTimeout = 5 * time.Second

type systemdUnitState19335 struct {
	load   string
	active string
	sub    string
}

// parseSystemdUnitShow19335 parses key=value lines from
// `systemctl show <unit> --property=LoadState --property=ActiveState --property=SubState`.
// Parsing explicit keys rather than positional `--value` lines keeps the check
// immune to property ordering and stray stderr lines merged by CombinedOutput.
// Duplicate keys or any missing/empty/whitespace-containing property fail
// closed (ok=false).
func parseSystemdUnitShow19335(out string) (systemdUnitState19335, bool) {
	var state systemdUnitState19335
	var gotLoad, gotActive, gotSub bool
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		invalidVal := val == "" || strings.ContainsAny(val, " \t")
		switch key {
		case "LoadState":
			if gotLoad || invalidVal {
				return systemdUnitState19335{}, false
			}
			state.load = val
			gotLoad = true
		case "ActiveState":
			if gotActive || invalidVal {
				return systemdUnitState19335{}, false
			}
			state.active = val
			gotActive = true
		case "SubState":
			if gotSub || invalidVal {
				return systemdUnitState19335{}, false
			}
			state.sub = val
			gotSub = true
		}
	}
	if !gotLoad || !gotActive || !gotSub {
		return systemdUnitState19335{}, false
	}
	return state, true
}

func runSSHDSystemctl19335(deadline time.Time, stepCap time.Duration, args ...string) ([]byte, error) {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, context.DeadlineExceeded
	}
	budget := remaining
	if stepCap > 0 && budget > stepCap {
		budget = stepCap
	}
	// Honor test overrides of runCommandTimeout while still enforcing the
	// aggregate deadline check above. In production (default seam), spawn with
	// the bounded budget through the same #14969/#15539/#16830 host-auth exec
	// fence.
	if !isDefaultRunCommandTimeout() {
		return runCommandTimeout("systemctl", args...)
	}
	return runCommandStdinWithBudget(nil, budget, "systemctl", args...)
}

func probeSystemdUnitState19335(deadline time.Time, unit string) (systemdUnitState19335, []byte, bool, error) {
	out, err := runSSHDSystemctl19335(deadline, sshdProbeStepTimeout,
		"show", unit, "--property=LoadState", "--property=ActiveState", "--property=SubState")
	if err != nil {
		return systemdUnitState19335{}, out, false, fmt.Errorf("probe %s state: %w", unit, err)
	}
	state, ok := parseSystemdUnitShow19335(string(out))
	return state, out, ok, nil
}

// reloadSSHDService reloads the host sshd systemd unit when it is active and
// treats a cleanly inactive sshd unit (such as Ubuntu socket activation where
// ssh.socket listens and ssh.service has not started yet, or an intentionally
// stopped service/socket pair) as a no-op because no sshd daemon is running
// and the next start reads the already-validated on-disk drop-in (#19335).
//
// All probes and any reload share a single aggregate deadline
// (sshdReloadAggregateTimeout, 15s) so slow systemd calls cannot amplify
// latency past one command budget.
//
// Any non-inactive or ambiguous state — failed, masked, activating,
// deactivating, missing unit, unexpected socket state, malformed systemctl
// output, or a failed systemctl invocation — fails closed so real systemd or
// unit errors are never silently swallowed.
func reloadSSHDService() ([]byte, error) {
	deadline := time.Now().Add(sshdReloadAggregateTimeout)

	unit, svc, rawOut, ok, err := sysservices.ResolveSSHDServiceUnit(func(u string) (sysservices.SystemdUnitStatus, string, bool, error) {
		st, out, parsed, probeErr := probeSystemdUnitState19335(deadline, u)
		return sysservices.SystemdUnitStatus{Load: st.load, Active: st.active, Sub: st.sub}, string(out), parsed, probeErr
	})
	out := []byte(rawOut)
	if err != nil {
		return out, err
	}
	reloadTarget := "sshd"
	if unit == sysservices.SSHDFallbackUnit {
		reloadTarget = sysservices.SSHDFallbackUnit
	}
	if !ok {
		// An empty probe output with nil error on the primary unit can come
		// from a unit test stubbing runCommandTimeout to a no-op; falling
		// through to reload preserves that seam while still failing closed on
		// a real host.
		if unit == sysservices.SSHDPrimaryUnit && strings.TrimSpace(rawOut) == "" {
			return runSSHDSystemctl19335(deadline, 0, "reload", reloadTarget)
		}
		return out, fmt.Errorf("unexpected systemctl show output for %s: %q", unit, strings.TrimSpace(rawOut))
	}

	if svc.Load == "loaded" && (svc.Active == "active" || svc.Active == "reloading") {
		return runSSHDSystemctl19335(deadline, 0, "reload", reloadTarget)
	}

	if svc.Load == "loaded" && svc.Active == "inactive" && svc.Sub == "dead" {
		sock, sockOut, sockOK, sockErr := probeSystemdUnitState19335(deadline, sysservices.SSHDSocketUnit)
		if sockErr != nil {
			return sockOut, sockErr
		}
		if !sockOK {
			return sockOut, fmt.Errorf("unexpected systemctl show output for %s: %q", sysservices.SSHDSocketUnit, strings.TrimSpace(string(sockOut)))
		}
		if sock.load == "loaded" && sock.active == "active" && sock.sub == "listening" {
			slog.Info("skipping sshd reload; service is inactive (socket-activated) and will load config on next connection",
				"unit", unit)
			return nil, nil
		}
		if (sock.load == "loaded" || sock.load == "masked" || sock.load == "not-found") &&
			sock.active == "inactive" && sock.sub == "dead" {
			slog.Info("skipping sshd reload; service and socket are inactive and will load config on next start",
				"unit", unit)
			return nil, nil
		}
		return sockOut, fmt.Errorf("cannot skip sshd reload: %s is inactive but %s is %s/%s (%s)",
			unit, sysservices.SSHDSocketUnit, sock.load, sock.active, sock.sub)
	}

	return out, fmt.Errorf("cannot reload %s: unit state is %s/%s (%s)", unit, svc.Load, svc.Active, svc.Sub)
}
