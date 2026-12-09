package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/fsatomic"
	"golang.org/x/sys/unix"
)

// realSystem is the production System backed by systemctl + the OS.
type realSystem struct {
	// systemdUnitDir is /etc/systemd/system (drop-ins go under
	// <unit>.service.d/). Overridable for tests.
	systemdUnitDir string
	// unit is the systemd unit name (without .service) the health probe
	// polls. Must match the Runner's Config.Unit (Codex r1 Medium: a
	// custom --unit must not be ignored by the health check).
	unit string
	// helperHealth is an optional hook the daemon wires to check its
	// running helper's reported version (set by the caller in xpfd, which
	// has the userspace manager). When nil, HelperHealthy degrades to a
	// fixed settle wait (the unit being active is the signal).
	helperHealth func(expectVersion string, deadline time.Duration) error
}

// NewSystem returns the production System implementation for the given
// systemd unit.
func NewSystem(unit string) System {
	if unit == "" {
		unit = DefaultUnit
	}
	return &realSystem{systemdUnitDir: "/etc/systemd/system", unit: unit}
}

// NewSystemWithHelperHealth returns the production System with a helper
// health probe (used by xpfd, which can query its own helper version).
func NewSystemWithHelperHealth(unit string, probe func(expectVersion string, deadline time.Duration) error) System {
	if unit == "" {
		unit = DefaultUnit
	}
	return &realSystem{systemdUnitDir: "/etc/systemd/system", unit: unit, helperHealth: probe}
}

func (s *realSystem) StopUnit(unit string) error {
	return runCmd("systemctl", "stop", unit+".service")
}

func (s *realSystem) StartUnit(unit string) error {
	return runCmd("systemctl", "start", unit+".service")
}

func (s *realSystem) UnitActive(unit string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return unitActiveProbeCtx(ctx, unit)
}

func (s *realSystem) DaemonReload() error {
	return runCmd("systemctl", "daemon-reload")
}

func (s *realSystem) WriteUnitDropin(unit, name, content string) error {
	dir := filepath.Join(s.systemdUnitDir, unit+".service.d")
	if err := fsatomic.MkdirAllDurable(dir, 0755); err != nil {
		return fmt.Errorf("create drop-in dir: %w", err)
	}
	return fsatomic.WriteFileDurable(filepath.Join(dir, name), []byte(content), 0644)
}

func (s *realSystem) UnitExecStart(unit string) (string, error) {
	out, err := captureCmdTimeout(5*time.Second, "systemctl", "show",
		"--property=ExecStart", "--value", unit+".service")
	if err != nil {
		return "", fmt.Errorf("show loaded ExecStart for %s: %w", unit, err)
	}
	return strings.TrimSpace(out), nil
}

func (s *realSystem) RunningUnitExe(unit string) (string, error) {
	out, err := captureCmdTimeout(5*time.Second, "systemctl", "show",
		"--property=MainPID", "--value", unit+".service")
	if err != nil {
		return "", fmt.Errorf("show MainPID for %s: %w", unit, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return "", fmt.Errorf("parse MainPID for %s from %q: %w", unit, out, err)
	}
	if pid < 0 {
		return "", fmt.Errorf("parse MainPID for %s from %q: negative pid", unit, out)
	}
	if pid == 0 {
		return "", nil
	}
	exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		return "", fmt.Errorf("resolve executable for %s MainPID %d: %w", unit, pid, err)
	}
	return exe, nil
}

func (s *realSystem) FreeBytes(path string) (uint64, error) {
	var st unix.Statfs_t
	// Stat the nearest existing ancestor so a not-yet-created versions dir
	// still yields the backing filesystem's free space.
	p := path
	for {
		if _, err := os.Stat(p); err == nil {
			break
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	if err := unix.Statfs(p, &st); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", p, err)
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// runVerifyGate runs a `<xpfd> verify-dataplane` command and classifies its
// exit status for both the binary-cut and kernel-promote channels (#17333):
//   - exit 0          -> (true, nil)   PASS
//   - exit 3          -> (false, nil)  REJECT (kernel verifier rejected shim; #9558)
//   - any other exit  -> (false, err)  operational / headroom / unmeasured / exec error
//
// Preserving the exit-3 REJECT vs other-exit error distinction (#9558) keeps
// deterministic verifier rejections separate from execution or headroom-floor
// failures across both upgrade channels.
func runVerifyGate(cmd *exec.Cmd) (bool, error) {
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		// exit 3 = REJECT (verifier rejected the shim). main.go contract (#9558).
		if ee.ExitCode() == 3 {
			return false, nil
		}
	}
	return false, fmt.Errorf("verify-dataplane exec failed: %w (output: %s)", err, strings.TrimSpace(out.String()))
}

func (s *realSystem) VerifyDataplane(bin string) (bool, error) {
	return runVerifyGate(exec.Command(bin, "verify-dataplane"))
}

func (s *realSystem) BinaryVersion(bin string) (string, error) {
	cmd := exec.Command(bin, "version")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s version: %w (output: %s)", bin, err, strings.TrimSpace(out.String()))
	}
	// Output shape: "xpfd <version> (commit <c>, built <t>)".
	//
	// The extracted token keys the on-disk runtime layout (versions/<ver>/,
	// the `current` symlink target, the per-version DB-snapshot dotfile, the
	// unit drop-in ExecStart). A corrupt binary, an arch/lib mismatch that
	// still execs but prints garbage, or a benign future change to the
	// `version` output format must NOT yield a path-escaping or whitespace-
	// laden "version" that strands the cut or escapes VersionsDir (#1967 C1).
	// So validate the extracted token as a safe single path segment and hard-
	// fail otherwise — NEVER fall back to returning the whole trimmed output.
	trimmed := strings.TrimSpace(out.String())
	fields := strings.Fields(out.String())
	if len(fields) >= 2 && fields[0] == "xpfd" {
		if verr := ValidateVersionSegment(fields[1]); verr != nil {
			return "", fmt.Errorf("%s version: token %q is not a safe path "+
				"segment: %w (full output: %q)", bin, fields[1], verr, trimmed)
		}
		return fields[1], nil
	}
	return "", fmt.Errorf("%s version: unrecognized output format "+
		"(want \"xpfd <version> ...\"): %q", bin, trimmed)
}

// probeCapabilities runs the target's side-effect-free `--capability-check`
// probe and parses its key=value lines. The target path is supplied by the
// validated version directory, never PATH.
func probeCapabilities(bin string) (reader int, verifyBoot bool, err error) {
	cmd := exec.Command(bin, "--capability-check")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return 0, false, fmt.Errorf("%s capability-check: %w (output: %s)",
			bin, err, strings.TrimSpace(out.String()))
	}
	sawReader := false
	for _, line := range strings.Split(out.String(), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "configdb-envelope-version":
			v, perr := strconv.Atoi(value)
			if perr != nil || v < 1 {
				return 0, false, fmt.Errorf("%s capability-check: invalid "+
					"configdb-envelope-version=%q", bin, value)
			}
			reader = v
			sawReader = true
		case "verify-dataplane-boot":
			switch value {
			case "1":
				verifyBoot = true
			case "0":
				verifyBoot = false
			default:
				return 0, false, fmt.Errorf("%s capability-check: invalid "+
					"verify-dataplane-boot=%q", bin, value)
			}
		}
	}
	if !sawReader {
		return 0, false, fmt.Errorf("%s capability-check: missing configdb-envelope-version "+
			"in output %q", bin, strings.TrimSpace(out.String()))
	}
	return reader, verifyBoot, nil
}

// EnvelopeReaderVersion invokes the target's side-effect-free
// `--capability-check` probe and parses its envelope reader major. The target
// path is supplied by the validated rollback version directory, never PATH.
func (s *realSystem) EnvelopeReaderVersion(bin string) (int, error) {
	reader, _, err := probeCapabilities(bin)
	return reader, err
}

// SupportsVerifyDataplaneBoot invokes the target's side-effect-free
// `--capability-check` probe (#19418) and reports whether it advertises
// `verify-dataplane-boot=1`. Missing key on valid output (pre-#19418 binary)
// returns (false, nil); exec failure or malformed output returns an error.
func (s *realSystem) SupportsVerifyDataplaneBoot(bin string) (bool, error) {
	_, verifyBoot, err := probeCapabilities(bin)
	return verifyBoot, err
}

// binaryReportsUnknownCommand runs `<bin> <verb>` with no operand (pure usage
// or cmdUnknown exit, zero side effects) and reports whether <bin> exited 1
// with line 1 of stderr literally `xpfd: unknown command "<verb>"` (#19403).
func binaryReportsUnknownCommand(bin, verb string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, verb)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return false, nil
	}
	if ctx.Err() != nil {
		return false, fmt.Errorf("probe %s %s: %w", bin, verb, ctx.Err())
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false, fmt.Errorf("probe %s %s: %w", bin, verb, err)
	}
	if ee.ExitCode() != 1 {
		return false, nil
	}
	firstLine, _, _ := strings.Cut(stderr.String(), "\n")
	want := fmt.Sprintf("xpfd: unknown command %q", verb)
	return firstLine == want, nil
}

// releaseUnsupportedBootBarriers probes targetBin for each boot-fence verb and
// invokes selfBin `<verb> remove` ONLY when targetBin positively reports
// `xpfd: unknown command "<verb>"` (#19403).
func releaseUnsupportedBootBarriers(selfBin, targetBin string) error {
	var errs []string
	for _, verb := range []string{"input-barrier", "transit-barrier"} {
		unknown, err := binaryReportsUnknownCommand(targetBin, verb)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if !unknown {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, selfBin, verb, "remove")
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		runErr := cmd.Run()
		cancel()
		if runErr != nil {
			errs = append(errs, fmt.Sprintf("%s %s remove: %v (%s)", selfBin, verb, runErr, strings.TrimSpace(out.String())))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ReleaseUnsupportedBootBarriers clears any standing boot-barrier table that
// targetBin predates and therefore cannot release on startup (#19403).
// Invokes "/proc/self/exe" directly (not os.Executable(), which strips
// " (deleted)" on Linux and could resolve to the just-flipped old path).
func (s *realSystem) ReleaseUnsupportedBootBarriers(targetBin string) error {
	return releaseUnsupportedBootBarriers("/proc/self/exe", targetBin)
}

// ProtocolVersions invokes the target binary's side-effect-free
// `protocol-versions` probe (#14991) and parses the result with the same
// fail-closed parser the image gate uses. A non-zero exit, unparseable
// output, or a missing required protocol field is an error: the caller
// must not gate a drain on a partial reading of the target binary.
func (s *realSystem) ProtocolVersions(bin string) (*ImageVersions, error) {
	cmd := exec.Command(bin, "protocol-versions")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s protocol-versions: %w (output: %s)",
			bin, err, strings.TrimSpace(out.String()))
	}
	iv, err := parseImageVersions(out.String())
	if err != nil {
		return nil, fmt.Errorf("%s protocol-versions: %w", bin, err)
	}
	for _, k := range requiredKeys {
		if !iv.has(k) {
			return nil, fmt.Errorf("%s protocol-versions: missing %q in output %q",
				bin, k, strings.TrimSpace(out.String()))
		}
	}
	return iv, nil
}

// unitActiveProbeCtx reports whether <unit>.service is active per `systemctl
// is-active`, BOUNDED by ctx (#5808): a wedged systemctl / hung DBus is KILLED
// when ctx is canceled (exec.CommandContext) instead of blocking the caller past
// its deadline. It is the SINGLE production is-active primitive — the
// is-active-only fallback below, the wired HelperHealthProbe precondition, AND
// cmd/xpfd's probe (via the exported UnitActive) all route through it, so there
// is exactly ONE timeout behavior (no more two divergent exec.Command impls).
//
// A package var so a test can force it. Forcing it is the hinge of the #5286
// RED-on-revert (process ACTIVE but helper NOT armed+forwarding is healthy under
// the OLD is-active-only path, fails closed under the new gate) AND the #5808
// deadline tests (a fake that blocks until ctx cancels).
//
// Return semantics (#5808): (active, nil) is definitive; (false, ctx.Err()) when
// the deadline/cancel killed the probe (errors.Is-able); (false, err) for a
// genuine command failure (systemctl missing / DBus error). `systemctl
// is-active` exits non-zero (3) for inactive/failed/activating and prints the
// state to stdout — a recognized state under an *exec.ExitError is a DEFINITIVE
// answer, NOT a command failure.
var unitActiveProbeCtx = func(ctx context.Context, unit string) (bool, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit+".service").Output()
	state := strings.TrimSpace(string(out))
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err() // deadline/cancel killed the probe
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) && state != "" {
			return state == "active", nil // definitive not-active, not a failure
		}
		return false, fmt.Errorf("systemctl is-active %s: %w (output: %q)", unit, err, state)
	}
	return state == "active", nil
}

// UnitActive is the exported, ctx-bounded is-active primitive so cmd/xpfd wires
// ONE shared impl (through the unitActiveProbeCtx seam) rather than duplicating
// exec.Command with its own, unbounded timeout behavior (#5808 unification).
func UnitActive(ctx context.Context, unit string) (bool, error) {
	return unitActiveProbeCtx(ctx, unit)
}

func (s *realSystem) HelperHealthy(expectVersion string, deadline time.Duration) error {
	if s.helperHealth != nil {
		return s.helperHealth(expectVersion, deadline)
	}
	// Fallback (NO probe wired — e.g. a non-xpfd caller or a test): poll
	// `systemctl is-active` until active or deadline.
	//
	// #5286: this is the WEAK is-active-only signal production no longer relies
	// on. A Type=simple xpfd reports active immediately, so this proxy admits a
	// daemon whose helper is down / stale / crash-looping and NOT forwarding.
	// The production upgrade path wires a real probe via
	// NewSystemWithHelperHealth (cmd/xpfd) that ADDITIONALLY requires the
	// dataplane to be armed+forwarding on the target version. This branch
	// remains only for callers that inject no probe.
	// #5808: bound the whole fallback poll by one context — the is-active probe
	// (killed if it wedges) and the poll wait — so this weak path also honors the
	// deadline authoritatively and never strands on a hung systemctl/DBus.
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	for {
		active, err := unitActiveProbeCtx(ctx, s.unit)
		if err == nil && active {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("unit %s did not become active within %s (last: %v): %w",
				s.unit, deadline, err, ctx.Err())
		}
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("unit %s did not become active within %s (last: %v): %w",
				s.unit, deadline, err, ctx.Err())
		case <-timer.C:
		}
	}
}

func (s *realSystem) Now() time.Time { return time.Now() }

// runCmdTimeout and captureCmdTimeout bound firmware/NVRAM helpers that can
// block in platform code. The context deadline must be comfortably inside the
// promotion unit's TimeoutStartSec so Promote can persist its revert attempt
// before systemd's uncounted OnFailure reboot path runs.
func runCmdTimeout(timeout time.Duration, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s %s: timed out after %s: %w (command error: %v, output: %s)",
				name, strings.Join(args, " "), timeout, ctx.Err(), err, strings.TrimSpace(out.String()))
		}
		return fmt.Errorf("%s %s: %w (output: %s)", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func captureCmdTimeout(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	// Keep parsed command output locale-independent just like captureCmd.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%s %s: timed out after %s: %w (command error: %v, output: %s)",
				name, strings.Join(args, " "), timeout, ctx.Err(), err, strings.TrimSpace(out.String()))
		}
		return "", fmt.Errorf("%s %s: %w (output: %s)", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w (output: %s)", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}
