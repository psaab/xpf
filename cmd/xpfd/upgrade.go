package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/upgrade"
)

var binaryUpgradeStatusPath = upgrade.DefaultBinaryUpgradeStatusPath

// Distinct exit codes returned by `xpfd upgrade --if-active` (#19531) and
// `xpfd check-cluster` (#19402):
//   - 4: unit definitively inactive before STOP -> postinst stages only
//     (no failure record, no fallback `systemctl start`).
//   - 5: Sys.UnitActive probe failed before STOP -> postinst records durable
//     cut-failed status while still skipping fallback `systemctl start`
//     (STOP was never attempted).
//   - 3 (check-cluster): node is a chassis-cluster member (via node-id or
//     committed active config DB) -> postinst stages only and hints --rolling.
const (
	exitCodeClustered              = 3
	exitCodeUnitInactiveBeforeStop = 4
	exitCodeUnitActiveProbeFailed  = 5
)

// upgradeRunExitCode classifies Runner.Run's return value into the CLI exit
// status (extracted so the mapping is unit-testable without os.Exit).
func upgradeRunExitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, upgrade.ErrUnitInactiveBeforeStop) {
		return exitCodeUnitInactiveBeforeStop
	}
	if errors.Is(err, upgrade.ErrUnitActiveProbeFailed) {
		return exitCodeUnitActiveProbeFailed
	}
	return 1
}

// runUpgradeSubcommand implements `xpfd upgrade [status|--rollback|--rolling]`
// — the in-place cut-over to the dpkg-staged version (#1917 increment B) or its
// binary+DB-atomic operator rollback. `status` reads the durable postinst
// publish/cut failure record. Upgrades run standalone from postinst or through
// the coordinated rolling driver on clustered nodes.
//
// Exit codes: 0 success, 1 error, 4 unit inactive before STOP (--if-active),
// 5 unit-active probe failed before STOP (--if-active).
func runUpgradeSubcommand(args []string) {
	if len(args) > 0 && args[0] == "status" {
		if err := runBinaryUpgradeStatusSubcommand(os.Stdout, args[1:], binaryUpgradeStatusPath); err != nil {
			fmt.Fprintf(os.Stderr, "upgrade status: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// #16796: capture SIGINT/SIGHUP/SIGTERM for the WHOLE verb (binary
	// cut, rollback, rolling, and the kernel sub-verb below) so an
	// operator Ctrl-C or a dropped SSH session cannot kill the runner
	// after StopUnit and strand the daemon. Before STOP the Runner
	// honours the signal as a clean abort; at/after STOP it defers it
	// until START/rollback completes. `status` above is read-only and
	// deliberately stays outside the capture.
	guard, stopGuard := upgrade.InstallSignalGuard(func(format string, a ...any) {
		fmt.Printf(format+"\n", a...)
	})
	defer stopGuard()

	// #1930: `xpfd upgrade kernel ...` is the LANE-1 verify-gated in-place
	// kernel channel (a distinct sub-verb from the #1917 binary cut-over).
	if upgradeArgsSelectKernel(args) {
		runUpgradeKernelSubcommand(args[1:])
		return
	}

	flags, err := parseUpgradeArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "upgrade: %v\n", err)
		os.Exit(1)
	}
	rolling := &flags.rolling

	cfg := newUpgradeConfig(flags)
	r, err := upgrade.NewRunner(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "upgrade: %v\n", err)
		os.Exit(1)
	}
	if flags.rollback {
		if flags.rolling {
			if err := upgrade.RunRollingRollback(r, cfg, flags.target); err != nil {
				fmt.Fprintf(os.Stderr, "upgrade --rollback --rolling: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("rolling rollback complete")
			clearBinaryUpgradeStatus(r, upgrade.CommittedCut{})
			return
		}
		if err := r.RollbackTo(flags.target, upgrade.RollbackOptions{SignalGuard: guard}); err != nil {
			fmt.Fprintf(os.Stderr, "upgrade --rollback: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("rollback complete")
		clearBinaryUpgradeStatus(r, upgrade.CommittedCut{})
		return
	}

	if *rolling {
		if err := upgrade.RunRolling(r, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "upgrade --rolling: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("rolling upgrade complete")
		clearBinaryUpgradeStatus(r, r.LastCommittedCut())
		return
	}

	// #5284/#5573/#19402 belt-and-suspenders: fail FAST on a clustered or
	// indeterminate node before invoking Runner.Run. A bare `xpfd upgrade` on
	// a member (/etc/xpf/node-id present OR committed active config DB
	// configures chassis cluster) selects the UNCOORDINATED standalone
	// STOP->FLIP->START flow solely because `--rolling` was omitted (#4869
	// rejects only leftover positional args). The authoritative invariant is
	// enforced in Runner.Run (the final privileged boundary, which also catches
	// postinst / recovery-doc callers), but rejecting here gives the operator
	// the earliest, clearest message.
	if err := checkStandaloneUpgradeAllowed(r); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	if err := r.Run(upgrade.Options{
		SignalGuard:       guard,
		RequireUnitActive: flags.ifActive,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "upgrade: %v\n", err)
		os.Exit(upgradeRunExitCode(err))
	}
	fmt.Println("upgrade complete")
	clearBinaryUpgradeStatus(r, r.LastCommittedCut())
}

func clearBinaryUpgradeStatus(r *upgrade.Runner, committed upgrade.CommittedCut) {
	cleared, err := r.ClearBinaryUpgradeStatusIfCurrent(binaryUpgradeStatusPath, committed)
	if err != nil {
		fmt.Fprintf(os.Stderr, "upgrade: WARNING could not verify resolved postinst status: %v\n", err)
		return
	}
	if !cleared {
		status := upgrade.ReadBinaryUpgradeStatus(binaryUpgradeStatusPath)
		if status.ReadErr != nil {
			fmt.Fprintf(os.Stderr, "upgrade: WARNING unresolved postinst status is unreadable: %v\n", status.ReadErr)
		} else if status.Recorded {
			fmt.Fprintf(os.Stderr, "upgrade: WARNING retaining unresolved postinst status for staged version %s; no safe supersession was proven\n",
				status.StagedVersion)
		}
	}
}

func runBinaryUpgradeStatusSubcommand(w io.Writer, args []string, path string) error {
	if len(args) != 0 {
		return fmt.Errorf("unexpected argument(s) %v; this verb takes no arguments", args)
	}
	upgrade.RenderBinaryUpgradeStatus(w, upgrade.ReadBinaryUpgradeStatus(path))
	return nil
}

// checkStandaloneUpgradeAllowed enforces the #5284/#5573/#19402 CLI fast-fail
// gate for bare `xpfd upgrade`, delegating to r.CheckClusterMembership() so
// the CLI shares the exact journal-aware membership contract (including
// post-STOP standalone crash-recovery snapshot fallback) enforced by
// Runner.Run. Extracted from runUpgradeSubcommand so the CLI refusal wording
// and fail-closed behavior are unit-testable without os.Exit.
func checkStandaloneUpgradeAllowed(r *upgrade.Runner) error {
	membership, err := r.CheckClusterMembership()
	if err != nil {
		return fmt.Errorf("upgrade: refusing an UNCOORDINATED standalone cut: cannot "+
			"determine cluster membership (%w). Assuming standalone when cluster "+
			"membership cannot be proven could blackhole a real HA node. Resolve "+
			"the marker/config-DB failure, or run `xpfd upgrade --rolling` for a "+
			"coordinated per-node drain, then retry", err)
	}
	if membership.Clustered {
		return fmt.Errorf("upgrade: refusing an UNCOORDINATED standalone cut on a "+
			"cluster member (%s); the standalone STOP->FLIP->START flow does NOT "+
			"drain to the peer and would blackhole traffic if the peer is not "+
			"ready. Run `xpfd upgrade --rolling` for a coordinated per-node drain + "+
			"cut so the cluster keeps forwarding", membership.Reason)
	}
	return nil
}

// runCheckClusterSubcommand implements `xpfd check-cluster` (#19402) — a pure,
// read-only, lock-free probe consumed by debian/xpf.postinst so apt upgrade
// classifies file-less chassis-cluster members (and unreadable/corrupt config
// DBs) identically to Runner.Run and daemon startup.
//
// Exit codes:
//   - 0 (stdout: "standalone"): genuinely standalone (no node-id, no clustered
//     committed active config DB)
//   - 3 (stdout: "clustered: <reason>"): cluster member (node-id present OR
//     committed active config DB compiles with Chassis.Cluster != nil)
//   - 1 (stderr: error): indeterminate membership — caller MUST fail closed
//   - 2 (stderr: usage/flag error): invalid flags or unexpected positional args
func runCheckClusterSubcommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-cluster", flag.ContinueOnError)
	fs.SetOutput(stderr)
	nodeIDFile := fs.String("node-id-file", upgrade.DefaultNodeIDFile, "cluster node-id marker path")
	configDBDir := fs.String("configdb-dir", upgrade.DefaultConfigDBDir, "config DB directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "check-cluster: unexpected argument(s) %v; usage: xpfd check-cluster [--node-id-file path] [--configdb-dir dir]\n", fs.Args())
		return 2
	}
	membership, err := upgrade.CheckClusterMembership(*nodeIDFile, *configDBDir)
	if err != nil {
		fmt.Fprintf(stderr, "check-cluster: %v\n", err)
		return 1
	}
	if membership.Clustered {
		fmt.Fprintf(stdout, "clustered: %s\n", membership.Reason)
		return exitCodeClustered
	}
	fmt.Fprintln(stdout, "standalone")
	return 0
}

// upgradeArgsSelectKernel reports whether `xpfd upgrade <args...>` routes to the
// #1930 `upgrade kernel` sub-verb (verify-gated in-place kernel channel) rather
// than the #1917 binary cut-over. The kernel route is selected iff the first
// operand is exactly "kernel". Extracted so the second-level dispatch decision
// is unit-testable without the os.Exit / real-runner side effects of
// runUpgradeSubcommand.
func upgradeArgsSelectKernel(args []string) bool {
	return len(args) > 0 && args[0] == "kernel"
}

// newUpgradeConfig assembles the upgrade Runner Config, WIRING the post-cut
// helper-readiness probe into Sys via buildUpgradeSystem (#5286). Extracted from
// runUpgradeSubcommand (which calls os.Exit and cannot be unit-tested) so a test
// can assert the constructed Sys actually consults the helper probe rather than
// the pre-fix is-active-only NewSystem.
func newUpgradeConfig(flags upgradeFlags) upgrade.Config {
	return upgrade.Config{
		StagedDir:           flags.stagedDir,
		VersionsDir:         flags.versionsDir,
		StagedGenDir:        flags.stagedGenDir,
		SbinDir:             flags.sbinDir,
		ConfigDBDir:         flags.configDBDir,
		JournalPath:         flags.journalPath,
		Unit:                flags.unit,
		RejoinDeadline:      flags.rejoinDeadline,
		StartHealthDeadline: flags.healthDeadline,
		Sys:                 buildUpgradeSystem(flags),
		Logf:                func(format string, a ...any) { fmt.Printf(format+"\n", a...) },
	}
}

// buildUpgradeSystem constructs the production upgrade System, WIRING the
// post-cut helper-readiness probe (#5286). Before this fix the site built
// upgrade.NewSystem(flags.unit) — no probe — so realSystem.HelperHealthy
// degraded to a bare `systemctl is-active` poll and IGNORED expectVersion. A
// tree-wide grep found ZERO callers of NewSystemWithHelperHealth, so service
// PROCESS ACTIVITY was the only witness on the failure-critical cutover path: a
// Type=simple xpfd reports active immediately, so the cut could COMMIT (and
// clear the rollback journal / return the node to HA election) while the
// userspace helper was down / stale / crash-looping and NOT forwarding.
//
// The wired probe (upgrade.HelperHealthProbe) fails CLOSED unless, within the
// health deadline, the unit is active AND the helper reports armed+forwarding
// on the control socket AND that armed helper is executing the freshly-cut
// TARGET version's binary. Not-healthy flows into cutover.go's existing
// rollback path (standalone auto-rollback; HA surfaces the failure).
func buildUpgradeSystem(flags upgradeFlags) upgrade.System {
	unit := flags.unit
	if unit == "" {
		unit = upgrade.DefaultUnit
	}
	deps := upgrade.HelperHealthDeps{
		UnitActive:    func(ctx context.Context) (bool, error) { return upgradeUnitActive(ctx, unit) },
		Status:        upgradeHelperStatus,
		HelperExe:     upgradeHelperExe,
		ControlSocket: upgradeControlSock(flags.configDBDir),
		VersionsDir:   flags.versionsDir,
	}
	return upgrade.NewSystemWithHelperHealth(unit, upgrade.HelperHealthProbe(deps))
}

// Seams for the #5286 helper-readiness probe. Package vars so a test can point
// the control-socket status query, the exe resolution, the is-active check, and
// the socket-path resolution at fakes — and prove the production System
// actually CONSULTS the helper probe (NewSystemWithHelperHealth), not the
// pre-fix is-active-only NewSystem.
var (
	upgradeHelperStatus upgrade.HelperStatusFunc = defaultUpgradeHelperStatus
	upgradeHelperExe    upgrade.HelperExeFunc    = defaultUpgradeHelperExe
	upgradeUnitActive                            = defaultUpgradeUnitActive
	upgradeControlSock                           = defaultUpgradeControlSocket
)

// defaultUpgradeHelperStatus adapts the existing control-socket status query
// (userspace.ProbeStatus — the same one-shot "status" request the runtime and
// the #1993 boot probe use) to the primitive tuple pkg/upgrade consumes. It
// invents no new IPC.
func defaultUpgradeHelperStatus(controlSocket string, timeout time.Duration) (enabled, armed bool, pid int, err error) {
	st, perr := dpuserspace.ProbeStatus(controlSocket, timeout)
	if perr != nil {
		return false, false, 0, perr
	}
	if st == nil {
		// Helper answered !ok / no live status: not ready.
		return false, false, 0, nil
	}
	return st.Enabled, st.ForwardingArmed, st.PID, nil
}

// defaultUpgradeHelperExe resolves the executable a running PID is executing via
// /proc/<pid>/exe. The upgrade subprocess runs as root, so the readlink is
// permitted. Readlink returns the RESOLVED real path even when the helper was
// launched through the /usr/local/sbin symlink, so it lands under
// versions/<target>/ regardless of launch form.
func defaultUpgradeHelperExe(pid int) (string, error) {
	return os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
}

// defaultUpgradeUnitActive reports whether <unit>.service is active. #5808: it
// now delegates to the ONE shared, ctx-bounded primitive (upgrade.UnitActive →
// exec.CommandContext) instead of duplicating an unbounded exec.Command, so
// cmd/xpfd and pkg/upgrade have identical timeout behavior and a wedged
// systemctl/DBus is killed at the readiness deadline.
func defaultUpgradeUnitActive(ctx context.Context, unit string) (bool, error) {
	return upgrade.UnitActive(ctx, unit)
}

// defaultUpgradeControlSocket resolves the helper control-socket path from the
// ACTIVE config so an operator `system dataplane control-socket <path>`
// override is honored (a cutover gate that probed the wrong socket would
// false-negative and roll back a healthy upgrade). Best-effort and strictly
// read-only (via ReadActiveReadOnly, never creating/chmodding/sweeping
// .configdb before the cluster gate runs, #19402): on any failure it falls
// back to the default path — which is what a default-config deployment's
// helper listens on (mirrors the #1993 boot probe's DefaultControlSocketPath(nil)
// precedent). It never MUTATES config state.
func defaultUpgradeControlSocket(configDBDir string) string {
	if tree, rerr := configstore.ReadActiveReadOnly(configDBDir); rerr == nil && tree != nil {
		configstore.RewriteRetiredDataplaneTypeReadOnly(tree)
		if cfg, cerr := config.CompileConfigLenient(tree); cerr == nil && cfg != nil {
			return dpuserspace.DefaultControlSocketPath(cfg)
		}
	}
	return dpuserspace.DefaultControlSocketPath(nil)
}

// upgradeFlags holds the parsed `xpfd upgrade` flags. Kept in a struct so the
// flag parsing + positional-arg validation is unit-testable without the
// os.Exit / real-System side effects of the dispatch.
type upgradeFlags struct {
	rolling                                                                       bool
	rollback                                                                      bool
	ifActive                                                                      bool
	target                                                                        string
	stagedDir, versionsDir, stagedGenDir, sbinDir, configDBDir, journalPath, unit string
	healthDeadline                                                                time.Duration
	rejoinDeadline                                                                time.Duration
}

// parseUpgradeArgs parses the `xpfd upgrade [--rolling] [flags]` argument set.
//
// #4869: it REJECTS any leftover positional argument. `flag.FlagSet.Parse`
// stops at the first non-flag token and leaves it in `fs.Args()`, so before
// this guard `xpfd upgrade rolling` (missing the two dashes) silently left
// `--rolling` false and ran the STANDALONE STOP->FLIP->START cut — an
// uncoordinated cut on a clustered node with no drain/takeover. A mistyped or
// misplaced argument must be a hard usage error, not a wrong/default run.
func parseUpgradeArgs(args []string) (upgradeFlags, error) {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	rolling := fs.Bool("rolling", false,
		"HA rolling upgrade/rollback: drive a controlled per-node drain + cut so the "+
			"cluster keeps forwarding (one node down at a time)")
	rollback := fs.Bool("rollback", false,
		"rollback the current runtime to a retained compatible version; combine with --rolling on HA")
	ifActive := fs.Bool("if-active", false,
		"standalone only: refuse pre-STOP (exit 4 inactive, exit 5 probe error) if the systemd unit "+
			"is not active (used by debian/xpf.postinst to avoid starting an administratively stopped/disabled daemon)")
	target := fs.String("target", "",
		"rollback target version (default: committed predecessor of current; bare rollback refuses when it is not restorable)")
	stagedDir := fs.String("staged-dir", upgrade.DefaultStagedDir, "dpkg-staged binary set dir")
	versionsDir := fs.String("versions-dir", upgrade.DefaultVersionsDir, "runtime versioned dir")
	stagedGenDir := fs.String("staged-gen-dir", upgrade.DefaultStagedGenDir,
		"staged-generation root the cut copies from (#1981 Option B)")
	sbinDir := fs.String("sbin-dir", upgrade.DefaultSbinDir, "operator-tool symlink dir")
	configDBDir := fs.String("configdb-dir", upgrade.DefaultConfigDBDir, "config DB dir (for rollback snapshot)")
	journalPath := fs.String("journal", upgrade.DefaultJournalPath, "crash-safe state journal path")
	unit := fs.String("unit", upgrade.DefaultUnit, "systemd unit name")
	healthDeadline := fs.Duration("health-deadline", upgrade.DefaultStartHealthDeadline,
		"post-start helper-health deadline before auto-rollback (standalone); 0 or omitted means "+
			"the default; minimum "+upgrade.MinStartHealthDeadline.String())
	rejoinDeadline := fs.Duration("rejoin-deadline", upgrade.DefaultRejoinDeadline,
		"HA rolling only: bound on EACH post-cut wait (session-sync re-establish, then the held-secondary "+
			"rejoin including the inbound bulk prime), so the worst case is twice this; 0 or omitted means "+
			"the default; minimum "+upgrade.MinRejoinDeadline.String()+". On timeout the node is left held "+
			"secondary: inspect it, then run `xpfd upgrade kernel rejoin` once it is primed (or "+
			"`request chassis cluster failover reset redundancy-group <N>` per RG)")
	if err := fs.Parse(args); err != nil {
		return upgradeFlags{}, err
	}
	if fs.NArg() != 0 {
		return upgradeFlags{}, fmt.Errorf("unexpected argument(s) %v; "+
			"usage: xpfd upgrade [--rollback] [--rolling] [flags] "+
			"(HA rolling forms need the leading dashes: --rolling)", fs.Args())
	}
	if *target != "" && !*rollback {
		return upgradeFlags{}, fmt.Errorf("--target is only valid with --rollback")
	}
	if *ifActive && (*rolling || *rollback) {
		return upgradeFlags{}, fmt.Errorf("--if-active is only valid for standalone forward cut-over (not --rolling or --rollback)")
	}
	rejoinSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "rejoin-deadline" {
			rejoinSet = true
		}
	})
	resolvedHealth, err := resolveHealthDeadline(*healthDeadline)
	if err != nil {
		return upgradeFlags{}, err
	}
	resolvedRejoin, err := resolveRejoinDeadline(*rejoinDeadline, rejoinSet, *rolling)
	if err != nil {
		return upgradeFlags{}, err
	}
	return upgradeFlags{
		rolling:        *rolling,
		rollback:       *rollback,
		ifActive:       *ifActive,
		target:         *target,
		stagedDir:      *stagedDir,
		versionsDir:    *versionsDir,
		stagedGenDir:   *stagedGenDir,
		sbinDir:        *sbinDir,
		configDBDir:    *configDBDir,
		journalPath:    *journalPath,
		unit:           *unit,
		healthDeadline: resolvedHealth,
		rejoinDeadline: resolvedRejoin,
	}, nil
}

// resolveHealthDeadline validates --health-deadline at parse time (#20563).
// The same deadline bounds both the post-cut helper-health probe and any
// auto-rollback / operator-rollback recovery probe, so an invalid bound must
// be refused before lock acquisition, journal creation, or STOP.
//
//   - 0: the default, as when the flag is omitted.
//   - Negative, or 0 < d < upgrade.MinStartHealthDeadline: refused. Such a
//     bound expires before the helper can start and arm, auto-rolling back a
//     healthy cut and failing rollback health to strand a ROLLINGBACK journal.
func resolveHealthDeadline(d time.Duration) (time.Duration, error) {
	switch {
	case d == 0:
		return upgrade.DefaultStartHealthDeadline, nil
	case d < 0:
		return 0, fmt.Errorf("--health-deadline %s is negative: the deadline bounds both post-cut "+
			"helper health and rollback recovery, so a negative value would fail a healthy cut and "+
			"strand a ROLLINGBACK journal; use 0 or omit it for the default %s",
			d, upgrade.DefaultStartHealthDeadline)
	case d < upgrade.MinStartHealthDeadline:
		return 0, fmt.Errorf("--health-deadline %s is below the %s minimum: the deadline bounds both "+
			"post-cut helper health and rollback recovery, so a bound this short would auto-roll back "+
			"a healthy cut and strand a ROLLINGBACK journal; use 0 or omit it for the default %s",
			d, upgrade.MinStartHealthDeadline, upgrade.DefaultStartHealthDeadline)
	}
	return d, nil
}

// resolveRejoinDeadline validates --rejoin-deadline at parse time (#18415).
// Parse time is before NewRunner and long before ForceSecondary, which is the
// point: the deadline is only consulted AFTER the irreversible cut, so a bad
// value must never get that far.
//
//   - Given without --rolling: refused. A standalone cut or rollback has no
//     HA rejoin phase, so the operator expected a bound that would not apply
//     (the same rule as --target without --rollback).
//   - 0: the default, as when the flag is omitted.
//   - Negative, or 0 < d < upgrade.MinRejoinDeadline: refused. Such a bound
//     cannot cover the daemon restart plus the peer's first bulk-prime retry,
//     so it would fail the roll after the cut and leave the node held
//     secondary.
func resolveRejoinDeadline(d time.Duration, set, rolling bool) (time.Duration, error) {
	if set && !rolling {
		return 0, fmt.Errorf("--rejoin-deadline is only valid with --rolling " +
			"(a standalone cut or rollback has no HA rejoin phase)")
	}
	switch {
	case d == 0:
		return upgrade.DefaultRejoinDeadline, nil
	case d < 0:
		return 0, fmt.Errorf("--rejoin-deadline %s is negative; use 0 or omit it for the default %s",
			d, upgrade.DefaultRejoinDeadline)
	case d < upgrade.MinRejoinDeadline:
		return 0, fmt.Errorf("--rejoin-deadline %s is below the %s minimum: the rejoin is waited "+
			"for only AFTER the irreversible cut, so a bound this short would fail the roll and "+
			"leave the node held secondary; use 0 or omit it for the default %s",
			d, upgrade.MinRejoinDeadline, upgrade.DefaultRejoinDeadline)
	}
	return d, nil
}
