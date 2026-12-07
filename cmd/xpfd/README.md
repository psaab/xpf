# cmd/xpfd

The xpfd daemon — the firewall control plane. Starts the configured
dataplane, applies compiled config to every subsystem, handles signals,
and exposes gRPC + HTTP REST + an interactive CLI.

## Entry

`main.go` classifies the command, parses daemon arguments with the private
`parseDaemonArgs` flag set, and constructs `pkg/daemon.Daemon` through
`runDaemon` only after parsing and semantic validation succeed. The daemon
instance assembles every subsystem manager from `pkg/*` and runs them under an
errgroup. A typed daemon result keeps help, flag syntax, positional remainder,
semantic, construction, and runtime failures distinct so `main` owns each
diagnostic and exit status exactly once.

Daemon construction is singleton-gated (#15085): `daemon.New` takes a
non-blocking exclusive flock on `/run/xpf/xpfd.lock` (the owner's pid is
recorded in the file) before the config store is created, and the daemon
holds it until `Run` returns. A second `xpfd` — bare, flagged, or under a
different `-config` — exits non-zero with `xpfd already running (pid N)`
before any marker, netlink, bpffs, or sysctl write; use the `cli` binary
for remote commands, or `systemctl restart xpfd` to restart the service
daemon. One-shot subcommands (`version`, `check-config`, barriers, …)
never take this lock.

`main()` first routes on `classifyCommand(os.Args)` — the pure,
side-effect-free SSOT for the top-level subcommand decision (which
subcommand runs for a given argv; `cmdDaemon` is the fall-through that passes
exactly `os.Args[1:]` to `parseDaemonArgs`). A subcommand is recognized only as
the first argument. Daemon mode accepts flags only: every positional remainder
is rejected before logging or daemon construction, and a bare `--` is accepted
only when no token follows it. `xpfd upgrade` then routes on
`upgradeArgsSelectKernel` (binary cut-over vs `upgrade kernel`). Both
routing decisions and every subcommand arg parser
(`parseUpgradeArgs`, `parseSeedRuntimeArgs`,
`parsePublishGenerationArgs`, `parseCleanupArgs`,
`validateKernelVerbArgs`) are unit-testable without `os.Exit` or the
real upgrade/cleanup side effects (`dispatch_test.go`,
`upgrade_args_4869_test.go`, `leftover_args_5322_test.go`).

## Flags

- `-config` — config file path. Default `/etc/xpf/xpf.conf`.
- `-no-dataplane` — config-only mode (parse + validate without starting
  the dataplane). Useful for offline checks.
- `-api-addr` — HTTP REST listener. Default `127.0.0.1:8080`.
- `-grpc-addr` — gRPC listener. Default `127.0.0.1:50051`.
- `-debug` — verbose logging.
- `-cold-path-sample-mask` — powers-of-two-minus-one sampling mask. Default
  `0xff`; an explicitly authored value is forwarded to the userspace dataplane.
- `-enable-cold-path-1-in-1-sampling` — explicit bounded-benchmark override for
  one-in-one cold-path sampling. Never use in production.

## Subcommands

- `xpfd version` — prints version and commit.
- `xpfd protocol-versions` — prints embedded HA, session-sync, and
  config-database protocol compatibility values.
- `xpfd cleanup` — closes kernel transit, removes pinned BPF state, and clears
  FRR-managed routes. Runs on uninstall. Refuses beside a live daemon
  (holds the daemon singleton; stop xpfd first — `systemctl stop xpfd`).
- `xpfd upgrade` — runs the verified binary or kernel upgrade workflow.
- `xpfd seed-runtime` — seeds the versioned runtime layout on first install.
- `xpfd publish-generation` — publishes a complete staged binary generation.
- `xpfd verify-dataplane [--boot]` — verifies the embedded userspace shim
  without touching production dataplane state. In default deploy/upgrade
  pre-flight mode, exits 0 on measured PASS (>= 15% verifier headroom), 3 on
  kernel verifier REJECT, 4 on kernel-accepted below-floor headroom, 5 on
  kernel-accepted unmeasured headroom, 1 on hard error, and 2 on bad flags or
  positional arguments. With `--boot` (used by `xpfd.service` `ExecStartPre`),
  exit 3 (REJECT) and exit 1 (hard error) still fail closed, while
  kernel-accepted below-floor / unmeasured shims log a loud `WARNING ALARM` on
  stderr and exit 0 so `xpfd` starts and opens the early boot fences (#19418).
  `xpfd --capability-check` advertises `verify-dataplane-boot=1` so
  `pkg/upgrade` and `debian/xpf.postinst` emit `--boot` only for binaries that
  support it, preserving rollback and stage-only upgrade compatibility with
  pre-#19418 binaries.

- `xpfd check-cluster [--node-id-file path] [--configdb-dir dir]` — read-only,
  lock-free cluster-membership probe for `debian/xpf.postinst` (#19402). Exits
  0 (`standalone` on stdout) when neither `node-id` nor the committed active
  config DB indicates chassis-cluster mode, 3 (`clustered: <reason>` on stdout)
  when clustered, 1 on indeterminate/unreadable state (fail closed), and 2 on
  invalid flags/arguments.
- `xpfd check-config <config-file>` — runs strict config validation and the
  device-map management-stranding preflight, then prints any non-fatal compile
  advisories as `warning:` lines while retaining a successful exit status.
- `xpfd export-config <output-file>` — writes the CURRENT active config DB as
  hierarchical day-0 text to a 0600 file for image-replace upgrades. Refuses
  stdout, a missing/empty active config DB, or an invalid output path.
- `xpfd transit-barrier close` — installs the inet and bridge forward-hook DROP
  barrier without loading configuration or taking the daemon lock. The early
  boot unit runs it before `systemd-networkd.service`. It deliberately stays
  config-free (#15147): xpfd releases the barrier at bring-up on hosts it
  does not own (see `removeUnownedBootTransitBarrier15147`).
- `xpfd transit-barrier remove` — removes both transit-barrier tables so package
  removal can release the boot/shutdown fence.
- `xpfd input-barrier close` — installs the config-free host-input DROP barrier
  before networkd. It admits loopback, mandatory L3, family-split DHCP-client
  replies, and established flows; all host services remain blocked until
  host-inbound handoff. Bootstrap swaps in a lifeline-admitting variant
  (whole lifeline NICs, including their link-locals — em0/fab0/fab1/fxp0
  member names by assumption plus the persisted record, matched per member
  via `iifname` plus `meta sdifname` so an enslaved lifeline is admitted
  without admitting the vrf-mgmt master or any co-enslaved non-lifeline
  member such as a zoned fxp1 (#15286); the internal
  `system management-interface` field can also contribute when populated, but
  its config-mode grammar is deferred, so operators cannot use it to narrow
  fxp0 out); a default-route fallback NIC is admitted whole only when no
  verified identity exists. The first commit converges to configured policy.
- `xpfd input-barrier ensure` — the boot unit's ExecStart AND ExecReload:
  installs pre-handoff when nothing is present (fail closed), and is a
  verified no-op success post-handoff, when host-inbound DROPS (input
  chain + a DROP verdict — admits-only shells don't count) with
  first-apply ownership recorded by this boot's daemon and xpfd active,
  or when an enforcing barrier already stands — never injecting global
  DROP into a live daemon (a stale table restored before xpfd starts,
  or an active-but-not-yet-applied xpfd, installs instead), never
  clobbering a lifeline guard, never failing an xpfd start behind its
  Requires edge.
- `xpfd input-barrier remove` — removes the host-input barrier only after the
  real firewall/fallback is installed or a no-enforcement teardown completes.
- A kernel without bridge nf_tables reports degraded success with a warning
  when the inet barrier is active; inet failures and real bridge errors fail.

The `version`, `protocol-versions`, `check-cluster`, and `verify-dataplane`
probes reject positional arguments (and `check-cluster` / `verify-dataplane`
reject unknown flags) rather than silently ignoring them. Kernel-upgrade flags
precede the arm target, for example
`xpfd upgrade kernel arm --strict-watchdog 6.18.1`; the promotion gate honors
its `--unit` value when checking the active service.

## TTY detection

`unix.IoctlGetTermios(fd, TCGETS)` — when stdin is a real TTY, the
daemon spawns the local CLI (`pkg/cli`) on the same terminal. Service
units run without a TTY and skip that path.

## Cluster mode

`/etc/xpf/node-id` selects node (`0` or `1`) for shared `${node}` configs;
even when `/etc/xpf/node-id` is absent, daemon startup activates chassis-cluster
mode whenever the committed active config DB compiles with `chassis cluster`
(including the `#15031` node0 fallback or explicit `chassis cluster node`
leaves). Upgrade, rollback, and `debian/xpf.postinst` gates (`xpfd
check-cluster`, `#19402`) enforce both signals and fail closed if membership
cannot be proven. Cluster nodes pick up the bondless-RETH naming convention
(`fxp0`, `em0`, `ge-{0,7}-0-X`) and run the chassis-cluster state
machine.

## Read order

Start at `pkg/daemon/daemon.go` (`New`) for the assembly. From
there, every imported `pkg/*` has its own README.
