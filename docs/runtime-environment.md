# XPF Runtime Environment Knobs

This document is the canonical inventory of every production runtime environment
variable read by `xpfd`, `xpf-userspace-dp`, and `xpfd upgrade`, plus the
build-time environment variables read by `cmd/shimverify`.

A source-scan census test ([census_17331_test.go](../pkg/envknob/census_17331_test.go))
walks every non-test Go source file under `pkg/` and `cmd/` and every non-test
Rust source file under `userspace-dp/src/`. Adding a new `XPF_*` knob without
documenting it here — or introducing any new `BPFRX_*` knob outside the
deprecated alias shim — fails `go test ./pkg/envknob/...`.

## Production Runtime Knobs

All new production runtime knobs MUST use the `XPF_` prefix. Positive integer
knobs MUST use `pkg/envknob.PositiveInt` (or `PositiveIntWithAlias` for
migrations) so malformed or out-of-range values log a one-time warning and fall
back safely to their documented defaults.

| Variable | Reader (`file:symbol`) | Read-time | Parse rule & bounds | Default | Owning process |
| --- | --- | --- | --- | --- | --- |
| `XPF_DHCP_TRUST_CLASSLESS_OVERRIDE` | `pkg/dhcp/classless_admit.go:TrustClasslessOverride` (shared by `pkg/dhcp/dhcpv4.go:dhcpDefaultGatewayAcceptable`, `pkg/frr/config_render.go:renderDHCPDefaults`, `pkg/daemon/daemon_flow.go:collectDHCPRoutes`, `pkg/daemon/daemon_flow.go:applyMgmtVRFRoutesTo`) | Live on each DHCP gateway check (#10728), FRR config render, non-mgmt connected route collection, and mgmt-VRF netlink reconciliation pass | Exact string match `== "1"`; any other value or unset disables the override | Unset (disabled — martian DHCP option-3/option-121 gateways (#10728) and broad/martian/connected/operator/dynamic-RIB/incomplete-inventory classless static routes are refused/suppressed; the #11362 cluster control/fabric connected fence never yields to this override) | `xpfd` (`xpfd.service`) |
| `XPF_KERNEL_BEACON_TARGET` | `pkg/upgrade/kernel_linux.go:NewKernelSystem` (validated by `pkg/upgrade/kernel_beacon_target_7157.go:beaconTargetEligible`) | Once at `NewKernelSystem()` construction | IPv4/IPv6 address string reachable over a dataplane interface; local, loopback, and management-only targets are rejected fail-closed | Empty (auto-discovers IPv4 default gateway; fails closed if no eligible dataplane target exists) | `xpfd upgrade kernel promote` (`xpf-kernel-promote.service` or operator shell) |
| `XPF_KERNEL_WATCHDOG_TIMEOUT_SECS` | `pkg/upgrade/kernel_linux.go:watchdogTimeoutSecs` (called by `(*realKernelSystem).ArmWatchdog`) | On each `ArmWatchdog()` call immediately before candidate-kernel reboot | Strict whole-string base-10 integer via `envknob.PositiveInt`, bounded to `[1, 3600]` before narrowing to `int32`; malformed or out-of-range values emit a one-time warning and use the default | `600` (seconds) | `xpfd upgrade kernel arm` (operator shell or upgrade orchestrator invoking `xpfd`) |
| `XPF_NEIGHBOR_PROBE_MAX_TARGETS` | `pkg/daemon/daemon_neighbor_listener.go:readNeighborProbeMaxTargets` (called once by `pkg/daemon/daemon.go:New` and stored on `Daemon.neighborProbeMaxTargets`) | Once at `daemon.New()` startup (frozen for daemon lifetime) | Strict whole-string base-10 integer via `envknob.PositiveIntWithAlias`, bounded to `[1, 65536]`; malformed or out-of-range values emit a one-time warning and use the default. Takes precedence over deprecated alias `BPFRX_NEIGHBOR_PROBE_MAX_TARGETS` | `256` targets per 15 s force-probe tick | `xpfd` (`xpfd.service`) |
| `BPFRX_NEIGHBOR_PROBE_MAX_TARGETS` *(deprecated alias)* | `pkg/daemon/daemon_neighbor_listener.go:readNeighborProbeMaxTargets` via `envknob.PositiveIntWithAlias` | Once at `daemon.New()` startup when `XPF_NEIGHBOR_PROBE_MAX_TARGETS` is unset/empty | Same as `XPF_NEIGHBOR_PROBE_MAX_TARGETS` (`[1, 65536]`); logs a one-time deprecation warning prompting migration to `XPF_NEIGHBOR_PROBE_MAX_TARGETS` | Unset (falls back to `256`) | `xpfd` (`xpfd.service`) |
| `XPF_ATTEST_10484_ARM` | `pkg/daemon/daemon.go:New` (cached into `d11ArmEnabled` via `d.d11Armer.SetEnvironmentGate`); fallback in `pkg/nfqueue/pipeline_attest_10484.go:(*D11AttestationArmer).Arm` when no gate is installed | Once at `daemon.New()` startup for `xpfd` (frozen for daemon lifetime); per-`Arm` call only if an armer is constructed without an environment gate | Exact string match `== "1"`; fail-closed for any other value or unset | Unset (disabled — D11 attestation arming is refused) | `xpfd` (`xpfd.service`) |
| `XPF_DEBUG_NEIGHBOR_KEYS` | `userspace-dp/src/server/helpers/status.rs:project_status` (`std::env::var_os`) | Live on each helper status projection (`project_status`) | Presence check (`is_some()`); any set value (including empty string) enables per-key `dynamic_neighbor_keys` emission; unset disables it | Unset (disabled — avoids high-cardinality Prometheus series and all-shard traversal) | `xpf-userspace-dp` (child process spawned by `xpfd`, inherits `xpfd.service` environment) |

### Scope Notes for Process Boundaries

- **`xpfd.service` vs operator shell (`XPF_KERNEL_*`)**:
  `XPF_KERNEL_WATCHDOG_TIMEOUT_SECS` is read during `xpfd upgrade kernel arm`
  (whichever shell or automation process runs `arm`), whereas
  `XPF_KERNEL_BEACON_TARGET` is read during `xpfd upgrade kernel promote`
  (which runs at candidate boot under `xpf-kernel-promote.service`). Setting a
  variable only in an interactive shell does NOT propagate to
  `xpf-kernel-promote.service` after reboot — configure `XPF_KERNEL_BEACON_TARGET`
  in a systemd drop-in for `xpf-kernel-promote.service`.
- **`xpf-userspace-dp` inheritance**: `xpf-userspace-dp` is spawned by `xpfd`
  and inherits its environment, so `XPF_DEBUG_NEIGHBOR_KEYS` is configured on
  `xpfd.service` (temporary debug capture only; remove after capture).
- **Non-`XPF_` OS environment variables**: `cmd/cli/main.go`, `pkg/cli/cli.go`,
  and `pkg/factoryreset/wipe.go` read standard `HOME` for interactive CLI
  history paths; `pkg/upgrade/system_linux.go` injects `LC_ALL=C` and `LANG=C`
  into subprocesses whose output is parsed. Operator identity never comes from
  `USER` or `LOGNAME` (enforced by `pkg/osident/user_env_canary_test.go`).

## Systemd Drop-In Examples

### `xpfd.service` (daemon + userspace-dp helper knobs)

Create `/etc/systemd/system/xpfd.service.d/20-runtime-env.conf`:

```ini
[Service]
# Raise per-tick neighbor force-probe cap on sites with large neighbor tables
Environment="XPF_NEIGHBOR_PROBE_MAX_TARGETS=1024"

# Uncomment ONLY as an explicit escape hatch for trusted lab/provider DHCP
# classless routes colliding with connected/RIB prefixes or martian DHCP
# option-3/option-121 gateways (#10728); never overrides the #11362 cluster
# control/fabric fence:
# Environment="XPF_DHCP_TRUST_CLASSLESS_OVERRIDE=1"

# Uncomment ONLY during short-lived #1782 cold-start neighbor captures:
# Environment="XPF_DEBUG_NEIGHBOR_KEYS=1"
```

Reload and restart the daemon so read-once knobs take effect:

```sh
sudo systemctl daemon-reload
sudo systemctl restart xpfd.service
```

### `xpf-kernel-promote.service` (candidate-kernel post-reboot beacon)

Create `/etc/systemd/system/xpf-kernel-promote.service.d/20-beacon.conf`:

```ini
[Service]
# Pin Gate-4 ForwardBeacon to a dataplane-only peer address (not management/local)
Environment="XPF_KERNEL_BEACON_TARGET=198.51.100.1"
```

Reload systemd before arming the candidate kernel:

```sh
sudo systemctl daemon-reload
sudo XPF_KERNEL_WATCHDOG_TIMEOUT_SECS=900 xpfd upgrade kernel arm <version>
```

## Build-Time Tooling Knobs (`cmd/shimverify`)

The variables below are consumed ONLY by the build-time verifier gate
`cmd/shimverify` (invoked by `pkg/dataplane/build-userspace-xdp.sh` during
`make generate`). Neither `xpfd`, `xpfd verify-dataplane`, nor
`xpf-userspace-dp` reads them at runtime.

| Variable | Reader (`file:symbol`) | Read-time | Parse rule & bounds | Default | Owning process |
| --- | --- | --- | --- | --- | --- |
| `XPF_SHIM_ALLOW_LOW_HEADROOM` | `cmd/shimverify/main.go:runKernel` | Once per `shimverify` invocation | Exact string match `== "1"`; overrides exit-4/exit-5 headroom refusals to exit 6 (`OVERRIDDEN`) | Unset (enforces 15.0% verifier headroom floor fail-closed) | `cmd/shimverify` (build host) |
| `XPF_SHIM_BUILD_DIGEST` | `cmd/shimverify/main.go:runKernel` / `writeGateVerdict` | Once when `--gate-verdict` is passed | Non-empty 64-hex SHA-256 build digest required for verdict provenance | Empty (fails closed if `--gate-verdict` is requested) | `cmd/shimverify` (build host) |
| `XPF_SHIM_TOOLCHAIN` | `cmd/shimverify/main.go:buildProvenance` | Once when `--gate-verdict` is passed | Non-empty Rust toolchain identifier | Empty (fails closed if `--gate-verdict` is requested) | `cmd/shimverify` (build host) |
| `XPF_SHIM_BPF_LINKER` | `cmd/shimverify/main.go:buildProvenance` | Once when `--gate-verdict` is passed | Non-empty `bpf-linker` version string | Empty (fails closed if `--gate-verdict` is requested) | `cmd/shimverify` (build host) |
| `XPF_SHIM_CODEGEN_ENV_DIGEST` | `cmd/shimverify/main.go:buildProvenance` | Once when `--gate-verdict` is passed | Non-empty 64-hex SHA-256 codegen environment digest | Empty (fails closed if `--gate-verdict` is requested) | `cmd/shimverify` (build host) |
| `XPF_SHIM_PINNED` | `cmd/shimverify/main.go:buildProvenance` | Once when `--gate-verdict` is passed | Exact `"1"` or `"0"` boolean string | Empty (fails closed if `--gate-verdict` is requested) | `cmd/shimverify` (build host) |
