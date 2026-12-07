# Testing & Performance Guide

> Retirement notice (#1373, complete): the eBPF dataplane retirement is
> done — the Rust AF_XDP userspace dataplane is the only runtime forwarding
> path, the legacy XDP/TC source was deleted in #1476, and `system
> dataplane-type ebpf` is hard-rejected at commit and runtime. The eBPF
> standalone/HA procedures and performance notes below are HISTORICAL: they
> describe a backend that is no longer selectable and are preserved only as
> context. For current validation, use the userspace path.

## Where tests run: test-runner VMs, never the workstation (#19035)

User directive, 2026-11-08: the dataplane and its tests must not run on the
development workstation. Every test command runs in a disposable test-runner
VM on a lab host. The runners are `tcp:xpf-testrunner`, `tcp:xpf-testrunner2`,
`tcp:xpf-testrunner3`, `udp:xpf-testrunner`, `udp:xpf-testrunner2`,
`udp:xpf-testrunner3` and `udp:xpf-testrunner4`. Runners live on the tcp and udp hosts only (the user's
directive). Loss is the throughput-reference cluster: a loss runner created
on 2026-11-16 was withdrawn and deleted the same day. The second runner on
each host was added 2026-11-09, when one free runner was saturated. The third
udp runner was added on 2026-11-10, while long tcp gate cells kept both tcp
runners paused. The fourth udp runner and the third tcp runner were added on
2026-11-16, while #19100's tcp gate held both tcp runners FROZEN for hours and
four lanes queued on three udp runners.

All runners share this shape: Debian 14 (forky, matching the deb-building workstation; Ubuntu 26.04 ships libelf 0.194, below the #9931 minimum 0.195), 8 vCPU at low CPU priority, 32 GiB RAM,
150 GiB disk, Go per `go.mod`, and Rust per `userspace-dp/rust-toolchain.toml`.
Each Go release is installed once into its own directory
(`/usr/local/go-<version>`, `/usr/lib/go-<version>`) and never replaced in
place. The build Go is published by flipping the `go`/`gofmt` links in
`/usr/local/bin` and `/usr/bin` (a new symlink renamed over the old one), so
an upgrade is safe with lanes running: a running lane keeps its tree, and a
crash leaves the old or the new link. Nothing deletes a toolchain: old
versions stay (see "Reclaiming old Go releases" below). They also carry the
deadcode gate's own Go release at `/usr/lib/go-<version>`
(`DEADCODE_GO_VERSION` in `scripts/resolve-deadcode-go.sh`), and export
`XPF_DEADCODE_REQUIRE=1` from `/etc/profile.d/xpf-testrunner.sh`, so a runner
without it FAILS the deadcode legs instead of skipping them (#19152; before
that, every runner's `make test-go` reported that gate NOT-EXAMINED). Create a
runner with the `incus` steps in `scripts/provision-testrunner.sh`, then
provision it from the workstation, which derives the toolchain versions from
the checkout:

```bash
scripts/provision-testrunner.sh --runner udp:xpf-testrunner
scripts/provision-testrunner.sh --runner udp:xpf-testrunner --toolchains-only  # update an existing runner
```

**Reclaiming old Go releases** is a manual step, not code (#19152: an
automatic GC deleted the published release when a checkout asked for another,
and "idle" was an observation, not a barrier). On a DRAINED runner, i.e. no
lane running and none about to start (tell the lanes first, and check that
no `/work/*` process, `runner` process or `/run/xpf-root-lane.lock` holder is
live):
1. read the published targets: `readlink -f /usr/local/bin/go /usr/bin/go
   /usr/local/go`, and the deadcode release in
   `scripts/resolve-deadcode-go.sh`;
2. remove only a `/usr/local/go-<v>` or `/usr/lib/go-<v>` that none of those
   resolve into;
3. re-check with `go version` as `runner` and with the deadcode resolver.

Run tests from the worktree:

```bash
scripts/vm-test-run.sh -- make test
scripts/vm-test-run.sh --runner tcp:xpf-testrunner --name my-lane -- \
    cargo test --release --manifest-path userspace-dp/Cargo.toml 18748
scripts/vm-test-run.sh --root -- make vm-test-root
scripts/vm-test-run.sh -- scripts/testguard-run.sh go test -timeout 60m -count=1 ./pkg/dataplane/...
```

Note on `-timeout` for ad-hoc Go runs (#18778, #19099): `make test-go` and
`make test-race-dp` pass `-timeout $(GOTEST_TIMEOUT)` (`60m`), whereas bare
`vm-test-run.sh -- scripts/testguard-run.sh go test ...` inherits Go's 10m
default. Under runner load, large packages (`pkg/daemon`, `pkg/config`,
`pkg/dataplane/userspace`) can exceed 10m and abort mid-package with
`panic: test timed out after 10m0s`. Always pass an explicit `-timeout` (e.g.
`-timeout 20m` or `-timeout 60m`) on ad-hoc full-package runner invocations, or
use `make test-go`.

The script syncs tracked and untracked-but-not-ignored files (uncommitted
edits included) into `/work/<lane>/src`, then runs the command there. Cargo
output stays in `/work/<lane>/target`, so incremental builds persist per lane.
The workstation keeps compiling (`make build`, `make deb`), runs git, gh and
incus orchestration, and runs hermetic shell censuses that touch no kernel
state. If both runners are saturated, provision another one rather than
running tests locally.

The script also prepares the runner environment:
- It runs `go mod download` after the sync. `scripts/testguard-run.sh` runs
  Go tests in a private network namespace with no network, so on a cold
  module cache every package there fails as `[setup failed]`. The download
  must not change the tree under test. `go mod download` restores a missing
  `/go.mod` hash line in `go.sum`, so the script hashes `go.mod` and
  `go.sum` (and `go.work`/`go.work.sum` if present) before and after. The
  run proceeds only on an explicit "unchanged" verdict. It is refused if the
  files changed, or if the check did not complete.
- The command runs only if `cd` into the lane's source tree succeeds.
- A `--root` leg keeps `HOME=/home/runner` for the toolchains. After the
  command, a separate step hands every file it created under the lane dir,
  `~runner/go`, `~runner/.cargo` and `~runner/.cache` back to `runner`.
  The command's exit status is recorded first, so this step cannot change it.
  Ctrl-C or TERM runs the same step before exiting 130/143.
- Lane names are `[A-Za-z0-9._-]+` and must not be all dots.
- It checks the runner's `/var/lib/xpf`, the daemon's production state
  directory (#19162). Tests read paths there (HA epoch lock, fabric-auth
  grace, transit-gate ownership), so state an earlier root leg left changes
  their verdicts.
  - A `--root` run is refused (exit 2) while the directory holds anything, and
    the message gives a move-aside recipe. `--allow-xpf-state` runs it anyway
    with the entries listed.
  - A runner-user run warns.
  - After a `--root` command, every entry it added is named on stderr: that
    command wrote production state, so its test needs a redirect. An
    interrupted (INT/TERM) root leg keeps its 130/143 and lists what the
    directory then holds, with the attribution UNKNOWN: its lock ended with
    the command, so another root lane may have written since.
  - The probe reports absent, empty, nonempty or error. A FAILED probe never
    reads as clean: `--root` is refused, or runs with the unknown state
    disclosed under `--allow-xpf-state`.
  - A `--root` leg runs as ONE script on the runner under
    `flock -w <wait> /run/xpf-root-lane.lock`: the probe, the command, the
    after-probe and the report all run inside it, so the lock lives exactly
    as long as the remote command. A second root lane on the same runner
    prints `waiting for another --root run ... (holder: ...)` and starts only
    after the first has reported. Its wait is disclosed and not counted as a
    pause. A nested `--root` run from inside a root lane
    (`XPF_VMTR_ROOT_LANE`) is refused rather than waiting on itself.
  - On the runner, the lane leaves through one finalizer that ignores
    TERM/INT/HUP through its report, so a signal cannot cut the report
    short. INT/TERM to `vm-test-run.sh` during the command ends it (130/143)
    with the unattributed listing above; INT/TERM during the handback after
    it are ignored until it completes.
    `testguard-run.sh` overlays `/` for root runs (#19084), so only a root
    command outside it can write there.
- The command's stdout and stderr come back as ONE stream, in the order they
  were written (#19139). `incus exec` carries the two as separate streams, and
  a workstation `>log 2>&1` merges them in arrival order. cargo writes
  `Running <target>` and `error: test failed` to stderr while libtest writes
  results to stdout, so a merged log once spliced `error: test failed ...`
  into the middle of `test X ... FAILED` and moved `Running` lines away from
  their tests. The command therefore runs with `exec 2>&1` on the runner, and
  nothing arrives on the workstation's stderr from it. `--separate-stderr`
  keeps the two apart for a caller that parses stdout alone; their relative
  order is then not preserved. `make test-vm-test-run-lib` pins this with a
  mock incus whose transport holds stdout until the command exits.
- A reused lane does not re-test a previous cargo binary (#19134). cargo calls
  a crate fresh when no source is newer than its artefacts, and the lane's
  target dir outlives every sync, so a tree carrying OLDER mtimes than the
  lane's last build (another worktree, an older commit) once re-ran the old
  binary in "Finished ... in 0.0s". The sync keeps tar's archive mtimes and
  keeps the target dir only when nothing is in doubt. A per-lane ledger,
  `/work/<lane>/.xpf-src-ledger.json`, records the synced tree's identity (a
  hash over every path, its content and mode) and, per path, the hash, mtime
  and mode the sync wrote. The next sync deletes the target dir when ANY of
  these holds:
  - the tree's identity differs;
  - a path of the previous tree differs from what the sync wrote (a file's
    content, mtime or mode; a directory's existence or mode), was deleted, or
    was created on the runner. The one exemption: an entry the RUNNER created
    inside a `__pycache__` directory (Python bytecode from a test run). A
    SYNCED `__pycache__` path is in the tree's identity like any other, so a
    tracked file there that a build reads still counts;
  - the ledger is missing, unreadable, or in an older format;
  - scanning either tree hits an error.

  Clocks never enter the decision. The cost: ANY change to the tree, and any
  runner-side change, costs a full rebuild of the lane; only an unchanged
  re-sync keeps the incremental build. The one residual: a runner-side change
  that restores both a file's bytes AND its exact mtime cannot be told from
  no change.

  The clean stays inside the lane, under this threat model:
  - **In scope:** a runner is single-tenant and every writer on it is one of
    our own lanes. What is defended against is ACCIDENTAL aliasing that exists
    when the sync starts: a lane that is a symlink to another lane
    (`/work/alias -> /work/other`), a bind mount under a lane, or a stale lane.
  - **Out of scope:** a concurrent adversary renaming lanes or adding bind
    mounts while a sync runs. In particular, a same-filesystem bind mount
    added under the target after the check is not seen.

  Within that model, ONE process run as root does every destructive step:
  removing and creating `src.new`, handing files to `runner`, the
  extraction, the clean, and the swap. It holds the lane's directory fd
  throughout:
  - it opens `/work/<lane>` from `/work` without following a symlink, and
    requires a directory on `/work`'s filesystem with no mount point at or
    under it (`/proc/self/mountinfo`);
  - every deletion and chown goes through directory fds, never follows a
    symlink, and checks each directory's identity and filesystem, the target
    dir's root included;
  - an unreadable directory is repaired through an `O_PATH` handle on that
    same object, never by name.

  On any doubt about the path the sync refuses (exit 2) and deletes nothing.
  `make test-vm-test-run-sync-lib` drives every case found in review with
  real cargo under a mock incus.
- Overlapping runs on the same `(runner, lane)` are serialized and remote
  process groups are torn down (#19411):
  - `vm-test-run.sh` acquires an exclusive workstation-side per-lane `flock`
    keyed on `(runner, lane)` (under `XPF_VMTR_LOCK_DIR`, defaulting to
    `/var/worktrees/.cache/vm-test-run-locks`) spanning sync, `go mod download`,
    command execution, root handback, clock read, and `--cleanup-on-success`.
    An overlapping invocation on the same `(runner, lane)` waits and names the
    holder rather than replacing `src/` or purging `target/` underneath the
    active command; disjoint lanes run concurrently. Lock order is strictly
    per-lane lock FIRST, `--root`'s `/run/xpf-root-lane.lock` SECOND (no ABBA
    deadlock), and a nested invocation on an already-held `(runner, lane)` is
    refused (exit 2).
  - On the runner, `lane_py sync` takes a non-blocking exclusive `flock` on
    `/work/<lane>` and scans `/proc` for active users (`cwd`, `root`, `exe`,
    open `fd`, `map_files`, `task/*/cwd`) before touching `src/` or `target/`,
    failing closed (exit 2) if an orphan process or another host holds the lane.
  - Every command (both unprivileged via `su - runner --session-command` so
    `-bash` stays in `su`'s session/pgrp, and `--root`) runs inside a dedicated
    `setsid` session under a runner-side supervisor with
    `PR_SET_PDEATHSIG(SIGTERM)` and an exclusive `flock` on `/work/<lane>`. On
    normal exit, signal (`TERM`/`INT`/`HUP`), or abrupt parent/client death, it
    tears down the full `-pgid` process group (`SIGTERM`, 1 s grace,
    `SIGKILL`) before exiting; on `INT`/`TERM`, the workstation drains the
    runner-side `/work/<lane>` flock boundedly before handback or releasing the
    per-lane lock.
  - `make test-vm-test-run-sync-lib` and `make test-vm-test-run-lib` pin
    same-lane overlap serialization, disjoint-lane concurrency, `/proc` orphan
    refusal, non-root and `--root` process-group teardown, and RED-on-revert
    mutants.
- Every run discloses pauses, and every root run its VM proof (#19142). A
  gate cell pauses the runners of the host it measures (`incus pause`), and a
  run inside a paused runner freezes with it, silently: a timeout from such a
  run reads as a hang, a flake or a regression. The run's last stderr line is
  `vm-test-run: paused-for=<s>s (workstation <s>s, runner monotonic <s>s,
  heartbeat gaps <s>s)`. Two clocks cover both ways a guest clock can behave
  across a pause:
  - a 1 Hz heartbeat on the runner sums CLOCK_MONOTONIC gaps over 2 s (a
    clock that jumps);
  - the workstation's elapsed time is compared with the runner's monotonic
    elapsed time, minus 2 s of exec overhead (a clock that stops).

  This is a conservative stall heuristic, not proof either way:
  - `paused-for=0` means below the detection threshold, not pause-free. A
    stopped-clock pause under about 2 s, or heartbeat gaps that each stay
    under 2 s, read as 0.
  - A positive value means a possible stall, including exec and start-up
    overhead, not a stall attributed to `incus pause`. A slow start before
    the heartbeat runs counts too; the selftest's "unseen time" cell is
    exactly that false positive.
  - One real gate pause has been observed. On udp:xpf-testrunner3,
    2026-11-16 07:20:22Z-07:21:56Z (94 s), an idle 1500 s run reported
    `paused-for=93s`, all from heartbeat gaps (workstation 1500.1 s, runner
    monotonic 1500.0 s). The guest's CLOCK_MONOTONIC ran through the pause:
    even the run's own `sleep 1500` finished 1500 s after it started. The
    wall branch is kept for a guest whose clock stops. No selftest pauses a
    real VM; that needs a scratch runner.

  A positive `paused-for` adds a line saying a timeout or timing-sensitive
  result from the run is VOID unless re-run clean; `paused-for=unknown`
  means the runner's clock record could not be read. A `--root` run prints
  `vm-proof=present|absent`: the proof is `/run/xpf-testguard-vm-boot-id`
  holding the current boot ID, root-owned and mode 444, written by
  `scripts/mark-test-vm.sh`. Without it, `testguard-run.sh` runs root legs
  inside `unshare -Urp`, where every privileged cell SKIPs. So a root run
  without the proof is refused (exit 2) unless `--allow-unproven-root` is
  given. The proof lives in `/run`, so each runner needs it again after every
  boot. `make test-vm-test-run-lib` checks the disclosure lines on every run
  and simulates both pause shapes with a mock incus. It does not pause a real
  VM; that needs a scratch runner.
- It exports a runner-local `GOCACHE`, because the Makefile's default
  (`/var/worktrees/.cache/go-build`) exists only on the workstation. Root
  legs get a separate one.
- If the runner is paused by a gate cell (below), it waits up to
  `XPF_TEST_RUNNER_WAIT_S` seconds (default 7200) for the runner to resume,
  then exits 75.

Lanes are reclaimed whole (#19196). Every runner runs
`/usr/local/sbin/xpf-lane-sweep` (`scripts/runner-lane-sweep.sh`) hourly from
`xpf-lane-sweep.timer`, installed by `scripts/provision-testrunner.sh` in every
scope (`--toolchains-only` updates a running runner).
- **When a lane goes:** only when nothing under it changed for 6 h AND no
  process has its cwd or an open fd under it. The newest file decides, never a
  per-file age, which would delete old sources from under an active build.
- **How:** the lane is renamed aside and checked again before it is deleted.
  Symlinked lanes and mount points are skipped.
- **Log:** removals go to the journal and `/var/log/xpf-lane-sweep.log`.
- **`--cleanup-on-success`:** `scripts/vm-test-run.sh --cleanup-on-success`
  removes the lane right after a command that exits 0 (its output is already
  back), with the same in-use check. A failing run keeps its lane for
  inspection.

The synced tree has no `.git`, so anything derived from `git describe` or a
commit count reads as `unknown`/`0` on a runner. A test whose premise depends
on those values must pin them, as `deploy-lib-selftest.sh`'s `older-only`
cell now pins `DEB_GIT_COUNT`.
`make selftest` itself stops at once on a runner: its prerequisite
`close-keyword-lint` lints `origin/master..HEAD`, which needs `.git`. Run the
suite there as `sh scripts/run-selftests.sh` (what `make selftest` runs after
that lint), and run `make close-keyword-lint` on the workstation or in a
`--with-git` runner lane (`scripts/vm-test-run.sh --with-git -- make close-keyword-lint`). Legs that
run git themselves (for example `scripts/no-git-stash-selftest.sh`, which uses
`git grep`) still fail on a runner for the same reason.

The Go tests that need a checkout (#19080) do not fail there. They SKIP,
naming their leg (`internal/testguard.RequireGitCheckout`), and run in a lane
that syncs a shallow repo:

    scripts/vm-test-run.sh --with-git -- make test-git-leg

- **What `--with-git` syncs:** a `.git` built from the local object store.
  It holds HEAD and its history down to the merge-base with
  `XPF_AUDIT_BASE_REF` (default `origin/master`), with
  `refs/remotes/origin/master` at that merge-base and the index read from
  HEAD. Nothing older is included.
- **Lane name:** the default lane name gets a `-git` suffix.
- **What the leg does:** it runs exactly the named tests
  (`scripts/test-git-leg.sh`, kept in step with the `RequireGitCheckout`
  calls) with `XPF_REQUIRE_GIT=1`, under which a missing checkout fails
  instead of skipping. Every named test must PASS; a skip, a failure or a
  test that did not run fails the leg.
- **In `scripts/run-selftests.sh`:** the same script runs as a leg, and is a
  named SKIP wherever there is no work tree.
- **Never in a mutation lane:** a mutation sandbox must contain no git
  metadata. `vm-test-run.sh` refuses `--with-git` with `--mutation`, or when
  `XPF_MUTATION_LANE=1` is in its environment (`scripts/mutate.sh` exports
  it). A `--mutation` lane exports `XPF_MUTATION_LANE=1` to its command.

The runners share their lab host's CPUs with that host's cluster. A gate
measurement cell therefore pauses every runner on that host
(every instance named `xpf-testrunner*`, enumerated with
`incus list <machine>: -c n -f csv | grep '^xpf-testrunner'` so a newly added
runner is never left running) and resumes them with `incus start` in a trap. Paused jobs resume where they
stopped. Measured cells on tcp and udp are staggered so one host's runners are
always available; pick a runner on the other host (or wait, since
`vm-test-run.sh` waits on a FROZEN runner).

For current userspace validation, use
[`userspace-ha-validation.md`](userspace-ha-validation.md) and the
`loss:xpf-userspace-fw0/fw1` cluster.

## Test Environment

### VM Setup (Incus)
```
Host: Debian, kernel 6.18.5+deb14-amd64
VM:   Ubuntu 26.04, stock kernel >= 6.18 (#1943; bake.py parity)
      8 vCPU, 4 GB RAM
```

### Network Topology
```
                    +-----------+
                    | Host      |
                    | (Debian)  |
                    +-----+-----+
                          |
              +-----------+-----------+------ ...
              |           |           |
         incusbr0    xpf-trust  xpf-untrust  xpf-dmz
         10.0.100.1  10.0.1.1     10.0.2.1       10.0.30.1
              |           |           |              |
        +-----+-----+----+-----------+--------------+-----------+
        |  xpf-fw VM                                          |
        |  enp5s0 → fxp0    (mgmt)     DHCP    — incusbr0      |
        |  enp6s0 → em0     (unused in standalone)              |
        |  enp7s0 → ge-0-0-0 (trust)   10.0.1.10  — trust zone |
        |  enp8s0 → ge-0-0-1 (untrust) 10.0.2.10  — untrust    |
        |  enp9s0 → ge-0-0-2 (dmz)     10.0.30.10 — dmz zone   |
        |  PCI    → ge-0-0-3 (wan)     172.16.50.5 — wan zone   |
        |  PCI    → ge-0-0-4 (loss)    PCI passthrough          |
        +-------------------------------------------------------+
```

### Interface Details
| Interface | Renamed | Driver | XDP Mode | Zone | Address |
|-----------|---------|--------|----------|------|---------|
| enp5s0 | fxp0 | virtio_net | native | mgmt | DHCP |
| enp6s0 | em0 | virtio_net | native | — | unused (standalone) |
| enp7s0 | ge-0-0-0 | virtio_net | native | trust | 10.0.1.10/24 |
| enp8s0 | ge-0-0-1 | virtio_net | native | untrust | 10.0.2.10/24 |
| enp9s0 | ge-0-0-2 | virtio_net | native | dmz | 10.0.30.10/24 |
| enp10s0f0np0 | ge-0-0-3 | i40e (PF) | native | wan | VLAN 50, 172.16.50.5 + IPv6 |
| enp101s0f1np1 | ge-0-0-4 | i40e (PF) | native | loss | PCI passthrough |

All interfaces renamed at boot by `xpf-link-setup.service` (PCI bus order → vSRX names), configured via `.network` files by xpfd.

### DUT Isolation — Exactly One Firewall Per Gateway (#1992)

**Before any forwarding or stall measurement, isolate the DUT: exactly ONE
firewall may answer the dataplane gateway IPs at a time.**

The standalone firewall claims the SAME static gateway IPs on every run —
`10.0.1.10` on `ge-0-0-0` (trust bridge) and `10.0.2.10` on `ge-0-0-1`
(untrust bridge), per `test/incus/xpf-test.conf`. The `trust-host` and
`untrust-host` test containers default-route through those IPs. If a SECOND
firewall VM is attached to the same trust/untrust bridges, it claims the same
gateway IPs, and the test hosts' gateway ARP resolves **nondeterministically
to whichever firewall last answered or GARP'd**.

During a sustained flow the gateway MAC can flip mid-stream to a firewall that
is not forwarding to the other side, producing a classic "~4 Gbps → 0 for
several seconds → recover with a retransmit burst" pattern and making the
intended DUT's RX-queue irq counter read 0 (the traffic went elsewhere). This
was **misdiagnosed as a virtio_net per-queue NAPI-quiesce kernel bug** in
#1961 before an isolated run — stop the other firewalls, only the DUT
answering, kernel `ip_forward=0` — proved plain-virtio forwards rock-steady at
~4 Gbit/s, 0 stalls, both directions.

`test/incus/setup.sh` now enforces this: `create-vm`, `create-ct`, and
`deploy` call `assert_sole_dataplane_owner` first and **refuse to proceed**
when another instance is attached to BOTH the trust and untrust bridges
(single-sided test hosts like `trust-host`/`untrust-host` are not flagged —
they do not claim the gateway IP). Set `XPF_FORCE_TEARDOWN_PEERS=1` to stop and
delete the conflicting firewall(s) automatically:

```bash
# Refused with guidance if another firewall holds the gateways:
make test-deploy

# Or remove the colliding firewall(s) and proceed:
XPF_FORCE_TEARDOWN_PEERS=1 ./test/incus/setup.sh deploy

# Manual isolation:
incus stop <other-firewall> && incus delete --force <other-firewall>
```

When you cannot tear a peer down, pin static ARP for the gateway to the DUT's
MAC on the test host (or assert exactly one ARP answerer for the gateway)
before measuring — never trust a forwarding/stall number taken while two
firewalls share the gateway.

### WAN Interface (PF Passthrough)
- Intel X710 PF (enp10s0f0np0 on host) passed through via PCI/VFIO
- i40e driver has **native XDP** — no generic mode overhead
- Appears as `enp10s0f0np0` inside VM
- PCI passthrough via: `incus config device add VM internet pci address=<BDF>`
- VLAN 50 tagging configured in Junos config, handled by the active dataplane
- IPv6: 2001:559:8585:50::5/64

### Zone Policy Matrix
| From \ To | trust | untrust | dmz | wan | loss |
|-----------|-------|---------|-----|-----|------|
| trust | - | permit | permit | permit+SNAT | permit+SNAT |
| untrust | DNAT web only | - | HTTP only | permit+SNAT | permit+SNAT |
| dmz | - | - | - | permit+SNAT | permit+SNAT |
| default | deny-all | deny-all | deny-all | deny-all | deny-all |

---

## What a green run did NOT examine (#9052)

A gate that reports a clean board for a subject it never looked at is worse
than no gate, because it retires the question. Four of them did, and the fixes
are here rather than in a tracker because a procedure that lives only in an
issue is not read before the next gate is written.

### `make test` is not the whole board

`go test ./...` prints `ok` for a package whose cells all **skipped**: the
summary line for "everything passed" and "nothing ran" is byte-identical, and
no leg passes `-v`. So:

| Command | What it examines that nothing else does |
|---|---|
| `make vm-test-root` | the XDP shim's behavioural cells in the disposable VM leg. They SKIP without the required privilege, and the #1864 verifier gate does **not** substitute — two distinct WRONG fixes of the #7494 fragment bug both pass it. `make test` now prints a line saying it did not examine them. |
| `make host-mutation-census` | mutation class, namespace boundary, and isolation proof for every kernel-mutating Go test in the guarded packages (#18038) |
| `make go-skip-census` | every Go `t.Skip` in the tree, counted per bucket and ratcheted |
| `make go-fortest-seam-rule` | every EXPORTED `*ForTest*` func, method or interface method in non-test Go code has a row with a reason in `scripts/go-fortest-seams.allow`, and every row names one that exists (#17342). Purely syntactic (go/parser; nothing counts callers): the guard for the class the deadcode gate cannot see, below. A Go test, `internal/fortestcensus`; it runs in `make test-go`, and needs the Go toolchain, so it runs on a runner |
| `make ignored-cell-census` | every Rust `#[ignore]`, including the third crate outside both workspaces |
| `make test-cold-path-flooder` | 44 `#[test]`s in `test/incus/cold-path-flooder`, which was reached by nothing |
| `make harness-census` | every runnable shell harness under `test/incus/` |
| `make instructions-census` | every expiry marker on a temporary instruction (#18645): bad syntax anywhere (malformed, misplaced, free text without a `Review-by` date, a date more than 180 days out), and a date before today in the files your change touches. `make instructions-census-online` is the keeper's sweep: every marker, expired dates and CLOSED issues |
| `make mirror-census` | every `<!-- mirror:<id> n=<copies> -->` block: same-id copies must match after whitespace normalisation, their number must equal the declared n, and none may lack a partner (#18645) |
| `make selftest` | all self-tests, including image/distribution legs requiring libguestfs (~13 min), plus the censuses (host-mutation, go-skip, harness, ignored-cell, go-buildtag, miri, interpreter, selftest, instruction, mirror) and the ledger legs |

### What the deadcode gate cannot see (#17342)

`make go-deadcode-gate` (`deadcode -test ./...`, RTA) keeps every exported
method of a type that reaches an interface or reflection reachable. Measured
on tcp:xpf-testrunner3 against a tree where the gate was green (164 == 164),
with each mutant appended to `pkg/clockskew/clockskew.go`:

| mutant | gate |
|---|---|
| uncalled package function `FooForTest19161mut()` | RED: `unreachable func: FooForTest19161mut` |
| uncalled unexported method `(*Monitor).bazForTest19161mut()` | RED: `unreachable func: Monitor.bazForTest19161mut` |
| uncalled EXPORTED method `(*Monitor).BarForTest19161mut()` | GREEN: `OK — unreachable set == allowlist` (escapes) |

So a dead exported test seam on a live type is invisible to the gate. Its
guard is the syntactic `make go-fortest-seam-rule`: an exported `*ForTest*`
func, method or interface method needs a reasoned row in `scripts/go-fortest-seams.allow`, so a
new one is a reviewed decision, and a row outliving its seam fails. The rule
does not tell you a seam lost its last caller: when you remove a caller,
check the seam, and delete it with its row (or unexport it, which hands it
to the deadcode gate). Unexported seams and package functions stay with the
deadcode gate.

### Kernel-mutating Go tests are isolated by default (#18038)

The daemon, dataplane, userspace dataplane, flow-export, LLDP, nftables, router-advertisement, routing, and SNMP Go test packages fail closed in `TestMain` unless the current OS thread is in both a private network and mount namespace, distinct from PID 1. `internal/testguard` locks the calling thread while comparing `/proc/thread-self/ns/{net,mnt}` with `/proc/1/ns/{net,mnt}`; an unreadable identity is also a hard failure. `XPF_SACRIFICIAL_HOST` is advisory only and cannot make an unsafe namespace pass.

The Makefile's Go-command shim is scoped to test targets (packaging/build targets keep the host PATH), and the repository Go-test wrappers run tests through `scripts/testguard-run.sh`. The runner creates a private PID namespace and then private network and mount namespaces before executing the command. Inside the private network namespace it brings the loopback interface UP before the command runs (#18559). A fresh namespace starts with `lo` down, and every package of one `go test ./...` shares that namespace. Before this, loopback therefore depended on test order: a few fixtures raise `lo` themselves (pkg/cluster's `ensureLoopbackRoutable18038`, #18952/#18960; pkg/daemon's sync-pair repairs, #18933/#18935), so a cell that serves or dials `127.0.0.1` passed if one of them had already run and failed with ENETUNREACH (or skipped) if none had. On a full `make test-go` that made pkg/api, pkg/authz and pkg/config loopback cells and the race leg's `TestRESTServer_*` cells red, while the #18559 real-transport cells happened to pass; run alone under the runner, those failed too. Those fixture helpers stay and are now no-ops. One pre-existing cell becomes deterministically red under the lo-up runner instead of skipping or failing by order: pkg/dataplane `TestCompileZonesRecordsNoMutationWhenConverged` skips when `lo` carries no addresses and, with them, records an MTU set on a converged `lo`, which contradicts its own "cannot modify the host" premise. It is tracked in #19028. Loopback is private to the namespace, so host isolation is unchanged, and a failure to raise it is reported on stderr. The runner also widens `net.ipv4.ping_group_range` inside the namespace (#19049): a fresh network namespace starts at the kernel default `1 0`, which refuses unprivileged ICMP datagram sockets to every caller including uid 0. A host running systemd gets `0 2147483647` from systemd's own `50-default.conf` (the Ubuntu appliance image is one); nothing in xpf pins that value, because xpf ships no `sysctl.d` file for it. Under the old value the real ICMP prober of pkg/cluster ip-monitoring could not open a socket, so `TestIPMonitorPrimaryDualStackDemotes16425` read "probe not completed" and was red on every testguard run. The full range is written first and, inside an unprivileged user namespace where only the mapped gid is valid, the caller's own gid is the fallback; the sysctl is per namespace, so the host's value is untouched, and a failure is reported on stderr. Two other properties of this namespace are deliberate and are the TEST's to cope with: it has no route off the box (a cell that dials a TEST-NET address fails at connect with ENETUNREACH, so such cells use a loopback sink of their own, #9359/#19049), and the suite runs as uid 0, so a directory's mode bits cannot refuse a write (cells that need an unwritable store inject the failure through a seam such as `fsatomic.SetRenameFileForTesting`, #19049). One more rule is the TEST's alone, because a package's tests share one process and its OS threads, so a test that moves a thread into a network namespace of its own must put the thread back before `runtime.UnlockOSThread`, or let the goroutine exit still locked so the runtime discards the thread. An unlocked thread left in a private namespace is reused by whatever goroutine the scheduler puts on it next, in any later test, and that namespace's loopback is down: `127.0.0.1` reads as "network is unreachable" and `[::1]` as "cannot assign requested address". pkg/daemon's #17231 proxy-ARP responder goroutines did exactly this, and the pkg/daemon syslog loopback cells failed or skipped in some full runs and not others, under the runner both with and without the `ping_group_range` change (#19049). `TestQ53ProxyARPCloseDoesNotUnblockRecv` now fails if any thread other than its own is still in its namespace after the responders return. The runner records a read-only host-residue snapshot before and after, reports differences, and never attempts cleanup of host state. `apt`, `apt-get`, `dpkg`, and `systemctl` are also fail-closed PATH shims: they refuse execution unless a root-owned proof file matches the current boot ID. The Go-command shim (`test/support/host-bin-shims/go`) resolves the real toolchain as the next `go` on PATH, so a test fixture must never hand it to a wrapper of its own as "the real go": the wrapper sits after the shim in testguard's PATH, the shim resolves the wrapper, and each turn starts another `testguard-run.sh`. That recursion hung `make selftest` for an hour (#19136). The shim now counts its nesting in `XPF_GO_SHIM_DEPTH` and fails with exit 125 at 8 levels, and `scripts/nftables-probes-shim-path-selftest.sh` pins both the fixed leg and the fail-fast. The counter bounds nesting depth, not cycles: it is inherited by every descendant (sequential sibling calls do not add up), and any chain 8 shims deep fails, a legitimate one included. No legitimate chain is known to come near it: the limit fired 0 times in a full `run-selftests.sh` run.

The private namespaces isolate the network, not the filesystem. On a root leg (`vm-test-run.sh --root`, real root mapped to uid 0) a test that uses a production default path writes or deletes the HOST's file, even from the private mount namespace. A root leg of the whole `pkg/daemon` package, run with the files pre-populated, deleted the host's `/etc/ssh/ssh_known_hosts`, `/etc/ssh/sshd_config.d/00-xpf.conf`, `/etc/chrony/sources.d/xpf.sources` and `/etc/rsyslog.d/10-xpf-*` (the apply tail's empty desired state), rewrote or removed the `/var/lib/xpf` HA epoch and grace records, and created `feed-shrink-history.json`, `snmp-engine-id`, `snmp-engineboots` and `/etc/xpf/tls` (#19084). pkg/daemon's `TestMain` now points those seams at its temp dir (`redirectProductionStatePaths19084`, pinned by `TestProductionStatePathsRedirectedUnderTest19084`), using `cluster.SetStateDirForTesting` and `api.SetDefaultTLSSelfSignedDirForTesting` for the paths it cannot set directly. A test that adds a new production default path must redirect it too; only a pre-populated file shows a deletion, so check a new path that way. pkg/cluster's own `TestMain` does the same for its package (#19161): every `/var/lib/xpf` state path goes to a per-run temp dir via `SetStateDirForTesting`, so a root leg and an unprivileged leg see the same empty, writable directory. That dir is shared by every test in the run, which is why #19161 hung. A #16016 cell's Manager was never stopped. Its never-seen timer fired after the cell had restored the real clocks and path, found the fixture grace expired (only once runner uptime passed the 72 h grace), and wrote it into the shared record, so every later Manager held its election. A Manager built under injected clocks or paths must be stopped in a `t.Cleanup` registered AFTER those restores (`newManager16016`), and `TestMain` fails the package and prints the writer when the shared grace record is written with an anchor from before the run or with more grace elapsed than the run has lasted (a fixture wall or monotonic clock). pkg/daemon's `TestMain` runs the same judgement on its run-shared record after its tests (`cluster.UnkeyedGraceRecordLeakForTesting`). The pkg/cli and pkg/daemon #16016 cells stop their Managers the same way. Every wait on a pkg/cluster `Events()` channel in that package's tests is bounded (`recvEvent19161`, 2 minutes, which fails naming the wait), and `TestNoUnboundedEventsReceive19161` reports a bare receive, an unbounded select, a range over `Events()`, or the channel bound to a variable. An event that never comes is a named FAIL, not a package hang until `-timeout`.

Privileged kernel tests belong only in `make vm-test-root` inside a disposable VM. That target first runs `scripts/mark-test-vm.sh`, which requires root and a positive `systemd-detect-virt --vm` result, then records the current boot ID. The test runner independently checks that proof before using the VM's capabilities for BPF/XFRM legs; setting the environment sentinel by hand is not sufficient. Do not run privileged test legs on the workstation.

Incus cluster cells pass through `test/incus/with-cluster.sh`, which checks both firewall targets are virtual machines before invoking the cell. Direct provisioning paths use the shared `vm-target-guard.sh`; it checks Incus's instance type before installing the guest-side shims and a systemd boot service that refreshes the boot-ID proof after every VM restart. The census registry `test/host-mutation-census.tsv` records each discovered source's mutation class, namespace boundary, and proof. The scanner rejects unregistered or stale paths and enforces the class floors; update the registry and floors whenever a mutation-bearing test source is intentionally added or removed.

### No test may hand back a thread in another network namespace (#19088)

The rule in the paragraph above (put a thread back before
`runtime.UnlockOSThread`) is enforced, not just stated. #19049 fixed one
site; a census of pkg/daemon, pkg/nftables and pkg/routing found the same
error-path class in 14 files, and pkg/dataplane/userspace, pkg/flowexport,
pkg/lldp and pkg/snmp had six more helpers of the same shape: a helper that unlocked after a failed restore,
after `netns.New` had unshared but failed to open the new namespace, or that
restored to `/proc/self/ns/net` (the thread-group LEADER's namespace, not the
calling thread's, `inNetns12034`).

- **The helpers** (`internal/testguard/netns_thread.go`).
  `LockThreadNetns` locks the thread and records its own namespace
  (`/proc/thread-self`). `Release` puts it back and unlocks only once it reads
  back as that namespace; otherwise it leaves the thread locked, so the
  goroutine's exit makes the runtime discard it. `InNetns`/`InNetnsPath` run a
  function inside a namespace. `EnterNewNetns`/`EnterNewNetnsFrom` move a
  test's thread into a fresh namespace until its cleanup, and their error arm
  restores a partial create instead of just unlocking. `EnterNetns` joins an
  existing one (a subtest joining its parent's).
- **The runtime guard** (`testguard.Run`, called from the TestMain of
  pkg/daemon, pkg/nftables, pkg/routing, pkg/dataplane/userspace,
  pkg/fabricsegment, pkg/flowexport, pkg/lldp, pkg/nfqueue and pkg/snmp: every
  package whose tests switch a thread's network namespace in-process or re-exec
  themselves into one. pkg/nfqueue's and pkg/fabricsegment's TestMain gain only
  the guard, not #18038's `ExitIfUnsafe`: pkg/nfqueue's kernel cells run in a
  re-executed `unshare -Urn` child, and pkg/fabricsegment's kernel cells
  isolate themselves per test via `testguard.EnterNewNetnsFrom` (#19553)). After
  the tests it requires
  every OS thread of the test binary to be back in the namespace the package
  started in, polling up to 5 s, and fails the package otherwise, naming each
  thread and its namespace. New sites are caught by what they do, not by a
  list. It shares one census, `testguard.ThreadCensus`, with the Q53 cell,
  including #19049's contract: a listing that failed (even part-way), a read
  that failed for any reason but the thread exiting, or a census that
  inspected no thread is an error, never "clean".
- **The static guard** (`testguard.CheckNetnsThreadDiscipline`, one
  `TestNetnsThreadDiscipline19088` cell in each of those packages). The runtime guard sees
  only the paths a run took; the error arms run only when a restore or an
  open fails. So a `_test.go` file that switches a thread's namespace
  (`netns.New/NewNamed/Set/Setns`, `unix.Setns/Unshare`, `syscall.Unshare`,
  under any import alias) may not call `runtime.LockOSThread` or
  `runtime.UnlockOSThread` directly, and no test file may name
  `/proc/self/ns/`. A switch made while a helper already holds the thread (an
  inner `netns.Set` under `EnterNewNetns`) is allowed: the helper's `Release`
  restores whatever it left. **What it does not check** (Codex review of
  97b646d8fa): it is a per-file syntax rule, so it does not prove that a
  helper holds the thread at every switch. A switch with no lock at all, a
  raw lock moved into another file, and dot imports all pass it, and the
  runtime guard sees them only on paths a run takes. It rejects the
  reverted sites' exact shape (raw lock and unlock beside a switch), not
  every way of getting the locking wrong.

### A test that arms a commit-confirmed window must disarm it (#19089)

`configstore.CommitConfirmed` arms a `time.AfterFunc` rollback at least a
minute out. A test that returns with the window still armed leaves that timer
in the package process. It fires inside whatever test runs a minute later,
runs the rollback executor against a store whose temp dir is gone, and logs
an ERROR into that test's capture. That is how
`TestFirstCommitRollbackServiceFailureIsDegraded16678` failed
`TestBootstrapLifelineRetainsMACFormLink12156` in 1 of 10 full runs. Before
it fires it is a pending timer, not a goroutine, so a goroutine-count leak
check cannot see it. Stopping the timer is not enough either. The timer runs
the rollback executor on its own goroutine outside the store's mutex, and
once that rollback has promoted, the pending window reads as cleared while
its service teardown is still to come (Codex review of 97b646d8fa). The
#16678 fixture therefore owns its rollbacks. It installs the executor through
a wrapper (`rollbackJoin16678`) that counts admitted executions. Its cleanup
closes admission (a timer that fires later runs nothing), stops a window the
test left armed (`CancelConfirmTimerForTesting`), and waits for every
admitted rollback to finish, before the relay stops and the temp dir goes. A
last cleanup then requires `IsConfirmPending()` to be false.
`TestRollbackJoinWaitsForAPromotedRollback19089` holds a promoted rollback
(and an overlapping second dispatch of the same window) and fails if the
fixture's registered cleanup returns before they finish.

The wrapper can only join what goes through it, so every rollback execution
must be dispatched through the store's registered executor. The daemon's
retry after a failed host-auth closeout write used to call
`executeConfirmedRollback` directly and was never admitted or joined (Codex
review of 04d3f69679). It now goes through `Store.RetryConfirmedRollback`,
the confirm timer's own dispatch; in production the registered executor is
`executeConfirmedRollback`, so the retry runs the same function.
`TestRollbackJoinWaitsForAPromotedRetry19089` fails that first write, lets
the retry promote, and holds it against the fixture's cleanup. A new
rollback path that calls the executor function directly reopens this hole.

### Netns re-exec cells under testguard (#19066)

Many kernel cells re-execute their own test binary in a fresh namespace
(`unshare … os.Args[0] -test.run=…`). The child is a guarded package's test
binary, so its `TestMain` runs `testguard.ExitIfUnsafe`, which reads
`/proc/1/ns/{net,mnt}`. Under `testguard-run.sh` the suite is already uid 0
(in a user namespace, or real root on a VM leg). An `unshare -r` there NESTS
a second user namespace whose root cannot read PID 1's links, so the guard
refused the child. At master `b8bd60dc61`, 27 of the 42 re-exec cells were
refused. Of those, 10 skipped as "netns unavailable" on every run and 17
failed. Four rules now apply:

- **No nesting.** Re-exec cells build their flags with
  `testguard.UnshareFlags(...)`, which drops `-U`/`-r` (and `--user`,
  `--map-*`) when the caller is already uid 0. A non-root caller keeps them.
- **No silent skip.** A re-exec cell reports a missing namespace, tool or
  child through `testguard.NetnsUnavailable`, which skips normally but FAILS
  under `XPF_REQUIRE_NETNS`. `testguard-run.sh` exports that variable,
  because a private namespace is always creatable inside it.

- **A child result, not an exit status.** Go exits 0 for a child that
  SKIPs and for a `-test.run` that matches nothing, so a parent that reads
  only the exit status reports PASS having examined nothing. A parent judges
  its child with `testguard.RequireChildPass(t, name, out, err)` (the child
  runs with `-test.v`): only the child's own `--- PASS: <name> (` line with a
  zero exit passes; its `--- SKIP` with a zero exit goes through
  `NetnsUnavailable`; anything else fails, including a skip followed by a
  nonzero exit. A parent that instead requires a `...PASSED...` sentinel the
  child prints after its last assertion also satisfies this. A child body
  reports a missing kernel feature through `NetnsUnavailable` too, so under
  `XPF_REQUIRE_NETNS` it fails rather than skips (#19066 R2). Limit (#19090,
  R13-c on #19066): a sentinel-shaped parent that sends a missing
  "started" sentinel to `NetnsUnavailable` cannot tell a no-run child from an
  unavailable namespace. Under `testguard-run.sh` (`XPF_REQUIRE_NETNS` set)
  that FAILS, closed; only a hand-run outside it SKIPs. `RequireChildPass`
  fails a no-run in both modes and is the preferred shape.
- **A deadline of its own.** The re-exec is built with
  `testguard.ReexecCommand(t, …)`, which kills the child 30 s before the
  parent's own deadline, or a quarter of the remaining budget before it when
  that is shorter; 10 minutes applies only when the parent has no deadline. A
  test binary run directly has no default `-test.timeout`, so a hung child
  otherwise blocked until the package `-timeout` panicked everything (#19066
  R18). The kill is announced on stderr ("killed at its harness deadline").

`TestNetnsReexecCensus19066` (`internal/testguard`) enforces these over every
guarded package. Its scope is functions that run `unshare` (the literal, or a
variable assigned from `exec.LookPath("unshare")`) and re-execute a test
binary (`os.Args[0]` or `os.Executable()`). It fails on a literal
user-namespace flag outside `UnshareFlags` (`-r`, `-U`, a `-c` cluster with a
namespace letter, `--user`, `--map-*`); a `t.Skip*` call (one inside an `if`
on `runtime.GOOS` is a platform guard and is exempt); a function with no
child-success witness, which is a `RequireChildPass` call or exactly this
shape: `if !strings.Contains(out, "--- PASS: X") { t.Fatal… }` (or a
`PASSED` sentinel), where `out` is the child's captured output
(`CombinedOutput`/`Output`, or `string()` of it), the negated Contains is
reached only through `||` (`err != nil || !Contains(…)` qualifies;
`err != nil && !Contains(…)` does not, because a zero-exit no-run child makes
it false), and the body fails the test through its own `*testing.T`
(`t.Fatal*`, `t.Error*`, `t.FailNow`, or `testguard.NetnsUnavailable(t, …)`)
(#19090, Codex R1 on #19066) ON ITS OWN PATH: a statement of the body itself,
or of a plain nested block, before any `return` or branch. A failure nested
in a further condition does not count (`if !Contains(…) { if err != nil {
t.Fatal(err) } }` passes a zero-exit no-run child; Codex D1 on 37c57fe8ac);
and a re-exec built with `exec.Command` instead
of `ReexecCommand`. A standalone `-c` is caught by its position among
unshare's options (before the program), so a shell's `-c` after the program
is not mistaken for one; an option that takes a separate operand
(`--propagation private`, `--setgroups deny`, `--map-user 0`, …) consumes it
and the walk goes on, so the `-c` after the operand is still an option
(#19090, Codex R2). The arguments are EXPANDED into the words unshare will
see before any operand is consumed: composite literals, `append` arguments
and spread slices, and local slice variables together with their later
`x = append(x, …)` self-appends. So
`append([]string{"--propagation"}, []string{"private", "-c", …}...)` no
longer hides its `-c` inside a slice consumed whole as one operand (Codex D2
on 37c57fe8ac). A slice built in another function, or passed in as a
parameter, is opaque: the walk reads it as the program and stops. The `--map-user`/`--map-group(s)`/`--map-users`/
`--map-auto` options imply `--user` and count as user-namespace flags. It
also fails on a package-level value holding a user-namespace flag, or an
option-only list (option operands included) holding `-c`. Its
limit: it reads one function at a time, so a re-exec split across a helper
that receives the binary path escapes it, and forcing mode does NOT backstop
that shape when the parent uses a raw `t.Skip`. Keep a re-exec, its flags
and its verdict in one function. Shell-script children
(`unshare -rn bash -c …`) are out of scope: they are not guarded binaries.

**A uid-0 child has the caller's full credentials.** Without the nested user
namespace, a child re-executed by a uid-0 caller keeps that caller's
credentials: uid 0 in testguard's user namespace on a non-root run, and REAL
root on a root leg (`vm-test-run.sh --root`, or `make vm-test-root`). Only
its new namespaces confine it, and a private mount namespace does not keep a
file it creates off the shared root filesystem. A child must therefore never
use a production default path. #19066 R18 found one:
`TestWebMgmtVRFBind16709Netns`'s child built its HTTPS server without
`TLSSelfSignedDir`, whose empty value is the production `/etc/xpf/tls`, and
every root leg minted `cert.pem`/`key.pem` into the runner's `/etc`. The
host-residue snapshot that `testguard-run.sh` takes before and after a run now
lists `/etc/xpf`, `/var/lib/xpf`, `/etc/frr`, `/etc/systemd/network`,
`/etc/ssh/ssh_known_hosts`, `/etc/ssh/sshd_config.d`, `/etc/chrony/sources.d`,
`/etc/chrony/conf.d` and `/etc/rsyslog.d`, and since #19084 also
`/var/lib/kea`, `/run/xpf`, `/var/log/xpf`, `/etc/kea`, `/etc/swanctl`,
`/etc/sudoers.d` and `/etc/systemd/resolved.conf.d`, each as entries with metadata
(symlink targets included) and as a sha256 of every regular file reached with
symlinks followed, so a same-size rewrite with its mtime restored, or a change
behind a symlinked directory, still shows. A difference in any of them FAILS
the run with exit 1 when the tests themselves passed, never 3: the wrappers
read 3 as VOID (a timeout), which would turn a host mutation into
"undetermined" (pinned end to end in `scripts/go-test-json-selftest.sh`). The
rest of the residue report stays report-only.

Three consumers read that FAIL apart from the exit status (#19090).
`testguard-run.sh` appends ONE completed verdict per run to the file named in
`XPF_TESTGUARD_STATE_VERDICT`:

| verdict | meaning |
|---|---|
| `clean` | the post-run check ran and found no change |
| `state-changed` | it found a change (the run also exits 1) |
| `not-run` | the run stopped before the command started (a refusal) |
| `interrupted` | the command started and the check never completed: HUP, INT or TERM (exit 129/130/143), or a failure in the check itself |

The verdict FAILS CLOSED (Codex on 37c57fe8ac). The one reader,
`scripts/testguard-state-verdict.sh`, reads only `clean` and `not-run` as
clean. Every other content is an incomplete check, never clean: no file, an
unreadable or empty file, an `interrupted` line, an unknown line.
`testguard-run.sh` consumes the variable, so a nested run records into its own
caller's file only. It writes through a descriptor it opened before the
command and that the command does not inherit, and every reader reads through
a descriptor it opened before the run. A child that replaces the pathname,
with a `/dev/null` symlink say, therefore diverts neither the write nor the
read. Limit: this is accidental-write protection, not tamper-proofing. A
process that survives the command and rewrites the open file after the
verdict is written could still forge it.
- `go-test-json.sh` and `go-test-watch.sh` read it before VOIDing a
  timeout. A timeout is VOID (3) only on an explicit clean verdict. A leg
  that timed out AND changed production state exits 1, because the state
  change is real whatever the timeout, and a rerun comes back clean (R13-a
  on #19066). A leg that timed out with an incomplete check also exits 1:
  "the production-state check did not complete".
- The CI differential (`scripts/ci_affected_go_tests.sh --packages-file`)
  reads it right after each run, before any baseline comparison. Exit 1
  means an attributable package failure there, so a residue-only run read
  as VOID, and a state change beside a base-red package was waived. It is
  now `FAIL: host-state contamination` (exit 1) in both cases (Codex R4),
  and an incomplete check is `FAIL: host-state check incomplete` (exit 1).
- Every harness diagnostic, the residue report included, goes to STDERR.
  stdout is the command's own stream, and on `go-test-json.sh`'s side-file
  path it is the `go test -json` event stream. The report used to land
  there, corrupt the side file and turn the verdict into a stream error, 2
  (Codex R3).

A watched path can also change because another writer on a shared runner
touched it (R13-b on #19066). Since #19084 a concurrent ROOT run of the
wrapper writes only its own copy-on-write view, so it is not one of them.
The remaining candidates are:
- a process outside any testguard run (a package upgrade, a hand-run
  test);
- a path added through `XPF_RESIDUE_EXTRA_STATE_PATHS` that lies in a
  writable pass-through.

The diff names what changed, not whose run changed it. A deletion shows as well as a
write, but only for a file that existed before the run, so a host with no xpf
state cannot show one: validate against pre-populated files. The 12168 kernel
children run the real apply tail, whose empty desired state removes
xpf-managed SSH, chrony and rsyslog files (#19066 Codex); their fixture points
those seams at a temp dir and covers `/etc` with an overlay in the child's
private mount namespace. The snapshot's first root leg found a writer that is
not a re-exec child: two in-process 12168 cells write `/var/lib/xpf` state as
real root (#19084).

**Root runs execute in a throwaway view of the whole root filesystem
(#19084).** Redirecting production paths one by one did not close the class:
after pkg/daemon's TestMain redirected every path the first probes found, a
46-file seeded root probe (R18) still saw 7 deleted or rewritten. Covering a
fixed list of trees did not close it either: a directory symlink in a covered
tree that resolved outside it (`/var/log/xpf -> /srv/...`), or any uncovered
tree (`/srv`, `/opt`, `/root`, `/tmp`), still reached the host (Codex F1, R18
R2 on 11eaccc637). So on a root run `testguard-run.sh` builds the view in
`scripts/testguard-root-view.sh`, as real root and before any user namespace
exists, and runs the test namespaces inside it.

**The contract** (decided by the user on 2026-11-15, after the #19084
review rounds). The root view stops a WELL-BEHAVED test's ACCIDENTAL writes
to production state, on a disposable, VM-marked runner. Accidental writes
are a write, unlink, rename or chmod of a production path, or a device open,
made through:
- an ordinary path;
- a symlink;
- a relative path from the caller's cwd;
- an inherited descriptor above 2.

It is NOT a containment boundary against a test that sets out to escape. On
the VM-proof path the command keeps real root; the limits below say what
that still allows. A runner is a disposable VM for that reason. Explicitly
OUT of contract:
- **Deliberate device access:** creating device nodes, mounting, loop or
  device-mapper setup, or driving an allowlisted device's I/O at the host.
- **Metadata changes through an inherited stdio descriptor (fd 0-2)** that
  the caller pointed at a host device or file. For example, `fchmod(1)` when
  stdout was redirected to the host's `/dev/null` changes the host inode,
  because the descriptor keeps its original mount. Recorded as a residual:
  #19124.
- **Device-filesystem aliases the host already had:** a devtmpfs or procfs
  mounted outside `/dev` or `/proc` is REFUSED (the run does not start), not
  isolated.
- **Production state reachable inside a pass-through is refused, not
  allowed.** The writable pass-through must be disjoint from the production
  state the overlay protects. Before a root run, `testguard-run.sh` scans
  the overlay-covered production trees (`/etc`, `/var/lib`, `/var/log`,
  `/run`; one filesystem each, depth 8) for a symlink whose resolved target
  lies inside a pass-through. An example is `/var/log/xpf ->
  /var/tmp/xpf-log` with `TMPDIR=/var/tmp`. Such a layout refuses the run
  (exit 2), naming the link. An accidental write through the link would
  otherwise reach the host file through the writable bind (Codex P1 on
  70ba89c39f).
- **Concurrent replacement of a validated path,** such as a symlink swapped
  between validation and use.

What the wrapper enforces on a root run:

- `/` itself is an overlay. Its lower layer is the host's root filesystem; its
  upper layer is a tmpfs that exists only in the run's mount namespace and is
  discarded at exit. The run then `pivot_root`s into the view and detaches the
  old root, so the host's root filesystem is attached nowhere in the run's
  namespaces. Every write, unlink, rename or chmod on it is copy-on-write,
  whatever path or directory symlink reached it. Tests still read the host's
  files and read back their own writes, in-process and from child processes.
- Every other mount in the host's table is placed by type, never left
  writable by omission:
  - A procfs anywhere but `/proc` (an alias such as `/srv/hostproc`, which
    would reach host processes' roots past the view) **refuses the run with
    exit 2**. This is checked first, before the pass-through and `/run`
    skips: a procfs chosen as a pass-through (`GOCACHE=/srv/hostproc`) used
    to be skipped as "the host's, by intent" and bound in writable (Codex P1
    on 468f7d2371).
  - So does a devtmpfs anywhere but `/dev`: a bind of the host's `/dev` at
    a chroot's `/srv/chroot/dev`, say. That is the host's device tree,
    later-created nodes included, so an ordinary open of a disk node there
    reaches the disk. The private `/dev` cannot cover it. It is checked
    before the same skips (Codex P1 on 26517e7917).
  - `/proc` and `/sys` are bound in recursively (pseudo filesystems).
    Storage mounted below them has its imported host copy DETACHED and is
    then overlaid, so no writable host mount sits beneath the view (Codex P1
    on 41dcb74e6d).
  - The host's `/dev` and everything mounted below it are not carried in;
    `/dev` is private (below).
  - `/run` gets its own overlay.
  - Any other storage mount (ext4, xfs, btrfs, tmpfs such as `/tmp`) is
    overlaid like `/`.
  - A filesystem overlayfs cannot take as a lower layer (vfat, as on
    `/boot/efi`; read-only media) is bound in **read-only**.
  - So does any other type (ramfs, network and FUSE filesystems, an
    automount outside `/proc`), and so does any setup failure.
  - Every overlay and read-only bind is mounted `nodev`, so a device node on
    the host's storage outside `/dev` cannot be opened in the view.
- **`/dev` is a private, minimal tree** (Codex P1 on 468f7d2371): a fresh
  `nodev` tmpfs holding only an allowlist. The previous design bound the
  host's `/dev` in and masked the block nodes present at setup. That was an
  enumeration: a node devtmpfs or udev creates LATER (loop, device-mapper,
  NVMe) appeared in the shared tree unmasked, and the mask's `find -xdev`
  skipped submounts. Now:
  - the character devices `null`, `zero`, `full`, `random`, `urandom`,
    `tty` and `net/tun` (when the host has it) are read-only binds of the
    host's nodes. A device's reads and writes ignore the read-only flag;
    chmod, chown and utimes on the host inode do not go through;
  - `/dev/pts` is a fresh `devpts` instance, and `/dev/ptmx` links to its
    `ptmx`, so a test's pty is allocated there and not in the host's
    instance;
  - `/dev/shm` is a fresh tmpfs;
  - `/dev/fd`, `stdin`, `stdout` and `stderr` are the usual `/proc/self/fd`
    links.

  No block node is carried, and `nodev` makes any node created in `/dev`
  later, by anyone, unopenable. Everything else is absent: `kvm`, `mqueue`,
  `hugepages`, `kmsg`, `log`, the `loop-control` and `mapper/control`
  devices that can create block devices, and the watchdog. This applies on
  BOTH paths: on the user-namespace path the namespace's root is kuid 0,
  which could open a host disk read-write (R19 confirmed `/dev/sda2` opens
  O_RDWR there). The allowlist is what a full root `pkg/daemon` run needs
  (`docs/log/19084.md`).
- The only writable host storage is a pass-through allowlist, bound in from
  the host and mounted `nodev`: the checkout, the `TMPDIR` scratch, and Go's
  `GOCACHE`, `GOMODCACHE` and `GOTMPDIR` (from the environment or `go env`).
  Permission to write build files is not permission to open a device node
  that sits among them (Codex P1 on 26517e7917). Build
  output and `t.TempDir()` therefore land on disk, not in the tmpfs upper. A
  pass-through that would expose a system tree refuses the run, before
  anything is created (the `TMPDIR` scratch, which is created first of all,
  is checked before that creation too, Codex P2 on 468f7d2371). What gets
  created is the VALIDATED canonical path, not the caller's spelling:
  `mkdir -p /etc/x/../../var/tmp` would create `/etc/x` while it walks,
  although the path normalizes to an allowed `/var/tmp` (Codex P2 on
  26517e7917). The checks are:
  - a top-level root itself (`/`, `/home`, `/root`, `/srv`, `/opt`, `/var`,
    `/mnt`, `/media`);
  - anything at or below `/etc`, `/usr`, `/boot`, `/bin`, `/sbin`, `/lib*`,
    `/var/lib`, `/var/log`, `/proc`, `/sys`, `/dev` or `/run` (R19 F4).

  Below `/home`, `/root` or `/var/tmp` is allowed (a module cache in a home,
  `/root/.cache/go-build`), and so is a `/tmp` scratch.
- The caller's working directory is re-entered inside the view (a refusal if
  it is not reachable there), and every inherited descriptor above 2 is
  closed before the command runs, so neither a cwd nor a descriptor opened on
  the host before the view existed can reach host storage (Codex F2).
- The effective UID is resolved once and validated: an `id` that fails,
  prints nothing or disagrees with the shell's EUID refuses the run (exit 2)
  instead of running it as if unprivileged (Codex F3).
- At exit the run prints the tmpfs upper's peak use (sampled every second).
  A full `pkg/daemon` root run peaked at 112 KiB (three runs, 2026-11-13,
  `docs/log/19084.md`): with the build and `t.TempDir()` on the
  pass-through, only stray writes land there.

Its limits:

- **`/sys`, global sysctls and other kernel state are not virtualised.**
  sysfs, `/proc/sys` outside the network namespace, cgroupfs and bpffs are
  the host's, and a root test that writes them changes the host. So is the I/O of
  the allowlisted character devices behind their read-only binds. Only the network namespace is private,
  and so are `/dev`'s own tree, its devpts and its `/dev/shm`.
- **IPC with host daemons is not blocked.** The view makes host files
  copy-on-write; it installs no socket policy. A pathname socket in a lower
  layer (for example below `/run`) may still connect to the host daemon that
  owns it (not measured here), and the VM proof still authorises the real
  `systemctl` shim.
- **Host submounts below `/run` read as empty directories** inside the view
  (`/run/user/<uid>`, `/run/credentials/*`, `/run/incus_agent`, ...): `/run`'s
  overlay has only the `/run` tmpfs as its lower layer (R18 R3). A test must
  not depend on them.
- **The VM-proof path keeps real root** (for the BPF and memlock legs), so
  a command there that sets out to do it can:
  - unmount or remount the view's mounts: detach an overlay, or remount a
    read-only bind (a vfat mount, a character-device bind) read-write or
    without `nodev` (R19 F2);
  - create a device node (or a new loop device) and mount a host disk;
  - enter a host namespace through `/proc` once it has unmounted its own;
  - write `/sys` and global sysctls (as on either path);
  - talk to host daemons (as on either path).

  These are EXCLUDED from the contract, not claimed to be impossible by
  accident: ordinary code can invoke a host daemon or write a global setting
  without meaning to, and nothing here stops it. The host's root filesystem
  is not attached in the view, so a detach alone exposes nothing. After the
  command, `testguard-run.sh` checks that the run's namespace still has the
  testguard overlay at `/`, and fails the run otherwise (R18 R1). That is
  detection of the simplest case only. On the user-namespace path the
  inherited mounts are locked, and creating a device node needs a capability
  that path does not have.
- **Copy-up changes some filesystem semantics** relative to a plain filesystem
  (#19102). Measured inside the root view on `tcp:xpf-testrunner2` (kernel
  `7.2.15+deb14-amd64`, `overlay.redirect_dir=N`, `index=N`, `metacopy=N`,
  `xino_auto=N`, `docs/log/19102.md`):

  | Case | Measured result in root view |
  |---|---|
  | Sibling file rename within `/` overlay (lower regular file & upper regular file) | `OK` — lower file copies up transparently and keeps its overlay `st_dev:st_ino`; host lower file stays untouched |
  | Lower-directory rename within `/` overlay (both non-empty and empty lower dirs) | `EXDEV` (18) — `testguard-root-view.sh` does not enable `redirect_dir`; renaming an upper (newly created) directory returns `OK` |
  | Cross-overlay rename (`/` → `/tmp`, `/` → `/run`, `/tmp` → `/run`, `/` → `/dev/shm`) | `EXDEV` (18) — `/`, `/run`, `/tmp`, and `/dev/shm` are separate mounts |
  | `inotify` watches (`IN_ALL_EVENTS`) inside the view on a lower file or lower dir across copy-up | Follows copy-up — first copy-up write, subsequent writes, `chmod`, and new files deliver `IN_OPEN`/`IN_MODIFY`/`IN_CLOSE_WRITE`/`IN_ATTRIB`/`IN_CREATE` (watches attach to the overlay `ovl_inode`) |
  | Retained open reader (`O_RDONLY`) FD across copy-up | Plain `read()` after `lseek(0)` sees the copied-up bytes (`ovl_read_iter` resolves the upper file) and keeps the same overlay `st_dev:st_ino`; **`mmap(MAP_SHARED, PROT_READ)` established before copy-up does NOT follow copy-up** and stays pinned to the stale lower page cache |
  | Two-process `flock` and `fcntl` (`F_SETLK`) locks, both processes inside the view | Contends (`EAGAIN`) in all cases — lower-vs-lower (`O_RDONLY`), lower holder (`O_RDONLY`) vs contender opening `O_RDWR` (triggering copy-up), and upper-vs-upper (locks attach to the shared overlay `ovl_inode`) |
  | Two-process `flock` and `fcntl` (`F_SETLK`) locks, host holder on lower inode vs contender inside the view | **No exclusion** (`ACQUIRED` inside the view while the host holds `LOCK_EX`/`F_WRLCK`, even when a second host process blocks with `EAGAIN`) — holds both before copy-up (`O_RDONLY`) and when opening `O_RDWR` (triggers copy-up), because the view's overlay `ovl_inode` is a distinct VFS inode from the host lower inode |

  Keep any test that relies on host-equivalent semantics (renaming a pre-existing
  directory, cross-tree rename, `mmap(MAP_SHARED)` coherence across writes, or
  lock exclusion with a host process) on a private fixture (such as `t.TempDir()`,
  which lives on the writable pass-through filesystem rather than an overlay).

`XPF_TESTGUARD_NO_VM_PROOF=1` makes `testguard-run.sh` ignore the VM proof
and take the user-namespace path. It can only lower privilege, so it is
honoured from any caller. The overlay selftest uses it instead of deleting
the runner's shared proof, which it never touches (R19 F3). Its VM-proof
cases run only on a runner that is already marked, as `make vm-test-root`
does first.

pkg/daemon's TestMain redirects stay as defence in depth (they keep non-root
runs off production paths too), including the no-redirects capture, event
mode's security log (Codex B1/B2), and the #19102 shadow-utils guard that
refuses real system account tools (`useradd`, `usermod`, `userdel`, `chpasswd`,
`passwd`, ...) in ordinary `pkg/daemon` runs (leaving real shadow-utils solely
to the `-tags functional1944` functional test). The residue snapshot above stays as the
detector; on a root run it should report nothing. Non-root runs are
unchanged: they cannot write the host's system trees. `make vm-test-root`
runs `make test-testguard-overlay`
(`scripts/testguard-overlay-selftest.sh`), which drives both root paths with
stand-in commands: seeds in `/etc`, `/var/lib`, `/srv`, `/opt`, `/root` and
`/tmp` stay byte-, mode- and mtime-identical on the host while the command
sees every change; so does a symlinked directory's target; a relative write
from a host cwd stays private; inherited descriptors are closed; a write
under `TMPDIR` does reach the host; a disposable vfat fixture, proven
writable first, is read-only; `/dev` is the private nodev tmpfs with only
the allowlisted devices, and every overlay is nodev; a block node the host
creates AFTER the view is built is not visible in it; a block node created
inside the view's `/dev`, or kept on host storage outside `/dev`, cannot be
opened, and neither can one already in a writable pass-through (each with
a host-side open as the positive control); the allowlisted devices work while
the host inode cannot be changed; `/dev/pts` and `/dev/shm` are fresh
instances; a failing `id`, an unplaceable mount, a procfs or devtmpfs alias
(also as a pass-through) and a `TMPDIR` below `/etc` each refuse the run, the
last without creating it; a `TMPDIR` or `GOCACHE` spelled through
`/etc/<x>/../..` runs without creating `/etc/<x>`; a detach of the view fails a
VM-proof run; and on a non-VM the selftest refuses before touching anything.

Because those cells now run, `pkg/daemon` under testguard takes longer: about
4 more minutes, measured at 691 s at runner load 4-8. `pkg/dataplane/userspace`
can also cross 600 s on a loaded runner (in #19099, heavy parallel cells such
as `TestOwnerRGExportStreamsSixteenWorkerWindow16515` at 400 s and
`TestStatusStalledHelperIsSilence18293` at 144 s pushed full-package runs past
10 minutes). Both exceed go test's 10-minute default `-timeout`, which aborts
the package mid-run like a panic. The make legs pass `GOTEST_TIMEOUT` (60m,
#18778). Any hand-run `testguard-run.sh go test` of a full package (such as
`./pkg/daemon/`, `./pkg/config/`, or `./pkg/dataplane/userspace`) needs an
explicit `-timeout` (e.g. `-timeout 20m` or `-timeout 60m`) too.

### The go-skip census, and the thing it found

`make go-skip-census` counts skip call sites into four **named** buckets and
ratchets each against a floor in `scripts/go-skip-census.floors`. It reds in
both directions: a growth is a subject the suite stopped examining, and a
shrink is good news that must be banked, because a loose floor is exactly that
much room for the next regression to hide in.

The buckets are the point:

- **`priv-absent`** — shed when privilege is absent (40 at last census).
- **`priv-present`** — shed when privilege is **present** (10). This direction
  is why the split exists: **no single run examines all 50.** Running the suite
  as root does not close the gap, it swaps which subjects go unexamined — and
  folded into one "root-gated" total that is invisible, making the obvious
  remedy look like a fix when it is a trade.
- **`other`** — environment-, tool- and fixture-gated skips.
- **`unparsed`** — sites the census counted but could not classify:
  `t.SkipNow()` (no message by construction) and non-literal messages. It is a
  **reported** bucket with its own floor, deliberately, rather than a silent
  drop. A census that quietly shrinks its own population is blind exactly where
  somebody wrote something unusual, and "unusual" correlates with "worth
  looking at" — the #9088 lesson, applied ahead of time.

It does **not** judge whether a skip is justified. There is no marker
convention on Go skips, so such a verdict would be a guess off message prose,
and a census whose verdict is a guess trains people to argue with it.

### CI does not run the packet gates

`.github/workflows/test.yml` runs the commands listed in
[`ci-gate-contract.md`](ci-gate-contract.md); the packet-level gates above
remain developer-invoked.

Other stale no-CI references are tracked in #12632.

## Build & Deploy Workflow

```bash
# Legacy/full build (BPF codegen + Go binary)
make generate && make build

# Primary userspace dataplane helper
make build-userspace-dp

# Run unit tests — Go suite AND Rust userspace-dp cargo suite (#4006).
# A Rust dataplane regression fails `make test`. `make test-go` /
# `make test-rust` run one leg; the Rust leg needs cargo (~minutes).
# test-rust reports every failure (#19133): its release leg runs with
# --no-fail-fast, so every userspace-dp test target reports, and every leg
# runs even after a red one; the last line names each failed leg and exits
# nonzero (`make test-rust-leg1-lib` pins both).
make test

# Deploy to Incus VM
make test-deploy    # build -> push -> install -> restart

# Monitor
make test-logs      # journalctl -n 50
make test-journal   # journalctl -f (follow)
make test-status    # instance + service + network info
```

### Permission Issues
If `incus` commands fail: `sg incus-admin -c "make test-deploy"`

### Remote CLI Access
```bash
# Interactive
incus exec xpf-fw -- cli

# Non-interactive (pipe commands)
printf 'show security flow session\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# Via sg if needed
printf 'show ...\nexit\n' | sg incus-admin -c 'incus exec xpf-fw -- cli' 2>/dev/null
```

---

## Performance Testing

### Throughput Benchmarks

**iperf3 between host and VM (cross-zone):**
```bash
# Start server on host (listening on untrust network)
iperf3 -s -B 10.0.2.1

# Run from trust-host container or host trust interface
# 4 parallel streams, reverse mode, 30 seconds
iperf3 -c 10.0.2.1 -P 4 -R -t 30

# Or via DMZ network
iperf3 -c 10.0.30.100 -P 4 -R -t 30
```

**Results (Feb 2026):**
| Configuration | Throughput | Notes |
|--------------|-----------|-------|
| All generic XDP | ~6.8 Gbps | baseline, all interfaces SKB mode |
| bpf_printk enabled | ~3 Gbps | 55%+ CPU wasted on trace output |
| Per-interface native XDP | ~25 Gbps | virtio native, iavf generic |
| During hitless restart | ~25 Gbps | zero drop across 3 restarts |
| Virtio-net 8xBBR (baseline) | ~12.1 Gbps | CUBIC congestion, no GRUB tuning |
| Virtio-net 8xBBR (GRUB only) | ~14.7 Gbps | init_on_alloc=0 + hardened_usercopy=off |
| Virtio-net 8xBBR (GRUB+tc) | ~15.6 Gbps | + tc bridge bypass on host |

**Host GRUB tuning (applied to both host AND VM):**
- `init_on_alloc=0` — disables Debian's `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` (~20% CPU from `clear_page_erms`)
- `hardened_usercopy=off` — disables `CONFIG_HARDENED_USERCOPY_DEFAULT_ON` (~18% host CPU from `__check_object_size`)
- `mitigations=off` — disables Spectre/Meltdown mitigations (perf testing only)
- **BBR congestion control:** 12.1 Gbps vs 6.4 Gbps with CUBIC through virtio-net firewall

### CPU Profiling

**How to profile:**
```bash
# On VM: record 30 seconds of perf data during iperf3
incus exec xpf-fw -- perf record -a -g -F 99 -- sleep 30

# Copy perf.data to host
incus file pull xpf-fw/root/perf.data ./perf.data

# Analyze
perf report --no-children --sort=dso,symbol
```

**Perf profile (generic XDP, 4-stream iperf3):**
```
 8.1%  memcpy_orig          (SKB linearization for generic XDP)
 8.1%  memset_orig          (SKB head expansion for generic XDP)
 4.1%  pv_native_safe_halt  (CPU idle)
 3.8%  spin_unlock          (dev_map_generic_redirect)
 3.0%  clear_page_erms      (virtio RX page alloc)
 2.8%  htab_map_hash        (BPF hash map lookups)
 2.7%  xdp_main_prog        (entry point)
 2.5%  read_tsc             (conntrack ktime)
 2.1%  lookup_nulls_elem_raw (hash element traversal)
 2.0%  iavf_xmit_frame      (SR-IOV TX)
 1.7%  xdp_forward_prog     (forwarding stage)
 1.6%  csum_partial         (TX checksum)
 1.5%  xdp_conntrack_prog   (session lookup)
 1.1%  xdp_zone_prog        (zone + FIB lookup)
 1.0%  xdp_nat_prog         (NAT translation)
```

**Key insight:** BPF programs total ~10% CPU. Generic XDP infrastructure adds ~16%. FIB lookup is 0% (cached in session entries after first packet).

### Performance Optimizations Applied (in order)

1. **Disable bpf_printk** (`e104112`): 55%+ CPU → negligible. Always remove debug tracing for production.

2. **Reduce memset/memcpy** (`299a536`): Minimized per-packet metadata clearing. Only zero fields actually used, not entire scratch struct.

3. **FIB result caching** (`144a3c2`): Cache `fwd_ifindex`, `fwd_dmac`, `fwd_smac` in session entries. Skip `bpf_fib_lookup` on established flows. (Skip on TCP SYN to get fresh FIB for new connections.)

4. **Per-CPU NAT port partitioning** (`7aa77f0`): Eliminate cross-CPU contention on NAT port counters.

5. **Per-interface native XDP** (`f9edb92`): virtio-net interfaces use native XDP (driver mode), iavf uses generic. `redirect_capable` map tells xdp_forward which mode each interface supports.

---

## Legacy eBPF Hitless Restart Testing

### What It Tests
Daemon restart with zero session loss and zero packet loss via legacy BPF
map/link pinning.

### Prerequisites
- Stateful maps pinned to `/sys/fs/bpf/xpf/`
- XDP/TC links pinned to `/sys/fs/bpf/xpf/links/`
- Non-destructive SIGTERM shutdown (no route/DHCP/VRF cleanup)

### Test Procedure
```bash
# 1. Verify clean pinned state
sg incus-admin -c 'incus exec xpf-fw -- ls -la /sys/fs/bpf/xpf/'
sg incus-admin -c 'incus exec xpf-fw -- ls -la /sys/fs/bpf/xpf/links/'

# 2. Start long-running iperf3 (from host, cross-zone through firewall)
iperf3 -c 10.0.30.100 -P 4 -R -t 60 &

# 3. While iperf3 is running, restart daemon multiple times
sg incus-admin -c 'incus exec xpf-fw -- systemctl restart xpfd'
sleep 5
sg incus-admin -c 'incus exec xpf-fw -- systemctl restart xpfd'
sleep 5
sg incus-admin -c 'incus exec xpf-fw -- systemctl restart xpfd'

# 4. Verify iperf3 completes without errors
# Expected: consistent throughput, no retries, no stuck streams

# 5. Verify sessions survived
printf 'show security flow session\nexit\n' | \
  sg incus-admin -c 'incus exec xpf-fw -- cli' 2>/dev/null
```

### Success Criteria
- iperf3 throughput stays consistent (no drops to zero)
- No "connection reset" or "broken pipe" errors
- Sessions visible in CLI after restart
- No "stuck" parallel streams (all 4 should report similar throughput)

### Verified Results (Feb 2026)
- 3 restarts during 40-second iperf3: 25.3 Gbps average, zero drops
- Sessions survived all restarts
- No stuck streams

### Failure Modes (Before Fixes)
1. **Streams stuck at 0 bps:** Routes removed during shutdown → FIB lookup fails → packets dropped
2. **DHCP addresses lost:** DHCP context cancellation removes IPs → interface has no address
3. **Brief deny-all window:** Programs replaced before policies loaded → default-deny drops everything for ~100ms

### How Pinning Works

**Map pinning:**
```
/sys/fs/bpf/xpf/
├── sessions          # IPv4 conntrack (survives restart)
├── sessions_v6       # IPv6 conntrack (survives restart)
├── dnat_table        # Reverse DNAT mappings (survives restart)
├── dnat_table_v6     # IPv6 reverse DNAT (survives restart)
├── nat64_state       # NAT64 session state (survives restart)
└── nat_port_counters # SNAT port tracking (survives restart)
```

**Link pinning:**
```
/sys/fs/bpf/xpf/links/
├── xdp_3             # XDP link for ifindex 3 (enp6s0)
├── xdp_4             # XDP link for ifindex 4 (enp7s0)
├── xdp_5             # XDP link for ifindex 5 (enp8s0)
├── xdp_6             # XDP link for ifindex 6 (enp9s0)
├── xdp_7             # XDP link for ifindex 7 (enp10s0f0)
├── tc_3              # TC link for ifindex 3
├── tc_4              # ...
├── tc_5
├── tc_6
└── tc_7
```

**Restart flow (legacy eBPF path, retired in #1476):**

The flow below describes the pre-#1476 daemon-restart behaviour for the
legacy XDP/TC dataplane. After the mechanical source removal, the
userspace dataplane (`userspace-dp`) handles restart via shim-only
loading (`loadUserspaceShimObjects`) and userspace-side session-state
preservation. Kept here as historical reference.

1. SIGTERM → close Go FD handles (pinned links/maps stay in kernel)
2. New daemon starts → `loadAllObjects()` reuses pinned maps (sessions preserved)
3. `AttachXDP()` loads pinned link → `link.Update(newProg)` atomically replaces program
4. Config recompiled → all maps repopulated → then program replacement happens
5. Existing sessions continue uninterrupted

**Full teardown:**
```bash
incus exec xpf-fw -- xpfd cleanup
# Removes /sys/fs/bpf/xpf/ recursively + clears FRR routes
```

---

## Debugging Techniques

### When an instrument answers "nothing", ask whether it means "I cannot see"

The failure below has now bitten five separate investigations in this repo, and
it is worth naming as a class before the individual instances.

**An instrument that cannot observe something usually reports a well-formed,
plausible negative** — zero rows, zero packets, zero failures — with no error and
no "unavailable" marker. That negative is indistinguishable from a real one. And
it is most dangerous on exactly the investigations where a negative is the
expected finding, because there it reads as confirmation.

The instances so far:

| instrument | reported | actually meant |
|---|---|---|
| `tcpdump` on `ge-*-0-1` / `ge-*-0-2` (#7770) | 4-14 frames of 15 sent | AF_XDP consumes packets before the `AF_PACKET` tap; it saw nothing |
| `show security policies hit-count` (#7776) | `0 packets / 0 bytes` on every row | the surface is not fed on this path; policies were matching |
| packet capture across an RG failover (#6934) | "zero unsolicited NAs reach the wire" | measured on a redundancy group that never transitioned |
| a mutation harness (#6937 v1) | marker checked, then probed anyway | the lever had not applied; the probe measured the unchanged config |
| the struct auditor's own Rust scanner (#6937) | no row for `ForwardingState` | an unhandled `pub(in path)` visibility prefix made it invisible |

The last one is the most instructive: it was the blind spot of a tool built to
find blind spots, and neither of its two defects was visible in its own output.
What exposed them was a field count someone else had measured independently.

**What actually helps, in order of strength:**

1. **A positive control from OUTSIDE the instrument.** Prove the instrument can
   see a thing you know is there before believing it when it sees nothing. The
   `ForwardingState` bugs were caught only by an externally-stated count; the
   #6934 capture was believed for two rounds because nothing external contradicted
   it.
2. **A marker check that GATES rather than annotates.** #6937's first harness
   verified that its config lever had applied and then ran the probe regardless.
   A check whose result does not stop the next step is decoration.
3. **Make "could not see" a distinct outcome from "saw nothing".** Prefer an
   instrument that errors, or that reports coverage alongside its result, over one
   that renders a clean zero. Where the instrument cannot be changed, write the
   blind spot down beside it — as the AF_XDP section below does.
4. **State a negative as "not measured", not "no evidence found."** They license
   different conclusions, and only the second is a finding.

> Whether this belongs in `docs/engineering-style.md` — which is an
> agent-behaviour contract rather than an operations guide — is a call for the
> repository owner. It is recorded here, next to the concrete instances, so it is
> usable either way.

### Packet capture is BLIND on the AF_XDP data interfaces (#7770)

**`tcpdump` on `ge-*-0-1` / `ge-*-0-2` of the loss userspace cluster does not see
forwarded traffic.** Those interfaces run native XDP with AF_XDP, so the Rust
dataplane consumes packets in userspace and the kernel's `AF_PACKET` tap — which
is what `tcpdump` binds — never sees them.

**This fails in the dangerous direction: the blindness is indistinguishable from
packet loss.** A capture returns a frame count far below what was sent, which on
an investigation that is *about* dropped packets reads as confirmation. Measured
during #7770: a four-hop capture across a manual failover returned 4-14 frames
against 15 echo requests, and every ICMP frame it did catch was the cluster's own
`id 0, seq 0` probe traffic rather than the packets under test.

The same shape sent #6934 down a wrong path for two rounds — its "zero unsolicited
NAs on the wire" was an absence produced by measuring the wrong thing, not by the
system. **Treat a low capture count on these interfaces as "the instrument did not
see it", never as "the packet was not sent".**

What DOES observe this traffic:

| instrument | sees AF_XDP traffic | notes |
|---|---|---|
| `show security flow statistics` | **yes** | dataplane's own counters: `Packets dropped`, `Policy deny`, `Screen drops`, `NAT allocation failures`, `Sessions created`. Diff it around a single probe, with a control run, to attribute a drop to a node and a category |
| `POLICY_DENY` journal lines on the node | **yes** | carries `src`/`dst`/`ingress_zone`/`egress_zone`/`policy_id`, which is what identifies *which direction* of a flow was dropped |
| `show security flow session` | **yes** | whether a session exists on that node at all |
| `tcpdump` on the LAN host / containers | yes | ordinary NICs, no XDP — capture at the *ends* rather than on the firewall's data interfaces |
| `tcpdump` on the firewall's `ge-*-0-1` / `ge-*-0-2` | **NO** | see above |
| `show security policies hit-count` | **no** (observed) | reported `0 packets / 0 bytes` on every row including permit policies carrying live traffic, before and after a probe (#7770). Do not use it to confirm a policy fired |

Capturing on the **fabric parent** (`ge-*-0-0`) and on the peer's interfaces has the
same limitation wherever those carry AF_XDP traffic. Capture at the traffic's
endpoints (LAN host, target container) when you need frames, and use the counter
surfaces for anything crossing the firewall.

### BPF Program Verification
```bash
# Check attached BPF programs
incus exec xpf-fw -- bpftool net show

# Check pinned maps
incus exec xpf-fw -- ls -la /sys/fs/bpf/xpf/

# Dump map contents (e.g., sessions)
incus exec xpf-fw -- bpftool map dump pinned /sys/fs/bpf/xpf/sessions
```

### Session Inspection
```bash
# Via CLI
printf 'show security flow session\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# Filter by source
printf 'show security flow session source-prefix 10.0.1.0/24\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
```

### Route Verification
```bash
# FRR routes
incus exec xpf-fw -- vtysh -c 'show ip route'
incus exec xpf-fw -- vtysh -c 'show ipv6 route'

# Kernel routes (should match FRR)
incus exec xpf-fw -- ip route show
incus exec xpf-fw -- ip -6 route show

# Via CLI: all routes, by VRF, by protocol, by prefix
printf 'show route\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
printf 'show route table vrf-dmz-vr\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
printf 'show route protocol static\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
printf 'show route 10.0.1.0/24\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
```

### XDP Mode Verification
```bash
# Check XDP attachment mode per interface
incus exec xpf-fw -- ip link show | grep -A1 xdp

# Or via bpftool
incus exec xpf-fw -- bpftool net show
```

### Counter Inspection
```bash
# Global counters via API
incus exec xpf-fw -- curl -s http://127.0.0.1:8080/api/stats | jq .

# Prometheus metrics
incus exec xpf-fw -- curl -s http://127.0.0.1:8080/metrics | grep xpf

# Flow statistics via CLI
printf 'show security flow statistics\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# Policy hit counts (with optional zone filter)
printf 'show security policies hit-count\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
printf 'show security policies hit-count from-zone trust to-zone untrust\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# Firewall filter hit counters
printf 'show firewall\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# NAT statistics
printf 'show security nat source summary\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
printf 'show security nat destination summary\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# Dataplane buffer utilization
printf 'show system buffers\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
```

### Session Management
```bash
# Clear all sessions
printf 'clear security flow session\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# Clear filtered sessions
printf 'clear security flow session source-prefix 10.0.1.0/24\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
printf 'clear security flow session protocol tcp\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
printf 'clear security flow session destination-prefix 10.0.2.102/32 protocol udp\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# Clear policy counters
printf 'clear security policies hit-count\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null

# Clear firewall filter counters
printf 'clear firewall all\nexit\n' | incus exec xpf-fw -- cli 2>/dev/null
```

### Common Issues

**"operation not supported" on XDP attach**
- Interface driver doesn't support native XDP
- Expected for iavf — falls back to generic automatically
- Check logs for `native XDP not supported, using generic mode`

**Session count drops to 0 after cleanup**
- Expected: `xpfd cleanup` removes all pinned state
- Restart daemon to recreate fresh state

---

## Network-Specific Notes

### Management Interface (enp5s0)
- `UseRoutes=false` in `/etc/systemd/network/enp5s0.network`
- Prevents DHCP default route from shadowing FRR-managed routes
- Still reachable via 10.0.100.0/24 connected route (for incus access)

### ARP Resolution with XDP
- `arping` uses PF_PACKET raw sockets — doesn't populate kernel ARP with XDP attached
- Use `ping` instead for proactive neighbor resolution
- Daemon runs periodic pings (every 15s) for DNAT pools, static NAT, gateways
- STALE ARP entries work fine with `bpf_fib_lookup` — only truly absent entries fail

### VLAN Handling
- WAN interface (wan0) uses VLAN 50 — tag pushed/popped by the active dataplane
- Configured via Junos `vlan-tagging` + `unit 50 { vlan-id 50; }`
- `vlan_iface_map` BPF map tracks VLAN ID per logical interface

### IPv6
- DHCPv6 on WAN gets global address (2001:559:8585:50::5/64)
- IPv6 default route via link-local gateway
- Router Advertisements managed via radvd on LAN interfaces
- NAT64 translation is native to the dataplane (no Tayga/Jool)

---

## cpumap (XDP Multi-CPU Distribution)

Implemented but disabled by default (`Manager.EnableCPUMap`). Cross-CPU cache miss overhead makes it slower than single-CPU processing on virtio-net:

| Configuration | Throughput | Notes |
|--------------|-----------|-------|
| No cpumap (default) | ~12.2 Gbps | Single CPU processes all 4 flows |
| cpumap enabled | ~3.8 Gbps | Cross-CPU cache misses dominate |

cpumap is only useful when a single CPU is genuinely saturated (40G/100G NICs).

**Key gotchas:**
- PROG_ARRAY owner incompatibility: separate array per attach type needed
- Must store map+prog references in Go to prevent GC from closing FDs

---

## Chassis Cluster HA Testing

### Prerequisites
```bash
# Cluster environment must be set up:
make cluster-init    # one-time: networks + profile
make cluster-create  # launch xpf-fw0, xpf-fw1, cluster-lan-host
make cluster-deploy  # build + push to both VMs
```

**Post-deploy node0-primary reassert (#4009, fail-closed in #6591).** Every
deploy path ends in `reassert_primary_node0`, which leaves node0 the primary
for EVERY redundancy group so downstream smoke (`apply-cos-config.sh`,
`test-failover`) starts from the documented steady state. It matters because
the loss userspace cluster runs `preempt=no`: if node1 holds a group when the
deploy finishes, nothing corrects it on its own, and node0 sits secondary at
priority 200 behind node1 at 100.

Per RG, on node0: **reset → transfer → reset**. `failover reset` alone clears
the manual-failover flag and never MOVES ownership — only
`request chassis cluster failover redundancy-group <rg> node 0` does. The
trailing reset clears the flag the transfer itself sets, which would otherwise
block the peer from electing during a later reboot leg.

**A refused transfer is re-sent (#12658).** node0 refuses a transfer for an RG
that is not takeover-ready (`RequestPeerFailover`), and one such window opens
in the middle of every reassert. Once RG1 lands on a freshly cut node0 that has
not yet proven XSK liveness, node0 is no longer an idle standby, so RG2 reads
`userspace XSK liveness not proven` until WAN RX proves it about 2s later. The
reassert used to send each transfer once and swallow the refusal. 3 of 4
rolling deploys on 2026-10-13 left RG2 on node1 that way, and with
`preempt=no` nothing moved it back. Every LAN→WAN flow then crossed the
generic-XDP fabric and stopped scaling at about 6 Gbps (#12655). The commit
wait now re-sends the transfer for every RG node0 does not own yet, on every
pass except the last. That keeps the #7771 rule: each transfer is followed by
a status read before its pin is cleared. The verify that follows is still the
verdict.

**It is fail-closed and dies rather than warning.** It retries the status read
across the post-deploy settle window (the daemon is still coming up; a reassert
issued ~20s after a deploy was measured not to take while the identical command
later did), then VERIFIES that node0 reads `primary` for every group and aborts
the deploy loudly if not. Before #6591 an unreadable status made it iterate
zero groups, warn, and return SUCCESS — so `DEPLOY_RC=0` with the cluster left
inverted, and the failure surfaced minutes later inside an unrelated smoke
target's preflight (`FATAL: fw0 is not primary`), where the natural first
hypothesis is that the change under test broke HA. That misdiagnosis cost two
gate cycles.

If a deploy aborts here, the cluster is left in whatever state the transfer
produced: read `show chassis cluster status` on both nodes before re-running,
and do NOT read the next smoke's failure as an HA regression.

The logic lives in `deploy-lib.sh` (`deploy_reassert_primary_node0`,
`deploy_reassert_node0_primary_ok`, `deploy_node_rgs_not_role`) so
`make test-deploy-lib` covers it against a mocked incus — no cluster required.

**The failover smoke names WHICH failure it hit (#7368).**
`test-failover.sh` used one exit code (2) for three different outcomes, so
`FO_RC=2` was read as "failover broke" when it meant "the cluster was never in
a testable state". The three are now distinct:

| outcome | signal |
|---|---|
| precondition not met | `FATAL[PRECONDITION]`, exit 2 |
| ownership and forwarding disagree | `FATAL[DIVERGENCE]`, exit 3 |
| a real assertion failed | the usual `FAIL` tally, exit 1 |

Two changes make that possible. The preflight primacy check now uses
`deploy_reassert_node0_primary_ok` — the same per-RG predicate the deploy
reassert uses — instead of `grep -q "node0.*primary"` over the whole status
output. Measured: `secondary` contains no `primary` substring, so that grep
was not wrong in the way it looks; it was **unscoped**, so a cluster with
node0 SECONDARY for RG0 and primary for RG1 satisfied it.

The **post-reboot rejoin** assertions kept that unscoped form until later, and
there it was worse than admitting a partial state. The check is an if/elif that
tries `grep -q "node0.*secondary"` first and `grep -q "node0.*primary"` second,
so a cluster that auto-preempted for RG1 while staying secondary for RG0 matched
the FIRST branch and reported PASS — leaving the elif that names the auto-preempt
regression unreachable in exactly the mixed case it was written for. Both roles
now use `deploy_node_role_every_rg_ok <node> <role>`, the generalisation of the
primacy predicate (which is now `deploy_node_role_every_rg_ok node0 primary` and
keeps its name, since that is the vocabulary the deploy path uses). A mixed state
is rejected by BOTH roles, so the phase falls through to its failure branch and
reports the partial preempt instead of passing.

The failback loop further down was already scoped — it greps inside
`grep -A1 "Redundancy group: $rg"` — so `grep -q "node0.*primary"` still appears
there legitimately. The selftest's wiring guard therefore tests SCOPED-NESS, not
the substring: it fires only on a role grep with no `Redundancy group:` scoping
on the same line. An earlier revision banned the substring outright, and a
control cell caught it reddening on exactly that legitimate shape.

And the session assertion now cross-references the two independent checks the
script already performed. Primacy is read from a field the node reports about
ITSELF; the session count is a real measurement; they were never compared. In
#6656 that meant a genuine ownership divergence (node0 primary with 1 session,
node1 carrying 33) surfaced as a session-count shortfall and was attributed to
the change under test. The peer count is read on the shortfall path only, and
`failover_ownership_verdict` (pure, in `deploy-lib.sh`, selftested) decides
between `diverged` and `nostream`. "The peer has sessions" is deliberately NOT
the discriminator — session sync means the peer legitimately holds some, so the
peer must be above `MIN_SESSIONS` while the reported primary is below it.

### VRRP State Verification
```bash
# Both nodes should agree: fw0=MASTER, fw1=BACKUP for all groups
printf 'show security vrrp\nexit\n' | sg incus-admin -c 'incus exec xpf-fw0 -- cli' 2>/dev/null
printf 'show security vrrp\nexit\n' | sg incus-admin -c 'incus exec xpf-fw1 -- cli' 2>/dev/null

# Verify VIPs only on primary (fw0)
sg incus-admin -c 'incus exec xpf-fw0 -- ip addr show ge-0-0-1.50' | grep '172.16.50.6'
sg incus-admin -c 'incus exec xpf-fw1 -- ip addr show ge-7-0-1.50' | grep '172.16.50.6'
# Expected: VIP only on fw0
```

### IPv6 VIP Reachability (`d03b29e`)
```bash
# Both VIPs must be reachable from host
ping -c 3 172.16.50.6           # IPv4 WAN VIP
ping -c 3 2001:559:8585:50::6   # IPv6 WAN VIP

# Verify no DAD issues
sg incus-admin -c 'incus exec xpf-fw0 -- ip -6 addr show ge-0-0-1.50' | grep 2001:559:8585:50::6
# Expected: "nodad" flag, NOT "dadfailed tentative"

# Verify FRR IPv6 route on correct sub-interface
sg incus-admin -c 'incus exec xpf-fw0 -- grep "ipv6 route" /etc/frr/frr.conf'
# Expected: "ipv6 route ::/0 fe80::50 ge-0-0-1.50 5"
sg incus-admin -c 'incus exec xpf-fw0 -- ip -6 route show default'
# Expected: "via fe80::50 dev ge-0-0-1.50" (NOT dev ge-0-0-1)
```

### Failover + Preemption Test
```bash
# Start continuous ping to VIP
ping 172.16.50.6 &

# Stop fw0 → fw1 should become MASTER within ~3.5s
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl stop xpfd'
# Expected: 3-4 lost pings, then recovery

# Verify fw1 is MASTER
sleep 5
printf 'show security vrrp\nexit\n' | sg incus-admin -c 'incus exec xpf-fw1 -- cli' 2>/dev/null

# Restart fw0 → preemption reclaims primary
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl start xpfd'
sleep 5
printf 'show security vrrp\nexit\n' | sg incus-admin -c 'incus exec xpf-fw0 -- cli' 2>/dev/null
# Expected: fw0=MASTER again
```

### Config Sync Test (`64bc9d5`)
```bash
# Forward: commit on primary → secondary receives
printf 'configure\nset routing-options static route 10.77.77.0/24 discard\ncommit\nexit\nexit\n' | \
  sg incus-admin -c 'incus exec xpf-fw0 -- cli' 2>/dev/null
sleep 3
printf 'show configuration routing-options | match 77\nexit\n' | \
  sg incus-admin -c 'incus exec xpf-fw1 -- cli' 2>/dev/null
# Expected: "route 10.77.77.0/24 discard;"

# Reverse: returning primary gets config from current primary
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl stop xpfd'
sleep 2
printf 'configure\nset routing-options static route 10.88.88.0/24 discard\ncommit\nexit\nexit\n' | \
  sg incus-admin -c 'incus exec xpf-fw1 -- cli' 2>/dev/null
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl start xpfd'
sleep 10
printf 'show configuration routing-options | match 88\nexit\n' | \
  sg incus-admin -c 'incus exec xpf-fw0 -- cli' 2>/dev/null
# Expected: "route 10.88.88.0/24 discard;" (synced from fw1)

# Cleanup
printf 'configure\ndelete routing-options static route 10.77.77.0/24\ndelete routing-options static route 10.88.88.0/24\ncommit\nexit\nexit\n' | \
  sg incus-admin -c 'incus exec xpf-fw0 -- cli' 2>/dev/null
```

### LAN RETH Connectivity (IPv4 + IPv6)
```bash
# IPv4
sg incus-admin -c 'incus exec cluster-lan-host -- ping -c 3 10.0.60.1'
# Expected: 3/3, <1ms RTT

# IPv6 (requires radvd + DHCPv6 running on primary)
sg incus-admin -c 'incus exec cluster-lan-host -- ping -c 3 2001:559:8585:cf01::1'
# Expected: 3/3, <1ms RTT

# Verify container got IPv6 via SLAAC/DHCPv6
sg incus-admin -c 'incus exec cluster-lan-host -- ip -6 addr show eth0'
# Expected: global address in 2001:559:8585:cf01::/64
```

### Hitless Forwarding Through Restart (IPv4 + IPv6)

Tests that transit traffic (SNAT'd through firewall) survives daemon restart with
minimal disruption on the legacy eBPF path. This validates the
`META_FLAG_KERNEL_ROUTE` BPF fallback path.

**Background:** After restart, FIB cache in session entries is stale. `bpf_fib_lookup`
returns LOCAL/NOT_FWDED until FRR reconverges. The BPF fix (`b0e7e33`) detects existing
sessions with failed FIB and routes them through conntrack → NAT → kernel forwarding
instead of dropping them or sending un-NAT'd packets to the kernel.

```bash
# IPv4: ping through SNAT from LAN to external host
sg incus-admin -c 'incus exec cluster-lan-host -- ping -c 30 -i 0.5 172.16.100.200' &

# After 5 seconds, restart primary
sleep 5
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl restart xpfd'

# Wait for completion — expect 28-29/30 received (1-2 lost, ~1s disruption)

# IPv6: ping gateway through restart
sg incus-admin -c 'incus exec cluster-lan-host -- ping -c 30 -i 0.5 2001:559:8585:cf01::1' &
sleep 5
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl restart xpfd'
# Same expectation: 1-2 packets lost during ARP/NDP warmup
```

**Why only 1-2 packets lost:**
1. BPF programs are pinned — they keep processing packets during restart
2. Existing sessions in pinned maps are preserved
3. META_FLAG_KERNEL_ROUTE lets stale-FIB packets use kernel routing
4. ARP/NDP warmup on VRRP MASTER transition resolves neighbors in ~50ms
5. FRR reconverges routes in ~1-2s, then XDP direct forwarding resumes

**Full failover test (stop primary, secondary takes over):**
```bash
sg incus-admin -c 'incus exec cluster-lan-host -- ping -c 60 -i 0.5 10.0.60.1' &
sleep 5
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl stop xpfd'
# Expected: 3-5 packets lost during VRRP Master-down timer (~3.5s)
sleep 15
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl start xpfd'
# Expected: 3-5 more packets lost during preemption back
```

### ConfigDB Bootstrap After Config Changes

The daemon loads from `.configdb/active.json`, NOT from the text `.conf` file.
If you modify `ha-cluster.conf` and redeploy, the daemon ignores the new text
because the DB already exists. Force re-bootstrap:

```bash
sg incus-admin -c 'incus exec xpf-fw0 -- rm /etc/xpf/.configdb/active.json'
sg incus-admin -c 'incus exec xpf-fw1 -- rm /etc/xpf/.configdb/active.json'
sg incus-admin -c 'make cluster-deploy'
```

### Full Cluster Validation Sequence
Run after any VRRP/cluster/config-sync changes:
```bash
sg incus-admin -c 'make cluster-deploy' && sleep 10
printf 'show chassis cluster status\nexit\n' | sg incus-admin -c 'incus exec xpf-fw0 -- cli' 2>/dev/null

# IPv4 VIPs
ping -c 3 172.16.50.6
sg incus-admin -c 'incus exec cluster-lan-host -- ping -c 3 10.0.60.1'

# IPv6 VIPs
ping -c 3 2001:559:8585:50::6
sg incus-admin -c 'incus exec cluster-lan-host -- ping -c 3 2001:559:8585:cf01::1'

# Failover + recovery
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl stop xpfd'
sleep 5 && ping -c 3 172.16.50.6 && ping -c 3 2001:559:8585:50::6
sg incus-admin -c 'incus exec xpf-fw0 -- systemctl start xpfd'
sleep 5 && ping -c 3 172.16.50.6 && ping -c 3 2001:559:8585:50::6
```

---

## Legacy eBPF Feature Caveats

These config fields are parsed and compiled to BPF maps but NOT checked in BPF programs:

| Field | BPF Struct | Status |
|-------|-----------|--------|
| `power_mode_disable` | `flow_config` | Placeholder — no BPF logic |
| `gre_accel` | `flow_config` | Placeholder — GRE acceleration not implemented |
| `pre-id-default-policy` | Not in BPF | Requires application identification (not implemented) |

These config features are parsed in Go but never used at runtime:

| Feature | Where Parsed | Status |
|---------|-------------|--------|
| `rib-groups` | compiler.go:1971-2011 | Parsed, not passed to FRR |
| `SamplingInput/Output` | compiler.go:1028-1074, exporter.go | Wired: per-zone sampling direction filters flow export |
| `LogConfig.Mode` | compiler.go:1591 | Parsed, stream mode always used |
| `WebMgmt interface binding` | compiler.go:3343-3360 | Parsed, servers always bind to localhost |
