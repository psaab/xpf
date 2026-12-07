# XSK Zero-Copy Rebind Test

Standalone AF_XDP reproducers used to isolate a zero-copy rebind bug from the
xpfd dataplane. They load their **own** minimal XDP redirect program
(`xdp_pass_redirect.c`), bind an AF_XDP socket, receive for a few seconds, cycle
the link, rebind, and compare receive counts.

Status: Inconclusive — cannot fully isolate from the xpfd daemon (the daemon's
status loop overwrites the xskmap/binding entries while co-resident). Retained as
diagnostic tooling.

## Tools

| File | Binary | AF_XDP path |
|------|--------|-------------|
| `libbpf_xsk_test.c` | `libbpf-xsk-test` | libbpf `xsk_socket__create` |
| `libbpf_xsk_shared_test.c` | `libbpf-xsk-shared-test` | libbpf `xsk_socket__create_shared` (owner + secondary) |
| `main.rs` | `xsk-rebind-test` | `xdpilone` (pure-Rust AF_XDP) |

## Build

```bash
make                 # builds the two C tools with -Wall -Wextra -Werror
cargo build --release   # builds the Rust tool (xsk-rebind-test)
make regen-obj       # rebuild xdp_pass_redirect.o from source (see below)
```

The XDP object is **compiled into** every binary — the C tools embed it through a
generated header (`xdp_pass_redirect_obj.h`, produced by `xxd -i`), the Rust tool
via `include_bytes!`. It is loaded with `bpf_object__open_mem` and never read from
a filesystem path. If a newer `elfutils`/`libbpf` rejects the committed
`xdp_pass_redirect.o`, refresh it with `make regen-obj` (needs `clang` with the
BPF target; the arch include dir supplies `<asm/types.h>`).

## Run (root, against a live interface)

```bash
# Default mode: external peer injects UDP/L2 frames containing "xsk-test-probe"
sudo ./libbpf-xsk-test <iface> <queue> [copy|zerocopy] [--duration-secs <secs>]
sudo ./libbpf-xsk-shared-test <owner-iface> <owner-queue> \
        [<secondary-iface> <secondary-queue>] [copy|zerocopy] [--duration-secs <secs>]
sudo ./xsk-rebind-test <iface> <queue> [--copy] [--duration-secs <secs>]

# Peer-netns mode (e.g. veth pair across two namespaces):
sudo ./xsk-rebind-test <iface> <queue> --copy \
        --peer-netns <peer-ns> --probe-target <dut-ipv4> [--probe-port 9999]
sudo ./libbpf-xsk-test <iface> <queue> copy \
        --peer-netns <peer-ns> --probe-target <dut-ipv4> [--probe-port 9999]
sudo ./libbpf-xsk-shared-test <owner-iface> <owner-queue> copy \
        --peer-netns <peer-ns> --probe-target <dut-ipv4> [--probe-port 9999]
```

Exit codes: `0` PASS, `1` FAIL, `2` INCONCLUSIVE (the link DOWN/UP cycle did not
run, so the rebind phase was skipped).

> **Probe injection requirement (#6898 / #19574):** none of the tools generate
> self-addressed local traffic — Linux routes local-owned IPv4 destinations via
> `RTN_LOCAL` onto loopback, so local sends never traverse NIC RX or XDP. Probes
> carrying `"xsk-test-probe"` must arrive from an external peer or via
> `--peer-netns <ns> --probe-target <ipv4>` (distinct netns, non-local target).
> Ambient frames without `"xsk-test-probe"` are counted separately as
> `foreign_rx` and never satisfy PASS.

> **These tools attach XDP to and cycle the link of a live interface.** They now
> refuse to replace an XDP program already on the interface (`UPDATE_IF_NOEXIST`)
> and only detach their own program (`REPLACE` + `old_prog_fd`), so pointing one
> at the firewall's dataplane interface aborts cleanly instead of stripping its
> XDP program. Do not point them at an interface carrying production traffic —
> the link is bounced.

## Safety & correctness hardening (#4906)

These are root tools run against the live firewall interface, so a cohort of
safety/false-result defects (Codex review 175, C175-HC-001/025/069/081/090/091/
095/101) were fixed:

- **HC-001** — unchecked `fork()` + unconditional `kill(child,9)`: on `fork()`
  failure `child==-1` made cleanup call `kill(-1,SIGKILL)` (host-wide as root).
  Now `fork()` is checked and the kill is guarded on `child>0`.
- **HC-025** — predictable `/tmp/xdp_pass_redirect.o`: the Rust tool wrote it as
  root (symlink-clobber hazard) and the C tools loaded a world-writable-namespace
  path with no inode/mode check. Now the object is embedded and loaded from memory
  (`bpf_object__open_mem`) — no filesystem path, no TOCTOU.
- **HC-101** — replace-and-detach a live XDP program: attach used flags `0`
  (silently replacing whatever was there) and detach removed prog `-1`
  unconditionally; a panic after attach skipped cleanup. Now attach uses
  `XDP_FLAGS_UPDATE_IF_NOEXIST` (never clobber) and detach uses `XDP_FLAGS_REPLACE`
  + `old_prog_fd` (remove only ours); the Rust tool wraps this in an RAII guard so
  it detaches even on panic.
- **HC-090** — rebind ran even if the link cycle never happened: `system()` /
  `.status().ok()` ignored `ip link` failures (and `system()` interpolated the
  interface name into a shell). Now the link cycle is a checked, shell-free
  `fork`/`exec` (Rust: `Command` + `status().success()`); phase 2 is skipped and
  the result is `INCONCLUSIVE` if the cycle did not complete.
- **HC-091** (Rust) — the UMEM was `munmap`'d while the socket/UMEM owners were
  still alive. They are now scoped so every owner drops before the `munmap`.
- **HC-081** — uninitialized phase counters could print `PASS`: `rx1`/`rx2` were
  declared past `goto cleanup`, so an early failure read indeterminate values.
  They are initialized before any goto. **Fail-on-revert:** the Makefile builds
  with `-Werror -Wjump-misses-init`, so reverting this makes the build fail;
  `test/xsk-repro/selftest-compile.sh` runs that gate under `make selftest`.
- **HC-069** — frame recycling without preserving received UMEM addresses: the C
  loop released RX descriptors before reading them and used the completion-ring
  accessor (`comp_addr`) on the RX ring; the Rust loop never `release()`d the
  reads (so `ReadRx`'s `#[must_use]` Drop cancelled the peek and re-read the same
  descriptors) and re-inserted the original offsets regardless of what was
  consumed. Now both read the RX descriptor addresses first, release, and recycle
  exactly the consumed (chunk-aligned) frames.
- **HC-095** — the shared-UMEM secondary socket was created but never read, so
  PASS reflected only the owner. The secondary now has its own (disjoint) UMEM
  frames primed, is polled and recycled, and its receive count is folded into
  PASS/FAIL; a distinct secondary interface also gets the redirect program.

### Robustness follow-ups (#6289)

Two LOW robustness follow-ups from the #4906 hostile review (neither a
firewall-clobber nor a false-PASS — the safety-critical properties above all
hold):

- **M1 — umem/alloc-failure path leaked our attached XDP program.** In
  `libbpf_xsk_shared_test.c`, after `load_xdp` attached our
  `xdp_pass_redirect` to the owner (and, for a distinct secondary interface,
  the secondary), an `aligned_alloc` NULL (previously unchecked) or an
  `xsk_umem__create` failure did `return 1` WITHOUT reaching the detach —
  leaving our program attached. (Not a firewall clobber: attach only succeeds
  on an EMPTY hook via `UPDATE_IF_NOEXIST`, so a firewall interface would have
  already `EBUSY`'d in `load_xdp`; the leak was only possible on a non-firewall
  interface.) The detach is now factored into `detach_ours()` and the
  `aligned_alloc` NULL and `xsk_umem__create` failure paths both call it (and
  free the UMEM area) before returning. **Gate:** the `-Wall -Wextra -Werror`
  build (`make check` / `selftest-compile.sh`) keeps the refactor clean; the
  leak path itself is only reachable via a real AF_XDP / allocator failure, so
  it is verified manually — run the shared test against a non-firewall
  interface with an artificially failing UMEM (e.g. an over-large `NUM_FRAMES`
  so `xsk_umem__create` fails) and confirm `bpftool net` shows no leftover
  `xdp_pass_redirect` on the interface afterward.
- **M2 — `selftest-compile.sh` SKIP gate probed headers but not static libs.**
  The gate probed only header syntax (`-fsyntax-only` on `<bpf/bpf.h>` /
  `<xdp/xsk.h>`) but `make check` links against static archives
  (`-Wl,-Bstatic -lxdp -lbpf -lelf -lz -lzstd`). A host with dev HEADERS but a
  MISSING static archive (e.g. no `libzstd.a`) passed the SKIP gate then FAILed
  the link → a false-RED for this leg. The gate now probes a trial LINK with
  the same static-archive flags (and honors `$CC` like the Makefile), so such a
  host SKIPs cleanly. **Gate:** `selftest-skipgate_6289.sh` — a hermetic
  fail-on-revert test that points `selftest-compile.sh` at a fake compiler
  modelling exactly that host (headers present, static archive missing) and
  asserts the script SKIPs (exit 77) via the link probe; reverting the fix
  (probe back to `-fsyntax-only`) makes the script reach `make check` and exit
  1 instead → the gate goes RED. Registered under `make selftest`.
- **#6355 — the SKIP probe honored `$CC` only for a SINGLE-token compiler.**
  The M2 gate claimed to "honor `$CC` like the Makefile", but the tool-gate
  `command -v "$CC"` and the trial-link `"$CC" -x c -` both QUOTED `$CC`,
  treating the whole string as one executable. The Makefile's `$(CC)`
  word-splits, so a multi-token wrapper CC (`ccache gcc`, `env cc`,
  `gcc -flag`) that `make check` accepts made both probes fail → a false-SKIP
  (over-skip, never a hidden failure — hence LOW). The probe now splits the
  first word for the existence check (`CC_BIN=${CC%% *}`) and leaves `$CC`
  unquoted for the trial link, matching `$(CC)`. **Gate:**
  `selftest-multitoken-cc_6355.sh` — a hermetic fail-on-revert test that points
  `selftest-compile.sh` at a multi-token CC (`env <fakecc>` modelling a working
  toolchain) and asserts the script reaches PASS (exit 0); re-quoting either
  probe as `"$CC"` makes the wrapper unfindable/unexecutable → the script SKIPs
  (exit 77) → the gate goes RED. Registered under `make selftest`.

### XSK bind & non-loopback probe fixes (#19574)

- **E17-R7-F1 — `main.rs` never bound its AF_XDP socket.** In `xdpilone` 1.2,
  `Umem::rx_tx()` only configures RX/TX ring sizes and mmap offsets — it never
  calls `libc::bind(2)`. The previous `main.rs` inserted the unbound `user_fd`
  directly into `xsk_map`, causing `xdp_pass_redirect` to redirect every frame
  on the queue into an unbound XSK (`xsk_rcv_check` → `-ENXIO` drop), keeping
  `rx=0` in both phases and blackholing the queue. Historical `rx=0` output from
  that binary was therefore an unbound-socket artifact rather than proof that
  `xdpilone` cannot receive on `mlx5` (see `testing-docs/ha-failover-validation.md`
  §3.2; production remains on the `libxdp` C FFI bridge from `375be885`).
  `main.rs` now calls `umem.bind(&user)` (with transient-`EBUSY` retry) strictly
  before `xskmap_update`, queries `XDP_OPTIONS_ZEROCOPY`, and fails cleanly
  without inserting an unbound fd into `xsk_map` if bind fails.
- **E17-R7-F2 — self-addressed loopback probe generators & C probe-filter
  parity (#6898 residual).** `main.rs` previously sent UDP probes to
  `get_interface_ip(iface)` and both C tools forked `ping -I<iface> 10.0.61.1`;
  Linux routes local-owned IPv4 addresses via `RTN_LOCAL` onto loopback so they
  never cross NIC RX/XDP. Meanwhile neither C tool filtered received frames by
  probe marker, so ambient ARP/IPv6 RA traffic produced false PASS. All three
  tools now remove local loopback generators, require either an external peer or
  a validated distinct `--peer-netns <ns> --probe-target <ipv4>` (rejecting
  local-owned, `127.0.0.0/8`, `0.0.0.0`, and same-netns targets), and filter RX
  descriptors consistently through the shared `"xsk-test-probe"` marker
  (`PROBE_MARKER` in `main.rs`, `XSK_PROBE_MARKER` / `xsk_umem_desc_is_probe` in
  `xsk_probe.h`).
- **Gates:**
  - `selftest-probe-filter_6898.sh` (plus `--selftest` fixture negatives): runs
    Rust unit tests (probe filter, local-target/same-netns/CLI rejection,
    bind-before-register ordering), pure-libc C unit tests against `xsk_probe.h`,
    and Rust/C source-wiring + marker-parity assertions.
  - `selftest-veth-netns_19574.sh` (root-only; SKIPs 77 non-root): live-kernel
    veth pair across two namespaces proving local-targeted sends yield `rx=0`,
    foreign peer traffic yields `rx=0` (`foreign_rx>0`), and peer-injected
    `"xsk-test-probe"` traffic yields `PASS` (`rx>0`) across Rust link-cycle
    rebind and both C reproducers. Registered in `scripts/run-selftests.sh`.
