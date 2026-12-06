# Userspace Perf Compare

Use [userspace-perf-compare.sh](../scripts/userspace-perf-compare.sh) when you need a repeatable IPv4/IPv6 performance capture on the isolated userspace cluster without coupling the result to the pass/fail thresholds in `userspace-ha-validation.sh`.

This is the authoritative workflow for current-tree measurements. During active
performance work, do not cite the validation doc’s `22-23 Gbps` target as if it
describes the current tree state. Use this workflow and the saved artifacts instead.

This is the right tool when:
- the current tree is still unstable and validation fails at a reachability or throughput gate
- you still need current `perf` data from `xpf-userspace-fw0/1`
- you want a side-by-side IPv4/IPv6 hotspot comparison with saved artifacts
- you need to confirm whether a run is truly sustained or only bursts in the first second

Inputs:
- env: [loss-userspace-cluster.env](../test/incus/loss-userspace-cluster.env)
- isolated config: [ha-cluster-userspace.conf](ha-cluster-userspace.conf)
- validator: [userspace-ha-validation.sh](../scripts/userspace-ha-validation.sh)
- compare script: [userspace-perf-compare.sh](../scripts/userspace-perf-compare.sh)
- CoS port schedule: [cos-iperf-config.set](../test/incus/cos-iperf-config.set)

Run:

```bash
./scripts/userspace-perf-compare.sh
./scripts/userspace-perf-compare.sh --duration 12 --parallel 4
./scripts/userspace-perf-compare.sh --port 5211 --duration 8 --parallel 12
```

Port and CoS guard (`#19542`):
- `IPERF_PORT` (or `--port`) defaults to `5211` (`iperf-uncapped` /
  `scheduler-uncapped` on both `inet` and `inet6` in
  `test/incus/cos-iperf-config.set`).
- Never run bare `iperf3` on port `5201` for dataplane profiling: under the
  standard CoS fixture on `reth0.80`, destination port `5201` classifies into
  `iperf-100m` (`transmit-rate 100m exact`) and silently caps the capture to
  ~96 Mb/s.
- The script refuses canonical exact-shaped CoS ports (`5201..5210`,
  `6201..6210`) during preflight unless you explicitly opt in with
  `--allow-shaped-port` or `ALLOW_SHAPED_PORT=1`.
- `summary.md` records the selected port, its canonical CoS class, and the live
  `show class-of-service interface` state (`active` / `inactive` / `unknown`,
  saved in `cos.txt`). Runs whose `iperf3` JSON reports an error or empty
  intervals emit `error` / `no-intervals`, and runs whose peak stays below
  `IPERF_MIN_PEAK_GBPS` (default `2.0` Gbps, where `iperf-json-metrics.py`
  skips collapse detection) are reported as `below-collapse-floor (<2.0 Gbps)`
  rather than `steady`.

What it does:
1. validates duration, parallel streams, port, and the exact-shaped CoS port guard
2. waits for CLI readiness on both isolated firewalls
3. ensures `cluster-userspace-host` is still accepting IPv6 RAs
4. detects the active userspace firewall instead of assuming `fw0`
5. captures live CoS interface state on the active firewall (`cos.txt`)
6. records basic IPv4 and IPv6 reachability from `cluster-userspace-host`
7. runs one IPv4 `iperf3` capture to `$V4_TARGET` on `-p $IPERF_PORT` (default `5211`)
8. runs one IPv6 `iperf3` capture to `$V6_TARGET` on `-p $IPERF_PORT` (default `5211`)
9. records `perf` on the active firewall for each family
10. computes interval-level sustain metrics from the `iperf3 -J` artifacts
11. writes a compact markdown summary to `$OUTPUT_DIR/summary.md` (default
    `/var/worktrees/.cache/tmpdir/userspace-perf-compare/summary.md`)

Artifacts written under `$OUTPUT_DIR` (default
`/var/worktrees/.cache/tmpdir/userspace-perf-compare`):
- `cos.txt`
- `ipv4.json`
- `ipv4.err`
- `ipv4.perf.txt`
- `ipv6.json`
- `ipv6.err`
- `ipv6.perf.txt`
- `summary.md`

Interpretation rule:
- if `userspace-ha-validation.sh` passes, treat this script as profiling-only
- if validation fails, treat this script as the profiling/debugging path and use the reachability section first

Current expected hotspot categories:
- `xpf_userspace_dp::afxdp::poll_binding`
- `xpf_userspace_dp::afxdp::drain_pending_tx`
- `xpf_userspace_dp::afxdp::build_forwarded_frame_into` only when the run is
  private-UMEM direct TX or an explicit copy fallback. With cross-NIC
  shared-UMEM enabled, the normal LAN/WAN path should instead increment
  `In-place TX packets` and keep this builder out of the top profile.
- `xpf_userspace_dp::afxdp::apply_nat_ipv6`
- kernel AF_XDP copy or queue work such as `mlx5e_xsk_*`
- remaining lookup cost from route, neighbor, or session structures such as B-tree search

When interpreting the saved profile:

- compare IPv4 and IPv6 on the same active userspace node
- record `Direct TX`, `Copy-path TX`, `In-place TX`, and the in-place VLAN
  descriptor counters before and after the run; perf without those counters
  cannot distinguish private-UMEM direct TX from copy-free shared-UMEM TX
- treat forwarding failures or connect-then-stall runs as correctness bugs first,
  not as throughput numbers
- use the interval summary in `summary.md` to distinguish:
  - a genuinely steady run
  - a “fast first second, then cliff” run
- use the reachability section in `summary.md` before trusting any `perf` sample
