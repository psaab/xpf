# pkg/monitoriface

Interface-statistics snapshot reader and renderer. Reads dataplane and
kernel interface counters plus userspace-dataplane diagnostics (XSK
bindings, TX modes, kernel drops) and renders the `monitor interface`
view in single-interface mode or summary mode (combined, packets, bytes,
delta, rate).

## Entry points

- `Snapshot` — `monitor.go`. Interface counters (Rx/TxBytes, errors,
  collisions, etc.), per-group validity notes (`DataplaneCountersNote`,
  `KernelStatsNote`), and `DataplaneCountersIncludeUserspace`.
- `UserspaceSnapshot` — `monitor.go`. Per-binding XSK stats and diagnostics.
- `RuntimeDataPlane` / `CounterReader` interface — `monitor.go`.
  Abstracts monitor-interface counter reads so callers adapt broader
  dataplanes at their package boundary and tests can inject a fake.
- `ErrInterfaceCountersNotApplicable` — `monitor.go`. Sentinel aliased
  from `pkg/dataplane/userspace` indicating a design-unbound kernel-path
  netdev or logical child where kernel link statistics are authoritative.
- `ReadSnapshot(counterReader CounterReader, statusReader StatusReader, kernelName string) (Snapshot, error)` — `monitor.go`.
- `ResetOnDeviceChange(displayName string, trackedKernel *string, newKernel string, prev, baseline **Snapshot) string` — `monitor.go`. Resets single-interface rate/delta baselines and returns a persistent annotation when the kernel device changes.
- `RenderSingleInterface(w io.Writer, hostname, displayName, kernelName string, snap, prev, baseline *Snapshot, startTime time.Time, deviceNote string)` — `monitor.go`.
- `RenderTrafficSummary(w io.Writer, hostname string, names []string, kernelNames map[string]string, snaps, prevSnaps map[string]*Snapshot, mode SummaryMode, startTime time.Time)` — `monitor.go`.

## Callers

`pkg/cli`, `pkg/grpcapi`.

## Dependencies

`pkg/config`, `pkg/dataplane/userspace`.

## Gotchas

- Delta and rate modes need a baseline snapshot. The caller is
  responsible for sampling on a consistent interval; this package does
  no scheduling itself.
- Userspace snapshots require a `StatusReader` callback to the dataplane
  process. With non-userspace/eBPF backends, the userspace half is empty.
- Since `#13273`, the userspace dataplane's `ReadInterfaceCounters`
  returns the helper's per-binding traffic sums directly. `ReadSnapshot`
  marks those snapshots with `DataplaneCountersIncludeUserspace = true`
  (when the `CounterReader` reports `InterfaceCountersIncludeUserspace()`
  or active userspace bindings match the interface) so totals, deltas,
  and rates render 1x rather than adding `Snapshot.Userspace` a second
  time, and kernel-stats fallback does not overwrite an authoritative
  idle zero (#19373). Disjoint kernel/BPF + userspace snapshots leave
  `DataplaneCountersIncludeUserspace = false` and still fold both halves.
- When `CounterReader.ReadInterfaceCounters` returns an error wrapping
  `ErrInterfaceCountersNotApplicable` (design-unbound kernel-path netdevs
  such as `fxp*`/`em*`/`lo*`/fabric/tunnels or logical VLAN children),
  `ReadSnapshot` falls back cleanly to authoritative kernel link
  statistics without setting `DataplaneCountersNote` or printing a false
  `"NOT a measurement"` banner (#19373, #19503). Genuine dataplane read
  failures (helper unavailable/stale, snapshot not ready, missing
  expected binding, map error) still set `DataplaneCountersNote`, render
  the warning banner, and suppress baseline rebaselining.
- The `StatusReader` returns the whole-process status, so `ReadSnapshot`
  invokes it once per interface. A caller that reads many interfaces per
  tick — or fans one poll out to many concurrent subscribers — MUST
  coalesce the `StatusReader` (share one snapshot per tick) or it issues
  O(interfaces*subscribers) control-socket queries and contends with
  session installs. `pkg/grpcapi`'s `MonitorInterface` streaming path
  does this with a shared, short-TTL status cache (#5707); pass that
  cached reader in as the `StatusReader` rather than a raw per-call
  `Status()`.
- VLAN/IPVLAN sub-interfaces resolve to their physical parent via
  `ResolvePhysicalParent` where applicable so per-NIC summary rows aren't
  double-counted.
