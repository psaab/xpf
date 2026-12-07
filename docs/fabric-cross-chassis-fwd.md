# Fabric Cross-Chassis Forwarding — Design & Bug Report
> **Status (2026-09): the eBPF mechanism in this document is historical.**
> The eBPF dataplane was retired (#1373/#1476): `bpf/xdp/xdp_zone.c`,
> `bpf/xdp/xdp_conntrack.c`, and `pkg/dataplane/loader_ebpf.go` no longer
> exist. `try_fabric_redirect()` remains only as an uncalled inline helper in
> `bpf/headers/xpf_helpers.h`; there are no source call sites.
>
> **Live mechanism:** cross-chassis redirects now use the userspace AF_XDP
> path, whose `resolve_fabric_redirect()` entry point in
> `userspace-dp/src/afxdp/forwarding/fabric.rs` delegates fabric-list
> selection to `resolve_fabric_redirect_from_list()`.
> `buildFabricSnapshots()` in `pkg/dataplane/userspace/fabric.go` supplies
> the fabric state; `pkg/dataplane/userspace/manager_fabric_sync.go` publishes
> it to the helper, while `pkg/daemon/daemon_ha_fabric.go` resolves link and
> peer state and triggers the refresh. Sections marked **historical** below
> describe retired designs and are kept for lineage; the per-issue
> sections from #1946 onward describe live userspace behavior, except
> #4439/#4453/#4414 whose fast path was removed (#6478).

## Problem Statement

When fw0 reboots and preempts back to MASTER, a **2.1-second asymmetric routing
window** exists where fw0 is WAN MASTER but not yet LAN MASTER. During this gap:

1. WAN return traffic arrives at fw0 (it owns the WAN RETH VIP)
2. `bpf_fib_lookup` fails for LAN destinations (fw0 doesn't have the LAN route yet)
3. `META_FLAG_KERNEL_ROUTE` fallback hands post-NAT packets to the kernel
4. Kernel drops the packet (no route to the original LAN destination)
5. If a TCP RST traverses this path, BPF conntrack transitions the session to
   `SESS_STATE_CLOSED` — **permanently poisoning it**

**Timeline from fw0 logs (pre-fix):**
```
15:11:54.344 - vrrp: MASTER ge-0-0-1.50 group=101 (WAN)
15:11:56.485 - vrrp: MASTER ge-0-0-0 group=102 (LAN)   ← 2.1s gap
15:11:57.013 - SESSION_CLOSE src=172.16.50.6:1027 action=deny
```

## Solution — Three-Layer Fix

### Fix 1: BPF Fabric Cross-Chassis Redirect (Primary) — HISTORICAL (eBPF era, retired #1373/#1476)

**Historical — the BPF dataplane parts below no longer exist.** The BPF call
sites (`bpf/xdp/xdp_zone.c`), the map registration
(`pkg/dataplane/loader_ebpf.go`), and the old method home
(`pkg/dataplane/maps.go`) are gone with the eBPF retirement, and
`try_fabric_redirect()` has no in-tree callers. The live equivalent is the
userspace AF_XDP redirect (see Status above).

**Concept:** When `bpf_fib_lookup` returns `NO_NEIGH` or `NOT_FWDED` for an
existing session, redirect the **original (pre-NAT) packet** to the peer via the
fabric link instead of falling back to kernel routing.

**Why original (pre-NAT) packet?** At the xdp_zone stage, only meta fields have
been modified by dnat_table pre-routing — actual packet bytes are untouched.
Redirecting the raw packet lets the peer process it through its full pipeline
(dnat_table → session → FIB → NAT → forward) without double-NAT issues.

**Why this worked on the peer (eBPF era, historical):** Established sessions skipped policy evaluation
(conntrack fast-path), so the zone mismatch (arriving on control zone fab0
instead of wan/lan) didn't matter.

**Live userspace path (not the above):** established hits DO re-derive zone policy (#8356/#9384/#9519). A fabric arrival keeps the entry's recorded zone (`FromZoneSource::RecordedZone`, `userspace-dp/src/afxdp/poll_descriptor/policy_revalidation.rs`) and is judged as `HitAuthority::Owner` (`session_hit_authority.rs`), so the zone mismatch owns dedicated machinery instead of being ignored.

**Components:**

| File | Change |
|------|--------|
| `bpf/headers/xpf_maps.h` | `fabric_fwd_info` struct + `fabric_fwd` ARRAY map (1 entry) |
| `bpf/headers/xpf_helpers.h` | `try_fabric_redirect()` inline helper (retained header; definition has no source call sites) |
| `bpf/headers/xpf_common.h` | `GLOBAL_CTR_FABRIC_REDIRECT = 26` |
| `bpf/xdp/xdp_zone.c` (deleted) | Called `try_fabric_redirect()` in NO_NEIGH + NOT_FWDED paths (eBPF era) |
| `pkg/dataplane/types.go` | Go `FabricFwdInfo` struct matching C layout |
| `pkg/dataplane/maps.go` (moved to `pkg/dataplane/maps_fabric.go`) | `UpdateFabricFwd()` method on eBPF Manager |
| `pkg/dataplane/loader_ebpf.go` (deleted) | Registered `fabric_fwd` map from zoneObjs (eBPF era) |
| `pkg/dataplane/dataplane.go` | `UpdateFabricFwd()` in DataPlane interface |
| `pkg/daemon/daemon.go` (`populateFabricFwd` now in `pkg/daemon/daemon_ha_fabric.go`) | `populateFabricFwd()` goroutine in `startClusterComms()` |

**Anti-loop protection:** `try_fabric_redirect()` checks
`ctx->ingress_ifindex == ff->ifindex` — packets arriving on the fabric interface
are never redirected back, preventing infinite loops.

**Map population:** `populateFabricFwd()` runs as a goroutine, resolving:
- Fabric interface ifindex + local MAC via `netlink.LinkByName()`
- Peer MAC from ARP table via `netlink.NeighList()` (retries up to 30x at 2s intervals)

#### Live userspace fabric-state refresh and selection (#124, #4038, #4082)

**Event-driven refresh (`monitorFabricState`, #124):** a sibling goroutine
subscribes to netlink link + neighbor updates and calls `triggerFabricRefresh()`
when a fabric interface or the fabric peer's neighbor entry changes, so the
`fabric_fwd` map is re-resolved sub-second instead of waiting for the 30s
`populateFabricFwd` ticker. This monitor is resilient to netlink receive-buffer
overflow (ENOBUFS): a recoverable close of EITHER the link or neighbor update
channel resubscribes (via `runFabricStateSubscription`) after a 2s backoff and
re-syncs the fabric state, rather than dying permanently, and it closes BOTH
netlink sockets on every path so neither fd leaks (#4031). It exits only on
context cancellation.

**Per-fabric refresh channels (dual-fabric, #4038):** in a redundant
`fabric-link` + `fabric-link-1` cluster the fab0 loop (`populateFabricFwd`)
and the fab1 loop (`populateFabricFwd1`) each own a refresh channel
(`fabricRefreshCh` / `fabricRefreshCh1`). `monitorFabricState` does not tag
events per fabric, so `triggerFabricRefresh()` signals BOTH channels (non-
blocking, capacity 1) and every configured fabric re-resolves on any event —
matching the synchronous `RefreshFabricFwd()`, which already refreshes both
entries. A single shared channel was wrong: a Go send is received by exactly
one waiting goroutine, so one trigger woke only fab0 OR fab1 (whichever won
the receive) and the other fabric's link/neighbor event was dropped until its
30s safety-net tick — degrading the second fabric's sub-second convergence.
A single-fabric cluster leaves `fabricRefreshCh1` nil; the non-blocking send
falls through its `default` arm, so `triggerFabricRefresh()` is a no-op for
the absent fabric.

**Dual-fabric egress selection by parent up-state (#4082):** the
cross-chassis redirect egresses over a fabric parent ifindex, but the
Rust selection (`resolve_fabric_redirect_from_list`,
`userspace-dp/src/afxdp/forwarding/fabric.rs`) historically picked the FIRST
fabric with a valid parent ifindex — functionally `fab0` (the list is
Go-sorted by name). A DOWN `fab0` still has a nonzero parent ifindex (and
a stale/permanent neighbor entry can keep its peer MAC resolved), so the
redirect stayed pinned to `fab0` and blackholed instead of failing over to
an UP `fab1`. The data-path thus lacked the fabric redundancy the
control-plane session-sync path already has (`activeConnLocked`,
`pkg/cluster/sync_conn.go`, prefers conn0/fab0 and falls back to conn1/fab1).

The fix threads a per-fabric `up` flag end to end:

- **Go source of truth.** `buildFabricSnapshots`
  (`pkg/dataplane/userspace/fabric.go`) stamps `FabricSnapshot.Up` from
  `fabricParentUp(parentLinux)`, which reads the parent netdev's live
  oper-state via `netlink.LinkByName`. Detection fails toward "up": only a
  definite kernel down state (admin-down, `OperDown`, `OperLowerLayerDown`,
  `OperNotPresent`) reports not-up; `OperUnknown`/`OperDormant` (common for
  virtual/overlay parents with a live carrier) count as up, so a healthy
  fabric is never mis-marked down. The wire field is `"up"` WITHOUT
  `omitempty` — a genuinely-down fabric must serialize `"up":false`, not
  drop the field.
- **Sub-second propagation, no new monitor.** A carrier change on the
  parent is an `RTM_NEWLINK` oper-state delta that `monitorFabricState`
  (#124) already subscribes to → `triggerFabricRefresh()` →
  `SyncFabricState` → `buildFabricSnapshots` re-push, with the 30s
  safety-net tick as backstop. No userspace link-state monitor is added.
- **Rust selection.** `resolve_fabric_redirect_from_list` prefers the
  first fabric with `parent_ifindex > 0 && up`, walking the stable
  Go-sorted order so both nodes deterministically favor `fab0` while it is
  up (revert-to-primary on recovery, mirroring `activeConnLocked`). If NO
  fabric reports up it falls back to the first resolvable fabric —
  **fail-open**: a blackhole is no worse than a drop, and this preserves
  the pre-#4082 behavior for a genuine all-fabrics-down state.
- **Rolling-upgrade back-compat.** The Rust `FabricSnapshot.up` decodes
  with `#[serde(default = "default_true")]`, so a stale daemon that omits
  the field leaves every fabric reading up=true — bit-identical to the
  pre-#4082 pin-to-first behavior.

Single-fabric clusters are unaffected: one fabric in the list is selected
whether or not its `up` flag is momentarily false (fail-open). **Validation
gap:** the tested loss cluster and the standalone VM both run a single
`fab0`, so no harness currently exercises the live `fab0`-down/`fab1`-up
failover; the unit test (`fabric_redirect_prefers_up_fabric_4082`) covers
the selection logic, but end-to-end dual-fabric failover needs a
two-parent cluster build-out.

### Fix 2: VRRP Coordinated Preemption (Defense-in-depth)

**Concept:** All VRRP instances preempt simultaneously when `ReleaseSyncHold()`
fires after bulk session sync completes, minimizing the asymmetric window from
seconds to milliseconds.

| File | Change |
|------|--------|
| `pkg/vrrp/instance.go` | `preemptNowCh` channel + `triggerPreemptNow()` + select case in `run()` |
| `pkg/vrrp/manager.go` | Call `triggerPreemptNow()` in `ReleaseSyncHold()` |
| `pkg/vrrp/vrrp_test.go` | 3 new tests for coordinated preemption |

### Fix 3: BPF RST State Protection (Defense-in-depth) — HISTORICAL (eBPF era)

**Concept:** In `handle_ct_hit_v4/v6`, when `META_FLAG_KERNEL_ROUTE` is set, skip
the RST→CLOSED state transition. The kernel may drop the packet (no route), so
the RST never reaches the peer — don't poison session state based on a packet
that won't be delivered.

| File | Change |
|------|--------|
| `bpf/xdp/xdp_conntrack.c` (deleted) | Skipped state→CLOSED when `meta->meta_flags & META_FLAG_KERNEL_ROUTE` (eBPF era) |

## Bugs Found and Resolved (historical eBPF implementation)

### Bug 1: `fabric_fwd` map not registered in Go loader

**Symptom:** `cluster: failed to update fabric_fwd map: fabric_fwd map not found`
repeated every 2 seconds on both nodes.

**Root cause:** The `fabric_fwd` ARRAY map is defined in `bpf/headers/xpf_maps.h`
and compiled into the xdp_zone ELF object. The bpf2go codegen creates
`zoneObjs.FabricFwd`, but `loader_ebpf.go` did not register it in `m.maps[]`
or add it to `MapReplacements`.

**Fix:** Added two lines to `loadAllObjects()`:
```go
m.maps["fabric_fwd"] = zoneObjs.FabricFwd
replaceOpts.MapReplacements["fabric_fwd"] = zoneObjs.FabricFwd
```

**Commit:** `5044ec1`

### Bug 2: (Pre-existing) WAN gateway unreachable in test environment

**Symptom:** `ping 1.1.1.1` and `ping 172.16.50.1` fail from fw0 and
cluster-lan-host.

**Status:** Pre-existing test environment issue — the upstream router at
172.16.50.1 is not present in the Incus bridge setup. Not related to the fabric
forwarding changes. LAN connectivity (ping 10.0.60.1) works correctly.

## Verification Results (eBPF era)

| Check | Result |
|-------|--------|
| `make generate` | 14 BPF programs compiled (9 XDP + 5 TC) |
| `make test` | All tests pass (including 3 new VRRP tests) |
| `make build` + `make build-ctl` | Clean build |
| `make cluster-deploy` | Deployed to both nodes |
| Cluster status | fw0 primary, fw1 secondary, all RGs healthy |
| `fabric_fwd` map | Populated on both nodes (`fabric cross-chassis redirect enabled`) |
| LAN connectivity | Working (cluster-lan-host → 10.0.60.1) |
| WAN connectivity | Pre-existing test env limitation (no upstream router) |

## Historical eBPF Commits

1. `dae87cb` — Fix TCP session death on VRRP failback: fabric cross-chassis redirect
   (46 files, 459 insertions, 29 deletions)
2. `5044ec1` — Register fabric_fwd BPF map in loader to fix map-not-found error
   (1 file, 2 insertions)

## Architecture Reference

```
                    ┌─────────────────┐
                    │   WAN Router    │
                    │  172.16.50.1    │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │                             │
    ┌─────────┴─────────┐       ┌───────────┴───────────┐
    │      fw0          │       │        fw1            │
    │  ge-0-0-1.50      │       │  ge-7-0-1.50          │
    │  (WAN MASTER)     │       │  (WAN BACKUP)         │
    │                   │ fab0  │                       │
    │  ──────────────── ├───────┤ ──────────────────    │
    │                   │       │                       │
    │  ge-0-0-0         │       │  ge-7-0-0             │
    │  (LAN BACKUP*)    │       │  (LAN MASTER*)        │
    └─────────┬─────────┘       └───────────┬───────────┘
              │                             │
              └──────────────┬──────────────┘
                             │
                    ┌────────┴────────┐
                    │  LAN Hosts      │
                    │  10.0.60.0/24   │
                    └─────────────────┘

    * During the 2.1s failback window

    Normal path:   WAN → fw0 → FIB → LAN
    Failback path: WAN → fw0 → FIB FAIL → fabric → fw1 → FIB → LAN
```

## Userspace dataplane: FabricRedirect unsendable fail-closed (#1946)

The Rust AF_XDP helper resolves a `FabricRedirect` disposition
(`resolve_fabric_redirect`, `userspace-dp/src/afxdp/forwarding/fabric.rs`)
into an L2 redirect: re-header the original packet with the fabric
peer/local MACs and TX it out the fabric parent so the **peer** runs it
through its full pipeline. A FabricRedirect frame is therefore a
cross-chassis L2 redirect — it is **never** a packet for the local kernel
FIB.

There are two rare conditions where the helper cannot TX a FabricRedirect
to the peer, across both the desc-frame path and the Prebuilt fast path
(an embedded-ICMP NAT-reversed error whose resolution turned into a
fabric redirect via `finalize_embedded_icmp_resolution`):

1. **No XSK binding on the fabric parent** — the bind is not yet ready or
   `bind()` failed (`tx/dispatch/mod.rs`, the
   `resolve_pending_forward_target_binding` `None` arm — both the
   desc-frame fallback and the Prebuilt fast path).
2. **Build/enqueue failure** — the fabric parent binding exists but the
   forward-frame build or TX-ring enqueue failed
   (`handle_forward_build_failure`, `tx/dispatch/slow_path.rs`, for the
   desc-frame path; the Prebuilt local-enqueue failure arm in
   `tx/dispatch/mod.rs`).

In all of these the frame is **dropped fail-closed** and counted on the
per-binding `fabric_redirect_unsendable_drops` counter (surfaced on
`BindingStatus`; Go `FabricRedirectUnsendableDrops`), with a distinct
exception reason (`fabric_redirect_no_binding` vs
`fabric_redirect_build_failed`) for path observability. It is **not**
reinjected to the local kernel slow path.

Reinjecting a FabricRedirect locally would re-introduce exactly the
wrong-path / session-poisoning hazard this whole mechanism exists to
avoid (the kernel-route fallback in the asymmetric-routing window), plus
the slow-path reinject primitive strips L2 and applies NAT — wrong for a
fabric redirect that wants the original L2 frame, pre-NAT. This is the
same class of fail-closed gate as the #1873 R-C
`tunnel_encap_unresolved_drops` tunnel-reinject guard.

Before #1946 this was asymmetric: an `Owned` (GRE-decapped copy) no-
binding frame was raw-reinjected while a `Live` (raw in-UMEM) one was
silently dropped by the filtered `maybe_reinject_slow_path` wrapper
(`FabricRedirect` is excluded by `is_slow_path_eligible`), and the
build-failure path raw-reinjected both. #1946 makes all of them drop
fail-closed + count.

## Standby session retention on the userspace wheel (#2120)

Fabric cross-chassis forwarding keeps a flow alive across a VRRP
failback, but it only helps if the new primary still HAS the synced
session to redirect for. The standby must therefore RETAIN its synced
sessions until it is promoted.

In the eBPF era the Go conntrack GC's `IsLocalPrimary` gate kept the
standby from aging synced sessions. After the eBPF retirement
(#1373/#1476) the Go GC never ran in userspace mode (its
`IsLocalPrimary` gate was dead code; the package was deleted in #17155)
and expiry moved to the Rust
per-worker timer wheel, which had NO standby gate — so the standby
silently reaped long-lived peer-synced sessions at ~300 s (TCP idle) with
no local refresh, and the newly-promoted primary then dropped their return
traffic as a brand-new connection (#131 reintroduced).

#2120 restores the contract as a **per-RG standby retention gate in the
wheel** (`userspace-dp/src/session/expire.rs`): the standby HOLDS a
peer-synced session for an RG it does not currently FORWARD
(`HAGroupRuntime::is_forwarding_active`, the same lease-backed predicate
the fabric-redirect path trusts), self-heals it on promotion via the
`rg_epochs` edge (including the node-level `rg_epochs[0]` for
`owner_rg_id == 0` fabric/reverse entries), and reaps it at a bounded
`min(3 × timeout, ~7 d)` ceiling if a primary delete is lost. The epoch
bump moved BEFORE `rg_runtime.store` in `afxdp/ha/state.rs::update_ha_state` so
a worker that sees the active RG always sees the bumped epoch (airtight
self-heal). The control-plane sync sweep is unchanged — retention is the
wheel's job, not the sweep's (see `pkg/cluster/README.md` and
`userspace-dp/src/session/README.md` "Standby retention"). This keeps
#270's empty-sweep back-off and avoids the >1/s control-socket contention
CLAUDE.md warns against.

## Fabric-link build/refresh observability + persistence (#3773)

A fabric redirect can only fire if a `FabricLink` was actually built for
the parent interface. Two resolution passes build them:

- **snapshot build** — `populate_fabrics`
  (`userspace-dp/src/afxdp/forwarding_build/fib.rs`), run for every
  `build_forwarding_state` (config apply + route-churn `bump_fib`).
- **runtime refresh** — `resolve_fabric_links_from_snapshots`
  (`userspace-dp/src/afxdp/forwarding/fabric.rs`), driven by the Go daemon's
  `SyncFabricState`/`refreshFabricFwd` (`update_fabrics` control verb) once
  ARP/NDP resolves the peer MAC that was unresolved at initial build.

### Peer-MAC resolution is constrained to the peer's identity (#6554)

Every peer-MAC resolution that reaches the dataplane is keyed on the
**configured fabric peer address**:

- `FabricSnapshot.peer_mac` comes from `buildFabricPeerMAC`
  (`pkg/dataplane/userspace/fabric.go`) — an address-matched neighbour
  lookup on the overlay, then the parent. It applies the same validity
  predicate as `refreshFabricFwd`, `FabricNeighUsable`: a 6-byte Ethernet
  address in a NUD state the kernel believes. Until #6598 it applied
  NEITHER check and took any address-matched entry with a non-nil
  `HardwareAddr`, so the LIVE resolver was laxer than the one #6554
  hardened — and an entry that had gone `NUD_FAILED` while retaining the
  peer's old lladdr, exactly what the `programRethMAC` link
  DOWN → set-MAC → link UP sequence produces, was accepted as the
  cross-chassis redirect destination.

  When nothing qualifies it returns empty, and empty is a deliberate
  degrade rather than a gap: the dataplane treats an empty `peer_mac` as
  UNRESOLVED and falls back to its own neighbour table, which is
  NUD-allowlisted at insert (#3771 M12) — a STRICTER resolver than the
  stale entry that used to be returned, not a laxer one. If that cannot
  answer either, the link is skipped as
  `FabricSkipReason::UnresolvedPeerMac`, which is counted and recorded by
  name. Both beat forwarding to a MAC the peer no longer owns, which is
  silent and looks like a working fabric.

  The predicate has ONE definition, in the package that owns the live
  resolver, and `pkg/daemon` consumes it at all five of its fabric
  neighbour decisions (the ARP/NDP probe gate, the link-local candidate
  filter, fab0's overlay and parent legs, fab1's leg). Both packages
  answer the same question, so a disagreement between them is a defect by
  construction rather than a difference of policy — hence one definition
  rather than two that agree. `TestFabricNeighPredicateHasOneDefinition_6598`
  walks the AST of `daemon_ha_fabric.go` and fails both if a `NUD_*`
  constant is named there again and if the delegating call count changes,
  so re-duplicating the mask AND deleting a check outright are both
  caught. Note that `usableNUD` in `daemon_neighbor_listener.go` uses the same
  NUD state bits as `FabricNeighValidStates`, including rejecting
  `NUD_NOARP`; it is a separate publish-time filter, not the fabric peer
  selector. The fabric predicate additionally validates the peer hardware
  address length. Keep the state bits synchronized while preserving those
  distinct checks.

  **The live resolver is bound by a test, not just the helper it calls
  (#7443).** #6598's coverage was a table over `selectFabricPeerMAC` plus
  the AST scan above. Neither executed `buildFabricPeerMAC`, so restoring
  that function's body to the pre-#6598 inline loop — the exact shipped
  defect — passed `go vet` and both full suites; `selectFabricPeerMAC`
  went dead under the revert, but Go does not error on an unused
  package-level function and this repo runs no `unused`/staticcheck gate,
  so nothing complained. The netlink read now goes through the
  `fabricNeighListFn` seam (same shape as `ruleListFn` in `routes.go`, and
  as the `d.linkByNameFn`/`d.neighListFn` seams #6554 added for this
  purpose), and `fabric_peer_mac_binding_7443_test.go` drives the real
  resolver against a synthetic neighbour table: a `NUD_FAILED` entry
  holding the peer's old lladdr must not become the redirect MAC, the
  overlay→parent fallback must survive rejecting the overlay entry, a
  usable overlay entry must stop the search, and a v6 peer must be looked
  up on `FAMILY_V6`. Restoring the pre-#6598 body now fails on an
  assertion — `buildFabricPeerMAC = "02:bf:72:cc:00:01", want ""` — with
  `go vet` still clean; with the new fixture removed the same revert goes
  green again, which is what makes it a closure rather than a claim.
- The Rust redirect's own late resolution
  (`resolve_fabric_links_from_snapshots`) looks the peer up in
  `dynamic_neighbors` keyed on `(ifindex, peer_addr)`.

The Go daemon's `refreshFabricFwd` (`pkg/daemon/daemon_ha_fabric.go`) has
one leg that has **no peer address to match on**: after overlay ARP and
parent ARP both miss, it sweeps the fabric parent's IPv6 NDP table for a
link-local neighbour. That table is deliberately seeded by pinging
`ff02::1` (all-nodes link-local multicast) in `probeFabricNeighbor`, so
**every** IPv6-speaking host on the fabric segment answers and lands in
it. Before #6554 the sweep took the first non-self link-local entry it
found — on a shared fabric segment that is an unrelated adjacent host.

`selectFabricPeerLinkLocalMAC` now constrains the sweep to the peer's
identity, strongest constraint first:

1. **Known peer MAC.** `refreshFabricFwd`/`refreshFabricFwd1` cache the
   MAC of every ADDRESS-MATCHED resolution (`d.fabricPeerMAC`,
   `d.fabricPeerMAC1`) — the MAC that actually answered for the
   configured peer address. When that identity is known, only a
   neighbour bearing it is accepted. The cache is never written by the
   fallback itself (a bad guess must not self-confirm) and is dropped
   when the configured peer address changes, so a re-pointed fabric is
   not pinned to the old chassis and a legitimately changed peer MAC
   self-heals on the next address-matched resolution.
2. **Checked point-to-point assumption.** On a cold start with no
   address-matched observation yet — the crash-recovery case this
   fallback exists for — the sole eligible neighbour is accepted and an
   ambiguous segment (two or more distinct neighbour MACs) is refused.
   Candidates are deduplicated by MAC, so a peer owning several
   link-local addresses on one NIC still counts as one host.

Ineligible entries never become candidates: a non-`fe80::/10` address, an
unusable NUD state, a group-bit (multicast) MAC, or this node's own MAC.

**Fail direction — refuse, do not fall back to permissive.** A refusal
returns no MAC, which lands on the existing "peer neighbour missing"
path: `retainFabricFwdOnNeighborMiss` keeps a previously-good
`fabric_fwd` entry, otherwise `clearFabricFwd0` clears it and
`fabricPopulated` stays false. That is the *same* state the node already
occupies whenever the peer genuinely does not resolve on a normal fabric
— not a new degradation mode. It does **not** blackhole cross-chassis
traffic: the dataplane's redirect takes its destination MAC from
`FabricSnapshot.peer_mac`, resolved independently and strictly by peer
address. What a refusal does cost is the `fabricPopulated` latch, which
feeds the RG takeover-readiness gate (`daemon_ha.go`, evaluated only
while the peer is alive) — so the node advertises `fabric forwarding
path not ready` instead of falsely reporting a fabric it cannot identify.
Accepting a stranger's MAC was the worse failure: it reported success,
latched readiness, ended the fast-retry probe loop early, and logged a
peer MAC belonging to an unrelated host during an HA incident.

Distinct from #6458, which validates the **receive** side (zone-encoded
fabric-ingress stamps); this constrains the **daemon-side identity check**
that decides when the fabric is declared ready.

Scope limit, stated precisely because it bounds the severity: the MAC this
path programs lands in the retired-eBPF `fabric_fwd` map
(`UpdateFabricFwd`, `pkg/dataplane/maps_fabric.go`). The live Rust redirect
does **not** read it — `resolve_fabric_redirect_from_list` takes
`neighbor_mac` from `FabricSnapshot.PeerMAC`, which
`pkg/dataplane/userspace/fabric.go` re-derives with its own
**address-matched** neighbour lookup (`buildFabricPeerMAC`, which matches
on `neigh.IP.Equal(peer)` and has no link-local fallback). So a
mis-identified peer accepted here never becomes an L2 destination for
cross-chassis frames. That argument designates `buildFabricPeerMAC` as
the trustworthy path, and when it was written that path was the LAXER of
the two — it checked neither NUD state nor address length. #6598 closed
that gap, so the designation now holds. The damage is exactly the three effects listed
above — false readiness, a truncated fast-retry probe loop, and a
misleading `peer_mac` log line during an HA incident.

One coupling that the word "independent" above does NOT cover, and that an
operator debugging a slow fabric bring-up needs to know. The *resolver* is
independent, but its *refresh trigger* is not: `refreshFabricFwd` calls
`SyncFabricState` only on its SUCCESS path, and that verb is the sole caller of
the Rust `Coordinator::refresh_fabric_links`
(`userspace-dp/src/afxdp/coordinator/snapshot_refresh.rs`) — i.e. the only thing
that drives the helper's `dynamic_neighbors` late resolution outside a full
forwarding rebuild. So when this path REFUSES an ambiguous peer, the push does
not fire either.

The one scenario where that is observable: the peer address is present in the
helper's neighbour map but absent or NUD-invalid in the daemon's view, on an
ambiguous segment. Before the #6554 constraint, the decoy made the refresh
"succeed", which fired `SyncFabricState`, and Rust then resolved the CORRECT MAC
by address. Now the push waits for the next full forwarding rebuild. This is not
a blackhole — `resolve_fabric_redirect` returning `None` puts the packet on its
normal non-fabric disposition, the same safe path #5686 relies on — but it is a
real latency coupling, not an independence.

Calling `SyncFabricState` on the refusal path as well is deliberately NOT done.
This leg runs on every neighbour event plus the 30 s tick plus the 2 s
reconcile-driven `triggerFabricRefresh`, and the control socket is shared with
status poll, HA sync, session installs, and snapshot sync; CLAUDE.md is explicit
that a new control-socket caller above 1/s starves session installs during bulk
sync. The coupling is documented rather than removed.

### M13 — skipped fabric links are counted + named (was a silent `continue`)

Before #3773 each pass dropped a fabric link on a bare `continue` when
`parent_ifindex <= 0`, the `peer_address` was unparseable, the `local_mac`
was unresolvable, or the `peer_mac` was unresolvable — **no counter, log,
or status**. An HA cross-chassis fabric link that silently failed to
install (and therefore silently did not forward) was invisible; the
operator had no way to see an unresolved fabric.

Both passes now route the skip-vs-install decision through the shared
`build_fabric_link_or_skip` classifier, which partitions skips into two
cumulative diagnostic atomics (`forwarding/fabric.rs`):

- **`FABRIC_LINK_SKIPPED_MALFORMED`** — an invalid parent ifindex, an
  unparseable peer address, or a **non-empty** local/peer MAC string that
  failed to parse. A config/environment fault that will not self-heal.
  Surfaced as `xpf_userspace_fabric_link_skipped_malformed_total`.
- **`FABRIC_LINK_UNRESOLVED_PEER`** — an **empty** peer/local MAC field
  still awaiting neighbor/interface resolution: the expected transient of
  the late-resolution `SyncFabricState` path (peer MAC empty until ARP/NDP
  resolves). Briefly non-zero at startup is normal; a persistently
  climbing value means a fabric peer is not resolving. Surfaced as
  `xpf_userspace_fabric_link_unresolved_peer_total`.

Fabric is an HA *optimization*, not enforcement, so a malformed link is
**skipped-with-visibility, not fail-closed-whole-snapshot** — the rest of
the forwarding state still applies (a single bad fabric stanza must not
blackhole the whole dataplane). This mirrors the #3771 M12
`NEIGHBOR_UNKNOWN_STATE_SKIPPED` diagnostic-atomic pattern.

The counters quantify; a named journal line qualifies. Each build/refresh
records its skips (by fabric name + reason) in
`ForwardingState.fabric_skips`, and `log_fabric_skip_transition`
(`coordinator/mod.rs`, mirroring `log_wg_endpoint_set_transition`) emits
`fabric skip set changed (<path>): [...] => [...]` **only when the set
changes** — so a persistently unresolved/malformed fabric logs ONCE when
it first appears (or changes reason), not on every 30s `SyncFabricState`
tick or route-churn `bump_fib`. The `snapshot-refresh` path prunes a skip
whose parent was re-added by the preserved-fabric merge (a link kept from
the prior resolved set is not reported as skipped).

### L4 — the `update_fabrics` refresh is now persisted

`update_fabrics` (`server/handlers/mod.rs`) was the only mutating control
verb that neither updated the stored snapshot nor set `persist_state`, so
a late-resolved peer/local MAC lived **only** in the coordinator's
in-memory forwarding state. The published state file (read by the Go
control plane's `show` surface, and the last record a consumer sees) kept
the stale apply-time (unresolved) fabric MACs.

The handler now folds the freshly-resolved `FabricSnapshot`s into the
stored snapshot and flags a write **only when the set actually changed**
— so the 30s periodic refresh does not rewrite the state file on every
unchanged tick.

**Restart continuity is explicit and is provided by the Go control plane,
not this file.** The helper starts with `snapshot: None`
(`server/lifecycle.rs`) and never self-restores from the state file; on
restart the daemon re-applies the full snapshot and re-runs
`populateFabricFwd` (500 ms fast retries → 30 s periodic), which
re-resolves and re-syncs the fabric MACs within seconds. The persisted
fabric set is therefore the **observability snapshot** (so `show` reflects
the resolved truth), not the restore source.

### L5 — the Go control plane persists the resolved set too (#5306)

The Rust-side persistence above (#3773/#3833) closed the *state-file*
staleness, but the Go control plane had the mirror-image gap.
`SyncFabricState` (`pkg/dataplane/userspace/manager_fabric_sync.go`) resolved the
peer/local MACs via `buildFabricSnapshots` and shipped them to the helper
over `update_fabrics`, but it never wrote the resolved set back into Go's
own `m.lastSnapshot.Fabrics`. The Go snapshot therefore kept the
apply-time (unresolved-MAC) fabrics.

That mattered because the **partial-rebuild publish paths** —
`PublishRouteOverlaySnapshot` (ip-monitoring), the policy-scheduler
republish, and the #5134 worker-arm re-apply — each start from
`next := *m.lastSnapshot` and rebuild **only** `Routes`, re-publishing every
other section (Fabrics included) verbatim. With the stale Fabrics still in
`m.lastSnapshot`, the next such `apply_snapshot` re-shipped the
unresolved-MAC fabrics and **silently reverted** the helper to the
unresolved fabric MAC — during the exact HA window fabric cross-chassis
forwarding exists to preserve.

`SyncFabricState` now writes the resolved set back into
`m.lastSnapshot.Fabrics` after a successful `update_fabrics`
(`persistResolvedFabricsLocked`, mirroring `RegenerateNeighborSnapshot`'s
post-publish writeback): it advances the generation + `publishedSnapshot`
and refreshes `lastSnapshotHash`, and is a no-op when the fabric set is
unchanged so the periodic refresh does not churn the generation. A
subsequent partial rebuild's `next := *m.lastSnapshot` now carries the
resolved fabrics forward instead of reverting them. The writeback is
gated on the send succeeding (mutate-after-success), so
`m.lastSnapshot.Fabrics` is the last set Go saw the helper accept. That is
not always what the helper holds: a deadline or EOF can follow an
`update_fabrics` the helper applied. #9684 marks the section unknown on
such a failure, and the next partial-rebuild publish re-samples the fabric
rows instead of inheriting the old ones. The re-sample keeps each row's plan
half (the parent interface and netdev, the netdev's ifindex and queue count,
and the device verdict) and refreshes every other field, so it never moves
the binding plan. A plan-half change needs a full apply; #9803 is
`update_fabrics` storing one without it
(`pkg/dataplane/userspace/partial_update_outcome_9684.go`).

## Same-parent peer replacement must invalidate the stale peer (#5686 M01)

The two fabric-authority paths PRESERVE an already-resolved `FabricLink`
across a build/refresh that could not re-resolve it: `refresh_fabric_links`
(the `SyncFabricState` / `update_fabrics` path) keeps the prior working set
when *nothing* resolves this pass, and `refresh_runtime_snapshot_inner` (the
config-apply path) merges old links back for any parent absent from the new
build. That preserve exists because a fabric peer's neighbor MAC resolves
asynchronously — the snapshot for a parent can be present but UNRESOLVED
(empty `peer_mac`) for a window until ARP/NDP completes, and blindly wiping
the resolved link during that window would blackhole cross-chassis
forwarding.

The bug (codex-review-182 M01): the preserve/merge keyed only on
`parent_ifindex`. When a fabric peer under the SAME parent is **replaced**
(the configured `peer_address` changes), the replacement arrives UNRESOLVED,
so it is skipped and absent from the new resolved set — and the preserve
logic kept the OLD link because its parent still existed. During the
replacement's resolution window the STALE old peer therefore remained a valid
`resolve_fabric_redirect` target, and a synced-session packet could be
fabric-redirected to a peer that is no longer current.

**The exact window:** from the moment the replacement `peer_address` is
staged (a new snapshot for parent X names peer `P_new`, still unresolved)
until `P_new`'s neighbor MAC resolves. Throughout that window the old link
`X → P_old` was authoritative AND `P_new` was not yet installable.

**Fix — invalidate-before-accept, keyed on peer identity.** A preserved link
is SUPERSEDED when the incoming snapshots configure its parent but name a
different, parseable peer address
(`fabric_link_superseded_by_snapshots`, `afxdp/forwarding/fabric.rs`). A
superseded link is dropped from the preserved/merged set *before* it can be
kept, in both paths. Consequences:

- The moment the replacement is staged, `X → P_old` is gone. It is never
  again returned by `resolve_fabric_redirect`.
- While `P_new` is unresolved, `resolve_fabric_redirect` yields **no target**
  for parent X, so the synced-session packet takes its normal non-fabric
  disposition (its local/forward path) — the safe fallback, never a
  wrong-peer redirect. This matches the pre-existing fail-closed contract:
  redirecting to "nothing" degrades to normal forwarding, not a silent drop.
- When `P_new` resolves, it installs normally and becomes the redirect
  target.

Only a same-parent **different-peer** snapshot supersedes. A snapshot that
still names the same peer (the steady-state 30 s refresh) does not — the
working link is preserved unchanged. A snapshot that OMITS the parent
entirely (fabric removed, not replaced) does not — link teardown is a
separate concern and the preserve-across-unresolved behavior is retained. An
unparseable replacement address is ignored (the malformed new link cannot
resolve anyway).

**Reader visibility.** The pruned set is stored into BOTH the full
`ha.runtime` view's forwarding Arc (the worker's authoritative per-tick
reload) AND the
worker fast-path `ha.fabrics` Arc. The worker overwrites its
`forwarding.fabrics` from `ha.fabrics` only when that Arc is non-empty, so
leaving a stale non-empty `ha.fabrics` would re-add the superseded link the
`ha.runtime` store just removed — both must be updated in lock-step. A
torn read (old link gone, replacement not yet visible) is harmless here
because "no target → safe fallback"; the invariant that must never break is
that the OLD link is not readable after the replacement is staged.

Guarded by `refresh_fabric_links_replacement_peer_invalidates_stale_old_5686`
(the fail-on-revert: neutralizing the prune makes the "old peer is no longer
a redirect target" assertion go RED),
`refresh_fabric_links_replacement_leaves_other_parent_untouched_5686`
(a different-parent peer is unaffected during the replacement window), and
`fabric_link_superseded_by_snapshots_only_on_same_parent_different_peer_5686`
(the supersession predicate).

## Rate-based flood screens are not re-counted on fabric-redirected traffic (#4155)

A packet that ingresses the **non-owner** node for a session the RG **owner**
owns is screened on the ingress node and then fabric-redirected to the owner
(the Fix 1 path above). Before #4155 the owner **re-ran** the full screen stage
on that redirected packet, so the **rate-based flood counters** (`icmp-flood`,
`udp-flood`, `syn-flood`) counted the **same packet twice** against the
per-zone / per-destination flood thresholds. A legitimate high-pps synced
session could then false-trip a flood `Drop` on the owner — dropping exactly the
traffic fabric forwarding exists to keep alive during failback /
asymmetric-routing windows. This also diverges from vSRX, which does not
re-apply screens to fabric-forwarded traffic.

**Fix.** Stage 9 (`stage_classify_fabric_ingress`, `afxdp/poll_stages.rs`)
already sets `FABRIC_INGRESS_FLAG` on `meta.meta_flags` for a fabric-redirected
packet. Stage 10 (`stage_screen_check`) now derives
`skip_rate_flood = (meta.meta_flags & FABRIC_INGRESS_FLAG) != 0` and threads it
into `ScreenState::check_packet_with_zone_id_opts` /
`check_flowless_screens_opts` (`screen/mod.rs`). When set, the screen runtime
runs the **stateless** per-packet screens (land, ping-of-death, teardrop,
icmp-fragment, source-route — idempotent, so re-running them on the owner is
correct) and then returns before the **rate-based** flood counters, so the
owner never re-counts the packet. The per-destination flood sketches (#4132) are
left intact — the fix skips the re-count, it does not disable the screen. The
per-`(zone, src)` **scan/sweep** new-flow counter is skipped the same way at the
session-miss decision in `poll_descriptor/mod.rs` (gated on
`packet_fabric_ingress`), for the sync-race window in which a fabric-redirected
packet arrives before its synced session installs; the per-IP session-limit
check there still runs because it guards the owner's own `SessionTable`, which
the ingress node did not populate.

The flood screen therefore fires **once**, on the true cluster-ingress node.
RED-on-revert coverage: `screen/tests.rs`
(`fabric_skip_does_not_count_{icmp,udp,syn}_flood_4155`,
`fabric_skip_leaves_direct_ingress_counting_intact_4155`, plus the stateless
scope guards) and `afxdp/poll_stages.rs`
(`fabric_ingress_skips_rate_flood_direct_still_counts_4155`, driving the live
`stage_screen_check`).

## The cluster-peer return fast path must not adopt NEW UDP flows (#4439) — HISTORICAL (removed #6478)

`cluster_peer_return_fast_path` (`userspace-dp/src/afxdp/forwarding/fabric.rs`,
called from the session-MISS decision in `poll_descriptor/mod.rs`) exists for
the sync-race sub-window: a packet the active RG owner already
policy/NAT-validated is fabric-redirected to the peer, arrives before the
synced session installs, and must still be handed to the local egress instead
of being treated as a brand-new flow. It builds a NAT-less
(`NatDecision::default()`), reverse-keyed (`is_reverse: true`) seed and
forwards the packet.

It is reached **only after** `resolve_flow_session_decision` misses in every
scope (local + synced forward key + forward-NAT reply key), so a genuine
established flow's return packet — including the whole failback-preservation
case above — is served by the synced session and never lands here. Anything
reaching this fast path is therefore **session-less**.

**The bug.** This fast path may fire ONLY for packets that are provably RETURN
traffic. Every protocol with a packet-level flow-initiator marker is excluded:
TCP excludes the initial SYN, ICMP excludes the echo REQUEST. **UDP has no such
marker** — any datagram can open a new flow, and there is no "non-initiating
UDP" form. Before #4439 a session-less UDP datagram that was a genuinely NEW
forward flow (e.g. an outbound flow that ingressed the non-owner node and was
fabric-redirected to the RG owner) was adopted by this fast path as return
traffic. Two failures followed on the owner:

1. **NAT bypass.** The reverse seed carried `NatDecision::default()`, so the
   **source-NAT** a new outbound flow requires was never applied — the packet
   left with its private source address/port.
2. **Session-state corruption.** The owner installed a **reverse-keyed**
   (`SessionOrigin::ReverseFlow`) session for what was actually a forward flow,
   so subsequent packets and the real reply resolved against a mis-directioned
   session.

Confirmed 3× (ps-013/014/015).

**The fix.** `cluster_peer_return_fast_path` now returns `None` for
`meta.protocol == PROTO_UDP`, completing the flow-initiator-exclusion
invariant (TCP-SYN, ICMP-echo-request, and now all UDP). A session-less UDP
packet falls through to the normal forward decision, where — because the RG
owner resolves it to a `ForwardCandidate` (not a `FabricRedirect`) — source-NAT
is applied (`apply_nat = !fabric_redirect || apply_nat_on_fabric` is `true` for
a non-redirect egress) and a FORWARD session is installed. The session-miss
forward path already anticipates fabric-ingress packets (the #4155 sync-race
`packet_fabric_ingress` handling), so no other change is required; the
non-owner keeps redirecting the original pre-NAT frame (`apply_nat_on_fabric`
stays `false`), matching the Fix 1 "peer processes it through its full
pipeline" design.

The legitimate fabric-forward for an established synced session is untouched:
it is served by `resolve_flow_session_decision` (the synced session + #2120
standby retention), not by this session-less fast path. TCP (non-SYN) and ICMP
(echo-reply) return traffic continue to fast-path as before.

RED-on-revert coverage: `forwarding/tests.rs`
`cluster_peer_return_fast_path_skips_udp_new_flow_4439` (UDP against the same
ForwardCandidate-resolving target the ICMP-reply test uses — returns `Some` on
revert, `None` with the fix) alongside the preserved
`cluster_peer_return_fast_path_allows_sfmix_to_lan_reply` (ICMP echo reply
still fast-paths) and `_skips_pure_tcp_syn` / `_skips_icmp_echo_request`.

## The return fast path must not adopt a bare RST/FIN either (#4453) — HISTORICAL (removed #6478)

The #4439 UDP exclusion left one class of session-less packet still adopted:
a **bare TCP RST/FIN** (`is_closing(flags) && !has_syn(flags)`). It is NOT an
initial SYN, so the `is_initial_syn` exclusion above misses it, and it is not
UDP. Reaching this fast path it was therefore fast-pathed into a NAT-less,
reverse-keyed seed — the same seed-a-closing-session failure the local
session-miss path already rejects.

**The bug.** #4400 added `strict_syn_check_drops_new_flow(protocol, flags) ==
PROTO_TCP && is_closing(flags) && !has_syn(flags)` and dropped a bare RST/FIN
on the LOCAL session-MISS cold path — an immediately-closing session has no
forwarding value (pure churn, a cheap RST/FIN-flood DoS surface). But the
fabric return fast path had no equivalent guard. A transit bare RST/FIN to a
locally-**HAInactive** RG is converted to a `FabricRedirect` by the safety net
(`resolve_fabric_redirect` / the HAInactive downgrade in
`enforce_ha_resolution_snapshot`) and forwarded to the peer. On the peer it
arrives as **fabric ingress**, misses every session scope, and
`cluster_peer_return_fast_path` adopted it — installing on the peer, **via the
trusted fabric path**, exactly the phantom-closing session the peer's own
#4400 guard prevents locally. It is gated behind the trusted internal fabric
link (not externally forgeable without targeting an HAInactive RG), so the
impact is per-worker session-table churn on the peer, not a data-plane
compromise — but it defeats the #4400 invariant across the fabric.

**The fix.** `cluster_peer_return_fast_path` now returns `None` for
`PROTO_TCP && is_closing(flags) && !has_syn(flags)` (the SAME predicate as
#4400). A bare RST/FIN falls through to the peer's normal forward decision,
whose own session-miss #4400 guard drops it — no reverse seed installed. This
completes the fast-path flow-initiator-exclusion invariant: it fires ONLY for
provably-return traffic, excluding the TCP initial SYN, the ICMP echo request,
all UDP, AND the bare TCP RST/FIN. The legitimate fabric-forward for an
established synced session is untouched — an established flow's real RST/FIN is
served by `resolve_flow_session_decision` (the synced session) before this
point, so it is a session HIT, never session-less. TCP data (non-SYN,
non-closing) and ICMP echo-reply return traffic continue to fast-path.

RED-on-revert coverage: `forwarding/tests.rs`
`cluster_peer_return_fast_path_skips_bare_rst_fin_4453` (bare RST / FIN /
FIN|ACK / RST|ACK against the same ForwardCandidate-resolving target the
ICMP-reply test uses — returns `Some` on revert, `None` with the fix)
alongside the preserved `_allows_sfmix_to_lan_reply`,
`_skips_udp_new_flow_4439`, `_skips_pure_tcp_syn`, and
`_skips_icmp_echo_request`.

## Every markerless protocol must be excluded, not just UDP (#4414) — HISTORICAL (removed #6478)

#4439 excluded UDP and #4453 excluded the bare TCP RST/FIN, but the guard was
still enumerated protocol-by-protocol. Its own stated invariant — *fire only
for provably-return traffic, and every protocol without a flow-initiator
marker (like UDP) can open a NEW flow so must be excluded* — was applied to
UDP alone. **Every other markerless L4 was left adopted:** ESP, AH, GRE, SCTP,
OSPF, and any other IP protocol that is neither TCP nor ICMP/ICMPv6 has no
"non-initiating" form, exactly like UDP.

**The bug.** A session-less packet of such a protocol — a genuinely NEW
forward flow (e.g. an outbound ESP/GRE/SCTP flow that ingressed the
locally-**HAInactive** node and was fabric-redirected to the RG owner) —
reached `cluster_peer_return_fast_path`, resolved to a `ForwardCandidate`, and
was adopted as return traffic. The two #4439 failures followed on the owner,
now for the whole non-TCP/non-ICMP protocol space:

1. **NAT bypass.** The reverse seed carried `NatDecision::default()`, and the
   redirecting node keeps `apply_nat_on_fabric = false` (it forwards the
   original pre-NAT frame, deferring NAT to the owner), so the source-NAT a
   new outbound flow requires was applied by *neither* node — the internal
   source address/port left on the wire.
2. **Session-state corruption.** The owner installed a **reverse-keyed**
   (`SessionOrigin::ReverseFlow`) session for what was actually a forward
   flow, so subsequent packets and the real reply resolved against a
   mis-directioned session.

Both failures share one root cause: a NON-return flow taking the return fast
path. Confirmed 2× (opus-review-171 M-3 / ps-review-017 P7).

**The fix.** `cluster_peer_return_fast_path` now returns `None` for any
`meta.protocol` that is not `PROTO_TCP`, `PROTO_ICMP`, or `PROTO_ICMPV6`
(subsuming the #4439 UDP-only guard). Only TCP and ICMP/ICMPv6 carry a
distinguishable initiator form — TCP excludes the initial SYN and bare RST/FIN,
ICMP excludes the echo REQUEST — so the surviving admitted set is exactly the
provably-return forms: established TCP (non-SYN, non-closing) and ICMP/ICMPv6
echo-reply / error responses. A markerless-protocol packet falls through to
the owner's normal forward decision, where — because the RG owner resolves it
to a `ForwardCandidate` (not a `FabricRedirect`) — source-NAT is applied
(`apply_nat = !fabric_redirect || apply_nat_on_fabric` is `true` for a
non-redirect egress) and a FORWARD session is installed. This closes BOTH the
NAT bypass and the reverse-seed corruption in one change, since both stem from
the single "non-return flow on the return fast path" root cause.

The legitimate fabric-forward for an established synced session is untouched:
it is served by `resolve_flow_session_decision` (the synced session + #2120
standby retention) before this session-less fast path, so it is a session HIT.

This completes the flow-initiator-exclusion invariant as a positive
allow-list rather than a growing deny-list: the fast path fires ONLY for TCP
and ICMP/ICMPv6 in their return forms, and refuses UDP and every other
markerless protocol.

RED-on-revert coverage: `forwarding/tests.rs`
`cluster_peer_return_fast_path_skips_markerless_proto_new_flow_4414` (ESP / AH
/ GRE / SCTP / OSPF against the same ForwardCandidate-resolving target the
ICMP-reply test uses — returns `Some` on revert, `None` with the fix)
alongside the preserved `_allows_sfmix_to_lan_reply`,
`_skips_udp_new_flow_4439`, `_skips_bare_rst_fin_4453`, `_skips_pure_tcp_syn`,
and `_skips_icmp_echo_request`.

## The zone-encoded stamp must prove it came from the peer (#6458)

The V1 zone-only synthetic source MAC (`02:bf:72:fe:<hi>:<lo>`) exists so a
new flow whose ingress-RG primary and egress-RG primary differ — split-RG
active/active steady state, or an asymmetric failover window — can be
punted raw to the egress RG owner and admitted there under the TRUE zone
pair. Before #6458 the receive-side decode
(`parse_zone_encoded_fabric_ingress_from_frame`) validated only fabric
ingress + magic bytes + that the zone id exists, and every session-MISS
consumer (zone-pair policy, screens, SYN cookie, IKE admission,
host-inbound, `cluster_peer_return_fast_path`) preferred the decoded
override over the interface-derived zone. `StableZoneID` is a public FNV-1a
name hash (`pkg/config/zoneid.go`), so any L2-adjacent host on the fabric
segment could compute the stamp offline and PICK the ingress zone the
receiving node evaluates under — a fail-open of the zone-policy, screen,
and host-inbound trust boundaries (a forged `mgmt` stamp made the
management plane reachable from the fabric segment with no transit policy
at all).

### Why validation, not removal

Deleting the override on session miss (the issue's option (a)) fails
closed but ALSO fails the legitimate case the stamp exists for: the owner
can no longer evaluate the true zone pair for a punted new flow, so every
split-RG active/active flow and every asymmetric-window new flow
default-denies permanently (see
`docs/active-active-new-connections.md`). The stamp is the only carrier of
the true ingress zone on the receiver, so the fix VALIDATES it instead.

### The validation (receive side)

A stamp is honored only when ALL of the following hold, in addition to the
pre-existing gates (fabric ingress, magic, id != 0, zone exists):

- **V1a — unicast to our fabric link.** The frame's destination MAC must
  equal the matched fabric link's `FabricLink.local_mac`
  (`forwarding::fabric::zone_encoded_fabric_stamp_valid`). The legitimate
  sender always unicasts the redirect to the peer's fabric MAC
  (`resolve_fabric_redirect_from_list` sets
  `neighbor_mac = fabric.peer_mac`; on the IPVLAN fabric the peer's
  neighbor MAC and the receiver's `local_mac` are the same
  parent-shared MAC). Broadcast/multicast sprays and off-target frames
  are rejected.
- **V1b — RG binding.** The claimed zone must have at least one RG-bound
  member interface (new `ForwardingState.zone_to_rgs`, built from
  `ifindex_to_zone_id` x `EgressInterface.redundancy_group`). At least
  one bound RG not forwarding-active locally PROVES a peer punt.
  When EVERY bound RG is forwarding-active locally the stamp is
  **ambiguous** (#15916): the co-moved legitimate punt (all data RGs
  on the receiver; the peer received the frame on its reth member
  of the same zone and punted it to the owner) is byte-identical to
  a forged clone, so stage 9 no longer drops it — the claimed zone
  is withheld from every policy/NAT/host-inbound consumer until the
  V2 owner-RG gate proves the packet's own resolution is locally
  owned (`FabricStampDisposition::AmbiguousLocalZone` →
  `promote_ambiguous_fabric_zone`). Zones with no RG-bound members
  (`mgmt`, `control`, empty zones) can never be legitimately stamped
  — this kills the host-inbound variant. Evaluated once at stage 9
  (`stage_classify_fabric_ingress`), so screens / SYN cookie / IKE
  admission consume only validated or owner-promoted zones.
- **Owner-RG binding (the #6458 V2 gate).** The validated override is
  honored only through `admission_zone_override` in
  `userspace-dp/src/afxdp/poll_descriptor/transit_policy.rs` (#17031:
  the ONE from-zone rule — owner-RG gate plus #15916 ambiguous-stamp
  promotion, in that order, and nowhere else). Every session-MISS
  zone-pair computation and every consumer that must agree with it
  (zone-traffic counters, flow-cache seed stamp, queued embedded
  ICMP) resolves its from-zone through that function; the peer punts
  a new flow to us only because WE own its egress RG
  (`owner_rg_for_resolution` locally active). This binds the stamp to
  the packet's actual forwarding outcome, including the rg-0
  local-delivery case V1b cannot see.

### V2 peer ingress identity for NAT scope (#11337)

V1 carries only the zone, so an RI deployment cannot match a punted packet's
`from interface` or `from routing-instance` NAT scope on the receiver. V2 uses
the reserved source-MAC prefix `02:bf:73` followed by a 24-bit stable scope ID.
The ID is FNV-1a-derived from the zone ID, configured interface name, and
routing-instance name; it never uses a node-local Linux ifindex. Each node
builds the ID-to-local-logical-ifindex map from its own forwarding snapshot.
If two distinct configured identities collide, the builder omits that ID and
falls back to V1 rather than choosing one scope.

The receiver first applies the existing V1 fabric-link/destination and zone
ownership checks, then requires the V2 ID to exist locally and — for a
proved peer punt — its exact interface redundancy group to be peer-owned.
A valid V2 stamp supplies the peer's logical interface for DNAT and SNAT
interface/RI scope. DNAT uses the validated ingress identity directly;
SNAT uses it only when the existing owner-RG gate retains the stamped
zone. V1 remains accepted for compatibility, but has no recoverable peer
interface/RI identity and therefore keeps the legacy local-fabric scope
behavior. In the #15916 ambiguous shape (the identity's RG is locally
active because every bound RG is) the V2 stamp degrades to
`Ambiguous`: the scope ifindex is withheld at stage 9, so no
pre-promotion DNAT scope consumer sees it. If the owner-RG gate
later promotes the claimed zone, the same scope ifindex is attached
for SNAT scope on the flow-backed and flowless miss paths, exactly
as the local ingress identity for that claimed interface; it is
never attached when promotion fails.

This deterministic ID is a scope selector, not authentication: the shared-L2
forgery residual described below still applies.

### Pre-routing NAT under an ambiguous stamp (#16045)

Pre-routing NAT (static / pool DNAT, persistent-NAT, NPTv6 inbound,
NAT64 classification) runs BEFORE the session-miss owner-RG gate, so
an ambiguous arrival reaches it with the claimed zone (and, for V2,
the peer NAT-scope ifindex) still withheld. The scope therefore
resolves from the LOCAL fabric/logical identity — the fabric
interface's own zone / config name / routing-instance — and is
stamped `ambiguous_provenance`
(`prerouting_ingress_scope_ambiguous`). Under that stamp every
scoped matcher fails closed on a SCOPE-CONSTRAINED match (a rule
scoped on zone / interface / routing-instance): pool DNAT returns
its Poisoned drop, static DNAT withholds the translation, NPTv6
returns Untranslatable, NAT64 returns MatchUnavailable, and the
persistent-NAT reader is skipped. UNSCOPED rules are unaffected —
they fire under every ingress identity, so their match is valid
provenance under any later promotion. The claimed zone is never
substituted into the pre-routing scope: granting it before owner
proof would violate the withholding above. The decisive fixture is
the co-moved owner shape (claimed `lan`, local fallback zone named
`fabric`): a `from zone fabric` DNAT cannot fire prematurely, a
native ingress in the `fabric` zone still translates, a `lan`-scoped
DNAT stays withheld, and an unscoped DNAT still translates
(`*_16045` in `prerouting_scope_tests.rs`).


### Resulting posture

- **Single-primary cluster (the normal mode), pre-#15916:** the primary
  rejected every stamp at stage 9 (V1b: every zone's RGs are ALL local);
  the backup rejected every stamp for new-flow purposes (V2: no owner RG
  is locally active). **Post-#15916:** the primary's stamps are
  Ambiguous, not rejected — a stamp whose packet resolves to a
  locally-owned egress is promoted and adjudicated exactly as a local
  ingress in the claimed zone (this is what lets the co-moved
  legitimate punt through; it is also the widened residual below).
  The backup is unchanged: no owner RG is locally active, so nothing
  promotes, and the Stage-11 IKE host-inbound gate (same V2 owner
  binding resolved from the packet's local destination address,
  `gate_fabric_zone_override_on_local_owner_rg`) still denies a forged
  stamped NEW IKE initiation to the backup's reth address.
- **Split-RG active/active:** exactly the stamp shapes matching the live
  RG split (claimed-zone RG remote + resolution-owner RG local) are
  honored — the legitimate punt keeps working (pinned by
  `legitimate_fabric_punted_flow_still_admitted_6458` and
  `legitimate_fabric_punted_host_inbound_still_admitted_6458`). A zone
  spanning MULTIPLE RGs keeps the stamp whenever at least one bound RG is
  peer-active (the V1b NONE-active form over-rejected that shape; the
  `zone_encoded_fabric_stamp_honored_for_multi_rg_zone_split_6458` pin
  covers it). When every bound RG is locally active (co-moved), the
  stamp is Ambiguous and promotion decides (pinned by
  `co_moved_punt_admitted_when_all_data_rgs_local_15916`, v4+v6, and
  `co_moved_v2_scoped_stamp_is_ambiguous_without_scope_15916`).
- **A rejected (Invalid) stamp** is dropped at stage 9 before session
  lookup (`invalid_fabric_stamp_drops`). An ambiguous stamp that
  fails promotion degrades to the UNSTAMPED fabric-frame posture (the
  fabric interface's own zone governs policy, screens, and
  host-inbound) — never below it.

### Screens and SYN-cookie on ambiguous arrivals (#16051, RN-04)

Stage 10 (screens + SYN-cookie) runs BEFORE any forwarding resolution
exists, so the owner-RG promotion above cannot adjudicate its zone —
yet resolving the profile from the raw fabric ingress alone skipped
the claimed zone's profile entirely: a co-moved flow whose claimed
zone carried a screen the fabric zone lacks was admitted unscreened
and only then promoted. The stage now judges the packet under a
UNION of the two candidate profiles (`screen_zone_roles` →
`ScreenState::stateless_screen_drop_for_zones`):

- The RAW ingress zone is always the positional first role — even when
  it has no screen state — and keeps its full profile: flood/cookie state,
  counters, and challenges are charged exactly as for a local arrival
  (plus the #4155 fabric rate-skip). This is also the zone that
  validates a returning cookie ACK — the peer that minted the cookie
  screened under it.
- The withheld CLAIMED zone contributes ONLY a stateless veto
  (LAND, TCP-flag, fragment, and source-route screens — the
  side-effect-free set, with the #7168 conservative default for a
  referenced-but-unresolved claimed profile). A claimed stateless
  Drop recycles the packet at stage 10 (or vetoes a Validated cookie
  ACK on the session-miss arm); a claimed `alarm-without-drop`
  profile makes the veto log-only. The claimed zone charges no flood
  sketch, mints no SYN-cookie challenge, and grants no
  validated-client bypass — it can only subtract, never admit — so
  no claimed-zone state is created before owner proof and no
  premature SYN-ACK is possible (the #15947 deferred-challenge final
  admission still governs any reply).

Residual (bounded): rate-based screens (SYN/ICMP/UDP flood) of the
claimed zone do not fire pre-promotion; they fire on the true ingress
node for a legitimate punt (#4155) and, for a forged clone, the
packet is still adjudicated as a local ingress in the claimed zone
once promoted (the accepted residual below). A stateless forger
therefore gains nothing: any packet the claimed profile would drop
statelessly is dropped, and everything else receives exactly the
promoted adjudication.

RED-on-revert coverage: `afxdp/tests_fabric_zone_stamp.rs`
(`ambiguous_claimed_zone_screen_drop_applies_16051` — claimed `lan`
syn-fin drop applies, no session/forward/SYN-ACK; control
`ambiguous_clean_syn_still_admitted_16051` — clean SYN still promoted
and admitted).

### Residual (accepted, documented)

On a SHARED fabric segment, an attacker can clone the exact stamp
shape of a currently-legitimate punt (unicast dst to the fabric MAC,
configured zone) — byte-identical to the real thing at L2, so no
receiver-side check can reject it without also rejecting the
legitimate flow. Pre-#15916 this clone worked only during a live RG
split (the claimed zone needed a peer-active RG). Post-#15916 it
works in ANY placement, including single-primary: the ambiguous
stamp is promoted whenever the forged packet's own resolution is
locally owned, and the flow is then adjudicated exactly as a local
ingress in the claimed zone — no more, no less. The forger gains
only zone attribution the packet would have received had it
ingressed locally in that zone; flows whose resolution is not
locally owned promote nothing. Full closure on a shared segment
requires a cryptographic boundary: run the fabric direct-attached
(the Junos requirement) or under MACsec. This is the same
trust-domain boundary #4107 draws for the fabric CONTROL plane.

RED-on-revert coverage: `forwarding/tests.rs`
(`zone_encoded_fabric_stamp_rejected_on_non_unicast_dst_6458`,
`zone_encoded_fabric_stamp_ambiguous_when_claimed_zone_rg_local_15916`,
`_rejected_for_zone_without_rg_members_6458`,
`gate_fabric_zone_override_on_owner_rg_6458`,
`zone_to_rgs_built_from_member_redundancy_groups_6458`) and the poll-loop
end-to-end pins in `afxdp/tests_fabric_zone_stamp.rs`
(`ambiguous_stamp_with_local_owner_is_adjudicated_like_local_ingress_15916`
— the documented-residual admission, asserted;
`co_moved_punt_admitted_when_all_data_rgs_local_15916` — RED when the
ambiguous disposition is reverted to a stage-9 drop;
`forged_fabric_stamp_denied_for_host_inbound_when_owner_rg_remote_6458` —
RED when the V2 gate is neutralized), plus the split-RG preservation pins
named above.

## The cluster-peer return fast path is removed (#6478)

The sections above describing `cluster_peer_return_fast_path` and its
#4439/#4453/#4414 guard set are HISTORICAL. The fast path adopted
session-less fabric-ingress TCP SYN-ACK / ACK / ICMP echo-reply forms
into a NAT-less (`NatDecision::default()`), reverse-keyed
(`SessionOrigin::ReverseFlow`) seed gated only on the zone-encoded stamp
— the residual the guard set deliberately left open for the sync-race
sub-window. After #6458's stamp validation a forged frame can still pass
V1 on any node where the claimed zone's RG is remote (the single-primary
backup, and every split-RG placement), so the seed stayed forgeable: one
packet forwarded with no policy and no NAT, plus same-tuple fabric-ingress
packets hitting the seed for its lifetime. (The verifier's owner-sync hop
was refuted — reverse + fabric_ingress seeds are excluded from every
export path — so the residual was always confined to the receiving node.)

The fast path and its call site are REMOVED. Session-less fabric-ingress
packets now take the normal session-miss path: zone-pair policy under the
#6458-validated zone, source-NAT applied, and a FORWARD session when permitted.
With `security flow tcp-session no-syn-check` configured, a session-less
fabric-ingress ACK can use the standard asymmetric-routing pickup (#3152);
otherwise non-SYN misses are dropped by the default SYN-first admission gate.
Without `no-syn-check`, the sync-race sub-window the fast path covered (a
peer-punted return packet arriving before its synced session installs) still
drops by default, which the #6478 verifier prefers over unauthenticated
seeding. Configuring `no-syn-check` deliberately admits policy-permitted
non-closing ACK misses for the requested mid-stream pickup.
A genuine established flow's return traffic is unaffected: it is a session HIT
served by `resolve_flow_session_decision` (synced session + #2120 standby
retention) and never reached the session-less fast path.

### Two corrections to the paragraph above (#7770)

Both were measured against the code path rather than reasoned from it, and
both changed what the residual is.

**The drop is a POLICY DEFAULT-DENY, not `HAInactive`.** This section used
to attribute it to "the return direction's resolution on the receiving node
is HAInactive until the RG converges". It is not. Driving a session-less
`wan -> lan` fabric-ingress return frame through the real poll loop with the
LAN RG local and the WAN RG remote emits
`PolicyDeny action=0 reason=5 ingress_zone=wan egress_zone=lan
policy_id=4294967295`, with `missing_neigh=0`, zero sessions installed and
zero forwards queued. `reason=5` is the TRANSIT policy deny and
`policy_id=4294967295` is the no-match default. The mechanism is that
`wan -> lan` has no permit **by design** — return traffic is admitted by a
SESSION, never by policy — so the receiving node is being asked for a
decision policy alone can never authorise. That matters because the two
attributions imply different fixes: an `HAInactive` drop resolves itself
when the RG converges, and a default-deny does not.

**It is not "confined to the race window", because the window does not
close.** The old wording — "until the RG converges", "the loss is confined
to the race window" — describes a transient. A LAN/WAN redundancy-group
SPLIT (RG0+RG1 on one node, the LAN RG on the other) is a legitimate steady
state reached by two supported `request chassis cluster failover
redundancy-group N node M` commands, and nothing warns that the groups are
now split. In that placement the RGs never converge, so every NEW flow
re-enters the race and pays one packet — measured at 12.5% of an 8-packet
probe in both address families, unchanged on a fresh probe 45 s later.
Long-lived TCP absorbs it as one retransmit; short request/response flows
and UDP (DNS especially) do not. The remedy is below; this paragraph is kept
because the two attributions above are what a reader has to have discarded
before the remedy makes sense.

**Coverage note.** The two RED-on-revert cells listed below drive
`lan -> wan` — the fixture's only permitted pair — so neither exercises the
return direction this residual lives in. That direction is now pinned by
`fabric_ingress_return_traffic_is_denied_on_the_lan_node_7770` in the same
file, which asserts the deny's zone pair and `policy_id` rather than only
the absence of a session (an unstamped frame produces byte-identical
counters). Measured: implementing "skip policy for fabric-ingress packets"
— the tempting fix, ruled dead because it would upgrade the residual below
into a full zone-policy bypass — reds that one cell and no other in the
suite.

### The remedy: the punting node adjudicates and seeds (#7770)

The design question the thread posed was WHERE the return-path authorisation
record lives. It lives on the punting node, and it is an ordinary SESSION.

When a session-MISS packet's resolution is `FabricRedirect` — the flow is about
to leave across the fabric because the peer owns its egress RG — the punting
node now evaluates the flow's REAL zone pair and, on a permit, installs a
`SessionOrigin::FabricPuntSeed` session for it before punting.
`should_seed_fabric_punt` is the gate and `fabric_punt_seed_metadata` does the
adjudication (`afxdp/forwarding/fabric.rs`); the arm is in the session-miss
block of `poll_descriptor`. The peer's return then arrives off the fabric and
is a session HIT, served by `resolve_flow_session_decision` exactly as return
traffic is supposed to be — never by policy, which is the thing `wan -> lan`
can never grant.

**Direction of the change.** It adds no drop site: a deny, an unresolvable zone
pair or a full session table all leave the packet's disposition untouched and
the punt proceeds exactly as before, with the peer adjudicating it as it does
today. Nothing that is permitted today becomes denied. One thing that is denied
today becomes permitted — the reply of a flow this node itself ingressed and
its own policy permitted — and that is not a privilege the requester did not
already hold.

**Why it is not the option that was ruled dead.** "Skip policy for
fabric-ingress packets" would honour a claim carried in the fabric stamp, which
on a shared fabric segment during exactly this split is forgeable (#6458's
accepted residual). The seed is the opposite: it is minted only from a packet
that ingressed on one of THIS node's own interfaces and passed THIS node's own
policy. `should_seed_fabric_punt`'s `!fabric_ingress` condition is what
guarantees that, and it is asserted directly
(`should_seed_fabric_punt_binds_each_condition_7770`) because inline in the poll
loop it was unreachable-by-construction and no mutation could bind it.

**Why the record was ALSO said to be dead.** The earlier framing rejected "the
redirecting node records the session" on the grounds that the redirecting node
"never evaluates policy for the flow, so it would be minting sessions for
traffic it never authorised". That was a description of the code, not a
constraint on it. Adding the evaluation is the difference, and it costs one
policy lookup on a path that only exists while an RG is split.

**What the seed deliberately is not.** It is NAT-free and is only seeded for a
flow carrying no ingress translation. The peer's NAT is transparent to the
punting node — the peer translates on its egress and untranslates on its
ingress, so the punting node sees tuple `T` outbound and `reverse(T)` inbound
whatever happened in between — but an ingress DNAT applied on the punting node
would rewrite the tuple before the punt, so those flows keep the old behaviour
rather than seeding a key that would not match. It carries no
`policy_counter*` (the peer counts the policy hit when it adjudicates the
punted packet; counting here too would double-count every punted flow) and no
`log_session_*` (one flow must not emit SESSION_CREATE/CLOSE records from two
nodes). It does not bump `session_creates`, so the punting node's
operator-visible create accounting is unchanged.

**It never leaves the node.** `SessionOrigin::is_transient_local_seed` covers
it, so the helper emits no Open delta for it and the owner-RG bulk export skips
it — the authoritative session for a punted flow is the peer's, and two nodes
claiming authority for one flow is what #518/#5007 exist to prevent. The Go
daemon filters the origin as well
(`transientLocalSeedOrigins`, `pkg/daemon/daemon_ha_userspace_stream.go`),
belt to that suspenders, because #6599 measured what a FabricRedirect-
disposition Open delta does when it reaches the peer: it overwrites the owner's
authoritative session family under latest-generation-wins, and a punt seed is
the worst shape of that class (right disposition, no NAT). The two lists are
held in agreement by `TestTransientLocalSeedOriginsLockstepWithRust7770`, which
parses the helper's own classification rather than restating it.

**The state cost, named.** During a sustained split the punting node now holds
one session per punted flow where it previously held none, bounded by the same
`max_sessions` cap as any other session and idling out on the admitting
application's window. That is the same order as the session count the peer
already holds for those flows.

RED-on-revert coverage for the remedy:
`fabric_punt_seed_admits_the_peers_return_7770` (punt seeds; return admitted;
plus a no-seed control and a denied-punt control, either of which alone would
let a blanket relaxation pass),
`fabric_ingress_never_mints_a_punt_seed_7770`,
`should_seed_fabric_punt_binds_each_condition_7770`, and
`fabric_punt_seed_adjudication_records_no_policy_hit_12212`.
`fabric_ingress_return_traffic_is_denied_on_the_lan_node_7770` is UNCHANGED and
still green: an unsolicited fabric-ingress return, with no seed behind it, is
still denied.

RED-on-revert coverage: `afxdp/tests_fabric_zone_stamp.rs`
`fabric_ingress_syn_ack_seeds_no_reverse_session_6478` and
`fabric_ingress_icmp_echo_reply_seeds_no_reverse_session_6478` — both
drive the real poll loop with a validated-stamp SYN-ACK / echo-reply in
the split-RG placement and assert the packet tuple NEVER resolves to a
`SessionOrigin::ReverseFlow` seed (verified RED against the pre-removal
code: the lookup returns `Some(ReverseFlow)`), and that the SYN-ACK
installs the policy-path forward + reverse companion pair with
source-NAT instead. The #4439/#4453/#4414 guard tests were removed with
the function they guarded.

## The fabric link can be lost at COMMIT, not just at runtime (#8444)

Everything above assumes `cc.FabricInterface` is set. It is not configured
directly — it is DERIVED, and until #8444 a typo could leave it empty with no
commit-time signal at all.

`deriveFabricInterface` (`pkg/config/compiler_derivations.go`) walks the `fabN`
interfaces and selects the first whose `member-interfaces` list contains a name
that both parses to an FPC slot (`InterfaceSlot`) and maps to THIS node
(`SlotToNodeID`). Everything in this document is gated downstream of that:
`pkg/daemon/daemon_run_bringup.go` skips every fabric bring-up when the derived
interface is empty. So a member name that does not parse produces no fabric
link, no cross-chassis redirect, no session sync and no config sync — while the
config commits clean and `show configuration` reads back exactly what was typed.

Two spellings reached that state, both measured through `configstore.CheckText`:

- `fabster` — an outright typo (no `-<fpc>/` to parse);
- `ge-0-0-0` — the KERNEL name form. This one matters more than it looks: it is
  what networkd renames the NIC to and what several other surfaces in this tree
  accept, so it is a plausible thing to type in a fabric stanza. It derived
  nothing on EITHER node **until #8829**, which is no longer true: `InterfaceSlot`
  now parses the operational dash spelling, so `ge-0-0-0`/`ge-7-0-0` derive
  `fab0`/`fab1` exactly like the slash form, and both spellings reach the same
  kernel netdev at bring-up because every consumer normalises through
  `LinuxIfName` (which is idempotent on the dash form). It is therefore no
  longer rejected, and no longer an outage.

`validateFabricMemberDefinedStrict` rejects the remaining case — a member that
parses to no FPC slot at all, such as `fabster` — at commit / commit-check,
naming the fab interface and the offending member. It checks slot-parseability,
NOT existence under `interfaces` — a fabric member is a bare NIC and correctly
has no `interfaces` stanza of its own (neither `ge-0/0/0` nor `ge-7/0/0` has one
in `docs/ha-cluster-userspace.conf`), so an existence check would have rejected
the canonical production config on both nodes. The tolerant `Store.Load` /
`Store.SyncApply` ingress downgrades the rejection to a warning (#1960
no-brick). Full rationale, the measured derivation table, and the deliberate
scope boundary (`ge-0/0/99` — parses, derives, then fails visibly at netlink) are
in `docs/config-schema.md` § "chassis-cluster fabric `member-interfaces` name
validation (#8444)".

## Fabric stamp authentication: document-and-constrain (#10105)

Parent-filed from the #9901 lane (F-073 residual): the baseline V1 zone stamp
(`02:bf:72:fe:<hi>:<lo>`, `FABRIC_ZONE_MAC_MAGIC`, the low 16 bits of the u32
`StableZoneID`, big-endian; see #18518 below) is
cloneable by any L2-adjacent host on a shared fabric segment. #9901 wired
`routing_table` via the `ingress_routing_domain` SSOT without changing that
wire format and left this protocol-design question: shared-secret MAC vs
asymmetric signatures vs document-and-constrain. Decision: **document-and-
constrain**. #11337 later adds V2's deterministic NAT-scope selector
(`02:bf:73:<24-bit-id>`); it is also public and is not authentication.

### Threat model and observability

Production L2-adjacency inventory is not observable from this repository, so
the following separates known reference topologies from the possible attacker
placement. The shipped/reference wiring is private; a production shared VLAN
or hypervisor/switch-port co-tenant is a deployment possibility, not a claim
that the repository has measured one.

- V1 and V2 each occupy the full 6-byte source MAC. V1 carries a public
  `StableZoneID`; V2 carries a deterministic 24-bit NAT-scope ID derived from
  public configuration (`resolve_fabric_redirect_with_nat_scope_id`,
  `userspace-dp/src/afxdp/forwarding/fabric.rs`). Neither includes a secret or
  cryptographic authenticator.
- The sender emits V1 when only a zone is available; #11337 emits V2 for an
  initial punt with an unambiguous configured ingress scope and preserves an
  already validated V2 stamp on a re-punt. The receiver parses either format
  at stage 9 on the per-packet poll path
  (`stage_classify_fabric_ingress`, `userspace-dp/src/afxdp/poll_stages.rs`).
  In split-RG active/active, stamp traffic is per-packet at fabric line
  rate — any per-packet verify must cost nanoseconds, and any crypto
  verify could only afford to run where the stamp drives a decision
  (session-miss / V2 sites, new-flow rates).
- All reference wiring keeps the fabric data link a private L2 domain:
  direct cable (the Junos requirement), or a dedicated bridge carrying
  exactly the two peers (test: `bpu-fab0` in
  `docs/ha-cluster-userspace-wiring.yaml`, heartbeat separately on
  `bpu-hb0`). L2-adjacent therefore means a THIRD speaker on that domain:
  compromised host/hypervisor, shared-VLAN misprovision, co-tenant on
  shared switching.
- Single-primary steady state post-#15916: the backup still degrades
  every stamp (no locally-active owner RG, nothing promotes), but the
  primary promotes an ambiguous stamp whose packet resolves to a
  locally-owned egress (see the #6458 section above). The residual
  therefore needs only a shared segment AND L2 position — no live RG
  split. Direct-attached / MACsec fabric remains the closure.

### Why not asymmetric signatures

Rejected as dominated on every axis. A reproducible single-thread baseline is
recorded in `docs/log/10105.md` (Go 1.26.4 stdlib, Intel Xeon D-2146NT @
2.30 GHz): 1,000,000 Ed25519 verifies took 88.07 s (88,066.9 ns each = 88.07
cores at 1 Mpps), and 1,000,000 signs took 36.55 s (36,552.4 ns each =
36.55 cores at 1 Mpps). The same-message HMAC-SHA256 compute+compare baseline
was 3,439.1 ns (3.44 cores at 1 Mpps). These are Go bounds, not Rust
dataplane throughput claims, but the exact recipe is preserved for reruns.
Per-packet verification at stage 9 is infeasible on this measured baseline;
miss-only verification is about 0.88 cores at 10 k miss/s, but leaves an
L2-spammer CPU-DoS lever. Sender signing remains about 0.3655 cores at 10 k
redirects/s. Signature deployment lacks authenticated peer-public-key
provisioning/rotation and private-key storage lifecycle in this cluster;
mTLS/PKI is one possible heavier mechanism, not a prerequisite of signatures.
MAC can reuse the existing domain-separated control-link PSK. Both peers are
equally trusted stamp issuers in different RG placements, so signatures add
no non-repudiation value.

### Why not a shared-secret MAC now

Deferred as disproportionate, not as unbuildable. The issue's "needs key
distribution" framing is stale: `chassis cluster authentication-key` is
commit-mandatory (#6611 gate,
`pkg/config/compiler_uniformgates_cluster_zone.go:469-523`) with rotation
overlap (`additional-authentication-key`, #6630), and the same PSK already
keys the heartbeat HMAC (XPFA trailer, #4326, hardened #6669), fabric-gRPC
auth (#4357), and sync auth (#4369) — domain-separated reuse is
precedented. What defers it:

- No wire room: an inserted authenticated envelope/header would shift L3
  offsets through the XDP shim and `verified_l3_or_stamp`; an appended tag
  avoids that offset shift but changes frame length, MTU/MSS and padding
  parsing. Either form is a full wire revision, not a field addition.
- A tuple-bound MAC stops zone-byte cut-and-paste but NOT an exact replay of
  an authenticated first packet. Replay resistance requires sender epoch plus
  per-flow/packet sequence or nonce and a receiver replay window; packet
  reordering across workers requires sharded state or cross-worker
  coordination, failover must transfer epoch/high-water state, and reboot
  needs a fresh epoch handshake or durable counter. A miss-only MAC may
  explicitly accept ordinary L2 replay as out of scope, but it cannot claim
  complete anti-replay authentication.
If shared-segment active/active must ever be supported, the sketched path is
domain-separated PSK MAC over (zone, inner tuple, epoch, sequence/nonce),
verified at session-miss sites with replay-window state, then dual-parse
rollout. That worker/reorder/failover state cost is intentionally deferred;
signatures stay rejected even then.

### The constraint (the operative support boundary)

The fabric DATA link MUST be a private L2 domain: a direct cable, a
dedicated VLAN/bridge with no third speaker (a 2-member bridge is
point-to-point-equivalent for unicast and complies), or operator-switch-
provided MACsec. Multi-tenant shared switching is UNSUPPORTED wherever an
RG split is possible (split-RG active/active steady state, asymmetric
failover windows). Single-primary clusters are unaffected by segment
sharing for the stamp residual (V1b+V2 close it on both nodes) but SHOULD
still run private L2 — defense in depth, and the control plane assumes an
operator-controlled segment too (#4107).

Explicit non-promise: product MACsec itself is unimplemented
(`docs/vsrx-gaps.md`), so "or under MACsec" in the #6458 residual and the
`fabric.rs:285-290` comment can only be satisfied by the OPERATOR's
switching/NICs today — the implementable half of the constraint is the
private L2 domain.

### Why no configuration guardrail knob

The compiler cannot hard-reject sharedness: a `fabric-interface` name says
nothing about the cable plant, so no reliable software signal can distinguish
a direct cable from an unsafe shared switch. An attestation-only configuration
knob would be theater. The compiler DOES have a real, useful signal that a
fabric trust boundary exists, however: a non-empty `fabric-interface` or
`fabric1-interface`. The strict path therefore appends
`fabricStampSharedSegmentAdvisories10105` (#10105), while its dedicated
`suppressFabricStampAdvisory` option keeps tolerant boot/peer-sync paths quiet.
This is an operator guardrail, not behavior-changing enforcement; disabling
stamps on a declared-shared fabric would be forwarding logic and is out of
scope. The existing control-link PSK mandate remains separately enforceable
(#6611).

### Acknowledging the reminder, and watching for a violation (#18719)

The reminder used to print on EVERY commit of every cluster, whatever the
commit touched, so operators learned to skip the warning block. It is now a
constraint reminder in the #18719 sense (`docs/config-schema.md`,
"Constraint reminders are acknowledgeable or change-scoped"):

- **Acknowledgeable, per link, without asserting authentication.**
  - `set chassis cluster fabric-interface-private` (and
    `fabric1-interface-private` for a second fabric) is the operator's
    statement that the link is an isolated two-peer L2 domain:
    direct-attached, or a dedicated VLAN/bridge. It silences the #10105 line
    and does NOTHING else. It compiles to `FabricLinkPrivate`, which never
    feeds `FabricLinkAuthenticated`, the dataplane's per-link
    `link_authenticated`, or any stamp-trust decision.
  - The #16023 attestation `fabric-interface-authenticated` also silences
    it, but set it ONLY when MACsec/802.1X is actually configured on the
    link. Under `security flow require-authenticated-fabric-stamps` it makes
    the stamps on that link TRUSTED, so asserting it on a merely private
    link would trust cloneable stamps (the #18751 review blocker).
  - Every configured fabric link needs one of the two. One unacknowledged
    link keeps the reminder.
  - Cells: `TestFabricPrivateLeafNeverAuthenticates18719` (pkg/config) and
    `TestFabricPrivateLeafNeverReachesLinkAuthenticated18719`
    (pkg/dataplane/userspace).
- **Change-scoped.** Without an acknowledgement, the operator commit path
  prints the reminder only when the commit adds or changes fabric
  configuration: `chassis cluster fabric-interface`/`fabric1-interface`, the
  fabric peer addresses, both acknowledgement pairs, and the `fab0`/`fab1`
  members and unit addresses (`fabricAdvisoryScope18719`,
  `pkg/config/advisory_scope_18719.go`).
  - Removing an acknowledgement is a change, so the reminder returns on that
    commit.
  - `commit check` is not scoped and reports it whenever it applies.
  - The store applies the filter at both commit sites (`Commit*` and
    `CommitConfirmed*`). It compares against the config the LAST OPERATOR
    COMMIT in this process installed (`scopedAdvisoryBaselineLocked`,
    `pkg/configstore/advisory_baseline_18719.go`). A node that booted from
    disk, took its config by config sync, or was auto-rolled back never
    showed its operator the reminder, so its first operator commit shows it
    once.
- **A runtime detector for the real violation.** The constraint cannot be
  proven, but a violation can be observed: frames on the fabric parent whose
  Ethernet source is neither this node's fabric MAC, nor the peer's, nor in
  xpf's synthetic namespace (`02:bf:72:*` zone stamps and RETH MACs,
  `02:bf:73:*` V2 scope stamps).
  - **Tap and filter.** `pkg/fabricsegment` reads an AF_PACKET tap on each
    armed fabric parent (armed once the peer fabric MAC has resolved). A
    kernel cBPF filter drops the two fabric MACs and the synthetic
    namespace, and userspace re-checks the namespace as a second layer.
  - **What it can see** (measured on the loss cluster with the shim
    attached, #18751 gate). The tap never touches the AF_XDP fast path, and
    on a fabric parent the XDP shim runs BEFORE every AF_PACKET tap, so only
    what the shim passes to the kernel can be seen.
    - VISIBLE:
      - untagged non-IP frames (ARP probe, 0x88b5), which the shim
        XDP_PASSes;
      - IPv4 limited broadcast and multicast (DHCPDISCOVER, mDNS) and IPv6
        multicast (NS to a solicited-node group, MLDv2 with a hop-by-hop
        Router Alert), which take the shim's early kernel-pass arm.
    - INVISIBLE:
      - unicast IPv4, whether transit or addressed to the node's OWN fabric
        address. The shim redirects it to the helper, which drops a frame
        from a non-peer source as unstamped fabric ingress.
    - Driver `rx_packets` rows included both exact matches and one-above
      counts for the delivery bursts. For invisible classes, the helper's
      `xpf_userspace_fabric_unstamped_ingress_drops_total` rows likewise
      included exact and one-above counts. Treat these as aggregate gate
      evidence, not exact per-frame counts; the drop counter is the
      complementary signal for unicast IP from a third speaker.
    - **Unstamped-ingress drop feed (#18775).** To cover the unicast-IP gap
      without adding control-socket traffic, `pkg/dataplane/userspace` sums
      each fabric parent's `BindingStatus.UnstampedFabricIngressDrops` from
      every polled `ProcessStatus` (`observeFabricUnstampedIngressDrops` in
      `pkg/dataplane/userspace/manager_fabric_sync.go`, called from
      `recordHelperStatusLocked` in
      `pkg/dataplane/userspace/manager_status.go`) and feeds
      `pkg/fabricsegment`'s `Monitor.ObserveUnstampedIngressDrops`. Each
      armed link seeds its baseline on first observation, ignores counter
      resets (`new < prev` across helper restarts or binding rebinds without
      wrapping `uint64`), and raises on any monotonic increase with the same
      15-minute `AlarmHold` and raise-once/clear-once logging, independently
      of tap evidence. Live loss baseline (`5ea2105faf`, 3× 60s `iperf3 -P
      12` + 4× RG2 failover/failback cycles) recorded `0 -> 0` on both `fab0`
      and `fab1`.
  - **Not evidence.** Frames to the IEEE 802.1 link-constrained groups
    (`01:80:c2:00:00:00`-`0f`: STP/RSTP, LACP, 802.1X, LLDP). A bridge never
    relays them, so they prove only the adjacent switch port, and a fabric on
    a dedicated switch VLAN is still a private two-peer segment.
  - **Raises anyway.** Vendor link-local protocols outside that block (CDP,
    PVST+ to `01:00:0c:cc:cc:cc`/`cd`). The alarm names the source MAC.
  - **Socket.** The tap socket is created with protocol 0 and only starts
    receiving at `bind` (ETH_P_ALL on the fabric parent), so no frame from
    another interface is queued before the bind.
  - **Rate.** The reader handles at most 1000 accepted frames per second.
- **Lifecycle (#18751 review).**
  - **Down/up.** An admin down/up of the parent (or a bind while it is down)
    reports ENETDOWN once on the bound socket, and the kernel re-hooks the
    socket when the parent comes back. The reader treats ENETDOWN as
    transient and keeps reading. Across a transient neighbor flush or
    carrier flap where `SyncFabricState` resamples the same configured
    fabric parent with an unresolved peer MAC (including from the sibling
    slot's refresh in dual-fabric clusters, #19554), `Monitor.Update`
    retains the armed sampler, tracker, 15-minute `AlarmHold` evidence, and
    unstamped-ingress baseline while emitting an unresolved-peer status
    warning until the peer resolves (or the link genuinely changes identity
    or is removed). Configured fabric links that have not yet resolved a
    peer MAC are likewise reported as unwatched in `Monitor.Alarms` rather
    than reading clean.
  - **Unregister.** An UNREGISTERED parent also reports ENETDOWN, but the
    kernel unbinds the socket (ifindex -1) and never re-hooks it, and a
    parent deleted while down unbinds it silently. So on every ENETDOWN and
    every receive timeout the reader checks `getsockname`. If unbound, it
    stops with "the fabric parent was unregistered", and the link reads as
    not running until the fabric refresh re-keys it to the re-created parent.
  - **Restart.** Any other reader exit is restarted by the Monitor with
    exponential backoff: 5 s, doubling, capped at 5 min, back to 5 s after a
    run of at least 1 min (`restartDelay`). The tracker survives, so
    evidence and a raised alarm are not lost.
  - **Status while down.** While a sampler is down, status shows `Warning:
    fabric link <fab> (<parent>): the fabric-segment watcher is not running
    (...)`, so an unwatched link does not read as a clean one. The hold
    clock keeps running, so a raised alarm still clears, and that clear is
    logged with the reason "the hold window passed while the fabric-segment
    watcher was not running; the segment was unobserved, not clean".
  - **Re-key.** A link whose identity (parent ifindex, either MAC) changes,
    or that is removed, retires its tracker, and a raised alarm logs its
    clear.
  - **Pinned peer identity and takeover rejection (#19489).** Once a fabric
    slot learns its peer MAC from an address-matched neighbor entry, both
    `pkg/daemon` (`reconcileFabricPeerMACObservations` in
    `pkg/daemon/daemon_ha_fabric_pin.go`) and the live resolver in
    `pkg/dataplane/userspace` (`selectFabricPeerMACConstrained` and
    `buildNeighborSnapshots`, alongside the `#6554` link-local fallback)
    enforce that pinned MAC. `FabricSnapshot` carries `peer_mac_pinned` so
    Rust's `resolve_fabric_links_from_snapshots` and `populate_fabrics` never
    fall back to unpinned `dynamic_neighbors`/`state.neighbors` when Go fails
    closed with an empty `peer_mac`. A third speaker claiming `peerIP` in the
    kernel neighbor table while the peer's control-plane incarnation is
    unchanged cannot overwrite the pin, hijack L2 fabric redirects, retire an
    active `#18719`/`#18775` alarm, or replace the cBPF known-source filter to
    ignore itself: the competing MAC is refused across both overlay and parent
    tables (even when the other table is healthy), a rate-limited daemon `WARN`
    is logged, and `fabricsegment.Monitor.ObservePeerMACConflict` raises an
    independent 15-minute `AlarmHold` conflict warning in `show chassis cluster
    status` (held in `pendingConflicts` even before the watcher arms and merged
    on arm). Legitimate peer MAC rotation remains automatic when the control
    plane proves a new peer incarnation (authenticated `PeerBootEpoch` advance
    or `SessionSync.PeerBootIncarnation` change — queuing a bounded active
    reachability probe on the incarnation edge so `NUD_STALE` closes promptly
    without a 2s storm, requiring `FabricNeighReachable` to rotate so a
    pre-poisoned `NUD_STALE` entry cannot hijack a restart, and clearing the
    trailing sibling signal across an OS reboot so one reboot never opens two
    windows) or when fabric configuration changes (peer IP, fabric
    interface/overlay, live `member-interfaces` swap preserving forwarding on
    the old MAC until the peer switches, or cluster comms restart).
  - **No shutdown goroutine.** The reader starts no goroutine and never
    touches the fd after it returns. An earlier shutdown-on-cancel
    goroutine could hit an unrelated socket that had reused the fd number.
- **Alarm.** A foreign source raises an alarm, rendered as a `Warning: fabric
  link <fab> (<parent>) received N frame(s) from source MAC(s) that are
  neither peer's fabric MAC (...)` line in `show chassis cluster status`
  above the redundancy-group blocks; monotonic per-link unstamped
  fabric-ingress drops (#18775) render alongside it as `Warning: fabric link
  <fab> (<parent>): N frame(s) from non-peer sources dropped as unstamped
  fabric ingress, last ... (#18775)`, and rejected competing-MAC takeover
  attempts (#19489) render as `Warning: fabric link <fab> (<parent>):
  competing MAC(s) (...) claimed pinned fabric peer <ip> (pinned <mac>), N
  event(s), last ...; retaining pinned peer identity (#19489)`.
  - Each evidence channel is logged once at the raise (WARN) and once at the
    clear (INFO, with the reason) and holds independently for `AlarmHold`
    (15 min) after its last observation (including tap frames from sources
    beyond the 8 tracked ones).
  - A forged stamp carries an xpf source MAC, so this detector cannot see a
    stamp forgery itself; it sees the shared segment that makes one
    possible.
- **Kernel cells.** `make test-fabricsegment-kernel`, part of `make test`,
  runs the cells in `pkg/fabricsegment/sampler_linux_test.go`
  (`TapSamplerKernelCells18719`: tap and filter, parent down/up, bind while
  down, parent re-created, fallback-tunnel netns `#19553`) under
  `scripts/testguard-run.sh` with `XPF_REQUIRE_NETNS=1`, by name. Each cell
  creates its own private network namespace via `testguard.EnterNewNetnsFrom`
  (restoring its OS thread before unlock under `testguard.Run` / `#19088`,
  with `Monitor` sampler goroutines isolated via `testguard.InNetns`), so
  hosts with loaded tunnel modules (`ip_gre`, `sit`, `ip6_tunnel`, etc.) that
  populate kernel fallback devices (`gre0`, `gretap0`, `erspan0`, `sit0`,
  `ip6tnl0`, ...) under `net.core.fb_tunnels_only_for_init_net=0` run green
  instead of failing an `"only lo"` link check. Without a usable netns, the
  NOT-EXAMINED line names the cause.
  - The filter is counted with `PACKET_STATISTICS`, so an accept-all filter
    cannot hide behind the userspace re-check.
  - No XDP program is attached there, so those cells do not establish
    production visibility; the loss gate does.

## Native L2 group/unicast transit gate (#10691)

Accepting broadcast and multicast destination MACs at the pre-L3 gate permits
ARP/NDP handling and IP multicast/broadcast or local delivery; it does not make
a group-addressed Ethernet frame eligible for unicast-IP transit. The AF_XDP
poll path classifies the original native Ethernet frame, preserves the policy
decision, then drops permitted L2-group/unicast-IP traffic before NAT, session
installation, forwarding, or fabric redirection. Established-flow cache hits
and post-HA session/flowless dispositions receive the same gate. A punt seed is
not installed for such a packet. MissingNeighbor is included before the
pending-neighbor buffer, preventing a resolved-next-hop retry from transmitting
the group copy. Multicast and limited/directed IPv4 broadcast,
IPv6 multicast, and configured local-MAC/unicast controls remain eligible.

The native packet type is not inherited by an injected or decapsulated GRE/WG
frame: classification is made from the original frame, but the gate is applied
only while the packet still has its native, unowned frame.

FAIL-ON-REVERT coverage is in
`userspace-dp/src/afxdp/forwarding/tests_pkt_type_10691.rs` (IPv4, IPv6, peer
fabric redirect, cached hit, session hit, unresolved-neighbor resolution/replay,
and classifier boundaries). The
pre-L3 MAC acceptance control in
`userspace-dp/src/afxdp/tests_named_pre_l3_10498.rs` pairs group Ethernet MACs
with actual IP multicast/broadcast UDP instead of unicast IP.

## Fabric stamp link-authentication requirement (#16023)

ZP-01: the V1/V2 stamp is a public FNV-fold / deterministic scope id, so a
third L2 speaker on a switched fabric VLAN can clone the stamp of a
currently-active zone (dst = fabric `local_mac`, learnable) and, in both
split-RG and all-RGs-local (#15916) placements, receive the adjudication a
legitimate punt receives. #10105 chose document-and-constrain (private L2
MUST) with no dataplane enforcement; #16023 adds the opt-in enforcement
half without changing the wire format (per-packet HMAC remains deferred
for the reasons in the #10105 section: no wire room, replay/epoch state):

- `security flow require-authenticated-fabric-stamps` (off by default)
  carries `require_authenticated_fabric_stamps` on the snapshot (protocol
  v69 fences a v68 helper that would ignore it and fail open).
- `chassis cluster fabric-interface-authenticated` /
  `fabric1-interface-authenticated` attest that the operator plant
  provides link authentication (MACsec / 802.1X; xpf implements neither)
  on that fabric link; the builder carries it as
  `FabricSnapshot.link_authenticated` (serialized `false`, not omitted).
  Set it only where MACsec/802.1X is actually configured. The #18719
  `fabric-interface-private` / `fabric1-interface-private` leaves acknowledge
  a direct-attached or dedicated link for the #10105 reminder and never reach
  `link_authenticated`.
- Revocation is forced, not sampled: `link_authenticated` is config authority re-derived on every Go fabric sample and re-stamped on every Rust preservation/merge path (`restamp_fabric_link_authentication`), so deleting `fabric-interface-authenticated` forces false on surviving links even while the peer is unresolved.
- Dataplane V0 gate (`zone_encoded_fabric_stamp_disposition`, before
  V1a/V1b): with the requirement on, a stamp on an unattested link is
  `Invalid` — the existing stage-9 terminal drop, counted as
  `xpf_userspace_fabric_invalid_stamp_drops_total`. This covers V1 and
  V2 (both route through the disposition), both placements, and therefore
  every downstream consumer (session-miss policy/NAT, #15916 promotion,
  fragment, IKE host-inbound) — no consumer can promote an Invalid stamp.
- Unstamped fabric handling is unchanged (#11061 family): Absent stays
  Absent; only recognised stamps are gated.
- Strict compile warns when the requirement is set but no fabric link is
  attested (every stamp will drop — fail-closed, but almost certainly not
  what the operator meant).

Decisive regression: `forged_stamp_drops_when_link_authentication_required_16023`
(e2e, both placements: no session, no forward, `invalid_fabric_stamp_drops=1`)
plus `zone_encoded_fabric_stamp_requires_link_authentication_16023`
(unit dispositions incl. attested controls). Live-cluster third-host proof
on a switched fabric VLAN is still owed before acceptance.

## Peer-owned connected prefixes stay in the transit FIB (#19171)

A connected prefix whose RETH unit belongs to the peer used to be WITHHELD from
the helper's transit FIB (#15742): Go skipped its connected route row, and
`populate_interfaces` kept it out of `connected_v4`/`connected_v6`. A
destination inside it then resolved through whatever else covered it, normally
the default route.
- **WAN peer-owned (the shape #15742 was built for):** that default is itself
  peer-owned, so HA or the cluster terminal redirected the flow. The answer was
  right by accident of topology.
- **LAN peer-owned, WAN active here:** the default is an ACTIVE WAN route.
  Every writer that looked a LAN client up got a forwardable WAN answer: reply
  re-resolution, imports, synthesis, refresh, PBR restamps, new-flow admission
  (#19178), and ICMP returns.

The withheld FIB also lagged HA, because it changed only on a republish after
an ownership edge. Several compensations grew around those two facts: #16270,
the #15958b/#18659/#18672 retain verdicts, #16217's reply conversion, the
#18517 gateway fallback and #18691/#18705.

**The rule now:** `populate_interfaces` keeps a peer-owned row in the transit
rows. A lookup inside it answers Connected on the peer-owned unit, and live HA
judges that egress at lookup time:
- `HAInactive`, then the fabric redirect, for a non-fabric arrival;
- a drop for a fabric-link arrival (anti-loop).

Every caller of the FIB gets that answer; none needs a correction of its own.
- **Longest-prefix match is unchanged.** It still compares route and connected
  prefix lengths. A more specific route (an operator `/32` via an active
  interface inside a peer-owned `/24`) still wins, and so does a more specific
  operator discard.
- **The mark is kept.** `connected_v*_peer_owned` still lists the rows whose
  unit is peer-owned. Only the readers that must never treat a peer-held
  address as this node's read it: the ICMP Frag-Needed/Packet-Too-Big source
  fallback (`build_frag_needed_v4`, `build_packet_too_big_v6`).
  The mark follows ownership only at the next FIB rebuild, which an RG edge
  schedules (a routes overlay plus a FIB generation bump). In that window, a
  node that just lost the RG may still pick the peer's VIP as a PTB source.
  That is the pre-#19171 window, unchanged. Routing and gateway binding read
  the transit rows and live HA, never the mark.
- **Equal-length transit rows break ties to the lowest ifindex** (the #17053
  canonical rule), not snapshot order.

**What an operator sees change on a split node:**
- `show route fib` lists the peer-owned connected prefixes.
- A refresh of a split-RG reverse row PUBLISHES `HAInactive` on the LAN unit to
  the BPF session map, where it published a retained `FabricRedirect`. The
  session-table row keeps its `FabricRedirect`. A no-peer synthesis stores
  `HAInactive`. Delivery is unchanged in every case.
- **A new flow to a peer-owned destination is not policy-judged here.** It
  becomes a fabric redirect, and the owner judges it on arrival, as WAN -> LAN
  (the stamp carries the arrival zone). Before, it was judged WAN -> WAN here,
  and where that was permitted it hairpinned out the WAN (#19178).
- A redirected reply carries its ARRIVAL zone, the stamp every HA-inactive
  reply redirect carries. #16217's conversion stamped the reply's egress zone;
  it no longer fires for this shape.

**What can no longer fire (Stage B removes it):** #16270's connected-win under
republication debt; the #15958b transient retain (a FIB that lags HA);
#16216's stamped-terminal rescue for a destination inside a peer-owned prefix;
the #18517 bare-gateway fallback. The paragraphs below describe the withheld
FIB as it was when they were written.

**A more specific route still wins (fold 1).** The destination-owner
compensations (#16217's reply conversion, the #15958b/#18659/#18672 retain, the
flow-cache arms, reverse synthesis) were built for the withheld FIB's
default-route mistake. Now a local answer for a destination inside a peer-owned
prefix can only be a route more specific than that prefix, so each consults
`more_specific_route_than_connected` and leaves such a route standing.

**Every producer is judged (fold 1).** The reverse PBR re-selection on a session
hit re-resolves in a newly selected table outside the stored-session pipeline.
Its answer now gets the same HA and fabric-arrival judgment
(`judge_packet_route`) before it is stored or used. The neighbor warm pass
warms a destination only when the session's own answer is direct, on that
answer's egress.

WireGuard transit is judged on the SELECTED peer's outer egress, at the poll
path's HA net and at the flow-cache hit (`wg_transit_selected_peer_inactive_rg`;
see `docs/wireguard-interop.md`). The session-level gate keys on the default
gateway and could not see a peer endpoint inside a peer-owned prefix.

Every production reference to a raw FIB lookup is pinned, with how its answer is
judged, by `raw_lookup_census_19171.rs`. A new unclassified caller fails the
build's tests.

Census, cells, mutants and cost: `docs/log/19171.md`.

## Split node keeps statics whose gateway is peer-owned (#18517)

On a split node (the WAN RG is peer-owned, the LAN RG is local) a new flow
toward the WAN has no local egress. Before #18517 the path was the cluster
terminal: the cluster-mode Null0 default (`renderClusterModeDefaults`, tag 2500,
kernel metric 20) is the terminal row; `select_source_ifindex_v4/v6` stamps it
with the would-be egress by resolving the CONFIGURED default's gateway through
the helper's by-ifindex connected ledger (where peer-owned prefixes live);
`enforce_ha_resolution_snapshot` keeps it `ClusterTerminalHAInactive` because
that egress RG is peer-owned; and `redirect_via_fabric_if_needed_at` sends it
across the fabric. Since #18517 the configured default's own member is bound to
that egress instead (below), so the forwarding row is selected and demoted to
`HAInactive`.

Either way, the chain needs the configured default in the helper snapshot.
`buildRouteSnapshotsWithRGPrimary` withholds a peer-owned RETH unit's
connected prefix from the transit FIB (#15742), and before #18517 it also left
it out of the gateway coverage the #11317 recursive-static filter consults, so
`route 0.0.0.0/0 next-hop <WAN gateway>` was dropped as "recursive". With no
forwarding row covering the destination the stamp was 0, the terminal demoted
to an unstamped `DiscardRoute`, and every new flow from the split node to the
WAN was discarded (`show route fib` showed only `discard cluster-terminal`).

The peer-owned prefix now counts as gateway coverage (`gatewayNetworks`) while
staying out of the transit rows (until #19171, which keeps it in them), so the split node keeps the configured default
and fabric-redirects new WAN flows to the owner. A gateway covered by no prefix
is still filtered exactly as #11317 intends.

Keeping the static is only half of it. A configured static at least as
preferred as a learned same-prefix route suppresses that learned route
(`addLearnedRouteSnapshots`), and Go emits configured gateways bare. On the
split node the bare gateway matches no transit row, so the member would stay at
ifindex 0. For the default that falls back to the terminal path above, but a
NON-default static (`10.30.0.0/24 next-hop <WAN gateway>`) has no terminal at
its prefix and ended in `NoRoute`, with the learned route that used to carry it
suppressed. The FIB build (`resolve_next_hop_target_v4/v6`) therefore binds a
bare gateway that no transit row covers to a PEER-OWNED connected row
(`peer_owned_connected_target_v4/v6`; v6 link-local gateways excluded). The
member gets the peer-owned RETH egress, HA enforcement demotes the row to
`HAInactive` because that RG is peer-owned, and the fabric helper redirects it.
Once the RG is local again, the same row forwards out the local member. With
the gateway bound, the configured default is selected over the terminal on the
split node (pref 5 over 200), which matches Junos, where a static via a RETH is
active on both nodes. The terminal path now serves only prefixes with no
resolvable forwarding row, for example a split node with no configured default,
where a destination inside a peer-owned prefix is attributed through the
destination's own ledger entry
(`demoted_cluster_terminal_discard_route_rescues_via_fabric_16216`).

**What the binding may bind.** `populate_interfaces` records a connected row in
`connected_v4_peer_owned`/`connected_v6_peer_owned` exactly when its unit is
peer-owned (until #19171 it then also withheld the row from the transit
`connected_v4`/`connected_v6`; it now keeps it there too, so the transit LPM
binds the gateway first), and each row keeps its OWN routing table. The binding scans only
those rows, filtered by `entry.table == table` (the #4446 scoping
`infer_connected_route_target_*` applies to transit rows); equal-length matches
pick the lowest ifindex, whatever the snapshot order
(`equal_length_peer_owned_rows_bind_the_lowest_ifindex_18517`). It does not
consult the by-ifindex ledger
(`connected_*_by_ifindex`): the ledger merges every row that shares an ifindex
under the one routing instance that first claimed it
(`ifindex_to_routing_instance`), so a non-peer-owned prefix of another instance
can appear in a VRF's scope there
(`bare_gateway_never_binds_a_non_peer_owned_ledger_row_18517`). A tenant-VRF
static binds its own peer-owned RETH and never the default table's
(`tenant_vrf_static_binds_its_own_peer_owned_reth_18517`).

**A learned same-prefix route via a local interface is replaced.** On the
split node the configured static now suppresses a same-prefix learned route
whose next hop is on a LOCAL interface, for example an eBGP, OSPF or DHCP
default from a second ISP on the locally-owned LAN RG or a per-node interface.
Before #18517 the static was filtered as recursive there, so the learned route
survived and the split node forwarded that prefix out its own ISP. Now every
transit flow to the prefix goes `HAInactive`, then `FabricRedirect`, to the WAN
RG's owner, and the split node's helper FIB disagrees with its kernel (zebra
withdrew the static with the connected route, so the kernel keeps the learned
route). This is the Junos behaviour (the preference-5 static via the RETH is
active cluster-wide), and the owner node emits the same row
(`TestSplitNodeStaticReplacesLocalLearnedTwin18517`). It makes the fabric
load-bearing for that prefix: with the fabric link down the redirect still
targets it (#4082 fail-open fallback) and the flow is lost there, and with no
resolvable fabric the `HAInactive` demotion stands and the flow is dropped;
master forwarded both cases out the local learned route
(`split_node_static_fate_follows_the_fabric_18517`).

**ECMP.** An ECMP static with one member via the peer-owned gateway and one via
a local gateway splits by neighbor state, not by config alone: lookup liveness
for a gateway member is an installed neighbor. With no neighbor entry for the
WAN gateway on the split node the peer-owned member is only a non-live
fallback, and the local member carries every flow. With a learned or stale
entry, flows hash across both members and the peer-owned member's share crosses
the fabric (`ecmp_static_with_one_peer_owned_member_18517`). Both outcomes are
accepted: the first keeps traffic local, the second matches the owner's
forwarding.

**The #15917 gateway-owner arm.** `select_source_ifindex_v4/v6` still resolves
a cluster terminal's would-be egress through the gateway of an unbound member
of a covering forwarding row. A bare gateway that a peer-owned row of the
route's own table covers no longer reaches it (the build binds that gateway
first). It is reached by an
explicit-interface member (`<gw>@<iface>`, Go's `qualified-next-hop <gw>
interface <iface>`) whose interface fails table resolution in
`explicit_ifindex_in_route_table`, for example an interface of another VRF:
the member stays at ifindex 0, the terminal is selected, and the gateway's
owner in the lookup's own table stamps it
(`terminal_gateway_owner_reached_by_out_of_table_explicit_member_18517`).

### A missing WAN neighbor must not reroute a peer-owned reply (#18659)

The same split shape reaches the stored-session path from the other side. A
node that has just taken the WAN RG while the LAN RG stays on the peer
re-resolves its synced sessions at RG activation (`refresh_owner_rgs`). The
split FIB has no LAN connected row, so a fresh lookup for a reverse row's
un-NATed LAN client answers the WAN default route. The node has only just
taken the WAN, so that route's gateway is usually not learned yet, and the
answer is `MissingNeighbor` on ge-x-0-2.50 toward the gateway.

The stored decision of such a row is `FabricRedirect` to the LAN owner, and
`rehome_or_retain_fabric_redirect` (#15958b) exists to keep it. Before #18659
that guard ran only for a `ForwardCandidate` candidate. A `MissingNeighbor`
candidate was returned as-is, so the activation refresh rewrote every
worker's copy onto the unresolved WAN gateway. Each worker stamps a copy with
its own revalidation generation, and the copy of the worker that had
processed packets since the FIB bump looked current. A WAN reply that
RSS-hashed to it did not re-resolve. It took the MissingNeighbor arm, whose
#1913 gate judged the gateway's egress zone, and was default-denied wan->wan
until the neighbor generation advanced (test-failover "RG1 Group 4", about
50 ms per failback).

On its own, #18659 made both the activation refresh and the reverse-hit
conversion (`reverse_hit_departed_destination_redirect`) keep or produce the
fabric redirect for a local, non-fabric `MissingNeighbor` in exactly one
case: the reply destination's connected owner RG was known and was not
forwarding-active on this node. A locally active owner kept its local
`MissingNeighbor`, and an unknown owner (an internet destination behind the
gateway) did too. #18659 never sent either case over the fabric
(`rehome_or_retain_missing_neighbor_table_18659`,
`reverse_departed_destination_converts_missing_neighbor_18659`). For the
activation-refresh path (`rehome_or_retain_fabric_redirect`), #18672
supersedes the locally-active half of that, as described next.

#18672 extended the stored-redirect retain in `rehome_or_retain_fabric_redirect`,
the activation-refresh and stored-session path, to a locally active owner.
That case needs the LAN RG's activation refresh to run before the LAN
connected row is republished; #16270 and #18563 order against that. Before
#18672, a `ForwardCandidate` whose egress missed the destination's connected
interface kept the stored redirect (the transient-FIB-lag retain), while a
`MissingNeighbor` on the same egress was returned as-is, the #18659 row
shape. A `MissingNeighbor` now takes the `ForwardCandidate` keep tests. It is
kept when it names the destination's connected egress, or when the owner is
unknown (#16524). Otherwise it retains the redirect
(`rehome_or_retain_owner_active_missing_neighbor_18672`). A fabric or zero
egress is still returned verbatim.

The packet-path backstop `reverse_hit_departed_destination_redirect` is
unchanged by #18672. It still converts only rows whose owner is the peer
(known, not active here). An owner-active `MissingNeighbor` row that missed
the refresh retain is healed by the next FIB bump, which makes it stale and
re-resolves it, exactly as for a `ForwardCandidate`. The #1913
gate is unchanged. It still judges every `MissingNeighbor` disposition that
reaches it. What changed is that an established reverse row whose owner is
the peer no longer reaches it.

### V1 zone stamps carry the zone id's low 16 bits (#18518)

The V1 zone-encoded fabric stamp (`02:bf:72:fe:HH:LL` source MAC) has two
bytes for the zone. Since #16557 zone ids are u32 `StableZoneID` hashes, so the
stamp carries only their low 16 bits. Before #18518 the receiver decoded
`u32::from(u16)` and required an exact `zone_id_to_name` hit, so every stamped
redirect for a zone id above 0xFFFF was `Invalid` and dropped — which is every
new flow a split node fabric-redirects (above). `populate_zones` now builds
`zone_low16_to_id` and `ForwardingState::zone_id_for_stamp` resolves the stamp
to the unique admitted zone with those low bits; two zones sharing low 16 bits
collide, and a colliding stamp stays `Invalid` (never a guess between two
admitted zones; this is not the #15916 `Ambiguous` disposition). The build logs
each colliding set (`zones [...] share V1 fabric-stamp bits`) when the set of
stamp warnings changes, not on every forwarding build. The receiver resolves the bits
against its OWN admitted zones, so both nodes must admit the same zone set. A
zone present only on the sender, for example during config-sync skew, decodes
as unknown and its punts drop until the receiver commits it, or, if a receiver
zone shares its low 16 bits, as that receiver zone. A zone whose id has low 16
bits 0 cannot be stamped at all; the build logs both cases. V2 NAT-scope
stamps already carried a 24-bit scope id resolved to a full-width identity and
are unchanged.

## ICMP errors and expiring probes across a split (#18174)

With the LAN RG on one node and the WAN RG on the other, traceroute/mtr
crosses the fabric twice, and three rules keep it working:

- **The redirecting node is the hop.** A transit packet that the LAN owner
  hands to the WAN owner is still routed by the LAN owner: the fabric build
  decrements TTL / hop limit and refuses an expiring packet, and the WAN owner
  skips the decrement on fabric ingress. So the poll tail
  (`poll_descriptor/mod.rs`, the FabricRedirect TTL check before the #9950
  overlap record) answers a non-fabric, non-injected FabricRedirect whose TTL
  would expire with a local Time Exceeded from the ingress unit, and the #7770
  punt-seed sites install no seed for it.
- **An error crosses the fabric stamped with the zone it arrived in.** The WAN
  owner matches the hop's error to its own (fabric-ingress) row, whose reverse
  half is a "fabric return" FabricRedirect stamped with the FORWARD ingress
  zone (`lan`). `restamp_embedded_fabric_redirect`
  (`poll_descriptor/embedded_icmp.rs`) re-stamps the embedded error's redirect
  with its actual arrival zone (`wan`), so the LAN owner's RELATED check
  (expected: the quoted session's forward egress zone) holds and a forged
  error still faces that zone's policy.
- **The LAN owner matches an already-reversed quote, on fabric ingress only.**
  The frame it receives already names the client (outer destination and quote
  in pre-NAT form), so it hits the forward session's canonical reply alias; the
  #14665 outer-destination gate in `icmp_embed/nat_match_v4.rs` /
  `nat_match_v6.rs` accepts the quoted pre-NAT source as the outer destination
  only when `FABRIC_INGRESS_FLAG` is set. The same bytes arriving on the WAN
  stay unmatched (`pre_nat_quote_off_fabric_is_not_related_18174`).

- **The LAN owner matches the FIRST error on any of its workers (#18562).**
  The only record the LAN owner holds for a NEW punted flow is its #7770 punt
  seed, and that seed is worker-local: it lives in the session table of the
  worker whose LAN queue saw the probe, and the shared maps never carry it.
  The fabric NIC RSS-hashes the returning error independently, so it usually
  lands on another worker, which found nothing in its own table or in the
  shared maps (the WAN owner's HA import arrives ~hundreds of ms later) and
  default-denied it `wan -> lan` — every `mtr -u` / UDP traceroute probe is a
  new flow, so hop 2 read `???` for the whole split. Each worker's table now
  mirrors its forward punt seeds into the node's one read-only
  `PuntSeedDirectory` (`session/punt_seed_directory.rs`, held in
  `SharedSessionOwnerRgIndexes::punt_seeds`), and the session-fallback arm of
  `nat_match_v4.rs` / `nat_match_v6.rs` consults it last — after the local
  table and the shared maps both missed — for a FABRIC-ingress error whose
  quote is the punted FORWARD packet (`punt_seed_forward_quote_match`).

  Why this keeps #7770's guarantees. The row is a snapshot of a seed that THIS
  node's own policy permitted for a packet that ingressed on THIS node's
  non-fabric interface; nothing arriving on the fabric can create one. It is
  maintained only at the session table's own choke points (published by
  `insert_record`; retired by `remove_entry`, the table's sole removal sink,
  by every in-place rewrite of the seed, and by dropping the table) and stops
  matching at the earlier of the seed's install-time idle deadline and a 2 s
  bridge TTL (the first error arrives one hop RTT after the probe; later ones
  are answered by the HA import), so it never outlives the seed it mirrors.
  Every directory operation does bounded work per call and a worker never
  waits on it (sharded, FIFO expiry with a per-call pop budget, `try_lock`
  publish); it sustains ~16k new punted flows/s, and refusals past that are
  counted in helper status. It is not session state: nothing materializes, promotes, exports,
  sweeps, replicates or demotes from it, no data packet reads it, and an
  admitted error still passes the F-077 per-session budget, the #14665
  outer-destination gate, the path-error type scope and the zone-validated
  RELATED check (expected zone: the seed's adjudicated egress zone, against
  the authenticated fabric stamp). The admission it grants is the one the
  same frame already gets once the WAN owner's HA import lands in the shared
  maps; it only closes the window before that. The same bytes arriving off
  the fabric stay unmatched
  (`cross_worker_punt_seed_never_matches_off_fabric_18562`).
