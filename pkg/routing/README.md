# pkg/routing

Manages static routes, GRE tunnels, VRFs, XFRM interfaces, and tunnel
keepalive probes via netlink. Tracks link state for monitored
interfaces and exposes per-tunnel up/down state via `KeepaliveState`
for weight-based failover.

This package owns netlink object lifecycles. FRR (`pkg/frr`) owns the
kernel route table; this package owns the *interfaces* routes hang off
of — and, since #7409, it also **reads** the kernel route table back for
the userspace dataplane FIB (see "Kernel-learned route import" below).

**Learned next-hop scope (#9512, #11389).** IPv6 link-local gateways require
their interface, so each learned leg is published as `gateway@<netdev>` using
its kernel `LinkIndex`. The same scope is added to every ECMP leg for a gateway
known on distinct positive link indexes: without it, the Rust FIB's first
connected-prefix match gives identical gateways the same egress and collapses
the paths. A link-local or ambiguous gateway whose link cannot be named refuses
the whole route. Single global/IPv4 gateways and ECMP with distinct gateways
remain bare and keep their existing connected-prefix inference.

## Structure (#1698 domain split)

`Manager` (`routing.go`) is a thin **façade**: it owns the single
`*netlink.Handle` and delegates every public method to an unexported
per-domain manager. Each domain owns its own sub-state + its own lock
and depends on a narrow netlink-facing ops interface (`vrfOps`,
`routeLister`, `linkOps`, `ruleOps`) rather than the concrete handle,
which makes each domain unit-testable with a fake (see `rules_test.go`'s
`fakeRuleOps` and `routing_test.go`'s `fakeVRFOps`).

| File | Domain | Owns |
|------|--------|------|
| `routing.go` | `Manager` façade | sole `*netlink.Handle`, domain refs |
| `vrf.go` | `vrfManager` | VRF lifecycle + `BindInterfaceToVRF`; own `mu` + tracked set. `VRFMasterMoveSeq(name)` (#18597) counts, per link, the IFLA_MASTER changes this manager actually made (a successful `LinkSetMaster` or `LinkSetNoMaster`); an idempotent bind of a link already in its VRF and a failed bind do not count. pkg/daemon restarts the cluster heartbeat only when the control link's count moved |
| `vrf_miss_terminator_9819.go` + `rule_l3mdev_linux.go` | (part of `vrfManager`) | the #9819 VRF miss terminator (`l3mdev unreachable`, pref 2000), installed before any VRF device exists; the raw FRA_L3MDEV request |
| `routes.go` | `routeReader` | incremental and buffered kernel routing-table reads (`routeLister`) |
| `routeformat.go` | free fns | Junos `show route` formatters |
| `tunnel.go` | `tunnelManager` | GRE/IPIP + AnchorOnly TUN reconcile, VRF-claim, address, `Clear`/`GetStatus`; own `mu`. WireGuard and the keepalive runner are split into siblings below (#5661). Unconfigured native-GRE anchors default their MTU from the underlay minus GRE overhead (`anchorDesiredMTU`, #16517) |
| `tunnel_wireguard.go` | (part of `tunnelManager`) | WireGuard persistent-TUN lifecycle: `applyWireguardTunLocked`, inner-MTU cap (`wgTunMTUForEndpoint`, WG overhead consts), `errWGIncompatibleLinkRetained` sentinel, `closeTuntapFiles` |
| `tunnel_keepalive.go` | free fns | keepalive **prober** primitives (#1918): `tunnelProber`/`icmpProber`, `ProbeResult`, `UnsupportedKind`, ICMP-echo probe + errno classification |
| `tunnel_keepalive_runner.go` | (part of `tunnelManager`) | keepalive **runner** half (#5661): `KeepaliveState`/`keepaliveRunner`, `startKeepalive`/`stopAll`, `keepaliveLoop`/`keepaliveTick`, `GetKeepaliveState` |
| `xfrm.go` | `xfrmManager` | XFRM/IPsec interface lifecycle; own `mu` + tracked `name→if_id` set. `Apply` reconciles **differentially** against the tracked set (keep unchanged / create new / delete removed / recreate on `if_id` change) — it does NOT clear-all-then-rebuild, so an unrelated config commit leaves active xfrmi interfaces untouched (#2546). Refuses to create either of two distinct devices that derive the same `if_id` — fail-closed collision guard (#2909) |
| `rules.go` | `nextTableManager` / `ribGroupManager` / `pbrManager` | policy-routing ip-rule reconcilers (`ruleOps`, stateless) |
| `rib_group_return_9819.go` | routing return-rule helper | reciprocal peer-prefix-scoped return rules for rib-group sources at LPM-derived prefs in (1000,2000) (#14975; legacy flat 1500 recognized for cleanup); target return paths warn and use per-instance static next-hop routes (#11062/#11320) |
| `probe_pin.go` | `probePinManager` | RPM probe next-hop pin reconciler (#1827): fwmark rules in band 50-99 + pinned host routes in reserved tables 7000-7049 (`probePinOps`, stateless). `Apply` returns per-test install failures (keyed by TestKey) and rolls back the fwmark rule when the pinned route fails (best-effort — a failed rollback is swept by the next band clear; the pin reports failed either way); callers thread the failed map into `pkg/rpm` so affected tests hold state instead of probing unpinned (#1895) |
| `bond.go` | `bondManager` | bond (fabric/ae LAG) device lifecycle; own `mu` + tracked `name→bondSig` set. `Apply` reconciles **differentially** against the tracked set (keep unchanged / create new / delete removed / recreate on signature change) — it does NOT clear-all-then-rebuild, so an unrelated config commit no longer flaps the LAG (#5119, mirroring #2546) |
| `reth.go` | `rethManager` | stale `reth*` bond cleanup. `Clear` scans `LinkList` for `reth*` bond devices and deletes them; a per-bond `LinkDel` failure is aggregated with `errors.Join` and returned (NOT swallowed) so a stale reth bond left in the kernel fails the commit closed (#5704 / codex-review-182 M30, the reth analog of the #4901 xfrm/bond/tunnel `Clear` fix). Idempotent: an already-absent reth device is not returned by `LinkList`, so no `LinkDel` runs and no spurious error is produced; retry is implicit via the next reconcile's re-scan (no ownership map to retain) |
| `monitor.go` | `monitorManager` | DISPLAY-ONLY apply-time fallback sample of interface-monitor link state for `show chassis cluster interfaces`; own `mu`. **Not an election producer since #17132** — `pkg/cluster.Monitor` is the only producer of interface-monitor debt; this sample never feeds `SetMonitorWeight`. Since #19495, both `show chassis cluster interfaces` producers (`pkg/grpcapi` and `pkg/cli`) prefer `cluster.Manager.LocalMonitorStatuses()` (continuously polled by `pkg/cluster.Monitor`) and only fall back here when no live cluster monitor snapshot exists yet. Link health via `linkstate.Up` (alias `linkAttrsUp`): kernel **operstate**, not `IFF_UP` (#2070). A transient `LinkByName` error carries the previous status forward (#8073); a genuine absence is dropped. |

The tunnel domain depends on the VRF domain (`tunnelManager.vrfBinder`)
to bind tunnel interfaces to a routing-instance VRF;
`BindInterfaceToVRF` takes no lock, so there is no lock-ordering cycle.

### XFRM interface reconcile (#2546)

`xfrmManager.Apply` is called by `pkg/daemon` on **every** config commit
(not only IPsec changes) so xfrmi devices for deleted VPNs are torn
down. It therefore reconciles the desired xfrmi set (`name→if_id`
derived from each VPN's `bind-interface` via
`config.XFRMIfNameAndID`) against the tracked set instead of clearing
all and rebuilding:

- **keep** an interface untouched when it is still desired with the same
  `if_id` — no `LinkDel`/`LinkAdd`, so active tunnel traffic and routing
  bound to the interface survive an unrelated commit;
- **create** a newly-desired interface (also adopts a kernel link that
  outlived in-memory tracking, e.g. across a daemon restart);
- **delete** an interface whose VPN was removed;
- **recreate** (delete+create) an interface whose name is unchanged but
  whose desired `if_id` differs — `Ifid` is set at xfrmi creation and is
  not mutable in place.

A no-op commit (identical VPN set) issues zero `LinkDel` and zero
`LinkAdd`. `Clear()` (shutdown / full teardown) still deletes every
tracked interface.

**Fail-closed on genuine create/up/delete failure (#5310).** `Apply` used
to log every `LinkAdd` / find-after-create / `LinkSetUp` / `LinkDel`
failure and return `nil` **unconditionally**, so a route-based IPsec VPN
whose xfrmi could not be realized in the kernel (e.g. `LinkAdd` failed)
reported a **successful commit** while the interface — and the routes
bound to it — carried no traffic (fail-open false convergence). `Apply`
now accumulates the **genuine** netlink failures with `errors.Join` and
returns them (mirroring the #4823 bond create path and the #4901
`clearLocked` teardown path) so `pkg/daemon` fails the commit closed. The
tolerated idempotent conditions stay **non-errors**: an xfrmi that already
exists is adopted via the `LinkByName` path (re-tracked + brought up =
success, never a `LinkAdd`), and an already-gone delete returns `nil` from
`deleteLocked`. A created-but-not-brought-up xfrmi stays **tracked** (we
own the kernel link) so the next reconcile re-attempts the `LinkSetUp`; a
failed `LinkAdd` leaves it **untracked** for a clean retry. A
stale-`if_id` delete that fails skips the recreate this cycle (avoids an
`EEXIST` `LinkAdd`) and surfaces the error, matching the #5119 bond
changed-signature path.

**Only a genuine not-found may create or delete-gone (#5461 / #5495).**
Both the create/adopt lookup in `Apply` and the lookup in `deleteLocked`
used to treat **any** `LinkByName` error as "interface not present",
conflating a transient/lookup failure (`EBUSY`, `EINVAL`, timeout, netlink
transport) with genuine absence — the same class distinction the tunnel
path already draws (see the WireGuard/tunnel removal notes below and
`isLinkNotFound` in `vrf.go`).

- **#5461 (create path):** on a transient lookup error for an xfrmi that
  actually **exists**, `Apply` fell through to `LinkAdd` → `EEXIST` → a
  spurious fail-closed commit error, leaving the interface
  desired-but-untracked. `Apply` now only falls through to `LinkAdd` when
  the lookup error is a genuine not-found (`isLinkNotFound`); a transient
  error is **not** treated as absence — the entry is left tracked (retain
  ownership) and the real lookup error is surfaced so the commit fails
  closed on the genuine cause and the next reconcile retries.
- **#5495 (delete path):** `deleteLocked` took the "already gone" branch
  (drop tracking + return `nil`) on any `LinkByName` error, so a transient
  error silently **orphaned** a live kernel xfrmi (and stale
  routing/security state) while reporting convergence — a later `Apply`
  then had no removed-desired entry to drive cleanup. `deleteLocked` now
  drops tracking + reports gone **only** on a genuine not-found; a
  transient error retains the tracking entry and surfaces the error (this
  also covers the full-tunnel `Clear`/`clearLocked` path, which keeps the
  retained entry rather than nil-ing the map). The #4901 hardening only
  covered a failed `LinkDel` **after** a successful lookup; this closes the
  predating `LinkByName`-error branch.
- **#7529 (the same conflation in two SIBLING managers).** The xfrm manager
  was fixed above and the bond and tunnel managers were not, so the identical
  branch survived in two other places:
  - `bondManager.deleteLocked` dropped the name from `b.bonds` **and returned
    `nil`** on any lookup error. So xpf reported a successful delete for a bond
    still in the kernel, still enslaving its members, and no longer tracked —
    and nothing retries, because the reconcile diff keys off `b.bonds`.
  - `tunnelManager.Clear` took a bare `continue`, which leaves the name out of
    the `failed` set that `ownedNames` is rebuilt from. A live tunnel with
    stale addresses and XFRM `if_id` state became untracked, so no later
    `Apply` had a removed-desired entry to retry the delete.

  Both now release ownership **only** on `isLinkNotFound`; a transient error
  retains it and surfaces the real cause. Ownership is released **per name, on
  that name's own answer** — a `Clear` walking several owned names must release
  the genuinely-absent ones while retaining the transiently-failing one, so
  "retain everything if anything failed" is not the fix (it passes every
  single-name test and is wrong on the shape a real reconcile sees).

  Worth noting for the next sibling: the shape here is not a bug that recurred,
  it is one fix that was applied to one of three managers holding the same
  branch. That is now closed structurally by **#17020**: the whole
  lookup → classify → delete skeleton lives in ONE primitive,
  `releaseOwnedLink` (`owned_link.go`) — released=true ONLY on a genuine
  not-found or a successful `LinkDel`; every other outcome (transient
  lookup, failed delete, foreign occupant) retains ownership and surfaces
  the error. bond/xfrm/tunnel `deleteLocked`, the tunnel Apply removal
  loop, tunnel `clearLocked`, and the `reconcileVRFs` tracked-not-desired
  loop all route through it, so a future conflation cannot be re-introduced
  copy-by-copy — it would have to be written into the single helper, where
  `TestReleaseOwnedLink17020` plus the #4901/#5495/#7529 cells pin every
  error class. **Recorded foreign-occupant policy (#17020):** bond, xfrm
  and tunnel pass `alwaysOurs` and delete whatever wears a tracked name
  (their historical behaviour, preserved); VRF passes a `*netlink.Vrf`
  check and REFUSES the foreign link — no delete, ownership released
  without error (#12062). When a new manager needs this release shape, it
  calls `releaseOwnedLink` with its own `isOurs`; it does not hand-write
  the branch. **Release error wording (#17020):** a tracked
LinkDel failure reads `delete <kind> <name>: LinkDel failed:
<cause>` and wraps the `errLinkDelFailed` sentinel, so callers
match it with `errors.Is` rather than the text; a transient
tracked lookup failure instead reads `lookup <kind> <name> for
delete: <cause>`, and a foreign occupant reads `<kind> <name>:
<errForeignOccupant>: existing link is <type>`. The orphan
sweep is the deliberate
exception: its failures read `delete orphan xfrmi <name>:
<cause>` with no sentinel segment, which is how the two delete
paths stay distinguishable in whole-string assertions.

**Identity re-assertion on every post-create readback (#5523 C179-104 +
#6396).** `LinkAdd` and the `LinkByName` readback that follows it are two
syscalls. A device is adopted only after confirming the readback is the
INTENDED type — and, for xfrm and VRF, carrying the desired discriminator
too — never by name alone. The discriminator checked is per-manager: **xfrm
rejects type + `Ifid` + `ParentIndex==0`, VRF rejects type + table, and bond
rejects TYPE (`*netlink.Bond`) on ALL THREE of its create-path (#6396),
adopt-path (#6402), and KEEP-path (#6402) readbacks** (only a mode/MTU residual
remains — see the bond bullet). So a same-name foreign link (or, for xfrm/VRF, a
right-type link with the wrong discriminator) substituted by a concurrent
external actor in the add→readback window — or, for the bond adopt/KEEP paths, a
foreign link already wearing a fabric/RETH bond's name at steady state — is
rejected: it is never adopted as the desired device, and no foreign device is
tracked as satisfied. On the xfrm and bond adopt paths, wrong-type links are
reclaimed via delete+recreate. VRF instead rejects a same-name non-VRF with an
error and no deletion, while a typed VRF with a stale table is recreated.
Create-path substitutes fail closed. This invariant now holds across all three
netlink-device managers:

- **xfrm** (`xfrm.go`) — the readback must be an `*netlink.Xfrmi` whose
  `Ifid` matches. Enforced on BOTH the adopt path (a kernel link outliving
  in-memory tracking; a non-xfrmi or stale-`if_id` link is delete+recreated,
  #5523 C179-104) and the post-create readback (#6396).
- **VRF** (`vrf.go` `createLinkedVRF`) — the readback must be an
  `*netlink.Vrf` whose `Table` matches (#6396). `added` stays true so the
  caller records ownership after create. On a later desired-name lookup, a
  non-VRF occupant is rejected without deletion and reconcile returns an error;
  a VRF with a stale table is still deleted and recreated.
- **bond** (`bond.go`) — ALL THREE readbacks that can bring a link up and track
  it as a satisfied bond must first re-assert `*netlink.Bond` — the **create
  path** (`createLocked` post-`LinkAdd`), the **adopt path** (`createLocked`
  steady-state reconcile branch), and the **KEEP path** (`Apply`'s
  tracked-and-unchanged fast path). `LinkByName` resolves the NAME, not the
  type, so any of the three, left ungated, would bring a same-name foreign link
  up and report convergence while NO bond carries the fabric/RETH members.
    - **create-path** gate (#6396) re-asserts the type after `LinkAdd`:
      `enslaveMembers` only surfaces a substitute via a real-netlink
      `LinkSetMaster` failure when a member is actually enslavable, so a bond
      whose configured members are all currently absent (the #4823 soft-error
      case) would otherwise adopt a foreign link; the explicit type check closes
      that hole for every member state.
    - **adopt-path** gate (#6402) re-asserts the type at the top of the
      steady-state reconcile branch (`if existing, err := LinkByName(name); err
      == nil`): a same-name foreign link already wearing a fabric/RETH bond's
      name — an external actor's device, or a leftover of a different type after
      a name collision — is reclaimed via `deleteLocked` + fall-through to the
      create path rather than adopted (mirroring the xfrm #5523 adopt gate; VRF
      instead fails closed when a desired name is occupied by a non-VRF).
      A `deleteLocked` failure leaves the foreign link present, so recreate is
      skipped this cycle and the delete error is surfaced (commit fails closed,
      next reconcile retries the delete) — the #5119 / xfrm #5310 discipline.
    - **KEEP-path** gate (#6402) re-asserts the type in `Apply`'s
      tracked-and-unchanged fast path (`if trackedSig == sig` → `LinkByName` →
      `LinkSetUp`). A tracked bond can be replaced by a same-name foreign link,
      and — because a failed `deleteLocked` retains tracking (#4901) — the
      adopt-gate delete-fail transition leaves `b.bonds[name]` still == desired
      sig with a foreign link present. Without the KEEP-path gate the next
      reconcile would bring that foreign link up and `continue`, never
      re-entering `createLocked`, never retrying the delete → false convergence
      forever. The gate falls a non-bond link through to the recreate path
      (which re-enters `createLocked`, whose adopt gate reclaims it or fails
      closed again), so `b.bonds[name]` is never presented as satisfied by a
      foreign link: `createLocked` is re-entered every reconcile until the delete
      succeeds.

  **Bond adopt/KEEP are HA-touching** (a fabric/RETH LAG reconcile change), so
  #6402 carries a loss-cluster `make test-failover` smoke; in the healthy case
  every gate is a pure pass-through (the link IS a `*netlink.Bond`), so
  steady-state reconcile of a real fabric bond is bit-identical and never
  flapped.

  The bond identity gate is now the TYPE assertion on all three readbacks. One
  narrower residual remains OPEN as further hardening (pre-existing — master
  never validated it; NOT a #6396/#6402 regression), a distinct concern from the
  type/identity-assertion readback family #6402 closed:
    1. **mode/MTU (all paths)** — the guards check the `*netlink.Bond` type
       only, then track the DESIRED `bondSig` (`sigWithMembers(sig, …)`), not the
       readback's observed mode/MTU. An `*netlink.Bond` with the wrong bond mode
       (802.3ad vs active-backup) or MTU passes and is tracked as satisfied.
  (xfrm and VRF adopt paths assert the complete identity relevant to each
  manager: xfrm checks type + `Ifid` + `ParentIndex==0`, and VRF rejects
  non-VRF desired-name occupants while recreating typed VRFs with stale tables.
  Bond now gates TYPE on create + adopt + KEEP; only the mode/MTU residual above
  remains.)

Without the check the name is tracked as satisfied while **no** device
carries the desired identity, silently blackholing the VPN / leaked routes
/ fabric LAG bound to it. (The tunnel/WireGuard manager reaches its reuse
path through a distinct anchor-reuse gate that already type-checks
`*netlink.Tuntap` — see the reuse notes below — so it is not part of this
readback family.)

### Bond (fabric/ae LAG) reconcile (#5119)

`bondManager.Apply` is called by `pkg/daemon` on **every** config commit
(not only when the bond/fabric config changes) so bonds for deleted
fabric interfaces are torn down. It therefore reconciles the desired bond
set (`name→bondSig` — mode, MTU, and the sorted resolved Linux member
set) against the tracked set instead of clearing all and rebuilding:

- **keep** a bond untouched when it is still desired with an identical
  `bondSig` **and its kernel device is still present** — no `LinkDel`/
  `LinkAdd`/`LinkSetMaster`, so an unrelated policy-only commit no longer
  flaps the LAG (`LinkDel`→`LinkAdd`→re-enslave→LACP re-converge, traffic
  loss on the bond). The keep verifies the kernel device via `LinkByName`
  before declaring convergence: a tracked, still-desired bond that has
  **vanished** from the kernel (deleted out from under the daemon — an
  operator `ip link del`, a driver reset, a transient kernel failure) is
  **not** kept but **recreated** through the create path, rather than
  reported as falsely converged and left down forever (#5703 /
  codex-review-182 M29);
- **create** a newly-desired bond (also adopts a kernel bond that
  outlived in-memory tracking, e.g. across a daemon restart). Both the
  create and adopt paths enumerate the bond's **actual** enslaved member
  set (`LinkList` by `MasterIndex`) and track the **realized** signature,
  never the full desired one: a fully-realized bond is tracked under the
  full desired sig and only brought up (no flap, #5259); a bond realized
  with a **partial** member set (a member absent at realization time — the
  #4823 soft error) is tracked under its realized (partial) sig — so a
  partial realization is never recorded as satisfied and does not become
  KEEP-forever (#5261). This is symmetric: a fresh-create with an absent
  member tracks the partial sig too, so it converges when the member
  appears rather than staying stuck (the fresh-create analogue of #5261);
- **complete in place** a still-desired bond whose realized member set is
  a strict **subset** of the desired set (same mode/MTU — just missing
  members, incl. a config member-**add**): the missing members are
  enslaved via the adopt branch with **no `LinkDel`/`LinkAdd`**, so a live
  (degraded) fabric/RETH bond is never flapped to grow it. Enslaving a
  slave into an existing bond is non-disruptive to the members already
  forwarding. This is the self-heal path for a partial realization once
  the absent member appears (#5261) — it replaces the earlier
  delete+recreate route, which flapped the bond on every commit;
- **recreate** (delete+create) a bond whose **identity** changed — a
  genuine change that is *not* a pure member addition (member removed, or
  mode/MTU changed); the mode and existing enslavement cannot be changed
  in place while members are attached;
- **delete** a bond whose fabric interface was removed.

A no-op commit (identical desired bond set) issues zero `LinkDel`, zero
`LinkAdd`, and zero `LinkSetMaster`, and a **partial** bond issues zero
`LinkDel`/`LinkAdd` on every reconcile (only an in-place `LinkSetMaster`
attempt of the still-missing members). This was the non-idempotent
anti-pattern #2546 fixed for XFRM but not bonds. `Clear()` (shutdown /
full teardown) still deletes every tracked bond.

**Teardown retains on delete failure (#4901).** The xfrm / bond / tunnel
teardown paths (`clearLocked`, reached via `Clear`) used to log a failed
netlink `LinkDel`, drop the object from tracking, and return `nil` — so a
transient / `EBUSY` / `EPERM` delete failure left the link in the kernel
while the manager forgot it owned it, orphaning the xfrmi / bond / tunnel
(stale addresses, enslaved members, XFRM `if_id` state) with no state left
to retry it. This mirrored neither the VRF nor the tunnel **Apply** removal
diff, both of which already retain ownership on a failed delete (`next[name]
= true`). `clearLocked` now returns the `errors.Join`'d delete errors and
**retains tracking** for objects whose `LinkDel` failed (`xfrmis` entry /
`bonds` name / `ownedNames` entry) so the next reconcile retries; only
successfully-removed (or already-gone) objects are dropped.

#### `if_id` collision guard (#2909)

The kernel keys the SA↔xfrmi binding on the XFRM `if_id`, so the `if_id`
**must be unique per distinct xfrmi device**. `config.XFRMIfNameAndID`
can derive a colliding id for two *distinct* `bind-interface` values: a
bare `st0` and an explicit `st0.0` both resolve to `if_id 1` (the unit
defaults to 0 when there is no `.N` suffix) under *different* device
names (`st0` vs `st0.0`). Programming both would either `EEXIST` or,
worse, silently route both VPNs' SAs through one device — leaking
traffic between VPNs that are supposed to be isolated.

`Apply` therefore detects when two distinct desired device names map to
the same `if_id` and **refuses to create either** colliding device
(fail-closed: no transit for the ambiguous pair beats a cross-VPN leak).
If one half of the colliding pair was already created by an earlier
commit, it is torn down on the commit that introduces the alias.
Non-colliding interfaces in the same commit are created normally. The
proper long-term fix is a commit-time rejection of an ambiguous
secure-tunnel `bind-interface` in the config compiler / `pkg/ipsec`
(separate lane, #2885); this routing guard is the last line of defense
so a config that slips through never programs colliding kernel state.

## Entry points

All public methods remain on `*Manager` with unchanged signatures and
delegate to the owning domain. Exported types:

- `Manager` — `routing.go` (façade).
- `VRFSpec` — `vrf.go`.
- `KeepaliveState` — `tunnel_keepalive_runner.go`. Per-tunnel probe status.
- `TunnelStatus` — `tunnel.go`.
- `RouteEntry`, `NextHop`, `TableRoutes` — `routes.go`. `RouteEntry.NextHops`
  lists every leg of a kernel ECMP route (see "Multipath / ECMP routes" below).
- `PBRRule` — `rules.go`.
- `InterfaceMonitorStatus` — `monitor.go`.
- `New() (*Manager, error)` — `routing.go`.

## Callers

`pkg/daemon`, `pkg/api`, `pkg/grpcapi`, `pkg/cli`.

## Dependencies

`pkg/config` only.

## ip-rule priorities

All bands below are xpf-owned kernel state that must be present after a
successful apply. systemd-networkd is a potential second writer: its
default `ManageForeignRoutingPolicyRules=yes` deletes every rule it did
not install on `networkctl reconfigure` and on networkd restart. The
shipped drop-in `etc/systemd/networkd.conf.d/xpf.conf`
(`ManageForeignRoutingPolicyRules=no`, staged by the .deb under
`/usr/lib/systemd/networkd.conf.d` and copied into baked images)
disables that cleanup (#16804). As a belt on hosts without the drop-in,
the daemon re-runs the mgmt-DNS steering reconcile after networkd
activation on every apply. On eligible 30 s recovery ticks, the #9693 owner
compares family/priority counts of distinct desired next-table, rib-group
(including return), PBR, and filtered lease-derived management-DNS rules
against live RuleList readback. Exact duplicate next-table shapes count once,
matching RuleAdd's EEXIST-as-installed behavior; distinct same-priority shapes
remain separate counts. It separately checks the pref-2000 terminator only
when the daemon owns it. A missing desired count, owned canary, or eligible
inventory/RuleList read error triggers policy-band, route-leak and mgmt-DNS
recovery; terminator repair still precedes those writes. With no desired rule
bands and no owned terminator, the tick does not probe or install a canary.
The priority-multiplicity inventory can be masked by a foreign rule at the
same family and priority and does not validate DSCP/action fields.

- `50–99`: RPM probe next-hop pins (`fwmark <mark> lookup <table>`,
  #1827). Constants live in `pkg/config` (`ProbeRulePriorityBase`,
  `ProbeTableBase` 7000-7049, `ProbeFwmarkBase` 0x1000) because
  `pkg/config` commit validation, this package, and `pkg/rpm` all
  consume them. `ClearProbePins` sweeps the range at startup only when xpf owns
  host routing posture; uncommitted foreign-host installs preserve it.
  `VerifyProbePins` reads back each configured mark rule and pinned host route;
  the daemon uses this to detect kernel cleanup that removes a route while
  leaving its fwmark rule intact. Readback accounts for the kernel's family
  default route metric (0 for IPv4, 1024 for IPv6). A host route flagged
  `RTNH_F_LINKDOWN` remains a valid installed pin shape, including
  `RTNH_F_DEAD` when `ignore_routes_with_linkdown=1` adds it alongside
  LINKDOWN. The kernel may skip that route for lookup; RPM's `SO_BINDTODEVICE`
  confines carrier-loss probes to the configured egress so loss reaches RPM
  rather than an `ErrProbeSetup` hold. DEAD without LINKDOWN or unresolved
  nexthops still fail verification.
- `30000–30999`: the shared destination-leak priority range for next-table
  inter-VRF leaks and rib-group per-prefix interface-route leaks.
  `config.RouteLeakRulePriority` reserves four ordered slots per prefix:
  configured main-table exception (slot 0), next-table target lookup,
  unreachable miss shadow, and rib-group lookup. More-specific prefixes receive
  lower (earlier) priorities, independent of leak source.

  The kernel does not install a blanket main-table probe: a broad blackhole or
  unreachable default is terminal even when `SuppressPrefixlen` is set, so it
  can prevent a more-specific next-table target lookup from running. Target
  lookup therefore precedes broad main routes. To retain Junos carve-outs,
  the manager adds slot-0 main lookups only for configured, FRR-emitted
  non-next-table statics more specific than admitted config next-table
  prefixes. Each exception matches only its static destination prefix and
  ingress interface. `config.StaticRouteExcludedReason` is the shared emission
  predicate; iif-scoping keeps the exceptions inside the default-instance
  ingress set. Exceptions are installed after target lookups and their
  prefix length, excluding broader ordinary fallbacks when the configured
  route is absent. Linux still treats blackhole/unreachable results as
  terminal despite suppression: if the main static route is withdrawn outside
  xpf's apply path, the exception follows the current main-table terminal
  answer and fails closed rather than rescuing the destination through the leak.

  The AF_XDP FIB applies source-table LPM precedence only when a configured
  next-table route covers the destination. Rib-group-only leaks keep
  lookup-first behavior. Exceptions are limited to static config routes;
  Dynamic, connected, and learned main routes were the #17971 follow-up;
  the dynamic learned leg landed there (see below), connected routes
  remain excluded.

  Dynamic carve-outs (#17971, #19426) extend the exception set beyond configured
  statics: slot-0 main lookups are also minted for live learned main-table
  rows (the `ImportLearnedRoutes` dump over `LearnedRouteTableIDs(instances)`)
  strictly more specific than an admitted leak prefix — BGP/OSPF/RIP/ISIS/DHCP/
  zebra installs, operator routes, and blackhole/unreachable negatives. Before
  derivation, learned rows across main and configured instance tables pass
  through `CapLearnedRouteGroups` with the shared #8355 cap
  (`DefaultLearnedRouteCap`) so over-cap groups are shed identically to the
  helper FIB snapshot; surviving table-254 dynamic carve-outs are then bounded
  prefix-atomically per family at `MaxNextTableDynamicCarveoutRulesPerFamily`
  (512, non-BGP before BGP, longer prefix first, canonical IP order) with
  edge-triggered warnings and `NextTableDynamicCarveoutCapHits` telemetry
  (`xpf_next_table_dynamic_carveout_cap_hits_total`, recorded only on applied
  reconciles). Reconciliation is make-before-break and O(delta): both families
  are listed before any mutation, missing rules are added first, and stale
  rules (including duplicate kernel copies and legacy unsuppressed rules) are
  deleted only after all adds succeed; any `RuleList` or `RuleAdd` error
  preserves the entire prior band (rolling back only newly added delta rules)
  instead of collapsing the band to empty. Zero-leak configs tear down any
  previously installed carve-outs once (`carveoutsMayExist`) and thereafter
  short-circuit with zero netlink calls, and the daemon route listener runs the
  read-only dump via `PrepareNextTableCarveouts` outside `applySem` and
  reconciles only the diff under `applySem`
  (`ReconcilePreparedNextTableCarveouts`), also triggering a follow-up refresh
  when outside-leak/VRF churn crosses the #8355 cap in either direction.
  Connected (gateway-less) main routes remain excluded: the importer rejects
  them and their parity needs the RG-ownership-aware connected set (#15742).

  #19587 lifted the legacy 100-entry next-table admission cap in lockstep
  across strict commit validation, userspace FIB publication, and the kernel
  next-table applier (#20278). `nextTableFamilyOrdered` still orders eligible
  routes IPv4-first (#6583) for deterministic installation, and unchanged
  applies short-circuit via `nextTableAlreadyInstalled20278` with zero
  `RuleDel`/`RuleAdd` netlink churn (avoiding full-band replacement).
  `maxNextTableRules` (`config.NextTableRuleWindow` = 100) is retained solely
  for clearing the legacy pre-#11319 and #11319 priority windows.
  Each admitted next-table route expands to a scoped target lookup and
  unreachable shadow per default-instance ingress interface; slot-0 static
  exceptions are reconciled independently. Rib-group lookups use the fourth
  priority slot.

  Rib-group admission is bounded independently for IPv4 and IPv6 (#11442):
  each address family can install up to 1000 connected-prefix rules. The
  applier keeps a separate admission cursor per family, so a v4-first list
  that fills the IPv4 allowance does not suppress later IPv6 leaks. Strict
  commit validation counts each family's leak set against the same per-family
  limit.
  The shared priority range is wide enough for IPv6 and does not determine
  admission order. It replaces the former independent sequential priority
  bands, whose source-kind ordering could let a broader leak beat a more
  specific one.

  **Every rule in this band carries an ingress scope (`FRA_IIFNAME`,
  #9420).** Before that, the rule was `Dst` + `Table` + `Priority` +
  `Family` and nothing else, at the former priority 100–199 — *ahead of the kernel's
  l3mdev rule at 1000*. A packet ingressing **any** other routing
  instance whose destination fell in the leaked prefix was therefore
  routed out of the **target** instance's table, on the target
  instance's device, overriding the ingress instance's own routing — and
  it won even when the ingress instance had its **own** route for the
  same prefix. This is the same class of cross-VRF over-steer that #5117
  fixed for PBR interface scope; #11319 also moves the leak band after
  PBR so kernel first-match routing follows the helper's PBR-first order.
  `#4073` closed the broad "VRF traffic is mis-routed" claim
  as a false positive, correctly, on the grounds that the rule is
  destination-scoped — an argument that holds for every packet *outside*
  the leaked prefix and says nothing about one inside it.

  The scoping set is `DefaultInstanceIngressIfaces(cfg)`: every
  configured interface unit **not** claimed by a routing instance and
  **not** in the management class (`fxp*`, `em*`, `fab*`), which the
  daemon binds to the implicit management VRF.
  `next-table` statics are read from the default instance's
  routing-options (`daemon_apply_routing.go` passes
  `cfg.RoutingOptions.StaticRoutes` + `Inet6StaticRoutes`), so the
  default instance is the authoring instance. Consequences:

  - **One admission slot per leak and default-instance ingress interface**
    expands to a two-rule sequence (target lookup and unreachable shadow).
    Configured static main-table exceptions are separately derived at slot 0.
    The 100-entry admission cap is drawn down **leak-atomically** — a leak
    whose full expansion does not fit is dropped whole rather than installed
    on a subset of its interfaces. The overflow error names the multiplier.
  - **Fail-closed**, matching `BuildPBRRules`: with no resolvable ingress
    interface, nothing is installed and the apply reports degraded. The
    fail-safe direction is an under-steer, never a cross-VRF over-steer.
  - **Loopback is deliberately excluded**, so host-originated traffic no
    longer follows a `next-table` leak. That is a narrowing, and it is
    deliberate: an `iif lo` rule matches locally generated traffic
    *including traffic from a socket bound to another VRF* — measured —
    which is the first exposed path #9420 names (FRR peering, DHCP relay,
    syslog, RPM probes, IPsec sourced in a tenant VRF). Adding `lo` back
    to keep host-originated default-instance traffic on the leak would
    reintroduce the cross-VRF hijack for every VRF-bound daemon.

  The AF\_XDP fast path scopes transit lookups by **native RI membership
  and explicit PBR (#10312)**. Without a matching PBR routing-instance
  term, the validated ingress `routing_domain` selects its native
  per-family table; explicit PBR takes precedence, including a terminal
  discard/reject. Only the default domain uses global `inet.0`/`inet6.0`.
  A nonzero domain without a current per-family table is terminal, not
  a fallback to main. The FIB follows `next_table` in the selected table;
  see the native RI/PBR contract in
  `userspace-dp/src/afxdp/forwarding/README.md`.
  The exposure #9420 closed was on the Linux path: host-originated
  traffic, slow-path `XDP_PASS` packets, local delivery, and interfaces
  where `redirect_capable` falls back to kernel forwarding. Native
  userspace scoping does not replace the kernel ingress restriction.
- `1000`: the kernel's own `l3mdev` rule (`lookup [l3mdev-table]`), added
  by the kernel when the first VRF device appears. It is not ours. It is
  listed because the next two entries are defined relative to it, and
  because it is a LOOKUP rule: a lookup that misses the VRF's table moves on
  down this list.
- `1001–1999`: rib-group **return rules** (#9819, narrowed by #11062,
  LPM-ordered by #14975, authorized by #16616/#17705). For each family in
  which a lookup-source instance leaked, install an iif/oif pair per prefix
  leaked by a different instance — but only when the destination owner's
  rib-group for that family names the lookup-source rib
  (`<source>.inet.0` / `<source>.inet6.0`) in `import-rib`. Thus A's group
  naming `b.inet.0` authorizes B-context returns to A's prefixes, not A->B.
  Tenants leaking only into main get no tenant->tenant return. Priority is
  `pref = config.RibGroupReturnRulePriority(prefix-len, addr-bits)`
  (1001 + (bits−len)×28 for IPv4, ×7 for IPv6; longer prefixes first):
  `to <peer-prefix> iif vrf-<instance> lookup <peer-table>` and
  `to <peer-prefix> oif vrf-<instance> lookup <peer-table>`. The pre-#14975
  flat `pref 1500` is legacy: recognized by clear() and the FIB mirror for
  upgrade cleanup, never installed. Main-only and unauthorized peer
  destinations miss these rules and reach the VRF miss terminator. The
  AF_XDP FIB mirrors the same authorized destination scopes as reverse
  `NextTable` routes from the source instance table to the peer table,
  carrying the kernel priority for LPM ordering; a stale kernel rule
  without the import-rib authorization is not mirrored. Since #16799
  the FIB defers a mirrored return row (priority in (1000, 2000)) until
  the source table's own lookup misses, mirroring the l3mdev rule at
  1000 preceding these rules: the source's own default, more-specific,
  connected, or discard/reject route wins over the return.
- `2000`: the **VRF miss terminator** (#9819), `l3mdev unreachable`, once
  per family. `vrfMissTerminatorPriority` in `vrf_miss_terminator_9819.go`.
  `vrfManager.Reconcile` (and `Create`) installs it before creating any VRF
  device, re-asserts it on every reconcile (EEXIST is success), and removes
  it only once no VRF is desired or still owned. It matches exactly what
  the `1000` rule matches, so a lookup that missed a VRF table ends here
  instead of reaching arbitrary main routes. netlink v1.3.1's `Rule` has no
  l3mdev selector, so `rule_l3mdev_linux.go` builds the install request. A
  failure is returned into the commit (#5700 `vrfErr`) and never skips the
  VRF reconcile. The order of these priorities is checked at compile time.
- `2500–2501`: management-DHCP nameserver steering (#11385), repeated per
  nameserver destination. The daemon installs
  `to <server>/32|/128 iif lo lookup 999` at 2500 and an identical-selector
  `unreachable` shadow at 2501. The destination and loopback-ingress scopes
  constrain the host route to traffic for a current management lease
  nameserver. It follows the priority-2000 l3mdev miss terminator, so
  VRF-bound local lookups cannot fall through into table 999; its shadow
  prevents a missing management route from falling through to main.
  `daemon_mgmt_dns_rules.go` reconciles both rules with the DHCP lease set.
  See `docs/rib-group-route-leaking.md`.
- `29000–29999`: PBR (firewall-filter `routing-instance` action).
  `pbrRulePriority` in `rules.go`. It follows the #9819 VRF-miss terminator
  at 2000 and precedes the shared destination-leak range, matching the
  helper's PBR-first table-override order (#11319). Each lookup is immediately
  followed by an `iif`/family/selector-identical `unreachable` shadow (#11394),
  so a target-table miss stops here instead of falling through to main without
  affecting packets outside the PBR match. The band fits 500 lookup/shadow
  pairs. The former `31000–31999` range is retained only for upgrade cleanup
  and is never assigned to new PBR rules.
  **Kernel FBF support matrix (#3730):**
  `BuildPBRRules` mirrors only the term `from` predicates an `ip rule` can
  express — source/destination address + prefix-list, DSCP (any value
  0-63, #7796),
  `protocol` (`FRA_IP_PROTO`), `source-port` (`FRA_SPORT_RANGE`) and
  `destination-port` (`FRA_DPORT_RANGE`); multi-value protocol/port sets
  expand to one rule per value and a port range maps to a single `[lo,hi]`
  range. A term carrying any predicate an `ip rule` cannot represent —
  `source-port-except` / `destination-port-except`, `tcp-flags`,
  `icmp-type` / `icmp-code`, `is-fragment`, `flexible-match-range`, an
  unknown DSCP name, a non-empty address `except` set (including the
  #4338 match-any `0.0.0.0/0`/`::/0`/`any` + `except` idiom and any
  positive + `except` mix, #14699), an unknown protocol /
  `buildPBRFromFilter` (via `pbrTermL4`) drops the whole term and records a
  degraded build error. Honoring the address/protocol/port half while
  silently dropping the rest would WIDEN the match and steer traffic the
  operator constrained away (the #3730 over-steer); dropping the term is
  the fail-safe under-steer (steered traffic falls back to the main table)
  and the userspace filter path still enforces the term exactly.

  **DSCP is carried in `FRA_DSCP`, not the legacy tos byte (#7796).** Until
  #7796 the DSCP was shifted into a TOS byte (`DSCP << 2`) and emitted as
  netlink's `Rule.Tos`. The kernel validates that byte against
  `IPTOS_TOS_MASK` (0x1E) and rejects anything outside it, so every DSCP
  from `cs1` (8) up returned EINVAL — and because `RuleAdd` errors are
  aggregated into the apply result, the WHOLE COMMIT failed. The only two
  values the kernel would have accepted, `cs0`/`be` (0), were dropped one
  layer up as an over-match, so there was no `from dscp` value for which a
  rule installed at all. `vishvananda/netlink` cannot express this selector
  (its `Rule` has only `Tos`, on the released v1.3.1 AND on upstream
  main/master), so `rule_dscp_linux.go` emits the attribute directly,
  mirroring the library's own request construction. DSCP 0 is now an exact
  selector: with `FRA_DSCP` the attribute's PRESENCE is the match, so a
  zero value means "DSCP 0" rather than "any DSCP", and the kernel renders
  such a rule as `dscp default`. An unparseable DSCP name is now reported
  as unknown instead of being silently folded into the DSCP-0 case.
  Because the failure lives in what the kernel ACCEPTS, the guard is an
  apply-leg test against a real netlink socket in a private netns
  (`rule_dscp_kernel_7796_test.go`); it SKIPs without CAP_NET_ADMIN, so
  `make test-rule-dscp-lib` runs it under `unshare -rn`. The
  degraded error is returned to the daemon (`daemon_apply.go` step 3d) and
  logged; the buildable rules are still installed.
  **Per-interface iif scoping (#5117).** Junos FBF is bound to a specific
  interface-unit input filter, so a `then routing-instance` term only steers
  traffic INGRESSING the interface the filter is attached to. Each kernel `ip
  rule` therefore carries an `IifName` (`FRA_IIFNAME`) resolved via
  `cfg.ResolveKernelIfName` — the canonical Junos-ref → Linux-name mapping, so a
  unit-0 collapse (`ge-0/0/0` → `ge-0-0-0`), an 802.1Q VLAN unit
  (`ge-0/0/0.50`) and a RETH member (`reth0` → local physical member) all
  resolve consistently. `collectAttachedInputFilters` preserves the ingress
  interface per attachment (it no longer dedups a filter down to a single global
  entry), and a filter attached to N interfaces expands to N rules — one per
  `(filter, interface)`, each with its own `IifName`. `pbrManager.Apply` refuses
  to install a rule with no ingress interface (fail closed, never a global rule).
  Before #5117 the mirror set no iif selector, so a slow-path (`XDP_PASS`) packet
  arriving on a DIFFERENT interface could match the global rule and be steered
  into the wrong VRF (cross-WAN / tenant route-leak) — the userspace fast path
  was always per-interface, so only the kernel fallback over-steered.
  **Contradictory deny terms are not steered (#4534).** A term that
  co-locates `then routing-instance <x>` with a terminating `then discard` /
  `then reject` is contradictory — it asks the dataplane to BOTH steer the
  packet into `<x>` AND drop it. The deny wins on BOTH forwarding paths: the
  userspace runtime returns `RouteOverride::Drop` (#4392,
  `ingress_route_table_override`) and `buildPBRFromFilter` SKIPS the steering
  `ip rule` (records a degraded error). Without the kernel skip the mirror
  `ip rule` would fail OPEN — steering slow-path / `XDP_PASS` traffic
  ingressing the attached interface (even with the #5117 iif selector) into
  the VRF that userspace drops.
  The strict commit gate (`validateFilterRoutingInstanceConflictStrict`,
  #3308) rejects such a term at commit, but is lenient on load / peer-sync
  (#1960 no-brick), so a persisted / peer-synced contradiction can still reach
  the builder — hence the runtime skip.
  **Term order protects carved-out traffic (#11325, #16623).** Linux ip rules cannot
  express first-match firewall-filter precedence. A later routing-instance
  term is dropped from the mirror, with a degraded build error, whenever a
  preceding terminating term may match the same packet. Following #14632, a
  term terminates unless it is an authored fall-through (`then next term`
  with no terminal action and no routing-instance) — so a modifier-only
  carve-out (`then count`/`log`/`forwarding-class` only, an implicit accept)
  shadows a later steer just like an explicit accept. The builder keeps a
  later steer only when positive address, DSCP, protocol, or port selectors
  prove the terms disjoint; unknown, unrepresentable, prefix-list, and except
  predicates are treated as possible overlap. A non-denying earlier steer to the
  same instance is safe because it selects the same routing table.
  **Userspace FIB snapshot skips this band (#4479).** The userspace
  route-snapshot builder (`buildRouteSnapshots`,
  `pkg/dataplane/userspace/routes.go`) mirrors kernel ip rules whose Dst maps
  to a routing-instance table into per-prefix `next-table` leaks so the
  userspace FIB can cross-reference VRF tables. A PBR rule's Dst also maps to a
  routing-instance table, but the rule carries selectors (`Src`, DSCP,
  protocol, `Sport`/`Dport`) the synthetic `NextTable` snapshot cannot express.
  Ingesting it would drop those selectors and widen the FBF steer into a
  dst-only VRF leak — the userspace twin of the #3730 over-steer. The builder
  therefore SKIPS any rule in `[PBRRulePriorityBase, +PBRRuleWindow)` and
  fails closed: the userspace FIB simply omits the leak while the kernel keeps
  applying the real, fully-qualified rule. `PBRRulePriorityBase` /
  `PBRRuleWindow` are the SSOT in `pkg/config`, shared by the priority band
  cleanup and the snapshot skip so the two cannot drift. The effective
  `maxPBRSteeringRules` cap here is half the window because each lookup consumes
  a second priority for its unreachable shadow. **That cap is enforced DURING
  expansion, not after (#5683).**
  Each `routing-instance` term expands to a six-dimensional Cartesian product —
  DSCP × protocol × source-port × destination-port × source × destination.
  Before #5683 `buildPBRFromFilter` materialized the FULL product of every term
  into one slice and only `BuildPBRRules` then truncated to the cap, so a config
  whose dimensions multiply to millions of tuples exhausted memory/CPU DURING
  expansion — the cap did not protect against the blow-up it was meant to bound
  (a commit/apply/scrape DoS: `BuildPBRRules` runs on the apply path and on the
  `PBRBuildRulesAndStats` Prometheus scrape). The builder now computes each term's
  product SIZE from the resolved dimension lengths (`pbrTermProduct`, O(dimensions)
  with a saturating multiply) BEFORE the nested loop and DROPS WHOLE any term
  that would push the running total past the remaining priority-window budget —
  the same fail-safe under-steer as an unrepresentable predicate, with a degraded
  error naming the offending filter/term and its product-vs-cap. The full
  product is never allocated. A config UNDER the cap expands byte-identically
  (the guard never fires); an over-cap term steers nothing in the kernel mirror
  (the userspace filter path still enforces it exactly), so the operator sees the
  degraded gauge/log and authors a tighter match.
- `32765`: the legacy #16614 fixed-priority next-table miss terminator.
  Current config next-table rules use their prefix-derived unreachable shadow
  inside the shared `30000–30999` band; `nextTableManager.clear()` still
  recognizes the old selector-identical shadow for in-place upgrades.
  In the AF_XDP FIB, config statics remain Junos routes (LPM + terminal target
  miss, protocol v73). The kernel's target lookup runs before broad main-table
  terminal defaults; configured static and live learned (#17971) main routes
  more specific than a matching next-table leak are represented by iif-scoped
  slot-0 exceptions. Connected route parity remains excluded (see above).
- `32000–32099`: legacy next-table leak priorities, cleared only to remove
  stale rules left by an in-place upgrade.
- `33000–33099`: legacy pre-#3876 blanket rib-group rules. New rules are
  never installed in this band; `ribGroupManager.clear()` scans it only to
  remove stale rules left by an in-place upgrade.
- main table at `32766`. The first-match order is PBR (`29000–29999`),
  shared destination leaks (`30000–30999`), then main. Within the shared
  range, prefix length determines leak order across both sources. Next-table
  runs after the kernel's VRF lookup/terminator rules; its default-instance
  ingress selector keeps it from diverting VRF traffic.

### Routing-instance kernel table IDs (#3855)

A routing-instance's kernel routing table id (`VRFSpec.TableID`, what
`reconcileVRFs` binds a `vrf-<name>` device to) is a **stable
name-hash**, not a positional counter. `config.StableRoutingInstanceTableID`
(FNV-1a/64 of the instance NAME, folded into the reserved band
`[RoutingInstanceTableIDBase, RoutingInstanceTableIDBase+RoutingInstanceTableIDSpan-1]`
= `[100000, 999999]`) computes it. This mirrors the #3075 `StableZoneID`
and #1873 `StableTunnelEndpointID` stable-identity pattern.

**Why:** the pre-#3855 compiler assigned `100, 101, 102…` by config
order, so deleting or reordering ONE routing-instance **renumbered every
survivor after it**. `reconcileVRFs` then saw an untouched survivor's
kernel VRF carry a now-stale table id, **deleted and recreated** the live
device (link down/up + route reprogram) — a forwarding outage on a VRF
the operator never touched, on **both HA nodes**. A name-derived id is
invariant under add/remove/reorder of siblings, so `reconcileVRFs` only
recreates on a *genuine* table change (a rename → new name → new id), not
on spurious positional churn.

The band sits above every other reserved kernel-table constant (the
kernel-reserved 253/254/255, the mgmt VRF table `999`, the RPM probe band
`ProbeTableBase` 7000-7049) so a stable routing-instance table can never
collide with any of them, and it stays `>= 100` by construction. The id
is a pure function of the NAME — both HA nodes and a cold-booting node
compute identical ids from identical config with zero synced state.

**Collision handling (#3719 pattern):** two names folding to the same
kernel table would MERGE two VRFs onto one table (a cross-VRF route
leak), so it is never allowed. The strict commit path
(`config.validateRoutingInstanceTableIDCollisionAST`) hard-**rejects** a
colliding pair; the lenient load / peer-sync path warns and
`compileRoutingInstances` **quarantines** the later-sorting instance
(`config.QuarantinedRoutingInstanceNames`) — its VRF is not created and
its routes/leaks are not programmed — preserving the #1960 no-brick
intent while guaranteeing no two VRFs ever share a table.

### clear()/Apply error contract (#2273, #3430, #3731, #5118)

Each reconciler's `Apply` is clear-then-re-add: `clear()` removes every
rule in the manager's own priority window, then `Apply` re-installs the
desired set. The two true twins — `nextTableManager.clear` and
`ribGroupManager.clear` — share the `clearMatchingRules` skeleton
(#16174): each keeps its own ownership predicate and kind string, from
which the list/delete error text and log messages are formed.
`pbrManager.clear` (ENOENT second-action retry) and
`probePinManager.clear` (Debug-only per-item deletes) keep bespoke
implementations; folding them in would change their failure semantics.
`clear()` walks `[AF_INET, AF_INET6]`, calling `RuleList`

- **Per-family `RuleList` failures are best-effort but observable.** A
  family whose dump fails is skipped (its in-window rules are left in
  place that pass), but the failure is **aggregated and returned**
  (`errors.Join`, wrapped with the family) rather than swallowed. Every
  family whose dump succeeds is still cleaned. Before #2273 a transient
  `AF_INET` dump failure orphaned the IPv4 rules in the window for that
  pass and `clear()` returned `nil`, so the caller never learned — a
  brief, unobservable self-healing window (the rules are re-cleared on
  the next commit once the transient clears).
- **`Apply` logs-and-continues; it does NOT abort on a `clear()` error.**
  The clear error is captured, logged at WARN, and the desired rules are
  still re-added (forward progress on the common path is preserved,
  including the empty-config early returns). `Apply` then **returns the
  clear error** so `pkg/daemon` (`daemon_apply.go` steps 3b–3d) observes
  it. The daemon currently logs Apply errors at WARN and continues; the
  change makes the failure visible (and lets a future caller retry)
  without changing the daemon's apply sequencing.
- **Per-rule `RuleAdd` failures are aggregated and returned, never
  swallowed (#3430 for PBR, #3731 for next-table + rib-group).** Each
  reconciler collects every add failure with `errors.Join` while still
  attempting every remaining desired rule (forward progress), then returns
  the joined error alongside any clear error. Before #3731 the next-table
  and rib-group `Apply` paths only WARN-logged a `RuleAdd` failure and
  returned `clearErr` (i.e. `nil` on the common path): a transient netlink
  add error (EEXIST from stale kernel/udev state, ENOBUFS, a racing
  reconcile) *after* the up-front `clear()` had already removed the
  working leak rules left inter-VRF leaking silently DOWN while `Apply`
  reported success. A clean re-apply is unaffected: `clear()` removes the
  in-window rules before they are re-added, so an idempotent re-apply does
  not hit EEXIST — an already-cleared rule is re-added fresh and `Apply`
  returns `nil`.
- **Per-rule `RuleDel` failures in `clear()` are aggregated and returned,
  never swallowed — for ALL THREE reconcilers (#3430 H3 for PBR, #5118 for
  next-table + rib-group).** A stale route-leak rule that cannot be deleted
  is an active cross-VRF forwarding instruction that sits BEFORE the main
  table, so leaving it in place preserves inter-VRF reachability and can
  override a main-table route. Before #5118 the next-table and rib-group
  `clear()` only debug-logged a `RuleDel` failure, so `errors.Join(errs...)`
  returned `nil` and `Apply` reported SUCCESS while the stale leak rule
  survived until an unrelated future apply — a silent inter-VRF leak past a
  "successful" commit. All three `clear()` paths now `errors.Join` the
  `RuleDel` failure so it propagates through `Apply`. The ONE carve-out:
  an ENOENT / "no such rule" delete (the rule vanished between the
  `RuleList` dump and the delete, or an idempotent re-clear already removed
  it) is NOT a failure — deleting an already-absent rule reaches the
  desired end-state, so `isRuleAlreadyGone` filters it out and it is
  debug-logged only, keeping an idempotent re-clear from spuriously failing
  the apply.

### Route-display read error contract (#5125)

The read side (`routeReader` in `routes.go`) mirrors the write-side
`errors.Join`-per-family discipline above. `GetRoutes`, `GetRoutesForTable`,
and `GetAllTableRoutes` each dump `[FAMILY_V4, FAMILY_V6]` independently, and
`frr.GetRouteDetailJSON` runs `show ip route json` / `show ipv6 route json`
independently. Before #5125 a per-family netlink (or per-command vtysh/JSON)
failure was swallowed with `continue` and the function returned `nil` error,
so a failed inet6 dump alongside a successful inet4 dump rendered as an
authoritative "no inet6 routes" — indistinguishable from a genuinely empty
table during a transient backend hiccup.

- **Backend (this package + `pkg/frr`): join, don't swallow.** A per-family
  failure is `errors.Join`ed into the returned error, tagged with the family
  (`inet`/`inet6`) plus the table id / routing-instance name / failing vtysh
  command. The family that DID dump is still returned. So a **non-nil error
  alongside a non-empty slice means "partial result"** — the caller must
  render the partial and surface the error, not treat the error as fatal.
  `GetAllTableRoutes` likewise joins the main-table error and each
  per-instance error (previously it `continue`d and dropped the whole
  instance table) while still appending every table it could read.
- **Callers: render the partial, warn non-fatally — never bail.** Every
  `show route` render caller (`pkg/cli/cli_show_routing.go`,
  `pkg/grpcapi/server_show_routes_text.go`) now renders whatever entries were
  returned and emits an in-band `warning: partial route display (some address
  families unavailable): <err>` line instead of `return`ing the error and
  dropping the entire display. This is the load-bearing half of the fix: with
  the backend now returning a non-nil error on a partial, a caller that still
  did `if err != nil { return err }` would break the ENTIRE `show route` on a
  transient single-family hiccup — strictly worse than the old silent-swallow
  (which at least showed the inet4 partial). The structured
  `grpcapi.GetRoutes` RPC has no warning field, so it logs the error
  (`slog.Warn`) and returns the partial; a **total** failure (no entries at
  all) still returns a hard error. Fail-on-revert coverage:
  `routes_perfamily_5125_test.go` (backend), `pkg/frr/route_detail_perfamily_5125_test.go`
  (FRR backend), `pkg/grpcapi/server_show_routes_perfamily_5125_test.go`
  (caller renders partial + warns, RPC returns partial).

### Bounded structured unary route RPC (#10708)

`routeReader.StreamRoutes` visits the main IPv4 and IPv6 tables through
`RouteListFilteredIter` rather than materializing either family first. The
gRPC `GetRoutes` handler stops after 100000 `RouteInfo` rows; each ECMP
next-hop is a row and consumes one slot. It probes one additional row to set
`GetRoutesResponse.truncated` only when data was omitted. Per-family failures
still follow the partial-result contract above when the stream completes.

The production netlink iterator holds its socket lock while invoking the
callback, so route conversion must not call `LinkByIndex` from inside it.
`StreamRoutes` snapshots link names before opening the iterator and uses that
in-memory map for both single-path and ECMP interface names. Guards include
synthetic cap/boundary/ECMP tables and
`TestStreamRoutesResolvesLinksOutsideNetlinkCallback10708`, which exercises a
linked route through a real `netlink.Handle`.

## Tunnel reconcile-in-place (#1884)

`tunnelManager.Apply` reconciles instead of clear-all +
delete-and-recreate: an untouched tunnel keeps its netdev (stable
ifindex — no FRR route churn, no userspace-dp TUN-reader death per
commit, see #1881/#1887), tunnels removed from config are deleted via a
set-diff against the previous DESIRED set (`ownedNames`, retained on a
failed delete OR a TRANSIENT `LinkByName` lookup error for retry — a
genuine not-found drops tracking; a transient error must not orphan a
live link with stale addresses, #1919 r2), and a device is recreated only
when the existing kernel link is genuinely incompatible:

- **Anchors** (production userspace path): reuse requires TUN mode +
  `NO_PI` (the Rust reader opens `IFF_TUN|IFF_NO_PI`) + persistent.
  MTU ownership: `tc.MTU > 0` (config) is reconciled on every reuse
  (the compiler MTU stage restores ZONED interfaces only); `tc.MTU ==
  0` is written exactly once when ADOPTING a device this manager did
  not own at the last apply (restart adoption; wireguard→gre same-name
  flip repair — the WG-reduced MTU must not leak into the userspace
  snapshot's live-MTU reads).
- **Legacy non-anchor** (standalone-CLI only): compare-then-decide on
  the config-driven attrs (type/family, endpoints, defaulted TTL,
  keys, ip6tnl proto); kernel-populated fields (PMtu, Tos, flags,
  encap-limit — mutated by the post-create `encaplimit none` exec) are
  deliberately NOT compared. Real changes delete+recreate; the
  encaplimit exec runs only on (re)create.
- **Addresses**: symmetric reconcile; stale LINK-LOCAL addresses are
  deleted only if recorded in `appliedAddrs` (a configured fe80 we
  applied), never the kernel's autoconf fe80; failed LL deletes stay
  tracked for retry. On an `AddrList` enumeration failure the reconcile
  deletes nothing AND preserves the prior applied LINK-LOCAL ownership
  (so a configured fe80 mid-removal is not silently re-classified as
  foreign and leaked on a later WG prune — #1919 r1 Codex MAJOR); the
  configured-address AddrAdd pass still runs (idempotent on EEXIST).
- **WireGuard removal address prune** (`wgConfigured`, #1919): WG `wgN`
  TUNs are persistent (#1432 S2a) — they are deliberately excluded from
  the `ownedNames` removal diff so the link is NEVER torn on reload
  (tearing it flaps the device + live peer). But that exclusion meant a
  WG tunnel REMOVED from config never had its addresses reconciled away
  (the per-tunnel apply loop only reconciles still-configured WG). `Apply`
  now keeps a WG-only `wgConfigured` set; a name that disappears from it
  has `pruneAppliedAddrsLocked` delete every present non-link-local
  address (manager owns the device's non-LL set, same as steady-state
  reconcile) plus configured/applied link-locals, while KEEPING the link.
  The helper returns `(failed, retry)`; the name is retained for retry
  when an `AddrDel` failed OR `AddrList` itself failed (cannot prove
  clean) — decoupled from `len(failed)` so an empty applied set with a
  transient list failure still retries (it does NOT reuse
  `reconcileLinkAddrsLocked`, whose return only records failed LL
  deletes). A transient `LinkByName` error (vs `isLinkNotFound`) also
  retains for retry; a genuine not-found drops tracking. The same removal
  pass also identity-gated-unbinds the WG TUN from its VRF (#5120,
  `unbindVRFClaimLocked`): the persistent `wgN` link is KEPT but is never
  left enslaved to the VRF it last claimed — a transient `LinkSetNoMaster`
  failure retains the `appliedRI` claim (and the `wgConfigured` entry) for
  retry, and a not-found device clears the claim (the binding died with the
  device). Residual deferred to #1434: removal while the daemon was DOWN is
  not pruned (only tracked-applied addresses/claims reconcile).
- **VRF claims** (`appliedRI`): written ONLY from a successful
  `BindInterfaceToVRF` or a direct observation that the link's master
  is `vrf-<RIListMember>` (a step-0a routing-instance interface-list
  bind) — never from intent. `TunnelConfig.RIListMember` (populated by
  `collectAppliedTunnels` with the exact step-0a name normalization)
  vetoes unbinding when the config list-binds the tunnel. Unbind on
  config-wants-none is identity-gated (`unbindVRFClaimLocked`): only when
  the lookup confirms the current master is the claimed `*netlink.Vrf` with
  the same ifindex; a same-name bridge cannot transfer or lapse a claim.
  `BindInterfaceToVRF` also type-checks its readback before `LinkSetMaster`.
  These netlink observations are not atomic against out-of-band writers;
  applySem-serialized daemon paths are the guarantee. Transient errors
  retain the claim for retry. WireGuard `wgN` TUNs now use this SAME claim
  machinery (#5120): `applyWireguardTunLocked` routes through
  `reconcileVRFClaimLocked` so removing the `routing-instance` stanza from
  a still-configured tunnel unbinds it, and the persistent-link removal
  prune (above) shares `unbindVRFClaimLocked` — closing the pre-#5120 gap
  where WG bound its VRF directly with no unbind branch and left `wgN`
  mastered to a stale VRF after an RI change or tunnel removal.
  - **The list bind now happens TWICE per apply (#6805), and it has to.**
    "0a owns list binds" is the contract this veto is written against —
    `reconcileVRFClaimLocked` case 2 only OBSERVES, it never binds — but step 0a
    runs BEFORE `applyInterfaceReconcile` creates the tunnel/xfrmi devices, so on
    a FIRST apply the owner ran before the thing it owns existed. 0a warned "not
    found", the observation found a link with no master and took no claim, and
    the tunnel came up **outside its VRF, in the default table**, on a commit
    that reported success — until some later apply happened to run 0a while the
    device existed. `Daemon.rebindRoutingInstanceMembers` re-drives the SAME loop
    at the post-networkd point where the devices are real (beside
    `rebindManagementVRFIfaces`). The veto is on UNBIND and is unchanged; the bug
    was the ordering, so the fix is a second pass rather than a bind moved into
    the tunnel manager. Both passes call ONE function
    (`Daemon.bindRoutingInstanceMembers`), because a second loop that drifted
    would leave this veto guarding a different set than the one being bound —
    and that divergence is always a bug, never a legitimate difference. The late
    pass stays best-effort at WARN like 0a: a routing-instance `interface` list
    can legitimately name an interface genuinely absent on this chassis, and
    failing the commit on that would reject configs correct for the fleet.
  - **Removed routing-instance list members (#11390).** Apply and periodic
    reassert scan the enslaved links of surviving configured VRFs; links no
    longer claimed by an RI list or tunnel stanza are detached through the
    same master-ifindex check. This also catches stale memberships left across
    a daemon restart without detaching a device moved to another RI or a link
    on an unrelated master. The reassert pass uses the active desired set, so
    removed members are detached, never rebound.

- **Keepalives** (BOTH the anchor and the legacy branch, #4071): runners
  are reconciled by normalized identity `(remote, source, interval,
  retry<=0→3)` and survive unrelated applies; `LinkSetUp` is SKIPPED
  when a retained runner holds the tunnel down. (#16582: that skip
  alone was not enough — the dataplane zone compile is a second
  writer that re-upped the tunnel on any commit during an outage.
  Two defences now close it: the zone loop consults the daemon-
  registered `TunnelHeldDown` resolver by Linux netdev name before
  `LinkSetUp` and leaves a held-down tunnel down, and the runner
  re-downs a link OBSERVED admin UP on any dead tick at/past
  threshold, so writers the resolver does not cover are corrected
  within one probe interval. The observed-down steady state issues
  no extra `LinkSetDown`.) A change to the tunnel SOURCE restarts the runner
  (#1918 §5c): the source is the probe bind address. The prober is
  dataplane-agnostic (raw ICMP over the underlay FIB), so the production
  userspace-dp anchor path (`applyAnchorLocked`) starts the SAME engine as
  the legacy kernel-tunnel branch (`applyKernelTunnelLocked`) — a
  configured `keepalive` on a GRE anchor tunnel now probes the far end and
  LinkSetDowns the anchor TUN on peer death (the down oif withdraws its
  connected/overlay routes, driving OSPF/BGP/static-nexthop dependents to
  reconverge — the Junos gr-/st0 interface-down semantic). Before #4071
  the anchor path unconditionally stopped the runner, so a configured
  keepalive was accepted-but-inert on the only production dataplane.
- **IPv6 address persistence across down/up and VRF bind (#19367)**: Linux's
  `addrconf_ifdown` flushes static IPv6 addresses and their connected routes
  on `LinkSetDown` (and `vrf_add_slave` `NETDEV_CHANGEUPPER`) whenever
  `net.ipv6.conf.<dev>.keep_addr_on_down` is `0`. Two independent belts
  prevent permanent IPv6 loss on keepalive recovery without an operator
  commit:
  1. `finishTunnelLocked` and `applyWireguardTunLocked` write
     `/proc/sys/net/ipv6/conf/<dev>/keep_addr_on_down = 1` via
     `fsatomic.WriteKernelKnob` (device-name validated; skipped for
     fake-`linkOps` without an injected sysctl hook) and run
     `reconcileVRFClaimLocked` BEFORE `LinkSetUp` and
     `reconcileLinkAddrsLocked`, so neither VRF enslavement nor `LinkSetDown`
     strips newly added IPv6 addresses or drifts `appliedAddrs`.
     `reconcileKeepaliveLocked` also stops and drains any doomed runner
     (disabled or restarted) BEFORE `finishTunnelLocked` mutates VRF/addrs.
  2. On keepalive recovery (`keepaliveTick` after `LinkSetUp` succeeds,
     BEFORE firing `livenessChange`), `restoreKeepaliveAddrs` additively
     restores any missing configured tunnel addresses (`KeepaliveState`
     carries the latest configured CIDRs synced by `reconcileKeepaliveLocked`,
     guarded by `linkGen` + `addrGen` without taking `t.mu`), re-asserts
     `keep_addr_on_down = 1` if anything had to be restored, and retries
     transient `AddrAdd` errors on subsequent alive ticks without re-flapping
     `LinkSetUp`.

**Fail-closed on genuine create/up/delete failure (#5355).** Like
`xfrmManager.Apply` before #5310, `tunnelManager.Apply` used to log every
per-tunnel `LinkAdd` / `LinkSetUp` / `LinkDel` failure and return `nil`
**unconditionally**, so a GRE/anchor/WireGuard tunnel that could not be
realized in the kernel reported a **successful commit** while the interface
was absent (or admin-DOWN, or a removed tunnel's device lingered) —
fail-open false convergence. `Apply` now accumulates the **genuine**
failures with `errors.Join` and returns them so the #5354
`applyInterfaceReconcile` tail-join fails the commit closed. The apply
helpers (`applyAnchorLocked` / `applyKernelTunnelLocked` /
`applyWireguardTunLocked`) and the shared `finishTunnelLocked` tail return
the create / replace-delete / bring-up error; the removal diff aggregates a
removed tunnel's `LinkDel` failure. The tolerated idempotent conditions
stay **non-errors**: a still-present compatible anchor is adopted in place
(reuse, not a `LinkAdd`), a delete of an already-gone tunnel is a no-op
(`isLinkNotFound`), and a **transient** `LinkByName` lookup only defers the
reconcile (retain + retry, no error — the device state is unknown, not
proven-broken). Config-parse issues (invalid endpoints) stay warn-only.
Address / MTU / VRF-claim reconcile failures are NOT folded into the
fail-closed signal — they retain+retry their own state (above) and are out
of scope, matching #5310's create/find/up/delete boundary.

## Keepalive liveness probing (`tunnel_keepalive.go`, #1918)

The keepalive performs a **real ICMP echo round-trip** — it is a
liveness check, not a route-existence check. (The pre-#1918 `probeICMP`
opened a socket and returned `true` without sending anything, so a dead
peer behind a valid route read up forever and the fail-safe
`LinkSetDown` was unreachable.)

When a probe transition successfully changes the tunnel link state, the
routing manager notifies the daemon outside the keepalive lock. The daemon
marks its coalesced routes-only refresh immediately; that publish resamples
each tunnel endpoint's `link_up` state and bumps the userspace FIB only after
the snapshot succeeds. The Rust FIB excludes an endpoint reported down from
ECMP and admits it again after recovery, so userspace forwarding converges
without an operator commit. Older snapshots omit `link_up` and retain their
prior underlay-only liveness behavior.

- **Mechanism**: unprivileged datagram ICMP (`udp4`/`udp6`), the same
  mechanism as the tested `pkg/cluster/monitor.go` precedent. The
  global path opens the socket via `golang.org/x/net/icmp`
  `ListenPacket`; a transport-scoped probe builds the same datagram
  socket through `linuxsock.Socket` with `SO_BINDTODEVICE` and
  `net.FilePacketConn` in `listenBoundICMP`. The shared socket helper
  forces `SOCK_CLOEXEC`; x/net/icmp exposes no socket-control hook for
  the device bind, while x/net/icmp still marshals/parses the echo. Requires
  to admit the daemon gid (or `CAP_NET_RAW`); when it does not, the probe
  is **ProbeUnsupported** and the link is HELD (never torn down — see
  hold-on-unknown).
- **Interval bound (#5705)**: the configured `keepalive <seconds>` is
  bounded to `0..32767` at commit-check (`pkg/config`
  `tunnelSchemaChildren`, `ValidateInteger(0, 32767)`; `0` = disabled)
  AND clamped at runtime by `clampKeepaliveIntervalSec` before every
  `time.Duration(sec) * time.Second` multiply (the `keepaliveLoop`
  ticker and `keepaliveProbeDeadline`). `time.Duration` is int64 ns, so
  an unbounded value overflowed the multiply, wrapped non-positive, and
  panicked `time.NewTicker` — a commit-reachable, self-inflicted xpfd
  crash. The runtime clamp is defense-in-depth for a value that reaches
  the dataplane un-gated (stale DB, a path bypassing `SchemaValidate`).
- **Retry bound (#9157)**: the configured `keepalive-retry <count>` is
  bounded to `1..255` at commit-check (`pkg/config` `tunnelSchemaChildren`,
  `ValidateInteger(1, 255)` — Junos's own range; default 3). It was the
  only UNTYPED leaf of the four under `tunnel` until then, and the harm is
  REACHABILITY rather than the #5705 overflow: `keepaliveTick` transitions
  the tunnel down at `state.Failures >= state.MaxRetries`, `Failures`
  increments once per tick, and `startKeepalive` normalizes only
  `<= 0 -> 3` — so `keepalive-retry 99999999999` committed clean and left
  the dead-peer check permanently unreachable. The tunnel is never
  declared down, the anchor stays up, and routes over it keep forwarding
  into a dead peer while `show configuration` renders the value the
  operator wrote. `0` and a negative are rejected rather than silently
  meaning the runtime default 3, and a NON-NUMERIC value (`abc`) is
  rejected rather than becoming 3 through the discarded `strconv.Atoi`
  error in `compiler_interfaces.go`. There is no runtime clamp for this
  one and none is owed: unlike the interval it never reaches a
  `time.Duration` multiply, so an un-gated value from a stale DB
  degrades to a slow tear-down rather than to a panic.
- **Reply match**: `Seq` + a per-probe random **Data-nonce** — NOT the
  ICMP ID. Datagram ("ping") sockets rewrite the outbound id to the
  socket source port, so id is advisory only.
- **Probe target / table**: the underlay `Destination` is routed in the
  effective transport context. Anchor-only tunnels use their configured
  transport instance. Legacy kernel GRE/IPIP tunnels pass an empty instance:
  with their lower-link selector unset, the kernel outer-route lookup uses
  the main FIB even if the tunnel interface is VRF-bound. A non-empty
  effective instance binds the socket with
  `SO_BINDTODEVICE=vrf-<instance>`; an empty instance keeps global-FIB
  behavior.
- **Source bind**: the probe binds the tunnel's local `Source` IP so the
  echo egresses from, and the reply returns to, the tunnel endpoint
  (multi-homed / policy-routed correctness). Empty source → wildcard.
- **Typed result** (`ProbeResult`): `ProbeAlive | ProbeDead |
  ProbeUnsupported`. The old `bool` erased "could not probe".
- **Hold-on-unknown** (Axis C): on `ProbeUnsupported` the loop does NOT
  change `Failures` and does NOT transition the link; it holds the prior
  `Up` and reports `KeepaliveUp == nil` with `KeepaliveInfo = "unknown
  (...)"`. Structural causes (missing `ping_group_range`/cap, bound
  source not local) hold indefinitely with a one-shot `slog.Warn`;
  transient causes (FD/memory exhaustion, unrecognized errno) hold but
  escalate to `slog.Error` after `MaxRetries` consecutive unknown ticks
  so a real peer death is never silently masked. Tearing the link down
  because the daemon cannot probe would be a self-inflicted outage.
- **Commit-after-success / lock scope** (Axis D): the tick classifies the
  probe and computes the transition INTENT under `state.mu`, releases the
  lock, performs the single `LinkSetUp`/`LinkSetDown` OUTSIDE the lock,
  and commits `state.Up` ONLY if the netlink op succeeded. A
  `LinkByName`/`LinkSet*` error leaves `Up` unchanged so the transition
  retries next tick (never a lost or half-applied transition), and a
  racing `GetStatus` never blocks behind a slow netlink op nor observes
  an uncommitted `Up`. (#16582: the down intent arms at
  `Failures >= MaxRetries` regardless of `state.Up`; after
  `LinkByName` it is suppressed only when `state.Up` is already false
  AND the link is observed admin DOWN, so an externally re-upped link
  is re-downed while the held-down steady state stays silent. A
  re-down does not re-fire the liveness-change callback.)
- **Recreate safety**: both `applyKernelTunnelLocked` and (since #4071)
  `applyAnchorLocked` cancel + DRAIN the existing keepalive runner BEFORE
  they delete/recreate the kernel link (drain-before-recreate), so no
  stale runner can issue a `LinkSet*` against a recreated link that reused
  the ifindex. A transient (non-not-found) lookup error is NOT treated as
  a recreate on either path — the EEXIST-adopt fallback keeps the link, so
  a live runner is retained rather than drained. A per-tunnel `linkGen`
  (`*atomic.Uint64`, read LOCK-FREE by the runner — it never takes
  `t.mu`) is the defense-in-depth backstop; the runner drops any
  transition whose captured generation no longer matches. The anchor
  branch also bumps `linkGen` whenever the `LinkAdd` ends `created` (#4076):
  its up-front `willRecreate` switch has no `default: return` (unlike the
  legacy branch), so a transient (non-not-found) lookup error that masks a
  device that had actually VANISHED — `LinkAdd` then SUCCEEDS — would
  otherwise leave the new device on a stale generation. The `created &&
  !willRecreate` bump gives every genuinely new device a fresh generation
  without double-bumping the already-drained classified-recreate path and
  without touching a plain reuse/adopt reconcile.

`Clear()`/`ClearTunnels` keep delete-everything semantics and reset the
reconcile state. Restart residuals (documented): anchors/addresses/RI
claims orphaned while the daemon was down are adopted as-is, not
retroactively diffed.

## Multipath / ECMP routes (#3944)

A kernel ECMP route (multiple equal-cost next-hops for one prefix,
installed by FRR or a `next-hop [ a b ]` static) carries its next-hops
in the netlink `RTA_MULTIPATH` list (`route.MultiPath`, a
`[]*netlink.NexthopInfo`), **not** in the single `route.Gw` — which is
nil for such a route. `routeToEntry` (`routes.go`) therefore checks
`route.MultiPath` first: when it is non-empty it populates
`RouteEntry.NextHops` with one `NextHop{Gateway, Interface, Weight}`
per leg (`multiPathNextHops`, resolving each leg's ifindex to a name and
recording `netlink.NexthopInfo.Hops + 1` as the weight), and back-fills
the single `NextHop`/`Interface` fields from the first leg so single-
field consumers show a real next-hop instead of a bare "direct". A
single-gateway, connected/direct, or discard route leaves `NextHops`
nil and is bit-identical to before.

For a no-gateway route `routeToEntry` labels the disposition from
`route.Type`: `RTN_BLACKHOLE` → `"discard"` (silent drop), `RTN_UNREACHABLE`
→ `"reject"` (drop + ICMP unreachable), else `"direct"` (directly-connected).
The `reject` mapping was added in #5410 to match the kernel FIB now that
#5298 installs a static `reject` route as `RTN_UNREACHABLE` via FRR; before
it, an installed reject route fell through to the `"direct"` else branch and
mis-rendered as directly-connected. The label set mirrors the `reject`/
`discard` conventions `formatTableJunos` and the gRPC/REST readers already
use for the config static-route view.

Rendering: `formatTableJunos` (`routeformat.go`, the canonical Junos
`show route` view used by both the local CLI and the gRPC text path)
emits one `>  to <gw> via <if>` line per leg when `NextHops` is
non-empty; the structured `GetRoutes` gRPC RPC emits one `RouteInfo`
per leg (same idiom as the REST static-route handler). Before #3944 an
ECMP route displayed as a single bare "direct"/empty next-hop, hiding
which paths a prefix load-balances over.

## Gotchas

- #848 / #1698: each interface domain (`tunnelManager`, `xfrmManager`,
  `bondManager`) now has its own lock instead of one shared `ifaceMu`.
  The split is safe because no operation crossed those domains under one
  lock; keepalives belong to the tunnel domain. Long-running reads
  (`GetTunnelStatus`) snapshot under the tunnel lock and iterate the
  copy lock-free.
- `vrfManager` holds its own lock for the entire netlink reconciliation;
  `ReconcileVRFs` isn't re-entrant.
- `Manager.Close()` is not safe to call concurrently with the public
  apply/read methods (single-threaded-shutdown contract; daemon shutdown
  fences ephemeral mutations via `BeginEphemeralShutdown()` in Tier 0 and
  calls `d.routing.Close()` in Tier 3 after `run-wg`, `pin-retry-stop`, and
  `dataplane-stop` complete, #19596). Startup also sweeps orphaned
  `RTProtoEphemeral` (0x59) residuals via `ClearStaleEphemeralRoutes()`.
  It IS safe to call `Close()` on a PARTIAL Manager
  (#5718 A7-b02-C01): the `*ForTest` constructors in `test_seams.go`
  wire only the domains their callers exercise, so `Close` nil-guards
  the tunnel domain exactly as it does `nlHandle` — an unguarded
  `m.tunnel.stopAll()` takes `t.mu` on a nil `*tunnelManager` and
  panics the caller that followed the documented `defer m.Close()`.
  Any new domain teardown added to `Close` needs the same guard.
  The guard must not degrade `Close` into a no-op on a wired Manager, so
  `close_partial_manager_5718_test.go` also drives a Manager with a live
  keepalive goroutine installed and observes both obligations discharged
  on real state (#5718 fold): the runner's `done` channel closes (proof
  the goroutine returned, not merely that `cancel` was called) and the
  handle release runs exactly once, AFTER the drain.
- **The handle release is indirected through `Manager.closeHandleFn`
  (#5718 fold r3).** `New()` binds it to the handle it just created — so
  a later reassignment of `m.nlHandle` cannot redirect `Close` away from
  the handle this Manager owns — and the partial `*ForTest`
  constructors leave it nil alongside `nlHandle`. The indirection exists
  so the #848 ORDERING contract is testable **without** a live netlink
  handle: a test that needs one SKIPS where netlink is unavailable, and
  a skipped test reports PASS, so it accepts every implementation there
  and a mutation cell scored against it is UNKNOWN, not GREEN. A guard
  that only fires on a box with netlink is not a guard for the merge
  gate. `TestCloseDrainsBeforeReleasingHandle_5718` is therefore the
  binding guard (injected release recorder, no netlink);
  `TestCloseReleasesLiveHandleAndKeepalives_5718` is supplementary and
  environment-gated, adding only that a real handle's sockets actually
  go away — `GetSocketReceiveBufferSize()` drops from one entry per live
  socket to none. A post-close `LinkList` is NOT an observable:
  `vishvananda/netlink` silently falls back to a package-level socket
  once `Handle.sockets` is nil.
- **Ordering is observed from inside the keepalive goroutine.** Final
  state is identical whether the drain or the release runs first, so the
  runner records whether the release had already fired at the moment it
  was cancelled. `stopAll` blocks on `<-runner.done`, which makes that
  read deterministic and race-free in both orders: drain-then-release
  gives `cancel -> read -> close(done) -> release`, release-then-drain
  gives `release -> cancel -> read`.
- Keepalive runner goroutines drain on the `done` channel before the
  netlink handle is closed. Closing the handle while a goroutine still
  holds it would be a use-after-close.
- Static routes go through `pkg/frr`, not this package. The "next-table"
  and "rib-group" leaking modes go through `ip rule` (here), not FRR.
- RPM probes that need VRF binding use `SO_BINDTODEVICE` on the VRF
  device, not on the destination interface.


## Kernel-learned route import (#7409)

**Refresh trigger (#7437).** The import is re-run whenever the routes-only
snapshot is republished. Until #7437 that happened on an operator commit or an
ip-monitoring actuation only, so a route the kernel learned in between stayed
absent from the helper FIB until the next push — a window bounded by "time to
the next commit", which on a quiet box with a flapping BGP peer is unbounded in
practice.

`pkg/daemon/daemon_route_listener.go` now subscribes to kernel route events and
drives that republish. It **marks only**: the actuation is coalesced through
`pkg/coalesce` (debounce 1 s, throttle 3 s, the `pkg/ipmon` precedent) because
every publish is a full snapshot replace over a control socket whose deadline
scales with payload size, and a per-event push under route churn would starve
session installs rather than merely add latency.

The listener's imported-table predicate calls `LearnedRouteTableIDs` — this
package's own function — rather than keeping a second copy of which tables are
imported, so the listener and the importer cannot disagree about which events
matter.

**The window is narrower, not closed.** A route learned at *t* reaches the
helper FIB some seconds later, and on a fresh boot the first push still bounds
it. The `NoRoute` disposition therefore **remains** slow-path eligible; #6664's
proposal to drop it is not made safe by #7437 alone.

`fibimport.go` reads the kernel FIB and hands the *learned* routes to the
userspace dataplane's snapshot builder
(`pkg/dataplane/userspace` `buildRouteSnapshots`).

### Why it exists

The helper FIB was built from config-derived sources only: config statics,
connected prefixes, the ip-rule leak mirror and the ip-monitoring overlay.
Nothing read the kernel. But FRR installs BGP/OSPF/IS-IS/RIP routes, and
DHCP leases on **non-management** interfaces contribute an AD-200 default plus
RFC 3442 classless routes, all into the kernel's main table. A transit packet
toward such a destination therefore either:

- resolved `NoRoute`, which is slow-path eligible, and was **reinjected to the
  kernel** — which forwarded it with no zone policy, no session, no NAT and no
  screen, and with no nftables `hook forward` chain behind it; or
- matched a *less-specific* config route (typically a static default) and was
  forwarded to **that** next-hop instead of the learned one — adjudicated, but
  down the wrong path.

### What is imported

`ImportLearnedRoutes(tableIDs)` dumps each named table per family with
`RouteListFiltered` and adopts a route only if **all** of:

| predicate | why |
|---|---|
| `Type == RTN_UNICAST` or `RTN_BLACKHOLE` | unicast routes add an exact forwarding path; blackholes add the kernel's explicit discard prefix with no next hop, preserving longest-prefix drop behavior. The HA inactive-RG blackhole sentinel (`RTN_BLACKHOLE`, priority 4242, non-ephemeral protocol) remains excluded; `RTProtoEphemeral` (0x59) blackholes at priority 4242 are admitted (#19593) |
| protocol in `learnedRouteProtocols` | keyed on the same RTPROT constants `rtProtoName` maps, including FRR's `RTPROT_ZSTATIC` (196) and the ephemeral RIB's `RTProtoEphemeral` (0x59, #19593). `RTPROT_REDIRECT` is deliberately excluded |
| unicast route has a next-hop gateway | a gateway-less unicast route is directly connected and already reaches the FIB from the interface snapshot; requiring one also keeps clear of the Rust side's bare-gateway ifindex inference. Blackhole routes are gateway-less by design |
| every unicast ECMP leg has a gateway | an ECMP set is imported **whole or not at all** — a half-imported set is the same defect class as an ECMP half-override |

A `nil` `Dst` is normalised to `0.0.0.0/0` / `::/0` — that is how a default
route can arrive, and it is the route the import most exists to capture.

Imported routes preserve the kernel's `RTAX_MTU` constraint into the
userspace FIB (#11411). Zero means absent/unknown; the selected route MTU
constrains plain forwarding, TCP segmentation, PMTU signaling, and tunnel
inner/outer budgets alongside their relevant interface MTUs.

The table set is **bounded** by `LearnedRouteTableIDs`: main plus each
configured routing instance. The management VRF (999) is hard-excluded — it is
not reachable from a packet reinjected on `xpf-usp0`, and importing it would
hand the transit fast path a route to the management gateway.

A netlink failure **fails the import closed** with no partial result, mirroring
the ip-rule enumeration's contract. This is the opposite of the display path's
partial-result behaviour in `routes.go`, deliberately: a missing `show route`
row misleads a human, a missing FIB entry misdirects a packet.

### Consumer-side rule

The snapshot builder uses **preference-aware same-prefix arbitration**. For
each canonical `(table, family, prefix)`, it finds the best configured route.
For learned BGP, OSPF, IS-IS, and RIP routes, it compares that preference with
their Junos-scale preferences: BGP 170, OSPF 10 (conservative internal), IS-IS
15 (the more-preferred level because RTPROT metadata does not distinguish
L1/L2), and RIP 100. This is intentionally distinct from zebra's FRR distances:
IS-IS is fixed at 115, so #17735 rejects same-table active RIP+IS-IS and static
preferences 15..114 with IS-IS at strict commit, and withholds the conflicting
route on tolerant render. RTPROT_BGP does not distinguish eBGP from iBGP.
A configured route at or below the Junos-scale distance remains sole. If the
configured route is worse, both rows remain: a fallback at preference 200 or
better is ordered behind the learned route by stamping the learned row with
its Junos-scale preference; a fallback above 200 already follows the learned
route at preference 200. Static and other learned routes keep the existing
rule: config at 200 or better remains sole, while a worse configured fallback
stays beside the import at preference 200. Owned ephemeral routes
(`protocol == "ephemeral"`, `RTProtoEphemeral = 0x59`, #19593) decode their
explicit Junos-style preference `[1, 255]` from `RTA_PRIORITY`
(`preference*1000 + metric`) via `EphemeralPreferenceFromPriority` and use that
decoded preference both for same-prefix arbitration against configured routes
and on the emitted snapshot row. The Rust FIB selects the first live
tier by preference, and a later live configured backup remains usable if an
earlier tier is unresolved (#11316). If no tier is live, the preferred tier's
existing drivable-member fallback preserves neighbor resolution.

### Known limitation

This **narrows** the divergence window; it does not close it. The snapshot is
republished on operator commit and on ip-monitoring actuation only — there is
no `RouteSubscribe` anywhere in this repo — so a route the kernel learns
between two pushes is still missing from the helper FIB until the next one.
For that reason `NoRoute` must **stay** slow-path eligible: dropping it instead
would black-hole every learned destination for the width of that window.
`xpf_userspace_binding_slow_path_no_route_packets_total` is the signal.

**What actually happened to that requirement (#7480, #9054, then #9522).**
The paragraph above states the requirement and the tree did not meet it.
#7480 made a `NoRoute` frame get adjudicated against the #3110 unzoned egress
sentinel before the slow-path chokepoint; no zone-pair or `junos-global`
permit can match that sentinel, so the DEFAULT action decides and a
Junos-default deny box DROPS the frame. For the narrow inter-publish window
described above that was a deliberate, bounded trade against the #6664
kernel-delegation bypass.

**The window was not always narrow.** Above the ~65,000-route publish budget,
#10824 sheds complete (kernel table, address family, protocol) groups rather
than declining the entire learned-route import (#11441). An oversized BGP
group therefore cannot evict unrelated OSPF, IS-IS, or DHCP groups that fit
the remaining budget, nor merge IPv4 and IPv6 groups for the same table and
protocol. If over-limit groups remain, BGP groups are shed before other
protocols; after that, the largest remaining groups are shed whole until the
snapshot fits. Routes in a shed group resolve `NoRoute` until a later build
imports them. This keeps the missing state bounded to named route groups
rather than making every learned destination disappear.

**#9522 owns the fail-closed disposition.** `buildRouteSnapshots` reports
whether any complete group was shed, and the snapshot still carries
`learned_route_import_capped`, but the helper adjudicates capped `NoRoute`
frames exactly as uncapped ones. A deny is downgraded to `PolicyDenied` and
dropped; only a policy `Permit` result keeps the ordinary slow-path
delegation. `xpf_learned_route_import_capped` reports the live diagnostic
state, `xpf_learned_route_cap_hits_total` counts capped builds,
`xpf_learned_route_cap_group_sheds_total{protocol=...}` reports aggregate
group sheds per protocol, and
`xpf_learned_route_cap_group_sheds_by_family_total{family,protocol}` reports
the same sheds with address family via `LearnedRouteCapHitsByFamilyProtocol`.
Snapshot protocol **27** refuses a v26 helper that would still restore the old
delegation.
