# rib-group interface-route leaking (#3876)

Junos `routing-instances <ri> { routing-options { interface-routes { rib-group
inet <rg>; } } }` with a `rib-groups { <rg> { import-rib [ <ri>.inet.0 inet.0 ];
} }` installs the source instance's **direct/interface (connected)** routes into
every secondary rib in the import list. xpf realizes the **import-into-main**
case (the common one) with Linux policy-routing rules.

The family remains part of the selector (#11395): `interface-routes rib-group
inet` examines only `inet.0`, while `inet6` examines only `inet6.0`. Although
both map to Linux table 254, importing one does not authorize leaking the other
family's connected prefixes.

## Global interface-routes selectors are unsupported (#11311)

`routing-options interface-routes rib-group ...` is the other direction: it
imports global/main connected routes into selected routing-instance tables
(the pattern used by some filter-based forwarding recipes). That global
main-to-instance import is **not implemented** in either the kernel rule path
or userspace FIB. Strict commits reject the selector; tolerant loads warn so a
persisted config remains bootable. Do not rely on it to make steered traffic to
a main-table connected destination local. This remains a feature gap, distinct
from the supported per-instance-to-main path below; see
`docs/feature-gaps.md` §14.

## Mechanism (Phase 1: import into main)

For each source routing instance whose `interface-routes` rib-group imports the
**main table** (`inet.0` / `inet6.0`), the daemon installs one ip rule **per
connected prefix** of that instance:

```
ip rule to <connected-prefix> lookup <sourceTable> pref <derived-priority>
```

The shared priority mapping reserves four slots per prefix:
`30000 + 4*(address-bits - prefix-length) + slot`. Static main-table
exceptions use slot 0, next-table leaks use slots 1-2 (target lookup and
unreachable miss shadow), and rib-group lookups use slot 3. All such rules
share **30000-30999**, after PBR (29000-29999) and before the main table's rule
(32766). More-specific prefixes get lower (earlier) priorities, so a static
exception or leak pair for the most-specific prefix controls a destination
before any broader leak; otherwise, the unmatched destination falls through
to main. A main-table default route therefore no longer shadows a leaked
connected prefix.

### Kernel/helper precedence parity (#11319, #11396)

Kernel PBR rules use 29000-29999. Next-table and rib-group per-prefix leaks
share the following 30000-30999 priority range and use four slots per prefix.
More-specific prefixes precede less-specific ones regardless of leak kind or
source table. At a shared leak prefix, the next-table target lookup precedes
its unreachable shadow, and both precede the rib-group lookup. A static
main-table exception uses slot 0 at its own, strictly more-specific prefix.
This makes kernel first-match routing honor longest-prefix ordering across
overlapping leaks, as the userspace FIB does.
The nested `10.0.0.0/8` and `10.1.2.0/24` regression covers both declaration
orders and both leak kinds (#11396).

PBR therefore selects its target table before either kernel leak sequence can
match, the same order the helper applies an explicit `then routing-instance`
override before looking up destination routes. Before #11319, the kernel's
next-table (100-199) and rib-group (30000-30999) bands both sorted ahead of PBR
(31000-31999), so a leak could select a different table for the same packet.

Since #16614, each admitted config next-table leak installs a target lookup and
a selector-identical `unreachable` shadow per default-instance ingress
interface. Independently, the manager installs a destination- and iif-scoped
slot-0 main lookup for each configured non-next-table static route strictly
more specific than a matching admitted config next-table prefix, provided
FRR can render the route. `StaticRouteExcludedReason` excludes cases such as `no-install`, unusable
destinations, family-mismatched gateways, and routes with no forwarding
disposition; the shared FRR operand predicates additionally require at least
one renderable ECMP member. Valid discard/reject and
qualified-next-hop statics remain eligible.
Each exception is installed only after the leak's unreachable-shadow/target-
lookup pairs and uses `suppress_prefixlen = route_prefix_length - 1`, so an
absent configured route does not expose a broader ordinary main route.
Linux does not suppress terminal blackhole/unreachable results: if FRR or an
operator removes the main static route outside xpf's apply path, the exception
follows the current main-table terminal answer and fails closed instead of
rescuing that destination through the target. A target-table miss still ends
`ENETUNREACH` rather than falling through to main's default (usually the WAN).
In the AF_XDP FIB, a more-specific source-table route participates only when a
configured next-table route covers the destination; a rib-group-only leak keeps
lookup-first behavior in both models.

Since #17971, exceptions also enumerate the live main table: the manager
reuses the `ImportLearnedRoutes` dump over table 254, so learned
BGP/OSPF/RIP/ISIS/DHCP/zebra routes, operator installs, and
blackhole/unreachable negatives strictly more specific than an admitted
leak prefix mint the same slot-0 exceptions as configured statics. Apply
reconciles the whole exception band on every commit, and the daemon route
listener re-runs only that band on its coalesced actuation, so learned
churn between commits converges without reinstalling leak rules. A failed
live dump leaves the installed band untouched. Connected (gateway-less)
main routes remain excluded: the importer rejects them and their parity
needs the RG-ownership-aware connected set from the snapshot layer
(#15742), so that class remains a documented kernel-model limitation.

The old next-table and PBR bands are retained only for upgrade cleanup:
`nextTableManager.clear()` removes stale rules at 32000-32099 and 100-199, and
`pbrManager.clear()` removes stale selector-bearing rules at 31000-31999.
The userspace snapshot builder also refuses to widen old-band PBR rules while
an in-place upgrade is converging.

- Source: `pkg/routing/rules.go` — `ribGroupManager.Apply` +
  `ribGroupLeaksIntoMain`; shared base `ribGroupLeakRulePriority = 30000`,
  priority range size `config.RouteLeakRulePriorityWindow = 1000`, and
  independent admission cap `config.MaxRibGroupLeakRules = 1000`. See also
  [`pkg/routing/README.md`](../pkg/routing/README.md#ip-rule-priorities).
- Connected-prefix derivation: `config.RibGroupConnectedPrefixes`
  (`pkg/config/compiler_routing.go`), which walks each instance's member
  interface units and masks their static addresses to network prefixes via
  the shared `config.ConnectedNetworkPrefix`. The **same** helper backs the
  userspace FIB's connected-route builder
  (`pkg/dataplane/userspace/routes.go`), so the leaked ip-rule set matches the
  connected routes actually installed in the source table.
- Plumbing: `pkg/daemon/daemon_apply.go` step 3c passes the derived prefix map
  into `Manager.ApplyRibGroupRules`.

### Both FIBs, by construction

The per-prefix rules carry a `Dst`, so the userspace snapshot builder's
existing `rule.Dst != nil` + table→instance loop auto-captures each as a
`NextTable` leak into the main table (`pkg/dataplane/userspace/routes.go`) —
putting the leak into the **userspace FIB** as well as the kernel FIB.

### VRF misses and authorized peer returns (#9819/#11062/#16616/#17705)

The kernel's `l3mdev` rule at priority 1000 is a lookup: when a VRF's own
table misses, processing continues down the RPDB. Without the #9819
`l3mdev unreachable` terminator, that miss can reach arbitrary routes in `main`.
The terminator at priority 2000 makes unmatched VRF misses fail closed.

For a lookup source instance whose own rib-group leak installed, #11062 adds
destination-scoped return rules to peer prefixes — only when the peer
(destination owner)'s own interface-routes rib-group for that family names
the lookup source's rib in `import-rib`. Import-rib describes where the
peer's routes are installed: for example, if A uses `import-rib [ a.inet.0
b.inet.0 inet.0 ]`, A's routes are designated for B, so B-context lookups
may return to A's leaked prefixes; this does not authorize A-context lookups
to B. The peer must also leak into main for that family. Since #14975 the
priority is derived from the peer prefix length (longest prefix first)
instead of the former flat 1500, staying inside (1000, 2000) so the rules
still run after `l3mdev` and before the miss terminator:

```
ip rule add pref <1001+(bits-len)*28|7> to <peer-prefix> iif vrf-<instance> lookup <peer-table>
ip rule add pref <1001+(bits-len)*28|7> to <peer-prefix> oif vrf-<instance> lookup <peer-table>
```

(IPv4 scale 28, IPv6 scale 7; `config.RibGroupReturnRulePriority`.) With
flat 1500, overlapping peer prefixes (e.g. a broad `10.0.0.0/8` leaked by
one instance and a narrow `10.40.1.0/24` by another) tied and the kernel
picked by insertion order, potentially steering return traffic into the
broad peer's capped VRF instead of the longest-prefix owner. The legacy
flat-1500 rules are still recognized by `ribGroupManager.clear()` and the
userspace FIB mirror (subject to the same authorization check) so an
in-place upgrade sweeps/mirrors them; a pre-existing identical rule
(EEXIST) counts as installed rather than failing the apply.

Tenants that each leak only their own interface routes into `inet.0`
(`import-rib [ <self>.inet.0 inet.0 ]`) do NOT thereby become reachable
from each other: neither peer's rib-group names the other's rib, so no
return rule is installed in either direction and a VRF-context lookup for
the other tenant's prefix hits the terminator (`Network is unreachable`).
This is the shared-services contract at the top of this document: B's
routes go into `b.inet.0` and `inet.0` only, never into `a.inet.0`.
Main->tenant still resolves via the per-prefix leak rules in the 30000 band.
For an asymmetric import, if A's import-rib names `b.inet.0`, B-context
traffic can reach A's leaked connected prefixes; the reverse is not
authorized unless B's import-rib also names `a.inet.0`. The VRF->VRF
forward leak itself remains Phase-2 deferred (warned at commit, not
installed as a 30000-band rule); naming a peer rib authorizes only this
destination-scoped return to the peer's leaked connected prefixes.

The peer-prefix set comes from the existing interface-routes rib-group
configuration and the same static connected-prefix derivation used by the
forward leak. The destination scope is essential: traffic to an
authorized peer prefix goes directly to that peer's table. It does not
fall through to `main`'s default route, and a VRF miss to a main-only or
unauthorized destination does not match and reaches the terminator. No
`from` selector is used: scoping only by source would still authorize
every main-only destination for any host in that source prefix.

The scoped lookup runs after `l3mdev` (1000), so a peer prefix must not already
resolve in the source VRF's own table. The kernel path and AF_XDP FIB agree:
the FIB mirrors the Dst-scoped return pair as one reverse `NextTable` route
from the source instance table to the peer instance table, preserving the
exact peer destination prefix — and only when the same import-rib
authorization holds in the compiled config, so a stale kernel rule from
an older binary cannot republish an unauthorized `A.inet.0 -> B.inet.0`
row. The iif/oif pair deduplicates to one route.

Since #16799 the FIB gives that mirrored row the kernel's after-LPM
semantics: a return row (kernel priority in (1000, 2000), including the
legacy flat 1500) is deferred in the helper and evaluated only when
the source table's own lookup misses — its default, a more-specific
route, a connected prefix, or a discard/reject in the source table all
win, exactly as the `l3mdev` lookup at 1000 precedes the return rules.
Before #16799 the helper ran every leak before the source table's LPM,
so A's own default (and even a more-specific /25) lost to a return row
into B. The 30000-band leaks into `inet.0` are unaffected: they follow
main's table rule in the kernel too and keep stage-1 precedence.

### Next-table / PBR targets (#11320)

The VRF miss terminator also makes return traffic from next-table and PBR
targets fail closed unless the target has a route to the peer. xpf deliberately
does not install a target-wide `lookup main` exception: it could expose every
main-only destination, and a source-prefix selector is not a sufficient
destination authorization. Commit emits a warning for each next-table or PBR
target to make this limitation visible.

Configure the peer route with a supported per-instance static next-hop:

```
routing-instances {
    blue {
        routing-options {
            static {
                route 198.51.100.0/24 {
                    next-hop 10.20.0.2;
                }
            }
        }
    }
}
```

This installs a route in `blue`'s own table, so it resolves before the miss
terminator. The peer prefix and next-hop must match the deployment's reachable
peer and connected topology.

Per-instance `next-table` static routes (`routing-instances <src>
routing-options static route <prefix> next-table <target>`) are also supported
on both planes (#19587, #20056): on the kernel plane `nextTableManager.Apply`
installs source-VRF-scoped (`iif vrf-<src>` and `oif vrf-<src>`) target-lookup
and fail-closed `unreachable` shadow ip rules in `(1000, 2000)` at LPM-ordered
slots `+1` (lookup) and `+3` (shadow) relative to `RibGroupReturnRulePriority`
(`+0`), so they run after `l3mdev` (1000), before the VRF miss terminator
(2000), and never collide with current (`+0`) or legacy (`1500`) rib-group
return rules. Targets naming `inet.0` / `inet6.0` look up Linux table 254
(`main`); named routing instances look up that instance's Linux routing table.

### Lookup contract

| Lookup | Result |
|---|---|
| VRF miss to a main-only destination | `Network is unreachable` |
| VRF miss to a prefix leaked by another instance, no importing peer-rib | `Network is unreachable` (#16616) |
| VRF miss to a prefix leaked by another instance, its owner imports the lookup-source rib | Peer instance table |
| Main lookup to a leaked prefix | The leaking source instance table |
| VRF lookup to its connected/static route | Resolves in that VRF |
| Next-table/PBR target return with no peer route | `Network is unreachable`; commit warns |
| Next-table/PBR target return with a matching per-instance static route | Resolves via the configured next-hop |

The real-kernel regression is `TestVRFMissTerminatorOnRealKernel9819` in
`pkg/routing/vrf_miss_terminator_9819_test.go`. It checks that the
other-instance peer-prefix lookup is terminated in IPv4/IPv6 (both tenants
leak only into main), and the negative main-only destination lookup in the
same network namespace, alongside ordinary connected/static/default and
main-to-leak controls. Directional authorization is pinned by
`TestRibGroupReturnRulesAsymmetric17705` and
`TestRibGroupReturnRulesAuthorizedPeer16616`; FIB mirroring, including
stale-rule refusal, is covered in
`pkg/dataplane/userspace/routes_ribgroup_leak_3876_test.go`.

## Why the pre-#3876 behavior was a no-op

The old applier installed a single blanket rule per leaking source table:

```
ip rule from all lookup <sourceTable> pref 33000
```

This was broken two ways:

1. **Shadowed by any default route** — priority 33000 sits *after* main
   (32766), so a main-table default route matched first and the rule was never
   consulted. In any deployment carrying a default route (i.e. essentially all
   of them) the advertised feature was a silent no-op.
2. **Over-broad** — `from all lookup <sourceTable>` leaked the *entire* source
   table as a catch-all fall-through, far broader than Junos, which leaks only
   the interface/connected routes.

The blanket rule was also `Dst`-less, so the userspace snapshot builder skipped
it — the leak was absent from **both** FIBs.

### Upgrade cleanup

`ribGroupManager.clear()` scans only destination-scoped rules without an
ingress-interface selector in the shared `[30000, 31000)` priority range, so
it preserves next-table rules in that same range. It also removes the legacy
`[33000, 33100)` blanket band and the original `[200, 300)` band. An in-place
binary upgrade therefore **removes the stale pref-33000 blanket rule** so the
box is never left with the broken blanket rule alongside the new per-prefix
rules.

### Final rib-group removal (zero-transition, #5642)

The daemon's config-apply reconciler (`applyRoutingRules`,
`pkg/daemon/daemon_apply.go`) calls `ApplyRibGroupRules`
**unconditionally** — there is no `len(RibGroups) > 0` gate. `ribGroupManager.Apply`
runs `clear()` **before** its own empty-desired early return, so the transition
that removes the **final** rib-group (`RoutingOptions.RibGroups` → empty) still
deletes the previously-installed per-prefix leak ip-rules. A config that never
carried a rib-group finds nothing in the scanned bands, so `clear()` issues no
`RuleDel` (no churn).

Before #5642 the `len(RibGroups) > 0` gate skipped the whole block on that
zero-transition, so the stale Linux `ip rule to <prefix> lookup <table>`
survived indefinitely. Because the userspace snapshot builder derives its
`NextTable` leak from the **live** ip-rule table (`buildRouteSnapshots` →
`netlink.RuleList`), the stale rule also kept republishing into the **userspace
FIB** — a deleted-VRF leak on both forwarding planes that kernel-forwarded /
local / route-based-IPsec plaintext could follow, despite a successful commit.

**Snapshot ordering (why the gate fix alone is not enough).** The full dataplane
apply (the dataplane `ApplyConfig`) runs **before** `applyRoutingRules`, so it builds and
publishes the userspace route snapshot from the *pre-reconcile* ip-rule table —
it captures the stale leak. After `applyRoutingRules` deletes the rule, the
daemon runs a routes-only republish (`reconcileRouteLeakSnapshot`,
`pkg/daemon/daemon_apply.go`) that rebuilds `buildRouteSnapshots` against the
now-reconciled kernel rules and publishes the leak-free FIB (bumping the FIB
generation so established flows re-resolve). It reuses the ip-monitoring
routes-only publish surface (no `Compile`, no helper restart) and duplicate-skips
an unchanged route set, so a steady-state commit and a never-had-a-rib-group
config publish nothing.

**Hybrid-ACK guard (#5680, composes with #5679).** The routes-only publish
surface (`Manager.PublishRouteOverlaySnapshot`, `manager_overlay.go`) rebuilds
**only** the snapshot's `Routes` section and inherits every compiled policy
section (zones/policies/NAT/screens/address-books) verbatim from
`m.lastSnapshot` — the sections the last full `Compile`-based apply built from
`m.lastSnapshot.Config`. If the passed `cfg` carries a **policy** delta that was
never compiled into that snapshot, stamping `next.Config = cfg` (and the
`markAppliedSnapshotLocked` that follows) would advance the applied identity to
an **old-policy/new-route hybrid** — the operator would be told the new config
is live while the dataplane still enforces the old policy. This is the #5679
residual: an ordinary dataplane `ApplyConfig` failure captures `applyErr` and
continues (fail-closed but complete) **without** advancing `m.lastSnapshot`,
while `store.Commit` has already promoted the new `cfg`; the tail route-leak
republish (and the ip-monitoring actuator) then pass that new `cfg`. The publish
therefore **refuses** (`routeOnlyPublishHybrid`) whenever `cfg` is not the
config `m.lastSnapshot` was compiled from — pointer-identical in every
legitimate route-only publish (`store.ActiveConfig()` == the object handed to
`ApplyConfig`), with a JSON serialize-and-compare content-equality fallback
(`configsContentEqual` — the same encoding shipped to userspace-dp on every
`apply_snapshot`) so a distinct-but-equal config is never falsely refused. The
fallback compares serialized bytes rather than using `reflect.DeepEqual`, which
keeps `pkg/dataplane/userspace` free of `reflect`/`unsafe` per the
retirement-boundary canary (`TestUserspaceManagerDoesNotImportReflectOrUnsafe`,
#5985). On refusal the old, fully-consistent snapshot
stays live, the desired-overlay cache stays at its baseline (the #3760
mutate-after-success contract), and the caller reconverges once a full apply
republishes the policy (`reconcileRouteLeakSnapshot` warns; the ip-monitoring
actuator stays dirty and retries).

## Fail-loud diagnostics (commit-time warnings)

`config.ValidateConfig` (`validateRibGroupLeakWarnings`) warns — rather than
silently no-op — for the cases Phase 1 cannot fully realize:

- **No enumerable static connected prefix**: a source instance whose rib-group
  imports main but whose member interfaces carry no static address (DHCP-only /
  unaddressed). No ip rule is installed because there is no static prefix to
  enumerate at commit.
- **VRF→VRF import target**: a rib-group importing another instance's rib (not
  main). Phase 1 leaks only into the main table; a non-main import target is not
  yet installed.

### Strict rejection — rib-group admission-cap over-subscription (#5854, #19587, #20278)

The applier assigns next-table and interface-route rib-group leaks
prefix-derived priorities in the shared `[30000, 31000)` range. `#19587` lifted
the legacy 100-entry next-table admission cap in lockstep across strict commit
validation, userspace FIB publication, and the kernel applier (with unchanged
applies short-circuiting via differential reconciliation in `#20278`).
`config.MaxRibGroupLeakRules` (1000 connected-prefix rules per family) remains
the hard-enforced rib-group admission cap. A rib-group config that exceeds the
cap used to commit green with only a **warning**
(`validateRoutingRuleWindowWarnings`); the reconciler then silently stopped at
the limit and returned success, so the committed generation **claimed routes
the kernel never programmed** — a blackhole / asymmetric-routing / silent
inter-VRF leak loss with no operator-visible signal.

The over-subscription is now **hard-rejected at commit**
(`validateRoutingRuleWindowsStrict`,
`compiler_validate_strict_routing_rulewindows.go`, wired into `runUniformGates`):
strict on commit / commit-check so the operator sees the over-limit condition
before it truncates, downgraded to a single warning on the tolerant load /
peer-sync paths (`opts.lenientRoutingRuleWindows`, #1960 no-brick) so an
already-committed or peer-synced over-limit generation still boots (the
applier's admission caps keep the excess inert).

The strict rib-group count now follows the same eligibility as `Apply`
(#11397): only families whose per-instance import-rib resolves to the main
table consume slots, and each source table consumes slots once. VRF-to-VRF and
self-only imports use no Phase-1 leak slots (the existing Phase-2 warning
remains), and a v4 group does not charge its instance's v6 prefixes or vice
versa. Duplicate prefix entries still count separately when `Apply` would
install separate rules.

**Apply-side degraded error + FIB cap reconcile (#6467).** On the tolerant
load / peer-sync path the commit gate is only a warning, so an over-limit
generation still reaches the applier. There the next-table admission cap used
to `slog.Warn` and `break` with **no aggregated error**, so `Apply` returned nil
and reported success while truncating the leak set — and, worse, the userspace
FIB (`buildRouteSnapshots`) mirrored **all** config next-table leaks
**uncapped**, so leak #101+ existed in the userspace FIB but not the kernel. A
slow-path packet (XDP_PASS / IPsec-reinjected / non-native-XDP fabric) matching
leak #101+ then resolved into the target VRF on the AF_XDP fast path but the
main table in the kernel — a kernel/dataplane verdict split for the same flow.
The next-table cap now **aggregates a degraded error** naming how many leaks
were dropped (mirroring the rib-group and PBR caps in the same file), and the
FIB config-static path caps GLOBAL next-table leaks at the **same admission
limit**, counting v4 then v6 in the same order as `ApplyNextTableRules`, so
both planes admit the identical tail.

The FIB mirror also applies the applier's **eligibility** exactly. The applier
installs an ip rule — and advances its admission-cap counter — ONLY for a
next-table route whose target names a **defined** routing instance
(`tableIDs[sr.NextTable]` hit; the compiler stores the bare instance name via
`parseNextTableInstance`) AND whose destination parses as a CIDR. Other routes
are skipped without consuming admission capacity. `buildRouteSnapshots` gates
on the SAME predicate (a `definedInstances` name set + `net.ParseCIDR`).
Without it, a dangling (unknown-instance) or unparseable next-table route
consumed a FIB admission slot and published a **ghost** leak the kernel never
installs — squeezing a valid leak out of the cap (the FIB missing a leak the
kernel HAS while carrying one it LACKS). The applier's degraded-error drop
count likewise counts only **eligible** tail routes so the "N not leaked"
figure is accurate rather than inflated by routes that would never install.
Measured on 50 dangling + 100 valid routes: both planes now hold 100 valid
leaks and 0 ghosts.

The shared priority base and range size are defined in `pkg/config`
(`NextTableRulePriorityBase`, `RouteLeakRulePriorityWindow`) so the kernel
managers, strict config validation, and userspace FIB use the same formula.
`NextTableRuleWindow` (100) is retained only as the legacy cleanup span for
pre-#11319 and #11319 priority bands after `#19587` lifted the next-table
admission cap (#20278); the rib-group admission cap remains 1000 per family.
The rib-group admission cap `config.MaxRibGroupLeakRules` and the exact-suffix
rib-name matcher `config.RibInstanceFromName` are defined once in `pkg/config`
(`rib_instance.go`); `pkg/routing` imports them, so the commit-time gate and the
runtime applier cannot disagree (#16203). Neither constant determines prefix
priorities.

### Ingress scope on the next-table leak rules (#9420)

Every next-table `ip rule` carries an **`FRA_IIFNAME` ingress selector**.

Before #9420 the rule was `Dst` + `Table` + `Priority` + `Family` and nothing
else, installed at priority 100-199 — **ahead of the kernel's l3mdev rule at
1000**. #11319 moved the current band to 32000-32099, after the l3mdev lookup
and VRF miss terminator. The ingress selector remains required: a packet
ingressing **any** routing instance whose destination fell in the leaked prefix
was formerly routed out of the **target** instance's table, on the target
instance's device, overriding the ingress instance's own routing.
Measured on a live kernel, with a control, and in the sharper case where the
ingress VRF **has its own route for the same prefix** and still loses — the
measurement is a test, `TestNextTableIngressScopeOnRealKernel_9420` in
`pkg/routing/rules_9420_test.go`, which reproduces the defect (B1/B2) and the
control (B3) in the same run as the fix. The same forcing netns leg also runs
`TestPBRPrecedesLeakBandsOnRealKernel11319` in IPv4 and IPv6, pinning that an
explicit PBR selector wins over both leak bands in kernel first-match order.
`test/routing/selftest-routing-kernel_9812.sh` is in `make selftest` and
`make test-routing-kernel-lib`; without that leg the cells skip where no netns
is available.

This is the same defect **#5117** fixed for the PBR/FBF band, in the same file;
`nextTableManager.Apply` was not covered by that sweep. **#4073** closed the
broad "VRF traffic is mis-routed" claim as a false positive, correctly, on the
grounds that the rule is destination-scoped — an argument that holds for every
packet *outside* the leaked prefix and says nothing about one inside it.

The scoping set is `routing.DefaultInstanceIngressIfaces(cfg)`: every configured
interface unit **not** claimed by a routing instance and **not** in the
management class (`fxp*`, `em*`, `fab*`), which the daemon binds to the implicit
management VRF. That is exactly the default instance's ingress, and the default
instance is always the authoring instance — per-instance `next-table` is
hard-rejected at commit (#5830, below),
and the applier is fed only `cfg.RoutingOptions.StaticRoutes` +
`Inet6StaticRoutes`.

Three consequences an operator can observe:

1. **One leak costs one ip rule per default-instance ingress interface.** The
   100-entry admission cap is drawn down **leak-atomically** — a leak whose full
   expansion does not fit is dropped whole rather than installed on a subset of
   its interfaces, because a partially-scoped leak works on some ingress
   interfaces and silently not on others. The overflow error names the
   multiplier so the reduced effective leak capacity is visible.
2. **Fail-closed.** With no resolvable default-instance ingress interface,
   nothing is installed and the apply reports degraded, matching
   `BuildPBRRules`. The fail-safe direction is an under-steer (the leak is not
   followed), never a cross-VRF over-steer.
3. **Host-originated traffic no longer follows a next-table leak.** Loopback is
   deliberately excluded from the scoping set. An `iif lo` rule matches locally
   generated traffic — *including traffic from a socket bound to another VRF*,
   which was measured directly — so keeping host-originated default-instance
   traffic on the leak would reintroduce the cross-VRF hijack for every
   VRF-bound daemon (FRR peering, DHCP relay, syslog, RPM probes, IPsec). This
   is a deliberate narrowing, recorded here rather than left to be rediscovered.

The **AF_XDP fast path scopes transit lookups by native routing-instance
membership as well as explicit PBR (#10312).** A member interface's validated
ingress `routing_domain` selects its per-family destination-FIB table when no
PBR routing-instance term matches. Explicit PBR remains higher precedence,
including a terminal discard/reject. Only the default routing domain uses
global `inet.0`/`inet6.0`; a nonzero domain without a current per-family table
is terminal rather than falling through to main. The userspace FIB follows a
`next_table` route in the selected table
(`userspace-dp/src/afxdp/forwarding/README.md`, native RI/PBR scoping contract).

The exposure #9420 closed was on the Linux path: host-originated traffic,
slow-path `XDP_PASS` packets, local delivery, and interfaces where
`redirect_capable` falls back to kernel forwarding. Native userspace scoping
does not replace the kernel rule's default-instance ingress restriction.

### Strict rejection — undefined `next-table` target (#5693)

A static route whose `next-table <target>` names a routing-instance that is
**not defined** in the config is now **hard-rejected at commit**
(`validateNextTableTargetReferencesStrict`, `compiler_validate_strict_routing.go`).
Previously the target was unvalidated: the applier
(`pkg/routing.nextTableManager.Apply`) resolves it through a name→table-id map
built only from defined instances, so an undefined target missed the lookup,
logged `next-table references unknown routing instance`, and **silently skipped
the rule** — the intended inter-VRF leak never happened and matching traffic
followed the ingress table's own routes (often the WAN default). The gate
resolves the target with the same `parseNextTableInstance` the applier uses
(strip the trailing `.inet[6].N` suffix → instance name) so the commit gate and
the runtime applier stay in lockstep on what resolves (the #2226 rib-group
doctrine). The error quotes the operator's **raw** `next-table` token
(`StaticRoute.NextTableRaw`, preserved before the suffix strip) so a
`Comcst.inet.0` typo is named verbatim. Only the global `inet.0` + `inet6.0`
static routes are validated — those are exactly the routes `daemon_apply` feeds
to `ApplyNextTableRules`. Strict on commit / commit-check; downgraded to a
warning on the tolerant load / peer-sync paths (`opts.lenientNextTableRefs`,
#1960 no-brick) since the applier keeps a dangling next-table inert.

### Strict rejection — wrong-family or nonzero-index `next-table` suffix (#15201)

A suffixed `next-table` target must name the unicast table of the route's
own family at index 0: `blue.inet.0` for an IPv4 route, `blue.inet6.0` for
an IPv6 route. `parseNextTableInstance` discarded the suffix entirely, so
`blue.inet6.0` on an IPv4 route, `blue.inet.2` (Junos inet.2 is the RPF
table, not a forwarding target), an IPv6 route to `blue.inet.0`, and
malformed suffixes such as `blue.inetgarbage` all committed and leaked
into blue's unicast table. `validateNextTableTargetReferencesStrict` now
rejects any suffixed target that is not exactly the matching `.inet.0` /
`.inet6.0` (via `parseNextTableSuffix`, which keeps the #5632 LastIndex
instance extraction); the same check in `StaticRouteExcludedReason` keeps
a tolerantly-loaded bad-suffix route unpublished in the userspace FIB.
A bare instance name (no suffix) carries no family/index claim and is
unchanged. Strict on commit; downgraded to a warning on tolerant load /
peer-sync (#1960), like the definedness gate above.

### Strict rejection — per-instance `next-table` is unsupported (#5830)

`next-table` is only implemented for the **global** `routing-options` static
routes. A `next-table` authored **under a routing-instance** was accepted at
commit but the three forwarding surfaces diverged:

- the strict definedness gate above only inspected the global `inet.0` /
  `inet6.0` routes, so an undefined per-instance target bypassed the #5693
  protection entirely;
- `daemon_apply` feeds only `cfg.RoutingOptions.Static/Inet6StaticRoutes` to
  `ApplyNextTableRules` (`pkg/routing.nextTableManager.Apply`), and the FRR
  renderer emits nothing for a `NextTable` route
  (`pkg/frr/config_render.go`), so the **kernel/FRR** plane omitted the
  per-instance route entirely;
- the **userspace** FIB builder published it as a live `NextTable` route in the
  instance's `<inst>.inet[6].0` table (`pkg/dataplane/userspace/routes.go`).

The same committed config therefore **leaked traffic in the userspace
dataplane** while the kernel/FRR view had no equivalent route — a
control-plane/data-plane split-brain, not merely a missing diagnostic.

Because per-instance `next-table` is **not programmed on any kernel/FRR
surface**, the fix makes the three surfaces agree that it is *not a live
forwarding route*:

- `validateNextTableTargetReferencesStrict` now **hard-rejects at commit** ANY
  `next-table` under a routing-instance — defined *or* undefined target (an
  undefined target's error additionally names it). Strict on commit /
  commit-check; downgraded to a warning on the tolerant load / peer-sync paths
  (`opts.lenientNextTableRefs`, #1960 no-brick) so an already-persisted or
  peer-synced legacy config still boots.
- `buildRouteSnapshots` publishes global and per-instance `next-table` leaks
  into the userspace FIB with commit-time cycle detection and a 4-hop recursion
  bound (`#19587`), lifting the legacy `config.NextTableRuleWindow` 100-entry
  cap in lockstep with the kernel applier (`#20278`).

Supporting per-instance `next-table` for real is a **feature**, not a bug fix:
the kernel `ip rule` the applier programs is a global destination-only
`to <dst> lookup <table>` with no source-table scoping, so honoring a
per-instance leak would need **source-table-scoped** (`iif`/fwmark) rules —
the same substrate the rib-group **VRF→VRF import** target is deferred to
Phase 2 for (see *Deferred* below). Appending per-instance routes to the
existing global `ApplyNextTableRules` call would lose source-table identity and
could steer traffic from unrelated VRFs, so it is deliberately **not** done.

### Strict rejection — contradictory static-route dispositions (#5633)

A single static-route destination may carry only **one** disposition: a
forwarding `next-hop` (possibly several, for ECMP), a `next-table` VRF leak,
`discard` (silent blackhole), or `reject` (ICMP-unreachable drop). Repeated
same-prefix `set` lines merge into one `StaticRoute` in `compileStaticRoutes`
(`compiler_routing.go`) — next-hops are **appended** and the terminal /
`next-table` fields are **sticky** (`discard`/`reject` latch true, `next-table`
is last-writer-wins). So a config that declared one prefix once as `discard`
(or `next-table X`) and once with a `next-hop` compiled into ONE route holding
**both** a blackhole/leak and a forwarding next-hop, and the strict gate
accepted it. The live snapshot copies every field
(`pkg/dataplane/userspace/routes.go`) and the Rust forwarder resolves
**discard > next-table > next-hop**
(`userspace-dp/src/afxdp/forwarding/mod.rs`), so the stale terminal / leak won
and a later next-hop meant to **restore ordinary forwarding was silently
ignored** — a blackhole or a cross-VRF leak the operator never authored.

`validateStaticRouteDispositionConflictStrict`
(`compiler_validate_strict_routing.go`) now **hard-rejects at commit** any
compiled route carrying ≥2 of {`next-hop`, `next-table`, `discard`, `reject`}.
Legitimate ECMP / qualified-next-hop (multiple next-hops = the single
`next-hop` disposition) still compiles. The gate walks the global `inet.0` +
`inet6.0` route sets and every routing-instance's route sets (per-instance
routes flow through the same merge), reporting the first conflict
deterministically with the offending scope and destination. Strict on commit /
commit-check; downgraded to a warning on the tolerant load / peer-sync paths
(`opts.lenientRouteDispositionConflict`, #1960 no-brick) so an already-persisted
or peer-synced config still boots — the dataplane then resolves the
deterministic disposition precedence.

## Deferred (Phase 2 and beyond)

- **VRF→VRF import targets** — need `iif`-scoped rules or true route-copy;
  warned + deferred.
- **route-copy (Option 1)** — installing real copies of the source's direct
  routes into the target table (à la FRR `import`) would give
  `show route table inet.0` cosmetic parity but requires a new churn-tracking
  reconciler that collides with FRR's ownership of the managed section. It is
  forwarding-equivalent to the per-prefix rules for the dataplane and is
  deferred entirely.
- **Dynamically learned (DHCP) source addresses** — per-prefix cannot enumerate
  them at commit; warned now, would need Phase-2 route-copy or a runtime
  address-watch.

## #4423 routing audit — FIB table-scoping dispositions

The codex routing audit (tracked in issue #4423) raised four static-route /
FIB-table findings against the userspace forwarding pipeline. Verify-first
triage against `origin/master` classified them as follows. The relevant code
is the Go route-snapshot builder (`pkg/dataplane/userspace/routes.go`) and the
Rust FIB (`userspace-dp/src/afxdp/forwarding_build/fib.rs`,
`userspace-dp/src/afxdp/forwarding/mod.rs`) — **not** `pkg/routing` (which owns
netlink VRF/tunnel/ip-rule reconciliation, not FIB next-hop resolution).

### M3 — static next-hop gateway inference is global, not table-scoped — FIXED (#4446)

**Resolved in #4446.** The build-time inference is now table-scoped: the
route's canonical install table is threaded from `populate_routes` through
`resolve_route_next_hops_v[46]` → `resolve_next_hop_target_v[46]` →
`infer_connected_route_target_v[46]`, which filters the connected scan on
`entry.table == table` (mirroring the #2388 lookup-site predicate, but at
BUILD time so the correct ifindex is baked into `RouteEntryV*.next_hops`).
The two contradictory `fib.rs` doc comments are reconciled (both now state
the inference is table-scoped) and the `forwarding/README.md` "stays global"
note is corrected. A route-leak / `next-table` cross-VRF reach is unaffected
— a leaked route is a `NextTable` snapshot with no forwarding next-hop, so
it never touches this inference and is re-resolved in the target table's own
scope by the recursion. Locked by
`static_bare_gateway_infers_ifindex_in_own_table_v4` / `_v6` (RED on the
global scan: with "blue" leading the scan order, red's route bound blue's
ifindex 102 instead of red's 101) plus the
`static_bare_gateway_single_table_still_resolves` anti-regression
(`forwarding_build/tests.rs`). The `native_gre*` fixtures were made
config-realistic — the GRE inner interface now carries
`routing_instance = "sfmix"`, so its connected /30 lands in `sfmix.inet.0`,
the same table as the bare-gateway route it backs.

The original triage write-up follows.



`resolve_route_next_hops_v4` / `resolve_route_next_hops_v6` resolve a static
route's egress ifindex at FIB-build time. When a next-hop carries an explicit
`@interface`, the ifindex comes from that interface; otherwise it is **inferred**
from the connected prefix that contains the gateway IP via
`infer_connected_route_target_v4`/`_v6`. That inference does a **global** scan of
`state.connected_v4` and returns the first `prefix.contains(gateway)` match —
**it never filters by the route's own table**, even though every `ConnectedRouteV4`
already carries its owning `table` (added by #2388 exactly so the *lookup* site
can filter — `forwarding/mod.rs` `entry.table == table`).

Consequence: in a multi-VRF deployment with overlapping gateway subnets across
routing-instances (a normal reason to use VRFs), a bare-gateway static route in
instance A can bind the egress interface of instance B's overlapping connected
prefix. The wrong ifindex is baked into `RouteEntryV4.next_hops` at build time
and consumed verbatim at lookup (`forwarding/mod.rs`, the `ResolvedRouteV4::Static`
arm uses `nh.ifindex` directly), so the #2388 lookup-time connected filter does
**not** correct it — that filter only re-scopes connected-route *destination*
matches, not a static route's pre-resolved next-hops.

Two doc comments in `fib.rs` currently **contradict** each other on this point:
`resolve_route_next_hops_v4`'s doc claims the inference is "scoped to the route's
own table (#2388)", while `infer_connected_route_target_v4`'s own doc says it is
"intentionally NOT table-scoped". The code matches the latter; the former is
stale/aspirational and should be corrected alongside the fix.

**Turnkey fix (Rust, needs `cargo` — out of the Go-only slice scope):** thread
the route's canonical install table (already computed as
`canonical_route_table(&route.table, is_ipv6)` at the `populate_routes` call
site) into `resolve_route_next_hops_v4`/`_v6` → `resolve_next_hop_target_v4`/`_v6`
→ `infer_connected_route_target_v4`/`_v6`, and filter the connected scan on
`entry.table == table`, mirroring the existing #2388 lookup-site predicate. Add a
Rust unit test with two routing-instances that own overlapping connected
prefixes and assert a bare-gateway static route in instance A resolves to A's
ifindex (RED on the current global scan). Fix the two contradictory doc comments.
This is a dataplane (`userspace-dp`) change and must go through the serial cargo
build + `make test-failover` gate, so it is deferred out of this Go-only triage.

### L2 — `canonical_route_table` "silently rewrites cross-family table names" — NOT-A-BUG

The premise ("rewritten into the wrong table → operator confusion") does not
hold. `canonical_route_table` (`forwarding/mod.rs`) only swaps the **family half**
of the table suffix (`.inet.0` ↔ `.inet6.0`, or bare `inet.0` ↔ `inet6.0`) and
**always preserves the VRF prefix** — it can only ever normalize a name into the
same routing-instance's correct family-specific table, never a different VRF.
The Go side already emits correct-family install-table names
(`normalizeRouteSnapshotFamily`, driven by the destination family and the
static-list bucket), and static `next-table` targets are reduced to a bare
routing-instance name (`parseNextTableInstance`, `pkg/config/compiler_routing.go`)
that carries no family suffix to drift. The rewrite is a VRF-preserving
normalization safety net, not a silent corruption. Locked by
`TestNormalizeRouteSnapshotFamily_VRFPreserving_4423`
(`pkg/dataplane/userspace/routes_family_normalize_4423_test.go`).

### L3 — IPv6 link-local next-hop needs `%iface`, not `addr@interface` — NOT-A-BUG

xpf is a Junos-syntax firewall. The operator writes a link-local gateway as
`next-hop fe80::1 interface reth0.50` (separate `interface` clause); the compiler
encodes it for the Rust FIB as the internal `ip@interface` spec (`routes.go`
`buildRouteSnapshots` → `fib.rs` `split_once('@')`). The `%iface` RFC 4007
zone-id form is a Linux getaddrinfo()/`ip route` convention with **no producer or
consumer** anywhere in the xpf pipeline; `ValidateStaticNextHop`
(`pkg/config/schema_validators.go`) correctly rejects it at commit (`net.ParseIP`
does not accept a zone-id and `%` is not an allowed interface-name character).
Accepting `%iface` would introduce a second, silently-degrading link-local
syntax for no gain. Locked by `TestStaticNextHop_ZoneIDPercentRejected_4423`.

### L6 — the #1827 ip-monitoring overlay cannot express an ECMP preferred route — DEFER (feature, not a bug)

`applyRouteOverlay` (`routes.go`) intentionally **replaces the entire
(table, family, prefix) entry set** with the single overlay next-hop — a
whole-entry replacement, documented in the function contract and pinned by
`TestRouteOverlayWholeEntryReplacement` ("the ECMP next-hop set is gone, not
half-merged"). This is the correct #1827 WAN-failover semantics: when a probe
selects a preferred path, steer *all* traffic for that prefix to the single
preferred gateway; on withdrawal the original (possibly ECMP) config route
returns. A multi-next-hop preferred route is a **new feature**, not a bug fix:
it would require `config.RouteOverlayEntry.NextHop` → `NextHops []string`, a
config-schema change to let `services ip-monitoring policy … then preferred-route
… next-hop` take a list, and matching winner-resolution in `pkg/ipmon`. Deferred
with this plan; the Rust FIB already carries multiple next-hops per route
(`RouteEntryV4.next_hops`), so only the Go overlay/config surface needs the work.
