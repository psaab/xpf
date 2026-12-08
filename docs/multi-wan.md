# Multi-WAN failover (services rpm + services ip-monitoring)

Status: the #1827 multi-WAN program is COMPLETE at PR-1 + PR-2 + PR-3
(plan: `docs/research/1827-multiwan/plan.md`). PR-1 delivers
probe-driven route failover with Junos syntax; PR-2 adds per-policy
uplink selection (FBF composition); PR-3 defines the NAT interplay
(per-uplink SNAT pools via existing matchers + session-transition
semantics, mini-plan: `docs/pr/1827-pr3-nat/plan.md`). The PR-4
weights/load-share stage was KILLED by its own research-gate criteria
(audit of record: `docs/research/1827-pr4-loadshare/plan.md` on the
`research/1827-pr4-loadshare` branch): at the time, the userspace
dataplane had no ECMP next-hop selection to weight — the FIB flattened
multi-next-hop routes to the first entry at build time. That premise has
since shifted: #2389 retained the full equal-cost candidate vector
(`Vec<RouteNextHopV4>`) with dead-next-hop fallback. #2734 added per-flow
selection; #11405 gives that selection a fixed, ECMP-specific seed so HA
re-resolution after restart preserves path-pinned NAT. #11403 scores each
family-specific next-hop identity with weighted rendezvous,
`-ln(U) / weight`, rather than reducing a flow hash modulo the live-member
count. Removing a nonselected member leaves every survivor's score unchanged;
adding a candidate, removing the selected member, or changing identity/weight
can remap flows. Candidate order alone does not renumber survivors. The
per-process hot-path seed remains in use for cache/map placement.

**#2922 — one liveness evaluation per candidate in `select_route_next_hop`.**
The predicate probes the shared dynamic-neighbor map, which the
neighbor-monitor thread mutates concurrently, so it is not pure. The old
two-pass form (`count()` the live members, then `nth()` to select) could see a
neighbor disappear between passes, causing a spurious no-route, and doubled
the neighbor-map probes. The current selector evaluates liveness once per
candidate while streaming weighted rendezvous scores; it uses constant stack
space and does not allocate. If no candidate is live, the same ranking picks
the best ARP-drivable candidate, falling back to the best overall only when
none is drivable.

**#2923 — type-aware ECMP candidate liveness (direct vs tunnel).** The
liveness predicate `select_route_next_hop` evaluates was written for direct
next-hops only: a candidate is live iff `ifindex > 0` AND the destination
resolves to a neighbor entry on that ifindex. A TUNNEL next-hop (a route
next-hop pointing at a GRE/WireGuard/IPIP tunnel interface, carrying a
non-zero `tunnel_endpoint_id`) is the LOGICAL tunnel ifindex and has no
neighbor for the inner destination, so it always failed that gate. In a
MIXED direct+tunnel ECMP group a live direct member made `live > 0`, which
restricted selection to the direct members and STARVED the tunnel path —
the tunnel endpoint was never selected even when its underlay was fully up.
(A tunnel-only group still worked: with `live == 0` the fallback picks from
all candidates.) The picker now branches on `tunnel_endpoint_id`: a tunnel
candidate is live when its endpoint resolves a usable OUTER underlay
(`resolve_tunnel_outer` — endpoint present, outer not local-delivery, outer
not a tunnel-interface recursion loop), the same SSOT selection later uses
in `resolve_tunnel_forwarding_resolution`, so a candidate marked live here
never blackholes on selection. Direct-hop liveness is unchanged. This
restores full equal-cost participation for multi-WAN and route-leak designs
that mix a physical uplink with a tunnel transport.

xpf models multi-WAN the way real SRX does — as the composition of
existing subsystems, not an invented `services multi-wan` tree:

1. `services rpm` health probes, pinned to a specific uplink;
2. `services ip-monitoring` policies that inject preferred routes while
   the matched probe is FAILED;
3. filter-based forwarding (FBF) for per-policy uplink selection
   (PR-2, below).

## Probe configuration (PR-1a)

```
set services rpm probe WAN test wan-a probe-type icmp-ping
set services rpm probe WAN test wan-a target address 1.1.1.1
set services rpm probe WAN test wan-a destination-interface reth0.50
set services rpm probe WAN test wan-a next-hop 172.16.50.1
set services rpm probe WAN test wan-a thresholds successive-loss 3
```

### Probe trust boundary (#10872; accepted risk)

RPM `icmp-ping`, `tcp-ping`, and `http-get` are reachability checks, not
authenticated health protocols. This is an accepted limitation: none of these
probe types has a shared secret or target-cooperating challenge-response
protocol. An on-path attacker can observe and forge an ICMP echo using its
per-exchange token, inject a TCP handshake response, or return an HTTP status
below 400 (which RPM counts as success). ICMP's unpredictable 128-bit
per-exchange token rejects static replies and blind guesses, but does not
authenticate the peer.

Deployment guidance:

- For `http-get`, configure an explicit `https://` target with a certificate
  trusted by the daemon and a name matching the target. Bare targets default
  to plaintext `http://`; HTTPS redirects must not downgrade to HTTP.
- `tcp-ping` proves only that a TCP handshake completed; it does not establish
  the identity or health of the application behind the port.
- Protect the probe's local link and network path against active injection.
  If the threat model includes an on-path attacker, do not use these RPM
  results alone to drive security-critical failover; use an independent
  authenticated health signal. Multiple matched tests are not a quorum:
  `ip-monitoring` treats a failure from any matched probe as failure.

- **icmp-ping is a real ICMP echo** (fresh challenge token plus id/seq/peer
  matching, 3 s timeout). Before #1827 it never sent a packet and always
  passed — upgrading makes dead-path probes start failing, which can trigger
  existing event-options policies. This is the intended fix.
- `destination-interface` pins the probe socket to the unit's kernel
  device (`SO_BINDTODEVICE`, resolved through `cfg.ResolveKernelIfName`:
  RETH names resolve to the local physical member and tagged logical
  units resolve by `unit.VlanID` rather than unit number, #19339). It is
  validated at commit (`validateRPMDestinationInterfaceStrict`): an
  undeclared interface or logical unit is **rejected** on the strict
  commit / commit-check path and downgraded to a warning on the tolerant
  load / peer-sync path (#1960 no-brick; runtime holds state on
  `ENODEV`).
- `next-hop` pins the probe's route with **zero transit impact**: the
  test gets a reserved per-test fwmark (0x1000+idx) + kernel table
  (7000-7049) + ip rule (priority band 50-99), and only the probe
  socket carries the mark (`SO_MARK`). Transit traffic, FRR, and the
  dataplane snapshot never see the pin. This makes "same target via
  two uplinks" the natural dual-WAN pattern. Limits: at most 50 pinned
  tests; the pinned test needs an IP-literal target of the same family
  and a `destination-interface`.
- `source-address` selects the probe's source IP (the dialer's
  `LocalAddr`). It is validated at commit (#2492): a non-empty but
  unparseable `source-address` is **rejected** on the strict commit /
  commit-check path — a malformed value would otherwise `net.ParseIP`
  to nil and silently degrade the tcp-ping/http-get probe to a
  wildcard/kernel-chosen source bind, so the probe would measure the
  **default** uplink instead of the source-specific path and publish
  PASS/FAIL for the wrong uplink. When the target is an IP literal the
  `source-address` family must match it (a v6 source cannot bind a v4
  target connection); a hostname target skips the family check (its
  family is unknown until DNS resolves). An **empty** `source-address`
  is legitimate — it means "default source". On the tolerant load /
  peer-sync path the same malformed value is downgraded to a warning so
  a persisted/peer-synced config still boots (#1960 no-brick); the
  runtime dialer guard then returns the same setup error, so the test
  holds state (below) rather than measuring the wrong path.
- **Scoped tests resolve their hostname in-scope (#2493 → #2614).** A
  *scoped* test — one with `routing-instance`, `destination-interface`,
  or `next-hop` set — binds its probe **data** socket to a specific VRF /
  egress device (`SO_BINDTODEVICE`) or path (`SO_MARK`). Originally
  (#2493) a **hostname** target on a scoped test was *rejected at commit*
  because hostname resolution ran through the process-default resolver
  (the data-socket bind is applied in the per-connection `Control` hook,
  which fires **after** name resolution), so DNS escaped the configured
  scope — with split-horizon / per-WAN DNS the probe measured resolver
  context, not path health.
  - **#2614 lifts that restriction with a VRF-bound resolver.** The
    runtime now resolves a scoped hostname **inside the probe's
    VRF/path scope**: it builds a `net.Resolver{PreferGo: true}` whose
    `Dial` applies the *same* `applyVRFBind` (`SO_BINDTODEVICE` +
    `SO_MARK`) the probe data socket uses, so the DNS query egresses the
    VRF and hits the VRF's DNS servers. icmp-ping resolves through
    `rpm.resolveProbeTarget(target, opts)`; tcp-ping / http-get set the
    dialer's `Resolver` (`probeDialer.Resolver = vrfBoundResolver(opts)`)
    so the dialer's own name lookup is bound too. (Since #2647
    `resolveProbeTarget(ctx, target, opts)` threads the probe-cycle
    context into the lookup — see the cancellation note below.) A hostname inside an
    isolated VRF therefore resolves correctly instead of through the
    main table / default DNS (or failing when DNS is reachable only
    inside the VRF). `applyVRFBind` is the single source of truth for the
    pin, shared by the data socket and the DNS socket.
  - The **#2493 commit gate (`validateRPMScopedHostnameStrict`) is
    removed** — a scoped hostname is now a legitimate configuration on
    both the strict and tolerant paths. An **IP-literal** target on a
    scoped test still short-circuits DNS entirely (no resolver consulted),
    and a hostname on an **unscoped** test uses the process-default
    resolver unchanged. `PreferGo` is required: the cgo resolver path
    ignores the `Dial` hook, so the bind would be silently dropped.
  - *Lab-bound verify.* The end-to-end "scoped hostname resolves through
    VRF DNS" path needs a multi-VRF DNS lab; the gate in CI is the
    construction/seam test (`pkg/rpm`
    `TestVRFBoundResolverIsBuiltForScope` /
    `TestScopedHostnameResolvesInScope`): a scoped probe gets a bound
    (`PreferGo` + `Dial`) resolver and the probe's `BindDevice`/`Mark`
    reach the resolver, while an unscoped probe keeps the default
    resolver. Reverting to the unbound `net.ResolveIPAddr` path turns
    those tests red.
  - **Resolution honors the probe-cycle context (#2647).** Hostname
    resolution for an icmp-ping target now runs under the probe ctx:
    `resolveProbeTarget(ctx, target, opts)` passes that ctx to the
    resolver's `LookupIPAddr(ctx, target)` (and, for a VRF-bound
    resolver, on into its `Dial`). A stuck DNS query therefore aborts on
    the cycle's cancellation/deadline (config reload, service stop)
    instead of running under `context.Background()` and outliving the
    cycle — matching the ctx-bound tcp-ping `DialContext(ctx, …)` and
    http-get `NewRequestWithContext`. An IP-literal target returns before
    the lookup, so the ctx never gates it. Gate in CI:
    `pkg/rpm/TestResolveProbeTargetHonorsCanceledCtx` /
    `…HonorsDeadline` — a blocking-lookup seam under a canceled/expired
    ctx returns promptly; reverting the call to `context.Background()`
    hangs them red.
- **IPv6 link-local targets need a scope (#2494).** A link-local target
  (`fe80::/10`) is unprobeable without an egress link: the kernel cannot
  pick the link, so the ICMP echo goes nowhere. The scope can come from
  an explicit `%zone` on the literal (`target fe80::1%ge-0/0/3`) or be
  derived from the test's `destination-interface` — both resolve to the
  same kernel interface name the probe data socket binds via
  `SO_BINDTODEVICE`. A **bare link-local with neither a `%zone` nor a
  `destination-interface` is rejected at commit**
  (`validateRPMLinkLocalZoneStrict`); a link-local **with** either is
  accepted. The send path preserves the zone into the ICMP destination
  (`net.IPAddr{IP, Zone}`) so the echo leaves the right link; a bare
  `fe80::1` with a `destination-interface` defaults its zone to that
  device. Global IPv6 and IPv4 targets are unaffected. On the tolerant
  load / peer-sync path the rejection is downgraded to a warning (#1960
  no-brick); the runtime prober then returns the probe-setup error for
  the same scopeless link-local, so it **holds state** rather than
  actuating off a dead probe.
  - *Honoring an explicit `%zone`:* the zone string is normalized for the
    Junos slash form (`ge-0/0/3` → `ge-0-0-3`) but is **not** run through
    the RETH-member translation that `destination-interface` gets — for a
    RETH base name use `destination-interface` (fully resolved through the
    RETH map) rather than a raw `%zone`.
  - *Reply-match:* the echo-reply match compares the peer **IP** only, not
    the zone (id/seq already disambiguate the exchange, and the kernel may
    not populate the reply's zone). The send-side zone is the correctness
    fix; the reply-match stays zone-agnostic by design.
- **http-get targets are http/https only (#2495).** An `http-get` test's
  `target` may be a bare hostname, IP literal, or `host:port` (the prober
  prepends the default `http://`), or it may carry an explicit `http://`
  or `https://` scheme. A scheme is detected by the `://` separator, so a
  bare `host:port` is correctly treated as schemeless — never mistaken for
  a scheme. The previous canonicalizer used a first-character heuristic
  (prefix `http://` only when the target did **not** start with `h`), which
  wrongly assumed any `h`-leading bare host (`host.example.com`, `h2.lan`)
  was already schemed; the resulting schemeless URL was rejected by the
  HTTP client before a packet was sent, so a healthy `h`-host probe never
  ran. A target carrying any other scheme (`ftp://`, `gopher://`) is
  **rejected at commit** (`validateRPMHTTPGetSchemeStrict`) — only http and
  https are meaningful for an http-get probe. On the tolerant load /
  peer-sync path the rejection is downgraded to a warning (#1960 no-brick);
  the runtime `canonicalizeHTTPTarget` guard returns the same error for the
  bad scheme, so the test **holds state** rather than actuating off a probe
  that can never run.
- **`routing-instance` must name a configured VRF instance (#2496/#16629).**
  When a test sets `routing-instance <name>`, the runtime binds the probe
  data socket to that instance's VRF device (`vrf-<name>`) via
  `SO_BINDTODEVICE`. A typo'd / nonexistent instance has no such kernel
  device, so the bind fails `ENODEV`: the probe never sends a packet and
  the test **holds its state forever** (no PASS, no FAIL), starving any
  ip-monitoring / event-options policy keyed off it of a failover signal.
  A forwarding instance is the same dead probe with a valid spelling: it
  has no VRF device (see the FBF recipe below), so binding to it can never
  run either. A non-empty `routing-instance` that does not match a
  configured instance, or that names a forwarding instance, is therefore
  **rejected at commit** (`validateRPMRoutingInstanceStrict`, mirroring the
  ip-monitoring preferred-route `routing-instance` check in
  `validateIPMonitoringStrict`) — unless the test also sets
  `destination-interface`, which takes precedence over the VRF fallback and
  pins the probe to a real egress device. An empty `routing-instance` is
  the default (master) context and is always accepted. On the tolerant
  load / peer-sync path the rejection is downgraded to a warning (#1960
  no-brick); the runtime VRF bind returns the same `ENODEV`, so the test
  holds state. To probe through a forwarding (FBF) uplink, either scope
  the test with `destination-interface` or probe from a `virtual-router`
  / `vrf` instance that has a VRF device.
- Probe config re-applies on commit, gated on the rendered RPM stanza
  hash — unrelated commits never reset probe state.
- **Environment errors never move routes**: a probe-socket setup
  failure (e.g. CAP_NET_RAW lost) holds the test's last state and logs
  a rate-limited warning instead of marking the test FAILED, so a
  capability regression cannot inject/withdraw preferred routes
  fleet-wide. Only genuine on-the-wire failures (timeout, unreachable)
  drive ip-monitoring.
- **Probe pins are read back, held, and repaired (#1895/#12088):** the
  daemon checks each installed fwmark rule and pinned host route on
  unchanged-hash reconciles, relevant link/address events, and a 30-second
  fallback tick. A missing or mismatched pin stays held unless an
  installer-backed egress is confirmed admin-down; an unbacked `SO_MARK` can
  fall through to the main table and false-pass.
  Link or address events publish a hold promptly; readback drift is repaired
  on the next 30-second tick, so failback after link recovery can be delayed
  by the same interval (plus the normal probe cycle). Installer failures may
  also retry on a reconcile; readback-only drift waits for the tick.
- **Admin-down is a real outage:** with an installer, a failed pin is released
  only when `LinkByName` confirms the egress exists with `IFF_UP` clear.
  `SO_BINDTODEVICE` keeps the probe on that egress; its `ENETUNREACH` result is
  counted as loss and can drive ip-monitoring failover. Carrier-down
  `RTNH_F_LINKDOWN` routes remain valid pin shapes for the same reason.
- **Missing egress stays held:** a missing or unreadable link has unknown
  state, not confirmed admin-down, so the daemon keeps the failed pin in
  `SetPinInstallResults` and RPM returns `ErrProbeSetup` before opening a
  socket. If socket setup is reached, `SO_BINDTODEVICE` also fails with
  `ENODEV`. The gauge counts this hold plus install/readback failures,
  no-installer holds, and temporary pin-band reprogram holds; nonzero means
  those held tests are not being health-checked.
- **No installer means an unconditional hold:** every configured pin stays
  held even when its egress is admin-down, because no routing manager can
  install or repair it after a later link-up. Pins are also pre-held while
  their kernel band is being reprogrammed; failed partial installs are rolled
  back best-effort and swept by a later band reprogram.

## Failover policy (PR-1b)

```
set services ip-monitoring policy wan-failover match rpm-probe WAN
set services ip-monitoring policy wan-failover then preferred-route route 0.0.0.0/0 next-hop 172.16.80.1
set services ip-monitoring policy wan-failover then preferred-route route 0.0.0.0/0 preferred-metric 10
set services ip-monitoring policy wan-failover then preferred-route routing-instance ISP-B route 0.0.0.0/0 next-hop 172.16.80.1
set services ip-monitoring policy wan-failover hold-down 5
```

Semantics (verified against Junos in the plan's research rounds):

- While **any** test of the matched probe is FAILED, the policy is FAIL
  and its preferred routes are injected; on recovery they are
  withdrawn.
- The injected route has **route preference 1** (`Static/1`) — that is
  what makes it "preferred" over static (AD 5) and DHCP (AD 200)
  routes. The userspace route snapshot now stamps this preference on the
  overlay `RouteSnapshot` too (#3770 M7); before, the snapshot route
  defaulted to preference 0 and diverged from the FRR distance-1 render.
- `preferred-metric` is the tie-break **among injected routes for the
  same prefix** (two policies in FAIL both injecting 0/0): lowest
  metric wins, then lexicographic policy name. The engine resolves the
  winner; FRR and the dataplane snapshot both receive exactly one
  effective route per (table, prefix).
- `hold-down <secs>` (extension; default 0 = Junos parity) damps
  recovery only — failures always act at the next debounce tick.
  **Operator guidance: set a non-zero hold-down (e.g. 5 s) on
  known-flappy links.** With hold-down 0 a sustained flapper produces
  one FRR reload + one snapshot push per throttle window (3 s)
  indefinitely — bounded, and visible as a climbing
  `xpf_ipmon_policy_transitions_total`.
- A commit while a policy is FAILED **preserves** the injected route:
  the full apply path consumes the same overlay as the failover
  actuator.
- Commit checks: the matched probe must exist; at least one
  preferred-route; destination/next-hop families must match; a
  `routing-instance` target must exist (PR-2 lifted the PR-1b
  rejection of `instance-type forwarding` targets — see the FBF
  section below).
- **IPv6 link-local preferred-route next-hops (#3759).** A literal IPv6
  link-local next-hop (`fe80::…`, the common IPv6 WAN gateway form) has
  no meaning to FRR without an interface scope — FRR rejects a scopeless
  `ipv6 route ::/0 fe80::1`. The overlay renders through the same
  `generateStaticRouteInTable` + `IPv6NextHopInterfaces` machinery as
  configured statics, so a preferred-route link-local next-hop is now
  fed through `inferIPv6StaticNextHopInterfaces` and gets its interface
  scope attached exactly like a static route (#2452): resolved to the
  box's sole IPv6 interface when unambiguous, keyed by the same VRF the
  render uses (`""` for the master table and `instance-type forwarding`
  targets, `vrf-<name>` for a virtual-router instance). A global-unicast
  next-hop resolves by longest-prefix as usual (bare when it matches no
  connected subnet — FRR accepts a scopeless global next-hop). When the
  box has multiple IPv6 interfaces the link-local next-hop is ambiguous
  and stays unresolved — identical to a static route: FRR then rejects
  it, and the operator must disambiguate. The userspace-snapshot overlay
  still carries the bare next-hop address (a wire-protocol
  `addr@iface` convention is a follow-up); the kernel FIB path — where
  the failover route actually installs — is the one this fix repairs.

## Per-policy uplink selection — FBF composition (PR-2)

Filter-based forwarding steers a CLASS of traffic onto a specific
uplink regardless of the master routing table, using an
`instance-type forwarding` routing instance — exactly the Junos FBF
pattern. Operator recipe (two uplinks, ISP-A = master default via
`reth0.50`, ISP-B = `reth0.80`):

The exact lowercase Juniper FBF literal `then routing-instance default` selects
the global master table (`inet.0` / `inet6.0`), not a named instance table. It
does not require a `routing-instances default` stanza, and that declaration
alone remains valid. If the declaration coexists with an FBF term targeting
literal `default`, strict compilation rejects the ambiguity; tolerant load
warns and preserves both unchanged, with the alias selecting master. Rename
the instance and target its new name to steer to its table. Names are
case-sensitive: `Default` targeted as `Default` remains an ordinary named
instance steer (#11308, #11644).

**A forwarding instance is statics-only, and that is now enforced (#9409,
#11312).** Interface membership and `protocols` are REJECTED at commit under
`instance-type forwarding`, naming the instance and offending member or
protocol.

The interface guard (#11312) is necessary because a forwarding instance has
no VRF device: the daemon leaves a member device in the default routing
instance. The userspace route and domain maps now do the same on tolerant
loads, preventing its connected prefix or ingress domain from diverging across
planes. Use `instance-type virtual-router` (or `vrf`) when interfaces need to
belong to an instance.

The protocol guard (#9409) is not a gap in the recipe: forwarding instances
have no VRF device, so FRR has no instance to scope a protocol to. The FRR
assembler encodes "no VRF device" by clearing `VRFName`, and the protocol
renderer reads an empty `VRFName` as *the GLOBAL instance* — so before the
gate, an instance-scoped OSPF/OSPFv3/IS-IS/RIP was activated in the **global**
routing context (its learned routes landing in the main table while the
instance's own table stayed empty) and an instance-scoped BGP neighbor silently
**joined the global AS**, on a commit that succeeded with no warning. Junos
does not accept the composition either. If an instance needs its own protocol,
it needs its own VRF: use `instance-type virtual-router` (or `vrf`).

The tolerant load and HA config-sync paths downgrade both rejections to
warnings so a box already carrying such a config still boots (#1960). Userspace
keeps forwarding-instance members in default, matching the kernel, while the
FRR assembler drops the protocol stanza.

```
# 1. Forwarding instance for the alternate uplink. No VRF device, no
#    interfaces — just a routing table. Protocols and member interfaces are
#    rejected at commit (#9409, #11312); keep the instance statics-only.
set routing-instances ISP-B instance-type forwarding
set routing-instances ISP-B routing-options static route 0.0.0.0/0 next-hop 172.16.80.1
set routing-instances ISP-B routing-options rib ISP-B.inet6.0 static route ::/0 next-hop 2001:db8:80::1

# 2. Steering filter on the LAN ingress. `then count` gives the
#    per-policy counter operators use to verify steering.
set firewall family inet filter fbf-steer term to-isp-b from dscp af31
set firewall family inet filter fbf-steer term to-isp-b then count fbf-isp-b
set firewall family inet filter fbf-steer term to-isp-b then routing-instance ISP-B
set firewall family inet filter fbf-steer term default then accept
set interfaces reth1 unit 0 family inet filter input fbf-steer

# 3. Health-gate the steered path: while the ISP-B gateway probe is
#    FAILED, repoint ISP-B's default at the ISP-A gateway (distance 1)
#    so steered traffic falls back instead of blackholing.
set services rpm probe FBF-ISP-B test gw probe-type icmp-ping
set services rpm probe FBF-ISP-B test gw target address 172.16.80.1
set services rpm probe FBF-ISP-B test gw destination-interface reth0.80
set services ip-monitoring policy fbf-fallback match rpm-probe FBF-ISP-B
set services ip-monitoring policy fbf-fallback then preferred-route routing-instance ISP-B route 0.0.0.0/0 next-hop 172.16.50.1
set services ip-monitoring policy fbf-fallback hold-down 5
```

How it lands (the `instance-type forwarding` divergence fix):

- **FRR/kernel**: forwarding-instance statics render with a trailing
  `table <id>` (the instance's auto-assigned kernel table, IDs from
  100) instead of a `vrf` qualifier — there is no VRF device to bind.
  Before PR-2 these statics leaked into the DEFAULT table (polluting
  master routing) and the instance's kernel table stayed empty, so
  kernel-path FBF silently no-opped while the dataplane steered.
- **Kernel steering**: the existing PBR machinery emits `ip rule`s
  (priority band 29000-29999) matching the term's addresses / DSCP /
  `protocol` / `source-port` / `destination-port` into the instance's
  table — now populated, so the kernel slow path agrees with the fast
  path. Protocol and port predicates map onto `FRA_IP_PROTO`,
  `FRA_SPORT_RANGE` and `FRA_DPORT_RANGE` (#3730). A term carrying a
  predicate an `ip rule` cannot express (`*-port-except`, `tcp-flags`,
  `icmp-type`/`icmp-code`, `is-fragment`, `flexible-match-range`, or a
  DSCP-0 / non-empty address `except` match) FAILS CLOSED: the kernel
  mirror drops the whole term (fail-safe under-steer to the main table)
  and marks the build degraded rather than widening a constrained term
  to an address-only rule that would steer traffic the operator
  excluded. The userspace fast path still enforces the term exactly.
  An unconstrained `then routing-instance` term is also dropped and
  marked degraded rather than installing an interface-wide catch-all
  rule. A leniently loaded filter that references an undefined
  routing-instance is likewise dropped and marked degraded because the
  kernel mirror cannot resolve its target table.
  Each `ip rule` is also scoped to the ingress interface the steering
  filter is attached to via `IifName`/`FRA_IIFNAME` (#5117) — a filter
  bound to `reth1 unit 0` only steers traffic ingressing `reth1`, so a
  slow-path (`XDP_PASS`) packet arriving on a different interface cannot
  match the rule and be mis-steered into the wrong uplink's VRF. A filter
  attached to several interfaces expands to one iif-scoped rule per
  interface rather than a single global rule.

  FBF filters on an interface-unit that belongs to a non-forwarding
  `virtual-router` / `vrf` routing-instance are rejected at commit (#11321).
  The kernel's l3mdev lookup (pref 1000) and miss terminator (pref 2000) run
  before the PBR band (31000–31999), while the userspace helper still honors
  the FBF override. The recipe above uses a default-instance ingress interface,
  where both dataplane paths can apply the PBR rule.
- **PBR build-health metrics (#4422, #7422, #11440)**: `xpf_pbr_rules_desired`
  gauges the number of kernel `ip rule` FBF entries the active config yields.
  `xpf_pbr_rules_applied` counts even-priority rule entries in the PBR band;
  it reports band occupancy only and does not prove that entries match the
  config. `xpf_pbr_rules_mismatched` reports missing or structurally incorrect
  desired lookup rules, plus unexpected or duplicate in-band entries, using
  the netlink-visible table and match fields. `RuleList` cannot expose the
  DSCP selector or rule action, so these are not checked. A sustained
  `xpf_pbr_rules_mismatched > 0` signals readback divergence; a sustained
  `xpf_pbr_degraded_terms > 0` means the kernel slow path under-steers vs the
  userspace fast path — an operator alerting hook for a config whose FBF cannot
  be fully represented as `ip rule`s.
  **`xpf_pbr_rules_installed` is a DEPRECATED ALIAS of
  `xpf_pbr_rules_desired`** and carries the identical value. It was named
  for an applied fact and derived from a desired one, so a rule the
  builder produced but the kernel refused counted as installed — the
  metric an operator alerts on could not see the failure it exists to
  catch. It keeps its current config-derived meaning rather than being
  re-pointed at `_applied`: redefining a published metric's meaning under
  existing alert expressions moves the semantics underneath an unchanged
  consumer, and renaming outright fails to an alert that stops firing,
  which is invisible until it is needed. **Removal is not scheduled** —
  the trigger is that every alert expression and dashboard panel
  selecting it has moved to the replacements, and that
  compatibility surface needs a named owner.

  `xpf_pbr_rules_applied` and `xpf_pbr_rules_mismatched` are **omitted together**
  when either address-family netlink readback fails, rather than publishing a
  fabricated zero or partial result. A missing series is a visible gap; a
  fabricated one is a false alarm. The mismatch value is sampled from the same
  two-family read as band occupancy.

  There is deliberately no "widened" metric: the builder never widens an
  unrepresentable match (fail-closed), so an over-steer is never mirrored.
  Desired/build-health gauges are config-derived and emitted even in a
  config-only / degraded boot; applied and mismatched are kernel readbacks.
- **Dataplane**: filter evaluation returns the term's
  routing-instance; the route lookup targets `ISP-B.inet.0` /
  `ISP-B.inet6.0`, where the snapshot builder files the instance's
  statics (no instance-type branch — this predates PR-2). Next-hop
  egress resolves against global connected prefixes.
- **ip-monitoring into FBF instances**: a `preferred-route
  routing-instance <fbf>` entry renders as a distance-1 static in the
  instance's kernel table and replaces the matching
  (table, family, prefix) snapshot entry — same whole-entry
  replacement rule as virtual-router targets.

Per-policy counters: `then count <name>` on the steering term is
counted on the PBR fast path and exported as
`xpf_filter_hits_total{filter,family,term}` — the steering-volume
counter per FBF policy. (A `then count` on a filter attached to the
**lo0 loopback** input hook is enforced BOTH by the kernel nft
`inet xpf_lo0` chain (all host-stack traffic, including fxp0 management
traffic) and by the userspace helper for AF_XDP host-bound packets. The
kernel counts are exported separately as
`xpf_lo0_counter_hits_total{counter}` (#4422) and are also rendered,
labelled by count name, beside the helper per-term counts in the RAW
`show firewall` / `show firewall filter <name>` views (#16457); the two
are distinct counts, not a merged total — see
`docs/feature-coverage.md` Observability.)


### FBF is decided on the first packet, then re-validated on established hits

The FBF (`then routing-instance`) decision is first made on the **first
packet of a flow** (the session miss), when the ingress filter runs and
`ingress_route_table_override` selects the routing-instance. The
egress/VRF resolution is cached in the session. On an established hit,
the dataplane starts with that session decision, then re-validates the
FBF route identity: on a forward hit, a static filter is re-evaluated
when its `(generation, ingress)` stamp is stale, while per-packet
predicates are re-evaluated on every hit, even when the stamp is fresh
(#10467). On a reverse hit, a matching `then routing-instance` term on
the reply's ingress steers that reply in its table and updates only the
reverse decision; the pair remains alive (#11324).

- **A changed FBF route identity on a forward hit discards that hit and
  revokes the session pair.** If revalidation derives a different
  install-table identity, a removed steer, or an unresolvable
  routing-instance, the dataplane fail-closes that packet with a
  route-transition discard, tears down the canonical forward/reverse
  session pair, and evicts the flow-cache keys. The next packet takes
  the ordinary session-miss path and derives both halves under the
  current snapshot. If the identity is unchanged, the session is
  preserved (#8114). Thus a config change that alters a forward flow's
  matched FBF route can move that flow on its next packet; an unrelated
  change does not by itself revoke it (`docs/log/10467.md`).
- **A firewall-filter commit does not eagerly clear sessions.**
  `policy-rematch` re-evaluates security POLICIES, not FBF filters.
  Instead, an established hit revalidates a stale FBF stamp and applies
  the current route identity as described above. `clear security flow
  session` (e.g. `... zone <ingress>` or a NAT-pool / 5-tuple filter)
  remains available when an operator wants to force the cutover
  immediately, without waiting for each flow's next packet.
- **Per-packet FBF terms include DSCP as well as per-packet L4 fields.**
  A steer whose `from` carries `dscp`, `tcp-flags`, `is-fragment`,
  `icmp-type`, or `icmp-code` declines the flow cache and is evaluated
  against the current packet on every hit; a fresh static stamp does
  not skip this check. If a mid-flow field change (for example, a DSCP
  change) changes the desired route identity on a forward hit, that hit
  is discarded and the session pair is revoked as above. A 5-tuple-only
  match has no per-packet-varying fields, but is still re-evaluated when
  its static stamp becomes stale.
- **After HA failover the FBF decision is preserved.** A peer-synced
  session carries the primary's FBF-derived egress, so the new primary
  keeps steering the flow to the same routing-instance (the synced
  session resolves lookup-first but inherits the stored PBR-derived
  egress zone from the primary). New flows on the new primary use its
  own FBF config.

### Two-upstream lab (test/incus)

`test/incus/fbf-two-upstream-config.set` layers the recipe above onto
the loss userspace cluster baseline (`docs/ha-cluster-userspace.conf`),
using the two WAN VLANs as distinguishable egress paths: ISP-A =
`reth0.50` (gw 172.16.50.1, baseline master default), ISP-B =
`reth0.80` (gw 172.16.80.1 / 2001:559:8585:80::1, FBF instance).
`test/incus/test-fbf-steering.sh` is exposed as `make
test-fbf-steering`. It retains the healthy IPv4/IPv6 steering checks, then
tests IPv4 fallback by poisoning only the firewall's ISP-B neighbor entry.
The gate requires `fbf-fallback` to report FAIL and its `ISP-B` route
action for `0.0.0.0/0` via ISP-A to report APPLIED; `FormatStatus` renders
the instance token as `ISP-B` (the kernel RIB is `ISP-B.inet.0`). The IPv4
PBR table must then contain the exclusive ISP-A default. At the VLAN-80
peer, fresh marked IDs must be captured with AF31 DSCP and the ISP-A
interface-SNAT source; the independent unmarked control must have DSCP 0
and ISP-B interface-SNAT source. The marked probes also require replies.
The peer's actual return path to ISP-A's interface-SNAT address must use
the VLAN-80 capture interface. Setup assigns the peer its VLAN-80 address
but does not install a dedicated route back to ISP-A; the operator's
topology must provide a usable path. The gate performs only a read-only
`ip -4 route get` preflight (and VOIDs unless it selects the capture
interface); it does not provision routes, and that lookup is not packet
proof. A PASS still requires captured replies to the marked probes.
The harness restores the exact pre-test config and neighbor predecessor.
The make recipe records the run through the `smoke-cells` adapter and
requires executable attestation. Missing prerequisites are VOID, while a
measured transition or traffic witness that disagrees is FAIL. IPv6 remains
a healthy-steering check only; this gate does not measure IPv6 failover.
The loss lab has one provider, so the reversible IPv4 neighbor-cache test
does not establish provider-independent failover or dual-path throughput.
No live fallback result is recorded until an operator-authorized run writes
its ledger row.

## NAT interplay (PR-3)

### Per-uplink SNAT pools — existing matchers suffice

No new NAT matcher exists or is needed. SNAT rule-set selection keys
on the zone pair, and the **to-zone of every new flow is derived from
its resolved egress interface** (the session-miss path resolves the
route first, then maps `resolution.egress_ifindex` to the zone pair
fed into source-NAT matching). When ip-monitoring flips the preferred
route — or an FBF term steers a flow into an uplink's
routing-instance — new flows resolve onto the other uplink's
interface, the to-zone follows, and that uplink's rule-set/pool is
chosen automatically.

Recommended recipe — one zone, one rule-set, one pool per uplink:

```
set security zones security-zone untrust-a interfaces reth0.50
set security zones security-zone untrust-b interfaces reth0.80
set security nat source pool isp-a-pool address 203.0.113.10/32
set security nat source pool isp-b-pool address 198.51.100.10/32
set security nat source rule-set to-isp-a from zone trust
set security nat source rule-set to-isp-a to zone untrust-a
set security nat source rule-set to-isp-a rule snat-a match source-address 10.0.0.0/8
set security nat source rule-set to-isp-a rule snat-a then source-nat pool isp-a-pool
set security nat source rule-set to-isp-b from zone trust
set security nat source rule-set to-isp-b to zone untrust-b
set security nat source rule-set to-isp-b rule snat-b match source-address 10.0.0.0/8
set security nat source rule-set to-isp-b rule snat-b then source-nat pool isp-b-pool
```

Alternative: `then source-nat interface` translates to the resolved
egress interface's primary address — per-uplink by construction, even
when both uplinks share one zone.

Limitation (documented, not built): Junos additionally allows source
NAT rule-sets scoped `to interface <if>` / `to routing-instance <ri>`;
xpf rule-sets carry from-zone/to-zone only. Pool-mode SNAT with BOTH
uplinks in a single shared zone therefore has no per-uplink rule-set
discriminator — use zone-per-uplink (above) or interface SNAT.

### Session behavior on uplink transition

What happens to ESTABLISHED sessions when ip-monitoring fails over:

1. The actuator publishes the overlay snapshot, then bumps the FIB
   generation (order is load-bearing, PR-1b).
2. The bump invalidates per-worker flow-cache entries; the session
   table is untouched. On the next packet, a **locally-created**
   session's stored forwarding resolution is reused in preference to a
   fresh FIB lookup (`cached_session_resolution` on the session-hit
   path), so the flow cache re-fills with the OLD egress under the new
   generation.
3. ⇒ Established locally-created sessions stay **pinned to the failed
   uplink entirely** — old egress interface, old neighbor, and the
   immutable NAT binding. Their traffic keeps leaving the dead path
   and blackholes until the inactivity timeout or an operator clear.
   New flows resolve via the injected route and are correct
   immediately. (Two exceptions DO move onto the injected route:
   peer-synced sessions, which resolve lookup-first; and tunnel-backed
   sessions, whose OUTER path re-resolves before the stored-resolution
   fast path. The pinning above is the ordinary direct-uplink case the
   SNAT recipes produce.)

**Scope note (#9951):** removing an inter-VRF route leak is a tenancy
revocation, not a WAN next-hop preference change. Sessions whose cached
resolution used the removed leak are re-resolved (and denied when no
replacement path exists) using that leak's exact incarnation. A next-hop
change inside the leak's target table retains the incarnation and therefore
keeps the established-flow pin; removing an unrelated leak has no effect.

The preceding description is xpf's code path, not verified Junos parity.
Whether default same-zone ip-monitoring keeps or reroutes an established SRX
session after a route change is unverified; a poll-loop fixture and vSRX oracle
are still required before making that claim. The xpf `route-change-timeout`
leaf is accepted but not enforced (#4231), so it supplies no evidence about the
default case. The operator options below describe the available recovery
procedure; the Junos 23.4R1 command syntax is labeled separately. The operator
decides:

- **Do nothing** — pinned sessions age out at their inactivity
  timeout; new flows are correct immediately.
- **Clear by pool** (Junos 23.4R1 syntax):

  ```
  show services ip-monitoring status                              # confirm FAIL + applied routes
  show security flow session source-nat-pool isp-a-pool           # list pinned sessions
  clear security flow session source-nat-pool isp-a-pool          # release them
  ```

  (The clear prints per-family cleared counts. In the local CLI,
  `... source-nat-pool isp-a-pool summary` gives a filtered count;
  the remote CLI's `summary` keyword shows the unfiltered table
  summary — a pre-existing remote-CLI behavior for all filters.)

  Cleared flows re-establish via the surviving uplink and match the
  new egress zone's rule-set/pool. The filter matches sessions whose
  TRANSLATED source lies in the named pool's address set (SNAT
  sessions only; pre-NAT tuples never match). An unknown pool name is
  a command error — never an empty (clear-all) filter. On an HA pair
  the filtered clear is forwarded to the peer with the SAME filter.
  Interface-mode SNAT bindings are not pool-named; clear those by
  uplink zone (`clear security flow session zone untrust-a`) instead.

Pool overlap caveat: membership is by translated address. If two
source pools overlap (itself a misconfiguration), a pool-filtered
clear can match sessions allocated from the other pool.

## Observability

- `show services ip-monitoring status` (local CLI, remote CLI, gRPC).
  Per-policy `Status:` is `FAIL`, `PASS`, or **`UNKNOWN`** — a policy
  whose probe has not produced a single result yet reads `UNKNOWN`, not
  `PASS` (#3761 H7). "No probe has run" is not "the uplink is healthy":
  reading `PASS` would mask exactly the startup/probe-outage window that
  needs an alert. Route-Action rows carry a per-route state:
  - `APPLIED` — live in both the kernel and userspace FIBs.
  - `PENDING` — desired (this policy won the prefix) but the actuation
    has not converged yet (or is failing, #3757).
  - `suppressed by policy <name>` — a resolvable candidate that lost
    winner resolution to a lower-metric (or lexicographically-earlier)
    policy for the same prefix (#3761 M10) — distinct from unresolved.
  - `unresolved (<reason>) — skipped` — an interface-typed candidate
    with no DHCP-learned next-hop (#1844/#3761 M9), reported with its
    routing-instance and tracked unit, not just the prefix.
- Prometheus: `xpf_ipmon_policy_failed{policy}`,
  `xpf_ipmon_policy_transitions_total{policy}`,
  `xpf_ipmon_routes_applied`, `xpf_ipmon_routes_desired`,
  `xpf_ipmon_unresolved_next_hops`,
  `xpf_ipmon_actuation_failures_total`.
  - `xpf_ipmon_routes_applied` counts routes **actually applied** — the
    last CONVERGED actuation's overlay live in the FIBs (#3761 H8), NOT
    the desired set. `xpf_ipmon_routes_desired` counts what the engine
    WANTS injected. A sustained `desired > applied` gap flags a failover
    that is desired but has not converged (a stuck FRR reload, snapshot
    publish, or FIB-generation bump — #3757).
  - `xpf_ipmon_unresolved_next_hops` counts interface-typed failover
    routes skipped for a missing DHCP gateway (#1844); non-zero during a
    failover means the backup uplink's lease is missing and its route is
    NOT injected.
  - `xpf_ipmon_actuation_failures_total` counts route-overlay actuations
    that did not converge — a hard FRR reload error, a snapshot-publish
    failure, an unconfirmed FIB-generation bump, or a bounded-timeout /
    shutdown abort (#3757/#3758/#4423). The engine retries autonomously
    (throttle-paced), so a steadily-climbing value — especially paired
    with a `desired > applied` gap — means ip-monitoring cannot commit
    its overlay and failover protection is degraded.
- Transitions log at Info; per-probe detail at Debug.

## HA model (chassis cluster)

Primary-only probing, scoped (plan §4.4): only probes that are (a)
referenced by an ip-monitoring policy or (b) bound via
`destination-interface`/`source-address` to a VIP-owned RETH interface
are gated — they run only on the node that is primary for the data RG
(uplink addresses are VRRP VIPs; a standby probe would fail
structurally). All other RPM probes keep run-everywhere behavior.
Overlay publication follows primaryship. The publish gate is
`IsLocalPrimaryAny()` (#3764): a node publishes the overlay while it is
primary for ANY data RG. Because probe HA gating is already per-RG (a
gated probe runs only on the node primary for its RETH's RG), a node
only ever genuinely FAILs the policies whose RG it owns, so
"publish-if-primary-for-any-RG" is precise: in a multi-data-RG cluster
with split primaryship (RG1 primary on node A, RG2 primary on node B),
node B publishes its RG2 failover route (the one it owns and detects as
failed) and node A publishes its RG1 route; a true standby (primary for
nothing) publishes nothing. This is COMPLETE for RETH-bound probes.

Pre-#3764 the gate keyed on primaryship of the LOWEST data RG only,
which suppressed the ENTIRE overlay on any node not primary for that
lowest RG — node B never injected the RG2 route it owned (a functional
failover MISS for RG2). With a single data RG (the common case)
`IsLocalPrimaryAny()` is identical to `IsLocalPrimary(lowestDataRG)`, so
there is zero regression.

Residual v1 coarseness (Layer 2, DEFERRED): an in-scope probe with NO
RETH binding falls back to the lowest data RG in `rpmProbeGatingRGs`, so
per-policy publish attribution is still not differentiated for such
unbound probes. The tracked refinement is a per-policy publish allow-set
(daemon resolves each policy → its probe's gating RG → `IsLocalPrimary`)
or a commit-check requiring HA-gated probes to bind a RETH; it rides a
later PR only if a split-RG deployment with unbound probes materializes.
The overlay is
runtime state and never syncs — on takeover the new primary publishes the
config baseline, runs a fresh probe cycle, and re-derives the overlay
from fresh results (at most one fast probe cycle of config-default
routing, and only on double fault).

## v1 limitations

- **DHCP-tracked next-hops (#1844, shipped).** A preferred-route
  next-hop may name a DHCP interface unit instead of a literal IP:

  ```
  set services ip-monitoring policy wan-failover then preferred-route route 0.0.0.0/0 next-hop ge-0/0/3.0
  ```

  The named unit must be configured with `family inet dhcp` (Junos
  configured name, `<ifd>.<unit>`; v4 destinations only; management
  interfaces rejected). "Management interface" is
  `config.IsManagementIfName` (#7515) — the SAME predicate the daemon uses
  to build the `vrf-mgmt` interface set and the networkd emitter uses to
  write the `KeepMaster=yes` stanza (#18597; it was `VRF=vrf-mgmt`). That agreement is the whole basis of the
  refusal: the lease is excluded from FRR by `collectDHCPRoutes` precisely
  BECAUSE the interface is in that set, so a next-hop through it could
  never resolve. The rule was previously restated verbatim at all three
  sites; it is a bare `fxp`/`fab`/`em` prefix today, so `fabric0` and
  `emu0` ARE management interfaces and are refused truthfully. Narrowing
  the class would change which DHCP routes FRR owns and is a deliberate
  behaviour decision, now a single edit in one place. Tunnel and loopback interfaces are rejected too
  — a DHCP client can never acquire a lease on one, so accepting it
  would only manufacture a permanently-unresolvable route. That test is
  a NAME CLASS, `IsTunnelOrLoopbackIfName`, not a raw prefix match
  (#6731): interface names are wildcard-authorable with no reservation
  on these prefixes, so `lo`/`st`/`fti`/`gr-`/`ip-` as bare prefixes
  also matched `login0`, `start0`, `ftime0` and `gr-eenwich` — ordinary
  data interfaces an operator may legitimately name and run a DHCP
  client on. Each namespace now uses the same rule the tree uses to
  RESOLVE a device in it: `st<N>` defers to `IsSecureTunnelIfName`
  (sharing its if_id range with `XFRMIfNameAndID`, so `st65536` — which
  yields no xfrmi — is a data interface); `lo<N>`/`fti<N>` require
  digits; `gr-`/`ip-` require a Junos port path. The injected route then tracks the unit's
  DHCP-learned gateway: the ipmon engine resolves it at every overlay
  computation, and lease events (first lease, gateway change on
  renewal, lease-record removal) re-actuate through the routes-only
  actuator. While the unit has no lease/gateway, the candidate is
  skipped BEFORE winner selection — a resolvable losing candidate for
  the same prefix wins instead — and surfaces in `show services
  ip-monitoring status` plus the `xpf_ipmon_unresolved_next_hops`
  gauge. During a DHCP re-acquisition window (T2 rebind failed, fresh
  DORA in progress) the last-known gateway is kept — deliberate parity
  with the AD-200 FRR DHCP default route in the same window. A manual
  `request dhcp client renew` removes the lease record first, so an
  active failover route is withdrawn and re-injected once the new
  lease lands.
- **DHCP uplink as primary fast-path uplink (updated by #7409).** The
  dataplane FIB baseline is config-derived — config statics, connected
  prefixes, the ip-rule leak mirror and the ip-monitoring overlay — and
  before #7409 it carried no kernel-learned routes at all, so a
  DHCP-learned default was invisible to the fast path and a static
  default was mandatory. #7409 adds a fifth source: `pkg/routing`
  `ImportLearnedRoutes` dumps the kernel tables xpf owns and feeds the
  unicast, gateway-bearing, learned routes (BGP/OSPF/IS-IS/RIP and the
  AD-200 DHCP default plus its RFC 3442 classless routes) into
  `buildRouteSnapshots`. A DHCP uplink therefore now works as a primary
  fast-path uplink without a static default.
  - **Gateway-link scope (#9512/#11389).** Learned IPv6 link-local next-hops
    and repeated ECMP gateways whose `LinkIndex` values identify distinct
    links carry `gateway@<netdev>` into the Rust FIB. This preserves separate
    egress legs for identical gateways on different uplinks; other
    global/IPv4 gateway inference remains unchanged. If a required interface
    name cannot be resolved, the importer declines the whole route rather than
    publishing an ambiguous ECMP set.
  - Same-prefix import is **preference-aware**: if the best configured
    route has preference 200 or better, the imported candidate is omitted.
    Otherwise both candidates are published and the Rust FIB selects the
    first live tier by preference. A live kernel-selected route at 200
    normally wins, while a live floating-static backup can still carry
    traffic if an earlier tier is unresolved (#11316).
  - For duplicate kernel-learned prefixes, the lowest Linux route metric
    (`RTA_PRIORITY`) wins before the helper stamps its fixed preference 200
    (#11388). This prevents gateway text ordering from selecting a worse
    metric; equal-metric candidates remain available.
  - It is **BOUNDED, and refuses rather than truncates (#8355).** A
    learned route serializes to ~113 bytes — stable to within 1.5% from
    one route to 500,000, which is what makes a route COUNT derivable
    from a byte budget at all. The binding constraint turned out not to
    be size: 500k routes are ~56 MiB, under the 64 MiB
    `MaxControlRequestBytes` ceiling, which admits ~595,000 routes. It
    is TIME. The control-socket deadline grants 3s plus 1s per MiB, so
    that publish would hold for **56 seconds** a socket the 1/s status
    poll, HA sync, session installs and forwarding sync all share.
    `learnedRoutePublishBudget` (10s) is the policy input and the route
    cap is *derived* from it through the same deadline constants, so a
    change to either moves the cap with it rather than leaving a number
    wearing the shape of a budget.
    Over the cap the import is **declined entirely**, not truncated. Both
    options leave some destinations on the `NoRoute` slow path. They
    differ in predictability: a bounded subset would be selected by
    emission sort order, so two prefixes to one peer land on opposite
    sides of the cut and fast-path eligibility becomes per-destination
    with no rule an operator can state. Declining is uniform and
    describable. The decline logs at WARN naming the count, the cap and
    the consequence, and increments a counter (`LearnedRouteCapHits`) so
    the state is readable without log scraping.
  - **What "on the `NoRoute` slow path" means, corrected by #9054 and
    re-owned by #9522.** This section used to say that neither option was an
    outage because the kernel still forwarded. #7480 had already made that
    premise false: a `NoRoute` frame is adjudicated against the #3110 unzoned
    egress sentinel, no zone-pair or `junos-global` permit can match it, and
    the DEFAULT action decides — so on a Junos-default deny box the frame was
    **dropped**. #9054 restored the pre-#7480 slow-path delegation while the
    cap flag was set, but that made every kernel-routable destination the
    helper did not import eligible for transit with no zone policy, session,
    NAT or screen. That unowned, permitted-by-absence path is #9522.
  - **#9522 owns the fail-closed disposition.** The snapshot still carries
    `learned_route_import_capped`, and the helper still reports
    `xpf_learned_route_import_capped` while its live workers serve that state.
    But the NoRoute arm now adjudicates capped frames exactly as uncapped ones:
    a deny is downgraded to `PolicyDenied`, dropped, and counted by
    `xpf_policy_denies_total`; only a policy `Permit` result keeps the normal
    slow-path delegation. The cap-build counter
    `xpf_learned_route_cap_hits_total` remains cumulative and is distinct from
    the live capped gauge.
  - The snapshot protocol moved to **27** because a v26 helper receiving the
    same `learned_route_import_capped:true` bytes would still delegate while a
    v27 helper adjudicates. Exact equality therefore REFUSES the mixed pairing
    instead of silently preserving the #9054 bypass. Until a complete,
    ordering-safe kernel-assisted or chunked-import design exists, this
    fail-closed behavior is the owned bound.
  - It **narrows a window rather than closing it.** #7437 added the
    rtnetlink route listener (`pkg/daemon/daemon_route_listener.go`), so
    a kernel route change now drives a republish on its own — the
    sentence that used to stand here, "there is no kernel route-event
    subscription", described the tree before that landed. The window
    survives anyway because the listener MARKS and the republish is
    coalesced (debounce 1s / throttle 3s), so a route learned between two
    pushes is still absent from the helper FIB until the next one, and
    traffic for it still takes the `NoRoute` slow-path reinject in the
    meantime. Watch
    `xpf_userspace_binding_slow_path_no_route_packets_total`: a
    sustained non-zero rate is the helper FIB disagreeing with the
    kernel FIB.
  - #1844 remains what makes a DHCP uplink usable as the *failover
    target* (the overlay carries the resolved next-hop into both FRR and
    the snapshot); that path is unchanged and still takes precedence
    over an imported route for the same prefix.
- Failover actuation is a differential frr-reload + one snapshot push
  per debounce window; detection time (probe interval × threshold)
  dominates end-to-end failover latency.
- **Consistency + autonomous self-heal (#3757).** The actuator's two
  consumers commit together or not at all: the FRR reload runs FIRST,
  and a HARD FRR reload failure (the manager's "nothing converged"
  outcome) ABORTS the actuation before the userspace snapshot is
  published — so the kernel FIB and the dataplane FIB never diverge into
  a split-brain (kernel on the old route, dataplane on the failover
  route). A degraded reload (#1880, additive `vtysh -f` applied) is
  treated as success because the new routes are already live in the
  kernel. On any consumer failure (FRR reload, snapshot publish, or the
  FIB-generation bump) the engine keeps the overlay **dirty** and
  retries on the next throttle-paced sweep until it converges — recovery
  is autonomous and does not wait for an unrelated commit, lease, or
  probe transition. The dirty bit clears only after a fully consistent
  actuation, and a change that lands mid-actuation is preserved
  (last-writer-wins). The manager's cached desired overlay
  (`m.routeOverlay`, read by every full snapshot build) is advanced
  **only after `apply_snapshot` succeeds** (#3760, mutate-after-success
  like #3766/#3742): a rejected publish leaves the cache at the
  last-applied overlay, so the retry above rebuilds the same routes, sees
  a content-hash mismatch against the still-old published snapshot, and
  re-publishes — the cache never records an overlay the dataplane never
  accepted, and a full apply during the dirty window rebuilds routes that
  match what is actually live rather than the failed target.
- **Non-blocking shutdown (#3758).** The actuator is optional
  infrastructure and must never wedge daemon shutdown. It runs from the
  engine's single run-loop goroutine, which can only observe the stop
  signal *after* the synchronous actuator returns — so a blocked
  actuation (waiting on the apply semaphore held by an unrelated apply,
  or on a wedged FRR reload) would otherwise hold shutdown hostage.
  `ipmon.Stop()` cancels the engine's actuation context **before** it
  waits for the run loop to exit; the actuator threads that context into
  `applySem.Acquire`, so a shutdown aborts the wait promptly. A
  cancelled actuation returns "not converged" **without** touching FRR or
  the userspace snapshot (no half-actuation): if the daemon is still up
  the engine keeps the overlay dirty and re-actuates on the next sweep,
  and if it is shutting down the run loop reaches its stop case at once.
- **Per-cycle transition evaluation (#2527).** An RPM test's pass/fail
  status is a per-test aggregate, evaluated once across the whole probe
  set (`probe-count` probes per cycle), Junos ip-monitoring style. The
  successive-loss threshold is applied during the cycle but the test
  transitions **at most once per cycle** — the sensor edge that drives
  static-route preference fires after the full cycle completes, never
  per probe. A single transient mid-cycle success therefore cannot flip
  the test fail→pass→fail and flap the route tables within one cycle;
  the consecutive-loss counter still carries across cycle boundaries, so
  a `threshold` larger than `probe-count` trips on the cycle where the
  running run finally crosses the bar. Coarser per-probe
  `ping_probe_failed` events still fire per lost probe (eventengine
  signal only; they do not actuate routes).
