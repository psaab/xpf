# xpf architecture

xpf is a Junos-style stateful firewall that replicates Juniper vSRX
capabilities. It has two halves:

- A **Go control plane** (`xpfd`) that compiles Junos configuration,
  manages sessions, drives HA, programs routing, and serves the CLI and
  APIs.
- A **Rust AF_XDP userspace dataplane** (`xpf-userspace-dp`) that is the
  only runtime packet-forwarding path.

## Dataplane: the runtime forwarding path

> Dataplane notice (#1373, complete): the eBPF dataplane retirement is
> done. The Rust AF_XDP userspace dataplane is the only runtime
> forwarding path. Explicit `system dataplane-type ebpf` is hard-rejected
> at commit (`ErrEBPFDataplaneRetired`) and at runtime
> (`ErrEBPFBackendRetired`); use `set system dataplane-type userspace`, or
> omit the knob for the default. The legacy BPF source (`bpf/xdp/*.c`,
> `bpf/tc/*.c`) was deleted in #1476; the only retained eBPF artifacts are
> the userspace XDP shim (`userspace-xdp/`) and the shared
> `bpf/headers/*.h` map/struct bootstrap.

A Rust forwarding engine receives packets via AF_XDP sockets and
processes them in userspace. A Rust XDP shim stamps metadata, redirects
transit traffic into AF_XDP, and hands proven local/control traffic back
to the kernel. If helper/XSK forwarding is degraded, non-local transit
fails closed in both compat and strict modes instead of bypassing
policy, NAT, or conntrack.

```
NIC → XDP shim (redirect transit, pass local/control, drop degraded transit)
    → AF_XDP socket
    → Rust worker thread (session → policy → NAT → FIB → TX)
    → AF_XDP TX ring → NIC
```

- **Per-worker architecture**: one worker per queue shard, with
  session/NAT/policy/FIB handled in Rust.
- **AF_XDP fast path**: supports both copy and zero-copy modes depending
  on driver/path behavior.
- **Kernel pass-through**: cpumap-assisted delivery keeps local/kernel-owned
  traffic out of the AF_XDP fast path.
- **Fail-closed admission**: unsupported userspace configs are gated or
  fail closed rather than bypassing policy, NAT, or conntrack.
- **Degraded mode**: when helper/XSK forwarding is unavailable, the shim
  keeps non-local transit out of the kernel forwarding path, passes only
  proven local/control traffic, and drops degraded transit.

The parser still *accepts* the `ebpf` token so that
`load merge`/`load override` of a pre-retirement config does not
syntax-error during a rolling upgrade — but `commit check` then fails
with the retirement error, and the remediation is
`set system dataplane-type userspace`. If a persisted config still names
`ebpf` on startup, the daemon runs in config-only mode until the operator
updates it.

To tune the userspace dataplane:

```junos
system {
    dataplane {
        binary /usr/local/sbin/xpf-userspace-dp;
        workers 6;
        ring-entries 8192;
    }
}
```

See [`userspace-dataplane-architecture.md`](userspace-dataplane-architecture.md)
for the full architecture and [`userspace-debug-map.md`](userspace-debug-map.md)
for the active debugging map. The current admission boundary is tracked
in [`userspace-dataplane-gaps.md`](userspace-dataplane-gaps.md).

### Historical note: the retired eBPF dataplane

The original dataplane ran in-kernel using 14 BPF programs chained via
tail calls (XDP ingress `main → screen → zone → conntrack → policy →
nat → nat64 → forward`; TC egress `main → screen_egress → conntrack →
nat → forward`) and reached 25+ Gbps on native XDP (mlx5, i40e, ice).
That source (`bpf/xdp/*.c`, `bpf/tc/*.c`) was deleted in #1476; the
pipeline is preserved only in git history (`git log -- bpf/xdp/ bpf/tc/`).
It is no longer a selectable backend.

> Legacy C/Go DPDK dataplane retired in #1525: the `dpdk_worker/` C tree
> and `pkg/dataplane/dpdk/` Go manager were removed in #1527/#1528.
> `userspace-dp/src/pktio/dpdk.rs` provides an optional compile-time
> (`--features dpdk`) Phase-1 `PktIo` seam with zero default dependencies.

## Key design patterns

- **Go control plane** handles config compilation, session management
  (expiry itself is owned by the Rust helper's per-worker expiry; the
  retired Go conntrack GC was deleted in #17155), management
  APIs, HA cluster, and routing.
- **Rust AF_XDP userspace dataplane** owns the only packet-forwarding path.
- **Retained eBPF surface** is the userspace XDP shim (`userspace-xdp/`)
  plus the shared `bpf/headers/*.h` map/struct bootstrap — not a
  forwarding backend.
- **Userspace AF_XDP shim** (`userspace-xdp/src/lib.rs`): per-CPU binding
  arrays steer packets from native XDP to userspace queues.
- **Dual session entries** (forward + reverse) in the shared conntrack
  hash map back HA session-sync.
- **Three-phase config compilation**: Junos AST → typed Go structs →
  userspace-dp control messages (no eBPF map writes after #1476).
- **FRR-managed routing**: all routes (static, DHCP, per-VRF) live in a
  managed section in `/etc/frr/frr.conf`.
- **Full interface management**: xpfd owns ALL interfaces on the firewall
  — renames them via `.link` files, configures addresses/DHCP via
  `.network` files, and brings down unconfigured interfaces.

## Command trees (two-SSOT split, #1319)

`pkg/cmdtree/tree.go` is the single source of truth for the
**operational** tree (`run`/`show`/`clear`/`request`/…): tab completion
and `?` help across local CLI, remote CLI, and gRPC. The **config-mode
`set`/`delete`/`show`/`edit` grammar** (structural completion, flat-set
token grouping, value-slot `?` completion, and commit-check typed-leaf
validation) is owned by `config.setSchema` in `pkg/config/schema.go`
(completion helpers in `pkg/config/schema_complete.go`) plus
`config.SchemaValidate` in `pkg/config/schema_walk.go` — NOT cmdtree.
Config-mode completers route `set` paths through
`config.CompleteSetPathWithValues`. Add a config-mode typed leaf by editing
`setSchema` (see [`config-schema.md`](config-schema.md)); add an operational
command by editing cmdtree.

## APIs

- **gRPC** on `127.0.0.1:50051` — 48+ RPCs (config, sessions, stats,
  routes, IPsec, DHCP, cluster). The loopback listener (`Server.Run`) serves
  the full service and is per-principal authorized server-side since #5278: a
  `stats.Handler` resolves the connection's peer UID at connection setup and
  unary+stream interceptors evaluate the caller's `system login` class (shared
  `pkg/authz` decision) before any handler runs; unmapped methods default-deny.
- **Cluster fabric gRPC listener** (`Server.RunFabricListener`) — in
  cluster mode xpfd binds a second gRPC listener on the sync/fabric IP
  (`<fabric-ip>:50051`) so a node can proxy monitor requests to its peer
  over the fabric link. This is the **only** network-exposed gRPC surface,
  so it is **fail-closed** (#4122): a default-deny allowlist interceptor
  pair (`fabricAllowlistUnaryInterceptor` / `fabricAllowlistStreamInterceptor`
  in `pkg/grpcapi/server.go`) serves **only** the RPCs a node actually
  proxies to its peer — `GetStatus`, `GetSessions`, `GetSessionSummary`,
  `GetZonePairSummary`, `ShowText`, `ClearSessions` (unary) and
  `MonitorInterface` (stream). Every other method (Commit, Delete,
  Rollback, the config-mode surface) returns `PermissionDenied`.
  `SystemAction` multiplexes fabric-safe cross-node cluster-failover with
  destructive node actions under one method, so it is gated by request
  action (`isFabricSafeSystemAction`): only the two proxied cross-node
  forms (`cluster-failover-data:node<N>`, `cluster-failover:<rg>:node<N>`)
  pass; `zeroize`/`reboot`/`halt`/`power-off` are denied on the fabric.
  On top of the allowlist, the fabric listener also **authenticates** the
  caller with the control-link PSK (#4107, `fabricAuthUnaryInterceptor` /
  `fabricAuthStreamInterceptor` in `pkg/grpcapi/fabric_auth.go`, chained
  BEFORE the allowlist). When `set chassis cluster authentication-key <key>`
  bearer token (`HMAC-SHA256(PSK, domain‖method‖SHA-256(deterministic
  protobuf request)‖window)`, 30 s window ±1 for skew) in the
  `xpf-fabric-auth` metadata header, verified constant-time. The local node
  attaches it on `dialPeer` via `fabricAuthCreds`. **Both**
  fabric dialers attach the token: the daemon's own `Server.dialPeer`
  (`server_diag.go`) and the in-process operator CLI's peer dialer
  (`pkg/cli` `dialPeer`, which reaches the peer directly for cluster-wide
  `show`/`clear`/`request chassis cluster` proxying) — the latter builds
  the credential from the same live control-link PSK via the shared
  `grpcapi.NewFabricAuthCreds` helper (#5324). Before #5324 the CLI dialer
  used insecure creds only, so enabling the fabric PSK silently broke CLI
  peer observability/role control with `Unauthenticated` once the guard
  armed. This closes the gap where any host on the shared control segment
  could invoke the allowlisted
  read/monitor/`ClearSessions`/cross-node-failover RPCs with no credential.
  **Wall-clock skew past the accept band is DIAGNOSED, not tolerated
  (#6708).** Because the token is time-windowed, more than ~60–90 s of skew
  makes every cross-node fabric RPC fail `Unauthenticated` — permanently,
  since skew does not self-correct without NTP — while VRRP, forwarding and
  failover keep working, so the cluster looks healthy and every cross-node
  query returns LOCAL-ONLY. The accept band is deliberately NOT widened: it
  bounds replay of an identical unary request and any request on a stream
  (whose body cannot be bound at auth time). #10709 binds each unary token to
  the deterministic protobuf request digest, so a captured
  `ClearSessions{filter A}` / `failover rg1` token cannot authorize a different
  filter or RG. A bounded, throttled scan on the reject path measures the
  token that verifies under an accepted key at another window — an
  authenticated measurement, since only a key holder can produce one — so the
  rejection names the clock and the remedy, and `show chassis cluster status`
  carries the skew. A forged token or a genuine PSK mismatch reports no skew,
  so an authentication fault is never mislabelled as a clock fault. Before the
  break, each node also MEASURES the peer's wall clock over the authenticated
  heartbeat (#18585: an `XPFT` body section, read only from admitted frames):
  `show chassis cluster status` prints the offset, an alarm raises at 10 s,
  and `request chassis cluster failover ... node <peer>` refuses up front at
  60 s with the number and the remedy. That is visibility only — the accept
  band and the signing time are unchanged. Dual-accept
  on a keyed fabric listener is deliberately tiered (#11487): during rollout,
  tokenless grace applies only to read-only calls (`GetStatus`, session views,
  safe `ShowText` and `MonitorInterface`). `ClearSessions` and the admitted
  `SystemAction` verbs — cross-node failover and persistent-NAT clear — always
  require a valid token, even before the downgrade guard arms. Once armed, the
  guard rejects every tokenless call. **Enforcement arms off EITHER a prior
  valid fabric token OR the heartbeat authenticating the peer**
  (`Manager.HeartbeatPeerAuthSeen`): the heartbeat flows continuously (~200ms),
  so after a keyed node restarts the guard arms within one interval instead of
  waiting for the next on-demand fabric RPC. In a rolling upgrade the
  not-yet-keyed peer signs neither channel, so the read-only grace still holds.
  An unkeyed fabric listener is GetStatus-only (#10698). (Residual: a >30s
  wall-clock skew between nodes exceeds the ±1-window token tolerance and fails
  cross-node fabric RPCs `Unauthenticated` until corrected — an operational NTP
  fault, not a bug.) The
  interceptors are installed on the fabric listener only; the loopback
  listener keeps the full service. The **same PSK** authenticates the
  heartbeat (#4326); it shares the `chassis cluster authentication-key`
  leaf and reuses the dual-accept posture. **The PSK is no longer optional
  in practice (#6611):** because the heartbeat and session-sync channels retain
  unauthenticated compatibility when unkeyed while fabric serves only GetStatus,
  an unkeyed cluster runs those control channels unauthenticated. Every config
  this repository shipped used to be unkeyed, so the enforcing branches were
  never exercised. `validateClusterAuthKeyStrict` now hard-rejects an unkeyed
  `chassis cluster` on the STRICT compile path and warns on tolerant load /
  peer-sync (#1960 no-brick: an in-place-upgraded unkeyed cluster keeps its
  config DB, still boots, and is keyed on its next commit), and every
  reference/test config sets a key. Strict is every caller of `compileTreeStrict`,
  not just the operator commit: `daemon.bootstrapFromFile` (the UNATTENDED
  first-boot import, where a reject leaves the node with NO active config) and
  `configstore.CheckText` (`xpfd check-config`, behind xpf-deploy and
  the day-0 loader) also refuse — so provisioning a NEW node fails
  closed, and the migration has a required order: key the running
  cluster first, then re-provision. `pkg/eventengine` remediation is
  strict too, so on a leniently-booted unkeyed cluster every
  `change-configuration` policy silently fails until it is keyed. Note also that session sync fixes a
  connection's auth state at connect and committing the key does not
  restart cluster comms, so an established stream stays unauthenticated
  until a daemon restart (#6628); config-sync used to carry the PSK in
  the clear over that HMAC-only link, but since #6629 the config-sync
  payload is sealed per connection (against a passive observer), and on an authenticated connection
  there is no cleartext fallback at all (#15041) — the key must still be
  provisioned out-of-band, as bootstrap trust for the first still-unkeyed
  (active-MITM-open) connection, not because a same-vintage push would
  expose it in cleartext; against a pre-#6629 peer the push still falls
  back to cleartext under the latched `Config cleartext` alarm
  (#6629; rotate the PSK once the mixed-version window closes); and rotation has no key overlap, making a
  mismatch a ~1s dual-master window rather than an auth hiccup (#6630).
  Operator guidance — generation, distribution, rolling rollout with the
  required restart, rotation — is in `pkg/cluster/README.md` →
  "Operating the control-link PSK (#6611)". The stronger residuals —
  removing the remaining identical-request / stream replay horizon (mTLS with
  per-node certs and stream request binding or a nonce challenge) and giving
  the session-sync stream as a whole CONFIDENTIALITY beyond the sealed
  config-sync payload (it remains HMAC-authenticated but not encrypted,
  apart from that payload) — remain deferred (see `pkg/cluster/README.md`).
  - **No allowlisted RPC may render a configured secret (#6532).** Being on
    this allowlist means being reachable from the peer chassis over the
    fabric IP, so the usual "loopback only" mitigation does not apply to
    anything listed above. `ShowText{Topic:"snmp"}` rendered the SNMPv1/v2c
    community — the v1/v2c authenticator — in cleartext there long after the
    REST (#5315) and CLI (#4111) siblings were hardened. The property is now
    asserted across the surface as a whole by
    `pkg/grpcapi/server_fabric_secret_render_6532_test.go`, which stages a
    config carrying every secret leaf in the redaction SSOT
    (`pkg/config/ast_redact.go` `secretIndices`), drives every allowlisted
    RPC and scans the rendered responses. The method set is **enumerated**
    from the live allowlist maps plus the method names the interceptor
    source special-cases, so allowlisting a new RPC fails the completeness
    gate until it is audited; the ShowText topic set is likewise derived
    from the dispatcher source. The structural reason the sweep finds only
    one class of leak is that every operator secret except the SNMP
    community is a `config.Secret`, whose `String()` masks it under
    `%s`/`%v`/`%q`/`%x` (#2053) — the community is a plain string because it
    is the `Communities` map key. `TestGRPCAPINeverUnwrapsSecretCleartext`
    asserts two things are absent here: any selection named `Reveal` (the
    cleartext accessor), and any **one-argument call** handed a
    Secret-bearing field. The second deliberately ignores the callee —
    matching conversion shapes (`string`, `(string)`, `[]byte`,
    `[](byte)`, …) failed across four review rounds because a conversion's
    callee is a type expression with open grammar, and `type Clear string;
    Clear(x.PSK)` unwraps the secret just as well. One argument is the line
    because the safe idiom `fmt.Fprintf(buf, "%s", x.PSK)` is
    multi-argument and redacts correctly.
    **This guard is syntactic and has a ceiling**, stated on the test
    itself: it fires where a field is NAMED, so it cannot follow a value
    into a local, a parameter, a helper return, an out-of-package field, or
    a multi-argument handoff, nor see `append`/`copy`/ranging/reflection.
    Closing those needs `go/types` resolution, or inverting to an
    explicit-allowlist over all 42 conversions in the package. The clean
    structural fix is upstream — making `config.Secret` a struct instead of
    a named string type would make `string(s)` fail to **compile** and
    collapse the whole shape space to the single accessor — but that is a
    `pkg/config`-wide change (`Secret` is comparable and used as a map key)
    and belongs in its own issue.
    Two companion meta-tests feed the scanner and the field harvest
    synthetic sources and assert each REPORTS every shape it claims. They
    are load-bearing, not decorative: an all-clear from a broken check is
    indistinguishable from an all-clear from a clean package, and this
    check has twice shipped blind while the suite stayed green.
- **HTTP REST** on `127.0.0.1:8080` — health, Prometheus `/metrics`,
  config endpoints, full gRPC parity.
  - **The two redaction SURFACES must agree, and the agreement is asserted
    rather than assumed (#8258).** Every operator secret is rendered by two
    independent routes: the TYPED route (the compiled `*config.Config`
    JSON/REST/gRPC surface), where a secret field is declared as the `Secret`
    type and `Secret.MarshalJSON` redacts automatically; and the AST route
    (`show configuration`, the gRPC config RPCs, the on-box CLI), where
    `secretIndices` matches keywords in a flattened `[]string` path. The typed
    route is SELF-MAINTAINING — one type annotation covers a new field — and
    the AST route is HAND-MAINTAINED, so a fix on the typed side exerts no
    pressure on the AST side. That asymmetry is why `archive-sites ... password`
    still rendered in full on the AST surface (#7511) after #7510 had fixed the
    typed one, and why the same story played out for `feed-server hostname` in
    the sibling URL pass (#8104).
    `pkg/config/ast_secret_redaction_census_8258_test.go` closes it with an
    agreement predicate: **a leaf is secret-bearing iff the typed route redacts
    its field as a `Secret`.** An unmapped field fails, and each mapped leaf is
    verified by planting a secret and rendering all four AST formats.

    The population has TWO routes, and the second was found by #8258's own
    starting point 3 after the first had shipped. A field redacts on the typed
    surface either because it is DECLARED `Secret` — enumerated by reflection
    over the compiled `Config`, in
    `ast_secret_redaction_census_8258_test.go` — or because it is CONVERTED to
    `Secret` at marshal time, which reflection cannot see because the field's
    type is still `string`. `SNMPCommunity.Name` is the live instance: a plain
    string wrapped as `Secret(c.Name)` inside `MarshalJSON`, and
    the SNMP v1/v2c community string is the v1/v2c authenticator. That route is
    enumerated with `go/ast` in
    `ast_secret_coercion_census_8258_test.go` — a conversion inside a method is
    a syntactic fact, so it is extracted rather than pattern-matched. Both
    censuses feed ONE map, so a leaf enrolled by either route gets the same
    behavioural verdict.

    The general lesson is #8104's own, arriving from the other direction: that
    census warns that defining a set as "things that call X" is a claim that X
    is the only route to the behaviour. Defining a set as "things whose TYPE is
    X" is the same claim, and a conversion is a route the type does not record.
    The sibling census for URL-shaped leaves (redacted by transform, not
    replacement) is `pkg/config/ast_url_redaction_census_8104_test.go`.
  - **Listener lifecycle is all-or-nothing (#5058).** `Server.Run` may
    serve both an HTTP and (with `web-management https` + a self-signed
    cert) an HTTPS listener; the two form ONE lifecycle. Run binds both
    listeners synchronously up front, so a bind failure on either closes
    whichever already bound and returns before anything serves. Once both
    are serving, any terminal serve error OR context cancellation shuts
    down BOTH servers and joins BOTH serve goroutines before Run returns.
    A single-listener failure therefore never leaves the sibling serving
    an orphaned management socket the daemon can no longer reach to close.
  - **Off-loopback bind requires api-auth (#4047).** The REST/config API
    serves the mutating endpoints (`config set/delete/commit/commit-confirmed/
    rollback/load/activate`, `system/action`) with **no** auth middleware
    unless `system services web-management api-auth {user … | api-key …}`
    is configured (`pkg/api/server.go` wires the middleware only when
    `cfg.Auth != nil`). The default loopback bind is safe; a
    `web-management http|https interface <mgmt-if>` stanza rebinds the API
    to a routable address, so binding off-loopback **without** api-auth would
    expose every mutating config RPC to the network. This is now closed at
    two layers: (A) a **commit-time hard-reject**
    (`validateWebManagementAuthStrict`, `pkg/config/compiler.go`) refuses a
    new config that binds off-loopback without api-auth (downgraded to a
    warning on the tolerant load / peer-sync path so an already-persisted
    config still boots — #1960); and (B) a **runtime fail-safe clamp**
    (`clampBindToLoopback` in `pkg/daemon`, applied in `resolveAPIBinds` /
    `daemon_run.go`) that, when the resolved bind is non-loopback and
    `apiCfg.Auth == nil`, pulls the bind back to a same-family loopback
    (`127.0.0.1` for IPv4, `::1` for IPv6, port preserved) and WARNs — so a
    leniently-loaded vulnerable config comes up on loopback (console/SSH remain
    the lifeline) instead of exposed. This clamp runs **unconditionally on every
    startup path** — `resolveAPIBinds` derives the bind/auth from the
    web-management stanza (if any) and then always applies the clamp, so it also
    covers a `--api-addr <routable>` flag with **no** `system services
    web-management` block at all (#5127). Before #5127 the clamp lived inside the
    web-management block and that flag path bound the mutating API off-loopback
    unauthenticated. The non-loopback test (`hostIsLoopback`) treats the Go
    wildcard spelling `:port`/`[::]:port` (an empty or unspecified host after
    `SplitHostPort`) and any unparseable host as **non-loopback** so
    `--api-addr :8080` with no api-auth is clamped, not left listening on every
    interface (#4903); only a genuine loopback IP or the literal `localhost` is
    exempt. The bind
    address is built with `net.JoinHostPort` so an IPv6 mgmt address is bracketed
    and both the clamp and `net.Listen` parse it. Adding api-auth and recommitting
    restores the off-loopback bind. HTTPS is covered by the same rule
    (transport encryption without authentication still lets any reachable
    client mutate config).
  - **Empty api-auth secret is not a credential (#5636).** A quoted-empty
    Basic password (`api-auth user <n> password ""`) or empty api-key
    (`api-key ""`) parses as a real credential row. Before the fix the
    #4047 gate counted it as a valid auth method (so an off-loopback bind
    was accepted), `daemon_run.go` wired the empty secret into the runtime
    `AuthConfig`, and the middleware's constant-time compare matched a
    request presenting `username:` (empty password) or an empty
    `Bearer `/X-API-Key token — an authentication bypass on an off-loopback
    bind. This is now closed at three layers: (1) a **commit-time
    hard-reject** (`validateAPIAuthNoEmptySecretsStrict`,
    `pkg/config/compiler.go`) refuses any api-auth stanza carrying an empty
    secret (downgraded to a warning on the tolerant load / peer-sync path so
    an already-persisted config still boots — #1960), and the #4047 gate's
    "authenticated" predicate (`apiAuthHasUsableCredential`) now counts only
    NON-empty credentials; (2) **runtime wiring** (`daemon_run.go`) drops
    empty passwords / api-keys and leaves `apiCfg.Auth` nil when nothing
    usable survives, so the part-B clamp still pulls a leniently-loaded
    off-loopback bind back to loopback; and (3) the **middleware**
    (`pkg/api/auth.go`) treats an empty configured secret as no valid
    credential (`checkAuthorization` requires `expected != ""`,
    `constantTimeAPIKeyMatch` skips an empty configured key) — the
    constant-time compare still runs unconditionally, so the #4157
    known/unknown-user timing profile is preserved.
  - **`/metrics` posture (#4162).** Authentication policy is owned by each
    enabled HTTP or HTTPS listener, using that listener's configured/effective
    `cfg.Addr` or `cfg.HTTPSAddr`; it is never inferred from the request host,
    forwarded headers, URL, or the sibling listener. With API auth configured,
    `/metrics` is unauthenticated only on a literal IPv4/IPv6 loopback bind
    (the standard Prometheus posture). Every routable, wildcard, hostname,
    malformed, or otherwise unprovable bind fails closed and requires the same
    Basic, Bearer, or API-key credentials as every other protected endpoint.
    `/health` remains exempt. With `cfg.Auth == nil`, no auth wrapper is
    installed on either listener, so both use the shared base mux unchanged.
  - **Loopback `/metrics` opt-in gate (#16072).** The loopback exemption
    above is open to any local UID. An operator who runs untrusted local
    workloads can close it with `set system services web-management
    api-auth metrics-require-auth`: loopback `/metrics` then requires a
    valid api-auth credential (Basic, Bearer, or X-API-Key — the local
    Prometheus scraper presents one), while `/health` stays exempt and the
    default posture is unchanged. The gate intent lives independently
    of the credential snapshot, so it survives credential filtering:
    if every credential expires or is filtered out (restart, tolerant
    load, HA sync), loopback `/metrics` fails closed (401) instead of
    reopening, while `/health` stays exempt. It publishes through the
    same live swap discipline as a credential change (addition
    immediately, removal only once every live leg is named by the
    committed config; a retired leg only ever tightens). Strict commit
    also rejects the leaf without a usable api-auth credential.
  - **Cross-site mutation guard (CSRF, #5055).** HTTP Basic auth is an
    *ambient* browser credential (`WWW-Authenticate: Basic`) — once a browser
    is challenged it reattaches the cached credentials to every request to the
    origin, including a cross-site `fetch(...,{credentials:'include'})` or a
    cross-site `<form>` POST. The same-origin policy blocks *reading* the
    response but not *sending* the side-effecting request, so a malicious page
    could drive a credentialed state change. `mutationCrossSiteGuard`
    (`pkg/api/crosssite.go`) wraps the mux BEFORE the auth gate and rejects
    any non-safe-method request (403) that shows cross-site provenance:
    `Sec-Fetch-Site: cross-site|same-site`, an `Origin`/`Referer` whose
    host:port differs from the target, or a CORS "simple" form content type
    (`application/x-www-form-urlencoded` / `multipart/form-data` /
    `text/plain`). A same-origin management-UI request (Sec-Fetch-Site
    same-origin / none, matching Origin, `application/json`) and a programmatic
    client (curl/CLI/scraper — none of those headers, `application/json` or an
    empty body) both pass. Header-based API-key/Bearer clients are unaffected —
    a cross-site page cannot set `Authorization: Bearer` / `X-API-Key`. The
    guard applies whether or not api-auth is configured.
  - The seven `xpf_sessions_*` aggregate gauges are backed by a full walk
    of the shared v4+v6 conntrack tables (up to ~10M entries). That walk is
    served from a short-TTL (`sessionGaugeTTL`, 3s), singleflight-coalesced
    cache, so the walk rate is capped at ≤1 per TTL regardless of scrape
    frequency or concurrency — a tight-loop or unauthenticated scraper
    cannot amplify the O(sessions) scan. Normal scrape intervals (15-60s)
    always land outside the window and see fresh counts. `/metrics` is also
    registered with `promhttp.HandlerOpts{Timeout, MaxRequestsInFlight}` to
    bound slow/concurrent scrapes.
- **CLI** — interactive Junos-style with tab completion, `?` help, pipe
  filters (`| match`, `| count`, `| except`).
- **Remote CLI** — the `cli` binary connects via gRPC with full tab/`?`
  parity.

## Code layout

| Path | Description |
|------|-------------|
| `bpf/headers/*.h` | Retained C ABI mirror (common/conntrack/maps only; helpers/nat/trace deleted in #17146) read by the shim build (`MAX_INTERFACES`) and Go/Rust parity tests; not compiled. The legacy `bpf/xdp/*.c` and `bpf/tc/*.c` source were deleted in #1476 |
| `userspace-xdp/` | Retained Rust XDP shim that redirects packets into the AF_XDP userspace runtime |
| `userspace-dp/` | Rust AF_XDP userspace dataplane binary |
| `proto/xpf/v1/` | Protobuf service definition |
| `cmd/cli/` | Remote Junos-style CLI client binary (connects via gRPC) |
| `cmd/shim-manifest/` | Build tool recomputing the userspace-xdp source-to-object freshness manifest (#4977) |
| `cmd/shimverify/` | Build-time kernel BPF verifier gate for userspace-xdp shim candidate objects (#1864) |
| `cmd/xpf-cni/` | Spec-compliant Kubernetes CNI plugin (`ADD`/`DEL`/`CHECK`/`VERSION`); `memif` is rejected (#20037), userspace `veth` attach fails closed until AF_PACKET pod RX forwarding and gateway ARP/ND are wired (#19980), and DaemonSet conflist activation/readiness gates on `GET /api/v1/cni/capabilities` (#20622) |
| `cmd/trafficgen/` | Self-validating multi-backend packet generator and counting sink CLI with HDR latency histograms |
| `cmd/tsswarm/` | Multi-peer Tailscale fleet load/fairness benchmark and counting-sink CLI (#19578) |
| `cmd/xpfd/` | Firewall control-plane daemon main binary |
| `pkg/api/` | HTTP REST API (`127.0.0.1:8080`) + Prometheus collector |
| `pkg/appid/` | Application identification runtime mapping Junos `applications` / `application-set` definitions |
| `pkg/argforms/` | Surface-neutral reconstruction of argument-bearing operational commands for authorization (#17179) |
| `pkg/authz/` | Server-side principal derivation and authorization shared by REST and gRPC local control-plane surfaces (#5278/#5561) |
| `pkg/bmp/` | Hardened RFC 7854 BGP Monitoring Protocol receiver and per-peer Adj-RIB-In provenance tracker (#19579) |
| `pkg/bootstrapshow/` | Day-0 / bootstrap config-import outcome renderer and status vocabulary (#4184) |
| `pkg/cli/` | Interactive Junos-style CLI |
| `pkg/client/` | Public typed Go REST client SDK with RFC 9110 ETag/If-Match concurrency, ephemeral RIB leases, and SSE streaming (#19589) |
| `pkg/cliterm/` | Shared CLI terminal, pipe-filter, history, and operational show-argument grammar helpers (#17225) |
| `pkg/clockskew/` | NTP clock-skew sampling and monitoring for clustered fabric RPC authentication |
| `pkg/cluster/` | Chassis cluster HA (state machine, session sync, config sync, IPsec tunnel re-init sync) |
| `pkg/clusterfailover/` | Cross-node failover proxy deadline and budget helpers (#15081) |
| `pkg/cmdtree/` | Single source of truth for the operational CLI command tree |
| `pkg/coalesce/` | Debounced, throttled, dirty-bit actuation loop (#7437) |
| `pkg/config/` | Junos parser, AST, typed config, schema validation, compiler |
| `pkg/configstore/` | Candidate/active/commit/rollback, atomic DB persistence, JSONL audit journal |
| `pkg/daemon/` | Daemon lifecycle, TTY detection, signal handling, reconciliation, interface management |
| `pkg/dataplane/` | Runtime contracts (`Manager.LoadUserspaceShim` + accessors), retained userspace shim embed/loader (`loader_userspace_shim.go`), eBPF/DPDK retirement-error sentinels (#1476/#1525) |
| `pkg/dataplane/userspace/` | Go manager for the Rust AF_XDP userspace dataplane |
| `pkg/ddns/` | Provider-neutral Dynamic DNS spine (RFC 2136 updates, state, hostname generation) |
| `pkg/denyaudit/` | Rate-limited logging and aggregate accounting for authorization denials (#9042) |
| `pkg/devicemap/` | Bare-metal `chassis device-map` PCI/permanent-MAC NIC identity resolver (#1956) |
| `pkg/dhcp/` | DHCPv4/DHCPv6 clients and canonical classless-route admission gate (`classless_admit.go`) |
| `pkg/dhcprelay/` | DHCPv4 (Option 82) and DHCPv6 relay agent |
| `pkg/dhcpserver/` | Kea DHCPv4/v6 server config generation and lifecycle management |
| `pkg/diagcmd/` | Shared ping/traceroute diagnostic argv construction across CLI, REST, and gRPC |
| `pkg/docsref/` | Repo-wide documentation-citation and canonical-doc-contract verification tests (no runtime code) |
| `pkg/durationaudit/` | Repo-wide AST census guarding against unbounded `time.Duration` config-knob overflows (#8642) |
| `pkg/envknob/` | Strict, validated accessors for XPF runtime environment variables |
| `pkg/eventengine/` | Event-driven automation engine (`event-options` policies) |
| `pkg/fabricsegment/` | Supervised AF_PACKET fabric-segment traffic sampler and alarm monitor |
| `pkg/factoryreset/` | Shared factory-reset (`zeroize`) artifact wipe across CLI and gRPC entry points |
| `pkg/fairness/` | RSS worker-distribution and fairness expectation grammar and evaluator |
| `pkg/feeds/` | Dynamic address feed fetcher |
| `pkg/firewallshow/` | Shared `show firewall` renderers (lo0 counters, DSCP rewrite annotations, implicit-discard, internal exemptions) |
| `pkg/flowexport/` | NetFlow v9 and IPFIX (v10) flow exporters |
| `pkg/forwarding/` | Intent-based weighted forwarding groups, 31-target eligibility tries, and dry-run explainability (#19579) |
| `pkg/frr/` | FRR config generation + managed section in `/etc/frr/frr.conf` |
| `pkg/fsatomic/` | Durable atomic file-replacement writers (`WriteFileDurable`, #1894) |
| `pkg/fwdstatus/` | Forwarding-daemon health view builder/renderer for `show chassis forwarding` |
| `pkg/geoip/` | Hardened pure-Go MaxMind MMDB v2 reader, ISO 3166-1 alpha-2 table, safe HTTP/HTTPS downloader, and runtime GeoIP manager (#19584) |
| `pkg/grpcapi/` | gRPC server, fabric auth/allowlist interceptors, and protobuf bindings |
| `pkg/hostinbound/` | Presentation-free applied-state snapshot and tri-state mapper for host-inbound nftables (`inet xpf_hostinbound`) shared across daemon, API, gRPC, and CLI (#7181/#17323) |
| `pkg/ipmon/` | `services ip-monitoring` probe-driven preferred-route failover engine (#1827) |
| `pkg/ipsec/` | strongSwan `swanctl.conf` generation + SA queries |
| `pkg/ipsecname/` | Canonical strongSwan connection and child-SA name derivation (#9624) |
| `pkg/k8s/` | Pure Kubernetes `NetworkPolicy` compiler with exact CIDR subtraction translating selectors and named ports into xpf prefix-sets and policy rules (#19590) |
| `pkg/l2announce/` | Leaf raw-socket GARP/NA burst senders, #8621 proxy-ARP responder, and #17052 announce sender engine (#17325) |
| `pkg/lb/` | Maglev L4 load-balancer control-plane manager and TTL-leased external health-agent registry (#19580) |
| `pkg/lcp/` | Optional Linux Control Plane (LCP) TAP twin mirroring MAC/MTU/addresses and 802.1Q subinterfaces for FRR/BIRD on kernel-bypass ports (#19590) |
| `pkg/linkstate/` | Single source for kernel `IFLA_OPERSTATE` carrier-up checks (#17132) |
| `pkg/linuxsock/` | Single source for `SOCK_CLOEXEC` raw/datagram socket creation |
| `pkg/lldp/` | IEEE 802.1AB LLDP protocol implementation |
| `pkg/logging/` | Multi-backend structured logging, ring buffer reader, event buffer, syslog client |
| `pkg/memlockcensus/` | Test-suite gate preventing `RLIMIT_MEMLOCK`-dependent tests from going silently inert (#8371) |
| `pkg/monitoriface/` | Kernel + userspace interface-statistics snapshot reader and renderer |
| `pkg/nat/` | Shared control-plane NAT domain queries across CLI, gRPC, and REST |
| `pkg/natpoolalarm/` | NAT source pool-utilization-alarm runtime monitor (#2079) |
| `pkg/natshow/` | Shared `show security nat` rule/pool renderers across CLI and gRPC |
| `pkg/netname/` | Single source for predictable udev network-interface name resolution (#7426) |
| `pkg/networkd/` | systemd-networkd `.link`/`.network`/`.netdev` file generation |
| `pkg/nfqueue/` | Bounded L3/fragment packet classifier for NFQUEUE capture/deny pipelines |
| `pkg/nftables/` | Netlink nftables manager (HA RST suppression, host-inbound, lo0 input filter) |
| `pkg/nicjournal/` | Crash-safe host NIC settings journal (`/run/xpf/nic-journal.json`) and recursive lower-device GRO safety guard (#19590) |
| `pkg/nicstats/` | Linux `ETHTOOL_GSTATS` hardware NIC drop counter reader normalizing vendor drop counters (`mlx5_core`, `ice`, `i40e`, `ixgbe`, `ena`, `virtio_net`, #19588) |
| `pkg/optopic/` | Metadata registry for multiplexed operational RPCs (`ShowText` topics and `SystemAction` verbs, #16136) |
| `pkg/osident/` | Invoking-process OS credential resolver for local CLI surfaces (#6701) |
| `pkg/pcp/` | RFC 6887 Port Control Protocol (PCP v2) wire codec, state machine, rate limiter, UDP/5351 listener, and HA sync hooks (#19582) |
| `pkg/peerclient/` | Transport-neutral peer-proxy reconciliation shared by CLI and gRPC frontends (#16154) |
| `pkg/policymatch/` | Operator-side security-policy simulator shared by `match-policies` surfaces |
| `pkg/ra/` | Embedded IPv6 Router Advertisement sender (replaces radvd) |
| `pkg/refactoraudit/` | Modularity heatmap freshness and threshold enforcement tests (no xpf runtime code; includes `structaudit` analyzer) |
| `pkg/rendersafe/` | Shared render-side escaping/validation guards for third-party daemon configs |
| `pkg/routing/` | Static routes, GRE tunnels, VRFs, XFRM interfaces, tunnel keepalives, rib-group + next-table route leaking via netlink |
| `pkg/rpm/` | Real-time Performance Monitoring probe manager (ICMP, TCP, HTTP) |
| `pkg/scheduler/` | Time-window evaluator for Junos `schedulers` blocks |
| `pkg/secretfile/` | Hardened external credential file loader (`openat2` `RESOLVE_NO_SYMLINKS`, `fstat` mode/owner/size checks, memory zeroing, #19589) |
| `pkg/showaudit/` | Cross-cutting gate ensuring rejected dataplane objects are not rendered as active (#6534) |
| `pkg/snmp/` | SNMPv1/v2c/v3 agent (system + ifTable MIB, traps) |
| `pkg/sysinfo/` | Shared host-system information renderers |
| `pkg/sysservices/` | Effective management-listener and sshd state queries for `show system services` |
| `pkg/tailscale/` | Native Tailscale coordination client, DISCO/STUN/DERP control plane, HA gating, and AF_XDP fast-path sync (#19578) |
| `pkg/termsafe/` | Terminal escape-sequence sanitizer for device-originated strings displayed in CLI output |
| `pkg/testutil/` | Shared testing helpers including goroutine, open-FD, and RSS leak probes |
| `pkg/trafficgen/` | Self-validating multi-backend packet generator, pacing, sink, and HDR latency histogram library |
| `pkg/upgrade/` | In-place/rolling ISSU software upgrade, kernel A/B promotion/rollback, and recovery state machine |
| `pkg/vipstamp/` | Direct-mode RETH VIP `IFA_PROTO` kernel ownership stamping (#18573) |
| `pkg/vrrp/` | Native VRRPv3 state machine (AF_PACKET, IPv6 NODAD); 30ms default RETH advertisements only in legacy VRRP-backed mode (`no-private-rg-election`, unless `no-reth-vrrp`); compiler-default private-RG mode suppresses RETH VRRP (`compileChassis` in `pkg/config/compiler_chassis.go`, `CollectRethInstances` in `pkg/vrrp/vrrp.go`) |
| `pkg/webmgmt/` | Single source of truth for the web-management service port/admission contract and embedded read-only Web UI (`webui/`, #19588) |
| `pkg/wgkey/` | Stateless WireGuard X25519 key generator and canonical base64↔hex normalizer (`request security wireguard generate-private-key`, `show security wireguard public-key`, and config key parsing) |
| `pkg/wireschema/` | Go JSON wire-name extractor from struct tags (#17137) |
| `pkg/zonecounters/` | Canonical operator-facing wording for unavailable per-zone traffic counters |
| `docs/` | Protocol docs, design notes, test plans, feature gaps |
| `test/incus/` | Test environment scripts, configs, and systemd units |

## See also

- [`engineering-style.md`](engineering-style.md) — coding/review
  discipline and hot-path allocation rules.
- [`../CLAUDE.md`](../CLAUDE.md) ("Critical Patterns to Know", also linked from
  [`critical-patterns.md`](critical-patterns.md)) — the project-specific
  gotchas (byte order, struct alignment, BPF verifier, SR-IOV/XDP,
  interface management, chassis cluster HA) that repeatedly bite.
- [`network-topology.md`](network-topology.md) — test-VM and HA-cluster
  interface maps.
- [`feature-coverage.md`](feature-coverage.md) — the full feature matrix.
