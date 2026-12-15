# pkg/frr

FRR (FRRouting) integration. Generates a managed section inside
`/etc/frr/frr.conf` from the typed config (static routes, OSPF, BGP,
ISIS, RIP, BFD profiles, multi-VRF instances) and queries protocol state
via `vtysh`.

This package is the only place in the codebase that's allowed to touch
kernel routes — and it doesn't, directly. It writes config and reloads
FRR, which then owns the kernel route table.

`frr.conf` is DurableState (#1894, #19532): both the normal apply path
(`writeManagedSection`) and the zeroize strip path (`StripManagedSectionFile`,
#10100 R-2) use the descriptor-bound, no-follow reader/writer in
`conf_write_19532.go` (temp-file `fsync` + `renameat` + `dirfd` `fsync`,
returning `*fsatomic.PostRenameSyncError` on post-rename dir fsync failure and
using `fsatomic.TempPrefix` naming so crash-temp sweepers match). The file
carries operator content outside the managed section, so it must survive power
loss.

**No-follow security invariant (#19532):** on Debian/Ubuntu appliances,
`/etc/frr` is owned by `frr:frr` (the unprivileged FRR daemon user). Because
`uid frr` controls `/etc/frr`, it can plant or atomically swap symlinks, FIFOs,
or temp entries at `/etc/frr/frr.conf` at any time. Root-privileged `xpfd`
**NEVER** follows symlinks at `frr.conf` (or its parent directory) on read,
stat/plan, write, or strip (`WithResolveSymlinks` is forbidden here):

- The parent directory is opened once with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`.
- Every read of `frr.conf` (apply, strip, QNH overlay reconciliation, static
  NHT readback, fast-install readback, and auth-secret scrubbing) opens the
  filename relative to `dirfd` with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`
  and `fstat`-verifies `S_IFREG`, `Nlink == 1`, and size `<= 64 MiB` (plus
  `io.LimitReader` bounded read against sparse-file OOM), failing closed on
  live symlinks, dangling symlinks (`ELOOP`), hardlinks, oversized/sparse
  files, FIFOs (without blocking), directories, and devices.
- Mode/ownership planning (`planFRRWriteFromStat19532`) runs from the single
  `fstat` snapshot captured on that open FD (never a second path-based
  `os.Stat`).
- Publication stages a temp file via `openat(dirfd, tmpName, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600)`,
  applies `fchown` BEFORE `fchmod` (keeping `0600` until ownership is set) and
  `fsync` on the open temp FD, verifies via `fstatat(..., AT_SYMLINK_NOFOLLOW)`
  while the temp FD is still open (preventing inode recycling) that `tmpName`
  matches `(Dev, Ino, S_IFREG, Nlink == 1)` and `base` was not swapped to a
  symlink/hardlink/non-regular file, closes the temp FD, and publishes via
  `renameat(dirfd, tmpName, dirfd, base)` (which atomically replaces the `base`
  entry itself and never follows a symlink target even under a sub-microsecond
  race) followed by `fsync(dirfd)`.

**File mode (#4484 L-6 / #16046):** the managed section carries routing-auth
secrets (BGP TCP-MD5, OSPF/IS-IS/RIP keys), so `frr.conf` must not be
world-readable. The write perm is **0640** (was 0644); a **fresh** create
always lands exactly 0640, installed **owned `root:frr`** via `fchown` on the
open temp FD in `writeFRRConfAt19532` when root + the group resolves (0640
`root:root` otherwise — harmless, no FRR installed to read it). Existing files
are decided by the single `planFRRWriteFromStat19532` (one `fstat` snapshot
from the `O_NOFOLLOW` open FD + one `resolveFRRGroup` per write): mode ⊆ 0640
→ pure preserve; wider → capped by `planFRRWriteFromStat19532` (`existing &
0640`) and installed via `writeFRRConfAt19532`. **Every successful write is
non-world-readable and keeps the service reader; otherwise it fails before
publication with the old inode untouched:**

- The FRR daemons run as `frr:frr` (Debian `frrcommon.sh`:
  `FRR_USER=frr`, `FRR_GROUP=frr`, `FRR_CONFIG_MODE=0640`; stock
  `/etc/frr/frr.conf` is `root:root 0644`), so capping `root:root 0644`
  to `0640 root:root` would deny the reader. When tightening a
  non-service-group file, only the group migrates to the frr gid (uid
  preserved); a capped mode lacking group-read (e.g. `0604`, whose only
  service access was other-read) gets group-read **granted** — the one
  deliberate exception to bitwise preservation, still ⊆ 0640.
- When the frr group cannot be named AND installed (unresolved, or a
  foreign gid a non-root process cannot chown to), a wider file's write
  **fails closed** — it never publishes new secrets at a floored
  world-readable mode, and never tightens into unreadability. Retry
  once resolution recovers (root with FRR installed).

## Real FRR validation

`TestRenderedRoutingConfigAcceptedByFRR11417` passes generated configuration
to the installed `vtysh -C` parser. It covers forwarding-instance IPv4/IPv6
statics and preferred routes, virtual-router IPv4/IPv6 statics, and IPv4
plus family-less IPv6 BGP peers. Each case appends an end-of-config sentinel
and corrupts a routing keyword; both must fail and name their bad line. The
keyword control also requires a normal nonzero exit (ExitCode -1 from a signal
does not count as rejection). This is independent of renderer string goldens.
The existing apply tests retain forwarding-table
ownership (including discard routes), VRF-over-table precedence, and
main-table pollution checks; redundant exact-output goldens were removed.

```sh
FRR_VTYSH_BINARY=/usr/bin/vtysh go test ./pkg/frr \
  -run '^TestRenderedRoutingConfigAcceptedByFRR11417$' -count=1 -v
```

Without `FRR_VTYSH_BINARY`, the test finds `vtysh` on `PATH`; an absent
binary reports an explicit skip. The absence check rejects present but
unusable or uninspectable candidates; an explicitly configured unusable
binary also fails. Dry-run mode and private config/socket paths avoid
live daemon connections or route changes. This gate proves FRR syntax/context
acceptance, not kernel route installation or traffic forwarding.

## File layout

The package is split across cohesive per-aspect sibling `.go` files (no
sub-packages, no filename prefixes). #6424 further decomposed the render
layer: `generateProtocols` now lives in `protocols_render.go`,
`resolveRedistribute` in `redistribute.go`, the #5277 composed-chain
resolution in `bgp_policy_chain.go`, the #2550 BFD accumulator in
`bfd.go`, route-filter/from-prefix-list rendering in
`prefix_list_render.go`, and `sanitizeFRRValue` + the value-validation
`policy_render.go` retains
policy-statement -> route-map rendering (`generatePolicyOptions`), per-source
protocol redistribute maps, community classification, and
`renderComposedRouteMap`. The detailed rendering semantics documented in the
`policy_render.go` row below apply wherever each function now lives:

### Non-protocol route operands have a final validity belt (#6795)

The `ip route` / `ipv6 route` renderers — static routes
(`generateStaticRouteInTable`) and generate-routes (`renderGenerateRoutes`) —
interpolate RAW STRINGS from the parser: `sr.Destination`, `nh.Address`,
`ifName`, `gr.Prefix`. The protocol renderers already have belts
(`validRouterID` #2980, `validClusterID` / `validBGPOrigin` #4919); these did
not.

The blast radius is what makes it matter: a malformed operand fails the **whole**
frr-reload — one `vtysh -f` add-batch exits non-zero on any
`CMD_WARNING_CONFIG_FAILED` — so one bad route takes **every other route on the
box** with it. A value carrying whitespace additionally splits into extra
operands, or adds a statement outright. Commit validates these, but the tolerant
load / HA config-sync paths only warn (#1960 no-brick), so the renderer is the
last place to stop it.

Three predicates in `render_validate.go`:

| operand | predicate | accepts |
|---|---|---|
| destination / generate prefix | `validFRRRoutePrefix` | CIDR **or** a bare address |
| gateway | `validFRRNextHopAddress` | a bare address only |
| interface | `validFRRInterfaceOperand` | one token |

`validFRRRoutePrefix` accepts a maskless host route deliberately: the
destination is a raw string and a host route may reach here without a mask, and
**dropping a route form that renders today is an outage**. The belt exists to
keep UNRENDERABLE operands out of `frr.conf`, not to re-litigate the accepted
grammar. `validFRRInterfaceOperand` is a token test rather than a name-charset
test for the same reason.

That render belt does not override strict compilation: #17177's `CompileConfig`
route-destination gate refuses a bare IPv4 static host destination before it
reaches rendering. The IPv4 host-route/QNH fixture therefore writes `/32`.

**Granularity is deliberate.** A bad DESTINATION drops the route; a bad
NEXT-HOP drops only that next-hop. A `next-hop [ a b ]` ECMP list with one
malformed member must still install the good ones — dropping the whole route
would turn a typo in one gateway into a blackhole for the prefix, and the
no-next-hop path already renders NOTHING rather than a `Null0` (#3872), so a
whole-route drop is silently fail-wide.

**The DHCP-learned routes deliberately get no belt.** They look like the
highest-risk operands — they come from a DHCP server on the wire — but they are
not raw strings: `lease.Gateway` is a `netip.Addr` and `cr.Destination` a
`netip.Prefix`, both `String()`-ed, and those types cannot stringify to anything
containing whitespace. `TestDHCPRouteOperandsAreStructurallySafe6795` records
that measurement so the question is re-asked if either field is ever widened to
a string.

**The system backup-router and management-owned global statics are outside
FRR's route-rendering scope (#11449).** The daemon reconciles these routes
through netlink as `RTPROT_STATIC` in the reserved management table 999,
independent of FRR. Global statics are management-owned only when every
next-hop explicitly names, or uniquely resolves through, a management
interface; other global statics remain in FRR's data table. The old backup
renderer emitted an unscoped global route and could not place the fallback
into `vrf-mgmt`; keeping either management route in FRR would affect the data
table. `validateBackupRouterDst` remains the compiler gate for malformed,
mapped, or family-mismatched backup-router values, while the management route
reconciler safely omits invalid values on tolerant loads.

Not covered here: the `vrf <name>` clause still goes through `sanitizeFRRValue`
(#5557). That sanitizer maps control bytes to a space — the sink's own separator
— so it is the weaker belt described under #6796, but the routing-instance name
is validated at commit and is out of this issue's scope.

### Generate-route contributor policies fail closed (#11456)

`renderGenerateRoutes` emits the established blackhole only for a
policy-less generated route. A route with `GenerateRoute.Policy` is omitted:
xpf has no contributor-policy evaluator or complete contributor feed, and
rendering the aggregate anyway could originate and redistribute a route with
no verified contributor. Strict compilation rejects new policy-bearing
routes; tolerant loads keep older configs bootable with a NOT INSTALLED
warning, while this renderer and the userspace route snapshot both fail
closed.

Junos generate routes without `discard` inherit the primary contributor's
next-hop. xpf does not implement that inheritance, so it preserves the
established blackhole rendering and warns at commit (also reported by
`ValidateConfig` for active configuration) when a policy-less route omits
`discard` (#11781).

### `VRFName == ""` means the master table, and only the master table (#9409)

`InstanceConfig.VRFName` is overloaded by construction. The daemon's
`assembleFRRConfig` clears it for an `instance-type forwarding` instance —
correct, because such an instance has **no VRF device** and its statics must
render into `table <id>` so the kernel agrees with the FBF/PBR ip rules (#1827
PR-2). But `generateProtocols` reads an empty `VRFName` as *the global
instance*: `vrfSuffix` stays empty and every stanza renders unscoped.

Carrying a forwarding instance's protocols through that produced, on a commit
all four config channels ACCEPT with zero warnings:

| composition | rendered |
|---|---|
| forwarding + ospf | **two** `router ospf` blocks, neither with a `vrf` suffix; the instance's interface activated in the GLOBAL instance |
| forwarding + isis | a GLOBAL `router isis xpf` |
| forwarding + rip | a GLOBAL `router rip` |
| forwarding + bgp | the instance's `peer-as 65002` neighbor under a **second** `router bgp 65001` — it JOINS THE GLOBAL AS |

A `virtual-router` control on the same fixture renders `router ospf vrf
vrf-ISP-B` correctly, so this is specific to the forwarding type and not to
per-instance protocols in general.

The composition is now rejected at strict commit
(`config.validateForwardingInstanceProtocolsStrict`), and `assembleFRRConfig`
NILs a forwarding instance's protocol pointers before they reach this package.
As a renderer-level backstop (#16204), `buildManagedSection` also skips the
per-instance protocol block when `VRFName=="" && TableID>0` — the discriminator
that distinguishes a forwarding instance from the legacy master-table shape
(`VRFName=="" && TableID==0`, which still renders). No new scope type is
introduced.

### Protocol interface operands are RESOLVED, not copied (#9405)

`protocols ospf area <a> interface <ref>` — and the OSPFv3 / IS-IS / RIP
equivalents — carried the **authored Junos reference** all the way into the
managed section. Compiled, `interface ge-0/0/1.0` stays `ge-0/0/1.0`; Linux
`dev_valid_name()` forbids `/`, so the rendered `interface ge-0/0/1.0` block
**could never bind a netdev** and no adjacency ever formed. Measured on all four
config channels (`configstore.CheckText`, `CompileConfig`,
`CompileConfigLenient`, `SchemaValidate`): every one ACCEPTS. The operator got a
green commit, a running FRR, and a dynamic-routing uplink that blackholes with
no diagnostic anywhere.

Static routes had a narrower version of the same defect: `generateStaticRoute`
historically carried only a RETH map and literal `.0` strip (#5557/#6795),
leaving Junos unit references such as `ge-0/0/1.0`, `ge-0/0/1.100` (with
`unit != vlan-id`), and `reth0.100` (with `unit != vlan-id`) slash-broken or
unmapped. Static-route rendering (`resolveStaticNextHopIfName` in
`config_render.go`, #19366) now shares `FullConfig.IfNameResolver` alongside
protocol stanzas (`protocol_ifname_9405.go`) and `router-advertisement`
(`Config.ResolveKernelIfName` in `pkg/daemon`).

`FullConfig.IfNameResolver` closes it. The daemon's `assembleFRRConfig` wires it
to `Config.ResolveKernelIfName` — the canonical resolver, which owns the
slash→dash rewrite, the RETH→local-member map, the unit-0 collapse and the
`.<vlan-id>` arm (#5107: a unit NUMBERED 80 carrying `vlan-id 180` is the netdev
`<member>.180`, and a resolver missing that arm names the wrong VLAN while
looking entirely plausible). `buildManagedSection` applies it once, to the
global block **and** to every routing instance, in `protocol_ifname_9405.go`.

Three properties are load-bearing:

- **Copies, never in place.** The pointers on `FullConfig` are the daemon's
  ACTIVE compiled config; a renderer that rewrites them is the #9141 defect.
  Every struct is copied by value, so a field added later to `OSPFInterface` or
  `ISISInterface` is carried through without an edit here.
- **A nil resolver is IDENTITY.** Direct `generateProtocols` callers (86 of them
  in `frr_test.go` alone) and any `FullConfig` built without a `*config.Config`
  in hand render exactly what they rendered before #9405.
- **The token belt applies either way.** `validFRRInterfaceOperand` — the same
  #6795 predicate the static-route interface operand uses — now covers the
  protocol operands, because they reach `frr.conf` by the same route: the schema
  leaf is free-form, so `interface "ge-0/0/1.0 zzz"` and `interface
  "ge-0/0/1.0; foo"` commit clean on all four channels. A reference that fails
  the belt is **dropped with a warning**, not rendered: it can never name a
  netdev, and one malformed line fails the whole frr-reload (#1880/#2223) —
  which would take down every protocol rather than one interface.

Resolving the operand also un-hid a collision. `generateInterfaceSettings`
suppresses its `ip ospf network point-to-point` line when the OSPF config sets
an explicit network-type, keying that suppression on the OSPF interface NAME
while `InterfacePointToPoint` is keyed by KERNEL name. With the raw slash
spelling the two could never match, so the suppression was inert; now that both
sides name `ge-0-0-1` it must actually fire, and `buildManagedSection` feeds the
interface-settings pass the RESOLVED OSPF set for exactly that reason.

The renderer cannot invent a device, so the other half of the silence is closed
at commit: `config.validateProtocolInterfaceRefWarnings` emits an advisory when
a protocol interface reference names no configured interface or unit, and a
distinct one for `interface all` (legal Junos, unimplemented here — it renders
as the literal operand `all`). Advisory rather than gate, per #1960: the
tolerant load / HA config-sync paths must still accept a config the strict
interface set does not explain.

### Six operand classes have a commit validator AND a render belt (#9493)

These operands reached the managed section with neither a commit-time
validator nor a render belt:
- BGP `local-address` (`update-source`);
- the OSPF `virtual-link` neighbor and transit area;
- IS-IS `net`;
- OSPF/OSPFv3 `cost`;
- BGP `multihop`;
- object NAMES: policy-statement, term, prefix-list, community and as-path.

A malformed value committed GREEN, and FRR rejected the rendered line, which
fails the whole managed reload.

The commit gate is one schema validator per leaf
(`pkg/config/schema_validators_frr_operand_9493.go`). SchemaValidate runs on
commit and commit-check only, so a persisted value still boots (#1960). A
schema `validator:` runs only on a TYPED leaf, which is why the string leaves
carry a `valueType`.

The render belts cover the path the gate cannot reach:

- **Omit with a warning:** a malformed `update-source`, `virtual-link` or `net`.
  #19497 tightens `config.ValidISISNET` (shared by the commit validator on
  `protocols isis net` / `family iso address` and the `renderISIS16125` belt)
  to match FRR's `frr-isisd.yang` `typedef net-address` pattern and `isisd`
  NSEL=00 northbound check (`^[0-9A-Fa-f]{2}(\.[0-9A-Fa-f]{4}){3,9}\.00$`,
  canonical `XX.XXXX...00` grouping, 8..20 even octets, NSEL `00`), so non-zero
  NSEL, non-canonical dot grouping, and odd-octet NETs reject at strict commit
  and are withheld/omitted on tolerant load instead of failing `frr-reload.py`.
- **Clamp:** `cost` to 65535 and `multihop` to 255. Omitting them would fall
  back to FRR's defaults and pull traffic onto the link or drop a multihop
  session.
- **Alias:** every route-map / prefix-list / community-list / as-path name goes
  through `frrName`. A safe name comes back unchanged, so renders stay
  byte-identical. An unsafe one renders under a deterministic single-token
  alias: the `sanitizeFRRIdent` fragment plus a hash of the full name, which
  keeps `a b` and `a_b` apart. Names are aliased rather than omitted because
  omitting `neighbor X route-map NAME out` REMOVES the outbound filter.
  Generated inline route-filter prefix-list names are bounded and hashed by
  `inlinePrefixListName`.

  #16867: a single-token name over FRR's 128-byte YANG `list-name` bound
  (`config.FRRNameMaxLen`, the `ip|ipv6 prefix-list` leaf — measured
  accepted at 128 bytes, rejected at 129) takes the same alias, with its
  fragment truncated so the alias stays within the bound; FRR otherwise
  rejects the leaf with "Unsatisfied length", leaves a half-built
  match-condition node, and aborts five routing daemons on the next
  `show running-config`. At commit the bound is enforced only on the
  prefix-list definition leaf (`ValidateFRRPrefixListName`): route-map,
  community-list names were measured NOT length-bounded. AS-path
  definition names are likewise unbounded, but `match as-path`
  references land in the YANG `filter:access-list-name` leaf
  (length 1..128), so the belt aliases every class over the bound at
  match sites too. YANG counts characters; the bound here is bytes —
  the conservative direction against the measured 129-byte rejection.
  The alias infix (`-xpfesc-`, `config.FRRNameEscapeMarker`) is a
  RESERVED namespace: `ValidateFRRObjectName` refuses any operator name
  carrying it, so a literal alias A = frrName(L) can never be committed
  beside its overlong/unsafe source L and merge with it in FRR. Two
  fail-closed pair belts cover what the leaf gate cannot: the compiled-
  config gate (`validateFRRNameAliasCollisionStrict`, strict reject /
  lenient warn) and the render belt (`frrNameAliasCollision`, wired
  into `ApplyFull`) refuse any same-class pair whose final rendered
  names coincide; `bgpComposedChainCollision` likewise compares
  composed chain names AFTER `frrName`.
  Gate5: the bounded alias also erases GENERATED-family suffix
  separation (a composed `-xpf-chain` final can equal a per-source
  `-xpf-redist` final), so `emittedRouteMapFinalCollision16867`
  (ApplyFull, after every per-family belt) compares final identities
  ACROSS all emitted route-map populations — operator, composed BGP,
  composed redist, per-source/variant redist, narrowed aliases, QNH
  metric maps, and the fixed generated maps (derived from the #16871
  registry) — over exactly the emitter's enumerated sets
  (`redistReferencedProtocols14380` for per-source maps; Gate6: no
  unfiltered whole-domain phantom enumeration) — and refuses before
  any write or reload. The per-family guards and the #16871 registry are
  unchanged; this belt only adds the cross-family union.

`TestEveryRenderedObjectNameIsOneTokenAndResolves9493` is a behavioural census,
not a list of sites. It renders a config whose every name carries a space and
checks every reference against the definitions. A missed definition or
reference site therefore shows up as a raw name or a dangling reference.

### BGP neighbor identity is a single FRR token (#6796)

`n.Address` is rendered RAW at 24 sites in `protocols_render.go` — unlike every
operand around it (`update-source`, `description`, `password` all go through
`sanitizeFRRValue`). FRR's command lexer has **no quoted-string and no
rest-of-line token: it splits on whitespace**, so an identity carrying a space
or a newline SPANS MULTIPLE FRR STATEMENTS. An address of
`1.1.1.1 remote-as 65000\n neighbor 2.2.2.2` renders a valid first statement
followed by an attacker-chosen second one — arbitrary FRR configuration,
including peerings the operator never wrote, injected through a config value.

**`sanitizeFRRValue` is deliberately NOT the tool here.** It maps control bytes
to a SPACE, and space is exactly the separator FRR tokenizes on: replacing a
newline with a space still splits the token, and a plain embedded space is not a
control byte at all, so it passes through untouched. A sanitizer whose
replacement character is the sink's delimiter cannot make a value safe for that
sink.

The belt is `validBGPNeighborAddress` (`render_validate.go`), applied at the
`validNeighbors` construction — the SINGLE exclusion set the declaration loop,
the address-family activation loop and the BFD accumulator all iterate. That
placement is deliberate: a per-site guard would have to be repeated 24 times and
could diverge, and a neighbor declared-but-not-activated (or activated-but-not-
declared, or carrying a `bfd` peer without a declaration) makes vtysh reject the
**whole** managed section. It also covers the "reused raw by BGP and BFD" half of
the issue for free.

**The test is now bare-IP form (#15184), not just token count.** A single
token that is not an IP (`10.0.0.256`, `192.0.2.0/24`, `peer-a`, a hostname,
`fe80::1%ge-0-0-1`) renders verbatim and bgpd refuses it, failing every
frr-reload. Both predicates now require `netip.ParseAddr` with no zone
and no prefix; a scoped link-local is explicitly unsupported. Hostname /
peer-group neighbors previously accepted are rejected at commit and
omitted on the tolerant render path until changed to an IP.

Commit / commit-check stay strict (`validateBGPNeighborAddressStrict`,
`pkg/config`), with `lenientBGPNeighborAddress` registered per #1960 so a
tolerantly-loaded or peer-synced config still boots. The two predicates
must accept exactly the same bare-IP set.
`TestNeighborTokenGateAgreesWithTheRenderBelt6796` (updated for #15184)
asserts the belt still uses `netip.ParseAddr` and the config validator
accepts exactly that set.

| File | Owns |
|---|---|
| `manager.go` | `Manager` struct + lifecycle (`New`, `ApplyFull`, `Clear`, `writeManagedSection`, `reload`), QNH metric overlay planning/application/sequence-scoped cleanup (#12071), top-level types (`InstanceConfig`, `DHCPRoute`, `FullConfig`), package constants, and the zero-value-safe `executor()` accessor. The legacy `Apply`/`ApplyWithInstances` partial constructors were deleted (#1827 AGY F1, PR #1843): they bypassed `assembleFRRConfig` and would have wiped an active failover overlay. |
| `reload_converge_19918.go` | Shared cancellation-aware primary FRR reload and `--test` empty-diff convergence classifier (`attemptPrimaryReloadLocked19918`, `reloadTestConvergedCtx15203`, #15203/#19918) used by both foreground `reloadLocked` and degraded `retryReloadOnce`. |
| `conf_write_19532.go` | **Descriptor-bound, no-follow `frr.conf` read/plan/durable-write primitives (#19532, #16046, #10100, #1894).** Opens the parent dir once (`O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`), reads `frr.conf` relative to `dirfd` (`O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, `S_IFREG`, `Nlink == 1`, `<= 64 MiB` bounded read), computes the single `#16046` mode/owner plan from that `fstat` snapshot (`planFRRWriteFromStat19532` + `resolveFRRGroup`), and stages/publishes via `openat(O_EXCL|O_NOFOLLOW, 0600)` + `fchown`-before-`fchmod` + `fsync` + open-FD `fstatat` `(Dev, Ino, Nlink == 1)` & target check + `renameat` + `fsync(dirfd)` (`*fsatomic.PostRenameSyncError`). |
| `config_render.go` | Non-protocol FRR config rendering: `generateInterfaceSettings`, global/per-instance `generateStaticRoute` helpers, `renderGenerateRoutes`, `renderDHCPDefaults`, `renderPreferredRoutes`, `renderClusterModeDefaults`, and `resolveECMP` (which documents its `fc.ConsistentHash` side effect). System backup-router is intentionally absent: the daemon installs it into management table 999 through netlink, not FRR's global table (#11449). |
| `bgp_default_export_15157.go` | **Junos default export for originated routes (#15157).** When any #14586 origination exists in a BGP instance, neighbours with an empty effective export attach the generated `xpf-default-export-xpf-chain` map (permit `match source-protocol bgp`, deny rest), and the #2998 no-default permit tail of export maps (single + composed) carves to the same BGP-only pair; import tails and explicit defaults are untouched, and instances without origination render byte-identically. Render-side collision belt refuses an operator policy forging the generated name; #16871: the name is also derivable by the chain `[xpf default-export]`, so `bgpComposedChainCollision` consults the single `reservedGeneratedRouteMaps16871` table (emptied deny + default export) and the strict commit path rejects the join. |
| `policy_render.go` (+ #6424 render siblings) | **Protocols + policy rendering** (documented here as one contract; #6424 split the code across `policy_render.go` + `protocols_render.go` + `redistribute.go` + `bgp_policy_chain.go` + `bfd.go` + `prefix_list_render.go` + `render_validate.go` — `generateProtocols` for OSPF/OSPFv3/BGP/RIP/ISIS, `generatePolicyOptions` for prefix-lists/route-maps/communities, `resolveRedistribute`, BFD profile + peer dedup). **All BFD is consolidated into a SINGLE top-level `bfd { ... }` block emitted exactly once** by `manager.go`'s `buildManagedSection` (#2550). FRR's `bfdd` is one global daemon, so a per-routing-instance `bfd` block produced redundant blocks and repeated profile definitions in the consolidated `frr.conf` (frr-reload parse-warning risk) once BFD was configured in more than one routing instance. The manager creates one `*bfdSection` accumulator (`newBFDSection`) and passes it to every `generateProtocols` call (default instance + each VRF); each call ACCUMULATES its OSPFv2/OSPFv3/ISIS interface profiles (`addProfile`, dedup by profile name) and BGP BFD peers (`addPeer`, in instance order) into the shared section and emits NO `bfd` block itself. After all instances render, `bfdSection.render()` emits one block — all peers first (instance order), then all profiles (sorted by name for determinism) — outside any `router`/instance scope. When `generateProtocols` is called WITHOUT a shared section (direct callers / unit tests, the optional `shared ...*bfdSection` variadic param is absent), it falls back to a function-local section emitted at the end: byte-identical per-stanza output, so only the block COUNT changes (one global block instead of one per instance). Each `peer` line still carries the in-scope `vrf <name>` suffix when the owning instance is VRF-scoped — `peer 10.1.1.2 vrf vrf-1`. FRR's `bfdd` is a single daemon: a bare `peer <addr>` line lands in the DEFAULT VRF and never associates with the VRF-bound BGP session, so the BFD session would stay permanently DOWN and sub-second failover would never work for VRF BGP peers (#2489). Default-instance peers (`vrfName == ""`) get NO suffix. `buildManagedSection` is the pure assembly half of `ApplyFull` (split out so whole-section invariants like the single-`bfd`-block property are unit-testable via the real assemble path). OSPFv2 area membership is rendered per-interface as `ip ospf area <id>` under `interface <name>` (matching the OSPFv3 idiom), never as a global `network <prefix> area` statement — see #1712. **Route-filter match-types** (the `from route-filter <prefix> <match-type>` switch in `generatePolicyOptions`) render to FRR prefix-list entries as: `exact` → bare prefix (no `le`/`ge`); `orlonger` → default `le 32`/`le 128` (`le == prefix-len` on a `/32`/`/128` is FRR-VALID — only `ge`/`le` *strictly less than* the prefix length is rejected); `longer` → `ge <plen+1> le max`; `upto /N` → bare `le N` (NO `ge`), with `upto /N == prefix-len` — and any `upto` on a max-length host prefix (`/32`/`/128`) — rendering as **exact** (bare prefix, no `le`/`ge`), since a max-length prefix has no more-specifics (#2072). For `longer`, a max-length prefix (`/32`/`/128`) has no strictly-more-specific routes at all — the empty set — so the entry is **skipped entirely** rather than emitting the FRR-invalid `ge <plen+1> le max` (e.g. `ge 33 le 32`, which fails FRR's YANG range `0..32` and `ge > le`); the boundary skips ONLY `plen == max`, so `/31 longer` still emits the valid `ge 32 le 32` (#2103). When a term's route-filters are ALL skipped (or all malformed), the renderer emits no `ip/ipv6 prefix-list` entry lines (a materialised count==0 prefix-list is FRR `PREFIX_PERMIT`/match-ALL, so the list name must NEVER be created) but STILL emits the `match … prefix-list <name>` line referencing the now-undefined list: FRR resolves an undefined prefix-list to NULL → `RMAP_NOMATCH` (DENY), so the term matches NOTHING and stays fail-closed. The match line must NOT be suppressed — a `route-map … permit <seq>` with no `match` clauses is treated by FRR as match-ALL, which would flip a `/32 longer` empty-set term to permit-everything (Copilot #2110). This mirrors the `from prefix-list` branch, which likewise emits a `match` line for an unknown/empty list. The `match`-line address family is derived from the first *emitted* entry, else the first *parseable* route-filter (a skipped `/32 longer` still names a real family), else IPv4 (#2103/#2105). **Mixed-family route-filter terms (#2607):** a single term whose route-filters mix IPv4 AND IPv6 prefixes (a legitimate dual-stack export/import) is rendered as **TWO route-map sequences** — one per family — each with its own seq slot, a single-family `match ip|ipv6 address prefix-list` line over a per-family list (bounded `<policy>-<term>_v4\|_v6-xpf-inline-<hash>` names per #12068; formerly `<policy>-<term>_v4` / `<policy>-<term>_v6`), and the full term body (`set`/action, plus `on-match goto <nextTermSeq>` across the multi-variant split when non-terminating per #19481; single-variant terms keep `on-match next`). This is required because FRR ANDs match clauses of DIFFERENT types within ONE route-map index (`lib/routemap.c route_map_apply_match` invokes every match rule with no address-family pre-filter): emitting both `match ip` and `match ipv6` in one sequence would make a v4 route NOMATCH the ipv6 clause and a v6 route NOMATCH the ip clause → `MATCH + NOMATCH = NOMATCH` ANDs the index to a silent deny for BOTH families (the same AND finding that drove #2071's single-matcher decision). The pre-#2607 renderer compressed the term into ONE `matchV6` boolean and emitted a single match line, so the OTHER family's prefix-list entries were written but never matched and those routes silently failed the term. The two per-family lists carry distinct NAMEs so neither match line can pick up an off-family entry. **Combined `from route-filter` + `from prefix-list` terms (#19330):** Junos evaluates `from route-filter` and `from prefix-list` within the same term as a single destination-prefix radix-tree lookup (logical OR / longest-match, with each prefix-list entry acting as `exact`), NEVER logical AND. When a term carries both, `combineRouteFiltersWithPrefixLists` (`prefix_list_render.go`) lowers every referenced `from prefix-list` entry (normalized via `config.NormalizePrefixListEntry`, deduplicating repeated exact prefixes) as an `exact` member into the term's per-family inline route-filter set so family splitting and the `#16762` longest-match layout govern the union; this retires the legacy `#5702`/`#5730`/`#5872` AND access-list path (`renderFromPrefixListACL` / `routeFilterACLName`), updates `config.RouteMapSequenceCount` to count the union of destination families (1 same-family, 2 dual-stack), and aligns the RIP group export (`protocols_render_rip_group_16625.go`) and per-daemon redistribute AF filter (`redistribute_daemon_16864.go`) with OR/longest-match. Prefix-list-only terms keep their top-level `match ip\|ipv6 address prefix-list <PL>` expansion (all entries are `exact`, so OR and longest-match are identical). A **homogeneous** (single-family) or empty route-filter term keeps ONE sequence and ONE match line, but the list name is now the bounded `<policy>-<term>-xpf-inline-<hash>` form (#12068), not the historical un-suffixed `<policy>-<term>` (one-time rename churn on upgrade). **Repeated same-type `from` matches (#2642):** Junos allows MULTIPLE sibling `from prefix-list`/`from community`/`from as-path` statements in ONE term (e.g. `from { community c1; community c2; }`), which match with OR ("any") semantics — `PolicyTerm.PrefixList`/`FromCommunity`/`FromASPath` are `[]string` so every repeated match is kept (the pre-#2642 single-string field silently dropped all but the last). FRR holds only ONE rule of each match TYPE per route-map index: `route_map_add_match` (`lib/routemap.c`) REPLACES a same-type rule, so two `match community` (or two `match ip address prefix-list`, two `match as-path`) lines in one sequence keep only the LAST — the very loss #2642 fixes, just moved into FRR. OR is therefore expressed the same way #2607 expresses the family split: one route-map SEQUENCE per value, each carrying the full term body and the same `permit`/`deny` action, so a route matching ANY value reaches a sequence it satisfies. Because different match TYPES must AND while same-type ORs, `generatePolicyOptions` emits the **CARTESIAN PRODUCT** of the three from-* OR-sets (prefix-list × community × as-path), nested INSIDE the route-filter family split (a mixed-family term with multi-matches still splits per family first, then cross-products within each family): e.g. `from { community c1; community c2; as-path a1; }` = `(c1|c2) AND a1` renders as two sequences `{c1,a1}` and `{c2,a1}` — the as-path match ANDs into BOTH. A single-valued term (one or zero of each from-* type) collapses to ONE sequence with the family-unsuffixed inline list name (`<policy>-<term>-xpf-inline-<hash>` since #12068); #2642 itself adds nothing to such a term. **Route-map sequence-number ceiling (#5701):** FRR route-map sequence numbers occupy `route-map WORD <permit|deny> (1-65535)`, and `renderPolicyTermSequences` numbers each emitted term sequence in steps of 10 starting at 10 with one trailing default sequence, so a policy expanding to `N` term sequences uses a highest seq of `10*(N+1)` — over 65535 once `N > 6552`. A `route-map` line past seq 65535 is rejected by FRR (`CMD_WARNING_CONFIG_FAILED`) and a single failed line makes the vtysh-batched `frr-reload` exit non-zero, POISONING the whole managed-section reload. The count is bounded at commit: `config.RouteMapSequenceCount` (the SSOT projected-count helper, mirroring the per-term `destination-prefix × community × as-path × protocol` product, where `termDestinationSeqCount` counts combined `route-filter` + `prefix-list` terms by destination-family union — 1 same-family, 2 dual-stack — under #19330 instead of multiplying) feeds `validatePolicyRouteMapSequenceBoundStrict` (`pkg/config`, wired in `runUniformGates`), which hard-rejects an over-`config.MaxRouteMapSequences` (6552) policy on commit / commit-check and warns on the tolerant load / peer-sync path (`lenientPolicyRouteMapSeq`, #1960). As the render-side belt for that lenient path, `generatePolicyOptions` SKIPS a policy whose `config.RouteMapSequenceCount` exceeds the ceiling (emitting no route-map, logging a `slog.Warn`) so a leniently-loaded oversized policy renders nothing rather than poisoning the reload. **Composed BGP policy-CHAIN ceiling (#5732):** `renderComposedRouteMap` concatenates an ordered `export`/`import [ A B ... ]` chain (#5277) into ONE route-map with a RUNNING seq accumulated across all rendered members, so a chain whose members each pass the per-policy bound can still SUM past 65535 (the #5701 overflow re-introduced at the chain level, trivially reached by splitting one oversized policy in two). `config.ComposedChainSequenceCount` (the SSOT composed-count helper — the sum of `RouteMapSequenceCount` over the chain's members, truncated at the first member with an explicit terminating policy default, since `renderComposedRouteMap` stops there) feeds `validateBGPComposedChainSequenceBoundStrict` (`pkg/config`, wired in `runUniformGates`), which resolves every neighbor's effective export/import chain (mirroring `bgpNeighborExportChain`/`filterDefinedPolicies` across the default instance + every VRF) and hard-rejects an over-`MaxRouteMapSequences` chain on commit / commit-check (warns on the tolerant path, `lenientPolicyRouteMapSeq`). `renderComposedRouteMap` consults the SAME `config.ComposedChainSequenceCount` predicate and renders NOTHING for an over-ceiling chain on the tolerant path (its `route-map <composedName> out` then dangles → FRR permit-all, strictly better than a poisoned reload — the same tradeoff `generatePolicyOptions` takes). The per-policy #5701 gate is kept for defense in depth. **Flat-set convergence (#2630, fixed):** repeated `set ... from community c1` / `from community c2` siblings used to be COLLAPSED by `ConfigTree.SetPath` onto one AST node before the compiler ran, so only the LAST value survived on the flat-set path. #2630 marks the four repeatable `from` leaves — `route-filter`, `prefix-list`, `community`, `as-path` — `multi: true` in `setSchema` (`pkg/config/schema_routing.go`), so `SetPath` now keeps every repeated `set ... from <type> <value>` line as a distinct sibling leaf. The flat-set and hierarchical/brace AST shapes therefore CONVERGE on the same compiled OR-set, and the Cartesian-product rendering above applies identically regardless of which syntax produced the term. **Junos longest-match layout (#16762):** within each term-family group, `renderRouteFilterListGroup` (`prefix_list_render.go`) sorts the renderable permits by descending base-prefix length (stable) and, after each distinct prefix P that another renderable filter's base CONTAINS, interposes `deny P le <family-max>` so a route under P whose match type fails first-matches the deny and stops — Junos' default longest-match (no fall-through to a broader filter; `walkup` is not modelled) — instead of the former authoring-order first-match (walkup/OR) render. Single, disjoint, and same-base lists are byte-identical to the historical render; entries are re-sequenced from seq 5 within their group. Per-entry permits still come from the single `routeFilterProbe16762` derivation shared with `renderRouteFilterEntry`, so every historical skip rule is judged once. Per-entry seq slots keep each route-filter's ORIGINAL index across the split, so a split term's v4 and v6 entries occupy the same seq numbers (with FRR-legal gaps where the other family's entries sit) they would have in a combined list. The `ge` value used in a rendered line is ALWAYS strictly greater than the prefix length, and `le` is ALWAYS >= the prefix length (never strictly less — `orlonger`/`upto` may emit `le == prefix-len`, which is FRR-valid), and a rejected line can fail the whole `frr-reload` (`frr-reload.py` applies the add-batch via a single `vtysh -f` and exits non-zero on any `CMD_WARNING_CONFIG_FAILED`) — that is why `longer` uses `plen+1`/skips at max, and `upto` emits a bare `le N`. `upto` length 0/unset (the compiler rejects `upto /0` so 0 means unset) degrades to a valid `le family-max` (orlonger-equivalent superset) when the prefix is not max-length. `upto` lengths **below the base prefix** (`< prefix-len`, an EMPTY length range) or **above the family max** (`> 32`/`128`) have no valid Junos meaning and are **skipped (match-nothing, fail-CLOSED)** — the earlier #2072/#2102 code degraded these to the open-ended `le family-max`, which silently WIDENED the match to base-plus-all-more-specifics (fail-OPEN on a route-filter that gates route accept/redistribute, #4484 L-12). Skip aligns with the #2525 fail-closed posture the sibling invalid match-types (`prefix-length-range`/`through`/unknown) already use, and — like them — emits no line (an FRR-legal seq gap), never the invalid `le < prefix-len` the #2102 degrade was avoiding. The **route-filter prefix is CIDR-validated at commit** (`ValidateRouteFilterArg` keyValidator, `pkg/config`): a malformed prefix is rejected at commit/commit-check (strict) but tolerated on load/HA-sync (lenient, #1960); the renderer carries a belt-and-suspenders skip for any malformed prefix that reaches it via the lenient path (#2105). `prefix-length-range /lo-/hi` renders as FRR `ge lo le hi` (#2525); the `/lo-/hi` bounds are parsed into `RouteFilter.RangeLow`/`RangeHigh` and semantically validated at commit (`validateRouteFilterMatchTypesStrict`, `pkg/config`): low<=high, both within the family max (`32`/`128`), and low **strictly greater than** the base prefix length (FRR requires `len < ge-value`; a `ge <= base` line is rejected and would fail the whole `frr-reload`, #1880-class). The renderer re-derives the base length and SKIPS the entry (match-nothing) on the lenient path when `low <= base`, so a downgraded-to-warning range never emits an FRR-invalid `ge <= base` line. `through <p2>` has NO lossless FRR prefix-list (ge/le) equivalent — it matches a two-prefix radix-tree containment path, not a length range — so it is **hard-rejected at commit** (lenient-warn on load/HA-sync per #1960); the renderer carries a belt-and-suspenders skip for both a stored `through` and a malformed/out-of-bounds `prefix-length-range` that reach it via the lenient path, and the `switch` has a `default` arm so NO unhandled match-type can ever fall through to the open-ended `le 32`/`le 128` default again (the #2525 silent-leak bug). **Multi-term fall-through (`on-match next`, #2451):** Junos evaluates a policy-statement's terms sequentially — a term whose `then` carries ONLY modifications (`community`, `local-preference`, …) and NO `then accept`/`then reject` (`PolicyTerm.Action == ""`) APPLIES its `set` clauses and FALLS THROUGH to the next term. FRR otherwise STOPS a route-map after the first matching `permit` sequence runs its `set` clauses, silently truncating every later term. `generatePolicyOptions` therefore appends ` on-match next` to a single-variant non-terminating term's sequence (`action == "permit"`, `Action != accept/reject`) and ` on-match goto <nextTermSeq>` across multi-variant OR/split non-terminating terms (#17867/#19481), making FRR run the `set` clauses once and then continue evaluating at the next term. A terminating term — `then accept` (permit, stop) or `then reject` (deny, stop) — or any deny-forced conflicting action gets NO continuation, matching Junos terminating semantics. `on-match next` only fires on a MATCHED sequence (a non-matching term advances regardless), and falling off the end still hits the policy `default-action` sequence emitted after the term loop, so the overall default behavior is preserved. **Next-hop address family (#2403):** `then next-hop <addr>` is rendered with the FRR set-clause matching the literal's family — an IPv6 next-hop (detected by `strings.Contains(addr, ":")`, the same AF probe the prefix-list path uses) renders `set ipv6 next-hop global <ip>`, NOT `set ip next-hop <ip>` (FRR rejects a v6 address on the v4 clause with a syntax error that fails the WHOLE route-map parse and can brick a reload); a v4 literal keeps `set ip next-hop <ip>`. `next-hop peer-address` emits BOTH `set ip next-hop peer-address` and `set ipv6 next-hop peer-address` since the carrying BGP session's family is unknown at render time and FRR applies each clause only to the matching family. **`next-hop self` (#2977, term-scoped in #5115):** FRR has NO literal `set ... next-hop self` clause (its parser rejects it and fails the WHOLE route-map), but in an OUTBOUND route-map `set ip next-hop peer-address` resolves to the LOCAL end of the BGP session — i.e. self — and is evaluated PER-ROUTE. So `then next-hop self` renders inside the term's route-map sequence as BOTH `set ip next-hop peer-address` and `set ipv6 next-hop peer-address` (the session AF is unknown at render time; FRR applies each clause only to its matching family, mirroring the `then next-hop peer-address` branch), scoped to exactly the routes that term matches. A BGP export policy is always rendered as `route-map <name> out`, so the clause always evaluates outbound (= self). Because the set-clause overrides the next-hop unconditionally for every route the sequence matches, it still rewrites route-reflector-REFLECTED (iBGP-learned) routes — the #2977 blackhole case xpf supports via `cluster-id` + `route-reflector-client` — when the stanza renders `bgp route-reflector allow-outbound-policy` (#16800: without it bgpd runs the outbound route-map on a dummy attribute copy for IBGP->IBGP advertisements and discards every `set` clause), the same effect the old `force` gave, now correctly limited to the term. **Route-reflector outbound policy (#16800):** every `router bgp` stanza (default and each VRF) that renders a `route-reflector-client` neighbor also renders the router-level ` bgp route-reflector allow-outbound-policy` once, after `bgp cluster-id`; stanzas with no rendered client are byte-identical, and clients the #14585 belt omits as eBGP do not trigger it. A bare `then next-hop self` term (no `from` match) renders a match-all sequence, so a genuinely neighbor-wide self keeps its neighbor-wide effect. `next-hop self` is an OUTBOUND/advertise concept and, since the lowering lives in the shared route-map body, applies wherever that policy is used as an export. **#5115 fix:** earlier revisions lowered `then next-hop self` to the neighbor-wide `neighbor <peer> next-hop-self force` knob (via a `policyStatementHasNextHopSelf` scan of the effective export policy). FRR's knob runs AFTER route selection and rewrites EVERY route advertised to the peer — including routes accepted by OTHER terms that never requested self — silently WIDENING a term-scoped action to the whole neighbor (e.g. a policy that sets self on one prefix-list term while another term advertises third-party next-hops unchanged). The per-term route-map `set` clause restores Junos monotonicity (a term action affects only that term's routes) while keeping the #2977 iBGP/RR rewrite. The pre-#2977 renderer emitted NOTHING for `then next-hop self` on the false premise that "eBGP rewrites next-hop to self by default" — true for eBGP but NOT for iBGP / route-reflector advertisements, where the next-hop is PRESERVED by default; dropping the rewrite left iBGP peers with the original eBGP next-hop, no IGP path to it, and a silent blackhole. **BGP dampening placement (#15185):** the family-less `protocols bgp damping` knob renders `bgp dampening H R S M` inside EACH unicast address-family block (ipv4 and ipv6, default instance and every routing-instance stanza), never at router level -- a router-level line is filed by bgpd under ipv4 unicast only, so IPv6 route-flap damping was silently missing. A valid dampening line opens both AF blocks even with no neighbors (mirroring the #9667 IPv6-redistribute-alone precedent); the #14585 suppress<=reuse omission belt is preserved. **BGP maximum-paths vs global ECMP (#2791):** the BGP address-family `maximum-paths` line is driven SOLELY by the explicit `protocols bgp multipath` knob (`bgp.Multipath`). It is NOT seeded from the global forwarding-table ECMP value (`ecmpMaxPaths` from `resolveECMP`) — ECMP is a zebra/kernel forwarding concept and the global knob still reaches the IGP/zebra `maximum-paths` lines (OSPFv2 `router ospf`, OSPFv3 `router ospf6`, and the top-of-instance render), but it must never silently turn on BGP multipath path-selection the operator did not configure. The pre-fix code did `bgpMaxPaths := ecmpMaxPaths` then only bumped it up for `bgp.Multipath`, so any global ECMP rendered `maximum-paths` into both BGP unicast address-families. **OSPFv3 ECMP (#2997):** the `router ospf6` block emits ` maximum-paths <n>` from the SAME global `ecmpMaxPaths` (`resolveECMP`) as the OSPFv2 `router ospf` block, gated identically on `ecmpMaxPaths > 1` and placed after the per-interface area-membership lines, before the redistribute lines. OSPFv3 has no separate maximum-paths config leaf — it reuses the global forwarding-table ECMP knob exactly like OSPFv2. Before #2997 the ospf6 block omitted the line entirely, so FRR `ospf6d` installed a single best path and IPv6 OSPF ECMP was never enabled even when global forwarding-table ECMP > 1. **`then metric` / MED presence (#2847):** the `set metric <N>` clause is emitted on PRESENCE (`PolicyTerm.HasMetric`, set by the compiler whenever the `then metric` leaf is parsed — both the hierarchical and flat-set paths in `compiler_routing.go`), NOT on `Metric > 0`. A metric/MED of **0** is a valid BGP traffic-engineering value (advertise a highly preferred route); the pre-#2847 `if term.Metric > 0` gate could not tell an explicitly configured `then metric 0` apart from an unset metric, so it silently dropped `set metric 0` and the operator's MED never reached FRR. An UNSET metric (`HasMetric == false`) still emits no `set metric` clause, so the common case is byte-identical. **`then local-preference` presence (#2857):** the direct sibling of #2847 — the `set local-preference <N>` clause is emitted on PRESENCE (`PolicyTerm.HasLocalPreference`, set by the compiler whenever the `then local-preference` leaf is parsed — both the hierarchical and flat-set paths in `compiler_routing.go`), NOT on `LocalPreference > 0`. A BGP **local-preference of 0** is a valid value (maximally deprioritize a route within the AS; FRR's route-map YANG range starts at 0); the pre-#2857 `if term.LocalPreference > 0` gate could not tell an explicitly configured `then local-preference 0` apart from an unset value, so it silently dropped `set local-preference 0` and the operator's intent never reached FRR. An UNSET local-preference (`HasLocalPreference == false`) still emits no `set local-preference` clause, so the common case is byte-identical. **`then community` operations (#2848):** the community action is no longer replace-only. Junos/vSRX `then community (add \| delete \| set) <name>` plus `then community none` (and the legacy bare `then community <value>` = replace) compile into `PolicyTerm.CommunityOp` (`""`/`set`/`add`/`delete`/`none`) with the value in `Community` (replace), `CommunityAdd` (append), or `CommunityDelete` (community-list NAME(S) to strip — a `[]string`, see #2902) — set by `applyCommunityAction` (`compiler_routing.go`) on both the hierarchical and flat-set paths via the multi-value `then community` leaf. The renderer maps each operation to its FRR route-map set clause: `add` → `set community <v> additive` (APPEND — the parity fix; emitting only the replace clause wiped any upstream-set communities), `delete` → one `set comm-list <name> delete` line PER referenced list (strip members of each named `bgp community-list <name>` xpf already renders from `policy-options community <name>`), `none` → `set community none` (strip all), and `set`/`""` → `set community <v>` (whole-attribute replace, byte-identical to the pre-#2848 render). A community add/delete/none term with no `then accept`/`reject` is non-terminating like any other set-only term and still gets `on-match next` (#2451). **Multi-list delete (#2902):** `then community delete [ listA listB ]` references MULTIPLE community-lists; FRR's `set comm-list <name> delete` strips ONE list per line, so `CommunityDelete` is a `[]string` and the compiler accumulates every name in `vals[1:]` (the lexer strips the brackets so the clause flattens to `delete listA listB` — the #2419 multi-value shape) and the renderer emits one `set comm-list <name> delete` clause per list. The pre-#2902 code stored only `vals[1]`, so `listB...` were silently dropped and the communities the operator meant to strip leaked into advertised prefixes. **`then as-path-prepend` (#2892):** Junos `then as-path-prepend "<asn> <asn> ..."` (BGP inbound traffic-engineering — repeating the local ASN lengthens the advertised `AS_PATH` so peers prefer a shorter alternate path) compiles into the ordered `PolicyTerm.ASPathPrepend []string` and renders the single FRR clause `set as-path prepend <asn> <asn> ...` with every ASN in order. The leaf is `multi:true` (`then as-path-prepend` in `setSchema`, `pkg/config/schema_routing.go`) so a quoted `"65001 65001"` or bracketed `[ 65001 65001 ]` list — the lexer strips quotes and brackets alike — flattens onto the node's Keys/Children rather than collapsing to last-only; the compiler reads EVERY ASN via `firewallMatchValues` on both the hierarchical and flat-set paths (reading only `Keys[1]` would drop all but the first prepend — the #2419/#2892 trap — and dropping the repeats defeats the whole mechanism). An empty `ASPathPrepend` emits no clause, so a term without prepend is byte-identical to the pre-#2892 render. A prepend-only term with no `then accept`/`reject` is non-terminating and gets `on-match next` (#2451) like any other set-only term. **iBGP multipath (#2978):** the address-family `maximum-paths <n>` line above enables eBGP multipath ONLY — FRR keeps a single best-path for iBGP-learned prefixes unless the SEPARATE `maximum-paths ibgp <n>` command is also present, so iBGP ECMP was never enabled even when `protocols bgp multipath` was configured. When the operator adds `protocols bgp multipath ibgp` (`BGPConfig.MultipathIBGP`, a sibling flag of `multipath multiple-as` parsed in `compiler_protocols.go`), the renderer emits `maximum-paths ibgp <n>` immediately after the eBGP `maximum-paths <n>` in BOTH unicast address-families, reusing the same `bgpMaxPaths` count. Without the flag the render is byte-identical to pre-#2978 (eBGP-only), so configs that relied on eBGP-only multipath are unaffected. **Policy-statement default action (#2998):** a Junos policy-statement that reaches its end without a terminating term falls through to the PROTOCOL default policy, which is application-specific — **BGP import AND export both default-ACCEPT** the unmatched route (vSRX advertises/accepts it unmodified), while a **redistribute / forwarding-table export** policy defaults to **REJECT**. FRR route-maps carry an implicit trailing deny, so a BGP policy that only tweaks attributes on a few terms and expects the rest to pass unmodified would BLACKHOLE every non-matching route under the old unconditional trailing `route-map <name> deny <seq>` for `DefaultAction == ""`. The fix threads the protocol-application context into the terminal-sequence render: `manager.go`'s `buildManagedSection` builds a set of policy-statement names applied as a BGP `route-map in`/`out` via `collectBGPRouteMapPolicies` (default instance + every VRF; it MIRRORS the exact emit conditions in `generateProtocols` — effective per-neighbor import/export resolved by `bgpNeighborImportChain`/`bgpNeighborExportChain` (#5277) and filtered to defined policy-statements, recording only SINGLE-policy chains since a multi-policy composed chain carries its BGP-accept default internally; bare redistribute tokens take the redistribute path and never enter the set) and passes it to `generatePolicyOptions` (optional `bgpAccept ...map[string]bool` variadic — direct/test callers omit it and keep the historical fail-closed `deny`). The default-action `switch` then renders: explicit `then accept` → `permit`; explicit `then reject` → `deny`; **no policy default + BGP route-map context → `permit`** (BGP default-accept, the #2998 fix); no policy default elsewhere (redistribute / forwarding-table export / a standalone unused policy) → `deny` (fail-closed, matches the OSPF/redistribute Junos default AND FRR's implicit deny — the deliberate fail-closed posture this fix must NOT weaken). The classifier is BGP-route-map-usage scoped. **Cross-context leak fix (#4481):** because FRR route-maps are keyed by NAME (one object shared by every use site), the rare config that shares ONE policy-statement between a BGP route-map in/out AND an IGP `redistribute` export would previously let the BGP-accept trailing `permit` govern the redistribute too — leaking every non-matching route into the IGP (Junos redistribute default is REJECT). The renderer now emits a **per-use-site fail-closed alias**: `generatePolicyOptions` renders the base `route-map <name>` with the BGP permit default AND, when `policyNeedsRedistAlias` holds (name in `bgpAcceptDefault` with no explicit default), a second `route-map <name>-xpf-redist` carrying the fail-closed trailing `deny`; `resolveRedistribute` points the `redistribute <proto> route-map` line at that alias while the BGP neighbor keeps referencing the permit-default base. The whole per-policy body is factored into `renderRouteMapForPolicy(po, emitName, ps, trailingAction)` so the base and the alias share identical terms/matches/set-clauses (inline route-filter prefix-lists derive from `emitName`, so the alias gets its own self-contained lists) and differ ONLY in the header name and the trailing default. `buildManagedSection` computes the GLOBAL `bgpAcceptDefault` union (default instance + every VRF) once and threads it into BOTH `generatePolicyOptions` AND `generateProtocols`→`resolveRedistribute`, so a policy used as a BGP map in one instance and redistributed in another still aliases correctly. The `-xpf-redist` suffix (`config.ReservedRedistSuffix`) is RESERVED and now ENFORCED (#5116): the strict commit gate `validatePolicyReservedRedistNameStrict` (`pkg/config`) hard-rejects an operator policy-statement whose name ends in it (lenient-warn on load/HA-sync per #1960), so the generated-alias namespace is injective by construction; the derivation (`redistFailClosedRouteMap`) and the validator share the one constant so they cannot drift. As defense-in-depth, `redistAliasCollision` — called by `ApplyFull` before it builds the managed section — refuses to render (returns an error, so the whole apply fails CLOSED and FRR keeps its last-good config) if a generated alias would still collide with an operator policy-statement of that exact name on the tolerant path where the strict gate only warned. This closes the former F-220-class non-injective-name caveat for redist aliases rather than merely documenting it as unlikely. A policy with an explicit `then accept`/`then reject` default renders the same trailing action in every context and needs no alias. |
| `protocol_ifname_9405.go` | **Protocol interface operand resolution + belt (#9405).** `FullConfig.ifNameResolver` (nil ⇒ identity) plus `resolveOSPFIfNames` / `resolveOSPFv3IfNames` / `resolveRIPIfNames` / `resolveISISIfNames`, which return COPIES with each reference resolved to its kernel netdev name and each unrenderable reference dropped through `validFRRInterfaceOperand`. Called once from `buildManagedSection`, for the global block and every instance. BGP is absent because its peers are addresses, not interface references. |
| `naming.go` | **FRR identifier naming for xpf-GENERATED objects (#5872, #12068, #16867).** `inlinePrefixListName` (#12068) derives bounded (`<= 96` bytes, under FRR's 128-byte limit), deterministic `<policy>-<term>[_v4\|_v6]-xpf-inline-<hash>` names for per-term inline route-filter prefix-lists (including combined `from route-filter` + `from prefix-list` terms unified under #19330, which retired the legacy #5730/#5872 `xpf-rf-` access-list path). `inlinePrefixListNameCollision(po)` (called by `ApplyFull`) fails closed when an operator prefix-list name intrudes on `-xpf-inline-`; `frrNameAliasCollision` and `ripGateNameCollision16866` guard `-xpfesc-` aliases and RIP distribute-list gates. `sanitizeFRRIdent` provides the pure-ASCII fragment helper shared with `frrName`. `prefixListFamilies` is the SINGLE shared family selector (delegating to `config.PrefixListFamilies`, #7526): it returns `["ip"]` / `["ipv6"]` for a single-family list and **BOTH `["ip", "ipv6"]`** for a mixed v4+v6 list so prefix-list-only terms expand mixed referenced lists into separate per-family sequences (#2607). |
| `vtysh.go` | `frrExecutor` interface (Vtysh / FrrReloadPy / VtyshLoad / **VtyshLoadDaemon** / **VtyshDaemon** / **VtyshStream**), `realExecutor` (production exec.Command implementation), `ExecVtysh`, and all raw-output Get* shells (`GetBFDPeers`, `GetRouteMapList`, `GetISIS*Detail`/`Database`/`Routes`, `GetOSPF*Detail`/`Database`/`Interface`/`Routes`, `GetBGPNeighbor*`). **`VtyshStream(ctx, command)` returns stdout as an `io.ReadCloser` + a `finish()` reaper** so a caller can scan a huge table incrementally instead of buffering it whole (`Vtysh`); `exec.CommandContext` kills vtysh when `ctx` is cancelled, which is how `StreamBGPRoutes` stops a full-RIB dump on client disconnect / write failure (#5056). `VtyshLoadDaemon` applies a temporary config to one routing daemon; `VtyshDaemon` reads back one daemon's VTY state for no-op detection. |
| `redact_secrets.go` | **FRR output and error secret scrubbing (#19295).** Defense-in-depth scrubbing at both the executor boundary (`realExecutor` in `vtysh.go`, BEFORE tail/output truncation so a slice never severs a directive from its secret) and the `Manager` boundary (`reloadLocked`, `retryReloadOnce`, `vtyshReloadHardError19137`, `ClassifyReloadFailure19137`, QNH/fast-install/static-NHT error paths). Layer 1 scrubs secret operands of all FRR routing-authentication directives (BGP `neighbor ... password`, OSPF `authentication-key` and `message-digest-key ... md5`, RIP `authentication string`, IS-IS `area-password`/`domain-password`/`isis password` preserving `authenticate snp`, key-chain `key-string`, OSPFv3 IPsec SPI key, VTY passwords) across raw `vtysh` stderr, `frr-reload.py` quoted logs, Python `b'...\n'` reprs, and `pformat` diffs. Layer 2 scrubs remaining token-bounded verbatim/escaped occurrences of active and prior-generation secrets (len ≥ 4) extracted from the rendered section and on-disk `frr.conf`, replacing secrets with `config.SecretRedacted` (`<redacted>`) while preserving diagnostic context and `errors.Is`/`errors.As` unwrap chains. |
| `status_parse.go` | Parsed Get* methods + their public types (`RIPRouteEntry`, `ISISAdjacency`, `OSPFNeighbor`, `BGPPeerSummary`, `BGPRoute`, `FRRRouteDetail`, `FRRNextHop`) + `parseRouteJSON`, `parseBGPSummaryJSON`, `parseBGPRouteLine`, `FormatRouteDetail`. **`GetBGPSummary` parses `show bgp summary json`** (structured JSON, `parseBGPSummaryJSON`), NOT the text table — see the #3942 note below. **`GetBGPRoutes` buffers the whole `show bgp ipv4 unicast` table** (vtysh stdout string + parsed `[]BGPRoute`) for CLI show paths. **`StreamBGPRoutes(ctx, limit, fn)` is the bounded-memory variant** (#5056): it scans vtysh stdout one line at a time via `VtyshStream`, hands each parsed route to `fn`, stops after `limit` routes (reporting `truncated`), and cancels vtysh on `ctx` cancellation or an `fn` error. Both share `parseBGPRouteLine` so they interpret the table identically. REST and gRPC `type=routes` handlers use `StreamBGPRoutes`; gRPC additionally applies route and rendered-byte ceilings before returning its unary response. **`GetRouteDetailJSON` per-family error contract (#5125):** it runs `show ip route json` and `show ipv6 route json` independently and, on a per-command vtysh or JSON-parse failure, `errors.Join`s the failure (tagged with the failing command) into the returned error INSTEAD of the pre-#5125 `continue`-and-return-`nil` swallow, while still returning the family that succeeded. A non-nil error alongside a non-empty slice therefore means "partial" — the `show route detail` callers (`pkg/cli/cli_show_routing.go`, `pkg/grpcapi/server_show_routes_text.go`) render the partial and emit a non-fatal `warning: partial route display ...` line rather than dropping the whole view. This mirrors the read-side contract documented in `pkg/routing/README.md` ("Route-display read error contract"). |

**#17824 correction to the route-filter layout summary above:** the
summary's sorting and dense re-sequencing apply only to groups with strict
base containment, which need longest-match stops. Groups without
containment preserve authored order and original term-index slots
(including skipped-entry gaps), so single, disjoint, and same-base lists
retain historical bytes. The table's original-index-across-family-split
statement also applies only to non-containing groups; containing groups
use dense sorted slots. The initial unconditional #16762 sort changed
bytes for disjoint lists with unequal prefix lengths.

## Every operational vtysh shell-out is bounded and cancellable (#9143)

`Manager.vtysh(ctx, command)` is the SINGLE funnel every **buffered** operational
FRR read in this package goes through — the one streaming read is exempt by
design, see below (#9755). It does two things the individual `Get*` shells used
to skip:

1. **Admission.** It takes a slot from `diagcmd.VtyshLimiter`
   (`MaxConcurrentVtyshShellOuts`, process-wide, shared by REST and gRPC).
   Over-cap returns `frr.ErrVtyshBusy` **before forking**. Fail-fast, not
   queued — a queued request holds the same connection it would have held while
   running, so queueing converts a concurrency bound into a latency bound.
2. **Cancellation.** It hands the CALLER's context to the executor.
   `realExecutor.Vtysh` composes `context.WithTimeout(ctx, vtyshTimeout)`, so the
   effective deadline is the earlier of the caller's and 15s, and a cancelled
   request (HTTP client disconnect, cancelled gRPC stream) makes
   `exec.CommandContext` kill and reap the child immediately.

**Which side of "every X except one" was wrong.** Before #9143 exactly ONE
branch of one handler was gated: #6809 put `ribStreamLimiter` on
`GET /api/v1/routing/bgp?type=routes` because a full-RIB stream is expensive in
memory and holds a connection. Every other FRR shell-out — REST `ospf` (both
branches) and `bgp` summary, plus the gRPC `GetOSPFStatus` / `GetBGPStatus` /
`GetRIPStatus` / `GetISISStatus` / `GetRoutes` RPCs — forked one child per
request with no admission at all, and `realExecutor.Vtysh` hardcoded
`context.Background()` so the client could not stop what it started.

The gated branch was RIGHT and under-generalized; the ungated majority is the
outlier. That is not a judgement call — `pkg/diagcmd` already asserts the same
rule three times for this cost class: `DefaultLimiter` (#5057) bounds the
REST+gRPC ping/traceroute handlers because they fork a child,
`SessionWalkLimiter` (#5433/#5708) bounds every full-table walk on both
surfaces, and `SnapshotReadLimiter` (#8151) bounds the snapshot copies. An FRR
status read forks a child for up to 15s; it is the same class as a forking ping
handler and was simply never gated. So generalizing the rule extends an existing
convention rather than propagating a mistake — which is the check worth making
before funnelling anything, since a funnel applies whatever it holds to every
call site at once.

The bound is enforced in the funnel rather than at each handler on purpose:
gating them one at a time would leave the twentieth FRR read to be added
unbounded again. Every **buffered** operational read in this package reaches
`vtysh` through `Manager.vtysh`.

**The bounded streaming read has two independently-admitted callers (#9755,
#10708).** `StreamBGPRoutes` calls the executor's `VtyshStream` directly: it
takes no `VtyshLimiter` slot and no 15s `vtyshTimeout`. The REST caller holds
`ribStreamLimiter` (capacity 2) and a 10-minute total budget. The gRPC unary
caller holds `grpcBGPStreamLimiter` (capacity 2) and a 10-minute scan budget;
its rendered result is additionally capped at 100000 routes and 8 MiB. The two
admission gates are separate, so worst case across the process is four buffered
plus four streaming `vtysh` children. The streaming caller census pins both
limits and budgets in `TestStreamPathKeepsEveryCallerBounded9755`.

**The apply path is deliberately NOT behind it.** `FrrReloadPy` and `VtyshLoad`
are driven by a config commit rather than by a client, and are already
serialized by the reload lock. Putting them behind a client-facing budget would
let a status flood refuse a commit. Pinned by
`TestApplyPathIsNotBehindTheStatusBudget9143`.

**Surface mapping.** `ErrVtyshBusy` is a REFUSAL, not a fault — the FRR daemons
are healthy and we declined to ask. REST renders it **429 + Retry-After**
(`writeFRRError`, `pkg/api/routing.go`), gRPC renders it
**`codes.ResourceExhausted`** (`frrStatusErr`, `pkg/grpcapi`). The two surfaces
classifying one event identically is the #9142 lesson applied here. Both
mappings are ADDITIVE: every error that could be returned before #9143 still
renders 500 / `codes.Internal`, because `ErrVtyshBusy` is a new condition only
the new limiter can produce.

Guards: `vtysh_admission_ctx_9143_test.go` (including a cell that drives all
nineteen **buffered** operational reads and asserts each is behind the funnel —
coverage that is structural rather than a hand-picked list),
`stream_path_admission_9755_test.go` (the streaming read's exemption, asserted
beside its buffered twin so a saturated limiter is observable, plus the
single-bounded-caller census), `pkg/api/routing_frr_admission_9143_test.go`,
`pkg/grpcapi/routing_frr_admission_9143_test.go`.

## Entry points

- `Manager` — `manager.go`.
- `New() *Manager` — `manager.go`. Defaults to `/etc/frr/frr.conf` and
  to a real `os/exec`-backed `frrExecutor`.
- `ApplyFull(fc *FullConfig) error` — `manager.go`. Apply full config
  (idempotent diff against on-disk).
- `FullConfig`, `InstanceConfig`, `DHCPRoute` — `manager.go`.
- State queries: raw-text shells in `vtysh.go`, parsed `Get*` methods
  in `status_parse.go`. All shell-outs route through `m.executor()`
  so they can be faked in tests (see `executor_test.go`).

- `RenderStaticLines(fc) []string` and `FastInstallStatics(want, precheck)`,
  in `fast_install_19050.go`: the #19050 fast static install (below).

## Fast static install on promotion (#19050 option B)

An RG promotion used to wait for the coalesced HA reload (250 ms debounce,
render, `frr-reload.py`) before the new owner's kernel had its static
default. On udp that took a median of 618 ms (v4) / 610 ms (v6) after the
WAN VIP. `FastInstallStatics` installs the owned static lines through vtysh
at once. Measured: 39.5 ms (v4) / 57 ms (v6). Demotion needs nothing new:
zebra NHT drops an owned default about 20 ms after its VIP leaves, and the
demotion reload removes the lines.

**The invariant: WHEN, never WHAT.**
- The fast path installs only static lines that the node's next HA render
  contains verbatim.
- `RenderStaticLines` uses the managed section's own per-line renderer and
  reads no mutable `Manager` state, so it needs no `buildMu`.
- FRR stays the only writer.
- The coalesced reload stays the authority: it finds a fast line present (a
  no-op), or absent from `frr.conf` (it deletes it).

**The protocol** (design: #19050 issuecomment-6763838572 and the
v2.1-v2.3 addenda):
- **Lock: `reloadMu` only.** It serializes with every other writer: apply,
  `Clear` and the degraded retry.
- **Counters: never touched.** The fast path never moves `confGen`,
  `writeGen` or `unconditionalWriteGen`. A bump would supersede a pending
  demotion reload, which would then skip itself and leak the line.
- **Pre-check.** The caller's pre-check runs under `reloadMu`, right before
  the exec. It must not take `Manager` locks; atomic reads are fine.
- **Fast set.** The wanted lines are the WHOLE ownership-filtered render
  (every RG owned at render time, every instance), not the triggering RG's
  lines alone. The fast set is those minus the managed section as last
  written (read from `frr.conf` under `reloadMu`), restricted to the lines
  #19083 withdraws by itself once their VIP leaves
  (`splitFastNHTCovered19050`, Codex P2 on d8b6021582):
  - a default-VRF plain gateway (the static NHT map), `table N` included;
  - a v6 global gateway with an interface, the inferred RETH shape (zebra's
    connected-on-that-interface check; loss 10.6.0 lab).

  Interface-qualified v4, interface-only, v6 link-local (#19122) and
  `vrf NAME` statics are left to the coalesced render, as on master: a stop
  before that render would otherwise leave a route master's same timeline
  never installed. The fast set goes v6 first, in ONE `vtysh` batch.
- **Bound.** The exec has the same `reloadTimeout` bound as the other
  writers, and `reloadMu` is held until vtysh exits. 500 ms is only a logged
  latency alarm.
- **`fastInDoubt` (guarded by `reloadMu`).** A kill at the bound, a
  non-zero exit, or an FRR error in the batch's output leaves the lines in
  doubt.
  - It arms the retry.
  - A normal successful reload does not clear it and does not cancel the
    retry (`noteReloadOutcomeLocked`, and the `commitManagedSectionIf`
    re-arm guard).
  - Only a successful barrier (a fresh `configure terminal` through mgmtd),
    followed by a `frr-reload.py --test` whose diff names none of the
    in-doubt lines, clears it (`resolveFastInDoubtLocked`).
  - When the diff does name one, the resolution runs the authoritative
    reload and restores the QNH overlay. A failure of either is recorded
    through `noteReloadOutcomeLocked`, exactly as an apply's failure is, so
    the manager goes degraded. The next iteration takes the retry's
    degraded branch: a primary reload plus overlay readback. Only after that
    succeeds does the in-doubt check run again (review Codex P1-3).
    Logging the failure alone lost the obligation. The failed reload could
    remove the stale static and then fail elsewhere, or drop the overlay
    and fail to restore it. The next `--test` was then clean for the
    in-doubt lines (frr.conf never holds the overlay), so the episode
    cleared and stopped with the metric gone.
  - Unrelated drift does not block the clear; the memory-only QNH overlay
    (#15183) is the case that matters.
  - **A diff line names an in-doubt line when both parse to the same
    canonical route identity** (`parseRouteIdentity19050`). The identity
    is:
    - the address family, VRF and table;
    - the MASKED prefix;
    - the canonical gateway address, or the interface/keyword target when
      the route has no gateway.

    FRR's reload parser rewrites IPv6 addresses into canonical form, and
    staticd masks the prefix, while the managed section keeps the
    operator's spelling. A string compare missed `2001:0559:...` printed as
    `2001:559:...`, cleared the doubt, and left the stale line installed
    (review Codex P1-2).
    - The identity omits the distance, the tag, and a gateway's qualifying
      interface. Omitting a field can only over-match, which delays the
      clear; spelling a field differently from FRR can under-match, which
      leaks.
    - A static-route diff line that does not parse, or an in-doubt line
      that does not parse, counts as a mention (fail-closed).
    - A route in another VRF or table does not count, so drift there
      cannot hold the episode open.
  - The diff matcher is pinned with real `--test` output in
    `testdata/frr_reload_test_<form>-<frr version>_19050.txt`. The fixture
    loader checks that each file's `frr version` line matches its name.
    - Captured: FRR 10.6.0 (loss fw1, 2026-11-10) and 10.5.1 (udp fw1,
      2026-11-13), each on a standby by vtysh staging. The cell requires
      both versions.
    - On both versions a static's deletion prints as `no ip route ...`
      under "Lines To Add", and a VRF static prints inside a `vrf NAME`
      ... `exit` block. The matcher scans both sections, ignores a leading
      `no `, and treats an indented line under `vrf NAME` as being in that
      VRF.
    - The 10.5.1 capture staged a host-bits prefix (`203.0.113.77/24`)
      and an expanded IPv6 gateway. FRR printed both canonically in BOTH
      forms (`203.0.113.0/24`, `2001:559:8585:50::1`). frr-reload
      normalizes the file side too, so the managed section's spelling can
      never be matched by string.
- **#19083 re-evaluation after every batch.** Each batch that ran, an
  in-doubt one included (a killed batch may have registered lines), REQUESTS
  a static-NHT re-evaluation (`RequestStaticNHTReeval19083`). The request is
  coalesced (R24 P2-1): a multi-RG promotion's batches share one rebind,
  run after the last of them, and the daemon's demotion trigger shares the
  same primitive. A stopping manager drains nothing.
- **Shutdown.** `fastStopped` and `fastWG.Add` are both taken under
  `retryMu`, the `retryEnabled` pattern. `Stop` sets the flag, cancels the
  lifetime context (which kills an in-flight batch), and joins. It removes
  no fast line: a line FRR accepted before `Stop` stays in the running
  config after a graceful stop. `Stop`'s only FRR write is #19083's bounded
  settle of an owed or running re-evaluation (R24 NEW-C; about 9 s worst
  case, see "Stop settles what is owed"). #19083 (below) and the fast-set restriction
  keep it from being an active route. Every fast line is one #19083 withdraws
  when its VIP leaves (the loss 10.6.0 B arm: no kernel route, NHT
  `(filtered)`).
  - **A line that registers AFTER its VIP already left** (a concurrent
    demotion) is unfiltered on FRR 10.5.1 until a re-evaluation. The batch
    requests one. If the manager stops before the drain, `Stop` settles it
    AFTER the fast-install join (Codex P2 on 137fea64f9;
    `TestFastInstallStopSettlesRebindOwedByBatch19083`).
  - So B's planned shutdown obligations (latch, join, barrier,
    `ShutdownApply`) are not needed.
  - **The remaining exceptions:**
    - Stop's settle failing: the writer lock is still busy after 2 s, or the
      rebind fails (a 2 s context plus the exec's 5 s WaitDelay). This is
      logged at ERROR.
  - The in-doubt authoritative reload (`resolveFastInDoubtLocked`) runs the
    #19083 restore first, like every diff reload. While zebra does not
    answer, it is held and retried like the others (#19083 has no override;
    see "Liveness, chosen deliberately").
    - A batch killed by `Stop` whose line FRR still applies after the settle
      (on FRR versions that answer a fresh registration without the map).
      The loss 10.6.0 P2-6 cells saw no late apply of a killed client's
      line. The caveat: vtysh may stall before sending the line.

## Callers

`pkg/daemon` (lifecycle), `pkg/grpcapi` (show commands).

`FullConfig.PreferredRoutes` (#1827) carries the ip-monitoring
effective-route overlay; the daemon's `assembleFRRConfig` is the sole
`FullConfig` constructor for both the full apply path and the
routes-only actuator, so an operator commit can never wipe an active
failover route. The `ApplyFull` emission-order contract comment lists
the overlay as step 7.

## Dependencies

`pkg/config` only.

## Managed-section markers

`! BEGIN BPFRX MANAGED CONFIG` … `! END BPFRX MANAGED CONFIG`. User-edited
content **outside** the markers is preserved across `ApplyFull`. Don't
move or rename the markers — they're literal strings.

`writeManagedSection` strips every old managed block before re-appending the
new one. All managed-section writers and readers (`stripManagedSection`,
`StripManagedSectionFile`, `writtenStaticLines19050`,
`writtenSectionBindsStaticNHT19083`, and the four
`qnhMetric*FromManagedConfig11447` readers) locate markers through one
shared helper (`findManagedSectionBounds` / `extractManagedSection` in
`manager.go`). Three framing/corruption hazards are handled defensively
because the file also carries operator content:

- **Whole-line marker anchoring (#19455).** Markers match ONLY when occupying
  an entire line (starting at byte 0 or immediately after `\n`, and ending at
  `\n`, `\r\n`, or EOF). Unanchored `strings.Index` matched `! END BPFRX
  MANAGED CONFIG` inside a BGP neighbor description (or AS-path/community
  regex), truncating every later strip mid-line, leaking the remainder of the
  managed section (including routing-auth secrets) outside xpf ownership on
  both `writeManagedSection` and factory-reset `StripManagedSectionFile`, and
  truncating managed-section readers before trailing static routes or QNH
  route-maps. Every rendered line begins with a keyword, leading whitespace,
  or a fixed comment, `sanitizeFRRValue` strips CR/LF from free-text fields,
  and `writeManagedSectionWithPrior` fails closed if a section body ever
  contains a whole-line `markerBegin` or `markerEnd` (and always terminates
  `section` with `\n` before emitting `markerEnd`).
- **Orphaned begin / missing end (#1646).** A torn write can leave a begin
  marker with no end. The strip discards the begin-to-EOF tail rather than
  appending a second block (which a later write would over-cut).
- **Stale end before begin (#2908).** The end-marker search is anchored
  strictly *after* the begin marker line. An unanchored `strings.Index(content,
  markerEnd)` from index 0 would match a stale/orphaned end marker that
  appears *before* the live begin marker (operator hand-edit, interleaved
  partial copy, external tooling), returning `end < start`; the strip
  `content[:start] + content[end:]` would then DUPLICATE the text between
  the stale end and the begin while leaving the live begin in place —
  two begin markers and a corrupt block that FRR reload rejects. Anchoring
  keeps `end >= start`, so the slice can never duplicate.

## The sequence bound and the renderer share ONE expansion (#7526, #12066)

`config.MaxRouteMapSequences` is admission's ceiling on how many route-map
sequences a policy may expand to; rendering past FRR's maximum sequence number
"poisons the ENTIRE frr-reload", which is why the bound exists at all.

**The bound and renderer disagreed on the cardinality.** `fromPrefixListRefs`
expands one referenced prefix-list NAME into one match line **per family it
holds** — a mixed v4+v6 list yields an `ip` ref and an `ipv6` ref so both
families bind a family-correct match (#2607). `RouteMapSequenceCount` counted
`len(term.PrefixList)` — names, family-blind. So a policy referencing
mixed-family lists rendered up to **twice** the sequences admission approved,
and a config sitting just under the ceiling rendered past it.

A second OR dimension is `from protocol [...]` (#12066). FRR stores only one
same-type `match source-protocol` rule per route-map sequence, replacing an
earlier rule; the renderer must therefore emit one sequence per distinct
canonical source protocol. `config.CanonicalSourceProtocol` delegates to
`config.FRRRoutingProtocolKeyword`, the shared routing-domain mapping also used
by strict validation: it normalizes aliases (`direct` to `connected`), trims
whitespace, and folds case before deduplication. Thus `[ bgp "bgp " ]` and
`[ BGP bgp ]` each produce one match; first-seen order is preserved. Unknown
tokens from lenient paths remain raw, so distinct unknown values do not
collapse. `emitVariants` crosses that dimension with destination-prefix variants (`termDestinationSeqCount`: per-family route-filter split or prefix-list refs, unified by family union when both appear in one term under #19330), communities, and AS paths, and `RouteMapSequenceCount` multiplies by the unique canonical protocol-set size too. Otherwise the
renderer could exceed the sequence ceiling without the commit-time bound
noticing.

The fix is not to duplicate family resolution in the bound; it is to share the
family mapping. `config.PrefixListFamilies` decides WHICH families a list holds
and is read by both. `prefixListFamilies` here keeps only the mapping to FRR's
`ip`/`ipv6` match keywords, which are FRR spellings; the count includes each
dimension of the renderer's Cartesian expansion, with every multiplication
overflow-checked.

`RouteMapSequenceCount` and `ComposedChainSequenceCount` therefore take the
`*PolicyOptionsConfig`. It is **required, not optional**, so the compiler
enumerates every call site — an optional table would be nil exactly where it
matters and the count would silently fall back to the family-blind answer.

Three things the mutation matrix established that inspection did not:

- The nil/empty-list fallback to IPv4 was **duplicated** here, and the duplicate
  made the config-side normalization dead — removing it changed no behaviour
  because this fallback silently covered for it. Two places deciding the same
  thing is the disease, so the duplicate is gone.
- A term with **no** `from-prefix-list` must count 1, not 0. Zero multiplies the
  whole term's cross-product to zero, so the bound would report that a large
  policy expands to nothing and admit anything. That is the most common term
  shape and it was uncovered.
- An **undefined or empty** referenced list counts as ONE family: the renderer
  still emits one fail-closed NOMATCH match line for it.

The saturation contract is unchanged and was verified rather than adjusted:
`checkedMulU64` and the running-sum guard clamp to `math.MaxUint64`, and
admission rejects strictly `> MaxRouteMapSequences` — saturating at the ceiling
instead would make an over-limit count equal the accepted maximum.

The regression test asserts the **agreement**, not a literal: it renders the
policy, counts the emitted sequence lines, and compares that to what the bound
predicts. Pinning a number I computed would encode which of the two I decided to
trust, and this issue is precisely a case where one of them was wrong.

## An undefined route-map name DENIES (#6807) — the repo said the opposite

**FRR does not permit-all on a dangling route-map reference. It denies.**
This page, eight production comments and three tests all asserted the
opposite for years; every one of those claims is corrected in place and
this section is the reference.

FRR `stable/10.6` `bgpd/bgp_route.c` — the deployed line
(`vtysh -c 'show version'` on the test cluster reports FRRouting 10.6.0):

```c
bgp_input_modifier:   rmap = route_map_lookup_by_name(rmap_name);
                      if (!rmap) return RMAP_DENY;

bgp_output_modifier:  if (!rmap_name) return RMAP_PERMIT;
                      rmap = route_map_lookup_by_name(rmap_name);
                      if (rmap == NULL) return RMAP_DENY;
```

Read the two arms carefully, because the distinction is the whole point:

| state | FRR result |
|---|---|
| **no** `route-map` attached to the neighbor/AF | **permit** (`RMAP_PERMIT`) |
| attachment **names** a map that does not exist | **deny** (`RMAP_DENY`) |

So the failure directions are the reverse of the intuition the old comments
encoded:

- **Omitting the ATTACHMENT** = no policy = permit-all = fail **open**.
- **Omitting the DEFINITION** while keeping the attachment = deny-all =
  fail **closed**, but as a silent, total withdrawal.

### What #6807 fixed

`generatePolicyOptions` (#5701) and `renderComposedRouteMap` (#5732) skip a
policy whose Cartesian expansion would exceed FRR's route-map sequence
ceiling, because a `route-map <name> permit 70000` line makes FRR reject the
command and **poisons the whole vtysh-batched `frr-reload`** — not just that
policy. That skip is correct and is unchanged.

What was wrong is that the skip emitted **nothing**, while BGP rendering
emits the attachment independently off the policy's presence in
`PolicyStatements`. The result was a live `neighbor <ip> route-map <name>
in|out` naming a map FRR could not resolve → **every route on those
neighbors withdrawn**, with one `slog.Warn` as the only signal, on a path
(`tolerant load / peer-sync / rollback`, #1960) that exists precisely so a
node can come up.

Both sites now emit a **bounded explicit deny** under the referenced name:

```
route-map <name> deny 10
exit
```

One sequence, so it can never approach the ceiling the skip exists to respect.
Each source-protocol-specific redistribute map is quarantined under the same
rule when its filtered expansion exceeds the sequence limit; the corresponding
`redistribute <proto>` attachment always names that bounded deny map.

### Why deny and not "drop the attachment too"

Dropping the attachment is the only other option that renders, and it means
**no policy at all** — Junos BGP default-accept, advertising or accepting
every route the operator's policy existed to filter. That is fail-open on an
authorization decision, the direction this project does not take (cf. #3333
lo0/host-inbound, #3392, #6790). Failing the render outright is not available
either: this path serves the tolerant/peer-sync/rollback config that must not
brick (#1960).

So the OUTCOME is unchanged (deny). Three things change:

1. it is **deliberate** rather than an accident of FRR's undefined-map
   behaviour;
2. it is **visible** — `show route-map <name>` shows an explicit deny instead
   of nothing, which is the difference between diagnosing a total route
   withdrawal in minutes and in hours;
3. it is **stable** — a later change that "cleans up the dangling reference"
   can no longer silently convert the deny into a permit.

### The withdrawal is alertable, not just logged

A quarantined policy is still an **outage** — every route on a neighbor
carrying one of its attachments is withdrawn until the policy is reduced.
Before #6807 the only signal was one `slog.Warn` at render time, which
nothing alerts on: a total route withdrawal looked exactly like a healthy
box to every dashboard.

`Manager.QuarantinedRouteMaps()` returns the sorted names the LAST rendered
managed section quarantined, and `xpf_frr_route_maps_quarantined` publishes
its length. **Alert on `> 0`.**

Two properties the metric depends on, both bound by tests:

- The set is **rebuilt from scratch on every `buildManagedSection`**, so an
  operator who reduces the policy and re-commits stops being paged — an
  alert that keeps firing after the fix gets muted, and a muted alert is
  how the next real one is missed.
- The gauge publishes an explicit **0** on a healthy box rather than going
  absent, because `xpf_frr_route_maps_quarantined > 0` cannot tell "nothing
  quarantined" from "this series stopped being reported". It is published
  only when the FRR hook is actually wired, so a daemon that never consulted
  FRR reports nothing rather than a confident zero.

An oversized policy can quarantine its base BGP map, one filtered map per
redistribute source protocol, and its QNH-integrated static map, so the gauge
counts each affected route-map.

### The undefined-policy asymmetry (#7625) — emptied half resolved

The `#2473`/`#2490`/`#2539` guards drop a reference to an **undefined**
(never-authored) policy. Under the corrected semantics that drop *produces*
permit-all — the leak those guards were written to prevent. #7625 splits that
into two shapes, because they are not the same defect:

| authored chain | after the drop | before #7625 | now |
|---|---|---|---|
| `[GHOST]` | `[]` | no attachment → **permit-all** | bounded deny |
| `[REAL, GHOST]` | `[REAL]` | attachment to `REAL` | unchanged |

**Emptied → bounded deny.** Every member unresolvable meant no `route-map`
line at all, and an *absent* attachment is the one shape FRR permits. So the
direction the operator filtered hardest ended up unfiltered — a hole, not a
degradation. The attachment sites now resolve through `bgpNeighborImportRef`
(`policy_chain_emptied_deny_7625.go`) / `bgpNeighborExportRef`
(`bgp_default_export_15157.go`, wrapping `bgpNeighborExportChainRef` in
`policy_chain_emptied_deny_7625.go`), which reference a reserved
`xpf-emptied-chain-xpf-chain` deny. Reference and definition are
emitted together, so #6807's "every referenced name is defined in this section"
property holds **by construction** rather than by the reference being dropped.
The name is quarantine-counted, so it shows up in
`xpf_frr_route_maps_quarantined` like the oversized cases.

**The scope asymmetry is real (#15159).** A bare protocol token (`static`,
`direct`) in the GLOBAL `protocols bgp export` list means
`redistribute <proto>` on a separate router-global path, so such a list also
filters to empty — but attaching a deny there would withdraw every route to
the peer, a worse outage than the bug. At group/neighbour scope there is no
redistribute rendering from the neighbour's own list, and on import there is
no redistribute construct at all, so the same token is just a name that
resolves to nothing and must deny. The exclusion is therefore
global-export-only: a neighbour-level token previously escaped the deny,
suppressed the global export chain, and left the peer with no outbound
route-map at all.

**Narrowed chains close their permit fall-off without deleting survivors
(#8363/#10129/#10821).** Filtering an undefined policy member out of a BGP chain
can leave the surviving subset to fall off into Junos BGP default-permit. The
rendered filter then accepts or advertises routes the missing member was meant
to reject.

- xpf does not insert a synthetic deny member at a non-suffix ghost position.
  A chain member with a terminating policy default makes
  `renderComposedRouteMap` stop there, deleting every later survivor; a
  `[GHOST, REAL]` chain could therefore become deny-all.
- Instead, a private route-map alias re-renders all retained members in order
  and appends an unconditional trailing deny. This preserves legitimate
  survivors while denying routes that otherwise fall off. Suffix fall-through
  and empty survivors use this behavior since #10129. Shared
  standalone/composed maps remain unchanged for intact attachments.
- #14700: a trailing deny cannot restore a ghost authored before or between
  survivors (it was ordered to preempt their permits), so non-suffix
  fall-through/empty sites are refused by the collision belt instead of
  attaching the alias — unless every ghost follows a provable terminator,
  in which case the ghost is unreachable and the shared map is safe.
- A trailing deny is unreachable when the retained chain already terminates
  for every route. A non-suffix attachment remains on its shared map only when
  every ghost is provably after a match-all term or terminating policy default;
  otherwise the apply fails closed rather than retaining a reachable
  permit-default fall-off. Terminating-default/match-all suffix survivors stay
  shared because the ghosts are already after their terminator.

Rollout follows #10129 Phase 2's immediate-deny decision. Strict commit rejects
undefined references, so affected configurations arrive through tolerant load,
HA peer-sync, or rollback; render-time alias collision checks fail those paths
closed if an alias could merge with another route-map. `warnNarrowedChains`
still logs the authored, retained, and discarded members and reports the
narrowed shapes.


| gauge | meaning |
|---|---|
| `xpf_frr_policy_chains_narrowed` | attachments filtered by less than authored. Alert on > 0. |
| `xpf_frr_policy_chains_narrowed_deny_safe` | suffix-shaped subset only; non-suffix sites are refused at apply (#14700). |

They remain deliberately **separate** from `xpf_frr_route_maps_quarantined`,
whose documented meaning is that every route on those neighbors is being
*withdrawn*. A narrowed chain withdraws nothing, so folding it in would fire
that alert for non-withdrawals. Both sets are rebuilt per render, so a config
that stops narrowing stops reporting.

The suffix-shape gauge remains a position census, not the complete alias
population. It remains useful for the separate member-insertion hazard, not as
a production switch or migration gate. Before narrowing was measured, the
rendered section was self-consistent and the session worked, but `show route-map`
displayed a well-formed policy that was simply not the one the operator wrote.

**Reachability.** Strict commit rejects an undefined policy reference in either
direction (`config.TestBGPNeighborImportTypoRejected`), so no commit-time
surface was added: these configs reach the renderer only on the lenient load /
HA peer-sync / rollback path (#1960), having committed on an older binary or
arrived from a peer. Two render-side collision guards fail the apply **closed**, because
FRR merges same-named route-maps and a merge would fuse permits into the deny
(reopening the hole) while corrupting the other object's filter in the same
step. Both are required — neither sees the other's case:

- `emptiedChainDenyCollision` — an operator policy-statement **named** the
  reserved name.
- `bgpComposedChainCollision` — a composed chain that **derives** a reserved
  generated name. The reserved suffix does *not* make the fixed generated
  names unforgeable, which an earlier version of this section wrongly
  implied: strict rejects a policy-statement whose name *ends* in
  `-xpf-chain`, but nothing stops several legally named policies from
  joining into one — `composedChainName(["xpf","emptied","chain"])` is
  byte-identical to `xpf-emptied-chain-xpf-chain`, and
  `composedChainName(["xpf","default-export"])` to the #15157
  `xpf-default-export-xpf-chain` (#16871). `bgpComposedChainCollision`
  consults the single `reservedGeneratedRouteMaps16871` table so a future
  generated name needs one new entry, not a new hand-written belt.

## Cluster mode: a static may not resolve through a blackhole (#19083)

`cluster_static_nht_19083.go`. In cluster mode the managed section binds
staticd's next-hop tracking, for both address families, to a route-map that
refuses resolution through a BLACKHOLE next hop:

```
route-map xpf-static-nht-xpf-redist deny 10
 match ip next-hop type blackhole
route-map xpf-static-nht-xpf-redist deny 20
 match ipv6 next-hop type blackhole
route-map xpf-static-nht-xpf-redist permit 30
ip nht static route-map xpf-static-nht-xpf-redist
ipv6 nht static route-map xpf-static-nht-xpf-redist
```

**Why.** After a graceful HA stop, or a planned move away, the node's VIPs are
gone. An owned static's gateway, on the RETH subnet, then resolves
recursively through the cluster `Null0` default (`renderClusterModeDefaults`).
FRR kept it as an ACTIVE kernel blackhole that redistribution exported from a
node that forwards nothing (#19083, measured on loss). With the map, a static
rendered as a PLAIN gateway goes inactive by itself when its gateway's
connected route leaves (the coverage boundary is below). The fix does not
depend on a shutdown write: two earlier designs did, and their review findings
(budget, partial apply, overlay loss, lock order) are why this one does not.
`Stop` writes to FRR only to settle a re-evaluation that was owed or running
(below).

**Mechanism** (FRR 10.5.1 source, `zebra/zebra_rnh.c` and
`zebra_routemap.c`):
- zebra applies a client's NHT map to a COPY of the route that resolves the
  next hop (`copy_state`).
- The copy keeps the nexthop group but not the tag, so a `match tag 2500` map
  never matches (measured, then explained from source).
- `match ip|ipv6 next-hop type blackhole` reads the resolving nexthop's type.
- A deny marks the client's resolution `(filtered)`, so staticd installs no
  path.

The udp premise cells are in `docs/log/19083.md`. Over existing statics, the
blackhole-only ones were withdrawn within 3 s of binding the map. A static
whose gateway route then LEFT was withdrawn within 3 s. A gateway through a
real interface route stayed.

**Scope:**
- **Cluster mode only.** The cluster default and VIP ownership are cluster
  constructs; standalone renders nothing.
- **The default VRF only.** The top-level binding is per VRF, and the cluster
  defaults exist only in the default VRF. Statics of `virtual-router`
  instances (`vrf NAME`) are unchanged. Statics of `instance-type forwarding`
  instances render as `ip route ... table N`: they ARE default-VRF statics
  whose next hops resolve in the main table, so the map applies to them too,
  and the discard-anchor warning does not cover them (R22 #6).
- **The map filters staticd only.** It never filters another client's next
  hops. The re-evaluation below is not as narrow (see "Cost").
- **Recursion is otherwise unchanged.** Recursion through a real gateway route
  (a real default included: #12613's contract) still works.

**Coverage boundary: plain gateways only** (R22 #1;
`TestStaticNHTMapCoverageBoundary19083`). staticd consults next-hop
tracking only for a plain gateway. It installs a gateway WITH an interface,
or an interface alone, whenever the interface exists, so the map has no
effect on those (FRR 10.5.1 `staticd/static_zebra.c:479-497`).
- **Default v4** (`next-hop A`) renders a plain gateway: covered.
- **Default v6** on a RETH subnet is interface-qualified by inference
  (`inferIPv6StaticNextHopInterfaces`). The map does not act on it. It goes
  inactive through zebra's connected-on-that-interface check once the VIP's
  subnet leaves (udp 10.5.1, row Q6).
- **Operator shapes that stay ACTIVE and exportable after a graceful stop:**
  - `qualified-next-hop A interface <reth unit>` (v4): the RETH /32
    placeholder keeps the unit numbered, so zebra goes on-link (row Q4);
  - an interface-only next hop;
  - a v6 link-local gateway (`fe80::/64` stays connected).

  These are the documented residual, filed with fix options as #19122.

**Changed behaviour, by design.** A static whose gateway resolves only
through an operator discard/reject route or a generate-route aggregate also
goes inactive. It is no longer installed or exported as an active blackhole.
- This agrees with the userspace helper. Its recursion
  (`recursive_static_target_v4/_v6`) already returns no target on a
  discard/reject row, and generate routes reach it as `Discard` rows.
- It also agrees with Junos, where the next hop is unreachable.
- An operator who used the pattern to originate a blackhole for the prefix
  should configure that prefix as a discard route. The compiler warns about
  the pattern (`validateStaticDiscardAnchorWarnings19083`).

**Names.** Both maps end in `config.ReservedRedistSuffix`.
- A strict commit refuses an operator policy-statement with that suffix.
- The tolerant load and peer-sync paths only warn, so both names are in the
  final-name belt (`emittedRouteMapFinalCollision16867`) under ClusterMode.
  An operator map that renders to either name refuses the apply before any
  write.

**Residual: a fresh registration bypasses the map.** zebra answers a NEWLY
registering client without applying the map (`zebra_add_rnh_client`). The same
holds when the next hop is already tracked by another client (bgpd): the new
client gets the unfiltered state. A static that registers while its gateway
already resolves only through a blackhole is therefore unfiltered until the
next NHT event for that next hop (measured on udp).
- `ReevaluateStaticNHT19083` forces such an event. It rebinds to the
  identical, normally unbound `xpf-static-nht-b-xpf-redist` and back, because
  `ip_nht_rm_add` re-evaluates only when the bound name changes, and
  unbinding would briefly re-install the filtered statics. It runs under
  `reloadMu` and writes no `frr.conf`.
- Production callers REQUEST it (`RequestStaticNHTReeval19083`, non-blocking,
  safe under `reloadMu`). Requests coalesce: one drain runs 100 ms
  (`staticNHTRebindDebounce19083`) after the first request of a burst, under
  `reloadMu`; every request until that drain takes `reloadMu` rides on it; a
  request made while the drain is rebinding schedules exactly one more (one
  running plus one pending, nothing dropped). A failed rebind is logged, not
  retried: the restore below keeps filtering safe.
- **Stop settles what is owed** (Codex P2 on 137fea64f9). A requested rebind
  that no drain completed may cover a static that registered unfiltered (FRR
  10.5.1) after the event that requested it. An example: a fast-install line
  that registered after a concurrent demotion removed its VIP. So a drain
  that finds the manager stopping leaves the request owed, a drain cancelled
  mid-rebind owes it again, and `Stop`, after its workers exit, runs it with
  its own context (`settleOwedStaticNHTRebind19083`). It is bounded: the
  writer lock is polled for at most 2 s, and the rebind exec gets a 2 s
  context plus that exec's 5 s WaitDelay (`staticNHTStopBudget19083`). If
  either fails, the residue is logged at ERROR and `Stop` returns.
  - This is the only FRR write `Stop` makes, and only when a rebind is owed
    or running: the rebind's binding lines (R24 NEW-C). Its worst-case
    addition to `Stop` is about 9 s: 2 s for the lock, 2 s for the exec, and
    the exec's 5 s WaitDelay. That is inside the unit's `TimeoutStopSec=20`.
    With nothing owed or running, `Stop` writes nothing to FRR.
- The daemon requests it after a demotion's VIP removal
  (`triggerStaticNHTReeval19083`).
  - On master nothing registers a static inside that window. The demotion
    render only prunes, so the trigger closes little there.
  - Its real target is #19050's fast install, which requests a rebind after
    each batch through the same coalescing primitive.
- **What stays residual:**
  - **(i)** FRR restarting without xpfd while the owner render is on disk.
  - **(ii)** A commit, or an FRR or xpfd start, that registers a static whose
    gateway already resolves only through a blackhole. The case that matters
    is a non-RETH recursive static kept on BOTH nodes (`staticHopActive`):
    on the standby its gateway resolves through the cluster `Null0` default,
    so it registers as an active, exported blackhole and stays one until
    that node's next NHT event for the gateway (a demotion, or any change at
    0/0). That is history-dependent, and not worse than master, where it
    stays one forever.
    - One option, not implemented: also rebind after a cluster-mode reload
      that added static lines, at one more re-evaluation per such apply.
  - **(iii)** A registration that FRR completes after the graceful-stop VIP
    removal, which runs after `frr.Stop()`.

**Cost of a rebind** (R22 #2). Each bound-name change runs zebra's forced
evaluation of EVERY tracked next hop of that family, for EVERY client:
- staticd re-sends its statics;
- bgpd re-runs bestpath for the paths on those next hops.

A rebind is two such evaluations per family. That is why every production
caller goes through the coalescing request, and why the loss lab measured the
staticd churn across one RG move (loss 10.6.0: an upper bound of v4 +6/+14 and
v6 +10/+6 added-or-updated/deleted, the demotion reload included; bgpd was not
running there).

**An interrupted rebind is restored before the next diff reload** (Codex P1 /
R22 #5).
- **The window.** A partial rebind (a rejected line, a kill, a deadline) can
  leave the ALTERNATE map bound. Filtering is unchanged. But frr-reload.py's
  delete pass runs before its add pass, so a diff reload would unbind the
  alternate before binding the primary. In that window every filtered static
  re-installs as an active, exported blackhole.
- **The flag.** `staticNHTRestorePending19083` (under `reloadMu`) is set:
  - from before every rebind batch, until the batch fully applies;
  - by `New`, because a previous xpfd may have been killed mid-rebind.
- **The restore.** `restoreStaticNHTBindingLocked19083` runs first in every
  diff-reload path (`reloadLocked`, `retryReloadOnce`, and #19050's in-doubt
  authoritative reload). While a restore is pending and the section binds the
  primary, the reload starts only after zebra is POSITIVELY read
  (`show ip|ipv6 nht route-map`) with the primary, or nothing, in BOTH
  families:
  - the primary or nothing (a fresh FRR, which the reload binds), read in
    both families: settled, no write;
  - anything else, an unreadable family included: the primary is bound
    DIRECTLY (one name change, no unbound moment; idempotent when already
    bound) and then read back;
  - after that write, the reload starts on a primary/primary read-back, or
    on a read-back zebra answered but that has no parseable static row (a
    parse miss: an ERROR is logged and vtysh's success is trusted, since the
    write replaced both families). That keeps an FRR output-layout change from
    wedging every apply on every cluster node from startup (R24 NEW-1).
  - A read command that vtysh itself does not know is the same command drift
    (R24 NEW-A). vtysh prints `% Unknown command: ...` on stdout and exits 1
    (probed on FRR 10.5.1, udp fw1). `realExecutor.Vtysh` now carries up to
    512 bytes of stdout in its error, and the read classifies that error as
    a parse miss, not an exec failure: it can never succeed, so failing
    closed on it would hold applies forever.
  - The reads call the executor directly, deliberately BYPASSING `m.vtysh()`
    and its `diagcmd.VtyshLimiter` funnel (R24 NEW-D). The restore runs under
    `reloadMu` ahead of every FRR apply, so an `ErrVtyshBusy` from diagnostic
    commands saturating the limiter must never hold applies. It is at most
    four bounded reads per restore, not a diagnostic stream.
  - It fails closed (pending kept, error returned, the reload not started, the
    degraded retry repeats it) on a failed write, a read-back exec that failed
    or timed out, or a family positively read back as anything but the
    primary (Codex P1 on d8b6021582: an unreadable state used to let the
    reload run).
  - The parser is pinned by real `show ip|ipv6 nht route-map` captures from
    FRR 10.5.1 and 10.6.0 (`testdata/show_*_nht_routemap_*_19083.txt`).
  - A standalone section reads nothing and does not settle the flag, since
    its reload may fail and leave the alternate bound for a later cluster
    apply (R24 P3-3).
- **Liveness, chosen deliberately** (R24 P3-2, Codex P3 on 137fea64f9). Each
  read has its own 3 s budget (`staticNHTReadTimeout19083`) and the write its
  own 5 s, so one restore holds `reloadMu` for at most four reads and one
  write (plus the exec WaitDelay).
  - **When applies are held:** zebra is not answering, or not accepting,
    the binding restore. Each FRR apply stays held while:
    - the direct write fails;
    - a `show ip|ipv6 nht route-map` read-back exec fails or exceeds its
      3 s;
    - zebra positively reports a non-primary binding after the write.

    This is NOT the same condition as frr-reload.py failing (a different
    command, a longer budget). Nothing gives up automatically, by design: a
    give-up would reopen the unbound window.
  - **When they are not held:** once the write succeeded, two cases never
    hold applies (see above):
    - output zebra returns that the parser cannot read;
    - a read command vtysh itself does not know (`% Unknown command`, exit 1).
  - **What the operator sees** (`heldStaticNHTRestoreLocked19083`). A held
    apply is retried by several callers:
    - the degraded retry: 15 s, 30 s, 60 s, then every 5 min;
    - the ip-monitoring actuator: every 3 s while its state is dirty
      (`ipmon.DefaultThrottle`);
    - each commit or HA reconcile.

    A zebra that fails fast would therefore log every 3 s, so the log is
    rate-limited per held episode:
    - the FIRST held attempt logs this ERROR:

    `frr: FRR applies HELD: zebra did not answer or accept the static NHT
    binding restore. Recover zebra (find the fault; if zebra is wedged,
    systemctl restart frr, which withdraws FRR's routes until it is back).
    The degraded retry then restores the binding and reloads, with no xpfd
    restart (#19083)`

    - later held attempts log `frr: FRR applies still HELD ...` at WARN at
      most once a minute (`staticNHTHeldLogEvery19083`), with
      `held_attempts`, and are Debug otherwise;
    - the restore succeeding logs one INFO (`FRR applies resume`) and ends
      the episode. A later episode logs its ERROR again.

    The callers' own lines (`FRR reload failed`, `FRR degraded-retry reload
    not started`, the ip-monitoring "staying dirty" WARN) carry the restore
    error too.
  - **Operator recovery:** restore zebra's ability to answer vtysh:
    1. find the zebra fault;
    2. if zebra is wedged, `systemctl restart frr` (never `systemctl reload
       frr`, #1880).

    The held apply already armed the degraded retry. Its next tick reads
    zebra, binds the primary directly, verifies it and runs the reload. No
    xpfd restart is needed (`TestStaticNHTRestoreRecoversWhenZebraAnswers19083`).
  - **There is no operator override.** Folds 4-5 had one, a marker file
    under `/run/xpf` that released a held reload. Two consecutive review
    rounds found defects in that mechanism itself (Codex P2s on 18eb95d167
    and afd8ae325c: it erased the restore debt, a failed removal re-granted
    it, and its wall-clock episode scoping broke on a clock step). It was
    removed, not patched again. A marker left on a node has no effect
    (`TestStaticNHTRestoreOverrideRemoved19083`).

## Gotchas

- Static routes have RETH names (`reth0`) but FRR wants the physical
  member name in cluster mode. The package translates via `RethMap` from
  the typed config.
- `InstanceConfig` has two rendering modes (#1827 PR-2):
  `VRFName != ""` renders `vrf <name>` (virtual-router instances);
  `VRFName == ""` with `TableID > 0` renders `table <id>`
  (`instance-type forwarding` instances — no VRF device exists, and the
  table must match the FBF/PBR `ip rule` target and the dataplane's
  `<ri>.inet.0`). `renderPreferredRoutes` resolves an overlay entry's
  instance via `InstanceConfig.Name`; legacy callers that never set
  `Name` keep the historical `vrf-<name>` rendering.
- IPv6 next-hops without an explicit interface require `IPv6NextHopInterfaces`
  for link-local resolution — link-local addresses alone are ambiguous to
  FRR. The map is built by `inferIPv6StaticNextHopInterfaces`
  (`pkg/daemon/daemon_run.go`); `generateStaticRoute` uses an explicit
  `NextHopEntry.Interface` first and falls back to this map only for an
  unqualified next-hop. It also resolves the **ip-monitoring overlay's**
  literal next-hops (`RouteOverlayEntry.NextHop`, passed as the second
  argument, #3759) so a link-local preferred-route next-hop renders with
  the same interface scope as a static route — `renderPreferredRoutes`
  looks the scope up under the same VRF key the render uses (`""` for
  master + `instance-type forwarding`, `vrf-<name>` otherwise).
- **Link-local (`fe80::/64`) static next-hops (#2452).** A link-local
  next-hop is interface-scoped and FRR rejects `ipv6 route <dst> fe80::x`
  without a trailing `<iface>`. Link-local addresses are never declared
  under `unit.Addresses` (the kernel auto-assigns them), so
  `inferIPv6StaticNextHopInterfaces` adds a synthetic `fe80::/64` candidate
  per IPv6-capable logical interface. Disambiguation rule for an
  **unqualified** link-local next-hop: (1) if the operator wrote
  `qualified-next-hop fe80::x interface <if>` / `next-hop fe80::x interface
  <if>` the explicit interface is used directly and inference is skipped;
  (2) otherwise it resolves only when exactly ONE IPv6-capable interface is
  in scope (the single defensible answer); (3) with multiple IPv6
  interfaces and no qualifier the next-hop is genuinely ambiguous — the
  inference refuses to guess (leaves it unresolved) rather than route to the
  wrong link, and the operator must add an interface qualifier.
  The Rust userspace helper follows the same rule: its in-table connected
  candidates must collapse to one egress before an unqualified link-local
  next-hop can bind. Multiple candidates leave the helper route at ifindex 0,
  matching the daemon's unresolved/no-route disposition rather than selecting
  whichever address row appears first. Explicit interfaces remain authoritative.
- **Static `next-hop [ a b ]` ECMP list (#3872).** A static route's
  `next-hop [ gw1 gw2 ]` is the canonical Junos ECMP spelling — multiple
  next-hops = equal-cost multipath. The schema `next-hop` leaf is `multi:
  true, valueList: true` (`schema_routing.go`) so the bracket list collapses
  onto one leaf in both AST shapes, and the compiler
  (`compileStaticRoutes`) reads EVERY gateway from `Keys[1:]` (plus separate
  `next-hop` statements). Each gateway becomes a `NextHopEntry`, and
  `generateStaticRouteInTable` emits one `ip route` line per next-hop → FRR
  installs equal-cost multipath. Before #3872 the leaf was a plain container
  and the compiler read a single address, so `next-hop [ a b ]` silently
  installed only the first gateway. A plain list carries NO per-next-hop
  preference (all equal-cost) — kept distinct from the floating
  `qualified-next-hop` backup below.
- **Static gateway family (#11421).** The userspace FIB requires a numeric
  next-hop to match its route's destination family: an IPv6 gateway on an IPv4
  route is valid RFC5549 syntax for FRR/Linux, but the helper parser otherwise
  loses it and produces `NoRoute`. Strict commit rejects either family
  mismatch. On tolerant load / peer-sync, the shared
  `StaticRouteNextHopFamilyMismatchReason` drops the entire route from FRR and
  the helper snapshot, while the shared static-route exclusion map gives the
  show surfaces the same `NOT INSTALLED` reason. The Rust snapshot builder also
  fails closed on a mismatched literal before its family-specific parser runs.
- **Protocol distances on the Junos scale (#16620/#17735/#19363).** Static
  `preference` values are Junos preferences and render VERBATIM as the
  FRR static distance (see the #12060 range note below), so protocols with
  FRR distance knobs are pinned to their Junos preferences in every stanza
  (global and per-VRF): OSPF/OSPFv3 `distance ospf|ospf6 intra-area 10
  inter-area 10 external 150`, BGP `distance bgp 170 170 170` (external,
  internal, local — Junos has one BGP preference), and RIP `distance 100`.
  In FRR `bgpd`, `distance bgp` stores into per-`(afi,safi)` fields, so a
  router-level `distance bgp 170 170 170` pins IPv4 unicast only and leaves
  IPv6 unicast at FRR's 20 (eBGP) / 200 (iBGP) defaults (#19363).
  `renderBGP16125` therefore also emits `  distance bgp 170 170 170` inside
  `address-family ipv6 unicast` (both global and per-VRF) whenever that AF
  block is opened (IPv6 peers, IPv4-peered `family inet6 unicast`, IPv6
  redistribution, multipath, or dampening), keeping IPv6 static, OSPFv3,
  and BGP arbitration on the Junos scale.
  FRR stable/10.6 has NO IS-IS distance knob (no CLI/YANG leaf; isisd sends
  no ZAPI distance), so zebra fixes IS-IS at 115 rather than Junos 15 (L1) /
  18 (L2). Consequently, same-table active RIP+IS-IS is rejected at strict
  commit: zebra would select RIP 100 over IS-IS 115, reversing Junos's
  IS-IS-over-RIP order. A tolerant load warns and the FRR renderer withholds
  RIP, preserving the Junos-preferred IS-IS route.
  Static preferences 15..114 are also rejected when IS-IS is active: no
  FRR distance can make such a static lose to fixed IS-IS 115 while still
  preserving the user's Junos ordering, and the tolerant renderer withholds
  that static route. This applies to qualified-next-hop preferences too.
  The helper FIB uses Junos-scale distances, not zebra's rendered values;
  for imported IS-IS routes it conservatively uses preference 15 because
  kernel protocol metadata does not identify the L1/L2 level. The
  `protocol_distance_16620_test.go` arbitration proof now checks every
  static preference against independent Junos values and counts an IS-IS
  divergence only where the #17735 fail-closed gate refuses it.
  DHCP 200 and cluster Null0 250 remain worse than a default static (5),
  and the ip-monitoring overlay at 1 still beats everything. Zero (omitted)
  preference renders explicitly as Junos distance 5 (#17699).
- **FRR static-distance range (#12060).** Route-level and qualified-next-hop
- **Floating static via `qualified-next-hop` (#3871).** A static route's
  `qualified-next-hop <gw> { preference N; metric M; }` is the Junos floating-
  static idiom — a primary next-hop plus a LESS-preferred backup that installs
  only when the primary is down. `generateStaticRouteInTable` renders each
  next-hop with its OWN admin distance: a next-hop carrying a per-next-hop
  preference (`NextHopEntry.HasPreference`, set by the compiler from the
  qualified-next-hop's `preference` child/inline key) uses that distance; a
  plain next-hop uses the route-level `StaticRoute.Preference` (default 5). So
  `next-hop 10.0.0.1` + `qualified-next-hop 10.0.0.2 preference 250` emits
  `ip route <dst> 10.0.0.1 5` and `ip route <dst> 10.0.0.2 250` — FRR installs
  the distance-5 primary and floats the distance-250 backup in only when the
  primary's next-hop is unresolvable. Before #3871 the qualified preference was
  folded into a single route-level `Preference`, so every next-hop rendered at
  equal cost and the floating static became equal-cost ECMP that load-balanced
  over the backup. A plain `next-hop [ a b ]` bracket LIST is equal-cost ECMP
- **IGP export metric (#11447, #12071, #12531).** The shared QNH route-map in
  `frr.conf` has destination + configured-next-hop matches and `on-match
  next`, but no QNH `set metric`. After a successful reload, the manager
  restores the metric only to `ospfd` through a daemon-scoped load and verifies
  it by readback. RIP receives its QNH metric through ripd-native
  `offset-list` lines inside `router rip` (#12531): FRR 10.7.1's daemon-scoped
  `ripd` load silently does nothing, the integrated loader broadcasts a RIP
  route-map metric into other daemons, and ripd ignores route-map `set metric`
  for redistributed statics even when present (live-verified: map readback
  metric 7, RIP database and RIPv2 wire metric 1). Each bare-static RIP stanza
  therefore gets one `offset-list <acl> out <metric-1>` per QNH destination
  (clamped so the wire metric never exceeds 16; metric 0 renders none), with a
  generated `xpf-qnh-rip-*` access-list permitting exactly that destination.
  The offset lives only in the RIP stanza, so no non-RIP daemon can apply it;
  OSPF behavior is unchanged. Policy-exported RIP keeps authored policy metric
  semantics and gets no offset. Legacy
  metric-bearing sequences are reconciled after a successful load and checked
  across the known daemons, including stale IPv6 sequences. No pre-clear runs
  before a load, since FRR loads are not transactional. Overlays are
  memory-only, so a restart loads the metric-free config until Apply. Authored
  policy `then metric` actions remain in `frr.conf` and can override the QNH
  metric; QNH metrics are never exported as BGP MED.
- **Userspace static failover by QNH metric (#11792).** The userspace snapshot
  builder emits one row per effective-preference/metric tier, preserving the
  authored preference and ordering equal-preference rows by metric. Rust tries
  those rows in order, load-balances within the first reachable equal-metric
  tier, and falls through to the next tier only when the whole current tier is
  unavailable. The management-VRF installer uses increasing Linux route
  priorities because `RTA_PRIORITY` is its single route-ordering field.
  **FRR 10.6 limitation (see [stable/10.6 static-route commands](https://docs.frrouting.org/en/stable-10.6/static.html#static-route-commands)):**
  its syntax accepts a distance but no per-route metric; same-distance
  next-hops are installed as ECMP regardless of line order. The FRR renderer
  deliberately preserves its prior distance behavior, so metric-only backup
  ordering is not available in FRR 10.6. Do not synthesize admin distances
  from QNH metrics.
- **Negative routes: `discard` vs `reject` (#5298).** A static route's
  terminal `discard` or `reject` action installs an ACTIVE no-next-hop route
  so matching traffic is dropped instead of following a less-specific route.
  The two differ in what the source sees: `discard` → FRR `Null0`
  (`RTN_BLACKHOLE`, a SILENT drop), `reject` → FRR `reject`
  (`RTN_UNREACHABLE`, drop + ICMP unreachable to the source). The compiler
  (`compileStaticRoutes`) sets `StaticRoute.Discard` / `StaticRoute.Reject`
  (mutually exclusive) from both the inline route-keys and hierarchical/
  flat-set action switches, and `generateStaticRouteInTable` emits the single
  line `ip|ipv6 route <dst> (Null0|reject) [<pref>] [vrf/table]` for either
  BEFORE the empty-next-hops guard. Before #5298 the compiler handled only
  `discard`; a committed `reject` (accepted by the schema leaf) was silently
  dropped end-to-end — no disposition, no next-hop — and the renderer then
  emitted NOTHING for the resulting no-next-hop route, so the reject prefix
  fell through to the default (a fail-wide). The userspace AF_XDP FIB folds
  `Reject` into its silent-drop disposition (`buildRouteSnapshots`, #5298) so
  the fast path drops the prefix too rather than LPM-matching a less-specific
  route; a userspace-generated ICMP unreachable (vs the kernel/FRR reject
  route's ICMP) is a follow-up. A no-next-hop route WITHOUT `discard`/`reject`
  still renders nothing (#3872), not a blackhole.
- **VRRP-VIP-only subnets (#2452 secondary).** A bondless-RETH member that
  carries only a VRRP virtual address (no matching `unit.Addresses` entry)
  also contributes its VIP subnet as a connected prefix, so a static
  next-hop inside the VIP subnet resolves to that member interface. The VIP
  is read from `VRRPGroup.VirtualAddresses` (the `unit.VRRPGroups` map
  VALUE, a CIDR string — the same field `pkg/vrrp` feeds to
  `netlink.ParseAddr`); the map KEY is `"<CIDR>_grp<id>"`
  (`compiler_interfaces.go`) and is deliberately NOT parsed as an address.
- In cluster mode the package emits a blackhole default at admin distance
  250 so traffic to the active fabric peer survives a brief
  active/active overlap. **#15158:** those internal Null0 defaults carry
  reserved route tag 2500 (`tag (1-4294967295)` on the FRR static line),
  and every generated redistribute map — the per-source
  `<policy>-static-xpf-redist` maps and the QNH metric static/policy maps
  — leads with `deny 5 / match tag 2500` in cluster mode, so `from
  protocol static` can never select them for BGP origination (#14586) or
  RIP/OSPF/OSPFv3/IS-IS export. A bare `redistribute static` (no policy
  map) attaches the generated `xpf-cluster-null0-xpf-redist` guard map
  (deny-tag, then permit) instead of the unfiltered verb. Operator statics
  are untagged and keep flowing, including an operator static default.
  Non-cluster renders are byte-identical: no tag, no deny sequence, bare
  redistribution stays bare. **#19182:** for RIP this holds on both
  redistribution paths. A RIP config with no operator group renders
  `Redistribute` as the ordered chain (`resolveRedistributeChainCluster15158`),
  even though #16866 synthesizes an implicit group for the per-interface
  gate. Whether the operator configured a group is decided before that
  synthesis and passed down; #17688's union pool applies only to
  operator-configured groups, and its bare static entries carry the same
  cluster guard map.
- **A DHCP route's `vrf` clause names the KERNEL namespace, not the Junos
  one (#9136).** `DHCPRoute.VRF` carries the BARE routing-instance name —
  the suppression maps in `renderDHCPDefaults` key on it and are internally
  consistent that way — but FRR knows `vrf-<name>`, the device
  `pkg/routing/vrf.go` creates, and an `instance-type forwarding` instance
  has no VRF device at all. `renderDHCPDefaults` previously interpolated the
  bare name, so a tenant's DHCP-learned default named a VRF that does not
  exist and a forwarding instance was given a `vrf` clause it can never
  have. Both are now resolved through **`instanceRouteTarget`**, extracted
  from `renderPreferredRoutes` so the two renderers cannot disagree:
  `vrf <InstanceConfig.VRFName>` for a virtual-router, `table <TableID>` for
  a forwarding instance, no clause when the instance carries neither (the
  master table), and the historical `vrf-<name>` on a lookup miss. The
  #5557/#8963 control-character belt still applies, now to the resolver's
  output; the `table` arm needs none, `TableID` being an int.
  Coupled to #9135: before that fix `DHCPRoute.VRF` was non-empty only for
  a dash-authored config, so this clause was rarely exercised.
- **DHCP default routes bind the originating interface for BOTH families
  (#2547).** `renderDHCPDefaults` (admin distance 200) emits `ip route
  0.0.0.0/0 <gw> <iface> 200` / `ipv6 route ::/0 <gw> <iface> 200` whenever
  the lease records an interface (`DHCPRoute.Interface != ""`, populated by
  `collectDHCPRoutes` in `pkg/daemon/daemon_flow.go` for v4 and v6 alike),
  falling back to the gateway-only form when it is empty. The IPv4 branch
  previously dropped the interface — an unintended asymmetry that left the
  kernel unable to pick the correct egress in multi-WAN / shared-gateway-IP
  deployments (default-route conflicts / blackholing).
- **Static-default precedence (#11424).** The DHCP default's distance 200 is
  compared with the effective distance of each rendered static next-hop
  (qualified-next-hop preference overrides the route-level value). Only a
  rendered static at distance <= 200 suppresses DHCP; a floating backup or
  high-distance discard/reject renders alongside DHCP and leaves FRR to select
  the preferred route. Empty non-discard routes still render nothing (#5519).

- **DHCP classless-route precedence (#11426/#12060).** `renderDHCPDefaults`
  suppresses a lease prefix when a configured static route in the same table
  contains it and its effective distance is no worse than DHCP's distance 200,
  or when a live same-table RIB route contains it. A qualified-next-hop
  preference overrides the route-level static distance. `assembleFRRConfig`
  supplies live main/instance RIB routes at each FRR apply; static protocol
  rows are excluded because staticd also stamps installed DHCP classless
  routes, which would otherwise self-suppress on the next apply. The active
  preferred-route overlay is checked directly. A dynamic `/0` is not
  classless-prefix coverage (an equal explicit IPv6 RIO `::/0` still matches a
  live `::/0` RIB route, #11738). All classless admission gates are evaluated
  through the single canonical table in `pkg/dhcp/classless_admit.go`
  (`EvaluateClasslessAdmit`, `TrustClasslessOverride`, #17329). A failed/partial
  RIB read refuses classless installs unless
  `XPF_DHCP_TRUST_CLASSLESS_OVERRIDE=1` is explicitly set (the same knob also
  overrides the #10728 martian DHCPv4 option-3/option-121 gateway gate, while
  never overriding the #11362 cluster control/fabric fence); DHCP defaults
  remain on their existing path.
- **Export references are validated at commit (#2144).** A dynamic-protocol
  `export` (OSPF/OSPFv3/BGP/IS-IS), a RIP `redistribute`, a BGP
  group/neighbor `export`, and a `routing-options forwarding-table export`
  are checked against the defined policy-statement set (and, for the
  redistribute-backed exports — OSPF/OSPFv3/RIP/IS-IS, plus a global
  `protocols bgp export` whose token is a bare protocol; a global BGP
  export that names a policy-statement renders as peer-level `route-map
  out` instead, see #2473 below — the known protocol tokens
  `connected`/`direct`/`static`/`kernel`/`ospf`/`bgp`/`rip`/`isis`) by
  `validateRoutingExportReferencesStrict` in `pkg/config/compiler.go`.
  Strict on commit/commit-check; lenient (warn) on load/HA-sync (#1960).
  This closes the render-side fail-open paths that previously turned a typo
  into broken or silent config: a BGP group/neighbor export renders
  `route-map <name> out`, where a missing route-map is unresolvable
  (see the #6807 correction below — FRR **denies**, withdrawing the peer's
  routes; this text previously said permit-all); and `resolveECMP` returns 0 max-paths
  for a missing forwarding-table policy (silently disables
  ECMP/consistent-hash). Those render fallbacks remain as
  belt-and-suspenders for a config that reaches the renderer via the
  lenient path (an older-binary persisted config or a peer-synced one). The
  bare-protocol render path also normalizes the Junos `direct` token to the
  FRR `redistribute connected` keyword (`export direct` previously rendered
  the FRR-invalid `redistribute direct`, failing the reload) — matching the
  policy-term `FromProtocols` normalization and keeping the commit gate's
  acceptance of `direct` honest.
- **BGP local-AS resolves from `routing-options autonomous-system` (#3870).**
  `generateProtocols` gates the `router bgp <N>` block on `BGPConfig.LocalAS
  > 0`, and ONLY `protocols bgp local-as` populated `LocalAS`. A canonical
  vSRX config that declares the AS at the global `routing-options
  autonomous-system <N>` (the standard Junos placement) — with `protocols
  bgp` but no `local-as` — therefore rendered NO `router bgp` block at all,
  silently, and BGP never came up. `resolveBGPAutonomousSystem`
  (`compiler_routing.go`), run once after the whole tree compiles (so
  `routing-options` and `protocols` may appear in either order), fills
  `LocalAS` from the global `autonomous-system` when `local-as` was omitted;
  `local-as` still WINS when present (Junos precedence). A per-routing-instance
  BGP without `local-as` inherits the instance's own `routing-options
  `autonomous-system` if set, else the global one. No AS anywhere leaves
  `LocalAS == 0` and the renderer omits `router bgp`; #11313 now rejects this
  on strict commit / commit-check and warns on tolerant load / peer-sync. The
  render guard remains defense-in-depth for malformed persisted configs.
- **BGP group `type internal|external` is enforced (#16567).** An internal
  group may omit `peer-as`: compilation derives it from the neighbor's
  effective local AS (neighbor/group `local-as`, else the resolved router
  AS), after all inheritance and routing-instance overrides. For example,
  `autonomous-system 65000` plus `group ibgp { type internal; neighbor
  10.0.2.3; }` renders `neighbor 10.0.2.3 remote-as 65000`.
  Strict compilation rejects an unknown or missing type value, including
  in an empty group, and rejects internal peers with a foreign AS or
  external peers with the effective local AS. An omitted `type` retains
  the existing explicit-peer-as behavior. An authored invalid `peer-as`
  is not repaired by derivation. Tolerant loads warn about invalid types
  and contradictions but preserve the existing peer-as-driven sessions;
  no `type` statement is emitted to FRR.
- **A BGP neighbor's peer-as (remote-as) is validated at commit (#2963).**
  Without an explicit/inherited `peer-as` or the internal-group default
  above, a neighbor keeps a zero `BGPNeighbor.PeerAS`, and an unguarded
  renderer would emit `neighbor <addr> remote-as 0`.
  AS 0 is reserved (RFC 7607) and FRR/vtysh rejects
  `remote-as 0`, which fails the WHOLE `frr-reload` (a single `vtysh -f`
  add-batch exits non-zero on any `CMD_WARNING_CONFIG_FAILED`) and leaves
  dynamic routing broken/stale — a commit-accepted config the routing daemon
  cannot load. `validateBGPNeighborPeerASStrict` (`pkg/config`) hard-rejects
  a neighbor whose effective `PeerAS == 0` at commit/commit-check (both the
  global `protocols bgp` and per-routing-instance scopes), naming the
  offending group + neighbor; lenient (warn) on load/HA-sync (#1960). As
  defense-in-depth the renderer (`policy_render.go`, `generateProtocols`)
  SKIPS a neighbor with `PeerAS == 0` entirely, so AS 0 never reaches
  frr.conf for a config that arrives via the lenient path (an older-binary
  persisted config or a peer-synced one) — keeping the rest of the reload
  alive instead of bricking it for every other peer. **All three
  neighbor-referencing render loops agree on that exclusion (#5518).**
  `generateProtocols` computes a single `validNeighbors` slice (`PeerAS != 0`)
  ONCE and drives the `neighbor <addr> remote-as`/`update-source`/`timers`/…
  DECLARATION loop, the address-family ACTIVATION loop
  (`inet4Neighbors`/`inet6Neighbors` → `neighbor <addr> activate` +
  `route-map … in/out`), AND the BFD peer accumulator (`bfd { peer <addr> }`)
  from it. Before #5518 only the declaration loop carried the guard: a
  remote-as-0 neighbor was kept out of the declaration yet STILL emitted
  `activate` / route-map / `neighbor <addr> bfd` / a `bfd` peer — and vtysh
  rejects an `activate`/`bfd`/`peer` for a neighbor that was never declared,
  so a single lenient remote-as-0 neighbor bricked the managed `frr-reload`
  for every valid BGP peer. Unifying on `validNeighbors` makes the three loops
  structurally unable to diverge. **`validNeighbors` must NOT be given a
  first-wins dedup (#9192).** It is the obvious place to remove the duplicate
  `neighbor <ip> remote-as` line that one authored neighbor used to produce, and
  doing so silently drops the POLICY-BEARING entry — deleting the `activate` and
  `route-map … in` lines with it, on a config that still commits and a peer that
  still comes up with the operator's route filter absent. That fix was written
  and reverted for exactly this reason. The duplication was a COMPILER
  representation defect — `compileBGP` appended one `*BGPNeighbor` per AST node,
  and a bare `neighbor <ip>` declaration plus a later `neighbor <ip> <leaf>` are
  two nodes — and it is fixed there, by find-or-create on `(GroupName,
  CanonicalBGPNeighborIdentity(Address))` (#19444).
  `TestBGPNeighborMergeRendersOneDeclaration9192` asserts BOTH halves at this
  layer: exactly one declaration line, and the `activate` / route-map lines
  still present. (The route-map DEFINITION collectors
  `collectBGPRouteMapPolicies`/`bgpEffectiveChains` still iterate all
  neighbors — they emit no `neighbor <addr>` line, only route-map objects, so
  an unreferenced definition for a skipped neighbor is harmless valid config.)
- **Equivalent-area OSPF interface fragments are unioned (#12186).**
  Distinct area-ID spellings for one 32-bit area, and authored interface
  aliases resolving to one Linux device, can create multiple model fragments
  for one FRR interface. The renderer emits one context and unions disjoint
  settings, including OSPFv2/OSPFv3 adjacency timers, priority/passive state,
  network type, BFD and all configured OSPFv2 MD5 key IDs for rollover. First-wins
  output silently discarded later-only settings; lost OSPF authentication could
  leave an adjacency unauthenticated on a green commit. Strict compilation
  rejects conflicting values (#12186); tolerant loads retain the first present
  value per field and warn. Area activation retains the first fragment's
  original area-ID spelling; that spelling and tolerant conflict precedence
  follow authoring order, not order-independent semantics. Same-area
  kernel-name aliases use the same union. Different-area membership remains
  rejected strictly and uses the existing first-area warning fallback on
  tolerant loads. Network-type suppression uses only surviving fragments,
  so a dropped different-area setting cannot hide the generated `network
  point-to-point` line.

- **OSPFv3 stub/NSSA area types (#11401).** The `area-type { stub | nssa }`
  and `no-summaries` leaves are preserved in `OSPFv3Area` through schema and
  compilation, including elided, packed, braced, and routing-instance forms.
  The renderer writes `area <id> stub|nssa [no-summary]` under `router ospf6`;
  without that router-level line, OSPFv3 leaves an area at normal flooding
  policy even though Junos declared a stub or NSSA.
- **OSPF/OSPFv3 interface adjacency timers + DR priority (#4285).** The
  per-interface `hello-interval`, `dead-interval`, `retransmit-interval`, and
  `priority` leaves (schema + `OSPFInterface`/`OSPFv3Interface` structs +
  `compiler_protocols.go`) render under the interface stanza as
  `ip ospf hello-interval/dead-interval/retransmit-interval/priority` (v4) and
  `ipv6 ospf6 hello-interval/dead-interval/retransmit-interval/priority` (v6).
  hello/dead MUST match a neighbor or the adjacency never forms (stuck in
  Init/ExStart) — a fast-timer neighbor (hello 1s) never adjacencies with FRR's
  silent default 10s/40s. Priority uses a `HasPriority` presence flag (mirroring
  `HasMetric`/`HasLocalPreference`): priority **0** is a valid value ("never
  DR"), so a bare-int gate can't tell it from unset — the renderer emits the
  line IFF `HasPriority`, so an interface with no `priority` leaf keeps FRR's
  default and never emits a stray `ip ospf priority 0`. The four leaves carry
  commit-time range validators (`schema_routing.go`): hello/dead/retransmit
  `ValidateInteger(1, 65535)` (0 is invalid for these), priority
  `ValidateInteger(0, 255)` — FRR's ranges. An out-of-range value would
  otherwise commit and render a stanza FRR REJECTS, and a rejected line fails
  the WHOLE `frr-reload` (one bad leaf = a routing outage). All FOUR schema
  copies — top-level `protocols {ospf,ospf3}` AND the `routing-instances`
  mirrors — carry the leaves + validators (the compiler already handled both
  scopes via the shared `compileProtocols`).
- **BGP update-source / passive / hold-time / local-as (#4286).** The group-level
  (and per-neighbor override) `local-address`, `passive`, `hold-time`, and
  `local-as` leaves flatten onto each `BGPNeighbor` and render as
  `neighbor <peer> update-source <local-address>`, `neighbor <peer> passive`,
  `neighbor <peer> timers <keepalive> <hold-time>` (keepalive = hold/3, floor
  1), and `neighbor <peer> local-as <asn>`. `update-source` is load-bearing for
  iBGP loopback peering: without it the BGP TCP session sources from the egress
  interface IP, not the loopback the peer has a `neighbor` statement for, so the
  peer rejects the connection and the session never establishes. `local-as`
  carries a commit-time `ValidateInteger(1, 4294967295)` (a valid ASN; AS 0 is
  reserved, RFC 7607). `hold-time` uses `ValidateBGPHoldTime` — 0 **or** 3..65535
  only: FRR requires the hold-time to be 0 or >= 3 (keepalive = hold/3), so a
  hold-time of 1 or 2 renders `timers 1 1|2` which FRR REJECTS and fails the
  whole reload; the validator rejects 1/2 at commit while still accepting 0
  (hold-timer disabled, treated as unset by the renderer's `> 0` gate). NOTE:
  FRR's `neighbor X local-as` is an eBGP-oriented knob and may be rejected on an
  iBGP-shaped peer (peer-as == router AS); the classic eBGP local-as use is the
  supported case.
- **An OSPF/OSPFv3/BGP router-id is validated at commit (#2980).** `router-id`
  is parsed as a raw string with no validation, so a malformed value (not a
  32-bit IPv4 dotted-quad — e.g. garbage, an out-of-range octet, or an IPv6
  address) flowed verbatim into `frr.conf`. FRR/vtysh requires a 32-bit IPv4
  router-id for ALL routing protocols — including the IPv6 protocols OSPFv3
  (`ospf6 router-id`) and BGP (`bgp router-id`) — and rejects anything else,
  failing the WHOLE `frr-reload` and leaving dynamic routing broken/stale — a
  commit-accepted config the routing daemon cannot load.
  `validateRouterIDStrict` (`pkg/config`) hard-rejects a non-IPv4 router-id at
  commit/commit-check (both the global `protocols {}` and per-routing-instance
  scopes, covering OSPF/OSPFv3/BGP), naming the scope and protocol; lenient
  (warn) on load/HA-sync (#1960). The check is `config.ValidFRRRouterID`
  (`netip.ParseAddr` + `Is4()`, rejecting IPv4-mapped IPv6 literals per #19444;
  a router-id is the dotted-quad form even for v6 protocols); an empty
  router-id is allowed and omitted so FRR auto-derives one. As
  defense-in-depth the renderer (`policy_render.go`, `validRouterID` guard at
  each of the three `generateProtocols` render sites) SKIPS an invalid
  router-id, so a malformed value never reaches frr.conf for a config that
  arrives via the lenient path — keeping the rest of the reload alive.
- **A global `protocols bgp export <token>` is split by token shape
  (#2473).** The render classifies each entry by the SAME
  policy-statement-exists predicate the commit-time validator uses
  (`checkRedist`/`checkPolicyRef`, `pkg/config`), via
  `isDefinedPolicyStatement`:
  - **A DEFINED policy-statement name** is a Junos DEFAULT export policy
    applied to every peer (a group/global default). Since #14586 it ALSO
    originates the routes its terms select (see the origination paragraph
    below); it is still never an UNFILTERED redistribution.
    The old render routed ALL of `bgp.Export` through
    `resolveRedistribute`, which for such a policy produced `redistribute
    ospf route-map ...` under `router bgp` — actively ANNOUNCING the
    OSPF/connected RIB into BGP (route leak: internal subnets advertised
    to external peers, failure mode 1) — and for a prefix/community-only
    policy with no `from protocol` returned `""`, SILENTLY DROPPING the
    operator's advertise filter (failure mode 2). `generateProtocols` now
    applies a policy-statement export as a peer-level `neighbor <X>
    route-map <name> out` per neighbor/address-family (`bgpNeighborExportChain`
    + `bgpRouteMapRef`; a single-policy chain references that same route-map
    `generatePolicyOptions` already emits, a multi-policy chain references a
    composed route-map, #5277). Neighbors with no explicit
    `family` are routed into the ipv4-unicast block when such a global
    export is set (FRR default-activates them there) so the default
    reaches every peer.
  - **A BARE PROTOCOL TOKEN** (`connected`/`direct`/`static`/`kernel`/
    `ospf`/`bgp`/`rip`/`isis` — NOT a defined policy-statement) is this
    firewall's redistribution shorthand and KEEPS rendering as
    `redistribute <proto>` via `resolveRedistribute`. A bare token has no
    route-map to reference; rendering it as `neighbor X route-map
    connected out` would point at a non-existent route-map (#6807: FRR
    **denies** an unresolvable name — this text previously said
    PERMIT-ALL/leak; the split is still correct, the consequence was not). The
    split keeps the bare-token redistribute correct while the
    policy-statement path filters advertisements.

  **Coexistence (Junos most-specific-wins)** applies ONLY among the
  policy-statement-name route-map-out exports: a neighbor's OWN `export`
  OVERRIDES the global default for that neighbor (the group-vs-neighbor
  LEVEL precedence is resolved in the compiler — a neighbor's own export
  REPLACES the inherited group list, #5277). FRR accepts a single
  `route-map out` per neighbor/AF, so exactly one is emitted — the
  neighbor's own effective chain when present (a single-policy chain
  references the standalone route-map, a multi-policy chain the composed
  one, #5277), else the global default chain; the two never compete on one
  peer. A bare-token redistribute is a GLOBAL
  redistribute verb, not per-neighbor, emitted once under `router bgp`.
  `resolveRedistribute` is still called on the BGP export path, but ONLY
  for bare tokens — never for a policy-statement name as an unfiltered
  verb (that was the leak).

  **Origination (#14586).** In Junos the BGP export policy is what
  originates static/direct (and other) routes — there is no separate
  redistribution step. Before #14586 a defined policy rendered ONLY the
  per-peer `route-map out`, which can filter routes already in BGP but
  cannot create them, so `export EXP` with `from protocol static|direct`
  advertised nothing (`PfxSnt 0`) while the `<policy>-<proto>-xpf-redist`
  maps sat unreferenced. Now, for each defined policy in the UNION of
  effective export chains of a `router bgp` instance (global default plus
  every neighbor's most-specific chain; import chains never originate),
  the renderer also emits `redistribute <proto> route-map
  <policy>-<proto>-xpf-redist` per family — IPv4 sources at router level,
  IPv6 sources under `address-family ipv6 unicast` — through the filtered
  per-source maps (#12065, fail-closed deny), keeping `route-map out` as
  the per-peer filter. Redistribution is router-global in FRR (like the
  Junos BGP RIB), so origination follows the union while advertisement
  stays per-peer. Self (`from protocol bgp`) and off-family sources are
  dropped per node; a no-`from protocol` term originates the whole
  node-fitting domain through the same filtered maps (#14380 semantics).
  A defined policy whose terms select no source (prefix/community-only
  with an explicit `from` that fits no source, or no terms) originates
  nothing. The generated-map collision belt (`ApplyFull`) covers the
  BGP-referenced names at both BGP nodes, and
  `redistReferencedNodes14380` includes both nodes so a referenced
  no-from policy's expanded maps are defined. Regression cells:
  `bgp_export_redistribute_14586_test.go`.
  **Chain composition (#15156, #16868).** FRR keeps one route-map per
  (router, AF, source), so an IGP `export [ P1 P2 ]` chain and the
  #14586 BGP origination now emit exactly one `redistribute` per
  source: a single-policy source keeps `<policy>-<proto>-xpf-redist`, a
  multi-policy source names the composed
  `<P1>-<P2>-xpf-chain-<proto>-xpf-redist` map (chain order for IGP;
  per-effective-chain for BGP; a source several chains produce
  attaches a cross-chain OR map named by the producing chains in
  first-seen order, where each chain renders first-terminal-wins
  internally but a chain's reject demotes to fall-through so it
  cannot veto another chain's accept), whose per-source terms
  run in order with terminal actions terminal and fall-off-the-end
  deny. #16868: composition triggers whenever ANY member enrols the
  source — a reject-only guard, a protocol-less reject guard, or a
  policy whose only terminal for the source is its policy-level
  `then reject` enrols nothing under #14698 yet still runs in the
  composed map; the named chain truncates at a terminal default
  (extended only to keep a sole terminal guard's attachment
  composed). `redistChainMapCollision15156` fails the apply closed on
  a name collision. Regression cells:
  `redistribute_chain_15156_test.go`,
  `redistribute_chain_16868_test.go`. Composed-chain QNH metric
  overlay is not applied (single-policy and bare static entries keep
  their metric maps).
  **Single chain composer (#17026).** Both chain renderers — the BGP
  composer (#5277) and this redistribute composer (#15156) — are thin
  adapters over `composeChainRouteMap` in `route_map_chain.go`; there
  is one render loop and one overflow belt. The belt consults
  `config.ComposedChainSequenceCount` over the exact statements that
  will render (authored statements for BGP, per-source/variant
  filtered statements for redistribute), so it truncates at a
  terminating member and saturates exactly as the SSOT does.
  Redistribute chains are **render-belt-only**: unlike BGP composed
  chains (`validateBGPComposedChainSequenceBoundStrict`), no strict
  commit gate bounds them, because the rendered count depends on the
  per-source and per-variant filtered statements, which the
  config-side gate cannot reproduce without duplicating the
  renderer's filtering. The belt is the fail-closed backstop on the
  tolerant load / peer-sync path: an oversized redistribute chain
  renders the bounded quarantine deny under its composed name
  instead of an expansion past the FRR sequence ceiling. Parity and
  regression cells: `route_map_chain_17026_test.go`.
  Both `route-map out` emit sites (ipv4 + ipv6 AF) are guarded by
  `isDefinedPolicyStatement` (#2539, sibling of the #2490 inbound guard):
  `globalExport` is already restricted to defined policy-statements, but a
  per-neighbor `export` (parseable as of #2490) can carry a bare token or an
  undefined ref that slipped the strict validator on the lenient load/HA-sync
  path. The guard skips it instead of emitting a dangling `route-map out`
  (#6807: a dangling out-ref is FRR **deny**, not permit-all — so the skip is
  the fail-OPEN direction, not the fail-closed one it was described as.
  Behaviour unchanged; see the correction section below). Bare tokens never
  reach here as a defined name, so the bare-token→redistribute path is
  unchanged.
- **`protocols bgp ... import <policy>` renders inbound `route-map in`
  (#2490).** BGP neighbors/groups now carry an `Import []string` symmetric
  to `Export`. A global `protocols bgp import`, a group `import`, and a
  per-neighbor `import` are parsed (`compiler_protocols.go`) and rendered as
  `neighbor <X> route-map <name> in` per neighbor/address-family
  (`bgpNeighborImportChain` + `bgpRouteMapRef`, symmetric to the export path).
  Before #2490 the `import` clause parsed to NOTHING — inbound route
  filtering on a BGP peer was a silent no-op. **Coexistence (most-specific-
  wins):** a per-neighbor import overrides the group/global default import;
  FRR accepts exactly one `route-map in` per neighbor/AF, so the neighbor's
  own policy wins when present. **#2473-lesson guard (inbound direction):**
  unlike export, import has NO redistribute equivalent — inbound filtering is
  route-map-only — so an import ref MUST name a DEFINED policy-statement. An
  undefined/bare-token ref is REJECTED at commit (`checkPolicyRef` in
  `validateRoutingExportReferencesStrict`, strict) and SKIPPED on the lenient
  load/HA-sync path (the render guards with `isDefinedPolicyStatement` before
  emitting `route-map <name> in`). (#6807: rendering a dangling `route-map
  <token> in` would resolve to **RMAP_DENY** in FRR, not PERMIT-ALL as this
  previously said — it is the skip that accepts everything. Behaviour
  unchanged; see the correction section below.) The referenced route-map is the
  same block `generatePolicyOptions` already emits for the policy-statement.
- **Ordered import/export policy CHAINS are composed, not collapsed to the
  last (#5277).** A Junos import/export policy LIST `[ A B C ]` is a CHAIN:
  each policy is evaluated in order, the first terminal action (`accept`/
  `reject`) wins, and a policy that reaches its end with no terminal action
  falls through to the NEXT policy; the protocol default applies only if none
  matched. The pre-#5277 renderer resolved the effective policy with
  `lastNonEmpty` and emitted exactly ONE `route-map <name> in|out`, so
  `export [ BLOCK-PRIVATE ALLOW-CUSTOMER ]` rendered only `route-map
  ALLOW-CUSTOMER out` — the leading `BLOCK-PRIVATE` reject/attribute policy
  was SILENTLY DROPPED, so a route it would reject was advertised/accepted
  (leaks internal prefixes / imports prohibited routes) while control-plane
  health stayed green. **Two-step fix:**
  1. **Select the most-specific LEVEL (compiler).** Junos level precedence is
     resolved in `compiler_protocols.go`: a neighbor's OWN `export`/`import`
     REPLACES the inherited group list (it does NOT merge) — the first own
     entry drops the inherited group chain, then same-level entries
     accumulate. So `n.Export`/`n.Import` is a COHERENT same-level ordered
     chain, not a group+neighbor merge that the old `lastNonEmpty` picked the
     last of. A neighbor with no own policy still inherits the full group
     chain; a global `protocols bgp export`/`import` chain applies to
     neighbors with no own list.
  2. **Compose that level's chain (renderer).** `bgpNeighborExportChain` /
     `bgpNeighborImportChain` (and the global chains) return the ordered,
     DEFINED-policy-filtered list. `bgpRouteMapRef` maps it to the neighbor's
     `route-map` name: an empty chain emits nothing; a SINGLE-policy chain
     references the standalone per-policy route-map (byte-identical to the
     pre-#5277 render, no churn for the common case); a chain of >= 2
     references a COMPOSED route-map (`composedChainName` = the members joined
     + the reserved `-xpf-chain` suffix, `ReservedChainSuffix`) that
     `renderComposedRouteMap` emits. The composed route-map lays each policy's
     TERM sequences (via the shared `renderPolicyTermSequences`) in order with
     CONTINUOUS sequence numbering: a terminating term keeps `permit`/`deny`
     with no `on-match next` (first-terminal-wins), a non-terminating term
     falls through to the next term (`on-match next` for a single sequence,
     #2451; `on-match goto <nextTermSeq>` across multi-variant OR/split
     expansions so actions run once per term, #17867/#19481). A policy with an EXPLICIT
     policy-level default (`then accept`/`then reject`) emits a match-all
     `permit`/`deny` that TERMINATES the chain (later policies are
     unreachable); a policy with no explicit default falls through to the next
     policy. If the route falls off the end of EVERY policy, the trailing
     Junos BGP default-ACCEPT `permit` is emitted (#2998 — a composed chain is
     only ever a BGP `route-map in`/`out`). Per-policy inline route-filter
     prefix-lists use bounded deterministic names derived from route-map name,
     policy prefix, term name, and family suffix. The readable `<policy>-<term>`
     prefix (plus a `_v4`/`_v6` suffix for split halves) is followed by a
     reserved `-xpf-inline-` marker and a 64-bit hash of that structured
     identity, avoiding the old lossy hyphen-join alias.
     `inlinePrefixListNameCollision` rejects operator prefix-lists intruding on the
     reserved marker before apply. Generated-vs-generated identity collisions
     need no gate (64-bit digest over the full structured identity).
     Generated inline `ip`/`ipv6 prefix-list`
     definitions are emitted before the route-map body that uses them (each policy's definitions join
     immediately before its own map; composed chains collect every part's
     definitions before emitting composed bodies), never inside a route-map
     block. The composed route-map definitions are emitted beside
     `generatePolicyOptions` in `buildManagedSection` (FRR resolves the neighbor
     reference regardless of definition order). **Collision guard:** FRR keys
     route-maps by NAME in one global namespace and merges same-named objects,
     so `bgpComposedChainCollision` (called by `ApplyFull`, mirroring
     `redistProtocolMapCollision`) fails the whole apply CLOSED if a composed name
     collides with an operator policy-statement or two distinct chains derive
     the same name. **Commit-time reservation (#5442):** the `-xpf-chain`
     suffix (`config.ReservedChainSuffix`, which `frr.ReservedChainSuffix`
     re-exports so the two cannot drift) is ALSO reserved at commit /
     commit-check — `validatePolicyReservedChainNameStrict` (`pkg/config`,
     mirroring `validatePolicyReservedRedistNameStrict`) hard-rejects an
     operator policy-statement whose name ends in it (lenient-warn on
     load/HA-sync per #1960), so an operator name collision is rejected
     cleanly at commit instead of surfacing as a late whole-section apply
     failure; `bgpComposedChainCollision` remains the render-side
     defense-in-depth for the tolerant path. `collectBGPRouteMapPolicies`
     records only SINGLE-policy
     chains into `bgpAcceptDefault` (a composed chain carries its BGP-accept
     default INTERNALLY, so its members' standalone route-maps are not the
     referenced objects). RED-on-revert covered by `bgp_policy_chain_5277_test.go`
     (frr) + `bgp_policy_chain_level_5277_test.go` (config).
- **Auth secrets with whitespace are rejected at commit, not quoted
  (#2889).** A BGP neighbor TCP-MD5 password (`neighbor <addr> password
  <secret>`) and an OSPF/RIP/IS-IS authentication key
  (`ip ospf message-digest-key`/`authentication-key`,
  `ip rip authentication string`, `area-password`/`domain-password`,
  `isis password`) all render the secret directly into a frr.conf line via
  `sanitizeFRRValue`. FRR's command lexer (`lib/command_lex.l`) tokenizes a
  vtysh/frr.conf line purely on whitespace and has **no quoted-string rule
  and no rest-of-line (`LINE`) token** — a double-quoted value is NOT
  grouped, the quotes are taken literally. So a secret containing a space or
  tab is split into multiple arguments at config load: the secret is
  truncated at the first space, or the trailing words become spurious vtysh
  arguments (malformed-line / injection risk). Quoting cannot fix this, so
  the contract is to **reject** such a value at commit — `validateFRRAuthValuesStrict`
  (`pkg/config/compiler_validate_strict.go`) hard-fails commit / commit-check
  naming the field (strict), and downgrades to a `cfg.Warnings` entry on the
  lenient load / HA-sync path (`opts.lenientFRRAuthValues`, #1960
  fail-closed-on-load class). The render-side `sanitizeFRRValue` belt still
  collapses any embedded control chars to spaces so a leniently-loaded bad
  value stays single-line/inert. Only whitespace + the C0/DEL control set is
  rejected; other punctuation (`.`/`@`/`!`/`#`) is matched by the lexer's
  single-char catch-all rule and is safe. **Free-form `neighbor description`
  is NOT covered by this gate** (it is cosmetic, not a security secret, and
  historically multi-word); it remains control-char-sanitized only — a
  follow-up if FRR's `description` token ever needs the same treatment.
- **Auth secrets that parse as IPv6 literals or prefixes are rejected at
  commit and withheld fail-closed at render (#19496).** FRR's
  `/usr/lib/frr/frr-reload.py` passes every `:`-bearing line (excluding only
  `evpn mh es` and `ipv6 add`) through `get_normalized_ipv6_line()`, which
  splits on spaces and rewrites any `:`-bearing word parsed by Python's
  `ipaddress.ip_network(word, strict=False)` (when `/` is present) or
  `ipaddress.IPv6Address(word)` (lowercasing, zero-compressing, stripping
  leading zeros in prefix lengths, and zero-masking host bits) before sending
  the diff to `vtysh` while `/etc/frr/frr.conf` retains the verbatim key.
  `config.FRRReloadParsesAsIPv6` (`pkg/config/frr_auth_ipv6_19496.go`) is the
  SSOT predicate enforced across the routing auth schema leaf validators
  (BGP, OSPF MD5/simple, IS-IS, RIP), `validateFRRAuthValuesStrict` (strict
  reject; lenient load warns under `opts.lenientFRRAuthValues` so `#1960`
  persisted configs still boot), and `pkg/frr`'s `authTokenOrOmit` belt
  (triggering `#14977`/`#14388` fail-closed withholding on the enclosing
  BGP neighbor, OSPF interface/MD5 key, IS-IS stanza/interface, or RIP
  enrollment). Non-IPv6 colon-bearing secrets (e.g. `my:secret:key`) are
  unaffected by `frr-reload.py` and remain accepted.
- **Community members and as-path regexes get the render-side sanitize belt
  (#4097).** `generatePolicyOptions` renders a `policy-options community
  <name> members <value>` member as `bgp community-list <kind> <name> permit
  <value>` and a `policy-options as-path <name> <regex>` as `bgp as-path
  access-list <name> permit <regex>`. Both were the last free-text frr.conf
  interpolations still emitting the value with a bare `%s`; they now pass
  through `sanitizeFRRValue` for parity with the auth/description fields —
  the third of the documented #1798 defense layers ("the render-side belt …
  at each free-text file interpolation"). The **newline-injection vector
  itself is already closed by the first two #1798 layers**, which cover these
  two values because they are ordinary AST node values: the strict commit path
  hard-rejects any control character (`validateNodesControlChars`,
  `pkg/config/freetext.go`) and the lenient load / HA-sync / rollback path
  scrubs it in place (`sanitizeNodesControlChars`) — so a `\n` the lexer
  materializes from a quoted escape never reaches the renderer on any current
  path (guarded by `pkg/config` `TestFRRPolicyValueControlCharsBlocked_4097`).
  The render belt is defense-in-depth for any future path that hands the
  renderer a typed value the AST walk never saw. Unlike an auth secret a
  **space is legitimate** here — FRR takes the community/as-path value as a
  rest-of-line token — so `sanitizeFRRValue` (which strips only the C0/DEL set
  and leaves `0x20`) is the right tool for internal spaces. No gate is added for
  internal spaces, but the central #17177 gate refuses leading/trailing
  whitespace. Strict as-path-prepend tail regressions therefore use the bare
  regex `^65000`; padded `^65000 ` is refused before the #12070 unknown-modifier
  check. (NOTE: a Junos→FRR as-path regex *syntax* translation is still absent —
  Junos regex operates on whole AS-number terms, FRR uses POSIX ERE over the
  space-separated AS string — tracked separately, not part of #4097.)
- **The route-map and prefix-list render guards are fail-closed where values
  have typed grammars (#4482, #10823, #12070, #12513).** #4482 extended
  `sanitizeFRRValue` to the route-map `set community` / `set community
  additive` / `set comm-list … delete` clauses, `match community` /
  `match as-path` names, and `ip/ipv6 prefix-list … permit <prefix>` values.
  `set as-path prepend` and `set ip/ipv6 next-hop` are no longer treated as
  sanitize-on-one-line slots: #12070 validates their operands and omits an
  invalid clause with a warning instead of collapsing bad input onto an
  FRR-invalid line. #12513 does the same for `set local-preference` and
  `set metric` outside 0..4294967295 (`validRouteMapU32`): a larger value
  fails the reload, and a negative one would read as FRR's relative `-N`
  form. The top-level `policy-options prefix-list` and inline
  route-filter entries run through their CIDR ParseCIDR belts first (#10823 /
  #2105), so malformed values are also omitted. Other emitted free-text slots
  still sanitize control chars while preserving legitimate spaces.
  `TestGeneratePolicyOptions_SetClauseSanitizedAndPrefixListOmitted_10823`
  covers the remaining sanitize-on-one-line slots and pins omission of the
  malformed next-hop/prepend injection payloads; malformed prefix-list cases
  are covered by `TestPolicyPrefixListRenderOmitsMalformedCIDRs10823`.
- **Malformed routing-only prefix-list entries are omitted before FRR emission
  (#10823), and bare hosts render as host routes (#15012).** The #7273 strict CIDR gate is scoped to firewall-referenced
  lists, so a routing-only `policy-options prefix-list` can reach rendering
  unchecked on strict as well as tolerant compile paths. The top-level
  `ip/ipv6 prefix-list` definition and the unified inline route-filter
  prefix-list (#19330) both apply the shared `config.NormalizePrefixListEntry`
  predicate (also read by `prefixListRefMissingAtRender`), warn, and omit
  malformed entries; unused sequence
  slots remain gaps, so a bad entry cannot poison the whole frr-reload and
  contributes no match. A mask-less entry is commit-valid Junos for a host
  route (the #7273 firewall classifier already accepts it), so it is NOT
  malformed: it renders as `/32` (v4) or `/128` (v6), and an all-bare list
  is not treated as dangling. `TestPolicyPrefixListRenderOmitsMalformedCIDRs10823`
  covers `/33`, bad-octet, and non-IP entries through both compile paths while
  checking valid siblings still render; `policy_prefixlist_barehost_15012_test.go`
  covers bare_mixed (`10.0.0.1/32`, `2001:db8::1/128`, unified inline prefix-list) and
  bare_only (matching prefix-list, no deny-all downgrade).
- **Prefix-list references with no rendered entry are fail-closed at the
  term (#14136, #14700).** `prefixListRefMissingAtRender` mirrors the #10823 belt
  per family: a `from prefix-list` name that is undefined, empty, or whose
  entries for a ref's family are all malformed has no rendered definition. A
  reject term over a fully-dangling name renders a bare deny-all; a reject term
  over a mixed list with one all-malformed family keeps the fine family's deny
  and renders a bare deny-all for the dropped family (#14700 — those routes
  were exclusively the dropped branch's responsibility, including combined
  `route-filter` + `prefix-list` terms via `emitDanglingGroup`, #19330); accept
  and non-terminating terms skip the dangling branch/ref. No dangling
  `match ip|ipv6 address prefix-list` line is emitted —
  the prefix-list sibling of the #9881 as-path and #10822 community rules.
- **Route-filter terms with no rendered entry are fail-closed at the
  term (#14137).** `config.RouteFilterEntrySkipped` is the shared
  invalid-entry predicate (malformed prefix, unknown/`through`
  match-type, malformed prefix-length-range, invalid `upto`); the
  tolerant quarantine (#12687) turns inherited invalid terms into
  `then reject`, so the renderer must not leave their deny carrying a
  dangling inline `match ... prefix-list` against an undefined list —
  FRR resolves that to NOMATCH and the route falls through to a later
  permit. A family group whose entries are all invalid renders a bare
  deny-all for a reject term and no sequence otherwise; a group with
  any rendered entry keeps its match line. A max-length `longer` is
  valid with an honestly empty set and is never broadened — it keeps
  the undefined-list NOMATCH behaviour (#2103). The route-filter
  sibling of the #9881/#10822/#14136 rules.
- **The #4498 route-map sweep is now split between sanitization and semantic
  omission guards.** The sweep found `set ip/ipv6 next-hop <term.NextHop>`,
  `set origin <term.Origin>`, and `match source-protocol <proto>` still using
  bare `%s` on tolerant loads. Subsequent typed guards replaced that generic
  treatment for next-hop (#12070: validate the operand and omit invalid
  clauses with a warning) and origin (#4919: only `igp | egp | incomplete`
  render). `match source-protocol` remains a sanitize-on-one-line slot. The
  #4482 regression checks its sanitized line and separately asserts that
  injected invalid next-hop/prepend clauses are omitted; it no longer claims
  those semantic guards are sanitize wrappers. Inline route-filter prefix
  sanitization sits behind the #2105 `net.ParseCIDR` belt, so a control-char
  prefix is skipped fail-closed before sanitization.
- **A BGP-neighbor SHOW command validates its IP before it reaches vtysh
  (#4588).** The #1798/#4097/#4482 belts above cover the config-RENDER path;
  the operational SHOW path is a separate surface. `GetBGPNeighborReceivedRoutes`
  / `GetBGPNeighborAdvertisedRoutes` / `GetBGPNeighborDetail` (`vtysh.go`)
  concatenate a neighbor IP straight into `vtysh -c "show bgp neighbor <ip> …"`.
  That IP arrives from the operator via `GetBGPStatus` (`pkg/grpcapi/server_routing.go`,
  `received-routes:<ip>` / `advertised-routes:<ip>` / `neighbor:<ip>` selectors)
  and `pkg/cli/cli_show_routing.go` — and unlike the config path it was never
  sanitized. The local gRPC listener (127.0.0.1:50051) is unauthenticated, so a
  malformed token (`1.1.1.1\nconfigure terminal…`) could reach the vtysh command
  line: `realExecutor.Vtysh` is `exec.CommandContext` (no OS shell, so shell
  metacharacters are inert) but `vtysh -c` historically splits its argument on
  NEWLINES, which would turn an embedded `\n` into a second raw FRR CLI command
  with no commit-audit trail. Each wrapper now rejects a non-parseable IP with
  `net.ParseIP(ip) == nil → error` (the load-bearing belt, closest to the exec);
  `GetBGPNeighborDetail` still allows an EMPTY ip (selects every neighbor).
  `GetBGPStatus` re-validates at the trust boundary and returns
  `codes.InvalidArgument` (defense-in-depth). `net.ParseIP` accepts IPv4 and
  IPv6 neighbors, so the happy path is unchanged. Guarded by
  `TestBGPNeighbor*RejectsUnvalidatedIP` / `TestBGPNeighborValidIPsPass`
  (`bgp_neighbor_ip_guard_4588_test.go`) and
  `TestGetBGPStatusRejectsUnvalidatedNeighborIP`
  (`pkg/grpcapi/server_bgp_status_ip_guard_4588_test.go`).
- **Group address-family flags are gated by neighbor address version
  (#2454).** When `compiler_protocols.go` copies a BGP group's `family inet`
  / `family inet6` flags down to each neighbor, it classifies the address with
  `FRRAddrFamily` and inherits ONLY the matching family: an
  IPv4-addressed neighbor gets `FamilyInet` (never `FamilyInet6`), an
  IPv6-addressed neighbor gets `FamilyInet6` (never `FamilyInet`). Before
  this gate, a dual-stack group (`family inet` AND `family inet6`) marked
  BOTH flags on every neighbor regardless of its IP version, so the render's
  `inet4Neighbors`/`inet6Neighbors` partition put a bare IPv4 neighbor into
  the ipv6 set and emitted `neighbor <ipv4> activate` under
  `address-family ipv6 unicast`. Activating an IPv4 address for IPv6 unicast
  is invalid without RFC 5549 extended-nexthop (this config model has no
  such knob), and FRR rejects/ignores the activation — breaking the peer's
  AF setup. Edge cases: an address that is not a literal IP (a hostname or
  peer-group template) cannot be classified, so it preserves the prior
  behavior of inheriting BOTH group flags (no silent family drop, no crash);
  a per-neighbor explicit `family` clause is operator-authoritative except
  for explicit `family inet` on an IPv6 peer (#12185): strict compilation
  rejects it; tolerant load leaves inet inert and emits an explicit
  IPv4-unicast deactivation (see the #12185 bullet below). The gate does
  not over-restrict: an IPv4 neighbor in a v4-only or family-less group
  still establishes — FRR default `bgp default ipv4-unicast` auto-activates
  it, and an explicit `family inet` group still surfaces `FamilyInet`.
  An IPv4 peer explicitly pinned to only inet6 also receives
  `no neighbor <peer> activate` under ipv4 unicast (#11374), overriding FRR's
  default IPv4 auto-activation; the IPv6 route-maps therefore cannot leave an
  unfiltered IPv4 session active.
- **BGP SAFI is part of family activation (#11815).** `family inet` and
  `family inet6` retain Junos's bare-family unicast default, and an explicit
  `unicast` SAFI activates the corresponding IPv4/IPv6 unicast block. Other
  SAFIs, including `labeled-unicast`, are not rendered by xpf: strict compile
  rejects them with an SAFI-specific diagnostic; tolerant load/sync warns and
  keeps that AFI out of unicast activation (including FRR's default IPv4
  activation). An explicit unicast SAFI alongside an unsupported SAFI remains
  independently represented on the tolerant path; the strict path rejects the
  mixed stanza.
- **`resolveRedistribute` never emits an invalid `redistribute <name>`
  line (#2223).** FRR's `redistribute` requires a source-protocol token
  (`connected`/`static`/`ospf`/`bgp`/`rip`/`isis`/`kernel`); a bare
  policy-statement name or a typo is rejected by FRR's parser, and
  because the line lives in the xpf-managed section that ONE rejected line
  fails the WHOLE reload. `frr-reload.py` exits non-zero, and the additive
  `vtysh -f` fallback applies every other line but also exits non-zero on
  that one (FRR stable/10.6 `vtysh_config_from_file` continues past a
  rejected line and returns its error), so every retry fails the same way.
  Additions still reach FRR; REMOVALS do not. A later commit that deletes a
  route, neighbour or policy leaves it live in FRR for as long as the bad
  line is rendered. The commit-time strict validator accepts any DEFINED
  policy-statement for a redistribute-backed export; it does NOT require the
  policy to carry a `from protocol`. So a policy that matches only `from
  community` / `from prefix-list` / `from as-path` passes commit but yields
  zero `FromProtocols` at render time. In that case — and for any token that
  is neither a known protocol nor a defined policy-statement (a name slipped
  past validation on a lenient load/HA-sync path) — `resolveRedistribute`
  now SKIPS emission and logs a `slog.Warn` (returns `""`) rather than
  falling back to the FRR-invalid bare-name line. Redistribute has no
  construct to express "redistribute whatever this policy matches" without a
  source protocol, so skipping is the only correct outcome; the operator is
  warned to add a `from protocol <proto>` (or use a bare protocol token).
  This is the load-bearing invariant: a single unresolvable export can never
  poison the entire managed-section reload. `knownRedistProtocols` includes
  `ospf6` and `ripng` (the FRR keywords for OSPFv3 / RIPng redistribution) so
  a bare `export ospf6` / `export ripng` renders the valid line instead of
  falling through to skip-and-warn and silently dropping IPv6 IGP
  redistribution (#2943).
- **Bare redistribute tokens are canonicalized before the self/AFI
  gates and emission (#14376).** `RoutingProtocolResolvable` admits
  case-variant and padded spellings (`BGP`, `OSPF6`, ` bgp`) by trimming
  and lower-casing, so on the lenient path those spellings entered
  `redistributeEntriesAt`, where the self check and
  `redistSourceFitsNode` compared the RAW string and missed, and the
  renderer emitted `redistribute BGP` — rejected by FRR, failing the
  whole managed reload. After the #14369 defined-policy lookup,
  `redistributeEntriesAt` rewrites a bare token through
  `config.FRRRoutingProtocolKeyword` (which also maps Junos `direct`
  → `connected`) before every gate, so the keyword the gates see is
  the keyword emitted and no non-canonical token can be emitted.
  Non-protocol exports (defined policy-statements, unknown
  lenient-path names) are not rewritten and still resolve by exact
  name. Pinned by `redistribute_case_padded_14376_test.go`: the named
  spellings render zero `redistribute` lines (with the existing skip
  warnings) and every emitted entry carries the canonical keyword.
- **`resolveRedistribute` excludes the SELF protocol (#2943).** It takes a
  `self` argument naming the enclosing router protocol (`ospf` / `ospf6` /
  `bgp` / `rip` / `isis`; `""` for callers with no enclosing protocol such as
  unit tests). FRR rejects a protocol redistributing into itself
  (`redistribute ospf` under `router ospf`), and one rejected line fails
  the whole managed reload (#1880/#2223). Both render paths drop the self
  protocol: a bare self token returns `""` (skip+warn), and a policy-statement
  term whose `from protocol` names the self protocol is filtered out while its
  sibling non-self terms still render. Each `generateProtocols` call site
  passes its own protocol as `self`.
- **`resolveRedistribute` drops a source outside the enclosing router's
  address family (#9510).** FRR's `redistribute` grammar is per family.
  `lib/route_types.pl` builds each daemon's source list with
  `collect($daemon, ipv4, ipv6)`, so `ospf6`/`ripng` are not in ospfd's or
  ripd's list and `ospf`/`rip` are not in ospf6d's. Such a line is rejected
  at parse exactly like a typo. The commit gate cannot catch this for a
  policy, because a `from protocol` token is valid or not per USE SITE, not
  per policy: the same policy is valid under `router ospf6`. So both render
  paths filter at the use site through `redistSourceFitsNode`
  (`redistribute_afi_9510.go`), and a policy whose every `from protocol` was
  filtered says so in its warning instead of claiming it has none. A BARE
  token is bound to its use site, so since #9667 the strict commit gate
  refuses one whose family its router cannot carry (`protocols ospf export
  ospf6`, `protocols ospf3 export ospf`; downgraded to a warning on the
  tolerant path). The source families live in one table in `pkg/config`
  (`RedistributionSourceFamilies`), which both the gate and
  `frrRedistSourceAFI` read. **BGP is the easy row to get wrong.** bgpd is
  dual-stack, but `router bgp` (BGP_NODE) installs only the IPv4 grammar
  (`FRR_IP_REDIST_STR_BGPD`); the IPv6 grammar exists only under
  `address-family ipv6 unicast` (BGP_IPV6_NODE). Since #9667 a bare-token BGP
  export renders each family where its grammar lives: IPv4 sources under
  `router bgp`, IPv6 sources under `address-family ipv6 unicast` through
  `resolveBGPIPv6Redistribute` (node row `bgp-ipv6`). So `export static`
  renders in both, and `export ospf6` renders in the IPv6 family. That block
  is opened whenever an IPv6 redistribute line exists, with or without an
  IPv6 neighbor. IS-IS lists both families, so nothing is filtered under
  `router isis`, but the plain `redistribute <proto>` form is not IS-IS
  grammar at all (#9666).
- **Family-less IPv6 BGP neighbors are IPv6-only (#2941, #11564).** The
  default-activate fall-through for global/per-neighbor policies correctly
  places an IPv6 peer in `address-family ipv6 unicast` (#2941), and the same
  address-family classification applies when the peer has no policy (#11564).
  FRR's default IPv4-unicast activation would otherwise claim a family-less
  IPv6 peer even though no explicit IPv4 activation was rendered. Such peers
  are therefore explicitly disabled under IPv4 unicast and activated under
  IPv6 unicast. The fail-on-revert render and FRR config-load cell is
  `TestFamilylessIPv6NeighborWithoutPolicyIsV6Only11564`.

- **Explicit per-neighbor `family inet` on an IPv6 peer is unsupported (#12185).**
  xpf does not render RFC 8950 extended-next-hop, so this cross-family
  declaration cannot be activated safely. Strict compilation rejects it;
  tolerant load warns, leaves the inet family inert, and emits an explicit
  IPv4-unicast deactivation so FRR's default activation cannot bypass the
  missing policies. A separately declared `inet6` family remains independent.
  The group-inheritance gate classifies mapped IPv6 literals as IPv6, matching
  the renderer. The `TestBGPPerNeighborCrossFamily12185FailsClosedInFRR` and
  mapped-family render tests check address-family state. The former uses
  `vtysh -C` for a grammar-only parse with an invalid-command negative control;
  it does not test live BGP config loading.

- **BGP neighbor control attributes are address-family scoped (#11460).**
  `route-reflector-client`, `allowas-in`, and `remove-private-AS` belong in
  the IPv4/IPv6 unicast block for the neighbor activated in that family; FRR's
  router node defaults to IPv4, so router-level emission silently misses IPv6
  peers. A family-less IPv4 neighbor carrying one of these controls is explicitly
  activated under IPv4 to preserve its prior default-family behavior. Dual-stack
  peers receive the setting in each activated AF. The
  `TestGenerateProtocols_BGPNeighborAttributesAreAddressFamilyScoped11460`
  render cells check IPv4, default IPv4, and IPv6 placement.

- **IS-IS per-interface `isis bfd` is emitted INSIDE the interface block
  (#2942).** `isis bfd` / `isis bfd profile <name>` are interface-scoped
  commands; the IS-IS interface loop now writes them before the interface
  block's `exit\n!\n`, mirroring the OSPFv3 ordering. Emitting them after
  `exit` lands them in global config scope, which vtysh rejects and (one bad
  line) fails the whole managed-section reload (#1880/#2223).
- **A BFD profile binding needs its bare enable line first (#15015).**
  In FRR 10.6, ` ip ospf bfd profile <name>` alone does not enable BFD:
  ospfd's profile DEFUN refuses ("ip ospf bfd has not been set") unless
  ` ip ospf bfd` already created the interface bfd_config, and
  `ospf_bfd_write_config` prints the bare line before the profile line.
  Likewise ` isis bfd profile <name>` only sets the
  bfd-monitoring/profile leaf; the enabled leaf comes solely from
  ` isis bfd`, and adjacency setup skips circuits with enabled=false
  (`cli_show_ip_isis_bfd_monitoring` prints ` isis bfd` first). The
  OSPFv2 and IS-IS interface loops therefore emit the bare enable line
  immediately before the profile line whenever
  `bfd-liveness-detection minimum-interval`/`multiplier` selects a
  profile; without it the commit/reload reported success while no BFD
  session ever ran. OSPFv3 (`ipv6 ospf6 bfd [profile ...]` is a single
  self-enabling command) and BGP (`neighbor X bfd profile` is documented
  as "Same as neighbor X bfd") are unaffected.
  `TestBFDProfileEnableLines15015` pins both ordered pairs, the
  inside-the-interface-block placement (#2942), and the bare/no-BFD
  controls.
- **BFD renders only what FRR keeps (#16813).** bfdd is
  northbound/YANG-backed (`frr-bfdd.yang` defaults: multiplier 3,
  intervals 300ms): a default-valued leaf is elided from
  `show running-config`, so `bfdSection.render()` (via
  `renderBFDTimers16813`) emits `detect-multiplier` /
  `receive-interval` / `transmit-interval` only for non-default
  values — an all-default profile/peer is the bare header FRR holds.
  Likewise the OSPFv3 profile branch emits ` ipv6 ospf6 bfd` before
  ` ipv6 ospf6 bfd profile <name>`, because `ospf6_bfd_write_config`
  always prints both. Rendering the elided/profile-only forms made
  every `frr-reload.py --test` show a perpetual diff, so the #15203
  benign-reload re-check could never certify convergence.
  Live-verified on FRR 10.7.1; `TestBFDDefaultRender16813` pins the
  default/mixed/non-default render cells.
- **Community-lists: `standard` vs `expanded` is per-DEFINITION (#2643).**
  An FRR `standard` community-list accepts ONLY literal community values
  (`ASN:VALUE`, or a well-known name such as `no-export` /
  `no-advertise` / `internet` / `local-AS`); it REJECTS any POSIX-regex /
  wildcard member (`65000:*`, `.*`, `65001:1..`) at config load, and a
  single rejected line fails the whole `frr-reload` of the managed
  section, leaving the routing daemon stale/unconfigured for the entire
  commit. An `expanded` community-list accepts a POSIX regex per member.
  `generatePolicyOptions` therefore inspects every member of a named
  community definition: a member containing any of
  `* . + ? ^ $ [ ] ( ) | \ { }` (`communityMemberIsRegex` —
  the braces cover POSIX-ERE interval bounds like `65000:1{2,3}`) is
  regex; a plain `digits:digits` or well-known name is literal. If ANY
  member is regex, the WHOLE definition renders as
  `bgp community-list expanded <name> …`; otherwise it stays
  `bgp community-list standard <name> …`. FRR forbids the same list NAME
  from being declared both standard and expanded, so a MIXED
  literal+regex definition CANNOT be split across the two kinds — it is
  rendered entirely as `expanded`. Regex and Junos wildcard members are
  translated via `config.TranslateCommunityMemberRegex` (#16788, #19332)
  before emission rather than written verbatim (see the two bullets
  below). Match conjunction and #16835 chain paths anchor both wildcards
  and literals to whole tokens, whereas pre-existing mixed expanded
  delete backings (`policy_render.go`) emit plain literal members
  unanchored; literal-only definitions stay `standard` (anchored exact
  match) and are unaffected. This is the same fail-closed-the-whole-reload
  class as the route-filter `ge`/`le` bounds above (#1880).
- **Multi-member communities match ALL members (#15008, A11-02).**
  Junos requires every member of a named community to match a route
  ("The evaluation of all members must be successful for the named
  community evaluation to be successful"). One FRR
  `bgp community-list ... permit <member>` line per member does not
  express that — bgpd's `community_list_match` returns on the first
  permit entry contained in the route, so any one member matched the
  whole list and `from community X` was widened from ALL to ANY.
  `renderCommunityListDefinitions` therefore renders the public name
  as conjunctive permit entries: all literals space-joined on ONE
  `standard` line (bgpd's `community_match` requires every value of
  the parsed set to be present — exact AND), or, when any member is
  a regex, `expanded` entries forming the conjunction. #15779: the
  original #15008 expanded form used Perl-style `(?=.*factor)`
  lookaheads, which POSIX ERE (FRR `regcomp(REG_EXTENDED)`) rejects
  with `CMD_WARNING_CONFIG_FAILED`, aborting the whole frr-reload.
  POSIX ERE cannot express an unordered conjunction in one
  consuming pattern, so the expanded conjunction is now the
  disjunction of its ordered sequences: one permit entry per
  permutation of the member factors (joined with `.*`) over the
  joined sorted community string, with literal members first
  anchored to a whole token (`(^|[ ])m([ ]|$)`) so `65000:100` cannot
  match inside `65000:1000` or across a token boundary. A list
  matches when ANY entry matches, and each entry requires every
  factor in its order, so the set matches exactly the routes
  satisfying every member. The entry count is factorial, so
  expanded conjunctions are bounded at
  `maxExpandedCommunityConjunctionMembers` (4 members, 24 entries);
  a definition past the bound renders nothing and is reported
  missing at render, so referencing terms fail closed (#10822
  posture). Single-member and empty definitions render their
  #16788 per-community translation (below); duplicate members
  collapse. `then community delete X` cannot use the AND entries
  (FRR's `community_list_match_delete` strips a value only when one
  entry matches that single value), so delete targets a generated
  per-member backing (`<frrName>-xpf-del-<digest>`,
  `communityDeleteListName`) whose per-member lines (regex members
  in their #16788 translation) strip each value;
  `communityListCollision` (wired into `ApplyFull`) fails the apply
  closed when two operator names normalize to one FRR name or an
  operator name forges a backing. Caveat: regex members using backreferences
  interact with sequencing. The #16788 sequencer shares the single separator
  (the #16835 adjacent-literal row); one community satisfying two regex
  members (the #16835 shared-token row) is evaluated by the #16835 chain
  (`community_chain_16835.go`): one generated single-factor list per
  distinct member (`<frrName>-xpf-com-<digest>`) is emitted for every
  rendered multi-member expanded definition and chained with
  `on-match goto`, so each member is matched against the route's
  communities independently — exactly Junos' per-member evaluation. The
  chain gates community-only terms and mixed terms with one distinct
  community alternative before their normal sibling-match variants
  (route-filter, prefix-list, as-path, protocol), preserving the AND.
  The public list keeps its permutation render unchanged; chain lists
  are never a `then community delete` target, and `communityListCollision`
  refuses an apply where a chain list would fuse with an operator list, a
  delete backing, or another definition's chain list. Mixed terms with
  multiple distinct community alternatives retain the historical render.
  Orphan community alternatives remain ORs: a failed chain advances to
  the next alternative, and only the final miss skips the term. Any matched
  non-terminating multi-variant term — both chain-lowered mixed terms
  (#17867) and ordinary Cartesian/split expansions over OR'd communities,
  prefix-lists, as-paths, protocols, or mixed families (#19481) — emits
  `on-match goto <nextTermSeq>` past its remaining sibling variants after
  running its actions, so overlapping alternatives execute cumulative
  modifications such as `set as-path prepend` once per term; single-variant
  non-terminating terms retain `on-match next`, and OR-composed redistribute
  splicing (`relocateContinuation16868`) shifts these gotos by `chainBase`.
  Sequence accounting counts a chain-lowered
  community dimension once, even when the same community name is repeated.
- **Community member regexes and Junos wildcards match per community
  (#16788, R3-A11-05; #19332).**
  Junos evaluates each member against each community on the route,
  but FRR matches an expanded list against the whole space-joined
  sorted community string, so a verbatim `^666:.*$` matched only
  when the 666 community sorted first — a peer could bypass a
  community reject by adding any lower-sorting community.
  `config.TranslateCommunityMemberRegex` first recognizes Junos
  standard BGP community wildcards (`<asn>:*`, `*:<val>`, `*:*` with
  numeric halves in `0..65535`, #19332) and translates them to
  pipe-free whole-token POSIX EREs — `(^|[ ])65000:[0-9]+([ ]|$)`,
  `(^|[ ])[0-9]+:100([ ]|$)`, `(^|[ ])[0-9]+:[0-9]+([ ]|$)` — so
  `65000:*` does not compile as POSIX `:*` repetition over-matching
  `174:65000`/`165000:100`, `*:100` and `*:*` commit cleanly instead
  of failing `regcomp` on leading `*`, and out-of-range numeric
  wildcards (`65536:*`, `*:65536`) are rejected instead of falling
  through to POSIX repetition (note: FRR formats well-known
  communities such as `no-export` by name in `community_str()`, so
  numeric wildcards match `ASN:VALUE` tokens). For ordinary regex
  members, `TranslateCommunityMemberRegex` strips one leading `^` /
  trailing `$`, wraps as `(^|[ ])(…)([ ]|$)` (pipe-free; `| ` is
  refused by FRR's vty pipe hook, R3-A11-04), and confines `.` to
  `[^ ]` so a match cannot span communities. Members that cannot be
  confined (interior `^`/`$`, a literal space or space-matching
  bracket, `\s`/`\d`/`\w` escapes, `(?...)`, an alternation spelled
  `| `) are strict-rejected by `ValidCommunityMember` and omitted
  whole-definition at render, so referencing terms fail closed
  (#10822). Unanchored edges on ordinary regexes keep Junos substring
  meaning inside one token.
- **FRR vty pipe safety (#16776, #16788, #17977).** Community regexes are
  translated pipe-free or omitted as a whole definition for the
  forms the translator validates — including, since #17977, bracket
  classes whose verbatim spelling carries `| ` (for example `[^| ]`),
  which previously rendered the literal pipe-space the vty hook
  refuses. Reject references to omitted definitions are lowered
  fail-closed (#10822). Neighbor descriptions
  carrying `| ` are rejected at commit and omitted on tolerant render
  paths. Junos AS-path regexes are translated before rendering, so
  grouping whitespace around alternation (for example `65000 | 65001`)
  is removed by the translator. These paths do not rely on a shared
  post-render pipe-rewrite helper; the former unused
  `rewriteFRRPipeSequences` helper was removed (#17799).
- **Policy community references are validated at commit (#2881).** A
  policy-statement term's `from community <name>` renders `match community
  <name>` and `then community delete <name>` (the strip-by-list operation
  added in #2848) renders `set comm-list <name> delete`. Both reference an
  FRR `bgp community-list <name>` that `generatePolicyOptions` emits ONLY
  for a defined `policy-options community <name>`. With no validation a term
  naming an UNDEFINED community committed cleanly, then a dangling `match
  community` / `set comm-list ... delete` line failed the WHOLE `frr-reload`
  of the managed section (a single `vtysh -f` add-batch exits non-zero on any
  `CMD_WARNING_CONFIG_FAILED`), leaving dynamic routing stale — a
  commit-accepted config the routing daemon cannot load.
  `validatePolicyCommunityReferencesStrict` (`pkg/config`) hard-rejects an
  undefined `from community` / `then community delete` reference at
  commit/commit-check, naming the policy, term, and missing community; lenient
  (warn) on load/HA-sync (#1960). The community-member render belt (#8449)
  omits a definition if any member is unrenderable. On tolerant paths,
  `from community` references with no emitted list are handled by #10822:
  reject terms emit a bare deny-all sequence; accept and non-terminating terms
  skip the dangling OR branch. This avoids relying on FRR's admission versus
  evaluation behavior for a missing match list. The guard is specific to
  `from community`; `then community delete` is a separate `set comm-list ...
  delete` operation. For add/set/bare replacement, the compiler post-pass
  resolves authored community names once to FRR literals. Failed resolution
  keeps the authored operand in Community/CommunityAdd and marks the term with
  compiler-internal `CommunityResolutionFailed` state (`json:"-"`), so a
  literal-shaped spelling cannot pass strict validation or tolerant rendering.
  Strict errors and render warnings name the authored operand; successful
  results are checked as literals and never resolved again.
- **`GetBGPSummary` parses JSON, not the text table (#3942).**
  `GetBGPSummary` runs `show bgp summary json` and decodes it via
  `parseBGPSummaryJSON` (`status_parse.go`), mirroring the `parseRouteJSON`
  pattern. The pre-#3942 code scraped the `show bgp summary` TEXT table with a
  `strings.Fields` field-count heuristic, which had two defects: (a) the footer
  line `Total number of neighbors N` has exactly 5 fields, so it passed the
  `len(fields) < 5` guard and became a PHANTOM peer (`Neighbor="Total"`,
  `AS="of"`); (b) the FRR text table overloads ONE `State/PfxRcd` column — for
  an Established peer that column holds the prefix count, not a state word — so
  the scraper stored the pfxRcd DIGIT in `State` and never populated `PfxRcd`
  at all. Every real peer therefore showed 0 prefixes and a bogus extra peer
  appeared. The JSON path keys peers by neighbor address under each AFI/SAFI
  object (`ipv4Unicast`/`ipv6Unicast`/…), with distinct `state`, `pfxRcd`,
  `remoteAs`, `msgRcvd`/`msgSent`, and `peerUptime` fields — no column overload,
  no footer to misparse. `BGPPeerSummary` gains an `AddressFamily` field so a
  neighbor activated in multiple families produces one disambiguated row per
  family (both `bgpAFILabel`-labelled and sorted for deterministic output). A
  non-JSON response (an older FRR `% BGP instance not found` banner, a wedged
  vtysh) or a peerless/empty summary yields no peers and NO error on the
  global show path — "no BGP peers" is a valid state there, not a failure.
  The CLI / REST / gRPC `show bgp summary` renderers now surface the `AF`
  and `PfxRcd` columns.

  **VRF names + all-VRF summary (#15265).** The `Get*VRF` status queries take
  the bare routing-instance name and normalize it through `frrVRFName`
  (`routing.VRFDeviceName`, "vrf-"+name unconditionally, #16664) inside
  `vrfShowCommand`, so `tenant` queries `show bgp vrf vrf-tenant summary
  json` — the VRF FRR actually has. Previously the bare name was interpolated,
  FRR answered `{}`, and `parseBGPSummaryJSON` returned zero peers with no
  error, so HA readiness could never satisfy an instance adjacency. For a
  configured (non-empty) VRF, `GetBGPSummaryVRF` now treats `{}`/empty/
  non-JSON as a status error (fail closed); the global path keeps the
  no-peers/no-error contract. `GetBGPSummary` queries
  `show bgp vrf all summary json` and `parseBGPSummaryJSON` handles both the
  flat shape and the per-VRF nested shape, stamping `BGPPeerSummary.Instance`
  (bare instance name, `""` for default) from `vrfName`/the enclosing VRF key;
  all three renderers add an `Instance` column so VRF-only peers are listed.
  **Default-instance scope (#16829).** `GetBGPSummaryVRF(ctx, "")` no longer
  delegates to that `vrf all` query: it issues `show bgp summary json`
  (default only) and filters returned peers to `Instance == ""`, because HA
  routing readiness keys the default-instance BGP requirement by `""` and
  a same-address tenant peer `Established` would otherwise satisfy it while
  the default session was down. The daemon readiness predicate
  (`hasEstablishedAdjacency`) independently requires
  `peer.Instance == requirement.vrf`. `GetBGPSummary` (show surfaces) still
  queries `vrf all`.
- `vtysh -c` is run synchronously in batch mode for MOST state queries:
  `Vtysh` buffers the whole stdout into a string. The ONE streaming
  exception is `VtyshStream` (behind `StreamBGPRoutes`), added for the
  full-RIB BGP routes dump so a ~1M-route internet table is scanned
  incrementally rather than buffered whole and can be cancelled on client
  disconnect (#5056).
- All `vtysh` and `frr-reload.py` shell-outs route through the
  package-private `frrExecutor` interface. Tests inject a fake;
  production uses `realExecutor{}` (which `exec.Command`s the real
  binary). A zero-value `Manager{}` is tolerated via the `executor()`
  accessor — useful for same-package literals.
- Reload mechanism (#1880, #19463): the primary reload is a DIRECT bounded
  `/usr/lib/frr/frr-reload.py --reload --logfile /dev/null --log-level error --rundir <0700-tmp> <frr.conf>`
  — NEVER `systemctl reload frr`. On FRR 10.6 the unit's ExecReload
  (frrinit.sh reload) unconditionally restarts watchfrr, the
  Type=forking unit's MainPID, so every systemd-mediated reload cancels
  its own job, parks frr.service in `stop-sigterm` for 2 minutes, and
  ends with systemd SIGKILLing all FRR daemons. The direct invocation
  keeps the unit state untouched and restores stale-config REMOVAL on
  commit (the systemctl branch had been 100%-failing, so every reload
  silently ran the additive fallback). Passing `--logfile /dev/null` and
  `--log-level error` (on both `--reload` and `--test`) plus a
  per-invocation `0700` `--rundir` (removed via `defer os.RemoveAll`
  after reload teardown, preferring root-owned `/run/xpf` tmpfs) prevents
  root `xpfd` from opening a logfile inside `frr`-owned `/var/log/frr`
  (where `uid frr` could plant a symlink that Python's
  `logging.FileHandler` would follow even if `--stdout` were set) or
  staging cleartext `reload-XXXXXX.txt` temps inside `frr`-owned
  `/var/run/frr`, and keeps cleartext routing auth passwords off disk
  across adds, deletes, rotations, timeouts, and errors; reload failure
  diagnostics still flow to stdout/stderr and are scrubbed in memory by
  `scrubFRROutputForConf` before returning.
- Each reload leg gets its OWN 15-second `context.WithTimeout`: the
  primary and, when it fails (any cause, including timeout), a FRESH
  context for the additive `vtysh -f` fallback. The real executor runs
  frr-reload.py in its own process group and SIGKILLs the group on
  cancel (`Setpgid` + `cmd.Cancel`), so no child `vtysh` writer can
  survive a timeout and race the fallback. Worst case on the apply
  path: ≤40s (2×15s + up to two 5s WaitDelay windows; an apply also
  waits at most one teardown window behind a pre-cancelled in-flight
  retry, ≤45s total).
- QNH metric overlay lifecycle (#12071): the integrated route-map in
  `frr.conf` remains metric-free. After a successful full-diff reload,
  additive fallback, or retry, the manager reconciles old generated
  metric-bearing sequences through integrated `vtysh -f`, then reads back
  every known FRR daemon (`zebra`, `mgmtd`, `staticd`, `ospfd`, `ospf6d`,
  `ripd`, `isisd`, `bgpd`, `ripngd`, `eigrpd`, `fabricd`, `pimd`, `pim6d`,
  `babeld`, `pbrd`, `vrrpd`, and `bfdd`). The old sequence identities come
  from the prior manager overlay and marked config; legacy metric actions are
  force-cleared even when OSPFD still targets the same sequence, so no old
  broadcast copy is retained. Only then is the exact metric overlay installed
  to `ospfd` with daemon-scoped `vtysh -d` and verified by readback.
  FRR 10.7.1-2 accepts `vtysh -d ripd -f` but applies nothing; using integrated
  `vtysh -f` for RIP broadcasts the metric action to multiple daemons, and
  ripd ignores route-map `set metric` for redistributed statics. RIP therefore
  receives no QNH route-map overlay; its QNH metric is delivered by
  `offset-list` lines rendered in the integrated `router rip` stanza (#12531),
  confined to ripd by construction. No QNH pre-clear runs before a load, but `frr-reload.py` deletes the
  memory-only overlay before it reaches a rejected line, so the reconcile
  also runs on the hard-failure and failed-retry returns (#15183),
  restoring the overlay with readback while the original failure still
  propagates (any reconcile error is joined to it). FRR loads are not
  transactional, so a failed load may still have partial effects.
  Explicit "failed to connect to any daemons" readback errors are
  skipped for unavailable daemons; other cleanup and OSPFD overlay errors are
  hard. Overlays are memory-only, so a restart loads the metric-free config
  until Apply. Authored policy metrics are not copied into QNH overlays.
- Degraded mode: fallback success returns `ErrFRRReloadDegraded`
  (wrapping the primary cause). A single-flight in-manager retry loop
  re-runs the primary at 15s/30s/60s then every 5min until a full diff
  converges (`frr.conf` on disk is the SSOT; a newer apply supersedes
  and a fully-successful reload cancels the episode). All reloads —
  applies AND the retry — serialize under `reloadMu`; `confGen` guards
  against a stale success clearing the state. The condition is exported
  via `Manager.ReloadDegraded()` → `xpf_frr_reload_degraded` (0/1
  gauge). `frr-pythontools` missing is classified explicitly
  (warn-once, slow-cadence retry). `Manager.Stop()` (wired into daemon
  shutdown) cancels in-flight process groups and reaps the retry
  goroutine; `DisableDegradedRetry()` is the one-shot (`xpfd cleanup`)
  configuration.
- Guarded apply (#18561): `ApplyFullIfCurrent(fc, current)` is
  `ApplyFull` for a config rendered before the caller released the lock
  that orders renders (the daemon's HA reconcile renders under applySem and
  reloads after releasing it). `current` is evaluated before the retry
  pre-cancel and again under `reloadMu`, immediately before the
  managed-section write; when it reports false nothing is written or
  reloaded and `ErrFRRApplySuperseded` is returned (a superseded `Clear`
  keeps the narrowing gauges). `buildMu` serializes every `ApplyFull` /
  `ApplyFullIfCurrent` / `Clear` across build AND commit: the build mutates
  manager-wide state (quarantine set, #16625 RIP group index, narrowed
  chains), and before #18561 only the daemon's applySem kept two builds
  apart. `ApplyFullIfCurrent` judges its predicate under `buildMu` before
  building, so a superseded render never touches the gauges.
  `WriteGeneration()` (lock-free) moves only on a managed-section write that
  happened; `UnconditionalWriteGeneration()` moves only on such a write made
  without a predicate (`ApplyFull`, `Clear`), which is what a caller that
  orders its own conditional renders compares, so its own older render's
  write never drops its newer one; `BuildBarrier()` waits out any apply in flight (the daemon's
  factory reset calls it after raising its flag). Lock order: buildMu ->
  reloadMu -> retryMu.
- Benign-reload re-check (#15203, A12-06): when the primary `--reload`
  fails (and frr-pythontools is present), `reloadLocked` re-checks with
  `frr-reload.py --test --stdout` before falling back. Removing IS-IS
  from an interface makes the script delete `ip router isis` before the
  per-interface `no isis circuit-type`, which isisd rejects (YANG
  area-tag missing), so `--reload` exits non-zero for a correct end
  state. An empty `--test` diff certifies convergence (QNH reconcile
  still runs; no degraded gauge, no retry episode, commit returns nil).
  A remaining diff, a failed re-check, or a missing script falls through
  to the additive fallback exactly as before — the re-check can only
  clear a failure it proves benign, never mask a real one. A failed
  degraded-retry attempt is NOT re-checked: the retry loop keeps its
  cadence and a later primary success (or a newer commit's re-check)
  converges the episode.
- Degraded alerting contract (#9947 F-007): alert if
  `xpf_frr_reload_degraded == 1` for more than 10 minutes (twice the
  5-minute slow retry cadence, so a transient primary failure that the
  fast rungs or the first slow tick converges never pages). A firing
  alert means stale FRR config is still installed — a removal the
  operator committed may not have taken effect. The exposure is bounded
  by retry convergence for TRANSIENT failures; with frr-pythontools
  missing it is INDEFINITE (the retry re-invokes the missing program
  forever), which is why that state fails the commit closed rather than
  certifying success. Every degraded or hard reload on the
  operator-commit path fails the commit, so a firing alert is always
  paired with a failed commit, never a silent success. Runbook:
  (1) read the commit error / `xpfd` logs for the cause; (2) if
  frr-pythontools is missing, install it; (3) retry the apply — after a
  PLAIN failed commit, bare `commit` re-runs the full pipeline (the
  store has no dirty gate); after a FAILED `commit confirmed`, do NOT
  bare-`commit` (the #4000 confirm-only intercept cancels the rollback
  WITHOUT re-applying — confirmation is not retry) — instead stage any
  edit and `commit` (a dirty candidate falls through to a full
  re-apply and clears the window), or `commit confirmed` again to
  re-arm and re-apply (pinned by the pkg/cli 9947 retry cells);
  (4) confirm the gauge clears.
- Hard failure (#5109): when BOTH frr-reload.py AND the additive
  `vtysh -f` fallback fail, `reloadLocked` returns the underlying error
  (NOT the degraded sentinel) — nothing was applied, so live FRR keeps
  its previous config while `frr.conf` on disk already carries the new
  desired managed section. `noteReloadOutcomeLocked` treats this exactly
  like a degraded reload for RECOVERY: it sets the gauge and arms the
  same single-flight retry loop, which re-runs the primary reload against
  the on-disk SSOT until a full diff converges — so a hard failure
  self-heals without a restart. The error still propagates to the caller
  (the daemon's full-apply path fails the commit closed on it, #9947
  F-007; the ip-monitoring actuator uses it to avoid publishing a
  divergent snapshot, #3757). Before #5109 a hard failure from a
  non-degraded state hit no case in the outcome switch: the gauge
  stayed 0, no retry debt was armed, and live FRR kept the stale
  forwarding state until the next commit or a daemon restart while the
  operator's commit reported success.

**IS-IS redistribute uses isisd's grammar (#9666).** isisd installs only
`redistribute <ipv4|ipv6> <proto> <level-1|level-2> [route-map X]`. The address
family and the level are mandatory, so the OSPF-shaped `redistribute <proto>` was
rejected for every `protocols isis export`, and one rejected line fails the whole
managed reload (the #9510 mechanism). `resolveISISRedistribute` renders the isisd
form from the same resolved sources (`redistributeEntries`) the other routers use:
- the families come from `frrRedistSourceAFI` (ospf/rip IPv4 only, ospf6/ripng IPv6
  only, the rest both);
- the levels come from the router's is-type, through the same `CanonicalISISLevel`
  the is-type line uses. level-1 renders level-1, level-1-2 renders one line per
  level, and anything else renders the narrow level-2 default.
- **IS-IS protocol-level authentication authenticates SNPs and inherits onto
  circuits (#19364).** FRR `isisd` defaults `authenticate-snp` to `none` on
  bare `area-password` / `domain-password` (authenticating LSPs only) and does
  not apply area/domain passwords to IIH (hello) PDUs. `renderISIS16125`
  therefore emits `area-password <md5|clear> <tok> authenticate snp validate`
  and `domain-password <md5|clear> <tok> authenticate snp validate`, and
  inherits the pre-validated protocol-level key and auth type onto every
  enabled IS-IS interface without an explicit per-interface `authentication-key`
  override (`isis password <md5|clear> <tok>`, including passive circuits to
  match RIP and avoid an unauthenticated-hello window when `passive` is
  removed via `frr-reload`). An explicit per-interface key overrides the
  protocol-level key on that circuit; a broken or keyless per-interface auth
  still fails closed by omitting only that circuit (#14399/#14977/#19296).
- **Scoped OSPFv3 and IS-IS point-to-point rendering (#19365).** Unit-level
  `interfaces <if> unit <n> point-to-point` (`FullConfig.InterfacePointToPoint`,
  keyed by kernel netdev name) previously rendered `ip ospf network
  point-to-point` for OSPFv2 only in `generateInterfaceSettings`. Emitting
  `ipv6 ospf6 network` or `isis network` unconditionally there would violate
  #15203 YANG safety (`isisd` rejects `isis ...` directives without
  `ip/ipv6 router isis`, and inactive daemons must stay unconfigured). Instead,
  `buildManagedSection` passes `fc.InterfacePointToPoint` into both global and
  per-VRF `generateProtocolsSection19329` -> `renderOSPFv316125` and
  `renderISIS16125`:
  - **OSPFv3 (`renderOSPFv316125`):** honors explicit `protocols ospf3 area
    <id> interface <if> interface-type` (`broadcast`, `point-to-multipoint` /
    `p2mp`, `point-to-point` / `p2p`; FRR `ospf6d` rejects `non-broadcast` /
    `nbma`), overriding unit-level `point-to-point` when an explicit type such
    as `broadcast` is configured (matching OSPFv2 #14138). Otherwise emits
    `ipv6 ospf6 network point-to-point` when `InterfacePointToPoint[ifName]` is
    true. Tolerant-path invalid values warn and omit.
  - **IS-IS (`renderISIS16125`):** emits `isis network point-to-point` inside
    enrolled IS-IS interface blocks (after `ip/ipv6 router isis xpf`) when
    either `protocols isis interface <if> point-to-point` (`iface.PointToPoint`)
    or `InterfacePointToPoint[ifName]` is true, skipping loopback devices
    (`config.IsLoopbackIngress(iface.Name)`) with a warning because FRR `isisd`
    rejects network-type changes on loopback interfaces.
- **Junos `loops N` renders as FRR `allowas-in N-1` (#15009).**
  Junos `loops` hides a route when the local AS is detected N or more
  times (allows N-1 occurrences; `loops 1` is the default 0-allowed
  behaviour), while FRR `allowas-in K` allows K occurrences and no line
  allows 0. `renderBGPAllowASIn` therefore emits nothing for `loops 1`
  and `allowas-in N-1` for N>=2 (`loops 10` -> `allowas-in 9`); copying
  N verbatim accepted one extra local-AS occurrence per peer.
- **Junos `remove-private` renders as FRR `remove-private-AS all`
  (#15202).** Junos strips the private-AS run at the head
  (most-recently-prepended end) of the advertised AS path even when a
  public AS follows it; the bare FRR `remove-private-AS` strips only
  an all-private path, so a mixed private-then-public path leaked the
  private ASNs upstream (and upstreams filtering private ASNs dropped
  the route). Residual differences, not expressible in FRR's CLI:
  FRR `all` also strips a private run that is not at the head of the
  path, while Junos stops at the first non-private (or peer) AS; and
  Junos withholds stripping when the path contains the eBGP peer's
  own AS. `TestRenderBGPRemovePrivateAll15202` pins both address
  families, the iBGP omission belt, the non-flag control, and the
  local `vtysh -C` grammar acceptance of the `all` spelling.
- **Statement-level `policy-statement then` modifiers (#19331).**
  `PolicyStatement.DefaultThen` carries statement-level `then` modifiers
  (`next-hop`, `local-preference`, `metric`, `metric-type`, `community`,
  `as-path-prepend`, `origin`, `load-balance`, `next term`/`next policy`,
  `unknown-then`) using the exact same `renderPolicyThenSetClauses` SSOT as
  named `term`s across standalone route-maps (`policy_render.go`),
  multi-policy chains (`route_map_chain.go`), and QNH metric variants
  (`qnh_metric_11447.go`):
  - Terminating statement-level `then` (`DefaultAction` = `accept`/`reject`,
    e.g. `then { local-preference 200; accept; }`) attaches `set` clauses
    directly to the explicit default sequence (no extra sequence; `reject`
    denies without `set` clauses).
  - Non-terminating statement-level `then` (`DefaultAction == ""`, e.g.
    `then { next-hop self; }` or `then { load-balance consistent-hash; }`)
    emits one `permit` sequence with `set` clauses and `on-match next` before
    the protocol fallback (or carved `#15157` BGP-only pair, or next chain
    member), matching `config.RouteMapSequenceCount`'s `+1` accounting; terms
    with `then next policy` jump over it to the protocol fallback.
  - `resolveECMP` (`config_render.go`) and `pkg/daemon`'s
    `consistentHashConfigured` (`daemon_ipmon.go`) inspect
    `DefaultThen.LoadBalance` alongside `Terms` (excluding `reject` terms and
    `DefaultAction == "reject"` defaults, and guarding nil statement entries)
    so termless `forwarding-table export` policies enable ECMP
    (`maximum-paths 64` and `consistent-hash` / `fib_multipath_hash_policy=1`)
    without failing open on rejected or fail-closed policies.
  - `policy_chain_narrowed_deny_10129.go` treats `DefaultThen != nil` as
    non-empty (fall-through) and `protocols_render_rip_group_16625.go` fails
    closed (`ok=false`) when `DefaultThen` carries `UnknownThen` or `NextHop`.
