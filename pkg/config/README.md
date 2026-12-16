# pkg/config

Junos configuration parser, AST, typed data model, and compilation
pipeline. Three phases: text → AST (`ConfigTree`) → typed `Config` struct.
Handles both hierarchical (`family inet { dhcp; }`) and flat set
(`set interfaces eth0 unit 0 family inet dhcp`) syntaxes.

This is the foundation almost every other package imports. It depends on
nothing internal.

## Entry points

- `Lexer` — `lexer.go`. Bracket-list delimiters (`[ a b c ]`) are stripped
  **iteratively** in the leading whitespace/comment loop of `Next()`, not via
  self-recursion — see the recursion-bound note below.
- `Parser` — `parser.go`. **Hierarchical** input. Block nesting is capped at
  `maxParseDepth` (256) — see the recursion-bound note below.
- Junos `$9$` secrets — `junos9_15051.go` (`DecodeJunos9Secret`, moved
  from pkg/ipsec in #15051). `decodeJunos9AtCompile` runs FIRST in
  `runUniformGatesLogFeedRouting` and decodes every routing
  authentication leaf (BGP/OSPF/IS-IS/RIP, global + routing-instance)
  in place on the compiled Config before any gate or renderer reads
  it; a malformed `$9$` — including one that decodes to zero bytes
  (`$9$i`/`$9$!`, #15990) — is a strict commit error, a warning (blob
  kept as `Junos9Undecodable`, withheld at render) on the tolerant
  paths (#1960). The one compile decode records `Junos9Decoded`
  provenance, so renderers never decode a compiled value again — not
  even plaintext that itself begins `$9$`. VRRP auth is refused/dropped
  earlier by #4288/#5834 and LDP has no auth leaf, so neither is a
  decode site.

- `DropUnchangedScopedAdvisories` — `advisory_scope_18719.go` (#18719).
  Change-scopes the registered constraint REMINDERS (`changeScopedAdvisories18719`:
  the #10105 fabric zone-stamp and #13967 fabric BA-fallback lines, emitted by
  `compiler_fabric_stamp_10105.go`). `configstore` calls it at both operator
  commit sites with the last operator commit's config as the baseline (nil,
  so nothing dropped, after a boot load, a sync or an auto-rollback); `commit
  check` does not. #10105 is acknowledged per link by
  `chassis cluster fabric-interface-private` (`ClusterConfig.FabricLinkPrivate`,
  never read by any trust decision) or the #16023 `-authenticated` leaf. The
  rule (a reminder is acknowledgeable or change-scoped, never unconditional
  on every commit) is in `docs/config-schema.md`.

**Recursion and size bounds are load-bearing security guards (H-2).** The
lexer and recursive-descent parser are reachable, unauthenticated, from the
localhost gRPC/REST config-load API AND the HA peer config-sync ingress
(`configstore.Store.SyncApply`). A single sub-4 MiB payload of consecutive
`[` (the lexer once recursed one goroutine-stack frame per bracket) or a
deeply nested `a{a{…}` brace payload (the parser had no depth guard) grew the
goroutine stack past Go's 1 GiB `maxstacksize` and aborted xpfd with
`fatal error: stack overflow` — an unrecoverable runtime throw, not a
recoverable panic. Three layers now bound this: (1) the lexer strips brackets
iteratively (O(1) stack); (2) `parseStatements` caps nesting at
`maxParseDepth` (256, far above any real Junos hierarchy), recording one
`ParseError` and draining the over-deep block via the non-recursive
`skipToBlockClose` past the cap; (3) `configstore.MaxConfigSize` (16 MiB)
rejects an over-large payload before `NewParser`, backed by
`grpc.MaxRecvMsgSize` and `http.MaxBytesReader` at the two transports. Do NOT
reintroduce `return l.Next()` bracket recursion or remove the depth cap.
Regression coverage: `pkg/config/parser_recursion_dos_hb164_test.go`,
`pkg/configstore/config_size_ceiling_hb164_test.go`,
`pkg/api/config_load_bodycap_hb164_test.go`,
`pkg/grpcapi/server_recvsize_hb164_test.go`.

**Retained-diagnostic cap is a fourth guard (#5827).** The parser records one
`ParseError` per bad token; an all-invalid payload (up to `MaxConfigSize`)
otherwise pins ~16 million `ParseError` structs — each holding a formatted
message string — LIVE at once, an unbounded-heap OOM DoS reachable from the
same unauthenticated config-load / HA-sync ingress. `addError`/`addErrorf` now
cap the RETAINED diagnostic set at `maxParseErrors` (64): past the cap they
count the drop in `Parser.suppressed` (and skip formatting) instead of
appending, and `Parse` folds the count into ONE deterministic trailing
`additional parse errors suppressed (N)` diagnostic — so `len(errs)` is bounded
to `maxParseErrors+1` and the retained heap to O(cap) regardless of input size.
The first ≤64 diagnostics keep their parse order + line/column. The lexer still
drains the whole input O(input) for deterministic termination (only the
parser's RETENTION is capped), mirroring the `skipToBlockClose` depth-cap
suppression. `ParseSetVerb`/`ParseSetCommand` (flat-set) are already bounded —
they return on the FIRST bad token. Do NOT remove the cap. Regression coverage:
`pkg/config/parser_error_cap_5827_test.go` (16 MiB bound + retained-heap budget
+ ordering + depth×token interaction + `FuzzParseErrorBound_5827`),
`pkg/configstore/parse_error_cap_5827_test.go` (load-path concise-error /
no-partial-apply).

**The AST itself is a fifth guard (#8597).** #5827's own words are the hole:
*"only the parser's RETENTION is capped"*. The TREE was not, and a
VALID-syntax payload produces zero diagnostics, so it passes the #5827 cap by
construction. Measured (`runtime.MemStats.HeapAlloc` after GC, tree alive):

```
stmts=10000    live heap  1,824,960   -> 182 B/statement
stmts=100000   live heap 18,589,296   -> 185 B/statement
stmts=500000   live heap 92,647,960   -> 185 B/statement
```

Linear, roughly 60x the input bytes for a minimal `a;` statement — so the
16 MiB `MaxConfigSize` ceiling admits ~5.6M statements and about a GIGABYTE of
live AST, built before any gate runs. `configstore.CheckText` validates a
day-0 config-drive blob on first boot with no operator involved; the same
parser sits behind load/commit and HA config-sync.

Neither earlier guard covers it: `maxParseDepth` bounds STACK and a flat
`a;a;a;…` payload never nests, and the group-expansion budget runs after the
tree already exists.

`maxParseNodes` (200,000) bounds nodes BUILT, parser-wide rather than
per-block, and `noteNodeBudget` records one deterministic diagnostic. That
diagnostic is appended DIRECTLY, bypassing `maxParseErrors`, for the same
reason the suppressed-count summary is: a hostile payload can exhaust both
caps, and the one error explaining why the tree is truncated must never be the
one that gets dropped — a truncated tree with no error is silently accepted as
the whole configuration.

**The number is chosen against real configurations, not against the input
ceiling.** The largest configuration in this repository
(`test/incus/xpf-test.conf`) is 250 statements and the largest shipped one
(`docs/ha-cluster-userspace.conf`) is 120; the cap is ~800x the former and
bounds the live AST to about 37 MB. Deriving it from `MaxConfigSize` would
defeat the purpose — 16 MiB of minimal statements IS 5.6M nodes. Regression
coverage: `pkg/config/parse_node_budget_8597_test.go` (bounded-heap ratio with
a positive control, the diagnostic-cap interaction, a
10x-real-configuration over-reach control, and the parser-wide-vs-per-block
distinction).
- `ApplySetLine(tree *ConfigTree, line string) error` — `apply_set_line.go`.
  Canonical single-source flat-set AST builder (`#17288`) shared by
  `pkg/configstore` (`applyEditLine` for `LoadSet`, `LoadMerge`,
  `LoadOverride`, `DeactivateFromInput`, and `ActivateFromInput`) and the
  `pkg/config` test kit (`parseSetCommands`): handles `annotate` plus
  `ParseSetVerbGroupedClosed` -> verb switch -> `SetPathQuotedGrouped` with
  full quote/bracket provenance and `#12516` enforcement.
- `ParseSetCommand(input string) ([]string, error)` — `parser.go`.
  Legacy nil-mask flat-set path parser (used with `tree.SetPath()`, which
  passes nil quote and bracket masks); keep only for synthesized-path
  callers or tests explicitly pinning the legacy nil-mask API.
- `ConfigTree` — `ast.go`. Hierarchical node tree built by both shapes.
  `ast.go` owns the AST node types (`Node`, `ConfigTree`) and tree
  navigation/mutation helpers — the parser's data model.
- `setSchema` + `schemaNode` — `schema.go` (split out of `ast.go` in
  #1699). The config-mode grammar SSOT; see `docs/config-schema.md`.
  Completion / path-resolution helpers (`CompleteSetPath`,
  `CompleteSetPathWithValues`, `ResolveConsumedSetPathTokens`) live in
  `schema_complete.go`.
- `Config` — `types.go`. The fully typed result every consumer wants.
- `CompileConfig(tree) (*Config, error)` — `compiler.go`. AST-to-typed-
  struct walker. Clones the tree, expands `apply-groups` (with
  `${node}` fallback for cluster mode), then dispatches over AST
  nodes via a switch statement to fill the typed `Config`. 237
  `compiler*.go` files in this package, ~105.7K LOC total.
  Note: this is the **AST → typed Go struct** stage; the BPF-map
  compilation (zones, policies, NAT IDs, etc.) happens later in
  `pkg/dataplane.Manager.Compile`.
  This stage also performs a few **fail-closed semantic checks** that the
  `setSchema` typed-leaf gate cannot express. The firewall-filter
  `from tcp-flags` enforceability check rejects an expression the
  conjunctive dataplane matcher cannot represent — disjunction (`|`), a
  negated group (`!(...)`), an unknown flag, a dangling negation, a
  contradictory required/forbidden pair (#3076/#4714), or an
  operator-only / empty-operand / dangling-`&` expression that sets no
  flag bits (`"&"`, `"()"`, a leading/trailing/duplicated `&` such as
  `"syn &"` or `"syn && ack"`, #5455) — via `ParseTCPFlagsExpression`
  (`tcp_flags.go`). A NON-EMPTY value that parses to no flag bits (or that
  silently drops a dangling `&`) is distinct from a legitimately-ABSENT
  value (empty / whitespace, which stays `ok=false` with no error, i.e.
  "no tcp-flags constraint"): the former must ERROR, the latter must not.
  Before this gate such an expression committed cleanly and the constraint
  was silently dropped on the wire (the term matched regardless of flags —
  a fail-open hole); a representable expression such as `syn & !ack` is
  parsed into required-bits + forbidden-bits masks and carried to the
  dataplane.
  **#4953:** this reject (and the class-of-service numeric DSCP/PCP
  code-point range reject #2447) moved OUT of the section compilers
  (`compileFirewall` / `compileClassOfService`, which the P4 dispatch
  calls with no `compileOpts` so they cannot be mode-gated) and became
  strict/tolerant gates: `validateFirewallTCPFlagsStrict`
  (`compiler_validate_strict_filter.go`, run in `runUniformGates`) and the
  `lenientCoSNumericCodePoint`-gated call sites in `compileClassOfService`.
  Commit / commit-check stay strict; the tolerant `Store.Load` /
  `Store.SyncApply` path (`lenientFirewallTCPFlags` /
  `lenientCoSNumericCodePoint`) downgrades to a warning so a config an
  older binary persisted — or a peer authored — before the reject existed
  cannot blackout-boot a node or alarm-loop HA config sync (#1960
  no-brick). The leniently-loaded tcp-flags term keeps its raw value,
  which the userspace snapshot builder marks `TCPFlagsUnparseable` to fail
  the term CLOSED (#3367) — a deny sentinel, never a match-all widening;
  the out-of-range code-point entry is dropped (the pre-#2447 fail-safe).

  **IKE proposal fixture contract (#18874/#14588):** successful-compile
  fixtures whose rendered VPN references an IKE proposal must configure
  `dh-group group<N>`. The strict gate
  (`validateIPsecIkeDHGroupsPresentStrict`) also covers the legacy direct
  proposal fallback. Orphan IKE proposals are outside this rendered-reference
  check. ESP proposals may omit `dh-group` for no-PFS unless used as the
  legacy direct-proposal fallback, where they are rendered as IKE.

  **CoS scheduler priority fails closed at the Go boundary (#11798/#11799):**
  the schema accepts only the five Junos tokens; the compiled-config gate also
  permits the empty/unset value that Rust interprets as `low`. Strict commits
  reject an unknown non-empty priority. Tolerant loads clear it to the
  empty low-default token and record a warning naming the scheduler and value;
  the userspace snapshot emitter repeats that safe conversion as a boundary
  guard. The Rust `CosUnknownSchedulerPriority` rejection remains closed as a
  backstop, and `cos_scheduler_priority_11798_test.go` binds the Rust CoS
  value-error variants to their Go gates and fail-on-revert tests.

  **Unknown firewall-filter `then` actions fail closed on tolerant loads
  (#11357):** `compileFilterThen` retains an unrecognized token in
  `FirewallFilterTerm.UnknownActions`. Strict commit rejects it; `Store.Load`
  and `Store.SyncApply` keep startup/HA sync bootable with a warning and compile
  that term's action as `discard`, rather than treating the empty action as a
  fall-through to the implicit accept. Known modifier-only terms (no authored
  `next term`) terminate as implicit accept (#14632); only an authored
  `then next term` falls through.

  **Interface-unit VLAN gate (#14574/#15034/#16583):**
  `validateVlanIDTaggingAST` (`compiler_interfaces_vlan_tagging.go`) runs
  in the pre-expansion gate block over each effective cluster-node view.
  Strict commit rejects a unit numbered above 0 with no positive
  `vlan-id`/`vlan-tags` tag on any parent, including tagging parents since
  #16583: a VLAN child exists only for `vlanID > 0`. It also rejects a
  positive VLAN tag when the parent enables neither `vlan-tagging` nor
  `flexible-vlan-tagging`. Tolerant load and peer-sync warn instead
  (#1960). Declared dotted bases are out of scope for both arms (the gate
  skips them before either finding). Tunnel-owned units, `st<N>`, `lo<N>`,
  and `irb` are exempt only from the non-zero-unit condition; unit 0 is
  likewise exempt from that condition. Fixture doctrine (#18871): a test
  needing a real non-zero logical unit authors both parent `vlan-tagging`
  and that unit's `vlan-id`; renumber to unit 0 only where the unit number
  is scaffolding, never to erase a distinct-unit premise.

  **IPsec PSK gate (#14139/#15989):** `validateIPsecPSKPresenceStrict`
  rejects a VPN whose effective authentication is pre-shared-keys with
  no effective secret, and the responder gate requires the key to be
  scoped to a peer (a named `security ike gateway` or an inline
  `ike gateway <address>` on the VPN). Fixture doctrine (#18873): a
  positive IPsec fixture authors a credential at the level its subject
  exercises — the IKE-policy key when the chain is the subject, a
  VPN-level `pre-shared-key` otherwise; negative tests of the missing
  key itself stay uncredentialed, while other negative tests still
  satisfy unrelated admission gates.

  **Event-options fireability gate (#14660):** strict commit rejects an
  `event-options` event that xpf cannot fire; the known set is the
  `KnownEventNames` SSOT, consistency-pinned against the RPM producers.
  Fixture doctrine (#18876): event fixtures name a fireable event
  (e.g. `ping_probe_failed`), never a synthetic name, so the compile
  reaches the behaviour under test instead of the inert-event refusal.

- `ValueType` — `value_type.go`. Classifies a typed leaf's value
  (`ValueRate`, `ValueByteSizeOrPercent`, `ValueDate`, `ValueString`, ...)
  and supplies the `?`-completion placeholder via `Placeholder()`.
  `ValueString` marks opaque values whose accepted form is defined by their
  leaf validator; its non-`ValueAny` type also makes `SchemaValidate` invoke
  that validator. Lives here (not cmdtree) so `setSchema` can carry typed-leaf
  metadata directly; `pkg/cmdtree` re-exports it via aliases. See
  `docs/config-schema.md`.
- `SchemaValidate(tree)` + the generic walker — the `schema_walk_*`
  family (#16152): `schema_walk_entry.go` (entry point), `schema_walk.go`
  (the walk), `schema_walk_leaf.go` (typed-leaf validators),
  `schema_walk_refs.go` (cross-reference collection), and
  `schema_walk_errors.go` (error types/constructors and secret-scrubbing).
  The #1319 commit-check gate. Descends `setSchema` against the AST (the
  SAME tree the live config-mode `set ... ?` completer walks via
  `CompleteSetPathWithValues`) and invokes each typed leaf's validator on
  its value. It is a no-op for untyped subtrees (opt-in per leaf), so
  per-subsystem typing lands incrementally without touching this walker.
  Called by `pkg/configstore.compileTree` on the apply-groups-expanded
  clone BEFORE compile, so garbage like `transmit-rate asd` fails loud at
  `commit check` even when it arrives through `groups { ... }`. (Re-homed
  from `pkg/cmdtree.SchemaValidate` in #1319 PR 1.) The gate is strict
  ONLY on the commit/commit-check path: the tolerant `Store.Load` /
  `Store.SyncApply` ingress (`compileTreeLenient`) downgrades a violation
  to a warning so a stored or peer-synced config carrying a value typed
  or range-tightened after it was persisted cannot blackout-boot a node
  or alarm-loop HA config sync (#1319 PR 2 boot safety).
- `Validate*` functions — `schema_validators.go`. Stateless string
  validators (`ValidateRate`, `ValidateByteSize`,
  `ValidateByteSizeOrPercent`,
  `ValidateInteger(min,max)`, `ValidateEnum(allowed)`,
  `ValidatePercent(min,max)`) for the typed-leaf gate. Attached to
  `setSchema` leaf `validator` fields (and `cmdtree.Node.Validator` for
  operational leaves) and dispatched by `SchemaValidate` at commit-check
  time, on the same apply-groups-expanded tree the compiler consumes, so
  garbage like `transmit-rate asd` fails loud instead of silently zeroing
  in the existing parsers. Scheduler `buffer-size` validation accepts byte
  sizes with explicit suffixes and percent values with an explicit `%`
  suffix. The compiler stores percent values separately from
  `BufferSizeBytes`; the userspace snapshot adds `buffer_size_percent`
  while preserving the legacy `buffer_size_bytes` field. The Rust
  userspace dataplane resolves percent buffers against the interface CoS
  burst pool when a scheduler is bound to an interface queue. The strict
  config pass rejects scheduler-map percent totals above 100% on one
  interface unit. xpf rejects Junos `0%` intentionally because the
  additive wire field uses zero as the legacy absent value.
  `parseBandwidthBpsStrict` / `parseBandwidthLimitStrict` /
  `parseBurstSizeLimitStrict` / `parseScaledDecimalUnitStrict` in
  `compiler_protocols.go` are the error-returning siblings of the legacy
  zero-return parsers — the legacy versions keep their "unset = 0" contract
  for compatibility. Interface-level `bandwidth` is schema-typed and strict
  compilation also names malformed or zero values at the leaf; tolerant
  loading warns and leaves that field unset so older persisted configs boot.

## Node modifiers

- `inactive:` (`#2008` H1) — the Junos deactivate-without-delete marker.
  An operator deactivates any statement by prefixing it with `inactive:`;
  the node stays in the tree (it displays in `show configuration`,
  persists through commit/reboot, syncs to the HA peer, and can be
  re-enabled later) but is EXCLUDED from compilation/application — the
  firewall behaves as if the statement were absent. Because `:` is an
  identifier character, the lexer emits `inactive:` as a single token; the
  parser (`parser.go`) detects it as a statement's leading key and LIFTS it
  into `Node.Inactive`, leaving the node's real `Keys` (its identity)
  intact so every key match, schema walk, and group merge keeps working
  unchanged. `inactive.go` provides the single centralized strip
  (`ConfigTree.WithoutInactive`, a no-op clone-free pass when nothing is
  deactivated) that prunes inactive subtrees BEFORE group expansion and
  compilation (both `compileConfig*` entry points) and BEFORE the typed-leaf
  schema walk (`SchemaValidateWithDefinitions`). Stripping first means an
  `inactive: apply-groups foo` suppresses the inherited config, inactive
  nodes inside a `groups {}` body are pruned, the pre-expansion tunnel-id
  collision gate ignores inactive tunnel definitions, and a deactivated leaf
  with a deliberately-invalid value commits clean (Junos parks WIP).
  The 237 compiler files and the schema gate never observe an inactive node, so
  none of them changed. All five display serializers (text, inheritance, set,
  JSON, XML) plus the `show | compare` diff re-emit the marker from the flag via
  the shared `inactivePrefix` / `xmlInactiveAttr` helpers; XML keeps values such
  as interface names containing `/` in text and nests zone-pair `to-zone`
  separately so both endpoints remain recoverable. Set form emits a
  `deactivate <path>` line (Junos `display set` convention) and
  `nodesEqual` treats a flipped `Inactive` as a difference so a pure
  activate/deactivate shows in `show | compare`. The flag round-trips
  through the persisted DB automatically — `Node.Inactive` is JSON-tagged
  `,omitempty`, so active-node on-disk output is byte-identical to
  pre-`#2008`. The `deactivate <path>` line that `display set` emits also
  round-trips through reload: `ParseSetVerb` (`parser.go`) recognizes
  `deactivate` / `activate` as real verbs and `ConfigTree.DeactivatePath` /
  `ActivatePath` (`ast_edit.go`) apply them (used by the configstore
  `LoadSet` / `LoadMerge` replay loops), so an inactive node reloads inactive
  rather than being skipped (silently reactivated) or parsed as a junk path.
  Regression coverage: `pkg/config/inactive_test.go`,
  `pkg/configstore/inactive_test.go`. The interactive standalone
  `activate` / `deactivate` config-mode verbs (editing the candidate directly,
  distinct from `load set` replay) shipped in #2051 across all four config
  surfaces (local CLI, remote CLI, gRPC, REST) on top of these primitives —
  the store wrappers `configstore.Store.DeactivateFromInput` /
  `ActivateFromInput` route through the same `applyEditLine` verb switch.
  A toggle addressed to ONE member of a node that names several
  (`deactivate ... security-zone zga` against `security-zone [ zga zgb ]`)
  is refused rather than prefix-matching and toggling the whole node,
  matching #8992's delete refusal (#9793, `deactivate_packed_member_9793.go`).
  Two addresses still toggle the node: a path naming every key (the grouped
  line `display set` emits) and a path ending at a statement whose own
  content is packed behind it (`security-zone trust screen edge tcp-rst;`).
  A LATER member of a bracketed group (`zgb` in `security-zone [ zga zgb ]`)
  resolves to the group for a path-scoped `show`, as the first member always
  did, and `delete`, `deactivate` and `activate` refuse it with the same
  re-author guidance instead of reporting no node (#9799). Bracket provenance
  (`Node.KeyBracketed`) decides membership, so a packed body is never read as
  a member.

## Display JSON

`ConfigTree.FormatJSON` and `FormatPathJSON` emit security policy instances
under `security policies from-zone ...` and `security policies global` as an
array of single-name objects. The array preserves AST declaration order;
repeated blocks for one policy name merge in place. This is an operator-facing
display projection, not policy enforcement output, and compiled policy ordering
is unchanged.

## Callers

Almost everyone. The package has no internal dependencies.

## Gotchas

The compiler must accept both AST shapes:

- Hierarchical `family inet { dhcp; }` lowers to `Node{Keys:["family","inet"]}`
  with a child `Node{Keys:["dhcp"]}`. **Flat `set interfaces eth0 unit 0 family
  inet dhcp` lowers to the IDENTICAL tree** — `SetPath` descends a `compoundKey`
  container exactly as the parser does (#8808).
- **The variable is BRACING, not flat-vs-hierarchical**, and there are three
  shapes:

  | spelling | tree |
  |---|---|
  | `family inet { dhcp; }` | `[family inet]` + child `[dhcp]` (COMPOUND) |
  | `family { inet { dhcp; } }` | `[family]` → `[inet]` → `[dhcp]` (SPLIT) |
  | `family inet dhcp;` | `[family inet dhcp]` (PACKED, the #2419 class) |

If you only handle one shape, one spelling will look fine and another will
silently drop the value. The SPLIT form is where a bare `Node{Keys:["family"]}`
with an `inet` child comes from — a separately braced family, never a `set`
command. Believing the flat form has a different shape is how a defect proven
against the compound shape gets assumed not to apply to `set` input; it does
(#8763, #8797).

**Testing flat-set syntax:** ALWAYS use `config.ApplySetLine(tree, line)`
(in-package tests: `parseSetCommands` in `pkg/config/helpers_test.go`, which
wraps `ApplySetLine` → `ParseSetVerbGroupedClosed` + `SetPathQuotedGrouped`,
matching operator `set` / `load set` / display-set replay), NEVER
`NewParser()` on a multi-line set blob. The parser treats newlines as
whitespace and merges multiple set lines into one giant node. Reserve
`ParseSetCommand()` + `tree.SetPath()` (or `parseSetCommandsNilMask`) ONLY
for tests explicitly pinning the legacy nil-mask API. This trap has bitten
the project repeatedly — see `CLAUDE.md`.

**WireGuard test fixtures (#14373, #18875):** any fixture that compiles a
WireGuard tunnel must use valid 32-byte keys. Commit/hydrate validation rejects
repeated-byte and small-order private keys, peer public keys, and explicit
preshared keys. Keep deterministic test keys non-degenerate, and preserve
intentional duplicate or case-variant relationships only where the test
specifically exercises them.

**A stanza's members can live on the STANZA's own Keys, not only in its
children (#6525).** The dual-shape rule above has a third shape that is easy
to miss because `set` cannot produce it: the hierarchical COMPACT LEAF.
`security zones security-zone <z> interfaces ge-0/0/1.0;` lowers to
`Node{Keys:["interfaces","ge-0/0/1.0"]}` with **nil Children**, so a compiler
arm written as `for _, x := range prop.Children` runs ZERO times and the
stanza compiles to nothing — silently. For zone membership that meant a zone
with no interfaces at all: the interface was never AF_XDP-bound (it kept
`Zone == ""`), every policy naming the zone applied to nothing, and both
strict zone gates passed VACUOUSLY because they iterate the empty
`zone.Interfaces`. When you add a compiler arm for a container stanza, read
`prop.Keys[1:]` as well as `prop.Children` — and when the member can carry a
BODY (here `host-inbound-traffic`), exclude the body from the member names in
BOTH positions, or the fix trades a silent drop for a silent invention.
`compileZones` normalizes the compact shape onto the block shape
(`zoneInterfaceMemberNodes`, `compiler_security_zones.go`) so there is one
read path, and `validateZoneInterfacesNonEmptyStrict`
(`compiler_validate_strict_zones.go`) rejects a content-bearing stanza that
still compiles to zero members. See `docs/config-schema.md` "The COMPACT-LEAF
spelling…".

**A bracket tail does not always collapse onto one Keys slice — a schema-named
keyword makes `SetPath` DESCEND instead (#6735).** `set ... interfaces [ a b c ]`
collapses `b c` onto one leaf under `a` only because none of them names a child
the schema declares at that position. Put a declared keyword in the list and
`SetPath` descends it, parking everything after it a level DEEPER:
`[ a host-inbound-traffic b ]` becomes the chain `interfaces -> a ->
host-inbound-traffic -> b`. A reader that skips body keywords by NAME then skips
`b` with them. So when a stanza's grammar has both a member slot and named body
keywords, a validator over that stanza has to inspect the keyword node's SUBTREE,
not only the Keys around it. See `docs/config-schema.md` "A body keyword with
dropped tokens after it is REJECTED".

**Interface-name canonicalization is not injective (#5832).**
`LinuxIfName` only replaces `/` with `-`, so the DISTINCT authored names
`ge-0/0/0` and `ge-0-0-0` collapse to the SAME Linux device / ifindex.
Each authored interface still emits its own forwarding-snapshot row (zone,
routing-instance, host-inbound, NAT, address, tunnel), but the Rust
forwarding-state builder keys by ifindex and OVERWRITES the earlier row —
the lexicographically later name silently wins, hijacking that device's
security-zone / routing identity. `validateInterfaceNameCollisionStrict`
(`compiler_validate_strict_ifname_collision.go`, wired into
`runUniformGates`) hard-REJECTS such a collision — and a canonical name over
the kernel IFNAMSIZ limit (15 bytes) — on the strict commit / commit-check
path, naming both authored names, the shared device, and the winner. The
tolerant load / peer-sync path downgrades to a warning
(`opts.lenientIfNameCollision`, #1960 no-brick) so a grandfathered config
still boots but the overwrite is no longer silent. The fix is a GATE, not a
remapping: `LinuxIfName`'s mapping is unchanged, so every existing
single-name config compiles exactly as before.

**The authored interface-name set is NOT the kernel device-name set (#6964).**
The #5832 gate above compares AUTHORED names only, which is not the whole
population of device names a config claims. A logical unit that carries its own
`tunnel` stanza gets its OWN Linux device, named by `compileInterfaces` as the
interface's canonical name plus `u<unit>` for unit > 0 and stored verbatim in
`unit.Tunnel.Name`. So `gr-0/0/0 unit 1` needs the device `gr-0-0-0u1`, which is
byte-identical to the canonical name of an interface an operator is free to
author as `gr-0/0/0u1` — `u` and digits are ordinary allowed characters
(`ValidateInterfaceName`, #6834). The two AUTHORED keys (`gr-0/0/0u1` and
`gr-0/0/0`) are distinct, so the authored-only walk never saw them touch and the
config compiled with `err == nil`.

The consequence is at the routing layer. `pkg/routing` keys ALL of its
per-device state by `TunnelConfig.Name` (`tunnel.go`): the desired/owned set
(`desired[tc.Name]`), the applied-address set (`appliedAddrs[tc.Name]`), the
VRF claim (`appliedRI[tc.Name]`), and the keepalive runner. The two records
collapse to ONE entry in `desired` and then reconcile the SAME device TWICE
within one `Apply`. The second pass runs `reconcileLinkAddrsLocked` against the
first pass's applied set, which `AddrDel`s every non-link-local address on the
device that is absent from the second record's `Addresses` — the two records
delete each other's addresses off the shared device — and rewrites its VRF
claim and keepalive runner on top. Which record is "second" is the
`cfg.Interfaces.Interfaces` MAP order (`collectAppliedTunnels`, `pkg/daemon`),
and BOTH orders were observed within a single process (measured 174/26 over 200
calls), so there is no stable winner.

Scope of that claim, checked rather than assumed: the endpoint-comparing
delete+recreate in `applyKernelTunnelLocked` (`legacyTunnelMatches`) is NOT the
production path — the daemon always sets `AnchorOnly`, so `applyAnchorLocked`
runs and `anchorReusable` ignores tunnel endpoints, reusing the TUN in place.
The name-keyed address / VRF / keepalive overwrite is common to both paths; the
additional link flap belongs to the standalone-CLI path only.

`validateInterfaceNameCollisionStrict` therefore compares the EFFECTIVE
DEVICE-NAME SET: every authored canonical name PLUS every per-unit tunnel
device name, with the same IFNAMSIZ length check applied to the derived name
(a base that fits can have a `u<unit>` derivative that does not, and that
device silently never materializes). Two rules keep it from over-rejecting:

- a unit whose tunnel device name IS its interface's own canonical name is
  SKIPPED — that is `unit 0`, which collapses onto the base device by design;
  reporting it would refuse the ordinary single-tunnel config.
- the walk reads the compiler-ASSIGNED `unit.Tunnel.Name` rather than
  re-deriving `base + "u" + N`, so the gate cannot drift from the naming scheme
  it polices.

Same strict/lenient split as #5832 (`opts.lenientIfNameCollision`): the shape
was reachable in an already-committed config, so the tolerant load / peer-sync
path WARNS naming the collision rather than bricking a config that predates the
gate (#1960). The tolerant path makes the collision visible; it does not repair
it.

**Present-but-nil interface/unit slots — walk via `RangeInterfaces` /
`RangeUnits` (#5813).** The tolerant load / HA config-sync path admits a
present-key/nil-value `InterfaceConfig` (`cfg.Interfaces.Interfaces["ge-0/0/0"]
= nil`) or `InterfaceUnit` (`ifc.Units[7] = nil`) — same #3494/#5068 no-brick
tolerance as the policy/zone nil cases above. A raw `for _, ifc := range
cfg.Interfaces.Interfaces { for _, unit := range ifc.Units { unit.Number … } }`
nil-derefs on such a slot and panics the in-process daemon during a routine
read-only presentation (`show security flow session`, gRPC `GetSessions`, REST
`/sessions`). `RangeInterfaces(cfg, fn)` and `RangeUnits(ifc, fn)`
(`interfaces_iter.go`) are the shared nil-safe walk: they skip the nil slots (and
no-op on a nil `cfg`/`ifc`), so every read-only presenter that walks the
interface tree stays panic-safe with the guard in ONE place. The three session
egress-interface map builders (CLI `buildSessionEgressIfacesWithLookup`, gRPC
`buildSessionFilter`, REST `buildSessionView`) route through them, and #5910
extended the same walk to the show presenters that the first pass missed —
`showVLANs` (gRPC `show vlans`) and the `show security zones` detail renderers
(gRPC `showZonesDetail`, CLI `showZonesDisplay`), where a bare
`ifc, ok := …Interfaces[name]` proved key presence but not a non-nil value.
#5913 extended it once more to the `show interfaces extensive`/`detail` text
presenters (gRPC `showInterfacesExtensive`/`showInterfacesDetail`), whose
config-map builders (`ifCfgMap`/`ifDescMap`) still carried the same raw
`range cfg.Interfaces.Interfaces` reading `ifc.Name`/`ifc.Description`. New
interface-tree presenters should route through these helpers too rather than
reintroducing a raw range.

**Comments (`# ...`, `// ...`, `/* ... */`) and unterminated blocks
(M-8):** the lexer (`skipWhitespaceAndComments`) skips `#`/`//` line
comments to end-of-line and `/* */` block comments to their closing
`*/`. An **unterminated** `/*` — one that reaches EOF with no closing
`*/` — used to be swallowed silently to end-of-input, dropping every
stanza after it while `Parse()` reported zero errors: one typo'd comment
could delete an arbitrary tail of the config (e.g. security policies) and
still `commit` successfully — a fail-open config-integrity path. The
lexer now stashes a `TokenError{"unterminated block comment"}` (keyed to
the opening `/*` line/column, mirroring `readString`'s "unterminated
string"), surfaced via `Lexer.pending` at the top of `Next`, so
`parseStatements` records a `ParseError` and the load/commit paths reject
the truncated config. Single-line `/* x */` and `#`/`//` comments are
unaffected — only the unterminated multi-line block is rejected.

**Security-policy terminal action is fail-closed (#3043):** `PolicyAction`'s
zero value is `PolicyPermit`, so a policy whose `then` stanza names no
terminal action (log-only/count-only or a typo'd `then`) historically
compiled to a silent PERMIT. `validatePolicyTerminalActionStrict`
(`compiler_validate_strict.go`) hard-rejects a policy that does not name
exactly one of permit/deny/reject at commit; the tolerant load/peer-sync
path downgrades to a warning AND `compilePolicy` defaults an actionless
policy's `Action` to `PolicyDeny`, so a leniently-loaded bad config fails
closed rather than open. See `docs/config-schema.md` "#3043".

**Unsupported routing-policy `from` leaves fail closed through compact
normalization (#11779):** strict compilation rejects unsupported dimensions
even when compact normalization folds them into a supported match. Mixed
packed keys and child bodies are both consumed; policy-level `from`, nested
opaque bodies, scalar trailers beyond schema arity, and malformed route-filter
trailers are retained as unknown. Tolerant loads preserve those markers,
force affected terms to `reject`, and warn with every affected term named.
Multi-value matches survive `Format` / `FormatSet` replay. List closure is
tracked structurally: bare or quoted clause words are values inside a balanced
list, while an unclosed bracketed `from` list fails closed.

**Quoted bracketed `from prefix-list` keywords survive replay (#18850):** `Format` omits a closed list's brackets only when it contains an authored-quoted inline keyword and every inline-keyword member is quoted. A bare inline keyword such as `protocol` still needs bracket context to remain a value, so mixed bare/quoted keyword runs and unclosed lists retain their brackets. `FormatSet` retains the terminal quote in its flat command.

**Routing-policy `from protocol` value domain (#7121, tolerant downgrade
#16577):** `validateRoutingPolicyProtocolsStrict` checks every term token
against the `FRRRoutingProtocolKeyword` SSOT. Junos `ospf3`/`ospf2` alias
to `ospf6`/`ospf` there, so they strict-commit as OSPFv3/OSPFv2 and render
`match source-protocol ospf6`/`ospf`. Tokens FRR cannot emit (`aggregate`,
`local`, `access-internal`, typos) strict-reject; on tolerant load /
peer-sync (`lenientRoutingPolicyProtocols16577`) they warn and
`failClosedRoutingPolicyProtocols16577` forces the offending term to
`reject`, and the FRR renderer omits its unknown `match source-protocol`
line — a persisted config boots instead of failing Store.Load into
bootstrap/lifeline (#1960).

**Routing-policy `to` matches and unmodelled `then` actions fail closed
(#16569):** the `to` sibling of `from` (Junos BGP-import `to neighbor` ≡
`from neighbor`) is recorded on `UnknownTo` (term and statement level) and
known-but-unmodelled Junos `then` actions (e.g. `preference`, `tag`) on
`UnknownThen`; both strict-reject and tolerant-force `reject` through the
#11779 gate, so a neighbor-scoped import accept no longer widens to every
peer. Arbitrary unknown `then` words stay #10707 warn-only (#12517 B2).

**Statement-level (termless or trailing) `policy-statement <p> then` shares
term-level `then` semantics (#19331):** `schema_routing.go` shares
`schemaRoutingPolicyThenChildren` and `packedFlatRun: true` across both
`policy-statement -> term -> then` and `policy-statement -> then` (kept as
distinct `*schemaNode` pointers for `#12516`/`#12674`/`#14425`/`#14433`).
`parsePolicyThenNode19331` compiles statement-level modifiers (`next-hop`,
`local-preference`, `metric`, `metric-type`, `community`, `as-path-prepend`,
`origin`, `load-balance`, `next policy`/`next term`) onto
`PolicyStatement.DefaultThen` across braced, compact, packed, flat-set, and
apply-groups spellings while preserving `DefaultAction`/`DefaultActionsSeen`
and `#12674` statement-level `from`/`to` rejection. All term-level validators
(`#4688`, `#11779`/`#16569`, `#11780`, `#12069`/`#15665`, `#12070`, `#12513`,
`#12517`, `#14433`, `RouteMapSequenceCount`) and FRR renderers
(`renderPolicyThenSetClauses`, `renderRouteMapForPolicyWithFallback`,
`composeChainRouteMap`, `resolveECMP`, QNH metric maps, RIP native-export
fail-closed guard) consume `DefaultThen` through one SSOT. Non-terminating
statement-level `then` (`HasNonTerminatingDefaultThen()`, e.g. `then { next-hop
self; }`) emits one `permit` + `set` + `on-match next` sequence before the
protocol fallback or next chain member (counted as `+1` in
`RouteMapSequenceCount`); terminating statement-level `then` (e.g. `then {
local-preference 200; accept; }`) attaches its `set` clauses directly to the
explicit default sequence.

**Routing policy-statement conflicting `then` actions are rejected (#14425):**
a merged term carrying both `then accept` and `then reject` — whether
hand-authored, flat-set, or composed by apply-groups (group terminal
materializes beside the inline terminal instead of overriding it) —
hard-rejects at commit via `validateRoutingTermTerminalConflictStrict`;
`PolicyTerm.TerminalActions` retains every authored terminal so the
loser is visible. Tolerant loads warn and force the term to `reject`.
Repeating the same action and non-terminal modifiers (`local-preference`,
`next-hop`, ...) remain valid. A group-supplied `then next policy`
beside an inline terminal (or vice versa) likewise materializes so the
`#11780` gate rejects the conflict in both directions (#15259); a
group `next policy` beside a modifier-only or identical `next policy`
term remains valid. `then next term` (#16872) is the explicit spelling
of modifier-only fall-through: it sets `PolicyTerm.NextTerm`, keeps
`Action` empty, renders byte-identically to the term without it
(`permit` + `on-match next`), and is displayed by `show policy-options`;
beside a terminal action it is contradictory (Junos skips the terminal)
and the #11780 gate rejects it in both group/inline directions.

Distinct conflicting terminal actions on a lenient load retain the compiler's
last-wins action only as an internal parse result; `LenientContentDropped`
poisons the policy snapshot with the unsupported sentinel, so the partial
policy cannot install as an allow.
Group-inherited conflicts receive the same poison: lenient compilation checks
an expanded pre-fold policy view, so safe mixed-action duplicate fragments
remain subject only to #9571's widening rule.

**A duplicate policy name never turns a restrictive statement into a permit on
load (#9571, #9992):** a strict commit rejects two policies that share a name
in one context (#3473). The tolerant load / peer-sync / upgrade path instead
folds the repeated `policy <name>` statements into the first occurrence (#8752,
`dup_instance_merge_8752.go`), and the merged policy takes the LAST terminal
action and the UNION of the statements' match criteria. When one statement has
restrictive effective semantics — an explicit `deny` or `reject`, or an
actionless statement defaulted to `deny` by #3043 — and the merged policy
permits, the merge would admit traffic that statement restricted. Such a policy
is still merged but is marked `LenientContentDropped`
(`markFoldWidenedPolicies9571`): the snapshot builder poisons it, the helper
refuses the whole snapshot (previous-good retained, fresh-boot default-deny),
`show security match-policies` reports the refusal, and `commit confirmed` will
not arm a rollback to it (#6707). Before the fold the same text was refused as
well, by the helper's duplicate-rule-id check. The narrowing direction (a later
`deny` over an earlier `permit`, the #8752 fixture) still folds without poison,
duplicates whose effective actions agree still fold without poison, and an
all-actionless duplicate remains an effective deny rather than a widening. Both
compile entry points apply the check; actions are read by calling
`compilePolicy`, not by re-parsing `then`. Coverage:
`dup_policy_fold_widening_9571_test.go`,
`dup_policy_fold_widening_9992_test.go`,
`pkg/dataplane/userspace/dup_policy_fold_widening_9571_test.go`,
`pkg/policymatch/fold_widening_9571_test.go`.

**A duplicate policy name never re-gates a surviving action either (#14968,
D30-02):** #9571 compared actions, but the fold also overwrites *what* the
merged action applies to. Two permit statements differing in two or more
match dimensions fold into the dimension-wise cross product (source-union ×
destination-union × application-union), permitting combinations no statement
permitted; an excluded-address flag/list authored on one statement is
OR-ed/unioned onto a surviving deny, which then matches the complement and
no longer covers traffic its own statement denied; and a `scheduler-name`
authored on one statement is inherited (last-wins) by a surviving
unconditional deny, which then applies only inside that window.
`foldChangesPolicySemantics14968` (in `dup_instance_merge_8752.go`) compiles
every source statement and the merged policy with `compilePolicy` and marks
such folds `LenientContentDropped` exactly like a #9571 widening, with a
`#14968` warning. Folds whose merged semantics are the union of the
statements — a permit pair differing in at most one dimension, identical
excluded sets, one shared scheduler — stay unpoisoned. Coverage:
`dup_policy_fold_crossproduct_14968_test.go`.

**Security-policy `then log` requires session-init/session-close (#3060):**
the schema accepts a bare `then log`, and `compilePolicy` compiles it to a
non-nil `PolicyLog` with both `SessionInit` and `SessionClose` false. The
policy then REPORTS logging enabled over REST (`pkg/api/security.go`:
`Log: rule.Log != nil`), gRPC, and CLI, yet emits NO session records — on a
security appliance, audit looks active while producing nothing. Junos
requires at least one of session-init/session-close under `then log`.
`validatePolicyLogActionStrict` (`compiler_validate_strict.go`) hard-rejects
a policy (zone-pair OR global) whose `then log` names neither at commit;
rejecting the bare form moots the REST/gRPC/CLI display divergence (no
bare-log config can exist post-commit). The tolerant load/peer-sync path
downgrades to a warning (`lenientPolicyLogAction`) so an already-persisted or
peer-synced config still boots (#1960 no-brick) — a leniently-loaded bare-log
policy simply logs nothing, exactly as before. Same fail-closed-on-load
doctrine as #3043.

**Security-policy `match application` must be defined (#3144):** a policy
`match application <name>` token resolving to NONE of {predefined junos-*
application, user-defined `applications application <name>`, user-defined
`applications application-set <name>`} was previously only WARNED at commit
(`compiler_validate_warn.go`). But at runtime the userspace capability gate
(`resolveUserspaceApplicationNames` in `pkg/dataplane/userspace/capabilities.go`)
resolves the SAME name set and returns false for an unknown name →
`expandUserspacePolicyApplications` fails → the built rule carries the reserved
`__unsupported__` sentinel term → the dataplane refuses to arm that policy
(#3261, helper integrity preflight). The operator
got a green commit and a silently DISARMED policy engine on the firewall's
primary allow/deny path — a commit/apply split, fail-open.
`validatePolicyMatchApplicationsStrict` (`compiler_validate_strict.go`)
hard-rejects an undefined reference (zone-pair OR global, including every
element of a `match application [ a b c ]` list) at commit, naming the policy
scope, the policy, and the undefined token. Resolution mirrors the runtime gate
`resolveUserspaceApplicationNames`: a name resolves only if it is a predefined /
user application (`ResolveApplication` — user apps then the predefined table)
OR an `application-set` that EXPANDS to >= 1 member (`ResolveApplicationSet` +
`ExpandApplicationSet`, the exact runtime check). `any` and the empty token are
always accepted. A defined-but-EMPTY application-set (#3146) is rejected with a
distinct message: the set resolves by name but expands to zero applications, so
the runtime gate returns false and the dataplane refuses to arm — the same
fail-open class. (#2217's `validateApplicationSetMembersStrict` `continue`s on
an empty set, so this gate is the one that catches it.) The tolerant load/peer-sync path downgrades to
a warning (`lenientPolicyMatchApplications`) so an already-persisted or
peer-synced config still boots (#1960 no-brick) — the dataplane independently
refuses the policy, so a leniently-loaded bad config is no worse off, now
flagged. Distinct from #2217 (`validateApplicationSetMembersStrict`), which
rejects a dangling MEMBER of a DEFINED application-set; this gate catches a
wholly undefined top-level reference that #2217's `ExpandApplicationSet` walk
never sees. The `compiler_validate_warn.go` application warning was removed
(converted): the strict gate supersedes it on commit and the lenient gate emits
the single warning on load — eliminating both a duplicate warning and the old
24-entry builtin list's false positive on predefined apps outside it (e.g.
`junos-pingv6`, `junos-tcp-any`). Same fail-closed-on-load doctrine as
#3043/#2401.

**Security-policy address references must fully resolve (#3149, folds #3147):**
the address-book sibling of #3144/#3146. A policy `match source-address` /
`match destination-address` that names a DEFINED address-book entry (an address
or an address-set) whose recursive members DANGLE (point at an undefined
address/address-set), or that is a defined-but-EMPTY address-set, or a defined
address with no configured prefix, was previously only WARNED at commit
(`compiler_validate_warn.go`). At runtime the userspace address resolver
(`nameRepresentable` / `nameRepresentability` in
`pkg/dataplane/userspace/policies_representable.go`, paired with
`addressBookExpansionResolver` in `pkg/dataplane/userspace/policies_addrbook.go`)
returns false for the same name — a dangling member fails the WHOLE set, an
empty set has `hasMember=false`, a prefix-less address has no usable prefix —
so `buildOneRuleSnapshot` emits the `__unsupported_address__` sentinel → the
dataplane refuses to arm that policy. The operator got a green commit and a
silently DISARMED allow/deny path — a commit/apply split, fail-open.
`validatePolicyMatchAddressSetMembersStrict` (`compiler_validate_strict_policy.go`)
hard-rejects such a reference (zone-pair OR global, source AND destination,
including the recursive address-set-of-address-sets case) at commit, naming the
policy scope, policy, field, and the inner failure. Resolution mirrors the
runtime resolver EXACTLY (`policyMatchAddressBookResolves` replicates
`nameRepresentable`'s structural + concrete-contribution semantics), so the
commit gate and the runtime gate cannot diverge. Every match-all keyword (#9523)
and literal CIDR/IP tokens are passed through; explicit empty-string tokens and
wholly-undefined tokens stay the domain of
`validatePolicyMatchAddressesStrict` (#2008/#17314), which runs first. **#3147
excluded-inversion safety:** the resolver runs on the same address lists the
runtime gate checks, regardless of `*-address-excluded`, so rejecting an empty /
dangling set at COMMIT is fail-CLOSED for the excluded case too — an empty
excluded set can never be committed, so it can never reach the dataplane and
invert to MATCH-ALL (the historic fail-open this constraint guards against). The
tolerant load/peer-sync path downgrades to a warning
(`lenientPolicyMatchAddressSetMembers`) so an already-persisted or peer-synced
config still boots (#1960 no-brick) — the dataplane independently refuses to arm
such a policy, so a leniently-loaded bad config is no worse off, now flagged. The
`compiler_validate_warn.go` address-set member warning is RETAINED for the
lenient path and for unreferenced sets (which never reach the runtime gate, so
they stay warn-only). Same fail-closed-on-load doctrine as #3144/#3146.

**Unknown address-set member keywords fail closed (#11822):** the address-set
member switch now records every unrecognized keyword on `AddressSet.UnknownMembers`
instead of silently dropping it. `validateAddressSetMembersDefinedStrict`
rejects the under-populated set at commit (including an unreferenced set) with a
diagnostic explaining that a deny could permit traffic; the tolerant
load/peer-sync path keeps bootability but adds the same diagnosis to compiled
warnings. The set is poisoned on that path: `ExpandAddressSet`, the strict
policy-resolution mirror, userspace address expansion, representability, and
NAT expansion refuse the set rather than retaining its valid-looking subset.
Zone-local address-set folds carry the unknown-member taint too. A recognized
`description` remains accepted metadata and is not a member.

**Address-set depth and cycles are checked at commit (#12214):** strict
validation applies the same path-local maximum-five-edge and cycle traversal as
`ExpandAddressSet` to every book set, including unreferenced sets. This prevents
a green commit from reaching `compileAddressBook`'s apply-time expansion error.
Five nested edges remain valid; a 6+ edge chain or mutual cycle is rejected with
the set named. The expansion pass also rejects an `address-set` leaf that names a
defined address or policy wildcard instead of another set, because the shared
compiler expands those leaves as sets. Zone-local inner names are rendered as
`name (security-zone zone)`, not the synthetic `zone-local/<zone>/<name>` key.
Tolerant loading retains its warning downgrade; applying an older persisted
invalid book still reaches the shared prepass.

**Address-set graph validation and expansion are memoised (#15003):** the
#12832 gate and the pre-#15003 expansion recursion previously enumerated every DAG path
~B^6 per compile on commit, commit check (under the store read lock), boot
load and SyncApply. Both walks now record, per set, the maximum nested
edges below it (and, for expansion, the deduped result per ID-graph /
leaf mode) after its subtree validates, and decide the depth cap for a
revisited subtree arithmetically. Cycle and depth diagnostics are
unchanged: depth errors still name the first over-deep node in DFS
pre-order, and no result computed under one ancestor path is served as a
success under a deeper one.

**Policy wildcards are not address-set members (#12243):** `any` and the
single-family `any-ipv4` / `any-ipv6` are policy match keywords, and `any4` /
`any6` are internal short forms that the userspace matcher reads as family
wildcards. None of them is an address-book name, and no set resolver resolves
one as a member: the apply prepass `compileAddressBook` misses them in AddrIDs
and aborts the whole apply, and userspace expansion drops them. Strict commit
therefore rejects a wildcard member in every set, including unreferenced and
zone-local sets. `validateAddressSetMembersDefinedStrict`'s definedness pass
rejects a direct `address` wildcard, naming the set, leaf and member; a nested
`address-set` wildcard is left to the #12214 expansion pass above, which reports
it as a policy wildcard rather than an address-set. The tolerant path warns
instead (#1960). Persisted configs carrying one are not migrated and still fail
apply until edited.

**IPv4-mapped IPv6 address-book prefixes are rejected before commit (#10688):**
Go's `net.IP.To4()` files `::ffff:a.b.c.d/nn` into `prefixes_v4`, but the
userspace helper parses the colon-bearing prefix as IPv6 and rejects the entire
snapshot as a wrong-family address-book prefix. The strict gate
(`validateAddressBookMappedPrefixesStrict`) rejects global and zone-local
entries with a diagnostic naming the entry and the snapshot consequence. The
tolerant load / peer-sync path keeps the persisted entry but warns; the shared
`PolicyContentRejectionReasons` mirror names the wrong-family wire row so the
publish diagnostic and policy simulator do not silently treat the snapshot as
healthy.

**A dynamic-address binding needs a feed, and must not shadow a static entry
(#15685):** `security dynamic-address address-name <name>` with no
`profile feed-name` compiled into a binding with zero `FeedNames`; the
#3300 cross-reference gate only iterated present feed names, so it committed
clean, yet no fetch could ever populate it. At userspace lowering a declared
binding absent from the feed overlay is unrepresentable, so a referencing
policy lowered to `__unsupported_address__` and aborted the whole snapshot
publication — and the same guard runs before the static-book lookup, so the
orphan also shadowed any same-named static `address`/`address-set`.
`validateDynamicAddressFeedReferencesStrict` now rejects a binding with
`len(FeedNames) == 0` at commit (naming the binding and the missing
`profile feed-name`), and `validateDynamicAddressStaticCollisionStrict`
(run in `runEarlyStrictAndFolds` on the pristine books, before the
named-book and zone-local folds) rejects ANY binding — feed-backed or
not — whose name collides with a static `address` or `address-set` in
the global book, any named address book (#15672, #16838 — attached or
not, named in the error), or any zone-local book: while the feed is
unready the name fails closed instead of enforcing the static entry,
and once ready it enforces the union, so the name never has the single
meaning either stanza declares. Both gates downgrade to warnings on
the tolerant load / peer-sync path (`lenientDynamicAddressFeedRef`,
#1960 no-brick); the runtime stays fail-closed for such names.
Regression coverage: `dynamic_address_no_profile_15685_test.go` and
`dynamic_address_named_book_16838_test.go` (including the cross-gate
pristine-book census).

**Warn pass must agree with strict on the valid address-reference forms
(#3958):** the non-fatal `ValidateConfig` warn pass
(`compiler_validate_warn.go`) emits a `policy … source/destination-address …
not in address-book` advisory for a policy address token it does not recognize.
It previously excluded only the bare `any` keyword and address-book entry names,
so it drew a FALSE warning for every OTHER valid reference form on a perfectly
good policy: a literal IPv4/IPv6 address or CIDR (`10.0.0.0/8`, `2001:db8::/32`),
the `any-ipv4` / `any-ipv6` wildcards, and a dynamic-address
FEED binding name (a direct #2049/#3294 reference). Spurious warnings on normal
commits train operators to ignore validation output (alarm fatigue), burying a
REAL undefined-reference warning. The strict commit gate
`validatePolicyMatchAddressesStrict` (#2008/#3294) already accepts exactly these
forms; the warn pass had drifted. The acceptance logic is now a single source of
truth — `policyMatchNamedAddressRefs` (address-book entries + feed bindings) and
`policyMatchAddressTokenRecognized` (the `any`/literal/named predicate) in
`compiler_validate_strict.go` — that BOTH the strict gate and the warn pass call,
so they cannot diverge again. The warn pass now warns only for a token that is
NONE of {a match-all keyword, literal CIDR/IP, feed binding, address-book
entry} — a genuinely undefined reference, which still warns (and is hard-rejected
by #2008 on the strict commit path). The address-set MEMBER validation keeps its
own address-book-only set: a feed binding nested in an address-set stays
deliberately NOT strict-accepted (#3294 anti-Option-C), so it is not added to the
member-check set.

**Policy match-all address keywords are reserved (#9523):** `any`,
`any-ipv4` and `any-ipv6` (and the internal short forms `any4` / `any6`) mean
"every address" in a policy `source-address` / `destination-address`. Junos
reserves them, so no address-book object can capture them. xpf resolved a policy
address token by NAME first, which is deliberate and stays in force for every
other token (an entry named `10.0.1.0/24` with another value is still resolved by
name). For these keywords it was a hijack: an address, address-set or
dynamic-address binding literally named `any` turned every `match ... any` in
every policy into a match on that object's prefixes, on all four config channels,
with no warning. `validateReservedAddressNamesStrict`
(`policy_address_keywords_9523.go`, run on the pristine books before the
zone-local fold) now rejects such an object at commit, naming it; the tolerant
load / peer-sync path keeps it with a warning (`lenientReservedAddressNames`,
#1960 no-brick). Every resolver asks `IsPolicyAddressWildcardKeyword` before any
name lookup: the snapshot builder (`classifyPolicyAddresses`), the
`match-policies` simulator (`resolveToken`), the junos-host kernel projection
(`junosHostResolveAddrSet`, #12242), and the CLI / gRPC detail renderers.
So on the tolerant path the keyword keeps matching every address, and every
surface shows what is enforced. `0.0.0.0/0` remains a legal object name.

**`any-ipv4` / `any-ipv6` stay keywords until the snapshot is built (#9574):**
`compilePolicy` used to rewrite `any-ipv4` / `any-ipv6` to `0.0.0.0/0` / `::/0`
while compiling the policy (#2008 H11), BEFORE any address-book resolution. So
the keyword had already become a CIDR string by the time it was classified, and
an address, address-set or zone-local object NAMED `0.0.0.0/0` (legal in Junos
and in xpf) captured every `any-ipv4` in every policy, with a clean strict
commit. #9523's keyword check could not reach it, because by then there was no
keyword left to test. The compiled config now keeps the keyword. Every resolver
classifies it as a keyword first, and only the userspace snapshot builder
(`classifyPolicyAddresses`)
writes the CIDR the dataplane parses, via `PolicyAddressKeywordLiteral`. The wire
is byte-identical to before for any config without such an object. The #2008 H11
reason for the rewrite (the dataplane must receive a parseable CIDR) still holds;
only its position moved. `PolicyAddressWildcardFamilies` is now the single source
for the keyword set and its families. Name-before-literal is unchanged: a literal
`0.0.0.0/0` typed in a policy still resolves to an object of that name. `show
security policies detail` renders `any-ipv4(global): 0.0.0.0/0`, and the REST and
gRPC inventories show the keyword the operator wrote instead of the CIDR.

**The short forms `any4` / `any6` commit, and every surface reads them as the
long forms (#12242):** `policyMatchAddressTokenRecognized` (the #2008 strict gate
and the #3958 warn pass) and the #3149 member gate ask
`IsPolicyAddressWildcardKeyword`, so `any4` / `any6` commit. A surface with a
private long-form keyword list then disagrees with the gate. The junos-host
kernel projection was one: a committed `any4` failed its literal parse, made the
term unrepresentable and withdrew the whole ingress-zone `xpf_hostinbound` DROP
program, correctly spelled denies included, behind only the #4168 advisory.
`junosHostResolveAddrSet` (token and address-value arms; keyword before any
name lookup), `junosHostAddrScoped` and the #4146 warning's
`junosHostPolicySourceScoped` now read the SSOT.

**Address value forms (#9524/#11508/#15673/#16563):** a Junos address takes exactly
one value form. `range-address <low> to <high>` expands natively at compile
time via `expandAddressRangeToCIDRCover` to the minimal CIDR cover of the
range (at most 62 IPv4 / 254 IPv6 prefixes for any range, so no host-count
cap applies; malformed/reversed/mixed-family ranges are recorded in
`Address.OversizedRange`, rejected at strict commit, unusable on tolerant
load), `wildcard-address <ip>/<wildcard-mask>` expands to the single
wildcard-derived CIDR under Junos polarity (#16544: mask bits set to 1 are
compared, 0 bits are ignored — `10.1.2.3/255.255.255.0` → `10.1.2.0/24`,
`.../255.255.255.255` → the host /32; non-contiguous masks, including the
Cisco-polarity spelling `.../0.0.0.255`, have no CIDR equivalent and stay
unimplemented), and `dns-name <fqdn> [ipv4-only|ipv6-only]` is modelled in
`Address.DNSName`/`DNSFamily` with the current resolution in
`Address.DNSAddresses`. #16601: compile performs NO network I/O — it
reads the daemon-owned answer cache. A cold-cache miss is fail-closed
empty but marked unresolved (`DNSUnresolved`, #17782), distinct from a
resolver failure (`DNSLookupFailed`, #16595) or a successful zero-address
answer. A transient lookup FAILURE (`SERVFAIL`/timeout) keeps the last good answer
(stale-while-error, `DNSLookupFailed`, #16595, retained in the cache) up to
`DNSMaxStaleAge` (1h, #19445), after which retained prefixes expire
fail-closed (`DNSAddresses = nil`, `DNSLookupFailed = true`); while stale
prefixes are retained, commit warnings (`ValidateConfig`) and
`AddressDisplayValue` (`[stale: lookup failed]`) surface the degraded state.
Production lookups query per address family via `net.Resolver.LookupIP`
(`"ip4"`/`"ip6"`, deduplicated by `(fqdn, network)` across sibling entries)
so a transient `SERVFAIL` on one family cannot be masked by `NODATA` or
success on the opposite family (#19445). An authoritative not-found
(NXDOMAIN / NODATA, surfaced as `*net.DNSError{IsNotFound: true}` with
`!IsTemporary && !IsTimeout`, or `*net.AddrError{"no suitable address found"}`
on single-family lookup, #19445) or a successful family-scoped answer with
only opposite-family addresses clears prior prefixes and clears
`DNSLookupFailed` (`HasSuccessfulEmptyDNS`, match-none fail-closed):
`junos-host` projection omits positive authoritative-empty terms while
preserving sibling static denies (#17721, #19445), lowers excluded
authoritative-empty `deny`/`reject` sides to `any` (`addr ∉ ∅`), and
neutralizes unavailable/stale-expired DNS sides on `deny`/`reject` to
fail-closed `DROP` (and skips excluded unavailable `permit`s, #19445).
Userspace transit policy lowering emits an empty match-none address-book row
instead of the whole-snapshot `__unsupported_address__` sentinel (#19252,
#19445; an excluded `deny`/`reject` side containing only successful-empty DNS
entries lowers to non-excluded `any` so it fails closed rather than falling
through, while an excluded `permit` stays match-none; mixed static +
unavailable-DNS sets apply `#17722` per-rule quarantine). NAT lowering treats
authoritative-empty DNS as non-poisoned match-none (keeping surviving static
siblings active) and emits a constrained match-none fallback on translate SNAT
rules with unavailable DNS so sibling SNAT rules stay reachable (#19445).
Separate warnings identify family-empty and authoritative not-found results
distinctly from resolver failure. This does not exempt successful-empty
answers from strict commit validation. Resolution
(`RefreshDNSAddressBooks`: bounded 8-worker pool, 10s aggregate deadline,
per-name 5s cap) runs outside `configstore` `s.mu` and `applySem` for commit,
commits warm the sampled candidate before strict promotion compile (a
DNS-bearing candidate edited during that lookup is rejected by generation
binding), peer-sync pre-resolves its text with the local node identity before
`SyncApply`, and rollback refreshes its frozen target before taking `applySem`.
The periodic tick resolves its clone outside the semaphore and applies it
without re-resolving.
`RefreshDNSAddressBooks` mutates its argument in place, so it must never be
given the published active config (#15933); refreshed answers publish as
a new store generation (#16606).
`resolveDNSBeforeApply` now resolves EVERY config into a private
`CloneForDNSRefresh` clone and returns it. The clone deep-copies the full
config graph, not just DNS answer state, so apply-time writes to non-DNS
policies, interfaces, NAT, IPsec, or maps cannot reach through to the
published generation (#17734). No arm writes through its argument,
whatever the caller's provenance (published active, frozen rollback
target, or owned); the #9811 debt retry resolves the same way.
`policymatch`'s query-snapshot cache keys on
`DNSAnswersDigest` (scoped identity + prefixes + DNSLookupFailed +
`DNSUnresolved`) in addition to the config pointer and feed digest, so even a
future in-place write cannot leave a stale `ContentRejected` verdict resident
on the same pointer.
These expansions live in `Address.ExpandedPrefixes` /
`DNSAddresses` and are returned by `Address.UsableValues()`, which every
resolver (policy, NAT, junos-host, userspace book table) now consumes so a
multi-prefix entry publishes all of its prefixes. Any other form keyword —
and any entry mixing a prefix with another form — is recorded in
`Address.UnimplementedForms` by `mergeAddressNode` in both parser shapes
(including sub-stanzas under a `description` node and leaf entries inside
unknown book stanzas, #15673); `validateAddressUnimplementedFormsStrict`
rejects such entries at commit whether or not they carry a prefix (the
pre-#15673 `a.Value == ""` sole-form bypass is removed), tolerant load /
peer-sync warns naming the form, and `UsableValue()`/`UsableValues()` return
empty so no resolver enforces a subset. Regression coverage:
`address_forms_15673_test.go`, `address_unimplemented_forms_9524_test.go`.
Show surfaces (#16552): `Address.RangeSpec`/`WildcardSpec` retain the
authored range/wildcard specification next to the expansion, and
`config.RenderAddressBook` / `AddressDisplayValue`
(`show_address_book_16552.go`) are the single renderer the local CLI,
gRPC ShowText and REST show-text all call — each entry prints its
authored form (`dns-name X [ipv4-only]`, `range-address A to B`,
`wildcard-address W`) plus the enforced `UsableValues()` set, an
explicit `unresolved — matches nothing` marker when that set is empty,
or `NOT ENFORCED: <taint>` for tainted entries.

**An address takes exactly one prefix; duplicates are explicit (#14967):**
a Junos address names a single prefix, so two distinct prefixes for one
name have no vendor precedence. Before #14967 the compiler folded every
definition into one `Address` with last-wins — repeated `address A`
stanzas, repeated bare children in one braced container, repeated
containers — and apply-groups precedence was only partially honoured
(#14424 covered single-group-vs-inline; two groups, two inline bare
children, and a trailing token on a dropped group definition still
resolved silently). The surviving prefix was whichever the fold order
kept, so a permit/deny covered a different network than written with no
diagnostic. `mergeAddressNode` now routes every prefix through
`setAddressPrefix14967`, which records each distinct prefix in
`Address.DuplicatePrefixes` (identical repeats — `load merge` re-stating
the same prefix, flat-set re-`set`, group/inline agreement — collapse;
disjoint prefix/description halves still union). The #14424 group merge
records group-vs-inline and group-vs-group conflicts (and trailing
tokens on a dropped definition) through an inert marker child consumed
at compile time. `validateAddressBookDuplicatePrefixStrict` rejects the
entry at commit on the pristine books before the zone-local fold, naming
the entry, book, and prefixes; tolerant load / peer-sync warns
(`lenientAddressBookDuplicatePrefix`) and `Address.UsableValue()` returns
`""` for duplicate- and trailing-token-tainted entries, so every
resolver (userspace `addressBookExpansionResolver` / `expandBookNameRecursive`,
the #3149 strict mirror `policyMatchAddressBookResolves`, `nameRepresentability`, the
junos-host projection, static-NAT) fails closed instead of enforcing a
chosen winner. The zone-local fold carries both taints into the
qualified global entry. `Value` stays available to show surfaces.
Regression coverage: `address_book_duplicate_prefix_14967_test.go`;
`TestDuplicateNameStillLastWins7524` updated (the pre-#14967 last-wins
control is superseded).

**Zone-local address books (#3061):** Junos supports both the global
`security address-book global { ... }` and a per-zone book attached inline
under `security zones security-zone <z> address-book { address ...;
address-set ...; }`. xpf parses the zone-local shape into
`ZoneConfig.AddressBook` (`compileZones`, same entry grammar as the global
book via the shared `parseAddressBookEntries`). Resolution order follows
Junos scoping: a policy's `match source-address` resolves against its
FROM-zone book first, `match destination-address` against its TO-zone book
first, then both fall back to the global book. `resolveZoneLocalAddressBooks`
(`compiler_security.go`, run from `compileExpanded` after the name gate below)
folds every zone-local entry into the global `SecurityConfig.AddressBook`
under a `/`-separated zone-qualified internal name (`zone-local/<zone>/<name>`)
and rewrites each policy match token that resolves zone-locally to that
qualified name. A token NOT defined in the policy's zone book is left unchanged
so it resolves against the global book. Strict validation reserves the
synthetic `zone-local/` prefix by rejecting operator entry names that begin
with it, and rejects `/` in security-zone names (#3061, relaxed in #4340 for
slashes elsewhere in entry names). A tolerant load may still encounter a
persisted pre-validator literal qualified key: the fold skips an already-
present global key of either kind, marks it in `CollidingNames`, and refuses
policy references rather than clobbering it (#12232). The naming violation
warns rather than rejects on tolerant loads (#1960). After this pass
the entire downstream path (wire snapshot, `nameToID`,
`classifyPolicyAddresses`, the strict/warn validators, the
`addressBookExpansionResolver` / `nameRepresentability` runtime resolvers) keeps
operating on a
single flat global book — no zone needs to be plumbed through resolution. A
name present only in zone A's book is therefore invisible to a policy in zone
B: if B's policy references it and the global book has no such entry,
`validatePolicyMatchAddressesStrict` (#2008) rejects it at commit, exactly as
Junos treats an undefined reference. NAT rule address-name references
(`source-address-name` etc.) remain global-only; zone-local resolution is
scoped to security-policy match addresses. Authored reference tokens may
not spell the synthetic key either (#16554): `validateReservedZoneLocalRefTokensStrict`
runs on the pristine books before the fold and rejects any policy,
global-policy, NAT, NAT64, static-NAT `prefix-name`, or address-set-member
token beginning with `zone-local/`; the tolerant path warns and poisons the
referencing policy/NAT rule (and quarantines the token in `CollidingNames`)
so a cross-zone spelling never enforces another zone's object. An own-zone
authored name (e.g. `web` in a trust policy) still commits and is rewritten
to the synthetic key by the fold.

**Global policies resolve globally (#16596, superseding #3287):** the
zone-local-first order above applies to ZONE-PAIR policies only. A global
policy's addresses must be defined in the global address book (Junos), even
when the policy carries a single-zone `match from-zone`/`to-zone` scope:
the scope narrows which flows the policy applies to, it does not rebind its
address names. `resolveZoneLocalAddressBooks` therefore never rewrites a
global policy's tokens (scoped, multi-zone, and unscoped globals all keep
the bare/global token, even when the scoped zone's book defines the same
name), and `validateScopedGlobalZoneLocalRefsStrict` — run after the
named-book fold and before the zone-local fold, `lenientScopedGlobalZoneLocal16596`
on tolerant paths — rejects a single-zone scoped-global token defined only
in that zone's attached/inline book (including a member reachable only
there through a global address-set) at strict commit; the tolerant path
warns and poisons the referencing policy (`LenientContentDropped`) so
neither object enforces.

Unknown direct entries in either address-book scope are now retained as
compiler metadata instead of disappearing. Strict compilation rejects them;
tolerant loads warn. An unknown zone-local entry makes the zone unbound and
qualifies any policy reference to its authored name into a colliding
zone-local token, so it cannot fall through to a same-named global entry
(#12622). Global unknown-entry names are likewise quarantined from resolution.
`address-book` apply-meta statements remain ignored as before.

**An interface belongs to exactly one security zone (#3072):**
`InterfaceZoneMap` and the userspace ingress/egress maps share the logical
interface-key expansion used by the strict validator. A config assigning one
logical key to multiple zones is hard-rejected at commit. Tolerant load/peer
sync still boots with a warning (`lenientZoneInterfaceMembership`), but
quarantines each contested key from the interface maps; the ambiguous interface
is unzoned and fails closed rather than inheriting whichever zone name sorts
first. Two DIFFERENT units of one physical interface in two zones
(`ge-0/0/0.0` in trust, `ge-0/0/0.1` in untrust — a valid VLAN split) remain
distinct and are not rejected; a bare physical interface and one of its units
across zones are (same logical interface).



**A security zone cannot span routing contexts for fabric ingress (#11061):**
fabric redirect stamps identify the adjudicated security zone, not its
routing-instance owner. `validateFabricZoneRoutingInstanceAmbiguityStrict`
rejects a zone whose configured member interfaces split between multiple RIs
or between an RI and the default MAIN table, naming the zone, member interfaces,
and competing routing contexts. Tolerant boot and
peer-sync keep legacy configs loadable but warn; the dataplane quarantines
ambiguous stamped ingress instead of resolving it through MAIN. Existing
domain-0 sessions in such a zone no longer match quarantined replies after an
upgrade, so those flows fail closed unless explicit PBR deliberately steers
them.

On routing-instance nodes, unstamped fabric ingress is rejected before
session/cache/policy lookup, except for a unique live established reverse-NAT
return. The explicit `security flow allow-unstamped-fabric-ingress` knob
restores legacy MAIN routing for absent stamps; it does not admit a complete
but invalid stamp. Single-table deployments keep the legacy absent-stamp path.

**A Linux device is claimed by exactly one routing instance (#11060):**
`RoutingInstanceMemberDeviceKeys` is the shared resolver for the strict
validator, tolerant sanitizer, daemon VRF binding/reassertion, and userspace
membership maps. Explicit `TunnelConfig.RoutingInstance` stanzas also claim
their tunnel's Linux device and conflict with a different RI list owner. The
identity check compares actual Linux netdevices, not authored spellings, so
slash/dash aliases and distinct unit refs that share an interface-level tunnel
device cannot evade the gate. Strict commits reject a device claimed by
multiple routing instances and name every competing member. Forwarding
instances participate because userspace consumes their memberships even though
they do not bind devices to Linux VRFs; separate VLAN units remain valid when
their Linux names differ.

On tolerant boot/peer-sync, every contested device is removed from all
conflicting RI memberships before either dataplane is built; unaffected
generated units from a bare member are retained as explicit refs, and an
uncontested primary key is retained as a typed base-only claim without keeping
the fanout-capable bare reference. Conflicting tunnel stanzas are cleared, so
the tunnel manager cannot re-enslave the quarantined device. Its snapshot row
uses the #9956 F-032 sentinel session domain instead of default domain 0.
Warnings and the apply-time ERROR log name the device and competing claims, and
`xpf_routing_instance_member_device_conflicts` remains alertable for the active
config (`> 0` means a tolerant-load quarantine is in effect).

**Management-class links remain in the management VRF (#11392):** strict
commit validation rejects routing-instance interface-list devices resolved by
`RoutingInstanceMemberDeviceKeysForInstance` whose Linux name matches
`IsManagementIfName` (`fxp*`, `fab*`, `em*`); tolerant load/peer-sync warns
and removes management-class references from the compiled tenant memberships
after tail validation. A bare reference that also fans out to ordinary
devices retains only those unaffected keys. The daemon's list binder and
`riMemberVRFReassertLoop` also skip this class, so tenant route/domain maps
cannot steal `fxp0` from `vrf-mgmt` or fight the fabric-overlay rebind for
`fab0`/`fab1`.

**Explicit tunnel routing-instance targets must name a VRF (#12520):** an
interface- or unit-level `tunnel routing-instance destination` must name a
defined, non-forwarding routing instance other than the reserved `mgmt`. For
any other target the kernel tunnel manager still derives `vrf-<target>` (for
`mgmt`, the management VRF) while userspace keeps the tunnel in the default
routing domain. Strict commit rejects the stanza after the established tunnel
tail gates (#9909, #5162, #10654, #4785), so their diagnostics keep the
first-error slot. Tolerant boot/peer-sync warns once per claim and clears the
target, so both planes run the tunnel in the default routing domain. Clearing
can move a GRE tunnel's #10654 decap identity onto one another tunnel already
owns there; that quarantined tunnel is then skipped (an interface-level tunnel
is removed, a unit-level one takes its unit with it), so the owner keeps the
identity in both planes. A device an earlier release already enslaved to
`vrf-mgmt` stays bound until it is recreated, because a restart adopts existing
devices as-is (`pkg/routing/README.md`).

**Configured host-inbound lifelines stay out of tenant routing instances
(#11364):** strict commit rejects a role-derived cluster control/fabric
lifeline listed as a tenant-VRF member. Tolerant load/peer-sync warns and
removes only those lifeline device keys; ordinary co-members remain assigned
to the operator VRF. Coarse host-inbound and fine `junos-host` DENY rules
identify each admitted member with the pair `iifname vrf-<name>` and
`meta sdifname <member>`, so a shared master can enforce per-zone member
ownership without granting one zone's services or source denies to its
co-members. Unowned and ambiguous members remain outside those exact scopes and
are handled by the existing fail-closed ingress guards.

**System backup-router is reconciled in the management table (#11449):**
`system backup-router <nh> [destination <prefix>]` is installed by
`pkg/daemon/mgmtvrf_static_routes.go` through netlink as `RTPROT_STATIC` in
kernel table 999. An empty destination defaults to `0.0.0.0/0` for IPv4 or
`::/0` for IPv6, with metric 250. It is no longer rendered as an unscoped
global FRR route, so it does not change the data table and continues to work
when FRR is stopped.

Since #15780 the destination is a LIST: `destination [ p1 p2 … ]` and
repeated `destination` leaves all compile into `System.BackupRouterDsts`
(`BackupRouterDst` retains the first prefix), the daemon installs one
table-999 route per destination, and `show system backup-router` lists
every prefix (its empty-destination default label follows the next-hop
family: `::/0` for IPv6).

`validateBackupRouterDst` (`compiler_system.go`) rejects malformed next-hops,
IPv4-mapped next-hops, malformed explicit destinations, and explicit
destination/next-hop family mismatches at strict commit — checking EVERY
destination in the list (#15780), not just the first. The tolerant
load/peer-sync path warns and retains bootability; the netlink reconciler
skips values that cannot safely become a table-999 route. Family comparison
uses the shared `FRRAddrFamily` predicate; mapped destinations classify as
IPv6, while mapped next-hops remain a product restriction.

**VRRP virtual-address must fall within a unit subnet (#3013):** a
`vrrp-group <id> virtual-address <vip>` is authored under a
`family inet|inet6 address <prefix>` on an interface unit. In Junos/vSRX a
VIP outside every on-link subnet of the unit is a commit-time configuration
error; xpf accepted it and at runtime installed the VIP as a route-less host
address — return traffic sourced from the VIP has no on-link subnet
association and silently blackholes. `validateVRRPVirtualAddressSubnet`
(`compiler_validate_strict.go`) asserts each VIP is contained in the prefix
of at least one address configured on the SAME unit for the MATCHING family.
The owner / priority-255 case (VIP equals an interface address) passes for
free (an address is contained in its own subnet); a cross-family VIP (e.g. a
v4 literal authored under a v6-only address) has no matching-family subnet
and is rejected. The strict commit/commit-check path hard-rejects naming the
interface, unit, group, VIP and family; the tolerant load/peer-sync path
downgrades to a warning (`lenientVRRPVirtualAddress`) so an already-persisted
or peer-synced config an older binary accepted still boots (#1960 no-brick).
This is config-only commit-time validation — it never touches the VRRP
runtime/state machine. Same fail-closed-on-load doctrine as #2911.

**VRRP virtual-address must not equal a unit address (#16764):** a VIP
equal to any address configured on the SAME unit is the RFC 5798 IP
address-owner shape (§1.6, priority 255 per §5.2.4). pkg/vrrp does not
implement owner addressing — its advert source is the lowest non-VIP
address and every VIP is removed on BACKUP, at run start and on shutdown
— so the owner advertised nothing while reporting MASTER (peers timed it
out and also claimed MASTER) and lost its own unit address at every start
and stop. `validateVRRPVIPOwnerStrict`
(`compiler_validate_strict_vrrp_vipowner.go`) hard-rejects the shape at
strict commit naming the interface, unit, group, VIP and matched unit
address, at any priority (the mechanism is priority-independent); the
tolerant load/peer-sync path downgrades to a warning
(`lenientVRRPVIPOwner`, #1960 no-brick). Explicit groups only: RETH-derived
instances carry unit addresses as VIPs by construction and are never
owners. Implementing RFC 5798 §6.4.1 owner semantics in pkg/vrrp would
supersede this gate.

**VRRP virtual-address prefix handling (#15050, narrowed by #16558):** at
runtime `pkg/vrrp` passes the compiled VIP string to `netlink.ParseAddr`,
which requires a prefix; a bare literal that reached it made every promotion
fail-closed (#5082) and revert to BACKUP. Junos accepts the bare spelling
(`virtual-address 192.168.1.15;`), so since #16558 every compile path
normalizes a bare VIP to its same-family enclosing unit prefix
(`normalizeBareVRRPVIPs` in `compiler_validate_strict_vrrp_vipprefix.go`,
run before the uniform gates and again in the tail gates), and the Juniper
example commits to the same `VRRPGroup` as the CIDR form. The schema leaf
accepts bare-or-CIDR on packed Keys (`ValidateIPv4CIDROrBare`/
`ValidateIPv6CIDROrBare`); hierarchical block-list children keep the
#1319 CIDR requirement via `blockChildValidator`
(`ValidateIPv4CIDR`/`ValidateIPv6CIDR`), so
`virtual-address { 10.0.1.1; }` rejects with the missing-/prefix-length
diagnostic while `virtual-address { 10.0.1.1/24; }` validates (#18049);
garbage and wrong-family literals still reject there. A bare VIP with NO
same-family enclosing prefix is strict-rejected by
`validateVRRPVIPPrefixStrict` (inventing a host prefix would install it
without a connected route, the #3013 blackhole); the tolerant path warns
and host-prefixes it (`/32`/`/128`, `lenientVRRPVIPPrefix`, #1960 no-brick)
so a persisted bare VIP still boots and actuates. Junos
`inet6-advertise-interval` (milliseconds, 100..40000) maps to
`VRRPGroup.Inet6AdvertiseIntervalMS` and on to the IPv6 instance's ms
cadence in `pkg/vrrp`; `virtual-link-local-address` is name-refused on the
strict path (warned tolerant) because xpf auto-derives the virtual-router
link-local (#5089) with no per-group override. Garbage literals that parse
as neither CIDR nor IP remain the #7577 empty gate's concern.

**VRRP virtual-address count must fit one unfragmented advertisement (#6779, #19453):**
RFC 5798 §5.2.4 makes an advertisement's "Count IPvX Addr" a single byte, so
one advert carries at most 255 wire addresses of a family — 254 configured VIPs
for IPv6, where §6.1 reserves slot 0 for the mandatory link-local address
`pkg/vrrp` `sendPacketIPv6` prepends. `pkg/vrrp` `Marshal` REFUSES an
out-of-range count rather than truncating it (#5090). On top of the wire-format
ceiling, #19453 enforces an **MTU-derived unfragmented packet ceiling**
(`DefaultVRRPEffectiveMTU = 1500`, `VRRPAdvertPacketLen`,
`MaxVRRPVirtualAddressesForMTU` in `compiler_validate_strict_vrrp_vipcount.go`):

- **IPv4:** `20 + 8 + 4*N <= MTU` -> `min(255, floor((MTU - 28) / 4))` (255 at
  1500 MTU; shrinks only on sub-1048 MTUs).
- **IPv6:** `40 + 8 + 16*(N+1) <= MTU` -> `min(254, floor((MTU - 48) / 16) - 1)`
  (**89** configured VIPs at default 1500 MTU; 90 yields 1504 bytes and is
  rejected, while higher interface MTUs permit more up to the 254 wire ceiling).

Effective MTU is derived from the interface's own `ifc.MTU` and `ifc.Units`
(`vrrpEffectiveParentMTU`, `vrrpEffectiveUnitMTU`, `vrrpEffectiveUntaggedRethMTU`):
`irb` SVIs use `unit.MTU` > `ifc.MTU` > 1500; non-`irb` parent MTU prefers the
first zone-referenced (else lowest-numbered) enabled untagged non-tunnel unit
MTU > 0 else `ifc.MTU`; tagged VLAN units (`unit.VlanID > 0`) clamp `unit.MTU`
to `effectiveParent`; untagged RETHs check `parentMTU` before unit MTU.

Even though `sendAdvert` now records per-family TX failure counters, status
errors, and rate-limited warnings (#20341), a MASTER that cannot emit valid
unfragmented adverts still holds VIPs while advertising nothing on the wire —
causing the peer to promote (dual-master) or stranding the VIPs with no
advertising owner. `validateVRRPVIPCountStrict`
(`compiler_validate_strict_vrrp_vipcount.go`) rejects over-capacity sets
against `MaxVRRPVirtualAddressesForMTU` at commit, covering BOTH VIP sources:
explicit `vrrp-group ... virtual-address`, and RETH-derived instances where a
redundancy-group interface's own unit addresses become the advertised set
(`CollectRethInstances`). It mirrors `CollectRethInstances`' early return, so
`no-reth-vrrp` / `private-rg-election` (no synthesized RETH VRRP instance) is
not rejected. The tolerant load/peer-sync path downgrades to a warning
(`lenientVRRPVIPCount`, #1960 no-brick); the `pkg/vrrp` runtime guards
independently refuse to build the instance (`UpdateInstances`), refuse to claim
MASTER (`becomeMaster`, with both a pre-`setState` check and a post-`setState`
TOCTOU re-check under `vipMu` before VIP addition), and demote + withdraw VIPs
fail-closed on live MTU drops (`updateInterfaceMTU` /
`demoteMasterForCapacityLocked`, #19453). The wire ceilings are spelled in both
packages (`MaxVRRPVirtualAddressesIPv4/IPv6` here, `MaxConfiguredVIPs` /
`MaxConfiguredVIPsForMTU` in `pkg/vrrp/packet.go`) because `pkg/vrrp` imports
`pkg/config` and not the reverse; they are bound by a behavioural agreement
test in `pkg/vrrp` that measures what the real `Marshal` accepts rather than
pinning either side to a literal. Same doctrine as #4826.

Canonical CIDR aliases within a desired set are treated as one VIP (#11482):
collection retains the first spelling, and strict capacity validation counts
distinct canonical identities rather than repeated entries. The RETH-derived
untagged set is canonicalized across its combined unit-address list. The
parse, identity, and dedupe are `ParseVRRPVIP` / `VRRPVIPIdentity` /
`DedupeVRRPVIPs` (`vrrp_vip_parse.go`, #17150) — the one implementation
repo-wide, consumed by `pkg/vrrp` — so every VIP helper gives one verdict
per string, including skipping a malformed `10.0.0.1/33` everywhere.
IPv4-mapped spellings are IPv4 everywhere: a mapped CIDR is unmapped
with the /96-offset bit translation (`::ffff:10.0.0.1/120` ==
`10.0.0.1/24`); a mapped prefix below /96 has no v4 prefix equivalent
and parses as the v4 host identity (`::ffff:10.0.0.1/95` ==
`10.0.0.1/32`) — every consumer (gates, `canonAddr`, netlink, GARP)
already treated its host as IPv4, and silently-skipping consumers
make rejection unsafe — see `vrrp_vip_parse.go`.

**Same VIP must not be claimed by two elections on one interface (#14407):**
each `vrrp-group` (and each RETH-derived instance, VRID `100+RG`) is an
independent election — the manager keys instances by (interface, VRID,
family), never by VIP, and each master independently installs its VIPs. Two
groups on one unit carrying the same VIP normally elect the same winner, but
per-group, per-node track state breaks that coupling: if node A's tracked
interface for group 1 is down while node B's for group 2 is down, group 1
elects B while group 2 elects A, and both nodes install and advertise the
same address (dual-master duplicate-IP). `validateVRRPVIPCrossGroupStrict`
(`compiler_validate_strict_vrrp_vipcrossgroup.go`) rejects that at commit,
naming the VIP and both groups, scoped to the resolved kernel interface +
family so the same VIP on different units/interfaces stays legal. It also
covers an explicit group whose VIP equals a RETH unit address when RETH VRRP
synthesis is active. The tolerant path downgrades to a warning
(`lenientVRRPVIPCrossGroup`, #1960 no-brick); `pkg/vrrp` `UpdateInstances`
refuses the second claimant, so a leniently-loaded duplicate seats only one
election.

**VRRP instance identities must be unique (#15688):** `CollectInstances`
keys each explicit group by its parent address, so the same VRID under two
addresses of one unit+family (or under units resolving to one kernel device)
emits two instances with one manager identity `(kernelIf, VRID, family)`;
an explicit group whose VRID equals a RETH-derived `100+RG` VRID on the same
kernel device overlaps the RETH empty-family election domain.
`validateVRRPInstanceIdentityStrict`
(`compiler_validate_strict_vrrp_identity.go`) walks the exact keys both
collectors produce (family from the group key's parent address, RETH via
`RethRGOwners`/`rethKernelIface`, synthesis-off modes skipped) and rejects
either collision at commit. Dual-stack (same VRID, distinct families) and
distinct kernel devices stay legal. The tolerant path downgrades to a warning
(`lenientVRRPInstanceIdentity`, #1960 no-brick); `UpdateInstances` skips only
the offending duplicate/overlap instead of aborting the whole node batch.

**No-match default-policy is fail-closed (#3065):** the sibling of #3043
for the implicit fallback. When a flow matches NO zone-pair, global, or
default policy, the verdict is `SecurityConfig.DefaultPolicy`. Because the
`PolicyAction` zero value is `PolicyPermit`, an unset
`security policies default-policy` stanza historically compiled to
permit-all — fail-OPEN, the opposite of the Junos SRX
`default-security-policy` (deny-all). `CompileConfig` now initializes
`SecurityConfig.DefaultPolicy = PolicyDeny` (`compiler.go`), so an absent
stanza denies unmatched traffic. An operator opts back into the legacy
permit-all explicitly with `set security policies default-policy
permit-all`; `deny-all` and `reject-all` are the other accepted values
(`compilePolicies`, `compiler_security.go` — `reject-all` previously fell
through the switch and was silently ignored). The value is plumbed to the
userspace dataplane via the `ConfigSnapshot.DefaultPolicy` string
(`policyActionString` → Rust `parse_action` → `PolicyState.default_action`,
the no-match verdict). The `default-policy` leaf is a typed `ValueEnumOf`
in `schema_security.go`, so a bogus value fails `commit check`. See
`docs/config-schema.md` "#3065".
**Ambiguous default-policy blocks are strict-rejected and tolerant-load safe (#11367):**
Junos's block spelling (`default-policy { deny-all; }`) remains supported when
it contains exactly one action value. A block with multiple children is rejected
at `commit check` and strict compilation. Tolerant `Load` and `SyncApply` warn
and keep the node bootable; the no-match default is forced to `deny-all`, never
selected by first-child order.

**Conflicting duplicate default-policy stanzas are strict-rejected and tolerant-load fail-closed (#11821):** repeated `default-policy` values must agree. Strict compilation rejects conflicting actions and names both values. Tolerant `Load` and `SyncApply` warn with the same names and force the no-match default to `deny-all` after all security roots compile, so author order cannot silently flip the device-wide action. Identical repeated actions remain accepted. See `docs/config-schema.md` "#11821".

**Contradictory action spellings within one default-policy stanza are rejected and tolerant-load fail-closed (#12821):** action tokens in trailing keys and nested children are all checked, so bracketed lists and mixed key/body forms cannot silently compile only the first value as permit-all. Strict compilation rejects differing supported actions; tolerant `Load` and `SyncApply` warn naming both and force the no-match default to deny-all. Identical repeated values remain accepted. See `docs/config-schema.md` "#12821".

**An invalid default-policy value beside a valid one is strict-rejected and tolerant-load fail-closed (#15998):** the conflict censuses count only `permit-all|deny-all|reject-all`, so a garbage second value (duplicate roots/group restatement) previously left an earlier `permit-all` standing. Strict rejects naming the invalid value; tolerant warns and forces deny-all. A single invalid value alone was already safe (deny init).

**Inline default-policy overrides of group choices remain valid (#12823):** an
inline block or flat value replaces the corresponding group `default-policy`,
including when group inheritance is nested; `apply-groups-except` presence
does not change this precedence. Conflicting group defaults without an inline
resolution, and same-tier ambiguities, remain strict-rejected and tolerant-load
fail-closed. An empty inline block suppresses the inherited choice without
providing a replacement. Separate top-level `security` stanzas compile as
separate roots and do not combine or resolve one another's default-policy
values. See `docs/config-schema.md` "#12823".

**Two apply-groups with different default-policy actions cannot resolve by order (#12923):** group-adopted `default-policy` stanzas — flat and block spellings — carry merge provenance, so a later group's stanza materializes beside an earlier group's stanza and the #11821/#11367/#12821 gates see the pair. Distinct actions are strict-rejected and tolerant-load fail-closed to `deny-all`; identical actions stay accepted; an authored inline stanza still overrides every group silently. See `docs/config-schema.md` "#12923".

**Implicit default-policy RT_FLOW logging (#3534):** `set security policies
default-policy-log session-init|session-close` emits RT_FLOW session logs for
the implicit default verdict, mirroring a named policy's `then log`. It is a
SIBLING container (not `default-policy then log`) because the `default-policy`
enum leaf cannot carry `then` children (schema.go typed-leaf invariant). The
flags compile to `SecurityConfig.DefaultPolicyLogSessionInit/Close` →
`ConfigSnapshot.DefaultLogSessionInit/Close` → the Rust default-verdict result;
a default-PERMIT session then emits RT_FLOW_SESSION_CREATE/CLOSE. They are inert
under default deny-all/reject-all (no session installed — already logged via the
policy-deny record), which commit flags WARN-only. See `docs/config-schema.md`
"#3534".
**Zone screen-profile reference is fail-closed (#3066):** a security zone's
`screen <name>` that references a screen-ids-option profile the config never
defines historically committed with a warning only. Since #7168 the dataplane
does NOT fail open for a missing profile: it substitutes
`ScreenProfile::conservative_default()` — the threshold-free malformed-packet
checks only, with NO flood, scan or session-limit thresholds synthesised — so
the zone keeps that floor but loses every configured threshold.
`validateScreenProfileReferencesStrict` (`compiler_validate_strict_screen.go`)
hard-rejects an undefined screen-profile reference at commit. On the tolerant
load/peer-sync path the gate only downgrades to a (threshold-loss-naming)
warning to preserve #1960 no-brick boot — the strict commit gate, which keeps
a bad reference from ever reaching the dataplane, is the real fix.

**Reserved zone names are rejected at definition (#3055):** a `security zones
security-zone <name>` whose name is a reserved sentinel — `junos-global`, `any`,
or `junos-host` — historically compiled cleanly. `junos-global` is the
device-wide global-policy sentinel: the userspace dataplane
(`userspace-dp/src/policy.rs`) string-matches a from-zone/to-zone literally
equal to `junos-global` and reclassifies the policy as a global fallback
(`JUNOS_GLOBAL_ZONE_ID = u16::MAX`) evaluated for EVERY flow, so an
operator-defined zone of that name silently turns its zone-scoped policies into
device-wide permits across unrelated zone pairs — a security-boundary escape.
(That match was on EITHER side until #9570; it now requires BOTH, and the
snapshot builder poisons a zone-pair rule that names the sentinel — see below.)
`any`/`junos-host` are reserved policy context tokens that must likewise never
be a real zone name. `validateReservedZoneNamesStrict`
(`compiler_validate_strict.go`) hard-rejects such a definition at commit. The
DEFINITION-reject set (`reservedZoneNames` = `{junos-global, any, junos-host}`)
is DELIBERATELY DISTINCT from the zone-REFERENCE exemption set
(`policyZoneSpecialTokens` = `{"", any, junos-host}`, unchanged from #2401): the
two gates are mutually reinforcing and must NOT be unified. `policyZoneSpecialTokens`
must keep OMITTING `junos-global` — a policy that *references* `from-zone
junos-global` / `to-zone junos-global` against no defined zone stays hard-rejected
(and warned) by the #2401 reference gate. Making it reference-exempt would let
the reference reach the dataplane, which (`policy.rs:1021`) then classifies it as
a device-wide global rule — re-opening the exact fail-open this gate closes.
Because the definition gate guarantees no zone named `junos-global` can exist, an
explicit `junos-global` reference is always the bug, never a legitimate
named-zone use. The tolerant load/peer-sync path warns, quarantines reserved
definitions, and unzones their interfaces. For a legacy definition named `any`,
the policy builder poisons zone-pair rules naming that token before they reach
the dataplane's wildcard indexes (#12249); `junos-host` host-context references
remain intact. This preserves the #1960 no-brick doctrine, as with #3066/#2401.

**A zone-pair stanza naming `junos-global` fails closed on the tolerant path
(#9570).** The #2401 reference gate rejects `from-zone junos-global` /
`to-zone junos-global` at commit with a dedicated error that names the reserved
global-policy context instead of telling the operator to define a zone #3055
forbids (`ZonePairGlobalSentinelSide` is the shared predicate). The tolerant
load / peer-sync / upgrade path only warns, and before #9570 the stanza then
reached the helper verbatim, where `from_zone == "junos-global" || to_zone ==
"junos-global"` enforced it as a device-wide GLOBAL rule for every zone pair.
`show security match-policies` meanwhile reported the half spellings refused and
returned the default verdict for the both-sided one. Two changes close it:

- the helper classifies a rule as global only when BOTH sides carry the
  sentinel, so a half-sentinel rule takes the zone-pair arm and is refused as an
  unresolvable zone (#3402);
- the both-sided spelling is wire-identical to a real `security policies global`
  rule, so the userspace snapshot builder, the only layer that knows which list
  a rule came from, poisons every zone-pair rule naming the sentinel with the
  #5575 `__unsupported__` application sentinel. The helper refuses the whole
  snapshot (previous-good retained, fresh-boot default-deny), and
  `PolicyContentRejectionReasons` reports one dedicated reason per rule, so the
  simulator agrees for all three spellings.

A real `security policies global` rule is never asked the question and is
unchanged. Coverage: `pkg/config/zone_pair_global_sentinel_9570_test.go`,
`pkg/dataplane/userspace/policies_reject_global_sentinel_9570_test.go`,
`pkg/policymatch/zone_pair_global_sentinel_9570_test.go`,
`userspace-dp/src/policy_junos_global_9570_tests.rs`.

**Wildcard from-zone/to-zone `any` is committed AND enforced (#3090):** an
ordinary zone-pair policy whose `from-zone` or `to-zone` is the literal Junos
wildcard `any` is a first-class enforced policy. The #2401 reference gate
exempts `any` (`policyZoneSpecialTokens`) so it is not mistaken for an
undefined-zone reference, and a `security zone` named `any` is still rejected by
`validateReservedZoneNamesStrict`. The userspace snapshot builder
(`pkg/dataplane/userspace/policies.go`) carries the literal `"any"` string
unchanged for an ordinary zone-pair policy (only `security policies global` maps
to the `junos-global` sentinel), and `PolicyState::from_snapshots`
(`userspace-dp/src/policy.rs`) routes a wildcard rule into one of three
dedicated index lists keyed for O(1) lookup:

- **from-any** — `from-zone any`, concrete `to-zone`: keyed by the concrete
  to-zone id; matches a flow into that to-zone regardless of ingress zone.
- **to-any** — concrete `from-zone`, `to-zone any`: keyed by the concrete
  from-zone id; matches a flow out of that from-zone regardless of egress zone.
- **both-any** — `from-zone any to-zone any`: matches every defined zone pair.

`evaluate_policy_result_with_icmp` consults these in Junos most-specific-first
precedence: exact `(from,to)` zone pair → single-wildcard tier (from-any /
to-any merged in config order) → both-any → `junos-global` → default policy.
There is **no N×N hot-path expansion** — the wildcard tiers are FxHashMap O(1)
probes (or a small Vec scan only when such rules exist), so a config with no
wildcard policy pays only two empty-slice probes per cold-path evaluation. A
`from-zone any to-zone junos-host` rule — and a GLOBAL `policy match to-zone
junos-host` (#3639 / #3611 Piece B) — are also enforced on the host
(LocalDelivery) path (`evaluate_junos_host_policy`, most-specific-first: exact →
from-any → global); `to-zone any` / `from-zone any to-zone any` transit
wildcards are intentionally NOT applied to host-bound traffic so a broad rule
cannot silently brick the management lifeline (only a global explicitly scoped
`to-zone junos-host` is consulted). Wildcard tiers live inside the
`from_id != 0 && to_id != 0` guard, so an unzoned flow still falls through to
the default action (#3110), exactly like a global policy. This lifts the #3018
interim commit reject (`validatePolicyWildcardZoneStrict` and its
`lenientPolicyWildcardZone` downgrade, both removed). The unrelated `any` tokens
elsewhere in a policy (`match source-address any` / `match application any`) are
unaffected.

A pre-#3055 persisted zone definition named `any` is a tolerant-load exception:
the zone is omitted and zone-pair policies naming `any` are poisoned before
publication (#12249), because the helper would otherwise index those rules as
wildcards. With no zone defined as `any`, the wildcard policies above remain
legal and unchanged. Other `any` tokens in policy matches (for example,
`match source-address any` / `match application any`) are unaffected.

**NAT rule-set zone references must be defined (#15001, #16008):** strict
commit rejects source-NAT `from`/`to` zones and destination-NAT `from` zones
without a matching `security zones security-zone` definition. The commit/apply
split that motivated those checks was fixed in #15001 (`306f84dc92`): before
then, `compileNAT` could abort apply on these unresolved zones even though
strict commit accepted them. The strict static-NAT `from`-zone check was added
later in #16008; an undefined static zone otherwise made the rule-set silently
never match. Define all referenced zones in committing configurations; test
fixtures exercising unrelated NAT behavior must define their zones too.
Tolerant loads retain the warning-and-skip behavior for legacy configs (#1960).

**NAT rule-set `from`/`to` `interface`/`routing-instance` scope is fully
enforced (#3096, lifts the #3079/#3095 interim reject):** Junos NAT rule-sets
scope matched traffic with a `from`/`to` clause taking one of `zone | interface
| routing-instance`. xpf originally extracted only the `zone` children, so an
`interface`- or `routing-instance`-scoped rule-set committed cleanly but had its
scope SILENTLY DISCARDED and applied GLOBALLY (translated sessions leaked across
the routing boundary — a security/isolation failure); #3095 made that an interim
commit reject (`validateNATRuleSetScopeAST`). #3096 implements the full path:

- **Capture.** `parseNATMatchScopes` / `collectNATScopes` (`compiler_nat_helpers.go`,
  generalizing the old `parseZoneList`) read `zone`, `interface`, AND
  `routing-instance` from both AST shapes (inline + child-leaf, bracket lists
  collapsed). The from/to scope lists Cartesian-expand into one
  `NATRuleSet` / `StaticNATRuleSet` per (from-scope, to-scope) pair, mirroring
  the existing from-zone × to-zone expansion.
- **Typed model.** `NATRuleSet` gains `FromInterface`/`ToInterface`/
  `FromRoutingInstance`/`ToRoutingInstance`; `StaticNATRuleSet` gains
  `FromInterface`/`FromRoutingInstance` (static NAT has only a `from` clause).
  Exactly one of zone/interface/routing-instance is non-empty per side for a
  scoped rule-set; all-empty = match-any (global), the unchanged legacy case.
- **Snapshot + dataplane match.** The scope plumbs through the userspace
  snapshot (`from_interface`/`to_interface`/`from_routing_instance`/
  `to_routing_instance`, additive #1961 wire fields) and is enforced per-flow in
  the Rust match path: `SourceNatRule::matches` AND-s the scope against the
  flow's ingress (`from_*`) / egress (`to_*`) interface config-name and routing
  instance; DNAT (`nat/destination.rs`) and static NAT (`nat/static_nat.rs`)
  gate on the ingress identity (and, for static NAT's reverse SNAT direction,
  the egress identity — symmetric with the #2871 egress-zone gate). The Rust
  forwarding layer resolves each ifindex to its config name and VRF via
  `ifindex_to_config_name` / `ifindex_to_routing_instance`.

The `from`/`to` `zone` scope and the legitimate global (no-from/to) case are
unchanged. Cross-rule-set context-specificity ordering (Junos evaluates
interface- before zone- before routing-instance-scoped rule-sets) is NOT
implemented — xpf keeps first-match-in-list across the flat rule list, identical
to the pre-#3096 zone behavior. NPTv6 rule-sets under `security nat static`
ignore the `from` scope entirely (zone, interface, AND routing-instance) — a
pre-existing limitation of the stateless prefix-indexed NPTv6 translator, not a
regression introduced by lifting the reject. The `validateNATRuleSetScopeAST`
gate and its `lenientNATRuleSetScope` opt are removed; `interface`/
`routing-instance` are now declared under the NAT rule-set `from`/`to` in
`schema_security.go` for commit-time validation and CLI completion.

**Unit-less NAT interface scopes fold to unit 0 (#16827):** the #15278
undefined-scope gate admitted `from/to interface ge-0/0/1` verbatim, but
the dataplane compares the scope against the logical-unit config name
(`ge-0/0/1.0`), so the rule-set could never match. `Config.
CanonicalNATInterfaceScopeRef` now resolves a unit-less ref on a plain
physical interface (no configured non-zero unit) — and `lo0` — to
`<ifd>.0` at compile (before the #15278 gate judges it) and again at
the userspace snapshot builders for hand-built configs. A bare ref
naming no unit traffic reaches it on (undeclared interface, no unit,
only non-zero units, or several units) stays bare: strict commit
rejects it; tolerant load warns but preserves the unresolved scope in
the NAT snapshots. #17247 unifies the diagnostics without adding a
skip path, so the prior never-match dataplane disposition remains.
`snapshotInterfaceNameMatches` (`pkg/dataplane/userspace`) is
deliberately unchanged: it is only the over-approximating #7717
detection matcher, and the snapshots it reads now carry the canonical
unit name.

**Binding-derived siblings veto the bare fold (#18030/#18031):** a
secure-tunnel base carries units even with NO `interfaces` stanza — every
VPN `bind-interface` string IS a unit declaration to the xfrmi reconciler.
`secureTunnelBindingSiblingUnit` (`pkg/config/xfrmi.go`) counts those
binding-derived units by XFRM if_id family, and both
`CanonicalNATInterfaceScopeRef` (no fold to `.0` — previously the fold ran
before the gate could judge, silently selecting unit 0) and the #15278 gate
(strict reject / lenient warn) consult it: a bare `st0` scope with
bindings for `st0.0` AND `st0.1` — stanza-less, authored-unit-0-only,
unitless-tunnel-stanza, or bare-`bind-interface st0` spelling — identifies
no single logical unit. A stanza carrying no unit of its own plus a single
bound unit 0 still folds to `.0` (#18024 doctrine). Two VPNs on the same
unit do not add sibling units to this folding decision, but strict capture
admission rejects that shared if_id (#17779); tolerant load keeps the common
fold and warns.

**Unsupported security-policy `match` leaves are rejected at commit (#3113,
updated #19583):** Junos SRX security policies match traffic with a rich `match`
criteria set. Beyond the leaves xpf enforces (`supportedPolicyMatchLeaves` in
`compiler_policy_match.go`: `source-address`, `destination-address`,
`source-address-excluded`, `destination-address-excluded`, `application`,
GeoIP/ASN country and ASN leaves, and — since `#19583` — L7 DPI
`dynamic-application` and `application-category`, validated by
`validatePolicyAppIDRefs` and requiring `services application-identification`),
vSRX accepts still-unimplemented unified-policy / identity leaves such as
`url-category`, `source-identity`, and `dynamic-application-group`. Any
unsupported `match` child fell out of `compilePolicy`'s switch with NO error
and was SILENTLY DROPPED (the set-schema does not list the leaves and
`schema_walk.go` returns nil for unknown keywords by design). Dropping a match
criterion WIDENS the policy: a rule the operator wrote to match only one
`url-category` or `source-identity` compiled as if that constraint were
absent — a broad L3/L4 permit/deny over every flow, permitting/denying traffic
the operator never intended (a security fail-OPEN, not a cosmetic gap).
`validatePolicyMatchLeavesStrict` (`compiler_policy_match.go`) hard-rejects a
policy carrying an unsupported `match` leaf at commit, naming the policy scope
(zone-pair or global), the policy, and the offending leaf, and directing the
operator to remove it. It is an AST pre-walk in `compileExpanded` (not a typed
validator) because the unsupported leaf is exactly what the compiler drops — by
the time the typed `*Config` exists the leaf is gone from `PolicyMatch` — and
because `SchemaValidate` returns nil for unknown keywords by design and cannot
REJECT `match url-category ...`. The allowlist is the EXACT set `compilePolicy`
enforces (`supportedPolicyMatchLeaves`); keep the two in lockstep. Both
zone-pair (`from-zone`/`to-zone`) and `global` policies are covered. The
tolerant load/peer-sync path downgrades to a warning
(`lenientPolicyMatchLeaves`) so an already-persisted or peer-synced config an
older binary silently accepted still boots — the leaf stays dropped (the
pre-existing behaviour), now flagged (#1960 no-brick doctrine, same as
#3018/#3055/#3060).

The #3113 gate originally inspected only the DIRECT children of `match`, which
left a multi-value-leaf ESCAPE (#3142, codex-review-067 finding 067-01). `match
application` is a `multi:true` leaf (`schema_security.go`), so the flat-set
absorber collapses every trailing non-sibling token onto the application leaf's
OWN node (`Keys[1:]` plus child sub-nodes — the #2419 collapse), not as a
sibling of `match`. So a collapsed tail carrying a known unsupported match
dimension (`url-category`, `source-identity`, `dynamic-application-group`,
etc.) escaped the direct-child scan and silently armed as a broad application
match (`capabilities.go` short-circuits on the first `any`) — the same fail-open
#3113 closes, reached via the multi-value path. `validatePolicyMatchLeavesStrict`
now also scans the collapsed tail of a supported match leaf
(`firewallMatchValues`) and rejects any token in `unsupportedPolicyMatchLeaves`
(the KNOWN unsupported match dimensions). A legitimate application VALUE is
never one of those keywords, so a real bracketed list like `match application
[ junos-http junos-https ]` is NOT over-rejected — only a known unsupported
match-leaf keyword masquerading as an application value is. Same strict-reject
/ lenient-warn split as #3113.
An operand under `*-address-excluded` is likewise dropped content (#15200):
`source-address-excluded` / `destination-address-excluded` are boolean
modifiers (the exclusion set is the sibling address leaf), so
`match source-address-excluded <x>` carried `<x>` on `Keys[1:]` or as a child
that `compilePolicy` ignored while setting the flag. The same
`policyUnsupportedMatchLeafFindings` walk now flags every such operand
(hierarchical, flat-set, and block spellings, zone-pair and global): strict
rejects naming the leaf and operand, tolerant warns and poisons via
`LenientContentDropped`. A bare modifier with no operand stays valid.

`match application-excluded` is likewise an unsupported negation flag
(#15662): it is registered in the policy `match` schemas (so flat-set
`SetPath` stops `application`'s `multi: true` consumption at it and
`SchemaValidate` recognizes it) and in `unsupportedPolicyMatchLeaves`, so
both the standalone leaf and a token collapsed onto `application`'s tail
are rejected under `#3113` naming `application-excluded` on strict commit
(not misdiagnosed as an undefined application under #3144) and warned plus
poisoned via `LenientContentDropped` on tolerant load.



**Unsupported security-policy `then permit` children are rejected at commit
(#3114, interim):** Junos SRX `then permit` accepts action modifiers that turn a
bare permit into a permit-with-inspection or a permit-into-tunnel —
`application-services { utm-policy X; idp; }` (UTM/IDP/AppFW/SSL-proxy/SecIntel
attachment), `firewall-authentication`, `tunnel ipsec-vpn`, etc. xpf's policy
compiler (`compilePolicy`, `compiler_security.go`) handles the `then` arm by
switching only on the tokens it implements (`permit`, `deny`, `reject`, `log`,
`count`); the `permit` arm sets `pol.Action = PolicyPermit` and NEVER inspects the
permit node's children/tail, so any modifier under `then permit` fell out with NO
error and was SILENTLY DROPPED (the set-schema does not list them and
`schema_walk.go` returns nil for unknown keywords by design). Dropping a permit
service chain turns a permit-only-with-inspection rule into an UNCONDITIONAL
permit — an operator who writes `then permit application-services utm-policy
strict-web` believes traffic is inspected while xpf forwards it without the chain
(a security fail-OPEN). `validatePolicyThenPermitStrict` (`compiler_policy_then.go`)
hard-rejects a policy whose `then permit` carries an unsupported child at commit,
naming the policy scope (zone-pair or global), the policy, and the offending
modifier, and directing the operator to remove it. It is an AST pre-walk in
`compileExpanded` (not a typed validator) for the same reasons as #3113 — the
dropped modifier is gone from the typed `*Config`, and `SchemaValidate` cannot
REJECT an unknown keyword. The modifier appears either collapsed onto the permit
node's `Keys[1]` (flat set) or as a child node (hierarchical block); both shapes
are checked. The allowlist (`supportedPolicyThenPermitChildren`) is EMPTY today
because the compiler enforces no `then permit` child — keep it in lockstep with
`compilePolicy` so a future typed service chain is no longer rejected. Both
zone-pair and `global` policies are covered. This is the INTERIM contract: a typed
service-chain model + userspace capability gate + Rust enforcement is a deferred
follow-up. The tolerant load/peer-sync path downgrades to a warning
(`lenientPolicyThenPermit`) so an already-persisted or peer-synced config an older
binary silently accepted still boots — the modifier stays dropped (the
pre-existing behaviour), now flagged (#1960 no-brick doctrine, same as #3113).
Scope note: #3114 rejects unsupported children of the `then permit` policy
action; it does not claim that an IPsec VPN object is itself unsupported or
rejected. VPN-object validation, such as the separate missing-bind-interface
gate (#10638), is independent.


**Tolerant policy enforcement poison (#5575, #11013, #11014, #11023, #12234, #12244):** the #1960
lenient downgrade keeps the daemon booting, but the compiler may silently drop
authored enforcement or audit content. Missing required match dimensions
(#3044) and unsupported `match` leaves / `then permit` modifiers (#3113/#3114)
can widen a rule; an unsupported `then` sibling such as `next term` (#11013)
can leave an earlier direct permit active; an unknown `then log` mode (#11023)
silently drops configured session logging; and an unknown policy-level `term`
or `session-options` subtree can carry enforcement constraints discarded by the
compiler (#11014). Every unknown direct policy child also poisons the tolerant
policy snapshot (#12234), except scalar one-edit typos of `description` with
no children and at most one value token, and Junos apply statements: group
expansion honors `apply-groups-except`, while `apply-macro` is not compiled.
Known scalar `description` and `scheduler-name` leaves with unresolved trailing
tokens or children also poison the snapshot (#12634), because the packed-run
expander leaves those tails uncompiled and can silently discard the scheduler
binding. A container child (`match`/`then`) nested under either scalar leaf is
likewise unresolved (#14681): the nested-run guard refuses to hoist a declared
container/wildcard descendant, so the tail stays on the scalar leaf for the
#12634 poison instead of being lifted into the expanded leaves and compiled
by nobody. `compilePolicy` sets `Policy.LenientContentDropped` for these cases:
shared AST predicates cover the existing match/permit gates,
`policyUnsupportedThenSiblings` checks child and compact `then` tails,
`policyUnsupportedThenLogTokens` checks log-leaf values and compact `then`
tails; `policyUnknownEnforcementChildren` quarantines unknown children, and
`policyUnresolvedScalarLeafTails` handles unresolved content on known scalar
`runEarlyStrictAndFolds` also sets the flag for undefined-scheduler DENY/REJECT
policies (#12244), which would otherwise load inactive.
The userspace snapshot builder (`buildOneRuleSnapshot`) poisons such a rule with
the `__unsupported__` application sentinel, so the Rust integrity preflight
rejects the WHOLE snapshot (previous-good retained; fresh-boot default-deny) —
an action-agnostic fail-CLOSED. The unsupported `then` sibling / log mode is
named in a strict commit-time rejection or tolerant warning; firewall-filter
`next term` remains supported. The exempt description typos and Junos
apply statements remain advisory-only (#4232); other unknown direct children
and every unknown nested child are quarantined. The flag is derived at compile
time (never serialized), so it is recomputed identically on both HA peers. An
explicit wildcard (`match application any`) remains distinct from a missing or
dropped constraint and is not poisoned.

**Unsupported security-policy `then reject` children are rejected at commit
(#3115, interim — codex-review-066 finding 066-03):** the sibling of #3114 for the
`reject` arm. Junos SRX `then reject` accepts a custom reject-response `profile
<name>` and a per-packet-type reject (e.g. `tcp-reset`). `compilePolicy`'s `then`
switch `reject` arm sets `pol.Action = PolicyReject` and NEVER inspects
`t.Children`, so any modifier under `then reject` fell out with NO error and was
SILENTLY DROPPED (set-schema does not list reject children and `schema_walk.go`
returns nil for unknown keywords). Unlike #3114 this is not a fail-OPEN (reject
still rejects), but the configured custom reject response is inert — a wire-contract
/ operator-observability divergence the operator cannot detect at commit.
`validatePolicyThenRejectStrict` (`compiler_policy_then.go`) hard-rejects a policy
whose `then reject` carries an unsupported child at commit, naming the policy scope
(zone-pair or global), the policy, and the offending modifier; a bare `then reject`
(no child) still commits. It is an AST pre-walk in `compileExpanded` for the same
reasons as #3114, checks both AST shapes (`Keys[1]` flat-set / child node
hierarchical), and covers zone-pair and `global` policies. The allowlist
(`supportedPolicyThenRejectChildren`) is EMPTY today because the compiler enforces
no `then reject` child — keep it in lockstep with `compilePolicy` so a future
synthesized reject response / packet-type reset is no longer rejected. Reject-profile
support (a typed reject-response model + dataplane synthesis) is a deferred
follow-up. The tolerant load/peer-sync path downgrades to a warning
(`lenientPolicyThenReject`) so an already-persisted or peer-synced config an older
binary silently accepted still boots — the modifier stays dropped (the pre-existing
behaviour), now flagged (#1960 no-brick doctrine, same as #3114).

**`then deny` log/count modifier wired; other collapsed deny modifiers
rejected (#3141 — codex-review-068 finding 068-01):** the deny sibling of
#3114/#3115, but NOT a pure reject. `then deny` legitimately combines with the
observability modifiers `log` (with `session-init`/`session-close`) and `count`,
which the standalone `then log`/`then count` arms already implement. A flat-set
`then deny log session-init` collapses the modifier onto the deny node
(`Keys=["deny","log","session-init"]`, no children) instead of nesting a sibling
`then log` node; `compilePolicy`'s `then` switch `deny` arm read only `t.Name()`
and silently dropped the collapsed tail, so deny-with-logging committed but
`pol.Log` was never set — the configured audit logging was inert (a deny-rule
observability / compliance failure, not a packet fail-OPEN). The fix WIRES the
collapsed `log`/`count` modifiers in `applyCollapsedDenyModifiers`
(`compiler_security.go`), so deny+log works in BOTH the flat-collapsed form and
the separate-node `then { deny; log session-init; }` form (the latter already
handled by the `log` arm); `pol.Log` flows into the policy snapshot
(`PolicyRuleSnapshot.LogSessionInit/Close`, #2508) independent of `Action`, so a
deny rule emits the configured session log. The safety net for any REMAINING
collapsed deny modifier the compiler cannot enforce is
`validatePolicyThenDenyStrict` (`compiler_policy_then.go`): it hard-rejects a
`then deny <unsupported>` modifier at commit, naming the policy scope (zone-pair
or global), the policy, and the offending modifier; a bare `then deny`,
`then deny log`, and `then deny count` still commit. AST pre-walk in
`compileExpanded`, both AST shapes, zone-pair and `global` coverage. The gate
is **parse-shape-agnostic** (#3377): `collapsedThenActionTokens`
(`compiler_policy_then.go`, shared by the permit/reject/deny gates) flattens an
action node's modifier tokens — `deny.Keys[1:]` plus the keys of every
descendant node — into the SAME token sequence the compiler's
`applyCollapsedDenyModifiers` (`compiler_security.go`) acts on, and the gate
checks EVERY token in that sequence against
`recognizedCollapsedDenyToken` (the exact `{log, session-init, session-close,
count}` set `applyCollapsedDenyModifiers` consumes). Flattening is what makes
the gate independent of how the flat-set parser grouped the modifiers: once
`deny` (and its `log`/`count` modifiers) became declared schema leaves (#3377),
the trailing tokens of a `then deny log session-init count` no longer always
collapse onto deny's own `Keys` — depending on which tokens are known leaves
they may land on deny's `Keys` (`["deny","log","session-init","count"]`), on a
single collapsed child node (`deny → child Keys=["count","session-init"]`), or
fully nested (`deny → log → session-init → count`). Reading only the first key
of a child (the pre-#3377 per-child `supportedPolicyThenDenyChildren` allowlist,
now removed) let a supported-leads / unsupported-trails sequence like
`then deny count session-init` or `then deny count evilmod` slip through
silently — exactly the fail-through the gate exists to prevent. Keep
`recognizedCollapsedDenyToken` in lockstep with `applyCollapsedDenyModifiers`.
**#3374:** `session-init`/`session-close` are LOG sub-options, valid ONLY when
a `log` token accompanies them in the same collapsed action. Because
`recognizedCollapsedDenyToken` cannot tell a sub-token from a top-level modifier
positionally, a `then deny session-init` (no `log`) used to pass the gate and
`applyCollapsedDenyModifiers` silently wired session-init logging — syntax Junos
rejects. The gate now scans the flattened token sequence for a `log` token and
rejects a `session-init`/`session-close` that has no `log` parent
(`emitOrphanLogSub`) regardless of how the parser grouped it;
`then deny log session-init` (and the
standalone `then log session-init`) still commit. The tolerant load/peer-sync
path downgrades both the unsupported-modifier and the orphan-sub-token reject
to a warning (`lenientPolicyThenDeny`) so an already-persisted or peer-synced
config an older binary silently accepted still boots (#1960 no-brick doctrine,
same as #3114/#3115).

**Inert `then count` alarm thresholds are rejected on commit and warned on
tolerant load (#11342):** `compilePolicy` enables policy counting but does not
implement the nested `alarm` thresholds, so `then count { alarm {
per-minute-threshold N; } }` used to retain counting while silently dropping
the configured alarm. `validatePolicyThenCountAlarmStrict` rejects that subtree
on strict commit/commit-check; tolerant load and peer-sync continue to boot and
include an explicit `#11342` diagnostic in `cfg.Warnings`. Flat-set and
hierarchical forms are both inspected, and a bare `then count` remains
supported.

**All-nodes walk (#3377 review fold):** the permit/reject/deny gates and the
#11342 count-alarm gate inspect EVERY same-named action node under `then`
(`FindChildren`, not `FindChild`). A
flat-set `set ... then permit` followed by `set ... then permit
application-services X` produces TWO separate `then permit` nodes (a bare leaf
plus an extended one — the split predates #3377 and is independent of the schema
change); a FindChild-first gate inspected only the bare first node and missed
the unsupported modifier on the second. The strict commit path still rejected
such a config via the #3043 conflicting-terminal-action gate, but with a generic
message — only the all-nodes walk surfaces the specific #3114/#3115/#3141
diagnostic (and the matching lenient-path warning, where #3043 is only a
warning). The deny gate additionally unions `hasLog` across all deny nodes to
match the compiler's per-node `applyCollapsedDenyModifiers` accumulation onto
`pol.Log`.

**Path-scoped `show configuration <path>` returns ALL siblings sharing the
terminal keyword (#3980 — the display-side sibling of the #3377 all-nodes
walk):** `navigatePath` (`ast.go`, the node selector behind every
`FormatPath*` renderer — hierarchical text, `display set`, JSON, XML,
inheritance) resolves a path that ends on a bare keyword. A hierarchy level
may hold multiple DISTINCT statements with the same leading keyword — several
`system ntp server <addr>`, repeated `system archival configuration
archive-sites <url>`, many `routing-options static route <dest>`. The
terminal single-key match previously returned `[]*Node{n}` (the FIRST
sibling only), so `show configuration system ntp server` — and, worse, its
`| display set` — showed only `server 1.1.1.1`, hiding the rest; a scoped
`display set` backup taken that way silently dropped the hidden statements on
restore. The fix gathers EVERY sibling whose first key equals the keyword
(FindChildren-not-FindChild) at the terminal element. The FULL-tree
serializers (`Format` / `FormatSet`, no path) already walked each sibling
slice element and were never affected; naming a specific keyed value
(`... server 2.2.2.2`) still resolves via the keyword+value multi-key branch
to that one entry. Regression coverage:
`pkg/config/show_config_repeated_keyword_3980_test.go` (path-scoped ntp +
static-route render, static-route `display set` round-trip, full-tree
control, single-statement no-regression). NOTE: a separate, orthogonal
construction defect still collapses the *keyed-list leaves* `system ntp
server` / `system archival configuration archive-sites` on flat-set replay —
their `setSchema` entries are `args:1, children:nil` non-`multi`, so
`SetPath`'s single-value-replace branch (`ast_edit.go`) keeps only the LAST
on `set ...`/`load set`, even though the compiler reads all of them via
`FindChildren` (`compiler_system.go`). That is a schema/SetPath fix (mark
them keyed-list + read via `firewallMatchValues`), not a renderer change, and
is tracked separately.

**Path-scoped `show`/`display set` sees all same-prefix siblings (#3980,
#4562):** the terminal bare-keyword case gathers every sibling sharing that
keyword rather than returning only the first. The intermediate-descent fix
also ensures a selector that continues past a matched level sees the UNION of
all matching siblings' children. `navigateWalk` is the shared implementation
behind the display-width wrapper `navigatePathWidth` and the authz pricing
wrapper `navigateRenderedMatches`; `AnnotatePath` also resolves its target
through the same display selection. Its intermediate branches handle multi-key
pairs and single-key keywords. Display mode uses `unionChildren`, while authz
mode carries the rendered path trails through the same union.

The #4562 failure required a hand-authored HIERARCHICAL duplicate context —
two identical 4-key `from-zone untrust to-zone trust { ... }` policy contexts,
or two identical single-key `interfaces { ... }` blocks — and a path selector
that continued deeper (`... from-zone untrust to-zone trust policy B`). The
former first-match descent dropped statements from the second block in scoped
`show` / `| display set` output, so a scoped display-set backup silently lost
them on restore. Single-match behavior is unchanged: the lone node's children
are used directly, so normal paths render byte-identically.

The compiler still reads the full AST directly. The original #4562 symptom was
a path-scoped display / scoped-backup gap, not a forwarding bypass; shared
matcher logic additionally makes the authz rendered-descendant price follow
the same selection. Flat-set `SetPath` merges same-key containers, so the
display symptom requires the duplicate hierarchical shape plus a path-scoped
command (unscoped `show configuration` renders the whole tree). Regression
coverage: `pkg/config/show_config_dup_context_4562_test.go` (multi-key and
single-key descent, plus a single-context control) and
`pkg/config/rendered_paths_15995_test.go` (branch parity and authz union guard).

**Empty security IDENTITIES are rejected at commit (#7525):** a zone name, a
zone-pair's `from-zone`/`to-zone`, and a policy name are all NAMES, and an empty
one is not a name. Four spellings committed cleanly and then diverged from what
the operator wrote — `security-zone ""`, `from-zone ""`, `to-zone ""`, and
`policy ""` (measured at master, with the fixture built up past the #3044 and
zone-reference gates that fire first and otherwise mask the question).

The consequence is a **widening, not an error**. `sortDedupZones`
(`types_security.go`) STRIPS the empty string from a zone set, and
`ZoneScopeSetLabel` renders an empty set as the idiomatic Junos `any` — so the
identity silently applies to every zone, which for a `then permit` is a
fail-open. The userspace preflight, meanwhile, rejects the same concrete empty
reference outright. The two halves therefore disagree about the same config,
and the operator learns about it at runtime rather than at the commit where
they can act.

`validateNonEmptySecurityIdentities` runs in the prewalk, on the
group-expanded, inactive-pruned AST, **ahead of normalization** — because
normalization is exactly the step that makes the mistake unobservable. Once
`sortDedupZones` has run there is no empty string left to complain about, only
a wildcard indistinguishable from an intended one. Strict on commit /
commit-check; lenient (warn) under `lenientEmptySecurityIdentity` on the load
and peer-sync ingress so an already-persisted config still boots (#1960).

Two shape notes, both learned by the tests rather than by inspection. The
zone-pair AST has **two** forms — a single node with a four-element key
(`["from-zone","trust","to-zone","untrust"]`) and a nested
`from-zone -> name -> to-zone -> name` chain — and `compileSecurityPolicies`
reads both, so a gate reading one covers only the spelling its author tested
(the #2419 class); the first version of this validator missed every empty
`to-zone` and every empty policy name. And the walk uses `forEachChild` at each
level rather than first-match, for the #3562 duplicate-block reason: a benign
first `security {}` followed by a second carrying the empty identity would
otherwise slip past.

The scoped-global case (`security policies global policy p match from-zone ""`)
is **not** handled here — #6526 already rejects it, with a message that names
this exact widening. Duplicating it would give one config two errors for one
mistake.

**Security policies missing a required `match` criterion are rejected at commit
(#3044 — codex-review-061 finding 061-03):** Junos/vSRX requires every security
policy `match` clause to specify all three core dimensions — `source-address`,
`destination-address`, AND `application`; a policy missing any of them (or omitting
the `match` block entirely) cannot commit. xpf's policy compiler (`compilePolicy`,
`compiler_security.go`) instead treated the whole `match` block — and every leaf
within it — as OPTIONAL: each field is filled only when the leaf is present, and an
absent dimension simply left the corresponding slice empty. The userspace dataplane
then interprets an empty slice as match-ANY (`capabilities.go` returns a nil app-term
list for "no apps"; `userspace-dp/src/policy.rs` compiles an empty app list as
`match_any:true` and defaults `source/destination_*_match_any` to true when the
literal+book sets are empty). A partial policy is therefore SILENTLY broader than
typed: `match source-address corp; then permit` permits `corp -> any:any`, and a
match-less policy becomes a zone-pair-wide permit/deny. A single dropped line in an
automation template widens a narrow rule to all traffic — a fail-OPEN for a permit
policy, an over-broad block for a deny. `validatePolicyRequiredMatchStrict`
(`compiler_policy_missing_match.go`) hard-rejects a policy whose `match` omits a
required dimension at commit, naming the policy scope (zone-pair or global), the
policy, and EVERY missing dimension, and directing the operator to add it. A missing
dimension is treated DIFFERENTLY from an explicit wildcard: the operator must write
`any` (or `any-ipv4`/`any-ipv6`, an address-book name, a CIDR, a named
application/application-set) — exactly as Junos demands. `source-address-excluded` /
`destination-address-excluded` are MODIFIERS of the base address leaf, not
substitutes, so they do not by themselves satisfy the source/destination-address
requirement. It is an AST pre-walk in `compileExpanded` (not a typed validator) for
the same reasons as #3113 — a missing leaf leaves no trace in the typed `*Config`
(an empty slice is indistinguishable from an explicit-any that also resolves to
match-any), and `SchemaValidate` cannot REJECT an absence. The walk runs on the
group-expanded, inactive-pruned tree, so an apply-groups-inherited dimension counts
and an `inactive:` policy is ignored. Both zone-pair and `global` policies are
covered. The tolerant load/peer-sync path downgrades to a warning
(`lenientPolicyMissingMatch`) so an already-persisted or peer-synced config an older
binary silently accepted still boots — the policy keeps its match-any-for-missing
compilation, now flagged (#1960 no-brick doctrine, same as #3113).

**Shared secure-tunnel selectors and capture ownership (#11380/#17779):** two
VPNs binding the same `st<N>[.unit]` share one XFRM if_id, so XFRM cannot select
the right SA from that id alone when their rendered traffic selectors overlap.
`validateIPsecBindTrafficSelectorOverlapStrict`
(`compiler_validate_strict_ipsec_bind_ts_11380.go`) models the rendered
local/remote selector unions, including route-based VPNs whose omitted selectors
render the dual-stack wildcard `0.0.0.0/0,::/0`. Prefixes, hosts, and inclusive
address ranges are compared; an omitted or unknown side is not proof of
disjointness.

Selector disjointness alone does not make shared binds safe for the runtime
capture plan: queue keys are owned by VPN name, and the plan marks the whole
generation `OwnerContested` / `QuarantineAll` when multiple VPNs claim one
if_id, even if their selectors are disjoint. The #17779 AST gate therefore
rejects this shape at strict commit and warns on tolerant load / peer-sync;
the runtime quarantine behavior is unchanged. Overlapping selectors remain a
separate XFRM-SA hazard (#11380), and tolerant loads may report both warnings.

**Repeated unnamed routing containers merge (#12043/#12120):** hierarchical
loads retain repeated `routing-options` children (`static`, `generate`, and
`interface-routes`) at global and instance scopes, repeated `rib-group` children
under `interface-routes` (including separate `inet`/`inet6` selectors), repeated
`rib inet.0 static`, and `protocols` blocks for OSPF, OSPFv3, BGP, RIP, IS-IS,
LLDP, and router-advertisement, including separate top-level `protocols` roots. Junos
merges these stanzas, so strict and tolerant compilation fold their contents in
source order before typed compilation. Successful compiles include a merge
warning naming the protocol/container and its routing-instance or effective
group scope. A group warning is emitted only when expansion contributes the
duplicate site: unapplied, inactive, excepted, and non-selected `${node}` group
bodies stay silent. The conservation census compares duplicate input to its
hand-merged form.
The `protocols` registrations are limited to the root and routing-instance paths,
including those paths in group bodies; security-zone and per-interface
`host-inbound-traffic protocols` are intentionally outside this routing fold,
so their `except` child boundaries remain intact.

**Qualified next-hops merge by gateway (#12308):** every `qualified-next-hop
<gw>` statement for one route compiles to ONE next-hop, whatever carries it:
a bare `set ... qualified-next-hop <gw>` beside `set ... qualified-next-hop
<gw> preference <n>` (SetPath keeps the leaf and the container as two nodes),
two hierarchical blocks for the gateway, repeated `route <p>` blocks, repeated
`routing-options` roots, `rib inet.0 static` beside `static`, and the same
shapes in a routing instance. A later statement overrides only the settings it
authors (interface, preference, metric), which is what flat-set replay gives.
Before this, each statement compiled to its own next-hop: the half without a
preference inherited the route's and joined the primary ECMP tier, so one
floating backup load-balanced with the primary instead of failing over. The
merge is keyed on the qualified statement's gateway, never on address alone: a
plain `next-hop <gw>` for the same address stays a separate primary member. A
compile-only provenance bit on `NextHopEntry` carries that distinction until
`canonicalizeStaticRouteCollections` clears it. Distinct-spelling aliases and
the bare-static/`rib inet6.0` fold stay independent sources (#12084). The
#8436 census now finds the site conserved.

**Static routes through XFRM must fit the remote selector union (#11422):**
the typed gate checks global and routing-instance static routes whose
next-hop interface names an IPsec bind device. The destination prefix must be
fully covered by the union of rendered remote selectors across that VPN's
children; adjacent selector prefixes can jointly cover one route. A route such
as `10.3.0.0/24 via st0.0` with only `10.2.0.0/24` as the remote selector is
rejected at strict commit because the XFRM output policy would drop it. The
tolerant load / peer-sync path warns instead of preventing boot (#1960).

**Static route IP gateways must match the destination family (#11421):** an
IPv4 route with an IPv6 gateway is valid RFC5549 syntax for FRR/Linux, but the
userspace IPv4 route parser treats that gateway as absent and can turn the
route into `NoRoute`. The shared `StaticRouteNextHopFamilyMismatchReason`
rejects either opposite-family direction at strict commit. On tolerant
load/peer-sync it warns, excludes the entire route from helper and FRR
forwarding, and feeds the same reason to the `NOT INSTALLED` show annotation.
The Rust helper independently rejects cross-family route snapshots before
parsing their next-hops, preserving the prior forwarding state if a corrupt or
version-drifted producer bypasses the Go boundary.

**Generate-route contributor policies are unsupported (#11456):**
`routing-options generate route <prefix> policy <name>` is stored but xpf does
not evaluate contributor policies or enumerate a complete contributor RIB.
Strict commit rejects this form; tolerant load preserves historical config
with a `NOT INSTALLED` warning. FRR and userspace install no policy-bearing
aggregate. Remove the policy for the established unconditional-blackhole
meaning.

**Generate-route `discard` parity is incomplete (#11781):** Junos inherits the
primary contributing route's next-hop when `discard` is absent, but xpf does
not implement that inheritance and preserves the established unconditional
blackhole behavior in FRR and userspace. Strict commits and tolerant loads
warn with the affected prefix; `ValidateConfig` repeats the warning for active
configuration. Rendering and the userspace snapshot remain unchanged.

**A static anchored only on a configured blackhole warns in a chassis cluster
(#19083).** `validateStaticDiscardAnchorWarnings19083` covers a static whose
next hop is on no configured connected subnet and whose longest CONFIGURED
covering route is a blackhole: a discard/reject static, or a policy-less
generate aggregate. That static is no longer installed or exported in cluster
mode, because pkg/frr refuses static next-hop resolution through a blackhole.
The userspace helper already treats it as unresolved.
- **Migration:** configure the prefix as a discard route.
- **Which covering routes count:** only routes FRR installs, per
  `StaticRouteRendersFIB` (the predicate pkg/frr's render gate delegates to).
  A `no-install`, next-table, family-mismatched or next-hop-less route is
  neither an anchor nor a real cover (Codex P2 on 959251c9ee).
- **Scope of the check:** cluster mode only, and the top-level static lists
  only. Forwarding-instance (`table N`) statics are filtered by the map too,
  but are not checked. It warns and never refuses (#1960).
- **What it cannot see:** learned routes. A learned more-specific route can
  still resolve the next hop at runtime, which is why the warning says
  "configured".

The separate #2933 AST gate still rejects distinct bind-interface spellings
such as `st0` and `st0.0` that derive the same if_id, since only one xfrmi
device can carry that id. It runs over the group-expanded, inactive-pruned AST
so inherited bindings are covered. Its tolerant path warns
(`lenientSecureTunnelBindIface`), while pkg/routing retains the runtime
fail-closed backstop for an if_id collision.

The same gate also enforces the route-based VPN capture bounds (#16699,
#17779). The daemon capture plan emits four NFQUEUE provenance keys PER
valid VPN claimant (one per VPN name), and supports at most **32 VPN
claimants per generation** (`MaxRouteBasedVPNCaptureTunnels`). Ownership is
derived from each VPN's final compiled (last-wins) bind-interface; separate
#2933/#5297 checks still validate every authored occurrence. The plan marks the
whole generation `OwnerContested` / `QuarantineAll` whenever multiple VPN names
claim one `bind-interface` XFRM if_id, even when those VPNs share the same
bind-interface and have disjoint selectors (#11380 only protects XFRM SA
selection). Strict commit/commit-check rejects a 33rd claimant or any shared
if_id owners, naming the runtime limit; tolerant load / peer-sync warns and
still boots (#1960). Runtime quarantine behavior is unchanged.

The same gate carries a DISTINCT `bind-interface` fail-closed arm (#5297): a
NON-EMPTY bind-interface that `XFRMIfNameAndID` resolves to **if_id 0** (any name
that is not the canonical `st<N>` / `st<N>.<unit>`, e.g. `secure0`, a bare `st`,
`ge-0/0/0`) creates NO XFRM device at reconciliation, so the route-based VPN
commits cleanly but silently carries no traffic. The #2933 collision arm
deliberately `continue`d past if_id 0 (a collision needs two VALID, non-zero
if_ids); the #5297 arm instead hard-rejects such a name on the strict commit /
commit-check path (naming the canonical `st<N>[.unit]` requirement) and warns on
the tolerant load / peer-sync path. This is ALSO enforced at the typed-leaf
schema layer — the `bind-interface` leaf is `ValueSecureTunnelIf` with the
`ValidateSecureTunnelBindInterface` validator (`xfrmi.go`) — so commit-check and
`?`-completion reject it early; the compiled-config gate stays as the belt for
group-expanded / packed forms the schema layer can miss (#1960 layered defense).
The pkg/routing "invalid bind-interface name" log is the runtime backstop.
On the tolerant load / peer-sync path, the IPsec renderer also skips the VPN
and its secret (#10681): otherwise swanctl would load an if_id-less live SA
under the #5297 "carries no traffic" warning, while the #5619 advisory's
if_id-zero filter would suppress its warning on the same false premise.
Healthy VPNs still render.

**The decrypted plaintext is NOT zone-adjudicated, and the operator is told so
at commit (#5619):** a route-based VPN's `bind-interface st<N>[.unit]` is
deliberately excluded from the ingress-adjudication set, the AF_XDP binding plan
and the RSS allowlist — and `syncInterfaceAttachments`
(`pkg/dataplane/userspace/manager_compile.go`) then calls `DetachXDP` on every
ifindex outside the allowed set, so the shim is detached from the xfrmi rather
than attached to it. There is no kernel substitute: no `hook forward` rule
covers it and `ip_forward` is 1 whenever the dataplane is armed (since #5275
that knob is armed-conditional — an UNARMED node forwards no transit at all,
plaintext included, which closes this gap only by closing everything).

The problem this advisory solves is not the gap itself but the FALSE
affirmation around it. `set security zones security-zone vpn interfaces st0.0`
commits cleanly (#4515 accepts a zone naming a bind-interface with no explicit
`set interfaces st0 unit 0`), and nothing in the CLI or the commit output
distinguishes that zone from one that is enforced. An operator who zones a VPN
interface and sees it accepted has been told something specific and untrue about
their security posture, which is worse than an unimplemented feature.

Two wordings, on purpose: a ZONED tunnel reads as an escalation, because a
specific untrue thing was asserted; an unzoned tunnel gets a plain statement of
the gap. The advisory's population is the set of `bind-interface` refs for which
`XFRMIfNameAndID` builds a device (a non-zero if_id) — the same set
`pkg/routing/xfrm.go` creates xfrmis for, since it skips `ifID == 0`. It does
NOT key off `IsSecureTunnelIfName`, and saying so was a stale claim corrected in
#7090: since #6691 round 5 the dataplane exclusion reads the snapshot's
`SecureTunnel` flag (`snapshotSecureTunnel`), and `xfrmi.go` states that the
predicate "is NOT the ownership test and no longer gates any dataplane set". The
two populations still coincide, but through the shared if_id rather than a
shared call — a coincidence, not a mechanical binding, and a real anti-drift
guard would have to be a test asserting the populations agree. It
fires on all four compile entry points — strict, lenient, and both node-aware
variants — because the operator who most needs it is the one whose config
arrives by restart or peer-sync and who never re-commits.

Like the #2933 and #5297 arms above it, this NEVER rejects: a bind-interface
resolving to if_id 0 is skipped here, since it is already reported by the #5297
arm as a silent tunnel-down and a second complaint about a plaintext path that
does not exist would just be noise.

**Undefined policy community references are rejected at commit (#2881):** a
policy-statement term's `from community <name>` (rendered FRR `match community
<name>`) and `then community delete <name>` (the strip-by-list operation added
in #2848, rendered `set comm-list <name> delete`) both reference an FRR
`bgp community-list <name>` that `pkg/frr` emits ONLY from a defined
`policy-options community <name>`. With no validation a term naming an UNDEFINED
community committed cleanly, then a dangling `match community` / `set comm-list
... delete` line failed the WHOLE `frr-reload` of the managed section (a single
`vtysh -f` add-batch exits non-zero on any `CMD_WARNING_CONFIG_FAILED`), leaving
dynamic routing stale — a commit-accepted config the routing daemon cannot load.
`validatePolicyCommunityReferencesStrict` (`compiler_validate_strict.go`) runs
on the fully-compiled `*Config` (the community map is populated regardless of
authoring order) and hard-rejects an undefined `from community` / `then
community delete` reference at commit/commit-check, naming the policy, term, and
missing community. The tolerant load/peer-sync path downgrades to a warning
(`lenientPolicyCommunityRef`) so an already-persisted or peer-synced config an
older binary accepted still boots (#1960 no-brick doctrine). The same
strict/tolerant gate also checks `then community add|set` and legacy bare
replacement set-clause operands: the compiler resolves authored names once.
On failure it preserves the authored operand and sets the compiler-only
`PolicyTerm.CommunityResolutionFailed` flag (`json:"-"`). Strict validation
rejects the flagged operand while reporting its authored spelling; tolerant
rendering warns and omits it even when that spelling is itself a valid literal.
Successful results are accepted only as FRR literals and are never re-resolved
as community names.

**The `-xpf-redist` route-map-name suffix is reserved (#5116/#12065):** the
FRR renderer derives per-source redistribute maps named
`<policy>-<protocol>-xpf-redist` and QNH-integrated static maps in the same
reserved namespace. Each redistribute map contains only terms applicable to
its source protocol; the protocol is carried by the `redistribute` attachment,
so the map omits the daemon-unsupported `match source-protocol` clause. FRR
keys route-maps by NAME globally, so an operator policy-statement ending in
this suffix can collide with a generated map and silently merge policy
sequences. `validatePolicyReservedRedistNameStrict`
(`compiler_validate_strict_routing.go`, constant `ReservedRedistSuffix`)
hard-rejects a policy-statement whose name ends in the suffix at commit /
commit-check. The renderer uses the same constant for generated names; its
`redistProtocolMapCollision` and QNH collision guards fail the tolerant
load/peer-sync apply CLOSED if a generated name still collides (#1960).

**The `-xpf-chain` route-map-name suffix is reserved (#5442):** the direct
parity sibling of the `-xpf-redist` reservation above. #5277 composes an ordered
BGP import/export policy chain of length >= 2 into a SINGLE FRR route-map named
`join(chain, "-") + "-xpf-chain"` (`composedChainName`, `pkg/frr`) in FRR's
GLOBAL name-keyed route-map namespace. An operator policy-statement literally
named `<X>-xpf-chain` lands in that reserved suffix namespace and can collide
with a generated composed route-map — FRR MERGES two same-named route-map
definitions, silently altering the operator's BGP filtering.
`validatePolicyReservedChainNameStrict` (`compiler_validate_strict_routing.go`,
constant `ReservedChainSuffix`) hard-rejects a policy-statement whose name ends
in the reserved suffix at commit / commit-check (naming the policy and the
suffix), making the composed-name namespace injective against operator
policy-statements BY CONSTRUCTION. The composed-name derivation in `pkg/frr`
re-exports the SAME `ReservedChainSuffix` constant
(`frr.ReservedChainSuffix = config.ReservedChainSuffix`) so the two cannot drift.
The tolerant load / peer-sync path downgrades to a warning
(`lenientPolicyReservedChainName`) so an already-persisted or peer-synced config
an older binary accepted still boots (#1960 no-brick doctrine); as
defense-in-depth the renderer's `bgpComposedChainCollision` (invoked by
`ApplyFull`) then fails the managed-section apply CLOSED if a leniently-loaded
composed name still collides, so the collision cannot leak even when the strict
gate was bypassed.

**Per-neighbor `family inet` on an IPv6 BGP peer is rejected (#12185):** the
compiler used to preserve this explicit flag without checking the address,
although the FRR renderer cannot activate IPv4 unicast over an IPv6 peer without
RFC 8950 extended-next-hop support. Strict compilation now rejects the shape
instead of changing the authored family; tolerant loads warn and leave the inet
family inert, with an explicit IPv4-unicast deactivation so FRR's default cannot
activate the peer without its inet policies. A separately declared inet6 family
remains independent. Group-inherited families use the shared `FRRAddrFamily`
predicate (#9820), which classifies IPv4-mapped IPv6 literals as IPv6, matching
the FRR renderer and preventing them from inheriting inet only (#2454).
Tolerant handling also retains independent unsupported-SAFI diagnostics and
finalizes their activation wording against the merged neighbor state (#11815).

**Policy-referenced application protocols are validated against the dataplane
resolver (#3150 — codex-review-067 finding 067-06):** a user-defined
`set applications application <name> protocol <token>` that is REFERENCED by a
security policy or NAT rule's `match application` (or any application when
`services application-identification` is on) is hard-rejected at commit by
`validateApplicationSpecsStrict` (`compiler_validate_strict.go`) when the
protocol token is unresolvable. The bug: that gate resolved the token via the
LENIENT `validateProtocol`, which blanket-accepts ANY `junos-` prefix
(`strings.HasPrefix("junos-")`). So `protocol junos-foobar` committed cleanly,
but the dataplane resolves protocols only through `appid.ProtocolNumber`
(`pkg/appid`), which knows only the CONCRETE junos-* aliases (`junos-ping`,
`junos-tcp-any`, ...) — it rejects `junos-foobar`. The userspace policy
capability gate (`pkg/dataplane/userspace`) then disarms the snapshot
(`ForwardingSupported=false`): a commit-succeeds / apply-fails split. The fix
resolves the application's protocol through `filterProtocolResolvable` — the
same `appid.ProtocolNumber` mirror the firewall-filter `from protocol` gate
(#2175) already uses, pinned to the SSOT by the `pkg/appid` drift-guard test
`TestFilterProtocolResolvableMatchesProtocolNumber` — so a token the dataplane
cannot represent is rejected at commit. Real protocol names, numeric 0..255
values, and resolvable junos-* aliases still commit; only genuinely
unresolvable tokens reject. The lenient `validateProtocol` is unchanged and
still used by `ValidateConfig`'s warning surface (so an UNREFERENCED library
app with a bogus protocol stays a warning, not a commit error). The tolerant
load/peer-sync path downgrades the reject to a warning
(`lenientApplicationSpecs`) so an already-persisted or peer-synced config an
older binary accepted still boots (#1960 no-brick doctrine). Distinct from
#2124/#2142 (those fixed alias drift / malformed port-or-protocol specs); this
residual was specifically the strict app-spec path still using the blanket
`junos-` HasPrefix.

**Ports are valid only on a protocol the dataplane extracts ports for (#3373 —
audit finding):** the same `validateApplicationSpecsStrict` gate hard-rejects a
referenced (or app-id-enabled) `set applications application <name>` that sets
`source-port`/`destination-port` while its `protocol` is one this dataplane does
NOT extract L4 ports for. The authoritative port-bearing set is the dataplane's
own extraction predicate — `userspace-dp/src/ip_proto.rs` `has_l4_ports` ==
**TCP (6) / UDP (17)** ONLY, mirrored by `inspect.rs parse_flow_ports` (which
reads port bytes only for TCP/UDP) — NOT a name→number resolver. ICMP/ICMPv6,
GRE, OSPF, ESP, AH, VRRP, IGMP, PIM, IP-in-IP do not carry ports the dataplane
reads; **SCTP (132) is also excluded** — it has ports on the wire, but this
dataplane deliberately never extracts or rewrites them (CRC32c checksum, see the
`ip_proto.rs has_l4_ports` rationale), so an SCTP packet still presents
`dst_port`/`src_port` = 0 to the matcher. Before the gate `protocol icmp
destination-port 80` (or `protocol ospf destination-port 89`, `protocol esp
source-port 4500`, `protocol sctp destination-port 80`) committed: the port
passed `validatePortSpec` and the protocol passed `filterProtocolResolvable`,
but the runtime then compiled a port matcher indexed by the protocol number
(`userspace-dp/src/policy.rs` keys port terms on the packet's extracted
`src_port`/`dst_port`, which are 0 for any non-extracted protocol), so the term
became a NEVER-MATCH — fail-OPEN for a deny rule, fail-CLOSED for a permit rule.
Rejecting at commit is the fail-closed-correct outcome: the dataplane cannot
enforce the constraint, so refuse it rather than silently compile a never-match
term. The gate resolves the port-bearing subset inline via
`protocolIsPortBearing` (appid cannot be imported here — pkg/appid imports
pkg/config — so the subset is pinned to the `ip_proto.rs has_l4_ports` SSOT by
the drift-guard test `TestProtocolIsPortBearingMatchesDataplaneExtraction`). It
fires ONLY when a port is set AND the protocol is not in the extraction set, so
an icmp-type-constrained ICMP app with no port (junos-icmp-ping shape) and a
bare `protocol gre`/`protocol sctp` still commit. The tolerant load/peer-sync path
downgrades the reject to a warning (`lenientApplicationSpecs`) per the #1960
no-brick doctrine. Junos does not couple ports to non-port protocols, so this is
a vSRX-parity fix.

**Custom-application named ports resolve through the shared service catalog
(#3340):** a custom application's `source-port`/`destination-port` used to accept
only a hard-coded 15-name subset (`http https ssh telnet ftp ftp-data smtp dns
pop3 imap snmp ntp bgp ldap syslog`), so a valid Junos service name beyond it —
notably `domain`, the canonical alias of the already-accepted `dns` — was
rejected at commit even though the dataplane can represent the numeric port
exactly. `compileApplications` / `parseApplicationTerms` now run each port spec
through `resolveAppPort`, which resolves named ports against the **same
`junosServicePorts` catalog** (`filter_match_resolve.go`) the firewall-filter
path uses (`resolveFilterPortTokens`) — the single source of truth for Junos
service-name → port number. Resolution emits the NUMERIC form (`domain` → `53`,
`http-https` → `80-443`) so the dataplane only ever parses numerics: the Rust
`parse_port_spec` and its Go mirror `userspacePortSpecRepresentable` (the #2124
capability gate) recognize only the 15 literal names, so passing a broader name
through verbatim would commit yet be unrepresentable at apply (a commit/apply
split that disables forwarding). `resolveFilterPort` is NOT reused for this
because it splits on `-` before a whole-spec lookup, mangling hyphenated service
names (`ftp-data`, `tacacs-ds`, `kerberos-sec`); `resolveAppPort` does the
whole-spec catalog lookup first. The lookup is case-insensitive, so a mixed-case
service name resolves rather than passing through unresolved. **This case-fold
is load-bearing (#3372):** the userspace #2124 capability gate
(`userspacePortSpecRepresentable`) and Rust `parse_port_spec` match the 15
literal aliases CASE-SENSITIVELY (lowercase only), while the strict commit gate
`validatePortSpec` is case-insensitive. Without `resolveAppPort` lowering a
recognized name to its number first, a mixed-case `destination-port HTTPS` would
pass commit yet reach the case-sensitive userspace gate as a raw name, which
rejects it — a commit/apply split. The apply failure is the #3261 class-(i)
unrepresentable-content path, NOT a disarm/fail-open: the policy term is
unrepresentable, `buildOneRuleSnapshot` emits the `__unsupported__` sentinel and
records `snap.Capabilities.PolicyContentRejected`, and a current
preflight-capable helper REJECTS the whole snapshot while STAYING ARMED — a
running node retains its previous-good policy state, a fresh boot lands on
default-deny (disarm/XDP_PASS-to-kernel is only the narrow
pre-preflight-protocol-version backstop). So a removed case-fold would break
APPLY (the new config silently does not take effect), not admit traffic
fail-open. Because `resolveAppPort` canonicalizes to the numeric form first, the
case-sensitive gate never sees a raw alias. The two 15-name backstop tables are
pinned consistent with `junosServicePorts` by the
`TestNamedPortAliasTablesDoNotDrift` canary. An unresolvable
name (unknown service, out-of-range/malformed number, inverted/unresolved range)
is left verbatim so `validatePortSpec` hard-rejects it at the strict commit gate
and the tolerant load/peer-sync path downgrades it to a warning
(`lenientApplicationSpecs`, #1960 no-brick).

**Custom-application ICMP type/code constraints (#3348, #11340):** Junos rejects
a Junos application name such as `junos-ping` in a custom application's
`protocol` leaf, but XPF retains `protocol junos-ping` / `junos-pingv6` as a
compatibility extension and echo-constrains those user-defined applications
(ICMP type 8 / ICMPv6 type 128). That extension is distinct from predefined
application semantics: the three version-bounded Junos defaults cited by
#11340 define predefined `junos-ping` / `junos-pingv6` as protocol-only, and
`junos-icmp-ping` as the echo-only object (ICMP type 8, no code constraint).
Current-release vSRX readback remains outstanding.

Before #3348, the custom alias lowered to bare ICMP with no type, so the
userspace matcher and `pkg/policymatch` simulator treated it as match-ALL ICMP.
`aliasEchoICMPType` (`compiler_applications.go`) attaches the echo type on both
the top-level and inline-`term` paths, AFTER the child loop so an explicit
`icmp-type` leaf still wins; the all-ICMP aliases (`junos-icmp-all` /
`junos-icmp6-all`) stay unconstrained. The grammar also exposes typed
`icmp-type` / `icmp-code` leaves (0..255, range-validated by the schema) on a
custom application and inline term, so an operator can author a constrained
echo / traceroute / ICMP-control app. `validateApplicationSpecsStrict` rejects
an `icmp-type`/`icmp-code` on a non-ICMP protocol and an `icmp-code` without an
`icmp-type`; both downgrade to a warning on the tolerant load/peer-sync path.
Two inline-`term` edge cases remain guarded: a term listing both a custom ping
alias and an unconstrained ICMP alias dedups onto one `icmp` term whose union is
all-ICMP, so `unconstrainedICMP[proto]` suppresses echo narrowing; malformed
inline `icmp-type`/`icmp-code` is recorded on `Application.UnknownICMP` for the
same strict-reject / lenient-warn gate.

Since #15198, application `icmp-type` also accepts a Junos symbolic name
(`echo-request`, `neighbor-solicit`, ...), resolved by the application's
protocol through the shared firewall-filter tables (`icmpTypeNames` /
`icmp6TypeNames` in `filter_match_resolve.go`): `echo-request` is 8 on
`icmp`/`1` and 128 on `icmpv6`/`58`, including per-protocol resolution in a
multi-protocol inline term and when the `icmp-type` leaf precedes `protocol`.
A symbolic cell compiles to the same `ICMPType` as the numeric one, and a
duplicate restated in the other spelling is idempotent. `icmp-code` stays
numeric-only (Junos application `icmp-code` is numeric 0..255; symbolic codes
fail closed on both the application and filter paths). Unknown or
wrong-family names are recorded on `UnknownICMP` and rejected at strict
commit, exactly like a malformed numeric value.

**Application is EITHER direct OR term-based, never both; conflicting duplicate
term leaves rejected (#3366):** a custom `applications application <name>` may
define EITHER a direct match body (`protocol` / `destination-port` /
`source-port` / `inactivity-timeout` / `timeout` / `icmp-type` / `icmp-code` /
`alg`) OR one or more `term` sub-blocks — Junos rejects the mix. Before this fix
`compileApplications` stored ONLY the synthesized per-term applications for a
term-bearing app (the `if len(terms) > 0 { ... } else { apps.Applications[appName]
= app }` branch), so a config that combined a direct body with a `term` silently
DROPPED the direct match. For a deny application that erased the deny and let
traffic fall through to a later permit or the default policy (a fail-OPEN
under-match), with no commit error. `compileApplications` now records such a
parent on `cfg.Applications.MixedDirectTermApps` and `validateApplicationStructureStrict`
(`compiler_validate_strict.go`) hard-rejects it at commit (move the direct match
into its own `term`). The same gate also rejects a single-valued (scalar) term
leaf — `destination-port` / `source-port` / `inactivity-timeout` / `timeout` /
`alg`, and since #6766 `icmp-type` / `icmp-code` — that appears more than once
inside ONE inline term with a CONFLICTING
value: the inline `term` is opaque to the `SchemaValidate` walk, so a repeat (via
apply-groups, flat-set ordering, or hand authoring) was last-writer-wins,
silently overriding the earlier value by token order; `parseApplicationTerms`
records the offending leaf on `Application.DuplicateTermLeaves`. (#6766: the
#3366 framework omitted the ICMP leaves, so a conflicting `icmp-type` /
`icmp-code` repeat overwrote the pointer with no record and a referenced DENY
enforced only the LAST type/code — a silent narrowing of the deny match, the
inline-term analogue of the #5574 direct-body ICMP tracking. On the TOLERANT
path the conflict is only a warning. The compiled term keeps the LAST value
(pinned at the compiled struct in `compiler_application_term_icmp_dup_6766_test.go`),
but since #9525 a policy referencing it is refused rather than enforcing that
narrowed term (pinned at the verdict, for both leaves, in
`pkg/policymatch/app_inline_term_icmp_dup_6766_test.go`).) An IDEMPOTENT
same-value repeat (e.g. the `timeout` / `inactivity-timeout` aliases both set to
the same number) is harmless and accepted, and a repeated `protocol` is the
documented multi-protocol-term syntax (one application per unique protocol) and
is NOT flagged. Both checks run over EVERY user-defined application — referenced
or not — like the #3352/#3353 syntactic gate (a structural grammar error Junos
rejects at definition, regardless of policy wiring), and the tolerant
load/peer-sync path downgrades the reject to a warning (`lenientApplicationSpecs`)
so an already-persisted or older-peer-synced config still boots (#1960 no-brick
doctrine). Distinct from #3339 (implicit-set vs explicit-set collision / duplicate
term NAMES), #3352 (unknown leaves inside a term), and #3320 (malformed timeout).

**Unknown application-set member keyword rejected (#3890 — fable-review-161
F-160):** an `applications application-set <name>` member is `application
<name>`, `application-set <name>` (nested), or `description <text>` (metadata).
The schema declares `application-set` as an opaque `args:1` leaf (`children:
nil`), so the `SchemaValidate` walk never reaches its members. Before this fix
`compileApplications`' member switch had NO default arm, so a TYPO'd member
keyword (e.g. `applicaton foo` for `application foo`, or a mistyped
`application-set`) was SILENTLY DROPPED — the set was under-populated with no
commit error. If that set was referenced by a DENY policy the deny then matched
FEWER applications than the operator intended, permitting traffic meant to be
blocked (a fail-OPEN under-match; for a permit policy it is the fail-closed
inverse). `compileApplications` now records the offending keyword on
`ApplicationSet.UnknownMembers` (a `description` is accepted-and-ignored, the
documented way to author an otherwise-empty set), and
`validateApplicationSyntaxStrict` (`compiler_validate_strict.go`) hard-rejects
the first one at commit — the same all-user-sets, referenced-or-not scope and
strict-reject / lenient-warn discipline as the #3352 opaque-`term` unknown-leaf
gate it mirrors. The tolerant load/peer-sync path downgrades the reject to a
warning (`lenientApplicationSpecs`) so an already-persisted or older-peer-synced
config still boots (#1960 no-brick doctrine). Implicit application-sets
synthesized for term-bearing applications never carry `UnknownMembers`, so they
are unaffected. Distinct from #2068 (a dropped NESTED-set member — a valid
keyword the old switch already handled) and the #3144/#3146/#3434 empty-set gate
(a set that resolves by name but expands to zero members).

**Tolerant-path application drops refuse the policy (#9525):** the application
gates above are strict on commit / commit-check and downgrade to a warning on
the tolerant load / peer-sync path (`lenientApplicationSpecs`). Several members
still left a well-formed-looking term on the wire that matched something other
than what was authored, with `PolicyContentRejectionReasons` empty:
- a `destination-port` on a protocol with no L4 ports (icmp, gre, sctp) never
  matches;
- a `source-port` on icmp/icmpv6 is compared with the ICMP query Identifier,
  which the sender chooses;
- a malformed `icmp-type`/`icmp-code` is dropped, so the term matches every type
  or code;
- an icmp field on a non-ICMP protocol, or a code without a type, is refused by
  the helper (#3712) while the simulator certified a verdict;
- a dangling or conflicting match leaf is dropped or keeps only its last value;
- a direct body mixed with `term` blocks is discarded.

`config.ApplicationReferenceMatchDrops` names these, walking nested sets as the
expansion does. `expandUserspacePolicyApplications` then refuses the reference,
so the policy lowers to the #3261 `__unsupported__` sentinel. The helper refuses
the whole snapshot (a running node keeps its previous one), and the mirror names
the application.
The kernel host-bound projection applies the same boundary (#12040): a permit
referencing an application or application-set with match drops is skipped
rather than rendered with the widened match. Deny/reject terms keep projecting
only when the drop widens the match (fail-closed); a drop that narrows it —
duplicate scalar leaves keeping only the last value, a discarded mixed direct
body, or a set member named by an unrecognized statement — makes the term
unrepresentable, withholding the zone program and retaining the #4168 warning
(#14350).

**Tolerant name-collision quarantine (#12049):** strict application namespace
gates (#3339/#3472) and the strict same-name `address`/`address-set` gate
(#5676) are unchanged. A tolerant load or peer-sync still compiles these
pre-existing configurations, but records the colliding names and refuses a
policy reference that could otherwise resolve to a different winner. Nested
application-set references are checked with the same collision registry;
address-book collisions are carried through the zone-local fold. The fold
also treats a pre-existing global `zone-local/<zone>/<name>` key of either
kind as a twin, marking it colliding so cross-kind references are refused
(#12232). The policy is
lowered to the existing `__unsupported__` or `__unsupported_address__` sentinel,
and `PolicyContentRejectionReasons` names the refused token so the helper keeps
previous-good state (or boots default-deny) rather than publishing a
first/last-wins interpretation.

An unsupported named `security address-book <name>` stanza is also rejected by
strict schema validation and ignored by the current typed compiler on tolerant
loads. If one of its entries shares a name with the compiled global book, that
reference is quarantined instead of falling through to the unrelated global
entry. Non-colliding application and address references keep their existing
wire representation.

**Tolerant firewall-filter collision quarantine (#15997):** a same-name
firewall-filter collision (cross-family, same-family duplicate, or
`family any`+`inet6`) warned on tolerant load but kept the last-write-wins
winner enforceable — a `discard` could be replaced by `accept`. Tolerant
compilation now records the name in `Firewall.CollidingNames` and omits it
from both filter pools, so referencing hooks dangle and the snapshot
backstop refuses fail-closed. Duplicates whose family-resolved effective compiled form is identical are unaffected.

Only MATCH leaves count. `applicationMatchLeaves9525` and
`applicationSettingLeaves9525` partition `valueTakingApplicationLeaves`, so a
bad, dangling or conflicting timeout or `alg`, which does not change what
matches, is still installed.

An UNRECOGNIZED statement (`UnknownDirectLeaves`, `UnknownTermLeaves`,
`UnknownMembers`) is refused only on the structural line #9595 measured
(`application_unknown_statement_9595.go`):
- the application is otherwise protocol-wide on a dimension its protocol has
  (tcp/udp with no port, icmp/icmpv6 with no icmp-type), AND the unrecognized
  run carries a constraint-shaped token (a port spec, a decimal integer or
  range, an ICMP type) — a misspelled `destination-poort 22` on `protocol tcp`
  would otherwise install as tcp-any; or
- an application-set's unrecognized member statement names a real
  application or application-set (a misspelled member reference).

The compiler records the whole unrecognized run (`UnknownDirectTokens`) and
each member's value (`UnknownMemberValues`) for this. #6524's
`TestStrayStatementDoesNotDisarmSiblingLeaves` shape (a stray `bogus value`
beside a retained port) stays armed. The measured limits: a constraint lost
BESIDE a retained one (`destination-port 80; source-poort 1024`) is left
installed, because structure cannot tell it from a numeric stray beside a
retained constraint without keyword similarity (decision: #9603); and a
numeric or named-port stray on a protocol-wide application (`protocol tcp;
bogus 8080;`) is refused, because it is structurally a lost port. NAT
application terms are lowered separately
(`buildSourceNATAppTerms`, `appTermFor`) and are unchanged.

**C struct alignment:** when mirroring C BPF structs in Go, match `sizeof`
exactly with trailing `Pad [N]byte` fields. cilium/ebpf serializes map
values in native endian, not big-endian, so use `binary.NativeEndian`
when packing IP addresses (already in network byte order on the wire).

**Group expansion into split stanzas and wildcard adoption (#9802):** a group
container with no same-keyed destination is adopted wholesale, and one with a
same-keyed destination used to merge into the FIRST one only.
- A wildcard-keyed node inside a wholesale-adopted subtree matched nothing by
  construction, and used to land as a literal instance name — the #9423
  phantom, reached by the route that issue's fixtures cannot take. It is now
  dropped (`pruneWildcardInstances9802`), and a container whose whole body was
  wildcard-keyed is not adopted at all.
  - The scope is the node's SHAPE, not the schema: a zone's `interfaces` member
    slot is declared as a wildcard child WITH children, exactly like a dynamic
    instance name. Only a wildcard container, or a wildcard leaf carrying an
    instance name, is dropped. A single-key wildcard leaf is a MEMBER and stays
    loudly refused by the compiler's reference check (#9423).
- A group container's wildcard-keyed children now reach every same-keyed
  destination container, and the rest go to the one that can receive them
  (`sameKeyedContainers9802`, `receivingContainer9802`). A level spread over two
  blocks is one level, which is the rule the #9422 sibling-except union already
  applies to `apply-groups-except` and the pre-passes apply across roots
  (#5741).
- Nested `apply-groups` context lookup also unions all same-keyed source
  containers, so a group body split across repeated blocks keeps every
  inherited child (#11778).

**Group expansion of zone statements written as leaves (#9801, #9831):**
`mergeNodes` (`ast_groups.go`) treats `security-zone trust;` as the zone it
names. Both rules apply only to `security-zone` statements directly under
`security zones` (`group_merge_zone_leaf_9801.go`).
- A group's zone statement is matched against the inline statement naming the
  same zone (`zoneGroupLeafPeer9831`). Before #9831 it matched on the keyword
  alone, so an inline `security-zone trust;` overrode, and dropped, a group's
  `security-zone zga;`.
- A group zone statement that carries keys past the zone name is not
  overridden by that zone's inline statement, because the override would drop
  the extra keys. Examples are `security-zone [ zga zgb ];` and a mistyped
  `security-zone trust scren edge;`. A braced zone takes a packed statement
  through #7648; otherwise the statement is adopted, and #9656 judges it as it
  would the same text written inline.
- A `<*>` group reaches a zone written as a leaf, which becomes the empty
  container its braced spelling is (`zoneLeafTakesWildcard9801`). Before #9801
  the wildcard merge visited only non-leaf destinations, so
  `security-zone trust;` lost a group's screen that `security-zone trust { }`
  took.
- #16543 generalizes that flip: a `<*>` group reaches ANY bare named-instance
  leaf whose schema slot is a container that compiles from a leaf
  (`bareInstanceLeaf16543`, `group_merge_bare_leaf_16543.go`) — OSPF/OSPFv3/
  IS-IS interface, BGP neighbor, RA interface, LLDP interface, and the like.
  Before #16543 `interface ge-0/0/0.0;` / `neighbor 192.0.2.2;` lost a wildcard
  OSPF-MD5 / BGP-MD5 template and ran unauthenticated on a clean commit. The
  #9838 exclusion is kept: a bare top-level `interfaces <name>;` /
  `routing-instances <name>;` leaf still compiles no instance and still
  refuses, group or not.
- Since #16865, otherwise-enabled, interface-bearing IS-IS fixtures whose
  subject is other IS-IS behavior need a valid `family iso address <NET>`
  source in the protocol's scope (prefer lo0 for global IS-IS; use a
  routing-instance member for instance IS-IS), rather than weakening the
  strict missing-NET gate. NET-less cases stay legitimate for that gate
  itself and for inert controls (interface-less, protocol-disabled, or
  all-interfaces-disabled) (#18878).
- A brace-elided interface instance (`ge-0/0/0 unit 0 family inet
  address A;`, a packed leaf under `interfaces`) is promoted to its
  braced shape before group merge (#15032,
  `group_merge_interface_packed_15032.go`): a `<*>` group then binds
  by interface name and an exact-name group container merges into it
  instead of twinning it (the compiler's last-wins map assignment
  previously kept only the group twin and lost the inline address).
  A bare `ge-0/0/0;` has no tail to expand and stays a leaf for the
  #9838 refusal; an unexpandable tail is left as authored.
- Every other named instance keeps the keyword override. An interface or
  routing instance written as a bare leaf compiles no instance at all (#9838). A
  schema-generic identity rule was tried and withdrawn. It compiled a
  duplicate next hop for a value list (`next-hop [ a b ]`), misclassified
  `multi` named containers such as `class-of-service schedulers`, and split
  keys the compiler canonicalises (`ospf area 0` against `area 0.0.0.0`). That
  work is #9859.

**Connected subnet prefixes for rib-group leaks (#11452):** `RibGroupConnectedPrefixes`
maps configured interface addresses to network prefixes, then sorts and compacts
each leaking instance's set. Multiple addresses on one subnet therefore consume
one kernel leak rule and one strict admission slot; warnings and reciprocal
peer-prefix matching read that same set. The userspace route snapshot also
compacts connected prefixes, retaining one FIB row for a subnet. Keep dedup at
the shared config derivation rather than only in the applier so validation and
installation cannot disagree.
**Generic-compile `${node}` fallback expands atomically (#15031):** the
generic (standalone / `check-config`, nodeID<0) compile resolves
`apply-groups "${node}"` with the node0 vars in ONE expansion, never by
retrying on a tree a failed plain pass already partially merged. The old
retry lost the earlier groups' merge provenance, so a group
`default-policy` conflict selected through `${node}` resolved by order
on the standalone path (permit-first fail-open) while the fresh node0
compile rejected it. The generic result is now identical to the fresh
node0 expansion: conflicting group defaults are strict-rejected and
tolerant-load fail-closed exactly as on node0; identical actions,
inline overrides, and the `resolved using default node0 context`
warning are unchanged. See `docs/config-schema.md` "#15031".

**Canonical annotation whitespace normalization (#19479):** `AnnotatePath`,
`SanitizeTreeControlChars` (when scrubbing a node's annotation), and
`NormalizeTreeAnnotations` share the hierarchical lexer's
`appendNormalizedComment` implementation via `NormalizeAnnotationText`
(collapsing ASCII/Unicode whitespace runs to a single ASCII space, trimming
leading/trailing whitespace so whitespace-only annotations clear to `""`,
and enforcing the `maxPendingCommentBytes` UTF-8 rune-boundary cap from
#19250). Every annotation stored via `annotate`, flat replay, or JSON load
therefore matches `Parse(Format(t))` identically, keeping `Format()`
idempotent across HA config sync, rollback slots, and JSON persistence.
