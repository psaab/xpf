# pkg/ipsec

strongSwan integration. Generates `swanctl.conf` from the typed config
(IKE proposals, traffic selectors, DPD profiles, NAT traversal, XFRM
interface IDs) and queries SA/SP state via `swanctl`.

The conf write is AtomicGeneratedConfig (#1894):
`fsatomic.WriteFileAtomic` — strongSwan never parses a torn file, and
the apply path pays no fsync (the file is regenerated on every apply).

## Entry points

- `Manager` — `manager.go`.
- `New()` — `manager.go`. Default swanctl conf dir
  `/etc/swanctl/conf.d`.
- `Apply(ipsecCfg *config.IPsecConfig) error` — `manager.go`. Generate
  config and reload strongSwan, then terminate the live SAs of any
  connection that departed the rendered/loaded set since the last Apply —
  whether the operator DELETED it (#3941) or it became UNRENDERABLE and was
  omitted from the render (#5494). **The returned error is
  load-bearing (#4433):** a render/write failure leaves the prior file
  untouched. A total `swanctl --load-all` failure restores the prior file only
  when the prior marker (if present) and the complete loaded projection prove
  the prior render: connection names, child names, and local/remote addresses
  must match exactly (#10712, #17882). A pre-marker prior can be proven only
  by that exact projection. A reachability probe or generation marker alone is
  not proof: a fresh charon may answer after loading the candidate already on
  disk, and the same config-store digest may accompany a DHCP-rebound local
  address. Malformed or incomplete listings are indeterminate.
  If a live listing matches neither complete render, the candidate stays on
  disk and affected SAs are torn down. Do not re-initiate under an unproven
  config; persist deferred eager-initiation debt so a later successful Apply
  detects the diff and re-initiates under the proven candidate.
  If charon is unreachable or the candidate is proven loaded, the
  candidate stays on disk and its set is promoted for charon's next start
  (#16853, #17882).
  A **whole-file parse failure** (`syntax error`, `invalid config file`,
  `failed to open config file`, `too many nested includes`,
  `settings with ... not supported`, `failed to parse settings`, or an
  explicit `no connections found` / `no pools found` unload when connections
  or the marker pool were rendered, whether `swanctl --load-all` exited 0 or
  non-zero on strongSwan 6.0.5) is caught
  by `reloadResultWithExpectation19436` (#19436): `applyConfig` does not
  promote the candidate, does not fire `Loaded`, bypasses `probeReload17882`
  (whose empty-loaded-set arm would otherwise keep the broken candidate as
  indeterminate), and restores + reloads the prior `xpf.conf` bytes (or
  removes the unloaded initial file). If a malformed foreign
  `/etc/swanctl/conf.d/*.conf` causes the rollback reload to fail as well,
  the prior `xpf.conf` stays restored on disk and the joined error surfaces
  loudly while intentional empty-VPN clears (`no connections found, N
  unloaded` without parse diagnostics) still succeed.
  A **partial** load — a parseable `loaded N of M ..., F failed to load`
  summary for connections, pools, or authorities, with any exit code including
  0 — is different (#14589):
  charon already runs a subset, so restoring the prior file would name a
  set charon is not running and a charon-only restart would resurrect a
  deleted/rotated VPN. Instead xpf asks charon (`ListLoadedConns`) what it
  loaded: a candidate subset is re-filed as exactly that subset (refused
  VPNs and their secrets dropped) and re-loaded for verification; any
  other case falls back to a true rollback (prior file restored **and
  re-loaded**). A full NAME-set match is not proof the candidate loaded
  (#15141): a changed existing connection charon refuses stays loaded
  under its old content, so the verification reload's before/after
  loaded-content fingerprints (`LoadedConn.Content`) are compared and a
  content change diverts to the same true rollback, keeping the prior
  hash so a later loadable generation tears the stale SA down. The
  prior set's hashes come from the Manager's remembered fingerprints;
  after an xpfd restart those live only in the persisted conn-state
  file, so `prevHashFor14589` seeds from it (`seedFromStateLocked`)
  before reading (#15261) — recovery runs before the first promotion
  that would otherwise seed, and promoting the prior set with empty
  hashes would tear down every unchanged prior tunnel and persist
  empty fingerprints, adopting a later rotation silently. Either
  way the recovered set is promoted (departed SAs
  torn down, `Loaded` not fired) and the partial error is still returned,
  so disk, `swanctl --list-conns`, and `prevConnNames` name the same set
  when Apply returns. A changed survivor of the partial load is
  re-initiated exactly as on a full load when its new policy eagerly
  initiates (#15129/#14140): its stale SA was terminated and its new
  hash promoted, so without re-initiation an
  `establish-tunnels immediately` tunnel would stay down with no trap
  to revive it. The commit path (`daemon_apply.go` step 6)
  MUST surface this error rather than swallow it at WARN — otherwise a new config is
  reported committed while the enforced IPsec runtime is stale. The daemon joins it into
  `applyConfigLocked` tail result alongside networkd / Kea / host-inbound /
  lo0 (fail-closed on commit); the config stays promoted + peer-synced and the
  remaining reconcile steps still run, so the operator sees a degraded-state
  error instead of a false success. **The empty-clear branch is symmetric
  (#4898/#10712):** deleting the last VPN routes `Apply(nil)` → `clearConfig`, which
  now RETURNS the `swanctl --load-all` error instead of discarding it.
  `prevConnNames`, rendered-content fingerprints, and stale-SA teardown are gated on
  reload SUCCESS — when the marker (if present) and the complete loaded projection
  prove the prior generation remains effective, the applied state is preserved and
  no SA is torn down; the next successful Apply/Clear retries the diff + teardown.
  A live indeterminate set instead triggers teardown without advancing the prior
  fingerprints, preserving the diff for the next successful apply. If charon is
  unreachable or a candidate/empty clear set is proven (#16853/#17882), the
  committed set is promoted, teardown is attempted, and the error still propagates.
  (A partial load is the #14589 exception above: the recovered set charon actually runs
  is promoted and its departed SAs are torn down, while the error still propagates.)
  **A FAILED terminate is also load-bearing (#6542/#10878):**
  failed removals become `pendingTerminate` debt, while failed same-name changes
  become `pendingChanged` debt. Apply RETURNS a failed termination or reinitiation
  error instead of reporting success over a stale SA or an un-reestablished tunnel.
- `Clear() error` — `manager.go`. Remove the xpf snippet, reload, and
  terminate every previously-applied connection's live SAs (#3941). Like Apply,
  a total reload failure with the prior generation proven by marker (if present)
  and exact loaded projection restores the prior file and skips promotion/termination
  (#4898/#10712); an unreachable or candidate-proven clear keeps the removed file,
  promotes the empty set, attempts teardown, and returns the error. A live
  indeterminate listing keeps the file removed and attempts teardown without
  advancing prior fingerprints. A partial clear (#14589) restores and reloads
  the prior file when charon still holds prior connections, or promotes the empty
  set when charon holds none; the error still propagates. The commit path
  reaches the same clear via `ApplyGeneration` with an empty config, which
  promotes the same recovered set (#15128): promoting the empty set there
  forgot VPNs the rollback left running in charon, so their SAs were
  never terminated; and a failed terminate is carried as debt and
  returned (#6542).
- `SAStatus`, `TerminateAllSAs`, `InitiateConnection`, `TerminateConnection`,
  `TerminateConnectionGuarded`, `GetSAStatus`, `ActiveConnectionNames`,
  `LiveConnectionNames` — `ike.go`. `ActiveConnectionNames` publishes
  established/installed SA names (`ESTABLISHED`, `INSTALLED`, `REKEYING`)
  and excludes transient states such as childless `CONNECTING` IKE SAs so
  standby or failed-dial attempts are never advertised over HA SA sync
  (#19272); `LiveConnectionNames` returns all live SA names across all
  states (including `CONNECTING`) for HA demotion sweeps and the #15194
  takeover duplicate-SA belt. `TerminateConnection` (#15194, #19562) resolves
  the IKE connection owning a named SA from the live list — preferring exact
  `sa.Name` matches before falling back to `sa.ConnectionName`, and failing
  closed if multiple distinct live IKE SAs match `sa.Name` — and issues
  `swanctl --terminate --ike <conn> --force`; no matching live SA is a no-op
  and a failed list is returned rather than guessed. `TerminateConnectionGuarded` (#17858) is the demotion
  sweep's form: a caller-supplied ownership guard runs after that live-list
  read, immediately before the terminate exec, under the same mutex
  (`opMu`) that `InitiateConnection` holds across its exec — so a sweep that
  read a pre-failback epoch cannot terminate after the failback's initiate.
  `TerminateConnection` is the guard-less form (belt, operator paths).
  `TerminateAllSAs` (#15279) attempts every live IKE SA, counts the
  successful terminates, and returns a joined error naming each connection
  whose terminate failed (it never reports success over a failed kill);
  it lists and terminates through the Manager seams
  (`listSAsForTerminate`/`sc`) like `TerminateConnection`. It deliberately
  stays graceful (no `--force`): it is an operator clear, not a
  de-authorization (#16851 scope). The commit/Clear-path teardown
  (`terminateIKE`, manager.go) is the opposite: a removed or
  security-changed connection is no longer authorized, so it forces
  (`--terminate --ike <conn> --force`, #16851) — a graceful delete against
  an unresponsive peer blocked the commit for the 15 s `swanctlTimeout`
  and left the SA forwarding for ~165 s of charon retransmits.
  `InitiateConnection` passes `--timeout 5` so swanctl detaches once the
  request is handed to charon instead of waiting out the negotiation
  (and, on a dead peer, the 15 s kill) on the commit/HA paths (#16851).
- `PrepareConfig(cfg *config.Config) *config.IPsecConfig` — `policy_addr.go`.
- `MultiAddrTargets`, `EvaluatePeerFailover`, `ReconcilePeerFailover`,
  `ConfigurePeerFailover`, `ActiveRemotePeer` (`PeerFailoverConfig`,
  `MultiAddrTarget`, `PeerFailoverDecision`) — `failover.go` (#19368).
  Multi-address IKE gateway initiator backup-peer failover via cyclic
  `remote_addrs` rotation.
- `ApplyWithHooks(ipsecCfg, hooks ApplyHooks) error`, `ApplyHooks{Written, Loaded}` and
  `ApplyNotifyLoaded(ipsecCfg, loaded func()) error` — `manager.go`. `Apply` with callbacks
  at the two points where the on-disk swanctl config and what charon runs can diverge.
  `ApplyNotifyLoaded` is `ApplyWithHooks` with only `Loaded`.
  - `Written` runs once the on-disk config has CHANGED (the new file written, or removed
    for an empty config) and BEFORE the reload. Until the reload succeeds or a failed
    reload restores the prior file (#10712), charon runs a generation that is not the
    file on disk. The restore means a later service start/reload cannot load a config
    whose reload failed. `Written` stays fired on that failure, so attribution
    conservatively stops trusting its prior record and asks charon (#9511/#9641). It
    does not run on a render or write failure.
  - `Loaded` runs the moment strongSwan has LOADED the config: right after the loaded
    connection set is promoted and before removed or changed SAs are torn down or
    changed live SAs reinitiated (#9511/#10878). It does not run on a failed reload
    (including a recovered partial load, #14589 — the candidate generation did not
    load), and it does run when the apply then returns teardown debt (#6542).
  - The daemon records the loaded config for HA IPsec attribution from these hooks.
    `SetSwanctlForTesting` (`test_seams.go`) installs the swanctl exec double for other
    packages' tests.
- `ApplyGeneration(ipsecCfg, generation string, hooks ApplyHooks) error` — `manager.go`,
  marker in `generation.go` (#9641). `ApplyWithHooks`, and the file it writes ends with an
  inert **generation marker**: `pools { xpf-gen-<generation> { addrs = 192.0.2.1/32 } }`.
  No connection references the pool, so no SA can lease from or negotiate against it, and
  a pool is not a connection. strongSwan 6.0.5 loads and lists it
  (`testdata/swanctl_list_pools_*_9641.*`). `generation` is the 64-hex config digest
  (the daemon passes the configstore digest of the active config it applies). For a
  missing or invalid config-store digest, `ApplyWithHooks`/`Apply` use the SHA-256
  fingerprint of the rendered IPsec config as the marker identity; it is not a full
  configstore generation, so attribution still falls back when no retained generation
  matches. The marker is appended to the render, not rendered inside it, so
  `renderConfig`'s other consumers are unchanged, and the empty-config clear path removes
  the file, so charon then lists no marker. An xpf node's `swanctl --list-pools` therefore
  shows one `xpf-gen-*` pool with no leases; that is expected.
- `LoadedGeneration() (string, error)` — `generation.go`. `swanctl --list-pools --raw`
  (stdout-only seam, `swanctlTimeout`): the generation the single loaded marker names.
  Errors: `ErrNoGenerationMarker` (no xpf-written file loaded, or one from an older xpf),
  `ErrAmbiguousGenerationMarker`, or the exec error when charon cannot be asked. The marker
  is IDENTITY, not proof: `--load-all` is not a transaction, so a partial load can leave
  the pool and the connections at different generations.
- `ListLoadedConns() (LoadedConns, error)`, `LoadedConns`, `(LoadedConns).SANames()`,
  `(LoadedConns).Equal(o) bool` — `list_conns.go`, `generation.go`. What
  `swanctl --list-conns --raw` reports: each loaded connection's children and
  `local_addrs`/`remote_addrs`. `Equal` compares connection names exactly and each list as
  a multiset. An unreachable charon is an error, never an empty set.
- `ExpectedLoadedConns(cfg *config.Config) (LoadedConns, error)` — `generation.go`. What
  charon lists once it has COMPLETELY loaded cfg as xpf renders it, which is the
  validation a marker needs. The candidate renders as a whole: a hard render error is
  returned, and a skipped VPN is excluded. Since #15024 the children of every VPN
  sharing a gateway are unioned under the gateway-named connection. Local addresses are replayed from configuration
  alone (`prepareConfigFromConfig`, `policy_addr.go`, mirroring `PrepareConfig`'s
  configured-address-first resolution). When a rendered connection's local address could
  have come from the kernel (an unconfigured interface address, e.g. DHCP),
  the result is `ErrGenerationUnvalidatable`. Checked against
  real 6.0.5 captures, including a local-address move that keeps every name.
- `ConnectionNamesForVPN(cfg *config.Config) map[string]string`,
  `RenderedVPNSet(cfg *config.Config) map[string]bool` — `policy.go` (#15024).
  name (the gateway name for a named-gateway group, else the VPN name or
  a collision-escaped `inline-`-prefixed name for an inline VPN. Additional
  prefixes are added if needed to avoid an already-claimed connection key,
  including a gateway named `inline-<name>` (#16676/#17731));
  `RenderedVPNSet` is the VPN-keyed set built on it, so selector fences
  count every grouped member. Nil means the render failed (UNKNOWN — fail
  closed).
- `SANameIndex`, `BuildSANameIndex(ipsecCfg) SANameIndex`,
  `(SANameIndex).VPNs(saName) []string`, `(SANameIndex).Collisions() []string`,
  `(SANameIndex).CollisionsFor(ipsecCfg) []string` —
  `policy.go`. The inverse of the render (#9511): every SA name
  `swanctl --list-sas` can report for a config (each rendered connection name and
  each rendered child SA name) mapped to the configured VPNs that render it.
  Since #15024 the connection (IKE SA) name of a grouped VPN is its gateway
  name, indexed to every member VPN; child names are unchanged.
  `CollisionsFor` (#19562) filters out intentional same-gateway-object
  connection sharing (#15024) while still reporting child/child,
  gateway-vs-child, inline-vs-child, and distinct-gateway collisions.
  `ActiveConnectionNames` publishes child names once a connection has children (a
  multi-selector VPN's are `<vpn>-<selector>`), and the connection name only for an
  IKE SA with no child yet, so the HA per-RG attribution maps names back here.
  Eligibility is decided per VPN from the whole-config render's
  membership set (a whole-config render decides grouping): a VPN the
  renderer skips contributes no name (pinned by
  `TestSANameIndexMembership15989`). On a whole-config hard render
  error the index falls back to the pre-fold #9511 per-VPN rule — a
  VPN whose own render fails outright keeps its names as candidates,
  one that skips cleanly contributes nothing (restored in the #15989
  fold). That fallback is untested defensive code: every resolver
  error today is skip-class, so no reachable config triggers it; it
  guards the render's documented future hard-error class, and the
  reachable behavior (successful-render membership) is identical
  with or without it.
  Two VPN names that sanitise alike cannot borrow each other's result
  on the successful path. A name two VPNs render (`a` + selector
  `b-c` and `a-b` + selector `c`; or `blue` + selector `red` and
  `blue-red`) lists both, and the index never picks one.

## Module layout (#1989)

The package is split by responsibility (one responsibility per module);
all files stay in `package ipsec`, so the public API is unchanged.

- `conn_state_9687.go` — durable connection-state persistence across
  xpfd restarts: the loaded set, rendered-content fingerprints and
  teardown / deferred re-initiation debt (`seedFromStateLocked` /
  `persistStateLocked`, `DefaultConnStatePath`).
- `pending_initiate_19884.go` — per-child eager initiation retry debt
  bookkeeping (`pendingInitiateChildNames`, `clearPendingInitiateChildren`,
  `settlePendingInitiateChildren`, #19884), tracked and persisted
  independently of teardown debt.
- `reinitiate_settle.go` — post-reload eager child re-initiation
  (`reinitiateChangedConnections`) with rotation-scoped deferral into
  the shared failover initiate wave (#19273, #20597).
- `failover_deferred_20749.go` — connection-indexed deferred failover
  queue, child-specific active SA evidence, and wave launch-vs-timeout
  classification helpers (#20749, #20753, #20792).
- `crypto.go` — Junos `$9$` pre-shared-key decryption entry point
  (`normalizePSK`, delegating to `config.DecodeJunos9Secret`) and the
  swanctl secret-token rendering helpers. The
  decoder itself lives in pkg/config (#15051) so the same decoding
  applies at compile to routing authentication keys. A `$9$` value
  that decodes to zero bytes (#15990) is malformed there, so the
  render belt skips the VPN instead of emitting `secret = ""`.
- `failover.go` — multi-address IKE gateway initiator backup-peer
  failover (`MultiAddrTargets`, `EvaluatePeerFailover`,
  `ReconcilePeerFailover`, `ConfigurePeerFailover`, `orderRemoteAddrs`,
  #19368). Rotates `remote_addrs` so the active backup peer is first
  (keeping all peers in `remote_addrs` for responder matching and
  `ExpectedLoadedConns` multiset equality) when the current primary
  fails to establish or loses its SA, with bounded backoff and durable
  active-peer persistence in `conn_state_9687.go`.
- `generation.go` — HA generation marker (#9641): the inert
  `xpf-gen-<generation>` pool appended to the render, `LoadedGeneration`,
  `ExpectedLoadedConns` and `LoadedConns.Equal`.
- `ike.go` — IKE/ESP settings resolution + proposal builders
  (`resolveIKESettings`/`resolveESPSettings`/`deriveDPD`/`buildESPProposal`/
  `dhGroupBits`) and the SA-status query + `swanctl --list-sas` output
  parsing (`SAStatus`/`GetSAStatus`/`parseSAOutput` + the line helpers
  `parseIKEHeader`/`parseChildHeader`/`parseEndpointHost`/`parseTrafficLine`,
  `TerminateAllSAs`/`InitiateConnection`/`ActiveConnectionNames`). The parser
  is pinned to captured golden fixtures in `testdata/swanctl_list_sas_*.txt`.
- `list_conns.go` — `swanctl --list-conns --raw` parsing: `LoadedConn` /
  `LoadedConns` (names, children and `local_addrs`/`remote_addrs`) and
  the `--list-pools --raw` parser used by the generation marker.
- `manager.go` — transactional SA-config reconciler: `Manager`
  lifecycle (`New`/`Apply`/`Clear`/`reload`), the removed-connection
  diff + live-SA teardown (`promoteConnNames`/`terminateRemovedConns`,
  #3941; promotion gated on reload success, #4898), and the `swanctl`
  shell-out helper (`runSwanctl`, the `sc` seam, `swanctlTimeout`).
- `policy_addr.go` — runtime address resolution for the render:
  `PrepareConfig` and its interface-address resolvers, the pure
  remote-family hint (`gatewayRemoteFamilyHint`, `matchFamily`),
  `HasDHCPBoundGateway`, and the config-only replay
  `prepareConfigFromConfig` (#9641).
- `policy.go` — swanctl config generation (`renderConfig`/`generateConfig`,
  traffic-selector resolution, value sanitizers, identity formatting,
  `authMethodToSwan`, `xfrmiIfID`).
- `reload_parse_fail_19436.go` — zero-exit whole-file `swanctl --load-all`
  parse/open failure and unexpected-empty-load classification plus
  restore-and-reload rollback recovery (`parseFailureReloadError`,
  `reloadResultWithExpectation19436`,
  `rollbackReloadAfterParseFailure19436`, #19436).
- `test_seams.go` — test-only seams (`SetSwanctlForTesting`); production
  code never calls them.
- `zeroize.go` — factory-reset erasure of the durable connection state
  (`CheckConnStateEmpty` / `EraseConnStateIfEmpty` / `ListCrashTemps`).

## Callers

`pkg/daemon` (lifecycle), `pkg/grpcapi` (show / request commands).

## Dependencies

`config`, `configstore`, `fsatomic`, `ipsecname`, `rendersafe`, `termsafe`
(all `pkg/…`; from `go list`).

## File layout

- Writes `/etc/swanctl/conf.d/xpf.conf` with mode 0600.
- Reloads via `swanctl --load-all`.

## Gotchas

- **Deleting or security-changing a VPN must TERMINATE its live SAs, not just
  reload configuration (#3941/#10878).** `swanctl --load-all` unloads deleted
  connection config but leaves established IKE/child SAs installed. It also
  preserves existing SAs when a surviving connection changes authentication,
  proposals, selectors, endpoints, identities, or lifetimes. Apply fingerprints
  each rendered `connections{}` block together with its corresponding `secrets{}`
  block, so the hash represents effective swanctl settings, not source-map order
  or fields the renderer does not emit. After a successful reload it compares
  names and hashes against the last successfully loaded set: deleted or
  unrenderable connections are torn down, and same-name content changes are
  terminated so stale credentials/selectors cannot keep forwarding. Changed live
  connections are reinitiated through their rendered child names after successful
  termination, forcing fresh authentication with the new settings. If initiation
  fails, Apply returns that error; the new config remains loaded and the stale SA
  stays down.
  Cosmetic-only changes do not flap SAs. If the live-SA query fails, termination
  falls back to an unconditional (idempotent) command, but no immediate
  reinitiation is attempted because the prior live state is unknown. The
  rendered-set and same-name diff paths are covered by `delete_terminate_3941_test.go`,
  `manager_reload_ordering_4898_test.go`, and `terminate_debt_6542_test.go`.
  The locked live-cluster regression is `make cluster-deploy` followed by
  `make test-ipsec-content-change-10878`; it rotates the PSK and narrows a
  same-name selector, then verifies the old SPI and selector are absent from
  `swanctl --list-sas` and `ip xfrm state/policy`.
  The fingerprint lookup anchors each connection header to a line start
  at exactly two spaces (#15180): a VPN named `local`, `remote` or
  `children` must hash its own top-level block, not the nested
  `local {`/`remote {`/`children {` block rendered inside an
  earlier-sorting connection — otherwise its own security changes left
  the fingerprint unchanged (no teardown) and the earlier VPN's edits
  tore it down spuriously. Covered by
  `rendered_section_anchor_15180_test.go`.

- **A FAILED terminate is teardown DEBT, not a log line (#6542/#10878).**

  `promoteConnNames` advances loaded names and fingerprints only after reload
  success. A failed terminate is recorded according to why that connection was
  selected: `pendingTerminate` retries a departed connection only while its name
  remains absent, so re-adding it discharges removal debt; `pendingChanged`
  retries a same-name reauthentication even while the changed connection stays
  loaded. Both debts are unioned rather than overwritten across concurrent
  applies. A later apply lists active SAs, retries stale connections, and clears
  debt silently if an SA disappeared in the meantime. A live-list failure falls
  back to unconditional termination and the next successful listing discharges
  an ambiguous no-match failure. `pendingReinitiate` preserves deferred eager
  starts for changed tunnels affected by an indeterminate teardown until a
  candidate is proven, including across daemon restarts. `Apply`/`Clear` return
  teardown failures so the operator sees degraded IPsec state instead of a
  false success.

  Covered by `terminate_debt_6542_test.go`, the changed-connection regression
  in `delete_terminate_3941_test.go`, and the indeterminate deferred-start
  cases in `charon_down_16853_test.go`.


- **The teardown record survives an xpfd restart (#9687/#10878).** The daemon
  builds a fresh Manager on every start while strongSwan's SAs survive. `New()`
  durably persists loaded names, rendered-content fingerprints, removal debt,
  and changed-connection debt in `DefaultConnStatePath`
  (`/var/lib/xpf/ipsec-conn-state.json`, `conn_state_9687.go`). State is written
  at each promotion and settle; an in-flight teardown is debt until it settles.
  The first successful Apply after restart retries outstanding debt. Legacy
  state files without fingerprints adopt the current rendered baseline without
  forcing every existing tunnel down. Missing, unreadable, or oversized state
  is ignored with a warning, and failed writes are logged rather than failing
  Apply. `NewWithConfigDir` Managers do not persist.
- **The diff keys off the RENDERED set, not the raw VPN name (#5494 —
  FLIPS the prior #3941 name-keyed behavior).** `renderConfig` returns the
  EXACT set of connection names it emitted; `Apply` diffs THAT. A VPN that
  is still present in the config but dropped out of the render as
  UNRENDERABLE on the tolerant persisted / peer-synced load path — an
  unresolvable gateway reference (#2074), a broken ike-policy chain (#2270),
  or a `protocol ah` proposal with no ESP render path (#4298) — is neither
  loaded nor validated by `swanctl --load-all`, yet the reload SUCCEEDS.
  Under the old name-keyed diff its live child SA kept forwarding under
  now-unloaded (stale) selectors/credentials while the apply reported
  convergence — a security fail-open. Such a VPN is now treated as a
  departure and its SA is torn down. This deliberately trades a sliver of
  availability for security: a transiently-unrenderable VPN's SA is torn
  until its config becomes renderable again, but an unrenderable VPN is
  already non-functional for rekey / new-SA establishment, so keeping a
  stale authorized SA is a hole, not a real availability win. The #4898
  reload-success gate is preserved (a FAILED reload still tears nothing —
  the old config is still effective) and #3941 genuine-deletion teardown is
  unchanged. Covered by `unrenderable_terminate_5494_test.go`.
- **`parseSAOutput` is fed STDOUT ALONE, on both of its call paths (#9068).**
  One parser was reached through two different exec channels: `GetSAStatus`
  used a stdout-only buffer with the comment *"the parser needs stdout alone"*,
  while `liveConnNames` — on the security-critical TEARDOWN path — routed
  through `CombinedOutput`, justified in place by *"parseSAOutput ignores any
  unrecognized stderr lines CombinedOutput may fold in"*. That justification
  was asserted and never tested, and it is true for WHOLE stderr lines and
  false in the one direction that matters: a mid-line splice into an IKE header
  renames the connection (`vpn-corp` → `vpn-cowarning`).
  A lost name is a **fail-open**, not a cosmetic error. `terminateRemovedConns`
  iterates `for name := range live`, so an affected connection absent from `live`
  is neither terminated nor recorded as teardown debt — and its stale SA keeps
  forwarding under stale settings with no retry.
  Whether swanctl can splice mid-line on a *successful* listing was never
  established (stdout to a pipe is block-buffered, stderr unbuffered, so it
  needs a large listing plus a concurrent stderr write). `runSwanctlSplit`
  **removes the question rather than answering it**, and both callers now share
  it, so the two cannot drift again. The NON-parsed calls (`--load-all`,
  `--terminate --ike`) deliberately keep `runSwanctl`/`CombinedOutput`: their
  only consumer is an error message, and folding stderr in is what makes it
  useful.
- **SA-status parsing must match the real `swanctl --list-sas` layout
  (#3937).** `GetSAStatus` shells out to `swanctl --list-sas` and feeds the
  stdout to `parseSAOutput`. The real strongSwan output is
  `name: #<id>, <STATE>, IKEv<n>, <spi>_i* <spi>_r`, then indented
  `local/remote '<id>' @ <host>[<port>]` endpoints, a crypto proposal line,
  an `established/rekeying` timing line, then the child SA header
  `name: #<id>, reqid <n>, <STATE>, <MODE>, ESP:<proposal>` with indented
  `in/out <spi>, <bytes> bytes, <packets> packets` counters and bare-CIDR
  `local/remote` traffic selectors. The `@` distinguishes an IKE endpoint
  line from a child traffic-selector line. The parser previously assumed an
  `ipsec statusall`-style layout (`local: A === B`, `local_ts = C`,
  `bytes_in=N`) that swanctl **never emits**, so every SA field but the
  name/state came back blank and `show security ipsec sa` was permanently
  empty even with active tunnels. Golden fixtures captured from real output
  live in `testdata/swanctl_list_sas_*.txt`; edit the parser only alongside a
  fixture so it can't silently drift from reality again.
- **One swanctl connection per IKE gateway (#15024, #19271, #19498).** VPNs
  referencing the same defined gateway render as children of a single
  gateway-named connection (the first sorted member supplies the shared IKE
  parameters; per-child ESP/DF/start/close/DPD/if_id stay per VPN, while
  connection-level `keyingtries = 0` is emitted whenever any surviving
  active member VPN uses `establish-tunnels immediately`, #19272), with one
  `ike-<gateway>` secret holding the gateway's single effective PSK.
  strongSwan's `load_secret` parses `secrets.<id>.secret` as ONE single value
  (never comma-split), matching Junos one-IKE-SA-one-PSK semantics: VPNs
  sharing a gateway whose effective PSKs disagree are rejected at strict
  commit (`IPsecPSKIdentityConflicts` / `validateIPsecResponderIdentityStrict`,
  warning on tolerant load) and skipped as a group by the render belt rather
  than comma-joining secrets. Likewise, because a shared gateway connection
  carries one `local_addrs`, VPNs sharing one named gateway must agree on
  their canonical effective `local-address` (explicit per-VPN override,
  gateway `local-address`, or `external-interface` IP): mismatches are
  rejected at strict commit (`validateIPsecGatewayLocalAddressStrict`, warning
  on tolerant load) and the conflicting sibling is skipped by the render belt
  with a local-address mismatch diagnostic rather than the `#16676`
  name-collision warning (#19498). Two per-VPN connections
  made a peer that runs both VPNs as children of one IKE SA reject the
  second child's traffic selectors (TS_UNACCEPTABLE). Inline
  literal/hostname and empty endpoints keep per-VPN connections — except
  when an inline VPN's name equals a gateway object another VPN references
  (#16676): strict commit rejects that naming, while tolerant rendering
  assigns connection keys config-wide, reserving gateway names before
  prefixing inline names until each key is unique (#17731). Thus a gateway
  named `inline-<name>` cannot collide with the escaped inline VPN `<name>`;
  non-colliding configurations keep their existing names. Child SA names
  are unchanged so `--initiate --child` keeps targeting `<vpn>` /
  `<vpn>-<selector>`, while the IKE SA name in `--list-sas` is now the
  gateway name; the #9624 commit gate shares `ipsecname.ConnectionKeys`
  and `ipsecname.ChildSANames` (#19562) so gateway-vs-child collisions are
  rejected, intentional same-gateway sharing is allowed, and named-gateway
  selector VPNs are not falsely rejected on unrendered VPN names.
- IKE version negotiation supports v1-only, v2-only, or dual (default).
  Aggressive mode is opt-in.
- NAT traversal modes: `disable`, `force`, `enable` (auto-detect).
  `NoNATTraversal` is a legacy flag retained for older configs.
- Traffic selectors are auto-derived from the policy source / destination
  prefixes when not given explicitly. Mixing explicit and derived
  selectors is supported but the explicit set wins.
- **Route-based explicit selector sides (#11422).** When an explicit traffic
  selector leaves either `local-ip` or `remote-ip` empty, `effectiveTrafficSelectors`
  emits the same dual-stack wildcard (`0.0.0.0/0,::/0`) used by the no-selector
  route-based branch on that side. Omitting the setting would make strongSwan
  install its dynamic endpoint `/32` policy, which does not match transit traffic
  routed through the XFRM interface. Policy-based VPNs keep their explicit
  selectors narrow; this default applies only when `bind-interface` creates an
  XFRM interface. The #11422 config gate checks that static destinations routed
  through the tunnel fit the rendered remote-selector union.
- **One `local-ip` / `remote-ip` per traffic-selector (#5692).** Each named
  `traffic-selector` carries exactly ONE `local-ip` and ONE `remote-ip`
  prefix — express multiple prefixes as separate NAMED traffic-selectors
  (`effectiveTrafficSelectors` renders each as its own swanctl SA child).
  Repeated `local-ip` / `remote-ip` leaves under one selector survive the
  hierarchical / load-merge / HA-config-sync parse path (the flat-set commit
  path collapses them last-wins in `SetPath`, matching Junos "set replaces"),
  and the typed compiler (`compiler_ipsec.go`) reads them last-wins too —
  silently dropping every prefix but the last even though each passes the
  #4098 value gate. `validateIPsecTrafficSelectorsStrict`
  (`pkg/config/compiler_ipsec_trafficselector.go`) now REJECTS a duplicate at
  strict commit / commit-check (lenient-warn on load / peer-sync, #1960) so
  the truncation is operator-visible instead of a selector that enforces only
  its last prefix.
- **DPD (dead-peer detection).** A `dead-peer-detection` stanza on an IKE
  gateway is compiled by `parseDeadPeerDetectionNode` (`pkg/config`
  `compiler_ipsec.go`) into `gw.DPDEnable` + mode/interval/threshold, and
  rendered by `deriveDPD` (`pkg/ipsec/ike.go`) into swanctl `dpd_delay`,
  `dpd_timeout`, and `dpd_action`. Every Junos form enables DPD (#3994):
  - a bare `dead-peer-detection;` enables DPD with defaults — 10s delay,
    threshold 5 (→ `dpd_timeout = delay × threshold`), and `dpd_action`
    from the default/optimized mapping (`restart` for a
    `establish-tunnels immediately` tunnel, else `clear`);
  - `interval <n>` tunes `dpd_delay`; `threshold <n>` tunes the retry
    count feeding `dpd_timeout`;
  - the mode keyword maps to `dpd_action`: `always-send` → `restart`,
    `optimized` → `clear`/`restart`, `probe-idle-tunnel` → `trap`/`restart`.
  Tolerant loads clamp parsed intervals and thresholds to the schema bounds
  (1..3600 seconds and 1..100 probes) before calculating `dpd_timeout`;
  `deriveDPD` also caps values from direct/pre-fix configs.

  `threshold` is IKEv1-only in effect (#15025): strongSwan honours
  `dpd_timeout` for IKEv1 only (its own swanctl.conf documents it so),
  while on IKEv2 a dead peer is declared only after charon's global
  retransmission budget (retransmit_timeout/base/tries) is exhausted,
  regardless of interval × threshold. The renderer still emits
  `dpd_timeout` (IKEv1 peers use it), and `pkg/config`
  (`appendDPDThresholdIKEv2AdvisoryLocked`) warns at commit when a
  gateway with an explicit `threshold` can negotiate IKEv2 (no
  `version` pin — the dual default initiates IKEv2 — or `v2-only`).
  A `v1-only` gateway and a gateway with no explicit `threshold` stay
  silent; the advisory is suppressed on tolerant load / peer-sync.

  `DPDEnable` is the single source of truth for "is DPD on"; the mode
  string only carries the explicit keyword. Before #3994 the enable check
  was `DeadPeerDetect != ""`, so a bare statement was read as DISABLED and
  an interval-only / threshold-only stanza captured the sub-field name as a
  bogus mode.

- **IKE/ESP lifetime-seconds (#10882).** Junos sets an upper bound of 86400
  seconds; the schema continues to require a positive integer. Strict commits
  reject values above the bound; tolerant loads warn and cap an over-limit
  lifetime at 86400 seconds, and the renderer also caps direct or pre-fix
  configs before emitting `rekey_time`.
- **ESP proposal lifetime agreement (#11690).** swanctl emits one
  child-level `rekey_time` for the whole `esp_proposals` list, so every
  proposal in an IPsec policy must agree on `lifetime-seconds`. Strict
  commits reject divergence; tolerant loads warn, and the render belt
  compares only proposals that survive normal ESP filtering before
  skipping a VPN with conflicting survivor lifetimes.
- XFRM interface ID is derived from the bind-interface name via
  `xfrmiIfID()`. The same name → same numeric ID across reboots — don't
  rename a bind interface without expecting a reset of the SAs that ride
  it.
- **Invalid route-based bind-interface (#10681).** A non-empty
  `bind-interface` that resolves to if_id 0 is warned about by the lenient
  config gate (#5297), but the renderer skips that VPN and its secret. Without
  the render belt, swanctl would load the emitted connection/CHILD SA without
  `if_id_in` / `if_id_out` — a live if_id-less SA under the false
  "carries no traffic" diagnostic. An empty bind-interface remains distinct
  (#10638); policy-based connections with no bind-interface do not trigger this
  bind-interface skip.
- **IPsec (Phase 2) reference chain (#2073, #4117, #9919 F-090).** The
  vpn→policy→proposal chain (`vpn.IPsecPolicy` naming a policy or, legacy
  form, a proposal directly; the policy's `proposals` reference or, when
  omitted, a proposal named after the policy) is validated at commit /
  commit-check by `pkg/config`
  `validateIPsecPolicyProposalReferencesStrict`. A dangling chain is
  **hard-rejected** at commit. On the tolerant load / peer-sync paths the
  commit check is downgraded to a warning (an already-persisted or
  peer-synced config still boots), and `resolveESPSettings` returns the
  `errESPChainUnresolved` sentinel so `renderConfig` SKIPS the VPN — never
  a substituted suite. A VPN that names **no** `ipsec-policy` at all
  (`vpn.IPsecPolicy == ""`) legitimately gets `esp_proposals = default`
  — the operator made no crypto choice, so strongSwan's built-in suite is
  their explicit choice. This is the ONLY path that emits `default`.
  History: the dangling chain first fell through to `default` (silently
  dropping PFS, #2073), then rendered a conservative fixed
  `aes256-sha256[-modp]` suite (#4117, which chose the fallback over the
  IKE-style skip to avoid a PFS/no-PFS availability asymmetry). #9919
  retires the fallback for the IKE-parity skip: a fabricated suite
  contradicts the #4298 never-fabricate principle and is invisible on the
  status surface (only a journal line), while a skip tears the stale SA
  down loudly via the rendered-set diff (#5494).
- **Unusable DH groups (#9919 F-161).** An unparseable `dh-group` / `keys`
  token, or a numeric group the renderer cannot spell, is hard-rejected at
  commit (`validateIPsecDHGroupsStrict`) and warns on the tolerant path.
  The renderer judges only the EFFECTIVE group (policy PFS overrides each
  proposal's dh-group) and drops bad-DH entries from multi-proposal lists
  (#3904 ANY-semantics); a VPN with nothing renderable left is SKIPPED
  (`errDHGroupUnresolved`) rather than negotiate with a silently-dropped
  modp term or a charon-refused empty keyword.
- **Missing IKE `dh-group` (#14588, Y09-01).** An IKE proposal with NO
  `dh-group` at all rendered `proposals = aes256-sha256` — no
  key-exchange method — which strongSwan refuses ("invalid value for:
  proposals, config discarded, loaded 0 of 1"), discarding every
  connection in the file. Strict commit now rejects an IKE proposal
  referenced by a rendered VPN with no `dh-group`
  (`validateIPsecIkeDHGroupsPresentStrict`, message names `dh-group`);
  the tolerant path warns (`lenientIKEProposalMissingDH`) and
  `resolveIKESettings` skips the VPN via `errDHGroupUnresolved`, so a
  lenient-loaded copy keeps its healthy VPNs loadable. ESP proposals
  with no `dh-group` remain valid no-PFS suites.
- **Rekey jitter (#9919 F-163).** `rekey_time` is emitted WITHOUT
  `rand_time`, so strongSwan's default jitter (rand_time = over_time = 10%
  of rekey_time) applies and co-timed tunnels do not rekey together.
- **DH-group keyword rendering (#2392).** Every IKE/ESP proposal builder
  (`buildIKEProposalFromIKE`, `buildIKEProposal`, `buildESPProposal`)
  renders the Diffie-Hellman group suffix through the single `formatDHGroup`
  helper (now `config.DHGroupKeyword`, #8597 — the same map the commit gate
  accepts against, so gate and renderer cannot disagree). It emits the
  canonical swanctl proposal keyword: `modp<bits>` for the MODP groups
  (1/2/5/14/15/16 and the MODP-with-subgroup variants 22/23/24), and the
  elliptic-curve spellings for the EC groups — group **19 → `ecp256`**,
  **20 → `ecp384`**, **21 → `ecp521`**, 25 → `ecp192`, 26 → `ecp224`, the
  brainpool groups 27→`ecp224bp`/28→`ecp256bp`/29→`ecp384bp`/30→`ecp512bp`,
  and the Montgomery curves 31 → `curve25519`, 32 → `curve448`. Before the
  helper, every site formatted the suffix as `modp<dhGroupBits>`, so an EC
  group emitted the strongSwan-invalid tokens `modp256`/`modp384` and
  swanctl rejected the whole proposal (the tunnel failed to load). An
  unlisted group renders the empty string (no fall-through since #8597),
  which the #9919 resolvers refuse before it reaches a proposal. Spellings
  come straight from strongSwan's `proposal_keywords_static.txt` /
  `diffie_hellman_group_names`. Live swanctl load-verification of an EC
  tunnel is lab-bound; the `pkg/ipsec` swanctl-render tests are the gate.
- **Gateway reference resolution / `remote_addrs` (#2074, #14590).** A VPN's
  `ike gateway <name>` either names a defined `security ike gateway`
  object (whose `address` becomes `remote_addrs`, or whose `dynamic` /
  `dynamic hostname <fqdn>` becomes responder-only `remote_addrs = %any`
  with remote `id = "@<fqdn>"`)
  or, in the legacy inline shape, IS the peer endpoint directly (a
  literal IP or a dotted hostname/FQDN). The invariant is: **a bare
  gateway config-object NAME never reaches swanctl `remote_addrs`** — a
  config-object name strongSwan cannot use would DNS-resolve forever and
  the IKE SA would never come up (a silently-dead tunnel).
  - **Commit-time rejection** (`validateIPsecGatewayReferencesStrict`,
    `pkg/config/compiler_ipsec.go`, run from the strict-validator chain
    in `compileExpanded`): a VPN that references an undefined gateway, or
    a gateway object committed with neither `address` nor `dynamic
    hostname`, fails `commit` / `commit check`. On the tolerant load /
    peer-sync paths the same check is downgraded to a warning
    (`lenientIPsecGatewayRefs`) so a config persisted by an older binary
    or synced from a peer still boots.
  - **Render belt** (`resolveRemoteAddr`, `policy.go`): for any path that
    reaches render without passing local commit (HA sync / direct
    construction), an unrenderable VPN is SKIPPED (logged via
    `slog.Warn`) — its connection and secret are omitted — rather than
    leaking the name or aborting the whole file. Healthy VPNs always
    render, so one bad reference never zeroes healthy tunnels.
  - **Rule-A limitation:** an inline gateway hostname must be dotted
    (FQDN-like). A bare single-label inline hostname (e.g. `vpnpeer`,
    even if resolvable via the system resolver) is rejected so a typo'd
    single-label gateway name is caught. Migration: define a proper
    gateway — `set security ike gateway <name> address <ip>` (or
    `dynamic hostname <fqdn>`). The shared accept predicate is
    `config.IsUsableIPsecEndpoint`.
- **Local-address family selection (#2757, #14590).** When a gateway has
  no explicit `local-address` but does name an `external-interface`,
  `PrepareConfig` derives `local_addrs` from the interface's address. For
  a gateway with a literal `address`, the chosen family must match that
  address's family — otherwise the IKE SA is sourced from the wrong
  family and never establishes.
  - **Family hint** (`gatewayRemoteFamilyHint`, `policy_addr.go`): a
    gateway with a literal `address` takes that IP's family. A
    **dynamic-hostname** gateway is responder-only (#14590): `dynamic
    hostname <fqdn>` is the IKE identity the peer presents (rendered as
    remote `id = "@<fqdn>"` with `remote_addrs = %any`), never a DNS dial
    target, so there is no remote family to match and **no DNS lookup**
    runs on the synchronous commit/apply path. The hint is
    family-agnostic (0), except that a bare IP literal in the identity
    slot still classifies directly. A peer that should be dialed by name
    is expressed with gateway `address <fqdn>`, whose family is taken
    from the literal when it is an IP.
  - **Family-matched selection** (`resolveInterfaceAddress`): the local
    address is constrained to the hinted family. If the interface is
    single-stack in the OTHER family, selection falls back to
    family-agnostic. If neither family yields an address, the render belt
    skips the VPN with a warning naming its `external-interface` (#11689);
    it never omits `local_addrs` and binds every local interface.
  - **IPv6 link-local local binds (#2885):** the candidate filter
    `matchFamily` (`policy_addr.go`) admits an IPv6 link-local unicast source
    (`fe80::/10`) when the gateway family hint is IPv6 (family 6). The
    earlier `IsGlobalUnicast()` gate rejected link-local outright, so an
    IPsec local-bind on a point-to-point / link-local IPv6 link could never
    source from `fe80::` — the documented dynamic-routing local-source over
    such links was unreachable. Link-local is admitted ONLY under an explicit
    family-6 hint: it is excluded from family-4 selection (and IPv4
    link-local `169.254.0.0/16` is never a usable source) and from
    family-agnostic (hint 0) selection, so it never wins implicitly over a
    global address on a dual-stack interface. Multicast, unspecified, and
    loopback stay excluded for every family.
    - **Global wins, order-independent** (`selectFamilyAddress`): family-6
      selection feeds a first-match loop over candidates (config order in
      `selectUnitAddress`; kernel enumeration order in
      `resolveKernelInterfaceAddress`). To keep a global address from losing
      to a link-local one that merely happens to be enumerated first,
      family-6 selection scans twice — pass 1 admits only global-unicast
      addresses, and a link-local is accepted only if NO global is present.
      The common case (kernel lists globals first, configs carry no SLAAC
      `fe80::`) was already safe, but enumeration order is not guaranteed,
      so the preference is made explicit rather than relied upon. Family-4
      and family-agnostic selection need only one pass (link-local is never
      admitted by `matchFamily` there).
    - **Zone-qualified link-local source** (`zoneQualify`): a bare
      `local_addrs = fe80::1` is ambiguous to strongSwan / the kernel when
      more than one interface carries an `fe80::` address. When the selected
      source is link-local, the resolver appends the IPv6 zone
      (`%<iface>`) — e.g. `fe80::1%ge-0-0-3` — using the kernel interface
      name it already has in scope (the looked-up interface name for the
      kernel path; see the reth note below for the configured path).
      Global and IPv4 sources are emitted bare; an address already carrying
      a zone is left unchanged.
    - **The zone must name a KERNEL netdev, so reth is resolved (#9137).**
      The configured path derived the zone as `config.LinuxIfName(base)`,
      which for `external-interface reth0.0` yields `reth0` — and under
      bondless RETH, the shipped HA model, `reth0` is not a kernel device
      at all: xpfd programs the VRRP VIP and virtual MAC on the PHYSICAL
      member and creates no reth netdev (`pkg/dataplane/compiler_iface.go`
      skips reth for the same reason). charon could not
      `if_nametoindex("reth0")`, so the IKE SA never bound and the tunnel
      never established, from a config that commits clean. The zone is now
      `config.LinuxIfName(cfg.ResolveReth(base))`, which also makes the
      function agree with its own sibling — the kernel-lookup fallback in
      `resolveInterfaceAddressFamily` has resolved reth since it was
      written, so the asymmetry lived inside one function pair. `ResolveReth`
      returns a non-reth ref unchanged, so nothing else moves. The result is
      guarded against being EMPTY: a member carrying `RedundantParent` but no
      `Name` makes `RethToPhysical` map `reth0` to `""`, and an unqualified
      `fe80::` is strictly worse than a wrongly-qualified one — it loses the
      #2885 disambiguation entirely.
      The real bound on the defect is `selectFamilyAddress` being global-wins:
      the link-local branch is only reached when the reth unit has no global
      IPv6 address.
- **Runtime re-bind on interface IP change (#2884).** A gateway with an
  `external-interface` and no explicit `local-address` resolves
  `local_addrs` from the interface's CURRENT address at `PrepareConfig`
  time. When that interface is DHCP-managed, its address can change at
  runtime (lease renew to a new address, flap). `PrepareConfig` is
  re-resolution-safe — it re-reads the live address every call — but
  something has to RE-RUN it on the lease change, or swanctl keeps the
  stale bind and the tunnel cannot re-establish until the next commit.
  - The DHCP lease-change callback (`onDHCPAddressChange`,
    `pkg/daemon/daemon_dhcp.go`) drives this. A lease change on a
    DATAPLANE-facing interface already triggers a full `applyConfig`,
    whose step 6 re-renders IPsec. A lease change on a MANAGEMENT-only
    interface skips the full recompile, so that branch now calls
    `managementOnlyLeaseRefresh` → `reapplyIPsecLocked`, which re-renders + reloads swanctl
    directly.
  - **Scoping** (`HasDHCPBoundGateway`, `policy_addr.go`): the management-only
    re-render fires only when some gateway is actually lease-dependent —
    `external-interface` set, no explicit `local-address`, and the
    referenced unit is DHCP/DHCPv6-managed. A lease refresh on a
    management interface no IPsec gateway uses is a no-op, so an unrelated
    renew never churns swanctl or resets live SAs. The re-render runs
    under the daemon's apply semaphore to serialize with a concurrent
    commit's IPsec apply.
  - Non-DHCP runtime address changes (e.g. a manual VIP move on a static
    interface) still rely on a commit/boot re-render; only DHCP lease
    changes have a runtime hook today.
  - **Recoverable + visible rebind failure (#4899).** The management-only
    `managementOnlyLeaseRefresh` → `reapplyIPsecLocked` re-render is best-effort with respect to
    lease processing (a swanctl failure must never block or fail DHCP
    handling), but its reload error is NO LONGER dropped as a bare
    `slog.Warn`. Before #4899 a failed `swanctl --load-all` on this path
    left strongSwan binding the STALE lease address — the tunnel could not
    re-establish and the operator had no signal and no recovery.
    - **Recoverable:** on failure the daemon raises an
      `ipsecRebindPending` flag and arms a single-flight retry loop
      (`ipsecRebindRetryLoop`, `pkg/daemon/daemon_ipsec_rebind.go`) that
      re-runs the re-render+reload on a slow cadence
      (`ipsecRebindRetryInterval`, 30s) until it converges, then clears the
      flag and disarms. It mirrors the probe-pin retry idiom (#1895,
      `probePinRetryLoop`). The loop re-renders against the LIVE active
      config (`d.store.ActiveConfig`), so a commit that removes the VPN or
      the DHCP binding converges the loop instead of resurrecting deleted
      config. Both the apply and the pending-flag update run under the apply
      semaphore, so the pending state always reflects the last completed
      apply (no lost-failure race against a concurrent commit's IPsec
      apply).
    - **Visible:** while pending, the `xpf_ipsec_rebind_pending` Prometheus
      gauge reads 1 (surfaced via `Daemon.IPsecRebindPending` →
      `api.Config.IPsecRebindPendingFn`), mirroring the
      `xpf_frr_reload_degraded` degraded-state gauge (#1880). It clears to 0
      once swanctl `local_addrs` reconverge on the current lease.
    - This is the DHCP-lease-change best-effort caller ONLY. The
      commit-path IPsec apply already fail-closes the commit on an
      `ipsec.Apply` error (#4433) and is unchanged.
- **IKE policy chain → proposal cross-reference (#2270).** A gateway's
  `ike-policy` reference walks gateway → `ike-policy` → `ike-proposal`
  (`resolveIKESettings`, `ike.go`). When that chain breaks — the
  `ike-policy` is undefined, or its `proposals` reference dangles —
  `resolveIKESettings` previously returned an EMPTY proposal string with a
  nil error, and `renderConfig` (which guards the line with
  `if ikeProposals != ""`) emitted the connection block with NO
  `proposals =` line. strongSwan then negotiated phase-1 with its
  compiled-in default proposal set instead of the configured/required
  crypto — a silent security-posture downgrade, the Phase-1 analogue of the
  #2073 ESP gap.
  - **Fail-closed resolution** (`resolveIKESettings`): the intentional
    no-policy case (gateway with no `ike-policy`) still returns an empty
    proposal with a nil error (strongSwan's default set is the operator's
    explicit choice). A gateway that DOES name an `ike-policy` whose chain
    cannot resolve now returns the `errIKEChainUnresolved` sentinel instead
    of an empty proposal. The legacy direct-proposal fallback (an
    `ike-policy` value that is itself the name of a defined Phase-2
    proposal, rendered via `buildIKEProposal`) is still accepted.
  - **Commit-time rejection** (`validateIKEPolicyChainReferencesStrict`,
    `pkg/config/compiler_validate_strict.go`, run from the strict-validator
    chain in `compileExpanded`): a VPN whose gateway names an undefined
    `ike-policy`, an `ike-policy` whose `proposals` reference dangles, or an
    `ike-policy` defined with no `proposals` leaf at all, fails `commit` /
    `commit check`. The diagnostics name the offending object precisely
    (#2279): the gateway message is stanza-agnostic ("under `security ike`
    or `security ipsec`", since both stanzas populate the same gateway map),
    and the missing-`proposals`-leaf case reports "has no proposals
    configured" rather than a misleading `undefined ike-proposal ""`.
    Only gateways actually referenced by a
    VPN are validated (an orphan never reaches render, matching Junos). On
    the tolerant load / peer-sync paths the same check is downgraded to a
    warning (`lenientIKEPolicyChainRef`) so a config persisted by an older
    binary or synced from a peer still boots (#1960 no-brick).
  - **Render belt** (`renderConfig`, `policy.go`): for any path that
    reaches render without passing local commit (HA sync / direct
    construction / pre-fix persisted config), a VPN whose IKE chain does
    not resolve is SKIPPED (logged via `slog.Warn`) — its connection and
    secret are omitted — rather than emitting a proposal-less connection.
    Healthy VPNs always render, so one bad reference never zeroes a healthy
    tunnel. An unsupported auth-method token is also logged and skips only that
    VPN (`errProposalUnresolved`); a malformed Junos `$9$` PSK (including one
    that decodes to zero bytes, #15990) similarly omits
    both its connection and secret instead of aborting the entire render.
- **Predefined proposal-set expansion (#4297, fable-167 V-1).** Junos
  `security ike policy P proposal-set <set>` and the `security ipsec policy`
  equivalent are the standard vSRX shorthand for "use a Juniper-curated
  proposal set instead of hand-defining proposals". The keyword used to be
  silently dropped (unknown compiler-switch key), so the policy carried no
  resolvable proposal and the tunnel could not be built (the IPsec side
  hard-rejected with "no resolvable ipsec proposal"; the IKE side left the
  chain unresolved). The compiler now expands each set into concrete
  synthetic proposals — `expandIKEProposalSets` / `expandIPsecProposalSets`
  in `pkg/config/compiler_ipsec_proposalset.go`, run after the proposal and
  policy maps are built — and points the policy's `Proposals` list at them,
  so the whole downstream (strict cross-ref validators + the renderer here)
  works unchanged. The expansion table is the single source of truth and
  uses Junos algorithm spellings that `buildIKEProposalFromIKE` /
  `buildESPProposal` normalize. Members follow Juniper's published tables:
  `basic` / `compatible` / `standard` are the legacy DES/3DES/SHA1/MD5 sets
  (`basic` is DH group 1 in Phase-1, `compatible`/`standard` are DH group 2
  — weak by modern standards and possibly not loaded in a hardened
  strongSwan, but expanded faithfully because the operator asked for the
  legacy set); on the ESP side `standard` is Junos's group-2 PFS set
  (g2-esp-3des / g2-esp-aes128), so its members carry DH group 2 and render
  `-modp1024`, while `basic`/`compatible` carry no PFS — a Junos peer's PFS
  child rekey otherwise fails NO_PROPOSAL_CHOSEN (#15026);
  `suiteb-gcm-128` / `suiteb-gcm-256` are RFC 6379
  Suite-B (AES-GCM + ECDSA + ECP group 19/20). An explicit `proposals` list
  wins (proposal-set only fills an empty list); an unknown set keyword is
  rejected by the schema enum at commit. The crypto is an explicit, tested
  table, never a hidden default substitution.
- **AH (`protocol ah`) is rejected, never faked as ESP (#4298, fable-167
  V-2, SECURITY).** A `security ipsec proposal P protocol ah` selects
  Authentication Header (integrity only, no encryption; swanctl expresses it
  via `ah_proposals`). xpf has no AH render path — `buildESPProposal`
  ignores the protocol and defaults empty encryption to `aes256`, and
  `renderConfig` always emits `esp_proposals` — so a `protocol ah` proposal
  used to render as ESP with a fabricated cipher (the operator asked for AH
  and silently got ESP-with-made-up-crypto, a misrepresentation). The
  commit-time gate `validateIPsecProposalProtocolStrict`
  (`pkg/config/compiler_validate_strict.go`) hard-rejects `protocol ah` with
  a clear "use `protocol esp`" message; the render belt `vpnUsesAHProposal`
  (`ike.go`) makes `renderConfig` SKIP any VPN whose ipsec-policy resolves to
  an AH proposal (tolerant-boot path) rather than emit the fabricated ESP
  tunnel. Full AH support (`ah_proposals`) is a possible follow-up; the
  invariant is: **never substitute ESP for AH silently.**
- **`vpn-monitor` accepted-but-not-enforced (#4299, fable-167 V-3).**
  `security ipsec vpn V vpn-monitor { source-interface; destination-ip;
  optimized; }` drives ICMP-probe tunnel liveness + st0 interface-state
  coupling. xpf implements neither; the stanza used to be silently dropped.
  It is now typed + captured (`compileIPsec`) and `ValidateConfig` emits an
  accepted-only advisory (mirroring the #2078/#4231 doctrine) pointing the
  operator at IKE-layer `dead-peer-detection` for peer liveness. Full
  probe-driven monitoring is a follow-up.
- **Manual-key SA rejected (#4300, fable-167 V-4).** `security ipsec vpn V
  manual { ... }` configures a manual-key SA (no IKE). xpf negotiates all
  SAs via IKE; the block used to be dropped silently, leaving a VPN that
  committed OK but forwarded nothing (a silent dead tunnel).
  `validateIPsecManualKeyStrict` now hard-rejects it at commit with a "use
  an IKE-negotiated VPN" message (lenient warn on load — the block was
  already inert).
- **VPN names must be display-safe (#9623).** A VPN name reaches strongSwan
  raw: it is the connection name, the child name of a VPN with no traffic
  selector, and the prefix of every other child. But `GetSAStatus`
  display-sanitizes every `SAStatus` field (#6584). For a name with a C1
  control, a line or paragraph separator, or invalid UTF-8,
  `ActiveConnectionNames` therefore published, and `TerminateAllSAs`
  terminated, a different string than the one swanctl knows, so HA failover
  never re-initiated that tunnel. `validateIPsecSANamesDisplaySafeStrict`
  (`pkg/config`) now hard-rejects such a name at commit, with a lenient warning
  on load. `termsafe.DisplaySafe` is exactly the condition under which the two
  spellings agree. Traffic-selector names cannot diverge, because
  `sanitizeChildName` maps them to `[A-Za-z0-9._-]`. `terminateIKENames` is
  `TerminateAllSAs`' name selection, split out like `activeSANames` so the whole
  path can be driven from parsed `--list-sas` output.
- **`establish-tunnels` enum validated (#4301, fable-167 V-5).** The leaf
  was untyped, so a typo (`on-tarffic`) or a newer value stored verbatim and
  silently changed transports. It is now
  `ValidateEnum([immediately, on-traffic, responder-only])` in
  `setSchema` — a typo fails closed at commit.
- **Unset `establish-tunnels` defaults to on-traffic (#14592).** Junos:
  "If this configuration is not specified, IKE is activated only when
  data traffic flows" — on-traffic is the default behavior. The renderer
  used to emit no `start_action` for an unset mode, so two peers at the
  Junos default never initiated: no SA, no error, green commit. An unset
  mode now renders the child `start_action = trap` exactly as explicit
  `on-traffic` does, except on a responder-only gateway (below), where
  unset still emits nothing.
- **Responder-only gateways never initiate (#11688).** With
  `remote_addrs = %any`, neither `establish-tunnels immediately` nor
  `establish-tunnels on-traffic` (nor the #14592 unset default) may
  create a child `start_action`, child `close_action`, or connection
  `keyingtries`: `start` has no fixed peer to dial, and
  `trap` would initiate when traffic arrives.
  DPD always renders `dpd_action = clear` for a responder-only gateway, so a
  dead SA is cleared without restarting an outbound exchange.
- **`establish-tunnels immediately` recovery (#19272).** strongSwan
  defaults to `keyingtries = 1` (one retransmission sequence, ~165 s)
  and `close_action = none`, so bare `start_action = start` left an
  always-on tunnel permanently down after an initial peer/WAN outage
  exceeding one sequence, a staggered boot, a peer-side DELETE, or an
  HA takeover without SA sync. On non-responder-only gateways,
  `establish-tunnels immediately` now emits connection-level
  `keyingtries = 0` (retry indefinitely across initial connect and
  restarts), child-level `start_action = trap|start` (immediate
  initiation plus a kernel trap policy backstop), and child-level
  `close_action = start` (immediate re-initiation on peer-side DELETE
  without waiting for outbound traffic; local `swanctl --terminate`
  does not trigger `close_action`). In `#15024` gateway-grouped
  connections, `keyingtries = 0` is emitted whenever ANY surviving
  member VPN is `immediately` (independent of sort order), while
  sibling `on-traffic` / `responder-only` children keep their own
  `start_action` (`trap` / absent) and omit `close_action`. Pure
  `on-traffic`, unset default, and `responder-only` connections render
  unchanged.
  **HA cluster RG-ownership passive mode (#19272).** In HA cluster mode,
  `ApplyHooks.PassiveVPNs` marks configured VPNs whose redundancy group is
  currently NOT owned by this node (`passiveIPsecVPNs` in `pkg/daemon`).
  Passive VPNs still render their connection, children, selectors,
  proposals, and secrets (preserving `ExpectedLoadedConns` and
  `BuildSANameIndex` parity), while omitting `start_action`, `close_action`,
  and connection `keyingtries = 0`, forcing `dpd_action = clear`, and
  skipping eager re-initiation in `reinitiateChangedConnections`. RG
  promotion and demotion edges asynchronously reconcile swanctl via
  `reconcileClusterIPsecNow()` (serialized on `ipsecApplyMu`, never taking
  `applySem`): demotion unloads kernel XFRM trap policies and recovery
  directives before `terminateDemotedRGIPsecSAs`; promotion restores active
  recovery directives under the same configstore generation without tearing
  down the freshly-initiated SA.
  Upgrade note: `renderedConnectionHashes` changes once on
  upgrade for `immediately` connections so `Apply` re-establishes them
  under the new recovery policy.
- **Multi-address IKE gateway initiator backup-peer failover (#19368).**
  strongSwan's `connections.<conn>.remote_addrs = A,B` matches all listed
  peers as responder, but as initiator charon dials ONLY the first
  address (`A`) and never falls back to `B`. For active, initiator-capable
  multi-address connections (`len(dialableRemoteAddrs) >= 2`, excluding
  single-address, responder-only, `establish-tunnels responder-only`, and
  HA-standby `PassiveVPNs`), `pkg/ipsec/failover.go` and the daemon's
  single-flight `ipsecPeerFailoverLoop` (`pkg/daemon/ipsec_peer_failover.go`,
  serialized on `ipsecApplyMu`) monitor live SA state via `swanctl
  --list-sas`:
  - Healthy `ESTABLISHED`/`INSTALLED`/`REKEYING` SAs never rotate (no
    premature preemption of an active backup tunnel) and idle
    `on-traffic` connections with no dial attempt never rotate.
  - When a `CONNECTING` dial attempt stalls past `DefaultPeerFailoverTimeout`
    (15 s, or disappears without establishing, or an active
    `establish-tunnels immediately` gateway has no SA past the dwell
    window), `ReconcilePeerFailover` rotates `remote_addrs` cyclically so
    the next backup peer is first (`B,A`), keeps every peer in
    `remote_addrs` for responder matching and `ExpectedLoadedConns`
    multiset equality, applies through `ApplyGeneration` (terminating any
    stuck `CONNECTING` SA and re-initiating the backup peer), and backs
    off exponentially up to 120 s once all peers fail.
  - The active peer preference is persisted in `conn_state_9687.go`
    (`active_remote_peers`, pruned on removal/`Clear` and verified empty
    by `CheckConnStateEmpty`) so unrelated commits and `xpfd` restarts
    preserve the failed-over order without flapping a healthy backup SA.
    A rolled-back reload restores the prior active peer mapping.
  - Note on IKEv2 PSK initiator identity: because `#15766` omits the
    single-valued `remote.id` on multi-address gateways with no explicit
    `remote-identity` and `#16708` scopes PSKs by peer selectors only,
    strongSwan's IKEv2 `psk_authenticator` requires a configured
    `remote-identity` (or `pubkey` certificate auth) for multi-address
    IKEv2 initiator `IKE_AUTH` to select the PSK (live-measured on
    strongSwan 6.0.4, `docs/log/19368.md`).
- **Post-change reinitiation honours initiation intent and re-initiates all
  eager gateway siblings (#14140, #19273).**
  `reinitiateChangedConnections` reinitiates a changed+terminated
  connection only when its NEW rendered policy would itself eagerly
  initiate —
  `establish-tunnels immediately` on a non-responder-only gateway (the
  `start_action = trap|start` arm, #19272, resolved through
  `resolveRemoteAddr` so a legacy inline endpoint counts and a
  responder-only gateway does not). Because `terminateRemovedConns` tears
  down a `#15024` gateway-grouped connection whole (`swanctl --terminate
  --ike <gateway> --force`), destroying every member VPN's child SAs,
  `reinitiateChangedConnections` deduplicates per child name rather than
  per gateway connection (#19273) so EVERY surviving active eager member
  VPN's children on that gateway are re-initiated once each across
  full-load, partial-load (#15129), and deferred-reinitiate (#17882)
  settlement paths (and a single child's initiate error never skips
  remaining sibling children). `on-traffic` (trap), the #14592 unset
  default (also trap), `responder-only`, responder-only-gateway,
  HA-passive (`ApplyHooks.PassiveVPNs`), and render-skipped (#10681,
  #15989, #19271) VPNs are never eagerly initiated: the peer or the first
  matching packet re-establishes non-eager tunnels under the new settings,
  as on a fresh load, and an unrelated config change no longer fails Apply
  on a `swanctl --initiate` against `%any`. The HA failover path
  (`reinitiateIPsecSAs`) is a separate, explicitly operator-driven
  re-initiation and is unchanged.
- **Two VPNs may not render the same SA name (#9624, #19562).** The renderer
  keeps child names unique only within one VPN (#5122). Across VPNs, several
  ordinary-looking configs collide:
  - VPN `a` with selector `b-c` and VPN `a-b` with selector `c` both render
    child `a-b-c`;
  - VPN `blue` with selector `red` renders child `blue-red`, which VPN
    `blue-red` also uses as its child;
  - gateway `hq-dc` (VPN `dc1`) renders connection `hq-dc`, while VPN `hq`
    with selector `dc` (gateway `gw-hq`) renders child `hq-dc` (#19562).

  `swanctl --initiate --child` and `swanctl --list-sas` identify SAs by name
  alone, so HA failover could neither re-initiate nor sweep an ambiguous
  cross-RG SA name, and name-based terminate could kill the wrong IKE SA.
  `validateIPsecSANameCollisionsStrict` (`pkg/config`) rejects such a config
  at commit (naming the VPNs and the SA name), with a lenient warning on load.
  Two VPNs intentionally sharing the same defined gateway object (#15024)
  share one IKE connection and one RG and are NOT rejected unless a VPN also
  renders that name as a child SA; named-gateway VPNs with traffic selectors
  do not render their bare VPN name and are not falsely rejected on it
  (#19562). The canonical connection-key and child-name derivations live in
  `pkg/ipsecname` (`ConnectionKeys`, `ChildSANames`) and
  `config.IPsecConfig.SANameOwnership`, shared by both the gate and this
  renderer (`gatewayKeysFor`, `effectiveTrafficSelectors`).
  `TestSANameDerivationMatchesTheRenderIndex9624` pins the gate to
  `BuildSANameIndex` and `CollisionsFor` across both inline and named-gateway
  configurations.
- **AES-GCM IKE PRF + ICV-suffix canonicalization (#2125).** The
  load-bearing fix: a strongSwan IKEv2 AEAD (AES-GCM) proposal MUST
  name a PRF explicitly — an AEAD cipher carries no integrity algorithm
  for strongSwan to derive a PRF from — so a GCM IKE (Phase 1) proposal
  with no PRF is incomplete and the IKE SA fails to negotiate (a
  silently-dead tunnel while the commit succeeds). The IKE builders now
  append a PRF for GCM (`aes256gcm16-prfsha256-modp2048`); the PRF
  mirrors the proposal's auth algorithm when set, defaulting to
  `prfsha256`. ESP children take NO PRF (and no separate integrity alg —
  GCM carries its own ICV). Separately, `normalizeEncAlg` (`ike.go`)
  canonicalizes the Junos-native GCM names
  (`aes-128-gcm`/`aes-192-gcm`/`aes-256-gcm`) to the explicit
  16-octet-ICV swanctl tokens (`aes128gcm16`/`aes192gcm16`/`aes256gcm16`
  — Junos AES-GCM uses a 16-octet ICV). This is a clarity/consistency
  fix, NOT a parse fix: strongSwan also accepts the bare `aes<N>gcm`
  alias (it maps to `ENCR_AES_GCM_ICV16` in
  `proposal_keywords_static.txt`), so the previous `aes256gcm-modp2048`
  ESP render was valid — the canonicalization just makes the ICV
  explicit in the generated config. Already-suffixed forms (e.g.
  `aes256gcm128`) pass through unchanged.
- **ESP/IKE integrity-token mapping (#3851).** `normalizeAuthAlg`
  (`ike.go`) maps a Junos `authentication-algorithm` name to the
  strongSwan integrity keyword charon actually accepts. Junos names an
  ESP integrity algorithm with an explicit HMAC truncation length
  (`hmac-sha-256-128`, `hmac-sha1-96`, `hmac-md5-96`,
  `hmac-sha-384-192`, `hmac-sha-512-256`), but strongSwan's proposal
  keyword table names the BASE algorithm only (`sha256`, `sha1`, `md5`,
  `sha384`, `sha512`) and derives the RFC-mandated truncation
  internally. The truncation suffix must be MAPPED away, not
  dash-stripped: the old normalizer did `ReplaceAll(name, "-", "")`, so
  `hmac-sha-256-128` rendered as `sha256128` and `hmac-sha1-96` as
  `sha196` — neither is a token in
  `proposal_keywords_static.txt`, so charon rejected the ENTIRE ESP
  proposal and the tunnel silently never loaded. The current mapping
  collapses the name (drop `hmac-`, drop dashes) then matches the base
  SHA/MD5 family, so every Junos spelling — the ESP truncated forms, the
  IKE short forms (`sha-256`, `sha1`, `md5`), and already-normalized
  swanctl tokens (idempotent) — yields a valid keyword. AEAD (GCM)
  proposals never reach this function: the builders take the `gcmPRF`
  branch for AEAD ciphers (GCM carries its own ICV, no separate
  integrity algorithm), so this fix does not touch the GCM path.
- **swanctl double-quote / backslash escaping (#2126).** Free-text
  values interpolated inside a swanctl double-quoted string — the PSK
  `secret = "..."` and the `id = "..."` / `certs = "..."` lines — are
  run through `escapeSwanctlQuoted` (`policy.go`), which doubles
  backslashes then escapes double-quotes (order matters). The swanctl
  settings lexer treats a bare `"` as the string terminator and
  processes `\\`/`\"` escapes inside quotes, so a PSK or distinguished-
  name identity containing a literal `"` (e.g. `pa"ss`, `CN=fw, O=acme`)
  no longer corrupts the secrets/identity block (a silent IKE auth
  failure). This composes with — does not replace — the #1798
  `sanitizeSwanctlValue` control-char belt (sanitize first, then
  escape). Identity values are now always emitted quoted so a DN with
  spaces/commas parses as a single value.
- **Hexadecimal PSKs (#15027, A16-04; provenance + loader #15991).** A key authored as
  `pre-shared-key hexadecimal <hex>` (IKE policy or VPN level) carries
  `PSKHex` on the compiled policy/VPN and renders unquoted as
  `secret = 0x<hex>`, so strongSwan hex-decodes it to the raw bytes a
  Junos hex-keyed peer holds; `ascii-text` keeps the quoted render
  above. An unknown qualifier or a malformed (odd-length / non-hex)
  hexadecimal value is refused at strict commit
  (`validateIPsecPSKQualifierStrict`, warning on tolerant load), and
  a hex-flagged value reaching render in a malformed state is
  skipped by name rather than rendered as ASCII digits. The authored
  encoding travels through the gateway-group fold as `pskValue{value,
  hex}` (#15991): emission is decided by the flag, never the string
  prefix — and quoting alone does NOT protect an ASCII value, because
  swanctl's loader strips the quotes and then hex-decodes any value
  starting with `0x` (either case) or base64-decodes any `0s` value
  (strongSwan 6.1.0 `load_creds.c` `load_secret`; verified live
  against charon 6.1.0, `docs/log/15991.md`). An `ascii-text` value
  colliding with either prefix (e.g. `ascii-text 0x61626364`) is
  therefore base64-armored as `secret = "0s<base64 of the literal
  bytes>"`, which charon decodes back to exactly the authored
  string; because its raw key bytes differ from a hexadecimal key
  with the same digits, combining both on one gateway is rejected at
  strict commit and skipped by the render belt (#19271) rather than
  collapsing or comma-joining them. Non-colliding ASCII renders
  are byte-identical to before.
- **PSK secret `id` selectors (#3952).** Each `secrets { ike-<conn> {
  secret = ... } }` PSK block now emits `id-<n>` selector(s) scoping the
  secret to its peer (`pskIDSelectors` in `policy.go`). A PSK secret with
  NO id matches ANY peer, so with two or more PSK VPNs strongSwan could
  bind the wrong secret to a peer and IKE authentication would fail (or a
  peer could authenticate against another VPN's PSK). The selector is the
  remote peer's IKE identity — the configured `remote-id` when set, else
  the `dynamic hostname` identity `@<fqdn>` for a dynamic peer (#14590),
  otherwise the concrete remote gateway address (strongSwan uses the peer
  IP as its default identity when no id is negotiated), and this is the
  discriminator between two PSK VPNs to different peers. Since #16680
  a hostname dial target (`address peer.example.test`, or an inline
  hostname endpoint) contributes NO peer selector and NO default
  `remote.id`: the hostname is a dial target strongSwan DNS-resolves,
  never the identity the peer presents (Junos/strongSwan default to
  the resolved/own IP), so pinning it refused default-identity peers
  in both directions. Since #16708 such a hostname-addressed PSK VPN
  with no `remote-identity` is rejected at commit and skipped at
  render (below). Since #15193 the render ALSO pins the Junos default
  remote identity on fixed-address PSK gateways with no
  `remote-identity`/`local-identity` configured:
  `remote { id = "<sole IP-literal gateway address>" }` (per-address
  PSK selectors still cover the whole multi-address list).
  Since #17875, a fixed-address PSK gateway with an ID_ANY
  `remote-identity` is treated as having no discriminating identity:
  peer-address selectors scope the secret, and a sole address supplies
  the default `remote.id`; multi-address gateways still omit it.
  Before #15193, a default-shape (no identities) fixed-address VPN rendered
  neither, charon-as-initiator found no matching secret, and aborted
  IKE_AUTH — every xpf-initiated path failed and two default-shape xpf
  boxes never established the tunnel. #15193 fixed that by ALSO adding
  a LOCAL owner to the secret (the configured `local-id`, else the
  pinned local address, else `%any`); #16708 (R3-VA16-S1) REMOVES that
  owner. Measured against strongSwan 6.1.0, a secret is enumerated
  when ANY of its owners matches EITHER side of the `(me, other)`
  pair, and the IKEv2 PSK verifier tries every enumerated secret
  against the peer's AUTH — so the box-shared local owner made every
  secret verify every peer: a holder of one VPN's PSK authenticated
  into another fixed VPN from that peer's address, and into a
  responder-only `dynamic hostname` VPN from any address by claiming
  its identity (reopening #14591). With peer selectors only, the
  initiator lookup still hits: the pinned `remote.id` carries the peer
  as `other_id` (IKEv2 build and IKEv1 configured-identity/address
  fallbacks), re-measured in the charon netns lab for both directions
  (`docs/log/16708.md`). For distinct effective PSK sets, no peer selector
  is shared across separate secret blocks. #17772 rejects selectors reused
  by distinct PSK connections with different keys, or a peer selector equal
  to another gateway's effective local identity (configured `local-identity`,
  otherwise its effective local IP address); tolerant rendering skips only
  colliding connection groups. Since #18428 comparison derives the key from
  the exact swanctl selector rather than its declared Junos identity type,
  distinct types that render one owner share a collision class. Per rendered
  strongSwan identity equality, not a transitive normalized key: ordered DN
  comparison follows DER RDN order and tag-sensitive value rules; FQDN and
  whole-address RFC822 comparisons fold ASCII letters only, leaving non-ASCII
  bytes unchanged. DN value tags follow strongSwan's one-octet rule: `0x1f` is
  literal tag 31, not a high-tag-number prefix or a PrintableString alias.
  Key-id bytes and IP/subnet/range/FQDN selectors follow parser semantics.
  Untyped subnet lengths parse a decimal strtol prefix: leading
  whitespace/sign are accepted, trailing bytes ignored, and no digits means
  zero; strtol saturation narrows to signed 32-bit before address-family range
  checking. Numeric prefixes use strtoul and
  32-bit ID enum conversion; empty `{}` selects type 0 (ID_ANY), which ignores
  encoded bytes in equality. `uri:` is type 201; `xmppaddr:` encodes a
  GeneralName. Authored output stays raw.
  Types 2/3 containing NUL never compare equal; PrintableString/emailAddress
  DN comparisons stop at a matching NUL.
  DN parsing requires constructed SEQUENCE, SET, and attribute-SEQUENCE
  containers plus primitive OIDs. Constructed-OID lookalikes and any empty RDN
  SET are malformed for structural comparison and use exact-byte equality only.
  DN length parsing accepts bounded long-form lengths (up to eight length
  octets), including redundant leading zeros; containing TLVs must match their
  declared total lengths.
  **What counts as a collision (#18428/#18682).** strongSwan selects a
  PSK through `has_owner()` (`mem_cred.c`): `lookup->matches(owner)` over
  each secret's configured owners. `equals()` is not the lookup path.
  `matches_binary`, `matches_string` and `matches_dn_internal` are type-strict;
  `matches_range` is not, and crosses address, subnet and range types within
  one IP family. An ID_ANY owner matches every lookup.
  `ipsecIdentitiesCollide` checks whether two peer-owner match sets share a
  presented identity. It retains the same-type `equals()` rule and also
  intersects leading-`*` FQDN/RFC822 suffix patterns, anchored strongSwan
  regex owners (`fqdn:`/`dns:`, `rfc822:`/`email:`/`userfqdn:` and `asn1dn:`),
  address/subnet/range match sets using strongSwan's range conversion and
  subnet-mask matching, and DN RDN patterns.
  Regex exact and prefix forms are intersected directly. strongSwan runs regexes
  against the printable `%Y` identity, so nonprintable encodings are not
  assumed disjoint; undecidable languages fail closed as possible collisions.
  DN matching can match encodings that differ only in BER length octets because
  `matches_dn` skips `equals()`'s total-length check; a `*` DN value matches
  any value at that RDN. A DN and a KEY_ID (or FQDN raw bytes) with the same
  DER remain type-distinct and do not select each other's secret.
  An effective local identity is the `me` LOOKUP of its own exchange
  (`ipsecLookupSelectsOwner`), so that check remains directed:
  `lookup->matches(owner)`. Wildcards apply on the owner side. The lookup's full
  encoded length must be at least the owner's before `strncasecmp` compares
  equal-length suffixes: `*.example.com` -> `*.com` works one-way, but shorter
  `example.com` does not select `*example.com`. Embedded NUL stops that compare,
  so raw `fqdn:#...` wildcard sets can overlap when aligned suffixes share a
  NUL after matching pre-NUL bytes. Local address, subnet or range lookups follow
  strongSwan's directed matcher, including its subnet-mask rules. `matches_any()`
  makes an ID_ANY lookup match only an ID_ANY owner, so an unspecified
  `local-address 0.0.0.0` / `::` is not a collision
  (charon presents its real source address there).
  Exact identical bytes still match even for malformed DN encodings;
  structural DN equality requires comparable nonempty DNs of the same
  encoded length, while `matches_dn` accepts length-octet variants.
  strongSwan declares a structural DN match only when both RDN enumerators
  end at the DN end, and an EMPTY last attribute value unwraps to a NULL
  chunk, so a DN whose last value is empty matches only byte-identically:
  `CN=Peer, O=` and `CN=peer, O=` are distinct (oracle-confirmed; an empty
  value that is not last still folds). `atodn()` parses at most 20 RDNs; a
  longer textual DN is a literal KEY_ID of its text, compared byte for byte
  (no case folding). The ID_ANY spellings `""`, `%any`, `%any6`, `0.0.0.0`,
  `*`, `::` and `0::0` are ID_ANY whenever they reach strongSwan unprefixed
  and without `@`, whatever the declared xpf type (`distinguished-name
  0.0.0.0` and `user-at-hostname ::` included); near spellings (`::0`,
  ` 0.0.0.0`, `@0.0.0.0`) are not. Named type prefixes (`fqdn:`, `FQDN:`,
  `DnS:` …) match case-insensitively.
  DN matching follows charon's `rdn_matching` setting, which defaults to
  `strict` (`/etc/strongswan.d/charon.conf`) and which xpf does not set:
  RDN order is significant and the collision check assumes it. An operator
  who sets `rdn_matching = reordered` or `relaxed` makes RDN-order swaps match
  in strongSwan, and xpf will NOT refuse those collisions. The refusal and
  render-belt warning name BOTH rendered selectors and the rule that made
  them one owner (for example "DN equality ignoring BER length octets",
  "DN wildcard RDN matches peer DN", "address contained in IPV4_ADDR_SUBNET",
  "FQDN wildcard matches peer identity").
  **Upgrade note (#18428/#18682).** Collision classes changed relative to the
  declared-type key. Measured examples (one `CompileConfig` cell run on
  master and on this build; not an exhaustive list): newly REFUSED at commit
  are RFC822 addresses that differ only in case, local part included
  (`Alice@corp.example` vs `alice@corp.example`); a DN and a
  `user-at-hostname` or `inet` value of the same text, which render one owner;
  an explicit type prefix of any case (`FQDN:peer.example`) against the
  matching hostname; `key-id 7a:7a` against `key-id 7a7a` (one
  `chunk_from_hex()` value); an untyped range against its `ipv4range:#` form;
  a `/24junk` subnet suffix against `/24`; and ID_ANY spellings under non-inet
  types, which are now wildcards (#16845 refuses them on a gateway with no
  discriminating address, and an IP-addressed gateway's secret is re-scoped to
  the address instead of the wildcard owner). #18682 also newly REFUSES
  overlapping wildcard owner sets, overlapping address/subnet/range match
  sets, and DN owner pairs whose match sets intersect through a wildcard RDN
  or BER length-octet variants. Newly ACCEPTED: DNs differing only in RDN order
  (under default strict `rdn_matching`), and case variants whose last RDN value
  is empty. A config that commits on the old
  build but collides now loads leniently with the colliding VPNs SKIPPED
  (warning naming both selectors) and every later commit is refused until the
  identities are made distinct. Run `commit check` on the new build before
  upgrading.
  A mixed hostname/IP gateway requires a discriminating `remote-identity`: IP
  selectors cannot cover a
  hostname's resolved peer identity, so without that identity the correct
  PSK cannot be selected for every dial target. Pubkey connections and
  responder-only gateways
  render their connection shape unchanged (responder-only secrets were
  always peer-only). A dynamic responder-only peer
  (`remote_addrs = %any`) with no `remote-id` and no dynamic hostname
  has nothing to scope by: since #14591 such a PSK VPN is rejected at
  commit (`validateIPsecResponderIdentityStrict`) and skipped at
  render, so an unscoped secret never loads. Configure
  `remote-identity` on the gateway (or use `dynamic hostname <fqdn>`);
  the peer presenting that identity with this VPN's key is then the
  only one the secret matches. Since #16845 (R3-F15-02) every one of
  those selectors is screened by the shared `config.IsAnyIPsecSelector` /
  `config.IsAnyIPsecRemoteIdentity` / `config.HasDiscriminatingIPsecAddress`
  predicates: an ID_ANY spelling (`""`, `%any`, `%any6`, `*`, `0.0.0.0`,
  `::`, `0::0`, any unspecified IP) as gateway address, inline endpoint,
  or `remote-identity` is not a peer selector. Since #18428 the
  remote-identity predicate is derived from the PSK collision key, so any
  declared type whose RENDERED selector strongSwan parses as ID_ANY counts
  (`distinguished-name 0.0.0.0`, `email ::`, a numeric `{0}:` prefix), not
  only `inet`/`inet6`. Strict
  commit refuses it (and render skips it) when no other peer selector
  exists; a real gateway address can rescue an ID_ANY `remote-identity`
  (#17875), which is ignored for `remote.id`. A mixed
  `0.0.0.0,<real-ip>` list renders scoped by the real address only. Since
  #15989 (H-4) the same rule covers a gateway-less PSK VPN (no `ike
  gateway` leaf): it renders with no `remote_addrs` and no peer selector —
  commit rejects it and the render belt skips it. Inline IP endpoints (a
  usable IP literal in the gateway leaf, no gateway object) are unaffected:
  address scopes their secret; inline hostname endpoints are refused
  like hostname gateways (#16708). A cert/EAP VPN has no PSK, so it
  emits no secret block and is unaffected. The selector values reuse
  the `sanitizeSwanctlValue`/`escapeSwanctlQuoted` quoting (#1798/#2126).
  Two #14139 (D5-06) refinements: a comma-separated multi-address gateway
  yields one `id-<n>` per address (the comma-joined string is not an IKE
  identity and matched no peer), and a PSK VPN whose effective secret
  (vpn key, then ike-policy fallback) is empty is skipped at render
  rather than loading an `auth = psk` connection with no secret of its
  own; commit likewise rejects it (`validateIPsecPSKPresenceStrict`,
  tolerant paths warn).
- **Traffic-selector `local_ts`/`remote_ts` sanitize, shape belt, and commit
  gate (#4098/#10884).** The child SA `local_ts = <value>` /
  `remote_ts = <value>` lines (from
  `security ipsec vpn <name> traffic-selector <ts> local-ip/remote-ip`, or
  the `local-identity`/`remote-identity` fallback) still pass through
  `sanitizeSwanctlValue` at render, in parity with the child SA name.
  Before #4098 they were interpolated raw: the Junos lexer materializes a
  `\n` escape inside a quoted value, so a selector such as
  `local-ip "10.0.0.0/24\n        updown = /tmp/x.sh"` injected a real
  newline plus an arbitrary `key = value` line into `children {}`. Charon
  runs as **root**, so an injected `updown = <script>` is root RCE (an
  injected `esp_proposals`/`mode`/`mark_*` silently rewrites crypto posture).
  Sanitization remains the line-injection belt, but it cannot make an
  invalid selector shape usable: strongSwan discards the ENTIRE connection
  for a non-selector identity value (#8003).
  `effectiveTrafficSelectors` uses the same `config.IsTrafficSelectorShape`
  predicate as the commit gate for explicit children and identity fallbacks.
  It omits a malformed explicit child; if none remain, `renderConfig` skips
  the VPN and its secret, while valid sibling children and VPNs still render.
  The strict commit gate rejects a `local-ip`/`remote-ip` value carrying a
  control character or whitespace, or not shaped as a CIDR prefix / host
  address / IP range. It is strict on operator commit / commit-check and
  lenient-downgraded (warn) on load / peer-sync per #1960. The general
  `validateNodesControlChars` gate (`pkg/config/freetext.go`) already rejects
  embedded newlines at commit; #4098 adds selector-shape validation, and
  #10884 closes the explicit-child render path.
- **Endpoint AND proposal list sanitize (#6469).** The remaining raw-`%s`
  swanctl render slots that carry peer/operator-influenced free text are
  now run through `sanitizeSwanctlValue`, completing the render belt so
  that EVERY such slot in `renderConfig` (`policy.go`) is sanitized. Two
  groups were still raw:
  - **Endpoints** — the connection `local_addrs = <value>` /
    `remote_addrs = <value>` lines (the resolved peer/local endpoint from
    `resolveRemoteAddr` — a gateway `address`, the responder `%any` for a
    `dynamic` / `dynamic hostname` gateway, a `local-address`, an
    `external-interface`-derived local IP, or the legacy inline
    `vpn.Gateway`). The legacy inline `vpn.Gateway` shape is
    independently filtered by `config.IsUsableIPsecEndpoint` (a
    control-char value is not a usable endpoint → the VPN is skipped), but
    the Gateways-map shape took `address` verbatim.
  - **Proposals** — the connection-level `proposals = <value>` (IKE /
    Phase 1, `ikeProposals`) and the child-SA `esp_proposals = <value>`
    (ESP / Phase 2, `espProposals`). `buildIKEProposal` /
    `buildIKEProposalFromIKE` / `buildESPProposal` append
    `prop.EncryptionAlg` / `prop.AuthAlg` VERBATIM on the unknown-
    algorithm fall-through (`normalizeAuthAlg`'s default branch returns
    the collapsed token unchanged; `normalizeEncAlg`'s generic gcm strip
    only removes `-cbc`/`-`), so a control character in a peer-synced /
    directly-constructed proposal reaches the renderer. `esp_proposals`
    sits INSIDE `children {}` — the same block whose `local_ts`/`remote_ts`
    belt cites `updown = /tmp/x.sh` executed by charon as **root** — so an
    injected newline there is a config-injection → root RCE, a strictly
    worse vector than the endpoint one on the identical
    validation-bypassed threat model.

  All four are UNQUOTED list slots, so — exactly like the
  `local_ts`/`remote_ts` belt above — sanitize alone is the right form
  (NO `escapeSwanctlQuoted`, which is for the quoted `id`/`certs`/`secret`
  slots): an embedded newline collapses to a space, keeping the tampered
  value inert on one line instead of injecting a live directive
  (`version`/`aggressive`/`also` at the connection level, `updown`/
  `esp_proposals`/`mode`/`mark_*` in the child block). A legitimate value
  is byte-identical — `sanitizeSwanctlValue` only rewrites C0/DEL control
  bytes, so `.`, `,`, `:`, `%`, and `-` are all preserved and a single
  address, a comma-separated multi-address list, an IPv6 literal, the
  responder-only `%any` sentinel, and a dashed multi-proposal list
  (`aes256-sha256-modp2048,aes128-sha256-modp2048`) render unchanged. The
  commit-time gates (`validateIPsecEndpointsStrict` for endpoints, the
  proposal validators for crypto tokens) reject a control-char value at
  commit; this render belt is the by-construction backstop for a
  validation-bypassed path (HA peer-sync of a pre-fix config, a
  directly-constructed `IPsecConfig`, or a config persisted before the
  fix), matching the #1798/#2126/#4098 belt doctrine. The remaining
  interpolated slots are safe by construction: `auth` is rendered only after
  `authMethodToSwan` accepts the token (otherwise the VPN is skipped), and
  `deriveDPD` only emits `restart`/`clear`/`trap`; the `id`/`certs`/
  `secret` slots already carry the `sanitizeSwanctlValue` +
  `escapeSwanctlQuoted` belt, connection / child / secret NAMES are
  sanitized, and every `dpd_delay`/`rekey_time`/`if_id_*` slot is an
  integer (`%d`).
- **Proposal algorithm domains and integrity (#10880).** Strict Junos commit validation and the tolerant renderer share the supported IKE/ESP encryption and integrity vocabularies; character-safe but unknown tokens (including `null` encryption) are rejected at commit and skipped at render. Non-AEAD IKE proposals, like ESP, require an integrity algorithm. GCM matching is case-insensitive, and the renderer canonicalizes uppercase GCM spellings before writing swanctl proposals.

- **Injective child-section naming (#5122).** Each traffic selector
  renders one swanctl child section named `<conn>-<sanitizeChildName(ts)>`
  (`effectiveTrafficSelectors` in `policy.go`). `sanitizeChildName` maps
  every disallowed rune to a single `-`, so two DISTINCT selector names
  that differ only in sanitized characters (e.g. `site/a` and `site:a`,
  both legal Junos identifier chars) both collapse to `site-a` and used
  to emit DUPLICATE child sections — strongSwan then rejects the config
  or silently merges/loses one selector, a selector-specific
  site-to-site outage. `effectiveTrafficSelectors` now detects any
  sanitized base shared by two or more selectors and appends a stable
  hash of the ORIGINAL selector name (`childNameDisambiguator`, fnv-1a
  low 32 bits, 8 hex chars) to EACH colliding entry so every configured
  selector renders a UNIQUE section. Non-colliding names (the common
  case) are left byte-for-byte unchanged — no churn. The disambiguator
  is a pure function of the original name, so the same config renders
  identical section names across renders and across HA nodes, preserving
  config-sync and idempotent commits. A residual guard extends the name
  deterministically in the astronomically unlikely event a disambiguated
  name still collides. Unlike the #4098 gate this does NOT reject the
  config: two selectors with distinct legal Junos names are valid, so the
  fix makes both render (vSRX parity) rather than failing the commit.

## Section names: the #9495 / #19416 / #19435 allowlist and render belt

An IPsec VPN or IKE gateway name is written raw as a swanctl section header: the connection (gateway name for a named gateway, VPN name for an inline endpoint), the child of a VPN with no traffic selector, the prefix of every other child, and the `ike-<name>` secret.

Measured on the pinned strongSwan (`docs/log/9495.md`) and verified against strongSwan's `libstrongswan/settings/settings_lexer.l` (`#19435`):
- **Whole file unparsable, so every tunnel is lost:** whitespace, `{`, `}`, `#`, `=`, `,`, `"`, `.`, or the exact lowercase reserved lexer keyword `include` (`"include"[\t ]+/[^=]`, parsed as an include directive before `{`).
- **Structure injection:** `x { children { p { mode = transport } } } y` loads two connections, and the injected setting is applied.
- **Silent rename:** `:` loads the tunnel under another name (section inheritance).
- **Refused:** `%` and non-ASCII.

Three pieces close this:
- **Commit allowlist and display safety.** `ipsecname.SectionSafe` accepts only ASCII letters, digits, `-` and `_`, excluding strongSwan's case-sensitive reserved lexer keyword `include` (`ipsecname.SectionReservedKeyword`). `validateIPsecSectionNamesStrict` enforces it on both IPsec VPN names and IKE gateway names (referenced or unreferenced, under `security ike gateway` or `security ipsec gateway`) at commit and commit-check (`CheckText`); `validateIPsecSANamesDisplaySafeStrict` (#9623) likewise enforces `termsafe.DisplaySafe` on both VPN and gateway names. On the tolerant load / peer-sync path both warn on every offending VPN and gateway (`lenientIPsecSectionName`, `lenientIPsecSANameDisplay`) so a persisted or synced config still boots without one violation hiding another (#19416).
- **Render belt and pre-#15024 upgrade adjudication.** `ipsecname.SectionBreaking` is the narrower set that breaks the file (breaking characters plus reserved keyword `include`). `renderConfig` skips any VPN whose own name or gateway connection key is section-breaking, and its secret with it, and logs a structured warning naming the offending `gateway` whenever the gateway key caused the skip, so one hostile persisted name cannot take down sibling tunnels. It is deliberately narrower than the allowlist: a non-breaking legacy name that loads today (for example `a/b` or gateway `gw/slash`) is refused at commit but keeps rendering when persisted. Pre-#15024 configs that used a section-breaking dotted IKE gateway name (for example `hub.example.net`) cannot be emitted raw as a strongSwan connection header (`.` fails whole-file parsing) and are NOT silently renamed (preserving 1:1 parity across `ConnectionKeys`, `SANameIndex`, `ExpectedLoadedConns`, `show security ike`, and `TerminateConnectionGuarded`): tolerant load boots without bricking the node (#1960), warns naming every offending gateway, skips only the affected VPNs in the render belt so sibling tunnels stay up, and requires explicit operator migration (renaming the gateway to `[A-Za-z0-9_-]+`).
- **Selector names.** `ipsecname.ChildBase` maps `.` to `-`, like every other character outside `[A-Za-z0-9_-]`. A dotted selector (`sel` with `t.s`) rendered child `sel-t.s`, which strongSwan could not parse. Such a child never loaded, so no working config changes, and the #9624 collision derivation shares `ChildBase`.
