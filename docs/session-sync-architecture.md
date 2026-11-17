# Session Sync Architecture

## Overview

xpf HA clusters synchronize stateful firewall sessions between two nodes so
that a new primary can continue forwarding established flows after an RG move
or peer loss. Session sync rides a custom TCP protocol over the fabric link
(`fab0` / `fab1`).

The current implementation has four distinct pieces:

1. **Bulk sync** — cold transfer of the full owned session set on first
   connection after disconnect and when a different fabric transport becomes
   active.
2. **Incremental sweep** — periodic scan of kernel session maps for new or
   changed sessions.
3. **Userspace deltas** — low-latency event drain from the AF_XDP helper for
   userspace-managed sessions.
4. **Demotion handoff** — before graceful failover the demoting node writes a
   single ordered peer barrier (`WaitForPeerBarrier`) and waits for the ack, so
   demotion does not proceed until the peer has processed every delta already
   queued onto the sync stream.

The older mental model of "bulk once, then background sweep" is incomplete.
Current failover safety depends on sender-side bulk acknowledgement, the
continuous lossless userspace event stream (with gap OR undecodable session
frame → full-resync, see #2874 / #5483), the demotion peer barrier, and filtered
userspace delta replication.

## Session Representation

### BPF Maps

Sessions live in two BPF hash maps:

- `sessions_v4` — IPv4 sessions
- `sessions_v6` — IPv6 sessions

Each logical session has two entries:

- forward entry: `IsReverse = 0`
- reverse entry: `IsReverse = 1`

Only forward entries are sent on the wire. The receiver recreates the reverse
entry locally.

### Session Value

The session value includes state, policy, timestamps, counters, NAT fields,
reverse key, and a cached forwarding result (`FibIfindex`, MACs, VLAN,
generation). It also carries a `ConfigEpoch` (#5274) — the config-sync
generation (#3931) the sender held when it queued the session — used by the
receive-side config-epoch guard (see "Config-Epoch Guard" below), and a
`RTFlowSessionID` (#5212) — the ORIGINATING node's stable RT_FLOW session id
(`SessionTable::alloc_session_id`, distinct from the node-local BPF-ABI
`SessionID`) — which the importing node ADOPTS so a session's RT_FLOW
SESSION_CREATE (origin node) and SESSION_CLOSE (peer, after failover) share one
correlatable id across HA nodes (see "RT_FLOW Session Id" below). All three of
`Generation`, `ConfigEpoch`, and `RTFlowSessionID` are userspace-sync-only
metadata carried as length-gated trailing wire fields; none is part of the on-map
BPF conntrack ABI (`bpfSessionValue`).

`IngressIfindex` / `IngressVlanID` (#4983 — the interface a session's first
packet arrived on) are part of the on-map C conntrack ABI, and the IFINDEX
itself is still never synced. An ifindex is node-local — node 0's `ge-0-0-1` and
node 1's `ge-7-0-1` are different numbers for the same logical RETH member — so
carrying the originating node's value would make
`show security flow session interface <name>` name the WRONG interface on the
importing node, which is worse than approximating.

**What IS synced, since #7095, is a cluster-stable FOLD of the interface's
name.** The reth-relative name (`reth0.50`) is byte-identical on both chassis —
zones bind to it, and `RethToPhysical` resolves it to each node's own member — so
`config.StableIfaceID` over that name is agreed by construction.
`IngressIfaceFold` rides as a length-gated trailing u32 (the #2170 pattern, no
`SessionSyncWireVersion` bump), and the RECEIVER resolves it back to its OWN
`{ifindex, vlan}` before the helper stores it. Nothing node-local crosses the
wire; the importing node ends up with its own numbers for the interface the peer
named. Before #7095 every peer-synced session degraded to the zone
approximation, which meant half the sessions on a two-node cluster at all times
and all of them immediately after an RG transition — the diagnostic stopped
working exactly when it was most needed.

`0` still means "no ingress identity carried", and it now arrives from four
places that all want the same fallback: the reverse companion, the
host-outbound GRE path, a legacy peer whose frame stops before the field, and a
session whose interface has no cluster-stable name — including a
fabric-redirected one, which records nothing at all because the fabric stamp
carries a u16 zone id and nothing else (#7096). An UNKNOWN or AMBIGUOUS fold
resolves to nothing rather than to a device: a fold this node cannot place, or
one two stable names collide on, falls back to the zone, because naming no
interface costs an approximation while naming the wrong one is the confidently
wrong rendering #6928 refused to ship.

That branch does NOT include "a pre-#4983 session" (#6928, corrected): a new
daemon can never read one. `sessions` / `sessions_v6` are in the shim ABI
pre-flight's checked set and `validateUserspaceShimLivePins` hard-refuses a
`ValueSize` mismatch against the live pin, so the old-format rows are either
already gone with the unpinned map or the load is refused outright. See "True
ingress-interface identity on the session (#4983)" in
`userspace-dp/src/session/README.md`.

### Userspace Mirror

When the userspace dataplane is active, cluster-synced forward sessions are
installed into both places:

- the kernel/BPF session maps
- the Rust helper session table via the userspace manager RPC path

`SetClusterSyncedSessionV4()` / `SetClusterSyncedSessionV6()` do both. Before
install they strip every NODE-LOCAL field from the peer's row — the cached FIB
result, so the receiving node recomputes forwarding, and the #4983 ingress
identity, so the row lands in the documented `0` branch rather than naming a
NIC by the peer's number.

That strip is single-sourced in `dataplane.SessionValue.ScrubNodeLocal()` /
`SessionValueV6.ScrubNodeLocal()` (`pkg/dataplane/session_node_local.go`,
#7097). It has four callers: these two userspace-manager installers — the pair
production reaches — and the `putClusterSyncedV4Raw` / `putClusterSyncedV6Raw`
fallbacks in `pkg/dataplane/session_store.go`, which run only when the dataplane
does not implement `clusterSyncedSessionInstaller`. Before #7097 each of the
four kept its own hand-written list, and all four listed the five FIB fields and
not the ingress pair that #6928 had added to the ABI: the lists went incomplete
together, in one change, with nothing to notice. Nothing reached any site with a
non-zero value — the session wire below never encodes `IngressIfindex` /
`IngressVlanID`, so a decoded peer row carries `0` — so the gap was latent, not
live. `TestScrubNodeLocalCoversExactlyTheNodeLocalFields7097` (a reflection
census, both directions, plus a struct field-count pin) and
`TestClusterSyncedInstallSitesDelegateTheScrub7097` (an AST pin that every
peer-install site delegates and none has re-grown a private list) are what keep
the one list complete.

A reverse COMPANION has its own reset, distinct from the node-local scrub:
`SessionValue.ResetUnobservedForReverseCompanion()`
(`pkg/dataplane/session_reverse_companion.go`, #7917). It clears fields because
the reverse direction has not OBSERVED them yet, not because they belong to
another node — a different question with a different answer.

**Since #8015 the Go control plane builds no reverse companion, so that helper
has no caller in tree.** The mirror sends the forward alone and the Rust helper
synthesizes the companion itself (`synthesized_synced_reverse_entry`,
`userspace-dp/src/afxdp/shared_ops.rs`), where the same rule is applied —
`ingress_ifindex: 0`, `ingress_vlan_id: 0`, with the reason stated inline — and
pinned by `synthesized_synced_reverse_entry_carries_no_ingress_identity_7917`
(`afxdp/session_glue/tests.rs`). The Go function and the table below remain as
the statement of the RULE, and
`TestCompanionResetAndNodeLocalScrubAreDifferentRules7917` still pins its
divergence from `ScrubNodeLocal`, so a future node-local field does not silently
become a companion reset (or vice versa).

Before #7917 the Go companion cleared only the cached FIB result, so it
inherited the FORWARD direction's #4983 ingress identity. `pkg/dataplane/types.go` already
named the companion as the first legitimate-`0` population and gave the reason —
the forward flow's egress is a PREDICTION of where the reply will arrive, not an
OBSERVATION of where it did, and routing may be asymmetric — so the code
contradicted the contract the design note states.

The two resets are NOT interchangeable, and since #7095 they no longer even
cover the same fields:

| field | `ScrubNodeLocal` | companion reset |
|---|---|---|
| `Fib*` (5) | yes | yes |
| `IngressIfindex` / `IngressVlanID` | yes | yes |
| `IngressIfaceFold` | **no** | **yes** |

`IngressIfaceFold` is the #7095 CLUSTER-STABLE fold whose entire purpose is to
cross the wire so the #4983 identity survives a failover, so the node-local scrub
must leave it alone. The companion must clear it, because
`buildSessionSyncRequestV4` resolves the request's ingress identity FROM the fold
(`resolveIngressFoldLocked`) — a companion that keeps it stamps the forward
direction's binding onto the row the helper installs, which is the wire half of
the same defect. `TestCompanionResetAndNodeLocalScrubAreDifferentRules7917` pins
the divergence so the two cannot be folded together.

**#7581 — a synced import with no pool to reserve from is not a collision.**
Before publishing a peer-synced session the helper reserves its translated NAT
tuple (#6600), so the standby cannot advertise a translation a local flow
already owns. That reservation walks the source-NAT rules for one whose POOL
contains the translated address. It used to return a bare `bool`, which
collapsed two opposite outcomes into one `false`: a pool-owning candidate that
DECLINED (a genuine collision), and NO candidate owning the address at all.

**Interface-mode source NAT is permanently the second case** — the translated
address is the egress interface's own address, no rule is `pool_mode`, and no
allocator has anything to hand out. So every peer-synced import under
interface-mode SNAT read as a collision, and `upsert_synced_session` refused it
BEFORE `publish_shared_session`: since #6600 those sessions reached neither the
standby's shared `synced` map nor its worker tables, and a promoted node had no
state for the flow. It was invisible because the Go side still wrote and kept
its BPF mirror row — which is what `show security flow session` reads — so an
operator saw synced sessions the forwarding path did not have. Measured on the
loss userspace cluster: 17 refusals on the standby during one iperf3 run, all
`reserve`, with `xpf_userspace_synced_import_cap_drops_total` at 0.

The reservation is now tri-state (`SyncedReserveOutcome`): `Reserved`,
`Refused`, and `NothingToReserve`. Only `Refused` blocks the publish;
`NothingToReserve` is answered exactly like the long-standing
`rewrite_src == None` early return one line above it.

**#9678 — local ownership is decided before the reservation.** The #6600
reservation runs before the worker's ownership check. The worker refuses a
peer upsert that would replace a locally-owned session while that session's
owner RG is locally forwarding-active (`upsert_synced_with_origin` with
`synced_entry_allows_local_replace`). But `reserve_flow` retires an incumbent
`live_by_flow` record holding a DIFFERENT translated tuple. So a same-flow peer
upsert in a dual-primary window, or in a failover race, evicted the local
flow's live allocation T1 and reserved an `Untracked` T2. The worker then kept
forwarding on T1 with no allocator record behind it, and T1 could be handed to
another flow. Every refusal inside the reserve happens after that unlink, so
even a `RejectedReserve` import had already freed T1.

`upsert_synced_session` now applies the worker's own predicate first: the
shared map holds a local-origin entry for the key AND the incoming owner RG
does not allow a local replace. In that case the import stops before the
reservation, the shared publish and the worker fan-out, and it reports
`Applied`, mirroring the worker's refusal, which is silent too. Skipping only
the reservation would still have published the peer's decision into the shared
maps, which is the #6600 shape of a shared entry naming a port this node does
not hold. Once the RG is no longer locally active, the next sync of the flow
imports normally. An active node with no local session for the flow still
reserves before it publishes.

**Late imports on an active owner (#18550) — published by the worker, not
skipped.** A new owner keeps draining the peer's in-flight backlog after it
activates the RG, so imports arrive for an RG this node already forwards. For
such an import the coordinator does NOT write USERSPACE_SESSIONS itself: the
`synced_entry_allows_local_replace` gate in `upsert_synced_session` is false
when this node is forwarding-active for the owner RG, or when the owner RG is
0 and any RG is forwarding-active here. The activation republish
(`handle_activated_rgs`) has also already run. The session is still made
visible:

- the shared publish (`synced`, `nat`, `forward_wire`) of the forward entry and
  its synthesized reverse is unconditional and synchronous. On a worker-table
  miss the packet path falls back to `synced` and then the `forward_wire`
  alias (`lookup_session_across_scopes_with_shared_and_payload`; it does not
  read `nat`). That fallback runs only when the worker row is ABSENT;
- the `UpsertSynced` fan-out always runs (a refused push is positional repair
  debt replayed from the shared row), and `handle_upsert_synced` publishes the
  entry's steering rows — its key plus, for a forward entry, the wire,
  reverse-wire and reverse-canonical rows — once `upsert_synced_with_origin`
  installs it.

Two windows remain.

1. **Worker queue drain.** Until the worker drains its queue, the steering row
   is absent but the shared row is present. A shim miss for transit traffic,
   or for a reply to an interface-SNAT address, is XSK-redirected to the
   helper and never passed to the kernel.
2. **A worker row that is present but past its idle deadline.** The lookup
   fails closed: `IdleCrossed`/`Stale` return no hit and do NOT consult the
   shared row (the `SessionExpiryProbe::IdleCrossed` contract: a stale local
   record must not be resurrected by its replica). Before #18550, a late
   same-incarnation import landing on such a row kept the crossed anchor
   (#16043). The row therefore stayed fail-closed until `RefreshOwnerRGS` or
   the wheel's SELF-HEAL re-stamped it, and for a row coming out of HOLD that
   can be up to `HELD_RECHECK_HORIZON_NS` (255 s) away. Now, on the node that
   forwards the RG, `handle_upsert_synced` re-stamps a peer-synced row that is
   ALREADY crossed (`SessionTable::restamp_lapsed_peer_synced`, the same edit
   as SELF-HEAL). It records the current activation epoch, so a revived row
   the flow has abandoned ages after one window rather than being self-healed
   again. The same import onto a reaped row installs a fresh anchor anyway, so
   this removes a dependence on wheel timing. Unchanged:
   - a still-live row keeps its anchor (#16043);
   - the standby keeps HOLD semantics (#16880);
   - a LOCAL row is never re-stamped.

   A crossed row that receives no import still waits for `RefreshOwnerRGS` or
   SELF-HEAL.

**What a missed reply does.** A reply to an interface-SNAT address that misses
in the helper (absent or lapsed row) takes the session-miss resolution: either
`ingress_interface_local_resolution_on_session_miss` or
`interface_nat_local_resolution_on_session_miss`, both in `poll_descriptor`.
That gives LocalDelivery. The strict-SYN gate exempts LocalDelivery, so the
packet reaches the host-inbound gate:

- If the ingress zone does not admit the service, it is a silent drop. The
  loss WAN zone admits only `ping; gre`, so there a lapsed row is a stall, not
  an RST.
- If the zone admits the service, the packet is delivered to the local stack,
  where any kernel RST is subject to `xpf_dp_rst`.

Measured in the #18550 review with the poll harness:

| Case | session_hit | session_miss | host_inbound_deny | local |
|---|---|---|---|---|
| fresh row | 1 | | | |
| lapsed row, `ping; gre` | | 1 | 1 | 1 (counted, not delivered) |
| lapsed row, `any-service` | | 1 | 0 | 1 (delivered) |

**Promotion vs late import (#18552).** A worker promotes a peer row in
two steps. It flips its own table row to `SharedPromote`, then publishes the
shared row. The #9678 gate reads only the shared row. So an import that ran
between the two steps saw the older peer row and proceeded. It did the same if
it re-read the shared row before the flip and published after the promotion.
In that case:

- The worker's own guard kept the local forward row and never steered the late
  forward translation.
- The shared map was overwritten with the older peer row.
- If the late row named a different translation, `reserve_flow` retired the
  flow's live allocation T1 while the worker kept forwarding on it. Its
  synthesized reverse companion was installed and its reply tuple steered. The
  stale-companion retirement deleted the promoted session's own reply
  companion.

The promotion (`promote_synced_session_with_conntrack`) now holds the worker
install permit for the key and its reply tuple from before the flip until after
the shared publish and the sibling fan-out. It takes the permit with
`try_acquire_installs`, which never blocks, as the new-flow install does.

- **Import holds the lease first.** The promotion is refused. It is skipped for
  that packet, which forwards on the synced hit but does not seed the flow
  cache. The row stays promotable, and the next resolved hit retries.
- **Promotion holds the permit first.** The import's lease waits for it (up to
  its 100 ms acquire budget, or it reports `RejectedGateBusy`). The import then
  re-reads a `SharedPromote` FORWARD row, which the #9678 gate stops. The gate
  (and the #9714 peer-delete guard) reads only the forward row, so this holds
  for a forward-hit promotion, and for a reverse-hit promotion only when the
  forward was promoted with it (next bullet).
- **Reply-first promotion (fold 2, Option B).** A reply hit promotes its
  reverse companion R. When this worker also holds the forward F as a
  promotable peer row, F is the current incarnation (`synced_row_incarnation`)
  and F's owner RG is locally active in the HA view the hit's own verdict
  used, F is flipped, published, origin-cleared, steered and fanned out with R,
  under the same permit (it already claims `[R, F]`). Every check for both
  rows runs before either flip. Otherwise R is promoted alone, as before.
  Forward hits are unchanged and never promote their reverse.
- **Split RG: F's owner stays authoritative.** When F's owner RG is not active
  here (the RG that holds the flow's source-NAT allocation lives on the peer),
  only R is promoted. F stays a peer row, so the peer's imports and deletes of
  F legitimately apply: that is the owner replacing or ending its own flow.
  Imports and deletes still meet #9714 for R where it applies.
- **Origin bit.** The conntrack origin-bit clear uses
  `update_session_cluster_synced_origin_under_permit`. The gated variant needs
  an Idle tuple and would decline silently under the promotion's own permit.
  Debug builds assert that one of the passed permits fences the key.
- **Only the current incarnation is promoted.** An import or a delete that
  COMPLETED before the permit was taken has already rewritten shared authority
  and queued this worker's repair, so the worker row may name a superseded or
  deleted incarnation. Under the permit, before the flip, the promotion
  re-reads the shared row (`synced_row_incarnation`, one shared lookup per
  attempt) and promotes only if it is present, still peer-synced, and names the
  worker row's incarnation: the same NAT decision and, when the shared row
  carries one, the same RT_FLOW session id. Generation is not compared: the
  worker row does not store it, and a same-incarnation resend bumps it. A
  shared id of 0 is the legacy sentinel (the worker mints its own id for such
  a row) and proves nothing, so such a row is never promoted (fold 3, below).
  Otherwise nothing changes: the queued `UpsertSynced` or `DeleteSynced`
  repairs the row, and a later hit promotes the current incarnation. Without
  this, the stale row overwrote shared authority (or resurrected a deleted
  forward without its companion), and the queued repair was then refused as a
  local-ownership clobber.
- **Every check runs before the flip.** The #10612 stale-replay fence used to
  return after the flip, leaving the worker row `SharedPromote` and the shared
  row peer-synced. It now runs first and flips nothing, so no outcome other
  than a full promotion changes the worker row, shared authority, the origin
  bit, steering or the sibling queues.
- **A deferred packet is not cached.** Flow-cache hits never promote and
  forwarding entries never expire, so a packet whose promotion was deferred
  and then seeded the cache would leave the owned flow peer-synced for its
  life. `ResolvedFlowSessionDecision::promotion_deferred` keeps it out of the
  cache when the deferral needs a resolved hit to clear: a refused permit
  (transient), a superseded shared row (bounded by the worker's next command
  drain; a cache entry seeded from the old row would outlive the repair,
  because a cache hit checks only that its backing row is live), a refused
  materialize of a reply's forward partner (`PartnerRefused`, fold 3), and a
  zero shared session id (`Unproven`, fold 4: never promoted, but a queued
  same-NAT replacement installs in place without evicting the cache, so a
  cached decision would outlive it). A shared row that is absent (the queued
  delete evicts the cache itself), already locally owned (a sibling promoted
  it; shared authority already protects the flow) or a stale-replay fence
  (permanent until a purge) does not suppress the seed.
- **Refusal costs no allocation.** While a holder lasts (a lease's drain, up to
  100 ms, or a whole clear), every resolved hit retries. A non-allocating
  pre-check (`TupleGate::install_claim_would_refuse`) refuses then without the
  keys and permits Vecs, the admission Arc and a gate-entry insert and
  rollback.
  `try_acquire_installs` stays the authority.
- **The importer judges ownership after its lease.** It loaded its HA view
  before the lease, to prepare the lease keys. An import that waited on the
  promotion's permit could therefore judge the published `SharedPromote` row
  with a view from before the RG activated, read it as replaceable and free T1
  (the row's generation is 0, so the #2170 check never fires). The #9678 gate
  and the two steering publishes now use a view loaded after the lease, as the
  delete path already did. The worker's load of the activated view happens
  before its permit release, which happens before the lease, so the reload
  sees the activation or a later state.
- **When it happens.** A different translation from a non-stale later send
  takes a new incarnation of a reused 5-tuple on the old owner, while this node
  still holds the predecessor. The generation check refuses only strictly older
  sends, so it does not stop such a row. `docs/log/18552.md` has the full
  conditions.

Pinned by:

- `afxdp/tests_promote_permit_18552.rs`: v4 and v6, with T1 seeded through the
  import and the worker drain:
  - a late import inside the flip..publish window, on the promoting thread;
  - a concurrent late import on another thread, parked on the promotion's
    permit;
  - the converse: a held import lease defers the promotion, and the next hit
    promotes;
  - an import and a peer delete that completed before the permit: no
    promotion, and the next hit after the repair promotes the current
    incarnation;
  - the stale-replay fence flips nothing;
  - an import that loaded its HA view before the RG activated and waited on
    the promotion's permit is still stopped by #9678;
  - the permit spans the sibling fan-out, a lease on only the reply tuple
    refuses the promotion, and an in-window peer delete is refused by #9714;
  - on the real poll pipeline and flow cache: a refused promotion and a
    superseded one do not seed the cache, and a later owner packet promotes;
  - reply-first: a reply hit promotes the pair, after which a late
    different-translation import of F is stopped by #9678 and a peer delete of
    F is refused by #9714 (`RefusedLocalOwned`); in a split RG only R is
    promoted and F's owner's import applies; with F superseded only R is
    promoted.

**Cycle 2 and fold 3: reply-first with F not yet here, and the zero id
(#18552).**

- **Reply-first with F not yet on this worker (cycle 2, Codex P1).** A reply
  hit promoted R alone when this worker held no forward row F, and R's
  promotion left nothing to retry F, so shared F stayed peer-synced and the
  #9678 and #9714 gates stayed blind for the flow's life. Now, when shared F is
  a current, peer-synced forward row with a non-zero session id whose companion
  is R and whose owner RG is locally active, F is materialized from shared
  under the same permit, through the #19153 core
  (`materialize_current_shared_under_permit`), and the pair is promoted; F's
  queued upsert later meets a local row and is refused. F is not the row this
  packet resolved against, so the core classifies nothing for it
  (`classify_against` `None`) and F takes none of the reply's TCP flags and
  no fabric adoption: its close state and idle window are a clean install's,
  while R handles the reply's FIN or RST as it always has. A split RG still
  promotes R alone.
- **A refused materialize of that F promotes nothing (fold 3, r24 P3-1).** If
  the install itself refuses F (a persistent lease hold that cannot be joined,
  a directory conflict, a companion the permit does not fence), R is NOT
  promoted alone: the promotion reports `PartnerRefused`, keeps the packet out
  of the flow cache, and the next resolved reply retries. Once F's queued
  upsert lands, the retry finds F present and needs no materialize. R alone
  stays the outcome only for a split RG, and for an F that is already locally
  owned, absent or superseded in shared.
- **A zero session id is never promoted (fold 3, the user's decision).** The
  identity rule (`same_synced_incarnation`) compares the NAT decision always
  and the session id only when shared carries one, so a zero shared id proves
  nothing: a legacy peer can replace, or delete and recreate, a tuple under the
  same translation while this worker's `UpsertSynced` is still queued (Codex
  cycle-1 P2). A peer-synced shared row with id 0 and the same NAT is
  `Unproven`, and a promotable synced row whose shared id is 0 is never
  promoted: neither as the hit row nor as a reply's forward partner F. A reply
  hit whose F is zero-id promotes NOTHING, R included, so a zero-id F can never
  leave R promoted alone. With F absent here, the zero id is judged before
  shared F's owner RG, which is the value the import carried rather than this
  worker's own derivation. Both rows stay peer-synced and keep forwarding on
  the synced path. The skip is TERMINAL, and (fold 4, codex-c P2) the packet
  does NOT seed the flow cache: a zero id cannot tell this row from a legacy
  peer's same-NAT replacement whose `UpsertSynced` is still queued, that
  upsert replaces the row in place without evicting the key's cache entries
  (only a delete does), and a cache hit checks only that the backing row is
  live, so a cached decision (its installing table, its egress) would keep
  forwarding after the repair. Such flows therefore take the slow path for
  every packet. Cycle 2 instead reconciled a
  zero-id row from shared and promoted it; Codex's re-check found that the
  reconcile installed shared's owner RG (0 from a legacy peer) over F's
  locally derived one, the equality test masked it, and the owner check that
  followed promoted R alone, which is the original harm. The reconcile is
  removed.
- **No current-version producer emits a zero shared id.** A current Go
  receiver hands the helper the wire's `RTFlowSessionID`, else the wire's BPF
  `SessionID`; a current sender always stamps a non-zero `SessionID` (the
  adopted stable id, else a fresh mint); and every helper-side shared publish
  of a promotable row carries a worker-minted id or its forward's. The census
  is in `docs/log/18552.md` (fold 3).

No row flips until every R and F check has passed. A materialize followed by a
failed check or a declined flip leaves a consistent synced replica of current
shared content (the row the queued worker command would have installed), never
a half-promoted one. Pinned by `afxdp/tests_promote_permit_18552.rs` (v4 and
v6): reply-first with F's upsert queued, then a late import (#9678, T1 kept)
and a peer delete (`RefusedLocalOwned`); the same shape with a FIN or RST
reply (v4), where the materialized F's close state stays a clean install's
and R's equals its F-present twin's; a refused F materialize that
promotes nothing, suppresses the seed, and pair-promotes once the cause
clears; a zero-id hit row (and a legacy same-NAT replacement) never promoted;
a zero-id shared hit materialized but not promoted; a zero-id F on a reply
(with R zero-id, and with R proven current) and a zero-id F absent here, each
promoting nothing; Codex's exact shape (shared F owner 0, worker F owner
active), where R is not promoted and the later peer delete takes the pair
together; on the poll pipeline, a zero-id owner hit that is neither promoted
nor cached, and a zero-id replacement B (same NAT, another installing table)
whose drained upsert the next packet is judged on, not A's cached decision;
and the proven-current control (worker counters and view kept).

What is NOT covered (residuals, `docs/log/18552.md` has the detail):

- The coordinator's RG demote (`demote_shared_owner_rgs`) rewrites shared rows
  without the tuple gate, so it is not serialized against a promotion that
  straddles it (pre-existing, r23 P3-3).
- A worker replica whose shared row was deleted but whose `DeleteSynced` push
  was refused on a full worker queue stays peer-synced and is no longer
  promoted (it used to resurrect the deleted shared row). It forwards until it
  idles out. The census of every shared-removal path found no LIVE flow left
  in this state.
- No cell covers NAT64 or NPTv6 pairs; the pair keys come from
  `reverse_session_key`, which handles them, but that is a code read.
- **Mixed-version ISSU (folds 3 and 4).** Sessions taken over from an
  old-version peer whose sync records carry no session id (shared id 0) are
  not converted to local ownership on the new owner. They keep forwarding as
  peer-synced rows, so the old peer's later delete, or an import of a
  different translation, can still drop one: the #9678 and #9714 gates
  protect only promoted rows. They are also never seeded into the flow cache,
  so every packet of such a flow takes the slow path on the owner for the
  flow's life (performance only). Their shared copies also never carry the #9951/#10312 leak
  stamp (only a promotion publishes it), so a worker that re-materializes one
  from shared after its leak route was removed does not revoke it; the worker
  row it already holds keeps its own materialize-time stamp.
- **A persistently refused partner materialize (fold 3).** If F's install is
  refused for as long as F's queued upsert has not landed, every reply takes
  the slow path and R is not promoted (forwarded, not dropped). The upsert
  bounds it in the P1 shape; a refusal that also defeats the upsert would not
  be bounded.

- `afxdp/tests_late_synced_publish_18550.rs`: v4 and v6; the late-publish,
  shared-local and worker-local shapes;
- `afxdp/session_glue/lapsed_replica_reimport_18550_tests.rs`: v4 and v6;
  the lapsed-row revive cell, plus standby, live-anchor and local-row controls.

**Materialize-on-miss vs the commit-time policy-delete batch (#19153).** A
worker that misses its own table and finds the flow in the shared map
materializes the shared row into its table
(`session_glue::apply_deferred_shared_materialization`, after the Owner
verdict). That is how a node
serves a taken-over flow whose replica this worker lacks. An import fans
`UpsertSynced` replicas out to every worker, so most first packets after a
takeover are worker synced hits, which #18552 promotes. Materialize is the
fallback: a prewarm or upsert dropped under queue pressure, a respawned
helper's empty tables (where every flow materializes), and alias and
companion gaps. Until #19153 the materialize took no tuple-gate permit. The commit-time policy-delete batch
(`ha/session_domain.rs::delete_policy_batch`, #10512, the session
invalidation of #6948) does this:

- it leases every item key and captured companion;
- it pushes `DeletePolicyBatch` to every worker and waits for all acks;
- only then does it remove the shared rows, probe the workers and repair.

A worker that had acked could take the flow's next packet in between, find
the shared row the coordinator had not removed yet, and materialize the
revoked incarnation again. The probe then found it and republished its mirror
row, and it kept forwarding under the revoked decision until it idled out.

Now the materialize joins the worker install protocol:

- **The permit.** It takes the non-blocking install permit on the captured
  key and its companion tuple, after the non-allocating
  `install_claim_would_refuse` pre-check. A held lease (the batch, an HA
  import or delete, a pressure shed) refuses it.
- **The re-read.** Under the permit it re-reads the shared row
  (`materialize_current_shared_under_permit`). A permit alone is not enough:
  the shared entry was captured at resolve time, and a lease can remove the
  shared rows and drop between that capture and the permit.
- **What it installs.** It installs only if the shared row still names the
  incarnation the resolve captured (`same_synced_incarnation`, the identity
  rule #18552's promotion uses). That means the same NAT decision, always, and
  the same session id when the shared id is non-zero. What it installs is the
  CURRENT shared content, never the capture. So a zero-id (legacy) shared row
  that matches on the NAT decision alone installs its current state, not the
  capture's.
- **A refusal.** A refused permit or a refused install returns
  `install_failed`. The packet forwards on its resolved decision, the poll seed
  gate keeps it out of the flow cache (`poll_descriptor/mod.rs`,
  `flow_cache_install_failed`), and the next packet resolves and retries. The
  persistent-hold acquire runs after every check, so a refusal changes nothing.
- **The packet after a change: classify before apply (folds 1-2, Codex P1
  and P2).** The packet's resolve, Owner verdict, deferred promotion and
  deferred forwarding revalidation were all derived from the capture, while
  the materialize installs current content. So under the permit, after the
  re-read and BEFORE anything is installed, the core compares the current
  row with the capture (`materialize_current_shared_under_permit` with the
  capture as `classify_against`, `materialize_divergence`). Compared:
  - the whole decision (resolution, NAT, routing table);
  - every metadata field: zones and their vintage, ingress identity, NAT
    scope, NAT64 reverse, owner RG, fabric ingress, direction, alias
    provenance, the admitting policy id, session logging, the idle timeout
    and the policy counter. None is exempt: `policy_counter_idx` feeds the
    TUN-origin exemption and `policy_counter.is_some()` bypasses the #10612
    replay fence;
  - `source_nat_static` (SNAT provenance);
  - for TCP, the close class and handshake stage, decoded as the install
    decodes them (a legacy 0 stage is Established);
  - the leak incarnation (#9951), as the incarnation each row resolves under.
    A zero stamp carries no provenance and resolves on current forwarding,
    which is the live incarnation, so the core's own zero-to-live derivation
    for a peer-synced row, or a sibling's live stamp, equals an unstamped
    capture; a stamp from a removed leak does not.

  The session id is the identity rule's (`same_synced_incarnation`), checked
  first. Origin, the HA generation, the publisher's last flags, packet
  counters and clocks, PPTP call ids and the publisher's lease hold are not
  compared. Some are read elsewhere on the packet path, so each has its own
  reason (fold 3 corrected fold 2's "nothing reads them";
  `materialize_divergence`'s doc has the list): the install takes the CURRENT
  origin and joins the CURRENT lease hold after the classification, the
  service counters and clocks only rise within an incarnation, the
  generation's only consumer (the synced purge) is never armed with a
  materialize, and the flags' close class and handshake stage are compared,
  decoded. Equal: the row is installed with this packet's TCP flags (close
  state, timeout) and fabric adoption, and every capture-derived
  effect stands. Different, or the captured incarnation absent or superseded:
  the current row is installed clean (its own carried flags, no adoption), so
  a dropped RST or FIN cannot have reset or closed it; the promotion and the
  revalidation are dropped (each would write the capture's content over the
  installed row); and the packet is dropped (its frame recycled, as the
  post-verdict input-filter drop does). The next packet resolves the
  installed row as a worker hit and promotes it, except on the wire-alias
  path below.
- **The wire-alias capture (fold 3, Codex re-check P2).** A translated packet
  redirected over the fabric resolves through the shared forward-wire alias:
  on a local miss, and also when this worker's own row is a fabric wire
  placeholder (fabric ingress, SNAT only, `is_fabric_wire_placeholder`). A
  materialized row of such a flow is itself a placeholder, so every later
  packet comes back to the alias. Every writer updates the canonical row and
  the alias in separate lock sections, canonical first: the ct-slice and the
  completing cache hit restamp the handshake stage, the policy rebind
  (`restamp_shared_policy_entries`) rewrites the policy and zone fields, and
  every publish writes the canonical row, then the NAT map, then the wire map.
  So the alias can lag, in any field, for as long as its writer is descheduled
  between the two sections. Before fold 3 the capture was the alias: the
  materialize re-read the canonical row, found the lagged field different and
  dropped the packet, and did so for every packet until the writer caught up.
  Now the resolver captures the alias's CURRENT canonical row whenever the
  alias slot is that row's republication: a forward row under the alias's key
  whose own wire key is this packet's tuple
  (`shared_ops/lookup.rs::lookup_shared_forward_wire_capture`). So the capture
  and the re-read agree by construction. The rule is the wire key, not the
  alias's session id: a publish of a new incarnation under the same tuple and
  translation writes the canonical row first, so in that window the alias's id
  is itself the lagging field. The bound, for a SUCCESSFUL canonical capture
  only: a drop needs a canonical write inside that one packet's
  capture-to-claim window, so each such write drops at most one packet per
  worker, and lag between the alias and its canonical row drops nothing,
  however long it lasts. A canonical row that is absent, a reverse row, or
  under another translation is a delete or a replacement, not lag: the alias
  itself stays the capture and is dropped as before (`SharedAbsent`,
  `Superseded`). Those obsolete-alias drops are outside this bound: after a
  translation-changing replacement the old wire alias is never removed
  (#19179, pre-existing), so every packet still arriving on the old wire
  tuple is dropped and counted, with no canonical write involved. Cost: one more shared-map lock and one clone per alias hit,
  never nested with the wire-map lock.
- **The drop counter.** Every such drop counts in
  `MATERIALIZE_DIVERGENCE_DROPS`, exported as
  `ProcessStatus.materialize_divergence_drops` and the Prometheus counter
  `xpf_userspace_materialize_divergence_drops_total`. For a successful
  capture, a drop needs a shared write inside one packet's capture-to-claim
  window (microseconds) that changes a compared field (fold 3 removed the
  wire-alias lag that broke this bound). Read it as a delta across a
  takeover, not as an invariant zero: a sibling's promotion or restamp that
  lands inside a window still drops that one packet. The counter ALSO counts
  obsolete-alias drops, which are not bounded per write: packets on the old
  wire tuple of a translation-changing replacement resolve an alias that is
  never removed (#19179) and drop every time. A rise without failover
  activity, concentrated on one flow, points there, not at divergence.
- **Cost.** One materialize attempt per flow per worker, unless it is refused,
  in which case the flow's next packet tries again for as long as the cause
  lasts. A held pair costs the non-allocating claim pre-check (lock
  operations). A live local incumbent that refuses a non-adopted install
  (#10582) is judged on the worker's own table before any claim
  (`SessionTable::holds_local_row`), so it costs one probe. Only a refusal
  inside the core (a persistent hold that cannot be joined, a directory
  conflict, a companion the claim does not cover) pays the claim, the shared
  re-read and the release on each attempt.

The lock order is the permit, then the shared lock. That is the order of
promotion and the HA import (a lease, then the shared lock), and the permit is
never waited for.

Pinned by:

- `afxdp/session_glue/policy_batch_materialize_race_tests.rs`: the end-to-end
  repro. A mock worker runs the real `DeletePolicyBatch` handler, then
  materializes the next packet before it acks. The batch must not leave the
  revoked incarnation on the worker.
- `afxdp/session_glue/materialize_permit_19153_tests.rs`, one property per
  cell, through the materialize wrapper:
  - a completed removal between the capture and the materialize;
  - a held lease on the pair or on the reply tuple alone, then a retry;
  - a superseded capture (new id, or new translation);
  - the control, including a locally owned shared row;
  - zero-id: the current content is installed.
- `afxdp/session_glue/materialize_core_19153_tests.rs`: the core's six
  outcomes and the table each leaves; a worker-local #10582 refusal allocates
  nothing (no claim); the identity predicate's table and its #18552 consumer on
  a NAT-only change; and fold 2, v4 and v6: a differing row installs without
  the packet's RST or FIN (close state and timeout an import's), an equal row
  takes the FIN, a differing row never takes fabric adoption, and the field
  table (every authority field drops, every refresh field does not).
- `afxdp/tests_wire_alias_lag_19153.rs` (fold 3), on the real poll pipeline
  with a fresh flow cache per packet: worker A's canonical row is ahead of its
  wire alias (handshake Established vs Pending, a policy rebind, or a new
  incarnation of the same tuple and translation mid-publish), and three
  translated fabric packets on worker B resolve the alias (the first on a
  miss, the rest through B's placeholder row). None is dropped, v4 and v6.
  Controls: a change published inside the first packet's capture..claim
  window still drops that one packet and the next forwards; the old wire alias
  of a replaced incarnation (new session id and source port) is never
  forwarded and installs nothing.
- `afxdp/session_glue/leak_revoke_9951_tests.rs` (L1-L3): on a removed and
  re-added leak, a current row stamped with the revoked incarnation drops the
  packet and is not promoted; one stamped with the live incarnation, and the
  core's zero-to-live derivation with no race at all, are equal.
- `afxdp/session_glue/shared_replica_hold_17683_tests.rs`: a refused
  materialize takes no persistent hold.
- `afxdp/tests_promote_permit_18552.rs`: on the real poll pipeline, a refused
  materialize forwards but does not seed the flow cache, and the next packet
  after the lease drops materializes; with no promotion armed, the
  materialize's `install_failed` alone keeps the packet out of the cache; and
  the capture-replacement matrix (zero and non-zero ids): a logging-only,
  counter-only, owner-RG, NAT, valid-zone or revoked-leak replacement is not
  forwarded, publishes no `SharedPromote`, does not seed the cache and counts
  one drop; an RST or FIN replaced by a valid-zone row leaves that row's close
  state and idle window exactly as an ACK's clean install does; the next
  packet forwards on the current row and promotes it when its id is non-zero
  (a zero-id row is never promoted, #18552 fold 3); and the control, a FIN on
  an unchanged row, is forwarded with its close state applied.
- `protocol/tests.rs` (`process_status_materialize_divergence_drops_roundtrip_19153`),
  `pkg/dataplane/userspace` (`TestMaterializeDivergenceStatusWire19153`) and
  `pkg/api` (the #13280 emit cells): the counter's wire key and metric.

Not covered: how often the race fires on a live cluster. Measuring it needs a
policy commit that invalidates active failed-over flows under load.

**#7209 — an admitted import with no kernel session map is now visible.** After
the reservation, `upsert_synced_session` publishes the row to the kernel session
map. That publish sat behind one conjunction:

```rust
if synced_entry_allows_local_replace(..) && let Some(fd) = ..session_map_fd
```

whose two operands mean opposite things. The FIRST failing is correct: THIS node
is forwarding-active for the entry's owner RG (or the owner RG is 0 and any RG
is forwarding-active here), so the coordinator leaves the
steering publish to the workers, which publish only after their own
local-replace guard admits the entry (see "Late imports on an active owner"
below; this sentence previously read "the peer owns the redundancy group", the
inverse of what `synced_entry_allows_local_replace` tests). The SECOND
failing is a gap — the entry is recorded in the shared `synced` map and answered
to Go as installed, while no kernel row exists, and `SyncedImportOutcome::Applied`
is returned with no refusal reason. `bpf_maps.session_map_fd` is `None` before
the first successful reconcile and between `stop_inner` and the next
`reconcile::bringup`, so an HA standby taking bulk sync before its first snapshot
apply lands there for every session in the batch.

**That is not a loss today**, and the counter is not an alarm. Every `reconcile`
replays the shared synced map once the new session map is up, so an entry
recorded while the fd was absent is published by the next reconcile.

**Corrected by #8157 (PR #8171) — the capture→replay window is closed by construction, not
by the mutex.** This section previously said `teardown::tear_down` captures the
whole map via `snapshot_shared_session_entries()` before `stop_inner(false)` and
that an entry arriving between that capture and the replay was excluded only by
the snapshot-wide `ServerState` mutex. That was true when written and is no
longer: `replay_preserved_sessions` (`reconcile/bringup.rs`) now derives the
replay set from the LIVE shared map at replay time — after every arrival the
reconcile could race — carrying `filter_replayed_synced_sessions` with it so a
remapped-tunnel session is not resurrected. `stop_inner(false)` does not clear
`sessions.synced` (the clear is gated on `clear_synced_state`, which only full
shutdown passes, #6652), which is what makes the live read sound. The historical
shape is recorded here because the mutex-based reasoning it supported still
appears in older comments.

That mutex is what #7209 PROPOSES to remove for `sync_session` — still open at
the time of writing; `sync_session` continues to dispatch under it — which is why
the counter landed first. Before #8171, an import arriving in that window would have been
recorded, acked to Go as installed, never published and never replayed — with no
signal anywhere. The conjunction is therefore split into one authority,
`publish_synced_entry_or_note_unpublished`, and the absent-map arm bumps
`xpf_userspace_synced_import_unpublished_total`. It counts the GAP only: the
owner decision is not counted, or the metric would sit permanently nonzero on a
healthy node, and a publish that was ATTEMPTED and failed stays with the #1789
`session_publish_errors` counter. Whatever deferred-and-replay design accompanies
#7209 can then be shown to drive this counter to zero rather than asserting the
property from a reading of the lock graph.

**#5305 — the forward install is transactional.** A forward cluster-synced
install writes the pinned BPF session mirror FIRST, then mirrors the entry to
the Rust helper. If the helper mirror fails (connect/write/decode), the install
RESTORES the BPF pre-image before returning — it rewrites the prior value, or
DELETES the key if it was absent — so a failed install leaves the BPF map
exactly as it was. Without this, the pinned map would hold a session the helper
never received: a split truth the GC and the fallback bulk export
(`ExportOwnerRGSessions`) would propagate as if the install had succeeded,
producing nondeterministic HA session ownership after takeover. The pre-image
snapshot, the BPF write, the helper mirror, and the compensating restore all run
under `m.mu`, so the sequence is atomic against any other `m.mu`-holding path;
the per-peer receiver apply loop is single-threaded (`installClusterSyncedV4` in
`pkg/cluster/sync_conn.go`), so no concurrent install of the same key races. The
existing health behavior is preserved: `recordSessionMirrorFailureLocked` still
fires on the failure (takeover stays disarmed until the socket is proven healthy
again), and `recordSessionMirrorSuccessLocked` still clears the sticky #5247 flag
only on a genuine success. This is distinct from #5247/#5255, which self-heal the
sticky mirror-failed flag but do NOT restore the BPF pre-image. Reverse entries
are never mirrored to the helper (it synthesizes the reverse companion locally),
so they take no compensation — they only write the BPF mirror.

The pre-image snapshot's *absent* classification (`snapshotBPFSessionV4Locked` /
`snapshotBPFSessionV6Locked` → `bpfSessionReadAbsent`) accepts the SAME
key-not-found error set as the Layer-1 `dataplane.sessionNotFound` predicate —
`ebpf.ErrKeyNotExist` OR `unix.ENOENT`, via the shared `dataplane.IsKeyNotFound`
helper (#6194) — so both transaction layers agree on what "key absent" means.
Any OTHER read error is surfaced and the install is refused (the fail-safe
direction): the snapshot never guesses a pre-image it could not read. With the
production cilium `bpfShim` the two sentinels never diverge (a missing lookup
yields `ErrKeyNotExist`, not bare `ENOENT`), so this is a consistency fix rather
than a live-bug fix.

Locally-created forward sessions take a parallel path: `SetSessionV4()` /
`SetSessionV6()` install into the kernel/BPF maps, then mirror the forward entry
— and ONLY the forward entry — to the local Rust helper over the session control
socket. The request resolves egress/zone/tunnel-endpoint metadata from
`m.lastSnapshot`.

**#18515: the zone ID is recovered, not widened.** Zone IDs are the full u32
`StableZoneID` since #16557, but the session value (`dataplane.SessionValue`,
which is also what crosses the cluster sync wire) and the helper's binary
event-stream session frames carry only its low 16 bits.
`fillSessionSyncValue` resolves that u16 against the zones published to the
helper (`m.lastSnapshot.Zones`, the post-#3719-quarantine set;
`resolveTruncatedZone`): the unique zone whose full ID has those low bits
supplies both `ingress_zone_id`/`egress_zone_id` and the zone name. Two zones
with different full IDs that share low 16 bits are ambiguous: the request
carries an ID with the same low bits that no published zone has
(`unattributedZoneID`), so it binds no local zone and is never merged into
another zone. Zone 0 would not do: an arrival on an interface in no zone
has arrival zone 0 and would be judged the session's owner. A one-shot warning
names the value, because established flows in those zones will not survive a
failover until one zone is renamed. A zone whose ID has low 16 bits 0 cannot be
carried at all (0 is the session value's "no zone"). The match consults only
the receiver's zones: a zone that exists only on the sender (node-scoped, or
during config-sync skew) and shares low 16 bits with a local zone is attributed
to that local zone and its owner RG (1/65536 per such pair; the odds that
some pair in a configuration collides grow with the zone count, about 7% at
100 zones). The residual — the u16 fields themselves — goes
away only by widening the session value and the HA wire. Zero-extending the u16 instead — the pre-#18515
behaviour — sent an ID no zone has, which the helper prefers over the name;
every peer-synced session then judged every hit FOREIGN
(`session_hit_authority`), reply traffic was default-denied as its own
wan->lan flow, and every established flow died on HA failover.

**#8015: one upsert, not two.** Until #8015 the mirror also sent an explicitly
built `is_reverse=1` companion, added under #310 so the helper would hold the
reverse before RG activation. That second request was redundant:
`upsert_synced_session` (`userspace-dp/src/afxdp/ha/session_import.rs`) calls
`synthesized_synced_reverse_entry` for EVERY non-reverse import — a total
function on forwards — and publishes both halves through
`publish_shared_session`. A single forward upsert therefore already leaves a
COMPLETE PAIR; the #5674 shared-map ENTRY cap is three times the replicated
node's one-table ceiling: N local rows + 2N peer forward/reverse rows = 3N
total (#18687). Synthesis happens
AT IMPORT, which is earlier
than the Go pre-install ever was, so #310's invariant is satisfied by the
request that remains — and the helper's companion is the better one, because it
resolves egress/FIB, fabric/tunnel and owner-RG against live node-local state
where the control plane could only copy the forward's (#5698).

What the second request added was a failure mode. If the helper SEMANTICALLY
refused the forward (`RejectedCapacity` and friends — a transport failure aborts
the batch instead), the explicit reverse still went out and published alone: a
reverse-only entry with no forward, which a later delete of that forward does
not remove, because `delete_synced_session_gen` derives the companion from the
STORED forward and there is none. It idles out under `reap_expired_sessions`.
#8015 removes the sender AND closes the door: `upsert_synced_session` now
REFUSES an entry that arrives already flagged `is_reverse`
(`SyncedImportOutcome::RejectedStandaloneReverse`, wire token
`synced-import-refused:standalone-reverse`), because a reverse entry is derived
state and can never be standalone authority.

With one request the #5007 single-snapshot build and the #5698 contiguous
transmit are both vacuous — there is no second half to resolve against a
different `m.lastSnapshot`, and none to be interleaved away from — so the mirror
takes the ordinary per-request path (`syncSessionV4Locked` /
`syncSessionV6Locked`) and `syncSessionPairLocked` / `sessionPairMaxRequests`
are gone. Bulk paths are unchanged: the delete chunks (up to
`sessionHelperDeleteChunk`, 256) and the authoritative clear-all keep the
per-request `m.sessionMu` discipline on purpose, because holding it across a
256-request chunk would starve live session installs for minutes — the harm the
#5380 fast-fail exists to bound.

Pinned by `TestMirrorSessionSendsOnlyTheForwardUpsertV4_8015` / `...V6_8015`
(`pkg/dataplane/userspace/session_mirror_single_upsert_8015_test.go`), which
assert the exact request set rather than the absence of a flag, and by
`upsert_synced_session_refuses_standalone_reverse_8015` (`afxdp/ha_tests.rs`),
whose control leg re-measures the forward-only-leaves-two-entries fact the
deletion rests on.

That is only one direction of the userspace integration. Locally-created
userspace sessions do **not** flow back through `SetClusterSyncedSession*`.
They are exported through:

- the continuous userspace event stream (steady state), or its
  `DrainSessionDeltas(...)` fallback poll when the stream is down.
  The two legs are alternatives, never both authoritative for one delta
  (#16627): the helper mirrors a delta into the RPC-fallback buffer only
  when its lossless event-stream enqueue did not succeed (the delta
  carries its assigned stream sequence in `stream_seq` on the stream
  leg; a fallback-only copy carries 0); and the daemon's 5 s connected
  tick discards only
  fallback copies at or below the stream's applied watermark
  (`LastAppliedSequence`), queueing any copy the stream never carried,
  so an already-streamed delta can never be replayed with a fresh
  generation that would resurrect a closed session or delete a live
  successor on the standby
- a one-shot `ExportOwnerRGSessions(...)` bulk republish, triggered by an
  event-stream **FullResync** (a #2874 sequence gap or a #2442 delta-ring
  overflow) — **not** by the demotion-prep path

## Wire Protocol

### Transport

Session sync uses TCP over the fabric overlays:

- `fab0` — primary fabric
- `fab1` — optional secondary fabric

When a management VRF (`vrf-mgmt`) is configured, sockets are bound to it with
`SO_BINDTODEVICE`; otherwise they use the default routing table. One
deterministic side initiates per fabric. `TCP_NODELAY` is enabled.

### Header

```
[0:4]   Magic "BPSY"
[4]     Type (uint8)
[5:8]   Reserved
[8:12]  Payload length (uint32, little-endian)
```

### Decode Contract: which short reads are legitimate (#7175)

A session payload may legitimately be SHORT — that is how the wire is extended.
Every field appended since the original format is length-gated, so a newer peer's
record decodes on an older node, which stops after the last field it knows:
`Generation` (#2170), `AppTimeout`/`PolicyCounterIdx` (#3301), `ConfigEpoch`
(#5274), `RTFlowSessionID` (#5212), `IngressIfaceFold` (#7095). An absent
extension reads as 0, meaning "legacy peer", and that is not an error.

**But a short read is only legitimate PAST the forwarding-semantic block.**
`SessionID`, `PolicyID`, both zone ids and the NAT fields are not extensions —
no encoder version has ever omitted them — so a payload that stops before them
is malformed, not old. Before #7175 the decoder accepted one anyway, returning
`ok=true` with every one of those fields left at **zero**.

Zero is not "missing" here — these are *values the standby installs and carries*,
and they become live forwarding state on the next failover. A decoder must not
report success for input it did not decode.

> **Correction.** An earlier version of this section claimed that zone id 0
> against zone id 0 is matched by a `from-zone any to-zone any permit` rule with
> no zone guard, citing #6682. That was the **problem statement of a closed
> issue**, not current behaviour. **Two** mechanisms make it false: #3110 fenced
> every rule tier against zone 0 — `policy.rs` records that the rule-tier block
> "is skipped entirely when either zone id is 0, which correctly stops every rule
> tier — zone-pair, from-any, to-any, both-any and junos-global — from matching"
> — and #6682 then made an unzoned **ingress** an explicit deny. A zero zone pair
> does **not** reach a wildcard permit.
>
> The corrected version was already recorded in this repo, at
> `compiler_wireguard_plaintext_warn_5618_test.go`, before the superseded claim
> was written here.
>
> The decode contract does not depend on that claim and is unchanged. What a
> zero-zone session does downstream once installed is **not** established here
> and should be measured rather than asserted. The precondition is a malformed frame no legitimate encoder emits
(fabric corruption, a version-skewed or buggy peer, a compromised peer), which is
narrow — and is exactly the case where fail-open decoding is worst, because the
receiving node has no other check.

`decodeSessionV4Payload` / `decodeSessionV6Payload` now return `ok=false` for a
payload truncated before that block; v6 has TWO such blocks because its 16-byte
NAT addresses are carried separately. Everything from the counters block onward
remains length-gated. Rejections increment `SyncStats.MalformedRecordsDropped`
and log — a silently skipped install is how corruption hides.

The same contract applies to the DHCP full-set push
(`decodeDHCPLeasePayload`), which returns an `ok` flag. It matters more there
than it looks: a full-set push **replaces** the peer lease set, so returning a
truncated prefix deletes every lease past the cut on the standby. Two cases are
distinguished deliberately:

| frame | disposition | why |
|---|---|---|
| a record CUT mid-stream (declared length overruns the buffer) | **reject**, retain prior set | part of a lease is gone |
| count over-declared, every shipped record whole | accept | no data lost, only the count is wrong |
| trailing bytes after the last record | accept | the #5073 full-set seq trailer is appended exactly so old decoders ignore it |

The retain-prior-set disposition mirrors the stale-sequence guard in the same
switch ("standby retains newer set").

### Message Types

| Type | Name | Direction | Purpose |
|------|------|-----------|---------|
| 1 | SessionV4 | Primary -> Secondary | Incremental IPv4 add/update |
| 2 | SessionV6 | Primary -> Secondary | Incremental IPv6 add/update |
| 3 | DeleteV4 | Primary -> Secondary | IPv4 delete |
| 4 | DeleteV6 | Primary -> Secondary | IPv6 delete |
| 5 | BulkStart | Primary -> Secondary | Start of bulk transfer |
| 6 | BulkEnd | Primary -> Secondary | End of bulk transfer |
| 7 | Heartbeat | Bidirectional | Keepalive |
| 8 | Config | Primary -> Secondary | Full config text |
| 9 | IPsecSA | Primary -> Secondary | IPsec SA names from `swanctl --list-sas`: child SA names, or the IKE connection name for an IKE SA with no child yet (#9511) |
| 10 | Failover | Bidirectional | Remote failover request |
| 11 | Fence | Bidirectional | Peer fencing |
| 12 | ClockSync | Bidirectional | Monotonic clock exchange |
| 13 | Barrier | Primary -> Secondary | Ordered demotion marker |
| 14 | BarrierAck | Secondary -> Primary | Barrier acknowledgement |
| 15 | BulkAck | Secondary -> Primary | Bulk acknowledgement |
| 30 | ConfigKeyExchange | Bidirectional | Ephemeral X25519 public key for config-payload encryption (#6629) |
| 31 | ConfigEncrypted | Primary -> Secondary | Type 8's payload, sealed (#6629) |
| 32 | AuthUpgradeHello | Initiator -> Responder | In-place authentication upgrade: Noise msg1 (#6628, #7163) |
| 33 | AuthUpgradeProof | Responder -> Initiator | In-place authentication upgrade: Noise msg2 (#6628, #7163) |
| 34 | *(retired)* | — | Was AuthUpgradeAck, the fourth frame of the pre-#7163 exchange. Left unused rather than recycled. |
| 36 | AuthUpgradeConfirm | Initiator -> Responder | In-place authentication upgrade: handshake-binding MAC, and the responder's read boundary (#7163) |
| 37 | AuthUpgradeRequest | Responder -> Initiator | In-place authentication upgrade: the responder-role node asking the initiator-role node to start (#7163) |
| 42 | BulkRequest | Secondary -> Primary | Ask the peer to run its authoritative bulk source path (#12160); opaque payload. The requester-local `(helper generation, request token)` pair tracks the pending/active bulk and reconciled completion, but neither value is sent on wire. A pending pair is re-requested with the same BulkRequest after a bounded no-start retry window; a matching accepted BulkStart suppresses duplicates while replay is active. A local receive-window serial fences start/abort callbacks; it is also not sent on wire. Old peers ignore it fail-closed |

The local pair binds to the next accepted `BulkStart`; it is not a wire
correlation identifier. Therefore a peer bulk whose `BulkStart` was already
sent before `BulkRequest` can still be delayed in transit and admitted after
the request, and this protocol cannot prove that the peer's snapshot began
after the local overflow. No request token or receive-window serial is added to
the wire here. The accepted BulkStart's local serial tags start/abort callbacks
so a delayed abort from an expired window cannot demote a newer replay. The
receiver only releases overflow readiness after the full admitted replay
reconciles; if the peer's snapshot export fails before sending BulkStart, the
requester retries the same opaque BulkRequest after its bounded no-start
window. Aborted admitted windows also retain the pending pair for this retry
path; a healthy active replay is not duplicated.

### In-Place Authentication Upgrade (#6628)

A connection's authentication was fixed at setup: `performSyncHandshake` runs
only when a local key is configured, and committing a key does not restart
cluster comms (`clusterTransportKey` excludes it, pinned by
`TestAuthKeyChangeDoesNotRestartClusterComms_5078`). So an established stream
stayed unauthenticated indefinitely after the key was committed, and a rotation
never rekeyed a live connection.

`ReconcileConnectionAuth` runs from the apply tail on every commit and starts an
upgrade on any connection whose recorded PSK differs from the live one. It is a
**mid-stream key switch**, so the frame key is held per direction
(`authConn.readKey` / `writeKey`) and each side switches at the boundary the
peer switched at — TCP's per-direction ordering makes a frame an unambiguous
boundary.

Since **#7163** the exchange is Noise_NNpsk0, the same construction as the
connect handshake (`sync_auth_noise_7163.go`), separated from it by a phase byte
in the prologue. It had to move: the pre-#7163 exchange called `syncAuthProof`
and `syncDeriveFrameKey`, so converting only the connect handshake would have
left this as a SECOND admission path carrying the identical two-connection
oracle — and the one an attacker picks, because it is the one that still
accepts.

```
I (node 0)                             R (node 1)
-- Hello{noise msg1} ----------->
                                       reads msg1 ⇒ key equality PROVEN
                                       (psk0 tags the first message)
                                       <-- Proof{noise msg2} --        then R sets writeKey
reads msg2 ⇒ sets readKey
(that frame IS the boundary)
-- Confirm{MAC(i2r, binding)} -->      then I sets writeKey
                                       verifies MAC, sets readKey
                                       (that frame IS the boundary)
```

**Three frames, where #6628 needed four.** The Ack existed because the responder
"has proven nothing" when it switches. Under Noise_NNpsk0 that premise is false:
psk0 mixes the PSK into the chaining key before the first message is encrypted,
so msg1 is 48 bytes — a 32-byte ephemeral plus a 16-byte Poly1305 tag over an
empty payload — and reading it proves key equality *before* R answers. This is
measured, not assumed (`TestUpgradeMsg1IsAuthenticated7163`); if it stopped
holding, the three-frame shape would be unsafe.

**The Confirm still carries a MAC** even though R has already authenticated I.
It is not a proof of possession — msg1 was that — it is an unforgeable BOUNDARY
MARKER: without it, anyone able to inject a frame into a not-yet-sealed stream
could make R start requiring a trailer while the real I is still writing
unsealed frames, and the connection would drop.

**Role comes from node id**, the lower id initiating. #6628 decided it by
comparing the two nonces, which made role a function of a peer-supplied value
feeding this node's own key derivation — the same mistake vector B exploited.
The higher-id node therefore cannot open the exchange; when it is the one that
becomes keyed first it sends an `AuthUpgradeRequest`, which carries no key
material and moves no boundary.

**A round is not replaceable while the peer may have committed to it.** A msg1
is 48 bytes of cleartext on a not-yet-sealed stream and its tag covers only the
prologue and the initiator's ephemeral, so a captured Hello RE-VERIFIES.
Answering a replayed one would mint a second round on top of a commitment
already made — the initiator derived its keys from the FIRST msg2 — and the
connection would desync in both directions. #6628 was immune because its round
state was set-once nonce state; Noise state is not. Three guards implement the
rule: the responder refuses a msg1 while awaiting a Confirm, the initiator never
supersedes an incomplete round (not even for a rotation), and the responder
stays silent rather than prompting in that window. The two escapes that keep a
rotation from stranding are an `AuthUpgradeRequest` from the peer and a round
that completes under a retired key re-triggering itself. Neither is a timer, and
a fourth frame would not help: the initiator's write install is unilateral
either way, so the fix is that the state a commitment depends on cannot be taken
away.

A Request carries no MAC — on a not-yet-sealed stream there is nothing to key
one with that a replay would not also carry — so it is treated as a hint, not an
instruction: a Request for a round still outstanding under the same key
RE-SENDS that round's Hello byte for byte rather than minting a new one. A
forged Request therefore cannot discard a round either. A rotation still starts
a fresh round, since the peer would refuse the old key's msg1; that narrow case
is the residual named in `sync_auth_upgrade.go` under NEVER DROPS, and its
precondition — frame injection on an unauthenticated session-sync stream — is
one where the attacker can already send `Fence` and disable every redundancy
group the victim owns.

**Two install points per direction, not one.** `Split()` returns two independent
keys where `syncDeriveFrameKey` returned one shared value, so read and write are
installed separately in each direction. They cannot land out of order: each is
anchored to one frame, the writer installs immediately after writing it inside
the `writeMu` section, and the reader installs while processing it. The two
frames that complete a direction — the Proof and the Confirm — are therefore
deliberately NOT gated on the live control-link key: a key rotated or cleared
between the Hello and one of them would otherwise leave the peer sealing into a
reader that never moved.

**Not closed:** a hostile stream admitted before the commit declines the upgrade
by staying silent, and a decliner is indistinguishable from a legitimate
not-yet-keyed peer. Closing that needs a bounded drop window — the mechanism
#5078 shipped and removed.

(Types 16-29 are listed in `pkg/cluster/sync.go`. Types 30-31 are called out in
the table above because they change how type 8 travels; 32/33/36/37 because they
are how an established connection becomes authenticated at all.)

### Config-Payload Confidentiality (#6629)

The config text a primary pushes is the ACTIVE TREE rendered unredacted —
`ShowActive()` goes through `ConfigTree.Format()`, which does not redact,
deliberately, because the same render backs persistence, rollback, the DR
archive and the on-box CLI, "none of which may lose the real secret"
(`pkg/configstore/store_format.go`). So every `config.Secret` leaf crosses the
fabric inside a type-8 payload, including `chassis cluster
authentication-key` — the PSK that authenticates this very link.

The exposure is circular. Session-sync authentication is fixed PER CONNECTION
at handshake time, and committing a key does not restart cluster comms
(`clusterTransportKey` excludes it, pinned by
`TestAuthKeyChangeDoesNotRestartClusterComms_5078`), so the connection that
carries the PSK to the peer is by construction the one handshaked while BOTH
ends were unkeyed: neither authenticated nor confidential. A passive observer
learns the key as it is introduced, and every subsequent HMAC on the link is
then forgeable by them. The rollout defeats itself on first use.

**Mechanism.** `installConn` generates a fresh ephemeral X25519 keypair per
connection; `handleNewConnection` advertises the public half beside
`sendCapabilities` (type 30). On receipt each end derives an AES-256 key with
HKDF-SHA256 over the ECDH shared secret, salted with the two public keys in
canonical order so neither end needs to know which dialled. `QueueConfig` then
seals the type-8 payload — byte-identical plaintext, generation trailer
included — and sends it as type 31. The receiver decrypts and hands the
plaintext to the same `handleConfigPayload` the cleartext arm uses, so the two
cannot diverge on ordering, generation accounting or apply admission.

**Forward secrecy.** The keypair is per connection and `handleDisconnect`
drops it, so a reconnect derives a different key and a key recovered later
cannot open a capture taken on an earlier connection
(`TestConfigCryptoReconnectDerivesFreshKey6629`).

**Authenticated links (#15041).** On a connection that completed the
Noise_NNpsk0 handshake, the ephemeral exchange is not the key source: it
is an ordinary droppable frame, `verifyFrame` admits sequence gaps, and
an active relay could suppress both type-30 frames and let the bounded
wait lapse into cleartext type 8 — disclosing the PSK on a link that IS
authenticated. Authenticated connections instead derive the config key
from the handshake secret (`configKeyFromHandshake`: HKDF over the
canonically ordered pair of directional frame keys, purpose-bound info
string), which both ends already hold and no wire frame can suppress.
The ephemeral exchange and its cleartext fallback remain only for
unauthenticated (legacy/unkeyed) connections, preserving the mixed-version
behaviour below. A pre-#15041 peer on an authenticated link never derives
the handshake key, so its sealed pushes fail to open here and are dropped
(re-pushed on reconcile) rather than silently accepted in cleartext.

**What it does NOT close.** An ACTIVE man-in-the-middle. The ephemeral
exchange on an unkeyed link is itself unauthenticated — there is nothing to
authenticate it WITH, which is the bootstrap problem — so an attacker who can
rewrite frames can substitute their own public keys and read the payload. That
concedes nothing already conceded: on an unkeyed control segment an active
attacker can already drive failover, call the allowlisted fabric RPCs and
inject sessions, which is #6611's own rationale for requiring a key. This is
not a confidential channel; it removes the passive-capture class from one
message type.

**Mixed version.** A peer that predates this never sends type 30, so no key is
derived and the push falls back to cleartext type 8 — exactly today's
behaviour — after a bounded wait that latches, so the cost is one wait per
connection rather than one per push. The fallback logs a WARNING naming the
exposure and whether a control-link key is configured (never the key). Both
types are additive with NO `SessionSyncWireVersion` bump: the receive switch
has no default arm, so an old peer ignores them, and bumping would make the
#1930 INC-3 mixed-base gate refuse SESSION sync across the very rolling
upgrade this must survive.

**Why not exclude the leaf from the payload.** `Store.SyncApply` promotes the
received tree WHOLESALE and its compile is lenient
(`compileTreeLenient` -> `lenientClusterAuthKey`), so #6611's validator warns
rather than rejects on that path: a payload with the leaf stripped makes the
standby's active config LOSE its own key, and every control channel there
silently reverts to fail-open dual-accept. On a rolling upgrade a new primary
would drive an old standby unkeyed. Encryption's mixed-version fallback is "no
worse than today" instead. Excluding the leaf and provisioning the PSK out of
band remains the eventual posture, but it lands as ONE design with #6628 and
#6630 — see "The three-way incompatibility" in `pkg/cluster/README.md`.

## Bulk Sync

### When It Triggers

Bulk sync is started when:

- the first session-sync connection appears after a total disconnect
- a different fabric connection becomes the active transport

On first connection after disconnect, the transport setup order is:

1. flush the delete journal
2. fire `OnPeerConnected`
3. start `BulkSync()`

That order matters because reconnect readiness and retry state are reset before
the new bulk is sent.

### Send Side

`doBulkSync()` frames one authoritative window. The window's SESSION SOURCE is
chosen once, up front:

- **table truth (production, #6031)** — when `SessionSync.BulkSnapshotSource` is
  wired, `BulkSyncSnapshot()` frames the caller-supplied snapshot;
- **the backend session store** — otherwise, `BulkSync()` walks
  `sessions` / `sessions_v6`.

Both then run the SAME lossless send core (`bulkSyncWindow`):

1. allocates a new monotonically increasing epoch
2. sends `BulkStart(epoch)`
3. walks the chosen source
4. stamps the install generation + config epoch on each entry
5. sends forward entries only
6. records `pendingBulkAckEpoch` (**before** the `BulkEnd` write)
7. sends `BulkEnd(epoch)` and then waits for peer acknowledgement

The store walk (and only the store walk) additionally skips reverse entries and
sessions whose ingress zone this node does not own. A caller-supplied snapshot is
framed VERBATIM — see "Why the window is not framed from the BPF mirror" below.

#### Why the window is not framed from the BPF mirror (#6031)

`BulkSync()`'s `ForEachV4/V6` walk reads the pinned `sessions` / `sessions_v6`
BPF **conntrack** maps. Under the userspace dataplane those maps are a
best-effort **display mirror**, not the authoritative session set.

When #6031 was written the gap was total: the Rust helper published a conntrack
row (`publish_bpf_conntrack_entry`) from only three sites in
`afxdp/poll_descriptor` — the host-inbound (LocalMiss) install, the
missing-neighbor seed, and the reverse-companion repair — and the ordinary
**transit** forward install, the site labelled "#4800: the single place a
locally learned transit forward flow is installed", wrote only the shim
steering map (`publish_live_session_entry`) and the shared session tables. **A
transit session therefore had no conntrack row at all**, and the store walk
could not see it.

**#6965 added the transit publish, so that particular blindness is gone — and
#6031's conclusion is unchanged anyway.** The mirror is still a DISPLAY mirror
rather than table-truth, for a reason that has nothing to do with which sites
publish: the helper owns session lifetime in its own `SessionTable`, the mirror
is written best-effort (a publish that fails under map pressure is counted, not
retried), and the retired Go conntrack GC (`pkg/conntrack`, deleted in #17155) never ran against it precisely because the map is not
authoritative. Framing the window from it would still be framing it from a
copy. The table-truth window source stays.

The standby's copy of that same session IS in its mirror, because the Go receive
path writes it (`userspace.Manager.SetClusterSyncedSessionV4` →
`bpfShim.SetSessionV4`), and `reconcileStaleSessions` scans exactly that map.
Since #5085 removed the empty-bulk skip, an eligible session absent from the
window is DELETED. Framing cold prime from the mirror therefore deleted the
standby's live peer-owned **transit** sessions — the ones failover depends on —
on every cold prime, survivor-fabric re-drive, and forced resync. Measured with
the `pumpBulk` harness at base: the window carried only the host-inbound row and
the receiver logged `reconcile stale sessions applied stale_v4=1 deleted_v4=1`.

`BulkSnapshotSource` is wired in `startClusterComms` to
`Daemon.userspaceBulkSnapshot`, which gathers the owner-RG-filtered live set from
the helper's in-process `SessionTable` via `ExportOwnerRGSessionsPaged(rgIDs)`.
That control request is synchronous — the helper enqueues the export to every
worker, waits for their acks, and returns the drained delta set in the response
(`afxdp/ha/export.rs`, `OwnerRgExportWait::wait_and_collect`).

**The resolver reaches that method by RUNTIME TYPE ASSERTION, and that seam
silently broke the whole cold prime once (#9482).** `userspaceBulkSnapshot` does:

```go
exporter, ok := d.dataplane().(userspaceSessionExporter)
if !ok { return ..., errors.New("dataplane does not export owner-RG sessions") }
```

`userspaceSessionExporter` (unexported, `pkg/daemon`) names exactly one method,
and #9344 changed WHICH one — from `ExportOwnerRGSessions(rgIDs, max)` to
`ExportOwnerRGSessionsPaged(rgIDs)` — adding the new method to
`*dpuserspace.Manager`. But the value the daemon publishes for the userspace
backend is `*LegacyDataPlaneAdapter` (`dpuserspace.Boot()` returns
`NewLegacyDataPlaneAdapter(New())`), a hand-written forwarding subset of the
Manager, and the new method was not added to it. The assertion then failed on the
ONLY type it is ever handed. Measured on the loss userspace cluster: BOTH nodes
logged

```
cluster sync: owed cold-prime re-drive failed, will retry
  err="bulk sync table-truth snapshot: dataplane does not export owner-RG sessions"
```

once a minute, indefinitely, and every cold-start edge logged `bulk sync failed`
with the same cause. `doBulkSync` fails CLOSED — correctly — so a rejoining node
received **no bulk window at all**, only whatever incremental deltas arrived
afterwards.

Three things about that seam are worth keeping:

- **A runtime type assertion has no compile-time edge.** The two sides drifted and
  nothing said so until a cluster rejoined in production. The belt is now
  `pkg/daemon/bulk_snapshot_published_type_9482.go`, which spells the real
  interface and the real published types in one expression, so either side
  drifting breaks the BUILD. It asserts BOTH `*LegacyDataPlaneAdapter` and
  `*Manager`, because `pkg/dataplane/userspace` declares exactly those two as
  `dataplane.RuntimeDataPlane` — asserting only the one that broke would leave the
  identical hole in its already-publishable sibling.
- **Every pre-existing test was blind to it by construction.** `wiringExporterDP`
  (#7259) and `recordingExporter` (#6031) each declare
  `ExportOwnerRGSessionsPaged` on themselves, so the family proves the resolver
  correct *for a type that satisfies the interface* and says nothing about the type
  production publishes. Deleting the adapter's forwarder leaves all of them green.
  The #9482 cells go through `dpuserspace.Boot()` instead of a fake.
- **Scope, because it is easy to misread.** This is why the #7162 startup
  promotion hold always ran its full 30s and always released `timeout-degraded`
  (the `bulk-sync-complete` edge it prefers could never fire). It is NOT why a
  manual failover left an RG owned by neither node — that was #9452's readiness
  gate, which is fixed separately, and which is documented as releasing on its own
  timer regardless of sync state. #9452 was not incompletely fixed.

**The window is PAGED, and it has a terminating bound (#9344).** Until #9344 the
caller asked for `max = 0`, the UNBOUNDED set, because a capped export truncated
the window and the peer deleted the remainder — so the one knob the call
exposed had exactly one safe setting. The unbounded answer is bounded only by
the control socket's 64 MiB `MaxControlResponseBytes`, and a worst-case
`SessionDeltaInfo` is ~1.5 kB of JSON, so the cap is crossed at roughly 7.8k
sessions per worker on the loss cluster's six-queue VFs — at which point
`doBulkSync` fails closed and the cold prime fails PERMANENTLY, every attempt.
Raising the cap is not a fix: the theoretical maximum answer is
`workers x 131072 x 1.5 kB`, which is 1 GiB at six workers and 2.8 GiB at
sixteen, and the only source for the worker count is the helper — sizing an
allocation bound from a value the bounded party supplies is not a bound.

So the export pages:

- the helper reports `session_export_more` when a `max`-capped drain left
  deltas from the same window buffered. The bit is not new — the fair drain
  (`drain_session_deltas_fair`, #5290) always computed it and the owner-RG call
  site discarded it into `_overflow`;
- pages after the first set `continuation`, which drains the remainder WITHOUT
  re-running phase 1. An ordinary second call would kick every worker again and
  stack a fresh full set on top of the remainder, so the caller would assemble
  one window out of two different instants — a different bug from truncation,
  not a smaller one;
- the Go caller holds the manager lock across every page. The per-binding delta
  buffers this export drains are the same ones the incremental
  `drain_session_deltas` verb drains, so an interleaved incremental drain
  between pages would steal part of the window;
- the loop is bounded (`maxOwnerRGExportPages`) and fails CLOSED past it. A
  partial window is exactly what the receiver turns into deleted sessions, so
  "return what we have" is not an option here;
- every other error exit returns no window either (#9699). A helper-status
  apply that fails after a page used to return the deltas collected so far
  BESIDE the error. So did the same failure in the unpaged fallback and in the
  one-shot `ExportOwnerRGSessions`, and the runtime passthrough wrapped those
  deltas into a snapshot it returned with the error. Both production callers
  discard deltas on error, so no receiver was fed one, but the contract is one
  complete window OR an error, never both, and the API now keeps it;
- a helper that does not report the paging contract
  (`session_export_paging_protocol_version`) still gets the unbounded request.
  Such a helper honours `max` by TRUNCATING and reports no more-bit, so paging
  it would trade a loud failure for a silent one.

The verb also carries a WORK deadline floor (`controlVerbDeadlineFloors9344`).
`controlRoundtripDeadline` sizes the control-socket round trip off the REQUEST
body, and this request is ~60 bytes, so it landed on the 3 s small-request base
while the helper spends up to `OWNER_RG_EXPORT_ACK_WAIT` (15 s) waiting for
worker acks before writing its first byte — #4036's failure shape on the work
axis instead of the size axis. The floor does not move `controlMaxDeadline` or
the #7675 reachable bound.

Two invariants hold this together:

- **One admission filter.** The snapshot is built by `walkUserspaceSessionDeltas`
  — the SAME walk and the SAME `shouldSyncUserspaceDelta` filter the incremental
  delta stream uses, with a different sink. The standby must end up holding the
  same set whichever path delivered it, and the window DELETES whatever it omits,
  so a divergence between the two filters is always a bug. Single-sourcing the
  walk makes that divergence unrepresentable. This is also why the snapshot is
  framed verbatim: re-applying the coarser `ShouldSyncZone` filter on top of the
  owner-RG one could drop an entry the incremental path admits (a session whose
  owner RG this node holds but whose ingress zone maps elsewhere), and that
  entry would then be deleted on the receiver. Since #6599 a fabric-redirect
  wire alias is no longer such an entry — that branch now applies
  `ShouldSyncZone` itself — but the owner-RG example above is untouched, so the
  verbatim framing is still what keeps the two paths' sets identical.
- **Fail CLOSED.** If the snapshot source errors, `doBulkSync` returns the error
  and frames **no window at all** rather than falling back to the mirror walk. An
  incomplete authoritative window destroys live sessions; framing none merely
  defers the reconcile, and every `doBulkSync` caller leaves its cold-prime /
  resync obligation armed for the next attempt. For the same reason a failed
  export is never degraded into an EMPTY snapshot — an empty window is an
  assertion that this node owns nothing, which the peer acts on by deleting every
  session it holds for our RGs.

A close delta drained alongside the export retracts its key from the snapshot
(`snapshotDeltaSink.deleteV4/V6`): the export drains the same per-binding delta
buffers the incremental path reads, so an open and a later close for one key can
arrive in a single batch, and framing the already-closed session would resurrect
it on the peer.

The sender now treats outbound bulk acknowledgement as first-class state. A
bulk transfer is not considered fully primed until the peer returns `BulkAck`
for the current epoch.

**Record-then-send ordering (#3912).** `pendingBulkAckEpoch` must be stored
*before* the `BulkEnd` marker is written to the wire, not after. `BulkEnd` is
what solicits the peer's `BulkAck`, and the ack is processed on the read
goroutine (`handleMessage`, `syncMsgBulkAck`) independently of the send
goroutine. If the pending epoch were recorded *after* the write, a peer that
acked faster than the send goroutine could record the pending state would have
its ack processed against `pendingBulkAckEpoch == 0` — the ack handler's
`pending != 0` guard drops it — and the send goroutine would then latch a
phantom pending epoch that no future ack ever clears. A latched phantom epoch
permanently blocks manual failover, because the readiness gate waits on an
outbound bulk ack that already arrived. Recording first (mirroring the
#2170/#2198 gen-guard record-then-send discipline) guarantees an early ack can
only ever observe the pending epoch already in place, so it clears it
regardless of arrival timing. Its age (`pendingBulkAckSince`, read by every
`BulkAckPendingRetryAfter` decision) is stamped from the MONOTONIC clock since
#18521; a wall-clock stamp let a backward clock step read as a younger ack and
suppress retries and fence re-primes for the size of the step. On a `BulkEnd` write failure the epoch is reset
to 0 (and `handleDisconnect` also clears it), so a failed send cannot leave the
pending state falsely armed. The same ordering applies to the empty-marker
`sendBulkMarkers` path used after event-stream export.

### Receive Side

On `BulkStart` the receiver:

- snapshots zone ownership for stale-session reconciliation
- resets the per-bulk receive tracking maps
- marks bulk in progress

For each received session it:

1. decodes key/value
2. tracks the forward key in the current bulk receive set
3. rebases timestamps into local monotonic time
4. clears cached FIB resolution
5. installs the forward entry through `SetClusterSyncedSession*`
6. creates and installs the reverse entry locally

Steps 5 and 6 are two synchronous helper round trips, each a fresh dial of the
helper's session socket (`requestSessionSyncResponseLocked`). Install
throughput is therefore set by the helper's accept loop, not by the wire: until
#18541 that loop slept a fixed 10 ms whenever it found nothing to accept, and
every dial arrived just after it went idle, so each session cost ~20 ms — loss
fw0 installed a 522-session cold-prime bulk at ~51 sessions/s (~10 s), which is
how long the sender's barrier fence refused manual failover. The loop now
waits on the listener's readiness (`wait_for_pending_connection`,
`userspace-dp/src/server/accept_loop.rs`), so a request is accepted as soon as
it is dialed; the per-request protocol, fail-closed outcomes and `BulkAck`
meaning are unchanged.

An install holds `Manager.sessionMu`, not `Manager.mu`, across its round trip,
and the session socket is served by its own helper thread, apart from the
control socket that carries the authoritative `update_ha_state` (RG
activation and demotion), FIB and neighbor publishes. The HA watchdog's
lease-only `update_ha_state` refresh (#9629) does ride the session socket,
taking `sessionMu` per request like an install, so it too waits for at most
the one request in flight. An RG activation (`UpdateRGActive`) shares only its
brief `mu -> sessionMu` fence with the install path, so after a peer loss it
waits for at most the ONE install in flight, never for a backlog of the dead
peer's queued frames
(`TestRGActivationWaitsForAtMostOneInFlightInstall18541`; on loss fw1 at the
2026-10-30 06:32:40 takeover the helper logged all three activations within
0.35 s). What a backlog DOES delay is the sync receive loop itself, which
installs frames in arrival order; #18541 cuts each of those from ~20 ms to the
round-trip cost.

On `BulkEnd` the receiver:

1. verifies the epoch
2. reconciles stale sessions using the frozen ownership snapshot
3. sends `BulkAck(epoch)`
4. fires `OnBulkSyncReceived`

The frozen ownership view carries the zone/fold-map generation and a
mastership generation per captured RG. BulkEnd detects a flip-away/flip-back
even when the endpoint primary answer matches. Stale deletion revalidates the
map generation under the ownership-map read lock and the RG generations under
the manager read lock for each bounded delete batch, holding both locks through
exact-value deletion. A final check also voids an otherwise-empty sweep if
ownership changed during enumeration. The locks are released between batches,
so config ownership installs and elections wait for a synchronous delete batch
instead of the full table sweep.

When the receiver withholds steps 3 and 4 — the ack certifies a reconciled
table — it now asks for the replacement itself (#18521). Every withholding
outcome of a completed window qualifies: the reconcile was skipped (the
zone-ownership map or RG mastership changed mid-bulk, #9655/#18548; no zone
snapshot; no dataplane) or failed, the window was aborted (cap or deadline,
#16039), or rows hit transient
helper-install failures (expected right after a restart). An ignored BulkEnd
does not: it closes no window, and its bulk is still streaming or superseded.
The receiver queues one `BulkRequest` after an exponential backoff (1s doubling
per consecutive withheld bulk, capped at 30s, reset by the next reconciled
bulk) and once the zone map has been stable for 1s (capped at 30s of churn).
Each request makes the sender walk its whole table, so the wait is never
shorter than the withheld bulk's own receive duration, and for transient
helper-install failures (expected while the helper comes up after a restart,
and quick to fail) the backoff starts at 10s instead of 1s: 10s, 20s, 30s
rather than 1s, 2s, 4s, 8s, 16s — five full bulks in the first 31s against one
per 35s before #18521 (review of #18525 round 2). A bulk withheld while an
earlier bulk's request is still waiting takes that request over: it is judged
on the newest withheld bulk's own cause, floor and receive duration, so a
transient-failure bulk behind a reconcile-skip request still waits out its
10s floor, and the request's log line names its cause (round 3).
The request is single-flighted, tracks the newest withheld bulk so
back-to-back withholds still produce exactly one request, and is dropped when
a newer bulk was accepted meanwhile (that bulk is the replacement; asking again
would only replace its pending epoch on the sender). Before this, the only
retry was the sender's 35s `BulkAckPendingRetryAfter` bound, and a barrier fence
waiting on the ack refused every manual failover (5s admission window) in
between. A peer that predates `BulkRequest` ignores the frame and keeps the 35s
retry (`pkg/cluster/sync_bulk_rerequest_18521.go`, counter
`Bulk re-requests sent`).

### Stale Session Reconciliation

After a bulk completes, the receiver deletes sessions that are still present
locally but were not refreshed by the peer for zones that the frozen snapshot
says are peer-owned.

Important detail: zones missing from the frozen snapshot are conservatively kept
instead of deleted.

The reconcile is skipped — `BulkAck` withheld, the bulk discarded — when the
ownership generation (`zoneRGMapGen`) moved between `BulkStart` and `BulkEnd`
(#9655). Since #18374 the generation moves only when something the snapshot
captures changed: the zone map, the fold->RG map, or the ingress fold resolver.
The daemon installs all three through `InstallZoneOwnership` with a digest of
what the resolver closes over (the store's canonical config-text digest and the
ifindex->name table); a content-equal re-install — every config apply and every
link-state refresh re-installs — keeps the generation. Before #18374 every
install advanced it (twice per apply, counting the NAT-scope folder, which no
snapshot reads), so an apply or an em0 link refresh landing inside the receive
window discarded the whole bulk; the issue's journal census counted 113 such
aborts on loss fw0. A config with DNS address-book names is applied as a
private DNS-refresh clone; its install uses its recorded base's digest when
that base is the store's compiled active config (DNS answers are not read by
the fold). A genuine change, an unknown digest (a config the store cannot
identify, such as a candidate or a DNS clone of a non-active config), or a
legacy setter still advances it and still voids the reconcile. Local RG
mastership has a separate per-RG generation, advanced on RG creation and every
transition into or out of primary. BulkStart captures coherent primary answers
and generations (including the RG 0 fallback); BulkEnd compares both, so a
secondary→primary→secondary cycle cannot hide behind equal endpoints. After
enumerating candidate stale rows, the receiver validates the same generation
snapshot under the manager read lock before each bounded delete batch and holds
that lock through deletion, excluding election transitions at the destructive
point. A changed generation voids the remaining sweep and withholds `BulkAck`.

### Config-Epoch Guard (#5274)

The receiver applies a synced session install (bulk or incremental) through
`installClusterSyncedV4`/`V6`. Before it forwards the install to the dataplane
it runs two independent admission checks:

1. **Install-generation guard (#2170)** — per-key: refuse a strictly-older
   `Generation` for the same 5-tuple so the per-key stored generation never
   regresses (`InstallsStaleIgnored`).
2. **Config-epoch guard (#5274)** — global: refuse a session whose
   `ConfigEpoch` is strictly older than the receiver's `lastAppliedConfigGen`
   (`SessionsStaleConfigIgnored`).

The config-epoch guard closes the immediate-policy-invalidation gap across the
HA boundary. Without it, the primary could admit a session under config A, then
commit config B (which DENIES that session); config B is config-synced and
applied on the standby (running `clearSessionsForDeletedPolicies`), but a
delayed config-A session install that arrives **after** that sweep is installed
anyway — a stale permit. The standby would then forward under the revoked
config-A decision after failover.

**What "that sweep" reads (#6948).** The deletion-clear no longer enumerates the
session table after the apply. Runtime policy ids are POSITIONAL, so a new
snapshot renumbers them and a surviving policy can inherit a deleted policy's
id; and the helper's #3395 live-row refresh
(`refresh_bpf_conntrack_last_seen`) re-resolves every forward row's `policy_id`
against the CURRENT rule table into the same pinned conntrack map the control
plane enumerates. Both writers make a post-apply read mean something other than
what the old-numbering diff meant. The candidate sessions are therefore captured
in ONE pass at the last statement before `rt.ApplyConfig` publishes the snapshot
(`capturePolicyInvalidationLocked`) and the deletes — including the #2468 peer
delete-sync — are issued from that capture afterwards. The capture is a READ, so
it cannot re-admit anything; the deletes still land after the new policy set is
live, so a cleared flow re-evaluates against the new config.
Refused identity outcomes are not confirmed deletes: `PolicyDeleteResult` retains
their count and each forward's RT_FLOW session ID. The `INCOMPLETE` gap text
includes the refused count even if a later micro-batch fails, so a transport or
semantic error cannot hide a known survivor from the commit result.

The epoch is stamped by the SENDER at queue time (`stampInstallGen*` sets
`ConfigEpoch = configGenCounter.Load()`), and compared by the RECEIVER against
`lastAppliedConfigGen`. Both live in the **same** #3931 config-sync-generation
namespace (the sender's monotonic counter, which the receiver applies and
records), so the comparison is meaningful across nodes. A session still present
in the sender's table when it is queued has survived the sender's own
config-apply sweep, so it is legitimately admitted under the current config; the
receiver refuses it only once IT has applied a **strictly newer** config that
supersedes the stamped epoch. `ConfigEpoch == 0` (a pre-#5274 peer, or a
local-origin entry) disables the check — rolling-upgrade safe. On reconnect the
receiver resets `lastAppliedConfigGen` to 0 (`resetRecvGen`), so bulk re-sync
after a peer reboot is never falsely rejected (the reset makes the compare
baseline 0 until the peer re-pushes its current config).

**The reset does not drain the config-apply QUEUE (#5084).** A config payload
already sitting in `configApplyCh` when a rebooted peer re-primes belongs to the
peer's PREVIOUS boot, and its generation — drawn from the pre-reboot monotonic
seed — is far higher than anything the new boot can produce. Applying it after
the reset records that generation as the high-water and refuses the rebooted
peer's current config from then on. Every queued item is therefore stamped with
the peer's BOOT INCARNATION (`/proc/sys/kernel/random/boot_id`, carried as a
length-gated 8 → 24 byte extension of the `BulkStart` payload), and a payload
whose incarnation a re-prime has replaced is dropped — compared for EQUALITY
only, never ordered. Full design, fail-open rule, observability contract and the
bounded ~20s residual: `docs/sync-protocol.md`, "Peer boot incarnation".

**Enforcement is authoritative in the Go cluster layer, not the userspace
helper.** The #3931 config-sync-generation namespace lives entirely in
`SessionSync`; the helper's own `config_generation` is a *local* commit counter
(`Manager.bumpGeneration`) whose value is independent per node and therefore not
cross-node comparable. The receiver rejects a stale-epoch install BEFORE it ever
reaches the helper, so the helper needs no config-epoch field or guard. The
guard protects both config-authority → peer and non-authority → authority
installs in active/active deployments (#11055): the authority stamps its local
config generation untagged, while a converged non-authority stamps the
generation it successfully applied from that authority with the reverse-source
tag. The receiver compares in the namespace named by the tag and its current
RG0 role; a role/tag mismatch during handover fails open rather than comparing
unrelated generations and falsely rejecting sessions. Until received and
applied config marks converge, a non-authority stamps 0.

#### Apply-in-progress fence — sweep-vs-advance window (#6284, item 2)

The untagged authority-to-peer epoch compare (`ConfigEpoch <
lastAppliedConfigGen`) closes the gap only once `lastAppliedConfigGen` has
advanced — but the high-water advances **after** `OnConfigReceived` returns,
while the deleted-policy sweep (`clearSessionsForDeletedPolicies`) runs
**inside** it. That leaves a residual sub-µs window on the non-authority
receiver: the moment between the sweep completing and the high-water advancing.
A session install racing on the `receiveLoop` in that window is compared
against the STALE high-water and wrongly admitted — reviving exactly the permit
the just-run sweep invalidated.

The apply-in-progress fence (`applyingConfigGen`) closes it on this
authority-to-peer path. The single-consumer `configApplyLoop` raises the fence to
the generation it is about to apply **before** calling `OnConfigReceived` (so
it covers the whole apply, including the sweep) and lowers it to 0 only
**after** the high-water advances on success (or immediately on an apply
failure). `configEpochStale` refuses against
`max(applyingConfigGen, lastAppliedConfigGen)`, reading the fence **first** so
that on the success release order (high-water stored, then fence cleared) a
reader observing `fence == 0` has necessarily already observed the advanced
high-water — the effective refusal threshold never dips across the window.

Ordering and correctness:

- **No stale permit.** From before the sweep starts until the high-water
  advances, an install stamped with an epoch older than the applying generation
  is refused, so it can never land after the sweep against a stale high-water.
- **No false reject.** The fence refuses only STRICTLY-older epochs. A session
  the peer stamped with the CURRENT generation (equal to the one being applied)
  is still admitted, exactly like the post-advance steady state; a transiently
  refused older session is re-sent by the peer's next sweep.
- **Apply failure.** The high-water deliberately stays put (M-2/#4151) and the
  fence simply drops, restoring the pre-apply admission posture — the fence is
  never held against a generation that never took effect.
- **Bulk re-prime.** `resetRecvGen` clears the fence alongside the high-water so
  a rebooted peer's lower-generation re-prime is accepted (the same
  accept-everything reset the high-water already performs).

#### Making the re-push reachable — the config-apply NACK (#7328)

Pinning the high-water on a failed apply only preserves *eligibility*. It does
not cause a re-push, and until #7328 nothing did: `reconcileConfigSyncToPeer`
claims its `(epoch × generation)` marker **before** sending and nothing ever
cleared it, so once a generation had been pushed on a connection no trigger —
the promotion hook, the periodic reconcile tick, or a repeat connect callback —
would send it again. A standby that refused or failed that apply stayed on the
previous config until a new commit changed the generation or a reconnect changed
the epoch.

Two shipped contracts said the opposite. M-2/#4151 above says the pin "keeps the
standby eligible for the primary's re-push so it re-converges", and
`errConfigSyncRejectedPrimary` says the dual-active window "must heal via the
peer's re-push". #6387's own comment records the same mechanism from the
receiver's side — "the sender pushes a generation at most once per connection,
so a stable connection with a persistent apply failure would otherwise never
re-enter this edge" — and answered it with a health alarm rather than
convergence.

#18610 narrows the dual-active half of that contract. The re-push heals a
refusal only when the refusing node later DEMOTES: the new primary's push then
applies on it. When the refusing node wins the dual-active and STAYS primary,
the peer is secondary and never pushes again, so no re-push arrives and none is
needed — this node's config is the one the peer converges to. Its received mark
nevertheless stayed above its applied mark, which read as `standby config
stale` and blocked a rolling upgrade started on it. The refusal is now its own
outcome (`ErrConfigSyncRejectedAuthority`): it still nacks and pins, but it does
not arm the #6387 alarm, counts `ConfigsRejectedAsAuthority` instead of
`ConfigsApplyFailed`, and is exempt from the staleness gate while the node stays
the authority (`docs/sync-protocol.md`, manual-failover config-staleness gate).

The losing node needs the mirror image. The authority's own push to it is
deduplicated per (connection epoch x generation) and was claimed by the push
before the split; the #18521 overdue re-push fires only for an unacknowledged
send and resends the SAME generation, which the loser's duplicate path re-ACKs
without running a handler, so it neither converges a commit the loser made
during the split nor supersedes the loser's own unacknowledged send debt
(#9569). The loser therefore kept refusing the handovers it started. Refusing a
push as authority now clears the push marker and re-runs the ordinary reconcile,
which pushes under a NEW wire generation: the loser applies it (or takes the
"already matches" path), ACKs, supersedes its debt, and reports a discarded
unshared commit through #9530. The re-push is paced at `configAckOverdueAfter`;
a loser still in its dual-active view refuses it and nacks, and #7328 retries
at the reconcile cadence.

The signal has to come from the receiver. The sender cannot infer the outcome:
`QueueConfig` is fire-and-forget with no ack, the cluster heartbeat carries no
config state (`HeartbeatPacket` is node/cluster id, per-RG group state,
interface monitors, software and protocol version), and `configSyncFailing`
never leaves the node it is raised on. So `configApplyLoop`'s failure branch
sends `syncMsgConfigApplyNack` carrying the generation that did not take effect;
the sender accepts it only when it names the generation in the coherent
`lastSentConfigDebt16756` snapshot — the newest generation put on the wire —
and invalidates the push marker, so the next ordinary reconcile tick re-sends.

#17816 stores each sent generation and its send-time ACK capability in one
debt snapshot. The legacy NACK marker is peer-lifetime state as well: disconnect
alone cannot erase a matching rejection. Both guarded and ungated config writes
hold `peerSnapshotProtocolWriteMu` from capability sampling through the socket
write, so a capability advertisement cannot split the recorded state from the
write. If a successor proves ACK capability after a legacy send, its current
capability overrides the legacy fallback and that outstanding generation still
needs a positive ACK.

#18521: the positive-ACK mark (`peerAppliedConfigGen`) is attributed to the
peer boot that delivered it, read from the delivering connection's #9818
capability identity. A BulkStart announcing a different boot zeroes the mark
only when a different boot (or an unattributed legacy peer) delivered it. Before
this it zeroed unconditionally, and that BulkStart is not ordered against the
NEW boot's ACK on the same connection: a VM-restarted standby applied and ACKed
the peer-connect push, its cold-prime bulk started seconds later, and the ACK
was discarded. With the config already in sync nothing re-pushed, so manual
failover onto the standby was refused until the next commit.

Independently of why an ACK goes uncredited (skipped on the standby because its
delivering connection was replaced, lost with a torn-down connection, refused on
receipt, or discarded as above), the authority now recovers it: when a
connected ACK-capable peer has left the newest send unacknowledged for 10s,
`repushIfConfigAckOverdue` (`pkg/daemon/daemon_ha_sync.go`) re-sends the last
pushed config UNCHANGED — same text, same wire generation — when that is still
the generation owed, the push belongs to the current peer connection and the
active config has not moved on. It runs on the 30s reconcile tick and when the
stale-config gate refuses a failover, at most once per 10s, RG0 authority only.
A node that is NOT the authority cannot re-push, but its own old debt no longer
gates anything once it APPLIES a config the peer pushed: both nodes then hold
the peer's config, and the debt is marked superseded
(`supersedeSentConfigDebtByPeer`). Before that, a former authority that lost
RG0 with an uncredited debt by a path its gate does not guard (a
monitor-driven weight change) refused every later data-RG handover (review of
#18525 round 2). A later send by this node records a fresh debt. A duplicate
of an already-applied generation does NOT supersede (round 3): that branch
runs no apply handler, so it never passes the handler's refusal of a push
while this node believes it is the RG0 primary, and it says nothing about this
node's current config — a queued duplicate crossing an RG0 move would retire
the new authority's own debt. The new authority's push carries a new
generation, so the apply branch is the one that runs.
The standby's duplicate path re-ACKs a generation equal to its applied
high-water without applying again (logged as "re-acknowledging an
already-applied config generation"), and applies a not-yet-applied one once. A
new generation would make the standby re-apply and move its config-epoch
barrier, and the epoch guard then refuses synced session installs stamped with
the older epoch; the same-generation re-send moves nothing. The
`Config apply-acks sent/unsent/credited/ignored` counters show where a future
ACK went.

#6778 added a SECOND sender of that frame: `handleConfigPayload`'s queue-full
drop. When `configApplyCh` is full the non-blocking enqueue discards the
INCOMING payload — the newest generation — and no apply ever runs, so
`configApplyLoop` never reaches the failure branch and nothing re-armed the
sender's marker. The receive-edge drop is the same condition ("this node did not
apply the generation you pushed") reached one step earlier, so it takes the same
three actions: its own counter (`ConfigsQueueFullDropped`), the #6387 grace
timer, and this nack. Writing it from the receive loop matches the heartbeat-ack
and `sendBulkAck` shape already in that switch. The drop is documented in full
under **Queue-full drop (#6778)** in `docs/sync-protocol.md`.

Properties worth stating, because the asymmetry is the whole design:

- **It fires only on failure.** A successful apply sends no nack, nothing
  re-arms, and a healthy connection still pushes a generation exactly once. The
  #5863 no-storm property is preserved unchanged. #6778's queue-full sender is
  inside the `default:` arm for the same reason: an enqueue that SUCCEEDS must
  stay silent, or every push would re-arm the sender's marker.
- **The retry is bounded to the reconciler's cadence.** The nack handler clears
  the marker and returns; it deliberately does not push inline, so a failure
  that recurs instantly cannot become a push/fail/nack tight loop on the shared
  control path.
- **A straggler cannot cause a spurious push.** A nack naming any generation
  other than the last one sent is for a push already superseded and is dropped
  (counted nowhere; `ConfigApplyNacksReceived` counts only accepted nacks).
- **No silent-loss case.** The sync transport is TCP, so a nack is either
  delivered or the connection is gone — and a lost connection bumps the epoch,
  which re-pushes anyway.
- **Mixed-base pairs keep today's behaviour.** The message is additive and
  length-gated on the #2239 precedent with no `ProtocolVersion` bump: an old
  peer never sends a nack, so the marker is never re-armed and convergence still
  waits for a commit or a reconnect — exactly the pre-#7328 posture, and no
  worse.

**The check and the write are not one critical section (#6368).** The fence
above makes the *verdict* correct; it does not make the *evaluation* atomic
with the install it governs. `configEpochStale` reads the threshold and
`PutClusterSynced*` lands several statements later, on the `receiveLoop`
goroutine, while `configApplyLoop` runs on its own. A receiveLoop descheduled
across that gap — a GC pause is enough, and the window it has to miss is the
whole of `OnConfigReceived` (compile + promote + sweep), not a handful of
instructions — can pass the check against the pre-fence threshold and land its
write AFTER the sweep. What survives is a stale PERMIT no later sweep
re-examines: it lives until the next config apply, which on a quiet box may be
never, and on a standby it is precisely what that node forwards on after a
failover.

The install therefore re-reads the threshold AFTER a successful write and rolls
the session back (`DeleteWithCompanions*`, reason `cluster-stale`) when it has
gone stale. Act-then-verify rather than a lock: serializing the check with the
write would hold a mutex across dataplane I/O on the bulk-install hot path,
which the #2198 F3 note deliberately refuses, whereas the re-read costs one
atomic load per install. The rollback applies the guard's OWN verdict a moment
later rather than a fresh judgement — `configEpochStale` never consults policy,
it refuses on epoch alone — and deliberately does NOT record the per-key
generation, so the peer's next re-sync of that key is admitted rather than
refused as stale.

**A peer's delete cannot remove this node's live flow (#9714).** Three callers
use `DeleteReasonClusterStale`, and all three act on the PEER's authority, not
this node's:
- the rollback above removes a session the peer sent;
- `deleteClusterSynced*` removes one the peer said is gone;
- bulk stale reconciliation (`ReconcileClusterBulk`, which also defaults an
  empty reason to cluster-stale) removes the ones the peer's bulk sync left out.

In a dual-primary split both nodes forward the same flows, and each holds its
copy as a LOCAL session. Until #9714 such a delete reached the helper as an
ordinary `sync_session` delete. The worker-side guard in
`handle_delete_synced` kept only the forwarding worker's own entry. Everything
else still went:
- the shared rows;
- the steering row and the DNAT steering hold;
- every sibling worker's replica (`WorkerLocalImport`, which counts as
  peer-synced).

**How the delete is marked.** The session store routes a cluster-stale delete
through the optional `peerSyncedSessionDeleter` capability. The userspace
`Manager` implements it, and `*LegacyDataPlaneAdapter` forwards it. The
capability sets `peer_delete` on every helper request (protocol v16), and the
helper answers FIRST:
- the forward key goes before its reverse companion, and a refused forward's
  reverse is never sent;
- the Manager deletes a key's BPF mirror row only once the helper has applied
  the delete, and a mirror row that is already gone does not stop the helper
  being asked;
- the store deletes the reverse-SNAT DNAT row only for an applied forward. The
  unmarked path deletes that row before the helper is asked.

**What the helper refuses.** It refuses a marked delete of a local-origin
shared entry, forward or reverse, whose owner RG is locally active. The refusal
comes before any shared, steering or DNAT delete and before the worker fan-out.
It is counted on `peer_delete_refused_local_owned`, the counter the worker-side
guard already increments, and answered in-band as
`synced-delete-refused:peer-delete-local-owned`.

A delete that names no routing domain is probed across the routing instances
BEFORE anything is deleted. The exact (domain 0) key is deleted only when
shared authority holds it, or when no instance does. Deleting it first had
fanned DeleteSynced out to every worker, and a worker holding no entry at that
key deletes the bare tuple's steering row: the row a live routing-instance
session still forwards on.

**What stays authoritative.** Every other delete, such as an operator
`clear security flow session` or GC expiry, is unmarked and applies as before.
An older helper does not know the field and would apply a marked delete
too, which is why the field bumps the protocol.

**Bidirectional active/active guard (#11055; closes the #6419 residual).** The
original #5274 comparison is meaningful only from the RG0 config authority to
its peer: `configGenCounter` is the authority's outgoing namespace, and the
non-authority's `lastAppliedConfigGen` records it. The reverse direction uses
that same namespace rather than comparing independent node-local seeds.

`ConfigEpoch` reserves its high bit as the stamp-source tag; the remaining
63-bit range is ample for generations derived from `MonotonicNanos()`. The
authority stamps its untagged outgoing generation. A non-authority stamps
`tag | lastAppliedConfigGen` only when the peer has advertised tag support,
the received and applied marks agree and are nonzero, and the applied mark is
strictly newer than the floor captured on entry to its current non-authority
tenure. A retained mark from before an RG0 role transition does not prove which
authority namespace it names. Until a current-authority config is applied, or
while the sender is behind, after a failed apply, or during reconnect reset, it
stamps 0.

On receipt, an authority strips the tag only after learning that the peer
supports the encoding. It compares against `authorityConfigEpochThreshold`
(#18636), which is the newest config generation actually written to the
current peer incarnation (`peerIncarnationState.lastSentConfigGen`).

- Before the first write to that incarnation, the threshold is
  `configGenCounter`. That keeps the original comparison, which fails
  closed.
- The counter alone cannot be the threshold. It is a reservation counter and
  can advance before a successful write when a push is attempted. #18644 makes
  an already-satisfied reconcile a true no-op: the daemon checks and claims its
  (connection epoch x config hash) marker before reserving, so periodic ticks
  consume no generations. A failed push attempt can still reserve before the
  first successful write, so the per-incarnation last-sent mark remains needed.
- A BulkStart boot-id switch seeds the new incarnation's mark from the config
  written on the priming connection (the #18521 ordering: the peer-connect
  push precedes the new boot's BulkStart). The switch's capability callback
  also re-arms a push to the new incarnation.

A
non-authority accepts only untagged epochs and compares against
`max(applyingConfigGen, lastAppliedConfigGen)`. A tag/role mismatch means the
peers have not observed the same RG0 handover, so the generations are
incomparable and the guard admits rather than falsely rejecting during
dual-active or delayed-frame windows.

The tag is semantic encoding inside the existing length-gated `uint64` session
trailer, not a layout change, so it requires no `ProtocolVersion` bump. Its
capability bit is carried in the existing peer-capabilities flags byte. An
unlearned or legacy peer receives the original untagged local send-counter
stamp, preserving its existing comparison (including the promoted-authority
case). A current authority honors tagged epochs only after the peer advertises
support; until then an untagged reverse frame fails open in the upgraded
receiver.

The promoted-authority case (#7323) is handled by role-specific comparison. A
promoted node may retain a `lastAppliedConfigGen` from its earlier
non-authority tenure, but as current authority it compares tagged reverse
epochs against its own send counter, not that old receive mark. The demoted
node does not reuse a retained applied mark as a reverse stamp until a newer
generation is successfully applied in the new authority tenure. The role/tag
mismatch admits queued frames from the handover itself without comparing
independent monotonic seeds.

For a capable peer, the sender's convergence and role-tenure preconditions
avoid converting a failed apply, queue-full drop, unknown namespace, or
retained pre-handover mark into a false stale verdict. Epoch 0 is used when
received/applied marks do not converge or the namespace is unproven, preserving
the existing config-sync recovery contract (#4151/#5563).

`sync_config_epoch_11055_test.go` exercises actual v4/v6 stamp and install
paths: a newer authority config rejects tagged stale sessions, a converged
equal-generation reverse session is accepted, divergent sender marks stamp 0,
capability negotiation gates tagged comparisons, and an old namespace retained
across handover stamps 0 until a current generation is applied. It also asserts
the stale reverse row is absent before its owning RG moves. The promoted
authority test verifies comparison against its own generation rather than its
retained applied high-water.


### RT_FLOW Session Id (#5212)

The dataplane assigns each session a STABLE id (`SessionTable::alloc_session_id`)
that it stamps on its RT_FLOW SESSION_CREATE/SESSION_CLOSE records (#4915). That
id is node-local: before #5212 a peer-synced session was assigned a FRESH id on
import, so a session that opened on the primary and closed on the standby after a
failover carried DIFFERENT ids on the two nodes, breaking cross-node log/event
correlation. #5212 carries the originating node's id on the session-sync wire as
a length-gated trailing `RTFlowSessionID uint64` (appended after the #5274
`ConfigEpoch`), and the importing node ADOPTS it.

Unlike the config-epoch guard, this is pure identity carriage — the receiver
never rejects on it. The path is: the Rust dataplane harvests the id onto
`SessionDelta.session_id` and writes it as the trailing field of the
`MSG_SESSION_OPEN` event-stream frame; the daemon decodes it into
`SessionDeltaInfo.RTFlowSessionID` and stamps `SessionValue{,V6}.RTFlowSessionID`
(distinct from the node-local BPF-ABI `SessionID`, which since #6198 is minted
per converted session by `nextUserspaceSyncedSessionID` — see "Node-Local
BPF-ABI Session Id" below);
`SessionSync` carries it as the trailing wire field; the peer daemon forwards it
on `SessionSyncRequest.session_id`; and the peer helper's
`upsert_synced_with_origin` ADOPTS it (stamping the imported `SessionEntry`)
instead of allocating a fresh local id. A zero id (legacy peer / no live entry)
falls back to `alloc_session_id()` — rolling-upgrade safe. Because the id is
worker-namespaced, adopting the peer's id verbatim keeps it unique across the
importing node's shared-nothing worker tables. The standby's SESSION_CLOSE
RT_FLOW then correlates with the primary's SESSION_CREATE.

### Tunnel Session-Identity Discriminator (#7188)

GRE is IP protocol 47 and carries no L4 ports, so two RFC 2890 tunnels between
one pair of outer endpoints are ONE 5-tuple. The helper's own `SessionKey`
separates them on a typed `TunnelDiscriminator`
(`userspace-dp/src/session/discriminator.rs`) with four DISJOINT classes:
`None` (no discriminator concept for this protocol — everything but GRE),
`Unkeyed`, `Keyed(u32)` (including the legal key `0`), and `Unparseable`.
`Unkeyed` is not `Keyed(0)` and `Unparseable` is not `Unkeyed`.

**The bug this section exists to record.** The sync path did not carry the
discriminator: `build_synced_session_key` hardcoded
`discriminator: Default::default()`, and `Default` is `None` — the class
reserved for non-tunnel protocols. So two keyed tunnels' sync records both
rebuilt to the SAME key on the standby, and `install.rs`'s unconditional
`remove_entry` made the second install evict the first. The standby held ONE
session for two tunnels, so after a failover they shared one policy decision,
one NAT state, one counter set and one timeout — the exact collapse #7188
exists to prevent, restored silently by the failover.

**Carriage.** Like `RTFlowSessionID` above, this is a length-gated trailing
VALUE field and needs no `CurrentHAProtocolVersion` bump. The path is:

1. the helper encodes `key.discriminator.to_wire()` as the trailing u64 of the
   `MSG_SESSION_OPEN` **and** `MSG_SESSION_CLOSE` frames, and as
   `SessionDeltaInfo.tunnel_discriminator` on the JSON RPC-fallback leg;
2. the daemon decodes it into `SessionDeltaInfo.TunnelDiscriminator` and stamps
   `SessionValue{,V6}.TunnelDiscriminator`;
3. `SessionSync` encodes it as the trailing wire field (after the #7095
   `IngressIfaceFold`), v4 and v6;
4. the peer daemon forwards it on `SessionSyncRequest.tunnel_discriminator`;
5. the peer helper folds it into the key it reconstructs.

Go never interprets the tag — it carries it — so the encoding is defined in
exactly one place.

### The PPTP call-id pair rides beside it (#7699)

`SessionSyncRequest.pptp_call_ids` carries the learned `(call-id lo, call-id
hi)` for a session whose discriminator is `Pptp(handle)` — the pair the handle
was **derived** from.

**Why it must travel at all.** The handle is a pure function of the association,
and a receiver resolves an incoming PPTP packet by looking its call id up in the
association table. A peer that sends the handle without the pair therefore sends
a session the receiver **can never match a packet against**: it cannot build the
table entry, so every packet for that call resolves unassociated while a session
for it sits in the table. Present-and-unusable is worse than absent.

**So such a record is WITHHELD**, carrying the same
`SYNCED_IMPORT_REFUSED_PREFIX` as the #7188 discriminator refusal and for the
same reason — it is the correct answer from a healthy helper, not a transport
failure, and Go discriminates on the token so a transport-class failure does not
gate takeover-readiness (#5247). Two refusals exist:
`pptp-call-ids-not-carried` and `pptp-handle-mismatch`.

**A mismatch is refused, not repaired.** Both nodes derive the handle with the
same pure function, so a handle that disagrees with its pair means they disagree
about the derivation — version skew or corruption. Recomputing it locally and
importing under the local value would make the two nodes' tables disagree
**silently**, which is the failure the check exists to catch.

**`0` is RESERVED for "not carried" here too**, and is NOT the pair `(0, 0)`.
PPTP call id 0 is not obviously illegal, so a raw pair of `u16`s would make an
older peer's `serde(default)` zeros indistinguishable from a real call — the
absent-vs-zero collapse this section is about, one field over. The present form
is `PPTP_CALL_IDS_PRESENT | (lo << 16) | hi`.

**`0` is RESERVED for "not carried", and is NOT the encoding of `None`.** This
is the load-bearing detail. `serde(default)` and a short length-gated record
both yield `0`, so `0` is the one value a peer produces WITHOUT meaning to; a
build that has the field always states a class, `None` included. That is what
lets the receiver tell "the peer cannot express this identity" from "the peer
says this protocol has no discriminator" — a real answer, which every non-GRE
session sends. It is also the answer a GRE session would carry with
`gre-performance-acceleration` off; today #6837 leaves such a session flowless
so none is created, and the receiver deliberately does not depend on that
staying true.

**Fail-closed import (#7188 decision 2).** On an INSTALL, an absent
discriminator on protocol 47 means the peer cannot tell two same-endpoint
tunnels apart, so the session is WITHHELD — `build_synced_session_key` returns a
`synced-import-refused:` error and the peer re-learns the session — rather than
imported onto a key that may evict another tunnel. An unrecognised tag (a class
from a future build) is refused for every protocol, same reasoning. Every other
protocol with an absent tag imports as `None`, bit-identical to pre-#7188.

The refusal carries the machine-readable `SYNCED_IMPORT_REFUSED_PREFIX` because
it is the CORRECT answer from a HEALTHY helper: Go discriminates on that token
(`process_control.go`) and a transport-class failure gates takeover-readiness
(#5247), which an older peer must not be able to trigger.

**A DELETE takes the opposite branch, deliberately.** The cluster delete message
carries the key and the #2170 delete generation only, and the local clear path
builds its request with `val == nil`, so a delete always arrives with tag `0`.
Refusing it would turn every ordinary GRE close into an error response for no
gain: a key rebuilt without a discriminator names the `None` class alone, so a
delete can only UNDER-match. Under-matching never merges two identities, which
is why install fails closed and delete does not.

**Bulk window.** `snapshotDeltaSink` dedupes on the session key PLUS the
discriminator (`snapshotDedupKeyV4`/`V6`, `daemon_ha_userspace_stream.go`). Keyed
on the 5-tuple alone it silently dropped one of two same-endpoint tunnels from
every cold-prime window. `BulkSnapshot` is a SLICE, so two entries with equal
keys and different discriminators both ride the window.

**Known residuals**, all recorded rather than fixed here:

- A keyed-GRE synced session is retracted by its idle timeout, not by an
  explicit delete, because the delete wire has no value slot to carry the
  discriminator (see above).
- ~~The REVERSE COMPANION of a keyed-GRE session is still shared.~~ **RESOLVED
  in #8103.** All five `SessionKey` transforms (`forward_wire_key`,
  `translated_session_key`, `reverse_wire_key`, `reverse_canonical_key`,
  `reverse_session_key`, `session/key.rs`) used to build their output with
  `discriminator: Default::default()` — preserving the sibling `routing_domain`
  and dropping this field — so two synced keyed tunnels produced THREE rows in
  `sessions.synced`, not four: two forward keys carrying `Keyed(100)` /
  `Keyed(200)` and ONE reverse companion carrying `None`. It was a defect in
  what the ACTIVE node's identity model produced (it reproduced on a standalone
  box with no cluster configured), not in the sync path.

  All five now carry it. The three REVERSE-direction transforms derive it
  through `reverse_direction_discriminator`, an **exhaustive match with no `_`
  arm**: every class today is direction-symmetric, but RFC 2637's PPTP call ID
  is not (#8382 carries the peer's call ID, so the two directions differ), and
  copying it unchanged would build a reverse key holding the wrong value —
  turning a shared reverse companion into NO reverse companion. The missing `_`
  makes that a compile error when the class lands rather than a note someone
  reads afterwards. The row count is now asserted, not described, in
  `tests_gre_session_sync_7188.rs`: four rows, two of them reverse.
- `dataplane.SessionKey` — the Go BPF-mirror key — still aliases two
  same-endpoint tunnels onto one row, so the mirror-backed `show`/clear surfaces
  and the #5085 `bulkRecvV4` reconcile see one entry for both. This is
  pre-existing from #7188's local half (the mirror key has no discriminator at
  all) and is display/bookkeeping, not forwarding: the peer HELPER's session
  table, which is what forwards after a failover, holds both.
- Rolling upgrade is asymmetric by construction. NEW active -> OLD standby: the
  old helper still hardcodes `Default::default()` and aliases, which cannot be
  fixed from the new side without a hello handshake. OLD active -> NEW standby:
  the new standby withholds the old peer's protocol-47 sessions, which is
  decision 2's intended conservative direction. The exposure is narrow:
  `metadata_tuple_complete` (`afxdp/frame/inspect.rs`) refuses protocol 47 on
  both arms since #6837, so a peer on a recent build creates a TRANSIT GRE
  session only with `gre-performance-acceleration` on — i.e. only in the
  configuration this field exists to serve.

### TCP Close Class (#9412)

A session that CLOSES on the owning node after it was synced used to stay open on
the peer. The incremental sweep only sends sessions CREATED since its last tick
(`val.Created >= threshold`), so it cannot carry a mid-life change. Nothing else
did either. After a failover with no traffic, the standby's copy reaped on the
ESTABLISHED window instead of its close window.

**Wire value.** `TcpCloseClass::to_wire`:

| value | meaning |
|---|---|
| `0` | open, or not carried |
| `1` | CLOSING |
| `2` | TIME_WAIT |
| `3` | RST |

The value is direction-neutral. The carrier is a NEW field. It is not
`SessionValue.TCPState`, which keeps its meaning as the BPF mirror's own field,
and not the synced `tcp_flags`, which stay `0`.

**Producer.** `emit_close_state_update` pushes a `SessionDeltaKind::Update` for
the forward entry when a packet changes the session's close class on the node
that owns it. Open deltas carry the entry's current class, so a resync re-export
restores a dropped Update. An Update emits no RT_FLOW SESSION_CREATE.

**Carriage.** Like `TunnelDiscriminator` above, it is a length-gated trailing field
on every hop:
1. The helper writes it as the trailing byte of the open-layout frame. An Update
   uses that layout on type 3, `MSG_SESSION_UPDATE`. The JSON RPC-fallback leg
   carries it as `SessionDeltaInfo.tcp_close_class`.
2. The daemon decodes it into `SessionDeltaInfo.TCPCloseClass` and stamps
   `SessionValue{,V6}.TCPCloseClass`. The walker syncs `"update"` like `"open"`.
3. `SessionSync` encodes it as a trailing byte after `RoutingDomain`, with no
   `SessionSyncWireVersion` bump.
4. The peer daemon forwards it on `SessionSyncRequest.tcp_close_class`.
5. `upsert_synced_with_origin` imports the copy with its close bits set and its
   expiry from `tcp_close_window_ns`. TIME_WAIT sets both FIN bits. CLOSING sets
   neither, because the wire does not say which direction FINed.

An old peer on either side sends and reads `0`, which is the pre-#9412 behaviour.
Volume: at most one Update per class transition, so no more than three per
session over its life.

**Resends never regress the class.** The live acceptance found the sender itself
undoing an Update.
- `syncSweep` and the bulk window resend a session FROM THE MIRROR, and the mirror
  row's `TCPCloseClass` is always `0`.
- So a session that closed inside one sweep window sent Open(0), then Update(1),
  then a sweep frame with 0, and the peer's copy went back to the established
  window.
- The fix: `stampInstallGenV4/V6`, the one stamp every session frame passes
  (delta, sweep and bulk), consults a memo of the class already sent.

The memo:
- **Identity.** Keyed by (tuple, `SessionID`).
  - The install generation cannot key it, because every send draws a fresh one.
  - `SessionID` is the helper's stable id on the mirror row (#6666). On the delta
    path it is the same id whenever the helper supplied one
    (`adoptedOrLocalSyncedSessionID`).
  - A reused tuple has a new id, so it misses the old record in any arrival order.
  - A mismatch, or `SessionID` 0 ("no identity"), makes the memo not apply. That
    fails toward class 0, never toward an early reap.
- **Semantics.**
  - Within one incarnation the class only progresses.
  - The record is evicted in `takeDeleteGenV4/V6`.
  - It is bounded by `genGuardMapCap`; at the cap no new record is written, which
    again fails toward 0.
  - It lives under `genSentMu`, inside critical sections that already held it.
- **The order identity cannot see** is the OLD incarnation's own closing frame
  arriving after a reused tuple's newer frame.
  - The receiver's install-generation guard refuses it as strictly older.
  - `TestLateOldIncarnationCloseFrameIsRefused9412` pins that dependency, with an
    in-order control.

**Companions and promote.**
- `synthesized_synced_reverse_entry` gives the reverse companion the forward
  entry's class.
- A promote republishes the session's live class into the shared maps.
- With `0` in either, the standby re-installed the reverse half on the established
  window. `companion_keeps_alive` does not read `closing`, so that companion can
  hold the closing forward alive.
- This is read from the code. The live probe's exact-key query never matched the
  reverse half, so the companion was not observed live.

**Replica workers announce (#9582).** A close that only a worker replica sees,
typically the server's FIN or RST on the other interface's RSS queue, is announced
to the peer under the installer's id.

- **One id per session on every worker.** The local shared publishes (the transit
  ForwardFlow install, the missing-neighbor seed, the promote republish) carry the
  installer's `session_id`, and replicas adopt it.
  - This id has to match: the conntrack mirror row is written only on install with
    that id, and the sender memo above keys on it.
  - A replica announcing under its own minted id would not match. The memo would
    drop the installer's record, and the next sweep would resend class 0. The peer
    would also adopt the flipped id (#5212).
- **Who announces.** A `WorkerLocalImport` replica, which by `worker_replica_origin()`
  is a replica of a session this node owns, and only when its id was carried from
  another worker. Carried means non-zero, with high 16 bits unlike this table's own
  namespace. Peer-import replicas stay silent.
- **RST stays local Reset but announces CLOSING (#18537).** A replica's own rows
  still take an RST on the fixed 2 s fuse. The HA Update carries CLOSING, matching
  the sibling's close relay: no worker of a split pair can validate the RST's
  sequence on the cache-served path, and its local authoritative pair holds the
  refreshable CLOSING state, not the replica's Reset. An authoritative non-replica
  row that takes a valid RST still announces Reset.

| Close seen by | Announced? | Effect on the peer |
|---|---|---|
| installer (the client's FIN or RST) | yes | the close window |
| replica only: server RST | yes, CLOSING with installer's id | CLOSING window; the replica itself retains its local 2 s fuse |
| replica only: server FIN | yes, CLOSING | CLOSING's window |
| client FIN on one worker, server FIN on another | each announces CLOSING; nobody announces TIME_WAIT | CLOSING's window, which shares TIME_WAIT's 30 s default |
| a replica holding an id minted locally | no (guard) | whatever the installer announced |

### Node-Local BPF-ABI Session Id (#6198)

`SessionValue{,V6}.SessionID` is the *other*, node-local id: the on-map BPF
conntrack ABI field. It is NOT a lookup key — forwarding matches the 5-tuple
`SessionKey` — and it is NOT carried to the peer helper (`buildSessionSyncRequest`
forwards only `RTFlowSessionID`). Its blast radius is display and correlation:
it rides the session wire, and on the receiving node `SetClusterSyncedSessionV4/V6`
writes it into the BPF conntrack mirror, where `show security flow session`
(`flowSessionDisplayID`), the REST session views, and the gRPC session RPCs
surface it.

Until #6198 the userspace converters synthesized it as
`uint64(now)<<16 | uint64(delta.Slot&0xffff)`. Both halves were wrong:

- `delta.Slot` is the AF_XDP **binding** slot (`BindingIdentity.slot`, one per
  interface/queue — a handful per node), not a session-table slot. The `&0xffff`
  mask was therefore unreachable in practice.
- The binary event stream that carries the primary delta path never decodes
  `Slot` at all (`decodeSessionEvent` leaves it `0`), so the low half was a
  constant.
- `now` is CLOCK_MONOTONIC **seconds**. Every session converted within one
  second collapsed onto ONE id, conflating unrelated flows wherever the id is
  displayed.

`nextUserspaceSyncedSessionID` replaces it with a node-local monotonic counter in
a reserved namespace: `0xFFFF << 48 | counter48`. The namespace keeps the
control-plane-minted ids disjoint from the dataplane ids the helper stamps into
the same mirror field (`(worker_id & 0xFFFF) << 48 | counter48`, worker ids being
tiny queue indices), so the two writers can never alias. That reservation is a
cross-language invariant, and it is ENFORCED on the Rust side rather than merely
recorded: `SessionTable::set_worker_id` asserts a worker id never lands on
`CONTROL_PLANE_SESSION_ID_WORKER_HI`. A hard `assert!`, not `debug_assert!` —
the shipped helper builds `--release`, and so does `make test-rust`'s main leg
(its #9499 debug-profile leg covers only the frame, NAT, session and checksum
tests), where a debug assertion is stripped and would guard nothing — and worker setup is config time,
where `docs/engineering-style.md` prefers crash-start over running with a wrong
invariant. The counter never
returns `0` — that is the established "unknown id" sentinel that makes
`flowSessionDisplayID` fall back to the per-row ordinal.

The counter is **seeded from the boot clock** on first use
(`userspaceSyncedSessionIDSeed`, `monotonic_nanos >> 10` masked to 48 bits).
Without a seed, an xpfd restart would re-mint `1, 2, 3…` and collide with entries
the peer's mirror still holds from the previous incarnation — sessions this node
closed while it was down, whose keys the post-restart bulk re-export never
overwrites. The old `now<<16|Slot` composition did not have that flaw, because
CLOCK_MONOTONIC is system uptime and keeps increasing across a daemon restart, so
seeding is what keeps the change a strict improvement rather than a trade.

The seed reads **nanoseconds, not seconds**. A second-resolution read gives two
incarnations whose first allocations land in the same integer second an identical
seed, and they then repeat from their very first id — and that is the common
restart, not the exotic one: systemd's `RestartSec=1` lands inside the window, and
the sub-second phase is uniform, so on average half of all restarts do. At
`>> 10` the seed granularity is ~1.024 µs, three orders of magnitude below the
teardown+exec of any real restart. The seed advances ~976,562 per second of
uptime, so a restarting incarnation starts above its predecessor's high-water mark
unless that predecessor *averaged* more than ~976k synced conversions per second.
The 48-bit seed space covers ~9.1 years of uptime before it cycles, and a cycle can
only alias ids from an incarnation that old.

The counter advances by **CAS, not a bare `Add`**, so the value stored is the value
returned. The counter must skip the reserved `0`, and the skip has to be committed:
`Add(1) & mask; if counter == 0 { counter = 1 }` corrects only the local copy, so at
the wrap the atomic still holds the masked-zero value and the NEXT call returns the
id just handed out. The duplicate stays inside the namespace, so nothing downstream
looks wrong — uniqueness just silently stops holding. The wrap is reachable rather
than theoretical, because the seed itself consumes counter space and the distance to
the boundary depends on uptime phase. Ringing is the right behaviour there: a wrap
re-mints only ids this incarnation issued 2^48-1 conversions ago (the ring skips
the zero counter, so 2^48-1 values are usable, not 2^48), or ids from an
incarnation whose entries are long gone. Refusing to mint would be worse — the id is
display-only, but the conversion carrying it installs an HA-synced session, so
failing it to protect a display field would trade a cosmetic alias for lost sessions
at failover.

The id is distinct per **conversion**, not stable per session. A bulk resync
re-converts live sessions and re-stamps them with fresh ids, and the `close`
branch of `queueUserspaceSessionDeltas` converts purely to derive the key and
discards the id it mints. Both are harmless in a 48-bit space, and the old
composition churned the id the same way — what changed is that concurrent
sessions no longer *share* one.

The fabric-redirect forward-wire alias entry (`userspaceForwardWireAliasV4/V6`)
takes the ALREADY-CONVERTED base session rather than re-converting the delta, so
the alias and its base — two conntrack keys for one logical session — share one
id. Re-converting would mint a second.

This id stays deliberately node-local; the cross-node correlatable id is the
separate `RTFlowSessionID` above. Regression coverage:
`TestUserspaceSyncedSessionID*6198` in `pkg/daemon`.

### #6666: the mirror now ADOPTS the cross-node id

The section above describes the two ids as independent, and until #6666 they
were. That independence was the defect, not the design.

**Two writers reach one field.** The control plane writes
`SessionValue{,V6}.SessionID` on every conversion; the helper writes the entry's
own stable id whenever a frame drives a local publish for the same key
(`publish_conntrack.rs`, #5213). They minted from disjoint namespaces, so the id
an operator saw FLIPPED depending on which wrote last.

**It was not only at promotion.** Because the control-plane id is distinct per
CONVERSION rather than per session (stated above), every bulk resync re-stamped
every live synced session with a fresh id. The issue described promotion; the
churn is wider than that.

**It also made #5213's invariant false.** `cli_show_flow.go` promises the
displayed id is IDENTICAL to the id RT_FLOW emits for the same session. For a
peer-synced session it was not: RT_FLOW carried the adopted peer id, the mirror
carried a local one.

So the mirror adopts the peer's id when it sent one, and mints a node-local id
only when it did not (a legacy or mid-rolling-upgrade peer). Both surfaces now
render one id for one session.

**Safe by construction rather than by bookkeeping.** #6311 gave every id a node
discriminator bit, so an adopted id carries the ORIGINATING node's bit and cannot
collide with anything this node mints — pinned by
`adopted_peer_id_cannot_collide_with_a_local_id_6311`. And nothing keys on the
id: `pkg/dataplane/types.go` states it is "never a lookup key", and a sweep of
every non-test `SessionID` reference finds no map key, index, dedup or generation
guard. The blast radius is display-only.

**What it does NOT close**, so the claim is not over-stated: synthesized reverse
companions still carry `session_id: 0` (they are not displayed — the CLI skips
reverse rows), and until #6965 an ordinary TRANSIT session had no conntrack row
at all, so the population this improved was the peer-synced, host-inbound and
neighbor-seed sets.

**#6965 IS now closed, and this is the widening it predicted.** The transit
population lands in the mirror with helper-minted ids, so the two-writer
surface described above now covers the dominant population rather than a
minority of it. The safety argument is unchanged and is what makes the widening
tolerable: #6311 gave every id a node discriminator bit, so an adopted peer id
cannot collide with a locally minted one, and nothing keys on the id — a sweep
of every non-test `SessionID` reference finds no map key, index, dedup or
generation guard. The blast radius stays display-only, at a larger scale.

## Sync Readiness and Bulk Priming

This is the biggest place where older descriptions are wrong or incomplete.
There are now two distinct readiness signals:

- `syncBulkPrimed` — we received the peer's current-generation bulk
- `syncPeerBulkPrimed` — the peer acknowledged our current-generation bulk with
  `BulkAck`

They are not the same thing.

### Connection Lifecycle

On peer connect:

- `syncBulkPrimed = false`
- `syncPeerBulkPrimed = false`
- cluster sync readiness is forced false
- a guarded readiness timeout is armed
- a bulk-prime retry loop starts

On bulk receive:

- `syncBulkPrimed = true`
- the readiness timeout is stopped
- VRRP sync hold is released
- cluster sync readiness becomes true

On bulk ack receive:

- `syncPeerBulkPrimed = true`

On disconnect:

- both primed flags are cleared
- cluster sync readiness is forced false
- the readiness timeout is invalidated with a generation guard so a stale timer
  callback cannot flip readiness back to true after disconnect

### Connection teardown and the half-open window (#18521)

A sync connection is torn down by whichever path first sees it fail: a writer
whose 2s `syncWriteDeadline` expires (`sendLoop`, the bulk writer, every ack
writer), the receive loop (read error, heartbeat-ack timeout, protocol
refusal), supersession or incarnation eviction, or the per-connection
watchdog. The accept side never dials (`shouldInitiateFabricDial`), so after a
teardown the pair heals only when the DIAL side notices and its
`fabricConnectLoop` finds the slot empty.

The 56s outage this section exists for: the receive loop reads the next frame
only after `handleMessage` returns, and session installs run synchronously
through the userspace helper (the Manager's global mutex plus a control-socket
round trip). A receive loop slower than its peer's writer stops draining the
socket; once the 256 KiB buffers fill, the peer's next write misses its 2s
deadline and the peer closes. A graceful close queues the FIN behind the
unsent bytes, and with the slow side's window closed it is not transmitted, so
the slow side stays ESTABLISHED until it has consumed the whole backlog
(~1 MB measured on loopback). Rules since #18521
(`pkg/cluster/sync_conn_teardown_18521.go`):

- **A teardown of a connection judged dead is abortive** (`SO_LINGER 0`): a
  write that timed out, an eviction, a supersede, a protocol refusal. The RST
  is not gated by the window, so the peer's kernel moves the socket to
  `TCP_CLOSE` at once. This includes `handleDisconnect`'s stale branch, which
  used to return with its socket open.
- **`Stop()` is a bounded graceful flush, not an abort** (review of #18525
  round 2). A stop is not a judgment that the stream is dead: the bytes already
  written are addressed to a live peer, and when the primary stops for good (or
  a comms-transport change replaces the instance, #6387) nothing reconnects to
  re-send them — they are the stopping node's newest session deltas. Each
  connection waits until the peer's kernel has acknowledged everything written
  (`SIOCOUTQ == 0`) and then closes normally; the wait is bounded by
  `syncStopFlushTimeout` (1s, half the peer's write deadline — a compile-time
  guard keeps it below that). `Stop()` is then at most that flush plus its own
  5s goroutine wait, 6s against `TimeoutStopSec=20`. A peer that has not taken
  the bytes by then is not taking them at line rate, and gets an RST, so it is
  not left ESTABLISHED behind the unsent tail (the half-open shape the first
  review round closed with an unconditional abort). Measured on loopback, the
  abortive stop discarded 32 of 63 16 KiB frames written to a peer that
  resumed reading 100ms later.

  **The bound does not cover a slow reader** (review of #18525 round 3). A
  peer draining below line rate — the #18521 slow-install state, ~50
  sessions/s — still loses the stopping node's unsent tail: up to the send
  queue, measured on loopback at ~520 KB unflushed of ~1 MB in flight
  (`TestStopFlushAbortsAPeerBelowLineRate18525`, a reader at ~200 KiB/s),
  i.e. ~2,000 session frames. What the peer already received (~470 KB) is
  kept by its own drain (next bullet). A longer bound would not save it: the
  flush has to stay below the peer's 2s write deadline, which this stopping
  node, no longer reading, could otherwise trip.
- **A per-connection watchdog** (1s tick) notices the kernel's report that the
  peer closed the connection — an RST (`TCP_CLOSE`) or a FIN
  (`TCP_CLOSE_WAIT`) — while the receive loop is behind (unread bytes queued,
  or a handler in flight). What is in the receive queue then is what the peer
  sent before it closed: its newest session state, and possibly a failover
  commit/abort, config-apply ACK or fence that no cold-prime bulk re-sends.
  So:
  - if the loop is still making progress, the connection is marked
    `peerClosed` and the loop drains it to the kernel's `ECONNRESET` or EOF.
    While it drains, writers skip it (`getActiveConn` picks the other fabric
    or none), a writer's failed write does not tear it down (the reader owns
    the teardown), the dial side may redial its slot, and its frames earn no
    peer liveness;
  - if the peer RESET it and the loop makes no progress — one handler call
    running for `syncWriteDeadline`, the bound the peer's writer judges this
    loop by — the connection is torn down at once, as before, so a stuck call
    cannot hold the dial side's slot. A FIN never tears down: the peer closed
    gracefully, and the mark already makes the slot redialable.

  **The drain helps only a peer that does not come back before the drain
  completes** (review of #18525 rounds 3-4): one stopped for good, or a crash
  whose restart is slower than the drain. A crashed xpfd is restarted by
  systemd after 1s (`Restart=on-failure`, `RestartSec=1`), and once its sync
  listener is up it redials or accepts our dial, retiring the drain exactly
  as a live peer does — and in the #18521 slow-install shape the drain is
  ~0.5 MB at ~50 sessions/s, about 40s. A live peer — in the #18521 shape it
  reset the connection because its own writer timed out against this slow
  loop — redials within a second or two (or this node's dial loop does), long
  before a slow loop gets through ~0.5 MB of backlog, and the redial retires
  the drained connection; whatever was still queued, including a
  `failover_abort` or config ACK, is discarded exactly as the first round's
  teardown discarded it (`TestRedialEndsThePeerCloseDrain18525`). The
  recovery then is, on a single fabric, the cold-prime bulk for sessions (the
  retirement is a full disconnect); on a dual fabric the retirement is a
  partial disconnect on both sides, so no bulk re-sends the discarded
  deltas unless an outbound bulk is still unacked or a cold prime is owed —
  the same loss as any partial fabric drop, and as the first round. Then the
  hold binding's
  fallback to the 2s rescue for a lost commit/abort (`pkg/cluster/README.md`,
  "An in-flight peer-requested transfer owns the owner's hold"), and the
  overdue-ACK re-push for a config ACK. Keeping the drain alive across the
  redial would interleave the old connection's frames with the new one's,
  reordering reqID-bound commits and aborts.

  **The redial retires the drained connection through `handleDisconnect`**
  (`retirePeerClosedSlot`, round 3), so it installs into an EMPTY slot. A
  plain supersession of a current-incarnation connection is `installConn`'s
  evidence of a new peer process — it advances the incarnation, runs the
  #17097 retirement reset and evicts the same-process connection in the other
  slot — and on a dual-fabric pair that evicted the healthy fabric-1
  connection every writer had just moved to
  (`TestRedialAfterPeerResetKeepsTheOtherFabric18525`; the lab clusters run
  one fabric pair, so only that cell gates it). A real restart behind the
  redial is still caught by its raised boot epoch and the #9818 identity
  check. On a single fabric the retirement is a full disconnect immediately
  followed by the redial's connect, so the peer connect/disconnect callbacks
  now run in dispatch order (`dispatchPeerEvent`): as bare goroutines the
  connect could run first and leave the daemon believing the peer was gone
  (`TestRedialCallbacksRunInOrderThroughCallSites18525` drives that order
  through `handleNewConnection` and `handleDisconnect`;
  `TestBootIDAnnounceRunsInDispatchOrder18525` pins the third site, the
  BulkStart switch's boot-id announce). The order is per `SessionSync`, while
  the state those callbacks write (`syncPeerConnected`, the prime-retry
  generation, the sync-ready timer) is daemon-wide, so the daemon drops a
  callback from an instance that is no longer the published one
  (`peerCallbackSuperseded`, round 4): on a comms restart the old instance's
  disconnect could queue behind its own slow connect and land after the
  successor's connect. A connect from an unpublished instance is dropped even
  while nothing is published (mid-teardown it would mark the peer connected
  and arm a sync-ready timer the teardown already stopped). A dropped
  disconnect loses nothing: retiring the published instance
  (`stopClusterComms`, `retirePredecessorSessionSync`) records the disconnect
  itself (`noteSessionSyncRetired`), because `onSessionSyncPeerDisconnected`
  is the only writer of `syncPeerConnected=false`. A successor therefore always
  starts from "disconnected" and re-derives the state from its own callbacks
  (review at 5af11e4593).

  **Liveness, precisely.** Frames read after the watchdog's mark earn no peer
  liveness, so a stopped primary's flushed backlog cannot hold the standby's
  heartbeat-timeout decision open for the 5s suppression cap (it did for a FIN
  until round 3). Frames read between the RST or FIN arriving and the next
  watchdog tick still count — at most one `syncConnWatchInterval` (1s) of
  extra recency. A standby that is caught up when the FIN/RST arrives reads
  EOF at once, fully disconnects, and declares peer loss at the heartbeat
  threshold, as before. One that is behind keeps sync installed while it
  drains, so after the last counted frame the 2s recency window still runs:
  detection is up to max(threshold, ~3s) plus a quarter interval (the
  receiver's check cadence since #18639), about 3.0 s at defaults and 3.05 s in
  the lab. That is beyond the threshold declaration a hard crash now gets
  (#18570: a peer that acks sync-level heartbeats and does not answer the
  liveness probe is declared about 0.5–0.525 s after its last heartbeat at
  defaults, 1.0–1.05 s in the lab), and short of the 5s cap a FIN backlog had
  before round 3. The probe does not shorten this case: backlog frames handled
  after the probe answer it.
- **Every teardown names itself.** `fabric N disconnected` carries `reason`,
  `err` and a per-connection summary (`conn_age`, `frames_read`, `bytes_read`,
  `handler_time`, `handler_max`, `handler_max_type`, `slow_calls`, and
  `drained_after_peer_close` / `writes_deferred` after a drain); the receive
  loop logs `receive loop exited` once per connection with its reason (Warn
  when the loop itself detected the failure, Info when another path closed the
  socket first). A handler that keeps the loop off the socket for 1s (half the
  peer's write deadline) is reported with its message type while still blocked
  (watchdog) and when it returns, each kind at most once per 10s per
  connection; the next report carries `suppressed=N` and `suppressed_max` for
  the calls in between, and `slow_calls` in the exit summary counts them all.
  Nothing logs per message, including when every message is slow.

Not changed, and the next things to look at if the diagnostics implicate them:
the synchronous install path in the receive loop, and the 2s write deadline
that turns backpressure from a slow-but-alive peer into a teardown.

### What cluster sync readiness does NOT do (#7102)

It is not a promotion gate. Nothing in the RG readiness conjunction
(`ifReady && takeoverGateReady && fabricReady && userspaceReady`,
`pkg/daemon/daemon_ha_userspace_readiness.go`) reads
`cluster.Manager.syncReady`; in no-RETH / private-rg-election mode
`takeoverGateReady` is VIP ownership alone. A node in that mode can take over an
RG before bulk sync completes. The gate that did read it — `vrrpReady =
d.cluster.IsSyncReady()`, reporting `session sync not ready` as a takeover
blocker — was deleted in `0781f7a60` (2026-04-05, empty commit body); whether it
should return is **#110**, open. Today `IsSyncReady()` has exactly three
production readers: the readiness timeout in `daemon_ha_sync.go` and two log
fields.

The **VRRP sync hold** released above is a real preemption suppressor, but it is
a separate mechanism (`vrrp.Manager.SetSyncHold` / `ReleaseSyncHold`) armed only
in RETH VRRP mode — do not read the two as one thing because they are released
on the same edge.

### Pre-Auth Connection Admission (#5303)

The accept loop admits every inbound connection into a small **pre-auth setup
pool** (`beginSetup` in `sync_admission.go`) *before* spawning its setup
goroutine. This closes the residual of the #4370 parallel-accept fix: a host on
the sync/control network could otherwise open connections at rate R and stall
each before authentication, and — because socket buffers were sized and a
goroutine spawned *before* the handshake — steadily pin FDs, goroutines, and
256 KiB-buffered sockets until a legitimate peer could no longer reconnect.

Three properties, all preserving #4370's parallel accept and the #4107 HMAC
handshake:

- **Bounded, with a reserved peer tail.** At most `preAuthSetupCap` (8)
  connections are in pre-auth setup at once. A flood from any address other
  than the configured peer can consume at most `preAuthSetupCap -
  preAuthPeerReserve` (6) slots; the reserved tail (2, one per fabric) is
  usable only by connections whose remote IP matches a configured peer fabric
  address, so a flood can never deny the legitimate peer a reconnect slot.
  Excess connections are closed immediately and bump `PreAuthRejected`
  (rate-limited warning). The reservation matches on peer **IP** only (the peer
  dials from an ephemeral port); an attacker able to source-spoof the exact
  peer IP could reach the reserved tail but still cannot pass the HMAC
  handshake, and the general-pool cap already bounds the total resource cost.
- **Cheap pre-auth sockets.** The large (256 KiB) read/write socket buffers
  (`configureSessionSyncConn`) are sized only **after** the handshake succeeds,
  not at accept — so a pre-auth connection costs a bare FD until it proves
  possession of the PSK. The admission slot is released the moment the
  handshake resolves (`finishSetup`), so it covers only the brief pre-auth
  window, never the subsequent bulk sync.
- **Clean shutdown.** Every in-flight setup connection (inbound *and* our own
  outbound dials) is tracked so `Stop()` closes them (`closeSetupConns`),
  unblocking a stalled handshake read instead of waiting out the 5s shutdown
  budget. Outbound dials bypass the cap (they are our own, bounded to one per
  fabric) but are still tracked for this shutdown close.
- **Bounded pre-auth logging (#16748).** The accept loop logs
  "peer connected" at Debug only — it fires before authentication, so
  at Info an unauthenticated host on the sync segment could drive one
  journal line per connection ahead of the admission limiter. The
  post-auth "handling new connection" Info (and, when keyed, the
  "connection authenticated" Info) is the operator signal that a peer
  actually connected. A failed handshake bumps
  `PreAuthHandshakeFailed` on every failure and emits its WARN at
  most ~1/sec through its own limiter (`notePreAuthHandshakeFailed`,
  independent of the admission-cap limiter), carrying the cumulative
  `failed_total` so the bound does not hide the volume.

### Bulk-Prime Retry Loop

After reconnect, the daemon retries `BulkSync()` if the peer never acknowledges
our current-generation bulk.

Important current behavior:

- retries stop once `syncPeerBulkPrimed` becomes true
- retries are deferred while the current bulk is still waiting for `BulkAck`
- retries are also deferred while inbound sync progress is still advancing
- retries stop if the connection is replaced or disconnected

This exists because failover admission now depends on the standby having both
sides of the current-generation baseline, not just having received one bulk.

### Reconnect Re-Prime (#5480)

On the **first connection after a full (both-fabric) disconnect**
(`handleNewConnection`, `wasDisconnected == true`), the survivor **always**
re-pushes its authoritative session table (`doBulkSync`) — it no longer gates
that bulk on the sticky, process-local `bulkEverCompleted` flag.

The old gate (`coldStart := !bulkEverCompleted.Load()`) skipped the bulk on any
reconnect once the survivor had completed one bulk. But `bulkEverCompleted` is
sticky and per-process: when the **peer** daemon rebooted, its session table AND
its own flag reset, yet the survivor's flag stayed true — so the survivor logged
"skipping bulk sync on reconnect (already primed)" and never re-primed the peer.
The rebooted standby then held **no** synced sessions and blackholed every
established flow on the next failover to it.

The survivor cannot locally tell a rebooted peer (empty table, needs priming)
from a pure fabric flap (peer kept its table): the sync handshake
(`performSyncHandshake`) carries no peer-cold / boot-incarnation / session-count
signal, and an unkeyed dual-accept peer sends no HELLO at all. So it re-primes
unconditionally. Re-priming is safe and idempotent — the receiver upserts every
session and `reconcileStaleSessions` (run at `BulkEnd`) prunes anything the
survivor no longer owns — and a both-fabric outage may have dropped incremental
deltas anyway, so the "already primed" assumption does not hold even for a peer
that never rebooted.

Cost and scope: this fires **only** on a both-fabric down→up transition. A
routine single-fabric flip does NOT reach this arm (it hits the
`becameActive`/`else` branches, which still do not re-bulk), so the redundant
transfer is bounded to genuine full-reconnect events. This intentionally
reverses the pre-#5480 #466 "skip bulk on reconnect" optimization for the
`wasDisconnected` case: correctness (a rebooted standby must not blackhole) beats
one redundant bulk on a full-reconnect flap. A more surgical fix that keeps the
#466 flap-suppression would need a peer boot-incarnation field in the sync
handshake — a wire change tracked on #5480 and deferred.

### Atomic Install + Cold-Prime Decision (#4962)

Post-#4370 `handleNewConnection` runs **per-accept in its own goroutine**, so two
same-fabric accepts can race. The pre-#4962 code read `wasDisconnected` under
`s.mu` but **used it after unlock** to gate `OnPeerConnected` + `doBulkSync`.
From a fully-disconnected registry the two accepts interleave:

- **Accept A** observes the empty registry (`wasDisconnected`), installs `connA`,
  and starts cold-priming it.
- **Accept B** locks *after* A, observes `connA` (a **non-empty** registry),
  closes `connA` (aborting A's in-flight bulk), and installs `connB` as the
  surviving active connection.

Because B recomputed `wasDisconnected` from the post-supersession registry it saw
`false`, so B skipped cold-prime and hit the `becameActive` "resume incremental"
branch. The surviving connection `connB` therefore **never re-pushed the
authoritative session table** — the peer stayed un-primed and blackholed every
established flow on the next failover to it. (This is distinct from the #4090
survivor re-drive: when B closes `connA`, A's write failure calls
`handleDisconnect(connA)`, which is a **stale** disconnect — `conn0` is already
`connB` — so it is ignored and #4090 never fires.)

The fix makes the install and the cold-prime decision **atomic** under `s.mu`
(`installConn`, returning a `connColdPrimeDecision`), backed by a `needColdPrime`
latch:

- `needColdPrime` is armed under `s.mu` on a full-disconnect→connect edge (both
  fabric slots were empty) and **consumed only when a cold-prime bulk actually
  succeeds** (`doBulkSync() == nil`). On failure it stays armed.
- `shouldColdPrime = becameActive && needColdPrime`, both read under the same
  lock that installs the connection. A superseding same-fabric accept therefore
  **inherits** the outstanding obligation instead of dropping it, even though it
  observes a non-empty registry.

So in the race B now cold-primes `connB`. Both A and B may call `doBulkSync`;
they serialize on `bulkSendMu` and each targets `getActiveConn` (the survivor),
so the redundant attempt is idempotent — the same correctness-over-optimization
tradeoff as #5480. The latch also generalizes the #4090 intent into the accept
path: if a cold-prime never succeeded, the next connection that becomes the
active fabric re-drives it. Steady state is unchanged: once a cold-prime
succeeds the latch clears, and routine single-fabric flips (obligation
discharged) do not re-bulk.

`needColdPrime` is a plain `atomic.Bool` like `forceResync`; the narrow window
where a newer full-disconnect epoch's arm is cleared by an older epoch's success
self-heals via `forceResync` / the #4090 survivor re-drive / the next reconnect.

**The connected sweep is the third consumer (#82).** Both consumers above are
disconnect-edge triggered — `installConn` on a reconnect, `handleDisconnect` on
a survivor fabric. A cold-prime bulk that fails WITHOUT dropping the connection
therefore left the obligation armed with no consumer for the life of that
connection. `doBulkSync`'s own preconditions produce exactly that shape: it
returns `session store not ready` (nil `s.sessions`), `no peer connection`, or
(#6031) a `bulk sync table-truth snapshot` error before it writes a byte, so no
`handleDisconnect` follows. The #6031 fail-closed path deliberately joins this
set: a snapshot source that cannot reach the helper leaves the obligation armed
for the connected sweep to re-drive, rather than shipping a mirror-sourced
window that would delete live sessions. The startup window is
the real trigger — `startClusterComms` used to call `ss.Start()` (which spawns
the accept/dial goroutines) and only then `ss.SetRuntime(rt)`, so a peer that
connected in between drove the cold prime against a nil session store.

The incremental sweep cannot cover for it: `StartSyncSweep` seeds
`lastSweepTime` to "now" and the sweep only queues sessions with
`Created >= threshold`, so every session that existed before the sweep started
is permanently invisible to it — and only a `BulkStart -> BulkEnd` window drives
the peer's authoritative `reconcileStaleSessions`. `syncSweep` therefore
re-drives an owed cold prime on the live connection, past its `s.sessions == nil`
guard so the store is known wired, discharging on success and leaving the arm in
place on failure so the next tick retries. It is an `else if` on the
`forceResync` consume (a forced resync sends the same authoritative snapshot, so
at most one bulk leaves per tick) and shares `bulkRedriveInFlight` with the
survivor re-drive so the two cannot stack. The daemon also now wires the runtime
BEFORE `ss.Start()`, which removes the trigger and gives the `SetRuntime` writes
a happens-before edge over the goroutines `Start` spawns.

**An aborted paged export must close its helper window (#18752).** The
re-drive above only helps if the next attempt can start. The owner-RG export
the bulk is built from is paged (#9344/#9856), and the helper keeps ONE export
window open from page 1 until a terminal page or one of its own error paths;
while a window is open, every fresh kick is refused `owner-RG export busy
(window N open)` until `EXPORT_WINDOW_IDLE_EXPIRY_NS` (60 s) of inactivity.
The Go pager can also decide to abort between pages — most often
`helper/config generation changed during export window`, which any snapshot or
FIB publish causes, plus a dropped-delta or token report, a sink error or an
oversized page. Before #18752 that abort left the window open on the helper.
On udp, after fw0's crash reboot, fw1's first cold-prime bulk to it aborted
that way. For the next minute every 7 s re-drive failed BUSY,
`ColdPrimeOwedWithoutPendingBulk` stayed true, and every manual failback to
fw0 was refused `demotion peer barrier failed: cold prime owed without pending
outbound bulk`. That stall needs a multi-page window (more than 8192 owner-RG
deltas) and a generation change inside it; a small session table exports in
one terminal page and never holds a window open.

The fix names each window from BOTH ends. Before sending page 1, the pager
picks a nonzero client window id (`session_export_client_window`), and the
helper records it on the window. On any error return after page 1 was sent,
`ExportOwnerRGSessionsPagedStream` sends `abandon_owner_rg_export` with that id
and with the helper's token if a page-1 response delivered one. It does this
while still holding the export lease, so no new window can start first. The
client id matters because a lost or timed-out page-1 response — likely under
exactly the load that causes the generation churn — would otherwise leave the
pager with no token to name the window. The helper clears the window iff the id
or the token still names it (`open_export_abandon_client_if` /
`open_export_abandon_if`), so a late or duplicate abandon cannot close a newer
window. Workers need nothing: the next fresh kick supersedes the abandoned
sequence and skips its buffered entries as foreign, exactly as after the idle
expiry. The idle expiry stays the backstop for a helper without the verb.

The helper answers the verb with `session_export_abandoned: true` only when it
closed a window. The pager logs Info for that case and Debug when nothing
matched, which is routine after a page 1 refused BUSY: that page names a window
that never opened. A helper built before #18752 refuses the verb with the
dispatcher's `unknown request type` wording. The pager classifies that with
`isUnknownVerbError`, the same check the session-counter capability probe uses.
It logs one Warn per helper process generation (`procGen`) and Debug after
that, not the generic could-not-abandon Warn on every aborted export.

The debt itself has no automatic bound, and that is deliberate. Admitting a
demotion before the peer is primed is what the barrier exists to prevent
(#10387), because the peer would then delete sessions missing from its
unprimed table. What #18752 adds is the debt's state, visible in three places,
so an operator can see why every failback fails:

- **The barrier refusal.** It appends `ColdPrimeDebtDetail`: how long the
  prime has been owed (stamped at the first arm of an episode and kept across
  re-arms), that it clears when a bulk re-drive is acked, and the last bulk
  failure. `doBulkSyncWithBulkSend` records that failure through a deferred
  `noteBulkResult`. A success does not clear it; only the peer's ack
  (`dischargeColdPrime`) clears the stamp and the failure.
- **`show chassis cluster information`.** The Cold synchronization block shows
  `Cold prime owed to peer (no bulk pending): …` and the line `Blocks: manual
  failover/failback and ISSU drain of this node's RGs` while
  `ColdPrimeDebtStatus` is true. That is the barrier's own predicate,
  `coldPrimeOwedWithoutPendingBulk`, so a debt whose paying bulk is still in
  flight is not shown as refusing. It reaches the Manager through
  `SyncStatsProvider.ColdPrimeDebtStatus`, on the interface rather than a type
  assertion: a failed assertion would show no line, which looks exactly like
  no debt.
- **One latched Warn per episode.** The sync sweep calls
  `maybeWarnLongOwedColdPrime` every tick. Once the debt has been owed with no
  bulk pending for `coldPrimeLongOwedAfter` (60 s), it logs Warn once. 60 s is
  the helper's idle expiry, so it is the longest stall a single abandoned
  window can cause even without the verb, and it is about eight re-drives. A
  debt still owed past it is failing for a reason that will not go away by
  itself. The latch resets when a new episode is armed. The sweep's
  own early returns (no primary predicate, incremental sync paused,
  disconnected) skip it too, so a disconnect does not raise it.

The other re-drive failures (`tombstone dropped` under churn, a generation
change) no longer hold a window open. Each one costs a re-drive on the owed-debt
schedule: 1 s after the failure ends, then 2 s and 4 s, and if it keeps
failing 8 s, 16 s, then every 30 s, independent of the sweep profile (#19115,
`pkg/cluster/README.md`). Since #19135 the forced resync, the aged-ack re-drive
and the barrier-fence re-prime share that one backoff episode. The price, a
held-back forced resync waiting up to 30 s after the export recovers, is
written up in `docs/ha-failover-status.md`.

## Incremental Sweep and Delete Journal

### Background Sweep

A background sweep periodically scans the kernel session maps for forward
entries whose `Created` or `LastSeen` timestamps moved since the previous sweep.
Only sessions owned by the local node for the ingress zone are sent.

The sweep is deliberately separate from userspace deltas. It is still the only
way the kernel conntrack path exports incremental session creation.

#### Attributing sweep volume (#7842)

Since #6965 mirrored ordinary transit sessions into the conntrack maps, the
sweep and the authoritative delta stream cover **overlapping** populations, so a
transit session created and still alive at the next sweep is sent twice. The
duplication is bounded at **one extra copy per session**, not a repeating cost —
the sweep's filter is `Created >= lastSweepTime`, so once a session is behind the
window it is never re-sent. At `syncHeaderSize` (12) + a 220-byte v4 payload that
is **232 bytes per new transit session**.

The overlap is not exact, and the difference is worth stating because it bounds
how much of the sweep's volume is genuinely redundant. The sweep gates on
`ShouldSyncZone(val.IngressZone)` unconditionally. The delta stream
(`shouldSyncUserspaceDelta`, daemon_ha_userspace_stream.go:28) has THREE
branches: fabric redirects use `ShouldSyncSessionV4/V6` with the delta's
ingress ifindex/VLAN, ordinary deltas with `OwnerRGID > 0` use
`IsPrimaryForRGFn(delta.OwnerRGID)`, and the remaining deltas use
`ShouldSyncZone(ingressZone)`. The per-session predicate resolves the ingress
identity to its RG and falls back to zone ownership only when that identity is
unknown. Consequently, a fabric redirect in a multi-RG zone is judged by its
actual ingress owner rather than any locally-owned RG in the zone. The sweep
still uses zone-level ownership, so a delta admitted by its ingress RG while the
sweep declines (or the reverse) is sent ONCE, not twice.

**Both producers increment the same `stats.SessionsSent`.** The sweep queues via
`queueMessage(msg, &s.stats.SessionsSent, "sweep_v4")` and the delta stream via
`QueueSessionV4` → the identical counter; the `source` string reaches only the
send-queue-overflow warning. So `SessionsSent` is their SUM, and #7842's own
proposal to settle the question by "measuring `stats.SessionsSent` and
`stats.Errors` at a realistic connection rate" **cannot** settle it — a
duplicate and an original are indistinguishable in that counter. Two runs on the
loss userspace cluster produced totals that could not be attributed for exactly
that reason.

`stats.SweepSessionsSent` is the mirror-sweep **sub-total** of `SessionsSent`
(a sweep send increments both), so the delta stream's share is the difference.
`show chassis cluster statistics` renders it under `Session create` as
`of which mirror sweep`. `sync_sweep_volume_attribution_7842_test.go` pins the
relationship from both sides — a sweep send must move both counters, a
delta-stream send must move only the total.

**The overflow knee is arithmetic, and it is what any "leave it as-is" decision
rests on.** `sendCh` holds 4096 messages and the userspace sweep runs every 15 s
(`SessionSyncSweepProfile`), and the walk has **no per-pass budget** — it queues
every matching session in one unbounded pass. So a sweep window containing more
than 4096 new transit sessions can exhaust the queue: roughly **273 new transit
flows/sec**, worst case with no concurrent drain. Below that the sweep costs one
232-byte duplicate per session and buys the only recovery path for a
daemon→peer queue drop (`syncBackfillNeeded`, whose only consumers are in the
sweep). Above it, overflow is self-feeding: an overflowing sweep declines to
advance `lastSweepTime`, so the next pass replays a window that has meanwhile
grown.

### Delete Journal

Delete messages are queued immediately when the helper's session-delta stream reports a close (and from commit-time policy invalidation). If the peer
is disconnected — **or the peer is connected but `sendCh` is momentarily full
(backpressure)** — the delete is journaled in a bounded ring by
`QueueDeleteV4`/`V6` instead of being sent inline.

The journal is replayed on two triggers:

1. **Reconnect flush** — the next first-post-disconnect connection comes up,
   before `OnPeerConnected` and before the fresh bulk starts
   (`handleNewConnection` → `flushDeleteJournal`).
2. **Connected sweep flush (#3926)** — the periodic sweep (`syncSweep`) calls
   `flushDeleteJournal` on every tick while connected, mirroring the
   install-replay it already performs. This converges a delete that was
   journaled during a connected-but-backpressured moment **without requiring a
   disconnect**. Before #3926 the journal was flushed only on trigger (1), so a
   delete journaled while the link stayed up was never delivered until an
   unrelated disconnect — the standby kept the dead session and made the wrong
   forwarding decision on failover. The delete backpressure sets
   `syncBackfillNeeded`, which holds the sweep at the 1s active cadence, so
   convergence is bounded by one active sweep interval. The re-sent delete
   carries the same encoded #2170/#2221 generation drawn when it was first
   journaled, so a stale journaled delete that replays after a same-key
   replacement was re-synced is still refused by the peer's delete guard.

Replay goes through the ordered send channel (`queueMessage`), so a delete that
is delivered stays ordered behind any session frames already queued in `sendCh`
for the peer. (Note: cold-start bulk sync direct-writes session frames under
`writeMu` rather than via `sendCh`, so flush-vs-bulk wire order is not strictly
guaranteed; flush still completes — enqueueing all deletes — before bulk
starts, and a live session landing after a stale delete is the safe direction.)
If the send queue is full (or the peer disconnects) mid-replay,
`flushDeleteJournal` does **not** drop the un-sent deletes: it re-journals the
un-sent tail at the front of the ring (FIFO-preserving, evicting the oldest on
overflow) so they replay on the next reconnect flush — the same
journal-on-failure contract `QueueDeleteV4`/`V6` use for runtime deletes (#2121
fixed an earlier silent drop here). Genuine loss only occurs at the journal cap
and is counted in `DeletesDropped`; a cap eviction now also arms a full bulk
resync so the standby reconciles the evicted deletes (#5450, see "Delete Journal
Overflow" below).

Because deletes are key-only on the peer (no generation/session-identity guard
yet), a re-journaled delete that replays after a same-key replacement session
has been synced can remove the live replacement. This is a pre-existing
property of the journal (it also applies to `QueueDeleteV4`'s full-queue and
disconnect journaling); #2121 widens it to the flush path as a deliberate
trade-off (bounded retention instead of unrecoverable silent loss). Fully
closing it requires a wire-protocol generation guard on deletes — a tracked
follow-up.

## Userspace Session Integration

### NAT Pool Port Reservation for Synced Sessions (#4388)

When the helper installs a peer-synced session that carries a pool-mode
source-NAT translation, it **reserves** the translated `(pool_addr, port)` in
this node's LOCAL source-NAT allocator. The active node picks the pool port via
`allocate_translation` and syncs the completed NAT decision over the fabric; the
standby imports that pre-computed decision and never runs `allocate_translation`
itself, so without an explicit reservation its allocator has no record that the
port is in use. Post-failover the standby-turned-active would then hand the SAME
`(pool_addr, port)` to a fresh local flow — two sessions colliding on one NAT
source tuple (reply mis-delivery / a session-hijack surface).

- **Reserve site:** `handle_upsert_synced`
  (`afxdp/session_glue/commands/upsert_synced.rs`) calls
  `reserve_synced_source_nat_allocation` (`nat/source.rs`) for every forward,
  peer-synced entry that carries `rewrite_src` + `rewrite_src_port`. It resolves
  the pool address to its allocator index and marks the port owned via
  `PortAllocator::reserve_flow` (`nat/allocator.rs`) — the same
  `owner_by_translated` / `addr_index_by_translated` / `live_by_flow` state a
  normal allocation writes, keyed by the synced session's flow. The sequential
  port cursor (`claim_free_port_locked`) then skips the reserved port, exactly
  as it already skips a live local allocation (#3047 forward-probe). The #5178
  `deterministic` flag mirrors the active node's allocation mode so the standby's
  release takes `free_no_recycle` for a deterministic-CGNAT reservation.
- **Address-only reserve (#5338):** an ADDRESS-ONLY decision (`port
  no-translation` on a port-bearing protocol, or a port-less protocol such as
  GRE/ESP) carries `rewrite_src` (the pool address) but NO `rewrite_src_port` —
  the wire keeps the packet's own source port. The active node (#5269/#5336
  round-robin/persistent, #5341 deterministic) mints a reverse-identity
  occupancy token for such a flow via `PortAllocator::reserve_address_only`
  (keyed on protocol, pool address, PRESERVED source port, remote) so its
  reverse (1:N) index can disambiguate the public tuple. The synced reserve now
  mirrors that mint on the standby: the address-only arm claims the SAME token on
  the rule whose pool owns `rewrite_src`, consuming NO pool-port bit. Without it,
  a promoted standby could not disambiguate the synced address-only session's
  replies and a fresh local address-only flow could claim the same public
  identity. Like the port-bearing arm, a collision (a local flow already owns the
  identity) or a foreign pool address is skipped gracefully.
- **Rule selection (#6211):** WHICH rule the reservation lands on mirrors the
  ACTIVE node's choice.

  **Scope:** the motivating config is NOT reachable through a supported commit
  — #5144 hard-rejects duplicate source-NAT pool addresses at strict commit
  (`TestNAT5144ExactDuplicateSourcePools`). The live surface is the two paths
  that BYPASS the strict compiler: a pre-#5144 persisted config, and the
  tolerant load / peer-sync path (#1960 no-brick). That bounds the severity —
  this is not an ordinary operator configuration.

  Two source-NAT rules can carry the SAME public pool
  address in SEPARATE allocators — the allocator is shared per `allocator_key`
  (pool name + addresses + port range, `SourceNatRule::allocator_key`), so
  distinct `pool_name`s with a common member address give one address two
  independent `PortAllocator`s. The original selection ("the first rule whose
  pool CONTAINS `rewrite_src`") narrowed on no other axis, while the active
  picked its rule by zone/policy match, so under that config the standby's
  reservation could land in a DIFFERENT allocator than the active used for the
  same session. After a failover a new local flow matching the OTHER rule then
  missed the collision guard — the reverse-identity token sat in the wrong
  allocator, reintroducing the ambiguity the token exists to prevent.

  The fix is LOCAL, **not** a wire change: every input the active's rule match
  consumes is already synced. The zone pair rides as
  `ingress_zone_id`/`egress_zone_id` (`SessionSyncRequest` →
  `SessionMetadata::ingress_zone`/`egress_zone`, with the legacy name strings as
  the old-peer fallback) and the 5-tuple IS the session key, so
  `reserve_synced_source_nat_allocation` re-runs the active's OWN predicate
  (`SourceNatRule::matches_ignoring_scope`) rather than introducing a second
  rule-identity scheme. Note that the flow key it already built is byte-identical
  to the active's SNAT-match tuple (original source, POST-DNAT destination,
  original ports — `nat_match_flow.forward_key` in `poll_descriptor`), and, like
  `match_source_nat_result_for_tuple`, it takes the FIRST matching rule in
  snapshot order (that order IS the #4161 Junos specificity precedence).

  Only the #3096 interface / routing-instance scope is excluded: `NatScopeCtx` is
  built from the LOCAL `ifindex_to_config_name` / `ifindex_to_routing_instance`
  maps keyed on the ACTIVE's ingress/egress ifindices, which the standby does not
  have. That axis is therefore treated as UNCONSTRAINED rather than as a
  mismatch — rejecting an interface-scoped rule the standby cannot confirm would
  push the selection PAST the rule the active actually used and onto a later one,
  strictly worse than the first-pool-match it replaces.

  A **fallback** to the original first-pool-match runs whenever the narrowed pass
  reserves nothing: an unresolvable zone pair (an old peer, or a zone absent from
  this node's snapshot), no confirmable match owning the address (NAT config
  drift between the nodes), or every candidate refusing the reservation. This is
  unconditional by design, so no configuration ends up with FEWER reservations
  than before #6211 — the narrowing can only move a reservation to a
  better-justified allocator, never remove one. Rolling-upgrade safe, and
  single-rule / non-overlapping-pool configs are byte-identical either way.

  **Release sweeps every allocator (#6211).** Because selection is no longer a
  pure function of `rules`, a session re-upserted after the selection outcome
  changes (a zone delete/renumber flips the pair to unresolvable; a rule-set
  `from zone` / `match` edit moves the candidate set) reserves a SECOND time in
  a DIFFERENT, independent allocator — `reserve_flow`'s idempotence is per
  allocator, so it does not short-circuit. Every live session re-upserts on HA
  session-sync reconnect and on a post-delete-journal-overflow resync. So
  `release_source_nat_allocation` no longer stops at the first allocator that
  reports the flow released; it frees from EVERY pool-mode rule. Stopping at
  the first hit stranded the other reservation permanently — nothing reaps it
  (`live_by_flow` is removed only by `release_flow` / `rollback_flow` / the
  stale-tuple replace in `reserve_flow`; `gc_expired_chunked` sweeps persistent
  LEASES, not live flows), a config edit does not rebuild the allocator
  (carryover is keyed on `allocator_key()` alone), and the orphan counts
  against `max_tracked_flows` until the pool reports `AllocatorExhausted`. The
  sweep cannot over-free: `release_flow` / `rollback_flow` return false unless
  the stored translated tuple matches this one.
- **Release site:** the reservation uses the synced flow key, so the standard
  teardown — `release_source_nat_allocation_for_worker`, already called on GC reap
  (`reap_expired_sessions`), on a peer delete-sync (`handle_delete_synced`), and
  on DSCP-filter purge — frees it with no new delete path (the address-only token
  is cleared from `address_only_owners` by the same `release_flow`). A reverse
  synced entry, or a session with no source NAT at all (`rewrite_src` unset),
  reserves nothing.
- **Stale-tuple eviction is a FOURTH teardown, and it must be mode-correct
  (#6528):** when a synced upsert re-decides a live flow onto a DIFFERENT
  translated tuple, `reserve_flow` evicts the incumbent `live_by_flow` record.
  That eviction used to be an unconditional
  `free_translated_port(existing.addr_index, existing.translated.port,
  !existing.deterministic)` — the PAT-shaped teardown — which is correct for
  exactly ONE of the three allocation modes. For the other two it mutated state
  belonging to an UNRELATED flow:

  - an ADDRESS-ONLY record (#5269/#6041) owns NO occupancy bit. Its `addr_index`
    is a hardcoded 0 and its `translated.port` is the PRESERVED internal source
    port, so the call cleared whatever bit pool address 0 held at that offset —
    and a `port no-translation` rule SHARES an allocator with a PAT rule whenever
    their pool name, addresses and port range agree, because `allocator_key()`
    does not include `no_translation`. So the bit belonged to a live PAT flow,
    and `free_recycle` queued the port for reuse: two flows on one translated
    tuple. Its actual property, the `address_only_owners` reverse-identity token,
    was never cleared, denying that public identity for the life of the
    allocator.
  - a PERSISTENT record's port belongs to the LEASE, not the flow (`release_flow`
    deliberately does not free it). The call freed a port the lease still
    claimed, and never dropped the lease's `active_flows` refcount. A leaked
    refcount is never idle, so the lease never enters `lease_expirations` and NO
    GC path reclaims it.

  All three retiring paths — `release_flow`, `rollback_flow` and this eviction —
  now share `unlink_live_allocation_locked` (remove the record, clear an
  address-only token, free a port only when the record actually owns one), so a
  fifth cannot diverge. `release_flow` and the eviction additionally share
  `complete_persistent_lease_locked`; `rollback_flow` keeps its own lease arm
  because it undoes an activation rather than completing a flow. The eviction
  takes RELEASE semantics because the incumbent tuple WAS in service — it is a
  re-decision of a live flow, not the withdrawal of an allocation that never
  shipped — and that is why `reserve_flow` (and the synced-reserve chain above
  it) now carries `now_ns`: re-arming a lease's idle expiry needs a real clock.
- **Per-worker holder set (#6211 F2):** a synced entry is pushed to EVERY
  worker's session table (`afxdp/ha/session_import.rs` fans `UpsertSynced` out to
  each worker's command queue) while the source-NAT / NAT64 allocator is ONE
  shared `Arc`. So N workers reserve the same `(flow, translated)` and each
  releases it independently — the reap, the replicated `DeleteSynced`, and the
  alias purge all run per worker. `LiveAllocation.holders` is a `u128` bitmask,
  one bit per `worker_id`, OR-ed in at `reserve_flow`'s (and
  `reserve_address_only`'s) idempotent early return — which is BOTH where workers
  2..N land AND the path an already-holding worker takes on every refresh, so OR
  is required where an increment would inflate without bound. The port is freed
  only when the LAST holder's bit clears. `holders == 0` marks an UNTRACKED
  allocation and keeps the first-release-frees contract unchanged; #6522 narrowed
  which callers that is (see below).

  Without the holder set the N reserves collapsed into one record and the FIRST
  worker to let go freed a port the other N-1 were still forwarding through. That
  is the expected steady state after any failover carrying a synced SNAT session
  older than the inactivity timeout: the active's periodic `UpsertSynced` refresh
  stops, RSS lands traffic on exactly one worker, and the other replicas idle out
  with nothing refreshing them.

  `worker_id` comes from `WorkerLaunchPlan::worker_id` — the worker's own
  identity established at spawn — threaded through `apply_worker_commands`,
  `reap_expired_sessions`, `resolve_flow_session_decision` and
  `delete_terminal_filtered_session`. The untracked entry points
  (`release_source_nat_allocation`, `reserve_synced_source_nat_allocation`, and
  their NAT64/rollback twins) are `#[cfg(test)]`, so a production path that
  forgot to thread its worker id is a BUILD failure rather than a silent
  single-holder release.
- **The ALLOCATING worker is a holder too (#6522):** #6211 F2 left the LOCAL
  allocation path untracked on the ground that "RSS steers a 5-tuple to exactly
  one worker, so a local allocation has a single holder by construction". That
  ground does not hold, because a locally-born session is REPLICATED across
  workers exactly like a peer-synced one. `poll_descriptor` calls
  `replicate_session_upsert`, which fans a `WorkerLocalImport`-origin
  `UpsertSynced` to `peer_worker_commands` — the queue list
  `coordinator/reconcile/bringup.rs` builds with
  `.filter(|(id, _)| **id != worker_id)`, i.e. every worker EXCEPT the allocating
  one — and `SessionOrigin::is_peer_synced()` is TRUE for `WorkerLocalImport`, so
  every sibling's `handle_upsert_synced` reserves and takes a bit on the record
  the owner created. With the owner untracked the mask therefore named every
  worker EXCEPT the one forwarding: the sibling replicas see no traffic
  (flow-hash steering pins the flow to one worker), are never refreshed, all age
  out, and the LAST one to reap emptied the mask and freed a `(pool_addr, port)`
  the owner was still using — mid-flow pool-port reuse. A second path needs no
  reserve at all: the shared-hit materialize
  (`session_glue::materialize_current_shared_under_permit`) installs a
  `WorkerLocalImport` replica off the shared map WITHOUT reserving, and
  `reap_expired_sessions` releases for every expired entry with no origin or
  holder filter.

  The local allocation now records `NatHolder::Worker(worker_id)` at every
  `LiveAllocation` mint (`allocate_translation` and its locked/lease twins, the
  deterministic v4/v6 claims, and both address-only reservations), so the mask is
  complete and the port survives until the OWNER releases. The packet-path
  funnels take a `u32`, not a `NatHolder` — `source_nat_decision_for_flow` and
  `Nat64State::allocate_source_for_worker` build the holder internally — so a
  packet-path call site cannot express "untracked"; the untracked twins
  (`Nat64State::allocate_source`) are `#[cfg(test)]`. The one production
  untracked caller is `source_nat_would_translate_fragment`, the read-only
  non-first-fragment probe, which mints nothing by contract.

  Direction of the residual: a holder bit is cleared only by that worker's own
  release, so a worker that dies with an allocation outstanding strands it
  (#7092). #6522 widens that from synced reservations to local ones. It fails
  closed — a leaked pool port, not a live flow's tuple handed to a new flow —
  and is second-order to an already-fatal event.
- **Worker-id bound (#6211 F2):** the mask tracks
  `nat::MAX_NAT_HOLDER_WORKERS` (128) workers, tied to the `u128` width by a
  `const` assertion so the two cannot drift. The bound is enforced where ids are
  MINTED — `replan_bindings_from_candidates` refuses the whole plan (fail-closed:
  no bindings, no forwarding) if any `queue_id % workers` would exceed it. It is
  deliberately NOT a cap on `--workers`: `queue_count` is the per-interface
  RX-queue minimum computed independently of `workers`, so the ids actually
  minted span `[0, min(queue_count, workers))` and a raw `--workers` cap would
  refuse a safe box (`--workers 200` on a 16-queue NIC mints ids 0..15).
- **Config-drift edge:** if the synced pool address is not a member of any local
  pool (the two nodes' pool config diverged), the reserve is skipped gracefully
  — never a panic, never a reservation on the wrong pool.
- **Idempotent:** re-reserving the same synced flow on a refresh is a no-op; the
  allocator is process-global (`Arc<PortAllocatorShared>`), so the reservation
  is visible to every worker regardless of which one imported the session.

### NAT64 Translated-Port Reservation for Synced Sessions (#4512)

NAT64 (RFC 6146 stateful v6→v4) has the identical exposure. Each `Nat64Prefix`
owns a `PortAllocator` (#4381, the same pool-mode allocator source NAT uses) and
`Nat64State::allocate_source` hands every admitted forward flow a unique
translated `(pool v4, port / ICMP identifier)`. The translated port rides the
synced `NatDecision` on `rewrite_src_port` (no new wire field), but the standby
imports the pre-computed decision without running `allocate_source`, so its NAT64
allocator has no record the port is in use. Post-failover the promoted node could
`allocate_source` the SAME `(snat_v4, port)` for a fresh local flow — two forward
flows on one translated source, so the 1:N reverse (v4→v6) index bucket mis-demuxes
the server's replies (the exact BIB collision #4381 closed for the same-node case).

- **Reserve site:** `handle_upsert_synced` calls
  `crate::nat64::reserve_synced_nat64_allocation` (`nat64.rs`) alongside the
  source-NAT reserve, for every forward, peer-synced entry whose decision is a
  NAT64 translation (`nat.nat64 && rewrite_src == V4 && rewrite_src_port`). It
  reconstructs the flow key EXACTLY as `allocate_source` built it (`dst_ip` is the
  translated v4 destination `nat.rewrite_dst`, not the synthetic v6 key), resolves
  `snat_v4` to its `pool_v4` position (the NAT64 allocator uses `family_offset ==
  0`, so the pool position IS the absolute index), and marks it owned via
  `reserve_nat64_pool_port` → `PortAllocator::reserve_flow`. The `nat.nat64` guard
  keeps the NAT64 and source-NAT reserves disjoint even if a pool address is shared.
- **Release site:** the reservation uses the synced flow key, so the standard
  teardown `release_nat64_allocation` — already called on GC reap
  (`reap_expired_sessions`), on delete-sync (`handle_delete_synced`), and on
  DSCP-filter purge — frees it with no new delete path. A reverse entry or a
  non-NAT64 decision reserves nothing.
- **Config-drift / scope:** a synced pool address not in any local NAT64 pool is
  skipped gracefully (no panic). This closes the port-COLLISION harm only;
  reverse-TRANSLATION of a promoted synced NAT64 session is completed by #4565
  (below), which also ARMS this reserve — see the note there.

### NAT64 Reverse-BIB Sync for Promoted Sessions (#4565)

Closes the reverse-TRANSLATION half of the NAT64 HA story #4512 left open, and is
the change that actually ARMS #4512/#4564's `reserve_synced_nat64_allocation`.

**The gap.** A NAT64 forward flow is keyed on the ORIGINAL IPv6 5-tuple; its
reverse (v4→v6) reply is keyed on the translated `(server_v4 → snat_v4,
translated port)` tuple and translated back to IPv6 using the original v6 src/dst
(`Nat64ReverseInfo`). Pre-#4565, `build_synced_session_entry` (`server/helpers.rs`)
built the standby's synced entry with `nat64: false` (via `..NatDecision::default()`)
and `nat64_reverse: None`, and `build_reverse_session_from_forward_match`
(`afxdp/shared_ops.rs`) hardcoded `nat64_reverse: None`. So a promoted NAT64
session (a) never reached `build_nat64_forwarded_frame` — TX dispatch keys
`is_nat64` off `nat.nat64`; (b) could not translate the v4 reply (the frame
builder hard-requires `nat64_reverse`); and (c) synthesized a WRONG (v6-family)
reverse companion KEY — `reverse_session_key` derives the reply's v4 address
family + `(dst_v4 → snat_v4)` tuple from `nat.nat64` + the v4 NAT addresses, so
without them the server's v4 reply never matched. Because the entry set
`nat64: false`, #4512/#4564's reserve (gated on `nat.nat64`) was ALSO a silent
no-op on the real HA path.

**What must ride the wire (verify-first).** The original v6 src/dst ARE the synced
forward v6 session key (`key.src_ip`/`key.dst_ip` == `orig_src_v6`/`orig_dst_v6`;
a NAT64 forward flow is keyed on the original tuple and `nat64_match` is gated on
no-DNAT/no-NPTv6, `<prefix>/96` only), and `dst_v4` is the RFC 6052 /96-embedded
low 32 bits of the key dst. So the ONE datum the standby cannot reconstruct is
the translated pool source `snat_v4` (chosen by the active node's
`allocate_source`, not embedded in the key). A single tag-matched wire field
carries it (self-signaling — non-empty ⟹ NAT64):

- **Event stream (Rust → Go active):** `FLAG_NAT64` (bit `1<<5`) on the SESSION_OPEN
  frame + a trailing 4-byte `snat_v4` (after the #3301 fields). Decoded to
  `SessionDeltaInfo.Nat64` / `Nat64SnatV4` (`eventstream.go`).
- **JSON RPC-fallback delta (Rust → Go active), since #6949:** the `nat64` and
  `nat64_snat_v4` keys on the same `SessionDeltaInfo`. Until #6949 this leg —
  `drain_session_deltas` polling and the owner-RG FullResync export — carried
  NEITHER, so a NAT64 session learned through it could not rebuild its reverse
  BIB at all. See "Policy attribution on BOTH session-delta legs (#6949)" below.
- **Shadow + cluster sync (Go active → Go standby):** stamped onto
  `SessionValueV6.Nat64SnatV4` (`daemon_ha_userspace.go`), a userspace-sync-only
  field carried as a length-gated trailing field in `encodeSessionV6Payload`
  (NOT in the BPF/C conntrack ABI).
- **Control socket (Go standby → Rust standby):** `SessionSyncRequest.nat64_snat_v4`
  (Go+Rust, the `protocol_wire_v1.json` / cross-language contract field).

**Rebuild on the standby.** When `nat64_snat_v4` is non-empty,
`build_synced_session_entry` sets `nat64 = true`, `rewrite_src = snat_v4`,
`rewrite_dst = dst_v4` (the /96 low 32 of the v6 key dst; the translated port
already rides `nat_src_port`), and stamps `metadata.nat64_reverse` (orig v6
src/dst) from the key. `build_reverse_session_from_forward_match` inherits
`nat64_reverse` onto the synthesized reverse companion, and `reverse_session_key`
then derives the correct v4 `(server → snat_v4)` reply tuple. Rolling-upgrade
safe: an old peer omits the field ⇒ not-NAT64 (bit-identical to pre-#4565).

### Reverse-SNAT Steering for Synced Sessions (#4393, retired by #17229)

The former `dnat_table` BPF publish/delete for synced SNAT sessions was
removed in #17229 together with the maps themselves: the shim readers were
deleted in #16241, so the publish had no consumer. Synced-session import now
relies on the shared session/NAT state only.

### Activation Refresh Recomputes `allow_replace_local` Per Session (#4805)

The forward session-map publish for a peer-synced entry is gated on
`synced_entry_allows_local_replace(ha_state, owner_rg_id, now_secs)`: for a
`LocalDelivery` (host-inbound) session whose owning RG is **not** locally
forwarding-active, it returns `true`, and
`force_live_redirect_for_worker_synced_entry` publishes the userspace
`REDIRECT` entry (policy enforced via fabric-redirect / drop) rather than a
kernel-local `PASS_TO_KERNEL` entry. A standby node must never let a
peer-synced, locally-undelivered session fall through to its own kernel stack.

`WorkerCommand::RefreshOwnerRGS` (dispatched to every worker on any RG
activation) runs a **wider scan** — it re-evaluates every HA-managed worker
session, not just those indexed under the activated RG, because a split-RG
reverse companion owned by RG2 can change local-forward vs fabric-redirect when
RG1 moves. Each touched session is republished. That republish MUST recompute
`allow_replace_local` from the refreshed owner RG against the current HA state,
exactly as the initial-sync path (`handle_upsert_synced`) does —
`collect_refresh_owner_rgs_items` in
`afxdp/session_glue/commands/refresh_owner_rgs.rs` computes it alongside the
refreshed metadata. Hardcoding `false` here (the pre-#4805 bug) flipped an
unrelated, still-standby-owned `LocalDelivery` session from `REDIRECT` to
`PASS_TO_KERNEL` on any routine RG activation elsewhere in the cluster —
delivering host-bound traffic straight to the standby's kernel with no policy
enforcement. Pinned by
`refresh_owner_rgs_standby_local_delivery_forces_live_redirect_4805` and
`refresh_owner_rgs_active_owner_local_delivery_publishes_kernel_local_4805`.

The wider scan **republishes** every touched session's forwarding decision, but
it must NOT re-stamp the standby *liveness* of a session it does not own.
`refresh_for_ha_transition` zeroes `first_held_ns` / `seen_rg_epoch` and
re-stamps `last_seen_ns` (the #2120 §6.4 promotion write-site) — correct for a
session this node now forwards, but WRONG for one that re-resolves to
`HAInactive`: it would reset that session's bounded-leak HOLD clock and defeat
the standby leak ceiling for a redundancy group that never activated here. So
`handle_refresh_owner_rgs` gates the `refresh_for_ha_transition` call on
`refreshed_decision.resolution.disposition != HAInactive`, exactly as the
demote path (`handle_demote_owner_rgs`) does, while still publishing the
refreshed forwarding decision for every scanned session. Activating one RG
therefore never resets the HOLD clock of an unrelated split-RG session (the
pre-#5152 bug — the leak ceiling of every still-inactive RG's synced sessions
was reset on any activation elsewhere in the cluster). Pinned by
`refresh_owner_rgs_skips_hainactive_hold_clock_5152`.

### Event Stream (Primary Path)

The Rust helper pushes session events over a persistent binary-framed Unix
socket (`/run/xpf/userspace-dp-events.sock`). Events (SessionOpen,
SessionClose, SessionUpdate) carry sequence numbers for reliable delivery.
The daemon reads events, applies ownership filtering, and queues them to the
peer sync stream. Ack frames flow back for replay buffer management. Pause and
Resume frames throttle the stream. The DrainRequest / DrainComplete frame pair
is **reserved and currently dormant** — see below.

The daemon owns the listener; `EventStream.Start` binds it (`net.Listen`) before
the helper is spawned so the local helper can dial immediately. This socket is
the primary push channel for post-bootstrap deltas from the helper into the
daemon's peer-sync pipeline. The daemon also polls `DrainSessionDeltas` while
the stream is disconnected (the fallback described below), but a listener bind
failure must not silently make that degraded path the startup baseline. A bind
failure (path too long, `EADDRINUSE`, permission, missing directory) therefore
fail-closes dataplane bring-up: `Start` returns an error,
`ensureProcessLocked` aborts before launching the helper instead of storing a
non-nil-but-dead stream, and takeover readiness is denied.
`Start` first acquires a nonblocking process-lifetime sidecar lock. While it
owns that lock it checks `/proc/net/unix` and removes an existing filesystem
socket only when the kernel table proves there is no live owner. This check is
non-invasive: dialing the old listener would displace its real helper because
the event stream permits one connection. A live or inconclusive owner is never
unlinked. `Close` tears down the listener and accepted connection, removes the
socket only when that `EventStream` owns it, and then releases the lock. This
makes active-owner collisions fail closed rather than detaching the first
daemon's pathname.
`EventStream.ListenerBound()` reports whether the local listener is up and is
distinct from `IsConnected()` (the local helper has dialed in). Takeover
readiness gates on `ListenerBound()`, not `IsConnected()`: transient helper
disconnects are covered by polling, while a listener that never bound is a
failed dependency rather than an accepted degraded startup (#5273). Before
#5273 the `net.Listen` failure was logged and swallowed with a void `Start`, so
the manager kept the dead stream and takeover readiness — which only checked
the control socket, ping, forwarding-arm, and XSK liveness — could advertise a
node without its primary delta stream.

#### DrainRequest fence (#2876, #2920) — RESERVED / DORMANT

> **Status: implemented and hardened, but not wired to any production path.**
> The live graceful-demotion path does **not** call `SendDrainRequest`; it uses
> `SessionSync.WaitForPeerBarrier` plus the continuous lossless event stream
> (see "Graceful Demotion" below). The seq-fenced drain is a strictly *weaker*
> guarantee than the unbounded `ExportOwnerRGSessions` full-resync republish
> that already backstops loss-of-sync (#2874 gap, #2442 overflow), so it is not
> on the failover critical path. The pair is retained — fully tested and
> hardened — for a possible future fenced-drain use; the wire frames
> (`MSG_DRAIN_REQUEST = 7`, `MSG_DRAIN_COMPLETE = 8`) are kept rather than
> deleted to avoid an invasive protocol-version churn. The semantics below
> describe the dormant primitive, **not** a live demotion step.

`EventStream.SendDrainRequest` fences the drain to the last fully-applied
sequence (`lastAppliedSeq`, the *target seq*) and blocks for the helper's
`DrainComplete`. The drain is only reported successful when the
**acked/drained seq has reached the target fence**:

- **Helper side** (`handle_drain_request`, `event_stream/mod.rs`): the drain
  loop tracks whether the target fence was reached. On a timeout below the
  fence (the channel never produced the target seq within the 200 ms deadline)
  the helper **withholds** `DrainComplete` rather than emitting one carrying a
  below-target `replay_buf.back().seq`.
- **Go side** (`SendDrainRequest`, `eventstream.go`): a `DrainComplete` with
  `seq < targetSeq` is rejected as a **hard error**, and a context expiry
  (helper withheld the completion) is likewise an error. Demotion must NOT
  proceed past an unflushed fence.

Before #2876 the Go side returned the first `DrainComplete` seq with no fence
check and the helper emitted `DrainComplete` even on a below-fence timeout, so
were this primitive ever wired into demotion, sessions created after the fence
could be reported drained without reaching the peer. #2876/#2920 hardened the
primitive so that defect cannot ship if it is wired in future. The fence carries no new wire field
(the existing `DrainRequest` target seq and `DrainComplete` seq are reused), so
the protocol is unchanged. Siblings in the same event-stream/drain cluster:
#2882 (drain ignores the target_seq filter), #2877 (blocking writes), #2883
(keepalive) — out of scope here.

When the event stream is disconnected (helper restart, startup race), the
daemon automatically falls back to RPC polling.

### Delta Drain (Fallback Path)

The Go daemon can poll helper-originated session deltas via
`DrainSessionDeltas(...)` as a fallback when the event stream is unavailable.

These deltas are **not** blindly mirrored. Filtering in
`shouldSyncUserspaceDelta()`:

- `local_delivery` disposition is never synced to the peer
- `missing_neighbor_seed` origin is never synced (a transient ARP-wait seed)
- `FabricRedirect` with `!FabricIngress`: synced even though the local node is
  not the owner of the session's `OwnerRGID`, because the peer needs the
  forward-wire alias to receive redirected traffic. A fabric redirect means the
  peer owns the flow's EGRESS side by construction, so running these deltas
  through the owner-RG gate below would refuse every legitimate split-RG
  handoff. The daemon also synthesizes forward-wire alias session keys via
  `userspaceForwardWireAliasV4/V6` so the new owner can materialize the
  translated forward tuple it will receive over the fabric.

  **#6599 — the branch still requires INGRESS ownership.** It used to admit
  every fabric-redirect delta unconditionally (`return ss != nil`), which made
  it the emission channel for the transient-purge re-entry class. On a node
  that is not the RG owner, a spoofed non-closing first packet carrying a
  peer-owned flow's translated wire tuple drives
  `should_keep_synced_hit_transient` -> `purge_translated_synced_hit`
  (`userspace-dp/src/afxdp/session_glue/promote.rs`), which tears down this
  node's replica of the peer's session family. The following packet
  clean-misses and installs a fresh `ForwardFlow` whose resolution is a FABRIC
  REDIRECT — precisely because this node does not own the RG, the same
  condition that fired the purge. That Open (and the forward-wire alias emitted
  alongside it) reached `QueueSessionV4` with a fresh #2170 install generation
  and overwrote the owner's authoritative session family under
  latest-generation-wins, swapping the victim's mid-flow translation.

  Fabric redirects use the ingress session's ownership, not the zone's
  aggregate RG membership: the gate calls `ShouldSyncSessionV4/V6` with the
  ingress ifindex/VLAN carried by the delta. The resolved ingress RG decides
  whether this node owns the session; only when the ingress identity cannot be
  resolved does the predicate fall back to zone ownership. A split-RG handoff
  (local ingress RG, peer egress RG) still syncs, while a peer-owned ingress in
  the same multi-RG zone no longer over-syncs. Regression coverage:
  `TestShouldSyncUserspaceDeltaFabricRedirectUsesSessionIngressOwnership11070`
  and `TestWalkUserspaceSessionDeltasDropsUnownedFabricRedirect6599` in
  `pkg/daemon` — the latter binds the WALK, so the suppressed delta contributes
  zero sessions, forward-wire alias included.

  Residual (unchanged by #11070, tracked with the #6461 Phase-2 identity work):
  deltas still do not carry a tuple-incarnation identity. Ingress identity and
  policy-rule identity do not prove which incarnation of a reused tuple an Open
  belongs to; the gate removes unowned emitters, not that distinct identity gap.

  - `FabricRedirect && !FabricIngress`: per-session ingress ownership as above.
  - Otherwise, positive `OwnerRGID` uses `IsPrimaryForRGFn`; without it the
    fallback is `ShouldSyncZone(ingressZone)`.


## Session-delta schema identity (#7194)

The two session-open transports — the binary open frame and the JSON
RPC-fallback delta — are kept equivalent by two artefacts with different reach.

**Build time.** `session_delta_transport_parity_7194_test.go` (#8043) compares
the Rust JSON producer's wire names against the Go consumer's json tags, in both
directions, with the Rust struct located by brace counting and both extractions
carrying an anti-vacuity floor. It compares WIRE names, not field names, because
a `serde(rename)` drift breaks the wire while leaving both field names alone.

That test is a tripwire between two source trees. It cannot see what a RUNNING
helper carries.

**Run time.** The helper advertises a DERIVED fingerprint of its own
session-delta wire schema on `ProcessStatus.session_delta_schema_fingerprint`
(`userspace-dp/src/protocol/session_delta_schema.rs`), and the daemon compares
it against its own (`pkg/dataplane/userspace/session_delta_schema.go`).

It is derived, not a hand-maintained integer, because a constant someone must
remember to bump inherits exactly the discipline that already failed three
times: the five #5865 fields and #6312's `rt_flow_session_id` all shipped
divergent with no version bump, since the session-delta schema had no version at
all. The fingerprint is computed FROM the serialized shape — serializing a
default record on the Rust side, reflecting json tags on the Go side — so adding,
removing or renaming a wire field changes it whether or not anyone remembers.

Canonical form on both sides: wire names, sorted ascending as byte strings,
joined with `\n`, no trailing newline, FNV-1a/64. Neither implementation is
pinned to the other's output; both are pinned to the published FNV-1a vectors,
so agreement is a consequence of both being correct rather than of one having
been copied.

**The gate is three-state**, and the middle state is the point:

| advertised | verdict | action |
|---|---|---|
| `0` (or never observed) | unknown | PERMIT — helper predates the field; the snapshot-protocol gates already fence a genuinely old helper. Refusing here would be a brick, not a fence (#1960). |
| equal to the daemon's | match | proceed |
| anything else | mismatch | WITHHOLD the delta batch |

Enforcement sits on the queue entry points the producers use:
`queueUserspaceSessionDeltas` for the binary stream and the JSON drain,
`queueUserspaceSessionDeltasComplete` for the FullResync export, and
`userspaceBulkSnapshotWithConfig` for the #6031 cold-prime / resync /
inventory bulk snapshot (`BulkSnapshotSource`). The export's form reports
a withheld batch as a failure, so its frame is not acknowledged (#9767);
the bulk form returns `errUserspaceDeltaSchemaWithheld`, so `doBulkSync`
frames no window and leaves the cold-prime/resync obligation armed
(#16753). The bulk source records the export's returned `ProcessStatus`
fingerprint before admitting, so it is gated even when no drain has run
yet. The withheld-batch counter (`UserspaceDeltaSchemaWithheldCount`) is
surfaced by `show chassis cluster statistics` on both the console and the
remote gRPC renderer.

**The refusal is loud on purpose.** Withholding quietly would trade a silent
zero-fill for a silently dead HA sync — the standby would stop receiving
sessions and a failover would find nothing there, which is worse than the bug
being fixed. A mismatch warns once per episode (the drain runs at 100ms while
the stream is down) and increments a withheld-batch counter; the warning re-arms
when the schema recovers, so a second episode is not swallowed by the first.

The filtering fields on `SessionDeltaInfo` are `FabricRedirect` and
`FabricIngress` (boolean flags), not a single combined field.

#### Policy attribution on BOTH session-delta legs (#6949)

"Fallback" undersells how much traffic this leg carries. `eventStreamFallbackLoop`
drains it every **100 ms** while the binary event stream is down and every **5 s**
even while it is up, and `ExportOwnerRGSessions` re-serializes the whole owned
table through the same `SessionDeltaInfo` on **every** helper-requested
FullResync. A helper restart or an event-stream reconnect on any clustered node
reaches it.

Until #6949 the JSON leg's Rust producer (`SessionDeltaInfo` in
`userspace-dp/src/protocol/binding.rs`, built by `afxdp::session_delta_info`)
carried **none** of the five policy-attribution values the binary open frame had
carried since #3301/#4565:

| Field | Binary open frame | JSON leg before #6949 |
|-------|-------------------|-----------------------|
| `policy_id` (#3056/#3301) | trailing `[+0:+4]` | absent |
| `policy_counter_idx` (#3073) | trailing `[+4:+8]` | absent |
| app inactivity timeout (#3227) | trailing `[+8:+12]`, seconds | absent |
| `nat64` (#4565) | `FLAG_NAT64`, flags bit `1<<5` | absent |
| `nat64_snat_v4` (#4565) | trailing `[+12:+16]` | absent |

The Go consumer declared and read all five unconditionally, so a session learned
through the JSON leg imported `PolicyID = 0`, `PolicyCounterIdx = 0`, no
application timeout and no pool source. Consequences: it rendered
`unattributed`; it was exempt from the commit-time deletion-clear and the #4234
policy-rematch (both skip id 0); it accrued no per-rule hit count after a
promotion; it aged on the global per-protocol timeout; a NAT64 session could not
rebuild its reverse v4→v6 BIB at all; and because each reconciliation copy
carries a fresh #2170 install generation, a later JSON copy could **overwrite an
earlier, correct, event-derived copy on the peer** under latest-generation-wins.

Nothing surfaced it: a rendered id of 0 displays as `unattributed` (#6851),
exactly like a session no policy admitted — three states (attributed to N,
attributed to 0, attribution dropped) crushed into two.

**The fix is a single source, not a second copy.** Both producers now derive
these five from one helper, `session::SessionSyncAttribution::from_session`
(`userspace-dp/src/session/sync_attribution.rs`), which also owns the two
non-trivial conversions — the saturating ns→s timeout and the
`(nat64, rewrite_src)` pool-source selection. Both destructure it
**exhaustively** (no `..`), so a field added to the struct fails to COMPILE
until both legs carry it. Guards:

- `session_delta_json_and_binary_agree_on_policy_attribution_6949` — one session,
  both wires, asserts the two legs AGREE (neither side pinned to a literal).
- `session_delta_info_zero_attribution_is_present_not_absent_6949` — a genuinely
  unattributed session must emit the keys carrying an explicit 0, so
  "attributed to policy 0" stays distinguishable from "field dropped".
- `sync_attribution_exhaustive_destructure_6949` — forbids `..` at either
  destructure, since that would restore the silent-divergence escape hatch.
- `TestSessionDeltaPolicyAttributionWireKeysLockstepWithRust6949` (Go) — pins the
  Go struct tags to the serde renames parsed out of `binding.rs`.

### Bulk Owner-RG Export (FullResync republish)

`ExportOwnerRGSessionsPaged(rgIDs)` dumps **all** userspace sessions owned by
the primary's RGs, as one complete window or an error. Since #9344 it pages
against a helper that reports the paging contract, and falls back to the
unbounded request for one that does not. It is a ground-truth snapshot of the
owned RGs' session table, not a truncated or delta-replay export.

This is **not** triggered by demotion prep. On this path its caller is
`handleEventStreamFullResync` → `exportUserspaceOwnerRGSessionsWithConfig`. (The
#6031 cold-prime snapshot, `userspaceBulkSnapshotWithConfig`, calls the same
export for its acknowledged bulk window.) The
event stream signals a FullResync after a #2874 sequence gap, a #2442
delta-ring overflow (loss-of-sync), a #5483 **undecodable session frame**
(a COMPLETE-but-semantically-rejected open/close/update — same severity as a
gap, because the standby is missing that frame's session state), or a #6132
**oversized / framing-desynced frame** (a refused frame whose declared length
exceeds the sanity bound), and the export republishes the full owned set from
table truth. It is not the same thing as the
steady-state delta drain.

**#9767: the frame is acknowledged only when the whole export is queued.**
`handleEventStreamFullResync` returning true acknowledges the FullResync frame,
and the helper then trims its replay buffer past the barrier. The export used to
return success whatever it managed to queue:

- `QueueSessionV4`/`V6` drop a message when the 4096-entry send queue is full.
  The writer sends one message per write, so an export of more than 4096
  sessions routinely outran it.
- The #7194 schema gate could withhold the whole batch.

The sweep does not repair either loss, because it re-sends only sessions whose
timestamps moved. The export now queues through
`queueUserspaceSessionDeltasComplete`:

- Each install goes through `QueueSessionV4Paced`/`V6Paced`, which waits up to
  `fullResyncInstallWait` (2 s) for room instead of dropping, so the writer
  paces the export in order. After one install times out, the rest are queued
  without waiting, so a stalled link costs the reader one wait, not one per
  session.
- A delete that finds the queue full is journaled as before, and the next
  connected sweep flushes it (#3926).
- A withheld batch, a missed install or a disconnect is an error, and the frame
  is not acknowledged.

A declined FullResync frame is retried on every later frame and on the 100 ms
ACK tick, and each retry would re-run the synchronous helper export. After a
failed attempt the handler therefore declines without exporting for
`fullResyncRetryBackoff` (1 s).

The gap and decode-failure triggers ignore the handler's result, so a trigger
inside the backoff skips its export. Something else still covers it:

- after a gap, the forced reconnect;
- the declined FullResync frame, which is still pending and re-exports the full
  owned set once the backoff passes.

Two decode-failure triggers are at least `decodeFailureResyncInterval` (2 s)
apart, so neither can fall inside a backoff the other started.

Pacing lengthens the time the export holds the event-stream reader, which #9630
tracks.

**#9766: the export and its queueing are one transaction.** The fallback loop's
reconciliation drain queues deltas on its own goroutine. A close it drained
after the export's snapshot, but before the export's installs were queued,
reached the peer first. The stale install that followed drew a fresher
generation and resurrected the session on the standby, because the #2221
tombstone refuses only an older install. `handleEventStreamFullResync` now holds
`userspaceDeltaSyncMu` across the export and its queueing, and both
fallback-loop drains take it through `drainUserspaceSessionDeltasLocked`.
The event-stream delta callback takes the same lock around its conversion and
queueing, so it cannot interleave with the repayment export either. All three
producers therefore share one sender-side ordering domain. The lock does not
cover the pre-existing sweep, journal-flush, or bulk-apply paths; bulk windows
reconcile their authoritative session set, while the paced repayment export
now has the ordering protection the old reader-goroutine premise provided.

The #5483 case closes a silent-divergence hole: the reader used to skip an
undecodable session frame with `DecodeErrors.Add(1); continue`, leaving the
sequence watermark below the hole. A later lossy telemetry frame would then
advance the cumulative ACK past the unapplied session seq, the helper's replay
buffer would trim over it, and no subsequent gap would fire — so the standby
diverged with no recovery. `handleSessionDecodeFailure` forces a full resync
from table truth.

**#6558 — the same pathology, reached through the PENDING-APPLY QUEUE.** The
paragraph above is the sibling case, and it stayed live in a second form until
#6558. The normal path is strictly receive → apply → ACK (`markFrameApplied`
runs only after `onEvent` returns true), and a callback returning false enqueues
the frame WITHOUT marking it — the withhold-ACK contract, pinned by
`TestEventStreamSessionCallbackFalseWithholdsAck` and its FullResync/dataplane
twins. But `dispatchOrQueue*` returns TRUE after a successful enqueue, so the
reader keeps reading with frames still queued unapplied, and every REFUSAL path
advanced `lastAppliedSeq` with no pending-queue check:
`markDroppedFrameApplied` (telemetry type/payload mismatch, decode failure,
unknown frame type — #1394), `handleSessionDecodeFailure` (#5483/#6130) and
`handleOversizedFrame` (#6132/#6160, which additionally FLUSHES the ACK
immediately). Enqueue delta N unapplied, receive refused frame N+1, and the
cumulative ACK names N+1: the helper trims on `front.seq <= acked`
(`event_stream/control.rs`) and the daemon calls `clearPendingCallbackFrames`
on the next accept, so delta N is gone from both sides. The oversized path did
both in one shot.

Each of the three refusal fixes reasoned correctly about the REFUSED FRAME
ITSELF; none reasoned about frames still queued BEHIND it, because the pending
queue did not exist when the first was written.

The repair keeps every loop-break intact — `prevSeq` and `lastRecvSeq` still
advance immediately, so nothing re-fires the gap detector and the helper is
never asked to replay a frame that would only be refused again (the #6130
wedge). Only the ACK watermark is held back: `applyRefusedFrameInOrder`
enqueues a **dropped marker** when the pending queue is non-empty, and the
flush releases it in FIFO order like any applied frame. With an EMPTY queue the
advance is immediate, exactly as before. `markFrameApplied` is also monotonic
now: it was a bare `Store`, so a later in-order flush could REWIND the watermark
below a value a drop path had jumped it to — and a rewound `lastAppliedSeq` is
silently swallowed by `sendAckIfNeeded`'s `applied <= acked` guard and can
regress `SendDrainRequest`'s fence.

**#6130 — how a decode failure terminates (it does NOT mirror the #2874 gap
self-heal).** The first #5483 fix reused the gap mechanics verbatim: force the
resync, withhold the ACK, and drop the connection. That WEDGED the stream on a
persistently-undecodable frame, because a decode failure is fundamentally
different from a gap:

- A #2874 **gap** self-heals precisely because the frame is **ABSENT**. On
  reconnect the Rust `replay_buffered` sees `has_gap` (`oldest_buffered >
  acked+1`) and parks a re-baselining FullResync barrier — the frame cannot be
  re-sent because it was never buffered.
- An **undecodable** frame is **PRESENT**. The Rust replay buffer stores encoded
  frames and re-sends them verbatim; `has_gap` is FALSE for a present seq, so
  **no** re-baselining barrier is parked. Withholding the ACK therefore makes
  the helper re-send the identical frame on every reconnect: reconnect → replay
  N → decode-fail → resync → drop → reconnect — an unbounded busy-loop that
  hammers the shared control socket and floods the log (worst case on a STANDBY,
  whose `handleEventStreamFullResync` is a corrective no-op — pure churn). The
  bulk export (`ExportOwnerRGSessions`) publishes deltas peer-direct and never
  injects into the local replay buffer, so it cannot evict frame N; only 4096
  new live frames would — never, under no/low traffic.

#6130 terminates the loop by **advancing the watermark PAST the undecodable
frame** (unconditionally, on every such frame) and **keeping the connection
alive** (mirroring the helper-initiated FullResync path #5362, not the gap
path). The cumulative ACK then moves past seq N, the helper trims it
(`front.seq <= acked`), and it is never re-sent — so a single bad frame yields
**exactly one** resync and a persistently-undecodable stream yields at most one
resync per `decodeFailureResyncInterval` (rate-limited; the rest counted in
`DecodeResyncSuppressed`).

Advancing past N does **not** reintroduce the #5483 divergence, because we
advance only under cover of a resync that re-baselines from **table truth**: an
undecodable OPEN's session is still in the helper table, so the unbounded export
snapshot is a strict superset of the lost frame's state. An undecodable CLOSE
degrades to the pre-existing "missed close → idle-GC self-heal" bounded
staleness (a full owner-RG re-export cannot convey a delete — see #2880 above),
NOT a permanent divergence. This is unlike the pre-#5483 silent skip, which
advanced past N with **no** resync at all. **STANDBY:** the export early-returns
"not primary" (a cheap no-op that never reaches the control socket), and a
decoded session delta is itself a no-op on a standby (`handleEventStreamDelta`
drops it for a non-primary), so advancing past the undecodable frame there loses
nothing and the standby cannot spin. A decode failure on a lossy TELEMETRY frame
is still tolerated (skipped, watermark advanced) — it carries no HA session
state.

**#6132 — the oversized / framing-desync guard has the SAME replay loop, fixed
the same way.** The reader's length sanity check (`length > 1024`; the helper's
largest legitimate frame is a <=256B session event) used to do a bare `return`,
dropping the connection on any oversized declared length. That is the identical
pathology: the frame is **PRESENT** on the wire, the Rust replay buffer re-sends
it verbatim with no `has_gap` barrier, so a persistently-oversized / framing-
corrupt frame at seq N produced the same drop → reconnect → replay → drop storm
`#6130` eliminated for the undecodable-decode path. `handleOversizedFrame` now
recovers via the shared `triggerRateLimitedResync` machinery (same
`onFullResync`, same `decodeFailureResyncInterval` rate-limiter, same
`SessionSyncResyncs` / `DecodeResyncSuppressed` accounting) instead of an
unbounded reconnect loop. The header is written atomically and the reader
consumes exactly `length` payload bytes per frame, so the header stays aligned
and this frame's `seq` is trustworthy; the watermark is advanced PAST it (the
loop-break — the helper trims it and never re-sends it) and the payload is
handled by trust in the LENGTH: a length within
`maxDiscardableOversizedFrameBytes` is a trusted frame boundary, so the reader
discards exactly that many bytes to re-align on the next header and KEEPS the
connection (no drop); a length above the ceiling (or a failed drain) is not
trusted to re-align the byte stream, so the reader flushes the advanced ACK and
drops the connection to re-establish framing on reconnect — bounded, because the
ACK moved past the frame so it is trimmed, not replayed. The **security posture
is preserved**: the corrupt frame is REFUSED — never decoded or applied as valid
session state — it is superseded by the table-truth resync.

The `rgIDs` handed to the export are enumerated from the **configured
redundancy-group set** — `handleEventStreamFullResync` calls
`primaryOwnerRGIDs(cfg)`, which walks `cfg.Chassis.Cluster.RedundancyGroups`
(the same live active config `buildZoneIDs` reads) and keeps every id the node
is `IsLocalPrimary` for. It does **not** iterate a fixed `0..15` range. Junos
redundancy-group ids were not bounded to 15, so the old hardcoded
`for rgID := 0; rgID < 16` loop silently skipped any RG with id >= 16 — its
owned sessions were never re-exported on a FullResync, so the standby never
received them and they were dropped on a failover of that RG (#4028). This
mirrors the live-config enumeration the watchdog/fence paths use
(`currentRedundancyGroups`, #3917).

> **#8317 narrowed the input, and #4028's enumeration is still load-bearing —
> do not simplify it back to a fixed loop.** A strict commit now refuses an id
> at or above `MaxRedundancyGroups` (16), because that id is used directly as
> the index into the dataplane's `rg_active` / `ha_watchdog` arrays: a BPF array
> with `max_entries` 16 accepts an update at key 15 and returns E2BIG at 16, and
> `UpdateRGActive` propagates that error before recording the group or syncing
> HA state, so such an RG never activates and its RETH interfaces never forward.
>
> That bounds what an operator can newly commit. It does **not** bound what this
> code can be handed. The typed-leaf and strict-compile gates are strict only on
> the operator commit path; `Store.Load` and `Store.SyncApply` deliberately
> downgrade a violation to a warning (#1319 PR 2, the #1960 no-brick doctrine),
> so a config persisted by an older binary — or peer-synced from one mid-upgrade
> — can still carry an id >= 16 and reach exactly this enumeration. Walking the
> configured set rather than `0..15` remains correct for that reason.
>
> The commit bound is derived from `config.MaxRedundancyGroups`, of which
> `dataplane.MaxRedundancyGroups` is an alias, so the bound and the array length
> cannot drift apart. Before #8317 the 16 existed only as the arrays'
> `max_entries` and nothing connected it to the id an operator types.

**The export ack-wait runs OFF the global `ServerState` lock (#2962).** The
helper-side control-socket dispatcher (`server/handlers/mod.rs`) holds a single
`Mutex<ServerState>` across its request `match`, which serializes every control
RPC (status poll, session install, snapshot/FIB bump, HA state update, neighbor
update). The owner-RG export blocks up to 15 s waiting for every worker to ack
the export sequence — so doing that wait under the lock would freeze the whole
control plane for up to 15 s whenever a worker is slow or stalled (exactly the
failover-critical moment). The handler is therefore split into two phases:

- **Locked phase** (`Coordinator::kick_owner_rg_export_unpaged` / `kick_owner_rg_export_v2_client`): enqueue the
  `ExportOwnerRGSessions` command to every worker, bump `export_seq`, and
  snapshot the lock-free handles the wait needs — the per-worker
  `session_export_ack` atomics (`Arc<AtomicU64>`) and the per-binding delta
  buffers (`Arc<BindingLiveState>`). Returns an `OwnerRgExportWait` immediately.
- **Lock-free phase** (`OwnerRgExportWait::wait_and_collect`): the dispatcher
  drops the `ServerState` lock, then runs the 15 s ack-wait + delta drain on the
  snapshotted `Arc`s. Status is re-derived afterward under a fresh short-lived
  lock acquisition. While one export drains, all other control RPCs proceed.

There is no TOCTOU: the worker SET (`workers.handles` / `workers.live`) is only
mutated by other control-socket handlers, which all hold the same lock, so the
worker set cannot change during the lock-free wait. The worker THREADS only
advance their ack atomics (monotonic seq) and push into their delta buffers —
both `Arc`-shared and lock-free — so the snapshot observes their progress
faithfully. The 15 s deadline and the timeout error are preserved verbatim.

**The all-sessions bulk export push ALSO runs OFF the global `ServerState`
lock (#4054).** The `export_all_sessions` verb
(`Coordinator::snapshot_all_sessions_export` → `AllSessionsExport::push`) is the
coordinator-driven bulk export used on peer connect / FullResync. It iterates the
shared session table and pushes each qualifying local forward session as an Open
delta through the event stream via `push_delta_lossless`, which retries a full
event-stream channel up to a **5 s** per-delta lossless-queue timeout. Pre-#4054
the whole export — the table iteration AND the `push_delta_lossless` serialization
loop — ran inside the dispatcher's `ServerState` `match` arm, i.e. UNDER the global
lock. On a firewall with many sessions, a bulk export against a slow/backpressured
peer stream could hold the lock long enough for the status poll to miss the control
plane's liveness deadline → a false dataplane-failure → a needless helper restart
(which drops all sessions and flaps forwarding) — precisely at failover, the worst
time. The handler is therefore split like the owner-RG path:

- **Locked phase** (`Coordinator::snapshot_all_sessions_export`, dispatcher
  `all_kick`): under the global lock, iterate the session table once under a brief
  `sessions.synced` lock, copy each qualifying session into an Open `SessionDelta`,
  and capture the Arc-cheap event-stream worker handle plus an OWNED clone of the
  zone-name→id map. Returns an `AllSessionsExport` immediately — no push yet.
- **Lock-free phase** (`AllSessionsExport::push`): the dispatcher drops the
  `ServerState` lock, then runs the `push_delta_lossless` loop over the captured
  snapshot. Status is re-derived afterward under a fresh short-lived lock. While
  one bulk export serializes/backpressures, all other control RPCs proceed.

The exported set is a consistent point-in-time snapshot (deltas built under
`sessions.synced`, zone map cloned in the same locked phase), so a session or zone
mutation racing the push is simply not in THIS bulk export — it rides the
incremental delta stream — identical to the pre-#4054 semantics, which already
snapshotted the deltas under `sessions.synced` before serializing (only the GLOBAL
lock scope changes). Event-stream ordering stays governed by `producer_seq_lock`
inside `push_delta_lossless`, not the `ServerState` lock, so releasing the latter
does not affect the lossless seq contract (#2874 / #3878).

**The worker-loop lossless push is time-BOUNDED per drain cycle (#5468).** Every
lossless send `flush_session_deltas` makes — it runs directly on the packet
worker loop — must NOT use the 5 s `LOSSLESS_QUEUE_TIMEOUT`. That timeout equals
`HEARTBEAT_STALE_AFTER` (5 s), so a connected-but-UNREAD peer (a slow/stalled
reader whose lossless channel is full) that blocked the worker for the full 5 s
would stop the loop stamping its per-binding heartbeat; the peer then sees this
node as stale and triggers a **false failover** — the exact defect #5468
describes. The worker loop therefore calls `push_delta_lossless_within` with a
short `WORKER_LOSSLESS_QUEUE_BUDGET` (one fifth of `HEARTBEAT_STALE_AFTER`,
~1 s), leaving ~5× headroom for the rest of the loop iteration plus the
heartbeat map write. On the bounded timeout the delta is **not** dropped: the
same `set_delta_loss` / `take_delta_loss` latch fires and forces a full owner-RG
resync (deliver-or-resync, the #2874 losslessness contract).

The per-call budget alone is **not** sufficient, because the drain region calls
`flush_session_deltas` many times per iteration: the steady-state drain is one
call, but the #2442 loss-of-sync resync and the #2653 command export
(`take_delta_loss` → `chunked_drain_as_you_export!` → `drain_and_flush_all!`,
`worker/loop_body/mod.rs`) call it ONCE PER 256-delta batch across the entire
owned-session set. For K owned sessions that is ~K/256 calls, so at one budget
each an unread peer would still stall the worker ~(K/256) budgets — past K≈1280
(5 batches) that re-crosses `HEARTBEAT_STALE_AFTER` and re-triggers the same
spurious failover **via the resync path**. The bound is therefore an AGGREGATE
one: a per-drain-cycle `worker_lossless_wedged` latch, reset at the top of every
loop iteration and threaded through every `flush_session_deltas` call, caps the
whole cycle at ~one budget total. The first wedged batch waits one budget and
sets the latch; every later call this cycle inherits it and SKIPS the lossless
wait entirely (it never re-attempts a push), while still draining each delta to
its other consumers — the per-binding live RPC buffer, the shared
conntrack/session tables, peer-worker delete replication, and best-effort
RT_FLOW. Every wedged batch still returns out-of-sync, so the loss-of-sync latch
stays set and the resync simply RETRIES next cycle until the consumer drains
(deliver-or-resync, never a silent drop). Net guarantee: the worker loop's total
lossless WAIT per drain cycle is ~1 budget **regardless of the owned-session
count K** — for both the incremental push and the resync/export.

Only the off-worker-loop exporters — `AllSessionsExport::push` (bulk export on
connect, above) and `push_purge_close_deltas` (tunnel-remap purge, below) — keep
the 5 s `LOSSLESS_QUEUE_TIMEOUT` via `push_delta_lossless`; they run off the
packet loop so a long backpressure wait there does not threaten the worker
heartbeat.

### Delta-ring overflow → loss-of-sync resync (#2442)

Each worker buffers session open/close deltas in an in-worker ring
(`SessionTable.deltas`, capped at `MAX_SESSION_DELTAS = 4096`). The worker loop
drains it 256 at a time. Under a churn burst (failover storm, SYN-cookie
admission flood) the ring can fill faster than the drain catches up, and
`push_delta` drops the overflowing delta — an HA-relevant open/close event the
downstream session-sync consumer will never see.

Pre-#2442 this only bumped a `delta_drops` counter, so the peer/session view
silently diverged from the table truth with no consumer-visible "rescan"
contract. The fix turns a drop into an explicit **loss-of-sync** signal:

- `push_delta` latches `delta_loss_pending` the moment it drops (alongside the
  existing `delta_drops` count). It is a single bool, not a count.
- The worker loop reads-and-clears it once per drain cycle via
  `take_delta_loss()`. A `true` result means the incremental stream went lossy.
- On loss the worker re-emits an Open delta for **every owned forward session**
  (the same table-truth set the `ExportOwnerRGSessions` command walks) so the
  consumer re-derives a complete snapshot instead of diverging.

**Drain-as-you-export (bounded against the ring).** A worker can own up to
`DEFAULT_MAX_SESSIONS = 131072` forward sessions — 32× the 4096-slot delta
ring. A naive "drain the backlog, then push all N" would overflow the ring at
delta 4097, drop sessions 4097..N, re-latch the loss, and storm a fresh resync
every cycle (the peer would never receive a complete snapshot, and `delta_drops`
would climb without bound). The resync therefore **interleaves the drain**:

1. drain+flush the existing backlog so the ring starts empty;
2. collect the export candidates once
   (`forward_export_candidates_for_owner_rgs`, the filter half of the export
   walk — it pushes nothing);
3. emit them in chunks of `RESYNC_EXPORT_CHUNK = 2048` (comfortably under the
   4096 cap), and drain+flush each chunk to the peer **before** emitting the
   next.

Because the ring is empty before every chunk and a chunk is smaller than the
cap, `push_delta` never overflows during a resync. The complete snapshot ships
in chunks regardless of session count, and the loss latch is not spuriously
re-armed by the export itself.

**The single-shot `ExportOwnerRGSessions` command path uses the same chunked
drain-as-you-export (#2653).** Pre-#2653 the command handler
(`handle_export_owner_rg_sessions`) called `export_forward_sessions_for_owner_rgs`
inline, pushing the whole owned-session set into the ring in one shot on the
theory that the caller's 15 s export-ack drain would mop it up. But the overflow
happens *inside* the emit, before any drain runs: with >4096 owned sessions the
ring overflowed at delta 4097 and silently dropped sessions 4097..N, so the HA
peer received an INCOMPLETE bulk snapshot on rejoin / RG transition (the
command-path sibling of the #2442 worker-loop overflow). Since
`apply_worker_commands` has no `BindingWorker`/flush access (it cannot drain the
ring to the peer mid-export), the handler now only **records** the requested
owner RGs in `WorkerCommandResults.export_owner_rgs`; the worker loop — which
owns the binding + flush machinery — performs the identical chunked
drain-as-you-export (collect candidates → emit in `RESYNC_EXPORT_CHUNK = 2048`
chunks → drain+flush between chunks) and only advances `session_export_ack` once
the complete export has drained to the peer. The unbounded
`export_forward_sessions_for_owner_rgs` helper is now `#[cfg(test)]`-only (a
candidate-selection fixture); both production paths are bounded.

**Debounce / composition with the sync state machine.** The signal is a single
bool cleared on read, so a burst that drops N deltas before the worker reads it
raises **exactly one** resync (one episode → one trigger); a *genuinely new*
drop after the resync completes re-arms a new episode on a later cycle. The
resync is entirely worker-local — it re-uses the same per-worker delta ring and
`flush_session_deltas` plumbing the steady-state drain already uses, so it needs
**no control-socket round-trip** and cannot deadlock or starve normal
incremental sync (the control-socket contention rules in CLAUDE.md). It runs at
most once per worker poll tick and only when an overflow actually occurred.

### Coordinator tunnel-remap purge records a dropped close delta (#2880)

The **coordinator-side** tunnel-endpoint-id remap purge
(`purge_remapped_tunnel_sessions`, #1873) deletes every session keyed to a
remapped tunnel id and then emits a `Close` delta on the event stream so the Go
shadow conntrack and the HA peer drop the stale entry too. That close delta is
pushed via `push_delta_lossless`. Pre-#2880 the result was discarded with
`let _ =`, so a disconnected / saturated event stream silently dropped the
delta with no diagnostic and no metric.

**This is an error-hygiene / observability fix, NOT a forwarding-correctness
leak fix — the purge is CLEANUP, not the correctness boundary.** Two facts make
a surviving stale entry harmless:

- **It cannot mis-encapsulate.** Re-resolution and the encap builders refuse a
  tunnel id whose owning netdev ifindex differs from the one stored in the
  session's resolution (documented at the call sites,
  `coordinator/snapshot_refresh.rs` and `coordinator/reconcile/snapshot.rs`). A
  stale entry that escapes the purge dead-ends; it never encaps to the wrong
  tunnel.
- **It self-heals.** The standby runs its OWN `purge_remapped_tunnel_sessions`
  when it applies the same config snapshot, and idle GC reaps the entry on its
  inactivity timeout regardless.

**Historical premise, corrected (#5085, #6031).** This section originally argued
that a full owner-RG re-export could **not** recover an undelivered close: the
userspace cold-sync delivered sessions as incremental `Open`s through the event
stream and then sent **empty** `BulkStart`/`BulkEnd` markers (`doBulkSync` →
`BulkSyncOverride`), and `reconcileStaleSessions` short-circuited on an empty
bulk ("skipped (empty bulk)"), so re-emitting `Open`s conveyed no delete.

That premise no longer holds at HEAD. #5085 removed both the empty-marker path
and the empty-bulk skip — `doBulkSync` always frames a real bracketed window —
and #6031 sources that window from table truth, so a bulk re-drive DOES now
prune a session the primary has closed. The conclusion below is unchanged, but it
rests on a different reason: a bulk re-drive is a much later convergence point
(the next cold prime, survivor re-drive, or forced resync), so an undelivered
close must still be surfaced rather than swallowed on the assumption that some
future bulk will mop it up. A disconnected stream also triggers a fresh resync on
reconnect (#2874) independently.

So the fix is the minimal honest change: stop silently swallowing the
`push_delta_lossless` error. `push_purge_close_deltas` records each undelivered
delta in the event-stream **dropped-frames** metric
(`EventStreamWorkerHandle::record_dropped_frames` → the same `frames_dropped`
counter the lossy `try_send` path uses, surfaced in `EventStreamStats` /
Prometheus) and logs once. It stops on the first failure — a disconnected stream
fails every subsequent push immediately and a saturated one would otherwise burn
one lossless-queue timeout per remaining delta — and counts the undelivered
remainder. The `usize` return of `purge_remapped_tunnel_sessions` is unchanged:
it remains the accurate **local** purge count (callers read it only for
logging); the propagation drop is recorded separately, not conflated.

### Drained deltas reach binding-independent consumers even with no binding (#2669)

The worker loop drains the delta ring **unconditionally** (`drain_deltas`
pops entries off permanently) and then calls `flush_session_deltas` to apply
them. A drain cycle can coincide with an **empty `bindings` slice** — the XSK
sockets are admin-down or unconfigured during a reload/transaction while the
session table is still aging entries out. `flush_session_deltas` does much
more than push into a per-binding queue:

- **binding-INDEPENDENT** (must always run): remove the closed session from
  the shared session / NAT / forward-wire / owner-RG tables, delete the BPF
  conntrack + live-session entries, replicate a `DeleteSynced` command to the
  peer-worker queues (the HA delete-sync path), append to the recent-deltas
  RPC buffer, and emit to the event stream (HA type-2 session-sync delta plus
  the RT_FLOW SESSION_CLOSE/SESSION_CREATE frames).
- **binding-DEPENDENT** (the only step that needs a binding): the per-binding
  RPC fallback push, `BindingLiveState::push_session_delta` — there is no
  interface-local RPC queue to push into when no binding exists.

Pre-#2669 the **entire** flush was gated behind `if let Some(binding) =
bindings.first()`, so when `bindings` was empty the deltas were drained off
the ring and then silently discarded: closed/expired sessions never left the
shared conntrack/session tables, no `DeleteSynced` reached the HA peer, and no
SESSION_CLOSE reached the event stream — a permanent session-state leak and HA
desync. The fix makes `flush_session_deltas` take `live: Option<&BindingLiveState>`
and flush every binding-independent consumer unconditionally, gating **only**
`push_session_delta` on a binding. When no binding exists the worker loop
synthesizes a labels-only `BindingIdentity` (interface `""`, ifindex `-1`) and
falls back to the loop-cached map fds (which are `-1`, making the live
session-map delete a harmless `EBADF` no-op — that live map belongs to the
absent binding; the shared tables, HA replication, and event stream are the
consumers that matter). This is applied at **all three** drain sites (the
#2442 resync `drain_and_flush_all!` macro, the exported-sequences branch, and
the steady-state else branch) via the shared `flush_drained_session_deltas!`
macro. The invariant: **a drained delta MUST be flushed to its
binding-independent consumers — never popped-and-discarded.**

## Clock Synchronization

At connection setup, both sides exchange monotonic timestamps with `ClockSync`.
The receiver computes a local offset and rebases received session timestamps
into the local monotonic clock domain before install.

That keeps session expiry behavior consistent across nodes even though the two
systems have different boot times and independent monotonic clocks.

## Failover Session Handling

### Promotion

When a node becomes primary for an RG:

- synced sessions for newly-owned zones become locally authoritative
- helper session-delta delete queueing becomes active for those zones (the peer-delete gate is `IsLocalPrimaryAny`, see `daemon_policy_invalidate.go` / `daemon_ha_userspace_stream.go`)
- userspace session state for the newly-owned RG is refreshed or promoted as
  needed for local forwarding
- direct-mode failover also relies on post-transition re-announcements to move
  LAN-side ownership quickly

### Graceful Demotion

Graceful demotion relies on the continuous real-time session sync rather than a
staged quiesce/republish at demotion time: by the time a node demotes, both
nodes already hold full session state from the continuous lossless event stream
(#2874) plus the steady-state bulk-prime. The demotion-prep step therefore does
exactly one synchronization: a single peer barrier proving the peer has
processed every delta already queued onto the sync stream.

Current sequence (`prepareUserspaceRGDemotionWithTimeout()`):

1. Acquire the demotion prep gate (`acquireUserspaceRGDemotionPrep`) — prevents
   duplicate concurrent preps for the same RG. On failure, the gate is released
   via `releaseUserspaceRGDemotionPrep` so retries are not blocked.
2. If the sync transport is absent or disconnected, release the gate and return
   (a reconnect + retry re-runs the barrier check before demotion proceeds).
3. Bulk-sync readiness (`syncPeerBulkPrimed`) is deliberately **not** required
   here — planned failover must not depend on bulk-sync state because both nodes
   already have full session state from continuous real-time sync. The bulk
   retry loop is advanced (`syncPrimeRetryGen`) so it stops flooding the sync TCP
   connection and delaying the barrier ack; it is restarted if the barrier fails.
4. Write a single ordered peer barrier (`WaitForPeerBarrier`) and wait for the
   ack. The barrier shares the same FIFO `sendCh` as all sync messages, so the
   ack proves the peer has processed everything queued ahead of it ON THE
   CONNECTION THE BARRIER TRAVELLED ON. The actual demotion then happens
   atomically in `UpdateRGActive(false)`.

   **Barrier fence (#9508).** `sendLoop` writes each message on whichever fabric
   connection is active when it is dequeued. The ordered stream therefore moves
   between connections on a partial drop, or when the preferred fabric connects
   with no fault at all. Frames written on the old connection can still be
   unprocessed, or be lost with it, while a barrier is acked on the new one. An
   ack alone would then admit a demotion that loses those sessions. The fence
   (`pkg/cluster/sync_barrier_fence_9508.go`) works as follows:
   - The first ordered-stream write (a `sendLoop` message or a BulkStart) on a
     different connection bumps a fence epoch under `writeMu`, BEFORE it writes.
     No ack for a frame on the new connection can be observed without the bump.
   - `WaitForPeerBarrier` fails a barrier that was pending across a bump, and
     refuses every later barrier while the fence is armed.
   - The move releases pending barrier waiters and starts one single-flight
     re-prime; every refused barrier re-kicks it. This cannot be left to the
     daemon, whose prime-retry loop restarts after a failed barrier only while
     the peer is still unprimed.
   - At most ONE discharge-capable re-prime is outstanding (#18521). The
     single-flight flag covers only WRITING the bulk, and the fence is
     discharged by the BulkAck, which comes after the peer has installed the
     whole table. A refused barrier therefore does not re-kick while a pending
     bulk that captured the current epoch is younger than
     `BulkAckPendingRetryAfter` (`fenceDischargeAwaited`). Before this, manual
     failover admission (one barrier every 0.5s) started a new full bulk each
     time the previous one finished writing; each new bulk replaced
     `pendingBulkAckEpoch`, so the peer's ack for the earlier one was dropped
     by the exact-match rule and the fence could never discharge, while every
     extra bulk deepened the receiver's backlog.
   - Only the ack of a bulk that captured the current epoch BEFORE reading its
     session source discharges the fence. A snapshot read after the move holds
     every delta written before it, on either connection. `doBulkSync` captures
     before `BulkSnapshotSource`. The store walk reads during the window, so it
     captures at BulkStart. A caller-read snapshot captures nothing. A move after
     the capture leaves the fence armed.

   The refusal surfaces as `demotion peer barrier failed: session sync barrier
   fenced ...`, which manual failover already classifies as retryable. Not
   claimed: a frame from a superseded connection that is still up can reach the
   peer after the re-prime and be applied after it. That ordering exists without
   the fence and is unchanged.

Manual failover uses the same demotion-prep path via
`prepareUserspaceManualFailover()`, but wraps failures as
`RetryablePreFailoverError` for transient conditions (previous barrier pending,
peer not quiescent, barrier ack timeout). The cluster state machine can retry
admission on retryable errors instead of proceeding unsafely.

### Remote-failover applied-ack is fenced on local demotion actuation (#5640)

When the peer requests this node to transfer an RG out of primary, the receiver
runs `OnRemoteFailover` → `cluster.ManualFailover`, which sets the RG to
`StateSecondaryHold` and **enqueues** an async demotion event onto the manager
event channel (`sendEvent`) before returning. The actual fence — `ResignRG`
(VRRP priority-0 advert + VIP removal) and `rg_active` clear — is actuated later
by the daemon's `watchClusterEvents` consumer, not synchronously inside
`ManualFailover`.

On the RETH-VRRP path `ResignRG` itself is only half-synchronous: it drops the
instance priority to 0 under the instance lock and then does a **non-blocking**
send on `resignCh`. The priority-0 adverts and the `becomeBackup` VIP removal
run on the VRRP instance's own loop, so `ResignRG` *returning* means
*resignation signalled and priority driven to 0*, not *VIPs off the wire*.
Direct-VIP mode (`no-reth-vrrp`) has no such gap — `reconcileDirectVIPOwnership`
removes the addresses inline on the event goroutine. `ResignRG` therefore
returns a `vrrp.ResignBarrier`, and the fence waits on it rather than on the
call returning (step 5 below, #6177 item 1).

`handleRemoteFailover` (`pkg/cluster/sync_failover.go`) therefore must **not**
reply `failoverAckApplied` the instant `OnRemoteFailover` returns: the sender
treats that ack as authorization to run `commitRequestedPeerFailover` and become
primary. Acking before the local event consumer has run left a window where the
peer promoted (adds VIPs, sends GARP) while the old owner still advertised as
MASTER and owned the VIPs — two external owners of the RG (duplicate GARP / VIP
ownership / traffic).

The fix gates the applied-ack on a fence-completion barrier:

1. The daemon `OnRemoteFailover`/`OnRemoteFailoverBatch` closures call
   `armFailoverActuation(rgID, reqID)` — registering a barrier keyed by
   **(RG, peer request id)** — **before** `ManualFailover` enqueues the demotion
   event, so the actuation signal can never be missed. A `ManualFailover` error
   disarms the barrier, passing back the handle `arm` returned so the disarm can
   only ever remove *that* barrier (#6177 item 2). Keying on the request rather
   than on the RG alone is what keeps one transfer-out cycle from disturbing
   another: the responder handles each `syncMsgFailover` on its own goroutine, so
   before #6177 an older request's expiry could delete the slot a newer request
   had just armed — the newer wait then found nothing, returned "actuated", and
   the node acked `failoverAckApplied` for a demotion it had not performed.
2. `handleRemoteFailover` calls the `WaitFailoverApplied` hook (wired to
   `waitFailoverActuated`) after `OnRemoteFailover` succeeds and before sending
   `failoverAckApplied`. It blocks on the barrier.
3. `handleClusterEvent` (the per-event body of `watchClusterEvents`), at the end
   of the demotion (non-primary) branch — after `ResignRG` / direct-VIP
   reconcile / `rg_active` clear — resolves the barrier and releases the ack.
   The demotion event carries no request id — it reports that *this node*
   finished demoting the RG — so `resolveFailoverActuation` fans the verdict out
   across every request in flight for that RG.
4. The barrier carries a **verdict**, not just a completion (#6371). The
   demotion branch tracks whether the dataplane accepted the `rg_active` write:
   on success it calls `signalFailoverActuated(rgID)` (verdict `nil`), and on a
   `SetRGActive` error it calls `signalFailoverActuationFailed(rgID, err)`.
   `waitFailoverActuated` returns that verdict, so a REJECTED clear — this node
   may still be forwarding for the RG — downgrades the ack to
   `failoverAckFailed` instead of reporting the fence applied. Failing loudly
   rather than staying silent also keeps the waiter from burning its whole
   timeout on a fence already known not to have landed. The resolved barrier is
   left in the map for `waitFailoverActuated` to consume (a re-arm replaces it):
   deleting it at resolution time would make a failure that lands before the
   waiter arrives read as "never armed", i.e. success.
5. On the RETH-VRRP path the verdict is deferred to the **VIP release itself**
   (#6177 item 1). `ResignRG` returns a `vrrp.ResignBarrier` armed on every
   targeted instance BEFORE `triggerResign`; each instance reports to it from
   the site that actually completes a release — `becomeBackup` (with the
   `removeVIPs` outcome), the MASTER-arm shutdown removal, the BACKUP arm of the
   run loop consuming a resign token for an instance that was already BACKUP,
   and `stop()` for a retired instance. `handleClusterEvent` hands the barrier to
   `awaitRethVIPRelease` **on its own goroutine** — `watchClusterEvents`
   serialises every cluster event, so blocking there would stall unrelated RGs
   behind one VIP removal — and that resolves the fence: `signalFailoverActuated`
   on a clean release, `signalFailoverActuationFailed` when `removeVIPs` failed
   (a stale VIP is still answering ARP, so it is not a two-owner-safe
   resignation) or when the release does not report within
   `rethVIPReleaseTimeout` (500 ms default — far below the actuation
   registry's 3 s timeout so the verdict NAMES the un-released addresses, and
   far below the initiator's 20 s ack timeout so the ack is a decision, not a
   hang). Already-BACKUP and no-instance RGs resolve promptly rather than
   stalling, so a clean failover is not downgraded to a hold.
6. The wait is bounded by the actuation registry timeout (3s default). A demotion that
   never actuates (superseded reset, event-channel drop) downgrades the ack to
   `failoverAckFailed`. **A failed ack alone does not hold the requester**
   (#16592): the owner has already demoted to secondary-hold, and the
   requester's heartbeat election historically promoted on that hold via
   "Peer transfer out" regardless of the ack verdict — including before a
   successful ack arrived, and after a failed/timed-out one while the fence
   was known not to have landed. The ack is now the real gate, in three
   parts: (a) while `RequestPeerFailover` holds its per-RG reservation and
   has not received `failoverAckApplied`, `electRG` refuses "Peer transfer
   out" for that RG, so a mid-request heartbeat cannot promote; (b) on every
   request-ack error exit (single and batch) the requester records the
   aborted reqID (`abortedPeerTransferReqID`, the #15164 marker) and sends
   the reqID-bound abort frame. The marker blocks all promotion paths;
   ordinary priority election must not bypass it when a higher-priority
   non-preempt requester observes the stale hold.
   `SendFailover`/`SendFailoverBatch` return the reqID even on ack timeout
   so the abort can be bound (zero denotes local rejection or send failure).
   (c) When the owner's fence barrier
   fails, the sync layer restores the owner itself (the same reqID-bound
   abort path) before replying `failoverAckFailed`, so the owner returns
   toward primary instead of sitting in secondary-hold under its lease.
   The #5079 lease remains the fallback if an abort frame is lost. On the
   normal path the barrier releases as soon as the local resign completes,
   so failover latency is unchanged.

The batch path (`handleRemoteFailoverBatch` / `WaitFailoverAppliedBatch`) applies
the same barrier across the whole set, all members armed under the one batch
request id; the first non-nil verdict fails the batch ack, restores the
batch owner, and the requester records the batch abort on the same exit.

**Closed (#6177 item 1).** The RETH-VRRP path used to release the barrier once
resignation had been *signalled* (priority 0 set synchronously) and `rg_active`
was cleared — not once `becomeBackup` had physically removed the VIPs — leaving
a sub-millisecond window in which the peer could promote while the old owner's
VIPs were still on the interface. Step 5 above closes it by gating the release
on a `becomeBackup` completion signal out of the VRRP instance loop. The
pre-existing mitigations still stand behind it: priority-0 is set synchronously
so the resigning node cannot win a re-election, and the demotion preflight
(`tryPrepareUserspaceRGDemotion`) has already shifted the flow cache to
`FabricRedirect`, so transit traffic reaching the old owner is forwarded over
the fabric rather than dropped.

Once the RG is marked standby, each worker processes a
`WorkerCommand::DemoteOwnerRGS` on its packet thread
(`afxdp/session_glue/commands/demote_owner_rgs.rs`, `handle_demote_owner_rgs`):
it walks every session in the demoted owner RG, re-resolves forwarding (the peer
is now the forwarder), re-publishes the kernel session-map entry, and appends
each demoted key — deduplicated — to `cancelled_keys` so the worker loop can drop
any queued flow and delete stale local XSK redirect aliases. The dedup keeps a
companion `FxHashSet` for an O(1) membership test (#5155): `demote_owner_rg`
yields unique keys, so the pre-#5155 linear `cancelled_keys.iter().any(..)` scan
was O(N²) over the growing Vec — ~8.6e9 `SessionKey` comparisons at
`max_sessions` = 131072, all on the packet worker ahead of the heartbeat store,
i.e. a failover-time stall. The set makes the pass O(N); `cancelled_keys` stays a
Vec so the first-occurrence output order the worker loop iterates is preserved.
The dedup is load-bearing, not belt-and-braces: `demote_owner_rg` only flips a
session's origin to `SyncImport` (it does not remove the entry from the owner-RG
bucket), so a repeated `Demote{[rg]}` in the same dispatch stream re-discovers
the same key.

## Implementation Details

### Incremental Sync Pause/Resume

`PauseIncrementalSync(reason)` / `ResumeIncrementalSync(reason)` provide a
depth-counted pause mechanism. Multiple callers can pause independently; the
sweep only resumes when all callers have resumed. The pause stops only the
periodic sweep goroutine without affecting helper session-delta delete
queueing or explicit sync producers. (These helpers — along with `WaitForIdle` and
`WaitForPeerBarriersDrained` — are retained primitives with no current live
caller; the demotion path uses only the single peer barrier described above.)

### Bulk-Prime Retry Loop

After reconnect, `startSessionSyncPrimeRetry()` retries `BulkSync()` at
increasing intervals (10s, 20s, 40s) if the peer never acknowledges our
bulk with `BulkAck`. Retries are deferred while:

- a pending bulk ack is still young (< 35s since BulkEnd was sent)
- inbound sync progress is still advancing (`syncPrimeProgressObserved`)
- the connection was replaced or disconnected

Retries stop once `syncPeerBulkPrimed` becomes true.

### Readiness Timeout Generation Guard

`armSyncReadyTimer()` captures a generation counter when the timer is armed.
The timeout callback checks that the generation is still current AND the sync
transport is still connected before releasing readiness. `stopSyncReadyTimer()`
increments the generation, invalidating any in-flight callback. This prevents
a stale timer from flipping readiness back to true after a disconnect in a
tight race.

### Barrier Ordering

`WaitForPeerBarrier()` enqueues the barrier message onto `sendCh` (the same
buffered channel used by `sendLoop` for all sync messages) rather than writing
directly to the socket. This preserves strict FIFO ordering — the barrier
cannot overtake messages that `sendLoop` has dequeued but not yet written.

## Invariants

1. Only forward entries are sent on the wire.
2. Reverse entries are recreated locally by the receiver.
3. Received sessions always have cached FIB resolution cleared before install.
4. Timestamps are rebased into the receiver's monotonic clock domain.
5. Session ownership filtering happens before incremental sync or userspace
   delta replication.
6. `local_delivery` sessions are helper-local and are not valid HA sync state.
7. Graceful demotion is ordered against the session-sync stream with a single
   ordered peer barrier (no separate quiesce/republish step on the demotion
   path; the seq-fenced DrainRequest/DrainComplete pair is reserved/dormant).

## Revision History

This document has been corrected through multiple passes:

- v1: Basic bulk + sweep description. Missing sender-side ack tracking,
  demotion protocol, userspace delta filtering.
- v2 (PR #264): Added two-readiness-signal model, bulk-prime retry loop,
  explicit demotion-prep sequence, userspace delta filtering details.
- v3: Corrected delta filtering field names (`FabricRedirect` +
  `FabricIngress`, not a combined field). Clarified that `PauseIncrementalSync`
  only paused the sweep — at the time, GC delete callbacks were never
  suppressed (the Go conntrack GC was later deleted in #17155; delete
  queueing is now via helper session-delta closes). Added
  manual failover retry admission logic, depth-counted pause mechanism,
  readiness generation guard, barrier ordering via sendCh.
- v4 (current, #2930): Corrected demotion-path doc drift. The live graceful
  demotion path uses only a single `WaitForPeerBarrier` plus the continuous
  lossless event stream — it does **not** run the old staged
  quiesce/export/`PrepareRGDemotion` sequence (that helper does not exist, and
  `WaitForIdle`/`WaitForPeerBarriersDrained`/`PauseIncrementalSync` have no live
  caller). `ExportOwnerRGSessions(_, 0)` is an unbounded ground-truth republish
  triggered by event-stream **FullResync** (#2874 gap / #2442 overflow), not by
  demotion prep. The seq-fenced `DrainRequest`/`DrainComplete` pair (#2876/#2920)
  is documented as **reserved/dormant** — implemented and hardened but not wired
  to any production path.

## Known Limitations

### Sweep Latency

Kernel-originated session creation is still exported by periodic sweep, not by a
real-time event stream. Short-lived sessions can be missed between sweeps.

### No Real-Time BPF Session Event Stream

There is still no cheap real-time BPF event feed for full session state. The
current design intentionally uses periodic sweep for kernel sessions and keeps
the lower-latency userspace delta path scoped to the AF_XDP helper.

### Delete Journal Overflow

The delete journals (bare and scoped) are bounded (`boundedFrameJournal`, default cap 10000 each). Extended
disconnects with high churn can push it past the cap, evicting the oldest queued
deletes. Those evicted records are session teardowns the standby still needs;
they are already gone from the primary's local table, so no incremental install
sweep can re-derive them.

**Recovery (#5450):** whenever an eviction actually DROPS records — in either
`journalDelete` (append past cap) or `rejournalTail` (re-journal-on-failure past
cap) — the drop site arms `forceResync` (a single atomic, CAS-armed once per
overflow episode; counted in `DeletesDropped`). `forceResync` is consumed by
whichever runs first:

- the periodic sweep (`syncSweep`) while connected, or
- the next reconnect (`handleNewConnection`, re-read AFTER `flushDeleteJournal`
  so an eviction during that flush is caught) even when the node is already
  primed (`bulkEverCompleted`),

and it sends a full authoritative `doBulkSync`/`BulkSync` snapshot. (Since #5480
the reconnect leg **always** re-primes regardless of `forceResync`, so the CAS
consume there is retained only to clear the arm, pick the log line, and re-arm on
bulk failure; the **connected-sweep** leg remains the load-bearing `forceResync`
path — it is the only way an overflow self-heals without a disconnect.) The peer's
`reconcileStaleSessions` (run at `BulkEnd`) then DELETES any session absent from
the snapshot — precisely the sessions the evicted deletes would have torn down.
On a failed bulk the arm is restored so a later sweep/reconnect retries. Before
#5450 an overflow only self-healed at the next unrelated full bulk reconcile,
which could be far away, so the standby carried ghost sessions (wrong forwarding
+ inflated session count) for a long time. `forceResync` is deliberately kept
distinct from `bulkEverCompleted` (which the daemon reads for VRRP sync-hold
gating) and from `syncBackfillNeeded` (which only re-drives INSTALLS).

Test coverage: `TestDeleteJournalOverflowArmsForceResync` guards the ARMING at
both drop sites; `TestForceResyncConsumeSweepReconcilesStandby` (#6081) guards
the CONSUME wiring end-to-end — an armed `forceResync` drives one connected
`syncSweep` tick through `doBulkSync` and the replayed bulk window makes the
standby's `reconcileStaleSessions` reap the ghost whose delete was dropped;
`TestForceResyncConsumeReconnectSurvivesRearmDuringBulk` (#6078 MINOR-1) guards
the reconnect CAS symmetry — a re-arm that fires DURING the in-flight cold-prime
bulk survives the consume (the success branch must not clear it) so a later
sweep/reconnect runs the follow-up resync.

### Counter Divergence

Counters are not kept perfectly current by incremental sync. Session state is
more important than exact byte/packet counters for failover.

### Failover Quality Still Depends on Dataplane Behavior

Correct session-sync admission does not guarantee zero-loss failover. The recent
userspace failover work showed that post-admission dataplane behavior can still
collapse if redirected traffic, queue selection, or translated alias handling is
wrong.

## Key Files

| File | Purpose |
|------|---------|
| `pkg/cluster/sync.go` | Wire protocol, bulk sync, barriers, retry state |
| `pkg/cluster/sync_test.go` | Session sync protocol tests |
| `pkg/daemon/daemon.go` | Readiness, retry, userspace delta filtering, demotion prep |
| `pkg/cluster/sync_conn_write.go` | Delete queueing (`QueueDeleteV4`/`V6`) for helper session-delta closes |
| `pkg/dataplane/types.go` | Session key/value definitions |
| `pkg/dataplane/userspace/manager.go` | Userspace session install, helper RPCs |
| `userspace-dp/src/session.rs` | Rust session table |
| `userspace-dp/src/afxdp/session_glue.rs` | Userspace session promotion / refresh / export |
