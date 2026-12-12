# userspace-dp/src/session/

Userspace session table and timer-wheel garbage collector. Each worker
owns its `SessionTable` by value (`afxdp/worker/loop_body/setup.rs`); all
mutation goes through `&mut self` on the worker thread — single-writer by
construction. (The `Arc<Mutex<FastMap<...>>>` maps in `session_glue` /
`tunnel.rs` are the separate synced-session side tables, not this
structure.)

## Files

Production modules (every non-test `.rs` in this directory; test files
are covered by the last bullet):

- `ctx.rs` — context structs for `SessionTable`'s upsert/update/expire
  calls (#1357): `SessionInstall` (owned key, fresh insert / peer-synced
  upsert), `SessionUpdate` (borrowed key, in-place refresh / promote),
  `ExpireHaContext` (per-call HA expiry predicates), `CtSliceEmitMark`,
  and `NodeServedEvidence` (#16223 node-level served-handshake proof).
- `discriminator.rs` — the session-identity discriminator (#7188):
  `TunnelDiscriminator` (`None` / `Unkeyed` / `Keyed` / `Pptp(handle)` /
  `Ipsec(if_id)` / `Unparseable`, disjoint by design) carried in
  `SessionKey`, plus its `WireDiscriminator` HA-wire encoding. The GRE
  extractor that parses a discriminator off a frame stays in
  `afxdp/gre_discriminator.rs`.
- `entry.rs` — the PUBLIC session data types: `SessionDecision`,
  `SessionMetadata`, `SessionLookup`, `ForwardSessionMatch`,
  `SessionOrigin`, `SessionDeltaKind`, `SessionDelta`, and
  `ExpiredSession`. The internal per-entry `SessionEntry` (and its #2120
  standby-gate fields `seen_rg_epoch` / `first_held_ns` plus the #16881
  `held_wheel_tick` and its scheduling-input markers, see "Standby retention"
  below) stays file-private in `mod.rs`, NOT here.
- `handshake_relay.rs` — #18520 cross-worker TCP handshake relay: the
  `HandshakeRelay` record, the bounded per-table outbox producers
  (`queue_synack_promotion_relay` from the post-admission sequence note,
  `queue_completion_relay` from the HA-Update choke point) and the consumer
  `apply_handshake_relay`. See "Cross-worker handshake relay (#18520)" below.
- `expire.rs` — timer-wheel sweeps + eviction: `expire_stale_entries`
  (the per-tick bucket drain / lazy-delete GC pass), the throttled
  `push_to_wheel` scheduler, `wheel_observe`, and the #2120 standby
  retention gate (`expire_stale_entries_ha` + `standby_gate_decision` +
  first-HOLD-anchored horizon scheduling).
- `install.rs` — session-creation path: the #1861 capacity preflight
  (`can_admit` + counters), the new-flow installs
  (`install_with_protocol*` / `upsert_synced*`), and the delta-emit /
  `delete` / owner-RG demotion helpers. These build fresh records; the
  in-place-refresh path stays in `mod.rs`.
- `key.rs` — `SessionKey` and the six key builders below (mirroring the
  domain-policy split at `key.rs`'s `routing_domain` doc), plus
  `reply_matches_forward_session` (the predicate used to detect "this
  inbound packet matches an existing outbound flow"):
  - `forward_wire_key` — same (forward) direction; NAT applied (post-NAT forward tuple, incl. NAT64 family/proto translation); routing domain PRESERVED.
  - `translated_session_key` — same direction, no tuple swap; NAT applied (rewritten addresses/ports or ICMP id, no NAT64 family flip); routing domain PRESERVED.
  - `reverse_wire_key` — reverse direction (tuple swapped); NAT applied (post-NAT wire tuple, incl. NAT64 family/proto translation); routing domain ZEROED (reverse-match index).
  - `reverse_canonical_key` — reverse direction (tuple swapped); NAT ignored (`_nat`, canonical pre-NAT tuple); routing domain ZEROED (reverse-match index).
  - `reverse_session_key` — reverse direction (tuple swapped, callable in either direction with that direction's decision); NAT applied (incl. NAT64 family/proto translation); routing domain PRESERVED.
  - `reverse_match_key` — no direction change and no NAT; probe normalization only — routing domain ZEROED so an arriving reply can probe a reverse-match index.
- `live_served.rs` — #19046 per-incarnation live packet-admission clocks
  (`LiveServedClock`, `LiveServedSlot`, `LiveServedRegistry`) for the #19063
  restore close fence: lock-free, handle-indexed, 250 ms throttled admission
  timestamps closing the ct-slice publication-lag window with zero
  `SessionEntry` growth and zero extra hot-path `SessionKey` hashes.
- `sibling_counters.rs` — #19318 cross-worker session counter & TCP-flag
  harvest (`SessionCounterRegistry`, `WorkerCounterPages`, `WorkerCounterSlot`,
  `SiblingCounterSnapshot`): single-writer per-worker 64 B cache-line-aligned
  seqlock counter pages with lazy first-packet registration on serving sibling
  replicas and `SharedPromote` rows, zero `SessionEntry` growth (648 B
  preserved), zero hot-path locks/`LOCK XADD`/false-sharing, HA demotion &
  `refresh_in_place` slot cleanup, `LocalSiblingFanout` retirement preservation,
  stale-`session_id` BPF conntrack fencing, and exact close-time merge across
  expiry, control-close, revalidation, and explicit-close orderings.
- `lookup.rs` — forward/reverse tuple match read path: the `lookup`
  family (primary + NAT-translated-reverse alias), the NAT/wire reverse
  finders (`find_forward_nat_match` / `find_forward_wire_match`), the
  single-entry / owner-RG / iteration read accessors, and
  `take_synced_local`.
- `mod.rs` — `SessionTable` coordinator: the slab + `FxHashMap`
  secondary indices (canonical / forward / reverse key), the delta
  queue, and the #1752/#1855 in-place-refresh contract
  (`update_session` / `refresh_for_ha_transition` + the secondary-index
  re-assert + the #964 eager-cleanup `remove_entry`/`index_*` helpers).
  Slab + integer-handle layout shipped in #964 Step 1; the impl is
  split across `lookup.rs` / `install.rs` / `expire.rs` (#2005,
  pure code-motion — all submodules attach `impl SessionTable` blocks).
- `pmech_directory.rs` — the V3 sharded PMech session-owner directory
  (#9506): transaction-owned forward/reverse/NAT wire/canonical alias
  claims plus normalized plain-reply aliases, sharded by seeded key hash
  so packet probes take at most one shard read lock (and none at all
  when `active_claim_count` is 0).
- `punt_seed_directory.rs` — #18562: the node-wide, READ-ONLY view of
  this node's live #7770 `FabricPuntSeed` rows, consulted only by the
  embedded-ICMP matcher's last-resort fallback for a FABRIC-ingress
  forward quote. Written only by `SessionTable` itself; see "Punt-seed
  directory (#18562)" below.
- `pptp.rs` — RFC 2637 PPTP call associations (#7699 stage 1, #19304):
  `PptpCall`, the canonically-ordered learned `(call-id A, call-id B)`
  pair from which both directions derive the same
  `TunnelDiscriminator::Pptp` handle, scoped by routing domain,
  peer-scoped `(domain, allocator, peer, call_id)` alias index (so two
  clients sharing a PAC Call ID never collide), bound to its
  `ControlChannelId` with `MAX_CALLS_PER_CONTROL_CHANNEL` (64) cap.
- `pptp_control.rs` — RFC 2637 PPTP control-channel parsing (#7699
  stage 2, #11601 per-call teardown, #19303, #19304): the off-hot-path
  `PptpControlInbox` of header-prefiltered TCP/1723 segments
  (`is_relevant_control_header` rejects non-PPTP/keepalive traffic before
  allocation or mutex lock); parses Outgoing/Incoming Call-Request &
  Call-Reply, Call-Clear, Stop-Control, and Call-Disconnect-Notify
  contained in one segment and enforces opposite-direction
  Call-Request <-> Call-Reply pairing with bounded per-channel/global
  pending-request tables and `PENDING_CALL_REQUEST_TTL_NS` (60 s) expiry.
- `routing_domain_wire.rs` — the HA-wire encoding of a session's
  routing domain (#7239): `WIRE_ABSENT` (peer stated nothing) vs
  `WIRE_DEFAULT_INSTANCE` vs the named-instance band vs the quarantine
  sentinel, decoded as the three-state `WireRoutingDomain` so absence
  is never silently read as the default instance.
- `sync_attribution.rs` — the HA-carried policy attribution of a
  session, derived ONCE (#6949): `SessionSyncAttribution::from_session`,
  destructured exhaustively by both the binary event-stream and the
  JSON RPC-fallback producers so the two wires cannot diverge.
- `wheel.rs` — bucketed timer wheel (1 s per tick, 256 buckets). Held
  entries are rechecked at the far edge of the wheel window (255 s), with
  the recheck tick anchored to `first_held_ns`; same-ID snapshot imports
  preserve the pending tick only while its scheduling inputs are unchanged.
  The worker still sweeps expiry once per second from its poll loop
  (`expire_stale_entries` in `afxdp/worker/loop_body/mod.rs`). Packet lookups
  enforce the same strict idle deadline and return a miss once
  `now - effective_last_seen_ns > expires_after_ns` (#19301:
  `effective_last_seen_ns = last_seen_ns.max(last_packet_seen_ns)` on open
  and non-FINed half-close rows, and `last_seen_ns` alone on RST, TIME_WAIT,
  and FIN-owning closing rows so fixed close fuses stay intact); the stale
  entry remains for the wheel's physical cleanup (including HA HOLD/SELF-HEAL
  retention). The former "lazy-delete on lookup" wording is obsolete: lookups
  reject idle-crossed entries but do not refresh or physically delete them.
- `tests.rs` and `*_tests.rs` — co-located unit tests.

## Timeouts

| Class | Default | Operator leaf (#7342) |
|-------|---------|-----------------------|
| TCP established | 1800 s (#15127, Junos default) | `security flow tcp-session established-timeout` |
| TCP opening (half-open) | 20 s | `... initial-timeout` |
| TCP CLOSING (FIN in one direction) | 30 s | `... closing-timeout` |
| TCP TIME_WAIT (FIN in both directions) | 30 s | `... time-wait-timeout` |
| TCP abort (RST) | 2 s | none — #3046, an xpf control |
| UDP   | 60 s | `security flow udp-session session-timeout` |
| ICMP  | 60 s | `security flow icmp-session session-timeout` |
| OSPF  | 60 s (#16486, Junos protocol table) | none — protocol default |
| Other IP protocols (GRE/ESP/AH/SCTP/6in4/…) | 1800 s (#16486, Junos "Other" protocol default) | none — per-application `inactivity-timeout` still wins after reply promotion |

### CLOSING vs TIME_WAIT (#7342)

Junos distinguishes CLOSING (after the first FIN) from TIME_WAIT (after the close
handshake completes). Before #7342 this dataplane had ONE post-FIN window, so
`closing-timeout` and `time-wait-timeout` had nothing to attach to independently
— mapping either onto that window was a guess and mapping both was impossible,
which is why #6539 could only record that neither was enforced.

The discriminator is a FIN per DIRECTION, on `SessionEntry`:

* `fin_own` — a FIN arrived in THIS entry's own direction, set on the read path.
* `fin_peer` — mirrored from the companion by
  `propagate_tcp_state_to_companion`, which already mirrors close state between
  the two halves (#4109 F17).

`SessionEntry::tcp_close_class` reads them: `reset` short-circuits to the abort
window, both bits are TIME_WAIT, otherwise CLOSING. `tcp_close_window_ns` is the
single formula that maps a class to a window — four sites used to carry their own
copy of "RST → 2s, else 30s", and adding a third arm to each is the drift the
one-formula rule exists to prevent.

The bits are gated on FIN specifically, not on `is_closing` (which is FIN **or**
RST): a RST is an abort with no close handshake to complete, and a reset session
never reaches TIME_WAIT.

**Why they could not be derived from existing state.**
`SessionEntry.observed_tcp_flags` looks like the answer and is not.
`account_packet` OR-folds BOTH directions' flags onto the FORWARD entry on
purpose (#2749, so NetFlow's `tcpControlBits` reports the whole flow), so
`observed_tcp_flags & TCP_FIN` is already true after ONE fin. A TIME_WAIT
detector built on it would put every half-closed session straight into TIME_WAIT
— and every single-FIN test would still pass.

**Close state crosses the HA session-sync wire (#9412, closed).** It rides
its own wire field, `SessionSyncRequest.tcp_close_class`
(`TcpCloseClass::to_wire`: `0` = open or not carried, `1` = CLOSING,
`2` = TIME_WAIT, `3` = RST) — never the synced `tcp_flags`, and never the
BPF mirror's `TCPState`. On import, `upsert_synced_with_origin` applies a
delivered class ahead of the per-protocol window: `closing` is set, `reset`
only for RST, BOTH FIN bits for TIME_WAIT, and NEITHER FIN bit for CLOSING
(the wire does not say which direction FINed, and a guess would misclassify
the other side's later FIN), and the expiry comes from
`tcp_close_window_ns_with_app` (`install.rs`). An absent/`0` class — an old
peer, or a locally generated upsert — imports exactly as before and ages on
the per-protocol window (TCP established 1800 s by default, #15127). The
full contract — the `SessionDeltaKind::Update` push on the owner's close
transition (the incremental sweep cannot carry a mid-life change), the Go
hops, the monotone sender memo, companion/promote propagation, and the
remaining replica bounds — is "TCP close class on the session-sync wire
(#9412)" below; acceptance lives in
`close_state_sync_9412_acceptance_tests.rs` and the Go
`pkg/cluster/close_state_sync_9412_acceptance_test.go`,
`pkg/daemon/close_state_sync_9412_acceptance_test.go`, and
`pkg/dataplane/userspace/close_state_sync_9412_acceptance_test.go` files.

Two traps recorded because both look like an alternative carrier and are not:

- **Re-deriving from the synced `tcp_flags` is vacuous.** The production import
  constructor hardcodes `tcp_flags: 0`
  (`server/helpers/session_sync.rs`), so there is nothing to derive from. The
  #3152 comment block in `install.rs` used to describe those flags as
  "install-time flags", which reads as though real flags arrive and #3152 declines
  to trust them; that wording is corrected, and
  `tcp_flags_zero_on_sync_path_9412_tests.rs` pins the hard zero so it cannot
  drift back. That cell now defends the carrier separation: it FAILS if
  `tcp_flags` ever starts carrying real flags on this path, because close
  state would then have two carriers that can disagree — the #9412 carrier
  is `tcp_close_class` alone (see that file's header).
- **Carrying close-state on the existing delta is not sufficient by itself.** The
  close transition happens on the `lookup.rs` read path, which pushes NO delta,
  and the incremental sweep re-sends only sessions whose `Created` is newer than
  the last tick (`pkg/cluster/sync_conn_sweep.go`) — so a mid-life state change is
  never re-sent. The shipped fix therefore adds a state-update push as well as
  the wire field, and that push must not emit a spurious
  `RT_FLOW_SESSION_CREATE` (SessionDelta feeds the RT_FLOW exporter too) or
  overrun the #8593 loss-of-sync latch.

**Compatibility.** `tcp_closing_ns` and `tcp_time_wait_ns` both default to the
window every post-FIN close already used, `0` on the wire means unset, and the
three carriers are `omitempty` / `serde(default)`. An operator who sets neither
leaf, a Go binary that predates #7342, and a helper that predates it all reap
byte-identically to before the split; each of those three is pinned by its own
cell in `tcp_close_state_7342_tests.rs` and
`forwarding_build/tests.rs`.

**Precedence.** The per-zone `screen ... syn-flood timeout` override (#3527)
still beats the global `initial-timeout` for that zone's half-opens — a screen
control an operator set per zone must not be outranked by a global default.

**Per-application inactivity-timeout (#3227).** A custom application's
`inactivity-timeout` (`set applications application <a> inactivity-timeout
<secs>`) overrides the global per-protocol timeout for the ESTABLISHED /
idle window of any session admitted by a policy whose matched application
term carries it. It rides the wire on `PolicyApplicationSnapshot.
inactivity_timeout` (seconds, omitempty — 0/absent = use-global), is
surfaced by the matcher as `PolicyEvaluationResult.inactivity_timeout`,
and is stamped at install onto `SessionMetadata.inactivity_timeout_ns`
(seconds->ns, saturating). **Bound (#3714):** `app_inactivity_timeout_ns`
first clamps the seconds value to `APP_INACTIVITY_TIMEOUT_MAX_SECS`
(86400 s) — the runtime backstop mirroring the Go commit gate
`appTimeoutMax` (`pkg/config/compiler_applications.go`, which rejects
`inactivity-timeout > 86400` at commit). Because that conversion is the
single authority both the config-snapshot path and the HA session-sync
receive funnel through, a corrupt / mixed-version wire value (e.g.
`4294967295`) is clamped rather than stamping an effectively
never-expiring idle timeout that would diverge session GC from the
commit-time contract. `session_timeout_ns` then uses the override for
established TCP and reply-promoted UDP / ICMP / other-protocol sessions on
install and every real-traffic refresh (`lookup.rs` / `update_session`).
For a non-TCP session with a custom app timeout, both halves start on the
global per-protocol timeout; only a genuine reverse packet opens the app
timeout gate (#10889). The short TCP closing/RST reap windows remain unchanged
(a FIN/RST close still reaps on `TCP_CLOSING_TIMEOUT_NS` /
`TCP_RST_TIMEOUT_NS`), matching Junos, where `inactivity-timeout` is the idle
timeout of an established session.
**Precedence:** the first matching policy rule wins (policy order), and
within that rule the first matching application term supplies the timeout
— the exact destination-port term is consulted first, then range terms in
config order, then ICMP-type-constrained terms. An application with no
custom timeout (`None`) is byte-identical to pre-#3227 and ages on the
global per-protocol timeout. This restores the legacy-eBPF `appTimeout`
parity (the retired maps wired the same per-app value). **HA (#3301):**
like `policy_id` and `policy_counter_idx`, the override now rides the
cross-node session-sync wire — the helper emits it (in seconds) on the
SESSION_OPEN delta and on `SessionSyncRequest.inactivity_timeout`, and
`build_synced_session_entry` re-applies it via `app_inactivity_timeout_ns`.
A peer-promoted TCP session still uses the app's idle window after failover.
**#19302:** `SessionSyncRequest` carries live `rev_packets` (#16217), so an
imported non-TCP session with a custom app timeout promotes immediately to the
app window when `rev_packets > 0` (monotonic per same-incarnation `session_id`
across both halves), while an unreplied import (`rev_packets == 0`) stays gated
on the global timeout until reverse traffic arrives (#10889).
An old peer omits the field (`serde(default)` 0 → `None` → the global timeout),
bit-identical to pre-#3301 (rolling-upgrade safe).

**Not every `SyncImport` entry is a wire import (#6224).** The local-origin
GRE encapsulation path (`build_local_origin_tunnel_tx_request`, tunnel.rs)
seeds a session for the firewall's OWN kernel-routed traffic read off a TUN
device and tags it `SessionOrigin::SyncImport` purely to reach the uncapped
coordinator-authoritative install path — it is not a peer wire import and has
no `SessionSyncRequest`. That path runs no security policy / application match
(forwarding-only resolution; `policy_id: 0`), so there is no admitting
application to source a per-app `inactivity_timeout_ns` from: it correctly
stamps `None` (the global per-protocol timeout) rather than reading the wire
override, and its synthesized reverse companion inherits that `None`. This is
the correct value for self-originated traffic, not the #5153 forward-has-value
/ reverse-hardcoded-`None` inconsistency.

**TCP opening / half-open state (#3152/#10891).** A TCP session created by a
bare SYN (SYN set, ACK clear) or a SYN-ACK-first asymmetric pickup starts in
the OPENING state (`SessionEntry.established == false`) and is reaped on the
short `SessionTimeouts.tcp_opening_ns` window (20 s by default), not the full
1800 s established timeout. For a normal SYN-first flow, only a genuine reverse
SYN-ACK promotes the two halves to ESTABLISHED (**#4109**; not merely any
ACK-bearing segment). A SYN-ACK-first pickup remains OPENING until its reverse
half receives a non-SYN ACK, which promotes both halves. The `syn_ack_first`
marker distinguishes that completion from a retransmitted SYN-ACK in the
installing direction. A client-only forward ACK never promotes a SYN-first
session — before #4109 any ACK did, so a bare SYN followed by a bare ACK pinned
a 1800 s established entry without a server reply, bypassing the #3152 reap.

**The established idle window applies only once the handshake COMPLETES
(#6752),** which is a strictly later moment than the promotion above. For a
normal SYN-first handshake, the reverse SYN-ACK promotes but does not complete:
the client must ACK. A SYN-ACK the client never ACKs used to put BOTH halves
on the 300 s window: the reverse half was re-stamped to 300 s immediately, and
the #4380 companion probe — protocol- and handshake-agnostic — then re-stamped
the forward half off it at the forward half's 20 s deadline. #4109 had
explicitly declined to extend the forward half's expiry, "so a handshake the
client never completes still reaps on the short opening window"; #4380 landed
three days later and falsified that without either change being wrong on its
own.

`SessionEntry.handshake_pending` closes this gap: it is set on both halves by
the reverse SYN-ACK and cleared by the handshake-completing forward segment. For
SYN-ACK-first pickup it is seeded at install and cleared by a non-SYN ACK on
the reverse half. The `syn_ack_first` marker prevents a retransmitted SYN-ACK
in the installing direction from clearing that gap. The idle-window selection
treats `established && !handshake_pending` as the established class, which
closes the ~300 s hold: both halves reap at ~20 s on their own. The
`companion_keeps_alive` refuses to extend a half whose companion is either
un-established or still handshake-pending. The former prevents an un-replied
OPENING half from holding its peer past that peer's own (possibly per-zone)
opening timeout; the latter closes the smaller retransmission-driven leak
where a server retransmitting SYN-ACK slides the reverse window forward and
the probe re-stamps the forward half off it. A completed handshake is
unaffected — its completing segment reaches the slow path because
`packet_eligible` and `should_cache` admit TCP packets only when `is_ack_only`,
so neither SYN nor SYN-ACK seeds the flow cache and the final ACK is a miss.

**A cached completing segment completes on the cache path (#14939).**
The sentence above is true only for a SYN-ACK-seeded cache entry and a
bare completing ACK as the very next packet. It is false in the
realistic order: the SYN-ACK (an ACK-only segment by the `is_ack_only`
test, which ignores PSH/URG) seeds the cache, and Linux's first data
segment is a PSH+ACK — also cache-eligible — so the completing segment
and all later data are served by `touch_if_stale_with_payload`, which
pre-#14939 refreshed only `last_seen_ns` and never consulted
`handshake_pending`. Live loss (8cece4238a) showed every iperf -P12
session at `Timeout: 20` mid-flow: pending never cleared, both halves
reaped on the opening window under continuous traffic. The keepalive
now mirrors the lookup arm's completion predicate (forward non-SYN ACK
for SYN-first, reverse non-SYN ACK for SYN-ACK-first, never on closing
— #14630) and propagates via `propagate_tcp_state_to_companion`, so
completion lands on whichever hit path consumes the segment. The
deferred-Owner replay already completed through the real lookup arm;
the synced-replica shape completes here too because a materialized
HandshakePending import is a local entry whose hits are cache hits.
The state-machine guards inspect `handshake_pending` on cache hits, but an
established steady-state hit does not parse the TCP seq/ack fields: the
frame's L3/L4 walk is deferred to the classic completion and companion-progress
arms that need ACK validation.

**Classic handshake segments must ack within the peer SYN interval (#16042, #19228).**
The lookup SYN-ACK/completion gates, cached-hit classic arm, update/promote
twin, and cross-worker `Promoted` relay require, when both are known, that the
segment ACK fall within the COMPANION direction's inclusive wrapping SYN ACK
interval `[ISN + 1, ISN + 1 + SYN payload]`. For a bare SYN (`payload == 0`),
the interval collapses to exact equality `ack == ISN + 1` (#16042). For an RFC
7413 SYN carrying data (`payload == P > 0`), RFC 7413 §4.2 permits the server
to acknowledge either `ISN + 1` (TFO fallback when the cookie is absent/stale
or the server does not support TFO and drops SYN data) or up through
`ISN + 1 + P` (TFO data accepted), while still rejecting `ISN`, `ISN + 2 + P`,
and arbitrary off-path ACKs (#19228). Under RFC 7413 §4.1.3, a bare-SYN
retransmit with the same ISN preserves the wider recorded span so a server
SYN-ACK acknowledging the original SYN data still validates. Each direction's
interval (`tcp_peer_ack_start` + `tcp_peer_ack_span`) is seeded at install
(`seed_tcp_isn`, both halves, companion resolved through `reverse_session_key`
so NAT alias pairs validate the same way) and updated by `note_tcp_seq_scaled`
for Owner-admitted segments surviving every terminal drop gate (#19226).
Under #19325, `note_tcp_seq_scaled` itself enforces sequence and handshake
boundaries before mutating any state: once `established && !handshake_pending`,
SYN-bearing segments (`SYN`, `SYN|ACK`) are refused so an off-path sender
cannot re-anchor `tcp_rcv_nxt`, window/WSOPT, or `companion.tcp_peer_rcv_nxt`
to defeat `tcp_closing_seq_verdict` and trigger `#10886` closing-tuple
eviction; during pure `Opening` (`!established && !handshake_pending`), non-SYN
segments on either half and bare `SYN` (zero ACK entropy) on `reverse` are
refused so off-path traffic cannot anchor `tcp_rcv_nxt` or wedge the real
server's `SYN|ACK` (mid-stream pickups install as `established = true`); during
incomplete handshakes (`!established || handshake_pending`), bad-ack `SYN|ACK`,
forward `SYN|ACK` prior to a reverse SYN, any `SYN`/`SYN|ACK` on
`syn_ack_first && is_reverse`, different-ISN duplicate SYNs, and bad-ack
completing ACKs are refused before mutating entry or companion state; and once
`tcp_seq_seen` is initialized, `seq`/`end` jumps are validated against
`seq_max_jump` (2x the plausible receive window, with a 4 MiB floor for
unknown-WSOPT HA `SyncImport`/`SharedPromote` rows, clamped to `<= 64 MiB`)
while `ack` updates are evaluated independently (allowing companion-corroborated
ACK catch-up up to `64 MiB` and never freezing `tcp_rcv_nxt` on `!tcp_ws_negotiated`
`#18520` split-RSS or HA-failover flows, matching `note_tcp_seq_cache_hit` #19211). Companion
resolution runs only for handshake-incomplete pairs
(`!established || handshake_pending`) — established hot-path hits skip it.
#18533 the cached-hit probe skips the record lookup for established packets.
For a classic completion candidate, `handshake_expected_ack_range` is called
only after every classic-completion conjunct holds. #18528 / #19228 separately
resolve the ACK bounds for an actual companion-progress payload before #16223
can complete: the lower edge is `ISN + 1` (permitting TFO fallback) and the
upper edge is the further-ahead of `ISN + 1 + payload` and the locally observed
peer send end (`tcp_rcv_nxt`).
Unknown evidence fails OPEN, never closed: when the companion range was never
observed (mid-stream pickup, HA import — imports carry no ISN) or the caller
parsed no ACK, classic gating remains flags-only and the companion window
cannot be bounded. Companion completion still requires served evidence;
without that evidence the pair remains on the opening timeout.

**Companion-arm completion uses the bounded ACK window (#18528, #19228).** Unlike
the classic completion predicates above, the #16223 companion arm may see a
client segment after server data has already advanced the ACK beyond the SYN
end. When both edges are known, it accepts only the inclusive modular
serial-number interval from the peer SYN start (`range.start` = `ISN + 1`,
permitting RFC 7413 §4.2 TFO fallback) through the further-ahead of
`range.end()` (`ISN + 1 + payload`, preserved across bare-SYN retransmits) and
that peer's locally observed send end (`tcp_rcv_nxt`, bounded strictly below
the `0x8000_0000` half-space antipode); an ACK below `ISN + 1` or beyond that
upper edge cannot complete the pair. The relay seeds the validated SYN-ACK end
(`span = 0`). Until later peer sequence progress is observed locally, only ACKs
within `[range.start, range.end()]` are admissible; Owner-admitted peer
segments advance `tcp_rcv_nxt` and widen the upper edge. If the validated SYN
range or parsed ACK is unavailable, the gate retains the existing fail-open
behavior; without served evidence, the pair remains on the opening timeout. The
bound is applied before both local-companion and node-level evidence can
complete, and is not used by expiry retention, which has no segment ACK to
validate.

**A closing entry never completes the handshake (#14630).** `stamp_tcp_close`
stamps `closing`/`reset` but deliberately leaves `handshake_pending` set, so
the completion predicates must consult entry state, not packet flags alone:
once `closing` is set, no bare ACK (forward, or reverse for a SYN-ACK-first
pickup) clears pending, and no SYN-ACK (re-)pends either half. The gate sits
at every site that can complete or mirror completion — the `lookup.rs` read
path, the `update_session` HA twin, and the `propagate_tcp_state_to_companion`
mirror — because pre-fix the matched half stayed on its close window while
the companion mirror unconditionally re-stamped the sibling onto the 300 s
established window: after SYN, SYN-ACK, RST, bare ACK the forward half reaped
at RST+2 s and the reverse half survived as an orphan row (uncounted, since
per-source counting charges only the forward half) still admitting
server→client hits. With the gate, both halves stay on `TCP_RST_TIMEOUT_NS`
and reap together; a FIN-stamped pair likewise stays on the CLOSING window.

**Data-bearing segments re-stamp CLOSING (#14935, root cause of #14300).**
The #10885 gate froze BOTH directions once the FIN-owning side was done:
its ACKs could not slide, so a half-close whose FINed side was still
draining (or whose peer was still delivering bulk data that only the
FINed side's cache/slow-path hits touched) reaped at FIN+30 s regardless
of traffic — live iperf3 streams stalled to zero at ~28–30 s with
SESSION_CLOSE `idle Timeout` on 200k+-packet flows. The fix threads TCP
payload progress (`tcp_flags::has_payload_progress`, payload length
derived by the caller from the IP-declared datagram end minus the TCP
header end; zero when unknown) through the slow-path lookup
(`lookup_with_payload` / `lookup_with_origin_with_payload`, the
deferring-authority lookup and the Owner replay) and the flow-cache
keepalive (`touch_if_stale_with_payload`). A data-bearing segment
re-stamps a CLOSING (single-FIN) entry from either direction onto the
same closing window; bare ACKs keep the #10885 fixed fuse, and the
fixed fuse is retained ONLY for TIME_WAIT (both FINs) and RST, which
never slide on payload. Payload-unknown callers pass 0 and retain the
pre-#14935 gate — the conservative direction. Companion retention
(`companion_keeps_alive`) copies a companion's real
`last_seen_ns`, so data refreshed on either half still holds the pair,
and once data stops both halves reap at last-data + closing window.

**Payload-less wrappers removed from the poll loop (#14937, follow-up).**
Live loss retest of the #14935 build still decayed per-worker at
20–30 s: a subset of hit paths derived `payload_len = 0` for
data-bearing segments, so their CLOSING entries kept the frozen fuse
while correctly-stamped workers slid. The follow-up (a) makes
`poll_descriptor::tcp_payload_len` fall back to the frame-derived TCP
header end (`frame::tcp_payload_offset`, fail-closed on
truncated/malformed) when `meta.payload_offset` is unstamped (0)
instead of reporting unknown; (b) fixes
`tunnel::local_origin_packet_meta` to stamp the TCP header END via
`frame::tcp_payload_offset_from_l3` (it stamped the L4 start, counting
the header as payload — false progress on bare ACKs for GRE/WG
local-origin flows); (c) deletes the payload-less AF_XDP wrappers
`lookup_session_across_scopes_with_shared` and
`resolve_flow_session_decision_with_conntrack` — the poll loop now
reaches only the `_and_payload` variants, and test/non-worker callers
call the inner/`_and_payload` form with an explicit honest 0; and
(d) adds expiry belt-and-braces (`closing_counters_keep_alive`): a
CLOSING (single-FIN, non-RST) entry whose canonical forward counters
(`account_packet` folds both directions there) ADVANCED since the
closing baseline (#16489: seeded at the first transition into
CLOSING) is retained even if every hit missed payload
progress (change since the close began, not historic volume, is the signal).
TIME_WAIT and RST keep their fixed fuse under all of (a)–(d). The
session-level `lookup`/`touch_if_stale` payload-less forms remain
only for non-poll callers (embedded-ICMP quotes carry no TCP payload
of their own; unit tests) and cannot be reached from the poll loop.

The normal SYN-first path still requires the SYN bit on the reverse tuple, not
just `has_ack`, to prevent a server-spoofed bare reverse ACK from bypassing the
half-open reap. Promotion is sticky and is applied on the timeout-selection
sites (`install` / `upsert_synced`, `lookup`, `update_session`). For TCP,
`established` starts false for a bare SYN or SYN-ACK-first packet and true for
other midstream pickups. A non-TCP session with a custom app timeout starts
false and promotes only after a genuine reverse packet (on the owning table,
via the `#19302` `HandshakeRelayStage::NonTcpPromoted` sibling relay under split
RSS, or via `#19300` sibling evidence at GC); without a custom app timeout it
starts true. TCP peer imports start established; non-TCP app-timeout imports
promote when the synced row carries `rev_packets > 0` (#19302) and remain gated
on the global timeout when `rev_packets == 0` (#10889).

On a new-flow miss, the SYN flood gate also counts a SYN-ACK-first packet
before install. Because it cannot be answered with a valid SYN-cookie
challenge, over-threshold SYN-ACKs drop; packets matching existing sessions
bypass this miss-only meter.

Without this, a bare SYN landed on the full established timeout, so a
low-rate bare-SYN flood (SYN with no follow-up ACK) could pin half-open
entries in the bounded `max_sessions` table for the full established
window and eventually deny new legitimate flows. The opt-in syn-flood
screen + SYN-cookie path already prevents half-open installs entirely
when configured on the ingress zone; this is the defense-in-depth /
Junos-parity backstop for zones without it. It is the SYN-flood/half-open
sibling of the #3046 RST-reap window and composes with the #3227 per-app
idle timeout (which is the established idle value and never shortens or
lengthens the opening window). The global `tcp_opening_ns` window is held
at the default on every construction path including `from_seconds`; the
per-zone override below (#3527) is the operator knob.

**Per-zone half-open override (#3527 — Junos `syn-flood timeout`).** The
Junos `tcp syn-flood timeout N` leaf does NOT belong to the screen-rate
substrate (#3315 D5); it bounds the half-completed-connection queue, which
maps to this OPENING window. The Go control plane carries it on the screen
snapshot (`ScreenProfileSnapshot.syn_flood_timeout`, seconds) and the
forwarding builder turns each screened zone's timeout into a per-ingress-
zone override (`ForwardingState.session_opening_overrides`, zone id → ns),
pushed onto the worker `SessionTable` via `set_opening_overrides` next to
`set_timeouts` (at startup AND on every runtime snapshot rotation — a full
replace, so removing the leaf reverts the zone to the global default).
`session_timeout_ns` takes an `opening_override_ns` consulted ONLY on the
OPENING branch (never the established / closing / RST windows): a bare-SYN
session in a zone with `syn-flood timeout N` reaps `N` seconds after
install instead of the global 20 s default, on all three timeout-selection
sites (install, lookup-refresh, update_session). The override resolves from
the entry's `ingress_zone`; an empty override map (no zone configures a
timeout) is byte-identical to pre-#3527.

**HA-sync interaction (#10888).** TCP handshake phase crosses the session-sync
wire in `tcp_handshake_state`, independent of the close class and `tcp_flags`
(`tcp_flags` remains zero on the production import path). Values 1–4 represent
OPENING, handshake-pending, SYN-ACK-first-pending, and ESTABLISHED; 0/absent
retains the legacy established-import behavior. The peer's `SessionUpdate`
records the reverse SYN-ACK and final-ACK transitions without emitting another
flow-create event, so the standby does not infer completion from stale
install-time flags.

The receiver restores both opening and pending-handshake states with the
opening timeout (including its local per-zone override); only a completed
handshake uses the established/application idle timeout. SYN-ACK-first imports
retain their asymmetric reverse-ACK completion rule. A delivered close class
continues to take precedence over the opening timeout.

If the primary's Close is lost, a synced opening or pending handshake is
reaped at its original opening deadline rather than being retained for the
application timeout or receiving another stale-synced hold interval. Normal
primary Close propagation still removes the standby copy promptly. Legacy
peers that omit the field continue to import as established.

**RST vs FIN close (#3046).** A graceful FIN close keeps the full 30 s
`TCP_CLOSING_TIMEOUT_NS` (TIME_WAIT-style window for half-closed /
delayed-ACK transitions). A connection torn down by RST is an abrupt
abort with no retransmit window, so it is reaped on the much shorter 2 s
`TCP_RST_TIMEOUT_NS` — this prevents a reset-flood (or any high-churn
reset workload) from saturating the session table with dead connections
and delays port reuse far less. The RST state is sticky (`SessionEntry.reset`):
once a session has carried a RST it stays on the short timeout even if a
later reordered non-RST segment arrives, so it can never be promoted back
to the 30 s FIN window.

**Sticky close state (#3489).** All three TCP state flags are sticky and
set with `|=` on both the read path (`lookup.rs`) and the refresh /
HA-promote path (`update_session` in `mod.rs`): `reset` (#3046),
`established` (#3152), and `closing` (#3489). `closing` was the last
non-sticky one — it used a plain `=` in `update_session`, so a later
non-closing segment (e.g. a reordered data-ACK, `flags=0x10`) refreshing
a FIN'd entry — including over the HA shared-promote path, where the
`closing` flag is synced to the peer — reset `closing` back to false. The
expires selection then took the established branch and moved the session
from the 30 s `TCP_CLOSING_TIMEOUT_NS` window back to the 300 s
established window, so a FIN'd connection lingered up to 10× too long
holding a bounded `max_sessions` slot. Making `closing` sticky restores
the read-path/refresh-path equivalence #3046 set out to guarantee. (The
close is an *idle* timeout — `expire.rs` reaps only after
`now - last_seen_ns > expires_after_ns`, and `last_seen_ns` is re-stamped
on every refresh — so a genuinely active half-closed flow keeps advancing
`last_seen_ns` and is never reaped early by the short window.)

**Forward↔reverse companion propagation (#4109).** A flow is TWO
independent `SessionEntry`s in the worker-owned table — the canonical
forward entry (`is_reverse == false`) and its reverse companion
(`is_reverse == true`, keyed on `reverse_session_key(forward.key, nat)` and
installed alongside the forward entry by `poll_descriptor`). The read path
resolves and mutates only the ONE entry a packet's wire tuple hits, so
per-direction TCP state had to be mirrored explicitly onto the sibling.
`SessionTable::propagate_tcp_state_to_companion` (called from `lookup.rs`
after the matched entry's borrow ends) recovers the companion key exactly
as `account_packet` hops reverse→forward — `reverse_session_key` on the
matched entry's OWN canonical key + nat, which is its own inverse — and
carries two things across:

- **Close (F17):** a FIN/RST advances only the entry it lands on into the
  short close window; the other half kept the established timeout, so
  a unidirectional RST left the dead flow's forward half lingering up to
  the full established window (1800 s by default, #15127) (the #3046 2 s reset-reap was ~50 % effective under a reset
  workload; symmetric for a one-sided FIN vs #3489's 30 s). The companion
  now inherits `closing` (and `reset` if RST, sticky) and is pulled onto
  the same short window (2 s RST / 30 s FIN) and re-bucketed in the wheel,
  so both halves reap together — matching vSRX, where a RST invalidates the
  WHOLE session.
- **Promote (F16):** when a reverse SYN-ACK promotes the reverse companion,
  the forward companion is promoted too (flag only — its own
  handshake-completing forward ACK re-stamps the established idle window;
  we deliberately do not extend its expiry, so a handshake the client never
  completes still reaps on the opening window).

**Materialized halves propagate too (#19175).** A FIN/RST that lands on a
worker lacking the half it hits, while the shared map holds it, materializes
that half from the shared row (`session_glue::apply_deferred_shared_materialization`).
That install used to stamp the packet's close itself, outside this lookup:
the companion was never told (a server RST left F on the established window,
up to 1800 s), and neither were the HA peer (#9412 Update), the sibling
workers (#18520 close relay) or the #16489 baseline. Now the install takes the
shared row's carried close state, and the poll site's #13938 Owner replay
applies the packet's close through this lookup, after the promotion, exactly
as for a row already in the table: `stamp_tcp_close` sees real progress, and
the propagation, the Update, the relay and the baseline seed all come from
here. A packet whose materialize is dropped (#19153 `Drop`) closes nothing.
The HA peer hears the close at most once, and only when THIS node owns the
half after the packet (a promotion in the same packet, or a locally owned
row): a half still peer-synced afterwards (a `Deferred` or `NotCurrent`
promotion, a `FabricRedirect` row on a non-owner) announces nothing, exactly
as a local hit on it does. Residuals: a dropped (#19153 `Drop`) RST is lost,
since RSTs are not retransmitted (#19153's own trade-off); a REFUSED
materialize (a busy permit, or a #10582 local incumbent) forwards the FIN/RST
with no local record and owes no replay, a µs window.

**Synthesized reverse halves too (#19175 fold 1, #19186).** The reverse
synthesis (`shared_ops/reverse_synth.rs::install_reverse_session_from_forward_match`)
installs R from a forward NAT match when the reply's lookup misses. That is
reachable on an ESTABLISHED flow: an R past its strict idle deadline (one-way
traffic refreshes only the half it hits; the #4380 retention runs later, in
the wheel) reads `IdleCrossed`, which the shared-ops lookup turns into a miss.
The install used to stamp the reply's FIN or RST itself, before the authority
verdict: F was never told, no Update or relay ran, and the row constructor
recorded a FIN as R's `fin_peer` (it infers the FIN's direction from
`is_reverse`, which is right only for a forward install's companion). Now the
resolver installs, publishes and replicates R with the reply's flags less FIN
and RST, and sets `authority_deferred`, so the same Owner replay applies the
close after the verdict with R's own direction (`stamp_tcp_close` sets
`fin_own` on the row it hit) and runs F17, the Update, the relay and the
baseline. A non-Owner verdict, or a packet a transit guard drops first,
applies no close, as for a local hit.

**Shared close publication (#19175 fold 1 / fold 2).** No close a worker applied ever
reached the shared maps: this lookup and the #18520 relay consumer mutate the
worker table only, and a promotion in the same packet publishes the
pre-replay (open) row. Two readers act on the shared class: a same-tuple SYN
on a worker without the local closed row takes the closing-incarnation path
only for a nonzero shared class (`probe_closing_syn_candidate`), and a
materialize installs the shared class. So the Owner replay now reports a
stack-only `OwnerReplayOutcome` (`completed_forward_key` for #18530's
one-shot BPF conntrack timeout restamp and `closed_key` for #19175's close
progress), and the caller, `session_glue::replay_owner_hit`, publishes the
matched row and, when it is in this table, the companion F17 just closed
(`shared_close_publications`) through `shared_ops::restamp_shared_close_classes`:
the canonical row plus a forward row's NAT and forward-wire alias clones
(skipping the `shared_forward_wire_sessions` lock on non-NAT closes), written
only for the same incarnation (same key, NAT and NONZERO session id), and only
upward (open < CLOSING < TIME_WAIT < RESET). `publish_shared_session` enforces
the same strict same-incarnation monotonicity across all three shared maps.
Origin gates (fold 2 B3): peer-owned unpromoted rows (`SyncImport`,
`SyncLiveness`, `SharedMaterialize` — e.g. `FabricRedirect`, `Deferred`,
`NotCurrent`, standby) publish nothing to shared maps; `WorkerLocalImport`
replicas mirror #18537's downgrade (`Reset` -> `Closing`) so an unverified
replica RST never latches `Reset (3)` into shared maps or HA bulk export. A
companion held only in shared or on a sibling is not published (its identity is
not in hand). Each map is locked alone and no permit is held; it runs only on a
close transition.

**Same-incarnation re-install keeps its close (#19175 fold 1 / fold 2).** A
materialize that replaces this worker's row of the SAME incarnation (the
fabric wire placeholder arm re-materializes its replica on every packet)
carries the replaced row's close bits onto the re-installed one
(`same_incarnation_close_progress`, `carry_close_progress`). The shared
CLOSING class says neither FIN direction (see the import rules below), so
the publication alone would leave the row's own FIN off the re-install, and a
retransmitted FIN would read as fresh progress: F17 would move the
companion's fixed close deadline (its RST fuse or TIME_WAIT window) again.
In `upsert_synced_with_origin` (`session/install.rs`), a `WorkerLocalImport`
re-install whose local close class already outranks or equals the incoming
shared class (e.g. local `Reset` vs B3-downgraded shared `Closing`) also
preserves `last_seen_ns`, so retransmitted RSTs never slide the local Reset
fuse. For `IdleCrossed` reverse synthesis (`shared_ops/reverse_synth.rs`), a
synthesized `R` is seeded with `F`'s mirrored closing state
(`companion_close_progress_from_forward`) before publish/replay so a reply FIN
on an already-`CLOSING` `F` transitions both halves to `TIME_WAIT`.

A missing companion (a `FabricRedirect` flow with no local reverse entry,
or a half already independently reaped) is a no-op — the same fail-open
posture as `account_packet`'s reverse hop. The propagation is gated behind
"a close or a reverse-promote happened", so a plain data-ACK refresh pays
no extra probe. On the HA-promote path (`update_session`), only the F16
`is_reverse` promotion gate is mirrored (a peer-synced session is imported
ESTABLISHED already, so the gate is a no-op there); cross-companion close
on a cluster is carried by the peer's Close-delta session-sync rather than
re-derived locally.

**Idle-companion retention (#4380).** The #4109 propagation above mirrors
TCP *close/promote* state, but nothing propagated plain *idle* activity, and
for UDP there is no propagation at all. Because forward and reverse are two
independent entries that age independently — the read path re-stamps
`last_seen_ns` only on the ONE entry a packet's wire tuple resolves
(`touch` / `touch_if_stale` / `lookup`), and `account_packet` folds both
directions' COUNTERS onto the forward entry WITHOUT touching either
`last_seen_ns` — a flow active on only one direction (a one-way UDP feed, or
a download whose forward ACKs have gone quiet) would reap its quiet half
mid-flow. That left a half-open session and, under NAT, let a later packet
re-create a session with a DIFFERENT translation while the surviving half
still mapped the old one. Junos measures a session's idle time from the last
activity in EITHER direction, so the quiet half must survive while the other
is active.

`SessionTable::companion_keeps_alive` (`expire.rs`, called from the Case-3
idle-crossed arm just before `remove_entry`, and ONLY on the owner-side
idle-expiry path — the `Age` HA decision or the `ha == None` standalone path,
gated by `companion_eligible`) enforces this off the hot path. The two
deliberate HA reaps do NOT consult it: `ReapStaleSynced` (the bounded
lost-primary-delete leak ceiling) and `AgedOwnerRgZeroActiveNode` (the known
active/active `owner_rg<=0` residual) both clear `companion_eligible` after
bumping their own counter, so the probe can neither override the leak ceiling
nor miscount them; and on a standby the `Hold` arm already retains BOTH halves
(it `continue`s before the probe is reached), making the probe redundant there.
When an eligible entry crosses its idle timeout, it probes its
forward↔reverse companion (recovered by `reverse_session_key` on the entry's
OWN key + nat, its own inverse, exactly as `account_packet` hops
reverse↔forward). Retention requires an established, non-pending companion
within its own idle window (the exact complement of the wheel's strict-`>`
expiry test), and the reset/close guards must allow it: a terminal expiring entry (reset or
both-FIN TIME_WAIT, #19086), a reset companion, or a closing companion that
owns a FIN cannot provide refresh. If
those conditions hold, this half is re-stamped from the companion's REAL
`last_seen_ns` and `rebucket_alive_entry`'d instead of removed, and the
`kept_alive_by_companion` `WheelPopStats` counter is bumped. Bounded and
terminating: the re-stamp copies the companion's real timestamp (never
`now_ns`), so once BOTH halves stop receiving packets their timestamps freeze,
both cross the timeout, the probe fails, and the flow reaps within one timeout
window of its last activity in either direction — so the HA Close delta +
RT_FLOW harvest fire only when the WHOLE flow goes idle. A single-entry flow
(no companion — e.g. a `FabricRedirect` half with no local reverse, or a half
already independently reaped) is a no-op reap, the same fail-open posture as
`account_packet`'s reverse hop. The cost is one extra `key_to_handle` probe
per idle-crossed entry, in the GC pass only — the per-packet forwarding path is
unchanged (the alternative, refreshing the companion on every reverse packet,
would add a hot-path re-bucket).

**Opening-replica retention on node-level evidence (#16223, recency #18722).**
`companion_keeps_alive` refuses an Opening or handshake-pending companion by
design (#6752/#13679), so a split-posture replica pair that never sees its
completing segment (it is consumed on another worker or the fabric peer) would
reap on the 20 s opening window while the flow is served elsewhere on the node.
`opening_companion_keeps_alive` (`expire.rs`, called after
`companion_keeps_alive` on the same `companion_eligible` path) covers that case
from `NodeServedEvidence`: this table's serving rows and node-served stamps,
merged in the expire pass with the HA context's `node_served` probe
(`shared_node_served_evidence`, the shared synced row for the tuple).

The evidence is scoped and bounded (#18722/#18742):
- **Completed local rows need a real sibling.** A completed row this worker
  authored/promoted (`established && !handshake_pending &&
  !origin.is_peer_synced()`) normally ages on its own packet timestamp. RSS
  may move service to a sibling worker while this row remains installed; it
  may then use node-level evidence only when the canonical shared
  `(session_id, generation)` exactly matches this row and the shared row carries
  a recent sibling packet timestamp. Its own unchanged mirror, an unrelated
  flow, or a stale timestamp cannot retain it. Completed replicas and Opening
  rows continue to use the node-level arm for service observed elsewhere.
- **Recent service, not cumulative proof.** `promoted_and_served()` (an
  Established wire plus reverse counters) only ever becomes true; it never
  becomes false again. The arm observes these separate pieces of evidence:
  - `local_served`: this table's pair forward-row `fwd+rev` counters plus its
    node-served stamps; the baseline is `node_served_seen_local`.
  - `shared_served`: the matched Established shared row's canonical forward
    `fwd+rev` count, plus stable `(session_id, generation)` identity. The
    identity makes equal-count replacement visible; `node_served_seen_shared`
    tracks both.
- `shared_sibling_last_seen_ns`: the serving worker's latest admitted packet
  time, carried by ct-slice even when its cumulative count is below an existing
  shared max. It is exported from a dedicated packet timestamp, not the
  expiry/HA `last_seen_ns` field that GC can re-stamp. Completed local rows
  require this time from a different worker namespace and the exact canonical
  identity; only its age proves sibling activity for these rows.

  Counts and identities are compared per contributor, never as a sum: a
  vanished contributor is neither activity nor silence, and a lower-count
  replacement is activity when its identity changes. For Opening rows and
  completed replicas, a present shared count change is activity; an unchanged
  count remains eligible only through the computed
  `shared_evidence_max_cadence_ns`. For completed local rows, the sibling
  packet timestamp—not the max-only shared count—is the relevant recency proof.
  The timestamp remains the packet's time, not the restamp's time: GC-only
  retention cannot manufacture sibling evidence, and a quiet source still
  Production computes a worker-slab cadence baseline from the live
  session-table extent on each housekeeping pass; the default is 13 s,
  covering the 10 s ct-slice target and the 2x default `max_sessions`
  population (12.8 s, rounded up), while larger HA-import populations compute
  a longer baseline from their slab size. This covers the worker-table cursor
  cycle but not extra ticks for a pending stage/count alias/fold traversal;
  high alias fan-out can delay its output beyond that estimate (see
  `docs/log/18662.md`). The slab baseline prevents a worker-table sweep alone
  from exceeding the configured window.

For physical GC, an idle-crossed nonclosing TCP row with a matching
Established shared incarnation receives a retention-only deadline of
`max(expires_after_ns, shared_evidence_max_cadence_ns + SESSION_GC_INTERVAL_NS)`.
The expiry wheel uses the live worker-slab baseline supplied by housekeeping
from the refresh-walk slab bound; this does not change the configured timeout used by
packet lookups or re-stamp packet activity. The next wheel check can observe
the sibling's packet timestamp within one additional wheel tick. If the shared
packet time remains frozen, the row is reaped after that evidence ages out.

**Decision model: one decision per PAIR (#18722/#18742).** Read this model,
not the patch history: per-half gates and baselines produced false reaps and
false activity, so a tuple-level KEEP aligns both halves.
- **Unit.** The node-level arm runs when either half crosses its window. Its
  evidence describes the tuple, so a KEEP applies to both halves
  (`align_node_kept_companion`): this half and its companion are re-stamped to
  `now_ns` and take the same evidence baselines; the companion's pending wheel
  hint goes stale. If both halves have the same idle window, they then cross
  together.
- **Evidence.** `local_served` (this table's forward-row `fwd+rev` counters
  plus node-served stamps), `shared_served` (the matched Established shared
  row's canonical forward-row count and stable session identity), and
  `shared_sibling_last_seen_ns` (the sibling worker's latest packet time).
  Counts/identity retain Opening rows and completed replicas, including equal
  count replacement; the sibling timestamp lets a completed local row follow
  another worker without mistaking its own frozen max for activity. An ABSENT
  contributor is neither activity nor silence.
- **Both halves reap** at the first crossed check where no present contributor
  changed or remains within cadence grace, if their idle windows match: the
  half being checked falls through and reaps, and its companion, aligned to the
  same instant and baselines, reaps in the same pass. With different per-zone
  windows, each half remains on its own deadline and can reap in a different
  pass; alignment copies the KEEP's timestamp and evidence baselines but does
  not replace either timeout.
- **Where the halves diverge** (each has a cell in
  `session/idle_served_keepalive_18722_tests.rs`):
  - a CLOSING companion is never aligned: it keeps its own close fuse
    (#10885/#14630) and reaps on it while the other half may be kept;
  - peer-synced NON-TCP replicas (`SyncImport` / `WorkerLocalImport`) never
    take the node-level arm (#18722/#18780) and never probe `node_served`.
    Locally-owned non-TCP rows (`ForwardFlow`, `ReverseFlow`, `LocalMiss`,
    `MissingNeighborSeed`) on a forwarding node respect sibling worker
    `shared_sibling_last_seen_ns` for their exact canonical incarnation
    `(session_id, 0)` (#19300), promoting app-timeout rows when sibling
    replies confirm establishment and re-stamping from the real sibling
    packet timestamp; `SharedPromote` (both halves) remains on the `#19063`
    restore fence;
  - a COMPLETED row this node serves (`!origin.is_peer_synced()`) normally ages
    on its own packet timestamp. If RSS moves service to another worker, it
    may take the node-level arm only with an exact shared incarnation and a
    recent sibling packet timestamp. As a companion of a kept half it is
    aligned like any other row; its own baselines are not an activity source.
  - the #16223 split REPLICA that holds only a node-served stamp and no
    companion is decided alone, on the stamp as its local contributor.

**Contract.** These bounds hold on a node that FORWARDS the session's RG, or
on a standalone node: the HA `Age` path, where `companion_eligible` is set. On
a node that does not forward the RG, the #2120 standby gate
(`standby_gate_decision`, the `Hold` arm) keeps peer-synced replicas regardless
of activity until the owner's Close/delete arrives or the stale ceiling
(`stale_ceiling_ns`) passes. That is what keeps a long-lived flow alive across a
failover (#131), and #18722 does not change it.
- A completed local row with no live sibling evidence, and an idle OPENING or
  completed replica, reaps at the first crossed check after its applicable
  evidence becomes stale; a completed local row with no sibling activity
  reaps one window after its last local packet and emits its Close.
- **One-window dead-flow reap (#18739).** `upsert_synced_import` seeds a fresh
  imported row's `node_served_seen_local`, `node_served_seen_shared`,
  `node_served_seen_shared_session_id`, and `node_served_seen_shared_generation`
  baselines at install from the carried wire packet total (`fwd_packets +
  rev_packets`), visible local evidence, and incarnation (`(session_id,
  generation)`); a local install starts at 0, which is already exact. An
  anchor-preserved same-incarnation re-import keeps its existing baselines
  alongside `last_seen_ns` (tracking a bumped HA `generation` for the same
  incarnation so periodic snapshot resends do not read as replacements). A dead
  imported OPENING or established replica whose serving evidence never advances
  after install therefore sees no change at its first crossed check and reaps in
  ONE window instead of two. While serving continues (counts advancing at the
  restamp cadence), live replicas keep surviving; once a live flow stops after
  advancing inside a window, the next crossed check observes that final advance
  and keeps once, then the following crossed check (one window later) reaps. For
  shorter configured windows, an unchanged present shared count receives only
  the bounded cadence grace and then reaps at the next crossing. Completed local
  rows instead follow the sibling packet time: a live sibling advances it even
  if max-only counts do not, and a frozen timestamp expires after its packet-age
  bound. A node-level KEEP aligns both halves' timestamp and evidence baselines
  but does not replace their configured idle windows; different per-zone windows
  may reap in different passes (cell:
  `mixed_zone_windows_may_reap_pair_halves_in_different_passes_18722`).

Before #18722
the arm re-stamped every row with cumulative proof to `now_ns` on every pass. An
idle ESTABLISHED flow (a client gone without FIN or RST) was its own proof and
never reaped: no Close delta, no RT_FLOW close, and the session and its NAT
binding were held until admission or the pool refused new flows. Cells:
`session/idle_served_keepalive_18722_tests.rs` (closure-modelled HA context) and
`afxdp/tests_idle_served_keepalive_18722.rs` (the production
`shared_node_served_evidence` closure driven by
`restamp_shared_packet_counts_batch`).

**Reverse companion honors the app idle window (#5153).** Because the probe
compares the companion against `companion.expires_after_ns`, the reverse
companion built by `build_reverse_session_from_forward_match`
(`afxdp/shared_ops/reverse_synth.rs`, the synthesized/failover and live reverse-install
path) inherits the forward session's per-application `inactivity_timeout_ns`
alongside the other metadata (log/policy/NAT64). Both halves of one flow share
the admitting application, so `session_timeout_ns` derives the SAME
`expires_after_ns` for either direction. Before #5153 the reverse companion
hardcoded `inactivity_timeout_ns: None`, so its window fell back to the global
per-protocol timeout; `companion_keeps_alive` then kept a short-timeout forward
half alive on the companion's longer global window — stale-state retention
beyond the app's configured idle timeout (residual of #3227/#3301/#4380). A
forward session with no per-app override still yields `None` on the reverse
companion (global timeout), bit-identical to the prior behavior.

**Seconds→nanoseconds bound (#2441).** Configured TCP/UDP/ICMP timeouts
arrive in the snapshot as `u64` seconds and are converted in
`SessionTimeouts::from_seconds`. The conversion uses `checked_mul` and
**saturates** at `MAX_SESSION_TIMEOUT_NS`
(`MAX_SESSION_TIMEOUT_SECS == i64::MAX / 1e9 == 9_223_372_036` s, the same
value as the Go `config.MaxDurationSeconds` commit gate) — it never wraps
and never panics. A snapshot-boundary helper must do neither, and
saturating fails toward a *longer*-lived session, the opposite of the
wrap bug it replaces (a huge configured timeout wrapping to a tiny one →
premature expiry). The bound is defense-in-depth: the Go commit gate
(`ValidateInteger(0, MaxDurationSeconds)` in `schema_security.go` +
`coerceWireSessionTimeout` build-time coercion) is the operator-facing
reject and is load-bearing for the normal in-band config path; this
saturation is the runtime backstop for an out-of-band snapshot or a
future caller that bypasses the Go gate.

## GC

`SESSION_GC_INTERVAL_NS = 1_000_000_000` (1 s). Single-threaded per-worker
sweep walks the wheel bucket for the current tick and physically removes stale
entries (subject to the HA retention gates). Packet and flow-cache lookups
reject idle-crossed entries but leave physical removal to the wheel.

### Per-call budget (#18780)

One `expire_stale_entries_ha` call is bounded:

- It pops at most `EXPIRY_PASS_MAX_POPS` (4096) wheel hints. Every pop
  counts: stale/gone drops, future-hint rotations
  (`WheelPopStats::rotated_future`), re-buckets, SELF-HEAL, HOLD, companion
  keeps and reaps. Per call `scanned + rotated_future <= 4096`
  (`pop_budget_never_livelocks_on_future_hints_18780`).
- It stops once it has reaped `EXPIRY_PASS_MAX_REAPS` (256) rows, after
  completing pairs (below). One call reaps at most 512 rows.

The rest of the contract:

- **Continuation.** A call that stops with due work left sets the table's
  `expiry_backlog` flag (`WheelPopStats::budget_cuts` counts these calls).
  The next call bypasses the 1 s interval gate and resumes at the same
  cursor tick and bucket position.
  - The worker loop calls the pass once per iteration, so a backlog drains
    over consecutive loop iterations, not over seconds.
  - `last_gc_ns` and the PPTP association sweep advance only on a fresh pass,
    so the 1 s cadence is unchanged when there is no backlog
    (`continuation_does_not_shift_the_gc_cadence_18780`,
    `pptp_association_sweep_runs_only_on_fresh_passes_18780`).
  - A continuation resumes the snapshot that the cut pass took of the
    cursor's bucket (`SessionWheel::resume_due`), not the bucket's current
    length.
    - The bucket at the cursor routinely holds far-future hints: one
      `cursor + 256` hint per active long-timeout flow touched since the last
      pass, because `target_tick_for` clamps to 255 ticks ahead. A pass
      rotates these hints to the back.
    - If a continuation re-counted them, every call would re-rotate them. With
      more than 4096 such hints the cursor would never leave the bucket, and
      GC would stop (`pop_budget_never_livelocks_on_future_hints_18780`).
- **Passes and cuts are pair-atomic (#18780 R7 F1 / #19037).** Forward and
  reverse halves are separate rows with separate hints, in arbitrary order
  inside a bucket and potentially in adjacent ticks when their last touches
  straddle a 1 s wheel boundary (`target_tick_for` floors deadlines, while the
  wheel loop visits only ticks `< now_tick`).
  - A reverse row owes no Close. Its shared copy and steering rows are
    retired by the FORWARD's Close (`afxdp/session_delta.rs`), which
    housekeeping flushes before the worker polls another packet (#10419).
    There are two #19026 exceptions: the bounded close-permit barrier parks
    that Close behind a held tuple permit, or the pass spends its parking
    budget first. The second leaves the Close, permit free or not, in the
    ring or in the deferred overflow suffix. Either way it waits across the
    RX poll. That #10419 window is a stated residual
    (`afxdp/worker/README.md`).
  - Splitting a dead pair — either across a #18780 budget cut (`tick < now_tick`)
    or across a #19037 tick straddle (`tick == now_tick` with the forward's
    deadline already passed) — would leave the reverse reaped while the forward
    waits, crossed and un-Closed, for the next call. A reply would then miss
    the reverse as `Absent` (not `IdleCrossed`) and resolve through its
    still-published shared copy.
  - So before returning (on both uncut and budget-cut calls), the pass visits,
    out of wheel order and through the same classification
    (`classify_expiry_hint`), the companion of each row it reaped when that
    companion is still present, carries a canonical hint, is already
    idle-crossed at `now_ns`, and has `wheel_tick <= now_tick`
    (`owed_pair_companions`, `WheelPopStats::pair_completions`;
    `budget_cut_never_splits_a_due_pair_18780`,
    `pair_gc_straddle_19037_tests`,
    `straddling_pair_reaped_reverse_never_resolves_via_shared_19037`). The
    companion's wheel hint stays queued and later drops lazily as gone or
    stale.
  - What pair completion guarantees is CLASSIFICATION, not an unconditional
    reap. A companion still alive inside `now_tick` (e.g. mixed per-zone
    windows) is not visited (`idle_crossed == false`). Companion keys are
    deduplicated before classification, and companions already deferred into
    `now_tick` during the same pass's tick drain or carrying an active #19063
    restore-fence hold (`now_ns < hold.until_ns`) are skipped so they are not
    re-probed prematurely. An owed forward still inside its #18742 retention
    floor or an owed `SharedPromote` forward that hits the #19063 restore fence
    (`promote_fence_step`) returns `KeepAlive` or `Defer`, exactly as in wheel
    order, and is neither reaped nor Closed (and when its unpopped hint is
    already queued in the target tick, no duplicate `WheelEntry` is pushed); a
    companion already deferred or held to a future tick (`wheel_tick > now_tick`,
    under #18742, #19063, or #2120 HOLD) is skipped so it is not re-probed or
    double-deferred.
- **Why 256 and 4096.**
  - 256 is the `WORKER_COMMAND_DRAIN_BUDGET` slice for the same class of
    work: map syscalls per item, sized against the ~2 ms fill time of a
    4096-slot RX ring at 25 Gb/s. It is also the `drain_deltas(256)` flush
    batch.
  - 4096 bounds the classify-only share of an iteration to about a
    millisecond (estimated at ~0.1-0.3 us per classification).
  - Compile-time asserts keep reaps ≤ pops and `2 × reaps` <
    `MAX_SESSION_DELTAS`. So one call's Close deltas, pair completions
    included, always fit an empty ring, and the #10309 overflow suffix is
    reachable from an expiry call only when other producers have already
    filled the ring.
- **Lag bound** (`reap_budget_lag_for_the_last_row_is_bounded_18780`,
  `pop_budget_drains_stale_hints_without_stalling_18780`).
  - A cohort of C rows whose drain pops P hints (stale, gone, rotated or
    reaped) finishes within `floor(C / 256) + floor(P / 4096) + 1`
    consecutive calls. A call cut by the reap cap reaped at least 256 of the C
    rows; a call cut by the pop cap popped 4096 of the P hints.
  - That delay is ADDED to the up-to-1 s wait before a gated pass first
    processes the tick.
  - In wall time it is `calls × T_iter`. Each iteration also pays the
    caller's teardown for its reaps (about 8-9 µs per row, from the master
    lab stall: 268-309 ms for 34k rows per worker), the replica fence pass
    (below), and in interrupt mode up to 1 ms of idle poll.
  - On those estimates a 100k-row cohort (~400 iterations) adds about
    1-1.3 s on a PEER-SYNCED table, the shape the lab measured (no replica
    fence runs there). On the authoring node, where ~5/6 of the cohort is
    WorkerLocalImport, each reap call also holds the fence pass below: about
    1.1-1.7 ms per call at a ~100k-row shared map (interpolated from the
    measured holds), or ~0.2-0.65 s more over the ~200-400 calls, so ~1-2 s
    in all. Both figures are extrapolations: the lab measured at most 48k
    rows per worker.
- **Above the ceiling.** The sustained drain ceiling is 256 reaps per loop
  iteration. If due work arrives faster than that for long, every call is a
  continuation: the cursor lags further behind, and `last_gc_ns` and the PPTP
  association sweep do not advance until it catches up.
  - `budget_cuts` is visible in `cumulative_pop_stats` only. It is not yet
    exported to the Go status or Prometheus.
  - The #965 plan rejected a per-TICK cap because a capped 1 s tick drains
    slower than a high due rate fills it
    (`docs/pr/965-session-gc-timer-wheel/plan.md`, superseded in part). This
    cap is per CALL, and the continuation runs at loop rate, not at 1 Hz.
- **During the drain**, rows not yet visited are idle-crossed. Lookups treat
  them as fail-closed (`SessionExpiryProbe::IdleCrossed`), the same state a
  row has between crossing and the next 1 s GC tick. The window is only
  longer, by the lag above.
- **With an unread event stream (R9 P1 / #19225).** On a freshly stalled
  connected-but-unread stream, the first stalled iteration's incremental flush
  waits at most one `WORKER_LOSSLESS_QUEUE_BUDGET` (1 s), latches loss-of-sync,
  and arms the shared stream-scoped stall horizon (`loss_resync_probe_until_ns`,
  5 s) plus 10 ms probe pacing (`incremental_lossless_not_before_ns`). Subsequent
  iterations (including continuation Close flushes and `CommandExport` ticks)
  skip inside the 10 ms quiet window (`SkipDeferred`) and zero-wait probe once
  per 10 ms (`ProbeZeroWait`, 0 sleeps) rather than re-arming a 1 s wait every
  iteration (#19225), while the owed #2442 resync re-exports every owned forward
  row once the consumer drains.
  - #14646 gated bulk (LossResync) sends per flush CALL, so that resync paid
    one budget per 256-delta batch. The 1,280-pair cell at `956417850a`
    measured 1 incremental + 5 bulk waits, 6.0 s of worker loop in ONE
    iteration, past the 5 s `HEARTBEAT_STALE_AFTER`. The per-call gate
    predates #18780 and stalls a resync of live rows the same way (also
    5 waits, 6.0 s; the flush and resync code is identical on `b57a950e21`).
  - `flush_session_deltas` now carries a per-iteration bulk latch beside the
    #5468 incremental one, so one iteration waits at most one budget per kind
    (`expiry_continuation_resync_waits_one_budget_per_kind_18780`,
    `loss_resync_of_live_rows_waits_one_bulk_budget_per_cycle_18780`).
  - Closing the bulk gate must not drop the resync (review cycle 2, R9 P1 /
    R7 N1): the rest of the export would land in the binding's 4,096-slot
    RPC fallback, whose bulk overflow drops without arming, and a stall that
    ends without a reconnect brings no FullResync. A bulk push that times
    out (waits its whole budget, which only a connected stream does)
    therefore keeps the resync owed
    (`owe_resync_after_refused_export`) and the export stops after the current
    page (`transient_consumer_stall_keeps_the_resync_owed_and_delivers_it_18780`).
    A disconnected stream does not re-arm (#14646;
    `bulk_refusal_on_a_disconnected_stream_does_not_owe_the_resync_18780`).
  - Review cycle 3 / #19048: the owed retry RESUMES at the refused row's slot
    (a fresh loss episode or an RG demote/re-activate restarts it at slot 0;
    other no-delta in-place rewrites such as forwarding revalidation or policy
    rebinding do not) and first PROBES the stream with one zero-wait push,
    deferring 10 ms between refused probes. Stream-scoped probe-first stays
    armed across fresh loss episodes and RG flips within
    `LOSS_RESYNC_PROBE_HORIZON_NS` (`HEARTBEAT_STALE_AFTER`, 5 s; refreshed on
    each refused probe and cleared on clean export completion or expiry), so a
    churning worker also pays 0 bulk waits per retry after the first refusal
    (#19048). Recurring stalls cannot starve the suffix
    (`recurring_stalls_cannot_starve_the_resync_suffix_18780`), a quiet worker
    no longer blocks one full budget per iteration while its resync is owed
    (`owed_retry_probes_a_stalled_consumer_without_waiting_18780`), fresh-loss
    churn probes first and restarts from slot 0
    (`fresh_loss_within_probe_horizon_probes_first_and_restarts_from_slot_0_19048`),
    and RG activate/demote flips clear the resume slot
    (`rg_activate_clears_owed_resume_slot_and_exports_rows_below_it_19048`,
    `rg_demote_clears_owed_resume_slot_and_restarts_from_slot_0_19048`).
    Details in `event_stream/README.md`.
  - **#19045 residuals resolved:**
    - *Total per-iteration lossless-wait bound:* `worker_loop` now resets a
      single lazily-armed per-iteration deadline (`worker_lossless_wait_deadline`)
      shared across BOTH incremental and bulk lossless pushes (including
      successful slow-drain pushes in `send_lossless_encoded`), bounding total
      lossless wait per iteration to `WORKER_LOSSLESS_QUEUE_BUDGET` (1 s) even
      under a slow slot-trickling consumer (zero `Instant::now()` calls on the
      healthy fast path; zero-wait probes never arm or consume it).
    - *Refused bulk page fallback suppression:* once `owe_resync_after_refused_export`
      arms on a connected stream, `flush_session_deltas` no longer mirrors the
      refused bulk row or the remainder of its page into the binding's seq-0
      RPC fallback (`SessionTable::is_resync_export_refused`). Separately, the
      Go daemon's `userspaceStreamFallbackFence` (guarded by
      `userspaceDeltaSyncMu`) fences any remaining `StreamSeq == 0` fallback
      copies against newer streamed events (including streamed Closes).
  - **#19225 cross-iteration incremental probe-first & pacing:** incremental
    flushes now share `loss_resync_probe_until_ns` (5 s) and carry a 10 ms
    `incremental_lossless_not_before_ns` quiet window (`SkipDeferred` ->
    `ProbeZeroWait`), plus per-worker stderr warning rate-limiting. Clean
    `LossResync` completion, 64 consecutive `ProbeZeroWait` successes
    (`INCREMENTAL_PROBE_RECOVERY_STREAK`), disconnect, or quiet horizon expiry
    restores `NormalWait`. Details in `event_stream/README.md`.

**Why it exists.** RG activation (`RefreshOwnerRGS` → `refresh_for_ha_transition`)
re-stamps every HA-managed row to the activation instant T0. With UDP's 60 s
window the whole table crosses in ONE tick at T0+60 (SELF-HEAL) and again at
T0+120 (AGE). The unbounded pass did that cohort's classification, reap,
teardown and Close flush in one `worker_loop` iteration.

- **Measured on this base** (`b57a950e21`, udp lab, `docs/log/18780.md`): the
  T0+120 AGE wave stalled every worker for one iteration of about
  0.27-0.37 s at 34k-48k rows per worker. The expiry-wave ping max RTT was
  268-369 ms on master and 3-7 ms with the budget.
- **Not reproduced.** The issue's ~11 s heartbeat freeze and ~135 s RG loop
  were observed on `d199fe64b6`, before #18663 removed the per-row O(N)
  shared-map scan, with ~600k-row tables. The quadratic hypothesis was
  refuted at 17k/24k flows on this base. The loop is not claimed fixed.
- The activation re-stamp itself is unchanged. It is the #2120 promotion
  contract, and spreading it was considered and not adopted.

**Lazy node-served evidence.** In the expire pass, node-level served evidence
(the `ExpireHaContext::node_served` closure plus the local
`node_served_evidence`) is computed only for a row that is
companion-eligible, TCP and not closing. That is exactly the precondition
under which `opening_companion_keeps_alive` can keep a row. The production
closure locks the node-global `shared_sessions` map (#18663 made it keyed), so
before this every crossed UDP row, and every deliberate reap, took that lock
for evidence nothing read.

**Replica fence keyed by `session_id` (#19045).** The reap of WorkerLocalImport
replicas (`afxdp/worker/loop_body/gc_teardown.rs::replica_fence_marks`) now
evaluates the #16223 fence via the exact `SharedSessionIdIndex`
(`SharedSessionOwnerRgIndexes::session_id_keys`, mapping non-zero
`session_id -> SmallVec<[SessionKey; 2]>` over `shared_sessions`). Candidates
are sorted and grouped by distinct `session_id` once; under one
`shared_sessions -> session_id_keys` lock hold, each distinct candidate id
probes the index in O(1) and checks only the shared rows carrying that id
against the unchanged predicate (Established wire + bare-tuple match on the
stored key or its derived reverse key).

- The index is maintained under `shared_sessions` on every publish/replacement
  (`publish_shared_session_inner`, fast-path skipping the lock on same-id
  republications), removal (`remove_shared_session_if`), and wholesale clear
  (`SharedSessionOwnerRgIndexes::clear`).
- Lock hold drops from O(N shared rows) (3.7-4.7 ms at 262k rows in #18780) to
  O(candidates) — 0 shared rows visited for unserved replicas, independent of
  total table size N.
- The predicate is unchanged, including its protocol-blindness (answered UDP
  flows restamped Established stay fenced), multi-key sessions (forward +
  reverse + forward-wire alias), cross-domain bare-tuple matching, and
  `lock_shared_recover` poison recovery. Pinned by
  `replica_fence_keyed_lookup_is_o1_in_table_size_and_maintains_index_19045` and
  all existing `#18780` replica-fence cells.

**Not covered.** `RefreshOwnerRGS` is still one O(table) worker command, with a
session-map publish per row, at T0 itself (#19027).

## Flow-cache keepalive (#2220)

The flow-cache fast path (`afxdp/poll_descriptor/flow_cache_hit.rs`) is
the ONLY code path that refreshes a forwarded flow's `last_seen_ns` — a
flow served entirely from the per-worker flow cache never re-runs the
slow path that would otherwise touch the session. For an ordinary hit,
the deferring fused probe validates backing-session liveness, performs
the throttled keepalive and packet accounting in one record borrow, then
the cache path replays filters, policers, logs and TX. Missing or
idle-crossed backing sessions fall through before those side effects.
A TTL-expiring hit instead takes the read-only `session_is_live_at`
check and never refreshes, completes or accounts the packet. A cached
`PolicyDenied` or `DiscardRoute` hit also uses alias-aware
`has_session_hit_at` to detect a newly installed live session before
replaying the terminal verdict; it invalidates the stale deny slot and
falls through, preventing an earlier unsolicited packet's cached reject
from blackholing or RST-killing a subsequently established reverse flow.
The probe re-stamps the matched session's `last_seen_ns` (and re-buckets in
the timer wheel) ONLY once `now_ns - last_seen_ns` reaches
`expires_after_ns / SESSION_KEEPALIVE_DIVISOR` (a quarter of its OWN timeout),
keeping the hot-path wheel-churn throttle intact. Meanwhile every live cache
hit records `last_packet_seen_ns = last_packet_seen_ns.max(now_ns)` (restored
on `#15947` dropped-probe rollback). **#19301:** every liveness predicate,
slow-path lookup, wheel expiry Case 3/4 check, companion retention check, and
idle-time report (`iter_with_idle*`) consults `effective_last_seen_ns()`:
- For open sessions and the refresh-eligible non-FINed half of a single-FIN
  half-close (`!closing || (!reset && !fin_own)`), `effective_last_seen_ns()`
  folds `last_seen_ns.max(last_packet_seen_ns)`. When a flow stops inside the
  `T/4` throttle window, it stays live across all lookups/probes past
  `t0 + T`, wheel Case 4 syncs `last_seen_ns` to `last_packet_seen_ns` (never
  `now_ns`) and re-buckets to `last_packet_seen_ns + T`, and the session reaps
  promptly only once the real inter-packet gap exceeds the full timeout `T`.
- For RST (`reset`), TIME_WAIT (`fin_own && fin_peer`), and the FIN-owning
  side of a single-FIN half-close (`closing && fin_own`),
  `effective_last_seen_ns()` returns `last_seen_ns` alone so `#10885`/`#14935`
  fixed close fuses cannot be slid by `last_packet_seen_ns`; a rare
  payload-bearing retransmit on `closing && fin_own` (`#14935`) bypasses the
  `T/4` throttle and stamps `last_seen_ns` directly.
- `SessionEntry` stays 648 B (`#18722`), with zero locks, allocs, or atomics
  added to the hot path.
The liveness check, keepalive and accounting have shared the cache-hit
record borrow since #14945; today it is the rollback-capable deferring
probe. An established forward hit costs one session-index lookup in total
(see "Established cache-hit cost (#18533)" below). TCP ACK extraction is
lazy: only a classic completion candidate or handshake-progress arm
walks the frame's L3/L4 headers. The `last_seen_ns` write + throttled
`push_to_wheel` run only when actually stale. Allocation-free.

For closing TCP, #10885 keeps the timer directional on bare ACKs: reset
entries and FIN-owning halves do not slide on ACK-only hits, while the
non-FINed half of a half-close remains refreshable. #14935 adds the
data-bearing exception: a payload-carrying segment re-stamps a CLOSING
(single-FIN) entry from either direction via
`touch_if_stale_with_payload`; TIME_WAIT and RST never slide. Companion
retention follows the same close state: reset and FIN-owning companions
cannot keep an entry alive, but an active non-FINed companion can retain
its FINed peer. Since #14937 the expiry pass additionally retains a
CLOSING entry on advancing forward counters
(`closing_counters_keep_alive`) as belt-and-braces against any hit path
that still misses payload progress. Since #16489 the advance is
measured from a baseline seeded at the pair's first transition into
CLOSING (`seed_closing_counters_baseline`: local close stamps, the
HA-promote stamp, and the carried wire total for an import that
arrives CLOSING) — pre-close volume and the FIN packet itself no
longer read as post-close activity, so a silent half-closed pair
reaps after one close window instead of two.

This replaced the pre-#2220 binding-GLOBAL modulo-64 counter
(`flow_cache_session_touch`), which incremented across ALL flows on the
binding and touched only the flow whose hit happened to land on a global
multiple of 64. A low-rate flow co-resident with a saturating flow could
be served from the cache for a whole timeout window without its session
ever being touched, then be reaped while still forwarding (an HA Close
delta to the peer + BPF redirect-key deletion + a stale flow-cache
descriptor out-living its session). UDP (60 s) was the most exposed.

## Cross-worker handshake relay (#18520)

Each worker owns its `SessionTable`, and RSS hashes the two directions of a
flow independently (under SNAT they differ by construction). The SYN installs
the authoritative pair on worker A and fans `WorkerLocalImport` replicas to
the siblings; the SYN-ACK lands on worker B, which promotes only ITS replica
pair; the completing ACK and client data return to A. Before #18520 no
handshake state crossed between the tables: A's pair stayed pure Opening
(`established=false, handshake_pending=false`) for the life of the flow, the
`Timeout:` column read 20, HA sync exported Opening, and every cached payload
packet on A ran the #16223 evidence scan (`cache_hit_handshake_progress` +
`node_served_evidence`) only to be refused. The #16223 node-level arms that
were meant to bridge the gap read `node_served_stamps`, but nothing ever
merged a sibling's stamps into another table — only the table's own
completions wrote them (the #16223 tests called `note_node_served_handshake`
on the replica table directly, a merge production never performs).

The relay carries the two transitions a single worker would have made itself:

| Stage | Produced where | Applied by the receiver when |
|---|---|---|
| `Promoted` | `note_tcp_seq_scaled` on an admitted SYN-ACK that just promoted a pair split across workers (replica origin or relayed marker); targets the author worker named by the forward session id when it is on this node | the receiver's pair is pure Opening, the relayed SYN-ACK ack falls within ITS client SYN ACK interval (`[ISN + 1, ISN + 1 + payload]`, #16042/#19228), same forward session id, and the pair serves traffic here. Sets `established && handshake_pending` (the #6752 opening-class gap) and seeds the reverse half's SYN ACK range with the server SYN end, so a bare completing ACK is validated exactly as on a single worker. A DATA segment completes a pending pair through the #16223 companion arm, which constrains a parsed ACK to the validated server SYN start (`ISN + 1`) through the further-ahead of `ISN + 1 + payload` and the locally observed server send end; on a relay with no later local server progress it permits only the exact SYN-end ACK. Unknown ACK evidence retains fail-open behavior (#18528/#19228). |
| `Completed` | `emit_session_state_update_inner` on a transition INTO Established of a split pair — the single choke point every packet-driven completion publishes through, so a deferred cache-hit completion relays only after TX admission, exactly like its HA Update; fans out to every sibling | the receiver's pair is already handshake-pending — a SYN-ACK was seen on it (validated, for a SYN-first pair; the installing segment itself, for a SYN-ACK-first pickup) — same session id, serving. Never applied to a pure Opening pair (#6752/#13679). |
| `Closed` | the same choke point on a close-CLASS transition (first FIN, second FIN, RST) of a split pair, carrying the pair's close bits (RST, FIN forward, FIN reverse). The reverse FIN is also read from the forward half's `fin_peer`, so a sender whose reverse half is gone still relays it (the forward half is always present and carries every forward FIN as `fin_own`). Fans out to every sibling | same session id, serving. ORs the FIN bits into both halves exactly as a local FIN stamps them. A RST bit makes the pair CLOSING and never sets the sticky `reset` fuse (see "Blind RST" under Limits). The pair then goes on the shared close window (`tcp_close_window_for_entry`: 30 s closing, TIME_WAIT once one FIN per direction has been seen on ANY worker) and is re-stamped from now (close progress, #10885). A relay that adds nothing changes nothing. Whatever a relay can establish, a relay can close: before this stage, a server RST that RSS delivered only to B left A's relay-established authoritative row Established for 1800 s, pinning its SNAT port, slot and limit-session count (a replica's close announces only to the HA peer, #9582, and replica expiry sends no Close). |
| `NonTcpPromoted` | `queue_non_tcp_promotion_relay` (#19302) on the one-shot `!established -> established` transition of a split non-TCP reverse row with a custom `inactivity_timeout_ns` (`lookup_with_origin_inner` and `refresh_in_place` `RefreshPolicy::Update`); broadcasts to every live sibling (`target_worker: None`, matching `Completed`/`Closed`, with `#18530` `reverse.session_id` fallback if forward has not materialized yet) | non-TCP protocol, same forward `session_id`, non-closing, serving (authoring worker or `served_here` `SharedPromote` sibling), unestablished, and carrying `inactivity_timeout_ns.is_some()`. Promotes both halves onto the application timeout window, re-buckets them on the expiry wheel, clears `pressure_shed_unreplied`, and refreshes the BPF conntrack mirror timeout/state (`SESS_STATE_ESTABLISHED`). One-shot and idempotent; `#19300` GC keepalive remains the resilient fallback if the bounded relay outbox or worker queue is saturated. |

Producers push into a bounded outbox (`HANDSHAKE_RELAY_OUTBOX_CAP` = 256,
drop-newest, counted in `HANDSHAKE_RELAY_OUTBOX_DROPS`); the worker loop
drains it once per pass after the binding sweep
(`session_glue::fan_out_handshake_relays`) into the recipient command queues
(`WorkerCommand::HandshakeRelay`), one counted lock per recipient
(`HANDSHAKE_RELAY_LOCK_ATTEMPTS`/`_CONTENDED`, kept apart from the #4800
replication pair so its fan-out ratio stays exact; a refused push counts in
`HANDSHAKE_RELAY_REFUSED`). All four counters are exported as
`xpf_userspace_handshake_relay_*_total` Prometheus counters and included in
the status RPC (#18529). The receiver applies it in `apply_worker_commands`.
Nothing runs per packet: an empty outbox costs one `is_empty` per loop pass,
and only split pairs relay (a flow whose SYN and SYN-ACK land on one worker
relays nothing). A relayed
transition is never relayed back, and the receiver publishes no HA Update for
it — the sender already published the same transition for the same session id
from its own row (a replica announces with the installer's carried id, #9582;
a stage advance to Established always announces), so one completion yields
one Established Update node-wide.
"Serving" is the locally-authored row, or a row with the per-entry
`served_here` bit, which every admitted packet hit on THIS table sets
(slow-path Owner replay, flow-cache probe) and a same-incarnation re-import
keeps. It is a flag on purpose: a worker-loop pass samples the packet clock
(`loop_now_ns`) BEFORE `apply_worker_commands` stamps a replica's
`created_ns` with a later read, so a timestamp test (`last_seen > created`)
was false for a replica imported and hit in the same pass — the common case
under load, where B then refused A's completion and stayed on the opening
window for the life of an upload. Idle replicas on uninvolved workers never
set the bit, so they keep their opening-window reap; carried HA counters are
not used. A hit stores the bit only while it is clear. A steady-state hit
on a reverse row is otherwise read-only (accounting folds onto the forward
row), so an unconditional store would dirty that line on every packet.

Relays share the bounded worker command queue (4096) with HA-correctness
commands, so a relay is never queued once the recipient queue holds
`HANDSHAKE_RELAY_QUEUE_WATERMARK` (half the cap, enforced at compile time);
refused relays count in `HANDSHAKE_RELAY_REFUSED`. A `Completed` or `Closed` relay is broadcast (the
SYN-ACK worker's id is recorded nowhere), so a split flow costs at most one
targeted `Promoted` plus N-1 `Completed` and, at close, N-1 `Closed`
commands, on top of the 2(N-1) replica upserts its install already sends.

The relay's evidence is the single-worker evidence: B's replica cannot
validate a SYN-ACK ack (replicas carry no client ISN, so B fails open as
before), but the relay carries the ack and A — which seeded the client ISN at
install — refuses a wrong one, so a forged SYN-ACK on B never promotes the
authoritative pair.

Limits (the relay narrows the split gap, it does not erase it):

- **Ordering race.** The relay crosses on the next loop pass of each worker.
  If the client's completing ACK reaches A before B's `Promoted` relay is
  applied, A cannot complete on it; A then completes on a later client
  segment (a bare ACK whose ack still equals the server SYN end, or data
  whose parsed ACK is within the #18528 companion window) or on B's
  `Completed` relay when B completes. A connection that goes idle right after
  its handshake with that race lost (no further segment in either direction)
  still reaps on the 20 s opening window, as it did before #18520.
- **Missing forward replica.** The `Promoted` producer reads the session id
  from B's forward replica. A SYN-ACK that B serves before applying the
  `UpsertSynced` replica (materialized from the shared map) or from the flow
  cache relays nothing; that flow behaves as before #18520.
- **Delivery.** A relay refused by a full outbox or at the queue watermark
  is counted and dropped, never retried.
  - For `Promoted` and `Completed` that is the pre-#18520 fallback: the
    flow stays on the opening window.
  - A dropped `Closed` relay is worse than before #18520. The
    relay-established sibling row stays on its established window (1800 s
    by default) until it idles out, pinning its SNAT port, slot and
    limit-session count. Before #18520 the same flow reaped on the 20 s
    opening window.
  - Outbox drops and queue refusals (`HANDSHAKE_RELAY_OUTBOX_DROPS` and
    `HANDSHAKE_RELAY_REFUSED`) now have separate Prometheus counters, as do
    lock attempts and contention (`HANDSHAKE_RELAY_LOCK_ATTEMPTS` and
    `HANDSHAKE_RELAY_LOCK_CONTENDED`) (#18529).
  - `Closed` is deliberately not exempt from the watermark. Under a
    teardown storm it would crowd the HA headroom that the watermark keeps.

  A `Promoted` relay
  whose target worker resolves is delivered only there: if that worker no
  longer holds the serving forward row (an RSS indirection change or a
  reconcile mid-handshake), the relay is refused and nobody else gets it.
- **Pending stage on a replica in its own namespace.** A `WorkerLocalImport`
  replica carrying THIS worker's own id (re-imported after a reconcile, or
  re-materialized) does not announce its `Promoted` transition, and its
  receiver stays silent too, so the HA peer sees Opening until the
  completion (which always announces). Both stages are opening-class, so the
  peer's window is the same.
- **Blind RST on a split pair.** No worker of a split pair can check a
  RST's sequence number. B never sees the client ACKs that set the RST
  target (`tcp_peer_rcv_nxt`), and A never notes a server segment, so
  `tcp_closing_seq_verdict` is `Unknown` on both. The poll path drops only
  `Invalid`, so it admits a RST with any sequence number on whichever worker
  RSS gives it. An attacker needs only the 5-tuple. Stray reply-side RSTs
  during live flows also occur on this dataplane, which is why
  `rst-invalidate-session` defaults off.
  - The receiving worker takes the RST locally, as before #18520: its rows go
    on the fixed 2 s reset fuse. A replica reaps without a Close and
    re-materializes from the shared row on its next segment.
  - The relay carries the RST to the siblings only as CLOSING, which keeps
    the pair forwarding. Traffic keeps refreshing the 30 s close window. Once
    the flow goes quiet the pair reaps within two close windows (one more if
    segments still arrived after the relay, the #14937 counter retention),
    emitting the Close that frees its SNAT port.
  - What a blind RST costs: a live split flow that then idles for more than
    30 s is reaped, where it would otherwise hold the established window.
    Before #18520 every split pair stayed on the 20 s opening window anyway,
    so this is no worse than master.
  - Relaying it as a hard reset (round 2) killed the live flow on every
    worker. The authoritative reap then deleted the shared row and the HA
    peer's copy, so even the replica could not recover.
  - Carrying the RST's sequence number to the receiver is not cheap.
    Sequence state is noted only on slow-path segments, so on a cache-served
    flow it is stale, and an exact match would refuse legitimate RSTs.
  - FINs need no such softening. The FIN check holds on the sender: the
    FIN-direction row on the worker that receives it has noted that
    direction's slow-path segments, so a FIN must land within one window of
    the tracked send end. The window is that row's own, because the
    companion there has no sequence state. The check is `Unknown`, and so
    admits any FIN, only before the first slow-path segment of that
    direction on that worker, for example a freshly HA-imported row. Even
    then, a single relayed FIN gives the same refreshable 30 s CLOSING
    window. TIME_WAIT needs one FIN per direction, and the client direction
    cannot be forged from the WAN.
- **Session-id reuse across a helper restart.** Session ids restart at 1 on
  every helper start (`next_session_id`), and the incarnation fence is
  (key, session id). A new connection that reuses a 5-tuple a sibling or the
  standby still holds from the previous lifetime, on the same worker index,
  can carry the old id. The import guard then keeps the old stage, and a
  relay may apply to the other incarnation in either direction: a stage
  (Established where Opening is due) or close progress. Close progress
  puts a live row on the 30 s refreshable CLOSING window, never the reset
  fuse. The collision is rare (same tuple, same worker, same counter value).
  The same class already exists for the shared map (#16223) and the import
  anchor (#16043). A per-boot epoch in the id is not added here: the id is a
  wire and RT_FLOW correlation field whose consumers assume the
  node/worker/counter layout.

Two coupled fixes ride with it:

- **Deferred-probe admission key.** A reverse cache hit that completes the
  forward half via the #16223 companion arm recorded its withheld HA Update
  and its #16217 stage-transition marker under the FORWARD key, but the
  flow-cache caller admits/rolls back by the PROBED (reverse) key. The Update
  was never published (and with 64 such flows the overflow arm forced a full
  delta-loss resync), the rollback never discarded it, and the stage marker
  was never taken and accumulated for the life of the worker. Both are now
  keyed by the probed packet's canonical key (`pending_probe_state_updates`
  carries `(admission_key, matched_key, …)`). The stage marker also carries
  the FORWARD pair and NAT, which `take_probe_stage_transition_forward`
  hands the flow-cache caller for its shared-map restamps: a reverse hit
  completes the pair too, and restamping on the reverse tuple cloned the
  reverse shared row into a forward-wire alias.
- **Steady-state cost.** `probe_hit_inner` armed `companion_progress` for
  every payload packet, including established ones, and ran
  `cache_hit_handshake_progress` twice per non-established payload packet —
  the second call (the #16223 "second failure conjunct" re-stamp arm) could
  never succeed, because the helper is a pure read and the first call had
  just returned `None`. The gate now matches `touch_if_stale_with_ack`
  (`!established || handshake_pending`) and the dead arm is gone. Measured
  with the test-only `SESSION_KEY_HASHES_FOR_TEST` counter
  (`afxdp/session_glue/cross_worker_handshake_18520_tests.rs`): see
  `docs/log/18520.md` for the per-packet hash counts.

**HA replicas (failback).** The completion the relay produces on the
authoritative row emits its Established HA Update immediately, so the peer
imports Established (1800 s window) instead of Opening. Two gaps that let a
replica fall back to Opening are closed with it:

- The worker import (`upsert_synced_with_origin`) now keeps the handshake
  stage monotonic per incarnation, exactly as `publish_shared_session`
  already did for the shared map: the coordinator fans the RAW incoming row
  to the workers, so a later same-session-id import carrying a lower stage
  (a bulk/export Open built from a sender shared row whose wire the 10 s
  ct-slice had not yet restamped) regressed an Established replica to
  Opening. A different session id or a zero id takes the incoming state; for
  the same incarnation the stage is kept and a stated close class still
  applies (it drives `closing` and the close window independently of the
  stage). Both merges use the one
  `TcpHandshakeState::stage_rank` formula.
- The deferred cache-hit completion publishes on TX admission (the
  admission-key fix above), including a replica's completion through the
  #16223 companion arm.

Standby retention ceiling (#2120 HOLD, `stale_ceiling_ns`): a held replica is
reaped once it has been HELD (counted from the first GC pass that found it
idle-crossed) longer than `min(STALE_SYNCED_CEILING_MULT x expires_after,
STALE_SYNCED_CEILING_ABS_NS)` = 3 x window, capped at 7 days. With no hits,
no state-changing re-import and no primary-liveness renewal (same-id
same-state re-imports preserve the anchor and the HOLD clock, #16043), an
Opening replica (20 s window) is idle at 20 s and reaped at about 20 + 60 s;
an Established one (1800 s) is not even idle for 30 min and is held a
further 90 min. Note the packet path refuses an idle-crossed row before the
GC ever reaps it: a held Opening replica older than 20 s misses on the first
post-failback packet until the activation `RefreshOwnerRGS` re-stamps it, or
until a synced import lands on it on the node that now forwards its RG
(`restamp_lapsed_peer_synced`, #18550).

Cells: `afxdp/session_glue/cross_worker_handshake_18520_tests.rs` (upload and
download splits establish both tables and A emits an Established HA Update;
a wrong relayed SYN-ACK ack never promotes A; pure Opening / foreign
incarnation / idle replica are refused; the established cache hit never
reaches the evidence helpers; an HA-imported Opening session served
mid-stream across two workers survives 60 s of production GC passes, also
after a 30 s standby HOLD and activation; a stale same-incarnation Opening
import does not regress an Established replica, which stays live through
60 s of standby and serves the first failback packet; the Opening vs
Established retention ceiling) and `session/hash_cost_18520_tests.rs`.

## Established cache-hit cost (#18533)

Per admitted cache-served packet the flow-cache stage
(`afxdp/poll_descriptor/flow_cache_hit.rs`) makes three session-table calls:
`probe_hit_deferring_state_update_with_ack_rollback_verdict_lazy` (liveness,
keepalive, accounting, handshake completion), `emit_probe_hit_state_update`
after TX admission, and `take_probe_stage_transition_forward`. The lazy ACK
provider walks L3/L4 only for classic completion or companion-progress
candidates, and memoizes the extraction if both arms consult it. For a
steady-state established, non-pending, non-closing pair these calls cost:

| Hit | `SessionKey` index lookups |
|---|---|
| forward | 1 — the probed record (`record_by_key_mut`) |
| reverse | 3 — the probed record, the forward companion the hit is charged to (#2501/#2749), and the #16223 node-served stamp write |

The same as 2026-10-20 (`69c7c69af6`) for a forward hit; a reverse hit adds
only the stamp write. Between those dates the hit regained 7 lookups per
forward packet, each needed by some transition but paid on every packet:

- **Rollback undo is lazy.** A deferring probe can be rolled back when the
  cached output filter or policer drops the packet (#15947), so it records
  what it changed. The #15947/#16223 record was an eager snapshot of
  everything the probe COULD touch, taken first on every packet: the
  canonical record, its companion (and the companion twice more for a
  reverse hit), the pressure-shed membership and four node-served stamp
  keys. `ProbeUndo` is now built just before each first write: the probed
  record from the probe's own borrow; the forward companion from the borrow
  of the reverse-hit charge; the stamp's prior value returned by the write
  itself (`note_node_served_handshake_prior`); the companion's handshake
  state and the shed membership (`capture_completion_undo`, two lookups)
  only on the completing packet. Restoring state the probe never wrote is a
  no-op, so restoring only what it wrote is the same rollback; the former
  `accounting` snapshot always de-duplicated onto `matched`/`companion` and
  is gone.
- **No undo at all when the packet cannot be dropped (round 2).** The undo
  exists only for `rollback_dropped_probe_hit`, which the hit path calls
  only when the cached replay drops the packet: a `then discard`/`then
  reject` selection or a three-color policer. The hit passes
  `rollback_possible = tx_selection.drop || !three_color_policers.is_empty()`
  to `probe_hit_deferring_state_update_with_ack_rollback_verdict_lazy`; without either,
  the probe builds no `ProbeUndo` (a few hundred bytes built and pushed per
  packet, the 1.2% `memmove` under the probe in the round-1 loss profile).
  The deferred HA Update and stage marker are unchanged; their admission key
  is then resolved on the completing packet itself (the resolution the
  admission emit applies) instead of read from the undo.
- **The #16042/#19228 expected ack range is resolved only for completion candidates.**
  The probe judges every classic-completion conjunct under its borrow and
  calls `handshake_expected_ack_range` only when all of them hold. #18528/#19228 also
  resolves the expected range for a payload-progress candidate that reaches
  the #16223 arm, so that arm can constrain the ACK through the observed
  peer send end. Established hits and non-progress packets do not take this
  extra lookup.
- **The admission emit resolves nothing in the steady state.** With no
  withheld HA Update and exactly one undo, recorded under the packet's own
  canonical key (every non-alias hit), the emit consumes it directly. An
  alias packet key, a withheld Update, or an undo another flow left behind
  takes the resolving path unchanged.

Outside the session table, the same hit path dropped more per-packet costs
(see `afxdp/README.md`, "Established cache-hit cost"): the #16217
pre-lookup `peek_entry` (a second flow-cache set hash), the #16841
zero-hop-limit gate's eager FIB walk, and in round 2 (#18534) the HA
validator's per-packet connected-owner walk, the post-admission neighbor
learn's re-derivations, and one of two routing-domain resolutions.

Cells: `session/established_hit_cost_18533_tests.rs` — the totals above for
a same-worker pair and a split-worker pair (worker A forward, `WorkerLocalImport`
replica on worker B reverse); one cell per optional lookup proving the
steady state skips it (`ProbeCostProbes`: expected ack, undo capture, emit
resolve) and the transition still runs it (a wrong-ack completing segment is
refused and the right one completes; a dropped completion restores both
halves and the shed membership; a dropped reverse hit restores the forward
charge and the stamp, both a created and an advanced one; an alias admission
and another flow's admission resolve, and the latter leaves this flow's undo
for its rollback); and an ignored `MEASUREMENT` cell timing the four
workloads. `afxdp/poll_descriptor/flow_cache_hit_tests.rs`
`live_established_cache_hit_hashes_the_flow_key_twice_18533` pins the whole
live hit stage at two key hashes. Numbers: `docs/log/18533.md`. Round 2
(#18534): `undo_is_recorded_only_when_a_drop_is_still_possible_18533`,
`completion_without_an_undo_publishes_under_its_canonical_key_18533`, and the
live-stage `undroppable_cached_hit_records_no_rollback_undo_18533` /
`droppable_cached_hit_rolls_back_its_charge_18533` (a cached `then discard`
still records the undo and un-charges the session);
numbers in `docs/log/18534.md`.

## Cache hits on a forward-wire tuple (#18656)

The cache-hit probe resolves a packet tuple through the same local scopes
the slow path uses: direct key, then reverse-translated alias, then
`forward_wire_index` (a forward row's post-NAT tuple, `probe_local_wire_at`).
Before #18656 the probe (`probe_hit_inner` via `record_by_key_mut`) stopped
after the alias.

One shape differs. For a fabric-ingress SNAT-only forward row (a promoted
moved session, `is_fabric_wire_placeholder`), the slow path takes its
DECISION from the shared forward-wire entry rather than from the local row.
The cache entry carries the decision the slow path seeded, and the probe
guards liveness and accounting on the local canonical row: the same row the
placeholder test matched. A cell pins this shape
(`fabric_ingress = true`).

The forward-wire case is the moved session in a split. With RG1 moved to
the peer and RG2 left in place, the LAN node still owns the session and
its SNAT. It fabric-redirects the forward data with the source already
translated (`apply_nat_on_fabric`). On the new RG1 owner the packet's
tuple is therefore the forward-wire alias of the synced row. Before the
fix, every such hit failed the probe:

- The probe returned `NoRecord` and the hit path evicted the entry
  (`post_hit_session_dead`).
- The slow path re-seeded it, and the next hit refused again.

On loss this sent about 95% of the new owner's packets down the slow
path. In one session (debug build 0.0.29000 on master 0050ac4172,
2026-11-01 about 04:00Z), moved flows ran at 1.5–1.6 Gbit/s against
5.0–5.3 Gbit/s for flows started after the split, which never take this
path. In the #18671 confirmation session the fixed build measured moved
flows at 2.96–3.04 and fresh flows at 3.68–3.77 Gbit/s, so these are
per-session numbers, not a loss ceiling.

- **Resolution.** When the packet key names no direct or alias record,
  the probe takes the forward-wire candidate through
  `forward_wire_candidate_handle`. That is the one candidate walk
  (`forward_wire_candidate_expiry`) behind `find_forward_wire_match_inner`
  and `find_forward_wire_match_expiry`, which the slow path uses: a validated,
  non-reverse, live candidate, with a second live candidate failing
  closed (#14382). The probe then re-probes the candidate's canonical
  key, so liveness, keepalive, accounting and handshake completion run
  on the canonical row exactly as for a direct hit. A direct record that
  exists but is idle-crossed never falls through to the wire scope, the
  same rule as `has_session_hit_at`.
- **What still refuses.** An idle-crossed canonical record, an ambiguous
  wire tuple and a deleted session are all still refused. The candidate
  selection is expiry-aware, so the wire scope cannot resurrect a dead
  row. That is the property the probe exists for (#9991/#14945,
  #16223).
- **Canonical key out-param.** The probe recorded its undo, deferred HA
  Update and stage marker under the canonical key. The `wire_canonical`
  out-param of `probe_hit_deferring_state_update_with_ack_rollback_verdict_lazy`
  names that key, and the hit path keys `rollback_dropped_probe_hit`,
  `emit_probe_hit_state_update` and `take_probe_stage_transition_forward`
  on it. Without it, a dropped wire-keyed packet would not be rolled back.
- **Fences.** The #10670 fabric zone fence (`live_ingress_zone_matches_at`)
  and the TTL arm's `session_is_live_at` resolve the same candidate.
  Before the fix the zone fence returned `None` for a wire tuple, which
  lets the lookup proceed. That was harmless only while the probe could
  not serve such a hit.
- **Cost.** A direct or alias hit is unchanged: the probe's fallback runs
  only where the probe used to refuse. A wire hit adds one forward-wire
  bucket walk and the canonical re-probe, in both the zone fence and the
  probe.
  - The #10670 zone fence runs before the cache lookup on every stamped
    fabric arrival (`flow_cache_hit.rs`, the `fabric_arrival_zone`
    preflight). A NEW fabric flow, whose session does not exist yet, so
    also pays one extra `forward_wire_index` probe per packet until the
    session is installed.
  - Non-fabric arrivals never run the fence and pay nothing.
- **Out-of-band invalidation.** A forward session with a translating
  decision can back a slot keyed by its forward-wire tuple. A control-plane
  delete (`handle_delete_synced`) and the GC reap (`reap_expired_sessions`)
  therefore invalidate that slot as well as the session-key slot. Otherwise
  a delete followed by a re-install of the same session before the next
  packet would replay the old seeded decision.
- **Attribution.** The probe returns a `ProbeHitVerdict`, and the hit path
  counts a refusal under `post_hit_session_dead_no_record` or
  `post_hit_session_dead_idle_crossed`. `post_hit_session_dead` now counts
  only the TTL-expiring liveness probe.

Cells:

- `session/moved_session_probe_18656_tests.rs`: a wire hit served,
  accounted and refreshed on the canonical row. Guards for idle-crossed,
  ambiguous and deleted sessions. The undo keyed on the canonical key.
  The zone fence and liveness resolving the canonical row.
- `afxdp/poll_descriptor/flow_cache_hit_tests.rs`:
  `moved_session_wire_keyed_hit_is_served_18656`, plus the two sub-arm
  attribution cells.

## Flow-cache invalidation on reap (#3776)

The #2220 keepalive only protects an ACTIVELY-forwarding flow — the cache
hit is what refreshes the session. It does nothing for a flow that idles
PAST its timeout: the GC wheel reaps the session and
`release_source_nat_allocation` returns its SNAT port to the pool, but
the flow-cache slot survives (config/fib generation, RG epoch, and RG
lease are all unchanged, and the slot is not LRU-evicted). If traffic
later resumes on the same 5-tuple it HITS the surviving
`RewriteDescriptor` and is forwarded WITHOUT a live session — a
stateful-firewall bypass (no policy re-evaluation, no session install, no
`show security flow session` row, not HA-synced) — and via a SNAT port
that may already have been re-handed to a different flow (NAT-port reuse /
reverse-path collision). This was the half of #2220 that was never
shipped.

`reap_expired_sessions` (`afxdp/worker/loop_body/mod.rs`) now closes it:
for every entry the GC sweep reaps it calls
`flow_cache.invalidate_slot(&key, binding.ifindex)` on every binding of
the owning worker, mirroring the RST-teardown eviction in
`afxdp/worker/lifecycle.rs`. The next packet on that tuple then MISSES the
cache and re-runs full session lookup/creation + policy (fail-closed: no
forwarding without a live session, no stale-SNAT reuse). Because the flow
cache is per-binding and worker-owned and the sweep runs on the owning
worker, this is a same-thread mutation — no cross-thread flush. Invalidating
on every binding is safe and precise: the session table is keyed by the
5-tuple ALONE, so at most one live session (hence at most one valid
descriptor) exists per key, and `invalidate_slot` drops only a slot whose
key AND ingress_ifindex both match — on a non-owning binding it either
no-ops or evicts a stale prior-flow slot with the same tuple, never
another live flow's entry. Forward and reverse are each their own
`ExpiredSession` with their own key, so both directions are covered. The
work is bounded by the ~1/s GC sweep, so it adds no per-packet cost and
does not regress the keepalive fast path. Config/RG-lifecycle removals
already invalidate via the generation/epoch stamp checks
(`flow_cache.rs` lookup); the reap path is the gap those checks do not
cover because a plain idle-timeout reap bumps neither.

## Flow-cache invalidation on control-plane delete (#6457)

The same stale-descriptor exposure existed on every control-plane session
delete. Three flows funnel through `WorkerCommand::DeleteSynced` —
the operator's `clear security flow session [all]` (Go
`ClearAllSessions` / singular `DeleteSession`), the cluster-stale sweep
(`BatchDeleteSessions`), and HA DeleteSynced propagation from the peer
(`delete_synced_session_gen` fan-out plus cross-worker
`replicate_session_delete`) — and none of them bumps config/fib
generation, RG epoch, or RG lease. `handle_delete_synced` dropped the
session (NAT/NAT64 release, session-map/conntrack delete) without
touching the flow cache, so a revoked-but-continuously-active 5-tuple
kept HITTING its cached `RewriteDescriptor` on the owning worker:
forwarded indefinitely with no session row, no policy re-evaluation, no
`show security flow session` visibility, and no HA sync — the operator's
explicit revocation primitive silently defeated on the fast path
(fail-open). Only continuously-active flows survived (an idle gap lets
the #3776 GC reap fire); a commit/RG change also flushed the stale slot
via the stamp checks.

`handle_delete_synced` now records every deleted key —
UNCONDITIONALLY, even when the worker's session table has no entry,
because a stale cached descriptor outlives the table entry it was seeded
from — into `WorkerCommandResults.deleted_synced_keys`
(`apply_worker_commands` has no `BindingWorker` access, the same
constraint that put the #941 vacate dispatch in the worker loop). The
worker loop drains the list through
`invalidate_flow_cache_slots_for_deleted_sessions`
(`afxdp/worker/loop_body/mod.rs`), which calls
`flow_cache.invalidate_slot(&key, binding.ifindex)` on every binding of
the worker — the same same-thread, key+ifindex-precise eviction as the
reap path, and `delete_synced_session_gen` fans out the forward AND
reverse keys so both directions are covered. The cost is one Vec push
per delete plus one `invalidate_slot` set-walk per binding per delete —
bounded by the control-plane delete rate, zero per-packet cost: the hit
path is untouched and ticks with no deletes skip the walk entirely.

Regression coverage: `afxdp/session_glue/tests.rs` pins the
unconditional key record (`delete_synced_records_key_*` — RED if the
push is removed) and `afxdp/worker/loop_body/mod.rs`'s
`flow_cache_invalidation_tests` pin the eviction
(`delete_synced_flow_cache_slot_is_invalidated`,
`delete_synced_snat_descriptor_is_not_reused`,
`delete_synced_invalidation_walks_every_binding` — RED if the
invalidate loop is removed).

## Flow-cache hits bind to the row's incarnation (#19173)

The deletes above (#3776, #6457, #18656's wire-tuple slot) all evict a slot
because its session went away. A same-key REPLACEMENT never went away: it
removes the row with `RemovalKind::Replace` and installs a new incarnation
under the same key, with no Close and no deleted key. `UpsertSynced` (HA
import, sibling replication), `UpsertLocal` (local-tunnel replicas) and a
local re-install all do this. The replacement can change a decision input
the cache-hit path does not re-derive, chiefly the installing-table stamp,
while the generations, RG epochs, leases and neighbor epochs stay put, so
before #19173 the slot kept serving the decision seeded from the OLD row
with no TTL.

- **Token.** `SessionEntry::install_epoch`, the per-table counter
  `next_epoch` stamps at every local install and every
  `upsert_synced_with_origin` (both constructors of a row). It moves on
  every replacement that is a new incarnation or changes a forwarding
  input; an IDENTICAL re-import keeps it (the epoch carry below), and so
  does one that differs only by this node's HA-derived resolution
  (#19191, below). It is
  write-once per incarnation (#9856): no in-place writer
  (`refresh_in_place`, `demote_owner_rg`, the revalidation persists, the
  probe, `lookup_with_origin`) touches it. 0 is never minted, so it is
  `PROBE_ANY_INCARNATION`; `u64::MAX` is `PROBE_NO_BACKING_ROW`.
- **Epoch carry on an identical re-import (fold, r24 P3-1).**
  `upsert_synced_with_origin_and_leak` builds the replacing row, then keeps
  the replaced row's epoch when `replacement_keeps_incarnation` holds: the
  two are the same incarnation by `same_install_incarnation` (both wire
  session ids known and different = a new incarnation; a zero wire id, as
  a local-tunnel `UpsertLocal` sends, names none), and every input the
  cache seed captures or its slow path reads from the row is equal: the
  whole `SessionDecision` (resolution, NAT, installing-table stamp), every
  `SessionMetadata` field (the bound policy counter by `Arc` identity),
  `source_nat_static`, `origin`, the #9951 leak incarnation the row
  carries (the install now stamps it, so it can compare it),
  `fabric_established`, and for TCP the wire close class and handshake
  stage. Every `SessionEntry`/`SessionMetadata` field is named in that
  function, so a new field does not compile until it is classified; the
  not-compared side (local revalidation stamps a replacement resets by
  design, clocks, counters, relay bits, TCP sequence tracking, the lease
  hold) carries its reason there. Import time only; the hit path still
  compares one `u64`. The local install path always mints.
  - **#9856 export cursor.** The owner-RG export walk uses
    `install_epoch <= kick_epoch` as "existed at the kick" and reads each
    row's content at visit time; tombstones use the same predicate. A
    replacement reuses the slab slot `remove_entry` just freed, so a
    carried row is, to the walk and to the tombstone filter, the
    never-replaced row: carrying can only keep in the export a row that
    existed at the kick (a minting replacement drops such a row if the
    walk has not reached it yet, as it always has), never hide a change
    (a changed row never carries, and the walk does not diff) and never
    skip one.
    `current_epoch()` (the kick) does not move on a carry. Pinned by
    `identical_reimport_keeps_the_epoch_and_the_slot_19173`.
  - **The split-RG non-owner: the HA resolution carry (#19191).** There
    the first slow-path packet of a redirected flow persists the
    HA-derived `FabricRedirect` into the row with a validated forwarding
    stamp (#12265 Owner-persist, `apply_deferred_forwarding_revalidation`),
    while every primary-liveness re-import writes back the raw local
    `ForwardCandidate` (the handler stores it unenforced, #326). Under the
    rule above alone the decision differs, the compare mints, and every
    cached redirected flow paid one slow-path packet per liveness interval
    (option B, measured 64 of 64 flows per round). `handle_upsert_synced`
    now states this node's own HA judgment of the import
    (`LocalHaRederivation`: the raw candidate `from`, and `to`, what
    `reresolve_stored_session` derives from it for an ordinary direct
    arrival under the command's HA snapshot) and installs through
    `upsert_synced_import`. `ha_resolution_carry_applies` then lets the
    replacing row keep the replaced row's resolution AND forwarding stamp
    only when: `from` is exactly the import's resolution and a pre-HA
    candidate (`ForwardCandidate` / `MissingNeighbor`); `to` is a
    `FabricRedirect` equal, field for field, to the row's resolution; and
    the row's stamp is valid and equal to the table's current, valid
    generation (this node's own derivation; a default or older stamp
    never carries). `replacement_keeps_incarnation` then runs on the row
    with that resolution kept, so NAT, the installing table and every
    other compared field must still be equal; if they are not, the import's
    own resolution and a default stamp go back in and the install mints.
    Only a redirect is ever kept, never a local forward, and only while
    the import's own HA snapshot still derives it; every HA transition
    fences the cache entry (RG epoch, lease, per-hit verdict) and rewrites
    the row in place (RefreshOwnerRGS scans every peer-synced row,
    DemoteOwnerRGS the demoted RG's), independent of the import. Measured
    0 evictions per round (master 0, option B 64). The condition, the
    stamp handling, the HA-safety trace and the cells:
    `docs/log/19191.md`. Production TUN-origin rows back no cache entry,
    so their `UpsertLocal` refresh cadence costs no cache misses on any
    tree.
- **Seed.** `stage_flow_cache_seed` stamps
  `FlowCacheEntry::backing_install_epoch` from
  `backing_install_epoch_for_cache_hit(key, now)`, after the packet's own
  slow-path installs, replacements and promotions. That accessor resolves
  exactly what the probe resolves: the direct or reverse-alias record, else
  the single live forward-wire candidate (#18656). A key that resolves no
  record binds `PROBE_NO_BACKING_ROW`, which no row matches.
- **Hit.** `probe_hit_deferring_state_update_with_ack_rollback_verdict_lazy`
  takes the entry's epoch and, under the record borrow it already holds,
  refuses a record with another epoch as `ProbeHitVerdict::Replaced`
  before any keepalive, accounting or undo. The hit path evicts the slot
  like a dead row and the slow path judges the live row. One field read
  and one compare per hit. The TTL arm's liveness-only probe does not
  check: it never forwards on the cached decision.
- **Attribution.** A replaced-row refusal is counted under
  `post_hit_session_dead_no_record` (the record the entry was seeded from
  no longer exists). A dedicated `post_hit_session_replaced` arm was
  built and measured: its extra counter slot shifted the `FlowCache` and
  `BindingLiveState` layouts and cost the whole established hit +6.25 ns
  per packet, against -3.90 ns for the same fix without it
  (`docs/log/19173.md`). The fold restores the separation without a
  layout cost: the out-of-line `#[cold]` refusal handler
  (`evict_refused_cache_hit`, `afxdp/poll_descriptor/flow_cache_hit.rs`)
  also bumps the process-global `FLOW_CACHE_REPLACED_EVICTIONS`
  (`afxdp/flow_cache.rs`, outside every hot struct) on `Replaced`, exported as `ProcessStatus.flow_cache_replaced_evictions` and
  `xpf_userspace_flow_cache_replaced_evictions_total`. It is the replaced
  SUBSET of the per-binding no-record arm, so no-record minus replaced is
  the genuine #18656 moved-session signature.
- **What the slow path then does.** A replacing row arrives with an
  unvalidated filter stamp, so on a direct (non-foreign) arrival its first
  hit runs the #7212/#10467 route revalidation, which re-derives the
  installing table from this node's own ingress filter. If B's table is not
  this node's choice, the pair is revoked. Before #19173 the cache hid that
  verdict and kept forwarding the replaced flow on the old decision. If it
  is, A was accepted under the same rule, so the two tables are equal and
  the re-seed resolves A's egress. Foreign (fabric-zone) arrivals, which
  skip the route revalidation, never seed the cache.
- **Cost of a replacement.** One slow-path packet per cached flow per
  replacement that mints (a new incarnation or a changed input); an
  identical re-import costs none. Periodic replacements: primary liveness
  re-imports on the peer-synced side (adaptive scan, bounded to [1 s,
  10 s], `pkg/cluster/sync.go`), TUN-origin `UpsertLocal` refreshes
  (every 1 s for UDP, 5 s for TCP; no cache-backed rows), sibling
  replication at flow setup and on promotion. On a split-RG non-owner
  the liveness re-imports keep the persisted redirect and carry (#19191,
  above).

In-place rewriters do not move the token; each relies on another fence:

| Writer | Fence |
|---|---|
| `refresh_for_ha_transition` (RefreshOwnerRGS) | Keeps the installing table (`..decision`); re-resolves only from FIB + HA. RG-epoch bump for activated RGs and `rg_epochs[0]`, plus the per-hit live HA verdict. |
| `demote_owner_rg` + refresh (DemoteOwnerRGS) | Same, for demoted RGs. The origin flip lets a later import replace the row, which moves the token. |
| `promote_synced_with_origin` | Runs on the packet's own slow path before its seed, so the seed carries the promoted decision and the row's (unchanged) epoch. |
| `revalidate_forwarding_resolution_with_egress_zone` | Runs only when the row's forwarding generation is stale, i.e. after a config/FIB generation change that already fenced older entries. |
| `update_reverse_route_on_filter_hit` | The reverse row's own slow path, which re-seeds; the cache entry is keyed by logical ingress. |
| `rebind_policy_pair`, `rebind_zones_pair`, `rebind_forward_egress_zone` | Commit-time (`adopt_rotated_forwarding`, #8356 revalidation): config generation fence. |

Cells: `session/cache_incarnation_19173_tests.rs` (refusal before any
write; every new incarnation moves the epoch; in-place updates do not; the
accessor resolves like the probe for direct, reverse, reverse-translated
alias and wire keys; an ambiguous wire tuple binds no row and the probe
agrees; the no-row sentinel), `session/reimport_carry_19173_tests.rs` (an
identical re-import keeps the epoch, the slab slot and the epoch counter;
a zero wire id carries; non-forwarding differences carry; a table that
changes each compared input, one per row, mints every time; a local
re-install always mints), `afxdp/tests_flow_cache_incarnation_19173.rs`
(the issue's repro on the poll path for `UpsertSynced` and `UpsertLocal`;
the identical re-import control; ten in-place-updating hits stay hits),
`afxdp/tests_flow_cache_incarnation_19173_arm.rs` (the seed binds the
served row; a replaced hit is one no-record eviction and one replaced
count; the re-seed binds the replacing row; an identical `UpsertSynced` or
`UpsertLocal` re-import keeps the cache hit), and
`afxdp/poll_descriptor/flow_cache_hit_tests.rs`
`sessionless_seed_is_not_served_after_a_row_appears_19173` (a seed whose
key resolved no row is refused once a row appears). The re-import churn
measurement is `afxdp/tests_flow_cache_reimport_churn_19173.rs`.
Numbers and the writer analysis: `docs/log/19173.md`. #19191's carry:
`session/ha_resolution_carry_19191_tests.rs` (the carry keeps the
redirect, stamp, epoch and slot; every other resolution difference and
every non-resolution change mints and installs the import) and
`afxdp/tests_flow_cache_ha_resolution_carry_19191.rs` (the 64-flow
measurement as a cell with its true twin; activation before and after
RefreshOwnerRGS, an import after activation, demote and re-carry, a
generation change, a NAT change).

## Static input-filter revalidation stamp (#7212)

Junos firewall filters are stateless and evaluated on every packet, so a filter
attached or tightened after a session exists applies to that flow immediately.
The dataplane's session-hit fast path re-evaluated an interface INPUT filter only
when its verdict genuinely varies per packet (#1430 DSCP / #2362 per-packet L4),
so a purely STATIC address/protocol/port `then discard` added later was never
rechecked and the flow forwarded until it idled out (#5858, closed against
#7212).

`SessionEntry.filter_revalidated_gen` closes it. It records the
`ValidationState::config_generation` this direction's input-filter verdict was
last computed under:

* `SessionTable::filter_revalidation_gen` is the generation a verdict is judged
  AGAINST. `poll_binding_process_descriptor` publishes it once per pass from the
  SAME `ValidationState` the pass classifies packets with, so the stamp a
  session carries and the generation it is later compared to can never come from
  different publishes.
* EVERY install stamps `UNVALIDATED`, not that generation — forward, reverse
  companion and peer-synced import alike (`session/install.rs`, both sites), and
  `mark_filter_revalidated` is the field's only other writer. (An earlier
  revision of this line said `install` stamps the live generation. It does not,
  and never did; corrected in #8356 while adding the policy sibling below.)
* `upsert_synced` stamps `0`, which is never a live generation. A peer-synced
  session therefore revalidates against THIS node's filter state on the first
  packet it forwards after a promotion — the failover fence, obtained from the
  import default rather than from cross-node plumbing.

The key the stamp is read and written through is the entry's CANONICAL key, and
the poll path does not hold one: `ResolvedFlowSessionDecision::key` is
`ResolvedSessionKey::QueryKey` on a local session-table hit — the tuple the
packet carried. For most established hits that IS the entry's key, including an
ordinary source-NAT reply: the pair install stores the reverse companion under
`reverse_session_key(forward, nat)`, which is already the wire reply tuple, so
the reply resolves through the PRIMARY index. But `lookup_with_origin` also
resolves through the reverse-translated ALIAS index, and an entry reached that
way is stored under a DIFFERENT key than the one that found it — a
primary-index-only probe reports it fresh forever, never revalidates it, never
re-stamps it, and a teardown handed the wire tuple deletes nothing.

`stale_filter_revalidation_key` resolves the wire tuple the same two ways
`lookup_with_origin` does — the primary key WITH its stale-handle guard (a
`key_to_handle` hit whose stored key does not match is a reused slab slot and
must not fall through to the alias index, where a live alias entry for the same
tuple would resolve a DIFFERENT session), then the reverse-translated index with
its own `is_reverse` + round-trip validation — and answers the staleness
question in the SAME probe, so the established-hit path pays one hash rather
than three. The verdict then carries the resolved key rather than a bool, so the
teardown acts on the session that was judged.

Those are the only two indexes an established HIT resolves through.
`forward_wire_index` and `nat_reverse_index` are also reachable from
`lookup_session_across_scopes`, but both surface as
`ResolvedSessionKey::Canonical`, so they primary-probe cleanly.

A `None` from that probe covers two answers. Either the entry is already judged
under this `(generation, ingress)` — the common one — or this worker's table
holds no entry for the tuple, because the hit was served from the SHARED map
without a local install (the #2120 transient synced-hit path) or because a
reverse-NAT repair's install was refused at `max_sessions`. In those there is
nothing local to stamp or tear down; the transient window is bounded by
`maybe_promote_synced_session` installing the entry `UNVALIDATED`, and both are
tracked in #8114.

On an established-session HIT, `evaluate_input_filter_on_session_hit`
(`afxdp/poll_descriptor/filter.rs`) does ONE `iface_filter_v{4,6}_fast` lookup
and branches: a per-packet-varying filter keeps its per-packet re-evaluation;
if its current packet is denied by a flow-invariant terminal term and the
session is stale, the pair is revoked. A purely static filter is re-derived
only when the stamp is stale. The
re-derivation is side-effect free (`NonRoutingCountPolicy::Never` — no
`then count`, no `then log`, no policer meter), and only the ACCEPT exit
re-stamps. A DENY deliberately leaves the stamp stale: the caller revokes the
session, so normally there is no entry left to stamp, and if the teardown ever
failed to take, a stamped entry would say "already judged under the live
generation" and be FORWARDED for the rest of the generation under a filter that
denies it. Unstamped, the next packet re-derives the same DENY and drops — the
same failure, fail-closed instead of fail-open.

A session the filter still
PERMITS costs one term walk per config generation and is otherwise untouched —
critically including its NAT translation, since a purged-and-recreated permitted
SNAT flow reinstalls on a DIFFERENT translated port and breaks. Only on a DENY
does the ordinary counted evaluator run, so the one newly-denied packet is
counted, logged and rejected exactly once.

Why the stamp is per-ENTRY and not on `SessionMetadata`: it is node-local derived
state like `established` / `handshake_pending`, carried on no wire and not part
of session identity. Why there is no stored ingress ifindex: forward and reverse
are separate entries with separate stamps, and each revalidates against the
interface the packet in hand actually arrived on — an OBSERVATION, where the
forward half's `resolution.egress_ifindex` would be a PREDICTION of where the
reply lands that asymmetric routing can falsify (see "True ingress-interface
identity on the session (#4983)" above for why `ingress_ifindex` is `0` on the
reverse companion).

Revocation reuses `delete_terminal_filtered_session` (#5622): forward + reverse
deleted, source-NAT / NAT64 reservation released exactly once via the forward
entry, forward close delta emitted even when the reverse half hit the deny.
Both directions' keys go onto `WorkerScratch::scratch_filter_revoked_keys`, which
`worker/lifecycle.rs` drains under the `left`/`current`/`right` split borrow and
evicts from EVERY binding of this worker in the SAME tick — a session does not
carry the ingress ifindex the cache is keyed on, and the two directions of one
flow are routinely cached on different bindings. Sibling WORKERS evict on their
next tick through the `replicate_session_delete` -> `DeleteSynced` -> #6457 path
the teardown already queues; that is the same promptness the operator's own
`clear security flow session` has.

`config_generation` is a SUPERSET trigger — it advances on every commit, not
only on filter edits. (It does NOT advance on a `BumpFIBGeneration`: that path
assigns `validation.fib_generation` alone and republishes, reusing the same
forwarding `Arc` so the #1188 worker short-circuit still hits. An earlier
revision of this paragraph claimed it did, which over-stated the cost.) The
superset is deliberate: the
re-derivation can only DROP a session the current filter denies, so an extra
revalidation of a permitted flow is a no-op, and it is gated behind the single
fast-map lookup that only an interface with an input filter attached ever passes.
A generation bump already invalidates every flow-cache entry
(`FlowCacheStamp::config_generation`), so the packet that pays for the
revalidation is one already taking the session path.

Regression coverage: `session/filter_revalidation_7212_tests.rs` (stamp
lifecycle) and `afxdp/poll_descriptor/filter_revalidation_7212_tests.rs`
(verdict, side-effect freedom, the NAT-alias reverse half, the fragment purity
case, the DENY-exit fail-closed stamp, and the pinned permitted-SNAT case).

## Zone-policy revalidation stamp (#8356)

The stateless-filter argument above applies unchanged to ZONE POLICY, and until
#8356 the tree only made it for filters. A commit that narrowed an input FILTER
tore down the live flows it denied (#5858/#7212); a commit that narrowed ZONE
POLICY did not. #7323 closed on accepting that as a residual — a flow this
node's newer policy would deny, whose input filters permit it, surviving as a
session until it ends — with peer-synced imports the population where it bites
hardest, since they carry the PEER's verdict and the receiver never re-asked its
own.

`SessionEntry::policy_revalidated_gen` closes it, receiver-locally: no wire
field, no negotiation, no `ProtocolVersion` bump, so it also protects against an
OLD sender during a rolling upgrade. Cadence, side-effect freedom, the
PERMIT-only re-stamp and the `delete_terminal_filtered_session` revocation are
all exactly as described for the filter above. The peer-synced fence is the same
one and comes from the same place: `upsert_synced` stamps `0`, which is never
live, so an import re-derives against THIS node's policy on the first packet it
forwards after promotion.

Host-bound sessions are declined (#9563). A `LocalDelivery` resolution sets
`egress_ifindex` to the local interface, so the zone pair re-derived for such a
session is `from -> the local interface's own zone`. Host-inbound admission
never consulted that pair, and re-deriving it revoked host-bound sessions on
their owner's first ACK. Their authority is the host-inbound gate plus
`to-zone junos-host` policy, which the established-hit path re-evaluates on
every host-bound packet.

**Scope is EVERY session, not only peer-synced imports.** The narrow scope would
need a peer-synced marker on the entry, which does not exist; the broad one
needs nothing new and removes the asymmetry rather than preserving it.

THREE things deliberately do NOT mirror #7212, and the first is the one that
would take a box down:

* **The reverse pair is never adjudicated — but reverse HITS are (#9604).**
  #7212's stamp is per-DIRECTION and correctly so — a filter is a per-interface
  object and each direction is judged against the interface its packet actually
  arrived on. Copying that here is catastrophic. The reverse companion is built
  with SWAPPED zones (`afxdp/shared_ops/reverse_synth.rs`, `afxdp/poll_descriptor/mod.rs`),
  and this is a STATEFUL firewall: a reply is permitted because the session
  exists, not because a policy admits (to_zone -> from_zone). Re-derived
  per-direction it evaluates the reversed pair, matches nothing on any ordinary
  one-way policy set, hits the default deny and revokes — so every established
  session in the box would die on the first packet after ANY commit.
  Instead (#9604) a stale reverse hit resolves its FORWARD companion and
  re-asks for the FORWARD pair; the reverse entry itself contributes nothing to
  the verdict but its staleness and its nat. See item 1 in
  `afxdp/poll_descriptor/policy_revalidation.rs`.
* **GENERATION-ONLY stamp**, where `FilterRevalidationStamp` is keyed
  `(generation, logical ingress ifindex)`. This bullet used to say both zones
  "come from the ENTRY ... never from the interface a given packet arrived on".
  #9384 made the from-zone come from the arrival interface and the sentence was
  not re-checked; by then a packet from ANOTHER zone could re-derive the entry,
  revoking it on a deny and re-stamping it on a permit (#9519). The stamp is
  still generation-only, for a reason that now holds by construction: only an
  OWNER reaches the re-derivation (`afxdp/poll_descriptor/session_hit_authority.rs`),
  and an owner arrived in the entry's own zone. A stamped fabric arrival is an
  owner only when its validated stamp matches that zone; a foreign stamp takes
  the per-packet arrival-zone verdict, while unstamped overlay retains the
  #9519 exemption. The validated fabric stamp is carried separately from the
  new-flow RG-gated override: stamped session hits must still be judged by the
  peer's arrival zone even when that gate declines the stamp for a new flow.
  The flow-cache key omits the stamp, and HA validity alone is insufficient
  for reverse companions: they retain the forward owner's RG even when their
  cached reverse egress belongs to a locally active RG. #10670 therefore checks
  a stamped cache candidate against the live session ingress zone before lookup
  side effects; same-zone hits remain cacheable, while a foreign stamp falls
  through to this authority check without evicting the owner's descriptor.
  Every packet that reads or writes the policy stamp therefore judges from the
  same from-zone within a generation, so an ifindex in the key would only
  re-walk terms for a LAG member or ECMP path in that zone.
* **Side-effect freedom is a property of the CALL, not of the type signature.**
  This bullet used to call it structural, saying `evaluate_policy_result_with_icmp`
  "cannot count, log or meter by itself". That was false: the rule and default hit
  counters are atomics behind the shared reference, and every re-derivation
  recorded a phantom hit until #9385 moved it to
  `evaluate_policy_result_without_counting`, the policy sibling of the filter's
  `NonRoutingCountPolicy::Never`.

Two populations are DECLINED rather than adjudicated, both because the
derivation cannot honestly produce a verdict for them:

* **ICMP.** A zone policy can match ICMP type/code through an application term,
  so an ICMP verdict is a property of the PACKET, not of the flow — and this
  derivation is frame-independent, so it has no type to offer. Evaluating with
  none would fail to match a type-specific term and manufacture a DENY. The
  #7323 residual stays open for ICMP alone.
* **An egress interface that does not resolve at all** (`egress_ifindex == 0`:
  no route, or a peer-synced import for an inactive RG). That is a lookup
  failure, not a verdict. This bullet used to decline every egress ZONE of 0, on
  the claim that `ifindex_unambiguous_zone_id` is populated only for interfaces
  with a resolvable link-layer address. It is filled by `populate_interfaces` and
  is not conditioned on a link-layer address. #9513 narrowed the decline to the
  unresolved interface; a resolved interface in no zone is now EVALUATED and falls
  to the default policy, exactly as a new flow there would.

**What this does NOT cover.** `to_id` comes from the egress interface resolved
at install/import time, read through the LIVE zone ledger. A commit that moves
an interface BETWEEN ZONES is caught; a commit that changes a ROUTE so the flow
would now leave a DIFFERENT interface is NOT. Catching that needs a fresh
routing evaluation on the established-hit path, which is exactly what #2620
forbids — that path is the sole counter for its packet precisely because it
never calls the routing evaluator. #8356 does not re-open #2620.

Production operator signal: the helper publishes the cumulative
`policy_revoked_sessions_total` field in `ProcessStatus`, and the Go control
plane exports it as Prometheus
`xpf_userspace_policy_revoked_sessions_total`. It counts REVOKED SESSIONS,
not dropped packets, and is intentionally separate from the packet-counted
`Packets dropped` total. The debug-log-only `DBG` report also includes the
per-interval `policy_revoked_sessions` row when `debug-log` is enabled.
Its #9519 neighbour `foreign_authority_drops` counts PACKETS refused because
they hit a session from a zone that did not admit it and their own zone's
policy does not permit them; it revokes nothing. A non-zero value right after
a commit is the expected, intended reading — it is what the operator's
narrowed policy did.

With `security flow drop-foreign-session-hits` (#16044) the same counter also
counts foreign hits that their own zone's policy WOULD permit: the knob
removes the adjudicate-in-place permit arm, so every non-host-bound foreign
hit is dropped instead of being forwarded on the owner's entry, NAT and
egress. It is off by default (asymmetric / multi-homed arrivals keep
forwarding), drops only the packet (never revokes the session, emits no
POLICY_DENY event and credits no denying rule), and leaves host-bound hits
to the arrival zone's host-inbound / `junos-host` gate. Snapshot protocol
v70 fences a v69 helper that would ignore the knob and fail open.

Regression coverage: `session/policy_revalidation_8356_tests.rs` (stamp
lifecycle, generation-only keying, and the two stamps' mutual independence) and
`afxdp/tests_policy_revocation_8356.rs` (the verdict and the WIRING, driven
through the real poll body: revoke-on-narrowed-policy, the still-permitted
control, the reverse-companion trap against an ASYMMETRIC policy set, and the
unknown-zone decline).

## Per-session byte/packet accounting (#2501)

Each `SessionEntry` carries a `SessionCounters` (`fwd_packets`, `fwd_bytes`,
`rev_packets`, `rev_bytes`) — plain `u64`s, not atomics, because the
`SessionTable` is worker-owned and single-threaded (same precedent as
`create_drops`). Packet counters and the admitted packet time are updated on
the AF_XDP forwarding hot path:

- the flow-cache fast path (`poll_descriptor/flow_cache_hit.rs`) uses the fused
  `probe_hit_inner` accounting path; its undo snapshot restores packet time if
  a later output filter or policer drops the hit;
- the slow-path forward-build chokepoint (`poll_descriptor/mod.rs`, the
  `ForwardCandidate | FabricRedirect` branch) uses
  `SessionTable::account_packet_at(key, len, tcp_flags, dscp, packet_seen_ns)`
  after admission — the first packets before the cache warms, and any
  non-cacheable flow (NAT64/NPTv6).

The packet timestamp is independent of expiry's `last_seen_ns`, which HA and
GC maintenance may update without packet activity. The test-only
`account_packet` helper uses the row's current time for existing fixtures.
`probe_hit_inner` and `account_packet_at` derive direction from the resolved
entry, not `metadata.is_reverse` (always `false` on flow-cache entries because
they are built from a forward decision). Both paths fold both directions onto
the **single canonical forward entry**: a forward packet
keys directly to it (`fwd`); a reverse packet keys to the reverse entry,
whose `reverse_session_key(rev.key, nat)` recovers the forward tuple, and
the volume lands on the forward entry's `rev`. This keeps the
forward-only BPF-conntrack mirror and the forward-only SESSION_CLOSE
harvest complete without a cross-entry combine or any dependence on the
two entries' independent expiry ordering.

Cost: the dominant forward direction is one warm `key_to_handle` probe +
one `saturating_add`; the reverse direction pays one extra probe to hop
reverse→forward. No allocation, no atomic, no cross-core traffic.

Surfacing (no new wire field):

- `refresh_bpf_conntrack_last_seen` (afxdp/bpf_map, budgeted slice — see
  "Budgeted last_seen refresh" below) writes the counters into the BPF
  conntrack map value using per-direction monotonic `max` (`mirrored_counters`,
  #7919/#19318) plus a non-destructive read of sibling counters for locally
  authored forward rows, so `show security flow session` reports combined
  multi-worker biflow volume without alternating between `(fwd=N, rev=0)` and
  `(fwd=0, rev=M)` across split-RSS worker slices;
- the close `SessionDelta` snapshots the closing entry's counters AND harvests
  all sibling-worker counters and responder `observed_tcp_flags` from
  `SessionCounterRegistry` (`sibling_counters.rs`, #19318 — both retired
  replicas that expired earlier and still-live sibling slots when the authoring
  worker closes first, plus a residual harvest in `flush_session_deltas`), and
  `emit_session_close_rt_flow` writes the combined totals into the
  SESSION_CLOSE RT_FLOW frame's `[56:64]`/`[64:72]` (forward),
  `[112:120]`/`[120:128]` (reverse), and `[145]` (`tcpControlBits`) wire slots,
  so `RT_FLOW_SESSION_CLOSE` syslog, IPFIX RFC 5103 biflow reverse IEs, and
  top-talker aggregation carry full multi-worker volume without double-counting
  wire-seeded HA baselines or single-worker flows.

## Budgeted last_seen refresh (#5287)

`refresh_bpf_conntrack_last_seen` mirrors each forward session's `last_seen`,
`policy_id` and byte/packet counters into the BPF conntrack map so the Go
`IterateSessions` surfaces (CLI, gRPC, Prometheus) read accurate idle time and
volume. It does one BPF `lookup + update` per forward entry.

The refresh used to walk the WHOLE table in one uninterrupted pass. Near the
`DEFAULT_MAX_SESSIONS` (131072) cap that is tens of thousands of synchronous
kernel crossings executed between two RX/TX polls — a deterministic
per-interval latency spike on the low-latency worker core, exactly under the
high-session load where service and heartbeat stability matter (issue #5287).

It is now an **incremental, budgeted slice** driven by
`SessionTable::iter_with_idle_budgeted`:

- **Persistent cursor.** The cursor is a stable `entries` slab index (slab
  handles do not renumber across insert/remove — a removed slot goes vacant and
  is reused). The worker loop keeps it in `ct_refresh_cursor` and passes it back
  each slice, so the walk resumes exactly where it stopped.
- **Hard per-slice budget.** Each slice examines at most `CT_REFRESH_SLICE_BUDGET`
  (2048) slab slots — bounding BOTH the index scan and the per-entry syscalls,
  regardless of the occupied/vacant/forward/reverse mix. No allocation; the
  per-tick added cost is one integer compare plus one `saturating_sub` in the
  common between-cycles idle case.
- **Window-paced cycles.** The worker drives one slice per `CT_SLICE_INTERVAL_NS`
  (100ms) while a cycle is in flight, and paces successive full-table CYCLES to
  `CT_REFRESH_WINDOW_NS` (10s). A small or idle table is walked in one short
  slice per 10s — the steady-state syscall rate is unchanged from the old 10s
  full-table cadence, so the common case is not regressed.
- **Live-extent bound (#6297).** A cycle ends at the slab's live-extent
  high-watermark (`SessionTable::slot_high_watermark` = `1 + the highest slot
  index ever handed out`), NOT `entries.capacity()`. The slab never shrinks, so
  after a session-count spike drains, `capacity()` stays at the doubled peak and
  a capacity-bound walk would re-scan tens of thousands of now-vacant slots
  every cycle. The watermark is bumped on every insert (`insert_record`) and is
  never shrunk on removal. INVARIANT: it is always `>= 1 + every currently-
  occupied slot index`, so bounding the walk to it can never skip a live
  session's `last_seen` refresh (which would look idle and expire early). A
  slightly-high watermark after a drain only costs a few skipped vacant visits;
  a stale-LOW one would be a premature-expiry correctness bug, so the watermark
  only ever grows.

**Freshness/latency tradeoff.** At the 131072 default cap and 100ms cadence a
full cycle spans ~64 slices (~6.4s ≤ the 10s freshness window), so the whole
table is still refreshed within the window. If `max_sessions` is raised far
above the default a cycle stretches past 10s (freshness degrades gracefully),
but the per-slice cost stays hard-bounded at `CT_REFRESH_SLICE_BUDGET` — no
single loop tick ever walks the whole table again. Because a session installed
into an already-passed slot mid-cycle isn't re-visited until the next cycle,
freshness is best-effort diagnostic (the entry already gets `last_seen` stamped
at install via `publish_bpf_conntrack_entry`; the helper owns expiry (the Go conntrack GC is retired, #17155), so
a stale `last_seen` never causes premature expiry).

## Standby retention (#2120)

The Rust wheel now owns HA standby session retention — the contract the
eBPF Go-GC `IsLocalPrimary` gate used to enforce before the eBPF dataplane
was retired (#1373/#1476). Without it, the STANDBY node silently expired
long-lived peer-synced sessions whose idle timeout elapsed with no local
refresh, and the newly-promoted primary then dropped their return traffic
as a brand-new connection (#131, reintroduced by the eBPF→userspace
migration).

`expire_stale_entries_ha(now_ns, Some(ctx))` makes a three-way decision
for each idle-crossed entry before removing it (the plain
`expire_stale_entries(now_ns)` / `ha = None` path is standalone behavior —
every idle entry ages, exactly as before):

- **SELF-HEAL** (edge) — peer-synced (or a `SharedPromote` copy that was
  actually held while off-RG, `first_held_ns != 0`, #19065), this node now
  FORWARDS the entry's RG, but `seen_rg_epoch` predates the activation
  (`RefreshOwnerRGS` may not have landed). Re-stamp `last_seen_ns`, record the
  new epoch, re-bucket; fires once per activation, then the entry ages normally.
  `first_held_ns` is left UNTOUCHED so a flapping RG cannot reset the leak
  ceiling. An unheld `SharedPromote` copy (`first_held_ns == 0`) never
  self-heals on initial activation so idle restored copies still age after one
  window (+ `#19063` restore fence).
  The same edit, including recording the current epoch, is also applied
  outside the wheel by `restamp_lapsed_peer_synced` (#18550). It runs when a
  synced import lands on a peer-synced row that is ALREADY idle-crossed on the
  node that forwards its RG (`handle_upsert_synced`, `!allow_replace_local`:
  the owner RG is forwarding-active here, or the owner RG is 0 and any RG is).
  Without it the #16043 same-state anchor kept the row fail-closed at lookup
  until the wheel's next visit, up to 255 s for a held row. The epoch comes
  from the worker's `rg_epochs` through the table's `rg_epoch_reader` (wired
  in `worker_loop_setup`). Recording it spends the activation edge, so a
  revived row that the flow has abandoned ages after one window instead of
  being self-healed a second time. Rows still within their window, the
  standby, and local rows are untouched.
- **HOLD** — this node does NOT forward the entry (standby / demotion
  window) and it is peer-synced, `SharedPromote` (#19065: synced-derived,
  cluster-only, including fabric-promoted `fabric_ingress = true` copies so
  off-RG restored copies never bypass HOLD on split-RG or whole-node standby),
  or this node forwards something (`peer_synced || is_shared_promote || node_active`,
  the "in a cluster" guard that excludes a standalone node). Only peer-synced
  `fabric_ingress` rows bypass HOLD (`fabric_ingress && peer_synced`, #19065),
  so pre-demote `ForwardFlow` / local `fabric_ingress` rows are held too. Held
  unless held past the stale-synced ceiling. `ReapStaleSynced` reaps locally
  without emitting HA or RT_FLOW Close deltas (#19065).
- **AGE** — normal removal: active-node-owned, standalone, peer-synced
  `fabric_ingress`, or a held entry past the ceiling (`ReapStaleSynced`, silent).

Held entries are rechecked on the far edge of the timer-wheel window
(255 seconds), not on each worker tick. Each next recheck is aligned to
`first_held_ns` and capped at the original stale-synced deadline. The wheel
processes that target on the following GC pass, preserving the gate's strict
`>` ceiling check. Same-ID snapshot imports preserve the pending hint only while
its scheduling inputs, including `first_held_ns`, are unchanged. Timeout/close
updates and primary-liveness anchor renewals invalidate the hint and schedule
an ordinary check before another context-aware HOLD recheck.

The HOLD keys on FORWARDING, not origin, so a still-`ForwardFlow`
demotion-window entry (the demote flip not yet applied) is held too.
`owner_rg_id <= 0` (fabric / unresolved-owner reverse) uses the
node-level `rg_epochs[0]` activation edge so the self-heal fires for
those entries.

`seen_rg_epoch` changes ONLY on install/refresh (→ 0) and SELF-HEAL
(→ current epoch). The HOLD branch does **not** stamp it. This is
load-bearing: the worker reads the HA map and `rg_epochs` as two separate
loads, so a HOLD can observe an OLD (inactive) map with a NEW (already
bumped) epoch. If HOLD stamped that new epoch, the next pass — which sees
the new ACTIVE map with the same epoch — would find
`current_epoch == seen_rg_epoch` and SKIP the self-heal, aging the synced
session. Leaving `seen_rg_epoch` at its install/refresh value guarantees
the first forwarding pass after any epoch-bumping activation fires the
self-heal; the self-heal arm then records the epoch, so it does not
re-fire perpetually.

The **stale-synced ceiling** is
`min(STALE_SYNCED_CEILING_MULT × expires_after_ns,
STALE_SYNCED_CEILING_ABS_NS)` (MULT = 3, ABS ≈ 7 days), measured from
`first_held_ns`. A negotiated primary-liveness refresh for a still-live
owner-RG session deliberately re-anchors this timestamp; ordinary same-id
snapshot re-imports and local HOLD re-bucketing do not. For capable peers, a
live long-inactivity-timeout session is therefore retained while refreshes
continue, and a lost-primary-delete entry is reaped relative to the last
refresh once they stop. A peer that does not advertise primary-liveness support
retains the legacy first-HOLD-relative behavior. The ceiling bounds lost
primary deletes, and `first_held_ns`-based so self-heal re-stamps on a flapping
RG cannot reset the clock.

The command-landed `RefreshOwnerRGS` activation scan
(`afxdp/session_glue/commands/refresh_owner_rgs.rs::handle_refresh_owner_rgs`)
enforces the same invariant from the write side: `refresh_for_ha_transition`
(which clears `first_held_ns` / `seen_rg_epoch` and re-stamps `last_seen_ns`)
runs ONLY for a session whose refreshed disposition is forwarding
(`!= HAInactive`), mirroring the demote path. Activating one RG therefore never
resets the HOLD clock of an unrelated split-RG session that re-resolves to
`HAInactive` (#5152).

The HA-forwarding predicate (`HAGroupRuntime::is_forwarding_active`, which
includes the watchdog lease and so fails CLOSED — a node that lost cluster
state reads inactive → holds) lives on the `afxdp` side and is handed in
as `ExpireHaContext` closures (`forwards_rg`, `epoch_of`, `node_active`)
so the afxdp-private HA types never leak into `crate::session`. The
context is built in `afxdp/worker/loop_body/mod.rs` right before the
expire call.

The self-heal edge is made airtight by the **epoch-before-publish
ordering** in `afxdp/ha/state.rs::update_ha_state`: `rg_epochs` for every
activated/demoted RG (and the node-level `rg_epochs[0]` on any activation)
is bumped BEFORE `rg_runtime.store`, so a worker that observes the active
`rg_runtime` always observes the bumped epoch (never new-rg + old-epoch).

`WheelPopStats` exposes `held_standby`, `reaped_stale_synced`,
`healed_on_promote`, and `aged_owner_rg_zero_active_node` (the last makes
the known active/active `owner_rg_id == 0` under-retention residual
observable — a `==0` entry for a standby RG path on an otherwise-active
node ages and is re-derived on promotion via the reverse-synced prewarm).

### Restored `SharedPromote` copies: the restore fence (#19063)

**The problem.** At RG activation the prewarm
(`afxdp/shared_ops/owner_rg.rs::prewarm_reverse_synced_sessions_for_owner_rgs`)
restores a locally promoted row as `SharedPromote` on EVERY live worker
(#15950). Only the worker the flow's packets land on refreshes its copy. The
other copies AGE one window after the activation re-stamp.
- Before #19063 each idle copy emitted its own expiry Close.
- A Close carries the KEY-keyed shared removal, the sibling `DeleteSynced`
  fan-out and the HA delete. So a non-serving copy tore down the serving
  worker's live row: on udp, live pings were closed "idle Timeout".

**The fence** (`SessionTable::promote_fence_step`, expire.rs).
- **Where it runs:** on an expiring FORWARD `SharedPromote` row, on a node
  that forwards the row's owner RG, after every existing keep-alive arm
  (#18722 for TCP). Off the RG the standby arms govern (#19065 closed their
  fabric-ingress, whole-node-standby, and stale-ceiling Close bypasses).
- **Where it does not run: a copy that saw RST or both FINs.** That copy
  observed the terminal event itself, so its Close is the legitimate one.
  It keeps the #10885/#14935 FIXED fuse (RST 2 s, TIME_WAIT) and takes
  master's AGE + Close. Fold cycle 2 (R14 S2 on 695c270b4d): the fence's
  hold had delayed a RST'd copy's Close from 2 s to 18 s. Idle copies on
  other workers never saw the terminal packet, so they stay fenced.
- **Its rules, in order:**

| order | condition | result |
|---|---|---|
| 1 | this copy served inside its window, in either direction (`packet_counts_and_last_packet_seen_for`: the newer of the forward copy's and its reverse half's packet time) | keep, re-stamped to that time. First, so no shared-row state can override local service. |
| 2 | no shared primary row under exactly this key, or it names another session id | ordinary AGE + expiry Close (master's path) |
| 3 | any worker of this node served THIS incarnation inside the window (`max(SyncedSessionEntry::last_served_ns, LiveServedRegistry::read_for_incarnation)` — #19046 ties serving evidence directly to packet admission) | keep, re-stamped to that time |
| 4 | otherwise, no valid hold | hold for `fence_evidence_cadence_ns` + one GC interval (about 14 s at the default slab) |
| 5 | the hold has not ended | defer to its end |
| 6 | the hold ended, and the evidence (`last_served_ns` included) changed | hold again on the new evidence |
| 7 | the hold ended, and the evidence is unchanged | ordinary AGE + expiry Close (master's path) |

- **A hold's anchor.** A hold is valid only while the row still carries the
  `last_seen_ns` it was armed under. Any re-stamp voids it: a keep-alive, an
  HA-transition refresh, SELF-HEAL, a demotion or an import replace. A copy
  that crosses again therefore gets a FULL hold, never an expired inherited
  one. Holds are dropped with the row in `remove_entry`.
- **What the fence never does.** There is no Silent outcome, no claim and no
  designation. Every copy that reaches a Close emits it, as on master.

**Node-wide service evidence, bound to the incarnation.**
- **Two production publishers**, both in the ct-slice evidence leg
  (`afxdp/worker/loop_body/ct_slice.rs`), over the same slot range:
  - `ct_slice_forward_pairs` carries every non-closing forward pair, with
    counters (the stage/count restamp);
  - `ct_slice_last_served_extras` carries, for `last_served_ns` ONLY, two
    kinds of service the first one skips (fold cycle 1, reviews of
    9a599d0900):
    - a single-FIN half-close (closing, not RST, not both FINs), whose
      non-FINed direction keeps flowing (Codex P1);
    - a reverse row whose forward half is not in that worker's table (R7
      F1). Its id is the forward's (#18718), so it stamps the shared
      FORWARD row. Fold cycle 2 (Codex F2 / R7-2 / R14 S1 on 695c270b4d):
      the same terminal filter as the forward arm applies, so a reverse
      row that saw RST or both FINs publishes nothing. The probe for the
      absent forward is quiet (`entry_by_key_quiet`): it is not a
      packet-path lookup miss, so the #7919 `lookup_miss_no_handle`
      counter does not move (Codex F3 / R7-3).

    Counters, stages and the #18742 sibling recency do not move for these,
    so neither the handshake promotion nor the RST/TIME_WAIT refresh policy
    widens.
- **The companion's reverse time, by key** (fold cycle 2: R7's
  key-consistency rule, replacing cycle 1's id-or-install-order rule). The
  pair's packet time for forward `K` takes the time of the row at K's
  derived reverse key `R` only when that row is a reverse half whose OWN
  forward key, derived from its own NAT decision, is `K`
  (`reverse_session_key(R, its nat) == K`).
  - **Why the key.** `R` is the complete post-NAT 5-tuple of K's replies. A
    reverse row at `R` whose own forward is `K` forwards exactly those
    replies, whatever its session id or install order: ids and incarnations
    never appear on the wire. `account_packet` already credits a reverse hit
    to `reverse_session_key(R, nat)` by key alone, and the fence counts that
    counter change as evidence.
  - **Excluded:** a reverse row at `R` whose own forward key is another
    session's, after NAT tuple reuse. Its replies are that other flow's.
  - **Included,** whatever the ids: the fresh-id import companion (a wire
    id of 0 allocates a fresh id per half), and a companion installed
    before its forward.
  - **Why not install order (cycle 1).** `install_epoch` is NOT write-once
    for imports: `upsert_synced_with_origin` re-takes a fresh epoch on
    every accepted upsert, a same-id resend included (`install.rs`). The
    order was a proxy for identity; the key is the identity the wire
    carries.
  - **Disputed premise, recorded.** Codex (P2a on 9a599d0900, F1 on
    695c270b4d) treats a reply served through an older incarnation A's
    reverse row at B's derived key as foreign to B. R7 measured otherwise
    on 695c270b4d: that traffic is B's tuple's reply traffic, the counter
    channel already credits it to B, and the end-to-end outcome of a
    reply-only stream over the mixed pair is unchanged with the timestamp
    rule removed. This change follows R7.
  - **Residual:** TCP stragglers of an old connection after its 5-tuple is
    reused arrive on the same `R`. The wire cannot tell them apart, as for
    `account_packet`. They stop after about 2MSL.
- **Who stamps it.** `last_served_ns` is fed by two complementary writers:
  - **Packet admission (#19046, `session/live_served.rs`):** every tracked
    `SharedPromote` forward incarnation `(forward_key, session_id)` (non-zero id)
    owns one `Arc<LiveServedClock>` (`AtomicU64`) in
    `SharedSessionOwnerRgIndexes::live_served_clocks` (maintained as a leaf
    lock under `shared_sessions` on publish/remove/clear). Worker
    `SessionTable`s cache `Option<LiveServedSlot>` in a slab-handle-indexed
    side vector (`live_served_slots`) — zero `SessionEntry` growth (pinned at
    648 B by `#18722`), zero extra `SessionKey` hashes on `#18533` established
    cache hits, zero hot-path locks. Non-terminal packet admission (slow-path
    `account_packet_at` and flow-cache `probe_hit_inner` / admitted
    `emit_probe_hit_state_update`; dropped/rolled-back hits and terminal
    RST/TIME_WAIT rows do not stamp) compares `now_ns - last_stamped_ns` in
    worker-private memory and performs at most one `fetch_max(..., Release)`
    per `LIVE_SERVED_THROTTLE_NS` (250 ms) per flow, and always immediately on
    the first admitted packet (`last_stamped_ns == 0`). `shared_row_identity`
    merges `entry.last_served_ns.max(live_served_ns)` (`Acquire`). Because the
    restore fence's minimum hold is `fence_evidence_cadence_ns +
    SESSION_GC_INTERVAL_NS` (>= 1 s, ~14 s in production) > 250 ms and a hold
    only closes when `hold.seen == shared` (any raise in `last_served_ns`
    forces `KeepAlive` or a fresh `Defer`, even when `window < hold`), a packet
    admitted during a hold prevents `Close` immediately and any packet
    throttled before a hold (`t_pkt < t_pub + 250 ms`) has already aged past
    `window` before the hold can end.
  - **ct-slice restamp (#19063 backstop):** every worker's ct-slice restamp,
    the minting worker included, through both
    `restamp_shared_packet_counts_batch` and the single-pair
    `restamp_shared_packet_counts` (plus `ct_slice_last_served_extras`).
- **What a restamp carries:** the source copy's either-direction packet
  time, the same pair max as above, and its session id.
- **Reverse service** reaches it through that packet TIME. The counter fold
  in `account_packet` alone does not carry it.
- **The identity fence.** A writer raises it only on a row whose
  `session_id` equals the source id, the forward row or its reverse
  companion (which adopts the forward's id, #18718). A delayed restamp of an
  old incarnation therefore cannot keep its replacement alive.
- **Publication.** Republication keeps the larger value only when both ids
  are equal and NONZERO. An unknown id (0) is not "the same", so it cannot
  bridge A's service into a different B (Codex P2b). A new incarnation
  starts from its own.
- **Unchanged:** counters and `sibling_last_seen_ns` keep their #18742
  meaning.

**Cost.**
- **Shared-row reads:** one under the shared-map lock when a copy crosses,
  one at hold end, plus one per evidence change. A held copy is re-bucketed
  to its hold end, not re-checked each GC interval.
- **Memory:**
  - the shared map gains 8 bytes per entry;
  - `promote_fence_holds` is per worker, bounded by its held restored
    copies.
- **Steady state:** no per-tick shared store.

**Guarantees (node-local).**
- **No live close on this node.** A restored copy does not close an
  incarnation that a worker of this node served, in either direction,
  within the copy's window. **#19046 (closed):** tying serving evidence to
  packet admission via the per-incarnation `LiveServedClock` closes the
  publication-lag window completely — a single packet admitted on another
  worker right before hold end is visible immediately even if that worker's
  ct-slice restamp lags behind the hold. Remaining exceptions:
  - **The shared primary row is absent, or names another session**
    (Codex review of 9a599d0900, P2c). Cross-worker protection needs a
    discoverable primary shared row for THIS incarnation at the decision.
    Rule 2 closes the idle copy at once, with no hold: it cannot see another
    worker's service of A. Even when F1 suppresses the HA leg, because the
    exact key now holds B, the RT_FLOW Close of A is still emitted while
    another worker serves A. Timely publication does not prevent it.
  - **#19047** (a parked Close's tuple re-materializes).
  - The same-key/same-id restart collision (above).
- **Off-RG copies (#19065).** Off-RG copies are held by the `#2120`/`#19065`
  standby gate (including fabric-promoted copies, pre-demote `fabric_ingress`
  local rows, and whole-node standby) and emit zero HA or RT_FLOW Closes while
  this node does not forward the RG (including at the `ReapStaleSynced`
  ceiling).
- **RT_FLOW close of an idle restored session (#19068).**
  - Bounded 64-way cache-padded `RtFlowCloseClaims` on
    `SharedSessionOwnerRgIndexes` (1024 recent closed `session_id`s per shard
    = 65,536 node-wide, lazy-allocated, retained across `ClearSessions`) gates
    all three `emit_session_close_rt_flow` call sites (worker delta flush,
    unmaterialized clear/policy-delete, `SharedSessionSweeper`) strictly after
    all permit/requeue/standby guards.
  - Emits **exactly once** per non-zero `session_id` across concurrent worker
    expiries, RST + sibling expiry, and worker-expiry vs `clear_mirror` /
    `delete_policy_batch` / sweeper races. Strictly RT_FLOW-only: never alters
    HA delete authority or delivery guarantees.
  - Forward-resume replacement over a held or idle-crossed forward
    `SharedPromote` copy (G1-lite in `install.rs`) harvests counters and pushes
    `Close(prev)` before `Open(B)` so `prev`'s RT_FLOW record is emitted once
    while `ha_superseded` suppresses HA Close and leaves `B` untouched.
- **Remaining record losses, stated.**
  - **An RG move inside a hold.** The held copy becomes standby state and is
    replaced by the new owner's re-import. The new owner's import ages
    silently, so neither node emits A's record.
  - **No surviving emitting copy:** the prewarm reached no worker, every
    copy-holding worker died, or every copy was demoted. Shared state
    lingers until resync or restart, as on master.
- **HA delete authority is unchanged.** It is the Go sender gate (primary
  for `owner_rg > 0`). The fence and `#19068` add no HA delete suppression
  beyond `#19026`: every Close `expire` emits still runs HA delivery unchanged.

**Cells.** `afxdp/worker/loop_body/restore_fence_19063_tests.rs`,
`afxdp/worker/loop_body/restore_fence_19046_tests.rs`, and
`afxdp/worker/loop_body/rt_flow_close_exactly_once_19068_tests.rs`. Both former
residual cells (`evidence_published_after_the_hold_still_keeps_the_session_19063`
under `#19046` and `a_forward_resume_over_a_held_single_copy_keeps_the_old_record_19063`
under `#19068`) are enabled and passing.

## "Current sessions" gauge accounting (#2428)

The `session_creates` / `session_expires` BindingLiveState counters feed
the Go-side `show security flow statistics` "Current sessions" gauge,
which Go derives as `dataplane.CurrentSessions(session_creates,
session_expires)` — a **local-forwarding** gauge.

`SessionOrigin` has **8 variants**. `session_creates` is incremented ONLY
on the four local poll-descriptor install paths —
`SessionOrigin::{ForwardFlow, ReverseFlow, LocalMiss, MissingNeighborSeed}`.
The other four are **synced-derived and never create-counted**:

- `SyncImport` / `SharedMaterialize` / `WorkerLocalImport` — installed via
  the HA sync path (`upsert_synced_with_origin` /
  `WorkerCommand::UpsertLocal`);
- `SharedPromote` — a re-tag of an already-synced (uncounted) entry by
  `maybe_promote_synced_session` (`session_glue/promote.rs`), whose
  `promote_synced_with_origin` install does NOT touch `session_creates`.
  Note `is_peer_synced()` returns **false** for `SharedPromote`, so it must
  be excluded by name, not via `is_peer_synced()`. `afxdp/shared_ops/owner_rg.rs` already
  groups `SharedPromote` with the peer-synced set for the wire-alias
  contract — this counter is consistent with that.

The expire pass therefore must count **only the four create-counted
locals** in `session_expires`, otherwise a node that reaps synced or
promoted sessions (the standby always; any node post-failover for
`SharedPromote`) drives `session_expires` past `session_creates`, wrapping
the unsigned Go subtraction to ~1.8e19. `worker_loop`'s
`count_local_session_expiries` does this with an **exhaustive `match` (no
wildcard)** over all 8 variants — so a future 9th variant forces a
compile-time decision instead of silently defaulting to "counted" — before
the `fetch_add`. The standby thus reports `Current sessions: 0`. The
Go-side `CurrentSessions` saturating floor (clamp at 0) is the
defense-in-depth backstop against any future imbalance.

### Metric-semantics note (#2428)

`session_expires` is the SAME counter the Go control plane reads as
`dataplane.GlobalCtrSessionsClosed` (mapped 1:1 from `cur.sessionExpires`
in `pkg/dataplane/userspace/manager_counters.go`). That global counter feeds the
exported `sessions_closed` surfaces — `pkg/api/stats.go`,
`pkg/api/metrics_counters.go` (`xpf_sessions_closed_total` Prometheus
metric), and `pkg/grpcapi/server_show_status.go`. So after this fix
`sessions_closed` (like `sessions_created`) means **LOCAL sessions
closed** — it excludes peer-synced / promoted reaps, matching
`sessions_created` which never counted those installs. This is a
deliberate semantics tightening, not a regression: the two counters are
now consistently local-only, so their difference (the "Current sessions"
gauge) is a coherent local-forwarding metric on every node.

## Punt-seed directory (#18562)

A #7770 punt seed is worker-local: it is never published to the shared
maps, never HA-exported and emits no deltas. During an RG split the first
ICMP error for a NEW punted flow comes back over the fabric and RSS lands it
on any worker, usually not the seed's; before the WAN owner's HA import
arrives, that worker's matcher found nothing and the error was default-denied
`wan -> lan`. Every worker's table therefore mirrors its forward
`FabricPuntSeed` rows into the node's ONE `PuntSeedDirectory`
(`SharedSessionOwnerRgIndexes::punt_seeds`, wired in `worker_loop`), and the
matcher reads it.

The row is a snapshot, so its contract is lifecycle, held at the table's own
choke points rather than at call sites:

| event | site | effect |
|---|---|---|
| a forward `FabricPuntSeed` record enters the slab | `insert_record` | publish `(key -> decision, metadata, session_id, table token, deadline)` |
| any removal (expire / delete / replace / take_synced_local) | `remove_entry` (the sole removal sink) | retire iff the row is still this table's incarnation |
| an in-place rewrite of the seed's decision or metadata | `refresh_in_place`, `revalidate_forwarding_resolution_with_egress_zone`, `rebind_forward_egress_zone`, `rebind_policy_pair`, `rebind_zones_pair` (via `retire_punt_seed_row_before_rewrite`) | retire (fail closed; never re-published) |
| the table is moved to another directory or dropped | `set_punt_seed_directory` / `Drop` | retire every row of this table |

(`update_reverse_route_on_filter_hit` writes reverse entries only; a row is
never a reverse entry.) A row stops matching at the EARLIER of the seed's idle
deadline as installed and `PUNT_SEED_ROW_TTL_NS` (2 s) after install: it only
bridges the gap until the WAN owner's HA import lands in the shared maps, and a
seed kept alive by traffic outlives its row, never the reverse.

Cost (#18562 review): publish runs on a worker's punted new-flow path, so the
work under a shard lock is bounded PER CALL. The directory is 32 shards by
seeded key hash. Expiry is a per-shard FIFO of `(deadline, key, incarnation)`.
One call pops at most `MAINTAIN_BUDGET` (32) slots, expired or stale; a retire
removes the row and leaves its slot to be dropped when it reaches the front.
A queue at `QUEUE_CAP` (2x the shard cap) refuses further publishes instead of
being compacted in one pass. A full shard refuses with no scan, and publish
takes its shard with `try_lock`, so a worker never waits on the directory
(`retire` and `probe` do wait, behind at most one bounded call).
A shard reserves its table on its first publish for TWICE its 1024-row live
cap, and never admits more live rows than half that table's item capacity
(derived from `capacity()` at reservation). Above half, churn that leaves
tombstones makes hashbrown RESIZE the table under the lock (review seat L r3:
339-383 us once per shard); at or below half it can only rehash in place, and
at ~29% load it practically never does (bench: 0 rehashes in 100k churn
publishes; the 1024-reserve / 896-live alternative kept a recurring ~50 us
in-place rehash and ~28.7k rows). So 32768 live rows node-wide, which with
the 2 s bridge TTL sustains ~16k new punted flows/s before a shard refuses.
Memory: ~1.43 MiB of address space per used shard (4096 hashbrown buckets of
a 52 B key + 256 B `PuntSeedRow`, plus a 2048-slot queue), ~46 MiB if all 32
are used, close to
fully resident once a shard holds a few hundred randomly placed rows, and kept
for the life of the helper process. A bounded residual: slots are reclaimed
only from the queue front, so more than 2048 publishes into ONE shard within a
TTL with nearly all retired behind a long-lived live front (~32k/s node-wide)
fill that shard's queue and further publishes there are refused until the
front expires (at most 2 s). A refused
or skipped publish only means that seed's cross-worker errors keep the
pre-#18562 verdict; both are counted and exposed in helper status
(`punt_seed_directory_full_total`, `punt_seed_directory_contended_total`, beside
the `punt_seed_directory_rows` gauge, which includes expired rows not yet
reclaimed). Nothing materializes, promotes, exports, sweeps or replicates from the
directory, and no data packet reads it. Cells:
`punt_seed_directory_18562_tests.rs` (lifecycle per writer, fence, deadline,
and the work-counted O(1) bounds) and
`worker_loop_wires_its_table_to_the_node_punt_seed_directory_18562` (the real
worker construction).

## A punt seed is not authority (#18620)

A #7770 `FabricPuntSeed` records a flow whose egress RG the PEER owned when
its first packet arrived. It is NAT-free and fabric-redirects, and the peer
adjudicated and translated the flow. Two rules follow, and both are keyed on
the seed's own origin:

- **Retired once this node forwards its egress.**
  `retire_fabric_punt_seed_if_owner_active` (afxdp/session_glue/resolve.rs)
  runs when a slow-path lookup hits this worker's forward seed. That is gated
  on the origin the lookup already returns, so no other packet pays anything.
  - The seed is retired when a fresh FIB resolution of the flow names a real
    local egress (ForwardCandidate, or MissingNeighbor while its neighbor
    resolves) whose RG is forwarding-active here. The seed's stamp is not
    consulted: the already-redirected arm stamps none, and a stamp says where
    the flow went, not where it goes now. A FIB that still withholds the egress
    (cluster-terminal) or cannot route the flow (#10507's NoRoute retention)
    keeps the seed.
  - It removes the steering row and the conntrack mirror as for any removed
    session. Removal goes through `delete`, the Terminal sink, which also
    retires the #18562 directory row and emits no delta.
  - The row removed is the hit's CANONICAL key. A seed that an HA-transition
    refresh gave a translation can be hit through its forward-wire alias, and
    deleting the packet's (alias) key there would leave the seed and drop
    another tuple's steering row.
  - The caller then looks again. The packet resolves against the node's synced
    session, if the shared maps hold one, or takes the ordinary miss path,
    which adjudicates policy and NAT afresh as the owner.
  - The seed's recorded permit goes with it. #10507 Cell 7a now proves its
    property through that miss path: the post-activation ACK is a SYN-first
    drop, and the next SYN is denied by live policy.
  - Why: a seed that survives to that point shadows the flow. Every forward
    packet hits it first and leaves NAT-free toward a peer that no longer
    forwards the RG, and that traffic keeps the seed from ever idling out. On
    loss this was the persistent half of #18620, with ping and iperf outages
    of 18-515 s until the RG moved away again.
- **It yields to the peer.** `SessionOrigin::yields_to_peer` is
  `is_peer_synced() || FabricPuntSeed`. A peer import or a peer delete of the
  key replaces the seed even where the egress RG is locally active: the
  worker install guard in `upsert_synced_with_origin`, and the #9048/#9714
  delete guard in `handle_delete_synced`.
  - Authored rows (ForwardFlow, LocalMiss, SharedPromote, ...) and the
    owner-minted `MissingNeighborSeed` keep `peer_delete_refused_local_owned`.
    On the owner they ARE the authority.
  - The coordinator-side guards read shared-map rows. A seed is never in the
    shared maps, so they are unchanged.

A seed whose egress RG is still the peer's (the split it was minted for) is
untouched by both rules. Cells: `afxdp/tests_punt_seed_shadow_18620.rs`.

Residual (review of #18638): retirement is LAZY. It happens at the flow's next
forward hit, not at the RG activation.
- In between, an embedded ICMP error quoting the punted flow can still match
  the seed: through the worker's table, or, for a fabric-ingress error,
  through its #18562 directory row, which expires at most
  `PUNT_SEED_ROW_TTL_NS` (2 s) after the seed was minted.
- Such an error is delivered toward the LAN host as it would have been
  mid-split. No data packet is admitted this way. The error belongs to a flow
  this node ingressed and its own policy permitted.
- Reply-direction data packets are not covered by this residual: the #10507
  fence still revokes them on activation (seat V probe:
  `session_hit=1 revoked=1 tx=0`).

## Corruption contract (#1855)

A `key_to_handle` mapping that points at a vacant or reused slab slot is
impossible-by-construction: installs pair the map insert with a freshly
allocated slab handle, and every removal funnels through `remove_entry`'s
#964 eager-cleanup (map remove first, all secondary indices value-guarded,
`no_index_points_at` debug scan before the slot is freed). The guard arms
in `update_session`, `refresh_for_ha_transition`, and `remove_entry`
therefore follow one contract:

- **debug builds**: `debug_assert!` fires — a loud logic-bug detector
  (the `*_asserts_in_debug` tests in `tests.rs` document each arm);
- **release builds**: tolerate and return `false`/`None` without touching
  the session occupying the reused slot (the
  `*_returns_false_no_panic` tests, compiled only under
  `cfg(not(debug_assertions))`, run via `cargo test --release`).

No counter/log on these arms: they are unreachable absent a logic bug,
and `update_session` is the per-packet refresh path (an unthrottled log
would flood under a real bug). Decision record:
`docs/research/1855-inplace-contract/plan.md`.

## Admission / transaction boundary (#1861)

`install_with_protocol_with_origin` refuses an install when
`len() >= max_sessions` (131,072 per worker table) — the ONLY install
failure mode. The new-flow path in `poll_descriptor` installs a
forward+reverse pair, and pre-#1861 the two halves were independent:
at cap, a refused forward still forwarded (and flow-cached) the trigger
packet on a rolled-back SNAT decision, and a refused reverse left a
one-sided forward session.

The transaction boundary is a preflight. The packet path calls
`can_admit_new_flow(needed, protocol, tcp_flags)`, which keeps
`can_admit(needed)` as the hard-cap check and, at the fixed 90%-of-cap
watermark, may shed local unreplied sessions (any protocol) before
rechecking capacity for a qualifying new flow (TCP: initial SYN only).
Established/replied and peer-owned sessions are never pressure victims
(#16019: the victim budget is keyed on never-replied state, not on the
claimed source, so rotating spoofed sources cannot mint fresh quota).
This rule is independent of the configured flow aging values, which
remain unwired.

Because the table is single-writer (`&mut`, worker thread; GC and worker
commands run between poll phases, never mid-descriptor), a passing capacity
preflight makes subsequent installs capacity-infallible — no local-table
reservation or rollback machinery is needed. When it selected pressure
victims, admission must also pass the shared teardown's all-key tuple-lease
gate before installing. `can_admit` is deliberately conservative: it charges
a full slot per entry even when the key already exists, matching the install's
own cap check (which also refuses replacements at cap), so the preflight can
never pass where the install would fail. On refusal the caller drops the
trigger packet (Junos parity), rolls back the SNAT allocation, and counts via
`note_admission_refused`.

Pressure victims use one cold teardown helper across packet admission and the
deferred-GC retry. It acquires one lease for every victim tuple, rechecks
shared reply evidence under the lease, fences shared-row removal by
incarnation, and cleans up coordinator/BPF/DNAT/flow-cache/NAT state before
replicating deletes. A contended lease re-defers the full victim set; admission
sites refuse the incoming install until a retry can clean it up. Cache
invalidation covers every worker binding because `SessionKey` omits ingress
ifindex. On a shared-row decline, preserve the established local-row probe
before NAT release. MissingNeighbor's copy omitted that probe, but issue
analysis found that difference behaviorally equivalent because pressure
shedding removes both local rows.

Counters (all plain worker-owned u64s like `create_drops`, exported
since #1861 via the worker-runtime status path as
`xpf_userspace[_worker]_session_*_total`):

- `create_drops` — at-cap refusals from the install itself (repair,
  seed, fabric-return, LocalMiss sites);
- `admission_refused` — preflight refusals (one per refused flow);
- `install_partial` — post-preflight residuals, expected 0 forever
  (the call sites pair the count with `debug_assert!` per the #1855
  contract above).

#### By-key lookup misses (#7919)

`record_by_key` / `record_by_key_mut` are the resolvers behind
`touch_if_stale` and `account_packet`, and both bail **silently** on a
miss. A flow whose key does not resolve is therefore neither accounted
nor keepalive-touched, and nothing says so — which is the measured shape
of #7919: `show security flow session` reporting `Pkts: 0, Bytes: 0` for
a live transit flow while a sibling flow on the same box accounts
perfectly, every frozen row carrying `idle ≈ age` because `last_seen`
never moved either.

Three `AtomicU64` counters (atomic, unlike their plain-`u64` siblings,
because `record_by_key` takes `&self`) split the miss by cause, exported
per worker as `session_lookup_miss_{no_handle,stale_handle,key_mismatch}`:

- `no_handle` — no handle in the key index. The session was never
  installed under this key, or was removed.
- `stale_handle` — a handle resolved but pointed past the slab: a handle
  outliving its record.
- `key_mismatch` — a handle resolved to a LIVE record whose stored key
  differs. The index and the record disagree, so the lookup finds a
  session and correctly refuses to account against it.

They are split, and exported **per worker**, because #7919 is
per-session rather than global — one of three concurrent flows accounted
correctly on the measured box, so any explanation predicting uniform
behaviour is already wrong, and a process-wide total cannot separate
"one worker misses everything" from "every worker misses occasionally".

The counters are instrumentation, not a fix: they exist to settle WHICH
of the three stories holds before anyone changes a disposition.

Decision record: `docs/research/1861-install-txn/plan.md`.

### UpsertLocal is in the uncapped sync family (#1870)

`upsert_synced_with_origin` has NO cap check (the #1861 plan's row
I11): HA sync, replica fan-out, and reactive shared-hit
materialization all install past `max_sessions` by design. Since
#1870 the local-tunnel prewarm (`WorkerCommand::UpsertLocal`,
`session_glue`) joins that family with `allow_replace_local=true` —
the entries are coordinator-authoritative `SyncImport` replicas of
state already published to the shared maps, and the capped install
previously refused the worker-table copy at cap while the reactive
materializer reinstalled the reverse entry uncapped on the next reply
packet anyway (futile cap; polluted `create_drops`; cap-1 partial
pairs). Consequently `create_drops` no longer counts `UpsertLocal`
installs — they cannot fail. The future cap arbitration for the sync
family (row I11) now covers `UpsertLocal` automatically. Decision
record: `docs/research/1870-local-tunnel-pair/plan.md`.

### Sync-family replicated node ceiling at the coordinator (#5674/#18687)

`upsert_synced_with_origin` stays uncapped (the infallibility contract
above), but the sync family is no longer *unbounded*: the row-I11 cap
arbitration is enforced ONE level up, at the coordinator's peer-sync entry
point (`Coordinator::upsert_synced_session`,
`afxdp/ha/session_import.rs`). Before #5674 a peer-synced session was
published to the shared `synced` map and fanned out to EVERY worker
command queue+table with no cap, so a peer under session-table pressure
— or a malicious/compromised peer — could drive this node past its
session ceiling and multiply that state across every worker.

Worker tables are full replicas, not disjoint shards: each local session
is replicated to every worker, and each table's local install cap counts
those rows. `REPLICATED_NODE_SESSION_CEILING` is therefore one per-table
local-admission ceiling N, never `worker_count * N`. Local-origin rows
also occupy the shared `synced` map. Each imported forward contributes a
forward key and a synthesized reverse companion, so the aggregate map
bound is N local rows + 2N imported rows = 3N entries. This permits a
full local table and one full peer table to coexist without multiplying
the ceiling by worker count.

The bound is unconditional: worker registration controls fan-out and NAT
reservation, not shared-map admission. Within-bound early-boot imports remain
authoritative and are available for replay when workers register.

`upsert_synced_session` checks projected map growth before its shared
publish and worker fan-out. When the map has N local rows, N peer
forwards (2N entries) exactly fit; a new pair that would take aggregate
occupancy beyond 3N is **drop-newest**-rejected and bumps
`SessionManager::import_cap_drops`
(`Coordinator::synced_import_cap_drops_total()`, Prometheus
`xpf_userspace_synced_import_cap_drops_total`). The bound is aggregate:
pre-existing local or imported rows consume the same shared-map budget.
The rejected key is never published or enqueued to any worker.

Each admitted forward can add its forward key and synthesized reverse. The
import admission gate checks projected additions against an authoritative
shared-map length, then holds through pair publication and stale-companion
retirement so concurrent imports cannot claim the same final slots. At the
full-local boundary, `K=N` peer forwards occupy `2N` imported entries and fit
alongside N local rows. Sizing only for 2N total entries would under-sync when
local rows already occupied slots; multiplying the corrected 3N bound by worker
count would reintroduce the #18687 replicated-table bug.

The admission check accounts for the FORWARD and its synthesized reverse
as one projected pair. A rejected forward returns before either key is
published, so there is no half-sync; standalone reverse imports are
refused before the capacity check.

**The "+1 orphan" corner is closed (#8015).** Because the gate is
forward-only, a lone `is_reverse=1` import used to skip the capacity gate and
publish as a bounded orphan whenever the map was AT its cap and its own
forward was cap-rejected. #6413 assessed that as self-inflicted, bounded by
the local session rate and low-harm — which it
was, since the orphan's tuple and decision were the FORWARD's own, so it
admitted the reply direction of a flow this node had itself just
adjudicated, not any unsolicited inbound flow. What made it worth
removing rather than documenting is that it could OUTLIVE its forward:
`delete_synced_session_gen` derives the companion to remove from the
STORED forward, and after a refusal there is no stored forward, so a
later delete of that forward removed nothing and the reverse survived
until `reap_expired_sessions` idled it out.

#8015 removes it at both ends. The only sender was Go's
`mirrorSessionPairV4`/`V6` explicit companion pre-install (#310), which
is deleted — the mirror sends the forward alone and this function
synthesizes the companion, earlier and against live node-local state —
and `upsert_synced_session` now REFUSES an entry that arrives already
flagged `is_reverse`, returning
`SyncedImportOutcome::RejectedStandaloneReverse` (wire token
`synced-import-refused:standalone-reverse`) before any other decision. A
reverse entry is DERIVED state and can never be standalone authority.
The peer path never produced one in the first place: Go's
`SetClusterSyncedSessionV4`/`V6` early-return on
`!shouldMirrorUserspaceSession(val.IsReverse)` and write ONLY the BPF
mirror, so only FORWARD peer imports transit the helper. Pinned by
`upsert_synced_session_refuses_standalone_reverse_8015`
(`afxdp/ha_tests.rs`), whose control leg re-measures the
forward-only-leaves-two-entries fact used by the pair-growth accounting.

The refusal carries no counter of its own, deliberately: with the sender
deleted and the peer path excluded, no shipped daemon can produce the
condition, and a metric that can only read zero says nothing. The typed
outcome already reaches the caller through the control response.

A REPLACE at the ceiling is allowed when its projected NET growth remains
within the cap: a NAT-changing replacement can publish its new reverse while
the old companion is counted as retiring. Existing sessions are never evicted
to make room. One documented residual: a peer whose per-table ceiling is
larger than this node's can exceed the receiver's 3N aggregate bound, so a
legitimate over-cap import would be dropped. The uncapped
`upsert_synced_with_origin` and the local `UpsertLocal` / shared-hit
materialization paths are unchanged — they are locally bounded and do not
carry the peer-DoS vector. Pinned by
`synced_import_cap_allows_nat_changing_replacement_at_ceiling_18687` and
`synced_import_cap_rejects_over_ceiling_import_and_does_not_fan_out_18687`
(`afxdp/ha_tests.rs`), which preload local rows, admit peer forwards within 3N,
and prove that the next distinct new forward is refused without fan-out.

### HA install-generation guard on SyncedSessionEntry (#2170)

`SyncedSessionEntry` (`afxdp/worker/mod.rs`) carries a `generation: u64`
mirrored from the Go cluster apply layer via `SessionSyncRequest.generation`.
Only peer `SyncImport` entries carry a meaningful (non-zero) generation;
local-origin entries (forward/reverse learn, tunnel decap, promote,
missing-neighbor seed) leave it 0. The synthesized reverse companion inherits
the forward entry's generation so a delete refusal is consistent across both
halves.

`upsert_synced_session` (`afxdp/ha/session_import.rs`) refuses a strictly-older-generation
install (both generations non-zero) so the helper's stored generation never
regresses (`SessionManager::install_stale_ignored`), mirroring the Go install
guard. `delete_synced_session_gen(key, delete_gen)` refuses a
strictly-older-generation delete (`SessionManager::delete_stale_ignored`); the
plain `delete_synced_session(key)`
wrapper passes `delete_gen = 0` so helper-local purges (tunnel-remap, GC) stay
unconditional. These helper-side guards are **belt-and-suspenders** — the
authoritative guard lives in the Go cluster apply layer (`deleteClusterSynced*`),
which short-circuits both the BPF map delete and the helper. The counters are
surfaced via `Coordinator::session_install_stale_ignored_total()` /
`session_delete_stale_ignored_total()`. See `docs/sync-protocol.md` and
`docs/research/2170-ha-deferred-delete/plan.md`.

All three sync-import refusal counters (`install_stale_ignored`,
`delete_stale_ignored`, `import_cap_drops`) are **per-`Coordinator` fields on
`SessionManager`**, not process-global statics. Production builds exactly one
`Coordinator`, so the **exported Prometheus value (`import_cap_drops`) is
unchanged; the other two have no surface outside this binary** — their
accessors are reachable only from `ha_tests.rs`. Only `import_cap_drops`
travels the wire, via `server/helpers/status.rs` →
`protocol::control::…synced_import_cap_drops_total` → the Go status struct →
`xpf_userspace_synced_import_cap_drops_total`. None of the three appears in
`proto/`; this crate has no gRPC dependency.

The distinction that matters is therefore purely a test one: the suite builds
one `Coordinator` per `#[test]` and runs them concurrently in a single
process. As globals, a test asserting on these counters was measuring every
*other* test's stale-install/stale-delete/over-ceiling refusals as well as its
own (#6819). Keep new refusal counters on `SessionManager` for the same reason
— a delta capture (`let before = ...; assert_eq!(..., before + 1)`) does
**not** make a process-global safe, because a concurrent test's increment lands
inside the capture window.

**That mechanism is measured, and the sanctioned gate cannot see it.** Reverting
`import_cap_drops` to a static reds 24 of 60 parallel runs and 0 of 12 runs
under `--test-threads=1`; reverting both stale counters reds 43 of 60 parallel
and 0 of 5 single-threaded.

The strongest evidence is independent of this change and predates it. While
gating an unrelated PR (#6843), a lane measured parallel
`cargo test -- afxdp::ha` over 40 iterations and found **34 of 40 runs failing
at that PR's HEAD — and 34 of 40 at a `origin/master` CONTROL** with the PR's
own files reverted and its tests confirmed absent. Identical rate with and
without the change under review, which is what identifies the flake as
pre-existing and environmental to these counters rather than caused by any one
PR. It root-caused the failures to exactly `SESSION_INSTALL_STALE_IGNORED` /
`SESSION_DELETE_STALE_IGNORED` being process-global and asserted with
`assert_eq!(total, before)`, so *any* concurrently-running test that refuses a
stale op reds them — and observed it as a whole family
(`stale_generation_install_refused_…`, `stale_generation_delete_refused_…`,
`over_ceiling_import_rejected_…`), not a single test. Those are the counters
this section is about.

`make test-rust` pins `-- --test-threads=1` (to dodge
an unrelated socket-test wedge in `__skb_wait_for_more_packets`, #6657), so a
regression of this property would ship **green** through the gate. Note the
coupling: the flag that hides this defect exists because of a *different* one.
Delta-capture assertions cannot close that hole — under serial execution a
process-global satisfies `before + 1` identically. The binding test is
`refusal_counters_are_per_coordinator_not_process_global`, which asserts one
`Coordinator`'s refusals are invisible to a second live instance and so reds at
any thread count. Any new refusal counter needs an equivalent, or it is
unguarded no matter how many delta assertions surround it.

### Per-policy log flags on the session-sync wire (#2785)

A locally-admitted session stamps the admitting policy's `then log
session-init`/`session-close` selection onto `SessionMetadata.log_session_init`
/`log_session_close` (the #2508 path). Before #2785 the HA sync-import path
hard-coded both flags `false`, so a session that failed over to the standby
emitted no per-policy RT_FLOW SESSION_CREATE/CLOSE syslog records on the new
active node.

#2785 carries the selection across the full sync path:

1. **Open frame** (`event_stream/codec/session_sync.rs` `encode_session_record`): `FLAG_LOG_SESSION_INIT` (1<<3) /
   `FLAG_LOG_SESSION_CLOSE` (1<<4) on the existing flags byte, encoded from
   `metadata.log_session_init/close`.
2. **Go control plane**: decoded into `SessionDeltaInfo`, stamped onto
   `dataplane.SessionValue.LogFlags` (`LogFlagSessionInit`/`Close`, bits 0/1),
   which already rides the cluster wire (`pkg/cluster/sync_protocol.go`).
3. **Install**: `SessionSyncRequest.log_session_init/close` ->
   `build_synced_session_entry` -> the synced session's metadata.

`serde(default)`/`omitempty` make this rolling-upgrade safe: an old peer that
omits the fields decodes to `false` (no per-policy log) — bit-identical to
pre-#2785 behavior. The JSON RPC-fallback delta (`SessionDeltaInfo` in
`protocol/binding.rs`) carries the same fields at parity with the binary frame.

### TCP close class on the session-sync wire (#9412)

A TCP session that closed on the node that owns it used to stay OPEN on the peer.
- **Why the peer's copy never changed.** A sync delta was produced only at install
  and at removal. The incremental sweep re-sends only sessions created since its
  last tick. So the standby's copy kept its install-time state.
- **What that did at failover.** With no further traffic, the copy reaped on the
  ESTABLISHED window (1800 s by default, #15127) instead of its close window.
- **Why the import could not recover it.** It had nothing to derive close state
  from: the production constructor carries `tcp_flags: 0`.

#9412 carries the close class explicitly, as a NEW field. It never reuses
`tcp_flags`, or the BPF mirror's `TCPState`.

- **Wire value.** `TcpCloseClass::to_wire`: `0` = open or not carried,
  `1` = CLOSING, `2` = TIME_WAIT, `3` = RST. It is direction-neutral, because a
  delta names only the forward key while `fin_own`/`fin_peer` are relative to
  each half.
- **Producer.**
  - `lookup_with_origin` captures the matched entry's class before the packet.
  - After the companion propagation, `emit_close_state_update` pushes a
    `SessionDeltaKind::Update` for the FORWARD entry. It does so only if the
    class changed, and only for a session this node owns.
  - A retransmitted FIN in the same class emits nothing, so a session emits at
    most three: CLOSING, TIME_WAIT, RST.
- **Open deltas carry it too** (install, promote, bulk re-export, HA export).
  That way the #2442 loss-of-sync resync, which is an Open re-export, also
  restores a dropped Update.
- **Transport.**
  - An Update uses the open record layout on `MSG_SESSION_UPDATE` (type 3).
  - Every open-layout frame ends with a close-class byte after the #7239
    routing domain.
  - The JSON leg carries `tcp_close_class`.
  - RT_FLOW SESSION_CREATE and the close teardown both key on the exact kind, so
    an Update triggers neither.
- **Go.** `SessionDeltaInfo.TCPCloseClass` becomes `SessionValue{,V6}.TCPCloseClass`
  (sync-only). That rides the cluster wire as a trailing byte and arrives as
  `SessionSyncRequest.tcp_close_class`. The walker syncs `"update"` exactly like
  `"open"`.
- **Import.** `upsert_synced_with_origin` sets:
  - `closing`;
  - `reset` for RST;
  - BOTH FIN bits for TIME_WAIT;
  - NEITHER FIN bit for CLOSING, because the wire does not say which direction
    FINed and a guess would misclassify the other side's later FIN.
  The expiry comes from `tcp_close_window_ns`. A materialized shared hit keeps
  the class too. Its installing packet's own FIN or RST is not stamped by the
  install; the Owner replay applies it through the lookup (#19175), and
  publishes the resulting class back to the shared rows (#19175 fold 1,
  "Shared close publication" above).

- **Companions, promote and resends.** The class must survive every path that
  re-installs or re-sends the session, not only the first import.
  - `synthesized_synced_reverse_entry` gives the reverse companion the forward
    entry's class. It serves the import fan-out, the takeover prewarm and the
    reconcile replay. With `0` there, the standby re-installed the reverse half on
    the established window. `companion_keeps_alive` does not read `closing`, so
    that companion can hold the closing forward alive. This is read from the code:
    the live probe could not observe the reverse half.
  - #14667/#18718: `synthesized_synced_reverse_entry` gives the reverse
    companion the forward's exact full session ID, including its worker
    namespace. The old low-48-only derivation aliased equal counters from
    different workers and let a new forward validate an older reverse row.
    The direction keys distinguish the halves, while sharing the ID preserves
    the full flow incarnation. With the old `session_id: 0`, each sibling
    minted its own id in `upsert_synced_with_origin`, so the
    identity-captured `DeletePolicyBatch` companion check missed on W-1
    workers and the revoked companion survived. The live-reply synthesizer
    (`install_reverse_session_from_forward_match`) now uses the same full
    forward ID. A forward with no stable ID (0) retains the legacy per-worker
    fallback.
  - `maybe_promote_synced_session` republishes the session's LIVE class
    (`close_class_wire_for`) into the shared maps and to peer workers.
  - The Go sender never resends a lower class for the same incarnation. The sweep
    and bulk resends come from the BPF mirror, whose row carries `0`. See
    `docs/session-sync-architecture.md`, "TCP Close Class".
- **Replicas announce too (#9582).** A close that only a worker replica sees,
  typically the server's FIN or RST on the other interface's RSS queue, reaches the
  peer.
  - **Replicas share the installer's id.** The local shared publishes (the transit
    ForwardFlow install, the missing-neighbor seed and the promote republish) stamp
    `session_id_for(key)`. `synced_replica_entry` clones it, and
    `upsert_synced_with_origin` ADOPTS a non-zero id, so every worker's copy carries
    the installer's id. That is the id the Open delta, the conntrack mirror row
    (written only on install) and the #9412 sender memo use.
  - **Who may announce.** `emit_close_state_update` lets a `WorkerLocalImport`
    replica announce only when `session_id_carried_from_another_worker` holds: a
    non-zero id whose high 16 bits differ from this table's own namespace
    (`alloc_session_id` stamps `(node_bit << 15 | worker_id) << 48`).
    - A replica holding an id minted HERE stays silent. Announcing it would hand the
      #9412 memo a foreign id, which drops the installer's record, and the next
      sweep would resend class 0.
    - Peer imports (`SyncImport`, `SharedMaterialize`) never announce.
  - **RST announces as CLOSING (#18537).** A worker replica still records a received
    RST as local Reset and keeps its local 2 s fuse. Its HA Update carries CLOSING,
    however: the sibling relay also maps an unvalidated split-pair RST to CLOSING,
    so the standby must not receive a Reset that the local authoritative pair does
    not hold. A non-replica authoritative row that takes a valid RST still announces
    Reset. The peer's CLOSING copy remains refreshable while the flow carries traffic.
  - **Bounds that remain.**
    - Several workers may announce the same class for one session. The memo is
      monotone per (tuple, id), and the peer import is idempotent.
    - TIME_WAIT needs both FIN bits on ONE worker's entry. With the directions on
      different queues, each worker announces CLOSING, which shares TIME_WAIT's
      30 s default window.
    - A replica announcing a lower class than the installer sent is raised back by
      the memo for the same id.

Every hop is length-gated or `serde(default)`, so an old peer sends and reads `0`,
which is today's behaviour. The #9412 acceptance lives in
`close_state_sync_9412_acceptance_tests.rs` and the Go
`pkg/cluster/close_state_sync_9412_acceptance_test.go`,
`pkg/daemon/close_state_sync_9412_acceptance_test.go`, and
`pkg/dataplane/userspace/close_state_sync_9412_acceptance_test.go` files. The #18537 two-table cell (three in-process tables, production import leg) lives
in `replica_rst_announce_18537_tests.rs`. A golden UPDATE frame, shared by the
Rust encoder and the Go decoder, pins the byte in both languages.

### Policy attribution is single-sourced across both session-delta legs (#6949)

A session delta leaves the helper on two wires, and both must describe the same
session identically:

* the BINARY `MSG_SESSION_OPEN` frame (`event_stream::codec::encode_session_open`)
  — the primary HA path; and
* the JSON RPC-fallback `SessionDeltaInfo` (`afxdp::session_delta_info`) — what
  `drain_session_deltas` puts on the control-plane RPC every 100 ms while the
  binary stream is down, every 5 s while it is up, and what every
  helper-requested FullResync exports through `ExportOwnerRGSessions`.

Until #6949 they had diverged on five fields. The binary frame carried
`policy_id` (#3056/#3301), `policy_counter_idx` (#3073), the per-application
inactivity timeout (#3227, ns→s), the `FLAG_NAT64` marker and the NAT64
`snat_v4` pool source (#4565). The JSON leg carried **none** of them, while the
Go consumer read all five unconditionally — so every session learned through
that leg imported policy 0, counter 0, the global idle timeout and no pool
source. It rendered `unattributed`, was skipped by the commit-time
deletion-clear and the #4234 policy-rematch (both exclude id 0), accrued no
per-rule hit count after a promotion, and — the one that is not a
mis-attribution — a NAT64 session could not rebuild its reverse v4→v6 BIB,
because `snat_v4` is chosen by `allocate_source` and is not derivable from the
synced forward v6 key. Worse, each reconciliation copy carries a fresh #2170
install generation, so a later JSON copy could OVERWRITE an earlier, correct,
event-derived copy on the peer.

It stayed invisible for four releases because a rendered `policy_id` of 0 shows
as `unattributed` (#6851) — identical to a session no policy admitted.

A divergence between the two producers is ALWAYS a bug (they describe one
session for one peer), so the derivation is single-sourced in
`session::SessionSyncAttribution::from_session` (`session/sync_attribution.rs`)
rather than duplicated. That helper owns the two non-trivial conversions —
the saturating ns→s timeout and the `(nat64, rewrite_src)` pool-source
selection. Both producers destructure it EXHAUSTIVELY (no `..`), so a new field
must be accounted for in both.

The lifetime-tolerant `sync_attribution_exhaustive_destructure_6949` guard
checks that each producer binds all seven current fields.

The behavioral `session_delta_json_and_binary_agree_on_policy_attribution_6949`
test compares actual JSON and binary outputs for one non-default session,
including policy, rule identity, timeout, NAT64, source-NAT ICMP and ingress
identity.

`serde(default)` / `omitempty` keep it rolling-upgrade safe in both directions:
an old helper omits the keys and they decode to 0/""/false — precisely the
pre-#6949 behaviour of this leg — and an old daemon ignores keys it does not
know. Making that parity DURABLE across a mixed-version cluster (fail-closed
capability negotiation, and the canonical-schema equivalence test that would
have caught this whole class) is tracked separately as #7194.

### True ingress-interface identity on the session (#4983)

A session records the interface its FIRST packet arrived on. At install
`afxdp/poll_descriptor` stamps `SessionMetadata::ingress_ifindex` and
`ingress_vlan_id` from the frame's `UserspaceDpMeta` — the binding the packet
was actually received on plus its 802.1Q tag. For the sessions that ARE
mirrored to the kernel-visible conntrack map (see the next paragraph),
`afxdp/bpf_map/publish_conntrack` copies both into the conntrack value
(`session_value.ingress_ifindex` / `ingress_vlan_id`), where the Go control
plane reads them as `dataplane.SessionValue.IngressIfindex` /
`IngressVlanID`.

**Which sessions this is OPERATOR-VISIBLE for (#6965).** The stamp above is on
the helper's in-memory `SessionEntry`, and that is a different question from
what `show security flow session` can see. That command enumerates the BPF
conntrack map (`pkg/dataplane/maps_session.go`'s `Manager.IterateSessions`
over `m.maps["sessions"]`), and inside the HELPER **four** install sites write
it: `publish_bpf_conntrack_entry`'s callers in `afxdp/poll_descriptor` — the
TRANSIT forward install (#6965), the host-inbound `LocalMiss` install, the
`MissingNeighborSeed` install, and the reverse-companion repair on the
session-hit path (that fourth row is `is_reverse != 0`, which every
`show`/`clear` call site skips before filtering, so it never surfaces a flow on
its own).

**The transit site is #6965 and it is the one that matters for volume.** Until
it existed the mirror carried only the host-inbound and neighbor-seed
populations, so for the DOMINANT population — ordinary transit flows — `show
security flow session` showed nothing at all. Not a row with a zeroed identity:
no row. #6656 records the shape that produced, a node carrying 4.6M rx packets
while showing 33 sessions.

"Inside the helper" is load-bearing, because the map has a writer OUTSIDE it
(#6928 review). Every HA peer-synced row reaches the same `sessions` /
`sessions_v6` map from the GO side:
`Manager.SetClusterSyncedSessionV4`/`V6` (`pkg/dataplane/userspace/manager_sessions.go`)
call `bpfShim.SetSessionV4`/`V6`, which is `maps_session.go`'s
`m.maps["sessions"].Update`. That is the "for peer-synced sessions the Go side
installs directly" case named below; the four-site count is a claim about the
Rust helper's publication sites, never about the map's writers.

The transit forward install publishes the mirror row IN ADDITION to the shim's
steering table, not instead of it. The two are different maps and always were:
`publish_live_session_entry` writes the steering map (`userspace_sessions`), a 40-byte key with a
one-byte action value, and the mirror carries the 144-byte conntrack value.
`publish_shared_session` for the shared/HA maps is unchanged.

FORWARD ONLY, deliberately. The reverse companion installed in the same arm
gets no mirror row: every `show`/`clear` call site skips `IsReverse != 0`
before filtering, so a reverse row would cost a `bpf_map_update_elem` per
connection for something that can never surface a flow, and the forward row
already carries BOTH directions' counters (#2501). Pinned by
`transit_reverse_companion_gets_no_conntrack_row_6965`.

So the identity is stamped on every forward session installed from a RECEIVED
FRAME — the three frame-driven install sites, the only ones with an observed
binding to copy. (The two forward installs that carry `0`, host-outbound GRE
and the HA peer import, are not exceptions: neither has an observed local
ingress. Both are enumerated under "`0` means no ingress identity carried"
below.) Since #6965 the identity reaches the operator
surface for the TRANSIT population too, alongside the host-inbound and
missing-neighbor-seed ones and the peer-synced sessions the Go side installs
directly. Before it, transit sessions were absent from that map entirely — not
carrying a zeroed identity, but having no row at all — so `show`/`clear ...
interface <name>` could not select them either way. That gap dated to
`fab9230c5`, the commit that first added the conntrack mirror and wired only
three sites; #4983 neither introduced nor widened it.

What the mirror carries is the {PARENT ifindex, VLAN} PAIR, not a pre-resolved
logical unit — the Go side resolves the pair through the same map the egress
side uses. Both halves are pinned end to end:
`poll_descriptor_transit_install_stamps_ingress_binding_4983` on the in-memory
entry and `transit_forward_install_publishes_a_conntrack_row_6965` on the
mirrored row.

Before this the session carried only its ingress ZONE, so
`show security flow session interface <name>` and the matching `clear` had to
ask "is `<name>` bound to the session's ingress zone?". A session on interface
X therefore matched a filter for EVERY sibling interface Y of that zone.
(#4792 widened the CLI's zone map from one interface to all of them, which is
as precise as a zone-derived answer can be; this is the datum that makes it
exact.) `pkg/cli/session_filter.go`'s `resolveIngressIfaces` now resolves the
recorded pair through the very same `{parent ifindex, VLAN}` map the EGRESS
side already uses (`buildSessionEgressIfaces`), so one map defines one
interface identity for both directions and two units of a single trunk NIC —
`reth0.50` vs `reth0.80` — do not alias onto the parent. The `In: ... If:`
column of the detailed `show` output is resolved from the same identity
(`sessionIngressIf` in `pkg/cli/cli_show_flow.go`).

**What that buys, stated at the width it actually holds.** A previous revision
said the filter and the displayed name therefore "cannot disagree" for a
non-zero nameable identity. That is false, and no fallback is needed to break
it. `matchesV4`/`matchesV6` are a DISJUNCTION over two arms —
`!ifaceMatchesAny(inIfs) && !ifaceMatchesAny(outIfs)` in
`pkg/cli/session_filter.go` — while the `If:` column renders the INGRESS side
alone. A session that arrives on `A` and egresses on `B`, both stamped and both
nameable, is selected by `interface B` through the EGRESS arm and prints
`If: A`. Filter term and column differ with no zero identity and no fallback
anywhere in the derivation. That is the same account
`pkg/cli/cli_show_flow.go:307-315` derives at the print site, and this sentence
used to contradict it.

The property that DOES hold is narrower: when a row is selected BY ITS INGRESS
ARM and carries a non-zero nameable identity, the column names the interface
that was typed — because the arm and the column read the SAME stamped pair
through the SAME `{ifindex, VLAN}` map. Both halves are pinned by
`TestInterfaceFilterEgressArmMakesColumnNameAnotherInterface6928`
(`pkg/cli/cli_show_flow_ingress_if_4983_test.go`), whose two sub-tests assert
the egress-arm disagreement and the ingress-arm agreement against the real
`showFlowSession`.

For a ZERO or unresolvable identity the ingress arm and the column still degrade
differently, but no longer in a way that lets the column NAME an interface the
filter would not select. The FILTER falls back to every interface bound to the
zone (`resolveIngressIfaces`); the COLUMN falls back to that zone's interface
only when the zone binds exactly ONE, and otherwise prints the zone NAME
(`ingressIfaceDisplay`). So a zero-identity row in zone `[A, B]` is selected by
`interface A` and by `interface B`, and prints `If: <zone>` — not `If: A`.

**#6987 changed this.** Until then DISPLAY built its own
`map[uint16]string` holding each zone's FIRST interface, kept deliberately
separate from the filter's widened `map[uint16][]string`:

| side | map | built from | fallback yielded |
|---|---|---|---|
| FILTER (`session_filter.go`, `populateIfaceMaps`) | `map[uint16][]string` | `append(zoneIfaces[zid], zone.Interfaces...)` | EVERY bound interface |
| DISPLAY (`cli_show_flow.go`, retired) | `map[uint16]string` | `zone.Interfaces[0]` | the FIRST one, else the zone name |

A zero-identity row in zone `[A, B]` therefore printed `If: A` as though A were
the session's own interface. There is now ONE map (`populateIfaceMaps`) and one
rule; the column declines to pick a member where the row cannot support the
choice. The never-blank property is preserved — the column prints the zone name
instead — which is what keeps the peer-synced and reverse-direction populations
(§ "`0` means no ingress identity carried" below) visible in the output while
they remain selectable through the zone.

The column also declines when the identity RESOLVES but the row's own recorded
ingress zone does not bind the resulting interface. That is what a recycled
kernel ifindex looks like from the query side, and it is the one case where a
confident name is likeliest to be the wrong one — so it prints the zone even
where the zone binds exactly one interface.

Two consequences beyond the `[A, B]` example above. A zone binding NO interface
gives the filter an empty slice, so `ifaceMatchesAny` is false on the INGRESS
arm, while the column prints the zone name — which is not an interface name and
cannot be typed back into the filter.

That is a lost route in, not an unreachable row, and an earlier revision said
otherwise (#6928): "no interface filter selects that row at all" is refuted by
the code as written, with no edit required. `matchesV4`/`matchesV6` reject only
when BOTH arms miss, so a session whose ingress zone binds nothing is still
selected by the name of the interface it EGRESSES on whenever the FIB identity
is nameable — or, failing that, by any interface bound to its EGRESS zone.
`TestInterfaceFilterReachesRowViaEgressArm6928` constructs exactly that row
(ingress zone `quarantine`, which binds nothing, ingress identity 0, egress
`lo.80`) and shows `show security flow session interface lo.80` selecting it,
with a negative control that an interface neither arm can name selects nothing.
A row is invisible to every interface filter only when BOTH arms come up
empty — no nameable egress identity AND an egress zone that binds no
interface, on top of the ingress side already being empty. And the
`TestShowFlowSessionIngressIfColumnFallsBackWhenIdentityUnusable4983`
(`pkg/cli/cli_show_flow_ingress_if_4983_test.go`), which asserts exactly those
three arms; there is no corresponding test asserting the two sides agree,
because they do not.

**Which surfaces this applies to.** The consumer side landed in the IN-DAEMON
CLI first (`pkg/cli`) — the console session on `xpfd`. Two other surfaces read
the same session table and answered an `interface` filter from the ingress
ZONE, in the pre-#4792 FIRST-interface-only form, until #6960 ported the
identity to both:

- `pkg/grpcapi/server_sessions.go`, which is what the REMOTE `cli` binary uses
  for both `show security flow session interface <name>` and the matching
  `clear`, and what a console clear propagates to the HA peer over (#6975);
- `pkg/api/sessions.go`, the HTTP/REST session query.

Both now resolve the ingress interface through `resolveSessionIngressIfaces` —
the interface a CORROBORATED identity names, else EVERY interface bound to the
ingress zone. The zone reduction they used before (`zone.Interfaces[0]`) made
the ingress arm independent of the session, so `clear security flow session
interface <the zone's first interface>` DELETED every session in that zone.

"Corroborated" means the row's own recorded ingress ZONE binds the interface
the `{ifindex, VLAN}` table names. It has to be checked because that table is
rebuilt per query while the ifindex was recorded at install, so a RECYCLED
kernel ifindex can HIT and name an interface the session never arrived on. A
disagreement is a MISS: the filter feeds `clear`, and selecting on an
untrustworthy name would delete sessions that never touched the named
interface. The row stays reachable through its zone and its egress arm.

`pkg/cli` corroborates the same way since #6987, and the reported column on all
three surfaces now names the zone rather than one member standing in for its
siblings. What remains open on every surface is a recycle WITHIN one zone: the
recorded zone corroborates the new owner, so the name still passes. Separating
that from the truth needs an install-time generation carried on the session row
itself, which is a dataplane wire change (#7239). The EGRESS side is not
corroborated at all and carries the same recycle hazard (#7240).

The identity is stamped ONCE and never re-derived from the zone; re-deriving
is the approximation it exists to remove.

**Fabric ingress: the one path where the zone and the ifindex name DIFFERENT
interfaces.** A frame arriving over the fabric carries a zone-encoded override
(`poll_stages.rs`), which takes precedence over the ifindex->zone map in
`forwarding/mod.rs`, so `ingress_zone` is the ORIGINATING chassis's zone. The
identity stamp is unconditional and records the LOCAL fabric NIC the frame
physically arrived on. Neither is wrong — they answer different questions — but
an exact interface filter follows the ifindex, so the enumeration above is not
exhaustive without this case.

It is INERT in the shipped topology: the fabric member is declared only under
`fab0 { fabric-options { member-interfaces { ... } } }` with no unit
(`docs/ha-cluster-userspace.conf`), and `buildSessionEgressIfaces` keys on
`{parent ifindex, unit VLAN}` — a unit-less interface produces no entry, so the
lookup misses and the CLI falls back to the zone exactly as before. Give that
member a unit and the behaviour changes: on node B,
`show security flow session interface reth0.50` would stop matching a
cross-chassis flow it used to reach through the wan zone, and the matching
`clear` would leave it behind. No test or smoke covers this because the path is
unreachable from the shipped config, not merely uncovered.

**`0` means "no ingress identity carried" and is never a valid ifindex.** These
populations legitimately carry `0`, and the CLI falls back to the zone
approximation for all of them — never "matches nothing" (which would hide them
from `show`/`clear`), never "matches everything":

1. the REVERSE companion (`poll_descriptor` reverse install, `shared_ops`
   synthesized companion) — its own ingress has not been OBSERVED yet. The
   forward flow's egress IS resolved at install (`resolution.egress_ifindex`),
   so availability is not the reason: it is a PREDICTION of where the reply
   will arrive rather than an observation of where it did, and routing may be
   asymmetric, so there is nothing truthful to stamp. Note the CLI fallback is
   INERT for this one: every `show`/`clear` call site skips `IsReverse != 0`
   rows before reaching the filter, so a reverse entry is never
   interface-matched at all;
2. a PEER-SYNCED session (`server/helpers/session_sync.rs`) — an ifindex is
   NODE-LOCAL, so node 0's `ge-0-0-1` and node 1's `ge-7-0-1` are different
   numbers for the same logical RETH member. The identity is deliberately NOT
   carried across the cluster wire: shipping the peer's number would render a
   confidently WRONG interface name locally, strictly worse than approximating;
3. the HOST-OUTBOUND GRE encapsulation path (`afxdp/tunnel.rs`,
   `build_local_origin_tunnel_tx_request`) — firewall-self-originated traffic
   read off the TUN device. There is no ingress binding to record: its
   `UserspaceDpMeta` is synthesized from the raw packet, so `0` here is the
   correct answer, not a gap;
4. the flow-cache descriptor seed (`afxdp/flow_cache.rs`) — replay state for an
   already-installed session, never published as a session itself.

There is deliberately no "installed by a pre-#4983 helper" population. It looks
like one, but the ABI note below rules it out: `sessions` / `sessions_v6` are in
the pre-flight's ABI-checked set (`userspaceABICheckedPinnedMaps`, which unions
`userspaceShimSharedMapSpecs`), and `validateUserspaceShimLivePins` hard-refuses
a `ValueSize` mismatch against the live pin — so a new daemon never comes up
against an old helper's 136/184-byte map. Every recovery path leaves the old pin
GONE before the next load, so the map the new daemon reads is freshly created and
EMPTY.

Do NOT call that recovery "a reload" (this sentence did until #6928). A reload
never releases a pin at all — a bpffs pin outlives the process that made it. The
accurate, mode-dependent form is the one in `pkg/dataplane/types.go`: the
targeted recovery is to unlink the ONE named pin
(`docs/operations/userspace-shim-pin-recovery.md`); whether a plain restart is
enough DEPENDS on how xpfd last stopped, because a HITLESS shutdown
(`Manager.Close`) preserves the pins on purpose and hits the same refusal, while
a NON-hitless HA shutdown calls `Manager.Teardown` — which `os.RemoveAll`s the
pin path — so there a restart already suffices. The conclusion is unaffected in
every one of those modes: either the old pin is gone and the new map is empty, or
the pre-flight refuses and the new daemon does not read the map at all. There is
no path on which old-format rows reach a new reader. A row written in the old
format can therefore never be read by a new reader; the mixed state the
population would describe is unreachable rather than merely rare.

The MISSING-NEIGHBOR seed (`session_glue::forward_session_metadata`, #17021) is NOT in
that list: it is a forward session installed when a flow's first packet races
an unresolved ARP/NDP, it is published to the conntrack map, and the
pending-neighbor retry sweep never re-installs it — so it is stamped from the
frame's `meta` exactly like the two other forward install sites. Those two are
not both policy-admitted: the transit install is, but the LocalDelivery install
also runs for a `JunosHostLocalPolicy::NoMatch` host-bound flow, admitted by the
zone's host-inbound set with no junos-host policy matching at all (#6928 review).

Since #17021 the TRANSIT forward install and the missing-neighbor seed stamp
the pair through the ONE builder (`session_glue::forward_session_metadata`),
so they cannot diverge; the HOST-INBOUND (`LocalMiss`) install stamps it
inline. Each population has its own fail-on-revert test in
`afxdp/tests_session_ingress_identity.rs`, driven through the real
`poll_binding_process_descriptor` body on a binding whose {ifindex, VLAN} is
distinct from the other fixtures', so reverting any ONE site to `0` reddens
exactly its own test. The reverse companion's deliberate `0` is pinned by an
over-reach test in the same module.

A NON-ZERO ifindex the running config cannot name (an interface deleted since
install, a tunnel/fabric ingress with no config unit) falls back the same way.

**ABI note.** The two fields are part of the shared C conntrack struct, not the
sync-only trailing fields: `session_value` grows 136 -> 144 and
`session_value_v6` 184 -> 192 (the u32 lands on the existing 8-byte boundary
and the u16 inside the tail pad it forces, so the pair costs 8 bytes, not 16).
`sessions`/`sessions_v6` are PINNED maps, so — exactly as for the #5460 flags
widen — a rolling deploy cannot cross this: the pre-flight
(`validateUserspaceShimLivePins`) refuses while the old daemon still forwards.
The TARGETED remediation is to unlink the ONE named pin
(`docs/operations/userspace-shim-pin-recovery.md`); `xpfd cleanup` also clears
it but is far broader (every pinned dataplane map plus the FRR managed routes).
Either way there is brief downtime and the next load recreates the map at the
new size.

**#9546 is the same crossing again.** `routing_domain` was appended after
`ingress_vlan_id` (so no offset above moved), growing `session_value` 144 -> 152
and `session_value_v6` 192 -> 200. The helper stamps it for FORWARD rows only
(`publish_conntrack::conntrack_row_routing_domain`); a reverse row states
`WIRE_ABSENT`, because its key is the deliberately domain-agnostic reverse-match
key (#7160) and encoding that 0 would falsely claim the default instance. Unlike
#4983 this also bumped the snapshot protocol to 12: the helper writes this struct
and has no value-size guard of its own, so a size-mismatched daemon/helper pair
would copy past the helper's buffer into the slot a new reader trusts.

Whether a plain RESTART is enough is MODE-DEPENDENT, exactly as the paragraph
above this one says — do not restate it here as "it is NOT a restart" (#6928).
That categorical form was as wrong as the "a reload" it replaced: a HITLESS
shutdown (`Manager.Close`) preserves the pins on purpose and hits the same
refusal, but a NON-hitless HA shutdown calls `Manager.Teardown` →
`dataplane.Cleanup()`, which unpins everything, so on that path a restart
already suffices.

Two facts underneath that sentence are pinned, and one thing is NOT (#6928).
`Cleanup()` has TWO production reference sites, not one, and
`pkg/dataplane/cleanup_reachability_6928_test.go` pins that set — resolving
each reference through the file's IMPORT bindings, so an aliased
`dp.Cleanup()` counts and an unrelated `Cleanup()` in some other package does
not. Since #6743 the Teardown site is a function VALUE
(`var teardownCleanupFn = Cleanup`) that `Manager.Teardown` invokes rather
than a direct call, so the walk records it as `(value)` and
`TestTeardownInvokesTheCleanupSeam_6928` binds the part a value reference
cannot prove — that Teardown still invokes it, with a polarity control that
`Manager.Close` does not. Which shutdown arm calls which lifecycle method is pinned behaviourally
by `TestShutdownModeChoosesCloseOrTeardown6928`
(`pkg/daemon/shutdown_dataplane_mode_6928_test.go`), which drives the real
`runShutdownSequence` against a substituted dataplane.

What is NOT pinned is this paragraph's WORDING, and an earlier revision claimed
otherwise — that the caller test stopped "the categorical wording coming back
green". It does not, and the check was run rather than reasoned about: replace
the remediation with a different false sentence ("A plain restart ALWAYS
releases this pin"), and the caller graph is unchanged, the two banned literals
in `stalepin_remediation_5363_test.go` are absent, and the whole
`./pkg/dataplane/...` suite stays green. A guard that forbids two strings
constrains VOCABULARY, not the claim — no test can decide whether an arbitrary
English sentence describes the pinned facts correctly. The two literals are
kept only to stop the two specific disproven phrasings returning verbatim, and
are labelled as that where they live. Correctness of this paragraph rests on
reading it against the two tests above.

Sizes are asserted in lockstep at `afxdp/bpf_map_tests.rs` and
`pkg/dataplane/bpf_session_value_test.go`.

### Admitting policy ID on the session (#3056)

A policy-admitted session stamps the admitting policy's ID onto
`SessionMetadata.policy_id` at install (`afxdp/poll_descriptor`, both the
forward entry and its reverse companion, from `policy_result.policy_id` — the
same ID namespace the deny/screen/filter frames carry in [44:48] and the Go
control plane assigns in `pkg/dataplane/userspace/policies.go`). Before #3056
the field did not exist: the live-session BPF-compat rows and the RT_FLOW
SESSION_CREATE/CLOSE records all published policy `0`, which the Go side renders
as the FIRST configured policy (policyID 0) — a wrong attribution that broke
incident response.

The ID is consumed at three surfaces:

1. **Live-session rows** (`afxdp/bpf_map/publish_conntrack`): the v4/v6
   BPF-compat conntrack value's `policy_id` slot, which the Go `show security
   flow session` / REST / gRPC surfaces read as `val.PolicyID`.
2. **RT_FLOW SESSION_CREATE** (`event_stream/codec/rt_flow.rs`
   `EventFrame::encode_session_create_rt_flow`): the [44:48] policy_id wire slot, which the
   Go decoder reads as `PolicyID` for every non-close frame.
3. **RT_FLOW SESSION_CLOSE** (`encode_session_close_rt_flow`): the *trailing*
   [136:140] slot — NOT [44:48], which #2853 repurposed on a close for the
   created-subsec-nanos. The RT_FLOW event payload grew 136 -> 144 bytes for
   this slot (`SECURITY_EVENT_PAYLOAD_SIZE`; mirrored by `pkg/dataplane.Event`
   and `pkg/logging` `rawEventWireSize` / `binary_test.go`); #2749 later grew it
   again 144 -> 152 for the class-of-service block (see below). The Go decoder
   reads [136:140] back as `PolicyID` ONLY on a SESSION_CLOSE and is
   length-guarded, so a short (legacy 136-byte) frame degrades to policy 0
   rather than misparsing.

`0` stays the legitimate value for a session with no admitting policy
(neighbor-seed, fabric-return, tunnel sync-import, flow-cache replay seed, and a
host-local session that matched NO `to-zone junos-host` policy). #3706 narrowed
the host-local case: a host-bound session admitted by an explicit
`to-zone junos-host then permit` policy now stamps that policy's real `policy_id`
(and its `then log` selection + hit-counter handle) at the session-MISS
local-delivery install, exactly like a transit permit — so only a genuinely
unattributed host-local session still carries `0`.

#### Re-resolution at the local publish surfaces (#3395)

`policy_id` is **positional**: the Go control plane computes it as
`PolicySetID * MaxRulesPerPolicy + RuleIndex`, span-accumulated in config order
(`walkPolicyRuleSlots`). It is pinned to the `show security policies` **Index**
column by the #3063 cross-reference contract, so it MUST stay positional — it
cannot be made content-stable without breaking #3063 and the `MaxRulesPerPolicy`
span model. But a positional id frozen onto a session at install goes **stale**
after a live mid-list policy insert/delete: every later rule renumbers, so the
frozen id resolves to a *different* policy's name. This is the display/forensic
sibling of the #3322 hit-counter mis-attribution, fixed by the same bound-handle
pattern — re-resolve at READ time instead of making the scalar content-stable.

The admitting rule's stable identity is recovered from the session's already-bound
hit-counter handle (`SessionMetadata::policy_counter`, #3322): `PolicyRuleCounter`
now stores its `rule_id` (set once in `PolicyCounterStore::rule_hit_counter`), so
no new per-session field is needed. `PolicyState::reresolve_session_policy_id`
maps that `rule_id` to its CURRENT positional id via an O(1) per-snapshot
`rule_id → policy_id` map and is called at the two LOCAL publish surfaces where
the value is otherwise frozen:

1. **Live-session rows** — `refresh_bpf_conntrack_last_seen` (budgeted slice —
   see "Budgeted last_seen refresh" below) re-stamps the BPF conntrack value's
   `policy_id` from the bound handle against the current `PolicyState`.
   (SESSION_CREATE is emitted at install, where the positional id is already
   correct — no re-resolution needed.)
2. **RT_FLOW SESSION_CLOSE** — `flush_session_deltas` re-resolves and passes the
   id to `emit_session_close_rt_flow` (the close path already holds
   `forwarding.policy`, so this needs no new plumbing). The frozen
   `delta.metadata.policy_id` is NOT used for the close frame's [136:140] slot.

**Deleted-rule fallback → unattributed sentinel.** If the admitting rule was
DELETED (its `rule_id` is absent from the current snapshot), re-resolution
returns `DEFAULT_POLICY_SENTINEL_ID` (rendered `default-policy` by the Go
log/display planes), NOT the frozen positional id. Resolving to the frozen id
would be unsafe: a later reorder can shift a *different* extant rule into that
freed index, so the session would log under the wrong policy name. An honest "no
longer attributable to an extant rule" beats a confidently-wrong name. An
**unbound** session (idx-0 non-policy: host-local / seed / fabric / tunnel; or a
peer-synced session carrying only the wire scalar) has no local stable identity
and keeps its frozen id — preserving the "no policy" rendering for id 0.

**Hot-path lookup does not clone the bound counter Arc (#5445).** The bound
`SessionMetadata::policy_counter` is an `Arc<PolicyRuleCounter>`; a plain
`#[derive(Clone)]` copy of `SessionMetadata` therefore does a `LOCK XADD`
refcount increment on the SHARED counter control block. The primary/alias
`SessionTable::lookup`(`_with_origin`) return runs on the packet-forwarding hot
path (every established-session lookup — every TCP control segment, every
flow-cache-miss packet), so cloning the metadata by value there reintroduced the
#919 hot-path-atomic problem: many workers bumping the same rule's refcount
contend one cacheline. The fix strips the `Arc` from the per-packet return —
`lookup_with_origin` builds its `SessionLookup.metadata` via
`SessionMetadata::clone_without_policy_counter` (all Copy fields, `policy_counter
= None`, zero atomics). The bound counter stays owned by the `SessionEntry`, and
the established-hit fast path re-sources it **by borrow** via
`SessionTable::bound_policy_counter_for` for the per-packet policy hit-count,
cloning the `Arc` at most once per flow to hand ownership to the flow-cache
entry (`poll_descriptor`). #3322 reorder-stable attribution is unchanged — the
same `Arc` instance is used, just borrowed instead of cloned per packet. The
once-per-flow `find_forward_*_match` finders (which feed reverse-companion
install, an owner handoff) keep carrying the `Arc` on `ForwardSessionMatch`.
Pinned by `lookup_does_not_clone_policy_counter_arc_5445` (an `Arc::strong_count`
stability guard: reverting to `entry.metadata.clone()` makes the count grow while
the lookup result is held → RED).

**Scope — re-resolution is LOCAL only; the HA peer is the deferred P2.**
`SessionMetadata` carries no serde, so `policy_id` and the bound `policy_counter`
handle ride the shared-session map and sibling-worker replicas automatically.
#3301 carries the (positional) `policy_id` scalar on the cross-node HA
`SessionDeltaInfo` / `SessionSyncRequest` wire, so a peer-PROMOTED session
resolves the admitting policy after failover. That was true of the BINARY
event-stream open frame only until #6949 — see "Policy attribution is
single-sourced across both session-delta legs (#6949)" below. But the **peer holds no local bound
handle** (the binding is local derived state, not serialized), so a reorder AFTER
a session was synced still shows a stale id ON THE PEER until the session ages
out. Fixing that needs a rule-id-on-wire identity change (three two-sided wire
growths + a version bump) — explicitly DEFERRED as #3395's P2 (the "future work"
#3322 named), disproportionate churn for a Medium forensic edge whose severe
sibling (#3322) is already fixed.

### Class-of-service + interface attribution on the close frame (#2749)

#2613 dropped five fields from the NetFlow v9 / IPFIX templates because the
close frame carried no real value for them: `srcTos`/`ipClassOfService` (IE 5),
`tcpFlags`/`tcpControlBits` (IE 6), `flowDirection` (IE 61),
`ingressInterface`/`InputSNMP` (IE 10) and `egressInterface`/`OutputSNMP`
(IE 14). #2615 restored IE 10 (the binding's ingress ifindex). #2749 restores
the class-of-service + egress fields with REAL values by **extending the
SESSION_CLOSE RT_FLOW frame from 144 to 152 bytes** — an ADDITIVE block at
`[144:152]`:

| Offset | Field | Source |
|--------|-------|--------|
| `[144]` | src ToS byte (DSCP<<2, ECN cleared) | `SessionEntry.observed_tos`, stamped from `meta.dscp` on each FORWARD packet (`account_packet`) |
| `[145]` | accumulated TCP control bits | `SessionEntry.observed_tcp_flags`, OR of `meta.tcp_flags` over BOTH directions |
| `[146]` | flow direction | reserved, 0 — **deferred** (no real per-flow inbound/outbound signal yet) |
| `[147]` | reserved | 0 |
| `[148:152]` | egress ifindex (LE u32) | `SessionDecision.resolution.egress_ifindex` (already on the session) |

The two observed bytes ride the close `SessionDelta` (`observed_tos` /
`observed_tcp_flags`), harvested off the expiring entry in `session/expire.rs`
exactly like the #2501 counters; the egress ifindex comes straight off the
session's forwarding resolution. `encode_session_close_rt_flow`
(`SECURITY_EVENT_PAYLOAD_SIZE`, 152 at #2749, later 160 at #4915) writes the
block; the Go
`pkg/logging/ringbuf.go` reader decodes it into
`EventRecord.TOS`/`TCPControlBits`/`EgressIfindex`, and
`pkg/flowexport` re-adds the template fields + encoder writes (NetFlow v9
srcTos/tcpFlags/OutputSNMP and IPFIX ipClassOfService/tcpControlBits/
egressInterface).

**Additive / rolling-safe (#1961 both-sides discipline).** The Go minimum-frame
acceptance stays at the legacy 144 bytes (`rawEventWireSize`); the `[144:152]`
slots are read ONLY when the frame carries them (`len >= rawEventExtSize`, 152)
AND only on a SESSION_CLOSE. So a NEW daemon still accepts an OLD helper's
144-byte frames (CoS block stays 0/"unknown"), and an OLD daemon ignores the
trailing 8 bytes of a new helper's frame. The `rawEvent` Go struct mirror is
intentionally NOT grown — the extended block is read directly from the slice —
so the `dataplane.Event` size contract (`binary_test.go`) is unchanged.

**Deferred — flowDirection (IE 61).** Re-adding it would require a real
inbound/outbound classification the close path does not carry; a constant
ingress=0 would re-introduce the exact synthetic-zero #2613 fixed. The
`export-extension flow-dir` knob stays accepted-but-not-applied
(`V9TemplateOptions`) until that signal exists.

### Stable session id on the create + close frames (#4915)

Before #4915 the RT_FLOW event stream carried NO dataplane session identity:
`pkg/logging` stamped `EventRecord.SessionID` with a per-EVENT monotonic ordinal
(`atomic.AddUint64(&sessionSeq, 1)`), so a session's SESSION_CREATE and
SESSION_CLOSE necessarily got DIFFERENT ids and could not be correlated, and a
reused 5-tuple could not be disambiguated. The legacy eBPF `session_id_gen`
per-CPU generator was retired with the dataplane (#1476), so no real id existed
to put on the wire.

#4915 makes `SessionTable` ASSIGN a stable id and threads it to the wire:

- **Generation** — `SessionTable::alloc_session_id` (called once per fresh
  install in `install_with_protocol_with_origin`, and once per peer-synced
  import in `upsert_synced_with_origin` **only when no wire id was carried** —
  see #5212 below) returns `(namespace << 48) | counter`, the per-worker counter
  starting at 1. The **namespace** is `node_bit << 15 | worker_id` (#6311), set
  at worker setup via `set_session_id_namespace(node_id, worker_id)`:

  - the **worker half** (15 bits) makes the id unique across the node's
    shared-nothing per-worker `SessionTable`s;
  - the **node half** (1 bit, from `ConfigSnapshot.node_id`) makes it unique
    across the CLUSTER, so a peer id ADOPTED verbatim on import (#5212) can
    never collide with an id this node mints. Both nodes otherwise run the same
    worker set (queue indices 0..N) with counters that both start at 1, so in
    active/active low-counter collisions were essentially guaranteed — and that
    also regressed pre-#5212 same-node uniqueness, where every import got a
    fresh local id. Node 0's layout is bit-for-bit the pre-#6311 one.

  The counter is monotonic, so a reused 5-tuple (same worker) gets a DISTINCT
  id. `0` is reserved as the wire "unknown" sentinel — a real id is never 0.

  Two invariants are ENFORCED with hard `assert!`s (not `debug_assert!`: the
  helper and `make test-rust` both build `--release`, where a debug assertion is
  stripped), at worker setup, where `docs/engineering-style.md` prefers
  crash-start over running with a wrong invariant:

  - **Namespace `0xFFFF` is reserved for the Go control plane (#6198)**:
    `nextUserspaceSyncedSessionID` (`pkg/daemon/daemon_ha_userspace_convert.go`)
    mints `0xFFFF << 48 | counter48` for the peer-synced sessions the daemon
    writes into the SAME BPF conntrack mirror field, so the two id spaces stay
    disjoint. Post-#6311 that value is node-bit-1 plus worker `0x7FFF`, so the
    assert guards the COMBINED namespace rather than the worker half alone.
  - **A worker id above `0x7FFF` is REFUSED, not masked** (#6311): masking would
    carry into the node bit and mint ids inside the PEER node's namespace — a
    silent cross-node collision, strictly worse than the counter aliasing the old
    16-bit mask prevented.

  Both unreachable today (`binding.worker_id` is bounded by
  `MAX_NAT_HOLDER_WORKERS` = 128 where it is minted), which is why they are
  pinned rather than merely documented:
  `session::tests::set_worker_id_rejects_the_control_plane_namespace_6198` and its
  negative control,
  `set_session_id_namespace_refuses_a_worker_id_that_would_reach_the_node_bit_6311`,
  `session_id_carries_the_node_discriminator_6311`, and
  `adopted_peer_id_cannot_collide_with_a_local_id_6311`.
- **Storage** — write-once on `SessionEntry.session_id`, never re-stamped, so a
  session's create and close read the same value.
- **Wire** — harvested onto the Open/Close `SessionDelta.session_id` and encoded
  at the additive `[152:160]` u64 (LE) slot by `encode_session_create_rt_flow` /
  `encode_session_close_rt_flow` (payload grew 152 -> 160,
  `SECURITY_EVENT_PAYLOAD_SIZE`). Both frames of a session carry the SAME id.
- **Decode** — `pkg/logging/ringbuf.go` reads `[152:160]` into
  `EventRecord.SessionID` ONLY on a SESSION_CREATE/CLOSE frame with `len >= 160`;
  otherwise SessionID falls back to the per-event ordinal (now also exposed as
  `EventRecord.EventSeq`). This keeps the change strictly additive: nothing
  observable moves until a new helper emits a 160-byte session frame.

**Additive / rolling-safe (#1961 both-sides discipline).** Same pattern as the
#2749 `[144:152]` block: the Go minimum-frame acceptance stays at
`rawEventWireSize` (144); `[152:160]` is read ONLY when the frame carries it
(`len >= rawEventSessionIDSize`, 160) AND only on a session frame. A new daemon
still accepts an old helper's 144/152-byte frames (id absent → ordinal
fallback), and an old daemon ignores the trailing 8 bytes.

**Scope — both documented follow-ups now RESOLVED.** (1) Cross-HA-node id
IDENTITY — **RESOLVED in #5212.** Before #5212 a peer-synced session was assigned
a FRESH node-local id on import, so a session that opened on the primary and
closed on the standby after a failover carried different ids on the two nodes.
#5212 carries the originating node's id on the HA session-sync wire as a
length-gated trailing field (both sides, mirroring the #4565/#5274 discipline):
`SessionDelta.session_id` → the MSG_SESSION_OPEN frame's trailing `session_id`
u64 (`encode_session_open`) — and, since #6312, the JSON RPC-fallback delta's
`rt_flow_session_id` key (`afxdp::session_delta_info`), so a session recovered
through the `drain_session_deltas` polling leg or the owner-RG resync export
carries the id at parity with the binary frame instead of importing 0 →
Go `SessionDeltaInfo.RTFlowSessionID` →
`SessionValue{,V6}.RTFlowSessionID` → the cluster sync wire (a length-gated
trailing u64 in `encodeSessionV{4,6}Payload`, after the #5274 `ConfigEpoch`) →
`SessionSyncRequest.session_id` → `build_synced_session_entry`. On import,
`upsert_synced_with_origin` ADOPTS the wire id (`SessionInstall::session_id`) when
it is non-zero, and only falls back to `alloc_session_id()` for a legacy peer
(wire id 0). The standby's SESSION_CLOSE RT_FLOW then carries the SAME id the
primary's SESSION_CREATE did. The id is a metadata-only correlation stamp (never
a lookup key), adopted verbatim for that cross-node correlation. It is NOT
globally unique — the `worker_id<<48 | counter` namespace has no node
discriminator and both nodes run the same worker set, so in active/active an
adopted id can collide with a local same-worker id (observability-only, bounded;
a node-discriminator bit is tracked as #6311). Pinned by
`session::tests::synced_import_adopts_peer_session_id_5212`,
`test_encode_session_open_carries_session_id_5212`, and the Go
`TestSessionWireRoundTripRTFlowSessionID5212{V4,V6}` /
`TestDecodeSessionEventRTFlowSessionID5212` /
`TestBuildSessionSyncRequestCarriesRTFlowSessionID5212` /
`TestUserspaceSessionFromDeltaCarriesRTFlowSessionID5212`. (2) RESOLVED in #5213:
`show security flow session` now shows the SAME id the RT_FLOW frames carry.
`publish_conntrack` (`build_conntrack_value_v4`/`_v6`) stamps the conntrack-map
`session_id` from `SessionTable::session_id_for(&forward_key)` at each
live-session-create publish site, and `cli_show_flow.go` renders `val.SessionID`
(via `flowSessionDisplayID`), keeping the `cli_show_flow.go` iteration-index
fallback ONLY when `val.SessionID == 0` (an absent/legacy id). Additive and
node-local-safe. (3) RESOLVED in #19372: `publish_conntrack`
(`build_conntrack_value_v4`/`_v6`) and the HA delta converter
(`pkg/daemon/daemon_ha_userspace_convert.go` `userspaceSessionState`) now stamp
each row's true `SESS_STATE_*` lifecycle state instead of hardcoding
`SESS_STATE_ESTABLISHED` (`4`): TCP maps bare SYN to `SYN_SENT` (`2`),
SYN-ACK / pending handshake to `SYN_RECV` (`3`), completed handshake to
`ESTABLISHED` (`4`), client/wire single-FIN to `FIN_WAIT` (`5`), server-only
FIN to `CLOSE_WAIT` (`6`), both FINs to `TIME_WAIT` (`7`), and RST to `CLOSED`
(`8`); non-TCP (UDP/ICMP/other) maps unreplied flows (`rev_packets == 0`) to
`NEW` (`1`) and replied flows (`rev_packets > 0`) to `ESTABLISHED` (`4`).
Transitions update the conntrack mirror strictly on edge events via `BPF_EXIST`
RMW (`restamp_bpf_conntrack_timeout_and_state` / `restamp_bpf_conntrack_state`)
with zero steady-state fast-path writes, and the budgeted periodic refresh
(`refresh_bpf_conntrack_last_seen`) advances `value.state` monotonically via
`advance_conntrack_state` so stale sibling replicas never regress live state.

## Per-zone, per-IP session-limit lifecycle (#2134; #3122 peer-synced fix; #2128 leak-fix; #10985 zone isolation; #11057 default quota; #18640 one charge per node; #19317 visibility/attribution/opt-out)

Junos `set security screen ids-option <name> limit-session
source-ip-based <n>` overrides the default per-source quota when `<n>` is
positive, and `source-ip-based unlimited` opts that screen profile out of
the default source quota (#19317). Globally, `set security flow
default-source-session-limit <n|unlimited>` overrides or disables the
built-in default of 4096 concurrent sessions per source IP, ingress zone,
and worker (`DEFAULT_MAX_SESSIONS_PER_SOURCE`) for all zones without an
explicit per-profile source limit. Configured screen source/destination
drops emit `"session-limit-src"` / `"session-limit-dst"` (ordinal 14,
event bit `1<<15` / `1<<16`), while default-quota drops emit the distinct
reason `"default-session-limit-src"` (ordinal 19, event bit `1<<21`,
`"default source session quota"`). Destination limits remain opt-in through
`destination-ip-based <n>`. The `SessionTable` owns per-zone,
per-IP counts (`session_limit_src_counts` / `session_limit_dst_counts`),
keyed by `(ingress_zone_id, IP)`, NOT by IP alone or by `ScreenState`. This
prevents sessions from other zones from consuming this zone's allowance.

**Counted-class predicate (#3122 / #10310 / #12179).** A session counts iff
it is forward-direction and is not a worker-local replica:
`!is_reverse && session_limit_origin_counted(origin)`. The predicate excludes
`WorkerLocalImport` while that origin means "a replica of a session authored
by this node's other RSS worker." Charging that replica again would make the
effective cap depend on replica fanout rather than logical sessions. The two
transient local seeds count toward the quota while they occupy worker-table
slots; their node-local HA provenance remains independent from quota
accounting. A demoted worker replica is deliberately re-tagged `SyncImport`
by `demote_owner_rg`, after which it is a true HA peer origin and must count.
True HA peer origins (`SyncImport` / `SharedMaterialize`) remain counted so a
standby cannot bypass the cap after failover — the #3122 limit-bypass fix is
preserved.

**One charge per node for fanned-out HA copies (#18640).** HA session sync
installs every peer session on EVERY worker as a `SyncImport` copy (the
`UpsertSynced` fan-out in `afxdp/ha/session_import.rs`), and `demote_owner_rg`
re-tags every worker's replica the same way. Charging each copy made a
standby's per-worker count the source's whole session total, N times the
logical sessions: a source the primary held under its per-worker cap (up to
`4096 × N`) was over the cap on every worker after failover, and every new flow
from it was dropped until the copies expired. A fanned-out copy
(`SyncImport`, and `SyncLiveness`, stored as `SyncImport`) now counts only on
the ONE worker that a process-keyed hash of its forward key, modulo the
fan-out width, designates (`session_limit_charges_fanout_copy`). Each worker
learns its (rank, width) in the bring-up's worker set at launch
(`WorkerLaunchPlan::session_limit_shard` →
`SessionTable::set_session_limit_shard`, which rebuilds the counts from the
slab). The node therefore charges each peer session once, spread across
workers the way RSS spreads local sessions; #3122 still holds because the
copies still count. A lone table (width 1, standalone tests) charges every
copy, as before.

Residual: the designation spreads a source's synced charges evenly across the
workers, while the primary charged each local session on the worker RSS
delivered it to. If RSS concentrated a source on one worker (L3-only UDP
hashing, for example), the primary capped it near one worker's limit. After
failover the standby's worker for that source holds only its share of the
charges, so it can admit more new flows than the primary would have. That is
still bounded by the `limit × N` node-wide figure that per-worker enforcement
allows for an evenly spread source.

Residual: the width is the bring-up set's size. Copies designated to a planned
worker whose table never comes up are charged nowhere, an undercount, which errs
toward admitting. Test builds count source decrements that find no count
(`session_limit_dec_underflows`); the #18640 cells assert it stays 0, because
the saturating decrement would otherwise hide a double decrement. `SharedMaterialize` / `SharedPromote` rows are the serving
worker's own copy and count there.

**The predicate is one function.** `SessionTable::session_limit_counted(key,
origin, is_reverse)` is the only counted-class test. Every increment, the sole
decrement in `remove_entry`, and every transition below evaluate it, so an
increment and its decrement always agree on a row.

**Count vs. HA Open delta are now SEPARATE conditions (#3122 / #12179).**
The fresh-install path increments the count for any counted-class session,
but an Open delta additionally requires a local, transferable origin: it
excludes peer-synced sessions, TUN-origin entries (#10038), and transient
seeds (#12179). A peer-synced session must NOT re-emit a delta (that would
echo the peer's own session back to it, a sync loop), and a transient seed
must remain node-local. Before #3122 the two shared one condition; they
diverged when true HA peer imports became counted without being echo-exported.

**Maintenance sites.** The source-IP count is always incremented at the two
CREATE sinks and decremented at the sole REMOVE sink to enforce the default
quota. The optional destination-IP mirror is gated by
`session_limit_active`. In-place HA origin transitions keep counted rows
balanced: an ordinary counted import → local promote and local → `SyncImport`
demote are count-neutral. A `WorkerLocalImport` replica → local promote or
`SyncImport` demote crosses from uncounted to counted and increments once. An
in-place ingress-zone change moves a counted session between zone/IP pairs.

| Transition | Site | Action |
|---|---|---|
| fresh install (local) | `install_with_protocol_with_origin` (next to the Open-delta push) | increment |
| peer-synced import (#3122) | `upsert_synced_with_origin` (after the insert) | increment |
| worker-local replica (#10310) | `upsert_synced_with_origin` (after the insert) | **none** until a promote or demote transition |
| any removal (expire / clear / RST / fabric-cancel / take_synced_local) | `remove_entry` success path (the sole removal sink) | decrement when counted |
| in-place HA promote synced→local | `update_session` promote branch (`mod.rs`) | transition-only (WLI→local increments; counted import→local none) |
| in-place HA demote local→synced | `demote_owner_rg` | transition-only, by the keyed predicate: a row that becomes a charged `SyncImport` copy increments, a counted local row that becomes an uncharged copy decrements (#18640) |
| worker launch | `set_session_limit_shard` | rebuild the counts from the slab under the new (rank, width) |

Removals are structurally exhaustive through `remove_entry`, so a future
delete site cannot forget the decrement; `remove_entry`'s decrement uses the
same counted-class predicate as the import/installation paths and therefore
balances peer-synced imports while excluding `WorkerLocalImport` replicas
until they transition. The re-install promote path (`take_synced_local` +
fresh install) decrements on the remove and increments on the re-install →
still nets to one. The in-place promote (`update_session`) is
transition-aware, as is demotion: a counted import→local or local→synced
transition is count-neutral, while a WorkerLocalImport→local or
WorkerLocalImport→SyncImport transition increments exactly once. There is no
double-count at failover or failback.
Every decrement uses `saturating_sub` and **evicts the zone/IP map entry the
moment its count reaches 0** — so the maps are bounded by distinct
zone/IP pairs with ≥1 live counted session (this is the #2128 fix: the read
path never inserts a phantom zero entry).

**Where the limit is CHECKED.** At the NEW-FLOW / session-MISS decision
in `afxdp/poll_descriptor` (`new_flow_session_limit_drop`), NOT in the
per-packet screen stage. The screen stage runs on every data packet of
every flow and before the session lookup; checking `count >= limit`
there would re-evaluate an established flow's own counted session and
self-drop it at the limit boundary. The new-flow check fires exactly once
per new flow, before its session exists, via a non-mutating query for the
`(ingress_zone_id, IP)` pair matching the profile's zone, and emits the
`session-limit-src` / `session-limit-dst` screen-drop event + counter.

**Optional destination-map gate and back-count-on-enable (#4377).**
`set_session_limit_active(active)` is driven by applied profiles with a
destination session limit; source-limit overrides do not enable it. The gate
controls only optional destination-IP accounting. Source counts remain always
maintained for the default source quota, even when no zone configures
`limit-session`. Disabling destination accounting clears that map, while
source counts remain current. On an OFF→ON edge, the setter rebuilds
destination counts from the live slab using the same
`!is_reverse && session_limit_origin_counted(origin)` predicate as the
install/removal sinks. This ensures every later destination decrement has a
matching increment; source counts need no rebuild. WorkerLocalImport replicas
remain excluded from both maps until the existing promote/demote transition
classifies them as counted.

Regressions: `session_limit_destination_backcount_on_enable_covers_preexisting_sessions`,
`session_limit_clear_on_disable`, and the two-zone
`session_limit_counts_and_thresholds_are_isolated_per_zone_10985` cell cover
the destination-map rebuild, source-map persistence, and threshold boundary.

**Per-worker scoping (#2186), without replica double-charging (#10310).**
Each worker owns its `SessionTable` by value, so source quotas are enforced
independently per worker and ingress zone. The unconfigured default is
4096 sessions per source IP, per zone, per worker; a positive configured
`source-ip-based <n>` replaces 4096 with `<n>` on each worker. With RSS
spreading flows across N workers, the effective admitted cap is approximately
`per_worker_limit × N`. A `WorkerLocalImport` replica of one logical flow
does not add another slot on every sibling, and neither does a fanned-out HA
`SyncImport` copy (#18640), so the same bound holds on a standby after
failover.

For example, on a 6-worker loss-userspace cluster, the default allows at most
approximately 24,576 sessions from one source IP in one ingress zone if RSS
distributes that source's flows evenly. Configuring
`limit-session source-ip-based 2` instead allows approximately 12. Operators
sizing a node-wide threshold should account for the worker count.

Decision record: `docs/research/2128-2134-screen-session-limit/plan.md`.

## Scan/sweep detection on the new-flow path (#2210; per-zone + bounded #2209)

Port-scan and IP-sweep follow the SAME structural rule as the per-IP
session limit above: the scan/sweep MUTATION runs at the NEW-FLOW /
session-MISS decision in `afxdp/poll_descriptor`
(`ScreenState::scan_sweep_drop_on_new_flow`), NOT on the per-packet
pre-session screen stage.

- **#2210 (count-after-lookup).** The pre-#2210 code ran IP-sweep on the
  per-packet stage, which executes BEFORE the session lookup and on every
  protocol — so mid-stream established TCP ACKs/data and UDP all counted
  toward the sweep. A single legitimate high-fan-out client (one host with
  live connections to many backends) would trip IP-sweep without ever
  sending a probe, and the original #867 ACK-evasion contract ("an ACK
  that matches a live session is not a sweep probe") was lost. Moving the
  mutation to the session-MISS hook means an established flow's packets are
  session HITS and never reach it, so only a genuinely-new flow counts.
  Port-scan keeps its TCP-initial-SYN gate; IP-sweep counts the new flow
  on any protocol (a session-miss ACK to many destinations is the
  ACK-evasion sweep it is meant to catch).

- **#2209 (per-zone + bounded).** The trackers are keyed by
  `(zone_id, src_ip)` (was a single global per-`src_ip` instance), so a
  source scanning zone `wan` no longer bleeds its count into the `dmz`
  threshold evaluation. The backing maps are bounded on both
  attacker-driven axes: `MAX_SOURCES_PER_ZONE` distinct sources per zone
  and `MAX_UNIQUE_PER_SOURCE` recorded entries per source (= the fixed
  detection count since #16498, see below). On a SOURCE-axis
  overflow the tracker SKIPS the new source (degrades to not-counting that
  source) and bumps a `skipped_pressure` counter — that can only make a
  drop verdict LESS likely, never grow without bound. The per-tick cleanup
  walks the source table (`HashMap::retain`, O(sources)) but removes at
  most `CLEANUP_BUDGET` entries per call, so the per-tick MUTATION cost is
  bounded; the real ceiling on the walk is the `MAX_SOURCES_PER_ZONE` cap
  on the table itself, with the budget spreading reclamation across ticks
  (`screen/scan.rs`). This mirrors the #2134/#2177 session-limit
  skip-on-full discipline.

- **#4114 (Junos µs-window semantics).** The port-scan / ip-sweep
  `threshold` is a Junos MICROSECOND detection WINDOW, and the detection
  COUNT is the fixed `SCAN_DETECT_COUNT` (10) in `screen/scan.rs`. The
  tracker resets its per-`(zone, src)` distinct-destination record each
  `window_micros` and fires once the record reaches 10.
  `MAX_UNIQUE_PER_SOURCE` was then purely a MEMORY bound (1024) — the
  fixed count sat well under it, so the verdict was never gated by the
  cap. This replaced the buggy pre-#4114 shape (a configurable COUNT over
  a hard-coded 10-second window plus a `MAX_UNIQUE_PER_SOURCE - 1`
  fail-closed clamp): a copied Junos `threshold 5000` was misread as a
  count and clamped to never-fire, while the default-armed sweep
  false-dropped normal browsing. The Go control plane
  (`pkg/config/compiler_security_screen.go`) defaults the window to
  5000 us (Junos default) and emits a commit-time ADVISORY
  (`validateScreenScanSweepWindows`) when a value falls outside the Junos
  [1000, 1000000] us range — the count->window migration net, never a
  hard reject (no-brick). `SCAN_DETECT_COUNT` mirrors the Go
  `scanSweepDetectCount`.

- **#16498 (per-source state capped at the detection count).** #4114
  left a 100x gap: detection fired at 10 distinct destinations, but each
  source kept inserting into a heap `FxHashSet` up to 1024 entries, the
  window reset's `clear()` retained that bucket allocation, and the
  least-suspicious eviction preserved the fullest sets — a
  spoofed-source fan-out flood could pin ~144 MiB (ip-sweep) + ~24 MiB
  (port-scan) of heap per worker per screened zone (~1 GiB at 6 workers
  with both screens on). `MAX_UNIQUE_PER_SOURCE` now EQUALS
  `SCAN_DETECT_COUNT` and the destinations live in an inline
  `[Option<T>; SCAN_DETECT_COUNT]` buffer in each source record: no
  per-source heap, nothing retained across a window reset, and no
  hashing of destinations 11-1024 for zero verdict gain. A distinct
  destination past the count is not stored; it counts on the existing
  `skipped_pressure` signal (as the old over-1024 path did) and the
  verdict — already true — is unchanged. Published bound: a saturated
  source record is 200 B (ip-sweep) / 64 B (port-scan), so both screens
  together cost at most 4096 x (200 + 64) B ~= 1.03 MiB per worker per
  zone for the per-source records (plus the unchanged source-axis index
  overhead).

- **Perf (#2209).** The per-packet `check_packet_with_zone_id` no longer
  clones the whole `ScreenProfile` per screened packet — it borrows it and
  copies only the small scalar thresholds it needs. The scan/sweep stage
  reads the profile by zone name only on the cold session-miss path.

Per-worker scoping applies identically to scan/sweep (each worker owns its
`ScreenState`), so the effective unique-entry count is multiplied by the
worker count, exactly as documented for the session limit above.

**Source-table saturation — bounded stalest-eviction (#2234, was MINOR-2).**
The per-zone source table is still capped at `MAX_SOURCES_PER_ZONE = 4096`
(memory never grows without bound), but the cap is no longer a HARD cliff. The
pre-#2234 behaviour SKIPPED a brand-new source once the zone was full, so a
high-cardinality spoofed-source flood that filled the table could prevent a
*subsequently-arriving* genuine scanner from being tracked — and therefore
from being detected — until entries expired (which the attacker could defer
indefinitely by keeping its 4096 sources fresh). That was a detection-DoS: it
never fail-opened the *forwarding* path, but it suppressed scan/sweep
*detection*.

The new-source path now makes BOUNDED room instead of skipping. When a brand-
new `(zone, src_ip)` arrives at a full zone, the tracker samples at most
`EVICT_SCAN_LIMIT = 64` SAME-ZONE sources from a PER-ZONE source index
(`per_zone_srcs`, #4890), reclaims the first expired same-zone window it finds,
and if none is expired evicts the LEAST-SUSPICIOUS live same-zone entry within
that sample — the one with the FEWEST accumulated distinct destinations,
breaking ties on the stalest `window_start` (#4418). A brand-new decoy source
sits at count 1, while a slow scanner that has already probed several
destinations sits near the detection count, so a flood of fresh decoys evicts
one another (or the lowest-count live entry) and CANNOT displace a
near-threshold slow scanner. The pre-#4418 policy evicted the stalest
`window_start` regardless of count, which let an attacker keeping the table
full of fresher decoys evict a slow scanner whose window opened earlier (its
old-but-LIVE window made it "stalest") — reopening the slow-scan evasion on the
source-saturation axis.

Because the sample is drawn from the TARGET zone's OWN index, every one of the
`EVICT_SCAN_LIMIT` examined entries is a same-zone candidate and the budget is
never consumed by other zones. Since this path only runs when the target zone
alone holds `>= MAX_SOURCES_PER_ZONE` keys (>> `EVICT_SCAN_LIMIT`), a same-zone
victim is ALWAYS found and a fresh real scanner is ALWAYS admissible under
saturation — regardless of how the zones interleave in the global `per_src`
table. The pre-#4890 search instead sampled a fixed GLOBAL prefix of `per_src`
(`iter().take(EVICT_SCAN_LIMIT)`, budget counting EVERY iterated entry,
same-zone or not); in a many-zone / sparse-interleave table whose first
`EVICT_SCAN_LIMIT` global positions held no target-zone entry, eviction found
no victim, the fresh scanner was skipped, its distinct-destination count never
accrued, and port-scan / ip-sweep detection never fired for it even though its
packets were still forwarded (the #4890 fail-open of DETECTION; forwarding was
never fail-open). The per-new-flow worst case is O(`EVICT_SCAN_LIMIT`), NOT an
O(sources) min-scan over 4096 entries, which under a saturation flood would
itself be an O(n)-per-packet amplifier. The per-zone source count AND the
victim-search domain are both served by `per_zone_srcs` (its `.len()` is the
O(1) cap test), so the only walk is the bounded same-zone sample. The
skip-on-full fallback (`skipped_pressure`) remains only as a defensive guard —
still bounded, still never fail-open.

Each eviction bumps `evicted_pressure` (surfaced via
`ScreenState::scan_sweep_evicted_pressure`), and a rare LOGARITHMIC threshold
crossing (powers of two in the cumulative eviction count) emits a
`scan-table-pressure` screen event so the operator is told the detector is
saturated — at a handful of alarms under a sustained flood, never per-flow
(honouring the no-per-packet-logging rule). Defence-in-depth mitigations still
apply: anti-spoofing / uRPF upstream reduces the spoofed-source axis, and the
`skipped_pressure` / `evicted_pressure` signals surface the pressure.

**Window-aware cleanup floor — no time-cap evasion (#4379/#4418).** The
periodic budgeted cleanup (above) reaps an entry only once it has been idle
longer than the reap FLOOR. That floor is the LONGEST detection window
(`threshold`, microseconds) configured across the live screen profiles
(`scan_cleanup_floors` in `screen/mod.rs`), so an accumulating
distinct-destination set is never reclaimed before the operator's own
detection window could still fire on it. A pre-#4379 fixed 1s floor reaped the
set for any window > 1s → a slow scan spread across the window EVADED
detection (fail-open). The floor is clamped to `MAX_CLEANUP_WINDOW_MICROS` so a
floor beyond any configurable window cannot retain dead weight forever; #4418
raised that ceiling from a 5-minute cap to the u32 `threshold` type maximum
(~71.6 min), because the 5-minute cap re-reaped an accumulating set at 300s for
any configured window > 5 min — reopening the same evasion for that pathological
band. A >5min window is far outside the Junos `[1000, 1000000]` us range and
already draws a commit-time advisory (`validateScreenScanSweepWindows`), but the
dataplane must not silently reopen the evasion for a value the operator was
merely WARNED about, not rejected. Because a `threshold` is a `u32`, the u32-max
ceiling never clamps a configurable window, so the evasion is closed for EVERY
configurable window. This is a RECLAMATION-TIMING bound only: `MAX_SOURCES_PER_
ZONE` / `MAX_UNIQUE_PER_SOURCE` are enforced at INSERT time, so the table stays
bounded regardless of the window — a 71-min worst case is bounded by the SAME
4096-source / 10-entry inline buffers (#16498) as a 5-second window; a longer
floor only defers reclamation of idle entries.

## TCP SYN-check selectors on the transit session-miss path (#4400/#10270/#10703)

The transit session-MISS gate runs after HA resolution and before either
`ForwardCandidate` or `MissingNeighbor` can install a new session. By default,
every non-SYN TCP miss drops: this closes the #10270 ACK/PSH/data gap and
prevents stale packets from forwarding without conntrack state. Bare RST/FIN
misses always drop as well (#4400), avoiding immediately-closing table entries.

`security flow tcp-session no-syn-check` is the explicit Junos opt-out. The
Go snapshot carries it into `ForwardingState`; when set, non-closing TCP
session misses such as ACK/PSH may seed a policy-permitted transit session for
mid-stream pickup after failover or on asymmetric routes. `strict-syn-check`
is also carried; it forces SYN-first admission and takes precedence if both
selectors are set. Absent either knob, xpf keeps its fail-closed SYN-first
default. Existing and HA-synced hits do not reach the miss gate; a separate
pre-lookup hit guard drops TCP packets that carry none of ACK, SYN, FIN, or RST.
This covers NULL, PSH-only, and other ACK-less non-SYN/non-closing anomalies
before they refresh `last_seen` or complete a pending handshake. ACK-bearing
control/data, SYN-bearing packets (including SYN+PSH), and FIN/RST teardown
packets retain their normal hit behavior. The guard applies independently of
the opt-in stateless flag screens; `no-syn-check` remains a new-flow/miss
selector and does not admit ACK-less anomalies on an existing hit.

Both drops are counted in aggregate `screen_drops` flow statistics (no per-reason
ordinal and no per-packet event, to avoid a flood becoming a log storm). The
session-MISS gate applies only to transit dispositions. Host-inbound
`LocalDelivery` still declines to cache non-SYN first packets but delivers them
to the local kernel stack, so a peer teardown for a firewall-originated
connection is not lost.
Fabric-ingress session misses take the same policy path as local transit; a
legitimate cross-chassis flow arrives as an existing synced-session hit.

## Why a slab + integer handles

Pre-#964 the table was `HashMap<Key, Arc<SessionEntry>>`. Reverse-NAT
and alias lookups now run 2.2–2.3× faster because integer handles are
cheap to compare and the slab layout fits more entries per cache line.
The owner-RG export path took a 2× regression on a rare HA codepath
that's known and accepted; see PR #1182 for the trade-off.
