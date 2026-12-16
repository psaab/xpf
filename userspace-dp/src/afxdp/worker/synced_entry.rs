//! `SyncedSessionEntry`: a session as the HA sync path and the shared session maps
//! carry it between workers, and its one mapping to an install request.
//!
//! Split out of `worker/mod.rs` by #9412. The close-class field and the install
//! constructor would have pushed that file past the 2000-LOC [REFACTOR] floor
//! (docs/engineering-style.md, "Modularity discipline"). This is pure code motion:
//! the struct and its impl are unchanged, and they are re-exported at the old
//! path, `afxdp::worker::SyncedSessionEntry`.

use super::*;

#[derive(Clone, Debug)]
pub(crate) struct SyncedSessionEntry {
    pub(crate) key: SessionKey,
    pub(crate) decision: SessionDecision,
    pub(crate) metadata: SessionMetadata,
    /// Ordinary source-NAT origin carried across the HA session-sync wire.
    pub(crate) source_nat_static: Option<bool>,
    /// #9951: exact inter-VRF leak incarnation used by the cached resolution.
    /// This is an in-process worker/shared-map stamp, not HA wire data; a peer
    /// import re-resolves locally before forwarding.
    pub(crate) leak_incarnation: u64,
    pub(crate) origin: SessionOrigin,
    pub(crate) protocol: u8,
    pub(crate) tcp_flags: u8,
    /// #2170 HA install generation, mirrored from the Go cluster apply
    /// layer. 0 means unknown/legacy. The local-origin entries (forwarding
    /// learn, tunnel, promote, etc.) leave this 0 — only SyncImport entries
    /// from the peer carry a meaningful generation, and the guards only act
    /// when BOTH the stored and incoming generations are non-zero, so
    /// local-origin entries fall back to today's unconditional behavior.
    pub(crate) generation: u64,
    /// #5212: the stable RT_FLOW session id (`alloc_session_id` namespace)
    /// belonging to a forward entry, carried in its HA sync record. Local
    /// FORWARD publishes copy it from the installed entry
    /// (`forward_synced_entry`); a peer-synced import
    /// (`build_synced_session_entry`) adopts it instead of minting a fresh id,
    /// so the standby's SESSION_CLOSE RT_FLOW correlates with the primary's
    /// SESSION_CREATE across HA nodes. A legacy import carrying 0 falls back
    /// to `alloc_session_id()` (rolling-upgrade safe). #14667/#18718:
    /// reverse companions carry their forward's exact full ID, including
    /// the worker namespace. The HA reverse synthesizer, local `ReverseFlow`
    /// publisher, and live-reply synthesizer all preserve that identity, so
    /// distinct worker counters cannot alias and identity-captured deletes
    /// remain stable across siblings.
    pub(crate) session_id: u64,
    /// #9412: the session's TCP close class on the HA wire (`0` = open or not
    /// carried), from `SessionSyncRequest.tcp_close_class` on a peer import.
    /// `upsert_synced_with_origin` applies it. Local publishes carry `0`.
    pub(crate) tcp_close_class: u8,
    /// #10888: the owning node's TCP handshake state (`0` = legacy/established).
    /// `upsert_synced_with_origin` applies it independently of close class.
    pub(crate) tcp_handshake_state: u8,
    /// #16217 (export stamp) + #16019 fold 2: actual reverse-direction
    /// packets the serving node has forwarded for this tuple,
    /// snapshotted onto the shared row at publish/restamp time from
    /// the live forward entry's admitted `counters.rev_packets`
    /// (`rev_packets_wire_for`). Synced rows otherwise carry no
    /// counters, so this is the only node-wide reverse-service
    /// evidence `shared_completion_evidence` and the pressure-shed
    /// shared fence (`shared_session_replied`) may read. A synthesized
    /// reverse companion is published with 0 here; mere existence
    /// proves nothing. Never set from a handshake wire.
    pub(crate) rev_packets: u64,
    /// #16217 (adoption evidence): actual forward-direction packets
    /// the serving node has admitted for this tuple, snapshotted
    /// alongside `rev_packets`. Synced rows otherwise carry no
    /// counters; the fabric-adoption gate reads this (with
    /// `rev_packets`) only for a `HandshakePending` row, so a
    /// zero-traffic pending row never qualifies. Monotonic per
    /// incarnation at publish, exactly like `rev_packets`.
    pub(crate) fwd_packets: u64,
    /// #18742 Cycle 3: greatest admitted-packet timestamp observed from a
    /// worker outside this row's owning session-id namespace. It comes from
    /// the dedicated packet clock, never expiry/HA `last_seen_ns`; GC-only
    /// re-stamps therefore cannot refresh sibling evidence. Node-local shared
    /// evidence only; never part of SessionDelta / HA wire data.
    pub(crate) sibling_last_seen_ns: u64,
    /// #19026: greatest admitted-packet timestamp published by ANY worker on
    /// this node for this row — the owning (minting) worker included, unlike
    /// `sibling_last_seen_ns`. Node-local shared evidence only; never part of
    /// SessionDelta / HA wire data.
    pub(crate) last_served_ns: u64,
    /// #14303: the PPTP call-id pair (`PptpCall::to_wire_call_ids`) for a
    /// `Pptp(handle)` forward session, `PPTP_CALL_IDS_ABSENT` (0) otherwise.
    /// Carried on the shared entry so the coordinator bulk export and the
    /// tunnel-remap purge — which iterate the shared map and have no worker
    /// `SessionTable` association table to consult — can stamp the same pair
    /// the incremental producers stamp via `pptp_call_ids_wire_for`. Set from
    /// the verified wire pair at HA import; local publishes leave 0 because
    /// the owning worker stamps its own Open delta from its live table, and
    /// this entry's pair is only read when re-exporting a peer-originated
    /// session this node adopted.
    pub(crate) pptp_call_ids: u64,
    /// #16615/#17683: exact persistent lease allocator/incarnation hold.
    pub(crate) persistent_lease_hold: Option<crate::nat::PersistentLeaseHold>,
    /// #18792: monotonic nanosecond timestamp when this logical incarnation
    /// was first created/imported on this node. Preserved across
    /// same-incarnation re-imports/publishes; used by `list_sessions_by_policy`
    /// (`before_secs`) and `SharedSessionSweeper`.
    pub(crate) created_ns: u64,
    /// #18792: monotonic nanosecond timestamp of the latest observed activity
    /// (import, refresh, packet service, or `#2120` self-heal). Monotonic max
    /// across same-incarnation re-imports/publishes.
    pub(crate) last_activity_ns: u64,
    /// #18792: monotonic nanosecond timestamp when this off-RG synced row
    /// first crossed its inactivity deadline while held on standby (`#2120`
    /// HOLD anchor). Zero until first held.
    pub(crate) first_held_ns: u64,
    /// #18792: idle expiry duration in nanoseconds for this shared row. Zero
    /// falls back to the protocol/TCP-state default at sweep time.
    pub(crate) expires_after_ns: u64,
    /// #18792: RG epoch observed when this row was imported/published or last
    /// self-healed (`#2120` activation self-heal edge).
    pub(crate) seen_rg_epoch: u32,
    /// #18792: bitmask of workers (`1u128 << worker_id`) currently holding a
    /// materialized local `SessionTable` copy of this incarnation. Maintained
    /// under the `shared_sessions` shard lock while holding `TupleGate`
    /// `InstallPermit` (and cleared on worker-local remove/reap and worker
    /// retirement). Non-zero causes `SharedSessionSweeper` to skip the row.
    pub(crate) materialized_workers: u128,
}

// #18792: pin `SyncedSessionEntry` layout size ceiling at compile time so
// unexpected growth in the 64-way sharded shared-session table is caught immediately.
const _: () = assert!(std::mem::size_of::<SyncedSessionEntry>() <= 512);

impl crate::session::SessionDelta {
    /// #17122 (R4-Q05-02): THE mapping from a shared `SyncedSessionEntry`
    /// to a `SessionDelta` — the single construction the HA bulk export
    /// (Open) and the tunnel-remap purge (Close) both go through.
    ///
    /// This exists because the two call sites previously hand-wrote the
    /// same 21-field literal, and both copies shipped HA bugs when a
    /// field changed: #14303 (`pptp_call_ids: 0` withheld PPTP sessions
    /// on failover-after-resync) and #14960 (`fabric_redirect_sync:
    /// true` + `session_id: 0` on every bulk-exported plain session).
    /// The compiler only forces that a value is present, not that it is
    /// the right one, so every carried field is read from `entry` here
    /// and nowhere else: a new `SessionDelta` field fails compilation
    /// until this constructor sets it (entry constructors elsewhere
    /// must still populate any new `SyncedSessionEntry` field).
    ///
    /// Carried from the entry: `key`, `decision`, `metadata`,
    /// `source_nat_static`, `origin`, `session_id`, `tcp_close_class`,
    /// `tcp_handshake_state`, `pptp_call_ids`, `created_ns`, `last_activity_ns`
    /// (into `last_seen_ns`), and the packet counters (`fwd_packets` /
    /// `rev_packets`; the shared row snapshots no byte counts, so both byte
    /// legs stay 0). `fabric_redirect_sync` is derived from the disposition in
    /// this one place — exactly as both encoder legs compute
    /// `fabric_redirect_sync || disposition == FabricRedirect` (#14960).
    ///
    /// No-local-snapshot defaults, set once here: `provenance:
    /// Incremental`, `bulk_resync: false`, `is_admission: false`,
    /// `policy_generation: 0`, `purge_retirement: false`, and
    /// `observed_tos` / `observed_tcp_flags` / `app_id` all 0/unknown.
    ///
    /// #20294: shared-only RT_FLOW close callers (`emit_shared_sweeper_close`,
    /// `emit_unmaterialized_rt_flow_close`) MUST use
    /// [`Self::without_unmeasured_rt_flow_volume`] before handing this delta to
    /// `emit_session_close_rt_flow`, because the shared row never measures byte
    /// totals and exporting nonzero packets beside zero bytes fabricates
    /// zero-byte packet volume in RT_FLOW / NetFlow / IPFIX close records.
    ///
    /// Callers that need a different value for a field the entry owns
    /// override it with struct-update syntax so the deliberate
    /// divergence stays visible at the call site (the purge's
    /// `source_nat_static: None` / `fabric_redirect_sync: false`), and
    /// the bulk export restamps `tcp_handshake_state` from node-wide
    /// completion evidence after construction (#16217).
    pub(crate) fn from_shared(
        entry: &SyncedSessionEntry,
        kind: crate::session::SessionDeltaKind,
    ) -> Self {
        Self {
            provenance: crate::session::ExportProvenance::Incremental,
            kind,
            key: entry.key.clone(),
            decision: entry.decision,
            metadata: entry.metadata.clone(),
            source_nat_static: entry.source_nat_static,
            policy_generation: 0,
            origin: entry.origin,
            fabric_redirect_sync: entry.decision.resolution.disposition
                == crate::afxdp::ForwardingDisposition::FabricRedirect,
            created_ns: entry.created_ns,
            last_seen_ns: entry.last_activity_ns,
            counters: crate::session::SessionCounters {
                fwd_packets: entry.fwd_packets,
                fwd_bytes: 0,
                rev_packets: entry.rev_packets,
                rev_bytes: 0,
            },
            observed_tos: 0,
            observed_tcp_flags: 0,
            session_id: entry.session_id,
            bulk_resync: false,
            is_admission: false,
            tcp_close_class: entry.tcp_close_class,
            tcp_handshake_state: entry.tcp_handshake_state,
            pptp_call_ids: entry.pptp_call_ids,
            purge_retirement: false,
            app_id: 0,
        }
    }

    /// #20294: return a copy suitable for RT_FLOW `SESSION_CLOSE` export from
    /// a shared-only row where byte volume was never measured. Any leg with
    /// nonzero packets and zero bytes is omitted (zeroed) so RT_FLOW / NetFlow
    /// / IPFIX never emit nonzero packet counts beside fabricated zero bytes.
    pub(crate) fn without_unmeasured_rt_flow_volume(&self) -> Self {
        let mut out = self.clone();
        if out.counters.fwd_packets > 0 && out.counters.fwd_bytes == 0 {
            out.counters.fwd_packets = 0;
        }
        if out.counters.rev_packets > 0 && out.counters.rev_bytes == 0 {
            out.counters.rev_packets = 0;
        }
        out
    }
}

impl SyncedSessionEntry {
    /// #19372: derive the BPF conntrack mirror `SESS_STATE_*` byte from this
    /// synced entry's wire lifecycle fields.
    #[inline]
    pub(crate) fn conntrack_state(&self) -> u8 {
        crate::session::conntrack_state_from_wire(
            self.protocol,
            self.tcp_close_class,
            self.tcp_handshake_state,
            self.rev_packets,
        )
    }

    /// #17058: the reverse construction — `SessionTable::synced_entry_for`
    /// builds one of these from a live table row in one lookup. Callers
    /// that hold a live row (policy-delete probe, shared promote) MUST
    /// route through it rather than hand-building a literal: a literal
    /// compiles only because every new field gets a default, and
    /// silently turns "unknown" into a value (the #12187
    /// `source_nat_static: None` divergence).
    ///
    /// #9412: THE mapping from a synced entry to an install request, used by the
    /// two installers that take a synced entry as-is and by the #9412
    /// acceptance fixture. A field dropped here (such as the close class this
    /// issue carries) is dropped for all of them at once, so the acceptance
    /// cells see it. A hand-built literal in the fixture could not.
    ///
    /// Consumes `self` and moves every field, exactly like the literals it
    /// replaces: no clone, and no policy-counter `Arc` bump on the import path.
    /// #18739: `generation` is carried to seed `node_served_seen_shared_generation`
    /// so the install baseline matches `shared_node_served_evidence::shared_incarnation`.
    pub(crate) fn into_session_install(self, now_ns: u64) -> crate::session::SessionInstall {
        crate::session::SessionInstall {
            key: self.key,
            decision: self.decision,
            metadata: self.metadata,
            source_nat_static: self.source_nat_static,
            origin: self.origin,
            now_ns,
            protocol: self.protocol,
            tcp_flags: self.tcp_flags,
            generation: self.generation,
            session_id: self.session_id,
            tcp_close_class: self.tcp_close_class,
            tcp_handshake_state: self.tcp_handshake_state,
            persistent_lease_hold: self.persistent_lease_hold,
            fwd_packets: self.fwd_packets,
            rev_packets: self.rev_packets,
        }
    }
}
