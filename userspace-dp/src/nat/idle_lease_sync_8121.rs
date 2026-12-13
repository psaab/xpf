//! #8121: export/import for an IDLE persistent-NAT lease.
//!
//! #7360 reconstructs a persistent lease on the standby by deriving it from the
//! synced sessions that hold it. That reaches every lease with live flows —
//! which is every lease session sync can observe, since a lease is learned FROM
//! a session. An idle lease (`active_flows == 0`, `expires_at_ns > now_ns`) has
//! no session to be derived from, yet on the active node it is still live and
//! still reusable: `reuse_existing_lease_locked` admits it on
//! `active_flows > 0 || expires_at_ns > now_ns`. That population is what this
//! module carries.
//!
//! # Four things a lease record must not do
//!
//! 1. **Never carry `active_flows`.** The standby installs a strict SUBSET of
//!    what the active sends (#6600 `RejectedReserve`, #5674 `RejectedCapacity`,
//!    #2170 stale-generation, #7188's discriminator withhold). A carried count
//!    credits the lease for sessions this node does not hold, so it never
//!    reaches zero, never enters `lease_expirations`, and no GC path can
//!    reclaim it. An imported idle lease starts at 0 — legitimately, which is
//!    what makes this a different record shape rather than an extension of the
//!    session one.
//!
//!    #8615 needs that count for the SHOW table and does NOT relax this rule:
//!    it adds a SEPARATE `DisplayLeaseRecord` / `DisplayLeaseWire` with its own
//!    one-way verb, and no conversion into `IdleLeaseRecord` exists. So the
//!    count is not merely unused on the import path — it is unrepresentable
//!    there, which is the difference between a rule and a convention.
//!
//! 2. **Never carry `expires_at_ns` verbatim.** It is derived from
//!    `monotonic_nanos()` (`CLOCK_MONOTONIC`), which is boot-relative and
//!    node-local: a node up ten days reads a value sent by a node up one hour
//!    as long expired. The record carries REMAINING lifetime and the receiver
//!    computes `now_ns + remaining_ns` — the #7095 hazard class.
//!
//! 3. **Never carry `addr_index`.** It is a POSITION in the pool address list,
//!    and the same position is the same address only while both nodes hold
//!    identical pool ordering. The record carries the translated ADDRESS and
//!    the receiver resolves the index locally, refusing a lease whose address
//!    its own pool does not contain. Same hazard class as 2, one level over.
//!
//! 4. **A port-bearing import must claim its port.** An idle PAT lease still
//!    HOLDS its occupancy bit — the bit is freed on the EXPIRY path
//!    (`free_translated_port` in `reuse_existing_lease_locked`'s expired arm),
//!    not when the last flow closes, which is precisely why the tuple is still
//!    reusable. Installing the lease without the bit would let a local flow
//!    mint the same `(address, port)` — the duplicate translated identity this
//!    allocator exists to prevent — and would then have the lease's own expiry
//!    free a bit belonging to that other flow. So the import claims the bit and
//!    REFUSES the lease if it cannot.
//!
//!    Imports check every permitted remote against live address-only and PAT
//!    owners: `(host, port)` is exact, `(host, 0)` is a target-host wildcard,
//!    and `permit_any_remote` covers every remote. Every address-only import
//!    also counts against the shared `max_tracked_flows` lease-table cap.


use super::allocator::{
    DeterministicV4, DeterministicV6, MAX_PERSISTENT_PERMITTED_REMOTES, PersistentLease,
    PersistentPermissionScope, PersistentPermissions, PersistentSourceKey, PortAllocator,
    TranslatedTuple,
};
use std::sync::LazyLock;

static EMPTY_PERMISSION_SCOPE: LazyLock<PersistentPermissionScope> =
    LazyLock::new(PersistentPermissionScope::default);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeterministicPortedIdentity {
    V4(DeterministicV4),
    V6(DeterministicV6),
}
use std::net::IpAddr;

/// One idle lease in the shape a peer can act on: identity, permissions, and lifetime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdleLeaseRecord {
    pub(crate) protocol: u8,
    pub(crate) src_ip: IpAddr,
    pub(crate) src_port: u16,
    /// #10018: source-identity lease reuse is partitioned by routing domain,
    /// while the allocator's translated `(address, port)` occupancy remains
    /// shared across tenants. This value must cross the idle-lease channel;
    /// dropping it would make the standby merge two VRFs back into one lease.
    pub(crate) routing_scope: u32,
    /// #14322: egress-zone scope of this record's grant bucket.
    pub(crate) egress_scope: u32,
    /// #16877: original packet from-zone used to mint this grant bucket.
    /// Older sync frames omit it; such imports remain ineligible for the
    /// non-zone inbound fallback, which cannot invert `egress_scope`.
    pub(crate) mint_from_zone: Option<String>,
    /// Legacy in-process field; endpoint-independent lease keys never use it.
    pub(crate) remote: Option<(IpAddr, u16)>,
    pub(crate) permit_any_remote: bool,
    pub(crate) permitted_remotes: Vec<(IpAddr, u16)>,
    /// The translated ADDRESS, never the pool index (see module note 3).
    pub(crate) translated_ip: IpAddr,
    pub(crate) translated_port: u16,
    /// #6041: an address-only lease owns no occupancy bit.
    pub(crate) address_only: bool,
    pub(crate) deterministic: bool,
    pub(crate) deterministic_identity: Option<DeterministicPortedIdentity>,
    /// REMAINING lifetime, never an absolute deadline (see module note 2).
    pub(crate) remaining_ns: u64,
    pub(crate) timeout_ns: u64,
}

/// #8615: one persistent lease as the SHOW table needs it — identity, lifetime,
/// AND the live-flow count.
///
/// Deliberately NOT an extension of `IdleLeaseRecord`, and deliberately without
/// a conversion into it. `IdleLeaseRecord` is what a peer can IMPORT, and
/// design note 1 forbids carrying `active_flows` on that record for a reason
/// that has nothing to do with display. Keeping the two types separate is what
/// makes the rule structural: there is no widening of the import record to
/// review, and no path by which a count can arrive at `import_idle_lease`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DisplayLeaseRecord {
    pub(crate) protocol: u8,
    pub(crate) src_ip: IpAddr,
    pub(crate) src_port: u16,
    /// #10018: display rows retain the lease's routing domain too, so the
    /// operator can distinguish overlapping subscriber identities.
    pub(crate) routing_scope: u32,
    /// #14322: aggregated display rows report the unscoped bucket.
    pub(crate) egress_scope: u32,
    /// Legacy in-process field; endpoint-independent lease keys never use it.
    pub(crate) remote: Option<(IpAddr, u16)>,
    pub(crate) permit_any_remote: bool,
    pub(crate) permitted_remotes: Vec<(IpAddr, u16)>,
    pub(crate) translated_ip: IpAddr,
    pub(crate) translated_port: u16,
    pub(crate) address_only: bool,
    pub(crate) deterministic: bool,
    pub(crate) deterministic_identity: Option<DeterministicPortedIdentity>,
    /// RAW remaining lifetime. Meaningful only when `active_flows == 0`; see
    /// `export_display_leases`.
    pub(crate) remaining_ns: u64,
    pub(crate) timeout_ns: u64,
    /// The whole reason this record exists. Never sent to a peer.
    pub(crate) active_flows: u32,
}

/// What an import did. Every refusal is named rather than folded into a bool,
/// because they have different operator remedies: a busy identity means the
/// nodes disagree about who owns an identity, while capacity means this node's
/// bounded lease table is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdleLeaseImport {
    Installed,
    /// A local clear fence still rejects this peer record. Kept separate from
    /// ordinary existing leases so a pure stale batch is observable.
    SkippedClearFenced,
    /// A lease already exists for this source. The LOCAL one wins — it may hold
    /// live flows this node is forwarding, and those outrank a remote idle
    /// record by definition.
    SkippedExisting,
    /// Already expired by the time it arrived (or sent with no lifetime left).
    SkippedExpired,
    /// This node's pool does not contain the translated address.
    SkippedUnknownAddress,
    /// A PAT occupancy bit is already held here, so installing the lease would
    /// duplicate a translated identity (module note 4).
    SkippedPortBusy,
    /// The reverse identity for the imported lease is already held by a live
    /// PAT or address-only owner. Covers both PAT and address-only imports;
    SkippedIdentityBusy,
    /// Import would exceed the bounded persistent lease table after the
    /// pressure-GC pass.
    SkippedCapacity,
}

impl PortAllocator {
    /// Every locally owned lease that is idle and still inside its persistence
    /// timeout. Imported leases remain peer-owned until this node becomes
    /// primary or a local flow completes successfully; tentative reserves,
    /// rollbacks and inbound-holder releases do not promote them. This prevents
    /// standby echoing, receiver-clock lifetime refresh and retired-lease
    /// resurrection. A lease with live flows is not exported either: the peer
    /// rebuilds it from sessions, and sending both would race two mechanisms
    /// onto one key.
    pub(crate) fn export_idle_leases(&self, now_ns: u64) -> Vec<IdleLeaseRecord> {
        let mut live = self.lock_live();
        live.prune_expired_persistent_nat_clear_fences(now_ns);
        live.persistent_by_source
            .iter()
            .filter(|(_, lease)| {
                !lease.revoked
                    && !lease.pcp_pinned
                    && lease.active_flows == 0
                    && lease.expires_at_ns > now_ns
                    && !lease.imported
            })
            .flat_map(|(key, lease)| {
                let permissions = live.persistent_permissions.get(key);
                let mut buckets: Vec<(u32, &PersistentPermissionScope)> = permissions
                    .map(|set| set.scopes.iter().map(|(s, g)| (*s, g)).collect())
                    .unwrap_or_default();
                if buckets.is_empty() {
                    buckets.push((0, &EMPTY_PERMISSION_SCOPE));
                }
                buckets.sort_unstable_by_key(|(s, _)| *s);
                buckets
                    .into_iter()
                    .map(move |(egress_scope, grants)| {
                        let mut permitted_remotes: Vec<(IpAddr, u16)> =
                            grants.remotes.iter().copied().collect();
                        permitted_remotes.sort_unstable();
                        IdleLeaseRecord {
                            protocol: key.protocol,
                            src_ip: key.src_ip,
                            src_port: key.src_port,
                            routing_scope: key.routing_scope,
                            egress_scope,
                            mint_from_zone: grants.mint_from_zone.clone(),
                            remote: None,
                            permit_any_remote: grants.any_remote,
                            permitted_remotes,
                            translated_ip: lease.translated.ip,
                            translated_port: lease.translated.port,
                            address_only: lease.address_only,
                            deterministic: lease.deterministic,
                            deterministic_identity: lease.deterministic_identity,
                            remaining_ns: lease.expires_at_ns.saturating_sub(now_ns),
                            timeout_ns: lease.timeout_ns,
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }
    /// Transfer imported leases to this node when HA makes it the sole local
    /// owner. The sweep is called only after every local RG is active; late
    /// sync batches promote only their newly installed records under the same
    /// gate. Keeping this allocator-local preserves #10789-F4 no-echo behavior
    /// while standby, but lets the new primary re-advertise idle copies after
    /// failover (including inbound-only bindings without a local outbound
    /// flow completion).
    pub(crate) fn promote_imported_persistent_leases(&self) {
        let mut live = self.lock_live();
        for lease in live.persistent_by_source.values_mut() {
            if lease.imported && !lease.revoked {
                lease.imported = false;
            }
        }
    }

    /// Promote only the imported record installed by a late sync batch.
    /// Unlike the activation-edge sweep, this must not change ownership of
    /// unrelated imported leases when a batch is partial or refused.
    pub(crate) fn promote_imported_persistent_lease_record(&self, record: &IdleLeaseRecord) {
        let key = PersistentSourceKey {
            protocol: record.protocol,
            src_ip: record.src_ip,
            src_port: record.src_port,
            routing_scope: record.routing_scope,
            remote: None,
        };
        let mut live = self.lock_live();
        let translated = TranslatedTuple {
            ip: record.translated_ip,
            port: record.translated_port,
        };
        if let Some(lease) = live.persistent_by_source.get_mut(&key) {
            if lease.imported && !lease.revoked && lease.translated == translated
                && lease.address_only == record.address_only
                && lease.deterministic == record.deterministic
                && lease.deterministic_identity == record.deterministic_identity
            {
                lease.imported = false;
            }
        }
    }

    /// Test-only readback for asserting lease ownership and normalized expiry
    /// without inferring them solely from export counts.
    #[cfg(test)]
    pub(crate) fn debug_idle_lease_state(
        &self,
        record: &IdleLeaseRecord,
    ) -> Option<(bool, u64, u64)> {
        let key = PersistentSourceKey {
            protocol: record.protocol,
            src_ip: record.src_ip,
            src_port: record.src_port,
            routing_scope: record.routing_scope,
            remote: None,
        };
        self.lock_live()
            .persistent_by_source
            .get(&key)
            .map(|lease| (lease.imported, lease.expires_at_ns, lease.timeout_ns))
    }

    /// #8615: every persistent lease this node would HONOUR, for DISPLAY only.
    ///
    /// The filter is `reuse_existing_lease_locked`'s own admission predicate —
    /// `active_flows > 0 || expires_at_ns > now_ns` (`allocator.rs:2020`) — so
    /// the table answers exactly "which bindings will this node reuse", rather
    /// than a separate notion of liveness that could disagree with the
    /// allocator's.
    ///
    /// THIS RECORD MUST NEVER REACH THE SYNC PATH. It carries `active_flows`,
    /// which this module's design note 1 forbids on the record a peer imports:
    /// the standby installs a strict SUBSET, so a carried count credits a lease
    /// for sessions that node does not hold, it never reaches zero, never
    /// enters `lease_expirations`, and no GC path can reclaim it. That rule is
    /// about the record an IMPORT can receive. It is kept true here by keeping
    /// the two record types DISTINCT rather than by discipline at call sites:
    /// `import_idle_lease` takes an `IdleLeaseRecord`, and no conversion from
    /// this type to that one exists, so the count is not merely unused on the
    /// import path — it is unrepresentable there.
    pub(crate) fn export_display_leases(&self, now_ns: u64) -> Vec<DisplayLeaseRecord> {
        let mut live = self.lock_live();
        live.prune_expired_persistent_nat_clear_fences(now_ns);
        live.persistent_by_source
            .iter()
            .filter(|(_, lease)| {
                !lease.revoked
                    && (lease.active_flows > 0
                        || lease.inbound_flows > 0
                        || lease.expires_at_ns > now_ns)
            })
            .map(|(key, lease)| {
                let permissions = live.persistent_permissions.get(key);
                let permit_any_remote =
                    permissions.is_some_and(|set| set.scopes.values().any(|g| g.any_remote));
                let mut permitted_remotes: Vec<(IpAddr, u16)> = permissions
                    .map(|set| {
                        set.scopes
                            .values()
                            .flat_map(|g| g.remotes.iter().copied())
                            .collect()
                    })
                    .unwrap_or_default();
                permitted_remotes.sort_unstable();
                permitted_remotes.dedup();
                DisplayLeaseRecord {
                    protocol: key.protocol,
                    src_ip: key.src_ip,
                    src_port: key.src_port,
                    routing_scope: key.routing_scope,
                    egress_scope: 0,
                    remote: None,
                    permit_any_remote,
                    permitted_remotes,
                    translated_ip: lease.translated.ip,
                    translated_port: lease.translated.port,
                    address_only: lease.address_only,
                    deterministic: lease.deterministic,
                    deterministic_identity: lease.deterministic_identity,
                    // RAW remaining, not a display decision. While
                    // `active_flows > 0` this is routinely 0 or negative-clamped,
                    // because `expires_at_ns` was last written at the most recent
                    // reuse and is NOT refreshed per packet — the countdown only
                    // (re)starts when the last flow closes
                    // (`allocator.rs:2246-2250`). Interpreting that is the
                    // presentation layer's job and is done there; carrying a
                    // pre-interpreted number would make the wire disagree with the
                    // allocator it is reporting on.
                    remaining_ns: lease.expires_at_ns.saturating_sub(now_ns),
                    timeout_ns: lease.timeout_ns,
                    active_flows: lease.active_flows,
                }
            })
            .collect()
    }

    /// Test-only wrapper for the generation-less helper API. Production resolves the pool
    /// index through the owning rule's O(1) address map; this caller cannot distinguish a
    /// delayed pre-clear record from a current batch.
    #[cfg(test)]
    pub(crate) fn import_idle_lease(
        &self,
        rec: &IdleLeaseRecord,
        pool_addresses: &[IpAddr],
        local_timeout_ns: u64,
        now_ns: u64,
    ) -> IdleLeaseImport {
        let addr_index = pool_addresses.iter().position(|a| *a == rec.translated_ip);
        // Test/direct helper: no local rule context, treated as a
        // permit-authorized import at the current epoch.
        self.import_idle_lease_inner(rec, addr_index, local_timeout_ns, now_ns, false, true)
    }

    pub(crate) fn import_idle_lease_at(
        &self,
        rec: &IdleLeaseRecord,
        addr_index: Option<usize>,
        local_timeout_ns: u64,
        now_ns: u64,
    ) -> IdleLeaseImport {
        self.import_idle_lease_with_permit(rec, addr_index, local_timeout_ns, now_ns, false)
    }

    /// #16017 fold 3: production import carrying whether the pool's local
    /// rule still permits AnyRemoteHost for the record's egress scope.
    /// `permit_any_authorized=false` installs/merges the lease demoted:
    /// exact remotes are kept, `any_remote` is stamped epoch 0 so only a
    /// later permit-change sync under an AnyRemoteHost rule (or a fresh
    /// local mint) can re-authorize the wildcard.
    pub(crate) fn import_idle_lease_with_permit(
        &self,
        rec: &IdleLeaseRecord,
        addr_index: Option<usize>,
        local_timeout_ns: u64,
        now_ns: u64,
        permit_any_authorized: bool,
    ) -> IdleLeaseImport {
        self.import_idle_lease_inner(
            rec,
            addr_index,
            local_timeout_ns,
            now_ns,
            false,
            permit_any_authorized,
        )
    }

    pub(crate) fn import_idle_lease_at_after_generation(
        &self,
        rec: &IdleLeaseRecord,
        addr_index: Option<usize>,
        local_timeout_ns: u64,
        now_ns: u64,
    ) -> IdleLeaseImport {
        // Generation validation proves the record's generation, not that
        // the tightened local rule still permits the wildcard.
        self.import_idle_lease_inner(rec, addr_index, local_timeout_ns, now_ns, true, false)
    }

    /// Fold 3: generation-validated import whose local rule permits the
    /// wildcard for this record's egress scope.
    pub(crate) fn import_idle_lease_at_after_generation_permit_any(
        &self,
        rec: &IdleLeaseRecord,
        addr_index: Option<usize>,
        local_timeout_ns: u64,
        now_ns: u64,
    ) -> IdleLeaseImport {
        self.import_idle_lease_inner(rec, addr_index, local_timeout_ns, now_ns, true, true)
    }

    #[cfg(test)]
    pub(crate) fn import_idle_lease_after_generation(
        &self,
        rec: &IdleLeaseRecord,
        pool_addresses: &[IpAddr],
        local_timeout_ns: u64,
        now_ns: u64,
    ) -> IdleLeaseImport {
        let addr_index = pool_addresses.iter().position(|a| *a == rec.translated_ip);
        self.import_idle_lease_inner(rec, addr_index, local_timeout_ns, now_ns, true, true)
    }

    fn import_idle_lease_inner(
        &self,
        rec: &IdleLeaseRecord,
        addr_index: Option<usize>,
        local_timeout_ns: u64,
        now_ns: u64,
        generation_validated: bool,
        permit_any_authorized: bool,
    ) -> IdleLeaseImport {
        if local_timeout_ns < super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS
            || rec.remaining_ns == 0
            || rec.timeout_ns < super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS
        {
            return IdleLeaseImport::SkippedExpired;
        }
        if rec.permitted_remotes.len() > MAX_PERSISTENT_PERMITTED_REMOTES {
            return IdleLeaseImport::SkippedCapacity;
        }
        let timeout_ns = super::allocator::bounded_persistent_nat_timeout_ns(
            local_timeout_ns.min(rec.timeout_ns),
        );
        let remaining_ns = rec.remaining_ns.min(timeout_ns);
        let Some(addr_index) = addr_index else {
            return IdleLeaseImport::SkippedUnknownAddress;
        };
        if addr_index >= self.address_slots() {
            return IdleLeaseImport::SkippedUnknownAddress;
        }
        let key = PersistentSourceKey {
            protocol: rec.protocol,
            src_ip: rec.src_ip,
            src_port: rec.src_port,
            routing_scope: rec.routing_scope,
            remote: None,
        };
        let mut live = self.lock_live();
        let fenced = if generation_validated {
            live.revoked_persistent
                .get(&key)
                .is_some_and(|until_ns| *until_ns > now_ns)
        } else {
            live.persistent_nat_import_is_clear_fenced(&key, now_ns)
        };
        if fenced {
            return IdleLeaseImport::SkippedClearFenced;
        }
        let expired_existing = live
            .persistent_by_source
            .get(&key)
            .is_some_and(|l| l.active_flows == 0 && l.expires_at_ns <= now_ns);
        if expired_existing {
            self.reclaim_expired_idle_lease_locked(&mut live, key, now_ns);
        }
        if let Some(existing) = live.persistent_by_source.get(&key).copied() {
            if existing.translated.ip == rec.translated_ip
                && existing.translated.port == rec.translated_port
                && existing.address_only == rec.address_only
                && existing.deterministic == rec.deterministic
                && existing.deterministic_identity == rec.deterministic_identity
            {
                // #14672: refresh a live IDLE same-binding lease from the
                // incoming record. The originator still holds the lease and
                // re-exports it with a fresh remaining lifetime; without
                // this the standby copy dies at the first import's expiry.
                // Only idle leases are refreshed: an active lease's expiry
                // is owned by its live flows (it is not in the expiration
                // index while active), and a revoked shell must drain, not
                // be revived by a peer re-export. Out-of-order echoes may
                // carry less time than this node already holds, so a refresh
                // never shortens an unexpired local deadline.
                if existing.active_flows == 0 && !existing.revoked {
                    let refreshed_expiry =
                        now_ns.saturating_add(remaining_ns).max(existing.expires_at_ns);
                    if refreshed_expiry != existing.expires_at_ns
                        || timeout_ns != existing.timeout_ns
                    {
                        PortAllocator::remove_lease_expiration_locked(
                            &mut live,
                            existing.addr_index,
                            existing.expires_at_ns,
                            key,
                        );
                        if let Some(lease) = live.persistent_by_source.get_mut(&key) {
                            lease.expires_at_ns = refreshed_expiry;
                            lease.timeout_ns = timeout_ns;
                        }
                        PortAllocator::insert_lease_expiration_locked(
                            &mut live,
                            existing.addr_index,
                            refreshed_expiry,
                            key,
                        );
                    }
                }
                // #15948 (H31-02): merge through the same contention +
                // owner-count discipline as the fresh path. The fresh
                // helpers consult live address-only/PAT owners and the
                // idle owner-count map; the only false positive to
                // subtract is THIS lease's own already-counted grants.
                // Everything else — live flows, PAT owners, other idle
                // leases, wildcard grants — stays contended. Evaluate
                // the incoming delta: any-remote widening, plus each
                // remote not already granted to this lease.
                let translated = TranslatedTuple {
                    ip: rec.translated_ip,
                    port: rec.translated_port,
                };
                let own_any = live
                    .persistent_permissions
                    .get(&key)
                    .is_some_and(|p| p.scopes.values().any(|s| s.any_remote));
                let own_remotes: Vec<(std::net::IpAddr, u16)> = live
                    .persistent_permissions
                    .get(&key)
                    .map(|p| {
                        p.scopes
                            .values()
                            .flat_map(|s| s.remotes.iter().copied())
                            .collect()
                    })
                    .unwrap_or_default();
                let widen_any = rec.permit_any_remote && !own_any;
                let new_remotes: Vec<(std::net::IpAddr, u16)> = rec
                    .permitted_remotes
                    .iter()
                    .copied()
                    .filter(|r| !own_remotes.contains(r))
                    .collect();
                let contended = |remote: Option<(std::net::IpAddr, u16)>| {
                    if rec.address_only {
                        live.import_idle_address_only_contended(rec.protocol, translated, remote)
                    } else {
                        live.import_idle_pat_address_only_contended(
                            rec.protocol,
                            translated,
                            remote,
                        )
                    }
                };
                // #16713: evaluate the any-remote contention lazily —
                // only when this record actually widens to any-remote
                // (`widen_any`) AND the live-owner check already says
                // the base is contended. On a steady refresh
                // `widen_any` is false (the lease already holds
                // any-remote, or the record does not carry it), so the
                // per-tuple index lookup in
                // `idle_merge_any_contended_by_other` is skipped
                // entirely. `&&` short-circuit preserves the exact
                // pre-lazy semantics: the old expression was
                // `widen_any && (contended(None) &&
                // any_contended_by_other)`, and making the third term
                // lazy does not change its value when it is evaluated.
                // #15948 fold: an IDLE PAT lease holding this tuple
                // (bitmap bit + grants, no live owner count) contends
                // exactly as a fresh PAT import's bitmap claim would
                // refuse it — check it for the widening and each new
                // remote.
                let idle_pat_busy = (widen_any
                    && live.idle_pat_lease_covers(translated, &key, None, rec.protocol))
                    || new_remotes.iter().any(|remote| {
                        live.idle_pat_lease_covers(translated, &key, Some(*remote), rec.protocol)
                    });
                let merge_busy = (widen_any
                    && contended(None)
                    && live.idle_merge_any_contended_by_other(rec.protocol, translated, &key))
                    || idle_pat_busy
                    || new_remotes.iter().any(|remote| {
                        // A new remote self-hits only if an own grant
                        // already covers it — impossible after the
                        // new_remotes filter except via own any-remote,
                        // which is already counted and not contention.
                        !own_any && contended(Some(*remote))
                    });
                if merge_busy {
                    return IdleLeaseImport::SkippedIdentityBusy;
                }
                let before_keys = if existing.address_only && !existing.revoked {
                    live.persistent_address_only_owner_keys(&key, &existing)
                } else {
                    Vec::new()
                };
                {
                    let current = live.persistent_permissions.entry(key).or_default();
                    let total = current
                        .scopes
                        .values()
                        .map(|g| g.remotes.len())
                        .sum::<usize>();
                    let bucket = current.scopes.entry(rec.egress_scope).or_default();
                    let additions = rec
                        .permitted_remotes
                        .iter()
                        .filter(|r| !bucket.remotes.contains(r))
                        .count();
                    if total.saturating_add(additions) <= MAX_PERSISTENT_PERMITTED_REMOTES {
                        let was_any_remote = bucket.any_remote;
                        bucket.any_remote |= rec.permit_any_remote;
                        if bucket.mint_from_zone.is_none() {
                            bucket.mint_from_zone = rec.mint_from_zone.clone();
                        }
                        if bucket.any_remote
                            && !was_any_remote
                            && generation_validated
                            && permit_any_authorized
                        {
                            // Fold 3: only a generation-validated import
                            // under a local rule that still permits the
                            // wildcard may re-authorize after a permit
                            // change. Generation validation alone proves
                            // record provenance, not local permit consent.
                            bucket.permit_change_authorized = true;
                            bucket.any_remote_permit_epoch = 0;
                            bucket.authorized_epoch = self.persistent_permit_epoch();
                        }
                        bucket.remotes.extend(rec.permitted_remotes.iter().copied());
                    }
                }
                if existing.address_only && !existing.revoked {
                    let after_keys = live.persistent_address_only_owner_keys(&key, &existing);
                    for owner_key in after_keys {
                        if !before_keys.contains(&owner_key) {
                            live.increment_persistent_address_only_owner(owner_key);
                        }
                    }
                }
            }
            return IdleLeaseImport::SkippedExisting;
        }
        // Imports and synced-session mints share the persistent-table cap.
        // Give one bounded pressure-GC pass a chance to reclaim expired idle
        // leases; if still full, refuse this lease.
        if self.persistent_lease_capacity_reached(&mut live, now_ns) {
            self.record_idle_lease_import_capacity();
            return IdleLeaseImport::SkippedCapacity;
        }
        // #16013: an imported idle lease charges its source on the standby
        // too, so a peer (or a compromised peer channel) cannot flood one
        // source past the per-source ceiling. Reported through the same
        // capacity outcome/counter as the pool-global refusal above.
        if self.persistent_source_lease_capacity_reached(&mut live, &key, now_ns) {
            self.record_idle_lease_import_capacity();
            return IdleLeaseImport::SkippedCapacity;
        }
        let translated = TranslatedTuple {
            ip: rec.translated_ip,
            port: rec.translated_port,
        };
        let identity_busy = if rec.permit_any_remote {
            if rec.address_only {
                live.import_idle_address_only_contended(rec.protocol, translated, None)
            } else {
                live.import_idle_pat_address_only_contended(rec.protocol, translated, None)
            }
        } else {
            rec.permitted_remotes.iter().any(|remote| {
                if rec.address_only {
                    live.import_idle_address_only_contended(rec.protocol, translated, Some(*remote))
                } else {
                    live.import_idle_pat_address_only_contended(
                        rec.protocol,
                        translated,
                        Some(*remote),
                    )
                }
            })
        };
        if identity_busy {
            return IdleLeaseImport::SkippedIdentityBusy;
        }
        if !rec.address_only {
            // Module note 4 / #18713: take the occupancy bit BEFORE installing,
            // clearing any expired or matching-protocol local quarantine stamp
            // (primary already enforced quarantine before minting) while
            // preserving unrelated unexpired holds, and refuse if a live owner
            // already holds the bit.
            match self.try_claim_translated_port_for_idle_import(
                addr_index,
                rec.translated_port,
                rec.protocol,
                now_ns,
            ) {
                None => return IdleLeaseImport::SkippedUnknownAddress,
                Some(false) => return IdleLeaseImport::SkippedPortBusy,
                Some(true) => {}
            }
        }
        let expires_at_ns = now_ns.saturating_add(remaining_ns);
        // #14322: permissions BEFORE the lease insert — insert_persistent_lease
        // indexes the address-only owner set from the stored grant buckets, so
        // the bucket must exist when indexing runs (mirrors removal, which
        // reads the stored map before dropping it).
        let mut permissions = PersistentPermissions::default();
        permissions.scopes.insert(
            rec.egress_scope,
            PersistentPermissionScope {
                any_remote: rec.permit_any_remote,
                remotes: rec.permitted_remotes.iter().copied().collect(),
                mint_from_zone: rec.mint_from_zone.clone(),
                any_remote_permit_epoch: 0,
                permit_change_authorized: permit_any_authorized,
                authorized_epoch: if permit_any_authorized
                    && (generation_validated || self.persistent_permit_epoch() <= 1)
                {
                    self.persistent_permit_epoch()
                } else {
                    0
                },
            },
        );
        live.persistent_permissions.insert(key, permissions);
        live.insert_persistent_lease(
            key,
            PersistentLease {
                translated,
                incarnation: 0,
                addr_index,
                expires_at_ns,
                timeout_ns,
                active_flows: 0,
                inbound_flows: 0,
                completed_flows: 0,
                activation_saw_completion: false,
                activation_previous_expires_at_ns: 0,
                activation_had_previous_lease: false,
                activation_previous_timeout_ns: 0,
                deterministic: rec.deterministic,
                deterministic_identity: rec.deterministic_identity,
                address_only: rec.address_only,
                imported: true,
                revoked: false,
                pcp_pinned: false,
            },
        );
        // Without this the lease is invisible to GC and outlives what the
        // active held — the acceptance criterion's third bullet.
        PortAllocator::insert_lease_expiration_locked(&mut live, addr_index, expires_at_ns, key);
        IdleLeaseImport::Installed
    }
    /// Check a peer allocator's live ownership domains using the same scope
    /// semantics as local idle-lease import admission.
    /// #19244: read-only peer query uses shared `read_live()` rather than
    /// exclusive `lock_live()`.
    pub(super) fn peer_import_idle_address_only_contended(
        &self,
        protocol: u8,
        translated: TranslatedTuple,
        remote: Option<(IpAddr, u16)>,
    ) -> bool {
        self.read_live()
            .import_idle_address_only_contended(protocol, translated, remote)
    }

    pub(super) fn peer_import_idle_pat_address_only_contended(
        &self,
        protocol: u8,
        translated: TranslatedTuple,
        remote: Option<(IpAddr, u16)>,
    ) -> bool {
        self.read_live()
            .import_idle_pat_address_only_contended(protocol, translated, remote)
    }

    /// #16488: peer ANY-remote contention query for round-robin NAT64
    /// imports. A NAT64 BIB is AnyRemoteHost, so a peer/interface live
    /// owner at the same translated base contends regardless of remote.
    pub(crate) fn peer_import_idle_any_contended(
        &self,
        protocol: u8,
        translated: TranslatedTuple,
    ) -> bool {
        self.read_live()
            .import_idle_pat_address_only_contended(protocol, translated, None)
    }
}
