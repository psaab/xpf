fn decrement_reserved_count(counts: &mut SeededZoneIpMap<u32>, key: (u32, IpAddr)) {
    let Some(count) = counts.get_mut(&key) else {
        return;
    };
    *count = count.saturating_sub(1);
    if *count == 0 {
        counts.remove(&key);
    }
}
// Install flow + capacity limits (#2005 pure code-motion split of
// session/mod.rs). The session-creation paths and their pre-flight
// admission live here: the #1861 capacity preflight/counter accessors
// (can_admit, note_admission_refused, admission_refused,
// note_install_partial, install_partial, create_drops,
// set_max_sessions_for_test), the new-flow installs (install_with_protocol,
// install_with_protocol_with_origin, upsert_synced,
// upsert_synced_with_origin), and the delta-emit / delete / owner-RG
// demotion helpers (emit_open_delta_with_origin,
// emit_close_delta_with_origin, delete, demote_owner_rg). Bodies are
// byte-for-byte identical; only the file boundary changed.
//
// No visibility was widened in this file: every moved method keeps its
// original `pub` / `pub(crate)` visibility (callable crate-wide off the
// pub(crate) SessionTable type). (The one widening in the overall split
// is `push_to_wheel` in expire.rs, not any method here.) The private
// helpers/structs these methods touch — remove_entry, next_epoch,
// index_forward_nat_key, push_delta, entry_by_key_mut,
// session_timeout_ns, SessionRecord/SessionEntry — live in the parent
// mod.rs and are visible to this descendant; push_to_wheel (in
// expire.rs) and owner_rg_session_keys (in lookup.rs) are reached via
// their existing pub/pub(in crate::session) visibility.
//
// The #1752/#1855 in-place-refresh contract (update_session,
// refresh_for_ha_transition, and the secondary-index re-assert helpers)
// stays in mod.rs — these installs build fresh records (remove_entry +
// insert), they are not the in-place-refresh path.

use super::*;
/// Shared counted-class predicate for `limit-session`.
///
/// A WorkerLocalImport is a replica of a session authored by this node's
/// other worker, so charging it again makes the effective cap depend on RSS
/// worker count rather than logical sessions. Transient-local seeds still
/// consume worker-table slots and therefore count toward the quota even
/// though their separate HA provenance keeps them node-local.
#[inline]
pub(crate) fn session_limit_origin_counted(origin: SessionOrigin) -> bool {
    !matches!(origin, SessionOrigin::WorkerLocalImport)
}

/// Inputs needed to reserve an IPsec install's exact and normalized reply
/// keys before any external write begins.
pub(crate) struct PMechInstallPlan {
    pub(crate) forward_key: SessionKey,
    pub(crate) decision: SessionDecision,
    pub(crate) metadata: SessionMetadata,
    pub(crate) owner_worker: u32,
    pub(crate) owner_generation: u64,
    pub(crate) plan_expiry_ns: u64,
}

/// #18739: how `upsert_synced_import` initializes `node_served_*` baselines on
/// the installed row.
enum PreservedNodeServed {
    /// Anchor-preserved re-import of a row that already carried baselines:
    /// preserve all five fields (with `seen_shared_generation` raised for a
    /// same-id HA generation bump).
    Exact((u64, u64, u64, u64, u64)),
    /// Anchor-preserved replacement of an unseeded local row
    /// (`allow_replace_local == true`): seed from the local row's pre-replace
    /// forward counter total (plus surviving stamps when not inherited from an
    /// already-replaced forward companion) and the incoming wire incarnation.
    FromUnseededLocal {
        local_packets: u64,
        shared_packets: u64,
        add_visible_stamp: bool,
    },
    /// Fresh install (or non-anchor-preserving replacement): seed from the
    /// incoming wire counters, visible local evidence, and wire incarnation,
    /// resetting `node_served_last_change_ns` to 0.
    Fresh,
}

impl SessionTable {
    /// #1861 §5.1: pre-flight admission for an install group of `needed`
    /// new entries within ONE descriptor iteration. The table is
    /// per-worker, single-threaded, and `&mut`-exclusive during packet
    /// processing (GC and worker commands run between poll phases), so a
    /// passing preflight guarantees the subsequent `needed` installs
    /// cannot fail the `max_sessions` cap — the only install failure
    /// mode. Conservative on purpose: charges a full slot per entry even
    /// when the key already exists (a replacement would not grow the
    /// table). That matches `install_with_protocol_with_origin`'s own cap
    /// check, which also refuses replacements at cap; crediting
    /// replacements here would let the preflight pass while the install
    /// itself fails, violating the post-preflight infallibility contract.
    #[inline]
    pub fn can_admit(&self, needed: usize) -> bool {
        self.len()
            .saturating_add(self.reserved_session_slots)
            .saturating_add(needed)
            <= self.max_sessions
    }
    /// Reserve both local session slots and every key that can identify an
    /// IPsec forward/reverse/NAT half before an external install write starts.
    pub(crate) fn reserve_ipsec_install(
        &mut self,
        plan: PMechInstallPlan,
    ) -> Result<u64, PMechReserveError> {
        let PMechInstallPlan {
            forward_key,
            decision,
            metadata,
            owner_worker,
            owner_generation,
            plan_expiry_ns,
        } = plan;
        if metadata.is_reverse
            || plan_expiry_ns == 0
            || !matches!(forward_key.discriminator, TunnelDiscriminator::Ipsec(if_id) if if_id != 0)
        {
            return Err(PMechReserveError::InvalidPlan);
        }

        let nat = decision.nat;
        let reverse_key = reverse_session_key(&forward_key, nat);
        if self.key_to_handle.contains_key(&forward_key)
            || self.key_to_handle.contains_key(&reverse_key)
        {
            return Err(PMechReserveError::Conflict { key: forward_key });
        }
        if !self.can_admit(2) || !self.can_index_reply_alias(&forward_key, nat, false, None) {
            return Err(PMechReserveError::CapacityExceeded);
        }

        let mut specs: SmallVec<[PMechClaimSpec; 8]> = SmallVec::new();
        let mut add_spec = |key: SessionKey, kind, direction| {
            if specs.iter().any(|spec: &PMechClaimSpec| {
                spec.key == key && spec.kind == kind && spec.direction == direction
            }) {
                return Ok(());
            }
            if specs.iter().any(|spec| spec.key == key) {
                return Err(PMechReserveError::Conflict { key });
            }
            specs.push(PMechClaimSpec::new(key, kind, direction));
            Ok(())
        };
        add_spec(
            forward_key.clone(),
            PMechClaimKind::Pending,
            PMechDirection::Forward,
        )?;
        add_spec(
            forward_wire_key(&forward_key, nat),
            PMechClaimKind::Pending,
            PMechDirection::Forward,
        )?;
        add_spec(
            translated_session_key(&forward_key, nat),
            PMechClaimKind::Pending,
            PMechDirection::Forward,
        )?;
        add_spec(
            reverse_key.clone(),
            PMechClaimKind::Pending,
            PMechDirection::Reverse,
        )?;
        add_spec(
            reverse_wire_key(&forward_key, nat),
            PMechClaimKind::Pending,
            PMechDirection::Reverse,
        )?;
        add_spec(
            reverse_canonical_key(&forward_key, nat),
            PMechClaimKind::Pending,
            PMechDirection::Reverse,
        )?;
        for alias in ipsec_reply_alias_keys(&forward_key, nat) {
            add_spec(
                alias,
                PMechClaimKind::PendingPlainAlias,
                PMechDirection::Reverse,
            )?;
        }

        let token = PMechSessionDirectory::global().reserve_claims(
            owner_generation,
            plan_expiry_ns,
            &specs,
        )?;
        let session_ids = [self.alloc_session_id(), self.alloc_session_id()];
        let install_epochs = [self.next_epoch(), self.next_epoch()];
        self.reserved_session_slots = self.reserved_session_slots.saturating_add(2);
        let counted_limit = session_limit_origin_counted(SessionOrigin::ForwardFlow);
        let ingress_zone = metadata.ingress_zone;
        let src_ip = forward_key.src_ip;
        let dst_ip = forward_key.dst_ip;
        if counted_limit {
            let src = self
                .session_limit_src_reserved_counts
                .entry((ingress_zone, src_ip))
                .or_insert(0);
            *src = src.saturating_add(1);
            if self.session_limit_active {
                let dst = self
                    .session_limit_dst_reserved_counts
                    .entry((ingress_zone, dst_ip))
                    .or_insert(0);
                *dst = dst.saturating_add(1);
            }
        }
        self.pmech_reservations.insert(
            token,
            PMechReservationRecord {
                owner_worker,
                owner_generation,
                plan_expiry_ns,
                forward_key,
                reverse_key,
                reserved_slots: 2,
                session_ids,
                install_epochs,
                counted_limit,
                ingress_zone,
                src_ip,
                dst_ip,
            },
        );
        Ok(token)
    }

    /// Verify a reservation is still owned by this worker generation and
    /// Pending before the transaction's first externally visible write.
    pub(crate) fn pre_write_check_pmech(
        &self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
        now_ns: u64,
    ) -> bool {
        let Some(reservation) = self.pmech_reservations.get(&token) else {
            return false;
        };
        reservation.owner_worker == owner_worker
            && reservation.owner_generation == owner_generation
            && now_ns < reservation.plan_expiry_ns
            && reservation.reserved_slots == 2
            && reservation.session_ids[0] != 0
            && reservation.session_ids[1] != 0
            && reservation.session_ids[0] != reservation.session_ids[1]
            && reservation.install_epochs[0] != reservation.install_epochs[1]
            && !reservation.forward_key.eq(&reservation.reverse_key)
            && matches!(
                PMechSessionDirectory::global().probe_token(token),
                PMechTokenProbe::Pending { owner_generation: generation }
                    if generation == owner_generation
            )
    }

    /// Release local capacity and shared packet-key claims for a plan proven
    /// not to have started any external write.
    pub(crate) fn cancel_ipsec_install(
        &mut self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
    ) -> bool {
        let Some(reservation) = self.pmech_reservations.get(&token) else {
            return false;
        };
        if reservation.owner_worker != owner_worker
            || reservation.owner_generation != owner_generation
            || !matches!(
                PMechSessionDirectory::global().probe_token(token),
                PMechTokenProbe::Pending { owner_generation: generation }
                    if generation == owner_generation
            )
            || !PMechSessionDirectory::global().remove_token(token, owner_generation)
        {
            return false;
        }
        let reservation = self
            .pmech_reservations
            .remove(&token)
            .expect("reservation was checked above");
        self.reserved_session_slots = self
            .reserved_session_slots
            .saturating_sub(reservation.reserved_slots);
        if reservation.counted_limit {
            decrement_reserved_count(
                &mut self.session_limit_src_reserved_counts,
                (reservation.ingress_zone, reservation.src_ip),
            );
            decrement_reserved_count(
                &mut self.session_limit_dst_reserved_counts,
                (reservation.ingress_zone, reservation.dst_ip),
            );
        }
        true
    }

    /// #10890/#16019: preflight an already-validated new flow. At 90% of
    /// this worker's cap, reclaim unreplied local sessions first;
    /// established/replied and peer-owned sessions are never pressure
    /// victims. Protocol-symmetric (#16019): any new flow may shed
    /// unreplied victims of any protocol, so rotating spoofed-source
    /// UDP/ICMP singles cannot fill the table while only a TCP SYN
    /// newcomer earns relief. The caller remains responsible for
    /// refusing/rolling back the packet if the remaining table cannot
    /// fit the full install group.
    pub fn can_admit_new_flow(
        &mut self,
        needed: usize,
        protocol: u8,
        tcp_flags: u8,
    ) -> (bool, PressureShedSessions) {
        let mut shed_sessions = PressureShedSessions::new();
        let high_watermark = self.max_sessions.saturating_sub(self.max_sessions / 10);
        // #16019: TCP keeps its initial-SYN-only trigger (a non-SYN TCP
        // miss retains the hard cap, #10890); non-TCP new flows are
        // first-packet flows by construction and always qualify.
        let qualifies = protocol != PROTO_TCP || is_initial_syn(tcp_flags);
        if needed == 0 || !qualifies || self.len() < high_watermark {
            return (self.can_admit(needed), shed_sessions);
        }
        if needed > self.max_sessions {
            return (false, shed_sessions);
        }

        let mut shed = false;
        loop {
            if shed && self.can_admit(needed) {
                return (true, shed_sessions);
            }
            if !self.shed_one_unreplied_flow(&mut shed_sessions) {
                return (self.can_admit(needed), shed_sessions);
            }
            shed = true;
        }
    }
    /// True when any tuple-gated pressure-shed teardown intents await retry.
    #[inline]
    pub(crate) fn has_deferred_pressure_sheds(&self) -> bool {
        !self.deferred_pressure_shed.is_empty()
    }

    /// Move tuple-gated cleanup intents out for an admission retry.
    pub(crate) fn take_deferred_pressure_shed(&mut self) -> PressureShedSessions {
        std::mem::take(&mut self.deferred_pressure_shed)
    }

    /// Preserve removed entries when tuple-gated teardown cannot acquire all
    /// victim keys. The worker retries these intents on its next admission.
    pub(crate) fn defer_pressure_shed(&mut self, mut shed: PressureShedSessions) {
        self.deferred_pressure_shed.append(&mut shed);
    }

    /// True when any deferred conntrack deletes await retry.
    #[inline]
    pub(crate) fn has_deferred_conntrack_deletes(&self) -> bool {
        !self.deferred_conntrack_deletes.is_empty()
    }

    pub(crate) fn take_deferred_conntrack_deletes(&mut self) -> DeferredConntrackDeletes {
        std::mem::take(&mut self.deferred_conntrack_deletes)
    }

    pub(crate) fn defer_conntrack_delete(&mut self, delete: DeferredConntrackDelete) {
        self.deferred_conntrack_deletes.push(delete);
    }
    pub(crate) fn defer_conntrack_deletes(&mut self, mut deletes: DeferredConntrackDeletes) {
        self.deferred_conntrack_deletes.append(&mut deletes);
    }

    /// #16019 fold: bound on stale/ineligible index candidates skipped
    /// in one admission call. Admission runs on the packet path at the
    /// 90% watermark — exactly when the table is fullest — so an
    /// unbounded cleanup loop over stale candidates is an attacker-
    /// amplifiable stall. Stale candidates beyond the bound keep
    /// their index entries and are revisited on the next admission.
    pub(crate) const MAX_SHED_SCAN_PER_ADMISSION: usize = 64;

    /// Remove one indexed local unreplied flow (both halves when the
    /// matching reverse companion is present). Returns false when no
    /// safe victim remains within the bounded scan.
    fn shed_one_unreplied_flow(&mut self, shed_sessions: &mut PressureShedSessions) -> bool {
        let mut scanned = 0usize;
        loop {
            if scanned >= Self::MAX_SHED_SCAN_PER_ADMISSION {
                return false;
            }
            scanned += 1;
            let Some(key) = self.pressure_shed_unreplied.keys().next().cloned() else {
                return false;
            };
            let candidate = self.entry_by_key(&key).and_then(|entry| {
                SessionTable::is_pressure_shed_unreplied(&key, entry, false).then(|| {
                    (
                        entry.decision,
                        entry.metadata.clone(),
                        entry.origin,
                        entry.session_id,
                    )
                })
            });
            let Some((decision, metadata, origin, session_id)) = candidate else {
                self.pressure_shed_unreplied.remove(&key);
                continue;
            };

            let companion_key = reverse_session_key(&key, decision.nat);
            let companion_is_unreplied = if companion_key == key {
                None
            } else {
                self.entry_by_key(&companion_key).and_then(|companion| {
                    (reverse_session_key(&companion_key, companion.decision.nat) == key).then(
                        || SessionTable::is_pressure_shed_unreplied(&companion_key, companion, true),
                    )
                })
            };
            if companion_is_unreplied == Some(false) {
                // Do not tear down only one half if its actual companion is
                // established or peer-owned. The stale/ineligible forward key
                // is discarded from this cold-path index and other openings
                // remain eligible.
                self.pressure_shed_unreplied.remove(&key);
                continue;
            }

            let Some(snapshot) = self.close_snapshot_for(&key) else {
                continue;
            };
            let Some(forward_entry) = self.remove_entry(&key, RemovalKind::Terminal) else {
                continue;
            };
            shed_sessions.push(PressureShedSession {
                key: key.clone(),
                session_id: forward_entry.session_id,
                decision: forward_entry.decision,
                is_reverse: forward_entry.metadata.is_reverse,
                ingress_zone: forward_entry.metadata.ingress_zone,
                egress_zone: forward_entry.metadata.egress_zone,
                ingress_zone_check: forward_entry.metadata.ingress_zone_check,
                egress_zone_check: forward_entry.metadata.egress_zone_check,
                ingress_ifindex: forward_entry.metadata.ingress_ifindex,
                ingress_vlan_id: forward_entry.metadata.ingress_vlan_id,
                owner_rg_id: forward_entry.metadata.owner_rg_id,
                persistent_lease_hold: forward_entry.persistent_lease_hold,
                policy_id: forward_entry.metadata.policy_id,
            });
            if companion_is_unreplied == Some(true) {
                if let Some(companion_entry) =
                    self.remove_entry(&companion_key, RemovalKind::Terminal)
                {
                    shed_sessions.push(PressureShedSession {
                        key: companion_key.clone(),
                        session_id: companion_entry.session_id,
                        decision: companion_entry.decision,
                        is_reverse: companion_entry.metadata.is_reverse,
                        ingress_zone: companion_entry.metadata.ingress_zone,
                        egress_zone: companion_entry.metadata.egress_zone,
                        ingress_zone_check: companion_entry.metadata.ingress_zone_check,
                        egress_zone_check: companion_entry.metadata.egress_zone_check,
                        ingress_ifindex: companion_entry.metadata.ingress_ifindex,
                        ingress_vlan_id: companion_entry.metadata.ingress_vlan_id,
                        owner_rg_id: companion_entry.metadata.owner_rg_id,
                        persistent_lease_hold: companion_entry.persistent_lease_hold,
                        policy_id: companion_entry.metadata.policy_id,
                    });
                }
            }
            self.emit_close_delta_with_snapshot(
                key,
                decision,
                metadata,
                origin,
                false,
                session_id,
                snapshot,
            );
            return true;
        }
    }

    /// #1861 §5.1: counted preflight refusal (one per refused flow).
    pub fn note_admission_refused(&mut self) {
        self.admission_refused = self.admission_refused.saturating_add(1);
    }

    /// #1861: cumulative pair-admission preflight refusals.
    pub fn admission_refused(&self) -> u64 {
        self.admission_refused
    }

    /// #1861 §5.2: counted impossible-by-construction release residual —
    /// an install failed after a passing preflight. Call sites pair this
    /// with `debug_assert!(false, ...)` per the #1855 contract.
    pub fn note_install_partial(&mut self) {
        self.install_partial = self.install_partial.saturating_add(1);
    }

    /// #1861: cumulative post-preflight partial-install residuals.
    pub fn install_partial(&self) -> u64 {
        self.install_partial
    }

    /// #9604: counted invariant-violating decline on the reverse-triggered
    /// re-derivation path. Call sites pair this with `debug_assert!(false,
    /// ...)` per the #1855 contract.
    pub fn note_policy_revalidation_loud_decline(&mut self) {
        self.policy_revalidation_loud_declines =
            self.policy_revalidation_loud_declines.saturating_add(1);
    }

    /// #9604: cumulative reverse-rederivation loud declines.
    pub fn policy_revalidation_loud_declines(&self) -> u64 {
        self.policy_revalidation_loud_declines
    }

    /// #1861: cumulative at-cap install refusals from
    /// `install_with_protocol_with_origin` (previously write-only —
    /// at-cap drops were operator-invisible).
    pub fn create_drops(&self) -> u64 {
        self.create_drops
    }

    /// #1861 tests: shrink the cap so at-cap interleavings can be rigged
    /// without inserting 131k entries.
    #[cfg(test)]
    pub(crate) fn set_max_sessions_for_test(&mut self, n: usize) {
        self.max_sessions = n;
    }

    #[cfg(test)]
    pub fn install_with_protocol(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        now_ns: u64,
        protocol: u8,
        tcp_flags: u8,
    ) -> bool {
        self.install_with_protocol_with_origin(
            key,
            decision,
            metadata,
            SessionOrigin::ForwardFlow,
            now_ns,
            protocol,
            tcp_flags,
        )
    }

    // NOTE: this fn stays positional (NOT context-struct) per the
    // #1357 plan v3.1 rollback criterion. Empirical codegen showed
    // the struct destructuring prelude added ~30% standalone-copy
    // instructions (274 -> 357), exceeding the plan's 10% gate. The
    // 7 non-inlined production callers (forwarding, poll_descriptor,
    // session_glue, shared_ops) are on the session-install hot path
    // and cannot absorb that overhead.
    #[inline]
    pub fn install_with_protocol_with_origin(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        now_ns: u64,
        protocol: u8,
        tcp_flags: u8,
    ) -> bool {
        self.install_with_protocol_with_origin_and_source_nat(
            key, decision, metadata, origin, now_ns, protocol, tcp_flags, None,
        )
    }

    /// Install a local session with its ordinary source-NAT origin, when known.
    /// Unlike the compatibility API above, this stamps both the entry and its
    /// initial Open delta before either becomes visible to HA export.
    pub fn install_with_protocol_with_origin_and_source_nat(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        now_ns: u64,
        protocol: u8,
        tcp_flags: u8,
        source_nat_static: Option<bool>,
    ) -> bool {
        self.install_with_protocol_with_origin_and_source_nat_inner(
            key, decision, metadata, origin, now_ns, protocol, tcp_flags, source_nat_static, None,
        )
    }

    /// Install a local companion with an identity captured from its forward
    /// incarnation. 0 retains the ordinary allocator fallback for legacy rows.
    pub(crate) fn install_with_protocol_with_origin_and_source_nat_with_session_id(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        now_ns: u64,
        protocol: u8,
        tcp_flags: u8,
        source_nat_static: Option<bool>,
        session_id: u64,
    ) -> bool {
        self.install_with_protocol_with_origin_and_source_nat_inner(
            key,
            decision,
            metadata,
            origin,
            now_ns,
            protocol,
            tcp_flags,
            source_nat_static,
            Some(session_id),
        )
    }

    fn install_with_protocol_with_origin_and_source_nat_inner(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        now_ns: u64,
        protocol: u8,
        tcp_flags: u8,
        source_nat_static: Option<bool>,
        session_id: Option<u64>,
    ) -> bool {
        if self
            .len()
            .saturating_add(self.reserved_session_slots)
            >= self.max_sessions
        {
            self.create_drops = self.create_drops.saturating_add(1);
            return false;
        }
        if PMechSessionDirectory::global().conflicts_with_install(
            &key,
            decision.nat,
            metadata.is_reverse,
            None,
        ) {
            self.create_drops = self.create_drops.saturating_add(1);
            return false;
        }
        if !self.can_index_reply_alias(
            &key,
            decision.nat,
            metadata.is_reverse,
            self.key_to_handle.get(&key).copied(),
        ) {
            self.create_drops = self.create_drops.saturating_add(1);
            return false;
        }
        let session_limit_zone = metadata.ingress_zone;
        // remove_entry's three debug_assert!s catch invariant
        // violations in tests:
        //   - stale-handle guard (entries.get returned None for a
        //     handle in key_to_handle)
        //   - PRIMARY-KEY GUARD (record.key != lookup key)
        //   - no_index_points_at (a secondary index still points
        //     at the freed handle after cleanup)
        // The first two guards restore the prior key_to_handle
        // mapping internally before returning None. In release we
        // proceed to insert the new record — the guard already
        // restored the prior mapping; the subsequent
        // self.key_to_handle.insert(...) overwrites it cleanly.
        // #19068 (G1-lite): read the incumbent's #19063 restore-fence hold
        // BEFORE `remove_entry` clears `promote_fence_holds`. Gate on the
        // exact same peer-reachability rules as `replacement_reaches_the_peer`
        // (`!MissingNeighborSeed && !LocalDelivery`) so `Close(prev)` always
        // flushes with `ha_superseded == true` (zero HA delete authority impact).
        let replace_is_local_forward = !metadata.is_reverse
            && !origin.is_peer_synced()
            && !origin.is_local_tun_origin()
            && origin != crate::session::SessionOrigin::FabricPuntSeed
            && origin != crate::session::SessionOrigin::MissingNeighborSeed
            && decision.resolution.disposition != ForwardingDisposition::LocalDelivery;
        let prev_hold = if replace_is_local_forward && !self.promote_fence_holds.is_empty() {
            self.promote_fence_holds.get(&key).copied()
        } else {
            None
        };
        let prev_dpi_app_id = self
            .entry_by_key_quiet(&key)
            .map(|e| self.dpi_app_id_for_session_id(e.session_id))
            .unwrap_or(0);
        let previous = self.remove_entry_with_handle_and_counter_disposition(
            &key,
            RemovalKind::Replace,
            true,
        );
        let epoch = self.next_epoch();
        // #4915/#18718: select the STABLE identity for this entry. Ordinary
        // sessions allocate a node-unique id; a reverse companion adopts the
        // exact full ID of its forward entry, including its worker namespace.
        // Direction keys distinguish the halves. Thread it onto the entry and
        // Open delta once so create/close RT_FLOW records share one ID.
        let session_id = session_id
            .filter(|id| *id != 0)
            .unwrap_or_else(|| self.alloc_session_id());
        // #19068 (G1-lite): when an active-RG forward resume installs a new
        // peer-reaching incarnation over a restore-fence-held or idle-crossed
        // forward `SharedPromote` incumbent, emit the incumbent's Close delta
        // BEFORE pushing the replacement's Open so its RT_FLOW SESSION_CLOSE
        // record is not lost if no other copy survives. Excludes standby-held
        // (`prev.first_held_ns != 0`) and demoted-RG (`demoted_owner_rgs`)
        // rows (#19065), validates the hold anchor (`armed_last_seen_ns`), and
        // uses strict `is_idle_crossed(now_ns)`. On flush, the replacement is
        // already installed on `&key`, so `Close(prev)` sees
        // `stale && ha_superseded`: it skips HA Close, leaves the
        // replacement's shared/NAT/BPF state untouched, conditionally cleans
        // any sibling copy of `prev`, and claims `rt_flow_close_claims` to
        // emit RT_FLOW SESSION_CLOSE once.
        if replace_is_local_forward
            && let Some((prev_handle, prev)) = previous
            && !prev.metadata.is_reverse
            && prev.origin == SessionOrigin::SharedPromote
            && prev.first_held_ns == 0
            && !self.demoted_owner_rgs.contains(&prev.metadata.owner_rg_id)
            && prev.session_id != 0
            && prev.session_id != session_id
            && (prev_hold
                .is_some_and(|hold| hold.armed_last_seen_ns == prev.effective_last_seen_ns())
                || prev.is_idle_crossed(now_ns))
        {
            let prev_last_seen_ns = prev.effective_last_seen_ns();
            let prev_close_class = prev.tcp_close_class_wire();
            let mut merged_counters = prev.counters;
            let mut merged_tcp_flags = prev.observed_tcp_flags;
            let sibling = self.harvest_sibling_counters_excluding_handle(
                &key,
                prev.session_id,
                Some(prev_handle),
            );
            sibling.merge_into_counters(&mut merged_counters);
            merged_tcp_flags |= sibling.observed_tcp_flags;
            let pptp_call_ids = self.pptp_call_ids_wire_for(&key);
            self.push_delta(SessionDelta {
                provenance: crate::session::ExportProvenance::Incremental,
                kind: SessionDeltaKind::Close,
                key: key.clone(),
                decision: prev.decision,
                metadata: prev.metadata,
                policy_generation: prev.policy_generation,
                origin: prev.origin,
                fabric_redirect_sync: false,
                created_ns: prev.created_ns,
                last_seen_ns: prev_last_seen_ns,
                counters: merged_counters,
                observed_tos: prev.observed_tos,
                observed_tcp_flags: merged_tcp_flags,
                session_id: prev.session_id,
                bulk_resync: false,
                is_admission: false,
                tcp_close_class: prev_close_class,
                tcp_handshake_state: 0,
                pptp_call_ids,
                purge_retirement: false,
                source_nat_static: None,
                app_id: prev_dpi_app_id,
            });
        }
        // #3152/#10889/#10891: TCP bare-SYN and SYN-ACK-first pickups start
        // OPENING; other TCP midstream pickups stay established. Non-TCP
        // sessions with a custom app timeout use the global window until reply.
        let syn_ack_first =
            matches!(protocol, PROTO_TCP) && is_syn_ack(tcp_flags) && !is_closing(tcp_flags);
        let tcp_opening =
            matches!(protocol, PROTO_TCP) && (is_initial_syn(tcp_flags) || syn_ack_first);
        let established = if matches!(protocol, PROTO_TCP) {
            !tcp_opening
        } else {
            metadata.inactivity_timeout_ns.is_none()
        };
        let policy_generation = self.forwarding_revalidation_gen.config_generation;
        let record = SessionRecord {
            key: key.clone(),
            entry: SessionEntry {
                decision,
                forwarding_generation: self.forwarding_revalidation_gen,
                source_nat_revalidated: self
                    .forwarding_revalidation_gen
                    .valid
                    .then_some(self.forwarding_revalidation_gen),
                source_nat_static,
                policy_generation,
                metadata: metadata.clone(),
                origin,
                install_epoch: epoch,
                last_seen_ns: now_ns,
                last_packet_seen_ns: 0,
                // #2465: stamp the creation instant once at install. Never
                // re-stamped, so the close delta reports the true session age.
                created_ns: now_ns,
                // #3152/#10889/#10891: TCP bare-SYN and SYN-ACK-first pickups
                // start OPENING; other midstream TCP pickups stay established.
                // A non-TCP custom app timeout also starts gated until reply.
                established,
                // A SYN-ACK-first pickup has seen the SYN-ACK but still waits
                // for the reverse ACK that completes its asymmetric handshake.
                handshake_pending: syn_ack_first,
                syn_ack_first,
                // #18520: no sibling relay has advanced a fresh entry.
                handshake_relayed: false,
                // #18520: a fresh install has not been served by a hit yet.
                served_here: false,
                // #7212: no static input-filter verdict has been derived for
                // this ENTRY yet. The forward install's own first packet was
                // adjudicated by the session-MISS path, but this constructor
                // also builds the REVERSE companion, whose ingress is
                // explicitly unobserved at install (the same reason
                // `SessionMetadata::ingress_ifindex` is `0` for it, #4983) —
                // stamping a live generation there would claim a filter had
                // judged a direction no filter has seen. Uniformly
                // `UNVALIDATED`, so the first packet of each direction derives
                // its own verdict against the interface it actually arrived on.
                filter_revalidated: FilterRevalidationStamp::UNVALIDATED,
                // #14120: no policer handles until the LocalDelivery install
                // site captures them (transit entries stay empty forever).
                input_policers: crate::filter::CachedThreeColorPolicers::default(),
                // #8356: UNVALIDATED at install, matching `filter_revalidated`
                // beside it. The session exists because the session-MISS path
                // just evaluated zone policy, so a live stamp would be TRUE —
                // but it would also have to be true for every caller of this
                // constructor, and the transient-local-seed origins do not all
                // carry a fresh policy verdict. `0` is the fail-closed default
                // and costs nothing measurable: a generation bump invalidates
                // every flow-cache entry, and in steady state the packet that
                // would pay for the re-derivation is served by the flow cache
                // this install populates, not by the session-hit path.
                policy_revalidated_gen: 0,
                app_id_catalog_epoch: self.app_id_catalog_epoch,
                policy_scheduler_expired: false,
                policy_revalidation_kind: PolicyRevalidationKind::Unvalidated,
                expires_after_ns: session_timeout_ns(
                    protocol,
                    tcp_flags,
                    // #3152/#10889/#10891: use the same timeout class as the
                    // established state seeded above.
                    established,
                    &self.timeouts,
                    // #3227: per-application idle timeout override (None = global).
                    metadata.inactivity_timeout_ns,
                    // #3527: the ingress zone's syn-flood timeout override of
                    // the half-open window (None = global). Only consulted on
                    // OPENING branch, so a bare-SYN or SYN-ACK-first session in
                    // a screened zone reaps on the operator's window.
                    self.opening_override_for(metadata.ingress_zone),
                ),
                closing: matches!(protocol, PROTO_TCP) && is_closing(tcp_flags),
                reset: matches!(protocol, PROTO_TCP) && has_rst(tcp_flags),
                // #7342/#10885: seed the FIN pair relative to this entry's
                // direction. The session-miss packet is installed on the
                // forward entry and its reverse companion receives the same
                // flags, so that companion records the observed FIN as `fin_peer`,
                // not as its own FIN. A fresh install still cannot infer a FIN
                // from any other direction.
                // #19175 fold 1 (#19186): the reverse synthesis
                // (`install_reverse_session_from_forward_match`) also builds a
                // reverse row here, from the REPLY, whose FIN would be the
                // row's OWN and so was misrecorded as `fin_peer`. It no longer
                // passes a FIN or RST (the resolver strips them); the #13938
                // Owner replay applies the reply's close afterwards through
                // `stamp_tcp_close`, which sets `fin_own` on the row it hit.
                fin_own: matches!(protocol, PROTO_TCP)
                    && has_fin(tcp_flags)
                    && !metadata.is_reverse,
                fin_peer: matches!(protocol, PROTO_TCP)
                    && has_fin(tcp_flags)
                    && metadata.is_reverse,
                wheel_tick: 0,
                held_wheel_tick: 0,
                held_wheel_last_seen_ns: 0,
                held_wheel_expires_after_ns: 0,
                held_wheel_first_held_ns: 0,
                // #2120: a freshly-installed entry has never been HELD and
                // has not yet been self-healed. 0 is the never-self-healed
                // default; the first forwarding pass after any RG activation
                // that bumped the epoch will see current_epoch != 0 and fire
                // the self-heal (see session/expire.rs). The HOLD branch
                // does NOT write seen_rg_epoch, so it stays 0 throughout the
                // held lifetime — exactly what keeps the self-heal edge
                // intact under the old-map/new-epoch read skew.
                seen_rg_epoch: 0,
                first_held_ns: 0,
                // #2501: a fresh entry has forwarded no packets yet.
                counters: SessionCounters::default(),
                // #16489: an entry installed BY a closing packet is
                // already CLOSING with zero local counters, so the zero
                // baseline equals the current total — the FIN packet
                // itself (accounted, if at all, only after install)
                // must not read as post-close activity on the first
                // expiry check. Pairs that become CLOSING later are
                // seeded at that transition instead.
                closing_counters_seen: 0,
                // #18722/#18742/#18739: a local install starts with zero
                // counters and no carried shared evidence; 0 is already the
                // exact baseline visible at install.
                node_served_seen_local: 0,
                node_served_seen_shared: 0,
                node_served_seen_shared_session_id: 0,
                node_served_seen_shared_generation: 0,
                node_served_last_change_ns: 0,
                // #2749: seed the cumulative TCP control bits with the trigger
                // packet's flags (typically the SYN) so even a flow that closes
                // before any further forward packet is accounted reports a
                // non-empty tcpControlBits. The forward ToS is unknown until the
                // first packet is accounted on its forwarding pass.
                observed_tos: 0,
                observed_tcp_flags: tcp_flags,
                // #4915: the stable id allocated above, write-once for the life
                // of the entry.
                session_id,
                tcp_rcv_nxt: 0,
                tcp_peer_rcv_nxt: 0,
                tcp_rcv_wnd: 0,
                tcp_seq_seen: false,
                tcp_ack_high: 0,
                tcp_ack_high_seen: false,
                tcp_peer_ack_start: 0,
                tcp_peer_ack_span: TCP_PEER_ACK_SPAN_NONE,
                tcp_window_scale: None,
                tcp_aux_flags: 0,
                tcp_ws_negotiated: false,
                fabric_established: false,
                last_icmp_error_tat: 0,
                persistent_lease_hold: None,
            },
        };
        // #6297: route every slab insert through `insert_record` so the
        // live-extent high-watermark (the budgeted refresh walk's bound) is
        // advanced to cover this new slot.
        let raw = self.insert_record(record);
        let handle: u32 = raw.try_into().expect("slab handle exceeds u32");
        if !self.reverse_translated_index.is_empty()
            && self.reverse_translated_index.contains_key(&key)
        {
            self.has_shadowed_reverse_alias = true;
        }
        self.key_to_handle.insert(key.clone(), handle);
        self.index_forward_nat_key(&key, handle, decision, &metadata);
        // #965: schedule the new entry for expiration check.
        self.push_to_wheel(&key, now_ns);
        // #10310: count one logical session per node, not every
        // WorkerLocalImport replica on the other RSS workers. True HA
        // peer imports remain counted for #3122 failover enforcement.
        let counted = self.session_limit_counted(&key, origin, metadata.is_reverse);
        if counted {
            self.session_limit_inc(
                session_limit_zone,
                key.src_ip,
                key.dst_ip,
                Self::is_inherited_sync_origin(origin),
            );
        }
        // #10038/#12179: node-local TUN origins never emit Open deltas. A
        // MissingNeighborSeed also stays local-only, but its delta is consumed
        // for RT_FLOW/flow export; the drain suppresses its HA event-stream leg.
        // FabricPuntSeed remains excluded because the peer owns the authoritative
        // flow and this local punt record must never reach HA or RT_FLOW.
        if counted
            && !origin.is_peer_synced()
            && !origin.is_local_tun_origin()
            && origin != crate::session::SessionOrigin::FabricPuntSeed
        {
            let tcp_handshake_state = self.handshake_state_wire_for(&key);
            let pptp_call_ids = self.pptp_call_ids_wire_for(&key);
            self.push_delta(SessionDelta {
                provenance: crate::session::ExportProvenance::Incremental,
                kind: SessionDeltaKind::Open,
                key,
                decision,
                policy_generation,
                metadata,
                origin,
                fabric_redirect_sync: false,
                // #2465: an Open delta carries the install instant. The
                // SESSION_CREATE RT_FLOW frame does not report a duration, so
                // these are informational here, but keeping them consistent
                // with the entry avoids a 0/unknown asymmetry.
                created_ns: now_ns,
                last_seen_ns: now_ns,
                // #2501: a freshly-installed session has forwarded no
                // packets yet (the trigger packet is accounted on its own
                // forwarding pass).
                counters: SessionCounters::default(),
                // #2749: mirror the entry's seed flags on the Open delta
                // (the create frame leaves [144:148] zero; only the
                // resolved egress ifindex rides [148:152], #16303).
                observed_tos: 0,
                observed_tcp_flags: tcp_flags,
                pptp_call_ids,
                // #4915: the stable session id assigned above, so the
                // SESSION_CREATE RT_FLOW frame carries the id its eventual
                // SESSION_CLOSE will.
                session_id,
                bulk_resync: false,
                // #15126: the sole fresh-admission Open; may emit CREATE.
                is_admission: true,
                // #9412: a session installed BY a closing packet is already closing.
                tcp_close_class: if matches!(protocol, PROTO_TCP) && is_closing(tcp_flags) {
                    TcpCloseClass::from_packet(tcp_flags).to_wire()
                } else {
                    0
                },
                tcp_handshake_state,
                purge_retirement: false,
                source_nat_static,
                app_id: 0,
            });
        }
        true
    }

    #[cfg(test)]
    pub fn upsert_synced(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        now_ns: u64,
        protocol: u8,
        tcp_flags: u8,
        allow_replace_local: bool,
    ) -> bool {
        self.upsert_synced_with_origin(
            SessionInstall {
                key,
                decision,
                metadata,
                origin: SessionOrigin::SyncImport,
                now_ns,
                protocol,
                tcp_flags,
                generation: 0,
                // #5212: this legacy convenience wrapper carries no wire id, so
                // the receiver allocs a fresh node-local one (the real HA path
                // threads the peer's id via `handle_upsert_synced`).
                session_id: 0,
                // #9412: nor a close class; the real HA path threads it the same way.
                tcp_close_class: 0,
                tcp_handshake_state: 0,
            persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            allow_replace_local,
        )
    }

    /// #9752 round 3: the installing-table identity a (0,0) re-import must
    /// keep, if any. A (0,0) stamp over a stamped stored entry of the SAME
    /// (or unknown) incarnation is an old sender's resend — absence decodes
    /// as zero — never a genuine re-stamp (nothing transitions
    /// stamped→default). A new incarnation (both ids nonzero and different),
    /// an explicit nonzero stamp, or no stamped stored entry yields `None`
    /// (apply as stated). Unlike the Go BPF mirror this table is lossless,
    /// so the stored entry is a sound source.
    ///
    /// Single-sourced for BOTH consumers: `upsert_synced_with_origin` (the
    /// install) and `handle_upsert_synced` (which must re-resolve with the
    /// EFFECTIVE stamp — resolving with the incoming (0,0) would install a
    /// default-table resolution under a preserved stamp, wrong-tabling the
    /// first post-failover packets until some later re-resolve heals it).
    pub(crate) fn preserved_install_table_for(
        &self,
        key: &SessionKey,
        incoming: &SessionDecision,
        wire_session_id: u64,
    ) -> Option<(u32, u32)> {
        if incoming.install_table_domain != 0 || incoming.install_table_check != 0 {
            return None;
        }
        let prev = self.entry_by_key_quiet(key)?;
        if prev.decision.install_table_domain == 0 && prev.decision.install_table_check == 0 {
            return None;
        }
        let same = same_install_incarnation(wire_session_id, prev.session_id);
        same.then(|| {
            (
                prev.decision.install_table_domain,
                prev.decision.install_table_check,
            )
        })
    }

    /// Install a synced/replica row, replacing any same-key row. Callers that
    /// bind a #9951 leak incarnation to the row use
    /// [`Self::upsert_synced_with_origin_and_leak`]; this form installs the
    /// row with none (the stamp `remove_entry` cleared stays cleared).
    #[inline]
    pub fn upsert_synced_with_origin(
        &mut self,
        req: SessionInstall,
        allow_replace_local: bool,
    ) -> bool {
        self.upsert_synced_with_origin_and_leak(req, allow_replace_local, 0)
    }

    /// [`Self::upsert_synced_with_origin`], stamping `leak_incarnation`
    /// (#9951; 0 = none) on the installed row. The stamp is applied here, not
    /// by the caller after the install, because #19173's epoch carry compares
    /// it: a replacement that changes the row's leak incarnation is a new
    /// incarnation for the flow cache (`replacement_keeps_incarnation`).
    #[inline]
    pub(crate) fn upsert_synced_with_origin_and_leak(
        &mut self,
        req: SessionInstall,
        allow_replace_local: bool,
        leak_incarnation: u64,
    ) -> bool {
        self.upsert_synced_import(req, allow_replace_local, leak_incarnation, None)
    }

    /// [`Self::upsert_synced_with_origin_and_leak`], with the HA import
    /// handler's statement of this node's own HA judgment of the import
    /// (#19191). With `Some`, an import that differs from the row it replaces
    /// ONLY by that judgment keeps the row's resolution, its forwarding
    /// stamp and its install epoch ([`ha_resolution_carry_applies`]); with
    /// `None` the install is exactly the #19173 rule.
    pub(crate) fn upsert_synced_import(
        &mut self,
        req: SessionInstall,
        allow_replace_local: bool,
        leak_incarnation: u64,
        local_ha_rederivation: Option<LocalHaRederivation>,
    ) -> bool {
        let SessionInstall {
            key,
            decision,
            metadata,
            source_nat_static,
            origin,
            now_ns,
            protocol,
            tcp_flags,
            generation: wire_generation,
            session_id: wire_session_id,
            tcp_close_class: wire_close_class,
            tcp_handshake_state: wire_handshake_state,
            persistent_lease_hold,
            fwd_packets: wire_fwd_packets,
            rev_packets: wire_rev_packets,
        } = req;
        let primary_liveness = origin == SessionOrigin::SyncLiveness;
        let origin = if primary_liveness {
            SessionOrigin::SyncImport
        } else {
            origin
        };

        let session_limit_zone = metadata.ingress_zone;
        // #9412: the close class the owning node stated. `None` (0, or a class
        // this build does not know) imports exactly as before.
        let wire_close = if matches!(protocol, PROTO_TCP) {
            TcpCloseClass::from_wire(wire_close_class)
        } else {
            None
        };
        // #10888: zero/unknown preserves the legacy established import behavior.
        // Stage 3 is the asymmetric SYN-ACK-first opening, which must retain
        // its reverse-ACK completion rule.
        let wire_handshake = if matches!(protocol, PROTO_TCP) {
            TcpHandshakeState::from_wire(wire_handshake_state)
        } else {
            None
        };
        // #18520: the handshake stage is monotonic per incarnation at the
        // WORKER import too, exactly as `publish_shared_session` keeps it
        // for the shared map (#16223). The coordinator fans the RAW incoming
        // row to the workers, so a later same-incarnation import carrying a
        // LOWER stage — a bulk/export Open built from a sender shared row
        // its ct-slice had not yet restamped, landing after the sender's
        // completion Update — regressed an Established replica to the 20 s
        // opening window, where the standby HOLD ceiling (3 x 20 s) then
        // reaps it before a failback. Same rule as the shared map: the
        // stage alone is kept; a stated close class still applies (it
        // drives `closing` and the close window independently of the
        // stage). A new incarnation (another session id) or a zero (legacy)
        // id takes the incoming state. TCP with a carried id only, so other
        // imports pay no extra lookup.
        let wire_handshake = match wire_handshake {
            Some(incoming)
                if wire_session_id != 0 && incoming != TcpHandshakeState::Established =>
            {
                let mut best_wire = incoming.to_wire();
                let mut best_rank = TcpHandshakeState::stage_rank(best_wire);
                if let Some(existing) = self.entry_by_key_quiet(&key)
                    && existing.session_id == wire_session_id
                {
                    let existing_wire = existing.tcp_handshake_state_wire(protocol);
                    let existing_rank = TcpHandshakeState::stage_rank(existing_wire);
                    if existing_rank > best_rank {
                        best_wire = existing_wire;
                        best_rank = existing_rank;
                    }
                }
                // #18530: keep same-incarnation companion handshake stage
                // monotonic across halves on synced import too. On a split-RSS
                // flow, Worker B can materialize and promote `reverse` to
                // `HandshakePending` before draining Worker A's queued
                // `Opening` `UpsertSynced(forward)`; inheriting the non-closing
                // opposite-direction companion's higher stage prevents
                // installing `forward` behind `reverse` at `Opening` (which
                // would later refuse `HandshakeRelay::Completed`).
                let companion_key = reverse_session_key(&key, decision.nat);
                if companion_key != key
                    && let Some(companion) = self.entry_by_key_quiet(&companion_key)
                    && companion.session_id == wire_session_id
                    && companion.metadata.is_reverse != metadata.is_reverse
                    && !companion.closing
                {
                    let companion_wire = companion.tcp_handshake_state_wire(protocol);
                    if TcpHandshakeState::stage_rank(companion_wire) > best_rank {
                        best_wire = companion_wire;
                    }
                }
                TcpHandshakeState::from_wire(best_wire)
            }
            other => other,
        };
        // #10889/#19302: non-TCP custom app-timeout promotion rides the HA
        // sync wire via `rev_packets > 0` (#16217). Keep promotion monotonic
        // per same-incarnation session_id across both halves so a stale
        // `rev_packets == 0` snapshot or synthesized companion never regresses
        // an already-promoted entry back to the global timeout, while a fresh
        // unreplied import (`rev_packets == 0`) stays gated on the global
        // window per #10889.
        let non_tcp_promoted = if !matches!(protocol, PROTO_TCP) {
            let mut promoted = metadata.inactivity_timeout_ns.is_none() || wire_rev_packets > 0;
            if !promoted && wire_session_id != 0 {
                if let Some(existing) = self.entry_by_key_quiet(&key)
                    && existing.session_id == wire_session_id
                    && existing.metadata.inactivity_timeout_ns.is_some()
                    && existing.established
                {
                    promoted = true;
                }
                if !promoted {
                    let companion_key = reverse_session_key(&key, decision.nat);
                    if companion_key != key
                        && let Some(companion) = self.entry_by_key_quiet(&companion_key)
                        && companion.session_id == wire_session_id
                        && companion.metadata.is_reverse != metadata.is_reverse
                        && !companion.closing
                        && companion.metadata.inactivity_timeout_ns.is_some()
                        && companion.established
                    {
                        promoted = true;
                    }
                }
            }
            promoted
        } else {
            false
        };
        // Reject peer data that would clobber a locally-owned session
        // unless explicitly allowed (e.g. during HA activation). #18620: a
        // punt seed is not locally owned (`yields_to_peer`).
        if self.holds_local_row(&key) && !allow_replace_local {
            return false;
        }
        if PMechSessionDirectory::global().conflicts_with_install(
            &key,
            decision.nat,
            metadata.is_reverse,
            None,
        ) {
            return false;
        }
        // Sync sweeps re-send snapshots, not activity. Preserve the inactivity
        // anchor only while the same TCP incarnation remains in the same
        // handshake and close state; transitions start a fresh window.
        // #16043: the same-id fence also covers non-TCP sessions and legacy
        // TCP imports that carry no handshake state. Without it, every
        // same-id re-import of a UDP/ICMP/other session — and every legacy
        // (handshake-state-0) TCP re-import, whose previous entry decodes
        // through the same legacy-established view — re-stamped
        // `last_seen_ns` to the import instant, so a periodic re-import
        // cadence could defer idle expiry indefinitely. A zero wire id
        // (legacy peer / local replica) has no identity to match and keeps
        // the fresh-anchor behavior; a changed id is a new incarnation and
        // also anchors fresh.
        let (
            preserved_last_seen_ns,
            preserved_last_packet_seen_ns,
            mut preserved_first_held_ns,
            preserved_wheel_tick,
            preserved_held_wheel_tick,
            preserved_held_wheel_last_seen_ns,
            preserved_held_wheel_expires_after_ns,
            preserved_held_wheel_first_held_ns,
            preserved_node_served,
            preserved_fin_own,
            preserved_fin_peer,
        ) = if wire_session_id != 0 {
            match self.entry_by_key_quiet(&key) {
                Some(existing) => {
                    let same_id = existing.session_id == wire_session_id;
                    let existing_close = existing.tcp_close_class_wire();
                    let incoming_close = wire_close.map(TcpCloseClass::to_wire).unwrap_or(0);
                    // #19175 fold 2 (B3): a `WorkerLocalImport` replica keeps a
                    // local Reset fuse while #18537 / B3 downgrades its shared
                    // close publication to Closing. When a retransmitted RST
                    // re-materializes that replica on the wire-placeholder arm,
                    // `existing_close` (Reset) outranks `incoming_close`
                    // (Closing), and `carry_close_progress` immediately restores
                    // Reset; preserve `last_seen_ns` here so retransmitted RSTs
                    // never slide the Reset deadline.
                    let same_close_state = existing_close == incoming_close
                        || (origin == SessionOrigin::WorkerLocalImport
                            && existing.origin == SessionOrigin::WorkerLocalImport
                            && TcpCloseClass::wire_rank(existing_close)
                                >= TcpCloseClass::wire_rank(incoming_close));
                    let same_lifecycle_state = if matches!(protocol, PROTO_TCP) {
                        existing.tcp_handshake_state_wire(protocol)
                            == wire_handshake
                                .unwrap_or(TcpHandshakeState::Established)
                                .to_wire()
                            && same_close_state
                    } else {
                        existing.established == non_tcp_promoted
                    };
                    if same_id && same_lifecycle_state {
                        // #16043: an anchor-preserved re-import is a pure
                        // snapshot resend — it must not clear the standby
                        // HOLD clock either, or continuing re-imports
                        // during HOLD would restart the stale-synced
                        // ceiling and pin a lost-delete entry forever,
                        // defeating the anchor preservation above.
                        //
                        // #16881: carry pending wheel hints and their input
                        // snapshots through replacement. The scheduler keeps
                        // the hint only if its idle deadline, timeout, and
                        // HOLD anchor still match; otherwise it invalidates
                        // the old tick and schedules a current check.
                        //
                        // #18739: preserve existing node-served baselines
                        // alongside `last_seen_ns` only when the replaced row
                        // actually carried a baseline (peer-synced replica, or
                        // a local row that already ran the node-level arm). An
                        // unseeded local row replaced by a same-id `SyncImport`
                        // (`allow_replace_local == true`, e.g. failover then
                        // sync-back) had all-zero baselines by design; copying
                        // `(0, 0, 0, 0, 0)` onto the replica would reintroduce
                        // the two-window grace. Instead baseline it from the
                        // local row's pre-replace forward counter total (or its
                        // already-replaced same-incarnation forward partner) so
                        // unchanged counts reap in one window while counts that
                        // advanced inside the preserved window still keep once.
                        let existing_has_baseline = existing.origin.is_peer_synced()
                            || existing.node_served_seen_local != 0
                            || existing.node_served_seen_shared != 0
                            || existing.node_served_seen_shared_session_id != 0
                            || existing.node_served_seen_shared_generation != 0;
                        let preserved_served = if existing_has_baseline {
                            let preserved_shared_generation =
                                if existing.node_served_seen_shared_session_id == wire_session_id {
                                    existing
                                        .node_served_seen_shared_generation
                                        .max(wire_generation)
                                } else {
                                    existing.node_served_seen_shared_generation
                                };
                            PreservedNodeServed::Exact((
                                existing.node_served_seen_local,
                                existing.node_served_seen_shared,
                                existing.node_served_seen_shared_session_id,
                                preserved_shared_generation,
                                existing.node_served_last_change_ns,
                            ))
                        } else if !existing.metadata.is_reverse {
                            let prior_total = existing
                                .counters
                                .fwd_packets
                                .saturating_add(existing.counters.rev_packets);
                            PreservedNodeServed::FromUnseededLocal {
                                local_packets: prior_total,
                                shared_packets: prior_total,
                                add_visible_stamp: true,
                            }
                        } else {
                            let fwd_key = reverse_session_key(&key, existing.decision.nat);
                            match self.entry_by_key_quiet(&fwd_key) {
                                Some(fwd)
                                    if fwd.origin.is_peer_synced()
                                        && fwd.session_id == wire_session_id =>
                                {
                                    // Forward half was already replaced by the
                                    // same-incarnation import right before this
                                    // reverse half; inherit its pre-replace
                                    // baseline verbatim (already includes any
                                    // surviving stamp).
                                    PreservedNodeServed::FromUnseededLocal {
                                        local_packets: fwd.node_served_seen_local,
                                        shared_packets: fwd.node_served_seen_shared,
                                        add_visible_stamp: false,
                                    }
                                }
                                Some(fwd) => {
                                    let prior_total = fwd
                                        .counters
                                        .fwd_packets
                                        .saturating_add(fwd.counters.rev_packets);
                                    PreservedNodeServed::FromUnseededLocal {
                                        local_packets: prior_total,
                                        shared_packets: prior_total,
                                        add_visible_stamp: true,
                                    }
                                }
                                None => PreservedNodeServed::FromUnseededLocal {
                                    local_packets: 0,
                                    shared_packets: 0,
                                    add_visible_stamp: true,
                                },
                            }
                        };
                        // #19301 fold cycle 1: clamp `last_packet_seen_ns` to
                        // `effective_last_seen_ns()` so an ineligible post-close
                        // packet timestamp on a `closing && fin_own`, `TIME_WAIT`,
                        // or `Reset` row (including `WorkerLocalImport`
                        // `Reset -> Closing` before `carry_close_progress`) never
                        // leaks across a same-incarnation re-import to slide
                        // `#10885` fuses or invalidate `#16881`
                        // `held_wheel_last_seen_ns`.
                        let clamped_packet_seen = existing
                            .last_packet_seen_ns
                            .min(existing.effective_last_seen_ns());
                        // Preserve locally learned single-FIN direction on a
                        // same-id `Closing == Closing` re-import while keeping
                        // `tcp_close_class_wire() == Closing`.
                        let (keep_fin_own, keep_fin_peer) = if existing.closing
                            && existing_close == incoming_close
                            && incoming_close == TcpCloseClass::Closing.to_wire()
                        {
                            (existing.fin_own, existing.fin_peer)
                        } else {
                            (false, false)
                        };
                        (
                            Some(existing.last_seen_ns),
                            Some(clamped_packet_seen),
                            existing.first_held_ns,
                            Some(existing.wheel_tick),
                            Some(existing.held_wheel_tick),
                            Some(existing.held_wheel_last_seen_ns),
                            Some(existing.held_wheel_expires_after_ns),
                            Some(existing.held_wheel_first_held_ns),
                            preserved_served,
                            keep_fin_own,
                            keep_fin_peer,
                        )
                    } else {
                        (
                            None,
                            None,
                            0,
                            None,
                            None,
                            None,
                            None,
                            None,
                            PreservedNodeServed::Fresh,
                            false,
                            false,
                        )
                    }
                }
                None => (
                    None,
                    None,
                    0,
                    None,
                    None,
                    None,
                    None,
                    None,
                    PreservedNodeServed::Fresh,
                    false,
                    false,
                ),
            }
        } else {
            (
                None,
                None,
                0,
                None,
                None,
                None,
                None,
                None,
                PreservedNodeServed::Fresh,
                false,
                false,
            )
        };
        // A primary-liveness frame renews the HOLD ceiling without changing
        // the preserved inactivity anchor above.
        if primary_liveness {
            preserved_first_held_ns = now_ns;
        }

        // Same guard semantics as install_with_protocol_with_origin:
        // remove_entry has 3 debug_assert!s (stale-handle,
        // primary-key, no_index_points_at) that catch invariant
        // violations in tests. The first two restore the prior
        // key_to_handle mapping internally before returning None.
        // #9752 round 3: unknown-never-default on re-import, computed BEFORE
        // the removal (the entry must still be in the table to consult).
        // #18520: a same-incarnation re-import of a replica this worker has
        // served keeps its served-here bit (the relay receiver's test).
        let preserved_served_here = wire_session_id != 0
            && self
                .entry_by_key_quiet(&key)
                .is_some_and(|existing| existing.session_id == wire_session_id && existing.served_here);
        let preserved = self.preserved_install_table_for(&key, &decision, wire_session_id);
        let mut decision = decision;
        if let Some((domain, check)) = preserved {
            decision.install_table_domain = domain;
            decision.install_table_check = check;
        }
        if !self.can_index_reply_alias(
            &key,
            decision.nat,
            metadata.is_reverse,
            self.key_to_handle.get(&key).copied(),
        ) {
            return false;
        }
        // #19173: the replaced row's leak stamp, read before `remove_entry`
        // clears it, for the epoch-carry compare below.
        let previous_leak_incarnation = self.leak_incarnation(&key).unwrap_or(0);
        let previous = self.remove_entry(&key, RemovalKind::Replace);
        let wire_packet_total = wire_fwd_packets.saturating_add(wire_rev_packets);
        // #18739: seed the node-served baselines at install so the first
        // crossed expiry check compares against the evidence already visible
        // at install rather than 0, letting an idle imported replica reap in
        // one window instead of two. Computed after `remove_entry` so any
        // cleared stamp on `key` is already retired. An anchor-preserved
        // same-incarnation re-import keeps its existing baselines above.
        let (
            node_served_seen_local,
            node_served_seen_shared,
            node_served_seen_shared_session_id,
            node_served_seen_shared_generation,
            node_served_last_change_ns,
        ) = match preserved_node_served {
            PreservedNodeServed::Exact(baselines) => baselines,
            PreservedNodeServed::FromUnseededLocal {
                local_packets,
                shared_packets,
                add_visible_stamp,
            } => {
                let seen_local = if add_visible_stamp {
                    local_packets.saturating_add(self.visible_stamp_packets(&key))
                } else {
                    local_packets
                };
                (
                    seen_local,
                    shared_packets,
                    wire_session_id,
                    wire_generation,
                    0,
                )
            }
            PreservedNodeServed::Fresh => {
                let seeded_local = self.seed_local_served_for_install(
                    &key,
                    decision.nat,
                    metadata.is_reverse,
                    wire_packet_total,
                );
                (
                    seeded_local,
                    wire_packet_total,
                    wire_session_id,
                    wire_generation,
                    0,
                )
            }
        };
        // #5212 (completes the #4915 follow-up): ADOPT the originating node's
        // session id when it rides the HA session-sync wire, so a session that
        // opens on the primary and closes on the standby after a failover
        // carries the SAME RT_FLOW id on both nodes (cross-node log/event
        // correlation). The id is a metadata-only stamp (RT_FLOW correlation +
        // the show-session mirror id) — NEVER a lookup key or slab handle — so
        // adopting it verbatim cannot affect forwarding/security/memory. Since
        // #6311 it is also globally COLLISION-FREE: the namespace is
        // `node_bit<<15 | worker_id` in the high 16 bits
        // (`set_session_id_namespace`), so an adopted id carries the ORIGINATING
        // node's bit and can never equal an id this node mints. That is exactly
        // why `next_session_id` is deliberately NOT reconciled against an
        // adopted id here — the two live in disjoint namespaces, so a later
        // local alloc cannot re-hand-out an adopted value. Before the node bit,
        // both nodes ran the same worker set with counters that both start at 1,
        // so an adopted `(w<<48)|c` collided with the importing node's own
        // worker-`w` id — guaranteed in active/active early after boot.
        //
        // A peer that predates the node bit (mixed-base) mints ids in the
        // un-bitted low half, which is the pre-#6311 posture: no NEW collision,
        // just the old one until both nodes are upgraded. A zero wire id (a
        // legacy peer that predates the field, or a locally-generated upsert
        // such as a tunnel replica) falls back to a FRESH node-local id via
        // `alloc_session_id()` — the pre-#5212 behavior (rolling-upgrade safe).
        // 0 is never a real id (the allocator starts its counter at 1), so the
        // sentinel is unambiguous.
        let session_id = if wire_session_id != 0 {
            wire_session_id
        } else {
            self.alloc_session_id()
        };
        // #10889/#19302: a synced non-TCP row carries the owner's `rev_packets`
        // count (#16217), so a replied datagram (`rev_packets > 0`) preserves
        // its per-application inactivity timeout across HA import/failover,
        // while an unreplied row (`rev_packets == 0`) stays gated on the global
        // timeout until reverse traffic arrives.
        let (established, handshake_pending, syn_ack_first) =
            if matches!(protocol, PROTO_TCP) {
                match wire_handshake {
                    Some(TcpHandshakeState::Opening) => (false, false, false),
                    Some(TcpHandshakeState::HandshakePending) => (true, true, false),
                    Some(TcpHandshakeState::SynAckFirstPending) => (false, true, true),
                    Some(TcpHandshakeState::Established) | None => (true, false, false),
                }
            } else {
                (non_tcp_promoted, false, false)
            };
        let opening_override_ns = self.opening_override_for(metadata.ingress_zone);
        let mut record = SessionRecord {
            key: key.clone(),
            entry: SessionEntry {
                decision,
                forwarding_generation: ForwardingGenerationStamp::default(),
                source_nat_revalidated: None,
                source_nat_static,
                policy_generation: 0,
                metadata: metadata.clone(),
                origin,
                // #19173: set below, once the row is built: carried from the
                // replaced row or freshly minted. 0 is never stored.
                install_epoch: 0,
                last_seen_ns: preserved_last_seen_ns.unwrap_or(now_ns),
                last_packet_seen_ns: preserved_last_packet_seen_ns.unwrap_or(0),
                // #2465: a re-imported synced entry stamps its creation instant
                // to the import time. The peer's original creation time is not
                // carried on the HA session-sync delta, so this best-effort
                // stamp is the local re-import time; the local close that
                // follows reports age from here.
                created_ns: now_ns,
                // #10888: explicit sync state preserves opening and pending TCP
                // handshakes across failover. Zero/unknown retains the legacy
                // established import behavior.
                established,
                handshake_pending,
                syn_ack_first,
                // #18520: no sibling relay has advanced a fresh entry.
                handshake_relayed: false,
                // #18520: a same-incarnation re-import keeps the bit.
                served_here: preserved_served_here,
                // #7212: a peer-synced import carries NO locally-derived
                // input-filter verdict — the peer adjudicated it against the
                // peer's own interfaces. `UNVALIDATED` makes the first packet
                // this node forwards on the session re-derive the verdict
                // against THIS node's filter state. That is the failover fence:
                // a standby still holding a pre-commit view cannot cold-serve a
                // flow the primary revoked, because the promoted copy
                // revalidates before it forwards.
                filter_revalidated: FilterRevalidationStamp::UNVALIDATED,
                // #14120: a peer-synced import carries no locally captured
                // policer handles; the first LocalDelivery hit re-derives
                // them via the stale-input-filter arm (its stamp is
                // UNVALIDATED, so that arm runs before any replay).
                input_policers: crate::filter::CachedThreeColorPolicers::default(),
                // #8356: the peer adjudicated this flow against the PEER's
                // zone policy. `0` makes the first packet this node forwards
                // re-derive against THIS node's policy — the same failover fence
                // `filter_revalidated` gets, for the verdict #7323 accepted as a
                // residual and this issue closes.
                policy_revalidated_gen: 0,
                app_id_catalog_epoch: 0,
                policy_scheduler_expired: false,
                policy_revalidation_kind: PolicyRevalidationKind::Unvalidated,
                // #9412: a delivered Close class takes precedence over the
                // opening handshake deadline.
                expires_after_ns: match wire_close {
                    Some(class) => tcp_close_window_ns_with_app(class, &self.timeouts, metadata.inactivity_timeout_ns),
                    None => session_timeout_ns(
                        protocol,
                        tcp_flags,
                        established && !handshake_pending,
                        &self.timeouts,
                        metadata.inactivity_timeout_ns,
                        opening_override_ns,
                    ),
                },
                closing: wire_close.is_some() || (matches!(protocol, PROTO_TCP) && is_closing(tcp_flags)),
                reset: matches!(wire_close, Some(TcpCloseClass::Reset))
                    || (matches!(protocol, PROTO_TCP) && has_rst(tcp_flags)),
                // #7342: a fresh install has seen exactly one packet, so at most
                // one direction can have FINed and the companion's is unknown.
                // A session installed BY a closing packet is therefore CLOSING,
                // never TIME_WAIT — which is also the window it reaped on before
                // the state existed.
                //
                // #9412: TIME_WAIT is a statement about BOTH directions, so a
                // peer-stated TIME_WAIT sets both FIN bits. CLOSING sets NEITHER:
                // the wire does not say which direction FINed, and guessing would
                // misclassify the other side's later FIN. `tcp_close_class` still
                // reads CLOSING, because `closing` is set and neither `reset` nor
                // both FIN bits are.
                fin_own: matches!(wire_close, Some(TcpCloseClass::TimeWait))
                    || preserved_fin_own
                    || (matches!(protocol, PROTO_TCP) && has_fin(tcp_flags)),
                fin_peer: matches!(wire_close, Some(TcpCloseClass::TimeWait))
                    || preserved_fin_peer,
                // #16881: same-incarnation re-imports preserve both pending
                // wheel hints, so snapshot resends cannot duplicate ordinary
                // or held horizon entries.
                wheel_tick: preserved_wheel_tick.unwrap_or(0),
                held_wheel_tick: preserved_held_wheel_tick.unwrap_or(0),
                held_wheel_last_seen_ns:
                    preserved_held_wheel_last_seen_ns.unwrap_or(0),
                held_wheel_expires_after_ns:
                    preserved_held_wheel_expires_after_ns.unwrap_or(0),
                held_wheel_first_held_ns: preserved_held_wheel_first_held_ns.unwrap_or(0),
                // #2120: a re-imported synced entry leaves the held world
                // with a fresh `last_seen_ns`, so it carries no carried-over
                // hold clock. `seen_rg_epoch` resets to the never-self-healed
                // default (the next SELF-HEAL pass, if this node forwards the
                // RG, records the live epoch; HOLD never writes it).
                // `upsert_synced` first `remove_entry`s any prior entry, so
                // this is the canonical re-import refresh that the §6.4
                // contract clears `first_held_ns` on.
                // #16043: exception — an anchor-preserved same-id re-import
                // (a pure snapshot resend) carries the hold clock over, so
                // continuing re-imports during HOLD cannot restart the
                // stale-synced ceiling.
                seen_rg_epoch: 0,
                first_held_ns: preserved_first_held_ns,
                // #2501: a fresh entry has forwarded no packets yet.
                // #16217 (run11): EXCEPT the packet counts the serving
                // node carried on the wire / shared row — seed them so
                // the established-with-traffic guard (and every other
                // counter reader) sees the peer's actual service from
                // the first local hit, not only after a local packet
                // happens to fold onto this row. Bytes are not carried,
                // so they stay 0; packet counts alone drive the guard.
                counters: SessionCounters {
                    fwd_packets: wire_fwd_packets,
                    rev_packets: wire_rev_packets,
                    ..SessionCounters::default()
                },
                // #16489: a synced import that arrives CLOSING (wire
                // close class present) baselines at the carried packet
                // total, exactly as a local closing transition does —
                // the peer's pre-close volume must not read as local
                // post-close activity and grant an extra close window.
                // A non-closing import keeps 0; its later local closing
                // transition seeds the baseline then.
                closing_counters_seen: if wire_close.is_some() {
                    wire_fwd_packets.saturating_add(wire_rev_packets)
                } else {
                    0
                },
                // #18722/#18742/#18739: seeded at install from the carried
                // packet total, incarnation, and visible local evidence (or
                // preserved across an anchor-preserved re-import).
                node_served_seen_local,
                node_served_seen_shared,
                node_served_seen_shared_session_id,
                node_served_seen_shared_generation,
                node_served_last_change_ns,
                // #2749: a re-imported synced entry observes its own ToS / TCP
                // flags once local traffic forwards through it (the peer's
                // observed values are not carried on the HA session-sync delta).
                // Seed with the trigger flags, ToS unknown until first forward.
                observed_tos: 0,
                observed_tcp_flags: tcp_flags,
                // #4915: fresh node-local id allocated above.
                session_id,
                tcp_rcv_nxt: 0,
                tcp_peer_rcv_nxt: 0,
                tcp_rcv_wnd: 0,
                tcp_seq_seen: false,
                tcp_ack_high: 0,
                tcp_ack_high_seen: false,
                tcp_peer_ack_start: 0,
                tcp_peer_ack_span: TCP_PEER_ACK_SPAN_NONE,
                tcp_window_scale: None,
                tcp_aux_flags: 0,
                tcp_ws_negotiated: false,
                fabric_established: false,
                // #9901 (F-077): a re-imported copy starts with a FULL error
                last_icmp_error_tat: 0,
                persistent_lease_hold,
            },
        };
        // #19191: an import that differs from the row it replaces only by
        // this node's own HA judgment (the row holds the HA-derived
        // FabricRedirect the slow path persisted, the import the raw local
        // candidate it was derived from) keeps the row's resolution and its
        // forwarding stamp. The compare below then sees the row's own
        // resolution and decides the epoch on every other field.
        let imported_resolution = record.entry.decision.resolution;
        let carried_resolution = previous.as_ref().filter(|prev| {
            ha_resolution_carry_applies(
                prev,
                &record.entry,
                local_ha_rederivation.as_ref(),
                self.forwarding_revalidation_gen,
            )
        });
        if let Some(prev) = carried_resolution {
            record.entry.decision.resolution = prev.decision.resolution;
            record.entry.forwarding_generation = prev.forwarding_generation;
        }
        // #19173 fold (r24 P3-1): a replacement whose forwarding inputs are
        // all equal to the replaced row's, under the same incarnation
        // identity, keeps that row's install epoch, so a flow-cache entry
        // seeded from it keeps hitting. Periodic identical re-imports
        // (primary liveness, every 1-10 s per live session; UpsertLocal
        // refreshes) would otherwise evict every cached flow they back
        // once per interval. Any other replacement mints a new epoch and
        // the fused probe refuses the old entry. Import time only; the hit
        // path still compares one u64.
        let kept_epoch = previous.as_ref().and_then(|prev| {
            replacement_keeps_incarnation(
                prev,
                previous_leak_incarnation,
                &record.entry,
                leak_incarnation,
                protocol,
                wire_session_id,
            )
            .then_some(prev.install_epoch)
        });
        if carried_resolution.is_some() && kept_epoch.is_none() {
            // #19191: the import differs in a field other than the HA-derived
            // resolution (NAT, installing table, metadata, identity, ...), so
            // it is a new incarnation and installs its own decision,
            // unvalidated, exactly as without the carry.
            record.entry.decision.resolution = imported_resolution;
            record.entry.forwarding_generation = ForwardingGenerationStamp::default();
        }
        record.entry.install_epoch = match kept_epoch {
            Some(epoch) => epoch,
            None => self.next_epoch(),
        };
        // #19211 fold (Seat 3 #1): a split-RG SyncLiveness re-import of the
        // same incarnation must not wipe `tcp_ack_high` learned by local
        // forward flow-cache hits while the live `SharedPromote` reverse
        // companion still relies on it for RST sequence validation. Preserve
        // `tcp_ack_high` onto the refreshed row and fold it into the live
        // same-incarnation companion's `tcp_peer_rcv_nxt` (bounded by what the
        // companion actually sent).
        let carried_tcp_ack_high = previous.as_ref().and_then(|prev| {
            (prev.tcp_ack_high_seen && same_install_incarnation(wire_session_id, prev.session_id))
                .then_some(prev.tcp_ack_high)
        });
        if let Some(ack_high) = carried_tcp_ack_high {
            record.entry.tcp_ack_high = ack_high;
            record.entry.tcp_ack_high_seen = true;
        }
        // #6297: route every slab insert through `insert_record` so the
        // live-extent high-watermark (the budgeted refresh walk's bound) is
        // advanced to cover this new slot.
        let raw = self.insert_record(record);
        let handle: u32 = raw.try_into().expect("slab handle exceeds u32");
        let index_key = key.clone();
        if !self.reverse_translated_index.is_empty()
            && self.reverse_translated_index.contains_key(&index_key)
        {
            self.has_shadowed_reverse_alias = true;
        }
        self.key_to_handle.insert(key, handle);
        self.index_forward_nat_key(&index_key, handle, decision, &metadata);
        if let Some(ack_high) = carried_tcp_ack_high {
            let companion_key = reverse_session_key(&index_key, decision.nat);
            if companion_key != index_key
                && self.record_by_key_quiet(&companion_key).is_some()
                && let Some(companion) = self.entry_by_key_mut(&companion_key)
                && same_install_incarnation(session_id, companion.session_id)
                && (!companion.tcp_seq_seen || !tcp_seq_after(ack_high, companion.tcp_rcv_nxt))
            {
                companion.tcp_peer_rcv_nxt = ack_high;
                companion.set_tcp_peer_rcv_nxt_seen(true);
            }
        }
        // #18739: when a fresh or unseeded-local-replacing forward replica
        // installs AFTER its peer-synced reverse companion (reverse-before-
        // forward pair import or reverse-first local->sync replacement):
        // - on `Fresh`, reverse seeded while forward was absent (`0` or
        //   stamp-only) and may also have carried a different wire packet total
        //   than the canonical forward row;
        // - on `FromUnseededLocal`, reverse may have included a forward-key
        //   `node_served_stamps` entry that `remove_entry(&forward, Replace)`
        //   just retired.
        // Reconcile that companion's baselines now that forward is installed so
        // both halves match `node_served_evidence` and
        // `shared_node_served_evidence`.
        if !metadata.is_reverse {
            let reconcile_rev_local_base = match preserved_node_served {
                PreservedNodeServed::Fresh => Some(None),
                PreservedNodeServed::FromUnseededLocal { local_packets, .. } => {
                    Some(Some(local_packets))
                }
                PreservedNodeServed::Exact(_) => None,
            };
            if let Some(local_base) = reconcile_rev_local_base {
                let rev_key = reverse_session_key(&index_key, decision.nat);
                if rev_key != index_key
                    && let Some(rev_nat) = self.entry_by_key_quiet(&rev_key).and_then(|rev| {
                        (rev.metadata.is_reverse
                            && rev.session_id == session_id
                            && rev.origin.is_peer_synced()
                            && rev.node_served_last_change_ns == 0)
                            .then_some(rev.decision.nat)
                    })
                {
                    let rev_seen_local = match local_base {
                        Some(prior_local_packets) => {
                            prior_local_packets.saturating_add(self.visible_stamp_packets(&rev_key))
                        }
                        None => self.seed_local_served_for_install(&rev_key, rev_nat, true, 0),
                    };
                    if let Some(rev) = self.entry_by_key_mut(&rev_key) {
                        rev.node_served_seen_local = rev_seen_local;
                        rev.node_served_seen_shared = node_served_seen_shared;
                        rev.node_served_seen_shared_session_id = node_served_seen_shared_session_id;
                        rev.node_served_seen_shared_generation = node_served_seen_shared_generation;
                    }
                }
            }
        }
        // #9951: the caller's leak incarnation for this row (0 stamps none).
        self.stamp_leak_incarnation(&index_key, leak_incarnation);
        // #965: schedule the synced entry for expiration check.
        self.push_to_wheel(&index_key, now_ns);
        // #10310: a WorkerLocalImport is a local replica of an already
        // counted logical session, not a new limit-session unit. A true HA
        // peer import remains counted so failover cannot bypass #3122, but on
        // ONE worker of the fan-out only (#18640).
        if self.session_limit_counted(&index_key, origin, metadata.is_reverse) {
            self.session_limit_inc(
                session_limit_zone,
                index_key.src_ip,
                index_key.dst_ip,
                Self::is_inherited_sync_origin(origin),
            );
        }
        true
    }

    /// #18739: max `node_served_stamps` reverse count visible to
    /// `SessionTable::node_served_evidence` for `key` (on `key` or its
    /// plain-reverse companion). O(1) skipped when the map is empty.
    fn visible_stamp_packets(&self, key: &SessionKey) -> u64 {
        if self.node_served_stamps.is_empty() {
            return 0;
        }
        let mut stamp_packets = 0u64;
        if let Some(&(_, rev)) = self.node_served_stamps.get(key) {
            stamp_packets = stamp_packets.max(rev);
        }
        let companion_key = reverse_session_key(key, crate::nat::NatDecision::default());
        if companion_key != *key
            && let Some(&(_, rev)) = self.node_served_stamps.get(&companion_key)
        {
            stamp_packets = stamp_packets.max(rev);
        }
        stamp_packets
    }

    /// #18739: compute the `node_served_seen_local` baseline matching what
    /// `SessionTable::node_served_evidence` reads for this imported row at
    /// install time.
    ///
    /// `node_served_evidence` sums two local contributors:
    /// - `local_packets`: the pair's canonical forward row's `fwd + rev`
    ///   counters (for a forward row being installed now, `wire_packet_total`;
    ///   for a reverse row, its existing forward companion's live counters if
    ///   present, else `0` so a lone reverse split-replica's baseline equals
    ///   `node_served_evidence` verbatim — a reverse-before-forward pair import
    ///   reconciles the reverse half when forward installs right after).
    /// - `stamp_packets`: any pre-existing `node_served_stamps` entry on
    ///   `key` or its plain-reverse companion (O(1) skipped when the map is
    ///   empty).
    fn seed_local_served_for_install(
        &self,
        key: &SessionKey,
        nat: crate::nat::NatDecision,
        is_reverse: bool,
        wire_packet_total: u64,
    ) -> u64 {
        let stamp_packets = self.visible_stamp_packets(key);
        let local_packets = if !is_reverse {
            wire_packet_total
        } else {
            let fwd_key = reverse_session_key(key, nat);
            self.entry_by_key_quiet(&fwd_key)
                .map(|fwd| {
                    fwd.counters
                        .fwd_packets
                        .saturating_add(fwd.counters.rev_packets)
                })
                .unwrap_or(0)
        };
        local_packets.saturating_add(stamp_packets)
    }

    /// #18739: read the node-served baselines seeded on `key`:
    /// `(seen_local, seen_shared, seen_shared_session_id, seen_shared_generation)`.
    #[cfg(test)]
    pub(crate) fn node_served_baselines_for_test(
        &self,
        key: &SessionKey,
    ) -> Option<(u64, u64, u64, u64)> {
        self.entry_by_key(key).map(|e| {
            (
                e.node_served_seen_local,
                e.node_served_seen_shared,
                e.node_served_seen_shared_session_id,
                e.node_served_seen_shared_generation,
            )
        })
    }

    /// #9856: build (but do not push) the Open delta the owner-RG export
    /// emits for one entry. Single construction site shared by the ring path
    /// (`emit_open_delta_with_origin`) and the direct-conversion path, so the
    /// two legs cannot describe one session differently (byte-equivalence by
    /// construction). Returns None for reverse entries (same guard as emit).
    pub(crate) fn open_export_delta(
        &self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        fabric_redirect_sync: bool,
    ) -> Option<SessionDelta> {
        self.open_export_delta_with_provenance(
            key,
            decision,
            metadata,
            origin,
            fabric_redirect_sync,
            ExportProvenance::Incremental,
        )
    }

    pub(crate) fn open_export_delta_with_provenance(
        &self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        fabric_redirect_sync: bool,
        provenance: ExportProvenance,
    ) -> Option<SessionDelta> {
        if metadata.is_reverse {
            return None;
        }
        // #5212: this is the owner-RG bulk/cold-sync export path (a live local
        // session re-announced as an Open delta so a freshly-connected or
        // failed-back peer picks it up). Unlike the #2465 timestamps/counters,
        // the STABLE session id IS recoverable — the entry is still live in this
        // table — so look it up by key and carry it on the wire, letting the
        // peer adopt the same id it will emit its own RT_FLOW records under
        // (`session_id_for` returns 0 if the key is somehow absent, the safe
        // fallback-to-local-alloc sentinel). BOTH legs of this owner-RG export
        // carry the id since #6312: the binary event-stream frame's trailing u64
        // (`encode_session_open`) and the JSON `SessionDeltaInfo`
        // (`rt_flow_session_id`, populated by `afxdp::session_delta_info`).
        let session_id = self.session_id_for(&key);
        let policy_generation = self
            .entry_by_key(&key)
            .map(|entry| entry.policy_generation)
            .unwrap_or(0);
        let source_nat_static = self.source_nat_static_for(&key);
        let pptp_call_ids = self.pptp_call_ids_wire_for(&key);
        // #16217 (export stamp): when node-wide completion evidence
        // holds for this tuple (serving rows / node-served stamps in
        // THIS table — the shared-map half is merged by callers that
        // hold those locks), the exported Open must read Established
        // even if this table's own row is still Opening/Pending: the
        // receiving peer's adoption gate only adopts Established
        // wires, and a split pair's completion may have been observed
        // on a sibling worker. Without evidence the live wire is
        // exported unchanged (fail-closed).
        let tcp_handshake_state = if self.completion_evidence_for(&key) {
            crate::session::TcpHandshakeState::Established.to_wire()
        } else {
            self.handshake_state_wire_for(&key)
        };
        // #16217: snapshot the LIVE counters before `key` moves into
        // the delta, so the peer's scoped completion-evidence gate
        // sees actual service; the old default-zero stamp made every
        // re-export read as no evidence. Absent entry stays zero.
        let live_counters = self
            .entry_by_key(&key)
            .map(|entry| entry.counters)
            .unwrap_or_default();
        let live_app_id = self
            .entry_by_key(&key)
            .map(|entry| self.dpi_app_id_for_session_id(entry.session_id))
            .unwrap_or(0);
        Some(SessionDelta {
            provenance,
            tcp_close_class: self.close_class_wire_for(&key),
            tcp_handshake_state,
            pptp_call_ids,
            purge_retirement: false,
            app_id: live_app_id,

            kind: SessionDeltaKind::Open,
            key,
            decision,
            policy_generation,
            metadata,
            origin,
            fabric_redirect_sync,
            // #2465: an explicit Open-delta emit (no entry in hand). The
            // SESSION_CREATE frame reports no duration, so 0/unknown is fine.
            created_ns: 0,
            last_seen_ns: 0,
            counters: live_counters,
            // #2749: explicit Open-delta emit, no entry in hand.
            observed_tos: 0,
            observed_tcp_flags: 0,
            // #5212: the stable id of the exported entry (0 if absent), so the
            // peer adopts it rather than minting a fresh node-local id.
            session_id,
            // #8593: the ONLY producer of bulk-export deltas. Its production
            // callers are the worker loop's owner-RG exports: the chunked
            // resync macro (`chunked_drain_as_you_export!`, LossResync) and
            // the #9856 multi-pass cursor slice (CommandExport); the other
            // caller is a `#[cfg(test)]` fixture. A drop of one of these
            // must not arm the loss-of-sync latch that TRIGGERS that export.
            bulk_resync: true,
            // #15126: a re-export re-announces an already-created session.
            is_admission: false,
            source_nat_static,
        })
    }
    /// #16217 (export stamp): `open_export_delta_with_provenance`
    /// with the shared-map half of the completion evidence merged in.
    /// The caller holds (or held) the shared maps and gathered
    /// `shared_completion_evidence` for `key`; when the merged
    /// evidence holds, the Open delta's `tcp_handshake_state` is
    /// Established. Fail-closed: zero shared evidence and no local
    /// completion leaves the live wire untouched. The shared evidence
    /// alone never stamps — it must survive the same
    /// `served_and_completed` test as the table half (actual reverse
    /// packet count > 0, never synthesized-companion existence).
    pub(crate) fn open_export_delta_with_shared_evidence(
        &self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        fabric_redirect_sync: bool,
        provenance: ExportProvenance,
        shared: NodeServedEvidence,
    ) -> Option<SessionDelta> {
        let completed = self.completion_evidence_with_shared(&key, shared);
        let mut delta = self.open_export_delta_with_provenance(
            key,
            decision,
            metadata,
            origin,
            fabric_redirect_sync,
            provenance,
        )?;
        if completed {
            delta.tcp_handshake_state =
                crate::session::TcpHandshakeState::Established.to_wire();
        }
        Some(delta)
    }

    pub fn emit_open_delta_with_origin(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        fabric_redirect_sync: bool,
    ) {
        self.emit_open_delta_with_provenance(
            key,
            decision,
            metadata,
            origin,
            fabric_redirect_sync,
            ExportProvenance::LossResync,
        );
    }

    pub fn emit_open_delta_with_provenance(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        fabric_redirect_sync: bool,
        provenance: ExportProvenance,
    ) {
        if let Some(delta) = self.open_export_delta_with_provenance(
            key,
            decision,
            metadata,
            origin,
            fabric_redirect_sync,
            provenance,
        ) {
            self.push_delta(delta);
        }
    }

    pub fn emit_close_delta_with_origin(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        purge_retirement: bool,
        session_id: u64,
    ) {
        let snapshot = self.close_snapshot_for(&key).unwrap_or_default();
        self.emit_close_delta_with_snapshot(
            key,
            decision,
            metadata,
            origin,
            purge_retirement,
            session_id,
            snapshot,
        );
    }

    pub(crate) fn emit_close_delta_with_snapshot(
        &mut self,
        key: SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        origin: SessionOrigin,
        purge_retirement: bool,
        session_id: u64,
        snapshot: SessionCloseSnapshot,
    ) {
        if metadata.is_reverse {
            return;
        }
        let effective_session_id = if snapshot.session_id == 0 {
            session_id
        } else {
            snapshot.session_id
        };
        let mut merged_counters = snapshot.counters;
        let mut merged_tcp_flags = snapshot.observed_tcp_flags;
        // #19318: merge sibling-worker counters and responder TCP flags on
        // explicit/purge close emission. Exclude only `key`'s live handle if
        // still present (if already removed, its own slot was already detached,
        // so `Some(usize::MAX)` preserves any surviving reverse-fallback handle).
        let exclude_handle = Some(self.handle_for_key(&key).map_or(usize::MAX, |h| h as usize));
        let sibling = self.harvest_sibling_counters_excluding_handle(
            &key,
            effective_session_id,
            exclude_handle,
        );
        sibling.merge_into_counters(&mut merged_counters);
        merged_tcp_flags |= sibling.observed_tcp_flags;
        let close_dpi_app_id = if snapshot.dpi_app_id != 0 {
            snapshot.dpi_app_id
        } else {
            self.dpi_app_id_for_session_id(effective_session_id)
        };
        let pptp_call_ids = self.pptp_call_ids_wire_for(&key);
        self.push_delta(SessionDelta {
            provenance: crate::session::ExportProvenance::Incremental,
            kind: SessionDeltaKind::Close,
            key,
            decision,
            metadata,
            policy_generation: snapshot.policy_generation,
            origin,
            fabric_redirect_sync: false,
            created_ns: snapshot.created_ns,
            last_seen_ns: snapshot.last_seen_ns,
            counters: merged_counters,
            observed_tos: snapshot.observed_tos,
            observed_tcp_flags: merged_tcp_flags,
            session_id: effective_session_id,
            bulk_resync: false,
            is_admission: false,
            tcp_close_class: snapshot.tcp_close_class,
            tcp_handshake_state: snapshot.tcp_handshake_state,
            pptp_call_ids,
            purge_retirement,
            source_nat_static: None,
            app_id: close_dpi_app_id,
        });
    }

    pub fn delete(&mut self, key: &SessionKey) {
        self.remove_entry(key, RemovalKind::Terminal);
    }

    /// #19318: delete a local entry while retiring any sibling-replica or
    /// reverse-fallback counters into the registry's `retired` accumulator if
    /// the incarnation has not yet been harvested by the authoring worker.
    /// Used by `LocalSiblingFanout`, `LocalCloseRetirement`, revalidation, and
    /// purge teardowns (`PeerSync` stays on `delete`, which detaches cleanly).
    pub(crate) fn delete_retiring_sibling_counters(&mut self, key: &SessionKey) {
        self.remove_entry_with_counter_disposition(key, RemovalKind::Terminal, true);
    }

    /// Emit a close harvested from an entry removed by a local control-plane
    /// action. Peer replicas remain silent so one logical flow has one close.
    pub(crate) fn delete_with_control_close(&mut self, key: &SessionKey, reason: u8) {
        let removed_dpi_app_id = self
            .entry_by_key(key)
            .map(|e| self.dpi_app_id_for_session_id(e.session_id))
            .unwrap_or(0);
        let Some((removed_handle, removed)) =
            self.remove_entry_with_handle_and_counter_disposition(key, RemovalKind::Terminal, true)
        else {
            return;
        };
        let metadata = removed.metadata.clone();
        if metadata.is_reverse
            || removed.origin.is_peer_synced()
            || removed.origin.is_local_tun_origin()
            || removed.origin == SessionOrigin::FabricPuntSeed
        {
            return;
        }
        let mut merged_counters = removed.counters;
        let mut merged_tcp_flags = removed.observed_tcp_flags;
        // #19318: merge sibling-worker counters and responder TCP flags on
        // control-plane clear / policy-delete close.
        let sibling = self.harvest_sibling_counters_excluding_handle(
            key,
            removed.session_id,
            Some(removed_handle),
        );
        sibling.merge_into_counters(&mut merged_counters);
        merged_tcp_flags |= sibling.observed_tcp_flags;
        self.push_delta(SessionDelta {
            provenance: ExportProvenance::Incremental,
            kind: SessionDeltaKind::Close,
            key: key.clone(),
            decision: removed.decision,
            metadata,
            source_nat_static: removed.source_nat_static,
            policy_generation: removed.policy_generation,
            origin: removed.origin,
            fabric_redirect_sync: false,
            created_ns: removed.created_ns,
            last_seen_ns: removed.effective_last_seen_ns(),
            counters: merged_counters,
            observed_tos: removed.observed_tos,
            observed_tcp_flags: merged_tcp_flags,
            session_id: removed.session_id,
            bulk_resync: false,
            is_admission: false,
            tcp_close_class: reason,
            tcp_handshake_state: 0,
            pptp_call_ids: self.pptp_call_ids_wire_for(key),
            purge_retirement: false,
            app_id: removed_dpi_app_id,
        });
    }

    pub fn demote_owner_rg(&mut self, owner_rg_id: i32) -> Vec<crate::session::SessionKey> {
        if owner_rg_id <= 0 {
            return Vec::new();
        }
        self.demoted_owner_rgs.insert(owner_rg_id);
        // #19048: RG demotion changes ownership/export eligibility in place
        // without emitting a delta, so any owed LossResync must restart from
        // slot 0 (stream-scoped probe-first stays intact).
        self.loss_resync_resume_slot = None;
        let mut demoted_keys = Vec::new();
        for key in self.owner_rg_session_keys(&[owner_rg_id]) {
            let Some(entry) = self.entry_by_key_mut(&key) else {
                continue;
            };
            // #3122: an in-place demote local→synced is count-neutral for a
            // counted logical session. A WorkerLocalImport replica is flipped
            // to SyncImport here so every surviving demoted row has the same
            // peer-origin contract; that uncounted→counted transition charges
            // this worker's now-authoritative copy exactly once.
            // #10402 P2/round2: TunOrigin and transient local seeds never flip
            // to SyncImport — with held SyncImport now bulk-exported, a
            // demote→reactivate cycle would otherwise leak node-local state
            // (TUN-derived rows) or authoritative-looking held state (a
            // neighbor-resolved MissingNeighborSeed) to the peer. Both stay
            // node-local, and their origins remain excluded from HA export.
            let old_origin = entry.origin;
            let is_reverse = entry.metadata.is_reverse;
            let ingress_zone = entry.metadata.ingress_zone;
            let session_id = entry.session_id;
            // #10366: WorkerLocalImport is a local replica, but demotion must
            // make every ordinary live row agree on one peer-origin stamp.
            // Leaving this origin unchanged made the demote RMW and the
            // following full-value refresh derive their writes from a
            // cleanup-protected replica provenance. Flip ordinary replicas to
            // SyncImport; the only origins that remain node-local across
            // demotion are explicit local TUN sessions and transient
            // neighbor/fabric seeds.
            let will_flip = !old_origin.is_local_tun_origin()
                && !old_origin.is_transient_local_seed();
            if will_flip {
                entry.origin = SessionOrigin::SyncImport;
            }
            // Borrow on `entry` ends here so the &mut self count helper can
            // run. Transient seeds and TUN rows keep their origin and so their
            // charge. A flip to SyncImport makes the row a fanned-out HA copy,
            // charged on one worker of the node only (#18640): the owner's
            // counted local row stops counting unless this worker is the
            // designated one, and a sibling replica starts counting only if it
            // is.
            if will_flip {
                // #19318: detach demoted sibling counter slots and discard any
                // pre-demotion incarnation record so standby does not leak
                // retired slots and failback does not double-count against
                // peer-synced wire baselines.
                self.discard_sibling_counters_for_demoted_key(&key, is_reverse, session_id);
            }
            let new_origin = if will_flip { SessionOrigin::SyncImport } else { old_origin };
            let old_counted = self.session_limit_counted(&key, old_origin, is_reverse);
            let new_counted = self.session_limit_counted(&key, new_origin, is_reverse);
            let old_inherited = Self::is_inherited_sync_origin(old_origin);
            let new_inherited = Self::is_inherited_sync_origin(new_origin);
            if old_counted != new_counted || old_inherited != new_inherited {
                if old_counted {
                    self.session_limit_dec(ingress_zone, key.src_ip, key.dst_ip, old_inherited);
                }
                if new_counted {
                    self.session_limit_inc(ingress_zone, key.src_ip, key.dst_ip, new_inherited);
                }
            }
            demoted_keys.push(key);
        }
        demoted_keys
    }
}

/// #9752 round 3 / #19173: the incarnation-identity rule for a same-key
/// re-import. A wire session id names the originating incarnation; 0 names
/// none (a legacy peer, or a locally generated replica such as a local-tunnel
/// `UpsertLocal`, which mints a fresh node-local id on every install). Two
/// rows are the same incarnation unless BOTH ids are known and differ.
/// Single-sourced for both consumers: `preserved_install_table_for` (keep the
/// stored installing table under a (0,0) resend) and
/// `replacement_keeps_incarnation` (keep the stored install epoch).
#[inline]
pub(crate) fn same_install_incarnation(wire_session_id: u64, stored_session_id: u64) -> bool {
    wire_session_id == 0 || stored_session_id == 0 || wire_session_id == stored_session_id
}

/// #19191: the HA import handler's statement of this node's own HA judgment
/// of an import, for [`SessionTable::upsert_synced_import`].
///
/// On a node where the import's owner RG is not forwarding-active, the
/// handler stores the raw local candidate unenforced (#326: ready at
/// activation), while the slow path persists the HA-derived resolution into
/// the row on its first packet (#12265 Owner-persist). This states both
/// halves: `from` is the import's resolution, the raw local lookup itself;
/// `to` is what the stored-session pipeline derives from it for an ordinary
/// direct arrival under the HA state the handler ran with
/// (`afxdp::session_glue::direct_arrival_rederivation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalHaRederivation {
    pub(crate) from: ForwardingResolution,
    pub(crate) to: ForwardingResolution,
}

/// #19191: whether an import that would replace `previous` with `next` differs
/// from it ONLY by this node's HA-derived resolution, so the row may keep its
/// own resolution and forwarding stamp. The epoch is then decided by
/// [`replacement_keeps_incarnation`] on the row with that resolution kept, so
/// every other field (NAT, installing table, metadata, identity, origin, leak
/// stamp, adoption mark, TCP state) must still be equal.
///
/// All of these must hold:
/// - the handler stated a judgment, and it is about THIS import's resolution
///   (`from` equals it, egress, next hop and MACs included);
/// - HA class: `from` is a pre-HA local candidate (`ForwardCandidate` or
///   `MissingNeighbor`), `to` is a `FabricRedirect`. Nothing else is ever
///   kept, so the carry can keep a redirect but never a local forward, and
///   `HAInactive` / `ClusterTerminalHAInactive` rows (never cached) are not
///   carried;
/// - `to` equals the row's resolution field for field (fabric egress and TX
///   ifindex, peer MAC, source MAC, VLAN, MTUs): the HA state the handler ran
///   with still derives exactly what the row holds;
/// - the row's forwarding stamp is VALID and equals the table's current,
///   valid generation: this node derived the row's resolution (slow-path
///   persist, HA refresh or local install; nothing else stamps it) under the
///   current config, FIB and neighbor generations. A default (never
///   validated) or older stamp never carries a resolution difference. The
///   import's raw egress and next hop are not compared with the row (the
///   redirect no longer names them); under the same generation they are the
///   same lookup of the same flow, NAT and installing table.
fn ha_resolution_carry_applies(
    previous: &SessionEntry,
    next: &SessionEntry,
    judgment: Option<&LocalHaRederivation>,
    current_generation: ForwardingGenerationStamp,
) -> bool {
    let Some(judgment) = judgment else {
        return false;
    };
    judgment.from == next.decision.resolution
        && matches!(
            judgment.from.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        )
        && judgment.to.disposition == ForwardingDisposition::FabricRedirect
        && judgment.to == previous.decision.resolution
        && current_generation.valid
        && previous.forwarding_generation == current_generation
}

/// #19173 fold (r24 P3-1): whether a same-key replacement built by
/// `upsert_synced_with_origin_and_leak` may keep the replaced row's
/// `install_epoch`, the token a flow-cache entry binds at seed time and the
/// fused probe compares on every hit. Keeping it keeps the entry hitting, so
/// it is allowed only when the replacement is the SAME incarnation (the
/// identity rule) AND equal in every input the cache seed captures from the
/// row or the slow path that produced the seed reads from it. Evaluated once
/// per import, never on the hit path.
///
/// Every `SessionEntry` and `SessionMetadata` field is named (no `..`), so a
/// new field fails to compile until it is classified here.
///
/// Compared (any difference mints a new epoch):
/// - `session_id`, through [`same_install_incarnation`] on the WIRE id (the
///   id the new row is installed under is a fresh alloc when the wire
///   carries none, so the stored ids would always differ for those rows);
/// - the whole `SessionDecision`: resolution (disposition, egress and TX
///   ifindex, next hop, neighbor and source MAC, VLAN, tunnel endpoint,
///   source ifindex, route MTUs), the NAT decision, and the installing-table
///   stamp (domain and check), the input the defect was about;
/// - every `SessionMetadata` field: zones and their vintage checks, ingress
///   identity (ifindex, VLANs), NAT scope and NAT64 reverse, owner RG (the
///   seed's stamp owner and the HA fence), fabric ingress, direction and
///   alias provenance, policy id, session logging, the idle timeout, the
///   policy counter index (a term of `tun_origin_forward`) and the bound
///   policy counter, by identity (`policy_counter.is_some()` bypasses the
///   #10612 replay fence; the seed replays the bound handle);
/// - `source_nat_static`: SNAT provenance, which SNAT revalidation reads;
/// - `origin`: TUN provenance and the peer-synced/local split steer the
///   slow path (`tun_origin_forward`, promotion, the export filters);
/// - the #9951 leak incarnation the row carries (`previous_leak` /
///   `next_leak`; raw, so any change mints);
/// - `fabric_established`: the #16217 adoption mark the slow path reads
///   (`fabric_established_decision_for_wire_at`) to seed an adopted entry;
/// - for TCP, the close class and the handshake stage as the wire encodes
///   them (`tcp_close_class_wire`, `tcp_handshake_state_wire`), i.e.
///   `closing`, `reset`, `fin_own`, `fin_peer`, `established`,
///   `handshake_pending` and `syn_ack_first`. The probe reads these live, but
///   a replacement can move them backwards, which no in-place write does.
///
/// Not compared, with the reason a difference cannot make the entry's
/// cached decision wrong:
/// - `install_epoch`: the field being decided;
/// - the local revalidation stamps `forwarding_generation`,
///   `source_nat_revalidated`, `policy_generation`, `filter_revalidated`,
///   `input_policers`, `policy_revalidated_gen`, `app_id_catalog_epoch`,
///   `policy_scheduler_expired`, `policy_revalidation_kind`: every
///   replacement resets them to "unvalidated" by design. The entry was
///   seeded from a slow path that validated the replaced row; with every
///   compared input equal, revalidating the replacement re-derives the same
///   verdict under the generations the entry's own `FlowCacheStamp` fences,
///   exactly as an unreplaced row's stamp goes stale only under those fences.
///   (#19191: a row that keeps its HA-derived resolution keeps its
///   `forwarding_generation` with it, see [`ha_resolution_carry_applies`];
///   `next` already holds both when this runs, so the decision compare
///   above sees the kept resolution.);
/// - non-TCP `established`: the idle-class promotion bit (expiry only); #19302
///   keeps it monotonic across same-incarnation re-imports via `rev_packets > 0`,
///   and a promotion transition must not mint a new forwarding `install_epoch`;
/// - liveness and expiry clocks the probe and the expiry walk read live:
///   `last_seen_ns`, `last_packet_seen_ns`, `created_ns`, `expires_after_ns`,
///   `wheel_tick`, `held_wheel_*`, `first_held_ns`, `seen_rg_epoch`;
/// - accounting and evidence: `counters`, `closing_counters_seen`,
///   `node_served_*`, `observed_tos`, `observed_tcp_flags`,
///   `last_icmp_error_tat`;
/// - #18520 relay bookkeeping, never a forwarding input: `handshake_relayed`,
///   `served_here`;
/// - TCP sequence tracking, read live by the probe's ACK validation and reset
///   by every replacement (except `tcp_ack_high`/`tcp_ack_high_seen`, which
///   #19211 preserves across same-incarnation re-imports and folds into the
///   live companion's `tcp_peer_rcv_nxt`):
///   `tcp_rcv_nxt`, `tcp_peer_rcv_nxt`, `tcp_rcv_wnd`, `tcp_seq_seen`,
///   `tcp_ack_high`, `tcp_ack_high_seen`, `tcp_peer_ack_start`,
///   `tcp_peer_ack_span`, `tcp_window_scale`, `tcp_aux_flags`,
///   `tcp_ws_negotiated`;
/// - `persistent_lease_hold`: NAT lease reference bookkeeping the import's
///   hold accounting owns (#16615/#17683); no forwarding input.
///
/// #9856 export: carrying cannot hide a change or skip an export. The
/// owner-RG export walk reads each row's content at visit time and uses the
/// epoch only as "existed at the kick"; the replacement reuses the replaced
/// row's slab slot (the slab hands back the slot `remove_entry` just freed),
/// so a carried row is, to the export and to the tombstone filter, the
/// never-replaced row. A changed row never carries.
fn replacement_keeps_incarnation(
    previous: &SessionEntry,
    previous_leak: u64,
    next: &SessionEntry,
    next_leak: u64,
    protocol: u8,
    wire_session_id: u64,
) -> bool {
    let SessionEntry {
        decision,
        forwarding_generation: _,
        source_nat_revalidated: _,
        source_nat_static,
        policy_generation: _,
        metadata,
        origin,
        install_epoch: _,
        last_seen_ns: _,
        last_packet_seen_ns: _,
        created_ns: _,
        expires_after_ns: _,
        // TCP close class: compared below through `tcp_close_class_wire`.
        closing: _,
        fin_own: _,
        fin_peer: _,
        reset: _,
        // TCP handshake stage: compared below through
        // `tcp_handshake_state_wire`; non-TCP `established` is not compared.
        established: _,
        handshake_pending: _,
        syn_ack_first: _,
        handshake_relayed: _,
        served_here: _,
        wheel_tick: _,
        held_wheel_tick: _,
        held_wheel_last_seen_ns: _,
        held_wheel_expires_after_ns: _,
        held_wheel_first_held_ns: _,
        filter_revalidated: _,
        input_policers: _,
        policy_revalidated_gen: _,
        app_id_catalog_epoch: _,
        policy_scheduler_expired: _,
        policy_revalidation_kind: _,
        seen_rg_epoch: _,
        first_held_ns: _,
        counters: _,
        closing_counters_seen: _,
        node_served_seen_local: _,
        node_served_seen_shared: _,
        node_served_seen_shared_session_id: _,
        node_served_seen_shared_generation: _,
        node_served_last_change_ns: _,
        observed_tos: _,
        observed_tcp_flags: _,
        // Identity: judged on the wire id below.
        session_id: _,
        last_icmp_error_tat: _,
        tcp_rcv_nxt: _,
        tcp_peer_rcv_nxt: _,
        tcp_rcv_wnd: _,
        tcp_seq_seen: _,
        tcp_ack_high: _,
        tcp_ack_high_seen: _,
        tcp_peer_ack_start: _,
        tcp_peer_ack_span: _,
        tcp_window_scale: _,
        tcp_aux_flags: _,
        tcp_ws_negotiated: _,
        fabric_established,
        persistent_lease_hold: _,
    } = next;
    let SessionMetadata {
        ingress_zone,
        egress_zone,
        ingress_zone_check,
        egress_zone_check,
        ingress_ifindex,
        ingress_vlan_id,
        forward_ingress_vlan_id,
        nat_scope_ifindex,
        peer_egress_ifindex,
        owner_rg_id,
        fabric_ingress,
        is_reverse,
        forward_wire_alias_origin,
        nat64_reverse,
        log_session_init,
        log_session_close,
        policy_id,
        inactivity_timeout_ns,
        policy_counter_idx,
        policy_counter,
    } = metadata;
    let was = &previous.metadata;
    same_install_incarnation(wire_session_id, previous.session_id)
        && *decision == previous.decision
        && *ingress_zone == was.ingress_zone
        && *egress_zone == was.egress_zone
        && *ingress_zone_check == was.ingress_zone_check
        && *egress_zone_check == was.egress_zone_check
        && *ingress_ifindex == was.ingress_ifindex
        && *ingress_vlan_id == was.ingress_vlan_id
        && *forward_ingress_vlan_id == was.forward_ingress_vlan_id
        && *nat_scope_ifindex == was.nat_scope_ifindex
        && *peer_egress_ifindex == was.peer_egress_ifindex
        && *owner_rg_id == was.owner_rg_id
        && *fabric_ingress == was.fabric_ingress
        && *is_reverse == was.is_reverse
        && *forward_wire_alias_origin == was.forward_wire_alias_origin
        && *nat64_reverse == was.nat64_reverse
        && *log_session_init == was.log_session_init
        && *log_session_close == was.log_session_close
        && *policy_id == was.policy_id
        && *inactivity_timeout_ns == was.inactivity_timeout_ns
        && *policy_counter_idx == was.policy_counter_idx
        && match (policy_counter, &was.policy_counter) {
            (Some(next), Some(prev)) => std::sync::Arc::ptr_eq(next, prev),
            (None, None) => true,
            _ => false,
        }
        && *source_nat_static == previous.source_nat_static
        && *origin == previous.origin
        && next_leak == previous_leak
        && *fabric_established == previous.fabric_established
        && (protocol != PROTO_TCP
            || (next.tcp_close_class_wire() == previous.tcp_close_class_wire()
                && next.tcp_handshake_state_wire(protocol)
                    == previous.tcp_handshake_state_wire(protocol)))
}
