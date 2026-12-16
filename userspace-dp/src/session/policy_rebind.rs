//! #20090: Policy and zone rebind helpers for `SessionTable`, supporting both
//! co-resident pairs and lazily-materialized forward-only rows whose reverse
//! companion lives in `shared_sessions`.
//!
//! Extracted out of `session/mod.rs` to keep that file below modularity growth
//! limits.

use super::*;

impl SessionTable {
    /// #20090: when `forward_key` exists locally as a non-reverse transit row
    /// whose reverse companion is absent from this worker's table, return
    /// `(reverse_key, session_id)` so the caller can look up the companion in
    /// `shared_sessions`.
    pub(crate) fn remote_reverse_lookup_info(
        &self,
        forward_key: &SessionKey,
    ) -> Option<(SessionKey, u64)> {
        let forward = self.entry_by_key(forward_key)?;
        if forward.metadata.is_reverse {
            return None;
        }
        let rev_key = reverse_session_key(forward_key, forward.decision.nat);
        if rev_key == *forward_key || self.entry_by_key(&rev_key).is_some() {
            return None;
        }
        Some((rev_key, forward.session_id))
    }

    /// #20090: rebind a reverse-only worker's local reverse row when its
    /// forward companion lives on another RSS worker (verified via matching
    /// NAT inverse and session incarnation from `shared_sessions`).
    #[expect(clippy::too_many_arguments, reason = "#20090: mirrors rebind_policy_pair")]
    pub(crate) fn rebind_remote_reverse_only(
        &mut self,
        rev_key: &SessionKey,
        forward_key: &SessionKey,
        forward_session_id: u64,
        policy_id: u32,
        policy_counter_idx: u32,
        policy_counter: std::sync::Arc<crate::policy::PolicyRuleCounter>,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
    ) -> bool {
        let Some(rev) = self.entry_by_key(rev_key) else {
            return false;
        };
        if !rev.metadata.is_reverse
            || reverse_session_key(rev_key, rev.decision.nat) != *forward_key
            || (forward_session_id != 0
                && rev.session_id != 0
                && rev.session_id != forward_session_id)
        {
            return false;
        }
        let policy_generation = self.forwarding_revalidation_gen.config_generation;
        if let Some(record) = self.entry_by_key_mut(rev_key) {
            record.metadata.policy_id = policy_id;
            record.policy_generation = policy_generation;
            record.metadata.policy_counter_idx = policy_counter_idx;
            record.metadata.policy_counter = Some(policy_counter);
            record.metadata.ingress_zone = egress_zone;
            record.metadata.ingress_zone_check = egress_zone_check;
            record.metadata.egress_zone = ingress_zone;
            record.metadata.egress_zone_check = ingress_zone_check;
            return true;
        }
        false
    }
    /// Rebind both halves of a retained policy session to the new rule
    /// identity selected by commit-time rematching. A LocalDelivery session
    /// can be a single LocalMiss entry; in that case it has no reverse
    /// companion to update. Policy and zone fields are not secondary-index
    /// inputs; changing the forward ingress zone also transfers its counted
    /// zone/IP pair.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature")]
    pub(crate) fn rebind_policy_pair(
        &mut self,
        key: &SessionKey,
        policy_id: u32,
        policy_counter_idx: u32,
        policy_counter: std::sync::Arc<crate::policy::PolicyRuleCounter>,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
    ) -> bool {
        self.rebind_policy_pair_inner(
            key,
            policy_id,
            policy_counter_idx,
            policy_counter,
            ingress_zone,
            ingress_zone_check,
            egress_zone,
            egress_zone_check,
            false,
        )
    }

    /// #20090: policy rebind variant for workers holding a lazily-materialized
    /// forward-only transit row whose reverse companion lives in `shared_sessions`.
    #[expect(clippy::too_many_arguments, reason = "#20090: mirrors rebind_policy_pair")]
    pub(crate) fn rebind_policy_pair_with_remote_reverse(
        &mut self,
        key: &SessionKey,
        policy_id: u32,
        policy_counter_idx: u32,
        policy_counter: std::sync::Arc<crate::policy::PolicyRuleCounter>,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
    ) -> bool {
        self.rebind_policy_pair_inner(
            key,
            policy_id,
            policy_counter_idx,
            policy_counter,
            ingress_zone,
            ingress_zone_check,
            egress_zone,
            egress_zone_check,
            true,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "#20090: internal rebind helper")]
    fn rebind_policy_pair_inner(
        &mut self,
        key: &SessionKey,
        policy_id: u32,
        policy_counter_idx: u32,
        policy_counter: std::sync::Arc<crate::policy::PolicyRuleCounter>,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
        allow_remote_reverse: bool,
    ) -> bool {
        // #18562: the forward entry's policy and zone pair are rewritten in place.
        self.retire_punt_seed_row_before_rewrite(key);
        let Some(forward) = self.entry_by_key(key) else {
            return false;
        };
        if forward.metadata.is_reverse {
            return false;
        }
        let old_ingress_zone = forward.metadata.ingress_zone;
        let forward_counted = self.session_limit_counted(key, forward.origin, false);
        let forward_inherited = Self::is_inherited_sync_origin(forward.origin);
        let single_local_delivery = forward.decision.resolution.disposition
            == crate::afxdp::ForwardingDisposition::LocalDelivery;
        let companion_key = reverse_session_key(key, forward.decision.nat);
        if companion_key != *key {
            match self.entry_by_key(&companion_key) {
                Some(companion) if companion.metadata.is_reverse => {}
                Some(_) => return false,
                None if !single_local_delivery && !allow_remote_reverse => return false,
                None => {}
            }
        }

        // A non-NAT flow has an identical reverse key. Mutate it once; a
        // second pass would swap the zones back and leave the pair unchanged.
        let mut rebound = false;
        let policy_generation = self.forwarding_revalidation_gen.config_generation;
        if let Some(record) = self.entry_by_key_mut(key) {
            record.metadata.policy_id = policy_id;
            record.policy_generation = policy_generation;
            record.metadata.policy_counter_idx = policy_counter_idx;
            record.metadata.policy_counter = Some(policy_counter.clone());
            record.metadata.ingress_zone = ingress_zone;
            record.metadata.ingress_zone_check = ingress_zone_check;
            record.metadata.egress_zone = egress_zone;
            record.metadata.egress_zone_check = egress_zone_check;
            rebound = true;
        }
        if companion_key != *key {
            if let Some(record) = self.entry_by_key_mut(&companion_key) {
                record.metadata.policy_id = policy_id;
                record.policy_generation = policy_generation;
                record.metadata.policy_counter_idx = policy_counter_idx;
                record.metadata.policy_counter = Some(policy_counter);
                record.metadata.ingress_zone = egress_zone;
                record.metadata.ingress_zone_check = egress_zone_check;
                record.metadata.egress_zone = ingress_zone;
                record.metadata.egress_zone_check = ingress_zone_check;
                rebound = true;
            }
        }
        if rebound && forward_counted && old_ingress_zone != ingress_zone {
            self.session_limit_dec(old_ingress_zone, key.src_ip, key.dst_ip, forward_inherited);
            self.session_limit_inc(ingress_zone, key.src_ip, key.dst_ip, forward_inherited);
        }
        rebound
    }

    /// #13655: restamp only the zone identity of a retained pair, leaving
    /// policy identity (policy_id/policy_counter) untouched for later
    /// packet-scoped adjudication. Uses the same pair/companion validation
    /// and counted transfer as `rebind_policy_pair`. LocalDelivery rows
    /// may be single entries; their egress is the real local-interface zone,
    /// so callers pass it through unchanged.
    pub(crate) fn rebind_zones_pair(
        &mut self,
        key: &SessionKey,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
    ) -> bool {
        self.rebind_zones_pair_inner(
            key,
            ingress_zone,
            ingress_zone_check,
            egress_zone,
            egress_zone_check,
            false,
        )
    }

    /// #20090: zone rebind variant allowing a shared-only remote reverse companion.
    pub(crate) fn rebind_zones_pair_with_remote_reverse(
        &mut self,
        key: &SessionKey,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
    ) -> bool {
        self.rebind_zones_pair_inner(
            key,
            ingress_zone,
            ingress_zone_check,
            egress_zone,
            egress_zone_check,
            true,
        )
    }

    fn rebind_zones_pair_inner(
        &mut self,
        key: &SessionKey,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
        allow_remote_reverse: bool,
    ) -> bool {
        // #18562: the forward entry's zone pair is rewritten in place.
        self.retire_punt_seed_row_before_rewrite(key);
        let Some(forward) = self.entry_by_key(key) else {
            return false;
        };
        if forward.metadata.is_reverse {
            return false;
        }
        let old_ingress_zone = forward.metadata.ingress_zone;
        let forward_counted = self.session_limit_counted(key, forward.origin, false);
        let forward_inherited = Self::is_inherited_sync_origin(forward.origin);
        let single_local_delivery = forward.decision.resolution.disposition
            == crate::afxdp::ForwardingDisposition::LocalDelivery;
        let companion_key = reverse_session_key(key, forward.decision.nat);
        if companion_key != *key {
            match self.entry_by_key(&companion_key) {
                Some(companion) if companion.metadata.is_reverse => {}
                Some(_) => return false,
                None if !single_local_delivery && !allow_remote_reverse => return false,
                None => {}
            }
        }
        let mut rebound = false;
        if let Some(record) = self.entry_by_key_mut(key) {
            record.metadata.ingress_zone = ingress_zone;
            record.metadata.ingress_zone_check = ingress_zone_check;
            record.metadata.egress_zone = egress_zone;
            record.metadata.egress_zone_check = egress_zone_check;
            rebound = true;
        }
        if companion_key != *key
            && let Some(record) = self.entry_by_key_mut(&companion_key)
        {
            record.metadata.ingress_zone = egress_zone;
            record.metadata.ingress_zone_check = egress_zone_check;
            record.metadata.egress_zone = ingress_zone;
            record.metadata.egress_zone_check = ingress_zone_check;
            rebound = true;
        }
        if rebound && forward_counted && old_ingress_zone != ingress_zone {
            self.session_limit_dec(old_ingress_zone, key.src_ip, key.dst_ip, forward_inherited);
            self.session_limit_inc(ingress_zone, key.src_ip, key.dst_ip, forward_inherited);
        }
        rebound
    }

    /// Return the live rebind entries after a policy rebind so mirror layers
    /// can be restamped with the same policy identity. LocalDelivery rows may
    /// legitimately have no reverse companion.
    pub(crate) fn policy_rebind_pair_entries(
        &self,
        key: &SessionKey,
    ) -> Option<Vec<PolicyRebindEntry>> {
        self.policy_rebind_pair_entries_inner(key, false)
    }

    /// #20090: return the live local rebind entries when the reverse companion
    /// lives only in `shared_sessions` (caller appends the restamped shared
    /// reverse companion).
    pub(crate) fn policy_rebind_pair_entries_with_remote_reverse(
        &self,
        key: &SessionKey,
    ) -> Option<Vec<PolicyRebindEntry>> {
        self.policy_rebind_pair_entries_inner(key, true)
    }

    fn policy_rebind_pair_entries_inner(
        &self,
        key: &SessionKey,
        allow_remote_reverse: bool,
    ) -> Option<Vec<PolicyRebindEntry>> {
        let forward = self.entry_by_key(key)?;
        if forward.metadata.is_reverse {
            return None;
        }
        let single_local_delivery = forward.decision.resolution.disposition
            == crate::afxdp::ForwardingDisposition::LocalDelivery;
        let companion_key = reverse_session_key(key, forward.decision.nat);
        if companion_key != *key {
            match self.entry_by_key(&companion_key) {
                Some(companion) if companion.metadata.is_reverse => {}
                Some(_) => return None,
                None if !single_local_delivery && !allow_remote_reverse => return None,
                None => {}
            }
        }

        let mut entries = Vec::with_capacity(2);
        let mut append_entry = |candidate: &SessionKey| {
            if let Some(entry) = self.entry_by_key(candidate) {
                entries.push(PolicyRebindEntry {
                    key: candidate.clone(),
                    decision: entry.decision,
                    metadata: entry.metadata.clone(),
                    origin: entry.origin,
                    protocol: candidate.protocol,
                    tcp_flags: entry.observed_tcp_flags,
                    session_id: entry.session_id,
                    tcp_close_class: entry.tcp_close_class_wire(),
                });
            }
        };
        append_entry(key);
        if companion_key != *key {
            append_entry(&companion_key);
        }
        Some(entries)
    }
}
