// #1345: per-verb handler for sync_session, split out of handlers.rs in #1345.

use super::super::helpers::{
    SYNCED_KEY_INCOMPLETE_REFUSED_PREFIX, SyncedKeyIntent, build_synced_session_entry,
    build_synced_session_key,
};
use crate::afxdp::SessionDomain;
use crate::afxdp::{
    AsyncClearGuard, HelperMutationLease, SYNCED_DELETE_REFUSED_PREFIX,
    SYNCED_IMPORT_REFUSED_PREFIX, SyncedDeleteMode, SyncedImportOutcome,
};
use crate::{ControlRequest, ControlResponse, SessionSyncRequest};

/// #19320: identifies a `sync_session` request carrying `mirror_clear_chunk` so
/// the session-socket dispatcher can offload it onto a dedicated single-flight
/// worker thread instead of starving `update_ha_state` lease refreshes on the
/// sole session-socket accept loop.
pub(super) fn is_clear_request(request: &ControlRequest) -> bool {
    request.request_type == "sync_session"
        && request
            .session_sync
            .as_ref()
            .is_some_and(|sync| sync.operation == "mirror_clear_chunk")
}

/// #19320: outcome of non-blocking pre-flight for a session-socket
/// `mirror_clear_chunk` request.
pub(super) enum ClearDispatch {
    /// Pre-flight produced a terminal response inline (unrecognized routing
    /// domain, stale epoch, cached replay, in-flight duplicate, or another
    /// clear already in progress).
    Immediate,
    /// Ready to run `domain.clear_mirror()` on the off-thread clear worker.
    RunAsync {
        lease: Option<HelperMutationLease>,
        guard: AsyncClearGuard,
    },
}

/// #19320: run the O(1) validation, epoch check, mutation-replay check, and
/// single-flight claim for `mirror_clear_chunk` on the session-socket thread.
/// Preserves the exact validation order and error tokens of `handle()`.
pub(super) fn prepare_async_clear(
    domain: &SessionDomain,
    sync_req: &SessionSyncRequest,
    response: &mut ControlResponse,
) -> ClearDispatch {
    if matches!(
        crate::session::routing_domain_from_wire(sync_req.routing_domain),
        crate::session::WireRoutingDomain::Unrecognized
    ) {
        domain.note_unknown_routing_domain_import();
        response.ok = false;
        response.error = format!("{SYNCED_IMPORT_REFUSED_PREFIX}routing-domain-unrecognized");
        return ClearDispatch::Immediate;
    }
    if !domain.accepts_helper_epoch(sync_req.helper_epoch) {
        response.ok = false;
        response.error = "helper-epoch-stale".to_string();
        return ClearDispatch::Immediate;
    }
    let mutation_lease = if !sync_req.operation_id.is_empty() && !sync_req.mutation_id.is_empty() {
        match domain.helper_mutation_begin(
            sync_req.helper_epoch,
            &sync_req.operation_id,
            &sync_req.mutation_id,
        ) {
            Ok(crate::afxdp::HelperMutationBegin::Replay(outcome)) => {
                outcome.apply_to_response(response);
                return ClearDispatch::Immediate;
            }
            Ok(crate::afxdp::HelperMutationBegin::Proceed(lease)) => Some(lease),
            Err(reason) => {
                response.ok = false;
                response.error = reason.to_string();
                return ClearDispatch::Immediate;
            }
        }
    } else {
        None
    };
    match domain.try_begin_async_clear() {
        Some(guard) => ClearDispatch::RunAsync {
            lease: mutation_lease,
            guard,
        },
        None => {
            // Drop any uncompleted mutation lease so a retry after the active
            // clear finishes is not blocked as in-flight.
            drop(mutation_lease);
            response.ok = false;
            response.error = "mirror-clear:clear-in-progress".to_string();
            ClearDispatch::Immediate
        }
    }
}

/// #19320: execute `domain.clear_mirror()`, populate `response`, and record
/// the terminal outcome in the mutation replay store.
pub(super) fn execute_clear(
    domain: &SessionDomain,
    mutation_lease: Option<HelperMutationLease>,
    response: &mut ControlResponse,
) {
    match domain.clear_mirror() {
        Ok((v4, v6)) => {
            response.session_mirror_v4_count = v4 as u64;
            response.session_mirror_v6_count = v6 as u64;
            response.session_mirror_complete = true;
        }
        Err(err) => {
            response.ok = false;
            response.error = format!("mirror-clear:{err}");
        }
    }
    if let Some(lease) = mutation_lease {
        lease.complete(crate::afxdp::HelperMutationOutcome::from_response(response));
    }
}

/// #7209: served from the SESSION-DOMAIN HANDLE, not from `&mut ServerState`.
///
/// This verb arrives on its own socket and its own thread (#452) but used to dispatch
/// through the same `Arc<Mutex<ServerState>>` as `apply_snapshot`, which holds
/// that mutex across a 10 s worker-readiness barrier, a 500 ms mlx5 teardown
/// quiesce, worker `join()`s and BPF map-pin opens. Go budgets 3 s for a session
/// round-trip and #5380 ABORTS the remainder of a bulk batch on the first
/// transport failure, so the contention cost was never latency — it was up to
/// 255 dropped session mirrors during the failover this path exists to serve.
///
/// Nothing here reads `ServerState`'s other three fields; the handler only ever
/// touched `guard.afxdp`, and every field it reaches through it is already
/// shared state (see `afxdp/ha/session_domain.rs`).
pub(super) fn handle(
    domain: &SessionDomain,
    session_sync: Option<SessionSyncRequest>,
    response: &mut ControlResponse,
) {
    let Some(sync_req) = session_sync else {
        response.ok = false;
        response.error = "missing session sync request".to_string();
        return;
    };
    // #7160 (#2387): resolve the imported session's routing DOMAIN from the
    // #7095 cluster-stable ingress identity, which the sender resolved into
    // THIS node's own ifindex/vlan before the request got here. Derived, never
    // wire-carried — see `Coordinator::synced_routing_domain`.
    //
    // THREE states, and the third is the one that matters. `Some(0)` is the
    // default routing instance and is correct; `Some(n)` is a tenant's; `None`
    // is "this node runs routing instances and the request named nothing to
    // resolve one from". The two verbs answer `None` differently, because the
    // cost of guessing runs opposite ways:
    //   * UPSERT refuses. Importing under domain 0 would file the session in
    //     the DEFAULT instance's identity space, where a reply that resolved
    //     its own domain can reach it through the domain-agnostic fallback
    //     probe — the HA half of the collision #7160 closes.
    //   * DELETE proceeds at domain 0 and lets the per-domain sweep below do
    //     the work. A refused delete LEAKS a session; a delete that sweeps one
    //     domain too many removes nothing that was not named by the 5-tuple.
    // #7239: PREFER the domain the sender stamped at install over one derived
    // here from the resolved ingress identity. The derivation is downstream of
    // the #7095 fold, which the sender computes against its CURRENT config, so
    // an ifindex recycled onto a sibling between install and sync makes the
    // derivation name the wrong tenant — confidently, since the two-pass
    // reverse preference then matches a reply in that tenant's domain on pass
    // 1. A carried value is immune to a later recycle by construction.
    //
    // Non-zero means the sender STATED a tenant domain. Zero is ambiguous on
    // the wire — it is both the default instance and what a peer predating the
    // field sends — so it falls through to the derivation, preserving the
    // pre-#7239 behaviour for an old peer, #8116's unresolvable-domain refusal
    // included.
    // Three states, decoded rather than defaulted (#7188's shape, and its
    // reason). PRESENT means the sender stated a domain — including the DEFAULT
    // instance, which is a statement and not a silence, so it does NOT fall
    // through to the derivation. ABSENT is a peer predating the field, which
    // keeps the pre-#7239 behaviour including #8116's unresolvable-domain
    // refusal. UNRECOGNIZED is a value this build cannot place, and coercing it
    // into a domain would file the session under an identity we cannot
    // reproduce — the reasoning #7188 refuses on, transferred verbatim.
    // #7209: ONE load of the published runtime view for the whole request. The
    // domain resolution, the zone-name map and the per-domain delete retry all
    // read forwarding; taking three loads would let one request resolve its
    // domain against one generation and its zones against another — the pairing
    // defect #6592 closed, reintroduced at the handler layer.
    let view = domain.view();
    let resolved_domain = match crate::session::routing_domain_from_wire(sync_req.routing_domain) {
        crate::session::WireRoutingDomain::Present(d) => Some(d),
        crate::session::WireRoutingDomain::Absent => {
            view.synced_routing_domain(sync_req.ingress_ifindex, sync_req.ingress_vlan_id)
        }
        crate::session::WireRoutingDomain::Unrecognized => {
            // #9956 GPT-1: upsert refuses (it would PUBLISH an identity under
            // a domain this build cannot reproduce); delete proceeds by EXACT
            // key (it only RETRACTS what the 5-tuple+domain names — the #7160
            // / #7188 rule: fail closed where an identity is published, fail
            // open where one is only retracted). A refused delete LEAKS an
            // authoritative session while Go already removed its mirrors and
            // discards the helper error on the singular/batch paths — so a
            // refused domain-2 delete keeps forwarding after "successful"
            // deletion. The wire value IS the raw domain here (`to_wire` is
            // identity for every Unrecognized value — only 0 maps to the
            // marker 1 — and no other raw domain maps onto one), so resolving
            // it is exact, not a guess.
            if !matches!(
                sync_req.operation.as_str(),
                "delete" | "mirror_delete" | "mirror_delete_batch" | "mirror_delete_scoped"
            ) {
                domain.note_unknown_routing_domain_import();
                response.ok = false;
                response.error =
                    format!("{SYNCED_IMPORT_REFUSED_PREFIX}routing-domain-unrecognized");
                return;
            }
            Some(sync_req.routing_domain)
        }
    };
    let epoch_scoped = matches!(
        sync_req.operation.as_str(),
        "mirror_upsert"
            | "mirror_publish_only"
            | "mirror_delete"
            | "mirror_delete_batch"
            | "mirror_clear_chunk"
            | "mirror_delete_policy_batch"
            | "mirror_delete_scoped"
    );
    if epoch_scoped && !domain.accepts_helper_epoch(sync_req.helper_epoch) {
        response.ok = false;
        response.error = "helper-epoch-stale".to_string();
        return;
    }
    // Exact `(epoch, operation_id, mutation_id)` replays return the recorded
    // response summary. A new operation id carrying a known mutation id is a
    // repair/retry-after-unknown-outcome and deliberately proceeds.
    let mut mutation_lease =
        if epoch_scoped && !sync_req.operation_id.is_empty() && !sync_req.mutation_id.is_empty() {
            match domain.helper_mutation_begin(
                sync_req.helper_epoch,
                &sync_req.operation_id,
                &sync_req.mutation_id,
            ) {
                Ok(crate::afxdp::HelperMutationBegin::Replay(outcome)) => {
                    outcome.apply_to_response(response);
                    return;
                }
                Ok(crate::afxdp::HelperMutationBegin::Proceed(lease)) => Some(lease),
                Err(reason) => {
                    response.ok = false;
                    response.error = reason.to_string();
                    return;
                }
            }
        } else {
            None
        };
    // #10512 scoped verb requires its identity (plan §2.1: zero forward id
    // is identity-missing, never an unconditional delete). Fail fast before
    // key building; the mutation lease completes here (taken, so the tail
    // below no-ops) exactly as on the success path.
    if sync_req.operation.as_str() == "mirror_delete_scoped" && sync_req.session_id == 0 {
        response.ok = false;
        response.error = "identity-missing".to_string();
        if let Some(lease) = mutation_lease.take() {
            lease.complete(crate::afxdp::HelperMutationOutcome::from_response(response));
        }
        return;
    }
    match sync_req.operation.as_str() {
        "upsert" | "mirror_upsert" | "mirror_publish_only" if resolved_domain.is_none() => {
            domain.note_unknown_routing_domain_import();
            response.ok = false;
            response.error = crate::afxdp::SyncedImportOutcome::RejectedUnknownRoutingDomain
                .wire_error()
                .expect("a rejection always carries a wire error")
        }
        "upsert" | "mirror_upsert" => match build_synced_session_entry(
            &sync_req,
            view.zone_name_to_id(),
            resolved_domain.expect("the None arm above already returned"),
        ) {
            Ok(entry) => {
                // #6785/#11360: every non-Applied import outcome must leave
                // `response.ok` false. A semantic refusal means this helper
                // did not take the row; `AppliedRepair*` means shared
                // authority committed but worker convergence is incomplete.
                // New Go readers distinguish those cases by the reason token:
                // refusal may be compensated, while repair outcomes remain
                // errors and must not roll back the committed shared row or
                // count the session installed. Older readers still see
                // `ok=false`, never a false Applied success.
                //
                // Keep the stable prefix so a healthy helper's response is
                // distinguishable from transport failure, which gates
                // takeover-readiness (#5247).
                let pptp_call = if matches!(
                    entry.key.discriminator,
                    crate::session::TunnelDiscriminator::Pptp(_)
                ) {
                    crate::session::pptp::PptpCall::from_wire_call_ids_in_domain(
                        entry.key.routing_domain,
                        sync_req.pptp_call_ids,
                        entry.key.src_ip,
                        entry.key.dst_ip,
                    )
                } else {
                    None
                };
                let entry_key = entry.key.clone();
                let outcome = if sync_req.operation == "mirror_upsert" {
                    domain.upsert_synced_session_mirror(entry)
                } else {
                    domain.upsert_synced_session_with_pptp(entry, pptp_call)
                };
                if outcome == SyncedImportOutcome::Applied && sync_req.app_id != 0 {
                    domain.record_synced_dpi_app_id(&entry_key, sync_req.app_id);
                }
                apply_synced_import_outcome(response, outcome);
            }
            Err(err) => {
                if err.starts_with(SYNCED_KEY_INCOMPLETE_REFUSED_PREFIX) {
                    domain.note_incomplete_synced_key_import();
                }
                response.ok = false;
                response.error = err;
            }
        },
        "mirror_publish_only" => match build_synced_session_entry(
            &sync_req,
            view.zone_name_to_id(),
            resolved_domain.expect("the None arm above already returned"),
        ) {
            Ok(entry) => {
                if let Err(err) = view.publish_mirror_only(&entry) {
                    response.ok = false;
                    response.error = format!("mirror-publish:{err}");
                } else if sync_req.app_id != 0 {
                    domain.record_synced_dpi_app_id(&entry.key, sync_req.app_id);
                }
            }
            Err(err) => {
                if err.starts_with(SYNCED_KEY_INCOMPLETE_REFUSED_PREFIX) {
                    domain.note_incomplete_synced_key_import();
                }
                response.ok = false;
                response.error = err;
            }
        },
        "mirror_clear_chunk" => match domain.try_begin_async_clear() {
            Some(guard) => {
                execute_clear(domain, mutation_lease.take(), response);
                drop(guard);
            }
            None => {
                // Drop any uncompleted mutation lease so a retry after the
                // active clear finishes is not blocked as in-flight.
                drop(mutation_lease.take());
                response.ok = false;
                response.error = "mirror-clear:clear-in-progress".to_string();
            }
        },
        // #10512: one identity-conditional policy-delete micro-batch (plan
        // §2.4). Validates every match's capture (keys must decode, identities
        // must be present, companion expectations must carry a reverse tuple),
        // then runs the all-keys-leased batch. ANY malformed match fails the
        // WHOLE batch closed: the capture is the delete's authorization, and
        // a batch that cannot name every companion exactly must not run.
        "mirror_delete_policy_batch" => {
            // Decoding + validation live behind the domain (the worker item
            // type never crosses to this layer): ANY malformed match fails
            // the WHOLE batch closed with complete=false below.
            let matches = sync_req.policy_matches.clone().unwrap_or_default();
            let (outcomes, complete, errors) =
                domain.delete_policy_batch_matches(&matches, sync_req.forward_only);
            {
                response.policy_delete_outcomes = outcomes
                    .iter()
                    .map(|outcome| match outcome {
                        crate::afxdp::SyncedDeleteOutcome::Applied => "applied",
                        crate::afxdp::SyncedDeleteOutcome::StaleForward => "stale_forward",
                        crate::afxdp::SyncedDeleteOutcome::PartialCompanion => "partial_companion",
                        crate::afxdp::SyncedDeleteOutcome::RefusedIdentity => "refused_identity",
                        // Gate/mirror failures never surface per-match: the
                        // batch fails (complete=false) and Go surfaces the gap.
                        // Any other token is a bug Go loudly rejects.
                        _ => "batch_failed",
                    })
                    .map(str::to_string)
                    .collect();
                response.policy_delete_complete = complete;
                response.policy_delete_errors = errors;
                if !complete {
                    // The batch is authoritative about its own incompleteness:
                    // fail the IPC closed so Go surfaces the persistent gap
                    // (#5578) instead of counting partial outcomes.
                    response.ok = false;
                    if response.error.is_empty() {
                        response.error = format!(
                            "policy-batch-incomplete:{}",
                            response.policy_delete_errors.join(",")
                        );
                    }
                }
            }
        }
        // #7188: a delete reconstructs the key with `Delete` intent, so a peer
        // that could not state the tunnel discriminator retracts the `None`
        // class rather than being refused. A delete can only under-match; it
        // never publishes an identity, which is the reason the install arm
        // above fails closed and this one does not.
        //
        // #7160 (#2387) makes the identical argument on the ROUTING DOMAIN
        // axis, which is why the two land on the same line: an unresolvable
        // domain refuses on upsert and resolves to 0 here, because a refused
        // delete LEAKS a session while an under-matching one removes nothing
        // the 5-tuple did not already name. Two different fields, one rule —
        // fail closed where an identity is PUBLISHED, fail open where one is
        // only RETRACTED.
        "delete" | "mirror_delete" | "mirror_delete_batch" | "mirror_delete_scoped" => {
            match build_synced_session_key(
                &sync_req,
                resolved_domain.unwrap_or(0),
                SyncedKeyIntent::Delete,
            ) {
                Ok(key) => {
                    let forward_only = sync_req.forward_only;
                    let scoped = sync_req.operation.as_str() == "mirror_delete_scoped";
                    let strict_mirror = matches!(
                        sync_req.operation.as_str(),
                        "mirror_delete" | "mirror_delete_batch" | "mirror_delete_scoped"
                    );
                    // #17133: build the (peer x strict x scoped) mode ONCE and
                    // thread it through both the exact delete and the
                    // tunnel-variant purge. #12886 was the variant path
                    // rebuilding this choice from a narrower signature and
                    // dropping `strict_mirror`; `expected_id` was dropped the
                    // same way. The scoped zero check above guarantees the
                    // scoped constructor succeeds here.
                    let mode = if scoped {
                        SyncedDeleteMode::peer_mirror_scoped(sync_req.session_id)
                            .expect("scoped verb with session_id 0 returned above")
                    } else {
                        SyncedDeleteMode {
                            peer: sync_req.peer_delete,
                            strict_mirror,
                            expected_id: None,
                        }
                    };
                    let mut mirror_delete_error = false;
                    let mut delete = |key| {
                        let outcome = domain.delete_synced(key, mode, forward_only);
                        mirror_delete_error |= outcome.mirror_delete_failed();
                        if sync_req.peer_delete {
                            outcome.keeps_caller_rows()
                        } else {
                            false
                        }
                    };
                    // (keeps_caller_rows, mirror_delete_failed) per variant purge.
                    let delete_tunnel_variants = |key| {
                        let outcome = domain.delete_synced_tunnel_variants(key, mode, forward_only);
                        (outcome.keeps_caller_rows(), outcome.mirror_delete_failed())
                    };
                    let mut refused = false;
                    // #7160 (#2387): a bare-5-tuple delete (the `clear security
                    // flow session` / batch-revoke path) carries no ingress
                    // identity, so the key above resolved domain 0 and the exact
                    // delete cannot reach a session that lives in a routing
                    // instance.
                    //
                    // #8636: RESOLVE the domain, or REFUSE. This used to delete the
                    // tuple in EVERY configured domain. Routing instances exist to
                    // carry OVERLAPPING address space, so two tenants holding the
                    // same 5-tuple is the normal case rather than a corner — and
                    // the retry then tore down the other tenant's live session. The
                    // rationale it was written under ("a refused delete LEAKS while
                    // an under-matching one removes nothing the 5-tuple did not
                    // already name") is true on the #7188 DISCRIMINATOR axis it was
                    // written for and does not carry to this one: deleting in every
                    // domain removes sessions the 5-tuple names in OTHER TENANTS,
                    // which is precisely removing something it did not name.
                    //
                    // So probe first and act on the count. Same loop, same slow
                    // path, same handful of domains — a lookup instead of a delete.
                    //
                    // WHY REFUSING IS NOW CHEAP, and it was not before today. The
                    // objection to failing closed is that a session survives a
                    // policy invalidation that should have killed it. #8356 changed
                    // that: zone policy is re-derived on the established-session hit
                    // path once per `config_generation`, a commit bumps the
                    // generation and invalidates the flow cache, so the next packet
                    // of a surviving session is judged and revoked if the live
                    // policy denies. And EVERY reason the Go side invalidates for is
                    // a zone-policy change (PolicyDeleted / PolicyModified /
                    // DefaultPolicyChanged), so the populations coincide exactly. A
                    // refused delete therefore leaks for ONE PACKET, not until idle
                    // timeout.
                    //
                    // The residual is where that re-derivation DECLINES — ICMP under
                    // a type-constrained permit (#8618), an unresolvable zone
                    // (`to_id == 0 || from_id == 0`), `NoLocalEntry` — INTERSECTED
                    // with "the tuple is ambiguous", since a unique tuple is deleted
                    // exactly as before. Every member of that intersection fails
                    // toward keeping a session too long rather than tearing down
                    // another tenant's, which is the direction that makes it
                    // acceptable rather than merely small.
                    //
                    // #9714 review round 2, findings 2 and 4: resolve the COMPLETE
                    // candidate set without mutating anything, then perform EXACTLY ONE
                    // delete, or none.
                    //
                    // The previous shape probed first but still deleted the exact
                    // domain-0 entry BEFORE it counted the matches, so "domain 0 plus one
                    // match" deleted both, and "domain 0 plus several" deleted domain 0
                    // and then reported ambiguity — having already mutated the state it
                    // was declining to act on. An exact refusal was masked too, because
                    // the ownership token was only emitted while `response.ok` still held.
                    //
                    // `bare` is "this request NAMES no domain", which is NOT
                    // `key.routing_domain == 0`. Domain 0 is also the DEFAULT routing
                    // instance, and a sender that stated it made a statement:
                    // `routing_domain_from_wire` deliberately separates `Present(0)` from
                    // `Absent`, and `resolved_domain` carries that distinction until
                    // `unwrap_or(0)` flattens it for the key. Reading the flattened 0 as
                    // "unknown" sent an AUTHORITATIVE single-domain delete into the
                    // ambiguity probe, where it could be refused for naming too many
                    // tenants when it had named exactly one.
                    let bare = resolved_domain.is_none();
                    let purge_tunnel_variants = tunnel_variant_purge_applies(
                        sync_req.purge_tunnel_variants,
                        sync_req.protocol,
                        sync_req.tunnel_discriminator,
                    );
                    let mut matched: Vec<u32> = Vec::new();
                    if bare {
                        // Domain 0 is a CANDIDATE like any other, not a special case
                        // evaluated first and deleted before the rest are counted.
                        if if purge_tunnel_variants {
                            domain.synced_tunnel_variant_contains(&key)
                        } else {
                            domain.synced_session_contains(&key)
                        } {
                            matched.push(0);
                        }
                        for rd in view.routing_domains() {
                            if rd == 0 {
                                continue;
                            }
                            let mut scoped = key.clone();
                            scoped.routing_domain = rd;
                            let present = if purge_tunnel_variants {
                                domain.synced_tunnel_variant_contains(&scoped)
                            } else {
                                domain.synced_session_contains(&scoped)
                            };
                            if present {
                                matched.push(rd);
                            }
                        }
                    }
                    if !bare {
                        // A policy-invalidation GRE delete carries no trustworthy
                        // discriminator from the BPF mirror. Purge every variant
                        // only when the explicit trailing flag is present; generic
                        // GC/operator deletes retain exact/under-match semantics.
                        refused |= if purge_tunnel_variants {
                            let (keeps, mfail) = delete_tunnel_variants(key.clone());
                            mirror_delete_error |= mfail;
                            keeps
                        } else {
                            delete(key.clone())
                        };
                    } else {
                        match matched.as_slice() {
                            // No shared authority anywhere for this tuple.
                            //
                            // #9714 r2 F4: a MARKED delete stops here. The domain-0
                            // delete used to go out regardless, and a worker whose real
                            // local session lives in another domain misses the scoped
                            // lookup and takes the unconditional key-only arm, tearing
                            // out the steering row of a live flow. That is reachable
                            // during install, because the BPF publish precedes the
                            // shared-map publish — so "no shared entry" does NOT mean
                            // "no session". An authoritative delete keeps its plain-miss
                            // kernel cleanup, which is the behaviour operators rely on
                            [] => {
                                if !sync_req.peer_delete {
                                    refused |= if purge_tunnel_variants {
                                        let (keeps, mfail) = delete_tunnel_variants(key.clone());
                                        mirror_delete_error |= mfail;
                                        keeps
                                    } else {
                                        delete(key.clone())
                                    };
                                }
                            }
                            // Exactly one domain holds it, so the bare tuple names it
                            // unambiguously.
                            [rd] => {
                                let mut scoped = key.clone();
                                scoped.routing_domain = *rd;
                                refused |= if purge_tunnel_variants {
                                    let (keeps, mfail) = delete_tunnel_variants(scoped);
                                    mirror_delete_error |= mfail;
                                    keeps
                                } else {
                                    delete(scoped)
                                };
                            }
                            // Ambiguous: the tuple names a live session in more than one
                            // tenant and nothing in this request says which. Refuse
                            // rather than guess, having mutated NOTHING. Go tolerates a
                            // per-key refusal without aborting the batch (#5881), so the
                            // rest of a clear still proceeds.
                            _ => {
                                response.ok = false;
                                response.error = format!(
                                    "{SYNCED_DELETE_REFUSED_PREFIX}ambiguous-routing-domain (5-tuple matches {} routing instances)",
                                    matched.len()
                                );
                            }
                        }
                    }
                    if mirror_delete_error && response.ok {
                        response.ok = false;
                        response.error = "mirror-write-failed".to_string();
                    } else if refused && response.ok {
                        response.ok = false;
                        response.error =
                            format!("{SYNCED_DELETE_REFUSED_PREFIX}peer-delete-local-owned");
                    }
                }
                Err(err) => {
                    response.ok = false;
                    response.error = err;
                }
            }
        }
        other => {
            response.ok = false;
            response.error = format!("unknown session sync operation {other}");
        }
    }
    if let Some(lease) = mutation_lease {
        lease.complete(crate::afxdp::HelperMutationOutcome::from_response(response));
    }
}

fn apply_synced_import_outcome(response: &mut ControlResponse, outcome: SyncedImportOutcome) {
    if let Some(error) = outcome.wire_error() {
        response.ok = false;
        response.error = error;
    }
}

/// #10511 MIN-10: the tunnel-variant wildcard fires ONLY for a GRE delete
/// whose discriminator reads zero — the BPF-mirror shape where the row cannot
/// be re-identified. Every other protocol, every nonzero discriminator, and
/// every request without the flag takes the exact-match path, so the wildcard
/// can never widen beyond the GRE0 rows the Go capture marks.
fn tunnel_variant_purge_applies(
    purge_tunnel_variants: bool,
    protocol: u8,
    tunnel_discriminator: u64,
) -> bool {
    purge_tunnel_variants && protocol == crate::ip_proto::PROTO_GRE && tunnel_discriminator == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_variant_purge_fires_only_for_gre_zero_10511() {
        assert!(tunnel_variant_purge_applies(
            true,
            crate::ip_proto::PROTO_GRE,
            0
        ));
        assert!(!tunnel_variant_purge_applies(true, 6, 0));
        assert!(!tunnel_variant_purge_applies(
            true,
            crate::ip_proto::PROTO_GRE,
            7
        ));
        assert!(!tunnel_variant_purge_applies(
            false,
            crate::ip_proto::PROTO_GRE,
            0
        ));
    }
    #[test]
    fn synced_import_wire_fixture_covers_every_outcome_17116() {
        let rows: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../pkg/dataplane/userspace/testdata/synced_import_wire.json"
        ))
        .expect("shared Go/Rust synced-import wire fixture");
        let rows = rows.as_array().expect("wire fixture is a row array");
        assert_eq!(
            rows.len(),
            SyncedImportOutcome::ALL.len(),
            "one fixture row per SyncedImportOutcome variant"
        );
        for outcome in SyncedImportOutcome::ALL {
            let variant = outcome.variant_name();
            let row = rows
                .iter()
                .find(|row| row["variant"] == variant)
                .unwrap_or_else(|| panic!("wire fixture has no row for {variant}"));
            let mut response = ControlResponse {
                ok: true,
                ..ControlResponse::default()
            };
            apply_synced_import_outcome(&mut response, outcome);
            let wire = serde_json::to_value(&response).expect("control response JSON");
            assert_eq!(wire["ok"], row["ok"], "{variant} ok");
            // Applied serializes with no `error` key (empty strings are
            // skipped), which Go decodes as ""; compare decoded-to-decoded.
            let wire_error = wire["error"].as_str().unwrap_or("");
            assert_eq!(
                wire_error,
                row["error"].as_str().unwrap_or(""),
                "{variant} error"
            );
            if outcome == SyncedImportOutcome::Applied {
                continue;
            }
            let error = row["error"].as_str().expect("fixture error token");
            match outcome {
                SyncedImportOutcome::AppliedRepairPending
                | SyncedImportOutcome::AppliedRepairOverflow => assert!(
                    !error.starts_with(SYNCED_IMPORT_REFUSED_PREFIX),
                    "legacy Go readers must not classify committed repair outcomes as rollback refusals"
                ),
                _ => {}
            }
        }
    }

    /// #13886: handler-level pin for the #13708 in-flight duplicate refusal.
    /// The domain unit test covers `helper_mutation_begin` in isolation; this
    /// covers its sole production caller, so a regression that maps `Err` to a
    /// success (or executes the verb before checking) fails here.
    ///
    /// FAIL-ON-REVERT: drop `response.ok = false;` in handle's `Err(reason)`
    /// arm and the `!response.ok` assertion fails (error would carry the token
    /// on a success response); drop the whole `Err` arm's early return and the
    /// `session_mirror_complete` assertion fails (clear_mirror would run).
    #[test]
    fn sync_session_refuses_in_flight_duplicate_at_handler_13886() {
        let coordinator = crate::afxdp::Coordinator::new();
        let domain = coordinator.session_domain();
        // Hold an uncompleted lease for the exact triple the request carries.
        let _in_flight = match domain.helper_mutation_begin(7, "op-1", "mut-A") {
            Ok(crate::afxdp::HelperMutationBegin::Proceed(lease)) => lease,
            Ok(crate::afxdp::HelperMutationBegin::Replay(_)) => {
                panic!("a fresh triple must proceed, not replay")
            }
            Err(reason) => panic!("a fresh triple must begin, got Err({reason})"),
        };
        let request = SessionSyncRequest {
            forward_wire_alias_origin: false,
            operation: "mirror_clear_chunk".to_string(),
            helper_epoch: 7,
            operation_id: "op-1".to_string(),
            mutation_id: "mut-A".to_string(),
            ..SessionSyncRequest::default()
        };
        let mut response = ControlResponse {
            ok: true,
            ..ControlResponse::default()
        };
        handle(domain, Some(request), &mut response);
        assert!(!response.ok, "in-flight duplicate must not report success");
        assert_eq!(
            response.error, "operation-in-flight",
            "the domain refusal token must reach the wire verbatim"
        );
        assert!(
            !response.session_mirror_complete,
            "no mutation may execute for a refused duplicate (clear_mirror would stamp complete)"
        );
    }
}
