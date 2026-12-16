// CoS classification: maps a packet's policy/filter/classifier
// signals to a CoS queue id and an optional DSCP rewrite, then
// enqueues onto the chosen queue. Single-writer (owner worker);
// atomic ops use `Ordering::Relaxed`.

use super::*;
use crate::afxdp::mirror::MIRROR_TX_FRAME_RESERVE;
#[path = "cos_classify_ba.rs"]
mod ba;
use ba::{
    BaIngressTrust, ba_ingress_trust_for_packet_with_logical,
    ba_ingress_trust_for_packet_with_optional_logical,
    resolve_cos_class_lp_rewrite, resolve_cos_priority_class_lp_rewrite,
    resolve_trusted_ba_class_queue_id, resolve_trusted_ba_queue_id,
};
use std::sync::atomic::Ordering;

/// #11787: packets whose filter-selected forwarding-class has no materialized
/// queue and therefore use the pinned interface default queue. Sharded per
/// worker onto 64-byte cache-line-isolated slots to eliminate global RFOs.
static FILTER_FORWARDING_CLASS_FALLBACKS_SHARDS: [crate::afxdp::CachePaddedAtomicU64;
    crate::afxdp::MAX_COUNTER_SHARDS] =
    [const { crate::afxdp::CachePaddedAtomicU64::new(0) }; crate::afxdp::MAX_COUNTER_SHARDS];

const _: () = assert!(
    std::mem::align_of::<crate::afxdp::CachePaddedAtomicU64>() == 64
        && std::mem::size_of::<[crate::afxdp::CachePaddedAtomicU64; 2]>() == 128
);

#[inline]
pub(in crate::afxdp) fn record_filter_forwarding_class_fallback() {
    let (slot, single_writer) = crate::afxdp::current_worker_counter_slot();
    crate::afxdp::add_shard_counter_relaxed(
        &FILTER_FORWARDING_CLASS_FALLBACKS_SHARDS[slot].0,
        1,
        single_writer,
    );
}

#[cfg(test)]
pub(in crate::afxdp) fn filter_forwarding_class_fallbacks_total() -> u64 {
    FILTER_FORWARDING_CLASS_FALLBACKS_SHARDS
        .iter()
        .fold(0u64, |acc, shard| acc.wrapping_add(shard.load(Ordering::Relaxed)))
}

#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct CoSTxSelection {
    pub(in crate::afxdp) queue_id: Option<u8>,
    pub(in crate::afxdp) dscp_rewrite: Option<u8>,
    pub(in crate::afxdp) drop: bool,
    // #3608: `drop` folds every non-`Accept` output-filter action plus any
    // three-color-policer drop into one bit. `reject` isolates the subset that
    // was an explicit output-filter `then reject` (`FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED)`), so
    // the TX/CoS consumer can synthesize the active reject reply (TCP RST /
    // ICMP admin-prohibited) instead of the silent drop a `then discard` or a
    // red policer produces. `reject` is only ever true when `drop` is true; a
    // policer drop or a `then discard` keeps `reject == false`.
    pub(in crate::afxdp) reject: bool,
    // #6854: the ICMP codes the matched term's `then reject <message-type>`
    // resolved to. Meaningless unless `reject` is true, and defaults to
    // administratively-prohibited, which is what every reject on this path
    // sent before #6854 — so an output filter whose term carries no
    // message-type is bit-identical to the old behaviour.
    pub(in crate::afxdp) reject_message: crate::filter::RejectMessage,
    pub(in crate::afxdp) filter_log: Option<crate::filter::FilterLogMatch>,
    // #15268: deferrable side effects of the output (and ingress re-walk)
    // walks. Empty on the metered transit walk, which charges inline;
    // populated on the deferred generated-reply walk so the caller can
    // replay counters + policer meter exactly once after admission.
    pub(in crate::afxdp) filter_counters: crate::filter::CachedFilterCounters,
    pub(in crate::afxdp) three_color_policers: crate::filter::CachedThreeColorPolicers,
    // #15268: policer rewrite collected by the deferred walk (the policer
    // was not metered, so its term rewrite is the provisional value; the
    // admission replay's metered rewrite outranks it).
    pub(in crate::afxdp) deferred_policer_dscp_rewrite: Option<u8>,
}

/// #20412: When egress is a bridge-domain IRB/BVI with no direct `CoSInterfaceConfig`,
/// preserve the global forwarding-class queue ID (or ingress BA classifier queue ID) so
/// `dispatch_l3_to_bvi_forward` can map it onto each physical member port's scheduler.
#[inline]
fn resolve_bvi_unattached_cos_queue_id(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: impl Into<ForwardPacketMeta>,
    ba_trust: BaIngressTrust,
    forwarding_class: Option<&str>,
) -> Option<u8> {
    if !forwarding.l2.has_bridge_domains || forwarding.l2.lookup_bvi(egress_ifindex).is_none() {
        return None;
    }
    if let Some(qid) = filter_class_queue_id(forwarding, forwarding_class) {
        return Some(qid);
    }
    let meta = meta.into();
    if let Some(table_idx) = ba_trust.dscp
        && let Some(q) = forwarding
            .cos
            .dscp_classifier_tables
            .get(table_idx)
            .and_then(|t| t.queue_by_dscp[(meta.dscp & 0x3f) as usize])
    {
        return Some(q);
    }
    if let Some(table_idx) = ba_trust.inet_precedence
        && let Some(q) = forwarding
            .cos
            .inet_precedence_classifier_tables
            .get(table_idx)
            .and_then(|t| t.queue_by_prec[((meta.dscp >> 3) & 0x07) as usize])
    {
        return Some(q);
    }
    if meta.ingress_vlan_present != 0
        && let Some(table_idx) = ba_trust.ieee8021
        && let Some(q) = forwarding
            .cos
            .ieee8021_classifier_tables
            .get(table_idx)
            .and_then(|t| t.queue_by_pcp[(meta.ingress_pcp & 0x07) as usize])
    {
        return Some(q);
    }
    None
}

#[inline]
fn map_filter_forwarding_class_queue(
    iface: &CoSInterfaceConfig,
    forwarding_class: Option<&str>,
) -> (Option<u8>, bool) {
    let Some(forwarding_class) = forwarding_class else {
        return (None, false);
    };
    match iface.queue_by_forwarding_class.get(forwarding_class) {
        Some(queue_id) => (Some(*queue_id), false),
        None => (Some(iface.default_queue), true),
    }
}

/// #14663: effective ingress ifindex for the input-filter re-walk. A
/// validated V2 fabric scope (`fabric_ingress_ifindex != 0`) names the
/// customer logical ingress unit; the raw `ingress_ifindex` is then the
/// fabric link, which carries no customer input filter. Unscoped packets
/// resolve exactly as before.
fn effective_ingress_ifindex(meta: impl Into<ForwardPacketMeta>) -> i32 {
    let meta = meta.into();
    if meta.fabric_ingress_ifindex != 0 {
        meta.fabric_ingress_ifindex as i32
    } else {
        meta.ingress_ifindex as i32
    }
}

/// #2238: classification verdict for a LOCALLY-GENERATED reply frame,
/// derived from the reply's OWN egress 5-tuple + egress interface (not the
/// triggering inbound packet's tuple). `drop == true` means an output
/// firewall filter terminal `discard`/`reject` (or a three-color policer)
/// on the egress interface dropped the reply, OR the generated bytes could
/// not be parsed (fail-CLOSED, §6.2). On `parse_error == true` the caller
/// MUST attribute the drop on a dedicated parse-error counter (a parse
/// failure of our own bytes is a logic bug, never silent).
#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct GeneratedReplyVerdict {
    pub(in crate::afxdp) drop: bool,
    pub(in crate::afxdp) parse_error: bool,
    pub(in crate::afxdp) cos_queue_id: Option<u8>,
    pub(in crate::afxdp) dscp_rewrite: Option<u8>,
    pub(in crate::afxdp) filter_log: Option<crate::filter::FilterLogMatch>,
    // #15268: deferrable output-filter side effects collected by the
    // uncounted, unmetered classification walk. Empty when the walk found
    // no counted/policed term. The generator replays them only after the
    // reply is admitted (zone token taken, about to enqueue).
    pub(in crate::afxdp) filter_counters: crate::filter::CachedFilterCounters,
    pub(in crate::afxdp) three_color_policers: crate::filter::CachedThreeColorPolicers,
    pub(in crate::afxdp) packet_bytes: u64,
    pub(in crate::afxdp) deferred_policer_dscp_rewrite: Option<u8>,
}

impl GeneratedReplyVerdict {
    /// #15268: replay the deferred counter + policer charges for an
    /// admitted reply. Returns `true` when the metered policer drops the
    /// reply (red) — the caller must then suppress the enqueue it was
    /// about to perform. On a green/yellow meter the policer's DSCP
    /// rewrite (when it carries one) outranks the provisional rewrite.
    pub(in crate::afxdp) fn settle_deferred_side_effects(&mut self, now_ns: u64) -> bool {
        self.filter_counters
            .for_each(|counter| crate::filter::record_filter_counter(counter, self.packet_bytes));
        let action = crate::filter::apply_cached_three_color_policers(
            &self.three_color_policers,
            now_ns,
            self.packet_bytes,
        );
        if action.drop {
            return true;
        }
        if action.dscp_rewrite.is_some() {
            self.dscp_rewrite = action.dscp_rewrite;
        } else if self.deferred_policer_dscp_rewrite.is_some()
            && !self.three_color_policers.is_empty()
        {
            self.dscp_rewrite = self.deferred_policer_dscp_rewrite;
        }
        false
    }
}

/// #15268: deferred-classification entry for generated replies. Identical
/// verdict to [`classify_generated_reply`] except the output walk neither
/// records `then count` nor meters three-color policers; the matched
/// handles ride on the verdict for [`GeneratedReplyVerdict::settle_deferred_side_effects`].
pub(in crate::afxdp) fn classify_generated_reply_deferred(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    frame: &[u8],
) -> GeneratedReplyVerdict {
    let Some((key, meta)) = generated_reply_session_key(frame) else {
        return GeneratedReplyVerdict {
            drop: true,
            parse_error: true,
            ..Default::default()
        };
    };
    let packet_bytes = meta.pkt_len as u64;
    let extra = crate::afxdp::frame::term_match_extra_from_frame(frame, meta);
    let selection = resolve_cos_tx_selection_internal(
        forwarding,
        egress_ifindex,
        meta,
        Some(&key),
        Some(&key),
        extra,
        None,
        None,
        None,
        true,
        None,
    );
    GeneratedReplyVerdict {
        drop: selection.drop,
        parse_error: false,
        cos_queue_id: selection.queue_id,
        dscp_rewrite: selection.dscp_rewrite,
        filter_log: selection.filter_log,
        filter_counters: selection.filter_counters,
        three_color_policers: selection.three_color_policers,
        packet_bytes,
        deferred_policer_dscp_rewrite: selection.deferred_policer_dscp_rewrite,
    }
}

/// #2238: metered classification retained for tests that pin the inline
/// counted/metered behaviour. Production generators use
/// [`classify_generated_reply_deferred`] (#15268).
pub(in crate::afxdp) fn classify_generated_reply(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    frame: &[u8],
    now_ns: u64,
) -> GeneratedReplyVerdict {
    let Some((key, meta)) = generated_reply_session_key(frame) else {
        return GeneratedReplyVerdict {
            drop: true,
            parse_error: true,
            ..Default::default()
        };
    };
    let extra = crate::afxdp::frame::term_match_extra_from_frame(frame, meta);
    let selection =
        resolve_cos_tx_selection_at(forwarding, egress_ifindex, meta, Some(&key), extra, now_ns);
    GeneratedReplyVerdict {
        drop: selection.drop,
        parse_error: false,
        cos_queue_id: selection.queue_id,
        dscp_rewrite: selection.dscp_rewrite,
        filter_log: selection.filter_log,
        ..Default::default()
    }
}

/// #8367: which tuple a cached TX-selection descriptor is resolved from.
///
/// Both variants carry a REQUIRED post-NAT on-wire key, and that requirement is
/// the point of the type. An interface `filter output` is applied on the EGRESS
/// interface AFTER NAT (#3642), so there is no correct descriptor to build
/// without one — yet before #8367 the flowless arm took `flow_key: None` and
/// silently substituted the ingress (PRE-NAT) `meta` for three separate reads:
/// the filter FAMILY, the matched ADDRESSES and the PROTOCOL. Under plain
/// SNAT/DNAT that made the verdict *confidently wrong* rather than merely
/// absent — it populated `.drop`, `.reject`, `.reject_message`, `.filter_log`
/// and the counter/policer handles from a tuple the packet no longer carries,
/// so a `from source-address <pool>` term did not match a packet whose on-wire
/// source IS the pool address, and a `then log` recorded the pre-translation
/// addresses for a packet that left with different ones.
///
/// Encoding the key as a required field of the variant, rather than an `Option`
/// the caller may omit, is the fix: a caller that wants a filter verdict must
/// supply the tuple the packet leaves with, and cannot get a wrong one by
/// default. A caller that wants only the CoS queue asks for the queue — see
/// [`resolve_cached_cos_tx_queue_id`], which is what the port-mirror path
/// (`mirror::mirror_cos_queue_id`, the only production caller that ever reached
/// the flowless arm) now uses.
pub(in crate::afxdp) enum CachedTxTuple<'a> {
    /// A flow-bearing packet. `egress_wire_key` is the POST-NAT on-wire tuple
    /// (#3642) driving the egress OUTPUT filter family + match and the CoS
    /// queue; `ingress_flow_key` is the PRE-NAT ingress tuple the INPUT filter
    /// originally matched (#5158, Junos applies input filters BEFORE NAT). They
    /// are the same key for a non-NAT flow.
    Flow {
        egress_wire_key: &'a SessionKey,
        ingress_flow_key: &'a SessionKey,
    },
    /// A FLOWLESS packet — a non-first IP fragment or a non-query ICMP
    /// error/control packet, both of which carry no usable L4 ports
    /// (#2344/#3290). `wire_l3` is the POST-NAT L3-only on-wire tuple, built the
    /// way the flow-bearing path builds its wire key
    /// (`forward_request::l3_wire_session_flow_from_frame` -> `forward_wire_key`),
    /// so family, addresses and protocol move together BY CONSTRUCTION rather
    /// than as three reads that can drift apart. Its ports are never read: this
    /// arm evaluates through the PORTLESS evaluator (#7992).
    Flowless {
        wire_l3: &'a SessionKey,
        ingress_l3: Option<&'a SessionKey>,
    },
}

#[cfg(test)]
pub(in crate::afxdp) fn resolve_cached_cos_tx_selection(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    flow_key: &SessionKey,
) -> CachedTxSelectionDescriptor {
    // Non-NAT / single-key callers: the ingress input-filter re-walk uses the
    // same tuple as the output filter (there is no post-NAT/pre-NAT split).
    resolve_cached_cos_tx_selection_impl(
        forwarding,
        egress_ifindex,
        meta,
        CachedTxTuple::Flow {
            egress_wire_key: flow_key,
            ingress_flow_key: flow_key,
        },
        None,
    )
}

/// #8367: cached TX-selection for a FLOWLESS packet. `wire_l3` is REQUIRED and
/// must be the POST-NAT on-wire L3 tuple — the same value the flow-bearing seed
/// path derives with `forward_wire_key(&flow.forward_key, decision.nat)` and the
/// fresh flowless arm derives with `l3_wire_session_flow_from_frame` (#7656).
/// Passing the raw ingress `meta` tuple here for a NAT'd packet reintroduces the
/// #8367 defect; there is deliberately no entry point that lets the key be
/// omitted, because "no tuple" and "the pre-NAT tuple" are not the same answer
/// and only one of them is honest.
pub(in crate::afxdp) fn resolve_cached_cos_tx_selection_flowless(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    wire_l3: &SessionKey,
) -> CachedTxSelectionDescriptor {
    resolve_cached_cos_tx_selection_flowless_with_ingress(
        forwarding,
        egress_ifindex,
        meta,
        wire_l3,
        None,
    )
}

pub(in crate::afxdp) fn resolve_cached_cos_tx_selection_flowless_with_ingress(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    wire_l3: &SessionKey,
    ingress_l3: Option<&SessionKey>,
) -> CachedTxSelectionDescriptor {
    resolve_cached_cos_tx_selection_impl(
        forwarding,
        egress_ifindex,
        meta,
        CachedTxTuple::Flowless {
            wire_l3,
            ingress_l3,
        },
        None,
    )
}

/// #8367: the CoS queue id alone, for a caller that consumes a queue and
/// nothing else — today the port-mirror / span path
/// (`mirror::mirror_cos_queue_id`).
///
/// For a flow-bearing packet this is the full descriptor's `queue_id`, byte for
/// byte what the mirror path resolved before. For a FLOWLESS one it is the
/// behavior-aggregate lookup alone (DSCP -> inet-precedence -> 802.1p -> the
/// interface default queue), which is 5-tuple independent (#hb166 T-6(m)) and
/// was already computed BEFORE and INDEPENDENTLY of the output-filter block
/// whose verdict this caller discards — so the value is unchanged and the
/// mirror path no longer asks for fields it throws away.
///
/// That split is what lets the flowless descriptor arm REQUIRE a post-NAT wire
/// key. The mirror caller has no `NatDecision` to synthesize one from, and
/// threading a decision through the mirror path to populate fields the mirror
/// path discards would be a poor trade; asking for what it actually consumes
/// costs nothing and removes the last caller that could reach a filter verdict
/// with no tuple to compute it from.
#[cfg(test)]
pub(in crate::afxdp) fn resolve_cached_cos_tx_queue_id(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    flow_key: Option<&SessionKey>,
) -> Option<u8> {
    resolve_cached_cos_tx_queue_id_with_logical(forwarding, egress_ifindex, meta, flow_key, None)
}

/// #20197: QinQ-aware variant of `resolve_cached_cos_tx_queue_id`.
pub(in crate::afxdp) fn resolve_cached_cos_tx_queue_id_with_logical(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    flow_key: Option<&SessionKey>,
    logical_ingress_override: Option<i32>,
) -> Option<u8> {
    match flow_key {
        Some(k) => resolve_cached_cos_tx_selection_prenat_with_logical(
            forwarding, egress_ifindex, meta, k, k, logical_ingress_override,
        )
        .queue_id,
        None => forwarding.cos.interfaces.get(&egress_ifindex).map(|iface| {
            let trust = ba_ingress_trust_for_packet_with_optional_logical(
                forwarding, meta, logical_ingress_override,
            );
            flowless_cos_ba_queue_id(forwarding, iface, meta, trust)
        }),
    }
}

/// The behavior-aggregate (BA) queue for a FLOWLESS packet: DSCP ->
/// inet-precedence -> 802.1p -> default. Wire packets use the logical ingress
/// unit's classifier binding; locally generated packets use the egress
/// interface's existing compiled tables.
fn flowless_cos_ba_queue_id(
    forwarding: &ForwardingState,
    iface: &CoSInterfaceConfig,
    meta: UserspaceDpMeta,
    trust: BaIngressTrust,
) -> u8 {
    resolve_trusted_ba_queue_id(
        forwarding,
        iface,
        meta.ingress_ifindex,
        meta.dscp,
        meta.ingress_pcp,
        meta.ingress_vlan_present != 0,
        trust,
    )
    .unwrap_or(iface.default_queue)
}

/// #13968/#14636/#16506: egress DSCP rewrite keyed ONLY by the packet's
/// final forwarding-class. A filter-selected class
/// (`filter_forwarding_class`) is the final class and outranks BA
/// classification; otherwise the BA class re-walked from the trusted
/// classifiers is the final class. Neither the overridden BA class nor a
/// clamped/pinned queue carrying another class's entry may supply the
/// rewrite. The class key is the class's global queue id from `CoSState`.
fn resolve_cos_ba_class_rewrite(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    iface: &CoSInterfaceConfig,
    meta: impl Into<ForwardPacketMeta>,
    queue_id: u8,
    trust: BaIngressTrust,
    filter_forwarding_class: Option<&str>,
) -> Option<u8> {
    let meta: ForwardPacketMeta = meta.into();
    let filter_class_queue_id = filter_forwarding_class
        .and_then(|name| forwarding.cos.forwarding_class_queue.get(name).copied());
    let class_queue_id = resolve_trusted_ba_class_queue_id(
        forwarding,
        iface,
        meta.ingress_ifindex,
        meta.dscp,
        meta.ingress_pcp,
        meta.ingress_vlan_present != 0,
        trust,
    );
    resolve_cos_priority_class_lp_rewrite(
        forwarding,
        egress_ifindex,
        meta.ingress_ifindex,
        filter_class_queue_id,
        class_queue_id,
        queue_id,
        meta.dscp,
        meta.ingress_pcp,
        meta.ingress_vlan_present != 0,
        trust,
    )
}

/// #14636: the global queue id of a filter-selected forwarding class, for
/// storing on the cached descriptor so cache hits key the rewrite by the
/// same class without retaining the class name.
fn filter_class_queue_id(
    forwarding: &ForwardingState,
    forwarding_class: Option<&str>,
) -> Option<u8> {
    forwarding_class.and_then(|name| forwarding.cos.forwarding_class_queue.get(name).copied())
}

/// #5158: cached-seed TX-selection variant for the POST-NAT transit forward
/// path. `egress_wire_key` (the post-NAT on-wire tuple, #3642) drives the
/// egress OUTPUT filter + CoS queue selection; `ingress_flow_key` (the PRE-NAT
/// ingress tuple the input filter originally matched) drives the ingress INPUT
/// filter re-walk. The flow-cache seed (`flow_cache.rs`) builds the post-NAT
/// wire key with `forward_wire_key` and passes the pre-NAT session
/// `forward_key` as `ingress_flow_key`, so NAT'd traffic still picks up an
/// ingress `then forwarding-class` / dscp-rewrite / three-color policer.
#[cfg(test)]
pub(in crate::afxdp) fn resolve_cached_cos_tx_selection_prenat(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    egress_wire_key: &SessionKey,
    ingress_flow_key: &SessionKey,
) -> CachedTxSelectionDescriptor {
    resolve_cached_cos_tx_selection_prenat_with_logical(
        forwarding,
        egress_ifindex,
        meta,
        egress_wire_key,
        ingress_flow_key,
        None,
    )
}

pub(in crate::afxdp) fn resolve_cached_cos_tx_selection_prenat_with_logical(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    egress_wire_key: &SessionKey,
    ingress_flow_key: &SessionKey,
    logical_ingress_override: Option<i32>,
) -> CachedTxSelectionDescriptor {
    resolve_cached_cos_tx_selection_impl(
        forwarding,
        egress_ifindex,
        meta,
        CachedTxTuple::Flow {
            egress_wire_key,
            ingress_flow_key,
        },
        logical_ingress_override,
    )
}

/// #8367: the FLOWLESS arm of the cached TX-selection descriptor, split out of
/// `resolve_cached_cos_tx_selection_impl` so its post-NAT wire key is a required
/// parameter rather than an omitted `Option`.
///
/// `wire_l3` is the POST-NAT on-wire L3 tuple. Every read that used to fall back
/// to the ingress `meta` — the output-filter FAMILY, the matched ADDRESSES and
/// the PROTOCOL — now comes from it, as ONE choice rather than three. That is
/// the property #7656 established on the fresh (`resolve_cos_tx_selection_at`)
/// flowless arm and #8367 brings here: a mixture — egress family with ingress
/// addresses — selects the right filter and then cannot match any
/// address-bearing term in it, which no address-less fixture can see.
#[cfg(test)]
fn cached_cos_tx_selection_flowless(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    wire_l3: &SessionKey,
    ingress_l3: Option<&SessionKey>,
) -> CachedTxSelectionDescriptor {
    cached_cos_tx_selection_flowless_impl(
        forwarding,
        egress_ifindex,
        meta,
        wire_l3,
        ingress_l3,
        None,
    )
}

fn cached_cos_tx_selection_flowless_impl(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    wire_l3: &SessionKey,
    ingress_l3: Option<&SessionKey>,
    logical_ingress_override: Option<i32>,
) -> CachedTxSelectionDescriptor {
    let iface = forwarding.cos.interfaces.get(&egress_ifindex);
    let ba_trust = if iface.is_some()
        || (forwarding.l2.has_bridge_domains
            && forwarding.l2.bvi_by_ifindex.contains_key(&egress_ifindex))
    {
        ba_ingress_trust_for_packet_with_optional_logical(forwarding, meta, logical_ingress_override)
    } else {
        BaIngressTrust::default()
    };
    // #hb166 T-6(m): fragments / flowless packets carry no 5-tuple but
    // still carry a DSCP (and 802.1p PCP). Behavior-aggregate
    // classification is 5-tuple-independent — resolve it from `meta` so
    // an EF fragment lands in its trusted BA queue instead of the default.
    // The output-filter forwarding-class / rewrite (on post-NAT `wire_l3`,
    // #19309) and input-filter forwarding-class / rewrite (on pre-NAT L3,
    // #13966) are resolved below with output-overriding-input precedence.
    let mut queue_id =
        iface.map(|iface| flowless_cos_ba_queue_id(forwarding, iface, meta, ba_trust));
    // #6055: bring this cached flowless arm to PARITY with the #5467 fix on
    // `resolve_cos_tx_selection_internal`'s flowless arm. Before this gate the
    // cached flowless arm returned `drop:false, reject:false, filter_log:None`
    // WITHOUT ever evaluating the interface `filter output` — a LATENT
    // fail-open: any caller that reads `.drop`/`.reject` from a flowless
    // result (a future seed/mirror refactor) would silently wave a
    // would-be-dropped flowless packet (a non-first IP fragment / non-query
    // ICMP error/control packet, #2344/#3290) past an egress `then discard`/
    // `reject` term. Evaluate the output filter against the packet's own
    // POST-NAT L3 tuple (src/dst/protocol from `wire_l3`; L4 ports absent) and
    // honor the drop/reject/log verdict exactly as the flow-keyed arm below
    // does, so an L3-matching deny FAILS CLOSED.
    //
    // Uses the cache-replay eval the flow-keyed arm uses — it captures
    // `then count`/policer handles into the descriptor and applies
    // `TermMatchExtra::default()`, which fails every per-packet-L4 term
    // (tcp-flags/icmp-type/icmp-code/is-fragment/flex) closed. The flow-cache
    // SEED path already DECLINES caching for a filter carrying such a term
    // (`interface_output_filter_has_per_packet_l4_match`, flow_cache.rs), so no
    // per-packet-L4 output term reaches this arm; only an L3-only
    // (`from source-address`/`destination-address`/`protocol`/bare `then`) term
    // takes effect, matching the #5467 flowless contract. The `drop` bit is the
    // OUTPUT filter's terminal action only (a three-color policer runs at
    // replay via `apply_cached_three_color_policers`), identical to the
    // flow-keyed arm's #3608 convention.
    //
    // #8367: family, addresses and protocol are read as ONE choice from
    // `wire_l3`. They used to be three independent reads of the ingress `meta`,
    // which is the PRE-NAT tuple for any translated packet: `from
    // source-address <pool>` did not match a packet whose on-wire source IS the
    // pool address, and `from source-address <private range>` matched one that
    // no longer carries it. Junos applies an interface `filter output` on the
    // egress interface AFTER NAT (#3642).
    let is_v6 = wire_l3.addr_family as i32 == libc::AF_INET6;
    let mut drop = false;
    let mut reject = false;
    // #6854: meaningless unless `reject`; see CoSTxSelection.reject_message.
    let mut reject_message = crate::filter::RejectMessage::ADMIN_PROHIBITED;
    let mut filter_log = None;
    let mut filter_counters = crate::filter::CachedFilterCounters::default();
    let mut three_color_policers = crate::filter::CachedThreeColorPolicers::default();
    let mut filter_dscp_rewrite = None;
    let mut filter_forwarding_class = None;
    // #6236 PR-2C: fold the `needs_tx_eval` precheck and the output-filter
    // fetch into ONE lookup — `interface_output_filter_needing_tx_eval`
    // borrows the filter gated on `Filter::needs_tx_eval()`, replacing the
    // separate bool accessor + `.get()` + re-`filter(needs_tx_eval)`.
    if let Some(output_filter) = crate::filter::interface_output_filter_needing_tx_eval(
        &forwarding.filter_state,
        egress_ifindex,
        is_v6,
    ) {
        // #7992: the PORTLESS evaluator. This arm has no flow, so it has no
        // ports — and literal `0, 0` is not "no port", it is a port value a
        // term can match on. `destination-port-except 22` matches everything
        // that is not 22, and 0 is not 22, so the exception matched and an
        // egress `then discard` fired on a packet whose real port was
        // excepted. Port-bearing terms now DECLINE here in both directions,
        // which matches this arm's stated contract that only L3-only terms
        // take effect.
        let output_result = crate::filter::evaluate_filter_ref_tx_selection_cached_portless(
            output_filter,
            wire_l3.src_ip,
            wire_l3.dst_ip,
            wire_l3.protocol,
            meta.dscp,
        );
        drop = output_result.action != crate::filter::FilterAction::Accept;
        reject = matches!(output_result.action, crate::filter::FilterAction::Reject(_));
        reject_message = if let crate::filter::FilterAction::Reject(m) = output_result.action {
            m
        } else {
            crate::filter::RejectMessage::ADMIN_PROHIBITED
        };
        filter_log = output_result.log_match;
        filter_counters = output_result.counters;
        three_color_policers = output_result.three_color_policers;
        // #19309: honor L3-only output-filter `then forwarding-class` and
        // `then dscp` on flowless packets, matching the flow-keyed arm
        // (output-overrides-when-set).
        filter_dscp_rewrite = output_result.dscp_rewrite;
        filter_forwarding_class = output_result.forwarding_class;
    }
    let ingress_is_v6 = ingress_l3
        .map(|key| key.addr_family as i32 == libc::AF_INET6)
        .unwrap_or(meta.addr_family as i32 == libc::AF_INET6);
    let has_input_tx_selection =
        crate::filter::filter_state_has_input_tx_selection(&forwarding.filter_state, ingress_is_v6);
    let has_input_three_color_policer = crate::filter::filter_state_has_input_three_color_policer(
        &forwarding.filter_state,
        ingress_is_v6,
    );
    if has_input_tx_selection || has_input_three_color_policer {
        let ingress_ifindex = logical_ingress_override.unwrap_or_else(|| {
            let raw_ingress = effective_ingress_ifindex(meta);
            resolve_ingress_logical_ifindex(forwarding, raw_ingress, meta.ingress_vlan_id)
                .unwrap_or(raw_ingress)
        });
        let ingress_filter = if ingress_is_v6 {
            forwarding
                .filter_state
                .iface_filter_v6_fast
                .get(&ingress_ifindex)
        } else {
            forwarding
                .filter_state
                .iface_filter_v4_fast
                .get(&ingress_ifindex)
        }
        .map(Arc::as_ref)
        .filter(|filter| filter.affects_tx_selection || filter.has_three_color_policer_terms);
        let ingress_tuple = ingress_l3
            .map(|key| (key.src_ip, key.dst_ip, key.protocol))
            .or_else(|| {
                ForwardPacketMeta::from(meta)
                    .l3_addrs()
                    .map(|(src_ip, dst_ip)| (src_ip, dst_ip, meta.protocol))
            });
        if let (Some(ingress_filter), Some((src_ip, dst_ip, ingress_protocol))) =
            (ingress_filter, ingress_tuple)
        {
            let input_result = crate::filter::evaluate_filter_ref_tx_selection_cached_portless(
                ingress_filter,
                src_ip,
                dst_ip,
                ingress_protocol,
                meta.dscp,
            );
            // #19309: output-overrides-when-set, ingress fills the gap.
            filter_dscp_rewrite = filter_dscp_rewrite.or(input_result.dscp_rewrite);
            filter_forwarding_class = filter_forwarding_class.or(input_result.forwarding_class);
            // #19472: dedups shared runtime IDs across output + ingress,
            // matching `MeteredThreeColorPolicers` on the live flowless path.
            three_color_policers.extend(input_result.three_color_policers);
        }
    }
    let mut filter_forwarding_class_fallback_pinned = false;
    if let (Some(iface), Some(forwarding_class)) = (iface, filter_forwarding_class.as_deref()) {
        let (filter_queue, fallback_pinned) =
            map_filter_forwarding_class_queue(iface, Some(forwarding_class));
        if fallback_pinned {
            record_filter_forwarding_class_fallback();
        }
        filter_forwarding_class_fallback_pinned = fallback_pinned;
        if filter_queue.is_some() {
            queue_id = filter_queue;
        }
    } else if iface.is_none() {
        queue_id = resolve_bvi_unattached_cos_queue_id(
            forwarding,
            egress_ifindex,
            meta,
            ba_trust,
            filter_forwarding_class.as_deref(),
        );
    }
    // #13968/#14636/#16506/#19309: keyed ONLY by the packet's final class. A
    // filter-selected class (output overriding input) is final; otherwise the
    // BA class is.
    let cos_rewrite = match (iface, queue_id) {
        (Some(iface), Some(queue_id)) => resolve_cos_ba_class_rewrite(
            forwarding,
            egress_ifindex,
            iface,
            meta,
            queue_id,
            ba_trust,
            filter_forwarding_class.as_deref(),
        ),
        _ => None,
    };
    let dscp_rewrite = filter_dscp_rewrite.or(cos_rewrite);
    CachedTxSelectionDescriptor {
        queue_id,
        dscp_rewrite,
        filter_dscp_rewrite,
        drop,
        reject,
        reject_message,
        filter_counters,
        three_color_policers,
        filter_log,
        // Flowless packets are re-resolved per packet (no cache entry),
        // so there is nothing to mark for hit-path re-classification.
        ba_reclassify: false,
        cos_lp_reclassify: false,
        filter_class_queue_id: filter_class_queue_id(
            forwarding,
            filter_forwarding_class.as_deref(),
        ),
        filter_forwarding_class_fallback_pinned,
    }
}

fn resolve_cached_cos_tx_selection_impl(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: UserspaceDpMeta,
    tuple: CachedTxTuple<'_>,
    logical_ingress_override: Option<i32>,
) -> CachedTxSelectionDescriptor {
    // #8367: exhaustive, no `_` arm. A third tuple shape (a future caller with a
    // different post-NAT provenance) must be made to state which arm it takes
    // rather than falling into whichever one happens to be the wildcard.
    let (flow_key, ingress_flow_key) = match tuple {
        CachedTxTuple::Flowless {
            wire_l3,
            ingress_l3,
        } => {
            return cached_cos_tx_selection_flowless_impl(
                forwarding,
                egress_ifindex,
                meta,
                wire_l3,
                ingress_l3,
                logical_ingress_override,
            );
        }
        CachedTxTuple::Flow {
            egress_wire_key,
            ingress_flow_key,
        } => (egress_wire_key, ingress_flow_key),
    };
    let iface = forwarding.cos.interfaces.get(&egress_ifindex);
    let ba_trust = if iface.is_some()
        || (forwarding.l2.has_bridge_domains
            && forwarding.l2.bvi_by_ifindex.contains_key(&egress_ifindex))
    {
        ba_ingress_trust_for_packet_with_optional_logical(forwarding, meta, logical_ingress_override)
    } else {
        BaIngressTrust::default()
    };

    // #3642: select the output-filter family from the (post-NAT) wire key the
    // caller passes, not `meta.addr_family`. For a NAT64 flow the egress family
    // differs from the ingress meta family; `flow_key` is already unwrapped to
    // the egress wire key here, so its `addr_family` is the correct egress one.
    let is_v6 = flow_key.addr_family as i32 == libc::AF_INET6;
    // #5158: the ingress INPUT filter matched the packet on its PRE-NAT ingress
    // tuple (Junos applies input filters BEFORE NAT), so its re-walk below runs
    // on the pre-NAT `ingress_flow_key` and the ingress-side family, NOT the
    // post-NAT egress wire key `flow_key`/`is_v6` (#3642, correct only for the
    // OUTPUT filter). For a non-NAT flow both keys — and both families — match.
    let ingress_is_v6 = ingress_flow_key.addr_family as i32 == libc::AF_INET6;
    // #6236 PR-2C: one lookup for both the gate and the walk. The borrow is gated
    // on `Filter::needs_tx_eval()`, so `has_output_tx_eval` is just `.is_some()`
    // and `output_filter` needs no second `.get()` or re-`filter(needs_tx_eval)`.
    // The PR-2A `has_output_needs_tx_eval_*` aggregate already short-circuited the
    // whole path upstream (`tx_selection_enabled`), so this per-interface lookup
    // only runs when a needs-tx-eval filter exists SOMEWHERE.
    let output_filter = crate::filter::interface_output_filter_needing_tx_eval(
        &forwarding.filter_state,
        egress_ifindex,
        is_v6,
    );
    let has_output_tx_eval = output_filter.is_some();
    let has_input_tx_selection =
        crate::filter::filter_state_has_input_tx_selection(&forwarding.filter_state, ingress_is_v6);
    let has_input_three_color_policer = crate::filter::filter_state_has_input_three_color_policer(
        &forwarding.filter_state,
        ingress_is_v6,
    );
    if iface.is_none()
        && !has_output_tx_eval
        && !has_input_tx_selection
        && !has_input_three_color_policer
    {
        return CachedTxSelectionDescriptor::default();
    }
    let output_result = output_filter
        .map(|filter| {
            crate::filter::evaluate_filter_ref_tx_selection_cached(
                filter,
                flow_key.src_ip,
                flow_key.dst_ip,
                flow_key.protocol,
                flow_key.src_port,
                flow_key.dst_port,
                meta.dscp,
            )
        })
        .unwrap_or_default();

    let mut effective_dscp_rewrite = output_result.dscp_rewrite;
    let mut forwarding_class = output_result.forwarding_class.clone();
    let mut filter_counters = output_result.counters;
    let mut three_color_policers = output_result.three_color_policers;
    let filter_log = output_result.log_match;

    // #hb166 T-3 (cached mirror): evaluate the ingress input filter for its
    // forwarding-class whenever an input tx-selection filter (or policer)
    // exists, INCLUDING when an output filter is attached. `forwarding_class`
    // is folded with `.or()` so a `then forwarding-class` on the output filter
    // still wins and the input class only fills the gap — output-overrides-
    // when-set, not presence-clears-ingress. The cached counter set stays the
    // output filter's when an output filter is present (the ingress input
    // filter's counters are captured separately on the cached hit path via
    // `evaluate_interface_input_filter_counters_cached`, #3777/#4085), so the
    // `if output_filter.is_none()` gate on `filter_counters` is preserved.
    if has_input_tx_selection || has_input_three_color_policer {
        let ingress_ifindex = logical_ingress_override.unwrap_or_else(|| {
            let raw_ingress = effective_ingress_ifindex(meta);
            resolve_ingress_logical_ifindex(forwarding, raw_ingress, meta.ingress_vlan_id)
                .unwrap_or(raw_ingress)
        });
        let ingress_filter = if ingress_is_v6 {
            forwarding
                .filter_state
                .iface_filter_v6_fast
                .get(&ingress_ifindex)
                .map(Arc::as_ref)
        } else {
            forwarding
                .filter_state
                .iface_filter_v4_fast
                .get(&ingress_ifindex)
                .map(Arc::as_ref)
        };
        if let Some(ingress_filter) = ingress_filter
            .filter(|filter| filter.affects_tx_selection || filter.has_three_color_policer_terms)
        {
            // #5158: re-walk on the PRE-NAT ingress tuple, not `flow_key` (the
            // post-NAT egress wire key the output filter used above).
            let ingress_result = crate::filter::evaluate_filter_ref_tx_selection_cached(
                ingress_filter,
                ingress_flow_key.src_ip,
                ingress_flow_key.dst_ip,
                ingress_flow_key.protocol,
                ingress_flow_key.src_port,
                ingress_flow_key.dst_port,
                meta.dscp,
            );
            effective_dscp_rewrite = effective_dscp_rewrite.or(ingress_result.dscp_rewrite);
            forwarding_class = forwarding_class.or(ingress_result.forwarding_class);
            if output_filter.is_none() {
                filter_counters = ingress_result.counters;
            }
            // #19472: dedups shared runtime IDs across output + ingress,
            // matching `MeteredThreeColorPolicers` on the live flow-keyed path.
            three_color_policers.extend(ingress_result.three_color_policers);
        }
    }

    // #3778: split the forwarding-class queue (5-tuple-stable) from the BA
    // classifier queue (per-packet). A filter `then forwarding-class` pins the
    // queue for the flow's lifetime and stays cached; a DSCP / 802.1p BA
    // classifier picks the queue from THIS packet's DSCP / PCP and must be
    // re-resolved on every hit.
    let (fc_queue, filter_forwarding_class_fallback_pinned) = iface
        .map(|iface| map_filter_forwarding_class_queue(iface, forwarding_class.as_deref()))
        .unwrap_or((None, false));
    if filter_forwarding_class_fallback_pinned {
        record_filter_forwarding_class_fallback();
    }
    let queue_id = fc_queue.or_else(|| {
        iface
            .and_then(|iface| {
                resolve_trusted_ba_queue_id(
                    forwarding,
                    iface,
                    meta.ingress_ifindex,
                    meta.dscp,
                    meta.ingress_pcp,
                    meta.ingress_vlan_present != 0,
                    ba_trust,
                )
                .or(Some(iface.default_queue))
            })
            .or_else(|| {
                resolve_bvi_unattached_cos_queue_id(
                    forwarding,
                    egress_ifindex,
                    meta,
                    ba_trust,
                    forwarding_class.as_deref(),
                )
            })
    });
    // Re-resolve BA queues on a flow-cache hit when classification is supplied
    // by the ingress unit. The locally generated path retains its existing
    // egress-classifier behavior; an explicit filter class remains pinned.
    let has_ba_classifier = if meta.ingress_ifindex == 0 {
        iface.is_some_and(|iface| {
            !iface.dscp_classifier.is_empty()
                || !iface.ieee8021_classifier.is_empty()
                || !iface.inet_precedence_classifier.is_empty()
        })
    } else {
        ba_trust.dscp.is_some() || ba_trust.inet_precedence.is_some() || ba_trust.ieee8021.is_some()
    };
    let ba_reclassify = fc_queue.is_none() && has_ba_classifier;
    // A filter class pins its queue, but its packet-dependent ingress loss
    // priority still selects that queue's egress rewrite. Skip the hit lookup
    // when the filter already supplies a rewrite or this queue has no CoS
    // rewrite entries. #13968: also consult the class-keyed matrix so an
    // unmaterialized class still arms the LP re-resolve.
    let filter_class_qid = filter_class_queue_id(forwarding, forwarding_class.as_deref());
    let cos_lp_reclassify = fc_queue.is_some()
        && effective_dscp_rewrite.is_none()
        && has_ba_classifier
        && fc_queue.is_some_and(|queue_id| {
            forwarding
                .cos
                .lp_rewrite
                .get(&egress_ifindex)
                .is_some_and(|lp| {
                    (0..COS_LOSS_PRIORITY_LEVELS).any(|priority| {
                        lp.dscp_rewrite_by_queue_lp
                            .contains_key(&(queue_id, priority))
                            || lp.dscp_rewrite_by_fc_lp.contains_key(&(queue_id, priority))
                            || filter_class_qid.is_some_and(|cq| {
                                lp.dscp_rewrite_by_fc_lp.contains_key(&(cq, priority))
                            })
                    })
                })
        });

    // #3995/#11430: include the seed packet's CoS rewrite for the resolved
    // queue/loss-priority pair. The cache hit re-resolves that CoS part when
    // `ba_reclassify` is set; `effective_dscp_rewrite` remains separate in the
    // descriptor so a filter rewrite continues to take precedence.
    // #13968/#14636: keyed by the final forwarding-class, not the clamped queue.
    let cos_rewrite = match (iface, queue_id) {
        (Some(iface), Some(queue_id)) => resolve_cos_ba_class_rewrite(
            forwarding,
            egress_ifindex,
            iface,
            meta,
            queue_id,
            ba_trust,
            forwarding_class.as_deref(),
        ),
        _ => None,
    };

    CachedTxSelectionDescriptor {
        queue_id,
        dscp_rewrite: effective_dscp_rewrite.or(cos_rewrite),
        filter_dscp_rewrite: effective_dscp_rewrite,
        drop: output_result.action != crate::filter::FilterAction::Accept,
        // #3608: the cached-descriptor `drop` above is the OUTPUT filter's
        // terminal action only (the three-color policer runs separately at
        // replay via `apply_cached_three_color_policers`), so a `drop == true`
        // here is exactly `then discard` or `then reject`. Carry the reject
        // subset so the flow-cache-hit consumer can send an active reply.
        reject: matches!(output_result.action, crate::filter::FilterAction::Reject(_)),
        // #6854: carry the message-type alongside the reject bit so the cached
        // replay sends the code the operator configured, not the default.
        reject_message: if let crate::filter::FilterAction::Reject(m) = output_result.action {
            m
        } else {
            crate::filter::RejectMessage::ADMIN_PROHIBITED
        },
        filter_counters,
        three_color_policers,
        filter_log,
        ba_reclassify,
        cos_lp_reclassify,
        filter_class_queue_id: filter_class_qid,
        filter_forwarding_class_fallback_pinned,
    }
}

/// #3778/#11430: re-resolve the per-packet BA queue and its CoS loss-priority
/// DSCP rewrite on a flow-cache HIT. The queue and rewrite both depend on this
/// packet's DSCP/PCP, neither of which is part of the flow-cache key. The seed
/// path uses the same class-keyed lookup; the hit path calls
/// this helper only when the descriptor set `ba_reclassify` (a BA classifier is
/// active and no filter forwarding-class pinned the queue).
///
/// Returns `None` only when the egress interface has no CoS state. Otherwise
/// returns the packet's queue and the `(queue, loss-priority)` rewrite, if one
/// is configured. The caller retains cached filter rewrite precedence and does
/// not fall back to a seed CoS rewrite when this lookup has no result.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
#[cfg(test)]
pub(in crate::afxdp) fn reclassify_cached_ba_queue_and_lp_rewrite(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    dscp: u8,
    ingress_pcp: u8,
    ingress_vlan_present: bool,
    ingress_ifindex: u32,
    ingress_vlan_id: u16,
    fabric_ingress_ifindex: u32,
) -> Option<(u8, Option<u8>)> {
    let logical_ifindex = resolve_ingress_logical_ifindex(
        forwarding,
        ingress_ifindex as i32,
        ingress_vlan_id,
    )
    .unwrap_or(ingress_ifindex as i32);
    reclassify_cached_ba_queue_and_lp_rewrite_with_logical(
        forwarding,
        egress_ifindex,
        dscp,
        ingress_pcp,
        ingress_vlan_present,
        ingress_ifindex,
        fabric_ingress_ifindex,
        logical_ifindex,
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reclassify_cached_ba_queue_and_lp_rewrite_with_logical(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    dscp: u8,
    ingress_pcp: u8,
    ingress_vlan_present: bool,
    ingress_ifindex: u32,
    fabric_ingress_ifindex: u32,
    logical_ifindex: i32,
) -> Option<(u8, Option<u8>)> {
    forwarding
        .cos
        .interfaces
        .get(&egress_ifindex)
        .and_then(|iface| {
            let trust = ba_ingress_trust_for_packet_with_logical(
                forwarding,
                ingress_ifindex,
                fabric_ingress_ifindex,
                logical_ifindex,
            );
            let queue_id = resolve_trusted_ba_queue_id(
                forwarding,
                iface,
                ingress_ifindex,
                dscp,
                ingress_pcp,
                ingress_vlan_present,
                trust,
            )
            .or(Some(iface.default_queue))?;
            // #13968: rewrite by the original BA class, not the clamped queue.
            let class_queue_id = resolve_trusted_ba_class_queue_id(
                forwarding,
                iface,
                ingress_ifindex,
                dscp,
                ingress_pcp,
                ingress_vlan_present,
                trust,
            );
            let dscp_rewrite = resolve_cos_class_lp_rewrite(
                forwarding,
                egress_ifindex,
                ingress_ifindex,
                class_queue_id,
                queue_id,
                dscp,
                ingress_pcp,
                ingress_vlan_present,
                trust,
            );
            Some((queue_id, dscp_rewrite))
        })
}

/// Re-resolve only the packet-dependent LP rewrite for a filter-pinned queue.
/// #14636/#16506: `filter_class_queue_id` is the pinned filter class's global
/// queue id stored on the descriptor; it is the final class and the ONLY
/// class that keys the rewrite — never the overridden BA class or the
/// pinned (possibly clamped/aliased) queue.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
#[cfg(test)]
pub(in crate::afxdp) fn reclassify_cached_cos_lp_rewrite(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    queue_id: u8,
    dscp: u8,
    ingress_pcp: u8,
    ingress_vlan_present: bool,
    ingress_ifindex: u32,
    ingress_vlan_id: u16,
    fabric_ingress_ifindex: u32,
    filter_class_queue_id: Option<u8>,
) -> Option<u8> {
    let logical_ifindex = resolve_ingress_logical_ifindex(
        forwarding,
        ingress_ifindex as i32,
        ingress_vlan_id,
    )
    .unwrap_or(ingress_ifindex as i32);
    reclassify_cached_cos_lp_rewrite_with_logical(
        forwarding,
        egress_ifindex,
        queue_id,
        dscp,
        ingress_pcp,
        ingress_vlan_present,
        ingress_ifindex,
        fabric_ingress_ifindex,
        logical_ifindex,
        filter_class_queue_id,
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reclassify_cached_cos_lp_rewrite_with_logical(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    queue_id: u8,
    dscp: u8,
    ingress_pcp: u8,
    ingress_vlan_present: bool,
    ingress_ifindex: u32,
    fabric_ingress_ifindex: u32,
    logical_ifindex: i32,
    filter_class_queue_id: Option<u8>,
) -> Option<u8> {
    let trust = ba_ingress_trust_for_packet_with_logical(
        forwarding,
        ingress_ifindex,
        fabric_ingress_ifindex,
        logical_ifindex,
    );
    // #13968/#14636/#16506: the pinned queue may be the clamped default for
    // an unmaterialized class; key the LP rewrite ONLY by the final
    // (filter) class — the BA class it overrides never keys it.
    let class_queue_id = forwarding
        .cos
        .interfaces
        .get(&egress_ifindex)
        .and_then(|iface| {
            resolve_trusted_ba_class_queue_id(
                forwarding,
                iface,
                ingress_ifindex,
                dscp,
                ingress_pcp,
                ingress_vlan_present,
                trust,
            )
        });
    resolve_cos_priority_class_lp_rewrite(
        forwarding,
        egress_ifindex,
        ingress_ifindex,
        filter_class_queue_id,
        class_queue_id,
        queue_id,
        dscp,
        ingress_pcp,
        ingress_vlan_present,
        trust,
    )
}

#[cfg(test)]
pub(in crate::afxdp) fn resolve_cos_queue_id(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: impl Into<ForwardPacketMeta>,
    flow_key: Option<&SessionKey>,
) -> Option<u8> {
    // #2362 fold B: no frame at this queue-id-only entry; the meta-only extra
    // covers tcp-flags (authoritative in meta) and under-matches is-fragment /
    // icmp-type (acceptable — this path selects a queue, not a security verdict).
    let meta = meta.into();
    let extra = crate::afxdp::frame::term_match_extra_from_meta(meta);
    resolve_cos_tx_selection(forwarding, egress_ifindex, meta, flow_key, extra).queue_id
}

pub(in crate::afxdp) fn resolve_cos_tx_selection(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: impl Into<ForwardPacketMeta>,
    flow_key: Option<&SessionKey>,
    extra: crate::filter::TermMatchExtra,
) -> CoSTxSelection {
    // Non-NAT / single-key callers: ingress input re-walk shares the output tuple.
    resolve_cos_tx_selection_internal(
        forwarding,
        egress_ifindex,
        meta,
        flow_key,
        flow_key,
        extra,
        None,
        None,
        None,
        false,
        None,
    )
}

pub(in crate::afxdp) fn resolve_cos_tx_selection_at(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: impl Into<ForwardPacketMeta>,
    flow_key: Option<&SessionKey>,
    extra: crate::filter::TermMatchExtra,
    now_ns: u64,
) -> CoSTxSelection {
    resolve_cos_tx_selection_internal(
        forwarding,
        egress_ifindex,
        meta,
        flow_key,
        flow_key,
        extra,
        Some(now_ns),
        None,
        None,
        false,
        None,
    )
}

/// #5158: TX-selection variant for the POST-NAT transit forward path. The
/// egress OUTPUT filter and CoS queue selection run on `egress_wire_key` (the
/// post-NAT on-wire tuple, #3642); the ingress INPUT filter re-walk runs on
/// `ingress_flow_key` (the PRE-NAT ingress tuple the input filter originally
/// matched). Callers that build a post-NAT `forward_wire_key` for TX selection
/// (`forward_request`, `neighbor_dispatch` buffered-frame retransmit) pass the
/// pre-NAT session `forward_key` as `ingress_flow_key` so NAT'd traffic still
/// picks up an ingress `then forwarding-class` / dscp-rewrite / three-color
/// policer. `None`/`None` degrades to the flowless path exactly as the single-
/// key entry points do.
pub(in crate::afxdp) fn resolve_cos_tx_selection_at_prenat(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: impl Into<ForwardPacketMeta>,
    egress_wire_key: Option<&SessionKey>,
    ingress_flow_key: Option<&SessionKey>,
    extra: crate::filter::TermMatchExtra,
    now_ns: u64,
    // For a flowless native fragment, this is the frame-resolved PRE-NAT L3
    // tuple; unlike `flowless_wire`, its protocol remains the ingress protocol.
    flowless_wire: Option<&SessionKey>,
    flowless_ingress: Option<&SessionKey>,
) -> CoSTxSelection {
    resolve_cos_tx_selection_internal(
        forwarding,
        egress_ifindex,
        meta,
        egress_wire_key,
        ingress_flow_key,
        extra,
        Some(now_ns),
        flowless_wire,
        flowless_ingress,
        false,
        None,
    )
}

/// #20197: QinQ-aware variant of `resolve_cos_tx_selection_at_prenat`.
#[expect(clippy::too_many_arguments, reason = "#20197: mirrors resolve_cos_tx_selection_at_prenat")]
pub(in crate::afxdp) fn resolve_cos_tx_selection_at_prenat_with_logical(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: impl Into<ForwardPacketMeta>,
    egress_wire_key: Option<&SessionKey>,
    ingress_flow_key: Option<&SessionKey>,
    extra: crate::filter::TermMatchExtra,
    now_ns: u64,
    flowless_wire: Option<&SessionKey>,
    flowless_ingress: Option<&SessionKey>,
    logical_ingress_override: Option<i32>,
) -> CoSTxSelection {
    resolve_cos_tx_selection_internal(
        forwarding, egress_ifindex, meta, egress_wire_key, ingress_flow_key,
        extra, Some(now_ns), flowless_wire, flowless_ingress, false, logical_ingress_override,
    )
}

#[expect(clippy::too_many_arguments, reason = "#20197: adds logical_ingress_override")]
fn resolve_cos_tx_selection_internal(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    meta: impl Into<ForwardPacketMeta>,
    flow_key: Option<&SessionKey>,
    ingress_flow_key: Option<&SessionKey>,
    extra: crate::filter::TermMatchExtra,
    now_ns: Option<u64>,
    // #7656: the POST-NAT L3 wire key for a FLOWLESS packet (no `flow_key`).
    // Under NAT64 the packet changes family in flight, so the ingress `meta`
    // fallbacks below select the wrong output-filter family AND match it against
    // the pre-translation addresses and protocol. When the caller can supply the
    // post-NAT tuple, all three reads come from it.
    flowless_wire: Option<&SessionKey>,
    flowless_ingress: Option<&SessionKey>,
    // #15268: when true, the output walk is counter-suppressed and
    // unmetered (no `now_ns` reaches the policer); the caller replays the
    // collected counter/policer handles after admission.
    defer_side_effects: bool,
    logical_ingress_override: Option<i32>,
) -> CoSTxSelection {
    let meta = meta.into();
    // #3642: an interface `filter output` is applied on the EGRESS interface
    // AFTER NAT, so both the filter FAMILY and the matched tuple must be the
    // POST-NAT (on-wire) ones. Transit callers now pass the post-NAT wire key
    // (`forward_wire_key`) as `flow_key`; its `addr_family` is the egress family
    // — identical to `meta.addr_family` except under NAT64, where the packet
    // changes family. Select the per-family tx-selection gate and the output-
    // filter family from that key so a NAT64 flow evaluates the correct-family
    // output filter against the correct-family tuple. Fall back to the ingress
    // meta family only on the flowless / default-queue path (`flow_key` None).
    // #7656: on the flowless path prefer the POST-NAT wire family over the
    // ingress meta family. This gate selects the per-family tx-selection enable,
    // so a box with v4 tx-selection enabled and v6 not would otherwise
    // short-circuit a NAT64 fragment out of enforcement entirely, before the
    // flowless arm below is ever reached.
    // #15949 (H34-01): the enable gate must consider BOTH families. `is_v6`
    // is the POST-NAT wire family (correct for output-filter family/tuple
    // selection), but the ingress INPUT filter re-walk below runs on the
    // PRE-NAT ingress family. Gating solely on the post-NAT family
    // short-circuits cross-family NAT64 (v6 ingress -> v4 egress, or the
    // mirror) before the ingress policer / `then dscp` /
    // `then forwarding-class` arm ever runs when only the ingress family
    // has TX-selection features and no CoS interface exists. The cached
    // sibling already gates on the pre-NAT ingress family; mirror it by
    // enabling when either family is enabled. Family selection for the
    // output walk (`is_v6`) is unchanged.
    let is_v6 = flow_key
        .or(flowless_wire)
        .map(|key| key.addr_family as i32 == libc::AF_INET6)
        .unwrap_or(meta.addr_family as i32 == libc::AF_INET6);
    let ingress_is_v6_gate = match flow_key {
        Some(_) => ingress_flow_key
            .or(flow_key)
            .map(|key| key.addr_family as i32 == libc::AF_INET6)
            .unwrap_or(meta.addr_family as i32 == libc::AF_INET6),
        None => flowless_ingress
            .map(|key| key.addr_family as i32 == libc::AF_INET6)
            .unwrap_or(meta.addr_family as i32 == libc::AF_INET6),
    };
    let tx_selection_enabled = (if is_v6 {
        forwarding.tx_selection_enabled_v6
    } else {
        forwarding.tx_selection_enabled_v4
    }) || (if ingress_is_v6_gate {
        forwarding.tx_selection_enabled_v6
    } else {
        forwarding.tx_selection_enabled_v4
    });
    if !tx_selection_enabled {
        return CoSTxSelection::default();
    }
    let iface = forwarding.cos.interfaces.get(&egress_ifindex);
    let ba_trust = if iface.is_some()
        || (forwarding.l2.has_bridge_domains
            && forwarding.l2.bvi_by_ifindex.contains_key(&egress_ifindex))
    {
        ba_ingress_trust_for_packet_with_optional_logical(forwarding, meta, logical_ingress_override)
    } else {
        BaIngressTrust::default()
    };
    let Some(flow_key) = flow_key else {
        // #hb166 T-6(m): flowless / fragment classification — run the
        // 5-tuple-independent behavior-aggregate (DSCP / 802.1p) lookup from
        // `meta` so a marked fragment lands in its BA queue rather than the
        // default queue. Mirrors the cached-path None branch.
        let mut queue_id = iface.map(|iface| {
            resolve_trusted_ba_queue_id(
                forwarding,
                iface,
                meta.ingress_ifindex,
                meta.dscp,
                meta.ingress_pcp,
                meta.ingress_vlan_present != 0,
                ba_trust,
            )
            .unwrap_or(iface.default_queue)
        });
        let mut filter_forwarding_class = None;
        // #5467: a flowless packet (a non-first IP fragment or a non-query
        // ICMP error/control packet — both carry NO usable L4 ports, #2344 /
        // #3290) still EGRESSES through the interface `filter output`. Before
        // this gate the flowless arm returned `drop:false` WITHOUT ever
        // evaluating the output filter, so an egress `then discard`/`reject`/
        // `log` term that matched such a packet was silently bypassed —
        // fail-OPEN. Evaluate the output filter against the packet's own L3
        // tuple (src/dst/protocol from `meta`; L4 ports forced to 0 since the
        // header is absent) and honor the verdict exactly as the flow-keyed
        // path below does, so an L3-matching deny FAILS CLOSED.
        //
        // Ports are unknown (`ports_unknown = true`, #7992/#9894), so any
        // port-BEARING output or input term (positive OR `-except`) fails
        // closed on every flowless shape — non-first fragments, non-query
        // ICMP/ICMPv6 errors, and short-declared TCP/UDP (#2357/#3290/#9894).
        // Only L3-only terms (`source-address`/`destination-address`/`protocol`/
        // `dscp`/bare `then`) take effect, driving drop/reject/log AND
        // `then forwarding-class` / `then dscp` / three-color-policer DSCP
        // remarking with output-overriding-input precedence (#19309, parity
        // with the flow-keyed arm and `docs/cos-traffic-shaping.md`).
        //
        // #7656: family, addresses and protocol all come from the POST-NAT wire
        // key when the caller resolved one, and all from `meta` when it did not.
        // They are read as ONE choice rather than three: a mixture — egress
        // family with ingress addresses — selects the right filter and then
        // cannot match any address-bearing term in it, which is invisible to a
        // fixture whose terms are address-less.
        let (is_v6, wire_l3_addrs, wire_protocol) = match flowless_wire {
            Some(key) => (
                key.addr_family as i32 == libc::AF_INET6,
                Some((key.src_ip, key.dst_ip)),
                key.protocol,
            ),
            None => (
                meta.addr_family as i32 == libc::AF_INET6,
                meta.l3_addrs(),
                meta.protocol,
            ),
        };
        let mut flowless_extra = extra;
        flowless_extra.ports_unknown = true;
        let mut drop = false;
        let mut filter_dscp_rewrite = None;
        // #6854: meaningless unless `reject`; see CoSTxSelection.reject_message.
        let mut reject_message = crate::filter::RejectMessage::ADMIN_PROHIBITED;
        let mut filter_log = None;
        let mut filter_counters = crate::filter::CachedFilterCounters::default();
        let mut three_color_policers = crate::filter::CachedThreeColorPolicers::default();
        let mut deferred_policer_dscp_rewrite = None;
        // #19472: track metered policer runtime IDs across the egress output
        // walk and ingress input re-walk on the stack (no Arc clones, no heap
        // allocs) so a shared filter term is metered once per packet, matching
        // `CachedThreeColorPolicers` dedup on flow-cache replay and deferred
        // settlement.
        let mut metered_policers = crate::filter::MeteredThreeColorPolicers::new();
        // #6236 PR-2C: fold the `needs_tx_eval` precheck and the output-filter
        // fetch into ONE lookup (see the cached flowless arm above).
        let mut reject = false;
        if let Some(output_filter) = crate::filter::interface_output_filter_needing_tx_eval(
            &forwarding.filter_state,
            egress_ifindex,
            is_v6,
        ) && let Some((src_ip, dst_ip)) = wire_l3_addrs
        {
            // Mirror the flow-keyed eval entry points below: ports are 0 with
            // `flowless_extra.ports_unknown = true` so port terms (positive and
            // `-except`) fail closed even when `is_fragment == false` (e.g.
            // short-declared TCP/UDP). The counted variants record `then count`
            // exactly once (this is the only output-filter walk on the flowless
            // path).
            let output_result = if defer_side_effects {
                crate::filter::evaluate_filter_ref_tx_selection_deferred(
                    output_filter,
                    src_ip,
                    dst_ip,
                    wire_protocol,
                    0,
                    0,
                    meta.dscp,
                    flowless_extra,
                    meta.pkt_len as u64,
                )
            } else if let Some(now_ns) = now_ns {
                crate::filter::evaluate_filter_ref_tx_selection_runtime_counted_dedup(
                    output_filter,
                    src_ip,
                    dst_ip,
                    wire_protocol,
                    0,
                    0,
                    meta.dscp,
                    flowless_extra,
                    meta.pkt_len as u64,
                    now_ns,
                    &mut metered_policers,
                )
            } else {
                crate::filter::evaluate_filter_ref_tx_selection_counted(
                    output_filter,
                    src_ip,
                    dst_ip,
                    wire_protocol,
                    0,
                    0,
                    meta.dscp,
                    flowless_extra,
                    meta.pkt_len as u64,
                )
            };
            // Same collapse as the flow-keyed path: any non-`Accept`
            // terminal action or a three-color-policer drop sets `drop`;
            // `reject` isolates the `then reject` subset. A flowless deny
            // is always a SILENT drop downstream (a fragment has no L4
            // header to synthesize a reply from, #3615) — the caller
            // gates the active reject reply on a real L4 flow.
            drop = output_result.policer_drop
                || output_result.action != crate::filter::FilterAction::Accept;
            reject = matches!(output_result.action, crate::filter::FilterAction::Reject(_));
            reject_message = if let crate::filter::FilterAction::Reject(m) = output_result.action {
                m
            } else {
                crate::filter::RejectMessage::ADMIN_PROHIBITED
            };
            filter_log = output_result.log_match;
            // #19309: consume the egress output filter's `then forwarding-class`
            // and `then dscp` / metered three-color-policer DSCP remark on the
            // flowless path, matching the flow-keyed arm (output wins over
            // ingress when set).
            filter_forwarding_class = output_result.forwarding_class;
            filter_dscp_rewrite = output_result.dscp_rewrite;
            if defer_side_effects {
                filter_counters = output_result.counters;
                // #19472: dedups shared runtime IDs with the ingress arm below.
                three_color_policers.extend(output_result.three_color_policers);
                deferred_policer_dscp_rewrite = output_result.dscp_rewrite;
            }
        }
        let (ingress_is_v6, ingress_input_l3) = match flowless_ingress {
            Some(key) => (
                key.addr_family as i32 == libc::AF_INET6,
                Some((key.src_ip, key.dst_ip, key.protocol)),
            ),
            None => (
                meta.addr_family as i32 == libc::AF_INET6,
                meta.l3_addrs()
                    .map(|(src_ip, dst_ip)| (src_ip, dst_ip, meta.protocol)),
            ),
        };
        let has_input_tx_selection = crate::filter::filter_state_has_input_tx_selection(
            &forwarding.filter_state,
            ingress_is_v6,
        );
        let has_input_three_color_policer =
            crate::filter::filter_state_has_input_three_color_policer(
                &forwarding.filter_state,
                ingress_is_v6,
            );
        if has_input_tx_selection || has_input_three_color_policer {
            let raw_ingress = effective_ingress_ifindex(meta);
            let ingress_ifindex = logical_ingress_override.unwrap_or_else(|| {
                resolve_ingress_logical_ifindex(forwarding, raw_ingress, meta.ingress_vlan_id)
                    .unwrap_or(raw_ingress)
            });
            let ingress_filter = if ingress_is_v6 {
                forwarding
                    .filter_state
                    .iface_filter_v6_fast
                    .get(&ingress_ifindex)
            } else {
                forwarding
                    .filter_state
                    .iface_filter_v4_fast
                    .get(&ingress_ifindex)
            }
            .map(Arc::as_ref)
            .filter(|filter| filter.affects_tx_selection || filter.has_three_color_policer_terms);
            if let (Some(ingress_filter), Some((src_ip, dst_ip, ingress_protocol))) =
                (ingress_filter, ingress_input_l3)
            {
                let ingress_result = if defer_side_effects {
                    crate::filter::evaluate_filter_ref_tx_selection_deferred(
                        ingress_filter,
                        src_ip,
                        dst_ip,
                        ingress_protocol,
                        0,
                        0,
                        meta.dscp,
                        flowless_extra,
                        meta.pkt_len as u64,
                    )
                } else if let Some(now_ns) = now_ns {
                    crate::filter::evaluate_filter_ref_tx_selection_runtime_uncounted_dedup(
                        ingress_filter,
                        src_ip,
                        dst_ip,
                        ingress_protocol,
                        0,
                        0,
                        meta.dscp,
                        flowless_extra,
                        meta.pkt_len as u64,
                        now_ns,
                        &mut metered_policers,
                    )
                } else {
                    crate::filter::evaluate_filter_ref_tx_selection_uncounted(
                        ingress_filter,
                        src_ip,
                        dst_ip,
                        ingress_protocol,
                        0,
                        0,
                        meta.dscp,
                        flowless_extra,
                        meta.pkt_len as u64,
                    )
                };
                drop |= ingress_result.policer_drop;
                if defer_side_effects {
                    // #19472: dedups shared runtime IDs across output + ingress,
                    // matching `MeteredThreeColorPolicers` on the live flowless path.
                    three_color_policers.extend(ingress_result.three_color_policers);
                }
                // #19309: output-overrides-when-set, ingress fills the gap.
                filter_forwarding_class =
                    filter_forwarding_class.or(ingress_result.forwarding_class);
                filter_dscp_rewrite = filter_dscp_rewrite.or(ingress_result.dscp_rewrite);
            }
        }
        if let (Some(iface), Some(forwarding_class)) = (iface, filter_forwarding_class) {
            let (filter_queue, filter_fc_fallback_pinned) =
                map_filter_forwarding_class_queue(iface, Some(forwarding_class));
            if filter_fc_fallback_pinned {
                record_filter_forwarding_class_fallback();
            }
            if filter_queue.is_some() {
                queue_id = filter_queue;
            }
        } else if iface.is_none() {
            queue_id = resolve_bvi_unattached_cos_queue_id(
                forwarding,
                egress_ifindex,
                meta,
                ba_trust,
                filter_forwarding_class,
            );
        }
        // #13968/#14636/#16506/#19309: keyed ONLY by the final forwarding-class;
        // a filter-selected class (output overriding input) is final, otherwise
        // the BA class is.
        let cos_rewrite = match (iface, queue_id) {
            (Some(iface), Some(queue_id)) => resolve_cos_ba_class_rewrite(
                forwarding,
                egress_ifindex,
                iface,
                meta,
                queue_id,
                ba_trust,
                filter_forwarding_class,
            ),
            _ => None,
        };
        let dscp_rewrite = filter_dscp_rewrite.or(cos_rewrite);
        return CoSTxSelection {
            queue_id,
            dscp_rewrite,
            drop,
            reject,
            reject_message,
            filter_log,
            filter_counters,
            three_color_policers,
            deferred_policer_dscp_rewrite,
        };
    };
    // `is_v6` derived above from the (post-NAT) egress key, not `meta` (#3642).
    // #5158: the ingress INPUT filter matched the packet on its PRE-NAT ingress
    // tuple (Junos applies input filters BEFORE NAT), so its re-walk below runs
    // on the pre-NAT `ingress_flow_key` and the ingress-side family, NOT the
    // post-NAT egress wire key `flow_key`/`is_v6`. For a non-NAT flow both keys —
    // and both families — match, so this is a no-op there.
    let ingress_key = ingress_flow_key.unwrap_or(flow_key);
    let ingress_is_v6 = ingress_key.addr_family as i32 == libc::AF_INET6;
    // #6236 PR-2C: one lookup for both the gate and the walk (see the cached
    // flow-keyed arm above). The PR-2A `has_output_needs_tx_eval_*` aggregate
    // (`tx_selection_enabled`) already short-circuited the whole path upstream.
    let output_filter = crate::filter::interface_output_filter_needing_tx_eval(
        &forwarding.filter_state,
        egress_ifindex,
        is_v6,
    );
    let has_output_tx_eval = output_filter.is_some();
    let has_input_tx_selection =
        crate::filter::filter_state_has_input_tx_selection(&forwarding.filter_state, ingress_is_v6);
    let has_input_three_color_policer = crate::filter::filter_state_has_input_three_color_policer(
        &forwarding.filter_state,
        ingress_is_v6,
    );
    if iface.is_none()
        && !has_output_tx_eval
        && !has_input_tx_selection
        && !has_input_three_color_policer
    {
        return CoSTxSelection {
            queue_id: None,
            dscp_rewrite: None,
            drop: false,
            reject: false,
            reject_message: crate::filter::RejectMessage::ADMIN_PROHIBITED,
            filter_log: None,
            ..Default::default()
        };
    }
    // #hb166 T-3: evaluate the INGRESS input filter for its forwarding-class /
    // dscp-rewrite whenever an input tx-selection filter (or an input
    // three-color policer) exists — INCLUDING when an OUTPUT filter is also
    // attached. Junos semantics are output-OVERRIDES-when-set, not
    // output-PRESENCE-clears-ingress: a counter/log/terminal-only output filter
    // with no `then forwarding-class` must NOT wipe the class an input filter
    // assigned. The output result still wins when it sets a class (resolved
    // first below); the ingress class only fills the gap. The `then count`
    // double-count is already avoided by the counter-suppressed ingress variant
    // (#4085), so evaluating the ingress leg here is side-effect free.
    let need_ingress_eval = has_input_tx_selection || has_input_three_color_policer;
    let ingress_ifindex = if need_ingress_eval {
        let raw_ingress = effective_ingress_ifindex(meta);
        logical_ingress_override.unwrap_or_else(|| {
            resolve_ingress_logical_ifindex(forwarding, raw_ingress, meta.ingress_vlan_id)
                .unwrap_or(raw_ingress)
        })
    } else {
        0
    };
    let ingress_filter = if need_ingress_eval {
        if ingress_is_v6 {
            forwarding
                .filter_state
                .iface_filter_v6_fast
                .get(&ingress_ifindex)
                .map(Arc::as_ref)
        } else {
            forwarding
                .filter_state
                .iface_filter_v4_fast
                .get(&ingress_ifindex)
                .map(Arc::as_ref)
        }
    } else {
        None
    };
    // #19472: track metered policer runtime IDs across the egress output walk
    // and the ingress input re-walk on the stack (zero Arc clones, zero heap
    // allocations) so a policer term reached through both hooks is charged
    // once per packet, matching `CachedThreeColorPolicers` dedup on flow-cache
    // replay (`resolve_cached_cos_tx_selection_impl`) and deferred settlement.
    let mut metered_policers = crate::filter::MeteredThreeColorPolicers::new();
    // #6236 PR-2C: `output_filter` is already gated on `needs_tx_eval()` by
    // `interface_output_filter_needing_tx_eval`, so no second `.filter()`.
    let output_result = if let Some(output_filter) = output_filter {
        if defer_side_effects {
            crate::filter::evaluate_filter_ref_tx_selection_deferred(
                output_filter,
                flow_key.src_ip,
                flow_key.dst_ip,
                flow_key.protocol,
                flow_key.src_port,
                flow_key.dst_port,
                meta.dscp,
                extra,
                meta.pkt_len as u64,
            )
        } else if let Some(now_ns) = now_ns {
            crate::filter::evaluate_filter_ref_tx_selection_runtime_counted_dedup(
                output_filter,
                flow_key.src_ip,
                flow_key.dst_ip,
                flow_key.protocol,
                flow_key.src_port,
                flow_key.dst_port,
                meta.dscp,
                extra,
                meta.pkt_len as u64,
                now_ns,
                &mut metered_policers,
            )
        } else {
            crate::filter::evaluate_filter_ref_tx_selection_counted(
                output_filter,
                flow_key.src_ip,
                flow_key.dst_ip,
                flow_key.protocol,
                flow_key.src_port,
                flow_key.dst_port,
                meta.dscp,
                extra,
                meta.pkt_len as u64,
            )
        }
    } else {
        crate::filter::TxSelectionFilterResult::default()
    };
    let mut effective_dscp_rewrite = output_result.dscp_rewrite;
    let mut drop =
        output_result.policer_drop || output_result.action != crate::filter::FilterAction::Accept;
    // #3608: isolate the `then reject` subset of the collapsed `drop` bit so the
    // TX/CoS consumer can synthesize an active reject reply. Only the OUTPUT
    // filter's terminal action produces a reject; a three-color-policer drop
    // (`policer_drop`, above or the ingress meter below) is always a silent
    // discard.
    let reject = matches!(output_result.action, crate::filter::FilterAction::Reject(_));
    let reject_message = if let crate::filter::FilterAction::Reject(m) = output_result.action {
        m
    } else {
        crate::filter::RejectMessage::ADMIN_PROHIBITED
    };
    let mut ingress_forwarding_class = None;
    let mut ingress_policers = crate::filter::CachedThreeColorPolicers::default();
    let filter_log = output_result.log_match;
    if let Some(ingress_filter) = ingress_filter
        .filter(|filter| filter.affects_tx_selection || filter.has_three_color_policer_terms)
    {
        // #4085: the INGRESS input filter's `then count` terms are already
        // recorded exactly once by the input-filter ACTION evaluation
        // (`evaluate_non_pbr_input_filter` on the session-miss / DSCP-sensitive
        // session-hit path) and, for a cacheable flow, replayed on hits from the
        // cached filter_counter set. This tx-selection re-walk exists ONLY to
        // extract forwarding-class / dscp-rewrite for queue selection and to
        // METER the ingress three-color policer, so it MUST NOT re-record the
        // count — use the counter-suppressed variant (the policer meter still
        // runs via the threaded now_ns).
        // #5158: re-walk on the PRE-NAT ingress tuple, not `flow_key` (the
        // post-NAT egress wire key the output filter used above).
        let ingress_result = if defer_side_effects {
            crate::filter::evaluate_filter_ref_tx_selection_deferred(
                ingress_filter,
                ingress_key.src_ip,
                ingress_key.dst_ip,
                ingress_key.protocol,
                ingress_key.src_port,
                ingress_key.dst_port,
                meta.dscp,
                extra,
                meta.pkt_len as u64,
            )
        } else if let Some(now_ns) = now_ns {
            crate::filter::evaluate_filter_ref_tx_selection_runtime_uncounted_dedup(
                ingress_filter,
                ingress_key.src_ip,
                ingress_key.dst_ip,
                ingress_key.protocol,
                ingress_key.src_port,
                ingress_key.dst_port,
                meta.dscp,
                extra,
                meta.pkt_len as u64,
                now_ns,
                &mut metered_policers,
            )
        } else {
            crate::filter::evaluate_filter_ref_tx_selection_uncounted(
                ingress_filter,
                ingress_key.src_ip,
                ingress_key.dst_ip,
                ingress_key.protocol,
                ingress_key.src_port,
                ingress_key.dst_port,
                meta.dscp,
                extra,
                meta.pkt_len as u64,
            )
        };
        effective_dscp_rewrite = effective_dscp_rewrite.or(ingress_result.dscp_rewrite);
        drop |= ingress_result.policer_drop;
        // #hb166 T-3: always capture the ingress forwarding-class. The resolver
        // below tries the OUTPUT filter's class FIRST, so a `then
        // forwarding-class` on the output filter still wins; the ingress class
        // is only consulted when the output filter set none (or is absent).
        ingress_forwarding_class = ingress_result.forwarding_class;
        if defer_side_effects {
            ingress_policers = ingress_result.three_color_policers;
        }
    }
    let (filter_counters, three_color_policers, deferred_policer_dscp_rewrite) =
        if defer_side_effects {
            let mut policers = output_result.three_color_policers;
            // #19472: dedups shared runtime IDs across output + ingress,
            // matching `MeteredThreeColorPolicers` on the live metered path.
            policers.extend(ingress_policers);
            (
                output_result.counters,
                policers,
                output_result.dscp_rewrite,
            )
        } else {
            (
                crate::filter::CachedFilterCounters::default(),
                crate::filter::CachedThreeColorPolicers::default(),
                None,
            )
        };
    let Some(iface) = iface else {
        let forwarding_class = output_result.forwarding_class.or(ingress_forwarding_class);
        return CoSTxSelection {
            queue_id: resolve_bvi_unattached_cos_queue_id(
                forwarding,
                egress_ifindex,
                meta,
                ba_trust,
                forwarding_class,
            ),
            dscp_rewrite: effective_dscp_rewrite,
            drop,
            reject,
            reject_message,
            filter_log,
            filter_counters,
            three_color_policers,
            deferred_policer_dscp_rewrite,
        };
    };
    // Queue precedence: output-filter forwarding-class, ingress-filter
    // forwarding-class, then the logical ingress unit's DSCP, IP-precedence
    // (#6847), or 802.1p classifier for wire packets (the legacy egress
    // classifiers for locally generated packets), then the egress default.
    // An explicit filter class with no materialized queue pins that default.
    //
    // DSCP before inet-precedence is load-bearing, not incidental: the two read
    // the same DS field, so a unit binding both is rejected at commit
    // (validateCoSUnitClassifierConflict) — but the tolerant Load / peer-sync
    // path downgrades that to a warning so an already-persisted config still
    // boots (#1960). On that boot this order is what makes "DSCP wins" true,
    // which is what the Go warning tells the operator will happen. Both L3
    // arms precede the L2 802.1p arm.
    let forwarding_class = output_result.forwarding_class.or(ingress_forwarding_class);
    let (filter_fc_queue, filter_fc_fallback_pinned) =
        map_filter_forwarding_class_queue(iface, forwarding_class);
    if filter_fc_fallback_pinned {
        record_filter_forwarding_class_fallback();
    }
    let queue_id = filter_fc_queue
        .or_else(|| {
            resolve_trusted_ba_queue_id(
                forwarding,
                iface,
                meta.ingress_ifindex,
                meta.dscp,
                meta.ingress_pcp,
                meta.ingress_vlan_present != 0,
                ba_trust,
            )
        })
        .unwrap_or(iface.default_queue);
    // #3995/#19468: fold the loss-priority-aware CoS rewrite-rule DSCP for the
    // chosen class/queue. A filter DSCP rewrite (`effective_dscp_rewrite`)
    // still takes precedence; the CoS rewrite-rule only fills the gap. There
    // is no drain-time per-queue uniform fallback.
    // #13968/#14636/#16506: keyed ONLY by the packet's final forwarding-class
    // — a BA class with no materialized egress queue (or a filter class
    // pinned to the default queue) must not be re-marked with the default
    // queue's class entry, and a filter class is the final class: the BA
    // class it overrides never keys the rewrite.
    let cos_rewrite = resolve_cos_ba_class_rewrite(
        forwarding,
        egress_ifindex,
        iface,
        meta,
        queue_id,
        ba_trust,
        forwarding_class.as_deref(),
    );
    CoSTxSelection {
        queue_id: Some(queue_id),
        dscp_rewrite: effective_dscp_rewrite.or(cos_rewrite),
        drop,
        reject,
        reject_message,
        filter_log,
        filter_counters,
        three_color_policers,
        deferred_policer_dscp_rewrite,
    }
}

fn resolve_cos_dscp_classifier_queue_id(iface: &CoSInterfaceConfig, dscp: u8) -> Option<u8> {
    let queue_id = iface.dscp_queue_by_dscp[usize::from(dscp & 0x3f)];
    (queue_id != u8::MAX).then_some(queue_id)
}

/// #6847: resolve the queue for this packet's IP precedence — the top 3 bits of
/// the DS field, i.e. `(dscp >> 3)` where `dscp` is already the 6-bit field the
/// frame parser extracted (`packet[1] >> 2` for IPv4 TOS, `traffic_class >> 2`
/// for IPv6). The `& 0x7` is belt: a 6-bit input cannot exceed 7 after the
/// shift, but the mask makes the 8-entry table index total regardless of what
/// a future parser change puts in `meta.dscp`.
///
/// Family-agnostic, exactly like `resolve_cos_dscp_classifier_queue_id` above
/// — this codebase has never split the DS-field classifier by address family
/// (Junos models `dscp` and `dscp-ipv6` separately; we do not), and adding the
/// split for inet-precedence alone would be a new inconsistency.
fn resolve_cos_inet_precedence_classifier_queue_id(
    iface: &CoSInterfaceConfig,
    dscp: u8,
) -> Option<u8> {
    let queue_id = iface.inet_precedence_queue_by_prec[usize::from((dscp >> 3) & 0x7)];
    (queue_id != u8::MAX).then_some(queue_id)
}

fn resolve_cos_ieee8021_classifier_queue_id(
    iface: &CoSInterfaceConfig,
    pcp: u8,
    vlan_present: bool,
) -> Option<u8> {
    if !vlan_present {
        return None;
    }
    // #hb166 T-7: fail-closed on an out-of-range PCP instead of the
    // pre-fix `pcp.min(7)` clamp, which silently misclassified any value
    // >7 as the PCP-7 traffic class — the exact fail-OPEN the #2447
    // build-side gate refuses (see forwarding_build/cos.rs). The wire PCP
    // field is structurally 3-bit, so this guards only a malformed shim
    // meta / version drift: a bad value falls through to the default
    // queue (None) rather than being routed to the wrong class.
    let queue_id = *iface.ieee8021_queue_by_pcp.get(usize::from(pcp))?;
    (queue_id != u8::MAX).then_some(queue_id)
}

pub(in crate::afxdp) fn enqueue_local_into_cos(
    binding: &mut BindingWorker,
    forwarding: &ForwardingState,
    req: TxRequest,
    now_ns: u64,
    mut shared_recycles: Option<&mut Vec<(u32, u64)>>,
) -> Result<(), TxRequest> {
    let egress_ifindex = req.egress_ifindex;
    if !ensure_cos_interface_runtime(binding, forwarding, egress_ifindex, now_ns) {
        return Err(req);
    }
    // #20099: sequence-numbered GRE frames carry a zero placeholder until exact
    // TX submission time (`drain_exact_local_*_with_gre_seq` / `transmit_batch`).
    // Never promote them into `CoSPendingTxItem::Prepared` (whose drain paths do
    // not stamp deferred GRE sequences); demote any pre-reload prepared items
    // currently sitting in the queue once before enqueueing `Local`.
    let is_gre_seq_egress = forwarding
        .parity
        .gre_seq_by_egress_ifindex
        .as_ref()
        .is_some_and(|m| m.contains_key(&egress_ifindex));
    // #19096: do not attempt UMEM preparation or demote an existing prepared
    // queue to local when the incoming local request exceeds one UMEM frame
    // (`tx_frame_capacity()`). `enqueue_cos_item` rejects it immediately before
    // admission so zero-copy prepared items on the queue stay untouched.
    if !is_gre_seq_egress
        && req.bytes.len() <= tx_frame_capacity()
        && binding
            .cos
            .cos_interfaces
            .get(&egress_ifindex)
            .is_some_and(|root| cos_queue_accepts_prepared(root, req.cos_queue_id))
    {
        match prepare_local_request_for_cos(
            binding.umem.area(),
            &mut binding.tx_pipeline.free_tx_frames,
            req,
        ) {
            Ok(prepared_req) => {
                let item_len = prepared_req.len as u64;
                match enqueue_cos_item(
                    binding,
                    egress_ifindex,
                    prepared_req.cos_queue_id,
                    item_len,
                    CoSPendingTxItem::Prepared(prepared_req),
                    now_ns,
                    shared_recycles.as_deref_mut(),
                ) {
                    Ok(()) => return Ok(()),
                    Err(CoSPendingTxItem::Prepared(mut prepared_req)) => {
                        // #8597 K41: NEVER panic on the TX path.
                        //
                        // `clone_prepared_request_for_cos` returns None only
                        // when `area.slice(offset, len)` refuses -- a prepared
                        // descriptor pointing outside the UMEM, i.e. corruption.
                        // `.expect()` turned that into a worker panic, and a
                        // panicked TX worker is a fail-closed stall with no
                        // restart (the supervisor is detection-only), so one
                        // bad descriptor took down every flow on that worker.
                        //
                        // Dropping the packet is strictly better and is what a
                        // corrupt descriptor deserves: the frame is recycled so
                        // the UMEM slot is not leaked, and the drop is
                        // attributed rather than silent.
                        //
                        // `tx_errors` is the right counter here and that is
                        // deliberate, not incidental: the convention at the foot
                        // of this file reserves it for FAULTS and keeps DESIGNED
                        // shaping drops off it (`admission_*_drops` /
                        // `dbg_cos_queue_overflow`). An out-of-bounds descriptor
                        // is a fault.
                        let Some(req) =
                            clone_prepared_request_for_cos(binding.umem.area(), &mut prepared_req)
                        else {
                            binding
                                .live
                                .tx_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            recycle_prepared_immediately_with_shared(
                                binding,
                                &prepared_req,
                                shared_recycles.as_deref_mut(),
                            );
                            return Ok(());
                        };
                        recycle_prepared_immediately_with_shared(
                            binding,
                            &prepared_req,
                            shared_recycles.as_deref_mut(),
                        );
                        let item_len = req.bytes.len() as u64;
                        return match enqueue_cos_item(
                            binding,
                            egress_ifindex,
                            req.cos_queue_id,
                            item_len,
                            CoSPendingTxItem::Local(req),
                            now_ns,
                            shared_recycles.as_deref_mut(),
                        ) {
                            Ok(()) => Ok(()),
                            Err(CoSPendingTxItem::Local(req)) => Err(req),
                            Err(CoSPendingTxItem::Prepared(_)) => {
                                unreachable!("local request returned prepared item")
                            }
                        };
                    }
                    Err(CoSPendingTxItem::Local(_)) => {
                        unreachable!("local request prepared into prepared item")
                    }
                }
            }
            Err(req) => {
                // Fall through to the local CoS path when no TX frame is
                // available or the request cannot be materialized safely.
                let area = binding.umem.area();
                let slot = binding.slot;
                if let Some(root) = binding.cos.cos_interfaces.get_mut(&egress_ifindex) {
                    let _ = demote_prepared_cos_queue_to_local(
                        area,
                        &mut binding.tx_pipeline.free_tx_frames,
                        &mut binding.tx_pipeline.pending_fill_frames,
                        slot,
                        root,
                        req.cos_queue_id,
                        shared_recycles.as_deref_mut(),
                    );
                }
                let req = req;
                let item_len = req.bytes.len() as u64;
                return match enqueue_cos_item(
                    binding,
                    egress_ifindex,
                    req.cos_queue_id,
                    item_len,
                    CoSPendingTxItem::Local(req),
                    now_ns,
                    shared_recycles.as_deref_mut(),
                ) {
                    Ok(()) => Ok(()),
                    Err(CoSPendingTxItem::Local(req)) => Err(req),
                    Err(CoSPendingTxItem::Prepared(_)) => {
                        unreachable!("local request returned prepared item")
                    }
                };
            }
        }
    }
    if is_gre_seq_egress && req.bytes.len() <= tx_frame_capacity() {
        let has_pre_reload_prepared = binding
            .cos
            .cos_interfaces
            .get(&egress_ifindex)
            .and_then(|root| {
                let idx = resolve_cos_queue_idx(root, req.cos_queue_id)?;
                root.queues.get(idx)
            })
            .is_some_and(|q| q.hot.local_item_count == 0 && !cos_queue_is_empty(q));
        if has_pre_reload_prepared {
            let area = binding.umem.area();
            let slot = binding.slot;
            if let Some(root) = binding.cos.cos_interfaces.get_mut(&egress_ifindex) {
                let _ = demote_prepared_cos_queue_to_local(
                    area,
                    &mut binding.tx_pipeline.free_tx_frames,
                    &mut binding.tx_pipeline.pending_fill_frames,
                    slot,
                    root,
                    req.cos_queue_id,
                    shared_recycles.as_deref_mut(),
                );
            }
        }
    }
    let item_len = req.bytes.len() as u64;
    match enqueue_cos_item(
        binding,
        egress_ifindex,
        req.cos_queue_id,
        item_len,
        CoSPendingTxItem::Local(req),
        now_ns,
        shared_recycles.as_deref_mut(),
    ) {
        Ok(()) => Ok(()),
        Err(CoSPendingTxItem::Local(req)) => Err(req),
        Err(CoSPendingTxItem::Prepared(_)) => unreachable!("local request returned prepared item"),
    }
}

pub(super) fn prepare_local_request_for_cos(
    area: &MmapArea,
    free_tx_frames: &mut VecDeque<u64>,
    req: TxRequest,
) -> Result<PreparedTxRequest, TxRequest> {
    if req.bytes.len() > tx_frame_capacity() {
        return Err(req);
    }
    if req.mirror_clone && free_tx_frames.len() <= MIRROR_TX_FRAME_RESERVE {
        return Err(req);
    }
    let Some(offset) = free_tx_frames.pop_front() else {
        return Err(req);
    };
    let Some(frame) = (unsafe { area.slice_mut_unchecked(offset as usize, req.bytes.len()) })
    else {
        free_tx_frames.push_front(offset);
        return Err(req);
    };
    frame.copy_from_slice(&req.bytes);
    Ok(req.into_prepared_request(offset, PreparedTxRecycle::FreeTxFrame))
}

#[inline]
pub(super) fn enqueue_prepared_into_cos(
    binding: &mut BindingWorker,
    forwarding: &ForwardingState,
    mut req: PreparedTxRequest,
    now_ns: u64,
    mut shared_recycles: Option<&mut Vec<(u32, u64)>>,
) -> Result<(), PreparedTxRequest> {
    let egress_ifindex = req.egress_ifindex;
    if !ensure_cos_interface_runtime(binding, forwarding, egress_ifindex, now_ns) {
        return Err(req);
    }
    // Single `cos_interfaces` lookup + `resolve_cos_queue_idx` on the fast
    // prepared-only path; falls back to Local copy only when the target queue
    // currently holds local items (`local_item_count > 0`) and `len` fits one
    // UMEM frame (#19096).
    let item_len = req.len as u64;
    match enqueue_cos_item_inner(
        binding,
        egress_ifindex,
        req.cos_queue_id,
        item_len,
        CoSPendingTxItem::Prepared(req),
        now_ns,
        shared_recycles.as_deref_mut(),
        true,
    ) {
        CosEnqueueOutcome::Accepted => return Ok(()),
        CosEnqueueOutcome::NoQueue(CoSPendingTxItem::Prepared(req)) => return Err(req),
        CosEnqueueOutcome::NeedsLocalFallback(CoSPendingTxItem::Prepared(r)) => req = r,
        CosEnqueueOutcome::NoQueue(CoSPendingTxItem::Local(_))
        | CosEnqueueOutcome::NeedsLocalFallback(CoSPendingTxItem::Local(_)) => {
            unreachable!("prepared request returned local item")
        }
    }

    let Some(local_req) = clone_prepared_request_for_cos(binding.umem.area(), &mut req) else {
        return Err(req);
    };
    // Keep prepared/direct frames in CoS while a queue stays prepared-only.
    // Once any copied local item enters that queue, later prepared frames must
    // fall back to local copies until the queue drains empty again; otherwise a
    // local head item can block behind prepared frames that are holding every
    // free TX frame on the owner binding.
    let item_len = local_req.bytes.len() as u64;
    match enqueue_cos_item_inner(
        binding,
        egress_ifindex,
        local_req.cos_queue_id,
        item_len,
        CoSPendingTxItem::Local(local_req),
        now_ns,
        shared_recycles.as_deref_mut(),
        false,
    ) {
        CosEnqueueOutcome::Accepted => {
            recycle_prepared_immediately_with_shared(binding, &req, shared_recycles.as_deref_mut());
            Ok(())
        }
        CosEnqueueOutcome::NoQueue(CoSPendingTxItem::Local(mut local_req))
        | CosEnqueueOutcome::NeedsLocalFallback(CoSPendingTxItem::Local(mut local_req)) => {
            req.overlap_admissions = local_req.overlap_admissions.take();
            Err(req)
        }
        CosEnqueueOutcome::NoQueue(CoSPendingTxItem::Prepared(_))
        | CosEnqueueOutcome::NeedsLocalFallback(CoSPendingTxItem::Prepared(_)) => {
            unreachable!("prepared queueing converted to local request")
        }
    }
}

pub(super) fn clone_prepared_request_for_cos(
    area: &MmapArea,
    req: &mut PreparedTxRequest,
) -> Option<TxRequest> {
    let frame = area.slice(req.offset as usize, req.len as usize)?.to_vec();
    Some(req.into_local_request(frame.into()))
}

pub(super) fn resolve_cos_queue_idx(
    root: &CoSInterfaceRuntime,
    requested_queue: Option<u8>,
) -> Option<usize> {
    if root.queues.is_empty() {
        return None;
    }
    // The default-queue index. `queues` is non-empty here, so index 0 is always
    // a valid fallback when the interface has no queue tagged as its
    // `default_queue`.
    let default_idx = || {
        root.queues
            .iter()
            .position(|queue| queue.queue_id() == root.default_queue)
            .unwrap_or(0)
    };
    if let Some(queue_id) = requested_queue {
        // #hb166 T-4: a requested queue that this interface does not
        // materialize (e.g. a BA classifier code-point steering to a
        // forwarding-class with no scheduler-map entry, or a cached descriptor
        // that froze a queue id which a later config drop un-materialized) MUST
        // fall back to the default/best-effort queue — forward on best-effort,
        // NEVER blackhole. Pre-fix `position()` returned `None` for an
        // unmaterialized queue, and the sole enqueue caller turned that `None`
        // into an `Err` → drop. The build-time classifier table (#hb166 T-4 in
        // forwarding_build/cos.rs) already substitutes the default queue, so
        // this runtime fallback is the belt-and-suspenders second layer.
        return Some(
            root.queues
                .iter()
                .position(|queue| queue.queue_id() == queue_id)
                .unwrap_or_else(default_idx),
        );
    }
    Some(default_idx())
}

/// Put back the MQFQ frontier snapshot taken before `cos_queue_drain_all`
/// (#926, all exits since #9066).
///
/// Extracted so the success path and BOTH failure paths cannot drift: the
/// failure paths used to skip it on the stated ground that
/// `cos_queue_restore_front` is "round-trip neutral per #913 §3.7". It is —
/// for ONE bucket. Across several, each bucket's frontier comes back inflated
/// by the bytes of the other buckets drained ahead of its own last item, so a
/// flow arriving right after a failed demote anchors at `vtime + bytes` and is
/// served ahead of the whole restored backlog.
///
/// A no-op when nothing was saved (no flow-fair state), which is the
/// single-bucket-configuration case and the reason this went unnoticed.
fn restore_flow_fair_frontier(
    queue: &mut CoSQueueRuntime,
    saved: Option<(
        u64,
        [u64; COS_FLOW_FAIR_BUCKETS],
        [u64; COS_FLOW_FAIR_BUCKETS],
    )>,
) {
    if let (Some(ff), Some((saved_queue_vtime, saved_head_finish, saved_tail_finish))) =
        (queue.flow_fair_state.as_mut(), saved)
    {
        ff.queue_vtime = saved_queue_vtime;
        ff.flow_bucket_head_finish_bytes = saved_head_finish;
        ff.flow_bucket_tail_finish_bytes = saved_tail_finish;
    }
}

pub(in crate::afxdp) fn demote_prepared_cos_queue_to_local(
    area: &MmapArea,
    free_tx_frames: &mut VecDeque<u64>,
    pending_fill_frames: &mut VecDeque<u64>,
    slot: u32,
    root: &mut CoSInterfaceRuntime,
    requested_queue: Option<u8>,
    mut shared_recycles: Option<&mut Vec<(u32, u64)>>,
) -> bool {
    let Some(queue_idx) = resolve_cos_queue_idx(root, requested_queue) else {
        return false;
    };
    let Some(queue) = root.queues.get_mut(queue_idx) else {
        return false;
    };
    if !queue.config.exact || cos_queue_is_empty(queue) {
        return false;
    }
    // #926: snapshot MQFQ frontier state BEFORE drain_all so we
    // can restore on the success path. cos_queue_drain_all uses
    // the no-snapshot pop variant (aggregate-bytes vtime advance:
    // queue_vtime += bytes per pop) which inflates queue_vtime
    // by the entire drained backlog. cos_queue_push_back then
    // re-anchors finish-times against the inflated vtime
    // (max(tail, queue_vtime) + bytes), letting any new flow Y
    // enqueued immediately after demotion jump ahead of the
    // demoted backlog — the temporal-inversion bug class #911 /
    // #913 was supposed to prevent.
    //
    // #9066: this comment used to end "The failure-rollback path
    // (cos_queue_restore_front) is round-trip neutral per #913
    // §3.7 and stays correct without snapshot/restore." THAT IS
    // TRUE FOR A SINGLE BUCKET AND FALSE FOR SEVERAL. Measured on
    // three flows x two packets at vtime 5000, forced down the
    // Local-head `else` arm: bucket head_finish moved +4200,
    // +2700 and +3300 respectively, because each bucket's frontier
    // is inflated by the bytes of the OTHER buckets drained ahead
    // of its own last item. vtime round-trips exactly and the
    // relative order among restored buckets survives, so this is
    // not "corrupt scheduler state" — what it is, is a NEWCOMER
    // anchoring at vtime + bytes and being served ahead of the
    // entire restored backlog. That is #926's temporal inversion,
    // fixed on the success path and left open on the failure one.
    //
    // The restore now runs on ALL THREE exits (see
    // restore_flow_fair_frontier below). The single-bucket cell
    // mqfq_push_front_is_neutral_on_drained_bucket_round_trip
    // cannot see this by construction — with one bucket there are
    // no other buckets to drain ahead of it.
    //
    // Single-worker invariant (Gemini R2): demote and pop run
    // in the same worker thread, and any in-flight pop's
    // snapshot is cleared by cos_queue_drain_all below
    // (cos_queue_drain_all). So no cross-batch pop_snapshot_stack
    // entries can be live at this point — restoring vtime +
    // head/tail finish-times can't race with a concurrent
    // pop's snapshot interpretation.
    //
    // Footprint: 64 KB stack memcpy of two [u64; COS_FLOW_FAIR_BUCKETS]
    // arrays (32 KB each at 4096 buckets — the #785 fairness
    // bump from 1024). Both are already cache-resident in the queue;
    // demote is a rare TX-frame-exhaustion fallback called from
    // tx/cos_classify.rs::enqueue_local_into_cos, not a hot-path operation.
    let saved_flow_fair_frontier = queue.flow_fair_state.as_ref().map(|ff| {
        (
            ff.queue_vtime,
            ff.flow_bucket_head_finish_bytes,
            ff.flow_bucket_tail_finish_bytes,
        )
    });
    let mut drained = cos_queue_drain_all(queue);
    let mut local_items = VecDeque::with_capacity(drained.len());
    let mut recycles = Vec::with_capacity(drained.len());
    for item in &mut drained {
        let CoSPendingTxItem::Prepared(req) = item else {
            cos_queue_restore_front(queue, drained);
            // #9066: the frontier restore runs here too. cos_queue_restore_front
            // is NOT round-trip neutral across multiple buckets.
            restore_flow_fair_frontier(queue, saved_flow_fair_frontier);
            return false;
        };
        let Some(local_req) = clone_prepared_request_for_cos(area, req) else {
            cos_queue_restore_front(queue, drained);
            restore_flow_fair_frontier(queue, saved_flow_fair_frontier);
            return false;
        };
        local_items.push_back(CoSPendingTxItem::Local(local_req));
        recycles.push((req.recycle, req.offset));
    }
    for item in local_items {
        cos_queue_push_back(queue, item);
    }
    for (recycle, offset) in recycles {
        recycle_cancelled_prepared_offset_with_shared(
            free_tx_frames,
            pending_fill_frames,
            shared_recycles.as_deref_mut(),
            slot,
            recycle,
            offset,
        );
    }

    // #926: restore MQFQ frontier on the success path. Same
    // flow_keys → same cos_flow_bucket_index → same buckets,
    // so the saved per-bucket head/tail finish-times still
    // apply. Restoring queue_vtime alongside keeps the three
    // values internally consistent.
    restore_flow_fair_frontier(queue, saved_flow_fair_frontier);

    // #940: explicit V_min publish after the demote restore. The
    // pop-time publish was removed in #940; without this hook,
    // peers would never see the post-demote state — the slot stays
    // at whatever was published BEFORE this demote ran. Publishing
    // the saved (== restored) vtime is correct and idempotent
    // (matches the value peers saw before demote).
    //
    // Sequencing invariant (Gemini review): demote runs from
    // `enqueue_local_into_cos` on the rx/producer path BEFORE any
    // post-settle publish for THIS queue in this worker iteration.
    // The saved `queue_vtime` (line 5512 area) therefore equals the
    // value that the previous iteration's post-settle publish
    // broadcast to this slot. drain_all inflates `queue_vtime`
    // locally; restore at lines 5582-5584 puts it back to the saved
    // value; this publish broadcasts the same value again. Net
    // effect on peers: slot-value unchanged. No "rewind" possible
    // because the worker's per-iteration rx-then-tx ordering
    // serializes demote (rx path) before the in-flight tx batch's
    // settle.
    publish_committed_queue_vtime(Some(queue));

    true
}

/// #774: O(1) check replacing the prior O(n) scan. Profiled at
/// 3.25% CPU on the hot path at line rate before this fix.
/// `local_item_count` is maintained at every push/pop site in
/// `cos_queue_push_*` / `cos_queue_pop_front`. Single-writer
/// (owner worker), same discipline as `queued_bytes` — no atomic
/// needed.
#[inline]
pub(in crate::afxdp) fn cos_queue_accepts_prepared(
    root: &CoSInterfaceRuntime,
    requested_queue: Option<u8>,
) -> bool {
    let Some(queue_idx) = resolve_cos_queue_idx(root, requested_queue) else {
        return false;
    };
    let Some(queue) = root.queues.get(queue_idx) else {
        return false;
    };
    queue.hot.local_item_count == 0
}

/// Test seam (#18748 review R4 F4): the production enqueue, admission gates
/// and exact-backlog publish included, for multi-worker drain simulations.
#[cfg(test)]
pub(in crate::afxdp) fn enqueue_cos_item_for_test(
    binding: &mut BindingWorker,
    egress_ifindex: i32,
    queue_id: u8,
    item: CoSPendingTxItem,
    now_ns: u64,
) -> Result<(), CoSPendingTxItem> {
    let item_len = crate::afxdp::cos::cos_item_len(&item);
    enqueue_cos_item(binding, egress_ifindex, Some(queue_id), item_len, item, now_ns, None)
}

/// #19096: drop a CoS item whose length exceeds `tx_frame_capacity()` (one
/// UMEM frame) before it can enter a CoS queue. A single AF_XDP descriptor
/// cannot carry more than `tx_frame_capacity()` bytes, and a shaped root whose
/// outstanding lease cap `C` is at or below `tx_frame_capacity()` can never
/// grant enough credit to select an oversize head — queuing it would root-park
/// and block every valid item behind it indefinitely.
///
/// Out-of-line `#[cold]` so the normal enqueue hot path pays only a single
/// integer compare (`item_len > tx_frame_capacity() as u64`) with zero
/// allocations and zero locks. Telemetry matches the transmit-path capacity
/// drops (`tx_errors`, `tx_submit_error_drops`, and
/// `TxDropReason::*FrameExceedsCapacity` via `set_error`).
#[cold]
#[inline(never)]
fn drop_oversize_cos_item(
    binding: &mut BindingWorker,
    item: CoSPendingTxItem,
    shared_recycles: Option<&mut Vec<(u32, u64)>>,
) {
    let cap = tx_frame_capacity();
    let reason = match item {
        CoSPendingTxItem::Local(req) => TxDropReason::LocalFrameExceedsCapacity {
            len: req.bytes.len(),
            cap,
        },
        CoSPendingTxItem::Prepared(req) => {
            let len = req.len;
            recycle_prepared_immediately_with_shared(binding, &req, shared_recycles);
            TxDropReason::PreparedFrameExceedsCapacity { len, cap }
        }
    };
    binding.live.tx_errors.fetch_add(1, Ordering::Relaxed);
    binding
        .live
        .tx_submit_error_drops
        .fetch_add(1, Ordering::Relaxed);
    binding.live.set_error(reason.message());
}

enum CosEnqueueOutcome {
    Accepted,
    NoQueue(CoSPendingTxItem),
    NeedsLocalFallback(CoSPendingTxItem),
}

#[cold]
#[inline(never)]
fn handle_cos_enqueue_drop(
    binding: &mut BindingWorker,
    recycle: Option<(PreparedTxRecycle, u64)>,
    mut shared_recycles: Option<&mut Vec<(u32, u64)>>,
) {
    if let Some((recycle, offset)) = recycle {
        recycle_cancelled_prepared_offset_with_shared(
            &mut binding.tx_pipeline.free_tx_frames,
            &mut binding.tx_pipeline.pending_fill_frames,
            shared_recycles.as_deref_mut(),
            binding.slot,
            recycle,
            offset,
        );
    }
    // #804 / #hb166 T-6(g): CoS admission drop is designed shaping, counted
    // on `dbg_cos_queue_overflow` without inflating `tx_errors` or allocating.
    binding.telemetry.dbg_cos_queue_overflow += 1;
}

#[inline]
fn enqueue_cos_item(
    binding: &mut BindingWorker,
    egress_ifindex: i32,
    requested_queue: Option<u8>,
    item_len: u64,
    item: CoSPendingTxItem,
    now_ns: u64,
    shared_recycles: Option<&mut Vec<(u32, u64)>>,
) -> Result<(), CoSPendingTxItem> {
    match enqueue_cos_item_inner(
        binding,
        egress_ifindex,
        requested_queue,
        item_len,
        item,
        now_ns,
        shared_recycles,
        false,
    ) {
        CosEnqueueOutcome::Accepted => Ok(()),
        CosEnqueueOutcome::NoQueue(item) | CosEnqueueOutcome::NeedsLocalFallback(item) => Err(item),
    }
}

/// Result of enqueuing one item into an already-resolved `(root, queue_idx)`.
enum ResolvedQueueEnqueueOutcome {
    Admitted {
        root_became_nonempty: bool,
        accepted_exact: bool,
    },
    Dropped(Option<(PreparedTxRecycle, u64)>),
    NeedsLocalFallback(CoSPendingTxItem),
}

/// Core single-item admission and enqueue on an already-resolved `(root, queue_idx)`.
/// Shared by `enqueue_cos_item_inner` and `enqueue_prepared_local_run_ensured` so
/// admission, ECN marking, fill-frame budgeting, and non-exact flow publication
/// stay 100% identical without redundant `cos_interfaces` / queue-index lookups.
#[inline]
#[allow(clippy::too_many_arguments)]
fn enqueue_cos_item_on_resolved_queue(
    root: &mut CoSInterfaceRuntime,
    queue_idx: usize,
    umem_ref: &crate::afxdp::WorkerUmem,
    fallback_rx_fill_frames: u32,
    item_len: u64,
    mut item: CoSPendingTxItem,
    now_ns: u64,
    require_prepared_mode: bool,
) -> ResolvedQueueEnqueueOutcome {
    let root_was_empty = root.nonempty_queues == 0;
    let queue = &mut root.queues[queue_idx];
    if require_prepared_mode && queue.hot.local_item_count != 0 {
        return ResolvedQueueEnqueueOutcome::NeedsLocalFallback(item);
    }
    if queue.fill_ledger.is_none() {
        queue.fill_ledger = Some(umem_ref.fill_ledger());
    }
    let flow_bucket = if let Some(ff) = queue.flow_fair_state.as_deref_mut() {
        ff.cached_flow_bucket_index_with(cos_item_flow_key(&item), cos_flow_bucket_index)
    } else {
        0
    };
    let active_shards = if queue.shared_exact() {
        root.shared_root_lease
            .as_ref()
            .map(|lease| lease.active_shards())
            .unwrap_or(1)
            .max(1)
    } else {
        1
    };
    let (buffer_limit, flow_share_limit) =
        cos_admission_limits_fused(queue, flow_bucket, active_shards);
    let flow_share_exceeded = if queue.flow_fair() {
        let ff = queue
            .flow_fair_state
            .as_ref()
            .expect("flow_fair queue missing FlowFairState");
        ff.flow_bucket_bytes[flow_bucket].saturating_add(item_len) > flow_share_limit
    } else {
        false
    };
    let (fill_frame_exceeded, fill_frame_ecn_pressure) =
        if let Some(fill_slot) = cos_item_fill_slot(&item) {
            let (slot_rx_fill_frames, slot_pinned, slot_be_pinned) = umem_ref
                .fill_ledger_ref()
                .ensure_slot_state_with_be(fill_slot, fallback_rx_fill_frames);
            let exceeded = cos_fill_frame_admission_exceeded_for_class(
                slot_rx_fill_frames,
                queue.config.priority,
                queue.config.guarantee_enabled,
                queue.config.exact,
                queue.hot.pinned_fill_frames,
                slot_pinned,
                slot_be_pinned,
            );
            let ecn_pressure = !exceeded
                && cos_fill_frame_ecn_pressure_for_class(
                    slot_rx_fill_frames,
                    queue.config.priority,
                    queue.config.guarantee_enabled,
                    queue.config.exact,
                    queue.hot.pinned_fill_frames,
                    slot_pinned,
                    slot_be_pinned,
                );
            (exceeded, ecn_pressure)
        } else {
            (false, false)
        };
    let buffer_exceeded =
        queue.hot.queued_bytes.saturating_add(item_len) > buffer_limit || fill_frame_exceeded;
    let _ = apply_cos_admission_ecn_policy_with_fill_pressure(
        queue,
        buffer_limit,
        flow_bucket,
        flow_share_limit,
        flow_share_exceeded,
        buffer_exceeded,
        fill_frame_ecn_pressure,
        &mut item,
        umem_ref.area(),
    );
    if flow_share_exceeded || buffer_exceeded {
        if flow_share_exceeded {
            queue.telemetry.drop_counters.admission_flow_share_drops = queue
                .telemetry
                .drop_counters
                .admission_flow_share_drops
                .wrapping_add(1);
        } else {
            queue.telemetry.drop_counters.admission_buffer_drops = queue
                .telemetry
                .drop_counters
                .admission_buffer_drops
                .wrapping_add(1);
        }
        let recycle = match &item {
            CoSPendingTxItem::Prepared(req) => Some((req.recycle, req.offset)),
            CoSPendingTxItem::Local(_) => None,
        };
        return ResolvedQueueEnqueueOutcome::Dropped(recycle);
    }
    let queue_was_empty = cos_queue_is_empty(queue);
    let prev_flow_buckets = queue
        .flow_fair_state
        .as_ref()
        .map_or(0, |ff| ff.active_flow_buckets.max(ff.recent_active_flows));
    queue.hot.queued_bytes = queue.hot.queued_bytes.saturating_add(item_len);
    let known_bucket = queue.flow_fair().then_some(flow_bucket);
    crate::afxdp::cos::cos_queue_push_back_with_bucket(queue, item, known_bucket);
    let accepted_exact = queue.config.exact;
    let q_priority = queue.config.priority;
    let flow_buckets_changed = queue
        .flow_fair_state
        .as_ref()
        .map_or(0, |ff| ff.active_flow_buckets.max(ff.recent_active_flows))
        != prev_flow_buckets;
    if accepted_exact
        || (root.next_root_retry_ns > 0
            && (q_priority < root.next_root_retry_priority
                || item_len < root.next_root_retry_head_len))
    {
        root.next_root_retry_ns = 0;
        root.next_root_retry_priority = u8::MAX;
        root.next_root_retry_head_len = 0;
    }
    let mut root_became_nonempty = false;
    if queue_was_empty {
        root.nonempty_queues = root.nonempty_queues.saturating_add(1);
        root_became_nonempty = root_was_empty;
    }
    if !queue.hot.parked && !queue.hot.runnable {
        root.runnable_queues = root.runnable_queues.saturating_add(1);
    }
    if !queue.hot.parked {
        mark_cos_queue_runnable(queue);
    }
    if !accepted_exact
        && root.shared_root_lease.is_some()
        && (queue_was_empty || flow_buckets_changed)
    {
        crate::afxdp::cos::queue_service::publish_cos_nonexact_root_active_flows_at(root, now_ns);
    }
    ResolvedQueueEnqueueOutcome::Admitted {
        root_became_nonempty,
        accepted_exact,
    }
}

/// Fast-path run enqueue for consecutive `pending_tx_prepared` items routed to
/// the same local `(egress_ifindex, cos_queue_id)` whose CoS interface runtime
/// is already ensured. Resolves `(root, queue_idx)` once per run instead of
/// repeating `FastMap::get` and `resolve_cos_queue_idx` on every packet.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn enqueue_prepared_local_run_ensured(
    binding: &mut BindingWorker,
    forwarding: &ForwardingState,
    pending: &mut VecDeque<PreparedTxRequest>,
    remaining: &mut usize,
    first_req: PreparedTxRequest,
    egress_ifindex: i32,
    cos_queue_id: Option<u8>,
    now_ns: u64,
    mut shared_recycles: Option<&mut Vec<(u32, u64)>>,
) {
    let max_frame_len = tx_frame_capacity() as u64;
    let mut fallback_req: Option<PreparedTxRequest> = None;
    let mut pending_drop_recycle: Option<(PreparedTxRecycle, u64)> = None;
    let mut any_root_became_nonempty = false;
    let mut any_accepted_exact = false;

    {
        let umem_ref = &binding.umem;
        let fallback_rx_fill_frames = binding.rx_fill_frames;
        let resolved = binding
            .cos
            .cos_interfaces
            .get_mut(&egress_ifindex)
            .and_then(|root| {
                let queue_idx = resolve_cos_queue_idx(root, cos_queue_id)?;
                Some((root, queue_idx))
            });
        let Some((root, queue_idx)) = resolved else {
            pending.push_back(first_req);
            return;
        };
        // Hoist the 2 ms sliding-window rotation once per run instead of
        // risking a 1 KB bitmap clear + popcount mid-run. If rotation decays
        // the recent-flow count on a non-exact shared-root queue, publish the
        // updated active-flow count immediately so the per-item change check
        // below never misses a rotation-driven drop.
        if now_ns > 0 {
            let rotated_changed =
                if let Some(ff) = root.queues[queue_idx].flow_fair_state.as_deref_mut() {
                    let pre_rotate = ff.active_flow_buckets.max(ff.recent_active_flows);
                    ff.rotate_recent_window_if_due(now_ns);
                    ff.active_flow_buckets.max(ff.recent_active_flows) != pre_rotate
                } else {
                    false
                };
            if rotated_changed
                && !root.queues[queue_idx].config.exact
                && root.shared_root_lease.is_some()
            {
                crate::afxdp::cos::queue_service::publish_cos_nonexact_root_active_flows_at(
                    root, now_ns,
                );
            }
        }

        let mut current = Some(first_req);
        while let Some(mut req) = current.take() {
            let item_len = req.len as u64;
            if item_len > max_frame_len {
                fallback_req = Some(req);
                break;
            }
            req.enqueue_ns = now_ns;
            match enqueue_cos_item_on_resolved_queue(
                root,
                queue_idx,
                umem_ref,
                fallback_rx_fill_frames,
                item_len,
                CoSPendingTxItem::Prepared(req),
                now_ns,
                true,
            ) {
                ResolvedQueueEnqueueOutcome::Admitted {
                    root_became_nonempty,
                    accepted_exact,
                } => {
                    any_root_became_nonempty |= root_became_nonempty;
                    any_accepted_exact |= accepted_exact;
                }
                ResolvedQueueEnqueueOutcome::Dropped(recycle) => {
                    pending_drop_recycle = recycle;
                    break;
                }
                ResolvedQueueEnqueueOutcome::NeedsLocalFallback(CoSPendingTxItem::Prepared(r)) => {
                    fallback_req = Some(r);
                    break;
                }
                ResolvedQueueEnqueueOutcome::NeedsLocalFallback(CoSPendingTxItem::Local(_)) => {
                    unreachable!("prepared run returned local item")
                }
            }
            if *remaining > 0
                && pending.front().is_some_and(|next| {
                    next.egress_ifindex == egress_ifindex && next.cos_queue_id == cos_queue_id
                })
            {
                *remaining -= 1;
                current = pending.pop_front();
            }
        }
    }

    if any_root_became_nonempty {
        binding.cos.cos_nonempty_interfaces = binding.cos.cos_nonempty_interfaces.saturating_add(1);
    }
    if any_accepted_exact {
        if binding.cos.defer_exact_backlog_publish {
            if !binding
                .cos
                .dirty_exact_backlog_ifindexes
                .contains(&egress_ifindex)
            {
                binding.cos.dirty_exact_backlog_ifindexes.push(egress_ifindex);
            }
        } else {
            publish_cos_exact_backlog(binding, egress_ifindex);
        }
    }
    if pending_drop_recycle.is_some() {
        handle_cos_enqueue_drop(binding, pending_drop_recycle, shared_recycles.as_deref_mut());
    }
    if let Some(req) = fallback_req {
        if let Err(req) = enqueue_prepared_into_cos(
            binding,
            forwarding,
            req,
            now_ns,
            shared_recycles.as_deref_mut(),
        ) {
            pending.push_back(req);
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn enqueue_cos_item_inner(
    binding: &mut BindingWorker,
    egress_ifindex: i32,
    requested_queue: Option<u8>,
    item_len: u64,
    mut item: CoSPendingTxItem,
    now_ns: u64,
    shared_recycles: Option<&mut Vec<(u32, u64)>>,
    require_prepared_mode: bool,
) -> CosEnqueueOutcome {
    debug_assert_eq!(item_len, crate::afxdp::cos::cos_item_len(&item));
    if item_len > tx_frame_capacity() as u64 {
        let has_queue = binding
            .cos
            .cos_interfaces
            .get(&egress_ifindex)
            .and_then(|root| resolve_cos_queue_idx(root, requested_queue))
            .is_some();
        if !has_queue {
            return CosEnqueueOutcome::NoQueue(item);
        }
        drop_oversize_cos_item(binding, item, shared_recycles);
        return CosEnqueueOutcome::Accepted;
    }
    // #1829 Phase 1: stamp the CoS enqueue timestamp at the single
    // admission choke point.
    match &mut item {
        CoSPendingTxItem::Local(req) => req.enqueue_ns = now_ns,
        CoSPendingTxItem::Prepared(req) => req.enqueue_ns = now_ns,
    }
    let outcome = {
        let umem_ref = &binding.umem;
        let fallback_rx_fill_frames = binding.rx_fill_frames;
        let Some(root) = binding.cos.cos_interfaces.get_mut(&egress_ifindex) else {
            return CosEnqueueOutcome::NoQueue(item);
        };
        let Some(queue_idx) = resolve_cos_queue_idx(root, requested_queue) else {
            return CosEnqueueOutcome::NoQueue(item);
        };
        enqueue_cos_item_on_resolved_queue(
            root,
            queue_idx,
            umem_ref,
            fallback_rx_fill_frames,
            item_len,
            item,
            now_ns,
            require_prepared_mode,
        )
    };
    match outcome {
        ResolvedQueueEnqueueOutcome::NeedsLocalFallback(item) => {
            CosEnqueueOutcome::NeedsLocalFallback(item)
        }
        ResolvedQueueEnqueueOutcome::Admitted {
            root_became_nonempty,
            accepted_exact,
        } => {
            if root_became_nonempty {
                binding.cos.cos_nonempty_interfaces =
                    binding.cos.cos_nonempty_interfaces.saturating_add(1);
            }
            if accepted_exact {
                if binding.cos.defer_exact_backlog_publish {
                    if !binding
                        .cos
                        .dirty_exact_backlog_ifindexes
                        .contains(&egress_ifindex)
                    {
                        binding.cos.dirty_exact_backlog_ifindexes.push(egress_ifindex);
                    }
                } else {
                    publish_cos_exact_backlog(binding, egress_ifindex);
                }
            }
            CosEnqueueOutcome::Accepted
        }
        ResolvedQueueEnqueueOutcome::Dropped(recycle) => {
            handle_cos_enqueue_drop(binding, recycle, shared_recycles);
            CosEnqueueOutcome::Accepted
        }
    }
}

#[cfg(test)]
#[path = "cos_classify_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "cos_filter_fc_14663_tests.rs"]
mod cos_filter_fc_14663_tests;
#[cfg(test)]
#[path = "cos_flowless_output_filter_19309_tests.rs"]
mod cos_flowless_output_filter_19309_tests;
#[cfg(test)]
#[path = "cos_synthetic_qid_19310_tests.rs"]
mod cos_synthetic_qid_19310_tests;
#[cfg(test)]
#[path = "cos_umem_frame_admission_19311_tests.rs"]
mod cos_umem_frame_admission_19311_tests;

#[cfg(test)]
#[path = "cos_fill_budget_isolation_20095_tests.rs"]
mod cos_fill_budget_isolation_20095_tests;

#[cfg(test)]
#[path = "cos_qinq_ba_20197_tests.rs"]
mod cos_qinq_ba_20197_tests;
