//! #10597 Half-B: control→worker forward transport for uncovered WG decap.
//!
//! The WG control thread decapsulates transport records the XDP shim never
//! adjudicated (uncovered ingress) on its kernel UDP socket. Half-A refused
//! the transit half of that plaintext; the host-inbound half still reached
//! the `wgN` TUN through a direct control-thread write, meeting only the
//! kernel's `input` chains — no screen, no session, no zone policy, no NAT.
//!
//! This module is the NEW forward leg that carries those decapsulated inners
//! to a worker for full pipeline adjudication under the tunnel zone. The
//! return leg reuses the #10409 worker→WG delivery map unchanged.
//!
//! Backed by the shared [`crate::afxdp::bounded_inbox::BoundedInbox`]
//! (presized per-worker bounded MPSC, lock-free idle emptiness gate,
//! retirement fence, `Busy`/`Full`/`Closed` refusal split, and single-count
//! poison recovery):
//!
//! - One [`WgUncoveredIngressQueue`] per worker, published by the
//!   coordinator in a live `ArcSwap<BTreeMap<u32, _>>` table (the
//!   `local_tunnel_deliveries` topology). Bring-up publishes a FRESH table
//!   once the readiness barrier proves every worker bound: the previous
//!   generation is closed + drained first and its backlog orphan-counted,
//!   so a respawn never inherits records fenced against a dead view.
//! - The producer (WG control thread) NEVER blocks: `try_enqueue` returns
//!   `Refused::{Busy, Full, Closed}` and the caller drops + counts (`Full` ->
//!   `WG_UNCOVERED_QUEUE_FULL_TOTAL`; `Closed` / `Busy` ->
//!   `WG_UNCOVERED_QUEUE_SHED_TOTAL`). No retry, no rehash loop — a rehash
//!   would reorder the flow across workers.
//! - Steering is a deterministic inner-5-tuple hash modulo the sorted
//!   live worker set, so a flow sticks to one worker while the set is
//!   stable (per-flow order preserved; cross-flow interleave matches GRE).
//! - The worker drains at most [`WG_UNCOVERED_DRAIN_BUDGET`] descriptors
//!   per pass into a reused [`WgUncoveredInjectedBatch`], which the poll
//!   loop consumes exactly once (cursor-consumed, multi-binding safe).
//! - A removed worker's queue is closed before its backlog is drained:
//!   descriptors enqueued through a stale table view after the drain fail
//!   `try_enqueue` (closed) and are counted as shed, never stranded
//!   silently.
//!
//! What travels in a [`WgUncoveredDescriptor`] is the ADVISORY minimum the
//! worker needs to re-fence: the tunnel identity (endpoint id + logical
//! ifindex + name), the raw inner bytes, the outer ECN (the control thread
//! must NOT combine it — the worker combines exactly once in
//! `build_logical_ingress_packet`), and the config/fib generations captured
//! from the rotation-gate view at decrypt time. The worker revalidates all
//! of it against its own current view; anything stale is dropped + counted,
//! never adjudicated under a replacement's identity
//! (`logical_ingress.rs` fencing invariant).

use super::bounded_inbox::{BoundedInbox, Refused};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::afxdp::TunnelKind;

/// #20021: `UserspaceDpMeta.meta_flags` bit tagging a DERP-decapped Tailscale
/// inner packet injected via `WgUncoveredIngressQueue`. Mutually exclusive with
/// `LOOPBACK_REINJECT_INGRESS_FLAG` (`0x10`), so bit `0x08` never collides with
/// `LOOPBACK_HOP_COUNT_MASK` (`0x0F`, only read when `0x10` is set).
pub(in crate::afxdp) const TAILSCALE_DERP_INGRESS_FLAG: u8 = 0x08;

/// Per-worker forward-queue depth. Mirrors `IPSEC_INNER_QUEUE_DEPTH`: deep
/// enough to absorb a WG control-thread burst (`WG_RX_BURST` is 64) without
/// shedding, shallow enough that a wedged worker's backlog stays bounded.
pub(in crate::afxdp) const WG_UNCOVERED_QUEUE_DEPTH: usize = 128;

/// Max descriptors one worker drains per poll pass. Mirrors
/// `IPSEC_INNER_DRAIN_BUDGET` (a bounded fraction of the AF_XDP poll
/// budget, same discipline as `WORKER_COMMAND_DRAIN_BUDGET`).
pub(in crate::afxdp) const WG_UNCOVERED_DRAIN_BUDGET: usize = 64;

/// #10597: records successfully accepted into a worker queue.
pub(in crate::afxdp) static WG_UNCOVERED_ENQUEUED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// #10597: descriptors dropped at the worker because the advisory
/// generation/attachment no longer matches the live view.
pub(in crate::afxdp) static WG_UNCOVERED_STALE_TOTAL: AtomicU64 = AtomicU64::new(0);
/// #10597: descriptors whose inner bytes fail to parse (bad IP version
/// nibble, short/truncated header, unparseable L4 offsets). Counted apart
/// from `STALE`: a malformed inner is a corrupt/decrypt-mismatched record,
/// not a rotation-gate fence hit, and conflating the two would hide either
/// signal.
pub(in crate::afxdp) static WG_UNCOVERED_MALFORMED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// #10597: descriptors that were admitted by the shim-local view but resolved
/// non-local under the worker's authoritative FIB. They are dropped rather
/// than delegated to the kernel (no transit bypass).
pub(in crate::afxdp) static WG_UNCOVERED_NONLOCAL_TOTAL: AtomicU64 = AtomicU64::new(0);

/// #10597: descriptors dropped because the steered worker's forward queue
/// was already at [`WG_UNCOVERED_QUEUE_DEPTH`]. Fail-closed under pressure:
/// the control thread drops + counts rather than falling back to the direct
/// TUN write, which would make queue pressure a load-controlled adjudication
/// bypass.
pub(in crate::afxdp) static WG_UNCOVERED_QUEUE_FULL_TOTAL: AtomicU64 = AtomicU64::new(0);

/// #10597 / #17291: descriptors refused because the steered queue was closed
/// (its worker_id left the live set between the table load and the enqueue),
/// contended (`Refused::Busy`, kept apart from `FULL` for `#15151` parity),
/// or could not be staged on the worker TX ring.
pub(in crate::afxdp) static WG_UNCOVERED_QUEUE_SHED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// #10597: backlog orphaned when a worker_id left the live set (drained at
/// removal; each descriptor counted here exactly once).
pub(in crate::afxdp) static WG_UNCOVERED_QUEUE_ORPHAN_TOTAL: AtomicU64 = AtomicU64::new(0);

/// #10597: forward-queue poison recoveries. Same policy as
/// `worker_queue.rs` (#1807): a panic while holding the lock leaves the
/// committed prefix intact, the queue is recovered (not discarded), and the
/// recovery is counted here rather than folded into the loss counters.
pub(in crate::afxdp) static WG_UNCOVERED_QUEUE_POISON_RECOVERIES: AtomicU64 = AtomicU64::new(0);

/// One control-thread-decapped inner packet awaiting worker adjudication.
/// Immutable once enqueued.
#[derive(Debug)]
pub(crate) struct WgUncoveredDescriptor {
    /// Tunnel endpoint id the record decrypted under (engine/counter key).
    pub(in crate::afxdp) tunnel_endpoint_id: u16,
    /// Tunnel logical ifindex the inner adjudicates under (zone derivation).
    pub(in crate::afxdp) logical_ifindex: i32,
    /// Tunnel name at decrypt time (attachment revalidation).
    pub(in crate::afxdp) tunnel_name: String,
    /// Raw inner L3 bytes (no Ethernet header).
    pub(in crate::afxdp) inner: Vec<u8>,
    /// Outer ECN captured via recvmsg cmsg, carried for the worker's
    /// exactly-once RFC 6040 combine. `None` skips the combine.
    pub(in crate::afxdp) outer_ecn: Option<u8>,
    /// Advisory generations captured from the rotation-gate view at decrypt
    /// time. Revalidated by the worker; never trusted blindly.
    pub(in crate::afxdp) config_generation: u64,
    pub(in crate::afxdp) fib_generation: u32,
}

pub(in crate::afxdp) use crate::afxdp::tailscale::TailscaleDerpDescriptor;

/// Discriminated worker-batch item drained from [`WgUncoveredIngressQueue`].
#[derive(Debug)]
pub(in crate::afxdp) enum WgUncoveredBatchItem {
    WireGuard(WgUncoveredDescriptor),
    TailscaleDerp(TailscaleDerpDescriptor),
}

pub(in crate::afxdp) enum InjectedDescriptorView<'a> {
    WireGuard(&'a WgUncoveredDescriptor),
    TailscaleDerp(&'a TailscaleDerpDescriptor),
}

pub(in crate::afxdp) trait AsInjectedDescriptor {
    fn as_injected_view(&self) -> InjectedDescriptorView<'_>;
}

impl AsInjectedDescriptor for WgUncoveredDescriptor {
    fn as_injected_view(&self) -> InjectedDescriptorView<'_> { InjectedDescriptorView::WireGuard(self) }
}
impl AsInjectedDescriptor for TailscaleDerpDescriptor {
    fn as_injected_view(&self) -> InjectedDescriptorView<'_> { InjectedDescriptorView::TailscaleDerp(self) }
}
impl AsInjectedDescriptor for WgUncoveredBatchItem {
    fn as_injected_view(&self) -> InjectedDescriptorView<'_> {
        match self {
            Self::WireGuard(d) => InjectedDescriptorView::WireGuard(d),
            Self::TailscaleDerp(d) => InjectedDescriptorView::TailscaleDerp(d),
        }
    }
}

/// Per-worker bounded MPSC ingress queue carrying
/// [`WgUncoveredDescriptor`]s from WG control threads and
/// [`TailscaleDerpDescriptor`]s from Tailscale DERP injection to one worker.
/// #17291: thin wrapper over the shared [`BoundedInbox`].
pub(crate) struct WgUncoveredIngressQueue {
    inbox: BoundedInbox<WgUncoveredDescriptor, WG_UNCOVERED_QUEUE_DEPTH>,
    tailscale_derp: BoundedInbox<TailscaleDerpDescriptor, WG_UNCOVERED_QUEUE_DEPTH>,
}

impl WgUncoveredIngressQueue {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            inbox: BoundedInbox::new(&WG_UNCOVERED_QUEUE_POISON_RECOVERIES),
            tailscale_derp: BoundedInbox::new(&WG_UNCOVERED_QUEUE_POISON_RECOVERIES),
        }
    }

    /// Enqueue without blocking. Distinguishes `Refused::Full` (caller counts
    /// [`WG_UNCOVERED_QUEUE_FULL_TOTAL`]) from `Refused::Closed` and
    /// `Refused::Busy` (caller counts [`WG_UNCOVERED_QUEUE_SHED_TOTAL`]), so
    /// lock contention never masquerades as queue-full (`#15151` / `#17291`).
    pub(in crate::afxdp) fn try_enqueue(
        &self,
        desc: WgUncoveredDescriptor,
    ) -> Result<(), Refused<WgUncoveredDescriptor>> {
        self.inbox.try_push(desc)
    }

    pub(in crate::afxdp) fn try_enqueue_tailscale_derp(&self, desc: TailscaleDerpDescriptor) -> Result<(), Refused<TailscaleDerpDescriptor>> {
        self.tailscale_derp.try_push(desc)
    }

    pub(in crate::afxdp) fn drain_into(&self, batch: &mut Vec<WgUncoveredDescriptor>, budget: usize) -> usize {
        self.inbox.drain_append_into(batch, budget)
    }

    pub(in crate::afxdp) fn drain_tailscale_derp_into(&self, batch: &mut Vec<TailscaleDerpDescriptor>, budget: usize) -> usize {
        self.tailscale_derp.drain_append_into(batch, budget)
    }

    /// Close the queue and hand back its backlog for orphan accounting. The
    /// closed flag is set BEFORE draining (under the same lock the producer
    /// re-checks), so no enqueue can land after the drain.
    pub(in crate::afxdp) fn close_and_drain(&self) -> Vec<WgUncoveredDescriptor> {
        let derp_orphans = self.tailscale_derp.close_and_drain();
        if !derp_orphans.is_empty() {
            WG_UNCOVERED_QUEUE_ORPHAN_TOTAL.fetch_add(derp_orphans.len() as u64, Ordering::Relaxed);
        }
        self.inbox.close_and_drain()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn is_closed(&self) -> bool {
        self.inbox.is_closed()
    }

    #[inline]
    pub(in crate::afxdp) fn len(&self) -> usize {
        self.inbox.pending_len() + self.tailscale_derp.pending_len()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn lock_for_test(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::VecDeque<WgUncoveredDescriptor>> {
        self.inbox.lock_for_test()
    }
}

impl Default for WgUncoveredIngressQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic inner-5-tuple hash for steering (FNV-1a/64 over family +
/// src + dst + proto + ports). Forwarded inners are always parseable v4/v6
/// (Half-A delivers only shim-local, which requires a parsed destination);
/// the fallback hashes the raw prefix so an unexpected shape still steers
/// deterministically rather than randomly.
pub(in crate::afxdp) fn wg_uncovered_flow_hash(inner: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;
    let mut hash = FNV_OFFSET;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    };
    let tuple: Option<(&[u8], &[u8], u8, u16, u16)> = match inner.first().map(|b| b >> 4) {
        Some(4) if inner.len() >= 20 => {
            let ihl = usize::from(inner[0] & 0x0f).saturating_mul(4);
            if ihl < 20 || inner.len() < ihl {
                None
            } else {
                let proto = inner[9];
                // #15950: non-first fragments carry payload, not ports, at
                // ihl..ihl+4. Hashing those bytes steers fragments of one
                // datagram to different workers. Use tuple-only (0,0).
                let frag_offset = u16::from_be_bytes([inner[6] & 0x1f, inner[7]]);
                let fragmented = frag_offset != 0 || inner[6] & 0x20 != 0;
                let (src_port, dst_port) = match proto {
                    crate::ip_proto::PROTO_TCP | crate::ip_proto::PROTO_UDP
                        if !fragmented && inner.len() >= ihl + 4 =>
                    {
                        (
                            u16::from_be_bytes([inner[ihl], inner[ihl + 1]]),
                            u16::from_be_bytes([inner[ihl + 2], inner[ihl + 3]]),
                        )
                    }
                    _ => (0, 0),
                };
                Some((&inner[12..16], &inner[16..20], proto, src_port, dst_port))
            }
        }
        Some(6) if inner.len() >= 40 => {
            // #15950: walk the extension chain to the final header; a
            // Fragment header (44) means only offset 0 carries ports.
            let mut proto = inner[6];
            let mut off = 40usize;
            let mut fragmented = false;
            loop {
                match proto {
                    0 | 43 | 60 if inner.len() >= off + 2 => {
                        let next = inner[off];
                        let ext_len = (usize::from(inner[off + 1]) + 1) * 8;
                        if inner.len() < off + ext_len {
                            proto = 255;
                            break;
                        }
                        proto = next;
                        off += ext_len;
                    }
                    44 if inner.len() >= off + 8 => {
                        proto = inner[off];
                        fragmented = true;
                        off += 8;
                        break;
                    }
                    51 if inner.len() >= off + 2 => {
                        let next = inner[off];
                        let ext_len = (usize::from(inner[off + 1]) + 2) * 4;
                        if inner.len() < off + ext_len {
                            proto = 255;
                            break;
                        }
                        proto = next;
                        off += ext_len;
                    }
                    _ => break,
                }
            }
            let (src_port, dst_port) = match proto {
                crate::ip_proto::PROTO_TCP | crate::ip_proto::PROTO_UDP
                    if !fragmented && inner.len() >= off + 4 =>
                {
                    (
                        u16::from_be_bytes([inner[off], inner[off + 1]]),
                        u16::from_be_bytes([inner[off + 2], inner[off + 3]]),
                    )
                }
                _ => (0, 0),
            };
            // Keep hashing the original next-header byte (inner[6]) so
            // unfragmented traffic hashes exactly as before; only the
            // port extraction above is fragment/ext-header aware.
            Some((&inner[8..24], &inner[24..40], inner[6], src_port, dst_port))
        }
        _ => None,
    };
    match tuple {
        Some((src, dst, proto, sport, dport)) => {
            mix(src);
            mix(dst);
            mix(&[proto]);
            mix(&sport.to_be_bytes());
            mix(&dport.to_be_bytes());
        }
        None => mix(inner.get(..64).unwrap_or(inner)),
    }
    hash
}

/// Build the synthetic Ethernet frame/meta consumed by the ordinary worker
/// pipeline, and apply the worker-side attachment/generation fence. This is
/// deliberately separate from queue draining so unit cells can prove stale
/// descriptors are rejected before any policy/session work.
pub(in crate::afxdp) fn build_injected_packet<T: AsInjectedDescriptor>(
    descriptor: &T,
    forwarding: &crate::afxdp::ForwardingState,
    validation: crate::afxdp::ValidationState,
    rx_queue_index: u32,
) -> Option<(Vec<u8>, crate::afxdp::UserspaceDpMeta)> {
    let descriptor = match descriptor.as_injected_view() {
        InjectedDescriptorView::TailscaleDerp(ts) => {
            return forwarding.tailscale.build_derp_injected_packet(
                ts,
                forwarding,
                validation,
                rx_queue_index,
            );
        }
        InjectedDescriptorView::WireGuard(wg) => wg,
    };
    if descriptor.config_generation != validation.config_generation
        || descriptor.fib_generation != validation.fib_generation
    {
        WG_UNCOVERED_STALE_TOTAL.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let endpoint = match forwarding
        .tunnel_endpoints
        .get(&descriptor.tunnel_endpoint_id)
    {
        Some(endpoint) => endpoint,
        None => {
            WG_UNCOVERED_STALE_TOTAL.fetch_add(1, Ordering::Relaxed);
            return None;
        }
    };
    if endpoint.kind != TunnelKind::WireGuard
        || endpoint.logical_ifindex != descriptor.logical_ifindex
        || forwarding
            .ifindex_to_name
            .get(&descriptor.logical_ifindex)
            .is_none_or(|name| name != &descriptor.tunnel_name)
    {
        WG_UNCOVERED_STALE_TOTAL.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let (inner_family, inner_eth_proto) = match descriptor.inner.first().map(|b| b >> 4) {
        Some(4) => (libc::AF_INET as u8, 0x0800u16),
        Some(6) => (libc::AF_INET6 as u8, 0x86ddu16),
        _ => {
            WG_UNCOVERED_MALFORMED_TOTAL.fetch_add(1, Ordering::Relaxed);
            return None;
        }
    };
    let Some(inner_len) = crate::afxdp::frame::packet_trimmed_len(&descriptor.inner, inner_family)
    else {
        WG_UNCOVERED_MALFORMED_TOTAL.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let Some(inner) = descriptor.inner.get(..inner_len) else {
        WG_UNCOVERED_MALFORMED_TOTAL.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let Some((protocol, rel_l4_offset, payload_offset)) =
        crate::afxdp::frame::parse_inner_protocol_and_offsets(inner, inner_family)
    else {
        WG_UNCOVERED_MALFORMED_TOTAL.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    crate::afxdp::logical_ingress::build_logical_ingress_ethernet_packet(
        forwarding,
        &crate::afxdp::logical_ingress::LogicalIngressParams {
            inner_packet: inner,
            inner_family,
            inner_eth_proto,
            protocol,
            rel_l4_offset,
            payload_offset,
            logical_ifindex: endpoint.logical_ifindex,
            outer_ecn: descriptor.outer_ecn,
            ecn_illegal_drops: &crate::afxdp::gre::WG_DECAP_ECN_ILLEGAL_DROPS,
            meta_flags: crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG,
            rx_queue_index,
            config_generation: descriptor.config_generation,
            fib_generation: descriptor.fib_generation,
        },
    )
}

/// Steer a flow hash to one live worker's queue. `BTreeMap` iteration is
/// key-sorted, so the choice is deterministic for a stable set; an empty
/// table (no workers) yields `None` and the caller takes the zero-worker
/// fallback. Returns the owning worker_id alongside the queue for
/// provenance in counters/exceptions.
pub(in crate::afxdp) fn steer_uncovered_queue(
    table: &BTreeMap<u32, Arc<WgUncoveredIngressQueue>>,
    hash: u64,
) -> Option<(u32, Arc<WgUncoveredIngressQueue>)> {
    if table.is_empty() {
        return None;
    }
    let idx = (hash % table.len() as u64) as usize;
    table
        .iter()
        .nth(idx)
        .map(|(id, queue)| (*id, queue.clone()))
}

/// The worker-side injected batch: one drain's descriptors plus the consume
/// cursor. Cursor-consumed so a multi-binding worker processes the batch
/// exactly once no matter how many bindings poll per tick; cleared (not
/// reallocated) after each pass.
pub(in crate::afxdp) struct WgUncoveredInjectedBatch {
    items: Vec<WgUncoveredBatchItem>,
    cursor: usize,
}

impl WgUncoveredInjectedBatch {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            items: Vec::with_capacity(WG_UNCOVERED_DRAIN_BUDGET),
            cursor: 0,
        }
    }

    pub(in crate::afxdp) fn drain_from(&mut self, queue: &WgUncoveredIngressQueue) -> usize {
        self.clear();
        let (mut wg_tmp, mut ts_tmp) = (Vec::new(), Vec::new());
        let wg_n = queue.drain_into(&mut wg_tmp, WG_UNCOVERED_DRAIN_BUDGET);
        self.items.extend(wg_tmp.into_iter().map(WgUncoveredBatchItem::WireGuard));
        let rem = WG_UNCOVERED_DRAIN_BUDGET.saturating_sub(wg_n);
        let ts_n = if rem > 0 { queue.drain_tailscale_derp_into(&mut ts_tmp, rem) } else { 0 };
        self.items.extend(ts_tmp.into_iter().map(WgUncoveredBatchItem::TailscaleDerp));
        wg_n + ts_n
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn push_drained(&mut self, desc: WgUncoveredDescriptor) {
        self.items.push(WgUncoveredBatchItem::WireGuard(desc));
    }

    pub(in crate::afxdp) fn next(&mut self) -> Option<WgUncoveredBatchItem> {
        if self.cursor >= self.items.len() {
            return None;
        }
        let desc = self.items.get_mut(self.cursor).map(|slot| {
            std::mem::replace(
                slot,
                WgUncoveredBatchItem::WireGuard(WgUncoveredDescriptor {
                    tunnel_endpoint_id: 0,
                    logical_ifindex: 0,
                    tunnel_name: String::new(),
                    inner: Vec::new(),
                    outer_ecn: None,
                    config_generation: 0,
                    fib_generation: 0,
                }),
            )
        });
        if desc.is_some() {
            self.cursor += 1;
        }
        desc
    }

    pub(in crate::afxdp) fn is_empty(&self) -> bool {
        self.cursor >= self.items.len()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn remaining(&self) -> usize {
        self.items.len().saturating_sub(self.cursor)
    }

    pub(in crate::afxdp) fn clear(&mut self) {
        self.items.clear();
        self.cursor = 0;
    }
}

impl Default for WgUncoveredInjectedBatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_descriptor(id: u16) -> WgUncoveredDescriptor {
        WgUncoveredDescriptor {
            tunnel_endpoint_id: id,
            logical_ifindex: 400,
            tunnel_name: "wg0".to_string(),
            inner: vec![0x45, 0, 0, 20],
            outer_ecn: Some(0),
            config_generation: 7,
            fib_generation: 9,
        }
    }

    #[test]
    fn enqueue_until_full_then_refuse_10597() {
        let queue = WgUncoveredIngressQueue::new();
        for id in 0..WG_UNCOVERED_QUEUE_DEPTH as u16 {
            assert!(queue.try_enqueue(test_descriptor(id)).is_ok());
        }
        assert_eq!(queue.len(), WG_UNCOVERED_QUEUE_DEPTH);
        let refused = queue.try_enqueue(test_descriptor(999)).expect_err("full");
        assert!(
            matches!(&refused, Refused::Full(d) if d.tunnel_endpoint_id == 999),
            "full refusal must report Refused::Full and hand descriptor back, got {refused:?}"
        );
        assert_eq!(queue.len(), WG_UNCOVERED_QUEUE_DEPTH);
    }

    #[test]
    fn drain_bounded_fifo_10597() {
        let queue = WgUncoveredIngressQueue::new();
        for id in 0..10u16 {
            queue.try_enqueue(test_descriptor(id)).unwrap();
        }
        let mut batch = Vec::new();
        assert_eq!(queue.drain_into(&mut batch, 4), 4);
        assert_eq!(queue.len(), 6);
        let ids: Vec<u16> = batch.iter().map(|d| d.tunnel_endpoint_id).collect();
        assert_eq!(ids, vec![0, 1, 2, 3], "FIFO order");
        // Budget larger than the backlog drains all.
        let mut rest = Vec::new();
        assert_eq!(queue.drain_into(&mut rest, WG_UNCOVERED_DRAIN_BUDGET), 6);
        assert_eq!(queue.len(), 0);
    }

    #[test]
    fn close_and_drain_orphans_backlog_and_refuses_late_10597() {
        let queue = WgUncoveredIngressQueue::new();
        queue.try_enqueue(test_descriptor(1)).unwrap();
        queue.try_enqueue(test_descriptor(2)).unwrap();
        let orphans = queue.close_and_drain();
        assert_eq!(orphans.len(), 2);
        assert!(queue.is_closed());
        assert!(matches!(
            queue.try_enqueue(test_descriptor(3)),
            Err(Refused::Closed(_))
        ));
        assert!(queue.close_and_drain().is_empty());
    }

    #[test]
    fn steering_stable_and_spread_10597() {
        let table: BTreeMap<u32, Arc<WgUncoveredIngressQueue>> = [
            (0, Arc::new(WgUncoveredIngressQueue::new())),
            (1, Arc::new(WgUncoveredIngressQueue::new())),
            (2, Arc::new(WgUncoveredIngressQueue::new())),
        ]
        .into_iter()
        .collect();
        // Same inner => same worker, every time (per-flow order).
        let inner = [
            0x45u8, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 80, 1, 187,
        ];
        let hash = wg_uncovered_flow_hash(&inner);
        let first = steer_uncovered_queue(&table, hash).unwrap().0;
        for _ in 0..8 {
            assert_eq!(
                steer_uncovered_queue(&table, wg_uncovered_flow_hash(&inner))
                    .unwrap()
                    .0,
                first
            );
        }
        // Distinct flows spread across more than one worker.
        let mut owners = std::collections::BTreeSet::new();
        for i in 0u8..24 {
            let mut flow = inner.to_vec();
            flow[15] = i;
            owners.insert(
                steer_uncovered_queue(&table, wg_uncovered_flow_hash(&flow))
                    .unwrap()
                    .0,
            );
        }
        assert!(owners.len() > 1, "hash must spread, got {owners:?}");
        // Empty table => no consumer: the caller must fail closed.
        assert!(steer_uncovered_queue(&BTreeMap::new(), hash).is_none());
    }

    fn valid_inner_v4(ecn: u8) -> Vec<u8> {
        let mut inner = vec![0u8; 40];
        let total_len = inner.len() as u16;
        inner[0] = 0x45;
        inner[1] = ecn & 0x03;
        inner[2..4].copy_from_slice(&total_len.to_be_bytes());
        inner[8] = 64;
        inner[9] = 6;
        inner[12..16].copy_from_slice(&[10, 123, 0, 2]);
        inner[16..20].copy_from_slice(&[10, 123, 0, 1]);
        inner[20..22].copy_from_slice(&12345u16.to_be_bytes());
        inner[22..24].copy_from_slice(&80u16.to_be_bytes());
        inner[32] = 0x50;
        inner
    }

    fn attached_descriptor(outer_ecn: Option<u8>, inner: Vec<u8>) -> WgUncoveredDescriptor {
        WgUncoveredDescriptor {
            tunnel_endpoint_id: 1,
            logical_ifindex: 400,
            tunnel_name: "wg0".to_string(),
            inner,
            outer_ecn,
            config_generation: 7,
            fib_generation: 9,
        }
    }

    #[test]
    fn injected_entry_builds_post_decap_frame_and_meta_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
        );
        let validation = crate::afxdp::ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        };
        let (frame, meta) = build_injected_packet(
            &attached_descriptor(Some(0), valid_inner_v4(0b10)),
            &forwarding,
            validation,
            3,
        )
        .expect("attached WG plaintext must build a worker frame");
        assert_eq!(frame.len(), 54, "Ethernet header plus inner IPv4");
        assert_eq!(meta.l3_offset, 14);
        assert_eq!(meta.pkt_len as usize, frame.len());
        assert_eq!(frame[14], 0x45, "the worker entry receives inner L3");
    }

    #[test]
    fn injected_entry_applies_rfc6040_ecn_once_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
        );
        let validation = crate::afxdp::ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        };
        let (frame, _) = build_injected_packet(
            &attached_descriptor(Some(0b11), valid_inner_v4(0b10)),
            &forwarding,
            validation,
            3,
        )
        .expect("ECT inner plus outer CE is a legal RFC 6040 upgrade");
        assert_eq!(frame[15] & 0x03, 0b11, "outer CE upgrades inner to CE");
    }

    #[test]
    fn injected_entry_rejects_attachment_or_generation_rotation_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
        );
        let validation = crate::afxdp::ValidationState {
            snapshot_installed: true,
            config_generation: 8,
            fib_generation: 9,
            neighbor_generation: 0,
        };
        assert!(
            build_injected_packet(
                &attached_descriptor(None, valid_inner_v4(0)),
                &forwarding,
                validation,
                3,
            )
            .is_none(),
            "rotation generation must fence a queued descriptor"
        );
        let mut detached = attached_descriptor(None, valid_inner_v4(0));
        detached.tunnel_name = "wg1".to_string();
        let current = crate::afxdp::ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        };
        assert!(
            build_injected_packet(&detached, &forwarding, current, 3).is_none(),
            "attachment-name drift must fence a queued descriptor"
        );
    }

    #[test]
    fn injected_batch_consumes_exactly_once_10597() {
        let mut batch = WgUncoveredInjectedBatch::new();
        assert!(batch.is_empty());
        batch.push_drained(test_descriptor(1));
        batch.push_drained(test_descriptor(2));
        assert_eq!(batch.remaining(), 2);
        let wg_id = |item: WgUncoveredBatchItem| match item {
            WgUncoveredBatchItem::WireGuard(d) => d.tunnel_endpoint_id,
            WgUncoveredBatchItem::TailscaleDerp(_) => panic!("unexpected tailscale derp item"),
        };
        assert_eq!(wg_id(batch.next().unwrap()), 1);
        assert!(!batch.is_empty());
        assert_eq!(wg_id(batch.next().unwrap()), 2);
        assert!(batch.is_empty());
        assert!(batch.next().is_none());
        batch.clear();
        assert!(batch.is_empty());
        assert_eq!(batch.remaining(), 0);
    }
    // #10597 traversal helpers + cells: drive one control-thread WG
    // plaintext record through the REAL worker pipeline
    // (`build_injected_packet` + `txn_run_descriptor_with_injected`) and
    // observe the #10409 delivery channel — the same bytes the wgN TUN
    // write would carry.
    fn wg_uncovered_host_snapshot(default_policy: &str) -> crate::afxdp::ConfigSnapshot {
        let mut snapshot = crate::afxdp::test_fixtures::wg_outer_mtu_snapshot();
        snapshot.default_policy = default_policy.to_string();
        snapshot.policies.clear();
        // The WG fixture zones carry no host-inbound stanza, which is
        // default-deny (#3405). Admit ping on the ingress (sfmix) zone so
        // the traversal cells reach policy/delivery; the deny cell below
        // deliberately omits this.
        for zone in snapshot.zones.iter_mut().filter(|z| z.name == "sfmix") {
            zone.host_inbound_configured = true;
            zone.host_inbound_system_services = vec!["ping".to_string()];
        }
        snapshot
    }

    fn wg_inner_icmp_echo(src: [u8; 4], dst: [u8; 4], ecn: u8) -> Vec<u8> {
        let mut packet = vec![
            0x45,
            ecn & 0x03,
            0x00,
            0x24,
            0x00,
            0x01,
            0x00,
            0x00,
            64,
            crate::ip_proto::PROTO_ICMP,
            0x00,
            0x00,
            src[0],
            src[1],
            src[2],
            src[3],
            dst[0],
            dst[1],
            dst[2],
            dst[3],
        ];
        let ip_sum = crate::afxdp::frame::checksum16(&packet[0..20]);
        packet[10] = (ip_sum >> 8) as u8;
        packet[11] = ip_sum as u8;
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        icmp.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33]);
        let icmp_sum = crate::afxdp::frame::checksum16(&icmp);
        icmp[2] = (icmp_sum >> 8) as u8;
        icmp[3] = icmp_sum as u8;
        packet.extend_from_slice(&icmp);
        packet
    }
    fn wg_v4_scoped_junos_host_snapshot() -> crate::afxdp::ConfigSnapshot {
        let mut snapshot = wg_uncovered_host_snapshot("permit");
        // Mirror production's v3 SourceLiterals shape: a v4 prefix must stay
        // family-scoped when the policy engine sees a mapped-v6 source.
        snapshot.policies = vec![
            crate::PolicyRuleSnapshot {
                name: "host-v4-deny".to_string(),
                from_zone: "sfmix".to_string(),
                to_zone: "junos-host".to_string(),
                source_literals: vec!["10.123.0.0/25".to_string()],
                destination_literals: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                application_terms: Vec::new(),
                action: "deny".to_string(),
                ..Default::default()
            },
            crate::PolicyRuleSnapshot {
                name: "host-permit".to_string(),
                from_zone: "sfmix".to_string(),
                to_zone: "junos-host".to_string(),
                source_literals: vec!["any".to_string()],
                destination_literals: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                application_terms: Vec::new(),
                action: "permit".to_string(),
                ..Default::default()
            },
        ];
        snapshot
            .interfaces
            .iter_mut()
            .find(|interface| interface.ifindex == 400)
            .expect("WG fixture interface")
            .addresses
            .push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "2001:db8::1/64".to_string(), scope: 0, ..Default::default() });
        snapshot.tunnel_endpoints[0].wg_peers[0]
            .wg_allowed_ips
            .push("::ffff:10.123.0.0/120".to_string());
        snapshot
    }

    fn wg_inner_icmp_echo_v6(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr) -> Vec<u8> {
        let mut packet = vec![0u8; 48];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&8u16.to_be_bytes());
        packet[6] = crate::ip_proto::PROTO_ICMPV6;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        packet[40..48].copy_from_slice(&[128, 0, 0, 0, 0x12, 0x34, 0, 1]);
        crate::afxdp::test_fixtures::stamp_icmpv6_checksum(&mut packet, 0, 40, 48);
        packet
    }

    // Returns (mapped-drop count, local deliveries, policy denies, delivered,
    // session count) after driving one WG plaintext descriptor through poll.
    fn run_injected_scoped_junos_host(inner: Vec<u8>) -> (u64, u64, u64, bool, usize) {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &wg_v4_scoped_junos_host_snapshot(),
        );
        let ha_state = crate::afxdp::tests_support::txn_ha_state();
        let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 6, 0);
        let mut sessions = crate::session::SessionTable::new();
        let injected = build_injected_packet(
            &wg_uncovered_icmp_descriptor(inner, None),
            &forwarding,
            wg_injected_validation(),
            0,
        )
        .expect("attached WG plaintext must build a worker frame");
        assert_ne!(
            injected.1.meta_flags & crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG,
            0,
            "worker-injected WG plaintext has fabricated Ethernet L2, so reject replies must be suppressed"
        );
        let (deliveries, rx) = wg_deliveries(400);
        let (batch, dbg) = crate::afxdp::tests_support::txn_run_descriptor_with_injected(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            injected,
            &deliveries,
        );
        (
            batch.v4_mapped_ipv6_dropped,
            dbg.local,
            dbg.policy_deny,
            rx.try_recv().is_ok(),
            sessions.len(),
        )
    }


    fn wg_uncovered_icmp_descriptor(
        inner: Vec<u8>,
        outer_ecn: Option<u8>,
    ) -> WgUncoveredDescriptor {
        WgUncoveredDescriptor {
            tunnel_endpoint_id: 1,
            logical_ifindex: 400,
            tunnel_name: "wg0".to_string(),
            inner,
            outer_ecn,
            config_generation: 7,
            fib_generation: 9,
        }
    }

    fn wg_deliveries(
        ifindex: i32,
    ) -> (
        Arc<arc_swap::ArcSwap<BTreeMap<i32, crate::afxdp::tunnel::LocalTunnelDelivery>>>,
        std::sync::mpsc::Receiver<Vec<u8>>,
    ) {
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        let wake = Arc::new(crate::afxdp::tunnel::TunnelWake::new().expect("eventfd"));
        let mut map = BTreeMap::new();
        map.insert(
            ifindex,
            crate::afxdp::tunnel::LocalTunnelDelivery { tx, wake },
        );
        (Arc::new(arc_swap::ArcSwap::from_pointee(map)), rx)
    }

    fn wg_injected_validation() -> crate::afxdp::ValidationState {
        crate::afxdp::ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        }
    }

    #[test]
    fn injected_permit_delivers_inner_via_delivery_map_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &wg_uncovered_host_snapshot("permit"),
        );
        let ha_state = crate::afxdp::tests_support::txn_ha_state();
        let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 6, 0);
        let mut sessions = crate::session::SessionTable::new();
        // ECT inner + outer CE: the traversal must carry the exactly-once
        // RFC 6040 upgrade all the way to the TUN-bound bytes.
        let inner = wg_inner_icmp_echo([10, 123, 0, 2], [10, 123, 0, 1], 0b10);
        let injected = build_injected_packet(
            &wg_uncovered_icmp_descriptor(inner, Some(0b11)),
            &forwarding,
            wg_injected_validation(),
            0,
        )
        .expect("attached WG plaintext must build a worker frame");
        let (deliveries, rx) = wg_deliveries(400);
        let (_batch, dbg) = crate::afxdp::tests_support::txn_run_descriptor_with_injected(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            injected,
            &deliveries,
        );
        assert_eq!(dbg.local, 1, "host-bound record must take LocalDelivery");
        assert_eq!(dbg.policy_deny, 0, "permit snapshot must not deny");
        let delivered = rx
            .try_recv()
            .expect("inner must reach the wg0 delivery channel");
        assert_eq!(
            delivered[0] >> 4,
            4,
            "TUN-bound payload starts with the IP nibble (IFF_NO_PI)"
        );
        assert_eq!(
            delivered[12..20].to_vec(),
            vec![10, 123, 0, 2, 10, 123, 0, 1],
            "addrs survive the control->worker->map round trip"
        );
        assert_eq!(
            delivered[1] & 0x03,
            0b11,
            "outer CE upgrades the delivered inner to CE"
        );
        assert!(rx.try_recv().is_err(), "exactly one delivery per record");
    }

    #[test]
    fn injected_deny_drops_without_delivery_10597() {
        // No ping admit: the bare fixture zone is host-inbound default-deny.
        let mut denied = crate::afxdp::test_fixtures::wg_outer_mtu_snapshot();
        denied.default_policy = "deny".to_string();
        denied.policies.clear();
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&denied);
        let ha_state = crate::afxdp::tests_support::txn_ha_state();
        let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 6, 0);
        let mut sessions = crate::session::SessionTable::new();
        let nonlocal_before = WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed);
        let inner = wg_inner_icmp_echo([10, 123, 0, 2], [10, 123, 0, 1], 0);
        let injected = build_injected_packet(
            &wg_uncovered_icmp_descriptor(inner, None),
            &forwarding,
            wg_injected_validation(),
            0,
        )
        .expect("attached WG plaintext must build a worker frame");
        let (deliveries, rx) = wg_deliveries(400);
        let (_batch, dbg) = crate::afxdp::tests_support::txn_run_descriptor_with_injected(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            injected,
            &deliveries,
        );
        assert_eq!(
            dbg.local, 1,
            "host-bound record takes the LocalDelivery arm"
        );
        assert_eq!(
            dbg.host_inbound_deny, 1,
            "unconfigured-zone host-inbound must deny the echo"
        );
        assert_eq!(
            dbg.policy_deny, 0,
            "host-inbound denies before policy is judged"
        );
        assert!(
            rx.try_recv().is_err(),
            "denied record must never reach the delivery map"
        );
        assert_eq!(
            sessions.len(),
            0,
            "denied record must not install a session"
        );
        assert_eq!(
            WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed) - nonlocal_before,
            0,
            "resolved local: G5 must not pre-drop what host-inbound denies"
        );
    }

    #[test]
    fn injected_junos_host_deny_drops_without_delivery_10597() {
        // Host-inbound admits (ping), but a to-zone junos-host deny policy
        // adjudicates after it (Junos order, #3019): the record must drop
        // with policy_deny, proving the pipeline's policy stage judges
        // control-thread plaintext.
        let mut snapshot = wg_uncovered_host_snapshot("permit");
        snapshot.policies.push(crate::PolicyRuleSnapshot {
            name: "host-deny".to_string(),
            from_zone: "sfmix".to_string(),
            to_zone: "junos-host".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "deny".to_string(),
            ..Default::default()
        });
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snapshot);
        let ha_state = crate::afxdp::tests_support::txn_ha_state();
        let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 6, 0);
        let mut sessions = crate::session::SessionTable::new();
        let inner = wg_inner_icmp_echo([10, 123, 0, 2], [10, 123, 0, 1], 0);
        let injected = build_injected_packet(
            &wg_uncovered_icmp_descriptor(inner, None),
            &forwarding,
            wg_injected_validation(),
            0,
        )
        .expect("attached WG plaintext must build a worker frame");
        let (deliveries, rx) = wg_deliveries(400);
        let (_batch, dbg) = crate::afxdp::tests_support::txn_run_descriptor_with_injected(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            injected,
            &deliveries,
        );
        assert_eq!(
            dbg.local, 1,
            "host-bound record takes the LocalDelivery arm"
        );
        assert_eq!(
            dbg.policy_deny, 1,
            "junos-host deny must adjudicate-deny the host-bound record"
        );
        assert!(
            rx.try_recv().is_err(),
            "policy-denied record must never reach the delivery map"
        );
        assert_eq!(
            sessions.len(),
            0,
            "policy-denied record must not install a session"
        );
    }
    #[test]
    fn injected_v4_source_deny_remains_a_junos_host_control_11350() {
        let (drops, local, denied, delivered, sessions) =
            run_injected_scoped_junos_host(wg_inner_icmp_echo(
                [10, 123, 0, 2],
                [10, 123, 0, 1],
                0,
            ));
        assert_eq!(drops, 0);
        assert_eq!(local, 1);
        assert_eq!(denied, 1, "native IPv4 source must match the v4 deny");
        assert!(!delivered, "v4-denied plaintext must not reach the tunnel");
        assert_eq!(sessions, 0);
    }

    #[test]
    fn injected_v4_permit_control_still_delivers_11350() {
        let (drops, local, denied, delivered, _) =
            run_injected_scoped_junos_host(wg_inner_icmp_echo(
                [10, 123, 0, 130],
                [10, 123, 0, 1],
                0,
            ));
        assert_eq!(drops, 0);
        assert_eq!(local, 1);
        assert_eq!(denied, 0);
        assert!(delivered, "the native IPv4 permit control must deliver");
    }

    #[test]
    fn injected_mapped_v6_source_drops_before_junos_host_11350() {
        let (drops, local, denied, delivered, sessions) = run_injected_scoped_junos_host(
            wg_inner_icmp_echo_v6(
                "::ffff:10.123.0.2".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ),
        );
        assert_eq!(
            drops, 1,
            "mapped-v6 WG plaintext must hit the ingress identity gate"
        );
        assert_eq!(local, 0, "the gate must precede host-inbound and junos-host");
        assert_eq!(denied, 0, "the gate must precede the v4-scoped policy");
        assert!(!delivered, "dropped mapped-v6 plaintext must not reach the tunnel");
        assert_eq!(sessions, 0);
    }


    #[test]
    fn injected_frame_recycles_tx_pool_exactly_once_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &wg_uncovered_host_snapshot("permit"),
        );
        let ha_state = crate::afxdp::tests_support::txn_ha_state();
        let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 6, 0);
        let mut sessions = crate::session::SessionTable::new();
        let free_before = binding.tx_pipeline.free_tx_frames.len();
        let head = *binding
            .tx_pipeline
            .free_tx_frames
            .front()
            .expect("seeded TX pool");
        let inner = wg_inner_icmp_echo([10, 123, 0, 2], [10, 123, 0, 1], 0);
        let injected = build_injected_packet(
            &wg_uncovered_icmp_descriptor(inner, None),
            &forwarding,
            wg_injected_validation(),
            0,
        )
        .expect("attached WG plaintext must build a worker frame");
        let (deliveries, rx) = wg_deliveries(400);
        crate::afxdp::tests_support::txn_run_descriptor_with_injected(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            injected,
            &deliveries,
        );
        assert!(rx.try_recv().is_ok(), "UMEM cell still delivers");
        assert_eq!(
            binding.tx_pipeline.free_tx_frames.len(),
            free_before,
            "pop+recycle nets zero: no leak, no double-recycle"
        );
        assert!(
            binding.tx_pipeline.free_tx_frames.contains(&head),
            "the injected frame returns to the free pool, not the fill ring"
        );
    }

    #[test]
    fn injected_nonlocal_transit_drops_without_delivery_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &wg_uncovered_host_snapshot("permit"),
        );
        let ha_state = crate::afxdp::tests_support::txn_ha_state();
        let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 6, 0);
        let mut sessions = crate::session::SessionTable::new();
        let nonlocal_before = WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed);
        // 203.0.113.7 routes via reth0.80: transit under the worker FIB.
        let inner = wg_inner_icmp_echo([10, 123, 0, 2], [203, 0, 113, 7], 0);
        let injected = build_injected_packet(
            &wg_uncovered_icmp_descriptor(inner, None),
            &forwarding,
            wg_injected_validation(),
            0,
        )
        .expect("attached WG plaintext must build a worker frame");
        let (deliveries, rx) = wg_deliveries(400);
        let (_batch, dbg) = crate::afxdp::tests_support::txn_run_descriptor_with_injected(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            injected,
            &deliveries,
        );
        assert_eq!(
            WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed) - nonlocal_before,
            1,
            "transit-resolving record must fence as nonlocal"
        );
        assert!(
            rx.try_recv().is_err(),
            "nonlocal record must never reach the delivery map"
        );
        assert_eq!(
            sessions.len(),
            0,
            "nonlocal record must not install a session"
        );
        assert_eq!(
            dbg.policy_deny, 0,
            "nonlocal drops before policy adjudication"
        );
    }

    #[test]
    fn injected_other_interface_local_passes_g5_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &wg_uncovered_host_snapshot("permit"),
        );
        let ha_state = crate::afxdp::tests_support::txn_ha_state();
        let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 6, 0);
        let mut sessions = crate::session::SessionTable::new();
        let nonlocal_before = WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed);
        // 172.16.80.8 is reth0.80's primary: local on another interface.
        let inner = wg_inner_icmp_echo([10, 123, 0, 2], [172, 16, 80, 8], 0);
        let injected = build_injected_packet(
            &wg_uncovered_icmp_descriptor(inner, None),
            &forwarding,
            wg_injected_validation(),
            0,
        )
        .expect("attached WG plaintext must build a worker frame");
        let (deliveries, rx) = wg_deliveries(400);
        crate::afxdp::tests_support::txn_run_descriptor_with_injected(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            injected,
            &deliveries,
        );
        assert_eq!(
            WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed) - nonlocal_before,
            0,
            "another interface's local addr must pass the G5 fence"
        );
        assert!(
            rx.try_recv().is_err(),
            "no wg0-map entry for ifindex 12: must not deliver on the WG channel"
        );
    }
    #[test]
    fn injected_entry_rejects_attachment_triple_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
        );
        let stale_before = WG_UNCOVERED_STALE_TOTAL.load(Ordering::Relaxed);
        // Unknown endpoint id: no attachment to revalidate against.
        let mut unknown = attached_descriptor(None, valid_inner_v4(0));
        unknown.tunnel_endpoint_id = 999;
        assert!(
            build_injected_packet(&unknown, &forwarding, wg_injected_validation(), 3).is_none(),
            "missing endpoint must fence a queued descriptor"
        );
        // Mode drift: the endpoint row is no longer WireGuard.
        let mut gre_mode = forwarding.clone();
        gre_mode
            .tunnel_endpoints
            .get_mut(&1)
            .expect("wg endpoint")
            .mode = "gre".to_string();
        gre_mode
            .tunnel_endpoints
            .get_mut(&1)
            .expect("wg endpoint")
            .kind = TunnelKind::Gre;
        assert!(
            build_injected_packet(
                &attached_descriptor(None, valid_inner_v4(0)),
                &gre_mode,
                wg_injected_validation(),
                3
            )
            .is_none(),
            "mode drift must fence a queued descriptor"
        );
        // Logical-ifindex drift: the row no longer owns the named unit.
        let mut drifted = forwarding.clone();
        drifted
            .tunnel_endpoints
            .get_mut(&1)
            .expect("wg endpoint")
            .logical_ifindex = 401;
        assert!(
            build_injected_packet(
                &attached_descriptor(None, valid_inner_v4(0)),
                &drifted,
                wg_injected_validation(),
                3
            )
            .is_none(),
            "logical-ifindex drift must fence a queued descriptor"
        );
        assert_eq!(
            WG_UNCOVERED_STALE_TOTAL.load(Ordering::Relaxed) - stale_before,
            3,
            "each attachment fence arm counts STALE exactly once"
        );
    }

    #[test]
    fn injected_entry_counts_malformed_apart_from_stale_10597() {
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &crate::afxdp::test_fixtures::wg_outer_mtu_snapshot(),
        );
        let stale_before = WG_UNCOVERED_STALE_TOTAL.load(Ordering::Relaxed);
        let malformed_before = WG_UNCOVERED_MALFORMED_TOTAL.load(Ordering::Relaxed);
        // Bad IP version nibble.
        let mut bad_nibble = valid_inner_v4(0);
        bad_nibble[0] = 0x50;
        assert!(
            build_injected_packet(
                &attached_descriptor(None, bad_nibble),
                &forwarding,
                wg_injected_validation(),
                3
            )
            .is_none(),
            "bad nibble must reject before any policy/session work"
        );
        // Truncated inner: passes the nibble, fails trim/parse.
        assert!(
            build_injected_packet(
                &attached_descriptor(None, vec![0x45, 0, 0, 20]),
                &forwarding,
                wg_injected_validation(),
                3
            )
            .is_none(),
            "short inner must reject before any policy/session work"
        );
        assert_eq!(
            WG_UNCOVERED_MALFORMED_TOTAL.load(Ordering::Relaxed) - malformed_before,
            2,
            "each malformed inner counts MALFORMED exactly once"
        );
        assert_eq!(
            WG_UNCOVERED_STALE_TOTAL.load(Ordering::Relaxed) - stale_before,
            0,
            "malformed inners must not pollute the fence counter"
        );
    }

    #[test]
    fn enqueue_refuses_under_lock_contention_10597() {
        let queue = WgUncoveredIngressQueue::new();
        let held = queue.lock_for_test();
        let refused = queue
            .try_enqueue(test_descriptor(1))
            .expect_err("contended try_lock must refuse, never block");
        assert!(
            matches!(&refused, Refused::Busy(d) if d.tunnel_endpoint_id == 1),
            "contended refusal must report Refused::Busy and hand descriptor back, got {refused:?}"
        );
        drop(held);
        assert!(
            queue.try_enqueue(test_descriptor(1)).is_ok(),
            "released lock admits"
        );
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn idle_drain_skips_mutex_when_empty_17291() {
        let queue = WgUncoveredIngressQueue::new();
        let _held = queue.lock_for_test();
        let mut batch = vec![test_descriptor(77)];
        assert_eq!(
            queue.drain_into(&mut batch, WG_UNCOVERED_DRAIN_BUDGET),
            0,
            "idle drain must return 0 on atomic gate without taking mutex"
        );
        assert_eq!(
            batch.len(),
            1,
            "append semantics must preserve prior entries in batch"
        );
    }

    #[test]
    fn poisoned_queue_recovers_once_and_admits_17291() {
        let queue = WgUncoveredIngressQueue::new();
        let before = WG_UNCOVERED_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed);
        let panicked = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = queue.lock_for_test();
                panic!("simulated WG uncovered queue panic");
            })
            .join()
        });
        assert!(panicked.is_err());
        assert!(queue.inbox.is_poisoned());
        assert!(queue.try_enqueue(test_descriptor(42)).is_ok());
        assert!(!queue.inbox.is_poisoned());
        assert_eq!(
            WG_UNCOVERED_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed) - before,
            1
        );
        assert!(queue.try_enqueue(test_descriptor(43)).is_ok());
        assert_eq!(
            WG_UNCOVERED_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed) - before,
            1
        );
    }
}

#[cfg(test)]
mod tests_15950_hash {
    use super::*;
    fn v4(frag:u16, first:bool)->Vec<u8>{let mut p=vec![0u8;40]; p[0]=0x45; p[2..4].copy_from_slice(&40u16.to_be_bytes()); if !first { p[6]=((frag>>8)&0x1f) as u8; p[7]=(frag&0xff) as u8; } p[8]=64; p[9]=17; p[12..16].copy_from_slice(&[10,0,0,1]); p[16..20].copy_from_slice(&[10,0,0,2]); p[20..22].copy_from_slice(&1234u16.to_be_bytes()); p[22..24].copy_from_slice(&53u16.to_be_bytes()); if !first { p[20]=0xde; p[21]=0xad; p[22]=0xbe; p[23]=0xef; } p}
    #[test]
    fn fragments_hash_together_15950(){
        let mut other=v4(0,true); other[15]=99; assert_ne!(wg_uncovered_flow_hash(&v4(0,true)), wg_uncovered_flow_hash(&other), "control sanity");
        // first fragment ports differ from tuple-only? compare non-first vs payload-mutated non-first
        let a=v4(185,false); let mut b=v4(185,false); b[20]=1; b[21]=2; b[22]=3; b[23]=4;
        assert_eq!(wg_uncovered_flow_hash(&a), wg_uncovered_flow_hash(&b), "non-first fragments must not hash payload as ports");
        // v6 fragment header
        let mut p=vec![0u8;48]; p[0]=0x60; p[6]=44; p[8..24].copy_from_slice(&[0x20,0x01,0xd,0xb8,0,0,0,0,0,0,0,0,0,0,0,1]); p[24..40].copy_from_slice(&[0x20,0x01,0xd,0xb8,0,0,0,0,0,0,0,0,0,0,0,2]); p[40]=17; p[42..44].copy_from_slice(&((185u16<<3).to_be_bytes())); p[44]=0xde;
        let mut q=p.clone(); q[44]=0x11; q[45]=0x22; q[46]=0x33; q[47]=0x44;
        assert_eq!(wg_uncovered_flow_hash(&p), wg_uncovered_flow_hash(&q), "v6 non-first must not hash payload");
        // first-vs-tail IPv4 affinity
        let first=v4(0,true); // actually unfragmented helper; make fragmented first below
        let mut ff=vec![0u8;40]; ff[0]=0x45; ff[6]=0x20; ff[9]=17; ff[12..16].copy_from_slice(&[10,0,0,1]); ff[16..20].copy_from_slice(&[10,0,0,2]); ff[20..24].copy_from_slice(&[0,53,0,99]);
        assert_eq!(wg_uncovered_flow_hash(&ff), wg_uncovered_flow_hash(&a), "v4 first and tail fragments must steer together");
        // Unfragmented v6 port entropy
        let mut u=vec![0u8;44]; u[0]=0x60; u[6]=17; u[8..24].copy_from_slice(&[0x20,0x01,0xd,0xb8,0,0,0,0,0,0,0,0,0,0,0,1]); u[24..40].copy_from_slice(&[0x20,0x01,0xd,0xb8,0,0,0,0,0,0,0,0,0,0,0,2]); u[40..42].copy_from_slice(&1111u16.to_be_bytes()); u[42..44].copy_from_slice(&53u16.to_be_bytes());
        let mut u2=u.clone(); u2[40..42].copy_from_slice(&2222u16.to_be_bytes());
        assert_ne!(wg_uncovered_flow_hash(&u), wg_uncovered_flow_hash(&u2), "unfragmented v6 must hash ports");
        let _=first;
    }
}
