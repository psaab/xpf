//! PCAP / PCAPNG encoders, protocol/IP filter helpers, and hot-path TX /
//! tunnel-inner capture taps for AF_XDP in-dataplane capture (`#19586`).

use super::{
    CAP_DIR_RX, CAP_DIR_TUNNEL_OUT, CAP_DIR_TX, LINKTYPE_ETHERNET, LINKTYPE_RAW,
};
#[cfg(test)]
use super::{CapturedPacket, direction_label, epb_direction_flags};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Encode a batch of captured packets as standard nanosecond PCAP (`0xA1B23C4D`).
#[cfg(test)]
pub(crate) fn encode_pcap(packets: &[CapturedPacket], snaplen: u32, link_type: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + packets.len() * 128);
    out.extend_from_slice(&0xa1b2_3c4du32.to_le_bytes()); // nanosecond PCAP magic
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&snaplen.to_le_bytes());
    out.extend_from_slice(&link_type.to_le_bytes());
    for pkt in packets {
        out.extend_from_slice(&(pkt.ts_sec as u32).to_le_bytes());
        out.extend_from_slice(&pkt.ts_nsec.to_le_bytes());
        out.extend_from_slice(&(pkt.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(pkt.orig_len as u32).to_le_bytes());
        out.extend_from_slice(&pkt.data);
    }
    out
}

/// Encode a batch of captured packets as standard PCAPNG with nanosecond
/// resolution (`if_tsresol=9`), per-interface IDBs, `epb_flags` direction bits,
/// and human-readable `opt_comment` annotations.
#[cfg(test)]
pub(crate) fn encode_pcapng<F>(packets: &[CapturedPacket], snaplen: u32, mut iface_name: F) -> Vec<u8>
where
    F: FnMut(i32) -> String,
{
    let mut out = Vec::with_capacity(256 + packets.len() * 160);
    write_pcapng_shb(&mut out, "xpf-userspace-dp");

    let mut iface_map: Vec<((i32, u16), u32, String)> = Vec::new();
    for pkt in packets {
        let key = (pkt.ifindex, pkt.link_type);
        let (iface_id, name) = match iface_map.iter().find(|(k, _, _)| *k == key) {
            Some((_, id, name)) => (*id, name.clone()),
            None => {
                let id = iface_map.len() as u32;
                let name = iface_name(pkt.ifindex);
                write_pcapng_idb(&mut out, pkt.link_type, snaplen, &name);
                iface_map.push((key, id, name.clone()));
                (id, name)
            }
        };
        let comment = format!(
            "iface={} dir={} queue={}",
            name,
            direction_label(pkt.direction),
            pkt.queue_id
        );
        write_pcapng_epb(&mut out, iface_id, pkt, &comment);
    }
    out
}

#[cfg(test)]
fn push_pcapng_option(buf: &mut Vec<u8>, code: u16, value: &[u8]) {
    buf.extend_from_slice(&code.to_le_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
    buf.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    buf.extend_from_slice(&[0u8; 4][..pad]);
}

#[cfg(test)]
fn push_pcapng_end_options(buf: &mut Vec<u8>) {
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
}

#[cfg(test)]
fn write_pcapng_block(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
    let total_len = (12 + body.len()) as u32;
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total_len.to_le_bytes());
}

#[cfg(test)]
fn write_pcapng_shb(out: &mut Vec<u8>, user_appl: &str) {
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes()); // Byte-Order Magic
    body.extend_from_slice(&1u16.to_le_bytes()); // Major Version
    body.extend_from_slice(&0u16.to_le_bytes()); // Minor Version
    body.extend_from_slice(&(-1i64).to_le_bytes()); // Section Length (unspecified/streaming)
    if !user_appl.is_empty() {
        push_pcapng_option(&mut body, 4, user_appl.as_bytes());
        push_pcapng_end_options(&mut body);
    }
    write_pcapng_block(out, 0x0a0d_0d0a, &body);
}

#[cfg(test)]
fn write_pcapng_idb(out: &mut Vec<u8>, link_type: u16, snaplen: u32, name: &str) {
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&link_type.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    body.extend_from_slice(&snaplen.to_le_bytes());
    if !name.is_empty() {
        push_pcapng_option(&mut body, 2, name.as_bytes()); // if_name
    }
    push_pcapng_option(&mut body, 9, &[9u8]); // if_tsresol = 10^-9 (nanoseconds)
    push_pcapng_end_options(&mut body);
    write_pcapng_block(out, 0x0000_0001, &body);
}

#[cfg(test)]
fn write_pcapng_epb(out: &mut Vec<u8>, iface_id: u32, pkt: &CapturedPacket, comment: &str) {
    let ts_ns = pkt
        .ts_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(pkt.ts_nsec as u64);
    let ts_high = (ts_ns >> 32) as u32;
    let ts_low = (ts_ns & 0xffff_ffff) as u32;
    let cap_len = pkt.data.len() as u32;
    let orig_len = (pkt.orig_len as u32).max(cap_len);
    let pad = (4 - (pkt.data.len() % 4)) % 4;

    let mut body = Vec::with_capacity(48 + pkt.data.len() + comment.len());
    body.extend_from_slice(&iface_id.to_le_bytes());
    body.extend_from_slice(&ts_high.to_le_bytes());
    body.extend_from_slice(&ts_low.to_le_bytes());
    body.extend_from_slice(&cap_len.to_le_bytes());
    body.extend_from_slice(&orig_len.to_le_bytes());
    body.extend_from_slice(&pkt.data);
    body.extend_from_slice(&[0u8; 4][..pad]);

    let flags = epb_direction_flags(pkt.direction);
    if !comment.is_empty() {
        push_pcapng_option(&mut body, 1, comment.as_bytes()); // opt_comment
    }
    if flags != 0 {
        push_pcapng_option(&mut body, 2, &flags.to_le_bytes()); // epb_flags
    }
    if !comment.is_empty() || flags != 0 {
        push_pcapng_end_options(&mut body);
    }
    write_pcapng_block(out, 0x0000_0006, &body);
}

/// Parse an L4 protocol token (`tcp`, `udp`, `icmp`, `icmpv6`, or numeric `0..=255`).
pub(crate) fn parse_proto_filter(spec: &str) -> Result<(u8, bool), String> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "" | "any" => Ok((0, false)),
        "arp" => Ok((0, true)),
        "icmp" => Ok((1, false)),
        "tcp" => Ok((6, false)),
        "udp" => Ok((17, false)),
        "gre" => Ok((47, false)),
        "esp" => Ok((50, false)),
        "icmpv6" => Ok((58, false)),
        other => other
            .parse::<u8>()
            .map(|p| (p, false))
            .map_err(|_| format!("invalid protocol filter {other:?}")),
    }
}

/// Format an IPv4/IPv6 byte array to string (used by capture/trace callers).
#[allow(dead_code)]
pub(crate) fn format_ip_bytes(family: u8, bytes: &[u8; 16]) -> String {
    if family == libc::AF_INET as u8 {
        Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
    } else if family == libc::AF_INET6 as u8 {
        Ipv6Addr::from(*bytes).to_string()
    } else {
        String::new()
    }
}

/// Hot-path helper for prepared TX UMEM batches (`write.rs`).
/// Single relaxed cache-line-0 load when disarmed; cold path is `#[inline(never)]`.
#[inline]
pub(in crate::afxdp) fn capture_tx_prepared_batch(
    binding: &super::super::worker::BindingWorker,
    inserted: u32,
    now_ns: u64,
) {
    if inserted == 0 {
        return;
    }
    let Some(obs) = binding.telemetry.observability.as_ref() else {
        return;
    };
    if (obs.any_armed_mask() & super::super::stage_profile::OBS_BIT_CAPTURE) == 0 {
        return;
    }
    capture_tx_prepared_batch_cold(obs, binding, inserted, now_ns);
}

#[inline(never)]
fn capture_tx_prepared_batch_cold(
    obs: &super::super::stage_profile::ObservabilityHub,
    binding: &super::super::worker::BindingWorker,
    inserted: u32,
    now_ns: u64,
) {
    let area = binding.umem.area();
    for req in binding
        .scratch
        .scratch_prepared_tx
        .iter()
        .take(inserted as usize)
    {
        if let Some(slice) = area.slice(req.offset as usize, req.len as usize) {
            obs.capture_packet(
                binding.worker_id,
                binding.ifindex,
                binding.queue_id,
                CAP_DIR_TX,
                LINKTYPE_ETHERNET,
                slice,
                now_ns,
            );
        }
    }
}

/// Hot-path helper for local-buffer TX batches (`tx/transmit/mod.rs`).
#[inline]
pub(in crate::afxdp) fn capture_tx_local_batch(
    binding: &super::super::worker::BindingWorker,
    inserted: u32,
    now_ns: u64,
) {
    if inserted == 0 {
        return;
    }
    let Some(obs) = binding.telemetry.observability.as_ref() else {
        return;
    };
    if (obs.any_armed_mask() & super::super::stage_profile::OBS_BIT_CAPTURE) == 0 {
        return;
    }
    capture_tx_local_batch_cold(obs, binding, inserted, now_ns);
}

#[inline(never)]
fn capture_tx_local_batch_cold(
    obs: &super::super::stage_profile::ObservabilityHub,
    binding: &super::super::worker::BindingWorker,
    inserted: u32,
    now_ns: u64,
) {
    for (_, req) in binding
        .scratch
        .scratch_local_tx
        .iter()
        .take(inserted as usize)
    {
        obs.capture_packet(
            binding.worker_id,
            binding.ifindex,
            binding.queue_id,
            CAP_DIR_TX,
            LINKTYPE_ETHERNET,
            &req.bytes,
            now_ns,
        );
    }
}

/// Hot-path helper for CoS exact-local TX UMEM batches (`cos/queue_service/service.rs`).
#[inline]
pub(in crate::afxdp) fn capture_tx_exact_local_batch(
    binding: &super::super::worker::BindingWorker,
    inserted: u32,
    now_ns: u64,
) {
    if inserted == 0 {
        return;
    }
    let Some(obs) = binding.telemetry.observability.as_ref() else {
        return;
    };
    if (obs.any_armed_mask() & super::super::stage_profile::OBS_BIT_CAPTURE) == 0 {
        return;
    }
    capture_tx_exact_local_batch_cold(obs, binding, inserted, now_ns);
}

#[inline(never)]
fn capture_tx_exact_local_batch_cold(
    obs: &super::super::stage_profile::ObservabilityHub,
    binding: &super::super::worker::BindingWorker,
    inserted: u32,
    now_ns: u64,
) {
    let area = binding.umem.area();
    for req in binding
        .scratch
        .scratch_exact_local_tx
        .iter()
        .take(inserted as usize)
    {
        if let Some(slice) = area.slice(req.offset as usize, req.len as usize) {
            obs.capture_packet(
                binding.worker_id,
                binding.ifindex,
                binding.queue_id,
                CAP_DIR_TX,
                LINKTYPE_ETHERNET,
                slice,
                now_ns,
            );
        }
    }
}

/// Hot-path helper for CoS exact-prepared TX UMEM batches (`cos/queue_service/service_prepared.rs`).
#[inline]
pub(in crate::afxdp) fn capture_tx_exact_prepared_batch(
    binding: &super::super::worker::BindingWorker,
    inserted: u32,
    now_ns: u64,
) {
    if inserted == 0 {
        return;
    }
    let Some(obs) = binding.telemetry.observability.as_ref() else {
        return;
    };
    if (obs.any_armed_mask() & super::super::stage_profile::OBS_BIT_CAPTURE) == 0 {
        return;
    }
    capture_tx_exact_prepared_batch_cold(obs, binding, inserted, now_ns);
}

#[inline(never)]
fn capture_tx_exact_prepared_batch_cold(
    obs: &super::super::stage_profile::ObservabilityHub,
    binding: &super::super::worker::BindingWorker,
    inserted: u32,
    now_ns: u64,
) {
    let area = binding.umem.area();
    for req in binding
        .scratch
        .scratch_exact_prepared_tx
        .iter()
        .take(inserted as usize)
    {
        if let Some(slice) = area.slice(req.offset as usize, req.len as usize) {
            obs.capture_packet(
                binding.worker_id,
                binding.ifindex,
                binding.queue_id,
                CAP_DIR_TX,
                LINKTYPE_ETHERNET,
                slice,
                now_ns,
            );
        }
    }
}

/// Hot-path helper for pre-encap tunnel-inner packets (`CAP_DIR_TUNNEL_OUT`, `LINKTYPE_RAW`).
#[inline]
pub(in crate::afxdp) fn capture_tunnel_inner_out(
    binding: &super::super::worker::BindingWorker,
    tunnel_ifindex: i32,
    l3_slice: &[u8],
    now_ns: u64,
) {
    let Some(obs) = binding.telemetry.observability.as_ref() else {
        return;
    };
    if (obs.any_armed_mask() & super::super::stage_profile::OBS_BIT_CAPTURE) == 0
        || l3_slice.is_empty()
    {
        return;
    }
    obs.capture_packet(
        binding.worker_id,
        tunnel_ifindex,
        binding.queue_id,
        CAP_DIR_TUNNEL_OUT,
        LINKTYPE_RAW,
        l3_slice,
        now_ns,
    );
}

/// #19812: armed-only zero-overhead capture tap for IRB/BVI L2->L3 ingress
/// frames (`CAP_DIR_RX`, `LINKTYPE_ETHERNET`, scoped to `irb_ifindex`).
/// Disarmed fast path executes only the inline cache-line-0 `any_armed_mask()`
/// load and predicted-not-taken branch.
#[inline]
pub(in crate::afxdp) fn capture_bvi_in(
    obs: Option<&super::super::stage_profile::ObservabilityHub>,
    worker_id: u32,
    queue_id: u32,
    irb_ifindex: i32,
    eth_frame: &[u8],
    now_ns: u64,
) {
    let Some(obs) = obs else {
        return;
    };
    if (obs.any_armed_mask() & super::super::stage_profile::OBS_BIT_CAPTURE) == 0
        || irb_ifindex <= 0
        || eth_frame.is_empty()
    {
        return;
    }
    capture_bvi_frame_cold(
        obs,
        worker_id,
        queue_id,
        irb_ifindex,
        CAP_DIR_RX,
        eth_frame,
        now_ns,
    );
}

/// #19812: armed-only zero-overhead capture tap for IRB/BVI L3->L2 egress
/// frames (`CAP_DIR_TX`, `LINKTYPE_ETHERNET`, scoped to `irb_ifindex`).
/// Disarmed fast path executes only the inline cache-line-0 `any_armed_mask()`
/// load and predicted-not-taken branch.
#[inline]
pub(in crate::afxdp) fn capture_bvi_out(
    obs: Option<&super::super::stage_profile::ObservabilityHub>,
    worker_id: u32,
    queue_id: u32,
    irb_ifindex: i32,
    eth_frame: &[u8],
    now_ns: u64,
) {
    let Some(obs) = obs else {
        return;
    };
    if (obs.any_armed_mask() & super::super::stage_profile::OBS_BIT_CAPTURE) == 0
        || irb_ifindex <= 0
        || eth_frame.is_empty()
    {
        return;
    }
    capture_bvi_frame_cold(
        obs,
        worker_id,
        queue_id,
        irb_ifindex,
        CAP_DIR_TX,
        eth_frame,
        now_ns,
    );
}

/// Cold path for armed BVI/IRB frame capture: normalizes any outer 802.1Q/802.1ad
/// bridge-member tag away so captured `irb.<unit>` frames carry clean untagged
/// Ethernet framing (`LINKTYPE_ETHERNET`), matching Teraplane BVI capture parity.
#[inline(never)]
fn capture_bvi_frame_cold(
    obs: &super::super::stage_profile::ObservabilityHub,
    worker_id: u32,
    queue_id: u32,
    irb_ifindex: i32,
    direction: u8,
    eth_frame: &[u8],
    now_ns: u64,
) {
    if let Some(untagged) = crate::l2::forward::strip_outer_vlan_for_bvi(eth_frame) {
        obs.capture_packet(
            worker_id,
            irb_ifindex,
            queue_id,
            direction,
            LINKTYPE_ETHERNET,
            &untagged,
            now_ns,
        );
    } else {
        obs.capture_packet(
            worker_id,
            irb_ifindex,
            queue_id,
            direction,
            LINKTYPE_ETHERNET,
            eth_frame,
            now_ns,
        );
    }
}
