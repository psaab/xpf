#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{BPF_F_NO_PREALLOC, xdp_action, xdp_md},
    helpers::r#gen::{
        bpf_get_smp_processor_id, bpf_ktime_get_ns, bpf_xdp_adjust_meta, bpf_xdp_load_bytes,
    },
    macros::{map, xdp},
    maps::{Array, CpuMap, HashMap, PerCpuArray, XskMap},
    programs::XdpContext,
};
use core::{ffi::c_void, mem};

const USERSPACE_META_MAGIC: u32 = 0x4250_5553;
const USERSPACE_META_VERSION: u16 = 4;
const USERSPACE_BINDING_READY: u32 = 1;
const USERSPACE_DEFAULT_HEARTBEAT_TIMEOUT_MS: u32 = 5000;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;
const ETH_P_9100: u16 = 0x9100;
const ETH_P_9200: u16 = 0x9200;
const ETH_P_9300: u16 = 0x9300;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_MPLS_UC: u16 = 0x8847;
const ETH_P_MPLS_MC: u16 = 0x8848;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const AF_MPLS: u8 = 28;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMP: u8 = 1;
const PROTO_GRE: u8 = 47;
const PROTO_ICMPV6: u8 = 58;
const GRE_PROTO_IPV4: u16 = 0x0800;
const GRE_PROTO_IPV6: u16 = 0x86dd;
// The BPF-side symbol names retain FALLBACK for index/map compatibility. The
// Go/operator surface exposes these retained-shim actions as degraded-path
// counters.
const USERSPACE_FALLBACK_REASON_CTRL_DISABLED: u32 = 0;
const USERSPACE_FALLBACK_REASON_PARSE_FAIL: u32 = 1;
const USERSPACE_FALLBACK_REASON_BINDING_MISSING: u32 = 2;
const USERSPACE_FALLBACK_REASON_BINDING_NOT_READY: u32 = 3;
const USERSPACE_FALLBACK_REASON_HEARTBEAT_MISSING: u32 = 4;
const USERSPACE_FALLBACK_REASON_HEARTBEAT_STALE: u32 = 5;
// #17248: reserved degraded-path ABI slot 6 ("icmp" in the Go
// `degradedPathReasonNames` table). This slot is intentionally never emitted;
// the #8258 agreement test pins it so the following indices cannot renumber.
#[allow(dead_code)]
const USERSPACE_FALLBACK_REASON_ICMP: u32 = 6;
const USERSPACE_FALLBACK_REASON_EARLY_FILTER: u32 = 7;
const USERSPACE_FALLBACK_REASON_ADJUST_META: u32 = 8;
const USERSPACE_FALLBACK_REASON_META_BOUNDS: u32 = 9;
const USERSPACE_FALLBACK_REASON_REDIRECT_ERR: u32 = 10;
const USERSPACE_FALLBACK_REASON_INTERFACE_NAT_NO_SESSION: u32 = 11;
// #17248: reserved degraded-path ABI slot 12 ("no_session" in the Go
// `degradedPathReasonNames` table). This slot is intentionally never emitted;
// the #8258 agreement test pins it so the following indices cannot renumber.
#[allow(dead_code)]
const USERSPACE_FALLBACK_REASON_NO_SESSION: u32 = 12;
const USERSPACE_FALLBACK_REASON_STRICT_DROP: u32 = 13;
const USERSPACE_FALLBACK_REASON_PASS_TO_KERNEL: u32 = 14;
const USERSPACE_FALLBACK_REASON_TRANSIT_DROP: u32 = 15;
const USERSPACE_FALLBACK_REASON_QINQ_DROP: u32 = 16;
const USERSPACE_FALLBACK_REASON_STAG_DROP: u32 = 17;
const USERSPACE_FALLBACK_REASON_TAGGED_ONLY_LOCAL_DROP: u32 = 18;
const USERSPACE_FALLBACK_REASON_LAND_DROP: u32 = 19;
const USERSPACE_FALLBACK_REASON_LAND_ALARM: u32 = 20;
const USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP: u32 = 21;
const USERSPACE_FALLBACK_REASON_HOST_SCREEN_ALARM: u32 = 22;
const USERSPACE_FALLBACK_REASON_MAX: u32 = 23;
// #16241: per-arm hit counters for the healthy XDP dispatch, in a
// SEPARATE per-CPU map from the degraded-path reasons above. The
// degraded map's indices are a pinned operator ABI (Go
// `degradedPathReasonNames`, the Rust debug reader, and the
// #8258 agreement test join the two sides by index), so branch hits
// must not be folded into it: a plain-TCP hit-forward is not a
// degraded disposition, and renumbering or inflating that map would
// re-label every operator drop counter. A new disposable map keeps
// the existing ABI byte-identical while giving every dispatch arm a
// hit slot. Per-CPU for the #4113 reason: the outlined
// `incr_branch_stat` RMW is a non-atomic load/add/store, and a
// per-CPU map makes it correct without atomics — the helper always
// writes the executing CPU's own slot, so no queue/CPU affinity or
// "one instance per queue on distinct CPUs" property is required.
// Counting is gated on the TRACE ctrl flag (the `record_trace_packed` precedent):
// with tracing off the hot path pays only the flag test inside the
// one outlined callee, so the instrumentation is not itself a new
// per-packet map cost on the plain-TCP hit-forward it measures.
// LAND_ALARM has no slot here: `land_gate` runs without the ctrl
// word, and its hit is already counted unconditionally by the
// degraded map's `land_alarm` reason.
//
// Semantics: a slot counts the disposition its arm decides, and for
// the four redirect-origin slots (`session_hit_redirect`,
// `session_miss_redirect`, `session_miss_ifnat_redirect`, `redirect`)
// — ONLY those — the decision is counted at the successful XSK
// redirect return, so an attempt that dies in the metadata checks or
// the redirect error arm is counted by `adjust_meta_fail` /
// `meta_bounds_fail` / `redirect_err` instead and never as a forward.
// Every other slot is counted where its arm decides; notably
// `fragment_redirect` is a branch-attempt count: it fires when the
// fragment arm claims the packet for the helper, before the shared
// metadata/redirect tail, so one fragment can legitimately appear
// in `fragment_redirect` plus `redirect` or `fragment_redirect` plus
// `redirect_err`. Summing all 27 slots therefore does NOT yield a
// packet count; only the four origin slots partition successful
// helper redirects. "Successful" means the redirect helper returned
// XDP_REDIRECT; AF_XDP delivery can still fail past that point, and
// no slot claims completed userspace forwarding.
//
// Index order is dispatch order in `try_xdp_userspace` (healthy
// path first, then the ctrl-disabled twin where it has one), so a
// reader can walk the table top-to-bottom against the source. The
// Go mirror is `xdpBranchArmNames` and the Rust debug mirror is
// `XDP_BRANCH_ARM_NAMES`; both are agreement-tested index-for-index
// against these constants.
const USERSPACE_BRANCH_ARM_L2_PARSE_FAIL: u32 = 0;
const USERSPACE_BRANCH_ARM_NON_IP_PASS: u32 = 1;
const USERSPACE_BRANCH_ARM_QINQ_DROP: u32 = 2;
const USERSPACE_BRANCH_ARM_STAG_DROP: u32 = 3;
const USERSPACE_BRANCH_ARM_NON_ADJUDICATED_PASS: u32 = 4;
const USERSPACE_BRANCH_ARM_L3_PARSE_FAIL: u32 = 5;
const USERSPACE_BRANCH_ARM_TAGGED_ONLY_LOCAL_DROP: u32 = 6;
const USERSPACE_BRANCH_ARM_LAND_DROP: u32 = 7;
const USERSPACE_BRANCH_ARM_BINDING_NOT_READY: u32 = 8;
const USERSPACE_BRANCH_ARM_WG_STEER: u32 = 9;
const USERSPACE_BRANCH_ARM_EARLY_FILTER: u32 = 10;
const USERSPACE_BRANCH_ARM_SESSION_HIT_REDIRECT: u32 = 11;
const USERSPACE_BRANCH_ARM_SESSION_HIT_PASS_KERNEL: u32 = 12;
const USERSPACE_BRANCH_ARM_SESSION_MISS_NAT_NDP: u32 = 13;
const USERSPACE_BRANCH_ARM_SESSION_MISS_ICMP_NAT_LOCAL: u32 = 14;
const USERSPACE_BRANCH_ARM_SESSION_MISS_LOCAL: u32 = 15;
const USERSPACE_BRANCH_ARM_SESSION_MISS_IFNAT_KERNEL_TUNNEL: u32 = 16;
const USERSPACE_BRANCH_ARM_SESSION_MISS_IFNAT_REDIRECT: u32 = 17;
const USERSPACE_BRANCH_ARM_SESSION_MISS_REDIRECT: u32 = 18;
const USERSPACE_BRANCH_ARM_GRE_INNER_PASS_KERNEL: u32 = 19;
const USERSPACE_BRANCH_ARM_FRAGMENT_REDIRECT: u32 = 20;
const USERSPACE_BRANCH_ARM_REDIRECT: u32 = 21;
const USERSPACE_BRANCH_ARM_REDIRECT_ERR: u32 = 22;
const USERSPACE_BRANCH_ARM_ADJUST_META_FAIL: u32 = 23;
const USERSPACE_BRANCH_ARM_META_BOUNDS_FAIL: u32 = 24;
const USERSPACE_BRANCH_ARM_CTRL_DISABLED_DROP: u32 = 25;
const USERSPACE_BRANCH_ARM_CTRL_DISABLED_LOCAL: u32 = 26;
const USERSPACE_BRANCH_ARM_SESSION_MISS_PROXY_NDP: u32 = 27;
const USERSPACE_BRANCH_ARM_MAX: u32 = 28;
const USERSPACE_INGRESS_IFACE_FLAG_ADJUDICATED: u8 =
    degraded_ctrl_disabled::INGRESS_IFACE_FLAG_ADJUDICATED;
const USERSPACE_INGRESS_IFACE_FLAG_TAGGED_ONLY: u8 = 2;
/// Bit 3 (#19587): enables stacked IEEE 802.1ad QinQ tag unwrapping into AF_XDP
/// (bit 2 = `INGRESS_IFACE_FLAG_BRIDGE_DOMAIN` from #19575).
const USERSPACE_INGRESS_IFACE_FLAG_QINQ_ENABLED: u8 = 8;
/// Bit 7 in `userspace_ingress_ifaces_fast` marks an entry populated by Go
/// (0x00 = uninitialized, fall back to the `userspace_ingress_ifaces` HashMap).
const USERSPACE_INGRESS_IFACE_FAST_VALID: u8 = 0x80;
/// Fast O(1) array coverage for low ifindexes (4 KiB, L1d-hot). Higher
/// ifindexes fall back seamlessly to the sparse `userspace_ingress_ifaces` HashMap.
const USERSPACE_INGRESS_IFACES_FAST_MAX: u32 = 4096;
const USERSPACE_CTRL_FLAG_CPUMAP: u32 = 1;
const USERSPACE_CTRL_FLAG_TRACE: u32 = 2;
const USERSPACE_CTRL_FLAG_NATIVE_GRE: u32 = 4;
const USERSPACE_CTRL_FLAG_STRICT: u32 = 8;
/// #1432 S2a: set iff at least one WireGuard tunnel is configured. The
/// per-packet WG steering branch is gated on this single flag bit (read
/// from the same `ctrl.flags` word the GRE/STRICT checks already use), so
/// when no WG tunnel exists the branch — including the `wg_listen_port`
/// memory load and the UDP / dst-port / local-destination tests — is
/// skipped entirely. A bare `wg_listen_port != 0` load+compare on every
/// packet measurably nudged the v6 best-effort path into non-zero
/// retransmits at line rate (the v4 path had headroom); gating on the
/// already-loaded flags word restores the true zero-cost-when-absent
/// property.
const USERSPACE_CTRL_FLAG_WG_RX: u32 = 16;
/// #16841: set iff `system internet-options
/// no-ipv6-reject-zero-hop-limit` is configured. When CLEAR (the Junos
/// default) the shim drops a hop-limit-0 IPv6 packet whose destination
/// is firewall-local instead of passing it to the kernel; when set the
/// packet is admitted. Transit destinations never read this bit.
const USERSPACE_CTRL_FLAG_NO_IPV6_REJECT_ZERO_HOP_LIMIT: u32 = 32;
/// Set by Go when `userspace-dp` never publishes `PASS_TO_KERNEL` rows into
/// `userspace_sessions` (multi-zone or routing-domain configs, matching
/// `uses_kernel_local_session_map_entry` in userspace-dp) AND
/// `userspace_local_bloom` has been populated. Enables the fast-transit bypass
/// around the 40-byte-key `userspace_sessions` hash lookup for non-local
/// TCP/UDP traffic when tracing is off.
const USERSPACE_CTRL_FLAG_NO_PASS_TO_KERNEL: u32 = 64;
mod binding_index;
mod degraded_ctrl_disabled;
mod degraded_ndp;
mod early_filter;
mod gre_classify;
mod host_screen;
mod ipv4_key;
mod ipv4_len_gate;
mod ipv6_ext_walk;
mod ipv6_len_gate;
mod kernel_pass;
mod land;
mod local_bloom;
mod tunnel_frag;
mod wg_classify;
use binding_index::{
    BINDING_QUEUES_PER_IFACE, BINDING_SLOT_MAP_MAX_ENTRIES, RawRxQueue, binding_slot,
};
use gre_classify::{
    InnerSessionAction, OuterDestinationLocal, USERSPACE_SESSION_ACTION_PASS_TO_KERNEL,
    degraded_general_local_pass_applies, gre_inner_fragment_or_length_rejected, gre_inner_land,
    native_gre_fragment_stays_on_helper, native_gre_inner_pass_steers_to_kernel_typed,
    wg_degraded_fragment_excluded, wg_fragment_stays_on_helper,
};
use ipv4_key::ipv4_map_key;
use ipv4_len_gate::{ipv4_declared_len_covers_header, ipv4_declared_read_end};
use ipv6_ext_walk::{
    EH_CLASS_TERMINAL, FragHdr, MAX_EXT_HDRS, PROTO_FRAGMENT_NO_L4, eh_class, eh_class_table,
    read_bytes,
};
use ipv6_len_gate::{ipv6_declared_end, ipv6_udp_first_payload_byte_in_datagram};
use land::{LandDisposition, is_land, land_disposition};
use tunnel_frag::{
    degraded_interface_nat_esp_passes_to_kernel, interface_nat_tunnel_passes_to_kernel,
};
use wg_classify::{
    WG_STEERED_PORT_SET_MAX, wg_port_is_steered, wg_record_is_transport_data,
    wg_steer_to_kernel_on_port_match, wg_worker_claims_record,
};
// MAX_INTERFACES is threaded in from bpf/headers/xpf_common.h via the
// pkg/dataplane/build-userspace-xdp.sh wrapper, which does
// `export MAX_INTERFACES=$(awk ... xpf_common.h)` before `cargo build`.
// This ties the aya Array size to the C-side tx_ports DEVMAP cap so
// the two constants cannot drift (see issue #814).
const MAX_INTERFACES: u32 = match u32::from_str_radix(env!("MAX_INTERFACES"), 10) {
    Ok(v) => v,
    Err(_) => panic!("MAX_INTERFACES env var must be a u32 decimal literal"),
};
const BINDING_ARRAY_MAX_ENTRIES: u32 = MAX_INTERFACES * BINDING_QUEUES_PER_IFACE;
const USERSPACE_TRACE_STAGE_RECEIVED: u32 = 1;
const USERSPACE_TRACE_STAGE_BINDING_MISSING: u32 = 2;
const USERSPACE_TRACE_STAGE_BINDING_NOT_READY: u32 = 3;
const USERSPACE_TRACE_STAGE_HEARTBEAT_MISSING: u32 = 4;
const USERSPACE_TRACE_STAGE_HEARTBEAT_STALE: u32 = 5;
// #17248: reserved trace-stage ABI slot 6; keep its number without emitting it.
#[allow(dead_code)]
const USERSPACE_TRACE_STAGE_ICMP_FALLBACK: u32 = 6;
const USERSPACE_TRACE_STAGE_EARLY_FILTER: u32 = 7;
const USERSPACE_TRACE_STAGE_INTERFACE_NAT_LOCAL: u32 = 8;
const USERSPACE_TRACE_STAGE_LOCAL_DESTINATION: u32 = 9;
const USERSPACE_TRACE_STAGE_REDIRECT: u32 = 10;
const USERSPACE_TRACE_STAGE_REDIRECT_ERR: u32 = 11;
// #17248: reserved trace-stage ABI slot 12; keep its number without emitting it.
#[allow(dead_code)]
const USERSPACE_TRACE_STAGE_NO_SESSION: u32 = 12;

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct UserspaceCtrl {
    enabled: u32,
    metadata_version: u32,
    workers: u32,
    queue_count: u32,
    flags: u32,
    // #9587: steered WireGuard listen-port SET. `wg_port_count` valid
    // entries in `wg_ports` below (0 = no WG tunnel, the WG_RX gate stays
    // off); the tail is zero-filled by the Go programmer and zero never
    // matches. Occupies the former `wg_listen_port` scalar slot plus 16
    // bytes; the Go mirror declares the fields in the same order
    // (TestUserspaceCtrlLayoutMatchesShim9587 pins both sides).
    wg_port_count: u32,
    wg_ports: [u16; WG_STEERED_PORT_SET_MAX],
    // #18603: dormant ABI slots (offsets 40..52). Generation stamping moved to
    // the helper-owned `userspace_ctrl_gen` map; kept here so `UserspaceCtrl`
    // stays 56 bytes for hitless N-1 <-> N upgrades.
    config_generation: u64,
    fib_generation: u32,
    heartbeat_timeout_ms: u32,
}

// #9587: the ctrl value grows 40 -> 56 with the set. The Go
// `userspaceCtrlValue` mirror, the pinned-map ValueSize (40 -> 56) and the
// loader fixtures move together; this assertion fails the BUILD on drift.
const _: [(); 56] = [(); mem::size_of::<UserspaceCtrl>()];

// #18603: helper-only generation stamp row. Separated from `UserspaceCtrl` so
// the helper updates its published generation unconditionally without a Go
// grant or 56-byte RMW race, and on its own cache line away from Go's periodic
// `userspace_ctrl` writes.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct UserspaceCtrlGen {
    config_generation: u64,
    fib_generation: u32,
    reserved: u32,
}

const _: [(); 16] = [(); mem::size_of::<UserspaceCtrlGen>()];
const _: [(); 0] = [(); mem::offset_of!(UserspaceCtrlGen, config_generation)];
const _: [(); 8] = [(); mem::offset_of!(UserspaceCtrlGen, fib_generation)];

#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceDpMeta {
    magic: u32,
    version: u16,
    length: u16,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    ingress_vlan_id: u16,
    ingress_pcp: u8,
    ingress_vlan_present: u8,
    ingress_zone: u16,
    routing_table: u32,
    l3_offset: u16,
    l4_offset: u16,
    payload_offset: u16,
    pkt_len: u16,
    addr_family: u8,
    protocol: u8,
    tcp_flags: u8,
    meta_flags: u8,
    dscp: u8,
    dscp_rewrite: u8,
    // #16007: 1 when `tcp_flags` is UNKNOWN (tiny first fragment whose
    // declared datagram ends before the flags byte); 0 = flags proven.
    tcp_flags_unknown: u8,
    reserved: u8,
    flow_src_port: u16,
    flow_dst_port: u16,
    flow_src_addr: [u8; 16],
    flow_dst_addr: [u8; 16],
    config_generation: u64,
    fib_generation: u32,
    reserved2: u32,
}

const _: [(); 96] = [(); mem::size_of::<UserspaceDpMeta>()];
// #7464: the two facts #5192's accepted-residual decision RESTS on, neither of
// which anything asserted. Both are compile-time only and emit no code, so the
// tracked userspace_xdp_bpfel.o is unchanged.
//
// 1. The zero-copy path's alignment argument depends on this. The store site
//    calls `bpf_xdp_adjust_meta` with a negative
//    `meta_len = size_of::<UserspaceDpMeta>()`, so `data_meta = data - 96`, and
//    the whole "the UB is unreachable on the zero-copy fast path because that
//    path is in fact aligned" argument requires that offset to PRESERVE
//    8-alignment.
//
//    The size assertion above happens to imply it today. The implication was
//    nowhere stated, so growing the struct to 100 bytes and updating that
//    assertion to 100 — an ordinary, reviewable edit — would silently move the
//    UB from a generic-XDP portability concern onto the PRIMARY forwarding
//    path, with nothing failing. A check that fails to a value
//    indistinguishable from healthy.
const _: () = assert!(mem::size_of::<UserspaceDpMeta>() % 8 == 0);
// 2. The accepted residual is scoped to an 8-byte alignment demand, which comes
//    from `config_generation: u64`. The layout block pins the size and six
//    offsets and NO alignment, so a future field raising the demand past 8 would
//    widen the residual on every path with no signal. This is the assertion the
//    prior analysis noted was missing and did not add.
const _: () = assert!(mem::align_of::<UserspaceDpMeta>() == 8);
const _: [(); 18] = [(); mem::offset_of!(UserspaceDpMeta, ingress_pcp)];
const _: [(); 19] = [(); mem::offset_of!(UserspaceDpMeta, ingress_vlan_present)];
const _: [(); 20] = [(); mem::offset_of!(UserspaceDpMeta, ingress_zone)];
const _: [(); 24] = [(); mem::offset_of!(UserspaceDpMeta, routing_table)];
const _: [(); 36] = [(); mem::offset_of!(UserspaceDpMeta, addr_family)];
const _: [(); 40] = [(); mem::offset_of!(UserspaceDpMeta, dscp)];
const _: [(); 80] = [(); mem::offset_of!(UserspaceDpMeta, config_generation)];

#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceBindingValue {
    slot: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceLocalV4Key {
    domain: u32,
    addr: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceLocalV6Key {
    domain: u32,
    addr: [u8; 16],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceInterfaceNatV4Key {
    domain: u32,
    addr: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceInterfaceNatV6Key {
    domain: u32,
    addr: [u8; 16],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceProxyNdpV6Key {
    domain: u32,
    addr: [u8; 16],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceWgIngressZoneKey {
    ifindex: u32,
    vlan_id: u16,
    reserved: u16,
}

// #14842: (ifindex, wire VLAN) ingress-domain key. vlan_id is the frame's
// VID when a tag is present, else the untagged sentinel 0xffff — the same
// convention as UserspaceWgIngressZoneKey's untagged key in wg_zone_admission.
#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceIngressDomainKey {
    ifindex: u32,
    vlan_id: u16,
    reserved: u16,
}

const USERSPACE_INGRESS_DOMAIN_UNTAGGED_VLAN_ID: u16 = u16::MAX;

// Explicit tail bytes keep the u32-aligned key's map encoding deterministic.

#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceWgAdmissionKey {
    zone_id: u32,
    port: u16,
    addr_family: u8,
    pad: [u8; 3],
    addr: [u8; 16],
    reserved: [u8; 2],
}
const _: [(); 8] = [(); mem::size_of::<UserspaceWgIngressZoneKey>()];
const _: [(); 8] = [(); mem::size_of::<UserspaceIngressDomainKey>()];
const _: [(); 28] = [(); mem::size_of::<UserspaceWgAdmissionKey>()];

#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceLocalBloom {
    words: [u64; local_bloom::LOCAL_BLOOM_WORDS],
    populated: u64,
}
const _: [(); 40] = [(); mem::size_of::<UserspaceLocalBloom>()];

#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceSessionKey {
    addr_family: u8,
    protocol: u8,
    pad: u16,
    src_port: u16,
    dst_port: u16,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UserspaceTraceValue {
    seq: u64,
    stage: u32,
    reason: u32,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    selected_queue: u32,
    slot: u32,
    vlan_id: u16,
    addr_family: u8,
    protocol: u8,
    tcp_flags: u8,
    flow_src_port: u16,
    flow_dst_port: u16,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    proto: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct VlanHdr {
    tci: u16,
    encapsulated_proto: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Ipv6Hdr {
    version_priority: u8,
    flow_lbl: [u8; 3],
    payload_len: u16,
    nexthdr: u8,
    hop_limit: u8,
    saddr: [u8; 16],
    daddr: [u8; 16],
}

#[repr(C)]
struct ShimFacts {
    magic: u32,
    version: u32,
    max_ext_hdrs: u32,
    frag_hdr_size: u32,
    eh_classes: [u8; 256],
}

// Deliberately NOT in `.rodata`: cilium/ebpf surfaces `.rodata*` sections
// as internal MAPS, so the facts would be created in the kernel on every
// load and would have to be added to the retained-collection allowlist.
// These are BUILD-TIME metadata read out of the ELF by `make generate`;
// the BPF programs never touch them. A section the loader does not
// recognise keeps them out of the collection entirely — zero runtime
// cost, no map, no allowlist entry.
#[unsafe(link_section = ".xpf_shim_facts")]
#[unsafe(no_mangle)]
#[used]
static XPF_SHIM_FACTS: ShimFacts = ShimFacts {
    magic: 0x5850_4646,
    version: 1,
    max_ext_hdrs: MAX_EXT_HDRS as u32,
    frag_hdr_size: mem::size_of::<FragHdr>() as u32,
    eh_classes: eh_class_table(),
};

#[map(name = "userspace_ctrl")]
static USERSPACE_CTRL: Array<UserspaceCtrl> = Array::with_max_entries(1, 0);

// #18603: single-writer (Rust helper) generation stamp, read only on
// redirected packets inside `write_userspace_meta`.
#[map(name = "userspace_ctrl_gen")]
static USERSPACE_CTRL_GEN: Array<UserspaceCtrlGen> = Array::with_max_entries(1, 0);

// Array indexed by (ifindex * BINDING_QUEUES_PER_IFACE + queue_id).
// Go manager populates entries; unoccupied entries have flags=0.
#[map(name = "userspace_bindings")]
static USERSPACE_BINDINGS: Array<UserspaceBindingValue> =
    Array::with_max_entries(BINDING_ARRAY_MAX_ENTRIES, 0);

// Keyed on kernel ifindex which can exceed MAX_INTERFACES on long-lived
// VMs (incus/k8s ifindex grows monotonically). HashMap tolerates sparse
// keys so updates never hit E2BIG regardless of ifindex magnitude. The
// max_entries is bumped to MAX_INTERFACES to keep a single knob on the
// ifindex axis across every dataplane map (see issue #814). Go sets the
// ADJUDICATED bit on every live ingress row and the TAGGED_ONLY bit when VID 0
// has no configured VLAN identity, so the shim can reject local delivery before
// the kernel host-inbound path.
#[map(name = "userspace_ingress_ifaces")]
static USERSPACE_INGRESS_IFACES: HashMap<u32, u8> = HashMap::with_max_entries(MAX_INTERFACES, 0);
#[map(name = "userspace_ingress_ifaces_fast")]
static USERSPACE_INGRESS_IFACES_FAST: Array<u8> =
    Array::with_max_entries(USERSPACE_INGRESS_IFACES_FAST_MAX, 0);
#[map(name = "userspace_local_bloom")]
static USERSPACE_LOCAL_BLOOM: Array<UserspaceLocalBloom> = Array::with_max_entries(1, 0);
#[map(name = "userspace_ingress_domains_vlan")]
static USERSPACE_INGRESS_DOMAINS: HashMap<UserspaceIngressDomainKey, u32> =
    HashMap::with_max_entries(8192, 0);

// XDP must resolve the physical arrival interface and VLAN to one validated
// security zone before it claims an outer WireGuard transport record.
#[map(name = "userspace_wg_ingress_zones")]
static USERSPACE_WG_INGRESS_ZONES: HashMap<UserspaceWgIngressZoneKey, u32> =
    HashMap::with_max_entries(65_536, 0);

// #15789/#20319: per-ingress-zone LAND screen disposition (see `land`). Keyed
// by the StableZoneID zone id resolved from `userspace_wg_ingress_zones`; the
// value is a LAND_SCREEN_* byte. An unresolved zone (absent/0 in
// `userspace_wg_ingress_zones`) fails closed to DROP regardless of this map.
// For a resolved zone (zone_id != 0), an absent row defaults to byte 0
// (`LAND_SCREEN_PASS`, matching an unscreened / LAND-off zone).
#[map(name = "userspace_land_screen")]
static USERSPACE_LAND_SCREEN: HashMap<u32, u8> = HashMap::with_max_entries(65536, 0);

// #16009: per-ingress-zone host malformed-packet screen bitmask (see
// `host_screen`). Keyed by the same StableZoneID as `userspace_land_screen`.
// A present row (even 0) marks worker screen state active for fail-closed
// extractor errors; bits 0..=8 independently enable the 9 stateless malformed
// checks and bit 9 enables profile-wide alarm-without-drop.
#[map(name = "userspace_host_screen")]
static USERSPACE_HOST_SCREEN: HashMap<u32, u16> = HashMap::with_max_entries(65536, 0);

// Entries exist only for unique local-address owners and WG ports served by
// that same zone. Zone 0 and missing keys both fail closed.
#[map(name = "userspace_wg_zone_admission")]
static USERSPACE_WG_ZONE_ADMISSION: HashMap<UserspaceWgAdmissionKey, u8> =
    HashMap::with_max_entries(131_072, 0);

#[map(name = "userspace_heartbeat")]
static USERSPACE_HEARTBEAT: Array<u64> = Array::with_max_entries(BINDING_SLOT_MAP_MAX_ENTRIES, 0);

#[map(name = "userspace_xsk_map")]
static USERSPACE_XSK_MAP: XskMap = XskMap::with_max_entries(BINDING_SLOT_MAP_MAX_ENTRIES, 0);

#[map(name = "userspace_local_v4_domain")]
static USERSPACE_LOCAL_V4: HashMap<UserspaceLocalV4Key, u8> = HashMap::with_max_entries(8192, 0);
#[map(name = "userspace_local_v6_domain")]
static USERSPACE_LOCAL_V6: HashMap<UserspaceLocalV6Key, u8> = HashMap::with_max_entries(8192, 0);

#[map(name = "userspace_interface_nat_v4_domain")]
static USERSPACE_INTERFACE_NAT_V4: HashMap<UserspaceInterfaceNatV4Key, u8> = HashMap::with_max_entries(8192, 0);

#[map(name = "userspace_interface_nat_v6_domain")]
static USERSPACE_INTERFACE_NAT_V6: HashMap<UserspaceInterfaceNatV6Key, u8> =
    HashMap::with_max_entries(8192, 0);

// #16660: v6 proxy-NDP targets (configured `proxy-arp`/`proxy-ndp` IPv6
// addresses, keyed by routing domain). The kernel's pneigh entry for each
// sits on the configured interface's netdev, so an on-link unicast NS to
// one must XDP_PASS on its ingress netdev (see degraded_ndp). IPv6-only:
// IPv4 proxy-ARP has the userspace responder (#8621); there is no v4 arm.
#[map(name = "userspace_proxy_ndp_v6_domain")]
static USERSPACE_PROXY_NDP_V6: HashMap<UserspaceProxyNdpV6Key, u8> =
    HashMap::with_max_entries(8192, 0);

// #13931: a worker may contribute four distinct rows per session (the live
// tuple and up to three NAT wire/canonical tuples). The binding planner caps
// workers at 16; size for every worker's session ceiling.
const USERSPACE_SESSIONS_MAX_ENTRIES: u32 = 16 * 131072 * 4;
#[map(name = "userspace_sessions")]
static USERSPACE_SESSIONS: HashMap<UserspaceSessionKey, u8> =
    HashMap::with_max_entries(USERSPACE_SESSIONS_MAX_ENTRIES, BPF_F_NO_PREALLOC);

const USERSPACE_SESSION_ACTION_REDIRECT: u8 = 1;
// PASS_TO_KERNEL's action value is shared with the GRE classifier.

// Pinned-map compatibility exception: Go still reads this map name during
// mixed-version upgrades, but status/docs expose it as degraded_path_counters.
//
// #4113 (F13): PerCpuArray, NOT a shared Array. Native XDP runs one program
// instance per RX queue on distinct CPUs concurrently (loss cluster VFs = 6
// RX queues -> 6 CPUs). `incr_fallback_stat` does a non-atomic load/add/store
// RMW; on a shared Array two CPUs taking the same fallback branch in the same
// window both read v, compute v+1, store v+1 -> one increment LOST. A per-CPU
// array makes each increment CPU-local, so the non-atomic RMW is correct
// (matching the #45 per-CPU-counter lineage the retired eBPF pipeline used).
// The Go/helper readers SUM across CPUs (readDegradedPathStatsLocked,
// read_degraded_path_stats).
#[map(name = "userspace_fallback_stats")]
static USERSPACE_FALLBACK_STATS: PerCpuArray<u64> =
    PerCpuArray::with_max_entries(USERSPACE_FALLBACK_REASON_MAX, 0);

// #16241: per-arm dispatch hit counters (see the USERSPACE_BRANCH_ARM_*
// constants). Disposable like the degraded map: pinned so they survive
// a daemon restart, reset only on an intended shape change.
#[map(name = "userspace_branch_stats")]
static USERSPACE_BRANCH_STATS: PerCpuArray<u64> =
    PerCpuArray::with_max_entries(USERSPACE_BRANCH_ARM_MAX, 0);

// #8249: a per-CPU scratch slot that LAUNDERS the IPv6 non-first-fragment
// sighting out of the extension-header walk's exit state.
//
// WHY A MAP AND NOT A FIELD. Reading a SECOND value out of the walk defeats
// the verifier's state merging at the loop exit: exit states that previously
// merged on equal `protocol` now differ in the fragment flag and cannot. That
// cost is multiplied by every stateful thing downstream, and it is why four
// consumption channels were rejected at the 1,000,000-insn cap. A map read is
// opaque to the verifier, so `protocol` depends on an unknown value instead of
// on the walk's exit state. Measured: consuming the flag directly REJECTS at
// 1,000,001; laundered it costs +298,128 and verifies.
//
// PER-CPU is required, not a preference. Native XDP runs one program instance
// per RX queue on distinct CPUs concurrently; a shared array would let one
// CPU's fragment flag decide another CPU's packet.
#[map(name = "userspace_v6frag_scratch")]
static USERSPACE_V6FRAG_SCRATCH: PerCpuArray<u8> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "userspace_trace")]
static USERSPACE_TRACE: HashMap<u32, UserspaceTraceValue> = HashMap::with_max_entries(1024, 0);

#[map(name = "userspace_cpumap")]
static USERSPACE_CPUMAP: CpuMap = CpuMap::with_max_entries(256, 0);

#[xdp]
pub fn xdp_userspace_prog(ctx: XdpContext) -> u32 {
    let Some(ctrl) = USERSPACE_CTRL.get(0) else {
        return xdp_action::XDP_DROP;
    };
    if ctrl.enabled == 0 || ctrl.metadata_version != USERSPACE_META_VERSION as u32 {
        return match degraded_ctrl_disabled_action(&ctx, ctrl) {
            Ok(ret) => ret,
            Err(_) => xdp_action::XDP_DROP,
        };
    }
    match try_xdp_userspace(&ctx, ctrl) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_DROP,
    }
}

#[derive(Clone, Copy)]
struct CtrlSnapshot<'a> {
    raw: &'a UserspaceCtrl,
    flags: u32,
}

impl<'a> CtrlSnapshot<'a> {
    /// Snapshot `ctrl.flags` exactly once via a volatile load so every
    /// downstream decision in the packet pass (UDP WG payload peek, WG steer,
    /// trace/branch gating, fast-transit bypass, degraded/GRE paths) observes
    /// one consistent flag word without map-memory reloads or TOCTOU double-fetches.
    #[inline(always)]
    fn load(raw: &'a UserspaceCtrl) -> Self {
        Self {
            raw,
            flags: unsafe { core::ptr::read_volatile(&raw.flags) },
        }
    }
}

// #14851: keep the entry body in its own subprogram. Without this,
// outlining the helpers below lets LLVM merge this body back into
// `xdp_userspace_prog`, and the #8249 stack guard's entry-plus-deepest
// model then double-counts it against the GRE-inner subprogram.
#[inline(never)]
fn try_xdp_userspace(ctx: &XdpContext, ctrl_map: &UserspaceCtrl) -> Result<u32, i64> {
    let ctrl = CtrlSnapshot::load(ctrl_map);

    let data = ctx.data();
    let data_end = ctx.data_end();
    let Some((mut eth_proto, mut vlan_id, mut vlan_pcp, mut vlan_present, outer_stag, mut l3_offset)) =
        parse_l2(data, data_end)
    else {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_L2_PARSE_FAIL);
        return Ok(cpumap_or_pass(ctrl));
    };
    // #5173: this statement is pinned token-for-token by the parity tests, and
    // the name it binds is bounded twice over there — to exactly one `let`
    // binding, and to a fixed total number of mentions anywhere in the crate.
    let (ingress_ifindex, ingress_iface_flags) = userspace_ingress_metadata(ctx);
    let bridge_port = early_filter::bridge_domain_port_steers_to_userspace(ingress_iface_flags);

    // #19587: on interfaces explicitly configured with IEEE 802.1ad QinQ units
    // (`USERSPACE_INGRESS_IFACE_FLAG_QINQ_ENABLED`), unwrap the inner C-TAG
    // (0x8100) so stacked double-tagged frames steer into AF_XDP with
    // `l3_offset = 22` and outer VID in metadata, while non-QinQ interfaces
    // and single S-TAG / triple-tagged frames remain fail-closed (#9888/#10655).
    let mut inner_qinq = false;
    if (ingress_iface_flags & USERSPACE_INGRESS_IFACE_FLAG_QINQ_ENABLED) != 0 {
        if let Some((next_proto, next_vid, next_pcp, next_present, next_l3)) =
            parse_qinq_second_tag(data, data_end, eth_proto, vlan_id, vlan_pcp, vlan_present, l3_offset)
        {
            eth_proto = next_proto;
            vlan_id = next_vid;
            vlan_pcp = next_pcp;
            vlan_present = next_present;
            l3_offset = next_l3;
            inner_qinq = true;
        }
    }

    if eth_proto != ETH_P_IP
        && eth_proto != ETH_P_IPV6
        && eth_proto != ETH_P_MPLS_UC
        && eth_proto != ETH_P_MPLS_MC
    {
        // #19575: on bridge-domain member ports (ADJUDICATED | BRIDGE_DOMAIN),
        // ARP, non-IP L2, and QinQ/802.1ad frames steer into AF_XDP rather
        // than taking XDP_PASS/XDP_DROP so userspace L2 switching & IRB handle
        // them natively. Non-BD ports keep the exact existing behavior below.
        if !bridge_port {
            if is_vlan_tpid(eth_proto) {
                incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_QINQ_DROP);
                return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_QINQ_DROP);
            }
            if outer_stag && !inner_qinq {
                incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_STAG_DROP);
                return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_STAG_DROP);
            }
            incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_NON_IP_PASS);
            return Ok(pass_non_ip_l2_direct());
        }
    }

    // Non-adjudicated interface gate:
    // Any interface without `USERSPACE_INGRESS_IFACE_FLAG_ADJUDICATED` set in
    // `userspace_ingress_ifaces` is owned by the kernel datapath (management,
    // out-of-band, or unconfigured devices) and must return through
    // `cpumap_or_pass` rather than being parsed or redirected to AF_XDP.
    //
    // Note on ordering:
    // - On non-bridge ports, non-IP frames (ARP, LLDP, EAPOL) already took the
    //   direct `XDP_PASS` arm above so they never contend with cpumap steering
    //   or L3 parsing.
    // - On bridge-domain member ports (`ADJUDICATED | BRIDGE_DOMAIN`), non-IP
    //   and QinQ frames fall through into AF_XDP below so userspace L2 FDB
    //   switching, BUM flooding, L2 ACLs, and IRB/BVI ARP/NDP termination
    //   handle them natively in userspace without kernel bridge bounce.
    // - Because `bridge_port` requires `ADJUDICATED`, the non-adjudicated check
    //   below never intercepts a bridge-domain member port.
    if ingress_iface_flags & USERSPACE_INGRESS_IFACE_FLAG_ADJUDICATED == 0 {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_NON_ADJUDICATED_PASS);
        return Ok(cpumap_or_pass(ctrl));
    }

    if !bridge_port && outer_stag && !inner_qinq {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_STAG_DROP);
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_STAG_DROP);
    }

    let parsed = match eth_proto {
        ETH_P_IP if !outer_stag || inner_qinq => parse_ipv4(
            data,
            data_end,
            vlan_id,
            vlan_pcp,
            vlan_present,
            l3_offset,
            ctrl.flags,
        ),
        ETH_P_IPV6 if !outer_stag || inner_qinq => parse_ipv6(
            data,
            data_end,
            vlan_id,
            vlan_pcp,
            vlan_present,
            l3_offset,
            ctrl.flags,
        ),
        ETH_P_MPLS_UC | ETH_P_MPLS_MC if !outer_stag || inner_qinq => Some(parse_mpls(
            eth_proto,
            vlan_id,
            vlan_pcp,
            vlan_present,
            l3_offset,
        )),
        _ if bridge_port => Some(ParsedPacket::l2_only(
            vlan_id,
            vlan_pcp,
            vlan_present,
            l3_offset,
        )),
        // Unreachable by construction — the guard above already returned for
        // every other ethertype. Kept because `eth_proto` is a bare u16 and the
        // match must be total, and because it names the SAME action the guard
        // takes, so a future edit that weakened the guard would not silently
        // change what a non-IP frame does here. That includes the #9888
        // nested-VLAN drop: without the mirror, weakening the guard would
        // silently re-PASS QinQ frames to the kernel. The #10655 single-S-tag
        // drop is mirrored for the same reason: without it, weakening the
        // guard would silently re-PASS S-tagged L2 to the kernel.
        _ => {
            if is_vlan_tpid(eth_proto) {
                return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_QINQ_DROP);
            }
            if outer_stag {
                return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_STAG_DROP);
            }
            return Ok(pass_non_ip_l2_direct());
        }
    };
    let Some(parsed) = parsed else {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_L3_PARSE_FAIL);
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_PARSE_FAIL);
    };
    let get_ingress_domain = || ingress_domain_for(ingress_ifindex, &parsed);

    if !bridge_port
        && ingress_iface_flags & USERSPACE_INGRESS_IFACE_FLAG_TAGGED_ONLY != 0
        && parsed.vlan_id == 0
    {
        if is_firewall_owned_destination(&parsed, get_ingress_domain()) {
            incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_TAGGED_ONLY_LOCAL_DROP);
            return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_TAGGED_ONLY_LOCAL_DROP);
        }
    }
    if !bridge_port && parsed.addr_family != AF_MPLS && land_gate(&parsed, ingress_ifindex) {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_LAND_DROP);
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_LAND_DROP);
    }
    let native_gre =
        parsed.protocol == PROTO_GRE && (ctrl.flags & USERSPACE_CTRL_FLAG_NATIVE_GRE) != 0;
    // #14645: a fragmented native-GRE outer (head or tail) stays on the XSK
    // path for reassembly; it must not take a kernel-pass arm below.
    let native_gre_fragment = native_gre_fragment_stays_on_helper(
        parsed.protocol,
        parsed.wire_protocol,
        parsed.is_fragment,
        (ctrl.flags & USERSPACE_CTRL_FLAG_NATIVE_GRE) != 0,
    );

    // #5173: wrap the coordinate at the ONE point it leaves the context, so
    // nothing downstream can reduce it — `RawRxQueue` has a private field and no
    // arithmetic impls. The repo-scoped checks in the parity tests pin that this
    // is the only construction site and that its argument is the context field.
    let rx_queue = RawRxQueue::from_ctx_field(unsafe { (*ctx.ctx).rx_queue_index });
    let rx_queue_index = rx_queue.for_trace();
    let selected_queue = rx_queue_index;
    if (ctrl.flags & USERSPACE_CTRL_FLAG_TRACE) != 0 {
        record_trace(
            ctrl.flags,
            ingress_ifindex,
            rx_queue_index,
            selected_queue,
            u32::MAX,
            USERSPACE_TRACE_STAGE_RECEIVED,
            0,
            &parsed,
        );
    }
    // #15854: binding + heartbeat readiness is one outlined
    // subprogram (`binding_ready_slot` below): it resolves the slot,
    // checks the READY flag, reads the heartbeat and applies the
    // timeout, returning the slot packed with a failure code. The
    // four failure arms that used to sit inline here each carried a
    // trace call plus a degraded-local check, and the verifier re-walked
    // the packed trace callee under each calling state. Sharing the call
    // preserves each failure's stage, reason, trace slot (u32::MAX for a
    // missing binding, resolved slot otherwise), and degraded-local
    // pass/drop decision. The current measurement is in
    // pkg/dataplane/userspace_xdp_gate_verdict.json, with hashes in
    // pkg/dataplane/userspace_xdp_manifest.json; regenerate with
    // `make generate-userspace-xdp` (which runs cmd/shimverify).
    let ready = binding_ready_slot(ingress_ifindex, rx_queue, ctrl.raw.heartbeat_timeout_ms);
    let ready_code = (ready >> 32) as u32;
    let ready_slot = ready as u32;
    if ready_code != 0 {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_BINDING_NOT_READY);
        let (stage, reason, trace_slot) = match ready_code {
            2 => (
                USERSPACE_TRACE_STAGE_BINDING_NOT_READY,
                USERSPACE_FALLBACK_REASON_BINDING_NOT_READY,
                ready_slot,
            ),
            3 => (
                USERSPACE_TRACE_STAGE_HEARTBEAT_MISSING,
                USERSPACE_FALLBACK_REASON_HEARTBEAT_MISSING,
                ready_slot,
            ),
            4 => (
                USERSPACE_TRACE_STAGE_HEARTBEAT_STALE,
                USERSPACE_FALLBACK_REASON_HEARTBEAT_STALE,
                ready_slot,
            ),
            _ => (
                USERSPACE_TRACE_STAGE_BINDING_MISSING,
                USERSPACE_FALLBACK_REASON_BINDING_MISSING,
                u32::MAX,
            ),
        };
        record_trace(
            ctrl.flags,
            ingress_ifindex,
            rx_queue_index,
            selected_queue,
            trace_slot,
            stage,
            reason,
            &parsed,
        );
        if !bridge_port
            && is_degraded_local_or_control(
                ctrl,
                data,
                data_end,
                &parsed,
                get_ingress_domain(),
                ingress_ifindex,
            )
        {
            if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP);
            }
            return pass_local_control(ctrl, reason);
        }
        return drop_degraded_transit(ctrl, reason);
    }
    let binding_slot_ready = ready_slot;

    // #19575: bridge-domain member ports skip the L3 kernel-pass / early-filter
    // / session-miss local-delivery gates and steer straight to AF_XDP so
    // userspace L2 switching, BUM flooding (incl. IPv4 broadcast/multicast and
    // IPv6 NDP NS), L2 ACLs, and IRB/BVI termination run natively in userspace.
    let mut redirect_origin = USERSPACE_BRANCH_ARM_MAX;
    if !bridge_port {
    let wg_steer_candidate = (ctrl.flags & USERSPACE_CTRL_FLAG_WG_RX) != 0
        && wg_steer_to_kernel_lazy(ctrl.raw, &parsed, ingress_ifindex);
    // Only packets that would be stolen by the WG steer need an early session
    // lookup. All other packets retain the existing later lookup and avoid extra
    // map work on the early-fallback path.
    let wg_steer_session_action = if !native_gre && wg_steer_candidate {
        live_userspace_session_action(&parsed)
    } else {
        0
    };
    if kernel_pass::wg_steer_passes_to_kernel(
        wg_steer_candidate,
        wg_steer_session_action == USERSPACE_SESSION_ACTION_REDIRECT,
        wg_steer_session_action == USERSPACE_SESSION_ACTION_PASS_TO_KERNEL,
    ) {
        if host_screen_gate(ctx, &parsed, ingress_ifindex) {
            return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP);
        }
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_WG_STEER);
        return Ok(cpumap_or_pass(ctrl));
    }
    // #15102/#19322: keep fragmented UDP addressed to a WG-admitted local
    // listener (head AND tail, after `wg_steer` handles WG handshakes) on
    // the helper so WG outer fragments reassemble before decap (#15102) AND
    // co-hosted non-WG UDP (e.g. IKE/500, DNS/53 on that same listener IP)
    // stays together through the helper's #13926 LocalDelivery FragAssoc
    // rather than splitting head->kernel / tail->helper. Non-WG local
    // addresses (no port-0 sentinel in USERSPACE_WG_ZONE_ADMISSION) leave
    // `wg_fragment = false`, so both head and tail take `local_destination
    // -> cpumap_or_pass` to the kernel. Computed here (immediately before
    // its first use, after readiness and `wg_steer`) and short-circuited on
    // cheap scalar fields so non-fragmented packets never touch the WG maps.
    let wg_fragment = parsed.is_fragment
        && (ctrl.flags & USERSPACE_CTRL_FLAG_WG_RX) != 0
        && parsed.wire_protocol == PROTO_UDP
        && wg_fragment_stays_on_helper(
            parsed.protocol,
            parsed.wire_protocol,
            parsed.is_fragment,
            true,
            wg_zone_admits_packet(&parsed, ingress_ifindex, true),
        );
    if !native_gre_fragment && !wg_fragment && should_fallback_early(&parsed) {
        if host_screen_gate(ctx, &parsed, ingress_ifindex) {
            return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP);
        }
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_EARLY_FILTER);
        record_trace(
            ctrl.flags,
            ingress_ifindex,
            rx_queue_index,
            selected_queue,
            binding_slot_ready,
            USERSPACE_TRACE_STAGE_EARLY_FILTER,
            USERSPACE_FALLBACK_REASON_EARLY_FILTER,
            &parsed,
        );
        return pass_local_control(ctrl, USERSPACE_FALLBACK_REASON_EARLY_FILTER);
    }
    // #10640: NO unconditional ICMPv6 NDP (types 133-137) arm. One used to
    // sit here, handing every RS/RA/NS/NA/Redirect to the kernel on a
    // TYPE-ONLY test with no destination predicate, so NDP addressed to a
    // TRANSIT destination bypassed the userspace policy engine entirely
    // (the kernel forward path plus the armed fence's ingress-name pinhole
    // forwarded it with no zone policy — the same shape #304 closed for
    // ESP and non-native GRE). NDP still reaches the kernel through the
    // destination-qualified arms below: multicast NDP (solicited-node,
    // all-nodes, all-routers) via should_fallback_early's multicast arm
    // above, and unicast NDP to a firewall-local address via the
    // is_local_destination arm of the session-miss path. A remote
    // destination continues to the AF_XDP redirect and is adjudicated by
    // the worker.
    // #16241: the redirect origin the classifying arms fall through
    // with (session hit, plain miss, interface-NAT miss). Carried, not
    // counted, until the XSK redirect actually succeeds: the success
    // arm below counts exactly this origin, so metadata/redirect
    // failures are never reported as forwards. USERSPACE_BRANCH_ARM_MAX
    // is the "no origin claimed" sentinel.
    if !native_gre && !native_gre_fragment && !wg_fragment && parsed.addr_family != AF_MPLS {
        // Fast-transit bypass: when NO_PASS_TO_KERNEL is set (multi-zone or
        // routing-domain configs where userspace-dp never publishes
        // PASS_TO_KERNEL rows) and tracing is off, a non-WG-steer TCP/UDP
        // packet whose destination misses the L1-hot local-address bloom
        // filter has identical fate on session hit or miss (XSK redirect).
        // Skip the 40-byte-key USERSPACE_SESSIONS hash lookup entirely.
        if !fast_transit_bypass_applies(ctrl.flags, &parsed, wg_steer_candidate) {
            let session_action = if wg_steer_candidate {
                wg_steer_session_action
            } else {
                live_userspace_session_action(&parsed)
            };
            match session_action {
                USERSPACE_SESSION_ACTION_REDIRECT => {
                    // #16241: the origin is carried, not counted, here. The
                    // session_hit_redirect SUCCESS counter fires only in the
                    // Ok arm of the XSK redirect below, so an attempt that
                    // dies in the metadata checks or the redirect error arm
                    // is never reported as a forward.
                    redirect_origin = USERSPACE_BRANCH_ARM_SESSION_HIT_REDIRECT;
                    // Session exists and stays on the userspace dataplane.
                }
                USERSPACE_SESSION_ACTION_PASS_TO_KERNEL => {
                    // LOCAL DELIVERY: this is for packets destined to the firewall
                    // itself (management SSH, control plane, etc.). NOT transit.
                    // Safe in strict mode — local delivery must always work.
                    // #15789: no LAND gate here — the profile-gated gate above
                    // (after the tagged-only VID-0 drop) already decided this
                    // packet's LAND disposition for every arm below it,
                    // including this one. A second check here was the dead
                    // code the unconditional shim drop left behind.
                    // #16841: a cached PASS_TO_KERNEL row must not resurrect
                    // a hop-limit-0 local packet the knob rejects.
                    if zero_hop_limit_local_drop_shim(&parsed, ctrl.flags) {
                        return Ok(xdp_action::XDP_DROP);
                    }
                    if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                        return drop_degraded_transit(
                            ctrl,
                            USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP,
                        );
                    }
                    record_trace(
                        ctrl.flags,
                        ingress_ifindex,
                        rx_queue_index,
                        selected_queue,
                        binding_slot_ready,
                        USERSPACE_TRACE_STAGE_LOCAL_DESTINATION,
                        0,
                        &parsed,
                    );
                    incr_fallback_stat(USERSPACE_FALLBACK_REASON_PASS_TO_KERNEL);
                    incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_SESSION_HIT_PASS_KERNEL);
                    return Ok(cpumap_or_pass(ctrl));
                }
                _ => {
                    // Session miss — run full checks for new connections.
                    let ingress_domain = get_ingress_domain();
                    // #15117: on-link NDP (133-137, hop 255) to a NAT external
                    // belongs to the kernel proxy-NDP, not the worker's
                    // destination translation.
                    if parsed.protocol == PROTO_ICMPV6
                        && degraded_ndp::is_nat_external_ndp_control(
                            parsed.icmp_type,
                            parsed.hop_limit,
                            is_interface_nat_destination(&parsed, ingress_domain),
                        )
                    {
                        if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                            return drop_degraded_transit(
                                ctrl,
                                USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP,
                            );
                        }
                        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_SESSION_MISS_NAT_NDP);
                        return Ok(cpumap_or_pass(ctrl));
                    }
                    // #16660: on-link NDP (133-137, hop 255) to a v6 proxy-NDP
                    // target (not an interface address) belongs to the kernel
                    // proxy-NDP on THIS ingress netdev; the worker would
                    // LocalDeliver it into the xpf-usp0 TUN, whose per-device
                    // pneigh lookup misses the WAN entry.
                    if parsed.protocol == PROTO_ICMPV6
                        && degraded_ndp::is_proxy_ndp_ndp_control(
                            parsed.icmp_type,
                            parsed.hop_limit,
                            is_proxy_ndp_destination(&parsed, ingress_domain),
                        )
                    {
                        if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                            return drop_degraded_transit(
                                ctrl,
                                USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP,
                            );
                        }
                        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_SESSION_MISS_PROXY_NDP);
                        return Ok(cpumap_or_pass(ctrl));
                    }
                    if (parsed.protocol == PROTO_ICMP || parsed.protocol == PROTO_ICMPV6)
                        && is_icmp_to_interface_nat_local(&parsed, ingress_domain)
                    {
                        if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                            return drop_degraded_transit(
                                ctrl,
                                USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP,
                            );
                        }
                        record_trace(
                            ctrl.flags,
                            ingress_ifindex,
                            rx_queue_index,
                            selected_queue,
                            binding_slot_ready,
                            USERSPACE_TRACE_STAGE_INTERFACE_NAT_LOCAL,
                            0,
                            &parsed,
                        );
                        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_SESSION_MISS_ICMP_NAT_LOCAL);
                        return Ok(cpumap_or_pass(ctrl));
                    }
                    // #8274 step 3: a WireGuard TRANSPORT-DATA record for a
                    // configured local listener is NOT local delivery any more —
                    // the worker decaps it and adjudicates the inner packet under
                    // the tunnel's logical ingress zone. Everything else that is
                    // locally destined still goes to the kernel exactly as before.
                    //
                    // This is the arm that made step 2 inert: the WireGuard arm
                    // above had already stopped claiming type-4 records, and this
                    // predicate caught them and returned the same
                    // `cpumap_or_pass`. Declining here is what actually moves them
                    // onto the AF_XDP redirect.
                    let local_destination = is_local_destination(&parsed, ingress_domain);
                    let wg_rx_enabled = (ctrl.flags & USERSPACE_CTRL_FLAG_WG_RX) != 0;
                    // #12119: the WG owner map records configured interface
                    // addresses independently of local-delivery NAT exclusions.
                    // A validated exact listener tuple therefore authorizes its
                    // worker claim even when the primary WAN address is routed
                    // through interface_nat_v* instead of userspace_local_v*.
                    let wg_port_admitted = wg_rx_enabled
                        && parsed.protocol == PROTO_UDP
                        && wg_port_is_steered(
                            parsed.flow_dst_port,
                            &ctrl.raw.wg_ports,
                            ctrl.raw.wg_port_count,
                        )
                        && wg_zone_admits_packet(&parsed, ingress_ifindex, false);
                    let wg_worker_claim = wg_worker_claims_record(
                        wg_rx_enabled,
                        wg_port_admitted,
                        parsed.udp_wg_transport_data,
                    );
                    if local_destination && !wg_worker_claim {
                        // #16841: hop-limit-0 IPv6 to a local address is
                        // rejected by default (Junos); the knob admits it.
                        // Drop here instead of passing to the kernel.
                        if zero_hop_limit_local_drop_shim(&parsed, ctrl.flags) {
                            incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_SESSION_MISS_LOCAL);
                            return Ok(xdp_action::XDP_DROP);
                        }
                        if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                            return drop_degraded_transit(
                                ctrl,
                                USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP,
                            );
                        }
                        record_trace(
                            ctrl.flags,
                            ingress_ifindex,
                            rx_queue_index,
                            selected_queue,
                            binding_slot_ready,
                            USERSPACE_TRACE_STAGE_LOCAL_DESTINATION,
                            0,
                            &parsed,
                        );
                        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_SESSION_MISS_LOCAL);
                        return Ok(cpumap_or_pass(ctrl));
                    }
                    // Interface-NAT session miss: redirect to helper (XSK)
                    // so the helper's reverse-NAT repair path can handle
                    // reply packets for SNATed flows (#290).
                    if is_interface_nat_destination(&parsed, ingress_domain) {
                        // #304 kernel arm is keyed by the parsed upper-layer
                        // protocol. #7494 substitutes 255 on non-first fragments,
                        // so retain the wire protocol solely for this disposition
                        // and make ESP / non-native GRE tails follow their
                        // kernel-bound heads. Native GRE is userspace-owned; its
                        // tails and every non-tunnel miss stay on the helper path.
                        if interface_nat_tunnel_passes_to_kernel(
                            parsed.protocol,
                            parsed.wire_protocol,
                            (ctrl.flags & USERSPACE_CTRL_FLAG_NATIVE_GRE) != 0,
                        ) {
                            if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                                return drop_degraded_transit(
                                    ctrl,
                                    USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP,
                                );
                            }
                            incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_SESSION_MISS_IFNAT_KERNEL_TUNNEL);
                            return Ok(cpumap_or_pass(ctrl));
                        }
                        incr_fallback_stat(USERSPACE_FALLBACK_REASON_INTERFACE_NAT_NO_SESSION);
                        redirect_origin = USERSPACE_BRANCH_ARM_SESSION_MISS_IFNAT_REDIRECT;
                    } else {
                        redirect_origin = USERSPACE_BRANCH_ARM_SESSION_MISS_REDIRECT;
                    }
                    // Let all session misses through to the userspace dataplane.
                    // The userspace DP will evaluate policy and either create a
                    // session (new flow) or drop (stale non-SYN TCP / policy deny).
                }
            }
        }
    } else if native_gre_fragment || wg_fragment {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_FRAGMENT_REDIRECT);
        // A fragmented head cannot be inner-classified / decapped; the
        // helper reassembles the whole datagram first (#14645/#15102).
    } else {
        let inner_action = classify_native_gre_inner(data, data_end, &parsed);
        if inner_action == USERSPACE_SESSION_ACTION_PASS_TO_KERNEL
            && native_gre_inner_pass_steers_to_kernel_typed(
                OuterDestinationLocal::from_is_local_destination(is_local_destination(&parsed, get_ingress_domain())),
                InnerSessionAction::from_classifier_action(inner_action),
            )
        {
            if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP);
            }
            record_trace(
                ctrl.flags,
                ingress_ifindex,
                rx_queue_index,
                selected_queue,
                binding_slot_ready,
                USERSPACE_TRACE_STAGE_LOCAL_DESTINATION,
                0,
                &parsed,
            );
            incr_fallback_stat(USERSPACE_FALLBACK_REASON_PASS_TO_KERNEL);
            incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_GRE_INNER_PASS_KERNEL);
            return Ok(cpumap_or_pass(ctrl));
        }
    }
    }
    let meta_len = mem::size_of::<UserspaceDpMeta>() as i32;
    let adjust_rc = unsafe { bpf_xdp_adjust_meta(ctx.ctx as *mut xdp_md, -meta_len) };
    if adjust_rc != 0 {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_ADJUST_META_FAIL);
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_ADJUST_META);
    }

    let meta_ptr = ctx.metadata() as *mut UserspaceDpMeta;
    if (meta_ptr as usize).saturating_add(mem::size_of::<UserspaceDpMeta>()) > ctx.metadata_end() {
        incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_META_BOUNDS_FAIL);
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_META_BOUNDS);
    }

    // #7176 (C179-019) ALIGNMENT: `meta_slot` is formed as
    // `&mut MaybeUninit<UserspaceDpMeta>` (never `&mut UserspaceDpMeta` over
    // uninitialized XDP headroom) and initialized via `MaybeUninit::write`
    // (align_of == 8, from `config_generation: u64`), while the consumer reads
    // the same bytes back with `read_unaligned` and documents that it makes no
    // alignment assumption (userspace-dp/src/afxdp/frame/inspect.rs). The two
    // sides disagree on paper. They do not disagree in practice HERE, and this
    // records why.
    //
    // The invariant this store depends on:
    //     meta_ptr == xdp->data - size_of::<UserspaceDpMeta>()
    //     size_of::<UserspaceDpMeta>() == 96, align_of == 8, 96 % 8 == 0
    //   =>  meta_ptr % 8 == xdp->data % 8
    // So the ONLY variable is whether the driver hands us an 8-aligned
    // `xdp->data`. That is a kernel/driver property, not an xpf one.
    //
    // Measured on the shipped target (mlx5_core VF, AF_XDP native, kernel
    // 7.0.0-rc7+) with a kprobe on bpf_xdp_adjust_meta reading xdp_buff->data:
    // 5,989,142 samples, ALL of them `% 8 == 0`, zero in buckets 1-7, over
    // LAN->WAN v4 and v6 (ping + iperf3). The histogram was NOT broken down
    // by ingress path and no fabric traffic was deliberately driven, so the
    // generic-XDP fabric path is unrepresented or under-represented rather
    // than proven clean; its buffers come from an skb rather than a
    // page-aligned frame, so it is the one surface where the answer could
    // differ.
    //
    // The probe recorded its own total alongside the histogram, deliberately:
    // a kprobe that never fired and a pointer that never misaligned produce
    // the SAME empty histogram. The total (5,989,142, equal to the aligned
    // bucket) is what makes the zero in buckets 1-7 a measurement rather than
    // an absence of evidence.
    //
    // This says the invariant is CURRENTLY SATISFIED on this target. It does
    // NOT say the construct is sound: `ptr::write` to a misaligned pointer is
    // UB regardless of whether the hardware faults, and LLVM is entitled to
    // exploit that, so "x86 tolerates it" is a weaker guarantee than it reads
    // as. A driver whose `xdp->data` is not 8-aligned, or a target that faults
    // on misaligned stores, makes this a live bug rather than a latent one.
    //
    // The fix if that happens is `core::ptr::write_unaligned` here. It was
    // implemented and measured rather than estimated: the BPF backend lowers
    // it to a byte-wise copy costing +145 instructions and +1,152 bytes of
    // .xdp, which moves #1864 verifier headroom 19.86% -> 18.73% against a
    // 15.0% floor — roughly a quarter of the remaining margin. Cheap if the
    // counter ever fires; not worth prepaying while it does not. That delta
    // is attributable because a no-change rebuild of this object is
    // byte-identical (md5 f576dfef5644337fc6f614c35c4555e2): the control was
    // established before the comparison rather than assumed.
    //
    // Note for anyone tempted by a runtime alignment check: the verifier
    // rejects it. `R1 bitwise operator &= on pointer prohibited` — a BPF
    // program cannot observe a packet pointer's alignment at all, so neither
    // an in-band probe nor a check-and-refuse variant is implementable.
    // #8249: the store is OUTLINED. Its live values cost 72 bytes of the ENTRY
    // frame, and the entry frame is 80% of the 512-byte combined-stack budget
    // the GRE classification chain has to fit inside. See the function's own
    // header for the measurement.
    let meta_slot = unsafe { &mut *(meta_ptr as *mut mem::MaybeUninit<UserspaceDpMeta>) };
    let meta = write_userspace_meta(meta_slot, &parsed, ingress_ifindex, rx_queue_index);
    // Stored AFTER the call, not passed into it, so the call fits BPF's
    // five-argument limit WITHOUT packing either interface coordinate into a
    // wider word. #5173 exists because nothing rejects a REDUCTION of that
    // coordinate by type, and a pack/unpack pair around it would be a new place
    // for exactly that — so the coordinates travel as their own bare u32
    // arguments and the cheap scalar is the one that moves. It is written
    // after rather than before because the callee's whole-struct store would
    // otherwise overwrite it.
    meta.pkt_len =
        (if data_end > data { data_end - data } else { 0 }).min(u16::MAX as usize) as u16;

    if (ctrl.flags & USERSPACE_CTRL_FLAG_TRACE) != 0 {
        record_trace(
            ctrl.flags,
            ingress_ifindex,
            rx_queue_index,
            selected_queue,
            binding_slot_ready,
            USERSPACE_TRACE_STAGE_REDIRECT,
            0,
            &parsed,
        );
    }
    match USERSPACE_XSK_MAP.redirect(binding_slot_ready, 0) {
        Ok(action) => {
            if (ctrl.flags & USERSPACE_CTRL_FLAG_TRACE) != 0 {
                // #16241: SUCCESS counting lives exactly here. Every arm
                // that falls through to this redirect either stamped its
                // origin above (session hit, plain miss, interface-NAT
                // miss) or claimed none (WG worker claim, GRE-inner
                // REDIRECT/miss, fragment); the four counters
                // session_hit_redirect / session_miss_redirect /
                // session_miss_ifnat_redirect / redirect therefore
                // partition successful XSK redirects — attempts that died
                // in the metadata checks or the redirect itself are
                // counted only by adjust_meta_fail / meta_bounds_fail /
                // redirect_err, never as a forward. Note the boundary:
                // "successful" means the redirect helper returned
                // XDP_REDIRECT; AF_XDP delivery can still fail after this
                // point, and no counter here claims completed forwarding.
                let origin = if redirect_origin == USERSPACE_BRANCH_ARM_MAX {
                    USERSPACE_BRANCH_ARM_REDIRECT
                } else {
                    redirect_origin
                };
                incr_branch_stat(ctrl.flags, origin);
            }
            Ok(action)
        }
        Err(_) => {
            incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_REDIRECT_ERR);
            record_trace(
                ctrl.flags,
                ingress_ifindex,
                rx_queue_index,
                selected_queue,
                binding_slot_ready,
                USERSPACE_TRACE_STAGE_REDIRECT_ERR,
                USERSPACE_FALLBACK_REASON_REDIRECT_ERR,
                &parsed,
            );
            if !bridge_port && is_interface_nat_destination(&parsed, get_ingress_domain()) {
                incr_fallback_stat(USERSPACE_FALLBACK_REASON_REDIRECT_ERR);
                return Ok(xdp_action::XDP_DROP);
            }
            drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_REDIRECT_ERR)
        }
    }
}

#[inline(never)]
/// #8249: write the per-packet metadata, OUTLINED out of the entry program.
///
/// WHY THIS IS NOT INLINE, and it is a stack-budget reason rather than a code
/// -size one. BPF's limit is 512 bytes COMBINED across a call path. On the
/// path that matters — the entry program into the native-GRE inner classifier —
/// master measured 504 of those 512:
///
///     entry 400 + dispatcher 0 + classify_native_gre_inner_ipv4 104 = 504
///
/// Eight bytes of margin. That is why four unrelated attempts to act on the GRE
/// region were all rejected with `combined stack size of N calls is too large`
/// while none of them reached an instruction cap (#8249): they did not have
/// four different problems, they had one.
///
/// Outlining this store moves its live values into THIS frame instead of the
/// entry's, taking the entry from 400 to 328 and the GRE path from 504 to 432.
///
/// MEASURED, not reasoned. Deleting the store entirely also gives 328, so 328
/// is the floor this move can reach. Writing the same fields one at a time
/// through the pointer — avoiding the 96-byte struct temporary — recovers only
/// EIGHT of the 72 bytes, which is what establishes that the cost is the live
/// values feeding the store rather than the temporary itself. That is also why
/// the scratch-map lever in CLAUDE.md would not have helped: over half the entry
/// frame is register SPILL slots, and there is no large named object to move
/// (`UserspaceDpMeta` is 96 bytes, `ParsedPacket` ~58).
///
/// `stack_margin_8249_test.go` pins the resulting margin so this cannot erode
/// silently back to the eight bytes it started at.
fn write_userspace_meta<'a>(
    meta: &'a mut mem::MaybeUninit<UserspaceDpMeta>,
    parsed: &ParsedPacket,
    ingress_ifindex: u32,
    rx_queue_index: u32,
) -> &'a mut UserspaceDpMeta {
    // Initialize fixed/zero fields first via `MaybeUninit::write` without
    // reading `parsed` or forming an `&mut UserspaceDpMeta` over uninitialized
    // headroom, then copy each dynamic field from `parsed` directly into the
    // initialized `meta` (`&mut`, noalias). LLVM eliminates dead zero stores
    // and streams load/store pairs with zero stack spills across `parsed` or
    // the generation map lookup below.
    let meta = meta.write(UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex,
        rx_queue_index,
        ingress_vlan_id: 0,
        ingress_pcp: 0,
        ingress_vlan_present: 0,
        ingress_zone: 0,
        routing_table: 0,
        l3_offset: 0,
        l4_offset: 0,
        payload_offset: 0,
        // Overwritten by the caller immediately after this store — see
        // the note at the call site for why it is not an argument.
        pkt_len: 0,
        addr_family: 0,
        protocol: 0,
        tcp_flags: 0,
        meta_flags: 0,
        dscp: 0,
        dscp_rewrite: 0xff,
        tcp_flags_unknown: 0,
        reserved: 0,
        flow_src_port: 0,
        flow_dst_port: 0,
        flow_src_addr: [0; 16],
        flow_dst_addr: [0; 16],
        config_generation: 0,
        fib_generation: 0,
        reserved2: 0,
    });
    meta.ingress_vlan_id = parsed.vlan_id;
    meta.ingress_pcp = parsed.vlan_pcp;
    meta.ingress_vlan_present = parsed.vlan_present as u8;
    meta.l3_offset = parsed.l3_offset;
    meta.l4_offset = parsed.l4_offset;
    meta.payload_offset = parsed.payload_offset;
    meta.addr_family = parsed.addr_family;
    meta.protocol = parsed.protocol;
    meta.tcp_flags = parsed.tcp_flags;
    meta.dscp = parsed.dscp;
    // #16007: a TCP first fragment with declared L4 < 14 stamps
    // flags=0 as UNKNOWN. Only that arm sets tcp_flags_unknown;
    // truncated/partial first fragments whose flags byte is in
    // the declared datagram remain known.
    meta.tcp_flags_unknown = parsed.tcp_flags_unknown as u8;
    meta.flow_src_port = parsed.flow_src_port;
    meta.flow_dst_port = parsed.flow_dst_port;
    meta.flow_src_addr = parsed.src_addr;
    meta.flow_dst_addr = parsed.dst_addr;
    // #18603: read the helper-owned generation row only on redirected packets
    // (0 ns on PASS/DROP/local/degraded). Fail closed to (0, 0) on impossible
    // array miss (already zeroed above) so a redirected packet can never carry
    // uninitialized stamps.
    if let Some(ctrl_gen) = USERSPACE_CTRL_GEN.get(0) {
        meta.config_generation = ctrl_gen.config_generation;
        meta.fib_generation = ctrl_gen.fib_generation;
    }
    meta
}

/// #8249: the inner-session lookup, shared by the v4 and v6 GRE classifiers.
///
/// Both built an identical 40-byte `UserspaceSessionKey` and read the SAME map
/// inline, so the verifier explored the key construction and the map read twice.
#[inline(always)]
fn session_action_for_key(key: &UserspaceSessionKey) -> u8 {
    xpf_global_session_action_for_key(key as *const UserspaceSessionKey) as u8
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_session_action_for_key(key: *const UserspaceSessionKey) -> u32 {
    if key.is_null() {
        return 0;
    }
    let key = unsafe { &*key };
    unsafe { USERSPACE_SESSIONS.get(key).copied() }.unwrap_or(0) as u32
}

#[inline(always)]
fn classify_native_gre_inner(data: usize, data_end: usize, outer: &ParsedPacket) -> u8 {
    let gre_offset = outer.l4_offset as usize;
    let Some(gre) = (unsafe { read_bytes(data, data_end, gre_offset, 4) }) else {
        return 0;
    };
    if gre[0] != 0 || gre[1] != 0 {
        return 0;
    }
    let gre_proto = u16::from_be_bytes([gre[2], gre[3]]);
    let Some(inner_offset) = gre_offset.checked_add(4) else {
        return 0;
    };
    match gre_proto {
        GRE_PROTO_IPV4 => classify_native_gre_inner_ipv4(data, data_end, inner_offset),
        GRE_PROTO_IPV6 => classify_native_gre_inner_ipv6(data, data_end, inner_offset),
        _ => 0,
    }
}

#[inline(never)]
fn classify_native_gre_inner_ipv4(data: usize, data_end: usize, l3_offset: usize) -> u8 {
    let Some(iph) = (unsafe { read_bytes(data, data_end, l3_offset, 20) }) else {
        return 0;
    };
    let version_ihl = iph[0];
    if (version_ihl >> 4) != 4 {
        return 0;
    }
    let ihl = ((version_ihl & 0x0f) as usize) * 4;
    if ihl < 20 {
        return 0;
    }
    if unsafe { read_bytes(data, data_end, l3_offset, ihl) }.is_none() {
        return 0;
    }
    let protocol = iph[9];
    // #14954: inner fragment / declared-length / LAND guards, decided in
    // the host-executed `gre_classify` module. A fragmented inner has no
    // complete L4 in this packet; a span past the declared total length
    // is outer slack, not inner bytes; an inner LAND must not ride a
    // session/DNAT/local hit to the kernel decapsulated unscreened.
    let frag_field = u16::from_be_bytes([iph[6], iph[7]]);
    let total_len = u16::from_be_bytes([iph[2], iph[3]]);
    if (total_len as usize) < ihl {
        return 0;
    }
    let Some(l4_offset) = l3_offset.checked_add(ihl) else {
        return 0;
    };
    let is_frag = (frag_field & 0x3fff) != 0;
    // Read the tuple ports first; the key is then built once with its
    // final fields, so it is not live (and mutated) across the L4 reads.
    // The fragment/declared-length verdict is judged per arm with the
    // arm's constant span (host-executed via gre_classify).
    let (src_port, dst_port) = match protocol {
        PROTO_TCP => {
            if gre_inner_fragment_or_length_rejected(is_frag, 0, total_len as usize, ihl, 14) {
                return 0;
            }
            let Some(tcp) = (unsafe { read_bytes(data, data_end, l4_offset, 14) }) else {
                return 0;
            };
            (
                u16::from_be_bytes([tcp[0], tcp[1]]),
                u16::from_be_bytes([tcp[2], tcp[3]]),
            )
        }
        PROTO_UDP => {
            if gre_inner_fragment_or_length_rejected(is_frag, 0, total_len as usize, ihl, 8) {
                return 0;
            }
            let Some(udp) = (unsafe { read_bytes(data, data_end, l4_offset, 8) }) else {
                return 0;
            };
            (
                u16::from_be_bytes([udp[0], udp[1]]),
                u16::from_be_bytes([udp[2], udp[3]]),
            )
        }
        PROTO_ICMP => {
            if gre_inner_fragment_or_length_rejected(is_frag, 0, total_len as usize, ihl, 8) {
                return 0;
            }
            let Some(icmp) = (unsafe { read_bytes(data, data_end, l4_offset, 8) }) else {
                return 0;
            };
            (u16::from_be_bytes([icmp[4], icmp[5]]), 0)
        }
        _ => {
            if gre_inner_fragment_or_length_rejected(is_frag, 0, total_len as usize, ihl, 0) {
                return 0;
            }
            (0, 0)
        }
    };
    let mut key = UserspaceSessionKey {
        addr_family: AF_INET,
        protocol,
        pad: 0,
        src_port,
        dst_port,
        src_addr: [0; 16],
        dst_addr: [0; 16],
    };
    key.src_addr[..4].copy_from_slice(&iph[12..16]);
    key.dst_addr[..4].copy_from_slice(&iph[16..20]);
    if gre_inner_land(&key.src_addr, &key.dst_addr) {
        return 0;
    }
    // #16241 residual (via #16695): the ONLY consumers of this classifier
    // act on PASS_TO_KERNEL alone — the healthy arm tests
    // `inner_action == PASS_TO_KERNEL` (plus a local outer) and the
    // degraded twin folds the action through
    // `InnerSessionAction::from_classifier_action`, which likewise only
    // distinguishes PASS_TO_KERNEL. A REDIRECT (1) and a miss (0) are
    // therefore indistinguishable to every caller: both keep the outer
    // frame on the XSK path. The post-session DNAT / interface-NAT /
    // local lookups that used to run here on a session miss returned
    // REDIRECT-or-0, so they could never change any disposition — they
    // spent up to five hash lookups per session-miss GRE packet (and
    // verifier budget on an already-thin shim) on a steering role that
    // does not exist. They are removed; the session hit above is the
    // classifier's only steer, and a miss stays on the helper path
    // where the worker decapsulates and adjudicates the inner packet
    // (including its DNAT/local disposition) itself.
    session_action_for_key(&key)
}

fn classify_native_gre_inner_ipv6(data: usize, data_end: usize, l3_offset: usize) -> u8 {
    let Some(ip6) = (unsafe { read_bytes(data, data_end, l3_offset, 40) }) else {
        return 0;
    };
    if (ip6[0] >> 4) != 6 {
        return 0;
    }
    let protocol = ip6[6];
    let payload_len = u16::from_be_bytes([ip6[4], ip6[5]]);
    // payload_len == 0 is the jumbogram escape: no finite declared end
    // exists for the shim to bound reads by, and the worker declines the
    // same shape in `packet_trimmed_len`, so miss rather than trust the
    // capture length.
    if payload_len == 0 {
        return 0;
    }
    // #6886: bail unless the first next-header is a genuine L4 terminal.
    // Every extension header — Fragment (44) included, direct or later in
    // a chain — is non-terminal here, so a fragmented inner can never
    // mint a key from this classifier: a direct Fragment bails below,
    // and a Fragment behind Hop/Routing/Dest/AH equally bails because
    // the FIRST header is already non-terminal. The helper adjudicates
    // such inners after decap/reassembly.
    // #17238: the fragment/length verdict is the shared gre_classify
    // verdict both classifiers call (host-executed). The fragment
    // input is the terminal-first-header bail above composed as a
    // boolean: any non-terminal first header (Fragment 44 included,
    // direct or behind another extension header, whose first header
    // is already non-terminal) is a fragment-or-chain the shim cannot
    // mint a key from. Declared end is `40 + payload_len` from the
    // inner L3 start, span start 40, span the arm's read length —
    // exactly the v4 composition with v6 constants. This replaces
    // the hand-rolled `l4_span_len > payload_len` compare, which no
    // host cell executed.
    let l4_span_len = match protocol {
        PROTO_TCP => 14,
        PROTO_UDP | PROTO_ICMPV6 => 8,
        _ => 0,
    };
    if gre_inner_fragment_or_length_rejected(
        eh_class(protocol) != EH_CLASS_TERMINAL,
        0,
        40 + payload_len as usize,
        40,
        l4_span_len,
    ) {
        return 0;
    }
    let Some(l4_offset) = l3_offset.checked_add(40) else {
        return 0;
    };
    let mut key = UserspaceSessionKey {
        addr_family: AF_INET6,
        protocol,
        pad: 0,
        src_port: 0,
        dst_port: 0,
        src_addr: [0; 16],
        dst_addr: [0; 16],
    };
    key.src_addr.copy_from_slice(&ip6[8..24]);
    key.dst_addr.copy_from_slice(&ip6[24..40]);
    if gre_inner_land(&key.src_addr, &key.dst_addr) {
        return 0;
    }
    match protocol {
        PROTO_TCP => {
            let Some(tcp) = (unsafe { read_bytes(data, data_end, l4_offset, 14) }) else {
                return 0;
            };
            key.src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            key.dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        }
        PROTO_UDP => {
            let Some(udp) = (unsafe { read_bytes(data, data_end, l4_offset, 8) }) else {
                return 0;
            };
            key.src_port = u16::from_be_bytes([udp[0], udp[1]]);
            key.dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        }
        PROTO_ICMPV6 => {
            let Some(icmp) = (unsafe { read_bytes(data, data_end, l4_offset, 8) }) else {
                return 0;
            };
            key.src_port = u16::from_be_bytes([icmp[4], icmp[5]]);
        }
        _ => {}
    }
    // #16241 residual (via #16695): see the v4 classifier — only a
    // PASS_TO_KERNEL session hit can steer, and REDIRECT/miss are
    // indistinguishable to both consumers, so the post-session DNAT /
    // interface-NAT / local lookups that returned REDIRECT-or-0 are
    // removed rather than re-proven per packet.
    session_action_for_key(&key)
}

// #15854: binding + heartbeat readiness as one outlined subprogram.
// Returns the resolved slot in the low half with a zero failure
// code in the high half when the binding is ready; otherwise the
// high half carries the failure code (1 missing / flags-zero, 2 not
// READY, 3 heartbeat missing, 4 heartbeat stale) and the low half
// the slot when one was resolved (0 when none was). The caller
// maps the code back to the exact trace stage/reason/slot and the
// degraded-local decision the four inline arms used to make, so
// behaviour is unchanged; the verifier walks the binding map,
// heartbeat map and timeout arithmetic once instead of under four
// inline calling states. The timeout compare keeps the #1864
// guarded wrapping_sub spelling (never saturating_sub).
#[inline(never)]
fn binding_ready_slot(
    ingress_ifindex: u32,
    rx_queue: RawRxQueue,
    heartbeat_timeout_ms: u32,
) -> u64 {
    let binding =
        binding_slot(ingress_ifindex, rx_queue).and_then(|idx| USERSPACE_BINDINGS.get(idx));
    let Some(b) = binding else {
        return 1u64 << 32;
    };
    if b.flags == 0 {
        return 1u64 << 32;
    }
    let slot = b.slot;
    if (b.flags & USERSPACE_BINDING_READY) == 0 {
        return ((2u64) << 32) | (slot as u64);
    }
    let Some(last_heartbeat) = USERSPACE_HEARTBEAT.get(slot) else {
        return ((3u64) << 32) | (slot as u64);
    };
    let timeout_ms = if heartbeat_timeout_ms == 0 {
        USERSPACE_DEFAULT_HEARTBEAT_TIMEOUT_MS
    } else {
        heartbeat_timeout_ms
    };
    let timeout_ns = (timeout_ms as u64) * 1_000_000;
    let now_ns = unsafe { bpf_ktime_get_ns() };
    if now_ns < *last_heartbeat || now_ns.wrapping_sub(*last_heartbeat) > timeout_ns {
        return ((4u64) << 32) | (slot as u64);
    }
    slot as u64
}

#[inline(never)]
fn degraded_ctrl_disabled_action(ctx: &XdpContext, ctrl_map: &UserspaceCtrl) -> Result<u32, i64> {
    let ctrl = CtrlSnapshot::load(ctrl_map);
    // #13632: disabled control must not parse or pass any frame from an
    // interface the shim does not adjudicate. Raw-L3 source octets can look
    // like any Ethernet ethertype, so delaying the #8279 authority check
    // until after parse_l2 still permits an attacker-selected L2/control pass.
    // Unlike the enabled path, ctrl-disabled transit MUST NOT pass to the
    // kernel outside xpf policy; fail closed with the established counter.
    let (ingress_ifindex, ingress_iface_flags) = userspace_ingress_metadata(ctx);
    if !degraded_ctrl_disabled::ingress_adjudicated(ingress_iface_flags) {
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_CTRL_DISABLED);
    }
    let data = ctx.data();
    let data_end = ctx.data_end();
    let Some((mut eth_proto, mut vlan_id, mut vlan_pcp, mut vlan_present, outer_stag, mut l3_offset)) =
        parse_l2(data, data_end)
    else {
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_CTRL_DISABLED);
    };
    let mut inner_qinq = false;
    if (ingress_iface_flags & USERSPACE_INGRESS_IFACE_FLAG_QINQ_ENABLED) != 0 {
        if let Some((next_proto, next_vid, next_pcp, next_present, next_l3)) =
            parse_qinq_second_tag(data, data_end, eth_proto, vlan_id, vlan_pcp, vlan_present, l3_offset)
        {
            eth_proto = next_proto;
            vlan_id = next_vid;
            vlan_pcp = next_pcp;
            vlan_present = next_present;
            l3_offset = next_l3;
            inner_qinq = true;
        }
    }
    // #10655: a single outer S-tag (0x88a8) is an explicit DROP, on the IP
    // and non-IP degraded arms alike. The `!is_vlan_tpid` guard keeps the
    // #9888 taxonomy: a double tag with an 88a8 outer still takes the
    // qinq_drop arm below, never stag_drop.
    if outer_stag && !inner_qinq && !is_vlan_tpid(eth_proto) {
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_STAG_DROP);
    }
    let parsed = match eth_proto {
        ETH_P_IP => parse_ipv4(
            data,
            data_end,
            vlan_id,
            vlan_pcp,
            vlan_present,
            l3_offset,
            USERSPACE_CTRL_FLAG_WG_RX,
        ),
        ETH_P_IPV6 => parse_ipv6(
            data,
            data_end,
            vlan_id,
            vlan_pcp,
            vlan_present,
            l3_offset,
            USERSPACE_CTRL_FLAG_WG_RX,
        ),
        ETH_P_MPLS_UC | ETH_P_MPLS_MC => Some(parse_mpls(
            eth_proto,
            vlan_id,
            vlan_pcp,
            vlan_present,
            l3_offset,
        )),
        _ => {
            // #9888/#10657: same nested/legacy-TPID drop as the armed path
            // (see `is_vlan_tpid` for the fail-closed rationale, including
            // the disclosed legacy-outer cost).
            if is_vlan_tpid(eth_proto) {
                return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_QINQ_DROP);
            }
            return pass_non_ip_l2_control_direct(USERSPACE_FALLBACK_REASON_CTRL_DISABLED);
        }
    };
    let Some(parsed) = parsed else {
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_CTRL_DISABLED);
    };
    let ingress_domain = ingress_domain_for(ingress_ifindex, &parsed);
    if is_tagged_only_vid0_firewall_owned_destination(ingress_iface_flags, &parsed, ingress_domain) {
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_TAGGED_ONLY_LOCAL_DROP);
    }
    // #13953/#15789/#15854/#20319: the ctrl-disabled local/control pass is
    // terminal like every healthy kernel-pass arm, so the same
    // outlined profile-gated LAND gate applies (see `land_gate`):
    // DROP drops, ALARM counts and falls through to the local/control
    // decision below, resolved-absent defaults to PASS, and an unresolved
    // zone (zone_id == 0) fails closed to DROP.
    if parsed.addr_family != AF_MPLS && land_gate(&parsed, ingress_ifindex) {
        return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_LAND_DROP);
    }
    let local_or_control = is_degraded_local_or_control(ctrl, data, data_end, &parsed, ingress_domain, ingress_ifindex);
    match degraded_ctrl_disabled::local_control_or_drop(local_or_control) {
        degraded_ctrl_disabled::DegradedCtrlDisabledDisposition::PassLocalControl => {
            if host_screen_gate(ctx, &parsed, ingress_ifindex) {
                return drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_HOST_SCREEN_DROP);
            }
            incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_CTRL_DISABLED_LOCAL);
            pass_local_control(ctrl, USERSPACE_FALLBACK_REASON_CTRL_DISABLED)
        }
        degraded_ctrl_disabled::DegradedCtrlDisabledDisposition::DropTransit => {
            incr_branch_stat(ctrl.flags, USERSPACE_BRANCH_ARM_CTRL_DISABLED_DROP);
            drop_degraded_transit(ctrl, USERSPACE_FALLBACK_REASON_CTRL_DISABLED)
        }
    }
}

#[inline(always)]
fn userspace_ingress_metadata(ctx: &XdpContext) -> (u32, u8) {
    let ingress_ifindex = unsafe { (*ctx.ctx).ingress_ifindex };
    let ingress_iface_flags = lookup_ingress_iface_flags(ingress_ifindex);
    (ingress_ifindex, ingress_iface_flags)
}

#[inline(always)]
fn lookup_ingress_iface_flags(ifindex: u32) -> u8 {
    if let Some(&v) = USERSPACE_INGRESS_IFACES_FAST.get(ifindex) {
        if v != 0 {
            return v & !USERSPACE_INGRESS_IFACE_FAST_VALID;
        }
    }
    xpf_global_lookup_ingress_iface_flags(ifindex) as u8
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_lookup_ingress_iface_flags(ifindex: u32) -> u32 {
    if let Some(&v) = USERSPACE_INGRESS_IFACES_FAST.get(ifindex) {
        if v != 0 {
            return (v & !USERSPACE_INGRESS_IFACE_FAST_VALID) as u32;
        }
    }
    unsafe { USERSPACE_INGRESS_IFACES.get(&ifindex) }
        .copied()
        .unwrap_or(0) as u32
}

#[inline(always)]
fn fast_transit_bypass_applies(ctrl_flags: u32, pkt: &ParsedPacket, wg_steer_candidate: bool) -> bool {
    xpf_global_fast_transit_bypass_applies(
        ctrl_flags,
        pkt as *const ParsedPacket,
        wg_steer_candidate as u32,
    ) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_fast_transit_bypass_applies(
    ctrl_flags: u32,
    pkt: *const ParsedPacket,
    wg_steer_candidate: u32,
) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    if (ctrl_flags & (USERSPACE_CTRL_FLAG_NO_PASS_TO_KERNEL | USERSPACE_CTRL_FLAG_TRACE))
        != USERSPACE_CTRL_FLAG_NO_PASS_TO_KERNEL
    {
        return 0;
    }
    if wg_steer_candidate != 0 {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    if pkt.protocol != PROTO_TCP && pkt.protocol != PROTO_UDP {
        return 0;
    }
    let Some(bloom) = USERSPACE_LOCAL_BLOOM.get(0) else {
        return 0;
    };
    if bloom.populated == 0 {
        return 0;
    }
    let (dst_lo, dst_hi) = parsed_dst_words(pkt);
    (!local_bloom::local_bloom_may_contain_words(&bloom.words, pkt.addr_family, dst_lo, dst_hi))
        as u32
}

// #14842: resolve the routing domain per (ifindex, wire VLAN). Untagged
// frames use the 0xffff sentinel; a priority-tagged VID 0 keeps VID 0,
// matching the shim's existing VID-0 ownership semantics. Outlined
// (#[inline(never)], the session_action_for_key precedent) so the verifier
// explores the key construction and map read once, not per call site.
#[inline(always)]
fn ingress_domain_for(ingress_ifindex: u32, parsed: &ParsedPacket) -> u32 {
    xpf_global_ingress_domain_for(ingress_ifindex, parsed as *const ParsedPacket)
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_ingress_domain_for(ifindex: u32, parsed: *const ParsedPacket) -> u32 {
    if parsed.is_null() {
        return u32::MAX;
    }
    let parsed = unsafe { &*parsed };
    let key = UserspaceIngressDomainKey {
        ifindex,
        vlan_id: if parsed.vlan_present {
            parsed.vlan_id
        } else {
            USERSPACE_INGRESS_DOMAIN_UNTAGGED_VLAN_ID
        },
        reserved: 0,
    };
    unsafe { USERSPACE_INGRESS_DOMAINS.get(&key) }
        .copied()
        .unwrap_or(u32::MAX)
}

#[inline(always)]
fn is_tagged_only_vid0_firewall_owned_destination(
    ingress_iface_flags: u8,
    pkt: &ParsedPacket,
    domain: u32,
) -> bool {
    ingress_iface_flags & USERSPACE_INGRESS_IFACE_FLAG_TAGGED_ONLY != 0
        && pkt.vlan_id == 0
        && is_firewall_owned_destination(pkt, domain)
}

#[inline(always)]
fn is_firewall_owned_destination(pkt: &ParsedPacket, domain: u32) -> bool {
    xpf_global_is_firewall_owned_destination(pkt as *const ParsedPacket, domain) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_is_firewall_owned_destination(
    pkt: *const ParsedPacket,
    domain: u32,
) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt_ref = unsafe { &*pkt };
    match pkt_ref.addr_family {
        AF_INET => (xpf_global_is_local_destination(pkt, domain) != 0
            || unsafe {
                USERSPACE_INTERFACE_NAT_V4.get(&UserspaceInterfaceNatV4Key {
                    domain,
                    addr: pkt_ref.dst_v4,
                })
            }
            .is_some()) as u32,
        AF_INET6 => (xpf_global_is_local_destination(pkt, domain) != 0
            || unsafe {
                USERSPACE_INTERFACE_NAT_V6.get(&UserspaceInterfaceNatV6Key {
                    domain,
                    addr: pkt_ref.dst_addr,
                })
            }
            .is_some()) as u32,
        _ => 0,
    }
}

fn pass_non_ip_l2_control_direct(reason: u32) -> Result<u32, i64> {
    incr_fallback_stat(reason);
    incr_fallback_stat(USERSPACE_FALLBACK_REASON_PASS_TO_KERNEL);
    Ok(pass_non_ip_l2_direct())
}

fn pass_non_ip_l2_direct() -> u32 {
    // Non-IP local L2 frames such as ARP and LLDP must go directly to the
    // kernel stack. cpumap redirect breaks ARP neighbor resolution because
    // the remote-CPU processing path does not drive the local L2 state machine.
    xdp_action::XDP_PASS
}

#[inline(always)]
fn pass_local_control(ctrl: CtrlSnapshot<'_>, reason: u32) -> Result<u32, i64> {
    Ok(xpf_global_pass_local_control_action(ctrl.flags, reason))
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_pass_local_control_action(ctrl_flags: u32, reason: u32) -> u32 {
    let _ = xpf_global_incr_fallback_stat(reason);
    let _ = xpf_global_incr_fallback_stat(USERSPACE_FALLBACK_REASON_PASS_TO_KERNEL);
    xpf_global_cpumap_or_pass(ctrl_flags)
}


#[inline(always)]
fn is_degraded_local_or_control(
    ctrl: CtrlSnapshot<'_>,
    data: usize,
    data_end: usize,
    parsed: &ParsedPacket,
    ingress_domain: u32,
    ingress_ifindex: u32,
) -> bool {
    // #17223: this function resolves the degraded facts and executes
    // the shared composition (`kernel_pass::degraded_local_or_control`)
    // through its staged decomposition; it no longer restates the arm
    // order by hand. The head facts are decided by
    // `degraded_local_or_control_head`; on fall-through the remaining
    // prefix facts are decided by `degraded_local_or_control_prefix`;
    // on fall-through the tail facts are decided by
    // `degraded_local_or_control_mid`, then the native-GRE gate.
    // Together the stages are exactly the host-executed
    // `degraded_local_or_control`, so
    // reordering any veto or arm inside the composition changes the
    // executed verdict. Resolution stays lazy in the original order,
    // with one exception: `gre_inner_pass` is computed (guarded by
    // `native_gre`) before the mid call, so the read-only GRE inner
    // session lookup runs even when mid decides — one wasted
    // session-map lookup on the degraded native-GRE path; every
    // fact is a pure function of inputs the old chain already loaded
    // (packet fields, ctrl flags, read-only map verdicts); none
    // mutates state or consumes the packet, so no verdict changes,
    // and each remaining stage's map lookups run only after the
    // previous stage falls through. The GRE inner classification
    // reuses the already-resolved `destination_is_local` as the former
    // native-GRE arm did. The staged form is the verifier shape that
    // passes: the fully resolved single call rejects at the 1M cap
    // (see docs/log/17223.md).
    //
    // #14645/#15102: a native-GRE fragment has no kernel terminator for
    // its inner; in degraded mode it drops with its head.
    let native_gre_fragment_on_helper = native_gre_fragment_stays_on_helper(
        parsed.protocol,
        parsed.wire_protocol,
        parsed.is_fragment,
        (ctrl.flags & USERSPACE_CTRL_FLAG_NATIVE_GRE) != 0,
    );
    // #16438/#19322: exclude only a WG TAIL (255/17) whose arrival zone
    // and destination address carry a port-0 listener sentinel in
    // USERSPACE_WG_ZONE_ADMISSION. Non-WG local addresses leave
    // `wg_tail_excluded = false`, so both head and tail pass to the kernel
    // and reassemble cleanly in degraded mode, while WG-listener tails
    // still drop fail-closed (#16438). Short-circuit on cheap scalars first
    // so non-fragmented / non-UDP packets never touch the WG maps.
    let wg_tail_excluded = parsed.is_fragment
        && (ctrl.flags & USERSPACE_CTRL_FLAG_WG_RX) != 0
        && parsed.wire_protocol == PROTO_UDP
        && kernel_pass::wg_tail_fragment(parsed.protocol, PROTO_FRAGMENT_NO_L4)
        && wg_degraded_fragment_excluded(
            parsed.protocol,
            parsed.wire_protocol,
            parsed.is_fragment,
            true,
            wg_zone_admits_packet(parsed, ingress_ifindex, true),
        );
    // #16038: never kernel-PASS an unresolved ext chain on the degraded
    // path. `parse_ipv6` drops these before a ParsedPacket exists, so
    // this is defence in depth; the prefix applies this veto before
    // `early_pass`, whose multicast arm would otherwise pass the packet.
    let unresolved_ext_chain = parsed.unresolved_ipv6_ext_chain;
    let early_pass = should_fallback_early(parsed);
    if let Some(verdict) = kernel_pass::degraded_local_or_control_head(
        native_gre_fragment_on_helper,
        wg_tail_excluded,
        unresolved_ext_chain,
        early_pass,
    ) {
        return verdict;
    }
    // #10863: NDP is local control only when its destination is local.
    let icmp_to_interface_nat_local = is_icmp_to_interface_nat_local(parsed, ingress_domain);
    let destination_is_local = is_local_destination(parsed, ingress_domain);
    let local_ndp_control = parsed.protocol == PROTO_ICMPV6
        && degraded_ndp::is_local_ndp_control(
            parsed.icmp_type,
            parsed.hop_limit,
            destination_is_local,
        );
    // #15946: degraded twin of the healthy NAT-external NDP arm
    // (`degraded_ndp::is_nat_external_ndp_control`).
    let nat_external_ndp_control = parsed.protocol == PROTO_ICMPV6
        && degraded_ndp::is_nat_external_ndp_control(
            parsed.icmp_type,
            parsed.hop_limit,
            is_interface_nat_destination(parsed, ingress_domain),
        );
    // #16660: degraded twin of the healthy proxy-NDP arm
    // (`degraded_ndp::is_proxy_ndp_ndp_control`).
    let proxy_ndp_control = parsed.protocol == PROTO_ICMPV6
        && degraded_ndp::is_proxy_ndp_ndp_control(
            parsed.icmp_type,
            parsed.hop_limit,
            is_proxy_ndp_destination(parsed, ingress_domain),
        );
    if let Some(verdict) = kernel_pass::degraded_local_or_control_prefix(
        native_gre_fragment_on_helper,
        wg_tail_excluded,
        unresolved_ext_chain,
        early_pass,
        icmp_to_interface_nat_local,
        local_ndp_control,
        nat_external_ndp_control,
        proxy_ndp_control,
    ) {
        return verdict;
    }
    // Prefix fell through: resolve the tail facts in their order.
    // #16841: the mid stage applies the zero-hop-limit veto (via
    // `kernel_pass::zero_hop_limit_vetoes_local_pass`) before the
    // session/WG arms below it.
    let zero_hop_limit_drop = zero_hop_limit_local_drop_shim(parsed, ctrl.flags);
    // #15946: degraded session arm, tested by the mid stage through
    // `kernel_pass::session_pass_to_kernel`.
    let session_is_pass_to_kernel =
        live_userspace_session_action(parsed) == USERSPACE_SESSION_ACTION_PASS_TO_KERNEL;
    // Declared Narrowed twin (DEGRADED_TWIN `ARM_WG_STEER`): this fact
    // is the raw steer candidate. The mid stage passes it without the
    // healthy `wg_steer_passes_to_kernel` session-REDIRECT exclusion,
    // so a candidate with a live REDIRECT session kernel-passes here
    // but not on the healthy path — pre-existing, declared divergence.
    let wg_steer_candidate = (ctrl.flags & USERSPACE_CTRL_FLAG_WG_RX) != 0
        && wg_steer_to_kernel(ctrl.raw, parsed, ingress_ifindex, ingress_domain);
    // #14327: native GRE declines the general local pass
    // (`gre_classify::degraded_general_local_pass_applies`).
    let native_gre =
        parsed.protocol == PROTO_GRE && (ctrl.flags & USERSPACE_CTRL_FLAG_NATIVE_GRE) != 0;
    let general_local_pass = degraded_general_local_pass_applies(native_gre, destination_is_local);
    let interface_nat_esp_pass =
        degraded_interface_nat_esp_passes_to_kernel(parsed.protocol, parsed.wire_protocol)
            && is_interface_nat_destination(parsed, ingress_domain);
    // #10651: degraded twin of the healthy native-GRE inner arm
    // (`gre_classify::native_gre_inner_pass_steers_to_kernel_typed`).
    // The mid stage consults this fact only when `native_gre` is set;
    // it is resolved here — after the prefix fall-through but before
    // the mid call — guarded so non-GRE packets never classify. The
    // read-only session lookup therefore also runs when mid decides;
    // no verdict changes.
    let gre_inner_pass = if native_gre {
        native_gre_inner_pass_steers_to_kernel_typed(
            OuterDestinationLocal::from_is_local_destination(destination_is_local),
            InnerSessionAction::from_classifier_action(classify_native_gre_inner(
                data, data_end, parsed,
            )),
        )
    } else {
        false
    };
    if let Some(verdict) = kernel_pass::degraded_local_or_control_mid(
        destination_is_local,
        zero_hop_limit_drop,
        session_is_pass_to_kernel,
        wg_steer_candidate,
        general_local_pass,
        interface_nat_esp_pass,
        native_gre,
    ) {
        return verdict;
    }
    gre_inner_pass
}

#[inline(always)]
fn drop_degraded_transit(ctrl: CtrlSnapshot<'_>, reason: u32) -> Result<u32, i64> {
    Ok(xpf_global_drop_degraded_transit_action(ctrl.flags, reason))
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_drop_degraded_transit_action(ctrl_flags: u32, reason: u32) -> u32 {
    let _ = xpf_global_incr_fallback_stat(reason);
    let _ = xpf_global_incr_fallback_stat(USERSPACE_FALLBACK_REASON_TRANSIT_DROP);
    if (ctrl_flags & USERSPACE_CTRL_FLAG_STRICT) != 0 {
        let _ = xpf_global_incr_fallback_stat(USERSPACE_FALLBACK_REASON_STRICT_DROP);
    }
    xdp_action::XDP_DROP
}

// #14851: outlined so the verifier explores the fallback-counter map
// update once instead of at every inlined call site (many dozen). This
// is the session_action_for_key shape: a small map-touching helper
// reached from many sites pays the per-calling-state re-verification
// at each one when inlined, and outlining it (with the two siblings
// below) was measured to bring the object back under the #4555 floor
// instead of installing it OVERRIDDEN. Do not re-inline without
// re-measuring through cmd/shimverify.
#[inline(always)]
fn incr_fallback_stat(reason: u32) {
    let _ = xpf_global_incr_fallback_stat(reason);
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_incr_fallback_stat(reason: u32) -> u32 {
    if reason >= USERSPACE_FALLBACK_REASON_MAX {
        return 0;
    }
    if let Some(ptr) = USERSPACE_FALLBACK_STATS.get_ptr_mut(reason) {
        unsafe {
            *ptr = (*ptr).saturating_add(1);
        }
    }
    0
}

// #16241: the branch-hit twin of `incr_fallback_stat`, outlined for
// the same #14851 reason: one verifier walk of the map update instead
// of one per call site. Branch hits are diagnostic (like
// `record_trace_packed`), so the gate rides the TRACE ctrl flag: with
// tracing off the hot path pays only the flag test inside this one
// outlined callee, not a map touch per arm. Gating at each call site
// instead would re-walk the flag test under every calling state. Do
// not re-inline without re-measuring through cmd/shimverify.
#[inline(always)]
fn incr_branch_stat(ctrl_flags: u32, arm: u32) {
    let _ = xpf_global_incr_branch_stat(ctrl_flags, arm);
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_incr_branch_stat(ctrl_flags: u32, arm: u32) -> u32 {
    if (ctrl_flags & USERSPACE_CTRL_FLAG_TRACE) == 0 || arm >= USERSPACE_BRANCH_ARM_MAX {
        return 0;
    }
    if let Some(ptr) = USERSPACE_BRANCH_STATS.get_ptr_mut(arm) {
        unsafe {
            *ptr = (*ptr).saturating_add(1);
        }
    }
    0
}

// #15645: the trace recorder is outlined behind a 5-argument packed
// callee. It was the shim's largest single verifier-cost contributor
// as measured on this host's pinned build (stubbing it: 1,000,001
// REJECT -> 632,625 processed insns): with eight parameters it could
// not be a BPF subprogram at all (BPF-to-BPF calls take at most five
// arguments), so LLVM inlined it at all twelve call sites and the
// verifier re-walked its value construction, key mix and map insert
// under every calling state. The wrapper below keeps the pinned
// call-site shape (the #5173 trace-argument prefix and signature in
// userspace-dp's parity test name THIS function) and packs the six
// scalar coordinates into three u64s — pairs of u32s, so unpacking is
// shifts, never a reduction of either coordinate (#5173: the
// interface coordinate travels whole in the high half, and the
// callee's locals are named trace_* so this adds no second binding
// of the pinned name). `selected_queue` always equals
// `rx_queue_index` today (see the single binding in try_xdp_userspace)
// but is packed separately so the recorded value stays the caller's
// selected queue, not a re-derivation. Do not re-inline the packed
// callee without re-measuring through cmd/shimverify.
#[inline(always)]
fn record_trace(
    ctrl_flags: u32,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    selected_queue: u32,
    slot: u32,
    stage: u32,
    reason: u32,
    parsed: &ParsedPacket,
) {
    record_trace_packed(
        ctrl_flags,
        ((ingress_ifindex as u64) << 32) | (rx_queue_index as u64),
        ((selected_queue as u64) << 32) | (slot as u64),
        ((stage as u64) << 32) | (reason as u64),
        parsed,
    );
}

#[inline(always)]
fn record_trace_packed(
    ctrl_flags: u32,
    ifindex_rx: u64,
    selected_slot: u64,
    stage_reason: u64,
    parsed: &ParsedPacket,
) {
    let _ = xpf_global_record_trace_packed(
        ctrl_flags,
        ifindex_rx,
        selected_slot,
        stage_reason,
        parsed as *const ParsedPacket,
    );
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_record_trace_packed(
    ctrl_flags: u32,
    ifindex_rx: u64,
    selected_slot: u64,
    stage_reason: u64,
    parsed: *const ParsedPacket,
) -> u32 {
    // #4113 (F7): gate the BPF map insert on the TRACE flag UNCONDITIONALLY,
    // before unpacking any trace coordinates so non-traced calls return in 2 insns.
    // The previous `forced` bypass ran a per-packet bpf_ktime_get_ns + avalanche
    // key compute + bpf_map_update_elem (per-bucket lock) for the EARLY_FILTER /
    // BINDING_MISSING stages even when tracing was OFF. That was reachable by
    // unauthenticated traffic aimed at well-known multicast/broadcast groups
    // (should_fallback_early) or during a transient config-reload unbind
    // (BINDING_MISSING) -> attacker-influenceable native-XDP hot-path
    // amplification. Degraded-path visibility for those stages is preserved by
    // the (F13 per-CPU) USERSPACE_FALLBACK_STATS counter, which the call sites
    // bump via incr_fallback_stat independently of this trace insert.
    if (ctrl_flags & USERSPACE_CTRL_FLAG_TRACE) == 0 || parsed.is_null() {
        return 0;
    }
    let parsed = unsafe { &*parsed };
    if matches!(parsed.protocol, PROTO_ICMP | PROTO_ICMPV6) {
        return 0;
    }
    let seq = unsafe { bpf_ktime_get_ns() };
    let trace_ifindex = (ifindex_rx >> 32) as u32;
    let trace_rx_queue = ifindex_rx as u32;
    let trace_selected_queue = (selected_slot >> 32) as u32;
    let trace_slot = selected_slot as u32;
    let trace_stage = (stage_reason >> 32) as u32;
    let trace_reason = stage_reason as u32;
    let mut value: UserspaceTraceValue = unsafe { mem::zeroed() };
    value.seq = seq;
    value.stage = trace_stage;
    value.reason = trace_reason;
    value.ingress_ifindex = trace_ifindex;
    value.rx_queue_index = trace_rx_queue;
    value.selected_queue = trace_selected_queue;
    value.slot = trace_slot;
    value.vlan_id = parsed.vlan_id;
    value.addr_family = parsed.addr_family;
    value.protocol = parsed.protocol;
    value.tcp_flags = parsed.tcp_flags;
    value.flow_src_port = parsed.flow_src_port;
    value.flow_dst_port = parsed.flow_dst_port;
    value.src_addr = parsed.src_addr;
    value.dst_addr = parsed.dst_addr;
    // Keep the key in u32 for the BPF map, but avoid overlapping the two port
    // fields directly. Mix each component into a separate avalanche step so
    // distinct (src_port, dst_port) pairs do not alias trivially.
    let trace_key = trace_ifindex.wrapping_mul(0x9e37_79b1).rotate_left(5)
        ^ ((((parsed.protocol as u32) << 16) | (parsed.flow_src_port as u32))
            .wrapping_mul(0x85eb_ca6b))
        ^ ((parsed.flow_dst_port as u32).wrapping_mul(0xc2b2_ae35));
    let _ = USERSPACE_TRACE.insert(&trace_key, &value, 0);
    0
}

/// Deliver IP packets to the kernel via cpumap redirect when available on
/// zero-copy AF_XDP paths. Falls back to XDP_PASS when cpumap is not enabled.
#[inline(always)]
fn cpumap_or_pass(ctrl: CtrlSnapshot<'_>) -> u32 {
    xpf_global_cpumap_or_pass(ctrl.flags)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_cpumap_or_pass(ctrl_flags: u32) -> u32 {
    if (ctrl_flags & USERSPACE_CTRL_FLAG_CPUMAP) != 0 {
        let cpu = unsafe { bpf_get_smp_processor_id() };
        if let Ok(action) = USERSPACE_CPUMAP.redirect(cpu, 0) {
            return action;
        }
    }
    xdp_action::XDP_PASS
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct ParsedPacket {
    dst_v4: u32,
    vlan_id: u16,
    l3_offset: u16,
    l4_offset: u16,
    payload_offset: u16,
    flow_src_port: u16,
    flow_dst_port: u16,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
    // #8274: is this UDP datagram's first payload byte the WireGuard
    // TRANSPORT-DATA message type? Classified in `parse_l4`, where the offset
    // is still a freshly-validated local. A `bool` and not the byte: widening
    // this struct by a `u16` relocated an unrelated packet read into a BPF
    // subprogram and the verifier rejected the object (see `wg_classify`).
    // False for a datagram with no readable payload byte and for every non-UDP
    // protocol.
    udp_wg_transport_data: bool,
    // #16007: TCP flags byte is outside the declared first fragment.
    // Kept as a bool beside the other packet-classification bools; the
    // meta writer is the only consumer.
    tcp_flags_unknown: bool,
    // #14645: this packet is one fragment (first or non-first) of a larger
    // IP datagram. Set from the IPv4 flags/offset or the IPv6 Fragment
    // header; false for a whole datagram. Read by the native-GRE and
    // WireGuard fragment dispositions.
    is_fragment: bool,
    // #16038: true iff `parse_ipv6`'s walk exhausted on a still-traversable
    // next-header. `parse_ipv6` returns `None` in that case today, so this is
    // always false in production; it exists so `should_fallback_early` and
    // `is_degraded_local_or_control` fail closed even if a future producer
    // constructs such a packet instead of dropping it.
    unresolved_ipv6_ext_chain: bool,
    vlan_pcp: u8,
    vlan_present: bool,
    addr_family: u8,
    protocol: u8,
    // The IP header's real upper-layer protocol before #7494's non-first-
    // fragment sentinel substitution. Read only by the #10677 interface-NAT
    // tunnel disposition; session and L4 consumers keep using `protocol`.
    wire_protocol: u8,
    icmp_type: u8,
    tcp_flags: u8,
    dscp: u8,
    // #15117: IPv6 hop limit (0 for IPv4); gates the NAT-external NDP arm.
    hop_limit: u8,
    // #18324: explicit tail padding so all 64 bytes are initialized when passed
    // across a BTF_FUNC_GLOBAL subprogram boundary.
    _pad: [u8; 3],
}

const _: [(); 64] = [(); mem::size_of::<ParsedPacket>()];
const _: () = assert!(mem::align_of::<ParsedPacket>() == 8);
const _: () = assert!(mem::offset_of!(ParsedPacket, src_addr) % 8 == 0);
const _: () = assert!(mem::offset_of!(ParsedPacket, dst_addr) % 8 == 0);

#[inline(always)]
fn parsed_src_words(pkt: &ParsedPacket) -> (u64, u64) {
    // Safety: `ParsedPacket` is `align(8)` and `src_addr` is pinned at an
    // 8-byte-aligned offset (16).
    let words = unsafe { &*(pkt.src_addr.as_ptr() as *const [u64; 2]) };
    (u64::from_le(words[0]), u64::from_le(words[1]))
}

#[inline(always)]
fn parsed_dst_words(pkt: &ParsedPacket) -> (u64, u64) {
    // Safety: `ParsedPacket` is `align(8)` and `dst_addr` is pinned at an
    // 8-byte-aligned offset (32).
    let words = unsafe { &*(pkt.dst_addr.as_ptr() as *const [u64; 2]) };
    (u64::from_le(words[0]), u64::from_le(words[1]))
}

impl ParsedPacket {
    /// #19575: minimal metadata carrier for non-IP / ARP / QinQ frames on
    /// bridge-domain member ports steered into AF_XDP (`addr_family = 0`).
    #[inline(always)]
    const fn l2_only(vlan_id: u16, vlan_pcp: u8, vlan_present: bool, l3_offset: u16) -> Self {
        Self {
            dst_v4: 0,
            vlan_id,
            l3_offset,
            l4_offset: l3_offset,
            payload_offset: l3_offset,
            flow_src_port: 0,
            flow_dst_port: 0,
            src_addr: [0; 16],
            dst_addr: [0; 16],
            udp_wg_transport_data: false,
            tcp_flags_unknown: false,
            is_fragment: false,
            unresolved_ipv6_ext_chain: false,
            vlan_pcp,
            vlan_present,
            addr_family: 0,
            protocol: 0,
            wire_protocol: 0,
            icmp_type: 0,
            tcp_flags: 0,
            dscp: 0,
            hop_limit: 0,
            _pad: [0; 3],
        }
    }
}

/// #9888: is this post-unwrap ethertype a VLAN tag protocol identifier?
///
/// `parse_l2` below unwraps exactly ONE 0x8100/0x88a8 tag (`if`, not `while`
/// — the single unwrap is deliberate verifier-cost control, and 0x9100 /
/// 0x9200 / 0x9300 are never unwrapped). So when dispatch sees one of these
/// five values it is NOT a first tag: 0x8100/0x88a8 here is an INNER tag
/// (the frame is double-tagged QinQ), and 0x9100/0x9200/0x9300 here is a
/// legacy outer tag or a legacy inner one. Either shape is unadjudicable —
/// #5879 refuses QinQ configs, so the dataplane has no stacked-VLAN identity
/// to steer it by — and must drop rather than take a non-IP XDP_PASS arm:
/// this interface is XDP-bound, so a passed frame matches the armed forward
/// fence's allowlist (#10302, pkg/nftables/transit_barrier.go) and forwards
/// — by MAC on bridged ports — with no zone verdict. (Pre-fence this read
/// "the kernel forward path that is deliberately open while armed" — #10642.)
/// Complete L2 headers only:
/// this predicate runs on a successful `parse_l2`, never on its `None` path.
///
/// NOTE the single-legacy-outer cost, stated plainly: the shim never unwraps
/// 0x9100/0x9200/0x9300, so such an outer may hide ARP/LLDP this drop now
/// denies the kernel on XDP-bound ports. Deliberate fail-closed trade-off,
/// not an oversight — passing an opaque shape unadjudicated on bridged
/// ports is the #9888 hole (#10657 extends it to 0x9200/0x9300, which took
/// the same silent PASS) — and #5879 already refuses to configure anything
/// behind such a tag.
#[inline(always)]
fn is_vlan_tpid(eth_proto: u16) -> bool {
    eth_proto == ETH_P_8021Q
        || eth_proto == ETH_P_8021AD
        || eth_proto == ETH_P_9100
        || eth_proto == ETH_P_9200
        || eth_proto == ETH_P_9300
}

fn parse_l2(data: usize, data_end: usize) -> Option<(u16, u16, u8, bool, bool, u16)> {
    let eth = unsafe { read_bytes(data, data_end, 0, 14) }?;
    let mut eth_proto = u16::from_be_bytes([eth[12], eth[13]]);
    let mut l3_offset = mem::size_of::<EthHdr>() as u16;
    let mut vlan_id = 0u16;
    let mut vlan_pcp = 0u8;
    let mut vlan_present = false;
    let mut outer_stag = false;

    if eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD {
        // #10655: record the OUTER TPID before the shared unwrap erases it.
        // The unwrap itself stays shared (single tag → l3+4 either way);
        // only the disposition differs, keyed on this bit by both callers.
        outer_stag = eth_proto == ETH_P_8021AD;
        let vlan = unsafe { read_bytes(data, data_end, l3_offset as usize, 4) }?;
        let tci = u16::from_be_bytes([vlan[0], vlan[1]]);
        vlan_id = tci & 0x0fff;
        vlan_pcp = ((tci >> 13) & 0x07) as u8;
        vlan_present = true;
        eth_proto = u16::from_be_bytes([vlan[2], vlan[3]]);
        l3_offset += mem::size_of::<VlanHdr>() as u16;
    }

    Some((
        eth_proto,
        vlan_id,
        vlan_pcp,
        vlan_present,
        outer_stag,
        l3_offset,
    ))
}

/// Unwrap the inner 802.1Q C-TAG of a stacked QinQ frame on interfaces with
/// `USERSPACE_INGRESS_IFACE_FLAG_QINQ_ENABLED` (#19587). Supports standard
/// `0x88a8` / `0x8100` outer (already unwrapped by `parse_l2`) plus legacy
/// `0x9100` outer followed by `0x8100` inner. Leaves triple-tagged frames with
/// `eth_proto` still a VLAN TPID so the caller's `is_vlan_tpid` guard drops
/// them fail-closed.
#[inline(never)]
fn parse_qinq_second_tag_slow(
    data: usize,
    data_end: usize,
    eth_vlan_packed: u64,
    l3_pcp_present: u64,
) -> u64 {
    let eth_proto = (eth_vlan_packed & 0xffff) as u16;
    let vlan_id = ((eth_vlan_packed >> 16) & 0xffff) as u16;
    let l3_offset = (l3_pcp_present & 0xffff) as u16;
    let vlan_pcp = ((l3_pcp_present >> 16) & 0xff) as u8;
    let vlan_present = ((l3_pcp_present >> 24) & 1) != 0;

    if vlan_present && eth_proto == ETH_P_8021Q {
        let Some(inner) = (unsafe { read_bytes(data, data_end, l3_offset as usize, 4) }) else {
            return 0;
        };
        let inner_proto = u16::from_be_bytes([inner[2], inner[3]]);
        return (1u64 << 63)
            | (inner_proto as u64)
            | ((vlan_id as u64) << 16)
            | ((vlan_pcp as u64) << 48);
    }
    if !vlan_present && eth_proto == ETH_P_9100 {
        let Some(outer) = (unsafe { read_bytes(data, data_end, l3_offset as usize, 4) }) else {
            return 0;
        };
        let outer_tci = u16::from_be_bytes([outer[0], outer[1]]);
        let after_outer = u16::from_be_bytes([outer[2], outer[3]]);
        if after_outer != ETH_P_8021Q {
            return 0;
        }
        let next_off = l3_offset + mem::size_of::<VlanHdr>() as u16;
        let Some(inner) = (unsafe { read_bytes(data, data_end, next_off as usize, 4) }) else {
            return 0;
        };
        let inner_proto = u16::from_be_bytes([inner[2], inner[3]]);
        let next_vid = outer_tci & 0x0fff;
        let next_pcp = ((outer_tci >> 13) & 0x07) as u8;
        return (1u64 << 63)
            | (1u64 << 32)
            | (inner_proto as u64)
            | ((next_vid as u64) << 16)
            | ((next_pcp as u64) << 48);
    }
    0
}

#[inline(always)]
fn parse_qinq_second_tag(
    data: usize,
    data_end: usize,
    eth_proto: u16,
    vlan_id: u16,
    vlan_pcp: u8,
    vlan_present: bool,
    l3_offset: u16,
) -> Option<(u16, u16, u8, bool, u16)> {
    let packed = parse_qinq_second_tag_slow(
        data,
        data_end,
        (eth_proto as u64) | ((vlan_id as u64) << 16),
        (l3_offset as u64) | ((vlan_pcp as u64) << 16) | ((vlan_present as u64) << 24),
    );
    if (packed >> 63) == 0 {
        return None;
    }
    let advance = if ((packed >> 32) & 1) != 0 {
        2 * (mem::size_of::<VlanHdr>() as u16)
    } else {
        mem::size_of::<VlanHdr>() as u16
    };
    Some((
        (packed & 0xffff) as u16,
        ((packed >> 16) & 0xffff) as u16,
        ((packed >> 48) & 0xff) as u8,
        true,
        l3_offset + advance,
    ))
}

#[inline(always)]
fn parse_ipv4(
    data: usize,
    data_end: usize,
    vlan_id: u16,
    vlan_pcp: u8,
    vlan_present: bool,
    l3_offset: u16,
    ctrl_flags: u32,
) -> Option<ParsedPacket> {
    let iph = unsafe { read_bytes(data, data_end, l3_offset as usize, 20) }?;
    let version_ihl = iph[0];
    if (version_ihl >> 4) != 4 {
        return None;
    }
    let ihl = (version_ihl & 0x0f) as usize * 4;
    if ihl < 20 {
        return None;
    }
    unsafe { read_bytes(data, data_end, l3_offset as usize, ihl) }?;
    // #9901 (F-075): the declared-length gate. Bytes 2..4 sit inside the
    // 20-byte header slice already held, so consulting them costs nothing.
    // A total length below the header length is impossible on the wire and
    // is refused outright; otherwise L4 reads are bounded by the declared
    // datagram end (`l4_end`, a pure scalar) so slack past it is never
    // parsed as a tuple. A lying-LONG length clamps to the capture exactly
    // as before. Every read below still runs against the REAL capture end:
    // the verifier proves packet bounds only against that value, so the
    // declared end is enforced with scalar pre-checks, never substituted
    // for it.
    let total_len = u16::from_be_bytes([iph[2], iph[3]]);
    if !ipv4_declared_len_covers_header(total_len, ihl) {
        return None;
    }
    let l4_end = ipv4_declared_read_end(l3_offset as usize, total_len, data_end);
    // #7494: a non-first fragment has no L4 header -- the bytes at the resolved
    // offset are payload. Substituting the sentinel routes it into parse_l4's
    // EXISTING unknown-protocol arm, which returns zeroed ports and cannot
    // fail. That closes both exposures at one site:
    //
    //   #1  no payload-derived tuple reaches live_userspace_session_action.
    //       The session lookup can never match -- the helper only ever installs
    //       real protocols -- so a fragment is a GUARANTEED MISS, deliberately,
    //       and falls through to the XSK redirect where the helper adjudicates.
    //   #5  parse_l4's TCP arm returns None when the payload byte it reads as a
    //       data-offset nibble is < 5, and the caller turns None into
    //       drop_degraded_transit. That made the DISPOSITION OF A FRAGMENT
    //       SELECTABLE BY ITS OWN PAYLOAD. The unknown-protocol arm cannot
    //       fail, so that drop disappears.
    //
    // A guard at the branch point CANNOT do this: parse_l4 runs here, inside
    // the parser, so #5's drop happens before any later consumer sees the
    // packet. That is why this is in the parser and not beside the session
    // lookup.
    let frag_field = u16::from_be_bytes([iph[6], iph[7]]);
    let non_first_fragment = (frag_field & 0x1FFF) != 0;
    let first_fragment = (frag_field & 0x2000) != 0 && !non_first_fragment;
    let mut protocol = if non_first_fragment {
        PROTO_FRAGMENT_NO_L4
    } else {
        iph[9]
    };
    let tos = iph[1];
    let l4_offset = l3_offset.checked_add(ihl as u16)?;
    // A first fragment's L4 header is legitimately PARTIAL (a minimum legal
    // first fragment carries 8 L4 bytes, below the TCP arm's 14-byte span),
    // so it takes the tuple-tolerant path: ports, plus flags when the
    // declared datagram covers them. When even the tuple falls outside the
    // declared end there is no L4 to stamp — punt to userspace under the
    // no-L4 marker via parse_l4's infallible unknown arm (userspace
    // re-derives fragment status from the header itself downstream) rather
    // than dropping a packet the slow path may still forward. A WHOLE packet
    // short of its L4 inside the declared end is malformed (its full headers
    // are covered by definition), so parse_l4's None still drops it.
    let (payload_offset, tcp_flags, flow_src_port, flow_dst_port, icmp_type, udp_wg_transport_data) =
        if first_fragment {
            match first_fragment_l4(data, data_end, l4_end, l4_offset, protocol) {
                Some(t) => t,
                None => {
                    protocol = PROTO_FRAGMENT_NO_L4;
                    parse_l4(data, data_end, l4_offset, protocol, data_end)?
                }
            }
        } else if protocol == PROTO_UDP && (ctrl_flags & USERSPACE_CTRL_FLAG_WG_RX) == 0 {
            if l4_end < l4_offset as usize + 8 {
                return None;
            }
            let bytes = unsafe { read_bytes(data, data_end, l4_offset as usize, 8) }?;
            (
                l4_offset.checked_add(8)?,
                0,
                u16::from_be_bytes([bytes[0], bytes[1]]),
                u16::from_be_bytes([bytes[2], bytes[3]]),
                0,
                false,
            )
        } else {
            parse_l4(data, data_end, l4_offset, protocol, l4_end)?
        };
    // Only a TCP first fragment whose declared datagram ends before
    // L4+14 leaves the flags byte unread. A first fragment carrying at
    // least 14 L4 bytes (including a full TCP header) has known flags,
    // even though first_fragment_l4 deliberately reports payload_offset
    // as l4_offset for every first fragment.
    let tcp_flags_unknown = first_fragment
        && protocol == PROTO_TCP
        && l4_end < l4_offset as usize + 14;
    let src_bytes = &iph[12..16];
    let dst_bytes = &iph[16..20];
    let mut src_addr = [0u8; 16];
    src_addr[..4].copy_from_slice(src_bytes);
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(dst_bytes);
    Some(ParsedPacket {
        vlan_id,
        vlan_pcp,
        vlan_present,
        l3_offset,
        l4_offset,
        payload_offset,
        udp_wg_transport_data,
        is_fragment: (frag_field & 0x2000) != 0 || non_first_fragment,
        tcp_flags_unknown: tcp_flags_unknown,
        unresolved_ipv6_ext_chain: false,
        addr_family: AF_INET,
        protocol,
        wire_protocol: iph[9],
        icmp_type,
        tcp_flags,
        flow_src_port,
        flow_dst_port,
        dscp: tos >> 2,
        hop_limit: 0,
        src_addr,
        dst_v4: ipv4_map_key([dst_bytes[0], dst_bytes[1], dst_bytes[2], dst_bytes[3]]),
        dst_addr,
        _pad: [0; 3],
    })
}

#[inline(always)]
fn parse_ipv6(
    data: usize,
    data_end: usize,
    vlan_id: u16,
    vlan_pcp: u8,
    vlan_present: bool,
    l3_offset: u16,
    ctrl_flags: u32,
) -> Option<ParsedPacket> {
    let ip6 = unsafe { read_bytes(data, data_end, l3_offset as usize, 40) }?;
    let version_priority = ip6[0];
    if (version_priority >> 4) != 6 {
        return None;
    }
    let first_protocol = ip6[6];
    let start_offset = l3_offset.checked_add(mem::size_of::<Ipv6Hdr>() as u16)?;

    let (offset, protocol, wire_protocol, fragment_seen) =
        if eh_class(first_protocol) == EH_CLASS_TERMINAL {
            (start_offset, first_protocol, first_protocol, false)
        } else {
            // #4555: the shared walk, executed verbatim by userspace-dp's parity
            // corpus (`ipv6_ext_walk.rs` is pulled in there through a module-path
            // attribute — described, not spelled; see that file's module comment for
            // why — and driven on real buffers), so its advance arithmetic and bounds
            // revalidation are observed rather than asserted about the source text.
            let walk = ipv6_ext_walk::walk_ipv6_ext_headers(
                data,
                data_end,
                l3_offset,
                first_protocol,
                start_offset,
            )?;
            // #16038: fail closed on walk exhaustion.
            if walk.exhausted {
                return None;
            }
            // FAIL CLOSED. The slot outlives the packet, so a write we did not make
            // leaves the PREVIOUS packet's value in it on this CPU — and a stale
            // `true` would sentinel an ordinary flow into a zero-ported
            // unknown-protocol one. Both map operations are therefore checked, and
            // either failing is treated as "this may be a fragment".
            let wrote = if let Some(p) = USERSPACE_V6FRAG_SCRATCH.get_ptr_mut(0) {
                unsafe { *p = walk.non_first_fragment as u8 };
                true
            } else {
                false
            };
            let seen = USERSPACE_V6FRAG_SCRATCH.get(0).copied();
            let non_first = match (wrote, seen) {
                (true, Some(v)) => v != 0,
                _ => true,
            };
            let protocol = if non_first {
                PROTO_FRAGMENT_NO_L4
            } else {
                walk.protocol
            };
            (walk.offset, protocol, walk.protocol, walk.fragment_seen)
        };

    let flow_lbl0 = ip6[1];
    let dscp = ((version_priority & 0x0f) << 2) | (flow_lbl0 >> 6);
    let payload_len = u16::from_be_bytes([ip6[4], ip6[5]]);
    let (payload_offset, tcp_flags, flow_src_port, flow_dst_port, icmp_type, mut udp_wg_transport_data) =
        if protocol == PROTO_UDP && (ctrl_flags & USERSPACE_CTRL_FLAG_WG_RX) == 0 {
            let bytes = unsafe { read_bytes(data, data_end, offset as usize, 8) }?;
            (
                offset.checked_add(8)?,
                0,
                u16::from_be_bytes([bytes[0], bytes[1]]),
                u16::from_be_bytes([bytes[2], bytes[3]]),
                0,
                false,
            )
        } else {
            parse_l4(data, data_end, offset, protocol, data_end)?
        };
    // #10662: keep the capture-bound L4 parse EXACTLY as before. Passing a
    // declared bound through parse_l4 multiplied verifier states past the
    // kernel cap while the control build fit comfortably (current figures
    // in pkg/dataplane/userspace_xdp_gate_verdict.json, with hashes in
    // pkg/dataplane/userspace_xdp_manifest.json; regenerate with
    // `make generate-userspace-xdp`, which runs cmd/shimverify). This single
    // post-check compares only the consumed packet-relative L4 end; the
    // scalar truncation verdict never becomes a new packet bound or enters
    // the heavy parse.
    let declared_end = ipv6_declared_end(l3_offset as usize, payload_len);
    let l4_truncated = payload_offset as usize > declared_end;
    if l4_truncated {
        return None;
    }
    // #13084: the capture-bound 9-byte UDP read can see Ethernet pad when
    // payload_len ends at the UDP header. Keep parsing ports and the packet,
    // but never let that out-of-datagram byte claim the packet as WG data.
    if protocol == PROTO_UDP
        && (ctrl_flags & USERSPACE_CTRL_FLAG_WG_RX) != 0
        && !ipv6_udp_first_payload_byte_in_datagram(offset as usize, declared_end)
    {
        udp_wg_transport_data = false;
    }
    // #8249 EXPERIMENT: reuse the already-validated 40-byte header slice
    // instead of re-reading the addresses from the packet. `ip6` covers
    // [l3_offset, l3_offset+40) and the addresses live at +8 and +24 within it.
    let mut src_addr = [0u8; 16];
    src_addr.copy_from_slice(&ip6[8..24]);
    let mut dst_addr = [0u8; 16];
    dst_addr.copy_from_slice(&ip6[24..40]);
    Some(ParsedPacket {
        vlan_id,
        vlan_pcp,
        vlan_present,
        l3_offset,
        l4_offset: offset,
        udp_wg_transport_data,
        is_fragment: fragment_seen,
        tcp_flags_unknown: false,
        payload_offset,
        unresolved_ipv6_ext_chain: false,
        addr_family: AF_INET6,
        protocol,
        wire_protocol,
        icmp_type,
        tcp_flags,
        flow_src_port,
        flow_dst_port,
        dscp,
        hop_limit: ip6[7],
        src_addr,
        dst_v4: 0,
        dst_addr,
        _pad: [0; 3],
    })
}

/// #1432 S2a: decide whether an inbound packet is WireGuard-to-firewall
/// that must be steered to the kernel (the control-thread `UdpSocket`).
/// Local delivery remains the ordinary authority. For an interface-NAT
/// excluded local address, the exact configured WG listener owner-map tuple
/// is the additional authority; a port-only match would shunt transit/DNAT UDP
/// to the kernel and bypass the userspace policy engine.
#[inline(always)]
fn wg_steer_to_kernel_lazy(ctrl: &UserspaceCtrl, pkt: &ParsedPacket, ifindex: u32) -> bool {
    xpf_global_wg_steer_to_kernel_lazy(
        ctrl as *const UserspaceCtrl,
        pkt as *const ParsedPacket,
        ifindex,
    ) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_wg_steer_to_kernel_lazy(
    ctrl: *const UserspaceCtrl,
    pkt: *const ParsedPacket,
    ifindex: u32,
) -> u32 {
    if ctrl.is_null() || pkt.is_null() {
        return 0;
    }
    let ctrl_ref = unsafe { &*ctrl };
    let pkt_ref = unsafe { &*pkt };
    if pkt_ref.protocol != PROTO_UDP
        || !wg_port_is_steered(pkt_ref.flow_dst_port, &ctrl_ref.wg_ports, ctrl_ref.wg_port_count)
    {
        return 0;
    }
    if pkt_ref.udp_wg_transport_data {
        return 0;
    }
    let domain = xpf_global_ingress_domain_for(ifindex, pkt);
    let local_destination = xpf_global_is_local_destination(pkt, domain) != 0
        || xpf_global_wg_zone_admits_packet(pkt, ifindex, 0) != 0;
    wg_steer_to_kernel_on_port_match(local_destination, pkt_ref.udp_wg_transport_data) as u32
}

#[inline(always)]
fn wg_steer_to_kernel(
    ctrl: &UserspaceCtrl,
    pkt: &ParsedPacket,
    ingress_ifindex: u32,
    ingress_domain: u32,
) -> bool {
    xpf_global_wg_steer_to_kernel(
        ctrl as *const UserspaceCtrl,
        pkt as *const ParsedPacket,
        ingress_ifindex,
        ingress_domain,
    ) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_wg_steer_to_kernel(
    ctrl: *const UserspaceCtrl,
    pkt: *const ParsedPacket,
    ifindex: u32,
    ingress_domain: u32,
) -> u32 {
    if ctrl.is_null() || pkt.is_null() {
        return 0;
    }
    let ctrl_ref = unsafe { &*ctrl };
    let pkt_ref = unsafe { &*pkt };
    // Order is load-bearing (#1432, #9587): the UDP test first, then the
    // bounded set scan (register compares), and the destination checks last.
    // Nothing below runs for a packet that is not UDP to a steered port.
    if pkt_ref.protocol != PROTO_UDP
        || !wg_port_is_steered(pkt_ref.flow_dst_port, &ctrl_ref.wg_ports, ctrl_ref.wg_port_count)
    {
        return 0;
    }
    // #13085 (D6-10): transport data is never steered (`local && !transport`
    // in wg_steer_to_kernel_on_port_match), so skip the destination map
    // lookups entirely for it — they were evaluated on every WG
    // transport-data packet and discarded.
    if pkt_ref.udp_wg_transport_data {
        return 0;
    }
    // Handshake/cookie records go to the kernel control socket; transport
    // data stays in the worker so its authenticated plaintext is policy
    // checked. The owner-map fallback is restricted to the exact configured
    // listener destination, ingress zone, and port.
    let local_destination = xpf_global_is_local_destination(pkt, ingress_domain) != 0
        || xpf_global_wg_zone_admits_packet(pkt, ifindex, 0) != 0;
    wg_steer_to_kernel_on_port_match(local_destination, pkt_ref.udp_wg_transport_data) as u32
}

fn should_fallback_early(pkt: &ParsedPacket) -> bool {
    // #16038: an unresolved IPv6 extension chain must never pass early — its
    // `protocol` is still a traversable ext-header type with ports 0/0, and a
    // multicast/link-local destination would otherwise kernel-PASS it before
    // any local-destination or session check. `parse_ipv6` already drops
    // exhausted chains, so this arm is defence in depth for any future
    // ParsedPacket producer; it must stay first.
    if pkt.unresolved_ipv6_ext_chain {
        return false;
    }
    // #304: ESP and non-native GRE are no longer diverted to the kernel
    // ahead of this function; they are classified here like any other
    // protocol and reach the kernel only through the destination-qualified
    // local-destination / interface-NAT arms of the session-miss path.
    // #10640/#13983/#14955: the verdict lives in `early_filter`
    // (host-executed by the userspace-dp regression test). IPv4 link-local
    // and every IPv6 link-local unicast — exact-local included — fall
    // through: an early pass would pre-empt USERSPACE_SESSIONS, the
    // WireGuard worker claim, and native-GRE inner classification. The
    // session-miss path still delivers exact-local destinations to the
    // kernel and the WG steer above still runs first; only the pre-session
    // shortcut is gone.
    match pkt.addr_family {
        AF_INET => early_filter::ipv4_early_pass_to_kernel(pkt.dst_v4),
        AF_INET6 => early_filter::ipv6_early_pass_to_kernel(pkt.dst_addr, false),
        AF_MPLS => false,
        _ => true,
    }
}

/// #19577: Construct a `ParsedPacket` for MPLS unicast (`0x8847`) or multicast
/// (`0x8848`) so adjudicated interfaces steer MPLS frames to AF_XDP workers
/// (where `stage_mpls_ingress` performs LFIB switching or counts multicast/malformed drops).
#[inline(always)]
fn parse_mpls(
    eth_proto: u16,
    vlan_id: u16,
    vlan_pcp: u8,
    vlan_present: bool,
    l3_offset: u16,
) -> ParsedPacket {
    ParsedPacket {
        dst_v4: 0,
        vlan_id,
        l3_offset,
        l4_offset: l3_offset,
        payload_offset: l3_offset,
        flow_src_port: 0,
        flow_dst_port: 0,
        src_addr: [0u8; 16],
        dst_addr: [0u8; 16],
        udp_wg_transport_data: false,
        tcp_flags_unknown: false,
        is_fragment: false,
        unresolved_ipv6_ext_chain: false,
        vlan_pcp,
        vlan_present,
        addr_family: AF_MPLS,
        protocol: if eth_proto == ETH_P_MPLS_MC { 1 } else { 0 },
        wire_protocol: 0,
        icmp_type: 0,
        tcp_flags: 0,
        dscp: 0,
        hop_limit: 0,
        _pad: [0u8; 3],
    }
}

// #15789/#15854: the whole LAND gate as one outlined subprogram,
// returning true iff the caller must drop with LAND_DROP. Reuses the
// WG ingress-zone resolver's (ifindex, wire VLAN) key so the zone
// identity is the same StableZoneID the Go sync publishes. A
// resolved zone reads its land_screen byte (absent = PASS, the Go
// sync publishes explicit PASS rows for screened zones with LAND
// disabled); an unresolved zone fails closed to Drop regardless of
// any byte. ALARM counts LAND_ALARM here and returns false so the
// caller's normal kernel-pass arms proceed.
//
// #15854: this replaces the two inline `is_land` + match blocks
// (healthy + ctrl-disabled) over a separate outlined resolver. The
// inline matches duplicated the key construction and both map walks under
// every calling state. One outlined call per path shares the work, in the
// `record_trace_packed` (#15645) shape: the verifier walks the gate once.
// Current verifier results are in pkg/dataplane/userspace_xdp_gate_verdict.json,
// with object/source hashes in pkg/dataplane/userspace_xdp_manifest.json.
// Regenerate with `make generate-userspace-xdp` (which runs cmd/shimverify).
// docs/log/15854.md holds the dated history only. Do not re-inline without
// re-measuring through cmd/shimverify.
#[inline(always)]
fn is_land_aligned(pkt: &ParsedPacket) -> bool {
    let (src_lo, src_hi) = parsed_src_words(pkt);
    let (dst_lo, dst_hi) = parsed_dst_words(pkt);
    src_lo == dst_lo && src_hi == dst_hi
}

#[inline(always)]
fn land_gate(pkt: &ParsedPacket, ingress_ifindex: u32) -> bool {
    if !is_land_aligned(pkt) {
        return false;
    }
    xpf_global_land_gate(pkt as *const ParsedPacket, ingress_ifindex) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_land_gate(pkt: *const ParsedPacket, ifindex: u32) -> u32 {
    if pkt.is_null() {
        return 1;
    }
    let pkt = unsafe { &*pkt };
    if !is_land(&pkt.src_addr, &pkt.dst_addr) {
        return 0;
    }
    let ingress_key = UserspaceWgIngressZoneKey {
        ifindex,
        vlan_id: if pkt.vlan_present {
            pkt.vlan_id
        } else {
            u16::MAX
        },
        reserved: 0,
    };
    let zone_id = (unsafe { USERSPACE_WG_INGRESS_ZONES.get(&ingress_key) })
        .copied()
        .unwrap_or(0);
    if zone_id == 0 {
        return (land_disposition(false, 0) == LandDisposition::Drop) as u32;
    }
    let screen_byte = (unsafe { USERSPACE_LAND_SCREEN.get(&zone_id) })
        .copied()
        .unwrap_or(0);
    match land_disposition(true, screen_byte) {
        LandDisposition::Pass => 0,
        LandDisposition::Drop => 1,
        LandDisposition::AlarmPass => {
            let _ = xpf_global_incr_fallback_stat(USERSPACE_FALLBACK_REASON_LAND_ALARM);
            0
        }
    }
}

// #16009: host-bound malformed-packet screen gate.
//
// Invoked ONLY on the 11 terminal kernel-PASS arms (0 ns / 0 insns / 0 map
// reads on redirected transit packets). Clean host-bound packets evaluate only
// raw L3 header bytes plus `ParsedPacket` scalars and return false before
// touching any BPF map.
//
// Kernel compatibility invariant: ZERO `BTF_FUNC_GLOBAL` (`pub extern "C" fn`)
// subprograms may take `md: *mut xdp_md` (`PTR_TO_CTX`), because verifying
// `PTR_TO_CTX` across a global subprogram boundary requires
// `/sys/kernel/btf/vmlinux` (absent on non-BTF kernels such as Linux 7.0
// without `CONFIG_DEBUG_INFO_BTF`, which otherwise reject `PTR_TO_CTX`
// passed as an expected `fp` stack pointer). Packet-reading scanners therefore
// stay static (`#[inline(never)] fn`) while the buffer/verdict/policy helpers
// (`xpf_global_scan_ipv4_opts_buf`, `xpf_global_scan_ipv6_step_buf`,
// `xpf_global_host_screen_v4_verdict`, `xpf_global_host_screen_v6_verdict`,
// `xpf_global_host_screen_policy`) are `BTF_FUNC_GLOBAL` taking only scalars
// and stack pointers (identical to `xpf_global_land_gate`).
#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_scan_ipv4_opts_buf(
    opts: *const [u8; 40],
    opt_avail: u32,
    opt_total: u32,
) -> u32 {
    if opts.is_null() {
        return 0;
    }
    host_screen::scan_ipv4_options_buf(unsafe { &*opts }, opt_avail as usize, opt_total as usize)
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_scan_ipv6_step_buf(
    hdr: *const [u8; 8],
    avail: u32,
    pkt_cap_len: u32,
    st: *mut host_screen::V6ScanState,
) -> u32 {
    if hdr.is_null() || st.is_null() {
        return 0;
    }
    host_screen::scan_ipv6_ext_step_hdr(
        unsafe { &*hdr },
        avail as usize,
        pkt_cap_len as usize,
        unsafe { &mut *st },
    )
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_host_screen_v4_verdict(
    pkt: *const ParsedPacket,
    packed_hdr: u64,
    opt_scan: u32,
) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    let ihl = (packed_hdr & 0xff) as u32;
    let total_len = ((packed_hdr >> 8) & 0xffff) as u32;
    let frag_field = ((packed_hdr >> 24) & 0xffff) as u16;
    let wire_proto = ((packed_hdr >> 40) & 0xff) as u8;
    let v4_flags_in_capture = ((packed_hdr >> 48) & 1) != 0;
    let facts = host_screen::ipv4_facts_from_hdr(
        ihl,
        total_len,
        frag_field,
        wire_proto,
        opt_scan,
        pkt.protocol,
        pkt.tcp_flags,
        pkt.tcp_flags_unknown,
        v4_flags_in_capture,
        pkt.flow_dst_port,
    );
    let trips = host_screen::host_malformed_verdict(&facts) as u32;
    let parse_err = (facts.has_parse_error() as u32) << 16;
    trips | parse_err
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_host_screen_v6_verdict(
    pkt: *const ParsedPacket,
    scan: u64,
    nh_and_chain: u32,
) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    let first_nh = (nh_and_chain & 0xff) as u8;
    let has_ext_chain = (nh_and_chain >> 8) != 0;
    let facts = host_screen::ipv6_facts_from_scan(
        scan,
        first_nh,
        has_ext_chain,
        pkt.protocol,
        pkt.tcp_flags,
        pkt.tcp_flags_unknown,
        pkt.flow_dst_port,
    );
    let trips = host_screen::host_malformed_verdict(&facts) as u32;
    let parse_err = (facts.has_parse_error() as u32) << 16;
    trips | parse_err
}

#[inline(never)]
fn scan_ipv4_opts_copy(md: *mut xdp_md, opt_start: u32, opt_total: u32, pkt_cap_len: u32) -> u32 {
    if opt_total == 0 || opt_total > 40 {
        return 0;
    }
    if pkt_cap_len <= opt_start {
        return host_screen::IPV4_OPT_SCAN_MALFORMED;
    }
    let rem = pkt_cap_len - opt_start;
    let avail_raw = if rem > opt_total { opt_total } else { rem };
    // Volatile reload + split bounds prevent LLVM from folding `avail >= 1 &&
    // avail <= 40` into `(avail - 1) <= 39`, preserving `umin=1, umax=40` on
    // `bpf_xdp_load_bytes`'s `ARG_CONST_SIZE` register.
    let mut avail = unsafe { core::ptr::read_volatile(&avail_raw) };
    if avail == 0 {
        return host_screen::IPV4_OPT_SCAN_MALFORMED;
    }
    if avail > 40 {
        avail = 40;
    }
    let mut opts = [0u8; 40];
    let rc = unsafe {
        bpf_xdp_load_bytes(
            md,
            opt_start,
            opts.as_mut_ptr() as *mut c_void,
            avail,
        )
    };
    if rc < 0 {
        return host_screen::IPV4_OPT_SCAN_MALFORMED;
    }
    xpf_global_scan_ipv4_opts_buf(&opts as *const [u8; 40], avail, opt_total)
}

#[inline(never)]
fn scan_ipv6_ext_copy(
    md: *mut xdp_md,
    l3_off: u16,
    payload_len: u16,
    first_nh: u8,
    pkt_cap_len: u32,
) -> u64 {
    let mut st = host_screen::V6ScanState::new(l3_off, payload_len, first_nh);
    let mut hdr = [0u8; 8];
    for _ in 0..MAX_EXT_HDRS {
        let off = st.offset;
        if off >= pkt_cap_len {
            break;
        }
        let rem = pkt_cap_len - off;
        let avail_raw = if rem > 8 { 8 } else { rem };
        let mut avail = unsafe { core::ptr::read_volatile(&avail_raw) };
        if avail < 2 {
            break;
        }
        if avail > 8 {
            avail = 8;
        }
        let rc = unsafe { bpf_xdp_load_bytes(md, off, hdr.as_mut_ptr() as *mut c_void, avail) };
        if rc < 0 {
            break;
        }
        if xpf_global_scan_ipv6_step_buf(
            &hdr as *const [u8; 8],
            avail,
            pkt_cap_len,
            &mut st as *mut host_screen::V6ScanState,
        ) == 0
        {
            break;
        }
    }
    st.finalize()
}

#[inline(never)]
fn host_screen_gate(xdp: &XdpContext, pkt: &ParsedPacket, ifindex: u32) -> bool {
    let md = xdp.ctx as *mut xdp_md;
    let l3_off = pkt.l3_offset as usize;
    if l3_off > 64 {
        return false;
    }
    let packed_verdict = match pkt.addr_family {
        AF_INET => {
            // Read the 10-byte IPv4 header slice ONCE up front (never `len == 1`,
            // which LLVM folds into `ptr >= data_end` / `BPF_JGE` rejected on
            // Linux 7.0).
            let (ihl, packed_hdr, pkt_cap_len) = {
                let data = unsafe { (*md).data as usize };
                let data_end = unsafe { (*md).data_end as usize };
                let Some(iph) = (unsafe { read_bytes(data, data_end, l3_off, 10) }) else {
                    return false;
                };
                let ihl = ((iph[0] & 0x0f) as u32) * 4;
                if ihl < 20 || ihl > 60 {
                    return false;
                }
                let total_len = u16::from_be_bytes([iph[2], iph[3]]) as u64;
                let frag_field = u16::from_be_bytes([iph[6], iph[7]]) as u64;
                let wire_proto = iph[9] as u64;
                let pkt_cap_len = if data_end > data { data_end - data } else { 0 };
                let v4_flags_in_capture = (pkt_cap_len >= l3_off + (ihl as usize) + 14) as u64;
                let packed = (ihl as u64)
                    | (total_len << 8)
                    | (frag_field << 24)
                    | (wire_proto << 40)
                    | (v4_flags_in_capture << 48);
                (ihl, packed, pkt_cap_len as u32)
            };
            let opt_scan = if ihl > 20 {
                scan_ipv4_opts_copy(md, (l3_off as u32) + 20, ihl - 20, pkt_cap_len)
            } else {
                0
            };
            xpf_global_host_screen_v4_verdict(pkt as *const ParsedPacket, packed_hdr, opt_scan)
        }
        AF_INET6 => {
            let (payload_len, first_nh, pkt_cap_len) = {
                let data = unsafe { (*md).data as usize };
                let data_end = unsafe { (*md).data_end as usize };
                let Some(ip6) = (unsafe { read_bytes(data, data_end, l3_off, 7) }) else {
                    return false;
                };
                let pkt_cap_len = if data_end > data { data_end - data } else { 0 };
                (u16::from_be_bytes([ip6[4], ip6[5]]), ip6[6], pkt_cap_len as u32)
            };
            if eh_class(first_nh) == EH_CLASS_TERMINAL {
                xpf_global_host_screen_v6_verdict(pkt as *const ParsedPacket, 0, first_nh as u32)
            } else {
                let scan = scan_ipv6_ext_copy(md, l3_off as u16, payload_len, first_nh, pkt_cap_len);
                xpf_global_host_screen_v6_verdict(pkt as *const ParsedPacket, scan, 1u32 << 8)
            }
        }
        _ => return false,
    };
    if packed_verdict == 0 {
        return false;
    }
    xpf_global_host_screen_policy(pkt as *const ParsedPacket, ifindex, packed_verdict) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_host_screen_policy(
    pkt: *const ParsedPacket,
    ifindex: u32,
    packed_verdict: u32,
) -> u32 {
    if pkt.is_null() || packed_verdict == 0 {
        return 0;
    }
    let pkt_ref = unsafe { &*pkt };
    let trips = (packed_verdict & 0xffff) as u16;
    let parse_err = (packed_verdict >> 16) != 0;

    let ingress_key = UserspaceWgIngressZoneKey {
        ifindex,
        vlan_id: if pkt_ref.vlan_present {
            pkt_ref.vlan_id
        } else {
            u16::MAX
        },
        reserved: 0,
    };
    let zone_id = (unsafe { USERSPACE_WG_INGRESS_ZONES.get(&ingress_key) })
        .copied()
        .unwrap_or(0);
    let mut row_present = false;
    let mut zone_mask = 0u16;
    let mut map_populated = false;
    if zone_id != 0 {
        if let Some(&m) = unsafe { USERSPACE_HOST_SCREEN.get(&zone_id) } {
            row_present = true;
            zone_mask = m;
        } else {
            let sentinel_key = host_screen::HOST_SCREEN_POPULATED_SENTINEL_KEY;
            if let Some(&s) = unsafe { USERSPACE_HOST_SCREEN.get(&sentinel_key) } {
                map_populated = s != 0;
            }
        }
    }

    match host_screen::host_malformed_disposition(
        zone_id != 0,
        map_populated,
        row_present,
        zone_mask,
        trips,
        parse_err,
    ) {
        host_screen::HostScreenDisposition::Pass => 0,
        host_screen::HostScreenDisposition::Drop => 1,
        host_screen::HostScreenDisposition::Alarm => {
            let _ = xpf_global_incr_fallback_stat(USERSPACE_FALLBACK_REASON_HOST_SCREEN_ALARM);
            0
        }
    }
}

// #15854: outlined like the other map-touching helpers (#14851
// shape): this resolver's WG-key construction and two map reads
// were inlined at both call sites (WG steer + worker claim) and
// re-walked under every calling state. One subprogram walk instead;
// measured with the LAND/binding outlines. Current results are in
// pkg/dataplane/userspace_xdp_gate_verdict.json (hashes in
// pkg/dataplane/userspace_xdp_manifest.json); regenerate with
// `make generate-userspace-xdp` (which runs cmd/shimverify). Do not re-inline
// without re-measuring through cmd/shimverify.
#[inline(always)]
fn wg_zone_admits_packet(pkt: &ParsedPacket, ingress_ifindex: u32, listener_only: bool) -> bool {
    xpf_global_wg_zone_admits_packet(
        pkt as *const ParsedPacket,
        ingress_ifindex,
        listener_only as u32,
    ) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_wg_zone_admits_packet(
    pkt: *const ParsedPacket,
    ifindex: u32,
    listener_only: u32,
) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    let port = if listener_only != 0 {
        0
    } else {
        if pkt.protocol != PROTO_UDP || pkt.flow_dst_port == 0 {
            return 0;
        }
        pkt.flow_dst_port
    };
    let ingress_key = UserspaceWgIngressZoneKey {
        ifindex,
        vlan_id: if pkt.vlan_present {
            pkt.vlan_id
        } else {
            u16::MAX
        },
        reserved: 0,
    };
    let Some(zone_id) = (unsafe { USERSPACE_WG_INGRESS_ZONES.get(&ingress_key) }) else {
        return 0;
    };
    if *zone_id == 0 {
        return 0;
    }
    let admission_key = UserspaceWgAdmissionKey {
        zone_id: *zone_id,
        port,
        addr_family: pkt.addr_family,
        pad: [0; 3],
        addr: pkt.dst_addr,
        reserved: [0; 2],
    };
    unsafe { USERSPACE_WG_ZONE_ADMISSION.get(&admission_key) }.is_some() as u32
}

/// #16841: true when a hop-limit-0 IPv6 packet must be rejected at
/// local delivery: the destination is already known local (callers
/// gate on `is_local_destination`) and the knob is unset. IPv4 and
/// hop-limit>=1 never drop here; transit never reaches this helper.
#[inline(always)]
fn zero_hop_limit_local_drop_shim(pkt: &ParsedPacket, ctrl_flags: u32) -> bool {
    pkt.addr_family == AF_INET6
        && pkt.hop_limit == 0
        && (ctrl_flags & USERSPACE_CTRL_FLAG_NO_IPV6_REJECT_ZERO_HOP_LIMIT) == 0
}

#[inline(always)]
fn is_local_destination(pkt: &ParsedPacket, domain: u32) -> bool {
    xpf_global_is_local_destination(pkt as *const ParsedPacket, domain) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_is_local_destination(pkt: *const ParsedPacket, domain: u32) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    match pkt.addr_family {
        AF_INET => unsafe {
            USERSPACE_LOCAL_V4
                .get(&UserspaceLocalV4Key {
                    domain,
                    addr: pkt.dst_v4,
                })
                .is_some() as u32
        },
        AF_INET6 => unsafe {
            USERSPACE_LOCAL_V6
                .get(&UserspaceLocalV6Key {
                    domain,
                    addr: pkt.dst_addr,
                })
                .is_some() as u32
        },
        // #20445: non-IP families (notably AF_MPLS) are transit unless
        // explicitly proved local; never fall through to local-control pass
        // in degraded modes.
        _ => 0,
    }
}

#[inline(always)]
fn is_icmp_to_interface_nat_local(pkt: &ParsedPacket, domain: u32) -> bool {
    xpf_global_is_icmp_to_interface_nat_local(pkt as *const ParsedPacket, domain) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_is_icmp_to_interface_nat_local(
    pkt: *const ParsedPacket,
    domain: u32,
) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    match pkt.addr_family {
        AF_INET => {
            // Echo reply (0) must reach the kernel for locally-originated
            // pings, since the kernel matches replies to the ping process.
            // Echo request (8) is also allowed here so inbound requests to
            // interface-local/NAT destinations are delivered to the kernel.
            if pkt.protocol != PROTO_ICMP || (pkt.icmp_type != 8 && pkt.icmp_type != 0) {
                return 0;
            }
            unsafe {
                USERSPACE_INTERFACE_NAT_V4.get(&UserspaceInterfaceNatV4Key {
                    domain,
                    addr: pkt.dst_v4,
                })
            }
            .is_some() as u32
        }
        AF_INET6 => {
            if pkt.protocol != PROTO_ICMPV6 || (pkt.icmp_type != 128 && pkt.icmp_type != 129) {
                return 0;
            }
            unsafe {
                USERSPACE_INTERFACE_NAT_V6.get(&UserspaceInterfaceNatV6Key {
                    domain,
                    addr: pkt.dst_addr,
                })
            }
            .is_some() as u32
        }
        _ => 0,
    }
}

// #14851: outlined (the `incr_fallback_stat` rationale above): the
// interface-NAT key construction and map reads are explored once
// instead of at every caller. Largest single saving of the set.
#[inline(always)]
fn is_interface_nat_destination(pkt: &ParsedPacket, domain: u32) -> bool {
    xpf_global_is_interface_nat_destination(pkt as *const ParsedPacket, domain) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_is_interface_nat_destination(
    pkt: *const ParsedPacket,
    domain: u32,
) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    // ICMP errors (TTL Exceeded, Unreachable, etc.) to NAT addresses must NOT
    // be passed to the kernel — they need embedded-ICMP NAT reversal in the
    // userspace helper.  Return false so they fall through to XSK redirect.
    if pkt.protocol == PROTO_ICMP
        && (pkt.icmp_type == 3 || pkt.icmp_type == 11 || pkt.icmp_type == 4 || pkt.icmp_type == 12)
    {
        return 0;
    }
    if pkt.protocol == PROTO_ICMPV6 && pkt.icmp_type >= 1 && pkt.icmp_type <= 4 {
        return 0;
    }
    match pkt.addr_family {
        AF_INET => unsafe {
            USERSPACE_INTERFACE_NAT_V4.get(&UserspaceInterfaceNatV4Key {
                domain,
                addr: pkt.dst_v4,
            })
        }
        .is_some() as u32,
        AF_INET6 => unsafe {
            USERSPACE_INTERFACE_NAT_V6.get(&UserspaceInterfaceNatV6Key {
                domain,
                addr: pkt.dst_addr,
            })
        }
        .is_some() as u32,
        _ => 0,
    }
}

// #16660: is this packet's destination a configured v6 proxy-NDP target
// in this routing domain? IPv6-only by construction (the map has no v4
// sibling); outlined like is_interface_nat_destination (#14851).
#[inline(always)]
fn is_proxy_ndp_destination(pkt: &ParsedPacket, domain: u32) -> bool {
    xpf_global_is_proxy_ndp_destination(pkt as *const ParsedPacket, domain) != 0
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_is_proxy_ndp_destination(
    pkt: *const ParsedPacket,
    domain: u32,
) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    match pkt.addr_family {
        AF_INET6 => unsafe {
            USERSPACE_PROXY_NDP_V6
                .get(&UserspaceProxyNdpV6Key {
                    domain,
                    addr: pkt.dst_addr,
                })
                .is_some() as u32
        },
        _ => 0,
    }
}

// #14851: outlined (the `incr_fallback_stat` rationale above), the
// `session_action_for_key` shape for the live session map.
#[inline(always)]
fn live_userspace_session_action(pkt: &ParsedPacket) -> u8 {
    xpf_global_live_userspace_session_action(pkt as *const ParsedPacket) as u8
}

#[allow(private_interfaces)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn xpf_global_live_userspace_session_action(pkt: *const ParsedPacket) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let pkt = unsafe { &*pkt };
    let key = UserspaceSessionKey {
        addr_family: pkt.addr_family,
        protocol: pkt.protocol,
        pad: 0,
        src_port: pkt.flow_src_port,
        dst_port: pkt.flow_dst_port,
        src_addr: pkt.src_addr,
        dst_addr: pkt.dst_addr,
    };
    unsafe { USERSPACE_SESSIONS.get(&key).copied() }.unwrap_or(0) as u32
}

/// #9901 (F-075): the L4 tuple for a FIRST fragment, whose L4 header is
/// legitimately partial. `declared_end` is the declared-datagram bound (a pure
/// scalar from `parse_ipv4`); every span is scalar-checked against it BEFORE
/// the corresponding read, which itself runs against the real capture end —
/// the verifier proves packet bounds only against that value.
///
/// TCP takes the tuple-tolerant shape: the 4 port bytes must be covered
/// (else None, and the caller punts under the no-L4 marker), while the flags
/// byte is read when covered and zero otherwise — a minimum legal first
/// fragment carries 8 L4 bytes, which names the tuple but not the flags.
/// #16007: that zero is UNKNOWN, not "no flags set": `write_userspace_meta`
/// stamps `tcp_flags_unknown` for it, and the worker fails closed on it
/// (see `meta_l4_flags_unknown` in userspace-dp).
/// Every other protocol runs the standard arms against the same declared
/// end (UDP's 8/9-byte and ICMP's 8-byte spans fit a minimum first fragment;
/// short of that the caller punts rather than dropping).
#[inline(always)]
fn first_fragment_l4(
    data: usize,
    data_end: usize,
    declared_end: usize,
    l4_offset: u16,
    protocol: u8,
) -> Option<(u16, u8, u16, u16, u8, bool)> {
    if protocol == PROTO_TCP {
        if declared_end < l4_offset as usize + 4 {
            return None;
        }
        let ports = unsafe { read_bytes(data, data_end, l4_offset as usize, 4) }?;
        let flags = if declared_end >= l4_offset as usize + 14 {
            unsafe { read_bytes(data, data_end, l4_offset as usize + 13, 1) }.map_or(0, |b| b[0])
        } else {
            0
        };
        return Some((
            l4_offset,
            flags,
            u16::from_be_bytes([ports[0], ports[1]]),
            u16::from_be_bytes([ports[2], ports[3]]),
            0,
            false,
        ));
    }
    parse_l4(data, data_end, l4_offset, protocol, declared_end)
}

/// #8249: `#[inline(always)]` is LOAD-BEARING for verifier headroom, not a
/// performance hint.
///
/// Without it LLVM emits `parse_l4` as a BPF SUBPROGRAM, and a BPF-to-BPF call
/// is verified once per distinct calling state. `parse_l4` has four source
/// call sites: two in `parse_ipv4`, one in `parse_ipv6`, and one in
/// `first_fragment_l4`; neither GRE inner classifier calls it. Measured on the
/// real kernel verifier (`make generate` -> `shimverify`, no
/// `XPF_SHIM_ALLOW_LOW_HEADROOM`):
///
/// Both figures measured at commit `a02e55248`, and quoted against the 15%
/// install-blocking floor (~850,000 processed insns) rather than the 1,000,000
/// kernel cap — a shape that fits under the cap can still be unshippable
/// (#8241).
///
/// | | processed insns | total_states | slack to the 15% floor |
/// |---|---:|---:|---:|
/// | subprogram, at `a02e55248` | 795,764 | 43,377 | 54,236 |
/// | inlined, at `a02e55248` | 497,050 | 25,509 | 352,950 |
///
/// 298,714 instructions and 41% of the verifier's states. Removing this
/// attribute does not fail a test — it silently spends a third of the object's
/// budget, which is how the shim reached 0.92% headroom before #4555.
///
/// It also answers a request rather than being an opportunistic saving. #8274
/// step 3 (worker WireGuard decap) spent ~110,000 insns and left this trend in
/// its PR body, measured at `dc9c9d801`: "master 31.38% -> step 2 23.20% ->
/// 20.42% ... two thirds of the margin is gone ... buy headroom back rather
/// than assume it is there". Re-measured at `a02e55248`, a descendant of
/// `dc9c9d801`, the 795,764 / 20.42% control above IS that figure, so this
/// change puts back more than all of what step 3 spent.
///
/// THE COST, so a later editor prices it before growing this function:
/// Four source call sites become EIGHT inlined copies: `parse_ipv4` and
/// `parse_ipv6` are themselves `#[inline(always)]` at two callers each, and
/// `first_fragment_l4` is inlined into `parse_ipv4`. Thus the two direct IPv4
/// sites and the first-fragment site each duplicate twice, as does the IPv6
/// site: (2 + 1 + 1) × 2 = 8. That is a large net win today only because the
/// per-calling-state re-verification it removes is worth far more than the
/// duplication it adds. Grow `parse_l4` and you pay 8x — re-measure before
/// assuming the trade still holds.
///
/// NOT IN TENSION with `classify_native_gre_inner_ipv4` and
/// `classify_native_gre_inner_ipv6` roughly 1,400–1,500 lines up. The IPv4
/// classifier is deliberately `#[inline(never)]`; the IPv6 classifier has no
/// forced inline attribute. They are the opposite shape: LARGE
/// (1,848 and 2,160 bytes) and reached from ONE call site each, so outlining
/// buys state isolation for a cold path and costs no repeated walk. `parse_l4`
/// is small and expands to eight copies, so outlining bought nothing and paid
/// repeated walks. The lever is bidirectional; the shape decides the direction,
/// and "make them consistent" would be a regression whichever way it was applied.
///
/// A NOTE ON FIGURES HERE. Dated headroom measurements rot within days: this
/// file has carried four successive control figures inside a single issue's
/// lifetime, each stale by the next merge that touched the crate, because a
/// headroom number without the sha it was measured at is a trap. #8249 twice
/// sent someone to reason against a moved figure, which is most of what that
/// issue cost. State relationships that do not move instead: carrying fits,
/// consuming does not, and the install-blocking ceiling is the 15% floor, not
/// the 1M cap. Current results are in
/// pkg/dataplane/userspace_xdp_gate_verdict.json (object/source hashes in
/// pkg/dataplane/userspace_xdp_manifest.json); regenerate with
/// `make generate-userspace-xdp` (which runs cmd/shimverify).
/// `declared_end` (#9901, F-075) is the caller's bound on how far L4 reads
/// may go — the IPv4 declared-datagram end, a pure scalar. Every arm below
/// scalar-checks its span against it BEFORE reading; the reads themselves
/// run against the real capture end, which is the only value the verifier
/// proves packet bounds against. `parse_ipv6` has no declared bound and passes
/// `data_end`, which makes every check vacuous.
#[inline(always)]
fn parse_l4(
    data: usize,
    data_end: usize,
    l4_offset: u16,
    protocol: u8,
    declared_end: usize,
) -> Option<(u16, u8, u16, u16, u8, bool)> {
    match protocol {
        PROTO_TCP => {
            // Span first (scalar), read second (packet): the 14-byte span,
            // then the data-offset span once the byte is known.
            if declared_end < l4_offset as usize + 14 {
                return None;
            }
            let bytes = unsafe { read_bytes(data, data_end, l4_offset as usize, 14) }?;
            let data_offset = ((bytes[12] >> 4) as u16) * 4;
            if data_offset < 20 {
                return None;
            }
            if declared_end < l4_offset as usize + data_offset as usize {
                return None;
            }
            unsafe { read_bytes(data, data_end, l4_offset as usize, data_offset as usize) }?;
            Some((
                l4_offset.checked_add(data_offset)?,
                bytes[13],
                u16::from_be_bytes([bytes[0], bytes[1]]),
                u16::from_be_bytes([bytes[2], bytes[3]]),
                0,
                false,
            ))
        }
        PROTO_UDP => {
            // #8274: the FIRST PAYLOAD BYTE is captured here, not downstream.
            // For a WireGuard datagram it is the message type, and the shim
            // needs it to decide whether the record is a handshake (kernel) or
            // transport data (worker). Reading it at `pkt.payload_offset` in
            // `wg_steer_to_kernel` was tried and the kernel verifier REJECTED
            // the object — that offset arrives through a `ParsedPacket` field
            // with a wide `var_off`, and neither a hand-rolled deref, nor
            // `read_bytes`, nor the documented narrowing mask made it
            // trackable. See `wg_classify` for the full record.
            //
            // TRY THE 9-BYTE READ FIRST AND RETURN FROM INSIDE IT. Splitting it
            // into "8-byte header read, then a second 9-byte read whose result
            // is merged with a constant" was ALSO rejected
            // (`invalid access to packet, off=0 size=1, r=0`): the two reads
            // share a base, and after the merge the 1-byte load is dominated by
            // the EIGHT-byte bound, which does not cover offset 8. This shape
            // gives each read exactly one dominating check — the "branch merges
            // lose packet range" hazard CLAUDE.md records, in its packet-read
            // form.
            //
            // The 8-byte fallback below is NOT dead: a zero-length UDP payload
            // is legal (a WireGuard keepalive is a type-4 record with an empty
            // payload, but plenty of other UDP has none at all), and it must
            // still parse and yield its ports.
            // #9901: the 9-byte fast path additionally requires the 9th byte
            // inside the DECLARED datagram — past it lies pad/slack, whose
            // value must not steer WireGuard classification. The scalar gate
            // wraps the read without merging packet checks, so the #8274
            // one-dominating-check-per-read shape is preserved.
            if declared_end >= l4_offset as usize + 9 {
                if let Some(b) = unsafe { read_bytes(data, data_end, l4_offset as usize, 9) } {
                    return Some((
                        l4_offset.checked_add(8)?,
                        0,
                        u16::from_be_bytes([b[0], b[1]]),
                        u16::from_be_bytes([b[2], b[3]]),
                        0,
                        wg_record_is_transport_data(Some(b[8])),
                    ));
                }
            } else if declared_end < l4_offset as usize + 8 {
                return None;
            }
            let bytes = unsafe { read_bytes(data, data_end, l4_offset as usize, 8) }?;
            Some((
                l4_offset.checked_add(8)?,
                0,
                u16::from_be_bytes([bytes[0], bytes[1]]),
                u16::from_be_bytes([bytes[2], bytes[3]]),
                0,
                false,
            ))
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            if declared_end < l4_offset as usize + 8 {
                return None;
            }
            let bytes = unsafe { read_bytes(data, data_end, l4_offset as usize, 8) }?;
            Some((
                l4_offset.checked_add(8)?,
                0,
                u16::from_be_bytes([bytes[4], bytes[5]]),
                0,
                bytes[0],
                wg_record_is_transport_data(None),
            ))
        }
        _ => Some((l4_offset, 0, 0, 0, 0, false)),
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
