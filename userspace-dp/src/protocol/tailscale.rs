//! Control-socket wire shapes for native Tailscale dataplane termination
//! (`tsnet` over AF_XDP, #19578).
//!
//! All control-socket verbs (`tailscale_claim`, `tailscale_sync_peers`,
//! `tailscale_drain_punt`, `tailscale_status`) are purely additive and carried
//! under `ControlRequest.tailscale` / `ControlResponse.tailscale` so existing
//! control verbs and older/newer peers stay wire-compatible.

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

use super::null_tolerant_vec;

/// Secret hex string wrapper that redacts in `Debug` and zeroizes its backing
/// buffer on `Drop` without blocking struct-update (`..Default::default()`)
/// syntax on enclosing wire structs.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct SecretHex(pub(crate) String);

impl Deref for SecretHex {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretHex {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for SecretHex {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl fmt::Debug for SecretHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str("\"\"")
        } else {
            f.write_str("\"<redacted>\"")
        }
    }
}

impl Drop for SecretHex {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Serialize for SecretHex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretHex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

/// Request payload carried by `ControlRequest.tailscale` for `tailscale_*` verbs.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscaleControlRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<TailscaleClaimRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_sync: Option<TailscalePeerSyncRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derp_inject: Option<TailscaleDerpInjectRequest>,
    #[serde(default)]
    pub max_punt_drain: u32,
}

/// Injects an inbound DERP-relayed WireGuard handshake or encrypted transport
/// frame from the Go controller into `TailscaleRuntime` (#19619).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscaleDerpInjectRequest {
    #[serde(default)]
    pub from_pub_hex: String,
    #[serde(default)]
    pub payload_hex: String,
}

/// Claims/updates (or releases) the Tailscale UDP transport port and fast-path runtime state.
#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscaleClaimRequest {
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub listen_port: u16,
    #[serde(default)]
    pub transport_addr: String,
    #[serde(default)]
    pub transport_addr6: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub routing_instance: String,
    #[serde(default)]
    pub no_transport_checksum: bool,
    #[serde(default)]
    pub ha_rg_id: i32,
    #[serde(default)]
    pub ha_active: bool,
    #[serde(default)]
    pub derp_bulk_shed: bool,
    #[serde(default)]
    pub punt_queue_capacity: u32,
    /// Optional logical interface index for `interface` (resolved by Go when available).
    #[serde(default)]
    pub logical_ifindex: i32,
    /// When true, releases the Tailscale UDP claim and clears peers/engine state.
    #[serde(default)]
    pub release: bool,
    /// Local X25519 private key in hex (deserialize-only secret; never serialized).
    #[serde(default, skip_serializing)]
    pub tailscale_local_privkey_hex: SecretHex,
}

impl fmt::Debug for TailscaleClaimRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TailscaleClaimRequest")
            .field("interface", &self.interface)
            .field("listen_port", &self.listen_port)
            .field("transport_addr", &self.transport_addr)
            .field("transport_addr6", &self.transport_addr6)
            .field("zone", &self.zone)
            .field("routing_instance", &self.routing_instance)
            .field("no_transport_checksum", &self.no_transport_checksum)
            .field("ha_rg_id", &self.ha_rg_id)
            .field("ha_active", &self.ha_active)
            .field("derp_bulk_shed", &self.derp_bulk_shed)
            .field("punt_queue_capacity", &self.punt_queue_capacity)
            .field("logical_ifindex", &self.logical_ifindex)
            .field("release", &self.release)
            .field(
                "tailscale_local_privkey_hex",
                &self.tailscale_local_privkey_hex,
            )
            .finish()
    }
}

/// Syncs Tailscale peers, AllowedIPs, endpoints, tailnet PacketFilter ACLs
/// (#19966), and pre-negotiated WireGuard fast-path session keys into
/// `userspace-dp`'s `#19592` lock-free `WgEngine`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscalePeerSyncRequest {
    #[serde(default)]
    pub interface: String,
    #[serde(default, deserialize_with = "null_tolerant_vec")]
    pub peers: Vec<TailscalePeerWire>,
    #[serde(default)]
    pub packet_filter_enforced: bool,
    #[serde(default, deserialize_with = "null_tolerant_vec")]
    pub packet_filter: Vec<TailscaleFilterRuleWire>,
}

/// One control-plane Tailnet ACL PacketFilter rule (#19966).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscaleFilterRuleWire {
    #[serde(default, deserialize_with = "null_tolerant_vec")]
    pub src_ips: Vec<String>,
    #[serde(default, deserialize_with = "null_tolerant_vec")]
    pub dst_ports: Vec<TailscaleNetPortRangeWire>,
    #[serde(default, deserialize_with = "null_tolerant_vec")]
    pub ip_proto: Vec<u8>,
}

/// Destination IP/CIDR/range and port range in a Tailnet ACL PacketFilter rule.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscaleNetPortRangeWire {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub port_first: u16,
    #[serde(default)]
    pub port_last: u16,
}

/// One Tailscale peer record pushed from the Go coordination plane.
#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscalePeerWire {
    #[serde(default)]
    pub public_key_hex: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default, deserialize_with = "null_tolerant_vec")]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub derp_region: u16,
    #[serde(default)]
    pub local_index: u32,
    #[serde(default)]
    pub peer_index: u32,
    /// Symmetric WG transport send key in hex (deserialize-only secret).
    #[serde(default, skip_serializing)]
    pub tailscale_send_key_hex: SecretHex,
    /// Symmetric WG transport recv key in hex (deserialize-only secret).
    #[serde(default, skip_serializing)]
    pub tailscale_recv_key_hex: SecretHex,
    #[serde(default)]
    pub initiator: bool,
    #[serde(default)]
    pub remove: bool,
}

impl fmt::Debug for TailscalePeerWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TailscalePeerWire")
            .field("public_key_hex", &self.public_key_hex)
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("derp_region", &self.derp_region)
            .field("local_index", &self.local_index)
            .field("peer_index", &self.peer_index)
            .field("tailscale_send_key_hex", &self.tailscale_send_key_hex)
            .field("tailscale_recv_key_hex", &self.tailscale_recv_key_hex)
            .field("initiator", &self.initiator)
            .field("remove", &self.remove)
            .finish()
    }
}

/// Response payload carried by `ControlResponse.tailscale`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscaleControlResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TailscaleStatusWire>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_tolerant_vec"
    )]
    pub punted: Vec<TailscalePuntPacketWire>,
}

/// One control/DISCO/STUN/handshake datagram punted from AF_XDP to Go.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscalePuntPacketWire {
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_ip: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub payload_hex: String,
}

/// Live Tailscale dataplane status and fast-path telemetry.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscaleStatusWire {
    #[serde(default)]
    pub claimed: bool,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub listen_port: u16,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub routing_instance: String,
    #[serde(default)]
    pub ha_rg_id: i32,
    #[serde(default)]
    pub ha_active: bool,
    #[serde(default)]
    pub no_transport_checksum: bool,
    #[serde(default)]
    pub derp_bulk_shed: bool,
    #[serde(default)]
    pub peer_count: u32,
    #[serde(default)]
    pub wg_fastpath_rx_packets: u64,
    #[serde(default)]
    pub wg_fastpath_rx_bytes: u64,
    #[serde(default)]
    pub wg_fastpath_tx_packets: u64,
    #[serde(default)]
    pub wg_fastpath_tx_bytes: u64,
    #[serde(default)]
    pub wg_fastpath_drops: u64,
    #[serde(default)]
    pub disco_admitted: u64,
    #[serde(default)]
    pub disco_evictions: u64,
    #[serde(default)]
    pub stun_punted: u64,
    #[serde(default)]
    pub handshake_punted: u64,
    #[serde(default)]
    pub derp_shed: u64,
    #[serde(default)]
    pub punt_queue_depth: u32,
    #[serde(default)]
    pub punt_queue_drops: u64,
    #[serde(default)]
    pub ha_standby_drops: u64,
    #[serde(default, deserialize_with = "null_tolerant_vec")]
    pub peers: Vec<TailscalePeerStatusWire>,
}

/// Per-peer dataplane status row returned in `TailscaleStatusWire.peers`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct TailscalePeerStatusWire {
    #[serde(default)]
    pub public_key_hex: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default, deserialize_with = "null_tolerant_vec")]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub derp_region: u16,
    #[serde(default)]
    pub has_session: bool,
    #[serde(default)]
    pub rx_packets: u64,
    #[serde(default)]
    pub tx_packets: u64,
}
