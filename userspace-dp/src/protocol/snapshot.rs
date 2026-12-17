//! Configuration snapshot DTOs published by the daemon over the control
//! socket. Maps the daemon's typed Junos config into the wire shapes the
//! Rust userspace dataplane consumes. See `protocol/mod.rs` for the
//! domain split overview (#1325).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::cos::ClassOfServiceSnapshot;
use super::mpls::MplsConfigSnapshot;
use super::nat::{
    DestinationNATRuleSnapshot, NAT64RuleSnapshot, Nptv6RuleSnapshot, SourceNATRuleSnapshot,
    StaticNATRuleSnapshot,
};
pub(crate) use super::pmech::{
    IpsecBindlessSelectorSnapshot, IpsecMainRouteNextHopSnapshot, IpsecMainRouteSnapshot,
    IpsecPMechInventorySnapshot, IpsecPMechTunnelRowSnapshot, IpsecTrafficSelectorSnapshot,
};
use super::security::{
    AddressBookSnapshot, AppCatalogEntry, FirewallFilterSnapshot, FlowExportSnapshot,
    GeoIPTableSnapshot, PolicerSnapshot, PolicyRenameAncestry, PolicyRuleSnapshot,
    PolicySessionRebind, ScreenMissingProfileRef, ScreenProfileSnapshot, ThreeColorPolicerSnapshot,
};

/// #16056: `interface_count`/`zone_count`/`policy_count` count the BUILT
/// sections the helper installs (post-quarantine for zones); the apply
/// handler refuses a summary/section mismatch at protocol v68.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SnapshotSummary {
    #[serde(rename = "host_name")]
    pub host_name: String,
    #[serde(rename = "dataplane_type")]
    pub dataplane_type: String,
    #[serde(rename = "interface_count")]
    pub interface_count: usize,
    #[serde(rename = "zone_count")]
    pub zone_count: usize,
    #[serde(rename = "policy_count")]
    pub policy_count: usize,
    #[serde(rename = "scheduler_count")]
    pub scheduler_count: usize,
    #[serde(rename = "ha_enabled")]
    pub ha_enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct InterfaceSnapshot {
    pub name: String,
    #[serde(default)]
    pub zone: String,
    /// Bare routing-instance name this interface belongs to ("" = the
    /// default instance). Used to scope connected routes rebuilt from
    /// interface addresses to the owning routing table (#2388). Additive
    /// via serde default: absent on snapshots from an old Go binary, in
    /// which case the interface is treated as the default instance (the
    /// pre-#2388 global behavior).
    #[serde(rename = "routing_instance", default)]
    pub routing_instance: String,
    /// #7160 (#2387): the ROUTING DOMAIN id for `routing_instance` —
    /// `config.StableRoutingInstanceTableID(name)` for a named instance, 0 for
    /// the default instance. Folded into `SessionKey.routing_domain` for every
    /// flow that ingresses on this interface, so two routing instances sharing
    /// a 5-tuple are two conntrack entries instead of one colliding entry.
    ///
    /// The NUMBER is decided in Go (`routingInstanceDomain`,
    /// pkg/dataplane/userspace/routes.go) and never re-derived here. Hashing
    /// the name independently in Rust would be a second spelling of one fact
    /// that can drift; the value also has to mean the same thing on the HA
    /// peer, and "both nodes ran the same Go function over the same config"
    /// is the property that makes that true by construction.
    ///
    /// Additive via serde default: absent on snapshots from an old Go binary,
    /// in which case every interface is domain 0 — the pre-#7160 behaviour
    /// exactly, and correct for every single-instance deployment.
    #[serde(rename = "routing_domain", default)]
    pub routing_domain: u32,
    #[serde(rename = "linux_name", default)]
    pub linux_name: String,
    #[serde(rename = "parent_linux_name", default)]
    pub parent_linux_name: String,
    /// #11434: the VLAN unit that receives untagged frames on this interface.
    /// Zero means no native VLAN is configured; emitted on base rows only.
    #[serde(rename = "native_vlan_id", default)]
    pub native_vlan_id: i32,
    /// The interface is administratively disabled in the committed config.
    /// Go omits its configured and live addresses from the snapshot, and Rust
    /// honors the flag when deriving connected/local/egress-primary state.
    #[serde(rename = "admin_disabled", default)]
    pub admin_disabled: bool,
    #[serde(default)]
    pub ifindex: i32,
    #[serde(rename = "parent_ifindex", default)]
    pub parent_ifindex: i32,
    #[serde(rename = "rx_queues", default)]
    pub rx_queues: usize,
    #[serde(rename = "vlan_id", default)]
    pub vlan_id: i32,
    /// #19587: 802.1ad QinQ inner C-TAG VID (0 = not QinQ).
    #[serde(rename = "inner_vlan_id", default, skip_serializing_if = "is_zero_i32")]
    pub inner_vlan_id: i32,
    /// #19587: 802.1ad QinQ outer S-TAG TPID (0 = default 0x88a8 when inner_vlan_id > 0).
    #[serde(rename = "outer_tpid", default, skip_serializing_if = "is_zero_u16")]
    pub outer_tpid: u16,
    /// #19587: paired virtual loopback (`lt-*`) peer ifindex (0 = not paired).
    #[serde(rename = "peer_ifindex", default, skip_serializing_if = "is_zero_i32")]
    pub peer_ifindex: i32,
    /// #19587: paired virtual loopback (`lt-*`) peer interface name.
    #[serde(rename = "peer_interface", default, skip_serializing_if = "String::is_empty")]
    pub peer_interface: String,
    #[serde(rename = "local_fabric_member", default)]
    pub local_fabric_member: String,
    #[serde(rename = "lag_parent", default, skip_serializing_if = "String::is_empty")]
    pub lag_parent: String,
    #[serde(rename = "redundancy_group", default)]
    pub redundancy_group: i32,
    /// #15742: Go marks an RG>0 row peer-owned at snapshot build. Only
    /// connected transit prefixes are suppressed for such a row; local
    /// addresses and by-ifindex state are retained for local delivery.
    #[serde(rename = "connected_rg_peer_owned", default)]
    pub connected_rg_peer_owned: bool,
    /// #6722: the security zone this row's IFINDEX egresses into, or "" for
    /// none. Decided by the Go builder (`stampEgressZones`,
    /// `pkg/dataplane/userspace/interfaces.go`); every row sharing an ifindex
    /// carries the SAME value.
    ///
    /// It is NOT `zone` under another name. `zone` is this row's own zone and
    /// feeds the INGRESS attribution (`ifindex_to_zone_id`, #921/#3618).
    /// `egress_zone` answers "does this ifindex identify exactly one zone",
    /// which is the only question the egress half may safely ask once several
    /// configured identities share one netdev — `snapshotLinuxName` collapses a
    /// non-VLAN unit 0 onto its base, a RETH onto its member, and every unit of
    /// an interface-level tunnel onto the tunnel device.
    ///
    /// Deciding it in Go is what closed this class. `zone` is the OUTCOME of
    /// `buildInterfaceZoneMap`'s fan-up/fan-down derivation, and the provenance
    /// that outcome discards — did the operator zone THIS identity, or did it
    /// inherit another's words — is not recoverable from the rows. #6722 tried
    /// four times to reconstruct it here by classifying rows and each spelling
    /// was holed by an unenumerated config shape.
    ///
    /// A plain `String`, not an `Option`, because ABSENT and EMPTY are the same
    /// state at protocol v5: an absent key decodes to `""` via
    /// `#[serde(default)]`, which is also what the builder stamps when it
    /// decides the ifindex identifies no zone, and both answer the 0 sentinel.
    /// Telling them apart would only matter for a snapshot from a control plane
    /// that predates the field, and `apply_snapshot`'s exact-equality version
    /// gate refuses that snapshot before it reaches the builder.
    ///
    /// Read by `forwarding_build::interfaces::populate_interfaces`:
    ///
    /// - nonempty — honoured, but only if some row on the ifindex literally
    ///   carries that zone NAME. A drifted or hostile snapshot can therefore
    ///   never conjure a zone no row on the ifindex named.
    /// - empty — the ifindex resolves the 0 sentinel: no zone pair matches and
    ///   the default policy decides.
    /// - rows on one ifindex disagreeing — drift; fails closed.
    #[serde(rename = "egress_zone", default)]
    pub egress_zone: String,
    #[serde(rename = "unit_count", default)]
    pub unit_count: usize,
    #[serde(default)]
    pub tunnel: bool,
    /// #16059 (fold 2): the tunnel MODE decided by the Go builder for this
    /// row ("gre"/"ip6gre"/"wireguard"/"ipip"/"" ), mirroring the unit's
    /// own tunnel stanza mode, else the interface-level mode it inherits.
    /// Name shape cannot answer this — WireGuard is legally configured on
    /// `gr-0/0/0` names — so the #16059 GRE-input exemption keys on this
    /// field, never on the `gr-` prefix. Additive with serde default:
    /// absent (old Go / tests) decodes to "", which is NOT GRE, so the
    /// conflict gate refuses — fail-closed. Protocol v65.
    #[serde(rename = "tunnel_mode", default)]
    pub tunnel_mode: String,
    /// #6691: the Go control plane resolved that this row's netdev IS a
    /// route-based IPsec tunnel device, so this plane must not bind it.
    ///
    /// Two oracles, one claim (`snapshotSecureTunnel`, round 8): some
    /// `security ipsec vpn <name> bind-interface` NAMES the row's device
    /// (`Config.SecureTunnelNetdevForRef`), OR the netdev the row resolves to
    /// has kernel link kind `xfrm`. The second half sees a live xfrmi the
    /// config no longer describes — a failed `LinkDel` retains one while the
    /// apply proceeds on a deferred error, and a daemon restart leaves an
    /// untracked one — which every config-keyed predicate is blind to. The
    /// wire meaning, type and tag are unchanged, so no protocol bump is owed
    /// for the second half; only the evidence the control plane accepts.
    ///
    /// OWNERSHIP or DEVICE KIND, never name shape. Nothing reserves the `st`
    /// prefix, so a wildcard-authored `st5` with no VPN is an ordinary data
    /// interface, is not an xfrm device, and this stays false. Classifying by
    /// shape here used to strip such an interface of its AF_XDP binding — a
    /// traffic outage on a working NIC.
    ///
    /// Absent from an older Go control plane's snapshot, in which case serde
    /// defaults it to false and an xfrmi would receive a binding it cannot
    /// use. That is the #5619 gap, which both planes' comments rank as less
    /// bad than the outage the shape test caused.
    ///
    /// Serialized only when TRUE, mirroring the Go side's `omitempty`, so a
    /// snapshot with no secure tunnels is byte-identical to the pre-#6691
    /// wire format (`protocol_wire_v1.json`).
    #[serde(
        rename = "secure_tunnel",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub secure_tunnel: bool,
    #[serde(default)]
    pub mtu: i32,
    #[serde(rename = "hardware_addr", default)]
    pub hardware_addr: String,
    #[serde(default)]
    pub addresses: Vec<InterfaceAddressSnapshot>,
    #[serde(rename = "filter_input_v4", default)]
    pub filter_input_v4: String,
    #[serde(rename = "filter_output_v4", default)]
    pub filter_output_v4: String,
    #[serde(rename = "filter_input_v6", default)]
    pub filter_input_v6: String,
    #[serde(rename = "filter_output_v6", default)]
    pub filter_output_v6: String,
    #[serde(
        rename = "cos_shaping_rate_bytes_per_sec",
        alias = "cos_shaping_rate_bps",
        default
    )]
    pub cos_shaping_rate_bytes_per_sec: u64,
    #[serde(rename = "cos_shaping_burst_bytes", default)]
    pub cos_shaping_burst_bytes: u64,
    #[serde(rename = "cos_scheduler_map", default)]
    pub cos_scheduler_map: String,
    #[serde(rename = "cos_dscp_classifier", default)]
    pub cos_dscp_classifier: String,
    #[serde(rename = "cos_ieee8021_classifier", default)]
    pub cos_ieee8021_classifier: String,
    /// #6847: the unit's `classifiers inet-precedence <name>` binding. Empty
    /// (the additive default) for every snapshot a pre-#6847 control plane
    /// publishes, so an older config decodes to "no inet-precedence
    /// classifier" and the BA chain is unchanged. Mutually exclusive with
    /// `cos_dscp_classifier` — both read the same DS field, so the Go commit
    /// gate rejects binding both; if a tolerant-path snapshot carries both
    /// anyway, DSCP is consulted first and wins.
    #[serde(rename = "cos_inet_precedence_classifier", default)]
    pub cos_inet_precedence_classifier: String,
    #[serde(rename = "cos_dscp_rewrite_rule", default)]
    pub cos_dscp_rewrite_rule: String,
    /// #1614 A1: operator-selectable oversubscription policy.
    /// "" or "proportional" (default) → current scheduler unchanged
    /// bit-for-bit. "guarantee-rate" → two-phase waterfill allocator
    /// using `cos_oversubscription_guarantee_fraction`.
    #[serde(rename = "cos_oversubscription_policy", default)]
    pub cos_oversubscription_policy: String,
    /// #1614 A1: Phase 1 budget fraction (0.0..1.0) when
    /// `cos_oversubscription_policy == "guarantee-rate"`. Default 0
    /// (which makes the new allocator a no-op even if mode is set;
    /// belt-and-suspenders).
    #[serde(rename = "cos_oversubscription_guarantee_fraction", default)]
    pub cos_oversubscription_guarantee_fraction: f64,
    /// #1614 A2: priority-low minimum share in bytes per second.
    /// WIRE SURFACE ONLY in PR #1618 — the per-pass `cap_eff`
    /// subtraction in the selector is deferred to a focused
    /// follow-up issue. Default 0 (no min-share). The runtime
    /// reads this field through `CoSInterfaceConfig` to plumb the
    /// value into `CoSInterfaceRuntime`, but no hot-path code
    /// consumes it yet.
    #[serde(rename = "cos_priority_low_min_share_bytes", default)]
    pub cos_priority_low_min_share_bytes: u64,
    /// #3362: per-interface host-inbound-traffic OVERRIDE. Junos models
    /// host-inbound at both the zone level (`ZoneSnapshot`) and the interface
    /// level; the EFFECTIVE admission set for an interface is the UNION of the
    /// two. The control plane carries that already-unioned effective set here,
    /// populated ONLY for an interface that declared an interface-level stanza
    /// (and is not a management/cluster-control lifeline). When
    /// `host_inbound_configured` is true the dataplane keys the host-inbound
    /// admission check by ingress interface (ifindex) instead of the from-zone,
    /// so a service exposed on one interface of a zone is admitted there while
    /// the zone-default set governs the rest. Additive via serde default: an old
    /// Go binary omits the fields and the dataplane falls back to the zone-keyed
    /// check (pre-#3362 behaviour). A present-but-empty override
    /// (`host_inbound_configured` true, empty token vecs) is enforcing
    /// (fail-closed deny-all), matching the zone-level semantics.
    #[serde(rename = "host_inbound_configured", default)]
    pub host_inbound_configured: bool,
    #[serde(rename = "host_inbound_system_services", default)]
    pub host_inbound_system_services: Vec<String>,
    #[serde(rename = "host_inbound_protocols", default)]
    pub host_inbound_protocols: Vec<String>,
    /// #15671: raw protocols-except tokens for ND withdrawal.
    #[serde(rename = "host_inbound_protocols_except", default)]
    pub host_inbound_protocols_except: Vec<String>,
    /// #9821: the STRUCTURAL row identity — `Some(true)` for a logical-unit
    /// row, `Some(false)` for an interface (base) row. Name shape cannot
    /// answer this: a declared interface may itself contain a dot
    /// (`ge-0/0/5.0`), so "contains a dot" reads a dotted base row as a
    /// unit row. The Go builder states which loop emitted the row; this
    /// plane reads it instead of re-deriving it.
    ///
    /// `None` (absent key: old Go, tests, fixtures) falls back to the legacy
    /// name parse — old-Go behavior exactly. No `skip_serializing_if`: the
    /// field serializes as explicit `null` for `None`, pinning it on the
    /// `protocol_wire_v1` contract, while Go always emits the bool.
    #[serde(rename = "is_unit", default)]
    pub is_unit: Option<bool>,
    /// #11404: explicit kernel administrative/operational link state. Missing
    /// means a legacy sender or fixture did not report state, so forwarding
    /// retains the historical assumption that the interface is usable.
    #[serde(rename = "link_up", default, skip_serializing_if = "Option::is_none")]
    pub link_up: Option<bool>,
    /// #19577: true when `family mpls` is configured on this logical interface
    /// unit (admitting EtherType 0x8847 on ingress).
    #[serde(
        rename = "family_mpls",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub family_mpls: bool,
    /// #20933: RFC VRRP virtual MACs (`00:00:5e:00:01:<vrid>` / `02:<vrid>`)
    /// accepted for unicast ingress on this routed interface.
    #[serde(
        rename = "vrrp_virtual_macs",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub vrrp_virtual_macs: Vec<String>,
    /// #20933: non-owner VRRP VIPs configured with `no-accept-data`
    /// (`Accept_Mode=false`) whose host-inbound IP traffic is dropped.
    #[serde(
        rename = "vrrp_no_accept_ips",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub vrrp_no_accept_ips: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct InterfaceAddressSnapshot {
    pub family: String,
    pub address: String,
    #[serde(default)]
    pub scope: i32,
    /// #15155: the operator's designated `primary` address on the
    /// owning unit. The Go builder sorts addresses for a deterministic
    /// wire, so without this marker pick_interface_v4/v6 used whichever
    /// address sorted first as a string. No `skip_serializing_if`: the
    /// false default stays on the wire so `protocol_wire_v1.json` pins
    /// the key, mirroring `scope`. An absent key (old Go) decodes
    /// false and every pick keeps the order-based rule.
    #[serde(default)]
    pub primary: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct RouteSnapshot {
    pub table: String,
    pub family: String,
    pub destination: String,
    #[serde(rename = "next_hops", default)]
    pub next_hops: Vec<String>,
    /// #11402: parallel per-leg ECMP weights, preserving kernel leg order.
    /// `weight = Hops + 1` from Linux `Route.MultiPath[].Hops`, range 1..=256;
    /// single-path routes carry weight 1. Missing/short/zero entries default
    /// to 1 (old-helper/backward compatibility); legs are never reordered.
    #[serde(rename = "next_hop_weights", default)]
    pub next_hop_weights: Vec<u32>,
    #[serde(default)]
    pub discard: bool,
    #[serde(default)]
    pub reject: bool,
    /// #15742: cluster Null0 default provenance. Only terminal rows
    /// carrying it may be demoted to fabric redirect when the
    /// would-be egress RG is peer-owned; operator discard/reject
    /// rows never carry it.
    #[serde(rename = "cluster_terminal", default)]
    pub cluster_terminal: bool,
    #[serde(rename = "next_table", default)]
    pub next_table: String,
    /// #9955: kernel ip-rule priority for a synthetic next-table leak.
    /// Lower values are evaluated first in the pre-LPM rule stage. Ordinary
    /// routes carry zero. The field is additive on the wire and defaults to
    /// zero so an older snapshot remains decodable; the protocol version gate
    /// keeps current Go/Rust producers and consumers in lockstep.
    #[serde(rename = "rule_priority", default)]
    pub rule_priority: u32,
    /// Junos route preference (administrative distance; lower = more
    /// preferred, default 5). The FIB tie-breaks two same-prefix routes in
    /// a table by ascending preference BEFORE insertion order (#2390).
    /// serde default 0 keeps wire parity with an old Go binary that omits
    /// the field (0 is the most-preferred value; for the common
    /// single-route-per-prefix case the tie-break never fires, so behavior
    /// is unchanged).
    #[serde(default)]
    pub preference: i32,
    /// Kernel-selected route MTU (RTAX_MTU), route-wide rather than per
    /// next-hop. Zero/absent means no route-specific constraint. Mirrors
    /// Go RouteSnapshot.MTU and is fenced by protocol v38.
    #[serde(rename = "mtu", default, skip_serializing_if = "is_zero_i32")]
    pub mtu: i32,
    /// #16614: config-authored next-table static. True rows are Junos
    /// routes in their source table: they join that table's LPM (prefix
    /// length, then preference) and a target-table miss is terminal
    /// RejectRoute. False rows keep the kernel RPDB leak model
    /// (stage-1 priority walk, fall-through on miss). Fenced by v73.
    #[serde(
        rename = "next_table_route",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub next_table_route: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct RouteTableIdentitySnapshot {
    #[serde(rename = "name", default)]
    pub name: String,
    #[serde(rename = "domain", default)]
    pub domain: u32,
    #[serde(rename = "table", default)]
    pub table: u32,
}

fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct FlowSnapshot {
    #[serde(rename = "allow_dns_reply", default)]
    pub allow_dns_reply: bool,
    #[serde(rename = "allow_embedded_icmp", default)]
    pub allow_embedded_icmp: bool,
    /// Allow unstamped fabric ingress to use legacy MAIN routing on RI nodes.
    /// Missing/false is fail-closed; the v36 version fence prevents an older
    /// helper from ignoring an enabled compatibility setting.
    #[serde(rename = "allow_unstamped_fabric_ingress", default)]
    pub allow_unstamped_fabric_ingress: bool,
    /// #16023: honour V1/V2 fabric stamps only on link-authenticated
    /// fabric links. Missing/false preserves #10105 behaviour; the v69
    /// fence prevents a v68 helper from ignoring an enabled requirement.
    #[serde(rename = "require_authenticated_fabric_stamps", default)]
    pub require_authenticated_fabric_stamps: bool,
    /// #16044: drop foreign session hits outright instead of
    /// adjudicating them in place. Missing/false preserves #9519
    /// behaviour; the v70 fence prevents a v69 helper from ignoring an
    /// enabled drop requirement (it would forward on the owner's NAT).
    #[serde(rename = "drop_foreign_session_hits", default)]
    pub drop_foreign_session_hits: bool,
    /// #19317: global override (>0) and explicit unlimited opt-out (`disable`)
    /// for the default per-(zone, source IP, worker) session quota (built-in
    /// default 4096). Missing/default keeps 4096; the v81 fence prevents a v80
    /// helper from ignoring an explicit override or unlimited opt-out.
    #[serde(rename = "default_source_session_limit", default)]
    pub default_source_session_limit: u32,
    #[serde(rename = "default_source_session_limit_disable", default)]
    pub default_source_session_limit_disable: bool,
    #[serde(rename = "tcp_mss_all_tcp", default)]
    pub tcp_mss_all_tcp: u16,
    #[serde(rename = "tcp_mss_ipsec_vpn", default)]
    pub tcp_mss_ipsec_vpn: u16,
    #[serde(rename = "tcp_mss_gre_in", default)]
    pub tcp_mss_gre_in: u16,
    #[serde(rename = "tcp_mss_gre_out", default)]
    pub tcp_mss_gre_out: u16,
    #[serde(rename = "tcp_session_timeout", default)]
    pub tcp_session_timeout: u64,
    /// #7342: `security flow tcp-session initial-timeout` — the half-open
    /// (handshake-incomplete) window. Seconds; `0` = unset, keep the dataplane
    /// default. Additive with `serde(default)`, so a snapshot from a Go binary
    /// that predates #7342 omits it and every window stays where it was
    /// (#1961 both-sides skew discipline).
    #[serde(rename = "tcp_initial_timeout", default)]
    pub tcp_initial_timeout: u64,
    /// #7342: `security flow tcp-session closing-timeout` — the Junos CLOSING
    /// window, a FIN seen in one direction. Seconds; `0` = unset.
    #[serde(rename = "tcp_closing_timeout", default)]
    pub tcp_closing_timeout: u64,
    /// #7342: `security flow tcp-session time-wait-timeout` — the Junos
    /// TIME_WAIT window, a FIN seen in both directions. Seconds; `0` = unset.
    #[serde(rename = "tcp_time_wait_timeout", default)]
    pub tcp_time_wait_timeout: u64,
    /// `security flow tcp-session no-syn-check`: permit mid-stream TCP
    /// session creation on transit session misses. Missing keys decode false;
    /// the v34 exact-version gate refuses a v33 helper that would ignore this
    /// configured opt-out and keep dropping those packets.
    #[serde(rename = "tcp_no_syn_check", default)]
    pub tcp_no_syn_check: bool,
    /// `security flow tcp-session strict-syn-check`: strict three-way
    /// handshake — SYN-first admission, SYN+payload and pre-handshake
    /// data drops (#16479). Commit rejects it beside no-syn-check; the
    /// runtime precedence below only governs leniently-loaded configs.
    #[serde(rename = "tcp_strict_syn_check", default)]
    pub tcp_strict_syn_check: bool,
    /// #15753: `no-syn-check-in-tunnel` — admit tunnel mid-stream TCP.
    #[serde(rename = "tcp_no_syn_check_in_tunnel", default)]
    pub tcp_no_syn_check_in_tunnel: bool,
    /// #15753: `rst-invalidate-session` — immediate teardown on RST.
    #[serde(rename = "tcp_rst_invalidate_session", default)]
    pub tcp_rst_invalidate_session: bool,
    /// #15753/#19298: `no-sequence-check` disables FIN/data sequence validation
    /// (and RST sequence validation unless `tcp_rst_sequence_check` is set).
    #[serde(rename = "tcp_no_sequence_check", default)]
    pub tcp_no_sequence_check: bool,
    /// #15753/#19298: `rst-sequence-check` keeps exact RST sequence validation
    /// enforced even when `tcp_no_sequence_check` is also configured.
    #[serde(rename = "tcp_rst_sequence_check", default)]
    pub tcp_rst_sequence_check: bool,
    /// #15753: `maximum-window` cap in bytes; 0 = 65535 default.
    #[serde(rename = "tcp_maximum_window", default)]
    pub tcp_maximum_window: u32,
    /// #15946: `time-wait-state session-ageout`.
    #[serde(rename = "tcp_time_wait_session_ageout", default)]
    pub tcp_time_wait_session_ageout: bool,
    /// #15946: `time-wait-state apply-to-half-close-state` (Junos spelling;
    /// xpf `apply-to-half-closed-state` is a deprecated alias, #16581).
    #[serde(rename = "tcp_time_wait_apply_to_half_closed", default)]
    pub tcp_time_wait_apply_to_half_closed: bool,
    /// #16581: `fin-invalidate-session` — immediate teardown when the FIN
    /// close handshake completes.
    #[serde(rename = "tcp_fin_invalidate_session", default)]
    pub tcp_fin_invalidate_session: bool,
    #[serde(rename = "udp_session_timeout", default)]
    pub udp_session_timeout: u64,
    #[serde(rename = "icmp_session_timeout", default)]
    pub icmp_session_timeout: u64,
    #[serde(rename = "gre_acceleration", default)]
    pub gre_acceleration: bool,
    /// `security flow power-mode-disable` (#2008 H14). On vSRX power-mode is
    /// an express datapath; disabling it forces the regular flow path. The
    /// userspace dataplane has a single forwarding path, so this is threaded
    /// into ForwardingState for parity and config truth. Absent / false on
    /// snapshots from old Go binaries (additive field).
    #[serde(rename = "power_mode_disable", default)]
    pub power_mode_disable: bool,
    #[serde(rename = "lo0_filter_input_v4", default)]
    pub lo0_filter_input_v4: String,
    #[serde(rename = "lo0_filter_input_v6", default)]
    pub lo0_filter_input_v6: String,
    /// `security alg <proto> disable` bitfield (#2008 H3/H4): bit 0 DNS,
    /// bit 1 FTP, bit 2 SIP, bit 3 TFTP. Matches the Go `algDisableFlags`
    /// encoding. Absent / 0 on snapshots from old Go binaries (additive
    /// field). The dataplane reads this to suppress ALG-type tagging for a
    /// disabled ALG; Junos `alg disable` turns the ALG off, it never drops
    /// traffic.
    #[serde(rename = "alg_disable_flags", default)]
    pub alg_disable_flags: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub(crate) struct NeighborSnapshot {
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub ifindex: i32,
    pub family: String,
    pub ip: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub router: bool,
    #[serde(rename = "link_local", default)]
    pub link_local: bool,
}

/// SYN-cookie master key (hex) wrapped so its `Debug` never renders the secret
/// (#6855).
///
/// `#4484` L-7 named `ConfigSnapshot` and `ControlRequest` as the carriers.
/// `#4757` fixed a THIRD struct -- `ForwardingState` in
/// `afxdp/types/forwarding.rs` -- with a `SynCookieMasterKey` newtype, which
/// was correct and left the two named ones untouched. This is the same pattern
/// applied where the item pointed.
///
/// A newtype rather than a hand-written `Debug` on `ConfigSnapshot`, and that
/// choice is the point: the struct has 39 fields, so a manual impl would have
/// to list all of them, and a field added later would silently stop being
/// printed. Worse, a SECRET field added later would be printed, because nobody
/// editing the struct would think to look at a `Debug` impl elsewhere in the
/// file. Wrapping the secret keeps `#[derive(Debug)]` and makes the redaction a
/// property of the VALUE, which no future field can undo.
///
/// `#[serde(transparent)]` keeps the wire format byte-identical: it serializes
/// and deserializes exactly as the bare `String` did, so a peer running an older
/// binary is unaffected. `Deref`/`AsRef` keep read sites unchanged.
#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(transparent)]
pub(crate) struct SynCookieMasterKeyHex(pub(crate) String);

impl std::fmt::Debug for SynCookieMasterKeyHex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Distinguish unset from set, as the sibling WG redactions do: "there
        // is no key" and "there is a key I will not show you" are different
        // facts, and the first is the one an operator debugging a control-socket
        // problem actually needs.
        if self.0.is_empty() {
            f.write_str("<unset>")
        } else {
            f.write_str("<redacted>")
        }
    }
}

impl std::ops::Deref for SynCookieMasterKeyHex {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

/// #9173: serde calls this only when `syn_cookie_key_ring` is PRESENT, so an
/// explicit `null` becomes a present, empty ring -- which fails closed -- rather
/// than the `None` an omitted field gets from `default`.
fn deserialize_present_key_ring<'de, D>(
    deserializer: D,
) -> Result<Option<SynCookieKeyRingSnapshot>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let ring = <Option<SynCookieKeyRingSnapshot> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(Some(ring.unwrap_or_default()))
}

/// #9173: the wire form of `ConfigSnapshot::syn_cookie_key_ring`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct SynCookieKeyRingSnapshot {
    /// Rotation period in seconds: a whole number of 64-second cookie epochs,
    /// or the helper fails the ring closed.
    #[serde(default)]
    pub(crate) period_secs: u64,
    #[serde(default)]
    pub(crate) bases: Vec<SynCookieKeyBaseSnapshot>,
}

/// One ring base: the 32-byte HMAC key every period's key derives from, as 64
/// hex characters. `base` is the redacting hex wrapper, so `Debug` never renders
/// it; `accept_only` marks a base whose keys validate but never mint (#6630).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct SynCookieKeyBaseSnapshot {
    #[serde(default)]
    pub(crate) base: SynCookieMasterKeyHex,
    #[serde(default)]
    pub(crate) accept_only: bool,
}

impl AsRef<str> for SynCookieMasterKeyHex {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SynCookieMasterKeyHex {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for SynCookieMasterKeyHex {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

/// Comparison against a bare `&str`, so an existing assertion reads unchanged.
/// Without this the wrapper would force every call site to reach for `.0`, and
/// a wrapper that makes every reader touch the raw secret is working against
/// its own purpose.
impl PartialEq<str> for SynCookieMasterKeyHex {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SynCookieMasterKeyHex {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct QueueEpochSnapshot {
    #[serde(default)]
    pub queue: u16,
    #[serde(default)]
    pub epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct IpsecTunnelRowSnapshot {
    #[serde(rename = "stn", default)]
    pub stn: String,
    #[serde(rename = "if_id", default)]
    pub if_id: u32,
    #[serde(rename = "logical_ifindex", default)]
    pub logical_ifindex: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ConfigSnapshot {
    pub version: i32,
    /// #9506 S5: epoch authority for leased q0 reinjects. Both fields are
    /// additive and omitted when unset so old snapshots retain byte parity.
    #[serde(
        rename = "permit_epoch",
        default,
        skip_serializing_if = "crate::protocol::u64_is_zero"
    )]
    pub permit_epoch: u64,
    #[serde(
        rename = "queue_epochs",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub queue_epochs: Vec<QueueEpochSnapshot>,
    /// #10485: capture-generation authority paired with the immutable
    /// per-admitted-tunnel rows. This is intentionally distinct from the
    /// manager config generation below: same-key applies may advance config
    /// and FIB generations without rotating NFQUEUE handles.
    #[serde(
        rename = "ipsec_tunnel_snapshot_generation",
        default,
        skip_serializing_if = "crate::protocol::u64_is_zero"
    )]
    pub ipsec_tunnel_snapshot_generation: u64,
    #[serde(
        rename = "ipsec_tunnel_rows",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ipsec_tunnel_rows: Vec<IpsecTunnelRowSnapshot>,
    #[serde(
        rename = "pmech_inventory",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pmech_inventory: Option<IpsecPMechInventorySnapshot>,
    /// #10683: exact IP-shape pairs from bind-less policy-based IPsec VPNs.
    /// The marker and rows are one contract: a v31 helper cannot enforce
    /// them, so protocol v32 refuses a mixed-version producer/consumer.
    #[serde(
        rename = "bindless_selector_fence_enabled",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub bindless_selector_fence_enabled: bool,
    #[serde(
        rename = "bindless_selector_rows",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub bindless_selector_rows: Vec<IpsecBindlessSelectorSnapshot>,
    pub generation: u64,
    #[serde(rename = "fib_generation", default)]
    pub fib_generation: u32,
    #[serde(rename = "generated_at")]
    pub generated_at: DateTime<Utc>,
    pub summary: SnapshotSummary,
    #[serde(default)]
    pub capabilities: UserspaceCapabilities,
    #[serde(rename = "map_pins", default)]
    pub map_pins: MapPins,
    #[serde(default)]
    pub zones: Vec<ZoneSnapshot>,
    /// True only when the producer supplied a populated, collision-free zone
    /// set. Removed-zone rotation is fail-closed when this marker is absent.
    #[serde(
        rename = "zone_set_validated",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub zone_set_validated: bool,
    #[serde(default)]
    pub interfaces: Vec<InterfaceSnapshot>,
    #[serde(default)]
    pub fabrics: Vec<FabricSnapshot>,
    #[serde(rename = "tunnel_endpoints", default)]
    pub tunnel_endpoints: Vec<TunnelEndpointSnapshot>,
    #[serde(default)]
    pub neighbors: Vec<NeighborSnapshot>,
    #[serde(default)]
    pub routes: Vec<RouteSnapshot>,
    #[serde(
        rename = "route_table_identities",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub route_table_identities: Vec<RouteTableIdentitySnapshot>,
    /// Canonical route tables backed by `instance-type forwarding`. In these
    /// tables, qualified gateways and interface-only members may use an
    /// explicit default-instance interface in routing domain zero; ordinary
    /// foreign-VRF interfaces remain refused. Additive and omitted when empty.
    /// Protocol v41 fences older helpers, which refuse rather than silently
    /// ignore this route authority.
    #[serde(
        rename = "forwarding_tables",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub forwarding_tables: Vec<String>,
    #[serde(default)]
    pub flow: FlowSnapshot,
    #[serde(rename = "default_policy", default)]
    pub default_policy: String,
    /// #9587: the bounded SET of WireGuard listen ports the AF_XDP shim
    /// steers (at most 8, `WG_STEERED_PORT_SET_MAX`), derived by the Go
    /// control plane from the configuration
    /// (`config.SteeredWireGuardListenPorts` + `SplitSteeredPorts`, selected
    /// only) — the same set it programs into `UserspaceCtrl.wg_ports`. The
    /// WireGuard control-thread spawn lets every listed port's thread write
    /// kernel-path transport plaintext to its wgN TUN. A missing key decodes
    /// to empty, which delivers for NO endpoint (fail closed);
    /// CONFIG_SNAPSHOT_PROTOCOL_VERSION 17 refuses a daemon that would omit
    /// it. Serialized only when non-empty, mirroring the Go side's
    /// `omitempty`, so a snapshot with no WireGuard tunnel keeps the default
    /// specimen byte-identical (`protocol_wire_v1.json`).
    #[serde(
        rename = "wg_steered_listen_ports",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub wg_steered_listen_ports: Vec<u16>,
    /// #3534: RT_FLOW session logging for the IMPLICIT default-policy verdict
    /// (`security policies default-policy-log session-init|session-close`).
    /// Stamped onto a default-PERMIT session's metadata so it emits
    /// RT_FLOW_SESSION_CREATE/CLOSE like a named policy's `then log`; inert for
    /// a default-DENY/REJECT verdict (no session installed — already logged via
    /// the policy-deny record). Additive `#[serde(default)]`: a missing field
    /// (old Go binary) decodes to false.
    #[serde(rename = "default_log_session_init", default)]
    pub default_log_session_init: bool,
    #[serde(rename = "default_log_session_close", default)]
    pub default_log_session_close: bool,
    /// #16841 (correcting #15707): `system internet-options
    /// no-ipv6-reject-zero-hop-limit`. When true, hop-limit-0 IPv6
    /// packets addressed to the local host are admitted; when false
    /// they are dropped at local delivery. Transit Time Exceeded is
    /// unconditional. Additive: a missing field (old Go binary)
    /// decodes to false, the Junos default-reject behaviour.
    #[serde(
        rename = "no_ipv6_reject_zero_hop_limit",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub no_ipv6_reject_zero_hop_limit: bool,
    /// #15937 authorized clear: set ONLY by the Go full-Compile path on
    /// a full build; partial publishers clone the retained snapshot and
    /// the marker is consumed by the send site after each send, so a
    /// competent helper treats `clear_policies && policies.is_empty()`
    /// as the deliberate clear-all authorization. Additive via serde
    /// default, no protocol bump.
    #[serde(
        rename = "clear_policies",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub clear_policies: bool,
    /// #19349 authorized clear (twin of `clear_policies`): set ONLY by the
    /// Go full-Compile path on a full build when `zones` is empty; partial
    /// publishers clone the retained snapshot and the send site spends the
    /// marker after each send, so a competent helper treats
    /// `clear_zones && zones.is_empty()` as an authorized delete-all-zones
    /// install over a non-empty installed zone set (protocol v79 -> v80).
    #[serde(
        rename = "clear_zones",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub clear_zones: bool,
    /// #19349 authorized clear (twin of `clear_policies`): set ONLY by the
    /// Go full-Compile path on a full build when `interfaces` is empty;
    /// partial publishers clone the retained snapshot and the send site
    /// spends the marker after each send, so a competent helper treats
    /// `clear_interfaces && interfaces.is_empty()` as an authorized
    /// delete-all-interfaces install over a non-empty installed interface
    /// set (protocol v79 -> v80).
    #[serde(
        rename = "clear_interfaces",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub clear_interfaces: bool,
    #[serde(default)]
    pub policies: Vec<PolicyRuleSnapshot>,
    #[serde(rename = "policy_rematch_extensive", default)]
    pub policy_rematch_extensive: bool,
    #[serde(rename = "policy_rename_ancestry", default)]
    pub policy_rename_ancestry: Vec<PolicyRenameAncestry>,
    #[serde(rename = "policy_session_rebinds", default)]
    pub policy_session_rebinds: Vec<PolicySessionRebind>,
    /// #1606: address-book table (content-hashed deduplication).
    /// Empty on snapshots from old Go binaries (v3-additive field).
    #[serde(rename = "address_books", default)]
    pub address_books: Vec<AddressBookSnapshot>,
    /// #2008 M5: L3/L4 application-identification catalog. Empty on snapshots
    /// from old Go binaries (additive field) — every session then keeps app_id
    /// 0, the existing unknown default.
    #[serde(rename = "app_catalog", default)]
    pub app_catalog: Vec<AppCatalogEntry>,
    #[serde(rename = "source_nat_rules", default)]
    pub source_nat_rules: Vec<SourceNATRuleSnapshot>,
    #[serde(rename = "static_nat_rules", default)]
    pub static_nat_rules: Vec<StaticNATRuleSnapshot>,
    #[serde(rename = "destination_nat_rules", default)]
    pub destination_nat_rules: Vec<DestinationNATRuleSnapshot>,
    #[serde(rename = "nat64_rules", default)]
    pub nat64_rules: Vec<NAT64RuleSnapshot>,
    #[serde(rename = "nptv6_rules", default)]
    pub nptv6_rules: Vec<Nptv6RuleSnapshot>,
    #[serde(default)]
    pub screens: Vec<ScreenProfileSnapshot>,
    /// #3082: zones referencing a screen profile that was undefined at
    /// snapshot-build time. Additive + `#[serde(default)]` for skew tolerance
    /// — an old Go binary that does not emit this leaves the set empty (no
    /// warn, all-Pass). The dataplane emits a rate-limited runtime WARN for
    /// these zones; the verdict still stays Pass.
    #[serde(rename = "screen_missing_profile_zones", default)]
    pub screen_missing_profile_zones: Vec<ScreenMissingProfileRef>,
    /// #7888: zones that resolve to a screen profile which IS DEFINED but
    /// enables no check -- the #7059 third state. Like an undefined
    /// reference, such a zone gets no `screens` entry, so without this the
    /// helper cannot tell it from an undefined profile NOR from a zone with
    /// no screen configured at all (a legitimate silent Pass).
    ///
    /// A SIBLING of `screen_missing_profile_zones`, deliberately not merged
    /// into it: the two drive DIFFERENT runtime WARN texts, and one map
    /// holding both would make the text undecidable where it is emitted.
    ///
    /// Additive + `#[serde(default)]`: an old Go binary that does not emit
    /// this leaves the set empty, which is exactly today's behaviour (inert
    /// zones Pass silently).
    #[serde(rename = "screen_inert_profile_zones", default)]
    pub screen_inert_profile_zones: Vec<ScreenMissingProfileRef>,
    /// SYN-cookie master key, hex-encoded (32 chars for 16 bytes). This
    /// is the secret that makes XDP-generated SYN-ACK cookies unforgeable
    /// — the source-validation check hashes the incoming ACK against it.
    ///
    /// SECRET: this field is intentionally `skip_serializing`, exactly
    /// like `wg_local_privkey_hex` / `wg_preshared_key_hex`. The helper
    /// persists a JSON snapshot of `ServerState` to `state.json` via
    /// `server::helpers::write_state`, and that file is created with the
    /// process umask (world-readable 0644). A local unprivileged user who
    /// could read the key would be able to forge valid SYN cookies and
    /// defeat SYN-flood source validation (#3909). `skip_serializing`
    /// keeps the key off disk while deserialization (control-socket
    /// delivery via `apply_snapshot`) still populates it through the
    /// `default` path.
    ///
    /// No Rust-side regeneration is needed or wanted: the key is
    /// DETERMINISTIC — the Go control plane derives it from the chassis
    /// cluster authentication-key + cluster-id + rotation epoch
    /// (`buildSYNCookieKeys`,
    /// pkg/dataplane/userspace/screens.go) and re-delivers it on every
    /// config push. `ServerState.snapshot` starts `None` on boot and is
    /// never restored from `state.json`, so the control plane always
    /// supplies the key. A random key drawn by the helper would instead break
    /// HA: both chassis must derive the SAME key for cross-node SYN-cookie
    /// validation to survive failover. (A node with no cluster
    /// authentication-key does key from a per-daemon-start random secret,
    /// drawn by the control plane, #9173.)
    #[serde(rename = "syn_cookie_master_key", default, skip_serializing)]
    pub syn_cookie_master_key: SynCookieMasterKeyHex,
    /// #9173: the SYN-cookie key bases, ADDED beside `syn_cookie_master_key`
    /// rather than redefining it. That field keeps its meaning (the key to mint
    /// and validate with), so an older helper that ignores this one still works;
    /// this helper derives every period's key from the ring's bases and picks one
    /// by each cookie's own epoch. Only an ABSENT ring (an older control plane)
    /// falls back to `syn_cookie_master_key`; a present ring is authoritative, and
    /// one with no usable base fails closed. SECRET, and `skip_serializing` for
    /// the same #3909 reason. Presence is the FIELD's: an omitted ring is `None`
    /// (an older control plane) and an explicitly empty or `null` one is a
    /// published ring (`deserialize_present_key_ring`).
    #[serde(
        rename = "syn_cookie_key_ring",
        default,
        skip_serializing,
        deserialize_with = "deserialize_present_key_ring"
    )]
    pub syn_cookie_key_ring: Option<SynCookieKeyRingSnapshot>,
    #[serde(default)]
    pub filters: Vec<FirewallFilterSnapshot>,
    #[serde(default)]
    pub policers: Vec<PolicerSnapshot>,
    #[serde(rename = "three_color_policers", default)]
    pub three_color_policers: Vec<ThreeColorPolicerSnapshot>,
    #[serde(rename = "class_of_service", default)]
    pub class_of_service: Option<ClassOfServiceSnapshot>,
    /// #19577: MPLS interface enablement and LFIB label routes.
    #[serde(rename = "mpls", default, skip_serializing_if = "Option::is_none")]
    pub mpls: Option<MplsConfigSnapshot>,
    /// #2130: reserved wire field. Flow export (NetFlow v9 / IPFIX) is owned
    /// entirely by the Go control plane (pkg/flowexport); the dataplane emits
    /// no flow records. The dead Rust FlowExporter that once consumed this was
    /// removed, but the field is retained as documented-reserved to preserve
    /// the #1977 NUM_WIDTH decode-safety tests (protocol/tests.rs) and avoid a
    /// cross-language wire-protocol break. It is deserialized and ignored.
    #[serde(rename = "flow_export", default)]
    pub flow_export: Option<FlowExportSnapshot>,
    #[serde(rename = "mirror_configs", default)]
    pub mirror_configs: Vec<MirrorConfigSnapshot>,
    #[serde(default, deserialize_with = "deserialize_userspace_snapshot")]
    pub userspace: UserspaceSnapshot,
    #[serde(default)]
    pub config: serde_json::Value,
    #[serde(rename = "defer_workers", default)]
    pub defer_workers: bool,
    /// #9522: the daemon's #8355 learned-route cap DECLINED this build's
    /// kernel route import, so the FIB in this snapshot is deliberately
    /// incomplete.
    ///
    /// It is diagnostic state, not a disposition exception. The `NoRoute` arm
    /// adjudicates against the #3110 unzoned egress sentinel (#7480), which
    /// no zone-pair or `junos-global` permit can match, so the verdict is the
    /// DEFAULT action — deny on a Junos-default box — and the frame is
    /// dropped as `PolicyDenied`, counted in `xpf_policy_denies_total`.
    /// #9522 deliberately applies that same adjudication while this flag is
    /// set: a capped route miss and an uncapped route miss have the same
    /// policy result, and a kernel-routable destination cannot transit merely
    /// because the daemon withheld the dynamic table.
    ///
    /// The normal slow-path delegation remains only for a `NoRoute` result
    /// whose policy evaluation is `Permit`; this flag does not widen that
    /// predicate. `xpf_learned_route_import_capped` reports the live capped
    /// state, while `xpf_learned_route_cap_hits_total` counts declined builds.
    ///
    /// NOT skew-tolerant: a v26 helper still restores kernel delegation while
    /// this flag is set, which is the #9054 security bypass. The v27 contract
    /// refuses that mismatched pairing, and the #9506 v28 contract likewise
    /// fences stale q0 capture authority.
    /// Go-side mirror: `pkg/dataplane/userspace/protocol.go`
    /// `LearnedRouteImportCapped bool json:"learned_route_import_capped,omitempty"`.
    #[serde(rename = "learned_route_import_capped", default)]
    pub learned_route_import_capped: bool,
    /// #6311: the chassis-cluster node id this helper runs on (0 or 1; 0 when
    /// the node is standalone or the field is absent). It becomes the high bit
    /// of every worker's session-id namespace
    /// (`SessionTable::set_session_id_namespace`), so a peer session id adopted
    /// verbatim on import (#5212) can never collide with an id this node mints —
    /// both nodes otherwise run the same worker set with counters that both
    /// start at 1.
    ///
    /// ADDITIVE and `#[serde(default)]`, deliberately WITHOUT a
    /// `CONFIG_SNAPSHOT_PROTOCOL_VERSION` bump: an older helper that ignores the
    /// field behaves exactly as it does today (no node bit, the #6311 collision),
    /// which is no worse than the state the field exists to improve. Bumping the
    /// version would instead make a mixed-base pair refuse to apply a snapshot
    /// at all. Go-side mirror: `pkg/dataplane/userspace/protocol.go`
    /// `NodeID uint8 json:"node_id,omitempty"`.
    ///
    /// Consumed only at WORKER SPAWN. A same-plan re-apply does not respawn
    /// workers, so a node id that changes at runtime takes effect on the next
    /// plan change or restart — acceptable because `/etc/xpf/node-id` is read
    /// once at daemon start and changing it is a reboot-level operation.
    #[serde(rename = "node_id", default)]
    pub node_id: u8,
    /// #1620: cold-path latency histogram sample mask. `Some(mask)`
    /// means an explicit operator setting; `None` means "use the
    /// built-in default 0xff" (1-in-256 sampling). The wire shape is
    /// `Option<u64>` per #1620 plan §4.3 to prevent the
    /// default-skew bug where an older Go daemon serializes the
    /// field absent and a `u64` deserializes to 0 (= 1-in-1, the
    /// wrong default).
    ///
    /// Go-side mirror: `pkg/dataplane/userspace/protocol.go` carries
    /// `ColdPathSampleMask *uint64 json:"cold_path_sample_mask,omitempty"`.
    /// The Go-side CLI validates the mask is a power-of-two-minus-one
    /// and rejects `mask == 0` unless `--enable-cold-path-1-in-1-sampling`
    /// is explicitly set.
    #[serde(
        rename = "cold_path_sample_mask",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cold_path_sample_mask: Option<u64>,
    /// #9520: the Go control plane's content digest of this snapshot, hex
    /// SHA-256 over it with `generation`, `fib_generation`, `generated_at`,
    /// `config` and this field excluded (Go `snapshotContentHash`).
    /// `server/handlers/snapshot.rs::apply` compares it with the installed
    /// snapshot's and refuses a REUSED generation that carries different
    /// content. Opaque here: the helper never recomputes it, so it needs no
    /// canonical Rust serialization. `config` is outside it because the helper
    /// does not read that field; a change that starts reading it must add it
    /// back on the Go side. Serialized only when non-empty, so the default
    /// specimen stays byte-identical (`protocol_wire_v1.json`).
    #[serde(
        rename = "content_digest",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub content_digest: String,
    /// #19584: optional GeoIP prefix tables compiled into lock-free multibit
    /// tries on snapshot apply. Live DB reloads may also swap the table
    /// directly via the `update_geoip` control verb without rebuilding
    /// forwarding state or resetting sessions.
    #[serde(rename = "geoip", default, skip_serializing_if = "Option::is_none")]
    pub geoip: Option<GeoIPTableSnapshot>,
    /// #20011: configured `security nat pcp listen-port` when PCP is enabled
    /// (0 = default UDP/5351).
    #[serde(
        rename = "pcp_listen_port",
        default,
        skip_serializing_if = "is_zero_u16"
    )]
    pub pcp_listen_port: u16,
    /// #19583: L7 DPI engine configuration (enable, packet/byte budget,
    /// pending-appid mode, built-in protocol ID bindings, custom signatures).
    #[serde(
        rename = "dpi_config",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub dpi_config: Option<super::dpi::DpiConfigSnapshot>,
    /// #19575: native userspace bridge domains (members, IRB/BVI, static MACs, aging/caps).
    #[serde(
        rename = "bridge_domains",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub bridge_domains: Vec<super::l2::BridgeDomainSnapshot>,
    /// #19575: stateless L2 firewall filters (`firewall family bridge` / `ethernet-switching`).
    #[serde(
        rename = "l2_filters",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub l2_filters: Vec<super::l2::L2FilterSnapshot>,
}

/// Default MTU floor for the slow-path TUN (#2408). The kernel creates a TUN
/// at 1500 by default; never set it below that even if the snapshot carries
/// no usable interface MTU.
pub(crate) const SLOW_PATH_MTU_FLOOR: i32 = 1500;

impl ConfigSnapshot {
    /// MTU to program on the slow-path TUN (#2408).
    ///
    /// Firewall-local and exception packets are reinjected through the
    /// slow-path TUN device, which the kernel creates at the default 1500
    /// MTU. On a jumbo-frame topology a reinjected frame larger than 1500
    /// is silently dropped on the TUN egress. The TUN must therefore accept
    /// any frame the dataplane handles, so size it to the LARGEST configured
    /// data-interface MTU (clamped to a 1500 floor so we never shrink the
    /// kernel default). Sourced from the per-interface MTU the control plane
    /// already carries in the snapshot — never hardcoded.
    pub(crate) fn slow_path_mtu(&self) -> i32 {
        self.interfaces
            .iter()
            .map(|iface| iface.mtu)
            .filter(|mtu| *mtu > 0)
            .max()
            .unwrap_or(SLOW_PATH_MTU_FLOOR)
            .max(SLOW_PATH_MTU_FLOOR)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct MirrorConfigSnapshot {
    #[serde(rename = "ingress_ifindex", default)]
    pub ingress_ifindex: i32,
    #[serde(rename = "output_ifindex", default)]
    pub output_ifindex: i32,
    #[serde(default)]
    pub rate: u32,
    /// #15113: unit scope of the ingress. `unit_scoped` false is the
    /// bare physical input (all units); true matches only
    /// `ingress_vlan_id` (0 = untagged/native).
    #[serde(rename = "ingress_vlan_id", default)]
    pub ingress_vlan_id: i32,
    #[serde(rename = "unit_scoped", default)]
    pub unit_scoped: bool,
    /// #16063: logical unit number of the named unit. The VID is 0 for
    /// every tunnel unit sharing one netdev, so a unit-scoped row also
    /// carries its unit number; the resolver matches only packets whose
    /// resolved logical ingress is that unit.
    #[serde(rename = "ingress_unit", default)]
    pub ingress_unit: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ZoneSnapshot {
    pub name: String,
    #[serde(default)]
    pub id: u32,
    /// #3070: whether the zone declared a `host-inbound-traffic` stanza. When
    /// false the dataplane preserves admit-all for host-bound (local-delivery)
    /// traffic on this zone; when true it default-denies host-bound traffic
    /// whose system-service / protocol is not in the sets below (Junos
    /// host-inbound posture). serde(default) keeps wire parity with an older Go
    /// control plane that omits the field (#1961).
    #[serde(rename = "host_inbound_configured", default)]
    pub host_inbound_configured: bool,
    /// #3070: the zone's `host-inbound-traffic system-services` tokens
    /// (lower-cased Junos names: ssh, ping, dhcp, ike, ...). Classified to L4
    /// signatures at build time (`zone_host_inbound_from_snapshot`).
    #[serde(rename = "host_inbound_system_services", default)]
    pub host_inbound_system_services: Vec<String>,
    /// #3070: the zone's `host-inbound-traffic protocols` tokens (lower-cased
    /// Junos names: ospf, bgp, router-discovery, ...).
    #[serde(rename = "host_inbound_protocols", default)]
    pub host_inbound_protocols: Vec<String>,
    /// #15671: raw protocols-except tokens for ND withdrawal.
    #[serde(rename = "host_inbound_protocols_except", default)]
    pub host_inbound_protocols_except: Vec<String>,
    /// #3071: Junos `security zones security-zone <z> tcp-rst`. When true,
    /// a non-SYN TCP transit packet dropped for a session miss may receive a
    /// TCP RST toward its source when this is its INGRESS (from) zone. Policy
    /// `deny` remains a silent drop. Additive via serde default: a snapshot
    /// from an old Go binary lacks the field, in which case the zone is
    /// treated as tcp-rst off (pre-#3071 behavior).
    #[serde(rename = "tcp_rst", default)]
    pub tcp_rst: bool,
    /// #16831: Junos functional zone (`security zones functional-zone
    /// management`): host-only, no transit. `parse_policy_state_with_counters`
    /// excludes its id from the concrete zone universe (global/default and
    /// wildcard tiers never match its pairs) and denies any transit
    /// evaluation naming it on either side; host-inbound admission still
    /// applies. Additive via serde default: a snapshot from an old Go
    /// binary lacks the field, in which case the zone is treated as an
    /// ordinary transit zone (pre-#16831 behavior).
    #[serde(rename = "functional", default)]
    pub functional: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub(crate) struct FabricSnapshot {
    pub name: String,
    #[serde(rename = "parent_interface", default)]
    pub parent_interface: String,
    #[serde(rename = "parent_linux_name", default)]
    pub parent_linux_name: String,
    #[serde(rename = "parent_ifindex", default)]
    pub parent_ifindex: i32,
    /// #6691 round 10: the device-level verdict for the parent netdev — the
    /// dataplane must never bind an AF_XDP socket to it.
    ///
    /// A fabric MEMBER needs no interface stanza, so the parent netdev usually
    /// has no `InterfaceSnapshot` in this snapshot at all, and
    /// `snapshot_refuses_parent_netdev`'s unanimity tally over an empty owner
    /// set answers "not refused". This field is that missing owner's vote. It
    /// is computed Go-side because half its evidence is a kernel RTM_GETLINK
    /// dump (link kind `xfrm`) this process does not take.
    ///
    /// `default` decodes an absent field to `false` = bindable, which is the
    /// pre-round-10 behaviour; the protocol version moved to 7 so a control
    /// plane that relies on the flag never meets a helper that ignores it.
    #[serde(rename = "parent_unbindable", default)]
    pub parent_unbindable: bool,
    #[serde(rename = "overlay_linux_name", default)]
    pub overlay_linux_name: String,
    #[serde(rename = "overlay_ifindex", default)]
    pub overlay_ifindex: i32,
    #[serde(rename = "rx_queues", default)]
    pub rx_queues: usize,
    #[serde(rename = "peer_address", default)]
    pub peer_address: String,
    #[serde(rename = "local_mac", default)]
    pub local_mac: String,
    #[serde(rename = "peer_mac", default)]
    pub peer_mac: String,
    /// #19489: true when the Go daemon has pinned this fabric peer's MAC.
    /// When true and `peer_mac` is empty (the pinned MAC could not be
    /// resolved, e.g. because a competing speaker poisoned the kernel neighbor
    /// table), Rust must NOT fall back to unpinned neighbor maps and must fail
    /// closed as `UnresolvedPeerMac`.
    #[serde(rename = "peer_mac_pinned", default)]
    pub peer_mac_pinned: bool,
    /// #4082: the local fabric parent link's carrier/oper state. The Go daemon
    /// stamps this from the parent netdev's live oper-state so a dual-fabric
    /// cluster can fail the cross-chassis redirect over to a secondary fabric
    /// when the primary parent goes DOWN. `default = "default_true"` keeps a
    /// STALE daemon that omits the field bit-identical to pre-#4082: an absent
    /// `up` deserializes to `true`, so every fabric from an old peer reads up
    /// and selection is unchanged (fail-open). The Go producer must NOT use
    /// `omitempty` — a genuinely-down fabric must serialize `"up":false`, not
    /// drop the field (which would default back to true here).
    #[serde(rename = "up", default = "default_true")]
    pub up: bool,
    /// #16023: operator attestation that this fabric link is
    /// link-authenticated (MACsec/802.1X). Absent decodes false
    /// (unauthenticated), fail-closed under require-authenticated mode.
    #[serde(rename = "link_authenticated", default)]
    pub link_authenticated: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub(crate) struct TunnelEndpointSnapshot {
    #[serde(default)]
    pub id: u16,
    #[serde(default)]
    pub interface: String,
    #[serde(rename = "linux_name", default)]
    pub linux_name: String,
    #[serde(default)]
    pub ifindex: i32,
    #[serde(default)]
    pub zone: String,
    #[serde(rename = "redundancy_group", default)]
    pub redundancy_group: i32,
    #[serde(default)]
    pub mtu: i32,
    #[serde(default)]
    pub mode: String,
    #[serde(rename = "outer_family", default)]
    pub outer_family: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub key: u32,
    #[serde(default)]
    pub ttl: i32,
    #[serde(rename = "transport_table", default)]
    pub transport_table: String,
    #[serde(rename = "clear_dont_fragment_bit", default)]
    pub clear_dont_fragment_bit: bool,
    /// #19587: RFC 2890 GRE sequence number toggle.
    #[serde(
        rename = "sequence_numbers",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub sequence_numbers: bool,
    /// #11423: explicit tunnel-netdev liveness, sampled alongside the
    /// interface LinkUp verdict. GRE keepalive down/up transitions drive
    /// LinkSetDown/LinkSetUp on this TUN; Missing means a legacy sender or
    /// snapshot that did not report state and preserves historical behavior.
    #[serde(rename = "link_up", default, skip_serializing_if = "Option::is_none")]
    pub link_up: Option<bool>,
    // WireGuard fields. All `#[serde(default)]` so this stays
    // wire-compatible with old daemons that don't populate them.
    // See docs/pr/wireguard-clean/plan.md for the design.
    #[serde(rename = "wg_listen_port", default)]
    pub wg_listen_port: u16,
    /// Local static private key for the WG interface, hex-encoded
    /// (64 chars for 32 bytes). Empty for non-WireGuard modes.
    ///
    /// This field is intentionally `skip_serializing` so it CANNOT
    /// be written back out via any `serde_json` round-trip. The
    /// userspace dataplane persists a JSON snapshot of `ServerState`
    /// to disk via `server::helpers::write_state`, which used to
    /// include this private key in plaintext (Copilot inline review
    /// caught this on the final pre-merge round). Deserialization
    /// still works — the control plane delivers the key on the
    /// control socket via the `default` path. The custom Debug impl
    /// on `TunnelEndpointSnapshot` redacts this field to keep any
    /// future accidental `{:?}` log line from leaking key material.
    #[serde(rename = "wg_local_privkey_hex", default, skip_serializing)]
    pub wg_local_privkey_hex: String,
    /// Ordered per-peer set (#1434 multi-peer). The Go control plane
    /// sorts by pubkey at the snapshot-builder boundary so both HA
    /// nodes serialize byte-identical snapshots. The engine peer table
    /// is fed from this slice; RX/decap demuxes by receiver_index
    /// across ALL peers, and TX/encap selects the peer by inner-dst
    /// AllowedIPs LPM (#1434 B1b).
    #[serde(rename = "wg_peers", default)]
    pub wg_peers: Vec<TunnelWgPeerSnapshot>,
}

/// One WireGuard peer on the Go→Rust wire (#1434). Mirrors the Go
/// TunnelWgPeerWire (pkg/dataplane/userspace/protocol.go). Keep json
/// tags identical on BOTH sides.
#[derive(Clone, Serialize, Deserialize, Default)]
pub(crate) struct TunnelWgPeerSnapshot {
    /// Peer's static public key, hex-encoded.
    #[serde(rename = "wg_peer_pubkey_hex", default)]
    pub wg_peer_pubkey_hex: String,
    /// Peer AllowedIPs, as CIDR strings. Consulted on the decap path
    /// (inner src-IP gate) AND on the encap path (#1434 B1b inner-dst
    /// → peer LPM).
    #[serde(rename = "wg_allowed_ips", default)]
    pub wg_allowed_ips: Vec<String>,
    /// Optional peer endpoint (`IP:port`) for initiator-role
    /// handshakes. Empty for responder-only.
    #[serde(rename = "wg_endpoint", default)]
    pub wg_endpoint: String,
    /// Optional persistent keepalive in seconds. 0 = off.
    #[serde(rename = "wg_keepalive_secs", default)]
    pub wg_keepalive_secs: u16,
    /// Optional per-peer preshared key, hex-encoded (#1434 B2). Empty
    /// = zero PSK. SECRET: like wg_local_privkey_hex it is delivered
    /// on the control socket (the engine needs it) but is
    /// `skip_serializing` so it can NEVER be written back into the
    /// on-disk state snapshot. The custom Debug impl on
    /// TunnelEndpointSnapshot redacts the whole peer set; see also the
    /// per-peer Debug below.
    #[serde(rename = "wg_preshared_key_hex", default, skip_serializing)]
    pub wg_preshared_key_hex: String,
}

impl std::fmt::Debug for TunnelWgPeerSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redact the PSK; the pubkey/allowed-ips/endpoint are not
        // secret and are useful for triage.
        let psk_state = if self.wg_preshared_key_hex.is_empty() {
            "<unset>"
        } else {
            "<redacted>"
        };
        f.debug_struct("TunnelWgPeerSnapshot")
            .field("wg_peer_pubkey_hex", &self.wg_peer_pubkey_hex)
            .field("wg_allowed_ips", &self.wg_allowed_ips)
            .field("wg_endpoint", &self.wg_endpoint)
            .field("wg_keepalive_secs", &self.wg_keepalive_secs)
            .field("wg_preshared_key_hex", &psk_state)
            .finish()
    }
}

impl std::fmt::Debug for TunnelEndpointSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Manually redact `wg_local_privkey_hex`. Use a placeholder
        // that records only whether a key was set so debug logs
        // remain useful for triage without leaking key material.
        let privkey_state = if self.wg_local_privkey_hex.is_empty() {
            "<unset>"
        } else {
            "<redacted>"
        };
        f.debug_struct("TunnelEndpointSnapshot")
            .field("id", &self.id)
            .field("interface", &self.interface)
            .field("linux_name", &self.linux_name)
            .field("ifindex", &self.ifindex)
            .field("zone", &self.zone)
            .field("redundancy_group", &self.redundancy_group)
            .field("mtu", &self.mtu)
            .field("mode", &self.mode)
            .field("outer_family", &self.outer_family)
            .field("source", &self.source)
            .field("destination", &self.destination)
            .field("key", &self.key)
            .field("ttl", &self.ttl)
            .field("clear_dont_fragment_bit", &self.clear_dont_fragment_bit)
            .field("sequence_numbers", &self.sequence_numbers)
            .field("transport_table", &self.transport_table)
            .field("link_up", &self.link_up)
            .field("wg_listen_port", &self.wg_listen_port)
            .field("wg_local_privkey_hex", &privkey_state)
            // wg_peers uses TunnelWgPeerSnapshot's own Debug, which
            // redacts each peer's PSK.
            .field("wg_peers", &self.wg_peers)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct MapPins {
    #[serde(default)]
    pub ctrl: String,
    #[serde(default)]
    pub ctrl_gen: String,
    #[serde(default)]
    pub bindings: String,
    #[serde(default)]
    pub heartbeat: String,
    #[serde(default)]
    pub xsk: String,
    #[serde(rename = "local_v4", default)]
    pub local_v4: String,
    #[serde(rename = "local_v6", default)]
    pub local_v6: String,
    #[serde(default)]
    pub sessions: String,
    #[serde(rename = "conntrack_v4", default)]
    pub conntrack_v4: String,
    #[serde(rename = "conntrack_v6", default)]
    pub conntrack_v6: String,
    #[serde(default)]
    pub trace: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct UserspaceCapabilities {
    #[serde(rename = "forwarding_supported", default)]
    pub forwarding_supported: bool,
    #[serde(rename = "unsupported_reasons", default)]
    pub unsupported_reasons: Vec<String>,
}

/// #17134: the typed mirror of the Go wire subtree the helper actually
/// reads (`pkg/dataplane/userspace/protocol.go` carries
/// `config.UserspaceConfig`; only `workers`, `ring_entries` and
/// `shared_umem.{mode,interfaces,phase0_artifact_file}` are consumed
/// here). Before this type, `ConfigSnapshot.userspace` was an untyped
/// `serde_json::Value`, so when #5300 renamed the Go key
/// `phase0-artifact` key the Rust reader silently lost, so it became
/// `None` and the Phase 0 audit chain went dead with every test green.
/// Typing the subtree makes a Go-side rename a fixture/serde event
/// instead. Unknown keys stay tolerated (no `deny_unknown_fields`):
/// a rolling upgrade pairs an older daemon that may emit extra
/// `UserspaceConfig` keys with this helper, and those must decode.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub(crate) struct UserspaceSnapshot {
    #[serde(default, deserialize_with = "crate::protocol::null_tolerant_u64")]
    pub workers: u64,
    #[serde(default, deserialize_with = "crate::protocol::null_tolerant_u64")]
    pub ring_entries: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_umem: Option<SharedUmemSnapshot>,
}

/// #17134: typed mirror of `config.SharedUMEMConfig` (mode / interfaces /
/// phase0_artifact_file). The artifact FILE path is carried for parity so
/// a Go rename is visible here; the helper never reads the file — the
/// environment audit is owned by the Go compile-time
/// `sharedUMEMAuditWarnings` (#5300, ported in #17134).
///
/// `mode` defaults to `cross-nic` when the leaf is absent: Go declares
/// `Mode string json:"mode,omitempty"` and `compileSharedUMEMConfig`
/// only sets it when a `mode` leaf exists, so a stanza setting only
/// `phase0-artifact-file` or only `interface …` emits a present
/// `shared_umem` with NO mode. The pre-#17134 `Value` reader defaulted a
/// missing mode to `CrossNic` (auto); without this default the typed
/// empty string falls through `parse_shared_umem_mode` to `Off` and
/// silently marks every binding private.
fn default_shared_umem_mode() -> String {
    "cross-nic".to_string()
}

/// An explicit JSON `null` mode is treated the same as a missing leaf
/// (auto/cross-NIC): Go's `omitempty` never emits one, but the old
/// `Value` reader's `as_str()` fallback did, and a null must not flip
/// the policy to `Off` either.
fn deserialize_shared_umem_mode<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    Ok(Option::<String>::deserialize(deserializer)?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(default_shared_umem_mode))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SharedUmemSnapshot {
    #[serde(
        default = "default_shared_umem_mode",
        deserialize_with = "deserialize_shared_umem_mode"
    )]
    pub mode: String,
    #[serde(default, deserialize_with = "crate::protocol::null_tolerant_vec")]
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub phase0_artifact_file: String,
}

impl Default for SharedUmemSnapshot {
    fn default() -> Self {
        Self {
            mode: default_shared_umem_mode(),
            interfaces: Vec::new(),
            phase0_artifact_file: String::new(),
        }
    }
}

/// #17134: `userspace` is `null` in the #16132 wire specimens and when an
/// older daemon omits the object; decode both as the default typed value
/// instead of rejecting the whole snapshot (the #1961 failure mode
/// `crate::protocol::null_tolerant_vec` guards for vectors).
fn deserialize_userspace_snapshot<'de, D>(deserializer: D) -> Result<UserspaceSnapshot, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    Ok(Option::<UserspaceSnapshot>::deserialize(deserializer)?.unwrap_or_default())
}

#[cfg(test)]
mod wg_snapshot_tests {
    use super::*;

    // #1432 S2a privkey hygiene: wg_local_privkey_hex is skip_serializing
    // so the on-disk state snapshot the helper persists never leaks the
    // private key, while deserialization (control-socket delivery) still
    // populates it via the default path.
    #[test]
    fn wg_local_privkey_hex_is_skipped_in_state_snapshot() {
        let snap = TunnelEndpointSnapshot {
            id: 1,
            mode: "wireguard".into(),
            wg_local_privkey_hex:
                "a01010101010101010101010101010101010101010101010101010101010101a".into(),
            wg_peers: vec![TunnelWgPeerSnapshot {
                wg_peer_pubkey_hex:
                    "b02020202020202020202020202020202020202020202020202020202020202b".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let json = serde_json::to_string(&snap).unwrap();
        assert!(
            !json.contains("wg_local_privkey_hex"),
            "private key field must be skip_serializing, got: {json}"
        );
        assert!(
            !json.contains("a01010101"),
            "private key value must not appear in serialized snapshot"
        );
        // The non-secret peer pubkey IS serialized.
        assert!(json.contains("wg_peer_pubkey_hex"));

        // Deserialization (control-socket path) still populates the key.
        let with_key = r#"{"id":1,"mode":"wireguard","wg_local_privkey_hex":"a01010101010101010101010101010101010101010101010101010101010101a"}"#;
        let parsed: TunnelEndpointSnapshot = serde_json::from_str(with_key).unwrap();
        assert_eq!(
            parsed.wg_local_privkey_hex,
            "a01010101010101010101010101010101010101010101010101010101010101a"
        );
    }

    // The redacted Debug impl must not print the private key.
    #[test]
    fn wg_local_privkey_redacted_in_debug() {
        let snap = TunnelEndpointSnapshot {
            id: 1,
            mode: "wireguard".into(),
            wg_local_privkey_hex: "deadbeefdeadbeef".into(),
            ..Default::default()
        };
        let dbg = format!("{snap:?}");
        assert!(
            !dbg.contains("deadbeef"),
            "Debug must redact the private key: {dbg}"
        );
    }
}

#[cfg(test)]
mod zone_tcp_rst_tests {
    use super::*;

    // #3071: the per-zone `tcp-rst` knob round-trips over the JSON control
    // wire byte-identically with the Go ZoneSnapshot (`tcp_rst`).
    #[test]
    fn zone_snapshot_tcp_rst_serializes_to_tcp_rst_key() {
        let z = ZoneSnapshot {
            name: "trust".to_string(),
            id: 1,
            tcp_rst: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&z).expect("serialize");
        assert!(
            json.contains("\"tcp_rst\":true"),
            "expected tcp_rst:true in wire JSON, got {json}"
        );
    }

    // Decode the EXACT shape the Go emitter produces for a tcp-rst zone.
    #[test]
    fn zone_snapshot_decodes_go_tcp_rst_payload() {
        let z: ZoneSnapshot =
            serde_json::from_str(r#"{"name":"trust","id":1,"tcp_rst":true}"#).expect("decode");
        assert_eq!(z.name, "trust");
        assert_eq!(z.id, 1);
        assert!(z.tcp_rst, "tcp_rst must decode to true");
    }

    // Cross-version default: a snapshot from an old Go binary omits the field
    // (omitempty), and serde must default it to false (pre-#3071 silent drop).
    #[test]
    fn zone_snapshot_missing_tcp_rst_defaults_false() {
        let z: ZoneSnapshot = serde_json::from_str(r#"{"name":"untrust","id":2}"#).expect("decode");
        assert!(!z.tcp_rst, "missing tcp_rst must default to false");
    }
}

#[cfg(test)]
mod slow_path_mtu_tests {
    use super::*;

    fn iface(mtu: i32) -> InterfaceSnapshot {
        InterfaceSnapshot {
            mtu,
            ..Default::default()
        }
    }

    // #2408: the slow-path TUN MTU must track the LARGEST configured
    // data-interface MTU so reinjected jumbo frames are not dropped. This
    // FAILS if the helper hardcodes 1500 / does not pick the max.
    #[test]
    fn picks_largest_interface_mtu_for_jumbo() {
        let snap = ConfigSnapshot {
            interfaces: vec![iface(1500), iface(9000), iface(1400)],
            ..Default::default()
        };
        assert_eq!(snap.slow_path_mtu(), 9000);
    }

    // The value is SOURCED from the interface MTU, not the 1500 default — a
    // single configured interface at 8000 must propagate.
    #[test]
    fn sources_value_from_single_interface() {
        let snap = ConfigSnapshot {
            interfaces: vec![iface(8000)],
            ..Default::default()
        };
        assert_eq!(snap.slow_path_mtu(), 8000);
    }

    // Never shrink below the kernel default TUN MTU (1500 floor), even if
    // some interface carries a smaller MTU.
    #[test]
    fn never_below_1500_floor() {
        let snap = ConfigSnapshot {
            interfaces: vec![iface(1280), iface(576)],
            ..Default::default()
        };
        assert_eq!(snap.slow_path_mtu(), SLOW_PATH_MTU_FLOOR);
        assert_eq!(SLOW_PATH_MTU_FLOOR, 1500);
    }

    // No interfaces / no usable MTU -> the 1500 floor, never 0.
    #[test]
    fn empty_or_zero_mtu_falls_back_to_floor() {
        let empty = ConfigSnapshot::default();
        assert_eq!(empty.slow_path_mtu(), SLOW_PATH_MTU_FLOOR);

        let zeros = ConfigSnapshot {
            interfaces: vec![iface(0), iface(-1)],
            ..Default::default()
        };
        assert_eq!(zeros.slow_path_mtu(), SLOW_PATH_MTU_FLOOR);
    }

    // Non-positive (0 / negative) MTUs are ignored; the largest positive wins.
    #[test]
    fn ignores_nonpositive_mtus() {
        let snap = ConfigSnapshot {
            interfaces: vec![iface(0), iface(9216), iface(-9), iface(1500)],
            ..Default::default()
        };
        assert_eq!(snap.slow_path_mtu(), 9216);
    }
}

#[cfg(test)]
mod ipsec_tunnel_rows_tests {
    use super::*;

    #[test]
    fn serializes_capture_generation_and_rows() {
        let snapshot = ConfigSnapshot {
            ipsec_tunnel_snapshot_generation: 17,
            ipsec_tunnel_rows: vec![IpsecTunnelRowSnapshot {
                stn: "st0".to_string(),
                if_id: 9,
                logical_ifindex: 10,
            }],
            ..Default::default()
        };
        let value = serde_json::to_value(snapshot).expect("serialize");
        assert_eq!(value["ipsec_tunnel_snapshot_generation"], 17);
        assert_eq!(value["ipsec_tunnel_rows"][0]["stn"], "st0");
        assert_eq!(value["ipsec_tunnel_rows"][0]["if_id"], 9);
        assert_eq!(value["ipsec_tunnel_rows"][0]["logical_ifindex"], 10);
    }
}

#[cfg(test)]
mod route_weight_snapshot_tests {
    use super::*;

    #[test]
    fn next_hop_weights_decode_with_legacy_default() {
        let legacy: RouteSnapshot = serde_json::from_str(
            r#"{"table":"inet.0","family":"inet","destination":"203.0.113.0/24","next_hops":[]}"#,
        )
        .expect("legacy route snapshot decodes");
        assert!(
            legacy.next_hop_weights.is_empty(),
            "missing route weights default to an empty parallel slice"
        );

        let weighted: RouteSnapshot = serde_json::from_str(
            r#"{"table":"inet.0","family":"inet","destination":"203.0.113.0/24","next_hops":["192.0.2.1","192.0.2.2"],"next_hop_weights":[1,4]}"#,
        )
        .expect("weighted route snapshot decodes");
        assert_eq!(weighted.next_hop_weights, vec![1, 4]);
        let wire = serde_json::to_value(weighted).expect("route snapshot serializes");
        assert_eq!(wire["next_hop_weights"], serde_json::json!([1, 4]));
    }
}
#[cfg(test)]
mod route_mtu_wire_tests {
    use super::*;

    #[test]
    fn route_mtu_round_trips_and_zero_is_omitted() {
        let route = RouteSnapshot {
            reject: false,
            mtu: 1400,
            ..Default::default()
        };
        let value = serde_json::to_value(&route).expect("serialize route");
        assert_eq!(value["mtu"], 1400);
        let decoded: RouteSnapshot = serde_json::from_value(value).expect("deserialize route");
        assert_eq!(decoded.mtu, 1400);

        let value =
            serde_json::to_value(RouteSnapshot::default()).expect("serialize default route");
        assert!(
            value.get("mtu").is_none(),
            "an unknown route MTU must keep the wire field absent"
        );
    }
}
#[cfg(test)]
mod ipsec_main_route_identity_tests {
    use super::*;

    #[test]
    fn main_route_domain_and_table_are_required_during_deserialization() {
        assert!(
            serde_json::from_str::<IpsecMainRouteSnapshot>(r#"{"table":254}"#).is_err(),
            "missing domain must fail closed"
        );
        assert!(
            serde_json::from_str::<IpsecMainRouteSnapshot>(r#"{"domain":0}"#).is_err(),
            "missing table must fail closed"
        );
    }

    #[test]
    fn main_route_serialization_emits_zero_domain_and_explicit_table() {
        let route = IpsecMainRouteSnapshot {
            domain: 0,
            table: 254,
            ..Default::default()
        };
        let wire = serde_json::to_value(route).expect("serialize main route");
        assert_eq!(wire["domain"], 0);
        assert_eq!(wire["table"], 254);
    }
}
#[cfg(test)]
mod config_snapshot_config_opaque_17244 {
    use super::*;

    #[test]
    fn config_snapshot_config_stays_opaque_to_helper17244() {
        // The Go shape-digest exemption is valid only while Rust treats this
        // subtree as an opaque JSON value rather than reading typed fields.
        let _: serde_json::Value = ConfigSnapshot::default().config;
    }
}
