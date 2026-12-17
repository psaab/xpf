//! Control socket request/response wire shapes, `ProcessStatus`
//! (the per-tick status aggregate), and session-sync wire shapes.
//! Deepest module in the `protocol/` DAG: depends on every leaf
//! plus `snapshot` because `ProcessStatus` and `ControlRequest`
//! aggregate them.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// #7160: `ProcessStatus` now lives in the sibling `status` module (split out
// to keep this file under the modularity floor). `ControlResponse` still
// embeds it, so name it directly rather than through the crate re-export.
use super::session_export::SessionExportRequest;
use super::status::ProcessStatus;

use super::binding::{HAGroupStatus, SessionDeltaInfo};
use super::cgnat::{NatConsistencyReportWire, NatLogEventWire, PbaBlockSyncWire};
use super::forwarding_groups::{
    ForwardingGroupsEligRequest, ForwardingGroupsInstallRequest, ForwardingGroupsStatsResponse,
};
use super::observability::{ObservabilityControlRequest, ObservabilityControlResponse};
use super::security::GeoIPTableSnapshot;
use super::snapshot::{ConfigSnapshot, FabricSnapshot, NeighborSnapshot};
use super::tailscale::{TailscaleControlRequest, TailscaleControlResponse};

/// The config-snapshot wire contract version, mirrored on the Go side by
/// `userspace.ProtocolVersion` (pkg/dataplane/userspace/protocol.go). The two
/// MUST be bumped in lockstep: both `apply_snapshot` and `bump_fib_generation`
/// gate on EXACT equality, so a peer at a different version refuses the
/// snapshot outright instead of decoding it under the wrong contract.
///
/// v4 (#5488): a scoped GLOBAL policy carries its zone SCOPE as a zone SET in
/// the plural `match_from_zones`/`match_to_zones` fields, and those fields are
/// AUTHORITATIVE (`effective_match_zones` prefers them). The singular
/// `match_from_zone`/`match_to_zone` fields carry only the FIRST element.
///
/// #4626 added the plural fields as purely ADDITIVE JSON without bumping this
/// constant, which made the version handshake lie: a pre-#4626 helper
/// advertising the same version 3 ignores fields it does not know and reads
/// ONLY the singular field, so a global `deny` scoped `[dmz trust] -> untrust`
/// silently NARROWS to `dmz -> untrust` — a rolling-upgrade fail-OPEN for the
/// zones dropped from the scope. A compatibility extension that changes
/// deny/reject COVERAGE must not be silently ignorable under an unchanged
/// protocol version.
///
/// v5 (#6722): the per-interface EGRESS zone is decided by the Go builder and
/// carried in `InterfaceSnapshot::egress_zone`; the `reth_projection` field the
/// v4 contract carried is GONE. A DELETION cannot ride an unchanged version the
/// way an additive field can: at v4 two binaries built either side of the change
/// both advertise 4 and read the same bytes differently.
///
/// MEASURED rather than argued — the v4 Go builder's rows fed to the v5 helper
/// on the reference cluster (`docs/ha-cluster-userspace.conf`, node 0) resolve
/// egress zone 0 for BOTH ifindex 24 and ifindex 25, where origin/master and the
/// v5 pair resolve `lan` and `wan`. Ifindex 25 loses a zone even the pre-#6722
/// helper resolved, so the mixed pairing is strictly worse than either endpoint.
/// Under `default-policy deny-all` that is a silent transit outage carrying a
/// version number both sides agree on.
/// v5 (#5619 / #6691): `InterfaceSnapshot.secure_tunnel` is AUTHORITATIVE over
/// AF_XDP binding admission — `include_userspace_binding_interface` refuses a
/// candidate on it (server/helpers/planning.rs). A helper that predates the
/// field leaves it `false` and plans the xfrmi anyway, and because
/// `replan_bindings_from_candidates` takes the GLOBAL MINIMUM queue count and
/// an xfrm interface has exactly ONE RX queue, that re-plans EVERY physical
/// interface on the box onto one queue and one worker — the #3091
/// single-worker regression, on a config the new control plane believes is
/// safe. Additive-and-ignorable is exactly the shape #5488 was: a new field
/// that changes how existing bytes behave needs the version, not just the tag.
///
/// The bump alone only makes the old helper REFUSE the snapshot and keep
/// forwarding its previous-good image, so it is paired with
/// `ensureSecureTunnelProtocolLocked` (pkg/dataplane/userspace/
/// manager_compile.go), which disarms that helper and aborts the commit.
///
/// v6 (#6691 round 9): the REFUSAL RULE over that same field changed from "any
/// owning row calls this netdev unbindable" to "every owning row does"
/// (`snapshot_refuses_parent_netdev`). No field moved — the SEMANTICS of the
/// existing rows did, which is the case an unchanged version number cannot
/// express: a v5 helper and a v6 control plane both say "5" and disagree about
/// which netdevs may be bound.
///
/// v7 (#6691 round 10): `FabricSnapshot.parent_unbindable` is AUTHORITATIVE
/// over whether a fabric parent netdev may be bound. A fabric member needs no
/// interface stanza, so the parent commonly has no row to carry the
/// device-level flags; a v6 helper decodes the absent field to `false` and
/// plans an AF_XDP binding on a netdev the control plane refused. The reachable
/// shape is a live xfrmi under a slot-shaped name used as a fabric member: one
/// RX queue, global-minimum queue planning, #3091 again.
/// v8 (integration of #6722 and #6691): both branches independently bumped this
/// constant for DIFFERENT wire changes — #6722 to 5, #6691 to 7. The merged wire
/// carries BOTH contracts and so matches NEITHER value. Leaving it at either is
/// precisely the collision both comments below describe: a helper built from one
/// branch alone advertises the same number and reads the rows differently. 8 was
/// never shipped by either side, so no mixed pairing can agree on it by accident.
/// v9 (issue 8892): `routing_domain` was added to the snapshot without bumping
/// this constant, so a helper built before it advertises the same 8, passes the
/// exact-equality gate, ignores the field, and resolves every interface to
/// domain 0 -- the cross-tenant session aliasing that #7160 exists to close and
/// that `afxdp/tests_routing_domain_7160.rs` asserts is a defect. Additive and
/// degrading to the old behaviour is a sound argument for a FEATURE; it is not
/// sound when the old behaviour IS the defect the field was added to fix, and
/// for those the bump is the only mechanism that refuses the pairing.
// v12 (#9546): the conntrack mirror value gained `routing_domain`
// (144 -> 152 / 192 -> 200). This process WRITES that struct, so a daemon/helper
// size mismatch copies past the buffer into the slot a new reader trusts; exact
// equality on this constant is what refuses the pairing. See pkg/dataplane/
// userspace/protocol.go's v12 note.
// v13 (#9412): the TCP close class now crosses the HA session-sync path
// (`SessionSyncRequest`/`SessionDeltaInfo.tcp_close_class`, the open-frame
// trailing byte, `MSG_SESSION_UPDATE`). Additive, but under the v9 rule that is
// not enough, because the old behaviour IS the defect: a v12 helper would never
// announce a close and would import closing sessions on the established window.
// Exact equality refuses that pairing. The #8892 digest did not move.
// v14 (#9521): `ConfigSnapshot.wg_steered_listen_port`, the one WireGuard listen
// port the shim steers. This process reads it to refuse writing any OTHER port's
// kernel-path transport plaintext to its wgN TUN; an old helper ignores it and
// keeps writing, which is the bypass the field closes. #9521 had claimed 13 and
// #9412 landed it first, so this moves past both (the v8 rule). See protocol.go's
// v14 note.
// v15 (#9520): `ConfigSnapshot.content_digest`, compared when an apply reuses the
// installed generation. An old helper ignores it and keeps admitting a reused
// generation content-blind, which is the defect the field closes. See
// protocol.go's v15 note.
// v16 (#9714): `SessionSyncRequest.peer_delete`, which marks a delete sent on
// behalf of the peer so this process can refuse one that would tear down a live
// LOCAL session whose owner RG is locally active. An old helper ignores it and
// keeps deleting, which is the defect the field closes. The #8892 digest did not
// move. See protocol.go's v16 note.
// v17 (#9587): `ConfigSnapshot.wg_steered_listen_ports`, the bounded SET of
// WireGuard listen ports the shim steers, replacing the v14 singular key. An
// old helper ignores the new key and falls back to the absent singular, which
// decodes to 0 and delivers kernel-path transport for NO endpoint — a total
// loss of kernel-path inbound delivery (worker-path decap is endpoint-keyed
// and unaffected). The bump does not cover ctrl-layout skew either: a size
// mismatch is refused by the pinned-map pre-flight (fail-closed deploy per
// §5e), independently of this JSON gate. See protocol.go's v17 note. The
// #8892 digest moves with it (the plural is a real, transmitted field).
// v18 (#9637): NO wire change — the dual-outlet behavioral contract. A
// pre-narrowing helper satisfies the handshake but funnels every reinject
// through `xpf-usp0`, which a v18 kernel exempts from destination judgment.
// BUMPED on the merits under the v9 rule even with the digest unmoved. See
// protocol.go's v18 note.
// v19 (#9874): `SourceNATRuleSnapshot.lenient_match_dropped`, the fail-closed
// poison for a rule whose authored match constrains nothing. An old helper
// ignores it and keeps installing the catch-all translator, which is the
// defect the field closes. See protocol.go's v19 note. The #8892 digest moves
// with it (a real, transmitted field, plus the `json:"-"` typed diagnostic
// that feeds it).
// v20 (#9875): `FirewallTermSnapshot.from_unrepresentable`, set when the
// term's `from` carried a match leaf this process does not enforce
// (term.UnknownFrom, #3307) or a value-bearing leaf written with no operand
// (term.ValuelessFrom, #8480). An old helper ignores the new key and
// enforces the SURVIVING match set — byte-identical to a term authored
// without the leaf — so an accept term over-permits and a discard/reject
// term over-drops, which IS the defect the marker closes. A new helper under
// an old daemon reads the key absent (false) and enforces the widened term
// exactly as before — the pre-fix window, closed on upgrade. Exact equality
// refuses both pairings. See protocol.go's v20 note. The #8892 digest moves
// with it (a real, transmitted field).
// v21 (#9821): `InterfaceSnapshot.is_unit`, the STRUCTURAL row identity. An
// old helper parses every row by name shape, so a v20 helper reads a dotted
// base row as a unit row — admitting its zone claim and netdev where only
// unit rows belong — and that misread IS the defect the field closes. The
// reverse pairing degrades by construction (`None` parses the name, old-Go
// behavior exactly) but exact equality refuses it anyway, so no mixed window
// silently loses the fix. See protocol.go's v21 note. The #8892 digest moves
// with it (a real, transmitted field).
// v22 (#9752): `SessionDecision`'s installing-table identity now crosses the HA
// session-sync path (open-frame trailing pair, both `SessionDeltaInfo` legs,
// `SessionSyncRequest.install_table_*`). Additive, but under the v9 rule that is
// not enough, because the old behaviour IS the defect: an old helper would import
// every PBR-steered session stamp-less and re-resolve it in `inet.0`. Exact
// equality refuses that pairing. The #8892 digest did not move (session-sync
// messages are not snapshot structs). See protocol.go's v22 note.
// v23 -> v24 (#9955): `RouteSnapshot.rule_priority` now crosses the
// ConfigSnapshot. The v23 contract already carries DHCPv6 relay rows (#9553);
// this additional real field requires another exact-equality bump because an
// old helper cannot perform priority-ordered next-table rules with
// target-table fall-through.
// v24 -> v25 (#10018): persistent-NAT lease identity gained
// `routing_scope`. The field crosses the helper control socket and the
// version gate protects the #8121 idle-lease import from a helper that would
// silently ignore it and merge two VRFs into one lease. Cluster idle-lease
// sync uses a new message type as an independent mixed-version fence.
// v25 -> v26 (#10196): a named WireGuard transport table now means the
// outer UDP socket is bound to `vrf-<instance>` via SO_BINDTODEVICE. An old
// Rust helper would accept the same snapshot but keep that socket in the main
// table, reopening #9909's containment escape.
// v27 -> v28 (#9506 S5): `permit_epoch` and `queue_epochs` carry the
// epoch-scoped q0 capture authority. An older helper would ignore those
// fields and admit/reject against stale queue ownership.
// v28 -> v29 (#9506 P-MECH): tunnel-row identity, immutable RuntimeView
// generations, and the closed admit-reason/completion contract are mandatory.
// v29 -> v30 (#10485): the capture-generation stamp paired with tunnel rows
// prevents same-key config/FIB publishes from reusing stale NFQUEUE identity.
// v30 -> v31 (#10510): `zone_set_validated` authenticates a populated,
// collision-free zone identity set before removed-zone purge. A v30 helper
// cannot distinguish a quarantined/legacy partial map from a real disappearance;
// exact equality refuses the mixed pair rather than retaining stale sessions.
// v31 -> v32 (#10683): bind-less policy-based IPsec selector pairs are
// mandatory independent of current SA state. A v31 helper would ignore those
// rows and resume forwarding cleartext for matching transit traffic.
// v32 -> v33 (#10702): apply refusals after teardown carry a machine-readable
// kind. A v32 Go manager treats that response as proof the prior snapshot is
// retained and may keep ctrl enabled after the workers are gone; exact version
// equality refuses the unsafe mixed pairing before teardown.
// v33 -> v34 (#10703): `tcp_no_syn_check` and `tcp_strict_syn_check` make
// transit TCP session-miss admission configurable. A v33 helper ignores the
// no-syn-check opt-out and continues the default SYN-first drop; exact
// equality fences the mixed version.
// v34 -> v35 (#10827 follow-up): `WebManagementConfig.TLSCertificate` /
// `TLSPrivateKey` ride the snapshot wire. Mirrors the Go bump; exact equality
// keeps version and shape in agreement.
// v35 -> v36 (#11061 + #11064): `allow_unstamped_fabric_ingress` is a security
// compatibility knob consumed by the fabric receive gate, and source-NAT
// application terms carry ICMP type/code. A v35 helper ignores the knob (keeps
// accepting unstamped traffic into MAIN on RI nodes) and the nested fields
// (widens the typed match); exact equality refuses the mixed version on both.
// v36 -> v37 (#11402): learned route snapshots carry Linux multipath member
// weights end-to-end. A v36 helper ignores those weights and flattens an
// unequal group to uniform ECMP; exact equality refuses the mixed contract.
// v37 -> v38 (#11411): RouteSnapshot.mtu carries kernel-selected RTAX_MTU.
// A v37 helper ignores it and forwards oversized DF packets; exact equality
// refuses that mixed version rather than recreating the route-MTU blackhole.
// v38 -> v39 (#11434): InterfaceSnapshot.native_vlan_id selects the VLAN unit
// that receives VID-0 ingress; a v38 helper would use the parent / unit-0
// identity and apply a different zone policy.
// v39 -> v40 (#11404): InterfaceSnapshot.link_up carries the interface's
// kernel link state for interface-only ECMP liveness. A v39 helper would
// ignore that state and continue hashing flows onto a known-down leg.
// v40 -> v41 (#11420): ConfigSnapshot.forwarding_tables authorizes the exact
// forwarding-instance table to use a default-domain interface for a qualified
// IPv6 link-local gateway; #11684 adds other qualified gateways and #12036
// adds interface-only `@interface` members. A v40 helper cannot apply this
// table-scoped exception.
// v41 -> v42 (#11503): ProcessStatus carries distinct ingress and egress
// unzoned-policy-denial counters; old control planes cannot export these causes.
// v42 -> v43 (#11463): InterfaceSnapshot.admin_disabled fences disabled members
// out of userspace route derivation; a v42 helper keeps them live.
// v43 -> v44 (#11423; v43 is used by #11463): TunnelEndpointSnapshot.link_up
// carries keepalive-driven tunnel netdev liveness so dead GRE members are not
// selected.
// v44 -> v45 (#11812): PolicerSnapshot adds optional single-rate marking and
// logical-interface-policer fields; the Go and Rust snapshot versions move
// with the shape even though the current Rust runtime does not consume them.
// v45 -> v46 (#9506 P2): tunnel-relevant main-table route inventory, the
// explicit terminal FIB-table identity map for E19/E22, selector
// intersections, and the dedicated P-MECH identity/view guards.
// v46 -> v47 (#13949): route snapshots carry `reject` so reject routes keep
// their distinct terminal FIB disposition instead of discard.
// v47 -> v48 (#13945): persistent-NAT lease permissions cross idle/display
// wire records so endpoint-independent mappings retain inbound admission scope.
// v48 -> v49 (#13957): GRE tunnel snapshots carry clear_dont_fragment_bit;
// older helpers cannot honor the configured outer-DF behavior.
// v49 -> v50 (#14322): persistent-NAT lease identity gained EgressScope.
// The manager gates both lease-control verbs on an observed v50 helper;
// without that gate an old helper would ignore the field and merge two
// egress zones' permissions into one lease.
// v50 -> v51 (#14962): NAT64RuleSnapshot gained pool_unusable /
// pool_unusable_reason; a v50 helper ignoring them would mint from an
// unusable NAT64 pool, so exact equality fences the pairing.
// v51 -> v52 (#14947): DestinationNATRuleSnapshot.lenient_match_dropped.
// v52 -> v53 (#15113): MirrorConfigSnapshot carries ingress_vlan_id +
// unit_scoped; a v52 helper keys mirrors by base ifindex alone and a
// unit-0 input mirrors every tagged sibling on the port.
// v53 -> v54 (#15155): InterfaceAddressSnapshot carries `primary`, the
// operator's designated address on a multi-address unit. A v53 helper
// ignores it and picks the lexicographically-first address as
// primary_v4/v6 — the undesignated source interface SNAT used.
// v54 -> v55 (#15283): NAT64RuleSnapshot carries port_low/port_high, the
// referenced source pool's `port range`; a v54 helper ignores them and
// keeps the fixed 1024..65535 NAT64 allocator — the defect.
// v55 -> v56 (#15742): InterfaceSnapshot carries connected_rg_peer_owned
// so the helper HA-filters connected transit prefixes on peer-owned RGs.
// v56 -> v57 (#15742): RouteSnapshot carries cluster_terminal so the
// helper demotes only the cluster Null0 default to fabric redirect.
// v57 -> v58 (#15742): FibRouteWire carries cluster_terminal and the
// flowless path fabric-redirects ClusterTerminalHAInactive.
// v58 -> v59 (#15753): FlowSnapshot carries tcp_no_syn_check_in_tunnel,
// tcp_rst_invalidate_session, tcp_no_sequence_check,
// tcp_rst_sequence_check and tcp_maximum_window.
// v59 -> v60 (#15678): NAT64RuleSnapshot carries from_zone /
// from_routing_instance / source_addresses ingress scoping; a v59 helper
// ignores them and translates for every zone/VRF/source — the defect.
// v60 -> v61 (#15707): ConfigSnapshot carries
// no_ipv6_reject_zero_hop_limit; a v60 helper ignores it and keeps
// originating ICMPv6 Time Exceeded for hop-limit=0 packets.
// v61 -> v62 (#15930): NAT64RuleSnapshot carries source_constrained;
// a v61 helper ignores it and derives constrainedness from the source
// list alone, which the new builder's never-match sentinel keeps
// fail-closed, but the explicit flag is the durable record.
// v62 -> v63 (#15932): NAT64RuleSnapshot carries from_zones; a v62
// helper ignores it and scopes to the singular from_zone only.
// v63 -> v64 (#16049): NAT64RuleSnapshot carries
// from_routing_instances; a v63 helper ignores it and scopes to
// the singular from_routing_instance only.
// v64 -> v65 (#16059): InterfaceSnapshot carries tunnel_mode; a v64
// helper decodes "" (not-GRE) and would refuse GRE-input shapes
// #10816 admits.
// v65 -> v66 (#16063; after #16049 took v64 and #16059 took v65):
// MirrorConfigSnapshot carries ingress_unit; a v65 helper keys a
// tunnel unit-scoped mirror by (ifindex, VID 0) alone and mirrors
// every sibling tunnel unit — the defect.
// v66 -> v67 (#15946): FlowSnapshot carries tcp_time_wait_session_ageout
// and tcp_time_wait_apply_to_half_closed.
// v67 -> v68 (#16056): SnapshotSummary.interface_count/zone_count now
// count the BUILT interfaces/zones sections (post-quarantine for zones)
// and the helper refuses a summary/section mismatch; a v67 helper
// ignores the counts and would install a dropped-section snapshot.
// v68 -> v69 (#16023): FlowSnapshot.require_authenticated_fabric_stamps
// and FabricSnapshot.link_authenticated gate stamp honouring. A v68
// helper ignores both and would honour a forged stamp on an
// unauthenticated fabric the operator required authenticated.
// v69 -> v70 (#16044): FlowSnapshot.drop_foreign_session_hits drops a
// foreign session hit outright. A v69 helper ignores it and forwards the
// packet on the owner's entry/NAT/egress — the exact fail-open the
// operator enabled the knob to close.
// v70 -> v71 (#16589): `export_idle_leases` and
// `export_persistent_lease_display` are paged. The request carries
// `lease_export` (cursor + max) and the response carries
// `lease_export_more` / `lease_export_continuation`. A v70 helper
// ignores the request field and answers with the whole population in
// one response, which crosses MAX_CONTROL_RESPONSE_BYTES at a legal
// population and is refused by the Go bounded reader — the standby
// then rebuilds NOTHING. Exact equality refuses that pairing instead.
// v71 -> v72 (#16581): FlowSnapshot carries tcp_fin_invalidate_session;
// a v71 helper ignores it and holds FIN-closed sessions for the
// closing/TIME_WAIT window instead of immediate teardown on FIN close.
// v72 -> v73 (#16614): RouteSnapshot carries next_table_route for
// config-authored next-table statics. A v72 helper ignores it and
// keeps the target-miss fall-through to inet.0's default — the WAN
// leak the field exists to close — so exact equality must refuse it.
// v73 -> v74 (#16841): no_ipv6_reject_zero_hop_limit changes meaning:
// it now admits hop-limit-0 IPv6 to local addresses instead of
// suppressing transit Time Exceeded. A v73 helper keeps the #15707
// behaviour, so exact equality must refuse the pairing.
// v74 -> v75 (#16877): idle persistent-NAT lease records carry the
// permission bucket's mint_from_zone provenance. A v74 helper drops it, so
// the manager's lease verb gate requires v75.
// v75 -> v76 (#17684): config next-table RouteSnapshot priorities move to
// the target-lookup slot of a four-priority per-prefix sequence and compete
// with kernel-model leaks by shared priority. A v75 helper uses the old
// ordering and may select a broader leak, so exact snapshot equality refuses.
// v76 -> v77 (#17099): idle/display lease records carry the typed pool
// identity (pool_kind + nat64_prefix + nat64_scope). A v76 helper drops
// them and falls back to the in-band string parse, misrouting a
// same-named source pool and collapsing scoped same-/96 NAT64 tenants.
// v77 -> v78 (#19465): NAT64RuleSnapshot carries pool_name so the helper
// exports each NAT64 prefix's PortAllocator status in source_nat_pools
// keyed by pool name for AppliedNATView and pkg/natpoolalarm.
// v78 -> v79 (#19447): FirewallFilterSnapshot carries origin_family ("any"
// for dual-compiled `firewall family any filter` arms) so both inet and
// inet6 arms bind to one shared policer bucket instead of two independent
// per-family buckets (2x aggregate CIR/CBS).
// v79 -> v80 (#19349): ConfigSnapshot carries clear_zones and clear_interfaces
// so full-build commits or commit-confirmed rollbacks emptying zones or
// interfaces authorize the #16056 empty-over-nonempty gate. A v79 helper
// ignores them and refuses zone-less applies forever, so exact equality
// fences v79.
// v80 -> v81 (#19317): FlowSnapshot carries default_source_session_limit and
// default_source_session_limit_disable, and ScreenProfileSnapshot carries
// session_limit_src_unlimited. A v80 helper ignores them and keeps enforcing
// the un-disableable 4096 default source quota under configured session-limit,
// so exact equality fences v80.
// v81 -> v82 (#18603): generation stamping moved to helper-only
// `userspace_ctrl_gen` (`map_pins.ctrl_gen`), Go no longer writes
// `userspace_ctrl.{config_generation,fib_generation}`, and the #18560 grant
// (`ctrl_stamp_deadline_mono_ns`) + `ctrl_stamp_declines_total` are removed.
// Exact equality fences v81 so mixed daemon/helper pairs cannot leave
// `userspace_ctrl_gen` at 0/0.
// v82 -> v83 (#19585): FirewallTermSnapshot carries packet_lengths and
// packet_length_unrepresentable for `from packet-length` matching, and
// PolicerSnapshot carries pps_limit, burst_packets, and then_action for
// per-packet (PPS) filter policers and DSCP remarking. Exact equality fences
// v82 so older helpers cannot drop packet-length constraints or miscompile
// PPS policers.
// v83 -> v84 (#19584): ConfigSnapshot carries optional `geoip` country/ASN
// trie snapshot, PolicyRuleSnapshot carries source/destination country & ASN
// match sets (plus `*-excluded` flags), FirewallTermSnapshot carries
// source/destination country & ASN match sets (plus `*-except` lists), and
// `ControlRequest` accepts `update_geoip` for lock-free atomic DB reloads.
// Exact equality fences v83 so older helpers cannot drop GeoIP constraints
// and fail open.
//
// v84 -> v85 (#19577): native MPLS label switching adds InterfaceSnapshot.family_mpls,
// ConfigSnapshot.mpls (including per-prefix imposition routes), and ProcessStatus.mpls.
//
// v85 -> v86 (#19583): L7 DPI snapshot config (`dpi_config`), late-binding
// policy/filter `dynamic_applications`/`application_categories` and CoS/PBR
// overrides, plus HA session sync `app_id` wire replication. Exact equality
// fences v85 helpers that would silently ignore dynamic-application constraints.
//
// v86 -> v87 (#19575): ConfigSnapshot carries native userspace L2 bridge_domains
// and l2_filters; ProcessStatus carries l2_stats; ControlRequest/ControlResponse
// carry bridge_mac_table / clear_bridge_mac_table / bridge_domains operational verbs.
//
// v87 -> v88 (#19581): SourceNATRuleSnapshot carries pool_exclude_addresses,
// pool_routing_instance, port_overloading_factor, and dynamic PBA params.
//
// v88 -> v89 (#19587): adds InterfaceSnapshot.{inner_vlan_id,outer_tpid,peer_ifindex,peer_interface}
// and TunnelEndpointSnapshot.sequence_numbers for QinQ, lt-* loopback pairs, and GRE sequence numbers.
//
// v89 -> v90 (#19576): native RFC 7348 VXLAN overlay encap/decap, PMTU, and BGP EVPN FDB.
// BridgeDomainSnapshot carries optional vxlan; ProcessStatus carries vxlan_stats;
// ControlRequest/ControlResponse carry sync_evpn_fdb, vxlan_vteps, and evpn_database verbs.
//
// v90 -> v91 (#19734): SourceNATRuleSnapshot carries `rule_set` so shared-pool
// PCP grants bind to their originating `<rule_set>/<name>` rule and outside zone.
//
// v91 -> v92 (#20011): ConfigSnapshot carries `pcp_listen_port` so Rust AF_XDP
// host-inbound admission honors custom `security nat pcp listen-port` in lockstep
// with nftables (and keeps UDP/5351 closed when PCP is moved to a custom port).
//
// v92 -> v93 (#20932, #20933, #20934): InterfaceSnapshot adds `lag_parent`,
// `vrrp_virtual_macs`, `vrrp_no_accept_ips`; BridgeDomainSnapshot adds `vrrp_groups`.
pub(crate) const CONFIG_SNAPSHOT_PROTOCOL_VERSION: i32 = 93;

/// #16589: hard cap on lease rows in ONE paged lease-export response.
/// Sized so even a worst-case row (many permitted remotes) stays far
/// under MAX_CONTROL_RESPONSE_BYTES; the handler additionally shrinks
/// the page by serialized size, so this is a count ceiling, not the
/// byte guarantee.
pub(crate) const MAX_LEASE_EXPORT_PAGE: usize = 8192;

/// #9520: the machine-readable prefix of the refusal `apply` sends when a
/// snapshot reuses the installed generation with a different content digest.
/// The Go control plane matches it (`snapshotContentConflictPrefix` in
/// `pkg/dataplane/userspace`) as proof that the helper HOLDS that generation,
/// and republishes on the next one. A Go test reads this constant from this
/// file, so rename both sides together.
pub(crate) const SNAPSHOT_CONTENT_CONFLICT_PREFIX: &str =
    "snapshot content conflict at reused generation:";

/// #10702: the machine-readable prefix of the refusal `apply` sends when
/// worker bring-up fails AFTER teardown (spawn failure, incomplete bind, or
/// SA monitor not ready). The old workers are already gone and the dataplane
/// is DOWN, so unlike the pre-teardown `snapshot integrity error` refusals —
/// where the prior workers are still live — this refusal proves the opposite
/// of retention. The Go control plane matches it
/// (`snapshotPostTeardownPrefix` in `pkg/dataplane/userspace`) and treats the
/// publish as unknown-outcome (ctrl-disable, no classifier rollback, retry
/// debt) instead of rolling the maps back onto dead workers. A Go test reads
/// this constant from this file, so rename both sides together.
pub(crate) const SNAPSHOT_POST_TEARDOWN_PREFIX: &str = "snapshot post-teardown refusal:";

/// #16133: additive structured boundary classification beside the prose
/// `error` above. Old readers ignore these fields and keep classifying on
/// the prose prefix; new readers prefer a recognized code but MUST fall
/// back to the prefix when the code is empty or a future unrecognized
/// value, because an unknown code may coexist with a known legacy prefix
/// on skewed pairs. No blanket unknown=>never-retry rule exists.
pub(crate) const ERROR_CODE_SNAPSHOT_POST_TEARDOWN: &str = "snapshot_post_teardown";
pub(crate) const ERROR_RETRY_CLASS_RETRY_DEBT: &str = "retry_debt";

/// #10702: format post-teardown worker-bring-up refusals on both `apply` legs.
pub(crate) fn snapshot_post_teardown_refusal(verb: &str, stage: &impl std::fmt::Display) -> String {
    format!(
        "{SNAPSHOT_POST_TEARDOWN_PREFIX} {verb} after teardown ({stage}); dataplane down — snapshot not persisted"
    )
}

pub(crate) const INJECT_PACKET_TUPLE_PROTOCOL_VERSION: i32 = 1;

/// #3651: one per-zone traffic-volume row inside the `ProcessStatus`-level
/// `zone_traffic_counters` sparse block. `zone_id` is the stable name-hash
/// zone id (`StableZoneID`, matching `ZoneSnapshot.id`); ingress totals count
/// packets/bytes that entered the firewall through an interface in the zone,
/// egress totals count packets/bytes that left through one. Totals are
/// cumulative since helper start (or the last `clear_zone_counters` IPC). The
/// Go mirror is `ZoneTrafficCounterStatus` with json tags
/// `zone_id`/`ingress_packets`/`ingress_bytes`/`egress_packets`/`egress_bytes`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct ZoneTrafficCounterStatus {
    #[serde(rename = "zone_id", default)]
    pub zone_id: u32,
    #[serde(rename = "ingress_packets", default)]
    pub ingress_packets: u64,
    #[serde(rename = "ingress_bytes", default)]
    pub ingress_bytes: u64,
    #[serde(rename = "egress_packets", default)]
    pub egress_packets: u64,
    #[serde(rename = "egress_bytes", default)]
    pub egress_bytes: u64,
}

/// #3651: one per-zone flood-EVENT row inside the `ProcessStatus`-level
/// `zone_flood_counters` sparse block — the sibling of
/// [`ZoneTrafficCounterStatus`] for the other dead per-zone counter family.
/// `zone_id` is the stable name-hash zone id (`StableZoneID`, matching
/// `ZoneSnapshot.id`); the three counts are cumulative screen DROPS attributed
/// to that zone for the `syn-flood`, `icmp-flood`, and `udp-flood` checks,
/// since helper start (or the last `clear_flood_counters` IPC). The Go mirror
/// is `ZoneFloodCounterStatus` with json tags
/// `zone_id`/`syn_flood_events`/`icmp_flood_events`/`udp_flood_events`, which
/// `syncBPFCountersLocked` maps onto `dataplane.FloodState`
/// `SynCount`/`ICMPCount`/`UDPCount`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct ZoneFloodCounterStatus {
    #[serde(rename = "zone_id", default)]
    pub zone_id: u32,
    #[serde(rename = "syn_flood_events", default)]
    pub syn_flood_events: u64,
    #[serde(rename = "icmp_flood_events", default)]
    pub icmp_flood_events: u64,
    #[serde(rename = "udp_flood_events", default)]
    pub udp_flood_events: u64,
}

/// Maximum accepted size, in bytes, of a single newline-delimited
/// control-socket request body before it is decoded (#2523).
///
/// The control socket reads one JSON request per connection via a
/// bounded `read_until`. Without a cap, a malformed or compromised local
/// caller can stream a very large unterminated line and force the helper
/// to grow its read buffer unbounded (bounded in time only by the 5 s
/// read timeout, not in allocation). The accept loop reads the whole body
/// into memory before any schema validation can run, so the cap must be
/// enforced at the read, not at decode.
///
/// Sizing (#2744): the largest legitimate request is `apply_snapshot`,
/// which carries the entire compiled config (every zone, policy,
/// address-book entry, NAT rule, filter, route, etc.). A hand-authored
/// production config serializes to a few MB of JSON, but the DOMINANT
/// scaling dimension is NOT policy count — it is dynamic-feed-backed
/// address books: `AddressBookSnapshot.prefixes_v4/v6` carry feed
/// prefixes inline as CIDR text (see `buildAddressBookTableWithFeeds`,
/// `pkg/dataplane/userspace/policies.go`), and feeds are bounded only by
/// a per-line scanner cap, not a total-entry cap.
///
/// The original #2523 ceiling was 16 MiB, sized off the policy/NAT/route
/// dimension. A large threat-intel feed (hundreds of thousands of CIDRs;
/// an IPv6 CIDR serializes to ~45 B of JSON each, so ~500K prefixes ≈
/// 20+ MiB) can push a *legitimate* `apply_snapshot` past 16 MiB and be
/// rejected at the control socket — fail-closed, but it silently drops a
/// committed config on the floor. #2744 raises the ceiling to 64 MiB,
/// sized to the feed dimension: 64 MiB / ~45 B per IPv6 CIDR ≈ 1.4M
/// prefixes, comfortably above realistic large-feed deployments while
/// still bounding a single request's read allocation to a fixed ceiling.
/// A request larger than this is rejected before allocating its body,
/// keeping the daemon alive (fail-closed: stale config retained, one log
/// line, no crash).
///
/// LOCKSTEP: this MUST equal the Go sender's pre-flight ceiling
/// `MaxControlRequestBytes` in `pkg/dataplane/userspace/process.go`. A
/// sender that emits a request larger than the receiver's cap still gets
/// rejected at the read, so the two caps must move together. The Go side
/// pins the relationship in `TestControlRequestCapLockstepWithRust`.
pub(crate) const MAX_CONTROL_REQUEST_BYTES: usize = 64 * 1024 * 1024;
/// Maximum serialized control response body, matching Go's
/// `MaxControlResponseBytes` in `pkg/dataplane/userspace/socket_trust_9003.go`.
/// Keep this in lockstep with `MAX_CONTROL_REQUEST_BYTES`; fib_dump is capped
/// before serialization so the Go bounded reader receives a complete refusal
/// rather than a truncated JSON document.
pub(crate) const MAX_CONTROL_RESPONSE_BYTES: usize = MAX_CONTROL_REQUEST_BYTES;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ControlRequest {
    #[serde(rename = "type")]
    pub request_type: String,
    /// #11285: monotonic publication version for the lightweight scheduler
    /// lease heartbeat. Older helpers ignore the added wire field.
    #[serde(default)]
    pub version: u64,
    #[serde(rename = "suppress_status", default)]
    pub suppress_status: bool,
    /// #19470: when `true`, the final control-response status projection
    /// consumes and acknowledges each worker's published
    /// `sojourn_window_peak_ns` sequence. Defaults to `false` (and is omitted
    /// on the wire when false) so internal `project_status()` calls,
    /// `write_state()`, `SuppressStatus: true` probes, non-status RPCs, and
    /// older control planes remain pure peek-only.
    #[serde(
        rename = "consume_cos_sojourn_window",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub consume_cos_sojourn_window: bool,
    #[serde(default)]
    pub snapshot: Option<ConfigSnapshot>,
    #[serde(default)]
    pub forwarding: Option<ForwardingControlRequest>,
    #[serde(rename = "ha_state", default)]
    pub ha_state: Option<HAStateUpdateRequest>,
    #[serde(default)]
    pub queue: Option<QueueControlRequest>,
    #[serde(default)]
    pub binding: Option<BindingControlRequest>,
    #[serde(default)]
    pub packet: Option<InjectPacketRequest>,
    #[serde(rename = "session_sync", default)]
    pub session_sync: Option<SessionSyncRequest>,
    /// #10512: pre-publication policy invalidation discovery. The helper
    /// enumerates its frozen session authority; Go performs the subsequent
    /// identity-conditional deletes after the new snapshot is live.
    #[serde(rename = "session_policy_list", default)]
    pub session_policy_list: Option<SessionPolicyListRequest>,
    #[serde(rename = "session_deltas", default)]
    pub session_deltas: Option<SessionDeltaDrainRequest>,
    #[serde(rename = "session_export", default)]
    pub session_export: Option<SessionExportRequest>,
    /// #7919: the 5-tuple to report per-worker counters for (`session_counters`
    /// verb). Absent for every other verb — an ADDED field, never a
    /// redefinition of one, so an old helper ignores it and an old control
    /// plane never sends it.
    #[serde(rename = "session_counter_query", default)]
    pub session_counter_query: Option<SessionCounterQueryRequest>,
    /// Helper-evaluated cumulative loss since the wait's original baseline.
    #[serde(rename = "session_delta_loss_probe", default)]
    pub session_delta_loss_probe: Option<SessionDeltaLossProbeRequest>,
    /// #8121: idle persistent-NAT leases to install (the `import_idle_leases`
    /// verb). Absent for every other verb.
    #[serde(rename = "idle_leases", default, skip_serializing_if = "Vec::is_empty")]
    pub idle_leases: Vec<IdleLeaseWire>,
    /// #16589: paging window for `export_idle_leases` /
    /// `export_persistent_lease_display`. Absent (or `paged=false`) from
    /// an old caller means the pre-#16589 single-shot answer; a v71
    /// caller always sends it with `paged=true` and the helper then
    /// never returns more than one sub-cap page.
    #[serde(rename = "lease_export", default)]
    pub lease_export: Option<LeaseExportRequest>,
    /// True only when the Go manager has durably validated the origin's
    /// persistent-NAT clear generation for this import batch.
    #[serde(rename = "clear_generation_validated", default)]
    pub clear_generation_validated: bool,
    #[serde(default)]
    pub neighbors: Option<Vec<NeighborSnapshot>>,
    #[serde(rename = "neighbor_generation", default)]
    pub neighbor_generation: u64,
    #[serde(rename = "neighbor_replace", default)]
    pub neighbor_replace: bool,
    /// #18621: peer-synced unicast neighbors for standby RETH prefixes, carried
    /// by the `sync_standby_neighbors` verb. Additive omitempty so all other
    /// requests stay byte-identical.
    #[serde(
        rename = "standby_neighbors",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub standby_neighbors: Vec<NeighborSnapshot>,
    /// #18621: authoritative list of standby RG IDs covered by
    /// `standby_neighbors` (allowing an empty set to clear stale peer hints on
    /// those RGs without touching other RGs).
    #[serde(
        rename = "standby_neighbor_rg_ids",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub standby_neighbor_rg_ids: Vec<i32>,
    /// #20857: optional per-RG remaining freshness budget in milliseconds for
    /// `sync_standby_neighbors` cache replays, positional with
    /// `standby_neighbor_rg_ids`. Empty/omitted denotes a fresh peer
    /// observation (full `PEER_SYNCED_NEIGHBOR_MAX_AGE_NS` = 90 s); non-empty
    /// clamps each RG's expiry to its remaining validity so replay never
    /// grants a second 90 s window.
    #[serde(
        rename = "standby_neighbor_rg_ttl_ms",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub standby_neighbor_rg_ttl_ms: Vec<u64>,
    #[serde(default)]
    pub fabrics: Option<Vec<FabricSnapshot>>,
    /// #19582: RFC 6887 PCP dataplane pinning control requests (additive).
    #[serde(rename = "pcp_pin", default, skip_serializing_if = "Option::is_none")]
    pub pcp_pin: Option<PcpPinControlRequest>,
    #[serde(rename = "pcp_unpin", default, skip_serializing_if = "Option::is_none")]
    pub pcp_unpin: Option<PcpUnpinControlRequest>,
    #[serde(
        rename = "pcp_sync_import",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub pcp_sync_import: Vec<PcpSyncWire>,
    /// #19580: Maglev L4 load-balancer program synced via `sync_lb`.
    #[serde(rename = "lb_sync", default, skip_serializing_if = "Option::is_none")]
    pub lb_sync: Option<super::LbSyncRequest>,
    /// #19808: pluggable PktIo backend/LAG/GSO/Tunnel-GRO config synced via `sync_pktio`.
    #[serde(
        rename = "pktio_sync",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pktio_sync: Option<super::PktIoSyncRequest>,
    /// #19808: raw L2 frame injection for mirrored LCP TAP control traffic (`pktio_inject_l2`).
    #[serde(
        rename = "pktio_inject_l2",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pktio_inject_l2: Option<super::PktIoInjectL2Request>,
    /// #19586: in-dataplane AF_XDP capture, stage-trace, and cycle-profiler control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observability: Option<ObservabilityControlRequest>,
    /// #19579: intent-based weighted forwarding groups program installation.
    #[serde(
        rename = "forwarding_groups_install",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub forwarding_groups_install: Option<ForwardingGroupsInstallRequest>,
    /// #19579: BGP/BMP per-destination eligibility table update.
    #[serde(
        rename = "forwarding_groups_elig",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub forwarding_groups_elig: Option<ForwardingGroupsEligRequest>,
    /// #19584: GeoIP prefix tables carried by the `update_geoip` control verb
    /// for atomic lock-free `ArcSwap` replacement without dropping packets or
    /// resetting sessions.
    #[serde(rename = "geoip", default, skip_serializing_if = "Option::is_none")]
    pub geoip: Option<GeoIPTableSnapshot>,
    /// #19578: native Tailscale dataplane control payload (`tailscale_*` verbs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale: Option<TailscaleControlRequest>,
    /// #19575: optional bridge-domain filter for `bridge_mac_table` / `clear_bridge_mac_table` /
    /// `bridge_domains` operational verbs.
    #[serde(
        rename = "bridge_domain",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub bridge_domain: Option<String>,
    /// #19581: CGNAT PBA HA block lease sync (paged) and attribution log drain cap.
    #[serde(
        rename = "pba_sync_import",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub pba_sync_import: Vec<PbaBlockSyncWire>,
    #[serde(
        rename = "pba_sync_cursor",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub pba_sync_cursor: u32,
    #[serde(
        rename = "pba_sync_limit",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub pba_sync_limit: u32,
    #[serde(
        rename = "pba_sync_snapshot_begin",
        default,
        skip_serializing_if = "is_false"
    )]
    pub pba_sync_snapshot_begin: bool,
    #[serde(
        rename = "pba_sync_snapshot_end",
        default,
        skip_serializing_if = "is_false"
    )]
    pub pba_sync_snapshot_end: bool,
    #[serde(
        rename = "nat_log_drain_max",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub nat_log_drain_max: u32,
    #[serde(
        rename = "nat_log_interim_cursor",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub nat_log_interim_cursor: u32,
    #[serde(
        rename = "nat_log_interim_limit",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub nat_log_interim_limit: u32,
    /// #19576: dynamic EVPN domain state pushed by `sync_evpn_fdb`.
    #[serde(
        rename = "evpn_domains",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub evpn_domains: Vec<super::vxlan::EvpnDomainSyncSnapshot>,
    /// #19809: optional entry cap for `export_local_fdb` (0 uses default bounded cap).
    #[serde(
        rename = "evpn_local_fdb_limit",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub evpn_local_fdb_limit: u32,
    /// #19810: dynamic kernel AF_MPLS label routes pushed by `sync_mpls_routes`.
    #[serde(
        rename = "mpls_routes",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub mpls_routes: Vec<super::mpls::MplsLabelRouteSnapshot>,
    /// #20724: peer-synced RFC 2890 GRE TX sequence watermarks pushed by
    /// `import_gre_tx_seqs`. Additive omitempty so all other requests stay
    /// byte-identical and pre-#20724 helpers ignore it.
    #[serde(
        rename = "gre_tx_seqs",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub gre_tx_seqs: Vec<GreTxSeqWire>,
}

/// A wait-start loss baseline bound to one helper instance and status epoch.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SessionDeltaLossBaseline {
    pub pid: i32,
    pub started_at: DateTime<Utc>,
    pub helper_status_measurement_sequence: u64,
    pub event_stream_session_delta_lost_open: u64,
    pub event_stream_session_delta_lost_close: u64,
    pub event_stream_session_delta_lost_update: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SessionDeltaLossProbeRequest {
    #[serde(default)]
    pub baseline: Option<SessionDeltaLossBaseline>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SessionDeltaLossProbeResponse {
    pub valid: bool,
    pub pid: i32,
    pub started_at: DateTime<Utc>,
    pub helper_status_measurement_sequence: u64,
    pub event_stream_session_delta_lost_open: u64,
    pub event_stream_session_delta_lost_close: u64,
    pub event_stream_session_delta_lost_update: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lost_since: Option<u64>,
}

/// One resolved next-hop leg in a read-only helper FIB dump (#11370).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FibNextHopWire {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub next_hop: String,
    #[serde(default)]
    pub ifindex: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default)]
    pub tunnel_endpoint_id: u16,
    #[serde(default)]
    pub weight: u32,
}

/// One row from the userspace helper's installed forwarding tables (#11370).
///
/// `kind` distinguishes ordinary routes, connected prefixes, and the
/// priority-ordered next-table rules that precede table-local LPM lookup.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FibRouteWire {
    #[serde(default)]
    pub table: String,
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_hops: Vec<FibNextHopWire>,
    #[serde(default)]
    pub discard: bool,
    #[serde(default)]
    pub reject: bool,
    #[serde(default)]
    pub cluster_terminal: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub next_table: String,
    #[serde(default)]
    pub rule_priority: u32,
    #[serde(default)]
    pub preference: i32,
    #[serde(default)]
    pub mtu: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SlowPathStatus {
    #[serde(default)]
    pub active: bool,
    /// #2471: active but the live TUN MTU is below the configured MTU because
    /// the MTU-programming ioctl failed. Jumbo reinjection is refused.
    #[serde(rename = "degraded", default)]
    pub degraded: bool,
    /// #2471: the live TUN MTU (1500 fallback when programming failed).
    #[serde(rename = "live_mtu", default)]
    pub live_mtu: i32,
    #[serde(rename = "device_name", default)]
    pub device_name: String,
    #[serde(default)]
    pub mode: String,
    #[serde(rename = "last_error", default)]
    pub last_error: String,
    #[serde(rename = "queued_packets", default)]
    pub queued_packets: u64,
    #[serde(rename = "injected_packets", default)]
    pub injected_packets: u64,
    #[serde(rename = "injected_bytes", default)]
    pub injected_bytes: u64,
    #[serde(rename = "dropped_packets", default)]
    pub dropped_packets: u64,
    #[serde(rename = "dropped_bytes", default)]
    pub dropped_bytes: u64,
    #[serde(rename = "rate_limited_packets", default)]
    pub rate_limited_packets: u64,
    #[serde(rename = "queue_full_packets", default)]
    pub queue_full_packets: u64,
    #[serde(rename = "write_errors", default)]
    pub write_errors: u64,
    /// #2471: frames refused at enqueue because they exceed the live TUN MTU.
    #[serde(rename = "mtu_dropped_packets", default)]
    pub mtu_dropped_packets: u64,
}

impl From<crate::slowpath::SlowPathStatus> for SlowPathStatus {
    fn from(value: crate::slowpath::SlowPathStatus) -> Self {
        Self {
            active: value.active,
            degraded: value.degraded,
            live_mtu: value.live_mtu,
            device_name: value.device_name,
            mode: value.mode,
            last_error: value.last_error,
            queued_packets: value.queued_packets,
            injected_packets: value.injected_packets,
            injected_bytes: value.injected_bytes,
            dropped_packets: value.dropped_packets,
            dropped_bytes: value.dropped_bytes,
            rate_limited_packets: value.rate_limited_packets,
            queue_full_packets: value.queue_full_packets,
            write_errors: value.write_errors,
            mtu_dropped_packets: value.mtu_dropped_packets,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct S5ReinjectProvenance {
    #[serde(default)]
    pub request_id: u64,
    #[serde(default)]
    pub permit_epoch: u64,
    #[serde(default)]
    pub queue_epoch: u64,
    #[serde(default)]
    pub queue_number: u16,
    #[serde(default)]
    pub family: u8,
    #[serde(default)]
    pub hook: u8,
    #[serde(default)]
    pub owned_ifindex: u32,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub stn: String,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub bytes_written: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frame_digest: Vec<u8>,
    #[serde(default)]
    pub reason: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct S5ReinjectStatus {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub permit_epoch: u64,
    #[serde(default)]
    pub permit_state: String,
    #[serde(default)]
    pub live_descriptors: usize,
    #[serde(default)]
    pub oldest_unacked_ms: u64,
    #[serde(default)]
    pub completed_written: u64,
    #[serde(default)]
    pub reinjected: u64,
    #[serde(default)]
    pub completed_stale: u64,
    #[serde(default)]
    pub completed_cancelled: u64,
    #[serde(default)]
    pub completed_refused: u64,
    #[serde(default)]
    pub completed_permitted: u64,
    #[serde(default)]
    pub completed_fenced: u64,
    #[serde(default)]
    pub completed_denied: u64,
    #[serde(default)]
    pub completed_uncertain: u64,
    #[serde(default)]
    pub adjudicated_admitted: u64,
    #[serde(default)]
    pub adjudicated_refused: u64,
    #[serde(default)]
    pub delegated_admitted: u64,
    #[serde(default)]
    pub delegated_refused: u64,
    #[serde(default)]
    pub purged_queued: u64,
    #[serde(default)]
    pub purged_unacked: u64,
    #[serde(default)]
    pub epoch_rejects: u64,
    #[serde(default)]
    pub dry_run_admitted: u64,
    #[serde(default)]
    pub dry_run_refused: u64,
    #[serde(default)]
    pub non_dry_run_refused: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<S5ReinjectProvenance>,
    /// No downstream product-owned witness exists after the TUN write yet;
    /// never alias completed_written/reinjected into delivered.
    #[serde(default)]
    pub delivered_available: bool,
    #[serde(default)]
    pub delivered: u64,
}

impl From<crate::slowpath_reinject_9506::ReinjectStatusSnapshot> for S5ReinjectStatus {
    fn from(value: crate::slowpath_reinject_9506::ReinjectStatusSnapshot) -> Self {
        let stats = value.stats;
        Self {
            run_id: value.run_id,
            generation: value.generation,
            permit_epoch: value.permit_epoch,
            permit_state: if value.permit_open { "OPEN" } else { "CLOSED" }.to_string(),
            live_descriptors: stats.live_descriptors,
            oldest_unacked_ms: stats.oldest_unacked_ms,
            completed_written: stats.completed_written,
            reinjected: stats.completed_written,
            completed_stale: stats.completed_stale,
            completed_cancelled: stats.completed_cancelled,
            completed_refused: stats.completed_refused,
            completed_permitted: stats.completed_permitted,
            completed_fenced: stats.completed_fenced,
            completed_denied: stats.completed_denied,
            completed_uncertain: stats.completed_uncertain,
            adjudicated_admitted: stats.adjudicated_admitted,
            adjudicated_refused: stats.adjudicated_refused,
            delegated_admitted: stats.delegated_admitted,
            delegated_refused: stats.delegated_refused,
            purged_queued: stats.purged_queued,
            purged_unacked: stats.purged_unacked,
            epoch_rejects: stats.epoch_rejects,
            dry_run_admitted: stats.dry_run_admitted,
            dry_run_refused: stats.dry_run_refused,
            non_dry_run_refused: stats.non_dry_run_refused,
            provenance: value
                .provenance
                .into_iter()
                .map(|row| S5ReinjectProvenance {
                    request_id: row.request_id,
                    permit_epoch: row.permit_epoch,
                    queue_epoch: row.queue_epoch,
                    queue_number: row.queue_number,
                    family: row.family,
                    hook: row.hook,
                    owned_ifindex: row.owned_ifindex,
                    owner: row.owner,
                    stn: row.stn,
                    outcome: row.outcome,
                    bytes_written: row.bytes_written,
                    frame_digest: row.frame_digest.to_vec(),
                    reason: row.reason,
                })
                .collect(),
            delivered_available: value.delivered_available,
            delivered: value.delivered,
        }
    }
}

/// #1434: one WG PEER's telemetry row inside a `WgTunnelStatus`. The
/// Go mirror is `WgPeerStatus` in `pkg/dataplane/userspace/protocol.go`
/// — keep json tags identical on both sides. Fields are serde-defaulted
/// for mixed-version compat.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct WgPeerStatus {
    /// Peer static public key, 64-char lowercase hex (same rendering as
    /// the config-side `wg_peer_pubkey_hex`). Public by definition.
    /// NOTE: `wg show` renders base64; xpf surfaces are uniformly hex.
    #[serde(rename = "peer_pubkey_hex", default)]
    pub peer_pubkey_hex: String,
    /// Configured-or-learned peer endpoint (empty for a responder-only
    /// peer with no learned endpoint yet).
    #[serde(rename = "peer_endpoint", default)]
    pub peer_endpoint: String,
    /// Whether this peer currently holds a CONFIRMED (egress-usable)
    /// transport session.
    #[serde(rename = "session_confirmed", default)]
    pub session_confirmed: bool,
}

/// #1865: one WG tunnel's telemetry row inside `ProcessStatus`.
/// Counter semantics, lifetime, and the reserved-reason list live in
/// `afxdp/wg/counters.rs` (the single source of truth this mirrors);
/// the Go mirror is `WgTunnelStatus` in
/// `pkg/dataplane/userspace/protocol.go` — keep json tags identical
/// on BOTH sides (feedback_wire_protocol_both_sides). All fields are
/// serde-defaulted; rows are additive for mixed-version compat.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct WgTunnelStatus {
    /// Tunnel interface name (e.g. "wg0") — the PRIMARY key and the
    /// only Prometheus label. Falls back to `wg-endpoint-<id>` when
    /// the ifindex has no resolved name (a row is never dropped).
    #[serde(default)]
    pub tunnel: String,
    /// Positional endpoint id — informational cross-ref ONLY (#1873:
    /// renumbers when tunnels are added/removed; never a join key).
    #[serde(rename = "tunnel_endpoint_id", default)]
    pub tunnel_endpoint_id: u16,
    #[serde(rename = "listen_port", default)]
    pub listen_port: u16,
    /// Our LOCAL static public key, 64-char lowercase hex (#1434
    /// Increment 1). This is the key an operator must hand to the peer
    /// to configure us — derived once from the local private key at
    /// engine construction (`WgEngine::local_public_key`). Travels as a
    /// hex STRING (never a `Vec<u8>`, to avoid the Go↔Rust base64 wire
    /// trap, MEMORY #1961); operator surfaces re-render it as
    /// WireGuard-canonical base64. `#[serde(default)]` keeps a pre-#1434
    /// payload (key absent) decoding to "".
    #[serde(rename = "local_pubkey_hex", default)]
    pub local_pubkey_hex: String,
    /// Per-peer rows (#1434 multi-peer). Replaces the scalar
    /// peer_pubkey_hex / peer_endpoint / session_confirmed fields with
    /// one row per configured peer. The COUNTERS below remain
    /// tunnel-level (per-engine), as they were pre-#1434.
    #[serde(rename = "peers", default)]
    pub peers: Vec<WgPeerStatus>,
    /// Wall-clock epoch seconds of the most recent handshake
    /// completion (either role). 0 = never (epoch 0 is unreachable, so
    /// the sentinel is unambiguous without Option plumbing). Converted
    /// from the engine's monotonic stamp at snapshot time; an NTP step
    /// skews the display, never the stored stamp.
    #[serde(rename = "last_handshake_unix_secs", default)]
    pub last_handshake_unix_secs: u64,
    // --- handshake counters ---
    #[serde(rename = "hs_initiations_created", default)]
    pub hs_initiations_created: u64,
    #[serde(rename = "hs_initiation_build_failures", default)]
    pub hs_initiation_build_failures: u64,
    #[serde(rename = "hs_responses_created", default)]
    pub hs_responses_created: u64,
    #[serde(rename = "hs_completions_initiator", default)]
    pub hs_completions_initiator: u64,
    #[serde(rename = "hs_rx_drops_mac1_mismatch", default)]
    pub hs_rx_drops_mac1_mismatch: u64,
    #[serde(rename = "hs_rx_drops_malformed", default)]
    pub hs_rx_drops_malformed: u64,
    #[serde(rename = "hs_rx_drops_crypto", default)]
    pub hs_rx_drops_crypto: u64,
    #[serde(rename = "hs_rx_drops_unknown_peer", default)]
    pub hs_rx_drops_unknown_peer: u64,
    #[serde(rename = "hs_rx_drops_stale_response", default)]
    pub hs_rx_drops_stale_response: u64,
    #[serde(rename = "hs_rx_drops_index_exhausted", default)]
    pub hs_rx_drops_index_exhausted: u64,
    /// #4092 responder handshake anti-replay rejects (TAI64N `<=`
    /// greatest accepted from the peer). Distinct from the transport
    /// `decap_drops_replay` counter.
    #[serde(rename = "hs_rx_drops_replayed_init", default)]
    pub hs_rx_drops_replayed_init: u64,
    #[serde(rename = "hs_rx_cookie_unsupported", default)]
    pub hs_rx_cookie_unsupported: u64,
    /// #4094 PR-B initiator-side cookie-replies successfully consumed
    /// (decrypted + stored, arming a valid MAC2 on the next initiation).
    #[serde(rename = "hs_rx_cookie_consumed", default)]
    pub hs_rx_cookie_consumed: u64,
    /// #4094/#9908 responder cookie-reply / MAC2 under-load accounting:
    /// cookie replies emitted, missing/bad-MAC2 initiations challenged,
    /// valid-MAC2 initiations admitted, valid-MAC2 admissions refused by
    /// the per-source pre-Noise bucket, and cookie replies suppressed by
    /// the per-window emission budget.
    #[serde(rename = "hs_cookie_replies_sent", default)]
    pub hs_cookie_replies_sent: u64,
    #[serde(rename = "hs_rx_under_load_no_mac2", default)]
    pub hs_rx_under_load_no_mac2: u64,
    #[serde(rename = "hs_rx_under_load_mac2_ok", default)]
    pub hs_rx_under_load_mac2_ok: u64,
    /// #9908 responder pre-Noise admission drops: valid-MAC2
    /// initiations refused by the per-source bucket under load.
    #[serde(rename = "hs_rx_under_load_admission_drops", default)]
    pub hs_rx_under_load_admission_drops: u64,
    #[serde(rename = "hs_cookie_reply_budget_drops", default)]
    pub hs_cookie_reply_budget_drops: u64,
    #[serde(rename = "rx_unknown_type", default)]
    pub rx_unknown_type: u64,
    #[serde(rename = "hs_send_errors", default)]
    pub hs_send_errors: u64,
    #[serde(rename = "hs_requests_armed", default)]
    pub hs_requests_armed: u64,
    /// #14373: peers refused at engine reconcile for a degenerate
    /// (all-zero / repeated-byte / small-order) public key.
    #[serde(rename = "hs_refused_degenerate_key", default)]
    pub hs_refused_degenerate_key: u64,
    // --- transport decap ---
    #[serde(rename = "decap_packets", default)]
    pub decap_packets: u64,
    #[serde(rename = "decap_bytes", default)]
    pub decap_bytes: u64,
    #[serde(rename = "decap_keepalives", default)]
    pub decap_keepalives: u64,
    #[serde(rename = "decap_drops_malformed_header", default)]
    pub decap_drops_malformed_header: u64,
    #[serde(rename = "decap_drops_unknown_session", default)]
    pub decap_drops_unknown_session: u64,
    #[serde(rename = "decap_drops_counter_ceiling", default)]
    pub decap_drops_counter_ceiling: u64,
    #[serde(rename = "decap_drops_crypto", default)]
    pub decap_drops_crypto: u64,
    #[serde(rename = "decap_drops_replay", default)]
    pub decap_drops_replay: u64,
    #[serde(rename = "decap_drops_allowed_ips", default)]
    pub decap_drops_allowed_ips: u64,
    #[serde(rename = "decap_drops_malformed_inner", default)]
    pub decap_drops_malformed_inner: u64,
    #[serde(rename = "decap_drops_buffer", default)]
    pub decap_drops_buffer: u64,
    /// #9521: see `WgCounters::rx_unsteered_transport_drops`.
    #[serde(rename = "rx_unsteered_transport_drops", default)]
    pub rx_unsteered_transport_drops: u64,
    /// #9594/#10527: see `WgCounters::rx_degraded_transit_drops`; this includes
    /// transit refused on covered degraded and uncovered shim ingresses.
    #[serde(rename = "rx_degraded_transit_drops", default)]
    pub rx_degraded_transit_drops: u64,
    // --- transport encap ---
    #[serde(rename = "encap_packets", default)]
    pub encap_packets: u64,
    #[serde(rename = "encap_bytes", default)]
    pub encap_bytes: u64,
    #[serde(rename = "encap_drops_no_session", default)]
    pub encap_drops_no_session: u64,
    #[serde(rename = "encap_drops_unconfirmed", default)]
    pub encap_drops_unconfirmed: u64,
    #[serde(rename = "encap_drops_rekey_required", default)]
    pub encap_drops_rekey_required: u64,
    #[serde(rename = "encap_drops_other", default)]
    pub encap_drops_other: u64,
    #[serde(rename = "encap_mtu_drops", default)]
    pub encap_mtu_drops: u64,
    #[serde(rename = "transport_send_errors", default)]
    pub transport_send_errors: u64,
    #[serde(rename = "tun_write_errors", default)]
    pub tun_write_errors: u64,
    #[serde(rename = "tun_rx_drops_no_endpoint", default)]
    pub tun_rx_drops_no_endpoint: u64,
    // --- #1888 S5 timers ---
    #[serde(rename = "encap_drops_expired", default)]
    pub encap_drops_expired: u64,
    #[serde(rename = "decap_drops_expired", default)]
    pub decap_drops_expired: u64,
    #[serde(rename = "sessions_expired", default)]
    pub sessions_expired: u64,
    #[serde(rename = "rekeys_initiated_age", default)]
    pub rekeys_initiated_age: u64,
    #[serde(rename = "rekeys_initiated_dead_peer", default)]
    pub rekeys_initiated_dead_peer: u64,
    #[serde(rename = "rekeys_initiated_keepalive_no_session", default)]
    pub rekeys_initiated_keepalive_no_session: u64,
    #[serde(rename = "keepalives_tx_passive", default)]
    pub keepalives_tx_passive: u64,
    #[serde(rename = "keepalives_tx_persistent", default)]
    pub keepalives_tx_persistent: u64,
    #[serde(rename = "pending_aborted_attempt_window", default)]
    pub pending_aborted_attempt_window: u64,
    // --- endpoint resolver (#7158 counters, put on the wire by #7936) ---
    //
    // Present only for a tunnel with at least one DNS-hostname peer endpoint;
    // a literal-only tunnel starts no resolver and reports zeros, which is
    // indistinguishable from a resolver that has not run yet AND correct for
    // both — there is nothing to resolve either way.
    #[serde(rename = "endpoint_resolve_ok", default)]
    pub endpoint_resolve_ok: u64,
    #[serde(rename = "endpoint_resolve_fail", default)]
    pub endpoint_resolve_fail: u64,
    /// The name resolved, but to no address of the family this interface's
    /// single UDP socket can send from. THE counter this row exists for: it is
    /// a configuration error that otherwise presents as a peer that simply
    /// never initiates, which is indistinguishable from a dozen other causes.
    #[serde(rename = "endpoint_family_mismatch", default)]
    pub endpoint_family_mismatch: u64,
    #[serde(rename = "endpoint_changed", default)]
    pub endpoint_changed: u64,
    /// Most recent resolver failure text. Carried as a STRING because it is the
    /// half a counter cannot express: `endpoint_family_mismatch` says how often,
    /// and this says which name and which family — and only the pair makes the
    /// condition actionable. It has no Prometheus home (a label of unbounded
    /// cardinality would be worse than useless), so it is rendered on the
    /// `show security wireguard detail` line instead.
    #[serde(rename = "endpoint_last_error", default)]
    pub endpoint_last_error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ControlResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// #16133: additive structured code beside `error` (empty on success
    /// and on refusals not yet converted; one prefix site per change).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error_code: String,
    /// #16133: retry classification for `error_code` (`retry_debt` for the
    /// post-teardown site converted here). Empty when no code is carried.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error_retry_class: String,
    /// #7919: one row per worker for the `session_counters` verb. Empty for
    /// every other verb, and empty from a helper that does not implement it —
    /// the Go caller distinguishes those by the `unknown request type` error,
    /// never by emptiness, because an unimplemented verb and a genuinely empty
    /// answer must not read alike.
    #[serde(
        rename = "session_counters",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub session_counters: Vec<SessionCounterRowWire>,
    pub status: Option<ProcessStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_delta_loss_probe: Option<SessionDeltaLossProbeResponse>,
    #[serde(
        rename = "session_policy_matches",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub session_policy_matches: Vec<SessionPolicyMatch>,
    #[serde(rename = "session_policy_complete", default)]
    pub session_policy_complete: bool,
    #[serde(rename = "session_policy_continuation", default)]
    pub session_policy_continuation: String,
    #[serde(
        rename = "session_policy_per_worker_errors",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub session_policy_per_worker_errors: Vec<String>,
    #[serde(
        rename = "session_deltas",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub session_deltas: Vec<SessionDeltaInfo>,
    /// #9344/#9856: `true` when an export answer is capped by `max` and
    /// the helper still holds entries from the same tokenized window.
    #[serde(rename = "session_export_more", default)]
    pub session_export_more: bool,
    /// #18752: `abandon_owner_rg_export` answer — `true` only when the named
    /// window was still open and is now closed. `false` means nothing
    /// matched (the window had already closed, belonged to another client,
    /// or another helper incarnation), which is routine on every re-drive
    /// after a page-1 BUSY.
    #[serde(
        rename = "session_export_abandoned",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub session_export_abandoned: bool,
    /// #9856: terminal completeness metadata for the active export window.
    /// These are emitted on every control response; non-export verbs carry
    /// zero values.
    #[serde(rename = "session_export_dropped", default)]
    pub session_export_dropped: u64,
    #[serde(rename = "session_export_incarnation", default)]
    pub session_export_incarnation: u64,
    #[serde(rename = "session_export_seq", default)]
    pub session_export_seq: u64,
    /// #8121: the `export_idle_leases` result.
    #[serde(rename = "idle_leases", default, skip_serializing_if = "Vec::is_empty")]
    pub idle_leases: Vec<IdleLeaseWire>,
    /// #8615: the `export_persistent_lease_display` result — the SHOW-table
    /// population, which unlike `idle_leases` includes bindings with LIVE flows.
    #[serde(
        rename = "display_leases",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub display_leases: Vec<DisplayLeaseWire>,
    /// #16589 / #19442: paging metadata for the two lease exports. `more=true`
    /// means at least one lease remains past this page; `continuation` is the
    /// opaque cursor (`"<kind>:<token>:<offset>"`) the caller echoes verbatim
    /// in the next request's `lease_export.cursor`. An old helper omits both;
    /// a v71 caller never sees that because the Go pager's
    /// MinProtocolPersistentNatLeasePaging gate refuses a pre-v71
    /// helper before the first lease request.
    #[serde(rename = "lease_export_more", default)]
    pub lease_export_more: bool,
    #[serde(rename = "lease_export_continuation", default)]
    pub lease_export_continuation: String,
    /// #10512: mirror-clear transaction metadata. Non-clear verbs carry zero
    /// values; additive serde defaults preserve rolling compatibility.
    #[serde(rename = "session_mirror_v4_count", default)]
    pub session_mirror_v4_count: u64,
    #[serde(rename = "session_mirror_v6_count", default)]
    pub session_mirror_v6_count: u64,
    #[serde(rename = "session_mirror_complete", default)]
    pub session_mirror_complete: bool,
    #[serde(rename = "session_mirror_fence_id", default)]
    pub session_mirror_fence_id: u64,
    #[serde(rename = "session_mirror_continuation", default)]
    pub session_mirror_continuation: String,
    /// #10512: per-match outcome vector for one `mirror_delete_policy_batch`
    /// micro-batch (plan §2.4), positional against the request's matches:
    /// `applied` | `stale_forward` | `partial_companion` | `refused_identity`.
    /// Valid only when `policy_delete_complete` is true.
    #[serde(rename = "policy_delete_outcomes", default)]
    pub policy_delete_outcomes: Vec<String>,
    #[serde(rename = "policy_delete_complete", default)]
    pub policy_delete_complete: bool,
    #[serde(
        rename = "policy_delete_errors",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub policy_delete_errors: Vec<String>,
    /// #10784: authoritative persistent-lease bindings revoked by clear.
    #[serde(rename = "persistent_nat_lease_count", default)]
    pub persistent_nat_lease_count: u64,
    /// #11370: current helper-side fast-path FIB rows.
    #[serde(rename = "fib_generation", default)]
    pub fib_generation: u32,
    #[serde(rename = "fib_routes", default, skip_serializing_if = "Vec::is_empty")]
    pub fib_routes: Vec<FibRouteWire>,
    /// #19582: RFC 6887 PCP dataplane pinning responses (additive).
    #[serde(
        rename = "pcp_pin_result",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pcp_pin_result: Option<PcpPinControlResponse>,
    #[serde(
        rename = "pcp_unpinned",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub pcp_unpinned: bool,
    #[serde(
        rename = "pcp_sync_leases",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub pcp_sync_leases: Vec<PcpSyncWire>,
    #[serde(
        rename = "pcp_sync_imported",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub pcp_sync_imported: u64,
    /// #19580: Maglev L4 load-balancer statistics returned by `lb_stats`.
    #[serde(rename = "lb_stats", default, skip_serializing_if = "Option::is_none")]
    pub lb_stats: Option<super::LbStatsWire>,
    /// #19808: pluggable PktIo runtime status and counters returned by `pktio_status` / `sync_pktio`.
    #[serde(
        rename = "pktio_status",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pktio_status: Option<super::PktIoStatusWire>,
    /// #19586: response payload for `observability_capture`, `observability_trace`,
    /// and `observability_profile` verbs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observability: Option<ObservabilityControlResponse>,
    /// #19579: intent-based forwarding group dataplane counters (`forwarding_groups_stats`).
    #[serde(
        rename = "forwarding_groups_stats",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub forwarding_groups_stats: Option<ForwardingGroupsStatsResponse>,
    /// #19578: native Tailscale dataplane status and punted control packets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale: Option<TailscaleControlResponse>,
    /// #19575: live MAC entries returned by `bridge_mac_table`.
    #[serde(rename = "bridge_macs", default, skip_serializing_if = "Vec::is_empty")]
    pub bridge_macs: Vec<super::l2::L2MacEntryStatus>,
    /// #19575: count of dynamic MAC entries removed by `clear_bridge_mac_table`.
    #[serde(
        rename = "cleared_bridge_macs",
        default,
        skip_serializing_if = "crate::protocol::u64_is_zero"
    )]
    pub cleared_bridge_macs: u64,
    /// #19575: operational bridge-domain summaries returned by `bridge_domains`.
    #[serde(
        rename = "bridge_domains",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub bridge_domains: Vec<super::l2::L2BridgeDomainStatus>,
    /// #19581: CGNAT PBA sync (paged), RFC 8158 attribution log drain, and consistency audit responses.
    #[serde(
        rename = "pba_sync_leases",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub pba_sync_leases: Vec<PbaBlockSyncWire>,
    #[serde(rename = "pba_sync_more", default, skip_serializing_if = "is_false")]
    pub pba_sync_more: bool,
    #[serde(
        rename = "pba_sync_next_cursor",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub pba_sync_next_cursor: u32,
    #[serde(
        rename = "pba_sync_imported",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub pba_sync_imported: u64,
    #[serde(
        rename = "nat_log_events",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub nat_log_events: Vec<NatLogEventWire>,
    #[serde(
        rename = "nat_log_emitted",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub nat_log_emitted: u64,
    #[serde(
        rename = "nat_log_dropped",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub nat_log_dropped: u64,
    #[serde(
        rename = "nat_log_interim_more",
        default,
        skip_serializing_if = "is_false"
    )]
    pub nat_log_interim_more: bool,
    #[serde(
        rename = "nat_log_interim_next_cursor",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub nat_log_interim_next_cursor: u32,
    #[serde(
        rename = "nat_consistency",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub nat_consistency: Option<NatConsistencyReportWire>,
    /// #19576: live VXLAN tunnel endpoints returned by `vxlan_vteps`.
    #[serde(rename = "vxlan_vteps", default, skip_serializing_if = "Vec::is_empty")]
    pub vxlan_vteps: Vec<super::vxlan::VxlanVtepStatus>,
    /// #19576: live EVPN database entries returned by `evpn_database`.
    #[serde(
        rename = "evpn_entries",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub evpn_entries: Vec<super::vxlan::EvpnDatabaseEntryStatus>,
    /// #19809: locally learned AF_XDP bridge MACs returned by `export_local_fdb`.
    #[serde(
        rename = "evpn_local_macs",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub evpn_local_macs: Vec<super::vxlan::EvpnLocalMacExportStatus>,
    /// #19809: true when `export_local_fdb` truncated its output at the requested cap.
    #[serde(
        rename = "evpn_local_macs_truncated",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub evpn_local_macs_truncated: bool,
    /// #20724: initialized RFC 2890 GRE TX sequence watermarks exported by
    /// `export_gre_tx_seqs` for HA peer replication.
    #[serde(rename = "gre_tx_seqs", default, skip_serializing_if = "Vec::is_empty")]
    pub gre_tx_seqs: Vec<GreTxSeqWire>,
    /// #20724: number of valid peer GRE TX sequence watermarks applied by
    /// `import_gre_tx_seqs`.
    #[serde(
        rename = "gre_tx_seqs_imported",
        default,
        skip_serializing_if = "crate::protocol::u64_is_zero"
    )]
    pub gre_tx_seqs_imported: u64,
}

/// #20724: one per-tunnel RFC 2890 GRE TX sequence high-water mark replicated
/// between HA peers and across helper restarts. Every emitted row represents
/// an initialized counter (`tx_seq == 0` denotes a live wrapped counter, never
/// an uninitialized standby).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct GreTxSeqWire {
    #[serde(default)]
    pub outer_family: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub key: u32,
    #[serde(default)]
    pub transport_table: String,
    #[serde(default)]
    pub tx_seq: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingControlRequest {
    #[serde(default)]
    pub armed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct HAStateUpdateRequest {
    #[serde(default)]
    pub groups: Vec<HAGroupStatus>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct QueueControlRequest {
    #[serde(rename = "queue_id")]
    pub queue_id: u32,
    #[serde(default)]
    pub registered: bool,
    #[serde(default)]
    pub armed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct BindingControlRequest {
    pub slot: u32,
    #[serde(default)]
    pub registered: bool,
    #[serde(default)]
    pub armed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct InjectPacketRequest {
    pub slot: u32,
    #[serde(rename = "packet_length", default)]
    pub packet_length: u32,
    #[serde(rename = "addr_family", default)]
    pub addr_family: u8,
    #[serde(default)]
    pub protocol: u8,
    #[serde(rename = "config_generation", default)]
    pub config_generation: u64,
    #[serde(rename = "fib_generation", default)]
    pub fib_generation: u32,
    #[serde(rename = "metadata_valid", default)]
    pub metadata_valid: bool,
    #[serde(rename = "destination_ip", default)]
    pub destination_ip: String,
    #[serde(rename = "emit_on_wire", default)]
    pub emit_on_wire: bool,
    #[serde(rename = "tuple_metadata_version", default)]
    pub tuple_metadata_version: i32,
    #[serde(rename = "source_ip", default)]
    pub source_ip: String,
    #[serde(rename = "source_port", default)]
    pub source_port: Option<u16>,
    #[serde(rename = "destination_port", default)]
    pub destination_port: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SessionSyncRequest {
    #[serde(default)]
    pub operation: String,
    /// Low-rate primary-side liveness refresh for this synced session.
    #[serde(rename = "primary_liveness", default, skip_serializing_if = "is_false")]
    pub primary_liveness: bool,

    /// #10512: helper process epoch and idempotency identity. Additive for
    /// rolling upgrades; tuple verbs reject an epoch older than the process.
    #[serde(rename = "helper_epoch", default)]
    pub helper_epoch: u64,
    #[serde(rename = "operation_id", default)]
    pub operation_id: String,
    #[serde(rename = "mutation_id", default)]
    pub mutation_id: String,
    #[serde(rename = "addr_family", default)]
    pub addr_family: u8,
    #[serde(default)]
    pub protocol: u8,
    #[serde(rename = "src_ip", default)]
    pub src_ip: String,
    #[serde(rename = "dst_ip", default)]
    pub dst_ip: String,
    #[serde(rename = "src_port", default)]
    pub src_port: u16,
    #[serde(rename = "dst_port", default)]
    pub dst_port: u16,
    /// Legacy zone-name field. New peers populate `ingress_zone_id`
    /// instead and may leave this empty; preserved for one-release
    /// peer-compat window.
    #[serde(rename = "ingress_zone", default)]
    pub ingress_zone: String,
    #[serde(rename = "egress_zone", default)]
    pub egress_zone: String,
    /// #919: zone IDs preferred over names. Receiving side prefers
    /// these when nonzero; falls back to name lookup via
    /// `zone_name_to_id` otherwise.
    #[serde(rename = "ingress_zone_id", default)]
    pub ingress_zone_id: u32,
    #[serde(rename = "egress_zone_id", default)]
    pub egress_zone_id: u32,
    /// #7095: the LOCAL ingress identity a peer-imported session should carry.
    ///
    /// The originating node could not send its own `ingress_ifindex` — an
    /// ifindex is node-local and would name a different NIC here, which is why
    /// #6928 imported 0 — so it sent a fold of the RETH-RELATIVE name both
    /// chassis agree on, and the Go side resolved that fold to THIS node's own
    /// numbers before building this request. They are therefore safe to store.
    ///
    /// `default` keeps an older daemon's request decoding to 0, which is the
    /// pre-#7095 behaviour: no ingress identity, zone approximation on display.
    #[serde(rename = "ingress_ifindex", default)]
    pub ingress_ifindex: i32,
    /// #7239 (#7160/#2387): the session's ROUTING DOMAIN as the SENDER stamped
    /// it at install, from the interface the flow actually arrived on.
    ///
    /// Preferred over deriving one from `ingress_ifindex` above, because that
    /// ifindex is resolved from the #7095 fold, and the fold is computed on the
    /// sender's SEND path against its CURRENT config — so an ifindex recycled
    /// onto a sibling between install and sync resolves to the sibling, and a
    /// derived domain files the session in the sibling's routing instance. A
    /// carried value cannot drift that way.
    ///
    /// 0 is NOT a sentinel here: it is the default routing instance, and it is
    /// also what a peer predating this field sends. The handler therefore
    /// prefers a NON-ZERO carried value and otherwise falls back to the
    /// derivation, which keeps the pre-#7239 behaviour — including #8116's
    /// unresolvable-domain refusal — for an old peer. The residual is a
    /// legitimately-default-instance session from a NEW peer during a recycle,
    /// which still derives; that is strictly narrower than deriving every
    /// session, and closing it needs a carried "domain is stated" bit rather
    /// than a magic value.
    #[serde(rename = "routing_domain", default)]
    pub routing_domain: u32,
    #[serde(rename = "ingress_vlan_id", default)]
    pub ingress_vlan_id: u16,
    #[serde(rename = "owner_rg_id", default)]
    pub owner_rg_id: i32,
    #[serde(rename = "egress_ifindex", default)]
    pub egress_ifindex: i32,
    #[serde(rename = "tx_ifindex", default)]
    pub tx_ifindex: i32,
    #[serde(rename = "tunnel_endpoint_id", default)]
    pub tunnel_endpoint_id: u16,
    #[serde(rename = "tx_vlan_id", default)]
    pub tx_vlan_id: u16,
    #[serde(rename = "next_hop", default)]
    pub next_hop: String,
    #[serde(rename = "neighbor_mac", default)]
    pub neighbor_mac: String,
    #[serde(rename = "src_mac", default)]
    pub src_mac: String,
    #[serde(rename = "nat_src_ip", default)]
    pub nat_src_ip: String,
    #[serde(rename = "nat_dst_ip", default)]
    pub nat_dst_ip: String,
    #[serde(rename = "nat_src_port", default)]
    pub nat_src_port: u16,
    #[serde(rename = "nat_dst_port", default)]
    pub nat_dst_port: u16,
    /// #12187: 0 unknown/legacy, 1 dynamic SNAT, 2 static SNAT.
    #[serde(rename = "source_nat_provenance", default)]
    pub source_nat_provenance: u8,
    /// #11064: ICMP query identity the active used to select a source-NAT
    /// rule. The valid bit preserves type/code `(0,0)`; when absent, the
    /// standby cannot narrow a typed application match from this request.
    #[serde(rename = "source_nat_icmp_valid", default)]
    pub source_nat_icmp_valid: bool,
    #[serde(rename = "source_nat_icmp_type", default)]
    pub source_nat_icmp_type: u8,
    #[serde(rename = "source_nat_icmp_code", default)]
    pub source_nat_icmp_code: u8,
    #[serde(rename = "fabric_ingress", default)]
    pub fabric_ingress: bool,
    #[serde(rename = "is_reverse", default)]
    pub is_reverse: bool,
    /// #18927: provenance bit set only on the additional forward-wire
    /// alias row; `serde(default)` preserves old-peer behavior.
    #[serde(rename = "forward_wire_alias_origin", default)]
    pub forward_wire_alias_origin: bool,
    /// #15176: this node's resolved logical NAT-scope ifindex for the
    /// imported session (Go resolves the cluster-stable fold to a local
    /// logical unit before building this request). 0 = no scope recorded
    /// (legacy peer / unfoldable / fabric): revalidation declines to
    /// revoke on scope grounds. Additive, rolling-upgrade safe.
    #[serde(rename = "nat_scope_ifindex", default)]
    pub nat_scope_ifindex: i32,
    /// #2785: the admitting policy's per-policy `then log` selection,
    /// carried so a session synced to this node logs the same RT_FLOW
    /// SESSION_CREATE/CLOSE records after failover. `serde(default)` =>
    /// false on an old peer that omits the field (no per-policy log),
    /// which is bit-identical to pre-#2785 behavior (rolling-upgrade safe).
    #[serde(rename = "log_session_init", default)]
    pub log_session_init: bool,
    #[serde(rename = "log_session_close", default)]
    pub log_session_close: bool,
    /// #2170 HA install generation. Mirrors the Go cluster apply layer's
    /// per-(sender,key) monotonic generation so the helper's in-memory
    /// SyncedSessionEntry can enforce the same guard (belt-and-suspenders
    /// for helper-originated deletes and the delayed-stale-install
    /// variant). `serde(default)` => 0 on an old peer that omits the field,
    /// which falls back to unconditional behavior (rolling-upgrade safe).
    #[serde(default)]
    pub generation: u64,
    /// #10512: one identity-conditional policy-delete micro-batch (plan §2.4:
    /// at most 64 matches, 128 gate keys). Each item is a READ match
    /// verbatim — forward tuple, captured reverse tuple, and both expected
    /// identities. Tuple routing domains are RAW (0 = default instance,
    /// stated) and family tags compact 4/6. Set only with operation
    /// `mirror_delete_policy_batch`; `None` for every other verb. Additive:
    /// an old helper rejects the unknown verb.
    #[serde(
        rename = "policy_matches",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub policy_matches: Option<Vec<SessionPolicyMatch>>,
    /// #3301: the admitting policy's ID (#3056 namespace), carried so a
    /// peer-PROMOTED session resolves the admitting policy on its live-session
    /// rows / RT_FLOW records instead of the `0` sentinel (which the Go side
    /// renders as the FIRST configured policy — a wrong attribution). The local
    /// helper stamps this in-process at install; this field carries it across
    /// the cross-node HA wire (#1961 both-sides discipline). `serde(default)`
    /// => 0 on an old peer that omits the field, which is the legitimate
    /// "unattributed / non-policy-forwarded" value, bit-identical to the
    /// pre-#3301 synced-session behavior (rolling-upgrade safe).
    #[serde(rename = "policy_id", default)]
    pub policy_id: u32,
    /// #3301: a 1-based handle to the admitting rule's per-rule hit counter
    /// (#3073 `PolicyState::hit_counter_by_idx`). Carried so a peer-promoted
    /// session increments the correct policy hit counter on EVERY forwarded
    /// packet after failover (the established fast path uses this idx) instead
    /// of leaving the rule uncounted until a local re-evaluation re-stamps it.
    /// HA requires identical config on both nodes, so the same policy snapshot
    /// resolves the same idx on the peer. `serde(default)` => 0 ("no per-rule
    /// counter") on an old peer, the pre-#3301 behavior (rolling-upgrade safe).
    #[serde(rename = "policy_counter_idx", default)]
    pub policy_counter_idx: u32,
    /// Stable admitting-rule identity. The receiver resolves this against its
    /// current policy snapshot; missing or unknown IDs remain unattributed.
    #[serde(rename = "policy_rule_id", default)]
    pub policy_rule_id: String,
    /// #3301: the admitting application term's per-application inactivity (idle)
    /// timeout in SECONDS (#3227). Carried so a peer-promoted short-timeout
    /// session ages out on the app's value rather than the global per-protocol
    /// timeout until a real-traffic refresh re-stamps it. The receiver converts
    /// seconds -> ns via `app_inactivity_timeout_ns`. `serde(default)` => 0 on
    /// an old peer, which maps to `None` (use the global timeout — pre-#3301
    /// behavior, rolling-upgrade safe).
    #[serde(rename = "inactivity_timeout", default)]
    pub inactivity_timeout: u32,
    /// #4565: the NAT64 translated pool SOURCE (dotted-quad IPv4 string). A
    /// non-empty value is the SIGNAL that this synced forward session is a NAT64
    /// cross-family translation: the receiver sets `nat.nat64`, rewrites the
    /// forward source to this v4 pool address, reconstructs the forward v4
    /// destination from the /96-embedded low 32 bits of the (v6) `dst_ip`, and
    /// rebuilds the RFC 6146 reverse (v4->v6) BIB — the original v6 src/dst are
    /// the synced forward `src_ip`/`dst_ip` themselves, so only this pool source
    /// (chosen by the active node's `allocate_source`, not embedded in the key)
    /// must ride the wire. Enables a peer-PROMOTED NAT64 session to reverse-
    /// translate its replies after failover, and arms #4564's standby port
    /// reservation (which gates on `nat.nat64`). `serde(default)` => "" on an
    /// old peer that omits it, decoding to "not NAT64" (rolling-upgrade safe).
    #[serde(rename = "nat64_snat_v4", default)]
    pub nat64_snat_v4: String,
    /// #5212: the ORIGINATING node's stable RT_FLOW session id
    /// (`SessionTable::alloc_session_id` namespace: worker id in the high 16
    /// bits + a per-worker monotonic counter). Carried across the cross-node HA
    /// wire so a peer-synced session ADOPTS the originating node's id rather than
    /// minting a fresh node-local one on import — the standby's SESSION_CLOSE
    /// RT_FLOW record then correlates with the primary's SESSION_CREATE across
    /// both HA nodes (an operator or a collector merging both streams sees one
    /// id per logical session). The receiver stamps this onto the imported entry
    /// (`build_synced_session_entry` -> `SessionInstall::session_id` ->
    /// `upsert_synced_with_origin`) when non-zero, else falls back to a fresh
    /// local id. `serde(default)` => 0 on an old peer that omits the field,
    /// which is the "no id carried" sentinel (a real id is never 0 — the
    /// allocator's counter starts at 1), bit-identical to the pre-#5212
    /// fresh-local-id import (rolling-upgrade safe).
    #[serde(rename = "session_id", default)]
    pub session_id: u64,
    /// #7188: the forward session key's `TunnelDiscriminator`, encoded by
    /// `TunnelDiscriminator::to_wire` (`session/discriminator.rs`). GRE is
    /// protocol 47 and carries no L4 ports, so two RFC 2890 tunnels between one
    /// pair of outer endpoints share a 5-tuple; without this field both records
    /// rebuilt to the same key and the second install evicted the first.
    ///
    /// `0` is RESERVED for "the peer did not carry this field" and is NOT the
    /// encoding of `None` (see `WireDiscriminator`), so a `serde(default)` 0
    /// from an older daemon has its protocol-47 sessions WITHHELD rather than
    /// imported aliased; every other protocol decodes to `None`, bit-identical
    /// to pre-#7188. Plain `u64` with NO `skip_serializing_if`, matching the
    /// `generation` discipline above: 0 must serialize explicitly.
    /// Full contract: `docs/session-sync-architecture.md`.
    #[serde(rename = "tunnel_discriminator", default)]
    pub tunnel_discriminator: u64,

    /// #7699: the learned PPTP call-id pair, for a session whose discriminator
    /// is `Pptp(handle)`.
    ///
    /// The handle in the discriminator is DERIVED from this pair, so a peer
    /// that sends the handle without the pair sends a session the receiver can
    /// never match a packet against: the receiver resolves an incoming PPTP
    /// packet by looking its call id up in the association table, and without
    /// the pair it cannot build that entry. Such a record is WITHHELD rather
    /// than imported — the #7188 withhold-not-downgrade discipline, for the
    /// same reason: a downgraded record is worse than an absent one, because
    /// the peer believes it has state it cannot use.
    ///
    /// `0` is RESERVED for "not carried", exactly as `tunnel_discriminator`
    /// reserves it, and is NOT the encoding of the call-id pair `(0, 0)`. PPTP
    /// call id 0 is not obviously illegal, so a raw pair of u16s would make an
    /// older peer's `serde(default)` zeros indistinguishable from a real call —
    /// which is the absent-vs-zero collapse #7188 exists to avoid. The present
    /// form is `PPTP_CALL_IDS_PRESENT | (lo << 16) | hi`, where `lo`/`hi` are
    /// the call ids of the canonically-lower and -higher peer address.
    #[serde(rename = "pptp_call_ids", default)]
    pub pptp_call_ids: u64,
    /// #9412: the TCP close class the owning node stated (`0` = open or not
    /// carried, 1 = CLOSING, 2 = TIME_WAIT, 3 = RST).
    /// `upsert_synced_with_origin` imports a closing session with its close
    /// bits set and on its close window, and `0` imports exactly as before. A
    /// value this build does not know is treated as not carried.
    ///
    /// The rename MUST match the Go struct tag
    /// (`pkg/dataplane/userspace/protocol_ha.go`, `SessionSyncRequest`).
    #[serde(rename = "tcp_close_class", default)]
    pub tcp_close_class: u8,
    /// #10888: the owning node's TCP handshake state. 0 (absent/legacy) keeps
    /// the established import behavior; nonzero values are defined by the
    /// SessionDeltaInfo/Go wire contract.
    #[serde(rename = "tcp_handshake_state", default)]
    pub tcp_handshake_state: u8,
    /// #9714: this delete was sent on behalf of the PEER (the cluster-stale apply
    /// and the #6368 install rollback). The helper refuses such a delete for a key
    /// it holds as a LOCAL session whose owner redundancy group is locally active,
    /// so under a dual-primary split the peer closing its copy cannot tear down
    /// this node's live one. `false` (an operator clear, GC expiry, policy
    /// revocation, or an older daemon) deletes exactly as before.
    ///
    /// The rename MUST match the Go struct tag
    /// (`pkg/dataplane/userspace/protocol_ha.go`, `SessionSyncRequest.PeerDelete`).
    #[serde(rename = "peer_delete", default)]
    pub peer_delete: bool,
    /// #9752 round 3: this delete retires exactly the named key — no reverse
    /// derivation, no reverse removal, no reverse `DeleteSynced` fan-out. Set
    /// for purge-retirement closes, whose sender already decided every
    /// companion (deriving here would destroy a session the purge
    /// deliberately preserved). `false` deletes exactly as before.
    ///
    /// The rename MUST match the Go struct tag
    /// (`pkg/dataplane/userspace/protocol_ha.go`, `SessionSyncRequest.ForwardOnly`).
    #[serde(rename = "forward_only", default)]
    pub forward_only: bool,
    /// #9752: the session's installing route-table domain id
    /// (`routingInstanceDomain` semantics: 0 = default table). Carried so a
    /// peer-synced session re-resolves in the table its PBR steer installed

    /// instead of `inet.0`. `serde(default)` => 0 on an old peer (default),
    /// the pre-#9752 behavior (rolling-upgrade safe).
    ///
    /// The rename MUST match the Go struct tag
    /// (`pkg/dataplane/userspace/protocol_ha.go`, `SessionSyncRequest`).
    #[serde(rename = "clear_fence_id", default)]
    pub clear_fence_id: u64,
    #[serde(rename = "clear_continuation", default)]
    pub clear_continuation: String,
    #[serde(rename = "install_table_domain", default)]
    pub install_table_domain: u32,
    /// #9752: owner check for `install_table_domain` (high 32 of the FNV-64).
    /// 0 iff the domain is 0. Same upgrade semantics as the domain.
    ///
    /// The rename MUST match the Go struct tag (same file).
    #[serde(rename = "install_table_check", default)]
    pub install_table_check: u32,
    /// #10509: a BPF-mirror GRE delete cannot name its keyed/PPTP
    /// discriminator because the on-map ABI omits that sync-only field. This
    /// trailing additive flag asks the helper to purge every discriminator
    /// variant for the stated tuple/domain rather than under-matching `None`.
    #[serde(rename = "purge_tunnel_variants", default)]
    pub purge_tunnel_variants: bool,
    /// #16217: live per-direction packet counters the sending node
    /// snapshotted from its serving entry. Stamped onto the imported
    /// `SyncedSessionEntry` (monotonic merge at publish preserves the
    /// max), so the scoped completion-evidence gate on this node sees
    /// actual service. `serde(default)` => 0 on an old peer that omits
    /// the fields, which is no evidence — fail-closed, bit-identical
    /// to pre-#16217 behavior (rolling-upgrade safe).
    ///
    /// The renames MUST match the Go struct tags
    /// (`pkg/dataplane/userspace/protocol_ha.go`, `SessionSyncRequest`).
    #[serde(rename = "fwd_packets", default)]
    pub fwd_packets: u64,
    #[serde(rename = "rev_packets", default)]
    pub rev_packets: u64,
    /// #19583: peer-resolved L7/L4 application ID (`0` = unknown / absent).
    /// Carried across HA session sync so post-failover sessions retain their
    /// resolved L7 AppID without re-inspecting mid-stream TCP/TLS.
    #[serde(
        rename = "app_id",
        default,
        skip_serializing_if = "crate::protocol::dpi_u16_is_zero"
    )]
    pub app_id: u16,
}
/// #10512: policy invalidation discovery request. `mode=prepublish` has no
/// creation-time cutoff; `mode=legacy` applies `before_secs` against the
/// helper's monotonic creation timestamp.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SessionPolicyListRequest {
    #[serde(rename = "policy_ids", default)]
    pub policy_ids: Vec<u32>,
    #[serde(default)]
    pub mode: String,
    #[serde(rename = "before_secs", default)]
    pub before_secs: Option<u64>,
    #[serde(default)]
    pub families: Vec<u8>,
    #[serde(default)]
    pub classes: Vec<String>,
    #[serde(default)]
    pub continuation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SessionPolicyTuple {
    #[serde(rename = "addr_family", default)]
    pub addr_family: u8,
    #[serde(default)]
    pub protocol: u8,
    #[serde(rename = "src_ip", default)]
    pub src_ip: String,
    #[serde(rename = "dst_ip", default)]
    pub dst_ip: String,
    #[serde(rename = "src_port", default)]
    pub src_port: u16,
    #[serde(rename = "dst_port", default)]
    pub dst_port: u16,
    #[serde(rename = "tunnel_discriminator", default)]
    pub tunnel_discriminator: u64,
    #[serde(rename = "routing_domain", default)]
    pub routing_domain: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SessionPolicyMatch {
    #[serde(rename = "addr_family", default)]
    pub addr_family: u8,
    #[serde(rename = "routing_domain", default)]
    pub routing_domain: u32,
    #[serde(default)]
    pub tuple: SessionPolicyTuple,
    #[serde(
        rename = "reverse_key",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub reverse_key: Option<SessionPolicyTuple>,
    #[serde(rename = "policy_id", default)]
    pub policy_id: u32,
    #[serde(rename = "created_secs", default)]
    pub created_secs: u64,
    #[serde(rename = "created_ns", default)]
    pub created_ns: u64,
    #[serde(rename = "expected_rt_flow_session_id", default)]
    pub expected_rt_flow_session_id: u64,
    #[serde(rename = "expected_companion_rt_flow_session_id", default)]
    pub expected_companion_rt_flow_session_id: u64,
    // #10626: rename-rematch inputs, populated by the READ from the live
    // session key/metadata/decision. All serde-defaulted: an older helper
    // omits them and the Go rematch fails closed to the deleted bucket.
    #[serde(rename = "ingress_zone_id", default)]
    pub ingress_zone_id: u32,
    #[serde(rename = "egress_zone_id", default)]
    pub egress_zone_id: u32,
    #[serde(rename = "dnat", default)]
    pub dnat: bool,
    #[serde(rename = "nat_dst_ip", default)]
    pub nat_dst_ip: String,
    #[serde(rename = "nat_dst_port", default)]
    pub nat_dst_port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SessionDeltaDrainRequest {
    #[serde(default)]
    pub max: u32,
}

/// #16589: paging window for `export_idle_leases` /
/// `export_persistent_lease_display`.
///
/// `paged` distinguishes a caller that will follow continuations from
/// a pre-#16589 caller that sent no `lease_export` at all: only a
/// paged caller may be answered with a truncated page, because only
/// it will ask for the remainder. `cursor` is the opaque continuation
/// echoed from the previous response (empty = first page); `max`
/// caps rows on this page (0 = helper default, itself capped by
/// MAX_LEASE_EXPORT_PAGE and by serialized size).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct LeaseExportRequest {
    #[serde(default)]
    pub paged: bool,
    #[serde(default)]
    pub cursor: String,
    #[serde(default)]
    pub max: u32,
}

/// One remote endpoint whose traffic is permitted by an endpoint-independent lease.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct PermittedRemoteWire {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub port: u16,
}

fn is_empty_permitted_remotes(v: &Vec<PermittedRemoteWire>) -> bool {
    v.is_empty()
}

/// #8121: one idle persistent-NAT lease on the wire.
///
/// Addresses are strings and the lifetime is REMAINING, not a deadline —
/// `expires_at_ns` is `CLOCK_MONOTONIC` and boot-relative, so carrying it
/// verbatim would read as long-expired on a node with a different uptime. The
/// pool is named rather than indexed for the same reason an address is carried
/// rather than a pool index: a position means the same thing only while both
/// sides agree on the list.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct IdleLeaseWire {
    #[serde(rename = "pool", default)]
    pub pool_name: String,
    /// #17099: typed pool identity. 0/absent = legacy string-only record
    /// (decode fallback: infer from the legacy `pool` string). 1 = source
    /// pool (identity is `pool_name`); 2 = NAT64 deterministic (identity is
    /// `nat64_prefix`); 3 = NAT64 round-robin (identity is `nat64_prefix`).
    /// A Junos source pool can be named `nat64-deterministic-0`, so the
    /// legacy string alone must never route a record into the NAT64 arms.
    #[serde(rename = "pool_kind", default, skip_serializing_if = "is_zero_u8")]
    pub pool_kind: u8,
    /// #17099: stable NAT64 prefix identity (`prefix_bytes` as dotted IPv6
    /// text, e.g. `64:ff9b::`). Present iff `pool_kind` is 2 or 3.
    #[serde(
        rename = "nat64_prefix",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub nat64_prefix: String,
    /// #17099 fold: NAT64 scope identity (rule-set name + normalized
    /// zone/RI/source scope, `Nat64ScopeKey::scope_text`). Distinguishes
    /// scoped rule-sets sharing one /96. Present iff kind 2 or 3.
    #[serde(
        rename = "nat64_scope",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub nat64_scope: String,
    #[serde(default)]
    pub protocol: u8,
    #[serde(rename = "src_ip", default)]
    pub src_ip: String,
    #[serde(rename = "src_port", default)]
    pub src_port: u16,
    /// #10018: required on the v25 lease-control wire. `None` means a
    /// pre-v25 helper omitted the field; handlers reject that record rather
    /// than interpreting it as domain 0.
    #[serde(rename = "routing_scope", default)]
    pub routing_scope: Option<u32>,
    /// #14322: required on the v50 lease-control wire. `None` means a
    /// pre-v50 helper omitted the field; handlers reject that record rather
    /// than merging its permissions into the unscoped lease. A non-zero value
    /// is the admitting rule's folded egress-zone scope; 0 is unscoped.
    #[serde(rename = "egress_scope", default)]
    pub egress_scope: Option<u32>,
    /// #16877: original packet from-zone for this grant bucket. Optional so
    /// older sync peers still decode; imports without it cannot use the
    /// non-zone inbound fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mint_from_zone: Option<String>,
    /// Retained legacy scope fields; current permission grants are below.
    #[serde(
        rename = "remote_ip",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub remote_ip: String,
    #[serde(rename = "remote_port", default, skip_serializing_if = "is_zero_u16")]
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub permit_any_remote: bool,
    #[serde(default, skip_serializing_if = "is_empty_permitted_remotes")]
    pub permitted_remotes: Vec<PermittedRemoteWire>,
    #[serde(rename = "translated_ip", default)]
    pub translated_ip: String,
    #[serde(rename = "translated_port", default)]
    pub translated_port: u16,
    #[serde(rename = "address_only", default, skip_serializing_if = "is_false")]
    pub address_only: bool,
    #[serde(rename = "deterministic", default, skip_serializing_if = "is_false")]
    pub deterministic: bool,
    #[serde(
        rename = "deterministic_mode",
        default,
        skip_serializing_if = "is_zero_u8"
    )]
    pub deterministic_mode: u8,
    #[serde(
        rename = "deterministic_block_size",
        default,
        skip_serializing_if = "is_zero_u16"
    )]
    pub deterministic_block_size: u16,
    #[serde(
        rename = "deterministic_blocks_per_ip",
        default,
        skip_serializing_if = "is_zero_u16"
    )]
    pub deterministic_blocks_per_ip: u16,
    #[serde(
        rename = "deterministic_host_prefix_len",
        default,
        skip_serializing_if = "is_zero_u8"
    )]
    pub deterministic_host_prefix_len: u8,
    #[serde(
        rename = "deterministic_host_base",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub deterministic_host_base: String,
    #[serde(
        rename = "deterministic_host_count",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub deterministic_host_count: u32,
    #[serde(rename = "remaining_ns", default)]
    pub remaining_ns: u64,
    #[serde(rename = "timeout_ns", default)]
    pub timeout_ns: u64,
}

/// #8615: one persistent-NAT lease as the SHOW table needs it.
///
/// A SEPARATE struct from `IdleLeaseWire`, not a widened one, and that is the
/// design rather than a stylistic choice. `IdleLeaseWire` is the record a peer
/// IMPORTS, and `nat/idle_lease_sync_8121.rs`'s first design rule forbids
/// carrying `active_flows` on it: the standby installs a strict subset, so a
/// carried count credits a lease for sessions that node does not hold, it never
/// reaches zero, never enters `lease_expirations`, and no GC path reclaims it.
///
/// Keeping the display record distinct means that rule cannot be undone by a
/// later edit to a shared struct — the import handler deserialises
/// `IdleLeaseWire`, which has no such field to populate.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct DisplayLeaseWire {
    #[serde(rename = "pool", default)]
    pub pool_name: String,
    /// #17099: see `IdleLeaseWire::pool_kind`.
    #[serde(rename = "pool_kind", default, skip_serializing_if = "is_zero_u8")]
    pub pool_kind: u8,
    /// #17099: see `IdleLeaseWire::nat64_prefix`.
    #[serde(
        rename = "nat64_prefix",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub nat64_prefix: String,
    /// #17099 fold: see `IdleLeaseWire::nat64_scope`.
    #[serde(
        rename = "nat64_scope",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub nat64_scope: String,
    #[serde(default)]
    pub protocol: u8,
    #[serde(rename = "src_ip", default)]
    pub src_ip: String,
    #[serde(rename = "src_port", default)]
    pub src_port: u16,
    /// #10018: display rows retain the routing domain so overlapping
    /// subscriber identities are distinguishable in the SHOW output.
    #[serde(rename = "routing_scope", default)]
    pub routing_scope: Option<u32>,
    /// #14322: required on the v50 lease-control wire. `None` means a
    /// pre-v50 helper omitted the field; handlers reject that record rather
    /// than merging its permissions into the unscoped lease. A non-zero value
    /// is the admitting rule's folded egress-zone scope; 0 is unscoped.
    #[serde(rename = "egress_scope", default)]
    pub egress_scope: Option<u32>,
    /// Retained legacy scope fields; current permission grants are below.
    #[serde(
        rename = "remote_ip",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub remote_ip: String,
    #[serde(rename = "remote_port", default, skip_serializing_if = "is_zero_u16")]
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub permit_any_remote: bool,
    #[serde(default, skip_serializing_if = "is_empty_permitted_remotes")]
    pub permitted_remotes: Vec<PermittedRemoteWire>,
    #[serde(rename = "translated_ip", default)]
    pub translated_ip: String,
    #[serde(rename = "translated_port", default)]
    pub translated_port: u16,
    #[serde(rename = "address_only", default, skip_serializing_if = "is_false")]
    pub address_only: bool,
    #[serde(rename = "deterministic", default, skip_serializing_if = "is_false")]
    pub deterministic: bool,
    #[serde(
        rename = "deterministic_mode",
        default,
        skip_serializing_if = "is_zero_u8"
    )]
    pub deterministic_mode: u8,
    #[serde(
        rename = "deterministic_block_size",
        default,
        skip_serializing_if = "is_zero_u16"
    )]
    pub deterministic_block_size: u16,
    #[serde(
        rename = "deterministic_blocks_per_ip",
        default,
        skip_serializing_if = "is_zero_u16"
    )]
    pub deterministic_blocks_per_ip: u16,
    #[serde(
        rename = "deterministic_host_prefix_len",
        default,
        skip_serializing_if = "is_zero_u8"
    )]
    pub deterministic_host_prefix_len: u8,
    #[serde(
        rename = "deterministic_host_base",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub deterministic_host_base: String,
    #[serde(
        rename = "deterministic_host_count",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub deterministic_host_count: u32,
    /// RAW remaining lifetime. Meaningful only when `active_flows == 0` — while
    /// flows are live the allocator does not refresh the deadline, so this is
    /// routinely 0. The presentation layer interprets it.
    #[serde(rename = "remaining_ns", default)]
    pub remaining_ns: u64,
    #[serde(rename = "timeout_ns", default)]
    pub timeout_ns: u64,
    /// The field that is the whole point of this record, and the one that must
    /// never appear on `IdleLeaseWire`.
    #[serde(rename = "active_flows", default)]
    pub active_flows: u32,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// #7919: the 5-tuple a `session_counters` query names.
///
/// Addresses are strings for the same reason the rest of this protocol uses
/// them: a numeric form would have to agree about byte order across two
/// languages, and every place this protocol has done that has needed a comment
/// explaining which endianness won.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SessionCounterQueryRequest {
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub dst_ip: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub protocol: u8,
}

/// #7919: what ONE worker's own session table holds for the queried 5-tuple.
///
/// Three states are deliberately distinct and none may be collapsed:
///   - `answered = false` — the worker did not reply before the deadline. Not
///     an answer at all.
///   - `answered, !found`  — it replied: it does not hold this session.
///   - `answered, found`   — it holds it; the counters are what its copy says,
///     and `replica` says whether that copy is a peer-synced/replica origin.
///
/// A reading that flattened these into "counters or zero" would answer neither
/// of the two questions the query exists to separate.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct SessionCounterRowWire {
    #[serde(default)]
    pub worker_id: u32,
    #[serde(default)]
    pub answered: bool,
    #[serde(default)]
    pub found: bool,
    #[serde(default)]
    pub replica: bool,
    #[serde(default)]
    pub fwd_packets: u64,
    #[serde(default)]
    pub fwd_bytes: u64,
    #[serde(default)]
    pub rev_packets: u64,
    #[serde(default)]
    pub rev_bytes: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// #19582: RFC 6887 §13.3 FILTER entry on the Go <-> Rust control wire.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct PcpFilterWire {
    #[serde(default)]
    pub remote_ip: String,
    #[serde(default)]
    pub prefix_len: u8,
    #[serde(default)]
    pub remote_port: u16,
}

/// #19582: `pcp_pin` control verb payload.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct PcpPinControlRequest {
    #[serde(default)]
    pub pool_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_name: String,
    #[serde(default)]
    pub protocol: u8,
    #[serde(default)]
    pub internal_ip: String,
    #[serde(default)]
    pub internal_port: u16,
    #[serde(default)]
    pub routing_scope: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_ip: String,
    #[serde(default)]
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub suggested_ip: String,
    #[serde(default)]
    pub suggested_port: u16,
    #[serde(default)]
    pub prefer_failure: bool,
    #[serde(default)]
    pub lifetime_sec: u32,
    #[serde(default)]
    pub nonce: [u8; 12],
    #[serde(default)]
    pub opcode: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<PcpFilterWire>,
}

/// #19582: `pcp_pin` response payload.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct PcpPinControlResponse {
    #[serde(default)]
    pub status: String, // "ok" | "cannot_provide_external" | "quota" | "no_resources" | "busy" | "invalid"
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pool_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub external_ip: String,
    #[serde(default)]
    pub external_port: u16,
    #[serde(default)]
    pub created: bool,
    #[serde(default)]
    pub incarnation: u64,
}

/// #19582: `pcp_unpin` control verb payload.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct PcpUnpinControlRequest {
    #[serde(default)]
    pub pool_name: String,
    #[serde(default)]
    pub protocol: u8,
    #[serde(default)]
    pub internal_ip: String,
    #[serde(default)]
    pub internal_port: u16,
    #[serde(default)]
    pub routing_scope: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_ip: String,
    #[serde(default)]
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<[u8; 12]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_incarnation: Option<u64>,
}

/// #19582: HA-replicated PCP lease wire record (`pcp_sync_export` / `pcp_sync_import`).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct PcpSyncWire {
    #[serde(default)]
    pub pool_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_name: String,
    #[serde(default)]
    pub protocol: u8,
    #[serde(default)]
    pub internal_ip: String,
    #[serde(default)]
    pub internal_port: u16,
    #[serde(default)]
    pub routing_scope: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_ip: String,
    #[serde(default)]
    pub remote_port: u16,
    #[serde(default)]
    pub translated_ip: String,
    #[serde(default)]
    pub translated_port: u16,
    #[serde(default)]
    pub nonce: [u8; 12],
    #[serde(default)]
    pub opcode: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<PcpFilterWire>,
    #[serde(default)]
    pub remaining_ns: u64,
}
