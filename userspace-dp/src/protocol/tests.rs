//! #1325: protocol-module integration test block.
//!
//! Pre-split, all of these tests lived in a single
//! `#[cfg(test)] mod tests { ... }` at the bottom of `protocol.rs`.
//! Post-split, they remain a single cohesive `#[cfg(test)] mod tests`
//! at the `protocol/` parent layer because every test exercises wire
//! contracts that span multiple sub-modules (ProcessStatus aggregates
//! BindingCountersSnapshot, WorkerRuntimeStatus, SourceNatPoolStatus,
//! etc.). The cross-domain placement rule (#1325 plan v3) puts the
//! ProcessStatus-rooted tests next to ProcessStatus; since
//! ProcessStatus lives in `control.rs` and the test types span every
//! sibling, the parent `protocol::tests` location is the simplest
//! correct home.
//!
//! Cross-module type references use `super::*` (re-exported via
//! `mod.rs` glob), which is equivalent to the absolute
//! `crate::protocol::X` form for this purpose.

use super::*;
use crate::slowpath_reinject_9506::{ReinjectStats, ReinjectStatusSnapshot};

// #3070: ZoneSnapshot host-inbound-traffic fields round-trip on the Go↔Rust
// wire. The Go control plane (pkg/dataplane/userspace) emits exactly these
// JSON keys; an older Go binary that omits them must still decode (serde
// default → not configured → admit-all).
#[test]
fn zone_snapshot_host_inbound_fields_roundtrip() {
    let zone = ZoneSnapshot {
        name: "wan".into(),
        id: 11,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["ssh".into(), "ping".into(), "ike".into()],
        host_inbound_protocols: vec!["ospf".into(), "router-discovery".into()],
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&zone).expect("serialize ZoneSnapshot to Value");
    assert_eq!(value["host_inbound_configured"], true);
    assert_eq!(value["host_inbound_system_services"][0], "ssh");
    assert_eq!(value["host_inbound_system_services"][2], "ike");
    assert_eq!(value["host_inbound_protocols"][0], "ospf");

    let back: ZoneSnapshot = serde_json::from_value(value).expect("deserialize ZoneSnapshot");
    assert!(back.host_inbound_configured);
    assert_eq!(
        back.host_inbound_system_services,
        vec!["ssh", "ping", "ike"]
    );
    assert_eq!(
        back.host_inbound_protocols,
        vec!["ospf", "router-discovery"]
    );

    // Backward-compat: a payload from an older Go binary without the fields
    // decodes to "not configured" (admit-all) rather than failing.
    let legacy: ZoneSnapshot =
        serde_json::from_str(r#"{"name":"trust","id":3}"#).expect("decode legacy ZoneSnapshot");
    assert_eq!(legacy.name, "trust");
    assert_eq!(legacy.id, 3);
    assert!(!legacy.host_inbound_configured);
    assert!(legacy.host_inbound_system_services.is_empty());
    assert!(legacy.host_inbound_protocols.is_empty());
}

#[test]
fn zone_set_validated_omits_false_and_roundtrips_true_10510() {
    let default_value =
        serde_json::to_value(ConfigSnapshot::default()).expect("serialize default snapshot");
    assert!(
        default_value.get("zone_set_validated").is_none(),
        "default wire fixture must omit the absent zone-set marker"
    );

    let snapshot = ConfigSnapshot {
        zone_set_validated: true,
        ..ConfigSnapshot::default()
    };
    let value = serde_json::to_value(&snapshot).expect("serialize validated snapshot");
    assert_eq!(value["zone_set_validated"], true);
    let decoded: ConfigSnapshot = serde_json::from_value(value).expect("decode validated snapshot");
    assert!(decoded.zone_set_validated);

    let legacy: ConfigSnapshot =
        serde_json::from_value(default_value).expect("decode default wire fixture");
    assert!(!legacy.zone_set_validated);
}

// #3082: the references-missing-profile set is an additive, skew-tolerant wire
// field. A snapshot from an OLD Go binary that does not emit
// `screen_missing_profile_zones` must still decode (the field defaults to
// empty), and a snapshot that DOES carry it must round-trip.
#[test]
fn screen_missing_profile_zones_wire_roundtrip_and_skew() {
    // Old-helper skew: a snapshot serialized WITHOUT the field must still
    // decode and yield an empty set (→ all-Pass, no warn). Start from a full
    // default snapshot (so every other required field is present) and strip the
    // additive key.
    let mut v =
        serde_json::to_value(ConfigSnapshot::default()).expect("serialize default ConfigSnapshot");
    v.as_object_mut()
        .expect("snapshot is a JSON object")
        .remove("screen_missing_profile_zones");
    let snap: ConfigSnapshot =
        serde_json::from_value(v).expect("snapshot without the field must decode");
    assert!(
        snap.screen_missing_profile_zones.is_empty(),
        "absent field must default to empty"
    );

    // Present: round-trips with both zone and profile preserved.
    let mut v =
        serde_json::to_value(ConfigSnapshot::default()).expect("serialize default ConfigSnapshot");
    v.as_object_mut()
        .expect("snapshot is a JSON object")
        .insert(
            "screen_missing_profile_zones".into(),
            serde_json::json!([{"zone":"trust","profile":"ghost"}]),
        );
    let snap: ConfigSnapshot =
        serde_json::from_value(v).expect("snapshot with the field must decode");
    assert_eq!(snap.screen_missing_profile_zones.len(), 1);
    assert_eq!(snap.screen_missing_profile_zones[0].zone, "trust");
    assert_eq!(snap.screen_missing_profile_zones[0].profile, "ghost");

    // #7888: the INERT sibling is a separate additive field and needs the same
    // two-direction skew proof. Extending this test in the same change is the
    // point — an additive wire field whose skew test is not extended is the
    // thing that LOOKS bound and is not.
    //
    // Old-helper skew: absent field must decode to empty, which is exactly
    // today's behaviour (inert zones Pass silently).
    let mut v =
        serde_json::to_value(ConfigSnapshot::default()).expect("serialize default ConfigSnapshot");
    v.as_object_mut()
        .expect("snapshot is a JSON object")
        .remove("screen_inert_profile_zones");
    let snap: ConfigSnapshot =
        serde_json::from_value(v).expect("snapshot without the inert field must decode");
    assert!(
        snap.screen_inert_profile_zones.is_empty(),
        "absent inert field must default to empty — an old Go binary that does not emit it \
         must leave the set empty, not fail the decode"
    );

    // Present: round-trips with both zone and profile preserved.
    let mut v =
        serde_json::to_value(ConfigSnapshot::default()).expect("serialize default ConfigSnapshot");
    v.as_object_mut()
        .expect("snapshot is a JSON object")
        .insert(
            "screen_inert_profile_zones".into(),
            serde_json::json!([{"zone":"trust","profile":"p"}]),
        );
    let snap: ConfigSnapshot =
        serde_json::from_value(v).expect("snapshot with the inert field must decode");
    assert_eq!(snap.screen_inert_profile_zones.len(), 1);
    assert_eq!(snap.screen_inert_profile_zones[0].zone, "trust");
    assert_eq!(snap.screen_inert_profile_zones[0].profile, "p");

    // The two fields are INDEPENDENT on the wire. A snapshot carrying only the
    // inert set must leave the missing set empty and vice versa — if one
    // decoder key were reused for both, this is the assertion that catches it.
    let mut v =
        serde_json::to_value(ConfigSnapshot::default()).expect("serialize default ConfigSnapshot");
    {
        let obj = v.as_object_mut().expect("snapshot is a JSON object");
        obj.insert(
            "screen_inert_profile_zones".into(),
            serde_json::json!([{"zone":"trust","profile":"p"}]),
        );
        obj.insert(
            "screen_missing_profile_zones".into(),
            serde_json::json!([{"zone":"wan","profile":"ghost"}]),
        );
    }
    let snap: ConfigSnapshot =
        serde_json::from_value(v).expect("snapshot with both fields must decode");
    assert_eq!(snap.screen_inert_profile_zones.len(), 1);
    assert_eq!(snap.screen_inert_profile_zones[0].zone, "trust");
    assert_eq!(snap.screen_missing_profile_zones.len(), 1);
    assert_eq!(
        snap.screen_missing_profile_zones[0].zone, "wan",
        "the two sets must decode independently; one key serving both would make the \
         helper's WARN text undecidable"
    );

    // A ref with only a zone (profile omitted) decodes with an empty profile.
    let r: ScreenMissingProfileRef =
        serde_json::from_str(r#"{"zone":"dmz"}"#).expect("ref with omitted profile decodes");
    assert_eq!(r.zone, "dmz");
    assert!(r.profile.is_empty());
}

#[test]
fn process_status_inject_packet_tuple_protocol_version_roundtrip() {
    let status = ProcessStatus {
        inject_packet_tuple_protocol_version: INJECT_PACKET_TUPLE_PROTOCOL_VERSION,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(
        value["inject_packet_tuple_protocol_version"],
        INJECT_PACKET_TUPLE_PROTOCOL_VERSION
    );
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(
        back.inject_packet_tuple_protocol_version,
        INJECT_PACKET_TUPLE_PROTOCOL_VERSION
    );
}

#[test]
fn process_status_buffer_capacity_fields_roundtrip() {
    let status = ProcessStatus {
        session_table_entries: 77,
        max_sessions: 100,
        flow_cache_capacity: 4096,
        neighbor_entries: 9,
        neighbor_cache_capacity: 64,
        worker_runtime: vec![WorkerRuntimeStatus {
            worker_id: 2,
            session_table_entries: 77,
            max_sessions: 100,
            ..Default::default()
        }],
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["session_table_entries"], 77);
    assert_eq!(value["max_sessions"], 100);
    assert_eq!(value["flow_cache_capacity"], 4096);
    assert_eq!(value["neighbor_cache_capacity"], 64);
    assert_eq!(value["worker_runtime"][0]["session_table_entries"], 77);
    assert_eq!(value["worker_runtime"][0]["max_sessions"], 100);

    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.session_table_entries, 77);
    assert_eq!(back.max_sessions, 100);
    assert_eq!(back.flow_cache_capacity, 4096);
    assert_eq!(back.neighbor_cache_capacity, 64);
    assert_eq!(back.worker_runtime[0].session_table_entries, 77);
    assert_eq!(back.worker_runtime[0].max_sessions, 100);
}

// #1771 §2.6: round-trip + backward-compat pin for the resolver
// backoff-retry counter, the §2.5 ENOBUFS/re-dump counters, and the
// pending-keys / negative-keys gauges. The wire keys feed
// pkg/dataplane/userspace/protocol.go and the Prometheus families
// `xpf_userspace_neighbor_resolver_get_backoff_attempts_total`,
// `xpf_userspace_neighbor_netlink_{enobufs,redumps,redump_upserts}_total`,
// `xpf_userspace_neighbor_pending_keys`, `xpf_userspace_neg_neigh_keys`.
#[test]
fn process_status_neighbor_phase3_counters_roundtrip() {
    let status = ProcessStatus {
        neighbor_resolver_get_backoff_attempts_total: 7,
        neighbor_netlink_enobufs_total: 3,
        neighbor_netlink_redumps_total: 2,
        neighbor_netlink_redump_upserts_total: 11,
        neighbor_probe_budget_drops_total: 19,
        neighbor_pending_keys: 4,
        neg_neigh_keys: 5,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    let keys = [
        ("neighbor_resolver_get_backoff_attempts_total", 7u64),
        ("neighbor_netlink_enobufs_total", 3),
        ("neighbor_netlink_redumps_total", 2),
        ("neighbor_netlink_redump_upserts_total", 11),
        ("neighbor_probe_budget_drops_total", 19),
        ("neighbor_pending_keys", 4),
        ("neg_neigh_keys", 5),
    ];
    for (key, want) in keys {
        assert_eq!(value[key], want, "wire key {key}");
    }
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.neighbor_resolver_get_backoff_attempts_total, 7);
    assert_eq!(back.neighbor_netlink_enobufs_total, 3);
    assert_eq!(back.neighbor_netlink_redumps_total, 2);
    assert_eq!(back.neighbor_netlink_redump_upserts_total, 11);
    assert_eq!(back.neighbor_probe_budget_drops_total, 19);
    assert_eq!(back.neighbor_pending_keys, 4);
    assert_eq!(back.neg_neigh_keys, 5);

    // Pre-Phase-3 payload (keys absent) must decode with zero defaults.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    for (key, _) in keys {
        legacy_value
            .as_object_mut()
            .expect("ProcessStatus serializes to an object")
            .remove(key)
            .unwrap_or_else(|| panic!("new key {key} present before strip"));
    }
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-Phase-3 payload decodes");
    assert_eq!(legacy.neighbor_resolver_get_backoff_attempts_total, 0);
    assert_eq!(legacy.neighbor_netlink_enobufs_total, 0);
    assert_eq!(legacy.neighbor_netlink_redumps_total, 0);
    assert_eq!(legacy.neighbor_netlink_redump_upserts_total, 0);
    assert_eq!(legacy.neighbor_probe_budget_drops_total, 0);
    assert_eq!(legacy.neighbor_pending_keys, 0);
    assert_eq!(legacy.neg_neigh_keys, 0);
}

#[test]
fn process_status_ipsec_sa_counters_roundtrip() {
    let status = ProcessStatus {
        ipsec_sa_miss_dropped_packets_total: 1,
        ipsec_sa_miss_no_sa_total: 2,
        ipsec_sa_miss_truncated_total: 3,
        ipsec_sa_miss_malformed_ike_total: 4,
        ipsec_sa_miss_keepalive_total: 5,
        ipsec_sa_snapshot_stale_deny_total: 6,
        ipsec_sa_inserts_total: 7,
        ipsec_sa_removes_total: 8,
        ipsec_sa_expiry_removes_total: 9,
        ipsec_sa_evictions_total: 10,
        ipsec_sa_multi_source_collisions_total: 11,
        ipsec_sa_netlink_enobufs_total: 12,
        ipsec_sa_netlink_redumps_total: 13,
        ipsec_sa_netlink_redump_upserts_total: 14,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    let keys = [
        ("ipsec_sa_miss_dropped_packets_total", 1u64),
        ("ipsec_sa_miss_no_sa_total", 2),
        ("ipsec_sa_miss_truncated_total", 3),
        ("ipsec_sa_miss_malformed_ike_total", 4),
        ("ipsec_sa_miss_keepalive_total", 5),
        ("ipsec_sa_snapshot_stale_deny_total", 6),
        ("ipsec_sa_inserts_total", 7),
        ("ipsec_sa_removes_total", 8),
        ("ipsec_sa_expiry_removes_total", 9),
        ("ipsec_sa_evictions_total", 10),
        ("ipsec_sa_multi_source_collisions_total", 11),
        ("ipsec_sa_netlink_enobufs_total", 12),
        ("ipsec_sa_netlink_redumps_total", 13),
        ("ipsec_sa_netlink_redump_upserts_total", 14),
    ];
    for (key, want) in keys {
        assert_eq!(value[key], want, "wire key {key}");
    }
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.ipsec_sa_miss_dropped_packets_total, 1);
    assert_eq!(back.ipsec_sa_miss_no_sa_total, 2);
    assert_eq!(back.ipsec_sa_miss_truncated_total, 3);
    assert_eq!(back.ipsec_sa_miss_malformed_ike_total, 4);
    assert_eq!(back.ipsec_sa_miss_keepalive_total, 5);
    assert_eq!(back.ipsec_sa_snapshot_stale_deny_total, 6);
    assert_eq!(back.ipsec_sa_inserts_total, 7);
    assert_eq!(back.ipsec_sa_removes_total, 8);
    assert_eq!(back.ipsec_sa_expiry_removes_total, 9);
    assert_eq!(back.ipsec_sa_evictions_total, 10);
    assert_eq!(back.ipsec_sa_multi_source_collisions_total, 11);
    assert_eq!(back.ipsec_sa_netlink_enobufs_total, 12);
    assert_eq!(back.ipsec_sa_netlink_redumps_total, 13);
    assert_eq!(back.ipsec_sa_netlink_redump_upserts_total, 14);

    let legacy: ProcessStatus = serde_json::from_value(serde_json::json!({}))
        .expect("legacy payload decodes with additive defaults");
    assert_eq!(legacy.ipsec_sa_miss_dropped_packets_total, 0);
    assert_eq!(legacy.ipsec_sa_netlink_redump_upserts_total, 0);
}

// #2375: round-trip + backward-compat pin for the pending_neigh
// distinct-hop capacity-drop counter. The wire key feeds
// pkg/dataplane/userspace/protocol.go and the Prometheus counter
// `xpf_userspace_pending_neigh_capacity_drops_total`. Kept distinct
// from `pending_neigh_duplicate_drops_total` so a rename or a one-sided
// add fails a test instead of silently decoding zero (#1961 risk).
#[test]
fn process_status_pending_neigh_capacity_drops_roundtrip() {
    let status = ProcessStatus {
        pending_neigh_capacity_drops_total: 9,
        pending_neigh_duplicate_drops_total: 4,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["pending_neigh_capacity_drops_total"], 9);
    // The duplicate counter must stay a SEPARATE wire key, not conflated.
    assert_eq!(value["pending_neigh_duplicate_drops_total"], 4);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.pending_neigh_capacity_drops_total, 9);
    assert_eq!(back.pending_neigh_duplicate_drops_total, 4);

    // Pre-#2375 payload (key absent) must decode with a zero default
    // (#[serde(default)] backward-compat with an older daemon).
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("pending_neigh_capacity_drops_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#2375 payload decodes");
    assert_eq!(legacy.pending_neigh_capacity_drops_total, 0);
}

// #5673: round-trip + backward-compat pin for the aggregate
// dynamic-neighbor learn-cap drop counter. The wire key feeds
// pkg/dataplane/userspace/protocol.go and the Prometheus counter
// `xpf_userspace_dynamic_neighbor_learn_cap_drops_total`. A rename or a
// one-sided add fails here instead of silently decoding zero on the Go side.
#[test]
fn process_status_dynamic_neighbor_learn_cap_drops_roundtrip() {
    let status = ProcessStatus {
        dynamic_neighbor_learn_cap_drops_total: 12,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["dynamic_neighbor_learn_cap_drops_total"], 12);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.dynamic_neighbor_learn_cap_drops_total, 12);

    // Pre-#5673 payload (key absent) must decode with a zero default
    // (#[serde(default)] backward-compat with an older daemon).
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("dynamic_neighbor_learn_cap_drops_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#5673 payload decodes");
    assert_eq!(legacy.dynamic_neighbor_learn_cap_drops_total, 0);
}

// #10097: both NDP NA learn-refusal counters must stay aligned across the
// Rust ProcessStatus wire and the Go status reader/Prometheus collector.
#[test]
fn process_status_ndp_na_refusal_counters_roundtrip() {
    let status = ProcessStatus {
        ndp_na_frag_refused_total: 17,
        ndp_na_bad_source_refused_total: 19,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["ndp_na_frag_refused_total"], 17);
    assert_eq!(value["ndp_na_bad_source_refused_total"], 19);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.ndp_na_frag_refused_total, 17);
    assert_eq!(back.ndp_na_bad_source_refused_total, 19);

    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    let object = legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object");
    object
        .remove("ndp_na_frag_refused_total")
        .expect("new key present before strip");
    object
        .remove("ndp_na_bad_source_refused_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#10097 payload decodes");
    assert_eq!(legacy.ndp_na_frag_refused_total, 0);
    assert_eq!(legacy.ndp_na_bad_source_refused_total, 0);
}

// #11503: the two unzoned-denial causes are distinct additive ProcessStatus
// fields and decode to zero when reading a legacy payload.
#[test]
fn process_status_unzoned_policy_denial_counters_roundtrip_11503() {
    let status = ProcessStatus {
        unzoned_ingress_denied_total: 17,
        unzoned_egress_denied_total: 29,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["unzoned_ingress_denied_total"], 17);
    assert_eq!(value["unzoned_egress_denied_total"], 29);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.unzoned_ingress_denied_total, 17);
    assert_eq!(back.unzoned_egress_denied_total, 29);

    let legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    assert!(legacy_value.get("unzoned_ingress_denied_total").is_none());
    assert!(legacy_value.get("unzoned_egress_denied_total").is_none());
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("legacy payload decodes");
    assert_eq!(legacy.unzoned_ingress_denied_total, 0);
    assert_eq!(legacy.unzoned_egress_denied_total, 0);
}

#[test]
fn process_status_ambiguous_fabric_zone_count_roundtrip_11061() {
    let status = ProcessStatus {
        ambiguous_fabric_zone_count: 4,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize ProcessStatus");
    assert_eq!(value["ambiguous_fabric_zone_count"], 4);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.ambiguous_fabric_zone_count, 4);

    let legacy: ProcessStatus =
        serde_json::from_value(serde_json::json!({})).expect("decode legacy ProcessStatus");
    assert_eq!(legacy.ambiguous_fabric_zone_count, 0);
}

// #1807: round-trip + backward-compat pin for the worker-command-queue
// poison-recovery counter. The wire key feeds
// pkg/dataplane/userspace/protocol.go and the Prometheus counter
// `xpf_userspace_worker_command_queue_poison_recoveries_total`.
#[test]
fn process_status_worker_command_queue_poison_recoveries_roundtrip() {
    let status = ProcessStatus {
        worker_command_queue_poison_recoveries: 3,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["worker_command_queue_poison_recoveries"], 3);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.worker_command_queue_poison_recoveries, 3);

    // Pre-#1807 payload (key absent) must decode with a zero default.
    // ProcessStatus has required fields, so build the legacy document by
    // stripping the new key from a serialized Default instance.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("worker_command_queue_poison_recoveries")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#1807 payload decodes");
    assert_eq!(legacy.worker_command_queue_poison_recoveries, 0);
}

// #6929: round-trip + backward-compat pin for the per-worker command-queue
// capacity-drop counter. The wire key feeds
// pkg/dataplane/userspace/protocol_status.go and the Prometheus counter
// `xpf_userspace_worker_command_queue_drops_total`. Its Go twin
// (TestWorkerCommandQueueDropsWireKeyLockstepWithRust6929) asserts the two
// spellings AGREE; this end pins the serialize/decode behaviour the agreement
// is about, including that an older payload without the key still decodes.
#[test]
fn process_status_worker_command_queue_drops_roundtrip_6929() {
    let status = ProcessStatus {
        worker_command_queue_drops: 3,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["worker_command_queue_drops"], 3);
    // The neighbouring counter must stay put. A rename that aliased the drop
    // field onto the poison key would satisfy every assertion about the drop
    // field alone while reporting a lossless recovery as a lost command.
    assert_eq!(
        value["worker_command_queue_poison_recoveries"], 0,
        "the capacity-drop field must not serialize onto the poison key"
    );
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.worker_command_queue_drops, 3);

    // Pre-#6929 payload (key absent) must decode with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("worker_command_queue_drops")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#6929 payload decodes");
    assert_eq!(legacy.worker_command_queue_drops, 0);
}

// #18529: handshake-relay status fields retain the exact Go wire keys,
// round-trip their counters, and default when omitted by an older helper.
#[test]
fn process_status_handshake_relay_counters_roundtrip_18529() {
    let status = ProcessStatus {
        handshake_relay_outbox_drops_total: 11,
        handshake_relay_refused_total: 13,
        handshake_relay_lock_attempts_total: 17,
        handshake_relay_lock_contended_total: 19,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    for (key, want) in [
        ("handshake_relay_outbox_drops_total", 11),
        ("handshake_relay_refused_total", 13),
        ("handshake_relay_lock_attempts_total", 17),
        ("handshake_relay_lock_contended_total", 19),
    ] {
        assert_eq!(value[key], want);
    }
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.handshake_relay_outbox_drops_total, 11);
    assert_eq!(back.handshake_relay_refused_total, 13);
    assert_eq!(back.handshake_relay_lock_attempts_total, 17);
    assert_eq!(back.handshake_relay_lock_contended_total, 19);

    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    let object = legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object");
    for key in [
        "handshake_relay_outbox_drops_total",
        "handshake_relay_refused_total",
        "handshake_relay_lock_attempts_total",
        "handshake_relay_lock_contended_total",
    ] {
        object.remove(key).expect("new key present before strip");
    }
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#18529 payload decodes");
    assert_eq!(legacy.handshake_relay_outbox_drops_total, 0);
    assert_eq!(legacy.handshake_relay_refused_total, 0);
    assert_eq!(legacy.handshake_relay_lock_attempts_total, 0);
    assert_eq!(legacy.handshake_relay_lock_contended_total, 0);
}

#[test]
fn process_status_tx_completion_counters_roundtrip_9900() {
    let status = ProcessStatus {
        tx_completion_skew: 3,
        tx_completion_invalid: 5,
        tx_completion_duplicate: 13,
        fill_invalid: 7,
        worker_command_queue_shed: 11,
        server_state_poison_recoveries: 17,
        server_handler_panics: 19,
        reinject_handler_panics: 23,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["tx_completion_skew"], 3);
    assert_eq!(value["tx_completion_invalid"], 5);
    assert_eq!(value["tx_completion_duplicate"], 13);
    assert_eq!(value["fill_invalid"], 7);
    assert_eq!(value["worker_command_queue_shed"], 11);
    assert_eq!(value["server_state_poison_recoveries"], 17);
    assert_eq!(value["server_handler_panics"], 19);
    assert_eq!(value["reinject_handler_panics"], 23);

    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.tx_completion_skew, 3);
    assert_eq!(back.tx_completion_invalid, 5);
    assert_eq!(back.tx_completion_duplicate, 13);
    assert_eq!(back.fill_invalid, 7);
    assert_eq!(back.worker_command_queue_shed, 11);
    assert_eq!(back.server_state_poison_recoveries, 17);
    assert_eq!(back.server_handler_panics, 19);
    assert_eq!(back.reinject_handler_panics, 23);

    // Pre-#9900 payload (keys absent) must decode with zero defaults.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    {
        let obj = legacy_value
            .as_object_mut()
            .expect("ProcessStatus serializes to an object");
        obj.remove("tx_completion_skew")
            .expect("new key present before strip");
        obj.remove("tx_completion_invalid")
            .expect("new key present before strip");
        obj.remove("tx_completion_duplicate")
            .expect("new key present before strip");
        obj.remove("fill_invalid")
            .expect("new key present before strip");
        obj.remove("worker_command_queue_shed")
            .expect("new key present before strip");
        obj.remove("server_state_poison_recoveries")
            .expect("new key present before strip");
        obj.remove("server_handler_panics")
            .expect("new key present before strip");
        obj.remove("reinject_handler_panics")
            .expect("new key present before strip");
    }
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#9900 payload decodes");
    assert_eq!(legacy.tx_completion_skew, 0);
    assert_eq!(legacy.tx_completion_invalid, 0);
    assert_eq!(legacy.tx_completion_duplicate, 0);
    assert_eq!(legacy.fill_invalid, 0);
    assert_eq!(legacy.worker_command_queue_shed, 0);
    assert_eq!(legacy.server_state_poison_recoveries, 0);
    assert_eq!(legacy.server_handler_panics, 0);
    assert_eq!(legacy.reinject_handler_panics, 0);
}

// #9720: round-trip + backward-compat pin for the per-command split of the
// worker-command-queue drops aggregate (RG-transition demote/refresh/vacate).
// The JSON status carries these now; Prometheus export is a follow-up, so
// there is no Go wire-lockstep twin yet — this end pins the serialize/decode
// behaviour including that an older payload without the keys still decodes.
#[test]
fn process_status_ha_transition_dropped_roundtrip_9720() {
    let status = ProcessStatus {
        ha_transition_demote_dropped: 3,
        ha_transition_refresh_dropped: 5,
        ha_transition_vacate_dropped: 7,
        ha_transition_demote_stale_skipped: 11,
        ha_transition_refresh_stale_skipped: 13,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["ha_transition_demote_dropped"], 3);
    assert_eq!(value["ha_transition_refresh_dropped"], 5);
    assert_eq!(value["ha_transition_vacate_dropped"], 7);
    assert_eq!(value["ha_transition_demote_stale_skipped"], 11);
    assert_eq!(value["ha_transition_refresh_stale_skipped"], 13);
    // The neighbouring aggregate must stay put: a rename aliasing a
    // per-command field onto the aggregate key would double-count every
    // transition refusal in the operator's top-line number.
    assert_eq!(
        value["worker_command_queue_drops"], 0,
        "the per-command fields must not serialize onto the aggregate key"
    );
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.ha_transition_demote_dropped, 3);
    assert_eq!(back.ha_transition_refresh_dropped, 5);
    assert_eq!(back.ha_transition_vacate_dropped, 7);
    assert_eq!(back.ha_transition_demote_stale_skipped, 11);
    assert_eq!(back.ha_transition_refresh_stale_skipped, 13);

    // Pre-#9720 payload (keys absent) must decode with zero defaults.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    {
        let obj = legacy_value
            .as_object_mut()
            .expect("ProcessStatus serializes to an object");
        obj.remove("ha_transition_demote_dropped")
            .expect("new key present before strip");
        obj.remove("ha_transition_refresh_dropped")
            .expect("new key present before strip");
        obj.remove("ha_transition_vacate_dropped")
            .expect("new key present before strip");
        obj.remove("ha_transition_demote_stale_skipped")
            .expect("new key present before strip");
        obj.remove("ha_transition_refresh_stale_skipped")
            .expect("new key present before strip");
    }
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#9720 payload decodes");
    assert_eq!(legacy.ha_transition_demote_dropped, 0);
    assert_eq!(legacy.ha_transition_refresh_dropped, 0);
    assert_eq!(legacy.ha_transition_vacate_dropped, 0);
    assert_eq!(legacy.ha_transition_demote_stale_skipped, 0);
    assert_eq!(legacy.ha_transition_refresh_stale_skipped, 0);
}

// #2402/#6641: round-trip + backward-compat pin for the shared-session
// poison-recovery counter. The wire key feeds
// pkg/dataplane/userspace/protocol_status.go and the Prometheus counter
// `xpf_userspace_shared_session_poison_recoveries_total`. A key rename on
// either side decodes silently as zero, which for THIS counter reads as
// "no worker panic ever touched HA session state" -- the exact reassuring
// value the defect already produced, so the tag is pinned on both sides.
#[test]
fn process_status_shared_session_poison_recoveries_roundtrip() {
    let status = ProcessStatus {
        shared_session_poison_recoveries: 7,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["shared_session_poison_recoveries"], 7);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.shared_session_poison_recoveries, 7);

    // Pre-#6641 payload (key absent) must decode with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("shared_session_poison_recoveries")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#6641 payload decodes");
    assert_eq!(legacy.shared_session_poison_recoveries, 0);
}

// #19153 fold 2 (r24 P3): round-trip + backward-compat pin for the
// materialize-divergence drop counter. The wire key feeds
// pkg/dataplane/userspace/protocol_status.go and the Prometheus counter
// `xpf_userspace_materialize_divergence_drops_total`, which a gate reads to
// check that a normal takeover drops nothing here. A key rename on either side
// decodes silently as zero, the reassuring value the gate is looking for, so
// the tag is pinned on both sides (Go: `TestMaterializeDivergenceStatusWire19153`).
#[test]
fn process_status_materialize_divergence_drops_roundtrip_19153() {
    let status = ProcessStatus {
        materialize_divergence_drops: 19153,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["materialize_divergence_drops"], 19153);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.materialize_divergence_drops, 19153);

    // An older helper's payload (key absent) decodes with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("materialize_divergence_drops")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("older payload decodes");
    assert_eq!(legacy.materialize_divergence_drops, 0);
}

// #19173 fold (r24 P3-2): round-trip + backward-compat pin for the
// replaced-row flow-cache refusal counter. The wire key feeds
// pkg/dataplane/userspace/protocol_status.go and the Prometheus counter
// `xpf_userspace_flow_cache_replaced_evictions_total`. A key rename on either
// side decodes silently as zero, which reads as "no replacements", so the tag
// is pinned on both sides (Go: `TestFlowCacheReplacedEvictionsStatusWire19173`).
#[test]
fn process_status_flow_cache_replaced_evictions_roundtrip_19173() {
    let status = ProcessStatus {
        flow_cache_replaced_evictions: 19173,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["flow_cache_replaced_evictions"], 19173);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.flow_cache_replaced_evictions, 19173);

    // An older helper's payload (key absent) decodes with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("flow_cache_replaced_evictions")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("older payload decodes");
    assert_eq!(legacy.flow_cache_replaced_evictions, 0);
}

// #19149: round-trip + backward-compat pin for the synced-promotion
// install-permit deferral counter. The wire key feeds
// pkg/dataplane/userspace/protocol_status.go and the Prometheus counter
// `xpf_userspace_synced_promotion_deferred_permit_total`. A key rename on
// either side decodes silently as zero, which hides promotion deferrals after
// a takeover, so the tag is pinned on both sides (Go:
// `TestSyncedPromotionDeferredPermitStatusWire19149`).
#[test]
fn process_status_synced_promotion_deferred_permit_roundtrip_19149() {
    let status = ProcessStatus {
        synced_promotion_deferred_permit: 19149,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["synced_promotion_deferred_permit"], 19149);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.synced_promotion_deferred_permit, 19149);

    // An older helper's payload (key absent) decodes with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("synced_promotion_deferred_permit")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("older payload decodes");
    assert_eq!(legacy.synced_promotion_deferred_permit, 0);
}

// #2315: round-trip + backward-compat pin for the GRE-decap RFC 6040
// §4.2 illegal-combination drop counter. The wire key feeds
// pkg/dataplane/userspace/protocol.go and the Prometheus counter
// `xpf_userspace_gre_decap_ecn_illegal_drops_total`.
#[test]
fn process_status_gre_decap_ecn_illegal_drops_roundtrip() {
    let status = ProcessStatus {
        gre_decap_ecn_illegal_drops_total: 5,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["gre_decap_ecn_illegal_drops_total"], 5);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.gre_decap_ecn_illegal_drops_total, 5);

    // Pre-#2315 payload (key absent) must decode with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("gre_decap_ecn_illegal_drops_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#2315 payload decodes");
    assert_eq!(legacy.gre_decap_ecn_illegal_drops_total, 0);
}

// #2317: round-trip + backward-compat pin for the WG-decap RFC 6040
// §4.2 illegal-combination drop counter. The wire key feeds
// pkg/dataplane/userspace/protocol.go and the Prometheus counter
// `xpf_userspace_wg_decap_ecn_illegal_drops_total`.
#[test]
fn process_status_wg_decap_ecn_illegal_drops_roundtrip() {
    let status = ProcessStatus {
        wg_decap_ecn_illegal_drops_total: 7,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["wg_decap_ecn_illegal_drops_total"], 7);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.wg_decap_ecn_illegal_drops_total, 7);

    // Pre-#2317 payload (key absent) must decode with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("wg_decap_ecn_illegal_drops_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#2317 payload decodes");
    assert_eq!(legacy.wg_decap_ecn_illegal_drops_total, 0);
}

// #2331: round-trip + backward-compat pin for the native-GRE encap
// DF-set oversized-outer drop counter. The wire key feeds
// pkg/dataplane/userspace/protocol.go and the Prometheus counter
// `xpf_userspace_gre_encap_df_oversize_drops_total`.
#[test]
fn process_status_gre_encap_df_oversize_drops_roundtrip() {
    let status = ProcessStatus {
        gre_encap_df_oversize_drops_total: 9,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["gre_encap_df_oversize_drops_total"], 9);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.gre_encap_df_oversize_drops_total, 9);

    // Pre-#2331 payload (key absent) must decode with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("gre_encap_df_oversize_drops_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#2331 payload decodes");
    assert_eq!(legacy.gre_encap_df_oversize_drops_total, 0);
}

// #2782: round-trip + backward-compat pin for the native-GRE decap
// checksum-present invalid drop counter. The wire key feeds
// pkg/dataplane/userspace/protocol.go and the Prometheus counter
// `xpf_userspace_gre_decap_checksum_invalid_drops_total`.
#[test]
fn process_status_gre_decap_checksum_invalid_drops_roundtrip() {
    let status = ProcessStatus {
        gre_decap_checksum_invalid_drops_total: 12,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["gre_decap_checksum_invalid_drops_total"], 12);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.gre_decap_checksum_invalid_drops_total, 12);

    // Pre-#2782 payload (key absent) must decode with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("gre_decap_checksum_invalid_drops_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#2782 payload decodes");
    assert_eq!(legacy.gre_decap_checksum_invalid_drops_total, 0);
}

// #6842: round-trip + backward-compat pin for the native-GRE decap
// unsupported-version REFUSAL counter (RFC 2637 / PPTP enhanced GRE is
// version 1). The wire key feeds pkg/dataplane/userspace/protocol_status.go
// and the Prometheus counter
// `xpf_userspace_gre_decap_unsupported_version_refusals_total`.
#[test]
fn process_status_gre_decap_unsupported_version_refusals_roundtrip() {
    let status = ProcessStatus {
        gre_decap_unsupported_version_refusals_total: 12,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["gre_decap_unsupported_version_refusals_total"], 12);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.gre_decap_unsupported_version_refusals_total, 12);

    // Pre-#6842 payload (key absent) must decode with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("gre_decap_unsupported_version_refusals_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#6842 payload decodes");
    assert_eq!(legacy.gre_decap_unsupported_version_refusals_total, 0);
}

// #10865: the PT/nibble mismatch refusal counter is additive to ProcessStatus.
#[test]
fn process_status_gre_decap_pt_nibble_mismatch_refusals_roundtrip() {
    let status = ProcessStatus {
        gre_decap_pt_nibble_mismatch_refusals_total: 17,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["gre_decap_pt_nibble_mismatch_refusals_total"], 17);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.gre_decap_pt_nibble_mismatch_refusals_total, 17);

    // A pre-#10865 ProcessStatus payload decodes with the additive field at 0.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("gre_decap_pt_nibble_mismatch_refusals_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#10865 payload decodes");
    assert_eq!(legacy.gre_decap_pt_nibble_mismatch_refusals_total, 0);
}

#[test]
fn process_status_gre_outer_frag_drops_roundtrip() {
    let status = ProcessStatus {
        gre_outer_frag_drops_total: 19,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["gre_outer_frag_drops_total"], 19);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.gre_outer_frag_drops_total, 19);
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("gre_outer_frag_drops_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#14645 payload decodes");
    assert_eq!(legacy.gre_outer_frag_drops_total, 0);
}

#[test]
fn process_status_gre_reassembled_decap_refusals_roundtrip() {
    let status = ProcessStatus {
        gre_reassembled_decap_refusals_total: 23,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["gre_reassembled_decap_refusals_total"], 23);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.gre_reassembled_decap_refusals_total, 23);
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("gre_reassembled_decap_refusals_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#15095 payload decodes");
    assert_eq!(legacy.gre_reassembled_decap_refusals_total, 0);
}

// #2472: round-trip + backward-compat pin for the per-reason
// generated-error rate-limit drop counters. The wire keys feed
// pkg/dataplane/userspace/protocol.go and the Prometheus counters
// `xpf_userspace_{time_exceeded,packet_too_big,reject}_rate_limited_total`.
#[test]
fn process_status_generated_error_rate_limited_roundtrip() {
    let status = ProcessStatus {
        time_exceeded_rate_limited_total: 11,
        packet_too_big_rate_limited_total: 12,
        reject_rate_limited_total: 13,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["time_exceeded_rate_limited_total"], 11);
    assert_eq!(value["packet_too_big_rate_limited_total"], 12);
    assert_eq!(value["reject_rate_limited_total"], 13);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.time_exceeded_rate_limited_total, 11);
    assert_eq!(back.packet_too_big_rate_limited_total, 12);
    assert_eq!(back.reject_rate_limited_total, 13);

    // Pre-#2472 payload (keys absent) must decode with zero defaults.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    let obj = legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object");
    obj.remove("time_exceeded_rate_limited_total")
        .expect("new key present before strip");
    obj.remove("packet_too_big_rate_limited_total")
        .expect("new key present before strip");
    obj.remove("reject_rate_limited_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#2472 payload decodes");
    assert_eq!(legacy.time_exceeded_rate_limited_total, 0);
    assert_eq!(legacy.packet_too_big_rate_limited_total, 0);
    assert_eq!(legacy.reject_rate_limited_total, 0);
}

// #1760 W3': round-trip + backward-compat pin for the shared-map NAT
// reverse-key displacement counter. The wire key feeds
// pkg/dataplane/userspace/protocol.go and the Prometheus counter
// `xpf_userspace_session_nat_reverse_key_shared_displacements_total`.
/// #6751 PR 2/3: the three interface-mode SNAT registry counters round-trip on
/// the helper status wire under their exact serde keys, and an OLD helper that
/// omits them decodes to 0 rather than failing the whole status parse (#1961
/// additive-counter rule). Each carries a DISTINCT value so a rename that
/// crossed two keys cannot pass.
#[test]
fn process_status_interface_snat_registry_counters_roundtrip_6751() {
    let status = ProcessStatus {
        interface_snat_pat_collisions_total: 11,
        interface_snat_identity_exhaustion_total: 13,
        interface_snat_sync_identity_conflict_drops_total: 19,
        interface_snat_registry_cap_exhaustion_total: 17,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize");
    assert_eq!(value["interface_snat_pat_collisions_total"], 11);
    assert_eq!(value["interface_snat_identity_exhaustion_total"], 13);
    assert_eq!(
        value["interface_snat_sync_identity_conflict_drops_total"],
        19
    );
    assert_eq!(value["interface_snat_registry_cap_exhaustion_total"], 17);
    let back: ProcessStatus = serde_json::from_value(value.clone()).expect("deserialize");
    assert_eq!(back.interface_snat_pat_collisions_total, 11);
    assert_eq!(back.interface_snat_identity_exhaustion_total, 13);
    assert_eq!(back.interface_snat_sync_identity_conflict_drops_total, 19);
    assert_eq!(back.interface_snat_registry_cap_exhaustion_total, 17);

    // Old-helper compatibility: all four keys absent -> 0, parse still OK.
    let mut obj = value.as_object().expect("object").clone();
    obj.remove("interface_snat_pat_collisions_total");
    obj.remove("interface_snat_identity_exhaustion_total");
    obj.remove("interface_snat_sync_identity_conflict_drops_total");
    obj.remove("interface_snat_registry_cap_exhaustion_total");
    let legacy: ProcessStatus =
        serde_json::from_value(serde_json::Value::Object(obj)).expect("legacy status parses");
    assert_eq!(legacy.interface_snat_pat_collisions_total, 0);
    assert_eq!(legacy.interface_snat_identity_exhaustion_total, 0);
    assert_eq!(legacy.interface_snat_sync_identity_conflict_drops_total, 0);
    assert_eq!(legacy.interface_snat_registry_cap_exhaustion_total, 0);
}

#[test]
fn process_status_nat_reverse_key_shared_displacements_roundtrip() {
    let status = ProcessStatus {
        nat_reverse_key_shared_displacements_total: 7,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["nat_reverse_key_shared_displacements_total"], 7);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.nat_reverse_key_shared_displacements_total, 7);

    // Pre-#1760-W3' payload (key absent) must decode with a zero default.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object")
        .remove("nat_reverse_key_shared_displacements_total")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#1760-W3' payload decodes");
    assert_eq!(legacy.nat_reverse_key_shared_displacements_total, 0);
}

// #1861: round-trip + backward-compat pin for the install-refusal trio
// (transactional session install). The wire keys feed
// pkg/dataplane/userspace/protocol.go and the Prometheus counters
// `xpf_userspace_session_create_drops_total` /
// `xpf_userspace_session_install_admission_refused_total` /
// `xpf_userspace_session_install_partial_total` (+ per-worker copies).
#[test]
fn install_refusal_trio_roundtrip_and_key_absent_defaults() {
    let status = ProcessStatus {
        session_create_drops: 7,
        session_install_admission_refused: 5,
        session_install_partial: 1,
        pptp_unassociated_packets: 11,
        pptp_expired_idle: 13,
        pptp_handle_collisions: 17,
        pptp_allocator_collisions: 19,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["session_create_drops"], 7);
    assert_eq!(value["session_install_admission_refused"], 5);
    assert_eq!(value["session_install_partial"], 1);
    assert_eq!(value["pptp_unassociated_packets"], 11);
    assert_eq!(value["pptp_expired_idle"], 13);
    assert_eq!(value["pptp_handle_collisions"], 17);
    assert_eq!(value["pptp_allocator_collisions"], 19);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.session_create_drops, 7);
    assert_eq!(back.session_install_admission_refused, 5);
    assert_eq!(back.session_install_partial, 1);
    assert_eq!(back.pptp_unassociated_packets, 11);
    assert_eq!(back.pptp_expired_idle, 13);
    assert_eq!(back.pptp_handle_collisions, 17);
    assert_eq!(back.pptp_allocator_collisions, 19);

    // Pre-#1861 payload (keys absent) must decode with zero defaults.
    let mut legacy_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    let obj = legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object");
    for key in [
        "session_create_drops",
        "session_install_admission_refused",
        "session_install_partial",
        "pptp_unassociated_packets",
        "pptp_expired_idle",
        "pptp_handle_collisions",
        "pptp_allocator_collisions",
    ] {
        obj.remove(key).expect("new key present before strip");
    }
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#1861 payload decodes");
    assert_eq!(legacy.session_create_drops, 0);
    assert_eq!(legacy.session_install_admission_refused, 0);
    assert_eq!(legacy.session_install_partial, 0);

    // Same contract for the per-worker WorkerRuntimeStatus copies.
    let worker = WorkerRuntimeStatus {
        session_create_drops: 3,
        session_install_admission_refused: 2,
        session_install_partial: 1,
        pptp_unassociated_packets: 23,
        pptp_expired_idle: 29,
        pptp_handle_collisions: 31,
        pptp_allocator_collisions: 37,
        ..Default::default()
    };
    let value = serde_json::to_value(&worker).expect("serialize WorkerRuntimeStatus to Value");
    assert_eq!(value["session_create_drops"], 3);
    assert_eq!(value["pptp_unassociated_packets"], 23);
    assert_eq!(value["pptp_expired_idle"], 29);
    assert_eq!(value["pptp_handle_collisions"], 31);
    assert_eq!(value["pptp_allocator_collisions"], 37);
    let back: WorkerRuntimeStatus =
        serde_json::from_value(value).expect("deserialize WorkerRuntimeStatus");
    assert_eq!(back.session_create_drops, 3);
    assert_eq!(back.session_install_admission_refused, 2);
    assert_eq!(back.session_install_partial, 1);
    assert_eq!(back.pptp_unassociated_packets, 23);
    assert_eq!(back.pptp_expired_idle, 29);
    assert_eq!(back.pptp_handle_collisions, 31);
    assert_eq!(back.pptp_allocator_collisions, 37);
    let mut legacy_value = serde_json::to_value(WorkerRuntimeStatus::default())
        .expect("serialize default WorkerRuntimeStatus");
    let obj = legacy_value
        .as_object_mut()
        .expect("WorkerRuntimeStatus serializes to an object");
    for key in [
        "session_create_drops",
        "session_install_admission_refused",
        "session_install_partial",
        "pptp_unassociated_packets",
        "pptp_expired_idle",
        "pptp_handle_collisions",
        "pptp_allocator_collisions",
    ] {
        obj.remove(key).expect("new key present before strip");
    }
    let legacy: WorkerRuntimeStatus =
        serde_json::from_value(legacy_value).expect("pre-#1861 worker payload decodes");
    assert_eq!(legacy.session_create_drops, 0);
    assert_eq!(legacy.session_install_admission_refused, 0);
    assert_eq!(legacy.session_install_partial, 0);
}

// #1621 plan v2 + Copilot code-r1 C4: round-trip the new cold-path
// histogram fields through serde to confirm:
//   1. Default (zero / empty) WorkerRuntimeStatus omits every
//      cold_path_* field from the wire (skip_serializing_if).
//   2. Populated cold_path_* fields survive serialize → deserialize.
//   3. clock_source String preserves "tsc" exactly.
#[test]
fn worker_runtime_status_cold_path_fields_roundtrip_default_omitted() {
    let status = WorkerRuntimeStatus::default();
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize default WorkerRuntimeStatus");
    // Every cold_path_* field MUST be absent in the JSON for a
    // default (uncalibrated) worker. This pins the wire-invariant
    // contract that pre-#1621 daemons see byte-identical payloads.
    let cold_keys = [
        // #1635 sparse v3 fields.
        "cold_path_layout_version",
        "cold_path_active_slot_ids",
        "cold_path_active_zone_from",
        "cold_path_active_zone_to",
        "cold_path_active_samples",
        "cold_path_active_sum_ns",
        "cold_path_active_buckets",
        "cold_path_active_builder_collision",
        "cold_path_overflow_active",
        "cold_path_sample_phase",
        "cold_path_wrapper_underflow_count",
        "cold_path_ns_per_tsc_q32",
        "cold_path_wrapper_ns_baseline",
        "cold_path_clock_source",
        "cold_path_snapshot_failed",
    ];
    if let Some(obj) = value.as_object() {
        for k in cold_keys {
            assert!(
                !obj.contains_key(k),
                "default WorkerRuntimeStatus must omit {k} on wire; got {value}"
            );
        }
    } else {
        panic!("expected JSON object, got {value:?}");
    }
}

#[test]
fn worker_runtime_status_cold_path_fields_roundtrip_populated() {
    // #1635 sparse v3 encoding: two active zone-pair slots.
    let buckets_a = {
        let mut b = vec![0u64; 48];
        b[5] = 42;
        b[6] = 100;
        b
    };
    let buckets_b = {
        let mut b = vec![0u64; 48];
        b[0] = 7;
        b
    };

    let status = WorkerRuntimeStatus {
        worker_id: 2,
        cold_path_layout_version: 3,
        cold_path_active_slot_ids: vec![0, 5],
        cold_path_active_zone_from: vec![1, 2],
        cold_path_active_zone_to: vec![3, 4],
        cold_path_active_samples: vec![142, 7],
        cold_path_active_sum_ns: vec![12345, 700],
        cold_path_active_buckets: vec![buckets_a.clone(), buckets_b.clone()],
        cold_path_active_builder_collision: vec![false, false],
        cold_path_overflow_active: true,
        cold_path_sample_phase: 50_000,
        cold_path_wrapper_underflow_count: 3,
        cold_path_ns_per_tsc_q32: 1_871_674_289,
        cold_path_wrapper_ns_baseline: 45,
        cold_path_clock_source: "tsc".into(),
        cold_path_snapshot_failed: 2,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize populated");
    // Spot-check a few fields are present + correctly nested.
    assert_eq!(value["cold_path_layout_version"], 3);
    assert_eq!(value["cold_path_sample_phase"], 50_000);
    assert_eq!(value["cold_path_clock_source"], "tsc");
    assert_eq!(value["cold_path_snapshot_failed"], 2);
    assert_eq!(value["cold_path_active_zone_from"][0], 1);
    assert_eq!(value["cold_path_active_zone_to"][1], 4);
    assert_eq!(value["cold_path_active_samples"][0], 142);
    assert_eq!(value["cold_path_active_buckets"][0][5], 42);
    assert_eq!(value["cold_path_active_buckets"][0][6], 100);
    assert_eq!(value["cold_path_overflow_active"], true);

    // Round-trip back.
    let back: WorkerRuntimeStatus = serde_json::from_value(value).expect("deserialize");
    assert_eq!(back.cold_path_layout_version, 3);
    assert_eq!(back.cold_path_active_slot_ids, vec![0, 5]);
    assert_eq!(back.cold_path_active_zone_from, vec![1, 2]);
    assert_eq!(back.cold_path_active_zone_to, vec![3, 4]);
    assert_eq!(back.cold_path_active_samples, vec![142, 7]);
    assert_eq!(back.cold_path_active_sum_ns, vec![12345, 700]);
    assert_eq!(back.cold_path_active_buckets, vec![buckets_a, buckets_b]);
    assert_eq!(back.cold_path_active_builder_collision, vec![false, false]);
    assert!(back.cold_path_overflow_active);
    assert_eq!(back.cold_path_sample_phase, 50_000);
    assert_eq!(back.cold_path_wrapper_underflow_count, 3);
    assert_eq!(back.cold_path_ns_per_tsc_q32, 1_871_674_289);
    assert_eq!(back.cold_path_wrapper_ns_baseline, 45);
    assert_eq!(back.cold_path_clock_source, "tsc");
    assert_eq!(back.cold_path_snapshot_failed, 2);
}

// #1782 Step-1: round-trip + backward-compat (key-absent) pin for the
// cold-start CoS instruments on WorkerRuntimeStatus. The wire keys feed
// pkg/dataplane/userspace/protocol.go and the Prometheus families
// xpf_userspace_worker_cos_wheel_ticks_advanced_{total,max} and
// xpf_userspace_worker_cos_queue_lease_undergrant_total{cause}.
#[test]
fn worker_runtime_status_session_gc_counters_roundtrip_13281() {
    let status = WorkerRuntimeStatus {
        session_gc_scanned: 1,
        session_gc_dropped_gone: 2,
        session_gc_dropped_stale: 3,
        session_gc_re_bucketed: 4,
        session_gc_held_standby: 5,
        session_gc_reaped_stale_synced: 6,
        session_gc_healed_on_promote: 7,
        session_gc_aged_owner_rg_zero_active_node: 8,
        session_gc_kept_alive_by_companion: 9,
        session_gc_expired: 10,
        ..WorkerRuntimeStatus::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize status");
    for key in [
        "session_gc_scanned",
        "session_gc_dropped_gone",
        "session_gc_dropped_stale",
        "session_gc_re_bucketed",
        "session_gc_held_standby",
        "session_gc_reaped_stale_synced",
        "session_gc_healed_on_promote",
        "session_gc_aged_owner_rg_zero_active_node",
        "session_gc_kept_alive_by_companion",
        "session_gc_expired",
    ] {
        assert!(value.get(key).is_some(), "missing session GC key {key}");
    }
    let decoded: WorkerRuntimeStatus = serde_json::from_value(value).expect("deserialize status");
    assert_eq!(decoded.session_gc_scanned, 1);
    assert_eq!(decoded.session_gc_dropped_gone, 2);
    assert_eq!(decoded.session_gc_dropped_stale, 3);
    assert_eq!(decoded.session_gc_re_bucketed, 4);
    assert_eq!(decoded.session_gc_held_standby, 5);
    assert_eq!(decoded.session_gc_reaped_stale_synced, 6);
    assert_eq!(decoded.session_gc_healed_on_promote, 7);
    assert_eq!(decoded.session_gc_aged_owner_rg_zero_active_node, 8);
    assert_eq!(decoded.session_gc_kept_alive_by_companion, 9);
    assert_eq!(decoded.session_gc_expired, 10);
}

#[test]
fn worker_runtime_status_cos_coldstart_counters_roundtrip() {
    let status = WorkerRuntimeStatus {
        cos_wheel_ticks_advanced_total: 1_000_001,
        cos_wheel_ticks_advanced_max: 999_999,
        cos_queue_lease_undergrant_seqlock_give_up: 1,
        cos_queue_lease_undergrant_cap_zero: 2,
        cos_queue_lease_undergrant_epoch_rotated: 3,
        cos_queue_lease_undergrant_share_exhausted: 4,
        cos_queue_lease_undergrant_class_cap: 5,
        cos_queue_lease_undergrant_outstanding_cap: 6,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize WorkerRuntimeStatus to Value");
    let keys = [
        ("cos_wheel_ticks_advanced_total", 1_000_001u64),
        ("cos_wheel_ticks_advanced_max", 999_999),
        ("cos_queue_lease_undergrant_seqlock_give_up", 1),
        ("cos_queue_lease_undergrant_cap_zero", 2),
        ("cos_queue_lease_undergrant_epoch_rotated", 3),
        ("cos_queue_lease_undergrant_share_exhausted", 4),
        ("cos_queue_lease_undergrant_class_cap", 5),
        ("cos_queue_lease_undergrant_outstanding_cap", 6),
    ];
    for (key, want) in keys {
        assert_eq!(value[key], want, "wire key {key}");
    }
    let back: WorkerRuntimeStatus =
        serde_json::from_value(value).expect("deserialize WorkerRuntimeStatus");
    assert_eq!(back.cos_wheel_ticks_advanced_total, 1_000_001);
    assert_eq!(back.cos_wheel_ticks_advanced_max, 999_999);
    assert_eq!(back.cos_queue_lease_undergrant_seqlock_give_up, 1);
    assert_eq!(back.cos_queue_lease_undergrant_cap_zero, 2);
    assert_eq!(back.cos_queue_lease_undergrant_epoch_rotated, 3);
    assert_eq!(back.cos_queue_lease_undergrant_share_exhausted, 4);
    assert_eq!(back.cos_queue_lease_undergrant_class_cap, 5);
    assert_eq!(back.cos_queue_lease_undergrant_outstanding_cap, 6);

    // Pre-#1782-Step-1 payload (keys absent) must decode with zero
    // defaults — the mixed-version back-compat contract.
    let mut legacy_value = serde_json::to_value(WorkerRuntimeStatus::default())
        .expect("serialize default WorkerRuntimeStatus");
    for (key, _) in keys {
        legacy_value
            .as_object_mut()
            .expect("WorkerRuntimeStatus serializes to an object")
            .remove(key)
            .unwrap_or_else(|| panic!("new key {key} present before strip"));
    }
    let legacy: WorkerRuntimeStatus =
        serde_json::from_value(legacy_value).expect("pre-Step-1 payload decodes");
    assert_eq!(legacy.cos_wheel_ticks_advanced_total, 0);
    assert_eq!(legacy.cos_wheel_ticks_advanced_max, 0);
    assert_eq!(legacy.cos_queue_lease_undergrant_seqlock_give_up, 0);
    assert_eq!(legacy.cos_queue_lease_undergrant_cap_zero, 0);
    assert_eq!(legacy.cos_queue_lease_undergrant_epoch_rotated, 0);
    assert_eq!(legacy.cos_queue_lease_undergrant_share_exhausted, 0);
    assert_eq!(legacy.cos_queue_lease_undergrant_class_cap, 0);
    assert_eq!(legacy.cos_queue_lease_undergrant_outstanding_cap, 0);
}

#[test]
fn source_nat_persistent_fields_roundtrip() {
    let rule = SourceNATRuleSnapshot {
        name: "snat".into(),
        pool_name: "pool1".into(),
        persistent_nat: true,
        persistent_nat_permit_any_remote_host: true,
        persistent_nat_inactivity_timeout: 600,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&rule).expect("serialize SourceNATRuleSnapshot");
    assert_eq!(value["persistent_nat"], true);
    assert_eq!(value["persistent_nat_permit_any_remote_host"], true);
    assert_eq!(value["persistent_nat_inactivity_timeout"], 600);
    let back: SourceNATRuleSnapshot =
        serde_json::from_value(value).expect("deserialize SourceNATRuleSnapshot");
    assert!(back.persistent_nat);
    assert!(back.persistent_nat_permit_any_remote_host);
    assert_eq!(back.persistent_nat_inactivity_timeout, 600);
}

#[test]
fn process_status_source_nat_pool_status_roundtrip() {
    let status = ProcessStatus {
        source_nat_pools: vec![SourceNatPoolStatus {
            rule_name: "snat".into(),
            pool_name: "pool1".into(),
            persistent_nat: true,
            live_flows: 2,
            used_ports: 1,
            persistent_leases: 1,
            allocations_total: 1,
            reuses_total: 3,
            exhaustion_total: 5,
            allocator_id: 7,
            ..Default::default()
        }],
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize ProcessStatus");
    assert_eq!(value["source_nat_pools"][0]["pool_name"], "pool1");
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.source_nat_pools.len(), 1);
    assert_eq!(back.source_nat_pools[0].exhaustion_total, 5);
    assert_eq!(
        back.source_nat_pools[0].allocator_id, 7,
        "#9902 F-026: allocator instance id must survive the status wire"
    );
}

#[test]
fn inject_packet_request_tuple_metadata_wire_roundtrip() {
    let req = InjectPacketRequest {
        slot: 7,
        packet_length: 128,
        addr_family: libc::AF_INET as u8,
        protocol: 1,
        config_generation: 11,
        fib_generation: 12,
        metadata_valid: true,
        destination_ip: "172.16.80.200".into(),
        emit_on_wire: true,
        tuple_metadata_version: INJECT_PACKET_TUPLE_PROTOCOL_VERSION,
        source_ip: "172.16.80.8".into(),
        source_port: Some(4660),
        destination_port: Some(0),
    };
    let value: serde_json::Value =
        serde_json::to_value(&req).expect("serialize InjectPacketRequest to Value");
    let obj = value
        .as_object()
        .expect("InjectPacketRequest serializes as object");
    for key in [
        "tuple_metadata_version",
        "source_ip",
        "source_port",
        "destination_port",
    ] {
        assert!(
            obj.contains_key(key),
            "InjectPacketRequest wire key `{key}` missing: {value}"
        );
    }
    let back: InjectPacketRequest =
        serde_json::from_value(value).expect("deserialize InjectPacketRequest");
    assert_eq!(
        back.tuple_metadata_version,
        INJECT_PACKET_TUPLE_PROTOCOL_VERSION
    );
    assert_eq!(back.source_ip, "172.16.80.8");
    assert_eq!(back.source_port, Some(4660));
    assert_eq!(back.destination_port, Some(0));
}

#[test]
fn inject_packet_request_legacy_tuple_metadata_defaults_absent() {
    let legacy_json = r#"{
        "slot": 7,
        "packet_length": 128,
        "addr_family": 2,
        "protocol": 1,
        "metadata_valid": true,
        "destination_ip": "172.16.80.200",
        "emit_on_wire": true
    }"#;
    let req: InjectPacketRequest =
        serde_json::from_str(legacy_json).expect("legacy InjectPacketRequest decodes");
    assert_eq!(req.tuple_metadata_version, 0);
    assert_eq!(req.source_ip, "");
    assert_eq!(req.source_port, None);
    assert_eq!(req.destination_port, None);
}

// #825 plan §3.9 test #5: wire-format round-trip for
// BindingStatus. Construct with non-zero values on all four
// kick-latency fields, serialize, deserialize, assert equality.
// Companion to the BindingCountersSnapshot round-trip test in
// main.rs::tx_latency_hist_serialization_roundtrip — covers
// the rich BindingStatus wire shape that
// BindingCountersSnapshot projects from.
#[test]
fn tx_kick_latency_binding_status_wire_roundtrip() {
    let status = BindingStatus {
        worker_id: 3,
        slot: 7,
        ifindex: 11,
        queue_id: 2,
        tx_kick_latency_hist: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        tx_kick_latency_count: 136,
        tx_kick_latency_sum_ns: 1_234_567,
        tx_kick_retry_count: 42,
        ..Default::default()
    };

    let json = serde_json::to_string(&status).expect("serialize BindingStatus");
    let back: BindingStatus = serde_json::from_str(&json).expect("deserialize BindingStatus");
    assert_eq!(back.tx_kick_latency_hist, status.tx_kick_latency_hist);
    assert_eq!(back.tx_kick_latency_count, status.tx_kick_latency_count);
    assert_eq!(back.tx_kick_latency_sum_ns, status.tx_kick_latency_sum_ns);
    assert_eq!(back.tx_kick_retry_count, status.tx_kick_retry_count);
}

// #825 plan §3.9 test #5: pre-#825 JSON payload — fields absent
// — must deserialize with the four kick-latency fields defaulted
// to empty Vec / zero u64. This pins the additive-wire contract
// at the rich BindingStatus layer; the projection into
// BindingCountersSnapshot inherits the same defaulting.
#[test]
fn tx_kick_latency_binding_status_backward_compat() {
    // Minimum plausible BindingStatus payload predating #825.
    // All four kick-latency fields absent.
    let legacy_json = r#"{
        "worker_id": 1,
        "slot": 0,
        "ifindex": 0,
        "queue_id": 0
    }"#;
    let status: BindingStatus =
        serde_json::from_str(legacy_json).expect("pre-#825 payload decodes");
    assert!(
        status.tx_kick_latency_hist.is_empty(),
        "pre-#825 payload must default to empty Vec<u64>",
    );
    assert_eq!(status.tx_kick_latency_count, 0);
    assert_eq!(status.tx_kick_latency_sum_ns, 0);
    assert_eq!(status.tx_kick_retry_count, 0);
}

// #825 plan §3.9 test #5 final clause: From<&BindingStatus>
// propagates the four kick-latency fields onto
// BindingCountersSnapshot — pin that the projection doesn't
// silently drop any of them.
#[test]
fn tx_kick_latency_from_binding_status_propagates() {
    let status = BindingStatus {
        worker_id: 5,
        queue_id: 3,
        tx_kick_latency_hist: vec![100, 200, 300],
        tx_kick_latency_count: 600,
        tx_kick_latency_sum_ns: 987_654,
        tx_kick_retry_count: 7,
        ..Default::default()
    };

    let snap: BindingCountersSnapshot = (&status).into();
    assert_eq!(snap.tx_kick_latency_hist, status.tx_kick_latency_hist);
    assert_eq!(snap.tx_kick_latency_count, status.tx_kick_latency_count);
    assert_eq!(snap.tx_kick_latency_sum_ns, status.tx_kick_latency_sum_ns);
    assert_eq!(snap.tx_kick_retry_count, status.tx_kick_retry_count);
}

// #16242: wire round-trip + projection for the batch histograms.
#[test]
fn tx_batch_hist_binding_status_wire_roundtrip_and_projection() {
    let status = BindingStatus {
        tx_batch_hist: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        tx_batch_commits: 66,
        tx_batch_descriptors: 999,
        tx_kick_batch_hist: vec![0, 0, 1, 0, 0, 0, 0, 2, 0, 0, 3],
        tx_kick_batch_kicks: 6,
        tx_kick_batch_descriptors: 400,
        ..Default::default()
    };
    let json = serde_json::to_string(&status).expect("serialize BindingStatus");
    let back: BindingStatus = serde_json::from_str(&json).expect("deserialize BindingStatus");
    assert_eq!(back.tx_batch_hist, status.tx_batch_hist);
    assert_eq!(back.tx_batch_commits, status.tx_batch_commits);
    assert_eq!(back.tx_batch_descriptors, status.tx_batch_descriptors);
    assert_eq!(back.tx_kick_batch_hist, status.tx_kick_batch_hist);
    assert_eq!(back.tx_kick_batch_kicks, status.tx_kick_batch_kicks);
    assert_eq!(
        back.tx_kick_batch_descriptors,
        status.tx_kick_batch_descriptors
    );

    let snap: BindingCountersSnapshot = (&status).into();
    assert_eq!(snap.tx_batch_hist, status.tx_batch_hist);
    assert_eq!(snap.tx_batch_commits, status.tx_batch_commits);
    assert_eq!(snap.tx_kick_batch_hist, status.tx_kick_batch_hist);
    assert_eq!(
        snap.tx_kick_batch_descriptors,
        status.tx_kick_batch_descriptors
    );
}

#[test]
fn tx_batch_hist_binding_status_backward_compat() {
    let legacy_json = r#"{"worker_id": 1, "slot": 0, "ifindex": 0, "queue_id": 0}"#;
    let status: BindingStatus =
        serde_json::from_str(legacy_json).expect("pre-#16242 payload decodes");
    assert!(status.tx_batch_hist.is_empty());
    assert_eq!(status.tx_batch_commits, 0);
    assert!(status.tx_kick_batch_hist.is_empty());
    assert_eq!(status.tx_kick_batch_kicks, 0);
}

// #1241: pin the TX completion-ring availability wire keys at the
// rich BindingStatus layer and the lean BindingCountersSnapshot
// projection. Missing keys would decode as zeros on the Go side,
// exactly the failure mode this telemetry is meant to avoid before
// full fairness measurements.
#[test]
fn tx_completion_ring_binding_status_wire_roundtrip() {
    let status = BindingStatus {
        worker_id: 3,
        slot: 7,
        ifindex: 11,
        queue_id: 2,
        tx_completion_ring_available: 17,
        tx_completion_ring_available_max: 29,
        ..Default::default()
    };

    let json = serde_json::to_string(&status).expect("serialize BindingStatus");
    let value: serde_json::Value =
        serde_json::from_str(&json).expect("deserialize BindingStatus JSON");
    assert_eq!(value["tx_completion_ring_available"], 17);
    assert_eq!(value["tx_completion_ring_available_max"], 29);

    let back: BindingStatus = serde_json::from_str(&json).expect("deserialize BindingStatus");
    assert_eq!(back.tx_completion_ring_available, 17);
    assert_eq!(back.tx_completion_ring_available_max, 29);
}

#[test]
fn tx_completion_ring_from_binding_status_propagates() {
    let status = BindingStatus {
        worker_id: 5,
        queue_id: 3,
        tx_completion_ring_available: 31,
        tx_completion_ring_available_max: 47,
        ..Default::default()
    };

    let snap: BindingCountersSnapshot = (&status).into();
    assert_eq!(
        snap.tx_completion_ring_available,
        status.tx_completion_ring_available
    );
    assert_eq!(
        snap.tx_completion_ring_available_max,
        status.tx_completion_ring_available_max
    );
}

#[test]
fn flow_cache_capacity_binding_status_wire_roundtrip_and_projection() {
    let status = BindingStatus {
        worker_id: 3,
        slot: 7,
        ifindex: 11,
        queue_id: 2,
        active_flow_count: 53,
        flow_cache_capacity: 4096,
        ..Default::default()
    };

    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize BindingStatus to Value");
    assert_eq!(value["flow_cache_capacity"], 4096);

    let back: BindingStatus = serde_json::from_value(value).expect("deserialize BindingStatus");
    assert_eq!(back.flow_cache_capacity, status.flow_cache_capacity);

    let snap: BindingCountersSnapshot = (&status).into();
    assert_eq!(snap.active_flow_count, status.active_flow_count);
    assert_eq!(snap.flow_cache_capacity, status.flow_cache_capacity);
}

#[test]
fn mirror_counters_binding_status_wire_roundtrip_and_projection() {
    let status = BindingStatus {
        worker_id: 7,
        slot: 1,
        ifindex: 11,
        queue_id: 2,
        mirrored_packets: 5,
        mirrored_bytes: 640,
        mirror_drops_no_frame: 1,
        mirror_drops_tx_frame_reserve: 2,
        mirror_drops_no_binding: 3,
        mirror_drops_queue_full: 4,
        ..Default::default()
    };

    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize BindingStatus to Value");
    let obj = value
        .as_object()
        .expect("BindingStatus serializes as a JSON object");
    for key in [
        "mirrored_packets",
        "mirrored_bytes",
        "mirror_drops_no_frame",
        "mirror_drops_tx_frame_reserve",
        "mirror_drops_no_binding",
        "mirror_drops_queue_full",
    ] {
        assert!(
            obj.contains_key(key),
            "BindingStatus wire key `{key}` missing: {value}"
        );
    }

    let json = serde_json::to_string(&status).expect("serialize BindingStatus");
    let back: BindingStatus = serde_json::from_str(&json).expect("deserialize BindingStatus");
    assert_eq!(back.mirrored_packets, status.mirrored_packets);
    assert_eq!(back.mirrored_bytes, status.mirrored_bytes);
    assert_eq!(back.mirror_drops_no_frame, status.mirror_drops_no_frame);
    assert_eq!(
        back.mirror_drops_tx_frame_reserve,
        status.mirror_drops_tx_frame_reserve
    );
    assert_eq!(back.mirror_drops_no_binding, status.mirror_drops_no_binding);
    assert_eq!(back.mirror_drops_queue_full, status.mirror_drops_queue_full);

    let snap: BindingCountersSnapshot = (&status).into();
    assert_eq!(snap.mirrored_packets, status.mirrored_packets);
    assert_eq!(snap.mirrored_bytes, status.mirrored_bytes);
    assert_eq!(snap.mirror_drops_no_frame, status.mirror_drops_no_frame);
    assert_eq!(
        snap.mirror_drops_tx_frame_reserve,
        status.mirror_drops_tx_frame_reserve
    );
    assert_eq!(snap.mirror_drops_no_binding, status.mirror_drops_no_binding);
    assert_eq!(snap.mirror_drops_queue_full, status.mirror_drops_queue_full);
}

#[test]
fn syn_cookie_counters_binding_status_wire_roundtrip() {
    let status = BindingStatus {
        worker_id: 7,
        slot: 1,
        ifindex: 11,
        queue_id: 2,
        syn_cookie_challenges: 3,
        syn_cookie_secret_unavailable: 5,
        syn_cookie_syn_ack_sent: 7,
        syn_cookie_ack_rst_sent: 11,
        syn_cookie_reply_budget_drops: 13,
        syn_cookie_ack_valid: 17,
        syn_cookie_ack_invalid: 19,
        syn_cookie_bypass: 23,
        ..Default::default()
    };

    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize BindingStatus to Value");
    let obj = value
        .as_object()
        .expect("BindingStatus serializes as a JSON object");
    for key in [
        "syn_cookie_challenges",
        "syn_cookie_secret_unavailable",
        "syn_cookie_syn_ack_sent",
        "syn_cookie_ack_rst_sent",
        "syn_cookie_reply_budget_drops",
        "syn_cookie_ack_valid",
        "syn_cookie_ack_invalid",
        "syn_cookie_bypass",
    ] {
        assert!(
            obj.contains_key(key),
            "BindingStatus wire key `{key}` missing: {value}"
        );
    }

    let json = serde_json::to_string(&status).expect("serialize BindingStatus");
    let back: BindingStatus = serde_json::from_str(&json).expect("deserialize BindingStatus");
    assert_eq!(back.syn_cookie_challenges, status.syn_cookie_challenges);
    assert_eq!(
        back.syn_cookie_secret_unavailable,
        status.syn_cookie_secret_unavailable
    );
    assert_eq!(back.syn_cookie_syn_ack_sent, status.syn_cookie_syn_ack_sent);
    assert_eq!(back.syn_cookie_ack_rst_sent, status.syn_cookie_ack_rst_sent);
    assert_eq!(
        back.syn_cookie_reply_budget_drops,
        status.syn_cookie_reply_budget_drops
    );
    assert_eq!(back.syn_cookie_ack_valid, status.syn_cookie_ack_valid);
    assert_eq!(back.syn_cookie_ack_invalid, status.syn_cookie_ack_invalid);
    assert_eq!(back.syn_cookie_bypass, status.syn_cookie_bypass);
}

// #943 Copilot round-2 finding #3: the rich BindingStatus wire
// shape carries the two new V_min fields, but nothing pinned
// their wire keys at this layer. A future serde-rename typo
// would silently project as zeros into the Go consumer (which
// tolerates unknown fields). Round-trip + key-presence catches
// both directions of the contract here.
#[test]
fn v_min_throttle_binding_status_wire_roundtrip() {
    let status = BindingStatus {
        worker_id: 9,
        slot: 1,
        ifindex: 4,
        queue_id: 6,
        v_min_throttle_hard_cap_overrides: 71,
        v_min_throttles: 73,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize BindingStatus to Value");
    let obj = value
        .as_object()
        .expect("BindingStatus serializes as a JSON object");
    for key in ["v_min_throttle_hard_cap_overrides", "v_min_throttles"] {
        assert!(
            obj.contains_key(key),
            "BindingStatus wire key `{key}` missing: {value}"
        );
    }
    let json = serde_json::to_string(&status).expect("serialize BindingStatus");
    let back: BindingStatus = serde_json::from_str(&json).expect("deserialize BindingStatus");
    assert_eq!(
        back.v_min_throttle_hard_cap_overrides,
        status.v_min_throttle_hard_cap_overrides
    );
    assert_eq!(back.v_min_throttles, status.v_min_throttles);
}

#[test]
fn policy_rule_snapshot_scheduler_fields_round_trip() {
    let snap = PolicyRuleSnapshot {
        rule_id: "security-policy:trust:untrust:allow-web".into(),
        policy_id: 17,
        name: "allow-web".into(),
        from_zone: "trust".into(),
        to_zone: "untrust".into(),
        scheduler_name: "workhours".into(),
        inactive: true,
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["junos-http".into()],
        action: "permit".into(),
        ..Default::default()
    };

    let value: serde_json::Value =
        serde_json::to_value(&snap).expect("serialize PolicyRuleSnapshot to Value");
    assert_eq!(value["rule_id"], "security-policy:trust:untrust:allow-web");
    assert_eq!(value["policy_id"], 17);
    assert_eq!(value["scheduler_name"], "workhours");
    assert_eq!(value["inactive"], true);

    let back: PolicyRuleSnapshot =
        serde_json::from_value(value).expect("deserialize PolicyRuleSnapshot");
    assert_eq!(back.rule_id, snap.rule_id);
    assert_eq!(back.policy_id, snap.policy_id);
    assert_eq!(back.scheduler_name, snap.scheduler_name);
    assert_eq!(back.inactive, snap.inactive);
}

#[test]
fn policy_rule_snapshot_legacy_scheduler_fields_default() {
    let legacy_json = r#"{
        "name": "allow-web",
        "from_zone": "trust",
        "to_zone": "untrust",
        "source_addresses": ["any"],
        "destination_addresses": ["any"],
        "applications": ["junos-http"],
        "action": "permit"
    }"#;

    let snap: PolicyRuleSnapshot =
        serde_json::from_str(legacy_json).expect("pre-#1378 PolicyRuleSnapshot decodes");
    assert_eq!(snap.rule_id, "");
    assert_eq!(snap.policy_id, 0);
    assert_eq!(snap.scheduler_name, "");
    assert_eq!(snap.inactive, false);
}

// #915 forward-compat: a pre-#915 CoSSchedulerSnapshot
// payload (no `surplus_sharing` field) must decode with
// `surplus_sharing == false` so the runtime sees the field
// as absent = opt-out, preserving Junos `transmit-rate
// exact` hard-cap semantics for older snapshot writers.
// Codex round-1 MAJOR 3 + Gemini round-1 #7.
#[test]
fn cos_scheduler_snapshot_surplus_sharing_default_false() {
    let legacy_json = r#"{
        "name": "iperf-a",
        "transmit_rate_bytes": 125000000,
        "transmit_rate_exact": true,
        "priority": "low",
        "buffer_size_bytes": 65536
    }"#;
    let snap: CoSSchedulerSnapshot =
        serde_json::from_str(legacy_json).expect("pre-#915 CoSSchedulerSnapshot decodes");
    assert_eq!(
        snap.surplus_sharing, false,
        "surplus_sharing must default to false for pre-#915 snapshots"
    );
    assert_eq!(
        snap.equal_flow_enforcement, false,
        "equal_flow_enforcement must default to false for older snapshots"
    );
    assert_eq!(
        snap.buffer_size_percent, 0.0,
        "buffer_size_percent must default to 0 for pre-#1336 snapshots"
    );
    assert_eq!(snap.transmit_rate_exact, true);
}

#[test]
fn cos_scheduler_snapshot_surplus_sharing_round_trip_true() {
    let snap = CoSSchedulerSnapshot {
        name: "iperf-a".into(),
        transmit_rate_bytes: 125_000_000,
        transmit_rate_percent: 0.0,
        transmit_rate_exact: true,
        priority: "low".into(),
        buffer_size_bytes: 65_536,
        buffer_size_percent: 0.0,
        surplus_sharing: true,
        equal_flow_enforcement: false,
        equal_flow_target_policy: String::new(),
        codel_target_ns: 0,
        ..Default::default()
    };
    let json = serde_json::to_string(&snap).expect("serialize");
    let back: CoSSchedulerSnapshot = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.surplus_sharing, true);
}

#[test]
fn cos_scheduler_snapshot_equal_flow_enforcement_round_trip_true() {
    let snap = CoSSchedulerSnapshot {
        name: "iperf-a".into(),
        transmit_rate_bytes: 125_000_000,
        transmit_rate_percent: 0.0,
        transmit_rate_exact: true,
        priority: "low".into(),
        buffer_size_bytes: 65_536,
        buffer_size_percent: 0.0,
        surplus_sharing: false,
        equal_flow_enforcement: true,
        equal_flow_target_policy: String::new(),
        codel_target_ns: 0,
        ..Default::default()
    };
    let json = serde_json::to_string(&snap).expect("serialize");
    let back: CoSSchedulerSnapshot = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.equal_flow_enforcement, true);
}

#[test]
fn cos_scheduler_snapshot_equal_flow_target_policy_round_trip() {
    // #1746: policy string survives the wire; absent field (older
    // snapshots / unset configs) decodes to the empty default, and an
    // unset policy serializes WITHOUT the field on the Go side
    // (omitempty) — the Rust serde default keeps decode compatible.
    let snap = CoSSchedulerSnapshot {
        name: "iperf-a".into(),
        transmit_rate_bytes: 125_000_000,
        transmit_rate_percent: 0.0,
        transmit_rate_exact: true,
        priority: "low".into(),
        buffer_size_bytes: 65_536,
        buffer_size_percent: 0.0,
        surplus_sharing: false,
        equal_flow_enforcement: true,
        equal_flow_target_policy: "mean".into(),
        codel_target_ns: 0,
        ..Default::default()
    };
    let json = serde_json::to_string(&snap).expect("serialize");
    let back: CoSSchedulerSnapshot = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.equal_flow_target_policy, "mean");

    // Older snapshot without the field decodes to the default "".
    let legacy = r#"{"name":"iperf-a","transmit_rate_bytes":125000000,"transmit_rate_exact":true,"equal_flow_enforcement":true}"#;
    let back: CoSSchedulerSnapshot = serde_json::from_str(legacy).expect("legacy deserialize");
    assert_eq!(back.equal_flow_target_policy, "");
}

#[test]
fn cos_scheduler_snapshot_buffer_size_percent_round_trip() {
    let snap = CoSSchedulerSnapshot {
        name: "percent-sched".into(),
        transmit_rate_bytes: 125_000_000,
        transmit_rate_percent: 0.0,
        transmit_rate_exact: true,
        priority: "low".into(),
        buffer_size_bytes: 0,
        buffer_size_percent: 10.0,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: String::new(),
        codel_target_ns: 0,
        ..Default::default()
    };
    let json = serde_json::to_string(&snap).expect("serialize");
    assert!(
        json.contains("buffer_size_percent"),
        "percent field must be present in serialized scheduler JSON: {}",
        json
    );
    let back: CoSSchedulerSnapshot = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.buffer_size_percent, 10.0);
    assert_eq!(back.buffer_size_bytes, 0);
}

// #943 additive-wire contract: a pre-#943 BindingStatus payload
// with both V_min fields absent must decode with zero defaults,
// matching the same defaulting pattern the kick-latency fields
// use above. Without this, the projection's `..Default::default`
// would compile but the wire side could silently break.
#[test]
fn v_min_throttle_binding_status_backward_compat() {
    let legacy_json = r#"{
        "worker_id": 1,
        "slot": 0,
        "ifindex": 0,
        "queue_id": 0
    }"#;
    let status: BindingStatus =
        serde_json::from_str(legacy_json).expect("pre-#943 payload decodes");
    assert_eq!(status.v_min_throttle_hard_cap_overrides, 0);
    assert_eq!(status.v_min_throttles, 0);
}

// #2008 M5: the application-identification catalog must decode from the Go
// snapshot's `app_catalog` field with the exact field names the Go side emits.
#[test]
fn config_snapshot_decodes_app_catalog() {
    let json = r#"{
        "version": 3,
        "generation": 1,
        "generated_at": "2024-01-01T00:00:00Z",
        "summary": {"host_name":"h","dataplane_type":"userspace","interface_count":0,
                    "zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "app_catalog": [
            {"app_id": 7, "protocol": 6, "dst_port_low": 443, "dst_port_high": 443},
            {"app_id": 9, "protocol": 6, "dst_port_low": 9000, "dst_port_high": 9100,
             "src_port_low": 1024, "src_port_high": 65535},
            {"app_id": 3, "protocol": 1}
        ]
    }"#;
    let snap: ConfigSnapshot = serde_json::from_str(json).expect("decode snapshot");
    assert_eq!(snap.app_catalog.len(), 3);
    assert_eq!(snap.app_catalog[0].app_id, 7);
    assert_eq!(snap.app_catalog[0].protocol, 6);
    assert_eq!(snap.app_catalog[0].dst_port_high, 443);
    assert_eq!(snap.app_catalog[1].src_port_high, 65535);
    // Protocol-only ICMP entry: ports default to 0.
    assert_eq!(snap.app_catalog[2].app_id, 3);
    assert_eq!(snap.app_catalog[2].protocol, 1);
    assert_eq!(snap.app_catalog[2].dst_port_low, 0);
}

// HA/upgrade compat: a snapshot from an OLD Go binary that does not know the
// app_catalog field must still decode (serde(default) -> empty vec), not abort
// the whole apply (the #1961 failure class).
#[test]
fn config_snapshot_decodes_without_app_catalog() {
    let json = r#"{
        "version": 3,
        "generation": 1,
        "generated_at": "2024-01-01T00:00:00Z",
        "summary": {"host_name":"h","dataplane_type":"userspace","interface_count":0,
                    "zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false}
    }"#;
    let snap: ConfigSnapshot = serde_json::from_str(json).expect("decode old snapshot");
    assert!(
        snap.app_catalog.is_empty(),
        "snapshot without app_catalog must decode to an empty catalog (HA/upgrade compat)"
    );
}

// #3909 (MEDIUM, secret exposure): the SYN-cookie master key is the secret
// that makes XDP-generated SYN-ACK cookies unforgeable. It must be
// `skip_serializing`, exactly like the WireGuard private key / PSK, so it never
// lands in `state.json` (written world-readable 0644 by write_state). A local
// unprivileged reader of that file could otherwise forge valid SYN cookies and
// defeat SYN-flood source validation.
//
// FAIL-ON-REVERT: remove `skip_serializing` from
// ConfigSnapshot::syn_cookie_master_key and this test goes RED — the field name
// and the key bytes reappear in the serialized world-readable snapshot.
#[test]
fn syn_cookie_master_key_is_skipped_in_state_snapshot() {
    let snap = ConfigSnapshot {
        syn_cookie_master_key: "0badc0ffee0badc0ffee0badc0ffee42".into(),
        ..Default::default()
    };
    let json = serde_json::to_string(&snap).expect("serialize snapshot");
    assert!(
        !json.contains("syn_cookie_master_key"),
        "syn_cookie_master_key field must be skip_serializing, got: {json}"
    );
    assert!(
        !json.contains("0badc0ffee"),
        "syn_cookie_master_key value must not appear in the world-readable snapshot"
    );

    // Control-socket delivery (apply_snapshot) still populates the key via the
    // `default` path, so a valid key is present after a restart re-push — SYN
    // cookie source validation keeps working.
    let with_key = r#"{
        "version": 3,
        "generation": 1,
        "generated_at": "2024-01-01T00:00:00Z",
        "summary": {"host_name":"h","dataplane_type":"userspace","interface_count":0,
                    "zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "syn_cookie_master_key": "00112233445566778899aabbccddeeff"
    }"#;
    let parsed: ConfigSnapshot = serde_json::from_str(with_key).expect("decode snapshot with key");
    assert_eq!(
        parsed.syn_cookie_master_key, "00112233445566778899aabbccddeeff",
        "control-plane delivery must still populate the key on deserialize"
    );
}

// #2214 (HIGH, #1961-class): a NAT64 rule with no resolvable source pool makes
// the Go builder emit `pool_addresses:null` (nil slice, no `,omitempty`). Plain
// `#[serde(default)]` only fills an ABSENT key; an explicit null is still handed
// to `Vec<String>::deserialize`, which rejects it ("invalid type: null,
// expected a sequence") and aborts the ENTIRE ConfigSnapshot decode -> helper
// EOF -> enabled:false -> NO TRANSIT. These tests pin the null-tolerant decoder
// so a mixed-version Go binary that still emits null decodes cleanly.
//
// FAIL-ON-REVERT: drop the `deserialize_with = "crate::protocol::null_tolerant_vec"`
// attribute on NAT64RuleSnapshot.pool_addresses / FirewallFilterSnapshot.terms
// and the two `*_null` snapshot tests below fail with the serde "expected a
// sequence" error — i.e. the whole snapshot decode aborts, exactly the
// no-transit signature.
#[test]
fn nat64_rule_snapshot_tolerates_null_pool_addresses() {
    // An explicit null (not absent) must decode to an empty Vec, not error.
    let json = r#"{"name":"rs1","prefix":"64:ff9b::/96","pool_addresses":null}"#;
    let rule: NAT64RuleSnapshot = serde_json::from_str(json)
        .expect("NAT64 rule with pool_addresses:null must decode (#2214)");
    assert_eq!(rule.name, "rs1");
    assert_eq!(rule.prefix, "64:ff9b::/96");
    assert!(
        rule.pool_addresses.is_empty(),
        "pool_addresses:null must decode to an empty Vec"
    );
    // Absent key (omitempty path) still works.
    let absent: NAT64RuleSnapshot =
        serde_json::from_str(r#"{"name":"rs1","prefix":"64:ff9b::/96"}"#)
            .expect("NAT64 rule with absent pool_addresses must decode");
    assert!(absent.pool_addresses.is_empty());
    // A populated array still round-trips.
    let full: NAT64RuleSnapshot = serde_json::from_str(
        r#"{"name":"rs1","prefix":"64:ff9b::/96","pool_addresses":["192.0.2.1","192.0.2.2"]}"#,
    )
    .expect("populated pool_addresses must decode");
    assert_eq!(full.pool_addresses, vec!["192.0.2.1", "192.0.2.2"]);
}

#[test]
fn firewall_filter_snapshot_tolerates_null_terms() {
    let json = r#"{"name":"EMPTY","family":"inet","terms":null}"#;
    let filter: FirewallFilterSnapshot =
        serde_json::from_str(json).expect("filter with terms:null must decode (#2214)");
    assert_eq!(filter.name, "EMPTY");
    assert_eq!(filter.family, "inet");
    assert!(
        filter.terms.is_empty(),
        "terms:null must decode to an empty Vec"
    );
    // Absent key still works.
    let absent: FirewallFilterSnapshot =
        serde_json::from_str(r#"{"name":"EMPTY","family":"inet"}"#)
            .expect("filter with absent terms must decode");
    assert!(absent.terms.is_empty());
    // Populated terms still round-trip.
    let full: FirewallFilterSnapshot = serde_json::from_str(
        r#"{"name":"F","family":"inet","terms":[{"name":"t1","action":"accept"}]}"#,
    )
    .expect("populated terms must decode");
    assert_eq!(full.terms.len(), 1);
    assert_eq!(full.terms[0].name, "t1");
    assert_eq!(full.terms[0].action, "accept");
}

// The whole-snapshot guarantee: a ConfigSnapshot whose nat64_rules[].pool_addresses
// AND filters[].terms are both explicit null must STILL decode in full (no abort).
// This is the no-transit-prevention test — pre-fix this returned a serde error,
// which is exactly the failure the Go side sees as helper EOF / enabled:false.
#[test]
fn config_snapshot_decodes_with_null_collections_2214() {
    let json = r#"{
        "version": 3,
        "generation": 1,
        "generated_at": "2024-01-01T00:00:00Z",
        "summary": {"host_name":"h","dataplane_type":"userspace","interface_count":0,
                    "zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "nat64_rules": [
            {"name":"rs1","prefix":"64:ff9b::/96","pool_addresses":null}
        ],
        "filters": [
            {"name":"EMPTY","family":"inet","terms":null}
        ]
    }"#;
    let snap: ConfigSnapshot = serde_json::from_str(json).expect(
        "snapshot with null pool_addresses + null terms must decode in full (#2214 no-transit)",
    );
    assert_eq!(snap.nat64_rules.len(), 1);
    assert!(snap.nat64_rules[0].pool_addresses.is_empty());
    assert_eq!(snap.filters.len(), 1);
    assert!(snap.filters[0].terms.is_empty());
}

#[test]
fn app_catalog_entry_roundtrip() {
    let e = AppCatalogEntry {
        app_id: 42,
        protocol: 17,
        dst_port_low: 53,
        dst_port_high: 53,
        src_port_low: 0,
        src_port_high: 0,
    };
    let v = serde_json::to_value(&e).expect("serialize");
    assert_eq!(v["app_id"], 42);
    assert_eq!(v["protocol"], 17);
    let back: AppCatalogEntry = serde_json::from_value(v).expect("deserialize");
    assert_eq!(back.app_id, 42);
    assert_eq!(back.dst_port_low, 53);
}

/// #10069 Gap 2: the coordinator's delegated outlet snapshot reaches the
/// status wire with independent MTU/degraded/counter values.
#[test]
fn delegated_slow_path_status_wire_roundtrip_10069() {
    let mut status = ProcessStatus::default();
    status.slow_path = SlowPathStatus {
        active: true,
        live_mtu: 9000,
        ..Default::default()
    };
    status.slow_path_delegated = SlowPathStatus {
        active: true,
        degraded: true,
        live_mtu: 1500,
        device_name: "xpf-usp1".into(),
        injected_packets: 7,
        mtu_dropped_packets: 3,
        ..Default::default()
    };
    let value = serde_json::to_value(&status).expect("serialize ProcessStatus");
    assert_eq!(value["slow_path"]["live_mtu"], 9000);
    assert_eq!(value["slow_path_delegated"]["active"], true);
    assert_eq!(value["slow_path_delegated"]["degraded"], true);
    assert_eq!(value["slow_path_delegated"]["live_mtu"], 1500);
    assert_eq!(value["slow_path_delegated"]["device_name"], "xpf-usp1");
    assert_eq!(value["slow_path_delegated"]["injected_packets"], 7);
    assert_eq!(value["slow_path_delegated"]["mtu_dropped_packets"], 3);

    let decoded: ProcessStatus = serde_json::from_value(value).expect("decode ProcessStatus");
    assert_eq!(decoded.slow_path_delegated.live_mtu, 1500);
    assert!(decoded.slow_path_delegated.degraded);
}

// ---------------------------------------------------------------------------
// #1325: differential wire-format invariant.
//
// Builds a fixed-shape JSON document by serializing
// `Default::default()` instances of every top-level wire type, and
// compares against a checked-in fixture at
// `tests/fixtures/protocol_wire_v1.json`. The fixture is committed
// alongside this test; a future wire-evolving PR has to either
// regenerate the fixture (XPF_PROTOCOL_WIRE_REGEN=1) and review the
// diff, or fail the test.
//
// Scope vs #1325 plan v3: the plan called for an exhaustive
// struct-literal-driven specimen tree. That approach hit ~1000
// LOC of boilerplate that proved fragile to incremental field
// changes mid-implementation. The simpler Default-based approach
// here detects:
//   - any #[serde(rename = ...)] field-key change (key set must match)
//   - any field added without `skip_serializing_if` (new key)
//   - any field removed (missing key)
// Residual gap (fields with `skip_serializing_if = "Option::is_none"`
// defaulting to None) is covered by the inline serde round-trip
// tests above (which DO populate the high-risk types) plus the Go
// control-plane consumption gate.
// ---------------------------------------------------------------------------

// #3651: the per-zone traffic block round-trips both directions and a
// default (no per-zone data) ProcessStatus omits the layout-version /
// overflow keys. The Go mirror lives in
// pkg/dataplane/userspace/zone_counters_status_test.go.
/// #6947: both per-zone blocks are OMITTED when empty and PRESENT when
/// populated.
///
/// The two halves are load-bearing together. "The key is absent" alone is
/// satisfied by a field that never serializes at all, so the populated half is
/// what proves the omission is conditional rather than total — that is the
/// difference between this fix and a silent wire regression that drops real
/// counters.
///
/// Before this, both fields carried `default` but not
/// `skip_serializing_if = "Vec::is_empty"`, so the helper put
/// `"zone_traffic_counters":[]` and `"zone_flood_counters":[]` on the shared
/// control socket on every 1/s status poll, forever, on a firewall that had
/// never populated either — while their sibling scalars in the same struct,
/// and both Go mirrors (`json:"...,omitempty"`), already omitted.
#[test]
fn zone_counter_blocks_omitted_when_empty_present_when_populated_6947() {
    let empty = serde_json::to_string(&ProcessStatus::default()).expect("serialize default");
    for key in ["zone_traffic_counters", "zone_flood_counters"] {
        assert!(
            !empty.contains(key),
            "default ProcessStatus still emits {key} — an empty array on the shared \
             control socket every poll, which the Go mirror already omits (#6947): {empty}"
        );
    }

    let mut status = ProcessStatus::default();
    status.zone_traffic_counters = vec![ZoneTrafficCounterStatus {
        zone_id: 40000,
        ingress_packets: 1,
        ingress_bytes: 2,
        egress_packets: 3,
        egress_bytes: 4,
    }];
    status.zone_flood_counters = vec![ZoneFloodCounterStatus::default()];
    let populated = serde_json::to_string(&status).expect("serialize populated");
    for key in ["zone_traffic_counters", "zone_flood_counters"] {
        assert!(
            populated.contains(key),
            "a POPULATED {key} was dropped from the wire. skip_serializing_if must be \
             conditional on emptiness; if it omits a non-empty block the fix has \
             become a counter-losing regression: {populated}"
        );
    }
}

#[test]
fn zone_traffic_counters_wire_roundtrip_and_default_omits() {
    // Default helper: no zone data -> version/overflow omitted from the wire.
    let default_status = ProcessStatus::default();
    let body = serde_json::to_string(&default_status).expect("serialize default ProcessStatus");
    assert!(
        !body.contains("zone_counter_layout_version"),
        "default ProcessStatus must omit zone_counter_layout_version: {body}"
    );
    assert!(
        !body.contains("zone_counter_overflow_active"),
        "default ProcessStatus must omit zone_counter_overflow_active: {body}"
    );

    // Populated block round-trips (Rust encode -> JSON -> Rust decode).
    let mut status = ProcessStatus::default();
    status.zone_counter_layout_version = 1;
    status.zone_counter_slotted_zone_ids = vec![7, 40000];
    status.zone_counter_overflow_active = true;
    status.zone_traffic_counters = vec![ZoneTrafficCounterStatus {
        zone_id: 40000,
        ingress_packets: 10,
        ingress_bytes: 1500,
        egress_packets: 4,
        egress_bytes: 600,
    }];
    let json = serde_json::to_string(&status).expect("serialize populated ProcessStatus");
    let back: ProcessStatus = serde_json::from_str(&json).expect("deserialize ProcessStatus");
    assert_eq!(back.zone_counter_layout_version, 1);
    // #14619: slotted set round-trips under its Go-facing key.
    assert!(
        json.contains("\"zone_counter_slotted_zone_ids\""),
        "slotted ids must be on the wire: {json}"
    );
    assert_eq!(back.zone_counter_slotted_zone_ids, vec![7, 40000]);
    assert!(back.zone_counter_overflow_active);
    assert_eq!(back.zone_traffic_counters.len(), 1);
    let z = &back.zone_traffic_counters[0];
    assert_eq!(z.zone_id, 40000);
    assert_eq!(z.ingress_packets, 10);
    assert_eq!(z.ingress_bytes, 1500);
    assert_eq!(z.egress_packets, 4);
    assert_eq!(z.egress_bytes, 600);

    // A Go-style payload (zone fields injected into an otherwise-default
    // ProcessStatus so every required field is present) decodes into the zone
    // struct — mirrors the Go encode side / a mixed-version helper.
    let mut v = serde_json::to_value(ProcessStatus::default()).expect("default to value");
    v["zone_counter_layout_version"] = serde_json::json!(1);
    v["zone_traffic_counters"] = serde_json::json!([
        {"zone_id": 7, "ingress_packets": 2, "ingress_bytes": 200,
         "egress_packets": 1, "egress_bytes": 100}
    ]);
    let decoded: ProcessStatus = serde_json::from_value(v).expect("decode Go-style zone payload");
    assert_eq!(decoded.zone_counter_layout_version, 1);
    assert_eq!(decoded.zone_traffic_counters.len(), 1);
    assert_eq!(decoded.zone_traffic_counters[0].zone_id, 7);
    assert_eq!(decoded.zone_traffic_counters[0].egress_bytes, 100);
}

// #3651: the per-zone FLOOD block round-trips both directions and a default
// (no per-zone flood data) ProcessStatus omits the layout-version / overflow
// keys. The Go mirror lives in
// pkg/dataplane/userspace/zone_flood_counters_status_test.go.
#[test]
fn zone_flood_counters_wire_roundtrip_and_default_omits() {
    // Default helper: no flood data -> version/overflow omitted from the wire.
    let default_status = ProcessStatus::default();
    let body = serde_json::to_string(&default_status).expect("serialize default ProcessStatus");
    assert!(
        !body.contains("flood_counter_layout_version"),
        "default ProcessStatus must omit flood_counter_layout_version: {body}"
    );
    assert!(
        !body.contains("flood_counter_overflow_active"),
        "default ProcessStatus must omit flood_counter_overflow_active: {body}"
    );

    // Populated block round-trips (Rust encode -> JSON -> Rust decode).
    let mut status = ProcessStatus::default();
    status.flood_counter_layout_version = 1;
    status.flood_counter_overflow_active = true;
    status.zone_flood_counters = vec![ZoneFloodCounterStatus {
        zone_id: 40000,
        syn_flood_events: 11,
        icmp_flood_events: 22,
        udp_flood_events: 33,
    }];
    let json = serde_json::to_string(&status).expect("serialize populated ProcessStatus");
    assert!(
        json.contains("\"zone_flood_counters\""),
        "the populated flood block must be on the wire under its Go-facing key: {json}"
    );
    let back: ProcessStatus = serde_json::from_str(&json).expect("deserialize ProcessStatus");
    assert_eq!(back.flood_counter_layout_version, 1);
    assert!(back.flood_counter_overflow_active);
    assert_eq!(back.zone_flood_counters.len(), 1);
    let z = &back.zone_flood_counters[0];
    assert_eq!(z.zone_id, 40000);
    // Three DISTINCT values, so a decoder that crossed two families (or read
    // one field into all three) cannot pass.
    assert_eq!(z.syn_flood_events, 11);
    assert_eq!(z.icmp_flood_events, 22);
    assert_eq!(z.udp_flood_events, 33);

    // A Go-style payload (flood fields injected into an otherwise-default
    // ProcessStatus so every required field is present) decodes into the flood
    // struct — mirrors the Go encode side / a mixed-version helper.
    let mut v = serde_json::to_value(ProcessStatus::default()).expect("default to value");
    v["flood_counter_layout_version"] = serde_json::json!(1);
    v["zone_flood_counters"] = serde_json::json!([
        {"zone_id": 7, "syn_flood_events": 2, "icmp_flood_events": 3,
         "udp_flood_events": 4}
    ]);
    let decoded: ProcessStatus = serde_json::from_value(v).expect("decode Go-style flood payload");
    assert_eq!(decoded.flood_counter_layout_version, 1);
    assert_eq!(decoded.zone_flood_counters.len(), 1);
    assert_eq!(decoded.zone_flood_counters[0].zone_id, 7);
    assert_eq!(decoded.zone_flood_counters[0].syn_flood_events, 2);
    assert_eq!(decoded.zone_flood_counters[0].icmp_flood_events, 3);
    assert_eq!(decoded.zone_flood_counters[0].udp_flood_events, 4);

    // #[serde(default)] cross-version safety: a PRE-#3651 helper's status (no
    // flood keys at all) must still decode, reporting "no per-zone flood data"
    // rather than failing the whole status decode.
    let mut old = serde_json::to_value(ProcessStatus::default()).expect("default to value");
    old.as_object_mut()
        .expect("status object")
        .remove("zone_flood_counters");
    let old_decoded: ProcessStatus =
        serde_json::from_value(old).expect("a status with no flood keys must still decode");
    assert_eq!(old_decoded.flood_counter_layout_version, 0);
    assert!(old_decoded.zone_flood_counters.is_empty());
}

#[test]
fn wire_invariant_default_specimens() {
    use serde_json::{Map, Value};

    fn dump<T: serde::Serialize>(value: &T) -> Value {
        serde_json::to_value(value).expect("specimen serializes")
    }

    // Build the specimen map explicitly (no json! macro) to dodge
    // serde_json's recursion limit on a 60+ element literal. Order
    // is preserved by serde_json::Map (BTreeMap-backed), so the
    // fixture output is stable across runs.
    let mut s: Map<String, Value> = Map::new();
    s.insert(
        "binding_control_request".into(),
        dump(&BindingControlRequest::default()),
    );
    s.insert(
        "binding_counters_snapshot".into(),
        dump(&BindingCountersSnapshot::default()),
    );
    s.insert("binding_status".into(), dump(&BindingStatus::default()));
    s.insert(
        "app_catalog_entry".into(),
        dump(&AppCatalogEntry::default()),
    );
    s.insert(
        "class_of_service_snapshot".into(),
        dump(&ClassOfServiceSnapshot::default()),
    );
    s.insert("config_snapshot".into(), dump(&ConfigSnapshot::default()));
    s.insert("control_request".into(), dump(&ControlRequest::default()));
    s.insert("control_response".into(), dump(&ControlResponse::default()));
    // #8121: a POPULATED specimen, not a default one, and that is the point.
    //
    // `idle_leases` on ControlRequest/ControlResponse carries
    // `skip_serializing_if = "Vec::is_empty"`, and every specimen above is a
    // `::default()` — so an empty vec is omitted and this payload's field
    // spellings were invisible to the wire pin entirely. Four of its own
    // fields carry `skip_serializing_if` too, so even a non-empty vec of
    // defaults would hide them.
    //
    // That gap is not specific to this type: ANY field that is
    // `skip_serializing_if` on its default value is unpinned by a default
    // specimen. This one is pinned because the Go side (`IdleLeaseWire`,
    // pkg/dataplane/userspace/protocol.go) has to agree with it field for
    // field across the control socket, and nothing else asserts that.
    s.insert(
        "idle_lease_wire".into(),
        dump(&IdleLeaseWire {
            pool_name: "p1".into(),
            pool_kind: 2,
            nat64_prefix: "64:ff9b::".into(),
            nat64_scope: "tenant-a|zones=trust|ris=|src=|constrained=0".into(),
            protocol: 6,
            src_ip: "10.0.61.102".into(),
            src_port: 40000,
            routing_scope: Some(7),
            egress_scope: Some(11),
            mint_from_zone: Some("trust".into()),
            remote_ip: "8.8.8.8".into(),
            remote_port: 443,
            permit_any_remote: true,
            permitted_remotes: vec![PermittedRemoteWire {
                ip: "8.8.8.8".into(),
                port: 0,
            }],
            translated_ip: "172.16.80.7".into(),
            translated_port: 51400,
            address_only: true,
            deterministic: true,
            deterministic_mode: 2,
            deterministic_block_size: 32,
            deterministic_blocks_per_ip: 2,
            deterministic_host_prefix_len: 32,
            deterministic_host_base: "2001:db8::".into(),
            deterministic_host_count: 2,
            remaining_ns: 123,
            timeout_ns: 300_000_000_000,
        }),
    );
    // #8615: the DISPLAY sibling, populated for the same reason — its own
    // `active_flows` and four inherited fields are `skip_serializing_if`, so a
    // default specimen would pin almost none of its spellings.
    s.insert(
        "display_lease_wire".into(),
        dump(&DisplayLeaseWire {
            pool_name: "p1".into(),
            pool_kind: 2,
            nat64_prefix: "64:ff9b::".into(),
            nat64_scope: "tenant-a|zones=trust|ris=|src=|constrained=0".into(),
            protocol: 6,
            src_ip: "10.0.61.102".into(),
            routing_scope: Some(7),
            egress_scope: Some(11),
            src_port: 40000,
            remote_ip: "8.8.8.8".into(),
            remote_port: 443,
            permit_any_remote: true,
            permitted_remotes: vec![PermittedRemoteWire {
                ip: "8.8.8.8".into(),
                port: 0,
            }],
            translated_ip: "172.16.80.7".into(),
            translated_port: 51400,
            address_only: true,
            deterministic: true,
            deterministic_mode: 2,
            deterministic_block_size: 32,
            deterministic_blocks_per_ip: 2,
            deterministic_host_prefix_len: 32,
            deterministic_host_base: "2001:db8::".into(),
            deterministic_host_count: 2,
            remaining_ns: 123,
            timeout_ns: 300_000_000_000,
            active_flows: 4,
        }),
    );
    // #10203: a POPULATED ProcessStatus specimen, for the same reason as
    // #8121 above: the three linked-version fields carry
    // `skip_serializing_if = "String::is_empty"`, so the default
    // `process_status` specimen omits their spellings entirely and a serde
    // rename would ship green. Synthetic sentinel values, never real host
    // versions, so the Go agreement cell proves it read THESE bytes.
    s.insert(
        "process_status_linked_lib_versions".into(),
        dump(&ProcessStatus {
            linked_libelf_version: "10203-elf-sentinel".into(),
            linked_zlib_version: "10203-zlib-sentinel".into(),
            linked_zstd_version: "10203-zstd-sentinel".into(),
            // #18529: distinguish the relay delivery-loss and lock counters.
            handshake_relay_outbox_drops_total: 307,
            handshake_relay_refused_total: 311,
            handshake_relay_lock_attempts_total: 313,
            handshake_relay_lock_contended_total: 317,
            ..Default::default()
        }),
    );
    // #11503: populated ProcessStatus sentinels keep the two direction-specific
    // cause keys present in the shared Rust-to-Go wire fixture.
    s.insert(
        "process_status_unzoned_policy_denials".into(),
        dump(&ProcessStatus {
            unzoned_ingress_denied_total: 107,
            unzoned_egress_denied_total: 211,
            // #18529: distinct sentinels pin all four helper status keys.
            handshake_relay_outbox_drops_total: 401,
            handshake_relay_refused_total: 409,
            handshake_relay_lock_attempts_total: 419,
            handshake_relay_lock_contended_total: 421,
            policy_rule_counters: vec![
                crate::protocol::PolicyRuleCounterStatus {
                    rule_id: crate::policy::UNZONED_INGRESS_DENIED_RULE_ID.into(),
                    packets: 107,
                    bytes: 0,
                },
                crate::protocol::PolicyRuleCounterStatus {
                    rule_id: crate::policy::UNZONED_EGRESS_DENIED_RULE_ID.into(),
                    packets: 211,
                    bytes: 0,
                },
            ],
            ..Default::default()
        }),
    );
    s.insert(
        "cos_active_flow_count_status".into(),
        dump(&CoSActiveFlowCountStatus::default()),
    );
    s.insert(
        "cos_dscp_classifier_entry_snapshot".into(),
        dump(&CoSDSCPClassifierEntrySnapshot::default()),
    );
    s.insert(
        "cos_dscp_classifier_snapshot".into(),
        dump(&CoSDSCPClassifierSnapshot::default()),
    );
    s.insert(
        "cos_dscp_rewrite_rule_entry_snapshot".into(),
        dump(&CoSDSCPRewriteRuleEntrySnapshot::default()),
    );
    s.insert(
        "cos_dscp_rewrite_rule_snapshot".into(),
        dump(&CoSDSCPRewriteRuleSnapshot::default()),
    );
    s.insert(
        "cos_forwarding_class_snapshot".into(),
        dump(&CoSForwardingClassSnapshot::default()),
    );
    s.insert(
        "cos_ieee8021_classifier_entry_snapshot".into(),
        dump(&CoSIEEE8021ClassifierEntrySnapshot::default()),
    );
    s.insert(
        "cos_ieee8021_classifier_snapshot".into(),
        dump(&CoSIEEE8021ClassifierSnapshot::default()),
    );
    s.insert(
        "cos_inet_precedence_classifier_entry_snapshot".into(),
        dump(&CoSINetPrecedenceClassifierEntrySnapshot::default()),
    );
    s.insert(
        "cos_inet_precedence_classifier_snapshot".into(),
        dump(&CoSINetPrecedenceClassifierSnapshot::default()),
    );
    s.insert(
        "cos_interface_status".into(),
        dump(&CoSInterfaceStatus::default()),
    );
    s.insert("cos_queue_status".into(), dump(&CoSQueueStatus::default()));
    s.insert(
        "cos_scheduler_map_entry_snapshot".into(),
        dump(&CoSSchedulerMapEntrySnapshot::default()),
    );
    s.insert(
        "cos_scheduler_map_snapshot".into(),
        dump(&CoSSchedulerMapSnapshot::default()),
    );
    s.insert(
        "cos_scheduler_snapshot".into(),
        dump(&CoSSchedulerSnapshot::default()),
    );
    s.insert(
        "destination_nat_rule_snapshot".into(),
        dump(&DestinationNATRuleSnapshot::default()),
    );
    s.insert("exception_status".into(), dump(&ExceptionStatus::default()));
    s.insert("fabric_snapshot".into(), dump(&FabricSnapshot::default()));
    s.insert(
        "firewall_filter_snapshot".into(),
        dump(&FirewallFilterSnapshot::default()),
    );
    s.insert(
        "firewall_filter_term_counter_status".into(),
        dump(&FirewallFilterTermCounterStatus::default()),
    );
    s.insert(
        "firewall_term_snapshot".into(),
        dump(&FirewallTermSnapshot::default()),
    );
    s.insert(
        "flow_export_snapshot".into(),
        dump(&FlowExportSnapshot::default()),
    );
    s.insert("flow_snapshot".into(), dump(&FlowSnapshot::default()));
    // #16303: populated specimen so the v67 time-wait-state wire keys are
    // exercised true-valued (serde bools serialize even when false, but
    // the completeness gate wants the keys proven on a real specimen).
    s.insert(
        "flow_snapshot_time_wait_state_populated".into(),
        dump(&FlowSnapshot {
            tcp_time_wait_session_ageout: true,
            tcp_time_wait_apply_to_half_closed: true,
            ..Default::default()
        }),
    );
    s.insert(
        "flow_tuple_status".into(),
        dump(&FlowTupleStatus::default()),
    );
    s.insert(
        "flow_worker_status".into(),
        dump(&FlowWorkerStatus::default()),
    );
    s.insert(
        "forwarding_control_request".into(),
        dump(&ForwardingControlRequest::default()),
    );
    let populated_fg_member = ForwardingGroupMemberWire {
        id: 4,
        name: "isp-a".into(),
        next_hop: "192.0.2.1".into(),
        interface: "ge-0/0/0.0".into(),
        weight: 50,
        live: true,
        eligible: true,
        elig_tab: 0,
        elig_bit: 1,
    };
    let populated_fg_group = ForwardingGroupWire {
        name: "transit".into(),
        fallback_drop: true,
        gated: true,
        members: vec![populated_fg_member.clone()],
    };
    let populated_fg_term = ForwardingPolicyTermWire {
        name: "all".into(),
        src_prefixes: vec!["10.0.0.0/8".into()],
        dst_prefixes: vec!["203.0.113.0/24".into()],
        protocols: vec![6],
        src_ports: vec!["1024-65535".into()],
        dst_ports: vec!["443".into()],
        app_ids: vec![42],
        group_index: 0,
    };
    let populated_fg_policy = ForwardingPolicyWire {
        name: "steer".into(),
        interfaces: vec!["ge-0/0/2.0".into()],
        terms: vec![populated_fg_term.clone()],
    };
    let populated_fg_install = ForwardingGroupsInstallRequest {
        groups: vec![populated_fg_group.clone()],
        policies: vec![populated_fg_policy.clone()],
    };
    let populated_fg_elig_entry = ForwardingGroupEligEntryWire {
        prefix: "203.0.113.0/24".into(),
        mask: 1,
    };
    let populated_fg_elig = ForwardingGroupsEligRequest {
        table_id: 0,
        state: "fresh".into(),
        entries: vec![populated_fg_elig_entry.clone()],
    };
    let populated_fg_group_stats = ForwardingGroupStatsWire {
        name: "transit".into(),
        hits: 10,
        fallbacks: 1,
        drops: 2,
    };
    let populated_fg_member_stats = ForwardingGroupMemberStatsWire {
        id: 4,
        pkts: 100,
        bytes: 64000,
    };
    let populated_fg_term_stats = ForwardingGroupTermStatsWire {
        policy: "steer".into(),
        term: "all".into(),
        hits: 7,
    };
    let populated_fg_stats = ForwardingGroupsStatsResponse {
        redecided: 3,
        app_resteered: 1,
        app_rewalks: 2,
        no_member_drops: 4,
        groups: vec![populated_fg_group_stats.clone()],
        members: vec![populated_fg_member_stats.clone()],
        terms: vec![populated_fg_term_stats.clone()],
    };
    s.insert(
        "forwarding_group_elig_entry_wire".into(),
        dump(&populated_fg_elig_entry),
    );
    s.insert(
        "forwarding_group_member_stats_wire".into(),
        dump(&populated_fg_member_stats),
    );
    s.insert(
        "forwarding_group_member_wire".into(),
        dump(&populated_fg_member),
    );
    s.insert(
        "forwarding_group_stats_wire".into(),
        dump(&populated_fg_group_stats),
    );
    s.insert(
        "forwarding_group_term_stats_wire".into(),
        dump(&populated_fg_term_stats),
    );
    s.insert("forwarding_group_wire".into(), dump(&populated_fg_group));
    s.insert(
        "forwarding_groups_elig_request".into(),
        dump(&populated_fg_elig),
    );
    s.insert(
        "forwarding_groups_install_request".into(),
        dump(&populated_fg_install),
    );
    s.insert(
        "forwarding_groups_stats_response".into(),
        dump(&populated_fg_stats),
    );
    s.insert(
        "forwarding_policy_term_wire".into(),
        dump(&populated_fg_term),
    );
    s.insert("forwarding_policy_wire".into(), dump(&populated_fg_policy));
    s.insert("ha_group_status".into(), dump(&HAGroupStatus::default()));
    s.insert(
        "ha_state_update_request".into(),
        dump(&HAStateUpdateRequest::default()),
    );
    s.insert(
        "inject_packet_request".into(),
        dump(&InjectPacketRequest::default()),
    );
    s.insert(
        "interface_address_snapshot".into(),
        dump(&InterfaceAddressSnapshot::default()),
    );
    s.insert(
        "interface_snapshot".into(),
        dump(&InterfaceSnapshot::default()),
    );
    s.insert("map_pins".into(), dump(&MapPins::default()));
    s.insert(
        "mirror_config_snapshot".into(),
        dump(&MirrorConfigSnapshot::default()),
    );
    s.insert(
        "nat64_rule_snapshot".into(),
        dump(&NAT64RuleSnapshot::default()),
    );
    s.insert(
        "nat_rule_counter_status".into(),
        dump(&NatRuleCounterStatus::default()),
    );
    s.insert(
        "neighbor_snapshot".into(),
        dump(&NeighborSnapshot::default()),
    );
    s.insert(
        "nptv6_rule_snapshot".into(),
        dump(&Nptv6RuleSnapshot::default()),
    );
    s.insert(
        "packet_resolution".into(),
        dump(&PacketResolution::default()),
    );
    s.insert("policer_snapshot".into(), dump(&PolicerSnapshot::default()));
    s.insert(
        "policy_application_snapshot".into(),
        dump(&PolicyApplicationSnapshot::default()),
    );
    s.insert(
        "policy_rule_counter_status".into(),
        dump(&PolicyRuleCounterStatus::default()),
    );
    s.insert(
        "policy_rule_snapshot".into(),
        dump(&PolicyRuleSnapshot::default()),
    );
    s.insert("process_status".into(), dump(&ProcessStatus::default()));
    s.insert(
        "queue_control_request".into(),
        dump(&QueueControlRequest::default()),
    );
    s.insert("queue_status".into(), dump(&QueueStatus::default()));
    s.insert("route_snapshot".into(), dump(&RouteSnapshot::default()));
    // #11402: populate the weighted sibling so its non-default JSON key stays
    // pinned even though the Go side omits all-default weight vectors.
    s.insert(
        "route_snapshot_weighted".into(),
        dump(&RouteSnapshot {
            reject: false,
            table: "inet.0".into(),
            family: "inet".into(),
            destination: "203.0.113.0/24".into(),
            next_hops: vec!["192.0.2.1".into(), "192.0.2.2".into()],
            next_hop_weights: vec![1, 4],
            // #17142: next_table_route is skip_serializing_if=false, so a
            // default specimen cannot pin it; the true value here is what
            // lets the #16132 Go gate see the key at all.
            next_table_route: true,
            ..Default::default()
        }),
    );
    s.insert(
        "screen_missing_profile_ref".into(),
        dump(&ScreenMissingProfileRef::default()),
    );
    s.insert(
        "screen_profile_snapshot".into(),
        dump(&ScreenProfileSnapshot::default()),
    );
    s.insert(
        "session_delta_drain_request".into(),
        dump(&SessionDeltaDrainRequest::default()),
    );
    s.insert(
        "lease_export_request".into(),
        dump(&LeaseExportRequest::default()),
    );
    s.insert(
        "session_delta_info".into(),
        dump(&SessionDeltaInfo::default()),
    );
    // #17142: a POPULATED session_delta_info specimen with a DISTINCT
    // sentinel per field. The default specimen above has
    // ingress_ifindex == nat_scope_ifindex == 0, so its key set cannot
    // see a rename SWAP between those two fields (issue mutant C: swap
    // the two renames in binding.rs and every key-set cell stayed
    // green). The Go cell TestSessionDeltaPopulatedSpecimenValues17142
    // decodes THIS specimen field-by-value, so a swap — or any
    // one-sided rename that regenerates the fixture — reds there with
    // the two values transposed. Bools that are false by design in a
    // meaningful delta stay false only where true would contradict
    // another sentinel; every numeric/string field carries a unique
    // value so no two fields can be transposed undetected.
    s.insert(
        "session_delta_info_populated".into(),
        dump(&SessionDeltaInfo {
            forward_wire_alias_origin: true,
            timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0)
                .expect("sentinel timestamp"),
            slot: 17142001,
            queue_id: 17142002,
            worker_id: 17142003,
            interface: "ge-0/0/0.17142".into(),
            ifindex: 17142004,
            event: "open-17142".into(),
            addr_family: 42,
            protocol: 43,
            src_ip: "10.171.42.1".into(),
            dst_ip: "10.171.42.2".into(),
            src_port: 4201,
            dst_port: 4202,
            ingress_zone: "ingress-zone-17142".into(),
            egress_zone: "egress-zone-17142".into(),
            ingress_zone_id: 17142005,
            egress_zone_id: 17142006,
            ingress_ifindex: 17142007,
            ingress_vlan_id: 4203,
            nat_scope_ifindex: 17142008,
            owner_rg_id: 17142009,
            disposition: "disposition-17142".into(),
            origin: "origin-17142".into(),
            egress_ifindex: 17142010,
            tx_ifindex: 17142011,
            tunnel_endpoint_id: 4204,
            tx_vlan_id: 4205,
            next_hop: "10.171.42.3".into(),
            neighbor_mac: "02:17:14:20:00:01".into(),
            src_mac: "02:17:14:20:00:02".into(),
            nat_src_ip: "10.171.42.4".into(),
            nat_dst_ip: "10.171.42.5".into(),
            nat_src_port: 4206,
            nat_dst_port: 4207,
            source_nat_provenance: 44,
            fabric_redirect: true,
            fabric_ingress: true,
            log_session_init: true,
            log_session_close: true,
            rt_flow_session_id: 17142012,
            routing_domain: 17142013,
            policy_id: 17142014,
            policy_counter_idx: 17142015,
            policy_rule_id: "policy-rule-17142".into(),
            app_timeout: 17142016,
            app_timeout_log_stated: true,
            nat64: true,
            nat64_snat_v4: "10.171.42.6".into(),
            source_nat_icmp_valid: true,
            source_nat_icmp_type: 45,
            source_nat_icmp_code: 46,
            tunnel_discriminator: 17142017,
            pptp_call_ids: 17142018,
            tcp_close_class: 47,
            tcp_handshake_state: 48,
            install_table_domain: 17142019,
            install_table_check: 17142020,
            purge_retirement: true,
            fwd_packets: 17142021,
            rev_packets: 17142022,
            stream_seq: 17142023,
            app_id: 60001,
        }),
    );
    s.insert(
        "session_export_request".into(),
        dump(&SessionExportRequest::default()),
    );
    s.insert(
        "session_sync_request".into(),
        dump(&SessionSyncRequest::default()),
    );
    s.insert("slow_path_status".into(), dump(&SlowPathStatus::default()));
    s.insert("snapshot_summary".into(), dump(&SnapshotSummary::default()));
    s.insert(
        "source_nat_pool_status".into(),
        dump(&SourceNatPoolStatus::default()),
    );
    s.insert(
        "source_nat_rule_snapshot".into(),
        dump(&SourceNATRuleSnapshot::default()),
    );
    s.insert(
        "static_nat_rule_snapshot".into(),
        dump(&StaticNATRuleSnapshot::default()),
    );
    s.insert(
        "three_color_policer_snapshot".into(),
        dump(&ThreeColorPolicerSnapshot::default()),
    );
    s.insert(
        "three_color_policer_status".into(),
        dump(&ThreeColorPolicerStatus::default()),
    );
    s.insert(
        "tunnel_endpoint_snapshot".into(),
        dump(&TunnelEndpointSnapshot::default()),
    );
    s.insert(
        "userspace_capabilities".into(),
        dump(&UserspaceCapabilities::default()),
    );
    s.insert(
        "worker_runtime_status".into(),
        dump(&WorkerRuntimeStatus::default()),
    );
    s.insert("zone_snapshot".into(), dump(&ZoneSnapshot::default()));
    s.insert(
        "zone_flood_counter_status".into(),
        dump(&ZoneFloodCounterStatus::default()),
    );
    s.insert(
        "zone_traffic_counter_status".into(),
        dump(&ZoneTrafficCounterStatus::default()),
    );
    s.insert(
        "tailscale_control_request".into(),
        dump(&TailscaleControlRequest {
            claim: Some(TailscaleClaimRequest::default()),
            peer_sync: Some(TailscalePeerSyncRequest::default()),
            derp_inject: Some(TailscaleDerpInjectRequest::default()),
            max_punt_drain: 64,
        }),
    );
    s.insert(
        "tailscale_derp_inject_request".into(),
        dump(&TailscaleDerpInjectRequest::default()),
    );
    s.insert(
        "tailscale_claim_request".into(),
        dump(&TailscaleClaimRequest::default()),
    );
    s.insert(
        "tailscale_peer_sync_request".into(),
        dump(&TailscalePeerSyncRequest::default()),
    );
    s.insert(
        "tailscale_filter_rule_wire".into(),
        dump(&TailscaleFilterRuleWire::default()),
    );
    s.insert(
        "tailscale_net_port_range_wire".into(),
        dump(&TailscaleNetPortRangeWire::default()),
    );
    s.insert(
        "tailscale_peer_wire".into(),
        dump(&TailscalePeerWire::default()),
    );
    s.insert(
        "tailscale_control_response".into(),
        dump(&TailscaleControlResponse {
            status: Some(TailscaleStatusWire::default()),
            punted: vec![TailscalePuntPacketWire::default()],
        }),
    );
    s.insert(
        "tailscale_punt_packet_wire".into(),
        dump(&TailscalePuntPacketWire::default()),
    );
    s.insert(
        "tailscale_status_wire".into(),
        dump(&TailscaleStatusWire::default()),
    );
    s.insert(
        "tailscale_peer_status_wire".into(),
        dump(&TailscalePeerStatusWire::default()),
    );
    // #16132: populated specimens for fields a `::default()` specimen cannot
    // show. Every field below is `skip_serializing_if` on its default value
    // (or a nested type reachable only through an empty container / `None`),
    // so the default specimens above omit its wire spelling entirely and a
    // serde rename would have shipped green. Synthetic sentinel values only;
    // never a real key, version, or host value. The four deserialize-only
    // secrets (`syn_cookie_master_key`, `syn_cookie_key_ring`,
    // `wg_local_privkey_hex`, `wg_preshared_key_hex`) are deliberately NOT
    // populated: they are `skip_serializing` unconditionally, so no
    // serialization specimen can ever carry them — see
    // `wire_fixture_completeness_16132`.
    let stamp = chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("sentinel timestamp");
    let populated_loss_baseline = SessionDeltaLossBaseline {
        pid: 16132,
        started_at: stamp.clone(),
        helper_status_measurement_sequence: 41,
        event_stream_session_delta_lost_open: 1,
        event_stream_session_delta_lost_close: 2,
        event_stream_session_delta_lost_update: 3,
    };
    let populated_policy_match = SessionPolicyMatch {
        addr_family: 2,
        routing_domain: 7,
        tuple: SessionPolicyTuple {
            addr_family: 2,
            protocol: 6,
            src_ip: "10.0.0.1".into(),
            dst_ip: "10.0.0.2".into(),
            src_port: 40001,
            dst_port: 443,
            tunnel_discriminator: 9,
            routing_domain: 7,
        },
        reverse_key: Some(SessionPolicyTuple {
            addr_family: 2,
            protocol: 6,
            src_ip: "10.0.0.2".into(),
            dst_ip: "10.0.0.1".into(),
            src_port: 443,
            dst_port: 40001,
            tunnel_discriminator: 9,
            routing_domain: 7,
        }),
        policy_id: 11,
        created_secs: 12,
        created_ns: 13,
        expected_rt_flow_session_id: 14,
        expected_companion_rt_flow_session_id: 15,
        ingress_zone_id: 16,
        egress_zone_id: 17,
        dnat: true,
        nat_dst_ip: "10.0.0.3".into(),
        nat_dst_port: 8443,
    };
    let populated_fib_route = FibRouteWire {
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "203.0.113.0/24".into(),
        kind: "unicast".into(),
        next_hops: vec![FibNextHopWire {
            next_hop: "192.0.2.1".into(),
            ifindex: 3,
            interface: "ge-0/0/0.0".into(),
            tunnel_endpoint_id: 4,
            weight: 5,
        }],
        discard: false,
        reject: false,
        cluster_terminal: true,
        next_table: "inet.1".into(),
        rule_priority: 6,
        preference: 7,
        mtu: 1500,
    };
    let populated_pmech_inventory = IpsecPMechInventorySnapshot {
        policy_identity: "pmech16132".into(),
        generation: 8,
        fib_generation: 9,
        complete: true,
        main_routes: vec![IpsecMainRouteSnapshot {
            domain: 10,
            table: 11,
            family: "inet".into(),
            destination: "203.0.113.0/24".into(),
            protocol: 12,
            disposition: 13,
            next_hops: vec![IpsecMainRouteNextHopSnapshot {
                ifindex: 14,
                weight: 15,
            }],
        }],
        tunnel_rows: vec![IpsecPMechTunnelRowSnapshot {
            stn: "st0.1".into(),
            if_id: 16,
            logical_ifindex: 17,
            explicit_selectors: vec![IpsecTrafficSelectorSnapshot {
                name: "ts16132".into(),
                local_ts: "10.0.0.0/8".into(),
                remote_ts: "192.168.0.0/16".into(),
                source: "16132".into(),
            }],
            effective_prefixes: vec!["10.0.0.0/8".into()],
            ingress_prefixes: vec!["10.1.0.0/16".into()],
            destination_prefixes: vec!["192.168.0.0/16".into()],
            inventory_generation: 18,
            fib_generation: 19,
            source_kind: "16132".into(),
            selector_provenance: "16132".into(),
            inventory_complete: true,
            inventory_valid: true,
            inventory_reason: "16132".into(),
        }],
    };
    let populated_idle_lease = IdleLeaseWire {
        pool_name: "p16132".into(),
        pool_kind: 1,
        nat64_prefix: String::new(),
        nat64_scope: String::new(),
        protocol: 6,
        src_ip: "10.0.61.102".into(),
        src_port: 40000,
        routing_scope: Some(7),
        egress_scope: Some(11),
        mint_from_zone: Some("trust".into()),
        remote_ip: "8.8.8.8".into(),
        remote_port: 443,
        permit_any_remote: true,
        permitted_remotes: vec![PermittedRemoteWire {
            ip: "8.8.8.8".into(),
            port: 443,
        }],
        translated_ip: "172.16.80.7".into(),
        translated_port: 51400,
        address_only: true,
        deterministic: true,
        deterministic_mode: 2,
        deterministic_block_size: 32,
        deterministic_blocks_per_ip: 2,
        deterministic_host_prefix_len: 32,
        deterministic_host_base: "2001:db8::".into(),
        deterministic_host_count: 2,
        remaining_ns: 123,
        timeout_ns: 300_000_000_000,
    };
    let populated_mpls_label_route = MplsLabelRouteSnapshot {
        in_label: 100,
        action: "swap".into(),
        out_labels: vec![200, 300],
        path_out_labels: vec![vec![200, 300]],
        next_hops: vec!["10.0.0.2".into()],
        next_hop_weights: vec![1],
        egress_interfaces: vec!["ge-0/0/0.0".into()],
        payload: "ipv4".into(),
        table: "cust-a.inet.0".into(),
        table_id: 101,
        ttl_mode: "uniform".into(),
        exp_override: Some(5),
        source: "static".into(),
    };
    let populated_mpls_imposition = MplsImpositionRouteSnapshot {
        table: "inet.0".into(),
        table_id: 101,
        destination: "192.0.2.0/24".into(),
        next_hop: "10.0.0.2".into(),
        egress_interface: "ge-0/0/0.0".into(),
        out_labels: vec![1000, 5000],
        ttl_mode: "uniform".into(),
        exp_override: Some(3),
    };
    let populated_mpls_config = MplsConfigSnapshot {
        enabled_interfaces: vec!["ge-0/0/0.0".into()],
        label_routes: vec![populated_mpls_label_route.clone()],
        imposition_routes: vec![populated_mpls_imposition.clone()],
    };
    let populated_mpls_label_counter = MplsLabelCounterStatus {
        in_label: 100,
        action: "swap".into(),
        out_labels: vec![200],
        next_hops: vec!["10.0.0.2".into()],
        payload: "ipv4".into(),
        table: "cust-a.inet.0".into(),
        table_id: 101,
        ttl_mode: "uniform".into(),
        source: "static".into(),
        packets: 10,
        bytes: 1280,
    };
    let populated_mpls_status = MplsStatusSnapshot {
        enabled: true,
        interfaces: vec!["ge-0/0/0.0".into()],
        labels: vec![populated_mpls_label_counter.clone()],
        switched_packets: 10,
        switched_bytes: 1280,
        imposed_packets: 5,
        imposed_bytes: 640,
        disposed_v4_packets: 3,
        disposed_v6_packets: 2,
        disposed_bytes: 512,
        ttl_expired_drops: 1,
        unknown_label_drops: 1,
        malformed_drops: 1,
        stack_depth_drops: 1,
        reserved_label_drops: 1,
        disabled_iface_drops: 1,
        mtu_exceeded_drops: 1,
        unresolved_nexthop_drops: 1,
        multicast_drops: 1,
        ha_standby_drops: 1,
    };
    let populated_s5_status = S5ReinjectStatus {
        run_id: "16132-run".into(),
        provenance: vec![S5ReinjectProvenance {
            request_id: 1,
            permit_epoch: 2,
            queue_epoch: 3,
            queue_number: 4,
            family: 5,
            hook: 6,
            owned_ifindex: 7,
            owner: "16132-owner".into(),
            stn: "st0.1".into(),
            outcome: "16132-outcome".into(),
            bytes_written: 8,
            frame_digest: vec![9],
            reason: 10,
        }],
        ..Default::default()
    };
    let populated_wg_peer = WgPeerStatus {
        peer_pubkey_hex: "16132-pub".into(),
        peer_endpoint: "192.0.2.1:51820".into(),
        session_confirmed: true,
    };
    let populated_tunnel_wg_peer = TunnelWgPeerSnapshot {
        wg_peer_pubkey_hex: "16132-pub".into(),
        wg_allowed_ips: vec!["10.0.0.0/8".into()],
        wg_endpoint: "192.0.2.1:51820".into(),
        wg_keepalive_secs: 25,
        wg_preshared_key_hex: String::new(),
    };
    s.insert(
        "address_book_snapshot".into(),
        dump(&AddressBookSnapshot {
            id: 1,
            name: "book16132".into(),
            prefixes_v4: vec!["10.0.0.0/8".into()],
            prefixes_v6: vec!["2001:db8::/32".into()],
        }),
    );
    s.insert(
        "binding_status_populated".into(),
        dump(&BindingStatus {
            last_heartbeat: Some(stamp),
            last_change: Some(stamp),
            ..Default::default()
        }),
    );
    let populated_geoip = GeoIPTableSnapshot {
        generation: 1,
        country_v4: vec![GeoIPCountryEntrySnapshot {
            prefix: "1.1.1.0/24".into(),
            country: "US".into(),
        }],
        country_v6: vec![GeoIPCountryEntrySnapshot {
            prefix: "2001:db8::/32".into(),
            country: "JP".into(),
        }],
        asn_v4: vec![GeoIPASNEntrySnapshot {
            prefix: "1.1.1.0/24".into(),
            asn: 13335,
        }],
        asn_v6: vec![GeoIPASNEntrySnapshot {
            prefix: "2001:db8::/32".into(),
            asn: 64500,
        }],
    };
    s.insert(
        "geoip_country_entry_snapshot".into(),
        dump(&populated_geoip.country_v4[0]),
    );
    s.insert(
        "geoip_asn_entry_snapshot".into(),
        dump(&populated_geoip.asn_v4[0]),
    );
    s.insert("geoip_table_snapshot".into(), dump(&populated_geoip));
    s.insert(
        "policy_rule_snapshot_populated".into(),
        dump(&PolicyRuleSnapshot {
            name: "geo-rule".into(),
            source_countries: vec!["US".into()],
            destination_countries: vec!["DE".into()],
            source_country_excluded: true,
            destination_country_excluded: true,
            source_asns: vec![13335],
            destination_asns: vec![15169],
            source_asn_excluded: true,
            destination_asn_excluded: true,
            dynamic_applications: vec!["junos:QUIC".into()],
            application_categories: vec!["web".into()],
            cos_forwarding_class: "ef".into(),
            pbr_routing_instance: "wan-alt".into(),
            ..Default::default()
        }),
    );
    let populated_bridge_member = BridgeMemberSnapshot {
        name: "ge-0/0/1.0".into(),
        linux_name: "ge-0-0-1".into(),
        parent_linux_name: "ge-0-0-1".into(),
        ifindex: 101,
        bind_ifindex: 101,
        vlan_id: 100,
        native_vlan_id: 10,
        mtu: 1500,
        redundancy_group: 1,
        split_horizon_group: 2,
        vlan_rewrite_action: "swap".into(),
        vlan_rewrite_vid: 200,
        filter_input: "l2-in".into(),
        filter_output: "l2-out".into(),
        link_up: Some(true),
    };
    let populated_bridge_static_mac = BridgeStaticMacSnapshot {
        mac: "02:aa:bb:cc:dd:01".into(),
        interface: "ge-0/0/1.0".into(),
        vlan_id: 100,
    };
    let populated_evpn_remote_mac = EvpnRemoteMacSnapshot {
        mac: "02:ee:00:00:00:01".into(),
        remote_vtep: "10.255.0.2".into(),
        vni: 10100,
    };
    let populated_bridge_vxlan = BridgeVxlanSnapshot {
        vni: 10100,
        local_vtep: "10.255.0.1".into(),
        dst_port: 4789,
        underlay_routing_instance: "underlay".into(),
        underlay_routing_domain: 101,
        underlay_rg: 1,
        ingress_node_replication: true,
        evpn_enabled: true,
        static_remote_vteps: vec!["10.255.0.2".into()],
        evpn_remote_vteps: vec!["10.255.0.3".into()],
        evpn_remote_macs: vec![populated_evpn_remote_mac.clone()],
    };
    let populated_evpn_domain_sync = EvpnDomainSyncSnapshot {
        bridge_domain: "bd-19575".into(),
        vni: 10100,
        remote_vteps: vec!["10.255.0.3".into()],
        remote_macs: vec![populated_evpn_remote_mac.clone()],
    };
    let populated_vxlan_stats = VxlanStatsStatus {
        encap_packets: 10,
        encap_bytes: 1200,
        decap_packets: 11,
        decap_bytes: 1300,
        head_end_replications: 2,
        split_horizon_dropped: 1,
        invalid_header_dropped: 2,
        unknown_vni_dropped: 3,
        underlay_miss_dropped: 4,
        ha_inactive_dropped: 5,
        pmtu_exceeded: 6,
        pmtu_icmp_sent: 7,
        frame_too_large_dropped: 8,
        active_vteps: 2,
        evpn_remote_macs: 1,
    };
    let populated_vxlan_vtep = VxlanVtepStatus {
        bridge_domain: "bd-19575".into(),
        vni: 10100,
        local_vtep: "10.255.0.1".into(),
        remote_vtep: "10.255.0.2".into(),
        dst_port: 4789,
        source: "static+evpn".into(),
        underlay_routing_instance: "underlay".into(),
        mac_count: 1,
    };
    let populated_evpn_entry = EvpnDatabaseEntryStatus {
        bridge_domain: "bd-19575".into(),
        vni: 10100,
        mac: "02:ee:00:00:00:01".into(),
        remote_vtep: "10.255.0.2".into(),
        origin: "evpn-type2".into(),
        age_seconds: 15,
    };
    let populated_evpn_local_mac = EvpnLocalMacExportStatus {
        bridge_domain: "bd-19575".into(),
        vni: 10100,
        mac: "02:aa:bb:cc:dd:99".into(),
        interface: "ge-0/0/1.0".into(),
        ifindex: 12,
        vlan_id: 100,
        redundancy_group: 1,
        age_seconds: 7,
    };
    let populated_bridge_vrrp = BridgeVrrpGroupSnapshot {
        vrid: 10,
        is_ipv6: true,
        active: true,
        accept_data: true,
        virtual_mac: "00:00:5e:00:02:0a".into(),
        vips: vec!["2001:db8:100::1".into()],
    };
    let populated_bridge_domain = BridgeDomainSnapshot {
        name: "bd-19575".into(),
        vlan_ids: vec![100],
        routing_interface: "irb.100".into(),
        irb_ifindex: 60100,
        bvi_mac: "02:bf:bd:00:01:10".into(),
        mac_table_size: 4096,
        mac_aging_seconds: 300,
        filter_input: "l2-in".into(),
        filter_output: "l2-out".into(),
        members: vec![populated_bridge_member.clone()],
        static_macs: vec![populated_bridge_static_mac.clone()],
        vxlan: Some(populated_bridge_vxlan.clone()),
        vrrp_groups: vec![populated_bridge_vrrp.clone()],
    };
    let populated_l2_filter_term = L2FilterTermSnapshot {
        name: "allow-arp".into(),
        source_macs: vec!["02:aa:bb:00:00:00/24".into()],
        dest_macs: vec!["ff:ff:ff:ff:ff:ff".into()],
        ether_types: vec!["arp".into()],
        vlan_ids: vec![100],
        inner_vlan_ids: vec![200],
        vlan_pcps: vec![3],
        action: "accept".into(),
        count: "arp-cnt".into(),
        policer_name: "p-arp".into(),
        next_term: true,
    };
    let populated_l2_filter = L2FilterSnapshot {
        name: "l2-in".into(),
        terms: vec![populated_l2_filter_term.clone()],
    };
    let populated_l2_stats = L2StatsStatus {
        known_unicast: 1,
        flooded: 2,
        flood_copies: 3,
        flood_capped: 4,
        hairpin_dropped: 5,
        split_horizon_dropped: 6,
        no_members_dropped: 7,
        learned: 8,
        moved: 9,
        aged: 10,
        learn_full: 11,
        acl_dropped: 12,
        acl_policed_dropped: 13,
        ha_inactive_dropped: 14,
        vlan_rewrite_errors: 15,
        mtu_dropped: 16,
        bvi_punt: 17,
        bvi_inject: 18,
        bvi_arp_replied: 19,
        mac_entries: 20,
        bridge_domain_count: 1,
    };
    let populated_l2_mac_entry = L2MacEntryStatus {
        bridge_domain: "bd-19575".into(),
        mac: "02:aa:bb:cc:dd:01".into(),
        interface: "ge-0/0/1.0".into(),
        ifindex: 101,
        vlan_id: 100,
        is_static: true,
        age_seconds: 12,
        remote_vtep: "198.51.100.10".into(),
        vni: 5000,
    };
    let populated_l2_bd_status = L2BridgeDomainStatus {
        name: "bd-19575".into(),
        vlan_ids: vec![100],
        routing_interface: "irb.100".into(),
        irb_ifindex: 60100,
        bvi_mac: "02:bf:bd:00:01:10".into(),
        mac_count: 2,
        mac_table_size: 4096,
        mac_aging_seconds: 300,
        members: vec!["ge-0/0/1.0".into()],
        filter_input: "l2-in".into(),
        filter_output: "l2-out".into(),
        vni: 10100,
        local_vtep: "10.255.0.1".into(),
        remote_vteps: vec!["10.255.0.2".into()],
        evpn_enabled: true,
    };
    s.insert(
        "bridge_vxlan_snapshot".into(),
        dump(&populated_bridge_vxlan),
    );
    s.insert(
        "evpn_remote_mac_snapshot".into(),
        dump(&populated_evpn_remote_mac),
    );
    s.insert(
        "evpn_domain_sync_snapshot".into(),
        dump(&populated_evpn_domain_sync),
    );
    s.insert("vxlan_stats_status".into(), dump(&populated_vxlan_stats));
    s.insert("vxlan_vtep_status".into(), dump(&populated_vxlan_vtep));
    s.insert(
        "evpn_database_entry_status".into(),
        dump(&populated_evpn_entry),
    );
    s.insert(
        "evpn_local_mac_export_status".into(),
        dump(&populated_evpn_local_mac),
    );
    s.insert(
        "bridge_domain_snapshot".into(),
        dump(&populated_bridge_domain),
    );
    s.insert(
        "bridge_member_snapshot".into(),
        dump(&populated_bridge_member),
    );
    s.insert(
        "bridge_static_mac_snapshot".into(),
        dump(&populated_bridge_static_mac),
    );
    s.insert(
        "bridge_vrrp_group_snapshot".into(),
        dump(&populated_bridge_vrrp),
    );
    s.insert("l2_filter_snapshot".into(), dump(&populated_l2_filter));
    s.insert(
        "l2_filter_term_snapshot".into(),
        dump(&populated_l2_filter_term),
    );
    s.insert("l2_stats_status".into(), dump(&populated_l2_stats));
    s.insert("l2_mac_entry_status".into(), dump(&populated_l2_mac_entry));
    s.insert(
        "l2_bridge_domain_status".into(),
        dump(&populated_l2_bd_status),
    );
    s.insert(
        "config_snapshot_populated".into(),
        dump(&ConfigSnapshot {
            permit_epoch: 16132,
            queue_epochs: vec![QueueEpochSnapshot { queue: 3, epoch: 4 }],
            ipsec_tunnel_snapshot_generation: 5,
            ipsec_tunnel_rows: vec![IpsecTunnelRowSnapshot {
                stn: "st0.1".into(),
                if_id: 6,
                logical_ifindex: 7,
            }],
            pmech_inventory: Some(populated_pmech_inventory.clone()),
            bindless_selector_fence_enabled: true,
            bindless_selector_rows: vec![IpsecBindlessSelectorSnapshot {
                local_ts: "10.0.0.0/8".into(),
                remote_ts: "192.168.0.0/16".into(),
            }],
            zone_set_validated: true,
            route_table_identities: vec![RouteTableIdentitySnapshot {
                name: "inet.0".into(),
                domain: 20,
                table: 21,
            }],
            forwarding_tables: vec!["inet.0".into()],
            wg_steered_listen_ports: vec![51820],
            no_ipv6_reject_zero_hop_limit: true,
            clear_policies: true,
            clear_zones: true,
            clear_interfaces: true,
            cold_path_sample_mask: Some(22),
            content_digest: "16132-digest".into(),
            geoip: Some(populated_geoip.clone()),
            pcp_listen_port: 5555,
            mpls: Some(populated_mpls_config.clone()),
            // #17134: populated typed userspace subtree so the
            // shared_umem wire keys are pinned by this fixture and the
            // Go #16132 cell (previously `userspace` was `null` here,
            // which is how the #5300 rename drifted unseen).
            userspace: UserspaceSnapshot {
                workers: 23,
                ring_entries: 24,
                shared_umem: Some(SharedUmemSnapshot {
                    mode: "cross-nic".into(),
                    interfaces: vec!["ge-0-0-1".into(), "ge-0-0-2".into()],
                    phase0_artifact_file: "/run/xpf/shared-umem-phase0.json".into(),
                }),
            },
            dpi_config: Some(DpiConfigSnapshot {
                enabled: true,
                max_packets: 12,
                max_bytes: 65536,
                pending_action: "permit".into(),
                builtin_bindings: vec![DpiProtocolBindingSnapshot {
                    protocol: "tls".into(),
                    app_id: 60001,
                    name: "junos:TLS".into(),
                    category: "encrypted".into(),
                }],
                custom_signatures: vec![DpiCustomSignatureSnapshot {
                    app_id: 61001,
                    name: "corp-api".into(),
                    category: "internal".into(),
                    base_protocol: "tls".into(),
                    ip_proto: 6,
                    dst_port_low: 8443,
                    dst_port_high: 8443,
                    hostnames: vec!["api.corp.internal".into()],
                    sni_patterns: vec!["*.corp.example.com".into()],
                    payload_prefix_hex: "160301".into(),
                }],
            }),
            bridge_domains: vec![populated_bridge_domain.clone()],
            l2_filters: vec![populated_l2_filter.clone()],
            ..Default::default()
        }),
    );
    s.insert(
        "dpi_config_snapshot".into(),
        dump(&DpiConfigSnapshot {
            enabled: true,
            max_packets: 12,
            max_bytes: 65536,
            pending_action: "permit".into(),
            builtin_bindings: vec![DpiProtocolBindingSnapshot {
                protocol: "tls".into(),
                app_id: 60001,
                name: "junos:TLS".into(),
                category: "encrypted".into(),
            }],
            custom_signatures: vec![DpiCustomSignatureSnapshot {
                app_id: 61001,
                name: "corp-api".into(),
                category: "internal".into(),
                base_protocol: "tls".into(),
                ip_proto: 6,
                dst_port_low: 8443,
                dst_port_high: 8443,
                hostnames: vec!["api.corp.internal".into()],
                sni_patterns: vec!["*.corp.example.com".into()],
                payload_prefix_hex: "160301".into(),
            }],
        }),
    );
    s.insert(
        "dpi_protocol_binding_snapshot".into(),
        dump(&DpiProtocolBindingSnapshot {
            protocol: "tls".into(),
            app_id: 60001,
            name: "junos:TLS".into(),
            category: "encrypted".into(),
        }),
    );
    s.insert(
        "dpi_custom_signature_snapshot".into(),
        dump(&DpiCustomSignatureSnapshot {
            app_id: 61001,
            name: "corp-api".into(),
            category: "internal".into(),
            base_protocol: "tls".into(),
            ip_proto: 6,
            dst_port_low: 8443,
            dst_port_high: 8443,
            hostnames: vec!["api.corp.internal".into()],
            sni_patterns: vec!["*.corp.example.com".into()],
            payload_prefix_hex: "160301".into(),
        }),
    );
    let mut populated_dpi_proto_flows = std::collections::BTreeMap::new();
    populated_dpi_proto_flows.insert("tls".to_string(), 42u64);
    s.insert(
        "dpi_status_snapshot".into(),
        dump(&DpiStatusSnapshot {
            enabled: true,
            backend: "pure-rust-zero-alloc".into(),
            packets_inspected: 100,
            bytes_inspected: 4096,
            flows_classified: 42,
            flows_unknown_final: 1,
            flows_budget_exhausted: 2,
            flows_bypassed_finalized: 900,
            late_binding_permits: 30,
            late_binding_denies: 3,
            late_binding_rejects: 1,
            late_binding_cos_overrides: 4,
            late_binding_pbr_overrides: 5,
            custom_signature_hits: 6,
            table_capacity_skips: 0,
            flows_seeded_from_ha_sync: 4,
            protocol_flows: populated_dpi_proto_flows.clone(),
        }),
    );
    // #17134: standalone specimens for the typed userspace subtree, so
    // the Rust census gate requires these types (not just ConfigSnapshot).
    s.insert(
        "userspace_snapshot".into(),
        dump(&UserspaceSnapshot {
            workers: 23,
            ring_entries: 24,
            shared_umem: Some(SharedUmemSnapshot {
                mode: "cross-nic".into(),
                interfaces: vec!["ge-0-0-1".into(), "ge-0-0-2".into()],
                phase0_artifact_file: "/run/xpf/shared-umem-phase0.json".into(),
            }),
        }),
    );
    s.insert(
        "shared_umem_snapshot".into(),
        dump(&SharedUmemSnapshot {
            mode: "cross-nic".into(),
            interfaces: vec!["ge-0-0-1".into(), "ge-0-0-2".into()],
            phase0_artifact_file: "/run/xpf/shared-umem-phase0.json".into(),
        }),
    );
    let populated_capture_req = CaptureControlRequest {
        session_id: 1,
        interface: "ge-0-0-0".into(),
        ifindexes: vec![5],
        direction: "both".into(),
        snaplen: 256,
        max_packets: 100,
        timeout_secs: 30,
        drain_max: 64,
        protocol: "tcp".into(),
        host: "10.0.0.1".into(),
        src_prefix: "10.0.0.0/24".into(),
        dst_prefix: "198.51.100.0/24".into(),
        port: 443,
        src_port: 40000,
        dst_port: 443,
    };
    let populated_trace_req = TraceControlRequest {
        interface: "ge-0-0-0".into(),
        ingress_ifindex: 5,
        zone: "trust".into(),
        protocol: "tcp".into(),
        src_prefix: "10.0.0.0/24".into(),
        dst_prefix: "198.51.100.0/24".into(),
        src_port: 40000,
        dst_port: 443,
        max_packets: 64,
        timeout_secs: 30,
    };
    let populated_profile_req = ProfileControlRequest {
        stride: 16,
        timeout_secs: 60,
        reset: true,
    };
    let populated_obs_req = ObservabilityControlRequest {
        action: "start".into(),
        capture: Some(populated_capture_req.clone()),
        trace: Some(populated_trace_req.clone()),
        profile: Some(populated_profile_req.clone()),
    };
    let populated_capture_pkt = CapturePacketWire {
        ts_sec: 1_700_000_000,
        ts_nsec: 123_456_789,
        ifindex: 5,
        interface: "ge-0-0-0".into(),
        queue_id: 0,
        direction: "rx".into(),
        link_type: 1,
        orig_len: 64,
        data_hex: "00112233".into(),
    };
    let populated_capture_resp = CaptureControlResponse {
        session_id: 1,
        armed: true,
        captured_total: 1,
        dropped_total: 0,
        pending_packets: 0,
        max_packets: 100,
        snaplen: 256,
        remaining_ms: 29_000,
        packets: vec![populated_capture_pkt.clone()],
    };
    let populated_trace_stage = TraceStageWire {
        stage: "ingress".into(),
        outcome: "pass".into(),
        detail_a: 5,
        detail_b: 1,
        detail_c: 2,
        detail_ip: "10.0.0.1".into(),
    };
    let populated_trace_record = TraceRecordWire {
        seq: 1,
        timestamp_ns: 1_000_000,
        worker_id: 0,
        ingress_ifindex: 5,
        ingress_interface: "ge-0-0-0".into(),
        ingress_queue: 0,
        vlan_id: 100,
        ingress_zone: "trust".into(),
        egress_zone: "untrust".into(),
        protocol: 6,
        pkt_len: 64,
        src_ip: "10.0.0.1".into(),
        dst_ip: "198.51.100.1".into(),
        src_port: 40000,
        dst_port: 443,
        nat_applied: true,
        nat_kind: "snat".into(),
        nat_rule_id: 7,
        nat_src_ip: "203.0.113.1".into(),
        nat_dst_ip: "198.51.100.1".into(),
        nat_src_port: 50000,
        nat_dst_port: 443,
        session_hit: true,
        session_id: 42,
        policy_id: 11,
        fib_table_id: 1,
        fib_nexthop: "203.0.113.254".into(),
        egress_ifindex: 6,
        egress_interface: "ge-0-0-1".into(),
        egress_cos_queue: 2,
        verdict: "forward".into(),
        drop_reason: "policy_deny".into(),
        stages: vec![populated_trace_stage.clone()],
    };
    let populated_trace_resp = TraceControlResponse {
        session_id: 1,
        armed: true,
        max_packets: 64,
        captured_packets: 1,
        remaining_ms: 29_000,
        records: vec![populated_trace_record.clone()],
    };
    let populated_profile_stage = ProfileStageWire {
        stage: "parse".into(),
        calls: 10,
        packets: 160,
        raw_cycles: 3200,
        corrected_cycles: 3000,
        cycles_per_pkt: 18.75,
        ns_per_pkt: 9.375,
        cpu_share_pct: 25.0,
    };
    let populated_profile_resp = ProfileControlResponse {
        armed: true,
        generation: 1,
        stride: 16,
        clock_source: "tsc".into(),
        unit: "tsc-cycles".into(),
        tsc_ghz: 2.0,
        bracket_overhead_cycles: 20,
        remaining_ms: 59_000,
        total_cycles_per_pkt: 75.0,
        total_ns_per_pkt: 37.5,
        stages: vec![populated_profile_stage.clone()],
    };
    let populated_obs_resp = ObservabilityControlResponse {
        capture: Some(populated_capture_resp.clone()),
        trace: Some(populated_trace_resp.clone()),
        profile: Some(populated_profile_resp.clone()),
    };
    s.insert(
        "capture_control_request".into(),
        dump(&populated_capture_req),
    );
    s.insert("trace_control_request".into(), dump(&populated_trace_req));
    s.insert(
        "profile_control_request".into(),
        dump(&populated_profile_req),
    );
    s.insert(
        "observability_control_request".into(),
        dump(&populated_obs_req),
    );
    s.insert("capture_packet_wire".into(), dump(&populated_capture_pkt));
    s.insert(
        "capture_control_response".into(),
        dump(&populated_capture_resp),
    );
    s.insert("trace_stage_wire".into(), dump(&populated_trace_stage));
    s.insert("trace_record_wire".into(), dump(&populated_trace_record));
    s.insert("trace_control_response".into(), dump(&populated_trace_resp));
    s.insert("profile_stage_wire".into(), dump(&populated_profile_stage));
    s.insert(
        "profile_control_response".into(),
        dump(&populated_profile_resp),
    );
    s.insert(
        "observability_control_response".into(),
        dump(&populated_obs_resp),
    );
    s.insert(
        "control_request_populated".into(),
        dump(&ControlRequest {
            consume_cos_sojourn_window: true,
            idle_leases: vec![populated_idle_lease.clone()],
            lease_export: Some(LeaseExportRequest {
                paged: true,
                cursor: "16132-cursor".into(),
                max: 42,
            }),
            session_policy_list: Some(SessionPolicyListRequest {
                policy_ids: vec![11],
                mode: "16132".into(),
                before_secs: Some(23),
                families: vec![2],
                classes: vec!["16132".into()],
                continuation: "16132-cont".into(),
            }),
            session_counter_query: Some(SessionCounterQueryRequest {
                src_ip: "10.0.0.1".into(),
                dst_ip: "10.0.0.2".into(),
                src_port: 40001,
                dst_port: 443,
                protocol: 6,
            }),
            standby_neighbors: vec![NeighborSnapshot {
                interface: "ge-0-0-1".into(),
                ifindex: 5,
                family: "inet".into(),
                ip: "10.0.1.10".into(),
                mac: "02:aa:bb:cc:dd:ee".into(),
                state: "reachable".into(),
                router: false,
                link_local: false,
            }],
            standby_neighbor_rg_ids: vec![1],
            standby_neighbor_rg_ttl_ms: vec![1000],
            pcp_pin: Some(PcpPinControlRequest {
                pool_name: "pool1".into(),
                rule_name: "rs1/r1".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                routing_scope: 0,
                remote_ip: "198.51.100.20".into(),
                remote_port: 443,
                suggested_ip: "203.0.113.10".into(),
                suggested_port: 45000,
                prefer_failure: true,
                lifetime_sec: 300,
                nonce: [1; 12],
                opcode: 1,
                filters: vec![PcpFilterWire {
                    remote_ip: "198.51.100.0".into(),
                    prefix_len: 24,
                    remote_port: 443,
                }],
            }),
            pcp_unpin: Some(PcpUnpinControlRequest {
                pool_name: "pool1".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                routing_scope: 0,
                remote_ip: "198.51.100.20".into(),
                remote_port: 443,
                nonce: Some([1; 12]),
                expected_incarnation: Some(7),
            }),
            pcp_sync_import: vec![PcpSyncWire {
                pool_name: "pool1".into(),
                rule_name: "rs1/r1".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                routing_scope: 0,
                remote_ip: "198.51.100.20".into(),
                remote_port: 443,
                translated_ip: "203.0.113.10".into(),
                translated_port: 45000,
                nonce: [1; 12],
                opcode: 1,
                filters: vec![PcpFilterWire {
                    remote_ip: "198.51.100.0".into(),
                    prefix_len: 24,
                    remote_port: 443,
                }],
                remaining_ns: 300_000_000_000,
            }],
            lb_sync: Some(LbSyncRequest {
                vips: vec![LbVipWire {
                    name: "web-v4".into(),
                    address: "198.51.100.10".into(),
                    protocol: "tcp".into(),
                    port: 443,
                    mode: "dnat".into(),
                    encap_source: "10.0.0.1".into(),
                    snat_source: "10.0.99.1".into(),
                    redundancy_group: 1,
                    backends: vec![LbBackendWire {
                        address: "10.0.1.11".into(),
                        weight: 100,
                        target_port: 8443,
                        mac: "02:aa:bb:cc:dd:11".into(),
                        egress_ifindex: 5,
                    }],
                }],
                table_size: 65537,
            }),
            pktio_sync: Some(PktIoSyncRequest {
                ports: vec![PktIoPortWire {
                    name: "cni0".into(),
                    driver: "memif".into(),
                    port_id: 1,
                    ifindex: 12,
                    socket_path: "/run/xpf/memif/cni0.sock".into(),
                    vnet_hdr: true,
                    gso_enabled: true,
                    mtu: 1500,
                }],
                bonds: vec![PktIoBondWire {
                    bond_if_id: 100,
                    name: "ae0".into(),
                    members: vec![1, 2],
                    active_members: Some(vec![1, 2]),
                    subinterfaces: vec![PktIoBondSubifWire {
                        sub_if_id: 110,
                        vlan_id: 100,
                    }],
                    mac: "02:aa:bb:cc:dd:01".into(),
                    member_macs: vec!["02:aa:bb:cc:dd:11".into(), "02:aa:bb:cc:dd:12".into()],
                    member_names: vec!["ge-0-0-1".into(), "ge-0-0-2".into()],
                    lacp_mode: "active".into(),
                    lacp_rate: "fast".into(),
                    lacp_system_priority: 32768,
                    min_links: 2,
                }],
                gso_enabled: true,
                tunnel_gro_enabled: true,
                tunnel_gro_max_flows: 64,
            }),
            pktio_inject_l2: Some(PktIoInjectL2Request {
                port_id: 1,
                frame_hex: "ffffffffffff02000000000108060001".into(),
            }),
            observability: Some(populated_obs_req.clone()),
            forwarding_groups_install: Some(populated_fg_install.clone()),
            forwarding_groups_elig: Some(populated_fg_elig.clone()),
            geoip: Some(populated_geoip.clone()),
            tailscale: Some(TailscaleControlRequest {
                claim: Some(TailscaleClaimRequest {
                    interface: "ts0".into(),
                    listen_port: 41641,
                    transport_addr: "203.0.113.10".into(),
                    transport_addr6: "2001:db8::10".into(),
                    zone: "tailscale".into(),
                    routing_instance: "vr-edge".into(),
                    no_transport_checksum: true,
                    ha_rg_id: 1,
                    ha_active: true,
                    derp_bulk_shed: true,
                    punt_queue_capacity: 1024,
                    logical_ifindex: 77,
                    release: false,
                    ..Default::default()
                }),
                peer_sync: Some(TailscalePeerSyncRequest {
                    interface: "ts0".into(),
                    peers: vec![TailscalePeerWire {
                        public_key_hex: "aa".repeat(32),
                        endpoint: "198.51.100.1:41641".into(),
                        allowed_ips: vec!["100.64.0.2/32".into()],
                        derp_region: 1,
                        local_index: 1001,
                        peer_index: 2002,
                        initiator: true,
                        remove: false,
                        ..Default::default()
                    }],
                    packet_filter_enforced: true,
                    packet_filter: vec![TailscaleFilterRuleWire {
                        src_ips: vec!["100.64.0.2/32".into()],
                        dst_ports: vec![TailscaleNetPortRangeWire {
                            ip: "10.0.0.0/8".into(),
                            port_first: 443,
                            port_last: 443,
                        }],
                        ip_proto: vec![6],
                    }],
                }),
                derp_inject: Some(TailscaleDerpInjectRequest {
                    from_pub_hex: "aa".repeat(32),
                    payload_hex: "04000000".into(),
                }),
                max_punt_drain: 256,
            }),
            bridge_domain: Some("bd-19575".into()),
            pba_sync_import: vec![PbaBlockSyncWire {
                pool_name: "cgnat-pba".into(),
                subscriber_ip: "100.64.0.10".into(),
                routing_scope: 0,
                external_ip: "203.0.113.10".into(),
                port_low: 1024,
                port_high: 1087,
                generation: 1,
                remaining_active_ns: 300_000_000_000,
                remaining_hold_down_ns: 0,
                state: 1,
            }],
            pba_sync_cursor: 1,
            pba_sync_limit: 512,
            pba_sync_snapshot_begin: true,
            pba_sync_snapshot_end: true,
            nat_log_drain_max: 256,
            nat_log_interim_cursor: 2048,
            nat_log_interim_limit: 2048,
            evpn_domains: vec![populated_evpn_domain_sync.clone()],
            evpn_local_fdb_limit: 512,
            mpls_routes: vec![populated_mpls_label_route.clone()],
            gre_tx_seqs: vec![GreTxSeqWire {
                outer_family: "inet".into(),
                source: "192.0.2.1".into(),
                destination: "192.0.2.2".into(),
                key: 0x1234_5678,
                transport_table: "blue".into(),
                tx_seq: 5_000_000,
            }],
            ..Default::default()
        }),
    );
    s.insert(
        "gre_tx_seq_wire".into(),
        dump(&GreTxSeqWire {
            outer_family: "inet".into(),
            source: "192.0.2.1".into(),
            destination: "192.0.2.2".into(),
            key: 0x1234_5678,
            transport_table: "blue".into(),
            tx_seq: 5_000_000,
        }),
    );
    s.insert(
        "pba_block_sync_wire".into(),
        dump(&PbaBlockSyncWire {
            pool_name: "cgnat-pba".into(),
            subscriber_ip: "100.64.0.10".into(),
            routing_scope: 0,
            external_ip: "203.0.113.10".into(),
            port_low: 1024,
            port_high: 1087,
            generation: 1,
            remaining_active_ns: 300_000_000_000,
            remaining_hold_down_ns: 0,
            state: 1,
        }),
    );
    s.insert(
        "nat_log_event_wire".into(),
        dump(&NatLogEventWire {
            kind: "block-alloc".into(),
            pool_name: "cgnat-pba".into(),
            subscriber_ip: "100.64.0.10".into(),
            external_ip: "203.0.113.10".into(),
            routing_scope: 0,
            port_low: 1024,
            port_high: 1087,
            limit: 8,
            timestamp_ns: 1_000_000_000,
        }),
    );
    s.insert(
        "nat_consistency_violation_wire".into(),
        dump(&NatConsistencyViolationWire {
            check: "pba-grid-owned-drift".into(),
            pool_name: "cgnat-pba".into(),
            detail: "example violation".into(),
        }),
    );
    s.insert(
        "nat_consistency_report_wire".into(),
        dump(&NatConsistencyReportWire {
            consistent: false,
            pools_audited: 1,
            active_sessions: 10,
            allocated_ports: 10,
            active_pba_blocks: 1,
            quarantined_blocks: 0,
            pcp_pins: 0,
            transient_findings: 0,
            violations: vec![NatConsistencyViolationWire {
                check: "pba-grid-owned-drift".into(),
                pool_name: "cgnat-pba".into(),
                detail: "example violation".into(),
            }],
        }),
    );
    s.insert(
        "source_nat_rule_snapshot_populated".into(),
        dump(&SourceNATRuleSnapshot {
            rule_set: "rs-pba".into(),
            pool_name: "cgnat-pba".into(),
            pool_addresses: vec!["203.0.113.0/28".into()],
            pool_exclude_addresses: vec!["203.0.113.0/32".into()],
            pool_routing_instance: "vrf-wan".into(),
            port_overloading_factor: 4,
            pba_block_size: 64,
            pba_max_blocks_per_host: 8,
            pba_active_block_timeout_secs: 300,
            pba_block_hold_down_secs: 120,
            ..Default::default()
        }),
    );
    s.insert(
        "source_nat_pool_status_populated".into(),
        dump(&SourceNatPoolStatus {
            pool_name: "cgnat-pba".into(),
            pba_enabled: true,
            pba_block_size: 64,
            pba_active_blocks: 4,
            pba_quarantined_blocks: 1,
            pba_subscribers: 3,
            pba_block_allocs_total: 10,
            pba_block_frees_total: 6,
            pba_grid_exhaustions_total: 1,
            subscriber_quota_hits_total: 2,
            hairpin_hits_total: 5,
            natlog_events_emitted_total: 18,
            natlog_events_dropped_total: 1,
            ..Default::default()
        }),
    );
    let populated_lb_backend = LbBackendWire {
        address: "10.0.1.11".into(),
        weight: 100,
        target_port: 8443,
        mac: "02:aa:bb:cc:dd:11".into(),
        egress_ifindex: 5,
    };
    let populated_lb_vip = LbVipWire {
        name: "web-v4".into(),
        address: "198.51.100.10".into(),
        protocol: "tcp".into(),
        port: 443,
        mode: "dnat".into(),
        encap_source: "10.0.0.1".into(),
        snat_source: "10.0.99.1".into(),
        redundancy_group: 1,
        backends: vec![populated_lb_backend.clone()],
    };
    let populated_lb_backend_stat = LbBackendStatWire {
        address: "10.0.1.11".into(),
        weight: 100,
        target_port: 8443,
        packets: 100,
        bytes: 12800,
        connections: 4,
    };
    let populated_lb_vip_stat = LbVipStatWire {
        name: "web-v4".into(),
        address: "198.51.100.10".into(),
        protocol: "tcp".into(),
        port: 443,
        mode: "dnat".into(),
        backends: vec![populated_lb_backend_stat.clone()],
    };
    let populated_lb_stats = LbStatsWire {
        vips: vec![populated_lb_vip_stat.clone()],
        dnat_sessions_active: 4,
    };
    s.insert("lb_backend_wire".into(), dump(&populated_lb_backend));
    s.insert("lb_vip_wire".into(), dump(&populated_lb_vip));
    s.insert(
        "lb_sync_request".into(),
        dump(&LbSyncRequest {
            vips: vec![populated_lb_vip],
            table_size: 65537,
        }),
    );
    s.insert(
        "lb_backend_stat_wire".into(),
        dump(&populated_lb_backend_stat),
    );
    s.insert("lb_vip_stat_wire".into(), dump(&populated_lb_vip_stat));
    s.insert("lb_stats_wire".into(), dump(&populated_lb_stats));
    let populated_pktio_port = PktIoPortWire {
        name: "cni0".into(),
        driver: "memif".into(),
        port_id: 1,
        ifindex: 12,
        socket_path: "/run/xpf/memif/cni0.sock".into(),
        vnet_hdr: true,
        gso_enabled: true,
        mtu: 1500,
    };
    let populated_pktio_bond_subif = PktIoBondSubifWire {
        sub_if_id: 110,
        vlan_id: 100,
    };
    let populated_pktio_bond = PktIoBondWire {
        bond_if_id: 100,
        name: "ae0".into(),
        members: vec![1, 2],
        active_members: Some(vec![1, 2]),
        subinterfaces: vec![populated_pktio_bond_subif.clone()],
        mac: "02:aa:bb:cc:dd:01".into(),
        member_macs: vec!["02:aa:bb:cc:dd:11".into(), "02:aa:bb:cc:dd:12".into()],
        member_names: vec!["ge-0-0-1".into(), "ge-0-0-2".into()],
        lacp_mode: "active".into(),
        lacp_rate: "fast".into(),
        lacp_system_priority: 32768,
        min_links: 2,
    };
    let populated_pktio_lacp_member = PktIoLacpMemberStatusWire {
        name: "ge-0-0-1".into(),
        port_id: 1,
        link_up: true,
        state: "distributing".into(),
        detail: "distributing".into(),
        rx_state: "current".into(),
        selected: "selected".into(),
        held_back: true,
        actor_flags: "AFGSCD--".into(),
        actor_key: 101,
        actor_port: 2,
        actor_port_priority: 32768,
        has_partner: true,
        partner_system_priority: 32768,
        partner_system: "02:bb:cc:dd:ee:01".into(),
        partner_key: 7,
        partner_port: 3,
        partner_port_priority: 32768,
        partner_flags: "AFGSCD--".into(),
        rx_pdus: 42,
        tx_pdus: 43,
        rx_bad: 1,
        rx_loop: 1,
        rx_marker: 2,
        expiries: 1,
    };
    let populated_pktio_lacp_bond = PktIoLacpBondStatusWire {
        bond_if_id: 100,
        name: "ae0".into(),
        mode: "active".into(),
        rate: "fast".into(),
        system_priority: 32768,
        system_mac: "02:aa:bb:cc:dd:01".into(),
        key: 101,
        min_links: 2,
        below_min_links: true,
        state: "up".into(),
        rx_dropped: 3,
        members: vec![populated_pktio_lacp_member.clone()],
    };
    let populated_pktio_port_status = PktIoPortStatusWire {
        name: "cni0".into(),
        driver: "memif".into(),
        port_id: 1,
        link_up: true,
        rx_packets: 100,
        rx_bytes: 12800,
        tx_packets: 99,
        tx_bytes: 12600,
        tx_drops: 1,
    };
    let populated_pktio_status = PktIoStatusWire {
        compiled_drivers: vec!["af_xdp".into(), "af_packet".into(), "memif".into()],
        active_ports: vec![populated_pktio_port_status.clone()],
        bonds: vec![populated_pktio_bond.clone()],
        lacp_bonds: vec![populated_pktio_lacp_bond.clone()],
        lacp_rx_blocked_drops: 5,
        lacp_tx_blocked_drops: 6,
        gso_enabled: true,
        gso_packets_in: 10,
        gso_segments_out: 30,
        gso_errors: 1,
        tunnel_gro_enabled: true,
        tunnel_gro_packets_in: 40,
        tunnel_gro_packets_out: 12,
        tunnel_gro_coalesced: 28,
        tunnel_gro_flushes: 5,
    };
    s.insert("pkt_io_port_wire".into(), dump(&populated_pktio_port));
    s.insert(
        "pkt_io_bond_subif_wire".into(),
        dump(&populated_pktio_bond_subif),
    );
    s.insert("pkt_io_bond_wire".into(), dump(&populated_pktio_bond));
    s.insert(
        "pkt_io_lacp_member_status_wire".into(),
        dump(&populated_pktio_lacp_member),
    );
    s.insert(
        "pkt_io_lacp_bond_status_wire".into(),
        dump(&populated_pktio_lacp_bond),
    );
    s.insert(
        "pkt_io_inject_l2_request".into(),
        dump(&PktIoInjectL2Request {
            port_id: 1,
            frame_hex: "ffffffffffff02000000000108060001".into(),
        }),
    );
    s.insert(
        "pkt_io_sync_request".into(),
        dump(&PktIoSyncRequest {
            ports: vec![populated_pktio_port],
            bonds: vec![populated_pktio_bond],
            gso_enabled: true,
            tunnel_gro_enabled: true,
            tunnel_gro_max_flows: 64,
        }),
    );
    s.insert(
        "pkt_io_port_status_wire".into(),
        dump(&populated_pktio_port_status),
    );
    s.insert("pkt_io_status_wire".into(), dump(&populated_pktio_status));
    s.insert(
        "pcp_filter_wire".into(),
        dump(&PcpFilterWire {
            remote_ip: "198.51.100.0".into(),
            prefix_len: 24,
            remote_port: 443,
        }),
    );
    s.insert(
        "pcp_pin_control_request".into(),
        dump(&PcpPinControlRequest {
            pool_name: "pool1".into(),
            rule_name: "rs1/r1".into(),
            protocol: 17,
            internal_ip: "100.64.0.10".into(),
            internal_port: 5060,
            routing_scope: 0,
            remote_ip: "198.51.100.20".into(),
            remote_port: 443,
            suggested_ip: "203.0.113.10".into(),
            suggested_port: 45000,
            prefer_failure: true,
            lifetime_sec: 300,
            nonce: [1; 12],
            opcode: 1,
            filters: vec![PcpFilterWire {
                remote_ip: "198.51.100.0".into(),
                prefix_len: 24,
                remote_port: 443,
            }],
        }),
    );
    s.insert(
        "pcp_pin_control_response".into(),
        dump(&PcpPinControlResponse {
            status: "ok".into(),
            pool_name: "pool1".into(),
            external_ip: "203.0.113.10".into(),
            external_port: 45000,
            created: true,
            incarnation: 7,
        }),
    );
    s.insert(
        "pcp_unpin_control_request".into(),
        dump(&PcpUnpinControlRequest {
            pool_name: "pool1".into(),
            protocol: 17,
            internal_ip: "100.64.0.10".into(),
            internal_port: 5060,
            routing_scope: 0,
            remote_ip: "198.51.100.20".into(),
            remote_port: 443,
            nonce: Some([1; 12]),
            expected_incarnation: Some(7),
        }),
    );
    s.insert(
        "pcp_sync_wire".into(),
        dump(&PcpSyncWire {
            pool_name: "pool1".into(),
            rule_name: "rs1/r1".into(),
            protocol: 17,
            internal_ip: "100.64.0.10".into(),
            internal_port: 5060,
            routing_scope: 0,
            remote_ip: "198.51.100.20".into(),
            remote_port: 443,
            translated_ip: "203.0.113.10".into(),
            translated_port: 45000,
            nonce: [1; 12],
            opcode: 1,
            filters: vec![PcpFilterWire {
                remote_ip: "198.51.100.0".into(),
                prefix_len: 24,
                remote_port: 443,
            }],
            remaining_ns: 300_000_000_000,
        }),
    );
    s.insert(
        "session_delta_loss_baseline".into(),
        dump(&populated_loss_baseline),
    );
    s.insert(
        "session_delta_loss_probe_request".into(),
        dump(&SessionDeltaLossProbeRequest {
            baseline: Some(populated_loss_baseline.clone()),
        }),
    );
    s.insert(
        "session_delta_loss_probe_response".into(),
        dump(&SessionDeltaLossProbeResponse {
            valid: true,
            pid: 16132,
            started_at: stamp.clone(),
            helper_status_measurement_sequence: 42,
            event_stream_session_delta_lost_open: 1,
            event_stream_session_delta_lost_close: 2,
            event_stream_session_delta_lost_update: 3,
            lost_since: Some(6),
        }),
    );
    s.insert(
        "control_response_populated".into(),
        dump(&ControlResponse {
            ok: true,
            error: "16132-error".into(),
            error_code: "16132-error-code".into(),
            error_retry_class: "retry_debt".into(),
            session_counters: vec![SessionCounterRowWire {
                worker_id: 1,
                answered: true,
                found: true,
                replica: true,
                fwd_packets: 2,
                fwd_bytes: 3,
                rev_packets: 4,
                rev_bytes: 5,
            }],
            status: Some(ProcessStatus::default()),
            // #18635: the Go wire census needs a populated probe response,
            // including its timestamp identity and optional since-total.
            session_delta_loss_probe: Some(SessionDeltaLossProbeResponse {
                valid: true,
                pid: 16132,
                started_at: stamp.clone(),
                helper_status_measurement_sequence: 41,
                event_stream_session_delta_lost_open: 1,
                event_stream_session_delta_lost_close: 2,
                event_stream_session_delta_lost_update: 3,
                lost_since: Some(6),
            }),
            session_policy_matches: vec![populated_policy_match.clone()],
            session_policy_per_worker_errors: vec!["16132-per-worker".into()],
            session_deltas: vec![SessionDeltaInfo::default()],
            idle_leases: vec![populated_idle_lease.clone()],
            display_leases: vec![DisplayLeaseWire {
                pool_name: "p16132".into(),
                ..Default::default()
            }],
            lease_export_more: true,
            lease_export_continuation: "16132-next".into(),
            // #18752: omitted when false, so only a populated specimen
            // carries it to the Go completeness oracle.
            session_export_abandoned: true,
            policy_delete_errors: vec!["16132-delete".into()],
            fib_routes: vec![populated_fib_route.clone()],
            pcp_pin_result: Some(PcpPinControlResponse {
                status: "ok".into(),
                pool_name: "pool1".into(),
                external_ip: "203.0.113.10".into(),
                external_port: 45000,
                created: true,
                incarnation: 7,
            }),
            pcp_unpinned: true,
            pcp_sync_leases: vec![PcpSyncWire {
                pool_name: "pool1".into(),
                rule_name: "rs1/r1".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                routing_scope: 0,
                remote_ip: "198.51.100.20".into(),
                remote_port: 443,
                translated_ip: "203.0.113.10".into(),
                translated_port: 45000,
                nonce: [1; 12],
                opcode: 1,
                filters: vec![PcpFilterWire {
                    remote_ip: "198.51.100.0".into(),
                    prefix_len: 24,
                    remote_port: 443,
                }],
                remaining_ns: 300_000_000_000,
            }],
            pcp_sync_imported: 1,
            lb_stats: Some(populated_lb_stats),
            pktio_status: Some(populated_pktio_status),
            observability: Some(populated_obs_resp.clone()),
            forwarding_groups_stats: Some(populated_fg_stats.clone()),
            tailscale: Some(TailscaleControlResponse {
                status: Some(TailscaleStatusWire {
                    claimed: true,
                    interface: "ts0".into(),
                    listen_port: 41641,
                    zone: "tailscale".into(),
                    routing_instance: "vr-edge".into(),
                    ha_rg_id: 1,
                    ha_active: true,
                    no_transport_checksum: true,
                    derp_bulk_shed: true,
                    peer_count: 1,
                    wg_fastpath_rx_packets: 10,
                    wg_fastpath_rx_bytes: 12000,
                    wg_fastpath_tx_packets: 11,
                    wg_fastpath_tx_bytes: 13000,
                    wg_fastpath_drops: 1,
                    disco_admitted: 2,
                    disco_evictions: 1,
                    stun_punted: 3,
                    handshake_punted: 4,
                    derp_shed: 5,
                    punt_queue_depth: 6,
                    punt_queue_drops: 7,
                    ha_standby_drops: 8,
                    peers: vec![TailscalePeerStatusWire {
                        public_key_hex: "aa".repeat(32),
                        endpoint: "198.51.100.1:41641".into(),
                        allowed_ips: vec!["100.64.0.2/32".into()],
                        derp_region: 1,
                        has_session: true,
                        rx_packets: 10,
                        tx_packets: 11,
                    }],
                }),
                punted: vec![TailscalePuntPacketWire {
                    interface: "ts0".into(),
                    src_ip: "198.51.100.1".into(),
                    src_port: 41641,
                    dst_ip: "203.0.113.10".into(),
                    dst_port: 41641,
                    kind: "disco".into(),
                    payload_hex: "5453f09f92ac".into(),
                }],
            }),
            bridge_macs: vec![populated_l2_mac_entry.clone()],
            cleared_bridge_macs: 3,
            bridge_domains: vec![populated_l2_bd_status.clone()],
            pba_sync_leases: vec![PbaBlockSyncWire {
                pool_name: "cgnat-pba".into(),
                subscriber_ip: "100.64.0.10".into(),
                routing_scope: 0,
                external_ip: "203.0.113.10".into(),
                port_low: 1024,
                port_high: 1087,
                generation: 1,
                remaining_active_ns: 300_000_000_000,
                remaining_hold_down_ns: 0,
                state: 1,
            }],
            pba_sync_more: true,
            pba_sync_next_cursor: 2,
            pba_sync_imported: 1,
            nat_log_events: vec![NatLogEventWire {
                kind: "block-alloc".into(),
                pool_name: "cgnat-pba".into(),
                subscriber_ip: "100.64.0.10".into(),
                external_ip: "203.0.113.10".into(),
                routing_scope: 0,
                port_low: 1024,
                port_high: 1087,
                limit: 8,
                timestamp_ns: 1_000_000_000,
            }],
            nat_log_emitted: 1,
            nat_log_dropped: 1,
            nat_log_interim_more: true,
            nat_log_interim_next_cursor: 2048,
            nat_consistency: Some(NatConsistencyReportWire {
                consistent: true,
                pools_audited: 1,
                active_sessions: 10,
                allocated_ports: 10,
                active_pba_blocks: 1,
                quarantined_blocks: 0,
                pcp_pins: 0,
                transient_findings: 0,
                violations: vec![],
            }),
            vxlan_vteps: vec![populated_vxlan_vtep.clone()],
            evpn_entries: vec![populated_evpn_entry.clone()],
            evpn_local_macs: vec![populated_evpn_local_mac.clone()],
            evpn_local_macs_truncated: true,
            gre_tx_seqs: vec![GreTxSeqWire {
                outer_family: "inet".into(),
                source: "192.0.2.1".into(),
                destination: "192.0.2.2".into(),
                key: 0x1234_5678,
                transport_table: "blue".into(),
                tx_seq: 5_000_000,
            }],
            gre_tx_seqs_imported: 1,
            ..Default::default()
        }),
    );
    s.insert(
        "cos_interface_status_populated".into(),
        dump(&CoSInterfaceStatus {
            owner_worker_id: Some(3),
            ..Default::default()
        }),
    );
    s.insert(
        "cos_queue_status_populated".into(),
        dump(&CoSQueueStatus {
            owner_worker_id: Some(3),
            equal_flow_fail_open_reason: "16132-reason".into(),
            equal_flow_target_policy: "16132-policy".into(),
            lease_v8_worker_requested_bytes: vec![4],
            lease_v8_worker_granted_bytes: vec![5],
            sojourn_window_peak_ns: 6,
            ..Default::default()
        }),
    );
    s.insert(
        "cos_scheduler_snapshot_populated".into(),
        dump(&CoSSchedulerSnapshot {
            equal_flow_target_policy: "16132-policy".into(),
            ..Default::default()
        }),
    );
    s.insert(
        "fib_next_hop_wire".into(),
        dump(&populated_fib_route.next_hops[0]),
    );
    s.insert("fib_route_wire".into(), dump(&populated_fib_route));
    s.insert(
        "firewall_term_snapshot_populated".into(),
        dump(&FirewallTermSnapshot {
            flex_match: Some(FlexMatchSnapshot {
                offset: 1,
                length: 2,
                value: 3,
                mask: 4,
                match_start: "layer-4".into(),
            }),
            source_countries: vec!["US".into()],
            destination_countries: vec!["DE".into()],
            source_countries_except: vec!["RU".into()],
            destination_countries_except: vec!["CN".into()],
            source_asns: vec![13335],
            destination_asns: vec![15169],
            source_asns_except: vec![64500],
            destination_asns_except: vec![64501],
            dynamic_applications: vec!["junos:TLS".into()],
            application_categories: vec!["encrypted".into()],
            ..Default::default()
        }),
    );
    s.insert(
        "flex_match_snapshot".into(),
        dump(&FlexMatchSnapshot {
            offset: 1,
            length: 2,
            value: 3,
            mask: 4,
            match_start: "layer-4".into(),
        }),
    );
    s.insert(
        "flow_worker_status_populated".into(),
        dump(&FlowWorkerStatus {
            cos_queue_id: Some(5),
            dscp_rewrite: Some(6),
            ..Default::default()
        }),
    );
    s.insert(
        "ha_group_status_populated".into(),
        dump(&HAGroupStatus {
            lease_state: "16132-state".into(),
            lease_until: 7,
            ..Default::default()
        }),
    );
    s.insert("mpls_config_snapshot".into(), dump(&populated_mpls_config));
    s.insert(
        "mpls_label_route_snapshot".into(),
        dump(&populated_mpls_label_route),
    );
    s.insert(
        "mpls_imposition_route_snapshot".into(),
        dump(&populated_mpls_imposition),
    );
    s.insert("mpls_status_snapshot".into(), dump(&populated_mpls_status));
    s.insert(
        "mpls_label_counter_status".into(),
        dump(&populated_mpls_label_counter),
    );
    s.insert(
        "interface_snapshot_populated".into(),
        dump(&InterfaceSnapshot {
            inner_vlan_id: 200,
            outer_tpid: 0x88a8,
            peer_ifindex: 1_000_001,
            peer_interface: "lt-0/0/0.2".into(),
            lag_parent: "ae0".into(),
            secure_tunnel: true,
            link_up: Some(true),
            family_mpls: true,
            vrrp_virtual_macs: vec!["00:00:5e:00:01:0a".into()],
            vrrp_no_accept_ips: vec!["192.0.2.1".into()],
            ..Default::default()
        }),
    );
    s.insert(
        "ipsec_bindless_selector_snapshot".into(),
        dump(&IpsecBindlessSelectorSnapshot {
            local_ts: "10.0.0.0/8".into(),
            remote_ts: "192.168.0.0/16".into(),
        }),
    );
    s.insert(
        "ipsec_main_route_next_hop_snapshot".into(),
        dump(&IpsecMainRouteNextHopSnapshot {
            ifindex: 14,
            weight: 15,
        }),
    );
    s.insert(
        "ipsec_main_route_snapshot".into(),
        dump(&IpsecMainRouteSnapshot {
            domain: 10,
            table: 11,
            family: "inet".into(),
            destination: "203.0.113.0/24".into(),
            protocol: 12,
            disposition: 13,
            next_hops: vec![IpsecMainRouteNextHopSnapshot {
                ifindex: 14,
                weight: 15,
            }],
        }),
    );
    s.insert(
        "ipsec_pmech_inventory_snapshot".into(),
        dump(&populated_pmech_inventory),
    );
    s.insert(
        "ipsec_pmech_tunnel_row_snapshot".into(),
        dump(&IpsecPMechTunnelRowSnapshot {
            stn: "st0.1".into(),
            if_id: 16,
            logical_ifindex: 17,
            explicit_selectors: vec![IpsecTrafficSelectorSnapshot {
                name: "ts16132".into(),
                local_ts: "10.0.0.0/8".into(),
                remote_ts: "192.168.0.0/16".into(),
                source: "16132".into(),
            }],
            effective_prefixes: vec!["10.0.0.0/8".into()],
            ingress_prefixes: vec!["10.1.0.0/16".into()],
            destination_prefixes: vec!["192.168.0.0/16".into()],
            inventory_generation: 18,
            fib_generation: 19,
            source_kind: "16132".into(),
            selector_provenance: "16132".into(),
            inventory_complete: true,
            inventory_valid: true,
            inventory_reason: "16132".into(),
        }),
    );
    s.insert(
        "ipsec_traffic_selector_snapshot".into(),
        dump(&IpsecTrafficSelectorSnapshot {
            name: "ts16132".into(),
            local_ts: "10.0.0.0/8".into(),
            remote_ts: "192.168.0.0/16".into(),
            source: "16132".into(),
        }),
    );
    s.insert(
        "ipsec_tunnel_row_snapshot".into(),
        dump(&IpsecTunnelRowSnapshot {
            stn: "st0.1".into(),
            if_id: 6,
            logical_ifindex: 7,
        }),
    );
    s.insert(
        "nat_app_term_wire".into(),
        dump(&NatAppTermWire {
            protocol: 6,
            ports: vec![NatPortRangeWire {
                low: 1024,
                high: 2048,
            }],
            src_ports: vec![NatPortRangeWire {
                low: 3072,
                high: 4096,
            }],
            icmp_type: Some(8),
            icmp_code: Some(0),
        }),
    );
    s.insert(
        "nat_port_range_wire".into(),
        dump(&NatPortRangeWire {
            low: 1024,
            high: 2048,
        }),
    );
    s.insert(
        "permitted_remote_wire".into(),
        dump(&PermittedRemoteWire {
            ip: "8.8.8.8".into(),
            port: 443,
        }),
    );
    s.insert(
        "policy_application_snapshot_populated".into(),
        dump(&PolicyApplicationSnapshot {
            icmp_type: Some(8),
            icmp_code: Some(0),
            inactivity_timeout: Some(30),
            ..Default::default()
        }),
    );
    s.insert(
        "policy_rename_ancestry".into(),
        dump(&PolicyRenameAncestry {
            source_rule_id: "16132-src".into(),
            destination_rule_id: "16132-dst".into(),
            source_from_zone: "trust".into(),
            source_to_zone: "untrust".into(),
            destination_from_zone: "trust".into(),
            destination_to_zone: "untrust".into(),
            source_from_zone_id: 1,
            source_to_zone_id: 2,
            destination_from_zone_id: 3,
            destination_to_zone_id: 4,
            source_from_zone_any: true,
            source_to_zone_any: true,
            destination_from_zone_any: true,
            destination_to_zone_any: true,
        }),
    );
    s.insert(
        "policy_session_rebind".into(),
        dump(&PolicySessionRebind {
            family: "inet".into(),
            src_ip: "10.0.0.1".into(),
            dst_ip: "10.0.0.2".into(),
            src_port: 40001,
            dst_port: 443,
            protocol: 6,
            routing_domain: 7,
            policy_id: 8,
            rule_id: "16132-rule".into(),
            ingress_zone: 9,
            egress_zone: 10,
            tunnel_discriminator: 11,
        }),
    );
    s.insert(
        "process_status_populated".into(),
        dump(&ProcessStatus {
            linked_libelf_version: "16132-elf".into(),
            linked_zlib_version: "16132-zlib".into(),
            linked_zstd_version: "16132-zstd".into(),
            last_snapshot_at: Some(stamp),
            neighbor_replace_applied: Some(true),
            worker_rx_poll_epochs: vec![19032, 19033],
            unzoned_ingress_denied_total: 107,
            unzoned_egress_denied_total: 211,
            // #18529: distinct sentinels pin all four helper status keys.
            handshake_relay_outbox_drops_total: 431,
            handshake_relay_refused_total: 433,
            handshake_relay_lock_attempts_total: 439,
            handshake_relay_lock_contended_total: 443,
            dynamic_neighbor_keys: vec!["16132-key".into()],
            wg_tunnels: vec![WgTunnelStatus {
                tunnel: "st0.1".into(),
                peers: vec![populated_wg_peer.clone()],
                ..Default::default()
            }],
            per_binding: vec![BindingCountersSnapshot::default()],
            zone_counter_layout_version: 1,
            zone_counter_slotted_zone_ids: vec![7],
            zone_counter_overflow_active: true,
            zone_traffic_counters: vec![ZoneTrafficCounterStatus::default()],
            flood_counter_layout_version: 1,
            flood_counter_slotted_zone_ids: vec![7],
            flood_counter_overflow_active: true,
            zone_flood_counters: vec![ZoneFloodCounterStatus::default()],
            last_resolution: Some(PacketResolution::default()),
            s5_reinject: Some(populated_s5_status.clone()),
            learned_route_import_capped: Some(true),
            mpls: Some(populated_mpls_status.clone()),
            dpi_status: Some(DpiStatusSnapshot {
                enabled: true,
                backend: "pure-rust-zero-alloc".into(),
                packets_inspected: 100,
                bytes_inspected: 4096,
                flows_classified: 42,
                flows_unknown_final: 1,
                flows_budget_exhausted: 2,
                flows_bypassed_finalized: 900,
                late_binding_permits: 30,
                late_binding_denies: 3,
                late_binding_rejects: 1,
                late_binding_cos_overrides: 4,
                late_binding_pbr_overrides: 5,
                custom_signature_hits: 6,
                table_capacity_skips: 0,
                flows_seeded_from_ha_sync: 4,
                protocol_flows: populated_dpi_proto_flows,
            }),
            l2_stats: Some(populated_l2_stats.clone()),
            vxlan_stats: Some(populated_vxlan_stats.clone()),
            ..Default::default()
        }),
    );
    s.insert(
        "queue_epoch_snapshot".into(),
        dump(&QueueEpochSnapshot { queue: 3, epoch: 4 }),
    );
    s.insert(
        "queue_status_populated".into(),
        dump(&QueueStatus {
            last_change: Some(stamp),
            ..Default::default()
        }),
    );
    s.insert(
        "route_snapshot_populated".into(),
        dump(&RouteSnapshot {
            mtu: 1500,
            // #17134 drive-by (witness of the class this issue fixes):
            // `next_table_route` (#16614) is `skip_serializing_if` false,
            // so no specimen carried it and the Go #16132 cell was red
            // on master. Pin it true here.
            next_table_route: true,
            ..Default::default()
        }),
    );
    s.insert(
        "route_table_identity_snapshot".into(),
        dump(&RouteTableIdentitySnapshot {
            name: "inet.0".into(),
            domain: 20,
            table: 21,
        }),
    );
    s.insert(
        "s5_reinject_provenance".into(),
        dump(&S5ReinjectProvenance {
            request_id: 1,
            permit_epoch: 2,
            queue_epoch: 3,
            queue_number: 4,
            family: 5,
            hook: 6,
            owned_ifindex: 7,
            owner: "16132-owner".into(),
            stn: "st0.1".into(),
            outcome: "16132-outcome".into(),
            bytes_written: 8,
            frame_digest: vec![9],
            reason: 10,
        }),
    );
    s.insert("s5_reinject_status".into(), dump(&populated_s5_status));
    s.insert(
        "screen_profile_snapshot_populated".into(),
        dump(&ScreenProfileSnapshot {
            alarm_without_drop: true,
            ..Default::default()
        }),
    );
    s.insert(
        "session_counter_query_request".into(),
        dump(&SessionCounterQueryRequest {
            src_ip: "10.0.0.1".into(),
            dst_ip: "10.0.0.2".into(),
            src_port: 40001,
            dst_port: 443,
            protocol: 6,
        }),
    );
    s.insert(
        "session_counter_row_wire".into(),
        dump(&SessionCounterRowWire {
            worker_id: 1,
            answered: true,
            found: true,
            replica: true,
            fwd_packets: 2,
            fwd_bytes: 3,
            rev_packets: 4,
            rev_bytes: 5,
        }),
    );
    s.insert(
        "session_policy_list_request".into(),
        dump(&SessionPolicyListRequest {
            policy_ids: vec![11],
            mode: "16132".into(),
            before_secs: Some(23),
            families: vec![2],
            classes: vec!["16132".into()],
            continuation: "16132-cont".into(),
        }),
    );
    s.insert("session_policy_match".into(), dump(&populated_policy_match));
    s.insert(
        "session_policy_tuple".into(),
        dump(&SessionPolicyTuple {
            addr_family: 2,
            protocol: 6,
            src_ip: "10.0.0.1".into(),
            dst_ip: "10.0.0.2".into(),
            src_port: 40001,
            dst_port: 443,
            tunnel_discriminator: 9,
            routing_domain: 7,
        }),
    );
    s.insert(
        "session_sync_request_populated".into(),
        dump(&SessionSyncRequest {
            forward_wire_alias_origin: false,
            primary_liveness: true,
            app_id: 60004,
            policy_matches: Some(vec![populated_policy_match.clone()]),
            ..Default::default()
        }),
    );
    s.insert(
        "three_color_policer_status_populated".into(),
        dump(&ThreeColorPolicerStatus {
            family: "inet".into(),
            filter_name: "16132-filter".into(),
            term_name: "16132-term".into(),
            ..Default::default()
        }),
    );
    s.insert(
        "tunnel_endpoint_snapshot_populated".into(),
        dump(&TunnelEndpointSnapshot {
            link_up: Some(true),
            sequence_numbers: true,
            wg_peers: vec![populated_tunnel_wg_peer.clone()],
            ..Default::default()
        }),
    );
    s.insert(
        "tunnel_wg_peer_snapshot".into(),
        dump(&populated_tunnel_wg_peer),
    );
    s.insert("wg_peer_status".into(), dump(&populated_wg_peer));
    s.insert(
        "wg_tunnel_status".into(),
        dump(&WgTunnelStatus {
            tunnel: "st0.1".into(),
            peers: vec![populated_wg_peer.clone()],
            ..Default::default()
        }),
    );
    s.insert(
        "ipsec_pmech_inventory_snapshot".into(),
        dump(&populated_pmech_inventory),
    );
    s.insert(
        "syn_cookie_key_ring_snapshot".into(),
        dump(&SynCookieKeyRingSnapshot {
            period_secs: 64,
            bases: vec![SynCookieKeyBaseSnapshot {
                base: "16132-base".to_string().into(),
                accept_only: true,
            }],
        }),
    );
    s.insert(
        "syn_cookie_key_base_snapshot".into(),
        dump(&SynCookieKeyBaseSnapshot {
            base: "16132-base".to_string().into(),
            accept_only: true,
        }),
    );
    s.insert(
        "worker_runtime_status_populated".into(),
        dump(&WorkerRuntimeStatus {
            rx_poll_epoch: 19032,
            session_volume_high_water: 1,
            tick_pre_poll_ns: 187141,
            tick_poll_ns: 187142,
            tick_post_poll_ns: 187143,
            tick_pre_poll_max_ns: 187144,
            tick_poll_max_ns: 187145,
            tick_post_poll_max_ns: 187146,
            tick_slow_1ms_total: 187147,
            cold_path_layout_version: 2,
            cold_path_active_slot_ids: vec![3],
            cold_path_active_zone_from: vec![4],
            cold_path_active_zone_to: vec![5],
            cold_path_active_samples: vec![6],
            cold_path_active_sum_ns: vec![7],
            cold_path_active_buckets: vec![vec![8]],
            cold_path_active_builder_collision: vec![true],
            cold_path_overflow_active: true,
            cold_path_sample_phase: 9,
            cold_path_wrapper_underflow_count: 10,
            cold_path_ns_per_tsc_q32: 11,
            cold_path_wrapper_ns_baseline: 12,
            cold_path_clock_source: "16132-clock".into(),
            cold_path_snapshot_failed: 13,
            ..Default::default()
        }),
    );
    let specimens = Value::Object(s);

    let actual =
        serde_json::to_string_pretty(&specimens).expect("specimens serialize to pretty JSON");

    let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("protocol_wire_v1.json");

    if std::env::var("XPF_PROTOCOL_WIRE_REGEN").is_ok() {
        std::fs::create_dir_all(fixture_path.parent().unwrap()).expect("create fixtures dir");
        std::fs::write(&fixture_path, format!("{}\n", actual)).expect("write regenerated fixture");
        eprintln!("regenerated fixture at {}", fixture_path.display());
        return;
    }

    let baseline = std::fs::read_to_string(&fixture_path).unwrap_or_else(|e| {
        panic!(
            "wire fixture missing at {}: {}. Regenerate with \
             XPF_PROTOCOL_WIRE_REGEN=1 cargo test --bin xpf-userspace-dp \
             wire_invariant_default_specimens",
            fixture_path.display(),
            e
        )
    });

    if baseline.trim() != actual.trim() {
        let tmp = fixture_path.with_extension("json.actual");
        let _ = std::fs::write(&tmp, format!("{}\n", actual));
        panic!(
            "wire-format drift detected vs {}.\nActual written to {}.\n\
             Inspect: diff -u {} {}\n\
             If intentional, regenerate with \
             XPF_PROTOCOL_WIRE_REGEN=1 cargo test --bin xpf-userspace-dp \
             wire_invariant_default_specimens",
            fixture_path.display(),
            tmp.display(),
            fixture_path.display(),
            tmp.display(),
        );
    }
}

// #10203: the populated linked-versions specimen pins the three serde keys.
// A rename of any key (or a revert to omitting them) fails here AND in the
// Go agreement cell, which reads the same specimen bytes from the fixture.
#[test]
fn linked_lib_versions_populated_specimen_pins_wire_keys_10203() {
    let specimen = ProcessStatus {
        linked_libelf_version: "10203-elf-sentinel".into(),
        linked_zlib_version: "10203-zlib-sentinel".into(),
        linked_zstd_version: "10203-zstd-sentinel".into(),
        ..Default::default()
    };
    let value = serde_json::to_value(&specimen).expect("linked-versions specimen serializes");
    for (key, want) in [
        ("linked_libelf_version", "10203-elf-sentinel"),
        ("linked_zlib_version", "10203-zlib-sentinel"),
        ("linked_zstd_version", "10203-zstd-sentinel"),
    ] {
        assert_eq!(
            value.get(key).and_then(serde_json::Value::as_str),
            Some(want),
            "specimen must carry {key}={want}"
        );
    }
}

// #6459/#6463: cross-language wire-key contract for the two new fail-closed
// filter-term markers. The Go producer
// (pkg/dataplane/userspace/protocol_policies.go) marshals
// `ports_unrepresentable` / `address_unrepresentable` with omitempty; the Rust
// consumer (protocol/security.rs) decodes them with serde(default). A key
// rename on either side must fail a test here (Rust decode) or in the Go-side
// contract test (Go encode) instead of silently degrading to the pre-fix
// narrowing behavior.
#[test]
fn firewall_term_snapshot_unrepresentable_marker_wire_keys_6459_6463() {
    // Rust serialize: both markers set -> exact wire keys present and true.
    let term = FirewallTermSnapshot {
        ports_unrepresentable: true,
        address_unrepresentable: true,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&term).expect("serialize FirewallTermSnapshot");
    assert_eq!(value["ports_unrepresentable"], true);
    assert_eq!(value["address_unrepresentable"], true);

    // Go-style payload (only the two marker keys populated) decodes into the
    // marker fields — mirrors the Go encoder on the tolerant/HA-sync path.
    let decoded: FirewallTermSnapshot = serde_json::from_value(serde_json::json!({
        "name": "t",
        "action": "discard",
        "ports_unrepresentable": true,
        "address_unrepresentable": true
    }))
    .expect("decode Go-style marker payload");
    assert!(decoded.ports_unrepresentable);
    assert!(decoded.address_unrepresentable);

    // Legacy payload (keys absent — an older Go control plane, #1961) decodes
    // with both markers false, i.e. the pre-fix behavior window is explicit,
    // not a decode failure.
    let legacy: FirewallTermSnapshot = serde_json::from_value(serde_json::json!({
        "name": "t",
        "action": "discard"
    }))
    .expect("legacy payload without the markers decodes");
    assert!(!legacy.ports_unrepresentable);
    assert!(!legacy.address_unrepresentable);
}

// #9875: cross-language wire-key contract for the whole-`from`-leaf fail-closed
// marker. The Go producer (pkg/dataplane/userspace/protocol_policies.go)
// marshals `from_unrepresentable` with omitempty; the Rust consumer
// (protocol/security.rs) decodes it with serde(default). A key rename on
// either side must fail a test here (Rust decode) or in the Go-side contract
// test (Go encode) instead of silently degrading to the pre-fix widening
// behavior.
#[test]
fn firewall_term_snapshot_from_unrepresentable_wire_key_9875() {
    // Rust serialize: marker set -> exact wire key present and true.
    let term = FirewallTermSnapshot {
        from_unrepresentable: true,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&term).expect("serialize FirewallTermSnapshot");
    assert_eq!(value["from_unrepresentable"], true);

    // Go-style payload (only the marker key populated) decodes into the
    // marker field — mirrors the Go encoder on the tolerant/HA-sync path.
    let decoded: FirewallTermSnapshot = serde_json::from_value(serde_json::json!({
        "name": "t",
        "action": "discard",
        "from_unrepresentable": true
    }))
    .expect("decode Go-style marker payload");
    assert!(decoded.from_unrepresentable);

    // Legacy payload (key absent — an older Go control plane, #1961) decodes
    // with the marker false, i.e. the pre-fix behavior window is explicit,
    // not a decode failure.
    let legacy: FirewallTermSnapshot = serde_json::from_value(serde_json::json!({
        "name": "t",
        "action": "discard"
    }))
    .expect("legacy payload without the marker decodes");
    assert!(!legacy.from_unrepresentable);
}

// #1642: Rust→Go status-field parity. These serde tests pin the exact wire
// keys for the four field groups the Go side previously dropped on unmarshal
// (HAGroupStatus lease telemetry, CoSQueueStatus starvation/ring counters,
// BindingStatus post-drain backup drops, ProcessStatus event-stream
// connected/seq/acked). The matching Go decode tests live in
// pkg/dataplane/userspace/protocol_test.go (*Parity1642). A rename on this
// side is caught here; the Go side then fails to decode the renamed key.

#[test]
fn ha_group_status_lease_fields_wire_keys_1642() {
    let status = HAGroupStatus {
        rg_id: 1,
        active: true,
        watchdog_timestamp: 1,
        forwarding_active: true,
        lease_state: "owner".to_string(),
        lease_until: 9876543210,
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize HAGroupStatus");
    assert_eq!(value["forwarding_active"], true);
    assert_eq!(value["lease_state"], "owner");
    assert_eq!(value["lease_until"], 9876543210u64);
    let back: HAGroupStatus = serde_json::from_value(value).expect("deserialize HAGroupStatus");
    assert!(back.forwarding_active);
    assert_eq!(back.lease_state, "owner");
    assert_eq!(back.lease_until, 9876543210);
}

#[test]
fn cos_queue_status_starvation_counters_wire_keys_1642() {
    let status = CoSQueueStatus {
        root_token_starvation_parks: 11,
        queue_token_starvation_parks: 22,
        tx_ring_full_submit_stalls: 33,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize CoSQueueStatus");
    assert_eq!(value["root_token_starvation_parks"], 11u64);
    assert_eq!(value["queue_token_starvation_parks"], 22u64);
    assert_eq!(value["tx_ring_full_submit_stalls"], 33u64);
}

// #1829 Phase 1: round-trip + backward-compat pin for the sojourn
// telemetry trio. The wire keys feed
// pkg/dataplane/userspace/protocol.go and the Prometheus gauges
// `xpf_userspace_cos_sojourn_{ewma,peak,windowed_min}_ns` — a rename
// on either side must fail a test instead of silently decoding zero.
// `sojourn_windowed_min_ns` is the #1829 Phase-2 gate metric.
#[test]
fn cos_queue_status_sojourn_roundtrip_1829() {
    let status = CoSQueueStatus {
        sojourn_ewma_ns: 2_500_000,
        sojourn_peak_ns: 9_000_000,
        sojourn_window_peak_ns: 4_200_000,
        sojourn_windowed_min_ns: 1_750_000,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize CoSQueueStatus");
    assert_eq!(value["sojourn_ewma_ns"], 2_500_000u64);
    assert_eq!(value["sojourn_peak_ns"], 9_000_000u64);
    assert_eq!(value["sojourn_window_peak_ns"], 4_200_000u64);
    assert_eq!(value["sojourn_windowed_min_ns"], 1_750_000u64);
    let back: CoSQueueStatus = serde_json::from_value(value).expect("deserialize CoSQueueStatus");
    assert_eq!(back.sojourn_ewma_ns, 2_500_000);
    assert_eq!(back.sojourn_peak_ns, 9_000_000);
    assert_eq!(back.sojourn_window_peak_ns, 4_200_000);
    assert_eq!(back.sojourn_windowed_min_ns, 1_750_000);

    // Pre-#1829 / pre-#19024 payload (keys absent) must decode with zero defaults,
    // and default CoSQueueStatus must omit sojourn_window_peak_ns when 0
    // (skip_serializing_if = "crate::protocol::u64_is_zero" keeps default
    // wire specimens byte-identical).
    let mut legacy_value =
        serde_json::to_value(CoSQueueStatus::default()).expect("serialize default CoSQueueStatus");
    assert!(
        !legacy_value
            .as_object()
            .expect("CoSQueueStatus serializes to an object")
            .contains_key("sojourn_window_peak_ns"),
        "default CoSQueueStatus must omit zero sojourn_window_peak_ns",
    );
    for key in [
        "sojourn_ewma_ns",
        "sojourn_peak_ns",
        "sojourn_windowed_min_ns",
    ] {
        legacy_value
            .as_object_mut()
            .expect("CoSQueueStatus serializes to an object")
            .remove(key)
            .unwrap_or_else(|| panic!("new key {key} present before strip"));
    }
    let legacy: CoSQueueStatus =
        serde_json::from_value(legacy_value).expect("pre-#1829 payload decodes");
    assert_eq!(legacy.sojourn_ewma_ns, 0);
    assert_eq!(legacy.sojourn_peak_ns, 0);
    assert_eq!(legacy.sojourn_window_peak_ns, 0);
    assert_eq!(legacy.sojourn_windowed_min_ns, 0);
}

// #1830 (g): round-trip + backward-compat pin for the bucket-vs-flow
// occupancy telemetry. The wire keys feed
// pkg/dataplane/userspace/protocol.go and the Prometheus gauges
// `xpf_userspace_cos_flow_fair_buckets_occupied` /
// `xpf_userspace_cos_flow_fair_flows_active` — a rename on either side
// must fail a test instead of silently decoding zero.
#[test]
fn cos_queue_status_flow_fair_occupancy_roundtrip_1830() {
    let status = CoSQueueStatus {
        flow_fair_buckets_occupied: 9,
        flow_fair_flows_active: 12,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize CoSQueueStatus");
    assert_eq!(value["flow_fair_buckets_occupied"], 9u64);
    assert_eq!(value["flow_fair_flows_active"], 12u64);
    let back: CoSQueueStatus = serde_json::from_value(value).expect("deserialize CoSQueueStatus");
    assert_eq!(back.flow_fair_buckets_occupied, 9);
    assert_eq!(back.flow_fair_flows_active, 12);

    // Pre-#1830 payload (keys absent) must decode with zero defaults.
    let mut legacy_value =
        serde_json::to_value(CoSQueueStatus::default()).expect("serialize default CoSQueueStatus");
    for key in ["flow_fair_buckets_occupied", "flow_fair_flows_active"] {
        legacy_value
            .as_object_mut()
            .expect("CoSQueueStatus serializes to an object")
            .remove(key)
            .unwrap_or_else(|| panic!("new key {key} present before strip"));
    }
    let legacy: CoSQueueStatus =
        serde_json::from_value(legacy_value).expect("pre-#1830 payload decodes");
    assert_eq!(legacy.flow_fair_buckets_occupied, 0);
    assert_eq!(legacy.flow_fair_flows_active, 0);
}

#[test]
fn binding_status_post_drain_backup_cos_drops_wire_keys_1642() {
    let status = BindingStatus {
        post_drain_backup_cos_drops: 7,
        post_drain_backup_cos_drop_bytes: 4096,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize BindingStatus");
    assert_eq!(value["post_drain_backup_cos_drops"], 7u64);
    assert_eq!(value["post_drain_backup_cos_drop_bytes"], 4096u64);
    // These are binding-scoped: CoSQueueStatus must NOT also carry them.
    let cos: serde_json::Value = serde_json::to_value(CoSQueueStatus {
        post_drain_backup_bytes: 1,
        ..Default::default()
    })
    .expect("serialize CoSQueueStatus");
    assert!(cos.get("post_drain_backup_cos_drops").is_none());
    assert!(cos.get("post_drain_backup_cos_drop_bytes").is_none());
    assert_eq!(cos["post_drain_backup_bytes"], 1u64);
}

// #1946: wire key + roundtrip + omitempty pin for the FabricRedirect
// fail-closed drop counter. Feeds pkg/dataplane/userspace/protocol.go
// (FabricRedirectUnsendableDrops). A rename or skip-semantics change on
// either side must fail here instead of silently decoding empty; the
// `default` attribute keeps a mixed-version control socket (older helper
// omits the key) decoding to 0.
#[test]
fn binding_status_fabric_redirect_unsendable_drops_wire_key_1946() {
    let status = BindingStatus {
        fabric_redirect_unsendable_drops: 9,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize BindingStatus");
    assert_eq!(value["fabric_redirect_unsendable_drops"], 9u64);

    // Round-trip preserves the value.
    let decoded: BindingStatus = serde_json::from_value(value).expect("deserialize BindingStatus");
    assert_eq!(decoded.fabric_redirect_unsendable_drops, 9);

    // Mixed-version tolerance: an older helper that omits the key (but
    // still emits the required fields) decodes it to the default 0.
    let mut legacy_value =
        serde_json::to_value(BindingStatus::default()).expect("serialize default BindingStatus");
    legacy_value
        .as_object_mut()
        .expect("object")
        .remove("fabric_redirect_unsendable_drops");
    let legacy: BindingStatus =
        serde_json::from_value(legacy_value).expect("deserialize legacy BindingStatus");
    assert_eq!(legacy.fabric_redirect_unsendable_drops, 0);
}

// #15285: kernel rx_ring_full wire key.
#[test]
fn binding_status_kernel_rx_ring_full_wire_key_15285() {
    let status = BindingStatus {
        kernel_rx_ring_full: 109,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize BindingStatus");
    assert_eq!(value["kernel_rx_ring_full"], 109u64);
    let decoded: BindingStatus = serde_json::from_value(value).expect("deserialize BindingStatus");
    assert_eq!(decoded.kernel_rx_ring_full, 109);
    let mut legacy_value =
        serde_json::to_value(BindingStatus::default()).expect("serialize default BindingStatus");
    legacy_value
        .as_object_mut()
        .expect("object")
        .remove("kernel_rx_ring_full");
    let legacy: BindingStatus =
        serde_json::from_value(legacy_value).expect("deserialize legacy BindingStatus");
    assert_eq!(legacy.kernel_rx_ring_full, 0);
}

#[test]
fn process_status_event_stream_fields_wire_keys_1642() {
    let status = ProcessStatus {
        event_stream_connected: true,
        event_stream_seq: 4242,
        event_stream_acked: 4200,
        event_stream_write_stalls: 17,
        event_stream_session_delta_lost_open: 18,
        event_stream_session_delta_lost_close: 19,
        event_stream_session_delta_lost_update: 20,
        helper_status_measurement_sequence: 21,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize ProcessStatus");
    assert_eq!(value["event_stream_connected"], true);
    assert_eq!(value["event_stream_seq"], 4242u64);
    assert_eq!(value["event_stream_acked"], 4200u64);
    // #2381: stalled-consumer backlog counter must survive the wire under its
    // exact key so the Go status adapter can surface it.
    assert_eq!(value["event_stream_write_stalls"], 17u64);
    // #18635: all HA session-delta loss kinds have stable wire keys for the
    // Go status adapter; generic producer drops are deliberately separate.
    assert_eq!(value["event_stream_session_delta_lost_open"], 18u64);
    assert_eq!(value["event_stream_session_delta_lost_close"], 19u64);
    assert_eq!(value["event_stream_session_delta_lost_update"], 20u64);
    assert_eq!(value["helper_status_measurement_sequence"], 21u64);
}

#[test]
fn process_status_event_stream_producer_counters_wire_keys_10979() {
    let status = ProcessStatus {
        event_stream_policy_deny_sent: 101,
        event_stream_policy_deny_dropped: 102,
        event_stream_policy_deny_rate_limited: 103,
        event_stream_policy_deny_queue_full: 104,
        event_stream_policy_deny_disconnected: 105,
        event_stream_screen_drop_sent: 106,
        event_stream_screen_drop_dropped: 107,
        event_stream_screen_drop_rate_limited: 108,
        event_stream_screen_drop_queue_full: 109,
        event_stream_screen_drop_disconnected: 110,
        event_stream_filter_log_sent: 111,
        event_stream_filter_log_dropped: 112,
        event_stream_filter_log_rate_limited: 113,
        event_stream_filter_log_queue_full: 114,
        event_stream_filter_log_disconnected: 115,
        event_stream_session_close_sent: 116,
        event_stream_session_close_dropped: 117,
        event_stream_session_close_rate_limited: 118,
        event_stream_session_close_queue_full: 119,
        event_stream_session_close_disconnected: 120,
        event_stream_session_create_sent: 121,
        event_stream_session_create_dropped: 122,
        event_stream_session_create_rate_limited: 123,
        event_stream_session_create_queue_full: 124,
        event_stream_session_create_disconnected: 125,
        ..Default::default()
    };
    let mut wire = serde_json::to_value(&status).expect("serialize ProcessStatus");
    for (key, want) in [
        ("event_stream_policy_deny_sent", 101),
        ("event_stream_policy_deny_dropped", 102),
        ("event_stream_policy_deny_rate_limited", 103),
        ("event_stream_policy_deny_queue_full", 104),
        ("event_stream_policy_deny_disconnected", 105),
        ("event_stream_screen_drop_sent", 106),
        ("event_stream_screen_drop_dropped", 107),
        ("event_stream_screen_drop_rate_limited", 108),
        ("event_stream_screen_drop_queue_full", 109),
        ("event_stream_screen_drop_disconnected", 110),
        ("event_stream_filter_log_sent", 111),
        ("event_stream_filter_log_dropped", 112),
        ("event_stream_filter_log_rate_limited", 113),
        ("event_stream_filter_log_queue_full", 114),
        ("event_stream_filter_log_disconnected", 115),
        ("event_stream_session_close_sent", 116),
        ("event_stream_session_close_dropped", 117),
        ("event_stream_session_close_rate_limited", 118),
        ("event_stream_session_close_queue_full", 119),
        ("event_stream_session_close_disconnected", 120),
        ("event_stream_session_create_sent", 121),
        ("event_stream_session_create_dropped", 122),
        ("event_stream_session_create_rate_limited", 123),
        ("event_stream_session_create_queue_full", 124),
        ("event_stream_session_create_disconnected", 125),
    ] {
        assert_eq!(
            wire.get(key).and_then(serde_json::Value::as_u64),
            Some(want),
            "ProcessStatus must export {key}"
        );
    }

    wire.as_object_mut()
        .expect("status object")
        .remove("event_stream_policy_deny_dropped");
    let legacy: ProcessStatus =
        serde_json::from_value(wire).expect("legacy helper status remains decodable");
    assert_eq!(legacy.event_stream_policy_deny_dropped, 0);
}

#[test]
fn process_status_replay_evictions_wire_key_2382() {
    let status = ProcessStatus {
        event_stream_replay_evictions: 9,
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize ProcessStatus");
    // #2382: the replay-buffer eviction telemetry-loss counter must survive
    // the wire under its exact key so the Go status adapter and Prometheus
    // collector can surface it.
    assert_eq!(value["event_stream_replay_evictions"], 9u64);

    // Round-trip with the key absent (legacy helper) must default to 0, not
    // fail to decode (#[serde(default)]).
    let mut legacy =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    legacy
        .as_object_mut()
        .expect("object")
        .remove("event_stream_replay_evictions");
    let decoded: ProcessStatus =
        serde_json::from_value(legacy).expect("decode legacy ProcessStatus");
    assert_eq!(decoded.event_stream_replay_evictions, 0);
}

// #1863 Step-0: round-trip + omitempty pin for the per-worker v8
// lease claim-flow vectors. The wire keys feed
// pkg/dataplane/userspace/protocol.go and the Prometheus counters
// `xpf_userspace_cos_lease_v8_{requested,granted}_bytes_total` — a
// rename or skip-semantics change on either side must fail here
// instead of silently decoding empty.
#[test]
fn cos_queue_status_lease_claim_flow_roundtrip_1863() {
    let status = CoSQueueStatus {
        lease_v8_worker_requested_bytes: vec![100, 0, 250].into(),
        lease_v8_worker_granted_bytes: vec![90, 0, 200].into(),
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize CoSQueueStatus");
    assert_eq!(
        value["lease_v8_worker_requested_bytes"],
        serde_json::json!([100, 0, 250])
    );
    assert_eq!(
        value["lease_v8_worker_granted_bytes"],
        serde_json::json!([90, 0, 200])
    );
    let back: CoSQueueStatus = serde_json::from_value(value).expect("deserialize CoSQueueStatus");
    assert_eq!(back.lease_v8_worker_requested_bytes, vec![100, 0, 250]);
    assert_eq!(back.lease_v8_worker_granted_bytes, vec![90, 0, 200]);

    // Legacy/non-v8 rows: empty vectors must be OMITTED from the wire
    // (byte-identical pre-#1863 encoding) and absent keys must decode
    // to empty defaults.
    let default_value =
        serde_json::to_value(CoSQueueStatus::default()).expect("serialize default CoSQueueStatus");
    let obj = default_value
        .as_object()
        .expect("CoSQueueStatus serializes to an object");
    assert!(!obj.contains_key("lease_v8_worker_requested_bytes"));
    assert!(!obj.contains_key("lease_v8_worker_granted_bytes"));
    let back: CoSQueueStatus =
        serde_json::from_value(default_value).expect("deserialize legacy CoSQueueStatus");
    assert!(back.lease_v8_worker_requested_bytes.is_empty());
    assert!(back.lease_v8_worker_granted_bytes.is_empty());
}

// #1865: round-trip + backward-compat + EMPTY-INVARIANT pins for the
// per-WG-tunnel telemetry rows. The wire keys feed
// pkg/dataplane/userspace/protocol.go (WgTunnelStatus) and the
// Prometheus family `xpf_userspace_wg_*`.
#[test]
fn process_status_wg_tunnels_roundtrip_and_compat() {
    // POPULATED round-trip (Codex plan-r1 F5: the Default-based wire
    // fixture cannot see skip-if-empty fields, so the populated pin is
    // the guard for this family). Every field nonzero/nonempty.
    let row = WgTunnelStatus {
        tunnel: "wg0".to_string(),
        tunnel_endpoint_id: 7,
        listen_port: 51820,
        local_pubkey_hex: "cd".repeat(32),
        peers: vec![crate::protocol::control::WgPeerStatus {
            peer_pubkey_hex: "ab".repeat(32),
            peer_endpoint: "192.0.2.10:51820".to_string(),
            session_confirmed: true,
        }],
        last_handshake_unix_secs: 1_770_000_000,
        hs_initiations_created: 1,
        hs_initiation_build_failures: 2,
        hs_responses_created: 3,
        hs_completions_initiator: 4,
        hs_rx_drops_mac1_mismatch: 5,
        hs_rx_drops_malformed: 6,
        hs_rx_drops_crypto: 7,
        hs_rx_drops_unknown_peer: 8,
        hs_rx_drops_stale_response: 9,
        hs_rx_drops_index_exhausted: 10,
        // #4092 handshake anti-replay rejects (off-ladder value; every
        // field must be nonzero for the wire-invariant populated pin).
        hs_rx_drops_replayed_init: 45,
        hs_rx_cookie_unsupported: 11,
        // #4094 PR-B initiator cookie-replies consumed (50, off-ladder).
        hs_rx_cookie_consumed: 50,
        // #4094 PR-A responder cookie / MAC2 under-load accounting
        // (46.. off-ladder, mirror of the Go-side series-set values).
        hs_cookie_replies_sent: 46,
        hs_rx_under_load_no_mac2: 47,
        hs_rx_under_load_mac2_ok: 48,
        hs_rx_under_load_admission_drops: 56,
        hs_cookie_reply_budget_drops: 49,
        rx_unknown_type: 12,
        hs_send_errors: 13,
        hs_requests_armed: 14,
        hs_refused_degenerate_key: 92,
        decap_packets: 15,
        decap_bytes: 16,
        decap_keepalives: 17,
        decap_drops_malformed_header: 18,
        decap_drops_unknown_session: 19,
        decap_drops_counter_ceiling: 20,
        decap_drops_crypto: 21,
        decap_drops_replay: 22,
        decap_drops_allowed_ips: 23,
        decap_drops_malformed_inner: 24,
        decap_drops_buffer: 25,
        rx_unsteered_transport_drops: 55,
        rx_degraded_transit_drops: 91,
        encap_packets: 26,
        encap_bytes: 27,
        encap_drops_no_session: 28,
        encap_drops_unconfirmed: 29,
        encap_drops_rekey_required: 30,
        encap_drops_other: 31,
        encap_mtu_drops: 32,
        transport_send_errors: 33,
        tun_write_errors: 34,
        tun_rx_drops_no_endpoint: 35,
        // #1888 S5 timer telemetry (36.. continuing the ladder; mirror
        // of the Go-side TestEmitWireguardTelemetrySeriesSet values).
        encap_drops_expired: 36,
        decap_drops_expired: 37,
        sessions_expired: 38,
        rekeys_initiated_age: 39,
        rekeys_initiated_dead_peer: 40,
        rekeys_initiated_keepalive_no_session: 41,
        keepalives_tx_passive: 42,
        keepalives_tx_persistent: 43,
        pending_aborted_attempt_window: 44,
        // #7936 endpoint resolver (51.. — 45..50 are the cookie/under-load
        // fields asserted below, so the ladder continues past them).
        endpoint_resolve_ok: 51,
        endpoint_resolve_fail: 52,
        endpoint_family_mismatch: 53,
        endpoint_changed: 54,
        endpoint_last_error: "vpn.example.com: no AAAA for a v6 socket".to_string(),
    };
    let status = ProcessStatus {
        wg_tunnels: vec![row],
        ..Default::default()
    };
    let value: serde_json::Value = serde_json::to_value(&status).expect("serialize ProcessStatus");
    let wire_row = &value["wg_tunnels"][0];
    assert_eq!(wire_row["tunnel"], "wg0");
    assert_eq!(wire_row["tunnel_endpoint_id"], 7);
    assert_eq!(wire_row["listen_port"], 51820);
    assert_eq!(wire_row["local_pubkey_hex"], "cd".repeat(32));
    // #1434: per-peer fields live in the `peers` slice.
    assert_eq!(wire_row["peers"][0]["peer_pubkey_hex"], "ab".repeat(32));
    assert_eq!(wire_row["peers"][0]["peer_endpoint"], "192.0.2.10:51820");
    assert_eq!(wire_row["peers"][0]["session_confirmed"], true);
    assert_eq!(wire_row["last_handshake_unix_secs"], 1_770_000_000u64);
    assert_eq!(wire_row["decap_keepalives"], 17);
    assert_eq!(wire_row["encap_drops_unconfirmed"], 29);
    assert_eq!(wire_row["encap_mtu_drops"], 32);
    assert_eq!(wire_row["sessions_expired"], 38);
    assert_eq!(wire_row["rekeys_initiated_age"], 39);
    assert_eq!(wire_row["keepalives_tx_persistent"], 43);
    assert_eq!(wire_row["hs_cookie_replies_sent"], 46);
    assert_eq!(wire_row["hs_rx_cookie_consumed"], 50);
    assert_eq!(wire_row["hs_rx_under_load_no_mac2"], 47);
    assert_eq!(wire_row["hs_rx_under_load_admission_drops"], 56);
    // #7936: the four counters AND the error string. The string is asserted
    // because it is the half a counter cannot carry — `endpoint_family_mismatch`
    // says how often, this says which name and which family, and only the pair
    // is actionable.
    assert_eq!(wire_row["endpoint_resolve_ok"], 51);
    assert_eq!(wire_row["endpoint_resolve_fail"], 52);
    assert_eq!(wire_row["endpoint_family_mismatch"], 53);
    assert_eq!(wire_row["endpoint_changed"], 54);
    assert_eq!(
        wire_row["endpoint_last_error"],
        "vpn.example.com: no AAAA for a v6 socket"
    );
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.wg_tunnels.len(), 1);
    let b = &back.wg_tunnels[0];
    assert_eq!(b.tunnel, "wg0");
    assert_eq!(b.local_pubkey_hex, "cd".repeat(32));
    assert_eq!(b.peers.len(), 1);
    assert_eq!(b.peers[0].peer_pubkey_hex, "ab".repeat(32));
    assert!(b.peers[0].session_confirmed);
    assert_eq!(b.endpoint_resolve_ok, 51);
    assert_eq!(b.endpoint_resolve_fail, 52);
    assert_eq!(b.endpoint_family_mismatch, 53);
    assert_eq!(b.endpoint_changed, 54);
    assert_eq!(
        b.endpoint_last_error,
        "vpn.example.com: no AAAA for a v6 socket"
    );
    assert_eq!(b.hs_initiations_created, 1);
    assert_eq!(b.decap_drops_buffer, 25);
    assert_eq!(b.rx_unsteered_transport_drops, 55);
    assert_eq!(b.rx_degraded_transit_drops, 91);
    assert_eq!(b.tun_rx_drops_no_endpoint, 35);
    assert_eq!(b.encap_drops_expired, 36);
    assert_eq!(b.decap_drops_expired, 37);
    assert_eq!(b.rekeys_initiated_keepalive_no_session, 41);
    assert_eq!(b.keepalives_tx_passive, 42);
    assert_eq!(b.pending_aborted_attempt_window, 44);
    assert_eq!(b.hs_rx_under_load_mac2_ok, 48);
    assert_eq!(b.hs_rx_under_load_admission_drops, 56);
    assert_eq!(b.hs_cookie_reply_budget_drops, 49);

    // EMPTY-INVARIANT: a ProcessStatus with no WG tunnels serializes
    // with NO `wg_tunnels` key at all — non-WG deployments stay
    // wire-byte-identical to pre-#1865 (plan §3.2).
    let empty_value =
        serde_json::to_value(ProcessStatus::default()).expect("serialize default ProcessStatus");
    assert!(
        empty_value.get("wg_tunnels").is_none(),
        "empty wg_tunnels must be omitted from the wire entirely"
    );

    // Pre-#1865 payload (key absent) must decode with an empty vec.
    let legacy: ProcessStatus =
        serde_json::from_value(empty_value).expect("pre-#1865 payload decodes");
    assert!(legacy.wg_tunnels.is_empty());

    // A pre-#1865 ROW shape is impossible (the whole array is new),
    // but a NEWER peer adding fields inside a row must not break us:
    // unknown keys are ignored by serde's default behavior.
    let future_row: WgTunnelStatus =
        serde_json::from_str(r#"{"tunnel":"wg9","future_field_from_s6":42}"#)
            .expect("row with unknown future key decodes");
    assert_eq!(future_row.tunnel, "wg9");
    assert_eq!(future_row.hs_send_errors, 0);
}

// #1961: a full apply_snapshot ControlRequest carrying DSCP/code-point lists as
// numeric arrays must decode, and the three Vec<u8> fields must carry the
// values. The Go control plane emits these as numeric arrays via the
// WireUint8List type; before #1961 it emitted base64 strings, which serde
// rejects (the whole-request decode aborts — see the negative test below). The
// JSON is a full ControlRequest, not leaf structs, because the failure was at
// whole-request decode.
#[test]
fn apply_snapshot_decodes_numeric_dscp_lists_1961() {
    let json = r#"{
      "type": "apply_snapshot",
      "snapshot": {
        "version": 3,
        "generation": 7,
        "generated_at": "2026-06-18T00:00:00Z",
        "summary": {"host_name":"fw","dataplane_type":"userspace","interface_count":0,"zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "class_of_service": {
          "dscp_classifiers": [
            {"name": "dc", "entries": [{"forwarding_class": "ef", "dscp_values": [46, 10]}]}
          ],
          "ieee8021_classifiers": [
            {"name": "ic", "entries": [{"forwarding_class": "ef", "code_points": [5]}]}
          ]
        },
        "filters": [
          {"name": "f", "family": "inet", "terms": [
            {"name": "mark-ef", "protocols": [], "dscp_values": [46],
             "action": "accept", "count": "", "log": false, "policer": ""}
          ]}
        ]
      }
    }"#;
    let req: ControlRequest = serde_json::from_str(json).expect("full apply_snapshot decodes");
    assert_eq!(req.request_type, "apply_snapshot");
    let snap = req.snapshot.expect("snapshot present");
    let cos = snap.class_of_service.expect("class_of_service present");
    assert_eq!(
        cos.dscp_classifiers[0].entries[0].dscp_values,
        vec![46u8, 10]
    );
    assert_eq!(
        cos.ieee8021_classifiers[0].entries[0].code_points,
        vec![5u8]
    );
    assert_eq!(snap.filters[0].terms[0].dscp_values, vec![46u8]);
}

// #1961 negative: a base64 STRING for dscp_values (what Go's default []uint8
// marshaler emitted pre-fix) must FAIL the whole-request decode — this is the
// exact mechanism that left the helper disabled. Guards against anyone
// "helpfully" adding a base64 adapter on the Rust side instead of the numeric
// wire contract.
#[test]
fn apply_snapshot_rejects_base64_dscp_string_1961() {
    let json = r#"{
      "type": "apply_snapshot",
      "snapshot": {
        "version": 3, "generation": 7, "generated_at": "2026-06-18T00:00:00Z", "summary": {"host_name":"fw","dataplane_type":"userspace","interface_count":0,"zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "filters": [
          {"name": "f", "family": "inet", "terms": [
            {"name": "mark-ef", "protocols": [], "dscp_values": "Lg==",
             "action": "accept", "count": "", "log": false, "policer": ""}
          ]}
        ]
      }
    }"#;
    let err = serde_json::from_str::<ControlRequest>(json)
        .expect_err("base64 dscp_values string must be rejected");
    assert!(
        err.to_string().contains("expected a sequence") || err.to_string().contains("invalid type"),
        "unexpected error: {err}"
    );
}

// #1977: NUM_WIDTH sibling of #1961. FlowSnapshot/FlowExportSnapshot carry Go
// `int` fields that are Rust unsigned (u16/u32/u64). A max-range value must
// decode; a negative value must abort the whole apply_snapshot decode (the
// mechanism the Go-side build-boundary guard in flow.go defends against).
#[test]
fn apply_snapshot_decodes_max_range_flow_numbers_1977() {
    let json = r#"{
      "type": "apply_snapshot",
      "snapshot": {
        "version": 3, "generation": 1, "generated_at": "2026-06-18T00:00:00Z",
        "summary": {"host_name":"fw","dataplane_type":"userspace","interface_count":0,"zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "flow": {
          "tcp_mss_gre_in": 65535, "tcp_mss_all_tcp": 65535,
          "tcp_session_timeout": 9223372036, "udp_session_timeout": 9223372036,
          "icmp_session_timeout": 9223372036
        },
        "flow_export": {
          "collector_address": "10.0.0.1", "collector_port": 65535,
          "sampling_rate": 4294967295, "active_timeout": 4294967295,
          "inactive_timeout": 4294967295
        }
      }
    }"#;
    let req: ControlRequest = serde_json::from_str(json).expect("max-range flow numbers decode");
    let snap = req.snapshot.expect("snapshot present");
    assert_eq!(snap.flow.tcp_mss_gre_in, 65535);
    assert_eq!(snap.flow.tcp_session_timeout, 9_223_372_036);
    let fe = snap.flow_export.expect("flow_export present");
    assert_eq!(fe.sampling_rate, 4_294_967_295);
    assert_eq!(fe.collector_port, 65535);
    assert_eq!(fe.inactive_timeout, 4_294_967_295);
}

#[test]
fn apply_snapshot_rejects_negative_flow_number_1977() {
    let json = r#"{
      "type": "apply_snapshot",
      "snapshot": {
        "version": 3, "generation": 1, "generated_at": "2026-06-18T00:00:00Z",
        "summary": {"host_name":"fw","dataplane_type":"userspace","interface_count":0,"zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "flow": { "tcp_session_timeout": -1 }
      }
    }"#;
    let err = serde_json::from_str::<ControlRequest>(json)
        .expect_err("negative u64 session timeout must abort the whole-request decode");
    assert!(
        err.to_string().contains("invalid value") || err.to_string().contains("expected"),
        "unexpected error: {err}"
    );
}

// #1977: a collector_port exceeding u16 (what Go would emit pre-#1977 for a
// `port 70000` typo) must abort the whole apply_snapshot decode — the mechanism
// the Go-side skip-and-coerce guard defends against.
#[test]
fn apply_snapshot_rejects_oversize_collector_port_1977() {
    let json = r#"{
      "type": "apply_snapshot",
      "snapshot": {
        "version": 3, "generation": 1, "generated_at": "2026-06-18T00:00:00Z",
        "summary": {"host_name":"fw","dataplane_type":"userspace","interface_count":0,"zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "flow_export": { "collector_address": "10.0.0.1", "collector_port": 70000, "sampling_rate": 1000 }
      }
    }"#;
    let err = serde_json::from_str::<ControlRequest>(json)
        .expect_err("collector_port > u16 max must abort the whole-request decode");
    assert!(
        err.to_string().contains("invalid value") || err.to_string().contains("expected"),
        "unexpected error: {err}"
    );
}

// #19464: NUM_WIDTH residual for RouteSnapshot.preference (Go int -> Rust i32).
// Coerced values emitted by Go's Layer-A guard (0 direct/omitted, 5 default/
// normalized negative, 254 FRR installable ceiling) must decode cleanly; values
// outside Rust i32 (i32::MAX + 1, u32::MAX + 1, i32::MIN - 1) abort the entire
// apply_snapshot decode (the exact mechanism Go's build-boundary guard prevents).
#[test]
fn apply_snapshot_decodes_clamped_route_preference_19464() {
    let json = r#"{
      "type": "apply_snapshot",
      "snapshot": {
        "version": 3, "generation": 1, "generated_at": "2026-12-07T00:00:00Z",
        "summary": {"host_name":"fw","dataplane_type":"userspace","interface_count":0,"zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "routes": [
          {"table":"inet.0","family":"inet","destination":"10.0.0.0/24","discard":false,"preference":0},
          {"table":"inet.0","family":"inet","destination":"10.1.0.0/16","next_hops":["192.0.2.1"],"discard":false,"preference":5},
          {"table":"inet.0","family":"inet","destination":"10.2.0.0/16","next_hops":["192.0.2.2"],"discard":false,"preference":254}
        ]
      }
    }"#;
    let req: ControlRequest =
        serde_json::from_str(json).expect("clamped route preferences must decode");
    let snap = req.snapshot.expect("snapshot present");
    assert_eq!(snap.routes.len(), 3);
    assert_eq!(snap.routes[0].preference, 0);
    assert_eq!(snap.routes[1].preference, 5);
    assert_eq!(snap.routes[2].preference, 254);
}

#[test]
fn apply_snapshot_rejects_oversize_route_preference_19464() {
    for bad in ["2147483648", "4294967296", "-2147483649"] {
        let json = format!(
            r#"{{
              "type": "apply_snapshot",
              "snapshot": {{
                "version": 3, "generation": 1, "generated_at": "2026-12-07T00:00:00Z",
                "summary": {{"host_name":"fw","dataplane_type":"userspace","interface_count":0,"zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false}},
                "routes": [
                  {{"table":"inet.0","family":"inet","destination":"10.1.0.0/16","next_hops":["192.0.2.1"],"discard":false,"preference":{bad}}}
                ]
              }}
            }}"#
        );
        let err = serde_json::from_str::<ControlRequest>(&json)
            .expect_err("route preference outside i32 must abort whole apply_snapshot decode");
        assert!(
            err.to_string().contains("invalid value") || err.to_string().contains("expected"),
            "preference {bad}: unexpected error: {err}"
        );
    }
}

// #2170: the SessionSyncRequest install generation must round-trip as a
// numeric field, and a legacy payload that omits `generation` must decode to 0
// (serde default). Wire parity with the Go SessionSyncRequest.Generation field.
#[test]
fn session_sync_request_generation_roundtrip_2170() {
    let req = SessionSyncRequest {
        forward_wire_alias_origin: false,
        operation: "upsert".to_string(),
        generation: 0x1122_3344_5566_7788,
        ..Default::default()
    };
    let json = serde_json::to_string(&req).expect("serialize SessionSyncRequest");
    let back: SessionSyncRequest =
        serde_json::from_str(&json).expect("deserialize SessionSyncRequest");
    assert_eq!(
        back.generation, req.generation,
        "generation must round-trip"
    );

    // A legacy payload without the field decodes to 0 (serde default), so an
    // old peer's request falls back to unconditional behavior.
    let legacy: SessionSyncRequest =
        serde_json::from_str(r#"{"operation":"upsert","src_ip":"10.0.0.1"}"#)
            .expect("legacy SessionSyncRequest without generation decodes");
    assert_eq!(legacy.generation, 0, "missing generation must default to 0");
}

#[test]
fn session_sync_request_primary_liveness_roundtrip_16880() {
    let req = SessionSyncRequest {
        forward_wire_alias_origin: false,
        primary_liveness: true,
        ..Default::default()
    };
    let json = serde_json::to_string(&req).expect("serialize SessionSyncRequest");
    assert!(
        json.contains("\"primary_liveness\":true"),
        "true liveness marker must be serialized"
    );
    let back: SessionSyncRequest =
        serde_json::from_str(&json).expect("deserialize SessionSyncRequest");
    assert!(
        back.primary_liveness,
        "primary-liveness marker must round-trip"
    );

    let legacy: SessionSyncRequest =
        serde_json::from_str(r#"{"operation":"upsert"}"#).expect("legacy request decodes");
    assert!(
        !legacy.primary_liveness,
        "missing liveness marker must default to false"
    );
}

// #2785: the per-policy log flags must round-trip on the session-sync wire,
// and a legacy payload that omits them must decode to false (serde default)
// so an old peer falls back to no per-policy log (pre-#2785 behavior).
#[test]
fn session_sync_request_log_flags_roundtrip_2785() {
    let req = SessionSyncRequest {
        forward_wire_alias_origin: true,
        operation: "upsert".to_string(),
        log_session_init: true,
        log_session_close: true,
        ..Default::default()
    };
    let json = serde_json::to_string(&req).expect("serialize SessionSyncRequest");
    let back: SessionSyncRequest =
        serde_json::from_str(&json).expect("deserialize SessionSyncRequest");
    assert!(back.log_session_init, "log_session_init must round-trip");
    assert!(
        back.forward_wire_alias_origin,
        "forward_wire_alias_origin must round-trip"
    );
    assert!(back.log_session_close, "log_session_close must round-trip");

    let legacy: SessionSyncRequest =
        serde_json::from_str(r#"{"operation":"upsert","src_ip":"10.0.0.1"}"#)
            .expect("legacy SessionSyncRequest without log flags decodes");
    assert!(
        !legacy.log_session_init && !legacy.log_session_close && !legacy.forward_wire_alias_origin,
        "omitted log and alias-origin fields must default to false"
    );
}

// #3301: the admitting policy's firewall metadata (policy_id,
// policy_counter_idx, inactivity_timeout seconds) must round-trip on the
// session-sync wire, and a legacy payload that omits them must decode to 0
// (serde default) so an old peer falls back to unattributed / no counter /
// global timeout (pre-#3301 behavior, rolling-upgrade safe).
#[test]
fn session_sync_request_policy_fields_roundtrip_3301() {
    let req = SessionSyncRequest {
        forward_wire_alias_origin: false,
        operation: "upsert".to_string(),
        policy_id: 42,
        policy_counter_idx: 7,
        inactivity_timeout: 30,
        ..Default::default()
    };
    let json = serde_json::to_string(&req).expect("serialize SessionSyncRequest");
    // Wire keys must match the Go SessionSyncRequest json tags exactly.
    assert!(
        json.contains("\"policy_id\":42"),
        "policy_id wire key/value"
    );
    assert!(
        json.contains("\"policy_counter_idx\":7"),
        "policy_counter_idx wire key/value"
    );
    assert!(
        json.contains("\"inactivity_timeout\":30"),
        "inactivity_timeout wire key/value"
    );
    let back: SessionSyncRequest =
        serde_json::from_str(&json).expect("deserialize SessionSyncRequest");
    assert_eq!(back.policy_id, 42, "policy_id must round-trip");
    assert_eq!(
        back.policy_counter_idx, 7,
        "policy_counter_idx must round-trip"
    );
    assert_eq!(
        back.inactivity_timeout, 30,
        "inactivity_timeout must round-trip"
    );

    let legacy: SessionSyncRequest =
        serde_json::from_str(r#"{"operation":"upsert","src_ip":"10.0.0.1"}"#)
            .expect("legacy SessionSyncRequest without policy fields decodes");
    assert_eq!(legacy.policy_id, 0, "missing policy_id defaults to 0");
    assert_eq!(
        legacy.policy_counter_idx, 0,
        "missing policy_counter_idx defaults to 0"
    );
    assert_eq!(
        legacy.inactivity_timeout, 0,
        "missing inactivity_timeout defaults to 0"
    );
}

// --- #6855: the SYN-cookie master key must never render in Debug ---------

/// #4484 L-7 named `ConfigSnapshot` and `ControlRequest` as the carriers of a
/// latent Debug leak. #4757 fixed a THIRD struct (`ForwardingState`) and the
/// two named ones kept `#[derive(Debug)]` over the plaintext hex key.
///
/// Latent, not active: the only `{:?}` over these types was in a test. The
/// exposure is that any future `slog`/`tracing`/`dbg!` line formatting a
/// `ControlRequest` -- the obvious thing to add while debugging a control-socket
/// problem, which is exactly when someone reaches for it -- writes the key to
/// the journal. Journald is not a secret store, and this key is HA-WIDE: both
/// chassis derive the same one from the root secret plus cluster-id.
#[test]
fn syn_cookie_master_key_is_redacted_in_config_snapshot_debug_6855() {
    const KEY: &str = "0badc0ffee0badc0ffee0badc0ffee42";
    let snap = ConfigSnapshot {
        syn_cookie_master_key: KEY.to_string().into(),
        ..Default::default()
    };
    let rendered = format!("{snap:?}");
    assert!(
        !rendered.contains(KEY),
        "ConfigSnapshot Debug rendered the SYN-cookie master key: {rendered}"
    );
    assert!(
        rendered.contains("<redacted>"),
        "the key field must render as <redacted> so a reader can tell a key IS set; got: {rendered}"
    );
}

/// The transitive half. `ControlRequest` embeds `Option<ConfigSnapshot>`, so it
/// inherits the leak -- and it is the type someone actually formats when
/// debugging the control socket.
#[test]
fn syn_cookie_master_key_is_redacted_in_control_request_debug_6855() {
    const KEY: &str = "0badc0ffee0badc0ffee0badc0ffee42";
    let req = ControlRequest {
        snapshot: Some(ConfigSnapshot {
            syn_cookie_master_key: KEY.to_string().into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let rendered = format!("{req:?}");
    assert!(
        !rendered.contains(KEY),
        "ControlRequest Debug rendered the SYN-cookie master key transitively: {rendered}"
    );
}

/// PAIRED CONTROL, in two directions.
///
/// Without the first half, a `Debug` that printed "<redacted>" unconditionally
/// -- or printed nothing at all -- would satisfy the assertions above while
/// telling an operator nothing. Without the second, a wrapper whose `Debug`
/// happened to be empty for every value would also pass.
///
/// "There is no key" and "there is a key I will not show you" are different
/// facts, and the first is the one someone debugging a control-socket problem
/// actually needs.
#[test]
fn syn_cookie_master_key_debug_distinguishes_unset_from_set_6855() {
    let unset = SynCookieMasterKeyHex::default();
    assert_eq!(
        format!("{unset:?}"),
        "<unset>",
        "an empty key must render as <unset>, not as <redacted>: an operator \
         chasing a missing key needs to know it is missing"
    );

    let set = SynCookieMasterKeyHex::from("deadbeef".to_string());
    assert_eq!(format!("{set:?}"), "<redacted>");
}

/// The wrapper must not change the WIRE. `#[serde(transparent)]` means it
/// serializes and deserializes exactly as the bare `String` did, so a peer
/// running an older binary is unaffected -- a wire change at an unchanged
/// version number is two readers at one version.
#[test]
fn syn_cookie_master_key_wire_format_is_unchanged_6855() {
    const KEY: &str = "0badc0ffee0badc0ffee0badc0ffee42";

    // The wrapper serializes as a bare JSON string, not as an object.
    let wrapped = SynCookieMasterKeyHex::from(KEY.to_string());
    let json = serde_json::to_string(&wrapped).expect("serialize");
    assert_eq!(
        json,
        format!("\"{KEY}\""),
        "the wrapper must be transparent on the wire"
    );

    // And round-trips from that same bare string.
    let back: SynCookieMasterKeyHex = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(&*back, KEY);

    // Read sites see a plain &str through Deref, unchanged.
    let as_str: &str = &wrapped;
    assert_eq!(as_str, KEY);
}

/// #6853: the `syslog` term field must be ADDITIVE in BOTH directions.
///
/// The claim this pins is mixed-version HA compatibility, and it is worth a
/// test rather than an appeal to `#[serde(default)]` alone — that attribute
/// only covers one of the two directions, and the other rests on the ABSENCE
/// of `deny_unknown_fields`, which is exactly the kind of property a later
/// hardening commit removes without realising what depended on it.
#[test]
fn firewall_term_syslog_is_additive_both_ways_6853() {
    use crate::protocol::security::FirewallTermSnapshot;

    // NEW reader, OLD payload: the field is absent and must default to false
    // rather than failing the whole snapshot parse.
    let old_payload = r#"{"name":"t","log":true}"#;
    let parsed: FirewallTermSnapshot =
        serde_json::from_str(old_payload).expect("an old payload without `syslog` must parse");
    assert!(parsed.log, "the old payload's own fields must survive");
    assert!(
        !parsed.syslog,
        "an absent `syslog` must default to false, not be an error or true"
    );

    // OLD reader, NEW payload: an unknown field must be IGNORED. Simulated by
    // parsing a payload carrying a field this struct does not declare, which
    // is precisely the shape an older helper sees when it receives `syslog`.
    let new_payload = r#"{"name":"t","log":true,"syslog":true,"a_field_from_the_future":42}"#;
    let parsed: FirewallTermSnapshot = serde_json::from_str(new_payload)
        .expect("an unknown field must be ignored, or every older helper breaks on upgrade");
    assert!(
        parsed.syslog,
        "a payload that carries syslog=true must be read as true"
    );
}

/// #8586: the DELETE-specific split of `worker_command_queue_drops` reaches the
/// wire under its own keys, and neither aliases onto the aggregate or onto each
/// other.
///
/// The aliasing assertions are the point. `dropped - repaired` is read as the
/// UNATTRIBUTED remainder — refused deletes nothing repaired — so a rename that
/// serialized both onto one key, or either onto the aggregate, would make that
/// subtraction report 0 for a box that is losing deletes and repairing none of
/// them. That is a value indistinguishable from healthy.
///
/// The three counters are given DISTINCT values so a swap between any pair is
/// visible; equal values would let a transposition pass.
#[test]
fn process_status_session_delete_replica_counters_roundtrip_8586() {
    let status = ProcessStatus {
        worker_command_queue_drops: 7,
        session_delete_replica_dropped: 5,
        session_delete_replica_drop_repaired: 2,
        ..Default::default()
    };
    let value: serde_json::Value =
        serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["worker_command_queue_drops"], 7);
    assert_eq!(value["session_delete_replica_dropped"], 5);
    assert_eq!(value["session_delete_replica_drop_repaired"], 2);

    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize ProcessStatus");
    assert_eq!(back.worker_command_queue_drops, 7);
    assert_eq!(back.session_delete_replica_dropped, 5);
    assert_eq!(back.session_delete_replica_drop_repaired, 2);
    assert_eq!(
        back.session_delete_replica_dropped - back.session_delete_replica_drop_repaired,
        3,
        "the unattributed remainder is a SUBTRACTION of two independently \
         carried fields; if either aliased onto the other it would read 0"
    );

    // Pre-#8586 payload (keys absent) must decode with zero defaults — an older
    // helper on one side of a rolling HA upgrade sends exactly that.
    let mut legacy_value = serde_json::to_value(ProcessStatus {
        session_delete_replica_dropped: 5,
        session_delete_replica_drop_repaired: 2,
        ..Default::default()
    })
    .expect("serialize ProcessStatus");
    let obj = legacy_value
        .as_object_mut()
        .expect("ProcessStatus serializes to an object");
    obj.remove("session_delete_replica_dropped")
        .expect("new key present before strip");
    obj.remove("session_delete_replica_drop_repaired")
        .expect("new key present before strip");
    let legacy: ProcessStatus =
        serde_json::from_value(legacy_value).expect("pre-#8586 payload decodes");
    assert_eq!(legacy.session_delete_replica_dropped, 0);
    assert_eq!(legacy.session_delete_replica_drop_repaired, 0);
}

/// #9587: the Go daemon sends `ConfigSnapshot.WgSteeredListenPorts` as
/// `wg_steered_listen_ports` (pinned Go-side by
/// TestSnapshotWgSteeredListenPortsWireKey9587). A misspelling on either side
/// decodes as empty, and empty makes every WireGuard control thread refuse
/// kernel-path transport, so the key is pinned from both sides. Successor to
/// the #9521 singular cell of the same shape.
#[test]
fn wg_steered_listen_ports_wire_key_9587() {
    let mut value =
        serde_json::to_value(ConfigSnapshot::default()).expect("serialize a default snapshot");
    value["wg_steered_listen_ports"] = serde_json::json!([51820, 51900]);
    let snap: ConfigSnapshot = serde_json::from_value(value.clone()).expect("decode with the key");
    assert_eq!(snap.wg_steered_listen_ports, vec![51820, 51900]);
    value
        .as_object_mut()
        .expect("snapshot serializes as an object")
        .remove("wg_steered_listen_ports");
    let absent: ConfigSnapshot = serde_json::from_value(value).expect("decode without the key");
    assert_eq!(
        absent.wg_steered_listen_ports,
        Vec::<u16>::new(),
        "a daemon that omits the key must decode to empty, which fails closed"
    );
}

/// #9173: `syn_cookie_key_ring` is an ADDED, SECRET field. It must stay out of
/// the world-readable state.json, still populate from control-socket delivery,
/// and be additive in both directions for a mixed-version pair.
#[test]
fn syn_cookie_key_ring_is_secret_and_additive_both_ways_9173() {
    let snap = ConfigSnapshot {
        syn_cookie_key_ring: Some(SynCookieKeyRingSnapshot {
            period_secs: 3584,
            bases: vec![SynCookieKeyBaseSnapshot {
                base: "0badc0ffee0badc0ffee0badc0ffee420badc0ffee0badc0ffee0badc0ffee42".into(),
                accept_only: true,
            }],
        }),
        ..Default::default()
    };
    let json = serde_json::to_string(&snap).expect("serialize snapshot");
    assert!(
        !json.contains("syn_cookie_key_ring") && !json.contains("0badc0ffee"),
        "the ring must be skip_serializing, got: {json}"
    );
    assert!(
        !format!("{snap:?}").contains("0badc0ffee"),
        "ring bases must not render through Debug"
    );

    let header = r#""version": 3, "generation": 1, "generated_at": "2024-01-01T00:00:00Z",
        "summary": {"host_name":"h","dataplane_type":"userspace","interface_count":0,
                    "zone_count":0,"policy_count":0,"scheduler_count":0,"ha_enabled":false},
        "syn_cookie_master_key": "00112233445566778899aabbccddeeff""#;

    // NEW reader, NEW payload: control-socket delivery populates the ring.
    let with_ring = format!(
        r#"{{{header}, "syn_cookie_key_ring": {{"period_secs": 3584, "bases": [
            {{"base": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100", "accept_only": true}},
            {{"base": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}}]}}}}"#
    );
    let parsed: ConfigSnapshot =
        serde_json::from_str(&with_ring).expect("decode a snapshot carrying the ring");
    let ring = parsed
        .syn_cookie_key_ring
        .as_ref()
        .expect("a delivered ring must decode as present");
    assert_eq!(ring.period_secs, 3584);
    assert_eq!(ring.bases.len(), 2);
    assert!(
        ring.bases[0].accept_only && !ring.bases[1].accept_only,
        "an absent accept_only must default to false (a primary base)"
    );
    assert_eq!(
        &*ring.bases[1].base,
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    );

    // NEW reader, OLD payload: an older control plane sends no ring.
    let parsed: ConfigSnapshot = serde_json::from_str(&format!("{{{header}}}"))
        .expect("an old payload without the ring must parse");
    assert!(
        parsed.syn_cookie_key_ring.is_none(),
        "an omitted ring must decode as absent"
    );
    assert_eq!(
        parsed.syn_cookie_master_key,
        "00112233445566778899aabbccddeeff"
    );

    // NEW reader, a PRESENT but empty ring: a published ring, not an older
    // control plane, so it must not decode as absent.
    let empty = format!(r#"{{{header}, "syn_cookie_key_ring": {{}}}}"#);
    let parsed: ConfigSnapshot = serde_json::from_str(&empty).expect("an empty ring must parse");
    assert_eq!(
        parsed.syn_cookie_key_ring,
        Some(SynCookieKeyRingSnapshot::default()),
        "an explicit empty ring must stay present so the dataplane fails it closed"
    );

    // A present `null` is a published ring too: only an OMITTED field is absent.
    let null = format!(r#"{{{header}, "syn_cookie_key_ring": null}}"#);
    let parsed: ConfigSnapshot = serde_json::from_str(&null).expect("a null ring must parse");
    assert_eq!(
        parsed.syn_cookie_key_ring,
        Some(SynCookieKeyRingSnapshot::default()),
        "an explicit null ring must stay present so the dataplane fails it closed"
    );

    // OLD reader, NEW payload: an older helper must IGNORE the ring. That rests
    // on ConfigSnapshot not denying unknown fields, simulated as in #6853 with a
    // field this binary does not declare either.
    let future = format!(r#"{{{header}, "a_syn_cookie_field_from_the_future": {{"bases": []}}}}"#);
    let parsed: ConfigSnapshot = serde_json::from_str(&future)
        .expect("an unknown field must be ignored, or an older helper breaks on this upgrade");
    assert_eq!(
        parsed.syn_cookie_master_key,
        "00112233445566778899aabbccddeeff"
    );
}

// #10021: `policy_revoked_sessions_total` is additive/skew-tolerant on the
// helper→Go status wire. Carried when present; an older helper that omits it
// decodes to 0 (the #3070/#3082 doctrine above).
#[test]
fn process_status_policy_revoked_sessions_total_roundtrip_10021() {
    let mut status = ProcessStatus::default();
    status.policy_revoked_sessions_total = 9;
    let mut value = serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["policy_revoked_sessions_total"], 9);

    let back: ProcessStatus =
        serde_json::from_value(value.clone()).expect("deserialize ProcessStatus");
    assert_eq!(back.policy_revoked_sessions_total, 9);

    // Skew: an older helper omits the key — must decode to 0, not fail.
    value
        .as_object_mut()
        .expect("status serializes to an object")
        .remove("policy_revoked_sessions_total");
    let legacy: ProcessStatus =
        serde_json::from_value(value).expect("a status without the key must decode");
    assert_eq!(legacy.policy_revoked_sessions_total, 0);
}

// #16215: `snat_revoked_sessions_total` follows the same additive wire
// doctrine as its #10021 policy sibling.
#[test]
fn process_status_snat_revoked_sessions_total_roundtrip_16215() {
    let mut status = ProcessStatus::default();
    status.snat_revoked_sessions_total = 4;
    let mut value = serde_json::to_value(&status).expect("serialize ProcessStatus to Value");
    assert_eq!(value["snat_revoked_sessions_total"], 4);
    let back: ProcessStatus =
        serde_json::from_value(value.clone()).expect("deserialize ProcessStatus");
    assert_eq!(back.snat_revoked_sessions_total, 4);
    value
        .as_object_mut()
        .expect("status serializes to an object")
        .remove("snat_revoked_sessions_total");
    let legacy: ProcessStatus =
        serde_json::from_value(value).expect("a status without the key must decode");
    assert_eq!(legacy.snat_revoked_sessions_total, 0);
}
#[test]
fn process_status_s5_reinject_absent_vs_zero_and_written_not_delivered_10478() {
    let absent = serde_json::to_value(ProcessStatus::default()).expect("serialize empty status");
    assert!(absent.get("s5_reinject").is_none());

    let witness: S5ReinjectStatus = ReinjectStatusSnapshot {
        run_id: "run-1".to_string(),
        generation: 4,
        permit_epoch: 7,
        permit_open: true,
        stats: ReinjectStats {
            completed_written: 3,
            completed_permitted: 4,
            completed_fenced: 5,
            completed_denied: 6,
            completed_refused: 7,
            ..Default::default()
        },
        provenance: Vec::new(),
        delivered_available: false,
        delivered: 0,
    }
    .into();
    let status = ProcessStatus {
        s5_reinject: Some(witness),
        ..Default::default()
    };
    let value = serde_json::to_value(&status).expect("serialize S5 witness");
    assert_eq!(value["s5_reinject"]["run_id"], "run-1");
    assert_eq!(value["s5_reinject"]["completed_written"], 3);
    assert_eq!(value["s5_reinject"]["completed_permitted"], 4);
    assert_eq!(value["s5_reinject"]["completed_fenced"], 5);
    assert_eq!(value["s5_reinject"]["completed_denied"], 6);
    assert_eq!(value["s5_reinject"]["completed_refused"], 7);
    assert_eq!(value["s5_reinject"]["reinjected"], 3);
    assert_eq!(value["s5_reinject"]["delivered_available"], false);
    assert_eq!(value["s5_reinject"]["delivered"], 0);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize S5 witness");
    let witness = back.s5_reinject.expect("present witness round-trips");
    assert_eq!(witness.generation, 4);
    assert_eq!(witness.completed_written, 3);
    assert!(!witness.delivered_available);
    assert_eq!(witness.delivered, 0);

    let zero: S5ReinjectStatus = ReinjectStatusSnapshot {
        run_id: "run-zero".to_string(),
        generation: 5,
        permit_epoch: 8,
        permit_open: false,
        stats: ReinjectStats::default(),
        provenance: Vec::new(),
        delivered_available: false,
        delivered: 0,
    }
    .into();
    let zero_value = serde_json::to_value(ProcessStatus {
        s5_reinject: Some(zero),
        ..Default::default()
    })
    .expect("serialize zero S5 witness");
    let zero_block = &zero_value["s5_reinject"];
    for key in [
        "completed_written",
        "reinjected",
        "adjudicated_admitted",
        "delegated_refused",
        "delivered",
    ] {
        assert_eq!(zero_block[key], 0, "zero counter {key} must be explicit");
    }
}

#[test]
fn process_status_nptv6_counters_roundtrip() {
    let status = ProcessStatus {
        nptv6_inbound_translations: 2,
        nptv6_outbound_translations: 3,
        nptv6_untranslatable_drops: 5,
        ..Default::default()
    };
    let value = serde_json::to_value(&status).expect("serialize NPTv6 status");
    assert_eq!(value["nptv6_inbound_translations"], 2);
    assert_eq!(value["nptv6_outbound_translations"], 3);
    assert_eq!(value["nptv6_untranslatable_drops"], 5);
    let back: ProcessStatus = serde_json::from_value(value).expect("deserialize NPTv6 status");
    assert_eq!(back.nptv6_inbound_translations, 2);
    assert_eq!(back.nptv6_outbound_translations, 3);
    assert_eq!(back.nptv6_untranslatable_drops, 5);
}

#[test]
fn screen_security_counters_roundtrip_in_binding_status_13285() {
    let status = BindingStatus {
        screen_substituted_default_drops: 2,
        screen_syn_flood_dst_drops: 3,
        screen_syn_flood_src_drops: 5,
        screen_syn_flood_alarm_events: 7,
        screen_alarm_without_drop_events: 11,
        screen_missing_profile_warns: 13,
        screen_inert_profile_warns: 17,
        screen_scan_sweep_skipped_pressure: 19,
        screen_scan_sweep_evicted_pressure: 23,
        ..Default::default()
    };
    let value = serde_json::to_value(&status).expect("serialize BindingStatus");
    for (key, expected) in [
        ("screen_substituted_default_drops", 2),
        ("screen_syn_flood_dst_drops", 3),
        ("screen_syn_flood_src_drops", 5),
        ("screen_syn_flood_alarm_events", 7),
        ("screen_alarm_without_drop_events", 11),
        ("screen_missing_profile_warns", 13),
        ("screen_inert_profile_warns", 17),
        ("screen_scan_sweep_skipped_pressure", 19),
        ("screen_scan_sweep_evicted_pressure", 23),
    ] {
        assert_eq!(value[key], expected, "wire field {key}");
    }
    let back: BindingStatus = serde_json::from_value(value).expect("deserialize BindingStatus");
    assert_eq!(back.screen_substituted_default_drops, 2);
    assert_eq!(back.screen_syn_flood_dst_drops, 3);
    assert_eq!(back.screen_syn_flood_src_drops, 5);
    assert_eq!(back.screen_syn_flood_alarm_events, 7);
    assert_eq!(back.screen_alarm_without_drop_events, 11);
    assert_eq!(back.screen_missing_profile_warns, 13);
    assert_eq!(back.screen_inert_profile_warns, 17);
    assert_eq!(back.screen_scan_sweep_skipped_pressure, 19);
    assert_eq!(back.screen_scan_sweep_evicted_pressure, 23);
}
#[test]
fn process_status_roundtrips_typed_nat_parse_errors_13283() {
    let status = ProcessStatus {
        source_nat_parse_errors: 17,
        destination_nat_parse_errors: 19,
        static_nat_parse_errors: 23,
        ..ProcessStatus::default()
    };
    let value = serde_json::to_value(&status).unwrap();
    assert_eq!(value["source_nat_parse_errors"], 17);
    assert_eq!(value["destination_nat_parse_errors"], 19);
    assert_eq!(value["static_nat_parse_errors"], 23);
    let decoded: ProcessStatus = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.source_nat_parse_errors, 17);
    assert_eq!(decoded.destination_nat_parse_errors, 19);
    assert_eq!(decoded.static_nat_parse_errors, 23);
}

// #16132: fixture-completeness gate. The golden above proves the fixture
// matches today's serialization; this gate proves the fixture EXERCISES
// every serializable field, by censusing the Rust source independently of
// the specimens:
//
//   - every `pub` field of every struct in `src/protocol/*.rs` must have
//     its wire key present in at least one fixture specimen of that type
//     (default specimens pin always-emitted keys; the `*_populated`
//     specimens added for #16132 pin the `skip_serializing_if` keys);
//   - a field with unconditional `skip_serializing` (the four
//     deserialize-only secrets) must NEVER appear in the fixture;
//   - zero-field guards: the census must find a substantial number of
//     structs/fields and the fixture a substantial number of specimens,
//     so an empty census cannot greenwash the gate.
//
// A rename escapes this gate only together with a fixture regeneration,
// and that regenerated fixture then fails the Go agreement cell
// (`TestWireFixtureCompleteness16132`), whose Go tag census is independent
// of this source census. A width change (e.g. u16->u32) that keeps the key
// changes no key set; it is caught when the populated specimen value no
// longer fits the narrower Go field on decode, and by review of the
// regenerated fixture diff. No manifest is built: per the issue, that is
// gated on a demonstrated drift escaping BOTH gates above.
#[test]
fn wire_fixture_completeness_16132() {
    use std::collections::{BTreeMap, BTreeSet};

    // --- Independent directional source census -------------------------
    // Parse `pub struct` bodies in src/protocol/*.rs (excluding this test
    // file), modelling serde's EFFECTIVE names in each direction, not just
    // a shared `rename = "..."`:
    //   rename = "x"                              -> ser=x, de=x
    //   rename(serialize="x", deserialize="y")    -> ser=x, de=y (either
    //                                                side may be absent,
    //                                                falling back to the
    //                                                shared/field name)
    //   container rename_all / rename_all(ser,de) -> case rule applied to
    //                                                every field without an
    //                                                explicit rename
    //   alias = "a" (field or deserialize-alias)  -> extra ACCEPTED de name;
    //                                                never an emitted ser name
    // `skip_serializing` is direction-specific too: skip_serializing /
    // skip_serializing_if remove the ser name; skip_deserializing removes
    // the de name; `skip` removes both; unconditional `skip_serializing`
    // marks a deserialize-only secret (checked absent from the fixture).
    // Container attributes are read from the attribute block immediately
    // preceding each struct; flatten/transparent/custom (de)serialize_with
    // on a field, if ever added, PANICS here rather than being modelled
    // wrong — extend the census deliberately instead of greening past it.
    fn quoted_values(attrs: &str, key: &str) -> Vec<String> {
        // All `key = "..."` occurrences (rename appears at most once per
        // direction in valid serde; aliases may repeat).
        let mut out = Vec::new();
        let needle = format!("{key} = \"");
        let mut rest = attrs;
        while let Some(pos) = rest.find(&needle) {
            let tail = &rest[pos + needle.len()..];
            // Reject keys that are a suffix of a longer key (e.g. the
            // `rename` inside `rename_all` has ` = "` never following it
            // as `rename = "`, so this is exact for our attribute shapes;
            // also require a non-identifier boundary before the key).
            let boundary_ok = pos == 0
                || !rest[..pos]
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if boundary_ok {
                if let Some(end) = tail.find('"') {
                    out.push(tail[..end].to_string());
                }
            }
            rest = &rest[pos + needle.len()..];
        }
        out
    }
    fn first_quoted(attrs: &str, key: &str) -> Option<String> {
        quoted_values(attrs, key).into_iter().next()
    }
    fn directional_names(
        attrs: &str,
        key: &str,
    ) -> (Option<String>, Option<String>, Option<String>) {
        // (shared, serialize, deserialize) for `key`, where a plain
        // `key = "x"` is shared and `key(serialize=.., deserialize=..)`
        // carries the two directional forms.
        let mut shared = first_quoted(attrs, key);
        let mut ser = None;
        let mut de = None;
        if let Some(pos) = attrs.find(&format!("{key}(")) {
            // Scan only inside this parenthesised group.
            let group_start = pos + key.len() + 1;
            let mut depth = 0usize;
            let mut group_end = attrs.len();
            for (off, ch) in attrs[group_start..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        if depth == 0 {
                            group_end = group_start + off;
                            break;
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            let group = &attrs[group_start..group_end];
            ser = first_quoted(group, "serialize");
            de = first_quoted(group, "deserialize");
            if shared.is_none() {
                // `rename("x", serialize=..)` positional-shared form is
                // not valid serde for fields; nothing to recover here.
                shared = None;
            }
        }
        let _ = &shared;
        (shared, ser, de)
    }
    fn apply_rename_all(rule: &str, field: &str) -> String {
        // Mirror serde_derive's RenameRule::apply_to_field exactly.
        match rule {
            "lowercase" | "snake_case" => field.to_string(),
            "UPPERCASE" | "SCREAMING_SNAKE_CASE" => field.to_ascii_uppercase(),
            "PascalCase" => {
                let mut out = String::new();
                let mut cap = true;
                for ch in field.chars() {
                    if ch == '_' {
                        cap = true;
                    } else if cap {
                        out.push(ch.to_ascii_uppercase());
                        cap = false;
                    } else {
                        out.push(ch);
                    }
                }
                out
            }
            "camelCase" => {
                let pascal = apply_rename_all("PascalCase", field);
                let mut chars = pascal.chars();
                match chars.next() {
                    Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
                    None => pascal,
                }
            }
            "kebab-case" => field.replace('_', "-"),
            "SCREAMING-KEBAB-CASE" => field.to_ascii_uppercase().replace('_', "-"),
            other => panic!(
                "wire census: unknown rename_all rule {other:?} — extend apply_rename_all deliberately"
            ),
        }
    }
    struct CensusField {
        ser: Option<String>,
        de: Option<String>,
        aliases: Vec<String>,
        secret: bool,
    }
    let proto_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("protocol");
    let mut census: BTreeMap<String, Vec<CensusField>> = BTreeMap::new();
    let mut entries: Vec<_> = std::fs::read_dir(&proto_dir)
        .expect("read protocol dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
        .filter(|e| e.file_name() != "tests.rs")
        .collect();
    entries.sort_by_key(|e| e.file_name());
    assert!(!entries.is_empty(), "census found no protocol sources");
    for entry in entries {
        let text = std::fs::read_to_string(entry.path()).expect("read protocol source");
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < text.len() {
            let Some(pos) = text[i..].find("struct ") else {
                break;
            };
            let start = i + pos;
            let after = &text[start + 7..];
            let name_end = after
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let name = &after[..name_end];
            let Some(brace_rel) = text[start..].find('{') else {
                i = start + 7;
                continue;
            };
            let brace = start + brace_rel;
            if text[start..brace].contains('(') || text[start..brace].contains(';') {
                i = brace + 1;
                continue;
            }
            let mut depth = 0usize;
            let mut j = brace;
            while j < bytes.len() {
                match bytes[j] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            let body = text[brace + 1..j].to_string();
            // Container attributes: the `#[...]` block(s) directly before
            // `struct` (skipping doc comments / derives in between are all
            // inside those brackets, so take text from the last `#[`
            // run start). We scan backwards over consecutive `#[...]`.
            let pre = &text[..start];
            let container_attrs = {
                let mut end = pre.len();
                loop {
                    let trimmed = pre[..end].trim_end();
                    if !trimmed.ends_with(']') {
                        break;
                    }
                    // Find the matching `#[` for this trailing `]`.
                    let mut d = 0usize;
                    let mut k = trimmed.len();
                    let mut open = None;
                    while k > 0 {
                        k -= 1;
                        match trimmed.as_bytes()[k] {
                            b']' => d += 1,
                            b'[' => {
                                d -= 1;
                                if d == 0 {
                                    open = Some(k);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    let Some(open) = open else { break };
                    if open == 0 || trimmed.as_bytes()[open - 1] != b'#' {
                        break;
                    }
                    end = open - 1;
                }
                pre[end..].to_string()
            };
            if container_attrs.contains("transparent") {
                // serde(transparent) newtypes have no field-name wire of
                // their own; their inner value is the wire. Nothing to
                // census (SynCookieMasterKeyHex rides a plain String).
                i = j + 1;
                continue;
            }
            assert!(
                !container_attrs.contains("flatten"),
                "wire census: container flatten on {name} is not modelled — extend the census deliberately"
            );
            let (ca_shared, ca_ser_rule, ca_de_rule) = {
                let (shared, ser, de) = directional_names(&container_attrs, "rename_all");
                (shared, ser, de)
            };
            let mut fields: Vec<CensusField> = Vec::new();
            let mut pending_attrs = String::new();
            let mut rest = body.as_str();
            loop {
                let Some(pub_pos) = rest.find("pub") else {
                    break;
                };
                pending_attrs.push_str(&rest[..pub_pos]);
                let after_pub_full = &rest[pub_pos + 3..];
                let after_pub = after_pub_full
                    .strip_prefix("(crate)")
                    .unwrap_or(after_pub_full);
                let Some(colon) = after_pub.find(':') else {
                    break;
                };
                let field_name = after_pub[..colon].trim();
                let valid = !field_name.is_empty()
                    && field_name.chars().all(|c| c.is_alphanumeric() || c == '_');
                if valid {
                    // Custom (de)serializers change the VALUE shape,
                    // not the field NAME, so name census stays sound
                    // for them (e.g. null_tolerant_vec on
                    // NAT64RuleSnapshot.pool_addresses and in
                    // security.rs). Flatten is different — it splices
                    // another struct's names in — and custom containers
                    // likewise; fail loudly rather than model either
                    // wrong. `with =` is allowed only in its known
                    // null-tolerant/present-ring value forms;
                    // `deserialize_shared_umem_mode` (#17134 fold)
                    // likewise changes only the VALUE (missing/empty/
                    // null mode → "cross-nic"), never the field name.
                    assert!(
                        !pending_attrs.contains("flatten"),
                        "wire census: field {name}.{field_name} uses flatten — extend the census deliberately instead of modelling it wrong"
                    );
                    if pending_attrs.contains("serialize_with")
                        || pending_attrs.contains("deserialize_with")
                        || pending_attrs.contains("with =")
                    {
                        assert!(
                            pending_attrs.contains("null_tolerant_vec")
                                || pending_attrs.contains("null_tolerant_nested_vec")
                                || pending_attrs.contains("null_tolerant_u64")
                                || pending_attrs.contains("deserialize_present_key_ring")
                                || pending_attrs.contains("deserialize_userspace_snapshot")
                                || pending_attrs.contains("deserialize_shared_umem_mode"),
                            "wire census: field {name}.{field_name} uses an unmodelled custom (de)serializer — extend the census deliberately"
                        );
                    }
                    let (shared, ser_d, de_d) = directional_names(&pending_attrs, "rename");
                    let rule_ser = ca_ser_rule.clone().or(ca_shared.clone());
                    let rule_de = ca_de_rule.clone().or(ca_shared.clone());
                    let base_ser = rule_ser.as_deref().map(|r| apply_rename_all(r, field_name));
                    let base_de = rule_de.as_deref().map(|r| apply_rename_all(r, field_name));
                    let ser_name = ser_d
                        .clone()
                        .or(shared.clone())
                        .or(base_ser)
                        .unwrap_or_else(|| field_name.to_string());
                    let de_name = de_d
                        .clone()
                        .or(shared.clone())
                        .or(base_de)
                        .unwrap_or_else(|| field_name.to_string());
                    let mut aliases = quoted_values(&pending_attrs, "alias");
                    aliases.sort();
                    aliases.dedup();
                    let skip_both = pending_attrs.contains("skip = true")
                        || pending_attrs.contains("skip,")
                        || pending_attrs.contains("skip)");
                    let skip_ser = skip_both
                        || (pending_attrs.contains("skip_serializing")
                            && !pending_attrs.contains("skip_deserializing"));
                    let skip_de = skip_both || pending_attrs.contains("skip_deserializing");
                    // Unconditional (not *_if) skip_serializing is the
                    // deserialize-only-secret marker.
                    let secret = pending_attrs.contains("skip_serializing")
                        && !pending_attrs.contains("skip_serializing_if")
                        && !pending_attrs.contains("skip_deserializing");
                    fields.push(CensusField {
                        ser: if skip_ser { None } else { Some(ser_name) },
                        de: if skip_de { None } else { Some(de_name) },
                        aliases,
                        secret,
                    });
                }
                pending_attrs.clear();
                rest = &after_pub[colon + 1..];
            }
            if !fields.is_empty() {
                census.insert(name.to_string(), fields);
            }
            i = j + 1;
        }
    }
    let _total_fields: usize = census.values().map(|v| v.len()).sum();
    // --- Fixture specimens, grouped by Rust type ------------------------
    let fixture_path = proto_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
        .join("protocol_wire_v1.json");
    let fixture_raw = std::fs::read_to_string(&fixture_path).unwrap_or_else(|e| {
        panic!(
            "wire fixture missing at {}: {e} (no skip-on-missing)",
            fixture_path.display()
        )
    });
    let fixture: serde_json::Value = serde_json::from_str(&fixture_raw).expect("fixture parses");
    let specimens = fixture.as_object().expect("fixture is an object");
    assert!(
        specimens.len() >= 100,
        "fixture has only {} specimens — gate would be vacuous",
        specimens.len()
    );

    fn snake_case(name: &str) -> String {
        // Conventional snake_case: CoS -> cos, NAT64 -> nat64,
        // DSCP -> dscp (an acronym run is one word, not d_s_c_p).
        // Explicit acronym spellings used by the fixture keys; the
        // generic rule below cannot recover `CoS`->`cos` or
        // `DSCP`->`dscp` boundaries on its own.
        let expanded = name
            .replace("CoS", "Cos")
            .replace("DSCP", "Dscp")
            .replace("IEEE", "Ieee")
            .replace("INet", "Inet")
            .replace("NAT64", "Nat64")
            .replace("HA", "Ha")
            .replace("NAT", "Nat")
            .replace("PMech", "Pmech")
            .replace("GeoIP", "Geoip")
            .replace("ASN", "Asn");
        let chars: Vec<char> = expanded.chars().collect();
        let mut out = String::new();
        for (idx, ch) in chars.iter().enumerate() {
            if ch.is_uppercase() {
                if idx > 0 {
                    out.push('_');
                }
                out.push(ch.to_ascii_lowercase());
            } else {
                out.push(*ch);
            }
        }
        out
    }
    // Specimen keys for a type: its snake_case name, the cos_/nat_
    // prefixed spellings, and any `*_populated` / suffixed variants.
    let mut keys_by_type: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for type_name in census.keys() {
        let snake = snake_case(type_name);
        let mut keys = BTreeSet::new();
        for key in specimens.keys() {
            let base = key
                .strip_suffix("_populated")
                .or_else(|| key.strip_suffix("_weighted"))
                .or_else(|| key.strip_suffix("_linked_lib_versions"))
                .or_else(|| key.strip_suffix("_unzoned_policy_denials"))
                .unwrap_or(key);
            if base == snake || *key == snake {
                keys.insert(key.clone());
            }
        }
        keys_by_type.insert(type_name.clone(), keys);
    }

    // Collect every key appearing anywhere in the fixture (for secrets).
    fn collect_keys(v: &serde_json::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, child) in m {
                    out.insert(k.clone());
                    collect_keys(child, out);
                }
            }
            serde_json::Value::Array(a) => {
                for child in a {
                    collect_keys(child, out);
                }
            }
            _ => {}
        }
    }
    let mut all_keys = BTreeSet::new();
    collect_keys(&fixture, &mut all_keys);
    for secret in [
        "syn_cookie_master_key",
        "syn_cookie_key_ring",
        "wg_local_privkey_hex",
        "wg_preshared_key_hex",
        "tailscale_local_privkey_hex",
        "tailscale_send_key_hex",
        "tailscale_recv_key_hex",
    ] {
        assert!(
            !all_keys.contains(secret),
            "secret wire key {secret} present in fixture — deserialize-only field leaked"
        );
    }

    // Directional deserialize names that intentionally differ from the
    // serialize name, with the Go spelling they must keep accepting.
    // Currently empty: no protocol field uses a directional rename. Any
    // future one must be recorded here AND mirrored in the Go gate, or
    // this census fails — that is what closes the review witness where
    // rename(deserialize="peer_endpoint_typo") greened both fixture gates
    // while silently breaking Go->Rust decode of `peer_endpoint`.
    const DIRECTIONAL_DE_EXCEPTIONS: &[(&str, &str, &str)] = &[];
    // Accepted deserialize aliases (never emitted). Currently the single
    // legacy spelling in snapshot.rs; a new alias must be recorded here.
    const KNOWN_DE_ALIASES: &[(&str, &str)] = &[("InterfaceSnapshot", "cos_shaping_rate_bps")];

    // Every struct must have a specimen, and every non-secret field's
    // serialize wire key must appear in at least one specimen OF THAT TYPE.
    let mut failures: Vec<String> = Vec::new();
    for (type_name, fields) in &census {
        let keys = &keys_by_type[type_name];
        if keys.is_empty() {
            failures.push(format!("{type_name}: no fixture specimen"));
            continue;
        }
        let mut present = BTreeSet::new();
        for key in keys {
            if let Some(obj) = specimens[key].as_object() {
                for k in obj.keys() {
                    present.insert(k.clone());
                }
            }
        }
        for field in fields {
            if field.secret {
                if let Some(wire) = &field.ser {
                    if present.contains(wire) {
                        failures.push(format!(
                            "{type_name}.{wire}: deserialize-only secret present in specimen"
                        ));
                    }
                }
                // A secret's deserialize name is real wire (Go->Rust):
                // it is censused on the Go side, not in this fixture.
                continue;
            }
            // Serialize direction: the specimen is serialized output, so
            // the SERIALIZE name must be exercised by it. A directional
            // rename(serialize=..) drift changes this name and reds here
            // (and in the golden) even though decode stays green.
            if let Some(wire) = &field.ser {
                if !present.contains(wire) {
                    failures.push(format!(
                        "{type_name}.{wire}: serialize wire key absent from all specimens of this type"
                    ));
                }
            }
            // Deserialize direction: serde accepts the deserialize name
            // (plus any alias). That name is NOT required in serialized
            // specimens — requiring it would false-red every legitimate
            // directional rename — so it is recorded for the Go-side
            // census comparison in the test comment contract below: the
            // Go gate's tag census is the live decode oracle, and a
            // deserialize-only rename (the review witness:
            // rename(deserialize="peer_endpoint_typo")) leaves the
            // fixture byte-identical while Rust stops accepting the Go
            // spelling. It is caught here by construction check: a field
            // whose deserialize name differs from its serialize name
            // must be listed in DIRECTIONAL_DE_EXCEPTIONS with its Go
            // spelling, otherwise this gate fails — see below.
            if let (Some(ser), Some(de)) = (&field.ser, &field.de) {
                if ser != de
                    && !DIRECTIONAL_DE_EXCEPTIONS
                        .iter()
                        .any(|(ty, s, d)| *ty == type_name && s == ser && d == de)
                {
                    failures.push(format!(
                        "{type_name}: directional rename serialize={ser:?} deserialize={de:?} is not in DIRECTIONAL_DE_EXCEPTIONS — a deserialize-only drift would leave the fixture green while breaking Go->Rust decode; if intentional, record the Go spelling there and in the Go gate"
                    ));
                }
            }
            for alias in &field.aliases {
                if !KNOWN_DE_ALIASES
                    .iter()
                    .any(|(ty, a)| *ty == type_name && a == alias)
                {
                    failures.push(format!(
                        "{type_name}: deserialize alias {alias:?} is not in KNOWN_DE_ALIASES — aliases widen decode without appearing in any specimen; record intentional ones there"
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "wire fixture completeness failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
