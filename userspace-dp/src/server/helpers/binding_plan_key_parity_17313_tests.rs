// #17313 (R4-Q29-03): Rust leg of the cross-language binding-plan key parity
// guard.
//
// `include_str!` loads the EXACT same shared JSON fixture that the Go leg
// (`pkg/dataplane/userspace/binding_plan_key_parity_17313_test.go`) executes,
// so any drift in row filters, refused-target exclusion, rx_queues resolution,
// or hashed fields between Go's `snapshotBindingPlanKey` and Rust's
// `snapshot_binding_plan_key` turns at least one leg RED on the same named row.

use super::{
    clear_rx_queue_count_override, linux_ifname, set_rx_queue_count_override,
    snapshot_binding_plan_key,
};
use crate::protocol::ConfigSnapshot;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

const BINDING_PLAN_MOVES_JSON: &str =
    include_str!("../../../../pkg/dataplane/userspace/testdata/binding_plan_moves.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingPlanMovesFixture {
    rows: Vec<BindingPlanMoveRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingPlanMoveRow {
    name: String,
    #[serde(default)]
    rx_queue_count_override: BTreeMap<String, usize>,
    #[serde(default)]
    next_rx_queue_count_override: Option<BTreeMap<String, usize>>,
    base: serde_json::Value,
    next: serde_json::Value,
    moved: bool,
}

/// RAII guard that always clears the thread-local `RX_QUEUE_COUNT_OVERRIDE` map
/// on scope exit (including panic unwinds). Because `RX_QUEUE_COUNT_OVERRIDE`
/// is `thread_local!`, parallel test threads never race on it.
struct RxQueueOverrideGuard;

impl RxQueueOverrideGuard {
    fn new() -> Self {
        clear_rx_queue_count_override();
        Self
    }
}

impl Drop for RxQueueOverrideGuard {
    fn drop(&mut self) {
        clear_rx_queue_count_override();
    }
}

/// Seed deterministic sysfs queue counts for `snapshot`: every netdev name
/// referenced by `snapshot` is explicitly zeroed first so host `/sys/class/net`
/// can never leak into a test run, then `overrides` are applied on top.
fn apply_rx_queue_overrides(snapshot: &ConfigSnapshot, overrides: &BTreeMap<String, usize>) {
    clear_rx_queue_count_override();
    for iface in &snapshot.interfaces {
        let resolved = if iface.linux_name.is_empty() {
            linux_ifname(&iface.name)
        } else {
            iface.linux_name.clone()
        };
        if !resolved.is_empty() {
            set_rx_queue_count_override(&resolved, 0);
        }
        if !iface.parent_linux_name.is_empty() {
            set_rx_queue_count_override(&iface.parent_linux_name, 0);
        }
    }
    for fab in &snapshot.fabrics {
        if !fab.parent_linux_name.is_empty() {
            set_rx_queue_count_override(&fab.parent_linux_name, 0);
        }
    }
    for (dev, &count) in overrides {
        set_rx_queue_count_override(dev, count);
    }
}

#[test]
fn binding_plan_key_parity_with_go_fixture_17313() {
    let _guard = RxQueueOverrideGuard::new();

    let fixture: BindingPlanMovesFixture = serde_json::from_str(BINDING_PLAN_MOVES_JSON)
        .expect("decode shared binding_plan_moves.json fixture");

    const MIN_ROWS: usize = 30;
    assert!(
        fixture.rows.len() >= MIN_ROWS,
        "NON-VACUITY: shared fixture has {} rows, want at least {MIN_ROWS}",
        fixture.rows.len()
    );

    let required_rows = [
        "9009_d1_orphan_vlan_child_tracks_parent_sysfs_queues",
        "9009_d1_orphan_vlan_child_ignores_child_rx_queues",
        "9009_d1_adopted_vlan_child_ignores_parent_sysfs",
        "9009_d1_adopted_vlan_child_own_rx_queues_change",
        "9009_d2_refused_fabric_parent_ownerless_flips_unbindable",
        "9009_d2_refused_fabric_parent_ownerless_omitted_stable",
        "6691_r11_owning_secure_tunnel_beats_fabric_fallback_vote_stable",
        "9009_d3_refused_bind_target_unzoned_parent_flips_tunnel",
        "9009_d3_refused_bind_target_sibling_omitted_stable",
        "9009_d4_shared_umem_interface_reorder_stable",
        "9009_d4_shared_umem_membership_change",
        "17134_shared_umem_modeless_equals_cross_nic",
        "8901_shared_umem_added",
        "8901_vlan_id_change",
        "8901_parent_linux_name_change",
        "3007_zero_rx_queues_tracks_sysfs_change",
        "non_plan_fields_only_change_stable",
    ];

    let mut seen = BTreeSet::new();
    let mut moved_true = 0usize;
    let mut moved_false = 0usize;
    for (idx, row) in fixture.rows.iter().enumerate() {
        assert!(!row.name.is_empty(), "fixture row {idx} has empty name");
        assert!(
            seen.insert(row.name.as_str()),
            "duplicate fixture row name {:?}",
            row.name
        );
        if row.moved {
            moved_true += 1;
        } else {
            moved_false += 1;
        }
    }
    assert!(
        moved_true >= 10 && moved_false >= 10,
        "NON-VACUITY: fixture balance moved_true={moved_true} moved_false={moved_false} (want >=10 of each)"
    );
    for required in required_rows {
        assert!(
            seen.contains(required),
            "NON-VACUITY: required fixture row {required:?} missing from binding_plan_moves.json"
        );
    }

    let mut failures = Vec::new();
    for row in &fixture.rows {
        let next_overrides = row
            .next_rx_queue_count_override
            .as_ref()
            .unwrap_or(&row.rx_queue_count_override);

        // Non-identity guard: every row must perturb at least one wire input
        // (raw JSON snapshot or resolved sysfs override map) so a `moved: false`
        // row cannot pass vacuously on identical inputs. Checking raw JSON
        // preserves pre-canonicalization wire differences (e.g. #17134 omitted
        // vs explicit `"cross-nic"` mode).
        assert!(
            row.base != row.next || &row.rx_queue_count_override != next_overrides,
            "NON-VACUITY: row {:?} has identical base/next snapshots and identical rx_queue_count_override maps",
            row.name
        );

        let base_snap: ConfigSnapshot = serde_json::from_value(row.base.clone())
            .unwrap_or_else(|err| panic!("decode base snapshot for row {:?}: {err}", row.name));
        let next_snap: ConfigSnapshot = serde_json::from_value(row.next.clone())
            .unwrap_or_else(|err| panic!("decode next snapshot for row {:?}: {err}", row.name));

        apply_rx_queue_overrides(&base_snap, &row.rx_queue_count_override);
        let base_key = snapshot_binding_plan_key(&base_snap);

        apply_rx_queue_overrides(&next_snap, next_overrides);
        let next_key = snapshot_binding_plan_key(&next_snap);

        let is_valid_sha256_key = |k: &str| {
            k.strip_prefix("sha256:")
                .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        assert!(
            is_valid_sha256_key(&base_key) && is_valid_sha256_key(&next_key),
            "row {:?} produced invalid sha256 plan key: base={base_key:?} next={next_key:?}",
            row.name
        );
        let got_moved = base_key != next_key;
        if got_moved != row.moved {
            failures.push(format!(
                "row={}: got moved={got_moved}, want moved={} (base_key={base_key}, next_key={next_key})",
                row.name, row.moved
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "#17313 Rust binding-plan key parity mismatch on {} row(s):\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}
