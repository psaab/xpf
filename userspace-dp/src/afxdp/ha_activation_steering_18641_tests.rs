//! #18641 step 1: an RG activation publishes each forward steering row once.
//!
//! `handle_activated_rgs` runs the reverse prewarm and then
//! `republish_bpf_session_entries_for_owner_rgs`. The republish rewrites the
//! steering row of every key in the `sessions` owner-RG index (S). Before
//! step 1, the prewarm published those same forward rows first, so every
//! S-forward was written twice per activation: the same syscalls as the
//! republish, measured at ~13-18 ms per RG (#18654).
//!
//! **The cells.**
//! - **Duplicate.** An S-forward is written EXACTLY once, and the row
//!   exists afterwards. "Once" kills the duplicate; "exists" kills a skip
//!   that nothing republishes.
//! - **Split-RG.** A forward that is only in the reverse-prewarm index is
//!   still written once. Its owner RG is not the activated one, so the
//!   republish does not reach it (#287/#524). This kills a skip that
//!   over-reaches to every forward.

use super::*;
use crate::afxdp::bpf_map::{
    RECORDER_ONLY_MAP_FD, clear_session_map_writes, session_map_writes,
};

/// A coordinator on the split-RG forwarding fixture, with one worker:
/// - LAN egress on RG2, WAN on RG1;
/// - the recorder-only steering map, so every steering write is observable.
///
/// RG1 and RG2 start in the given states. The session's forward is owned by
/// RG1, and its reply leaves by the LAN, so its reverse resolves to RG2. It is
/// imported through the production verb, which files the forward in S under
/// RG1 and in the reverse-prewarm index under both RGs.
fn imported(rg1_active: bool, rg2_active: bool) -> (Coordinator, SessionKey) {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(Arc::new(
            crate::afxdp::WorkerCommandQueue::new(),
        ))),
        None,
    );
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: rg1_active,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: rg2_active,
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed initial HA state");
    let entry = synced_entry_port(52_618, 1);
    let forward = entry.key.clone();
    let imported = coordinator.upsert_synced_session(entry);
    assert!(
        coordinator.synced_session_contains(&forward),
        "FIXTURE: the import must file the forward in the shared map ({imported:?})"
    );
    (coordinator, forward)
}

fn activate(coordinator: &Coordinator) {
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                ..HAGroupStatus::default()
            },
        ])
        .expect("activate");
}

/// The steering records of `key` during the activation: how many were
/// writes, and whether the last one was a write (the row exists afterwards).
fn forward_steering(key: &SessionKey) -> (usize, bool, Vec<Option<u8>>) {
    let records: Vec<Option<u8>> = session_map_writes()
        .iter()
        .filter(|record| &record.key == key)
        .map(|record| record.value)
        .collect();
    let writes = records.iter().filter(|value| value.is_some()).count();
    let present = records.last().is_some_and(|value| value.is_some());
    (writes, present, records)
}

#[test]
fn activation_writes_an_owner_index_forward_steering_row_once_18641() {
    // RG2 already active; RG1, the forward's owner, activates.
    let (coordinator, forward) = imported(false, true);
    clear_session_map_writes();

    activate(&coordinator);

    let (writes, present, records) = forward_steering(&forward);
    assert!(
        present,
        "the S-forward's steering row is missing after the activation: nothing \
         republished it. Records: {records:?}"
    );
    assert_eq!(
        writes, 1,
        "the S-forward's steering row was written {writes} times in one activation; \
         the prewarm must leave it to the republish (#18641 step 1). Records: \
         {records:?}"
    );
}

#[test]
fn activation_still_writes_a_split_rg_forward_outside_the_owner_index_18641() {
    // RG1, the forward's owner, stays inactive; RG2, its reverse's RG,
    // activates. The forward is a candidate only through the reverse-prewarm
    // index, and the republish (S under RG2) does not reach it.
    let (coordinator, forward) = imported(false, false);
    clear_session_map_writes();

    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: false,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                ..HAGroupStatus::default()
            },
        ])
        .expect("activate rg2");

    let (writes, present, records) = forward_steering(&forward);
    assert!(
        writes == 1 && present,
        "the split-RG forward (owner RG not activated, reverse RG activated) must \
         still get its steering row exactly once from the prewarm (#287/#524): \
         {writes} write(s), present={present}. Records: {records:?}"
    );
}
