//! #18603 cells for the helper-only `userspace_ctrl_gen` stamp write.

use super::super::*;
use super::*;

const INITIAL: CtrlStamp = CtrlStamp {
    config_generation: 11,
    fib_generation: 4,
};

struct FailingGenIo {
    fail_remaining: std::sync::Arc<std::sync::atomic::AtomicU32>,
    row: SharedCtrlGenRow,
}

impl CtrlGenMapIo for FailingGenIo {
    fn update(&mut self, value: &UserspaceCtrlGenValue) -> std::io::Result<()> {
        let prev = self
            .fail_remaining
            .fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            );
        if prev.is_ok() {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
        self.row.update(value)
    }
}

/// The mirror must match the shim's `UserspaceCtrlGen` field for field: a
/// reordered or retyped shim field would make the helper write the wrong bytes
/// into `userspace_ctrl_gen`. Read directly from the shim source.
#[test]
fn ctrl_gen_mirror_matches_shim_struct_18603() {
    let lib = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("userspace-xdp/src/lib.rs");
    let src = std::fs::read_to_string(&lib).expect("read shim lib.rs");
    let start = src
        .find("struct UserspaceCtrlGen {")
        .expect("shim UserspaceCtrlGen");
    let body = &src[start..];
    let end = body.find("\n}").expect("end of UserspaceCtrlGen");
    let fields: Vec<(String, String)> = body[..end]
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .map(|line| {
            let (name, ty) = line
                .trim_end_matches(',')
                .split_once(':')
                .expect("field line");
            (name.trim().to_string(), ty.trim().to_string())
        })
        .collect();
    let want: Vec<(&str, &str)> = vec![
        ("config_generation", "u64"),
        ("fib_generation", "u32"),
        ("reserved", "u32"),
    ];
    let got: Vec<(&str, &str)> = fields
        .iter()
        .map(|(n, t)| (n.as_str(), t.as_str()))
        .collect();
    assert_eq!(
        got, want,
        "shim UserspaceCtrlGen drifted from the helper mirror"
    );
    assert_eq!(std::mem::size_of::<UserspaceCtrlGenValue>(), 16);
    assert_eq!(std::mem::align_of::<UserspaceCtrlGenValue>(), 8);
    assert_eq!(
        std::mem::offset_of!(UserspaceCtrlGenValue, config_generation),
        0
    );
    assert_eq!(
        std::mem::offset_of!(UserspaceCtrlGenValue, fib_generation),
        8
    );
    assert_eq!(std::mem::offset_of!(UserspaceCtrlGenValue, reserved), 12);
}

fn coordinator_with_published(stamp: CtrlStamp) -> Coordinator {
    let mut coord = Coordinator::new();
    coord.seed_published_validation(ValidationState {
        snapshot_installed: true,
        config_generation: stamp.config_generation,
        fib_generation: stamp.fib_generation,
        neighbor_generation: 0,
    });
    coord
}

fn bump_to(coord: &mut Coordinator, fib_generation: u32) -> bool {
    let snapshot = crate::ConfigSnapshot {
        fib_generation,
        ..crate::ConfigSnapshot::default()
    };
    coord.bump_fib_generation_with_snapshot(&snapshot)
}

/// Every view store with `snapshot_installed == true` writes
/// `userspace_ctrl_gen` unconditionally (no Go grant) whenever the stamp
/// differs from `last_stamped`, and skips redundant writes when unchanged.
#[test]
fn view_store_writes_ctrl_gen_unconditionally_without_grant_18603() {
    let mut coord = coordinator_with_published(INITIAL);
    let row = coord.install_ctrl_gen_test_row();

    // First publish after install_fd / test_io install writes unconditionally.
    coord.republish_runtime_validation();
    assert_eq!(row.update_count(), 1);
    assert_eq!(
        row.get(),
        UserspaceCtrlGenValue {
            config_generation: 11,
            fib_generation: 4,
            reserved: 0,
        }
    );
    assert_eq!(coord.ctrl_stamp_counters(), (1, 0));

    // Unchanged republish (neighbor push, fabric refresh) skips the syscall.
    coord.republish_runtime_validation();
    assert_eq!(row.update_count(), 1);
    assert_eq!(coord.ctrl_stamp_counters(), (1, 0));

    // Generation change writes immediately without any grant.
    assert!(bump_to(&mut coord, 5));
    assert_eq!(row.update_count(), 2);
    assert_eq!(
        row.get(),
        UserspaceCtrlGenValue {
            config_generation: 11,
            fib_generation: 5,
            reserved: 0,
        }
    );
    assert_eq!(coord.ctrl_stamp_counters(), (2, 0));
}

/// A row whose write records the view the workers can see at that moment.
struct ViewCheckingGenRow {
    reader: crate::afxdp::types::RuntimeViewReader,
    row: SharedCtrlGenRow,
    seen: std::sync::Arc<std::sync::Mutex<Option<CtrlStamp>>>,
}

impl CtrlGenMapIo for ViewCheckingGenRow {
    fn update(&mut self, value: &UserspaceCtrlGenValue) -> std::io::Result<()> {
        let v = self.reader.load().validation();
        *self.seen.lock().expect("seen") = Some(CtrlStamp {
            config_generation: v.config_generation,
            fib_generation: v.fib_generation,
        });
        self.row.update(value)
    }
}

/// The stamp write runs AFTER `self.ha.runtime.publish(view)`. When
/// `userspace_ctrl_gen` is written, workers can already see the entering
/// generation. RED if the write moves before `publish`.
#[test]
fn ctrl_gen_is_written_after_the_view_is_published_18603() {
    let mut coord = coordinator_with_published(INITIAL);
    let row = SharedCtrlGenRow::default();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    coord.ctrl_stamp.test_io = Some(Box::new(ViewCheckingGenRow {
        reader: coord.ha.runtime.reader(),
        row: row.clone(),
        seen: std::sync::Arc::clone(&seen),
    }));
    assert!(bump_to(&mut coord, 5));
    assert_eq!(row.update_count(), 1);
    assert_eq!(
        *seen.lock().expect("seen"),
        Some(CtrlStamp {
            config_generation: INITIAL.config_generation,
            fib_generation: 5,
        }),
        "userspace_ctrl_gen was written before the workers could see the generation it stamps"
    );
}

/// `stop_inner` publishes a default 0/0 view with `snapshot_installed == false`:
/// it must never write 0/0 into `userspace_ctrl_gen`, and it must reset
/// `last_stamped` so the next active publish re-stamps even if the generation
/// numbers match the pre-teardown ones.
#[test]
fn teardown_publish_never_writes_ctrl_gen_and_resets_last_stamped_18603() {
    let mut coord = coordinator_with_published(INITIAL);
    let row = coord.install_ctrl_gen_test_row();
    coord.republish_runtime_validation();
    assert_eq!(row.update_count(), 1);

    coord.stop_inner(false);
    assert_eq!(
        coord.published_ctrl_stamp(),
        CtrlStamp::default(),
        "premise: teardown published 0/0"
    );
    assert_eq!(
        row.update_count(),
        1,
        "teardown publish must never write userspace_ctrl_gen"
    );
    assert_eq!(
        row.get(),
        UserspaceCtrlGenValue {
            config_generation: INITIAL.config_generation,
            fib_generation: INITIAL.fib_generation,
            reserved: 0,
        }
    );

    // Re-installing a snapshot at the SAME generation after teardown must
    // re-stamp because stop_inner cleared last_stamped.
    coord.seed_published_validation(ValidationState {
        snapshot_installed: true,
        config_generation: INITIAL.config_generation,
        fib_generation: INITIAL.fib_generation,
        neighbor_generation: 0,
    });
    assert_eq!(
        row.update_count(),
        2,
        "first active publish after teardown must re-stamp userspace_ctrl_gen"
    );
}

/// Re-installing a freshly opened fd (reconcile / rebind) clears `last_stamped`
/// so a subsequent publish of the same `(cfg, fib)` writes the new map fd.
#[test]
fn reinstall_fd_resets_last_stamped_for_bootstrap_and_rebind_18603() {
    let mut coord = coordinator_with_published(INITIAL);
    let row = coord.install_ctrl_gen_test_row();
    coord.republish_runtime_validation();
    assert_eq!(row.update_count(), 1);

    coord.ctrl_stamp.install_fd(None, None);
    coord.republish_runtime_validation();
    assert_eq!(
        row.update_count(),
        2,
        "install_fd must clear last_stamped so a newly opened map is stamped"
    );
}

/// A transient write error counts under `errors`, leaves `advances` unchanged,
/// does NOT update `last_stamped`, and retries cleanly on the next publish of
/// the same generation.
#[test]
fn transient_write_error_increments_errors_and_retries_next_publish_18603() {
    let mut coord = coordinator_with_published(INITIAL);
    let row = SharedCtrlGenRow::default();
    let fail_remaining = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
    coord.ctrl_stamp.test_io = Some(Box::new(FailingGenIo {
        fail_remaining,
        row: row.clone(),
    }));

    coord.republish_runtime_validation();
    assert_eq!(row.update_count(), 0);
    assert_eq!(coord.ctrl_stamp_counters(), (0, 1));

    // Retry with the exact same generation must attempt the write again.
    coord.republish_runtime_validation();
    assert_eq!(row.update_count(), 1);
    assert_eq!(coord.ctrl_stamp_counters(), (1, 1));
    assert_eq!(
        row.get(),
        UserspaceCtrlGenValue {
            config_generation: INITIAL.config_generation,
            fib_generation: INITIAL.fib_generation,
            reserved: 0,
        }
    );
}

/// #2444 empty-vs-present + #2440/#6243 pre-teardown abort for `map_pins.ctrl_gen`:
/// an empty pin is optional (allowed in tests without bpffs), a valid pin
/// succeeds, and a present-but-unopenable pin fails pre-teardown with
/// `OpenMapFailed { map: "ctrl_gen" }` without touching prior live state.
#[test]
fn open_snapshot_maps_ctrl_gen_empty_vs_present_and_bad_pin_18603() {
    let mut snap = crate::ConfigSnapshot::default();
    snap.map_pins.xsk = format!("{TEST_MAP_PIN_OK}xsk");
    snap.map_pins.heartbeat = format!("{TEST_MAP_PIN_OK}heartbeat");
    snap.map_pins.sessions = format!("{TEST_MAP_PIN_OK}sessions");

    let coord = Coordinator::new();
    assert!(
        coord.validate_snapshot_buildable(Some(&snap)).is_ok(),
        "empty ctrl_gen pin must pass under #2444 empty-vs-present discipline"
    );

    snap.map_pins.ctrl_gen = format!("{TEST_MAP_PIN_OK}ctrl_gen");
    assert!(
        coord.validate_snapshot_buildable(Some(&snap)).is_ok(),
        "valid ctrl_gen pin must pass validate_snapshot_buildable"
    );

    snap.map_pins.ctrl_gen = format!("{TEST_MAP_PIN_FAIL}ctrl_gen");
    let err = coord
        .validate_snapshot_buildable(Some(&snap))
        .expect_err("present-but-unopenable ctrl_gen pin must fail pre-teardown");
    match err {
        ReconcileError::MapSetup(ReconcileStage::OpenMapFailed { map, .. }) => {
            assert_eq!(map, "ctrl_gen");
        }
        other => panic!("expected OpenMapFailed(ctrl_gen), got {other:?}"),
    }
}

/// #18603 (Seat 2 B2): `stop_for_link_cycle` / `stop_preserving_forwarding_inner`
/// preserves forwarding/validation baselines for the upcoming rebind, but workers
/// are stopped and `stop_inner` dropped the cached fd — it must NEVER stamp
/// `userspace_ctrl_gen`, in production OR under `test_io`.
#[test]
fn stop_for_link_cycle_never_stamps_even_with_test_io_18603() {
    let mut coord = coordinator_with_published(INITIAL);
    let row = coord.install_ctrl_gen_test_row();
    coord.republish_runtime_validation();
    assert_eq!(row.update_count(), 1);

    coord.stop_for_link_cycle();
    assert!(
        !coord.ctrl_stamp.has_fd(),
        "stop_for_link_cycle must drop the cached ctrl_gen fd"
    );
    assert_eq!(coord.ctrl_stamp.pin_path(), None);
    assert_eq!(
        row.update_count(),
        1,
        "stop_for_link_cycle's preserving publish must not write userspace_ctrl_gen"
    );
    assert_eq!(coord.ctrl_stamp_counters(), (1, 0));

    // Once active again (rebind/publish), stamping is no longer suppressed and
    // re-stamps the same generation because stop_inner cleared last_stamped.
    coord.republish_runtime_validation();
    assert_eq!(
        row.update_count(),
        2,
        "active publish after stop_for_link_cycle must re-stamp userspace_ctrl_gen"
    );
}
