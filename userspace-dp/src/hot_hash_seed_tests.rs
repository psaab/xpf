// Tests for hot_hash_seed.rs (#2364). Loaded as a sibling submodule via
// `#[path = "hot_hash_seed_tests.rs"]`.

use super::*;

#[test]
fn os_random_seed_never_returns_zero() {
    // The seeded hot-path hashes collapse back into the unkeyed FxHash
    // they replace if the seed is zero, re-opening the collision hole.
    // The never-zero invariant is the load-bearing contract; exercise
    // several draws (each runs the getrandom or fallback path).
    for _ in 0..8 {
        assert_ne!(
            os_random_seed_u64(),
            0,
            "OS seed draw returned 0 despite the zero-to-one remap"
        );
    }
}

#[test]
fn os_random_seed_is_well_mixed_across_draws() {
    // Not a statistical test — a smoke check that the draw is not a
    // constant. Two draws being equal is astronomically unlikely under
    // getrandom; if it fires repeatedly the entropy path is broken.
    let a = os_random_seed_u64();
    let b = os_random_seed_u64();
    assert_ne!(a, b, "two getrandom draws collided — entropy path broken");
}

#[test]
fn hot_path_seeded_state_default_matches_process_seed_and_layout_19405() {
    use std::hash::BuildHasher;

    assert_eq!(
        std::mem::size_of::<HotPathSeededState>(),
        8,
        "HotPathSeededState must stay a single 8-byte word"
    );
    assert_eq!(
        std::mem::align_of::<HotPathSeededState>(),
        8,
        "HotPathSeededState must stay 8-byte aligned"
    );

    let default_state = HotPathSeededState::default();
    let explicit_state = HotPathSeededState::new(hot_path_hash_seed());
    let alt_state = HotPathSeededState::new(hot_path_hash_seed().wrapping_add(1));

    let sample = b"shared-session-key-sample-49-bytes-0123456789abcd";
    assert_eq!(
        default_state.hash_one(sample),
        explicit_state.hash_one(sample),
        "Default must bind to hot_path_hash_seed()"
    );
    assert_ne!(
        default_state.hash_one(sample),
        alt_state.hash_one(sample),
        "distinct seeds must produce distinct hashes"
    );

    // Pre-mixed initial_state must stay bit-for-bit identical to the
    // splitmix64(seed ^ 0xa076_1d64_78bd_642f) key schedule.
    let pinned_seed = 0x0123_4567_89ab_cdefu64;
    let state = HotPathSeededState::new(pinned_seed);
    let expected_init = splitmix64(pinned_seed ^ 0xa076_1d64_78bd_642f);
    assert_eq!(state.initial_state, expected_init);
    assert_eq!(state.build_hasher().state, expected_init);
}
