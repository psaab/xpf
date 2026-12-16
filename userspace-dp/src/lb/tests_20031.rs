//! Regression tests for #20031: bounded O(1) DNAT shard saturation handling,
//! embryonic shedding, full-shard scan backoff, and observable drop counters.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::dnat::{
    DnatReverseKeyV4, DnatReverseKeyV6, LB_DNAT_EMBRYONIC_IDLE_NS, LB_DNAT_FULL_SCAN_BACKOFF_NS,
    LB_DNAT_MAX_PER_SHARD, LbDnatStore,
};

const PROTO_TCP: u8 = 6;
const TCP_SYN: u8 = 0x02;
const TCP_SYN_ACK: u8 = 0x12;
const TCP_ACK: u8 = 0x10;

fn keys_in_same_shard_v4(count: usize, backend: Ipv4Addr) -> Vec<DnatReverseKeyV4> {
    let mut out = Vec::with_capacity(count);
    let mut target_shard = None;
    let mut idx = 1u32;
    while out.len() < count {
        let cip = Ipv4Addr::new(
            10,
            ((idx >> 16) & 0xff) as u8,
            ((idx >> 8) & 0xff) as u8,
            (idx & 0xff) as u8,
        );
        let sport = 1024 + ((idx.wrapping_mul(37)) % 60000) as u16;
        let k = DnatReverseKeyV4 {
            routing_domain: 0,
            proto: PROTO_TCP,
            backend_ip: u32::from(backend),
            client_ip: u32::from(cip),
            backend_port: 80,
            client_port: sport,
        };
        let s = k.shard_idx();
        let want = *target_shard.get_or_insert(s);
        if s == want {
            out.push(k);
        }
        idx += 1;
    }
    out
}

fn keys_in_same_shard_v6(count: usize, backend: Ipv6Addr) -> Vec<DnatReverseKeyV6> {
    let mut out = Vec::with_capacity(count);
    let mut target_shard = None;
    let mut idx = 1u32;
    while out.len() < count {
        let cip = Ipv6Addr::new(
            0x2001,
            0x0db8,
            0x0001,
            0,
            0,
            0,
            ((idx >> 16) & 0xffff) as u16,
            (idx & 0xffff) as u16,
        );
        let sport = 1024 + ((idx.wrapping_mul(41)) % 60000) as u16;
        let k = DnatReverseKeyV6 {
            routing_domain: 0,
            proto: PROTO_TCP,
            backend_ip: backend.octets(),
            client_ip: cip.octets(),
            backend_port: 80,
            client_port: sport,
        };
        let s = k.shard_idx();
        let want = *target_shard.get_or_insert(s);
        if s == want {
            out.push(k);
        }
        idx += 1;
    }
    out
}

#[test]
fn dnat_full_shard_of_established_flows_backs_off_scans_and_counts_drops_20031() {
    let store = LbDnatStore::new();
    let vip = Ipv4Addr::new(203, 0, 113, 10);
    let backend = Ipv4Addr::new(10, 0, 10, 1);
    let t0 = 10_000_000_000u64;

    let keys = keys_in_same_shard_v4(LB_DNAT_MAX_PER_SHARD + 500, backend);
    for &k in &keys[..LB_DNAT_MAX_PER_SHARD] {
        assert!(store.record_forward_v4(k, vip, 0, None, 0, TCP_SYN, t0).is_some());
        let rev = store.peek_reverse_v4(k, t0 + 1).expect("reverse");
        assert!(store.advance_reverse_v4(rev.receipt, TCP_SYN_ACK, t0 + 1));
        assert!(store.record_forward_v4(k, vip, 0, None, 0, TCP_ACK, t0 + 2).is_some());
    }
    assert_eq!(store.active_count(), LB_DNAT_MAX_PER_SHARD);
    assert_eq!(store.full_shard_scans(), 0);
    assert_eq!(store.saturation_drops(), 0);

    // 500 new misses within the 1s scan backoff window must reject in O(1),
    // increment saturation_drops on every miss, and trigger at most 1 full scan.
    for (i, &k) in keys[LB_DNAT_MAX_PER_SHARD..].iter().enumerate() {
        let res = store.record_forward_v4(k, vip, 0, None, 0, TCP_SYN, t0 + 1000 + i as u64);
        assert!(res.is_none(), "full established shard must reject new miss");
    }
    assert_eq!(store.saturation_drops(), 500);
    assert_eq!(store.embryonic_evictions(), 0);
    assert!(
        store.full_shard_scans() <= 1,
        "repeated misses within scan backoff must not rescan 4096 entries per packet (got {} scans)",
        store.full_shard_scans()
    );

    // All established flows remain intact.
    assert!(store.peek_reverse_v4(keys[0], t0 + 2000).is_some());
    assert!(
        store
            .peek_reverse_v4(keys[LB_DNAT_MAX_PER_SHARD - 1], t0 + 2000)
            .is_some()
    );

    // After backoff window elapses, one more amortized scan is permitted.
    let res_later = store.record_forward_v4(
        keys[LB_DNAT_MAX_PER_SHARD],
        vip,
        0,
        None,
        0,
        TCP_SYN,
        t0 + 1000 + LB_DNAT_FULL_SCAN_BACKOFF_NS + 1,
    );
    assert!(res_later.is_none());
    assert_eq!(store.saturation_drops(), 501);
    assert!(store.full_shard_scans() <= 2);
}

#[test]
fn dnat_spoofed_embryonic_flood_sheds_in_o1_and_admits_legitimate_flows_20031() {
    let store = LbDnatStore::new();
    let vip = Ipv4Addr::new(203, 0, 113, 11);
    let backend = Ipv4Addr::new(10, 0, 10, 2);
    let t0 = 20_000_000_000u64;

    let keys = keys_in_same_shard_v4(LB_DNAT_MAX_PER_SHARD + 100, backend);
    // Fill shard completely with unreplied embryonic SYN entries.
    for &k in &keys[..LB_DNAT_MAX_PER_SHARD] {
        assert!(store.record_forward_v4(k, vip, 0, None, 0, TCP_SYN, t0).is_some());
    }
    assert_eq!(store.active_count(), LB_DNAT_MAX_PER_SHARD);

    // Legitimate new client arrives under spoofed embryonic flood: must shed oldest
    // embryonic entry in O(1) (0 full scans, 0 heap allocs!) and be admitted.
    let legit_key = keys[LB_DNAT_MAX_PER_SHARD];
    let (rec, allocs) = crate::test_alloc::count_allocs(|| {
        store.record_forward_v4(legit_key, vip, 0, None, 0, TCP_SYN, t0 + 10)
    });
    assert!(rec.is_some(), "legitimate SYN must shed embryonic entry and succeed");
    assert_eq!(allocs, 0, "O(1) embryonic shed must perform 0 heap allocations");
    assert_eq!(store.embryonic_evictions(), 1);
    assert_eq!(store.full_shard_scans(), 0);
    assert_eq!(store.saturation_drops(), 0);

    // Promote legitimate flow to Established.
    let rev = store.peek_reverse_v4(legit_key, t0 + 11).expect("legit rev");
    assert!(store.advance_reverse_v4(rev.receipt, TCP_SYN_ACK, t0 + 11));
    assert!(store.record_forward_v4(legit_key, vip, 0, None, 0, TCP_ACK, t0 + 12).is_some());

    // 99 more spoofed SYNs shed other embryonic entries but NEVER evict the established flow.
    for &k in &keys[LB_DNAT_MAX_PER_SHARD + 1..] {
        assert!(store.record_forward_v4(k, vip, 0, None, 0, TCP_SYN, t0 + 20).is_some());
    }
    assert_eq!(store.full_shard_scans(), 0);
    assert_eq!(store.embryonic_evictions(), 100);
    assert!(
        store.peek_reverse_v4(legit_key, t0 + 25).is_some(),
        "established legitimate flow must survive embryonic shedding"
    );

    // Symmetric IPv6 embryonic shedding & zero-scan verification.
    let vip6 = "2001:db8:200::1".parse::<Ipv6Addr>().unwrap();
    let be6 = "2001:db8:201::1".parse::<Ipv6Addr>().unwrap();
    let keys6 = keys_in_same_shard_v6(LB_DNAT_MAX_PER_SHARD + 10, be6);
    for &k in &keys6[..LB_DNAT_MAX_PER_SHARD] {
        assert!(store.record_forward_v6(k, vip6, 0, None, 0, TCP_SYN, t0).is_some());
    }
    for &k in &keys6[LB_DNAT_MAX_PER_SHARD..] {
        assert!(store.record_forward_v6(k, vip6, 0, None, 0, TCP_SYN, t0 + 5).is_some());
    }
    assert_eq!(store.full_shard_scans(), 0);
    assert_eq!(store.embryonic_evictions(), 110);

    // #20031: 4,096 spoofed SYNs + 4,096 bare-SYN retransmits of k_0 must NOT
    // orphan the other 4,095 embryonic keys out of `new_fifo` — legitimate new
    // flows must still shed embryonic entries in O(1) with 0 full scans!
    let store_retrans = LbDnatStore::new();
    let rkeys = keys_in_same_shard_v4(LB_DNAT_MAX_PER_SHARD + 16, backend);
    for &k in &rkeys[..LB_DNAT_MAX_PER_SHARD] {
        assert!(
            store_retrans
                .record_forward_v4(k, vip, 0, None, 0, TCP_SYN, t0)
                .is_some()
        );
    }
    for step in 0..LB_DNAT_MAX_PER_SHARD {
        assert!(
            store_retrans
                .record_forward_v4(rkeys[0], vip, 0, None, 0, TCP_SYN, t0 + 1 + step as u64)
                .is_some()
        );
    }
    for &legit in &rkeys[LB_DNAT_MAX_PER_SHARD..] {
        assert!(
            store_retrans
                .record_forward_v4(legit, vip, 0, None, 0, TCP_SYN, t0 + 10_000)
                .is_some(),
            "legitimate flow must shed embryonic entry after 4096 bare-SYN retransmits of k_0"
        );
    }
    assert_eq!(store_retrans.full_shard_scans(), 0);
    assert_eq!(store_retrans.embryonic_evictions(), 16);
    assert_eq!(store_retrans.saturation_drops(), 0);

    // Embryonic `New` entries age out at shortened 30s timeout (not 120s).
    assert!(
        store_retrans
            .peek_reverse_v4(rkeys[LB_DNAT_MAX_PER_SHARD], t0 + 10_000 + LB_DNAT_EMBRYONIC_IDLE_NS)
            .is_some()
    );
    assert!(
        store_retrans
            .peek_reverse_v4(
                rkeys[LB_DNAT_MAX_PER_SHARD],
                t0 + 10_000 + LB_DNAT_EMBRYONIC_IDLE_NS + 1
            )
            .is_none()
    );
}
