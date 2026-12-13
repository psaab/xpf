use super::*;
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;

fn cc(s: &str) -> u16 {
    pack_country_code(s).expect("valid test country code")
}

#[test]
fn country_code_pack_unpack_roundtrip() {
    assert_eq!(
        pack_country_code("us"),
        Some(u16::from(b'U') << 8 | u16::from(b'S'))
    );
    assert_eq!(
        pack_country_code("DE"),
        Some(u16::from(b'D') << 8 | u16::from(b'E'))
    );
    assert_eq!(unpack_country_code(cc("jp")), *b"JP");
    assert_eq!(unpack_country_code(COUNTRY_UNKNOWN), *b"--");
    assert_eq!(pack_country_code(""), None);
    assert_eq!(pack_country_code("USA"), None);
    assert_eq!(pack_country_code("12"), None);
}

#[test]
fn ipv4_and_ipv6_lpm_and_full_32bit_asn() {
    // Deliberately supply prefixes out of order (longest before shortest) to
    // verify the builder's shortest-first counting sort invariant.
    let c4 = vec![
        (u32::from(Ipv4Addr::new(1, 1, 1, 1)), 32, cc("AU")),
        (u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, cc("GB")),
        (u32::from(Ipv4Addr::new(1, 0, 0, 0)), 8, cc("US")),
        (u32::from(Ipv4Addr::new(203, 0, 113, 128)), 25, cc("DE")),
        (u32::from(Ipv4Addr::new(203, 0, 113, 0)), 24, cc("FR")),
        // Non-masked host bits must be canonicalized cleanly.
        (u32::from(Ipv4Addr::new(198, 51, 100, 99)), 24, cc("NL")),
    ];
    let c6 = vec![
        (
            "2001:db8:abcd::".parse::<Ipv6Addr>().unwrap().octets(),
            48,
            cc("JP"),
        ),
        (
            "2001:db8::".parse::<Ipv6Addr>().unwrap().octets(),
            32,
            cc("KR"),
        ),
        ("2a00::".parse::<Ipv6Addr>().unwrap().octets(), 12, cc("EU")),
    ];
    let a4 = vec![
        (u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, 13335),
        // High 32-bit ASN with bit 31 set (RFC 6996 private 4-byte ASN + u32::MAX).
        (u32::from(Ipv4Addr::new(10, 0, 0, 0)), 8, 4_200_000_001),
        (u32::from(Ipv4Addr::new(10, 0, 0, 1)), 32, u32::MAX),
    ];
    let a6 = vec![
        (
            "2001:db8::".parse::<Ipv6Addr>().unwrap().octets(),
            32,
            64500,
        ),
        (
            "2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets(),
            48,
            4_294_967_294,
        ),
    ];

    let table = GeoTable::build(1, &c4, &c6, &a4, &a6);
    assert!(table.has_country());
    assert!(table.has_asn());
    assert_eq!(table.generation(), 1);
    assert_eq!(table.counts(), (c4.len(), c6.len(), a4.len(), a6.len()));

    // IPv4 LPM hierarchy: /32 > /24 > /8 > unknown
    assert_eq!(table.country_v4(Ipv4Addr::new(1, 1, 1, 1)), cc("AU"));
    assert_eq!(table.country_v4(Ipv4Addr::new(1, 1, 1, 2)), cc("GB"));
    assert_eq!(table.country_v4(Ipv4Addr::new(1, 2, 3, 4)), cc("US"));
    assert_eq!(table.country_v4(Ipv4Addr::new(203, 0, 113, 1)), cc("FR"));
    assert_eq!(table.country_v4(Ipv4Addr::new(203, 0, 113, 200)), cc("DE"));
    assert_eq!(table.country_v4(Ipv4Addr::new(198, 51, 100, 1)), cc("NL"));
    assert_eq!(table.country_v4(Ipv4Addr::new(9, 9, 9, 9)), COUNTRY_UNKNOWN);

    // IPv6 LPM
    assert_eq!(
        table.country_v6("2001:db8:abcd::1".parse().unwrap()),
        cc("JP")
    );
    assert_eq!(
        table.country_v6("2001:db8:1234::1".parse().unwrap()),
        cc("KR")
    );
    assert_eq!(table.country_v6("2a03:2880::1".parse().unwrap()), cc("EU"));
    assert_eq!(
        table.country_v6("2606:4700::1".parse().unwrap()),
        COUNTRY_UNKNOWN
    );

    // IPv6 transition range extraction -> delegates to IPv4 trie!
    // ::ffff:1.1.1.1 (IPv4-mapped)
    assert_eq!(
        table.country_v6("::ffff:1.1.1.1".parse().unwrap()),
        cc("AU")
    );
    assert_eq!(table.asn_v6("::ffff:1.1.1.1".parse().unwrap()), 13335);
    // 2002:0101:0101::1 (6to4 embedding 1.1.1.1)
    assert_eq!(
        table.country_v6("2002:0101:0101::1".parse().unwrap()),
        cc("AU")
    );
    assert_eq!(table.asn_v6("2002:0101:0101::1".parse().unwrap()), 13335);
    // 2001:0000:0101:0102::1 (Teredo server IP 1.1.1.2)
    assert_eq!(
        table.country_v6("2001:0000:0101:0102::1".parse().unwrap()),
        cc("GB")
    );
    assert_eq!(
        table.asn_v6("2001:0000:0101:0102::1".parse().unwrap()),
        13335
    );
    // ::1.1.1.1 (::/96 IPv4-compatible)
    assert_eq!(table.country_v6("::1.1.1.1".parse().unwrap()), cc("AU"));
    assert_eq!(table.asn_v6("::1.1.1.1".parse().unwrap()), 13335);

    // Explicit IPv6 prefix on a transition range (e.g. 2002:0101:0101::/48)
    // MUST win over the v4 fallback!
    let mut c6_override = c6.clone();
    c6_override.push((
        "2002:0101:0101::".parse::<Ipv6Addr>().unwrap().octets(),
        48,
        cc("DE"),
    ));
    let t_override = GeoTable::build(2, &c4, &c6_override, &a4, &a6);
    assert_eq!(
        t_override.country_v6("2002:0101:0101::1".parse().unwrap()),
        cc("DE")
    );
    // Non-overridden 6to4 prefix still falls back to v4!
    assert_eq!(
        t_override.country_v6("2002:0101:0102::1".parse().unwrap()),
        cc("GB")
    );

    // Full 32-bit ASN preservation (no bit-31 truncation!)
    assert_eq!(table.asn_v4(Ipv4Addr::new(1, 1, 1, 1)), 13335);
    assert_eq!(table.asn_v4(Ipv4Addr::new(10, 0, 0, 2)), 4_200_000_001);
    assert_eq!(table.asn_v4(Ipv4Addr::new(10, 0, 0, 1)), u32::MAX);
    assert_eq!(table.asn_v6("2001:db8::1".parse().unwrap()), 64500);
    assert_eq!(
        table.asn_v6("2001:db8:1::1".parse().unwrap()),
        4_294_967_294
    );
}

#[test]
fn empty_table_fails_closed_for_both_positive_and_excluded_constraints() {
    let empty = GeoTable::empty();
    assert!(!empty.has_country());
    assert!(!empty.has_asn());
    assert_eq!(empty.country_v4(Ipv4Addr::new(1, 1, 1, 1)), COUNTRY_UNKNOWN);
    assert_eq!(empty.asn_v4(Ipv4Addr::new(1, 1, 1, 1)), ASN_UNKNOWN);

    let us = [cc("US")];
    let cf = [13335u32];
    // Unconstrained always passes
    assert!(country_constraint_matches(&empty, false, false, &[], 0));
    assert!(asn_constraint_matches(&empty, false, false, &[], 0));
    // Constrained against empty DB fails closed in BOTH positive and excluded modes
    assert!(!country_constraint_matches(&empty, true, false, &us, 0));
    assert!(!country_constraint_matches(&empty, true, true, &us, 0));
    assert!(!asn_constraint_matches(&empty, true, false, &cf, 0));
    assert!(!asn_constraint_matches(&empty, true, true, &cf, 0));

    // Even with a loaded DB, a lookup MISS (COUNTRY_UNKNOWN / ASN_UNKNOWN, e.g.
    // RFC1918 or missing IPv6 family) MUST fail closed in BOTH positive and
    // negated (-excluded / -except) modes!
    let loaded = GeoTable::build(
        1,
        &[(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, cc("US"))],
        &[],
        &[(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, 13335)],
        &[],
    );
    assert!(!country_constraint_matches(
        &loaded,
        true,
        false,
        &us,
        COUNTRY_UNKNOWN
    ));
    assert!(!country_constraint_matches(
        &loaded,
        true,
        true,
        &us,
        COUNTRY_UNKNOWN
    ));
    assert!(!asn_constraint_matches(
        &loaded,
        true,
        false,
        &cf,
        ASN_UNKNOWN
    ));
    assert!(!asn_constraint_matches(
        &loaded,
        true,
        true,
        &cf,
        ASN_UNKNOWN
    ));
    // Known non-matching country/ASN DOES match in excluded mode.
    assert!(country_constraint_matches(
        &loaded,
        true,
        true,
        &us,
        cc("DE")
    ));
    assert!(asn_constraint_matches(&loaded, true, true, &cf, 15169));

    // Malformed snapshot entries MUST fail closed rather than silently drop.
    let bad_snap = crate::protocol::GeoIPTableSnapshot {
        generation: 1,
        country_v4: vec![crate::protocol::GeoIPCountryEntrySnapshot {
            prefix: "not-a-cidr".into(),
            country: "US".into(),
        }],
        ..Default::default()
    };
    assert!(GeoTable::try_from_snapshot(&bad_snap).is_err());
}

#[test]
fn lookups_perform_zero_heap_allocations() {
    let c4 = vec![
        (u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, cc("US")),
        (u32::from(Ipv4Addr::new(8, 8, 8, 8)), 32, cc("US")),
    ];
    let c6 = vec![(
        "2001:db8::".parse::<Ipv6Addr>().unwrap().octets(),
        32,
        cc("DE"),
    )];
    let a4 = vec![(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, 13335)];
    let a6 = vec![(
        "2001:db8::".parse::<Ipv6Addr>().unwrap().octets(),
        32,
        64500,
    )];

    let handle = GeoTableHandle::new();
    handle.swap(Arc::new(GeoTable::build(1, &c4, &c6, &a4, &a6)));

    let v4 = Ipv4Addr::new(1, 1, 1, 1);
    let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let ((got_c4, got_c6, got_a4, got_a6), allocs) = crate::test_alloc::count_allocs(|| {
        let g = handle.load();
        (
            g.country_v4(v4),
            g.country_v6(v6),
            g.asn_v4(v4),
            g.asn_v6(v6),
        )
    });
    assert_eq!(allocs, 0, "GeoIP hot-path lookup allocated {allocs} times");
    assert_eq!(got_c4, cc("US"));
    assert_eq!(got_c6, cc("DE"));
    assert_eq!(got_a4, 13335);
    assert_eq!(got_a6, 64500);
}

#[test]
fn concurrent_atomic_swap_never_tears_or_panics() {
    let handle = GeoTableHandle::new();
    let t1 = Arc::new(GeoTable::build(
        1,
        &[(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, cc("US"))],
        &[],
        &[(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, 13335)],
        &[],
    ));
    let t2 = Arc::new(GeoTable::build(
        2,
        &[(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, cc("DE"))],
        &[],
        &[(u32::from(Ipv4Addr::new(1, 1, 1, 0)), 24, 3320)],
        &[],
    ));
    handle.swap(t1.clone());

    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let h = handle.clone();
        let s = stop.clone();
        readers.push(thread::spawn(move || {
            let ip = Ipv4Addr::new(1, 1, 1, 42);
            while !s.load(Ordering::Relaxed) {
                let g = h.load();
                let c = g.country_v4(ip);
                let a = g.asn_v4(ip);
                // Country and ASN MUST come from the same coherent table snapshot.
                assert!(
                    (c == cc("US") && a == 13335) || (c == cc("DE") && a == 3320),
                    "torn GeoIP observation: cc={c:#x} asn={a}"
                );
            }
        }));
    }

    for i in 0..200 {
        handle.swap(if i % 2 == 0 { t2.clone() } else { t1.clone() });
    }
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().expect("reader thread panicked");
    }
}

#[test]
fn lookup_latency_stays_bounded_on_multi_thousand_prefix_table() {
    // Build a realistic 16,384-prefix IPv4 + 4,096-prefix IPv6 table exercising
    // /16, /24, /28, /32 (v4) and /32, /48 (v6) depths.
    let mut c4 = Vec::with_capacity(16384);
    let mut a4 = Vec::with_capacity(16384);
    for i in 0u32..16384 {
        let a = ((i >> 8) & 0x7f) as u8 + 1;
        let b = (i & 0xff) as u8;
        let ip = u32::from(Ipv4Addr::new(a, b, (i & 0xf0) as u8, 0));
        let plen = match i % 4 {
            0 => 16,
            1 => 24,
            2 => 28,
            _ => 32,
        };
        let code = if i % 2 == 0 { cc("US") } else { cc("DE") };
        c4.push((ip, plen, code));
        a4.push((ip, plen, 10000 + i));
    }
    let mut c6 = Vec::with_capacity(4096);
    let mut a6 = Vec::with_capacity(4096);
    for i in 0u32..4096 {
        let mut oct = [0u8; 16];
        oct[0] = 0x20;
        oct[1] = 0x01;
        oct[2] = (((i >> 8) & 0x7f) as u8) | 0x01; // non-zero so never 2001::/32 Teredo
        oct[3] = (i & 0xff) as u8;
        oct[4] = (i & 0x0f) as u8;
        let plen = if i % 2 == 0 { 32 } else { 48 };
        c6.push((oct, plen, cc("JP")));
        a6.push((oct, plen, 20000 + i));
    }

    let table = GeoTable::build(1, &c4, &c6, &a4, &a6);

    let addrs4: Vec<Ipv4Addr> = (0u32..1024)
        .map(|i| {
            Ipv4Addr::new(
                ((i >> 4) & 0x7f) as u8 + 1,
                (i & 0xff) as u8,
                (i & 0xf0) as u8,
                1,
            )
        })
        .collect();
    let addrs6: Vec<Ipv6Addr> = (0u32..1024)
        .map(|i| {
            let mut oct = [0u8; 16];
            oct[0] = 0x20;
            oct[1] = 0x01;
            oct[2] = (((i >> 8) & 0x7f) as u8) | 0x01;
            oct[3] = (i & 0xff) as u8;
            oct[4] = (i & 0x0f) as u8;
            oct[15] = 1;
            Ipv6Addr::from(oct)
        })
        .collect();

    const ITERS: usize = 200_000;
    let t0 = Instant::now();
    let mut sink = 0u64;
    for i in 0..ITERS {
        let ip = black_box(addrs4[i & 1023]);
        sink = sink.wrapping_add(u64::from(table.country_v4(ip)));
    }
    let v4_ns = t0.elapsed().as_nanos() as f64 / ITERS as f64;

    let t1 = Instant::now();
    for i in 0..ITERS {
        let ip = black_box(addrs6[i & 1023]);
        sink = sink.wrapping_add(u64::from(table.country_v6(ip)));
    }
    let v6_ns = t1.elapsed().as_nanos() as f64 / ITERS as f64;
    black_box(sink);

    // Debug builds run ~5-10x slower than release; release microbench pins < 50 ns.
    let limit_ns = if cfg!(debug_assertions) { 500.0 } else { 50.0 };
    assert!(
        v4_ns < limit_ns,
        "IPv4 country lookup avg {v4_ns:.2} ns exceeded {limit_ns} ns"
    );
    assert!(
        v6_ns < limit_ns,
        "IPv6 country lookup avg {v6_ns:.2} ns exceeded {limit_ns} ns"
    );
}
