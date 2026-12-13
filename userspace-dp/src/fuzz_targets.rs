//! Public fuzz entrypoints for `userspace-dp/fuzz` (`cargo-fuzz`) and
//! deterministic seed-corpus replay smoke tests run under regular `cargo test`.

/// Fuzz target 1: Ethernet / VLAN / QinQ / IPv4 / IPv6 / extension headers /
/// TCP / UDP / ICMP / ARP / NDP parsing and screen extraction.
pub fn fuzz_parse_packet(data: &[u8]) {
    crate::afxdp::fuzz_hooks::fuzz_parse_packet(data);
}

/// Fuzz target 2: IPv4 / IPv6 fragment parsing, NAT64 fragment headers,
/// fragment-association keys, and overlap detection.
pub fn fuzz_fragments(data: &[u8]) {
    crate::afxdp::fuzz_hooks::fuzz_fragments(data);
}

/// Fuzz target 3: RFC 5508 embedded ICMPv4/ICMPv6 packet parsing and
/// NAT-reversal / outbound-SNAT rewrite builders.
pub fn fuzz_icmp_embedded(data: &[u8]) {
    crate::afxdp::fuzz_hooks::fuzz_icmp_embedded(data);
}

/// Fuzz target 4: GRE, PPTP enhanced GRE, and WireGuard handshake / cookie /
/// transport-data record framing.
pub fn fuzz_tunnels(data: &[u8]) {
    crate::afxdp::fuzz_hooks::fuzz_tunnels(data);
}

/// Fuzz target 5: Stateless firewall filter evaluation, RFC 1071/1624 checksum
/// helpers, and forwarded-packet NAT rewrite.
pub fn fuzz_filter_nat(data: &[u8]) {
    crate::afxdp::fuzz_hooks::fuzz_filter_nat(data);
}

#[cfg(test)]
mod corpus_smoke {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn corpus_dir(target: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz")
            .join("corpus")
            .join(target)
    }

    /// Replay every seed file in `fuzz/corpus/<target>/`, plus truncated
    /// prefixes and single-byte bit flips of each seed, so regular `cargo test`
    /// catches parser panics or bounds bugs even without nightly libFuzzer.
    fn replay_corpus(target: &str, f: fn(&[u8])) {
        let dir = corpus_dir(target);
        let entries: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("missing fuzz seed corpus dir {}: {e}", dir.display()))
            .filter_map(|res| res.ok().map(|e| e.path()))
            .filter(|p| p.is_file())
            .collect();
        assert!(
            !entries.is_empty(),
            "fuzz seed corpus {} must contain at least one seed",
            dir.display()
        );

        // Edge-case degenerate inputs.
        f(&[]);
        f(&[0]);
        f(&[0xff; 16]);
        f(&[0x00; 96]);

        for path in entries {
            let seed = fs::read(&path)
                .unwrap_or_else(|e| panic!("failed reading seed {}: {e}", path.display()));
            f(&seed);
            // Replay truncated prefixes to stress bounds checks.
            for cut in [1usize, 2, 14, 18, 20, 34, 42, 54, 62, seed.len() / 2] {
                if cut < seed.len() {
                    f(&seed[..cut]);
                }
            }
            // Replay deterministic single-byte mutations across header offsets.
            let mut mutated = seed.clone();
            for i in (0..mutated.len().min(96)).step_by(3) {
                let orig = mutated[i];
                mutated[i] = orig ^ 0xff;
                f(&mutated);
                mutated[i] = orig;
            }
        }
    }

    #[test]
    fn replay_seed_corpus_parse_packet() {
        let _lock = crate::afxdp::fuzz_hooks::ndp_na_counter_lock();
        replay_corpus("fuzz_parse_packet", fuzz_parse_packet);
    }

    #[test]
    fn replay_seed_corpus_fragments() {
        replay_corpus("fuzz_fragments", fuzz_fragments);
    }

    #[test]
    fn replay_seed_corpus_icmp_embedded() {
        let _lock = crate::afxdp::fuzz_hooks::embedded_quote_counter_lock();
        replay_corpus("fuzz_icmp_embedded", fuzz_icmp_embedded);
    }

    /// Regression for #19591 review finding: an IPv4 ICMP error packet whose
    /// outer IPv4 Total Length lies in `1..=27` (especially `1..=8`) must fail
    /// closed (`None`) in both `build_nat_reversed_icmp_error_v4` and
    /// `build_snat_outbound_icmp_error_v4` instead of panicking on `pkt[8]`.
    #[test]
    fn replay_icmp_v4_short_total_len_1_to_27_no_panic() {
        let _lock = crate::afxdp::fuzz_hooks::embedded_quote_counter_lock();
        let seed_path = corpus_dir("fuzz_icmp_embedded").join("icmpv4_frag_needed");
        let base = fs::read(&seed_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", seed_path.display()));
        for ip_total_len in 1u16..=27u16 {
            let mut mutated = base.clone();
            // Byte 0 is selector; bytes 1..15 are Eth; bytes 15..35 are outer IPv4.
            // Outer IPv4 Total Length sits at frame[16..18] => mutated[17..19].
            mutated[17..19].copy_from_slice(&ip_total_len.to_be_bytes());
            fuzz_icmp_embedded(&mutated);
            // Also exercise non-atomic/outbound/DNAT selector flags.
            mutated[0] = 0x29;
            fuzz_icmp_embedded(&mutated);
        }
    }

    #[test]
    fn replay_seed_corpus_tunnels() {
        replay_corpus("fuzz_tunnels", fuzz_tunnels);
    }

    #[test]
    fn replay_seed_corpus_filter_rewrite() {
        replay_corpus("fuzz_filter_nat", fuzz_filter_nat);
    }
}
