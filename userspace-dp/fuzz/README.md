# `userspace-dp` `cargo-fuzz` Suite

Coverage-guided fuzz targets covering `xpf-userspace-dp`'s untrusted-wire packet
parsers, fragment trackers, RFC 5508 embedded-ICMP handlers, tunnel framers,
stateless firewall filter engine, and NAT/checksum rewriters.

## Targets

| Target | Production Code Exercised |
| --- | --- |
| `fuzz_parse_packet` | L2/VLAN/802.1ad/QinQ, IPv4, IPv6 + extension header chains, TCP/UDP/ICMP, ARP, NDP NA, `screen::extract_screen_info` |
| `fuzz_fragments` | IPv4/IPv6 fragment parsing, NAT64 fragment headers, `fragment_assoc` keys, `fragment_overlap` detection |
| `fuzz_icmp_embedded` | RFC 5508 embedded IPv4/IPv6 ICMP error parsing + NAT-reversal & outbound-SNAT builders |
| `fuzz_tunnels` | GRE / PPTP discriminator, outer datagram bounds, WireGuard initiation/response/cookie/data framing |
| `fuzz_filter_nat` | Stateless filter evaluation (`inet`/`inet6`), RFC 1071/1624 checksums, forwarded-frame NAT rewrite |

## Running with `cargo-fuzz` (nightly + AddressSanitizer)

```bash
cd userspace-dp
cargo +nightly fuzz run fuzz_parse_packet -- -max_total_time=60
cargo +nightly fuzz run fuzz_fragments -- -max_total_time=60
cargo +nightly fuzz run fuzz_icmp_embedded -- -max_total_time=60
cargo +nightly fuzz run fuzz_tunnels -- -max_total_time=60
cargo +nightly fuzz run fuzz_filter_nat -- -max_total_time=60
```

## Deterministic CI Corpus Replay (stable `cargo test`)

Regular `cargo test` replays every checked-in seed in `fuzz/corpus/<target>/`
along with truncated prefixes and single-byte header mutations:

```bash
cargo test --manifest-path userspace-dp/Cargo.toml --bin xpf-userspace-dp fuzz_targets::corpus_smoke
```
