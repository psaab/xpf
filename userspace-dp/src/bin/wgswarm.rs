#![deny(
    unused_imports,
    unused_variables,
    unused_mut,
    unused_assignments,
    unused_parens,
    unused_unsafe,
    unused_macros,
    unused_attributes,
    unused_doc_comments,
    unused_must_use,
    unreachable_patterns,
    duplicate_macro_attributes
)]

//! `wgswarm` (#19592) — multi-peer WireGuard fleet load & parity harness.
//!
//! Exercises xpf's production WireGuard fast-path crypto (`wg/crypto.rs`),
//! lock-free `ArcSwap` session demux, batched atomic nonce reservation,
//! 131,008-counter RFC 6479 replay window, and multi-worker nonce-interleave
//! verification across N concurrent WireGuard peers (16–64+).
//!
//! Subcommands:
//!   - `wgswarm keys [--peers N]`
//!       Generate 1 DUT + N peer X25519 keypairs as JSON (hex-encoded).
//!   - `wgswarm bench [--peers N] [--workers W] [--packets-per-peer P]
//!       [--payload-bytes B] [--batch K] [--reorder-depth D] [--json]`
//!       Complete real Noise IKpsk2 handshakes for all N peers, drive
//!       multi-worker batched encrypt + lock-free demux + replay-window
//!       decrypt, verify zero duplicate nonces & zero false replay drops,
//!       and report aggregate Gbps/Mpps + per-peer throughput spread.

#[path = "../afxdp/wg/crypto.rs"]
mod crypto;

use arc_swap::ArcSwap;
use curve25519_dalek::MontgomeryPoint;
use rustc_hash::FxHashMap;
use serde::Serialize;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, OnceLock};
use std::thread;
use std::time::Instant;

const WG_NOISE_PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_PROTOCOL_ID_BYTES: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_DATA_HEADER_LEN: usize = 16;
const WG_TYPE_DATA: u8 = 4;
const RING_BLOCKS: usize = 2048;
const BLOCK_BITS: u64 = 64;
const BLOCK_BIT_LOG: u64 = 6;
const BLOCK_MASK: usize = RING_BLOCKS - 1;
const BIT_MASK: u64 = BLOCK_BITS - 1;
const REPLAY_WINDOW: u64 = (RING_BLOCKS as u64 - 1) * BLOCK_BITS; // 131_008
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);

struct ReplayFilter {
    counter: u64,
    backtrack: Box<[u64; RING_BLOCKS]>,
}

impl Default for ReplayFilter {
    fn default() -> Self {
        let backtrack: Box<[u64; RING_BLOCKS]> = vec![0u64; RING_BLOCKS]
            .into_boxed_slice()
            .try_into()
            .expect("RING_BLOCKS len");
        Self {
            counter: 0,
            backtrack,
        }
    }
}

impl ReplayFilter {
    #[inline]
    fn check_and_update(&mut self, c: u64) -> Result<(), bool> {
        let index_block = (c >> BLOCK_BIT_LOG) as usize;
        if c > self.counter {
            let current = (self.counter >> BLOCK_BIT_LOG) as usize;
            let diff = (index_block - current).min(RING_BLOCKS);
            for i in (current + 1)..=(current + diff) {
                self.backtrack[i & BLOCK_MASK] = 0;
            }
            self.counter = c;
        } else if self.counter - c > REPLAY_WINDOW {
            return Err(true); // out of window
        }
        let block = index_block & BLOCK_MASK;
        let mask = 1u64 << (c & BIT_MASK);
        if self.backtrack[block] & mask != 0 {
            Err(false) // duplicate
        } else {
            self.backtrack[block] |= mask;
            Ok(())
        }
    }
}

#[repr(align(64))]
struct AlignedAtomicU64(AtomicU64);

struct SwarmSession {
    aead: crypto::DirectAeadPair,
    peer_id: usize,
    peer_index: u32,
    tx_counter: AlignedAtomicU64,
    highest_rx: AlignedAtomicU64,
    replay: Mutex<ReplayFilter>,
    rx_packets: AlignedAtomicU64,
    rx_bytes: AlignedAtomicU64,
    completion_ns: AlignedAtomicU64,
    replay_drops: AtomicU64,
    crypto_drops: AtomicU64,
}

impl SwarmSession {
    #[inline]
    fn reserve_batch(&self, n: u64) -> Option<u64> {
        let start = self.tx_counter.0.fetch_add(n, Ordering::Relaxed);
        if start < REJECT_AFTER_MESSAGES && n <= REJECT_AFTER_MESSAGES - start {
            Some(start)
        } else {
            None
        }
    }
}

#[derive(Serialize)]
struct KeyPairJson {
    private_hex: String,
    public_hex: String,
}

#[derive(Serialize)]
struct KeyFileJson {
    dut: KeyPairJson,
    peers: Vec<KeyPairJson>,
}

#[derive(Serialize)]
struct PeerStatsJson {
    peer_id: usize,
    rx_packets: u64,
    rx_bytes: u64,
    elapsed_secs: f64,
    gbps: f64,
    replay_drops: u64,
    crypto_drops: u64,
}

#[derive(Serialize)]
struct SwarmReportJson {
    peers: usize,
    workers: usize,
    payload_bytes: usize,
    batch_size: usize,
    requested_reorder_depth: usize,
    reorder_depth: usize,
    replay_window: u64,
    elapsed_secs: f64,
    expected_packets_per_peer: u64,
    expected_total_packets: u64,
    expected_total_bytes: u64,
    total_packets: u64,
    total_bytes: u64,
    aggregate_mpps: f64,
    aggregate_gbps: f64,
    min_peer_gbps: f64,
    max_peer_gbps: f64,
    peer_spread_ratio: f64,
    total_replay_drops: u64,
    total_crypto_drops: u64,
    total_demux_misses: u64,
    nonce_interleave_max_displacement: u64,
    nonce_interleave_duplicates: u64,
    nonce_interleave_out_of_window: u64,
    per_peer: Vec<PeerStatsJson>,
}

fn gen_keypair() -> ([u8; 32], [u8; 32]) {
    let mut priv_key = [0u8; 32];
    getrandom::getrandom(&mut priv_key).expect("OS CSPRNG");
    priv_key[0] &= 248;
    priv_key[31] &= 127;
    priv_key[31] |= 64;
    let pub_key = MontgomeryPoint::mul_base_clamped(priv_key).to_bytes();
    (priv_key, pub_key)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Complete a real Noise IKpsk2 handshake using `crypto::wg_snow_builder` and
/// return `(init_send, init_recv)` (the DUT's `(recv, send)`).
fn handshake_pair(
    init_priv: &[u8; 32],
    resp_priv: &[u8; 32],
    resp_pub: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let zero_psk = [0u8; 32];
    let mut init = crypto::wg_snow_builder(WG_NOISE_PATTERN)
        .expect("pattern")
        .prologue(WG_PROTOCOL_ID_BYTES)
        .expect("prologue")
        .local_private_key(init_priv)
        .expect("local key")
        .remote_public_key(resp_pub)
        .expect("remote key")
        .psk(2, &zero_psk)
        .expect("psk")
        .build_initiator()
        .expect("init");
    let mut resp = crypto::wg_snow_builder(WG_NOISE_PATTERN)
        .expect("pattern")
        .prologue(WG_PROTOCOL_ID_BYTES)
        .expect("prologue")
        .local_private_key(resp_priv)
        .expect("local key")
        .psk(2, &zero_psk)
        .expect("psk")
        .build_responder()
        .expect("resp");

    let mut m1 = [0u8; 256];
    let mut m2 = [0u8; 256];
    let mut sink = [0u8; 64];
    let n1 = init.write_message(&[0u8; 12], &mut m1).expect("msg1");
    resp.read_message(&m1[..n1], &mut sink).expect("read msg1");
    let n2 = resp.write_message(&[], &mut m2).expect("msg2");
    init.read_message(&m2[..n2], &mut sink).expect("read msg2");
    assert!(init.is_handshake_finished() && resp.is_handshake_finished());
    let (c1, c2) = init.dangerously_get_raw_split();
    let (r1, r2) = resp.dangerously_get_raw_split();
    assert_eq!(c1, r1);
    assert_eq!(c2, r2);
    (c1, c2)
}

#[inline]
fn pad_to_16(n: usize) -> usize {
    (n + 15) & !15
}

fn cmd_keys(args: &[String]) -> Result<(), String> {
    let mut peers = 32usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--peers" | "-n" => {
                i += 1;
                peers = args
                    .get(i)
                    .ok_or("--peers requires a value")?
                    .parse()
                    .map_err(|e| format!("invalid --peers: {e}"))?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let (dut_priv, dut_pub) = gen_keypair();
    let mut peer_list = Vec::with_capacity(peers);
    for _ in 0..peers {
        let (sk, pk) = gen_keypair();
        peer_list.push(KeyPairJson {
            private_hex: to_hex(&sk),
            public_hex: to_hex(&pk),
        });
    }
    let out = KeyFileJson {
        dut: KeyPairJson {
            private_hex: to_hex(&dut_priv),
            public_hex: to_hex(&dut_pub),
        },
        peers: peer_list,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[derive(Clone, Copy)]
struct BenchConfig {
    num_peers: usize,
    num_workers: usize,
    packets_per_peer: u64,
    payload_bytes: usize,
    batch_size: usize,
    reorder_depth: usize,
}

#[cfg(test)]
#[derive(Clone, Default)]
struct BenchHooks {
    worker_init_delay: Option<std::time::Duration>,
    coordinator_pre_t0_delay: Option<std::time::Duration>,
    coordinator_post_release_delay: Option<std::time::Duration>,
    worker_batch_delay: Option<Arc<dyn Fn(usize) -> std::time::Duration + Send + Sync>>,
    /// #20869 test seam: shorten peer 0's final partial batch by 1 packet while
    /// leaving drop counters untouched.
    shorten_peer0_final_batch: bool,
    /// #20869 test seam: corrupt one packet's demux receiver index so demux
    /// misses once while replay/crypto drop counters remain zero.
    inject_demux_miss_once: bool,
}

#[cfg(not(test))]
#[derive(Clone, Copy, Default)]
struct BenchHooks;

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let mut num_peers = 16usize;
    let mut num_workers = 4usize;
    let mut packets_per_peer = 50_000u64;
    let mut payload_bytes = 1280usize;
    let mut batch_size = 64usize;
    let mut reorder_depth = 16_384usize;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--peers" | "-n" => {
                i += 1;
                num_peers = args
                    .get(i)
                    .ok_or("--peers requires a value")?
                    .parse()
                    .map_err(|e| format!("invalid --peers: {e}"))?;
            }
            "--workers" | "-w" => {
                i += 1;
                num_workers = args
                    .get(i)
                    .ok_or("--workers requires a value")?
                    .parse()
                    .map_err(|e| format!("invalid --workers: {e}"))?;
            }
            "--packets-per-peer" | "-p" => {
                i += 1;
                packets_per_peer = args
                    .get(i)
                    .ok_or("--packets-per-peer requires a value")?
                    .parse()
                    .map_err(|e| format!("invalid --packets-per-peer: {e}"))?;
            }
            "--payload-bytes" | "-s" => {
                i += 1;
                payload_bytes = args
                    .get(i)
                    .ok_or("--payload-bytes requires a value")?
                    .parse()
                    .map_err(|e| format!("invalid --payload-bytes: {e}"))?;
            }
            "--batch" | "-b" => {
                i += 1;
                batch_size = args
                    .get(i)
                    .ok_or("--batch requires a value")?
                    .parse()
                    .map_err(|e| format!("invalid --batch: {e}"))?;
            }
            "--reorder-depth" | "-r" => {
                i += 1;
                reorder_depth = args
                    .get(i)
                    .ok_or("--reorder-depth requires a value")?
                    .parse()
                    .map_err(|e| format!("invalid --reorder-depth: {e}"))?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let cfg = BenchConfig {
        num_peers,
        num_workers,
        packets_per_peer,
        payload_bytes,
        batch_size,
        reorder_depth,
    };
    let report = run_bench(cfg, &BenchHooks::default())?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "wgswarm: peers={} workers={} payload={}B batch={} elapsed={:.3}s",
            report.peers,
            report.workers,
            report.payload_bytes,
            report.batch_size,
            report.elapsed_secs
        );
        println!(
            "  aggregate: {:.2} Gbps (enc+dec), {:.3} Mpps ({} packets)",
            report.aggregate_gbps, report.aggregate_mpps, report.total_packets
        );
        println!(
            "  per-peer spread: min={:.2} Gbps max={:.2} Gbps ratio={:.4}x",
            report.min_peer_gbps, report.max_peer_gbps, report.peer_spread_ratio
        );
        println!(
            "  drops: replay={} crypto={} demux_miss={} | nonce-interleave(depth={}): max_disp={} dups={} oow={}",
            report.total_replay_drops,
            report.total_crypto_drops,
            report.total_demux_misses,
            report.reorder_depth,
            report.nonce_interleave_max_displacement,
            report.nonce_interleave_duplicates,
            report.nonce_interleave_out_of_window
        );
    }

    validate_report_integrity(&report)
}

/// #20869: verify both zero error/demux-miss counters AND exact packet/byte
/// completeness against the configured workload (globally and per peer).
fn validate_report_integrity(report: &SwarmReportJson) -> Result<(), String> {
    if report.total_replay_drops != 0
        || report.total_crypto_drops != 0
        || report.total_demux_misses != 0
        || report.nonce_interleave_duplicates != 0
        || report.nonce_interleave_out_of_window != 0
    {
        return Err(format!(
            "wgswarm integrity failure: replay_drops={} crypto_drops={} demux_misses={} dup_nonces={} oow_nonces={}",
            report.total_replay_drops,
            report.total_crypto_drops,
            report.total_demux_misses,
            report.nonce_interleave_duplicates,
            report.nonce_interleave_out_of_window
        ));
    }
    if report.total_packets != report.expected_total_packets
        || report.total_bytes != report.expected_total_bytes
    {
        return Err(format!(
            "wgswarm completeness failure: got {}/{} packets, {}/{} bytes",
            report.total_packets,
            report.expected_total_packets,
            report.total_bytes,
            report.expected_total_bytes
        ));
    }
    if report.per_peer.len() != report.peers {
        return Err(format!(
            "wgswarm completeness failure: expected {} peers, got {}",
            report.peers,
            report.per_peer.len()
        ));
    }
    let expected_peer_bytes = report
        .expected_packets_per_peer
        .saturating_mul(report.payload_bytes as u64);
    for peer in &report.per_peer {
        if peer.rx_packets != report.expected_packets_per_peer
            || peer.rx_bytes != expected_peer_bytes
        {
            return Err(format!(
                "wgswarm peer {} completeness failure: got {}/{} packets, {}/{} bytes",
                peer.peer_id,
                peer.rx_packets,
                report.expected_packets_per_peer,
                peer.rx_bytes,
                expected_peer_bytes
            ));
        }
    }
    Ok(())
}

fn run_bench(cfg: BenchConfig, hooks: &BenchHooks) -> Result<SwarmReportJson, String> {
    let BenchConfig {
        num_peers,
        num_workers,
        packets_per_peer,
        payload_bytes,
        batch_size,
        reorder_depth,
    } = cfg;
    #[cfg(not(test))]
    let _ = hooks;
    if num_peers == 0 || num_workers == 0 || batch_size == 0 || packets_per_peer == 0 {
        return Err("peers, workers, batch, and packets-per-peer must be > 0".to_string());
    }
    if payload_bytes < 4 {
        return Err("payload-bytes must be >= 4 (minimum IPv4 header prefix)".to_string());
    }

    // 1. Real Noise IKpsk2 handshake for every peer -> populate lock-free ArcSwap demux map.
    let (dut_priv, dut_pub) = gen_keypair();
    let mut demux_map: FxHashMap<u32, Arc<SwarmSession>> = FxHashMap::default();
    let mut tx_sessions: Vec<Arc<SwarmSession>> = Vec::with_capacity(num_peers);
    let mut rx_sessions: Vec<Arc<SwarmSession>> = Vec::with_capacity(num_peers);
    for p in 0..num_peers {
        let (peer_priv, _peer_pub) = gen_keypair();
        let (c1, c2) = handshake_pair(&peer_priv, &dut_priv, &dut_pub);
        let dut_idx = 0x1000_0000u32 + p as u32;
        let peer_idx = 0x2000_0000u32 + p as u32;
        let tx = Arc::new(SwarmSession {
            aead: crypto::DirectAeadPair::new(&c1, &c2),
            peer_id: p,
            peer_index: dut_idx,
            tx_counter: AlignedAtomicU64(AtomicU64::new(0)),
            highest_rx: AlignedAtomicU64(AtomicU64::new(0)),
            replay: Mutex::new(ReplayFilter::default()),
            rx_packets: AlignedAtomicU64(AtomicU64::new(0)),
            rx_bytes: AlignedAtomicU64(AtomicU64::new(0)),
            completion_ns: AlignedAtomicU64(AtomicU64::new(0)),
            replay_drops: AtomicU64::new(0),
            crypto_drops: AtomicU64::new(0),
        });
        let rx = Arc::new(SwarmSession {
            aead: crypto::DirectAeadPair::new(&c2, &c1),
            peer_id: p,
            peer_index: peer_idx,
            tx_counter: AlignedAtomicU64(AtomicU64::new(0)),
            highest_rx: AlignedAtomicU64(AtomicU64::new(0)),
            replay: Mutex::new(ReplayFilter::default()),
            rx_packets: AlignedAtomicU64(AtomicU64::new(0)),
            rx_bytes: AlignedAtomicU64(AtomicU64::new(0)),
            completion_ns: AlignedAtomicU64(AtomicU64::new(0)),
            replay_drops: AtomicU64::new(0),
            crypto_drops: AtomicU64::new(0),
        });
        demux_map.insert(dut_idx, rx.clone());
        tx_sessions.push(tx);
        rx_sessions.push(rx);
    }
    let demux = Arc::new(ArcSwap::from_pointee(demux_map));
    let tx_sessions = Arc::new(tx_sessions);

    // 2. Nonce-interleave verification: verify concurrent batched nonce
    //    reservation across `num_workers` plus simulated reorder up to
    //    `reorder_depth` (clamped to REPLAY_WINDOW = 131,008) produces ZERO
    //    duplicates and ZERO out-of-window drops.
    let interleave = verify_nonce_interleave(num_workers, batch_size, reorder_depth);

    // 3. Multi-peer fleet benchmark: workers round-robin across all peers in
    //    batches so every peer gets balanced service, testing lock-free demux,
    //    batched nonce reservation, SIMD ChaCha20-Poly1305 encap+decap, and
    //    131,008-counter replay validation.
    let padded_len = pad_to_16(payload_bytes);
    let wire_len = WG_DATA_HEADER_LEN + padded_len + crypto::AEAD_TAG_LEN;
    let total_batches_per_peer = (packets_per_peer as usize).div_ceil(batch_size);
    let peer_next_batch: Arc<Vec<AtomicU64>> =
        Arc::new((0..num_peers).map(|_| AtomicU64::new(0)).collect());
    let total_demux_misses = Arc::new(AtomicU64::new(0));
    #[cfg(test)]
    let injected_demux_miss = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // #19780: separate worker-ready and worker-release gates so thread creation
    // and arena allocation stay outside the timed interval while `t0` is
    // strictly ordered BEFORE any worker is released to process packets.
    let ready_barrier = Arc::new(Barrier::new(num_workers + 1));
    let release_barrier = Arc::new(Barrier::new(num_workers + 1));
    let start_instant: Arc<OnceLock<Instant>> = Arc::new(OnceLock::new());
    let mut handles = Vec::with_capacity(num_workers);
    for w in 0..num_workers {
        let demux = demux.clone();
        let tx_sessions = tx_sessions.clone();
        let peer_next_batch = peer_next_batch.clone();
        let total_demux_misses = total_demux_misses.clone();
        #[cfg(test)]
        let injected_demux_miss = injected_demux_miss.clone();
        let ready_barrier = ready_barrier.clone();
        let release_barrier = release_barrier.clone();
        let start_instant = start_instant.clone();
        #[cfg(test)]
        let worker_hooks = hooks.clone();
        handles.push(thread::spawn(move || {
            let mut plain_src = vec![0x45u8; payload_bytes];
            plain_src[0] = 0x45;
            plain_src[2..4].copy_from_slice(&(payload_bytes as u16).to_be_bytes());
            let mut arena = vec![0u8; wire_len * batch_size];
            #[cfg(test)]
            if let Some(d) = worker_hooks.worker_init_delay {
                thread::sleep(d);
            }
            ready_barrier.wait();
            release_barrier.wait();
            let t0 = *start_instant
                .get()
                .expect("coordinator must record t0 before releasing workers");
            let started_at = Instant::now();
            assert!(
                started_at.checked_duration_since(t0).is_some(),
                "worker released before benchmark start timestamp t0"
            );

            let mut cursor = w % num_peers;
            loop {
                let mut did_work = false;
                for step in 0..num_peers {
                    let p = (cursor + step) % num_peers;
                    let b_idx = peer_next_batch[p].fetch_add(1, Ordering::Relaxed);
                    if b_idx >= total_batches_per_peer as u64 {
                        continue;
                    }
                    did_work = true;
                    cursor = (p + 1) % num_peers;

                    #[cfg(test)]
                    if let Some(ref delay_fn) = worker_hooks.worker_batch_delay {
                        let d = delay_fn(p);
                        if !d.is_zero() {
                            thread::sleep(d);
                        }
                    }

                    let tx = &tx_sessions[p];
                    let rem = packets_per_peer.saturating_sub(b_idx * batch_size as u64);
                    #[allow(unused_mut)]
                    let mut n = rem.min(batch_size as u64) as usize;
                    #[cfg(test)]
                    if worker_hooks.shorten_peer0_final_batch
                        && p == 0
                        && b_idx as usize + 1 == total_batches_per_peer
                        && n > 0
                    {
                        n -= 1;
                    }
                    let base = tx.reserve_batch(n as u64).expect("nonce space");

                    // Batched encrypt (single-copy SIMD seal into arena).
                    for k in 0..n {
                        let rec = &mut arena[k * wire_len..(k + 1) * wire_len];
                        rec[0] = WG_TYPE_DATA;
                        rec[1..4].fill(0);
                        rec[4..8].copy_from_slice(&tx.peer_index.to_le_bytes());
                        let counter = base + k as u64;
                        rec[8..16].copy_from_slice(&counter.to_le_bytes());
                        let payload = &mut rec[WG_DATA_HEADER_LEN..];
                        payload[..payload_bytes].copy_from_slice(&plain_src);
                        payload[payload_bytes..padded_len].fill(0);
                        tx.aead
                            .seal_in_place_with_tag(counter, payload, padded_len)
                            .expect("seal");
                    }

                    // Lock-free ArcSwap demux + zero-copy in-place decrypt +
                    // lock-free atomic precheck + single post-AEAD replay lock.
                    let table = demux.load();
                    for k in 0..n {
                        let rec = &mut arena[k * wire_len..(k + 1) * wire_len];
                        #[allow(unused_mut)]
                        let mut recv_idx =
                            u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
                        #[cfg(test)]
                        if worker_hooks.inject_demux_miss_once
                            && p == 0
                            && k == 0
                            && !injected_demux_miss.swap(true, Ordering::AcqRel)
                        {
                            recv_idx = 0xffff_ffff;
                        }
                        let counter = u64::from_le_bytes([
                            rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14], rec[15],
                        ]);
                        let Some(rx) = table.get(&recv_idx) else {
                            total_demux_misses.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        if rx
                            .highest_rx
                            .0
                            .load(Ordering::Relaxed)
                            .saturating_sub(counter)
                            > REPLAY_WINDOW
                        {
                            rx.replay_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if rx
                            .aead
                            .open_in_place(counter, &mut rec[WG_DATA_HEADER_LEN..])
                            .is_err()
                        {
                            rx.crypto_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let accepted = {
                            let mut rf = rx.replay.lock().unwrap_or_else(|e| e.into_inner());
                            let res = rf.check_and_update(counter);
                            if res.is_ok() && rf.counter > rx.highest_rx.0.load(Ordering::Relaxed) {
                                rx.highest_rx.0.store(rf.counter, Ordering::Relaxed);
                            }
                            res.is_ok()
                        };
                        if !accepted {
                            rx.replay_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        rx.rx_packets.0.fetch_add(1, Ordering::Relaxed);
                        rx.rx_bytes
                            .0
                            .fetch_add(payload_bytes as u64, Ordering::Relaxed);
                    }
                    // #19779: record this peer's latest batch completion time
                    // relative to `t0` so per-peer throughput reflects actual
                    // per-peer service completion instead of a common constant.
                    if let Some(rx) = table.get(&tx.peer_index) {
                        let done_ns = t0.elapsed().as_nanos().min(u64::MAX as u128).max(1) as u64;
                        rx.completion_ns.0.fetch_max(done_ns, Ordering::Release);
                    }
                    break;
                }
                if !did_work {
                    break;
                }
            }
        }));
    }

    ready_barrier.wait();
    #[cfg(test)]
    if let Some(d) = hooks.coordinator_pre_t0_delay {
        thread::sleep(d);
    }
    let t0 = Instant::now();
    start_instant
        .set(t0)
        .expect("start_instant initialized once");
    release_barrier.wait();
    #[cfg(test)]
    if let Some(d) = hooks.coordinator_post_release_delay {
        thread::sleep(d);
    }
    for h in handles {
        h.join().map_err(|_| "worker thread panicked".to_string())?;
    }
    let elapsed_secs = t0.elapsed().as_secs_f64().max(1e-9);

    let mut per_peer = Vec::with_capacity(num_peers);
    let mut total_packets = 0u64;
    let mut total_bytes = 0u64;
    let mut total_replay_drops = 0u64;
    let mut total_crypto_drops = 0u64;
    let mut min_gbps = f64::INFINITY;
    let mut max_gbps = 0.0f64;

    for rx in &rx_sessions {
        let pkts = rx.rx_packets.0.load(Ordering::Relaxed);
        let bytes = rx.rx_bytes.0.load(Ordering::Relaxed);
        let rdrops = rx.replay_drops.load(Ordering::Relaxed);
        let cdrops = rx.crypto_drops.load(Ordering::Relaxed);
        let completed_ns = rx.completion_ns.0.load(Ordering::Acquire);
        let peer_elapsed_secs = if completed_ns > 0 {
            (completed_ns as f64 / 1e9).min(elapsed_secs).max(1e-9)
        } else {
            elapsed_secs
        };
        // Full encap+decap duplex throughput = 2 * payload bytes per round-trip packet,
        // measured over each peer's own completion interval from `t0` (#19779).
        let gbps = (bytes as f64 * 8.0 * 2.0) / peer_elapsed_secs / 1e9;
        min_gbps = min_gbps.min(gbps);
        max_gbps = max_gbps.max(gbps);
        total_packets += pkts;
        total_bytes += bytes;
        total_replay_drops += rdrops;
        total_crypto_drops += cdrops;
        per_peer.push(PeerStatsJson {
            peer_id: rx.peer_id,
            rx_packets: pkts,
            rx_bytes: bytes,
            elapsed_secs: peer_elapsed_secs,
            gbps,
            replay_drops: rdrops,
            crypto_drops: cdrops,
        });
    }

    let aggregate_mpps = (total_packets as f64) / elapsed_secs / 1e6;
    let aggregate_gbps = (total_bytes as f64 * 8.0 * 2.0) / elapsed_secs / 1e9;
    let spread = if min_gbps > 0.0 {
        max_gbps / min_gbps
    } else {
        f64::INFINITY
    };

    let expected_total_packets = packets_per_peer.saturating_mul(num_peers as u64);
    let expected_total_bytes = expected_total_packets.saturating_mul(payload_bytes as u64);
    let demux_misses = total_demux_misses.load(Ordering::Relaxed);

    Ok(SwarmReportJson {
        peers: num_peers,
        workers: num_workers,
        payload_bytes,
        batch_size,
        requested_reorder_depth: reorder_depth,
        reorder_depth: interleave.effective_depth,
        replay_window: REPLAY_WINDOW,
        elapsed_secs,
        expected_packets_per_peer: packets_per_peer,
        expected_total_packets,
        expected_total_bytes,
        total_packets,
        total_bytes,
        aggregate_mpps,
        aggregate_gbps,
        min_peer_gbps: min_gbps,
        max_peer_gbps: max_gbps,
        peer_spread_ratio: spread,
        total_replay_drops,
        total_crypto_drops,
        total_demux_misses: demux_misses,
        nonce_interleave_max_displacement: interleave.max_displacement,
        nonce_interleave_duplicates: interleave.duplicates,
        nonce_interleave_out_of_window: interleave.out_of_window,
        per_peer,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NonceInterleaveResult {
    effective_depth: usize,
    max_displacement: u64,
    duplicates: u64,
    out_of_window: u64,
}

/// Verify concurrent multi-worker batched nonce reservation + controlled
/// reorder arrival against the 131,008-counter RFC 6479 replay filter.
///
/// Establishes a deterministic ascending baseline after concurrent reservation
/// (preserving any duplicate counters for independent detection), then applies
/// chunk reversal bounded strictly by `effective_depth <= REPLAY_WINDOW` so
/// worker thread scheduling order cannot inflate displacement beyond the
/// requested depth (#19781).
fn verify_nonce_interleave(
    workers: usize,
    batch: usize,
    reorder_depth: usize,
) -> NonceInterleaveResult {
    let clamped_depth = reorder_depth.min(REPLAY_WINDOW as usize);
    let counter = Arc::new(AtomicU64::new(0));
    let min_counters = clamped_depth.saturating_add(1);
    let batches_per_worker = min_counters.div_ceil((workers * batch).max(1)).max(4);
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let counter = counter.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut mine = Vec::with_capacity(batches_per_worker * batch);
            for _ in 0..batches_per_worker {
                let start = counter.fetch_add(batch as u64, Ordering::Relaxed);
                for k in 0..batch as u64 {
                    mine.push(start + k);
                }
            }
            mine
        }));
    }
    let arrivals: Vec<u64> = handles
        .into_iter()
        .flat_map(|h| h.join().expect("nonce worker"))
        .collect();

    verify_reserved_and_reorder(arrivals, reorder_depth)
}

/// Sort concurrently reserved counters into a deterministic baseline order
/// (retaining any duplicate values), apply a controlled chunk-reversal
/// permutation bounded strictly by `effective_depth`, and verify against the
/// RFC 6479 replay filter (#19781).
fn verify_reserved_and_reorder(
    mut arrivals: Vec<u64>,
    reorder_depth: usize,
) -> NonceInterleaveResult {
    arrivals.sort_unstable();
    let effective_depth = reorder_depth
        .min(REPLAY_WINDOW as usize)
        .min(arrivals.len().saturating_sub(1));

    // Reversing contiguous chunks of `effective_depth + 1` counters produces
    // an exact maximum displacement of `effective_depth` (0 when depth == 0).
    if effective_depth > 0 {
        let stride = effective_depth + 1;
        for chunk in arrivals.chunks_mut(stride) {
            chunk.reverse();
        }
    }

    let mut filter = ReplayFilter::default();
    let mut top = 0u64;
    let mut max_disp = 0u64;
    let mut dups = 0u64;
    let mut oow = 0u64;
    for (idx, &c) in arrivals.iter().enumerate() {
        if idx == 0 || c > top {
            top = c;
        } else {
            max_disp = max_disp.max(top - c);
        }
        match filter.check_and_update(c) {
            Ok(()) => {}
            Err(true) => oow += 1,
            Err(false) => dups += 1,
        }
    }
    NonceInterleaveResult {
        effective_depth,
        max_displacement: max_disp,
        duplicates: dups,
        out_of_window: oow,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("keys") => cmd_keys(&args[1..]),
        Some("bench") => cmd_bench(&args[1..]),
        Some("-h" | "--help" | "help") | None => {
            eprintln!(
                "wgswarm: multi-peer WireGuard fast-path fleet harness (#19592)\n\
                 \n  wgswarm keys [--peers N]\n  wgswarm bench [--peers N] [--workers W] [--packets-per-peer P] [--payload-bytes B] [--batch K] [--reorder-depth D] [--json]"
            );
            return ExitCode::SUCCESS;
        }
        Some(other) => Err(format!("unknown subcommand: {other}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wgswarm: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wgswarm_nonce_interleave_deep_reorder_passes_131k_window() {
        let res = verify_nonce_interleave(4, 64, 32_768);
        assert_eq!(
            res.duplicates, 0,
            "no duplicate nonces may ever be reserved"
        );
        assert_eq!(
            res.out_of_window, 0,
            "deep reorder inside 131,008 window must not drop out-of-window"
        );
        assert_eq!(res.effective_depth, 32_768);
        assert_eq!(
            res.max_displacement, 32_768,
            "controlled reorder must hit requested depth exactly without overshoot"
        );
        assert!(res.max_displacement <= REPLAY_WINDOW);

        // Oversized reorder_depth (> 131,008) clamps cleanly to REPLAY_WINDOW
        // and reports effective_depth == REPLAY_WINDOW.
        let res2 = verify_nonce_interleave(4, 64, 250_000);
        assert_eq!(
            res2.duplicates, 0,
            "clamped oversized reorder_depth must report zero duplicates"
        );
        assert_eq!(
            res2.out_of_window, 0,
            "clamped oversized reorder_depth must stay within 131,008 window"
        );
        assert_eq!(res2.effective_depth, REPLAY_WINDOW as usize);
        assert_eq!(res2.max_displacement, REPLAY_WINDOW);
    }

    #[test]
    fn wgswarm_reorder_fixture_bounds_displacement_under_reversed_workers_19781() {
        // Reversed worker reservation order: worker 1 reserved 0..256 first,
        // worker 0 reserved 256..512 second; concatenating in handle order
        // gives [256..512, 0..256] (uncontrolled displacement = 511).
        let mut reversed_workers: Vec<u64> = (256..512).collect();
        reversed_workers.extend(0..256);

        // Depth 0 must yield zero displacement even when workers reserved in reverse.
        let zero = verify_reserved_and_reorder(reversed_workers.clone(), 0);
        assert_eq!(zero.effective_depth, 0);
        assert_eq!(
            zero.max_displacement, 0,
            "depth 0 must produce zero displacement regardless of worker order"
        );
        assert_eq!(zero.duplicates, 0);
        assert_eq!(zero.out_of_window, 0);

        // Small nonzero depth must obey the requested bound (32, not 511).
        let small = verify_reserved_and_reorder(reversed_workers, 32);
        assert_eq!(small.effective_depth, 32);
        assert_eq!(
            small.max_displacement, 32,
            "depth 32 must produce exact bounded displacement 32"
        );
        assert_eq!(small.duplicates, 0);
        assert_eq!(small.out_of_window, 0);

        // Concurrent multi-worker run at depth 0 must also yield zero displacement.
        let live_zero = verify_nonce_interleave(4, 64, 0);
        assert_eq!(live_zero.effective_depth, 0);
        assert_eq!(live_zero.max_displacement, 0);
        assert_eq!(live_zero.duplicates, 0);
        assert_eq!(live_zero.out_of_window, 0);

        // Duplicate detection remains independent of sorting/permutation.
        let with_dup = vec![3, 1, 2, 1, 0];
        let dup_res = verify_reserved_and_reorder(with_dup, 0);
        assert_eq!(
            dup_res.duplicates, 1,
            "duplicate reserved counter must be flagged"
        );
        assert_eq!(dup_res.out_of_window, 0);

        // Report records effective (clamped) reorder_depth alongside requested depth.
        let cfg = BenchConfig {
            num_peers: 1,
            num_workers: 2,
            packets_per_peer: 64,
            payload_bytes: 128,
            batch_size: 64,
            reorder_depth: 250_000,
        };
        let report = run_bench(cfg, &BenchHooks::default()).expect("clamped bench succeeds");
        assert_eq!(report.requested_reorder_depth, 250_000);
        assert_eq!(report.reorder_depth, REPLAY_WINDOW as usize);
        assert_eq!(report.nonce_interleave_max_displacement, REPLAY_WINDOW);
    }

    #[test]
    fn wgswarm_handshake_pair_roundtrips_direct_aead() {
        let (ipriv, _ipub) = gen_keypair();
        let (rpriv, rpub) = gen_keypair();
        let (c1, c2) = handshake_pair(&ipriv, &rpriv, &rpub);
        let init_aead = crypto::DirectAeadPair::new(&c1, &c2);
        let resp_aead = crypto::DirectAeadPair::new(&c2, &c1);
        let mut buf = [0u8; 64 + crypto::AEAD_TAG_LEN];
        buf[..64].copy_from_slice(&[0x33u8; 64]);
        let n = init_aead.seal_in_place_with_tag(7, &mut buf, 64).unwrap();
        assert_eq!(n, 64 + crypto::AEAD_TAG_LEN);
        let m = resp_aead.open_in_place(7, &mut buf[..n]).unwrap();
        assert_eq!(m, 64);
        assert_eq!(&buf[..64], &[0x33u8; 64]);
    }

    #[test]
    fn wgswarm_start_gate_captures_t0_before_worker_release_19780() {
        use std::time::Duration;

        // Delayed-coordinator one-batch control: even when the coordinator is
        // delayed between worker-ready and t0, workers stay parked behind the
        // release gate so zero packets can execute before t0, and the timed
        // interval contains the entire 35ms batch while excluding the 120ms
        // worker-init and 100ms pre-t0 delays.
        let cfg = BenchConfig {
            num_peers: 1,
            num_workers: 1,
            packets_per_peer: 64,
            payload_bytes: 128,
            batch_size: 64,
            reorder_depth: 16,
        };
        let hooks = BenchHooks {
            worker_init_delay: Some(Duration::from_millis(120)),
            coordinator_pre_t0_delay: Some(Duration::from_millis(100)),
            coordinator_post_release_delay: None,
            worker_batch_delay: Some(Arc::new(|_| Duration::from_millis(35))),
            ..BenchHooks::default()
        };
        let report = run_bench(cfg, &hooks).expect("delayed-coordinator bench succeeds");
        assert_eq!(report.total_packets, 64);
        assert_eq!(report.total_replay_drops, 0);
        assert_eq!(report.total_crypto_drops, 0);
        assert!(
            report.elapsed_secs >= 0.030,
            "elapsed_secs ({:.4}s) must include the 35ms batch workload",
            report.elapsed_secs
        );
        assert!(
            report.elapsed_secs < 0.180,
            "elapsed_secs ({:.4}s) must exclude 120ms worker init and 100ms pre-t0 coordinator wait",
            report.elapsed_secs
        );

        // Post-release coordinator deschedule control: delay exceeds the 35ms
        // worker batch (50ms > 35ms), so capturing t0 after release would miss
        // the entire batch; because t0 is captured BEFORE release_barrier.wait(),
        // every unit of work remains inside [t0, end].
        let hooks_post = BenchHooks {
            worker_init_delay: None,
            coordinator_pre_t0_delay: None,
            coordinator_post_release_delay: Some(Duration::from_millis(50)),
            worker_batch_delay: Some(Arc::new(|_| Duration::from_millis(35))),
            ..BenchHooks::default()
        };
        let report_post = run_bench(cfg, &hooks_post).expect("post-release delay bench succeeds");
        assert_eq!(report_post.total_packets, 64);
        assert!(
            report_post.elapsed_secs >= 0.030,
            "elapsed_secs ({:.4}s) must cover the full 35ms workload",
            report_post.elapsed_secs
        );

        // Ordinary control: fast lossless run with coherent positive elapsed interval.
        let report_plain =
            run_bench(cfg, &BenchHooks::default()).expect("ordinary bench control succeeds");
        assert_eq!(report_plain.total_packets, 64);
        assert!(report_plain.elapsed_secs > 0.0);
        assert!(report_plain.aggregate_gbps.is_finite() && report_plain.aggregate_gbps > 0.0);
    }

    #[test]
    fn wgswarm_per_peer_spread_reflects_delayed_peer_19779() {
        use std::time::Duration;

        // Delayed-peer lossless workload: both peers deliver identical packet
        // and byte totals with zero drops, while peer 1 is delayed by 50ms.
        // Per-peer completion timing must report unequal per-peer Gbps and a
        // spread ratio strictly > 1.0.
        let delayed_cfg = BenchConfig {
            num_peers: 2,
            num_workers: 2,
            packets_per_peer: 64,
            payload_bytes: 256,
            batch_size: 64,
            reorder_depth: 16,
        };
        let delayed_hooks = BenchHooks {
            worker_batch_delay: Some(Arc::new(|peer_id| {
                if peer_id == 1 {
                    Duration::from_millis(50)
                } else {
                    Duration::ZERO
                }
            })),
            ..BenchHooks::default()
        };
        let delayed = run_bench(delayed_cfg, &delayed_hooks).expect("delayed peer bench succeeds");
        assert_eq!(delayed.total_replay_drops, 0);
        assert_eq!(delayed.total_crypto_drops, 0);
        assert_eq!(delayed.total_packets, 128);
        assert_eq!(delayed.total_bytes, 128 * 256);
        assert_eq!(delayed.per_peer.len(), 2);
        assert_eq!(delayed.per_peer[0].rx_packets, 64);
        assert_eq!(delayed.per_peer[1].rx_packets, 64);
        assert_eq!(delayed.per_peer[0].rx_bytes, 64 * 256);
        assert_eq!(delayed.per_peer[1].rx_bytes, 64 * 256);
        assert!(
            delayed.per_peer[1].elapsed_secs >= 0.045,
            "delayed peer elapsed ({:.4}s) must reflect the 50ms service delay",
            delayed.per_peer[1].elapsed_secs
        );
        assert!(
            delayed.per_peer[0].elapsed_secs * 2.0 < delayed.per_peer[1].elapsed_secs,
            "fast peer ({:.4}s) must finish significantly earlier than delayed peer ({:.4}s)",
            delayed.per_peer[0].elapsed_secs,
            delayed.per_peer[1].elapsed_secs
        );
        assert!(
            delayed.per_peer[0].gbps > delayed.per_peer[1].gbps * 2.0,
            "fast peer ({:.4} Gbps) must exceed delayed peer ({:.4} Gbps)",
            delayed.per_peer[0].gbps,
            delayed.per_peer[1].gbps
        );
        assert!(
            delayed.peer_spread_ratio > 2.0,
            "lossless delayed-peer run must report non-unit spread ratio, got {:.4}x",
            delayed.peer_spread_ratio
        );

        // Equal-service control: no artificial delay, lossless delivery, and
        // coherent finite spread strictly smaller than the delayed-peer run.
        let equal_cfg = BenchConfig {
            num_peers: 2,
            num_workers: 2,
            packets_per_peer: 512,
            payload_bytes: 256,
            batch_size: 64,
            reorder_depth: 16,
        };
        let equal =
            run_bench(equal_cfg, &BenchHooks::default()).expect("equal-service control succeeds");
        assert_eq!(equal.total_replay_drops, 0);
        assert_eq!(equal.total_crypto_drops, 0);
        assert_eq!(equal.total_packets, 1024);
        assert_eq!(equal.total_bytes, 1024 * 256);
        assert!(
            equal.peer_spread_ratio.is_finite() && equal.peer_spread_ratio >= 1.0,
            "equal-service spread must be finite and >= 1.0, got {:.4}x",
            equal.peer_spread_ratio
        );
        assert!(
            equal.peer_spread_ratio < delayed.peer_spread_ratio,
            "equal-service spread ({:.4}x) should be below delayed-peer spread ({:.4}x)",
            equal.peer_spread_ratio,
            delayed.peer_spread_ratio
        );
    }

    #[test]
    fn wgswarm_integrity_verifies_completeness_and_demux_misses_20869() {
        // Non-divisible workload: 100 packets/peer across batch_size=64 (1 full + 36 tail).
        let cfg = BenchConfig {
            num_peers: 2,
            num_workers: 2,
            packets_per_peer: 100,
            payload_bytes: 128,
            batch_size: 64,
            reorder_depth: 16,
        };

        // 1. Intact non-divisible workload passes integrity validation.
        let ok_report = run_bench(cfg, &BenchHooks::default()).expect("intact run succeeds");
        validate_report_integrity(&ok_report).expect("intact non-divisible workload must pass");
        assert_eq!(ok_report.total_packets, 200);
        assert_eq!(ok_report.total_bytes, 200 * 128);
        assert_eq!(ok_report.total_demux_misses, 0);

        // 2. Shortened final partial batch with zero drop counters must FAIL integrity.
        let short_hooks = BenchHooks {
            shorten_peer0_final_batch: true,
            ..BenchHooks::default()
        };
        let short_report = run_bench(cfg, &short_hooks).expect("shortened run returns report");
        assert_eq!(short_report.total_replay_drops, 0);
        assert_eq!(short_report.total_crypto_drops, 0);
        assert_eq!(short_report.total_demux_misses, 0);
        assert_eq!(short_report.total_packets, 199);
        let short_err = validate_report_integrity(&short_report)
            .expect_err("omitted final partial-batch packet must fail integrity (#20869)");
        assert!(short_err.contains("completeness"), "got: {short_err}");

        // 3. Missed demux lookup with zero replay/crypto drops must increment
        //    total_demux_misses and FAIL integrity.
        let miss_hooks = BenchHooks {
            inject_demux_miss_once: true,
            ..BenchHooks::default()
        };
        let miss_report = run_bench(cfg, &miss_hooks).expect("demux-miss run returns report");
        assert_eq!(miss_report.total_replay_drops, 0);
        assert_eq!(miss_report.total_crypto_drops, 0);
        assert_eq!(miss_report.total_demux_misses, 1);
        let miss_err = validate_report_integrity(&miss_report)
            .expect_err("demux miss must fail integrity (#20869)");
        assert!(miss_err.contains("demux_misses=1"), "got: {miss_err}");
    }
}
