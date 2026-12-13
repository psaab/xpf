// #19592 WireGuard fast-path parity microbenchmark:
//   1. Transport AEAD: pure-Rust `chacha20poly1305` (snow DefaultResolver shape)
//      vs hardware-accelerated `ring::aead::LessSafeKey` (BoringSSL AVX2/NEON
//      stitched ChaCha20-Poly1305, single-copy seal + zero-copy open).
//   2. Multi-core demux: `RwLock<FxHashMap<u32, Arc<_>>>` + `Arc::clone` vs
//      lock-free `ArcSwap<FxHashMap<u32, Arc<_>>>` borrowed via guard.
//   3. Multi-core nonce reservation: per-packet `fetch_update` CAS loop vs
//      batched `fetch_add(64)`.
//   4. Replay precheck: double-Mutex (pre-AEAD + post-AEAD) vs lock-free
//      `AtomicU64` precheck + single post-AEAD Mutex.

use arc_swap::ArcSwap;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
use ring::aead::{Aad, LessSafeKey, Nonce, Tag, UnboundKey, CHACHA20_POLY1305};
use rustc_hash::FxHashMap;
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, RwLock};
use std::thread;
use std::time::Instant;

const PAYLOAD_LEN: usize = 1280;
const TAG_LEN: usize = 16;
const REPLAY_WINDOW: u64 = (2048 - 1) * 64; // 131_008

fn bench_aead_single_core() {
    const ITERS: usize = 200_000;
    let key = [0x42u8; 32];
    let plain_src = vec![0x5au8; PAYLOAD_LEN];
    let mut buf = vec![0u8; PAYLOAD_LEN + TAG_LEN];
    let mut dec_out = vec![0u8; PAYLOAD_LEN + TAG_LEN];

    // Baseline: snow DefaultResolver shape (ChaCha20Poly1305::new per packet + copy).
    let t0 = Instant::now();
    for i in 0..ITERS as u64 {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&i.to_le_bytes());
        buf[..PAYLOAD_LEN].copy_from_slice(&plain_src);
        let tag = ChaCha20Poly1305::new(&key.into())
            .encrypt_in_place_detached(&nonce.into(), b"", &mut buf[..PAYLOAD_LEN])
            .unwrap();
        buf[PAYLOAD_LEN..PAYLOAD_LEN + TAG_LEN].copy_from_slice(&tag);

        dec_out[..PAYLOAD_LEN].copy_from_slice(&buf[..PAYLOAD_LEN]);
        ChaCha20Poly1305::new(&key.into())
            .decrypt_in_place_detached(
                &nonce.into(),
                b"",
                &mut dec_out[..PAYLOAD_LEN],
                buf[PAYLOAD_LEN..PAYLOAD_LEN + TAG_LEN].into(),
            )
            .unwrap();
        black_box(dec_out[0]);
    }
    let rust_secs = t0.elapsed().as_secs_f64();

    // Fast path: pre-expanded ring LessSafeKey (BoringSSL SIMD asm, single-copy seal + in-place open).
    let ring_key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).unwrap());
    let t1 = Instant::now();
    for i in 0..ITERS as u64 {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&i.to_le_bytes());
        buf[..PAYLOAD_LEN].copy_from_slice(&plain_src);
        let (body, tag_slot) = buf.split_at_mut(PAYLOAD_LEN);
        let tag = ring_key
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), body)
            .unwrap();
        tag_slot.copy_from_slice(tag.as_ref());

        let (body2, tag_bytes) = buf.split_at_mut(PAYLOAD_LEN);
        let rx_tag = Tag::try_from(&*tag_bytes).unwrap();
        ring_key
            .open_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                rx_tag,
                body2,
                0..,
            )
            .unwrap();
        black_box(buf[0]);
    }
    let ring_secs = t1.elapsed().as_secs_f64();

    let total_bits_one_way = (ITERS * PAYLOAD_LEN * 8) as f64;
    // Each iteration runs encrypt + decrypt = 2x payload bytes processed.
    let rust_gbps = (total_bits_one_way * 2.0) / rust_secs / 1e9;
    let ring_gbps = (total_bits_one_way * 2.0) / ring_secs / 1e9;
    let speedup = rust_secs / ring_secs;
    println!(
        "[AEAD 1-core {PAYLOAD_LEN}B enc+dec x{ITERS}] pure-Rust={:.2} Gbps ({:.0} ns/rt) | ring-SIMD={:.2} Gbps ({:.0} ns/rt) | speedup={:.2}x",
        rust_gbps,
        rust_secs * 1e9 / ITERS as f64,
        ring_gbps,
        ring_secs * 1e9 / ITERS as f64,
        speedup,
    );
}

fn bench_demux_multicore() {
    const THREADS: usize = 8;
    const ITERS: usize = 500_000;
    const PEERS: u32 = 64;

    let mut map: FxHashMap<u32, Arc<u64>> = FxHashMap::default();
    for i in 0..PEERS {
        map.insert(1000 + i, Arc::new(i as u64));
    }

    // Old: RwLock + Arc::clone per packet
    let rw = Arc::new(RwLock::new(map.clone()));
    let b1 = Arc::new(Barrier::new(THREADS));
    let t0 = Instant::now();
    let handles: Vec<_> = (0..THREADS)
        .map(|tid| {
            let rw = rw.clone();
            let b1 = b1.clone();
            thread::spawn(move || {
                b1.wait();
                let mut acc = 0u64;
                for i in 0..ITERS {
                    let key = 1000 + ((i + tid) as u32 % PEERS);
                    let s = rw.read().unwrap().get(&key).cloned().unwrap();
                    acc = acc.wrapping_add(*s);
                }
                black_box(acc);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let rw_secs = t0.elapsed().as_secs_f64();

    // New: ArcSwap borrowed via guard (zero RwLock, zero Arc refcount bounce)
    let swap = Arc::new(ArcSwap::from_pointee(map));
    let b2 = Arc::new(Barrier::new(THREADS));
    let t1 = Instant::now();
    let handles: Vec<_> = (0..THREADS)
        .map(|tid| {
            let swap = swap.clone();
            let b2 = b2.clone();
            thread::spawn(move || {
                b2.wait();
                let mut acc = 0u64;
                for i in 0..ITERS {
                    let key = 1000 + ((i + tid) as u32 % PEERS);
                    let g = swap.load();
                    let s = g.get(&key).unwrap();
                    acc = acc.wrapping_add(**s);
                }
                black_box(acc);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let swap_secs = t1.elapsed().as_secs_f64();

    let total_ops = (THREADS * ITERS) as f64;
    println!(
        "[Demux {THREADS}T x{ITERS}] RwLock+Arc::clone={:.1} Mops/s | ArcSwap-guard={:.1} Mops/s | speedup={:.2}x",
        total_ops / rw_secs / 1e6,
        total_ops / swap_secs / 1e6,
        rw_secs / swap_secs,
    );
}

fn bench_nonce_reservation() {
    const THREADS: usize = 8;
    const TOTAL_PER_THREAD: u64 = 512_000;
    const BATCH: u64 = 64;
    const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);

    // Old: per-packet fetch_update CAS loop
    let c1 = Arc::new(AtomicU64::new(0));
    let b1 = Arc::new(Barrier::new(THREADS));
    let t0 = Instant::now();
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let c1 = c1.clone();
            let b1 = b1.clone();
            thread::spawn(move || {
                b1.wait();
                let mut last = 0u64;
                for _ in 0..TOTAL_PER_THREAD {
                    last = c1
                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                            (cur < REJECT_AFTER_MESSAGES).then_some(cur + 1)
                        })
                        .unwrap();
                }
                black_box(last);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let cas_secs = t0.elapsed().as_secs_f64();

    // New: batched fetch_add(BATCH)
    let c2 = Arc::new(AtomicU64::new(0));
    let b2 = Arc::new(Barrier::new(THREADS));
    let t1 = Instant::now();
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let c2 = c2.clone();
            let b2 = b2.clone();
            thread::spawn(move || {
                b2.wait();
                let mut last = 0u64;
                for _ in 0..(TOTAL_PER_THREAD / BATCH) {
                    last = c2.fetch_add(BATCH, Ordering::Relaxed);
                }
                black_box(last);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let batch_secs = t1.elapsed().as_secs_f64();

    let total_ops = (THREADS as u64 * TOTAL_PER_THREAD) as f64;
    println!(
        "[Nonce {THREADS}T] per-pkt CAS={:.1} M/s | batched({BATCH}) fetch_add={:.1} M/s | speedup={:.2}x",
        total_ops / cas_secs / 1e6,
        total_ops / batch_secs / 1e6,
        cas_secs / batch_secs,
    );
}

fn bench_replay_precheck() {
    const ITERS: u64 = 2_000_000;
    let mu = Mutex::new(1_000_000u64);
    let atomic = AtomicU64::new(1_000_000u64);

    let t0 = Instant::now();
    let mut hits = 0u64;
    for i in 0..ITERS {
        let c = 1_000_000u64.wrapping_sub(i & 255);
        let g = mu.lock().unwrap();
        if g.saturating_sub(c) > REPLAY_WINDOW {
            hits += 1;
        }
    }
    black_box(hits);
    let mu_secs = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let mut hits2 = 0u64;
    for i in 0..ITERS {
        let c = black_box(1_000_000u64.wrapping_sub(i & 255));
        if black_box(&atomic).load(Ordering::Relaxed).saturating_sub(c) > REPLAY_WINDOW {
            hits2 += 1;
        }
    }
    black_box(hits2);
    let atomic_secs = t1.elapsed().as_secs_f64();

    println!(
        "[Replay precheck 1T x{ITERS}] Mutex={:.2} ns/op | AtomicU64={:.2} ns/op | speedup={:.2}x",
        mu_secs * 1e9 / ITERS as f64,
        atomic_secs * 1e9 / ITERS as f64,
        mu_secs / atomic_secs,
    );
}

fn main() {
    println!("=== #19592 WireGuard Fast-Path Parity Microbenchmark ===");
    bench_aead_single_core();
    bench_demux_multicore();
    bench_nonce_reservation();
    bench_replay_precheck();
}
