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

//! `stageprofile` — offline synthetic in-memory per-stage pipeline
//! microbenchmark & batch-size sweep harness (`#19586`).
//!
//! Mirrors the 8 userspace dataplane forwarding stages (`rx_poll`, `parse`,
//! `session_lookup`, `filter`, `nat`, `fib`, `rewrite`, `cos_tx`) over
//! pre-built L2/L3/L4 frames across a batch-size sweep (`1,4,16,64,256`) and
//! prints median-overhead-corrected ns/pkt and % CPU share per stage without
//! requiring AF_XDP NICs or root privileges.
//!
//! Usage:
//!   stageprofile --config uniform --frames 1,4,16,64,256 --pktsize 64 --packets 200000
//!   stageprofile --config full --flows 1024 --filter-rules 64 --csv out.csv

use rustc_hash::FxHashMap;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::process::ExitCode;
use std::time::Instant;

const STAGE_COUNT: usize = 8;
const MAX_FRAME_BATCH: usize = 4096;
const STAGE_NAMES: [&str; STAGE_COUNT] = [
    "rx_poll",
    "parse",
    "session_lookup",
    "filter",
    "nat",
    "fib",
    "rewrite",
    "cos_tx",
];

const ST_RX_POLL: usize = 0;
const ST_PARSE: usize = 1;
const ST_SESSION: usize = 2;
const ST_FILTER: usize = 3;
const ST_NAT: usize = 4;
const ST_FIB: usize = 5;
const ST_REWRITE: usize = 6;
const ST_COS_TX: usize = 7;

#[derive(Clone, Debug)]
struct Options {
    config: String,
    frames: Vec<usize>,
    pkt_size: usize,
    packets: usize,
    warmup: usize,
    flows: usize,
    filter_rules: usize,
    csv_path: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            config: "uniform".to_string(),
            frames: vec![1, 4, 16, 64, 256],
            pkt_size: 64,
            packets: 200_000,
            warmup: 20_000,
            flows: 1024,
            filter_rules: 64,
            csv_path: None,
        }
    }
}

fn validate_config(cfg: &str) -> Result<(), String> {
    match cfg {
        "uniform" | "multiroute" | "filter" | "nat" | "full" => Ok(()),
        other => Err(format!(
            "unknown --config {other:?} (expected uniform|multiroute|filter|nat|full)"
        )),
    }
}

fn parse_frames_list(raw: &str) -> Result<Vec<usize>, String> {
    let mut parsed = Vec::new();
    for tok in raw.split(',') {
        let v: usize = tok
            .trim()
            .parse()
            .map_err(|_| format!("invalid frame size {tok:?}"))?;
        if v == 0 || v > MAX_FRAME_BATCH {
            return Err(format!(
                "frame size {v} out of range (expected 1..={MAX_FRAME_BATCH})"
            ));
        }
        parsed.push(v);
    }
    if parsed.is_empty() {
        return Err("empty --frames list".to_string());
    }
    Ok(parsed)
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut it = args.into_iter().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "usage: stageprofile [--config uniform|multiroute|filter|nat|full] \
                     [--frames 1,4,16,64,256] [--pktsize 64] [--packets 200000] \
                     [--warmup 20000] [--flows 1024] [--filter-rules 64] [--csv FILE]"
                );
                std::process::exit(0);
            }
            "--config" | "-config" => {
                opts.config = it.next().ok_or("missing value for --config")?;
            }
            "--frames" | "-frames" => {
                let raw = it.next().ok_or("missing value for --frames")?;
                opts.frames = parse_frames_list(&raw)?;
            }
            "--pktsize" | "-pktsize" => {
                let raw = it.next().ok_or("missing value for --pktsize")?;
                opts.pkt_size = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --pktsize {raw:?}"))?
                    .clamp(60, 1514);
            }
            "--packets" | "-packets" => {
                let raw = it.next().ok_or("missing value for --packets")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --packets {raw:?}"))?;
                if parsed == 0 {
                    return Err("--packets must be > 0".to_string());
                }
                opts.packets = parsed;
            }
            "--warmup" | "-warmup" => {
                let raw = it.next().ok_or("missing value for --warmup")?;
                opts.warmup = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --warmup {raw:?}"))?;
            }
            "--flows" | "-flows" => {
                let raw = it.next().ok_or("missing value for --flows")?;
                opts.flows = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --flows {raw:?}"))?
                    .max(1);
            }
            "--filter-rules" | "-acl-rules" => {
                let raw = it.next().ok_or("missing value for --filter-rules")?;
                opts.filter_rules = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --filter-rules {raw:?}"))?;
            }
            "--csv" | "-csv" => {
                opts.csv_path = Some(it.next().ok_or("missing value for --csv")?);
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    validate_config(&opts.config)?;
    Ok(opts)
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct FlowKey {
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
}

#[derive(Clone, Copy, Default)]
struct SessionVal {
    nat_src_ip: u32,
    nat_src_port: u16,
}

#[derive(Clone, Copy)]
struct FilterRule {
    dst_net: u32,
    dst_mask: u32,
    proto: u8,
    deny: bool,
}

#[derive(Clone, Copy, Default)]
struct FibEntry {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
}

#[derive(Clone, Copy, Default)]
struct ParsedPkt {
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
}

struct StageStats {
    calls: [u64; STAGE_COUNT],
    packets: [u64; STAGE_COUNT],
    raw_ns: [u64; STAGE_COUNT],
    bracket_ns: u64,
}

impl StageStats {
    fn new(bracket_ns: u64) -> Self {
        Self {
            calls: [0; STAGE_COUNT],
            packets: [0; STAGE_COUNT],
            raw_ns: [0; STAGE_COUNT],
            bracket_ns,
        }
    }

    fn record(&mut self, stage: usize, packets: usize, elapsed_ns: u64) {
        self.calls[stage] = self.calls[stage].saturating_add(1);
        self.packets[stage] = self.packets[stage].saturating_add(packets as u64);
        self.raw_ns[stage] = self.raw_ns[stage].saturating_add(elapsed_ns);
    }

    fn report_rows(&self) -> Vec<(&'static str, f64, u64, f64)> {
        let mut ns_per_pkt = [0.0f64; STAGE_COUNT];
        let mut total_ns = 0.0f64;
        for i in 0..STAGE_COUNT {
            if self.packets[i] == 0 {
                continue;
            }
            let corr = self.raw_ns[i].saturating_sub(self.bracket_ns.saturating_mul(self.calls[i]));
            ns_per_pkt[i] = (corr as f64) / (self.packets[i] as f64);
            total_ns += ns_per_pkt[i];
        }
        let mut rows = Vec::with_capacity(STAGE_COUNT);
        for i in 0..STAGE_COUNT {
            if self.packets[i] == 0 {
                continue;
            }
            let share = if total_ns > 0.0 {
                (ns_per_pkt[i] * 100.0) / total_ns
            } else {
                0.0
            };
            rows.push((STAGE_NAMES[i], ns_per_pkt[i], self.packets[i], share));
        }
        rows.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        rows
    }
}

fn calibrate_bracket_ns() -> u64 {
    const TRIALS: usize = 1024;
    let mut samples = [0u64; TRIALS];
    for s in &mut samples {
        let t0 = Instant::now();
        *s = t0.elapsed().as_nanos() as u64;
    }
    samples.sort_unstable();
    samples[TRIALS / 2]
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_udp_v4_frame(size: usize, src: u32, dst: u32, sport: u16, dport: u16) -> Vec<u8> {
    let len = size.max(46);
    let mut p = vec![0u8; len];
    p[0..6].copy_from_slice(&[0x02, 0x0d, 0x57, 0xff, 0xff, 0x01]);
    p[6..8].copy_from_slice(&[0x02, 0xf1]);
    p[8..12].copy_from_slice(&src.to_be_bytes());
    p[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    p[14] = 0x45;
    p[16..18].copy_from_slice(&((len - 14) as u16).to_be_bytes());
    p[22] = 64; // TTL
    p[23] = 17; // UDP
    p[26..30].copy_from_slice(&src.to_be_bytes());
    p[30..34].copy_from_slice(&dst.to_be_bytes());
    let csum = ipv4_checksum(&p[14..34]);
    p[24..26].copy_from_slice(&csum.to_be_bytes());
    p[34..36].copy_from_slice(&sport.to_be_bytes());
    p[36..38].copy_from_slice(&dport.to_be_bytes());
    p[38..40].copy_from_slice(&((len - 34) as u16).to_be_bytes());
    p
}

struct SweepFixture {
    enable_filter: bool,
    enable_nat: bool,
    templates: Vec<Vec<u8>>,
    sessions: FxHashMap<FlowKey, SessionVal>,
    fib: FxHashMap<u32, FibEntry>,
    rules: Vec<FilterRule>,
}

fn build_sweep_fixture(opts: &Options) -> SweepFixture {
    let enable_filter = matches!(opts.config.as_str(), "filter" | "full");
    let enable_nat = matches!(opts.config.as_str(), "nat" | "full");
    let routes = if opts.config == "multiroute" { 64 } else { 1 };
    let nat_ext_ip = 0xcb00_7101u32; // 203.0.113.1

    let mut templates = Vec::with_capacity(opts.flows);
    let mut sessions = FxHashMap::default();
    let mut fib = FxHashMap::default();

    for r in 0..routes {
        let pfx = 0xcb00_0000u32 | ((r as u32) << 8);
        fib.insert(
            pfx,
            FibEntry {
                dst_mac: [0x02, 0x02, 0x02, 0x02, (r >> 8) as u8, r as u8],
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            },
        );
    }
    for i in 0..opts.flows {
        let src = 0x0a00_0000u32 | ((i as u32) & 0x00ff_ffff);
        let r = i % routes;
        let dst = 0xcb00_0000u32 | ((r as u32) << 8) | ((i % 250 + 1) as u32);
        let sport = 20000u16.wrapping_add(i as u16);
        let dport = 443u16;
        templates.push(build_udp_v4_frame(opts.pkt_size, src, dst, sport, dport));
        sessions.insert(
            FlowKey {
                src_ip: src,
                dst_ip: dst,
                src_port: sport,
                dst_port: dport,
                proto: 17,
            },
            SessionVal {
                nat_src_ip: if enable_nat { nat_ext_ip } else { src },
                nat_src_port: if enable_nat {
                    30000u16.wrapping_add(i as u16)
                } else {
                    sport
                },
            },
        );
    }
    let mut rules = Vec::with_capacity(if enable_filter { opts.filter_rules } else { 0 });
    if enable_filter {
        for i in 0..opts.filter_rules {
            rules.push(FilterRule {
                dst_net: 0xc000_0200u32 | (i as u32 & 0xff),
                dst_mask: 0xffff_ffff,
                proto: 17,
                deny: true,
            });
        }
    }
    SweepFixture {
        enable_filter,
        enable_nat,
        templates,
        sessions,
        fib,
        rules,
    }
}

struct SweepScratch {
    batch_bufs: Vec<Vec<u8>>,
    parsed: Vec<ParsedPkt>,
    matched_sess: Vec<SessionVal>,
    fib_out: Vec<FibEntry>,
    tx_ring: VecDeque<usize>,
    next_tmpl: usize,
    session_hits: u64,
    nat_rewrites: u64,
    sampled_tx_src: u32,
}

impl SweepScratch {
    fn new(batch_size: usize, pkt_size: usize) -> Self {
        Self {
            batch_bufs: (0..batch_size).map(|_| vec![0u8; pkt_size]).collect(),
            parsed: vec![ParsedPkt::default(); batch_size],
            matched_sess: vec![SessionVal::default(); batch_size],
            fib_out: vec![FibEntry::default(); batch_size],
            tx_ring: VecDeque::with_capacity(batch_size * 2),
            next_tmpl: 0,
            session_hits: 0,
            nat_rewrites: 0,
            sampled_tx_src: 0,
        }
    }
}

fn time_stage<F: FnOnce()>(stats: &mut StageStats, measuring: bool, stage: usize, n: usize, f: F) {
    let t0 = measuring.then(Instant::now);
    f();
    if let Some(t0) = t0 {
        stats.record(stage, n, t0.elapsed().as_nanos() as u64);
    }
}

fn run_sweep_egress_stages(
    fx: &SweepFixture,
    sc: &mut SweepScratch,
    stats: &mut StageStats,
    n: usize,
    measuring: bool,
) {
    if fx.enable_nat {
        time_stage(stats, measuring, ST_NAT, n, || {
            for i in 0..n {
                let b = &mut sc.batch_bufs[i];
                b[26..30].copy_from_slice(&sc.matched_sess[i].nat_src_ip.to_be_bytes());
                b[34..36].copy_from_slice(&sc.matched_sess[i].nat_src_port.to_be_bytes());
                if measuring {
                    sc.nat_rewrites += 1;
                }
            }
        });
    }
    time_stage(stats, measuring, ST_FIB, n, || {
        for i in 0..n {
            let pfx = sc.parsed[i].dst_ip & 0xffff_ff00;
            if let Some(entry) = fx.fib.get(&pfx) {
                sc.fib_out[i] = *entry;
            }
        }
    });
    time_stage(stats, measuring, ST_REWRITE, n, || {
        for i in 0..n {
            let b = &mut sc.batch_bufs[i];
            b[0..6].copy_from_slice(&sc.fib_out[i].dst_mac);
            b[6..12].copy_from_slice(&sc.fib_out[i].src_mac);
            b[22] = b[22].saturating_sub(1);
            b[24..26].copy_from_slice(&[0, 0]);
            let csum = ipv4_checksum(&b[14..34]);
            b[24..26].copy_from_slice(&csum.to_be_bytes());
        }
    });
    time_stage(stats, measuring, ST_COS_TX, n, || {
        for i in 0..n {
            sc.tx_ring.push_back(i);
        }
        let mut drained = 0usize;
        while let Some(idx) = sc.tx_ring.pop_front() {
            let b = &sc.batch_bufs[idx];
            sc.sampled_tx_src = u32::from_be_bytes([b[26], b[27], b[28], b[29]]);
            drained += 1;
        }
        std::hint::black_box(drained);
    });
}

fn run_sweep_step(
    fx: &SweepFixture,
    sc: &mut SweepScratch,
    stats: &mut StageStats,
    n: usize,
    measuring: bool,
) {
    time_stage(stats, measuring, ST_RX_POLL, n, || {
        for buf in sc.batch_bufs.iter_mut().take(n) {
            buf.copy_from_slice(&fx.templates[sc.next_tmpl]);
            sc.next_tmpl = (sc.next_tmpl + 1) % fx.templates.len();
        }
    });
    time_stage(stats, measuring, ST_PARSE, n, || {
        for i in 0..n {
            let b = &sc.batch_bufs[i];
            sc.parsed[i] = ParsedPkt {
                src_ip: u32::from_be_bytes([b[26], b[27], b[28], b[29]]),
                dst_ip: u32::from_be_bytes([b[30], b[31], b[32], b[33]]),
                src_port: u16::from_be_bytes([b[34], b[35]]),
                dst_port: u16::from_be_bytes([b[36], b[37]]),
                proto: b[23],
            };
        }
    });
    time_stage(stats, measuring, ST_SESSION, n, || {
        for i in 0..n {
            let key = FlowKey {
                src_ip: sc.parsed[i].src_ip,
                dst_ip: sc.parsed[i].dst_ip,
                src_port: sc.parsed[i].src_port,
                dst_port: sc.parsed[i].dst_port,
                proto: sc.parsed[i].proto,
            };
            if let Some(val) = fx.sessions.get(&key) {
                sc.matched_sess[i] = *val;
                if measuring {
                    sc.session_hits += 1;
                }
            }
        }
    });
    if fx.enable_filter {
        time_stage(stats, measuring, ST_FILTER, n, || {
            let mut denied = 0u64;
            for p in sc.parsed.iter().take(n) {
                if fx
                    .rules
                    .iter()
                    .any(|r| r.proto == p.proto && (p.dst_ip & r.dst_mask) == r.dst_net && r.deny)
                {
                    denied += 1;
                }
            }
            std::hint::black_box(denied);
        });
    }
    run_sweep_egress_stages(fx, sc, stats, n, measuring);
}

#[derive(Clone, Debug)]
struct SweepResult {
    batch_size: usize,
    packets: usize,
    bracket_ns: u64,
    rows: Vec<(&'static str, f64, u64, f64)>,
    total_ns_per_pkt: f64,
    session_hits: u64,
    nat_rewrites: u64,
    sampled_tx_src: u32,
}

fn run_sweep_batch(opts: &Options, batch_size: usize) -> SweepResult {
    let fx = build_sweep_fixture(opts);
    let bracket_ns = calibrate_bracket_ns();
    let mut stats = StageStats::new(bracket_ns);
    let mut sc = SweepScratch::new(batch_size, opts.pkt_size);

    // Separate warmup and measurement loops (#19694) so a batch straddling
    // opts.warmup never consumes measured packets into the warmup phase.
    let mut warmup_rem = opts.warmup;
    while warmup_rem > 0 {
        let n = batch_size.min(warmup_rem);
        run_sweep_step(&fx, &mut sc, &mut stats, n, false);
        warmup_rem -= n;
    }

    let mut measure_rem = opts.packets;
    while measure_rem > 0 {
        let n = batch_size.min(measure_rem);
        run_sweep_step(&fx, &mut sc, &mut stats, n, true);
        measure_rem -= n;
    }

    let rows = stats.report_rows();
    let total_ns_per_pkt = rows.iter().map(|r| r.1).sum();
    SweepResult {
        batch_size,
        packets: opts.packets,
        bracket_ns,
        rows,
        total_ns_per_pkt,
        session_hits: sc.session_hits,
        nat_rewrites: sc.nat_rewrites,
        sampled_tx_src: sc.sampled_tx_src,
    }
}

fn run_cli(opts: &Options) -> Result<(), String> {
    if opts.packets == 0 {
        return Err("--packets must be > 0".to_string());
    }
    let mut csv_writer = match &opts.csv_path {
        Some(path) => {
            let f = File::create(path).map_err(|e| format!("create {path}: {e}"))?;
            let mut w = BufWriter::new(f);
            writeln!(
                w,
                "config,pktsize,batchsize,stage,ns_per_pkt,packets,share_pct,bracket_ns"
            )
            .map_err(|e| format!("write header to {path}: {e}"))?;
            Some(w)
        }
        None => None,
    };

    println!(
        "# xpf stageprofile (synthetic pipeline microbenchmark)  config={} pktsize={} packets={} warmup={} flows={} filter_rules={}",
        opts.config, opts.pkt_size, opts.packets, opts.warmup, opts.flows, opts.filter_rules
    );
    for &bs in &opts.frames {
        let res = run_sweep_batch(opts, bs);
        println!(
            "== batchsize={:<3} ({} packets, median_bracket_overhead={} ns) ==",
            res.batch_size, res.packets, res.bracket_ns
        );
        println!(
            "  {:<16} {:>10} {:>10} {:>8}",
            "stage", "ns/pkt", "packets", "share%"
        );
        for &(stage, ns_per_pkt, packets, share) in &res.rows {
            println!(
                "  {:<16} {:>10.2} {:>10} {:>7.1}%",
                stage, ns_per_pkt, packets, share
            );
            if let Some(w) = csv_writer.as_mut() {
                writeln!(
                    w,
                    "{},{},{},{},{:.2},{},{:.2},{}",
                    opts.config,
                    opts.pkt_size,
                    res.batch_size,
                    stage,
                    ns_per_pkt,
                    packets,
                    share,
                    res.bracket_ns
                )
                .map_err(|e| format!("write csv row: {e}"))?;
            }
        }
        println!(
            "  {:<16} {:>10.2}  (hits={} rewrites={} tx_src={}.{}.{}.{})",
            "TOTAL",
            res.total_ns_per_pkt,
            res.session_hits,
            res.nat_rewrites,
            (res.sampled_tx_src >> 24) as u8,
            (res.sampled_tx_src >> 16) as u8,
            (res.sampled_tx_src >> 8) as u8,
            res.sampled_tx_src as u8,
        );
        println!();
    }
    if let Some(w) = csv_writer.as_mut() {
        w.flush().map_err(|e| format!("flush csv: {e}"))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let opts = match parse_args(std::env::args()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("stageprofile: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = run_cli(&opts) {
        eprintln!("stageprofile: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stageprofile_sweep_attributes_all_pipeline_stages() {
        let opts = Options {
            config: "full".to_string(),
            frames: vec![1, 16],
            pkt_size: 64,
            packets: 256,
            warmup: 64,
            flows: 16,
            filter_rules: 8,
            csv_path: None,
        };
        let res = run_sweep_batch(&opts, 16);
        assert_eq!(res.rows.len(), STAGE_COUNT);
        assert_eq!(res.session_hits, 256);
        assert_eq!(res.nat_rewrites, 256);
        assert_eq!(res.sampled_tx_src, 0xcb00_7101);
    }

    #[test]
    fn stageprofile_rejects_invalid_config_and_oversized_pkts() {
        assert!(parse_args(["stageprofile".into(), "--config".into(), "bogus".into()]).is_err());
        assert!(parse_args(["stageprofile".into(), "--frames".into(), "999999".into()]).is_err());
        assert!(parse_args(["stageprofile".into(), "--frames".into(), "0".into()]).is_err());
    }

    #[test]
    fn stageprofile_unaligned_warmup_measures_exact_packet_budget_19694() {
        // Warmup shorter than a single batch (warmup=1, packets=8, batch=16)
        // previously swallowed the entire run into warmup and emitted zero rows.
        let short_opts = Options {
            config: "full".to_string(),
            frames: vec![16],
            pkt_size: 64,
            packets: 8,
            warmup: 1,
            flows: 8,
            filter_rules: 4,
            csv_path: None,
        };
        let short_res = run_sweep_batch(&short_opts, 16);
        assert_eq!(short_res.rows.len(), STAGE_COUNT);
        assert_eq!(short_res.session_hits, 8);
        assert_eq!(short_res.nat_rewrites, 8);
        for &(_stage, _ns, pkts, _share) in &short_res.rows {
            assert_eq!(pkts, 8);
        }

        // Default warmup=20_000 is not divisible by batch_size=64 or 256;
        // every sweep batch size must measure the exact requested packet budget.
        let unaligned_opts = Options {
            config: "full".to_string(),
            frames: vec![64, 256],
            pkt_size: 64,
            packets: 1024,
            warmup: 20_000,
            flows: 16,
            filter_rules: 4,
            csv_path: None,
        };
        for bs in [64usize, 256usize] {
            let res = run_sweep_batch(&unaligned_opts, bs);
            assert_eq!(res.rows.len(), STAGE_COUNT);
            assert_eq!(res.session_hits, 1024, "batch_size={bs}");
            assert_eq!(res.nat_rewrites, 1024, "batch_size={bs}");
            for &(stage, _ns, pkts, _share) in &res.rows {
                assert_eq!(pkts, 1024, "stage={stage} batch_size={bs}");
            }
        }
    }

    #[test]
    fn stageprofile_rejects_zero_packets_before_csv_and_allows_one_packet_20865() {
        let dir = std::env::temp_dir().join(format!(
            "xpf-stageprofile-20865-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let zero_csv = dir.join("zero.csv");
        let zero_csv_s = zero_csv.to_string_lossy().into_owned();

        // 1. Parser rejects --packets 0 before CSV creation.
        let err = parse_args([
            "stageprofile".into(),
            "--packets".into(),
            "0".into(),
            "--csv".into(),
            zero_csv_s.clone(),
        ])
        .unwrap_err();
        assert!(err.contains("--packets"), "got: {err}");
        assert!(!zero_csv.exists(), "CSV must not be created on --packets 0");

        // Defensive direct run_cli check also refuses zero packets before creating CSV.
        let direct_zero = Options {
            config: "full".to_string(),
            frames: vec![16],
            pkt_size: 64,
            packets: 0,
            warmup: 0,
            flows: 4,
            filter_rules: 4,
            csv_path: Some(zero_csv_s),
        };
        assert!(run_cli(&direct_zero).is_err());
        assert!(!zero_csv.exists(), "run_cli must not create CSV on packets=0");

        // 2. Zero warmup + 1-packet budget with larger batch size (64) succeeds
        //    and emits all configured stage rows.
        let one_csv = dir.join("one.csv");
        let one_csv_s = one_csv.to_string_lossy().into_owned();
        let opts = parse_args([
            "stageprofile".into(),
            "--config".into(),
            "full".into(),
            "--warmup".into(),
            "0".into(),
            "--packets".into(),
            "1".into(),
            "--frames".into(),
            "64".into(),
            "--flows".into(),
            "4".into(),
            "--csv".into(),
            one_csv_s,
        ])
        .expect("1-packet zero-warmup budget must parse");
        run_cli(&opts).expect("1-packet budget must succeed");
        let csv = std::fs::read_to_string(&one_csv).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines.len(),
            1 + STAGE_COUNT,
            "expected header + {STAGE_COUNT} stage rows, got:\n{csv}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
