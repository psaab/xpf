//! Standalone AF_XDP zero-copy rebind test (`xdpilone` 1.2).
//!
//! Loads its own XDP program (no xpfd dependency), creates and binds an XSK
//! socket (`umem.bind(&user)`), receives probe packets, does link DOWN/UP,
//! rebinds, and checks receive again.
//!
//! Build the XDP object first (if refreshing from source):
//!   make regen-obj
//!
//! Usage:
//!   xsk-rebind-test <interface> <queue> [--copy]
//!       [--peer-netns <ns> --probe-target <ipv4> [--probe-port <port>]]
//!       [--duration-secs <secs>]
//!
//! Must run as root. Probes carrying `PROBE_MARKER` ("xsk-test-probe") must
//! arrive from an external peer or a distinct `--peer-netns`; this tool never
//! generates self-addressed local traffic (which Linux routes via RTN_LOCAL
//! onto loopback, bypassing NIC RX and XDP).

use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::IntoRawFd;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use xdpilone::{BufIdx, IfInfo, Socket, SocketConfig, Umem, UmemConfig};

const FRAME_SIZE: u32 = 4096;
const FRAME_COUNT: u32 = 4096;
const HEADROOM: u32 = 256;
const XDP_OBJ: &[u8] = include_bytes!("xdp_pass_redirect.o");

const DEFAULT_PROBE_PORT: u16 = 9999;
const DEFAULT_DURATION_SECS: u64 = 3;
const BIND_RETRY_ATTEMPTS: usize = 5;
const BIND_RETRY_DELAY: Duration = Duration::from_millis(100);

// Linux UAPI AF_XDP socket option constants (linux/if_xdp.h).
const SOL_XDP: libc::c_int = 283;
const XDP_OPTIONS: libc::c_int = 8;
const XDP_OPTIONS_ZEROCOPY: u32 = 1 << 0;

#[repr(C)]
struct XdpOptions {
    flags: u32,
}

/// #6898 A10-b5-F1 / #19574 E17-R7-F2: the marker that identifies a frame as
/// OUR generated probe.
///
/// ONE definition, used by both the peer probe generator and the receive
/// filter, and mirrored byte-for-byte by `XSK_PROBE_MARKER` in `xsk_probe.h`
/// for the two C reproducers.
const PROBE_MARKER: &[u8] = b"xsk-test-probe";

/// Does this received frame carry our probe marker?
///
/// WHY THIS EXISTS. The XDP program redirects EVERY packet on the queue to the
/// XSK — `xdp_pass_redirect.c` looks the queue up in the xskmap and redirects
/// unconditionally, with no filter. So the receive counters counted ALL traffic
/// on the interface, not the traffic this tool generated.
///
/// That made the PASS criterion unable to detect the bug the tool exists to
/// detect. `rx2 > 0` was satisfied by any background frame — an ARP, an IPv6
/// RA or MLD report, a stray broadcast — so a rebind that was completely broken
/// still reported PASS as long as the link carried any chatter at all. On a
/// live interface IPv6 multicast alone is usually enough.
///
/// A substring scan rather than a parse at fixed offsets: the frame is
/// Ethernet + IP + UDP + payload and the header sizes vary (VLAN tags, IPv4
/// options, v4 vs v6), so a fixed offset would silently stop matching on a
/// tagged or optioned link and reintroduce the false FAIL. Cost is irrelevant
/// — this is a repro tool, not a dataplane.
fn is_probe_frame(frame: &[u8]) -> bool {
    frame
        .windows(PROBE_MARKER.len())
        .any(|w| w == PROBE_MARKER)
}

#[derive(Debug, PartialEq, Eq)]
struct CliConfig {
    iface: String,
    queue: u32,
    use_copy: bool,
    peer_netns: Option<String>,
    probe_target: Option<[u8; 4]>,
    probe_port: u16,
    duration_secs: u64,
}

/// Pure validator (#19574 E17-R7-F2): reject unspecified (0.0.0.0), loopback
/// (127.0.0.0/8), and any IPv4 address owned locally in the sender's network
/// namespace. In Linux output routing, a local-owned destination matches
/// RTN_LOCAL and loops back internally without ever traversing NIC RX or XDP.
fn validate_probe_target(target: [u8; 4], local_ips: &[[u8; 4]]) -> Result<(), String> {
    if target == [0, 0, 0, 0] {
        return Err("probe target 0.0.0.0 is unspecified".to_string());
    }
    if target[0] == 127 {
        return Err(format!(
            "refusing loopback probe target {} (127.0.0.0/8 never crosses NIC RX/XDP)",
            Ipv4Addr::from(target)
        ));
    }
    if local_ips.contains(&target) {
        return Err(format!(
            "refusing local-owned probe target {} (Linux routes RTN_LOCAL onto loopback, \
             bypassing NIC RX/XDP)",
            Ipv4Addr::from(target)
        ));
    }
    Ok(())
}

/// Pure validator (#19574 E17-R7-F2): reject when `--peer-netns` resolves to
/// the caller's own network namespace (same `(st_dev, st_ino)`).
fn validate_peer_netns_identity(
    self_ns: (u64, u64),
    peer_ns: (u64, u64),
) -> Result<(), String> {
    if self_ns == peer_ns {
        return Err(
            "--peer-netns refers to the current network namespace; peer probes must \
             originate from a distinct netns"
                .to_string(),
        );
    }
    Ok(())
}

fn parse_args_with_locals(
    args: &[String],
    local_ips: &[[u8; 4]],
) -> Result<CliConfig, String> {
    if args.len() < 3 {
        return Err(format!(
            "Usage: {} <interface> <queue> [--copy] \
             [--peer-netns <ns> --probe-target <ipv4>] \
             [--probe-port <port>] [--duration-secs <secs>]",
            args.first().map(String::as_str).unwrap_or("xsk-rebind-test")
        ));
    }
    let iface = args[1].clone();
    let queue: u32 = args[2]
        .parse()
        .map_err(|_| format!("queue must be u32, got '{}'", args[2]))?;

    let mut use_copy = false;
    let mut peer_netns: Option<String> = None;
    let mut probe_target_str: Option<String> = None;
    let mut probe_port = DEFAULT_PROBE_PORT;
    let mut duration_secs = DEFAULT_DURATION_SECS;

    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--copy" | "copy" => {
                use_copy = true;
                i += 1;
            }
            "zerocopy" => {
                use_copy = false;
                i += 1;
            }
            "--peer-netns" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--peer-netns requires a value".to_string())?;
                if val.is_empty() || val.starts_with("--") {
                    return Err(format!("invalid --peer-netns value '{}'", val));
                }
                peer_netns = Some(val.clone());
                i += 2;
            }
            "--probe-target" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--probe-target requires an IPv4 address".to_string())?;
                probe_target_str = Some(val.clone());
                i += 2;
            }
            "--probe-port" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--probe-port requires a port number".to_string())?;
                let parsed: u16 = val
                    .parse()
                    .map_err(|_| format!("invalid --probe-port '{}'", val))?;
                if parsed == 0 {
                    return Err("--probe-port must be in 1..65535".to_string());
                }
                probe_port = parsed;
                i += 2;
            }
            "--duration-secs" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--duration-secs requires a value".to_string())?;
                let parsed: u64 = val
                    .parse()
                    .map_err(|_| format!("invalid --duration-secs '{}'", val))?;
                if parsed == 0 || parsed > 300 {
                    return Err("--duration-secs must be in 1..300".to_string());
                }
                duration_secs = parsed;
                i += 2;
            }
            other => {
                return Err(format!("unknown argument: {}", other));
            }
        }
    }

    let probe_target = match (&peer_netns, &probe_target_str) {
        (None, None) => None,
        (Some(_), None) => {
            return Err("--peer-netns requires --probe-target <ipv4>".to_string());
        }
        (None, Some(target_s)) => {
            let ip: Ipv4Addr = target_s
                .parse()
                .map_err(|_| format!("invalid IPv4 --probe-target '{}'", target_s))?;
            if let Err(local_reason) = validate_probe_target(ip.octets(), local_ips) {
                return Err(format!(
                    "{}; pass --peer-netns <ns> or inject probes from an external peer",
                    local_reason
                ));
            }
            return Err(format!(
                "refusing local-netns probe generator for {} without --peer-netns <ns> \
                 (local TX does not enter tested NIC RX/XDP)",
                ip
            ));
        }
        (Some(_), Some(target_s)) => {
            let ip: Ipv4Addr = target_s
                .parse()
                .map_err(|_| format!("invalid IPv4 --probe-target '{}'", target_s))?;
            // Reject 0.0.0.0 and 127.0.0.0/8 upfront; peer-local check runs inside
            // the peer netns after setns().
            validate_probe_target(ip.octets(), &[])?;
            Some(ip.octets())
        }
    };

    Ok(CliConfig {
        iface,
        queue,
        use_copy,
        peer_netns,
        probe_target,
        probe_port,
        duration_secs,
    })
}

trait RawErrno: std::fmt::Display {
    fn raw_errno(&self) -> libc::c_int;
}

impl RawErrno for xdpilone::Errno {
    fn raw_errno(&self) -> libc::c_int {
        self.get_raw()
    }
}

/// Bind the AF_XDP socket with transient-EBUSY retry, verify the bound mode
/// (fail-closed if zero-copy was requested and not active), and ONLY THEN
/// register the socket fd in `xsk_map`.
///
/// #19574 E17-R7-F1: `xdpilone::Umem::rx_tx()` configures rings and mmap
/// offsets without calling `libc::bind(2)`. Registering an unbound XSK in
/// `xsk_map` causes `xdp_pass_redirect` to redirect every ingress frame into an
/// unbound socket (`xsk_rcv_check` -> `-ENXIO` drop), blackholing the queue
/// while `rx` remains 0. Enforcing bind -> mode-verify -> register in one
/// helper ensures a failed bind or unexpected mode downgrade never inserts an
/// unverified/unbound fd into `xsk_map`.
fn bind_and_register_xsk<B, Q, R, E>(
    mut bind_fn: B,
    mut query_mode_fn: Q,
    mut register_fn: R,
    use_copy: bool,
    attempts: usize,
    retry_delay: Duration,
) -> Result<&'static str, String>
where
    B: FnMut() -> Result<(), E>,
    Q: FnMut() -> Option<&'static str>,
    R: FnMut() -> Result<(), String>,
    E: RawErrno,
{
    let max_attempts = attempts.max(1);
    for attempt in 0..max_attempts {
        match bind_fn() {
            Ok(()) => break,
            Err(err) => {
                if attempt + 1 < max_attempts && err.raw_errno() == libc::EBUSY {
                    if !retry_delay.is_zero() {
                        std::thread::sleep(retry_delay);
                    }
                    continue;
                }
                return Err(format!("umem.bind failed: {}", err));
            }
        }
    }

    let actual_mode = query_mode_fn();
    if !use_copy && actual_mode != Some("zero-copy") {
        return Err(format!(
            "zero-copy requested but bound XSK reported actual={} — failing closed \
             without registering in xsk_map",
            actual_mode.unwrap_or("unknown")
        ));
    }

    register_fn()?;
    Ok(actual_mode.unwrap_or("unknown"))
}

// UAPI XDP attach flags (linux/if_link.h).
const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
const XDP_FLAGS_REPLACE: u32 = 1 << 4;

/// #4906 HC-101: RAII guard around the XDP attach so the program is (a) never
/// attached over an existing one and (b) always detached — but only if it is
/// still ours — even if a later step panics. The previous code attached with
/// flags=0 (silently replacing whatever was on the interface, e.g. the firewall
/// dataplane) and detached to prog=-1 unconditionally; a panic after attach also
/// skipped the manual detach entirely, potentially stripping the NIC of its XDP
/// program.
struct XdpAttachment {
    ifindex: i32,
    prog_fd: i32,
}

impl XdpAttachment {
    fn attach(ifindex: u32, prog_fd: i32) -> io::Result<Self> {
        // UPDATE_IF_NOEXIST => -EBUSY if a program is already attached, so we
        // never clobber the firewall's redirect program.
        let rc = unsafe {
            libbpf_sys::bpf_xdp_attach(
                ifindex as i32,
                prog_fd,
                XDP_FLAGS_UPDATE_IF_NOEXIST,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(-rc));
        }
        Ok(XdpAttachment {
            ifindex: ifindex as i32,
            prog_fd,
        })
    }
}

impl Drop for XdpAttachment {
    fn drop(&mut self) {
        // XDP_FLAGS_REPLACE + old_prog_fd => the kernel only detaches if the
        // hook still holds OUR program; if something else took it over, the
        // detach is refused and their program is left intact.
        let mut opts: libbpf_sys::bpf_xdp_attach_opts = unsafe { std::mem::zeroed() };
        opts.sz = std::mem::size_of::<libbpf_sys::bpf_xdp_attach_opts>() as _;
        opts.old_prog_fd = self.prog_fd;
        let rc = unsafe { libbpf_sys::bpf_xdp_detach(self.ifindex, XDP_FLAGS_REPLACE, &opts) };
        if rc != 0 {
            eprintln!(
                "  XDP detach skipped/failed ({}) — hook not ours anymore",
                io::Error::from_raw_os_error(-rc)
            );
        } else {
            eprintln!("  XDP detached");
        }
    }
}

struct PeerProbeHandle {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PeerProbeHandle {
    fn stop_and_join(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn current_netns_ipv4_addrs() -> io::Result<Vec<[u8; 4]>> {
    let mut ifas: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifas) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut cur = ifas;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() && unsafe { (*ifa.ifa_addr).sa_family } == libc::AF_INET as u16 {
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            out.push(sin.sin_addr.s_addr.to_ne_bytes());
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifas) };
    Ok(out)
}

fn open_distinct_peer_netns(peer_netns: &str) -> Result<libc::c_int, String> {
    let path = if peer_netns.starts_with('/') {
        peer_netns.to_string()
    } else {
        format!("/var/run/netns/{}", peer_netns)
    };
    let self_meta = std::fs::metadata("/proc/self/ns/net")
        .map_err(|e| format!("stat /proc/self/ns/net failed: {}", e))?;
    // Open first and fstat the open fd (`file.metadata()`) to avoid any
    // stat -> open TOCTOU window between validation and `setns()`.
    let file = std::fs::File::open(&path)
        .map_err(|e| format!("open peer netns '{}' failed: {}", path, e))?;
    let peer_meta = file
        .metadata()
        .map_err(|e| format!("fstat peer netns '{}' failed: {}", path, e))?;
    validate_peer_netns_identity(
        (self_meta.dev(), self_meta.ino()),
        (peer_meta.dev(), peer_meta.ino()),
    )?;
    Ok(file.into_raw_fd())
}

/// Start a probe sender thread switched into `peer_netns` via `setns(CLONE_NEWNET)`.
///
/// Validates both that `peer_netns` is distinct from the caller's netns AND that
/// `target` is not owned locally inside `peer_netns` before sending any packets.
fn start_peer_probe_generator(
    peer_netns: &str,
    target: [u8; 4],
    port: u16,
) -> Result<PeerProbeHandle, String> {
    let ns_fd = open_distinct_peer_netns(peer_netns)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let (tx, rx) = mpsc::sync_channel::<Result<(), String>>(1);
    let peer_name = peer_netns.to_string();

    let handle = std::thread::spawn(move || {
        let rc = unsafe { libc::setns(ns_fd, libc::CLONE_NEWNET) };
        unsafe { libc::close(ns_fd) };
        if rc != 0 {
            let _ = tx.send(Err(format!(
                "setns({}) failed: {}",
                peer_name,
                io::Error::last_os_error()
            )));
            return;
        }
        let peer_locals = match current_netns_ipv4_addrs() {
            Ok(ips) => ips,
            Err(e) => {
                let _ = tx.send(Err(format!(
                    "getifaddrs in peer netns '{}' failed: {}",
                    peer_name, e
                )));
                return;
            }
        };
        if let Err(e) = validate_probe_target(target, &peer_locals) {
            let _ = tx.send(Err(format!("in peer netns '{}': {}", peer_name, e)));
            return;
        }
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            let _ = tx.send(Err(format!(
                "peer UDP socket failed: {}",
                io::Error::last_os_error()
            )));
            return;
        }
        let _ = tx.send(Ok(()));

        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_port = port.to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes(target);

        let payload = PROBE_MARKER;
        while !stop_clone.load(Ordering::Relaxed) {
            unsafe {
                libc::sendto(
                    fd,
                    payload.as_ptr() as _,
                    payload.len(),
                    libc::MSG_DONTWAIT,
                    &sa as *const libc::sockaddr_in as _,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        unsafe { libc::close(fd) };
    });

    match rx.recv() {
        Ok(Ok(())) => Ok(PeerProbeHandle {
            stop,
            handle: Some(handle),
        }),
        Ok(Err(e)) => {
            let _ = handle.join();
            Err(e)
        }
        Err(_) => {
            let _ = handle.join();
            Err("peer probe generator thread exited unexpectedly".to_string())
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let local_ips = current_netns_ipv4_addrs().unwrap_or_default();
    let cli = match parse_args_with_locals(&args, &local_ips) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{}", msg);
            std::process::exit(1);
        }
    };

    let iface = cli.iface.as_str();
    let queue = cli.queue;
    let use_copy = cli.use_copy;
    let mode_str = if use_copy { "COPY" } else { "ZERO-COPY" };
    let phase_duration = Duration::from_secs(cli.duration_secs);

    let ifindex = if_nametoindex(iface);
    if ifindex == 0 {
        eprintln!("interface {} not found", iface);
        std::process::exit(1);
    }

    // #19574 E17-R7-F2: never generate self-addressed local UDP traffic (Linux
    // routes local-owned IPv4 via RTN_LOCAL onto loopback, bypassing NIC RX and
    // XDP). Either start a validated distinct-netns peer probe sender or rely
    // on an external peer injecting frames carrying PROBE_MARKER.
    let peer_probe = match (&cli.peer_netns, cli.probe_target) {
        (Some(ns), Some(target)) => {
            match start_peer_probe_generator(ns, target, cli.probe_port) {
                Ok(h) => {
                    eprintln!(
                        "=== Probe source: peer netns {} -> {}:{} (marker \"{}\") ===",
                        ns,
                        Ipv4Addr::from(target),
                        cli.probe_port,
                        String::from_utf8_lossy(PROBE_MARKER)
                    );
                    Some(h)
                }
                Err(e) => {
                    eprintln!("peer probe generator error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        _ => {
            eprintln!(
                "=== Probe source: external peer (no local loopback generator; \
                 expecting marker \"{}\") ===",
                String::from_utf8_lossy(PROBE_MARKER)
            );
            None
        }
    };

    // Load XDP program
    eprintln!(
        "=== Loading standalone XDP program on {} (ifindex {}) ===",
        iface, ifindex
    );
    let (prog_fd, map_fd) = load_xdp_prog();
    eprintln!("  prog_fd={} xsk_map_fd={}", prog_fd, map_fd);

    // Attach XDP (RAII: refuses to replace an existing program; detaches — only
    // if still ours — on drop, including on panic unwind). #4906 HC-101.
    let xdp = match XdpAttachment::attach(ifindex, prog_fd) {
        Ok(x) => x,
        Err(e) => {
            if e.raw_os_error() == Some(libc::EBUSY) {
                eprintln!(
                    "  interface already has an XDP program; refusing to replace \
                     it (would clobber the firewall dataplane). Detach it first \
                     if this is intended."
                );
            } else {
                eprintln!("  bpf_xdp_attach failed: {}", e);
            }
            if let Some(h) = peer_probe {
                h.stop_and_join();
            }
            unsafe { libc::close(prog_fd) };
            unsafe { libc::close(map_fd) };
            std::process::exit(1);
        }
    };
    eprintln!("  XDP attached");

    eprintln!(
        "\n=== Phase 1: Initial bind ({}) on {} queue {} ===",
        mode_str, iface, queue
    );
    let rx1 = match run_xsk_phase(iface, queue, map_fd, use_copy, phase_duration) {
        Ok(rx) => {
            eprintln!("Phase 1 rx: {}", rx);
            rx
        }
        Err(e) => {
            eprintln!("Phase 1 failed: {}", e);
            if let Some(h) = peer_probe {
                h.stop_and_join();
            }
            drop(xdp);
            unsafe { libc::close(prog_fd) };
            unsafe { libc::close(map_fd) };
            eprintln!("\nRESULT: FAIL  (phase 1 bind/setup failed)");
            std::process::exit(1);
        }
    };

    // #4906 HC-090: only run the rebind phase if the link actually cycled. The
    // previous code ignored `ip link` failures (missing binary, no capability,
    // interface refusal) and proceeded to phase 2 regardless — turning a no-op
    // into a misleading PASS/FAIL. Command::new does not use a shell, so the
    // interface name is never interpreted; here we additionally check status.
    eprintln!("\n=== Link DOWN/UP on {} ===", iface);
    eprintln!("  ip link set {} down", iface);
    let down_ok = std::process::Command::new("ip")
        .args(["link", "set", iface, "down"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let link_cycled = if down_ok {
        std::thread::sleep(Duration::from_millis(200));
        eprintln!("  ip link set {} up", iface);
        std::process::Command::new("ip")
            .args(["link", "set", iface, "up"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else {
        false
    };

    let mut rx2 = 0u64;
    let mut phase2_err: Option<String> = None;
    if link_cycled {
        eprintln!("  waiting 500ms for NIC reinit...");
        std::thread::sleep(Duration::from_millis(500));
        // XDP program survives link cycle (it's attached to the netdev)
        eprintln!(
            "\n=== Phase 2: Rebind ({}) on {} queue {} ===",
            mode_str, iface, queue
        );
        match run_xsk_phase(iface, queue, map_fd, use_copy, phase_duration) {
            Ok(rx) => {
                rx2 = rx;
                eprintln!("Phase 2 rx: {}", rx2);
            }
            Err(e) => {
                eprintln!("Phase 2 failed: {}", e);
                phase2_err = Some(e);
            }
        }
    } else {
        eprintln!(
            "Link DOWN/UP cycle did not complete — skipping phase 2 (rebind); \
             result is INCONCLUSIVE."
        );
    }

    // Stop peer probe generator
    if let Some(h) = peer_probe {
        h.stop_and_join();
    }

    // Detach XDP explicitly (drop runs the REPLACE-guarded detach) BEFORE we
    // close prog_fd — the detach's old_prog_fd check needs a valid fd — and
    // before process::exit, which would otherwise skip the Drop.
    drop(xdp);
    unsafe { libc::close(prog_fd) };
    unsafe { libc::close(map_fd) };

    eprintln!();
    let code = if !link_cycled {
        eprintln!(
            "RESULT: INCONCLUSIVE  (link DOWN/UP did not run)  phase1_rx={}",
            rx1
        );
        2
    } else if let Some(err) = phase2_err {
        eprintln!(
            "RESULT: FAIL  (phase 2 bind/setup failed: {})  phase1_rx={} phase2_rx=0",
            err, rx1
        );
        1
    } else if rx1 > 0 && rx2 > 0 {
        eprintln!("RESULT: PASS  phase1_rx={} phase2_rx={}", rx1, rx2);
        0
    } else if rx1 > 0 && rx2 == 0 {
        eprintln!(
            "RESULT: FAIL  (broken after link cycle)  phase1_rx={} phase2_rx=0",
            rx1
        );
        1
    } else if rx1 == 0 {
        eprintln!(
            "RESULT: FAIL  (no rx even on initial bind)  phase1_rx=0 phase2_rx={}",
            rx2
        );
        1
    } else {
        eprintln!("RESULT: UNEXPECTED  phase1_rx={} phase2_rx={}", rx1, rx2);
        1
    };
    std::process::exit(code);
}

fn query_bound_xsk_mode(fd: libc::c_int) -> Option<&'static str> {
    let mut opt = XdpOptions { flags: 0 };
    let mut optlen = std::mem::size_of::<XdpOptions>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_XDP,
            XDP_OPTIONS,
            (&mut opt as *mut XdpOptions).cast::<libc::c_void>(),
            &mut optlen,
        )
    };
    if rc != 0 || optlen as usize != std::mem::size_of::<XdpOptions>() {
        return None;
    }
    Some(if (opt.flags & XDP_OPTIONS_ZEROCOPY) != 0 {
        "zero-copy"
    } else {
        "copy"
    })
}

fn run_xsk_phase(
    iface: &str,
    queue: u32,
    xsk_map_fd: i32,
    use_copy: bool,
    duration: Duration,
) -> Result<u64, String> {
    let area_size = (FRAME_COUNT as usize) * (FRAME_SIZE as usize);
    let area_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            area_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if area_ptr == libc::MAP_FAILED {
        return Err(format!("mmap failed: {}", io::Error::last_os_error()));
    }
    let area_slice = NonNull::from(unsafe {
        &mut *std::ptr::slice_from_raw_parts_mut(area_ptr.cast::<u8>(), area_size)
    });

    // #4906 HC-091: keep every xdpilone owner (umem / socket / device / rx /
    // user) inside this block so they are all dropped BEFORE we munmap the
    // backing memory below. The previous code munmap'd `area_ptr` while these
    // owners were still in scope, so their Drop ran against memory that had
    // already been unmapped (teardown fault / race).
    let result: Result<u64, String> = (|| {
        let cfg = UmemConfig {
            fill_size: FRAME_COUNT,
            complete_size: FRAME_COUNT,
            frame_size: FRAME_SIZE,
            headroom: HEADROOM,
            flags: 0,
        };
        let umem = unsafe { Umem::new(cfg, area_slice) }
            .map_err(|e| format!("create umem: {}", e))?;

        let mut info = IfInfo::invalid();
        info.from_ifindex(if_nametoindex(iface))
            .map_err(|e| format!("ifindex lookup: {}", e))?;
        info.set_queue(queue);

        let sock = Socket::with_shared(&info, &umem)
            .map_err(|e| format!("create socket: {}", e))?;
        let mut device = umem
            .fq_cq(&sock)
            .map_err(|e| format!("create fq/cq: {}", e))?;

        let mut offsets = Vec::with_capacity(FRAME_COUNT as usize);
        for idx in 0..FRAME_COUNT {
            if let Some(frame) = umem.frame(BufIdx(idx)) {
                offsets.push(frame.offset);
            }
        }

        // Prime fill ring BEFORE bind (required by mlx5 zero-copy NAPI init).
        {
            let mut fill = device.fill(offsets.len() as u32);
            let inserted = fill.insert(offsets.iter().copied());
            fill.commit();
            eprintln!("  fill ring primed: {}/{}", inserted, offsets.len());
        }

        let bind_flags = if use_copy {
            SocketConfig::XDP_BIND_NEED_WAKEUP | SocketConfig::XDP_BIND_COPY
        } else {
            SocketConfig::XDP_BIND_NEED_WAKEUP | SocketConfig::XDP_BIND_ZEROCOPY
        };
        let sock_cfg = SocketConfig {
            rx_size: std::num::NonZeroU32::new(FRAME_COUNT),
            tx_size: std::num::NonZeroU32::new(256),
            bind_flags,
        };
        let user = umem
            .rx_tx(&sock, &sock_cfg)
            .map_err(|e| format!("configure rx/tx rings: {}", e))?;
        let mut rx = user
            .map_rx()
            .map_err(|e| format!("map rx ring: {}", e))?;
        let user_fd = user.as_raw_fd();
        let mode = if use_copy { "copy" } else { "zero-copy" };

        // #19574 E17-R7-F1: explicitly call `umem.bind(&user)` and verify
        // XDP_OPTIONS_ZEROCOPY BEFORE inserting `user_fd` into `xsk_map`.
        // `umem.rx_tx` only sets up rings/offsets and never calls `libc::bind(2)`.
        let actual_mode = bind_and_register_xsk(
            || umem.bind(&user),
            || query_bound_xsk_mode(user_fd),
            || xskmap_update(xsk_map_fd, queue, user_fd as u32),
            use_copy,
            BIND_RETRY_ATTEMPTS,
            BIND_RETRY_DELAY,
        )?;
        eprintln!(
            "  bound fd={} requested={} actual={}",
            user_fd, mode, actual_mode
        );
        eprintln!("  xskmap[{}] = fd {}", queue, user_fd);

        // Trigger NAPI
        for _ in 0..20 {
            let fd = device.as_raw_fd();
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            unsafe { libc::poll(&mut pfd, 1, 1) };
            unsafe {
                libc::sendto(
                    fd,
                    std::ptr::null(),
                    0,
                    libc::MSG_DONTWAIT,
                    std::ptr::null(),
                    0,
                )
            };
            std::thread::yield_now();
        }

        // Receive loop
        let start = Instant::now();
        let mut total_rx = 0u64;
        let mut foreign_rx = 0u64;
        let mut poll_count = 0u64;
        while start.elapsed() < duration {
            let available = rx.available();
            if available > 0 {
                // #4906 HC-069: capture the address of every descriptor we
                // actually consume, then release the RX reads and hand exactly
                // those frames (chunk-aligned base) back to the fill ring.
                let mut recv = rx.receive(available);
                let mut recycle: Vec<u64> = Vec::with_capacity(recv.capacity() as usize);
                while let Some(desc) = recv.read() {
                    // #6898 A10-b5-F1: count only OUR probes. Foreign frames are
                    // reported separately so "rx=0 with foreign traffic" and
                    // "silent link" stay distinguishable.
                    let end = (desc.addr as usize).saturating_add(desc.len as usize);
                    let is_ours = if end <= area_size {
                        let bytes = unsafe {
                            std::slice::from_raw_parts(
                                area_ptr.cast::<u8>().add(desc.addr as usize),
                                desc.len as usize,
                            )
                        };
                        is_probe_frame(bytes)
                    } else {
                        false
                    };
                    if is_ours {
                        total_rx += 1;
                    } else {
                        foreign_rx += 1;
                    }
                    recycle.push(desc.addr & !((FRAME_SIZE as u64) - 1));
                }
                recv.release();
                drop(recv);
                if !recycle.is_empty() {
                    let mut fill = device.fill(recycle.len() as u32);
                    fill.insert(recycle.iter().copied());
                    fill.commit();
                }
            } else {
                poll_count += 1;
                let fd = device.as_raw_fd();
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                unsafe { libc::poll(&mut pfd, 1, 10) };
            }
        }
        eprintln!(
            "  rx={} (probe frames)  foreign_rx={} (other traffic on this queue)  empty_polls={}",
            total_rx, foreign_rx, poll_count
        );

        // Deregister before the sockets/umem drop at the end of this block.
        xskmap_delete(xsk_map_fd, queue);
        Ok(total_rx)
    })();

    // Safe now: all UMEM/socket owners have been dropped above.
    unsafe { libc::munmap(area_ptr, area_size) };
    result
}

// --- BPF helpers ---

fn load_xdp_prog() -> (i32, i32) {
    // #4906 HC-025: load the object straight from the compiled-in bytes with
    // bpf_object__open_mem instead of writing/reading a predictable
    // /tmp/xdp_pass_redirect.o.
    let obj = unsafe {
        libbpf_sys::bpf_object__open_mem(
            XDP_OBJ.as_ptr() as *const _,
            XDP_OBJ.len() as u64,
            std::ptr::null(),
        )
    };
    assert!(!obj.is_null(), "bpf_object__open_mem failed");

    // Load programs
    let rc = unsafe { libbpf_sys::bpf_object__load(obj) };
    assert_eq!(
        rc,
        0,
        "bpf_object__load failed: {}",
        io::Error::last_os_error()
    );

    // Find program
    let prog_name = CString::new("xdp_redirect_xsk").unwrap();
    let prog = unsafe { libbpf_sys::bpf_object__find_program_by_name(obj, prog_name.as_ptr()) };
    assert!(!prog.is_null(), "program not found");
    let prog_fd = unsafe { libbpf_sys::bpf_program__fd(prog) };
    assert!(prog_fd >= 0, "program fd invalid");

    // Find map
    let map_name = CString::new("xsk_map").unwrap();
    let map = unsafe { libbpf_sys::bpf_object__find_map_by_name(obj, map_name.as_ptr()) };
    assert!(!map.is_null(), "map not found");
    let map_fd = unsafe { libbpf_sys::bpf_map__fd(map) };
    assert!(map_fd >= 0, "map fd invalid");

    // Don't close obj — keep fds alive until detach.
    (prog_fd, map_fd)
}

fn xskmap_update(map_fd: i32, key: u32, value: u32) -> Result<(), String> {
    let rc = unsafe {
        libbpf_sys::bpf_map_update_elem(
            map_fd,
            &key as *const u32 as *const _,
            &value as *const u32 as *const _,
            0, // BPF_ANY
        )
    };
    if rc != 0 {
        return Err(format!(
            "xskmap_update(queue={}, fd={}) failed: {}",
            key,
            value,
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn xskmap_delete(map_fd: i32, key: u32) {
    unsafe {
        libbpf_sys::bpf_map_delete_elem(map_fd, &key as *const u32 as *const _);
    }
}

fn if_nametoindex(name: &str) -> u32 {
    let cname = CString::new(name).unwrap();
    unsafe { libc::if_nametoindex(cname.as_ptr()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A realistic redirected frame: Ethernet + IPv4 + UDP + payload. The
    /// marker sits at an OFFSET, which is the whole reason the matcher scans
    /// rather than reading a fixed position.
    fn framed(payload: &[u8], vlan_tagged: bool) -> Vec<u8> {
        let mut f = vec![0u8; 14];
        if vlan_tagged {
            // 802.1Q pushes every later header 4 bytes along — the case a
            // fixed-offset parse silently stops matching on.
            f.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]);
        }
        f.extend_from_slice(&[0u8; 20]); // IPv4 header
        f.extend_from_slice(&[0u8; 8]); // UDP header
        f.extend_from_slice(payload);
        f
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn probe_frame_is_recognised_at_any_offset() {
        assert!(is_probe_frame(&framed(PROBE_MARKER, false)));
        assert!(
            is_probe_frame(&framed(PROBE_MARKER, true)),
            "a VLAN tag shifts every header; a fixed-offset match would stop seeing our own \
             probes on a tagged link and report FAIL on a healthy rebind"
        );
    }

    /// THE CELL THIS FIX EXISTS FOR (#6898).
    ///
    /// The XDP program redirects every packet on the queue with no filter, so
    /// before #6898 the receive counters counted background traffic. `rx > 0`
    /// was therefore satisfiable by an ARP or an IPv6 RA while the tool's own
    /// probes were not arriving at all — which is the exact failure the
    /// reproducer exists to detect, reported as PASS.
    #[test]
    fn foreign_traffic_is_not_counted_as_a_probe() {
        // An IPv6 router advertisement is the realistic case: essentially every
        // live link carries them, so this is not an exotic input.
        let ra = framed(b"\x86\x00\x00\x00 router advertisement", false);
        assert!(
            !is_probe_frame(&ra),
            "background interface traffic must not satisfy the PASS criterion — that is what \
             made the reproducer unable to detect a broken rebind"
        );
        assert!(!is_probe_frame(&framed(b"", false)));
        assert!(!is_probe_frame(b"arp who-has"));
    }

    #[test]
    fn short_frames_do_not_panic() {
        // `windows(n)` on a slice shorter than n yields nothing — but a runt
        // frame reaching the matcher is a real possibility on a live queue, and
        // a panic here would take down the tool mid-run.
        for len in 0..PROBE_MARKER.len() {
            assert!(!is_probe_frame(&vec![0u8; len]));
        }
    }

    /// The generator and the matcher must use ONE marker definition.
    #[test]
    fn generator_and_matcher_share_one_marker() {
        assert!(
            is_probe_frame(&framed(PROBE_MARKER, false)),
            "the marker the generator sends must be the marker the receiver matches"
        );
    }

    /// #19574 E17-R7-F2: local-owned, loopback, and unspecified probe targets
    /// must be rejected because Linux routes them via RTN_LOCAL onto loopback,
    /// never traversing NIC RX or XDP.
    #[test]
    fn local_owned_and_loopback_probe_targets_are_rejected() {
        let local_ips = [[10, 0, 61, 1], [10, 200, 195, 2]];
        assert!(
            validate_probe_target([10, 0, 61, 1], &local_ips).is_err(),
            "local-owned IP must be refused (RTN_LOCAL loopback)"
        );
        assert!(
            validate_probe_target([127, 0, 0, 1], &local_ips).is_err(),
            "loopback IP must be refused"
        );
        assert!(
            validate_probe_target([0, 0, 0, 0], &local_ips).is_err(),
            "unspecified IP must be refused"
        );
        assert!(
            validate_probe_target([10, 200, 195, 1], &local_ips).is_ok(),
            "remote DUT IP not owned by peer netns must be accepted"
        );
    }

    /// #19574 E17-R7-F2: `--peer-netns` pointing to the caller's own netns
    /// would degenerate back into local-netns self-send and must be rejected.
    #[test]
    fn same_netns_peer_is_rejected() {
        assert!(validate_peer_netns_identity((4, 4026531992), (4, 4026531992)).is_err());
        assert!(validate_peer_netns_identity((4, 4026531992), (4, 4026532500)).is_ok());
    }

    /// #19574 E17-R7-F2: CLI must reject `--probe-target` without `--peer-netns`,
    /// reject `--peer-netns` without `--probe-target`, and reject unknown flags
    /// (such as the obsolete `--xsk-map-pin` previously shown in docs §5.4).
    #[test]
    fn cli_rejects_local_probe_target_without_peer_netns() {
        let locals = [[10, 0, 61, 1]];

        // External peer default (no generator flags) is accepted.
        let ext = parse_args_with_locals(&argv(&["xsk-rebind-test", "veth0", "0", "--copy"]), &locals)
            .expect("external peer mode must parse");
        assert!(ext.use_copy);
        assert_eq!(ext.peer_netns, None);
        assert_eq!(ext.probe_target, None);

        // Local target without --peer-netns must fail with RTN_LOCAL reason.
        let err = parse_args_with_locals(
            &argv(&["xsk-rebind-test", "veth0", "0", "--probe-target", "10.0.61.1"]),
            &locals,
        )
        .unwrap_err();
        assert!(
            err.contains("RTN_LOCAL") || err.contains("local-owned"),
            "unexpected error: {}",
            err
        );

        // --peer-netns without --probe-target must fail.
        assert!(parse_args_with_locals(
            &argv(&["xsk-rebind-test", "veth0", "0", "--peer-netns", "peer"]),
            &locals,
        )
        .is_err());

        // Valid peer-netns + target parses cleanly.
        let peer = parse_args_with_locals(
            &argv(&[
                "xsk-rebind-test",
                "veth0",
                "0",
                "--copy",
                "--peer-netns",
                "peer",
                "--probe-target",
                "10.200.195.1",
                "--duration-secs",
                "1",
            ]),
            &locals,
        )
        .expect("peer-netns mode must parse");
        assert_eq!(peer.peer_netns.as_deref(), Some("peer"));
        assert_eq!(peer.probe_target, Some([10, 200, 195, 1]));
        assert_eq!(peer.duration_secs, 1);

        // Unknown flags (e.g. docs §5.4's stale --xsk-map-pin) must be refused.
        assert!(parse_args_with_locals(
            &argv(&[
                "xsk-rebind-test",
                "ge-7-0-1",
                "0",
                "--xsk-map-pin",
                "/sys/fs/bpf/xpf/userspace_xsk_map"
            ]),
            &locals,
        )
        .is_err());
    }

    /// #19574 E17-R7-F1: `umem.bind(&user)` must succeed and mode verification
    /// must pass strictly BEFORE `xskmap_update` registers the socket fd; a
    /// bind failure or zero-copy mismatch must NOT leave an unbound/unverified
    /// socket in `xsk_map` (which blackholes the queue via -ENXIO).
    #[test]
    fn bind_must_succeed_before_xskmap_registration() {
        struct FakeErrno(libc::c_int, &'static str);
        impl std::fmt::Display for FakeErrno {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.1)
            }
        }
        impl RawErrno for FakeErrno {
            fn raw_errno(&self) -> libc::c_int {
                self.0
            }
        }

        // Transient raw EBUSY retries (independent of locale/strerror text),
        // queries mode after bind, and then registers.
        let order = std::cell::RefCell::new(Vec::<&'static str>::new());
        let mut bind_calls = 0usize;
        let actual = bind_and_register_xsk(
            || -> Result<(), FakeErrno> {
                bind_calls += 1;
                order.borrow_mut().push("bind");
                if bind_calls == 1 {
                    Err(FakeErrno(libc::EBUSY, "localized-busy-text"))
                } else {
                    Ok(())
                }
            },
            || {
                order.borrow_mut().push("query_mode");
                Some("zero-copy")
            },
            || {
                order.borrow_mut().push("register");
                Ok(())
            },
            false,
            3,
            Duration::ZERO,
        )
        .expect("transient raw EBUSY retry should succeed and register");
        assert_eq!(actual, "zero-copy");
        assert_eq!(*order.borrow(), vec!["bind", "bind", "query_mode", "register"]);

        // Permanent bind error (e.g. EOPNOTSUPP) must NOT query or register.
        let mut registered = false;
        let err = bind_and_register_xsk(
            || -> Result<(), FakeErrno> { Err(FakeErrno(libc::EOPNOTSUPP, "not supported")) },
            || Some("copy"),
            || {
                registered = true;
                Ok(())
            },
            true,
            3,
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(!registered, "unbound socket must never be inserted into xsk_map");
        assert!(err.contains("not supported"));

        // Zero-copy requested but actual mode is copy (or unknown): fail closed
        // BEFORE xskmap_update.
        for bad_mode in [Some("copy"), None] {
            let mut zc_registered = false;
            let err = bind_and_register_xsk(
                || -> Result<(), FakeErrno> { Ok(()) },
                || bad_mode,
                || {
                    zc_registered = true;
                    Ok(())
                },
                false,
                1,
                Duration::ZERO,
            )
            .unwrap_err();
            assert!(
                !zc_registered,
                "zero-copy mode mismatch ({:?}) must fail closed before xskmap_update",
                bad_mode
            );
            assert!(err.contains("failing closed"), "unexpected error: {}", err);
        }

        // Copy mode with None from getsockopt reports "unknown", never fabricates "copy".
        let unknown = bind_and_register_xsk(
            || -> Result<(), FakeErrno> { Ok(()) },
            || None,
            || Ok(()),
            true,
            1,
            Duration::ZERO,
        )
        .expect("copy mode with unknown getsockopt should succeed");
        assert_eq!(unknown, "unknown");
    }
}
