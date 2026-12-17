//! IEEE 802.1AX (802.3ad) Link Aggregation Control Protocol (LACP) engine.
//!
//! Implements the full protocol codec (LACPDU + Marker Responder) and state
//! machines (Receive, Selection, Partner-Refusal `RefuseWait`, Partner-Sync-
//! Aware `min_links`, Independent-Control Mux, Periodic, Transmit, and
//! Graceful Remove/Leave) with 100% pure safe Rust and deterministic monotonic
//! nanosecond timestamps (`u64`) for unit testing and production execution.

/// Slow-protocol Ethernet framing constants (IEEE 802.3 Annex 57A).
pub(crate) const ETHERTYPE_SLOW_PROTOCOLS: u16 = 0x8809;
pub(crate) const SUBTYPE_LACP: u8 = 1;
pub(crate) const SUBTYPE_MARKER: u8 = 2;
pub(crate) const LACP_PDU_LEN: usize = 110;
/// Whole untagged LACPDU/Marker frame length on the wire (14-byte Ethernet header + 110-byte PDU).
pub(crate) const LACP_FRAME_LEN: usize = 14 + LACP_PDU_LEN;

const TLV_ACTOR: u8 = 1;
const TLV_PARTNER: u8 = 2;
const TLV_COLLECTOR: u8 = 3;
const INFO_TLV_LEN: u8 = 20;
const COLLECTOR_TLV_LEN: u8 = 16;
const MARKER_INFO_TLV: u8 = 1;
const MARKER_RESP_TLV: u8 = 2;
const MARKER_INFO_LEN: u8 = 16;

/// Link-local Slow Protocols multicast MAC (`01:80:c2:00:00:02`).
/// Bridges never forward frames addressed here.
pub(crate) const SLOW_PROTOCOLS_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02];

/// IEEE 802.1AX-2014 6.4.4 protocol timers (in nanoseconds).
pub(crate) const FAST_PERIODIC_NS: u64 = 1_000_000_000;
pub(crate) const SLOW_PERIODIC_NS: u64 = 30_000_000_000;
pub(crate) const SHORT_TIMEOUT_NS: u64 = 3_000_000_000;
pub(crate) const LONG_TIMEOUT_NS: u64 = 90_000_000_000;
pub(crate) const AGGREGATE_WAIT_NS: u64 = 2_000_000_000;
pub(crate) const REFUSE_WAIT_NS: u64 = 6_000_000_000;
const ONE_SECOND_NS: u64 = 1_000_000_000;
const MAX_TX_PER_SECOND: u32 = 3;

/// Default LACP actor system priority and port priority per IEEE 802.1AX.
pub(crate) const DEFAULT_LACP_PRIORITY: u16 = 32768;

/// One-byte LACP actor/partner port state bitmask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LacpState(pub(crate) u8);

impl LacpState {
    pub(crate) const ACTIVITY: Self = Self(1 << 0);
    pub(crate) const TIMEOUT: Self = Self(1 << 1);
    pub(crate) const AGGREGATION: Self = Self(1 << 2);
    pub(crate) const SYNCHRONIZATION: Self = Self(1 << 3);
    pub(crate) const COLLECTING: Self = Self(1 << 4);
    pub(crate) const DISTRIBUTING: Self = Self(1 << 5);
    pub(crate) const DEFAULTED: Self = Self(1 << 6);
    pub(crate) const EXPIRED: Self = Self(1 << 7);

    #[inline]
    pub(crate) const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub(crate) const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub(crate) const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    pub(crate) fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    #[inline]
    pub(crate) fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    #[inline]
    pub(crate) const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Formats the 8 flags as `AFGSCDde`, with `-` for clear bits:
    /// A activity, F fast/short timeout, G aggregation, S sync,
    /// C collecting, D distributing, d defaulted, e expired.
    pub(crate) fn format_flags(self) -> String {
        const LETTERS: [u8; 8] = *b"AFGSCDde";
        let mut out = [b'-'; 8];
        for i in 0..8 {
            if (self.0 & (1 << i)) != 0 {
                out[i] = LETTERS[i];
            }
        }
        // SAFETY-FREE: all bytes are ASCII (`AFGSCDde-`).
        String::from_utf8(out.to_vec()).unwrap_or_else(|_| "--------".to_string())
    }
}

/// Actor or Partner TLV information carried in an LACPDU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LacpInfo {
    pub(crate) system_priority: u16,
    pub(crate) system: [u8; 6],
    pub(crate) key: u16,
    pub(crate) port_priority: u16,
    pub(crate) port: u16,
    pub(crate) state: LacpState,
}

impl LacpInfo {
    /// Reports whether two Infos identify the same port of the same system with
    /// the same operational key and aggregation capability.
    #[inline]
    pub(crate) fn same_link(&self, other: &Self) -> bool {
        self.port == other.port
            && self.port_priority == other.port_priority
            && self.system == other.system
            && self.system_priority == other.system_priority
            && self.key == other.key
            && self.state.contains(LacpState::AGGREGATION)
                == other.state.contains(LacpState::AGGREGATION)
    }
}

/// Decoded IEEE 802.1AX version 1+ LACPDU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LacpPdu {
    pub(crate) actor: LacpInfo,
    pub(crate) partner: LacpInfo,
    pub(crate) collector_max_delay: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LacpParseError {
    ShortFrame,
    NotSlowProtocol,
    NotLacpSubtype,
    ZeroVersion,
    MalformedTlv,
}

/// Lock-free O(1) inline check for untagged Ethernet Slow Protocols (`0x8809`).
#[inline(always)]
pub(crate) fn is_slow_protocol_frame(frame: &[u8]) -> bool {
    frame.len() >= 15 && frame[12] == 0x88 && frame[13] == 0x09
}

/// Returns the slow-protocol subtype of an untagged Ethernet frame, if it is one.
#[inline]
pub(crate) fn slow_protocol_subtype(frame: &[u8]) -> Option<u8> {
    if !is_slow_protocol_frame(frame) {
        return None;
    }
    Some(frame[14])
}

fn read_be_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn get_info(b: &[u8]) -> LacpInfo {
    LacpInfo {
        system_priority: read_be_u16(b, 0),
        system: [b[2], b[3], b[4], b[5], b[6], b[7]],
        key: read_be_u16(b, 8),
        port_priority: read_be_u16(b, 10),
        port: read_be_u16(b, 12),
        state: LacpState(b[14]),
    }
}

fn put_info(dst: &mut [u8], info: &LacpInfo) {
    dst[0..2].copy_from_slice(&info.system_priority.to_be_bytes());
    dst[2..8].copy_from_slice(&info.system);
    dst[8..10].copy_from_slice(&info.key.to_be_bytes());
    dst[10..12].copy_from_slice(&info.port_priority.to_be_bytes());
    dst[12..14].copy_from_slice(&info.port.to_be_bytes());
    dst[14] = info.state.bits();
    // Bytes 15..18 are reserved (zero).
}

/// Decodes a version 1+ LACPDU from an untagged Ethernet frame.
///
/// Accepts any version >= 1 and ignores trailing TLVs beyond collector per
/// IEEE 802.1AX forward-compatibility rules. Collector and terminator TLVs are
/// optional on RX.
pub(crate) fn parse_lacpdu(frame: &[u8]) -> Result<LacpPdu, LacpParseError> {
    if frame.len() < 15 {
        return Err(LacpParseError::ShortFrame);
    }
    if frame[12] != 0x88 || frame[13] != 0x09 {
        return Err(LacpParseError::NotSlowProtocol);
    }
    if frame[14] != SUBTYPE_LACP {
        return Err(LacpParseError::NotLacpSubtype);
    }
    let b = &frame[14..];
    if b.len() < 2 + 2 * usize::from(INFO_TLV_LEN) {
        return Err(LacpParseError::ShortFrame);
    }
    if b[1] == 0 {
        return Err(LacpParseError::ZeroVersion);
    }
    let partner_off = 2 + usize::from(INFO_TLV_LEN);
    if b[2] != TLV_ACTOR
        || b[3] != INFO_TLV_LEN
        || b[partner_off] != TLV_PARTNER
        || b[partner_off + 1] != INFO_TLV_LEN
    {
        return Err(LacpParseError::MalformedTlv);
    }
    let actor = get_info(&b[4..]);
    let partner = get_info(&b[4 + usize::from(INFO_TLV_LEN)..]);
    let mut collector_max_delay = 0u16;
    let collector_off = 2 + 2 * usize::from(INFO_TLV_LEN);
    if b.len() >= collector_off + 4
        && b[collector_off] == TLV_COLLECTOR
        && b[collector_off + 1] == COLLECTOR_TLV_LEN
    {
        collector_max_delay = read_be_u16(b, collector_off + 2);
    }
    Ok(LacpPdu {
        actor,
        partner,
        collector_max_delay,
    })
}

/// Encodes a version 1 LACPDU into a fixed 124-byte Ethernet frame (stack-allocated, zero heap allocs).
pub(crate) fn encode_lacpdu(pdu: &LacpPdu, src_mac: [u8; 6]) -> [u8; LACP_FRAME_LEN] {
    let mut out = [0u8; LACP_FRAME_LEN];
    out[0..6].copy_from_slice(&SLOW_PROTOCOLS_MAC);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETHERTYPE_SLOW_PROTOCOLS.to_be_bytes());

    let b = &mut out[14..];
    b[0] = SUBTYPE_LACP;
    b[1] = 1; // version 1
    b[2] = TLV_ACTOR;
    b[3] = INFO_TLV_LEN;
    put_info(&mut b[4..22], &pdu.actor);

    let partner_off = 2 + usize::from(INFO_TLV_LEN);
    b[partner_off] = TLV_PARTNER;
    b[partner_off + 1] = INFO_TLV_LEN;
    put_info(&mut b[partner_off + 2..partner_off + 20], &pdu.partner);

    let collector_off = 2 + 2 * usize::from(INFO_TLV_LEN);
    b[collector_off] = TLV_COLLECTOR;
    b[collector_off + 1] = COLLECTOR_TLV_LEN;
    b[collector_off + 2..collector_off + 4].copy_from_slice(&pdu.collector_max_delay.to_be_bytes());
    // Remainder is Terminator TLV (0, 0) + 50 zero reserved bytes.
    out
}

/// Builds a Marker Response frame answering a Marker Information PDU (subtype 2, TLV type 1).
/// Returns `None` for anything other than a valid Marker Information request.
pub(crate) fn build_marker_response(
    frame: &[u8],
    src_mac: [u8; 6],
) -> Option<[u8; LACP_FRAME_LEN]> {
    if slow_protocol_subtype(frame) != Some(SUBTYPE_MARKER) {
        return None;
    }
    let b = &frame[14..];
    if b.len() < 2 + usize::from(MARKER_INFO_LEN)
        || b[1] == 0
        || b[2] != MARKER_INFO_TLV
        || b[3] != MARKER_INFO_LEN
    {
        return None;
    }
    let mut out = [0u8; LACP_FRAME_LEN];
    out[0..6].copy_from_slice(&SLOW_PROTOCOLS_MAC);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETHERTYPE_SLOW_PROTOCOLS.to_be_bytes());
    let copy_len = b.len().min(LACP_PDU_LEN);
    out[14..14 + copy_len].copy_from_slice(&b[..copy_len]);
    out[14 + 2] = MARKER_RESP_TLV;
    Some(out)
}

/// One bundle's LACP identity and behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LacpConfig {
    pub(crate) system: [u8; 6],
    pub(crate) system_priority: u16,
    pub(crate) key: u16,
    pub(crate) passive: bool,
    pub(crate) fast: bool,
}

/// One member link's static LACP parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LacpPortConfig {
    pub(crate) id: u16,
    pub(crate) number: u16,
    pub(crate) priority: u16,
    pub(crate) mac: [u8; 6],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LacpSelected {
    #[default]
    Unselected,
    Selected,
    Standby,
}

impl LacpSelected {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unselected => "unselected",
            Self::Selected => "selected",
            Self::Standby => "standby",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LacpRxState {
    #[default]
    PortDisabled,
    Expired,
    Defaulted,
    Current,
}

impl LacpRxState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::PortDisabled => "port-disabled",
            Self::Expired => "expired",
            Self::Defaulted => "defaulted",
            Self::Current => "current",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LacpMuxState {
    #[default]
    Detached,
    Waiting,
    Attached,
    Collecting,
    Distributing,
}

impl LacpMuxState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Detached => "detached",
            Self::Waiting => "waiting",
            Self::Attached => "attached",
            Self::Collecting => "collecting",
            Self::Distributing => "distributing",
        }
    }
}

/// One outgoing LACPDU or Marker Response queued for transmission on `port_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LacpTxFrame {
    pub(crate) port_id: u16,
    pub(crate) data: [u8; LACP_FRAME_LEN],
}

/// Per-member operational snapshot for CLI/gRPC/telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LacpPortStatus {
    pub(crate) id: u16,
    pub(crate) link_up: bool,
    pub(crate) actor: LacpInfo,
    pub(crate) partner: LacpInfo,
    pub(crate) rx: LacpRxState,
    pub(crate) mux: LacpMuxState,
    pub(crate) selected: LacpSelected,
    pub(crate) held_back: bool,
    pub(crate) rx_pdus: u64,
    pub(crate) tx_pdus: u64,
    pub(crate) rx_bad: u64,
    pub(crate) rx_loop: u64,
    pub(crate) rx_marker: u64,
    pub(crate) expiries: u64,
}

impl LacpPortStatus {
    /// Human-readable one-line state matching Teraplane `runner.LACPMemberState`.
    pub(crate) fn detail_state(&self, below_min_links: bool) -> String {
        let base = self.mux.as_str();
        if self.rx == LacpRxState::PortDisabled {
            return format!("{base} (link down)");
        }
        if self.rx_loop > 0 && self.actor.state.contains(LacpState::DEFAULTED) {
            return format!("{base} (looped)");
        }
        if self.held_back {
            return format!("{base} (held out of sync by the partner)");
        }
        if self.selected == LacpSelected::Standby && below_min_links {
            return format!("{base} (below min-links)");
        }
        if self.selected == LacpSelected::Standby {
            return format!("{base} (other partner)");
        }
        if self.rx == LacpRxState::Expired && self.rx_pdus > 0 {
            return format!("{base} (partner silent)");
        }
        if self.rx == LacpRxState::Expired {
            return format!("{base} (no partner yet)");
        }
        if self.actor.state.contains(LacpState::DEFAULTED) {
            return format!("{base} (no partner)");
        }
        base.to_string()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LagId {
    sys_prio: u16,
    system: [u8; 6],
    key: u16,
    solo: u32,
}

#[derive(Clone, Debug)]
struct LacpPort {
    cfg: LacpPortConfig,
    enabled: bool,
    actor: LacpInfo,
    partner: LacpInfo,
    rx: LacpRxState,
    rx_until_ns: u64,
    mux: LacpMuxState,
    wait_done_ns: u64,
    selected: LacpSelected,
    refused: bool,
    refusal: bool,
    refused_since_ns: Option<u64>,
    periodic_on: bool,
    periodic_ivl_ns: u64,
    periodic_next_ns: u64,
    ntt: bool,
    tx_window_ns: Option<u64>,
    tx_in_window: u32,
    marker_window_ns: Option<u64>,
    marker_in_window: u32,
    rx_pdus: u64,
    tx_pdus: u64,
    rx_bad: u64,
    rx_loop: u64,
    rx_marker: u64,
    expiries: u64,
}

const PARTNER_DEFAULT: LacpInfo = LacpInfo {
    system_priority: 0,
    system: [0u8; 6],
    key: 0,
    port_priority: 0,
    port: 0,
    state: LacpState::TIMEOUT,
};

impl LacpPort {
    #[inline]
    fn has_partner(&self) -> bool {
        !self.actor.state.contains(LacpState::DEFAULTED)
    }

    #[inline]
    fn lag_id(&self) -> LagId {
        let mut id = LagId {
            sys_prio: self.partner.system_priority,
            system: self.partner.system,
            key: self.partner.key,
            solo: 0,
        };
        if !self.partner.state.contains(LacpState::AGGREGATION) {
            id.solo = u32::from(self.cfg.number) + 1;
        }
        id
    }
}

/// IEEE 802.1AX LACP state machine for one link-aggregation bundle.
#[derive(Clone, Debug)]
pub(crate) struct LacpAggregator {
    cfg: LacpConfig,
    ports: Vec<LacpPort>,
    out: Vec<LacpTxFrame>,
    lag: LagId,
    has_lag: bool,
    left: bool,
    min_links: usize,
    below: bool,
}

impl LacpAggregator {
    pub(crate) fn new(cfg: LacpConfig) -> Self {
        Self {
            cfg,
            ports: Vec::new(),
            out: Vec::new(),
            lag: LagId::default(),
            has_lag: false,
            left: false,
            min_links: 0,
            below: false,
        }
    }

    pub(crate) fn config(&self) -> LacpConfig {
        self.cfg
    }

    pub(crate) fn min_links(&self) -> usize {
        self.min_links
    }

    pub(crate) fn is_below_min_links(&self) -> bool {
        self.below
    }

    fn find_idx(&self, id: u16) -> Option<usize> {
        self.ports.iter().position(|p| p.cfg.id == id)
    }

    /// Adds a member link (initially link-down). Idempotent for an already-present ID.
    pub(crate) fn add_port(&mut self, pc: LacpPortConfig) {
        if self.find_idx(pc.id).is_some() {
            return;
        }
        let mut state = LacpState::AGGREGATION.union(LacpState::DEFAULTED);
        if !self.cfg.passive {
            state.insert(LacpState::ACTIVITY);
        }
        if self.cfg.fast {
            state.insert(LacpState::TIMEOUT);
        }
        self.ports.push(LacpPort {
            cfg: pc,
            enabled: false,
            actor: LacpInfo {
                system_priority: self.cfg.system_priority,
                system: self.cfg.system,
                key: self.cfg.key,
                port_priority: pc.priority,
                port: pc.number,
                state,
            },
            partner: PARTNER_DEFAULT,
            rx: LacpRxState::PortDisabled,
            rx_until_ns: 0,
            mux: LacpMuxState::Detached,
            wait_done_ns: 0,
            selected: LacpSelected::Unselected,
            refused: false,
            refusal: false,
            refused_since_ns: None,
            periodic_on: false,
            periodic_ivl_ns: 0,
            periodic_next_ns: 0,
            ntt: false,
            tx_window_ns: None,
            tx_in_window: 0,
            marker_window_ns: None,
            marker_in_window: 0,
            rx_pdus: 0,
            tx_pdus: 0,
            rx_bad: 0,
            rx_loop: 0,
            rx_marker: 0,
            expiries: 0,
        });
    }

    /// Removes a member and queues a single immediate out-of-sync goodbye LACPDU
    /// (bypassing the rate limit) if the link was actively speaking LACP.
    pub(crate) fn remove_port(&mut self, id: u16) {
        if let Some(idx) = self.find_idx(id) {
            self.goodbye_idx(idx);
            self.ports.remove(idx);
        }
    }

    fn goodbye_idx(&mut self, idx: usize) {
        let left = self.left;
        let p = &mut self.ports[idx];
        p.selected = LacpSelected::Unselected;
        enter_detached(p);
        p.ntt = false;
        if !p.periodic_on || left {
            return;
        }
        p.tx_pdus += 1;
        let pdu = LacpPdu {
            actor: p.actor,
            partner: p.partner,
            collector_max_delay: 0,
        };
        let frame = encode_lacpdu(&pdu, p.cfg.mac);
        let port_id = p.cfg.id;
        self.out.push(LacpTxFrame {
            port_id,
            data: frame,
        });
    }

    /// Updates the minimum number of up, current, partner-accepted links
    /// required before any member joins the bundle.
    pub(crate) fn set_min_links(&mut self, n: usize, now_ns: u64) {
        if self.min_links == n {
            return;
        }
        self.min_links = n;
        self.run(now_ns);
    }

    /// Updates physical carrier state for a member link.
    pub(crate) fn set_link(&mut self, id: u16, up: bool, now_ns: u64) {
        if self.left {
            return;
        }
        let Some(idx) = self.find_idx(id) else {
            return;
        };
        if self.ports[idx].enabled == up {
            return;
        }
        let p = &mut self.ports[idx];
        p.enabled = up;
        if up {
            enter_expired(p, now_ns);
        } else {
            p.rx = LacpRxState::PortDisabled;
            p.selected = LacpSelected::Unselected;
            p.actor.state.remove(LacpState::EXPIRED);
            p.partner.state.remove(LacpState::SYNCHRONIZATION);
            p.refused = false;
            p.refusal = false;
            p.refused_since_ns = None;
            enter_detached(p);
        }
        self.run(now_ns);
    }

    /// Live-updates passive/active and fast/slow timeout mode without tearing down
    /// the bundle. Extends `rx_until_ns` to `LONG_TIMEOUT_NS` when switching from
    /// fast to slow on a current link so a healthy partner does not expire.
    pub(crate) fn set_mode(&mut self, passive: bool, fast: bool, now_ns: u64) {
        if self.cfg.passive == passive && self.cfg.fast == fast {
            return;
        }
        self.cfg.passive = passive;
        self.cfg.fast = fast;
        for p in &mut self.ports {
            p.actor.state.remove(LacpState::ACTIVITY);
            p.actor.state.remove(LacpState::TIMEOUT);
            if !passive {
                p.actor.state.insert(LacpState::ACTIVITY);
            }
            if fast {
                p.actor.state.insert(LacpState::TIMEOUT);
            } else if p.rx == LacpRxState::Current {
                p.rx_until_ns = now_ns.saturating_add(LONG_TIMEOUT_NS);
            }
            p.ntt = true;
        }
        self.run(now_ns);
    }

    /// Processes a received slow-protocol Ethernet frame on `id`.
    pub(crate) fn receive(&mut self, id: u16, frame: &[u8], now_ns: u64) {
        if self.left {
            return;
        }
        let Some(idx) = self.find_idx(id) else {
            return;
        };
        if !self.ports[idx].enabled {
            return;
        }
        if slow_protocol_subtype(frame) == Some(SUBTYPE_MARKER) {
            // Marker Response PDUs (TLV type 2) are silently ignored without
            // counting as bad frames (matching Teraplane `machine.go:322`).
            if frame.len() >= 14 + 2 + usize::from(MARKER_INFO_LEN)
                && frame[15] != 0
                && frame[16] == MARKER_RESP_TLV
                && frame[17] == MARKER_INFO_LEN
            {
                return;
            }
            let mac = self.ports[idx].cfg.mac;
            let Some(resp) = build_marker_response(frame, mac) else {
                self.ports[idx].rx_bad += 1;
                return;
            };
            let p = &mut self.ports[idx];
            if allowed(&mut p.marker_window_ns, &mut p.marker_in_window, now_ns) {
                p.rx_marker += 1;
                self.out.push(LacpTxFrame {
                    port_id: p.cfg.id,
                    data: resp,
                });
            }
            return;
        }
        let pdu = match parse_lacpdu(frame) {
            Ok(pdu) => pdu,
            Err(_) => {
                self.ports[idx].rx_bad += 1;
                return;
            }
        };
        if pdu.actor.system == self.cfg.system {
            // Looped back to our own bundle or duplicate system ID: never treat as a partner.
            self.ports[idx].rx_loop += 1;
            return;
        }
        self.ports[idx].rx_pdus += 1;
        record_pdu(&mut self.ports[idx], &pdu, now_ns);
        self.run(now_ns);
    }

    /// Advances protocol timers to `now_ns`.
    pub(crate) fn advance(&mut self, now_ns: u64) {
        self.run(now_ns);
    }

    /// Graceful shutdown: detaches every member and queues one out-of-sync
    /// goodbye LACPDU per speaking link. Freezes the aggregator afterwards.
    pub(crate) fn leave(&mut self, _now_ns: u64) {
        if self.left {
            return;
        }
        self.has_lag = false;
        self.below = false;
        for idx in 0..self.ports.len() {
            self.goodbye_idx(idx);
        }
        self.left = true;
    }

    /// Drains all queued outgoing LACPDUs and Marker Responses since the last call.
    pub(crate) fn drain_tx(&mut self) -> Vec<LacpTxFrame> {
        std::mem::take(&mut self.out)
    }

    /// Member IDs currently accepting RX frames, in configured member order.
    pub(crate) fn collecting(&self) -> Vec<u16> {
        self.with_state(LacpState::COLLECTING)
    }

    /// Member IDs currently transmitting TX frames, in configured member order.
    pub(crate) fn distributing(&self) -> Vec<u16> {
        self.with_state(LacpState::DISTRIBUTING)
    }

    fn with_state(&self, bit: LacpState) -> Vec<u16> {
        self.ports
            .iter()
            .filter(|p| p.actor.state.contains(bit))
            .map(|p| p.cfg.id)
            .collect()
    }

    /// Snapshot of every member's LACP state in configured member order.
    pub(crate) fn status(&self) -> Vec<LacpPortStatus> {
        self.ports
            .iter()
            .map(|p| LacpPortStatus {
                id: p.cfg.id,
                link_up: p.enabled,
                actor: p.actor,
                partner: p.partner,
                rx: p.rx,
                mux: p.mux,
                selected: p.selected,
                held_back: p.refused,
                rx_pdus: p.rx_pdus,
                tx_pdus: p.tx_pdus,
                rx_bad: p.rx_bad,
                rx_loop: p.rx_loop,
                rx_marker: p.rx_marker,
                expiries: p.expiries,
            })
            .collect()
    }

    fn run(&mut self, now_ns: u64) {
        if self.left {
            return;
        }
        for p in &mut self.ports {
            rx_timers(p, now_ns);
        }
        // Detach any link whose partner changed before selection assigns a new place.
        for p in &mut self.ports {
            if p.selected == LacpSelected::Unselected && p.mux != LacpMuxState::Detached {
                enter_detached(p);
            }
        }
        // Snapshot in-sync-elsewhere across all links before mutating held_back verdicts.
        let elsewhere: Vec<bool> = (0..self.ports.len())
            .map(|i| self.in_sync_elsewhere(i))
            .collect();
        for (i, p) in self.ports.iter_mut().enumerate() {
            update_held_back(p, elsewhere[i], now_ns);
        }
        self.selection();
        loop {
            let mut moved = false;
            for idx in 0..self.ports.len() {
                let all_ready = self.waiting_ready(now_ns);
                if mux_step(&mut self.ports[idx], all_ready, now_ns) {
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }
        for idx in 0..self.ports.len() {
            periodic(&mut self.ports[idx], now_ns);
            if let Some(frame) = transmit(&mut self.ports[idx], now_ns) {
                self.out.push(frame);
            }
        }
    }

    fn in_sync_elsewhere(&self, idx: usize) -> bool {
        let p = &self.ports[idx];
        if !p.has_partner() {
            return false;
        }
        let target_lag = p.lag_id();
        self.ports.iter().enumerate().any(|(j, q)| {
            j != idx
                && q.enabled
                && q.rx == LacpRxState::Current
                && q.has_partner()
                && q.partner.state.contains(LacpState::SYNCHRONIZATION)
                && q.lag_id() == target_lag
        })
    }

    fn waiting_ready(&self, now_ns: u64) -> bool {
        !self.ports.iter().any(|p| {
            p.mux == LacpMuxState::Waiting
                && p.selected == LacpSelected::Selected
                && now_ns < p.wait_done_ns
        })
    }

    fn selection(&mut self) {
        let mut cands: Vec<(LagId, usize)> = Vec::new();
        for p in &self.ports {
            if !p.enabled || !p.has_partner() {
                continue;
            }
            let id = p.lag_id();
            if let Some(entry) = cands.iter_mut().find(|(cid, _)| *cid == id) {
                entry.1 += 1;
            } else {
                cands.push((id, 1));
            }
        }
        let mut best: Option<usize> = None;
        for (i, &(id, count)) in cands.iter().enumerate() {
            let take = match best {
                None => true,
                Some(bi) => {
                    count > cands[bi].1
                        || (count == cands[bi].1 && self.has_lag && id == self.lag)
                }
            };
            if take {
                best = Some(i);
            }
        }
        if let Some(bi) = best {
            self.lag = cands[bi].0;
            self.has_lag = true;
        }
        // Partner-sync-aware min-links: count links up, current, belonging to the
        // chosen partner LAG, and not refused by that partner.
        let heard = self
            .ports
            .iter()
            .filter(|p| {
                p.enabled
                    && p.rx == LacpRxState::Current
                    && self.has_lag
                    && p.lag_id() == self.lag
                    && !p.refused
            })
            .count();
        self.below = self.min_links > 1 && heard < self.min_links;
        for p in &mut self.ports {
            if !p.enabled || p.rx == LacpRxState::PortDisabled || !p.has_partner() {
                p.selected = LacpSelected::Unselected;
            } else if self.has_lag && p.lag_id() == self.lag && !self.below {
                p.selected = LacpSelected::Selected;
            } else {
                p.selected = LacpSelected::Standby;
            }
        }
    }
}

fn enter_expired(p: &mut LacpPort, now_ns: u64) {
    p.rx = LacpRxState::Expired;
    p.partner.state.remove(LacpState::SYNCHRONIZATION);
    p.partner.state.insert(LacpState::TIMEOUT);
    p.rx_until_ns = now_ns.saturating_add(SHORT_TIMEOUT_NS);
    p.actor.state.insert(LacpState::EXPIRED);
    p.ntt = true;
}

fn rx_timers(p: &mut LacpPort, now_ns: u64) {
    if !p.enabled || now_ns < p.rx_until_ns {
        return;
    }
    match p.rx {
        LacpRxState::Current => {
            p.expiries += 1;
            enter_expired(p, now_ns);
        }
        LacpRxState::Expired => {
            p.rx = LacpRxState::Defaulted;
            p.selected = LacpSelected::Unselected;
            p.partner = PARTNER_DEFAULT;
            p.actor.state.insert(LacpState::DEFAULTED);
            p.actor.state.remove(LacpState::EXPIRED);
            p.ntt = true;
        }
        LacpRxState::PortDisabled | LacpRxState::Defaulted => {}
    }
}

fn record_pdu(p: &mut LacpPort, pdu: &LacpPdu, now_ns: u64) {
    if p.actor.state.contains(LacpState::DEFAULTED) || !pdu.actor.same_link(&p.partner) {
        p.selected = LacpSelected::Unselected;
        p.refused = false;
        p.refusal = false;
        p.refused_since_ns = None;
    }
    const TOLD_BITS: u8 = LacpState::ACTIVITY.bits()
        | LacpState::TIMEOUT.bits()
        | LacpState::SYNCHRONIZATION.bits()
        | LacpState::AGGREGATION.bits();
    if !pdu.partner.same_link(&p.actor)
        || ((pdu.partner.state.bits() ^ p.actor.state.bits()) & TOLD_BITS) != 0
    {
        p.ntt = true;
    }
    let maintained = pdu.actor.state.contains(LacpState::ACTIVITY)
        || (p.actor.state.contains(LacpState::ACTIVITY)
            && pdu.partner.state.contains(LacpState::ACTIVITY));
    let in_sync = pdu.actor.state.contains(LacpState::SYNCHRONIZATION)
        && maintained
        && (pdu.partner.same_link(&p.actor) || !pdu.actor.state.contains(LacpState::AGGREGATION));
    let stale = pdu.partner.same_link(&p.actor)
        && !pdu.partner.state.contains(LacpState::SYNCHRONIZATION)
        && !pdu
            .actor
            .state
            .intersects(LacpState::DEFAULTED.union(LacpState::EXPIRED));
    p.refusal = !in_sync && p.actor.state.contains(LacpState::SYNCHRONIZATION) && !stale;
    p.partner = pdu.actor;
    if in_sync {
        p.partner.state.insert(LacpState::SYNCHRONIZATION);
    } else {
        p.partner.state.remove(LacpState::SYNCHRONIZATION);
    }
    p.actor.state.remove(LacpState::DEFAULTED);
    p.actor.state.remove(LacpState::EXPIRED);
    p.rx = LacpRxState::Current;
    let timeout = if p.actor.state.contains(LacpState::TIMEOUT) {
        SHORT_TIMEOUT_NS
    } else {
        LONG_TIMEOUT_NS
    };
    p.rx_until_ns = now_ns.saturating_add(timeout);
}

fn update_held_back(p: &mut LacpPort, elsewhere: bool, now_ns: u64) {
    if !p.enabled
        || p.rx != LacpRxState::Current
        || p.partner.state.contains(LacpState::SYNCHRONIZATION)
    {
        p.refused = false;
        p.refusal = false;
        p.refused_since_ns = None;
    } else if p.refused {
        if !elsewhere {
            p.refused = false;
            p.refusal = false;
            p.refused_since_ns = None;
        }
    } else if !p.actor.state.contains(LacpState::SYNCHRONIZATION) {
        p.refusal = false;
        p.refused_since_ns = None;
    } else if !p.refusal || !elsewhere {
        p.refused_since_ns = None;
    } else {
        match p.refused_since_ns {
            None => p.refused_since_ns = Some(now_ns),
            Some(since) if now_ns.saturating_sub(since) >= REFUSE_WAIT_NS => {
                p.refused = true;
            }
            Some(_) => {}
        }
    }
}

fn enter_detached(p: &mut LacpPort) {
    p.mux = LacpMuxState::Detached;
    p.actor.state.remove(LacpState::SYNCHRONIZATION);
    p.actor.state.remove(LacpState::COLLECTING);
    p.actor.state.remove(LacpState::DISTRIBUTING);
    p.ntt = true;
}

fn mux_step(p: &mut LacpPort, all_waiting_ready: bool, now_ns: u64) -> bool {
    if !p.enabled || p.rx == LacpRxState::PortDisabled {
        if p.mux != LacpMuxState::Detached {
            enter_detached(p);
            return true;
        }
        return false;
    }
    let psync = p.partner.state.contains(LacpState::SYNCHRONIZATION);
    match p.mux {
        LacpMuxState::Detached => {
            if p.selected != LacpSelected::Unselected {
                p.mux = LacpMuxState::Waiting;
                p.wait_done_ns = now_ns.saturating_add(AGGREGATE_WAIT_NS);
                return true;
            }
        }
        LacpMuxState::Waiting => {
            if p.selected == LacpSelected::Unselected {
                enter_detached(p);
                return true;
            }
            if p.selected == LacpSelected::Selected && all_waiting_ready {
                p.mux = LacpMuxState::Attached;
                p.actor.state.insert(LacpState::SYNCHRONIZATION);
                p.ntt = true;
                return true;
            }
        }
        LacpMuxState::Attached => {
            if p.selected != LacpSelected::Selected {
                enter_detached(p);
                return true;
            }
            if psync {
                p.mux = LacpMuxState::Collecting;
                p.actor.state.insert(LacpState::COLLECTING);
                p.ntt = true;
                return true;
            }
        }
        LacpMuxState::Collecting => {
            if p.selected != LacpSelected::Selected || !psync {
                p.mux = LacpMuxState::Attached;
                p.actor.state.remove(LacpState::COLLECTING);
                p.ntt = true;
                return true;
            }
            if p.partner.state.contains(LacpState::COLLECTING) {
                p.mux = LacpMuxState::Distributing;
                p.actor.state.insert(LacpState::DISTRIBUTING);
                p.ntt = true;
                return true;
            }
        }
        LacpMuxState::Distributing => {
            if p.selected != LacpSelected::Selected
                || !psync
                || !p.partner.state.contains(LacpState::COLLECTING)
            {
                p.mux = LacpMuxState::Collecting;
                p.actor.state.remove(LacpState::DISTRIBUTING);
                p.ntt = true;
                return true;
            }
        }
    }
    false
}

fn periodic(p: &mut LacpPort, now_ns: u64) {
    let any_active = p
        .actor
        .state
        .union(p.partner.state)
        .contains(LacpState::ACTIVITY);
    if !p.enabled || !any_active {
        p.periodic_on = false;
        return;
    }
    let ivl = if p.partner.state.contains(LacpState::TIMEOUT) {
        FAST_PERIODIC_NS
    } else {
        SLOW_PERIODIC_NS
    };
    if !p.periodic_on {
        p.periodic_on = true;
        p.periodic_ivl_ns = ivl;
        p.periodic_next_ns = now_ns.saturating_add(ivl);
    } else if ivl != p.periodic_ivl_ns {
        if ivl < p.periodic_ivl_ns {
            p.ntt = true;
        }
        p.periodic_ivl_ns = ivl;
        p.periodic_next_ns = now_ns.saturating_add(ivl);
    } else if now_ns >= p.periodic_next_ns {
        p.ntt = true;
        p.periodic_next_ns = now_ns.saturating_add(ivl);
    }
}

fn transmit(p: &mut LacpPort, now_ns: u64) -> Option<LacpTxFrame> {
    if !p.ntt {
        return None;
    }
    if !p.periodic_on {
        p.ntt = false;
        return None;
    }
    if !allowed(&mut p.tx_window_ns, &mut p.tx_in_window, now_ns) {
        return None;
    }
    p.ntt = false;
    p.tx_pdus += 1;
    let pdu = LacpPdu {
        actor: p.actor,
        partner: p.partner,
        collector_max_delay: 0,
    };
    Some(LacpTxFrame {
        port_id: p.cfg.id,
        data: encode_lacpdu(&pdu, p.cfg.mac),
    })
}

fn allowed(window_ns: &mut Option<u64>, count: &mut u32, now_ns: u64) -> bool {
    match *window_ns {
        None => {
            *window_ns = Some(now_ns);
            *count = 1;
            true
        }
        Some(w) if now_ns.saturating_sub(w) >= ONE_SECOND_NS => {
            *window_ns = Some(now_ns);
            *count = 1;
            true
        }
        Some(_) => {
            if *count >= MAX_TX_PER_SECOND {
                return false;
            }
            *count += 1;
            true
        }
    }
}

/// Formats a 6-byte MAC address as lowercase colon-separated hex (`aa:bb:cc:dd:ee:ff`).
pub(crate) fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Parses a colon-separated MAC string into 6 bytes. Returns `[0; 6]` on empty/invalid input.
pub(crate) fn parse_mac_or_zero(s: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    let mut parts = s.trim().split(':');
    for slot in &mut out {
        let Some(tok) = parts.next() else {
            return [0u8; 6];
        };
        let Ok(byte) = u8::from_str_radix(tok, 16) else {
            return [0u8; 6];
        };
        *slot = byte;
    }
    if parts.next().is_some() {
        return [0u8; 6];
    }
    out
}
