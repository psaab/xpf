//! Lock-free slow-protocol RX handoff and control-plane LACP runtime manager.
//!
//! AF_XDP workers NEVER acquire a mutex or heap-allocate when handling slow-
//! protocol (`0x8809`) frames: `SlowRxRing` is a 100% safe, bounded, atomic
//! MPSC ring buffer with per-port flood budgets (`SLOW_PER_PORT_PER_TICK = 16`,
//! matching Teraplane `slowSink`). The control-plane `LacpRuntimeManager` drains
//! received frames, advances each `LacpAggregator`, updates `BondTable` gates
//! atomically via `ArcSwap`, and emits outgoing LACPDUs/Marker Responses.

use super::bond::BondTable;
use super::lacp::{
    DEFAULT_LACP_PRIORITY, LACP_FRAME_LEN, LacpAggregator, LacpConfig, LacpPortConfig, LacpState,
    LacpTxFrame, format_mac, parse_mac_or_zero,
};
use super::runtime::RuntimeBondConfig;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Maximum slow-protocol frames buffered between AF_XDP workers and LACP tick.
pub(crate) const SLOW_RX_RING_CAPACITY: usize = 256;
/// Per-port slow-protocol enqueue budget per tick (prevents one flooding port
/// from starving healthy members' LACPDUs, matching Teraplane `slowPerPort`).
pub(crate) const SLOW_PER_PORT_PER_TICK: u32 = 16;
/// Maximum slow-protocol frame bytes retained (IEEE 802.3 Annex 57A <= 128 B).
pub(crate) const SLOW_MAX_FRAME_LEN: usize = 128;

/// One fixed-size Vyukov sequence-stamped atomic slot carrying a slow-protocol
/// frame (100% safe Rust, zero `unsafe`, zero slot theft or tail wedging).
struct SlowRxSlot {
    /// Vyukov sequence stamp:
    /// - `pos`       => free for producer claiming index `pos`
    /// - `pos + 1`   => populated and ready for consumer at index `pos`
    /// - `pos + cap` => recycled by consumer for the next wraparound
    sequence: AtomicUsize,
    /// Packed `(port_id as u64) | ((len as u64) << 16)`.
    meta: AtomicU64,
    /// 16 * 8 = 128 bytes of frame payload.
    words: [AtomicU64; 16],
}

impl SlowRxSlot {
    fn new(index: usize) -> Self {
        Self {
            sequence: AtomicUsize::new(index),
            meta: AtomicU64::new(0),
            words: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

/// Decoded slow-protocol frame popped by the LACP control consumer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SlowRxFrame {
    pub(crate) port_id: u16,
    pub(crate) len: usize,
    pub(crate) data: [u8; SLOW_MAX_FRAME_LEN],
}

/// Bounded, lock-free, allocation-free, 100% safe MPSC ring for `0x8809` RX.
pub(crate) struct SlowRxRing {
    slots: Box<[SlowRxSlot]>,
    mask: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
    per_port_used: Box<[AtomicU32; 256]>,
    dropped: AtomicU64,
}

impl Default for SlowRxRing {
    fn default() -> Self {
        Self::new()
    }
}

impl SlowRxRing {
    pub(crate) fn new() -> Self {
        let cap = SLOW_RX_RING_CAPACITY.next_power_of_two();
        let slots: Vec<SlowRxSlot> = (0..cap).map(SlowRxSlot::new).collect();
        let per_port_used: Vec<AtomicU32> = (0..256).map(|_| AtomicU32::new(0)).collect();
        let per_port_box: Box<[AtomicU32; 256]> = per_port_used
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("256-element slice matches [AtomicU32; 256]"));
        Self {
            slots: slots.into_boxed_slice(),
            mask: cap - 1,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            per_port_used: per_port_box,
            dropped: AtomicU64::new(0),
        }
    }

    /// Lock-free, zero-allocation Vyukov MPSC worker RX enqueue for slow-protocol frames.
    /// Returns `true` if queued, `false` if dropped due to per-port budget or ring full.
    pub(crate) fn try_push(&self, port_id: u16, frame: &[u8]) -> bool {
        let bucket = usize::from(port_id & 0xff);
        let prev = self.per_port_used[bucket].fetch_add(1, Ordering::Relaxed);
        if prev >= SLOW_PER_PORT_PER_TICK {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let len = frame.len().min(SLOW_MAX_FRAME_LEN);
        let mut pos = self.head.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = (seq as isize).wrapping_sub(pos as isize);
            if diff == 0 {
                match self.head.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let meta = u64::from(port_id) | ((len as u64) << 16);
                        slot.meta.store(meta, Ordering::Relaxed);
                        let mut buf = [0u8; SLOW_MAX_FRAME_LEN];
                        buf[..len].copy_from_slice(&frame[..len]);
                        for (i, chunk) in buf.chunks_exact(8).enumerate() {
                            let word = u64::from_le_bytes([
                                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5],
                                chunk[6], chunk[7],
                            ]);
                            slot.words[i].store(word, Ordering::Relaxed);
                        }
                        slot.sequence.store(pos.wrapping_add(1), Ordering::Release);
                        return true;
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                // Ring is full: consumer has not recycled this slot yet.
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            } else {
                // Another producer already claimed `pos`; reload head.
                pos = self.head.load(Ordering::Relaxed);
            }
        }
    }

    /// Single-consumer Vyukov MPSC drain invoked by the LACP tick loop.
    pub(crate) fn drain(&self, out: &mut Vec<SlowRxFrame>) {
        let cap = self.slots.len();
        let mut pos = self.tail.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = (seq as isize).wrapping_sub(pos.wrapping_add(1) as isize);
            if diff != 0 {
                break;
            }
            let meta = slot.meta.load(Ordering::Relaxed);
            let port_id = (meta & 0xffff) as u16;
            let len = ((meta >> 16) as usize).min(SLOW_MAX_FRAME_LEN);
            let mut data = [0u8; SLOW_MAX_FRAME_LEN];
            for (i, word_atom) in slot.words.iter().enumerate() {
                let bytes = word_atom.load(Ordering::Relaxed).to_le_bytes();
                let off = i * 8;
                data[off..off + 8].copy_from_slice(&bytes);
            }
            slot.sequence
                .store(pos.wrapping_add(cap), Ordering::Release);
            out.push(SlowRxFrame { port_id, len, data });
            pos = pos.wrapping_add(1);
        }
        self.tail.store(pos, Ordering::Release);
    }

    /// Refills every port's per-tick slow-protocol budget.
    pub(crate) fn refill_budgets(&self) {
        for atom in self.per_port_used.iter() {
            if atom.load(Ordering::Relaxed) != 0 {
                atom.store(0, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Live operational status for one LACP member port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RuntimeLacpMemberStatus {
    pub(crate) name: String,
    pub(crate) port_id: u16,
    pub(crate) link_up: bool,
    pub(crate) state: String,
    pub(crate) detail: String,
    pub(crate) rx_state: String,
    pub(crate) selected: String,
    pub(crate) held_back: bool,
    pub(crate) actor_flags: String,
    pub(crate) actor_key: u16,
    pub(crate) actor_port: u16,
    pub(crate) actor_port_priority: u16,
    pub(crate) has_partner: bool,
    pub(crate) partner_system_priority: u16,
    pub(crate) partner_system: String,
    pub(crate) partner_key: u16,
    pub(crate) partner_port: u16,
    pub(crate) partner_port_priority: u16,
    pub(crate) partner_flags: String,
    pub(crate) rx_pdus: u64,
    pub(crate) tx_pdus: u64,
    pub(crate) rx_bad: u64,
    pub(crate) rx_loop: u64,
    pub(crate) rx_marker: u64,
    pub(crate) expiries: u64,
}

/// Live operational status for one LACP bond bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RuntimeLacpBondStatus {
    pub(crate) bond_if_id: u16,
    pub(crate) name: String,
    pub(crate) mode: String,
    pub(crate) rate: String,
    pub(crate) system_priority: u16,
    pub(crate) system_mac: String,
    pub(crate) key: u16,
    pub(crate) min_links: u16,
    pub(crate) below_min_links: bool,
    pub(crate) state: String,
    pub(crate) rx_dropped: u64,
    pub(crate) members: Vec<RuntimeLacpMemberStatus>,
}

struct ManagedLacpBond {
    bond_if_id: u16,
    name: String,
    agg: LacpAggregator,
    member_names: BTreeMap<u16, String>,
    sys_prio: u16,
    system_mac: [u8; 6],
}

/// Control-plane manager owning all active `LacpAggregator` instances.
#[derive(Default)]
pub(crate) struct LacpRuntimeManager {
    bonds: BTreeMap<u16, ManagedLacpBond>,
    port_to_bond: BTreeMap<u16, u16>,
}

impl LacpRuntimeManager {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn has_lacp_bonds(&self) -> bool {
        !self.bonds.is_empty()
    }

    /// Reconciles active LACP aggregators against the desired `RuntimeBondConfig`s.
    ///
    /// - Mode (`active`/`passive`), rate (`fast`/`slow`), `min_links`, and member
    ///   additions/removals apply live without recreating the bundle.
    /// - A system-priority or system-MAC change, LACP disable, or bond deletion
    ///   emits immediate goodbye LACPDUs (`Leave` / `RemovePort`) returned in the
    ///   returned `Vec<LacpTxFrame>`.
    pub(crate) fn reconcile(
        &mut self,
        desired: &BTreeMap<u16, RuntimeBondConfig>,
        bond_table: &mut BondTable,
        now_ns: u64,
    ) -> (Vec<LacpTxFrame>, bool) {
        let mut tx_out = Vec::new();
        let mut dirty = false;

        // 1. Remove bonds that vanished, disabled LACP, or changed system identity.
        let existing_ids: Vec<u16> = self.bonds.keys().copied().collect();
        for bond_id in existing_ids {
            let keep = match desired.get(&bond_id) {
                Some(cfg) if cfg.is_lacp() => {
                    let cur = &self.bonds[&bond_id];
                    let want_prio = effective_sys_prio(cfg.lacp_system_priority);
                    let want_mac = effective_bond_mac(cfg);
                    cur.sys_prio == want_prio && cur.system_mac == want_mac
                }
                _ => false,
            };
            if !keep && let Some(mut old) = self.bonds.remove(&bond_id) {
                let _ = old.agg.drain_tx();
                old.agg.leave(now_ns);
                tx_out.extend(old.agg.drain_tx());
                for port_id in old.member_names.keys() {
                    if self.port_to_bond.get(port_id) == Some(&bond_id) {
                        self.port_to_bond.remove(port_id);
                    }
                }
                dirty = true;
            }
        }

        // 2. Remove departed members across ALL surviving bonds BEFORE inserting
        //    new members into any bond so moving a member port between bonds
        //    never erases the new bond's `port_to_bond` entry (#20932).
        for (&bond_id, entry) in &mut self.bonds {
            let Some(cfg) = desired.get(&bond_id) else {
                continue;
            };
            let removed_ports: Vec<u16> = entry
                .member_names
                .keys()
                .copied()
                .filter(|p| !cfg.members.contains(p))
                .collect();
            for p in removed_ports {
                entry.agg.remove_port(p);
                entry.member_names.remove(&p);
                if self.port_to_bond.get(&p) == Some(&bond_id) {
                    self.port_to_bond.remove(&p);
                }
                dirty = true;
            }
            tx_out.extend(entry.agg.drain_tx());
        }

        // 3. Create or live-update every desired LACP bond.
        for (&bond_id, cfg) in desired {
            if !cfg.is_lacp() {
                continue;
            }
            let want_prio = effective_sys_prio(cfg.lacp_system_priority);
            let want_mac = effective_bond_mac(cfg);
            let passive = cfg.lacp_mode.eq_ignore_ascii_case("passive");
            let fast = !cfg.lacp_rate.eq_ignore_ascii_case("slow");

            let entry = self.bonds.entry(bond_id).or_insert_with(|| {
                dirty = true;
                let lacp_cfg = LacpConfig {
                    system: want_mac,
                    system_priority: want_prio,
                    key: bond_id.saturating_add(1).max(1),
                    passive,
                    fast,
                };
                ManagedLacpBond {
                    bond_if_id: bond_id,
                    name: cfg.name.clone(),
                    agg: LacpAggregator::new(lacp_cfg),
                    member_names: BTreeMap::new(),
                    sys_prio: want_prio,
                    system_mac: want_mac,
                }
            });
            entry.name = cfg.name.clone();
            entry.agg.set_mode(passive, fast, now_ns);
            entry.agg.set_min_links(usize::from(cfg.min_links), now_ns);

            // Add new members in configured order (order breaks partner ties).
            for (idx, &port_id) in cfg.members.iter().enumerate() {
                let m_name = cfg
                    .member_names
                    .get(idx)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("port-{port_id}"));
                let is_new = !entry.member_names.contains_key(&port_id);
                entry.member_names.insert(port_id, m_name);
                self.port_to_bond.insert(port_id, bond_id);
                if is_new {
                    dirty = true;
                    let m_mac = cfg
                        .member_macs
                        .get(idx)
                        .map(|s| parse_mac_or_zero(s))
                        .filter(|m| *m != [0u8; 6])
                        .unwrap_or(want_mac);
                    entry.agg.add_port(LacpPortConfig {
                        id: port_id,
                        number: port_id.saturating_add(1).max(1),
                        priority: DEFAULT_LACP_PRIORITY,
                        mac: m_mac,
                    });
                }
                let link_up = match cfg.active_members {
                    Some(ref active) => active.contains(&port_id),
                    None => true,
                };
                entry.agg.set_link(port_id, link_up, now_ns);
            }

            entry.agg.advance(now_ns);
            let collecting = entry.agg.collecting();
            let distributing = entry.agg.distributing();
            if bond_table.set_lacp_sets(bond_id, true, &collecting, &distributing) {
                dirty = true;
            }
            tx_out.extend(entry.agg.drain_tx());
        }

        (tx_out, dirty)
    }

    /// Returns all currently managed LACP physical member port IDs.
    pub(crate) fn all_member_ports(&self) -> Vec<u16> {
        self.port_to_bond.keys().copied().collect()
    }

    /// Updates physical link carrier state for a member port on an LACP bond.
    #[cfg(test)]
    pub(crate) fn set_link(
        &mut self,
        port_id: u16,
        up: bool,
        bond_table: &mut BondTable,
        now_ns: u64,
    ) -> (Vec<LacpTxFrame>, bool) {
        let Some(&bond_id) = self.port_to_bond.get(&port_id) else {
            return (Vec::new(), false);
        };
        let Some(managed) = self.bonds.get_mut(&bond_id) else {
            return (Vec::new(), false);
        };
        managed.agg.set_link(port_id, up, now_ns);
        let collecting = managed.agg.collecting();
        let distributing = managed.agg.distributing();
        let dirty = bond_table.set_lacp_sets(bond_id, true, &collecting, &distributing);
        (managed.agg.drain_tx(), dirty)
    }

    /// Runs one timer tick across all LACP aggregators, syncing collecting/distributing
    /// gates into `BondTable` and returning `(tx_frames, dirty)`.
    pub(crate) fn tick(
        &mut self,
        rx_frames: &[SlowRxFrame],
        bond_table: &mut BondTable,
        now_ns: u64,
    ) -> (Vec<LacpTxFrame>, bool) {
        for f in rx_frames {
            if let Some(&bond_id) = self.port_to_bond.get(&f.port_id)
                && let Some(managed) = self.bonds.get_mut(&bond_id)
            {
                managed.agg.receive(f.port_id, &f.data[..f.len], now_ns);
            }
        }
        let mut out = Vec::new();
        let mut dirty = false;
        for (&bond_id, managed) in &mut self.bonds {
            managed.agg.advance(now_ns);
            let collecting = managed.agg.collecting();
            let distributing = managed.agg.distributing();
            if bond_table.set_lacp_sets(bond_id, true, &collecting, &distributing) {
                dirty = true;
            }
            out.extend(managed.agg.drain_tx());
        }
        (out, dirty)
    }

    /// Graceful router shutdown: clears active buckets first, then emits goodbye
    /// LACPDUs for every speaking LACP member.
    pub(crate) fn leave_all(
        &mut self,
        bond_table: &mut BondTable,
        now_ns: u64,
    ) -> Vec<LacpTxFrame> {
        let mut out = Vec::new();
        for (&bond_id, managed) in &mut self.bonds {
            bond_table.set_lacp_sets(bond_id, true, &[], &[]);
            let _ = managed.agg.drain_tx();
            managed.agg.leave(now_ns);
            out.extend(managed.agg.drain_tx());
        }
        out
    }

    /// Builds operational LACP status snapshots for `pktio_status` / `show lacp`.
    pub(crate) fn status_snapshot(&self, rx_dropped: u64) -> Vec<RuntimeLacpBondStatus> {
        let mut out = Vec::with_capacity(self.bonds.len());
        for managed in self.bonds.values() {
            let cfg = managed.agg.config();
            let below = managed.agg.is_below_min_links();
            let distributing = managed.agg.distributing();
            let bond_state = if !distributing.is_empty() {
                "up".to_string()
            } else if below {
                "down (below min-links)".to_string()
            } else {
                "down".to_string()
            };
            let members = managed
                .agg
                .status()
                .into_iter()
                .map(|ps| {
                    let name = managed
                        .member_names
                        .get(&ps.id)
                        .cloned()
                        .unwrap_or_else(|| format!("port-{}", ps.id));
                    let has_partner = !ps.actor.state.contains(LacpState::DEFAULTED);
                    RuntimeLacpMemberStatus {
                        name,
                        port_id: ps.id,
                        link_up: ps.link_up,
                        state: ps.mux.as_str().to_string(),
                        detail: ps.detail_state(below),
                        rx_state: ps.rx.as_str().to_string(),
                        selected: ps.selected.as_str().to_string(),
                        held_back: ps.held_back,
                        actor_flags: ps.actor.state.format_flags(),
                        actor_key: ps.actor.key,
                        actor_port: ps.actor.port,
                        actor_port_priority: ps.actor.port_priority,
                        has_partner,
                        partner_system_priority: if has_partner {
                            ps.partner.system_priority
                        } else {
                            0
                        },
                        partner_system: if has_partner {
                            format_mac(ps.partner.system)
                        } else {
                            String::new()
                        },
                        partner_key: if has_partner { ps.partner.key } else { 0 },
                        partner_port: if has_partner { ps.partner.port } else { 0 },
                        partner_port_priority: if has_partner {
                            ps.partner.port_priority
                        } else {
                            0
                        },
                        partner_flags: if has_partner {
                            ps.partner.state.format_flags()
                        } else {
                            String::new()
                        },
                        rx_pdus: ps.rx_pdus,
                        tx_pdus: ps.tx_pdus,
                        rx_bad: ps.rx_bad,
                        rx_loop: ps.rx_loop,
                        rx_marker: ps.rx_marker,
                        expiries: ps.expiries,
                    }
                })
                .collect();
            out.push(RuntimeLacpBondStatus {
                bond_if_id: managed.bond_if_id,
                name: managed.name.clone(),
                mode: if cfg.passive {
                    "passive".to_string()
                } else {
                    "active".to_string()
                },
                rate: if cfg.fast {
                    "fast".to_string()
                } else {
                    "slow".to_string()
                },
                system_priority: cfg.system_priority,
                system_mac: format_mac(cfg.system),
                key: cfg.key,
                min_links: managed.agg.min_links() as u16,
                below_min_links: below,
                state: bond_state,
                rx_dropped,
                members,
            });
        }
        out
    }
}

fn effective_sys_prio(prio: u16) -> u16 {
    if prio == 0 {
        DEFAULT_LACP_PRIORITY
    } else {
        prio
    }
}

fn effective_bond_mac(cfg: &RuntimeBondConfig) -> [u8; 6] {
    let parsed = parse_mac_or_zero(&cfg.mac);
    if parsed != [0u8; 6] {
        return parsed;
    }
    // Synthesize a deterministic locally-administered system ID from bond_if_id
    // if the control plane did not supply a MAC yet so two bonds never collide.
    [
        0x02,
        0x78,
        0x70,
        0x66,
        (cfg.bond_if_id >> 8) as u8,
        (cfg.bond_if_id & 0xff) as u8,
    ]
}

/// Ensures LACP frame constant stays matched to IEEE 802.3 Annex 57A.
const _: () = assert!(LACP_FRAME_LEN <= SLOW_MAX_FRAME_LEN);
