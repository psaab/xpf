//! O(1) cache-line-aligned sharded reverse hairpin lookup index (#19581).
//!
//! Replaces full-table / 16-shard flow scans on the AF_XDP ingress path with
//! an O(1) lookup by `(protocol, translated_ip, translated_port)` scoped by
//! `routing_scope`. Leaf lock only: never calls any external lock or closure
//! while holding a shard mutex.

use super::occupancy::pat_mix;
use rustc_hash::FxHashMap;
use std::net::IpAddr;
use std::sync::Mutex;

const HAIRPIN_INDEX_SHARDS: usize = 64;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct HairpinReverseKey {
    protocol: u8,
    translated_ip: IpAddr,
    translated_port: u16,
}

impl HairpinReverseKey {
    #[inline]
    fn shard_index(&self) -> usize {
        let ip_bits = match self.translated_ip {
            IpAddr::V4(v4) => u64::from(u32::from(v4)),
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                (n as u64) ^ ((n >> 64) as u64)
            }
        };
        let h = pat_mix(
            ip_bits
                ^ (u64::from(self.translated_port).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                ^ u64::from(self.protocol),
        );
        (h as usize) & (HAIRPIN_INDEX_SHARDS - 1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HairpinEntry {
    routing_scope: u32,
    internal_ip: IpAddr,
    internal_port: u16,
    refcount: u32,
}

#[derive(Debug)]
#[repr(align(64))]
struct HairpinIndexShard {
    entries: Mutex<FxHashMap<HairpinReverseKey, Vec<HairpinEntry>>>,
}

const _: () = assert!(std::mem::align_of::<HairpinIndexShard>() == 64);

impl HairpinIndexShard {
    fn new() -> Self {
        Self {
            entries: Mutex::new(FxHashMap::default()),
        }
    }
}

/// Sharded O(1) reverse index mapping live SNAT external tuples back to their
/// internal subscriber `(ip, port)` within the matching `routing_scope`.
#[derive(Debug)]
pub(crate) struct HairpinReverseIndex {
    shards: Box<[HairpinIndexShard; HAIRPIN_INDEX_SHARDS]>,
}

impl Default for HairpinReverseIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl HairpinReverseIndex {
    pub(crate) fn new() -> Self {
        let shards: Vec<HairpinIndexShard> = (0..HAIRPIN_INDEX_SHARDS)
            .map(|_| HairpinIndexShard::new())
            .collect();
        let boxed: Box<[HairpinIndexShard; HAIRPIN_INDEX_SHARDS]> = shards
            .into_boxed_slice()
            .try_into()
            .expect("HAIRPIN_INDEX_SHARDS length mismatch");
        Self { shards: boxed }
    }

    pub(crate) fn insert(
        &self,
        protocol: u8,
        translated_ip: IpAddr,
        translated_port: u16,
        routing_scope: u32,
        internal_ip: IpAddr,
        internal_port: u16,
    ) {
        let key = HairpinReverseKey {
            protocol,
            translated_ip,
            translated_port,
        };
        let shard = &self.shards[key.shard_index()];
        let mut map = shard.entries.lock().unwrap_or_else(|e| e.into_inner());
        let list = map.entry(key).or_default();
        if let Some(existing) = list.iter_mut().find(|e| {
            e.routing_scope == routing_scope
                && e.internal_ip == internal_ip
                && e.internal_port == internal_port
        }) {
            existing.refcount = existing.refcount.saturating_add(1);
        } else {
            list.push(HairpinEntry {
                routing_scope,
                internal_ip,
                internal_port,
                refcount: 1,
            });
        }
    }

    pub(crate) fn remove(
        &self,
        protocol: u8,
        translated_ip: IpAddr,
        translated_port: u16,
        routing_scope: u32,
        internal_ip: IpAddr,
        internal_port: u16,
    ) {
        let key = HairpinReverseKey {
            protocol,
            translated_ip,
            translated_port,
        };
        let shard = &self.shards[key.shard_index()];
        let mut map = shard.entries.lock().unwrap_or_else(|e| e.into_inner());
        let remove_key = if let Some(list) = map.get_mut(&key) {
            if let Some(pos) = list.iter().position(|e| {
                e.routing_scope == routing_scope
                    && e.internal_ip == internal_ip
                    && e.internal_port == internal_port
            }) {
                list[pos].refcount = list[pos].refcount.saturating_sub(1);
                if list[pos].refcount == 0 {
                    list.swap_remove(pos);
                }
            }
            list.is_empty()
        } else {
            false
        };
        if remove_key {
            map.remove(&key);
        }
    }

    /// O(1) lookup for a live hairpin target matching `(protocol,
    /// translated_ip, translated_port)` within `routing_scope`. Returns
    /// `None` if no mapping exists or if multiple distinct internal targets
    /// ambiguously share the tuple in the same scope.
    pub(crate) fn lookup(
        &self,
        protocol: u8,
        translated_ip: IpAddr,
        translated_port: u16,
        routing_scope: u32,
    ) -> Option<(IpAddr, u16)> {
        let key = HairpinReverseKey {
            protocol,
            translated_ip,
            translated_port,
        };
        let shard = &self.shards[key.shard_index()];
        let map = shard.entries.lock().unwrap_or_else(|e| e.into_inner());
        let list = map.get(&key)?;
        let mut found: Option<(IpAddr, u16)> = None;
        for entry in list {
            if entry.routing_scope != routing_scope || entry.refcount == 0 {
                continue;
            }
            let cand = (entry.internal_ip, entry.internal_port);
            if found.is_some_and(|prev| prev != cand) {
                return None;
            }
            found = Some(cand);
        }
        found
    }
}
