use super::*;
mod tuple_gate;
pub(crate) use tuple_gate::*;
mod conntrack_io;
pub(crate) use conntrack_io::*;

/// #9517: `has_routing_domains` DEMOTES a `PASS_TO_KERNEL` row to `REDIRECT`,
/// for the same reason the `lo0`-filter gate in `session_glue` already does.
///
/// The XDP steering map is keyed on a BARE 5-TUPLE
/// (`UserspaceSessionMapKey` below): it drops `routing_domain` (#7160/#2387) and
/// the GRE `discriminator` (#7188/#8103), both of which the authoritative
/// `SessionKey` carries by explicit design. So two sessions the authoritative
/// `PartialEq` reports as DIFFERENT produce byte-identical 40-byte rows, and the
/// publish is an identity-blind `BPF_ANY` overwrite.
///
/// The arm that gate closes is the one a MISS cannot produce: an aliased
/// peer-synced publish replacing a `REDIRECT` row with `PASS_TO_KERNEL` sends the
/// flow to `cpumap_or_pass` — the kernel forward path, where per the #304 note
/// "ip_forward=1 and an all-accept nft ruleset forward them with no zone policy
/// evaluated at all". A miss would have redirected it to the policy engine
/// instead.
///
/// WHY THIS AND NOT "ADD `routing_domain` TO THE KEY". Key size is not the
/// blocker (40 -> 44 bytes is well inside limits); the SHIM CANNOT COMPUTE THE
/// DOMAIN. It would need a per-packet ifindex->domain map lookup plus logical-unit
/// resolution on the hottest path, and `userspace-xdp/src/lib.rs` records that
/// "the second HASH lookup pushed `xdp_userspace_prog` over the 1M-insn BPF
/// verifier cap (#1864 complexity gate)". It would also require `make generate`
/// and a shim ABI change. This gate costs none of that, is byte-identical on
/// every single-instance deployment, and fails in the SAFE direction: the worst
/// case is one extra userspace hop for host-inbound traffic on a VRF node, not a
/// dropped packet. A "fail closed = drop" prescription would be a packet-loss bug
/// here, because the unaliased case is ordinary local delivery.
///
/// THE SAME DEMOTION COVERS THE TUNNEL DISCRIMINATOR. The steering key drops
/// `SessionKey::discriminator` as well as `routing_domain`, and that arm needs
/// no routing domains at all: two RFC 2890 keyed GRE tunnels between one pair
/// of outer endpoints are both protocol 47 with no ports, so their 40-byte rows
/// are byte-identical on a single-instance box, always. Any non-`None` class
/// can alias with another — `Unkeyed` with `Keyed(_)` included, since both sit
/// on the same bare tuple — so a session whose key carries ANY discriminator is
/// published `REDIRECT` too. Same fail-safe direction, same cost: an extra
/// helper hop for host-inbound GRE/PPTP on the peer-synced owner.
///
/// THE DELETE HALF (#9560). The DELETE is keyed on the same bare tuple, so two
/// aliased sessions share one row, and before #9560 either one's ordinary teardown
/// removed it. With an `lo0` input filter configured that made the survivor's next
/// packet MISS, reach the kernel, and skip the filter; demoting to `REDIRECT` does
/// not help there, because both rows are `REDIRECT` and still collide. Identity in
/// the key is what the verifier budget forbids, so #9560 records each row's OWNERS
/// instead (`steering_owners.rs`) and deletes a row only with its last owner. Every
/// writer is an owner: each packet worker, and the coordinator for the rows it
/// publishes on behalf of shared authority. See
/// `docs/log/9517.md` for the two remedies that were tried and rejected, and
/// `afxdp/forwarding/README.md` for the collision-surface list.
/// #14648: may this session key become a row in the XDP steering map
///
/// False for exactly protocol 255 — `SHIM_PROTO_FRAGMENT_NO_L4`, the
/// sentinel the shim substitutes for a non-first/short fragment's protocol
/// (`userspace-xdp` `PROTO_FRAGMENT_NO_L4`, ports 0/0). 255 is IANA-Reserved,
/// never a real upper-layer protocol a correct packet path resolves, and a
/// steering row keyed `(family, 255, src, dst, 0, 0)` is precisely the tuple
/// the shim probes for EVERY protocol's fragments. Publishing it — worst as
/// `PASS_TO_KERNEL` for a peer-synced `LocalDelivery` session — hands those
/// fragments to the kernel forward path with no zone policy evaluated.
///
/// This is the steering-map analogue of `v6_session_key_is_publishable`
/// (#6923, the conntrack mirror): stated ONCE here, at the point where a key
/// becomes shim-visible, so every present and future writer inherits it
/// instead of having to remember it. Unlike the #6923 refusal it is not
/// family-scoped: the shim substitutes 255 on both IPv4 and IPv6 fragment
/// parses, so the gate applies to both families.
pub(super) fn steering_key_is_publishable(key: &SessionKey) -> bool {
    key.protocol != crate::session::SHIM_PROTO_FRAGMENT_NO_L4
}

pub(super) fn uses_kernel_local_session_map_entry(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    has_routing_domains: bool,
    has_multiple_zones: bool,
) -> bool {
    // #9752: stamped sessions never publish kernel-pass (even LocalDelivery
    // ones): the shim row would bypass the worker, so no terminal observation
    // could ever fire for it — the Codex-r3-F3 pre-removal escape. Table-less
    // (default) sessions are unaffected.
    steering_key_is_publishable(key)
        && !has_routing_domains
        // #16026: the steering key carries no zone either. On a multi-zone
        // node two zones' peer-synced LocalDelivery sessions with the same
        // 5-tuple share one row, and a PASS there is honoured for a packet
        // arriving in the OTHER zone — on a shared/ambiguous netdev the
        // nft ingress-scope re-judgement cannot recover the discarded
        // zone. Demote to REDIRECT so `session_hit_authority` (#9519)
        // judges the hit by its live arrival zone. Same fail-safe
        // direction and cost as the routing-domain arm above: one extra
        // helper hop for host-bound traffic, never a dropped packet.
        && !has_multiple_zones
        && key.discriminator.is_none()
        && origin.is_peer_synced()
        && !metadata.is_reverse
        && decision.resolution.disposition == ForwardingDisposition::LocalDelivery
        && decision.resolution.tunnel_endpoint_id == 0
        && decision.install_table_domain == 0
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct UserspaceSessionMapKey {
    addr_family: u8,
    protocol: u8,
    pad: u16,
    src_port: u16,
    dst_port: u16,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
}

pub(super) fn session_map_key(key: &SessionKey) -> UserspaceSessionMapKey {
    fn encode_ip(ip: &IpAddr) -> [u8; 16] {
        match ip {
            IpAddr::V4(v4) => {
                let mut out = [0u8; 16];
                out[..4].copy_from_slice(&v4.octets());
                out
            }
            IpAddr::V6(v6) => v6.octets(),
        }
    }
    UserspaceSessionMapKey {
        addr_family: key.addr_family,
        protocol: key.protocol,
        pad: 0,
        src_port: key.src_port,
        dst_port: key.dst_port,
        src_addr: encode_ip(&key.src_ip),
        dst_addr: encode_ip(&key.dst_ip),
    }
}

/// #9560: the steering-map row `key` occupies, as the 40 bytes the shim looks up. Keys
/// that differ only in `routing_domain` or `discriminator` encode to the SAME row (#9517),
/// which is why a row has owners (`SteeringRowOwners`).
pub(super) fn session_map_row(key: &SessionKey) -> SteeringRow {
    const _: () = assert!(
        std::mem::size_of::<UserspaceSessionMapKey>() == std::mem::size_of::<SteeringRow>(),
        "the steering row is the shim's 40-byte key"
    );
    // SAFETY: `UserspaceSessionMapKey` is `repr(C)` with fields at offsets 0, 1, 2, 4, 6, 8 and
    // 24 and a total size of 40 (asserted above), so it has no padding and every byte copied
    // is initialised.
    unsafe { std::mem::transmute::<UserspaceSessionMapKey, SteeringRow>(session_map_key(key)) }
}

/// #9560: the steering map as ONE holder writes it: its fd, the coordinator's row-owner
/// registry, and who is writing (a worker claims what it publishes; the coordinator claims
/// nothing). Owned, so it can live in `BindingPlan` and `WorkerBpfMaps`. The registry is the
/// coordinator's one instance for its whole life (see `steering_owners.rs`).
#[derive(Clone)]
pub(crate) struct SteeringMapRef {
    pub(crate) fd: c_int,
    pub(crate) owners: std::sync::Arc<SteeringRowOwners>,
    pub(crate) holder: SteeringHolder,
}

impl SteeringMapRef {
    pub(crate) fn new(
        fd: c_int,
        owners: std::sync::Arc<SteeringRowOwners>,
        holder: SteeringHolder,
    ) -> Self {
        Self { fd, owners, holder }
    }

    /// No map (`fd` -1) and a registry nothing else shares: for a worker with no binding
    /// to take its steering map from, and for fixtures that never write one.
    pub(crate) fn unbound() -> Self {
        Self::new(-1, std::sync::Arc::default(), SteeringHolder::Coordinator)
    }

    /// A borrowed handle for one call chain.
    pub(crate) fn handle(&self) -> SteeringMap<'_> {
        SteeringMap {
            fd: self.fd,
            owners: &self.owners,
            holder: self.holder,
        }
    }
}

/// #9560: a borrowed steering-map handle. Every steering write and delete takes one, so no
/// path can reach the BPF map without the registry and a holder.
#[derive(Clone, Copy)]
pub(crate) struct SteeringMap<'a> {
    pub(crate) fd: c_int,
    pub(crate) owners: &'a SteeringRowOwners,
    pub(crate) holder: SteeringHolder,
}

#[cfg(test)]
impl SteeringMap<'static> {
    /// A worker-0 handle on `fd` with an empty owner registry.
    ///
    /// Pass `-1` (or any negative fd) for "no map": the `< 0` early returns and
    /// `EBADF` syscall failures never record a claim, so negative fds reuse one
    /// permanently-empty `LazyLock<SteeringRowOwners>` instead of leaking a fresh
    /// ~16 KiB sharded registry per call (#19180).
    ///
    /// Pass a non-negative never-open descriptor (such as `RECORDER_ONLY_MAP_FD`
    /// or `NOT_A_MAP_FD`) to reach the syscall and the write recorder with its
    /// OWN empty owner registry, leaked so the handle outlives any call it is
    /// passed to: no other call can claim a row in that registry, so a delete
    /// through it is never suppressed as `Remaining`, exactly what a bare
    /// descriptor did before #9560. A cell that exercises row sharing, or any
    /// tight loop / benchmark, should build ONE `SteeringRowOwners` (or
    /// `SteeringMapRef`) outside the loop and pass its `.handle()`.
    pub(crate) fn unshared_for_test(fd: c_int) -> Self {
        let owners: &'static SteeringRowOwners = if fd < 0 {
            static NO_MAP_OWNERS: std::sync::LazyLock<SteeringRowOwners> =
                std::sync::LazyLock::new(SteeringRowOwners::default);
            &NO_MAP_OWNERS
        } else {
            Box::leak(Box::default())
        };
        SteeringMap {
            fd,
            owners,
            holder: SteeringHolder::Worker(0),
        }
    }
}

/// #9517 test seam: one write to the XDP steering map, as the dataplane
/// ATTEMPTED it. `value` is the action byte for an update and `None` for a
/// delete. Recorded before the syscall, so a cell can drive a real publish path
/// with a map fd an unprivileged `cargo test` could never have created — the
/// same shape as `CONNTRACK_PUBLISHES` below. Without it the only thing a cell
/// can bind is the predicate, and a call site that reads the wrong flag is
/// invisible (the #9517 wiring mutant survived exactly that way).
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SessionMapWriteRecord {
    pub(super) key: SessionKey,
    pub(super) value: Option<u8>,
    /// Whether the row's owner-shard lock was held when the write was issued (#9560).
    pub(super) owner_lock_held: bool,
}

#[cfg(test)]
thread_local! {
    static SESSION_MAP_WRITES: std::cell::RefCell<Vec<SessionMapWriteRecord>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
pub(super) fn clear_session_map_writes() {
    SESSION_MAP_WRITES.with(|records| records.borrow_mut().clear());
}

#[cfg(test)]
pub(super) fn session_map_writes() -> Vec<SessionMapWriteRecord> {
    SESSION_MAP_WRITES.with(|records| records.borrow().clone())
}

/// A descriptor the steering primitives treat, in tests only, as a map on which every
/// write succeeds: the recorder sees it and no syscall is made. `NOT_A_MAP_FD` (#9517)
/// makes the syscall fail, which stops an entry publish at its first row (`?`), so
/// only this one lets a cell see the owner every derived row is registered under.
#[cfg(test)]
pub(super) const RECORDER_ONLY_MAP_FD: c_int = i32::MAX - 1;

#[cfg(test)]
std::thread_local! {
    /// #19145 (review Seat 2): test-only observer fired on every
    /// `write_steering_row` call, used to verify `shared_sessions` is NEVER
    /// held across any BPF steering syscall.
    pub(in crate::afxdp) static ON_STEERING_WRITE_HOOK_19145:
        std::cell::RefCell<Option<Box<dyn Fn(&SessionKey)>>> = std::cell::RefCell::new(None);
}

/// The BPF update of one steering row. Every caller runs it inside the row's owner-shard
/// lock (a `SteeringRowOwners` write closure).
fn write_steering_row(map: SteeringMap<'_>, key: &SessionKey, value: u8) -> io::Result<()> {
    #[cfg(test)]
    ON_STEERING_WRITE_HOOK_19145.with(|hook| {
        if let Some(hook) = hook.borrow().as_ref() {
            hook(key);
        }
    });
    #[cfg(test)]
    SESSION_MAP_WRITES.with(|records| {
        records.borrow_mut().push(SessionMapWriteRecord {
            key: key.clone(),
            value: Some(value),
            owner_lock_held: map.owners.shard_is_locked(&session_map_row(key)),
        })
    });
    #[cfg(test)]
    if map.fd == RECORDER_ONLY_MAP_FD {
        return Ok(());
    }
    let map_key = session_map_key(key);
    let rc = unsafe {
        libbpf_sys::bpf_map_update_elem(
            map.fd,
            (&map_key as *const UserspaceSessionMapKey).cast::<c_void>(),
            (&value as *const u8).cast::<c_void>(),
            libbpf_sys::BPF_ANY as u64,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The BPF delete of one steering row, run inside the row's owner-shard lock. `key` names
/// the row when the caller derived it; a row released only because the holder held it has
/// no key, and the recorder decodes one (`session_key_for_row`).
fn delete_steering_row(map: SteeringMap<'_>, row: &SteeringRow, key: Option<&SessionKey>) {
    #[cfg(test)]
    SESSION_MAP_WRITES.with(|records| {
        records.borrow_mut().push(SessionMapWriteRecord {
            key: key.cloned().unwrap_or_else(|| session_key_for_row(row)),
            value: None,
            owner_lock_held: map.owners.shard_is_locked(row),
        })
    });
    #[cfg(not(test))]
    let _ = key;
    #[cfg(test)]
    if map.fd == RECORDER_ONLY_MAP_FD {
        return;
    }
    // A `SteeringRow` is the shim's 40-byte key, byte for byte (`session_map_row`).
    let _ = unsafe { libbpf_sys::bpf_map_delete_elem(map.fd, row.as_ptr().cast::<c_void>()) };
}

/// A `SessionKey` naming `row` (routing domain/discriminator zero — the row
/// carries neither). Used by the test write recorder and by #14650 restores
/// of held-only rows, where no claimant key is at hand: any key encoding to
/// the row writes the same 40-byte BPF entry.
fn session_key_for_row(row: &SteeringRow) -> SessionKey {
    // SAFETY: the inverse of `session_map_row`; every 40-byte pattern is a valid key.
    let map_key = unsafe { std::mem::transmute::<SteeringRow, UserspaceSessionMapKey>(*row) };
    let ip = |bytes: [u8; 16]| {
        if map_key.addr_family == libc::AF_INET as u8 {
            IpAddr::V4(std::net::Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            ))
        } else {
            IpAddr::V6(std::net::Ipv6Addr::from(bytes))
        }
    };
    SessionKey {
        addr_family: map_key.addr_family,
        protocol: map_key.protocol,
        src_ip: ip(map_key.src_addr),
        dst_ip: ip(map_key.dst_addr),
        src_port: map_key.src_port,
        dst_port: map_key.dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

/// #9560/#14650: publish one entry's rows through the handle's holder. Rows
/// carry `(key, action)` payloads; the registry coalesces a PASS write to
/// REDIRECT while a REDIRECT owner shares the row and restores the
/// survivor's action on release, so the recorder sees exactly what the
/// shim would see.
pub(super) fn publish_session_rows(
    map: SteeringMap<'_>,
    owner: &SessionKey,
    rows: &[(SessionKey, u8)],
) -> io::Result<()> {
    // #14648 chokepoint: no 255 row reaches the map, whoever built the row
    // set. Unpublishable rows are filtered, not errored — a publish that
    // legitimately carries other rows still lands those, and a 255 owner
    // with no other rows simply writes nothing.
    let claims: smallvec::SmallVec<[(SteeringRow, (&SessionKey, u8)); 4]> = rows
        .iter()
        .filter(|(key, _)| steering_key_is_publishable(key))
        .map(|(key, value)| (session_map_row(key), (key, *value)))
        .collect();
    map.owners.publish_entry(
        owner,
        map.holder,
        &claims,
        |&(_, value)| value,
        |&(key, _), action| (key, action),
        |&(key, value)| write_steering_row(map, key, value),
        |row| delete_steering_row(map, row, None),
        |row, action| {
            // Stale-row restore: the row is no longer in `claims`, so decode
            // a key from the row bytes (any key encoding to it suffices).
            let _ = write_steering_row(map, &session_key_for_row(row), action);
        },
    )
}

/// #9560/#14650: give up one entry's rows through the handle's holder: every
/// row `keys` names and every other row it holds for `owner`. A surviving
/// owner's action is restored instead of leaving the removed owner's value.
pub(super) fn release_session_rows(map: SteeringMap<'_>, owner: &SessionKey, keys: &[SessionKey]) {
    let rows: smallvec::SmallVec<[SteeringRow; 4]> = keys.iter().map(session_map_row).collect();
    map.owners.release_entry(
        owner,
        map.holder,
        &rows,
        |row| {
            let key = rows.iter().position(|named| named == row).map(|index| &keys[index]);
            delete_steering_row(map, row, key);
        },
        |row, action| {
            // A held-only row has no key in `keys`; decode one from the row.
            let decoded;
            let key = match rows.iter().position(|named| named == row) {
                Some(index) => &keys[index],
                None => {
                    decoded = session_key_for_row(row);
                    &decoded
                }
            };
            let _ = write_steering_row(map, key, action);
        },
    );
}

pub(super) fn publish_live_session_entry(
    map: SteeringMap<'_>,
    key: &SessionKey,
    nat: NatDecision,
    is_reverse: bool,
) -> io::Result<()> {
    // #9560: `key` owns every row written here. Never the derived row key:
    // `reverse_canonical_key` zeroes `routing_domain` (#7160), so two domains' rows are
    // identical SessionKeys, and owning by row key would merge their owners.
    publish_session_rows(map, key, &live_session_rows(key, nat, is_reverse))
}

/// The rows a live (`REDIRECT`) entry occupies: its own key and, for a forward entry, its
/// wire, reverse-wire and reverse-canonical keys where they differ.
fn live_session_rows(
    key: &SessionKey,
    nat: NatDecision,
    is_reverse: bool,
) -> smallvec::SmallVec<[(SessionKey, u8); 4]> {
    let mut rows = smallvec::SmallVec::new();
    rows.push((key.clone(), USERSPACE_SESSION_ACTION_REDIRECT));
    if !is_reverse {
        let wire_key = forward_wire_key(key, nat);
        if wire_key != *key {
            rows.push((wire_key, USERSPACE_SESSION_ACTION_REDIRECT));
        }
        let reverse_wire = reverse_session_key(key, nat);
        if reverse_wire != *key {
            rows.push((reverse_wire.clone(), USERSPACE_SESSION_ACTION_REDIRECT));
        }
        let reverse_canonical = reverse_canonical_key(key, nat);
        if reverse_canonical != *key && reverse_canonical != reverse_wire {
            rows.push((reverse_canonical, USERSPACE_SESSION_ACTION_REDIRECT));
        }
    }
    rows
}

// ── BPF conntrack map structs (mirrors C struct session_key / session_value) ──

/// Mirrors C `struct session_key` — 16 bytes, packed.
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub(crate) struct BpfSessionKeyV4 {
    src_ip: [u8; 4], // __be32, network byte order
    dst_ip: [u8; 4], // __be32, network byte order
    src_port: u16,   // __be16, network byte order
    dst_port: u16,   // __be16, network byte order
    protocol: u8,
    pad: [u8; 3],
}

/// Mirrors C `struct session_value` — full connection state.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct BpfSessionValueV4 {
    state: u8,
    // __u16 to fit SESS_FLAG_NPTV6 (bit 8, 0x100), which overflows a u8
    // (#5460), and the cluster-origin bit (bit 9, #10227). The compiler
    // inserts one pad byte after `state` and two before `app_timeout`; the
    // layout matches C `struct session_value` and the Go `bpfSessionValue`
    // mirror (size-asserted at 152 in bpf_map_tests.rs -- 144 before #9546
    // appended `routing_domain`, 136 before #4983 added the ingress-identity
    // pair below).
    flags: u16,
    tcp_state: u8,
    is_reverse: u8,
    app_timeout: u32,
    session_id: u64,
    created: u64,
    last_seen: u64,
    timeout: u32,
    policy_id: u32,
    ingress_zone: u16,
    egress_zone: u16,
    nat_src_ip: u32,   // __be32, native endian for BPF
    nat_dst_ip: u32,   // __be32, native endian for BPF
    nat_src_port: u16, // __be16, network byte order
    nat_dst_port: u16, // __be16, network byte order
    fwd_packets: u64,
    fwd_bytes: u64,
    rev_packets: u64,
    rev_bytes: u64,
    reverse_key: BpfSessionKeyV4,
    alg_type: u8,
    log_flags: u8,
    app_id: u16,
    fib_ifindex: u32,
    fib_vlan_id: u16,
    fib_dmac: [u8; 6],
    fib_smac: [u8; 6],
    fib_gen: u16,
    /// #4983: the ifindex of the binding the session's FIRST packet arrived
    /// on -- the session's TRUE ingress identity, stamped once at install from
    /// `SessionMetadata::ingress_ifindex` and never re-derived from the zone.
    /// Distinct from `fib_ifindex` above, which is the resolved EGRESS. `0`
    /// means "no ingress identity carried" (reverse companion / peer-synced /
    /// host-outbound GRE, which has no ingress binding to record) and is never
    /// a valid ifindex; the Go consumer falls back to the zone approximation
    /// for it. #6928: this parenthetical listed a "pre-#4983 entry" as a fourth
    /// case; there is no such population, because a `ValueSize` mismatch
    /// against the live pin is a hard refusal in the shim ABI pre-flight
    /// (`validateUserspaceShimLivePins`) — see `session/entry.rs`. Appending this u32 on the
    /// existing 8-byte boundary + the compiler's 4-byte tail pad grows the
    /// struct 136 -> 144 (v4) / 184 -> 192 (v6) -- `ingress_vlan_id` below
    /// lands inside that same tail pad, so it costs nothing further.
    ingress_ifindex: u32,
    /// #4983: the 802.1Q VLAN id the session's first packet arrived with. 0 is
    /// BOTH untagged and 802.1p priority-tagged (a real tag with VID 0 and
    /// PCP/DEI set); this bare VID does not distinguish them, though the TX
    /// side does via `TxVlanTag` on tag PRESENCE (#2149, afxdp/README.md).
    /// Paired with `ingress_ifindex` it names the LOGICAL ingress
    /// unit using the very same `{parent ifindex, vlan}` identity the Go side
    /// already resolves the EGRESS interface name by, so two VLAN units of one
    /// trunk NIC are distinguishable rather than aliased onto the NIC.
    ingress_vlan_id: u16,
    /// #9546: the session's ROUTING DOMAIN in the #7239 wire encoding (0 = not
    /// stated, 1 = default instance, else a reserved-band domain). Stamped by
    /// `publish_conntrack::conntrack_row_routing_domain`. The Go delete paths
    /// read it back to name the domain on the helper delete (#9146 singular,
    /// #9364 batch); before it existed every mirrored value carried 0 and both
    /// were inert. Appended after `ingress_vlan_id` so NO existing offset moves:
    /// the u32 needs a 4-byte boundary, skips the 2 unused pad bytes, lands at
    /// 144/192, and the 8-byte alignment grows the struct 144 -> 152 (v4) /
    /// 192 -> 200 (v6).
    routing_domain: u32,
}

/// Mirrors C `struct session_key_v6` — 40 bytes, packed.
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub(crate) struct BpfSessionKeyV6 {
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16, // __be16, network byte order
    dst_port: u16, // __be16, network byte order
    protocol: u8,
    pad: [u8; 3],
}

/// Build the v4 conntrack map key.
///
/// SINGLE SOURCE (#7743). The conntrack map is written by three separate
/// operations — publish (`publish_conntrack`), refresh (the lookup+`BPF_EXIST`
/// update in `refresh_bpf_conntrack_entry`), and delete
/// (`delete_bpf_conntrack_entry_for_session_result`). A BPF hash map is keyed on the raw key
/// BYTES, so all three operations must produce the same encoding or they stop
/// addressing the same row: a publish that encodes ports differently from
/// the delete writes an entry the delete can never remove, leaking a conntrack
/// row for the life of the map. Before #7743 each of the eight sites
/// hand-rolled this literal, so the `to_be()` and the zeroed `pad` were
/// repeated assumptions rather than one enforced encoding.
#[inline]
fn bpf_session_key_v4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
) -> BpfSessionKeyV4 {
    BpfSessionKeyV4 {
        src_ip,
        dst_ip,
        // __be16 on the wire; SessionKey holds host order.
        src_port: src_port.to_be(),
        dst_port: dst_port.to_be(),
        protocol,
        pad: [0; 3],
    }
}

/// Build the v6 conntrack map key. See [`bpf_session_key_v4`] for why this is
/// single-sourced.
#[inline]
fn bpf_session_key_v6(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
) -> BpfSessionKeyV6 {
    BpfSessionKeyV6 {
        src_ip,
        dst_ip,
        src_port: src_port.to_be(),
        dst_port: dst_port.to_be(),
        protocol,
        pad: [0; 3],
    }
}

/// Mirrors C `struct session_value_v6` — full connection state with 128-bit IPs.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct BpfSessionValueV6 {
    state: u8,
    // __u16 to fit SESS_FLAG_NPTV6 (bit 8), the cluster-origin bit (bit 9,
    // #10227), see BpfSessionValueV4::flags (#5460). Layout matches C
    // `struct session_value_v6` (size-asserted at 200 -- 192
    // before #9546 appended `routing_domain`, 184 before #4983 added the
    flags: u16,
    tcp_state: u8,
    is_reverse: u8,
    app_timeout: u32,
    session_id: u64,
    created: u64,
    last_seen: u64,
    timeout: u32,
    policy_id: u32,
    ingress_zone: u16,
    egress_zone: u16,
    nat_src_ip: [u8; 16],
    nat_dst_ip: [u8; 16],
    nat_src_port: u16, // __be16, network byte order
    nat_dst_port: u16, // __be16, network byte order
    fwd_packets: u64,
    fwd_bytes: u64,
    rev_packets: u64,
    rev_bytes: u64,
    reverse_key: BpfSessionKeyV6,
    alg_type: u8,
    log_flags: u8,
    app_id: u16,
    fib_ifindex: u32,
    fib_vlan_id: u16,
    fib_dmac: [u8; 6],
    fib_smac: [u8; 6],
    fib_gen: u16,
    /// #4983: the ifindex of the binding the session's FIRST packet arrived
    /// on -- the session's TRUE ingress identity, stamped once at install from
    /// `SessionMetadata::ingress_ifindex` and never re-derived from the zone.
    /// Distinct from `fib_ifindex` above, which is the resolved EGRESS. `0`
    /// means "no ingress identity carried" (reverse companion / peer-synced /
    /// host-outbound GRE, which has no ingress binding to record) and is never
    /// a valid ifindex; the Go consumer falls back to the zone approximation
    /// for it. #6928: this parenthetical listed a "pre-#4983 entry" as a fourth
    /// case; there is no such population, because a `ValueSize` mismatch
    /// against the live pin is a hard refusal in the shim ABI pre-flight
    /// (`validateUserspaceShimLivePins`) — see `session/entry.rs`. Appending this u32 on the
    /// existing 8-byte boundary + the compiler's 4-byte tail pad grows the
    /// struct 136 -> 144 (v4) / 184 -> 192 (v6) -- `ingress_vlan_id` below
    /// lands inside that same tail pad, so it costs nothing further.
    ingress_ifindex: u32,
    /// #4983: the 802.1Q VLAN id the session's first packet arrived with. 0 is
    /// BOTH untagged and 802.1p priority-tagged (a real tag with VID 0 and
    /// PCP/DEI set); this bare VID does not distinguish them, though the TX
    /// side does via `TxVlanTag` on tag PRESENCE (#2149, afxdp/README.md).
    /// Paired with `ingress_ifindex` it names the LOGICAL ingress
    /// unit using the very same `{parent ifindex, vlan}` identity the Go side
    /// already resolves the EGRESS interface name by, so two VLAN units of one
    /// trunk NIC are distinguishable rather than aliased onto the NIC.
    ingress_vlan_id: u16,
    /// #9546: the session's ROUTING DOMAIN in the #7239 wire encoding (0 = not
    /// stated, 1 = default instance, else a reserved-band domain). Stamped by
    /// `publish_conntrack::conntrack_row_routing_domain`. The Go delete paths
    /// read it back to name the domain on the helper delete (#9146 singular,
    /// #9364 batch); before it existed every mirrored value carried 0 and both
    /// were inert. Appended after `ingress_vlan_id` so NO existing offset moves:
    /// the u32 needs a 4-byte boundary, skips the 2 unused pad bytes, lands at
    /// 144/192, and the 8-byte alignment grows the struct 144 -> 152 (v4) /
    /// 192 -> 200 (v6).
    routing_domain: u32,
}

/// Exact conntrack value observed before a strict mirror overwrite.
pub(crate) struct ConntrackEntrySnapshot(ConntrackEntrySnapshotData);

enum ConntrackEntrySnapshotData {
    V4 {
        key: [u8; std::mem::size_of::<BpfSessionKeyV4>()],
        value: [u8; std::mem::size_of::<BpfSessionValueV4>()],
    },
    V6 {
        key: [u8; std::mem::size_of::<BpfSessionKeyV6>()],
        value: [u8; std::mem::size_of::<BpfSessionValueV6>()],
    },
    #[cfg(test)]
    Test(ConntrackPublishRecord),
}

#[inline]
fn restamp_bpf_value_v4(value: &mut BpfSessionValueV4, metadata: &SessionMetadata) {
    value.policy_id = metadata.policy_id;
    value.ingress_zone = metadata.ingress_zone as u16;
    value.egress_zone = metadata.egress_zone as u16;
}

#[inline]
fn restamp_bpf_value_v6(value: &mut BpfSessionValueV6, metadata: &SessionMetadata) {
    value.policy_id = metadata.policy_id;
    value.ingress_zone = metadata.ingress_zone as u16;
    value.egress_zone = metadata.egress_zone as u16;
}

// #4983: WHERE the ingress-identity pair sits, not just how big the struct is.
//
// `bpf_conntrack_struct_sizes_match_c` cannot see a REORDER. Swapping the two
// fields in both structs puts the u16 at 136/184 and the u32 at 140/188, and
// `size_of` is unchanged (144/192 then, 152/200 since #9546) — so the size test passes and the whole crate suite
// passes. That was measured, not reasoned: the transposed tree ran the full
// suite green. Nothing else catches it either — the
// `build_conntrack_value_stamps_ingress_identity_*` tests compare struct
// FIELDS, so they are transposition-blind by construction, and the C header
// has no compiled consumer on this side.
//
// What a transposition costs at runtime: this helper writes the VLAN id where
// Go reads the ifindex. A host-inbound session on {parent ifindex 24, VLAN 80}
// goes onto the map as ifindex=80/vlan=24, Go lifts it as
// IngressIfindex=80/IngressVlanID=24, `ifaceNamesByKey[{80,24}]` misses, and
// every row silently degrades to the zone approximation — and on a box that
// really does have an ifindex 80, the CLI names the WRONG NIC instead. Both
// numbers are plausible, so nothing surfaces as an error.
//
// These are compile-time, so a transposition is a BUILD failure rather than a
// test failure. The offsets are the ones C writes
// (`bpf/headers/xpf_conntrack.h`), and they are the same four the Go mirror
// pins in `TestBPFSessionValueIngressIdentityOffsets`
// (`pkg/dataplane/bpf_session_value_test.go`) — three sides, one set of
// numbers. Same idiom as `UserspaceDpMeta` in `afxdp/types/mod.rs`.
const _: [(); 136] = [(); std::mem::offset_of!(BpfSessionValueV4, ingress_ifindex)];
const _: [(); 140] = [(); std::mem::offset_of!(BpfSessionValueV4, ingress_vlan_id)];
const _: [(); 184] = [(); std::mem::offset_of!(BpfSessionValueV6, ingress_ifindex)];
const _: [(); 188] = [(); std::mem::offset_of!(BpfSessionValueV6, ingress_vlan_id)];
// #9546: the routing domain appended after that pair. Pinned for the same
// transposition reason, at the offsets C and the Go mirror also pin.
const _: [(); 144] = [(); std::mem::offset_of!(BpfSessionValueV4, routing_domain)];
const _: [(); 192] = [(); std::mem::offset_of!(BpfSessionValueV6, routing_domain)];

/// Session flag constants matching C SESS_FLAG_* defines. `u16` because the
/// `session_value.flags` field is `__u16` (NPTv6 bit 8, cluster origin bit 9,
/// and SNAT provenance-known bit 10; #5460/#10227/#12187).
const SESS_FLAG_SNAT: u16 = 1 << 0;
const SESS_FLAG_DNAT: u16 = 1 << 1;
const SESS_FLAG_STATIC_NAT: u16 = 1 << 6;
const SESS_FLAG_CLUSTER_SYNCED: u16 = 1 << 9;
const SESS_FLAG_SNAT_PROVENANCE_KNOWN: u16 = 1 << 10;
#[inline]
fn cluster_synced_flags(flags: u16, peer_synced: bool) -> u16 {
    if peer_synced {
        flags | SESS_FLAG_CLUSTER_SYNCED
    } else {
        flags & !SESS_FLAG_CLUSTER_SYNCED
    }
}

#[inline]
fn source_nat_provenance_flags(flags: u16, source_nat_static: Option<bool>) -> u16 {
    match source_nat_static {
        Some(true) => {
            (flags & !SESS_FLAG_STATIC_NAT) | SESS_FLAG_STATIC_NAT | SESS_FLAG_SNAT_PROVENANCE_KNOWN
        }
        Some(false) => (flags & !SESS_FLAG_STATIC_NAT) | SESS_FLAG_SNAT_PROVENANCE_KNOWN,
        None => flags & !(SESS_FLAG_STATIC_NAT | SESS_FLAG_SNAT_PROVENANCE_KNOWN),
    }
}
/// Session state constants matching C `SESS_STATE_*` / Go `dataplane.SessState*`.
pub(crate) const SESS_STATE_NONE: u8 = 0;
pub(crate) const SESS_STATE_NEW: u8 = 1;
pub(crate) const SESS_STATE_SYN_SENT: u8 = 2;
pub(crate) const SESS_STATE_SYN_RECV: u8 = 3;
pub(crate) const SESS_STATE_ESTABLISHED: u8 = 4;
pub(crate) const SESS_STATE_FIN_WAIT: u8 = 5;
pub(crate) const SESS_STATE_CLOSE_WAIT: u8 = 6;
pub(crate) const SESS_STATE_TIME_WAIT: u8 = 7;
pub(crate) const SESS_STATE_CLOSED: u8 = 8;

/// #19372: advance a live conntrack mirror row's `SESS_STATE_*` monotonically.
///
/// Session lifecycle stages are strictly ordered numerically (`NONE < NEW <
/// SYN_SENT < SYN_RECV < ESTABLISHED < FIN_WAIT/CLOSE_WAIT < TIME_WAIT <
/// CLOSED`). Advancing monotonically prevents a stale `WorkerLocalImport`
/// replica or an asymmetric-RSS sibling from regressing `ESTABLISHED` back to
/// `NEW` / `SYN_RECV` or regressing a closing row back to `ESTABLISHED`.
/// Single-FIN half-close states (`FIN_WAIT` vs `CLOSE_WAIT`) sit at the same
/// rank and stay sticky to avoid cross-worker oscillation until both FINs
/// converge to `TIME_WAIT` or a RST moves to `CLOSED`.
#[inline]
pub(super) fn advance_conntrack_state(current: u8, candidate: u8) -> u8 {
    if candidate == SESS_STATE_NONE {
        return current;
    }
    if current == SESS_STATE_NONE {
        return candidate;
    }
    if matches!(
        (current, candidate),
        (SESS_STATE_FIN_WAIT, SESS_STATE_CLOSE_WAIT)
            | (SESS_STATE_CLOSE_WAIT, SESS_STATE_FIN_WAIT)
    ) {
        return current;
    }
    current.max(candidate)
}

#[inline]
fn refresh_cluster_synced_flags(flags: u16, origin: Option<SessionOrigin>) -> u16 {
    origin.map_or(flags, |origin| {
        cluster_synced_flags(flags, origin.is_cluster_synced_origin())
    })
}

/// Write a session entry to the BPF conntrack map so `show security flow session`
/// displays correct zone and interface information for helper-managed sessions.
///
/// `conntrack_v4_fd` / `conntrack_v6_fd`: FDs for the pinned `sessions` / `sessions_v6`
/// BPF HASH maps. Pass -1 if unavailable (will be a no-op).
/// #6965 fail-on-revert instrumentation: every `publish_bpf_conntrack_entry`
/// call, recorded with enough of its arguments to say WHICH population it came
/// from.
///
/// A bare counter would not do the job here. The #6965 sampler's test driver
/// (`tests_support::txn_run_descriptor`) passes `-1` for both conntrack fds, so
/// its calls write no conntrack row and there is nothing in a map to read back.
/// What the #6965 defect actually IS, though, is a MISSING CALL SITE —
/// the transit forward install never called this function at all — so the
/// property to bind is the call and its arguments, not the map write. The value
/// SHAPE this function produces from those arguments is a different property
/// and is already owned by `bpf_map_tests.rs`
/// (`build_conntrack_value_v4`/`_v6`); this recorder deliberately does not
/// restate it.
///
/// Recording the ingress identity and `is_reverse` rather than counting is what
/// makes the transit assertion non-vacuous: a count of 1 is also what you get
/// from a publish of the WRONG row, and the three pre-existing call sites all
/// publish rows this fixture must not be satisfied by.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConntrackPublishRecord {
    pub(super) key: SessionKey,
    pub(super) nat: NatDecision,
    pub(super) is_reverse: bool,
    pub(super) ingress_ifindex: u32,
    pub(super) ingress_vlan_id: u16,
    pub(super) ingress_zone: u32,
    pub(super) egress_zone: u32,
    /// #19860: policy_id mirrored in the conntrack row.
    pub(super) policy_id: u32,
    pub(super) app_id: u16,
    pub(super) session_id: u64,
    pub(super) cluster_synced: bool,
    /// #18530: timeout value visible in the conntrack row.
    pub(super) timeout_secs: u32,
    /// #19372: `SESS_STATE_*` lifecycle state visible in the conntrack row.
    pub(super) state: u8,
    /// #19318: mirrored per-direction packet/byte counters on the test row.
    pub(super) fwd_packets: u64,
    pub(super) fwd_bytes: u64,
    pub(super) rev_packets: u64,
    pub(super) rev_bytes: u64,
    pub(super) result: Option<ConntrackPublishResult>,
}

// #8105: the recorder is THREAD-LOCAL, not process-global.
//
// It was a `static Mutex<Vec<..>>`, and the guard below could not close the
// hole that created, as its own comment said: the writer is production code on
// the install path and cannot take a lock, so a mutex can only serialize
// READERS against each other. The population that has to be excluded is every
// test that DRIVES A PUBLISH, and `cargo test` runs those in parallel with the
// sampler by default. Any of them landing inside a sampler's freshly-cleared
// window shows up there as rows the sampler did not publish — a NAMED test
// going red on roughly half of full-suite runs, with a row count that varies.
// Guarding the writers one file at a time does not converge: at the time of
// writing the polluting rows came from three different topologies in two
// different files, and every new poll-path test is another writer.
//
// A thread-local recorder removes the shared state instead of arbitrating it.
// Each sampler drives its descriptor SYNCHRONOUSLY on its own test thread, so
// its publishes and only its publishes land in its own vector; a concurrent
// test on another thread is invisible by construction rather than by
// convention. There is nothing left for a future test author to forget.
//
// Contract for a future sampler: the publish must happen on the SAME thread
// that samples. Every current driver (`tests_support::txn_run_descriptor` and
// the poll-path harnesses) is synchronous, so this holds; a sampler that ever
// moves the drive onto a spawned thread has to collect there too.
#[cfg(test)]
thread_local! {
    static CONNTRACK_PUBLISHES: std::cell::RefCell<Vec<ConntrackPublishRecord>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    static CONNTRACK_PUBLISH_OVERRIDES:
        std::cell::RefCell<std::collections::VecDeque<ConntrackPublishResult>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}



/// #6965/#8105: clear this thread's recorder so a sampling test starts from a
/// known-empty state.
///
/// It still returns a value the caller binds to `_guard`, so the three existing
/// `let _guard = take_conntrack_publish_guard();` call sites are unchanged. The
/// value is now inert — there is no cross-thread state left to hold a lock over
/// — but keeping the shape means the clear cannot be separated from the sample
/// by a later edit, which is the half of the original design that was load
/// bearing.
#[cfg(test)]
#[must_use]
pub(super) fn take_conntrack_publish_guard() -> ConntrackPublishSampling {
    CONNTRACK_PUBLISHES.with(|records| records.borrow_mut().clear());
    ConntrackPublishSampling
}

/// The `take_conntrack_publish_guard` return value. Carries no state; it exists
/// so the clear-then-sample pairing keeps a name at the call site.
#[cfg(test)]
pub(super) struct ConntrackPublishSampling;

#[cfg(test)]
pub(super) fn conntrack_publishes() -> Vec<ConntrackPublishRecord> {
    CONNTRACK_PUBLISHES.with(|records| records.borrow().clone())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConntrackPublishResult {
    Written,
    IntentionallySkipped,
    GateBusy,
    KernelError,
    NoMap,
}

/// #10788-F1: override conntrack publish outcomes on this test thread. This
/// drives the strict import's forward-success / reverse-failure compensation
/// branch without requiring a privileged live BPF map.
#[cfg(test)]
pub(crate) struct ConntrackPublishOverrideGuard;

#[cfg(test)]
impl Drop for ConntrackPublishOverrideGuard {
    fn drop(&mut self) {
        CONNTRACK_PUBLISH_OVERRIDES.with(|results| results.borrow_mut().clear());
    }
}

#[cfg(test)]
pub(crate) fn override_conntrack_publish_results_for_test(
    results: &[ConntrackPublishResult],
) -> ConntrackPublishOverrideGuard {
    CONNTRACK_PUBLISH_OVERRIDES.with(|slot| {
        *slot.borrow_mut() = results.iter().copied().collect();
    });
    ConntrackPublishOverrideGuard
}

/// Mirror a session into the kernel-visible BPF conntrack maps
/// (`sessions`/`sessions_v6`) so `show security flow session` displays live
/// zone, interface, NAT, app, and timeout state.
///
/// Production conntrack mirroring runs directly at the five live session-create
/// and HA-sync sites rather than through steering-map publication:
/// - `afxdp/poll_descriptor/mod.rs`: synced-session resolution
///   (`publish_bpf_conntrack_entry_with_source_nat`), host-bound `LocalMiss`
///   install (`publish_bpf_conntrack_entry`), and `ForwardFlow` /
///   `MissingNeighborSeed` installs
///   (`publish_bpf_conntrack_entry_under_gate_with_source_nat`),
/// - `afxdp/ha/session_import.rs`: `SessionDomain::publish_mirror_only_with_maps`
///   (`publish_bpf_conntrack_entry_under_gate_with_source_nat`).
pub(crate) fn publish_bpf_conntrack_entry(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    alg_disable_flags: u8,
    app_id: u16,
    session_id: u64,
    timeout_secs: u32,
    origin: SessionOrigin,
    state: u8,
) -> ConntrackPublishResult {
    publish_bpf_conntrack_entry_with_source_nat(
        conntrack_v4_fd,
        conntrack_v6_fd,
        key,
        decision,
        metadata,
        alg_disable_flags,
        app_id,
        session_id,
        timeout_secs,
        origin,
        None,
        state,
    )
}

/// Publish a conntrack row with its ordinary source-NAT provenance.
pub(crate) fn publish_bpf_conntrack_entry_with_source_nat(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    alg_disable_flags: u8,
    app_id: u16,
    session_id: u64,
    timeout_secs: u32,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    state: u8,
) -> ConntrackPublishResult {
    match crate::afxdp::bpf_map::global_tuple_gate().with_publish(key, || {
        publish_bpf_conntrack_entry_raw(
            conntrack_v4_fd,
            conntrack_v6_fd,
            key,
            decision,
            metadata,
            alg_disable_flags,
            app_id,
            session_id,
            timeout_secs,
            origin,
            source_nat_static,
            state,
        )
    }) {
        Ok(result) => result,
        Err(_) => ConntrackPublishResult::GateBusy,
    }
}

fn publish_bpf_conntrack_entry_raw(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    // `security alg <proto> disable` bitfield (#2008 H3/H4). Carried from
    // ForwardingState so the session's alg_type honours the operator's
    // disable knobs instead of being hardcoded to 0.
    alg_disable_flags: u8,
    // Resolved application-identification id (#2008 M5). 0 = unknown (the
    // existing default). Computed by the caller from
    // ForwardingState.app_catalog so both the v4 and v6 publish stamp the
    // session's app_id, letting `show security flow session` report a name.
    app_id: u16,
    // #5213: the STABLE dataplane session id (`SessionEntry.session_id`, #4915)
    // for this session, resolved by the caller from the session table
    // (`SessionTable::session_id_for`). Stamped into the conntrack value so
    // `show security flow session` reports the SAME id RT_FLOW emits. `0` =
    // unknown (no live entry) — the Go render then keeps the legacy ordinal.
    session_id: u64,
    // #8125: the session's own inactivity window in whole seconds
    // (SessionTable::timeout_secs_for); 0 = no live entry.
    timeout_secs: u32,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    // #19372: true session lifecycle state (`SESS_STATE_*`); `SESS_STATE_NONE`
    // (0) falls back to `SESS_STATE_ESTABLISHED` when no live entry exists.
    state: u8,
) -> ConntrackPublishResult {
    let effective_state = if state == SESS_STATE_NONE {
        SESS_STATE_ESTABLISHED
    } else {
        state
    };
    // #6965: record the call before entering the conntrack I/O boundary. A
    // no-map target keeps ordinary test fds (`-1`) from writing, and the
    // property the tests bind is that the call site exists on the transit
    // install path — which is independent of fd availability.
    #[cfg(test)]
    {
        CONNTRACK_PUBLISHES.with(|records| {
            records.borrow_mut().push(ConntrackPublishRecord {
                key: key.clone(),
                nat: decision.nat,
                is_reverse: metadata.is_reverse,
                ingress_ifindex: metadata.ingress_ifindex,
                ingress_vlan_id: metadata.ingress_vlan_id,
                ingress_zone: metadata.ingress_zone,
                egress_zone: metadata.egress_zone,
                policy_id: metadata.policy_id,
                app_id,
                session_id,
                cluster_synced: origin.is_cluster_synced_origin(),
                timeout_secs,
                state: effective_state,
                fwd_packets: 0,
                fwd_bytes: 0,
                rev_packets: 0,
                rev_bytes: 0,
                result: None,
            });
        });
    }
    // #919: zones are now u32 in SessionMetadata; the round-trip
    // name→id lookup the old code did is gone.
    let ingress_zone_id = metadata.ingress_zone;
    let egress_zone_id = metadata.egress_zone;
    let now_secs = monotonic_nanos() / 1_000_000_000;

    let mut flags: u16 = 0;
    if decision.nat.rewrite_src.is_some() {
        flags |= SESS_FLAG_SNAT;
    }
    if decision.nat.rewrite_dst.is_some() {
        flags |= SESS_FLAG_DNAT;
    }
    flags = source_nat_provenance_flags(flags, source_nat_static);
    flags = cluster_synced_flags(flags, origin.is_cluster_synced_origin());

    let target = conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key);
    let result = publish_conntrack_row(
        target,
        key,
        decision,
        metadata,
        flags,
        ingress_zone_id,
        egress_zone_id,
        now_secs,
        alg_disable_flags,
        app_id,
        session_id,
        timeout_secs,
        effective_state,
    );
    #[cfg(test)]
    let result = CONNTRACK_PUBLISH_OVERRIDES
        .with(|results| results.borrow_mut().pop_front())
        .unwrap_or(result);
    #[cfg(test)]
    {
        let record = CONNTRACK_PUBLISHES.with(|records| {
            let mut records = records.borrow_mut();
            records.last_mut().map(|record| {
                record.result = Some(result);
                record.clone()
            })
        });
        if let Some(record) = record {
            commit_conntrack_test_publish(target, record, result);
        }
    }
    result
}

/// Publish with source-NAT provenance while the caller owns the tuple admission lease.
/// The low-level write intentionally does not acquire a second permit: worker
/// callers must acquire `try_acquire_install` before mutating their table, and
/// helper callers hold a `GateLease` across their complete transaction.
pub(crate) fn publish_bpf_conntrack_entry_under_gate_with_source_nat(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    alg_disable_flags: u8,
    app_id: u16,
    session_id: u64,
    timeout_secs: u32,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    state: u8,
) -> ConntrackPublishResult {
    publish_bpf_conntrack_entry_raw(
        conntrack_v4_fd,
        conntrack_v6_fd,
        key,
        decision,
        metadata,
        alg_disable_flags,
        app_id,
        session_id,
        timeout_secs,
        origin,
        source_nat_static,
        state,
    )
}

/// Snapshot the exact bare-key row while the caller owns the tuple admission
/// lease. `Err(())` means lookup failed for a reason other than a missing row.
pub(crate) fn snapshot_bpf_conntrack_entry_under_gate(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
) -> Result<Option<ConntrackEntrySnapshot>, ()> {
    snapshot_conntrack_entry(conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key), key)
}

/// Restore the exact row bytes captured by
/// `snapshot_bpf_conntrack_entry_under_gate`, without acquiring another gate.
pub(crate) fn restore_bpf_conntrack_entry_under_gate(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    snapshot: &ConntrackEntrySnapshot,
) -> bool {
    restore_conntrack_entry(conntrack_v4_fd, conntrack_v6_fd, snapshot)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConntrackDeleteResult {
    Deleted,
    GateBusy,
    KernelError,
    Superseded,
}

fn conntrack_maps_unavailable(conntrack_v4_fd: c_int, conntrack_v6_fd: c_int) -> bool {
    !conntrack_fd_available(conntrack_v4_fd) && !conntrack_fd_available(conntrack_v6_fd)
}

/// Delete only the conntrack incarnation that the teardown removed.
pub(crate) fn delete_bpf_conntrack_entry_for_session_result(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    expected_session_id: u64,
) -> ConntrackDeleteResult {
    if conntrack_maps_unavailable(conntrack_v4_fd, conntrack_v6_fd) {
        return ConntrackDeleteResult::Deleted;
    }
    match crate::afxdp::bpf_map::global_tuple_gate().with_publish(key, || {
        match conntrack_entry_session_id(conntrack_v4_fd, conntrack_v6_fd, key) {
            Ok(None) => ConntrackDeleteResult::Deleted,
            Ok(Some(_)) if expected_session_id == 0 => ConntrackDeleteResult::Superseded,
            Ok(Some(session_id)) if session_id != expected_session_id => {
                ConntrackDeleteResult::Superseded
            }
            Ok(Some(_)) if delete_bpf_conntrack_entry_raw(conntrack_v4_fd, conntrack_v6_fd, key) => {
                ConntrackDeleteResult::Deleted
            }
            Ok(Some(_)) => ConntrackDeleteResult::KernelError,
            Err(()) => ConntrackDeleteResult::KernelError,
        }
    }) {
        Ok(result) => result,
        Err(_) => ConntrackDeleteResult::GateBusy,
    }
}

fn conntrack_entry_session_id(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
) -> Result<Option<u64>, ()> {
    let target = conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key);
    match target {
        ConntrackTarget::V4(_) => {
            let mut value: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
            let rc = conntrack_lookup(
                target,
                key,
                ConntrackValueMutRef::V4(&mut value),
            )
            .ok_or(())?;
            match rc {
                0 => Ok(Some(value.session_id)),
                rc if rc == -libc::ENOENT => Ok(None),
                _ => Err(()),
            }
        }
        ConntrackTarget::V6(_) => {
            let mut value: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
            let rc = conntrack_lookup(
                target,
                key,
                ConntrackValueMutRef::V6(&mut value),
            )
            .ok_or(())?;
            match rc {
                0 => Ok(Some(value.session_id)),
                rc if rc == -libc::ENOENT => Ok(None),
                _ => Err(()),
            }
        }
        ConntrackTarget::NoMap { .. } | ConntrackTarget::CrossFamily => Err(()),
    }
}
fn delete_bpf_conntrack_entry_raw(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
) -> bool {
    conntrack_delete(conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key), key)
        .unwrap_or(false)
}


/// Delete while the caller owns the tuple admission lease.
pub(crate) fn delete_bpf_conntrack_entry_under_gate(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
) -> bool {
    delete_bpf_conntrack_entry_raw(conntrack_v4_fd, conntrack_v6_fd, key)
}

/// Delete while the caller owns the tuple admission lease, if the row still
/// belongs to the removed incarnation. A replacement is never key-only deleted.
pub(crate) fn delete_bpf_conntrack_entry_for_session_under_gate(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    expected_session_id: u64,
) -> ConntrackDeleteResult {
    match conntrack_entry_session_id(conntrack_v4_fd, conntrack_v6_fd, key) {
        Ok(None) => ConntrackDeleteResult::Deleted,
        Ok(Some(_)) if expected_session_id == 0 => ConntrackDeleteResult::Superseded,
        Ok(Some(session_id)) if session_id != expected_session_id => {
            ConntrackDeleteResult::Superseded
        }
        Ok(Some(_)) if delete_bpf_conntrack_entry_raw(conntrack_v4_fd, conntrack_v6_fd, key) => {
            ConntrackDeleteResult::Deleted
        }
        Ok(Some(_)) | Err(()) => ConntrackDeleteResult::KernelError,
    }
}

/// #18696: the two kernel calls a walk-and-delete over a BPF map makes,
/// behind a trait so the walk's cost can be counted against a model of the
/// kernel hash map (`bpf_map_tests.rs`).
pub(crate) trait MapKeyWalk {
    /// `bpf_map_get_next_key`: the first key when `current` is `None`, else
    /// the key after `current`. `Ok(true)` wrote a key into `next`,
    /// `Ok(false)` is the end of the map, `Err(())` a failed scan.
    fn next_key(&mut self, current: Option<&[u8]>, next: &mut [u8]) -> Result<bool, ()>;
    /// `bpf_map_delete_elem`; `false` on failure.
    fn delete(&mut self, key: &[u8]) -> bool;
}

struct FdMapWalk(c_int);

impl MapKeyWalk for FdMapWalk {
    fn next_key(&mut self, current: Option<&[u8]>, next: &mut [u8]) -> Result<bool, ()> {
        let current = current.map_or(std::ptr::null(), |key| key.as_ptr().cast::<c_void>());
        let rc = unsafe {
            libbpf_sys::bpf_map_get_next_key(self.0, current, next.as_mut_ptr().cast::<c_void>())
        };
        // libbpf returns -errno: ENOENT is the clean end of iteration;
        // anything else is a real scan failure (a half-swept map converges on
        // retry — deletes are idempotent — but the caller reports it).
        match rc {
            0 => Ok(true),
            rc if rc == -libc::ENOENT => Ok(false),
            _ => Err(()),
        }
    }

    fn delete(&mut self, key: &[u8]) -> bool {
        unsafe { libbpf_sys::bpf_map_delete_elem(self.0, key.as_ptr().cast::<c_void>()) == 0 }
    }
}

/// Deletes every key in `map`; returns how many it deleted.
///
/// #18696: the NEXT key is read before the current key is deleted. For a key
/// that is no longer in the map, the kernel's hash-map get_next_key falls back
/// to a scan from bucket 0 (htab_map_get_next_key -> find_first_elem). The loop
/// this replaces deleted a key and then asked for the key after it, so every
/// row rescanned the map from the start: quadratic, minutes at 50k rows (the Go
/// twin measured 225 s at a helper respawn). Asking while the key still exists
/// continues from its bucket, so a whole walk is O(buckets + rows).
///
/// No step bound, unlike the Go walk (`walkDeleteBPFKeys`): the one caller,
/// `clear_bpf_conntrack_maps` from `clear_mirror_with_batch`, holds the global
/// tuple gate's clear fence (`begin_clear`). The fence drains in-flight tuple
/// admissions and refuses new ones while the clear is pending or active, so no
/// concurrent insert can keep the walk alive. Each step deletes a key, so the
/// walk ends. A new caller without that fence would need a bound.
pub(crate) fn delete_all_map_keys<W: MapKeyWalk>(
    map: &mut W,
    key_size: usize,
) -> Result<usize, ()> {
    let mut current = vec![0u8; key_size];
    let mut next = vec![0u8; key_size];
    if !map.next_key(None, &mut current)? {
        return Ok(0);
    }
    let mut deleted = 0usize;
    loop {
        let more = map.next_key(Some(&current), &mut next)?;
        if !map.delete(&current) {
            return Err(());
        }
        deleted += 1;
        if !more {
            return Ok(deleted);
        }
        std::mem::swap(&mut current, &mut next);
    }
}

pub(crate) fn clear_bpf_conntrack_maps(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
) -> Result<(usize, usize), &'static str> {
    fn clear_one(fd: c_int, key_size: usize, what: &'static str) -> Result<usize, &'static str> {
        if fd < 0 {
            return Ok(0);
        }
        delete_all_map_keys(&mut FdMapWalk(fd), key_size).map_err(|()| what)
    }
    Ok((
        clear_one(conntrack_v4_fd, std::mem::size_of::<BpfSessionKeyV4>(), "conntrack-v4-clear")?,
        clear_one(conntrack_v6_fd, std::mem::size_of::<BpfSessionKeyV6>(), "conntrack-v6-clear")?,
    ))
}


/// #10590 test seam: one policy-restamp attempt, as the dataplane ATTEMPTED
/// it. Recorded after the family/address validation passes — a mismatched key
/// fails closed without touching any map (see the MIN-7 doc on the mismatch
/// cell in `bpf_map_tests.rs`) and is not an attempt — and before the
/// `fd < 0` early-true, so the `-1` control records its two attempts too.
///
/// Thread-local, like `SESSION_MAP_WRITES` above (#8105): a process-global
/// counter would race every parallel test driving a restamp, and the writer
/// is production code that cannot take a lock. Each sampler drives its rebind
/// synchronously on its own test thread, so its attempts and only its
/// attempts land in its own vector. The fail hook defaults to off; tests arm
/// it per-test after clearing.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RestampAttemptRecord {
    pub(super) addr_family: u8,
    pub(super) fd: c_int,
}

#[cfg(test)]
thread_local! {
    static RESTAMP_ATTEMPTS: std::cell::RefCell<Vec<RestampAttemptRecord>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    static RESTAMP_FAIL_ON_ATTEMPT: std::cell::RefCell<Option<u64>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn clear_restamp_attempts() {
    RESTAMP_ATTEMPTS.with(|records| records.borrow_mut().clear());
    RESTAMP_FAIL_ON_ATTEMPT.with(|fail| *fail.borrow_mut() = None);
}

#[cfg(test)]
pub(super) fn restamp_attempts() -> Vec<RestampAttemptRecord> {
    RESTAMP_ATTEMPTS.with(|records| records.borrow().clone())
}

/// #10590 T5: fail exactly the Nth restamp attempt on this thread (1-based),
/// leaving every other attempt's real semantics untouched. Same-family halves
/// share one conntrack fd, so a bogus fd fails BOTH halves — only this hook
/// can express exactly-one-false and kill an `all` -> `any` mutant.
#[cfg(test)]
pub(super) fn fail_restamp_attempt_on(n: u64) {
    RESTAMP_FAIL_ON_ATTEMPT.with(|fail| *fail.borrow_mut() = Some(n));
}

/// Record one attempt; returns whether the T5 hook fails this attempt.
#[cfg(test)]
fn record_restamp_attempt(addr_family: u8, fd: c_int) -> bool {
    let attempt = RESTAMP_ATTEMPTS.with(|records| {
        let mut records = records.borrow_mut();
        records.push(RestampAttemptRecord { addr_family, fd });
        records.len() as u64
    });
    RESTAMP_FAIL_ON_ATTEMPT.with(|fail| *fail.borrow() == Some(attempt))
}

/// #13668: gate admission for a single-tuple conntrack RMW. Mirrors the
/// publish/delete twins (`with_publish`): decline (return the caller's
/// failure value) while the tuple is gate-leased or a map clear is fenced,
/// instead of racing the lease/clear with a stale full-row write.
fn with_conntrack_rmw<T>(key: &SessionKey, decline: T, f: impl FnOnce() -> T) -> T {
    match crate::afxdp::bpf_map::global_tuple_gate().with_publish(key, f) {
        Ok(result) => result,
        Err(_) => decline,
    }
}

/// Restamp only policy metadata in an existing conntrack row. This is a
/// read/modify/write: counters, timestamps, NAT state and session identity
/// remain owned by the live row during a policy rename.
pub(super) fn restamp_bpf_conntrack_policy(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    metadata: &SessionMetadata,
) -> bool {
    // #13668: decline under gate lease / clear fence. The `fd < 0` no-map
    // early-true stays inside the raw body, so a declined restamp never
    // masquerades as a successful no-op write.
    with_conntrack_rmw(key, false, || {
        restamp_bpf_conntrack_policy_raw(conntrack_v4_fd, conntrack_v6_fd, key, metadata)
    })
}

fn restamp_bpf_conntrack_policy_raw(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    metadata: &SessionMetadata,
) -> bool {
    let target = conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key);
    if let Some(_fd) = target.v4_fd() {
        if !matches!((&key.src_ip, &key.dst_ip), (IpAddr::V4(_), IpAddr::V4(_))) {
            return false;
        }
        #[cfg(test)]
        if record_restamp_attempt(libc::AF_INET as u8, _fd) {
            return false;
        }
        if target.is_no_map() {
            return true;
        }
        let mut value: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
        if conntrack_lookup(
            target,
            key,
            ConntrackValueMutRef::V4(&mut value),
        ) != Some(0)
        {
            return false;
        }
        restamp_bpf_value_v4(&mut value, metadata);
        return conntrack_update(
            target,
            key,
            ConntrackValueRef::V4(&value),
            libbpf_sys::BPF_EXIST as u64,
        ) == Some(0);
    }
    if let Some(_fd) = target.v6_fd() {
        if !matches!((&key.src_ip, &key.dst_ip), (IpAddr::V6(_), IpAddr::V6(_))) {
            return false;
        }
        #[cfg(test)]
        if record_restamp_attempt(libc::AF_INET6 as u8, _fd) {
            return false;
        }
        if target.is_no_map() {
            return true;
        }
        let mut value: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
        if conntrack_lookup(
            target,
            key,
            ConntrackValueMutRef::V6(&mut value),
        ) != Some(0)
        {
            return false;
        }
        restamp_bpf_value_v6(&mut value, metadata);
        return conntrack_update(
            target,
            key,
            ConntrackValueRef::V6(&value),
            libbpf_sys::BPF_EXIST as u64,
        ) == Some(0);
    }
    false
}


/// Restamp only the inactivity timeout on an existing conntrack row. The
/// read/modify/write preserves counters, timestamps, NAT state, and session id.
#[cfg(test)]
pub(super) fn restamp_bpf_conntrack_timeout(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    timeout_secs: u32,
) -> bool {
    restamp_bpf_conntrack_timeout_and_state(
        conntrack_v4_fd,
        conntrack_v6_fd,
        key,
        timeout_secs,
        SESS_STATE_NONE,
    )
}

/// #19372: restamp only the lifecycle `SESS_STATE_*` byte on an existing
/// conntrack row without touching its inactivity timeout or bumping the
/// timeout-restamp counter.
pub(super) fn restamp_bpf_conntrack_state(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    state: u8,
) -> bool {
    restamp_bpf_conntrack_timeout_and_state(conntrack_v4_fd, conntrack_v6_fd, key, 0, state)
}

/// #18530 / #19372: restamp the inactivity timeout (when `timeout_secs > 0`)
/// and/or lifecycle `SESS_STATE_*` byte (when `state != SESS_STATE_NONE`) on an
/// existing conntrack row in a single `BPF_EXIST` RMW, preserving counters,
/// timestamps, NAT state, and session id. No-op when neither field changes.
pub(super) fn restamp_bpf_conntrack_timeout_and_state(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    timeout_secs: u32,
    state: u8,
) -> bool {
    if timeout_secs == 0 && state == SESS_STATE_NONE {
        return true;
    }
    #[cfg(test)]
    if timeout_secs != 0 {
        count_conntrack_timeout_restamp_call();
    }
    with_conntrack_rmw(key, false, || {
        restamp_bpf_conntrack_timeout_and_state_raw(
            conntrack_v4_fd,
            conntrack_v6_fd,
            key,
            timeout_secs,
            state,
        )
    })
}

pub(super) fn restamp_bpf_conntrack_timeout_and_state_under_permit(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    timeout_secs: u32,
    state: u8,
    permits: &[InstallPermit],
) -> bool {
    if timeout_secs == 0 && state == SESS_STATE_NONE {
        return true;
    }
    #[cfg(test)]
    if timeout_secs != 0 {
        count_conntrack_timeout_restamp_call();
    }
    debug_assert!(
        permits.iter().any(|permit| permit.covers(key)),
        "#18530/#18552: timeout/state restamp under a permit that does not fence {key:?}"
    );
    restamp_bpf_conntrack_timeout_and_state_raw(
        conntrack_v4_fd,
        conntrack_v6_fd,
        key,
        timeout_secs,
        state,
    )
}

fn restamp_bpf_conntrack_timeout_and_state_raw(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    timeout_secs: u32,
    state: u8,
) -> bool {
    let target = conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key);
    if target.v4_fd().is_some() {
        if !matches!((&key.src_ip, &key.dst_ip), (IpAddr::V4(_), IpAddr::V4(_))) {
            return false;
        }
        if target.is_no_map() {
            return true;
        }
        let mut value: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
        if conntrack_lookup(target, key, ConntrackValueMutRef::V4(&mut value)) != Some(0) {
            return false;
        }
        let next_state = advance_conntrack_state(value.state, state);
        // #19372: if the live row already moved past `state` (e.g. a peer
        // worker's RST set CLOSED/2s before a stale FIN/Completed relay
        // arrived), never clobber the live timeout back to an earlier stage's
        // window (30s / 1800s).
        let state_superseded = state != SESS_STATE_NONE && next_state != state;
        let next_timeout = if timeout_secs > 0 && !state_superseded {
            timeout_secs
        } else {
            value.timeout
        };
        if value.timeout == next_timeout && value.state == next_state {
            return true;
        }
        value.timeout = next_timeout;
        value.state = next_state;
        return conntrack_update(
            target,
            key,
            ConntrackValueRef::V4(&value),
            libbpf_sys::BPF_EXIST as u64,
        ) == Some(0);
    }
    if target.v6_fd().is_some() {
        if !matches!((&key.src_ip, &key.dst_ip), (IpAddr::V6(_), IpAddr::V6(_))) {
            return false;
        }
        if target.is_no_map() {
            return true;
        }
        let mut value: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
        if conntrack_lookup(target, key, ConntrackValueMutRef::V6(&mut value)) != Some(0) {
            return false;
        }
        let next_state = advance_conntrack_state(value.state, state);
        // #19372: if the live row already moved past `state` (e.g. a peer
        // worker's RST set CLOSED/2s before a stale FIN/Completed relay
        // arrived), never clobber the live timeout back to an earlier stage's
        // window (30s / 1800s).
        let state_superseded = state != SESS_STATE_NONE && next_state != state;
        let next_timeout = if timeout_secs > 0 && !state_superseded {
            timeout_secs
        } else {
            value.timeout
        };
        if value.timeout == next_timeout && value.state == next_state {
            return true;
        }
        value.timeout = next_timeout;
        value.state = next_state;
        return conntrack_update(
            target,
            key,
            ConntrackValueRef::V6(&value),
            libbpf_sys::BPF_EXIST as u64,
        ) == Some(0);
    }
    false
}

/// Update only the AppID label in an existing conntrack row. Read/modify/write
/// preserves the live row's counters, timestamps, NAT state, and session id.
pub(super) fn restamp_bpf_conntrack_app_id(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    app_id: u16,
) -> bool {
    // #13668: see `restamp_bpf_conntrack_policy`.
    with_conntrack_rmw(key, false, || {
        restamp_bpf_conntrack_app_id_raw(conntrack_v4_fd, conntrack_v6_fd, key, app_id)
    })
}

fn restamp_bpf_conntrack_app_id_raw(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    app_id: u16,
) -> bool {
    let target = conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key);
    if target.v4_fd().is_some() {
        if !matches!((&key.src_ip, &key.dst_ip), (IpAddr::V4(_), IpAddr::V4(_))) {
            return false;
        }
        if target.is_no_map() {
            return true;
        }
        let mut value: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
        if conntrack_lookup_app_id(
            target,
            key,
            ConntrackValueMutRef::V4(&mut value),
        ) != Some(0)
        {
            return false;
        }
        if value.app_id == app_id {
            return true;
        }
        value.app_id = app_id;
        return conntrack_update(
            target,
            key,
            ConntrackValueRef::V4(&value),
            libbpf_sys::BPF_EXIST as u64,
        ) == Some(0);
    }
    if target.v6_fd().is_some() {
        if !matches!((&key.src_ip, &key.dst_ip), (IpAddr::V6(_), IpAddr::V6(_))) {
            return false;
        }
        if target.is_no_map() {
            return true;
        }
        let mut value: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
        if conntrack_lookup_app_id(
            target,
            key,
            ConntrackValueMutRef::V6(&mut value),
        ) != Some(0)
        {
            return false;
        }
        if value.app_id == app_id {
            return true;
        }
        value.app_id = app_id;
        return conntrack_update(
            target,
            key,
            ConntrackValueRef::V6(&value),
            libbpf_sys::BPF_EXIST as u64,
        ) == Some(0);
    }
    false
}

/// Update `last_seen` in BPF conntrack entries for active userspace sessions.
///
/// The userspace helper owns session lifetime in its own SessionTable, but
/// `publish_bpf_conntrack_entry` only writes `last_seen` at creation time.
/// Without periodic refresh, Go callers of `IterateSessions` (CLI session
/// display, Prometheus metrics, ARP warmup, HA sync) see stale idle times.
///
/// The retired Go conntrack GC (`pkg/conntrack`, deleted in #17155) never ran on the userspace DP, so stale
/// `last_seen` will NOT cause premature expiry. This refresh is purely for
/// diagnostic accuracy.
///
/// #5287: this is an INCREMENTAL, budgeted slice — NOT a full-table pass. It
/// refreshes at most `budget` slab slots starting at `cursor` and returns the
/// next cursor for the following slice (0 once a full-table cycle completes).
/// The worker loop drives one slice per ~100ms and paces successive cycles to
/// the ~10s freshness window, so the whole table still gets refreshed within
/// that window but the per-tick cost is hard-bounded instead of the old
/// tens-of-thousands-of-syscalls single burst that stalled the low-latency
/// core. See `SessionTable::iter_with_idle_budgeted` and the worker loop.
///
/// #3395: `policy` is the CURRENT snapshot's `PolicyState`. For every refreshed
/// forward entry the live-row `policy_id` is RE-RESOLVED from the session's
/// bound rule handle (`SessionMetadata::policy_counter`, #3322) against the
/// current rule table, so `show security flow session` (and the REST/gRPC
/// surfaces that read `val.PolicyID`) attribute an established session to its
/// admitting rule's CURRENT positional id after a live mid-list policy
/// insert/delete — instead of the frozen-at-install stale index. A session whose
/// admitting rule was deleted re-resolves to the unattributed default-policy
/// sentinel; an unbound (non-policy / peer-synced) session keeps its frozen id.
/// See `PolicyState::reresolve_session_policy_id`.
/// #7919: what the BPF conntrack row's four counter fields should carry after
/// this walking session entry is mirrored onto it.
///
/// THE DEFECT THIS EXISTS FOR. A local transit install is fanned out to EVERY
/// live worker (`replicate_session_upsert`; `handle_upsert_synced`'s own doc says
/// "The synced entry is fanned out to every live worker"), and the replication types
/// carry NO COUNTERS FIELD AT ALL — neither `SyncedSessionEntry`
/// (`afxdp/worker/mod.rs`) nor `SessionInstall` (`session/ctx.rs`). A worker
/// that does not receive the flow's packets therefore holds a copy created at
/// zero that can never advance: only `account_packet` moves counters, and it
/// runs where the packets land.
///
/// Every live worker then refreshes its OWN table into the SAME row. The walk skips
/// reverse entries, but all forward entries remain refreshable, including
/// packet-receiving `WorkerLocalImport` replicas. Before the full
/// `BPF_EXIST` write, refresh normalizes only bit 9 from the live origin:
/// `SyncImport` and `SharedMaterialize` retain the peer stamp, while a
/// `WorkerLocalImport` replica clears it. A sibling read that races a
/// promotion's RMW clear therefore cannot resurrect a deletable stamp.
///
/// #7919's counter guard remains necessary for the separate volume race: a
/// zero-counter sibling must not overwrite live volume. The origin
/// normalization above protects the provenance bit; `mirrored_counters`
/// independently protects the four counter fields.
///
/// KNOWN LIMIT, stated so it is not mistaken for coverage: if per-session
/// accounting ever broke outright, every entry would be all-zero and the row
/// would keep its publish-time zeros — the same symptom as #7919 with a
/// different cause. This gate does not make that case worse and does not detect
/// it.
#[inline]
pub(super) fn mirrored_counters(
    existing: (u64, u64, u64, u64),
    live: &crate::session::SessionCounters,
) -> (u64, u64, u64, u64) {
    if live.fwd_packets == 0 && live.rev_packets == 0 {
        return existing;
    }
    // #7919/#19318: merge per direction monotonically so under split-RSS /
    // SNAT worker A `(fwd=N, rev=0)` and sibling worker B `(fwd=0, rev=M)`
    // preserve each other's direction instead of overwriting it with zeros.
    (
        existing.0.max(live.fwd_packets),
        existing.1.max(live.fwd_bytes),
        existing.2.max(live.rev_packets),
        existing.3.max(live.rev_bytes),
    )
}

/// What one budgeted refresh slice observed, beyond advancing the cursor.
///
/// #7919: the slice already walks this worker's forward entries, so the largest
/// per-session volume it saw rides back with the cursor rather than costing a
/// second iteration. See `WorkerRuntimeCounters::session_volume_high_water` for
/// why the caller folds it into a monotonic high-water rather than using it as
/// a per-cycle value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RefreshSliceOutcome {
    /// Resume point for the next slice; 0 means the cycle completed.
    pub(super) cursor: usize,
    /// Largest `fwd_packets + rev_packets` on any forward entry this slice
    /// walked. 0 when the slice walked nothing, or nothing it walked has
    /// carried traffic.
    pub(super) max_session_volume: u64,
    /// #19861: unexpected (non-ENOENT) conntrack `BPF_EXIST` update errors
    /// observed during this bounded slice.
    pub(super) update_errors: u64,
}

pub(super) fn refresh_bpf_conntrack_last_seen(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    sessions: &crate::session::SessionTable,
    policy: &crate::policy::PolicyState,
    now_ns: u64,
    cursor: usize,
    budget: usize,
) -> RefreshSliceOutcome {
    let now_secs = now_ns / 1_000_000_000;
    // #7919: sampled on the walk below, not by a second pass.
    let mut max_session_volume: u64 = 0;
    // #19861: aggregate unexpected update errors per bounded slice without
    // retrying synchronously or logging per row.
    let mut update_errors: u64 = 0;

    // #8125 added `expires_after_ns` to this callback; #7919 binds the walk's
    // return so the observed max can ride back with the cursor.
    let next = sessions.iter_with_idle_budgeted(
        cursor,
        budget,
        now_ns,
        |key, _decision, metadata, idle_ns, counters, expires_after_ns| {
            // #13668: per-tuple gate for this row's RMW (see below); a
            // declined tuple is skipped this slice, never written stale.
            // Only refresh forward entries — reverse entries mirror the forward.
            // #2501: the forward SessionEntry carries BOTH directions' counters
            // (the reverse entry shares them via the canonical forward key the
            // hot path accounts under), so the forward-only mirror surfaces the
            // full fwd+rev volume.
            if metadata.is_reverse {
                return;
            }
            // Read origin + closing + conntrack state + session_id + handle
            // without cloning metadata/policy_counter. Refresh retains normal
            // packet/counter behavior for served replicas; after lookup, it
            // fences stale 5-tuple incarnations by `session_id` (#19318),
            // re-stamps bit 9 from authoritative provenance, keeps timeout
            // non-regressing for non-closing `WorkerLocalImport` rows (#18530),
            // and advances `value.state` monotonically (#19372).
            let (origin, closing, candidate_state, local_session_id, local_handle) =
                match sessions.conntrack_refresh_info_for(key) {
                    Some((origin, closing, state, session_id, handle)) => {
                        (Some(origin), closing, state, session_id, handle)
                    }
                    None => (None, false, SESS_STATE_NONE, 0, 0),
                };
            // #7919: sample BEFORE the map work and independently of whether the
            // BPF lookup below succeeds — this measures what the worker's TABLE
            // holds, which is the question. Folding it in after a successful update
            // would make an unmirrored session read as no volume, which is the
            // conflation being investigated.
            max_session_volume =
                max_session_volume.max(counters.fwd_packets.saturating_add(counters.rev_packets));
            // #18530 (B1) / #7919: an unserved zero-counter `WorkerLocalImport`
            // replica was fanned out at SYN install and never saw traffic on
            // this worker (it intentionally refuses `HandshakeRelay::Completed`
            // and retains its 20s Opening window). Skipping its BPF refresh
            // prevents idle siblings from clobbering the live Established
            // timeout back to 20s, regressing `last_seen`, or burning
            // per-sibling tuple-gate + BPF RMW syscalls every 10s slice.
            if origin == Some(SessionOrigin::WorkerLocalImport)
                && counters.fwd_packets == 0
                && counters.rev_packets == 0
            {
                return;
            }
            // #3395: re-resolve the live-row policy_id from the bound rule handle
            // against the current rule table (frozen-at-install id would mis-map
            // after a live policy reorder).
            let reresolved_policy_id = policy
                .reresolve_session_policy_id(metadata.policy_counter.as_ref(), metadata.policy_id);
            let candidate_last_seen = now_secs.saturating_sub(idle_ns / 1_000_000_000);
            let _rmw = with_conntrack_rmw(key, (), || {
                let target = conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key);
                match target {
                    ConntrackTarget::V4(_) => {
                        let mut value: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
                        if conntrack_lookup(
                            target,
                            key,
                            ConntrackValueMutRef::V4(&mut value),
                        ) != Some(0)
                        {
                            return;
                        }
                        // #19318: never mutate a newer incarnation's BPF row on
                        // 5-tuple reuse — otherwise monotonic `max()` in
                        // `mirrored_counters` would permanently poison the new
                        // flow with the stale incarnation's higher volume.
                        if value.session_id != 0
                            && local_session_id != 0
                            && value.session_id != local_session_id
                        {
                            return;
                        }
                        // #19318: merge sibling counters only after confirming
                        // the live BPF row belongs to this incarnation (avoids
                        // pre-gate shard locks and redundant key hashes).
                        let effective_counters =
                            if origin.is_some_and(|o| !o.is_peer_synced()) && local_session_id != 0 {
                                sessions.merged_counters_for_handle_and_id(
                                    key,
                                    local_handle,
                                    local_session_id,
                                    counters,
                                )
                            } else {
                                counters
                            };
                        value.last_seen = value.last_seen.max(candidate_last_seen);
                        value.policy_id = reresolved_policy_id;
                        let (fp, fb, rp, rb) = mirrored_counters(
                            (
                                value.fwd_packets,
                                value.fwd_bytes,
                                value.rev_packets,
                                value.rev_bytes,
                            ),
                            &effective_counters,
                        );
                        value.fwd_packets = fp;
                        value.fwd_bytes = fb;
                        value.rev_packets = rp;
                        value.rev_bytes = rb;
                        let effective_state = if key.protocol != crate::ip_proto::PROTO_TCP
                            && rp > 0
                        {
                            SESS_STATE_ESTABLISHED
                        } else {
                            candidate_state
                        };
                        let next_state = advance_conntrack_state(value.state, effective_state);
                        // #19372: when the live BPF row has already advanced past
                        // this worker's state (e.g. peer RST wrote CLOSED/2s while
                        // this worker's replica still holds FIN_WAIT/30s or
                        // ESTABLISHED/1800s), do not overwrite the live timeout.
                        let state_superseded =
                            effective_state != SESS_STATE_NONE && next_state != effective_state;
                        if expires_after_ns > 0 && !state_superseded {
                            let candidate_timeout = (expires_after_ns / 1_000_000_000) as u32;
                            // #18530: defense-in-depth — a non-closing
                            // `WorkerLocalImport` replica must never regress a
                            // live Established BPF conntrack timeout (1800 ->
                            // 20) even when it served reverse traffic locally;
                            // closing (`FIN`/`RST`) replicas and authoritative
                            // rows still write directly so close shortening
                            // (1800 -> 30 / 2) is preserved.
                            value.timeout = if origin == Some(SessionOrigin::WorkerLocalImport)
                                && !closing
                            {
                                value.timeout.max(candidate_timeout)
                            } else {
                                candidate_timeout
                            };
                        }
                        value.state = next_state;
                        value.flags = refresh_cluster_synced_flags(value.flags, origin);
                        if matches!(
                            conntrack_refresh_update(target, key, ConntrackValueRef::V4(&value)),
                            Some(ConntrackRefreshUpdateOutcome::Error(_))
                        ) {
                            update_errors = update_errors.saturating_add(1);
                        }
                    }
                    ConntrackTarget::V6(_) => {
                        let mut value: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
                        if conntrack_lookup(
                            target,
                            key,
                            ConntrackValueMutRef::V6(&mut value),
                        ) != Some(0)
                        {
                            return;
                        }
                        // #19318: never mutate a newer incarnation's BPF row on
                        // 5-tuple reuse (mirrors V4 guard above).
                        if value.session_id != 0
                            && local_session_id != 0
                            && value.session_id != local_session_id
                        {
                            return;
                        }
                        let effective_counters =
                            if origin.is_some_and(|o| !o.is_peer_synced()) && local_session_id != 0 {
                                sessions.merged_counters_for_handle_and_id(
                                    key,
                                    local_handle,
                                    local_session_id,
                                    counters,
                                )
                            } else {
                                counters
                            };
                        value.last_seen = value.last_seen.max(candidate_last_seen);
                        value.policy_id = reresolved_policy_id;
                        let (fp, fb, rp, rb) = mirrored_counters(
                            (
                                value.fwd_packets,
                                value.fwd_bytes,
                                value.rev_packets,
                                value.rev_bytes,
                            ),
                            &effective_counters,
                        );
                        value.fwd_packets = fp;
                        value.fwd_bytes = fb;
                        value.rev_packets = rp;
                        value.rev_bytes = rb;
                        let effective_state = if key.protocol != crate::ip_proto::PROTO_TCP
                            && rp > 0
                        {
                            SESS_STATE_ESTABLISHED
                        } else {
                            candidate_state
                        };
                        let next_state = advance_conntrack_state(value.state, effective_state);
                        // #19372: when the live BPF row has already advanced past
                        // this worker's state (e.g. peer RST wrote CLOSED/2s while
                        // this worker's replica still holds FIN_WAIT/30s or
                        // ESTABLISHED/1800s), do not overwrite the live timeout.
                        let state_superseded =
                            effective_state != SESS_STATE_NONE && next_state != effective_state;
                        if expires_after_ns > 0 && !state_superseded {
                            let candidate_timeout = (expires_after_ns / 1_000_000_000) as u32;
                            // #18530: defense-in-depth — a non-closing
                            // `WorkerLocalImport` replica must never regress a
                            // live Established BPF conntrack timeout (1800 ->
                            // 20) even when it served reverse traffic locally;
                            // closing (`FIN`/`RST`) replicas and authoritative
                            // rows still write directly so close shortening
                            // (1800 -> 30 / 2) is preserved.
                            value.timeout = if origin == Some(SessionOrigin::WorkerLocalImport)
                                && !closing
                            {
                                value.timeout.max(candidate_timeout)
                            } else {
                                candidate_timeout
                            };
                        }
                        value.state = next_state;
                        value.flags = refresh_cluster_synced_flags(value.flags, origin);
                        if matches!(
                            conntrack_refresh_update(target, key, ConntrackValueRef::V6(&value)),
                            Some(ConntrackRefreshUpdateOutcome::Error(_))
                        ) {
                            update_errors = update_errors.saturating_add(1);
                        }
                    }
                    ConntrackTarget::NoMap { .. } | ConntrackTarget::CrossFamily => {}
                }
            });
        },
    );
    RefreshSliceOutcome {
        cursor: next,
        max_session_volume,
        update_errors,
    }
}

pub(super) fn publish_session_map_entry_for_session(
    map: SteeringMap<'_>,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    has_routing_domains: bool,
    has_multiple_zones: bool,
) -> io::Result<()> {
    publish_session_map_entry_for_session_with_origin(
        map,
        key,
        decision,
        metadata,
        SessionOrigin::ForwardFlow,
        has_routing_domains,
        has_multiple_zones,
    )
}

pub(super) fn publish_session_map_entry_for_session_with_origin(
    map: SteeringMap<'_>,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    // #9517: the SECOND publish site, which does not go through the `lo0`
    // downgrade in `session_glue`. A fix at that site alone is partial.
    has_routing_domains: bool,
    has_multiple_zones: bool,
) -> io::Result<()> {
    if uses_kernel_local_session_map_entry(
        key,
        decision,
        metadata,
        origin,
        has_routing_domains,
        has_multiple_zones,
    ) {
        let mut rows: smallvec::SmallVec<[(SessionKey, u8); 2]> = smallvec::SmallVec::new();
        rows.push((key.clone(), USERSPACE_SESSION_ACTION_PASS_TO_KERNEL));
        // For SNATed local-delivery sessions (e.g., ICMP to an interface-NAT
        // address), the reply packet arrives with the SNAT address as
        // destination. Publish the reverse session key so the XDP shim
        // redirects reply packets to the helper for reverse-NAT processing
        // instead of passing them to the kernel where no NAT reversal exists.
        if decision.nat.rewrite_src.is_some() {
            let reverse_wire = reverse_session_key(key, decision.nat);
            if reverse_wire != *key {
                rows.push((reverse_wire, USERSPACE_SESSION_ACTION_REDIRECT));
            }
        }
        // #9560: ONE entry publish, so a worker's claims move from a live row set it held
        // for this key (refresh, demote, promote) to exactly these rows.
        return publish_session_rows(map, key, &rows);
    }
    publish_live_session_entry(map, key, decision.nat, metadata.is_reverse)
}

/// Update only the receiver-origin bit in an existing conntrack-map row.
///
/// Transition paths (helper promotion/demotion) already have a complete row
/// with counters, timestamps, NAT state, and creation time. Rebuilding that
/// row through `publish_bpf_conntrack_entry` would overwrite those fields, so
/// this path does a read/modify/write and preserves every byte except bit 9.
pub(super) fn update_session_cluster_synced_origin(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    peer_synced: bool,
) {
    // #13668: void RMW — decline is a silent skip; the next transition or
    // refresh re-stamps the origin bit.
    with_conntrack_rmw(key, (), || {
        update_session_cluster_synced_origin_raw(conntrack_v4_fd, conntrack_v6_fd, key, peer_synced)
    })
}

/// #18552: the origin-bit RMW for a caller that already holds the tuple's
/// worker install permit across its table mutation (the synced promotion).
///
/// `update_session_cluster_synced_origin` admits through `with_publish`, which
/// needs an Idle tuple. Under the caller's OWN install permit the tuple is
/// Publishing, so that variant declines silently and the promoted session's
/// conntrack row stays marked peer-synced. The permit is the admission here,
/// as for `publish_bpf_conntrack_entry_under_gate_with_source_nat`: it already
/// excludes every lease and clear fence for the whole transaction. `permits`
/// is the caller's witness: debug builds assert that one of them fences the
/// canonical `key` (review P3-1), so a caller holding a permit for a different
/// tuple, or none, cannot run this RMW ungated unnoticed.
pub(super) fn update_session_cluster_synced_origin_under_permit(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    peer_synced: bool,
    permits: &[InstallPermit],
) {
    debug_assert!(
        permits.iter().any(|permit| permit.covers(key)),
        "#18552: origin RMW under a permit that does not fence {key:?}"
    );
    update_session_cluster_synced_origin_raw(conntrack_v4_fd, conntrack_v6_fd, key, peer_synced)
}

fn update_session_cluster_synced_origin_raw(
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    key: &SessionKey,
    peer_synced: bool,
) {
    let target = conntrack_target(conntrack_v4_fd, conntrack_v6_fd, key);
    match target {
        ConntrackTarget::V4(_) => {
            let mut value: BpfSessionValueV4 = unsafe { std::mem::zeroed() };
            if conntrack_lookup(
                target,
                key,
                ConntrackValueMutRef::V4(&mut value),
            ) == Some(0)
            {
                value.flags = cluster_synced_flags(value.flags, peer_synced);
                let _ = conntrack_update(
                    target,
                    key,
                    ConntrackValueRef::V4(&value),
                    libbpf_sys::BPF_EXIST as u64,
                );
            }
        }
        ConntrackTarget::V6(_) => {
            let mut value: BpfSessionValueV6 = unsafe { std::mem::zeroed() };
            if conntrack_lookup(
                target,
                key,
                ConntrackValueMutRef::V6(&mut value),
            ) == Some(0)
            {
                value.flags = cluster_synced_flags(value.flags, peer_synced);
                let _ = conntrack_update(
                    target,
                    key,
                    ConntrackValueRef::V6(&value),
                    libbpf_sys::BPF_EXIST as u64,
                );
            }
        }
        ConntrackTarget::NoMap { .. } | ConntrackTarget::CrossFamily => {}
    }
}

/// Verify a session key exists in the BPF map (read-back after publish).
pub(super) fn verify_session_key_in_bpf(map_fd: c_int, key: &SessionKey) -> bool {
    let map_key = session_map_key(key);
    let mut value = 0u8;
    let rc = unsafe {
        libbpf_sys::bpf_map_lookup_elem(
            map_fd,
            (&map_key as *const UserspaceSessionMapKey).cast::<c_void>(),
            (&mut value as *mut u8).cast::<c_void>(),
        )
    };
    rc == 0
}

pub(super) fn delete_live_session_entry(
    map: SteeringMap<'_>,
    key: &SessionKey,
    nat: NatDecision,
    is_reverse: bool,
) {
    // #9560: `key` gives up every row it owns; a row another owner still holds stays.
    let keys: smallvec::SmallVec<[SessionKey; 4]> = live_session_rows(key, nat, is_reverse)
        .into_iter()
        .map(|(row_key, _)| row_key)
        .collect();
    release_session_rows(map, key, &keys);
}

/// Give up EVERY row the handle's holder still holds for `owner`, whatever decision
/// published them (#9560 round 3).
///
/// The recovery paths have no decision left to derive rows from. The delete-drop sweep
/// (`session_glue/delete_drop_sweep.rs`) drops a peer-synced session the shared authority
/// no longer holds, and `handle_delete_synced`'s no-entry arm runs when the local table
/// has already lost the entry. Releasing only the bare key there left every other row the
/// entry had published — the NAT and forward-wire aliases — claimed by a holder that will
/// never name them again, so the BPF row outlived its session and the registry grew with
/// unique-key churn until publishes failed.
/// Retire every steering claim `worker_id` holds, deleting each row it was the last
/// owner of (#9560 round 3). The coordinator calls this behind the `holders_retired`
/// CAS when the supervisor declares a worker dead; that worker never runs its own
/// teardown, so without this its bit suppresses every later delete of the rows it held.
pub(super) fn retire_worker_steering_rows(map: SteeringMap<'_>, worker_id: u32) -> usize {
    map.owners.retire_worker(
        worker_id,
        |row| delete_steering_row(map, row, None),
        |row, action| {
            let _ = write_steering_row(map, &session_key_for_row(row), action);
        },
    )
}

/// Give up the COORDINATOR's claims for `owner`, through any handle onto the same
/// registry (#9560 round 3).
///
/// The coordinator claims what it publishes on behalf of shared authority — the HA
/// import, the bringup replay, the RG-activation prewarm — so the claim has to go when
/// that authority does. Every authoritative removal (`remove_shared_session` and its
/// callers) runs on a path holding a WORKER handle, so the holder is substituted here
/// rather than threading a second map through each call site.
///
/// #19147: the removal primitive itself now releases the coordinator's held rows
/// under the shared lock. Explicit calls remain only where a tuple permit or lease
/// covers them (`session_delta.rs`, the admission shed, the HA delete).
pub(super) fn release_coordinator_session_rows(map: SteeringMap<'_>, owner: &SessionKey) {
    release_all_session_rows(
        SteeringMap {
            holder: SteeringHolder::Coordinator,
            ..map
        },
        owner,
    );
}

/// #19147 (review, seat r23 P3-2): the BPF operations a coordinator release
/// decided on, to be performed after the shared-session lock is released
/// (`commit_deferred_steering_ops`).
#[derive(Debug, Default)]
pub(in crate::afxdp) struct DeferredSteeringOps {
    deletes: smallvec::SmallVec<[SteeringRow; 4]>,
    restores: smallvec::SmallVec<[SteeringRow; 4]>,
}

/// #19147: give up exactly the rows the COORDINATOR holds for `owner`, and
/// nothing else. The shared store calls this on every removal of `owner`'s
/// shared entry (`remove_shared_session_if`), because a coordinator claim
/// stands for that shared authority. Unlike
/// [`release_coordinator_session_rows`] it names no row: a removal of an
/// entry the coordinator never claimed is a registry lookup with no BPF
/// syscall, and an unowned row is left to the releases that name it.
///
/// This is phase 1: the registry bookkeeping only, with NO BPF syscall
/// (#19147 review, seat r23 P3-2). The removal primitive runs it under the
/// global shared-session lock, which every new-flow publish takes; a BPF
/// delete there measured ~1 ms in its tail and raised contending lockers'
/// p999 ~10x during a removal burst. Phase 2, `commit_deferred_steering_ops`,
/// runs after that lock. There is deliberately no one-step form: every caller,
/// tests included, runs the two phases the way the removal primitive does.
pub(in crate::afxdp) fn release_coordinator_held_rows_deferred(
    owners: &SteeringRowOwners,
    owner: &SessionKey,
) -> DeferredSteeringOps {
    let mut deletes = smallvec::SmallVec::new();
    let mut restores = smallvec::SmallVec::new();
    owners.release_entry(
        owner,
        SteeringHolder::Coordinator,
        &[],
        |row| deletes.push(*row),
        |row, _action| restores.push(*row),
    );
    DeferredSteeringOps { deletes, restores }
}

/// #19145 (review Seat 2, mirroring #19147): compute the `(SessionKey, action)`
/// steering rows for one session entry with zero locks and zero BPF I/O.
pub(in crate::afxdp) fn session_map_rows_for_session(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    has_routing_domains: bool,
    has_multiple_zones: bool,
) -> smallvec::SmallVec<[(SessionKey, u8); 4]> {
    if uses_kernel_local_session_map_entry(
        key,
        decision,
        metadata,
        origin,
        has_routing_domains,
        has_multiple_zones,
    ) {
        let mut rows: smallvec::SmallVec<[(SessionKey, u8); 4]> = smallvec::SmallVec::new();
        rows.push((key.clone(), USERSPACE_SESSION_ACTION_PASS_TO_KERNEL));
        if decision.nat.rewrite_src.is_some() {
            let reverse_wire = reverse_session_key(key, decision.nat);
            if reverse_wire != *key {
                rows.push((reverse_wire, USERSPACE_SESSION_ACTION_REDIRECT));
            }
        }
        rows
    } else {
        live_session_rows(key, decision.nat, metadata.is_reverse)
    }
}

/// #19145 (review Seat 2, mirroring #19147): phase 1 -> phase 2 handoff for a
/// deferred coordinator steering publish. Phase 1 (`stage_session_map_rows_deferred`)
/// runs under `shared_sessions` with ZERO BPF syscalls; phase 2
/// (`commit_deferred_steering_publish`) runs after `shared_sessions` is dropped.
#[derive(Debug)]
pub(in crate::afxdp) struct DeferredSteeringPublish {
    owner: SessionKey,
    rows: smallvec::SmallVec<[(SteeringRow, SessionKey); 4]>,
    stale: DeferredSteeringOps,
    /// #19180: true when staged against a negative ("no map") fd, so phase 1
    /// recorded no claims in `map.owners` and phase 2 fails fast without
    /// touching `map.owners` or emitting an unlocked write record.
    no_map: bool,
}

/// #19145 (review Seat 2): phase 1 of a deferred steering publish. Records
/// coordinator claims in `SteeringRowOwners` and collects any stale-row ops
/// under the caller's `shared_sessions` lock with ZERO BPF syscalls.
///
/// #19180: when `map.fd < 0` ("no map"), skips touching `map.owners` entirely
/// (no transient claim is recorded and no stale ops are collected) and marks
/// the handoff `no_map: true`.
pub(in crate::afxdp) fn stage_session_map_rows_deferred(
    map: SteeringMap<'_>,
    owner: &SessionKey,
    rows: &[(SessionKey, u8)],
) -> DeferredSteeringPublish {
    let mut claims: smallvec::SmallVec<[(SteeringRow, u8); 4]> = smallvec::SmallVec::new();
    let mut commit_rows: smallvec::SmallVec<[(SteeringRow, SessionKey); 4]> =
        smallvec::SmallVec::new();
    for (key, value) in rows {
        if !steering_key_is_publishable(key) {
            continue;
        }
        let row = session_map_row(key);
        claims.push((row, *value));
        commit_rows.push((row, key.clone()));
    }
    if map.fd < 0 {
        return DeferredSteeringPublish {
            owner: owner.clone(),
            rows: commit_rows,
            stale: DeferredSteeringOps::default(),
            no_map: true,
        };
    }
    let mut deletes = smallvec::SmallVec::new();
    let mut restores = smallvec::SmallVec::new();
    map.owners.claim_entry_deferred(
        owner,
        map.holder,
        &claims,
        |row| deletes.push(*row),
        |row, _action| restores.push(*row),
    );
    DeferredSteeringPublish {
        owner: owner.clone(),
        rows: commit_rows,
        stale: DeferredSteeringOps { deletes, restores },
        no_map: false,
    }
}

/// #19145 (review Seat 2): phase 2 of a deferred steering publish, called
/// AFTER `shared_sessions` is released. Re-checks each row's claim under
/// `(holdings, row)` before issuing `write_steering_row`, so a concurrent
/// `remove_shared_session_if` or `retire_coordinator` that already dropped the
/// claim causes a clean skip with zero resurrection. Any failed write rolls
/// back its own claim under the same lock hold. Finally commits any stale-row
/// ops collected during phase 1.
pub(in crate::afxdp) fn commit_deferred_steering_publish(
    map: SteeringMap<'_>,
    staged: DeferredSteeringPublish,
) -> io::Result<()> {
    if staged.no_map {
        return if staged.rows.is_empty() {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(libc::EBADF))
        };
    }
    let mut first_err: Option<io::Error> = None;
    for (row, key) in &staged.rows {
        if let Err(err) = map.owners.commit_deferred_publish_row(
            row,
            &staged.owner,
            map.holder,
            |action| write_steering_row(map, key, action),
        ) && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    commit_deferred_steering_ops(map, staged.stale);
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// #19147 (review, seat r23 P3-2): phase 2, after the shared-session lock:
/// each op is re-checked under its row-shard lock (`commit_deferred_row`), so a
/// replacement that claimed and wrote a row in between keeps it.
pub(in crate::afxdp) fn commit_deferred_steering_ops(map: SteeringMap<'_>, ops: DeferredSteeringOps) {
    let write = |row: &SteeringRow, action: u8| {
        let _ = write_steering_row(map, &session_key_for_row(row), action);
    };
    for row in &ops.deletes {
        map.owners
            .commit_deferred_row(row, false, |row| delete_steering_row(map, row, None), write);
    }
    for row in &ops.restores {
        map.owners
            .commit_deferred_row(row, true, |row| delete_steering_row(map, row, None), write);
    }
}

pub(super) fn release_all_session_rows(map: SteeringMap<'_>, owner: &SessionKey) {
    // The owner's OWN row is named, not just whatever the holder is recorded as holding.
    // A row no one is registered for — one an earlier helper incarnation left in the
    // pinned map, or one whose claims were retired — is deleted exactly as it was before
    // #9560. Releasing only the recorded holdings would have dropped that cleanup, which
    // is the behaviour `a_synced_delete_for_an_absent_session_honours_the_rows_other_owners_9560`
    // pins with its unowned control.
    release_session_rows(map, owner, std::slice::from_ref(owner));
}

fn for_each_session_map_redirect_key<F>(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    _origin: SessionOrigin,
    mut f: F,
) where
    F: FnMut(SessionKey),
{
    f(key.clone());
    if !metadata.is_reverse {
        let wire_key = forward_wire_key(key, decision.nat);
        if wire_key != *key {
            f(wire_key);
        }
        let reverse_wire = reverse_session_key(key, decision.nat);
        if reverse_wire != *key {
            f(reverse_wire.clone());
        }
        let reverse_canonical = reverse_canonical_key(key, decision.nat);
        if reverse_canonical != *key && reverse_canonical != reverse_wire {
            f(reverse_canonical);
        }
    }
}

#[cfg(test)]
fn session_map_redirect_keys_for_session(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
) -> Vec<SessionKey> {
    let mut keys = Vec::with_capacity(4);
    for_each_session_map_redirect_key(key, decision, metadata, origin, |redirect_key| {
        keys.push(redirect_key);
    });
    keys
}

pub(super) fn delete_session_map_redirect_for_session(
    map: SteeringMap<'_>,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
) {
    // #9560: the walk also names derived rows this entry never published (the kernel-local
    // publish writes only `key` and, under SNAT, `reverse_wire`). For those the entry is not
    // an owner, so a row a sibling owns stays and an ownerless row is deleted as before. A
    // worker also gives up any row it still holds for `key` from an earlier decision.
    let mut keys: smallvec::SmallVec<[SessionKey; 4]> = smallvec::SmallVec::new();
    for_each_session_map_redirect_key(key, decision, metadata, origin, |redirect_key| {
        keys.push(redirect_key)
    });
    release_session_rows(map, key, &keys);
}

pub(super) fn delete_session_map_entry_for_removed_session(
    map: SteeringMap<'_>,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
) {
    // Default to SyncImport for backwards-compatible callers where
    // the session being deleted is always from a sync path.
    let _ = delete_session_map_entry_for_removed_session_with_origin_and_id(
        map,
        key,
        decision,
        metadata,
        SessionOrigin::SyncImport,
        -1,
        -1,
        0,
    );
}


pub(super) fn delete_session_map_entry_for_removed_session_with_origin_and_id(
    map: SteeringMap<'_>,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    session_id: u64,
) -> ConntrackDeleteResult {
    // #7743: the conntrack mirror is deleted unconditionally. This was written
    // as an `if uses_kernel_local_session_map_entry(..) { delete; return } delete`
    // whose two arms called the SAME function with the SAME arguments, so the
    // branch never changed an outcome. It is collapsed rather than given a
    // second behaviour because the delete is already correct for both cases:
    // the kernel-local publish path writes its entry under `session_map_key`
    // (only the map VALUE differs — `USERSPACE_SESSION_ACTION_PASS_TO_KERNEL`),
    // and a BPF delete addresses the row by KEY, so the redirect walk below
    // removes the kernel-local row and the live row alike.
    delete_session_map_redirect_for_session(map, key, decision, metadata, origin);
    if conntrack_maps_unavailable(conntrack_v4_fd, conntrack_v6_fd) {
        return ConntrackDeleteResult::Deleted;
    }
    delete_bpf_conntrack_entry_for_session_result(
        conntrack_v4_fd,
        conntrack_v6_fd,
        key,
        session_id,
    )
}

/// #19313: conflict-safe twin of
/// [`delete_session_map_entry_for_removed_session_with_origin_and_id`] used
/// when a stale session is revoked due to `InvalidAllocationConflict`. Releases
/// only `key` itself (plus rows `key` explicitly owns in `map.owners`), never
/// blindly deleting a colliding derived `reverse_wire` / `wire_key` belonging
/// to a live Flow B, and performs incarnation-gated conntrack deletion.
pub(super) fn delete_session_map_entry_for_conflicting_session_with_id(
    map: SteeringMap<'_>,
    key: &SessionKey,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    session_id: u64,
) -> ConntrackDeleteResult {
    release_session_rows(map, key, std::slice::from_ref(key));
    if conntrack_maps_unavailable(conntrack_v4_fd, conntrack_v6_fd) {
        return ConntrackDeleteResult::Deleted;
    }
    delete_bpf_conntrack_entry_for_session_result(
        conntrack_v4_fd,
        conntrack_v6_fd,
        key,
        session_id,
    )
}

#[cfg(test)]
#[path = "../bpf_map_tests.rs"]
mod tests;

mod publish_conntrack;

// #2003: behaviour-preserving code motion. Each submodule owns one
// cluster — `ha.rs` the HA liveness-slot writes (XSK + heartbeat map
// updates that gate active-binding state), `metrics.rs` the telemetry
// counters plus the raw-ring / session-map diagnostics, `pin.rs` the
// libbpf fd-pinning RAII wrapper and the pinned degraded-path stats
// reader. Items keep their original `pub(in crate::afxdp)` visibility and
// are re-exported so the parent `afxdp` glob (`use self::bpf_map::*`) and
// the relocated `bpf_map_tests.rs` (`use super::*`) resolve them by bare
// name exactly as before. Mirrors the `publish_conntrack.rs` precedent
// (#1356).
pub(crate) mod ctrl_row;
mod ha;
mod metrics;
mod pin;
mod steering_owners;

pub(in crate::afxdp) use ctrl_row::*;
pub(in crate::afxdp) use ha::*;
pub(in crate::afxdp) use metrics::*;
pub(in crate::afxdp) use pin::*;
pub(in crate::afxdp) use publish_conntrack::ALG_DISABLE_PPTP;
pub(in crate::afxdp) use steering_owners::*;
