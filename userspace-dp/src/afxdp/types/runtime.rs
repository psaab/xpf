// Worker / runtime / per-binding plumbing types extracted from
// afxdp/types/mod.rs (Issue 68.4). Includes worker handles + commands,
// validation/disposition runtime state, debug poll counters, the
// per-call WorkerContext / TelemetryContext bundles, BindingPlan,
// XdpOptions, ResolutionDebug, LearnedNeighborKey, and the small HA
// runtime types that the worker needs to thread through the dispatch
// pipeline.
//
// Pure relocation. Original `pub(super)` widened to `pub(in crate::afxdp)`
// in this file; types/mod.rs re-exports via `pub(in crate::afxdp) use
// runtime::*;` so external call sites resolve unchanged.

use super::*;

#[repr(C)]
pub(in crate::afxdp) struct XdpOptions {
    pub(in crate::afxdp) flags: u32,
}

/// #7209: **every field is `Arc`-backed, and that is load-bearing.** The
/// worker's `JoinHandle` used to live here as an `Option<JoinHandle<()>>` and
/// was consumed with `join.take()`, which is the only thing that ever needed
/// `&mut` on a `WorkerRuntimeRecord`. It now lives in `WorkerManager::joins`
/// (lifecycle state, one producer in `reconcile/bringup.rs` and one consumer in
/// `WorkerManager::stop_and_clear`) so the record can be published behind an
/// `Arc` and read by the off-lock peer-synced import path.
///
/// Adding a non-`Arc` field back here re-imposes `&mut` on the record and
/// breaks that. If you need per-worker mutable state, put it behind its own
/// `Arc<Mutex<..>>` / atomic like the four slots above.
pub(in crate::afxdp) struct WorkerHandle {
    pub(in crate::afxdp) stop: Arc<CachePaddedAtomicBool>,
    pub(in crate::afxdp) heartbeat: Arc<CachePaddedAtomicU64>,
    pub(in crate::afxdp) commands: Arc<WorkerCommandQueue>,
    pub(in crate::afxdp) session_export_ack: Arc<AtomicU64>,
    pub(in crate::afxdp) cos_status: Arc<WorkerCoSStatusSlot>,
    // #869: per-worker busy/idle runtime telemetry publish slot.
    pub(in crate::afxdp) runtime_atomics: Arc<super::worker_runtime::WorkerRuntimeAtomics>,
    /// #1621: per-worker cold-path histogram publish slot. Separate
    /// from runtime_atomics per #1619 plan v3 Codex r1 finding 2 —
    /// the cold-path seqlock (cold_window_gen) is independent of the
    /// runtime seqlock (window_gen). Worker thread writes via
    /// publish_from_local() every ~1s tick; coordinator status path
    /// reads via snapshot() at each /metrics scrape (~1 Hz default).
    pub(in crate::afxdp) cold_path_atomics: Arc<super::cold_path_hist::WorkerColdPathAtomics>,
}

pub(in crate::afxdp) struct LocalTunnelSourceHandle {
    pub(in crate::afxdp) stop: Arc<AtomicBool>,
    /// #2412/#10409: local-origin threads block in poll(2) on this eventfd.
    /// After setting `stop`, join paths signal it so the thread wakes
    /// immediately instead of waiting for the poll cap. WG control threads
    /// also use it for worker-to-TUN local-delivery wakeups.
    pub(in crate::afxdp) wake: Option<Arc<TunnelWake>>,
    pub(in crate::afxdp) join: Option<JoinHandle<()>>,
}

impl LocalTunnelSourceHandle {
    /// #2412/#10409: request stop and wake the thread's poll(2). Set
    /// `stop` first so the woken thread observes it on its next stop-check,
    /// then signal the eventfd so a thread blocked in poll exits immediately
    /// rather than after the poll cap. Both GRE and WG handles use this wake.
    pub(in crate::afxdp) fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(wake) = &self.wake {
            wake.signal();
        }
    }
}

/// #1881: lifecycle entry for one GRE local-origin thread, keyed by
/// tunnel_endpoint_id in `Coordinator::tunnel_sources`. Mirrors
/// `WgControlEntry` minus the engine pointer — GRE has no engine, and
/// endpoint CONTENT changes (destination/source/key, routes, CoS)
/// flow to the live thread through the shared forwarding ArcSwap, so
/// only the TUN ATTACHMENT is spawn-baked identity.
///
/// `handle == None` is a TOMBSTONE (thread exited; backoff stamp +
/// attachment retained). Entries are removed ONLY by the apply-time
/// stale prune, the defer-branch snapshot prune, and `stop_inner` —
/// never by the finished sweep (#1866 D1 rule).
pub(crate) struct LocalTunnelSourceEntry {
    /// Live (or finished-but-unswept) thread handle. `None` = tombstone.
    pub(in crate::afxdp) handle: Option<LocalTunnelSourceHandle>,
    /// TUN attachment captured at spawn: logical ifindex + resolved
    /// tunnel name. Attachment drift is the ONLY restart condition.
    pub(in crate::afxdp) spawned_ifindex: i32,
    pub(in crate::afxdp) spawned_tunnel_name: String,
    /// Delivery endpoint for the CURRENT spawn attempt: the mpsc sender
    /// plus the eventfd that wakes the thread's poll(2) (#2412). A fresh
    /// channel + eventfd pair is created per spawn (the Receiver dies
    /// with the thread); a failed spawn leaves this `None`; publication
    /// into `local_tunnel_deliveries` is restricted to entries with a
    /// live handle (plan v3 SMR-2 / AGY r1 R2).
    pub(in crate::afxdp) delivery_tx: Option<LocalTunnelDelivery>,
    /// Stamped at EVERY spawn attempt (success or failure).
    pub(in crate::afxdp) last_spawn_attempt_ns: u64,
}

/// #1866: lifecycle entry for one WG control thread, keyed by
/// tunnel_endpoint_id in `Coordinator::wg_control_threads`.
///
/// An entry whose `handle` is `None` is a TOMBSTONE: the thread exited
/// (bind/TUN failure, panic, clean stop) but the entry is retained so
/// the respawn backoff (`last_spawn_attempt_ns`) and the recorded
/// identity/attachment survive until the endpoint actually leaves the
/// desired set. Entries are removed ONLY by the apply-time stale prune
/// (endpoint removed / engine identity changed / attachment changed),
/// the defer-branch snapshot prune, and `stop_inner` — never by the
/// finished sweep.
/// #17089: the single capture of every by-value input a WG control
/// thread is spawned with. Built ONLY by `Coordinator::wg_spawn_inputs`;
/// `WgControlEntry` stores it as `spawned`, the spawn moves its fields
/// into `wg_control_loop`, and the stale prune recomputes it and
/// compares whole-value — so a new spawn-time input needs exactly one
/// new field here (plus its use in the loop), never a new `spawned_*`
/// entry field, a second literal assignment, and a hand-written prune
/// arm. The five lockstep additions behind this struct are #2921
/// (`outer_mtu`), #5291 (`per_peer_outer_mtu`), #9521
/// (`kernel_transport`), #10196 (`outer_bind_device`) and #14675
/// (`peer_config`); the first and last shipped as stale-capture defects
/// because a capture existed without a matching prune arm.
///
/// Equality is field-wise with `Arc::ptr_eq` for the engine: two
/// captures of the same live engine are equal, a rebuilt engine is
/// not — the `engine_changed` semantics the old `engine_ptr: usize`
/// encoded, without the ABA exposure of a bare address held by a
/// tombstone that no longer holds the Arc.
#[derive(Clone)]
pub(crate) struct WgSpawnInputs {
    /// The engine the thread drives. Identity-compared (`ptr_eq`).
    pub(in crate::afxdp) engine: std::sync::Arc<crate::afxdp::wg::WgEngine>,
    /// TUN attachment (#1866 D5): logical ifindex + resolved tunnel
    /// name. Drift restarts the thread on the new TUN even when the
    /// crypto identity is unchanged.
    pub(in crate::afxdp) ifindex: i32,
    pub(in crate::afxdp) tunnel_name: String,
    /// UDP listen port the thread binds. Covered by the engine identity
    /// today (`wg_identity_unchanged` compares it), captured here so
    /// the prune no longer relies on that implicit coupling.
    pub(in crate::afxdp) listen_port: u16,
    /// #2921: resolved OUTER (underlay) MTU handed to the TUN-origin
    /// egress guard. The WG identity tuple ignores the transport
    /// table / egress MTU, so a same-engine underlay change must
    /// restart the thread to keep the local path on the same MTU the
    /// transit path re-resolves per snapshot.
    pub(in crate::afxdp) outer_mtu: usize,
    /// #5291: `outer_mtu` resolved PER PEER (keyed by pubkey). Only
    /// peers with a configured endpoint appear; absence falls back to
    /// `outer_mtu` in the loop. A non-first peer's MTU change moves no
    /// scalar, so the whole map is compared.
    pub(in crate::afxdp) per_peer_outer_mtu: std::collections::HashMap<[u8; 32], usize>,
    /// #10196: VRF master (`SO_BINDTODEVICE`) captured by the socket at
    /// spawn. A transport-table move between default and named VRFs
    /// restarts the thread even on an unchanged engine.
    pub(in crate::afxdp) outer_bind_device: Option<String>,
    /// #9521/#9587: whether the thread may write kernel-path transport
    /// plaintext to its TUN, decided from the listen port and the
    /// snapshot's steered listen-port set.
    pub(in crate::afxdp) kernel_transport: WgKernelTransport,
    /// #14675: peer configuration captured at spawn (pubkey, configured
    /// literal endpoint, authored DNS hostname per peer, pubkey-sorted).
    /// Kept in the capture per the #17089 acceptance even though
    /// #15950 makes `wg_peers_eq` compare `endpoint_host` (so a peer
    /// change now also rebuilds the engine — see #17094 for the
    /// reachability question): dropping it would silently change the
    /// prune's reason precedence and lose the capture if engine reuse
    /// ever widens again.
    pub(in crate::afxdp) peer_config: Vec<WgPeerSpawnConfig>,
    /// #7158: `(pubkey, authored host:port)` for DNS-hostname peers;
    /// the resolver's targets, captured once at spawn.
    pub(in crate::afxdp) endpoint_hosts: Vec<([u8; 32], String)>,
    /// #19237: configured WireGuard `tunnel source` address (canonicalized:
    /// `Some(ip)` for a non-unspecified native IPv4/IPv6 source, `None` when
    /// unspecified). Pinned via `IP_PKTINFO`/`IPV6_PKTINFO` on control-socket
    /// sends and checked against inbound `local_dst` for same-family packets so
    /// changing `tunnel source` restarts the control thread cleanly.
    pub(in crate::afxdp) outer_source: Option<std::net::IpAddr>,
    /// #15101: address family of the interface's literal endpoints
    /// (`Some(true)` = IPv6, `None` = hostname-only); the resolver's
    /// A/AAAA tie-break, captured once at spawn.
    pub(in crate::afxdp) preferred_v6: Option<bool>,
}

impl PartialEq for WgSpawnInputs {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.engine, &other.engine)
            && self.ifindex == other.ifindex
            && self.tunnel_name == other.tunnel_name
            && self.listen_port == other.listen_port
            && self.outer_mtu == other.outer_mtu
            && self.per_peer_outer_mtu == other.per_peer_outer_mtu
            && self.outer_bind_device == other.outer_bind_device
            && self.kernel_transport == other.kernel_transport
            && self.peer_config == other.peer_config
            && self.endpoint_hosts == other.endpoint_hosts
            && self.outer_source == other.outer_source
            && self.preferred_v6 == other.preferred_v6
    }
}

impl WgSpawnInputs {
    /// #17089: operator-visible stale reason for a capture that differs
    /// from the spawned one: the FIRST differing field, in the exact
    /// precedence and vocabulary the pre-#17089 six-arm prune ladder
    /// produced (`engine_changed`, `attachment_changed`,
    /// `outer_mtu_changed`, `outer_bind_device_changed`,
    /// `kernel_transport_changed`, `peer_config_changed`). Fields that
    /// previously had no arm (listen_port, endpoint_hosts,
    /// preferred_v6 — changes there rebuild the engine, so they are
    /// shadowed by `engine_changed` in practice) report after the
    /// historically-armed fields. Call only when `self != spawned`.
    pub(in crate::afxdp) fn diff_reason(&self, spawned: &Self) -> &'static str {
        if !std::sync::Arc::ptr_eq(&self.engine, &spawned.engine) {
            "engine_changed"
        } else if self.ifindex != spawned.ifindex || self.tunnel_name != spawned.tunnel_name {
            "attachment_changed"
        } else if self.outer_mtu != spawned.outer_mtu
            || self.per_peer_outer_mtu != spawned.per_peer_outer_mtu
        {
            "outer_mtu_changed"
        } else if self.outer_bind_device != spawned.outer_bind_device {
            "outer_bind_device_changed"
        } else if self.kernel_transport != spawned.kernel_transport {
            "kernel_transport_changed"
        } else if self.peer_config != spawned.peer_config {
            "peer_config_changed"
        } else if self.listen_port != spawned.listen_port {
            "listen_port_changed"
        } else if self.endpoint_hosts != spawned.endpoint_hosts {
            "endpoint_hosts_changed"
        } else if self.outer_source != spawned.outer_source {
            "outer_source_changed"
        } else {
            "preferred_v6_changed"
        }
    }
}

/// #1866: lifecycle entry for one WG control thread, keyed by
/// tunnel_endpoint_id in `Coordinator::wg_control_threads`.
///
/// An entry whose `handle` is `None` is a TOMBSTONE: the thread exited
/// (bind/TUN failure, panic, clean stop) but the entry is retained so
/// the respawn backoff (`last_spawn_attempt_ns`) and the recorded
/// identity/attachment survive until the endpoint actually leaves the
/// desired set. Entries are removed ONLY by the apply-time stale prune
/// (endpoint removed / spawn inputs changed), the defer-branch snapshot
/// prune, and `stop_inner` — never by the finished sweep.
pub(crate) struct WgControlEntry {
    /// #7936: this tunnel's endpoint-resolver telemetry, owned HERE rather
    /// than by the resolver, which is a local of the control thread and dies
    /// with it. `None` on a tombstone created before any spawn.
    ///
    /// Held across restarts on purpose: a self-heal respawn reuses this Arc, so
    /// the counters do not reset at the moment an operator is most likely to be
    /// reading them.
    pub(in crate::afxdp) resolver_telemetry:
        Option<std::sync::Arc<crate::afxdp::wg::endpoint_resolver::WgEndpointResolverTelemetry>>,
    /// Live (or finished-but-unswept) thread handle. `None` = tombstone.
    pub(in crate::afxdp) handle: Option<LocalTunnelSourceHandle>,
    /// Delivery endpoint for the current WG control-thread spawn. Worker
    /// local-delivery packets are queued here and written to the persistent
    /// wgN TUN by that thread; publication is restricted to live handles.
    pub(in crate::afxdp) delivery_tx: Option<LocalTunnelDelivery>,
    /// #17089: the spawn-time capture this entry's thread (or failed
    /// spawn attempt) was created with. Kept outside `handle` so
    /// tombstones retain it: the apply-time stale prune compares a
    /// fresh `wg_spawn_inputs` against it on tombstones too (removal
    /// deliberately resets the backoff — a fresh identity deserves an
    /// immediate attempt). `None` only for hand-built test entries
    /// that never went through a spawn.
    pub(in crate::afxdp) spawned: Option<WgSpawnInputs>,
    /// Stamped at EVERY spawn attempt (success or failure), before the
    /// outcome is known. Tombstone-respawn backoff keys off this.
    pub(in crate::afxdp) last_spawn_attempt_ns: u64,
}

impl WgControlEntry {
    /// #17089: ifindex of the stored spawn capture (0 for a hand-built
    /// entry with no capture — test fixtures only).
    pub(in crate::afxdp) fn spawned_ifindex(&self) -> i32 {
        self.spawned.as_ref().map_or(0, |s| s.ifindex)
    }

    /// #17089: tunnel name of the stored spawn capture ("" for a
    /// hand-built entry with no capture — test fixtures only).
    pub(in crate::afxdp) fn spawned_tunnel_name(&self) -> &str {
        self.spawned.as_ref().map_or("", |s| s.tunnel_name.as_str())
    }

    /// #17089: `Arc::ptr_eq` identity of the stored spawn capture's
    /// engine against `engine` (false with no capture).
    #[cfg(test)]
    pub(in crate::afxdp) fn spawned_engine_is(
        &self,
        engine: &std::sync::Arc<crate::afxdp::wg::WgEngine>,
    ) -> bool {
        self.spawned
            .as_ref()
            .is_some_and(|s| std::sync::Arc::ptr_eq(&s.engine, engine))
    }
}

/// #14675: one peer's spawn-time configuration capture, one field of
/// `WgSpawnInputs` (#17089): public key, configured literal endpoint,
/// and authored DNS hostname endpoint. The control thread seeds
/// `peer_pubkeys` / `effective_endpoints` from the engine and the
/// resolver's `endpoint_hosts` from the forwarding state exactly once
/// at spawn. Since #15950, `wg_peers_eq` compares `endpoint_host`, so
/// a hostname-only change rebuilds the engine and the prune's
/// `engine_changed` reason fires first; the capture is retained (see
/// the `peer_config` field doc and #17094) so the value the thread was
/// actually spawned with stays recorded and comparable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WgPeerSpawnConfig {
    pub(in crate::afxdp) pubkey: [u8; 32],
    pub(in crate::afxdp) endpoint: Option<std::net::SocketAddr>,
    pub(in crate::afxdp) endpoint_host: Option<String>,
}

/// #9587: the bound on the steered WireGuard listen-port set, shared by the
/// snapshot decode, the forwarding-state fixed array and the shim ctrl block
/// (`userspace-xdp` carries the same bound; the Go side pins
/// `config.MaxSteeredWireGuardPorts` equal). Glob-re-exported through
/// `types` (`pub(in crate::afxdp) use runtime::*`), so the forwarding build
/// and the supervision reference it as
/// `crate::afxdp::types::WG_STEERED_PORT_SET_MAX`.
pub(crate) const WG_STEERED_PORT_SET_MAX: usize = 8;

/// #9587: may a WireGuard control thread write the plaintext of a TRANSPORT
/// record it received on its kernel socket to its wgN TUN?
///
/// The AF_XDP shim claims transport data for the steered listen-port SET
/// (`UserspaceCtrl.wg_ports`, programmed from
/// `ConfigSnapshot.wg_steered_listen_ports`) and hands it to the worker, which
/// adjudicates the inner packet in the pipeline (#8274). For a steered port a
/// record reaches this socket on a path the shim does not cover, or on a
/// covered path during a degraded window (#9594). Delivery there is
/// posture-gated, not blanket: only firewall-local inner destinations reach
/// the TUN; transit is refused and counted (docs/log/8274.md, "The residual,
/// narrowed by Half A (#10527)"). A record for ANY OTHER port is never
/// claimed: it reaches the kernel on every path, and writing its plaintext to
/// the TUN gave an authenticated peer the kernel's forwarding path with no
/// zone policy, no session and no counters. That write is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WgKernelTransport {
    /// A steered port: consult the kernel-path posture, then deliver only
    /// firewall-local inner destinations to the TUN (#9594 covered/degraded,
    /// #10527 uncovered — transit drops and counts rx_degraded_transit_drops).
    Deliver,
    /// Any other port: authenticate the record (so key confirmation, the replay
    /// window and endpoint roaming behave as for a keepalive), then drop it and
    /// count `rx_unsteered_transport_drops`.
    DropUnsteered,
}

impl WgKernelTransport {
    /// Fail closed: an empty steered set delivers for NO endpoint. The Go
    /// control plane stamps the selected set whenever a WireGuard tunnel is
    /// configured, and the protocol version refuses a daemon that would not.
    /// A zero listen port never matches, even against a set that (by
    /// construction) contains no zero.
    pub(crate) fn for_listen_port(listen_port: u16, steered_ports: &[u16]) -> Self {
        if listen_port != 0 && steered_ports.contains(&listen_port) {
            Self::Deliver
        } else {
            Self::DropUnsteered
        }
    }
}

#[derive(Clone)]
pub(in crate::afxdp) struct BindingPlan {
    pub(in crate::afxdp) status: BindingStatus,
    pub(in crate::afxdp) live: Arc<BindingLiveState>,
    pub(in crate::afxdp) xsk_map_fd: c_int,
    pub(in crate::afxdp) heartbeat_map_fd: c_int,
    /// #9560: the steering map's fd, the coordinator's row-owner registry, and this
    /// plan's worker as the holder that claims rows.
    pub(in crate::afxdp) session_map: crate::afxdp::bpf_map::SteeringMapRef,
    pub(in crate::afxdp) conntrack_v4_fd: c_int,
    pub(in crate::afxdp) conntrack_v6_fd: c_int,
    pub(in crate::afxdp) ring_entries: u32,
    pub(in crate::afxdp) bind_strategy: AfXdpBindStrategy,
    pub(in crate::afxdp) poll_mode: crate::PollMode,
    pub(in crate::afxdp) shared_umem: SharedUmemBindingPlan,
}

/// #6245: the phase in which a per-slot binding setup TERMINALLY failed,
/// carried (as an owned, Copy discriminant) in [`BindingSetupFailure`]. The
/// shared-UMEM-group-attempt-then-recovered case is NOT a terminal failure —
/// it is reported separately as [`BindingRecoveredFallback`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum BindingSetupPhase {
    /// A private (non-shared-UMEM) XSK/UMEM bind failed for this slot.
    Private,
    /// A shared-UMEM group's bind failed AND this slot's private-UMEM
    /// fallback ALSO failed — the slot has no surviving binding. (A group
    /// whose fallback fully recovered is a [`BindingRecoveredFallback`], not
    /// a failure.)
    SharedFallback,
}

impl BindingSetupPhase {
    pub(in crate::afxdp) fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::SharedFallback => "shared-fallback",
        }
    }
}

/// #6245: an EXPLICIT per-slot binding-setup failure carried in
/// [`WorkerStartupReport`]. Pre-#6245 a failed binding was reported ONLY by
/// OMISSION — the slot was simply absent from `bound_slots`, discarding the
/// causal error, the phase, and the fallback path (`worker_loop_setup` merely
/// logged + mutated `BindingLiveState.last_error`). The readiness barrier could
/// prove incompleteness (bound != planned) but not say WHY. This makes the
/// cause explicit so the barrier's fail-closed diagnostic carries the slot,
/// phase, and owned error string. Owned strings only — this is the one-shot
/// cold setup path, never per-packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct BindingSetupFailure {
    pub(in crate::afxdp) slot: u32,
    /// #7497: the NIC coordinate the slot was for. A slot number is a position
    /// in the minted sequence with no external meaning, and since per-interface
    /// queue planning the slot -> (interface, queue) mapping shifts whenever any
    /// interface's queue count changes — so an operator reading a fail-closed
    /// bringup refusal could not tell WHICH queue failed.
    pub(in crate::afxdp) interface: String,
    pub(in crate::afxdp) queue_id: u32,
    pub(in crate::afxdp) phase: BindingSetupPhase,
    pub(in crate::afxdp) reason: String,
}

/// #7497: the NIC coordinate of a binding, captured from its plan's status
/// before the plan is moved into the bind call.
///
/// Exists so the capture is ONE named operation with a test behind it. The
/// three fields were previously read individually at each failure site, which
/// left the capture unguarded: emptying the interface there passed the entire
/// suite, because every cell that renders a failure constructs one directly
/// rather than going through a bind. Routing the capture through here does not
/// make the call sites' `of(&plan.status)` provable — that still needs a real
/// bind failure — but it reduces each site to one expression that cannot
/// silently read the wrong field, and puts the field-by-field copy under test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct BindingCoordinate {
    pub(in crate::afxdp) slot: u32,
    pub(in crate::afxdp) interface: String,
    pub(in crate::afxdp) queue_id: u32,
}

impl BindingCoordinate {
    pub(in crate::afxdp) fn of(status: &crate::protocol::BindingStatus) -> Self {
        Self {
            slot: status.slot,
            interface: status.interface.clone(),
            queue_id: status.queue_id,
        }
    }
}

impl BindingSetupFailure {
    /// Build a failure at a coordinate, so the three coordinate fields travel
    /// together rather than being re-listed at each site.
    pub(in crate::afxdp) fn at(
        coord: &BindingCoordinate,
        phase: BindingSetupPhase,
        reason: String,
    ) -> Self {
        Self {
            slot: coord.slot,
            interface: coord.interface.clone(),
            queue_id: coord.queue_id,
            phase,
            reason,
        }
    }
}

/// #6245: a shared-UMEM group whose group bind FAILED but which then RECOVERED
/// via a COMPLETE private-UMEM fallback (every member slot rebound privately).
/// This is a recorded DEGRADATION, not a terminal failure — the readiness
/// criterion is unaffected (all planned slots still bound), so a fully
/// recovered group must NOT fail the reconcile. Modeled separately from
/// [`BindingSetupFailure`] per the #6245 design amendment so a recovered
/// fallback is never conflated with a terminal per-slot failure. Purely
/// diagnostic: it makes the recovered path visible in the startup report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct BindingRecoveredFallback {
    pub(in crate::afxdp) group: String,
    pub(in crate::afxdp) reason: String,
}

/// #5143: a newly-started worker's one-shot STARTUP READINESS report,
/// sent once — after the worker finishes its in-thread XSK/UMEM binds in
/// `worker_loop_setup` and BEFORE it enters its steady poll loop — back to
/// `bring_up_workers` over the per-reconcile startup channel.
///
/// `bound_slots` is the set of planned binding slots whose XSK actually bound
/// (derived from the bindings the worker successfully constructed). A worker
/// whose in-thread bind failed for one or more planned bindings reports a set
/// SMALLER than its planned set. The `bring_up_workers` readiness barrier
/// compares this against the slot set it dispatched to the worker; any
/// shortfall (or a worker that never reports within the bounded deadline)
/// fails the reconcile closed. HEARTBEAT != READINESS: a live heartbeat alone
/// no longer satisfies the reconcile transaction — one READY binding must exist
/// per required plan.
///
/// #6245: `binding_failures` now carries the EXPLICIT per-slot terminal
/// failures (slot + phase + owned error) that produced any shortfall, instead
/// of leaving the barrier to infer the cause from the missing slots alone.
/// `recovered_fallbacks` records shared-UMEM groups that failed their group
/// bind but fully recovered via private fallback — a diagnostic degradation
/// that does NOT affect readiness (all slots still bound). Both are sorted
/// deterministically (failures by slot, fallbacks by group) so the surfaced
/// diagnostic is stable regardless of setup/channel ordering. The success path
/// is unchanged: a worker that bound its full planned set reports both vecs
/// empty.
#[derive(Clone, Debug)]
pub(in crate::afxdp) struct WorkerStartupReport {
    pub(in crate::afxdp) worker_id: u32,
    pub(in crate::afxdp) bound_slots: Vec<u32>,
    pub(in crate::afxdp) binding_failures: Vec<BindingSetupFailure>,
    pub(in crate::afxdp) recovered_fallbacks: Vec<BindingRecoveredFallback>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) enum SharedUmemMode {
    #[default]
    Off,
    SameDeviceDebug,
    CrossNic,
}

impl SharedUmemMode {
    pub(in crate::afxdp) fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::SameDeviceDebug => "same-device-debug",
            Self::CrossNic => "cross-nic",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) enum SharedUmemSocketRole {
    #[default]
    Private,
    Owner,
    Secondary,
}

impl SharedUmemSocketRole {
    pub(in crate::afxdp) fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Owner => "owner",
            Self::Secondary => "secondary",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct SharedUmemBindingPlan {
    pub(in crate::afxdp) mode: SharedUmemMode,
    pub(in crate::afxdp) group_key: String,
    pub(in crate::afxdp) socket_role: SharedUmemSocketRole,
    pub(in crate::afxdp) disabled_reason: String,
}

impl SharedUmemBindingPlan {
    pub(in crate::afxdp) fn private() -> Self {
        Self::default()
    }

    pub(in crate::afxdp) fn shared(
        mode: SharedUmemMode,
        group_key: String,
        socket_role: SharedUmemSocketRole,
    ) -> Self {
        Self {
            mode,
            group_key,
            socket_role,
            disabled_reason: String::new(),
        }
    }

    pub(in crate::afxdp) fn disabled(mode: SharedUmemMode, reason: String) -> Self {
        Self {
            mode,
            group_key: String::new(),
            socket_role: SharedUmemSocketRole::Private,
            disabled_reason: reason,
        }
    }

    pub(in crate::afxdp) fn is_shared(&self) -> bool {
        self.socket_role != SharedUmemSocketRole::Private && !self.group_key.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct ValidationState {
    pub(in crate::afxdp) snapshot_installed: bool,
    pub(in crate::afxdp) config_generation: u64,
    pub(in crate::afxdp) fib_generation: u32,
    /// #16109: helper-local neighbor-set generation (see
    /// `ForwardingGenerationStamp::neighbor_generation`). Published
    /// with the validation pair so the poll loop stamps sessions
    /// against the neighbor set in force; never reported to Go.
    pub(in crate::afxdp) neighbor_generation: u64,
}

/// #18560: how long a worker keeps a forwarding view it has left, so packets
/// the shim stamped with that view's generations are processed under it.
/// Since #18598 the helper advances `userspace_ctrl` 28-48 us after its view
/// store, so the packets left stamped with an old view are the ones already
/// queued in the RX ring when the worker adopts. The loss diag probe
/// (docs/log/18560.md, 0.0.29554, 6 operator moves under 8-stream load)
/// measured the slowest worker adopting at most 15.7 ms after the store and
/// the last such packet 15 ms after it. 200 ms is about 12x that. It is the
/// upper bound on how long a left `ForwardingState` stays pinned; the early
/// release (`release_if_drained`) usually ends it within the drain time.
pub(in crate::afxdp) const MATCHED_VIEW_GRACE_NS: u64 = 200_000_000;

/// #18560: how many left views a worker keeps. With the helper advancing the
/// stamp at its store, the dropped packets in the same probe were stamped
/// one publish behind (config +2 or FIB +1) in all but a handful: stamps two
/// or three publishes behind were 4-16 packets per publish. Two slots cover
/// the previous view and the one before it.
///
/// Memory, stated plainly (seats W, AE): each retained view pins a
/// deep-cloned `ForwardingState` (`publish_runtime_view`), routes included:
/// on the order of 100-150 MB per copy with a full IPv4 table. Under BGP
/// churn faster than the grace, both slots of a worker stay full, and a
/// lagging worker can pin a different older pair than its siblings, so the
/// bound is two copies per worker, not two process-wide. What keeps that
/// benign is `PrevViews::release_if_drained`: a worker drops its views as
/// soon as every binding has passed the stamp switch, so with traffic on
/// every binding a view lives for the ring's drain time (milliseconds), and
/// only a worker with an idle binding holds them for the full grace.
pub(in crate::afxdp) const MATCHED_VIEW_SLOTS: usize = 2;

/// #18560: one forwarding view (tables plus the generation pair they were
/// published with) a worker has moved past.
#[derive(Clone)]
pub(in crate::afxdp) struct RetainedView {
    pub(in crate::afxdp) validation: ValidationState,
    pub(in crate::afxdp) forwarding: Arc<ForwardingState>,
    pub(in crate::afxdp) until_ns: u64,
}

/// #18560: the matched-view grace. The shim stamps every packet with the
/// generations in `userspace_ctrl`, which Go rewrites from the helper's reply,
/// i.e. after the worker has adopted the new view. A packet stamped with a view
/// the worker has left used to be dropped (`config_generation_mismatch` /
/// `fib_generation_mismatch`): 10-11k packets per node per planned RG move.
///
/// Such a packet is now processed under the view it was stamped with: the
/// worker keeps the views it leaves (newest first) and the poll loop runs a
/// held packet in a pass built from that view's tables AND validation. So
/// #6592 holds in both directions: no packet is processed under tables older
/// or newer than its stamp. A stamp AHEAD of the worker matches no retained
/// view and stays a drop.
#[derive(Clone, Default)]
pub(in crate::afxdp) struct PrevViews {
    slots: [Option<RetainedView>; MATCHED_VIEW_SLOTS],
    active_count: u8,
}

impl PrevViews {
    #[inline]
    fn recount_active(&mut self) {
        self.active_count = self.slots.iter().filter(|slot| slot.is_some()).count() as u8;
    }

    /// Record the view a worker is leaving for `next`. Only a forward move
    /// with both views installed earns a slot: a first install has no stamp to
    /// match, a generation that went DOWN (a reset) keeps the strict fence,
    /// and a neighbor-only republish changes neither stamp.
    #[cold]
    #[inline(never)]
    pub(in crate::afxdp) fn retain(
        &mut self,
        prev: ValidationState,
        prev_forwarding: &Arc<ForwardingState>,
        next: ValidationState,
        now_ns: u64,
    ) {
        let forward = next.config_generation >= prev.config_generation
            && next.fib_generation >= prev.fib_generation
            && (next.config_generation, next.fib_generation)
                != (prev.config_generation, prev.fib_generation);
        if !prev.snapshot_installed || !next.snapshot_installed || !forward {
            if next.config_generation < prev.config_generation
                || next.fib_generation < prev.fib_generation
            {
                self.clear();
            }
            return;
        }
        self.slots.rotate_right(1);
        self.slots[0] = Some(RetainedView {
            validation: prev,
            forwarding: Arc::clone(prev_forwarding),
            until_ns: now_ns.saturating_add(MATCHED_VIEW_GRACE_NS),
        });
        self.recount_active();
    }

    /// The retained view a packet stamped `(config, fib)` belongs to: an
    /// exact pair match, inside its deadline.
    #[inline]
    pub(in crate::afxdp) fn find(&self, config: u64, fib: u32, now_ns: u64) -> Option<usize> {
        if self.active_count == 0 {
            return None;
        }
        self.slots.iter().position(|slot| {
            slot.as_ref().is_some_and(|view| {
                now_ns < view.until_ns
                    && view.validation.config_generation == config
                    && view.validation.fib_generation == fib
            })
        })
    }

    pub(in crate::afxdp) fn get(&self, index: usize) -> Option<&RetainedView> {
        self.slots.get(index).and_then(Option::as_ref)
    }

    #[inline]
    pub(in crate::afxdp) fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    /// Release expired views (their tables are dropped with the Arc).
    #[cold]
    #[inline(never)]
    pub(in crate::afxdp) fn expire(&mut self, now_ns: u64) {
        for slot in &mut self.slots {
            if slot.as_ref().is_some_and(|view| now_ns >= view.until_ns) {
                *slot = None;
            }
        }
        self.recount_active();
    }

    pub(in crate::afxdp) fn clear(&mut self) {
        self.slots = Default::default();
        self.active_count = 0;
    }

    /// The worker loop's per-tick step (#18560): expire every view against
    /// its deadline, regardless of neighbor-only validation publishes; on
    /// an adoption also keep the view being left (`current`, whose tables
    /// are `current_forwarding` until the swap).
    #[inline]
    pub(in crate::afxdp) fn on_tick(
        &mut self,
        current: ValidationState,
        current_forwarding: &Arc<ForwardingState>,
        live: ValidationState,
        now_ns: u64,
    ) {
        if !self.is_empty() {
            self.expire(now_ns);
        }
        if live != current {
            self.retain(current, current_forwarding, live, now_ns);
        }
    }

    /// Early release (#18560, seat AE). `drained` is true once every binding
    /// of the worker has validated a native packet with the current stamp
    /// since the adoption and holds no parked packet. In native mode a
    /// binding's RX ring has one producer, so no packet stamped with a left
    /// view can still arrive on it; keeping the views would only pin their
    /// table copies until the grace. A generic-mode ring has several producer
    /// CPUs only with RPS on, or on a software device whose receive runs on
    /// the sender's CPU. Then a few-us reorder window can deliver an
    /// older-stamped straggler after a current one. Released views drop it
    /// as a mismatch, exactly as before the grace (seat AE).
    /// This bounds the pinning to the drain time (milliseconds) whenever
    /// every binding carries traffic. An idle binding never proves its ring
    /// drained, so its worker falls back to the grace.
    pub(in crate::afxdp) fn release_if_drained(&mut self, drained: bool) -> bool {
        if drained && !self.is_empty() {
            self.clear();
            return true;
        }
        false
    }

    /// The worker loop's forwarding swap (#18560): a publish that changes the
    /// CoS runtime config clears every retained view, because the binding's
    /// queues are rebuilt for the new tables.
    pub(in crate::afxdp) fn on_forwarding_swap(&mut self, cos_changed: bool) {
        if cos_changed {
            self.clear();
        }
    }
}

/// #18560: the shape of one RX batch of `poll_binding`. A binding with parked
/// packets runs a held pass: it reads no RX descriptor (those carry current
/// stamps and would be judged against the left view's validation) and takes
/// no injected packet (stamped with the current validation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct BatchShape {
    pub(in crate::afxdp) held_pass: bool,
    pub(in crate::afxdp) available: u32,
    pub(in crate::afxdp) take_injected: bool,
}

impl BatchShape {
    pub(in crate::afxdp) fn for_binding(view_held_len: usize, ring_available: u32) -> Self {
        let held_pass = view_held_len > 0;
        Self {
            held_pass,
            available: if held_pass { 0 } else { ring_available },
            take_injected: !held_pass,
        }
    }

    /// Whether the batch loop polls another batch after this one. A held
    /// pass reads no RX but must not end the poll: the ring still holds the
    /// batch the next iteration reads (seat V: a parking poll used to read
    /// at most one batch, turning mismatch drops into RX-ring overflow).
    pub(in crate::afxdp) fn loop_continues(&self) -> bool {
        self.held_pass || self.available > 0
    }
}

/// #18560: what a descriptor pass runs under. `current()` is the ordinary
/// pass. A held pass processes only the packets an earlier pass parked on
/// `BindingWorker::view_held`, under retained view `view` (None when that
/// view has expired: the packets are then judged, and dropped, against the
/// current one).
#[derive(Clone, Copy, Default)]
pub(in crate::afxdp) struct PassView<'a> {
    pub(in crate::afxdp) prev_views: Option<&'a PrevViews>,
    pub(in crate::afxdp) held_pass: bool,
    pub(in crate::afxdp) view: Option<usize>,
}

impl PassView<'_> {
    #[cfg_attr(not(test), expect(dead_code, reason = "#18560: used by the test-harness wrapper only"))]
    pub(in crate::afxdp) fn current() -> Self {
        Self::default()
    }

    /// Whether a packet the classifier rejected belongs to a retained view
    /// other than this pass's own, i.e. must be parked for a held pass, using
    /// an explicit `prev_views` reference (needed when an ordinary pass holds
    /// `&mut PrevViews` via [`EagerFibAdoption`]).
    #[inline]
    pub(in crate::afxdp) fn parks_with(
        &self,
        prev_views: Option<&PrevViews>,
        meta: &UserspaceDpMeta,
        disposition: PacketDisposition,
        now_ns: u64,
    ) -> bool {
        matches!(
            disposition,
            PacketDisposition::ConfigGenerationMismatch | PacketDisposition::FibGenerationMismatch
        ) && prev_views.is_some_and(|views| {
            views
                .find(meta.config_generation, meta.fib_generation, now_ns)
                .is_some_and(|index| Some(index) != self.view)
        })
    }

    /// Whether a packet the classifier rejected belongs to a retained view
    /// other than this pass's own, i.e. must be parked for a held pass.
    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn parks(&self, meta: &UserspaceDpMeta, disposition: PacketDisposition, now_ns: u64) -> bool {
        self.parks_with(self.prev_views, meta, disposition, now_ns)
    }
}

/// #19059: mutable worker-side view state handed to an ordinary descriptor
/// pass so an AHEAD `FibGenerationMismatch` against a validation-only publish
/// (exact same forwarding `Arc`) can be adopted in place without tearing
/// `(validation, forwarding)`.
///
/// Absent (`None`) on held passes and in harnesses without a live
/// `RuntimeViewReader`; when absent, every AHEAD mismatch stays a drop.
pub(in crate::afxdp) struct EagerFibAdoption<'a> {
    pub(in crate::afxdp) forwarding: &'a Arc<ForwardingState>,
    pub(in crate::afxdp) shared_runtime: &'a RuntimeViewReader,
    pub(in crate::afxdp) validation: &'a mut ValidationState,
    pub(in crate::afxdp) prev_views: &'a mut PrevViews,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(in crate::afxdp) enum HAForwardingLease {
    #[default]
    Inactive,
    ActiveUntil(u64),
}

impl HAForwardingLease {
    pub(in crate::afxdp) fn active(self, now_secs: u64) -> bool {
        matches!(self, Self::ActiveUntil(until) if until != 0 && now_secs <= until)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(in crate::afxdp) struct HAGroupRuntime {
    pub(in crate::afxdp) active: bool,
    pub(in crate::afxdp) watchdog_timestamp: u64,
    pub(in crate::afxdp) lease: HAForwardingLease,
}

impl HAGroupRuntime {
    pub(in crate::afxdp) fn active_lease_until(
        watchdog_timestamp: u64,
        now_secs: u64,
    ) -> HAForwardingLease {
        HAForwardingLease::ActiveUntil(
            watchdog_timestamp
                .max(now_secs)
                .saturating_add(super::HA_WATCHDOG_STALE_AFTER_SECS),
        )
    }

    pub(in crate::afxdp) fn is_forwarding_active(self, now_secs: u64) -> bool {
        self.active && self.lease.active(now_secs)
    }
}

#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct ResolutionDebug {
    pub(in crate::afxdp) ingress_ifindex: i32,
    pub(in crate::afxdp) src_ip: Option<IpAddr>,
    pub(in crate::afxdp) dst_ip: Option<IpAddr>,
    pub(in crate::afxdp) src_port: u16,
    pub(in crate::afxdp) dst_port: u16,
    /// #919: stored as zone IDs; the slow-path `into_*` conversion
    /// looks up the name via `forwarding.zone_id_to_name`.
    pub(in crate::afxdp) from_zone: Option<u32>,
    pub(in crate::afxdp) to_zone: Option<u32>,
    /// Packet's ingress routing-domain identity, retained for attributing
    /// fail-closed ambiguous-fabric table drops.
    pub(in crate::afxdp) routing_domain: u32,
}

impl ResolutionDebug {
    pub(in crate::afxdp) fn from_flow(ingress_ifindex: i32, flow: &SessionFlow) -> Self {
        Self {
            ingress_ifindex,
            src_ip: Some(flow.src_ip),
            dst_ip: Some(flow.dst_ip),
            src_port: flow.forward_key.src_port,
            dst_port: flow.forward_key.dst_port,
            routing_domain: flow.forward_key.routing_domain,
            from_zone: None,
            to_zone: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct LearnedNeighborKey {
    pub(in crate::afxdp) ingress_ifindex: i32,
    pub(in crate::afxdp) ingress_vlan_id: u16,
    pub(in crate::afxdp) src_ip: IpAddr,
    pub(in crate::afxdp) src_mac: [u8; 6],
}
/// Per-binding duplicate state for RX-learn lease refresh. The owning worker
/// is the only writer, so this remains inline and needs no synchronization.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct LearnedNeighborDedup {
    pub(in crate::afxdp) key: Option<LearnedNeighborKey>,
    pub(in crate::afxdp) last_refresh_ns: u64,
    /// The resolved VLAN alias (zero means only the physical key). The source
    /// IP and physical ifindex are already carried by `key`.
    pub(in crate::afxdp) logical_alias_ifindex: i32,
    /// Epochs read before the map refresh/write. A concurrent mutation only
    /// leaves an older epoch, forcing one extra refresh.
    pub(in crate::afxdp) epochs: [u32; 2],
    /// Phase 4: precomputed `ShardedNeighborMap` shard indices for `key` and
    /// `logical_alias_ifindex` so `learned_neighbor_is_fresh` reads shard
    /// epochs directly with zero per-packet hashing.
    pub(in crate::afxdp) shard_indices: [u16; 2],
    /// #18533 round 2: `ForwardingState::publish_epoch` of the snapshot this
    /// state was derived under (0 = unpublished, never trusted). The on-link,
    /// learnable/owned-IP and VLAN-alias answers behind a stored state are
    /// pure functions of that snapshot, so while it is still the live one the
    /// post-admission learn can confirm a fresh duplicate without re-deriving
    /// them (`learned_neighbor_is_fresh`).
    pub(in crate::afxdp) forwarding_epoch: u64,
}

/// #10512: the shared fence AND report for one conditional-remove fan-out.
///
/// The mutex is the abort fence, not just a report lock: the worker arm
/// holds it across cancel-check + the ENTIRE teardown, and the coordinator
/// holds it across cancel-set on abort. Cancel validation is therefore atomic
/// with the mutation itself — a command that runs after the set observes it
/// and skips, and a command that runs before it has fully completed before
/// the coordinator returns. Post-return mutation is IMPOSSIBLE (not merely
/// unlikely): safety never depends on timing, only liveness assumes eventual
/// progress, like every other mutex in the tree.
///
/// Deadlock audit: the mutex is private to one fan-out (only these commands
/// plus the coordinator name it). The worker arm runs with the command-queue
/// lock already released (`apply_worker_commands` drains into scratch first),
/// and the coordinator never touches a queue lock while holding this one, so
/// no lock cycle exists. Teardown internals (allocator, steering) nest inside;
/// nothing outside can order against a lock it cannot name.
#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct PolicyDeleteBatchReport {
    /// Set by the coordinator, under this mutex, before returning on any
    /// remove-fan-out failure (ack timeout, dead worker, full queue).
    /// Workers that observe it remove NOTHING. Persists in the queued
    /// commands, so even a restart-replayed queue cannot resurrect the
    /// mutation. The mutex is the abort fence, not just a report lock: the
    /// worker arm holds it across cancel-check + the ENTIRE per-item table
    /// loop (phase 1 ONLY — the arm issues NO BPF under this fence, ever;
    /// redirect deletes are collected as intents and executed COORDINATOR-side
    /// after phase-1 acks, under the batch lease), so cancel validation is
    /// atomic with the table mutations.
    /// Post-return mutation is impossible (not merely unlikely): safety never
    /// depends on timing, only liveness assumes eventual progress, like every
    /// other mutex in the tree.
    ///
    /// Deadlock audit: the mutex is private to one micro-batch (only these
    /// commands plus the coordinator name it). The worker arm runs with the
    /// command-queue lock already released (`apply_worker_commands` drains
    /// into scratch first), and the coordinator never touches a queue lock
    /// while holding this one, so no lock cycle exists. Teardown internals
    /// (allocator, steering) nest inside; nothing outside can order against
    /// a lock it cannot name.
    pub(in crate::afxdp) cancelled: bool,
    /// Per-match: a forward was removed while its expected companion was
    /// missing, mismatched, or keyed differently than captured (preserved).
    pub(in crate::afxdp) partial: Vec<bool>,
    /// Per-match: the capture expected no companion but a live companion row
    /// exists (check-before-remove: that worker removed nothing for the
    /// match). Mixed with removals elsewhere it folds into `partial`.
    pub(in crate::afxdp) refused: Vec<bool>,
}

/// #10512: one validated identity-conditional delete inside a micro-batch
/// envelope. `captured_companion` is `Some` exactly when the capture expects
/// a companion (`companion_session_id != 0`); the coordinator leases it with
/// the forward key before any conditional remove (plan §2.4 all-keys lease).
#[derive(Clone, Debug)]
pub(in crate::afxdp) struct PolicyDeleteItem {
    pub(in crate::afxdp) key: SessionKey,
    pub(in crate::afxdp) session_id: u64,
    pub(in crate::afxdp) forward_only: bool,
    pub(in crate::afxdp) companion_session_id: u64,
    pub(in crate::afxdp) captured_companion: Option<SessionKey>,
}

/// #10512: one steering-redirect delete deferred out of the abort fence.
/// Phase 1 (worker, under the fence: table work only — microsecond, no
/// syscalls) collects these into the batch's shared `intents` vec; phase 2
/// (COORDINATOR-owned, after phase-1 acks, under the batch's Finalizing
/// lease) executes them. Owned copies throughout — the table entry is
/// already gone when phase 2 runs, and the coordinator has no table view
/// to re-derive from. No re-probe: the lease serializes same-tuple
/// installs, so no replacement can land between phase 1 and phase 2 —
/// the lease IS the re-probe. `worker_id` names the collecting worker so
/// phase 2 executes each intent under ITS holder bit (`release_entry`
/// clears only the executing holder's claim — Coordinator-holder execution
/// would strand the worker's claims and skip every delete). A worker NEVER
/// issues these post-fence (abort-quiescence: every worker mutation is
/// final pre-return or never happens).
#[derive(Clone, Debug)]
pub(in crate::afxdp) struct DeferredRedirectDelete {
    pub(in crate::afxdp) key: SessionKey,
    pub(in crate::afxdp) decision: crate::session::SessionDecision,
    pub(in crate::afxdp) metadata: crate::session::SessionMetadata,
    pub(in crate::afxdp) origin: crate::session::SessionOrigin,
    /// Collecting worker: phase 2 executes under `Worker(worker_id)`.
    pub(in crate::afxdp) worker_id: u32,
}

/// #10512: hard cap on one policy READ capture (plan §2.4
/// `MAX_CAPTURE_MATCHES`). Enforced DURING worker collection (shared
/// admission below), not after cloning — W replicated workers each pushing
/// their full table would otherwise allocate O(W×sessions) before any
/// truncation.
pub(in crate::afxdp) const POLICY_READ_CAPTURE_LIMIT: usize = 262_144;

/// #10512: shared admission collector for one policy READ fan-out. Every
/// worker reserves each candidate identity here BEFORE building its row:
/// cross-worker replicas (same tuple incarnation) admit once, and the
/// 262144th unique identity trips `overflow` so all further candidates skip
/// without allocating, locking (past the lock-free overflow flag), or
/// building. Memory stays O(cap) regardless of worker count or table size.
///
/// SECURITY: the dedup set keys the FULL captured identity
/// `(SessionKey, session_id)` with exact equality under the default
/// DoS-resistant hasher. A non-crypto hash or a truncated key would let
/// crafted packets engineer a dedup collision that drops a live session
/// from revocation (under-clear); exact-set semantics make a drop prove a
/// true replica.
#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct PolicyReadCollector {
    seen: std::collections::HashSet<(SessionKey, u64)>,
    rows: Vec<crate::protocol::SessionPolicyMatch>,
    overflow: bool,
}

impl PolicyReadCollector {
    /// Reserve admission for one candidate identity. True = the caller must
    /// build the row and `push` it. False = duplicate (a replica already
    /// admitted) or cap-hit (sets `overflow`, mirrored to the lock-free flag
    /// so later candidates skip without locking). Called with the collector
    /// mutex held; the row build itself runs UNLOCKED between reserve and push.
    pub(in crate::afxdp) fn reserve(
        &mut self,
        overflow: &std::sync::atomic::AtomicBool,
        key: SessionKey,
        session_id: u64,
    ) -> bool {
        if self.overflow {
            return false;
        }
        if !self.seen.insert((key.clone(), session_id)) {
            return false;
        }
        if self.seen.len() > POLICY_READ_CAPTURE_LIMIT {
            self.seen.remove(&(key, session_id));
            self.overflow = true;
            overflow.store(true, std::sync::atomic::Ordering::Release);
            return false;
        }
        true
    }

    /// Publish a reserved row. Pushes only follow successful reserves, so
    /// `rows.len() <= seen.len() <= LIMIT` by construction (a worker that
    /// dies mid-build strands its reservation; its death already fails the
    /// capture, so the hole is never observed).
    pub(in crate::afxdp) fn push(&mut self, row: crate::protocol::SessionPolicyMatch) {
        debug_assert!(self.rows.len() < POLICY_READ_CAPTURE_LIMIT);
        self.rows.push(row);
    }

    /// Move the admitted rows out, freeing the dedup set with the collector.
    /// No clone: the fan-out WROTE here directly.
    pub(in crate::afxdp) fn take_rows(&mut self) -> Vec<crate::protocol::SessionPolicyMatch> {
        std::mem::take(&mut self.rows)
    }

    pub(in crate::afxdp) fn overflowed(&self) -> bool {
        self.overflow
    }
    /// Whether this exact conditional-delete identity was reserved by a worker
    /// scan.
    pub(in crate::afxdp) fn contains_identity(&self, key: &SessionKey, session_id: u64) -> bool {
        self.seen.contains(&(key.clone(), session_id))
    }
}

/// #19145: exact shared-map incarnation witness snapshotted before releasing
/// `shared_sessions`. Every field must match verbatim: `session_id == 0` NEVER
/// wildcards a non-zero id, and NAT, direction, and HA generation distinguish
/// same-tuple delete-and-recreate even when both entries carry id 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct SharedIncarnation {
    pub(in crate::afxdp) session_id: u64,
    pub(in crate::afxdp) nat: crate::nat::NatDecision,
    pub(in crate::afxdp) is_reverse: bool,
    pub(in crate::afxdp) generation: u64,
}

impl SharedIncarnation {
    #[inline]
    pub(in crate::afxdp) fn of(entry: &SyncedSessionEntry) -> Self {
        Self {
            session_id: entry.session_id,
            nat: entry.decision.nat,
            is_reverse: entry.metadata.is_reverse,
            generation: entry.generation,
        }
    }

    #[inline]
    pub(in crate::afxdp) fn matches(self, current: &SyncedSessionEntry) -> bool {
        current.session_id == self.session_id
            && current.decision.nat == self.nat
            && current.metadata.is_reverse == self.is_reverse
            && current.generation == self.generation
    }
}

/// #19145: the shared synced-session map, carried by an activation-prewarm
/// restore so the worker can re-check it when it applies the restore. `Debug`
/// prints no contents: a command dump must not dump the shared map.
#[derive(Clone)]
pub(in crate::afxdp) struct SharedSessionsHandle(
    pub(in crate::afxdp) Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
);

impl std::fmt::Debug for SharedSessionsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedSessionsHandle")
    }
}

/// #18641 (B1): shared per-RG epoch table handle carried by `PrewarmKeys` so
/// workers re-check every activated RG's epoch (`Ordering::Acquire`) as
/// defense in depth before applying deferred keys.
#[derive(Clone)]
pub(in crate::afxdp) struct RgEpochsHandle(
    pub(in crate::afxdp) Arc<[std::sync::atomic::AtomicU32; MAX_RG_EPOCHS]>,
);

impl std::fmt::Debug for RgEpochsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RgEpochsHandle")
    }
}

/// #18641 (B1): live HA runtime handle carried by `PrewarmKeys` so workers
/// re-check `rg_runtime` activity (not a stale loop-top snapshot) as defense
/// in depth before applying deferred keys.
#[derive(Clone)]
pub(in crate::afxdp) struct HaRuntimeHandle(
    pub(in crate::afxdp) Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
);

impl std::fmt::Debug for HaRuntimeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HaRuntimeHandle")
    }
}

/// #18641 (B1) + #19030: handle to `SharedSessionOwnerRgIndexes::unowned_local_authority`
/// so a worker restoring a forward `SharedPromote` row clears any post-respawn
/// unowned mark under the same `shared_sessions` lock hold.
#[derive(Clone)]
pub(in crate::afxdp) struct UnownedLocalAuthorityHandle(
    pub(in crate::afxdp) Arc<super::session_index::UnownedLocalAuthorityIndex>,
);

impl std::fmt::Debug for UnownedLocalAuthorityHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnownedLocalAuthorityHandle")
    }
}

/// #19046: handle to the node's `LiveServedRegistry` carried on
/// `PrewarmBatchContext` so prewarm attaches live-served clocks on every
/// worker that restores a `SharedPromote` incarnation.
#[derive(Clone)]
pub(in crate::afxdp) struct LiveServedRegistryHandle(
    pub(in crate::afxdp) Arc<crate::session::LiveServedRegistry>,
);

impl std::fmt::Debug for LiveServedRegistryHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LiveServedRegistryHandle")
    }
}

/// #18641 (B1): one deferred activation-prewarm key item. Carries ONLY the key
/// (never a snapshot `SyncedSessionEntry`), plus:
/// - `forward_key`: for a synthesized reverse, its forward companion key so the
///   worker verifies both halves + incarnation under ONE `shared_sessions` lock
///   hold (#19145 Seat 1 split-lock delete guard);
/// - `restore_shared_promote_incarnation`: `Some((session_id, generation))` ONLY
///   when a forward row was already `SessionOrigin::SharedPromote` at activation
///   collect time AND owned by an activated RG of this batch. Binding to the
///   collect-time incarnation prevents live-traffic promotion of a `SyncImport`
///   row OR of a replacement incarnation B promoted on Worker 0 during the
///   deferred window from cloning `SharedPromote` onto siblings, and prevents
///   cross-RG split-RG forwards from restoring `SharedPromote`;
/// - `owner_rg_id` / `owner_rg_epoch`: the row's owner RG and its `rg_epochs`
///   value at activation collect time so split-RG items owned by a non-batch RG
///   are also fenced if that owner RG demotes while the batch's RG stays active;
/// - `batch_rg_id`: which activated RG owns this deferred job partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct PrewarmKeyItem {
    pub(in crate::afxdp) key: SessionKey,
    pub(in crate::afxdp) forward_key: Option<SessionKey>,
    pub(in crate::afxdp) restore_shared_promote_incarnation: Option<(u64, u64)>,
    pub(in crate::afxdp) owner_rg_id: i32,
    pub(in crate::afxdp) owner_rg_epoch: u32,
    pub(in crate::afxdp) batch_rg_id: i32,
}

/// #18641 (B1): shared immutable context for one RG-activation deferred
/// prewarm job. Allocated once per activated-RG job and shared across every
/// chunk and every live worker via `Arc` (zero per-worker Vec cloning).
#[derive(Debug)]
pub(in crate::afxdp) struct PrewarmBatchContext {
    /// All activated RG IDs covered by this job (including out-of-range RGs
    /// `<= 0` or `>= MAX_RG_EPOCHS`, #2466).
    pub(in crate::afxdp) activated_rgs: Vec<i32>,
    /// Post-bump `(rg_id, expected_epoch)` pairs (indexed via
    /// `flow_cache::rg_epoch_index`, so out-of-range RGs fence on `rg_epochs[0]`).
    pub(in crate::afxdp) activated_epochs: Vec<(i32, u32)>,
    pub(in crate::afxdp) rg_epochs: RgEpochsHandle,
    pub(in crate::afxdp) rg_runtime: HaRuntimeHandle,
    pub(in crate::afxdp) shared: SharedSessionsHandle,
    pub(in crate::afxdp) unowned_local_authority: UnownedLocalAuthorityHandle,
    pub(in crate::afxdp) live_served_clocks: LiveServedRegistryHandle,
}

impl WorkerCommand {
    /// #7201 + #18641 (B1): work weight of this command against
    /// `WORKER_COMMAND_DRAIN_BUDGET`. Every single-entry command costs `1`;
    /// a `PrewarmKeys` batch costs its key count (at least `1`) so a burst of
    /// back-to-back prewarm chunks stays bounded to at most 256 key installs
    /// per worker poll pass and never stalls AF_XDP ring service.
    #[inline]
    pub(in crate::afxdp) fn drain_budget_cost(&self) -> usize {
        match self {
            Self::PrewarmKeys { keys, .. } => keys.len().max(1),
            _ => 1,
        }
    }
}

#[cfg(test)]
impl WorkerCommand {
    /// The synced entry carried by an `UpsertSynced`.
    pub(in crate::afxdp) fn synced_upsert(&self) -> Option<&SyncedSessionEntry> {
        match self {
            Self::UpsertSynced(entry) => Some(entry),
            _ => None,
        }
    }

    /// #18641 (B1): the deferred prewarm key slice carried by `PrewarmKeys`.
    pub(in crate::afxdp) fn prewarm_keys(&self) -> Option<&[PrewarmKeyItem]> {
        match self {
            Self::PrewarmKeys { keys, .. } => Some(keys.as_ref()),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(in crate::afxdp) enum WorkerCommand {
    UpsertSynced(SyncedSessionEntry),
    /// #18641 (B1): chunked batch of deferred RG-activation prewarm keys,
    /// pushed by the single FIFO background executor AFTER `update_ha_state`
    /// returns. Carries keys (never snapshot entries) and a shared epoch/HA
    /// fence context; the worker re-checks `rg_epochs` + `rg_runtime` and
    /// materializes each live key from the CURRENT shared map (skipping any
    /// absent key so a deleted session can never be resurrected).
    PrewarmKeys {
        keys: Arc<[PrewarmKeyItem]>,
        context: Arc<PrewarmBatchContext>,
    },
    InstallPptpAssociation(crate::session::pptp::PptpCall),
    UpsertLocal(SyncedSessionEntry),
    DeleteSynced(SessionKey),
    /// #19321: same-node sibling fan-out delete produced by
    /// `replicate_session_delete` / `replicate_session_delete_repairing`.
    /// Dispatches with `DeleteOrigin::LocalSiblingFanout` (no #9048 peer-owner
    /// guard, silent, immediate BPF steering delete + NAT holder release).
    DeleteLocalSibling(SessionKey),
    /// Locally initiated clear/delete; the worker harvests a local Close.
    DeleteLocalControl(SessionKey),
    /// #10512 scoped HA delete: like `DeleteSynced`, but the worker removes
    /// the entry ONLY when its live session id still matches — a
    /// replacement installed after the shared remove (queue delay) keeps
    /// its row. The coordinator-derived reverse companion rides along and
    /// tears down in the SAME handler after a forward match — never a
    /// standalone command (a declined forward must leave the reverse
    /// untouched, or a replacement's reverse dies with it).
    DeleteSyncedConditional {
        key: SessionKey,
        expected_id: u64,
        companion: Option<SessionKey>,
        /// #14666/#15784: companion incarnation captured at producer
        /// capture time, BEFORE the reverse shared entry is removed
        /// (same capture as `expected_id`, e.g. `policy_companion` /
        /// shared reverse entry). 0 = not captured: on a scoped delete
        /// (`expected_id != 0`) the worker preserves any live companion;
        /// only an unscoped delete deletes it unconditionally.
        companion_expected_id: u64,
    },
    /// #19321: identity-conditional same-node sibling fan-out delete produced
    /// by `replicate_session_delete_conditional`. Identical identity/companion
    /// scoping to `DeleteSyncedConditional`, but dispatched with
    /// `DeleteOrigin::LocalSiblingFanout` so active `SharedPromote` sibling
    /// copies are never refused by the #9048 peer-owner guard.
    DeleteLocalSiblingConditional {
        key: SessionKey,
        expected_id: u64,
        companion: Option<SessionKey>,
        companion_expected_id: u64,
    },
    DeletePolicyBatch {
        items: Vec<PolicyDeleteItem>,
        /// Per-worker applied slot: `applied[i]` when THIS worker removed
        /// match `i`'s forward. The coordinator ORs slots across workers.
        applied: Arc<Mutex<Vec<bool>>>,
        pending: Arc<AtomicUsize>,
        /// Fence + report (see `PolicyDeleteBatchReport`): the arm holds this
        /// mutex across cancel-check and the whole per-item TABLE loop
        /// (phase 1 only — no BPF under the fence, ever). Workers re-derive
        /// each companion from the live forward's NAT at execution and remove
        /// it ONLY on full key equality with the captured companion — a
        /// mismatch preserves it (partial) rather than deleting by an
        /// uncertain key.
        report: Arc<Mutex<PolicyDeleteBatchReport>>,
        /// Phase-2 handoff: ONE vec per batch, shared across workers. Each
        /// arm pushes its collected redirect-delete intents here INSIDE its
        /// fence scope (table-side metadata only — microsecond, no syscalls),
        /// so abort's fence acquisition makes the in-hand set complete: every
        /// worker either pushed before the abort's fence landed or observes
        /// `cancelled` and pushes nothing. The coordinator drains + executes
        /// after phase-1 acks (normal) or after setting cancelled (abort),
        /// always before lease release. Lock order fence -> intents on the
        /// worker; the coordinator takes intents alone — no cycle.
        intents: Arc<Mutex<Vec<DeferredRedirectDelete>>>,
    },
    /// #10512: READ-ONLY bare-tuple probe envelope for the micro-batch's
    /// token-authorized mirror repair (plan §2.4 phase three). The coordinator
    /// holds the batch's Finalizing gate lease across the fan-out, so the
    /// first survivor any worker reports per tuple is authoritative for
    /// republish, and an empty slot proves absence for the bare-row delete.
    ProbePolicyBatch {
        bares: Vec<SessionKey>,
        found: Arc<Mutex<Vec<Option<SyncedSessionEntry>>>>,
        pending: Arc<AtomicUsize>,
    },
    /// `key` ONLY if it still carries `(domain, check)` AND that stamp is
    /// unresolvable under the recipient's CURRENT registry. Lagging senders,
    /// re-added tables, and reincarnations all decline (the entry survives);
    /// declined deletes are never repaired (repair would free a live port).
    /// Replicated PLAIN (never repairing) — see `replicate_purge_delete`.
    DeleteSyncedIfTableUnknown {
        key: SessionKey,
        domain: u32,
        check: u32,
    },
    DemoteOwnerRGS {
        owner_rgs: Vec<i32>,
    },
    RefreshOwnerRGS {
        owner_rgs: Vec<i32>,
    },
    ExportOwnerRGSessions {
        sequence: u64,
        owner_rgs: Vec<i32>,
    },
    /// #7919: READ-ONLY diagnostic. The request owns an independent reply
    /// slot so overlapping queries cannot overwrite one another's snapshots.
    QuerySessionCounters {
        sequence: u64,
        key: SessionKey,
        reply: Arc<Mutex<Option<crate::afxdp::session_glue::SessionCounterAnswer>>>,
    },

    /// #10512: read the policy-tagged rows in THIS worker's table. The
    /// control handler broadcasts the request to every live worker and waits
    /// for the bounded acknowledgements before publishing the response.
    ListSessionsByPolicy {
        request: crate::protocol::SessionPolicyListRequest,
        collected: Arc<Mutex<PolicyReadCollector>>,
        overflow: Arc<AtomicBool>,
        errors: Arc<Mutex<Vec<String>>>,
        pending: Arc<AtomicUsize>,
    },
    EnqueueShapedLocal(TxRequest),
    /// #941 Work item C: vacate ALL V_min slots owned by this worker
    /// across every binding's shared_exact queues. Enqueued by the
    /// coordinator on HA demotion (RG primary→secondary). The actual
    /// vacate runs on the worker thread (single-writer invariant) —
    /// this command sets a flag in `WorkerCommandResults`; the outer
    /// poll loop dispatches via `vacate_all_shared_exact_slots`.
    /// #7699: learn a PPTP call association on this worker.
    ///
    /// Broadcast to EVERY worker, not sent to one. The control channel
    /// (TCP/1723) and the GRE data channel are not reliably co-located — RSS
    /// hashes the flow tuple, so they share a worker only by chance — and the
    /// data packets must resolve on whichever worker they land on.
    InstallPptpCall {
        call: crate::session::pptp::PptpCall,
        /// The control channel that taught it — an association must not
        /// outlive the channel that set it up (#7699 stage 3).
        control: crate::session::pptp::ControlChannelId,
        /// When it was learned, carried rather than read from a clock in the
        /// drain so the idle bound is deterministic in tests and identical on
        /// every worker receiving this broadcast.
        learned_ns: u64,
        /// #19304: original paired Call-Reply sender IP so peer workers accept
        /// legitimate cross-worker same-sender TCP retransmissions while still
        /// rejecting reverse-direction spoofing.
        reply_sender: Option<std::net::IpAddr>,
    },
    /// #7699: forget a PPTP call association, by handle. Also broadcast.
    ///
    /// Teardown must reach every worker for the same reason the install does; a
    /// worker that keeps a stale association re-pairs a REUSED 16-bit call id
    /// onto a dead handle, which is a mis-attribution rather than a leak.
    ForgetPptpCall(u32),
    /// #11601: forget a call named by its allocator's CDN, fenced by the
    /// control channel and capture time so a delayed event cannot erase reuse.
    ForgetPptpCallByControl(crate::session::pptp::PptpCallDisconnect),
    /// #11053: forget calls learned on this channel by its close, independently
    /// of each worker's local handle set.
    ForgetPptpControlChannel {
        control: crate::session::pptp::ControlChannelId,
        closed_ns: u64,
    },
    VacateAllSharedExactSlots,
    /// #18520: a sibling worker observed a handshake transition (validated
    /// SYN-ACK, or completion) on a pair split across workers; the
    /// recipient applies it to its own copy of the pair
    /// (`SessionTable::apply_handshake_relay`). Fanned out once per
    /// worker-loop pass by `session_glue::fan_out_handshake_relays`.
    HandshakeRelay(crate::session::HandshakeRelay),
}

/// One reconcile generation's command queues and their owning worker liveness
/// slots. The pointer-keyed projection keeps fan-out lookup O(log workers)
/// without relying on worker-ID ordering or re-resolving IDs per queue.
///
/// The queue Arcs remain owned by `commands_by_id`, so their allocation
/// identities stay live for this projection's lifetime. A new reconcile builds
/// a new projection with new queues and atomics; worker-ID reuse therefore
/// cannot inherit the previous worker's dead flag.
pub(in crate::afxdp) struct WorkerCommandQueues {
    commands_by_id: BTreeMap<u32, Arc<WorkerCommandQueue>>,
    runtime_atomics_by_queue:
        BTreeMap<usize, Arc<crate::afxdp::worker_runtime::WorkerRuntimeAtomics>>,
}

impl WorkerCommandQueues {
    pub(in crate::afxdp) fn new(
        commands_by_id: BTreeMap<u32, Arc<WorkerCommandQueue>>,
    ) -> Self {
        let runtime_atomics_by_queue = commands_by_id
            .values()
            .map(|commands| {
                (
                    Arc::as_ptr(commands) as *const () as usize,
                    Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
                )
            })
            .collect();
        Self {
            commands_by_id,
            runtime_atomics_by_queue,
        }
    }

    /// #15105: resolve a queue in this generation to its worker id, by Arc
    /// identity (the same discipline as `shed_if_dead`'s pointer projection).
    /// `None` for a queue outside this generation's map.
    pub(in crate::afxdp) fn worker_id_for_queue(
        &self,
        commands: &Arc<WorkerCommandQueue>,
    ) -> Option<u32> {
        self.commands_by_id
            .iter()
            .find(|(_, candidate)| Arc::ptr_eq(candidate, commands))
            .map(|(id, _)| *id)
    }

    pub(in crate::afxdp) fn runtime_atomics_for_queue(
        &self,
        commands: &Arc<WorkerCommandQueue>,
    ) -> Option<&Arc<crate::afxdp::worker_runtime::WorkerRuntimeAtomics>> {
        self.runtime_atomics_by_queue
            .get(&(Arc::as_ptr(commands) as *const () as usize))
    }

    /// Skip and account for a queue whose supervisor has marked its worker
    /// dead. A queue absent from this generation's identity map is not shed.
    #[inline]
    pub(in crate::afxdp) fn shed_if_dead(
        &self,
        commands: &Arc<WorkerCommandQueue>,
    ) -> bool {
        let Some(runtime_atomics) = self.runtime_atomics_for_queue(commands) else {
            return false;
        };
        if runtime_atomics
            .dead
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_SHED_TOTAL
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// #19303: whether `queue_id` (an `Arc::as_ptr` identity) belongs to this
    /// generation's queue map.
    #[inline]
    pub(in crate::afxdp) fn contains_queue_id(&self, queue_id: usize) -> bool {
        self.runtime_atomics_by_queue.contains_key(&queue_id)
    }

    /// #19303: whether `queue_id` belongs to a worker marked dead in this
    /// generation, without incrementing the shed counter.
    #[inline]
    pub(in crate::afxdp) fn is_queue_id_dead(&self, queue_id: usize) -> bool {
        self.runtime_atomics_by_queue
            .get(&queue_id)
            .is_some_and(|atomics| {
                atomics.dead.load(std::sync::atomic::Ordering::Relaxed)
            })
    }

    /// #19303: shed `count` batched commands addressed to a dead worker queue
    /// identity without acquiring its mutex.
    #[inline]
    pub(in crate::afxdp) fn shed_dead_queue_id(&self, queue_id: usize, count: usize) -> bool {
        if self.is_queue_id_dead(queue_id) {
            if count > 0 {
                crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_SHED_TOTAL
                    .fetch_add(count as u64, std::sync::atomic::Ordering::Relaxed);
            }
            true
        } else {
            false
        }
    }
}

impl std::ops::Deref for WorkerCommandQueues {
    type Target = BTreeMap<u32, Arc<WorkerCommandQueue>>;

    fn deref(&self) -> &Self::Target {
        &self.commands_by_id
    }
}

#[cfg(test)]
pub(in crate::afxdp) fn empty_worker_commands_by_id() -> &'static WorkerCommandQueues {
    static EMPTY: std::sync::LazyLock<WorkerCommandQueues> =
        std::sync::LazyLock::new(|| WorkerCommandQueues::new(BTreeMap::new()));
    &EMPTY
}

#[cfg(any(test, feature = "debug-log"))]
#[derive(Default)]
pub(in crate::afxdp) struct DebugPollCounters {
    pub(in crate::afxdp) rx: u64,
    pub(in crate::afxdp) tx: u64,
    pub(in crate::afxdp) forward: u64,
    pub(in crate::afxdp) local: u64,
    pub(in crate::afxdp) session_hit: u64,
    pub(in crate::afxdp) session_miss: u64,
    pub(in crate::afxdp) session_create: u64,
    pub(in crate::afxdp) no_route: u64,
    pub(in crate::afxdp) missing_neigh: u64,
    /// #5174: NAT64 MissingNeighbor fail-closed drops. Bumped when a PERMITTED
    /// NAT64 flow (IPv6 dst matching a Pref64) whose extracted-IPv4 next-hop is
    /// unresolved is dropped after firing the neighbor probe instead of seeding
    /// a plain-forward session + buffering the untranslated IPv6 frame (which the
    /// same-family cold-path replay cannot translate). The flow recovers via the
    /// ForwardCandidate path once the IPv4 neighbor resolves.
    pub(in crate::afxdp) nat64_missing_neigh_drop: u64,
    /// #1651 B3: dead-host negative-cache fast-fail count. Bumped when a
    /// MissingNeighbor packet to a negatively-cached (un-expired,
    /// still-unresolved) dst is recycled without buffering.
    pub(in crate::afxdp) neg_neigh_fast_fail: u64,
    pub(in crate::afxdp) policy_deny: u64,
    /// #3610/M07: host-inbound-traffic admission denies, split out of
    /// `policy_deny` so a control-plane host-inbound drop is not conflated with a
    /// transit security-policy deny in the periodic debug report.
    pub(in crate::afxdp) host_inbound_deny: u64,
    /// #10038: solicited TUN-origin replies admitted via the forward-companion
    /// exemption (host-inbound + junos-host NEW-session gates skipped on a
    /// reverse LocalDelivery HIT). Debug-only (no BatchCounters/prometheus
    /// mapping: the mapping cost buys nothing — operators verify via delivery,
    /// and abuse signal comes from the deny side, which still counts).
    pub(in crate::afxdp) solicited_tun_origin_exempt: u64,
    /// #7212: established sessions REVOKED by a static interface INPUT filter
    /// revalidation — the operator attached or tightened a purely static
    /// address/protocol/port filter and an already-established flow is now
    /// denied by it. Distinct from `policy_deny` (a security-policy verdict on a
    /// NEW flow) and from the per-packet #1430/#2362 re-eval drops, which drop a
    /// packet without revoking the session. Counted once per revoked session,
    /// not per dropped packet: the session is torn down on the first denied
    /// packet and every later packet of that 5-tuple takes the session-MISS path.
    pub(in crate::afxdp) filter_revoked_sessions: u64,
    /// #8356: established sessions revoked because the live ZONE POLICY denies
    /// the flow — the policy sibling of `filter_revoked_sessions` above. A
    /// commit that narrows zone policy now tears down live flows it denies, the
    /// same way #5858/#7212 already does for a narrowed input filter.
    ///
    /// Distinct from `policy_deny`, which is a verdict on a NEW flow at the
    /// session-MISS path. This one counts a flow that was ALREADY established
    /// under an older generation and did not survive re-derivation under the
    /// current one. A non-zero value here right after a commit is the expected,
    /// intended signal — it is what the operator's narrowed policy did.
    ///
    /// Counted once per revoked session, not per dropped packet.
    pub(in crate::afxdp) policy_revoked_sessions: u64,
    /// #16215: established sessions revoked because the stored source-NAT
    /// translation is no longer expressible by the live NAT configuration
    /// (the StaleSourceNat sibling of `policy_revoked_sessions`). Before
    /// this counter the reason was counted nowhere operator-visible, so a
    /// first-hit revalidation blackhole after an RG move was invisible.
    /// Counted once per revoked session, not per dropped packet.
    pub(in crate::afxdp) snat_revoked_sessions: u64,
    /// #9519: packets DROPPED because they hit an established session from a
    /// zone other than the one that admitted it, and their own zone's policy
    /// does not permit them. Per packet, not per session: nothing is revoked,
    /// because the session belongs to the zone that admitted it. Distinct from
    /// `policy_deny` (a NEW flow at the session-miss path) and from
    /// `policy_revoked_sessions` (an owner's session its own policy no longer
    /// admits).
    pub(in crate::afxdp) foreign_authority_drops: u64,
    pub(in crate::afxdp) ha_inactive: u64,
    pub(in crate::afxdp) no_egress_binding: u64,
    pub(in crate::afxdp) build_fail: u64,
    pub(in crate::afxdp) tx_err: u64,
    pub(in crate::afxdp) metadata_err: u64,
    pub(in crate::afxdp) disposition_other: u64,
    pub(in crate::afxdp) enqueue_ok: u64,
    pub(in crate::afxdp) enqueue_inplace: u64,
    pub(in crate::afxdp) enqueue_direct: u64,
    pub(in crate::afxdp) enqueue_copy: u64,
    pub(in crate::afxdp) nat_applied_snat: u64,
    pub(in crate::afxdp) nat_applied_dnat: u64,
    pub(in crate::afxdp) nat_applied_none: u64,
    pub(in crate::afxdp) frame_build_none: u64,
    #[cfg(feature = "debug-log")]
    pub(in crate::afxdp) rx_tcp_rst: u64,
    #[expect(dead_code, reason = "#17195: dead in every build checked (release and --tests stripped probes in docs/log/17195.md); retained deliberately, so expect fires if a caller appears and the item should then lose this attribute instead of regaining allow(dead_code)")]
    pub(in crate::afxdp) tx_tcp_rst: u64,
    pub(in crate::afxdp) rx_bytes_total: u64,
    pub(in crate::afxdp) tx_bytes_total: u64,
    /// #5190 (A1-b1-F7): count of RX descriptors longer than the FIXED
    /// 1514-byte Ethernet-II + 1500-MTU frame size. Named for the constant
    /// it actually tests, NOT `rx_oversized`: there is no per-interface MTU
    /// or jumbo awareness here (this runs before the shim metadata is even
    /// parsed, so the VLAN-tag presence is not yet known), so a perfectly
    /// valid in-band 802.1Q-tagged full-MTU frame (1518 bytes) and every
    /// jumbo frame land in this counter. Reading it as an anomaly/error
    /// signal is wrong — on the VLAN-trunked WAN path it counts ordinary
    /// traffic. Debug-build diagnostic only: the periodic report that prints
    /// it is `#[cfg(feature = "debug-log")]`.
    pub(in crate::afxdp) rx_over_1514: u64,
    pub(in crate::afxdp) rx_max_frame: u32,
    pub(in crate::afxdp) tx_max_frame: u32,
    pub(in crate::afxdp) seg_needed_but_none: u64,
    #[cfg(feature = "debug-log")]
    pub(in crate::afxdp) rx_tcp_fin: u64,
    #[cfg(feature = "debug-log")]
    pub(in crate::afxdp) rx_tcp_synack: u64,
    #[cfg(feature = "debug-log")]
    pub(in crate::afxdp) rx_tcp_zero_window: u64,
    #[cfg(feature = "debug-log")]
    pub(in crate::afxdp) fwd_tcp_fin: u64,
    #[cfg(feature = "debug-log")]
    pub(in crate::afxdp) fwd_tcp_rst: u64,
    #[cfg(feature = "debug-log")]
    pub(in crate::afxdp) fwd_tcp_zero_window: u64,
}

/// #17303 (R4-Q10-05): zero-sized placeholder in release builds without
/// `debug-log`. Production readers (`debug_report::DbgCounters::accumulate`)
/// exist only under `feature = "debug-log"`, while unit tests observe the real
/// struct under `cfg(test)`. Every per-packet write goes through `dbg_count!`,
/// which expands to `{}` here (zero stack traffic, zero stores).
#[cfg(not(any(test, feature = "debug-log")))]
#[derive(Default, Clone, Copy, Debug)]
pub(in crate::afxdp) struct DebugPollCounters;

#[cfg(not(any(test, feature = "debug-log")))]
const _: () = assert!(std::mem::size_of::<DebugPollCounters>() == 0);

/// #945: shared/passed-through context for `poll_binding_process_descriptor`.
///
/// The fields are shared (`&'a` or `&'a Arc<...>`) references that
/// the function reads from or that wrap interior-mutable state behind
/// `Mutex`/`Arc`. NOT read-only in the strict sense — several entries
/// like `dynamic_neighbors` are mutated through their inner `Mutex`
/// (e.g. `dynamic_neighbors.lock().insert(...)` at afxdp.rs ARP/NA
/// learn sites).
///
/// Constructed once per RX-batch call at the
/// `poll_binding_process_descriptor` call site. `'a` is covariant.
/// #16217: empty authoritative RG set for test WorkerContexts that
/// never exercise the adoption gate (fail-closed: no RG is active).
pub(in crate::afxdp) static EMPTY_FWD_ACTIVE_RGS_16217: std::sync::LazyLock<ForwardingActiveRgs> =
    std::sync::LazyLock::new(ForwardingActiveRgs::new);

pub(in crate::afxdp) struct WorkerContext<'a> {
    pub(in crate::afxdp) ident: &'a BindingIdentity,
    pub(in crate::afxdp) binding_lookup: &'a WorkerBindingLookup,
    pub(in crate::afxdp) mirror_targets: &'a MirrorTargetMap,
    pub(in crate::afxdp) forwarding: &'a ForwardingState,
    pub(in crate::afxdp) ha_state: &'a BTreeMap<i32, HAGroupRuntime>,
    /// #16217 (ownership lag): authoritative RG forwarding-active set
    /// freshly loaded from the coordinator `rg_runtime` ArcSwap by
    /// the worker loop for this batch; the adoption gate reads THIS,
    /// not the cached `ha_state` snapshot above.
    pub(in crate::afxdp) forwarding_active_rgs: &'a ForwardingActiveRgs,
    pub(in crate::afxdp) dynamic_neighbors: &'a Arc<super::sharded_neighbor::ShardedNeighborMap>,
    /// #7699: the PPTP control-segment inbox the data path copies a TCP/1723
    /// segment into.
    ///
    /// Carried here for the same reason as `dynamic_neighbors` directly above,
    /// and under the same constraint: a stage writes it through interior
    /// mutability, and the caller does not need visibility into what was
    /// learned for the SAME packet — an association learned from a control
    /// segment is needed by the GRE data packets that follow it, never by the
    /// segment itself. The alternative, threading `&mut SessionTable` into a
    /// hot-path stage, would widen that stage's contract permanently for one
    /// feature, and could not work anyway: no `&mut sessions` site in the
    /// worker loop has a packet frame.
    pub(in crate::afxdp) pptp_control: &'a Arc<crate::session::pptp_control::PptpControlInbox>,
    /// #1769: shared on-demand neighbor resolver. `Some` in production
    /// (spawned at coordinator bring-up); `None` in unit tests that do
    /// not exercise the resolver path. The `MissingNeighbor`
    /// negative-cache fast-fail enqueues the dst here so a single-key
    /// RTM_GETNEIGH/probe runs off the hot path.
    pub(in crate::afxdp) neighbor_resolver:
        Option<&'a Arc<super::neighbor_resolver::NeighborResolver>>,
    pub(in crate::afxdp) shared_sessions: &'a Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    pub(in crate::afxdp) shared_nat_sessions:
        &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    pub(in crate::afxdp) shared_forward_wire_sessions:
        &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    pub(in crate::afxdp) shared_owner_rg_indexes: &'a SharedSessionOwnerRgIndexes,
    /// #6471: the node-shared live-IKE-exchange table backing Stage 11's
    /// established-vs-forged discriminator on the IPsec secondary path
    /// (seeded on admitted NEW IKE initiations and on firewall-initiated
    /// outbound IKE via the GRE local-origin thread). Touched ONLY for
    /// IKE-to-self packets — never for ESP/AH or the general session path.
    pub(in crate::afxdp) ike_exchanges: &'a crate::afxdp::forwarding::SharedIkeExchangeTable,
    pub(in crate::afxdp) slow_path: Option<&'a Arc<SlowPathReinjector>>,
    pub(in crate::afxdp) event_stream: Option<&'a crate::event_stream::EventStreamWorkerHandle>,
    pub(in crate::afxdp) local_tunnel_deliveries:
        &'a Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    pub(in crate::afxdp) recent_exceptions: &'a Arc<Mutex<ExceptionEventRing>>,
    pub(in crate::afxdp) last_resolution: &'a Arc<Mutex<Option<ResolutionEvent>>>,
    pub(in crate::afxdp) peer_worker_commands: &'a [Arc<crate::afxdp::WorkerCommandQueue>],
    /// #8114 item 4: the SAME queues as `peer_worker_commands` plus this
    /// worker's own, but KEYED BY WORKER ID.
    ///
    /// It exists because a `DeleteSynced` refused by a full sibling queue
    /// leaves that sibling holding a NAT reservation it will now never release,
    /// and the repair — `release_source_nat_allocation_for_worker` — must name
    /// the worker whose holder bit to drop. `peer_worker_commands` cannot: the
    /// ids are dropped where the slice is built (`reconcile/bringup.rs` maps
    /// `.filter(|(id, _)| **id != worker_id).map(|(_, queue)| queue.clone())`).
    ///
    /// Releasing for a worker that WILL still process its delete is safe
    /// (idempotent); releasing for one that is still FORWARDING the flow is
    /// not — its port could be handed to another flow — so "release for every
    /// worker" is not a substitute for the id.
    /// This generation-scoped projection also pairs each queue with its
    /// owning runtime atomics by Arc identity. Upsert fan-out uses that
    /// pointer-keyed liveness map, while existing control paths retain the
    /// worker-ID map. A reused worker ID therefore cannot make an old queue
    /// appear to belong to a new worker.
    pub(in crate::afxdp) worker_commands_by_id: &'a WorkerCommandQueues,
    pub(in crate::afxdp) rg_epochs: &'a [AtomicU32; MAX_RG_EPOCHS],
    /// #1620: cold-path latency histogram sample mask. Loaded once
    /// per poll cycle from `ForwardingState.cold_path_sample_mask`
    /// (via ArcSwap); can change across snapshot applies. `0xff`
    /// (1-in-256) by default; `0` (1-in-1) when operator explicitly
    /// enables 1-in-1 sampling for the bounded-cohort microbench.
    /// Read on every session-miss packet at the poll_descriptor
    /// pre-eval gate.
    pub(in crate::afxdp) cold_path_sample_mask: u64,
}

/// #945: mutable telemetry context for `poll_binding_process_descriptor`.
pub(in crate::afxdp) struct TelemetryContext<'a> {
    #[cfg_attr(
        not(any(test, feature = "debug-log")),
        expect(
            dead_code,
            reason = "#17303: DebugPollCounters is zero-sized with no readers in release builds without debug-log"
        )
    )]
    pub(in crate::afxdp) dbg: &'a mut DebugPollCounters,
    pub(in crate::afxdp) counters: &'a mut BatchCounters,
}

#[derive(Clone, Default)]
pub(crate) struct MirrorTargetMap {
    by_if_queue: FastMap<(i32, u32), Arc<BindingLiveState>>,
    by_if: FastMap<i32, MirrorTargetIfEntry>,
}

#[derive(Clone)]
struct MirrorTargetIfEntry {
    /// Ascending `slot`-ordered bindings for this interface so `canonical_tx_live`
    /// selects the lowest bound slot regardless of insertion order (#20099).
    slots: Vec<(u32, Arc<BindingLiveState>)>,
}

impl MirrorTargetMap {
    pub(in crate::afxdp) fn insert(
        &mut self,
        ident: &BindingIdentity,
        live: Arc<BindingLiveState>,
    ) {
        self.by_if_queue
            .insert((ident.ifindex, ident.queue_id), live.clone());
        let entry = self
            .by_if
            .entry(ident.ifindex)
            .or_insert_with(|| MirrorTargetIfEntry { slots: Vec::new() });
        match entry.slots.binary_search_by_key(&ident.slot, |(s, _)| *s) {
            Ok(idx) => entry.slots[idx].1 = live,
            Err(idx) => entry.slots.insert(idx, (ident.slot, live)),
        }
    }

    pub(in crate::afxdp) fn target_live(
        &self,
        egress_ifindex: i32,
        ingress_queue_id: u32,
    ) -> Option<Arc<BindingLiveState>> {
        self.by_if_queue
            .get(&(egress_ifindex, ingress_queue_id))
            .cloned()
            .or_else(|| {
                self.by_if
                    .get(&egress_ifindex)
                    .filter(|entry| entry.slots.len() == 1)
                    .map(|entry| entry.slots[0].1.clone())
            })
    }

    /// #20099: canonical single-queue TX binding for `tx_ifindex` — the first
    /// bound binding in ascending slot order, matching
    /// `select_live_binding_for_ifindex(..., None)` in `tunnel.rs`.
    #[inline]
    pub(in crate::afxdp) fn canonical_tx_live(
        &self,
        tx_ifindex: i32,
    ) -> Option<&Arc<BindingLiveState>> {
        self.by_if.get(&tx_ifindex).and_then(|entry| {
            entry
                .slots
                .iter()
                .find(|(_, live)| live.bound.load(std::sync::atomic::Ordering::Relaxed))
                .map(|(_, live)| live)
        })
    }
}
