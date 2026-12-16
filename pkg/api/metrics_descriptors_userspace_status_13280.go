package api

import "github.com/prometheus/client_golang/prometheus"

func (c *xpfCollector) initUserspaceStatus13280Descriptors() {
	c.userspaceCosNoOwnerBindingDrops = prometheus.NewDesc(
		"xpf_userspace_cos_no_owner_binding_drops_total",
		"Cross-worker CoS redirects dropped because no binding owned the target egress.",
		nil, nil,
	)
	c.userspaceIoUringWriteRefused = prometheus.NewDesc(
		"xpf_userspace_io_uring_write_refused_total",
		"io_uring writes refused at the bounded in-flight registry capacity.",
		nil, nil,
	)
	c.userspaceIoUringWriteRefusedBytes = prometheus.NewDesc(
		"xpf_userspace_io_uring_write_refused_bytes_total",
		"Bytes belonging to io_uring writes refused at the bounded in-flight registry capacity.",
		nil, nil,
	)
	c.userspaceRouteChangeUnrejudgedSessions = prometheus.NewDesc(
		"xpf_userspace_route_change_unrejudged_sessions_total",
		"Sessions that could not be rejudged after a route change.",
		nil, nil,
	)
	c.userspaceOwnerRGFilingsDeclined = prometheus.NewDesc(
		"xpf_userspace_owner_rg_filings_declined_total",
		"Owner redundancy-group index filings declined because the peer-supplied group id was out of range.",
		nil, nil,
	)
	c.userspaceSharedNatAmbiguityKeys = prometheus.NewDesc(
		"xpf_userspace_shared_nat_ambiguity_keys",
		"Live keys in the shared NAT ambiguity index (#15104).",
		nil, nil,
	)
	c.userspaceSharedNatAmbiguitySaturated = prometheus.NewDesc(
		"xpf_userspace_shared_nat_ambiguity_saturated",
		"1 when the shared NAT ambiguity index is at its live bound and failing closed (#15104).",
		nil, nil,
	)
	c.userspaceSharedWireAmbiguityKeys = prometheus.NewDesc(
		"xpf_userspace_shared_wire_ambiguity_keys",
		"Live keys in the shared forward-wire ambiguity index (#15104).",
		nil, nil,
	)
	c.userspaceSharedWireAmbiguitySaturated = prometheus.NewDesc(
		"xpf_userspace_shared_wire_ambiguity_saturated",
		"1 when the shared forward-wire ambiguity index is at its live bound and failing closed (#15104).",
		nil, nil,
	)
	c.userspaceSharedWireFallbackScans = prometheus.NewDesc(
		"xpf_userspace_shared_wire_fallback_scans_total",
		"NAT'd forward removals that fell back to the O(table) survivor scan because the wire-owner roster was not trusted (#16561).",
		nil, nil,
	)
	c.userspaceHATransitionDropped = prometheus.NewDesc(
		"xpf_userspace_ha_transition_dropped_total",
		"HA redundancy-group transition commands dropped at worker queue capacity.",
		[]string{"op"}, nil,
	)
	c.userspaceHATransitionStaleSkipped = prometheus.NewDesc(
		"xpf_userspace_ha_transition_stale_skipped_total",
		"HA redundancy-group transition debts skipped as stale at dispatch.",
		[]string{"op"}, nil,
	)
	c.userspaceSessionDeleteRefusedIdentity = prometheus.NewDesc(
		"xpf_userspace_session_delete_refused_identity_total",
		"Scoped HA session deletes refused because the session identity did not match.",
		nil, nil,
	)
	c.userspaceSessionDeleteDroppedReleased = prometheus.NewDesc(
		"xpf_userspace_session_delete_dropped_released_total",
		"Worker-queue-dropped session deletes whose NAT reservation was released by the coordinator.",
		nil, nil,
	)
	c.userspaceTunnelPurgeReservationsReleased = prometheus.NewDesc(
		"xpf_userspace_tunnel_purge_reservations_released_total",
		"Import-time untracked NAT reservations released during tunnel-remap purge.",
		nil, nil,
	)
	c.userspaceTunnelPurgeDeleteRefused = prometheus.NewDesc(
		"xpf_userspace_tunnel_purge_delete_refused_total",
		"Tunnel-remap purge session deletes refused; the session was retained, no Close was emitted and no reservation was released.",
		nil, nil,
	)
	c.userspaceSyncedReverseRederived = prometheus.NewDesc(
		"xpf_userspace_synced_reverse_rederived_total",
		"Peer-synced reverse companions re-derived during reconcile replay.",
		nil, nil,
	)
	c.userspacePeerDeleteRefusedLocalOwned = prometheus.NewDesc(
		"xpf_userspace_peer_delete_refused_local_owned_total",
		"Peer session deletes refused because the session is owned by a locally active redundancy group.",
		nil, nil,
	)
	c.userspaceWorkerSyncedNATReserveRefused = prometheus.NewDesc(
		"xpf_userspace_worker_synced_nat_reserve_refused_total",
		"Worker-side synced or re-earned forward NAT port reservations refused by the local allocator.",
		nil, nil,
	)
	c.userspaceSessionDeleteReplicaDropped = prometheus.NewDesc(
		"xpf_userspace_session_delete_replica_dropped_total",
		"Session replica-delete updates dropped at worker queue capacity.",
		nil, nil,
	)
	c.userspaceSessionDeleteReplicaDropRepaired = prometheus.NewDesc(
		"xpf_userspace_session_delete_replica_drop_repaired_total",
		"Session replica-delete drops repaired by coordinator state reconciliation.",
		nil, nil,
	)
	c.userspaceS5Reinject = prometheus.NewDesc(
		"xpf_userspace_s5_reinject_total",
		"Helper-reported q0 S5 reinjections with terminal written outcomes.",
		nil, nil,
	)
	c.userspaceS5ReinjectCompletions = prometheus.NewDesc(
		"xpf_userspace_s5_reinject_completions_total",
		"Helper-reported q0 S5 reinject terminal completions by outcome.",
		[]string{"outcome"}, nil,
	)
	c.userspaceWGUncoveredPacketsTotal = prometheus.NewDesc(
		"xpf_wg_uncovered_packets_total",
		"Cross-worker WireGuard uncovered-forward queue packets by outcome (#10597).",
		[]string{"outcome"}, nil,
	)
	c.userspaceWGUncoveredQueuePoison = prometheus.NewDesc(
		"xpf_wg_uncovered_queue_poison_recoveries_total",
		"WireGuard uncovered-forward queue lock poison recoveries (#10597).",
		nil, nil,
	)
	c.userspaceTupleGatePoison = prometheus.NewDesc(
		"xpf_tuple_gate_poison_recoveries_total",
		"TupleGate lock poison recoveries (#17201).",
		nil, nil,
	)
	c.userspaceMaterializeDivergenceDrops = prometheus.NewDesc(
		"xpf_userspace_materialize_divergence_drops_total",
		"Packets dropped because a shared-hit materialize found a current shared row that differs from the resolve's capture, or the captured incarnation gone (#19153).",
		nil, nil,
	)
	c.userspaceFlowCacheReplacedEvictions = prometheus.NewDesc(
		"xpf_userspace_flow_cache_replaced_evictions_total",
		"Flow-cache hits refused because the backing session row was replaced by another incarnation since the entry was seeded; the replaced subset of the post_hit_session_dead_no_record eviction arm (#19173).",
		nil, nil,
	)
	c.userspaceSyncedPromotionDeferredPermit = prometheus.NewDesc(
		"xpf_userspace_synced_promotion_deferred_permit_total",
		"Synced-session promotion attempts deferred because the non-blocking tuple-gate install permit was refused (import/delete lease, sibling install/publish permit, full gate shard, or map-wide clear fence) (#19149).",
		nil, nil,
	)
}
