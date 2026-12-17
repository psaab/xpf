package userspace

import (
	"encoding/json"
	"time"
)

type ProcessStatus struct {
	PID                              int `json:"pid"`
	ConfigSnapshotProtocolVersion    int `json:"config_snapshot_protocol_version,omitempty"`
	InjectPacketTupleProtocolVersion int `json:"inject_packet_tuple_protocol_version,omitempty"`
	// Manager-owned userspace map synchronization telemetry (#13300).
	RSTSuppressionDegraded  bool   `json:"rst_suppression_degraded,omitempty"`
	RSTSuppressionFailures  uint64 `json:"rst_suppression_failures_total,omitempty"`
	BindingsWatchdogRepairs uint64 `json:"bindings_watchdog_repairs_total,omitempty"`
	BindingsWatchdogErrors  uint64 `json:"bindings_watchdog_errors_total,omitempty"`
	LocalAddrPruneSkipped   uint64 `json:"local_address_prune_skipped_total,omitempty"`
	// SessionExportPagingProtocolVersion is the owner-RG session export PAGING
	// contract the helper implements (#9344). 0 (or absent) means no paging.
	//
	// A helper reporting 0 honours SessionExportRequest.Max by TRUNCATING and
	// reports no ControlResponse.SessionExportMore bit, so a caller must ask it
	// for the unbounded set (Max=0) rather than page it. That fallback keeps
	// the pre-#9344 behaviour exactly, including its 64 MiB failure — which
	// #9322 made diagnosable — instead of trading a loud failure for a silent
	// truncation, and a truncated window is what #5085's authoritative receiver
	// turns into deleted live sessions on the peer.
	//
	// An explicit version rather than a probe: an answer of exactly Max deltas
	// with SessionExportMore false is EITHER a new helper whose page consumed
	// the window exactly OR an old helper that dropped the remainder, and the
	// probe that would separate them is unsafe on the old helper (it ignores
	// the unknown `continuation` field and runs a second full export).
	SessionExportPagingProtocolVersion int `json:"session_export_paging_protocol_version,omitempty"`
	// #9856: nonzero per-helper token namespace. A restart must change
	// this value before a sequence can be reused.
	SessionExportIncarnation uint64 `json:"session_export_incarnation,omitempty"`
	// SessionDeltaSchemaFingerprint is the helper's DERIVED session-open delta
	// schema identity (#7194). 0 == not advertised (helper predates the field),
	// which CompareSessionDeltaSchema treats as unknown-and-deferred rather
	// than as a mismatch.
	SessionDeltaSchemaFingerprint uint64 `json:"session_delta_schema_fingerprint,omitempty"`
	// HaSessionRefreshSupported reports whether the helper serves session-socket
	// update_ha_state via the lease-only fast path (#9629). Explicit capability,
	// false when absent (helper predates the field) — the Go watchdog gates
	// session HA on the last observed status, never on the snapshot protocol
	// version (no wire bump, same value both sides → unsound).
	HaSessionRefreshSupported bool `json:"ha_session_refresh_supported,omitempty"`
	// LinkedLibxdpVersion is the build host's libxdp (pkg-config) the helper
	// statically linked, and LinkedLibbpfVersion the full version of the vendored
	// libbpf it linked. BuildHostLibbpfVersion is the build host's libbpf
	// (pkg-config); it is not linked, and it does not identify what libxdp was
	// compiled against (#9726). Empty from a helper that predates them.
	//
	// The remaining three fields are the versions of the private static
	// snapshots for libelf, zlib and zstd (#9931/#10203). They are empty when
	// reported by a helper predating the snapshot status fields.
	LinkedLibxdpVersion    string                `json:"linked_libxdp_version,omitempty"`
	LinkedLibbpfVersion    string                `json:"linked_libbpf_version,omitempty"`
	LinkedLibelfVersion    string                `json:"linked_libelf_version,omitempty"`
	LinkedZlibVersion      string                `json:"linked_zlib_version,omitempty"`
	LinkedZstdVersion      string                `json:"linked_zstd_version,omitempty"`
	BuildHostLibbpfVersion string                `json:"build_host_libbpf_version,omitempty"`
	StartedAt              time.Time             `json:"started_at"`
	ControlSocket          string                `json:"control_socket"`
	StateFile              string                `json:"state_file"`
	Workers                int                   `json:"workers"`
	RingEntries            int                   `json:"ring_entries"`
	HelperMode             string                `json:"helper_mode"`
	IOUringPlanned         bool                  `json:"io_uring_planned"`
	IOUringActive          bool                  `json:"io_uring_active,omitempty"`
	IOUringMode            string                `json:"io_uring_mode,omitempty"`
	IOUringLastError       string                `json:"io_uring_last_error,omitempty"`
	Enabled                bool                  `json:"enabled"`
	ForwardingArmed        bool                  `json:"forwarding_armed,omitempty"`
	Capabilities           UserspaceCapabilities `json:"capabilities"`
	// LastSnapshotRejectReasons carries the manager-owned Go-side policy
	// diagnostic: whole-snapshot refusal reasons and per-rule DNS quarantine
	// warnings. It is stamped by recordHelperStatusLocked because the helper
	// strips the unknown PolicyContentRejected field on round-trip. DNS warning
	// entries describe rules the helper accepted as deny while siblings loaded;
	// generic refusal entries describe previous-good/default-deny retention.
	LastSnapshotRejectReasons []string `json:"last_snapshot_reject_reasons,omitempty"`
	// ZoneIDCollisions is the manager-owned (#3719) diagnostic listing every
	// security zone the last snapshot build QUARANTINED because its StableZoneID
	// collided with an earlier-sorting zone. The strict commit path rejects a
	// collision, but a lenient/HA-sync/pre-#3075-persisted config keeps booting
	// with the colliding zone dropped from the dataplane (fail-closed: its
	// interfaces are unzoned and its traffic denied) so two zones never share a
	// numeric id. Like LastSnapshotRejectReasons it is stamped by
	// recordHelperStatusLocked from m.lastZoneIDCollisions (the helper cannot
	// carry it), surfaced as xpf_userspace_zone_id_collision so an operator is
	// paged until one zone is renamed. Empty means no active collision.
	ZoneIDCollisions       []string  `json:"zone_id_collisions,omitempty"`
	LastSnapshotGeneration uint64    `json:"last_snapshot_generation"`
	LastFIBGeneration      uint32    `json:"last_fib_generation,omitempty"`
	LastSnapshotAt         time.Time `json:"last_snapshot_at,omitempty"`
	InterfaceAddresses     int       `json:"interface_addresses,omitempty"`
	NeighborEntries        int       `json:"neighbor_entries,omitempty"`
	// SessionTableEntries and MaxSessions describe the largest replicated
	// worker table, not a sum across workers.
	SessionTableEntries uint64 `json:"session_table_entries,omitempty"`
	MaxSessions         uint64 `json:"max_sessions,omitempty"`
	// #1760: aggregate NAT reverse-key displacement events summed across
	// the per-worker session tables -- the latent 1:N collision (#1758)
	// made observable. Near-precise upper bound on live collisions (counts
	// displacement events, not distinct flow-pairs). Nonzero triggers the
	// structural-fix research; does NOT resolve #1760. omitempty for
	// mixed Rust/Go daemon back-compat.
	NatReverseKeyCollisions uint64 `json:"nat_reverse_key_collisions,omitempty"`
	// NatReverseKeyCollisionsDistinctSrc is the DIFFERENT-SOURCE subset of the
	// counter above (#6751). The aggregate cannot separate the cross-session
	// leak from one host reusing an ephemeral port, and only the former is what
	// PAT-on-collision would fix.
	NatReverseKeyCollisionsDistinctSrc uint64 `json:"nat_reverse_key_collisions_distinct_src,omitempty"`
	// #1861: aggregate at-cap install refusals (SessionTable create_drops,
	// write-only/invisible before #1861), pair-admission preflight
	// refusals (one per refused flow at the new-flow transaction
	// boundary), and post-preflight partial-install residuals (expected
	// 0 forever; nonzero = preflight/install pairing bug). omitempty for
	// mixed Rust/Go daemon back-compat (older helpers omit the keys).
	SessionCreateDrops             uint64 `json:"session_create_drops,omitempty"`
	SessionInstallAdmissionRefused uint64 `json:"session_install_admission_refused,omitempty"`
	SessionInstallPartial          uint64 `json:"session_install_partial,omitempty"`
	PptpUnassociatedPackets        uint64 `json:"pptp_unassociated_packets,omitempty"`
	PptpExpiredIdle                uint64 `json:"pptp_expired_idle,omitempty"`
	PptpHandleCollisions           uint64 `json:"pptp_handle_collisions,omitempty"`
	PptpAllocatorCollisions        uint64 `json:"pptp_allocator_collisions,omitempty"`
	FlowCacheCapacity              uint64 `json:"flow_cache_capacity,omitempty"`
	NeighborCacheCapacity          uint64 `json:"neighbor_cache_capacity,omitempty"`
	NeighborGeneration             uint64 `json:"neighbor_generation,omitempty"`
	// ManagerNeighborGeneration is the helper's ACK (#6034) of the highest
	// authoritative manager-neighbor REPLACE generation it has applied. It
	// echoes the NeighborGeneration the manager stamps on each
	// update_neighbors replace (distinct from NeighborGeneration above, which
	// is the dynamic ARP/NDP resolver epoch). A nonzero ACK different from the
	// sent generation is a #6034/#9696 fence; ACK 0 is the older-helper
	// compatibility fallback. Exact ACK equality is disambiguated by
	// NeighborReplaceApplied when the helper reports that additive field.
	ManagerNeighborGeneration uint64 `json:"manager_neighbor_generation,omitempty"`
	// NeighborReplaceApplied reports the outcome of the most recent
	// update_neighbors replace the helper processed (#10035): true = applied,
	// false = fenced as stale/reordered (#6034). It distinguishes a fenced
	// exact-match (sent gen == applied, ACK == gen) from a successful apply.
	//
	// Presence-tracked (*bool, like IdleLeaseWire.RoutingScope): nil means the
	// helper omitted the additive field (older helper or no replace outcome),
	// so the send path falls back to #9696's ACK classifier. A present false
	// bit fences; a present true bit confirms application.
	NeighborReplaceApplied *bool       `json:"neighbor_replace_applied,omitempty"`
	RouteEntries           int         `json:"route_entries,omitempty"`
	WorkerHeartbeats       []time.Time `json:"worker_heartbeats,omitempty"`
	// #19032: per-worker monotonic RX-poll progress epoch, incremented once per
	// worker loop iteration that reaches the binding sweep (poll_binding), even
	// when zero packets arrive. Indexed identically to WorkerHeartbeats. Empty
	// or omitted on older helpers.
	WorkerRXPollEpochs []uint64 `json:"worker_rx_poll_epochs,omitempty"`
	// #869: per-worker busy/idle runtime telemetry.
	WorkerRuntime []WorkerRuntimeStatus `json:"worker_runtime,omitempty"`
	HAGroups      []HAGroupStatus       `json:"ha_groups,omitempty"`
	Fabrics       []FabricSnapshot      `json:"fabrics,omitempty"`
	Queues        []QueueStatus         `json:"queues,omitempty"`
	Bindings      []BindingStatus       `json:"bindings,omitempty"`
	// #802: focused per-binding ring-pressure view. Projected from
	// Bindings by the Rust helper; parallel rather than replacement.
	PerBinding []BindingCountersSnapshot `json:"per_binding,omitempty"`
	// #1249: bounded low-frequency diagnostic map from active flow-cache
	// entries to the worker/RX queue that currently owns them. This is
	// status/debug data only, not a production metric or scheduler input.
	FlowWorkerMap          []FlowWorkerStatus `json:"flow_worker_map,omitempty"`
	FlowWorkerMapTruncated bool               `json:"flow_worker_map_truncated,omitempty"`
	// #1248: per-CoS-queue active flow distribution by egress ifindex,
	// queue, and worker. This is the class-specific {a_i} source for
	// mixed-workload fairness diagnostics.
	CoSActiveFlowCounts          []CoSActiveFlowCountStatus `json:"cos_active_flow_counts,omitempty"`
	CoSActiveFlowCountsTruncated bool                       `json:"cos_active_flow_counts_truncated,omitempty"`
	RecentSessionDeltas          []SessionDeltaInfo         `json:"recent_session_deltas,omitempty"`
	RecentExceptions             []ExceptionStatus          `json:"recent_exceptions,omitempty"`
	EventStream                  *EventStreamStatus         `json:"event_stream,omitempty"`
	EventStreamSent              uint64                     `json:"event_stream_sent,omitempty"`
	EventStreamDropped           uint64                     `json:"event_stream_dropped,omitempty"`
	// Non-bulk HA session deltas dropped by the helper's lossless event-stream
	// enqueue, split by Open/Close/Update. Pointer fields preserve the
	// distinction between a current helper's explicit zero and a pre-#18635
	// helper that omitted these keys; the latter must not be treated as
	// trustworthy zero-loss evidence.
	EventStreamSessionDeltaLostOpen   *uint64 `json:"event_stream_session_delta_lost_open,omitempty"`
	EventStreamSessionDeltaLostClose  *uint64 `json:"event_stream_session_delta_lost_close,omitempty"`
	EventStreamSessionDeltaLostUpdate *uint64 `json:"event_stream_session_delta_lost_update,omitempty"`
	// Helper-owned status projection sequence, distinct from the manager's
	// publication counter. Missing means an old helper and is not fresh
	// evidence for HA session-sync idle.
	HelperStatusMeasurementSequence *uint64 `json:"helper_status_measurement_sequence,omitempty"`
	// Manager-owned sequence of successful helper-status publications. This
	// is cache bookkeeping only and cannot prove a fresh helper measurement;
	// HA idle freshness uses HelperStatusMeasurementSequence instead.
	HelperStatusObservationSequence uint64 `json:"helper_status_observation_sequence,omitempty"`

	// #18689/#19492: manager-computed age of the last decoded helper status
	// published into the manager cache (not raw answered polls). These fields
	// are attached to Status()/CachedStatus() copies only; they are not helper
	// protocol fields and never serialized.
	HelperStatusAge      time.Duration `json:"-"`
	HelperStatusAgeKnown bool          `json:"-"`
	HelperStatusStale    bool          `json:"-"`
	// #1642: the Rust helper serializes these three flat event-stream
	// fields on ProcessStatus (protocol/control.rs) alongside _sent /
	// _dropped, but the Go side only declared _sent / _dropped, so
	// connected / seq / acked were silently dropped. The nested
	// *EventStreamStatus above carries different, Go-populated counters
	// (frames_read, decode_errors) the Rust helper never emits. JSON tags
	// MUST match Rust serde rename(...) exactly.
	EventStreamConnected bool   `json:"event_stream_connected,omitempty"`
	EventStreamSeq       uint64 `json:"event_stream_seq,omitempty"`
	EventStreamAcked     uint64 `json:"event_stream_acked,omitempty"`
	// EventStreamWriteStalls counts I/O cycles in which the helper's
	// event-stream socket-write backlog hit its cap and the helper stopped
	// draining the bounded channel because the daemon reader was wedged
	// (#2381). A growing value means dataplane telemetry is being shed at the
	// bounded channel (counted via EventStreamDropped) because this consumer
	// is not draining the socket; the forwarding plane is unaffected. JSON tag
	// MUST match the Rust serde rename(...) exactly.
	EventStreamWriteStalls uint64 `json:"event_stream_write_stalls,omitempty"`
	// EventStreamReplayEvictions counts accepted RT_FLOW / dataplane-telemetry
	// frames the helper evicted from its replay buffer when the buffer wrapped
	// at capacity before the daemon ACKed them (#2382). These frames were
	// already counted in EventStreamSent at enqueue but are permanently lost
	// after reconnect, so a growing value means telemetry was dropped via
	// replay-buffer eviction (a disconnected or non-ACKing daemon let the
	// window wrap). It is distinct from ACK-trim (acknowledged-frame removal,
	// which is NOT a loss and is NOT counted here). JSON tag MUST match the
	// Rust serde rename(...) exactly.
	EventStreamReplayEvictions uint64 `json:"event_stream_replay_evictions,omitempty"`
	// EventStreamInvalidAcks counts MSG_ACK control frames the helper rejected
	// because the daemon ACKed a sequence outside the valid [acked_seq,
	// next_seq] window — a backward ACK (seq < acked) or a future ACK of a
	// sequence never allocated (seq > next) (#2959). The helper fails closed
	// and ignores such an ACK (watermark + replay buffer left intact), so a
	// growing value means a buggy, mixed-version, or corrupted daemon-side
	// listener is emitting impossible ACK watermarks. JSON tag MUST match the
	// Rust serde rename(...) exactly.
	EventStreamInvalidAcks uint64 `json:"event_stream_invalid_acks,omitempty"`
	// #10979: per-kind producer outcomes. Dropped is the sum of
	// rate-limited, queue-full, and disconnected attempts. JSON tags MUST
	// match the Rust serde renames exactly.
	EventStreamPolicyDenySent            uint64                    `json:"event_stream_policy_deny_sent,omitempty"`
	EventStreamPolicyDenyDropped         uint64                    `json:"event_stream_policy_deny_dropped,omitempty"`
	EventStreamPolicyDenyRateLimited     uint64                    `json:"event_stream_policy_deny_rate_limited,omitempty"`
	EventStreamPolicyDenyQueueFull       uint64                    `json:"event_stream_policy_deny_queue_full,omitempty"`
	EventStreamPolicyDenyDisconnected    uint64                    `json:"event_stream_policy_deny_disconnected,omitempty"`
	EventStreamScreenDropSent            uint64                    `json:"event_stream_screen_drop_sent,omitempty"`
	EventStreamScreenDropDropped         uint64                    `json:"event_stream_screen_drop_dropped,omitempty"`
	EventStreamScreenDropRateLimited     uint64                    `json:"event_stream_screen_drop_rate_limited,omitempty"`
	EventStreamScreenDropQueueFull       uint64                    `json:"event_stream_screen_drop_queue_full,omitempty"`
	EventStreamScreenDropDisconnected    uint64                    `json:"event_stream_screen_drop_disconnected,omitempty"`
	EventStreamFilterLogSent             uint64                    `json:"event_stream_filter_log_sent,omitempty"`
	EventStreamFilterLogDropped          uint64                    `json:"event_stream_filter_log_dropped,omitempty"`
	EventStreamFilterLogRateLimited      uint64                    `json:"event_stream_filter_log_rate_limited,omitempty"`
	EventStreamFilterLogQueueFull        uint64                    `json:"event_stream_filter_log_queue_full,omitempty"`
	EventStreamFilterLogDisconnected     uint64                    `json:"event_stream_filter_log_disconnected,omitempty"`
	EventStreamSessionCloseSent          uint64                    `json:"event_stream_session_close_sent,omitempty"`
	EventStreamSessionCloseDropped       uint64                    `json:"event_stream_session_close_dropped,omitempty"`
	EventStreamSessionCloseRateLimited   uint64                    `json:"event_stream_session_close_rate_limited,omitempty"`
	EventStreamSessionCloseQueueFull     uint64                    `json:"event_stream_session_close_queue_full,omitempty"`
	EventStreamSessionCloseDisconnected  uint64                    `json:"event_stream_session_close_disconnected,omitempty"`
	EventStreamSessionCreateSent         uint64                    `json:"event_stream_session_create_sent,omitempty"`
	EventStreamSessionCreateDropped      uint64                    `json:"event_stream_session_create_dropped,omitempty"`
	EventStreamSessionCreateRateLimited  uint64                    `json:"event_stream_session_create_rate_limited,omitempty"`
	EventStreamSessionCreateQueueFull    uint64                    `json:"event_stream_session_create_queue_full,omitempty"`
	EventStreamSessionCreateDisconnected uint64                    `json:"event_stream_session_create_disconnected,omitempty"`
	CoSInterfaces                        []CoSInterfaceStatus      `json:"cos_interfaces,omitempty"`
	PolicyRuleCounters                   []PolicyRuleCounterStatus `json:"policy_rule_counters,omitempty"`
	DPIStatus                            *DpiStatusSnapshot        `json:"dpi_status,omitempty"`
	// NATRuleCounters carries the userspace dataplane's per-rule SNAT/DNAT/
	// static-NAT translation hit counters keyed by the compiler-assigned
	// counter ID (#2218). The Go control plane mirrors these into the legacy
	// bpfShim nat_rule_counters offset map so Manager.ReadNATRuleCounter (and
	// thus `show security nat source/destination/static rule`) reports the
	// live translation count instead of a perpetual 0.
	NATRuleCounters []NATRuleCounterStatus `json:"nat_rule_counters,omitempty"`
	// NAT parse/validation errors are cumulative by snapshot builder (#13283).
	SourceNATParseErrors      uint64                            `json:"source_nat_parse_errors,omitempty"`
	DestinationNATParseErrors uint64                            `json:"destination_nat_parse_errors,omitempty"`
	StaticNATParseErrors      uint64                            `json:"static_nat_parse_errors,omitempty"`
	FilterTermCounters        []FirewallFilterTermCounterStatus `json:"filter_term_counters,omitempty"`
	// #3651: per-zone ingress/egress traffic (packet + byte) volume, summed
	// across every worker/binding by the helper (ProcessStatus-level
	// pre-summed sparse block, one row per zone with nonzero traffic keyed by
	// the stable zone id). syncBPFCountersLocked mirrors each row into the
	// legacy bpfShim zone-counter offset map via ReplaceZoneCounterOffsets so
	// Manager.ReadZoneCounters (and thus `show security zones` Traffic
	// statistics, REST /security/zones, and the Prometheus collector) reports
	// live per-zone volume instead of ErrCounterNotPopulated ("not
	// available"). ZoneCounterLayoutVersion selects the decode path (0/absent =
	// pre-#3651 helper, no per-zone data); ZoneCounterOverflowActive means the
	// configured zone count exceeded the helper's dense hot-path slot capacity
	// so some zones went uncounted. JSON tags MUST match the Rust serde
	// rename(...) exactly.
	ZoneCounterLayoutVersion uint32 `json:"zone_counter_layout_version,omitempty"`
	// #14619: zone ids holding a live traffic-counter slot, so a consumer
	// can tell a slotted-but-idle zone from a past-capacity zone when
	// ZoneCounterOverflowActive is set.
	ZoneCounterSlottedZoneIDs []uint32                   `json:"zone_counter_slotted_zone_ids,omitempty"`
	ZoneCounterOverflowActive bool                       `json:"zone_counter_overflow_active,omitempty"`
	ZoneTrafficCounters       []ZoneTrafficCounterStatus `json:"zone_traffic_counters,omitempty"`
	// #3651: per-zone SYN/ICMP/UDP flood-EVENT counts, summed across every
	// worker by the helper (a second ProcessStatus-level pre-summed sparse
	// block, one row per zone with nonzero flood drops keyed by the stable zone
	// id). syncBPFCountersLocked mirrors each row into the legacy bpfShim
	// flood-counter offset map via ReplaceFloodCounterOffsets so
	// Manager.ReadFloodCounters (and thus `show security screen ids-option
	// statistics`) reports live per-zone flood counts instead of
	// ErrCounterNotPopulated ("not available"). FloodCounterLayoutVersion
	// selects the decode path (0/absent = helper with no per-zone flood
	// accounting); FloodCounterOverflowActive means the configured zone count
	// exceeded the helper's dense slot capacity so some zones went uncounted.
	// JSON tags MUST match the Rust serde rename(...) exactly.
	FloodCounterLayoutVersion uint32 `json:"flood_counter_layout_version,omitempty"`
	// #14619: flood twin of ZoneCounterSlottedZoneIDs.
	FloodCounterSlottedZoneIDs []uint32                  `json:"flood_counter_slotted_zone_ids,omitempty"`
	FloodCounterOverflowActive bool                      `json:"flood_counter_overflow_active,omitempty"`
	ZoneFloodCounters          []ZoneFloodCounterStatus  `json:"zone_flood_counters,omitempty"`
	ThreeColorPolicerCounters  []ThreeColorPolicerStatus `json:"three_color_policer_counters,omitempty"`
	SourceNATPools             []SourceNATPoolStatus     `json:"source_nat_pools,omitempty"`
	LastResolution             *PacketResolution         `json:"last_resolution,omitempty"`
	SlowPath                   SlowPathStatus            `json:"slow_path,omitempty"`
	// SlowPathDelegated (#10069) is the outlet used for frames that did not
	// pass the userspace host-inbound gate. It mirrors the trusted outlet's
	// live MTU, degraded state, and reinject counters.
	SlowPathDelegated SlowPathStatus `json:"slow_path_delegated,omitempty"`
	LastCacheFlushAt  uint64         `json:"last_cache_flush_at,omitempty"` // monotonic secs (#312)
	DataplaneMode     string         `json:"dataplane_mode,omitempty"`      // Current active mode: "ebpf_only", "userspace_compat", "userspace_strict"
	ConfiguredMode    string         `json:"configured_mode,omitempty"`     // Desired mode from config
	// SnapshotRetryDebt (#9642) reports unknown-outcome publish debt beside
	// (never instead of) the backend classification: true while an attempted
	// snapshot is unpublished with ctrl held at 0. Skew-safe additive
	// omitempty: old readers ignore it; the helper never sends it.
	SnapshotRetryDebt           bool   `json:"snapshot_retry_debt,omitempty"`
	SnapshotRetryDebtGeneration uint64 `json:"snapshot_retry_debt_generation,omitempty"`
	// CtrlGateKnown (#19350) reports whether the Go manager stamped its
	// authoritative BPF userspace_ctrl gate verdict onto this status. When true,
	// CtrlEnabled reflects Go's live ctrl.Enabled==1 decision rather than the
	// helper's Enabled/ForwardingArmed flags alone, IntentionalStandby marks a
	// healthy passive HA node deliberately held disarmed (no data RGs, no active
	// RGs, capabilities intact, no active hold/failure), and CtrlHoldReasons
	// carries the ordered reasons ctrl/forwarding is held closed. Skew-safe
	// additive omitempty: old readers ignore them; the helper never sends them.
	CtrlGateKnown        bool              `json:"ctrl_gate_known,omitempty"`
	CtrlEnabled          bool              `json:"ctrl_enabled,omitempty"`
	CtrlHoldReasons      []string          `json:"ctrl_hold_reasons,omitempty"`
	XSKLivenessFailed    bool              `json:"xsk_liveness_failed,omitempty"`
	XSKLivenessProven    bool              `json:"xsk_liveness_proven,omitempty"`
	PendingHAStateReplay bool              `json:"pending_ha_state_replay,omitempty"`
	IntentionalStandby   bool              `json:"intentional_standby,omitempty"`
	EntryPrograms        map[int]string    `json:"entry_programs,omitempty"`         // ifindex -> attached XDP program name
	DegradedPathCounters map[string]uint64 `json:"degraded_path_counters,omitempty"` // reason_name -> count
	// #16241/#20411: per-arm XDP dispatch hit counters (arm_name -> count),
	// stamped by the manager from the pinned userspace_branch_stats map
	// like DegradedPathCounters above. Skew-safe additive omitempty:
	// old readers ignore it. Counting is TRACE-gated in the shim behind the
	// process-lifetime XPF_DEBUG_XDP_TRACE=1 env flag (off by default to
	// protect the hot path; also disables xpf_global_fast_transit_bypass_applies
	// while active), so an absent field means tracing was off or no arm fired.
	XDPBranchCounters map[string]uint64 `json:"xdp_branch_counters,omitempty"`
	// #1636 option C: proactive-neighbor-warm telemetry. WarmDrops counts
	// warm requests dropped because the bounded warmer queue was full
	// (transient); WarmDisconnected counts requests dropped because the
	// warmer worker thread died (fatal — warming disabled until restart).
	NeighborWarmDropsTotal        uint64 `json:"neighbor_warm_drops_total,omitempty"`
	NeighborWarmDisconnectedTotal uint64 `json:"neighbor_warm_disconnected_total,omitempty"`
	// #1782 cold-start capture instrumentation. NegNeighFastFailTotal is
	// the per-binding-summed count of neg-neigh-cache fast-fails (the H1
	// amplifier signal); PendingNeighDuplicateDropsTotal is the count of
	// pending_neigh sibling drops where the (egress_ifindex, next_hop)
	// key was already pending (the H5 sibling-drop signal).
	// DynamicNeighborKeys is a debug dump of every key in the helper's
	// dynamic_neighbors mirror ("ifindex ip"), surfaced as the per-key
	// xpf_userspace_dynamic_neighbor_present gauge so the capture harness
	// can confirm the t0' next-hop miss (the H2 fingerprint). It is gated
	// behind the helper's XPF_DEBUG_NEIGHBOR_KEYS env var and is empty by
	// default — an empty slice (and an absent gauge family) does NOT mean
	// the mirror is empty, only that the debug dump was not enabled. All
	// are omitempty for wire-compat with older helpers.
	NegNeighFastFailTotal           uint64 `json:"neg_neigh_fast_fail_total,omitempty"`
	PendingNeighDuplicateDropsTotal uint64 `json:"pending_neigh_duplicate_drops_total,omitempty"`
	// #10021: cumulative established-session revocations by live zone policy.
	// Counts revoked SESSIONS, not dropped packets; exported separately from
	// packet-drop totals. Omit on older helpers for wire compatibility.
	PolicyRevokedSessionsTotal uint64 `json:"policy_revoked_sessions_total,omitempty"`
	// #16215: cumulative established-session revocations by stale
	// source-NAT revalidation. Counts revoked SESSIONS, not dropped
	// packets. Omit on older helpers for wire compatibility.
	SnatRevokedSessionsTotal uint64 `json:"snat_revoked_sessions_total,omitempty"`
	// HARDENING (#15742 follow-up): cumulative snapshot applies the helper
	// REFUSED because Summary.PolicyCount disagreed with the policies the
	// snapshot carried (policy_count>0 with an empty policy set is the
	// 670274c712 shape). Reported by the helper in status; the Go builder
	// and send-site gates refuse earlier, so a nonzero value means a
	// producer bypassed both. Additive/omitempty: older helpers omit it.
	SnapshotPolicyMismatchTotal uint64 `json:"snapshot_policy_mismatch_total,omitempty"`
	// LastSnapshotPolicyCount is the policy_count of the helper's last
	// APPLIED snapshot (its Summary, echoed in status). 0 from older
	// helpers and before the first apply.
	LastSnapshotPolicyCount uint64 `json:"last_snapshot_policy_count,omitempty"`
	// #11503: ingress and egress packets denied because their respective
	// interfaces had no security zone. Separate totals preserve cause direction.
	UnzonedIngressDeniedTotal uint64 `json:"unzoned_ingress_denied_total,omitempty"`
	UnzonedEgressDeniedTotal  uint64 `json:"unzoned_egress_denied_total,omitempty"`
	// #1902: GRE-decapped MissingNeighbor packets refused pending_neigh
	// admission — buffering the outer UMEM frame with the post-decap
	// inner meta would retry-TX a mis-rewritten outer packet once the
	// neighbor resolves.
	PendingNeighDecapDropsTotal uint64 `json:"pending_neigh_decap_drops_total,omitempty"`
	// #7106: buffers the helper RETAINED (leaked) at io_uring ring teardown
	// because the bounded drain could not prove the kernel had finished with
	// them. Normally 0; non-zero means a ring was retired with writes it could
	// not prove terminal, and their buffers were deliberately not freed rather
	// than risk the kernel writing into a freed allocation.
	// #8447: source-NAT rule-match outcomes. Consulted counts every packet that
	// REACHED the match path, including ones that matched nothing — it is what
	// makes a zero in the other three readable, because without it "nothing
	// matched" and "nothing arrived" are the same number. Zero from an older
	// helper that predates the counters; JSON tags MUST match the Rust serde
	// names.
	SourceNATMatchConsultedTotal   uint64 `json:"source_nat_match_consulted_total,omitempty"`
	SourceNATMatchMatchedTotal     uint64 `json:"source_nat_match_matched_total,omitempty"`
	SourceNATMatchUnavailableTotal uint64 `json:"source_nat_match_unavailable_total,omitempty"`
	SourceNATMatchNoMatchTotal     uint64 `json:"source_nat_match_no_match_total,omitempty"`
	IoUringRetainedBuffersTotal    uint64 `json:"io_uring_retained_buffers_total,omitempty"`
	IoUringRetainedBytesTotal      uint64 `json:"io_uring_retained_bytes_total,omitempty"`
	// #2375: MissingNeighbor packets for a NEW distinct (egress_ifindex,
	// next_hop) refused because pending_neigh is at MAX_PENDING_NEIGH
	// distinct hops (distinct-hop neighbor exhaustion — the
	// scan/upstream-outage failure mode). Separate from
	// PendingNeighDuplicateDropsTotal (the key was already pending —
	// normal cold-start coalescing).
	PendingNeighCapacityDropsTotal uint64 `json:"pending_neigh_capacity_drops_total,omitempty"`
	// #5673: cumulative data-path neighbor learns refused because the shared
	// dynamic-neighbor map's target shard was at MAX_DYNAMIC_NEIGHBORS_PER_SHARD.
	// Source-address learning runs on RX before screen/policy admission, so a
	// rising value is the always-on signal that the aggregate cap is bounding a
	// spoofed-source pre-policy flood (CPU/memory DoS) rather than letting it
	// inflate the map.
	DynamicNeighborLearnCapDropsTotal uint64   `json:"dynamic_neighbor_learn_cap_drops_total,omitempty"`
	DynamicNeighborKeys               []string `json:"dynamic_neighbor_keys,omitempty"`
	// #10097: cumulative NDP Neighbor Advertisement learn refusals. These
	// counters are process-global in the Rust parser and are additive so an
	// older helper can omit them without rejecting the whole status payload.
	NDPNAFragRefusedTotal      uint64 `json:"ndp_na_frag_refused_total,omitempty"`
	NDPNABadSourceRefusedTotal uint64 `json:"ndp_na_bad_source_refused_total,omitempty"`
	// #1789: total failed USERSPACE_SESSIONS BPF-map publishes (per-binding
	// worker-poll sites summed with the shared no-binding sites: HA upsert,
	// session-glue worker publish, post-reconcile replay, activation/reverse
	// prewarm). A failed publish means the XDP shim never learns the session
	// key and takes the NO_SESSION degraded path (drop in STRICT mode), so a
	// rising value is the cause-side signal for rising shim no-session
	// fallbacks (session map at capacity, stale fd after reconcile). Surfaced
	// as xpf_userspace_session_publish_errors_total. Omitempty for wire
	// compat with older helpers.
	SessionPublishErrorsTotal uint64 `json:"session_publish_errors_total,omitempty"`
	// #4800 new-flow-install contention surface. These six counters plus
	// the depth high-water are what let a connection-rate run name the
	// saturated cross-worker synchronization point rather than infer one
	// from a flattened new-flows/sec curve.
	//
	// SharedSessionPublishesTotal is the publish-leg new-flow rate.
	// SharedSessionPublishLock{Acquisitions,Contended}Total are the
	// shared-map mutex pair scoped to publish_shared_session alone; their
	// ratio is the publish leg's blocked fraction.
	// SessionReplication{Upserts,Enqueued}Total give the replication call
	// rate and, as Enqueued/Upserts, the live-sibling multiplier: dead-worker
	// legs skipped by #12192 are excluded, so this can be below the configured
	// sibling count.
	// SessionReplicationLockContendedTotal is the blocked subset of those
	// enqueues (denominator: Enqueued).
	// SessionReplicationQueueDepthSum accumulates the per-call deepest
	// sibling-queue depth. Divided by SessionReplicationUpsertsTotal over
	// the same window it is the MEAN worst-sibling depth per replicated
	// flow — the differenceable backlog statistic, and the only one any
	// verdict may rest on.
	// SessionReplicationQueueDepthMax is a MONOTONIC PROCESS-LIFETIME
	// high-water gauge — never rate() it, and never difference it either:
	// it cannot fall, so a zero delta means "no backlog" OR "a backlog up
	// to the previous all-time high", and one spike leaves the absolute
	// value elevated for the life of the helper. It is operator context
	// only. Contention means producers collided on the queue mutex; depth
	// means the consuming worker is not draining as fast as producers
	// enqueue. Different failure modes, different fixes.
	//
	// The NAT-allocator leg of the same question is per pool and lives on
	// SourceNATPoolStatus.LiveLock*, not here. Omitempty for wire compat
	// with older helpers; JSON tags MUST match the Rust serde rename(...)
	// exactly (protocol/control.rs).
	SharedSessionPublishesTotal               uint64 `json:"shared_session_publishes_total,omitempty"`
	SharedNatAmbiguityKeys                    uint64 `json:"shared_nat_ambiguity_keys,omitempty"`
	SharedNatAmbiguitySaturated               uint64 `json:"shared_nat_ambiguity_saturated,omitempty"`
	SharedWireAmbiguityKeys                   uint64 `json:"shared_wire_ambiguity_keys,omitempty"`
	SharedWireAmbiguitySaturated              uint64 `json:"shared_wire_ambiguity_saturated,omitempty"`
	SharedWireFallbackScansTotal              uint64 `json:"shared_wire_fallback_scans_total,omitempty"`
	SharedSessionPublishLockAcquisitionsTotal uint64 `json:"shared_session_publish_lock_acquisitions_total,omitempty"`
	SharedSessionPublishLockContendedTotal    uint64 `json:"shared_session_publish_lock_contended_total,omitempty"`
	SessionReplicationUpsertsTotal            uint64 `json:"session_replication_upserts_total,omitempty"`
	SessionReplicationEnqueuedTotal           uint64 `json:"session_replication_enqueued_total,omitempty"`
	SessionReplicationLockContendedTotal      uint64 `json:"session_replication_lock_contended_total,omitempty"`
	SessionReplicationQueueDepthSum           uint64 `json:"session_replication_queue_depth_sum,omitempty"`
	SessionReplicationQueueDepthMax           uint64 `json:"session_replication_queue_depth_max,omitempty"`
	// #18520/#18529: the cross-worker TCP handshake relay's delivery-loss
	// counters and separate sibling-queue lock attempt/contended pair.
	// Omitempty for compatibility with older helpers.
	HandshakeRelayOutboxDropsTotal   uint64 `json:"handshake_relay_outbox_drops_total,omitempty"`
	HandshakeRelayRefusedTotal       uint64 `json:"handshake_relay_refused_total,omitempty"`
	HandshakeRelayLockAttemptsTotal  uint64 `json:"handshake_relay_lock_attempts_total,omitempty"`
	HandshakeRelayLockContendedTotal uint64 `json:"handshake_relay_lock_contended_total,omitempty"`
	// #9169: the FOURTH #4800 site. Every session delta -- Open as well as
	// Close -- allocates its wire sequence number and encodes its frame inside
	// the helper's process-global producer_seq_lock, because #3878 F-152
	// requires the allocation and the channel enqueue to be atomic together.
	// That makes it a cross-worker serialization point on the new-flow path,
	// and it was absent from docs/userspace-newflow-ceiling.md's three-site
	// model -- so a run that saturated here would have reported a plateau with
	// every named site cold and nothing to attribute it to. (Counterfactual:
	// that harness has not been run. The bound is static.)
	//
	// A pair, always read together: a contended count without its denominator
	// is not interpretable, and "never taken" is a different finding from
	// "taken but never blocked". The helper's I/O-thread replay-gap allocation
	// takes the same mutex and is deliberately excluded from the denominator
	// (not a producer, once per reconnect); its blocking effect still shows up
	// as producer contention.
	//
	// Omitempty for wire compat with older helpers; JSON tags MUST match the
	// Rust serde rename(...) exactly (protocol/status.rs).
	EventStreamProducerSeqLockAcquisitionsTotal uint64 `json:"event_stream_producer_seq_lock_acquisitions_total,omitempty"`
	EventStreamProducerSeqLockContendedTotal    uint64 `json:"event_stream_producer_seq_lock_contended_total,omitempty"`
	// SyncedImportCapDropsTotal counts peer-synced session imports rejected by
	// the coordinator's admission bound (#5674/#18687). Worker tables are full
	// replicas, and max_sessions is one per-table local-admission ceiling N,
	// not a worker-count multiple. Local rows use N shared-map entries; each
	// imported forward adds up to two (forward + synthesized reverse), giving
	// the aggregate bound N + 2N = 3N. The gate refuses projected shared-map
	// growth past this bound; a larger peer population can exceed it. Omitempty
	// for wire compat with older helpers.
	SyncedImportCapDropsTotal uint64 `json:"synced_import_cap_drops_total,omitempty"`
	// #1760 W3': shared-map NAT reverse-key displacement events — a
	// publish_shared_session insert into shared_nat_sessions displaced a
	// DIFFERENT forward session's entry at the same reverse key (two live
	// forward NAT sessions mapping onto one reply tuple — the #1758/#1760
	// latent 1:N collision). The shared map is the single choke point all
	// transit forward NAT sessions pass through, including
	// MissingNeighborSeed installs the per-worker
	// nat_reverse_key_collisions counter cannot see. Event count, not a
	// pair census. Surfaced as
	// xpf_userspace_session_nat_reverse_key_shared_displacements_total.
	// Omitempty for wire compat with older helpers.
	NatReverseKeySharedDisplacementsTotal uint64 `json:"nat_reverse_key_shared_displacements_total,omitempty"`
	// InterfaceSNATPATCollisionsTotal is #6751 PR 2/3: interface-mode SNAT
	// identity-mint conflicts that took the PAT probe. Interface SNAT used
	// to preserve the source port unconditionally, so two internal hosts
	// picking one port to one server produced BYTE-IDENTICAL reverse keys
	// and the replies for both went to whichever session installed first.
	// The mint now reserves the translated reverse identity and moves the
	// LATER collider's port. A nonzero value here is that shape actually
	// occurring. Surfaced as
	// xpf_userspace_interface_snat_pat_collisions_total. Omitempty for wire
	// compat with older helpers.
	InterfaceSNATPATCollisionsTotal uint64 `json:"interface_snat_pat_collisions_total,omitempty"`

	// NPTv6 translations and fail-closed untranslatable packet drops.
	Nptv6InboundTranslations  uint64 `json:"nptv6_inbound_translations,omitempty"`
	Nptv6OutboundTranslations uint64 `json:"nptv6_outbound_translations,omitempty"`
	Nptv6UntranslatableDrops  uint64 `json:"nptv6_untranslatable_drops,omitempty"`

	// NAT64FragCrossDomainMissesTotal is #7056 (#5798 required-fix #5):
	// fragment-association misses where a same-datagram entry existed under a
	// DIFFERENT ingress security domain. The fail-closed refusal is #6835's;
	// this is the observability half required-fix #5 asked for. Before it,
	// such a miss was indistinguishable from a reorder, a TTL straddle, a
	// shard eviction or a config-generation bump — all of which land on
	// nat64_frag_dropped. This is the only one of that group that describes
	// the TRAFFIC rather than cache pressure.
	NAT64FragCrossDomainMissesTotal uint64 `json:"nat64_frag_cross_domain_misses_total,omitempty"`

	// #13284 (D3-09): NAT64 aggregate-budget refusals, current installed
	// refused-prefix census, and deterministic NAPT64-to-PAT downgrades.
	NAT64OverBudgetTotal                uint64 `json:"nat64_over_budget_total,omitempty"`
	NAT64OverBudgetPrefixes             uint64 `json:"nat64_over_budget_prefixes,omitempty"`
	NAT64DeterministicV6DowngradesTotal uint64 `json:"nat64_deterministic_v6_downgrades_total,omitempty"`

	// IPv6AHFlowlessTotal is #10729 X2-F6: v6 chains declined to flowless
	// for sighting AH (classified as AH, not the inner protocol).
	IPv6AHFlowlessTotal uint64 `json:"ipv6_ah_flowless_total,omitempty"`

	// NAT64FragProtocolAliasMissesTotal is #7056's sibling leg: same ingress
	// domain, different upper-layer protocol — a TCP and a UDP datagram that
	// collided on (src, dst, ident) and were separated by the #5798 `protocol`
	// key field. Kept DISTINCT from the cross-domain counter because the two
	// are different operator stories; one total would answer neither.
	NAT64FragProtocolAliasMissesTotal uint64 `json:"nat64_frag_protocol_alias_misses_total,omitempty"`

	// FragMaxLifetimeEvictionsTotal is #9901 (F-010): fragment associations
	// reclaimed by the ABSOLUTE lifetime bound rather than the idle TTL —
	// one key consulted continuously for the whole maximum lifetime.
	// Surfaced as xpf_userspace_frag_max_lifetime_evictions_total.
	FragMaxLifetimeEvictionsTotal uint64 `json:"frag_max_lifetime_evictions_total,omitempty"`
	// FragQuotaRefusalsTotal is #16593: first-fragment installs refused at
	// the per-zone quota or a full shard (own-session recycles admitted).
	// Surfaced as xpf_userspace_frag_quota_refusals_total.
	FragQuotaRefusalsTotal uint64 `json:"frag_quota_refusals_total,omitempty"`
	// EgressMTUUnknownForwardTotal is #9901 (F-074): forwarded frames whose
	// egress-MTU decision ran with no known MTU and fail-opened to Forward.
	// Surfaced as xpf_userspace_egress_mtu_unknown_forward_total.
	EgressMTUUnknownForwardTotal uint64 `json:"egress_mtu_unknown_forward_total,omitempty"`
	// PTBUnbuildableTotal counts dropped oversized packets whose ICMP error
	// could not be constructed. Surfaced as xpf_userspace_ptb_unbuildable_total.
	PTBUnbuildableTotal uint64 `json:"ptb_unbuildable_total,omitempty"`
	// EmbeddedQuoteSubminimalRefusedTotal is #9901 (F-077): embedded ICMP
	// error quotes refused by the 8-byte quoted-L4 adequacy floor.
	// Surfaced as xpf_userspace_embedded_quote_subminimal_refused_total.
	EmbeddedQuoteSubminimalRefusedTotal uint64 `json:"embedded_quote_subminimal_refused_total,omitempty"`
	// EmbeddedErrorPerSessionSuppressedTotal is #9901 (F-077): matched
	// embedded ICMP errors suppressed by the per-session 64/64 GCRA.
	// Surfaced as xpf_userspace_embedded_error_per_session_suppressed_total.
	EmbeddedErrorPerSessionSuppressedTotal uint64 `json:"embedded_error_per_session_suppressed_total,omitempty"`
	// NATReverseAmbiguousTotal is #14374 (DR4-H2): reverse-NAT matches
	// refused as ambiguous on a shared egress.
	// Surfaced as xpf_userspace_nat_reverse_ambiguous_total.
	NATReverseAmbiguousTotal uint64 `json:"nat_reverse_ambiguous_total,omitempty"`
	// #18562: the helper's punt-seed directory (live #7770 seeds mirrored
	// node-wide for the cross-worker embedded-ICMP fallback). Rows is a gauge,
	// non-zero only during an RG split, and includes expired rows not yet
	// reclaimed (they no longer match); the two totals count publishes the
	// directory refused at a full shard or skipped on a contended shard lock —
	// each a punted flow whose cross-worker first error keeps the pre-#18562
	// verdict.
	PuntSeedDirectoryRows           uint64 `json:"punt_seed_directory_rows,omitempty"`
	PuntSeedDirectoryFullTotal      uint64 `json:"punt_seed_directory_full_total,omitempty"`
	PuntSeedDirectoryContendedTotal uint64 `json:"punt_seed_directory_contended_total,omitempty"`
	// InterfaceSNATIdentityExhaustionTotal is #6751 PR 2/3: interface-mode
	// SNAT admissions that failed CLOSED because no free translated
	// identity existed for their (egress address, remote endpoint) — every
	// port in 1024-65535 taken, a port-less protocol whose single identity
	// was owned, or a peer-synced import whose identity a local flow held.
	// Fail-closed is deliberate: admitting an unowned duplicate is the
	// misdelivery #6751 closes. Surfaced as
	// xpf_userspace_interface_snat_identity_exhaustion_total.
	InterfaceSNATIdentityExhaustionTotal uint64 `json:"interface_snat_identity_exhaustion_total,omitempty"`
	// InterfaceSNATSyncIdentityConflictDropsTotal is #6751 PR 2/3:
	// peer-synced interface-SNAT imports DROPPED because a different live
	// flow on this node already owns the translated identity the active
	// assigned. Fail-closed is the safer posture -- the standby never
	// holds a session it cannot own -- but it is an HA-FIDELITY loss, not
	// a data-path drop, so it is its own series: a non-zero value means
	// individual synced flows will not survive a failover onto this node.
	// Surfaced as
	// xpf_userspace_interface_snat_sync_identity_conflict_drops_total.
	InterfaceSNATSyncIdentityConflictDropsTotal uint64 `json:"interface_snat_sync_identity_conflict_drops_total,omitempty"`
	// InterfaceSNATRegistryCapExhaustionTotal is #6751 PR 2/3:
	// interface-mode SNAT admissions that failed CLOSED because the
	// identity registry could create no further state (the 256
	// retained-allocator cap with nothing reclaimable, or a per-address
	// tracked-flow cap). Read it apart from the identity counter: this one
	// says raise capacity, that one says one remote's identity space is
	// genuinely full. Surfaced as
	// xpf_userspace_interface_snat_registry_cap_exhaustion_total.
	InterfaceSNATRegistryCapExhaustionTotal uint64 `json:"interface_snat_registry_cap_exhaustion_total,omitempty"`
	// #1807: total worker-command-queue poison recoveries (a helper
	// thread panicked while holding a worker command mutex; the
	// committed queue was recovered and the poison cleared — uniform
	// policy in afxdp/worker_queue.rs, extends #1790). Nonzero means a
	// worker panic happened and the command queues kept flowing instead
	// of going permanently deaf. Surfaced as
	// xpf_userspace_worker_command_queue_poison_recoveries_total.
	// Omitempty-free on the Rust side (always serialized); plain decode
	// here defaults to 0 for older helpers.
	WorkerCommandQueuePoisonRecoveries uint64 `json:"worker_command_queue_poison_recoveries,omitempty"`
	// #6929: worker commands dropped because the target per-worker
	// command queue was already at MAX_PENDING_WORKER_COMMANDS (4096).
	// Distinct from the poison counter above on purpose: a poison
	// recovery loses nothing, a capacity drop discards a command.
	// Expected steady state is 0 — the consumer takes the whole deque
	// per poll and cannot be outrun — so a rising value means a worker
	// stopped draining (a contained #925 supervisor panic left the
	// record, and its producers, behind). Surfaced as
	// xpf_userspace_worker_command_queue_drops_total.
	WorkerCommandQueueDrops uint64 `json:"worker_command_queue_drops,omitempty"`
	// #8586: the DELETE-specific split of the aggregate above.
	// `Dropped - DropRepaired` is the unattributed remainder — a refused
	// cross-worker DeleteSynced whose owning worker could not be identified, so
	// nothing ran #8576's NAT teardown on its behalf.
	SessionDeleteReplicaDropped      uint64 `json:"session_delete_replica_dropped,omitempty"`
	SessionDeleteReplicaDropRepaired uint64 `json:"session_delete_replica_drop_repaired,omitempty"`
	// PeerDeleteRefusedLocalOwned is #9048: peer DeleteSynced commands the
	// helper REFUSED because the key named a LIVE LOCAL session this node is
	// actively forwarding for — the delete-side mirror of the install-side
	// clobber guard in upsert_synced_with_origin.
	//
	// Nonzero means the cluster is, or recently was, DUAL-PRIMARY for some
	// redundancy group. The delta emitter is gated on IsPrimaryForRGFn, so in
	// normal operation exactly one node emits deletes and the receiver's
	// entries at those keys carry a peer-synced origin — the guard is inert
	// and this stays flat at 0. It is the ONLY surface that reports the
	// refusal: the refusal itself is silent by design, because the condition
	// that produces it produces one per closing flow, so a log line would be
	// a storm exactly when the cluster is already in trouble. Decodes to 0
	// for an older helper that does not send the key.
	PeerDeleteRefusedLocalOwned uint64 `json:"peer_delete_refused_local_owned,omitempty"`
	// #19315/#20308: worker-side synced/re-earned NAT port reservation refusals.
	// Nonzero means a worker installed or re-earned a forward NAT session whose
	// translated port could not be reserved in the local allocator. Surfaced as
	// xpf_userspace_worker_synced_nat_reserve_refused_total.
	WorkerSyncedNATReserveRefused uint64 `json:"worker_synced_nat_reserve_refused,omitempty"`
	// #2402/#6641: shared-session mutex poison recoveries (a worker
	// thread panicked while holding a shared-session or owner-RG-index
	// mutex; the committed map was recovered and the poison cleared --
	// afxdp/shared_ops.rs, mirroring the #1807 worker-queue policy).
	// Nonzero means a worker panic happened and the HA session state
	// survived it instead of being silently emptied at failover (the
	// #2402 bug the recovery policy exists to prevent). Surfaced as
	// xpf_userspace_shared_session_poison_recoveries_total. Decodes to 0
	// for an older helper that does not send the key.
	SharedSessionPoisonRecoveries uint64 `json:"shared_session_poison_recoveries,omitempty"`
	// #19173: flow-cache hits the helper refused because the backing key
	// resolved another incarnation of its session row than the one the
	// cache entry was seeded from (a same-key replacement that changed a
	// forwarding input). The replaced subset of the per-binding
	// post_hit_session_dead_no_record eviction arm. Surfaced as
	// xpf_userspace_flow_cache_replaced_evictions_total. Decodes to 0 for an
	// older helper that does not send the key.
	FlowCacheReplacedEvictions uint64 `json:"flow_cache_replaced_evictions,omitempty"`
	// #19149: synced-session promotion attempts deferred because the
	// non-blocking tuple-gate install permit was refused (import/delete
	// lease, sibling install/publish permit, full gate shard, or map-wide
	// clear fence). The packet forwards on the synced hit, the row stays
	// promotable, and the next resolved owner hit retries. Surfaced as
	// xpf_userspace_synced_promotion_deferred_permit_total. Decodes to 0
	// for an older helper that does not send the key.
	SyncedPromotionDeferredPermit uint64 `json:"synced_promotion_deferred_permit,omitempty"`

	// #9900 F-092: TX completions reaped beyond outstanding_tx (kernel
	// over-delivery, including completions drained at gauge 0). Surfaced as
	// xpf_userspace_tx_completion_skew_total. Decodes to 0 for an older
	// helper that does not send the key.
	TxCompletionSkew uint64 `json:"tx_completion_skew,omitempty"`
	// #9900 F-092: reaped completion offsets dropped (not an aligned
	// in-region frame base). Surfaced as
	// xpf_userspace_tx_completion_invalid_total. Decodes to 0 for an older
	// helper that does not send the key.
	TxCompletionInvalid uint64 `json:"tx_completion_invalid,omitempty"`
	// #9900 F-092 (GPT-2): aligned in-region completions dropped for lack
	// of submit ownership (duplicate/stale). Surfaced as
	// xpf_userspace_tx_completion_duplicate_total. Decodes to 0 for an
	// older helper that does not send the key.
	TxCompletionDuplicate uint64 `json:"tx_completion_duplicate,omitempty"`
	// #9900 F-091/F-092: fill-ring offsets dropped (frame base outside the
	// owned region). Surfaced as xpf_userspace_fill_invalid_total. Decodes
	// to 0 for an older helper that does not send the key.
	FillInvalid uint64 `json:"fill_invalid,omitempty"`
	// #9900 F-093: worker commands shed to dead workers. Surfaced as
	// xpf_userspace_worker_command_queue_shed_total. Decodes to 0 for an
	// older helper that does not send the key.
	WorkerCommandQueueShed uint64 `json:"worker_command_queue_shed,omitempty"`
	// #9900 F-094 (m2): ServerState mutex poison recoveries (each one
	// quarantined the daemon for a supervisor restart). Surfaced as
	// xpf_userspace_server_state_poison_recoveries_total. Decodes to 0 for
	// an older helper that does not send the key.
	ServerStatePoisonRecoveries uint64 `json:"server_state_poison_recoveries,omitempty"`
	// #9900 F-094 (m2): request-handler panics contained per-connection
	// (each one quarantined + restarted). Surfaced as
	// xpf_userspace_server_handler_panics_total. Decodes to 0 for an older
	// helper that does not send the key.
	ServerHandlerPanics uint64 `json:"server_handler_panics,omitempty"`
	// #17123: reinject handler panics contained per-connection (each one
	// drops one connection; the loop keeps accepting). Surfaced as
	// xpf_userspace_reinject_handler_panics_total. Decodes to 0 for an older
	// helper that does not send the key.
	ReinjectHandlerPanics uint64 `json:"reinject_handler_panics,omitempty"`

	// SessionInstallStaleIgnored is xpf_userspace_session_install_stale_ignored_total
	// (#2170/#7398): stale-generation session INSTALLS refused by the helper's
	// in-memory SyncedSessionEntry guard. The authoritative guard is the Go
	// cluster apply layer; this is the helper-side back-stop, so nonzero means a
	// delayed peer install arrived after a newer generation was committed and the
	// helper declined to regress it. Decodes to 0 for a helper that predates
	// #7398, which reads the same as "never happened".
	SessionInstallStaleIgnored uint64 `json:"session_install_stale_ignored,omitempty"`

	// SessionDeleteStaleIgnored is xpf_userspace_session_delete_stale_ignored_total
	// (#2170/#7398): the DELETE half of the same guard. Nonzero means a delete
	// for a generation older than the committed entry was ignored rather than
	// being allowed to remove a session a newer generation installed.
	SessionDeleteStaleIgnored uint64 `json:"session_delete_stale_ignored,omitempty"`

	// PolicyBatchCount is xpf_userspace_policy_batch_count_total (#10512):
	// policy-delete micro-batches that reached a Finalizing gate lease.
	PolicyBatchCount uint64 `json:"policy_batch_count,omitempty"`

	// PolicyBatchHoldNs is xpf_userspace_policy_batch_hold_ns_total (#10512):
	// total gate-lease hold nanoseconds across counted batches. Average
	// hold = HoldNs / Count; ms-typical is the tree-consistent timing
	// position's empirical leg.
	PolicyBatchHoldNs uint64 `json:"policy_batch_hold_ns,omitempty"`

	// PolicyBatchHoldMaxNs is xpf_userspace_policy_batch_hold_max_ns
	// (#10512): max single gate-lease hold in nanoseconds (lifetime max).
	PolicyBatchHoldMaxNs uint64 `json:"policy_batch_hold_max_ns,omitempty"`

	// SyncedImportReserveRefused is xpf_userspace_synced_import_reserve_refused_total
	// (#6600/#7398): peer-synced imports refused because this node could not
	// reserve the translated NAT port the session names. Sustained growth means
	// the standby cannot hold the primary's translations, so those flows will not
	// survive a failover — which is why it is worth an operator's attention
	// BEFORE the failover rather than after.
	SyncedImportReserveRefused uint64 `json:"synced_import_reserve_refused,omitempty"`

	// SyncedImportMirrorRefused counts strict-mirror imports rejected because
	// the helper could not write the conntrack mirror (the bare
	// mirror-write-failed health failure).
	SyncedImportMirrorRefused uint64 `json:"synced_import_mirror_refused,omitempty"`

	// MirrorRestoreRepublished counts overwritten forward-mirror rows restored
	// by republishing their authoritative survivor.
	MirrorRestoreRepublished uint64 `json:"mirror_restore_republished,omitempty"`

	// MirrorRestoreDeleted counts overwritten forward-mirror rows deleted when
	// no previous authoritative survivor existed.
	MirrorRestoreDeleted uint64 `json:"mirror_restore_deleted,omitempty"`

	// MirrorRestoreFailed counts individual best-effort allocator or conntrack
	// mirror restoration actions that failed.
	MirrorRestoreFailed uint64 `json:"mirror_restore_failed,omitempty"`

	// SyncedImportUnknownRoutingDomain is
	// xpf_userspace_synced_import_unknown_routing_domain_total (#7160/#2387):
	// peer-synced imports refused because the helper runs routing instances and
	// the request named no ingress identity to resolve the session's routing
	// domain from. Importing under domain 0 would file the session in the
	// DEFAULT instance's identity space, where a reply that resolved its own
	// domain reaches it, so the helper refuses instead. Sustained growth on a
	// VRF cluster means those flows will NOT be taken over on failover; always
	// 0 on a single-instance node.
	SyncedImportUnknownRoutingDomain uint64 `json:"synced_import_unknown_routing_domain,omitempty"`

	// SyncedImportIncompleteKey is xpf_userspace_synced_import_incomplete_key_total
	// (#10720 F4): peer-synced imports refused because their key has an address
	// family mismatch, an unspecified address, or a zero TCP/UDP port. Such a
	// tuple cannot be reproduced by the packet path.
	SyncedImportIncompleteKey uint64 `json:"synced_import_incomplete_key,omitempty"`
	// SyncedImportZoneUnresolved is xpf_userspace_synced_import_zone_unresolved_total.
	// Decodes to 0 against a helper that predates #7209, which reads the same as
	// "never happened" — acceptable here because the metric is diagnostic rather
	// than a gate, and an old helper genuinely has no degraded imports to report.
	SyncedImportZoneUnresolved uint64 `json:"synced_import_zone_unresolved,omitempty"`

	// SyncedImportUnpublished is xpf_userspace_synced_import_unpublished_total:
	// peer-synced imports the helper's local-replace guard ADMITTED but could
	// not publish, because no kernel session map existed at the time.
	//
	// Nonzero is expected, not a fault. The map is absent on a standby taking
	// bulk sync before its first snapshot apply and between a worker teardown
	// and the next bring-up; every reconcile opens by capturing the whole
	// shared synced map and replays it once the new map is up, so those
	// imports are published shortly afterwards rather than lost.
	//
	// It exists as the instrument for #7209: taking sync_session off the
	// helper's snapshot-wide mutex opens a window in which such an import is
	// acked to Go as installed and then neither published nor replayed. Decodes
	// to 0 against a helper predating the field.
	SyncedImportUnpublished uint64 `json:"synced_import_unpublished,omitempty"`
	// #2315: GRE-decap frames dropped by the RFC 6040 §4.2 decap-side ECN
	// combine because the outer header carried a CE mark over an inner
	// packet that was Not-ECT (the illegal combination — a congested
	// router CE-marked a packet whose endpoints never negotiated ECN).
	// RFC 6040 mandates a drop here rather than silently clearing the
	// bogus CE. Surfaced as
	// xpf_userspace_gre_decap_ecn_illegal_drops_total. Omitempty for wire
	// compat with older helpers (defaults to 0).
	GreDecapEcnIllegalDropsTotal uint64 `json:"gre_decap_ecn_illegal_drops_total,omitempty"`
	// #2317: WireGuard-decap inner packets dropped by the SAME RFC 6040
	// §4.2 decap-side ECN combine, for the WG path. The WG decap site
	// captures the outer ECN out-of-band via recvmsg + IP_RECVTOS /
	// IPV6_RECVTCLASS (the kernel UDP socket strips the outer IP header
	// before userspace) and feeds it into the same combine. Surfaced as
	// xpf_userspace_wg_decap_ecn_illegal_drops_total. Omitempty for wire
	// compat with older helpers (defaults to 0).
	WgDecapEcnIllegalDropsTotal uint64 `json:"wg_decap_ecn_illegal_drops_total,omitempty"`
	// #2331: native-GRE encap frames dropped because the fully built outer
	// datagram (outer IP + GRE[+key] + inner) exceeded the resolved
	// transport/egress MTU. GRE copies inner IPv4 DF by default or clears it
	// when configured; this counts the local-MTU backstop independent of
	// outer DF. Surfaced as xpf_userspace_gre_encap_df_oversize_drops_total.
	// PTB signalling for this path landed in #2330 (TX dispatcher): when a
	// PTB is owed the pre-build decision emits it and skips the encap, so
	// the counter covers the residual oversized outer rejected by the
	// builder. Omitempty for wire compat with older helpers (defaults to 0).
	GreEncapDfOversizeDropsTotal uint64 `json:"gre_encap_df_oversize_drops_total,omitempty"`
	// #2782: native-GRE decap frames dropped because the GRE
	// Checksum-Present (C) bit was set but the GRE checksum failed to
	// verify (or the header was truncated past the 4-byte
	// Checksum+Reserved1 field). Per RFC 2784 §2.1 + RFC 2890 a
	// checksummed peer (e.g. a vSRX with GRE checksum enabled) is now
	// decapped after skipping+validating the checksum field instead of
	// being silently blackholed; only a frame the path corrupted is
	// dropped here. Surfaced as
	// xpf_userspace_gre_decap_checksum_invalid_drops_total. Omitempty for
	// wire compat with older helpers (defaults to 0).
	GreDecapChecksumInvalidDropsTotal uint64 `json:"gre_decap_checksum_invalid_drops_total,omitempty"`
	// #6842: native-GRE frames REFUSED for decap because the GRE version
	// field was non-zero while the outer tuple named a configured GRE
	// tunnel endpoint. RFC 2784/2890 GRE is version 0; RFC 2637 (PPTP)
	// enhanced GRE is version 1 and re-purposes the 32-bit Key as
	// "Payload Length (16) | Call ID (16)", plus an Acknowledgment-Number
	// field the RFC 2890 field order does not skip, so a version-blind
	// parse would promote attacker-chosen bytes as the inner packet. A
	// REFUSAL, not a drop: the frame continues on the ordinary
	// transit/host-inbound path, and ordinary TRANSIT PPTP is not counted.
	// Surfaced as
	// xpf_userspace_gre_decap_unsupported_version_refusals_total. Omitempty
	// for wire compat with older helpers (defaults to 0).
	GreDecapUnsupportedVersionRefusalsTotal uint64 `json:"gre_decap_unsupported_version_refusals_total,omitempty"`
	// #10865: native-GRE endpoints that refused decapsulation because the
	// GRE Protocol Type disagreed with the inner packet's IP version nibble.
	// This is a refusal, not a drop; ordinary transit GRE is not counted.
	// Surfaced as xpf_userspace_gre_decap_pt_nibble_mismatch_refusals_total.
	// Omitempty for wire compat with older helpers (defaults to 0).
	GreDecapPtNibbleMismatchRefusalsTotal uint64 `json:"gre_decap_pt_nibble_mismatch_refusals_total,omitempty"`
	// #14645: outer-fragmented native-GRE datagrams dropped by the bounded
	// reassembly pool. Omitempty for wire compat with older helpers.
	GreOuterFragDropsTotal uint64 `json:"gre_outer_frag_drops_total,omitempty"`
	// #15095: complete outer-fragmented GRE datagrams that reassembled
	// but whose decap then refused (index hit at buffer time, then key /
	// transport-domain / egress / host-inbound mismatch or a malformed
	// inner). The fragments were consumed by the pool, so this is a
	// counted drop; transit fragments never enter the pool and are not
	// counted. Surfaced as
	// xpf_userspace_gre_reassembled_decap_refusals_total. Omitempty for
	// wire compat with older helpers.
	GreReassembledDecapRefusalsTotal uint64 `json:"gre_reassembled_decap_refusals_total,omitempty"`
	// #15249: configured native-GRE endpoints that refused decapsulation
	// because the outer arrived on an interface that is not a live member
	// of the selected transport route row. Surfaced as
	// xpf_userspace_gre_decap_transport_egress_refusals_total. Omitempty
	// for wire compat with older helpers.
	GreDecapTransportEgressRefusalsTotal uint64 `json:"gre_decap_transport_egress_refusals_total,omitempty"`
	// #10695 (#9506 counter slice): D14 zone-gate refusals — IPsec-inner
	// frames refused before zone admission because no zone claimed the
	// ingress (unzoned), the STN/ifid resolution was unknown or ambiguous,
	// the generation was stale, or no generation was published. Each key is
	// byte-identical to its Rust static in protocol/status.rs. Surfaced as
	// xpf_userspace_zone_gate_unzoned_total,
	// xpf_userspace_zone_gate_ambiguous_total,
	// xpf_userspace_zone_gate_stale_total, and
	// xpf_userspace_zone_gate_no_generation_total. Omitempty for wire compat
	// with older helpers (defaults to 0).
	ZoneGateUnzonedTotal      uint64 `json:"zone_gate_unzoned_total,omitempty"`
	ZoneGateAmbiguousTotal    uint64 `json:"zone_gate_ambiguous_total,omitempty"`
	ZoneGateStaleTotal        uint64 `json:"zone_gate_stale_total,omitempty"`
	ZoneGateNoGenerationTotal uint64 `json:"zone_gate_no_generation_total,omitempty"`
	// #13289: #10597 cross-worker WireGuard uncovered-forward outcomes.
	// These additive counters default to zero with older helpers.
	WgUncoveredEnqueuedTotal         uint64 `json:"wg_uncovered_enqueued_total,omitempty"`
	WgUncoveredStaleTotal            uint64 `json:"wg_uncovered_stale_total,omitempty"`
	WgUncoveredMalformedTotal        uint64 `json:"wg_uncovered_malformed_total,omitempty"`
	WgUncoveredNonlocalTotal         uint64 `json:"wg_uncovered_nonlocal_total,omitempty"`
	WgUncoveredQueueFullTotal        uint64 `json:"wg_uncovered_queue_full_total,omitempty"`
	WgUncoveredQueueShedTotal        uint64 `json:"wg_uncovered_queue_shed_total,omitempty"`
	WgUncoveredQueueOrphanTotal      uint64 `json:"wg_uncovered_queue_orphan_total,omitempty"`
	WgUncoveredQueuePoisonRecoveries uint64 `json:"wg_uncovered_queue_poison_recoveries,omitempty"`
	// #17201: TupleGate mutex poison recoveries. Surfaced as
	// xpf_tuple_gate_poison_recoveries_total.
	TupleGatePoisonRecoveries uint64 `json:"tuple_gate_poison_recoveries,omitempty"`
	// #19153: packets the helper dropped because a shared-hit materialize
	// found a current shared row that differs from the resolve's capture
	// (judged before the install), or the captured incarnation gone. A
	// normal takeover is expected to leave it at 0. Surfaced as
	// xpf_userspace_materialize_divergence_drops_total.
	MaterializeDivergenceDrops uint64 `json:"materialize_divergence_drops,omitempty"`
	// #10695 (#9506 counter slice): D13/D11 logical-frame build failures
	// (including ECN-combine refusals), and D13 RFC 6040 §4.2 illegal
	// inner-ECN refusals. Surfaced as
	// xpf_userspace_ipsec_inner_parse_drops_total and
	// xpf_userspace_ipsec_inner_ecn_illegal_drops_total (the wire key
	// carries no _total suffix; Prometheus appends it, as with
	// worker_command_queue_drops). Omitempty for wire compat with older
	// helpers (defaults to 0).
	IpsecInnerParseDropsTotal uint64 `json:"ipsec_inner_parse_drops_total,omitempty"`
	IpsecInnerEcnIllegalDrops uint64 `json:"ipsec_inner_ecn_illegal_drops,omitempty"`
	// #17218: D19 no-route denials. Surfaced as
	// xpf_userspace_ipsec_inner_noroute_total.
	IpsecInnerNorouteTotal uint64 `json:"ipsec_inner_noroute_total,omitempty"`
	// #10695 (#9506 counter slice): D11 queue/slab/verdict/orphan
	// accounting — ingress-enqueue refusals (contended/closed/full/per-flow
	// cap), verdict-post refusals, slab exhaustion, worker-set retirements,
	// and post-mortem slot reclaims. Surfaced as
	// xpf_userspace_ipsec_inner_worker_queue_full_total,
	// xpf_userspace_ipsec_inner_verdict_queue_full_total,
	// xpf_userspace_ipsec_inner_slab_exhausted_total,
	// xpf_userspace_ipsec_inner_worker_retired_total, and
	// xpf_userspace_ipsec_inner_worker_orphan_reaped_total. Omitempty for
	// wire compat with older helpers (defaults to 0).
	IpsecInnerWorkerQueueFullTotal uint64 `json:"ipsec_inner_worker_queue_full_total,omitempty"`
	// #20733: Rust separates contended try_lock refusals (busy) from queue-depth
	// exhaustion (full) on the status wire since #15151. Decode busy alongside
	// full so contention-only intervals are visible rather than silently dropped.
	IpsecInnerWorkerQueueBusyTotal  uint64 `json:"ipsec_inner_worker_queue_busy_total,omitempty"`
	IpsecInnerVerdictQueueFullTotal uint64 `json:"ipsec_inner_verdict_queue_full_total,omitempty"`
	// Retired (#17295): production verdict `post` blocks on contention; kept on
	// the JSON status wire for rolling-upgrade skew compatibility (always 0, no
	// longer exported as a Prometheus series).
	IpsecInnerVerdictQueueContendedTotal uint64 `json:"ipsec_inner_verdict_queue_contended_total,omitempty"`
	IpsecInnerSlabExhaustedTotal         uint64 `json:"ipsec_inner_slab_exhausted_total,omitempty"`
	IpsecInnerWorkerRetiredTotal         uint64 `json:"ipsec_inner_worker_retired_total,omitempty"`
	IpsecInnerWorkerOrphanReapedTotal    uint64 `json:"ipsec_inner_worker_orphan_reaped_total,omitempty"`
	// Retired (#17298): unwired D11 provisional journal deleted; kept on the
	// JSON status wire for rolling-upgrade skew compatibility (always 0, no
	// longer exported as a Prometheus series).
	IpsecInnerOrphanProvisionalTotal uint64 `json:"ipsec_inner_orphan_provisional_total,omitempty"`
	// #9506 S9.5 permit join: leased adjudicated-TUN writes armed for
	// worker-adjudicated WouldPermit frames (the Rust half of the
	// permit-forward evidence; the Go half is the capture pipeline's
	// Written/Reinjected completions). Surfaced as
	// xpf_userspace_ipsec_inner_permit_forward_armed_total. Omitempty for
	// wire compat with older helpers (defaults to 0).
	IpsecInnerPermitForwardArmedTotal uint64 `json:"ipsec_inner_permit_forward_armed_total,omitempty"`
	// #2472: locally-generated ICMP Time Exceeded / PTB / `reject` error
	// replies dropped because the per-reason token bucket was empty. Each
	// reason has an independent global-per-reason bucket (Linux
	// icmp_msgs_per_sec model, default 1000/s + 1000 burst) so an
	// error-amplification / reflection flood (low-TTL stream, oversized-DF
	// flood, rejected-flow flood, or a routing loop) cannot drive unbounded
	// generated-error emission. Surfaced as
	// xpf_userspace_time_exceeded_rate_limited_total,
	// xpf_userspace_packet_too_big_rate_limited_total, and
	// xpf_userspace_reject_rate_limited_total. Omitempty for wire compat with
	// older helpers (defaults to 0).
	TimeExceededRateLimitedTotal  uint64 `json:"time_exceeded_rate_limited_total,omitempty"`
	PacketTooBigRateLimitedTotal  uint64 `json:"packet_too_big_rate_limited_total,omitempty"`
	LoopbackMtuExceededDropsTotal uint64 `json:"loopback_mtu_exceeded_drops_total,omitempty"`
	RejectRateLimitedTotal        uint64 `json:"reject_rate_limited_total,omitempty"`
	// #1769: on-demand neighbor-resolver telemetry. The resolver fires
	// when a MissingNeighbor negative-cache fast-fail nudges a wedged dst
	// (single-key RTM_GETNEIGH + epoch-guarded cache or probe-on-stale).
	// QueueDepth is a live gauge; the rest are monotonic counters. These
	// are the operator-visible signal for the #1769 stuck-state.
	NeighborResolverQueueDepth        uint64 `json:"neighbor_resolver_queue_depth,omitempty"`
	NeighborResolverEnqueueDropsTotal uint64 `json:"neighbor_resolver_enqueue_drops_total,omitempty"`
	NeighborResolverDisconnectedTotal uint64 `json:"neighbor_resolver_disconnected_total,omitempty"`
	NeighborResolverGetAttemptsTotal  uint64 `json:"neighbor_resolver_get_attempts_total,omitempty"`
	NeighborResolverGetResolvedTotal  uint64 `json:"neighbor_resolver_get_resolved_total,omitempty"`
	NeighborResolverProbeOnStaleTotal uint64 `json:"neighbor_resolver_probe_on_stale_total,omitempty"`
	NeighborResolverGetFailuresTotal  uint64 `json:"neighbor_resolver_get_failures_total,omitempty"`
	NeighborResolverEpochRejectsTotal uint64 `json:"neighbor_resolver_epoch_rejects_total,omitempty"`
	// #1772: neighbor/ARP resolution LATENCY telemetry. Complements the
	// #1769 count-only resolver telemetry above with TIMING so the
	// intermittent slow-new-connection symptom is visible. The bucket
	// slices are NON-cumulative per-bucket sample counts on a 16-bucket
	// pow2-ns ladder (bucket i upper bound 2^(16+i) ns; bucket 15 = +Inf;
	// the 3 s blackout class lands in bucket 15).
	NeighborPendingDwellBuckets      []uint64 `json:"neighbor_pending_dwell_buckets,omitempty"`
	NeighborPendingDwellSumNs        uint64   `json:"neighbor_pending_dwell_sum_ns,omitempty"`
	NeighborPendingDwellCount        uint64   `json:"neighbor_pending_dwell_count,omitempty"`
	NeighborResolverGetRttBuckets    []uint64 `json:"neighbor_resolver_get_rtt_buckets,omitempty"`
	NeighborResolverGetRttSumNs      uint64   `json:"neighbor_resolver_get_rtt_sum_ns,omitempty"`
	NeighborResolverGetRttCount      uint64   `json:"neighbor_resolver_get_rtt_count,omitempty"`
	NeighborPendingTimeoutDropsTotal uint64   `json:"neighbor_pending_timeout_drops_total,omitempty"`
	NeighborPendingMaxDepth          uint64   `json:"neighbor_pending_max_depth,omitempty"`
	// #1771 §2.6: per-key resolver + §2.5 ENOBUFS-re-dump telemetry.
	// GetBackoffAttempts is the subset of resolver GET attempts that were
	// backoff RETRIES (key re-admitted after the per-key rate-limit
	// window) — invariant N1 (§2.4): these keep firing while a key is
	// negatively cached. The Netlink* counters instrument the monitor
	// thread's lost-notification self-heal: ENOBUFS receives, throttled
	// upsert-only re-dumps issued, and entries actually (re)added by
	// re-dump replies. PendingKeys / NegNeighKeys are gauges summed over
	// the per-binding ~65ms debug-tick snapshots: distinct unresolved
	// next-hop keys buffered in pending_neigh, and keys held in the
	// negative caches (lazy-TTL upper bound). All decode to 0 for older
	// helpers (keys absent).
	NeighborResolverGetBackoffAttemptsTotal uint64 `json:"neighbor_resolver_get_backoff_attempts_total,omitempty"`
	NeighborNetlinkEnobufsTotal             uint64 `json:"neighbor_netlink_enobufs_total,omitempty"`
	NeighborNetlinkRedumpsTotal             uint64 `json:"neighbor_netlink_redumps_total,omitempty"`
	NeighborNetlinkRedumpUpsertsTotal       uint64 `json:"neighbor_netlink_redump_upserts_total,omitempty"`
	NeighborProbeBudgetDropsTotal           uint64 `json:"neighbor_probe_budget_drops_total,omitempty"`
	NeighborPendingKeys                     uint64 `json:"neighbor_pending_keys,omitempty"`
	NegNeighKeys                            uint64 `json:"neg_neigh_keys,omitempty"`
	// #10516: XFRM-SA snapshot gate telemetry. These additive counters
	// decode to zero for helpers predating the SA gate.
	IpsecSAMissDroppedPacketsTotal    uint64 `json:"ipsec_sa_miss_dropped_packets_total,omitempty"`
	IpsecSAMissNoSATotal              uint64 `json:"ipsec_sa_miss_no_sa_total,omitempty"`
	IpsecSAMissTruncatedTotal         uint64 `json:"ipsec_sa_miss_truncated_total,omitempty"`
	IpsecSAMissMalformedIKETotal      uint64 `json:"ipsec_sa_miss_malformed_ike_total,omitempty"`
	IpsecSAMissKeepaliveTotal         uint64 `json:"ipsec_sa_miss_keepalive_total,omitempty"`
	IpsecSASnapshotStaleDenyTotal     uint64 `json:"ipsec_sa_snapshot_stale_deny_total,omitempty"`
	IpsecSAInsertsTotal               uint64 `json:"ipsec_sa_inserts_total,omitempty"`
	IpsecSARemovesTotal               uint64 `json:"ipsec_sa_removes_total,omitempty"`
	IpsecSAExpiryRemovesTotal         uint64 `json:"ipsec_sa_expiry_removes_total,omitempty"`
	IpsecSAEvictionsTotal             uint64 `json:"ipsec_sa_evictions_total,omitempty"`
	IpsecSAMultiSourceCollisionsTotal uint64 `json:"ipsec_sa_multi_source_collisions_total,omitempty"`
	IpsecSANetlinkEnobufsTotal        uint64 `json:"ipsec_sa_netlink_enobufs_total,omitempty"`
	IpsecSANetlinkRedumpsTotal        uint64 `json:"ipsec_sa_netlink_redumps_total,omitempty"`
	IpsecSANetlinkRedumpUpsertsTotal  uint64 `json:"ipsec_sa_netlink_redump_upserts_total,omitempty"`
	// #13290: IKE exchange admission table pressure and occupancy.
	IkeExchangeEvictionsTotal uint64 `json:"ike_exchange_evictions_total,omitempty"`
	IkeExchangeEntries        uint64 `json:"ike_exchange_entries,omitempty"`
	// WgTunnels carries the #1865 per-WG-tunnel telemetry rows. Keyed
	// by tunnel NAME (Tunnel) — TunnelEndpointID is informational only
	// (#1873: positional ids renumber across commits). Absent/empty for
	// non-WG deployments and for older helpers (key omitted on the
	// Rust side when no tunnel is configured).
	WgTunnels []WgTunnelStatus `json:"wg_tunnels,omitempty"`
	// #3773 (M13): fabric-link skip diagnostics. FabricLinkSkippedMalformed
	// counts fabric links dropped during a forwarding build/refresh for a
	// MALFORMED value (invalid parent ifindex, unparseable peer address, or a
	// non-empty local/peer MAC that failed to parse) — a config/environment
	// fault the operator must fix. FabricLinkUnresolvedPeer counts links
	// dropped because a peer/local MAC was UNRESOLVED (an empty MAC field
	// awaiting neighbor/interface resolution — the expected late-resolution
	// SyncFabricState transient). Distinct counters so a benign unresolved
	// peer is not conflated with a genuine misconfiguration. Both surfaced as
	// xpf_userspace_fabric_link_skipped_malformed_total and
	// xpf_userspace_fabric_link_unresolved_peer_total. Omitempty for wire
	// compat with older helpers (default 0).
	FabricLinkSkippedMalformedTotal uint64 `json:"fabric_link_skipped_malformed_total,omitempty"`
	FabricLinkUnresolvedPeerTotal   uint64 `json:"fabric_link_unresolved_peer_total,omitempty"`
	// #11061: current count of zones whose fabric stamps cannot select one
	// routing domain in the helper's published forwarding snapshot.
	AmbiguousFabricZoneCount uint64 `json:"ambiguous_fabric_zone_count,omitempty"`
	// #18603: the helper's own writes to the helper-only `userspace_ctrl_gen`
	// map at its worker-visible RuntimeView publish, and any map write errors.
	// Diagnostic only; Go never writes `userspace_ctrl_gen`.
	CtrlStampAdvancesTotal uint64 `json:"ctrl_stamp_advances_total,omitempty"`
	CtrlStampErrorsTotal   uint64 `json:"ctrl_stamp_errors_total,omitempty"`
	// #9654: whether the learned-route import is capped in the forwarding state
	// the helper's live workers serve NOW. A pointer because absence must read
	// as UNKNOWN. The helper omits the key when no worker is live. A helper that
	// predates the field never sends it, yet still enforces capped forwarding.
	// A plain bool would report both as "not capped".
	LearnedRouteImportCapped *bool             `json:"learned_route_import_capped,omitempty"`
	L2Stats                  *L2StatsStatus    `json:"l2_stats,omitempty"`
	VxlanStats               *VxlanStatsStatus `json:"vxlan_stats,omitempty"`
	// #13280: operational, HA, and reservation counters serialized by Rust's
	// ProcessStatus. Keep the names identical to their serde wire keys; absent
	// values from older helpers naturally decode to zero.
	CosNoOwnerBindingDropsTotal        uint64              `json:"cos_no_owner_binding_drops_total,omitempty"`
	IoUringWriteRefusedTotal           uint64              `json:"io_uring_write_refused_total,omitempty"`
	IoUringWriteRefusedBytesTotal      uint64              `json:"io_uring_write_refused_bytes_total,omitempty"`
	RouteChangeUnrejudgedSessionsTotal uint64              `json:"route_change_unrejudged_sessions_total,omitempty"`
	OwnerRGFilingsDeclinedTotal        uint64              `json:"owner_rg_filings_declined_total,omitempty"`
	HATransitionDemoteDropped          uint64              `json:"ha_transition_demote_dropped,omitempty"`
	HATransitionRefreshDropped         uint64              `json:"ha_transition_refresh_dropped,omitempty"`
	HATransitionVacateDropped          uint64              `json:"ha_transition_vacate_dropped,omitempty"`
	HATransitionDemoteStaleSkipped     uint64              `json:"ha_transition_demote_stale_skipped,omitempty"`
	HATransitionRefreshStaleSkipped    uint64              `json:"ha_transition_refresh_stale_skipped,omitempty"`
	SessionDeleteRefusedIdentity       uint64              `json:"session_delete_refused_identity,omitempty"`
	SessionDeleteDroppedReleased       uint64              `json:"session_delete_dropped_released,omitempty"`
	TunnelPurgeReservationsReleased    uint64              `json:"tunnel_purge_reservations_released,omitempty"`
	TunnelPurgeDeleteRefused           uint64              `json:"tunnel_purge_delete_refused,omitempty"`
	SyncedReverseRederived             uint64              `json:"synced_reverse_rederived,omitempty"`
	S5Reinject                         *S5ReinjectStatus   `json:"s5_reinject,omitempty"`
	MPLS                               *MplsStatusSnapshot `json:"mpls,omitempty"`
}

type S5ReinjectStatus struct {
	RunID               string                 `json:"run_id"`
	Generation          uint64                 `json:"generation"`
	PermitEpoch         uint64                 `json:"permit_epoch"`
	PermitState         string                 `json:"permit_state"`
	LiveDescriptors     uint64                 `json:"live_descriptors"`
	OldestUnackedMS     uint64                 `json:"oldest_unacked_ms"`
	CompletedWritten    uint64                 `json:"completed_written"`
	Reinjected          uint64                 `json:"reinjected"`
	CompletedStale      uint64                 `json:"completed_stale"`
	CompletedCancelled  uint64                 `json:"completed_cancelled"`
	CompletedRefused    uint64                 `json:"completed_refused"`
	CompletedPermitted  uint64                 `json:"completed_permitted"`
	CompletedFenced     uint64                 `json:"completed_fenced"`
	CompletedDenied     uint64                 `json:"completed_denied"`
	CompletedUncertain  uint64                 `json:"completed_uncertain"`
	AdjudicatedAdmitted uint64                 `json:"adjudicated_admitted"`
	AdjudicatedRefused  uint64                 `json:"adjudicated_refused"`
	DelegatedAdmitted   uint64                 `json:"delegated_admitted"`
	DelegatedRefused    uint64                 `json:"delegated_refused"`
	PurgedQueued        uint64                 `json:"purged_queued"`
	PurgedUnacked       uint64                 `json:"purged_unacked"`
	EpochRejects        uint64                 `json:"epoch_rejects"`
	DryRunAdmitted      uint64                 `json:"dry_run_admitted"`
	DryRunRefused       uint64                 `json:"dry_run_refused"`
	NonDryRunRefused    uint64                 `json:"non_dry_run_refused"`
	Provenance          []S5ReinjectProvenance `json:"provenance,omitempty"`
	DeliveredAvailable  bool                   `json:"delivered_available"`
	Delivered           uint64                 `json:"delivered"`
}

type S5ReinjectProvenance struct {
	RequestID    uint64 `json:"request_id"`
	PermitEpoch  uint64 `json:"permit_epoch"`
	QueueEpoch   uint64 `json:"queue_epoch"`
	QueueNumber  uint16 `json:"queue_number"`
	Family       uint8  `json:"family"`
	Hook         uint8  `json:"hook"`
	OwnedIfindex uint32 `json:"owned_ifindex"`
	Owner        string `json:"owner"`
	STN          string `json:"stn"`
	Outcome      string `json:"outcome"`
	BytesWritten uint32 `json:"bytes_written"`
	// Rust serde emits Vec<u8> as a JSON number array. Go's special []byte
	// decoder expects base64 strings, so preserve the wire array with uint16.
	FrameDigest []uint16 `json:"frame_digest,omitempty"`
	Reason      uint8    `json:"reason"`
}

// MarshalJSON intentionally uses a value receiver so both ProcessStatus values
// and *ProcessStatus pointers emit the temporary legacy alias during the
// rolling-upgrade window.
func (s ProcessStatus) MarshalJSON() ([]byte, error) {
	type processStatusAlias ProcessStatus
	aux := struct {
		*processStatusAlias
		LegacyFallbackCounters map[string]uint64 `json:"fallback_counters,omitempty"`
	}{
		processStatusAlias: (*processStatusAlias)(&s),
	}
	if len(s.DegradedPathCounters) > 0 {
		// encoding/json never mutates input maps, so sharing the map keeps the
		// legacy alias byte-for-byte consistent with the primary field.
		aux.LegacyFallbackCounters = s.DegradedPathCounters
	}
	return json.Marshal(aux)
}

func (s *ProcessStatus) UnmarshalJSON(data []byte) error {
	type processStatusAlias ProcessStatus
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var aux processStatusAlias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*s = ProcessStatus(aux)
	if _, ok := raw["degraded_path_counters"]; ok {
		return nil
	}
	if legacyRaw, ok := raw["fallback_counters"]; ok {
		var legacy map[string]uint64
		if err := json.Unmarshal(legacyRaw, &legacy); err != nil {
			return err
		}
		s.DegradedPathCounters = legacy
	}
	return nil
}

// #869: WorkerRuntimeStatus mirrors the Rust WorkerRuntimeStatus;
// each entry is one AF_XDP worker thread's cumulative runtime counters,
// refreshed on the worker's ~1s publish cadence.  All fields omit when
// zero so older daemons parse correctly.
type WorkerRuntimeStatus struct {
	WorkerID    uint32 `json:"worker_id,omitempty"`
	TID         uint64 `json:"tid,omitempty"`
	RXPollEpoch uint64 `json:"rx_poll_epoch,omitempty"`
	WallNS      uint64 `json:"wall_ns,omitempty"`
	ActiveNS    uint64 `json:"active_ns,omitempty"`
	IdleSpinNS  uint64 `json:"idle_spin_ns,omitempty"`
	IdleBlockNS uint64 `json:"idle_block_ns,omitempty"`
	ThreadCPUNS uint64 `json:"thread_cpu_ns,omitempty"`
	WorkLoops   uint64 `json:"work_loops,omitempty"`
	IdleLoops   uint64 `json:"idle_loops,omitempty"`
	// SessionVolumeHighWater (#7919) is the monotonic high-water of per-session
	// volume (fwd+rev packets) this worker has seen in ITS OWN session table on
	// the conntrack-mirror refresh walk.
	//
	// A POINTER on purpose. Every worker holds a copy of every session, but only
	// the worker whose packets land accounts for one, so "which workers' tables
	// ever hold volume" is the axis that separates accounting from mirroring.
	// An OLD helper omits the key entirely, and an absent answer must read as
	// UNKNOWN rather than as a measured zero — a missing answer decoded as 0
	// would manufacture exactly the evidence this field exists to gather. nil
	// means "this helper does not report it"; a non-nil 0 cannot occur, because
	// the helper skips the key while the value is 0 (both cases mean "no
	// positive evidence of volume", and neither is a measurement).
	SessionVolumeHighWater *uint64 `json:"session_volume_high_water,omitempty"`
	// #1240: cumulative v8 per-worker queue-lease acquire calls and
	// granted bytes. Scrape with rate() and compare against per-worker
	// TX throughput to diagnose token-acquisition imbalance.
	CoSQueueLeaseAcquireV8Calls        uint64 `json:"cos_queue_lease_acquire_v8_calls,omitempty"`
	CoSQueueLeaseAcquireV8GrantedBytes uint64 `json:"cos_queue_lease_acquire_v8_granted_bytes,omitempty"`
	// #1782 Step-1 (plan §5.2 mechanism (i)): cumulative CoS timer-wheel
	// ticks advanced by advance_cos_timer_wheel across this worker's
	// bindings, plus the largest single-call advance ever observed (a
	// monotonic high-water mark). One cold drain catching up a
	// multi-minute per-worker idle lag appears as a single
	// multi-million-tick max sample. omitempty for mixed-version
	// back-compat with pre-Step-1 helpers.
	CoSWheelTicksAdvancedTotal uint64 `json:"cos_wheel_ticks_advanced_total,omitempty"`
	CoSWheelTicksAdvancedMax   uint64 `json:"cos_wheel_ticks_advanced_max,omitempty"`
	// #1782 Step-1 (plan §5.2 mechanism (ii)): per-cause v8 queue-lease
	// under-grant attribution, counted at the CoS exact-guarantee
	// selector sites when the post-top-up queue tokens still cannot
	// cover the head frame. A v8-attributed subset of the per-queue
	// drain_park_queue_tokens counter. Surfaced as the single
	// xpf_userspace_worker_cos_queue_lease_undergrant_total family with
	// a cause label.
	CoSQueueLeaseUndergrantSeqlockGiveUp  uint64 `json:"cos_queue_lease_undergrant_seqlock_give_up,omitempty"`
	CoSQueueLeaseUndergrantCapZero        uint64 `json:"cos_queue_lease_undergrant_cap_zero,omitempty"`
	CoSQueueLeaseUndergrantEpochRotated   uint64 `json:"cos_queue_lease_undergrant_epoch_rotated,omitempty"`
	CoSQueueLeaseUndergrantShareExhausted uint64 `json:"cos_queue_lease_undergrant_share_exhausted,omitempty"`
	CoSQueueLeaseUndergrantClassCap       uint64 `json:"cos_queue_lease_undergrant_class_cap,omitempty"`
	CoSQueueLeaseUndergrantOutstandingCap uint64 `json:"cos_queue_lease_undergrant_outstanding_cap,omitempty"`
	SessionTableEntries                   uint64 `json:"session_table_entries,omitempty"`
	MaxSessions                           uint64 `json:"max_sessions,omitempty"`
	SessionGCScanned                      uint64 `json:"session_gc_scanned,omitempty"`
	SessionGCDroppedGone                  uint64 `json:"session_gc_dropped_gone,omitempty"`
	SessionGCDroppedStale                 uint64 `json:"session_gc_dropped_stale,omitempty"`
	SessionGCReBucketed                   uint64 `json:"session_gc_re_bucketed,omitempty"`
	SessionGCHeldStandby                  uint64 `json:"session_gc_held_standby,omitempty"`
	SessionGCReapedStaleSynced            uint64 `json:"session_gc_reaped_stale_synced,omitempty"`
	SessionGCHealedOnPromote              uint64 `json:"session_gc_healed_on_promote,omitempty"`
	SessionGCAgedOwnerRGZeroActiveNode    uint64 `json:"session_gc_aged_owner_rg_zero_active_node,omitempty"`
	SessionGCKeptAliveByCompanion         uint64 `json:"session_gc_kept_alive_by_companion,omitempty"`
	SessionGCExpired                      uint64 `json:"session_gc_expired,omitempty"`
	// #1760: cumulative NAT reverse-key displacement events on this
	// worker's SessionTable nat_reverse_index (#1758). omitempty for
	// mixed-version back-compat.
	NatReverseKeyCollisions uint64 `json:"nat_reverse_key_collisions,omitempty"`
	// NatReverseKeyCollisionsDistinctSrc is the DIFFERENT-SOURCE subset of the
	// counter above (#6751). The aggregate cannot separate the cross-session
	// leak from one host reusing an ephemeral port, and only the former is what
	// PAT-on-collision would fix.
	NatReverseKeyCollisionsDistinctSrc uint64 `json:"nat_reverse_key_collisions_distinct_src,omitempty"`
	// #7919: by-key session-lookup misses on this worker's table, split by
	// cause. The dataplane has published these on the wire since the #7919
	// instrumentation landed; nothing on this side decoded them, so a counter
	// added FOR live diagnosis was readable only from Rust unit tests.
	//
	// PER-WORKER on purpose, and they must not be summed into a single
	// process-wide number. The measured symptom is not uniform -- on the
	// reporting box one of three concurrent flows accounted correctly while
	// the other two froze -- and a total cannot separate "one worker is
	// missing everything" from "every worker misses occasionally". Those are
	// different bugs with different fixes, and the split is the whole reason
	// the counters exist.
	//
	// Causes: NoHandle = the key is not in the index at all; StaleHandle = a
	// handle resolved but pointed outside the slab; KeyMismatch = a handle
	// resolved to a LIVE record whose stored key differs from the one asked
	// for. omitempty for mixed-version back-compat.
	SessionLookupMissNoHandle    uint64 `json:"session_lookup_miss_no_handle,omitempty"`
	SessionLookupMissStaleHandle uint64 `json:"session_lookup_miss_stale_handle,omitempty"`
	SessionLookupMissKeyMismatch uint64 `json:"session_lookup_miss_key_mismatch,omitempty"`
	// #1861: per-worker install-refusal trio (see the ProcessStatus
	// aggregate fields for semantics). omitempty for back-compat.
	SessionCreateDrops             uint64 `json:"session_create_drops,omitempty"`
	SessionInstallAdmissionRefused uint64 `json:"session_install_admission_refused,omitempty"`
	SessionInstallPartial          uint64 `json:"session_install_partial,omitempty"`
	PptpUnassociatedPackets        uint64 `json:"pptp_unassociated_packets,omitempty"`
	PptpExpiredIdle                uint64 `json:"pptp_expired_idle,omitempty"`
	PptpHandleCollisions           uint64 `json:"pptp_handle_collisions,omitempty"`
	PptpAllocatorCollisions        uint64 `json:"pptp_allocator_collisions,omitempty"`
	// #4800: cumulative locally-learned transit forward-flow installs on
	// this worker — its share of the SNAT-allocate / publish_shared_session
	// / replicate_session_upsert path. Divided by the run window this is
	// the worker's new-flows/sec; compared ACROSS workers it separates a
	// genuine cross-worker lock bound from one saturated RX queue.
	// omitempty for mixed-version back-compat.
	NewFlowInstalls uint64 `json:"new_flow_installs,omitempty"`
	// #18714: per-phase worker poll-tick timing diagnostics (cumulative ns,
	// monotonic single-tick high-water max ns per phase, and >= 1 ms slow-tick
	// count). omitempty for mixed-version back-compat.
	TickPrePollNS     uint64 `json:"tick_pre_poll_ns,omitempty"`
	TickPollNS        uint64 `json:"tick_poll_ns,omitempty"`
	TickPostPollNS    uint64 `json:"tick_post_poll_ns,omitempty"`
	TickPrePollMaxNS  uint64 `json:"tick_pre_poll_max_ns,omitempty"`
	TickPollMaxNS     uint64 `json:"tick_poll_max_ns,omitempty"`
	TickPostPollMaxNS uint64 `json:"tick_post_poll_max_ns,omitempty"`
	TickSlow1msTotal  uint64 `json:"tick_slow_1ms_total,omitempty"`
	// #925 Phase 1+2 (catch+report+observe): Dead == true means the
	// worker_loop panicked and the supervisor caught it. Set-only
	// today — cleared only by daemon restart. Phase 2 surfaces this
	// on Prometheus as `xpf_userspace_worker_dead` (this PR). A
	// hypothetical Phase 3 (respawn, deferred indefinitely) would
	// clear this by replacing WorkerRuntimeAtomics on relaunch.
	// PanicMessage holds the rendered payload for operator diagnosis.
	Dead         bool   `json:"dead,omitempty"`
	PanicMessage string `json:"panic_message,omitempty"`
	// Rolling last-window delta for CPU/wall/active counters. Under
	// the normal ~1 Hz worker publish cadence the rotated window is
	// ~60-61s wide (one publish-tick of overshoot past the 60s
	// threshold); a stalled publisher can widen it further. WindowNS
	// carries the exact measured width so consumers should always
	// divide by it rather than assuming a fixed denominator. All
	// zero until ~60s after worker start.
	ThreadCPUNS60s uint64 `json:"thread_cpu_ns_60s,omitempty"`
	WallNS60s      uint64 `json:"wall_ns_60s,omitempty"`
	ActiveNS60s    uint64 `json:"active_ns_60s,omitempty"`
	WindowNS       uint64 `json:"window_ns,omitempty"`

	// === #1635 cold-path histogram surface (sparse v3) ===
	//
	// Mirrors the Rust WorkerRuntimeStatus cold_path_* fields. All
	// slice fields use omitempty so an empty histogram (older Rust
	// daemon, or a worker with no samples this window) omits the field
	// from the wire; the Go emitter skips on empty. Per
	// feedback_wire_protocol_both_sides.
	//
	// #1635 replaces the v1 dense [16-slot] arrays with a SPARSE
	// active-slot encoding: parallel arrays, one entry per active
	// (from_zone, to_zone) pair. ColdPathLayoutVersion selects the
	// emission path (0/absent = no data / pre-#1635; 3 = sparse).
	//
	// Aggregated PER WORKER: when a worker owns multiple bindings, the
	// published values reflect the cross-binding merge performed at the
	// publish tick (sum for histogram data, OR for builder_collision).
	ColdPathLayoutVersion uint32 `json:"cold_path_layout_version,omitempty"`
	// Legacy v1 dense fields, retained READ-ONLY so a new Go collector
	// still emits correct v1 metrics when paired with a pre-#1635 Rust
	// daemon (plan §3.2 row "v1 Rust / v3 Go"). Current daemons leave
	// these empty. Per feedback_wire_protocol_both_sides.
	ColdPathHist      [][]uint64 `json:"cold_path_hist,omitempty"`
	ColdPathSumNS     []uint64   `json:"cold_path_sum_ns,omitempty"`
	ColdPathSamples   []uint64   `json:"cold_path_samples,omitempty"`
	ColdPathFirstKey  []uint64   `json:"cold_path_first_key,omitempty"`
	ColdPathAliasSeen []bool     `json:"cold_path_alias_seen,omitempty"`
	// Parallel sparse arrays (index i describes one active zone-pair).
	ColdPathActiveSlotIDs          []uint32   `json:"cold_path_active_slot_ids,omitempty"`
	ColdPathActiveZoneFrom         []uint32   `json:"cold_path_active_zone_from,omitempty"`
	ColdPathActiveZoneTo           []uint32   `json:"cold_path_active_zone_to,omitempty"`
	ColdPathActiveSamples          []uint64   `json:"cold_path_active_samples,omitempty"`
	ColdPathActiveSumNS            []uint64   `json:"cold_path_active_sum_ns,omitempty"`
	ColdPathActiveBuckets          [][]uint64 `json:"cold_path_active_buckets,omitempty"`
	ColdPathActiveBuilderCollision []bool     `json:"cold_path_active_builder_collision,omitempty"`
	// True if a configured zone-pair could not be assigned a slot —
	// either the 255-slot capacity was exhausted OR the pair references
	// a zone-id outside the 0..=64 direct-table range.
	ColdPathOverflowActive        bool   `json:"cold_path_overflow_active,omitempty"`
	ColdPathSamplePhase           uint64 `json:"cold_path_sample_phase,omitempty"`
	ColdPathWrapperUnderflowCount uint64 `json:"cold_path_wrapper_underflow_count,omitempty"`
	ColdPathNSPerTSCQ32           uint64 `json:"cold_path_ns_per_tsc_q32,omitempty"`
	ColdPathWrapperNSBaseline     uint64 `json:"cold_path_wrapper_ns_baseline,omitempty"`
	// "tsc" / "clock_gettime" / "" (Unset). Harness gates Table
	// publication on == "tsc" for every worker.
	ColdPathClockSource string `json:"cold_path_clock_source,omitempty"`
	// #1621 plan v2: monotonic count of snapshot() calls at the
	// coordinator status path that exhausted their retry budget.
	// Surfaced as xpf_userspace_worker_cold_path_snapshot_failed_total.
	ColdPathSnapshotFailed uint64 `json:"cold_path_snapshot_failed,omitempty"`
}

type SlowPathStatus struct {
	Active bool `json:"active"`
	// Degraded (#2471): the slow-path worker is active but the live TUN MTU is
	// below the configured data-interface MTU because the MTU-programming ioctl
	// failed. Jumbo reinjection is refused (see MTUDroppedPackets); a bare
	// Active without this would mislead an operator into thinking the slow path
	// is healthy while jumbo frames silently drop.
	Degraded bool `json:"degraded,omitempty"`
	// LiveMTU (#2471): the MTU the live TUN device is actually programmed with.
	// Equals the desired MTU on success; falls back to 1500 when programming
	// failed. Frames longer than this are refused at enqueue.
	LiveMTU            int32  `json:"live_mtu,omitempty"`
	DeviceName         string `json:"device_name,omitempty"`
	Mode               string `json:"mode,omitempty"`
	LastError          string `json:"last_error,omitempty"`
	QueuedPackets      uint64 `json:"queued_packets,omitempty"`
	InjectedPackets    uint64 `json:"injected_packets,omitempty"`
	InjectedBytes      uint64 `json:"injected_bytes,omitempty"`
	DroppedPackets     uint64 `json:"dropped_packets,omitempty"`
	DroppedBytes       uint64 `json:"dropped_bytes,omitempty"`
	RateLimitedPackets uint64 `json:"rate_limited_packets,omitempty"`
	QueueFullPackets   uint64 `json:"queue_full_packets,omitempty"`
	WriteErrors        uint64 `json:"write_errors,omitempty"`
	// MTUDroppedPackets (#2471): frames refused at enqueue because they exceed
	// the live TUN MTU. Non-zero while Degraded is the operator-visible proof
	// that jumbo reinjection is being dropped by the firewall, not the kernel.
	MTUDroppedPackets uint64 `json:"mtu_dropped_packets,omitempty"`
}

type PacketResolution struct {
	Disposition    string `json:"disposition"`
	LocalIfindex   int    `json:"local_ifindex,omitempty"`
	EgressIfindex  int    `json:"egress_ifindex,omitempty"`
	IngressIfindex int    `json:"ingress_ifindex,omitempty"`
	NextHop        string `json:"next_hop,omitempty"`
	NeighborMAC    string `json:"neighbor_mac,omitempty"`
	SrcIP          string `json:"src_ip,omitempty"`
	DstIP          string `json:"dst_ip,omitempty"`
	SrcPort        uint16 `json:"src_port,omitempty"`
	DstPort        uint16 `json:"dst_port,omitempty"`
	FromZone       string `json:"from_zone,omitempty"`
	ToZone         string `json:"to_zone,omitempty"`
}

type FlowTupleStatus struct {
	AddrFamily uint8  `json:"addr_family,omitempty"`
	Protocol   uint8  `json:"protocol,omitempty"`
	SrcIP      string `json:"src_ip,omitempty"`
	DstIP      string `json:"dst_ip,omitempty"`
	SrcPort    uint16 `json:"src_port,omitempty"`
	DstPort    uint16 `json:"dst_port,omitempty"`
}

type FlowWorkerStatus struct {
	Slot                uint32          `json:"slot,omitempty"`
	QueueID             uint32          `json:"queue_id,omitempty"`
	WorkerID            uint32          `json:"worker_id,omitempty"`
	Interface           string          `json:"interface,omitempty"`
	Ifindex             int             `json:"ifindex,omitempty"`
	IngressIfindex      int             `json:"ingress_ifindex,omitempty"`
	EgressIfindex       int             `json:"egress_ifindex,omitempty"`
	TxIfindex           int             `json:"tx_ifindex,omitempty"`
	SessionKey          FlowTupleStatus `json:"session_key,omitempty"`
	ForwardWireKey      FlowTupleStatus `json:"forward_wire_key,omitempty"`
	ReverseCanonicalKey FlowTupleStatus `json:"reverse_canonical_key,omitempty"`
	CoSQueueID          *uint8          `json:"cos_queue_id,omitempty"`
	DSCPRewrite         *uint8          `json:"dscp_rewrite,omitempty"`
	AgeEpochs           uint16          `json:"age_epochs,omitempty"`
	ObservedBytes       uint64          `json:"observed_bytes,omitempty"`
}

type ExceptionStatus struct {
	Timestamp        time.Time `json:"timestamp"`
	Slot             uint32    `json:"slot"`
	QueueID          uint32    `json:"queue_id"`
	WorkerID         uint32    `json:"worker_id"`
	Interface        string    `json:"interface,omitempty"`
	Ifindex          int       `json:"ifindex,omitempty"`
	IngressIfindex   int       `json:"ingress_ifindex,omitempty"`
	Reason           string    `json:"reason"`
	PacketLength     uint32    `json:"packet_length,omitempty"`
	AddrFamily       uint8     `json:"addr_family,omitempty"`
	Protocol         uint8     `json:"protocol,omitempty"`
	ConfigGeneration uint64    `json:"config_generation,omitempty"`
	FIBGeneration    uint32    `json:"fib_generation,omitempty"`
	SrcIP            string    `json:"src_ip,omitempty"`
	DstIP            string    `json:"dst_ip,omitempty"`
	SrcPort          uint16    `json:"src_port,omitempty"`
	DstPort          uint16    `json:"dst_port,omitempty"`
	FromZone         string    `json:"from_zone,omitempty"`
	ToZone           string    `json:"to_zone,omitempty"`
	RuleName         string    `json:"rule_name,omitempty"`
	PoolName         string    `json:"pool_name,omitempty"`
}

// #7919: the per-session counter QUERY — a READ-ONLY diagnostic that reports
// what EACH worker's own session table holds for one 5-tuple.
//
// WHY IT EXISTS. `show security flow session` reports a session's volume from
// the shared BPF conntrack mirror. When a row reads Pkts: 0 for a flow that is
// demonstrably moving traffic, two explanations survive and need opposite
// fixes: the owning worker's table holds the volume and the mirror lost it, or
// no worker's table holds it and the mirror is faithfully reporting nothing
// that was ever accounted. Nothing else can separate them — the shared session
// table carries no counters, and the per-worker high-water is monotonic over
// the process lifetime, so a large value on a worker whose current flow reads 0
// may be residue from an earlier flow that worker owned.
type SessionCounterQuery struct {
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	SrcPort  uint16 `json:"src_port"`
	DstPort  uint16 `json:"dst_port"`
	Protocol uint8  `json:"protocol"`
}

// SessionCounterRow is one worker's reply. Three states are distinct and none
// may be collapsed: Answered=false (it did not reply before the deadline — not
// an answer), Answered && !Found (it replied: it does not hold this session),
// and Answered && Found (it holds it; Counters are what its copy says).
type SessionCounterRow struct {
	WorkerID   uint32 `json:"worker_id"`
	Answered   bool   `json:"answered"`
	Found      bool   `json:"found"`
	Replica    bool   `json:"replica"`
	FwdPackets uint64 `json:"fwd_packets"`
	FwdBytes   uint64 `json:"fwd_bytes"`
	RevPackets uint64 `json:"rev_packets"`
	RevBytes   uint64 `json:"rev_bytes"`
}
