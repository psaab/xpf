package api

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"

	"github.com/psaab/xpf/pkg/sysservices"
)

// xpfCollector implements prometheus.Collector, reading BPF maps on each scrape.
type xpfCollector struct {
	deps collectorDeps
	mu   sync.Mutex

	// #4162: short-TTL, singleflight-coalesced cache for the seven scalar
	// session-aggregate gauges (active/established/ipv4/ipv6/snat/dnat +
	// scrape_ok). collectSessionGauges walks the shared v4+v6 conntrack BPF
	// hash maps (up to ~10M forward+reverse entries, 2 syscalls/entry each
	// taking a bucket lock) concurrently with the helper's conntrack-publish
	// path. Without this cache every /metrics scrape re-ran that O(sessions)
	// walk, so an unauthenticated (non-loopback web-management bind) or
	// tight-loop scraper could amplify the scan without bound. The export is
	// only seven scalar aggregates (no per-session cardinality), so the O(N)
	// walk yields O(1) output and is fully cacheable without losing a label.
	// A scrape inside sessionGaugeTTL serves the cached snapshot (O(1)); the
	// first scrape after it does exactly one refresh walk; sessionGaugeSF
	// coalesces concurrent stale-scrapes onto a single in-flight walk so N
	// parallel scrapes never fan out to N walks. The zero value is usable, so
	// literal-constructed test collectors get the default TTL and a working
	// cache. sessionGaugeTTLOverride is 0 in production (=> the default const);
	// tests set it to drive TTL boundaries deterministically.
	sessionGaugeMu          sync.Mutex
	sessionGaugeSF          singleflight.Group
	sessionGaugeSnap        sessionGaugeSnapshot
	sessionGaugeComputedAt  time.Time
	sessionGaugeValid       bool
	sessionGaugeTTLOverride time.Duration

	userspaceHATakeoverReady            *prometheus.Desc
	userspaceHATakeoverBlocker          *prometheus.Desc
	clusterRGMemberShimDebt             *prometheus.Desc
	clusterGARPBurstSendErrorsTotal     *prometheus.Desc
	userspaceSessionSocketRequestsTotal *prometheus.Desc
	userspaceSessionSocketErrorsTotal   *prometheus.Desc
	userspaceSessionSocketTimeoutsTotal *prometheus.Desc
	userspaceSyncedImportRefusalsTotal  *prometheus.Desc
	// Global counters
	packetsTotal          *prometheus.Desc
	dropsTotal            *prometheus.Desc
	unknownVLANDropsTotal *prometheus.Desc
	dstMACDropsTotal      *prometheus.Desc
	sessionsCreatedTotal  *prometheus.Desc
	sessionsClosedTotal   *prometheus.Desc
	screenDropsTotal      *prometheus.Desc
	// #3343: per-screen-reason drop counter, labeled by reason. The aggregate
	// xpf_screen_drops_total above cannot answer "which screen fired?"; this
	// labeled series can, now that the userspace bridge populates the per-reason
	// GlobalCtrScreen* counters.
	screenDropsByReasonTotal               *prometheus.Desc
	userspaceScreenSubstitutedDefaultDrops *prometheus.Desc
	userspaceScreenSYNFloodDstDrops        *prometheus.Desc
	userspaceScreenSYNFloodSrcDrops        *prometheus.Desc
	userspaceScreenSYNFloodAlarmEvents     *prometheus.Desc
	userspaceScreenAlarmWithoutDropEvents  *prometheus.Desc
	userspaceScreenProfileWarns            *prometheus.Desc
	userspaceScreenTrackerPressureEvents   *prometheus.Desc
	// #5806: unresolved screen-profile references (see the descriptor).
	screenUnresolvedProfileZones *prometheus.Desc
	screenInertProfileZones      *prometheus.Desc
	policyDeniesTotal            *prometheus.Desc
	natAllocFailsTotal           *prometheus.Desc
	nat64XlateTotal              *prometheus.Desc
	hostInboundDeny              *prometheus.Desc
	hostInboundKernelDenies      *prometheus.Desc
	hostInboundJunosHostDenies   *prometheus.Desc
	hostInboundICMPNDAccept      *prometheus.Desc
	hostInboundAddresslessZones  *prometheus.Desc
	hostInboundAddresslessIface  *prometheus.Desc
	hostInboundAmbiguousAddrs    *prometheus.Desc
	vrfOverlapPBRAdmitted        *prometheus.Desc
	riMemberDeviceConflicts      *prometheus.Desc
	lo0CounterHits               *prometheus.Desc
	lo0ImplicitDiscardHits       *prometheus.Desc
	pbrRulesInstalled            *prometheus.Desc
	pbrRulesDesired              *prometheus.Desc
	pbrRulesApplied              *prometheus.Desc
	pbrRulesMismatched           *prometheus.Desc
	pbrDegradedTerms             *prometheus.Desc
	tcEgressPacketsTotal         *prometheus.Desc
	syncookieTotal               *prometheus.Desc
	flowCacheTotal               *prometheus.Desc

	// #3345/#3408: monotonic count of counter reads that failed during a
	// scrape, across the global, per-zone, per-policy, and per-filter dataplane
	// collectors AND the kernel-nftables host-inbound collector (#3361). A
	// failed read SKIPS emitting that counter's sample (so a degraded counter
	// bridge does NOT report a misleading 0); this metric is the scrape-error
	// signal an operator alerts on. Persisted on the collector so it accumulates
	// across scrapes like a real counter. #3462/#5045: the SAMPLE is emitted via
	// a `defer c.emitCounterReadErrors(ch)` established at the TOP of Collect, so
	// it runs at function exit — after all collectors that can bump it — on
	// EVERY return path (the unloaded-dataplane early return AND normal
	// completion). A failure this scrape is reflected this scrape, and the
	// omit-plus-error contract is never violated by an early return.
	counterReadErrorsTotal *prometheus.Desc
	counterReadErrors      atomic.Uint64

	// #8312: per-limiter cumulative admission refusals. The Desc is declared
	// here and emitted from metrics_admission_refusals_8312.go; the value comes
	// from the diagcmd limiters themselves, so there is no counter state on the
	// collector to keep in step.
	admissionRefusalsTotal *prometheus.Desc
	authzDenialsTotal      *prometheus.Desc
	// #16081: REST connection-count bound refusals + current occupancy.
	// Declared here, emitted from metrics_rest_conn_16081.go; the values
	// live on the Server's gate, so there is no counter state on the
	// collector to keep in step.
	restConnRefusalsTotal *prometheus.Desc
	restConnActive        *prometheus.Desc
	// #16478: fabric gRPC connection-count bound refusals + occupancy.
	// Declared here, emitted from metrics_fabric_conn_16478.go; the values
	// live on the grpcapi Server's gate (read via the daemon-wired hook),
	// so there is no counter state on the collector to keep in step.
	fabricConnRefusalsTotal *prometheus.Desc
	fabricConnActive        *prometheus.Desc
	// #19584: GeoIP database age, record counts, and refresh status.
	geoIPDBAgeSeconds                *prometheus.Desc
	geoIPRecordsTotal                *prometheus.Desc
	geoIPLastRefreshTimestampSeconds *prometheus.Desc
	geoIPLastRefreshSuccess          *prometheus.Desc

	// #9019: work the dataplane DECLINED to do. Both counters existed with no
	// reader; see metrics_dataplane_silent_skips_9019.go.
	napiProbeTargetSkipsTotal   *prometheus.Desc
	bindingWedgeGiveupsTotal    *prometheus.Desc
	statusPollDecodeErrorsTotal *prometheus.Desc
	// #18685: helper liveness, per runtime Manager (metrics_helper_liveness_18685.go).
	helperAnswerAgeSeconds                 *prometheus.Desc
	helperStatusAgeSeconds                 *prometheus.Desc
	helperStatusStale                      *prometheus.Desc
	helperElectionNotReady                 *prometheus.Desc
	helperWedgeKillsTotal                  *prometheus.Desc
	learnedRouteCapHitsTotal               *prometheus.Desc
	nextTableDynamicCarveoutCapHitsTotal   *prometheus.Desc
	learnedRouteCapGroupShedsTotal         *prometheus.Desc
	learnedRouteCapGroupShedsByFamilyTotal *prometheus.Desc
	// #9654: capped NOW, from helper status; emitted only when known.
	learnedRouteImportCapped *prometheus.Desc

	// #9040: dataplane drops taken on a degraded path, by reason. Sparse and
	// status-dependent; see metrics_degraded_path_9040.go.
	degradedPathTotal                    *prometheus.Desc
	managementTLSCertificateInvalidTotal *prometheus.Desc
	dataplaneObsoleteRegistryAccesses    *prometheus.Desc
	dataplaneXDPDetachDebtInterfaces     *prometheus.Desc
	dataplaneHostDivergenceMutations     *prometheus.Desc
	dataplaneArmUncoveredSurfaces        *prometheus.Desc
	dataplaneArmTotalSurfaces            *prometheus.Desc
	dataplaneXDPAttachModeSurfaces       *prometheus.Desc
	snmpRequestsShedTotal                *prometheus.Desc
	snmpSourceBucketEvictionsTotal       *prometheus.Desc
	snmpTrackedSources                   *prometheus.Desc

	// Interface counters
	ifacePacketsTotal *prometheus.Desc
	ifaceBytesTotal   *prometheus.Desc
	ifaceHWDropsTotal *prometheus.Desc
	// #3464: monotonic count of per-interface counter reads that failed during
	// a scrape. A failed read SKIPS that interface's xpf_interface_* samples
	// (so a degraded counter bridge does NOT report a misleading 0); this
	// metric is the scrape-error signal for interface counters. Kept SEPARATE
	// from counterReadErrorsTotal because interface counters are intentionally
	// out of the #3345 security-counter contract (README "Out of scope"), so
	// an operator can alert on a degraded interface-counter bridge without
	// conflating it with security-counter health. The SAMPLE is emitted last in
	// Collect (emitInterfaceCounterReadErrors), after collectInterfaceCounters,
	// so a failure this scrape is reflected this scrape.
	interfaceCounterReadErrorsTotal *prometheus.Desc
	interfaceCounterReadErrors      atomic.Uint64

	// Zone counters (#3651, restored after the #3643 HIDE). Sourced from the
	// Go-side SPARSE zone-counter offset map, never a dense array indexed by
	// zone id — see initZoneDescriptors for why that distinction is the whole
	// point. zoneCountersUnpopulatedZones is the explicit "not yet known"
	// signal that lets the per-zone samples be OMITTED rather than published
	// as an authoritative 0.
	zonePacketsTotal             *prometheus.Desc
	zoneBytesTotal               *prometheus.Desc
	zoneCountersUnpopulatedZones *prometheus.Desc
	// #6845: 0/1 — 1 while the helper's per-zone hot-path slot table has
	// OVERFLOWED, so some configured zones are not being counted at all.
	// Emitted only when a helper status was actually read, so its ABSENCE means
	// "no helper to ask" rather than "no overflow" — see the descriptor.
	zoneCountersOverflowActive *prometheus.Desc
	// #13293: userspace per-zone screen flood counters and the helper's
	// separate flood-counter slot overflow sentinel.
	zoneFloodDropsTotal        *prometheus.Desc
	floodCounterOverflowActive *prometheus.Desc

	// Policy counters. policyCountersUnpublishedRules is the policy analogue of
	// zoneCountersUnpopulatedZones: the explicit "no counter published for this
	// rule" signal that lets the per-rule sample be OMITTED rather than
	// published as an authoritative 0 -- and, critically, WITHOUT bumping
	// counterReadErrors, because unpublished is not a failure (#7016).
	policyHitsTotal                *prometheus.Desc
	policyCountersUnpublishedRules *prometheus.Desc

	// Filter counters
	filterHitsTotal *prometheus.Desc
	// Userspace three-color policer counters.
	threeColorPolicerPacketsTotal *prometheus.Desc
	threeColorPolicerBytesTotal   *prometheus.Desc
	threeColorPolicerDropsTotal   *prometheus.Desc
	threeColorPolicerDropBytes    *prometheus.Desc

	// Session gauges (from GC)
	sessionsActive      *prometheus.Desc
	sessionsEstablished *prometheus.Desc
	sessionsIPv4        *prometheus.Desc
	sessionsIPv6        *prometheus.Desc
	sessionsSNAT        *prometheus.Desc
	sessionsDNAT        *prometheus.Desc
	sessionScrapeOK     *prometheus.Desc

	// NAT pool utilization
	natPoolUsedPorts                                *prometheus.Desc
	natPoolTotalPorts                               *prometheus.Desc
	natPoolDeterministicInfo                        *prometheus.Desc
	natPoolDetBlocksTotal                           *prometheus.Desc
	natPoolDetBlocksAllocated                       *prometheus.Desc
	userspaceSNATPoolLiveFlows                      *prometheus.Desc
	userspaceSNATPoolMaxTrackedFlows                *prometheus.Desc
	userspaceSNATPoolUsedPorts                      *prometheus.Desc
	userspaceSNATPoolPersistentLeases               *prometheus.Desc
	userspaceSNATPoolAllocationsTotal               *prometheus.Desc
	userspaceSNATPoolReusesTotal                    *prometheus.Desc
	userspaceSNATPoolPersistentAdmittedTotal        *prometheus.Desc
	userspaceSNATPoolPersistentDeclinedTotal        *prometheus.Desc
	userspaceSNATPoolExhaustionsTotal               *prometheus.Desc
	userspaceSNATPoolIdleLeaseImportCapacityTotal   *prometheus.Desc
	userspaceSNATPoolFlowShardLockAcquisitionsTotal *prometheus.Desc
	userspaceSNATPoolFlowShardLockContendedTotal    *prometheus.Desc
	userspaceSNATPoolLiveWriteLockAcquisitionsTotal *prometheus.Desc
	userspaceSNATPoolLiveWriteLockContendedTotal    *prometheus.Desc
	userspaceSNATPoolLiveLockAcquisitionsTotal      *prometheus.Desc
	userspaceSNATPoolLiveLockContendedTotal         *prometheus.Desc
	userspaceSNATPoolRecycleScanPopsTotal           *prometheus.Desc
	userspaceSNATPoolRecycleScanWalksTotal          *prometheus.Desc
	// #16547: the #7717 overlap detector's scans/addresses pair. Two
	// series, deliberately: scans==0 means the detector never ran
	// (unknown), distinct from a ran-and-clean 0 addresses.
	ifaceSNATOverlapScansTotal  *prometheus.Desc
	ifaceSNATOverlapAddresses   *prometheus.Desc
	ifaceSNATOverlapQuarantined *prometheus.Desc

	// RFC 6887 PCP server metrics (#19582)
	natPCPRequestsTotal    *prometheus.Desc
	natPCPResponsesTotal   *prometheus.Desc
	natPCPDropsTotal       *prometheus.Desc
	natPCPLeaseEventsTotal *prometheus.Desc
	natPCPActiveLeases     *prometheus.Desc
	natPCPEpochSeconds     *prometheus.Desc

	// #19581: CGNAT PBA, per-subscriber quota, hairpin, and attribution log metrics
	userspaceSNATPoolPBAActiveBlocks          *prometheus.Desc
	userspaceSNATPoolPBAQuarantinedBlocks     *prometheus.Desc
	userspaceSNATPoolPBASubscribers           *prometheus.Desc
	userspaceSNATPoolPBABlockAllocsTotal      *prometheus.Desc
	userspaceSNATPoolPBABlockFreesTotal       *prometheus.Desc
	userspaceSNATPoolPBAGridExhaustionsTotal  *prometheus.Desc
	userspaceSNATPoolSubscriberQuotaHitsTotal *prometheus.Desc
	userspaceSNATPoolHairpinHitsTotal         *prometheus.Desc
	userspaceSNATPoolNATLogEventsEmittedTotal *prometheus.Desc
	userspaceSNATPoolNATLogEventsDroppedTotal *prometheus.Desc

	// #19581: RFC 8158 CGNAT attribution exporter stats (daemon-side sink metrics)
	natAttributionEventsDroppedTotal    *prometheus.Desc
	natAttributionIPFIXPacketsSentTotal *prometheus.Desc
	natAttributionSyslogSentTotal       *prometheus.Desc
	natAttributionSendFailuresTotal     *prometheus.Desc

	// DHCP lease gauge
	dhcpLeasesActive *prometheus.Desc

	// DHCP dynamic-DNS metrics (#1387 inc-2)
	dhcpDDNSUpsertsTotal       *prometheus.Desc
	dhcpDDNSDeletesTotal       *prometheus.Desc
	dhcpDDNSReconcileRunsTotal *prometheus.Desc
	dhcpDDNSSkippedTotal       *prometheus.Desc
	dhcpDDNSOwnedRecords       *prometheus.Desc
	dhcpDDNSPTRPending         *prometheus.Desc
	dhcpDDNSDegraded           *prometheus.Desc
	dhcpDDNSUnsignedActive     *prometheus.Desc
	dhcpDDNSLastReconcileTs    *prometheus.Desc
	dhcpDDNSLastReconcileN     *prometheus.Desc

	// Surface A (router/interface-address) DDNS metrics (#2691 P2).
	surfaceADDNSUpsertsTotal   *prometheus.Desc
	surfaceADDNSDeletesTotal   *prometheus.Desc
	surfaceADDNSSkippedTotal   *prometheus.Desc
	surfaceADDNSScopes         *prometheus.Desc
	surfaceADDNSOrphaned       *prometheus.Desc
	surfaceADDNSObserveFailing *prometheus.Desc
	surfaceADDNSDegraded       *prometheus.Desc
	surfaceADDNSUnsignedActive *prometheus.Desc

	// System metrics
	sysCPUUser   *prometheus.Desc
	sysCPUSystem *prometheus.Desc
	sysMemTotal  *prometheus.Desc
	sysMemAvail  *prometheus.Desc
	daemonUptime *prometheus.Desc
	daemonMemRSS *prometheus.Desc

	// #4707 / #19505: bounded-window /proc/stat aggregate-cpu sampling state.
	// The pre-#4707 collector divided cumulative-since-boot busy ticks by
	// cumulative total ticks (a lifetime average that barely moved as uptime
	// grew). #4707 switched to inter-scrape deltas, and #19505 decouples that
	// state from closely spaced multi-scraper bursts (HA Prometheus pairs or
	// ad-hoc curl /metrics): cpuMu serializes /proc/stat capture with state
	// updates so concurrent scrapes never reorder reads, cpuSamplePrev only
	// advances once a monotonic minimum tick window (cpuUtilMinTicksPerCPU*cpus)
	// has elapsed, and sub-window scrapes reuse the cached percentages without
	// stealing cpuSamplePrev or emitting omitted/spiked gauges. A serialized
	// backward counter reset rebaselines cpuSamplePrev and omits one scrape so
	// recovery happens on the next window rather than wedging stale values.
	// cpuSampleValid is false until the first scrape stores a baseline.
	cpuMu          sync.Mutex
	cpuSamplePrev  cpuSample
	cpuSampleValid bool
	cpuSampleAt    time.Time
	cpuUserPct     float64
	cpuSystemPct   float64
	cpuPctValid    bool

	// #19579: BMP receiver and intent-based weighted forwarding groups.
	bmpConnected                  *prometheus.Desc
	bmpMessagesTotal              *prometheus.Desc
	bmpRoutesTotal                *prometheus.Desc
	bmpParseErrorsTotal           *prometheus.Desc
	bmpRejectedTotal              *prometheus.Desc
	bmpIdleDropsTotal             *prometheus.Desc
	bmpPeerUp                     *prometheus.Desc
	forwardingGroupDecisionsTotal *prometheus.Desc
	forwardingGroupFallbacksTotal *prometheus.Desc
	forwardingGroupDropsTotal     *prometheus.Desc
	forwardingMemberPacketsTotal  *prometheus.Desc
	forwardingMemberBytesTotal    *prometheus.Desc
	forwardingMemberSharePct      *prometheus.Desc
	forwardingRedecidedTotal      *prometheus.Desc
	forwardingAppResteeredTotal   *prometheus.Desc

	// #1780: per-phase age of the Go periodic neighbor-maintenance loop.
	neighborPeriodicAge *prometheus.Desc
	frrReloadDegraded   *prometheus.Desc
	// #7640: gauge — NAT rules the tolerant path admitted despite the strict
	// terminal-action cardinality gate. Non-zero means the node is running a
	// rule a commit would have refused, on a path with no commit response to
	// report it.
	natRulesLenientTerminalAction *prometheus.Desc
	// #6807: gauge — how many route-maps the last rendered FRR managed
	// section replaced with the bounded explicit deny because their
	// expansion would overflow FRR's sequence ceiling. Non-zero is an
	// ongoing route withdrawal on every neighbor carrying one.
	frrRouteMapsQuarantined         *prometheus.Desc
	frrPolicyChainsNarrowed         *prometheus.Desc
	frrPolicyChainsNarrowedDenySafe *prometheus.Desc
	frrPolicyChainsNarrowedShape    *prometheus.Desc
	// #4899: 0/1 gauge — 1 while the last DHCP-lease-change IPsec rebind
	// failed and swanctl local_addrs are still bound to a stale lease
	// address (the retry loop has not yet reconverged).
	ipsecRebindPending *prometheus.Desc
	// #11530: 0/1 gauge — 1 while a link-triggered snapshot refresh or its
	// FIB-generation invalidation failed and the daemon's worker is retrying.
	interfaceLinkSnapshotPending *prometheus.Desc

	// #6802: 0/1 gauge — 1 while a host-inbound kernel-conntrack revocation
	// has FAILED and not yet been re-driven. While set, direct-kernel
	// connections to a service the operator has REMOVED may still be riding
	// the host-inbound chain's leading `ct state established,related accept`,
	// i.e. the failure is fail-OPEN. hostInboundConntrackRevocationFailures is
	// the monotonic count of those failures.
	hostInboundConntrackRevocationPending  *prometheus.Desc
	hostInboundConntrackRevocationFailures *prometheus.Desc
	hostInboundTCPlooseDisabled            *prometheus.Desc
	hostInboundTCPloosePostureFailures     *prometheus.Desc
	snmpTrapsEnqueued                      *prometheus.Desc
	snmpTrapsSent                          *prometheus.Desc
	snmpTrapsDropped                       *prometheus.Desc

	// #6800: the xpf-managed service configuration files (rsyslog drop-ins,
	// chrony sources/threshold) converge on disk and then gate a RUNTIME reload
	// on "did the on-disk set change". A reload that FAILS after the file
	// converged used to be erased by that gate, so the daemon kept serving the
	// previous ruleset with nothing to see. Labelled by `service` because the
	// legs fail independently and drive different commands.
	managedServiceReloadPending  *prometheus.Desc
	managedServiceReloadFailures *prometheus.Desc
	// #11806: current-config remote archive debt is a control-plane obligation
	// and stays observable with the dataplane unloaded.
	remoteArchivePendingSites *prometheus.Desc
	remoteArchiveFailures     *prometheus.Desc

	// #7615: the remaining debt-driven retry owners. Each is 1 while its loop
	// owes a repair, so a node re-driving a failing recovery stops looking
	// identical to a healthy one.
	raDeadSenderPending      *prometheus.Desc
	proxyARPUnresolved       *prometheus.Desc
	fabricOverlayMissing     *prometheus.Desc
	managementListenerDown   *prometheus.Desc
	managementListenerState  *prometheus.Desc
	helperCrashEpisodesTotal *prometheus.Desc
	forwardingSupported      *prometheus.Desc
	// #10478: authenticated S5 capture actor/reinject witness. All samples
	// share run_id/generation/permit_epoch labels so Go and Rust surfaces join
	// without treating a process-local counter as a packet outcome.
	ipsecCaptureActorActive          *prometheus.Desc
	ipsecCapturePermitState          *prometheus.Desc
	ipsecCaptureConsumedTotal        *prometheus.Desc
	ipsecCaptureAdjudicatedTotal     *prometheus.Desc
	ipsecCaptureReinjectedTotal      *prometheus.Desc
	ipsecCaptureWrittenTotal         *prometheus.Desc
	ipsecCaptureUncertainTotal       *prometheus.Desc
	ipsecCaptureLateCompletionsTotal *prometheus.Desc
	ipsecCaptureTimeoutsTotal        *prometheus.Desc
	ipsecCaptureStaleTotal           *prometheus.Desc
	ipsecCaptureCancelledTotal       *prometheus.Desc
	ipsecCaptureRefusedTotal         *prometheus.Desc
	ipsecCaptureD11SuppressedTotal   *prometheus.Desc
	ipsecCaptureD11Deny52Total       *prometheus.Desc
	ipsecCaptureDeliveredAvail       *prometheus.Desc
	ipsecCaptureDeliveredTotal       *prometheus.Desc

	// #3780: 0/1 gauge — 1 while the most recent scheduler-driven policy
	// republish failed and has not yet converged (stale enforcement past
	// a schedule window: a permit still forwarding, or a scheduled block
	// that never engaged). schedulerRepublishStale is the age of that
	// failure streak in seconds (0 when healthy).
	schedulerRepublishFailed *prometheus.Desc
	schedulerRepublishStale  *prometheus.Desc
	// #10906: 0/1 gauge for the bounded-age FAIL-OPEN-STALE condition. The
	// latch forces scheduler state inactive, but a wedged helper may still
	// enforce the last-known schedule (including a permit). This is the
	// honest alerting name; schedulerRepublishFailClosed is a compatibility
	// alias for existing consumers.
	schedulerRepublishFailOpenStale *prometheus.Desc
	schedulerRepublishFailClosed    *prometheus.Desc

	// #1799: 0/1 gauge — 1 while the running active config failed to
	// persist to disk and the configstore's background retry has not
	// yet succeeded (restart would load a stale config).
	configPersistDegraded *prometheus.Desc

	// #3441: 0/1 gauge — 1 while the most recent commit failed to durably
	// write its text rollback-history files (the canonical rollback
	// history; loadRollbackHistory reads them at boot). The commit itself
	// still succeeded — the active config persisted via the #1799 path —
	// so this is an observability signal for a degraded recovery aid, not
	// a forwarding/durability emergency.
	rollbackHistoryDegraded *prometheus.Desc
	// #11805: 0/1 gauge for failed local auto-archive writes/rotation. This is
	// a recovery-copy failure, not a forwarding or active-config durability
	// failure.
	archiveDegraded *prometheus.Desc
	// Cumulative failed local auto-archive attempts since daemon start.
	archiveFailures *prometheus.Desc

	// #10751: 0/1 gauge — 1 while the latest bootstrap lifeline-guard swap
	// failed (global barrier retained; remote recovery may be blocked).
	// Alert on == 1. Emitted pre-dataplane-gate: bootstrap has no dataplane.
	earlyInputGuardSwapFailed *prometheus.Desc

	// #9898 F-113: 0/1 gauge — 1 while journal permission repair is
	// degraded (a pre-existing segment could not be tightened to
	// owner-only 0600 and world-readable history may still be exposed).
	// Appends continue, so like rollbackHistoryDegraded this is an
	// observability signal, not a forwarding/durability emergency.
	journalPermsDegraded *prometheus.Desc

	// #16490: 0/1 gauge — 1 while the legacy-payload scrub is degraded
	// (a pre-#1896 segment could not be rewritten or purged and may
	// still carry cleartext api-auth credentials). Appends continue,
	// so like journalPermsDegraded this is an observability signal,
	// not a forwarding/durability emergency.
	journalLegacyScrubDegraded *prometheus.Desc

	// #3261: 0/1 gauge — 1 while the most recently built userspace snapshot
	// carries unrepresentable policy content that the helper integrity
	// preflight rejects (previous-good retained / fresh-boot default-deny —
	// never fail-open). Nonzero means the running dataplane policy is NOT the
	// committed config; edit out the offending application/address and
	// re-commit. Surfaces the deliberate Go/Rust skew (ForwardingSupported=true
	// while the helper rejected the snapshot) so it is observable.
	userspacePolicyContentRejected *prometheus.Desc

	// #3719: 1 while the most recent userspace snapshot quarantined a security
	// zone whose StableZoneID collided with another zone's (lenient / HA-sync /
	// pre-#3075-persisted path). Zone isolation is degraded until one zone is
	// renamed.
	userspaceZoneIDCollision *prometheus.Desc

	// HARDENING (#15742 follow-up): helper-refused snapshot policy-count
	// mismatches (counter) and the last APPLIED snapshot's policy count
	// (gauge), from ProcessStatus.
	userspaceSnapshotPolicyMismatch  *prometheus.Desc
	userspaceLastSnapshotPolicyCount *prometheus.Desc

	// #1827: services ip-monitoring observability. #1844 adds the
	// unresolved interface-typed next-hop gauge (preferred routes of
	// FAILED policies skipped from the overlay for lack of a
	// DHCP-learned gateway).
	ipmonPolicyFailed       *prometheus.Desc
	ipmonPolicyTransitions  *prometheus.Desc
	ipmonRoutesApplied      *prometheus.Desc
	ipmonRoutesDesired      *prometheus.Desc
	ipmonUnresolvedNextHops *prometheus.Desc
	ipmonActuationFailures  *prometheus.Desc

	// Maglev L4 Load Balancer (#19580)
	lbVIPsConfigured          *prometheus.Desc
	lbAgentsActive            *prometheus.Desc
	lbDNATSessionsActive      *prometheus.Desc
	lbBackendPacketsTotal     *prometheus.Desc
	lbBackendBytesTotal       *prometheus.Desc
	lbBackendConnectionsTotal *prometheus.Desc
	lbBackendWeight           *prometheus.Desc
	// #19578: native Tailscale AF_XDP dataplane termination telemetry.
	tailscaleEnabled              *prometheus.Desc
	tailscaleHAActive             *prometheus.Desc
	tailscalePeers                *prometheus.Desc
	tailscaleFastPathPacketsTotal *prometheus.Desc
	tailscaleFastPathBytesTotal   *prometheus.Desc
	tailscaleFastPathDropsTotal   *prometheus.Desc
	tailscaleDiscoEventsTotal     *prometheus.Desc
	tailscaleDERPShedTotal        *prometheus.Desc
	tailscalePuntQueueDepth       *prometheus.Desc
	tailscalePuntQueueDropsTotal  *prometheus.Desc
	tailscaleHAStandbyDropsTotal  *prometheus.Desc
	tailscaleRoutes               *prometheus.Desc
	routeListenerMarks            *prometheus.Desc
	routeListenerRepublishes      *prometheus.Desc

	// #1895: count of RPM next-hop probe pins whose kernel fwmark
	// rule / pinned route failed to install (affected tests hold
	// state instead of probing the default path).
	rpmPinInstallFailures *prometheus.Desc

	// #2157: event-options remediation action observability. Makes the
	// previously-silent loss (drop on held config lock) visible.
	eventActionsCommitted         *prometheus.Desc
	eventActionsCommittedWithDebt *prometheus.Desc
	eventActionsRejected          *prometheus.Desc
	eventActionsRetried           *prometheus.Desc
	eventActionsDropped           *prometheus.Desc
	eventActionsSuperseded        *prometheus.Desc
	eventActionsSkippedNoChange   *prometheus.Desc
	eventActionsDeferred          *prometheus.Desc
	eventCooldownSuppressed       *prometheus.Desc
	eventPendingDeferred          *prometheus.Desc
	eventAttributesInvalid        *prometheus.Desc
	eventPlantClassInvalid        *prometheus.Desc
	eventActionQueueDepth         *prometheus.Desc
	eventStreamSubscriberDropped  *prometheus.Desc
	eventStreamSubscriberRefusals *prometheus.Desc
	eventStreamRingEvicted        *prometheus.Desc

	// #2050: dynamic-address feed staleness. seconds-since-last-success
	// climbs while a feed cannot be refreshed (retain-forever default
	// keeps the last-good snapshot enforced indefinitely); the stale
	// gauge is 1 while a retained snapshot is being served as stale.
	feedSecondsSinceSuccess *prometheus.Desc
	feedStale               *prometheus.Desc
	feedPublicationDebt     *prometheus.Desc
	feedShrinkRefusalsTotal *prometheus.Desc
	feedShrinkRefused       *prometheus.Desc
	// #9165: per-collector remote-syslog drop counters. Control-plane —
	// emitted before the dataplane gate.
	syslogMessagesDropped *prometheus.Desc
	// #19508: per-(sink, path) local audit-log loss/rotation/recovery counters
	// (event-mode security log and flow traceoptions). Control-plane — emitted
	// before the dataplane gate.
	auditLogWritesDropped   *prometheus.Desc
	auditLogQueueDrops      *prometheus.Desc
	auditLogRotationsFailed *prometheus.Desc
	auditLogWritesRecovered *prometheus.Desc

	// #709: CoS owner-profile telemetry (userspace dataplane only).
	// Cardinality estimate per plan §5: num_queues (≤ 64) × num_interfaces
	// (≤ 8) × DRAIN_HIST_BUCKETS (16) = ≤ 8192 series for each of the
	// two histograms. The two gauges (owner_pps, peer_pps) add 512
	// more. Total ≤ 16896 series — within the envelope the plan
	// flagged.
	cosDrainLatencyBucket    *prometheus.Desc
	cosDrainInvocationsTotal *prometheus.Desc
	cosRedirectAcquireBucket *prometheus.Desc
	cosOwnerPPS              *prometheus.Desc
	cosPeerPPS               *prometheus.Desc
	// #1369: queue-scoped drain-phase counters. Unlike the owner
	// latency profile, these are meaningful for non-exact queues
	// too, because they expose whether best-effort/uncapped traffic
	// consumed service while exact queues still had backlog.
	cosDrainGuaranteeSentBytes                    *prometheus.Desc
	cosDrainSurplusSentBytes                      *prometheus.Desc
	cosDrainNonExactSentBytesWhileExactBacklogged *prometheus.Desc
	// #1359: per-queue drain-loop / shaper park-reason counters. The
	// Rust helper already carries these on the CoS snapshot (protocol.go
	// RootTokenStarvationParks / QueueTokenStarvationParks /
	// DrainParkRootTokens / DrainParkQueueTokens) but they were never
	// exported. Surfacing them lets an operator attribute a surplus-
	// sharing mouse-latency tail to ROOT-surplus arbitration (a borrower
	// holds the shared root tokens — *_root_*) versus per-queue token
	// starvation (this queue's own bucket is empty — *_queue_*).
	cosRootTokenStarvationParks  *prometheus.Desc
	cosQueueTokenStarvationParks *prometheus.Desc
	cosDrainParkRootTokens       *prometheus.Desc
	cosDrainParkQueueTokens      *prometheus.Desc
	// #1628: per-class waterfill-selector trace counters. Per-queue
	// (admissions/visits/no-progress) plus per-interface
	// (epochs/breaks/min-epochs).
	cosWaterfillPhase1Admissions         *prometheus.Desc
	cosWaterfillPhase2Admissions         *prometheus.Desc
	cosWaterfillEligibleVisits           *prometheus.Desc
	cosWaterfillPhase1SelectedNoProgress *prometheus.Desc
	cosWaterfillEpochs                   *prometheus.Desc
	cosWaterfillPhase1BudgetBreaks       *prometheus.Desc
	cosWaterfillMinEpochsPerWorker       *prometheus.Desc
	// #1863 Step-0: per-(queue, worker) v8 lease claim-flow counters
	// (requested vs granted bytes) + per-queue admission-path drop
	// counters. The claim-flow pair attributes the honored-realization
	// gap between share/demand mismatch and claim-sampling loss per the
	// registered decision rule (docs/research/1863-realization-gap).
	cosLeaseV8RequestedBytes   *prometheus.Desc
	cosLeaseV8GrantedBytes     *prometheus.Desc
	cosAdmissionFlowShareDrops *prometheus.Desc
	cosAdmissionBufferDrops    *prometheus.Desc
	cosAdmissionEcnMarked      *prometheus.Desc
	// #1304: Rust-owned opt-in equal-flow enforcement telemetry for
	// shared v8 CoS queue leases. Kept separate from the
	// measurement-only xpf_fairness_equal_flow_* estimator gauges.
	cosEqualFlowEnforcementEnabled       *prometheus.Desc
	cosEqualFlowTargetPolicy             *prometheus.Desc
	cosEqualFlowEnforced                 *prometheus.Desc
	cosEqualFlowTargetPerFlowBPS         *prometheus.Desc
	cosEqualFlowMaxWorkerCapBytes        *prometheus.Desc
	cosEqualFlowCapHitEvents             *prometheus.Desc
	cosEqualFlowSuppressedGrantBytes     *prometheus.Desc
	cosEqualFlowStaleOrTagMismatchEvents *prometheus.Desc
	cosEqualFlowFailOpen                 *prometheus.Desc
	// #1829 Phase 1 / #19024: dequeue-time sojourn gauges. The windowed-min
	// gauge is the Phase-2 gate metric (standing-queue estimator); the
	// windowed peak captures the peak since the previous status publish.
	cosSojournEwmaNS        *prometheus.Desc
	cosSojournPeakNS        *prometheus.Desc
	cosSojournWindowPeakNS  *prometheus.Desc
	cosSojournWindowedMinNS *prometheus.Desc
	// #1830 (g): bucket-vs-flow occupancy gauges for flow-fair CoS
	// queues (collision-vs-demand unfairness diagnosis).
	cosFlowFairBucketsOccupied *prometheus.Desc
	cosFlowFairFlowsActive     *prometheus.Desc
	// #869: per-worker busy/idle runtime counters.
	workerWallSecs                           *prometheus.Desc
	workerActiveSecs                         *prometheus.Desc
	workerIdleSpinSecs                       *prometheus.Desc
	workerIdleBlockSecs                      *prometheus.Desc
	workerThreadCPUSecs                      *prometheus.Desc
	workerThreadCPUSecsLast60s               *prometheus.Desc
	workerThreadCPUWindowSecs                *prometheus.Desc
	workerWorkLoops                          *prometheus.Desc
	workerSessionVolumeHighWater             *prometheus.Desc
	workerIdleLoops                          *prometheus.Desc
	workerCoSQueueLeaseAcquireV8Calls        *prometheus.Desc
	workerCoSQueueLeaseAcquireV8GrantedBytes *prometheus.Desc
	// #1782 Step-1 cold-start CoS instruments: per-worker timer-wheel
	// tick-advance sum + single-call high-water max (mechanism (i)) and
	// the per-cause v8 queue-lease under-grant family (mechanism (ii)).
	workerCoSWheelTicksAdvancedTotal         *prometheus.Desc
	workerCoSWheelTicksAdvancedMax           *prometheus.Desc
	workerCoSQueueLeaseUndergrant            *prometheus.Desc
	workerSessionTableEntries                *prometheus.Desc
	workerSessionTableCapacity               *prometheus.Desc
	workerNatReverseKeyCollisions            *prometheus.Desc
	workerNatReverseKeyCollisionsDistinctSrc *prometheus.Desc
	// #7919: by-key lookup misses per worker, split by cause. Deliberately
	// three metrics rather than one with a `cause` label -- the reporting box
	// showed one of three concurrent flows accounting correctly while two
	// froze, so the per-worker split is the discriminator, and a summed or
	// label-collapsed form would destroy it.
	workerSessionLookupMissNoHandle    *prometheus.Desc
	workerSessionLookupMissStaleHandle *prometheus.Desc
	workerSessionLookupMissKeyMismatch *prometheus.Desc
	// #1861: install-refusal trio (per-worker + aggregate).
	workerSessionCreateDrops             *prometheus.Desc
	workerSessionInstallAdmissionRefused *prometheus.Desc
	workerSessionInstallPartial          *prometheus.Desc
	// #4800: per-worker transit new-flow installs, plus the six
	// process-global publish/replication contention counters.
	workerNewFlowInstalls                     *prometheus.Desc
	userspaceSharedSessionPublishes           *prometheus.Desc
	userspaceSharedSessionPublishLockAcquired *prometheus.Desc
	userspaceSharedSessionPublishLockBlocked  *prometheus.Desc
	userspaceSessionReplicationUpserts        *prometheus.Desc
	userspaceSessionReplicationEnqueued       *prometheus.Desc
	userspaceSessionReplicationLockBlocked    *prometheus.Desc
	userspaceSessionReplicationQueueDepthSum  *prometheus.Desc
	userspaceSessionReplicationQueueDepthMax  *prometheus.Desc
	// #18529: best-effort handshake-relay delivery losses and lock pair.
	userspaceHandshakeRelayOutboxDrops   *prometheus.Desc
	userspaceHandshakeRelayRefused       *prometheus.Desc
	userspaceHandshakeRelayLockAttempts  *prometheus.Desc
	userspaceHandshakeRelayLockContended *prometheus.Desc
	// #9169: the FOURTH #4800 site — the helper's process-global
	// producer_seq_lock, held across frame encode for every session delta.
	userspaceEventStreamProducerSeqLockAcquired *prometheus.Desc
	userspaceEventStreamProducerSeqLockBlocked  *prometheus.Desc
	userspaceSessionCreateDrops                 *prometheus.Desc
	userspaceSessionInstallAdmissionRefused     *prometheus.Desc
	userspaceSessionInstallPartial              *prometheus.Desc
	userspaceSessionTableEntries                *prometheus.Desc
	userspacePptpUnassociatedPackets            *prometheus.Desc
	userspacePptpExpiredIdle                    *prometheus.Desc
	userspacePptpHandleCollisions               *prometheus.Desc
	userspacePptpAllocatorCollisions            *prometheus.Desc
	userspaceSessionTableCapacity               *prometheus.Desc
	userspaceSessionGCScanned                   *prometheus.Desc
	userspaceSessionGCDroppedGone               *prometheus.Desc
	userspaceSessionGCDroppedStale              *prometheus.Desc
	userspaceSessionGCReBucketed                *prometheus.Desc
	userspaceSessionGCHeldStandby               *prometheus.Desc
	userspaceSessionGCReapedStaleSynced         *prometheus.Desc
	userspaceSessionGCHealedOnPromote           *prometheus.Desc
	userspaceSessionGCAgedOwnerRGZeroActiveNode *prometheus.Desc
	userspaceNATReverseAmbiguous                *prometheus.Desc
	userspaceSessionGCKeptAliveByCompanion      *prometheus.Desc
	userspaceSessionGCExpired                   *prometheus.Desc
	userspaceNATParseErrorsTotal                *prometheus.Desc
	// #8447: source-NAT rule-match outcome quartet.
	userspaceSourceNATMatchConsulted            *prometheus.Desc
	userspaceSourceNATMatchMatched              *prometheus.Desc
	userspaceSourceNATMatchUnavailable          *prometheus.Desc
	userspaceSourceNATMatchNoMatch              *prometheus.Desc
	userspaceNatReverseKeyCollisions            *prometheus.Desc
	userspaceNatReverseKeyCollisionsDistinctSrc *prometheus.Desc
	// #1789: total failed USERSPACE_SESSIONS BPF-map publishes — the
	// cause-side signal for rising XDP-shim NO_SESSION fallbacks.
	userspaceSessionPublishErrors *prometheus.Desc
	// #10021: cumulative established-session revocations by live zone policy.
	// This is a session-count signal, not a packet-drop component.
	userspacePolicyRevokedSessions *prometheus.Desc
	// #16215: cumulative established-session revocations by stale
	// source-NAT revalidation. A session-count signal, not a packet-drop
	// component.
	userspaceSnatRevokedSessions *prometheus.Desc
	// #11503: unzoned transit denials kept separate by ingress/egress cause.
	userspaceUnzonedIngressDenied *prometheus.Desc
	userspaceUnzonedEgressDenied  *prometheus.Desc

	// #5674: peer-synced session imports rejected by the coordinator's
	// aggregate admission bound — the availability/DoS ceiling that keeps a
	// peer under session-table pressure (or a compromised peer) from driving
	// this node past its own aggregate session ceiling and multiplying that
	// state across every worker.
	userspaceSyncedImportCapDrops *prometheus.Desc

	// #1760 W3': shared-map NAT reverse-key displacement events (the
	// authoritative collision watch; covers seed installs the per-worker
	// counter cannot see).
	userspaceNatReverseKeySharedDisplacements *prometheus.Desc
	// #6751 PR 2/3: the interface-mode SNAT identity registry's three
	// outcomes — PAT'd collisions, identity exhaustion, registry-cap
	// exhaustion.
	userspaceInterfaceSNATPATCollisions   *prometheus.Desc
	userspaceNAT64FragCrossDomainMisses   *prometheus.Desc
	userspaceNAT64OverBudgetTotal         *prometheus.Desc
	userspaceNAT64OverBudgetPrefixes      *prometheus.Desc
	userspaceNAT64DeterministicDowngrades *prometheus.Desc
	userspaceIPv6AHFlowlessTotal          *prometheus.Desc
	userspaceNAT64FragProtocolAliasMisses *prometheus.Desc
	// Packet-identity and PMTU counters: absolute-lifetime fragment evictions
	// and unknown-MTU fail-open forwards (#9901), unbuildable PTBs (#11437),
	// and subminimal-quote refusals plus per-session error-budget suppressions
	// (#9901).
	userspaceFragMaxLifetimeEvictions          *prometheus.Desc
	userspaceFragQuotaRefusals                 *prometheus.Desc
	userspaceEgressMTUUnknownForward           *prometheus.Desc
	userspacePTBUnbuildable                    *prometheus.Desc
	userspaceEmbeddedQuoteSubminimalRefused    *prometheus.Desc
	userspaceEmbeddedErrorPerSessionSuppressed *prometheus.Desc
	userspaceInterfaceSNATIdentityExhaustion   *prometheus.Desc
	userspaceInterfaceSNATSyncConflictDrops    *prometheus.Desc
	userspaceInterfaceSNATRegistryCap          *prometheus.Desc
	// #1807: worker-command-queue poison recoveries — nonzero means a
	// helper worker panic poisoned a command queue and it was recovered
	// (committed-prefix + clear_poison policy) instead of going deaf.
	userspaceWorkerCommandQueuePoisonRecoveries *prometheus.Desc
	// #6929: worker commands dropped at the per-worker queue cap —
	// nonzero means a producer found a full queue, which points at a
	// worker that stopped draining rather than at a fast producer.
	userspaceWorkerCommandQueueDrops       *prometheus.Desc
	userspaceSharedSessionPoisonRecoveries *prometheus.Desc
	// #13292: io_uring status, including silent fallback and kernel-pinned
	// buffers deliberately retained at teardown.
	userspaceIoUringActive          *prometheus.Desc
	userspaceIoUringRetainedBuffers *prometheus.Desc
	userspaceIoUringRetainedBytes   *prometheus.Desc
	// #19583: per-worker L7 DPI engine telemetry.
	userspaceDPIEnabled           *prometheus.Desc
	userspaceDPIPacketsInspected  *prometheus.Desc
	userspaceDPIBytesInspected    *prometheus.Desc
	userspaceDPIFlowsClassified   *prometheus.Desc
	userspaceDPIFlowsBypassed     *prometheus.Desc
	userspaceDPILateBindingDenies *prometheus.Desc
	userspaceDPICustomHits        *prometheus.Desc
	userspaceDPIProtocolFlows     *prometheus.Desc
	// #13280: Rust ProcessStatus operational and HA counters.
	userspaceCosNoOwnerBindingDrops           *prometheus.Desc
	userspaceIoUringWriteRefused              *prometheus.Desc
	userspaceIoUringWriteRefusedBytes         *prometheus.Desc
	userspaceRouteChangeUnrejudgedSessions    *prometheus.Desc
	userspaceOwnerRGFilingsDeclined           *prometheus.Desc
	userspaceSharedNatAmbiguityKeys           *prometheus.Desc
	userspaceSharedNatAmbiguitySaturated      *prometheus.Desc
	userspaceSharedWireAmbiguityKeys          *prometheus.Desc
	userspaceSharedWireAmbiguitySaturated     *prometheus.Desc
	userspaceSharedWireFallbackScans          *prometheus.Desc
	userspaceHATransitionDropped              *prometheus.Desc
	userspaceHATransitionStaleSkipped         *prometheus.Desc
	userspaceSessionDeleteRefusedIdentity     *prometheus.Desc
	userspaceSessionDeleteDroppedReleased     *prometheus.Desc
	userspaceTunnelPurgeReservationsReleased  *prometheus.Desc
	userspaceTunnelPurgeDeleteRefused         *prometheus.Desc
	userspaceSyncedReverseRederived           *prometheus.Desc
	userspacePeerDeleteRefusedLocalOwned      *prometheus.Desc
	userspaceS5Reinject                       *prometheus.Desc
	userspaceS5ReinjectCompletions            *prometheus.Desc
	userspaceSessionDeleteReplicaDropped      *prometheus.Desc
	userspaceSessionDeleteReplicaDropRepaired *prometheus.Desc
	// #13289: process-wide #10597 WireGuard uncovered forwarding counters.
	userspaceWGUncoveredPacketsTotal *prometheus.Desc
	userspaceWGUncoveredQueuePoison  *prometheus.Desc
	userspaceTupleGatePoison         *prometheus.Desc
	// #19153: shared-hit materialize divergence drops.
	userspaceMaterializeDivergenceDrops *prometheus.Desc
	// #19173: replaced-row flow-cache refusals.
	userspaceFlowCacheReplacedEvictions *prometheus.Desc
	// #19149: synced-promotion deferrals on install-permit refusal.
	userspaceSyncedPromotionDeferredPermit *prometheus.Desc
	// #13300: userspace maps-sync failure and watchdog telemetry.
	userspaceRSTSuppressionDegraded  *prometheus.Desc
	userspaceRSTSuppressionFailures  *prometheus.Desc
	userspaceBindingsWatchdogRepairs *prometheus.Desc
	userspaceBindingsWatchdogErrors  *prometheus.Desc
	userspaceLocalAddrPruneSkipped   *prometheus.Desc
	// #9900: frame-ownership violation counters — kernel-fault and
	// request-path fault signals, zero on a healthy dataplane.
	userspaceTxCompletionSkew            *prometheus.Desc
	userspaceTxCompletionInvalid         *prometheus.Desc
	userspaceTxCompletionDuplicate       *prometheus.Desc
	userspaceFillInvalid                 *prometheus.Desc
	userspaceWorkerCommandQueueShed      *prometheus.Desc
	userspaceServerStatePoisonRecoveries *prometheus.Desc
	userspaceServerHandlerPanics         *prometheus.Desc
	userspaceReinjectHandlerPanics       *prometheus.Desc
	// #10695 (#9506): IPsec-inner admission, parse, and D11 queue counters.
	userspaceZoneGateUnzoned              *prometheus.Desc
	userspaceZoneGateAmbiguous            *prometheus.Desc
	userspaceZoneGateStale                *prometheus.Desc
	userspaceZoneGateNoGeneration         *prometheus.Desc
	userspaceIpsecInnerParseDrops         *prometheus.Desc
	userspaceIpsecInnerEcnIllegalDrops    *prometheus.Desc
	userspaceIpsecInnerNoroute            *prometheus.Desc
	userspaceIpsecInnerWorkerQueueFull    *prometheus.Desc
	userspaceIpsecInnerVerdictQueueFull   *prometheus.Desc
	userspaceIpsecInnerSlabExhausted      *prometheus.Desc
	userspaceIpsecInnerWorkerRetired      *prometheus.Desc
	userspaceIpsecInnerWorkerOrphanReaped *prometheus.Desc
	userspaceIpsecInnerPermitForwardArmed *prometheus.Desc
	userspaceSyncedImportZoneUnresolved   *prometheus.Desc
	userspaceSyncedImportUnpublished      *prometheus.Desc
	// #7398: three Coordinator counters that were computed and never shown.
	userspaceSessionInstallStaleIgnored       *prometheus.Desc
	userspaceSessionDeleteStaleIgnored        *prometheus.Desc
	userspaceSyncedImportReserveRefused       *prometheus.Desc
	userspaceSyncedImportMirrorRefused        *prometheus.Desc
	userspaceMirrorRestoreRepublished         *prometheus.Desc
	userspaceMirrorRestoreDeleted             *prometheus.Desc
	userspaceMirrorRestoreFailed              *prometheus.Desc
	userspaceSyncedImportUnknownRoutingDomain *prometheus.Desc
	userspaceSyncedImportIncompleteKey        *prometheus.Desc
	// #10512: policy-delete micro-batch gate-lease holds (count, total and
	// max hold nanoseconds) — the empirical leg of the tree-consistent
	// timing position.
	userspacePolicyBatchCount     *prometheus.Desc
	userspacePolicyBatchHoldNs    *prometheus.Desc
	userspacePolicyBatchHoldMaxNs *prometheus.Desc
	// #2315: GRE-decap RFC 6040 §4.2 illegal-combination drops (outer CE
	// over a Not-ECT inner) — nonzero flags a misbehaving tunnel ingress
	// that ECT-marked the outer for un-ECN inner traffic on a congested
	// path.
	userspaceGreDecapEcnIllegalDrops *prometheus.Desc
	// #2317: WG-decap RFC 6040 §4.2 illegal-combination drops (outer CE,
	// captured via recvmsg IP_RECVTOS/IPV6_RECVTCLASS, over a Not-ECT
	// inner) — the WG sibling of the GRE counter above.
	userspaceWgDecapEcnIllegalDrops *prometheus.Desc
	// #2331: native-GRE encap frames dropped because the fully built outer
	// datagram exceeded the resolved transport/egress MTU. GRE copies inner
	// IPv4 DF by default or clears it when configured; the counter reports
	// the local-MTU backstop independently of outer DF behavior.
	userspaceGreEncapDfOversizeDrops *prometheus.Desc
	// #2782: native-GRE decap frames dropped because the Checksum-Present
	// (C) bit was set but the GRE checksum failed to verify (or the header
	// was truncated past the 4-byte Checksum+Reserved1 field). A
	// checksummed peer (e.g. vSRX) now decaps after skipping+validating
	// the checksum (RFC 2784 §2.1 / RFC 2890) instead of being silently
	// blackholed; only a corrupt frame is counted here.
	userspaceGreDecapChecksumInvalidDrops *prometheus.Desc
	// #6842: native-GRE frames refused for decap because the GRE version
	// field was non-zero (RFC 2637 / PPTP enhanced GRE is version 1) while
	// the outer tuple named a configured GRE tunnel endpoint. A refusal,
	// not a drop; transit PPTP is not counted.
	userspaceGreDecapUnsupportedVersionRefusals *prometheus.Desc
	// #10865: GRE endpoint refusals for a Protocol Type / inner IP version
	// nibble mismatch. A refusal, not a drop; transit GRE is not counted.
	userspaceGreDecapPtNibbleMismatchRefusals *prometheus.Desc
	userspaceGreOuterFragDrops                *prometheus.Desc
	// #15095: reassembled GRE datagrams whose decap then refused.
	userspaceGreReassembledDecapRefusals *prometheus.Desc
	// #15249: GRE decap refusals where ingress is not a live transport member.
	userspaceGreDecapTransportEgressRefusals *prometheus.Desc
	// #2472: locally-generated ICMP/RST error replies dropped by the
	// per-reason token-bucket rate limiter (Time Exceeded / PTB / reject).
	userspaceTimeExceededRateLimited *prometheus.Desc
	userspacePacketTooBigRateLimited *prometheus.Desc
	userspaceRejectRateLimited       *prometheus.Desc
	// #3657 (H15/M02) / #3661: source-split reject reply telemetry. The
	// aggregate userspaceRejectRateLimited above stays for back-compat; these
	// expose the #3615 per-BindingStatus sent / TX-frame reply-budget /
	// egress output-filter drop legs plus the #3661 rate-limit drop leg,
	// labeled source=policy|filter, so alerting can attribute explicit reject
	// SUCCESS vs SUPPRESSION to a security-policy `then reject` or a
	// firewall-filter `then reject`. Per-ingress-zone rate-limit buckets are
	// shared by policy/filter rejects and zone `tcp-rst` session-miss resets.
	// #3661 attributes explicit policy/filter rejects only, so their sum may
	// be below the aggregate.
	userspaceRejectSent                *prometheus.Desc
	userspaceRejectReplyBudgetDrops    *prometheus.Desc
	userspaceRejectOutputFilterDrops   *prometheus.Desc
	userspaceRejectRateLimitedBySource *prometheus.Desc
	// #4768: per-binding drop-class counters (#4743) summed across bindings.
	userspaceMartianDropped *prometheus.Desc
	// #14668: Junos-default illegal DNS-reply drops, summed across bindings.
	userspaceDNSIllegalReplyDropped *prometheus.Desc
	userspaceIPv6ExtHeaderDropped   *prometheus.Desc
	// #10686: RFC 4291 / RFC 4038 embedded-v4 IPv6 ingress drops.
	userspaceV4MappedIPv6Dropped *prometheus.Desc
	// #11061: per-binding fabric trust-boundary drops, summed across bindings.
	userspaceFabricInvalidStampDrops     *prometheus.Desc
	userspaceFabricUnstampedIngressDrops *prometheus.Desc
	userspaceFabricAmbiguousZoneDrops    *prometheus.Desc
	// #10498: pre-L3 admission counters, summed across bindings.
	userspaceUMEMSliceDropped   *prometheus.Desc
	userspaceUnknownVLANDropped *prometheus.Desc
	userspaceDstMACDropped      *prometheus.Desc
	// #15243 (A60-01): PMech hold refusals for decapsulated packets.
	userspacePMechDecapHoldRefused *prometheus.Desc
	// #15941: terminal transit drops, summed across bindings.
	userspaceTransitOutputFilterDrops  *prometheus.Desc
	userspaceTransitSourceMartianDrops *prometheus.Desc
	userspaceTransitIPSecFenceDrops    *prometheus.Desc
	userspaceTransitL2GroupDrops       *prometheus.Desc
	userspaceForwardBuildFailures      *prometheus.Desc
	userspaceNoEgressBindingDrops      *prometheus.Desc
	userspaceFlowCacheActiveFlows      *prometheus.Desc
	userspaceFlowCacheCapacity         *prometheus.Desc
	userspaceNptv6TranslationsTotal    *prometheus.Desc
	userspaceNptv6UntranslatableDrops  *prometheus.Desc
	userspaceMPLSSwitchedPacketsTotal  *prometheus.Desc
	userspaceMPLSSwitchedBytesTotal    *prometheus.Desc
	userspaceMPLSImposedPacketsTotal   *prometheus.Desc
	userspaceMPLSImposedBytesTotal     *prometheus.Desc
	userspaceMPLSDisposedPacketsTotal  *prometheus.Desc
	userspaceMPLSDisposedBytesTotal    *prometheus.Desc
	userspaceMPLSDropsTotal            *prometheus.Desc
	userspaceMPLSLFIBEntries           *prometheus.Desc
	userspaceMPLSLabelPacketsTotal     *prometheus.Desc
	userspaceMPLSLabelBytesTotal       *prometheus.Desc
	// #10069: dual slow-path outlet health/counters, labelled by outlet
	// (`trusted` or `delegated`) so the delegated TUN does not disappear from
	// Prometheus when its MTU or reinject counters diverge.
	userspaceSlowPathActive            *prometheus.Desc
	userspaceSlowPathDegraded          *prometheus.Desc
	userspaceSlowPathLiveMTU           *prometheus.Desc
	userspaceSlowPathQueuedPackets     *prometheus.Desc
	userspaceSlowPathInjectedPackets   *prometheus.Desc
	userspaceSlowPathInjectedBytes     *prometheus.Desc
	userspaceSlowPathDroppedPackets    *prometheus.Desc
	userspaceSlowPathDroppedBytes      *prometheus.Desc
	userspaceSlowPathRateLimited       *prometheus.Desc
	userspaceSlowPathQueueFull         *prometheus.Desc
	userspaceSlowPathWriteErrors       *prometheus.Desc
	userspaceSlowPathMTUDroppedPackets *prometheus.Desc
	// #1379: daemon-side userspace event-stream transport counters.
	userspaceEventStreamFramesTotal             *prometheus.Desc
	userspaceEventStreamProducerFramesTotal     *prometheus.Desc
	userspaceEventStreamDecodeErrorsTotal       *prometheus.Desc
	userspaceEventStreamSequenceGapsTotal       *prometheus.Desc
	userspaceEventStreamDataplaneEventsTotal    *prometheus.Desc
	userspaceEventStreamDataplaneDropsTotal     *prometheus.Desc
	userspaceEventStreamUnknownDropsTotal       *prometheus.Desc
	userspaceEventStreamResyncsTotal            *prometheus.Desc
	userspaceEventStreamResyncSuppressedTotal   *prometheus.Desc
	userspaceEventStreamDisconnectsTotal        *prometheus.Desc
	userspaceEventStreamPeerCredRejectionsTotal *prometheus.Desc
	userspaceEventStreamState                   *prometheus.Desc
	// #925 Phase 2: liveness gauge for the supervisor's catch_unwind
	// state. 1 = worker has panicked and the supervisor has caught it;
	// 0 = healthy. Set-only in Phase 1 (cleared by daemon restart).
	workerDead *prometheus.Desc
	// #1621: cold-path latency histogram surface (#1612 step-3).
	// Per worker / zone-pair-slot histogram of policy-eval slow path
	// latency. The 24-bucket power-of-two histogram lives on the
	// dataplane side; we expose it here as a Prometheus-native
	// `_bucket{le="..."}` counter family compatible with PromQL
	// histogram_quantile().
	workerColdPathBucket              *prometheus.Desc
	workerColdPathSamples             *prometheus.Desc
	workerColdPathSumNS               *prometheus.Desc
	workerColdPathAliasSeen           *prometheus.Desc
	workerColdPathSamplePhase         *prometheus.Desc
	workerColdPathWrapperUnderflow    *prometheus.Desc
	workerColdPathWrapperNSBaseline   *prometheus.Desc
	workerColdPathNSPerTSCQ32         *prometheus.Desc
	workerColdPathClockSource         *prometheus.Desc
	workerColdPathSnapshotFailedTotal *prometheus.Desc
	// #1635 sparse v3 per-zone-pair families (from_zone/to_zone labels).
	workerColdPathBucketV3           *prometheus.Desc
	workerColdPathSamplesV3          *prometheus.Desc
	workerColdPathSumNSV3            *prometheus.Desc
	workerColdPathBuilderCollisionV3 *prometheus.Desc
	workerColdPathOverflowActive     *prometheus.Desc
	workerColdPathLayoutVersion      *prometheus.Desc
	workerColdPathLayoutUnknownTotal *prometheus.Desc
	// #1219: snapshot per-binding distinct active flow count for the
	// fairness harness (read by test/incus/fairness-harness.sh ->
	// fairness-eval to compute Cstruct + observed_CoV per
	// docs/fairness-regimes.md). Refreshed at the helper's ~65ms
	// debug-state tick.
	bindingActiveFlowCount       *prometheus.Desc
	bindingFlowCacheCapacity     *prometheus.Desc
	bindingFlowCacheEvictionsArm *prometheus.Desc
	// #13299: UMEM capacity and frame inventories are distinct from
	// in-flight utilization; fill-ring inventory is intentionally idle.
	bindingUMEMTotalFrames         *prometheus.Desc
	bindingUMEMInflightFrames      *prometheus.Desc
	bindingPendingFillFrames       *prometheus.Desc
	bindingPendingTXPreparedFrames *prometheus.Desc
	bindingPendingTXLocalFrames    *prometheus.Desc
	bindingPendingRecycleFrames    *prometheus.Desc
	// #1241: per-binding AF_XDP TX completion service telemetry.
	// These signals let fairness measurements distinguish scheduler/RSS
	// skew from per-queue completion-ring service asymmetry.
	bindingTXCompletions                *prometheus.Desc
	bindingTXCompletionRingAvailable    *prometheus.Desc
	bindingTXCompletionRingAvailableMax *prometheus.Desc
	// #15285: per-binding kernel XDP rx_ring_full counter.
	bindingKernelRXRingFull *prometheus.Desc
	// #1831 (follow-up to #1766): per-binding V_min fairness-throttle
	// counters (#941 work item D / #943). Already on the wire in
	// BindingStatus; these export them to Prometheus. v_min_throttles
	// is "fairness brake fired"; hard-cap overrides is "brake too
	// tight, escape hatch rescued throughput" — the ratio is the
	// LAG_THRESHOLD diagnostic.
	bindingVMinThrottles                *prometheus.Desc
	bindingVMinThrottleHardCapOverrides *prometheus.Desc
	// #10131: per-binding fragment-overlap attribution. The global overlap
	// atomics remain process-wide alert sources; these series preserve the
	// binding/worker that observed each reason.
	bindingFragOverlapDropped              *prometheus.Desc
	bindingFragOverlapOverflowDropped      *prometheus.Desc
	bindingFragOverlapShardFullDropped     *prometheus.Desc
	bindingFragOverlapPostNATDropped       *prometheus.Desc
	bindingFragOverlapMaxLifetimeEvictions *prometheus.Desc
	// #7409: per-binding slow-path reinject counters, split by the
	// disposition that sent the frame to the kernel. Already on the
	// BindingStatus wire since the counters were added; unexported until
	// now, which meant a rising reinject rate reached no alerting and was
	// visible only in `show`-style status output — the symptom of a policy
	// bypass was unobservable in production even once you knew to look.
	// no_route is the #7409 signal itself: every frame counted there was
	// forwarded by the kernel with no zone policy, session, NAT or screen.
	bindingSlowPathNoRoutePackets         *prometheus.Desc
	bindingSlowPathNextTablePackets       *prometheus.Desc
	bindingNextTableUnsupportedDrops      *prometheus.Desc
	bindingTableUnavailableDrops          *prometheus.Desc
	bindingTableUnavailablePackets        *prometheus.Desc
	bindingSlowPathLocalDeliveryPackets   *prometheus.Desc
	bindingSlowPathMissingNeighborPackets *prometheus.Desc
	// #1248: class-specific active flow distribution by egress CoS
	// queue. This is the production/mixed-workload {a_i} source.
	cosActiveFlowCount *prometheus.Desc
	// #1247: production RSS/workload health gauges derived from the
	// same per-CoS {a_i} snapshot. These expose the structural ceiling
	// without adding packet-path state or global atomics.
	fairnessCstruct             *prometheus.Desc
	fairnessActiveWorkers       *prometheus.Desc
	fairnessActiveFlows         *prometheus.Desc
	fairnessMaxWorkerFlowShare  *prometheus.Desc
	fairnessCoSCountsTruncated  *prometheus.Desc
	fairnessRSSExpectation      *prometheus.Desc
	fairnessRSSExpectationValue *prometheus.Desc
	fairnessRSSSkewViolation    *prometheus.Desc
	// #13299: the canonical forwarding-health view and CPU sampler errors.
	forwardingState                           *prometheus.Desc
	forwardingHeapUtilization                 *prometheus.Desc
	forwardingBufferUtilization               *prometheus.Desc
	forwardingDaemonCPU                       *prometheus.Desc
	forwardingWorkerCPU                       *prometheus.Desc
	forwardingCPUDataStale                    *prometheus.Desc
	forwardingSamplerErrors                   *prometheus.Desc
	fairnessRSSIndeterminate                  *prometheus.Desc
	fairnessSaturated                         *prometheus.Desc
	fairnessObservedCoV                       *prometheus.Desc
	fairnessStarvedFlows                      *prometheus.Desc
	fairnessEqualFlowEstimateValid            *prometheus.Desc
	fairnessEqualFlowSampledActiveWorkers     *prometheus.Desc
	fairnessEqualFlowUnsampledActiveWorkers   *prometheus.Desc
	fairnessEqualFlowTargetPerFlowBPS         *prometheus.Desc
	fairnessEqualFlowObservedBPS              *prometheus.Desc
	fairnessEqualFlowCappedBPS                *prometheus.Desc
	fairnessEqualFlowSuppressedBPS            *prometheus.Desc
	fairnessEqualFlowThroughputLossRatio      *prometheus.Desc
	fairnessEqualFlowWorkerObservedBPS        *prometheus.Desc
	fairnessEqualFlowWorkerObservedPerFlowBPS *prometheus.Desc
	fairnessEqualFlowWorkerCapBPS             *prometheus.Desc
	fairnessEqualFlowWorkerSuppressedBPS      *prometheus.Desc
	fairnessThroughputWindow                  *dpuserspace.FairnessThroughputWindow
	// #1636 option C: proactive-neighbor-warm telemetry. The only
	// operator-visible signal for the warmer in production builds.
	neighborWarmDropsTotal        *prometheus.Desc
	neighborWarmDisconnectedTotal *prometheus.Desc
	// #1782 cold-start capture instrumentation. negNeighFastFailTotal is
	// the H1 amplifier signal; pendingNeighDuplicateDropsTotal is the H5
	// sibling-drop signal; dynamicNeighborPresent is a per-key presence
	// gauge dumped from the helper's dynamic_neighbors mirror so the
	// capture harness can grep the t0' next-hop membership (H2).
	negNeighFastFailTotal           *prometheus.Desc
	pendingNeighDuplicateDropsTotal *prometheus.Desc
	// #1902: decap-refusal gate at pending_neigh admission (frame/meta
	// pairing defect class — see also #1885/#1873).
	pendingNeighDecapDropsTotal *prometheus.Desc
	// #2375: distinct-hop capacity-drop gate at pending_neigh admission —
	// a NEW unresolved hop refused because the per-binding map is at
	// MAX_PENDING_NEIGH (the scan/upstream-outage failure mode). Kept
	// separate from pendingNeighDuplicateDropsTotal.
	pendingNeighCapacityDropsTotal *prometheus.Desc
	// #5673: data-path neighbor learns refused by the aggregate
	// dynamic-neighbor map cap (spoofed-source pre-policy flood bound).
	dynamicNeighborLearnCapDropsTotal *prometheus.Desc
	dynamicNeighborPresent            *prometheus.Desc
	// #10097: NDP Neighbor Advertisement learn-refusal counters.
	ndpNaFragRefusedTotal      *prometheus.Desc
	ndpNaBadSourceRefusedTotal *prometheus.Desc
	// #19575: userspace L2 switching / bridge-domain / IRB counters.
	l2KnownUnicastTotal  *prometheus.Desc
	l2FloodedTotal       *prometheus.Desc
	l2FloodCopiesTotal   *prometheus.Desc
	l2LearnedTotal       *prometheus.Desc
	l2MovedTotal         *prometheus.Desc
	l2AgedTotal          *prometheus.Desc
	l2DropsTotal         *prometheus.Desc
	l2BviPuntTotal       *prometheus.Desc
	l2BviInjectTotal     *prometheus.Desc
	l2BviArpRepliedTotal *prometheus.Desc
	l2MACEntries         *prometheus.Desc
	l2BridgeDomains      *prometheus.Desc
	// #1769: on-demand neighbor-resolver telemetry — the operator-visible
	// signal for the MissingNeighbor stuck-state.
	neighborResolverQueueDepth        *prometheus.Desc
	neighborResolverEnqueueDropsTotal *prometheus.Desc
	neighborResolverDisconnectedTotal *prometheus.Desc
	neighborResolverGetAttemptsTotal  *prometheus.Desc
	neighborResolverGetResolvedTotal  *prometheus.Desc
	neighborResolverProbeOnStaleTotal *prometheus.Desc
	neighborResolverGetFailuresTotal  *prometheus.Desc
	neighborResolverEpochRejectsTotal *prometheus.Desc
	// #1772: neighbor/ARP resolution LATENCY histograms + counters.
	neighborPendingDwellSeconds      *prometheus.Desc
	neighborResolverGetRttSeconds    *prometheus.Desc
	neighborPendingTimeoutDropsTotal *prometheus.Desc
	neighborPendingMaxDepth          *prometheus.Desc
	// #1771 §2.6: resolver backoff-retry counter, §2.5 ENOBUFS/re-dump
	// counters, and the pending-keys / negative-keys gauges.
	neighborResolverGetBackoffAttemptsTotal *prometheus.Desc
	neighborNetlinkEnobufsTotal             *prometheus.Desc
	neighborNetlinkRedumpsTotal             *prometheus.Desc
	neighborNetlinkRedumpUpsertsTotal       *prometheus.Desc
	neighborProbeBudgetDropsTotal           *prometheus.Desc
	neighborPendingKeys                     *prometheus.Desc
	negNeighKeys                            *prometheus.Desc
	// #10516: XFRM-SA snapshot gate counters.
	ipsecSAMissDroppedPacketsTotal    *prometheus.Desc
	ipsecSAMissNoSATotal              *prometheus.Desc
	ipsecSAMissTruncatedTotal         *prometheus.Desc
	ipsecSAMissMalformedIKETotal      *prometheus.Desc
	ipsecSAMissKeepaliveTotal         *prometheus.Desc
	ipsecSASnapshotStaleDenyTotal     *prometheus.Desc
	ipsecSAInsertsTotal               *prometheus.Desc
	ipsecSARemovesTotal               *prometheus.Desc
	ipsecSAExpiryRemovesTotal         *prometheus.Desc
	ipsecSAEvictionsTotal             *prometheus.Desc
	ipsecSAMultiSourceCollisionsTotal *prometheus.Desc
	ipsecSANetlinkEnobufsTotal        *prometheus.Desc
	ipsecSANetlinkRedumpsTotal        *prometheus.Desc
	ipsecSANetlinkRedumpUpsertsTotal  *prometheus.Desc
	ikeExchangeEvictionsTotal         *prometheus.Desc
	ikeExchangeEntries                *prometheus.Desc
	// #3773 (M13): fabric-link skip diagnostics — malformed value vs
	// unresolved (empty) peer/local MAC.
	fabricLinkSkippedMalformedTotal   *prometheus.Desc
	fabricLinkUnresolvedPeerTotal     *prometheus.Desc
	userspaceFabricAmbiguousZoneCount *prometheus.Desc
	// #1865: operator-visible WireGuard telemetry — per-tunnel
	// handshake/encap/decap counters + drop reasons from the helper's
	// wg_tunnels status rows. Label sets: {tunnel} (+ role / direction
	// / reason / kind bounded enums). The tunnel label is the tunnel
	// NAME (stable across commits; #1873 ids are not).
	wgHandshakesCompletedTotal              *prometheus.Desc
	wgHandshakeInitiationsCreatedTotal      *prometheus.Desc
	wgHandshakeInitiationBuildFailuresTotal *prometheus.Desc
	wgHandshakeRxDropsTotal                 *prometheus.Desc
	wgHandshakeRequestsArmedTotal           *prometheus.Desc
	// #4094 PR-A responder cookie-reply / MAC2 under-load mechanism
	// "working" signals: event=sent (cookie challenges emitted),
	// event=mac2_ok (primed peers that completed a handshake under load).
	wgCookieRepliesTotal            *prometheus.Desc
	wgTransportPacketsTotal         *prometheus.Desc
	wgTransportBytesTotal           *prometheus.Desc
	wgKeepalivesReceivedTotal       *prometheus.Desc
	wgTransportDropsTotal           *prometheus.Desc
	wgSendErrorsTotal               *prometheus.Desc
	wgSessionConfirmed              *prometheus.Desc
	wgLastHandshakeTimeSeconds      *prometheus.Desc
	wgRekeysInitiatedTotal          *prometheus.Desc
	wgKeepalivesSentTotal           *prometheus.Desc
	wgSessionsExpiredTotal          *prometheus.Desc
	wgEndpointResolutionsTotal      *prometheus.Desc
	wgHandshakeAttemptsAbortedTotal *prometheus.Desc

	// #2464: per-collector NetFlow v9 / IPFIX write-health. A flow-export
	// collector that goes unreachable used to be invisible (every failed
	// UDP write was debug-logged and dropped while the exporter kept
	// counting "exported"). Labels: protocol {netflow-v9,ipfix} and the
	// collector address (bounded — one per configured flow-server).
	flowExportCollectorWriteAttemptsTotal *prometheus.Desc
	flowExportCollectorWriteFailuresTotal *prometheus.Desc
	flowExportCollectorWriteSkippedTotal  *prometheus.Desc
	flowExportCollectorHealthy            *prometheus.Desc
	flowExportCollectorLastSuccessSeconds *prometheus.Desc
	flowExportCollectorLastFailureSeconds *prometheus.Desc
	// #9166: build health. Without these, a failed exporter build and an
	// unconfigured box are the same observation on every surface.
	flowExportConfiguredGroups    *prometheus.Desc
	flowExportBuildFailed         *prometheus.Desc
	flowExportExcludedFlowServers *prometheus.Desc

	// #3747: per-exporter pending-batch queue depth / high-water / drop count.
	// The export batch was unbounded; a stalled or overrun drain grew memory
	// without bound and silently. These surface the backlog and any bounded
	// drops. Labels: protocol {netflow-v9,ipfix}, instance, template (bounded
	// — one series per configured flow-server group).
	flowExportBatchDepth               *prometheus.Desc
	flowExportBatchMaxDepth            *prometheus.Desc
	flowExportBatchDroppedTotal        *prometheus.Desc
	flowExportFlowsExportedTotal       *prometheus.Desc
	flowExportPacketsExportedTotal     *prometheus.Desc
	routeMaskCacheHits                 *prometheus.Desc
	routeMaskCacheMisses               *prometheus.Desc
	routeMaskCacheFullClears           *prometheus.Desc
	routeMaskCacheInflightDrops        *prometheus.Desc
	routeMaskCacheLookupErrors         *prometheus.Desc
	routeMaskCacheEntries              *prometheus.Desc
	flowExportRouteMaskUnresolvedTotal *prometheus.Desc
	flowExportMissingStartTimeTotal    *prometheus.Desc
	flowExportClockSkewClampedTotal    *prometheus.Desc
	flowExportSamplingEvaluatedTotal   *prometheus.Desc
	flowExportLiveFeedMissesTotal      *prometheus.Desc
	flowExportSamplingSelectedTotal    *prometheus.Desc
	flowExportZoneFilteredTotal        *prometheus.Desc
	// #15086/#16707/#17753: scrape-health counters for the label-sanitize choke
	// point (metrics_emit_15086.go) and the lane recover (metrics_handler.go).
	// invalidLabelValuesTotal counts label values that carried invalid
	// UTF-8 and were escaped as \xNN; literal backslashes are also encoded
	// as \x5c to reserve that escape form, but do not affect this count.
	// collectorPanicsTotal counts collector passes recovered by the lane.
	// Both samples are emitted via defers at the TOP of collectContext,
	// so they appear on every return
	// path — and, for a recovered panic, on the NEXT scrape, since a
	// panicking pass cannot reliably emit after the panic point. The
	// atomic fields are the collectors' cumulative state; literal-
	// constructed test collectors leave the Descs nil and the defers
	// skip the emit (the counters still accumulate for assertions).
	invalidLabelValuesTotal *prometheus.Desc
	collectorPanicsTotal    *prometheus.Desc
	// #16707: cumulative scrapes whose Registry.Gather returned an
	// error (duplicate series or otherwise) salvaged by promhttp
	// ContinueOnError; the dropped family is not in that scrape, so
	// this counter — emitted on the NEXT scrape — is the operator
	// signal that a series is being dropped.
	gatherErrorsTotal  *prometheus.Desc
	invalidLabelValues atomic.Uint64
	collectorPanics    atomic.Uint64
	gatherErrors       atomic.Uint64
}

func (c *xpfCollector) Describe(ch chan<- *prometheus.Desc) {
	// #16202: driven by collectorDescFamilies (metrics_descriptor_table.go),
	// the same table newCollector uses to initialize descriptors. The
	// table is statically allocated at package init; this loop allocates
	// nothing per call. Literal-constructed test collectors that never
	// ran an init leave fields nil, and client_golang treats a nil Desc
	// exactly as it did when Describe enumerated fields by hand, so no
	// nil filtering is added here.
	for _, fam := range collectorDescFamilies {
		for _, field := range fam.fields {
			ch <- collectorDescField(c, field)
		}
	}
}

func (c *xpfCollector) Collect(ch chan<- prometheus.Metric) {
	c.collectContext(context.Background(), ch)
}

func (c *xpfCollector) collectContext(ctx context.Context, ch chan<- prometheus.Metric) {
	// #5045: emit the xpf_counter_read_errors_total scrape-error sample on
	// EVERY return path of Collect, so the #3345/#3462 omit-plus-error contract
	// (a series OMITTED because its read failed => the SAME scrape MUST carry
	// the error signal) holds even in a config-only / degraded boot. The
	// pre-gate host-inbound / lo0 collectors below
	// (collectHostInboundKernelDenies, collectHostInboundJunosHostDenies,
	// collectHostInboundICMPNDAccepts, collectLo0Counters) bump
	// counterReadErrors and SKIP their series on an nft read failure, then
	// Collect hits the `dp == nil || !dp.IsLoaded()` early return. Before this,
	// the only emit site sat AFTER that gate, so an unloaded-dataplane scrape
	// with a failing pre-gate read carried NEITHER the data series NOR the
	// error sample — a clean absence in exactly the degraded state those
	// pre-gate collectors exist to observe. A defer emits the total exactly
	// ONCE at function exit, after every collector that can bump it, on BOTH
	// the unloaded early return and normal completion. counterReadErrors is a
	// cumulative atomic.Uint64 (never reset per-scrape), so the deferred value
	// reflects THIS scrape's + prior errors — identical to the loaded-path
	// value before this change, since nothing after the former emit site
	// (collectSessionGauges..collectUserspaceStatus) bumps it.
	defer c.emitCounterReadErrors(ch)
	defer func() {
		c.emitConstMetric(ch, c.managementTLSCertificateInvalidTotal,
			prometheus.CounterValue, float64(managementTLSCertificateInvalidEvents.Load()))
	}()
	// #8312: emitted through the SAME deferred, pre-gate route, and for the
	// same reason. Admission refusals are a control-plane signal that does not
	// depend on the dataplane being loaded — and the degraded/unloaded state is
	// exactly when a scrape is most likely to be refused, so emitting these
	// after the dataplane gate would hide them in the case they matter most.
	defer c.emitAdmissionRefusals(ch)
	defer c.emitRESTConnBound(ch)
	defer c.emitFabricConnBound(ch)
	defer c.emitGeoIPMetrics(ch)
	defer c.emitAuthzDenials(ch)
	// #9019: also before the dataplane gate -- these report a dataplane that
	// came up incompletely, so gating them on a healthy dataplane would hide
	// them in precisely the case they exist for.
	defer c.emitDataplaneSilentSkips(ch)
	defer c.emitDataplaneSafety(ch)
	defer c.emitSNMPServeBudget(ch)
	defer c.emitFlowExportLiveFeedMisses(ch)
	defer c.emitTailscaleMetrics(ch)
	// #15086: scrape-health samples, deferred with the other pre-gate
	// emits so they land on every return path. A pass recovered by the
	// lane (metrics_handler.go) unwinds through these defers while Gather
	// may already have given up, so the panic count a bad pass bumps is
	// certified by the NEXT scrape's sample; the atomic accumulates
	// regardless.
	defer c.emitInvalidLabelValues(ch)
	defer c.emitGatherErrors(ch)
	defer c.emitCollectorPanics(ch)

	// #1799: config-persist health is a control-plane signal — emit it
	// BEFORE the dataplane gate below so the degraded state stays
	// visible even when the dataplane is not loaded.
	if c.deps.configPersistDegradedFn != nil {
		v := 0.0
		if c.deps.configPersistDegradedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.configPersistDegraded,
			prometheus.GaugeValue, v)
	}

	// #3441: rollback-history persistence is likewise a control-plane
	// signal — emit it before the dataplane gate so the degraded state
	// stays visible even when the dataplane is not loaded.
	if c.deps.rollbackHistoryDegradedFn != nil {
		v := 0.0
		if c.deps.rollbackHistoryDegradedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.rollbackHistoryDegraded,
			prometheus.GaugeValue, v)
	}

	// #11805: local archive health remains visible even when the dataplane
	// is not loaded; the counter counts each failed scan/write/rotation attempt.
	if c.deps.archiveDegradedFn != nil {
		v := 0.0
		if c.deps.archiveDegradedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.archiveDegraded, prometheus.GaugeValue, v)
	}
	if c.deps.archiveFailureCountFn != nil {
		c.emitConstMetric(ch, c.archiveFailures,
			prometheus.CounterValue, float64(c.deps.archiveFailureCountFn()))
	}

	// #10751: bootstrap lifeline-guard swap failure. Control-plane health:
	// stays visible even when the dataplane is not loaded.
	if c.deps.earlyInputGuardSwapFailedFn != nil {
		v := 0.0
		if c.deps.earlyInputGuardSwapFailedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.earlyInputGuardSwapFailed,
			prometheus.GaugeValue, v)
	}

	// #9898 F-113: journal permission-repair health is likewise a
	// control-plane signal — emit it before the dataplane gate so the
	// degraded state stays visible even when the dataplane is not loaded.
	if c.deps.journalPermsDegradedFn != nil {
		v := 0.0
		if c.deps.journalPermsDegradedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.journalPermsDegraded,
			prometheus.GaugeValue, v)
	}

	// #16490: journal legacy-scrub health is likewise a control-plane
	// signal — emit it before the dataplane gate so the degraded state
	// stays visible even when the dataplane is not loaded.
	if c.deps.journalLegacyScrubDegradedFn != nil {
		v := 0.0
		if c.deps.journalLegacyScrubDegradedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.journalLegacyScrubDegraded,
			prometheus.GaugeValue, v)
	}

	// #1880: FRR reload-degraded is likewise a control-plane signal
	// (the daemon applies FRR even in config-only mode) — emit it
	// BEFORE the dataplane gate so it never disappears exactly when
	// the fallback path is active.
	if c.deps.frrReloadDegradedFn != nil {
		v := 0.0
		if c.deps.frrReloadDegradedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.frrReloadDegraded,
			prometheus.GaugeValue, v)
	}

	// #7640: NAT rules admitted by the tolerant path despite the strict
	// terminal-action gate. Reported UNCONDITIONALLY when the hook is wired —
	// an explicit 0 on a healthy node, so an alert on `> 0` can distinguish
	// "none admitted" from "the exporter stopped reporting this series". ABSENT
	// when unwired: a hardcoded 0 from a process that never consulted the
	// active config is a false all-clear.
	if c.deps.natLenientTerminalActionRulesFn != nil {
		c.emitConstMetric(ch, c.natRulesLenientTerminalAction,
			prometheus.GaugeValue, float64(len(c.deps.natLenientTerminalActionRulesFn())))
	}

	// #6807: quarantined route-maps. Reported UNCONDITIONALLY when the hook
	// is wired — a 0 must be published on a healthy box, or an alert on
	// `> 0` can never distinguish "no quarantine" from "the exporter stopped
	// reporting this series".
	if c.deps.frrQuarantinedRouteMapsFn != nil {
		c.emitConstMetric(ch, c.frrRouteMapsQuarantined,
			prometheus.GaugeValue, float64(len(c.deps.frrQuarantinedRouteMapsFn())))
	}
	// #8363: same publish-an-explicit-0 discipline. A narrowed chain is not a
	// withdrawal, so it gets its own series rather than inflating the
	// quarantine gauge, whose documented meaning is that routes are being
	// DENIED.
	if c.deps.frrNarrowedPolicyChainsFn != nil {
		c.emitConstMetric(ch, c.frrPolicyChainsNarrowed,
			prometheus.GaugeValue, float64(len(c.deps.frrNarrowedPolicyChainsFn())))
	}
	if c.deps.frrNarrowedPolicyChainsDenySafeFn != nil {
		c.emitConstMetric(ch, c.frrPolicyChainsNarrowedDenySafe,
			prometheus.GaugeValue, float64(len(c.deps.frrNarrowedPolicyChainsDenySafeFn())))
	}
	if c.deps.frrNarrowedPolicyChainShapesFn != nil {
		shapes := c.deps.frrNarrowedPolicyChainShapesFn()
		for _, shape := range []string{"empty", "fall-through", "match-all", "quarantined", "terminating-default", "unknown"} {
			c.emitConstMetric(ch, c.frrPolicyChainsNarrowedShape,
				prometheus.GaugeValue, float64(shapes[shape]), shape)
		}
	}

	// #4899: IPsec DHCP-lease-change rebind-pending is a control-plane
	// signal (the daemon re-renders swanctl even in config-only mode) —
	// emit it BEFORE the dataplane gate so a stale-local_addrs tunnel that
	// cannot re-establish stays visible even when the dataplane is not
	// loaded.
	if c.deps.ipsecRebindPendingFn != nil {
		v := 0.0
		if c.deps.ipsecRebindPendingFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.ipsecRebindPending,
			prometheus.GaugeValue, v)
	}

	// #11530: emit the retry-debt signal before the dataplane gate; a helper
	// publish may have succeeded even though its FIB invalidation is still owed.
	if c.deps.interfaceLinkSnapshotPendingFn != nil {
		v := 0.0
		if c.deps.interfaceLinkSnapshotPendingFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.interfaceLinkSnapshotPending,
			prometheus.GaugeValue, v)
	}

	// #6802: host-inbound conntrack revocation is a control-plane signal (the
	// daemon rebuilds the kernel host-inbound table and reconciles conntrack
	// even in config-only mode) — emit it BEFORE the dataplane gate so a
	// now-denied host service that is still reachable over an established
	// kernel connection stays visible even when the dataplane is not loaded.
	if c.deps.hostInboundConntrackRevocationOwedFn != nil {
		v := 0.0
		if c.deps.hostInboundConntrackRevocationOwedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.hostInboundConntrackRevocationPending,
			prometheus.GaugeValue, v)
	}
	if c.deps.hostInboundConntrackFlushFailuresFn != nil {
		c.emitConstMetric(ch, c.hostInboundConntrackRevocationFailures,
			prometheus.CounterValue,
			float64(c.deps.hostInboundConntrackFlushFailuresFn()))
	}
	if c.deps.hostInboundTCPlooseDisabledFn != nil {
		v := 0.0
		if c.deps.hostInboundTCPlooseDisabledFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.hostInboundTCPlooseDisabled,
			prometheus.GaugeValue, v)
	}
	if c.deps.hostInboundTCPloosePostureFailuresFn != nil {
		c.emitConstMetric(ch, c.hostInboundTCPloosePostureFailures,
			prometheus.CounterValue,
			float64(c.deps.hostInboundTCPloosePostureFailuresFn()))
	}
	if c.deps.snmpTrapStatsFn != nil {
		enqueued, sent, dropped := c.deps.snmpTrapStatsFn()
		c.emitConstMetric(ch, c.snmpTrapsEnqueued, prometheus.CounterValue, float64(enqueued))
		c.emitConstMetric(ch, c.snmpTrapsSent, prometheus.CounterValue, float64(sent))
		c.emitConstMetric(ch, c.snmpTrapsDropped, prometheus.CounterValue, float64(dropped))
	}

	// #6800: managed-service reload debt. Emitted BEFORE the dataplane gate for
	// the same reason as the two series above — rsyslog forwarding and chrony
	// time sync are reconciled in config-only mode too, so a node whose
	// dataplane never loaded is exactly the node whose stale logging pipeline
	// most needs to be visible. Keys are sorted so the sample order is stable
	// across scrapes (Go map iteration is not).
	if c.deps.managedServiceReloadOwedFn != nil {
		owed := c.deps.managedServiceReloadOwedFn()
		for _, svc := range sortedKeys(owed) {
			v := 0.0
			if owed[svc] {
				v = 1
			}
			c.emitConstMetric(ch, c.managedServiceReloadPending,
				prometheus.GaugeValue, v, svc)
		}
	}
	if c.deps.managedServiceReloadFailuresFn != nil {
		failures := c.deps.managedServiceReloadFailuresFn()
		for _, svc := range sortedKeys(failures) {
			c.emitConstMetric(ch, c.managedServiceReloadFailures,
				prometheus.CounterValue, float64(failures[svc]), svc)
		}
	}

	// #11806: remote archive debt and transfer failures are reported before
	// the dataplane gate; a current-config DR copy is owed independently of
	// dataplane readiness.
	if c.deps.remoteArchiveStatusFn != nil {
		pending, failures := c.deps.remoteArchiveStatusFn()
		c.emitConstMetric(ch, c.remoteArchivePendingSites,
			prometheus.GaugeValue, float64(pending))
		c.emitConstMetric(ch, c.remoteArchiveFailures,
			prometheus.CounterValue, float64(failures))
	}

	// #7615: emitted BEFORE the dataplane gate for the same reason as their
	// siblings above — every one of these repairs runs in config-only mode too,
	// and a node whose dataplane never came up is exactly the node whose
	// unpaid retry debt most needs to be visible.
	for _, s := range []struct {
		fn   func() bool
		desc *prometheus.Desc
	}{
		{c.deps.raDeadSenderPendingFn, c.raDeadSenderPending},
		{c.deps.proxyARPUnresolvedFn, c.proxyARPUnresolved},
		{c.deps.fabricOverlayMissingFn, c.fabricOverlayMissing},
		{c.deps.managementListenerDownFn, c.managementListenerDown},
	} {
		if s.fn == nil {
			continue
		}
		v := 0.0
		if s.fn() {
			v = 1
		}
		c.emitConstMetric(ch, s.desc, prometheus.GaugeValue, v)
	}

	// #8195: the per-listener state set. Emitted from the SAME
	// sysservices.Listeners snapshot `show system services` renders, so the
	// metric and the CLI can never disagree about a listener's state — the
	// failure one surface over that #8183 was about.
	if c.deps.managementListenersFn != nil {
		ls := c.deps.managementListenersFn()
		for _, row := range ls.SurfaceRows() {
			// Every state gets a series, not just the current one. A state set
			// that emitted only the active state would make an alert on
			// `state{state="failed"} == 1` silently un-evaluable while the
			// listener is healthy, because the series would not exist — the
			// absent-series-reads-as-healthy trap.
			for _, st := range []struct {
				name string
				want sysservices.State
			}{
				{"listening", sysservices.StateListening},
				{"failed", sysservices.StateFailed},
				{"disabled", sysservices.StateDisabled},
				{"stale", sysservices.StateStale},
			} {
				v := 0.0
				if row.L.State == st.want {
					v = 1
				}
				c.emitConstMetric(ch, c.managementListenerState,
					prometheus.GaugeValue, v, row.Surface, row.L.Addr, st.name)
			}
		}
	}

	// #8397: emitted BEFORE the dataplane gate, deliberately. The question
	// "has this helper been crashing?" is most worth answering when the
	// dataplane is NOT currently loaded, and gating it behind a load check
	// would blank the counter in exactly that case.
	c.collectHelperCrashEpisodes(ch)
	c.collectForwardingSupported(ch)
	c.collectIpsecCaptureWitness(ch)

	// #3780: scheduler republish-failure is a control-plane signal (the
	// policy scheduler runs even in config-only mode) — emit it BEFORE
	// the dataplane gate so stale enforcement past a schedule window
	// stays visible even when the dataplane is not loaded.
	if c.deps.schedulerRepublishFailedFn != nil {
		v := 0.0
		if c.deps.schedulerRepublishFailedFn() {
			v = 1
		}
		c.emitConstMetric(ch, c.schedulerRepublishFailed,
			prometheus.GaugeValue, v)
	}
	if c.deps.schedulerRepublishStaleSecondsFn != nil {
		c.emitConstMetric(ch, c.schedulerRepublishStale,
			prometheus.GaugeValue, c.deps.schedulerRepublishStaleSecondsFn())
	}
	if c.deps.schedulerRepublishFailClosedFn != nil {
		v := 0.0
		if c.deps.schedulerRepublishFailClosedFn() {
			v = 1
		}
		// Preserve the old series as a deprecated alias for existing alerts.
		c.emitConstMetric(ch, c.schedulerRepublishFailOpenStale,
			prometheus.GaugeValue, v)
		c.emitConstMetric(ch, c.schedulerRepublishFailClosed,
			prometheus.GaugeValue, v)
	}

	// #2050: dynamic-address feed staleness is a control-plane signal (the
	// feed manager runs even in config-only mode) — emit it BEFORE the
	// dataplane gate so a frozen enforced address set stays visible when the
	// dataplane is not loaded.
	if c.deps.feedsFn != nil {
		now := time.Now()
		for name, info := range c.deps.feedsFn() {
			secs := -1.0
			if !info.LastSuccess.IsZero() {
				secs = now.Sub(info.LastSuccess).Seconds()
			}
			c.emitConstMetric(ch, c.feedSecondsSinceSuccess,
				prometheus.GaugeValue, secs, name)
			stale := 0.0
			if !info.StaleSince.IsZero() {
				stale = 1
			}
			c.emitConstMetric(ch, c.feedStale,
				prometheus.GaugeValue, stale, name)
			c.emitConstMetric(ch, c.feedShrinkRefusalsTotal,
				prometheus.CounterValue, float64(info.ShrinkRefusalCount), name)
			shrinkRefused := 0.0
			if info.ShrinkRefused {
				shrinkRefused = 1
			}
			c.emitConstMetric(ch, c.feedShrinkRefused,
				prometheus.GaugeValue, shrinkRefused, name)
			publicationDebt := 0.0
			if info.PublicationDebt {
				publicationDebt = 1
			}
			c.emitConstMetric(ch, c.feedPublicationDebt,
				prometheus.GaugeValue, publicationDebt, name)
		}
	}

	// #9165: remote-syslog drop counters. Control-plane — the syslog clients
	// run whether or not the dataplane is loaded, and a box that failed to
	// load its dataplane is exactly the box whose logs an operator needs, so
	// this is emitted BEFORE the dataplane gate.
	c.collectSyslogDrops(ch)
	// #19508: local audit-log (event-mode security log and flow traceoptions)
	// loss, queue-drop, rotation-failure, and recovery counters. Emitted
	// before the dataplane gate alongside remote syslog drops.
	c.collectAuditLogStats(ch)
	c.collectBMPForwardingStats(ch)

	// #2464: per-collector flow-export write-health is a control-plane
	// signal — the exporters run independent of the dataplane — so emit it
	// BEFORE the dataplane gate. A collector that has gone unreachable must
	// stay visible even when the dataplane is not loaded.
	c.collectFlowExportMetrics(ch)
	c.collectFlowExportSamplingMetrics(ch)
	// #9166: flow-export BUILD health, beside the write health above. The
	// write-health family is omitted when the health slice is empty, which is
	// exactly what a failed build produces — so on its own it cannot tell a
	// dead exporter from an unconfigured box.
	c.collectFlowExportBuildState(ch)

	// #3361: kernel nftables host-inbound DROP counters, per zone/family. The
	// `inet xpf_hostinbound` chain is installed by the daemon INDEPENDENT of
	// dataplane load state (applyConfig runs it even in a config-only / degraded
	// boot), and it actively DROPS host-bound control-plane traffic. So this is a
	// control-plane signal — emit it BEFORE the dataplane gate so the kernel-deny
	// series stays visible exactly in the degraded boot where the dataplane is
	// unloaded but the deny chain is still dropping (the blind spot this metric
	// exists to close). ReadHostInboundDenyCounters reads nft via netlink and has
	// no dataplane dependency.
	c.collectHostInboundKernelDenies(ch)

	// #4146: the fine `to-zone junos-host` DENY drop counters on the same kernel
	// `inet xpf_hostinbound` chain. Installed INDEPENDENT of dataplane load (they
	// enforce the direct host-bound path the kernel delivers), so — like the deny
	// counters above — emit BEFORE the dataplane gate so the series stays visible
	// in a config-only / degraded boot.
	c.collectHostInboundJunosHostDenies(ch)

	// #4759: the GLOBAL ICMP-error / ND ACCEPT counters on the same kernel
	// `inet xpf_hostinbound` chain. These control-message accepts are admitted
	// regardless of any per-zone host-inbound service set and are installed
	// INDEPENDENT of dataplane load, so — like the deny counters above — emit them
	// BEFORE the dataplane gate so the accept series stays visible in a
	// config-only / degraded boot. Aggregate (global rules, not per-zone).
	c.collectHostInboundICMPNDAccepts(ch)

	// #5806: zones whose configured screen profile does NOT resolve. The active
	// config claims a screen is attached while the dataplane enforces none of it
	// (tolerant load / HA config-sync / rolling upgrade can reach this state),
	// and until now the only DATAPLANE-RUNTIME signal was a rate-limited WARN —
	// the issue's acceptance criterion is explicitly that one warning must not be
	// the sole signal. (Other reporting exists: tolerant-load configuration
	// warnings and daemon logging. The precise claim is about the runtime WARN,
	// which #6860 shows cannot fire at all when NO profile resolves.)
	// Config-derived and independent of dataplane load, so emit it BEFORE
	// the dataplane gate: a config-only / degraded boot is exactly when an
	// unenforced security control must stay visible.
	c.collectScreenUnresolvedProfileZones(ch)
	c.collectScreenInertProfileZones(ch)

	// #3698: configured host-inbound-enforcing zones currently in the transient
	// fail-open admit window (a non-lifeline interface but no resolvable address
	// yet, so no kernel host-inbound deny is scoped to them). Config-derived and
	// independent of dataplane load, so emit it BEFORE the dataplane gate — the
	// window can be open in a config-only / degraded boot too, and that is exactly
	// when it must stay visible.
	//
	// KEEP THIS COMMENT ADJACENT TO ITS CALL (#6839 round 2): the #5806 call above
	// was inserted between this block and this line, so the #3698 rationale read
	// as the rationale for the #5806 emit and this call was left bare.
	c.collectHostInboundAddresslessZones(ch)

	// #3710: the per-interface/per-family refinement of the addressless-zone
	// signal above. A MIXED zone collapses to "scoped" at zone granularity the
	// moment ANY interface resolves ANY address, hiding a DHCP-pending unit beside
	// an addressed sibling, or the v6 side of a dual-stack edge whose v6 lease
	// lands after v4. Config-derived and independent of dataplane load, so emit it
	// BEFORE the dataplane gate like the zone-level signal.
	c.collectHostInboundAddresslessInterfaces(ch)

	// #3718 (Option B): firewall-local addresses reachable from multiple zones
	// with differing host-inbound service sets (order-dependent kernel verdict).
	// Config-derived and independent of dataplane load — and, unlike the
	// addressless window, NOT self-healing — so emit it BEFORE the dataplane gate
	// so it stays visible in a config-only / degraded boot too.
	c.collectHostInboundAmbiguousAddresses(ch)

	// #7991: cross-routing-instance L3 overlap combined with PBR `then
	// routing-instance` — the combination the STRICT commit path refuses (#7924)
	// and a tolerant / peer-synced load admits. Config-derived, and NOT
	// self-healing, so it belongs above the dataplane gate for the same reason
	// #3718 does: it is exactly the degraded/config-only boot on which an
	// operator most needs to discover the state, and below the gate the series
	// would vanish there.
	c.collectVRFOverlapPBRAdmitted(ch)
	// #11060: tolerant-load RI device conflicts remain unbound after compile
	// quarantine; report them independently of dataplane load so the default-
	// routing disposition cannot disappear on a degraded/config-only boot.
	c.collectRIMemberDeviceConflicts(ch)

	// #4422: kernel nftables lo0 loopback input-filter `then count` hits. The
	// `inet xpf_lo0` chain is installed by the daemon INDEPENDENT of dataplane
	// load state and keeps counting host-inbound loopback traffic in a
	// config-only / degraded boot, so emit it BEFORE the dataplane gate — the
	// counts are DISTINCT from the userspace fast-path xpf_filter_hits_total.
	c.collectLo0Counters(ch)

	// #4422/#7422/#11440: PBR/FBF desired-rule, build-health, and kernel
	// readback gauges. The desired set and degraded count are config-derived
	// and emitted before the dataplane gate; netlink readback metrics are omitted
	// together if either address family cannot be listed.
	c.collectPBRStatus(ch)

	// #6843 R1: per-zone traffic, emitted BEFORE the dataplane gate. The
	// xpf_zone_counters_unpopulated_zones gauge is documented as ALWAYS emitted
	// so `> 0` is alertable and its absence cannot be confused with a scrape
	// that failed to run — but below the gate that promise breaks exactly when
	// it matters most: on a degraded or config-only boot no sample is emitted at
	// all, so the alert silently stops evaluating precisely when per-zone volume
	// is most unavailable. The collector is config-derived (it counts every
	// configured zone as unpopulated when there is no apply result or no loaded
	// dataplane), so it degrades correctly above the gate, like collectPBRStatus
	// and the lo0/host-inbound families hoisted above for the same reason.
	// #3462 ordering, restated at the new position: a GENUINE per-zone read
	// failure bumps counterReadErrors, and the deferred emitCounterReadErrors at
	// the top of Collect runs at function exit — after this — so a failure this
	// scrape is reflected in THIS scrape's xpf_counter_read_errors_total rather
	// than lagging one behind. Moving the collector earlier preserves that: it
	// is still upstream of the deferred emit.
	c.collectZoneCounters(ch, c.deps.dp)

	dp := c.deps.dp
	var userspaceStatus *dpuserspace.ProcessStatus
	if dp != nil && dp.IsLoaded() {
		// One fetched snapshot is shared with the forwarding summary and all
		// userspace metric families below; do not issue a second Status RPC.
		userspaceStatus = fetchUserspaceStatus(dp)
	}
	c.collectFwdStatus(ch, dp, userspaceStatus)
	// #18685: emitted whether or not the helper answered, because a helper
	// that has stopped answering is exactly what these report.
	c.collectHelperLiveness(ch, dp)
	// #8321 finding 14: the CONTROL-PLANE collectors run BEFORE the dataplane
	// gate below, because none of them reads dataplane state and all of them
	// matter most when the dataplane is absent.
	//
	// They sat after `if dp == nil || !dp.IsLoaded() { return }`, so on a
	// config-only boot or a degraded dataplane the daemon's uptime, DHCP lease
	// and DDNS metrics vanished from monitoring at exactly the moment an
	// operator is trying to work out what happened. A metric that disappears
	// during the incident it would explain is worse than one that was never
	// added: its absence reads as "nothing to report".
	//
	// Verified dataplane-independent before hoisting -- none of the four
	// references `c.deps.dp`, `IsLoaded` or the dataplane package (they live in
	// metrics_system.go and read the config store, the DHCP client and the DDNS
	// state). That check is what makes this a hoist rather than a behaviour
	// change: on a LOADED dataplane the emitted set is byte-identical, just
	// earlier in the scrape.
	c.collectDHCPMetrics(ch)
	c.collectDDNSMetrics(ch)
	c.collectSurfaceADDNSMetrics(ch)
	c.collectPCPMetrics(ch)
	c.collectNATAttributionMetrics(ch)
	c.collectSystemMetrics(ch)
	c.collectClusterRGMemberShimDebt(ch)
	c.collectClusterGARPBurstErrors(ch)
	c.collectInterfaceHWDrops(ch)
	if dp != nil {
		c.emitHATakeoverReadiness13301(ch, dp)
	}

	if dp == nil || !dp.IsLoaded() {
		return
	}

	c.collectGlobalCounters(ch, dp)
	c.collectInterfaceCounters(ch, dp)
	c.collectPolicyCounters(ch, dp)
	c.collectFilterCounters(ch, dp, userspaceStatus)
	// #3464: emit the per-interface scrape-error counter AFTER
	// collectInterfaceCounters has run, so a read failure this scrape is
	// reflected in THIS scrape's xpf_interface_counter_read_errors_total. Kept
	// separate from the security-counter total emitted just below.
	c.emitInterfaceCounterReadErrors(ch)
	// #5046: collect NAT pool metrics on the loaded path — a ReadNATPortCounter
	// failure bumps counterReadErrors. The deferred emitCounterReadErrors at the
	// top of Collect runs at function exit, AFTER this, so the bump is reflected
	// in THIS scrape's xpf_counter_read_errors_total rather than lagging a scrape
	// behind (the #3462 ordering the other counter collectors follow). #5045: the
	// scrape-error sample is no longer emitted from an explicit call here — the
	// deferred emit covers this normal-completion path AND the unloaded early
	// return above with exactly one emission per scrape.
	c.collectNATPoolMetrics(ch, dp, userspaceStatus)
	c.collectSessionGaugesContext(ctx, ch, dp)
	c.collectUserspaceStatus(ch, userspaceStatus)
	if userspaceStatus == nil {
		if eventStream := fetchUserspaceEventStreamStatus(dp); eventStream != nil {
			c.emitUserspaceEventStreamStatus(ch, *eventStream)
		}
	}
	// #6845: a top-level status-derived signal, emitted only when a status was
	// actually read — see emitZoneCounterOverflow for why its absence and its 0
	// mean different things.
	c.emitZoneCounterOverflow(ch, userspaceStatus)
	// #13293: userspace screen flood counters and flood-slot overflow share
	// the already-fetched helper status snapshot.
	c.emitZoneFloodCounters(ch, userspaceStatus, c.deps.activeConfig())
	// #9040: the degraded-path drop reasons, same status pointer and the same
	// emitted-only-if-read contract.
	c.emitDegradedPathCounters(ch, userspaceStatus)
	c.collectUserspaceL2Stats(ch, userspaceStatus)
}

func policyCounterID(policySetID uint32, ruleIndex int) uint32 {
	return dpuserspace.PolicyCounterID(policySetID, uint32(ruleIndex))
}

// collectHelperCrashEpisodes emits #8397's
// xpf_dataplane_helper_crash_episodes_total.
// Extracted from Collect rather than left inline so it can be driven on its
// own. The behaviour worth binding is a three-way distinction: a positive
// readiness-reached-helper exit count emits its value, 0 such exits emits 0,
// and NO SOURCE emits nothing at all — because a daemon with no dataplane
// accessor knows "unknown", not "never crashed".
func (c *xpfCollector) collectHelperCrashEpisodes(ch chan<- prometheus.Metric) {
	if c.deps.helperCrashEpisodesFn == nil {
		return
	}
	c.emitConstMetric(ch, c.helperCrashEpisodesTotal,
		prometheus.CounterValue, float64(c.deps.helperCrashEpisodesFn()))
}

// collectForwardingSupported emits #8447's xpf_dataplane_forwarding_supported.
//
// Extracted like its #8397 neighbour so the three-way distinction is drivable:
// forwarding -> 1, disarmed -> 0, and NO SOURCE -> nothing at all. The last is
// the one that matters: a daemon with no dataplane accessor does not know
// whether forwarding is live, and emitting 1 there would assert that it is --
// turning "we cannot see" into "everything is fine", which is the exact reading
// #8447 is about.
func (c *xpfCollector) collectForwardingSupported(ch chan<- prometheus.Metric) {
	if c.deps.forwardingSupportedFn == nil {
		return
	}
	v := 0.0
	if c.deps.forwardingSupportedFn() {
		v = 1
	}
	c.emitConstMetric(ch, c.forwardingSupported, prometheus.GaugeValue, v)
}
