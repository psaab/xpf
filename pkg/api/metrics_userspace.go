package api

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/dataplane/mgmtview"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// fetchUserspaceStatus performs the SINGLE per-scrape userspace-dp control-
// socket Status() round trip whose result is shared by every collector that
// consumes it (collectFilterCounters + collectUserspaceStatus). #5317: before
// this each of those collectors issued its own Status() request, so one
// /metrics scrape did two serialized `status` RPCs on the control socket —
// doubling contention with session installs during bulk sync (CLAUDE.md
// "Control socket contention"). Fetching once also gives both metric families a
// COHERENT snapshot instead of two A/B-skewed reads.
//
// Returns nil when the dataplane does not expose a Status() surface OR the
// round trip failed. Both collectors degrade to their prior no-status behavior
// on nil — collectFilterCounters skips the userspace merge (empty term index,
// map path unaffected), collectUserspaceStatus emits nothing — identical to when
// each fetched Status() itself.
func fetchUserspaceStatus(dp apiRuntimeDataPlane) *dpuserspace.ProcessStatus {
	// #2114/#6743-F1: probe the PUBLISHED BACKEND, not the daemon's live
	// indirection — the indirection declares only apiRuntimeDataPlane, so
	// asserting Status() on it returns !ok for a healthy userspace helper
	// and suppresses every userspace metric family. Unwrap is the identity
	// for a plain backend, nil once the daemon has disowned one.
	provider, ok := mgmtview.Probe(dp).(interface {
		Status() (dpuserspace.ProcessStatus, error)
	})
	if !ok {
		return nil
	}
	status, err := provider.Status()
	if err != nil {
		return nil
	}
	return &status
}

// fetchUserspaceEventStreamStatus reads daemon-owned event-stream counters
// separately from helper status, so their series remain available while the
// helper is down.
func fetchUserspaceEventStreamStatus(dp apiRuntimeDataPlane) *dpuserspace.EventStreamStatus {
	provider, ok := mgmtview.Probe(dp).(interface {
		UserspaceEventStreamStatus() dpuserspace.EventStreamStatus
	})
	if !ok {
		return nil
	}
	status := provider.UserspaceEventStreamStatus()
	return &status
}

// #709 + #869: single Status() call per scrape, then dispatch to
// CoS owner profile + worker runtime collectors.  Both features need
// the same ProcessStatus; calling Status() twice per scrape is
// wasteful on the userspace-dp control socket. #5317: the round trip is
// now performed ONCE by Collect (via fetchUserspaceStatus) and the snapshot
// passed in here, shared with collectFilterCounters — a nil pointer means the
// helper exposes no Status() surface or the single round trip failed, so this
// collector emits nothing (the prior status-error behavior).
func (c *xpfCollector) collectUserspaceStatus(ch chan<- prometheus.Metric, statusPtr *dpuserspace.ProcessStatus) {
	if statusPtr == nil {
		return
	}
	status := *statusPtr
	c.emitUserspaceNptv6(ch, status)
	c.emitUserspaceMPLS(ch, status)
	c.emitCoSTelemetry(ch, &status)
	c.emitWorkerRuntime(ch, status)
	c.emitSessionGCMetrics(ch, status)
	c.emitUserspaceDynamicBufferMetrics(ch, status)
	c.emitUserspaceStatus13280(ch, status)
	c.emitUserspaceIoUring13292(ch, status)
	c.emitUserspaceDPI19583(ch, status)
	c.emitUserspaceEventStream(ch, status)
	c.emitBindingActiveFlowCount(ch, status)
	c.emitBindingFlowCacheEvictionsByArm(ch, status)
	c.emitBindingTXCompletionTelemetry(ch, status)
	c.emitBindingKernelRXRingFull(ch, status)
	c.emitBindingVMinThrottleCounters(ch, status)
	c.emitBindingFragmentOverlapCounters(ch, status)
	c.emitBindingUMEMFrames(ch, status)
	c.emitBindingSlowPathReinjectCounters(ch, status)
	c.emitUserspaceSlowPathStatus(ch, status)
	c.emitCoSActiveFlowCount(ch, &status)
	c.emitThreeColorPolicerCounters(ch, status)
	c.emitUserspaceSourceNATPoolMetrics(ch, status)
	c.emitFairnessRSSGauges(ch, status)
	c.emitFairnessThroughputGauges(ch, status)
	c.emitNeighborWarmCounters(ch, status)
	c.emitIpsecSaCounters(ch, status)
	c.emitNeighborColdStartCapture(ch, status)
	c.emitWireguardTelemetry(ch, status)
	c.emitPolicyContentRejected(ch, status)
	c.emitZoneIDCollision(ch, status)
	c.emitSnapshotPolicyMismatch(ch, status)
	c.emitRejectObservability(ch, status)
	c.emitFabricSkipCounters(ch, status)
	c.emitLearnedRouteImportCapped(ch, status)
	c.emitDropClassCounters(ch, status)
	c.emitUserspaceScreenStateMetrics(ch, status)
	c.emitFabricTrustBoundaryCounters(ch, status)
	c.emitUserspaceMapsSyncTelemetry(ch, status)
}

// emitDropClassCounters exposes per-binding drop-class counters as aggregate
// process-level Prometheus series: martian-destination NoRoute drops,
// over-limit IPv6 extension-header fail-closed drops, #10686 IPv4-mapped /
// compatible IPv6 ingress drops, invalid UMEM slices, unknown VLAN identities,
// and destination-MAC admission drops. Each value is summed across bindings
// and emitted without labels. All six are emitted unconditionally so 0 is a
// real "no such drops" signal, not an absent series.
func (c *xpfCollector) emitDropClassCounters(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	var martian, dnsIllegalReply, ipv6ExtHeader, v4MappedIPv6, umemSlice, unknownVLAN, dstMAC, pmechDecapHoldRefused uint64
	var transitOutputFilter, transitSourceMartian, transitIPSecFence, transitL2Group, forwardBuildFailures, noEgressBinding uint64
	for _, b := range status.Bindings {
		martian += b.MartianDropped
		dnsIllegalReply += b.DNSIllegalReplyDropped
		ipv6ExtHeader += b.IPv6ExtHeaderDropped
		v4MappedIPv6 += b.V4MappedIPv6Dropped
		umemSlice += b.UMEMSliceDropped
		unknownVLAN += b.UnknownVLANDropped
		dstMAC += b.DstMACDropped
		pmechDecapHoldRefused += b.PMechDecapHoldRefused
		transitOutputFilter += b.TransitOutputFilterDrops
		transitSourceMartian += b.TransitSourceMartianDrops
		transitIPSecFence += b.TransitIPSecFenceDrops
		transitL2Group += b.TransitL2GroupDrops
		forwardBuildFailures += b.ForwardBuildFailures
		noEgressBinding += b.NoEgressBindingDrops
	}
	c.emitConstMetric(ch, c.userspaceMartianDropped, prometheus.CounterValue, float64(martian))
	c.emitConstMetric(ch, c.userspaceDNSIllegalReplyDropped, prometheus.CounterValue, float64(dnsIllegalReply))
	c.emitConstMetric(ch, c.userspaceIPv6ExtHeaderDropped, prometheus.CounterValue, float64(ipv6ExtHeader))
	c.emitConstMetric(ch, c.userspaceV4MappedIPv6Dropped, prometheus.CounterValue, float64(v4MappedIPv6))
	c.emitConstMetric(ch, c.userspaceUMEMSliceDropped, prometheus.CounterValue, float64(umemSlice))
	c.emitConstMetric(ch, c.userspaceUnknownVLANDropped, prometheus.CounterValue, float64(unknownVLAN))
	c.emitConstMetric(ch, c.userspaceDstMACDropped, prometheus.CounterValue, float64(dstMAC))
	c.emitConstMetric(ch, c.userspacePMechDecapHoldRefused, prometheus.CounterValue, float64(pmechDecapHoldRefused))
	c.emitConstMetric(ch, c.userspaceTransitOutputFilterDrops, prometheus.CounterValue, float64(transitOutputFilter))
	c.emitConstMetric(ch, c.userspaceTransitSourceMartianDrops, prometheus.CounterValue, float64(transitSourceMartian))
	c.emitConstMetric(ch, c.userspaceTransitIPSecFenceDrops, prometheus.CounterValue, float64(transitIPSecFence))
	c.emitConstMetric(ch, c.userspaceTransitL2GroupDrops, prometheus.CounterValue, float64(transitL2Group))
	c.emitConstMetric(ch, c.userspaceForwardBuildFailures, prometheus.CounterValue, float64(forwardBuildFailures))
	c.emitConstMetric(ch, c.userspaceNoEgressBindingDrops, prometheus.CounterValue, float64(noEgressBinding))
}

// emitFabricSkipCounters exposes the #3773 (M13) fabric-link skip
// diagnostics: a fabric link dropped during a forwarding build/refresh for a
// MALFORMED value (invalid parent ifindex / unparseable peer address /
// non-empty unparseable local|peer MAC) vs an UNRESOLVED peer/local MAC (empty
// MAC awaiting neighbor/interface resolution — the expected SyncFabricState
// transient). Both emitted unconditionally so a 0 is a real "no fabric
// skipped" signal rather than an absent series.
func (c *xpfCollector) emitFabricSkipCounters(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	c.emitConstMetric(ch, c.fabricLinkSkippedMalformedTotal,
		prometheus.CounterValue,
		float64(status.FabricLinkSkippedMalformedTotal))
	c.emitConstMetric(ch, c.fabricLinkUnresolvedPeerTotal,
		prometheus.CounterValue,
		float64(status.FabricLinkUnresolvedPeerTotal))
}

// emitFabricTrustBoundaryCounters exposes packet drops attributed to the
// fabric trust boundary plus the current forwarding snapshot's ambiguous-zone
// count. Packet drops are summed across bindings; the configuration gauge is
// emitted from the helper's snapshot-level status.
func (c *xpfCollector) emitFabricTrustBoundaryCounters(
	ch chan<- prometheus.Metric,
	status dpuserspace.ProcessStatus,
) {
	var invalidStamp, unstampedIngress, ambiguousZone uint64
	for _, binding := range status.Bindings {
		invalidStamp += binding.InvalidFabricStampDrops
		unstampedIngress += binding.UnstampedFabricIngressDrops
		ambiguousZone += binding.AmbiguousFabricZoneDrops
	}
	c.emitConstMetric(ch, c.userspaceFabricInvalidStampDrops,
		prometheus.CounterValue,
		float64(invalidStamp))
	c.emitConstMetric(ch, c.userspaceFabricUnstampedIngressDrops,
		prometheus.CounterValue,
		float64(unstampedIngress))
	c.emitConstMetric(ch, c.userspaceFabricAmbiguousZoneDrops,
		prometheus.CounterValue,
		float64(ambiguousZone))
	c.emitConstMetric(ch, c.userspaceFabricAmbiguousZoneCount,
		prometheus.GaugeValue,
		float64(status.AmbiguousFabricZoneCount))
}

// emitRejectObservability exposes the #3657 source-split telemetry for
// explicit policy/filter rejects: sent replies, TX-frame budget drops,
// egress output-filter drops, and (#3661) rate-limit drops, each labeled
// source=policy|filter. These per-BindingStatus counters are summed across
// bindings. Zone `tcp-rst` session-miss resets share the rate-limit buckets
// but are not source-attributed, so the source split may be below the
// source-neutral aggregate xpf_userspace_reject_rate_limited_total. All eight
// series are emitted unconditionally so a 0 is a real "no explicit reject
// activity" signal.
func (c *xpfCollector) emitRejectObservability(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	var policySent, filterSent uint64
	var policyBudget, filterBudget uint64
	var policyOutputFilter, filterOutputFilter uint64
	var policyRateLimit, filterRateLimit uint64
	for _, b := range status.Bindings {
		policySent += b.PolicyRejectSent
		filterSent += b.FilterRejectSent
		policyBudget += b.PolicyRejectReplyBudgetDrops
		filterBudget += b.FilterRejectReplyBudgetDrops
		policyOutputFilter += b.PolicyRejectOutputFilterDrops
		filterOutputFilter += b.FilterRejectOutputFilterDrops
		policyRateLimit += b.PolicyRejectRateLimitDrops
		filterRateLimit += b.FilterRejectRateLimitDrops
	}
	emit := func(desc *prometheus.Desc, policy, filter uint64) {
		c.emitConstMetric(ch, desc, prometheus.CounterValue, float64(policy), "policy")
		c.emitConstMetric(ch, desc, prometheus.CounterValue, float64(filter), "filter")
	}
	emit(c.userspaceRejectSent, policySent, filterSent)
	emit(c.userspaceRejectReplyBudgetDrops, policyBudget, filterBudget)
	emit(c.userspaceRejectOutputFilterDrops, policyOutputFilter, filterOutputFilter)
	emit(c.userspaceRejectRateLimitedBySource, policyRateLimit, filterRateLimit)
}

// emitPolicyContentRejected exposes the #3261 0/1 gauge: 1 while the last
// userspace snapshot build carried unrepresentable policy content the helper
// integrity preflight rejects (previous-good retained / fresh-boot
// default-deny — never fail-open). Emitted unconditionally so 0 is a real
// "representable" signal, not an absent series.
func (c *xpfCollector) emitPolicyContentRejected(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	v := 0.0
	if len(status.LastSnapshotRejectReasons) > 0 {
		v = 1.0
	}
	c.emitConstMetric(ch, c.userspacePolicyContentRejected, prometheus.GaugeValue, v)
}

// emitZoneIDCollision exposes the #3719 0/1 gauge: 1 while the last userspace
// snapshot build quarantined one or more security zones whose StableZoneID
// collided (lenient / HA-sync / pre-#3075-persisted path). The dataplane is
// fail-closed (the later-sorting zone is dropped, never merged), but zone
// isolation is degraded until one zone is renamed. Emitted unconditionally so 0
// is a real "all zones distinct" signal, not an absent series.
func (c *xpfCollector) emitZoneIDCollision(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	v := 0.0
	if len(status.ZoneIDCollisions) > 0 {
		v = 1.0
	}
	c.emitConstMetric(ch, c.userspaceZoneIDCollision, prometheus.GaugeValue, v)
}

// emitSnapshotPolicyMismatch exposes the HARDENING (#15742 follow-up)
// helper-refusal counter and the last-applied policy-count gauge. Both
// are emitted unconditionally so 0 is a real "no mismatch / no policies"
// signal, not an absent series.
func (c *xpfCollector) emitSnapshotPolicyMismatch(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	// Nil-Desc safe: literal-constructed test collectors that never ran
	// descriptor init skip the samples (mirrors emitInvalidLabelValues).
	if c.userspaceSnapshotPolicyMismatch == nil || c.userspaceLastSnapshotPolicyCount == nil {
		return
	}
	c.emitConstMetric(ch, c.userspaceSnapshotPolicyMismatch, prometheus.CounterValue, float64(status.SnapshotPolicyMismatchTotal))
	c.emitConstMetric(ch, c.userspaceLastSnapshotPolicyCount, prometheus.GaugeValue, float64(status.LastSnapshotPolicyCount))
}

// emitWireguardTelemetry exposes the #1865 per-WG-tunnel telemetry
// rows. Every counter series is emitted unconditionally per configured
// tunnel — a 0 is a real "no drops" signal, not an absent series
// (matching the #1771 §2.6 convention) — EXCEPT the last-handshake
// gauge, which is absent until the first handshake completes (0 is the
// in-band "never" sentinel on the wire). The tunnel label is the
// tunnel NAME: stable across commits, unlike the positional
// tunnel_endpoint_id (#1873).
func (c *xpfCollector) emitWireguardTelemetry(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	for _, t := range status.WgTunnels {
		counter := func(desc *prometheus.Desc, v uint64, labels ...string) {
			c.emitConstMetric(ch, desc, prometheus.CounterValue, float64(v), labels...)
		}
		// Completions by role: role=responder is the helper's
		// hs_responses_created (the single responder-completion
		// increment site — session installed at msg2 creation).
		counter(c.wgHandshakesCompletedTotal, t.HsCompletionsInitiator, t.Tunnel, "initiator")
		counter(c.wgHandshakesCompletedTotal, t.HsResponsesCreated, t.Tunnel, "responder")
		counter(c.wgHandshakeInitiationsCreatedTotal, t.HsInitiationsCreated, t.Tunnel)
		counter(c.wgHandshakeInitiationBuildFailuresTotal, t.HsInitiationBuildFailures, t.Tunnel)
		counter(c.wgHandshakeRequestsArmedTotal, t.HsRequestsArmed, t.Tunnel)

		for _, r := range []struct {
			reason string
			v      uint64
		}{
			{"mac1_mismatch", t.HsRxDropsMac1Mismatch},
			{"malformed", t.HsRxDropsMalformed},
			{"crypto", t.HsRxDropsCrypto},
			{"unknown_peer", t.HsRxDropsUnknownPeer},
			{"stale_response", t.HsRxDropsStaleResponse},
			{"index_exhausted", t.HsRxDropsIndexExhausted},
			{"replayed_init", t.HsRxDropsReplayedInit},
			{"cookie_unsupported", t.HsRxCookieUnsupported},
			// #4094/#9908 responder under-load admission drops:
			// missing/bad MAC2 is challenged; valid-MAC2 admission
			// exhaustion is dropped before Noise and counted separately.
			{"under_load_no_mac2", t.HsRxUnderLoadNoMac2},
			{"under_load_admission", t.HsRxUnderLoadAdmissionDrops},
			{"cookie_reply_budget", t.HsCookieReplyBudgetDrops},
			{"unknown_type", t.RxUnknownType},
		} {
			counter(c.wgHandshakeRxDropsTotal, r.v, t.Tunnel, r.reason)
		}

		// #4094 PR-A responder cookie mechanism working signals: challenges
		// issued and primed peers that completed under load. #4094 PR-B adds
		// the initiator half — cookie-replies we consumed to arm a valid
		// MAC2 on our next initiation.
		counter(c.wgCookieRepliesTotal, t.HsCookieRepliesSent, t.Tunnel, "sent")
		counter(c.wgCookieRepliesTotal, t.HsRxUnderLoadMac2Ok, t.Tunnel, "mac2_ok")
		counter(c.wgCookieRepliesTotal, t.HsRxCookieConsumed, t.Tunnel, "consumed")

		counter(c.wgTransportPacketsTotal, t.EncapPackets, t.Tunnel, "encap")
		counter(c.wgTransportPacketsTotal, t.DecapPackets, t.Tunnel, "decap")
		counter(c.wgTransportBytesTotal, t.EncapBytes, t.Tunnel, "encap")
		counter(c.wgTransportBytesTotal, t.DecapBytes, t.Tunnel, "decap")
		counter(c.wgKeepalivesReceivedTotal, t.DecapKeepalives, t.Tunnel)

		for _, r := range []struct {
			reason string
			v      uint64
		}{
			{"malformed_header", t.DecapDropsMalformedHeader},
			{"unknown_session", t.DecapDropsUnknownSession},
			{"counter_ceiling", t.DecapDropsCounterCeiling},
			{"crypto", t.DecapDropsCrypto},
			{"replay", t.DecapDropsReplay},
			{"allowed_ips", t.DecapDropsAllowedIPs},
			{"malformed_inner", t.DecapDropsMalformedInner},
			{"buffer", t.DecapDropsBuffer},
			{"unsteered_port", t.RxUnsteeredTransportDrops},
			{"degraded_transit", t.RxDegradedTransitDrops},
			{"expired", t.DecapDropsExpired},
		} {
			counter(c.wgTransportDropsTotal, r.v, t.Tunnel, "decap", r.reason)
		}
		for _, r := range []struct {
			reason string
			v      uint64
		}{
			{"no_session", t.EncapDropsNoSession},
			{"unconfirmed", t.EncapDropsUnconfirmed},
			{"rekey_required", t.EncapDropsRekeyRequired},
			{"mtu", t.EncapMtuDrops},
			{"other", t.EncapDropsOther},
			{"expired", t.EncapDropsExpired},
		} {
			counter(c.wgTransportDropsTotal, r.v, t.Tunnel, "encap", r.reason)
		}

		for _, k := range []struct {
			kind string
			v    uint64
		}{
			{"handshake", t.HsSendErrors},
			{"transport", t.TransportSendErrors},
			{"tun_write", t.TunWriteErrors},
			{"tun_rx_no_endpoint", t.TunRxDropsNoEndpoint},
		} {
			counter(c.wgSendErrorsTotal, k.v, t.Tunnel, k.kind)
		}

		// #1888 S5 timer telemetry.
		counter(c.wgRekeysInitiatedTotal, t.RekeysInitiatedAge, t.Tunnel, "age")
		counter(c.wgRekeysInitiatedTotal, t.RekeysInitiatedDeadPeer, t.Tunnel, "dead_peer")
		counter(c.wgRekeysInitiatedTotal, t.RekeysInitiatedKeepaliveNoSession, t.Tunnel, "keepalive_no_session")
		counter(c.wgKeepalivesSentTotal, t.KeepalivesTxPassive, t.Tunnel, "passive")
		counter(c.wgKeepalivesSentTotal, t.KeepalivesTxPersistent, t.Tunnel, "persistent")
		counter(c.wgSessionsExpiredTotal, t.SessionsExpired, t.Tunnel)
		counter(c.wgHandshakeAttemptsAbortedTotal, t.PendingAbortedAttemptWindow, t.Tunnel)
		// #7936 endpoint resolver. Emitted for every WG tunnel, including one
		// with no DNS endpoints at all: a tunnel of IP literals starts no
		// resolver and reports zeros, and a zero series is the honest answer —
		// suppressing it would make "no resolver" and "resolver never ran"
		// indistinguishable from the absence of the metric.
		counter(c.wgEndpointResolutionsTotal, t.EndpointResolveOk, t.Tunnel, "ok")
		counter(c.wgEndpointResolutionsTotal, t.EndpointResolveFail, t.Tunnel, "fail")
		counter(c.wgEndpointResolutionsTotal, t.EndpointFamilyMismatch, t.Tunnel, "family_mismatch")
		counter(c.wgEndpointResolutionsTotal, t.EndpointChanged, t.Tunnel, "changed")

		// #1434 multi-peer: one confirmed-session gauge per peer,
		// labeled by tunnel + peer pubkey.
		for _, p := range t.Peers {
			confirmed := 0.0
			if p.SessionConfirmed {
				confirmed = 1.0
			}
			c.emitConstMetric(ch, c.wgSessionConfirmed, prometheus.GaugeValue, confirmed, t.Tunnel, p.PeerPubkeyHex)
		}
		if t.LastHandshakeUnixSecs > 0 {
			c.emitConstMetric(ch, c.wgLastHandshakeTimeSeconds,
				prometheus.GaugeValue,
				float64(t.LastHandshakeUnixSecs),
				t.Tunnel)
		}
	}
}

func (c *xpfCollector) emitThreeColorPolicerCounters(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	// #15680: the helper now publishes one row per (family, filter, term)
	// instance; Prometheus series are keyed by policer name only, so fold
	// the scoped rows back to name totals instead of emitting duplicate
	// series with the same label set.
	for _, p := range dpuserspace.AggregateThreeColorPolicerCountersByName(&status) {
		emitColor := func(color string, packets, bytes uint64) {
			c.emitConstMetric(ch, c.threeColorPolicerPacketsTotal,
				prometheus.CounterValue,
				float64(packets),
				p.Name,
				color)
			c.emitConstMetric(ch, c.threeColorPolicerBytesTotal,
				prometheus.CounterValue,
				float64(bytes),
				p.Name,
				color)
		}
		emitColor("green", p.GreenPackets, p.GreenBytes)
		emitColor("yellow", p.YellowPackets, p.YellowBytes)
		emitColor("red", p.RedPackets, p.RedBytes)
		c.emitConstMetric(ch, c.threeColorPolicerDropsTotal,
			prometheus.CounterValue,
			float64(p.DropPackets),
			p.Name)
		c.emitConstMetric(ch, c.threeColorPolicerDropBytes,
			prometheus.CounterValue,
			float64(p.DropBytes),
			p.Name)
	}
}

func (c *xpfCollector) emitUserspaceSourceNATPoolMetrics(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	occupancy := dpuserspace.SourceNATPoolOccupancy(status)
	emitted := make(map[string]struct{}, len(occupancy))
	for _, candidate := range status.SourceNATPools {
		if candidate.PoolName == "" {
			continue
		}
		if _, ok := emitted[candidate.PoolName]; ok {
			continue
		}
		pool, ok := occupancy[candidate.PoolName]
		if !ok {
			continue
		}
		emitted[candidate.PoolName] = struct{}{}
		labels := []string{pool.PoolName, pool.RuleName}
		c.emitConstMetric(ch, c.userspaceSNATPoolLiveFlows,
			prometheus.GaugeValue, float64(pool.LiveFlows), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolMaxTrackedFlows,
			prometheus.GaugeValue, float64(pool.MaxTrackedFlows), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolUsedPorts,
			prometheus.GaugeValue, float64(pool.UsedPorts), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolPersistentLeases,
			prometheus.GaugeValue, float64(pool.PersistentLeases), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolAllocationsTotal,
			prometheus.CounterValue, float64(pool.AllocationsTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolReusesTotal,
			prometheus.CounterValue, float64(pool.ReusesTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolPersistentAdmittedTotal,
			prometheus.CounterValue, float64(pool.PersistentAdmittedTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolPersistentDeclinedTotal,
			prometheus.CounterValue, float64(pool.PersistentDeclinedTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolExhaustionsTotal,
			prometheus.CounterValue, float64(pool.ExhaustionTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolIdleLeaseImportCapacityTotal,
			prometheus.CounterValue, float64(pool.IdleLeaseImportCapacityTotal), labels...)
		// #4800/#17036: emit each split denominator/contended pair together,
		// plus the legacy summed pair for one release.
		c.emitConstMetric(ch, c.userspaceSNATPoolFlowShardLockAcquisitionsTotal,
			prometheus.CounterValue, float64(pool.FlowShardLockAcquisitionsTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolFlowShardLockContendedTotal,
			prometheus.CounterValue, float64(pool.FlowShardLockContendedTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolLiveWriteLockAcquisitionsTotal,
			prometheus.CounterValue, float64(pool.LiveWriteLockAcquisitionsTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolLiveWriteLockContendedTotal,
			prometheus.CounterValue, float64(pool.LiveWriteLockContendedTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolLiveLockAcquisitionsTotal,
			prometheus.CounterValue, float64(pool.LiveLockAcquisitionsTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolLiveLockContendedTotal,
			prometheus.CounterValue, float64(pool.LiveLockContendedTotal), labels...)
		// #9392: paired production measures distinguish a healthy recycled
		// walk from the allocator cliff approaching pool exhaustion.
		c.emitConstMetric(ch, c.userspaceSNATPoolRecycleScanPopsTotal,
			prometheus.CounterValue, float64(pool.RecycleScanPopsTotal), labels...)
		c.emitConstMetric(ch, c.userspaceSNATPoolRecycleScanWalksTotal,
			prometheus.CounterValue, float64(pool.RecycleScanWalksTotal), labels...)
		c.emitUserspaceCGNATPoolMetrics(ch, pool, labels)
	}
}

func eventStreamBoolGauge(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func (c *xpfCollector) emitUserspaceEventStream(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	c.emitConstMetric(ch, c.userspaceEventStreamState,
		prometheus.GaugeValue, eventStreamBoolGauge(status.EventStreamConnected), "connected")
	c.emitConstMetric(ch, c.userspaceEventStreamState,
		prometheus.GaugeValue, float64(status.EventStreamSeq), "sequence")
	c.emitConstMetric(ch, c.userspaceEventStreamState,
		prometheus.GaugeValue, float64(status.EventStreamAcked), "acked_sequence")
	if status.EventStream == nil {
		return
	}
	es := status.EventStream
	c.emitUserspaceEventStreamStatus(ch, *es)
	c.emitConstMetric(ch, c.userspaceEventStreamProducerFramesTotal,
		prometheus.CounterValue, float64(status.EventStreamSent), "sent")
	c.emitConstMetric(ch, c.userspaceEventStreamProducerFramesTotal,
		prometheus.CounterValue, float64(status.EventStreamDropped), "dropped")
	// #2381: I/O cycles in which the helper hit the write-backlog cap and
	// stopped draining the bounded channel (stalled daemon reader). Surfaced
	// under the producer metric with a distinct "write_stalled" label so a
	// wedged consumer is observable instead of silently OOMing the helper.
	c.emitConstMetric(ch, c.userspaceEventStreamProducerFramesTotal,
		prometheus.CounterValue, float64(status.EventStreamWriteStalls), "write_stalled")
	// #2382: accepted RT_FLOW / dataplane-telemetry frames evicted from the
	// helper's replay buffer when it wrapped at capacity before the daemon
	// ACKed them. These were counted under the "sent" label at enqueue but are
	// permanently lost — a real telemetry-loss signal. Surfaced under the
	// producer metric with a distinct "replay_evicted" label so the loss is
	// observable (it is NOT ACK-trim, which is normal acknowledged removal).
	c.emitConstMetric(ch, c.userspaceEventStreamProducerFramesTotal,
		prometheus.CounterValue, float64(status.EventStreamReplayEvictions), "replay_evicted")
	// #2959: MSG_ACK control frames rejected because the daemon ACKed a
	// sequence outside the valid [acked_seq, next_seq] window (a backward or
	// future ACK from a buggy/mixed-version/corrupted listener). The helper
	// fails closed and ignores them; surfaced under the producer metric with a
	// distinct "invalid_ack" label so an impossible-ACK peer is observable.
	c.emitConstMetric(ch, c.userspaceEventStreamProducerFramesTotal,
		prometheus.CounterValue, float64(status.EventStreamInvalidAcks), "invalid_ack")
	// #10979: producer counters must remain distinguishable by event kind and
	// terminal outcome; the aggregate dropped counter alone is kind-blind.
	for _, item := range []struct {
		outcome string
		count   uint64
	}{
		{"policy_deny_sent", status.EventStreamPolicyDenySent},
		{"policy_deny_dropped", status.EventStreamPolicyDenyDropped},
		{"policy_deny_rate_limited", status.EventStreamPolicyDenyRateLimited},
		{"policy_deny_queue_full", status.EventStreamPolicyDenyQueueFull},
		{"policy_deny_disconnected", status.EventStreamPolicyDenyDisconnected},
		{"screen_drop_sent", status.EventStreamScreenDropSent},
		{"screen_drop_dropped", status.EventStreamScreenDropDropped},
		{"screen_drop_rate_limited", status.EventStreamScreenDropRateLimited},
		{"screen_drop_queue_full", status.EventStreamScreenDropQueueFull},
		{"screen_drop_disconnected", status.EventStreamScreenDropDisconnected},
		{"filter_log_sent", status.EventStreamFilterLogSent},
		{"filter_log_dropped", status.EventStreamFilterLogDropped},
		{"filter_log_rate_limited", status.EventStreamFilterLogRateLimited},
		{"filter_log_queue_full", status.EventStreamFilterLogQueueFull},
		{"filter_log_disconnected", status.EventStreamFilterLogDisconnected},
		{"session_close_sent", status.EventStreamSessionCloseSent},
		{"session_close_dropped", status.EventStreamSessionCloseDropped},
		{"session_close_rate_limited", status.EventStreamSessionCloseRateLimited},
		{"session_close_queue_full", status.EventStreamSessionCloseQueueFull},
		{"session_close_disconnected", status.EventStreamSessionCloseDisconnected},
		{"session_create_sent", status.EventStreamSessionCreateSent},
		{"session_create_dropped", status.EventStreamSessionCreateDropped},
		{"session_create_rate_limited", status.EventStreamSessionCreateRateLimited},
		{"session_create_queue_full", status.EventStreamSessionCreateQueueFull},
		{"session_create_disconnected", status.EventStreamSessionCreateDisconnected},
	} {
		c.emitConstMetric(ch, c.userspaceEventStreamProducerFramesTotal,
			prometheus.CounterValue, float64(item.count), item.outcome)
	}
}

func (c *xpfCollector) emitUserspaceEventStreamStatus(ch chan<- prometheus.Metric, es dpuserspace.EventStreamStatus) {
	c.emitConstMetric(ch, c.userspaceEventStreamState,
		prometheus.GaugeValue, eventStreamBoolGauge(es.Paused), "paused")
	c.emitConstMetric(ch, c.userspaceEventStreamState,
		prometheus.GaugeValue, float64(es.EventsSinceAck), "events_since_ack")
	c.emitConstMetric(ch, c.userspaceEventStreamFramesTotal,
		prometheus.CounterValue, float64(es.FramesRead), "read")
	c.emitConstMetric(ch, c.userspaceEventStreamFramesTotal,
		prometheus.CounterValue, float64(es.FramesWritten), "written")
	c.emitConstMetric(ch, c.userspaceEventStreamDecodeErrorsTotal,
		prometheus.CounterValue, float64(es.DecodeErrors))
	c.emitConstMetric(ch, c.userspaceEventStreamSequenceGapsTotal,
		prometheus.CounterValue, float64(es.SeqGaps))
	for _, item := range []struct {
		reason string
		count  uint64
	}{
		{"session_sync_gap", es.SessionSyncResyncs},
		{"telemetry_gap", es.TelemetryGapResyncs},
	} {
		c.emitConstMetric(ch, c.userspaceEventStreamResyncsTotal,
			prometheus.CounterValue, float64(item.count), item.reason)
	}
	c.emitConstMetric(ch, c.userspaceEventStreamResyncSuppressedTotal,
		prometheus.CounterValue, float64(es.DecodeResyncSuppressed))
	c.emitConstMetric(ch, c.userspaceEventStreamDisconnectsTotal,
		prometheus.CounterValue, float64(es.PendingOverflowDisconnects), "pending_callback_overflow")
	c.emitConstMetric(ch, c.userspaceEventStreamPeerCredRejectionsTotal,
		prometheus.CounterValue, float64(es.PeerCredRejections))
	for _, item := range []struct {
		label string
		count uint64
	}{
		{"policy_deny", es.PolicyDenyEvents},
		{"screen_drop", es.ScreenDropEvents},
		{"screen_alarm", es.ScreenAlarmEvents},
		{"filter_log", es.FilterLogEvents},
		{"session_close", es.SessionCloseEvents},
		{"session_create", es.SessionCreateEvents},
	} {
		c.emitConstMetric(ch, c.userspaceEventStreamDataplaneEventsTotal,
			prometheus.CounterValue, float64(item.count), item.label)
	}
	for _, item := range []struct {
		label string
		count uint64
	}{
		{"policy_deny", es.PolicyDenyDrops},
		{"screen_drop", es.ScreenDropDrops},
		{"filter_log", es.FilterLogDrops},
		{"session_close", es.SessionCloseDrops},
		{"session_create", es.SessionCreateDrops},
	} {
		c.emitConstMetric(ch, c.userspaceEventStreamDataplaneDropsTotal,
			prometheus.CounterValue, float64(item.count), item.label)
	}
	c.emitConstMetric(ch, c.userspaceEventStreamUnknownDropsTotal,
		prometheus.CounterValue, float64(es.UnknownFrameDrops))
}
