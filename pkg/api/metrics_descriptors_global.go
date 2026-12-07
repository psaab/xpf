package api

import (
	"github.com/prometheus/client_golang/prometheus"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func (c *xpfCollector) initGlobalDescriptors() {
	c.packetsTotal = prometheus.NewDesc(
		"xpf_packets_total",
		"Total packets processed.",
		[]string{"direction"}, nil,
	)
	c.dropsTotal = prometheus.NewDesc(
		"xpf_drops_total",
		// #4508/#10498: configured enforcement/admission drops only —
		// policy deny + screen/IDS + host-inbound deny + source-NAT alloc
		// fail + unknown VLAN + destination-MAC admission rejects. This
		// does NOT include no-route/missing-neighbor, fabric-forwarding
		// (idx 32), UMEM-slice hygiene, VLAN-push (idx 40), or NAT64
		// fail-closed drops, so it undercounts total discards. No-route
		// drops surface separately in userspace helper status. Kept as the
		// vSRX "Packets dropped" mirror; see docs/junos-cli-reference.md.
		"Packets dropped by enforcement/admission (policy deny, screen/IDS, "+
			"host-inbound deny, source-NAT alloc fail, unknown VLAN, "+
			"destination MAC). Does NOT include no-route, fabric-forwarding, "+
			"UMEM-slice hygiene, VLAN-push, or NAT64 fail-closed drops, so it "+
			"undercounts total discards.",
		nil, nil,
	)
	c.unknownVLANDropsTotal = prometheus.NewDesc(
		"xpf_unknown_vlan_drops_total",
		"Total packets dropped during pre-L3 admission because their VLAN "+
			"identity was not configured (#10498).",
		nil, nil,
	)
	c.dstMACDropsTotal = prometheus.NewDesc(
		"xpf_dst_mac_drops_total",
		"Total packets dropped during pre-L3 admission because their "+
			"destination MAC did not match a configured identity (#10498).",
		nil, nil,
	)
	// #3345/#3408: scrape-error signal for counter reads across the global,
	// per-zone, per-policy, and per-filter dataplane collectors AND the
	// kernel-nftables host-inbound collector (#3361, pre-gate). A failed read
	// omits the affected counter sample instead of emitting a misleading 0,
	// and bumps this monotonic counter so a degraded counter bridge is
	// alertable rather than silently reported as zero. #3463: the descriptor
	// text names every read surface that increments this counter — including
	// the host-inbound kernel-nftables read — so an operator runbook built on
	// it does not misdiagnose a zone/policy/filter or host-inbound counter
	// failure as global-only.
	c.counterReadErrorsTotal = prometheus.NewDesc(
		"xpf_counter_read_errors_total",
		"Total counter read failures during metric scrapes (global, zone, "+
			"policy, and filter dataplane reads, plus kernel-nftables "+
			"host-inbound reads).",
		nil, nil,
	)
	// #8312: labelled per limiter so one series answers "is this budget ever
	// exhausted" for each admission bound independently. See
	// metrics_admission_refusals_8312.go for why the refusal count, and not a
	// per-item cost, is the number the weighted-cost question needs.
	c.admissionRefusalsTotal = prometheus.NewDesc(
		"xpf_admission_refusals_total",
		"Total control-surface admission requests refused at the concurrency "+
			"cap, by limiter (session_walk, remote_walk, diagnostic).",
		[]string{"limiter"}, nil,
	)
	c.authzDenialsTotal = prometheus.NewDesc(
		"xpf_authz_denials_total",
		"Total authorization/authentication denials, by surface "+
			"(grpc_login_class, fabric_auth, fabric_method_allowlist, "+
			"fabric_stream_allowlist, rest_cross_site, rest_login_class, "+
			"rest_api_auth). Always emitted, "+
			"including at zero (#9042).",
		[]string{"surface"}, nil,
	)
	c.napiProbeTargetSkipsTotal = prometheus.NewDesc(
		"xpf_napi_probe_target_skips_total",
		"Total NAPI-bootstrap interface probes skipped because no probe "+
			"target could be derived; those queues got no synthetic hardware "+
			"RX event and no other signal reports it. Always emitted, "+
			"including at zero (#9019).",
		nil, nil,
	)
	c.bindingWedgeGiveupsTotal = prometheus.NewDesc(
		"xpf_binding_wedge_giveups_total",
		"Total times bounded auto-rebind exhausted its budget and STOPPED "+
			"trying to recover a wedged XSK binding. Those queues do not "+
			"forward and binding readiness cannot see them (#8384), so this "+
			"is the only standing signal that a box is in that state. Always "+
			"emitted, including at zero (#9043).",
		nil, nil,
	)
	c.helperAnswerAgeSeconds = prometheus.NewDesc(
		"xpf_userspace_helper_answer_age_seconds",
		"Seconds since the userspace helper last answered any control request "+
			"(#18685). It keeps growing while the helper is wedged, unlike the "+
			"cached helper status the other userspace families report.",
		nil, nil,
	)
	c.helperStatusAgeSeconds = prometheus.NewDesc(
		"xpf_userspace_helper_status_age_seconds",
		"Seconds since the manager last published a decoded userspace helper "+
			"status into its status cache (#18689, #19492). Answered-but-"+
			"unapplied polls (decode errors or failed status-apply that fails "+
			"userspace_ctrl closed) do not reset this clock. While a cached "+
			"status exists before the first full publication, the age is "+
			"measured from generation start; otherwise it is NaN with no "+
			"cached status or no live generation.",
		nil, nil,
	)
	c.helperStatusStale = prometheus.NewDesc(
		"xpf_userspace_helper_status_stale",
		"1 when the cached userspace helper status publication age is at "+
			"least 30 seconds (the #18685 helperWedgeMinSpan); before the "+
			"first full publication, a cached status uses generation-start "+
			"age, with 1 at the same bound. Otherwise 0, including when no "+
			"cached status exists or no generation is live (#18689, #19492).",
		nil, nil,
	)
	c.helperElectionNotReady = prometheus.NewDesc(
		"xpf_userspace_helper_election_not_ready",
		"1 while this node's helper must not hold the RGs at full weight: it "+
			"exited unexpectedly and is not back armed and healthy (#18697), or a "+
			"worker heartbeat stopped moving or control requests went unanswered "+
			"(#18685). The daemon raises election debt while it is 1.",
		nil, nil,
	)
	c.helperWedgeKillsTotal = prometheus.NewDesc(
		"xpf_userspace_helper_wedge_kills_total",
		"Helpers killed as wedged (#18685): no control answer for 30 s, or a "+
			"worker frozen for 2 min. The supervisor restarts each one.",
		nil, nil,
	)
	c.statusPollDecodeErrorsTotal = prometheus.NewDesc(
		"xpf_status_poll_decode_errors_total",
		"Total status polls the userspace helper ANSWERED but the daemon "+
			"could not decode (#18293: wire drift, a partial status, or the "+
			"control-response cap). These never count toward the #9651 wedge "+
			"kill. Always emitted, including at zero.",
		nil, nil,
	)
	c.learnedRouteCapHitsTotal = prometheus.NewDesc(
		"xpf_learned_route_cap_hits_total",
		"Total snapshot builds that declined learned routes at the cap, leaving "+
			"the helper route set incomplete; capped NoRoute frames are then "+
			"adjudicated, with denied results counted as policy denials and "+
			"Permit results retaining ordinary delegation. Always emitted, "+
			"including at zero (#9019, #9522).",
		nil, nil,
	)
	c.nextTableDynamicCarveoutCapHitsTotal = prometheus.NewDesc(
		"xpf_next_table_dynamic_carveout_cap_hits_total",
		"Total applied next-table main-table carve-out reconciles that reached "+
			"the per-family dynamic carve-out cap and omitted one or more "+
			"learned prefixes. Always emitted, including at zero (#19426).",
		nil, nil,
	)
	c.learnedRouteImportCapped = prometheus.NewDesc(
		"xpf_learned_route_import_capped",
		"1 while the forwarding state the userspace helper's live workers serve "+
			"has the learned-route import capped (capped NoRoute frames are "+
			"adjudicated; denied results are policy-denied and Permit results "+
			"retain ordinary delegation, #9522), 0 while it does not. ABSENT "+
			"when unknown: no live helper worker, a helper that predates the "+
			"field, or no helper status (#9654).",
		nil, nil,
	)
	c.degradedPathTotal = prometheus.NewDesc(
		"xpf_dataplane_degraded_path_total",
		"Packets the dataplane handled on a DEGRADED path, by reason "+
			"(e.g. binding_missing, where an RX queue above the per-interface "+
			"binding cap has no binding and transit on it is dropped). Sparse: "+
			"a reason that has never fired has no series, and the whole family "+
			"is absent on a scrape that could not read the helper status (#9040).",
		[]string{"reason"}, nil,
	)
	c.managementTLSCertificateInvalidTotal = prometheus.NewDesc(
		"xpf_management_tls_certificate_invalid_total",
		"Total management TLS certificates rejected for invalid validity dates or unusable credentials.",
		nil, nil,
	)
	c.sessionsCreatedTotal = prometheus.NewDesc(
		"xpf_sessions_created_total",
		"Total sessions created.",
		nil, nil,
	)
	c.sessionsClosedTotal = prometheus.NewDesc(
		"xpf_sessions_closed_total",
		"Total sessions closed.",
		nil, nil,
	)
	c.screenDropsTotal = prometheus.NewDesc(
		"xpf_screen_drops_total",
		"Total packets dropped by screen/IDS checks.",
		nil, nil,
	)
	// #3343: per-reason breakdown of screen/IDS drops. The aggregate
	// xpf_screen_drops_total cannot attribute a drop to a specific screen
	// check; this labeled series can (reason = syn-flood, port-scan,
	// session-limit, ...). Each reason maps to a dataplane.GlobalCtrScreen*
	// counter now populated by the userspace counter bridge (#3343).
	c.screenDropsByReasonTotal = prometheus.NewDesc(
		"xpf_screen_drops_by_reason_total",
		"Total packets dropped by screen/IDS checks, by reason.",
		[]string{"reason"}, nil,
	)
	c.userspaceScreenSubstitutedDefaultDrops = prometheus.NewDesc(
		"xpf_userspace_screen_substituted_default_drops_total",
		"Total packets dropped by the substituted fail-closed screen profile.",
		nil, nil,
	)
	c.userspaceScreenSYNFloodDstDrops = prometheus.NewDesc(
		"xpf_userspace_screen_syn_flood_dst_drops_total",
		"Total screen SYN-flood drops attributed to destination quotas.",
		nil, nil,
	)
	c.userspaceScreenSYNFloodSrcDrops = prometheus.NewDesc(
		"xpf_userspace_screen_syn_flood_src_drops_total",
		"Total screen SYN-flood drops attributed to source quotas.",
		nil, nil,
	)
	c.userspaceScreenSYNFloodAlarmEvents = prometheus.NewDesc(
		"xpf_userspace_screen_syn_flood_alarm_events_total",
		"Total screen SYN-flood alarm-threshold crossings below the drop threshold.",
		nil, nil,
	)
	c.userspaceScreenAlarmWithoutDropEvents = prometheus.NewDesc(
		"xpf_userspace_screen_alarm_without_drop_events_total",
		"Total screen alarm-without-drop matches that were permitted.",
		nil, nil,
	)
	c.userspaceScreenProfileWarns = prometheus.NewDesc(
		"xpf_userspace_screen_profile_warns_total",
		"Total rate-limited warnings emitted for screen profiles.",
		[]string{"profile"}, nil,
	)
	c.userspaceScreenTrackerPressureEvents = prometheus.NewDesc(
		"xpf_userspace_screen_tracker_pressure_events_total",
		"Total scan/sweep tracker table pressure events by action.",
		[]string{"action"}, nil,
	)
	// #5806: 1 per zone whose configured `screen ids-option` profile does NOT
	// resolve to a defined profile. Strict commit rejects a dangling reference,
	// but tolerant startup/recovery, HA config-sync from a schema-skewed peer,
	// and rolling-upgrade intervals all downgrade it to a warning — and the
	// dataplane then applies NONE of that zone's screen checks (LAND, fragment,
	// source-route, SYN/ICMP/UDP flood, scan/sweep, session-limit) while the
	// active config still claims a screen is attached.
	//
	// The current enforcement disposition rides in the HELP text, NOT in a label.
	// It is a global statement about the implementation — identical for every
	// zone — so a label would carry no information, and a prose label value would
	// hand us unbounded cardinality the day it starts to vary. The label set is
	// exactly {zone, profile}: the two things that actually differ per series.
	//
	// Config-derived (no dataplane dependency), emitted BEFORE the dataplane gate
	// in Collect. The series is present ONLY while a reference is unresolved
	// (absent = every configured screen resolves), so `max_over_time(...)` alerts
	// on any zone that was ever left unscreened.
	c.screenUnresolvedProfileZones = prometheus.NewDesc(
		"xpf_screen_unresolved_profile_zones",
		"1 while a security zone references a screen ids-option profile that is "+
			"not defined, labeled by zone and the referenced profile name. "+
			"Disposition: "+dpuserspace.ScreenUnresolvedDisposition+".",
		[]string{"zone", "profile"}, nil,
	)
	// #7059: a DISTINCT series, not a widening of the one above. That one's help
	// text says "not defined", and a zone in this state resolves to a profile
	// that IS defined — folding them would make a shipped series' documented
	// meaning false and silently change what existing alerts match.
	c.screenInertProfileZones = prometheus.NewDesc(
		"xpf_screen_inert_profile_zones",
		"1 while a security zone references a screen ids-option profile that IS "+
			"defined but enables no checks, so none of the zone's configured checks "+
			"are in effect, labeled by zone and profile name. "+
			"Unlike xpf_screen_unresolved_profile_zones this state passes STRICT "+
			"commit with no warning. "+
			"Disposition: "+dpuserspace.ScreenInertDisposition+".",
		[]string{"zone", "profile"}, nil,
	)
	c.policyDeniesTotal = prometheus.NewDesc(
		"xpf_policy_denies_total",
		"Total packets denied by policy.",
		nil, nil,
	)
	c.natAllocFailsTotal = prometheus.NewDesc(
		"xpf_nat_alloc_failures_total",
		"Total NAT port allocation failures.",
		nil, nil,
	)
	c.nat64XlateTotal = prometheus.NewDesc(
		"xpf_nat64_translations_total",
		"Total NAT64 (IPv6<->IPv4) packet translations.",
		nil, nil,
	)
	// #15086/#16707/#17753: scrape-health signals. Always emitted, including at
	// zero, so an alert on `> 0` distinguishes "bad label values are
	// reaching the exporter" from "the exporter stopped reporting".
	// invalidLabelValuesTotal counts label VALUES with invalid UTF-8 that
	// were sanitized (one per value, not per byte); backslash-only rewrites
	// do not affect the count. collectorPanicsTotal counts collector
	// passes the metrics lane recovered — a nonzero value is always a bug,
	// since sanitization should make panics unreachable.
	c.invalidLabelValuesTotal = prometheus.NewDesc(
		"xpf_metrics_invalid_label_values_total",
		"Total Prometheus label values that carried invalid UTF-8 and "+
			"were escaped as \\xNN at emit time (#15086, #16707). Literal "+
			"backslashes are encoded as \\x5c to reserve the escape "+
			"introducer (#17753). The sample is still published with the "+
			"sanitized value; a nonzero count means a committed config "+
			"identifier holds raw non-UTF-8 bytes.",
		nil, nil,
	)
	c.collectorPanicsTotal = prometheus.NewDesc(
		"xpf_metrics_collector_panics_total",
		"Total metric collector passes recovered by the metrics lane "+
			"after a panic (#15086). A panicking pass fails that scrape "+
			"instead of crashing the daemon; any nonzero value is a bug.",
		nil, nil,
	)
	// #16707: with ContinueOnError a Gather error (e.g. a duplicate
	// series) no longer 500s the whole scrape; the offending family
	// is dropped from that scrape and counted here. Always emitted,
	// including at zero, mirroring the #15086 health counters.
	c.gatherErrorsTotal = prometheus.NewDesc(
		"xpf_metrics_gather_errors_total",
		"Total metric scrapes where Registry.Gather returned an error "+
			"and promhttp ContinueOnError served the remaining families "+
			"(#16707). The dropped series is absent from that scrape; "+
			"a nonzero count means a duplicate or inconsistent series "+
			"is being dropped — rename the colliding identifier.",
		nil, nil,
	)
}
