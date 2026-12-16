package api

import (
	"errors"
	"net"
	"sort"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/psaab/xpf/pkg/routing"
)

// readHostInboundDenyCounters is the kernel nft host-inbound deny-counter source,
// a package var so the collector's degraded-boot behavior is unit-testable
// without a live kernel/netlink (#3361).
var readHostInboundDenyCounters = xnft.ReadHostInboundDenyCounters

// readHostInboundJunosHostDenyCounters is the kernel nft `to-zone junos-host`
// DENY drop-counter source (#4146), a package var so the collector's degraded-
// boot behavior is unit-testable without a live kernel/netlink, mirroring
// readHostInboundDenyCounters (the junos-host counters live in the same
// `inet xpf_hostinbound` table, separated by object-name prefix).
var readHostInboundJunosHostDenyCounters = xnft.ReadHostInboundJunosHostDenyCounters

// readLo0Counters is the kernel nft lo0 input-filter counter source, a package
// var so the collector's behavior is unit-testable without a live kernel/netlink
// (#4422), mirroring readHostInboundDenyCounters.
var readLo0Counters = xnft.ReadLo0Counters

// readHostInboundAcceptCounters is the kernel nft host-inbound ICMP-error / ND
// ACCEPT-counter source (#4759), a package var so the collector's behavior is
// unit-testable without a live kernel/netlink, mirroring
// readHostInboundDenyCounters (the accept counters live in the same
// `inet xpf_hostinbound` table as the deny counters, separated by object-name
// prefix).
var readHostInboundAcceptCounters = xnft.ReadHostInboundAcceptCounters

// interfaceByName resolves a Linux kernel interface name to its net.Interface.
// Package var so collectInterfaceCounters can be unit-tested across realistic
// multi-interface / VLAN / peer-only configs without needing kernel netdevs
// (#19503), mirroring readHostInboundDenyCounters and readLo0Counters.
var interfaceByName = net.InterfaceByName

// collectHostInboundKernelDenies scrapes the per-zone/family named DROP counters
// from the kernel nftables host-inbound chain (#3361) and emits them as
// xpf_host_inbound_kernel_denies_total. This is the PRIMARY host-inbound
// enforcement path (host-bound traffic is shunted to the kernel before
// userspace-dp sees it), and is distinct from the userspace-dp
// xpf_host_inbound_denies_total path (#3326) — they are not double counts.
//
// The nft `inet xpf_hostinbound` chain is installed by the daemon INDEPENDENT of
// dataplane load state and keeps dropping control-plane traffic in a config-only
// / degraded boot, so Collect calls this BEFORE the dataplane gate — otherwise
// the series would vanish in exactly the degraded boot this metric exists to
// observe. ReadHostInboundDenyCounters reads nft via netlink and has no
// dataplane dependency.
//
// On a read failure the series is SKIPPED (no misleading 0) and
// xpf_counter_read_errors_total is bumped, matching the #3345 contract: a missing
// sample is distinguishable from a real zero. (The error-counter SAMPLE is
// emitted last in Collect by emitCounterReadErrors (#3462); the bump here
// accumulates on the collector and is reflected in the same scrape's emitted
// value when the dataplane is loaded.)
//
// #5719: a COUNTERLESS table gets the same treatment as a read failure. The
// #5644 cold-boot fail-closed fence installs the table with catch-all DROPs and
// deliberately NO named counters, so the kernel can be actively dropping
// host-bound traffic with nothing to scrape. There is no series to emit in that
// state either way; bumping xpf_counter_read_errors_total is what keeps this
// surface consistent with the REST host_inbound_kernel_denies_unavailable marker
// (stats.go), so an operator alerting on either one sees the fence. A table that
// is merely ABSENT keeps the silent, error-free skip: no enforcement really is
// no denies. See xnft.HostInboundTableCounterless for why a real generation
// (which always declares the #4759 accept counters) can never land here.
func (c *xpfCollector) collectHostInboundKernelDenies(ch chan<- prometheus.Metric) {
	counts, state, err := readHostInboundDenyCounters()
	if err != nil {
		c.counterReadErrors.Add(1)
		return
	}
	if state == xnft.HostInboundTableCounterless {
		c.counterReadErrors.Add(1)
		return
	}
	for _, ctr := range counts {
		c.emitConstMetric(ch, c.hostInboundKernelDenies,
			prometheus.CounterValue, float64(ctr.Packets), ctr.Zone, ctr.Family)
	}
}

// collectHostInboundJunosHostDenies scrapes the per-scope/family named DROP
// counters from the kernel nftables `to-zone junos-host` DENY rules (#4146) and
// emits them as xpf_host_inbound_junos_host_denies_total. These are the fine
// per-source/per-application host-inbound denies enforced on the DIRECT
// host-bound path — DISTINCT from the coarse xpf_host_inbound_kernel_denies_total
// (collectHostInboundKernelDenies) and the userspace-dp
// xpf_host_inbound_denies_total path, so the three do not double-count.
//
// The nft chain is installed by the daemon INDEPENDENT of dataplane load state
// and keeps dropping in a config-only / degraded boot, so Collect calls this
// BEFORE the dataplane gate, matching collectHostInboundKernelDenies. On a read
// failure the series is SKIPPED (no misleading 0) and
// xpf_counter_read_errors_total is bumped (#3345 missing-sample contract).
func (c *xpfCollector) collectHostInboundJunosHostDenies(ch chan<- prometheus.Metric) {
	counts, err := readHostInboundJunosHostDenyCounters()
	if err != nil {
		c.counterReadErrors.Add(1)
		return
	}
	for _, ctr := range counts {
		c.emitConstMetric(ch, c.hostInboundJunosHostDenies,
			prometheus.CounterValue, float64(ctr.Packets), ctr.Scope, ctr.Family)
	}
}

// collectLo0Counters scrapes the per-`then count` named counters from the kernel
// nftables lo0 input-filter chain (`inet xpf_lo0`, #4422) and emits them as
// xpf_lo0_counter_hits_total. The kernel chain enforces the lo0 filter for
// all host-stack traffic (including fxp0), while the helper also evaluates
// it for AF_XDP host-bound packets (#16457), so these counts are DISTINCT
// from the userspace-dp fast-path xpf_filter_hits_total (they are not
// double counts, and neither is the other's total).
//
// The lo0 table is installed by the daemon INDEPENDENT of dataplane load state,
// so Collect calls this BEFORE the dataplane gate — the counters keep advancing
// in a config-only / degraded boot. ReadLo0Counters reads nft via netlink and has
// no dataplane dependency.
//
// On a read failure the series is SKIPPED (no misleading 0) and
// xpf_counter_read_errors_total is bumped, matching collectHostInboundKernelDenies
// and the #3345 missing-sample contract.
func (c *xpfCollector) collectLo0Counters(ch chan<- prometheus.Metric) {
	counts, err := readLo0Counters()
	if err != nil {
		c.counterReadErrors.Add(1)
		return
	}
	for _, ctr := range counts {
		// #18728: the per-family implicit-discard counter is not a `then
		// count` counter; emitting it under the counter label would collide
		// with an authored count of the same name. It has its own series.
		if ctr.ImplicitDiscardFamily != "" {
			c.emitConstMetric(ch, c.lo0ImplicitDiscardHits,
				prometheus.CounterValue, float64(ctr.Packets), ctr.ImplicitDiscardFamily)
			continue
		}
		c.emitConstMetric(ch, c.lo0CounterHits,
			prometheus.CounterValue, float64(ctr.Packets), ctr.Counter)
	}
}

// collectHostInboundICMPNDAccepts scrapes the GLOBAL ICMP-error / ND accept
// counters from the kernel nftables host-inbound chain (`inet xpf_hostinbound`,
// #4759) and emits them as xpf_host_inbound_icmp_nd_accept_total, labeled by
// type-class (icmp6_nd, icmp6_error, icmp4_error). These control-message accepts
// are admitted regardless of any per-zone host-inbound service set (so
// enforcement never black-holes core L3 operation); before #4759 they were
// UNCOUNTED, giving no per-type visibility into how many ICMP-error / ND packets
// the host-inbound path admits. The counts are AGGREGATE (the rules are global,
// not per-zone) — a per-zone breakdown would need per-zone rule splitting.
//
// The nft chain is installed by the daemon INDEPENDENT of dataplane load state
// and keeps counting in a config-only / degraded boot, so Collect calls this
// BEFORE the dataplane gate, matching collectHostInboundKernelDenies.
// ReadHostInboundAcceptCounters reads nft via netlink and has no dataplane
// dependency.
//
// On a read failure the series is SKIPPED (no misleading 0) and
// xpf_counter_read_errors_total is bumped, matching collectHostInboundKernelDenies
// and the #3345 missing-sample contract.
func (c *xpfCollector) collectHostInboundICMPNDAccepts(ch chan<- prometheus.Metric) {
	counts, err := readHostInboundAcceptCounters()
	if err != nil {
		c.counterReadErrors.Add(1)
		return
	}
	for _, ctr := range counts {
		c.emitConstMetric(ch, c.hostInboundICMPNDAccept,
			prometheus.CounterValue, float64(ctr.Packets), ctr.Type)
	}
}

// collectPBRStatus emits desired/build-health gauges and kernel readback gauges
// for filter-based-forwarding (#4422, #7422, #11440). Desired rules and
// degraded terms are config-derived and emitted BEFORE the dataplane gate;
// structural comparison and band occupancy use one readback of both families.
// All config-derived gauges are emitted unconditionally, including zeros.
func (c *xpfCollector) collectPBRStatus(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	desiredRules, degraded := routing.PBRBuildRulesAndStats(cfg)
	desired := len(desiredRules)
	// #7422 row 12: _installed and _desired are aliases emitted from this
	// single build result, not separate computations.
	c.emitConstMetric(ch, c.pbrRulesInstalled,
		prometheus.GaugeValue, float64(desired))
	c.emitConstMetric(ch, c.pbrRulesDesired,
		prometheus.GaugeValue, float64(desired))
	// Band occupancy and the scoped structural mismatch are both omitted when
	// either family readback fails. Never publish a partial or fabricated zero.
	if applied, mismatched, ok := routing.PBRAppliedStatusLive(desiredRules); ok {
		c.emitConstMetric(ch, c.pbrRulesApplied,
			prometheus.GaugeValue, float64(applied))
		c.emitConstMetric(ch, c.pbrRulesMismatched,
			prometheus.GaugeValue, float64(mismatched))
	}
	c.emitConstMetric(ch, c.pbrDegradedTerms,
		prometheus.GaugeValue, float64(degraded))
}

// collectScreenUnresolvedProfileZones emits xpf_screen_unresolved_profile_zones
// (#5806): a 1 per {zone, profile} whose configured screen ids-option reference
// does not resolve to a defined profile, so the dataplane enforces none of that
// zone's screen checks while the active config says a screen is attached.
//
// Reachable via tolerant startup/recovery of an older or externally modified
// active.json, HA config-sync from a schema-skewed peer, and rolling-upgrade
// intervals — strict commit rejects the dangling reference, those paths only
// warn. Before this, a rate-limited runtime WARN was the ONLY signal, which a
// failover-noise window can swallow.
//
// The SSOT is dpuserspace.ScreenMissingProfileRefs — the SAME builder whose
// output is published to the helper as ConfigSnapshot.ScreenMissingProfiles and
// drives the dataplane WARN. Going through it is the contract, not a shortcut,
// and the guarantee it buys is this, stated with its condition (#6839 round 2):
// WHENEVER a snapshot has been published for the current active config, that
// snapshot's ScreenMissingProfiles and this metric are the same function of the
// same input, so this metric cannot name a different set than the dataplane was
// told about. "The dataplane" is the Rust helper, and that identity is only
// Go-struct to Go-struct: struct → wire → decoder is a SECOND hop, not part of
// this argument. It is bound separately rather than assumed —
// dpuserspace.TestScreenMissingProfilesPublishedToSnapshot
// (pkg/dataplane/userspace/screens_ssot_source_5806_test.go) marshals the
// snapshot and pins the wire key `screen_missing_profile_zones` with its
// `zone`/`profile` elements, the names the Rust decoder reads.
// The unqualified form — "impossible to report a different set" —
// is false in the config-only / degraded boot this collector exists to survive:
// there is no published snapshot at all then (this PR's own fixture compiles a
// config with a nil dataplane), so there is no told-about set to agree with, and
// what the metric reports is the set the dataplane WOULD be told on the next
// publish. That is the useful reading, but it is a different claim, and only the
// conditional one is provable.
//
// The enforcement disposition is carried in the descriptor's HELP text rather
// than as a label — it is identical for every series, so a label would add
// cardinality risk without information.
//
// Config-derived (no dataplane dependency), so Collect calls this BEFORE the
// dataplane gate.
func (c *xpfCollector) collectScreenUnresolvedProfileZones(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	for _, r := range dpuserspace.ScreenMissingProfileRefs(cfg) {
		c.emitConstMetric(ch, c.screenUnresolvedProfileZones,
			prometheus.GaugeValue, 1, r.Zone, r.Profile)
	}
}

// collectScreenInertProfileZones emits xpf_screen_inert_profile_zones (#7059):
// a 1 per {zone, profile} whose screen reference RESOLVES to a defined profile
// that enables no checks, so buildScreenSnapshots publishes nothing for the zone
// and the dataplane enforces none of its screen checks.
//
// This is the third state. Before #7059 it was reported by no surface at all —
// not this metric (the zone resolves, so it is absent from the unresolved set),
// not the status block, not the dataplane's runtime WARN. An operator saw a
// screened zone. It is also strictly MORE reachable than the unresolved case
// that already had a series: `set security screen ids-option p
// alarm-without-drop` with nothing else passes strict commit with zero
// warnings, whereas a dangling reference is strict-rejected and only reachable
// through the tolerant paths.
//
// The SSOT is dpuserspace.ScreenInertProfileRefs, which asks the real snapshot
// builder what it published rather than re-deriving the emit gate, so this
// series cannot disagree with what the dataplane will enforce.
//
// Config-derived (no dataplane dependency), so Collect calls this BEFORE the
// dataplane gate.
func (c *xpfCollector) collectScreenInertProfileZones(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	for _, r := range dpuserspace.ScreenInertProfileRefs(cfg) {
		c.emitConstMetric(ch, c.screenInertProfileZones,
			prometheus.GaugeValue, 1, r.Zone, r.Profile)
	}
}

// collectHostInboundAddresslessZones emits xpf_host_inbound_addressless_zones
// (#3698): a 1 per configured host-inbound-enforcing zone currently in the
// transient fail-open admit window — it has a non-lifeline interface but no
// resolvable address yet, so BuildZoneHostInboundViews yields an empty address
// set and applyHostInboundFilter emits no deny for it. The series is present
// only for zones IN the window (absent = enforced), matching the deny-counter
// contract where a missing sample is meaningful. Config-derived (no dataplane
// dependency), so Collect calls this BEFORE the dataplane gate. The SSOT for the
// window is dpuserspace.AddresslessEnforcingZones, the same builder that drives
// the daemon's state-transition warning log, so the metric and the log agree.
//
// KEEP THIS COMMENT ADJACENT TO ITS FUNC. #6839 round 2: the #5806 collector was
// inserted between this block and this declaration, so `go doc` reported
// collectScreenUnresolvedProfileZones as emitting xpf_host_inbound_addressless_zones
// and left this one undocumented. Inserting a new declaration immediately above
// an existing one is the natural place to put it, and it transfers the doc
// comment silently — no build, vet, or test can see it.
func (c *xpfCollector) collectHostInboundAddresslessZones(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	for _, z := range dpuserspace.AddresslessEnforcingZones(cfg) {
		c.emitConstMetric(ch, c.hostInboundAddresslessZones,
			prometheus.GaugeValue, 1, z.Zone)
	}
}

// collectHostInboundAddresslessInterfaces emits
// xpf_host_inbound_addressless_interfaces (#3710): a 1 per {zone, interface-unit,
// family} in the transient host-inbound fail-open admit window at
// per-interface/per-family granularity — a non-lifeline unit with a DHCP/DHCPv6
// client configured for the family but no resolved address in it yet. This is the
// refinement of collectHostInboundAddresslessZones above: the zone-level series
// goes silent for a MIXED zone the moment any interface resolves any address,
// hiding a DHCP-pending unit beside an addressed sibling (or the v6 side of a
// dual-stack edge whose v6 lease lands after v4). Config-derived (no dataplane
// dependency), so Collect calls this BEFORE the dataplane gate. The SSOT is
// dpuserspace.AddresslessEnforcingInterfaces, the same builder the daemon logs
// from, so the metric and the log agree.
func (c *xpfCollector) collectHostInboundAddresslessInterfaces(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	for _, i := range dpuserspace.AddresslessEnforcingInterfaces(cfg) {
		c.emitConstMetric(ch, c.hostInboundAddresslessIface,
			prometheus.GaugeValue, 1, i.Zone, i.Interface, i.Family, i.Reason)
	}
}

// collectHostInboundAmbiguousAddresses emits xpf_host_inbound_ambiguous_addresses
// (#3718 Option B): a 1 per firewall-local address that is
// host-inbound-reachable from more than one security zone with DIFFERING
// host-inbound service/protocol sets. The kernel host-inbound chain matches
// destination address only (no ingress predicate) over a single global input
// chain, so the admission verdict for such an address is order-dependent (the
// earlier-sorting zone wins) and can disagree with the ingress-scoped
// userspace-dp path. The strict commit gate
// (config.validateDuplicateHostLocalAddressStrict) rejects this; a tolerant /
// peer-synced load (#1960) can slip one through, and unlike the addressless
// window it is NOT self-healing — so this series stays present until the config
// is fixed. Config-derived (no dataplane dependency), so Collect calls this
// BEFORE the dataplane gate, matching the addressless-zone signal above. The
// SSOT is dpuserspace.AmbiguousHostInboundAddresses, the same builder the daemon
// logs from, so the metric and the log agree.
func (c *xpfCollector) collectHostInboundAmbiguousAddresses(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	for _, a := range dpuserspace.AmbiguousHostInboundAddresses(cfg) {
		c.emitConstMetric(ch, c.hostInboundAmbiguousAddrs,
			prometheus.GaugeValue, 1, a.Address, a.Family)
	}
}

// collectVRFOverlapPBRAdmitted emits xpf_vrf_overlap_pbr_admitted (#7991): a 1
// per cross-routing-instance L3 overlap on a config that also carries a PBR
// `then routing-instance` term — the combination the strict commit gate refuses
// (#7924) and a tolerant / peer-synced load (#1960) admits.
//
// Mirrors collectHostInboundAmbiguousAddresses above in every respect that
// matters, because it is the structurally identical situation: the tolerant path
// admitted something strict rejects, the condition is NOT self-healing, and the
// signal is config-derived so Collect calls this BEFORE the dataplane gate. The
// SSOT is config.TolerantVRFOverlapAdmissions, which runs the SAME detector the
// commit gate runs — so the metric and the commit advisory can never describe
// different detections.
func (c *xpfCollector) collectVRFOverlapPBRAdmitted(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	// #13498: the detector records one admission per overlapping prefix
	// PAIR, and one logical overlap can arise from more than one claim of
	// the same prefix — e.g. a prefix carried natively by tenant-a and
	// ALSO steered into tenant-a by a PBR term, against the same prefix
	// in tenant-b. Both pairs project onto the same
	// (instance_a, instance_b, prefix) series. A Prometheus registry
	// rejects a second sample with identical name+labels, so collapse
	// admissions to one sample per label set here. The detector keeps
	// both findings: its warnings name each side's origin, so deduping
	// there would renumber pinned advisory counts.
	seen := map[[3]string]bool{}
	for _, o := range config.TolerantVRFOverlapAdmissions(cfg) {
		key := [3]string{o.InstanceA, o.InstanceB, o.PrefixA}
		if seen[key] {
			continue
		}
		seen[key] = true
		c.emitConstMetric(ch, c.vrfOverlapPBRAdmitted,
			prometheus.GaugeValue, 1, o.InstanceA, o.InstanceB, o.PrefixA)
	}
}

// collectRIMemberDeviceConflicts emits an explicit zero/nonzero count for the
// tolerant-load #11060 quarantine. The metadata is captured at compile time so
// sanitizing RoutingInstances does not erase the incident from monitoring.
func (c *xpfCollector) collectRIMemberDeviceConflicts(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	c.emitConstMetric(ch, c.riMemberDeviceConflicts,
		prometheus.GaugeValue, float64(len(cfg.QuarantinedRIMemberDeviceConflicts)))
}

func (c *xpfCollector) collectGlobalCounters(ch chan<- prometheus.Metric, dp apiRuntimeDataPlane) {
	// #17193: one shared snapshot classifies every global counter once.
	// #3345: on a genuine counter-read failure, SKIP emitting the sample
	// instead of reporting a misleading 0, and bump
	// xpf_counter_read_errors_total once per failed scrape (the historic
	// closure bumped per failed counter; the alert contract is "a read
	// failed this scrape", and the snapshot preserves the first error).
	// #13274: ErrCounterNotPopulated is explicitly unsupported — omit the
	// sample WITHOUT bumping. A missing sample is distinguishable from a
	// 0 sample; a clean zero would make a degraded counter bridge
	// indistinguishable from "no events".
	indexes := []uint32{
		dataplane.GlobalCtrRxPackets, dataplane.GlobalCtrTxPackets,
		dataplane.GlobalCtrDrops, dataplane.GlobalCtrUnknownVLANDrops,
		dataplane.GlobalCtrDstMACDrops, dataplane.GlobalCtrSessionsNew,
		dataplane.GlobalCtrSessionsClosed, dataplane.GlobalCtrScreenDrops,
		dataplane.GlobalCtrPolicyDeny, dataplane.GlobalCtrNATAllocFail,
		dataplane.GlobalCtrNAT64Xlate, dataplane.GlobalCtrHostInboundDeny,
		dataplane.GlobalCtrTCEgressPackets,
		dataplane.GlobalCtrSyncookieSent, dataplane.GlobalCtrSyncookieValid,
		dataplane.GlobalCtrSyncookieInvalid, dataplane.GlobalCtrSyncookieBypass,
		dataplane.GlobalCtrSyncookieActiveBudget,
		dataplane.GlobalCtrFlowCacheHit, dataplane.GlobalCtrFlowCacheMiss,
		dataplane.GlobalCtrFlowCacheFlush, dataplane.GlobalCtrFlowCacheInvalidate,
	}
	for i := range dataplane.ScreenReasonCounters {
		indexes = append(indexes, dataplane.ScreenReasonCounters[i].Index)
	}
	snap := dataplane.ReadGlobalCounters(dp, indexes...)
	if snap.Err != nil {
		c.counterReadErrors.Add(1)
	}
	emit := func(desc *prometheus.Desc, idx uint32, labels ...string) {
		v, ok := snap.Value(idx)
		if !ok {
			return
		}
		c.emitConstMetric(ch, desc, prometheus.CounterValue, float64(v), labels...)
	}

	emit(c.packetsTotal, dataplane.GlobalCtrRxPackets, "rx")
	emit(c.packetsTotal, dataplane.GlobalCtrTxPackets, "tx")
	emit(c.dropsTotal, dataplane.GlobalCtrDrops)
	emit(c.unknownVLANDropsTotal, dataplane.GlobalCtrUnknownVLANDrops)
	emit(c.dstMACDropsTotal, dataplane.GlobalCtrDstMACDrops)
	emit(c.sessionsCreatedTotal, dataplane.GlobalCtrSessionsNew)
	emit(c.sessionsClosedTotal, dataplane.GlobalCtrSessionsClosed)
	emit(c.screenDropsTotal, dataplane.GlobalCtrScreenDrops)
	// #3343: per-reason screen-drop breakdown. Emit one labeled series per
	// reason in the shared table; a per-reason read failure SKIPS that series
	// (and is reflected in counterReadErrors) under the same #3345 contract
	// as `emit`.
	for i := range dataplane.ScreenReasonCounters {
		rc := &dataplane.ScreenReasonCounters[i]
		emit(c.screenDropsByReasonTotal, rc.Index, rc.Reason)
	}
	emit(c.policyDeniesTotal, dataplane.GlobalCtrPolicyDeny)
	emit(c.natAllocFailsTotal, dataplane.GlobalCtrNATAllocFail)
	emit(c.nat64XlateTotal, dataplane.GlobalCtrNAT64Xlate)
	emit(c.hostInboundDeny, dataplane.GlobalCtrHostInboundDeny)
	emit(c.tcEgressPacketsTotal, dataplane.GlobalCtrTCEgressPackets)

	// SYN cookie counters
	emit(c.syncookieTotal, dataplane.GlobalCtrSyncookieSent, "sent")
	emit(c.syncookieTotal, dataplane.GlobalCtrSyncookieValid, "valid")
	emit(c.syncookieTotal, dataplane.GlobalCtrSyncookieInvalid, "invalid")
	emit(c.syncookieTotal, dataplane.GlobalCtrSyncookieBypass, "bypass")
	emit(c.syncookieTotal, dataplane.GlobalCtrSyncookieActiveBudget, "active_budget")

	// Flow cache counters (IPv4 + IPv6)
	emit(c.flowCacheTotal, dataplane.GlobalCtrFlowCacheHit, "hit")
	emit(c.flowCacheTotal, dataplane.GlobalCtrFlowCacheMiss, "miss")
	emit(c.flowCacheTotal, dataplane.GlobalCtrFlowCacheFlush, "flush")
	emit(c.flowCacheTotal, dataplane.GlobalCtrFlowCacheInvalidate, "invalidate")
}

// emitCounterReadErrors emits the xpf_counter_read_errors_total scrape-error
// sample. #3345: always emitted (0 when healthy) so the signal is present for
// alerting whether or not any read failed. #3462: this MUST run AFTER every
// sub-collector that can bump counterReadErrors (collectHostInboundKernelDenies,
// collectGlobalCounters, collectPolicyCounters,
// collectFilterCounters; #3643 dropped the per-zone bumper) so a policy/filter
// read that fails in THIS scrape is reflected in THIS scrape's value, not lagged
// by one scrape (which it was when the sample was emitted from
// collectGlobalCounters before those collectors ran). #5045: Collect establishes
// this as a `defer` at the TOP of the method, so it runs at function exit — on
// EVERY return path (including the unloaded-dataplane early return, where the
// pre-gate host-inbound/lo0 collectors can have bumped counterReadErrors) —
// keeping the omit-plus-error contract intact even in a config-only / degraded
// boot. It reads only the atomic counter, so it is safe to call exactly once at
// the end regardless of dataplane-loaded state.
func (c *xpfCollector) emitCounterReadErrors(ch chan<- prometheus.Metric) {
	c.emitConstMetric(ch, c.counterReadErrorsTotal, prometheus.CounterValue,
		float64(c.counterReadErrors.Load()))
}

// emitInterfaceCounterReadErrors emits the xpf_interface_counter_read_errors_total
// scrape-error sample. #3464: always emitted (0 when healthy) so the signal is
// present for alerting whether or not any interface read failed. Collect calls
// it AFTER collectInterfaceCounters (the only bumper), so a failure this scrape
// is reflected in this scrape's value rather than lagging one scrape behind.
// Kept separate from emitCounterReadErrors because interface counters are out
// of the #3345 security-counter contract.
func (c *xpfCollector) emitInterfaceCounterReadErrors(ch chan<- prometheus.Metric) {
	c.emitConstMetric(ch, c.interfaceCounterReadErrorsTotal, prometheus.CounterValue,
		float64(c.interfaceCounterReadErrors.Load()))
}

// collectInterfaceHWDrops emits normalized ETHTOOL_GSTATS hardware drop
// counters (xpf_interface_hw_drops_total) for configured interfaces whose NIC
// driver exposes them (#19588). Control-plane ioctl only; zero dataplane impact.
func (c *xpfCollector) collectInterfaceHWDrops(ch chan<- prometheus.Metric) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	ifMap := allInterfaceNames(cfg)
	names := make([]string, 0, len(ifMap))
	for ifName := range ifMap {
		names = append(names, ifName)
	}
	sort.Strings(names)
	seenKernel := make(map[string]bool)
	for _, ifName := range names {
		kernel := cfg.ResolveKernelIfName(ifName)
		if kernel == "" || seenKernel[kernel] {
			continue
		}
		seenKernel[kernel] = true
		hw := c.deps.readNICStats(kernel)
		if !hw.Supported {
			continue
		}
		c.emitConstMetric(ch, c.ifaceHWDropsTotal, prometheus.CounterValue,
			float64(hw.RxOutOfBuffer), ifName, hw.Driver, "rx_out_of_buffer")
		c.emitConstMetric(ch, c.ifaceHWDropsTotal, prometheus.CounterValue,
			float64(hw.RxDiscardsPhy), ifName, hw.Driver, "rx_discards_phy")
		c.emitConstMetric(ch, c.ifaceHWDropsTotal, prometheus.CounterValue,
			float64(hw.RxMissedErrors), ifName, hw.Driver, "rx_missed_errors")
		c.emitConstMetric(ch, c.ifaceHWDropsTotal, prometheus.CounterValue,
			float64(hw.RxCRCErrors), ifName, hw.Driver, "rx_crc_errors")
		c.emitConstMetric(ch, c.ifaceHWDropsTotal, prometheus.CounterValue,
			float64(hw.TxDropped), ifName, hw.Driver, "tx_dropped")
	}
}

func (c *xpfCollector) collectInterfaceCounters(ch chan<- prometheus.Metric, dp apiRuntimeDataPlane) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}

	// #15228 A44-05: de-duplicate by resolved ifindex. allInterfaceNames
	// unions config base names (ge-0/0/0) with zone unit names
	// (ge-0/0/0.0); both resolve to the same kernel ifindex, so emitting
	// per name double-counts unit-0 interfaces. First name (sorted for
	// determinism) wins as the label.
	names := make([]string, 0, len(allInterfaceNames(cfg)))
	for ifName := range allInterfaceNames(cfg) {
		names = append(names, ifName)
	}
	sort.Strings(names)
	seenIfindex := make(map[int]string)
	for _, ifName := range names {
		// Translate Junos config name to Linux kernel ifname (#1565).
		iface, err := interfaceByName(cfg.ResolveKernelIfName(ifName))
		if err != nil {
			// #3464 / #19503: an absent kernel netdev (e.g., an HA peer-only
			// interface such as fab1 on node0, a logical-only RETH VLAN unit,
			// or an unattached interface) is not a counter-bridge failure.
			// Omit its per-interface samples without bumping
			// xpf_interface_counter_read_errors_total (consistent with REST
			// /interfaces, REST /stats/interfaces, gRPC GetInterfaces, and
			// pkg/api/README.md; supersedes #13273's missing-netdev bump).
			continue
		}
		if _, dup := seenIfindex[iface.Index]; dup {
			continue
		}
		seenIfindex[iface.Index] = ifName
		ctrs, err := dp.ReadInterfaceCounters(iface.Index)
		if err != nil {
			if errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
				// #19503: design-unbound non-AF_XDP interfaces (fxp*, em*,
				// lo*, fab*, tunnels, unzoned/refused netdevs) and logical
				// VLAN children have no per-interface userspace counter
				// source. Omit their samples without bumping
				// xpf_interface_counter_read_errors_total (mirroring
				// ErrCounterNotPopulated in collectZoneCounters).
				continue
			}
			// #3464: a per-interface counter-read failure SKIPS this
			// interface's samples (no misleading 0) and bumps
			// xpf_interface_counter_read_errors_total.
			c.interfaceCounterReadErrors.Add(1)
			continue
		}
		c.emitConstMetric(ch, c.ifacePacketsTotal, prometheus.CounterValue,
			float64(ctrs.RxPackets), ifName, "rx")
		c.emitConstMetric(ch, c.ifacePacketsTotal, prometheus.CounterValue,
			float64(ctrs.TxPackets), ifName, "tx")
		c.emitConstMetric(ch, c.ifaceBytesTotal, prometheus.CounterValue,
			float64(ctrs.RxBytes), ifName, "rx")
		c.emitConstMetric(ch, c.ifaceBytesTotal, prometheus.CounterValue,
			float64(ctrs.TxBytes), ifName, "tx")
	}
}

// collectZoneCounters emits the per-zone traffic-volume family
// (xpf_zone_packets_total / xpf_zone_bytes_total) plus the
// xpf_zone_counters_unpopulated_zones gauge.
//
// #3643 REMOVED this collector, for a reason that no longer holds and a
// conclusion that did. The reason: per-zone counters had no writer in the
// userspace era (the eBPF writers were deleted in #1476), so the family was
// permanently dead. That is now FALSE — #3651 shipped the populate path end to
// end (per-zone accounting on the Rust forward path in
// userspace-dp/src/afxdp/zone_counters.rs -> ProcessStatus.ZoneTrafficCounters
// -> syncBPFCountersLocked -> Manager.ReplaceZoneCounterOffsets), and
// `show security zones` and REST /security/zones have been reporting live
// per-zone volume since. Only the Prometheus surface was left behind, which is
// backwards: it is the one surface an operator actually alerts on. #3651
// restores it.
//
// The conclusion that DID hold, and the constraint on this code: the old
// collector read a DENSE MaxZones*2 per-CPU BPF array indexed by zone id.
// Stable-hash zone ids live in [1,65533] (config.StableZoneID, #3075) and
// MaxZones is 64, so essentially every real zone OOB'd the bounded Lookup and
// the collector's err != nil branch bumped xpf_counter_read_errors_total once
// per zone PER SCRAPE — a permanent false alert on the #3345 read-error signal,
// which is why dropping the family was the right call at the time.
//
// This collector cannot reintroduce that, structurally: its ONLY read is
// dp.ReadZoneCounters, which since #3643 keys a Go-side SPARSE
// map[uint16][2]CounterValue offset map and never indexes a dense array by
// position (pkg/dataplane/maps_counters.go). A large id is an ordinary map miss,
// not an out-of-bounds access. It is also not treated as an error — see below.
//
// Three-way read disposition:
//
//   - ErrCounterNotPopulated -> OMIT all four samples, count the zone into
//     xpf_zone_counters_unpopulated_zones, and do NOT bump counterReadErrors.
//     Unpopulated is a legitimate steady state, not a failure; routing it to the
//     error counter is exactly the #3643 false alert. It must stay non-erroring
//     even though it is now the rarer case.
//   - Any other error -> OMIT the samples and BUMP counterReadErrors. That is a
//     real degraded read, and the #3345/#3408 skip-and-bump contract applies:
//     never publish a 0 to stand in for a failed read.
//   - Success -> emit ingress/egress packets and bytes.
//
// Why omit rather than publish 0 for the unpopulated case: the helper's status
// snapshot is SPARSE and drops all-zero rows (ZoneCounterStore::snapshot), so
// ErrCounterNotPopulated conflates a pre-#3651 helper, a zone past the helper's
// 63 assignable hot-path slots whose traffic really is uncounted, and a merely
// idle zone. A 0 sample would be right only for the last and would silently
// understate the first two as "no traffic" — an authoritative zero over an
// unknown. The gauge makes the omission explicit instead.
func (c *xpfCollector) collectZoneCounters(ch chan<- prometheus.Metric, dp apiRuntimeDataPlane) {
	// The gauge is emitted on EVERY path through this function (0 when there is
	// nothing to report), so `> 0` is alertable and its absence means the scrape
	// did not run rather than "all zones healthy".
	unpopulated := 0
	defer func() {
		c.emitConstMetric(ch, c.zoneCountersUnpopulatedZones,
			prometheus.GaugeValue, float64(unpopulated))
	}()

	// #6843 R1: this runs ABOVE the dataplane-loaded gate. The guard below is
	// belt-and-braces, NOT a nil-safety requirement: Collect() already
	// dereferences c.deps unconditionally (metrics.go, c.deps.configPersistDegradedFn)
	// long before either position, so a nil deps hook panics regardless and the
	// below-gate position never actually ruled anything out. What the guard does
	// buy is the direct-call test path, where a collector method is invoked
	// without going through Collect().
	//
	// Counted, not pattern-matched -- and the count is TEN pre-gate collectors,
	// which partition into three sets, not two:
	//   - touch c.deps config AND guard: collectPBRStatus,
	//     collectHostInboundAddresslessZones, collectHostInboundAddresslessInterfaces,
	//     collectHostInboundAmbiguousAddresses, collectVRFOverlapPBRAdmitted (#7991).
	//   - touch NEITHER field, so need no guard: collectLo0Counters and the
	//     collectHostInbound{KernelDenies,JunosHostDenies,ICMPNDAccepts} readers.
	//   - touches c.deps and does NOT guard: collectFlowExportMetrics
	//     (metrics_system.go, c.deps.flowCollectorHealthFn). It is safe for the
	//     reason above, not because it was overlooked.
	// That third set is why "the collectHostInbound* family" would have been a
	// pattern-match rather than a check: an earlier revision of this comment
	// enumerated eight of the nine and its two-way split read as exhaustive.
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}
	// #6843 R1: this collector runs ABOVE the dataplane-loaded gate, so dp may
	// be nil or unloaded on a degraded / config-only boot. That is not an error
	// and not an empty result: every configured zone is genuinely "not known",
	// which is exactly what the gauge reports. Volume samples are omitted (there
	// is nothing to read) and no read error is recorded — an unloaded dataplane
	// is a state, not a failed read.
	loaded := dp != nil && dp.IsLoaded()
	var cr *dataplane.ApplyResult
	if loaded {
		cr = dataplane.LastApplyResultOf(dp)
	}

	// Iterate the CONFIGURED zone set (not cr.ZoneIDs) with the same nil-zone
	// skip the REST handler uses (#3493 tolerant/HA-sync configs can carry a nil
	// zone value). For ordinary configs this gauge counts exactly the zones REST
	// reports per_zone_counters_available:false for, pinned by
	// TestZoneUnpopulatedGaugeMatchesRESTAvailability — the two surfaces must
	// not drift.
	// The REST handler applies the same quarantine disposition: the authored
	// loser remains in the inventory but is marked unavailable instead of
	// reusing the survivor's live counters. This keeps the gauge and REST
	// availability count aligned for colliding configs; structured presence
	// remains an independent API concern.
	for zoneName, zone := range cfg.Security.Zones {
		if zone == nil {
			continue
		}
		if config.ZoneQuarantineExcludedReason(zoneName, cfg) != "" {
			unpopulated++
			continue
		}
		// No loaded dataplane, no apply result, or a configured zone the last
		// apply did not assign an id to: nothing has been published for it,
		// which is the unpopulated state, not an error. REST leaves
		// PerZoneCountersAvailable false here for the same reason.
		if !loaded || cr == nil {
			unpopulated++
			continue
		}
		zoneID, ok := cr.ZoneIDs[zoneName]
		if !ok {
			unpopulated++
			continue
		}

		ingress, errIn := dp.ReadZoneCounters(zoneID, 0)
		egress, errOut := dp.ReadZoneCounters(zoneID, 1)
		switch {
		case errors.Is(errIn, dataplane.ErrCounterNotPopulated) ||
			errors.Is(errOut, dataplane.ErrCounterNotPopulated):
			unpopulated++
			continue
		case errIn != nil || errOut != nil:
			c.counterReadErrors.Add(1)
			continue
		}

		c.emitConstMetric(ch, c.zonePacketsTotal, prometheus.CounterValue,
			float64(ingress.Packets), zoneName, "ingress")
		c.emitConstMetric(ch, c.zonePacketsTotal, prometheus.CounterValue,
			float64(egress.Packets), zoneName, "egress")
		c.emitConstMetric(ch, c.zoneBytesTotal, prometheus.CounterValue,
			float64(ingress.Bytes), zoneName, "ingress")
		c.emitConstMetric(ch, c.zoneBytesTotal, prometheus.CounterValue,
			float64(egress.Bytes), zoneName, "egress")
	}
}

func (c *xpfCollector) collectPolicyCounters(ch chan<- prometheus.Metric, dp apiRuntimeDataPlane) {
	// #7016: emitted on EVERY path through this function (0 when there is
	// nothing to report), so `> 0` is alertable and its absence means the
	// collector did not run. It mirrors the per-zone
	// xpf_zone_counters_unpopulated_zones disposition: an unpublished per-rule
	// counter OMITS the sample and counts here, and does NOT bump
	// counterReadErrors.
	//
	// Scope note: unlike the zone gauge (#6843 R1), this one is NOT hoisted
	// above the dataplane-loaded gate -- Collect calls collectPolicyCounters
	// only on the loaded path, so a degraded / config-only boot emits no policy
	// counter family at all. That is pre-existing and deliberately unchanged
	// here; the REST inventory's hit_counters_unavailable (#5580) is the signal
	// for the unloaded state.
	unpublished := 0
	defer func() {
		c.emitConstMetric(ch, c.policyCountersUnpublishedRules,
			prometheus.GaugeValue, float64(unpublished))
	}()

	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}

	// Honor `set security policy-stats system-wide enable` (#2008
	// M4). Junos collects per-policy hit counters only when policy-stats is
	// enabled system-wide; without the knob the firewall does not maintain
	// them. Mirror that: when PolicyStatsEnabled is false (the default), skip
	// per-policy counter collection so the stored-but-unenforced divergence
	// is closed. #3074: a policy with an explicit `then count` modifier
	// (`rule.Count`) opts into per-policy counting independent of the
	// system-wide knob (Junos per-policy `count`), so emit its counter even
	// when the global knob is off. The aggregate `policy_denies_total`
	// counter is emitted separately (collectGlobalCounters) and is
	// unaffected.
	statsEnabled := cfg.Security.PolicyStatsEnabled

	// #14360: mirror the REST inventory (#10530) and the runtime scrub
	// (#5577): a rule scrubbed for zone quarantine was never published,
	// so its unpublished read is a routine operator state, not the
	// #7567 publication failure the unpublished gauge alerts on. Compute
	// the exclusion set once per scrape; zone-pair endpoints quarantine
	// the whole rule, a scoped global is dropped only when a configured
	// side is emptied (ScopedGlobalQuarantineDropped) and otherwise
	// survives with its quarantined members pruned from the labels.
	quarantinedZones := config.ZoneQuarantineExclusionsForConfig(cfg)
	isQuarantinedZone := func(name string) bool {
		_, ok := quarantinedZones[name]
		return ok
	}
	pruneQuarantinedScope := func(scope []string) []string {
		if len(scope) == 0 {
			return scope
		}
		pruned := make([]string, 0, len(scope))
		touched := false
		for _, name := range scope {
			if isQuarantinedZone(name) {
				touched = true
				continue
			}
			pruned = append(pruned, name)
		}
		if !touched {
			return scope
		}
		return pruned
	}

	// #3965: read the whole policy set from ONE snapshot instead of calling
	// ReadPolicyCounters once per policy. The per-policy read rebuilt the
	// ruleID->counter index and rescanned the config under the dataplane's
	// policy mutex on EVERY call, so a scrape of P policies was O(P*(P+C)) with
	// the mutex held the entire time — starving commit/apply. NewPolicyCounter
	// Reader builds the index once (O(P+C), one brief lock) when the dataplane
	// provides the bulk snapshot, and falls back to the per-policy read
	// otherwise. A policy the helper has not published yields
	// ErrPolicyCounterUnpublished; the sample is skipped for it exactly as for a
	// failed read (#3345: never a 0 standing in for an unknown), but it counts
	// into xpf_policy_counters_unpublished_rules instead of bumping
	// counterReadErrors -- unpublished is a no-data window, not a failure
	// (#7016). A genuine read failure keeps the #3345/#3408 skip-and-bump.
	readPolicy := dpuserspace.NewPolicyCounterReader(dp, cfg, dp.ReadPolicyCounters)

	var policySetID uint32
	for _, zpp := range cfg.Security.Policies {
		// #3476: the compile path normalizes nil entries out, but the
		// tolerant / HA-sync config path (#3474) can leave a nil zone-pair
		// set or rule that the runtime walker skips. Mirror that here so a
		// Prometheus scrape does not crash on zpp.FromZone / rule.Count.
		if zpp == nil {
			policySetID++
			continue
		}
		fromZone := zpp.FromZone
		toZone := zpp.ToZone
		// #14360: either endpoint quarantined scrubs the whole zone-pair
		// rule at apply; skip it without counting unpublished (see above).
		ruleQuarantined := isQuarantinedZone(fromZone) || isQuarantinedZone(toZone)
		for i, rule := range zpp.Policies {
			if rule == nil {
				continue
			}
			if ruleQuarantined {
				continue
			}
			if !statsEnabled && !rule.Count {
				continue
			}
			policyID := policyCounterID(policySetID, i)
			ctrs, err := readPolicy(policyID)
			if err != nil {
				// #7016: unpublished is a no-data window, not a degraded read.
				// Skip the sample either way (#3345: never a 0 standing in for
				// an unknown), but bump the ERROR counter only for a genuine
				// failure -- routing the warm-up window there is exactly the
				// #3643 false alert.
				if errors.Is(err, dpuserspace.ErrPolicyCounterUnpublished) {
					unpublished++
				} else {
					c.counterReadErrors.Add(1)
				}
				continue
			}
			c.emitConstMetric(ch, c.policyHitsTotal, prometheus.CounterValue,
				float64(ctrs.Packets), fromZone, toZone, rule.Name)
		}
		policySetID++
	}

	for i, rule := range cfg.Security.GlobalPolicies {
		if rule == nil {
			continue
		}
		if !statsEnabled && !rule.Count {
			continue
		}
		// #14360: a configured side emptied by quarantine drops the whole
		// global at apply (ScopedGlobalQuarantineDropped, #12897); skip it
		// without counting unpublished. A mixed scope survives — prune its
		// quarantined members for the labels below.
		if config.ScopedGlobalQuarantineDropped(rule.Match.FromZones, rule.Match.ToZones, quarantinedZones) {
			continue
		}
		policyID := policyCounterID(policySetID, i)
		ctrs, err := readPolicy(policyID)
		if err != nil {
			// #7016: see the zone-pair loop above.
			if errors.Is(err, dpuserspace.ErrPolicyCounterUnpublished) {
				unpublished++
			} else {
				c.counterReadErrors.Add(1)
			}
			continue
		}
		// #3286: a scoped global policy (#3148 `match from-zone`/`to-zone`)
		// narrows itself to a zone pair. Prometheus is the canonical
		// counter-validation surface, so the per-policy hit metric must
		// carry the real scope on its from_zone/to_zone labels instead of
		// the all-zones "*"/"*" — otherwise scoped-global counters are
		// indistinguishable from an all-zones global. An unscoped global
		// keeps from_zone="*"/to_zone="*" (no regression). The rule label
		// is unchanged.
		// #4626: a scoped global's scope is a zone SET; label it via the
		// shared SSOT (unscoped → "*").
		// #14360: label the pruned surviving scope, never a quarantined
		// member (a wholly-pruned side was skipped above, so a non-empty
		// authored side still has a survivor here).
		fromZone := config.ScopeLabelOr(pruneQuarantinedScope(rule.Match.FromZones), "*")
		toZone := config.ScopeLabelOr(pruneQuarantinedScope(rule.Match.ToZones), "*")
		c.emitConstMetric(ch, c.policyHitsTotal, prometheus.CounterValue,
			float64(ctrs.Packets), fromZone, toZone, rule.Name)
	}

	// #3363: emit the IMPLICIT default-policy hit counter (read via the
	// reserved DefaultPolicySentinelID handle) as its own time series, labeled
	// from_zone="-"/to_zone="-"/policy=dataplane.DefaultPolicyName so an
	// operator can alert on default-deny rate — the security-critical catch-all
	// that was previously uncounted. Gated on policy-stats like the per-rule
	// metrics above so all surfaces agree.
	if statsEnabled {
		ctrs, err := readPolicy(dataplane.DefaultPolicySentinelID)
		switch {
		case err == nil:
			c.emitConstMetric(ch, c.policyHitsTotal, prometheus.CounterValue,
				float64(ctrs.Packets), "-", "-", dataplane.DefaultPolicyName)
		case errors.Is(err, dpuserspace.ErrPolicyCounterUnpublished):
			// #7016: see the zone-pair loop above.
			unpublished++
		default:
			c.counterReadErrors.Add(1)
		}
	}
}

func (c *xpfCollector) collectFilterCounters(ch chan<- prometheus.Metric, dp apiRuntimeDataPlane, userspaceStatus *dpuserspace.ProcessStatus) {
	cfg := c.deps.activeConfig()
	if cfg == nil {
		return
	}

	// #3461: merge the userspace helper-published per-term hit counters
	// (filter_term_counters) into xpf_filter_hits_total. The userspace-dp
	// runtime publishes filter hits HERE, not in the retired eBPF map, so
	// without this merge the canonical metrics path reports 0/stale while
	// the text commands show real hits. The userspace merge is independent
	// of the eBPF apply result, so it must NOT be gated on cr/FilterIDs
	// below.
	//
	// #5317: the ProcessStatus is fetched ONCE per scrape by Collect (via
	// fetchUserspaceStatus) and shared with collectUserspaceStatus, so this
	// no longer issues its own control-socket Status() round trip. A nil
	// pointer yields an empty name index, so the userspace merge is a
	// no-op and the map path is unaffected.
	// #16464: fold suppressed-member clone rows into their source before
	// the name aggregation, so member-unit hits reach the source series.
	// #16460: Prometheus has no ordinal label, so this collector folds
	// the per-instance rows by (family, filter, term name) via
	// AggregateFirewallFilterTermCountersByName, while the text paths key
	// per instance. Folding here (not in the shared index) keeps the
	// #15192 single-series-per-name guarantee.
	userspaceCounters := dpuserspace.AggregateFirewallFilterTermCountersByNameForConfig(userspaceStatus, cfg)
	cloneFold16464 := dpuserspace.BuildCloneCounterFold16464(cfg)

	// Keep the ordinal index lazy: ordinary authored series need the name
	// aggregate above, while the synthetic fallback must distinguish its
	// own final row from an uncounted authored term of the same name.
	var userspaceCountersByOrdinal map[dpuserspace.FirewallFilterTermCounterKey]dpuserspace.FirewallFilterTermCounterStatus

	// The retired-eBPF/map counter path is gated on a compile result carrying
	// filter IDs; it may be absent (a pure userspace dataplane) without
	// suppressing the userspace merge above.
	cr := dataplane.LastApplyResultOf(dp)

	// #15192: a leniently-loaded filter may carry two same-named terms (a
	// repeated hierarchical term stanza an older binary strict-committed).
	// Emitting one xpf_filter_hits_total series per term instance would
	// publish the identical (filter,family,term) labelset twice, which
	// fails Prometheus Gather and 500s every scrape. Aggregate per key:
	// sum the map-slot packets of every same-named instance, and merge the
	// single userspace counter for the shared key exactly once.
	type filterTermAgg15192 struct {
		totalPkts   uint64
		emit        bool
		userspaceIn bool
	}
	emitFilters := func(family string, filters map[string]*config.FirewallFilter) {
		names := make([]string, 0, len(filters))
		for name := range filters {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			filter := filters[name]
			if filter == nil {
				// Lenient restore and HA peer-sync may preserve nil map
				// values. A missing filter has no counters to report.
				continue
			}
			if source, _ := filter.SuppressedMemberFBF11321(); source != "" {
				continue
			}

			// Resolve the map-counter span for this filter, if the compile
			// result carries it.
			var ruleOffset uint32
			var hasMap bool
			if cr != nil && cr.FilterIDs != nil {
				if fid, ok := cr.FilterIDs[family+":"+name]; ok {
					if fcfg, err := dp.ReadFilterConfig(fid); err == nil {
						ruleOffset = fcfg.RuleStart
						hasMap = true
					} else if !errors.Is(err, dataplane.ErrFilterConfigNotApplicable) {
						// Skip the map path for this filter, but still surface
						// any userspace-published term counters below.
						c.counterReadErrors.Add(1)
					}
				}
			}

			// #16464: clone eBPF spans folded per-term below.
			cloneRuleStart16464 := make(map[string]uint32)
			cloneHas16464 := make(map[string]bool)
			if cr != nil && cr.FilterIDs != nil {
				for cloneName, source := range cloneFold16464[family] {
					if source != name {
						continue
					}
					if fid, ok := cr.FilterIDs[family+":"+cloneName]; ok {
						if fcfg, err := dp.ReadFilterConfig(fid); err == nil {
							cloneRuleStart16464[cloneName] = fcfg.RuleStart
							cloneHas16464[cloneName] = true
						} else if !errors.Is(err, dataplane.ErrFilterConfigNotApplicable) {
							c.counterReadErrors.Add(1)
						}
					}
				}
			}
			aggs := make(map[string]*filterTermAgg15192)
			var termOrder []string
			for _, term := range filter.Terms {
				if term == nil || term.Name == "" {
					// Tolerant config paths can retain nil term slots. They
					// have no counter series and must not abort a scrape.
					continue
				}
				agg := aggs[term.Name]
				if agg == nil {
					agg = &filterTermAgg15192{}
					aggs[term.Name] = agg
					termOrder = append(termOrder, term.Name)
				}
				// #3459: the per-term counter-slot stride is the shared SSOT
				// config.FilterTermExpansionCount (full src×dst×dstPort×
				// srcPort cross-product, with prefix-list prefixes folded into
				// src/dst) — NOT the old nSrc*nDst that ignored ports and
				// prefix-lists and drifted later terms onto a neighbouring
				// term's slots, mis-attributing the hit.
				numRules := config.FilterTermExpansionCount(term, cfg.PolicyOptions.PrefixLists)
				mapFailed := false
				if hasMap {
					for i := uint32(0); i < numRules; i++ {
						if ctrs, err := dp.ReadFilterCounters(ruleOffset + i); err == nil {
							agg.totalPkts += ctrs.Packets
						} else {
							c.counterReadErrors.Add(1)
							mapFailed = true
						}
					}
					// Advance the offset regardless so later terms stay aligned.
					ruleOffset += numRules
				}
				// #16464: fold clone eBPF slots (same term name).
				cloneMapFailed16464 := false
				for cloneName := range cloneHas16464 {
					cloneFilter := filters[cloneName]
					if cloneFilter == nil {
						continue
					}
					cloneOffset := cloneRuleStart16464[cloneName]
					matched := false
					for _, ct := range cloneFilter.Terms {
						if ct == nil || ct.Name == "" {
							continue
						}
						cn := config.FilterTermExpansionCount(ct, cfg.PolicyOptions.PrefixLists)
						if ct.Name == term.Name && !matched {
							for i := uint32(0); i < cn; i++ {
								if ctrs, err := dp.ReadFilterCounters(cloneOffset + i); err == nil {
									agg.totalPkts += ctrs.Packets
								} else {
									c.counterReadErrors.Add(1)
									cloneMapFailed16464 = true
								}
							}
							matched = true
						}
						cloneOffset += cn
					}
				}
				mapFailed = mapFailed || cloneMapFailed16464

				userspaceCounter, userspaceOk := userspaceCounters[dpuserspace.FirewallFilterTermCounterNameKey{
					Family: family, FilterName: name, TermName: term.Name,
				}]
				if userspaceOk && !agg.userspaceIn {
					agg.totalPkts += userspaceCounter.Packets
					agg.userspaceIn = true
				}

				// #3408: on a map read failure with NO userspace signal, SKIP
				// this term's sample (a missing sample, not a stale/partial 0)
				// — matching the zone/policy collectors — and rely on the
				// bumped counterReadErrors. A userspace-published counter is a
				// real signal, so still emit when one is present (#3461). For
				// a duplicated key the verdict is per instance: one failed
				// instance does not suppress a sibling that did emit.
				if mapFailed && !userspaceOk {
					continue
				}
				// #16454 + #16464: a term without `then count` is not
				// instrumented; never emit a series for it. Clone map slots
				// only make a counted term emit when they exist.
				if term.Count != "" && (hasMap || len(cloneHas16464) > 0 || userspaceOk) {
					agg.emit = true
				}
			}
			for _, termName := range termOrder {
				agg := aggs[termName]
				if agg == nil || !agg.emit {
					continue
				}
				c.emitConstMetric(ch, c.filterHitsTotal, prometheus.CounterValue,
					float64(agg.totalPkts), name, family, termName)
			}
			// #18728: the synthetic implicit-discard term is not in
			// filter.Terms, so its helper counter gets its own series. An
			// authored term of the same name that EMITTED already owns that
			// labelset (the by-name aggregate folded the synthetic row into
			// it), so do not emit a duplicate (#15192). If the authored
			// aggregate did not emit, select the synthetic row by its
			// ordinal: using the by-name total here would also include an
			// uncounted authored row, or could invent a synthetic series
			// from an authored-only status row.
			authoredAgg := aggs[dpuserspace.ImplicitDiscardTermName]
			if (authoredAgg == nil || !authoredAgg.emit) && !config.FirewallFilterHasCatchAll(filter) {
				if userspaceCountersByOrdinal == nil {
					userspaceCountersByOrdinal = dpuserspace.BuildFirewallFilterTermCounterIndexForConfig(userspaceStatus, cfg)
				}
				if ctr, ok := dpuserspace.ImplicitDiscardCounterForFilter(
					userspaceCountersByOrdinal, family, name, filter); ok {
					c.emitConstMetric(ch, c.filterHitsTotal, prometheus.CounterValue,
						float64(ctr.Packets), name, family, dpuserspace.ImplicitDiscardTermName)
				}
			}
		}
	}

	emitFilters("inet", cfg.Firewall.FiltersInet)
	emitFilters("inet6", cfg.Firewall.FiltersInet6)
	emitFilters("bridge", cfg.Firewall.FiltersBridge)
}
