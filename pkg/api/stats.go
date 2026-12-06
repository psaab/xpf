package api

import (
	"errors"
	"net"
	"net/http"
	"sort"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

func (s *Server) globalStatsHandler(w http.ResponseWriter, _ *http.Request) {
	var stats GlobalStats

	// #3681 (H04/H05/L03): the kernel nftables host-inbound DROP counters are
	// the PRIMARY host-inbound enforcement signal (distinct from the userspace-dp
	// HostInboundDeny below — not a double count). The `inet xpf_hostinbound`
	// chain is installed by the daemon INDEPENDENT of dataplane load state and
	// keeps dropping control-plane traffic in a config-only / degraded boot, so
	// read it BEFORE the dataplane gate — matching the Prometheus collector
	// (collectHostInboundKernelDenies runs before its dataplane gate). Otherwise
	// REST automation loses the host-inbound signal exactly when management-plane
	// exposure matters most. `readHostInboundDenyCounters` is the same
	// package-var indirection the collector uses, so this path is unit-testable
	// without a live kernel.
	//
	// #3681 (H05): mirror the #3345 "counter unavailable != zero" contract — on a
	// netlink read failure mark the aggregate Unavailable (its 0 is NOT
	// authoritative) instead of silently reporting a misleading "0 denies". The
	// Prometheus analogue omits the series and bumps xpf_counter_read_errors_total.
	//
	// #3681 (L03): keep the per-zone/family breakdown so the aggregate scalar's
	// [zone, family] dimensions (WAN-v4 vs WAN-v6 vs unexpected-internal-zone —
	// the incident-response signal) are not lost.
	//
	// #5719: the same marker covers a COUNTERLESS table. The #5644 cold-boot
	// fail-closed fence installs `inet xpf_hostinbound` with catch-all DROPs and
	// deliberately NO named counters, so while it enforces, the object walk
	// returns an empty set from a table that is actively dropping host-bound
	// traffic — publishing `host_inbound_kernel_denies: 0` with no marker would
	// certify "no denies" during exactly the degraded window that most needs the
	// signal. An ABSENT table stays an authoritative 0 (no enforcement really is
	// no denies), and a table whose real deny counters merely READ zero also
	// stays authoritative: those counter objects exist, so the read is Counted.
	kc, nftState, err := readHostInboundDenyCounters()
	switch {
	case err != nil:
		stats.HostInboundKernelDeniesUnavailable = true
	case nftState == xnft.HostInboundTableCounterless:
		stats.HostInboundKernelDeniesUnavailable = true
	default:
		for _, ctr := range kc {
			stats.HostInboundKernelDenies += ctr.Packets
			stats.HostInboundKernelDenyDetail = append(stats.HostInboundKernelDenyDetail,
				HostInboundKernelDenyCount{
					Zone:    ctr.Zone,
					Family:  ctr.Family,
					Packets: ctr.Packets,
					Bytes:   ctr.Bytes,
				})
		}
	}

	// #3681 (H04): the userspace-dp global counters below genuinely require a
	// loaded dataplane. On a degraded / config-only boot return a PARTIAL
	// response (200) carrying the dataplane-independent kernel host-inbound
	// counters read above plus an explicit DataplaneDegraded flag, instead of a
	// blanket 503 that would hide the host-inbound signal. The scope of the gate
	// is now exactly the counters that depend on the dataplane.
	if s.dp == nil || !s.dp.IsLoaded() {
		stats.DataplaneDegraded = true
		writeOK(w, stats)
		return
	}

	// #17193: one shared snapshot classifies every global counter once.
	// #3345: real read failures remain fatal; #13274: an explicitly
	// unsupported counter is reported in unavailable_counters while the
	// other stats stay useful (its numeric field is not authoritative).
	snap := dataplane.ReadGlobalCounters(s.dp,
		dataplane.GlobalCtrRxPackets, dataplane.GlobalCtrTxPackets,
		dataplane.GlobalCtrDrops, dataplane.GlobalCtrUnknownVLANDrops,
		dataplane.GlobalCtrDstMACDrops, dataplane.GlobalCtrSessionsNew,
		dataplane.GlobalCtrSessionsClosed, dataplane.GlobalCtrScreenDrops,
		dataplane.GlobalCtrPolicyDeny, dataplane.GlobalCtrNATAllocFail,
		dataplane.GlobalCtrHostInboundDeny, dataplane.GlobalCtrHostInbound,
		dataplane.GlobalCtrNAT64Xlate, dataplane.GlobalCtrTCEgressPackets,
		dataplane.GlobalCtrFabricRedirect, dataplane.GlobalCtrFabricFwdDrop,
		dataplane.GlobalCtrFlowCacheHit, dataplane.GlobalCtrFlowCacheMiss,
		dataplane.GlobalCtrFlowCacheFlush, dataplane.GlobalCtrFlowCacheInvalidate)
	value := func(idx uint32) uint64 {
		v, _ := snap.Value(idx)
		return v
	}
	stats.RxPackets = value(dataplane.GlobalCtrRxPackets)
	stats.TxPackets = value(dataplane.GlobalCtrTxPackets)
	stats.Drops = value(dataplane.GlobalCtrDrops)
	stats.UnknownVLANDrops = value(dataplane.GlobalCtrUnknownVLANDrops)
	stats.DstMACDrops = value(dataplane.GlobalCtrDstMACDrops)
	stats.SessionsCreated = value(dataplane.GlobalCtrSessionsNew)
	stats.SessionsClosed = value(dataplane.GlobalCtrSessionsClosed)
	stats.ScreenDrops = value(dataplane.GlobalCtrScreenDrops)
	stats.PolicyDenies = value(dataplane.GlobalCtrPolicyDeny)
	stats.NATAllocFails = value(dataplane.GlobalCtrNATAllocFail)
	stats.HostInboundDeny = value(dataplane.GlobalCtrHostInboundDeny)
	stats.HostInboundAllowed = value(dataplane.GlobalCtrHostInbound)
	stats.NAT64Translations = value(dataplane.GlobalCtrNAT64Xlate)
	stats.TCEgressPackets = value(dataplane.GlobalCtrTCEgressPackets)
	stats.FabricRedirects = value(dataplane.GlobalCtrFabricRedirect)
	stats.FabricFwdDrops = value(dataplane.GlobalCtrFabricFwdDrop)
	stats.FlowCacheHits = value(dataplane.GlobalCtrFlowCacheHit)
	stats.FlowCacheMisses = value(dataplane.GlobalCtrFlowCacheMiss)
	stats.FlowCacheFlushes = value(dataplane.GlobalCtrFlowCacheFlush)
	stats.FlowCacheInvalidates = value(dataplane.GlobalCtrFlowCacheInvalidate)
	// #13274 read order, preserved: the unavailable list is built in the
	// historic append order (tc, fabric, flush, invalidate as first
	// encountered by the old readCounter sequence). The snapshot
	// preserves request order, which for the four unsourced indexes
	// differs, so project explicitly.
	for _, idx := range []uint32{
		dataplane.GlobalCtrTCEgressPackets, dataplane.GlobalCtrFabricRedirect,
		dataplane.GlobalCtrFlowCacheFlush, dataplane.GlobalCtrFlowCacheInvalidate,
	} {
		if snap.IsUnavailable(idx) {
			stats.UnavailableCounters = append(stats.UnavailableCounters, dataplane.GlobalCounterName(idx))
		}
	}
	// Any other unavailable index (future reclassification) is named too,
	// after the historic four, instead of being silently dropped.
	for _, idx := range snap.Unavailable {
		switch idx {
		case dataplane.GlobalCtrTCEgressPackets, dataplane.GlobalCtrFabricRedirect,
			dataplane.GlobalCtrFlowCacheFlush, dataplane.GlobalCtrFlowCacheInvalidate:
		default:
			stats.UnavailableCounters = append(stats.UnavailableCounters, dataplane.GlobalCounterName(idx))
		}
	}

	if snap.Err != nil {
		writeError(w, http.StatusInternalServerError,
			"global counter read failed: "+snap.Err.Error())
		return
	}

	writeOK(w, stats)
}

func (s *Server) ifaceStatsHandler(w http.ResponseWriter, _ *http.Request) {
	if s.dp == nil || !s.dp.IsLoaded() {
		writeError(w, http.StatusServiceUnavailable, "dataplane not loaded")
		return
	}
	cfg := s.store.ActiveConfig()
	if cfg == nil {
		writeOK(w, []InterfaceStats{})
		return
	}

	// Resolve deterministic canonical interface->zone bindings and quarantine
	// dispositions (#15726, #19565).
	ifBindings := config.InterfaceZoneBindings(cfg)

	var result []InterfaceStats
	for ifName := range allInterfaceNames(cfg) {
		// Translate Junos config name to Linux kernel ifname (#1565).
		iface, err := net.InterfaceByName(cfg.ResolveKernelIfName(ifName))
		if err != nil {
			continue
		}
		binding := ifBindings[ifName]
		is := InterfaceStats{
			Name:           ifName,
			Ifindex:        iface.Index,
			Zone:           binding.Zone,
			ZoneQuarantine: restInterfaceZoneQuarantine(binding),
		}
		// #3464 / #19503: keep the row with an explicit Unavailable marker when
		// per-interface dataplane counters are either not applicable (unbound
		// non-AF_XDP interface or logical VLAN child) or failed to read, so the
		// zero fields are never mistaken for an authoritative idle interface.
		ctrs, err := s.dp.ReadInterfaceCounters(iface.Index)
		switch {
		case err == nil:
			is.RxPackets = ctrs.RxPackets
			is.RxBytes = ctrs.RxBytes
			is.TxPackets = ctrs.TxPackets
			is.TxBytes = ctrs.TxBytes
		case errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable):
			// Not a counter-bridge failure; counters are simply not tracked
			// per-interface in userspace (e.g., fxp*/lo*/tunnels, VLAN units).
			is.Unavailable = true
		default:
			is.Unavailable = true
		}
		result = append(result, is)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	writeOK(w, result)
}

func (s *Server) zoneStatsHandler(w http.ResponseWriter, _ *http.Request) {
	s.zonesHandler(w, nil)
}

func (s *Server) clearCountersHandler(w http.ResponseWriter, _ *http.Request) {
	if s.dp == nil || !s.dp.IsLoaded() {
		writeError(w, http.StatusServiceUnavailable, "dataplane not loaded")
		return
	}
	if err := s.dp.ClearAllCounters(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, map[string]string{"status": "ok"})
}
