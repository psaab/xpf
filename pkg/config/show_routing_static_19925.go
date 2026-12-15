package config

import (
	"fmt"
	"io"
	"strconv"
)

func formatStaticRoutePref(pref int) string {
	if pref == 0 {
		return strconv.Itoa(DefaultStaticRoutePreference)
	}
	return strconv.Itoa(pref)
}

func formatStaticNextHop(nh NextHopEntry) string {
	if nh.Interface != "" {
		if nh.Address != "" {
			return nh.Address + " via " + nh.Interface
		}
		return "via " + nh.Interface
	}
	return nh.Address
}

func staticRouteHasMetricDetail(tiers []StaticRouteNextHopTier) bool {
	for _, tier := range tiers {
		if tier.Metric > 0 {
			return true
		}
		for _, nh := range tier.NextHops {
			if nh.HasMetric {
				return true
			}
		}
	}
	return false
}

func staticRouteHasInstanceTierDetail(tiers []StaticRouteNextHopTier) bool {
	return len(tiers) > 1 || staticRouteHasMetricDetail(tiers)
}

// WriteStaticRouteTableRows renders one static route into a main-table
// (`inet.0` or `inet6.0`) routing-options listing by iterating
// StaticRouteNextHopTiers directly in priority order (#19925). Plain
// single-tier zero-metric routes preserve historical column output without
// trailing spaces; multi-tier or metric-qualified routes surface tier index
// and metric so equal-preference failover vs ECMP is unambiguous.
func WriteStaticRouteTableRows(w io.Writer, sr *StaticRoute, excludedReason string, ipv6 bool) {
	if sr == nil {
		return
	}
	writeRow := func(dest, nhStr string, pref int, suffix string) {
		prefStr := formatStaticRoutePref(pref)
		if ipv6 {
			if suffix != "" {
				fmt.Fprintf(w, "  %-40s %-30s %-6s %s\n", dest, nhStr, prefStr, suffix)
			} else {
				fmt.Fprintf(w, "  %-40s %-30s %s\n", dest, nhStr, prefStr)
			}
			return
		}
		if suffix != "" {
			fmt.Fprintf(w, "  %-24s %-20s %-6s %s\n", dest, nhStr, prefStr, suffix)
		} else {
			fmt.Fprintf(w, "  %-24s %-20s %s\n", dest, nhStr, prefStr)
		}
	}
	writeExcluded := func() {
		if excludedReason != "" {
			fmt.Fprintf(w, "      NOT INSTALLED: %s\n", excludedReason)
		}
	}
	if sr.Discard {
		writeRow(sr.Destination, "discard", sr.Preference, "")
		writeExcluded()
		return
	}
	if sr.Reject {
		writeRow(sr.Destination, "reject", sr.Preference, "")
		writeExcluded()
		return
	}
	if sr.NextTable != "" {
		writeRow(sr.Destination, "next-table "+sr.NextTable, sr.Preference, "")
		writeExcluded()
		return
	}
	tiers := StaticRouteNextHopTiers(sr)
	showTier := staticRouteHasMetricDetail(tiers)
	rowIdx := 0
	for tierIdx, tier := range tiers {
		suffix := ""
		if showTier {
			suffix = fmt.Sprintf("tier %d metric %d", tierIdx+1, tier.Metric)
		}
		for _, nh := range tier.NextHops {
			dest := sr.Destination
			if rowIdx > 0 {
				dest = ""
			}
			writeRow(dest, formatStaticNextHop(nh), tier.Preference, suffix)
			rowIdx++
		}
	}
	writeExcluded()
}

// WriteInstanceStaticRouteRows renders one routing-instance static route in
// StaticRouteNextHopTiers priority order, surfacing effective preference,
// metric, and tier grouping while retaining non-forwarding dispositions and
// NOT INSTALLED reasons (#19925). Shared by local CLI and gRPC detail views.
func WriteInstanceStaticRouteRows(w io.Writer, sr *StaticRoute, excludedReason string) {
	if sr == nil {
		return
	}
	writeExcluded := func() {
		if excludedReason != "" {
			fmt.Fprintf(w, "      NOT INSTALLED: %s\n", excludedReason)
		}
	}
	if sr.Discard {
		fmt.Fprintf(w, "    %s -> discard\n", sr.Destination)
		writeExcluded()
		return
	}
	if sr.Reject {
		fmt.Fprintf(w, "    %s -> reject\n", sr.Destination)
		writeExcluded()
		return
	}
	if sr.NextTable != "" {
		fmt.Fprintf(w, "    %s -> next-table %s\n", sr.Destination, sr.NextTable)
		writeExcluded()
		return
	}
	tiers := StaticRouteNextHopTiers(sr)
	showTier := staticRouteHasInstanceTierDetail(tiers)
	for tierIdx, tier := range tiers {
		pref := tier.Preference
		if pref == 0 {
			pref = DefaultStaticRoutePreference
		}
		for _, nh := range tier.NextHops {
			nhStr := formatStaticNextHop(nh)
			if showTier {
				fmt.Fprintf(w, "    %s -> %s (tier %d, pref %d, metric %d)\n",
					sr.Destination, nhStr, tierIdx+1, pref, tier.Metric)
			} else {
				fmt.Fprintf(w, "    %s -> %s (pref %d, metric %d)\n",
					sr.Destination, nhStr, pref, tier.Metric)
			}
		}
	}
	writeExcluded()
}
