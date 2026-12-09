package userspace

import (
	"net/netip"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/routing"
)

// allowClusterTerminalSnapshot19081 enforces config-side ClusterTerminal
// invariants (#19081) on top of fibimport's FRR RIB tag-2500 provenance check:
//   - only when fibimport positively verified lr.ClusterTerminal;
//   - only in cluster mode (cfg.Chassis.Cluster != nil): standalone nodes never
//     render cluster Null0 defaults;
//   - only in the default/main table (table 254), where renderClusterModeDefaults
//     emits them;
//   - never when the operator explicitly configured a FIB-rendered default
//     discard/reject static route (or unconditional generate default) at
//     preference <= 250 for that family (which beats — or at exact AD 250
//     shares FRR staticd's YANG key with — FRR's AD-250 cluster Null0).
func allowClusterTerminalSnapshot19081(cfg *config.Config, lr routing.LearnedRoute, family string) bool {
	if !lr.ClusterTerminal {
		return false
	}
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return false
	}
	if lr.TableID != learnedRouteMainTableID {
		return false
	}
	if operatorConfigOwnsDefaultNegative19081(cfg, family) {
		return false
	}
	return true
}

func strictDefaultPrefixMatchesFamily19081(dst, family string) bool {
	if config.CIDRMaskHelperRefusesPadding(dst) {
		return false
	}
	pfx, err := netip.ParsePrefix(dst)
	if err != nil || pfx.Bits() != 0 {
		return false
	}
	if family == "inet6" {
		return pfx.Addr().Is6()
	}
	return family == "inet" && pfx.Addr().Is4()
}

func operatorConfigOwnsDefaultNegative19081(cfg *config.Config, family string) bool {
	if cfg == nil {
		return false
	}
	isisActive := config.ISISDistanceActive(cfg.Protocols.ISIS)

	checkStatics := func(routes []*config.StaticRoute) bool {
		for _, sr := range routes {
			// #19081/#19083: skip no-install, next-table, and family-mismatched
			// statics through the shared FRR render predicate so a non-FIB
			// discard/reject never suppresses a genuine tag-2500 cluster Null0.
			if !config.StaticRouteRendersFIB(sr) {
				continue
			}
			if !sr.Discard && !sr.Reject {
				continue
			}
			if !strictDefaultPrefixMatchesFamily19081(sr.Destination, family) {
				continue
			}
			pref := sr.Preference
			if pref <= 0 {
				pref = 5
			}
			if isisActive && config.ISISStaticDistanceConflict(pref) {
				continue
			}
			if pref <= frr.ClusterNull0AdminDistance {
				return true
			}
		}
		return false
	}

	if checkStatics(cfg.RoutingOptions.StaticRoutes) ||
		checkStatics(cfg.RoutingOptions.Inet6StaticRoutes) {
		return true
	}
	for _, route := range cfg.RoutingOptions.GenerateRoutes {
		if route == nil || route.Policy != "" {
			continue
		}
		if !strictDefaultPrefixMatchesFamily19081(route.Prefix, family) {
			continue
		}
		pref := config.EffectiveGenerateRoutePreference(route.Preference)
		if isisActive && config.ISISStaticDistanceConflict(pref) {
			continue
		}
		if pref <= frr.ClusterNull0AdminDistance {
			return true
		}
	}
	return false
}
