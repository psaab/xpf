package dhcp

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"
)

const (
	raCollectWindow = 2 * time.Second
	raReadSlice     = 200 * time.Millisecond
	raPrefLow       = 0
	raPrefMedium    = 1
	raPrefHigh      = 2
	// maxObservedRARouters bounds distinct link-local RA sources tracked in
	// one router-discovery collection window (#19360). Updates and withdrawals
	// for already-tracked sources still apply when at the cap.
	maxObservedRARouters = 16
	// maxRARoutesPerRA bounds distinct live (lifetime > 0) and distinct
	// withdrawal (lifetime == 0) Route Information options retained per RA
	// packet and per tracked router within a collection window (separate
	// budgets so lifetime-0 floods cannot starve live RIOs and withdrawals
	// still pass at the live cap, #19360).
	maxRARoutesPerRA = maxRARoutesPerLease
)

type observedRouter struct {
	addr     netip.Addr
	lifetime time.Duration
	pref     int
	observed time.Time
	routes   []observedRouteInformation
}

type observedRouteInformation struct {
	destination netip.Prefix
	lifetime    time.Duration
	observed    time.Time
}

func raPreferenceRank(pref ndp.Preference) int {
	switch pref {
	case ndp.High:
		return raPrefHigh
	case ndp.Low:
		return raPrefLow
	default: // ndp parses the reserved value as Medium per RFC 4191 §2.2.
		return raPrefMedium
	}
}

func routeInformationOptions(options []ndp.Option, observed time.Time) []observedRouteInformation {
	routes, _ := parseRouteInformationOptions(options, observed)
	return routes
}

func parseRouteInformationOptions(options []ndp.Option, observed time.Time) ([]observedRouteInformation, int) {
	var (
		routes  []observedRouteInformation
		idx     raObservedIndex
		dropped int
	)
	trust := TrustClasslessOverride()
	for _, option := range options {
		ri, ok := option.(*ndp.RouteInformation)
		if !ok || int(ri.PrefixLength) > 128 || !ri.Prefix.Is6() {
			continue
		}
		prefix := netip.PrefixFrom(ri.Prefix, int(ri.PrefixLength))
		if !prefix.IsValid() {
			continue
		}
		dest := prefix.Masked()
		lifetime := clampRARouteLifetime(ri.RouteLifetime)
		if lifetime > 0 && !raRoutePrefixAdmitted(dest, trust) {
			continue
		}
		entry := observedRouteInformation{
			destination: dest,
			lifetime:    lifetime,
			observed:    observed,
		}
		if !idx.upsert(&routes, entry) {
			dropped++
		}
	}
	return routes, dropped
}

// routerDiscoveryConn is the subset of ndp.Conn needed to solicit and

// collect Router Advertisements. Keeping the collector independent of the
// privileged socket makes its wire decisions testable without CAP_NET_RAW.
type routerDiscoveryConn interface {
	SetICMPFilter(*ipv6.ICMPFilter) error
	SetControlMessage(ipv6.ControlFlags, bool) error
	JoinGroup(netip.Addr) error
	WriteTo(ndp.Message, *ipv6.ControlMessage, netip.Addr) error
	SetReadDeadline(time.Time) error
	ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error)
}

func (m *Manager) observedRouterAdvertisements(ctx context.Context, ifaceName string) []observedRouter {
	if m.routerAdvertisementsForTest != nil {
		return m.routerAdvertisementsForTest(ctx, ifaceName)
	}
	if m.nlHandle == nil {
		return nil
	}
	return m.routerAdvertisements(ctx, ifaceName)
}

// routerAdvertisements solicits routers directly; it does not depend on
// kernel RA route installation (managed links set IPv6AcceptRA=no).
func (m *Manager) routerAdvertisements(ctx context.Context, ifaceName string) []observedRouter {
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		slog.Warn("DHCPv6: cannot find interface for Router Solicitation", "interface", ifaceName, "err", err)
		return nil
	}
	// ndp.Listen binds the interface's link-local address and configures
	// IPv6 hop limit and ICMPv6 checksum for this RS/RA exchange. Fail closed:
	// a neighbor flag alone cannot prove a default router's lifetime.
	conn, _, err := ndp.Listen(ifi, ndp.LinkLocal)
	if err != nil {
		slog.Warn("DHCPv6: cannot open NDP connection for router discovery", "interface", ifaceName, "err", err)
		return nil
	}
	defer conn.Close()
	return collectRouterAdvertisements(ctx, ifi, conn)
}

func collectRouterAdvertisements(ctx context.Context, ifi *net.Interface, conn routerDiscoveryConn) []observedRouter {
	var filter ipv6.ICMPFilter
	filter.SetAll(true)
	filter.Accept(ipv6.ICMPTypeRouterAdvertisement)
	if err := conn.SetICMPFilter(&filter); err != nil {
		slog.Debug("DHCPv6: cannot set RA filter", "interface", ifi.Name, "err", err)
	}
	if err := conn.SetControlMessage(ipv6.FlagInterface|ipv6.FlagHopLimit, true); err != nil {
		slog.Warn("DHCPv6: cannot validate received Router Advertisements", "interface", ifi.Name, "err", err)
		return nil
	}
	if err := conn.JoinGroup(netip.MustParseAddr("ff02::1")); err != nil {
		slog.Debug("DHCPv6: cannot join all-nodes multicast group", "interface", ifi.Name, "err", err)
	}
	allRouters := netip.MustParseAddr("ff02::2")
	rs := &ndp.RouterSolicitation{}
	if len(ifi.HardwareAddr) == 6 {
		rs.Options = []ndp.Option{&ndp.LinkLayerAddress{
			Direction: ndp.Source,
			Addr:      ifi.HardwareAddr,
		}}
	}
	send := func() {
		if err := conn.WriteTo(rs, nil, allRouters); err != nil {
			slog.Debug("DHCPv6: Router Solicitation send failed", "interface", ifi.Name, "err", err)
		}
	}

	result := make([]observedRouter, 0, 2)
	bySource := make(map[netip.Addr]int)
	routeIndex := make([]*raObservedIndex, 0, 2)
	droppedRouters := 0
	droppedRoutes := 0
	defer func() {
		if droppedRouters > 0 || droppedRoutes > 0 {
			slog.Warn("DHCPv6: RA discovery bounds reached; dropping excess router advertisements",
				"interface", ifi.Name,
				"router_limit", maxObservedRARouters,
				"dropped_routers", droppedRouters,
				"route_limit", maxRARoutesPerRA,
				"dropped_routes", droppedRoutes)
		}
	}()
	record := func(addr netip.Addr, lifetime time.Duration, pref int, options []ndp.Option) {
		i, tracked := bySource[addr]
		replaceIdx := -1
		if !tracked && len(result) >= maxObservedRARouters {
			// Allow a non-empty newcomer to displace a tracked empty slot
			// (RouterLifetime == 0 and no RIOs) so empty spoofed RAs cannot
			// lock out real routers, while dropping in O(1) once all slots
			// hold live/RIO state (#19360).
			for j := range result {
				if result[j].lifetime <= 0 && len(result[j].routes) == 0 {
					replaceIdx = j
					break
				}
			}
			if replaceIdx < 0 {
				droppedRouters++
				return
			}
		}
		now := time.Now()
		routes, dropped := parseRouteInformationOptions(options, now)
		clampedLifetime := clampRARouteLifetime(lifetime)
		if replaceIdx >= 0 && clampedLifetime <= 0 && len(routes) == 0 {
			droppedRouters++
			return
		}
		droppedRoutes += dropped
		if tracked {
			merged, mergeDropped := mergeObservedRouteInformation(result[i].routes, routeIndex[i], routes)
			droppedRoutes += mergeDropped
			result[i] = observedRouter{
				addr: addr, lifetime: clampedLifetime, pref: pref, observed: now, routes: merged,
			}
			return
		}
		idx := newRAObservedIndex(routes)
		if replaceIdx >= 0 {
			delete(bySource, result[replaceIdx].addr)
			bySource[addr] = replaceIdx
			routeIndex[replaceIdx] = idx
			result[replaceIdx] = observedRouter{
				addr: addr, lifetime: clampedLifetime, pref: pref, observed: now, routes: routes,
			}
			return
		}
		bySource[addr] = len(result)
		routeIndex = append(routeIndex, idx)
		result = append(result, observedRouter{
			addr: addr, lifetime: clampedLifetime, pref: pref, observed: now, routes: routes,
		})
	}

	deadline := time.Now().Add(raCollectWindow)
	nextRS := time.Time{}
	sent := 0
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return result
		}
		now := time.Now()
		if sent < 2 && !now.Before(nextRS) {
			send()
			sent++
			nextRS = now.Add(time.Second)
		}
		readUntil := now.Add(raReadSlice)
		if sent < 2 && nextRS.Before(readUntil) {
			readUntil = nextRS
		}
		if deadline.Before(readUntil) {
			readUntil = deadline
		}
		if err := conn.SetReadDeadline(readUntil); err != nil {
			return result
		}
		msg, cm, src, err := conn.ReadFrom()
		if err != nil {
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				continue
			}
			slog.Debug("DHCPv6: NDP read failed during router discovery", "interface", ifi.Name, "err", err)
			return result
		}
		ra, ok := msg.(*ndp.RouterAdvertisement)
		if !ok || cm == nil || cm.IfIndex != ifi.Index || cm.HopLimit != ndp.HopLimit {
			continue
		}
		src = src.WithZone("")
		if !src.Is6() || !src.IsLinkLocalUnicast() {
			continue
		}
		record(src, ra.RouterLifetime, raPreferenceRank(ra.RouterSelectionPreference), ra.Options)
	}
	return result
}
