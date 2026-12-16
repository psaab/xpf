package daemon

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// TestCollectNeighborProbeTargetsMatchesCriticalCollectorOnVRFAndHA20348
// verifies that collectNeighborProbeTargetsWith and
// collectCriticalGatewayTargetsWith share one canonical VRF-scoped, HA-gated
// target derivation: VRF next-hops never fall back to main-table RouteGet,
// standby RETH targets (including NAT/address-book host entries) are dropped,
// and held primary/VRF targets agree identically across both collectors.
func TestCollectNeighborProbeTargetsMatchesCriticalCollectorOnVRFAndHA20348(t *testing.T) {
	cfg := makeSplitRGConfig19232()
	cfg.Security.NAT.Destination = &config.DestinationNATConfig{
		Pools: map[string]*config.NATPool{
			"held-dnat":    {Name: "held-dnat", Address: "10.1.0.50/32"},
			"standby-dnat": {Name: "standby-dnat", Address: "10.2.0.50/32"},
		},
	}
	cfg.Security.AddressBook = &config.AddressBook{
		Addresses: map[string]*config.Address{
			"held-host":    {Name: "held-host", Value: "10.1.0.60/32"},
			"standby-host": {Name: "standby-host", Value: "10.2.0.60/32"},
			"owned-self":   {Name: "owned-self", Value: "10.1.0.2/32"},
		},
	}

	linksByName := map[string]netlink.Link{
		"ge-0-0-1.80": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-1.80"}},
		"ge-0-0-2":    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-2"}},
		"ge-0-0-3":    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 13, Name: "ge-0-0-3"}},
	}
	linksByIdx := map[int]netlink.Link{}
	for _, l := range linksByName {
		linksByIdx[l.Attrs().Index] = l
	}

	var probeRouteGetCalls, critRouteGetCalls []string
	makeOps := func(record *[]string) criticalGatewayResolveOps {
		return criticalGatewayResolveOps{
			linkByName: func(name string) (netlink.Link, error) {
				if l, ok := linksByName[name]; ok {
					return l, nil
				}
				return nil, errors.New("not found: " + name)
			},
			linkByIndex: func(idx int) (netlink.Link, error) {
				if l, ok := linksByIdx[idx]; ok {
					return l, nil
				}
				return nil, fmt.Errorf("idx %d not found", idx)
			},
			routeGet: func(ip net.IP) ([]netlink.Route, error) {
				*record = append(*record, ip.String())
				if ip.String() == "198.18.0.1" {
					// Main-table route pointing out standby RETH ge-0-0-2 must be rejected.
					return []netlink.Route{{LinkIndex: 12}}, nil
				}
				if ip.String() == "172.30.1.1" {
					// Overlapping main-table route on wrong link: VRF resolution
					// must never consult main-table RouteGet for VRF next-hops.
					return []netlink.Route{{LinkIndex: 11}}, nil
				}
				return nil, errors.New("unexpected routeGet for " + ip.String())
			},
		}
	}

	d := &Daemon{
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary: func(rg int) bool { return rg == 1 },
			localAddrs: func(ifname string) []netip.Prefix {
				switch ifname {
				case "ge-0-0-1.80":
					return []netip.Prefix{
						netip.MustParsePrefix("10.1.0.2/24"),
						netip.MustParsePrefix("2001:db8:1::2/64"),
					}
				case "ge-0-0-3":
					return []netip.Prefix{netip.MustParsePrefix("172.30.1.2/24")}
				default:
					return nil
				}
			},
		},
	}

	probeTargets := d.collectNeighborProbeTargetsWith(cfg, makeOps(&probeRouteGetCalls))
	critTargets := d.collectCriticalGatewayTargetsWith(cfg, makeOps(&critRouteGetCalls))

	probeMap := map[string]int{}
	for _, tgt := range probeTargets {
		probeMap[tgt.neighborIP.String()] = tgt.linkIndex
	}
	critMap := map[string]int{}
	for _, tgt := range critTargets {
		critMap[tgt.neighborIP.String()] = tgt.linkIndex
	}

	wantCrit := map[string]int{
		"10.1.0.1":   11,
		"fe80::2":    11,
		"172.30.1.1": 13,
	}
	if !reflect.DeepEqual(critMap, wantCrit) {
		t.Fatalf("collectCriticalGatewayTargetsWith = %v, want %v", critMap, wantCrit)
	}

	wantProbe := map[string]int{
		"10.1.0.1":   11,
		"fe80::2":    11,
		"172.30.1.1": 13,
		"10.1.0.50":  11, // held DNAT pool
		"10.1.0.60":  11, // held address-book /32 host
	}
	if !reflect.DeepEqual(probeMap, wantProbe) {
		t.Fatalf("collectNeighborProbeTargetsWith = %v, want %v", probeMap, wantProbe)
	}
	if !reflect.DeepEqual(probeRouteGetCalls, []string{"198.18.0.1"}) {
		t.Fatalf("probeRouteGetCalls = %v, want only [198.18.0.1]", probeRouteGetCalls)
	}
	if !reflect.DeepEqual(critRouteGetCalls, []string{"198.18.0.1"}) {
		t.Fatalf("critRouteGetCalls = %v, want only [198.18.0.1]", critRouteGetCalls)
	}
}

// TestCollectConfiguredNeighborTargetsForwardingInstance20348 verifies that
// static routes under an `instance-type forwarding` routing-instance (which
// owns no interfaces of its own and resolves next-hops in the default/main VRF)
// are resolved through addDefaultStatic with full neighborWarmPlan + HA RG
// ownership gating across both collectors (#20348).
func TestCollectConfiguredNeighborTargetsForwardingInstance20348(t *testing.T) {
	cfg := makeSplitRGConfig19232()
	cfg.RoutingInstances = append(cfg.RoutingInstances, &config.RoutingInstanceConfig{
		Name:         "fbf-fwd",
		InstanceType: "forwarding",
		TableID:      150,
		StaticRoutes: []*config.StaticRoute{
			// Held subnet next-hop on held RETH ge-0-0-1.80 (idx 11) -> include.
			{Destination: "203.0.113.0/24", NextHops: []config.NextHopEntry{{Address: "10.1.0.77"}}},
			// Standby RETH subnet next-hop on ge-0-0-2 (idx 12) -> drop.
			{Destination: "203.0.114.0/24", NextHops: []config.NextHopEntry{{Address: "10.2.0.77"}}},
			// Routed next-hop via main-table RouteGet -> held link 11 -> include.
			{Destination: "203.0.115.0/24", NextHops: []config.NextHopEntry{{Address: "198.19.0.1"}}},
			// Routed next-hop via main-table RouteGet -> standby link 12 -> drop.
			{Destination: "203.0.116.0/24", NextHops: []config.NextHopEntry{{Address: "198.19.0.2"}}},
		},
		Inet6StaticRoutes: []*config.StaticRoute{
			// Held IPv6 subnet next-hop on ge-0-0-1.80 (idx 11) -> include.
			{Destination: "2001:db8:200::/48", NextHops: []config.NextHopEntry{{Address: "2001:db8:1::77"}}},
		},
	})

	linksByName := map[string]netlink.Link{
		"ge-0-0-1.80": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-1.80"}},
		"ge-0-0-2":    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-2"}},
		"ge-0-0-3":    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 13, Name: "ge-0-0-3"}},
	}
	linksByIdx := map[int]netlink.Link{}
	for _, l := range linksByName {
		linksByIdx[l.Attrs().Index] = l
	}

	makeOps := func() criticalGatewayResolveOps {
		return criticalGatewayResolveOps{
			linkByName: func(name string) (netlink.Link, error) {
				if l, ok := linksByName[name]; ok {
					return l, nil
				}
				return nil, errors.New("not found: " + name)
			},
			linkByIndex: func(idx int) (netlink.Link, error) {
				if l, ok := linksByIdx[idx]; ok {
					return l, nil
				}
				return nil, fmt.Errorf("idx %d not found", idx)
			},
			routeGet: func(ip net.IP) ([]netlink.Route, error) {
				switch ip.String() {
				case "198.19.0.1":
					return []netlink.Route{{LinkIndex: 11}}, nil
				case "198.19.0.2", "198.18.0.1":
					return []netlink.Route{{LinkIndex: 12}}, nil
				default:
					return nil, errors.New("unexpected routeGet for " + ip.String())
				}
			},
		}
	}

	d := &Daemon{
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary: func(rg int) bool { return rg == 1 },
			localAddrs: func(ifname string) []netip.Prefix {
				switch ifname {
				case "ge-0-0-1.80":
					return []netip.Prefix{
						netip.MustParsePrefix("10.1.0.2/24"),
						netip.MustParsePrefix("2001:db8:1::2/64"),
					}
				case "ge-0-0-3":
					return []netip.Prefix{netip.MustParsePrefix("172.30.1.2/24")}
				default:
					return nil
				}
			},
		},
	}

	probeTargets := d.collectNeighborProbeTargetsWith(cfg, makeOps())
	critTargets := d.collectCriticalGatewayTargetsWith(cfg, makeOps())

	toMap := func(targets []neighborProbeTarget) map[string]int {
		m := make(map[string]int, len(targets))
		for _, tgt := range targets {
			m[tgt.neighborIP.String()] = tgt.linkIndex
		}
		return m
	}

	want := map[string]int{
		"10.1.0.1":       11,
		"fe80::2":        11,
		"172.30.1.1":     13,
		"10.1.0.77":      11, // forwarding RI held subnet
		"198.19.0.1":     11, // forwarding RI routed via held link
		"2001:db8:1::77": 11, // forwarding RI held v6 subnet
	}
	if got := toMap(probeTargets); !reflect.DeepEqual(got, want) {
		t.Fatalf("collectNeighborProbeTargetsWith = %v, want %v", got, want)
	}
	if got := toMap(critTargets); !reflect.DeepEqual(got, want) {
		t.Fatalf("collectCriticalGatewayTargetsWith = %v, want %v", got, want)
	}
}
