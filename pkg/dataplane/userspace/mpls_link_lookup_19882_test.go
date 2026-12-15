package userspace

import (
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #19882: snapshot kernel-MPLS import must propagate dependent LinkByIndex
// failures and publish no bogus "pop" for a positive-LinkIndex interface route,
// while preserving "php" for resolved non-VRF egress and "pop" for LinkIndex==0.
func TestImportKernelMPLSRoutesPropagatesLinkLookupFailure19882(t *testing.T) {
	inIf := 400
	inLocal := 401
	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{Interfaces: []string{"ge-0/0/0.0"}},
		},
	}

	failingProvider := routing.NetlinkMPLSRouteProvider{
		RouteListFiltered: func(_ int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
			return []netlink.Route{{
				MPLSDst:   &inIf,
				LinkIndex: 10,
				Table:     unix.RT_TABLE_MAIN,
				Protocol:  netlink.RouteProtocol(unix.RTPROT_ZEBRA),
			}}, nil
		},
		LinkByIndex: func(idx int) (netlink.Link, error) {
			return nil, errors.New("link lookup failed")
		},
	}

	routes, err := importKernelMPLSLabelRoutesWithProvider(cfg, failingProvider)
	if err == nil {
		t.Fatalf("expected LinkByIndex error from importKernelMPLSLabelRoutesWithProvider, got routes=%+v", routes)
	}
	if len(routes) != 0 {
		t.Fatalf("expected no published routes on LinkByIndex failure, got %+v", routes)
	}

	healthyProvider := routing.NetlinkMPLSRouteProvider{
		RouteListFiltered: func(_ int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
			return []netlink.Route{
				{
					MPLSDst:   &inIf,
					LinkIndex: 10,
					Table:     unix.RT_TABLE_MAIN,
					Protocol:  netlink.RouteProtocol(unix.RTPROT_ZEBRA),
				},
				{
					MPLSDst:   &inLocal,
					LinkIndex: 0,
					Table:     unix.RT_TABLE_MAIN,
					Protocol:  netlink.RouteProtocol(unix.RTPROT_ZEBRA),
				},
			}, nil
		},
		LinkByIndex: func(idx int) (netlink.Link, error) {
			if idx == 10 {
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "ge-0/0/0.0"}}, nil
			}
			return nil, netlink.LinkNotFoundError{}
		},
	}

	routes, err = importKernelMPLSLabelRoutesWithProvider(cfg, healthyProvider)
	if err != nil {
		t.Fatalf("healthy importKernelMPLSLabelRoutesWithProvider: %v", err)
	}
	if len(routes) != 2 || routes[0].Action != "php" || routes[1].Action != "pop" {
		t.Fatalf("healthy imported routes = %+v, want [php, pop]", routes)
	}
}
