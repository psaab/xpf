package userspace

import (
	"context"
	"net"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #19851: cold snapshot import and incremental MPLS watcher share one canonical
// netlink decoder in pkg/routing and agree on every route vector, including a
// declared routing-instance literally named "default" (vrf-default -> nonzero
// StableRoutingInstanceTableID("default"), never global inet.0 / table_id 0).
func TestMPLSSnapshotAndWatcherShareCanonicalDecoderIncludingNamedDefaultVRF19851(t *testing.T) {
	defaultTID := uint32(config.StableRoutingInstanceTableID("default"))
	if defaultTID == 0 {
		t.Fatalf("expected nonzero StableRoutingInstanceTableID(\"default\")")
	}
	custTID := uint32(config.StableRoutingInstanceTableID("cust-a"))

	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{
				Interfaces: []string{"ge-0/0/0.0"},
				LabelRoutes: []*config.MPLSLabelRoute{
					{
						InLabel:   100,
						Action:    "swap",
						OutLabels: []uint32{999},
						NextHops:  []string{"10.9.0.1"},
					},
				},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "default"},
			{Name: "cust-a"},
		},
	}

	inStatic := 100
	inSwap := 200
	inImpNull := 210
	inMixedMP := 220
	inNamedDefault := 300
	inCustVRF := 310

	kernelRoutes := []netlink.Route{
		// Collides with static label 100 (static precedence must survive).
		{
			MPLSDst:   &inStatic,
			LinkIndex: 10,
			Gw:        net.ParseIP("10.0.0.2"),
			NewDst:    &netlink.MPLSDestination{Labels: []int{101}},
			Protocol:  netlink.RouteProtocol(unix.RTPROT_ZEBRA),
		},
		// Explicit swap.
		{
			MPLSDst:   &inSwap,
			LinkIndex: 10,
			Gw:        net.ParseIP("10.0.0.2"),
			NewDst:    &netlink.MPLSDestination{Labels: []int{201}},
			Protocol:  netlink.RouteProtocol(unix.RTPROT_BGP),
		},
		// Implicit-null PHP.
		{
			MPLSDst:   &inImpNull,
			LinkIndex: 11,
			Gw:        net.ParseIP("10.0.1.2"),
			NewDst:    &netlink.MPLSDestination{Labels: []int{3}},
			Protocol:  netlink.RouteProtocol(unix.RTPROT_ZEBRA),
		},
		// Mixed multipath (labeled + unlabeled non-nil [] + dead member dropped + weights).
		{
			MPLSDst:  &inMixedMP,
			Protocol: netlink.RouteProtocol(unix.RTPROT_BGP),
			MultiPath: []*netlink.NexthopInfo{
				{LinkIndex: 10, Hops: 2, Gw: net.ParseIP("10.0.0.2"), NewDst: &netlink.MPLSDestination{Labels: []int{221}}},
				{LinkIndex: 11, Hops: 0, Gw: net.ParseIP("10.0.1.2"), NewDst: nil},
				{LinkIndex: 10, Hops: 4, Flags: unix.RTNH_F_LINKDOWN, Gw: net.ParseIP("10.0.2.2"), NewDst: &netlink.MPLSDestination{Labels: []int{222}}},
			},
		},
		// Named "default" VRF device -> must map to default.inet.0 + nonzero defaultTID.
		{
			MPLSDst:   &inNamedDefault,
			LinkIndex: 98,
			Protocol:  netlink.RouteProtocol(unix.RTPROT_BGP),
		},
		// Ordinary known VRF.
		{
			MPLSDst:   &inCustVRF,
			LinkIndex: 99,
			Protocol:  netlink.RouteProtocol(unix.RTPROT_BGP),
		},
	}

	provider := routing.NetlinkMPLSRouteProvider{
		RouteListFiltered: func(_ int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
			return kernelRoutes, nil
		},
		LinkByIndex: func(idx int) (netlink.Link, error) {
			switch idx {
			case 10:
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "ge-0/0/0.0"}}, nil
			case 11:
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0/0/1.0"}}, nil
			case 98:
				return &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Index: 98, Name: "vrf-default"}, Table: defaultTID}, nil
			case 99:
				return &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Index: 99, Name: "vrf-cust-a"}, Table: custTID}, nil
			default:
				return nil, netlink.LinkNotFoundError{}
			}
		},
	}

	// Path 1: Cold snapshot import.
	snapKernel, err := importKernelMPLSLabelRoutesWithProvider(cfg, provider)
	if err != nil {
		t.Fatalf("importKernelMPLSLabelRoutesWithProvider: %v", err)
	}

	// Path 2: Incremental watcher path.
	watcherRoutes, err := provider.ListMPLSLabelRoutes(context.Background(), buildVRFTableIDMap(cfg))
	if err != nil {
		t.Fatalf("watcher ListMPLSLabelRoutes: %v", err)
	}
	watcherWire := convertRoutingMPLSRoutes19810(watcherRoutes)

	if !reflect.DeepEqual(snapKernel, watcherWire) {
		t.Fatalf("cold snapshot kernel routes diverged from watcher wire routes:\nsnap:    %+v\nwatcher: %+v", snapKernel, watcherWire)
	}

	// Verify cold LFIB build preserves static precedence on 100 and selects nonzero domain for vrf-default (300).
	snap := buildMplsSnapshotWithKernelRoutes(cfg, snapKernel)
	if snap == nil {
		t.Fatalf("expected non-nil MplsConfigSnapshot")
	}
	byLabel := make(map[uint32]MplsLabelRouteSnapshot, len(snap.LabelRoutes))
	for _, r := range snap.LabelRoutes {
		byLabel[r.InLabel] = r
	}
	if byLabel[100].Source != "static" || len(byLabel[100].OutLabels) != 1 || byLabel[100].OutLabels[0] != 999 {
		t.Fatalf("static route 100 lost precedence: %+v", byLabel[100])
	}
	defRoute := byLabel[300]
	if defRoute.Action != "vrf-pop" || defRoute.Table != "default.inet.0" || defRoute.TableID != defaultTID {
		t.Fatalf("vrf-default route = %+v, want vrf-pop table=default.inet.0 table_id=%d (nonzero)", defRoute, defaultTID)
	}
	mp := byLabel[220]
	if mp.Action != "swap" || len(mp.NextHops) != 2 || len(mp.PathOutLabels) != 2 || mp.PathOutLabels[1] == nil || len(mp.PathOutLabels[1]) != 0 {
		t.Fatalf("mixed multipath route mismatch: %+v", mp)
	}
	if !reflect.DeepEqual(mp.NextHopWeights, []uint16{3, 1}) {
		t.Fatalf("mixed multipath weights = %v, want [3 1]", mp.NextHopWeights)
	}
}
