package userspace

import (
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestBuildMplsSnapshotNilWhenUnconfiguredDoesNotCallKernelProvider(t *testing.T) {
	orig := kernelMPLSRouteProvider
	t.Cleanup(func() { kernelMPLSRouteProvider = orig })

	called := false
	kernelMPLSRouteProvider = func(_ *config.Config) []MplsLabelRouteSnapshot {
		called = true
		return nil
	}
	if snap := buildMplsSnapshot(&config.Config{}); snap != nil {
		t.Fatalf("expected nil snapshot when MPLS unconfigured, got %+v", snap)
	}
	if called {
		t.Fatalf("expected kernelMPLSRouteProvider NOT to be called when MPLS is unconfigured")
	}
}

func TestBuildMplsSnapshotEndToEndAndExpClone19577(t *testing.T) {
	exp := uint8(5)
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyMPLS: true},
					},
				},
			},
		},
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{
				Interfaces: []string{"ge-0/0/1.0"},
				LabelRoutes: []*config.MPLSLabelRoute{
					{
						InLabel:     100,
						Action:      "swap",
						OutLabels:   []uint32{200},
						NextHops:    []string{"10.0.0.2"},
						ExpOverride: &exp,
					},
					{
						InLabel: 500,
						Action:  "vrf-pop",
						Table:   "cust-a.inet.0",
						Payload: "ipv6",
					},
				},
				LSPs: []*config.MPLSLSPConfig{
					{
						Name:      "lsp-ifonly",
						To:        "10.255.0.2/32",
						Interface: "ge-0/0/1.0",
						OutLabels: []uint32{1000},
						TTLMode:   "pipe",
					},
				},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{
				Name: "cust-a",
				StaticRoutes: []*config.StaticRoute{
					{
						Destination: "192.0.2.0/24",
						NextHops:    []config.NextHopEntry{{Address: "10.0.0.2"}},
						Labels:      []uint32{5000, 1000},
					},
				},
			},
		},
	}

	snap := buildMplsSnapshotWithKernelRoutes(cfg, []MplsLabelRouteSnapshot{
		{InLabel: 100, Action: "php", NextHops: []string{"10.0.0.9"}, Source: "ldp"},
		{InLabel: 700, Action: "swap", OutLabels: []uint32{701}, NextHops: []string{"10.0.0.3"}, Source: "ldp"},
	})
	if snap == nil {
		t.Fatalf("expected non-nil MplsConfigSnapshot")
	}
	// Mutating original exp pointer must NOT mutate snapshot!
	exp = 1
	if snap.LabelRoutes[0].ExpOverride == nil || *snap.LabelRoutes[0].ExpOverride != 5 {
		t.Fatalf("expected cloned ExpOverride=5, got %v", snap.LabelRoutes[0].ExpOverride)
	}
	// Static label 100 overrides kernel LDP label 100; kernel 700 survives.
	if len(snap.LabelRoutes) != 3 || snap.LabelRoutes[0].Action != "swap" || snap.LabelRoutes[2].InLabel != 700 {
		t.Fatalf("unexpected label routes: %+v", snap.LabelRoutes)
	}
	// Dual-stack IPv6 VRF pop resolves cust-a.inet.0 + payload ipv6 -> cust-a.inet6.0!
	if snap.LabelRoutes[1].Table != "cust-a.inet6.0" || snap.LabelRoutes[1].TableID == 0 {
		t.Fatalf("expected cust-a.inet6.0 with non-zero table_id, got %+v", snap.LabelRoutes[1])
	}
	// Impositions include interface-only LSP + VRF static route with TableID.
	if len(snap.ImpositionRoutes) != 2 {
		t.Fatalf("expected 2 impositions, got %+v", snap.ImpositionRoutes)
	}
	if snap.ImpositionRoutes[0].Table != "cust-a.inet.0" || snap.ImpositionRoutes[0].TableID == 0 {
		t.Fatalf("expected VRF imposition with TableID, got %+v", snap.ImpositionRoutes[0])
	}
	if snap.ImpositionRoutes[1].EgressInterface != "ge-0/0/1.0" {
		t.Fatalf("expected interface-only LSP imposition, got %+v", snap.ImpositionRoutes[1])
	}
}

func TestConvertKernelMPLSRouteMultiPathAndVRF19577(t *testing.T) {
	vrfMap := map[uint32]string{101: "cust-a"}
	lookup := func(idx int) (kernelMPLSLinkInfo, error) {
		switch idx {
		case 10:
			return kernelMPLSLinkInfo{Name: "ge-0/0/0.0"}, nil
		case 11:
			return kernelMPLSLinkInfo{Name: "ge-0/0/1.0"}, nil
		case 99:
			return kernelMPLSLinkInfo{Name: "vrf-cust-a", IsVRF: true, Table: 101}, nil
		default:
			return kernelMPLSLinkInfo{}, nil
		}
	}

	// 1. ECMP multipath with per-nexthop NewDst (one swap, one implicit-null PHP) must NOT be misclassified as pure PHP!
	in100 := 100
	mpRoute := netlink.Route{
		MPLSDst:  &in100,
		Protocol: netlink.RouteProtocol(unix.RTPROT_BGP),
		MultiPath: []*netlink.NexthopInfo{
			{
				LinkIndex: 10,
				Hops:      3,
				Gw:        net.ParseIP("10.0.0.2"),
				NewDst:    &netlink.MPLSDestination{Labels: []int{200}},
			},
			{
				LinkIndex: 11,
				Hops:      1,
				Gw:        net.ParseIP("10.0.0.6"),
				NewDst:    &netlink.MPLSDestination{Labels: []int{3}},
			},
		},
	}
	got, ok, err := convertKernelMPLSRoute(mpRoute, vrfMap, lookup)
	if err != nil || !ok || got.Action != "swap" || got.Source != "bgp" {
		t.Fatalf("expected swap/bgp for multipath MPLS route, got err=%v ok=%v %+v", err, ok, got)
	}
	if !slices.Equal(got.NextHopWeights, []uint16{4, 2}) || len(got.PathOutLabels) != 2 ||
		!slices.Equal(got.PathOutLabels[0], []uint32{200}) || !slices.Equal(got.PathOutLabels[1], []uint32{3}) {
		t.Fatalf("unexpected multipath weights/labels: %+v", got)
	}

	// 2. Kernel VRF device disposition -> vrf-pop cust-a.inet.0!
	in500 := 500
	vrfRoute := netlink.Route{
		MPLSDst:   &in500,
		LinkIndex: 99,
		Protocol:  netlink.RouteProtocol(unix.RTPROT_BGP),
	}
	gotVrf, ok, err := convertKernelMPLSRoute(vrfRoute, vrfMap, lookup)
	if err != nil || !ok || gotVrf.Action != "vrf-pop" || gotVrf.Table != "cust-a.inet.0" || gotVrf.TableID == 0 {
		t.Fatalf("expected vrf-pop cust-a.inet.0, got err=%v ok=%v %+v", err, ok, gotVrf)
	}

	// 3. Unknown non-main kernel VRF table must be refused (never leaked into global table!).
	in600 := 600
	unknownVrf := netlink.Route{
		MPLSDst: &in600,
		Table:   999,
	}
	if _, ok, err := convertKernelMPLSRoute(unknownVrf, vrfMap, lookup); err != nil || ok {
		t.Fatalf("expected unknown non-main kernel table route to be rejected fail-closed, got err=%v ok=%v", err, ok)
	}
}

func TestConvertKernelMPLSRouteMixedUnlabeledPathEncodesEmptyArray19664(t *testing.T) {
	lookup := func(idx int) (kernelMPLSLinkInfo, error) {
		switch idx {
		case 10:
			return kernelMPLSLinkInfo{Name: "ge-0/0/0.0"}, nil
		case 11:
			return kernelMPLSLinkInfo{Name: "ge-0/0/1.0"}, nil
		default:
			return kernelMPLSLinkInfo{}, nil
		}
	}

	in100 := 100
	mpRoute := netlink.Route{
		MPLSDst:  &in100,
		Protocol: netlink.RouteProtocol(unix.RTPROT_BGP),
		MultiPath: []*netlink.NexthopInfo{
			{
				LinkIndex: 10,
				Hops:      0,
				Gw:        net.ParseIP("10.0.0.2"),
				NewDst:    &netlink.MPLSDestination{Labels: []int{200}},
			},
			{
				LinkIndex: 11,
				Hops:      0,
				Gw:        net.ParseIP("10.0.0.6"),
				NewDst:    nil, // unlabeled PHP path (no NewDst attribute)
			},
		},
	}
	got, ok, err := convertKernelMPLSRoute(mpRoute, nil, lookup)
	if err != nil || !ok || got.Action != "swap" {
		t.Fatalf("expected mixed multipath route to convert as swap, got err=%v ok=%v %+v", err, ok, got)
	}
	if len(got.PathOutLabels) != 2 || got.PathOutLabels[1] == nil || len(got.PathOutLabels[1]) != 0 {
		t.Fatalf("expected non-nil empty inner slice for unlabeled path, got %#v", got.PathOutLabels)
	}

	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("json.Marshal(MplsLabelRouteSnapshot): %v", err)
	}
	s := string(raw)
	if !strings.Contains(s, `"path_out_labels":[[200],[]]`) {
		t.Fatalf("expected JSON to contain `\"path_out_labels\":[[200],[]]`, got: %s", s)
	}
	if strings.Contains(s, "null") {
		t.Fatalf("mixed multipath MPLS route JSON must not contain null: %s", s)
	}
}
