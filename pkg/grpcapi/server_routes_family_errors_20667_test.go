package grpcapi

import (
	"context"
	"fmt"
	"net"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type scriptedRouteLister20667 struct {
	v4Routes []netlink.Route
	v4Err    error
	v6Routes []netlink.Route
	v6Err    error
}

func (l scriptedRouteLister20667) routesFor(family int) ([]netlink.Route, error) {
	if family == netlink.FAMILY_V6 {
		return l.v6Routes, l.v6Err
	}
	return l.v4Routes, l.v4Err
}

func (l scriptedRouteLister20667) RouteListFiltered(family int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
	return l.routesFor(family)
}

func (l scriptedRouteLister20667) RouteList(_ netlink.Link, family int) ([]netlink.Route, error) {
	return l.routesFor(family)
}

func (l scriptedRouteLister20667) RouteListFilteredIter(family int, _ *netlink.Route, _ uint64, fn func(netlink.Route) bool) error {
	routes, err := l.routesFor(family)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if !fn(r) {
			break
		}
	}
	return nil
}

func (scriptedRouteLister20667) LinkByIndex(int) (netlink.Link, error) {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0"}}, nil
}

func (scriptedRouteLister20667) LinkByName(name string) (netlink.Link, error) {
	return nil, fmt.Errorf("link %q not found", name)
}

func startTestGRPCClient20667(t *testing.T, srv *Server) pb.BpfrxServiceClient {
	t.Helper()
	lis := bufconn.Listen(4 << 20)
	gs := grpc.NewServer()
	pb.RegisterBpfrxServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
	})

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return lis.Dial()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(32<<20)),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return pb.NewBpfrxServiceClient(conn)
}

// TestGetRoutesRoundTripDistinctFamilyCompletenessStates20667 verifies that
// IPv4-success+IPv6-failure, IPv6-success+IPv4-failure, genuinely empty family,
// and cap truncation serialize as four distinct round-tripped gRPC responses
// while preserving good rows and cap-only Truncated semantics (#20667).
func TestGetRoutesRoundTripDistinctFamilyCompletenessStates20667(t *testing.T) {
	_, v4Dst, _ := net.ParseCIDR("10.0.1.0/24")
	v4Route := netlink.Route{
		Dst:      v4Dst,
		Gw:       net.ParseIP("10.0.1.1"),
		Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
		Priority: 5,
	}
	_, v6Dst, _ := net.ParseCIDR("2001:db8:1::/64")
	v6Route := netlink.Route{
		Dst:      v6Dst,
		Gw:       net.ParseIP("2001:db8:1::1"),
		Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
		Priority: 5,
	}

	t.Run("ipv4_ok_ipv6_fail", func(t *testing.T) {
		rm := routing.NewManagerWithRouteListerForTest(scriptedRouteLister20667{
			v4Routes: []netlink.Route{v4Route},
			v6Err:    fmt.Errorf("simulated netlink v6 failure"),
		})
		client := startTestGRPCClient20667(t, &Server{routing: rm})
		resp, err := client.GetRoutes(context.Background(), &pb.GetRoutesRequest{})
		if err != nil {
			t.Fatalf("GetRoutes(v4 ok, v6 fail) err = %v", err)
		}
		if resp.GetTruncated() {
			t.Fatalf("Truncated = true, want false (cap not reached)")
		}
		if len(resp.GetRoutes()) != 1 || resp.GetRoutes()[0].GetDestination() != "10.0.1.0/24" {
			t.Fatalf("Routes = %+v, want preserved IPv4 route", resp.GetRoutes())
		}
		if len(resp.GetFamilyErrors()) != 1 || resp.GetFamilyErrors()[0].GetFamily() != "inet6" {
			t.Fatalf("FamilyErrors = %+v, want single inet6 error", resp.GetFamilyErrors())
		}
	})

	t.Run("ipv6_ok_ipv4_fail", func(t *testing.T) {
		rm := routing.NewManagerWithRouteListerForTest(scriptedRouteLister20667{
			v4Err:    fmt.Errorf("simulated netlink v4 failure"),
			v6Routes: []netlink.Route{v6Route},
		})
		client := startTestGRPCClient20667(t, &Server{routing: rm})
		resp, err := client.GetRoutes(context.Background(), &pb.GetRoutesRequest{})
		if err != nil {
			t.Fatalf("GetRoutes(v6 ok, v4 fail) err = %v", err)
		}
		if resp.GetTruncated() {
			t.Fatalf("Truncated = true, want false (cap not reached)")
		}
		if len(resp.GetRoutes()) != 1 || resp.GetRoutes()[0].GetDestination() != "2001:db8:1::/64" {
			t.Fatalf("Routes = %+v, want preserved IPv6 route", resp.GetRoutes())
		}
		if len(resp.GetFamilyErrors()) != 1 || resp.GetFamilyErrors()[0].GetFamily() != "inet" {
			t.Fatalf("FamilyErrors = %+v, want single inet error", resp.GetFamilyErrors())
		}
	})

	t.Run("genuine_empty_family", func(t *testing.T) {
		rm := routing.NewManagerWithRouteListerForTest(scriptedRouteLister20667{
			v4Routes: []netlink.Route{v4Route},
			v6Routes: nil,
			v6Err:    nil,
		})
		client := startTestGRPCClient20667(t, &Server{routing: rm})
		resp, err := client.GetRoutes(context.Background(), &pb.GetRoutesRequest{})
		if err != nil {
			t.Fatalf("GetRoutes(empty v6) err = %v", err)
		}
		if resp.GetTruncated() {
			t.Fatalf("Truncated = true, want false")
		}
		if len(resp.GetFamilyErrors()) != 0 {
			t.Fatalf("FamilyErrors = %+v, want empty for genuinely empty IPv6", resp.GetFamilyErrors())
		}
		if len(resp.GetRoutes()) != 1 || resp.GetRoutes()[0].GetDestination() != "10.0.1.0/24" {
			t.Fatalf("Routes = %+v, want 1 IPv4 route", resp.GetRoutes())
		}
	})

	t.Run("cap_truncation_only", func(t *testing.T) {
		routes := make([]netlink.Route, maxGRPCRoutes+1)
		for i := range routes {
			routes[i] = v4Route
		}
		rm := routing.NewManagerWithRouteListerForTest(scriptedRouteLister20667{
			v4Routes: routes,
		})
		client := startTestGRPCClient20667(t, &Server{routing: rm})
		resp, err := client.GetRoutes(context.Background(), &pb.GetRoutesRequest{})
		if err != nil {
			t.Fatalf("GetRoutes(cap) err = %v", err)
		}
		if !resp.GetTruncated() {
			t.Fatalf("Truncated = false, want true when route cap reached")
		}
		if len(resp.GetRoutes()) != maxGRPCRoutes {
			t.Fatalf("len(Routes) = %d, want %d", len(resp.GetRoutes()), maxGRPCRoutes)
		}
		if len(resp.GetFamilyErrors()) != 0 {
			t.Fatalf("FamilyErrors = %+v, want empty on cap-only truncation", resp.GetFamilyErrors())
		}
	})

	t.Run("total_failure_remains_rpc_error", func(t *testing.T) {
		rm := routing.NewManagerWithRouteListerForTest(scriptedRouteLister20667{
			v4Err: fmt.Errorf("v4 fail"),
			v6Err: fmt.Errorf("v6 fail"),
		})
		client := startTestGRPCClient20667(t, &Server{routing: rm})
		if _, err := client.GetRoutes(context.Background(), &pb.GetRoutesRequest{}); err == nil {
			t.Fatal("GetRoutes(both families failed) err = nil, want RPC error")
		}
	})
}
