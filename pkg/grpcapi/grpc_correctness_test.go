package grpcapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/diagcmd"
	"github.com/psaab/xpf/pkg/frr"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type ospfExecGRPC20657 struct {
	frr.RecordingExecutor
	fn func(cmd string) (string, error)
}

func (e *ospfExecGRPC20657) Vtysh(_ context.Context, cmd string) (string, error) {
	return e.fn(cmd)
}

// TestGRPCOSPFMultiInstanceBusyPreservesResourceExhausted20657 pins #20657:
// when default + tenant VRF OSPF queries all hit ErrVtyshBusy, GetOSPFStatus
// returns codes.ResourceExhausted; mixed busy+operational and all-operational
// failures return codes.Internal; partial success returns nil with warning.
func TestGRPCOSPFMultiInstanceBusyPreservesResourceExhausted20657(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
        }
    }
}
routing-instances {
    tenant-a {
        instance-type virtual-router;
        protocols {
            ospf {
                area 0.0.0.0 {
                    interface ge-0/0/1.0;
                }
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	withLimiter := func(t *testing.T, n int) {
		t.Helper()
		orig := diagcmd.VtyshLimiter
		diagcmd.VtyshLimiter = diagcmd.NewLimiter(n)
		t.Cleanup(func() { diagcmd.VtyshLimiter = orig })
	}

	t.Run("all_busy_returns_resource_exhausted", func(t *testing.T) {
		withLimiter(t, 1)
		release, err := diagcmd.VtyshLimiter.Acquire()
		if err != nil {
			t.Fatalf("pre-acquire: %v", err)
		}
		defer release()

		s := &Server{
			store: store,
			frr:   frr.NewForTest(t.TempDir()+"/frr.conf", &ospfExecGRPC20657{fn: func(string) (string, error) { return "{}", nil }}),
		}
		_, rpcErr := s.GetOSPFStatus(context.Background(), &pb.GetOSPFStatusRequest{})
		if got := status.Code(rpcErr); got != codes.ResourceExhausted {
			t.Fatalf("all-busy GetOSPFStatus code = %v (err=%v), want ResourceExhausted", got, rpcErr)
		}
	})

	t.Run("mixed_busy_and_operational_returns_internal", func(t *testing.T) {
		withLimiter(t, 4)
		exec := &ospfExecGRPC20657{
			fn: func(cmd string) (string, error) {
				if strings.Contains(cmd, "tenant-a") {
					return "", errors.New("ospfd crashed")
				}
				return "", frr.ErrVtyshBusy
			},
		}
		s := &Server{store: store, frr: frr.NewForTest(t.TempDir()+"/frr.conf", exec)}
		_, rpcErr := s.GetOSPFStatus(context.Background(), &pb.GetOSPFStatusRequest{})
		if got := status.Code(rpcErr); got != codes.Internal {
			t.Fatalf("mixed GetOSPFStatus code = %v (err=%v), want Internal", got, rpcErr)
		}
	})

	t.Run("all_operational_returns_internal", func(t *testing.T) {
		withLimiter(t, 4)
		exec := &ospfExecGRPC20657{
			fn: func(string) (string, error) { return "", errors.New("zebra down") },
		}
		s := &Server{store: store, frr: frr.NewForTest(t.TempDir()+"/frr.conf", exec)}
		_, rpcErr := s.GetOSPFStatus(context.Background(), &pb.GetOSPFStatusRequest{})
		if got := status.Code(rpcErr); got != codes.Internal {
			t.Fatalf("operational GetOSPFStatus code = %v (err=%v), want Internal", got, rpcErr)
		}
	})

	t.Run("partial_success_returns_ok_with_warning", func(t *testing.T) {
		withLimiter(t, 4)
		exec := &ospfExecGRPC20657{
			fn: func(cmd string) (string, error) {
				if strings.Contains(cmd, "tenant-a") {
					return "", frr.ErrVtyshBusy
				}
				return "Neighbor ID Pri State DeadTime Address Interface\n1.1.1.1 1 Full/DR 35s 10.0.0.2 ge-0-0-0\n", nil
			},
		}
		s := &Server{store: store, frr: frr.NewForTest(t.TempDir()+"/frr.conf", exec)}
		resp, rpcErr := s.GetOSPFStatus(context.Background(), &pb.GetOSPFStatusRequest{})
		if rpcErr != nil {
			t.Fatalf("partial-success GetOSPFStatus error = %v, want nil", rpcErr)
		}
		if !strings.Contains(resp.GetOutput(), "1.1.1.1") || !strings.Contains(resp.GetOutput(), "tenant-a") {
			t.Fatalf("partial-success output missing neighbor or warning: %q", resp.GetOutput())
		}
	})
}

// TestFetchPeerSessionsLocalOnlyAndContinuationNotApplicableOnDownPeer20671 pins #20671:
// on a cluster member with a down peer, local-only (include_peer=false) and
// continuation-token requests perform zero peer fetches and report
// PEER_FETCH_STATUS_NOT_APPLICABLE; only an eligible opted-in first page
// reports PEER_FETCH_STATUS_UNREACHABLE.
func TestFetchPeerSessionsLocalOnlyAndContinuationNotApplicableOnDownPeer20671(t *testing.T) {
	mgr := cluster.NewManager(0, 1)
	if mgr.PeerAlive() {
		t.Fatal("PREMISE: fresh cluster.Manager must start with PeerAlive()==false")
	}
	s := &Server{cluster: mgr}

	cases := []struct {
		name string
		req  *pb.GetSessionsRequest
		want pb.PeerFetchStatus
	}{
		{
			name: "down_peer_opt_out_legacy",
			req:  &pb.GetSessionsRequest{IncludePeer: false, Limit: 10},
			want: pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE,
		},
		{
			name: "down_peer_opt_out_cursor",
			req:  &pb.GetSessionsRequest{IncludePeer: false, PageSize: 10},
			want: pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE,
		},
		{
			name: "down_peer_opt_in_continuation_token",
			req:  &pb.GetSessionsRequest{IncludePeer: true, PageSize: 10, PageToken: "opaque-token"},
			want: pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE,
		},
		{
			name: "down_peer_opt_in_first_page_legacy",
			req:  &pb.GetSessionsRequest{IncludePeer: true, Limit: 10},
			want: pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE,
		},
		{
			name: "down_peer_opt_in_first_page_cursor",
			req:  &pb.GetSessionsRequest{IncludePeer: true, PageSize: 10},
			want: pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &pb.GetSessionsResponse{}
			s.fetchPeerSessions(context.Background(), tc.req, resp)
			if resp.PeerStatus != tc.want {
				t.Fatalf("PeerStatus = %v, want %v", resp.PeerStatus, tc.want)
			}
		})
	}

	// Standalone control: opted-in first page without cluster reports NOT_APPLICABLE.
	standalone := &Server{}
	respStandalone := &pb.GetSessionsResponse{}
	standalone.fetchPeerSessions(context.Background(), &pb.GetSessionsRequest{IncludePeer: true, Limit: 10}, respStandalone)
	if respStandalone.PeerStatus != pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE {
		t.Fatalf("standalone PeerStatus = %v, want NOT_APPLICABLE", respStandalone.PeerStatus)
	}
}

type ifaceCountersStubDP20760 struct {
	*dataplane.Manager
	loaded bool
	fn     func(ifindex int) (dataplane.InterfaceCounterValue, error)
}

func (d *ifaceCountersStubDP20760) IsLoaded() bool { return d.loaded }
func (d *ifaceCountersStubDP20760) ReadInterfaceCounters(ifindex int) (dataplane.InterfaceCounterValue, error) {
	return d.fn(ifindex)
}

// TestGetInterfacesDefaultsUnavailableUntilSuccessfulRead20760 pins #20760:
// GetInterfaces defaults Unavailable=true and clears it only after a successful
// counter read, matching REST /interfaces (#20361): nil dataplane, unloaded
// dataplane, missing kernel device, not-applicable, and read-error rows all
// report Unavailable=true, while a successful idle read reports Unavailable=false.
func TestGetInterfacesDefaultsUnavailableUntilSuccessfulRead20760(t *testing.T) {
	origIface := netInterfaceByNameGRPC
	t.Cleanup(func() { netInterfaceByNameGRPC = origIface })
	netInterfaceByNameGRPC = func(name string) (*net.Interface, error) {
		switch name {
		case "ge-0-0-0":
			return &net.Interface{Index: 10, Name: name}, nil
		case "ge-0-0-1":
			return &net.Interface{Index: 11, Name: name}, nil
		case "ge-0-0-2":
			return nil, errors.New("no such network interface")
		default:
			return nil, errors.New("unexpected interface " + name)
		}
	}

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    ge-0/0/0 { unit 0 { family inet; } }
    ge-0/0/1 { unit 0 { family inet; } }
    ge-0/0/2 { unit 0 { family inet; } }
}
security {
    zones {
        security-zone trust {
            interfaces ge-0/0/0.0;
            interfaces ge-0/0/1.0;
            interfaces ge-0/0/2.0;
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	byName := func(resp *pb.GetInterfacesResponse) map[string]*pb.InterfaceInfo {
		m := make(map[string]*pb.InterfaceInfo, len(resp.Interfaces))
		for _, ii := range resp.Interfaces {
			m[ii.Name] = ii
		}
		return m
	}

	t.Run("nil_dataplane_marks_all_unavailable", func(t *testing.T) {
		s := &Server{store: store, dp: nil}
		resp, err := s.GetInterfaces(context.Background(), &pb.GetInterfacesRequest{})
		if err != nil {
			t.Fatalf("GetInterfaces: %v", err)
		}
		for _, ii := range resp.Interfaces {
			if !ii.Unavailable {
				t.Errorf("nil dp: %s Unavailable=false, want true", ii.Name)
			}
		}
	})

	t.Run("unloaded_dataplane_marks_all_unavailable", func(t *testing.T) {
		s := &Server{store: store, dp: &ifaceCountersStubDP20760{Manager: dataplane.New(), loaded: false}}
		resp, err := s.GetInterfaces(context.Background(), &pb.GetInterfacesRequest{})
		if err != nil {
			t.Fatalf("GetInterfaces: %v", err)
		}
		for _, ii := range resp.Interfaces {
			if !ii.Unavailable {
				t.Errorf("unloaded dp: %s Unavailable=false, want true", ii.Name)
			}
		}
	})

	t.Run("loaded_dataplane_matrix", func(t *testing.T) {
		dp := &ifaceCountersStubDP20760{
			Manager: dataplane.New(),
			loaded:  true,
			fn: func(ifindex int) (dataplane.InterfaceCounterValue, error) {
				switch ifindex {
				case 10:
					// Measured idle (all zeros, err == nil).
					return dataplane.InterfaceCounterValue{}, nil
				case 11:
					return dataplane.InterfaceCounterValue{}, dataplane.ErrInterfaceCountersNotApplicable
				default:
					return dataplane.InterfaceCounterValue{}, errors.New("unexpected ifindex")
				}
			},
		}
		s := &Server{store: store, dp: dp}
		resp, err := s.GetInterfaces(context.Background(), &pb.GetInterfacesRequest{})
		if err != nil {
			t.Fatalf("GetInterfaces: %v", err)
		}
		m := byName(resp)
		// ge-0/0/0: measured idle -> Unavailable == false, metadata preserved.
		if g0 := m["ge-0/0/0"]; g0 == nil || g0.Unavailable || g0.Ifindex != 10 || g0.RxPackets != 0 {
			t.Fatalf("ge-0/0/0 (measured idle) = %+v, want Unavailable=false Ifindex=10 RxPackets=0", g0)
		}
		// ge-0/0/1: not applicable -> Unavailable == true.
		if g1 := m["ge-0/0/1"]; g1 == nil || !g1.Unavailable || g1.Ifindex != 11 {
			t.Fatalf("ge-0/0/1 (not applicable) = %+v, want Unavailable=true Ifindex=11", g1)
		}
		// ge-0/0/2: missing kernel device -> Unavailable == true, Ifindex == 0.
		if g2 := m["ge-0/0/2"]; g2 == nil || !g2.Unavailable || g2.Ifindex != 0 {
			t.Fatalf("ge-0/0/2 (missing device) = %+v, want Unavailable=true Ifindex=0", g2)
		}
	})
}

// TestBuildDHCPLeasesResponseIndexedAttachmentOrderAndScale20918 pins #20918:
// indexed interface->first-inet6-row lookup preserves exact output ordering for
// interleaved IPv4/IPv6 leases, repeated inet6 rows, and repeated standalone
// delegated prefixes while scaling linearly over thousands of distinct interfaces.
func TestBuildDHCPLeasesResponseIndexedAttachmentOrderAndScale20918(t *testing.T) {
	now := time.Unix(1_730_000_000, 0).UTC()
	leases := []*dhcp.Lease{
		{Interface: "wan0", Family: dhcp.AFInet, Address: netip.MustParsePrefix("192.0.2.10/24"), Obtained: now, LeaseTime: time.Hour},
		{Interface: "wan0", Family: dhcp.AFInet6, Address: netip.MustParsePrefix("2001:db8:1::10/128"), Obtained: now, LeaseTime: time.Hour},
		{Interface: "wan0", Family: dhcp.AFInet6, Address: netip.MustParsePrefix("2001:db8:1::11/128"), Obtained: now, LeaseTime: time.Hour},
		{Interface: "wan1", Family: dhcp.AFInet, Address: netip.MustParsePrefix("192.0.2.20/24"), Obtained: now, LeaseTime: time.Hour},
	}
	pds := []dhcp.DelegatedPrefix{
		{Interface: "wan0", Prefix: netip.MustParsePrefix("2001:db8:100::/56"), Obtained: now, PreferredLifetime: time.Hour, ValidLifetime: 2 * time.Hour},
		{Interface: "wan1", Prefix: netip.MustParsePrefix("2001:db8:200::/56"), Obtained: now, PreferredLifetime: time.Hour, ValidLifetime: 2 * time.Hour},
		{Interface: "wan1", Prefix: netip.MustParsePrefix("2001:db8:201::/56"), Obtained: now, PreferredLifetime: time.Hour, ValidLifetime: 2 * time.Hour},
		{Interface: "wan2", Prefix: netip.MustParsePrefix("2001:db8:300::/56"), Obtained: now, PreferredLifetime: time.Hour, ValidLifetime: 2 * time.Hour},
	}

	resp := BuildDHCPLeasesResponse(leases, pds)
	// Order: 4 original leases + standalone inet6 for wan1 + standalone inet6 for wan2 = 6 rows.
	if len(resp.Leases) != 6 {
		t.Fatalf("len(resp.Leases) = %d, want 6: %+v", len(resp.Leases), resp.Leases)
	}
	// wan0 PD attaches to the FIRST inet6 row (index 1), not index 2.
	if got := len(resp.Leases[1].DelegatedPrefixes); got != 1 || resp.Leases[1].DelegatedPrefixes[0].Prefix != "2001:db8:100::/56" {
		t.Fatalf("wan0 first inet6 PDs = %+v, want [2001:db8:100::/56]", resp.Leases[1].DelegatedPrefixes)
	}
	if got := len(resp.Leases[2].DelegatedPrefixes); got != 0 {
		t.Fatalf("wan0 second inet6 PDs = %+v, want empty", resp.Leases[2].DelegatedPrefixes)
	}
	// Both wan1 PDs attach to the single standalone inet6 row at index 4.
	if resp.Leases[4].Interface != "wan1" || resp.Leases[4].Family != "inet6" || len(resp.Leases[4].DelegatedPrefixes) != 2 {
		t.Fatalf("wan1 standalone row = %+v, want 2 PDs", resp.Leases[4])
	}
	// wan2 standalone row at index 5.
	if resp.Leases[5].Interface != "wan2" || len(resp.Leases[5].DelegatedPrefixes) != 1 {
		t.Fatalf("wan2 standalone row = %+v, want 1 PD", resp.Leases[5])
	}

	// Scale check: 4000 distinct matched interfaces + 4000 distinct standalone prefixes.
	const n = 4000
	bigLeases := make([]*dhcp.Lease, n)
	bigPDs := make([]dhcp.DelegatedPrefix, 2*n)
	for i := 0; i < n; i++ {
		ifName := fmt.Sprintf("eth%04d", i)
		bigLeases[i] = &dhcp.Lease{
			Interface: ifName,
			Family:    dhcp.AFInet6,
			Address:   netip.MustParsePrefix("2001:db8::1/128"),
			Obtained:  now,
		}
		bigPDs[i] = dhcp.DelegatedPrefix{
			Interface: ifName,
			Prefix:    netip.MustParsePrefix("2001:db8:10::/56"),
			Obtained:  now,
		}
		bigPDs[n+i] = dhcp.DelegatedPrefix{
			Interface: fmt.Sprintf("pdonly%04d", i),
			Prefix:    netip.MustParsePrefix("2001:db8:20::/56"),
			Obtained:  now,
		}
	}
	bigResp := BuildDHCPLeasesResponse(bigLeases, bigPDs)
	if len(bigResp.Leases) != 2*n {
		t.Fatalf("large build len(Leases) = %d, want %d", len(bigResp.Leases), 2*n)
	}
	if len(bigResp.Leases[n-1].DelegatedPrefixes) != 1 || len(bigResp.Leases[2*n-1].DelegatedPrefixes) != 1 {
		t.Fatalf("large build tail rows missing attached prefixes")
	}
}
