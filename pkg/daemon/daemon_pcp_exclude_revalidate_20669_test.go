package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type multiAddrPCPRevalDP20669 struct {
	nextIPs  []string
	nextPort uint16
	unpins   []dpuserspace.PCPUnpinControlRequest
}

func (f *multiAddrPCPRevalDP20669) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	if len(f.nextIPs) == 0 {
		return &dpuserspace.PCPPinControlResponse{Status: "no_resources"}, nil
	}
	ip := f.nextIPs[0]
	f.nextIPs = f.nextIPs[1:]
	port := f.nextPort
	f.nextPort++
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   ip,
		ExternalPort: port,
		Created:      true,
		Incarnation:  1,
	}, nil
}

func (f *multiAddrPCPRevalDP20669) PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error) {
	f.unpins = append(f.unpins, req)
	return true, nil
}

func makePCPExcludeConfig20669(addresses, excludes []string) *config.Config {
	return &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust": {Name: "trust", Interfaces: []string{"ge-0/0/1.0"}},
			},
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{
					Enabled:          true,
					ListenPort:       5351,
					ListenInterfaces: []string{"ge-0/0/1.0"},
				},
				SourcePools: map[string]*config.NATPool{
					"pool-a": {
						Name:             "pool-a",
						Addresses:        addresses,
						ExcludeAddresses: excludes,
						PortLow:          10000,
						PortHigh:         20000,
					},
				},
				Source: []*config.NATRuleSet{{
					Name:     "rs-trust",
					FromZone: "trust",
					Rules: []*config.NATRule{{
						Name: "r1",
						Then: config.NATThen{PoolName: "pool-a"},
					}},
				}},
			},
		},
	}
}

func TestPCPRevalidateExcludesRemovedAddressWithinCoveringPrefix20669(t *testing.T) {
	dp := &multiAddrPCPRevalDP20669{
		nextIPs:  []string{"198.51.100.2", "198.51.100.3"},
		nextPort: 12000,
	}
	be := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	cfgBase := makePCPExcludeConfig20669([]string{"198.51.100.0/29"}, nil)
	inside := map[uint16]pcpInsideMeta{
		7: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"},
	}
	be.updateConfig(cfgBase, inside)

	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	srv := pcp.New(buildPCPServerConfig(cfgBase.Security.NAT.PCP), be, now)

	grant := func(client string, port uint16, nonceByte byte) pcp.Response {
		t.Helper()
		clientIP := netip.MustParseAddr(client)
		req := pcp.Request{
			Version:      pcp.Version,
			Opcode:       pcp.OpMap,
			Lifetime:     600,
			ClientIP:     clientIP,
			Nonce:        pcp.Nonce{nonceByte, 1, 2, 3},
			Protocol:     17,
			InternalPort: port,
		}
		raw := srv.Handle(now, pcp.EncodeRequest(&req), netip.AddrPortFrom(clientIP, 5350), 7)
		resp, _, err := pcp.DecodeResponse(raw)
		if err != nil || resp.Result != pcp.ResultSuccess {
			t.Fatalf("MAP for %s failed: resp=%+v err=%v", client, resp, err)
		}
		return resp
	}

	respA := grant("10.0.1.5", 5000, 0xaa)
	respB := grant("10.0.1.6", 5001, 0xbb)
	if respA.ExternalIP != netip.MustParseAddr("198.51.100.2") || respB.ExternalIP != netip.MustParseAddr("198.51.100.3") {
		t.Fatalf("unexpected granted external IPs: A=%s B=%s", respA.ExternalIP, respB.ExternalIP)
	}

	// Disjoint exclusion inside the same covering prefix preserves both leases.
	cfgDisjoint := makePCPExcludeConfig20669([]string{"198.51.100.0/29"}, []string{"198.51.100.6/32"})
	be.updateConfig(cfgDisjoint, inside)
	if n := srv.RevalidateLeases(now.Add(5*time.Second), be.leaseValidForConfig); n != 0 {
		t.Fatalf("disjoint exclusion invalidated %d leases, want 0", n)
	}
	if got := len(srv.LeasesAt(now.Add(5 * time.Second))); got != 2 {
		t.Fatalf("leases remaining after disjoint exclusion = %d, want 2", got)
	}

	// Excluding one granted address as /32 while keeping the covering prefix
	// invalidates exactly that lease and preserves the other.
	cfgExclOne := makePCPExcludeConfig20669([]string{"198.51.100.0/29"}, []string{"198.51.100.2/32"})
	be.updateConfig(cfgExclOne, inside)
	if n := srv.RevalidateLeases(now.Add(10*time.Second), be.leaseValidForConfig); n != 1 {
		t.Fatalf("excluding 198.51.100.2/32 invalidated %d leases, want 1", n)
	}
	remaining := srv.LeasesAt(now.Add(10 * time.Second))
	if len(remaining) != 1 || remaining[0].External.Addr() != netip.MustParseAddr("198.51.100.3") {
		t.Fatalf("remaining leases after excluding .2/32 = %+v, want only 198.51.100.3", remaining)
	}

	// Range exclusion covering the second address invalidates it as well.
	cfgExclRange := makePCPExcludeConfig20669(
		[]string{"198.51.100.0/29"},
		[]string{"198.51.100.3 to 198.51.100.4"},
	)
	be.updateConfig(cfgExclRange, inside)
	if n := srv.RevalidateLeases(now.Add(15*time.Second), be.leaseValidForConfig); n != 1 {
		t.Fatalf("excluding range .3-.4 invalidated %d leases, want 1", n)
	}
	if got := len(srv.LeasesAt(now.Add(15 * time.Second))); got != 0 {
		t.Fatalf("remaining leases after range exclusion = %d, want 0", got)
	}
}

func TestPCPPoolContainsTupleExclusionsAndBounds20669(t *testing.T) {
	basePool := func(addrs, excl []string) *config.NATPool {
		return &config.NATPool{
			Name:             "pool-a",
			Addresses:        addrs,
			ExcludeAddresses: excl,
			PortLow:          10000,
			PortHigh:         20000,
		}
	}

	tests := []struct {
		name string
		pool *config.NATPool
		ip   string
		port uint16
		want bool
	}{
		{
			name: "included_no_exclude",
			pool: basePool([]string{"198.51.100.0/29"}, nil),
			ip:   "198.51.100.2",
			port: 12000,
			want: true,
		},
		{
			name: "excluded_cidr_32",
			pool: basePool([]string{"198.51.100.0/29"}, []string{"198.51.100.2/32"}),
			ip:   "198.51.100.2",
			port: 12000,
			want: false,
		},
		{
			name: "excluded_bare_ip",
			pool: basePool([]string{"198.51.100.0/29"}, []string{"198.51.100.2"}),
			ip:   "198.51.100.2",
			port: 12000,
			want: false,
		},
		{
			name: "excluded_range",
			pool: basePool([]string{"198.51.100.0/29"}, []string{"198.51.100.1 to 198.51.100.3"}),
			ip:   "198.51.100.2",
			port: 12000,
			want: false,
		},
		{
			name: "disjoint_exclude_v4_and_v6_preserves_v4",
			pool: basePool([]string{"198.51.100.0/29"}, []string{"198.51.100.5/32", "2001:db8::/64", "2001:db8::1 to 2001:db8::9"}),
			ip:   "198.51.100.2",
			port: 12000,
			want: true,
		},
		{
			name: "excluded_v6_cidr",
			pool: basePool([]string{"2001:db8::/64"}, []string{"2001:db8::2/128"}),
			ip:   "2001:db8::2",
			port: 12000,
			want: false,
		},
		{
			name: "malformed_exclude_fails_closed",
			pool: basePool([]string{"198.51.100.0/29"}, []string{"not-an-ip"}),
			ip:   "198.51.100.2",
			port: 12000,
			want: false,
		},
		{
			name: "inverted_range_exclude_fails_closed",
			pool: basePool([]string{"198.51.100.0/29"}, []string{"198.51.100.5 to 198.51.100.1"}),
			ip:   "198.51.100.2",
			port: 12000,
			want: false,
		},
		{
			name: "port_out_of_range_still_rejected",
			pool: basePool([]string{"198.51.100.0/29"}, nil),
			ip:   "198.51.100.2",
			port: 9999,
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := pcpPoolContainsTuple(tc.pool, netip.MustParseAddr(tc.ip), tc.port)
			if got != tc.want {
				t.Fatalf("pcpPoolContainsTuple(%s:%d) = %v, want %v", tc.ip, tc.port, got, tc.want)
			}
		})
	}
}
