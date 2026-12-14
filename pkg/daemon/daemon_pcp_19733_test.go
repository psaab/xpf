package daemon

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type remoteKeyedPCPDataplane struct {
	pins     map[string]dpuserspace.PCPPinControlRequest
	ports    map[string]uint16
	nextPort uint16
	pinReqs  []dpuserspace.PCPPinControlRequest
	unpins   []dpuserspace.PCPUnpinControlRequest
}

func newRemoteKeyedPCPDataplane() *remoteKeyedPCPDataplane {
	return &remoteKeyedPCPDataplane{
		pins:     make(map[string]dpuserspace.PCPPinControlRequest),
		ports:    make(map[string]uint16),
		nextPort: 41000,
	}
}

func (f *remoteKeyedPCPDataplane) key(pool string, proto uint8, inIP string, inPort uint16, vrf uint32, remIP string, remPort uint16) string {
	return fmt.Sprintf("%s|%d|%s|%d|%d|%s|%d", pool, proto, inIP, inPort, vrf, remIP, remPort)
}

func (f *remoteKeyedPCPDataplane) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	f.pinReqs = append(f.pinReqs, req)
	k := f.key(req.PoolName, req.Protocol, req.InternalIP, req.InternalPort, req.RoutingScope, req.RemoteIP, req.RemotePort)
	if existing, ok := f.pins[k]; ok {
		if existing.Nonce != req.Nonce {
			return &dpuserspace.PCPPinControlResponse{Status: "busy"}, nil
		}
		f.pins[k] = req
		return &dpuserspace.PCPPinControlResponse{
			Status:       "ok",
			PoolName:     req.PoolName,
			ExternalIP:   "198.51.100.10",
			ExternalPort: f.ports[k],
			Created:      false,
			Incarnation:  1,
		}, nil
	}
	port := f.nextPort
	f.nextPort++
	f.pins[k] = req
	f.ports[k] = port
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   "198.51.100.10",
		ExternalPort: port,
		Created:      true,
		Incarnation:  1,
	}, nil
}

func (f *remoteKeyedPCPDataplane) PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error) {
	f.unpins = append(f.unpins, req)
	k := f.key(req.PoolName, req.Protocol, req.InternalIP, req.InternalPort, req.RoutingScope, req.RemoteIP, req.RemotePort)
	if _, ok := f.pins[k]; !ok {
		return false, nil
	}
	delete(f.pins, k)
	delete(f.ports, k)
	return true, nil
}

func TestDaemonPCPPeerCarriesRemoteIdentityAcrossPinRenewUnpin19733(t *testing.T) {
	dp := newRemoteKeyedPCPDataplane()
	backend := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })

	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"cgnat-pool": {Name: "cgnat-pool", Addresses: []string{"198.51.100.10/32"}},
				},
				Source: []*config.NATRuleSet{
					{
						Name:     "rs-trust",
						FromZone: "trust",
						ToZone:   "untrust",
						Rules: []*config.NATRule{
							{
								Name:  "r1",
								Match: config.NATMatch{SourceAddress: "100.64.0.0/16"},
								Then:  config.NATThen{PoolName: "cgnat-pool"},
							},
						},
					},
				},
			},
		},
	}
	backend.updateConfig(cfg, map[uint16]pcpInsideMeta{
		10: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"},
	})

	pcpCfg := pcp.DefaultConfig()
	pcpCfg.Enabled = true
	pcpCfg.AllowPeer = true
	now := time.Unix(1700000000, 0)
	srv := pcp.New(pcpCfg, backend, now)

	sub := netip.MustParseAddr("100.64.0.10")
	src := netip.AddrPortFrom(sub, 55000)
	rem1 := netip.MustParseAddr("198.51.100.51")
	rem2 := netip.MustParseAddr("198.51.100.52")
	nonce1 := pcp.Nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	nonce2 := pcp.Nonce{12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}

	req1 := &pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpPeer,
		Lifetime:     300,
		ClientIP:     sub,
		Nonce:        nonce1,
		Protocol:     17,
		InternalPort: 5060,
		RemoteIP:     rem1,
		RemotePort:   443,
	}
	resp1Bytes := srv.Handle(now, pcp.EncodeRequest(req1), src, 10)
	resp1, _, err := pcp.DecodeResponse(resp1Bytes)
	if err != nil || resp1.Result != pcp.ResultSuccess {
		t.Fatalf("peer1 response = %+v err=%v", resp1, err)
	}

	req2 := &pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpPeer,
		Lifetime:     300,
		ClientIP:     sub,
		Nonce:        nonce2,
		Protocol:     17,
		InternalPort: 5060,
		RemoteIP:     rem2,
		RemotePort:   8443,
	}
	resp2Bytes := srv.Handle(now, pcp.EncodeRequest(req2), src, 10)
	resp2, _, err := pcp.DecodeResponse(resp2Bytes)
	if err != nil || resp2.Result != pcp.ResultSuccess {
		t.Fatalf("peer2 response = %+v err=%v", resp2, err)
	}
	if resp1.ExternalPort == resp2.ExternalPort {
		t.Fatalf("distinct PEER remotes collided on external port %d", resp1.ExternalPort)
	}
	if len(dp.pinReqs) != 2 {
		t.Fatalf("pinReqs = %d, want 2", len(dp.pinReqs))
	}
	if dp.pinReqs[0].RemoteIP != rem1.String() || dp.pinReqs[0].RemotePort != 443 {
		t.Fatalf("pinReq[0] remote = %s:%d, want %s:443", dp.pinReqs[0].RemoteIP, dp.pinReqs[0].RemotePort, rem1)
	}
	if dp.pinReqs[1].RemoteIP != rem2.String() || dp.pinReqs[1].RemotePort != 8443 {
		t.Fatalf("pinReq[1] remote = %s:%d, want %s:8443", dp.pinReqs[1].RemoteIP, dp.pinReqs[1].RemotePort, rem2)
	}

	// Renew peer1 with same nonce; must keep same port and carry remote1.
	req1Renew := *req1
	req1Renew.Lifetime = 600
	resp1RenewBytes := srv.Handle(now.Add(10*time.Second), pcp.EncodeRequest(&req1Renew), src, 10)
	resp1Renew, _, err := pcp.DecodeResponse(resp1RenewBytes)
	if err != nil || resp1Renew.Result != pcp.ResultSuccess || resp1Renew.ExternalPort != resp1.ExternalPort {
		t.Fatalf("peer1 renew = %+v err=%v want port %d", resp1Renew, err, resp1.ExternalPort)
	}
	if got := dp.pinReqs[2]; got.RemoteIP != rem1.String() || got.RemotePort != 443 {
		t.Fatalf("renew req remote = %s:%d, want %s:443", got.RemoteIP, got.RemotePort, rem1)
	}

	// Expire peer2 at t+301s while peer1 (renewed to t+610s) stays alive!
	expired := srv.Expire(now.Add(301 * time.Second))
	if expired != 1 {
		t.Fatalf("expired = %d, want 1", expired)
	}
	if len(dp.unpins) != 1 || dp.unpins[0].RemoteIP != rem2.String() || dp.unpins[0].RemotePort != 8443 {
		t.Fatalf("unpins = %+v, want single unpin for %s:8443", dp.unpins, rem2)
	}
	if len(dp.pins) != 1 {
		t.Fatalf("remaining dataplane pins = %d, want 1 (peer1)", len(dp.pins))
	}
}
