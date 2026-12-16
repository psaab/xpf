package daemon

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type fakePCPRevalDP20009 struct {
	poolAddr map[string]string
	portLow  map[string]uint16
	portHigh map[string]uint16
	nextPort uint16
	unpins   []dpuserspace.PCPUnpinControlRequest
}

func (f *fakePCPRevalDP20009) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	ip, ok := f.poolAddr[req.PoolName]
	if !ok {
		return &dpuserspace.PCPPinControlResponse{Status: "no_resources"}, nil
	}
	low := f.portLow[req.PoolName]
	high := f.portHigh[req.PoolName]
	if low == 0 {
		low = 1024
	}
	if high == 0 {
		high = 65535
	}
	if req.PreferFailure {
		if req.SuggestedIP != "" && req.SuggestedIP != ip {
			return &dpuserspace.PCPPinControlResponse{Status: "cannot_provide_external"}, nil
		}
		if req.SuggestedPort != 0 && (req.SuggestedPort < low || req.SuggestedPort > high) {
			return &dpuserspace.PCPPinControlResponse{Status: "cannot_provide_external"}, nil
		}
	}
	port := req.SuggestedPort
	if port < low || port > high {
		if f.nextPort < low || f.nextPort > high {
			f.nextPort = low
		}
		port = f.nextPort
		f.nextPort++
	}
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   ip,
		ExternalPort: port,
		Created:      true,
		Incarnation:  1,
	}, nil
}

func (f *fakePCPRevalDP20009) PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error) {
	f.unpins = append(f.unpins, req)
	return true, nil
}

func makePCPConfig20009(poolAddr string, portLow, portHigh int, ruleName string) *config.Config {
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
						Name:      "pool-a",
						Addresses: []string{poolAddr},
						PortLow:   portLow,
						PortHigh:  portHigh,
					},
				},
				Source: []*config.NATRuleSet{{
					Name:     "rs-trust",
					FromZone: "trust",
					Rules: []*config.NATRule{{
						Name: ruleName,
						Then: config.NATThen{PoolName: "pool-a"},
					}},
				}},
			},
		},
	}
}

func TestReconcilePCPRevalidatesLeasesOnPoolAndRuleEdits20009(t *testing.T) {
	dp := &fakePCPRevalDP20009{
		poolAddr: map[string]string{"pool-a": "198.51.100.10"},
		portLow:  map[string]uint16{"pool-a": 10000},
		portHigh: map[string]uint16{"pool-a": 20000},
		nextPort: 12000,
	}
	be := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	cfg1 := makePCPConfig20009("198.51.100.10/32", 10000, 20000, "r1")
	inside := map[uint16]pcpInsideMeta{
		7: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"},
	}
	be.updateConfig(cfg1, inside)

	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	srv := pcp.New(buildPCPServerConfig(cfg1.Security.NAT.PCP), be, now)

	clientIP := netip.MustParseAddr("10.0.1.5")
	src := netip.AddrPortFrom(clientIP, 5350)
	req := pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpMap,
		Lifetime:     600,
		ClientIP:     clientIP,
		Nonce:        pcp.Nonce{9, 8, 7, 6},
		Protocol:     17,
		InternalPort: 5000,
	}
	raw := srv.Handle(now, pcp.EncodeRequest(&req), src, 7)
	resp, _, err := pcp.DecodeResponse(raw)
	if err != nil || resp.Result != pcp.ResultSuccess || resp.ExternalPort != 12000 {
		t.Fatalf("initial MAP failed: resp=%+v err=%v", resp, err)
	}

	// Unrelated widening edit must preserve the active lease.
	cfgWiden := makePCPConfig20009("198.51.100.10/32", 10000, 30000, "r1")
	be.updateConfig(cfgWiden, inside)
	if n := srv.RevalidateLeases(now.Add(5*time.Second), be.leaseValidForConfig); n != 0 {
		t.Fatalf("widening port range invalidated %d leases, want 0", n)
	}

	// Shrink port range so 12000 is no longer in [20000, 30000].
	cfgShrink := makePCPConfig20009("198.51.100.10/32", 20000, 30000, "r1")
	dp.portLow["pool-a"] = 20000
	dp.portHigh["pool-a"] = 30000
	be.updateConfig(cfgShrink, inside)
	if n := srv.RevalidateLeases(now.Add(10*time.Second), be.leaseValidForConfig); n != 1 {
		t.Fatalf("shrinking port range invalidated %d leases, want 1", n)
	}
	if len(srv.LeasesAt(now.Add(10*time.Second))) != 0 {
		t.Fatal("stale lease still present after port-range shrink")
	}

	// Client renews immediately and receives a compliant mapping in [20000, 30000].
	raw2 := srv.Handle(now.Add(11*time.Second), pcp.EncodeRequest(&req), src, 7)
	resp2, _, err := pcp.DecodeResponse(raw2)
	if err != nil || resp2.Result != pcp.ResultSuccess || resp2.ExternalPort < 20000 || resp2.ExternalPort > 30000 {
		t.Fatalf("client recovery MAP after shrink failed: resp=%+v err=%v", resp2, err)
	}

	// Rename the rule: lease must be invalidated at commit time and client recovers.
	cfgRename := makePCPConfig20009("198.51.100.10/32", 20000, 30000, "r1-renamed")
	be.updateConfig(cfgRename, inside)
	if n := srv.RevalidateLeases(now.Add(20*time.Second), be.leaseValidForConfig); n != 1 {
		t.Fatalf("renaming rule invalidated %d leases, want 1", n)
	}
	raw3 := srv.Handle(now.Add(21*time.Second), pcp.EncodeRequest(&req), src, 7)
	resp3, _, err := pcp.DecodeResponse(raw3)
	if err != nil || resp3.Result != pcp.ResultSuccess {
		t.Fatalf("client recovery MAP after rule rename failed: resp=%+v err=%v", resp3, err)
	}

	// Remove the pool address (change IP): lease invalidated and client gets new IP.
	cfgNewIP := makePCPConfig20009("198.51.100.99/32", 20000, 30000, "r1-renamed")
	dp.poolAddr["pool-a"] = "198.51.100.99"
	be.updateConfig(cfgNewIP, inside)
	if n := srv.RevalidateLeases(now.Add(30*time.Second), be.leaseValidForConfig); n != 1 {
		t.Fatalf("changing pool IP invalidated %d leases, want 1", n)
	}
	raw4 := srv.Handle(now.Add(31*time.Second), pcp.EncodeRequest(&req), src, 7)
	resp4, _, err := pcp.DecodeResponse(raw4)
	if err != nil || resp4.Result != pcp.ResultSuccess || resp4.ExternalIP != netip.MustParseAddr("198.51.100.99") {
		t.Fatalf("client recovery MAP after pool IP change failed: resp=%+v err=%v", resp4, err)
	}
}

type syncBuffer20418 struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer20418) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer20418) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDaemonPCPBackendLogOmitsNonce20418(t *testing.T) {
	var buf syncBuffer20418
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(orig)

	be := newDaemonPCPBackend(func() pcpDataplaneClient { return nil })
	be.Log(pcp.LeaseEvent{
		Kind: pcp.LeaseCreated,
		Lease: pcp.LeaseInfo{
			Opcode:      pcp.OpMap,
			Proto:       6,
			Pool:        "pool-a",
			Nonce:       pcp.Nonce{0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
			Internal:    netip.MustParseAddrPort("10.0.1.5:8080"),
			External:    netip.MustParseAddrPort("198.51.100.10:40000"),
			Client:      netip.MustParseAddr("10.0.1.5"),
			LifetimeSec: 300,
		},
	})

	logged := buf.String()
	if strings.Contains(strings.ToLower(logged), "cafebabe") || strings.Contains(logged, "nonce=") {
		t.Fatalf("daemonPCPBackend.Log leaked nonce in slog output: %q", logged)
	}
	if !strings.Contains(logged, "PCP_NAT_EVENT action=CREATE") {
		t.Fatalf("daemonPCPBackend.Log missing attribution record: %q", logged)
	}
}
