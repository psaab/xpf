package daemon

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type fakePCPDataplane struct {
	pinReqs    []dpuserspace.PCPPinControlRequest
	unpinReqs  []dpuserspace.PCPUnpinControlRequest
	pinResp    *dpuserspace.PCPPinControlResponse
	pinErr     error
	unpinErr   error
	unpinCalls int
}

func (f *fakePCPDataplane) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	f.pinReqs = append(f.pinReqs, req)
	if f.pinErr != nil {
		return nil, f.pinErr
	}
	if f.pinResp != nil {
		cp := *f.pinResp
		return &cp, nil
	}
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   "198.51.100.10",
		ExternalPort: 40000,
		Created:      true,
		Incarnation:  1,
	}, nil
}

func (f *fakePCPDataplane) PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error) {
	f.unpinCalls++
	f.unpinReqs = append(f.unpinReqs, req)
	if f.unpinErr != nil {
		return false, f.unpinErr
	}
	return true, nil
}

func TestDaemonPCPBindingsTranslateJunosIfNameAndVRFAndFailClosed19582(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
			},
		},
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust":   {Name: "trust", Interfaces: []string{"ge-0/0/1.0"}},
				"untrust": {Name: "untrust", Interfaces: []string{"ge-0/0/0.0"}},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "cust-a", TableID: 101, Interfaces: []string{"ge-0/0/2.0"}},
			{Name: "vrf-blue", TableID: 102, Interfaces: []string{"ge-0/0/3.0"}},
		},
	}

	var queried []string
	ifIdx := func(dev string) (uint16, bool) {
		queried = append(queried, dev)
		switch dev {
		case "ge-0-0-1":
			return 11, true
		case "vrf-cust-a":
			return 22, true
		case "vrf-vrf-blue":
			return 33, true
		default:
			return 0, false
		}
	}

	resolved := pcp.DefaultConfig()
	resolved.Enabled = true
	resolved.ListenInterfaces = []string{"ge-0/0/1.0"}
	resolved.ListenVRFs = []string{"vrf-cust-a", "vrf-blue"}

	bindings, insideMeta, _ := buildDaemonPCPBindings(cfg, resolved, ifIdx)
	if len(bindings) != 3 {
		t.Fatalf("bindings len = %d, want 3 (queried=%v)", len(bindings), queried)
	}
	if bindings[0].Device != "ge-0-0-1" || bindings[0].IfID != 11 {
		t.Fatalf("iface binding = %+v, want device=ge-0-0-1 ifID=11", bindings[0])
	}
	if bindings[1].Device != "vrf-cust-a" || bindings[1].IfID != 22 {
		t.Fatalf("vrf binding[1] = %+v, want device=vrf-cust-a ifID=22 (no double-prefix)", bindings[1])
	}
	if bindings[2].Device != "vrf-vrf-blue" || bindings[2].IfID != 33 {
		t.Fatalf("vrf binding[2] = %+v, want device=vrf-vrf-blue ifID=33 (#16664 exact RI)", bindings[2])
	}
	if meta := insideMeta[11]; meta.zone != "trust" || meta.vrfTableID != 0 {
		t.Fatalf("iface insideMeta = %+v, want zone=trust vrfTableID=0", meta)
	}
	if meta := insideMeta[22]; !meta.isVRF || meta.routingInstance != "cust-a" || meta.vrfTableID != 101 {
		t.Fatalf("vrf insideMeta[22] = %+v, want isVRF=true ri=cust-a tableID=101", meta)
	}
	if meta := insideMeta[33]; !meta.isVRF || meta.routingInstance != "vrf-blue" || meta.vrfTableID != 102 {
		t.Fatalf("vrf insideMeta[33] = %+v, want isVRF=true ri=vrf-blue tableID=102", meta)
	}

	// Empty listen-interface/listen-vrf with no source-NAT rules MUST fail closed
	// (zero bindings, never a wildcard WAN bind).
	emptyCfg := pcp.DefaultConfig()
	emptyCfg.Enabled = true
	noBindings, _, _ := buildDaemonPCPBindings(cfg, emptyCfg, ifIdx)
	if len(noBindings) != 0 {
		t.Fatalf("expected fail-closed 0 bindings when no inside interfaces exist, got %+v", noBindings)
	}
}

func TestDaemonPCPSubscriberAuthOffExemptionAddressBookAndVRF19582(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust": {Name: "trust", Interfaces: []string{"ge-0/0/1.0"}},
			},
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"vip-exempt": {Name: "vip-exempt", Value: "10.0.1.50/32"},
					"sub-net":    {Name: "sub-net", Value: "10.0.2.0/24"},
				},
				AddressSets: map[string]*config.AddressSet{
					"sub-group": {Name: "sub-group", Addresses: []string{"sub-net"}},
				},
			},
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"cgnat":  {Name: "cgnat", Addresses: []string{"198.51.100.10/32"}},
					"notran": {Name: "notran", Addresses: []string{"198.51.100.11/32"}, PortNoTranslation: true},
					"det":    {Name: "det", Addresses: []string{"198.51.100.12/32"}, Deterministic: &config.DeterministicNATConfig{BlockSize: 100}},
				},
				Source: []*config.NATRuleSet{
					{
						Name:     "trust-nat",
						FromZone: "trust",
						Rules: []*config.NATRule{
							{
								Name:  "exempt-off",
								Match: config.NATMatch{SourceAddressName: "vip-exempt"},
								Then:  config.NATThen{Off: true},
							},
							{
								Name:  "sub-by-book",
								Match: config.NATMatch{SourceAddressNames: []string{"sub-group"}},
								Then:  config.NATThen{PoolName: "cgnat"},
							},
							{
								Name:  "sub-scalar",
								Match: config.NATMatch{SourceAddress: "10.0.1.0/24"},
								Then:  config.NATThen{PoolName: "cgnat"},
							},
							{
								Name:  "skip-notran",
								Match: config.NATMatch{SourceAddresses: []string{"10.0.3.0/24"}},
								Then:  config.NATThen{PoolName: "notran"},
							},
							{
								Name:  "skip-det",
								Match: config.NATMatch{SourceAddresses: []string{"10.0.4.0/24"}},
								Then:  config.NATThen{PoolName: "det"},
							},
						},
					},
					{
						Name:                "vrf-nat",
						FromRoutingInstance: "cust-a",
						Rules: []*config.NATRule{
							{
								Name:  "vrf-sub",
								Match: config.NATMatch{SourceAddress: "100.64.0.0/16"},
								Then:  config.NATThen{PoolName: "cgnat"},
							},
						},
					},
				},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "cust-a", TableID: 101},
		},
	}

	b := newDaemonPCPBackend(func() pcpDataplaneClient { return nil })
	b.updateConfig(cfg, map[uint16]pcpInsideMeta{
		11: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust", vrfTableID: 0},
		22: {configName: "cust-a", devName: "vrf-cust-a", routingInstance: "cust-a", vrfTableID: 101, isVRF: true},
	})

	// Fail closed on untracked/WAN ifID.
	if b.IsInside(99) {
		t.Fatal("IsInside(99) = true, want false for untracked interface")
	}
	if _, ok := b.Subscriber(netip.MustParseAddr("10.0.1.10"), 99); ok {
		t.Fatal("Subscriber allowed on untracked ifID 99")
	}

	// Earlier `source-nat off` exemption MUST prevent matching later pool rule.
	if _, ok := b.Subscriber(netip.MustParseAddr("10.0.1.50"), 11); ok {
		t.Fatal("10.0.1.50 matched despite earlier source-nat off rule")
	}

	// Scalar SourceAddress match succeeds in trust zone.
	sub, ok := b.Subscriber(netip.MustParseAddr("10.0.1.10"), 11)
	if !ok || sub.Pool != "cgnat" || sub.VRF != 0 {
		t.Fatalf("Subscriber(10.0.1.10, 11) = (%+v, %v), want pool=cgnat vrf=0", sub, ok)
	}

	// Address-book set match succeeds.
	sub, ok = b.Subscriber(netip.MustParseAddr("10.0.2.5"), 11)
	if !ok || sub.Pool != "cgnat" {
		t.Fatalf("Subscriber(10.0.2.5, 11) = (%+v, %v), want pool=cgnat", sub, ok)
	}

	// PortNoTranslation and Deterministic pools MUST NOT be eligible for PCP pinning.
	if _, ok := b.Subscriber(netip.MustParseAddr("10.0.3.5"), 11); ok {
		t.Fatal("Subscriber allowed on port no-translation pool")
	}
	if _, ok := b.Subscriber(netip.MustParseAddr("10.0.4.5"), 11); ok {
		t.Fatal("Subscriber allowed on deterministic pool")
	}

	// VRF subscriber resolves real routing-instance table ID (101, not 0).
	sub, ok = b.Subscriber(netip.MustParseAddr("100.64.1.2"), 22)
	if !ok || sub.Pool != "cgnat" || sub.VRF != 101 {
		t.Fatalf("Subscriber(100.64.1.2, 22) = (%+v, %v), want pool=cgnat vrf=101", sub, ok)
	}
	// Trust subscriber cannot cross into VRF rule-set or vice versa.
	if _, ok := b.Subscriber(netip.MustParseAddr("100.64.1.2"), 11); ok {
		t.Fatal("VRF subscriber matched on non-VRF interface")
	}

	// LenientMatchDropped rule fails closed.
	cfg.Security.NAT.Source[0].Rules = append([]*config.NATRule{{
		Name:                "bad-lenient",
		LenientMatchDropped: true,
		Then:                config.NATThen{PoolName: "cgnat"},
	}}, cfg.Security.NAT.Source[0].Rules...)
	if _, ok := b.Subscriber(netip.MustParseAddr("10.0.1.10"), 11); ok {
		t.Fatal("LenientMatchDropped rule must fail closed")
	}
}

func TestDaemonPCPRenewPreventsTupleDriftAndUnpinPreservesMetaOnError19582(t *testing.T) {
	dp := &fakePCPDataplane{}
	b := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })

	nonce1 := pcp.Nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	grant, st := b.Pin(pcp.PinReq{
		Pool:        "cgnat",
		Proto:       6,
		InAddr:      netip.MustParseAddr("10.0.1.10"),
		InPort:      8080,
		VRF:         101,
		LifetimeSec: 300,
		Nonce:       nonce1,
		Opcode:      pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("Pin status = %v, want PinOK", st)
	}

	// Renew MUST pass SuggestedIP, SuggestedPort, and PreferFailure: true.
	nonce2 := pcp.Nonce{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}
	grant, st = b.Renew(pcp.PinRenewReq{
		Pool:        "cgnat",
		Proto:       6,
		InAddr:      netip.MustParseAddr("10.0.1.10"),
		InPort:      8080,
		VRF:         101,
		Grant:       grant,
		LifetimeSec: 600,
		Nonce:       nonce2,
		Opcode:      pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("Renew status = %v, want PinOK", st)
	}
	renewReq := dp.pinReqs[len(dp.pinReqs)-1]
	if !renewReq.PreferFailure || renewReq.SuggestedIP != "198.51.100.10" || renewReq.SuggestedPort != 40000 {
		t.Fatalf("Renew did not pin existing external tuple: %+v", renewReq)
	}

	// If dataplane drifts the external port on Renew, backend MUST reject it.
	dp.pinResp = &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     "cgnat",
		ExternalIP:   "198.51.100.10",
		ExternalPort: 40001, // drifted!
	}
	if _, st := b.Renew(pcp.PinRenewReq{
		Pool:        "cgnat",
		Proto:       6,
		InAddr:      netip.MustParseAddr("10.0.1.10"),
		InPort:      8080,
		VRF:         101,
		Grant:       grant,
		LifetimeSec: 600,
		Nonce:       nonce2,
		Opcode:      pcp.OpMap,
	}); st != pcp.PinCannotProvideExternal {
		t.Fatalf("Renew with drifted port returned %v, want PinCannotProvideExternal", st)
	}

	// Unpin on transient RPC error MUST retain pinMetaByID so a retry still works
	// with the updated nonce2.
	dp.unpinErr = errors.New("rpc timeout")
	b.Unpin(grant)
	if dp.unpinCalls != 1 {
		t.Fatalf("unpinCalls = %d, want 1", dp.unpinCalls)
	}
	if dp.unpinReqs[0].Nonce == nil || *dp.unpinReqs[0].Nonce != dpuserspace.WireFixed12Bytes(nonce2) {
		t.Fatalf("unpin nonce not updated after renew: %v", dp.unpinReqs[0].Nonce)
	}

	// Retry succeeds and now cleans up metadata.
	dp.unpinErr = nil
	b.Unpin(grant)
	if dp.unpinCalls != 2 {
		t.Fatalf("retry unpinCalls = %d, want 2", dp.unpinCalls)
	}
	// Third call should be a no-op now that metadata was removed.
	b.Unpin(grant)
	if dp.unpinCalls != 2 {
		t.Fatalf("post-cleanup unpinCalls = %d, want 2", dp.unpinCalls)
	}
}

func TestDaemonPCPDisableClearsStateAndShutdownPreventsResurrection19582(t *testing.T) {
	dp := &fakePCPDataplane{}
	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })

	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust": {Name: "trust", Interfaces: []string{"ge-0/0/1.0"}},
			},
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{Enabled: true, ListenInterfaces: []string{"ge-0/0/1.0"}},
				SourcePools: map[string]*config.NATPool{
					"cgnat": {Name: "cgnat", Addresses: []string{"198.51.100.10/32"}},
				},
				Source: []*config.NATRuleSet{{
					Name:     "rs",
					FromZone: "trust",
					Rules: []*config.NATRule{{
						Name:  "r1",
						Match: config.NATMatch{SourceAddress: "10.0.1.0/24"},
						Then:  config.NATThen{PoolName: "cgnat"},
					}},
				}},
			},
		},
	}

	// Seed server with one active lease and verify disabling clears & nils pcpSrv.
	d.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{
		11: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"},
	})
	d.pcpSrv = pcp.New(buildPCPServerConfig(cfg.Security.NAT.PCP), d.pcpBackend, time.Now())
	req := pcp.EncodeRequest(&pcp.Request{
		Version:       pcp.Version,
		Opcode:        pcp.OpMap,
		Lifetime:      300,
		ClientIP:      netip.MustParseAddr("10.0.1.10"),
		Nonce:         pcp.Nonce{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
		Protocol:      6,
		InternalPort:  8080,
		SuggestedPort: 40000,
		SuggestedIP:   netip.MustParseAddr("0.0.0.0"),
	})
	resp := d.pcpSrv.Handle(time.Now(), req, netip.MustParseAddrPort("10.0.1.10:50000"), 11)
	if len(resp) < pcp.HeaderLen || resp[3] != pcp.ResultSuccess {
		t.Fatalf("seed MAP failed: rc=%d", resp[3])
	}
	if len(d.PCPLeases()) != 1 {
		t.Fatalf("expected 1 active lease before disable, got %d", len(d.PCPLeases()))
	}

	// Disable PCP via reconcilePCP.
	disabledCfg := &config.Config{}
	d.reconcilePCP(disabledCfg)
	if d.PCPStats() != nil {
		t.Fatal("PCPStats() non-nil after disable; stale server leaked")
	}
	if dp.unpinCalls != 1 {
		t.Fatalf("expected disable to unpin active lease, unpinCalls=%d", dp.unpinCalls)
	}

	// Shutdown Tier 0 latch prevents reconcilePCP from resurrecting PCP.
	d.pcpShuttingDown.Store(true)
	d.reconcilePCP(cfg)
	if d.PCPStats() != nil {
		t.Fatal("reconcilePCP resurrected PCP after pcpShuttingDown latch")
	}
}
