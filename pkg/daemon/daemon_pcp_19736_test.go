package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

func TestDaemonPCPExpiresLeasesWhenLastBindingDisappears19736(t *testing.T) {
	dp := newAtomicFakePCPDataplane()
	d := &Daemon{
		pcpIfIndexFn: func(dev string) (uint16, bool) {
			return 0, false // zero resolved bindings
		},
	}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	defer d.stopPCP()

	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{
					Enabled:          true,
					ListenInterfaces: []string{"ge-0/0/1.0"},
					MinLifetime:      1,
					MaxLifetime:      60,
				},
				SourcePools: map[string]*config.NATPool{
					"cgnat": {Name: "cgnat", Addresses: []string{"198.51.100.10/32"}},
				},
				Source: []*config.NATRuleSet{
					{
						Name:     "rs1",
						FromZone: "trust",
						Rules: []*config.NATRule{
							{
								Name:  "r1",
								Match: config.NATMatch{SourceAddress: "100.64.0.0/16"},
								Then:  config.NATThen{PoolName: "cgnat"},
							},
						},
					},
				},
			},
		},
	}

	// Reconcile with zero bindings: pcpSrv is retained while pcpLn is nil,
	// yet Server's expiry loop MUST still be running.
	d.reconcilePCP(cfg)
	if d.pcpSrv == nil {
		t.Fatal("expected pcpSrv to be created")
	}
	if d.pcpLn != nil {
		t.Fatal("expected pcpLn to be nil when no bindings resolve")
	}

	// Inject an active inside interface on backend just to mint a short-lived lease.
	d.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{
		10: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"},
	})
	sub := netip.MustParseAddr("100.64.0.10")
	req := &pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpMap,
		Lifetime:     1,
		ClientIP:     sub,
		Nonce:        pcp.Nonce{5, 5, 5, 5},
		Protocol:     17,
		InternalPort: 5060,
	}
	// Mint with timestamp 2 seconds in the past so the 1s server expiry loop
	// reclaims it on its very next tick while zero listeners exist.
	past := time.Now().Add(-2 * time.Second)
	respBytes := d.pcpSrv.Handle(past, pcp.EncodeRequest(req), netip.AddrPortFrom(sub, 55000), 10)
	resp, _, err := pcp.DecodeResponse(respBytes)
	if err != nil || resp.Result != pcp.ResultSuccess {
		t.Fatalf("pin resp = %+v err=%v", resp, err)
	}

	// Remove all bindings again (zero listeners) and verify expiry still runs.
	d.reconcilePCP(cfg)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(d.pcpSrv.Leases()) == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := len(d.pcpSrv.Leases()); got != 0 {
		t.Fatalf("leases remaining during zero-listener interval = %d, want 0", got)
	}
}
