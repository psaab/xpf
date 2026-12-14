package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

func TestDaemonPCPSharedPoolSendsOriginatingRuleSelector19734(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		dp := &fakePCPDataplane{}
		backend := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })

		rs1 := &config.NATRuleSet{
			Name:     "rs-wan1",
			FromZone: "trust",
			ToZone:   "wan1",
			Rules: []*config.NATRule{
				{
					Name:  "r-wan1",
					Match: config.NATMatch{SourceAddress: "100.64.1.0/24"},
					Then:  config.NATThen{PoolName: "shared-pool"},
				},
			},
		}
		rs2 := &config.NATRuleSet{
			Name:     "rs-wan2",
			FromZone: "trust",
			ToZone:   "wan2",
			Rules: []*config.NATRule{
				{
					Name:  "r-wan2",
					Match: config.NATMatch{SourceAddress: "100.64.2.0/24"},
					Then:  config.NATThen{PoolName: "shared-pool"},
				},
			},
		}
		sources := []*config.NATRuleSet{rs1, rs2}
		if reversed {
			sources = []*config.NATRuleSet{rs2, rs1}
		}
		cfg := &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					SourcePools: map[string]*config.NATPool{
						"shared-pool": {Name: "shared-pool", Addresses: []string{"198.51.100.10/32"}},
					},
					Source: sources,
				},
			},
		}
		backend.updateConfig(cfg, map[uint16]pcpInsideMeta{
			10: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"},
		})

		pcpCfg := pcp.DefaultConfig()
		pcpCfg.Enabled = true
		now := time.Unix(1700000000, 0)
		srv := pcp.New(pcpCfg, backend, now)

		sub2 := netip.MustParseAddr("100.64.2.10")
		src2 := netip.AddrPortFrom(sub2, 55000)
		req := &pcp.Request{
			Version:      pcp.Version,
			Opcode:       pcp.OpMap,
			Lifetime:     300,
			ClientIP:     sub2,
			Nonce:        pcp.Nonce{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2},
			Protocol:     17,
			InternalPort: 5060,
		}
		respBytes := srv.Handle(now, pcp.EncodeRequest(req), src2, 10)
		resp, _, err := pcp.DecodeResponse(respBytes)
		if err != nil || resp.Result != pcp.ResultSuccess {
			t.Fatalf("reversed=%v pin resp = %+v err=%v", reversed, resp, err)
		}
		if len(dp.pinReqs) != 1 || dp.pinReqs[0].RuleName != "rs-wan2/r-wan2" {
			t.Fatalf("reversed=%v pinReq[0].RuleName = %q, want rs-wan2/r-wan2", reversed, dp.pinReqs[0].RuleName)
		}

		// Renew must ALSO forward the originating rule selector.
		req.Lifetime = 600
		renewBytes := srv.Handle(now.Add(10*time.Second), pcp.EncodeRequest(req), src2, 10)
		renewResp, _, err := pcp.DecodeResponse(renewBytes)
		if err != nil || renewResp.Result != pcp.ResultSuccess {
			t.Fatalf("reversed=%v renew resp = %+v err=%v", reversed, renewResp, err)
		}
		if len(dp.pinReqs) != 2 || dp.pinReqs[1].RuleName != "rs-wan2/r-wan2" {
			t.Fatalf("reversed=%v renew pinReq[1].RuleName = %q, want rs-wan2/r-wan2", reversed, dp.pinReqs[1].RuleName)
		}
	}
}
