package userspace

import (
	"encoding/json"
	"testing"

	"github.com/psaab/xpf/pkg/lb"
)

func TestLBProgramWireAndStatsRoundTrip19580(t *testing.T) {
	prog := lb.Program{
		VIPs: []lb.ProgramVIP{
			{
				Name:            "web-v4",
				Address:         "198.51.100.10",
				Protocol:        "tcp",
				Port:            443,
				Mode:            "dnat",
				SNATSource:      "10.0.1.1",
				RedundancyGroup: 1,
				Backends: []lb.ProgramBackend{
					{
						Address:       "10.0.1.11",
						Weight:        100,
						TargetPort:    8443,
						MAC:           "02:00:00:00:00:11",
						EgressIfIndex: 7,
					},
					{
						Address: "10.0.1.12",
						Weight:  0,
					},
				},
			},
			{
				Name:        "dns-v6",
				Address:     "2001:db8:vip::53",
				Protocol:    "udp",
				Port:        53,
				Mode:        "dsr-encap",
				EncapSource: "2001:db8::1",
				Backends: []lb.ProgramBackend{
					{Address: "2001:db8:be::1", Weight: 50},
				},
			},
		},
	}

	req := ControlRequest{
		Type:           "sync_lb",
		SuppressStatus: true,
		LBSync:         lbProgramToWire(prog),
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal ControlRequest: %v", err)
	}
	var decodedReq ControlRequest
	if err := json.Unmarshal(raw, &decodedReq); err != nil {
		t.Fatalf("unmarshal ControlRequest: %v", err)
	}
	if decodedReq.Type != "sync_lb" || decodedReq.LBSync == nil || len(decodedReq.LBSync.VIPs) != 2 {
		t.Fatalf("unexpected decoded request: %+v", decodedReq)
	}
	v0 := decodedReq.LBSync.VIPs[0]
	if v0.Name != "web-v4" || v0.SNATSource != "10.0.1.1" || v0.RedundancyGroup != 1 || len(v0.Backends) != 2 {
		t.Fatalf("unexpected vip[0]: %+v", v0)
	}
	if v0.Backends[0].TargetPort != 8443 || v0.Backends[0].EgressIfIndex != 7 || v0.Backends[1].Weight != 0 {
		t.Fatalf("unexpected vip[0] backends: %+v", v0.Backends)
	}

	respJSON := `{"ok":true,"lb_stats":{"dnat_sessions_active":42,"vips":[{"name":"web-v4","address":"198.51.100.10","protocol":"tcp","port":443,"mode":"dnat","backends":[{"address":"10.0.1.11","weight":100,"target_port":8443,"packets":1000,"bytes":128000,"connections":12}]}]}}`
	var resp ControlResponse
	if err := json.Unmarshal([]byte(respJSON), &resp); err != nil {
		t.Fatalf("unmarshal ControlResponse: %v", err)
	}
	stats := lbStatsFromWire(resp.LBStats)
	if stats.DNATSessionsActive != 42 || len(stats.VIPs) != 1 || len(stats.VIPs[0].Backends) != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	b := stats.VIPs[0].Backends[0]
	if b.Packets != 1000 || b.Bytes != 128000 || b.Connections != 12 || b.TargetPort != 8443 {
		t.Fatalf("unexpected backend stats: %+v", b)
	}
}
