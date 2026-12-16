package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/psaab/xpf/pkg/forwarding"
)

// TestForwardingExplainUsesSharedProtoParser20372 verifies #20372: REST
// POST /api/v1/forwarding/explain and parseForwardingProto share
// cmdtree.ParseForwardingProto with console, remote CLI, and gRPC.
func TestForwardingExplainUsesSharedProtoParser20372(t *testing.T) {
	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name:         "wan",
			RoutingTable: forwarding.DefaultTable,
			Fallback:     forwarding.FallbackDrop,
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 100},
			},
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "steer",
			Interfaces: []string{"ge-0/0/3.0"},
			Terms: []forwarding.TermSpec{
				{Name: "gre-term", Protocols: []uint8{47}, Group: "wan"},
				{Name: "esp-term", Protocols: []uint8{50}, Group: "wan"},
				{Name: "icmp6-term", Protocols: []uint8{58}, Group: "wan"},
			},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	srv := NewServer(Config{
		ForwardingMgrFn: func() *forwarding.Manager { return mgr },
	})

	for _, tc := range []struct {
		proto    string
		wantTerm string
	}{
		{proto: "gre", wantTerm: "gre-term"},
		{proto: "esp", wantTerm: "esp-term"},
		{proto: "icmp6", wantTerm: "icmp6-term"},
		{proto: " 47 ", wantTerm: "gre-term"},
	} {
		t.Run("accept_"+tc.proto, func(t *testing.T) {
			body, _ := json.Marshal(ForwardingExplainRequest{
				Interface: "ge-0/0/3.0",
				Src:       "10.0.0.1",
				Dst:       "203.0.113.5",
				Proto:     tc.proto,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/forwarding/explain", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			srv.forwardingExplainHandler(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("proto=%q status=%d body=%s", tc.proto, rr.Code, rr.Body.String())
			}
			var resp struct {
				Success bool                     `json:"success"`
				Data    forwarding.ExplainResult `json:"data"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || !resp.Success || resp.Data.Term != tc.wantTerm {
				t.Fatalf("proto=%q got term=%q (body=%s), want %q", tc.proto, resp.Data.Term, rr.Body.String(), tc.wantTerm)
			}
		})
	}

	for _, bad := range []string{"bogus", "256", "-1"} {
		t.Run("reject_"+bad, func(t *testing.T) {
			body, _ := json.Marshal(ForwardingExplainRequest{
				Interface: "ge-0/0/3.0",
				Src:       "10.0.0.1",
				Dst:       "203.0.113.5",
				Proto:     bad,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/forwarding/explain", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			srv.forwardingExplainHandler(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("bad proto=%q status=%d body=%s, want 400", bad, rr.Code, rr.Body.String())
			}
		})
	}
}
