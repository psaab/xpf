package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

func TestLoadBalancerHealthAgentAPIAndMetrics(t *testing.T) {
	var synced []lb.Program
	dpStats := &lb.DataplaneStats{
		DNATSessionsActive: 7,
		VIPs: []lb.DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []lb.DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8443, Packets: 500, Bytes: 64000, Connections: 12},
				},
			},
		},
	}
	mgr := lb.New(
		func(p lb.Program) error {
			synced = append(synced, p)
			return nil
		},
		func() (*lb.DataplaneStats, error) { return dpStats, nil },
	)
	if err := mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, TargetPort: 8443},
				},
			},
		},
	}); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}

	srv := NewServer(Config{
		Addr:  "127.0.0.1:0",
		LBMgr: mgr,
	})
	handler := srv.sharedBase

	doReq := func(method, target, body string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != "" {
			rdr = bytes.NewBufferString(body)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.RemoteAddr = "127.0.0.1:54321"
		pending := &pendingPeer{
			done: make(chan struct{}),
			id:   authz.PeerIdentity{OK: true, Local: true, UID: 0},
		}
		close(pending.done)
		req = req.WithContext(context.WithValue(req.Context(), peerIdentityKey{}, pending))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Register health agent via PUT /api/v1/lb/agents/{name}.
	rec := doReq(http.MethodPut, "/api/v1/lb/agents/hc-agent-1", `{"ttl_seconds":30}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT agent status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Sync live backends via POST /api/v1/lb/agents/{name}/vips/{vip}/backends:sync.
	syncBody := `{"backends":[{"address":"10.0.1.11","weight":100},{"address":"10.0.1.12","weight":0}]}`
	rec = doReq(http.MethodPost, "/api/v1/lb/agents/hc-agent-1/vips/web/backends:sync", syncBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST backends:sync status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(synced) != 2 {
		t.Fatalf("expected 2 dataplane pushes (SetConfig + SyncBackends), got %d", len(synced))
	}

	// 3. Unknown VIP returns 404.
	rec = doReq(http.MethodPost, "/api/v1/lb/agents/hc-agent-1/vips/unknown/backends:sync", syncBody)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown VIP, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 4. GET /api/v1/state/lb returns VIP + backend counters + drain flag.
	rec = doReq(http.MethodGet, "/api/v1/state/lb", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/state/lb status=%d body=%s", rec.Code, rec.Body.String())
	}
	var stateResp struct {
		Success bool             `json:"success"`
		Data    lb.StateSnapshot `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stateResp); err != nil {
		t.Fatalf("decode state response: %v", err)
	}
	if !stateResp.Success || !stateResp.Data.Enabled || stateResp.Data.AgentsActive != 1 || len(stateResp.Data.VIPs) != 1 {
		t.Fatalf("unexpected state response: %+v", stateResp)
	}
	if len(stateResp.Data.VIPs[0].Backends) != 2 || !stateResp.Data.VIPs[0].Backends[1].Drained {
		t.Fatalf("expected 2 backends with backend[1] drained, got %+v", stateResp.Data.VIPs[0].Backends)
	}

	// 5. GET /api/v1/state/lb/agents lists registered agent.
	rec = doReq(http.MethodGet, "/api/v1/state/lb/agents", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/state/lb/agents status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "hc-agent-1") {
		t.Fatalf("expected hc-agent-1 in agents list, got %s", rec.Body.String())
	}

	// 6. Prometheus /metrics exposes LB metrics.
	rec = doReq(http.MethodGet, "/metrics", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status=%d", rec.Code)
	}
	metricsBody := rec.Body.String()
	for _, want := range []string{
		"xpf_lb_vips_configured 1",
		"xpf_lb_agents_active 1",
		"xpf_lb_dnat_sessions_active 7",
		`xpf_lb_backend_packets_total{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="8443",vip="web",vip_address="203.0.113.10"} 500`,
		`xpf_lb_backend_weight{backend="10.0.1.12",mode="dnat",port="443",protocol="tcp",target_port="0",vip="web",vip_address="203.0.113.10"} 0`,
	} {
		if !strings.Contains(metricsBody, want) {
			t.Errorf("expected metric %q in /metrics output", want)
		}
	}

	// 7. DELETE /api/v1/lb/agents/{name} withdraws agent & falls back to static seed.
	rec = doReq(http.MethodDelete, "/api/v1/lb/agents/hc-agent-1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE agent status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := mgr.State().VIPs[0].Source; got != "static-seed" {
		t.Fatalf("expected fallback to static-seed after DELETE, got %q", got)
	}
}

func TestLoadBalancerRouteHardeningConfigRegexPushErrorAndMetricsRPCError19580(t *testing.T) {
	// 1. canonicalMutationRouteKey rejects dot-segments and invalid chars.
	for _, bad := range []string{
		"/api/v1/lb/agents/.",
		"/api/v1/lb/agents/..",
		"/api/v1/lb/agents/a/vips/./backends:sync",
		"/api/v1/lb/agents/a/vips/../backends:sync",
		"/api/v1/lb/agents/bad%20name",
	} {
		if got := canonicalMutationRouteKey(http.MethodPut, bad); got != http.MethodPut+" "+bad {
			t.Errorf("canonicalMutationRouteKey(PUT, %q) = %q, want uncanonicalized", bad, got)
		}
		if got := canonicalMutationRouteKey(http.MethodPost, bad); got != http.MethodPost+" "+bad {
			t.Errorf("canonicalMutationRouteKey(POST, %q) = %q, want uncanonicalized", bad, got)
		}
	}

	// 2. deny-configuration "services load-balancer" refuses LB mutations for a restricted PermConfig class.
	cfgText := `system {
		host-name lb-authz-test;
		login {
			class lb-denied {
				permissions [ configure view ];
				deny-configuration "services load-balancer";
			}
		}
	}`
	tree, errs := config.NewParser(cfgText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse cfg: %v", errs)
	}
	compiledCfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("compile cfg: %v", err)
	}
	s := &Server{}
	p := authz.Principal{Class: "lb-denied"}
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodPut, "/api/v1/lb/agents/hc-1"},
		{http.MethodDelete, "/api/v1/lb/agents/hc-1"},
		{http.MethodPost, "/api/v1/lb/agents/hc-1/vips/web/backends:sync"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if err := s.authorizeRESTConfigMutation(req, compiledCfg, p); err == nil {
			t.Errorf("%s %s must be denied by deny-configuration \"services load-balancer\"", tc.method, tc.path)
		}
	}

	// 3. Dataplane push failure maps to HTTP 502 Bad Gateway, and stats RPC error
	// omits zero-valued dataplane counters from /metrics.
	mgr := lb.New(
		func(lb.Program) error { return errors.New("helper down") },
		func() (*lb.DataplaneStats, error) { return nil, errors.New("helper down") },
	)
	_ = mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "198.51.100.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.0.1.11", Weight: 100, HasWeight: true}},
			},
		},
	})
	_ = mgr.RegisterAgent("hc-1", 30)
	srv := NewServer(Config{LBMgr: mgr})
	closedCh := make(chan struct{})
	close(closedCh)
	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		ctx := context.WithValue(req.Context(), peerIdentityKey{}, &pendingPeer{
			done: closedCh,
			id:   authz.PeerIdentity{OK: true, Local: true, UID: 0},
		})
		rec := httptest.NewRecorder()
		srv.sharedBase.ServeHTTP(rec, req.WithContext(ctx))
		return rec
	}

	rec := doReq(http.MethodPost, "/api/v1/lb/agents/hc-1/vips/web/backends:sync",
		`{"backends":[{"address":"10.0.1.12","weight":100}]}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected HTTP 502 Bad Gateway on dataplane push error, got %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doReq(http.MethodGet, "/metrics", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status=%d", rec.Code)
	}
	metricsBody := rec.Body.String()
	if strings.Contains(metricsBody, "xpf_lb_dnat_sessions_active") {
		t.Errorf("xpf_lb_dnat_sessions_active must not be emitted when dataplane stats RPC fails")
	}
	if strings.Contains(metricsBody, "xpf_lb_backend_packets_total") {
		t.Errorf("xpf_lb_backend_packets_total must not be emitted when dataplane stats RPC fails")
	}
	if !strings.Contains(metricsBody, "xpf_lb_vips_configured 1") {
		t.Errorf("control-plane gauge xpf_lb_vips_configured must still be emitted")
	}
}
