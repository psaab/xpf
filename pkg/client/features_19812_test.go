package client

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
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/bmp"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/psaab/xpf/pkg/lb"
)

func TestFeatureSDKRoundTrips_19812(t *testing.T) {
	ctx := context.Background()
	mux := http.NewServeMux()

	writeData := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": v})
	}

	mux.HandleFunc("GET /api/v1/state/lb", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, lb.StateSnapshot{
			Enabled:            true,
			DataplaneStatsOK:   true,
			DNATSessionsActive: 12,
			AgentsActive:       1,
			VIPs: []lb.VIPState{{
				Name: "web", Address: "198.51.100.10", Protocol: "tcp", Port: 443, Mode: "dsr", Source: "health-agent",
			}},
		})
	})
	mux.HandleFunc("GET /api/v1/state/lb/agents", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, []lb.AgentInfo{{Name: "hc1", TTLSeconds: 30, VIPs: 1, Backends: 2}})
	})
	mux.HandleFunc("PUT /api/v1/lb/agents/hc1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]int
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["ttl_seconds"] != 45 {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		writeData(w, map[string]string{"status": "agent registered", "name": "hc1"})
	})
	mux.HandleFunc("DELETE /api/v1/lb/agents/hc1", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, map[string]string{"status": "agent withdrawn", "name": "hc1"})
	})
	mux.HandleFunc("POST /api/v1/lb/agents/hc1/vips/web/backends:sync", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Backends []lb.BackendInput `json:"backends"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Backends) != 1 {
			http.Error(w, "bad sync body", http.StatusBadRequest)
			return
		}
		writeData(w, LBSyncBackendsResult{VIP: "web", Backends: len(body.Backends)})
	})

	mux.HandleFunc("GET /api/v1/state/bmp", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("provenance") != "true" || r.URL.Query().Get("limit") != "50" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		writeData(w, bmp.StatusSnapshot{Configured: true, State: "fresh", PrefixCount: 42})
	})
	mux.HandleFunc("GET /api/v1/state/forwarding", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, forwarding.StateSnapshot{
			Enabled: true,
			Groups:  []forwarding.GroupSnapshot{{Name: "wan-ecmp", Table: "inet.0"}},
		})
	})
	mux.HandleFunc("PUT /api/v1/forwarding/groups/wan-ecmp/members/isp-a/admin", func(w http.ResponseWriter, r *http.Request) {
		var req api.ForwardingAdminRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Admin != "drain" {
			http.Error(w, "bad admin body", http.StatusBadRequest)
			return
		}
		writeData(w, ForwardingMemberAdminResult{Status: "member drain", Group: "wan-ecmp", Member: "isp-a"})
	})
	mux.HandleFunc("DELETE /api/v1/forwarding/groups/wan-ecmp/members/isp-a/admin", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, ForwardingMemberAdminResult{Status: "member enabled", Group: "wan-ecmp", Member: "isp-a"})
	})
	mux.HandleFunc("POST /api/v1/forwarding/explain", func(w http.ResponseWriter, r *http.Request) {
		var req api.ForwardingExplainRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Interface != "ge-0/0/0" {
			http.Error(w, "bad explain body", http.StatusBadRequest)
			return
		}
		writeData(w, forwarding.ExplainResult{Interface: req.Interface, Group: "wan-ecmp", Decision: "member", Member: "isp-a", Definite: true})
	})

	mux.HandleFunc("GET /api/v1/state/bridge-domains", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "bd100" {
			http.Error(w, "bad bd query", http.StatusBadRequest)
			return
		}
		writeData(w, api.BridgeDomainsStateResponse{
			BridgeDomains: []dpuserspace.L2BridgeDomainStatus{{Name: "bd100", VlanIDs: []uint16{100}, RoutingInterface: "irb.100"}},
		})
	})

	mux.HandleFunc("POST /api/v1/capture", func(w http.ResponseWriter, r *http.Request) {
		var req CaptureRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Interface != "irb.100" {
			http.Error(w, "bad capture body", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcapng")
		_, _ = w.Write([]byte("\x0a\x0d\x0d\x0aPCAPNG"))
	})
	mux.HandleFunc("GET /api/v1/trace", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, dpuserspace.TraceControlResponse{SessionID: 7, Armed: true, CapturedPackets: 3})
	})
	mux.HandleFunc("POST /api/v1/trace", func(w http.ResponseWriter, r *http.Request) {
		var req TraceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Action != "start" {
			http.Error(w, "bad trace body", http.StatusBadRequest)
			return
		}
		writeData(w, dpuserspace.TraceControlResponse{SessionID: 8, Armed: true})
	})
	mux.HandleFunc("GET /api/v1/dataplane/profile", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, dpuserspace.ProfileControlResponse{Armed: true, Stride: 64})
	})
	mux.HandleFunc("POST /api/v1/dataplane/profile", func(w http.ResponseWriter, r *http.Request) {
		var req ProfileRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Action != "start" {
			http.Error(w, "bad profile body", http.StatusBadRequest)
			return
		}
		writeData(w, dpuserspace.ProfileControlResponse{Armed: true, Stride: req.Stride})
	})

	mux.HandleFunc("GET /api/v1/rates", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("window") != "24h" || r.URL.Query().Get("interface") != "ge-0/0/0" {
			http.Error(w, "bad rates query", http.StatusBadRequest)
			return
		}
		writeData(w, api.RatesResponse{Sampled: true, Window: "24h", StepSec: 60})
	})

	mux.HandleFunc("GET /api/v1/security/nat/pools", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, []api.NATPoolStatsInfo{{Name: "snat-pool", TotalPorts: 64512, UsedPorts: 100, UsedPortsKnown: true}})
	})
	mux.HandleFunc("GET /api/v1/security/nat/rules", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, []api.NATRuleStatsInfo{{RuleSet: "rs1", RuleName: "r1", HitPackets: 99}})
	})
	mux.HandleFunc("GET /api/v1/services/flow-exporters", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, map[string]any{"collectors": []flowexport.ExporterCollectorHealth{{
			Protocol:        "ipfix",
			CollectorHealth: flowexport.CollectorHealth{Address: "192.0.2.10:4739"},
		}}})
	})
	mux.HandleFunc("POST /api/v1/flows/export/test", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, FlowExportTestResponse{Message: "sent"})
	})
	mux.HandleFunc("GET /api/v1/system/buffers", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, []api.BufferInfo{{Name: "ge-0/0/0-q0", Type: "umem", Status: "ok"}})
	})
	mux.HandleFunc("GET /api/v1/routing/ephemeral/sources", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, []api.EphemeralSourceInfo{{Name: "k8s-cni", Preference: 150, TTLSeconds: 60, RouteCount: 1}})
	})
	mux.HandleFunc("GET /api/v1/routing/ephemeral/routes", func(w http.ResponseWriter, _ *http.Request) {
		writeData(w, []api.EphemeralRouteView{{Source: "k8s-cni", Table: "inet.0", Prefix: "10.244.1.0/24", Active: true}})
	})

	authChecked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer tok-19812" {
			t.Errorf("%s %s Authorization = %q, want %q", r.Method, r.URL.Path, got, "Bearer tok-19812")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		authChecked++
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()

	c := New(srv.URL, WithBearerToken("tok-19812"))
	defer c.Close()

	// LB
	lbState, err := c.LBState(ctx)
	if err != nil || !lbState.Enabled || len(lbState.VIPs) != 1 || lbState.VIPs[0].Name != "web" {
		t.Fatalf("LBState = (%+v, %v)", lbState, err)
	}
	agents, err := c.LBAgents(ctx)
	if err != nil || len(agents) != 1 || agents[0].Name != "hc1" {
		t.Fatalf("LBAgents = (%+v, %v)", agents, err)
	}
	if err := c.RegisterLBAgent(ctx, "hc1", 45); err != nil {
		t.Fatalf("RegisterLBAgent: %v", err)
	}
	syncRes, err := c.SyncLBBackends(ctx, "hc1", "web", []lb.BackendInput{{Address: "10.0.0.10", Weight: 100}})
	if err != nil || syncRes.VIP != "web" || syncRes.Backends != 1 {
		t.Fatalf("SyncLBBackends = (%+v, %v)", syncRes, err)
	}
	if err := c.UnregisterLBAgent(ctx, "hc1"); err != nil {
		t.Fatalf("UnregisterLBAgent: %v", err)
	}

	// BMP / Forwarding / Explain
	bmpState, err := c.BMPState(ctx, true, 50)
	if err != nil || !bmpState.Configured || bmpState.PrefixCount != 42 {
		t.Fatalf("BMPState = (%+v, %v)", bmpState, err)
	}
	fwdState, err := c.ForwardingState(ctx)
	if err != nil || !fwdState.Enabled || len(fwdState.Groups) != 1 {
		t.Fatalf("ForwardingState = (%+v, %v)", fwdState, err)
	}
	admRes, err := c.SetForwardingMemberAdmin(ctx, "wan-ecmp", "isp-a", api.ForwardingAdminRequest{Admin: "drain"})
	if err != nil || admRes.Status != "member drain" {
		t.Fatalf("SetForwardingMemberAdmin = (%+v, %v)", admRes, err)
	}
	clrRes, err := c.ClearForwardingMemberAdmin(ctx, "wan-ecmp", "isp-a")
	if err != nil || clrRes.Status != "member enabled" {
		t.Fatalf("ClearForwardingMemberAdmin = (%+v, %v)", clrRes, err)
	}
	expRes, err := c.ExplainForwarding(ctx, api.ForwardingExplainRequest{Interface: "ge-0/0/0", Src: "10.0.0.1", Dst: "1.1.1.1"})
	if err != nil || expRes.Decision != "member" || expRes.Member != "isp-a" {
		t.Fatalf("ExplainForwarding = (%+v, %v)", expRes, err)
	}

	// Bridge Domains
	bdRes, err := c.BridgeDomains(ctx, "bd100")
	if err != nil || len(bdRes.BridgeDomains) != 1 || bdRes.BridgeDomains[0].RoutingInterface != "irb.100" {
		t.Fatalf("BridgeDomains = (%+v, %v)", bdRes, err)
	}

	// Capture / Trace / Profile
	capBytes, capCT, err := c.Capture(ctx, CaptureRequest{Interface: "irb.100", Format: "pcapng"})
	if err != nil || !strings.Contains(capCT, "pcapng") || !strings.Contains(string(capBytes), "PCAPNG") {
		t.Fatalf("Capture = (%q, %q, %v)", string(capBytes), capCT, err)
	}
	trSt, err := c.TraceStatus(ctx)
	if err != nil || !trSt.Armed || trSt.CapturedPackets != 3 {
		t.Fatalf("TraceStatus = (%+v, %v)", trSt, err)
	}
	trCtl, err := c.ControlTrace(ctx, TraceRequest{Action: "start", Interface: "ge-0/0/0"})
	if err != nil || trCtl.SessionID != 8 {
		t.Fatalf("ControlTrace = (%+v, %v)", trCtl, err)
	}
	prSt, err := c.ProfileStatus(ctx)
	if err != nil || !prSt.Armed || prSt.Stride != 64 {
		t.Fatalf("ProfileStatus = (%+v, %v)", prSt, err)
	}
	prCtl, err := c.ControlProfile(ctx, ProfileRequest{Action: "start", Stride: 32})
	if err != nil || prCtl.Stride != 32 {
		t.Fatalf("ControlProfile = (%+v, %v)", prCtl, err)
	}

	// Rates
	rates, err := c.Rates(ctx, "24h", "ge-0/0/0")
	if err != nil || !rates.Sampled || rates.Window != "24h" {
		t.Fatalf("Rates = (%+v, %v)", rates, err)
	}

	// NAT Pools / Rules / Exporters / Buffers / CNI Summary
	pools, err := c.NATPoolStats(ctx)
	if err != nil || len(pools) != 1 || pools[0].UsedPorts != 100 {
		t.Fatalf("NATPoolStats = (%+v, %v)", pools, err)
	}
	rules, err := c.NATRuleStats(ctx)
	if err != nil || len(rules) != 1 || rules[0].HitPackets != 99 {
		t.Fatalf("NATRuleStats = (%+v, %v)", rules, err)
	}
	exporters, err := c.FlowExporters(ctx)
	if err != nil || len(exporters) != 1 || exporters[0].Address != "192.0.2.10:4739" {
		t.Fatalf("FlowExporters = (%+v, %v)", exporters, err)
	}
	testExp, err := c.TestFlowExport(ctx)
	if err != nil || testExp.Message != "sent" {
		t.Fatalf("TestFlowExport = (%+v, %v)", testExp, err)
	}
	bufs, err := c.SystemBuffers(ctx)
	if err != nil || len(bufs) != 1 || bufs[0].Name != "ge-0/0/0-q0" {
		t.Fatalf("SystemBuffers = (%+v, %v)", bufs, err)
	}
	cni, err := c.CNIEphemeralSummary(ctx, "inet.0")
	if err != nil || len(cni.Sources) != 1 || len(cni.Routes) != 1 || len(cni.NATPools) != 1 {
		t.Fatalf("CNIEphemeralSummary = (%+v, %v)", cni, err)
	}
	if authChecked < 20 {
		t.Fatalf("expected >= 20 authenticated requests, saw %d", authChecked)
	}
}

func TestFeatureSDKEdgeCases_19812(t *testing.T) {
	ctx := context.Background()

	// 1. CaptureStream clears httpClient.Timeout so long captures are governed by ctx, not 30s default.
	slowCapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/capture" {
			http.NotFound(w, r)
			return
		}
		time.Sleep(60 * time.Millisecond)
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcapng")
		_, _ = w.Write([]byte("SLOW-PCAPNG"))
	}))
	defer slowCapSrv.Close()

	cSlow := New(slowCapSrv.URL, WithTimeout(20*time.Millisecond))
	defer cSlow.Close()
	rc, ct, err := cSlow.CaptureStream(ctx, CaptureRequest{Interface: "irb.100"})
	if err != nil {
		t.Fatalf("CaptureStream should ignore unary httpClient.Timeout, got err=%v", err)
	}
	raw, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(raw) != "SLOW-PCAPNG" || !strings.Contains(ct, "pcapng") {
		t.Fatalf("CaptureStream slow read = (%q, %q, %v)", string(raw), ct, err)
	}

	// 2. CaptureStream / Capture HTTP >= 400 error decoding (JSON envelope + plain text).
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req CaptureRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Interface {
		case "json-err":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"success":false,"error":"invalid capture interface"}`))
		case "plain-err":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("dataplane offline"))
		case "oversize":
			w.Header().Set("Content-Type", "application/vnd.tcpdump.pcapng")
			chunk := bytes.Repeat([]byte("A"), 64*1024)
			for written := 0; written <= maxResponseBytes; written += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}
	}))
	defer errSrv.Close()

	cErr := New(errSrv.URL)
	defer cErr.Close()
	if _, _, err := cErr.Capture(ctx, CaptureRequest{Interface: "json-err"}); err == nil {
		t.Fatal("expected JSON APIError from Capture")
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Message != "invalid capture interface" {
			t.Fatalf("unexpected JSON Capture error: %#v", err)
		}
	}
	if _, _, err := cErr.Capture(ctx, CaptureRequest{Interface: "plain-err"}); err == nil {
		t.Fatal("expected plain-text APIError from Capture")
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.Message != "dataplane offline" {
			t.Fatalf("unexpected plain Capture error: %#v", err)
		}
	}
	if _, _, err := cErr.Capture(ctx, CaptureRequest{Interface: "oversize"}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected maxResponseBytes overflow error, got %v", err)
	}

	// 3. SyncLBBackends(nil) encodes JSON [], RegisterLBAgent(ttl <= 0) omits ttl_seconds,
	//    and PathEscape preserves special characters in agent/vip/group/member names.
	var sawNilSync, sawZeroTTL, sawEscapedAdmin bool
	edgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodPost && r.URL.RawPath == "/api/v1/lb/agents/hc%2F1/vips/vip%20web/backends:sync":
			if !strings.Contains(string(rawBody), `"backends":[]`) {
				t.Errorf("SyncLBBackends(nil) body = %s, want {\"backends\":[]}", string(rawBody))
			}
			sawNilSync = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": LBSyncBackendsResult{VIP: "vip web", Backends: 0}})
		case r.Method == http.MethodPut && r.URL.RawPath == "/api/v1/lb/agents/hc%2F1":
			if strings.Contains(string(rawBody), "ttl_seconds") {
				t.Errorf("RegisterLBAgent(ttl<=0) should omit ttl_seconds, got %s", string(rawBody))
			}
			sawZeroTTL = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]string{"status": "ok"}})
		case r.Method == http.MethodPut && r.URL.RawPath == "/api/v1/forwarding/groups/grp%2Fa/members/isp%2F1/admin":
			sawEscapedAdmin = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": ForwardingMemberAdminResult{Status: "ok"}})
		default:
			t.Errorf("unexpected request %s path=%q rawPath=%q", r.Method, r.URL.Path, r.URL.RawPath)
			http.NotFound(w, r)
		}
	}))
	defer edgeSrv.Close()

	cEdge := New(edgeSrv.URL)
	defer cEdge.Close()
	if err := cEdge.RegisterLBAgent(ctx, "hc/1", 0); err != nil {
		t.Fatalf("RegisterLBAgent(0): %v", err)
	}
	if _, err := cEdge.SyncLBBackends(ctx, "hc/1", "vip web", nil); err != nil {
		t.Fatalf("SyncLBBackends(nil): %v", err)
	}
	if _, err := cEdge.SetForwardingMemberAdmin(ctx, "grp/a", "isp/1", api.ForwardingAdminRequest{Admin: "drain"}); err != nil {
		t.Fatalf("SetForwardingMemberAdmin(escaped): %v", err)
	}
	if !sawNilSync || !sawZeroTTL || !sawEscapedAdmin {
		t.Fatalf("edge checks missing: nilSync=%v zeroTTL=%v escapedAdmin=%v", sawNilSync, sawZeroTTL, sawEscapedAdmin)
	}

	// 4. CNIEphemeralSummary propagates failure at each stage (sources, routes, nat pools).
	for _, failAt := range []string{"sources", "routes", "pools"} {
		partSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/routing/ephemeral/sources":
				if failAt == "sources" {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"success":false,"error":"sources fail"}`))
					return
				}
				_, _ = w.Write([]byte(`{"success":true,"data":[]}`))
			case "/api/v1/routing/ephemeral/routes":
				if failAt == "routes" {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"success":false,"error":"routes fail"}`))
					return
				}
				_, _ = w.Write([]byte(`{"success":true,"data":[]}`))
			case "/api/v1/security/nat/pools":
				if failAt == "pools" {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"success":false,"error":"pools fail"}`))
					return
				}
				_, _ = w.Write([]byte(`{"success":true,"data":[]}`))
			}
		}))
		cPart := New(partSrv.URL)
		_, err := cPart.CNIEphemeralSummary(ctx, "inet.0")
		cPart.Close()
		partSrv.Close()
		if err == nil || !strings.Contains(err.Error(), failAt+" fail") {
			t.Fatalf("CNIEphemeralSummary failAt=%s err=%v, want %q", failAt, err, failAt+" fail")
		}
	}
}
