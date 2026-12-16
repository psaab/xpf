package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/forwarding"
)

func TestBMPAndForwardingRESTEndpointsAndMetrics(t *testing.T) {
	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name:              "wan",
			RoutingTable:      forwarding.DefaultTable,
			Fallback:          forwarding.FallbackDrop,
			BGPEligibility:    true,
			DegradedWeightPct: 50,
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 80},
				{Name: "isp-b", NextHop: netip.MustParseAddr("192.0.2.2"), Interface: "ge-0/0/1.0", Weight: 20},
				{Name: "isp-c", NextHop: netip.MustParseAddr("192.0.2.3"), Interface: "ge-0/0/2.0", Weight: 10, Drain: true},
			},
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "steer",
			Interfaces: []string{"ge-0/0/3.0"},
			Terms:      []forwarding.TermSpec{{Name: "all", Group: "wan"}},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	targets := mgr.EligibilityTargets(forwarding.DefaultTable)
	eb := forwarding.NewEligBuilder(1)
	eb.Add(netip.MustParsePrefix("203.0.113.0/24"), targets[netip.MustParseAddr("192.0.2.1")]|targets[netip.MustParseAddr("192.0.2.2")])
	mgr.SetEligibility(forwarding.DefaultTable, eb.Build(), forwarding.EligFresh)

	srv := NewServer(Config{
		BMPStatusFn: func(includeProv bool, limit int) bmp.StatusSnapshot {
			st := bmp.StatusSnapshot{
				Configured:  true,
				Listen:      "127.0.0.1:11019",
				Table:       "inet.0",
				State:       "fresh",
				PrefixCount: 1,
				Stats:       bmp.Stats{Connected: true, Messages: 5, Routes: 2},
				Peers:       []bmp.PeerInfo{{Addr: netip.MustParseAddr("192.0.2.1"), Up: true, Bound: true, Prefixes: 1}},
			}
			if includeProv {
				st.Provenance = []bmp.ProvenanceEntry{{Prefix: "203.0.113.0/24", Peers: []string{"192.0.2.1"}}}
			}
			return st
		},
		ForwardingMgrFn: func() *forwarding.Manager { return mgr },
	})

	// 1. GET /api/v1/state/bmp?provenance=true
	req := httptest.NewRequest(http.MethodGet, "/api/v1/state/bmp?provenance=true", nil)
	rr := httptest.NewRecorder()
	srv.bmpStateHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/state/bmp status=%d body=%s", rr.Code, rr.Body.String())
	}
	var bmpResp struct {
		Success bool               `json:"success"`
		Data    bmp.StatusSnapshot `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &bmpResp); err != nil || !bmpResp.Success || !bmpResp.Data.Configured || len(bmpResp.Data.Provenance) != 1 {
		t.Fatalf("unexpected BMP response: %s", rr.Body.String())
	}

	// 2. GET /api/v1/state/forwarding
	req = httptest.NewRequest(http.MethodGet, "/api/v1/state/forwarding", nil)
	rr = httptest.NewRecorder()
	srv.forwardingStateHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/state/forwarding status=%d", rr.Code)
	}
	var fwdResp struct {
		Success bool                     `json:"success"`
		Data    forwarding.StateSnapshot `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &fwdResp); err != nil || !fwdResp.Data.Enabled || len(fwdResp.Data.Groups) != 1 {
		t.Fatalf("unexpected forwarding state response: %s", rr.Body.String())
	}

	// 3. PUT /api/v1/forwarding/groups/{group}/members/{member}/admin (drain isp-a)
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/v1/forwarding/groups/{group}/members/{member}/admin", srv.forwardingAdminPutHandler)
	mux.HandleFunc("DELETE /api/v1/forwarding/groups/{group}/members/{member}/admin", srv.forwardingAdminDeleteHandler)
	mux.HandleFunc("POST /api/v1/forwarding/explain", srv.forwardingExplainHandler)

	req = httptest.NewRequest(http.MethodPut, "/api/v1/forwarding/groups/wan/members/isp-a/admin",
		bytes.NewBufferString(`{"admin":"drain","note":"maint"}`))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT drain status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 4. POST /api/v1/forwarding/explain -> isp-a drained, so must choose isp-b!
	req = httptest.NewRequest(http.MethodPost, "/api/v1/forwarding/explain",
		bytes.NewBufferString(`{"interface":"ge-0/0/3.0","src":"10.0.0.1","dst":"203.0.113.5","proto":"tcp","sport":40000,"dport":443}`))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST explain status=%d body=%s", rr.Code, rr.Body.String())
	}
	var exResp struct {
		Success bool                     `json:"success"`
		Data    forwarding.ExplainResult `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &exResp); err != nil || exResp.Data.Member != "isp-b" {
		t.Fatalf("expected isp-b after draining isp-a, got: %s", rr.Body.String())
	}

	// 5. DELETE admin on config-drained isp-c returns 409 Conflict AND must not
	//    partially clear degraded health (atomicity).
	if err := mgr.SetMemberDegraded("wan", "isp-c", true, "keep"); err != nil {
		t.Fatalf("SetMemberDegraded(isp-c): %v", err)
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/forwarding/groups/wan/members/isp-c/admin", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("DELETE config-drained member status=%d, want 409 Conflict", rr.Code)
	}
	for _, m := range mgr.State().Groups[0].Members {
		if m.Name == "isp-c" && m.Health != "degraded" {
			t.Fatalf("DELETE 409 partially mutated isp-c health to %q, want degraded", m.Health)
		}
	}

	// 6. DELETE admin on isp-a restores it cleanly.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/forwarding/groups/wan/members/isp-a/admin", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE isp-a status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 7. Verify live production parameterized authz route canonicalization
	// (normalizeRESTRoutePath and its live authz callers, #20357).
	const wantFwdAdminPath = "/api/v1/forwarding/groups/{group}/members/{member}/admin"
	if got := normalizeRESTRoutePath("/api/v1/forwarding/groups/wan/members/isp-a/admin"); got != wantFwdAdminPath {
		t.Fatalf("normalizeRESTRoutePath valid forwarding admin = %q, want %q", got, wantFwdAdminPath)
	}
	if got := canonicalMutationRouteKey(http.MethodPut, "/api/v1/forwarding/groups/wan/members/isp-a/admin"); got != routeForwardingMemberAdminPut {
		t.Fatalf("canonicalMutationRouteKey PUT = %q, want %q", got, routeForwardingMemberAdminPut)
	}
	if got := canonicalMutationRouteKey(http.MethodDelete, "/api/v1/forwarding/groups/wan/members/isp-a/admin"); got != routeForwardingMemberAdminDelete {
		t.Fatalf("canonicalMutationRouteKey DELETE = %q, want %q", got, routeForwardingMemberAdminDelete)
	}
	for _, bad := range []string{
		"/api/v1/forwarding/groups/../members/isp-a/admin",
		"/api/v1/forwarding/groups/./members/isp-a/admin",
		"/api/v1/forwarding/groups/wan/members/../admin",
		"/api/v1/forwarding/groups/wan/members/./admin",
		"/api/v1/forwarding/groups//members/isp-a/admin",
		"/api/v1/forwarding/groups/wan/members//admin",
		"/api/v1/forwarding/groups/wan extra/members/isp-a/admin",
		"/api/v1/forwarding/groups/wan/members/isp-a\t/admin",
		"/api/v1/forwarding/groups/wan/extra/members/isp-a/admin",
	} {
		if got := normalizeRESTRoutePath(bad); got != bad {
			t.Fatalf("normalizeRESTRoutePath(%q) = %q, want unchanged malformed path", bad, got)
		}
		if got := canonicalMutationRouteKey(http.MethodPut, bad); got == routeForwardingMemberAdminPut {
			t.Fatalf("canonicalMutationRouteKey(PUT, %q) matched %q", bad, routeForwardingMemberAdminPut)
		}
		if got := canonicalRESTRoute14712(http.MethodPut, bad); got == routeForwardingMemberAdminPut {
			t.Fatalf("canonicalRESTRoute14712(PUT, %q) matched %q", bad, routeForwardingMemberAdminPut)
		}
	}
	// Ephemeral-source parameterized branches in normalizeRESTRoutePath.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"/api/v1/routing/ephemeral/sources/cni", "/api/v1/routing/ephemeral/sources/{source}"},
		{"/api/v1/routing/ephemeral/sources/cni/routes", "/api/v1/routing/ephemeral/sources/{source}/routes"},
		{"/api/v1/routing/ephemeral/sources/cni/routes:sync", "/api/v1/routing/ephemeral/sources/{source}/routes:sync"},
		{"/api/v1/routing/ephemeral/sources/..", "/api/v1/routing/ephemeral/sources/.."},
		{"/api/v1/routing/ephemeral/sources/.", "/api/v1/routing/ephemeral/sources/."},
		{"/api/v1/routing/ephemeral/sources/../routes", "/api/v1/routing/ephemeral/sources/../routes"},
		{"/api/v1/routing/ephemeral/sources/./routes:sync", "/api/v1/routing/ephemeral/sources/./routes:sync"},
		{"/api/v1/routing/ephemeral/sources//routes", "/api/v1/routing/ephemeral/sources//routes"},
		{"/api/v1/routing/ephemeral/sources/cni/extra/routes", "/api/v1/routing/ephemeral/sources/cni/extra/routes"},
	} {
		if got := normalizeRESTRoutePath(tc.in); got != tc.want {
			t.Fatalf("normalizeRESTRoutePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 8. Pedantic Prometheus registry scrape check.
	reg := prometheus.NewPedanticRegistry()
	c := newCollector(srv)
	reg.MustRegister(c)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("pedantic Prometheus Gather failed: %v", err)
	}
	foundBMP, foundFwd := false, false
	for _, mf := range mfs {
		if mf.GetName() == "xpf_bmp_connected" {
			foundBMP = true
		}
		if mf.GetName() == "xpf_forwarding_group_decisions_total" {
			foundFwd = true
		}
	}
	if !foundBMP || !foundFwd {
		t.Fatalf("expected both BMP and forwarding metrics in scrape (bmp=%v fwd=%v)", foundBMP, foundFwd)
	}
}

func TestBMPAndForwardingRESTAuthzMiddleware19579(t *testing.T) {
	usePasswdFixture(t)
	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name:     "wan",
			Fallback: forwarding.FallbackFIB,
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 50},
			},
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "steer",
			Interfaces: []string{"ge-0/0/3.0"},
			Terms:      []forwarding.TermSpec{{Name: "all", Group: "wan"}},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	// Custom config with read-only (opsuser=4242), operator-like restricted
	// class, and super-user (adminuser=4243) so all 5 routes are exercised
	// through the full production middleware stack.
	const cfgText = `
system {
    host-name authz-19579;
    login {
        class restricted-view {
            permissions [ view control ];
            deny-commands "(provenance|203\\.0\\.113\\.99)";
        }
        user opsuser {
            class read-only;
        }
        user adminuser {
            class super-user;
        }
        user stranger {
            class restricted-view;
        }
    }
}
`
	bmpFn := func(includeProv bool, _ int) bmp.StatusSnapshot {
		st := bmp.StatusSnapshot{Configured: true, Listen: "127.0.0.1:11019", Table: "inet.0", State: "fresh"}
		if includeProv {
			st.Provenance = []bmp.ProvenanceEntry{{Prefix: "203.0.113.0/24", Peers: []string{"192.0.2.1"}}}
		}
		return st
	}
	store := authzStore(t, cfgText)
	doReq := func(base, method, path, body string) int {
		t.Helper()
		var rdr *bytes.Reader
		if body != "" {
			rdr = bytes.NewReader([]byte(body))
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, base+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest(%s %s): %v", method, path, err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", method, path, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// 1. read-only (PermView): allowed on GET /state/bmp & /state/forwarding,
	//    denied 403 on POST /forwarding/explain (PermControl) and PUT/DELETE admin (PermConfig).
	_, roBase := authzServer(t, Config{
		Addr:            "127.0.0.1:8080",
		Store:           store,
		PeerLookupFn:    fixedPeerUID(authzUIDReadOnly),
		BMPStatusFn:     bmpFn,
		ForwardingMgrFn: func() *forwarding.Manager { return mgr },
	})
	if code := doReq(roBase, http.MethodGet, "/api/v1/state/bmp", ""); code != http.StatusOK {
		t.Fatalf("read-only GET /api/v1/state/bmp = %d, want 200", code)
	}
	if code := doReq(roBase, http.MethodGet, "/api/v1/state/forwarding", ""); code != http.StatusOK {
		t.Fatalf("read-only GET /api/v1/state/forwarding = %d, want 200", code)
	}
	explainBody := `{"interface":"ge-0/0/3.0","src":"10.0.0.1","dst":"203.0.113.5","proto":"tcp","sport":40000,"dport":443}`
	if code := doReq(roBase, http.MethodPost, "/api/v1/forwarding/explain", explainBody); code != http.StatusForbidden {
		t.Fatalf("read-only POST /api/v1/forwarding/explain = %d, want 403", code)
	}
	if code := doReq(roBase, http.MethodPut, "/api/v1/forwarding/groups/wan/members/isp-a/admin", `{"admin":"drain"}`); code != http.StatusForbidden {
		t.Fatalf("read-only PUT admin = %d, want 403", code)
	}
	if code := doReq(roBase, http.MethodDelete, "/api/v1/forwarding/groups/wan/members/isp-a/admin", ""); code != http.StatusForbidden {
		t.Fatalf("read-only DELETE admin = %d, want 403", code)
	}

	// 2. restricted-view (PermView + PermControl + deny-commands on provenance & 203.0.113.99):
	_, opBase := authzServer(t, Config{
		Addr:            "127.0.0.1:8080",
		Store:           store,
		PeerLookupFn:    fixedPeerUID(authzUIDStranger),
		BMPStatusFn:     bmpFn,
		ForwardingMgrFn: func() *forwarding.Manager { return mgr },
	})
	if code := doReq(opBase, http.MethodGet, "/api/v1/state/bmp", ""); code != http.StatusOK {
		t.Fatalf("restricted GET /api/v1/state/bmp = %d, want 200", code)
	}
	if code := doReq(opBase, http.MethodGet, "/api/v1/state/bmp?provenance=true", ""); code != http.StatusForbidden {
		t.Fatalf("restricted GET /api/v1/state/bmp?provenance=true = %d, want 403 (deny-commands)", code)
	}
	if code := doReq(opBase, http.MethodPost, "/api/v1/forwarding/explain", explainBody); code != http.StatusOK {
		t.Fatalf("restricted POST /api/v1/forwarding/explain (allowed dst) = %d, want 200", code)
	}
	deniedExplainBody := `{"interface":"ge-0/0/3.0","src":"10.0.0.1","dst":"203.0.113.99","proto":"tcp","sport":40000,"dport":443}`
	if code := doReq(opBase, http.MethodPost, "/api/v1/forwarding/explain", deniedExplainBody); code != http.StatusForbidden {
		t.Fatalf("restricted POST /api/v1/forwarding/explain (denied dst) = %d, want 403 (deny-commands)", code)
	}
	if code := doReq(opBase, http.MethodPut, "/api/v1/forwarding/groups/wan/members/isp-a/admin", `{"admin":"drain"}`); code != http.StatusForbidden {
		t.Fatalf("restricted PUT admin = %d, want 403", code)
	}

	// 3. super-user: allowed on all 5 routes.
	_, suBase := authzServer(t, Config{
		Addr:            "127.0.0.1:8080",
		Store:           store,
		PeerLookupFn:    fixedPeerUID(authzUIDSuperuser),
		BMPStatusFn:     bmpFn,
		ForwardingMgrFn: func() *forwarding.Manager { return mgr },
	})
	if code := doReq(suBase, http.MethodPut, "/api/v1/forwarding/groups/wan/members/isp-a/admin", `{"admin":"drain"}`); code != http.StatusOK {
		t.Fatalf("super-user PUT admin = %d, want 200", code)
	}
	if code := doReq(suBase, http.MethodDelete, "/api/v1/forwarding/groups/wan/members/isp-a/admin", ""); code != http.StatusOK {
		t.Fatalf("super-user DELETE admin = %d, want 200", code)
	}
}
