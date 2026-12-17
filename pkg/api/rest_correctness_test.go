package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/vishvananda/netlink"
)

// TestRESTSessionCursorOmitsTotalWhileOffsetPreservesZero20674 pins #20674:
// cursor pages (full, short nonempty, and empty) omit "total" on the JSON wire
// without scanning the full table, while offset mode continues to serialize
// explicit numeric "total": 0 for an empty table.
func TestRESTSessionCursorOmitsTotalWhileOffsetPreservesZero20674(t *testing.T) {
	rawData := func(t *testing.T, s *Server, url string) map[string]json.RawMessage {
		t.Helper()
		rr := httptest.NewRecorder()
		s.sessionsHandler(rr, httptest.NewRequest(http.MethodGet, url, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d; body=%s", url, rr.Code, rr.Body.String())
		}
		var env struct {
			Success bool                       `json:"success"`
			Data    map[string]json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
			t.Fatalf("GET %s unmarshal: %v", url, err)
		}
		return env.Data
	}

	// Non-empty table: full cursor page (2 rows) and short terminal cursor page (1 row).
	s := &Server{dp: newMultiSessionDP()}
	page1 := rawData(t, s, "/api/v1/security/sessions?page_size=3")
	if _, hasTotal := page1["total"]; hasTotal {
		t.Fatalf("full cursor page serialized unexpected total=%s", string(page1["total"]))
	}
	var tok string
	if err := json.Unmarshal(page1["next_page_token"], &tok); err != nil || tok == "" {
		t.Fatalf("full cursor page missing next_page_token: %v", page1["next_page_token"])
	}
	page2 := rawData(t, s, "/api/v1/security/sessions?page_size=3&page_token="+tok)
	if _, hasTotal := page2["total"]; hasTotal {
		t.Fatalf("short terminal cursor page serialized unexpected total=%s", string(page2["total"]))
	}

	// Empty table: cursor page omits "total"; offset page emits exact "total": 0.
	emptySrv := &Server{dp: newEmptyCursorDP20674()}
	emptyCursor := rawData(t, emptySrv, "/api/v1/security/sessions?page_size=5")
	if _, hasTotal := emptyCursor["total"]; hasTotal {
		t.Fatalf("empty cursor page serialized unexpected total=%s", string(emptyCursor["total"]))
	}
	emptyOffset := rawData(t, emptySrv, "/api/v1/security/sessions?limit=5")
	rawTotal, hasTotal := emptyOffset["total"]
	if !hasTotal || string(rawTotal) != "0" {
		t.Fatalf("empty offset page total = (%q, present=%v), want exact \"0\"", string(rawTotal), hasTotal)
	}
}

type emptyCursorDP20674 struct {
	*dataplane.Manager
}

func newEmptyCursorDP20674() *emptyCursorDP20674 {
	return &emptyCursorDP20674{Manager: dataplane.New()}
}

func (d *emptyCursorDP20674) IsLoaded() bool { return true }
func (d *emptyCursorDP20674) IterateSessions(func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	return nil
}
func (d *emptyCursorDP20674) IterateSessionsV6(func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	return nil
}
func (d *emptyCursorDP20674) IterateSessionsFrom(*dataplane.SessionKey, func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	return nil
}
func (d *emptyCursorDP20674) IterateSessionsV6From(*dataplane.SessionKeyV6, func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	return nil
}

// TestRESTSessionAppIDAndCategoryLocalAndPeer20678 pins #20678:
// REST SessionEntry stamps app_id and application_category on local IPv4/IPv6
// rows using the same resolver as gRPC (#20368) and preserves them across the
// sessionEntryFromPB peer bridge, while keeping older peers' empty fields empty.
func TestRESTSessionAppIDAndCategoryLocalAndPeer20678(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"corp-rpc": {
						Name:      "corp-rpc",
						Category:  "internal-rpc",
						Hostnames: []string{"rpc.corp.example"},
					},
					"corp-default": {
						Name:      "corp-default",
						Hostnames: []string{"misc.corp.example"},
					},
				},
			},
		},
	}

	customByName := make(map[string]config.AssignedAppID)
	appNames := map[config.AssignedAppID]string{
		12:    "ssh",
		60006: "junos:SSH",
	}
	for _, c := range appid.CustomL7Assignments(cfg) {
		customByName[c.Name] = c.AppID
		appNames[c.AppID] = c.Name
	}

	view := sessionView{
		cfg:           cfg,
		appNames:      appNames,
		appCategories: make(map[config.AssignedAppID]string),
		appFallback:   appid.NewFallbackIndex(cfg),
		haActive:      true,
	}

	keyV4 := dataplane.SessionKey{Protocol: 6, SrcPort: ntohs(50000), DstPort: ntohs(22)}
	keyV6 := dataplane.SessionKeyV6{Protocol: 6, SrcPort: ntohs(50000), DstPort: ntohs(443)}

	// L4 app named "ssh" must NOT receive a built-in L7 category.
	l4SSH := sessionEntryV4(keyV4, dataplane.SessionValue{AppID: 12}, 0, view)
	if l4SSH.AppID != 12 || l4SSH.Application != "ssh" || l4SSH.ApplicationCategory != "" {
		t.Fatalf("L4 ssh = {id=%d app=%q cat=%q}, want {12 ssh \"\"}", l4SSH.AppID, l4SSH.Application, l4SSH.ApplicationCategory)
	}

	// Unclassified AppID=0 must have AppID 0 and empty category.
	zeroApp := sessionEntryV4(keyV4, dataplane.SessionValue{AppID: 0}, 0, view)
	if zeroApp.AppID != 0 || zeroApp.ApplicationCategory != "" {
		t.Fatalf("AppID=0 = {id=%d cat=%q}, want {0 \"\"}", zeroApp.AppID, zeroApp.ApplicationCategory)
	}

	// Built-in L7 SSH gets remote-access.
	l7SSH := sessionEntryV4(keyV4, dataplane.SessionValue{AppID: 60006}, 0, view)
	if l7SSH.AppID != 60006 || l7SSH.ApplicationCategory != "remote-access" {
		t.Fatalf("built-in L7 ssh = {id=%d cat=%q}, want {60006 remote-access}", l7SSH.AppID, l7SSH.ApplicationCategory)
	}

	// Custom L7 app over IPv6 preserves custom category and memoizes on view.appCategories.
	rpcID := customByName["corp-rpc"]
	customV6 := sessionEntryV6(keyV6, dataplane.SessionValueV6{AppID: rpcID}, 0, view)
	if customV6.AppID != uint32(rpcID) || customV6.Application != "corp-rpc" || customV6.ApplicationCategory != "internal-rpc" {
		t.Fatalf("custom L7 v6 = {id=%d app=%q cat=%q}, want {%d corp-rpc internal-rpc}",
			customV6.AppID, customV6.Application, customV6.ApplicationCategory, rpcID)
	}
	if got := view.appCategories[rpcID]; got != "internal-rpc" {
		t.Fatalf("view.appCategories[%d] = %q, want internal-rpc", rpcID, got)
	}

	// Peer bridge preserves AppId and ApplicationCategory.
	bridged := sessionEntryFromPB(&pb.SessionEntry{
		Application:         "corp-rpc",
		AppId:               uint32(rpcID),
		ApplicationCategory: "internal-rpc",
	})
	if bridged.AppID != uint32(rpcID) || bridged.Application != "corp-rpc" || bridged.ApplicationCategory != "internal-rpc" {
		t.Fatalf("bridged peer entry = {id=%d app=%q cat=%q}, want {%d corp-rpc internal-rpc}",
			bridged.AppID, bridged.Application, bridged.ApplicationCategory, rpcID)
	}

	// Legacy peer omitting AppId/ApplicationCategory stays zero/empty (never fabricated).
	legacy := sessionEntryFromPB(&pb.SessionEntry{Application: "ssh"})
	if legacy.AppID != 0 || legacy.Application != "ssh" || legacy.ApplicationCategory != "" {
		t.Fatalf("legacy peer entry = {id=%d app=%q cat=%q}, want {0 ssh \"\"}",
			legacy.AppID, legacy.Application, legacy.ApplicationCategory)
	}
}

// TestLBMetricsDistinctSeriesOnTargetPortAndVIPAddressReplacements20710 pins #20710:
// target-port-only and VIP-address-only replacements emit distinct Prometheus
// backend series (including vip_address and target_port labels), while
// weight-only edits preserve the exact label set.
func TestLBMetricsDistinctSeriesOnTargetPortAndVIPAddressReplacements20710(t *testing.T) {
	curStats := &lb.DataplaneStats{
		DNATSessionsActive: 2,
		VIPs: []lb.DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []lb.DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8443, Packets: 100, Bytes: 12000, Connections: 4},
				},
			},
		},
	}
	mgr := lb.New(
		func(lb.Program) error { return nil },
		func() (*lb.DataplaneStats, error) { return curStats, nil },
	)
	setVIP := func(addr string, targetPort int, weight int) {
		t.Helper()
		if err := mgr.SetConfig(&config.LoadBalancerConfig{
			VIPs: map[string]*config.LoadBalancerVIP{
				"web": {
					Name:     "web",
					Address:  addr,
					Protocol: "tcp",
					Port:     443,
					Mode:     "dnat",
					Backends: []*config.LoadBalancerBackend{
						{Address: "10.0.1.11", Weight: weight, HasWeight: true, TargetPort: targetPort},
					},
				},
			},
		}); err != nil {
			t.Fatalf("SetConfig(%s, %d, %d): %v", addr, targetPort, weight, err)
		}
	}

	setVIP("203.0.113.10", 8443, 100)
	scrape := func() string {
		srv := NewServer(Config{Addr: "127.0.0.1:0", LBMgr: mgr})
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		pending := &pendingPeer{done: make(chan struct{}), id: authz.PeerIdentity{OK: true, Local: true, UID: 0}}
		close(pending.done)
		req = req.WithContext(context.WithValue(req.Context(), peerIdentityKey{}, pending))
		rec := httptest.NewRecorder()
		srv.sharedBase.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /metrics status=%d", rec.Code)
		}
		return rec.Body.String()
	}

	b1 := scrape()
	want1 := `xpf_lb_backend_packets_total{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="8443",vip="web",vip_address="203.0.113.10"} 100`
	if !strings.Contains(b1, want1) {
		t.Fatalf("initial scrape missing %q:\n%s", want1, b1)
	}

	// Weight-only edit keeps identical label tuple.
	setVIP("203.0.113.10", 8443, 50)
	bWeight := scrape()
	wantWeight := `xpf_lb_backend_weight{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="8443",vip="web",vip_address="203.0.113.10"} 50`
	if !strings.Contains(bWeight, wantWeight) {
		t.Fatalf("weight-only edit changed series labels, missing %q", wantWeight)
	}

	// Target-port-only replacement (8443 -> 9443) produces a distinct series.
	setVIP("203.0.113.10", 9443, 50)
	curStats = &lb.DataplaneStats{
		DNATSessionsActive: 1,
		VIPs: []lb.DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []lb.DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 9443, Packets: 7, Bytes: 700, Connections: 1},
				},
			},
		},
	}
	bTarget := scrape()
	wantTarget := `xpf_lb_backend_packets_total{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="9443",vip="web",vip_address="203.0.113.10"} 7`
	if !strings.Contains(bTarget, wantTarget) || strings.Contains(bTarget, `target_port="8443"`) {
		t.Fatalf("target-port replacement did not isolate series:\n%s", bTarget)
	}

	// VIP-address-only replacement (203.0.113.10 -> 203.0.113.20) produces a distinct series.
	setVIP("203.0.113.20", 9443, 50)
	curStats = &lb.DataplaneStats{
		DNATSessionsActive: 1,
		VIPs: []lb.DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.20",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []lb.DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 9443, Packets: 3, Bytes: 300, Connections: 1},
				},
			},
		},
	}
	bAddr := scrape()
	wantAddr := `xpf_lb_backend_packets_total{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="9443",vip="web",vip_address="203.0.113.20"} 3`
	if !strings.Contains(bAddr, wantAddr) || strings.Contains(bAddr, `vip_address="203.0.113.10"`) {
		t.Fatalf("VIP-address replacement did not isolate series:\n%s", bAddr)
	}
}

// TestRESTInterfaceDetailCarrierSemantics20764 pins #20764:
// REST interface detail and terse views apply linkstate.Up carrier semantics:
//   - admin-up + OperDown reports Down (never Up from IFF_UP);
//   - admin-up + OperUp reports Up;
//   - admin-up + OperUnknown (virtual device) falls back to Up;
//   - unreadable operstate reports Unknown instead of synthesizing Up from IFF_UP.
func TestRESTInterfaceDetailCarrierSemantics20764(t *testing.T) {
	origIface := apiNetInterfaceByName
	origLink := apiNetlinkLinkByName
	origRead := apiReadOperStateFile
	t.Cleanup(func() {
		apiNetInterfaceByName = origIface
		apiNetlinkLinkByName = origLink
		apiReadOperStateFile = origRead
	})

	apiNetInterfaceByName = func(name string) (*net.Interface, error) {
		return &net.Interface{Index: 10, Name: name, MTU: 1500, Flags: net.FlagUp}, nil
	}
	apiNetlinkLinkByName = func(name string) (netlink.Link, error) {
		switch name {
		case "ge-0-0-0":
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Flags: net.FlagUp, OperState: netlink.OperDown}}, nil
		case "ge-0-0-1", "ge-0-0-5":
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Flags: net.FlagUp, OperState: netlink.OperUp}}, nil
		case "lo0", "ge-0-0-3":
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Flags: net.FlagUp, OperState: netlink.OperUnknown}}, nil
		default:
			return nil, errors.New("netlink unavailable")
		}
	}
	apiReadOperStateFile = func(path string) ([]byte, error) {
		if strings.Contains(path, "ge-0-0-2") || strings.Contains(path, "ge-0-0-4") || strings.Contains(path, "ge-0-0-5") {
			return nil, errors.New("permission denied")
		}
		return []byte("down\n"), nil
	}

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {Name: "ge-0/0/0"},
				"ge-0/0/1": {Name: "ge-0/0/1"},
				"ge-0/0/2": {Name: "ge-0/0/2"},
				"ge-0/0/3": {Name: "ge-0/0/3", RedundantParent: "reth0"},
				"ge-0/0/4": {Name: "ge-0/0/4", RedundantParent: "reth1"},
				"ge-0/0/5": {Name: "ge-0/0/5", RedundantParent: "reth2"},
				"reth0":    {Name: "reth0"},
				"reth1":    {Name: "reth1"},
				"reth2":    {Name: "reth2"},
				"lo0":      {Name: "lo0"},
			},
		},
	}
	s := &Server{}

	rrDetail := httptest.NewRecorder()
	s.writeInterfacesDetail(rrDetail, cfg, "")
	if rrDetail.Code != http.StatusOK {
		t.Fatalf("detail status = %d; body=%s", rrDetail.Code, rrDetail.Body.String())
	}
	var detailEnv struct {
		Data TextResponse `json:"data"`
	}
	if err := json.Unmarshal(rrDetail.Body.Bytes(), &detailEnv); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	for _, want := range []string{
		"Interface: ge-0/0/0, Physical link is Down",
		"Interface: ge-0/0/1, Physical link is Up",
		"Interface: lo0, Physical link is Up",
		"Interface: ge-0/0/2, Physical link is Unknown",
		"Interface: ge-0/0/3, Physical link is Up",
		"Interface: ge-0/0/4, Physical link is Unknown",
		"Interface: ge-0/0/5, Physical link is Up",
	} {
		if !strings.Contains(detailEnv.Data.Output, want) {
			t.Errorf("detail output missing %q:\n%s", want, detailEnv.Data.Output)
		}
	}

	rrTerse := httptest.NewRecorder()
	s.writeInterfacesTerse(rrTerse, cfg, "")
	var terseEnv struct {
		Data TextResponse `json:"data"`
	}
	if err := json.Unmarshal(rrTerse.Body.Bytes(), &terseEnv); err != nil {
		t.Fatalf("unmarshal terse: %v", err)
	}
	for _, want := range []string{
		"ge-0/0/0             up         down",
		"ge-0/0/1             up         up",
		"lo0                  up         up",
		"ge-0/0/2             up         unknown",
		"ge-0/0/3             up         up         aenet --> reth0",
		"reth0                up         up",
		"ge-0/0/4             up         unknown    aenet --> reth1",
		"reth1                up         unknown",
		"ge-0/0/5             up         up         aenet --> reth2",
		"reth2                up         up",
	} {
		if !strings.Contains(terseEnv.Data.Output, want) {
			t.Errorf("terse output missing %q:\n%s", want, terseEnv.Data.Output)
		}
	}
}

// TestConfigShowExport304SkipsBodyRender20778 pins #20778:
// matching If-None-Match on ordinary config show/export formats returns 304
// with zero calls to RenderShowRedacted, while stale/missing validators render
// exactly once with matching ETag and inheritance preserves its error check.
func TestConfigShowExport304SkipsBodyRender20778(t *testing.T) {
	store := authzStore(t, `
system {
    host-name fw-304;
}
`)
	srv := &Server{store: store}

	origRender := renderConfigShowRedacted
	var renders atomic.Int64
	renderConfigShowRedacted = func(tree *config.ConfigTree, path []string, format string) string {
		renders.Add(1)
		return origRender(tree, path, format)
	}
	t.Cleanup(func() { renderConfigShowRedacted = origRender })

	cases := []struct {
		name    string
		url     string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{"show_text", "/api/v1/config/show?target=active&format=text", srv.configShowHandler},
		{"show_set", "/api/v1/config/show?target=active&format=set", srv.configShowHandler},
		{"show_json", "/api/v1/config/show?target=active&format=json", srv.configShowHandler},
		{"show_xml", "/api/v1/config/show?target=active&format=xml", srv.configShowHandler},
		{"export_set", "/api/v1/config/export?format=set", srv.configExportHandler},
		{"export_text", "/api/v1/config/export?format=text", srv.configExportHandler},
		{"export_json", "/api/v1/config/export?format=json", srv.configExportHandler},
		{"export_xml", "/api/v1/config/export?format=xml", srv.configExportHandler},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			renders.Store(0)
			// 1. Unconditional request renders exactly once and returns ETag.
			rec1 := httptest.NewRecorder()
			tc.handler(rec1, httptest.NewRequest(http.MethodGet, tc.url, nil))
			if rec1.Code != http.StatusOK {
				t.Fatalf("unconditional status = %d, want 200", rec1.Code)
			}
			etag := rec1.Header().Get("ETag")
			if etag == "" {
				t.Fatalf("missing ETag header")
			}
			if got := renders.Load(); got != 1 {
				t.Fatalf("unconditional render count = %d, want 1", got)
			}

			// 2. Matching If-None-Match returns 304 with ZERO body renders.
			renders.Store(0)
			req304 := httptest.NewRequest(http.MethodGet, tc.url, nil)
			req304.Header.Set("If-None-Match", etag)
			rec304 := httptest.NewRecorder()
			tc.handler(rec304, req304)
			if rec304.Code != http.StatusNotModified {
				t.Fatalf("matching If-None-Match status = %d, want 304", rec304.Code)
			}
			if got := renders.Load(); got != 0 {
				t.Fatalf("304 hit rendered body %d time(s), want 0", got)
			}

			// 3. Stale If-None-Match renders exactly once and returns 200.
			renders.Store(0)
			reqStale := httptest.NewRequest(http.MethodGet, tc.url, nil)
			reqStale.Header.Set("If-None-Match", `"stale-etag"`)
			recStale := httptest.NewRecorder()
			tc.handler(recStale, reqStale)
			if recStale.Code != http.StatusOK {
				t.Fatalf("stale If-None-Match status = %d, want 200", recStale.Code)
			}
			if got := renders.Load(); got != 1 {
				t.Fatalf("stale validator render count = %d, want 1", got)
			}
		})
	}

	// Verify inheritance path still works and returns 304 on matching ETag.
	_, tree, _, _ := store.ShowConfigSnapshot("active")
	inhETag := configstore.ConfigTreeETagVariant(tree, "show|active|inheritance|")
	reqInh := httptest.NewRequest(http.MethodGet, "/api/v1/config/show?target=active&format=inheritance", nil)
	reqInh.Header.Set("If-None-Match", inhETag)
	recInh := httptest.NewRecorder()
	srv.configShowHandler(recInh, reqInh)
	if recInh.Code != http.StatusNotModified {
		t.Fatalf("inheritance matching If-None-Match status = %d, want 304", recInh.Code)
	}
}
