package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type l2StatsTestCollector19575 struct {
	c      *xpfCollector
	status *dpuserspace.ProcessStatus
}

func (l l2StatsTestCollector19575) Describe(ch chan<- *prometheus.Desc) {
	c := make(chan prometheus.Metric, 64)
	l.c.collectUserspaceL2Stats(c, l.status)
	close(c)
	seen := map[*prometheus.Desc]bool{}
	for m := range c {
		d := m.Desc()
		if !seen[d] {
			seen[d] = true
			ch <- d
		}
	}
}

func (l l2StatsTestCollector19575) Collect(ch chan<- prometheus.Metric) {
	l.c.collectUserspaceL2Stats(ch, l.status)
}

func TestBridgeDomainsStateEndpointAndMetrics19575(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"bridge-domains bd100 vlan-id 100",
		"bridge-domains bd100 routing-interface irb.100",
		"bridge-domains bd100 bvi-mac 02:bf:bd:00:01:00",
		"bridge-domains bd100 bridge-options mac-table-size 2048",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	s := NewServer(Config{Store: store})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/state/bridge-domains", nil)
	rr := httptest.NewRecorder()
	s.bridgeDomainsHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/state/bridge-domains status = %d, body = %s", rr.Code, rr.Body.String())
	}
	var env struct {
		Success bool                       `json:"success"`
		Data    BridgeDomainsStateResponse `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !env.Success || len(env.Data.BridgeDomains) != 1 || env.Data.BridgeDomains[0].Name != "bd100" {
		t.Fatalf("unexpected response payload: %+v", env)
	}

	// Reject malformed multi-token filter with 400.
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/state/bridge-domains?name=bd100%20extra", nil)
	badRR := httptest.NewRecorder()
	s.bridgeDomainsHandler(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for multi-token filter, got %d", badRR.Code)
	}

	// Verify Prometheus L2 collector descriptors & sample emission through PedanticRegistry.
	c := newCollector(s)
	status := &dpuserspace.ProcessStatus{
		L2Stats: &dpuserspace.L2StatsStatus{
			KnownUnicast:      42,
			Flooded:           7,
			FloodCopies:       14,
			Learned:           5,
			Moved:             1,
			Aged:              2,
			ACLDropped:        3,
			BviPunt:           9,
			BviInject:         8,
			BviArpReplied:     4,
			MACEntries:        5,
			BridgeDomainCount: 1,
		},
	}
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(l2StatsTestCollector19575{c: c, status: status}); err != nil {
		t.Fatalf("PedanticRegistry.Register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("PedanticRegistry.Gather: %v", err)
	}
	var totalSamples int
	for _, mf := range mfs {
		totalSamples += len(mf.GetMetric())
	}
	if totalSamples != 21 {
		t.Fatalf("PedanticRegistry gathered %d metric samples, want 21 (11 scalar + 10 drop reasons)", totalSamples)
	}
}

func TestBridgeDomainsRESTAuthZ19575(t *testing.T) {
	cfg := &config.Config{}
	cfg.System.Login = &config.LoginConfig{
		Classes: []*config.LoginClass{
			{
				Name:              "no-mac",
				DenyCommands:      `^show bridge mac-table`,
				DenyLeavesPresent: []string{"deny-commands"},
			},
			{
				Name:              "deny-bd-secret",
				DenyCommands:      `^show bridge domain secret$`,
				DenyLeavesPresent: []string{"deny-commands"},
			},
		},
	}
	s := NewServer(Config{})

	// Denying show bridge mac-table must veto GET /api/v1/state/bridge-domains (which embeds mac_table).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/state/bridge-domains", nil)
	if err := s.authorizeRESTCommand(req, cfg, authz.Principal{Class: "no-mac"}); err == nil {
		t.Fatal("expected deny-commands ^show bridge mac-table to veto GET /api/v1/state/bridge-domains")
	}

	// Trimmed name parameter must not bypass deny-commands ^show bridge domain secret$.
	reqTrim := httptest.NewRequest(http.MethodGet, "/api/v1/state/bridge-domains?name=%20secret%20", nil)
	if err := s.authorizeRESTCommand(reqTrim, cfg, authz.Principal{Class: "deny-bd-secret"}); err == nil {
		t.Fatal("expected whitespace-padded ?name= secret to still be denied")
	}

	// Unrelated bridge domain is allowed under deny-bd-secret.
	reqOther := httptest.NewRequest(http.MethodGet, "/api/v1/state/bridge-domains?name=bd100", nil)
	if err := s.authorizeRESTCommand(reqOther, cfg, authz.Principal{Class: "deny-bd-secret"}); err != nil {
		t.Fatalf("expected bd100 to be allowed under deny-bd-secret, got: %v", err)
	}

	// Multi-token name must fail closed.
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/state/bridge-domains?name=bd100%20extra", nil)
	if err := s.authorizeRESTCommand(reqBad, cfg, authz.Principal{Class: "deny-bd-secret"}); err == nil {
		t.Fatal("expected multi-token ?name to fail closed under restricted class")
	}
}
