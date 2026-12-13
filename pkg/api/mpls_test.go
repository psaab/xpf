package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestStateMPLSHandler19577(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("enter configure: %v", err)
	}
	if _, err := store.LoadSet(strings.Join([]string{
		"set interfaces ge-0/0/0 unit 0 family mpls",
		"set routing-instances cust-a instance-type virtual-router",
		"set mpls label-route 100 swap 200",
		"set mpls label-route 100 next-hop 10.0.0.2",
		"set mpls label-route 500 vrf cust-a",
		"set mpls label-route 500 payload ipv4",
	}, "\n")); err != nil {
		t.Fatalf("load set: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	dp := &descriptorCoverageDP{
		Manager: dataplane.New(),
		status: dpuserspace.ProcessStatus{
			MPLS: &dpuserspace.MplsStatusSnapshot{
				Enabled:           true,
				Interfaces:        []string{"ge-0/0/0.0"},
				SwitchedPackets:   42,
				SwitchedBytes:     5376,
				ImposedPackets:    12,
				ImposedBytes:      1536,
				DisposedV4Packets: 7,
				DisposedV6Packets: 3,
				DisposedBytes:     1280,
				TTLExpiredDrops:   2,
				Labels: []dpuserspace.MplsLabelCounterStatus{
					{
						InLabel:   100,
						Action:    "swap",
						OutLabels: []uint32{200},
						NextHops:  []string{"10.0.0.2"},
						Source:    "static",
						Packets:   42,
						Bytes:     5376,
					},
				},
			},
		},
	}

	s := &Server{store: store, dp: dp}
	rec := httptest.NewRecorder()
	s.stateMPLSHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state/mpls", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var envelope struct {
		Success bool              `json:"success"`
		Data    MPLSStateResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !envelope.Success || !envelope.Data.Enabled {
		t.Fatalf("expected enabled MPLS response, got %+v", envelope)
	}
	if envelope.Data.SwitchedPackets != 42 || envelope.Data.DisposedV4Packets != 7 || envelope.Data.Drops.TTLExpired != 2 {
		t.Fatalf("unexpected MPLS counters: %+v", envelope.Data)
	}
	if len(envelope.Data.Labels) != 2 {
		t.Fatalf("expected 2 merged labels (100 live + 500 config), got %+v", envelope.Data.Labels)
	}

	// Ensure unconfigured MPLS returns enabled=false.
	emptyResp := gatherMPLSState(&config.Config{}, nil)
	if emptyResp.Enabled || len(emptyResp.Labels) != 0 {
		t.Fatalf("expected disabled empty state, got %+v", emptyResp)
	}
}

func TestStateMPLSRestrictedClassEnforcesAllThreeCommands19577(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("enter configure: %v", err)
	}
	if _, err := store.LoadSet(strings.Join([]string{
		`set system login class no-lsp permissions view`,
		`set system login class no-lsp deny-commands "^show mpls lsp$"`,
		`set system login class no-iface permissions view`,
		`set system login class no-iface deny-commands "^show mpls interface$"`,
		`set system login class allow-all-mpls permissions view`,
		`set system login class allow-all-mpls allow-commands "^show mpls (label-table|lsp|interface)$"`,
	}, "\n")); err != nil {
		t.Fatalf("load set: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	cfg := store.ActiveConfig()
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/state/mpls", nil)
	if err := s.authorizeRESTCommand(req, cfg, authz.Principal{Class: "no-lsp"}); err == nil {
		t.Fatalf("expected class denying 'show mpls lsp' to be denied on GET /api/v1/state/mpls")
	}
	if err := s.authorizeRESTCommand(req, cfg, authz.Principal{Class: "no-iface"}); err == nil {
		t.Fatalf("expected class denying 'show mpls interface' to be denied on GET /api/v1/state/mpls")
	}
	if err := s.authorizeRESTCommand(req, cfg, authz.Principal{Class: "allow-all-mpls"}); err != nil {
		t.Fatalf("expected class allowing all 3 show mpls commands to pass, got: %v", err)
	}
}

func TestMPLSMetricsPerLabelCardinalityCap19577(t *testing.T) {
	labels := make([]dpuserspace.MplsLabelCounterStatus, 400)
	for i := range labels {
		labels[i] = dpuserspace.MplsLabelCounterStatus{
			InLabel: uint32(100 + i),
			Action:  "swap",
			Packets: uint64(i + 1),
			Bytes:   uint64((i + 1) * 100),
		}
	}
	col := &xpfCollector{}
	col.initUserspaceMPLSDescriptors()
	ch := make(chan prometheus.Metric, 1024)
	col.emitUserspaceMPLS(ch, dpuserspace.ProcessStatus{
		MPLS: &dpuserspace.MplsStatusSnapshot{
			Enabled: true,
			Labels:  labels,
		},
	})
	close(ch)
	perLabelCount := 0
	for m := range ch {
		if strings.Contains(m.Desc().String(), "xpf_mpls_label_packets_total") {
			perLabelCount++
		}
	}
	if perLabelCount != maxExportedMPLSLabelSeries {
		t.Fatalf("per-label packet series = %d, want capped %d", perLabelCount, maxExportedMPLSLabelSeries)
	}
}
