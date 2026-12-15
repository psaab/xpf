package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/flowexport"
)

// TestFlowExportMetricsSkipBuildFailedEntries19931 pins #19931 on the API and
// Prometheus surfaces: passive REST /services/flow-exporters surfaces
// BuildFailed entries so failed-only configs are not reported empty, while
// Prometheus xpf_flow_export_collector_* skips BuildFailed entries (build state
// is emitted by xpf_flowexport_build_failed from #9166).
func TestFlowExportMetricsSkipBuildFailedEntries19931(t *testing.T) {
	s := &Server{
		flowCollectorHealthFn: func() []flowexport.ExporterCollectorHealth {
			return []flowexport.ExporterCollectorHealth{
				{
					Protocol: "ipfix",
					Instance: "s1",
					Template: "t-ok",
					Family:   "inet",
					CollectorHealth: flowexport.CollectorHealth{
						Address:       "10.0.0.1:4739",
						WriteAttempts: 5,
						Healthy:       true,
					},
				},
				{
					Protocol:    "ipfix",
					Instance:    "s1",
					Template:    "t-fail",
					Family:      "inet6",
					BuildFailed: true,
					CollectorHealth: flowexport.CollectorHealth{
						Address:   "10.0.0.1:4739",
						Healthy:   false,
						LastError: "dial collector 10.0.0.1:4739: bind failed",
					},
				},
			}
		},
	}

	// Prometheus must emit only the live collector (1 series per collector metric).
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(newCollector(s))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("pedantic Gather() failed: %v", err)
	}
	foundLive := false
	for _, mf := range mfs {
		if mf.GetName() != "xpf_flow_export_collector_healthy" {
			continue
		}
		if got := len(mf.GetMetric()); got != 1 {
			t.Fatalf("xpf_flow_export_collector_healthy series = %d, want 1 (BuildFailed must be skipped)", got)
		}
		foundLive = true
	}
	if !foundLive {
		t.Fatal("missing xpf_flow_export_collector_healthy series for live collector")
	}

	// REST flowExportersHandler surfaces both live and build_failed entries.
	rec := httptest.NewRecorder()
	s.flowExportersHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/services/flow-exporters", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("flowExportersHandler status = %d, want 200", rec.Code)
	}
	var resp struct {
		Data struct {
			Collectors []flowexport.ExporterCollectorHealth `json:"collectors"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Data.Collectors) != 2 || !resp.Data.Collectors[1].BuildFailed {
		t.Fatalf("REST collectors = %+v, want 2 entries with second BuildFailed=true", resp.Data.Collectors)
	}
}
