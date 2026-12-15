package api

import (
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/geoip"
)

func scrapeGeoIPMap(t *testing.T, s *Server) (map[string]float64, map[string]string) {
	t.Helper()
	c := newCollector(s)
	ch := make(chan prometheus.Metric, 32)
	c.emitGeoIPMetrics(ch)
	close(ch)

	vals := make(map[string]float64)
	descs := make(map[string]string)
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("Write: %v", err)
		}
		descStr := m.Desc().String()
		name := ""
		if idx := strings.Index(descStr, `fqName: "`); idx >= 0 {
			rest := descStr[idx+len(`fqName: "`):]
			if end := strings.IndexByte(rest, '"'); end >= 0 {
				name = rest[:end]
			}
		}
		descs[name] = descStr
		key := name
		if labels := pb.GetLabel(); len(labels) > 0 {
			parts := make([]string, 0, len(labels))
			for _, lp := range labels {
				parts = append(parts, lp.GetName()+"="+lp.GetValue())
			}
			key += "{" + strings.Join(parts, ",") + "}"
		}
		vals[key] = pb.GetGauge().GetValue()
	}
	return vals, descs
}

// TestGeoIPMetricsDistinguishLocalCompiledFromHelperAcked_19819 pins #19819:
//   - xpf_geoip_records_total help describes locally compiled desired records
//   - xpf_geoip_dataplane_records_total and xpf_geoip_dataplane_acknowledged_generation
//     separately report acknowledged helper state across:
//       1. deferred helper
//       2. failed update with older acknowledged table
//       3. converged acknowledgement
//       4. helper restart invalidation
func TestGeoIPMetricsDistinguishLocalCompiledFromHelperAcked_19819(t *testing.T) {
	var curStatus geoip.Status
	srv := NewServer(Config{
		Addr:          "127.0.0.1:0",
		GeoIPStatusFn: func() geoip.Status { return curStatus },
	})

	// 1. Deferred helper: local compiled has 100 country v4 records (gen 1), helper has 0 (acked 0).
	curStatus = geoip.Status{
		Configured:             true,
		Generation:             1,
		AcknowledgedGeneration: 0,
		NetsCountryV4:          100,
		NetsASNV4:              50,
		LastRefreshStatus:      "ok",
	}
	vals, descs := scrapeGeoIPMap(t, srv)
	if strings.Contains(descs["xpf_geoip_records_total"], "loaded into dataplane multibit tries") {
		t.Fatalf("xpf_geoip_records_total still misdescribes local counts as dataplane-loaded: %s", descs["xpf_geoip_records_total"])
	}
	if !strings.Contains(descs["xpf_geoip_records_total"], "locally compiled") {
		t.Fatalf("xpf_geoip_records_total help must describe locally compiled records: %s", descs["xpf_geoip_records_total"])
	}
	if vals["xpf_geoip_records_total{db=country,family=ipv4}"] != 100 ||
		vals["xpf_geoip_dataplane_records_total{db=country,family=ipv4}"] != 0 ||
		vals["xpf_geoip_generation"] != 1 ||
		vals["xpf_geoip_dataplane_acknowledged_generation"] != 0 {
		t.Fatalf("deferred helper scrape mismatch: %+v", vals)
	}

	// 2. Failed update (gen 2 has 250 local records while helper still serves acked gen 1 with 100).
	curStatus = geoip.Status{
		Configured:             true,
		Generation:             2,
		AcknowledgedGeneration: 1,
		NetsCountryV4:          250,
		NetsASNV4:              120,
		HelperNetsCountryV4:    100,
		HelperNetsASNV4:        50,
		LastRefreshStatus:      "partial",
		LastError:              errors.New("helper rpc failed").Error(),
	}
	vals, _ = scrapeGeoIPMap(t, srv)
	if vals["xpf_geoip_records_total{db=country,family=ipv4}"] != 250 ||
		vals["xpf_geoip_dataplane_records_total{db=country,family=ipv4}"] != 100 ||
		vals["xpf_geoip_generation"] != 2 ||
		vals["xpf_geoip_dataplane_acknowledged_generation"] != 1 {
		t.Fatalf("failed update scrape mismatch: %+v", vals)
	}

	// 3. Gen 2 acknowledged -> local and dataplane counts/generations converge.
	curStatus.AcknowledgedGeneration = 2
	curStatus.HelperNetsCountryV4 = 250
	curStatus.HelperNetsASNV4 = 120
	curStatus.LastRefreshStatus = "ok"
	curStatus.LastError = ""
	vals, _ = scrapeGeoIPMap(t, srv)
	if vals["xpf_geoip_records_total{db=country,family=ipv4}"] != 250 ||
		vals["xpf_geoip_dataplane_records_total{db=country,family=ipv4}"] != 250 ||
		vals["xpf_geoip_dataplane_acknowledged_generation"] != 2 {
		t.Fatalf("converged scrape mismatch: %+v", vals)
	}

	// 4. Helper restart invalidates helper observations while local compiled counts stay intact.
	curStatus.AcknowledgedGeneration = 0
	curStatus.HelperNetsCountryV4 = 0
	curStatus.HelperNetsASNV4 = 0
	vals, _ = scrapeGeoIPMap(t, srv)
	if vals["xpf_geoip_records_total{db=country,family=ipv4}"] != 250 ||
		vals["xpf_geoip_dataplane_records_total{db=country,family=ipv4}"] != 0 ||
		vals["xpf_geoip_dataplane_acknowledged_generation"] != 0 {
		t.Fatalf("post-restart scrape mismatch: %+v", vals)
	}
}
