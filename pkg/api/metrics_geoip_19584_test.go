package api

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/geoip"
)

func TestGeoIPMetrics19584(t *testing.T) {
	build := time.Now().UTC().Add(-2 * time.Hour)
	refresh := time.Now().UTC().Add(-5 * time.Minute)
	s := NewServer(Config{
		Addr: "127.0.0.1:0",
		GeoIPStatusFn: func() geoip.Status {
			return geoip.Status{
				Configured:        true,
				Generation:        2,
				NetsCountryV4:     120,
				NetsCountryV6:     45,
				NetsASNV4:         90,
				NetsASNV6:         30,
				CountryDB:         &geoip.Meta{Build: build},
				ASNDB:             &geoip.Meta{Build: build},
				LastRefresh:       refresh,
				LastRefreshStatus: "ok",
			}
		},
	})
	c := newCollector(s)
	ch := make(chan prometheus.Metric, 16)
	c.emitGeoIPMetrics(ch)
	close(ch)

	seen := map[string]int{}
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("Write: %v", err)
		}
		seen[m.Desc().String()]++
	}
	if len(seen) != 4 {
		t.Fatalf("expected 4 distinct GeoIP metric descriptors, got %d: %v", len(seen), seen)
	}
}
