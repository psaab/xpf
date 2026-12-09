package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/psaab/xpf/pkg/dataplane"
)

type defaultQuotaPromDP19317 struct {
	*dataplane.Manager
	counters map[uint32]uint64
}

func (d *defaultQuotaPromDP19317) IsLoaded() bool { return true }

func (d *defaultQuotaPromDP19317) ReadGlobalCounter(idx uint32) (uint64, error) {
	return d.counters[idx], nil
}

// #19317: REST GET /api/v1/security/screen must surface the effective 4096
// default source session limit on unscreened configs and 0-threshold profiles.
func TestRESTScreenHandlerSurfacesDefaultSourceSessionQuota19317(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
security {
    zones {
        security-zone trust;
        security-zone untrust {
            screen base;
        }
    }
    screen {
        ids-option base {
            tcp { land; }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	s := &Server{store: store}
	rr := httptest.NewRecorder()
	s.screenHandler(rr, httptest.NewRequest("GET", "/api/v1/security/screen", nil))
	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Success bool         `json:"success"`
		Data    []ScreenInfo `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var base *ScreenInfo
	for i := range resp.Data {
		if resp.Data[i].Name == "base" {
			base = &resp.Data[i]
			break
		}
	}
	if base == nil {
		t.Fatalf("base profile missing: %+v", resp.Data)
	}
	if got := base.Thresholds["limit-session-source"]; got != 4096 {
		t.Fatalf("base.Thresholds[limit-session-source] = %d, want 4096", got)
	}
	foundSynthetic := false
	for _, si := range resp.Data {
		if si.Name == "(default-source-session-quota)" && si.Thresholds["limit-session-source"] == 4096 {
			foundSynthetic = true
		}
	}
	if !foundSynthetic {
		t.Fatalf("REST screen inventory must surface (default-source-session-quota)=4096; got %+v", resp.Data)
	}

	// Global unlimited disables default quota on REST screen inventory.
	if err := store.LoadOverride(`
security {
    flow {
        default-source-session-limit unlimited;
    }
    zones {
        security-zone trust;
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	rr2 := httptest.NewRecorder()
	s.screenHandler(rr2, httptest.NewRequest("GET", "/api/v1/security/screen", nil))
	if rr2.Code != 200 {
		t.Fatalf("status = %d, want 200", rr2.Code)
	}
	var resp2 struct {
		Success bool         `json:"success"`
		Data    []ScreenInfo `json:"data"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp2.Data) != 0 {
		t.Fatalf("REST screen inventory under global unlimited on unscreened config = %+v, want empty", resp2.Data)
	}

	// Global numeric override 16384 surfaces on REST screen inventory for both
	// 0-threshold profiles and the synthetic default row.
	if err := store.LoadOverride(`
security {
    flow {
        default-source-session-limit 16384;
    }
    zones {
        security-zone trust;
        security-zone untrust { screen base; }
    }
    screen {
        ids-option base { tcp { land; } }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride(16384): %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit(16384): %v", err)
	}
	rr3 := httptest.NewRecorder()
	s.screenHandler(rr3, httptest.NewRequest("GET", "/api/v1/security/screen", nil))
	if rr3.Code != 200 {
		t.Fatalf("status = %d, want 200", rr3.Code)
	}
	var resp3 struct {
		Success bool         `json:"success"`
		Data    []ScreenInfo `json:"data"`
	}
	if err := json.Unmarshal(rr3.Body.Bytes(), &resp3); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	seenBase, seenSynth := false, false
	for _, si := range resp3.Data {
		if si.Name == "base" && si.Thresholds["limit-session-source"] == 16384 {
			seenBase = true
		}
		if si.Name == "(default-source-session-quota)" && si.Thresholds["limit-session-source"] == 16384 {
			seenSynth = true
		}
	}
	if !seenBase || !seenSynth {
		t.Fatalf("REST global override 16384 missing (base=%v, synthetic=%v): %+v", seenBase, seenSynth, resp3.Data)
	}
}

// #19317: Prometheus exports default-session-limit-src from userspace-only
// GlobalCtrScreenDefaultSessionLimit (48) distinctly from session-limit (31).
func TestPrometheusDefaultSessionLimitReasonMetric19317(t *testing.T) {
	dp := &defaultQuotaPromDP19317{
		Manager: dataplane.New(),
		counters: map[uint32]uint64{
			dataplane.GlobalCtrScreenDrops:               17,
			dataplane.GlobalCtrScreenDefaultSessionLimit: 13,
			dataplane.GlobalCtrScreenSessionLimit:        4,
		},
	}
	c := newCollector(&Server{dp: dp})
	ch := make(chan prometheus.Metric, 256)
	go func() {
		c.collectGlobalCounters(ch, dp)
		close(ch)
	}()
	got := map[string]float64{}
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("metric.Write: %v", err)
		}
		for _, lp := range pb.GetLabel() {
			if lp.GetName() == "reason" {
				got[lp.GetValue()] = pb.GetCounter().GetValue()
			}
		}
	}
	if got["default-session-limit-src"] != 13 {
		t.Fatalf("xpf_screen_drops_by_reason_total{reason=default-session-limit-src} = %v, want 13 (all=%v)", got["default-session-limit-src"], got)
	}
	if got["session-limit"] != 4 {
		t.Fatalf("xpf_screen_drops_by_reason_total{reason=session-limit} = %v, want 4", got["session-limit"])
	}
}
