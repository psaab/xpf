package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/psaab/xpf/pkg/flowexport"
)

// TestFlowExportersHandlerEmitsEmptyArrayWhenUnconfigured20194 pins the #20194
// review fold: unconfigured flow exporters must serialize as {"collectors":[]}
// (never {"collectors":null}) so clients and the Web UI distinguish healthy
// unconfigured state from a failed API read.
func TestFlowExportersHandlerEmitsEmptyArrayWhenUnconfigured20194(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   func() []flowexport.ExporterCollectorHealth
	}{
		{name: "nil_callback", fn: nil},
		{name: "nil_slice_return", fn: func() []flowexport.ExporterCollectorHealth { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &Server{flowCollectorHealthFn: tc.fn}
			rr := httptest.NewRecorder()
			srv.flowExportersHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/services/flow-exporters", nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
			}
			var env struct {
				Success bool `json:"success"`
				Data    struct {
					Collectors json.RawMessage `json:"collectors"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
				t.Fatalf("unmarshal: %v; body=%s", err, rr.Body.String())
			}
			if !env.Success || string(env.Data.Collectors) != "[]" {
				t.Fatalf("collectors JSON = %s (success=%v), want []", string(env.Data.Collectors), env.Success)
			}
		})
	}
}
