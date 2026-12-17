package api

import (
	"encoding/json"
	"testing"
)

func TestRateSampleAliasPreservesJSONWireFormat20791(t *testing.T) {
	in := RateSample{
		Time:                      1_730_000_060,
		RxBps:                     1234.5,
		TxBps:                     6789.0,
		RxPps:                     12.5,
		TxPps:                     34.5,
		DropPps:                   1.5,
		ActiveSessions:            42,
		ActiveSessionsUnavailable: true,
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("json.Marshal(RateSample): %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("json.Unmarshal map: %v", err)
	}
	for _, key := range []string{"t", "rx_bps", "tx_bps", "rx_pps", "tx_pps", "drop_pps", "active_sessions", "active_sessions_unavailable"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("marshaled RateSample missing expected JSON key %q: %s", key, raw)
		}
	}

	var roundTrip RateSample
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("json.Unmarshal(RateSample): %v", err)
	}
	if roundTrip != in {
		t.Fatalf("RateSample JSON round-trip = %+v, want %+v", roundTrip, in)
	}

	// Verify omitempty on active_sessions and active_sessions_unavailable when zero.
	zeroMeta := RateSample{Time: 100}
	rawZero, err := json.Marshal(zeroMeta)
	if err != nil {
		t.Fatalf("json.Marshal(zeroMeta): %v", err)
	}
	var zm map[string]any
	if err := json.Unmarshal(rawZero, &zm); err != nil {
		t.Fatalf("json.Unmarshal zeroMeta: %v", err)
	}
	if _, ok := zm["active_sessions"]; ok {
		t.Fatalf("expected active_sessions omitted when zero: %s", rawZero)
	}
	if _, ok := zm["active_sessions_unavailable"]; ok {
		t.Fatalf("expected active_sessions_unavailable omitted when false: %s", rawZero)
	}
}
