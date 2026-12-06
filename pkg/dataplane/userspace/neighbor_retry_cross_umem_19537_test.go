package userspace

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBindingStatusNeighborRetryCrossUMEMCopiesJSON19537(t *testing.T) {
	const raw = `{"slot":1,"copy_tx_packets":12,"neighbor_retry_cross_umem_copies":5}`
	var decoded BindingStatus
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("unmarshal BindingStatus: %v", err)
	}
	if decoded.CopyTXPackets != 12 {
		t.Fatalf("CopyTXPackets = %d, want 12", decoded.CopyTXPackets)
	}
	if decoded.NeighborRetryCrossUMEMCopies != 5 {
		t.Fatalf("NeighborRetryCrossUMEMCopies = %d, want 5", decoded.NeighborRetryCrossUMEMCopies)
	}

	encoded, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("marshal BindingStatus: %v", err)
	}
	if !strings.Contains(string(encoded), `"neighbor_retry_cross_umem_copies":5`) {
		t.Fatalf("marshaled JSON missing neighbor_retry_cross_umem_copies: %s", encoded)
	}

	// Older helper omitting the additive key must decode cleanly to 0, and
	// zero values are omitted by omitempty on marshal.
	var legacy BindingStatus
	if err := json.Unmarshal([]byte(`{"slot":2,"copy_tx_packets":3}`), &legacy); err != nil {
		t.Fatalf("unmarshal legacy BindingStatus: %v", err)
	}
	if legacy.NeighborRetryCrossUMEMCopies != 0 {
		t.Fatalf("legacy NeighborRetryCrossUMEMCopies = %d, want 0", legacy.NeighborRetryCrossUMEMCopies)
	}
	legacyJSON, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy BindingStatus: %v", err)
	}
	if strings.Contains(string(legacyJSON), "neighbor_retry_cross_umem_copies") {
		t.Fatalf("zero NeighborRetryCrossUMEMCopies should be omitted: %s", legacyJSON)
	}
}
