package userspace

import (
	"encoding/json"
	"testing"
)

// #19149: the helper's synced-promotion install-permit deferral counter
// decodes from its wire key, defaults to zero for an older helper that omits
// it, and re-encodes under the same key. A renamed tag on either side would
// decode silently as zero, hiding promotion deferrals after a takeover, so the
// key is pinned here and in the Rust round trip
// (`process_status_synced_promotion_deferred_permit_roundtrip_19149`).
func TestSyncedPromotionDeferredPermitStatusWire19149(t *testing.T) {
	const payload = `{"synced_promotion_deferred_permit":19149}`
	var status ProcessStatus
	if err := json.Unmarshal([]byte(payload), &status); err != nil {
		t.Fatalf("decode synced-promotion deferral status: %v", err)
	}
	if status.SyncedPromotionDeferredPermit != 19149 {
		t.Fatalf("SyncedPromotionDeferredPermit = %d, want 19149", status.SyncedPromotionDeferredPermit)
	}
	encoded, err := json.Marshal(ProcessStatus{SyncedPromotionDeferredPermit: 7})
	if err != nil {
		t.Fatalf("encode synced-promotion deferral status: %v", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &keys); err != nil {
		t.Fatalf("re-decode encoded status: %v", err)
	}
	if got := string(keys["synced_promotion_deferred_permit"]); got != "7" {
		t.Fatalf("encoded synced_promotion_deferred_permit = %q, want 7", got)
	}
	var older ProcessStatus
	if err := json.Unmarshal([]byte(`{}`), &older); err != nil {
		t.Fatalf("decode older status without the counter: %v", err)
	}
	if older.SyncedPromotionDeferredPermit != 0 {
		t.Fatalf("absent synced-promotion deferral counter did not default to zero: %+v", older)
	}
}
