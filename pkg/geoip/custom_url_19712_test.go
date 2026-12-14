package geoip

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestRefreshNowCustomWithoutURLRecordsError_19712 pins #19712 defense-in-depth:
// if a leniently-loaded custom auto-update config omits both URL and ASNURL,
// RefreshNow must record an error instead of advertising "up-to-date".
func TestRefreshNowCustomWithoutURLRecordsError_19712(t *testing.T) {
	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)

	_ = mgr.ApplyConfig(ManagerConfig{
		StateDir:   t.TempDir(),
		AutoUpdate: true,
		Provider:   ProviderCustom,
		Interval:   time.Hour,
	})
	err := mgr.RefreshNow(context.Background())
	if err == nil || !strings.Contains(err.Error(), "requires at least one of url or asn-url") {
		t.Fatalf("RefreshNow error = %v, want missing custom URL error", err)
	}
	st := mgr.Status()
	if st.LastRefreshStatus != "error" || st.LastError == "" {
		t.Fatalf("status = %q err=%q, want error status (never up-to-date)", st.LastRefreshStatus, st.LastError)
	}
}
