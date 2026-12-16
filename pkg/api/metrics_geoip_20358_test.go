package api

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/geoip"
)

func minimalCountryMMDBForMetricsTest(t *testing.T) string {
	t.Helper()
	mmStr := func(s string) []byte {
		if len(s) >= 29 {
			return append([]byte{2<<5 | 29, byte(len(s) - 29)}, s...)
		}
		return append([]byte{2<<5 | byte(len(s))}, s...)
	}
	mmU16 := func(v uint16) []byte { return []byte{5<<5 | 2, byte(v >> 8), byte(v)} }
	mmU32 := func(v uint32) []byte { return []byte{6<<5 | 4, byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }
	mmU64 := func(v uint64) []byte { return binary.BigEndian.AppendUint64([]byte{8, 2}, v) }
	mmMap := func(kv ...[]byte) []byte {
		b := []byte{7<<5 | byte(len(kv)/2)}
		for _, x := range kv {
			b = append(b, x...)
		}
		return b
	}
	mmArr := func(items ...[]byte) []byte {
		b := []byte{byte(len(items)), 4}
		for _, x := range items {
			b = append(b, x...)
		}
		return b
	}
	// 1-node IPv4 tree: 0.0.0.0/1 empty (1), 128.0.0.0/1 -> data offset 0 (1+16).
	const nc uint32 = 1
	var out bytes.Buffer
	l := nc
	r := nc + 16
	out.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l), byte(r >> 16), byte(r >> 8), byte(r)})
	out.Write(make([]byte, 16))
	out.Write(mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr("US"))))
	out.WriteString("\xab\xcd\xefMaxMind.com")
	out.Write(mmMap(
		mmStr("binary_format_major_version"), mmU16(2),
		mmStr("binary_format_minor_version"), mmU16(0),
		mmStr("build_epoch"), mmU64(1700000000),
		mmStr("database_type"), mmStr("DBIP-Country-Lite"),
		mmStr("description"), mmMap(mmStr("en"), mmStr("test")),
		mmStr("ip_version"), mmU16(4),
		mmStr("languages"), mmArr(mmStr("en")),
		mmStr("node_count"), mmU32(nc),
		mmStr("record_size"), mmU16(24),
	))
	p := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(p, out.Bytes(), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return p
}

// TestGeoIPMetricsRefreshHealthOmittedWhenUnconfiguredOrRemoved_20358 pins #20358:
//  1. A never-configured firewall must not emit xpf_geoip_last_refresh_success=0
//     or xpf_geoip_last_refresh_timestamp_seconds.
//  2. Configuring and loading a DB emits xpf_geoip_last_refresh_success=1; then
//     removing GeoIP sets Configured=false and stops emitting both refresh-health
//     series.
//  3. Re-enabling GeoIP with an empty StateDir clears stale prior removal status
//     and keeps both refresh-health series omitted until a new refresh completes.
//  4. If empty-snapshot push fails during removal, Generation stays ahead of
//     AcknowledgedGeneration while unconfigured refresh-success does not report 1.
func TestGeoIPMetricsRefreshHealthOmittedWhenUnconfiguredOrRemoved_20358(t *testing.T) {
	mgr := geoip.NewManager(nil)
	t.Cleanup(mgr.Close)

	srv := NewServer(Config{
		Addr:          "127.0.0.1:0",
		GeoIPStatusFn: mgr.Status,
	})

	// 1. Never configured: refresh-health series must be absent.
	vals, _ := scrapeGeoIPMap(t, srv)
	if _, ok := vals["xpf_geoip_last_refresh_success"]; ok {
		t.Fatalf("never-configured manager emitted xpf_geoip_last_refresh_success=%v, want absent", vals["xpf_geoip_last_refresh_success"])
	}
	if _, ok := vals["xpf_geoip_last_refresh_timestamp_seconds"]; ok {
		t.Fatalf("never-configured manager emitted xpf_geoip_last_refresh_timestamp_seconds=%v, want absent", vals["xpf_geoip_last_refresh_timestamp_seconds"])
	}

	// 2. Configured and loaded -> emits last_refresh_success=1 and non-zero timestamp.
	dbPath := minimalCountryMMDBForMetricsTest(t)
	if err := mgr.ApplyConfig(geoip.ManagerConfig{CountryDBPath: dbPath}); err != nil {
		t.Fatalf("ApplyConfig(load): %v", err)
	}
	vals, _ = scrapeGeoIPMap(t, srv)
	if v, ok := vals["xpf_geoip_last_refresh_success"]; !ok || v != 1 {
		t.Fatalf("configured loaded xpf_geoip_last_refresh_success = (%v, %v), want (1, true)", v, ok)
	}
	if v, ok := vals["xpf_geoip_last_refresh_timestamp_seconds"]; !ok || v <= 0 {
		t.Fatalf("configured loaded xpf_geoip_last_refresh_timestamp_seconds = (%v, %v), want (>0, true)", v, ok)
	}

	// 3. Removed cleanly -> Configured=false and both refresh-health series are omitted.
	if err := mgr.ApplyConfig(geoip.ManagerConfig{}); err != nil {
		t.Fatalf("ApplyConfig(clear): %v", err)
	}
	st := mgr.Status()
	if st.Configured {
		t.Fatalf("status after GeoIP removal still reports Configured=true: %+v", st)
	}
	vals, _ = scrapeGeoIPMap(t, srv)
	if _, ok := vals["xpf_geoip_last_refresh_success"]; ok {
		t.Fatalf("removed GeoIP emitted xpf_geoip_last_refresh_success=%v, want absent", vals["xpf_geoip_last_refresh_success"])
	}
	if _, ok := vals["xpf_geoip_last_refresh_timestamp_seconds"]; ok {
		t.Fatalf("removed GeoIP emitted xpf_geoip_last_refresh_timestamp_seconds=%v, want absent", vals["xpf_geoip_last_refresh_timestamp_seconds"])
	}

	// 3b. Remove -> re-enable with empty StateDir (no DB downloaded yet): stale
	//     "ok" status from prior removal must be cleared and refresh-health
	//     series must stay omitted until a new load/refresh completes.
	if err := mgr.ApplyConfig(geoip.ManagerConfig{
		StateDir:   t.TempDir(),
		AutoUpdate: true,
		Provider:   geoip.ProviderCustom,
		URL:        "https://geoip.example.com/country.mmdb",
	}); err != nil {
		t.Fatalf("ApplyConfig(re-enable empty StateDir): %v", err)
	}
	stRe := mgr.Status()
	if !stRe.Configured || stRe.LastRefreshStatus != "" || stRe.LastError != "" || !stRe.LastRefresh.IsZero() {
		t.Fatalf("re-enabled empty GeoIP leaked stale status from prior removal: %+v", stRe)
	}
	vals, _ = scrapeGeoIPMap(t, srv)
	if v, ok := vals["xpf_geoip_last_refresh_success"]; ok {
		t.Fatalf("re-enabled GeoIP before first refresh emitted xpf_geoip_last_refresh_success=%v, want omitted", v)
	}
	if v, ok := vals["xpf_geoip_last_refresh_timestamp_seconds"]; ok {
		t.Fatalf("re-enabled GeoIP before first refresh emitted xpf_geoip_last_refresh_timestamp_seconds=%v, want omitted", v)
	}

	// 4. Failed empty-snapshot push on removal surfaces generation lag without emitting success=1.
	failClear := false
	mgr.SetOnUpdateChecked(func(_ *geoip.TableSnapshot) error {
		if failClear {
			return errors.New("helper unavailable during removal")
		}
		return nil
	})
	if err := mgr.ApplyConfig(geoip.ManagerConfig{CountryDBPath: dbPath}); err != nil {
		t.Fatalf("ApplyConfig(reload): %v", err)
	}
	failClear = true
	if err := mgr.ApplyConfig(geoip.ManagerConfig{}); err == nil {
		t.Fatal("expected clear ApplyConfig to return helper push failure")
	}
	vals, _ = scrapeGeoIPMap(t, srv)
	if vals["xpf_geoip_generation"] <= vals["xpf_geoip_dataplane_acknowledged_generation"] {
		t.Fatalf("expected generation > acknowledged on failed empty-snapshot push: %+v", vals)
	}
	if _, ok := vals["xpf_geoip_last_refresh_success"]; ok {
		t.Fatalf("unconfigured failed removal emitted xpf_geoip_last_refresh_success=%v, want absent", vals["xpf_geoip_last_refresh_success"])
	}
}
