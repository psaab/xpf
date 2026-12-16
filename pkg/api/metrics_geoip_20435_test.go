package api

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/geoip"
)

// TestGeoIPDBAgeSecondsOmittedWhenDatabaseMissingOrZeroBuild_20435 pins the
// narrowed #20435 residual: xpf_geoip_db_age_seconds must be omitted when a DB
// is absent or has a zero build timestamp instead of emitting age 0, while
// loaded DBs with valid build timestamps still report positive age and helper
// acknowledgement metrics remain unchanged.
func TestGeoIPDBAgeSecondsOmittedWhenDatabaseMissingOrZeroBuild_20435(t *testing.T) {
	var curStatus geoip.Status
	srv := NewServer(Config{
		Addr:          "127.0.0.1:0",
		GeoIPStatusFn: func() geoip.Status { return curStatus },
	})

	// 1. Configured without any loaded database -> both age series omitted.
	curStatus = geoip.Status{
		Configured: true,
	}
	vals, _ := scrapeGeoIPMap(t, srv)
	if _, ok := vals["xpf_geoip_db_age_seconds{db=country}"]; ok {
		t.Fatalf("missing country DB emitted xpf_geoip_db_age_seconds{db=country}=%v, want omitted", vals["xpf_geoip_db_age_seconds{db=country}"])
	}
	if _, ok := vals["xpf_geoip_db_age_seconds{db=asn}"]; ok {
		t.Fatalf("missing ASN DB emitted xpf_geoip_db_age_seconds{db=asn}=%v, want omitted", vals["xpf_geoip_db_age_seconds{db=asn}"])
	}

	// 2. Country DB with zero build timestamp + ASN DB with valid build ->
	//    only ASN age is emitted.
	build := time.Now().UTC().Add(-3 * time.Hour)
	curStatus = geoip.Status{
		Configured:             true,
		Generation:             4,
		AcknowledgedGeneration: 4,
		CountryDB:              &geoip.Meta{Path: "/var/lib/xpf/geoip/country.mmdb"},
		ASNDB:                  &geoip.Meta{Path: "/var/lib/xpf/geoip/asn.mmdb", Build: build},
		NetsASNV4:              42,
		HelperNetsASNV4:        42,
		LastRefreshStatus:      "ok",
	}
	vals, _ = scrapeGeoIPMap(t, srv)
	if _, ok := vals["xpf_geoip_db_age_seconds{db=country}"]; ok {
		t.Fatalf("zero-build country DB emitted xpf_geoip_db_age_seconds{db=country}=%v, want omitted", vals["xpf_geoip_db_age_seconds{db=country}"])
	}
	asnAge, ok := vals["xpf_geoip_db_age_seconds{db=asn}"]
	if !ok || asnAge < 10000 {
		t.Fatalf("valid ASN DB age = (%v, %v), want >= 10000s", asnAge, ok)
	}
	if vals["xpf_geoip_dataplane_acknowledged_generation"] != 4 || vals["xpf_geoip_dataplane_records_total{db=asn,family=ipv4}"] != 42 {
		t.Fatalf("acknowledged helper metrics regressed: %+v", vals)
	}

	// 3. Both DBs loaded with valid builds -> both age series emitted.
	curStatus.CountryDB = &geoip.Meta{Path: "/var/lib/xpf/geoip/country.mmdb", Build: build}
	vals, _ = scrapeGeoIPMap(t, srv)
	if cAge, ok := vals["xpf_geoip_db_age_seconds{db=country}"]; !ok || cAge < 10000 {
		t.Fatalf("valid country DB age = (%v, %v), want >= 10000s", cAge, ok)
	}
	if aAge, ok := vals["xpf_geoip_db_age_seconds{db=asn}"]; !ok || aAge < 10000 {
		t.Fatalf("valid ASN DB age = (%v, %v), want >= 10000s", aAge, ok)
	}

	// 4. Real MMDB opened via geoip.OpenBytes with build_epoch == 0 must yield
	//    zero Build time and omit xpf_geoip_db_age_seconds instead of reporting ~56y age.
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
	const nc uint32 = 1
	var raw bytes.Buffer
	l, r := nc, nc+16
	raw.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l), byte(r >> 16), byte(r >> 8), byte(r)})
	raw.Write(make([]byte, 16))
	raw.Write(mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr("US"))))
	raw.WriteString("\xab\xcd\xefMaxMind.com")
	raw.Write(mmMap(
		mmStr("binary_format_major_version"), mmU16(2),
		mmStr("binary_format_minor_version"), mmU16(0),
		mmStr("build_epoch"), mmU64(0),
		mmStr("database_type"), mmStr("DBIP-Country-Lite"),
		mmStr("description"), mmMap(mmStr("en"), mmStr("test")),
		mmStr("ip_version"), mmU16(4),
		mmStr("languages"), mmArr(mmStr("en")),
		mmStr("node_count"), mmU32(nc),
		mmStr("record_size"), mmU16(24),
	))
	dbEpoch0, err := geoip.OpenBytes(raw.Bytes(), "epoch0.mmdb")
	if err != nil {
		t.Fatalf("OpenBytes(build_epoch=0): %v", err)
	}
	meta0 := dbEpoch0.Meta()
	if !meta0.Build.IsZero() {
		t.Fatalf("DB.Meta().Build for build_epoch=0 = %v, want zero time.Time{}", meta0.Build)
	}
	curStatus = geoip.Status{
		Configured: true,
		CountryDB:  &meta0,
	}
	vals, _ = scrapeGeoIPMap(t, srv)
	if v, ok := vals["xpf_geoip_db_age_seconds{db=country}"]; ok {
		t.Fatalf("build_epoch=0 DB emitted xpf_geoip_db_age_seconds{db=country}=%v, want omitted", v)
	}
	// Defense in depth: even a manually constructed time.Unix(0, 0).UTC() must be omitted.
	curStatus = geoip.Status{
		Configured: true,
		CountryDB:  &geoip.Meta{Path: "/tmp/epoch0.mmdb", Build: time.Unix(0, 0).UTC()},
	}
	vals, _ = scrapeGeoIPMap(t, srv)
	if v, ok := vals["xpf_geoip_db_age_seconds{db=country}"]; ok {
		t.Fatalf("Unix(0,0) Build emitted xpf_geoip_db_age_seconds{db=country}=%v, want omitted", v)
	}
}
