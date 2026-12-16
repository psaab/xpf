package geoip

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDownloadPreflightRejectsUndecodableAndZeroRowBeforeRename_20046 pins #20046:
//  1. A tree-valid MMDB whose record contains an invalid data-section pointer
//     must be rejected BEFORE os.Rename, keeping durable Dest bytes, live
//     generation, lookups, and cached ETag untouched.
//  2. A syntactically valid ipinfo-typed MMDB whose records lack country_code
//     or asn (yielding zero rows for a promised product) must be rejected
//     BEFORE os.Rename and never publish an empty table.
//  3. Restarting a fresh Manager against Dest after rejected downloads still
//     loads the intact last-known-good database.
func TestDownloadPreflightRejectsUndecodableAndZeroRowBeforeRename_20046(t *testing.T) {
	fixtures := handBuiltFixtures()
	goodIPinfo := fixtures["ipinfo6_24"]

	// 1. Tree-valid MMDB with an out-of-bounds data-section pointer inside record map:
	// map of 1 pair where key is a pointer to offset 2000 (past data section end).
	badPtrRec := append([]byte{7<<5 | 1}, mmPtr0(2000)...)
	badPtrRec = append(badPtrRec, mmStr("US")...)
	badPtrMMDB := mmBuildRS("ipinfo_lite.mmdb", 6, 24, map[string][]byte{
		"2001:db8::/32": badPtrRec,
	})
	// Sanity-check that Open alone succeeds (the bug existed because Open only checks the tree).
	if _, err := OpenBytes(badPtrMMDB, "bad-ptr.mmdb"); err != nil {
		t.Fatalf("fixture badPtrMMDB should pass OpenBytes: %v", err)
	}

	// 2. Tree-valid ipinfo MMDB with ASN only (missing country_code -> zero country rows).
	zeroCountryIPinfo := mmBuildRS("ipinfo_lite.mmdb", 6, 24, map[string][]byte{
		"2001:db8::/32": mmMap(mmStr("asn"), mmStr("AS64500"), mmStr("as_name"), mmStr("ExampleNet")),
	})

	// 3. Tree-valid ipinfo MMDB with country_code only (missing asn -> zero ASN rows).
	zeroASNIPinfo := mmBuildRS("ipinfo_lite.mmdb", 6, 24, map[string][]byte{
		"2001:db8::/32": mmMap(mmStr("country_code"), mmStr("US")),
	})

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	var respBody []byte
	var respETag string
	var seenIfNoneMatch []string
	httpDo = func(req *http.Request) (*http.Response, error) {
		seenIfNoneMatch = append(seenIfNoneMatch, req.Header.Get("If-None-Match"))
		hdr := make(http.Header)
		if respETag != "" {
			hdr.Set("ETag", respETag)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(bytes.NewReader(respBody)),
		}, nil
	}

	dest := filepath.Join(t.TempDir(), "ipinfo-lite.mmdb")
	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)

	cfg := ManagerConfig{
		CountryDBPath: dest,
		AutoUpdate:    true,
		Provider:      ProviderIPinfo,
		URL:           "https://geoip.example.com/ipinfo.mmdb",
	}
	_ = mgr.ApplyConfig(cfg)

	// Install valid initial combined DB with ETag "good-v1".
	respBody = goodIPinfo
	respETag = `"good-v1"`
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("initial RefreshNow: %v", err)
	}
	origBytes, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("ReadFile initial dest: %v", err)
	}
	genGood := mgr.Status().Generation
	probeIP := netip.MustParseAddr("2001:db8::1")
	if r := mgr.Lookup(probeIP); r.Country.String() != "NL" || r.ASN != 64500 {
		t.Fatalf("initial lookup = %+v, want NL/64500", r)
	}

	cases := []struct {
		name    string
		body    []byte
		etag    string
		wantErr string
	}{
		{
			name:    "corrupt_record_pointer",
			body:    badPtrMMDB,
			etag:    `"bad-ptr"`,
			wantErr: "failed country record decode",
		},
		{
			name:    "zero_country_rows",
			body:    zeroCountryIPinfo,
			etag:    `"zero-country"`,
			wantErr: "no usable country records",
		},
		{
			name:    "zero_asn_rows",
			body:    zeroASNIPinfo,
			etag:    `"zero-asn"`,
			wantErr: "no usable ASN records",
		},
	}

	for _, tc := range cases {
		respBody = tc.body
		respETag = tc.etag
		err := mgr.RefreshNow(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("%s: RefreshNow err = %v, want substring %q", tc.name, err, tc.wantErr)
		}
		if curBytes, _ := os.ReadFile(dest); !bytes.Equal(curBytes, origBytes) {
			t.Fatalf("%s: Dest file on disk was overwritten by rejected download", tc.name)
		}
		if st := mgr.Status(); st.Generation != genGood {
			t.Fatalf("%s: Generation changed %d -> %d after rejected download", tc.name, genGood, st.Generation)
		}
		if r := mgr.Lookup(probeIP); r.Country.String() != "NL" || r.ASN != 64500 {
			t.Fatalf("%s: live lookup corrupted = %+v, want NL/64500", tc.name, r)
		}
	}

	// Next refresh MUST still send the original good ETag ("good-v1"), never a rejected ETag.
	respBody = goodIPinfo
	respETag = `"good-v1"`
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("post-rejection RefreshNow: %v", err)
	}
	if lastINM := seenIfNoneMatch[len(seenIfNoneMatch)-1]; lastINM != `"good-v1"` {
		t.Fatalf("post-rejection If-None-Match = %q, want %q", lastINM, `"good-v1"`)
	}

	// Cold restart against Dest still loads the intact last-known-good database.
	mgrRestart := NewManager(nil)
	t.Cleanup(mgrRestart.Close)
	if err := mgrRestart.ApplyConfig(ManagerConfig{CountryDBPath: dest}); err != nil {
		t.Fatalf("restart ApplyConfig: %v", err)
	}
	if r := mgrRestart.Lookup(probeIP); r.Country.String() != "NL" || r.ASN != 64500 {
		t.Fatalf("restart lookup = %+v, want NL/64500", r)
	}

	// Direct ReloadFromDisk of a zero-row country DB also fails without wiping live state.
	emptyCountryPath := writeFixture(t, "empty_country_20046", mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": mmMap(mmStr("unrelated"), mmStr("x")),
	}))
	mgrLocal := NewManager(nil)
	t.Cleanup(mgrLocal.Close)
	if err := mgrLocal.ApplyConfig(ManagerConfig{CountryDBPath: emptyCountryPath}); err == nil || !strings.Contains(err.Error(), "no usable country records") {
		t.Fatalf("ApplyConfig(zero-row country) = %v, want no usable country records error", err)
	}
}
