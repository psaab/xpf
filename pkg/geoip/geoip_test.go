package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- Minimal MMDB v2 writer for deterministic unit & fuzz seed fixtures ----

func mmStr(s string) []byte {
	if len(s) >= 29 {
		b := []byte{2<<5 | 29, byte(len(s) - 29)}
		return append(b, s...)
	}
	return append([]byte{2<<5 | byte(len(s))}, s...)
}

func mmU16(v uint16) []byte { return []byte{5<<5 | 2, byte(v >> 8), byte(v)} }

func mmU32(v uint32) []byte {
	return []byte{6<<5 | 4, byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

func mmU64(v uint64) []byte {
	b := []byte{8, 2} // extended type 9 (7+2), size 8
	return binary.BigEndian.AppendUint64(b, v)
}

func mmPtr0(off uint16) []byte {
	// type 1 (001), size 0 (00), 3 high bits + 8 low bits = 11-bit offset (<2048)
	return []byte{1<<5 | byte((off>>8)&0x07), byte(off & 0xff)}
}

func mmMap(kv ...[]byte) []byte {
	b := []byte{7<<5 | byte(len(kv)/2)}
	for _, x := range kv {
		b = append(b, x...)
	}
	return b
}

func mmArr(items ...[]byte) []byte {
	b := []byte{byte(len(items)), 4} // extended type 11 (7+4)
	for _, x := range items {
		b = append(b, x...)
	}
	return b
}

func mmMeta(dbType string, ipVersion, recordSize uint16, nodeCount uint32) []byte {
	b := append([]byte(nil), metadataMarker...)
	return append(b, mmMap(
		mmStr("binary_format_major_version"), mmU16(2),
		mmStr("binary_format_minor_version"), mmU16(0),
		mmStr("build_epoch"), mmU64(1700000000),
		mmStr("database_type"), mmStr(dbType),
		mmStr("description"), mmMap(mmStr("en"), mmStr("test")),
		mmStr("ip_version"), mmU16(ipVersion),
		mmStr("languages"), mmArr(mmStr("en")),
		mmStr("node_count"), mmU32(nodeCount),
		mmStr("record_size"), mmU16(recordSize),
	)...)
}

type mmNode struct {
	child [2]*mmNode
	data  int // -1: none; else offset in data section
	idx   uint32
}

func mmBuildRS(dbType string, ipVersion, recordSize uint16, entries map[string][]byte) []byte {
	root := &mmNode{data: -1}
	var data []byte
	for pfx, rec := range entries {
		p := netip.MustParsePrefix(pfx)
		off := len(data)
		data = append(data, rec...)
		a := p.Addr().AsSlice()
		n := root
		for i := 0; i < p.Bits(); i++ {
			bit := (a[i/8] >> (7 - uint(i%8))) & 1
			if n.child[bit] == nil {
				n.child[bit] = &mmNode{data: -1}
			}
			n = n.child[bit]
		}
		n.data = off
	}
	var nodes []*mmNode
	queue := []*mmNode{root}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if n.data >= 0 {
			continue
		}
		n.idx = uint32(len(nodes))
		nodes = append(nodes, n)
		for _, c := range n.child {
			if c != nil {
				queue = append(queue, c)
			}
		}
	}
	nc := uint32(len(nodes))
	recVal := func(c *mmNode) uint32 {
		switch {
		case c == nil:
			return nc
		case c.data >= 0:
			return nc + 16 + uint32(c.data)
		default:
			return c.idx
		}
	}
	var out []byte
	for _, n := range nodes {
		l := recVal(n.child[0])
		r := recVal(n.child[1])
		switch recordSize {
		case 24:
			out = append(out,
				byte(l>>16), byte(l>>8), byte(l),
				byte(r>>16), byte(r>>8), byte(r),
			)
		case 28:
			mid := byte(((l >> 20) & 0xf0) | ((r >> 24) & 0x0f))
			out = append(out,
				byte(l>>16), byte(l>>8), byte(l),
				mid,
				byte(r>>16), byte(r>>8), byte(r),
			)
		case 32:
			out = binary.BigEndian.AppendUint32(out, l)
			out = binary.BigEndian.AppendUint32(out, r)
		default:
			panic("unsupported record size")
		}
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	return append(out, mmMeta(dbType, ipVersion, recordSize, nc)...)
}

func mmEmptyDAG(dbType string, ipVersion uint16, depth int) []byte {
	var out []byte
	for i := 0; i < depth; i++ {
		v := uint32(i + 1)
		out = append(out, byte(v>>16), byte(v>>8), byte(v), byte(v>>16), byte(v>>8), byte(v))
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, mmMap()...)
	return append(out, mmMeta(dbType, ipVersion, 24, uint32(depth))...)
}

func makeCountryRec(cc string) []byte {
	return mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr(cc)))
}

func makeASNRec(asn uint32, org string) []byte {
	return mmMap(
		mmStr("autonomous_system_number"), mmU32(asn),
		mmStr("autonomous_system_organization"), mmStr(org),
	)
}

func makeIPinfoRec(cc, asn, name string) []byte {
	return mmMap(
		mmStr("country_code"), mmStr(cc),
		mmStr("asn"), mmStr(asn),
		mmStr("as_name"), mmStr(name),
	)
}

func handBuiltFixtures() map[string][]byte {
	return map[string][]byte{
		"country4_24": mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
			"1.0.0.0/8":   makeCountryRec("US"),
			"2.0.0.0/8":   makeCountryRec("DE"),
			"10.1.0.0/16": makeCountryRec("NL"),
		}),
		"country4_28": mmBuildRS("GeoLite2-Country", 4, 28, map[string][]byte{
			"1.1.1.0/24":   makeCountryRec("AU"),
			"8.8.8.0/24":   makeCountryRec("US"),
			"192.0.2.0/24": makeCountryRec("GB"),
		}),
		"country6_32": mmBuildRS("GeoLite2-Country", 6, 32, map[string][]byte{
			"::1.0.0.0/104": makeCountryRec("US"),
			"2001:db8::/32": makeCountryRec("JP"),
			"2a00::/12":     makeCountryRec("FR"),
		}),
		"asn4_24": mmBuildRS("DBIP-ASN-Lite", 4, 24, map[string][]byte{
			"1.1.1.0/24": makeASNRec(13335, "Cloudflare"),
			"8.8.8.0/24": makeASNRec(15169, "Google"),
		}),
		"ipinfo6_24": mmBuildRS("ipinfo_lite.mmdb", 6, 24, map[string][]byte{
			"::8.8.8.0/120": makeIPinfoRec("US", "AS15169", "Google LLC"),
			"2001:db8::/32": makeIPinfoRec("NL", "AS64500", "Example Net"),
		}),
	}
}

func writeFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name+".mmdb")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMMDBParseAndLookup(t *testing.T) {
	fixtures := handBuiltFixtures()

	// Verify all fixtures open and walk cleanly.
	for name, b := range fixtures {
		db, err := OpenBytes(b, name)
		if err != nil {
			t.Fatalf("%s: OpenBytes: %v", name, err)
		}
		var n int
		if db.Meta().Kind.Answers(KindCountry) {
			if err := db.EachCountry(func(netip.Prefix, CountryCode) { n++ }); err != nil {
				t.Fatalf("%s: EachCountry: %v", name, err)
			}
		} else {
			if err := db.EachASN(func(netip.Prefix, uint32) { n++ }); err != nil {
				t.Fatalf("%s: EachASN: %v", name, err)
			}
		}
		if n < 2 {
			t.Errorf("%s: expected >= 2 networks, got %d", name, n)
		}
		_ = db.Close()
	}

	// Country v4 (24-bit)
	db4, err := OpenBytes(fixtures["country4_24"], "country4_24")
	if err != nil {
		t.Fatal(err)
	}
	if cc, pfx := db4.LookupCountry(netip.MustParseAddr("2.3.4.5")); cc.String() != "DE" || pfx.String() != "2.0.0.0/8" {
		t.Fatalf("LookupCountry(2.3.4.5) = (%s, %s), want (DE, 2.0.0.0/8)", cc, pfx)
	}
	if cc, _ := db4.LookupCountry(netip.MustParseAddr("::ffff:2.3.4.5")); cc.String() != "DE" {
		t.Fatalf("LookupCountry(::ffff:2.3.4.5) = %s, want DE", cc)
	}
	if cc, _ := db4.LookupCountry(netip.MustParseAddr("9.9.9.9")); cc != CountryUnknown {
		t.Fatalf("LookupCountry(9.9.9.9) = %s, want unknown", cc)
	}

	// Country v4 (28-bit)
	db28, err := OpenBytes(fixtures["country4_28"], "country4_28")
	if err != nil {
		t.Fatal(err)
	}
	if cc, _ := db28.LookupCountry(netip.MustParseAddr("1.1.1.1")); cc.String() != "AU" {
		t.Fatalf("28-bit LookupCountry(1.1.1.1) = %s, want AU", cc)
	}

	// Country v6 + v4 subtree (32-bit)
	db32, err := OpenBytes(fixtures["country6_32"], "country6_32")
	if err != nil {
		t.Fatal(err)
	}
	if cc, _ := db32.LookupCountry(netip.MustParseAddr("1.2.3.4")); cc.String() != "US" {
		t.Fatalf("32-bit IPv6 DB LookupCountry(1.2.3.4) = %s, want US", cc)
	}
	if cc, _ := db32.LookupCountry(netip.MustParseAddr("2001:db8::42")); cc.String() != "JP" {
		t.Fatalf("32-bit IPv6 DB LookupCountry(2001:db8::42) = %s, want JP", cc)
	}

	// Verify IPv6 walk unmaps ::/96 IPv4 subtree to IPv4 prefixes.
	var sawV4, sawV6 bool
	if err := db32.EachCountry(func(p netip.Prefix, cc CountryCode) {
		if p.String() == "1.0.0.0/8" && cc.String() == "US" {
			sawV4 = true
		}
		if p.String() == "2001:db8::/32" && cc.String() == "JP" {
			sawV6 = true
		}
	}); err != nil {
		t.Fatal(err)
	}
	if !sawV4 || !sawV6 {
		t.Fatalf("EachCountry IPv6 DB: sawV4=%v sawV6=%v, want both true", sawV4, sawV6)
	}

	// ASN v4
	dbASN, err := OpenBytes(fixtures["asn4_24"], "asn4_24")
	if err != nil {
		t.Fatal(err)
	}
	if asn, org, _ := dbASN.LookupASN(netip.MustParseAddr("1.1.1.1")); asn != 13335 || org != "Cloudflare" {
		t.Fatalf("LookupASN(1.1.1.1) = (%d, %q), want (13335, Cloudflare)", asn, org)
	}

	// IPinfo combined country+ASN
	dbIPinfo, err := OpenBytes(fixtures["ipinfo6_24"], "ipinfo6_24")
	if err != nil {
		t.Fatal(err)
	}
	if dbIPinfo.Meta().Kind != KindBoth {
		t.Fatalf("IPinfo kind = %v, want KindBoth", dbIPinfo.Meta().Kind)
	}
	if cc, _ := dbIPinfo.LookupCountry(netip.MustParseAddr("8.8.8.8")); cc.String() != "US" {
		t.Fatalf("IPinfo LookupCountry(8.8.8.8) = %s, want US", cc)
	}
	if asn, org, _ := dbIPinfo.LookupASN(netip.MustParseAddr("2001:db8::1")); asn != 64500 || org != "Example Net" {
		t.Fatalf("IPinfo LookupASN(2001:db8::1) = (%d, %q), want (64500, Example Net)", asn, org)
	}
}

func TestMMDBDataSectionPointersAndCycles(t *testing.T) {
	// Valid pointer: string "US" at offset 0, map at offset 3 pointing to offset 0 for value.
	var data []byte
	usOff := uint16(len(data))
	data = append(data, mmStr("US")...)
	recOff := len(data)
	data = append(data, mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmPtr0(usOff)))...)

	// Build a minimal 1-node IPv4 tree where left (0.0.0.0/1) -> recOff.
	nc := uint32(1)
	l := nc + 16 + uint32(recOff)
	r := nc
	var buf []byte
	buf = append(buf, byte(l>>16), byte(l>>8), byte(l), byte(r>>16), byte(r>>8), byte(r))
	buf = append(buf, make([]byte, 16)...)
	buf = append(buf, data...)
	buf = append(buf, mmMeta("DBIP-Country-Lite", 4, 24, nc)...)

	db, err := OpenBytes(buf, "ptr-ok")
	if err != nil {
		t.Fatalf("valid pointer MMDB failed to open: %v", err)
	}
	if cc, _ := db.LookupCountry(netip.MustParseAddr("1.2.3.4")); cc.String() != "US" {
		t.Fatalf("valid pointer LookupCountry = %s, want US", cc)
	}

	// Self-referencing pointer cycle in data section -> EachCountry must return error, not hang!
	var cycData []byte
	cycData = append(cycData, mmPtr0(0)...) // offset 0 points to offset 0
	var cycBuf []byte
	lCyc := nc + 16 + 0
	cycBuf = append(cycBuf, byte(lCyc>>16), byte(lCyc>>8), byte(lCyc), byte(r>>16), byte(r>>8), byte(r))
	cycBuf = append(cycBuf, make([]byte, 16)...)
	cycBuf = append(cycBuf, cycData...)
	cycBuf = append(cycBuf, mmMeta("DBIP-Country-Lite", 4, 24, nc)...)

	dbCyc, err := OpenBytes(cycBuf, "ptr-cycle")
	if err != nil {
		t.Fatalf("OpenBytes(ptr-cycle): %v", err)
	}
	err = dbCyc.EachCountry(func(netip.Prefix, CountryCode) {})
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected pointer cycle error, got: %v", err)
	}
}

func TestMMDBHostileSearchTreesRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ipv   uint16
		depth int
	}{
		{"ipv6_128_dag", 6, 128},
		{"ipv4_32_dag", 4, 32},
		{"ipv6_200_depth", 6, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := mmEmptyDAG("DBIP-Country-Lite", tc.ipv, tc.depth)
			start := time.Now()
			_, err := OpenBytes(b, tc.name)
			if err == nil {
				t.Fatalf("%s: hostile %d-byte DAG was accepted", tc.name, len(b))
			}
			if !strings.Contains(err.Error(), "malformed or hostile") {
				t.Errorf("%s: expected malformed/hostile error, got: %v", tc.name, err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("%s: refusal took too long: %v", tc.name, d)
			}
		})
	}

	// Even a compact 12-node search-tree DAG reuses internal nodes and is
	// rejected in O(NodeCount) microseconds to prevent exponential walk blowup.
	if _, err := OpenBytes(mmEmptyDAG("DBIP-Country-Lite", 4, 12), "small-dag"); err == nil {
		t.Fatal("12-node search-tree DAG was accepted, want refusal")
	}
}

func FuzzMMDBParse(f *testing.F) {
	for _, b := range handBuiltFixtures() {
		f.Add(b)
	}
	f.Add(mmEmptyDAG("DBIP-Country-Lite", 4, 4))
	f.Add([]byte("\xab\xcd\xefMaxMind.com"))

	addrs := []netip.Addr{
		netip.MustParseAddr("1.2.3.4"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("::ffff:1.2.3.4"),
		netip.MustParseAddr("2002:102:304::1"),
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		db, err := OpenBytes(data, "fuzz.mmdb")
		if err != nil {
			return
		}
		defer db.Close()
		_ = db.Meta()
		for _, a := range addrs {
			db.LookupCountry(a)
			db.LookupASN(a)
		}
		if db.Meta().Kind.Answers(KindCountry) {
			_ = db.EachCountry(func(netip.Prefix, CountryCode) {})
		}
		if db.Meta().Kind.Answers(KindASN) {
			_ = db.EachASN(func(netip.Prefix, uint32) {})
		}
	})
}

func TestISO3166AndASNValidation(t *testing.T) {
	for _, valid := range []string{"US", "us", "DE", "de", "GB", "UK", "EU", "XK", "JP"} {
		if !ValidCountryCode(valid) {
			t.Errorf("ValidCountryCode(%q) = false, want true", valid)
		}
		canon, err := NormalizeCountry(valid)
		if err != nil || canon != strings.ToUpper(valid) {
			t.Errorf("NormalizeCountry(%q) = (%q, %v)", valid, canon, err)
		}
	}
	for _, invalid := range []string{"", "U", "USA", "XX", "ZZ", "12", "U1"} {
		if ValidCountryCode(invalid) {
			t.Errorf("ValidCountryCode(%q) = true, want false", invalid)
		}
		if _, err := NormalizeCountry(invalid); err == nil {
			t.Errorf("NormalizeCountry(%q) succeeded, want error", invalid)
		}
	}

	if asn, err := ParseASN("13335"); err != nil || asn != 13335 {
		t.Fatalf("ParseASN(13335) = (%d, %v)", asn, err)
	}
	if asn, err := ParseASN("AS4200000001"); err != nil || asn != 4200000001 {
		t.Fatalf("ParseASN(AS4200000001) = (%d, %v)", asn, err)
	}
	for _, bad := range []string{"", "0", "AS0", "4294967296", "-1", "ASfoo"} {
		if _, err := ParseASN(bad); err == nil {
			t.Errorf("ParseASN(%q) succeeded, want error", bad)
		}
	}
}

func TestDownloadURLsAndRedaction(t *testing.T) {
	aug := time.Date(2026, 8, 15, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		req  DownloadRequest
		want string
	}{
		{DownloadRequest{Provider: ProviderDBIP, Now: aug},
			"https://download.db-ip.com/free/dbip-country-lite-2026-08.mmdb.gz"},
		{DownloadRequest{Provider: ProviderDBIP, ASN: true, Now: aug},
			"https://download.db-ip.com/free/dbip-asn-lite-2026-08.mmdb.gz"},
		{DownloadRequest{Provider: ProviderIPinfo, Token: "TOK"},
			"https://ipinfo.io/data/ipinfo_lite.mmdb?token=TOK"},
		{DownloadRequest{Provider: ProviderMaxMind, Token: "KEY123"},
			"https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=KEY123&suffix=tar.gz"},
	}
	for _, tc := range cases {
		got, err := URLFor(tc.req)
		if err != nil {
			t.Fatalf("%v: %v", tc.req.Provider, err)
		}
		if got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.req.Provider, got, tc.want)
		}
	}

	// Transport & malformed token errors must never leak credentials.
	const secret = "s3cr3t-token-999"
	orig := httpDo
	defer func() { httpDo = orig }()
	httpDo = func(r *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "Get", URL: r.URL.String(), Err: errors.New("dial tcp: connection refused")}
	}
	_, err := Download(context.Background(), DownloadRequest{
		Provider: ProviderIPinfo,
		Token:    secret,
		Dest:     filepath.Join(t.TempDir(), "x.mmdb"),
	})
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("unexpected transport error: %v", err)
	}

	_, err = Download(context.Background(), DownloadRequest{
		Provider: ProviderIPinfo,
		Token:    secret + "\x7f",
		Dest:     filepath.Join(t.TempDir(), "x.mmdb"),
	})
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("malformed token leaked secret: %v", err)
	}
}

func TestDownloadAtomicSwapETagChecksumAndLKG(t *testing.T) {
	fixtures := handBuiltFixtures()
	mmdbBytes := fixtures["country4_24"]
	sum := sha256.Sum256(mmdbBytes)
	wantSHA := hex.EncodeToString(sum[:])

	// Gzipped payload for DB-IP.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(mmdbBytes)
	_ = gw.Close()
	gzPayload := gzBuf.Bytes()

	// Tar.gz payload for MaxMind.
	var tgzBuf bytes.Buffer
	tgw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(tgw)
	_ = tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20260801/GeoLite2-Country.mmdb", Mode: 0o644, Size: int64(len(mmdbBytes))})
	_, _ = tw.Write(mmdbBytes)
	_ = tw.Close()
	_ = tgw.Close()
	tgzPayload := tgzBuf.Bytes()

	orig := httpDo
	defer func() { httpDo = orig }()

	dest := filepath.Join(t.TempDir(), "country.mmdb")

	// 1. Successful gzip download with ETag & SHA-256 verification.
	httpDo = func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("If-None-Match") == `"etag-v1"` {
			return &http.Response{StatusCode: http.StatusNotModified, Body: io.NopCloser(bytes.NewReader(nil)), Header: http.Header{}}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(gzPayload)),
			Header:     http.Header{"Etag": []string{`"etag-v1"`}},
		}, nil
	}

	res, err := Download(context.Background(), DownloadRequest{
		Provider:       ProviderDBIP,
		Dest:           dest,
		ExpectedSHA256: wantSHA,
	})
	if err != nil {
		t.Fatalf("Download(dbip): %v", err)
	}
	if res.SHA256 != wantSHA || res.ETag != `"etag-v1"` || res.NotModified {
		t.Fatalf("unexpected DownloadResult: %+v", res)
	}

	// 2. ETag 304 Not Modified skips rewrite.
	res304, err := Download(context.Background(), DownloadRequest{
		Provider: ProviderDBIP,
		Dest:     dest,
		ETag:     `"etag-v1"`,
	})
	if err != nil || !res304.NotModified {
		t.Fatalf("ETag 304 failed: res=%+v err=%v", res304, err)
	}

	// 3. Corrupt download MUST fail and preserve last-known-good file at dest.
	httpDo = func(r *http.Request) (*http.Response, error) {
		var bad bytes.Buffer
		w := gzip.NewWriter(&bad)
		_, _ = w.Write([]byte("<html>502 Bad Gateway</html>"))
		_ = w.Close()
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(bad.Bytes())),
			Header:     http.Header{},
		}, nil
	}
	if _, err := Download(context.Background(), DownloadRequest{Provider: ProviderDBIP, Dest: dest}); err == nil {
		t.Fatal("corrupt download succeeded, want error")
	}
	// Verify LKG file is still intact and valid!
	dbLKG, err := Open(dest)
	if err != nil {
		t.Fatalf("LKG file corrupted after failed download: %v", err)
	}
	if cc, _ := dbLKG.LookupCountry(netip.MustParseAddr("2.3.4.5")); cc.String() != "DE" {
		t.Fatalf("LKG lookup = %s, want DE", cc)
	}
	_ = dbLKG.Close()

	// 4. MaxMind tar.gz extraction.
	mmDest := filepath.Join(t.TempDir(), "geolite.mmdb")
	httpDo = func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(tgzPayload)),
			Header:     http.Header{},
		}, nil
	}
	resMM, err := Download(context.Background(), DownloadRequest{
		Provider: ProviderMaxMind,
		Token:    "LICENSEKEY",
		Dest:     mmDest,
	})
	if err != nil {
		t.Fatalf("MaxMind tar.gz download failed: %v", err)
	}
	if strings.Contains(resMM.URL, "LICENSEKEY") {
		t.Fatalf("MaxMind license key leaked in DownloadResult.URL: %s", resMM.URL)
	}
}

func TestManagerReloadAndLastKnownGoodPreservation(t *testing.T) {
	fixtures := handBuiltFixtures()
	cPath := writeFixture(t, "country", fixtures["country4_24"])
	aPath := writeFixture(t, "asn", fixtures["asn4_24"])

	var callbacks int
	var lastSnap *TableSnapshot
	mgr := NewManager(func(s *TableSnapshot) {
		callbacks++
		lastSnap = s
	})
	defer mgr.Close()

	if err := mgr.ApplyConfig(ManagerConfig{
		CountryDBPath: cPath,
		ASNDBPath:     aPath,
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	if callbacks != 1 || lastSnap == nil || len(lastSnap.CountryV4) != 3 || len(lastSnap.ASNV4) != 2 {
		t.Fatalf("unexpected initial snapshot: callbacks=%d snap=%+v", callbacks, lastSnap)
	}

	lr := mgr.Lookup(netip.MustParseAddr("1.1.1.1"))
	if !lr.FoundCountry || lr.Country.String() != "US" || !lr.FoundASN || lr.ASN != 13335 {
		t.Fatalf("initial Lookup(1.1.1.1) = %+v", lr)
	}

	// Overwrite country DB with garbage; ReloadFromDisk must fail and preserve LKG!
	if err := os.WriteFile(cPath, []byte("not-an-mmdb"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadFromDisk(); err == nil {
		t.Fatal("ReloadFromDisk with garbage succeeded, want error")
	}
	st := mgr.Status()
	if st.LastRefreshStatus != "error" || st.LastError == "" {
		t.Fatalf("expected error status recorded, got %+v", st)
	}
	// LKG must still answer US!
	lr2 := mgr.Lookup(netip.MustParseAddr("1.1.1.1"))
	if !lr2.FoundCountry || lr2.Country.String() != "US" {
		t.Fatalf("LKG lost after failed reload: %+v", lr2)
	}

	// Replace with updated DB (1.1.1.0/24 -> AU) and reload.
	if err := os.WriteFile(cPath, fixtures["country4_28"], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadFromDisk(); err != nil {
		t.Fatalf("ReloadFromDisk valid update: %v", err)
	}
	if callbacks != 2 || mgr.Status().Generation != 2 {
		t.Fatalf("expected generation 2 & 2 callbacks, got gen=%d cb=%d", mgr.Status().Generation, callbacks)
	}
	lr3 := mgr.Lookup(netip.MustParseAddr("1.1.1.1"))
	if !lr3.FoundCountry || lr3.Country.String() != "AU" {
		t.Fatalf("updated Lookup(1.1.1.1) = %+v, want AU", lr3)
	}
}

func TestManagerConcurrentLookupAndReloadRace(t *testing.T) {
	fixtures := handBuiltFixtures()
	p1 := writeFixture(t, "c1", fixtures["country4_24"])
	p2 := writeFixture(t, "c2", fixtures["country4_28"])

	mgr := NewManager(nil)
	defer mgr.Close()
	if err := mgr.ApplyConfig(ManagerConfig{CountryDBPath: p1}); err != nil {
		t.Fatalf("initial ApplyConfig: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := netip.MustParseAddr("1.1.1.1")
			for {
				select {
				case <-stop:
					return
				default:
					res := mgr.Lookup(ip)
					if !res.FoundCountry {
						t.Errorf("concurrent Lookup missed country")
						return
					}
				}
			}
		}()
	}

	for i := 0; i < 20; i++ {
		p := p1
		if i%2 == 1 {
			p = p2
		}
		if err := mgr.ApplyConfig(ManagerConfig{CountryDBPath: p}); err != nil {
			t.Fatalf("ApplyConfig iter %d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestManagerNoOpWhenUnconfiguredOrUnchanged(t *testing.T) {
	fixtures := handBuiltFixtures()
	cPath := writeFixture(t, "c_unchanged", fixtures["country4_24"])

	var callbacks int
	mgr := NewManager(func(*TableSnapshot) { callbacks++ })

	// Applying empty config on an already-empty manager MUST be a no-op.
	if err := mgr.ApplyConfig(ManagerConfig{}); err != nil {
		t.Fatalf("empty ApplyConfig: %v", err)
	}
	if callbacks != 0 || mgr.Status().Generation != 0 {
		t.Fatalf("empty ApplyConfig bumped state: callbacks=%d gen=%d", callbacks, mgr.Status().Generation)
	}

	// First load bumps generation to 1.
	if err := mgr.ApplyConfig(ManagerConfig{CountryDBPath: cPath}); err != nil {
		t.Fatalf("first ApplyConfig: %v", err)
	}
	if callbacks != 1 || mgr.Status().Generation != 1 {
		t.Fatalf("first ApplyConfig: callbacks=%d gen=%d", callbacks, mgr.Status().Generation)
	}

	// Unrelated commit with same unchanged file MUST NOT re-read or bump generation.
	if err := mgr.ApplyConfig(ManagerConfig{CountryDBPath: cPath}); err != nil {
		t.Fatalf("repeat ApplyConfig: %v", err)
	}
	if callbacks != 1 || mgr.Status().Generation != 1 {
		t.Fatalf("unchanged ApplyConfig bumped state: callbacks=%d gen=%d", callbacks, mgr.Status().Generation)
	}

	// Closing must block subsequent ApplyConfig from spawning refresh loops.
	mgr.Close()
	if err := mgr.ApplyConfig(ManagerConfig{
		CountryDBPath: cPath,
		AutoUpdate:    true,
		Interval:      time.Second,
	}); err != nil {
		t.Fatalf("ApplyConfig after Close: %v", err)
	}
}

func TestDownloadSSRFBlockedAndRedirectHardening(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "blocked.mmdb")
	for _, raw := range []string{
		"http://127.0.0.1:8080/db.mmdb",
		"http://[::1]:8080/db.mmdb",
		"http://localhost/db.mmdb",
		"http://169.254.169.254/latest/meta-data/",
	} {
		if _, err := Download(context.Background(), DownloadRequest{
			Provider: ProviderCustom,
			URL:      raw,
			Dest:     dest,
		}); err == nil {
			t.Errorf("Download(%s) succeeded, want SSRF block error", raw)
		}
	}

	// Verify Redirect policy rejects HTTPS->HTTP downgrade & strips cross-host credentials.
	client := newHardenedHTTPClient(false)
	origReq, _ := http.NewRequest(http.MethodGet, "https://example.com/a.mmdb", nil)
	origReq.Header.Set("Authorization", "Bearer SECRET")
	origReq.Header.Set("Referer", "https://example.com/page")

	downgradeReq, _ := http.NewRequest(http.MethodGet, "http://cdn.example.net/a.mmdb", nil)
	if err := client.CheckRedirect(downgradeReq, []*http.Request{origReq}); err == nil {
		t.Fatal("CheckRedirect allowed https -> http downgrade")
	}

	crossHostReq, _ := http.NewRequest(http.MethodGet, "https://cdn.example.net/a.mmdb", nil)
	crossHostReq.Header.Set("Authorization", "Bearer SECRET")
	crossHostReq.Header.Set("Referer", "https://example.com/page")
	if err := client.CheckRedirect(crossHostReq, []*http.Request{origReq}); err != nil {
		t.Fatalf("CheckRedirect rejected valid https cross-host redirect: %v", err)
	}
	if crossHostReq.Header.Get("Authorization") != "" || crossHostReq.Header.Get("Referer") != "" {
		t.Fatalf("CheckRedirect failed to strip cross-host Authorization/Referer: %v", crossHostReq.Header)
	}

	// Verify case-insensitive multi-occurrence RedactURL and providerHost stripping ?/#.
	malformed := "https://host.example?TOKEN=AAA&token=BBB#frag"
	red := RedactURL(malformed)
	if strings.Contains(red, "AAA") || strings.Contains(red, "BBB") {
		t.Fatalf("RedactURL leaked secret: %q", red)
	}
	if h := providerHost("https://user:pw@geo.example.com?token=SECRET#h"); h != "geo.example.com" {
		t.Fatalf("providerHost = %q, want geo.example.com", h)
	}
}

func TestMMDBMetadataDAGBombRejected(t *testing.T) {
	// Build a metadata section whose array elements point twice to the next
	// array (2^20 = 1,048,576 decoded nodes from ~120 bytes).
	var meta bytes.Buffer
	// 20 levels of 2-element arrays where level i points twice to level i+1.
	offsets := make([]int, 21)
	// Write leaf string at offset 0.
	offsets[20] = meta.Len()
	meta.Write(mmStr("leaf-payload-0123456789"))
	for i := 19; i >= 0; i-- {
		offsets[i] = meta.Len()
		// Array of 2 elements: extended type 4 (array = 11 = 7 + 4), size 2.
		meta.WriteByte(2)
		meta.WriteByte(4)
		// Pointer size 0 (11-bit offset): ctrl = (1<<5) | (0<<3) | (off>>8), next = off&0xff.
		off := offsets[i+1]
		meta.WriteByte(byte(0x20 | ((off >> 8) & 0x07)))
		meta.WriteByte(byte(off & 0xff))
		meta.WriteByte(byte(0x20 | ((off >> 8) & 0x07)))
		meta.WriteByte(byte(off & 0xff))
	}
	// Root metadata map: {"x": <ptr to offsets[0]>}
	rootOff := meta.Len()
	var full []byte
	// Re-encode with root map at offset 0 pointing forward to offsets shifted by header size.
	_ = rootOff
	// Easier: decodeFull directly on a crafted buffer where offset 0 is the root array!
	dec := newRecordDecoder(meta.Bytes())
	if _, _, err := dec.decodeFull(uint64(offsets[0]), 0, 0); err == nil {
		t.Fatal("metadata pointer-DAG bomb succeeded, want budget error")
	}
	_ = full
}
