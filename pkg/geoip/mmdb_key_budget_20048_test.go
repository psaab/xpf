package geoip

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func mmLongStr(n int, fill byte) []byte {
	var hdr []byte
	switch {
	case n < 29:
		hdr = []byte{2<<5 | byte(n)}
	case n < 285:
		hdr = []byte{2<<5 | 29, byte(n - 29)}
	case n < 65821:
		v := n - 285
		hdr = []byte{2<<5 | 30, byte(v >> 8), byte(v)}
	default:
		v := n - 65821
		hdr = []byte{2<<5 | 31, byte(v >> 16), byte(v >> 8), byte(v)}
	}
	out := make([]byte, len(hdr)+n)
	copy(out, hdr)
	for i := len(hdr); i < len(out); i++ {
		out[i] = fill
	}
	return out
}

func mmMapHeader(pairs int) []byte {
	switch {
	case pairs < 29:
		return []byte{7<<5 | byte(pairs)}
	case pairs < 285:
		return []byte{7<<5 | 29, byte(pairs - 29)}
	default:
		v := pairs - 285
		return []byte{7<<5 | 30, byte(v >> 8), byte(v)}
	}
}

func buildCraftedSingleRecordMMDB(dbType string, dataSection []byte, rootOff uint32) []byte {
	// 1-node IPv4 search tree: left branch -> empty (nc=1), right branch -> data at rootOff.
	const nc uint32 = 1
	l := nc
	r := nc + 16 + rootOff
	var out bytes.Buffer
	out.Write([]byte{
		byte(l >> 16), byte(l >> 8), byte(l),
		byte(r >> 16), byte(r >> 8), byte(r),
	})
	out.Write(make([]byte, 16))
	out.Write(dataSection)
	out.Write(mmMeta(dbType, 4, 24, nc))
	return out.Bytes()
}

// TestMMDBPointerKeyAmplificationRejectedPromptly_20048 pins #20048:
// hostile MMDB records with tens of thousands of pointer keys sharing a large
// string (or exceeding cumulative record key/payload budgets) must be rejected
// without unbounded string copying, and walks must honor context cancellation.
func TestMMDBPointerKeyAmplificationRejectedPromptly_20048(t *testing.T) {
	// 1. 60,000 pointer keys all referencing a single 1 MiB string at offset 0.
	var dataLarge bytes.Buffer
	dataLarge.Write(mmLongStr(1<<20, 'A'))
	mapOff := uint32(dataLarge.Len())
	const bigPairs = 60000
	dataLarge.Write(mmMapHeader(bigPairs))
	for i := 0; i < bigPairs; i++ {
		dataLarge.Write(mmPtr0(0))    // key -> 1 MiB string
		dataLarge.Write([]byte{1, 7}) // extended type 14 (7+7 = bool), value true
	}
	rawLarge := buildCraftedSingleRecordMMDB("DBIP-Country-Lite", dataLarge.Bytes(), mapOff)
	dbLarge, err := OpenBytes(rawLarge, "crafted-large-key.mmdb")
	if err != nil {
		t.Fatalf("OpenBytes(large-key): %v", err)
	}
	start := time.Now()
	err = dbLarge.EachCountryContext(context.Background(), func(netip.Prefix, CountryCode) {})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "map key length") {
		t.Fatalf("EachCountryContext(large-key) err = %v, want map key length error", err)
	}
	if elapsed > time.Second {
		t.Fatalf("EachCountryContext(large-key) took %v, want prompt rejection (<1s)", elapsed)
	}

	// 2. 4,000 pointer keys each referencing a valid 200-byte key string (800 KiB > 256 KiB budget).
	var dataBudget bytes.Buffer
	dataBudget.Write(mmLongStr(200, 'k'))
	budgetMapOff := uint32(dataBudget.Len())
	const budgetPairs = 4000
	dataBudget.Write(mmMapHeader(budgetPairs))
	for i := 0; i < budgetPairs; i++ {
		dataBudget.Write(mmPtr0(0))
		dataBudget.Write([]byte{1, 7})
	}
	rawBudget := buildCraftedSingleRecordMMDB("DBIP-Country-Lite", dataBudget.Bytes(), budgetMapOff)
	dbBudget, err := OpenBytes(rawBudget, "crafted-budget.mmdb")
	if err != nil {
		t.Fatalf("OpenBytes(budget): %v", err)
	}
	start = time.Now()
	err = dbBudget.EachCountryContext(context.Background(), func(netip.Prefix, CountryCode) {})
	elapsed = time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "decoded payload budget") {
		t.Fatalf("EachCountryContext(budget) err = %v, want decoded payload budget error", err)
	}
	if elapsed > time.Second {
		t.Fatalf("EachCountryContext(budget) took %v, want prompt rejection (<1s)", elapsed)
	}

	// 3. Matching scalar string exceeding record payload budget is rejected before copying.
	var dataScalar bytes.Buffer
	bigValOff := uint16(dataScalar.Len())
	dataScalar.Write(mmLongStr(maxRecordBytes+64, 'V'))
	scalarMapOff := uint32(dataScalar.Len())
	dataScalar.Write(mmMap(mmStr("country_code"), mmPtr0(bigValOff)))
	rawScalar := buildCraftedSingleRecordMMDB("ipinfo_lite.mmdb", dataScalar.Bytes(), scalarMapOff)
	dbScalar, err := OpenBytes(rawScalar, "crafted-scalar.mmdb")
	if err != nil {
		t.Fatalf("OpenBytes(scalar): %v", err)
	}
	if err := dbScalar.EachCountryContext(context.Background(), func(netip.Prefix, CountryCode) {}); err == nil || !strings.Contains(err.Error(), "decoded payload budget") {
		t.Fatalf("EachCountryContext(oversized scalar) err = %v, want decoded payload budget error", err)
	}

	// 4. Context cancellation aborts EachCountryContext and EachASNContext promptly.
	fixtures := handBuiltFixtures()
	dbC, err := OpenBytes(fixtures["country4_24"], "country4_24.mmdb")
	if err != nil {
		t.Fatalf("OpenBytes(country4_24): %v", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := dbC.EachCountryContext(canceledCtx, func(netip.Prefix, CountryCode) {}); err != context.Canceled {
		t.Fatalf("EachCountryContext(canceled) = %v, want context.Canceled", err)
	}
	dbA, err := OpenBytes(fixtures["asn4_24"], "asn4_24.mmdb")
	if err != nil {
		t.Fatalf("OpenBytes(asn4_24): %v", err)
	}
	if err := dbA.EachASNContext(canceledCtx, func(netip.Prefix, uint32) {}); err != context.Canceled {
		t.Fatalf("EachASNContext(canceled) = %v, want context.Canceled", err)
	}
}
