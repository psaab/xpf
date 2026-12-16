package policymatch

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/geoip"
)

type testMMNode struct {
	child [2]*testMMNode
	data  int
	idx   uint32
}

func buildTestMMDB20274(t *testing.T, dbType string, ipVersion uint16, entries map[string][]byte) string {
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

	root := &testMMNode{data: -1}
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
				n.child[bit] = &testMMNode{data: -1}
			}
			n = n.child[bit]
		}
		n.data = off
	}
	var nodes []*testMMNode
	queue := []*testMMNode{root}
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
	recVal := func(c *testMMNode) uint32 {
		switch {
		case c == nil:
			return nc
		case c.data >= 0:
			return nc + 16 + uint32(c.data)
		default:
			return c.idx
		}
	}
	var out bytes.Buffer
	for _, n := range nodes {
		l := recVal(n.child[0])
		r := recVal(n.child[1])
		out.Write([]byte{
			byte(l >> 16), byte(l >> 8), byte(l),
			byte(r >> 16), byte(r >> 8), byte(r),
		})
	}
	out.Write(make([]byte, 16))
	out.Write(data)
	out.WriteString("\xab\xcd\xefMaxMind.com")
	out.Write(mmMap(
		mmStr("binary_format_major_version"), mmU16(2),
		mmStr("binary_format_minor_version"), mmU16(0),
		mmStr("build_epoch"), mmU64(1700000000),
		mmStr("database_type"), mmStr(dbType),
		mmStr("description"), mmMap(mmStr("en"), mmStr("test")),
		mmStr("ip_version"), mmU16(ipVersion),
		mmStr("languages"), mmArr(mmStr("en")),
		mmStr("node_count"), mmU32(nc),
		mmStr("record_size"), mmU16(24),
	))
	p := filepath.Join(t.TempDir(), dbType+".mmdb")
	if err := os.WriteFile(p, out.Bytes(), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return p
}

func mmCountryRec20274(iso string) []byte {
	mmStr := func(s string) []byte { return append([]byte{2<<5 | byte(len(s))}, s...) }
	mmMap := func(kv ...[]byte) []byte {
		b := []byte{7<<5 | byte(len(kv)/2)}
		for _, x := range kv {
			b = append(b, x...)
		}
		return b
	}
	return mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr(iso)))
}

func mmASNRec20274(asn uint32) []byte {
	mmStr := func(s string) []byte { return append([]byte{2<<5 | byte(len(s))}, s...) }
	mmU32 := func(v uint32) []byte { return []byte{6<<5 | 4, byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }
	mmMap := func(kv ...[]byte) []byte {
		b := []byte{7<<5 | byte(len(kv)/2)}
		for _, x := range kv {
			b = append(b, x...)
		}
		return b
	}
	return mmMap(mmStr("autonomous_system_number"), mmU32(asn))
}

// TestGeoIPViewAndTableTransitionParity_20274 pins #20274:
// The production LookupView path (NewGeoIPSnapshotFromView) and table path
// (NewGeoIPSnapshotFromTable) must agree identically with userspace-dp on
// IPv6 transition ranges (6to4, Teredo, non-zero IPv4-compatible, IPv4-mapped)
// for IPv4-only DBs, while preserving explicit IPv6 prefix precedence over
// transition fallbacks.
func TestGeoIPViewAndTableTransitionParity_20274(t *testing.T) {
	// 1. IPv4-only country + IPv4-only ASN databases.
	c4Path := buildTestMMDB20274(t, "DBIP-Country-Lite", 4, map[string][]byte{
		"8.8.8.0/24": mmCountryRec20274("US"),
	})
	a4Path := buildTestMMDB20274(t, "DBIP-ASN-Lite", 4, map[string][]byte{
		"8.8.8.0/24": mmASNRec20274(15169),
	})

	mgr4 := geoip.NewManager(nil)
	t.Cleanup(mgr4.Close)
	if err := mgr4.ApplyConfig(geoip.ManagerConfig{
		CountryDBPath: c4Path,
		ASNDBPath:     a4Path,
	}); err != nil {
		t.Fatalf("ApplyConfig(v4-only): %v", err)
	}

	viewSnap := NewGeoIPSnapshotFromView(mgr4.LookupView)
	tableSnap := NewGeoIPSnapshotFromTable(mgr4.Snapshot())

	vectors := []struct {
		name            string
		ip              string
		wantCC          string
		wantHasCC       bool
		wantASN         uint32
		wantHasAS       bool
		wantPolicyMatch bool // #16803 intentionally drops v4-mapped/v4-compat ingress tuples before policy eval
	}{
		{"plain_v4", "8.8.8.8", "US", true, 15169, true, true},
		{"6to4", "2002:0808:0808::1", "US", true, 15169, true, true},
		{"teredo", "2001:0000:0808:0808::1", "US", true, 15169, true, true},
		{"v4_compat_nonzero", "::8.8.8.8", "US", true, 15169, true, false},
		{"v4_mapped", "::ffff:8.8.8.8", "US", true, 15169, true, false},
		{"unspecified_zero", "::", "", false, 0, false, false},
		{"unrelated_v6", "2001:db8::1", "", false, 0, false, false},
	}

	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"untrust": {Name: "untrust"},
		"trust":   {Name: "trust"},
	}
	cfg.Security.DefaultPolicy = config.PolicyDeny
	cfg.Security.Policies = []*config.ZonePairPolicies{{
		FromZone: "untrust",
		ToZone:   "trust",
		Policies: []*config.Policy{{
			Name:   "allow-us-as15169",
			Action: config.PolicyPermit,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
				SourceCountries:      []string{"US"},
				SourceASNs:           []uint32{15169},
			},
		}},
	}}

	for _, tc := range vectors {
		ip := net.ParseIP(tc.ip)
		vCC, vHasCC, vASN, vHasAS := viewSnap.Lookup(ip)
		tCC, tHasCC, tASN, tHasAS := tableSnap.Lookup(ip)
		if vCC != tc.wantCC || vHasCC != tc.wantHasCC || vASN != tc.wantASN || vHasAS != tc.wantHasAS {
			t.Errorf("%s viewSnap.Lookup(%s) = (%q,%v,%d,%v), want (%q,%v,%d,%v)",
				tc.name, tc.ip, vCC, vHasCC, vASN, vHasAS, tc.wantCC, tc.wantHasCC, tc.wantASN, tc.wantHasAS)
		}
		if vCC != tCC || vHasCC != tHasCC || vASN != tASN || vHasAS != tHasAS {
			t.Errorf("%s view vs table mismatch for %s: view=(%q,%v,%d,%v) table=(%q,%v,%d,%v)",
				tc.name, tc.ip, vCC, vHasCC, vASN, vHasAS, tCC, tHasCC, tASN, tHasAS)
		}

		dst := net.ParseIP("2001:db8::99")
		if tc.name == "plain_v4" {
			dst = net.ParseIP("10.0.0.1")
		}
		qView := Query{
			FromZone: "untrust", ToZone: "trust",
			SrcIP: ip, DstIP: dst,
			Protocol: "tcp", DstPort: PortPtr(443),
			GeoIP: viewSnap,
		}
		qTable := qView
		qTable.GeoIP = tableSnap
		rv := Match(cfg, qView)
		rt := Match(cfg, qTable)
		if rv.Matched != rt.Matched || rv.PolicyName != rt.PolicyName || rv.Action != rt.Action {
			t.Errorf("%s policy match view vs table mismatch: view=%+v table=%+v", tc.name, rv, rt)
		}
		if rv.Matched != tc.wantPolicyMatch {
			t.Errorf("%s policy match matched=%v, want %v", tc.name, rv.Matched, tc.wantPolicyMatch)
		}
	}

	// 2. Explicit IPv6 prefix takes precedence over transition fallback, while
	//    ASN independently falls back to IPv4 when only IPv4 ASN exists.
	c6Path := buildTestMMDB20274(t, "GeoLite2-Country", 6, map[string][]byte{
		"::8.8.8.0/120":       mmCountryRec20274("US"),
		"2002:0808:0808::/48": mmCountryRec20274("DE"),
	})
	mgr6 := geoip.NewManager(nil)
	t.Cleanup(mgr6.Close)
	if err := mgr6.ApplyConfig(geoip.ManagerConfig{
		CountryDBPath: c6Path,
		ASNDBPath:     a4Path,
	}); err != nil {
		t.Fatalf("ApplyConfig(explicit v6 + v4 ASN): %v", err)
	}
	view6 := NewGeoIPSnapshotFromView(mgr6.LookupView)
	table6 := NewGeoIPSnapshotFromTable(mgr6.Snapshot())

	for _, tc := range []struct {
		ip      string
		wantCC  string
		wantASN uint32
	}{
		{"2002:0808:0808::1", "DE", 15169},      // explicit v6 DE wins over v4 US; ASN falls back to v4 15169
		{"2001:0000:0808:0808::1", "US", 15169}, // Teredo misses explicit v6, falls back to v4 US + 15169
	} {
		ip := net.ParseIP(tc.ip)
		vCC, vHasCC, vASN, vHasAS := view6.Lookup(ip)
		tCC, tHasCC, tASN, tHasAS := table6.Lookup(ip)
		if !vHasCC || vCC != tc.wantCC || !vHasAS || vASN != tc.wantASN {
			t.Errorf("explicit-v6 view(%s) = (%q,%v,%d,%v), want (%q,true,%d,true)",
				tc.ip, vCC, vHasCC, vASN, vHasAS, tc.wantCC, tc.wantASN)
		}
		if vCC != tCC || vHasCC != tHasCC || vASN != tASN || vHasAS != tHasAS {
			t.Errorf("explicit-v6 view vs table(%s): view=(%q,%v,%d,%v) table=(%q,%v,%d,%v)",
				tc.ip, vCC, vHasCC, vASN, vHasAS, tCC, tHasCC, tASN, tHasAS)
		}
	}
}
