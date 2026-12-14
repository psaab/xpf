package daemon

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/geoip"
	"github.com/psaab/xpf/pkg/logging"
)

// TestDaemonFlowExportRoutingMetadataInterimAndClose_19701 verifies #19701:
// daemon-created IPFIX interim (tracker) and final close records carry real
// IngressVRFID (IE 234), NextHopIP (IE 15/62), and local SrcAS/DstAS (IE 16/17)
// from the bounded forwarding snapshot for both IPv4 and IPv6 across distinct
// VRFs, while unknown destinations keep RFC-legal zero values.
func TestDaemonFlowExportRoutingMetadataInterimAndClose_19701(t *testing.T) {
	pc4, port4 := listenUDP(t)
	defer pc4.Close()
	pc6, port6 := listenUDP(t)
	defer pc6.Close()

	cfg := flowIPFIXConfigPorts("127.0.0.1", 0, port4)
	inst := cfg.ForwardingOptions.Sampling.Instances["s"]
	inst.FamilyInet.FlowServers = []*config.FlowServer{
		{Address: "127.0.0.1", Port: port4, Version: config.FlowServerVersionIPFIX},
	}
	inst.FamilyInet6 = &config.SamplingFamily{
		FlowServers: []*config.FlowServer{
			{Address: "127.0.0.1", Port: port6, Version: config.FlowServerVersionIPFIX},
		},
	}
	cfg.Services.FlowMonitoring.VersionIPFIX.Templates["t"].FlowActiveTimeout = 10
	cfg.RoutingOptions = config.RoutingOptionsConfig{
		AutonomousSystem: 65000,
		StaticRoutes: []*config.StaticRoute{
			{Destination: "198.51.100.0/24", NextHops: []config.NextHopEntry{{Address: "192.0.2.1"}}},
		},
		Inet6StaticRoutes: []*config.StaticRoute{
			{Destination: "2001:db8:200::/48", NextHops: []config.NextHopEntry{{Address: "2001:db8:fe::1"}}},
		},
	}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{
		{
			Name:             "vrf-blue",
			TableID:          1010,
			AutonomousSystem: 65101,
			Interfaces:       []string{"ge-0/0/1.0"},
			StaticRoutes: []*config.StaticRoute{
				{Destination: "198.51.100.0/24", NextHops: []config.NextHopEntry{{Address: "10.10.0.254"}}},
			},
			Inet6StaticRoutes: []*config.StaticRoute{
				{Destination: "2001:db8:200::/48", NextHops: []config.NextHopEntry{{Address: "2001:db8:10::fe"}}},
			},
		},
		{
			Name:             "vrf-red",
			TableID:          2020,
			AutonomousSystem: 65202,
			Interfaces:       []string{"ge-0/0/2.0"},
			StaticRoutes: []*config.StaticRoute{
				{Destination: "198.51.100.0/24", NextHops: []config.NextHopEntry{{Address: "10.20.0.254"}}},
			},
			Inet6StaticRoutes: []*config.StaticRoute{
				{Destination: "2001:db8:200::/48", NextHops: []config.NextHopEntry{{Address: "2001:db8:20::fe"}}},
			},
		},
	}
	cfg.Interfaces = config.InterfacesConfig{
		Interfaces: map[string]*config.InterfaceConfig{
			"ge-0/0/1": {
				Name: "ge-0/0/1",
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0, Addresses: []string{"10.10.1.1/24", "2001:db8:10:1::1/64"}},
				},
			},
			"ge-0/0/2": {
				Name: "ge-0/0/2",
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0, Addresses: []string{"10.20.1.1/24", "2001:db8:20:1::1/64"}},
				},
			},
		},
	}

	d := newFlowTestDaemon()
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)
	if !d.reconcileFlowExporters(cfg) {
		t.Fatal("reconcileFlowExporters failed")
	}

	// Verify both IPFIX groups received the daemon's routing MetadataEnricher
	// and check interim (CollectDueExports) records directly before testing
	// wire close records.
	b := d.ipfixFamily().bundle.Load()
	if b == nil || len(b.groups) != 2 {
		t.Fatalf("expected 2 IPFIX groups (v4+v6), got %d", len(b.groups))
	}

	openV4Blue := logging.EventRecord{
		Time: time.Unix(1_730_000_000, 0), Type: "SESSION_OPEN",
		SrcAddr: "10.10.1.50:50000", DstAddr: "198.51.100.9:443",
		ProtocolNum: 6, IngressIface: "ge-0/0/1.0", InZone: 1, OutZone: 2,
	}
	openV6Red := logging.EventRecord{
		Time: time.Unix(1_730_000_000, 0), Type: "SESSION_OPEN",
		SrcAddr: "[2001:db8:20:1::50]:50001", DstAddr: "[2001:db8:200::9]:443",
		ProtocolNum: 6, IngressIface: "ge-0/0/2.0", InZone: 1, OutZone: 2,
	}
	d.trackFlowOpen(openV4Blue)
	d.trackFlowOpen(openV6Red)

	// Drain tracker interim records after active timeout.
	dueTime := openV4Blue.Time.Add(15 * time.Second)
	var sawV4Interim, sawV6Interim bool
	for _, g := range b.groups {
		due := g.exp.CollectDueExports(dueTime)
		for _, r := range due {
			if !r.IsIPv6 {
				sawV4Interim = true
				if r.IngressVRFID != 1010 {
					t.Errorf("v4 interim IngressVRFID = %d, want 1010", r.IngressVRFID)
				}
				if !r.NextHopIP.Equal(net.IPv4(10, 10, 0, 254)) {
					t.Errorf("v4 interim NextHopIP = %v, want 10.10.0.254", r.NextHopIP)
				}
				if r.SrcAS != 65101 {
					t.Errorf("v4 interim SrcAS = %d, want 65101", r.SrcAS)
				}
			} else {
				sawV6Interim = true
				if r.IngressVRFID != 2020 {
					t.Errorf("v6 interim IngressVRFID = %d, want 2020", r.IngressVRFID)
				}
				if !r.NextHopIP.Equal(net.ParseIP("2001:db8:20::fe")) {
					t.Errorf("v6 interim NextHopIP = %v, want 2001:db8:20::fe", r.NextHopIP)
				}
				if r.SrcAS != 65202 {
					t.Errorf("v6 interim SrcAS = %d, want 65202", r.SrcAS)
				}
			}
		}
	}
	if !sawV4Interim || !sawV6Interim {
		t.Fatalf("missing interim records: v4=%v v6=%v", sawV4Interim, sawV6Interim)
	}

	// Now verify final close records over the wire on distinct VRFs (red v4 + blue v6),
	// decoding each fixed-width record in the IPFIX data set so earlier queued
	// interim records on the same UDP socket are distinguished by SrcIP.
	readRecordForSrc := func(pc *net.UDPConn, wantSetID uint16, recLen int, wantSrc net.IP) []byte {
		t.Helper()
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		for {
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("read IPFIX packet for src %v: %v", wantSrc, err)
			}
			off := 16
			for off+4 <= n {
				setID := binary.BigEndian.Uint16(buf[off : off+2])
				setLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
				if setLen < 4 || off+setLen > n {
					break
				}
				if setID == wantSetID {
					body := buf[off+4 : off+setLen]
					for rOff := 0; rOff+recLen <= len(body); rOff += recLen {
						rec := body[rOff : rOff+recLen]
						var gotSrc net.IP
						if wantSetID == 256 {
							gotSrc = net.IP(rec[0:4])
						} else {
							gotSrc = net.IP(rec[0:16])
						}
						if gotSrc.Equal(wantSrc) {
							return append([]byte(nil), rec...)
						}
					}
				}
				off += setLen
			}
		}
	}

	// Trigger close for a v4 flow in vrf-red and a v6 flow in vrf-blue.
	closeV4Red := logging.EventRecord{
		Time: time.Unix(1_730_000_020, 0), Type: "SESSION_CLOSE",
		SrcAddr: "10.20.1.99:55000", DstAddr: "198.51.100.77:443",
		ProtocolNum: 6, IngressIface: "ge-0/0/2.0", SessionPkts: 4, SessionBytes: 400,
	}
	d.ipfixFamily().closeCallback(closeV4Red, nil)
	rec4 := readRecordForSrc(pc4, 256, 140, net.IPv4(10, 20, 1, 99))
	// v4 metadata block starts at offset 74: nh4[74:78], srcAS[78:82], dstAS[82:86], vrf[86:90]
	if gotNH := net.IP(rec4[74:78]); !gotNH.Equal(net.IPv4(10, 20, 0, 254)) {
		t.Fatalf("v4 close wire NextHopIP = %v, want 10.20.0.254", gotNH)
	}
	if gotSrcAS := binary.BigEndian.Uint32(rec4[78:82]); gotSrcAS != 65202 {
		t.Fatalf("v4 close wire SrcAS = %d, want 65202", gotSrcAS)
	}
	if gotDstAS := binary.BigEndian.Uint32(rec4[82:86]); gotDstAS != 0 {
		t.Fatalf("v4 close wire unknown DstAS = %d, want 0", gotDstAS)
	}
	if gotVRF := binary.BigEndian.Uint32(rec4[86:90]); gotVRF != 2020 {
		t.Fatalf("v4 close wire IngressVRFID = %d, want 2020", gotVRF)
	}

	closeV6Blue := logging.EventRecord{
		Time: time.Unix(1_730_000_020, 0), Type: "SESSION_CLOSE",
		SrcAddr: "[2001:db8:10:1::99]:55001", DstAddr: "[2001:db8:200::77]:443",
		ProtocolNum: 6, IngressIface: "ge-0/0/1.0", SessionPkts: 4, SessionBytes: 400,
	}
	d.ipfixFamily().closeCallback(closeV6Blue, nil)
	rec6 := readRecordForSrc(pc6, 257, 200, net.ParseIP("2001:db8:10:1::99"))
	// v6 metadata block starts at offset 98: nh6[98:114], srcAS[114:118], dstAS[118:122], vrf[122:126]
	if gotNH := net.IP(rec6[98:114]); !gotNH.Equal(net.ParseIP("2001:db8:10::fe")) {
		t.Fatalf("v6 close wire NextHopIP = %v, want 2001:db8:10::fe", gotNH)
	}
	if gotSrcAS := binary.BigEndian.Uint32(rec6[114:118]); gotSrcAS != 65101 {
		t.Fatalf("v6 close wire SrcAS = %d, want 65101", gotSrcAS)
	}
	if gotVRF := binary.BigEndian.Uint32(rec6[122:126]); gotVRF != 1010 {
		t.Fatalf("v6 close wire IngressVRFID = %d, want 1010", gotVRF)
	}
}

// buildMinimalASNMMDB19701 builds a tiny valid MMDB v2 DBIP-ASN-Lite fixture
// mapping prefix -> (asn, org) so pkg/daemon tests can exercise real d.geoip
// remote DstAS enrichment without external files.
func buildMinimalASNMMDB19701(prefix string, asn uint32, org string) []byte {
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
	type node struct {
		child [2]*node
		data  int
		idx   uint32
	}
	root := &node{data: -1}
	rec := mmMap(
		mmStr("autonomous_system_number"), mmU32(asn),
		mmStr("autonomous_system_organization"), mmStr(org),
	)
	p := netip.MustParsePrefix(prefix)
	a := p.Addr().AsSlice()
	n := root
	for i := 0; i < p.Bits(); i++ {
		bit := (a[i/8] >> (7 - uint(i%8))) & 1
		if n.child[bit] == nil {
			n.child[bit] = &node{data: -1}
		}
		n = n.child[bit]
	}
	n.data = 0

	var nodes []*node
	for q := []*node{root}; len(q) > 0; {
		cur := q[0]
		q = q[1:]
		if cur.data >= 0 {
			continue
		}
		cur.idx = uint32(len(nodes))
		nodes = append(nodes, cur)
		for _, c := range cur.child {
			if c != nil {
				q = append(q, c)
			}
		}
	}
	nc := uint32(len(nodes))
	recVal := func(c *node) uint32 {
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
	for _, nd := range nodes {
		l, r := recVal(nd.child[0]), recVal(nd.child[1])
		out = append(out, byte(l>>16), byte(l>>8), byte(l), byte(r>>16), byte(r>>8), byte(r))
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, rec...)
	marker := []byte{0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}
	out = append(out, marker...)
	out = append(out, mmMap(
		mmStr("binary_format_major_version"), mmU16(2),
		mmStr("binary_format_minor_version"), mmU16(0),
		mmStr("build_epoch"), mmU64(1700000000),
		mmStr("database_type"), mmStr("DBIP-ASN-Lite"),
		mmStr("description"), mmMap(mmStr("en"), mmStr("test")),
		mmStr("ip_version"), mmU16(4),
		mmStr("languages"), mmArr(mmStr("en")),
		mmStr("node_count"), mmU32(nc),
		mmStr("record_size"), mmU16(24),
	)...)
	return out
}

// TestDaemonFlowExportRoutingReviewFolds_19701 pins the #19701 review fixes:
//  1. A unit claim (ge-0/0/0.100 in VRF 101) does NOT bleed onto sibling
//     default-VRF unit ge-0/0/0.200, while an explicit bare claim (ge-0/0/3 in
//     VRF 303) still covers its units (ge-0/0/3.50).
//  2. Directly-connected interface subnets (/24) AND authoritative cached FIB
//     hits (both connected ok=true/nh=nil and learned BGP/OSPF next-hops) take
//     precedence over static 0.0.0.0/0.
//  3. Default-VRF ingress flows exiting a non-default VRF keep IngressVRFID==0
//     (OutIface fallback is gated on InIface == "").
//  4. Remote DstAS is populated from d.geoip ASN database when loaded.
func TestDaemonFlowExportRoutingReviewFolds_19701(t *testing.T) {
	origLookup := flowRouteMetaLookup
	t.Cleanup(func() { flowRouteMetaLookup = origLookup })
	flowRouteMetaLookup = func(net.IP, int) (net.IP, uint32, bool) {
		return nil, 0, false
	}

	cfg := &config.Config{
		RoutingOptions: config.RoutingOptionsConfig{
			AutonomousSystem: 65000,
			StaticRoutes: []*config.StaticRoute{
				{Destination: "0.0.0.0/0", NextHops: []config.NextHopEntry{{Address: "192.0.2.1"}}},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{
				Name:       "vrf-vlan",
				TableID:    101,
				Interfaces: []string{"ge-0/0/0.100"},
			},
			{
				Name:       "vrf-bare",
				TableID:    303,
				Interfaces: []string{"ge-0/0/3"},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, Addresses: []string{"10.100.0.1/24"}},
						200: {Number: 200, Addresses: []string{"10.200.0.1/24"}},
					},
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						50: {Number: 50, Addresses: []string{"10.50.0.1/24"}},
					},
				},
			},
		},
	}

	d := newFlowTestDaemon()
	d.updateFlowRoutingSnapshot(cfg)

	// Load real GeoIP ASN MMDB mapping 203.0.113.0/24 -> AS 13335.
	asnPath := filepath.Join(t.TempDir(), "asn.mmdb")
	if err := os.WriteFile(asnPath, buildMinimalASNMMDB19701("203.0.113.0/24", 13335, "ExampleNet"), 0o600); err != nil {
		t.Fatalf("WriteFile ASN fixture: %v", err)
	}
	d.geoip = geoip.NewManager(nil)
	t.Cleanup(d.geoip.Close)
	if err := d.geoip.ApplyConfig(geoip.ManagerConfig{ASNDBPath: asnPath}); err != nil {
		t.Fatalf("geoip ApplyConfig: %v", err)
	}

	// 1a. Unit claim matches ge-0/0/0.100 -> VRF 101.
	frVlan := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 100, 0, 10), DstIP: net.IPv4(203, 0, 113, 9),
		InIface: "ge-0/0/0.100",
	}
	d.enrichFlowRoutingMetadata(&frVlan)
	if frVlan.IngressVRFID != 101 {
		t.Fatalf("ge-0/0/0.100 IngressVRFID = %d, want 101", frVlan.IngressVRFID)
	}
	if frVlan.DstAS != 13335 {
		t.Fatalf("remote DstAS from d.geoip = %d, want 13335", frVlan.DstAS)
	}

	// 1b. Sibling ge-0/0/0.200 stays in default VRF (0), even when exiting VRF 101!
	frSibling := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 200, 0, 10), DstIP: net.IPv4(203, 0, 113, 9),
		InIface: "ge-0/0/0.200", OutIface: "ge-0/0/0.100",
	}
	d.enrichFlowRoutingMetadata(&frSibling)
	if frSibling.IngressVRFID != 0 {
		t.Fatalf("default-VRF sibling ge-0/0/0.200 exiting VRF 101 got IngressVRFID = %d, want 0", frSibling.IngressVRFID)
	}
	// On cache miss, remote 203.0.113.9 falls back to default-VRF static /0.
	if !frSibling.NextHopIP.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("cache-miss remote NextHopIP = %v, want 192.0.2.1", frSibling.NextHopIP)
	}

	// 1c. Explicit bare claim ge-0/0/3 covers ge-0/0/3.50 -> VRF 303.
	frBare := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 50, 0, 10), DstIP: net.IPv4(203, 0, 113, 9),
		InIface: "ge-0/0/3.50",
	}
	d.enrichFlowRoutingMetadata(&frBare)
	if frBare.IngressVRFID != 303 {
		t.Fatalf("bare-claimed ge-0/0/3.50 IngressVRFID = %d, want 303", frBare.IngressVRFID)
	}

	// 2a. Connected local /24 (10.200.0.0/24) beats static 0.0.0.0/0 -> nil NextHopIP.
	frConnected := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 200, 0, 10), DstIP: net.IPv4(10, 200, 0, 42),
		InIface: "ge-0/0/0.200",
	}
	d.enrichFlowRoutingMetadata(&frConnected)
	if frConnected.NextHopIP != nil {
		t.Fatalf("connected /24 shadowed by static /0: NextHopIP = %v, want nil", frConnected.NextHopIP)
	}

	// 2b. Authoritative cached FIB hit with nh=nil (connected) beats static /0.
	flowRouteMetaLookup = func(net.IP, int) (net.IP, uint32, bool) {
		return nil, 0, true
	}
	frCachedConn := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 200, 0, 10), DstIP: net.IPv4(203, 0, 113, 9),
		InIface: "ge-0/0/0.200",
	}
	d.enrichFlowRoutingMetadata(&frCachedConn)
	if frCachedConn.NextHopIP != nil {
		t.Fatalf("authoritative cached FIB connected hit shadowed by static /0: NextHopIP = %v, want nil", frCachedConn.NextHopIP)
	}

	// 2c. Authoritative cached FIB hit with FRR BGP/OSPF gateway beats static /0.
	flowRouteMetaLookup = func(net.IP, int) (net.IP, uint32, bool) {
		return net.IPv4(198, 51, 100, 99), 0, true
	}
	frCachedBGP := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 200, 0, 10), DstIP: net.IPv4(203, 0, 113, 9),
		InIface: "ge-0/0/0.200",
	}
	d.enrichFlowRoutingMetadata(&frCachedBGP)
	if !frCachedBGP.NextHopIP.Equal(net.IPv4(198, 51, 100, 99)) {
		t.Fatalf("authoritative cached FIB BGP next-hop = %v, want 198.51.100.99", frCachedBGP.NextHopIP)
	}
}
