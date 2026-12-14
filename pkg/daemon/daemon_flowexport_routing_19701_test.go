package daemon

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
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
