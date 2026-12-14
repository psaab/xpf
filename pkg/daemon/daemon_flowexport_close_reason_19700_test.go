package daemon

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/flowexport"
)

func buildCloseFrameWithReason19700(isV6 bool, reason uint8, pkts, bytes uint64) []byte {
	buf := make([]byte, int(unsafe.Sizeof(dataplane.Event{})))
	if isV6 {
		copy(buf[8:24], net.ParseIP("2001:db8:a::1").To16())
		copy(buf[24:40], net.ParseIP("2001:db8:b::2").To16())
		buf[55] = dataplane.AFInet6
	} else {
		copy(buf[8:12], net.IPv4(10, 10, 0, 1).To4())
		copy(buf[24:28], net.IPv4(198, 51, 100, 2).To4())
		buf[55] = dataplane.AFInet
	}
	binary.BigEndian.PutUint16(buf[40:42], 42000)
	binary.BigEndian.PutUint16(buf[42:44], 443)
	binary.LittleEndian.PutUint16(buf[48:50], 1)
	binary.LittleEndian.PutUint16(buf[50:52], 2)
	buf[52] = dataplane.EventTypeSessionClose
	buf[53] = 6
	binary.LittleEndian.PutUint64(buf[56:64], pkts)
	binary.LittleEndian.PutUint64(buf[64:72], bytes)
	buf[134] = reason
	return buf
}

// TestDaemonFlowExportCloseReasonWire_19700 drives real binary SESSION_CLOSE
// frames through Daemon.eventReader.ProcessRawEvent -> flowFamily.closeCallback
// -> IPFIX wire output and verifies IE 136 distinguishes idle timeout (1),
// administrative clear (4), and TCP FIN (3) on both IPv4 and IPv6.
func TestDaemonFlowExportCloseReasonWire_19700(t *testing.T) {
	pc4, port4 := listenUDP(t)
	defer pc4.Close()
	pc6, port6 := listenUDP(t)
	defer pc6.Close()

	cfg := flowIPFIXConfigPorts("127.0.0.1", 0, port4)
	inst := cfg.ForwardingOptions.Sampling.Instances["s"]
	// IPFIX only for both inet and inet6.
	inst.FamilyInet.FlowServers = []*config.FlowServer{
		{Address: "127.0.0.1", Port: port4, Version: config.FlowServerVersionIPFIX},
	}
	inst.FamilyInet6 = &config.SamplingFamily{
		FlowServers: []*config.FlowServer{
			{Address: "127.0.0.1", Port: port6, Version: config.FlowServerVersionIPFIX},
		},
	}

	d := newFlowTestDaemon()
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)
	if !d.reconcileFlowExporters(cfg) {
		t.Fatal("reconcileFlowExporters failed")
	}

	readIE136 := func(pc *net.UDPConn, wantSetID uint16, ie136Off int) uint8 {
		t.Helper()
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("read IPFIX packet: %v", err)
			}
			if n < 20 {
				continue
			}
			off := 16
			for off+4 <= n {
				setID := binary.BigEndian.Uint16(buf[off : off+2])
				setLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
				if setLen < 4 || off+setLen > n {
					break
				}
				if setID == wantSetID && setLen-4 > ie136Off {
					return buf[off+4+ie136Off]
				}
				off += setLen
			}
		}
	}

	cases := []struct {
		name     string
		reason   uint8
		wantCode uint8
	}{
		{"idle", dataplane.CloseReasonTimeout, flowexport.FlowEndReasonIdle},
		{"clear", dataplane.CloseReasonClear, flowexport.FlowEndReasonForcedEnd},
		{"fin", dataplane.CloseReasonTCPFIN, flowexport.FlowEndReasonEndOfFlow},
	}
	for _, tc := range cases {
		// IPv4
		raw4 := buildCloseFrameWithReason19700(false, tc.reason, 5, 500)
		feedOpenThenClose15946(t, d, raw4)
		if got := readIE136(pc4, 256, 90); got != tc.wantCode {
			t.Fatalf("v4 %s: wire IE 136 = %d, want %d", tc.name, got, tc.wantCode)
		}
		// IPv6
		raw6 := buildCloseFrameWithReason19700(true, tc.reason, 5, 500)
		feedOpenThenClose15946(t, d, raw6)
		if got := readIE136(pc6, 257, 126); got != tc.wantCode {
			t.Fatalf("v6 %s: wire IE 136 = %d, want %d", tc.name, got, tc.wantCode)
		}
	}
}
