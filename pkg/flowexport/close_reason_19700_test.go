package flowexport

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/logging"
)

func buildRawCloseFrame19700(isV6 bool, closeReason uint8, pkts, bytes uint64) []byte {
	buf := make([]byte, int(unsafe.Sizeof(dataplane.Event{})))
	if isV6 {
		copy(buf[8:24], net.ParseIP("2001:db8:1::10").To16())
		copy(buf[24:40], net.ParseIP("2001:db8:2::20").To16())
		buf[55] = dataplane.AFInet6
	} else {
		copy(buf[8:12], net.IPv4(10, 1, 0, 10).To4())
		copy(buf[24:28], net.IPv4(198, 51, 100, 20).To4())
		buf[55] = dataplane.AFInet
	}
	binary.BigEndian.PutUint16(buf[40:42], 51000)
	binary.BigEndian.PutUint16(buf[42:44], 443)
	buf[52] = dataplane.EventTypeSessionClose
	buf[53] = 6 // TCP
	binary.LittleEndian.PutUint64(buf[56:64], pkts)
	binary.LittleEndian.PutUint64(buf[64:72], bytes)
	buf[134] = closeReason
	return buf
}

// TestIPFIXCloseReasonFromDecodedFrame_19700 pins #19700: real SESSION_CLOSE
// frames decoded via logging.DecodeRawEventRecord populate rec.CloseReason
// while leaving rec.Reason empty. IPFIX IE 136 (flowEndReason) must reflect
// idle timeout/aged-out (1), administrative clear/policy-delete (4), and
// TCP FIN/RST (3) on both IPv4 and IPv6, while preserving explicit
// evt.FlowEndReason overrides and legacy rec.Reason fallback.
func TestIPFIXCloseReasonFromDecodedFrame_19700(t *testing.T) {
	cases := []struct {
		name        string
		closeReason uint8
		wantCode    uint8
	}{
		{"idle_timeout", dataplane.CloseReasonTimeout, FlowEndReasonIdle},
		{"aged_out", dataplane.CloseReasonAgeOut, FlowEndReasonIdle},
		{"admin_clear", dataplane.CloseReasonClear, FlowEndReasonForcedEnd},
		{"policy_delete", dataplane.CloseReasonPolicyDelete, FlowEndReasonForcedEnd},
		{"tcp_fin", dataplane.CloseReasonTCPFIN, FlowEndReasonEndOfFlow},
		{"tcp_rst", dataplane.CloseReasonTCPRST, FlowEndReasonEndOfFlow},
	}

	for _, isV6 := range []bool{false, true} {
		fam := "v4"
		if isV6 {
			fam = "v6"
		}
		for _, tc := range cases {
			t.Run(fam+"_"+tc.name, func(t *testing.T) {
				frame := buildRawCloseFrame19700(isV6, tc.closeReason, 7, 700)
				rec, ok := logging.DecodeRawEventRecord(frame)
				if !ok {
					t.Fatalf("DecodeRawEventRecord failed")
				}
				if rec.Reason != "" {
					t.Fatalf("expected SESSION_CLOSE rec.Reason to be empty, got %q", rec.Reason)
				}
				if rec.CloseReason == "" || rec.CloseReason == "N/A" {
					t.Fatalf("expected non-empty CloseReason, got %q", rec.CloseReason)
				}

				conn := &goldenStubConn{}
				e := &IPFIXExporter{
					cfg:         &ExportConfig{GroupIsV6: isV6},
					sourceID:    1,
					templateSet: encodeIPFIXTemplateSetDir(false),
				}
				e.conns = goldenConns(conn)

				var srcIP, dstIP net.IP
				if isV6 {
					srcIP = net.ParseIP("2001:db8:1::10")
					dstIP = net.ParseIP("2001:db8:2::20")
				} else {
					srcIP = net.IPv4(10, 1, 0, 10)
					dstIP = net.IPv4(198, 51, 100, 20)
				}
				e.ExportSessionClose(rec, SessionCloseData{
					SrcIP: srcIP, DstIP: dstIP, SrcPort: 51000, DstPort: 443,
					Protocol: 6, IsIPv6: isV6,
				})
				e.flushBatches()

				pkts := conn.packets()
				if len(pkts) == 0 {
					t.Fatal("expected at least one IPFIX data packet")
				}
				_, sets := decodeIPFIXMessage(t, pkts[len(pkts)-1])
				wantSetID := uint16(ipfixTemplateIDv4)
				if isV6 {
					wantSetID = ipfixTemplateIDv6
				}
				var dataBody []byte
				for _, s := range sets {
					if s.id == wantSetID {
						dataBody = s.payload
						break
					}
				}
				if len(dataBody) == 0 {
					t.Fatalf("missing IPFIX data set %d", wantSetID)
				}
				// Locate IE 136 (flowEndReason) offset from record layout:
				// v4: 74 (base+biflow) + 4 (nh4) + 4 (srcAS) + 4 (dstAS) + 4 (vrf) = 90
				// v6: 98 (base+biflow) + 16 (nh6) + 4 (srcAS) + 4 (dstAS) + 4 (vrf) = 126
				ie136Off := 90
				if isV6 {
					ie136Off = 126
				}
				if got := dataBody[ie136Off]; got != tc.wantCode {
					t.Fatalf("%s/%s: wire IE 136 (flowEndReason) = %d, want %d (CloseReason=%q)",
						fam, tc.name, got, tc.wantCode, rec.CloseReason)
				}
			})
		}
	}
}

// TestIPFIXCloseReasonExplicitOverrideAndTrackerPreserved_19700 ensures an
// explicit evt.FlowEndReason override (e.g. tracker active/idle) takes
// precedence over rec.CloseReason and legacy rec.Reason still works.
func TestIPFIXCloseReasonExplicitOverrideAndTrackerPreserved_19700(t *testing.T) {
	frame := buildRawCloseFrame19700(false, dataplane.CloseReasonClear, 5, 500)
	rec, ok := logging.DecodeRawEventRecord(frame)
	if !ok {
		t.Fatal("DecodeRawEventRecord failed")
	}
	e := &IPFIXExporter{}
	fr, _ := e.buildFlowRecord(rec, SessionCloseData{
		SrcIP:         net.IPv4(10, 0, 0, 1),
		DstIP:         net.IPv4(10, 0, 0, 2),
		FlowEndReason: FlowEndReasonActive,
	}, true)
	if fr.FlowEndReason != FlowEndReasonActive {
		t.Fatalf("explicit FlowEndReason override lost: got %d, want %d", fr.FlowEndReason, FlowEndReasonActive)
	}

	// Legacy/synthetic record with rec.Reason populated and CloseReason empty.
	synth := logging.EventRecord{
		Time:        time.Unix(1_730_000_000, 0),
		Type:        "SESSION_CLOSE",
		Reason:      "idle timeout",
		ProtocolNum: 6,
		SessionPkts: 1,
	}
	fr2, _ := e.buildFlowRecord(synth, SessionCloseData{
		SrcIP: net.IPv4(10, 0, 0, 1),
		DstIP: net.IPv4(10, 0, 0, 2),
	}, true)
	if fr2.FlowEndReason != FlowEndReasonIdle {
		t.Fatalf("legacy rec.Reason fallback = %d, want %d", fr2.FlowEndReason, FlowEndReasonIdle)
	}
}
