package userspace

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
)

func buildMPLSTestPacket20445(ethertype uint16, label uint32) []byte {
	// Ethernet (14) + MPLS LSE (4) + minimal IPv4 payload (20) = 38 bytes
	// (padded to 60 bytes so XDP_TEST_RUN accepts the frame cleanly).
	pkt := make([]byte, 60)
	// dst MAC, src MAC
	copy(pkt[0:6], []byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01})
	copy(pkt[6:12], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x02})
	binary.BigEndian.PutUint16(pkt[12:14], ethertype)
	// MPLS label stack entry: 20-bit label, TC=0, S=1 (bottom of stack), TTL=64.
	lse := ((label & 0xfffff) << 12) | (1 << 8) | 64
	binary.BigEndian.PutUint32(pkt[14:18], lse)
	// Minimal IPv4 header inside the MPLS payload.
	pkt[18] = 0x45
	binary.BigEndian.PutUint16(pkt[20:22], 20)
	pkt[26] = 64
	pkt[27] = 17
	copy(pkt[30:34], []byte{198, 51, 100, 10})
	copy(pkt[34:38], []byte{203, 0, 113, 20})
	return pkt
}

// #20445: MPLS unicast (0x8847) and multicast (0x8848) frames parsed as AF_MPLS
// must NOT be treated as local destinations by `xpf_global_is_local_destination`.
// Before #20445, `_ => 1` made every degraded shim mode (ctrl-disabled,
// binding-missing, binding-not-ready, heartbeat-missing, heartbeat-stale, and
// redirect-err) classify MPLS as local-control and return XDP_PASS
// (`pass_to_kernel`) instead of failing closed with `XDP_DROP` + `transit_drop`.
func TestUserspaceXDPMPLSDegradedDropsTransit20445(t *testing.T) {
	ethertypes := []struct {
		name      string
		ethertype uint16
	}{
		{name: "unicast_0x8847", ethertype: 0x8847},
		{name: "multicast_0x8848", ethertype: 0x8848},
	}

	modes := []struct {
		name     string
		setup    func(*testing.T, *ebpf.Collection)
		wantStat string
	}{
		{
			name: "ctrl_disabled",
			setup: func(t *testing.T, coll *ebpf.Collection) {
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled:            0,
					MetadataVersion:    userspaceMetadataVersion,
					Workers:            1,
					QueueCount:         1,
					HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				updateUserspaceXDPTestIngress(t, coll, userspaceXDPTestRunIfindex(t))
			},
			wantStat: "ctrl_disabled",
		},
		{
			name: "binding_missing",
			setup: func(t *testing.T, coll *ebpf.Collection) {
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled:            1,
					MetadataVersion:    userspaceMetadataVersion,
					Workers:            1,
					QueueCount:         1,
					HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				updateUserspaceXDPTestIngress(t, coll, userspaceXDPTestRunIfindex(t))
			},
			wantStat: "binding_missing",
		},
		{
			name: "binding_not_ready",
			setup: func(t *testing.T, coll *ebpf.Collection) {
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled:            1,
					MetadataVersion:    userspaceMetadataVersion,
					Workers:            1,
					QueueCount:         1,
					HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				updateUserspaceXDPTestIngress(t, coll, userspaceXDPTestRunIfindex(t))
				updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
					Slot:  0,
					Flags: 2, // registered, not ready (USERSPACE_BINDING_READY unset)
				})
			},
			wantStat: "binding_not_ready",
		},
		{
			name: "heartbeat_missing",
			setup: func(t *testing.T, coll *ebpf.Collection) {
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled:            1,
					MetadataVersion:    userspaceMetadataVersion,
					Workers:            1,
					QueueCount:         1,
					HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				updateUserspaceXDPTestIngress(t, coll, userspaceXDPTestRunIfindex(t))
				updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
					Slot:  999999, // out-of-bounds heartbeat slot -> USERSPACE_HEARTBEAT.get returns None
					Flags: userspaceBindingReady,
				})
			},
			wantStat: "heartbeat_missing",
		},
		{
			name: "heartbeat_stale",
			setup: func(t *testing.T, coll *ebpf.Collection) {
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled:            1,
					MetadataVersion:    userspaceMetadataVersion,
					Workers:            1,
					QueueCount:         1,
					HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				updateUserspaceXDPTestIngress(t, coll, userspaceXDPTestRunIfindex(t))
				updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
					Slot:  0,
					Flags: userspaceBindingReady,
				})
				updateUserspaceXDPTestMap(t, coll, mapNameUserspaceHeartbeat, uint32(0), uint64(1))
			},
			wantStat: "heartbeat_stale",
		},
		{
			name: "redirect_err",
			setup: func(t *testing.T, coll *ebpf.Collection) {
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled:            1,
					MetadataVersion:    userspaceMetadataVersion,
					Workers:            1,
					QueueCount:         1,
					HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				updateUserspaceXDPTestIngress(t, coll, userspaceXDPTestRunIfindex(t))
				updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
					Slot:  0,
					Flags: userspaceBindingReady,
				})
				updateUserspaceXDPTestHeartbeat(t, coll, 0)
			},
			wantStat: "redirect_err",
		},
	}

	for _, et := range ethertypes {
		for _, mode := range modes {
			t.Run(et.name+"/"+mode.name, func(t *testing.T) {
				coll := loadUserspaceXDPTestCollection(t)
				mode.setup(t, coll)
				pkt := buildMPLSTestPacket20445(et.ethertype, 100)
				got := runUserspaceXDPTestPacket(t, coll, pkt)
				if got != xdpActionDrop {
					t.Fatalf("MPLS %s under %s: XDP action = %d, want XDP_DROP (%d); stats=%s",
						et.name, mode.name, got, xdpActionDrop, userspaceXDPDegradedPathStatsSummary(t, coll))
				}
				assertUserspaceXDPDegradedPathStat(t, coll, mode.wantStat)
				assertUserspaceXDPDegradedPathStat(t, coll, "transit_drop")
				assertUserspaceXDPDegradedPathStatAbsent(t, coll, "pass_to_kernel")
			})
		}
	}
}
