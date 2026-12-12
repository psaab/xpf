package userspace

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
)

// #16009: live-kernel BPF_PROG_TEST_RUN verification of the XDP shim's
// host-bound stateless malformed-packet screen gate across all IPv4 and IPv6
// attacks, benign negative controls, profile/alarm/unresolved semantics,
// transit K4 non-drop controls, and all 11 terminal kernel-PASS arms.

const (
	hsTestSessionActionPassToKernel uint8 = 2
	hsTestZoneID                    uint32 = 16009
)

func hsBuildEthV4(src, dst [4]byte, opts []byte, totalLen uint16, fragField uint16, proto byte, payload []byte) []byte {
	ihl := 20 + len(opts)
	pkt := make([]byte, 14+ihl+len(payload))
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)
	pkt[14] = byte(0x40 | (ihl / 4))
	binary.BigEndian.PutUint16(pkt[16:18], totalLen)
	binary.BigEndian.PutUint16(pkt[20:22], fragField)
	pkt[22] = 64
	pkt[23] = proto
	copy(pkt[26:30], src[:])
	copy(pkt[30:34], dst[:])
	copy(pkt[34:34+len(opts)], opts)
	copy(pkt[34+len(opts):], payload)
	return pkt
}

func hsBuildEthV6(src, dst [16]byte, payloadLen uint16, firstNH, hopLimit byte, body []byte) []byte {
	pkt := make([]byte, 14+40+len(body))
	binary.BigEndian.PutUint16(pkt[12:14], 0x86dd)
	pkt[14] = 0x60
	binary.BigEndian.PutUint16(pkt[18:20], payloadLen)
	pkt[20] = firstNH
	pkt[21] = hopLimit
	copy(pkt[22:38], src[:])
	copy(pkt[38:54], dst[:])
	copy(pkt[54:], body)
	return pkt
}

func hsTCPHdr(srcPort, dstPort uint16, flags byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:2], srcPort)
	binary.BigEndian.PutUint16(h[2:4], dstPort)
	h[12] = 5 << 4
	h[13] = flags
	return h
}

func hsSetupReadyShim(t *testing.T, coll *ebpf.Collection, ctrlFlags uint32) uint32 {
	t.Helper()
	updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
		Enabled:            1,
		MetadataVersion:    userspaceMetadataVersion,
		Workers:            1,
		QueueCount:         1,
		Flags:              ctrlFlags,
		HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
	})
	ifindex := userspaceXDPTestRunIfindex(t)
	updateUserspaceXDPTestIngress(t, coll, ifindex)
	updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
		Slot:  0,
		Flags: userspaceBindingReady,
	})
	updateUserspaceXDPTestHeartbeat(t, coll, 0)
	return ifindex
}

func hsSeedZone(t *testing.T, coll *ebpf.Collection, ifindex uint32, mask uint16, publishRow bool) {
	t.Helper()
	updateUserspaceXDPTestMap(t, coll, mapNameUserspaceWgIngressZones, userspaceWGIngressZoneKey{
		Ifindex: ifindex, VLANID: userspaceWGUnTaggedVLANID,
	}, hsTestZoneID)
	updateUserspaceXDPTestMap(t, coll, mapNameUserspaceLandScreen, hsTestZoneID, landScreenPass)
	if publishRow {
		updateUserspaceXDPTestMap(t, coll, mapNameUserspaceHostScreen, hsTestZoneID, mask)
	}
}

func TestUserspaceXDPHostScreenAttacksAndControls16009(t *testing.T) {
	peer4 := [4]byte{198, 51, 100, 10}
	local4 := [4]byte{192, 0, 2, 1}
	transit4 := [4]byte{203, 0, 113, 99}
	peer6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10}
	local6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}

	lsrrOpt := []byte{131, 7, 4, 1, 2, 3, 4, 0}
	ssrrOpt := []byte{137, 7, 4, 1, 2, 3, 4, 1}
	benignRAOpt := []byte{148, 4, 0, 0}
	malformedBeforeLSRR := []byte{0x44, 0x01, 131, 7, 4, 1, 2, 3, 4, 0, 0, 0}
	malformedAfterLSRR := []byte{131, 7, 4, 1, 2, 3, 4, 0x44, 0x01, 0, 0, 0}

	tcpAck := hsTCPHdr(40000, 443, 0x10)
	tcpSyn := hsTCPHdr(40000, 443, 0x02)
	tcpSynFin := hsTCPHdr(40000, 443, 0x13)
	tcpNoFlag := hsTCPHdr(40000, 443, 0x00)
	tcpECNOnly := hsTCPHdr(40000, 443, 0xC0)
	tcpFinNoAck := hsTCPHdr(40000, 443, 0x01)
	tcpWinNuke := hsTCPHdr(40000, 139, 0x30)
	tcpUrg443 := hsTCPHdr(40000, 443, 0x30)
	icmpEcho := []byte{8, 0, 0, 0, 0, 1, 0, 1}
	icmpv6Echo := []byte{128, 0, 0, 0, 0, 1, 0, 1}

	// Helper to build IPv6 RH packet.
	v6RH := func(rhType byte) []byte {
		body := append([]byte{6, 0, rhType, 0, 0, 0, 0, 0}, tcpAck...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 43, 64, body)
	}
	// IPv6 ICMPv6 non-first fragment.
	v6ICMPNonFirst := func() []byte {
		body := append([]byte{58, 0, 0, 0x08, 0, 0, 0, 1}, make([]byte, 8)...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 ICMPv6 first fragment (8B payload).
	v6ICMPFirst := func() []byte {
		body := append([]byte{58, 0, 0, 0x01, 0, 0, 0, 1}, icmpv6Echo...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 POD: offset 0xFFF8 (65528) + data_len 8 = 65536 > 65535.
	v6POD := func() []byte {
		body := append([]byte{17, 0, 0xFF, 0xF8, 0, 0, 0, 1}, make([]byte, 8)...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 teardrop: first fragment M=1, off=0, 12B UDP (12 % 8 == 4 != 0).
	v6TeardropFirst := func() []byte {
		udp12 := make([]byte, 12)
		binary.BigEndian.PutUint16(udp12[0:2], 40000)
		binary.BigEndian.PutUint16(udp12[2:4], 443)
		binary.BigEndian.PutUint16(udp12[4:6], 12)
		body := append([]byte{17, 0, 0, 0x01, 0, 0, 0, 1}, udp12...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 teardrop: non-first fragment M=1, off=8, 4B payload (4 % 8 != 0).
	v6TeardropNonFirst := func() []byte {
		body := append([]byte{17, 0, 0, 0x09, 0, 0, 0, 1}, make([]byte, 4)...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 atomic fragment (off=0, M=0) carrying ICMPv6 -> NOT a fragment.
	v6Atomic := func() []byte {
		body := append([]byte{58, 0, 0, 0x00, 0, 0, 0, 1}, icmpv6Echo...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 [Atomic][Non-atomic off=8, M=0, nh=58] -> non-atomic governs, drops ICMP-frag.
	v6AtomicThenReal := func() []byte {
		body := []byte{44, 0, 0, 0, 0, 0, 0, 1, 58, 0, 0, 0x08, 0, 0, 0, 2}
		body = append(body, make([]byte, 8)...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 duplicate non-atomic [M=1, off=0][M=1, off=8, nh=17] -> parse_err drop.
	v6DupNonAtomic := func() []byte {
		body := []byte{44, 0, 0, 0x01, 0, 0, 0, 1, 17, 0, 0, 0x09, 0, 0, 0, 2}
		body = append(body, make([]byte, 8)...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 AH + fragmented ICMPv6 -> AH suppresses ICMP-frag (#10729).
	v6AHFragICMP := func() []byte {
		ah := []byte{44, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		frag := append([]byte{58, 0, 0, 0x08, 0, 0, 0, 5}, make([]byte, 8)...)
		body := append(ah, frag...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 51, 64, body)
	}()

	type testCase struct {
		name         string
		pkt          []byte
		v6           bool
		resolveZone  bool
		publishRow   bool
		mask         uint16
		transit      bool
		wantAction   uint32
		wantStats    []string
		absentStats  []string
	}

	cases := []testCase{
		// --- IPv4 attacks ---
		{
			name:        "v4 teardrop offset-0 MF=1 4B payload drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 24, 0x2000, 17, make([]byte, 4)),
			resolveZone: true, publishRow: true, mask: hostScreenTeardrop,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop", "transit_drop"},
			absentStats: []string{"host_screen_alarm", "pass_to_kernel"},
		},
		{
			name:        "v4 teardrop zero-payload last frag drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 20, 0x0001, 17, nil),
			resolveZone: true, publishRow: true, mask: hostScreenTeardrop,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 legal 4B last frag passes (#9426)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 24, 0x0001, 17, make([]byte, 4)),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "v4 POD offset 0x1FFF drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 28, 0x1FFF, 17, make([]byte, 8)),
			resolveZone: true, publishRow: true, mask: hostScreenPingDeath,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 POD exact 65535 passes",
			pkt:         hsBuildEthV4(peer4, local4, nil, 31, 0x1FFC, 17, make([]byte, 11)),
			resolveZone: true, publishRow: true, mask: hostScreenPingDeath,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 ICMP first fragment drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 28, 0x2000, 1, icmpEcho),
			resolveZone: true, publishRow: true, mask: hostScreenICMPFrag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 ICMP non-first fragment drops (wire_proto not sentinel 255)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 28, 0x0001, 1, make([]byte, 8)),
			resolveZone: true, publishRow: true, mask: hostScreenICMPFrag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 SYN first fragment drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 44, 0x2000, 6, append(append([]byte(nil), tcpSyn...), make([]byte, 4)...)),
			resolveZone: true, publishRow: true, mask: hostScreenSynFrag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 whole SYN passes syn-frag",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpSyn),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 tiny declared TCP first frag drops on zero-mask flood row (#16007)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 28, 0x2000, 6, []byte{0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1}),
			resolveZone: true, publishRow: true, mask: 0,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
			absentStats: []string{"host_screen_alarm"},
		},
		{
			name:        "v4 tiny declared TCP first frag drops ignoring ALARM_ONLY (#16007)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 28, 0x2000, 6, []byte{0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1}),
			resolveZone: true, publishRow: true, mask: hostScreenConservativeDefault | hostScreenAlarmOnly,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
			absentStats: []string{"host_screen_alarm"},
		},
		{
			name:        "v4 tiny declared TCP first frag passes when unscreened (no row)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 28, 0x2000, 6, []byte{0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1}),
			resolveZone: true, publishRow: false,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 LSRR drops when source-route enabled",
			pkt:         hsBuildEthV4(peer4, local4, lsrrOpt, 48, 0, 6, tcpAck),
			resolveZone: true, publishRow: true, mask: hostScreenSourceRoute,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 LSRR passes when source-route disabled",
			pkt:         hsBuildEthV4(peer4, local4, lsrrOpt, 48, 0, 6, tcpAck),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenSourceRoute,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 SSRR drops when source-route enabled",
			pkt:         hsBuildEthV4(peer4, local4, ssrrOpt, 48, 0, 6, tcpAck),
			resolveZone: true, publishRow: true, mask: hostScreenSourceRoute,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 benign Router-Alert option passes",
			pkt:         hsBuildEthV4(peer4, local4, benignRAOpt, 44, 0, 6, tcpAck),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 malformed option before LSRR drops on zero-mask row (#4543)",
			pkt:         hsBuildEthV4(peer4, local4, malformedBeforeLSRR, 52, 0, 6, tcpAck),
			resolveZone: true, publishRow: true, mask: 0,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 malformed option after LSRR drops ignoring ALARM_ONLY (#15947)",
			pkt:         hsBuildEthV4(peer4, local4, malformedAfterLSRR, 52, 0, 6, tcpAck),
			resolveZone: true, publishRow: true, mask: hostScreenConservativeDefault | hostScreenAlarmOnly,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
			absentStats: []string{"host_screen_alarm"},
		},
		{
			name:        "v4 TCP SYN+FIN drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpSynFin),
			resolveZone: true, publishRow: true, mask: hostScreenSynFin,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 TCP no-flag drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpNoFlag),
			resolveZone: true, publishRow: true, mask: hostScreenNoFlag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 TCP ECN-only null-scan drops (#19471)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpECNOnly),
			resolveZone: true, publishRow: true, mask: hostScreenNoFlag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 TCP FIN-no-ACK drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpFinNoAck),
			resolveZone: true, publishRow: true, mask: hostScreenFinNoAck,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 TCP WinNuke drops",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpWinNuke),
			resolveZone: true, publishRow: true, mask: hostScreenWinNuke,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 TCP URG|ACK to port 443 passes WinNuke",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpUrg443),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 clean TCP ACK passes with zero screen stats",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpAck),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},

		// --- IPv6 attacks & controls ---
		{
			name:        "v6 RH0 drops",
			pkt:         v6RH(0), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenSourceRoute,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 RH1 drops",
			pkt:         v6RH(1), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenSourceRoute,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 RH2 passes",
			pkt:         v6RH(2), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 ICMPv6 non-first fragment drops",
			pkt:         v6ICMPNonFirst, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenICMPFrag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 ICMPv6 first fragment drops",
			pkt:         v6ICMPFirst, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenICMPFrag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 POD drops",
			pkt:         v6POD, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenPingDeath,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 teardrop first frag 12B drops",
			pkt:         v6TeardropFirst, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenTeardrop,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 teardrop non-first frag 4B drops",
			pkt:         v6TeardropNonFirst, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenTeardrop,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 atomic fragment passes all fragment checks",
			pkt:         v6Atomic, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 atomic then non-atomic ICMPv6 drops via governing header",
			pkt:         v6AtomicThenReal, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenICMPFrag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 duplicate non-atomic drops on zero-mask row (#14325)",
			pkt:         v6DupNonAtomic, v6: true,
			resolveZone: true, publishRow: true, mask: 0,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 AH suppresses ICMP-fragment (#10729)",
			pkt:         v6AHFragICMP, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenICMPFrag,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 TCP SYN+FIN drops",
			pkt:         hsBuildEthV6(peer6, local6, 20, 6, 64, tcpSynFin), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenSynFin,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},

		// --- Disposition & K4 transit controls ---
		{
			name:        "ALARM_ONLY passes and increments host_screen_alarm",
			pkt:         hsBuildEthV4(peer4, local4, nil, 24, 0x2000, 17, make([]byte, 4)),
			resolveZone: true, publishRow: true, mask: hostScreenTeardrop | hostScreenAlarmOnly,
			wantAction: xdpActionPass, wantStats: []string{"host_screen_alarm"},
			absentStats: []string{"host_screen_drop", "transit_drop"},
		},
		{
			name:        "resolved zone with no screen row passes",
			pkt:         hsBuildEthV4(peer4, local4, nil, 24, 0x2000, 17, make([]byte, 4)),
			resolveZone: true, publishRow: false,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "unresolved zone fails closed on ordinary trip (LAND posture)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 24, 0x2000, 17, make([]byte, 4)),
			resolveZone: false, publishRow: false,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "transit K4 control: malformed transit packet redirects, zero host_screen_drop",
			pkt:         hsBuildEthV4(peer4, transit4, nil, 24, 0x2000, 17, make([]byte, 4)),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks, transit: true,
			// Empty XSK map surfaces redirect_err (XDP_DROP), NOT host_screen_drop!
			wantAction: xdpActionDrop, wantStats: []string{"redirect_err"},
			absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			coll := loadUserspaceXDPTestCollection(t)
			ifindex := hsSetupReadyShim(t, coll, 0)
			if !tc.transit {
				if tc.v6 {
					updateUserspaceXDPTestLocalV6(t, coll, local6)
				} else {
					updateUserspaceXDPTestLocalV4(t, coll, local4)
				}
			}
			if tc.resolveZone {
				hsSeedZone(t, coll, ifindex, tc.mask, tc.publishRow)
			}
			got := runUserspaceXDPTestPacket(t, coll, tc.pkt)
			for _, stat := range tc.wantStats {
				assertUserspaceXDPDegradedPathStat(t, coll, stat)
			}
			for _, stat := range tc.absentStats {
				assertUserspaceXDPDegradedPathStatAbsent(t, coll, stat)
			}
			if got != tc.wantAction {
				t.Fatalf("XDP action = %d, want %d (stats: %s)", got, tc.wantAction, userspaceXDPDegradedPathStatsSummary(t, coll))
			}
		})
	}
}

func TestUserspaceXDPHostScreenAll11TerminalArms16009(t *testing.T) {
	peer4 := [4]byte{198, 51, 100, 10}
	local4 := [4]byte{192, 0, 2, 1}
	nat4 := [4]byte{198, 51, 100, 99}
	bcast4 := [4]byte{255, 255, 255, 255}
	peer6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10}
	nat6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99}
	proxy6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88}

	lsrrOpt := []byte{131, 7, 4, 1, 2, 3, 4, 0}
	tcpSynFin := hsTCPHdr(40000, 443, 0x13)
	tcpAck := hsTCPHdr(40000, 443, 0x10)
	teardropLocal4 := hsBuildEthV4(peer4, local4, nil, 24, 0x2000, 17, make([]byte, 4))

	t.Run("arm 1: binding-not-ready degraded local drops with host_screen_drop", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
			Enabled: 1, MetadataVersion: userspaceMetadataVersion, Workers: 1, QueueCount: 1,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		})
		ifindex := userspaceXDPTestRunIfindex(t)
		updateUserspaceXDPTestIngress(t, coll, ifindex)
		// Binding present but NOT READY (flags=0 -> binding_missing; flags=2 -> binding_not_ready).
		updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{Slot: 0, Flags: 2})
		updateUserspaceXDPTestLocalV4(t, coll, local4)
		hsSeedZone(t, coll, ifindex, hostScreenTeardrop, true)

		got := runUserspaceXDPTestPacket(t, coll, teardropLocal4)
		if got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "binding_not_ready")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "pass_to_kernel")
	})

	t.Run("arm 2: WG steer to local drops malformed LSRR", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		var ports [8]uint16
		ports[0] = 51820
		updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
			Enabled: 1, MetadataVersion: userspaceMetadataVersion, Workers: 1, QueueCount: 1,
			Flags: userspaceCtrlFlagWgRx, WgPortCount: 1, WgPorts: ports,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		})
		ifindex := userspaceXDPTestRunIfindex(t)
		updateUserspaceXDPTestIngress(t, coll, ifindex)
		updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{Slot: 0, Flags: userspaceBindingReady})
		updateUserspaceXDPTestHeartbeat(t, coll, 0)
		updateUserspaceXDPTestLocalV4(t, coll, local4)
		hsSeedZone(t, coll, ifindex, hostScreenSourceRoute, true)

		udp := make([]byte, 12)
		binary.BigEndian.PutUint16(udp[0:2], 51820)
		binary.BigEndian.PutUint16(udp[2:4], 51820)
		binary.BigEndian.PutUint16(udp[4:6], 12)
		udp[8] = 1 // WG handshake initiation (not transport data type 4)
		pkt := hsBuildEthV4(peer4, local4, lsrrOpt, uint16(28+len(udp)), 0, 17, udp)
		if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
	})

	t.Run("arm 3: early-filter IPv4 limited broadcast drops teardrop", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := hsSetupReadyShim(t, coll, 0)
		hsSeedZone(t, coll, ifindex, hostScreenTeardrop, true)

		pkt := hsBuildEthV4(peer4, bcast4, nil, 24, 0x2000, 17, make([]byte, 4))
		if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "early_filter")
	})

	t.Run("arm 4: session-hit PASS_TO_KERNEL drops TCP SYN+FIN", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := hsSetupReadyShim(t, coll, 0)
		hsSeedZone(t, coll, ifindex, hostScreenSynFin, true)

		var key fragSessionKey
		key.AddrFamily = 2
		key.Protocol = 6
		key.SrcPort = 40000
		key.DstPort = 443
		copy(key.SrcAddr[:4], peer4[:])
		copy(key.DstAddr[:4], local4[:])
		updateUserspaceXDPTestMap(t, coll, mapNameUserspaceSessions, key, hsTestSessionActionPassToKernel)

		pkt := hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpSynFin)
		if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "pass_to_kernel")
	})

	t.Run("arm 5: session-miss NAT-external NDP drops fragmented NS", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := hsSetupReadyShim(t, coll, 0)
		updateUserspaceXDPTestMap(t, coll, mapNameUserspaceInterfaceNATv6, userspaceLocalV6Key{Domain: 0, Addr: nat6}, uint8(1))
		hsSeedZone(t, coll, ifindex, hostScreenICMPFrag, true)

		ns := []byte{135, 0, 0, 0, 0, 0, 0, 0} // ICMPv6 NS (type 135)
		body := append([]byte{58, 0, 0, 0x01, 0, 0, 0, 1}, ns...)
		pkt := hsBuildEthV6(peer6, nat6, uint16(len(body)), 44, 255, body)
		if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
	})

	t.Run("arm 6: session-miss proxy-NDP drops fragmented NS", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := hsSetupReadyShim(t, coll, 0)
		updateUserspaceXDPTestMap(t, coll, mapNameUserspaceProxyNDPv6, userspaceLocalV6Key{Domain: 0, Addr: proxy6}, uint8(1))
		hsSeedZone(t, coll, ifindex, hostScreenICMPFrag, true)

		ns := []byte{135, 0, 0, 0, 0, 0, 0, 0}
		body := append([]byte{58, 0, 0, 0x01, 0, 0, 0, 1}, ns...)
		pkt := hsBuildEthV6(peer6, proxy6, uint16(len(body)), 44, 255, body)
		if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
	})

	t.Run("arm 7: session-miss ICMP-to-interface-NAT local drops LSRR echo", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := hsSetupReadyShim(t, coll, 0)
		updateUserspaceXDPTestInterfaceNATV4(t, coll, nat4)
		hsSeedZone(t, coll, ifindex, hostScreenSourceRoute, true)

		icmp := []byte{8, 0, 0, 0, 0, 1, 0, 1}
		pkt := hsBuildEthV4(peer4, nat4, lsrrOpt, 36, 0, 1, icmp)
		if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
	})

	t.Run("arm 8: session-miss local destination drops teardrop", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := hsSetupReadyShim(t, coll, 0)
		updateUserspaceXDPTestLocalV4(t, coll, local4)
		hsSeedZone(t, coll, ifindex, hostScreenTeardrop, true)

		if got := runUserspaceXDPTestPacket(t, coll, teardropLocal4); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
	})

	t.Run("arm 9: session-miss interface-NAT tunnel (ESP) drops LSRR", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := hsSetupReadyShim(t, coll, 0)
		updateUserspaceXDPTestInterfaceNATV4(t, coll, nat4)
		hsSeedZone(t, coll, ifindex, hostScreenSourceRoute, true)

		pkt := hsBuildEthV4(peer4, nat4, lsrrOpt, 36, 0, 50, make([]byte, 8))
		if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
	})

	t.Run("arm 10: native GRE-inner PASS_TO_KERNEL drops outer LSRR", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagNativeGRE)
		updateUserspaceXDPTestLocalV4(t, coll, local4)
		hsSeedZone(t, coll, ifindex, hostScreenSourceRoute, true)

		innerSrc := [4]byte{10, 1, 0, 2}
		innerDst := [4]byte{10, 2, 0, 1}
		var innerKey fragSessionKey
		innerKey.AddrFamily = 2
		innerKey.Protocol = 6
		innerKey.SrcPort = 40000
		innerKey.DstPort = 443
		copy(innerKey.SrcAddr[:4], innerSrc[:])
		copy(innerKey.DstAddr[:4], innerDst[:])
		updateUserspaceXDPTestMap(t, coll, mapNameUserspaceSessions, innerKey, hsTestSessionActionPassToKernel)

		// Build inner IPv4+TCP (40B) preceded by 4B GRE header (flags=0, proto=0x0800).
		innerIP := make([]byte, 40)
		innerIP[0] = 0x45
		binary.BigEndian.PutUint16(innerIP[2:4], 40)
		innerIP[8] = 64
		innerIP[9] = 6
		copy(innerIP[12:16], innerSrc[:])
		copy(innerIP[16:20], innerDst[:])
		copy(innerIP[20:40], tcpAck)
		grePayload := append([]byte{0, 0, 0x08, 0x00}, innerIP...)

		pkt := hsBuildEthV4(peer4, local4, lsrrOpt, uint16(28+len(grePayload)), 0, 47, grePayload)
		if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "pass_to_kernel")
	})

	t.Run("arm 11: ctrl-disabled PassLocalControl drops teardrop", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
			Enabled: 0, MetadataVersion: userspaceMetadataVersion, Workers: 1, QueueCount: 1,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		})
		ifindex := userspaceXDPTestRunIfindex(t)
		updateUserspaceXDPTestIngress(t, coll, ifindex)
		updateUserspaceXDPTestLocalV4(t, coll, local4)
		hsSeedZone(t, coll, ifindex, hostScreenTeardrop, true)

		if got := runUserspaceXDPTestPacket(t, coll, teardropLocal4); got != xdpActionDrop {
			t.Fatalf("got %d, want XDP_DROP", got)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "host_screen_drop")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "ctrl_disabled")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "pass_to_kernel")
	})
}
