package userspace

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
)

// #16009: live-kernel BPF_PROG_TEST_RUN verification of the XDP shim's
// host-bound stateless malformed-packet screen gate across all IPv4 and IPv6
// attacks, 802.1Q VLAN-tagged frames, VID-0/unresolved-zone and unpopulated-map
// fail-closed semantics, benign negative controls, per-bit isolation,
// conservative-default & ALARM_ONLY modes, transit K4 non-drop controls, and
// branch-attributed coverage of all 11 terminal kernel-PASS arms.

const (
	hsTestSessionActionPassToKernel uint8  = 2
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

func hsBuildEthV4VLAN(vid uint16, src, dst [4]byte, opts []byte, totalLen uint16, fragField uint16, proto byte, payload []byte) []byte {
	raw := hsBuildEthV4(src, dst, opts, totalLen, fragField, proto, payload)
	pkt := make([]byte, 0, len(raw)+4)
	pkt = append(pkt, raw[:12]...)
	pkt = append(pkt, 0x81, 0x00, byte(vid>>8), byte(vid))
	pkt = append(pkt, raw[12:]...)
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

func hsBuildEthV6VLAN(vid uint16, src, dst [16]byte, payloadLen uint16, firstNH, hopLimit byte, body []byte) []byte {
	raw := hsBuildEthV6(src, dst, payloadLen, firstNH, hopLimit, body)
	pkt := make([]byte, 0, len(raw)+4)
	pkt = append(pkt, raw[:12]...)
	pkt = append(pkt, 0x81, 0x00, byte(vid>>8), byte(vid))
	pkt = append(pkt, raw[12:]...)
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

func hsUDPHdr(srcPort, dstPort uint16, payload []byte) []byte {
	h := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(h[0:2], srcPort)
	binary.BigEndian.PutUint16(h[2:4], dstPort)
	binary.BigEndian.PutUint16(h[4:6], uint16(len(h)))
	copy(h[8:], payload)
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

func hsSeedZoneVLAN(t *testing.T, coll *ebpf.Collection, ifindex uint32, vlanID uint16, mask uint16, publishRow bool, populateSentinel bool) {
	t.Helper()
	updateUserspaceXDPTestMap(t, coll, mapNameUserspaceWgIngressZones, userspaceWGIngressZoneKey{
		Ifindex: ifindex, VLANID: vlanID,
	}, hsTestZoneID)
	updateUserspaceXDPTestMap(t, coll, mapNameUserspaceLandScreen, hsTestZoneID, landScreenPass)
	if publishRow {
		updateUserspaceXDPTestMap(t, coll, mapNameUserspaceHostScreen, hsTestZoneID, mask)
	}
	if populateSentinel {
		updateUserspaceXDPTestMap(t, coll, mapNameUserspaceHostScreen, hostScreenPopulatedSentinelKey, hostScreenPopulatedSentinelVal)
	}
}

func hsSeedZone(t *testing.T, coll *ebpf.Collection, ifindex uint32, mask uint16, publishRow bool) {
	t.Helper()
	hsSeedZoneVLAN(t, coll, ifindex, userspaceWGUnTaggedVLANID, mask, publishRow, true)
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
	tcpFinAck := hsTCPHdr(40000, 443, 0x11)
	tcpSynEceCwr := hsTCPHdr(40000, 443, 0xC2)
	tcpSynAckEce := hsTCPHdr(40000, 443, 0x52)
	tcpAckEce := hsTCPHdr(40000, 443, 0x50)
	tcpSynFin := hsTCPHdr(40000, 443, 0x13)
	tcpNoFlag := hsTCPHdr(40000, 443, 0x00)
	tcpECNOnly := hsTCPHdr(40000, 443, 0xC0)
	tcpFinNoAck := hsTCPHdr(40000, 443, 0x01)
	tcpWinNuke := hsTCPHdr(40000, 139, 0x30)
	tcpUrg443 := hsTCPHdr(40000, 443, 0x30)
	tcpBGP := hsTCPHdr(40000, 179, 0x10)
	tcpSSH := hsTCPHdr(40000, 22, 0x10)
	udpBFD := hsUDPHdr(49152, 3784, make([]byte, 24))
	icmpEcho := []byte{8, 0, 0, 0, 0, 1, 0, 1}
	icmpv6Echo := []byte{128, 0, 0, 0, 0, 1, 0, 1}
	icmpv6NS := make([]byte, 24)
	icmpv6NS[0] = 135 // clean non-fragmented ICMPv6 Neighbor Solicitation
	arpFrame := make([]byte, 42)
	binary.BigEndian.PutUint16(arpFrame[12:14], 0x0806)

	// Helper to build IPv6 RH packet.
	v6RH := func(rhType byte) []byte {
		body := append([]byte{6, 0, rhType, 0, 0, 0, 0, 0}, tcpAck...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 43, 64, body)
	}
	v6RHVLAN := func(vid uint16, rhType byte) []byte {
		body := append([]byte{6, 0, rhType, 0, 0, 0, 0, 0}, tcpAck...)
		return hsBuildEthV6VLAN(vid, peer6, local6, uint16(len(body)), 43, 64, body)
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
		udp12 := hsUDPHdr(40000, 443, make([]byte, 4))
		body := append([]byte{17, 0, 0, 0x01, 0, 0, 0, 1}, udp12...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 teardrop: non-first fragment M=1, off=8, 4B payload (4 % 8 != 0).
	v6TeardropNonFirst := func() []byte {
		body := append([]byte{17, 0, 0, 0x09, 0, 0, 0, 1}, make([]byte, 4)...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 44, 64, body)
	}()
	// IPv6 TCP SYN first fragment (24B L4 payload, multiple of 8).
	v6SynFrag := func() []byte {
		body := append([]byte{6, 0, 0, 0x01, 0, 0, 0, 1}, append(append([]byte(nil), tcpSyn...), make([]byte, 4)...)...)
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
	v6DupNonAtomicBody := func() []byte {
		body := []byte{44, 0, 0, 0x01, 0, 0, 0, 1, 17, 0, 0, 0x09, 0, 0, 0, 2}
		return append(body, make([]byte, 8)...)
	}()
	v6DupNonAtomic := hsBuildEthV6(peer6, local6, uint16(len(v6DupNonAtomicBody)), 44, 64, v6DupNonAtomicBody)
	// IPv6 AH + fragmented ICMPv6 -> AH suppresses ICMP-frag (#10729).
	v6AHFragICMP := func() []byte {
		ah := []byte{44, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		frag := append([]byte{58, 0, 0, 0x08, 0, 0, 0, 5}, make([]byte, 8)...)
		body := append(ah, frag...)
		return hsBuildEthV6(peer6, local6, uint16(len(body)), 51, 64, body)
	}()

	type testCase struct {
		name           string
		pkt            []byte
		v6             bool
		pktVLAN        uint16 // non-zero, or pktHasVLAN=true for VID-0: seed USERSPACE_INGRESS_DOMAINS (ifindex, pktVLAN) -> 0
		pktHasVLAN     bool
		resolveZone    bool
		zoneVLAN       uint16 // 0 => untagged (userspaceWGUnTaggedVLANID)
		publishRow     bool
		unpopulatedMap bool // omit sentinel 0 -> 1 to simulate attach-to-first-sync
		mask           uint16
		transit        bool
		wantAction     uint32
		wantStats      []string
		absentStats    []string
	}

	v4Teardrop := hsBuildEthV4(peer4, local4, nil, 24, 0x2000, 17, make([]byte, 4))
	v4POD := hsBuildEthV4(peer4, local4, nil, 28, 0x1FFF, 17, make([]byte, 8))
	v4ICMPFirst := hsBuildEthV4(peer4, local4, nil, 28, 0x2000, 1, icmpEcho)
	v4SynFrag := hsBuildEthV4(peer4, local4, nil, 44, 0x2000, 6, append(append([]byte(nil), tcpSyn...), make([]byte, 4)...))
	v4TinyTCP := hsBuildEthV4(peer4, local4, nil, 28, 0x2000, 6, []byte{0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1})
	v4LSRR := hsBuildEthV4(peer4, local4, lsrrOpt, 48, 0, 6, tcpAck)
	v4SynFin := hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpSynFin)
	v4NoFlag := hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpNoFlag)
	v4FinNoAck := hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpFinNoAck)
	v4WinNuke := hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpWinNuke)
	v4MalformedAfterLSRR := hsBuildEthV4(peer4, local4, malformedAfterLSRR, 52, 0, 6, tcpAck)

	cases := []testCase{
		// --- IPv4 attacks ---
		{
			name:        "v4 teardrop offset-0 MF=1 4B payload drops",
			pkt:         v4Teardrop,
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
			pkt:         v4POD,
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
			pkt:         v4ICMPFirst,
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
			pkt:         v4SynFrag,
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
			pkt:         v4TinyTCP,
			resolveZone: true, publishRow: true, mask: 0,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
			absentStats: []string{"host_screen_alarm"},
		},
		{
			name:        "v4 tiny declared TCP first frag drops ignoring ALARM_ONLY (#16007)",
			pkt:         v4TinyTCP,
			resolveZone: true, publishRow: true, mask: hostScreenConservativeDefault | hostScreenAlarmOnly,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
			absentStats: []string{"host_screen_alarm"},
		},
		{
			name:        "v4 tiny declared TCP first frag passes when populated map has no row (unscreened)",
			pkt:         v4TinyTCP,
			resolveZone: true, publishRow: false,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 LSRR drops when source-route enabled",
			pkt:         v4LSRR,
			resolveZone: true, publishRow: true, mask: hostScreenSourceRoute,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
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
			pkt:         v4MalformedAfterLSRR,
			resolveZone: true, publishRow: true, mask: hostScreenConservativeDefault | hostScreenAlarmOnly,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
			absentStats: []string{"host_screen_alarm"},
		},
		{
			name:        "v4 TCP SYN+FIN drops",
			pkt:         v4SynFin,
			resolveZone: true, publishRow: true, mask: hostScreenSynFin,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 TCP no-flag drops",
			pkt:         v4NoFlag,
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
			pkt:         v4FinNoAck,
			resolveZone: true, publishRow: true, mask: hostScreenFinNoAck,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 TCP WinNuke drops",
			pkt:         v4WinNuke,
			resolveZone: true, publishRow: true, mask: hostScreenWinNuke,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v4 TCP URG|ACK to port 443 passes WinNuke",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpUrg443),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop"},
		},

		// --- Disabled-bit pass checks across ALL 9 independent bits ---
		{
			name:        "disabled bit 0 (PING_DEATH) passes v4 POD",
			pkt:         v4POD,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenPingDeath,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "disabled bit 1 (TEARDROP) passes v4 teardrop",
			pkt:         v4Teardrop,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenTeardrop,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "disabled bit 2 (ICMP_FRAG) passes v4 ICMP frag",
			pkt:         v4ICMPFirst,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenICMPFrag,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "disabled bit 3 (SYN_FRAG) passes v4 SYN frag",
			pkt:         v4SynFrag,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenSynFrag,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "disabled bit 4 (SOURCE_ROUTE) passes v4 LSRR",
			pkt:         v4LSRR,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenSourceRoute,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "disabled bit 5 (SYN_FIN) passes v4 SYN+FIN",
			pkt:         v4SynFin,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenSynFin,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "disabled bit 6 (NO_FLAG) passes v4 no-flag",
			pkt:         v4NoFlag,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenNoFlag,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "disabled bit 7 (FIN_NO_ACK) passes v4 FIN-no-ACK",
			pkt:         v4FinNoAck,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenFinNoAck,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "disabled bit 8 (WINNUKE) passes v4 WinNuke",
			pkt:         v4WinNuke,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks &^ hostScreenWinNuke,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},

		// --- Clean host-bound negative controls (control-plane protocols & ECN/FIN+ACK) ---
		{
			name:        "clean ARP passes with zero screen stats",
			pkt:         arpFrame,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean non-fragmented ICMPv6 ND passes",
			pkt:         hsBuildEthV6(peer6, local6, uint16(len(icmpv6NS)), 58, 255, icmpv6NS), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v4 BGP TCP/179 passes",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpBGP),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v4 BFD UDP/3784 passes",
			pkt:         hsBuildEthV4(peer4, local4, nil, uint16(20+len(udpBFD)), 0, 17, udpBFD),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v4 SSH TCP/22 passes",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpSSH),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v4 normal TCP FIN|ACK (0x11) passes",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpFinAck),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v4 ECN TCP SYN|ECE|CWR (0xC2) passes (#19471)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpSynEceCwr),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v4 ECN TCP SYN|ACK|ECE (0x52) passes (#19471)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpSynAckEce),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v4 ECN TCP ACK|ECE (0x50) passes (#19471)",
			pkt:         hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpAckEce),
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v6 terminal-NH TCP ACK passes",
			pkt:         hsBuildEthV6(peer6, local6, 20, 6, 64, tcpAck), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "clean v6 ECN TCP SYN|ECE|CWR (0xC2) passes (#19471)",
			pkt:         hsBuildEthV6(peer6, local6, 20, 6, 64, tcpSynEceCwr), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},

		// --- IPv6 attacks & controls (ext headers + all TCP screens) ---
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
			name:        "v6 TCP SYN first fragment drops",
			pkt:         v6SynFrag, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenSynFrag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 TCP SYN+FIN drops",
			pkt:         hsBuildEthV6(peer6, local6, 20, 6, 64, tcpSynFin), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenSynFin,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 TCP no-flag drops",
			pkt:         hsBuildEthV6(peer6, local6, 20, 6, 64, tcpNoFlag), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenNoFlag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 TCP ECN-only null-scan drops (#19471)",
			pkt:         hsBuildEthV6(peer6, local6, 20, 6, 64, tcpECNOnly), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenNoFlag,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 TCP FIN-no-ACK drops",
			pkt:         hsBuildEthV6(peer6, local6, 20, 6, 64, tcpFinNoAck), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenFinNoAck,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "v6 TCP WinNuke drops",
			pkt:         hsBuildEthV6(peer6, local6, 20, 6, 64, tcpWinNuke), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenWinNuke,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},

		// --- 802.1Q VLAN-tagged frames (l3_off == 18) & VID-0 fail-closed ---
		{
			name:        "802.1Q vid=100 v4 LSRR drops (l3_off=18)",
			pkt:         hsBuildEthV4VLAN(100, peer4, local4, lsrrOpt, 48, 0, 6, tcpAck),
			pktHasVLAN:  true, pktVLAN: 100,
			resolveZone: true, zoneVLAN: 100, publishRow: true, mask: hostScreenSourceRoute,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "802.1Q vid=100 v4 malformed opts drops (l3_off=18)",
			pkt:         hsBuildEthV4VLAN(100, peer4, local4, malformedAfterLSRR, 52, 0, 6, tcpAck),
			pktHasVLAN:  true, pktVLAN: 100,
			resolveZone: true, zoneVLAN: 100, publishRow: true, mask: 0,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "802.1Q vid=100 v4 clean TCP ACK passes (l3_off=18)",
			pkt:         hsBuildEthV4VLAN(100, peer4, local4, nil, 40, 0, 6, tcpAck),
			pktHasVLAN:  true, pktVLAN: 100,
			resolveZone: true, zoneVLAN: 100, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "802.1Q vid=100 v6 RH0 drops (l3_off=18)",
			pkt:         v6RHVLAN(100, 0), v6: true,
			pktHasVLAN:  true, pktVLAN: 100,
			resolveZone: true, zoneVLAN: 100, publishRow: true, mask: hostScreenSourceRoute,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "802.1Q vid=100 v6 duplicate non-atomic drops (l3_off=18)",
			pkt:         hsBuildEthV6VLAN(100, peer6, local6, uint16(len(v6DupNonAtomicBody)), 44, 64, v6DupNonAtomicBody), v6: true,
			pktHasVLAN:  true, pktVLAN: 100,
			resolveZone: true, zoneVLAN: 100, publishRow: true, mask: 0,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "802.1Q vid=0 on untagged screened iface fails closed on v4 parse_err",
			pkt:         hsBuildEthV4VLAN(0, peer4, local4, malformedAfterLSRR, 52, 0, 6, tcpAck),
			pktHasVLAN:  true, pktVLAN: 0,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks, // zone seeded on untagged; vid=0 resolves zone_id=0
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "802.1Q vid=0 on untagged screened iface fails closed on v6 duplicate non-atomic parse_err",
			pkt:         hsBuildEthV6VLAN(0, peer6, local6, uint16(len(v6DupNonAtomicBody)), 44, 64, v6DupNonAtomicBody), v6: true,
			pktHasVLAN:  true, pktVLAN: 0,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "802.1Q vid=0 on untagged screened iface passes fragmented ICMP (conservative default)",
			pkt:         hsBuildEthV4VLAN(0, peer4, local4, nil, 28, 0x2000, 1, icmpEcho),
			pktHasVLAN:  true, pktVLAN: 0,
			resolveZone: true, publishRow: true, mask: hostScreenAllChecks,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},

		// --- Conservative default, ALARM_ONLY, unpopulated-map, unresolved-zone & K4 controls ---
		{
			name:        "HOST_SCREEN_CONSERVATIVE_DEFAULT drops teardrop",
			pkt:         v4Teardrop,
			resolveZone: true, publishRow: true, mask: hostScreenConservativeDefault,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "HOST_SCREEN_CONSERVATIVE_DEFAULT passes fragmented ICMP",
			pkt:         v4ICMPFirst,
			resolveZone: true, publishRow: true, mask: hostScreenConservativeDefault,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "ALARM_ONLY passes v4 teardrop and increments host_screen_alarm",
			pkt:         v4Teardrop,
			resolveZone: true, publishRow: true, mask: hostScreenTeardrop | hostScreenAlarmOnly,
			wantAction: xdpActionPass, wantStats: []string{"host_screen_alarm"},
			absentStats: []string{"host_screen_drop", "transit_drop"},
		},
		{
			name:        "ALARM_ONLY passes v4 TCP SYN+FIN and increments host_screen_alarm",
			pkt:         v4SynFin,
			resolveZone: true, publishRow: true, mask: hostScreenSynFin | hostScreenAlarmOnly,
			wantAction: xdpActionPass, wantStats: []string{"host_screen_alarm"},
			absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "ALARM_ONLY passes v4 LSRR and increments host_screen_alarm",
			pkt:         v4LSRR,
			resolveZone: true, publishRow: true, mask: hostScreenSourceRoute | hostScreenAlarmOnly,
			wantAction: xdpActionPass, wantStats: []string{"host_screen_alarm"},
			absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "ALARM_ONLY passes v4 ICMP-frag and increments host_screen_alarm",
			pkt:         v4ICMPFirst,
			resolveZone: true, publishRow: true, mask: hostScreenICMPFrag | hostScreenAlarmOnly,
			wantAction: xdpActionPass, wantStats: []string{"host_screen_alarm"},
			absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "ALARM_ONLY passes v6 RH0 and increments host_screen_alarm",
			pkt:         v6RH(0), v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenSourceRoute | hostScreenAlarmOnly,
			wantAction: xdpActionPass, wantStats: []string{"host_screen_alarm"},
			absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "ALARM_ONLY passes v6 ICMPv6-frag and increments host_screen_alarm",
			pkt:         v6ICMPFirst, v6: true,
			resolveZone: true, publishRow: true, mask: hostScreenICMPFrag | hostScreenAlarmOnly,
			wantAction: xdpActionPass, wantStats: []string{"host_screen_alarm"},
			absentStats: []string{"host_screen_drop"},
		},
		{
			name:        "unpopulated map (sentinel 0 absent) drops conservative-default teardrop",
			pkt:         v4Teardrop,
			resolveZone: true, publishRow: false, unpopulatedMap: true,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "unpopulated map (sentinel 0 absent) drops fail-closed parse_err",
			pkt:         v4MalformedAfterLSRR,
			resolveZone: true, publishRow: false, unpopulatedMap: true,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "unpopulated map (sentinel 0 absent) passes fragmented ICMP",
			pkt:         v4ICMPFirst,
			resolveZone: true, publishRow: false, unpopulatedMap: true,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "populated map (sentinel 0 present) with no zone row passes unscreened zone",
			pkt:         v4Teardrop,
			resolveZone: true, publishRow: false, unpopulatedMap: false,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
		},
		{
			name:        "unresolved zone fails closed on conservative-default ordinary trip",
			pkt:         v4Teardrop,
			resolveZone: false, publishRow: false,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "unresolved zone fails closed on parse_err (v4 tiny TCP first frag)",
			pkt:         v4TinyTCP,
			resolveZone: false, publishRow: false,
			wantAction: xdpActionDrop, wantStats: []string{"host_screen_drop"},
		},
		{
			name:        "unresolved zone passes fragmented ICMP (not blackholed on fabric/VID-0)",
			pkt:         v4ICMPFirst,
			resolveZone: false, publishRow: false,
			wantAction: xdpActionPass, absentStats: []string{"host_screen_drop", "host_screen_alarm"},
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
			if tc.pktHasVLAN {
				updateUserspaceXDPTestMap(t, coll, mapNameUserspaceIngressDomains, userspaceIngressDomainKey{
					Ifindex: ifindex, VLANID: tc.pktVLAN,
				}, uint32(0))
			}
			if tc.resolveZone {
				vid := tc.zoneVLAN
				if vid == 0 {
					vid = userspaceWGUnTaggedVLANID
				}
				hsSeedZoneVLAN(t, coll, ifindex, vid, tc.mask, tc.publishRow, !tc.unpopulatedMap)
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

// TestUserspaceXDPHostScreenAll11TerminalArms16009 proves BOTH:
// 1. In ALARM_ONLY mode (with userspaceCtrlFlagTrace enabled), the exact
//    expected arm's userspace_branch_stats counter increments to 1 alongside
//    host_screen_alarm (proving the packet actually hit THAT arm rather than
//    falling through to a later arm such as Arm 8).
// 2. In DROP mode, the identical packet is dropped with host_screen_drop and
//    the arm's own branch counter stays 0 (stopped before kernel-PASS handoff).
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

	verifyArm := func(
		t *testing.T,
		armName string,
		branchCountsBeforeGate bool,
		mask uint16,
		pkt []byte,
		absentOnDrop []string,
		setup func(t *testing.T, coll *ebpf.Collection, screenMask uint16),
	) {
		t.Helper()
		// Pass 1: ALARM_ONLY proves the exact branch arm counter fires.
		collAlarm := loadUserspaceXDPTestCollection(t)
		setup(t, collAlarm, mask|hostScreenAlarmOnly)
		if got := runUserspaceXDPTestPacket(t, collAlarm, pkt); got != xdpActionPass {
			t.Fatalf("alarm-mode XDP action = %d, want XDP_PASS (stats: %s)", got, userspaceXDPDegradedPathStatsSummary(t, collAlarm))
		}
		assertUserspaceXDPDegradedPathStat(t, collAlarm, "host_screen_alarm")
		assertUserspaceXDPDegradedPathStatAbsent(t, collAlarm, "host_screen_drop")
		assertXDPBranchStat(t, collAlarm, armName)

		// Pass 2: DROP proves this arm's host_screen_gate stops the packet before the arm's kernel-PASS handoff.
		collDrop := loadUserspaceXDPTestCollection(t)
		setup(t, collDrop, mask)
		if got := runUserspaceXDPTestPacket(t, collDrop, pkt); got != xdpActionDrop {
			t.Fatalf("drop-mode XDP action = %d, want XDP_DROP (stats: %s)", got, userspaceXDPDegradedPathStatsSummary(t, collDrop))
		}
		assertUserspaceXDPDegradedPathStat(t, collDrop, "host_screen_drop")
		for _, stat := range absentOnDrop {
			assertUserspaceXDPDegradedPathStatAbsent(t, collDrop, stat)
		}
		wantArmDropCount := uint64(0)
		if branchCountsBeforeGate {
			wantArmDropCount = 1
		}
		if gotArm := xdpBranchStat(t, collDrop, armName); gotArm != wantArmDropCount {
			t.Fatalf("drop-mode branch arm %q fired %d time(s), want %d", armName, gotArm, wantArmDropCount)
		}
	}

	t.Run("arm 1: binding-not-ready degraded local", func(t *testing.T) {
		verifyArm(t, "binding_not_ready", true, hostScreenTeardrop, teardropLocal4,
			[]string{"binding_not_ready", "pass_to_kernel"},
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled: 1, MetadataVersion: userspaceMetadataVersion, Workers: 1, QueueCount: 1,
					Flags: userspaceCtrlFlagTrace, HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				ifindex := userspaceXDPTestRunIfindex(t)
				updateUserspaceXDPTestIngress(t, coll, ifindex)
				updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{Slot: 0, Flags: 2})
				updateUserspaceXDPTestLocalV4(t, coll, local4)
				hsSeedZone(t, coll, ifindex, mask, true)
			})
	})

	t.Run("arm 2: WG steer to local", func(t *testing.T) {
		udp := make([]byte, 12)
		binary.BigEndian.PutUint16(udp[0:2], 51820)
		binary.BigEndian.PutUint16(udp[2:4], 51820)
		binary.BigEndian.PutUint16(udp[4:6], 12)
		udp[8] = 1 // WG handshake initiation (not transport data type 4)
		pkt := hsBuildEthV4(peer4, local4, lsrrOpt, uint16(28+len(udp)), 0, 17, udp)
		verifyArm(t, "wg_steer", false, hostScreenSourceRoute, pkt,
			[]string{"pass_to_kernel"},
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				var ports [8]uint16
				ports[0] = 51820
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled: 1, MetadataVersion: userspaceMetadataVersion, Workers: 1, QueueCount: 1,
					Flags: userspaceCtrlFlagWgRx | userspaceCtrlFlagTrace, WgPortCount: 1, WgPorts: ports,
					HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				ifindex := userspaceXDPTestRunIfindex(t)
				updateUserspaceXDPTestIngress(t, coll, ifindex)
				updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{Slot: 0, Flags: userspaceBindingReady})
				updateUserspaceXDPTestHeartbeat(t, coll, 0)
				updateUserspaceXDPTestLocalV4(t, coll, local4)
				hsSeedZone(t, coll, ifindex, mask, true)
				updateUserspaceXDPTestMap(t, coll, mapNameUserspaceWgZoneAdmission, wgAdmissionTestKey(hsTestZoneID, local4), uint8(1))
			})
	})

	t.Run("arm 3: early-filter IPv4 limited broadcast", func(t *testing.T) {
		pkt := hsBuildEthV4(peer4, bcast4, nil, 24, 0x2000, 17, make([]byte, 4))
		verifyArm(t, "early_filter", false, hostScreenTeardrop, pkt,
			[]string{"early_filter"},
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagTrace)
				hsSeedZone(t, coll, ifindex, mask, true)
			})
	})

	t.Run("arm 4: session-hit PASS_TO_KERNEL", func(t *testing.T) {
		pkt := hsBuildEthV4(peer4, local4, nil, 40, 0, 6, tcpSynFin)
		verifyArm(t, "session_hit_pass_kernel", false, hostScreenSynFin, pkt,
			[]string{"pass_to_kernel"},
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagTrace)
				hsSeedZone(t, coll, ifindex, mask, true)
				var key fragSessionKey
				key.AddrFamily = 2
				key.Protocol = 6
				key.SrcPort = 40000
				key.DstPort = 443
				copy(key.SrcAddr[:4], peer4[:])
				copy(key.DstAddr[:4], local4[:])
				updateUserspaceXDPTestMap(t, coll, mapNameUserspaceSessions, key, hsTestSessionActionPassToKernel)
			})
	})

	t.Run("arm 5: session-miss NAT-external NDP", func(t *testing.T) {
		ns := []byte{135, 0, 0, 0, 0, 0, 0, 0} // ICMPv6 NS (type 135)
		body := append([]byte{58, 0, 0, 0x01, 0, 0, 0, 1}, ns...)
		pkt := hsBuildEthV6(peer6, nat6, uint16(len(body)), 44, 255, body)
		verifyArm(t, "session_miss_nat_ndp", false, hostScreenICMPFrag, pkt,
			nil,
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagTrace)
				updateUserspaceXDPTestMap(t, coll, mapNameUserspaceInterfaceNATv6, userspaceLocalV6Key{Domain: 0, Addr: nat6}, uint8(1))
				hsSeedZone(t, coll, ifindex, mask, true)
			})
	})

	t.Run("arm 6: session-miss proxy-NDP", func(t *testing.T) {
		ns := []byte{135, 0, 0, 0, 0, 0, 0, 0}
		body := append([]byte{58, 0, 0, 0x01, 0, 0, 0, 1}, ns...)
		pkt := hsBuildEthV6(peer6, proxy6, uint16(len(body)), 44, 255, body)
		verifyArm(t, "session_miss_proxy_ndp", false, hostScreenICMPFrag, pkt,
			nil,
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagTrace)
				updateUserspaceXDPTestMap(t, coll, mapNameUserspaceProxyNDPv6, userspaceLocalV6Key{Domain: 0, Addr: proxy6}, uint8(1))
				hsSeedZone(t, coll, ifindex, mask, true)
			})
	})

	t.Run("arm 7: session-miss ICMP-to-interface-NAT local", func(t *testing.T) {
		icmp := []byte{8, 0, 0, 0, 0, 1, 0, 1}
		pkt := hsBuildEthV4(peer4, nat4, lsrrOpt, 36, 0, 1, icmp)
		verifyArm(t, "session_miss_icmp_nat_local", false, hostScreenSourceRoute, pkt,
			nil,
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagTrace)
				updateUserspaceXDPTestInterfaceNATV4(t, coll, nat4)
				hsSeedZone(t, coll, ifindex, mask, true)
			})
	})

	t.Run("arm 8: session-miss local destination", func(t *testing.T) {
		verifyArm(t, "session_miss_local", false, hostScreenTeardrop, teardropLocal4,
			nil,
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagTrace)
				updateUserspaceXDPTestLocalV4(t, coll, local4)
				hsSeedZone(t, coll, ifindex, mask, true)
			})
	})

	t.Run("arm 9: session-miss interface-NAT tunnel (ESP)", func(t *testing.T) {
		pkt := hsBuildEthV4(peer4, nat4, lsrrOpt, 36, 0, 50, make([]byte, 8))
		verifyArm(t, "session_miss_ifnat_kernel_tunnel", false, hostScreenSourceRoute, pkt,
			nil,
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagTrace)
				updateUserspaceXDPTestInterfaceNATV4(t, coll, nat4)
				hsSeedZone(t, coll, ifindex, mask, true)
			})
	})

	t.Run("arm 10: native GRE-inner PASS_TO_KERNEL", func(t *testing.T) {
		innerSrc := [4]byte{10, 1, 0, 2}
		innerDst := [4]byte{10, 2, 0, 1}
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

		verifyArm(t, "gre_inner_pass_kernel", false, hostScreenSourceRoute, pkt,
			[]string{"pass_to_kernel"},
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				ifindex := hsSetupReadyShim(t, coll, userspaceCtrlFlagNativeGRE|userspaceCtrlFlagTrace)
				updateUserspaceXDPTestLocalV4(t, coll, local4)
				hsSeedZone(t, coll, ifindex, mask, true)
				var innerKey fragSessionKey
				innerKey.AddrFamily = 2
				innerKey.Protocol = 6
				innerKey.SrcPort = 40000
				innerKey.DstPort = 443
				copy(innerKey.SrcAddr[:4], innerSrc[:])
				copy(innerKey.DstAddr[:4], innerDst[:])
				updateUserspaceXDPTestMap(t, coll, mapNameUserspaceSessions, innerKey, hsTestSessionActionPassToKernel)
			})
	})

	t.Run("arm 11: ctrl-disabled PassLocalControl", func(t *testing.T) {
		verifyArm(t, "ctrl_disabled_local", false, hostScreenTeardrop, teardropLocal4,
			[]string{"ctrl_disabled", "pass_to_kernel"},
			func(t *testing.T, coll *ebpf.Collection, mask uint16) {
				updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
					Enabled: 0, MetadataVersion: userspaceMetadataVersion, Workers: 1, QueueCount: 1,
					Flags: userspaceCtrlFlagTrace, HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
				})
				ifindex := userspaceXDPTestRunIfindex(t)
				updateUserspaceXDPTestIngress(t, coll, ifindex)
				updateUserspaceXDPTestLocalV4(t, coll, local4)
				hsSeedZone(t, coll, ifindex, mask, true)
			})
	})
}
