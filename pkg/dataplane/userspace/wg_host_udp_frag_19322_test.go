package userspace

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
)

func ipv4UDPFragTestPacket19322(src, dst [4]byte, srcPort, dstPort uint16, fragField uint16, payload []byte) []byte {
	pkt := make([]byte, 14+20+len(payload))
	copy(pkt[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(pkt[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ip := pkt[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(ip[4:6], 0x1932)
	binary.BigEndian.PutUint16(ip[6:8], fragField)
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])

	copy(pkt[34:], payload)
	if (fragField&0x1fff) == 0 && len(payload) >= 8 {
		binary.BigEndian.PutUint16(pkt[34:36], srcPort)
		binary.BigEndian.PutUint16(pkt[36:38], dstPort)
		binary.BigEndian.PutUint16(pkt[38:40], uint16(len(payload)))
	}
	return pkt
}

func ipv6UDPFragTestPacket19322(src, dst [16]byte, srcPort, dstPort uint16, fragOffMore uint16, payload []byte) []byte {
	pkt := make([]byte, 14+40+8+len(payload))
	copy(pkt[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(pkt[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(pkt[12:14], 0x86dd)

	ip6 := pkt[14:54]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(8+len(payload)))
	ip6[6] = 44 // Fragment header
	ip6[7] = 64
	copy(ip6[8:24], src[:])
	copy(ip6[24:40], dst[:])

	frag := pkt[54:62]
	frag[0] = 17 // Next Header: UDP
	frag[1] = 0
	binary.BigEndian.PutUint16(frag[2:4], fragOffMore)
	binary.BigEndian.PutUint32(frag[4:8], 0x00019322)

	copy(pkt[62:], payload)
	if (fragOffMore&0xfff8) == 0 && len(payload) >= 8 {
		binary.BigEndian.PutUint16(pkt[62:64], srcPort)
		binary.BigEndian.PutUint16(pkt[64:66], dstPort)
		binary.BigEndian.PutUint16(pkt[66:68], uint16(len(payload)))
	}
	return pkt
}

func wgListenerSentinelKeyV4_19322(zoneID uint32, addr [4]byte) userspaceWGAdmissionKey {
	key := userspaceWGAdmissionKey{ZoneID: zoneID, Port: 0, AddrFamily: 2}
	copy(key.Addr[:4], addr[:])
	return key
}

func wgListenerSentinelKeyV6_19322(zoneID uint32, addr [16]byte) userspaceWGAdmissionKey {
	return userspaceWGAdmissionKey{ZoneID: zoneID, Port: 0, AddrFamily: 10, Addr: addr}
}

func TestBuildUserspaceWGZoneAdmissionEmitsPortZeroListenerSentinel19322(t *testing.T) {
	snap := wgAdmissionTestSnapshot("wan", "lan")
	snap.Interfaces[1].Addresses = append(snap.Interfaces[1].Addresses,
		InterfaceAddressSnapshot{Family: "inet", Address: "198.51.100.2/24"},
		InterfaceAddressSnapshot{Family: "inet6", Address: "2001:db8:100::1/64"},
	)

	plan, err := buildUserspaceWGZoneMaps(snap)
	if err != nil {
		t.Fatalf("buildUserspaceWGZoneMaps: %v", err)
	}

	if got := plan.admission[wgListenerSentinelKeyV4_19322(2, wgAdmissionTestAddress)]; got != 1 {
		t.Fatalf("#19322: WG listener v4 port-0 sentinel = %d, want 1", got)
	}
	v6Addr := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	if got := plan.admission[wgListenerSentinelKeyV6_19322(2, v6Addr)]; got != 1 {
		t.Fatalf("#19322: cross-family WG listener v6 port-0 sentinel = %d, want 1", got)
	}
	if _, ok := plan.admission[wgListenerSentinelKeyV4_19322(1, [4]byte{192, 0, 2, 1})]; ok {
		t.Fatal("#19322: non-WG LAN address must not receive a port-0 listener sentinel")
	}
	if _, ok := plan.admission[wgListenerSentinelKeyV4_19322(1, wgAdmissionTestAddress)]; ok {
		t.Fatal("#19322: cross-zone arrival must not receive a port-0 listener sentinel")
	}
	if _, ok := plan.admission[wgListenerSentinelKeyV4_19322(2, [4]byte{198, 51, 100, 2})]; ok {
		t.Fatal("#19322/#19237: non-source same-family WAN address must not receive a port-0 listener sentinel")
	}
}

func TestUserspaceXDPWGHostBoundUDPFragments19322(t *testing.T) {
	const (
		zoneLAN = uint32(1)
		zoneWAN = uint32(2)
	)
	localNonWGV4 := [4]byte{192, 0, 2, 1}
	wgListenerV4 := wgAdmissionTestAddress
	remoteSrcV4 := [4]byte{203, 0, 113, 9}
	transitDstV4 := [4]byte{203, 0, 113, 55}

	localNonWGV6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	wgListenerV6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	remoteSrcV6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}

	ikePayload := make([]byte, 24)
	ikePayload[8] = 0x22 // non-WG payload
	wgDataPayload := make([]byte, 24)
	wgDataPayload[8] = 4 // WG_TYPE_DATA
	wgHandshakePayload := make([]byte, 24)
	wgHandshakePayload[8] = 1 // WG_TYPE_INITIATION
	tailPayload := make([]byte, 16)

	setup := func(t *testing.T, enabled uint32, bindingReady bool, arrivalZone uint32, seedWGListener bool) *ebpf.Collection {
		t.Helper()
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := userspaceXDPTestRunIfindex(t)
		bindingIndex := userspaceXDPTestRunBindingIndex(t, 0)
		ctrl := userspaceCtrlValue{
			Enabled:            enabled,
			MetadataVersion:    userspaceMetadataVersion,
			Workers:            1,
			QueueCount:         1,
			Flags:              userspaceCtrlFlagWgRx,
			WgPortCount:        1,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		}
		ctrl.WgPorts[0] = 51820
		updateUserspaceXDPTestCtrl(t, coll, ctrl)
		updateUserspaceXDPTestIngress(t, coll, ifindex)
		if bindingReady {
			updateUserspaceXDPTestBinding(t, coll, bindingIndex, userspaceBindingValue{Slot: 0, Flags: userspaceBindingReady})
			updateUserspaceXDPTestHeartbeat(t, coll, 0)
		}
		updateUserspaceXDPTestLocalV4(t, coll, localNonWGV4)
		updateUserspaceXDPTestLocalV4(t, coll, wgListenerV4)
		updateUserspaceXDPTestLocalV6(t, coll, localNonWGV6)
		updateUserspaceXDPTestLocalV6(t, coll, wgListenerV6)
		updateUserspaceXDPTestMap(t, coll, "userspace_wg_ingress_zones", userspaceWGIngressZoneKey{
			Ifindex: ifindex, VLANID: userspaceWGUnTaggedVLANID,
		}, arrivalZone)
		if seedWGListener {
			updateUserspaceXDPTestMap(t, coll, "userspace_wg_zone_admission", wgAdmissionTestKey(zoneWAN, wgListenerV4), uint8(1))
			updateUserspaceXDPTestMap(t, coll, "userspace_wg_zone_admission", wgListenerSentinelKeyV4_19322(zoneWAN, wgListenerV4), uint8(1))
			updateUserspaceXDPTestMap(t, coll, "userspace_wg_zone_admission", userspaceWGAdmissionKey{
				ZoneID: zoneWAN, Port: 51820, AddrFamily: 10, Addr: wgListenerV6,
			}, uint8(1))
			updateUserspaceXDPTestMap(t, coll, "userspace_wg_zone_admission", wgListenerSentinelKeyV6_19322(zoneWAN, wgListenerV6), uint8(1))
		}
		return coll
	}

	t.Run("healthy non-WG local v4 IKE/500 head and tail both XDP_PASS", func(t *testing.T) {
		coll := setup(t, 1, true, zoneLAN, true)
		head := ipv4UDPFragTestPacket19322(remoteSrcV4, localNonWGV4, 500, 500, 0x2000, ikePayload)
		tail := ipv4UDPFragTestPacket19322(remoteSrcV4, localNonWGV4, 0, 0, 0x0003, tailPayload)
		if got := runUserspaceXDPTestPacket(t, coll, head); got != xdpActionPass {
			t.Fatalf("healthy non-WG local v4 head action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
		if got := runUserspaceXDPTestPacket(t, coll, tail); got != xdpActionPass {
			t.Fatalf("healthy non-WG local v4 tail action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "redirect_err")
	})

	t.Run("degraded ctrl-disabled non-WG local v4 IKE/500 head and tail both XDP_PASS", func(t *testing.T) {
		coll := setup(t, 0, false, zoneLAN, true)
		head := ipv4UDPFragTestPacket19322(remoteSrcV4, localNonWGV4, 500, 500, 0x2000, ikePayload)
		tail := ipv4UDPFragTestPacket19322(remoteSrcV4, localNonWGV4, 0, 0, 0x0003, tailPayload)
		if got := runUserspaceXDPTestPacket(t, coll, head); got != xdpActionPass {
			t.Fatalf("degraded ctrl=0 non-WG local v4 head action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
		if got := runUserspaceXDPTestPacket(t, coll, tail); got != xdpActionPass {
			t.Fatalf("degraded ctrl=0 non-WG local v4 tail action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
	})

	t.Run("degraded binding-not-ready non-WG local v4 IKE/500 head and tail both XDP_PASS", func(t *testing.T) {
		coll := setup(t, 1, false, zoneLAN, true)
		head := ipv4UDPFragTestPacket19322(remoteSrcV4, localNonWGV4, 500, 500, 0x2000, ikePayload)
		tail := ipv4UDPFragTestPacket19322(remoteSrcV4, localNonWGV4, 0, 0, 0x0003, tailPayload)
		if got := runUserspaceXDPTestPacket(t, coll, head); got != xdpActionPass {
			t.Fatalf("degraded binding-not-ready non-WG local v4 head action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
		if got := runUserspaceXDPTestPacket(t, coll, tail); got != xdpActionPass {
			t.Fatalf("degraded binding-not-ready non-WG local v4 tail action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
	})

	t.Run("healthy and degraded non-WG local v6 IKE/500 head and tail both XDP_PASS", func(t *testing.T) {
		head := ipv6UDPFragTestPacket19322(remoteSrcV6, localNonWGV6, 500, 500, 0x0001, ikePayload)
		tail := ipv6UDPFragTestPacket19322(remoteSrcV6, localNonWGV6, 0, 0, 0x0018, tailPayload)

		collHealthy := setup(t, 1, true, zoneLAN, true)
		if got := runUserspaceXDPTestPacket(t, collHealthy, head); got != xdpActionPass {
			t.Fatalf("healthy non-WG local v6 head action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
		if got := runUserspaceXDPTestPacket(t, collHealthy, tail); got != xdpActionPass {
			t.Fatalf("healthy non-WG local v6 tail action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
		assertUserspaceXDPDegradedPathStatAbsent(t, collHealthy, "redirect_err")

		collDegraded := setup(t, 0, false, zoneLAN, true)
		if got := runUserspaceXDPTestPacket(t, collDegraded, head); got != xdpActionPass {
			t.Fatalf("degraded non-WG local v6 head action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
		if got := runUserspaceXDPTestPacket(t, collDegraded, tail); got != xdpActionPass {
			t.Fatalf("degraded non-WG local v6 tail action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
	})

	t.Run("healthy WG-listener IP keeps WG data AND co-hosted fragmented UDP together on helper", func(t *testing.T) {
		coll := setup(t, 1, true, zoneWAN, true)
		wgHead := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 51820, 51820, 0x2000, wgDataPayload)
		wgTail := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 0, 0, 0x0003, tailPayload)
		ikeHead := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 500, 500, 0x2000, ikePayload)
		ikeTail := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 0, 0, 0x0003, tailPayload)

		// Empty XSK map returns XDP_DROP with redirect_err incremented when
		// the shim attempts XSK redirect to the helper.
		for _, tc := range []struct {
			name string
			pkt  []byte
		}{
			{"WG data head", wgHead},
			{"WG data tail", wgTail},
			{"co-hosted IKE/500 head", ikeHead},
			{"co-hosted IKE/500 tail", ikeTail},
		} {
			before := userspaceXDPDegradedPathStat(t, coll, "redirect_err")
			if got := runUserspaceXDPTestPacket(t, coll, tc.pkt); got != xdpActionDrop {
				t.Fatalf("%s action = %d, want XSK redirect attempt (XDP_DROP=%d)", tc.name, got, xdpActionDrop)
			}
			if after := userspaceXDPDegradedPathStat(t, coll, "redirect_err"); after != before+1 {
				t.Fatalf("%s did not attempt XSK redirect (redirect_err %d -> %d)", tc.name, before, after)
			}
		}

		// Unfragmented IKE/500 and WG handshakes on the same WG-listener IP still XDP_PASS directly.
		wholeIKE := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 500, 500, 0x0000, ikePayload)
		wholeWGHandshake := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 51820, 51820, 0x0000, wgHandshakePayload)
		if got := runUserspaceXDPTestPacket(t, coll, wholeIKE); got != xdpActionPass {
			t.Fatalf("unfragmented IKE/500 on WG-listener IP action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
		if got := runUserspaceXDPTestPacket(t, coll, wholeWGHandshake); got != xdpActionPass {
			t.Fatalf("unfragmented WG handshake on WG-listener IP action = %d, want XDP_PASS (%d)", got, xdpActionPass)
		}
	})

	t.Run("degraded WG-listener IP still fails closed on WG tail (#16438)", func(t *testing.T) {
		coll := setup(t, 0, false, zoneWAN, true)
		wgTail := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 0, 0, 0x0003, tailPayload)
		if got := runUserspaceXDPTestPacket(t, coll, wgTail); got != xdpActionDrop {
			t.Fatalf("degraded WG-listener tail action = %d, want XDP_DROP (%d)", got, xdpActionDrop)
		}
	})

	t.Run("cross-zone arrival to WG-listener IP stays consistent on both paths", func(t *testing.T) {
		head := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 500, 500, 0x2000, ikePayload)
		tail := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 0, 0, 0x0003, tailPayload)

		collHealthy := setup(t, 1, true, zoneLAN, true)
		if got := runUserspaceXDPTestPacket(t, collHealthy, head); got != xdpActionPass {
			t.Fatalf("healthy cross-zone head action = %d, want XDP_PASS", got)
		}
		if got := runUserspaceXDPTestPacket(t, collHealthy, tail); got != xdpActionPass {
			t.Fatalf("healthy cross-zone tail action = %d, want XDP_PASS", got)
		}

		collDegraded := setup(t, 0, false, zoneLAN, true)
		if got := runUserspaceXDPTestPacket(t, collDegraded, head); got != xdpActionPass {
			t.Fatalf("degraded cross-zone head action = %d, want XDP_PASS", got)
		}
		if got := runUserspaceXDPTestPacket(t, collDegraded, tail); got != xdpActionPass {
			t.Fatalf("degraded cross-zone tail action = %d, want XDP_PASS", got)
		}
	})

	t.Run("transit fragmented UDP redirects healthy and drops degraded", func(t *testing.T) {
		head := ipv4UDPFragTestPacket19322(remoteSrcV4, transitDstV4, 500, 500, 0x2000, ikePayload)
		tail := ipv4UDPFragTestPacket19322(remoteSrcV4, transitDstV4, 0, 0, 0x0003, tailPayload)

		collHealthy := setup(t, 1, true, zoneLAN, true)
		for _, tc := range []struct {
			name string
			pkt  []byte
		}{
			{"healthy transit head", head},
			{"healthy transit tail", tail},
		} {
			before := userspaceXDPDegradedPathStat(t, collHealthy, "redirect_err")
			if got := runUserspaceXDPTestPacket(t, collHealthy, tc.pkt); got != xdpActionDrop {
				t.Fatalf("%s action = %d, want XSK redirect attempt (XDP_DROP=%d)", tc.name, got, xdpActionDrop)
			}
			if after := userspaceXDPDegradedPathStat(t, collHealthy, "redirect_err"); after != before+1 {
				t.Fatalf("%s did not attempt XSK redirect (redirect_err %d -> %d)", tc.name, before, after)
			}
		}

		collDegraded := setup(t, 0, false, zoneLAN, true)
		if got := runUserspaceXDPTestPacket(t, collDegraded, head); got != xdpActionDrop {
			t.Fatalf("degraded transit head action = %d, want XDP_DROP", got)
		}
		if got := runUserspaceXDPTestPacket(t, collDegraded, tail); got != xdpActionDrop {
			t.Fatalf("degraded transit tail action = %d, want XDP_DROP", got)
		}
	})

	t.Run("crafted UDP dst_port=0 cannot spoof WG steer or WG worker claim via port-0 sentinel", func(t *testing.T) {
		coll := setup(t, 1, true, zoneWAN, true)
		// Unfragmented UDP dst_port=0 with WG type=4 or type=1 on a local
		// WG-listener IP with the port-0 sentinel populated must NOT trigger
		// wg_worker_claim (no redirect_err) and must take ordinary local
		// delivery (XDP_PASS).
		for _, tc := range []struct {
			name    string
			payload []byte
		}{
			{"unfragmented dst_port=0 WG type=4", wgDataPayload},
			{"unfragmented dst_port=0 WG type=1", wgHandshakePayload},
		} {
			pkt := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 40000, 0, 0x0000, tc.payload)
			beforeRedirect := userspaceXDPDegradedPathStat(t, coll, "redirect_err")
			if got := runUserspaceXDPTestPacket(t, coll, pkt); got != xdpActionPass {
				t.Fatalf("%s action = %d, want XDP_PASS (%d)", tc.name, got, xdpActionPass)
			}
			if afterRedirect := userspaceXDPDegradedPathStat(t, coll, "redirect_err"); afterRedirect != beforeRedirect {
				t.Fatalf("%s unexpectedly attempted XSK redirect (redirect_err %d -> %d)", tc.name, beforeRedirect, afterRedirect)
			}
		}

		// Even when the listener IP is excluded from local_v4 (interface-NAT
		// shape where wg_zone_admits_packet(..., false) is the sole gate on
		// wg_steer), a crafted unfragmented dst_port=0 type=1 packet must NOT
		// steal XDP_PASS via wg_steer even if port 0 is populated in ctrl.
		collIfNat := loadUserspaceXDPTestCollection(t)
		ifindex := userspaceXDPTestRunIfindex(t)
		bindingIndex := userspaceXDPTestRunBindingIndex(t, 0)
		ctrl := userspaceCtrlValue{
			Enabled:            1,
			MetadataVersion:    userspaceMetadataVersion,
			Workers:            1,
			QueueCount:         1,
			Flags:              userspaceCtrlFlagWgRx,
			WgPortCount:        2,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		}
		ctrl.WgPorts[0] = 51820
		ctrl.WgPorts[1] = 0 // hostile/uninitialized slot check: wg_zone_admits_packet rejects flow_dst_port==0
		updateUserspaceXDPTestCtrl(t, collIfNat, ctrl)
		updateUserspaceXDPTestIngress(t, collIfNat, ifindex)
		updateUserspaceXDPTestBinding(t, collIfNat, bindingIndex, userspaceBindingValue{Slot: 0, Flags: userspaceBindingReady})
		updateUserspaceXDPTestHeartbeat(t, collIfNat, 0)
		updateUserspaceXDPTestMap(t, collIfNat, "userspace_wg_ingress_zones", userspaceWGIngressZoneKey{
			Ifindex: ifindex, VLANID: userspaceWGUnTaggedVLANID,
		}, zoneWAN)
		updateUserspaceXDPTestMap(t, collIfNat, "userspace_wg_zone_admission", wgAdmissionTestKey(zoneWAN, wgListenerV4), uint8(1))
		updateUserspaceXDPTestMap(t, collIfNat, "userspace_wg_zone_admission", wgListenerSentinelKeyV4_19322(zoneWAN, wgListenerV4), uint8(1))

		spoofHandshake := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 40000, 0, 0x0000, wgHandshakePayload)
		before := userspaceXDPDegradedPathStat(t, collIfNat, "redirect_err")
		if got := runUserspaceXDPTestPacket(t, collIfNat, spoofHandshake); got != xdpActionDrop {
			t.Fatalf("non-local dst_port=0 WG type=1 spoofed wg_steer: action = %d, want XSK redirect (XDP_DROP=%d)", got, xdpActionDrop)
		}
		if after := userspaceXDPDegradedPathStat(t, collIfNat, "redirect_err"); after != before+1 {
			t.Fatalf("non-local dst_port=0 WG type=1 did not reach worker redirect (redirect_err %d -> %d)", before, after)
		}

		// Fragmented UDP dst_port=0 head on a WG-listener IP redirects to the
		// worker via wg_fragment rather than taking wg_steer XDP_PASS.
		fragZeroPort := ipv4UDPFragTestPacket19322(remoteSrcV4, wgListenerV4, 40000, 0, 0x2000, wgHandshakePayload)
		beforeFrag := userspaceXDPDegradedPathStat(t, coll, "redirect_err")
		if got := runUserspaceXDPTestPacket(t, coll, fragZeroPort); got != xdpActionDrop {
			t.Fatalf("fragmented dst_port=0 head action = %d, want XSK redirect (XDP_DROP=%d)", got, xdpActionDrop)
		}
		if afterFrag := userspaceXDPDegradedPathStat(t, coll, "redirect_err"); afterFrag != beforeFrag+1 {
			t.Fatalf("fragmented dst_port=0 head did not attempt XSK redirect (redirect_err %d -> %d)", beforeFrag, afterFrag)
		}
	})

	t.Run("IPv6 WG-listener IP with v6 port-0 sentinel redirects healthy and fails closed degraded", func(t *testing.T) {
		wgHeadV6 := ipv6UDPFragTestPacket19322(remoteSrcV6, wgListenerV6, 51820, 51820, 0x0001, wgDataPayload)
		wgTailV6 := ipv6UDPFragTestPacket19322(remoteSrcV6, wgListenerV6, 0, 0, 0x0018, tailPayload)
		ikeHeadV6 := ipv6UDPFragTestPacket19322(remoteSrcV6, wgListenerV6, 500, 500, 0x0001, ikePayload)
		ikeTailV6 := ipv6UDPFragTestPacket19322(remoteSrcV6, wgListenerV6, 0, 0, 0x0018, tailPayload)

		collHealthy := setup(t, 1, true, zoneWAN, true)
		for _, tc := range []struct {
			name string
			pkt  []byte
		}{
			{"v6 WG data head", wgHeadV6},
			{"v6 WG data tail", wgTailV6},
			{"v6 co-hosted IKE/500 head", ikeHeadV6},
			{"v6 co-hosted IKE/500 tail", ikeTailV6},
		} {
			before := userspaceXDPDegradedPathStat(t, collHealthy, "redirect_err")
			if got := runUserspaceXDPTestPacket(t, collHealthy, tc.pkt); got != xdpActionDrop {
				t.Fatalf("%s action = %d, want XSK redirect attempt (XDP_DROP=%d)", tc.name, got, xdpActionDrop)
			}
			if after := userspaceXDPDegradedPathStat(t, collHealthy, "redirect_err"); after != before+1 {
				t.Fatalf("%s did not attempt XSK redirect (redirect_err %d -> %d)", tc.name, before, after)
			}
		}

		// Degraded ctrl=0 and binding-not-ready both drop IPv6 WG-listener tails fail-closed (#16438).
		collDegradedCtrl := setup(t, 0, false, zoneWAN, true)
		if got := runUserspaceXDPTestPacket(t, collDegradedCtrl, wgTailV6); got != xdpActionDrop {
			t.Fatalf("degraded ctrl=0 v6 WG-listener tail action = %d, want XDP_DROP (%d)", got, xdpActionDrop)
		}
		collDegradedNotReady := setup(t, 1, false, zoneWAN, true)
		if got := runUserspaceXDPTestPacket(t, collDegradedNotReady, wgTailV6); got != xdpActionDrop {
			t.Fatalf("degraded binding-not-ready v6 WG-listener tail action = %d, want XDP_DROP (%d)", got, xdpActionDrop)
		}
	})
}
