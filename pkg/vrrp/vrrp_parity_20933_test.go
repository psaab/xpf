package vrrp

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestVRRPv2PacketRoundTripAndRejection20933(t *testing.T) {
	src := net.IPv4(192, 0, 2, 10)
	dst := net.IPv4(224, 0, 0, 18)
	vip := net.IPv4(192, 0, 2, 1)

	pkt := &VRRPPacket{
		Version:      2,
		VRID:         7,
		Priority:     150,
		MaxAdvertInt: 300, // 3s
		IPAddresses:  []net.IP{vip},
	}
	wire, err := pkt.Marshal(false, src, dst)
	if err != nil {
		t.Fatalf("Marshal v2: %v", err)
	}
	// RFC 3768: 8B header + 4B addr + 8B auth trailer = 20B
	if len(wire) != 20 {
		t.Fatalf("v2 wire length = %d, want 20", len(wire))
	}
	if wire[0] != 0x21 || wire[4] != 0 || wire[5] != 3 {
		t.Fatalf("unexpected v2 header bytes: %x", wire[:8])
	}
	parsed, err := ParseVRRPPacket(wire, false, src, dst)
	if err != nil {
		t.Fatalf("ParseVRRPPacket v2: %v", err)
	}
	if parsed.Version != 2 || parsed.VRID != 7 || parsed.Priority != 150 || parsed.MaxAdvertInt != 300 {
		t.Fatalf("parsed v2 = %+v", parsed)
	}
	if !parsed.SawNoPseudoHeader || parsed.SawPseudoHeader {
		t.Fatalf("v2 checksum flags = pseudo:%v noPseudo:%v, want false/true", parsed.SawPseudoHeader, parsed.SawNoPseudoHeader)
	}

	// Non-zero auth type must be rejected.
	badAuth := append([]byte(nil), wire...)
	badAuth[4] = 1
	if _, err := ParseVRRPPacket(badAuth, false, src, dst); err == nil {
		t.Fatal("v2 with authType=1 must be rejected")
	}
	// IPv6 VRRPv2 must be rejected on both marshal and parse.
	if _, err := pkt.Marshal(true, net.ParseIP("fe80::1"), net.ParseIP("ff02::12")); err == nil {
		t.Fatal("v2 Marshal over IPv6 must fail")
	}
	if _, err := ParseVRRPPacket(wire, true, net.ParseIP("fe80::1"), net.ParseIP("ff02::12")); err == nil {
		t.Fatal("v2 Parse over IPv6 must fail")
	}
}

func TestVRRPv3ChecksumModesAndAutoAdapt20933(t *testing.T) {
	src := net.IPv4(192, 0, 2, 10)
	dst := net.IPv4(224, 0, 0, 18)
	vip := net.IPv4(192, 0, 2, 1)

	pRFC := &VRRPPacket{
		Version:        3,
		VRID:           10,
		Priority:       100,
		MaxAdvertInt:   100,
		IPAddresses:    []net.IP{vip},
		NoPseudoHeader: true,
	}
	wireRFC, err := pRFC.Marshal(false, src, dst)
	if err != nil {
		t.Fatalf("Marshal RFC 9568: %v", err)
	}
	parsedRFC, err := ParseVRRPPacket(wireRFC, false, src, dst)
	if err != nil {
		t.Fatalf("Parse RFC 9568: %v", err)
	}
	if !parsedRFC.SawNoPseudoHeader {
		t.Fatal("RFC 9568 advert must report SawNoPseudoHeader=true")
	}

	pPseudo := &VRRPPacket{
		Version:        3,
		VRID:           10,
		Priority:       100,
		MaxAdvertInt:   100,
		IPAddresses:    []net.IP{vip},
		NoPseudoHeader: false,
	}
	wirePseudo, err := pPseudo.Marshal(false, src, dst)
	if err != nil {
		t.Fatalf("Marshal pseudo-header: %v", err)
	}
	if bytes.Equal(wireRFC[6:8], wirePseudo[6:8]) {
		t.Fatal("RFC 9568 and pseudo-header checksums should differ")
	}
	parsedPseudo, err := ParseVRRPPacket(wirePseudo, false, src, dst)
	if err != nil {
		t.Fatalf("Parse pseudo-header: %v", err)
	}
	if !parsedPseudo.SawPseudoHeader {
		t.Fatal("pseudo-header advert must report SawPseudoHeader=true")
	}

	// Auto-adapt mode starts in RFC 9568 (no pseudo-header) and adapts to peer.
	vi := &vrrpInstance{
		cfg: Instance{
			Interface:    "eth0",
			Family:       "inet",
			GroupID:      10,
			Priority:     100,
			Version:      3,
			ChecksumMode: ChecksumModeAuto,
		},
	}
	vi.mu.RLock()
	initialNoPseudo := vi.txNoPseudoHeaderLocked()
	vi.mu.RUnlock()
	if !initialNoPseudo {
		t.Fatal("auto mode must start in RFC 9568 (NoPseudoHeader=true)")
	}
	parsedPseudo.SrcIP = net.IPv4(192, 0, 2, 20)
	if !vi.acceptPacketVersionAndChecksum(parsedPseudo) {
		t.Fatal("auto mode must accept v3 peer advert")
	}
	vi.mu.RLock()
	adaptedNoPseudo := vi.txNoPseudoHeaderLocked()
	vi.mu.RUnlock()
	if adaptedNoPseudo {
		t.Fatal("auto mode must adapt to pseudo-header after hearing pseudo-header peer")
	}
	// Version mismatch must be rejected and counted.
	v2Pkt := &VRRPPacket{Version: 2, VRID: 10, Priority: 200, SrcIP: net.IPv4(192, 0, 2, 20)}
	if vi.acceptPacketVersionAndChecksum(v2Pkt) {
		t.Fatal("v3 instance must reject v2 packet")
	}
	if vi.versionMismatches.Load() != 1 {
		t.Fatalf("versionMismatches = %d, want 1", vi.versionMismatches.Load())
	}
}

func TestVRRPVirtualMACAndV2Timing20933(t *testing.T) {
	mac4 := VirtualMAC(false, 42)
	if mac4.String() != "00:00:5e:00:01:2a" {
		t.Fatalf("VirtualMAC v4 = %s", mac4)
	}
	isV6, vrid, ok := IsVirtualMAC(mac4)
	if !ok || isV6 || vrid != 42 {
		t.Fatalf("IsVirtualMAC(v4) = (%v, %d, %v)", isV6, vrid, ok)
	}
	mac6 := VirtualMAC(true, 42)
	if mac6.String() != "00:00:5e:00:02:2a" {
		t.Fatalf("VirtualMAC v6 = %s", mac6)
	}
	isV6, vrid, ok = IsVirtualMAC(mac6)
	if !ok || !isV6 || vrid != 42 {
		t.Fatalf("IsVirtualMAC(v6) = (%v, %d, %v)", isV6, vrid, ok)
	}
	if got := VirtualLinkLocal(42).String(); got != "fe80::200:5eff:fe00:22a" {
		t.Fatalf("VirtualLinkLocal(42) = %s, want fe80::200:5eff:fe00:22a", got)
	}
	// VRRPv2 Skew_Time uses 1s unit even when interval is 5s (RFC 3768 §6.1).
	skewV2 := skewTimeForVersion(2, 5*time.Second, 128)
	if skewV2 != 500*time.Millisecond {
		t.Fatalf("v2 skew = %v, want 500ms", skewV2)
	}
	skewV3 := skewTimeForVersion(3, 5*time.Second, 128)
	if skewV3 != 2500*time.Millisecond {
		t.Fatalf("v3 skew = %v, want 2.5s", skewV3)
	}
}

func TestVRRPMultiInterfaceTrackAndWithdraw20933(t *testing.T) {
	tracks := []TrackEntry{
		{Interface: "ge-0-0-1", PriorityCost: 30},
		{Interface: "ge-0-0-2", PriorityCost: 40},
		{Interface: "ge-0-0-3", WithdrawOnDown: true},
	}
	vi := &vrrpInstance{
		cfg: Instance{
			Interface:       "ge-0-0-0",
			Family:          "inet",
			GroupID:         1,
			Priority:        150,
			TrackInterface:  "ge-0-0-1",
			TrackInterfaces: tracks,
		},
		configUpdatedCh: make(chan struct{}, 1),
	}
	if got := vi.getPriority(); got != 150 {
		t.Fatalf("initial priority = %d, want 150", got)
	}
	vi.setTrackDownFor("ge-0-0-1", true)
	if got := vi.getPriority(); got != 120 {
		t.Fatalf("after ge-0-0-1 down: priority = %d, want 120", got)
	}
	vi.setTrackDownFor("ge-0-0-2", true)
	if got := vi.getPriority(); got != 80 {
		t.Fatalf("after ge-0-0-1+2 down: priority = %d, want 80", got)
	}
	// WithdrawOnDown (decrement 0) drops effective priority to 0 and flags withdrawal.
	vi.setTrackDownFor("ge-0-0-3", true)
	if got := vi.getPriority(); got != 0 {
		t.Fatalf("after withdraw link down: priority = %d, want 0", got)
	}
	if !vi.isTrackWithdrawn() {
		t.Fatal("isTrackWithdrawn must be true when decrement-0 interface is down")
	}
	// Recovery restores summed deduction from remaining down links.
	vi.setTrackDownFor("ge-0-0-3", false)
	if vi.isTrackWithdrawn() {
		t.Fatal("isTrackWithdrawn must clear after recovery")
	}
	if got := vi.getPriority(); got != 80 {
		t.Fatalf("after withdraw link recovery: priority = %d, want 80", got)
	}
}
