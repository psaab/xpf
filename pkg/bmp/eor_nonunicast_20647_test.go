package bmp

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/forwarding"
)

func buildRawBGPUpdateFrame(withdrawn, pathAttrs, nlri []byte) []byte {
	bodyLen := 2 + len(withdrawn) + 2 + len(pathAttrs) + len(nlri)
	totalLen := bgpHeaderLen + bodyLen
	buf := make([]byte, totalLen)
	for i := 0; i < 16; i++ {
		buf[i] = 0xff
	}
	binary.BigEndian.PutUint16(buf[16:18], uint16(totalLen))
	buf[18] = bgpMsgTypeUpdate
	off := bgpHeaderLen
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(withdrawn)))
	off += 2
	copy(buf[off:], withdrawn)
	off += len(withdrawn)
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(pathAttrs)))
	off += 2
	copy(buf[off:], pathAttrs)
	off += len(pathAttrs)
	copy(buf[off:], nlri)
	return buf
}

func buildNonUnicastMPReachUpdate(afi uint16, safi byte) []byte {
	// MP_REACH_NLRI: AFI(2) + SAFI(1) + nhLen(1=4) + nh(4) + reserved(1) + dummy NLRI(4)
	mpVal := []byte{
		byte(afi >> 8), byte(afi), safi,
		4, 192, 0, 2, 1,
		0,
		24, 10, 20, 30,
	}
	pa := append([]byte{0x80, bgpAttrMPReach, byte(len(mpVal))}, mpVal...)
	return buildRawBGPUpdateFrame(nil, pa, nil)
}

func buildMPUnreachEORUpdate(afi uint16, safi byte) []byte {
	mpVal := []byte{byte(afi >> 8), byte(afi), safi}
	pa := append([]byte{0x80, bgpAttrMPUnreach, byte(len(mpVal))}, mpVal...)
	return buildRawBGPUpdateFrame(nil, pa, nil)
}

func buildBMPFrameFromBGPUpdate(peer netip.Addr, asn uint32, postPolicy bool, bgpUpd []byte) []byte {
	body := append(buildPerPeerHeader(peer, asn, postPolicy), bgpUpd...)
	hdr := make([]byte, CommonHeaderLen)
	hdr[0] = BMPVersion
	binary.BigEndian.PutUint32(hdr[1:5], uint32(CommonHeaderLen+len(body)))
	hdr[5] = TypeRouteMonitoring
	return append(hdr, body...)
}

// #20647: non-unicast MP_REACH / MP_UNREACH updates must NEVER be classified as
// End-of-RIB by DecodeMessage or live Server dispatch, while genuine IPv4/IPv6
// unicast End-of-RIB markers still settle and publish Fresh.
func TestBMPNonUnicastUpdateDoesNotTriggerEndOfRIB_20647(t *testing.T) {
	peer := netip.MustParseAddr("192.0.2.10")

	// 1. DecodeMessage classification checks.
	evpnFrame := buildBMPFrameFromBGPUpdate(peer, 65001, true, buildNonUnicastMPReachUpdate(25, 70))
	msg, err := DecodeMessage(evpnFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(EVPN MP_REACH): %v", err)
	}
	if len(msg.Routes) != 0 || msg.EndOfRIB {
		t.Fatalf("EVPN MP_REACH decoded as (routes=%d, EndOfRIB=%v), want (0, false)", len(msg.Routes), msg.EndOfRIB)
	}

	evpnEORFrame := buildBMPFrameFromBGPUpdate(peer, 65001, true, buildMPUnreachEORUpdate(25, 70))
	msgEvpnEOR, err := DecodeMessage(evpnEORFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(EVPN MP_UNREACH EOR): %v", err)
	}
	if msgEvpnEOR.EndOfRIB {
		t.Fatalf("unsupported EVPN MP_UNREACH EOR set EndOfRIB=true, want false")
	}

	v6EORFrame := buildBMPFrameFromBGPUpdate(peer, 65001, true, buildMPUnreachEORUpdate(afiIPv6, safiUnicast))
	msgV6EOR, err := DecodeMessage(v6EORFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(IPv6 unicast EOR): %v", err)
	}
	if !msgV6EOR.EndOfRIB {
		t.Fatalf("IPv6 unicast MP_UNREACH EOR decoded EndOfRIB=false, want true")
	}

	// 2. Live dispatch through Server.dispatchAt: feed a non-unicast EVPN
	// announcement amid busy unicast updates -> tracker MUST remain Pending
	// across a settle window, then become Fresh with all learned routes after
	// a real IPv4 End-of-RIB.
	now := time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC)
	srv := &Server{
		tracker: NewTracker(2*time.Second, 30*time.Second, 100),
		targets: map[netip.Addr]uint32{peer: 1},
		peers:   make(map[netip.Addr]PeerInfo),
		peerGen: make(map[netip.Addr]uint64),
	}
	srv.tracker.Connected(now)
	peerUp := buildPeerUpFrame(peer, 65001, true)
	srv.dispatchAt(Header{Type: TypePeerUp}, peerUp[CommonHeaderLen:], now)

	p1 := netip.MustParsePrefix("198.51.100.0/24")
	p2 := netip.MustParsePrefix("203.0.113.0/24")
	r1 := buildRouteMonFrame(peer, 65001, true, []netip.Prefix{p1}, nil, nil, nil)
	srv.dispatchAt(Header{Type: TypeRouteMonitoring}, r1[CommonHeaderLen:], now.Add(100*time.Millisecond))

	// Inject EVPN MP_REACH announcement (non-unicast SAFI).
	srv.dispatchAt(Header{Type: TypeRouteMonitoring}, evpnFrame[CommonHeaderLen:], now.Add(200*time.Millisecond))

	// Keep unicast dump busy (sub-settle updates every 1s) past the 2s settle window.
	for step := 1; step <= 4; step++ {
		ts := now.Add(time.Duration(step) * time.Second)
		upd := buildRouteMonFrame(peer, 65001, true, []netip.Prefix{p2}, nil, nil, nil)
		srv.dispatchAt(Header{Type: TypeRouteMonitoring}, upd[CommonHeaderLen:], ts)
		if srv.tracker.Tick(ts) {
			t.Fatalf("tracker published Fresh prematurely at step %d after non-unicast MP_REACH", step)
		}
	}
	if srv.tracker.State() != forwarding.EligPending {
		t.Fatalf("tracker state = %v, want EligPending before real End-of-RIB", srv.tracker.State())
	}

	// Send real empty IPv4 unicast End-of-RIB; after settle window it MUST publish Fresh with both routes.
	eorAt := now.Add(5 * time.Second)
	eorFrame := buildRouteMonFrame(peer, 65001, true, nil, nil, nil, nil)
	srv.dispatchAt(Header{Type: TypeRouteMonitoring}, eorFrame[CommonHeaderLen:], eorAt)
	if !srv.tracker.Tick(eorAt.Add(3*time.Second)) || srv.tracker.State() != forwarding.EligFresh {
		t.Fatalf("tracker failed to become Fresh after real IPv4 End-of-RIB: state=%v", srv.tracker.State())
	}
	tab := srv.tracker.Table()
	if tab.LookupAddr(netip.MustParseAddr("198.51.100.1"))&1 == 0 ||
		tab.LookupAddr(netip.MustParseAddr("203.0.113.1"))&1 == 0 {
		t.Fatalf("published table missing learned routes after real End-of-RIB")
	}
}
