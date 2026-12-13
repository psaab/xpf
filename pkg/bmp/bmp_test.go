package bmp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/forwarding"
)

// --- Wire frame builders for tests ---

func buildBMPFrame(msgType uint8, body []byte) []byte {
	total := uint32(CommonHeaderLen + len(body))
	buf := make([]byte, total)
	buf[0] = BMPVersion
	binary.BigEndian.PutUint32(buf[1:5], total)
	buf[5] = msgType
	copy(buf[CommonHeaderLen:], body)
	return buf
}

func buildPerPeerHeader(addr netip.Addr, asn uint32, postPolicy bool) []byte {
	hdr := make([]byte, PerPeerHeaderLen)
	var flags uint8
	if postPolicy {
		flags |= peerFlagL
	}
	if addr.Is6() {
		flags |= peerFlagV
		a := addr.As16()
		copy(hdr[10:26], a[:])
	} else {
		a := addr.As4()
		copy(hdr[22:26], a[:])
	}
	hdr[1] = flags
	binary.BigEndian.PutUint32(hdr[26:30], asn)
	binary.BigEndian.PutUint32(hdr[34:38], uint32(time.Now().Unix()))
	return hdr
}

func buildBGPOpen(asn uint16, bgpID [4]byte) []byte {
	// 16B marker + 2B len(29) + 1B type(1) + 1B ver(4) + 2B AS + 2B hold(90) + 4B bgpID + 1B optLen(0)
	buf := make([]byte, 29)
	for i := 0; i < 16; i++ {
		buf[i] = 0xff
	}
	binary.BigEndian.PutUint16(buf[16:18], 29)
	buf[18] = bgpMsgTypeOpen
	buf[19] = 4
	binary.BigEndian.PutUint16(buf[20:22], asn)
	binary.BigEndian.PutUint16(buf[22:24], 90)
	copy(buf[24:28], bgpID[:])
	return buf
}

func buildPeerUpFrame(peer netip.Addr, asn uint32, postPolicy bool) []byte {
	body := buildPerPeerHeader(peer, asn, postPolicy)
	local := make([]byte, 20)
	binary.BigEndian.PutUint16(local[16:18], 179)
	binary.BigEndian.PutUint16(local[18:20], 50179)
	body = append(body, local...)
	body = append(body, buildBGPOpen(uint16(asn), [4]byte{1, 1, 1, 1})...)
	body = append(body, buildBGPOpen(uint16(asn), [4]byte{2, 2, 2, 2})...)
	return buildBMPFrame(TypePeerUp, body)
}

func buildPeerDownFrame(peer netip.Addr, asn uint32, reason uint8) []byte {
	body := buildPerPeerHeader(peer, asn, true)
	body = append(body, reason)
	if reason == 2 {
		body = append(body, 0x00, 0x01)
	}
	return buildBMPFrame(TypePeerDown, body)
}

func encodePrefixNLRI(p netip.Prefix) []byte {
	p = p.Masked()
	bits := p.Bits()
	nBytes := (bits + 7) / 8
	out := make([]byte, 1+nBytes)
	out[0] = byte(bits)
	if p.Addr().Is4() {
		a := p.Addr().As4()
		copy(out[1:], a[:nBytes])
	} else {
		a := p.Addr().As16()
		copy(out[1:], a[:nBytes])
	}
	return out
}

func buildBGPUpdate(v4Add, v4Del, v6Add, v6Del []netip.Prefix) []byte {
	var withdrawn []byte
	for _, p := range v4Del {
		withdrawn = append(withdrawn, encodePrefixNLRI(p)...)
	}
	var nlri []byte
	for _, p := range v4Add {
		nlri = append(nlri, encodePrefixNLRI(p)...)
	}
	var attrs []byte
	if len(v6Add) > 0 {
		var mp []byte
		mp = binary.BigEndian.AppendUint16(mp, afiIPv6)
		mp = append(mp, safiUnicast, 16)
		mp = append(mp, make([]byte, 16)...) // next-hop
		mp = append(mp, 0)                   // reserved
		for _, p := range v6Add {
			mp = append(mp, encodePrefixNLRI(p)...)
		}
		attrs = append(attrs, 0x80|bgpAttrFlagExtLen, bgpAttrMPReach)
		attrs = binary.BigEndian.AppendUint16(attrs, uint16(len(mp)))
		attrs = append(attrs, mp...)
	}
	if len(v6Del) > 0 {
		var mp []byte
		mp = binary.BigEndian.AppendUint16(mp, afiIPv6)
		mp = append(mp, safiUnicast)
		for _, p := range v6Del {
			mp = append(mp, encodePrefixNLRI(p)...)
		}
		attrs = append(attrs, 0x80|bgpAttrFlagExtLen, bgpAttrMPUnreach)
		attrs = binary.BigEndian.AppendUint16(attrs, uint16(len(mp)))
		attrs = append(attrs, mp...)
	}

	var body []byte
	body = binary.BigEndian.AppendUint16(body, uint16(len(withdrawn)))
	body = append(body, withdrawn...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(attrs)))
	body = append(body, attrs...)
	body = append(body, nlri...)

	total := bgpHeaderLen + len(body)
	msg := make([]byte, total)
	for i := 0; i < 16; i++ {
		msg[i] = 0xff
	}
	binary.BigEndian.PutUint16(msg[16:18], uint16(total))
	msg[18] = bgpMsgTypeUpdate
	copy(msg[bgpHeaderLen:], body)
	return msg
}

func buildRouteMonFrame(peer netip.Addr, asn uint32, postPolicy bool, v4Add, v4Del, v6Add, v6Del []netip.Prefix) []byte {
	body := buildPerPeerHeader(peer, asn, postPolicy)
	body = append(body, buildBGPUpdate(v4Add, v4Del, v6Add, v6Del)...)
	return buildBMPFrame(TypeRouteMonitoring, body)
}

func buildInitiationFrame(sysName, sysDescr string) []byte {
	var body []byte
	appendTLV := func(typ uint16, val string) {
		body = binary.BigEndian.AppendUint16(body, typ)
		body = binary.BigEndian.AppendUint16(body, uint16(len(val)))
		body = append(body, val...)
	}
	appendTLV(InfoTLVSysName, sysName)
	appendTLV(InfoTLVSysDescr, sysDescr)
	return buildBMPFrame(TypeInitiation, body)
}

func buildTerminationFrame(reason uint16, msg string) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, TermTLVReason)
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, reason)
	body = binary.BigEndian.AppendUint16(body, TermTLVString)
	body = binary.BigEndian.AppendUint16(body, uint16(len(msg)))
	body = append(body, msg...)
	return buildBMPFrame(TypeTermination, body)
}

func buildStatsFrame(peer netip.Addr, asn uint32) []byte {
	body := buildPerPeerHeader(peer, asn, true)
	body = binary.BigEndian.AppendUint32(body, 1) // 1 stat TLV
	body = binary.BigEndian.AppendUint16(body, 7) // Adj-RIB-In routes
	body = binary.BigEndian.AppendUint16(body, 8)
	body = binary.BigEndian.AppendUint64(body, 42)
	return buildBMPFrame(TypeStatistics, body)
}

func TestDecodeAllMessageTypes(t *testing.T) {
	peer4 := netip.MustParseAddr("192.0.2.1")

	initFrame := buildInitiationFrame("frr-edge-1", "FRRouting 10.6")
	m, err := DecodeMessage(initFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(Initiation): %v", err)
	}
	if m.Initiation == nil || m.Initiation.SysName != "frr-edge-1" || m.Initiation.SysDescr != "FRRouting 10.6" {
		t.Fatalf("unexpected Initiation: %+v", m.Initiation)
	}

	puFrame := buildPeerUpFrame(peer4, 65001, true)
	m, err = DecodeMessage(puFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(PeerUp): %v", err)
	}
	if m.PerPeer == nil || m.PerPeer.Address != peer4 || m.PerPeer.AS != 65001 || !m.PerPeer.PostPolicy {
		t.Fatalf("unexpected PeerUp PerPeer: %+v", m.PerPeer)
	}

	rmFrame := buildRouteMonFrame(
		peer4, 65001, true,
		[]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
	)
	m, err = DecodeMessage(rmFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(RouteMonitoring): %v", err)
	}
	if len(m.Routes) != 4 {
		t.Fatalf("expected 4 route changes, got %d: %+v", len(m.Routes), m.Routes)
	}

	eorFrame := buildRouteMonFrame(peer4, 65001, true, nil, nil, nil, nil)
	m, err = DecodeMessage(eorFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(EoR): %v", err)
	}
	if !m.EndOfRIB || len(m.Routes) != 0 {
		t.Fatalf("expected EndOfRIB=true and 0 routes")
	}

	stFrame := buildStatsFrame(peer4, 65001)
	m, err = DecodeMessage(stFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(Stats): %v", err)
	}
	if m.Stats == nil || len(m.Stats.Counters) != 1 || m.Stats.Counters[0].Value != 42 {
		t.Fatalf("unexpected Stats: %+v", m.Stats)
	}

	pdFrame := buildPeerDownFrame(peer4, 65001, 4)
	m, err = DecodeMessage(pdFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(PeerDown): %v", err)
	}
	if m.PeerDown == nil || m.PeerDown.Reason != 4 {
		t.Fatalf("unexpected PeerDown: %+v", m.PeerDown)
	}

	termFrame := buildTerminationFrame(0, "admin shutdown")
	m, err = DecodeMessage(termFrame)
	if err != nil {
		t.Fatalf("DecodeMessage(Termination): %v", err)
	}
	if m.Termination == nil || !m.Termination.HasReason || m.Termination.Reason != 0 {
		t.Fatalf("unexpected Termination: %+v", m.Termination)
	}
}

func TestDecodeRejectsMalformedFrames(t *testing.T) {
	badFrames := [][]byte{
		{},
		{2, 0, 0, 0, 6, 4},        // wrong version 2
		{3, 0, 0, 0, 4, 4},        // length < 6
		{3, 0x0f, 0, 0, 0, 4},     // length > MaxMessageLen
		{3, 0, 0, 0, 6, 99},       // unknown type
		{3, 0, 0, 0, 10, 4, 0, 1}, // truncated frame
	}
	for i, f := range badFrames {
		if _, err := DecodeMessage(f); err == nil {
			t.Errorf("badFrames[%d] unexpectedly succeeded", i)
		}
	}
}

func TestProvenanceLifecycleAndPartialRebuildInvariant(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tr := NewTracker(2*time.Second, 30*time.Second, 2)
	if tr.State() != forwarding.EligPending {
		t.Fatalf("initial state = %v, want pending", tr.State())
	}

	// Connect and stay quiet without PeerUp -> must NOT settle.
	tr.Connected(now)
	if tr.Tick(now.Add(5 * time.Second)) {
		t.Fatalf("must not settle without PeerUp")
	}
	if tr.State() != forwarding.EligPending {
		t.Fatalf("state without PeerUp = %v, want pending", tr.State())
	}

	// PeerUp + 2 routes + 1 route over cap (maxRoutesPerPeer=2).
	tr.PeerUp(now.Add(6 * time.Second))
	if !tr.Route(netip.MustParsePrefix("203.0.113.0/24"), 0b01, false, now.Add(6*time.Second)) {
		t.Fatalf("route 1 should be accepted")
	}
	if !tr.Route(netip.MustParsePrefix("198.51.100.0/24"), 0b01, false, now.Add(6*time.Second)) {
		t.Fatalf("route 2 should be accepted")
	}
	if tr.Route(netip.MustParsePrefix("192.0.2.0/24"), 0b01, false, now.Add(6*time.Second)) {
		t.Fatalf("route 3 should be dropped by per-peer cap")
	}
	if tr.RoutesDropped() != 1 {
		t.Fatalf("RoutesDropped = %d, want 1", tr.RoutesDropped())
	}

	// Settle -> publishes fresh table.
	if !tr.Tick(now.Add(9 * time.Second)) {
		t.Fatalf("expected settle publish")
	}
	if tr.State() != forwarding.EligFresh {
		t.Fatalf("state = %v, want fresh", tr.State())
	}
	firstTab := tr.Table()
	if firstTab.LookupAddr(netip.MustParseAddr("203.0.113.1")) != 0b01 {
		t.Fatalf("expected bit 0b01 for 203.0.113.1")
	}

	// Disconnect -> marks STALE, keeps published table intact.
	tr.Disconnected(now.Add(10 * time.Second))
	if tr.State() != forwarding.EligStale || tr.Table() != firstTab {
		t.Fatalf("disconnect should mark STALE and keep table")
	}

	// Reconnect, receive partial dump (different prefix), disconnect BEFORE settle ->
	// partial rebuild MUST be discarded and original table MUST remain!
	tr.Connected(now.Add(12 * time.Second))
	tr.PeerUp(now.Add(12 * time.Second))
	tr.Route(netip.MustParsePrefix("10.0.0.0/8"), 0b10, false, now.Add(12*time.Second))
	tr.Disconnected(now.Add(13 * time.Second))
	if tr.Table() != firstTab || tr.State() != forwarding.EligStale {
		t.Fatalf("partial rebuild leaked across disconnect")
	}

	// Adoption across restart preserves expiry clock.
	snap := tr.Snapshot()
	tr2 := NewTracker(2*time.Second, 30*time.Second, 100)
	tr2.Adopt(snap.Table, snap.CompletedAt)
	if tr2.State() != forwarding.EligStale || tr2.Table() != firstTab {
		t.Fatalf("adopted tracker state=%v, want stale with prior table", tr2.State())
	}
	if !tr2.Tick(now.Add(40 * time.Second)) {
		t.Fatalf("expected adopted tracker to expire after 30s")
	}
	if tr2.State() != forwarding.EligExpired {
		t.Fatalf("state after expiry = %v, want expired", tr2.State())
	}
	if tr2.Table().LookupAddr(netip.MustParseAddr("203.0.113.1")) != 0 {
		t.Fatalf("expired table should be empty")
	}
}

func TestServerAllowListIdleDropAndEndToEndForwardingFailover(t *testing.T) {
	// 1. Verify allow-list rejects loopback when only 198.51.100.0/24 is allowed.
	srvReject, err := Listen(Config{
		Listen: "127.0.0.1:0",
		Allow:  []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		Settle: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Listen(reject): %v", err)
	}
	defer srvReject.Close()
	c, err := net.Dial("tcp", srvReject.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	buf := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = c.Read(buf)
	_ = c.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srvReject.Stats().Rejected == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if srvReject.Stats().Rejected == 0 {
		t.Fatalf("expected allow-list rejection counter > 0")
	}

	// 2. End-to-end FRR->BMP->forwarding.Manager dynamic withdrawal failover test.
	mgr := forwarding.NewManager()
	peerA := netip.MustParseAddr("192.0.2.1")
	peerB := netip.MustParseAddr("192.0.2.2")
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name:           "transit",
			RoutingTable:   forwarding.DefaultTable,
			Fallback:       forwarding.FallbackDrop,
			BGPEligibility: true,
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", NextHop: peerA, Interface: "ge-0/0/0.0", Weight: 50},
				{Name: "isp-b", NextHop: peerB, Interface: "ge-0/0/1.0", Weight: 50},
			},
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "steer-all",
			Interfaces: []string{"ge-0/0/2.0"},
			Terms:      []forwarding.TermSpec{{Name: "all", Group: "transit"}},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	srv, err := Listen(Config{
		Listen:  "127.0.0.1:0",
		Table:   forwarding.DefaultTable,
		Settle:  150 * time.Millisecond,
		Expiry:  30 * time.Second,
		Targets: mgr.EligibilityTargets(forwarding.DefaultTable),
		Allow:   []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Publish: func(tab *forwarding.EligTable, state forwarding.EligState) {
			mgr.SetEligibility(forwarding.DefaultTable, tab, state)
		},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatalf("Dial BMP: %v", err)
	}
	defer conn.Close()

	dstPfx := netip.MustParsePrefix("203.0.113.0/24")
	// Send Initiation + PeerUp(A, B) + RouteMonitoring(A, B announce dstPfx) + EoR
	var stream []byte
	stream = append(stream, buildInitiationFrame("frr-lab", "FRR 10.6")...)
	stream = append(stream, buildPeerUpFrame(peerA, 65001, true)...)
	stream = append(stream, buildPeerUpFrame(peerB, 65002, true)...)
	stream = append(stream, buildRouteMonFrame(peerA, 65001, true, []netip.Prefix{dstPfx}, nil, nil, nil)...)
	stream = append(stream, buildRouteMonFrame(peerB, 65002, true, []netip.Prefix{dstPfx}, nil, nil, nil)...)
	stream = append(stream, buildRouteMonFrame(peerA, 65001, true, nil, nil, nil, nil)...)
	if _, err := conn.Write(stream); err != nil {
		t.Fatalf("Write initial BMP stream: %v", err)
	}

	waitFor := func(cond func() bool, msg string) {
		t.Helper()
		end := time.Now().Add(3 * time.Second)
		for time.Now().Before(end) {
			if cond() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", msg)
	}

	waitFor(func() bool { return srv.State() == forwarding.EligFresh }, "initial BMP settle -> EligFresh")

	// Verify both members are candidates for 203.0.113.42.
	ex, err := mgr.Explain(forwarding.ExplainRequest{
		Interface:  "ge-0/0/2.0",
		Src:        netip.MustParseAddr("10.0.0.1"),
		Dst:        netip.MustParseAddr("203.0.113.42"),
		Proto:      6,
		SrcPort:    11111,
		DstPort:    443,
		SrcPortSet: true,
	})
	if err != nil {
		t.Fatalf("Explain initial: %v", err)
	}
	if ex.Decision != "member" || len(ex.Members) != 2 || !ex.Members[0].Candidate || !ex.Members[1].Candidate {
		t.Fatalf("expected both isp-a and isp-b eligible initially, got %+v", ex)
	}

	// Dynamically withdraw 203.0.113.0/24 from Peer A via BMP Route Monitoring.
	withdrawFrame := buildRouteMonFrame(peerA, 65001, true, nil, []netip.Prefix{dstPfx}, nil, nil)
	if _, err := conn.Write(withdrawFrame); err != nil {
		t.Fatalf("Write withdraw: %v", err)
	}

	waitFor(func() bool {
		ex2, err := mgr.Explain(forwarding.ExplainRequest{
			Interface:  "ge-0/0/2.0",
			Src:        netip.MustParseAddr("10.0.0.1"),
			Dst:        netip.MustParseAddr("203.0.113.42"),
			Proto:      6,
			SrcPort:    11111,
			DstPort:    443,
			SrcPortSet: true,
		})
		return err == nil && ex2.Decision == "member" && ex2.Member == "isp-b" && !ex2.Members[0].Candidate && ex2.Members[1].Candidate
	}, "BMP withdrawal to shift traffic to isp-b")

	// Check Status & Provenance observability.
	st := srv.Status(true, 16)
	if !st.Configured || !st.Stats.Connected || st.Stats.SysName != "frr-lab" || len(st.Peers) != 2 || len(st.Provenance) != 1 {
		t.Fatalf("unexpected BMP status: %+v", st)
	}
}

func TestListenRejectsNonLoopbackWithoutAllow(t *testing.T) {
	if _, err := Listen(Config{Listen: "0.0.0.0:0"}); err == nil {
		t.Fatalf("expected non-loopback Listen without Allow to fail closed")
	}
}

func TestServerPreSettleAbsoluteDeadlineAndTermination(t *testing.T) {
	// 1. Absolute pre-settle deadline: non-settling frames (Initiation/Stats)
	// MUST NOT extend the pre-settle deadline indefinitely.
	srv, err := Listen(Config{
		Listen: "127.0.0.1:0",
		Settle: 500 * time.Millisecond,
		Idle:   200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	// Continuously drip Initiation frames every 40ms for 1s; server must drop
	// after ~200ms absolute pre-settle deadline.
	initFrame := buildInitiationFrame("noisy", "noise")
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		buf := make([]byte, 16)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(buf)
	}()
	for i := 0; i < 15; i++ {
		if _, werr := conn.Write(initFrame); werr != nil {
			break
		}
		select {
		case <-closed:
			i = 15
		case <-time.After(40 * time.Millisecond):
		}
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatalf("noisy non-settling sender was not dropped by absolute pre-settle deadline")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.Stats().IdleDrops == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Stats().IdleDrops == 0 {
		t.Fatalf("expected IdleDrops > 0, got %+v", srv.Stats())
	}

	// 2. TypeTermination closes the session immediately.
	conn2, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatalf("Dial2: %v", err)
	}
	defer conn2.Close()
	if _, err := conn2.Write(buildTerminationFrame(0, "bye")); err != nil {
		t.Fatalf("Write termination: %v", err)
	}
	buf := make([]byte, 16)
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn2.Read(buf); err == nil {
		t.Fatalf("expected EOF/error after TypeTermination")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.Stats().Terminations == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Stats().Terminations == 0 {
		t.Fatalf("expected Terminations > 0, got %+v", srv.Stats())
	}
}

func TestProvenanceAntiStarvationAndRetargetOnStale(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tr := NewTracker(2*time.Second, 30*time.Second, 100)
	tr.Connected(now)
	tr.PeerUp(now)
	p1 := netip.MustParsePrefix("203.0.113.0/24")
	p2 := netip.MustParsePrefix("198.51.100.0/24")
	tr.Route(p1, 0b01, false, now)
	tr.Route(p1, 0b10, false, now)
	if !tr.Tick(now.Add(3*time.Second)) || tr.State() != forwarding.EligFresh {
		t.Fatalf("expected initial settle")
	}

	// Continuous route churn every 500ms after withdrawal of p1 from bit 0b01:
	// dirtySince anti-starvation MUST publish within maxDirtyAge (4s) even
	// though lastActivity keeps advancing!
	t0 := now.Add(4 * time.Second)
	tr.Route(p1, 0b01, true, t0) // withdraw p1 from peer A
	published := false
	for step := 1; step <= 10; step++ {
		ts := t0.Add(time.Duration(step) * 500 * time.Millisecond)
		tr.Route(p2, 0b10, step%2 == 0, ts)
		if tr.Tick(ts) {
			published = true
			break
		}
	}
	if !published {
		t.Fatalf("withdrawal starved under continuous route churn")
	}
	if got := tr.Table().LookupAddr(netip.MustParseAddr("203.0.113.1")); got != 0b10 {
		t.Fatalf("after bounded publish: got mask %#b, want 0b10", got)
	}

	// Disconnect -> EligStale, then Retarget removes bit 0b10: must clear
	// removed bit immediately in published table and request republish.
	tr.Disconnected(t0.Add(6 * time.Second))
	if tr.State() != forwarding.EligStale {
		t.Fatalf("want EligStale, got %v", tr.State())
	}
	if !tr.Retarget(0b10, t0.Add(7*time.Second)) {
		t.Fatalf("Retarget on EligStale should signal immediate republish")
	}
	if got := tr.Table().LookupAddr(netip.MustParseAddr("203.0.113.1")); got != 0 {
		t.Fatalf("Retarget on EligStale failed to clear removed bit: got %#b", got)
	}
}

func TestAdoptRejectsCrossTableAndStripsRemovedTargets(t *testing.T) {
	peerA := netip.MustParseAddr("192.0.2.1")
	peerB := netip.MustParseAddr("192.0.2.2")
	eb := forwarding.NewEligBuilder(1)
	eb.Add(netip.MustParsePrefix("203.0.113.0/24"), 0b11)
	tab := eb.Build()
	snap := &Snapshot{
		Table:       tab,
		CompletedAt: time.Now(),
		TableName:   "inet.0",
		Targets:     map[netip.Addr]uint32{peerA: 0b01, peerB: 0b10},
	}

	// Cross-table adoption MUST be ignored.
	srvOther, err := Listen(Config{
		Listen:  "127.0.0.1:0",
		Table:   "vrf-blue.inet.0",
		Targets: map[netip.Addr]uint32{peerA: 0b01},
		Adopt:   snap,
	})
	if err != nil {
		t.Fatalf("Listen(other): %v", err)
	}
	defer srvOther.Close()
	if srvOther.State() != forwarding.EligPending {
		t.Fatalf("cross-table adopt leaked state %v, want pending", srvOther.State())
	}

	// Same-table adoption with peerB removed MUST clear peerB's bit (0b10).
	srvSame, err := Listen(Config{
		Listen:  "127.0.0.1:0",
		Table:   "inet.0",
		Targets: map[netip.Addr]uint32{peerA: 0b01},
		Adopt:   snap,
	})
	if err != nil {
		t.Fatalf("Listen(same): %v", err)
	}
	defer srvSame.Close()
	if srvSame.State() != forwarding.EligStale {
		t.Fatalf("same-table adopt state=%v, want stale", srvSame.State())
	}
	if got := srvSame.Snapshot().Table.LookupAddr(netip.MustParseAddr("203.0.113.1")); got != 0b01 {
		t.Fatalf("same-table adopt mask=%#b, want 0b01 (removed peerB cleared)", got)
	}
}

func TestDecodeLocRIBAndRouteMirroring(t *testing.T) {
	// RFC 9069 Loc-RIB per-peer header: type=3, F-flag (0x80) set.
	hdr := make([]byte, PerPeerHeaderLen)
	hdr[0] = PeerTypeLocRIB
	hdr[1] = peerFlagF
	body := append(hdr, buildBGPUpdate([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, nil, nil, nil)...)
	m, err := DecodeMessage(buildBMPFrame(TypeRouteMonitoring, body))
	if err != nil {
		t.Fatalf("DecodeMessage(LocRIB): %v", err)
	}
	if m.PerPeer == nil || !m.PerPeer.LocRIB || !m.PerPeer.LocRIBFilter || !m.PerPeer.PostPolicy {
		t.Fatalf("unexpected LocRIB per-peer flags: %+v", m.PerPeer)
	}

	// RouteMirroring with truncated TLV must fail.
	rmHdr := buildPerPeerHeader(netip.MustParseAddr("192.0.2.1"), 65001, true)
	badRM := append(rmHdr, 0x00, 0x01, 0x00, 0x08, 0x01) // claims 8B value, has 1B
	if _, err := DecodeMessage(buildBMPFrame(TypeRouteMirroring, badRM)); err == nil {
		t.Fatalf("expected truncated TypeRouteMirroring TLV to fail")
	}
}
