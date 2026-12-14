package bmp

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/forwarding"
)

func waitForCondition19650(t *testing.T, timeout time.Duration, pred func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pred() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func findPeer19650(peers []PeerInfo, addr netip.Addr) (PeerInfo, bool) {
	for _, p := range peers {
		if p.Addr == addr {
			return p, true
		}
	}
	return PeerInfo{}, false
}

func TestReconnectMarksAbsentPeersStaleThenRetiresOnSettle19650(t *testing.T) {
	peerA := netip.MustParseAddr("192.0.2.1")
	peerB := netip.MustParseAddr("192.0.2.2")

	srv, err := Listen(Config{
		Listen:  "127.0.0.1:0",
		Settle:  300 * time.Millisecond,
		Expiry:  30 * time.Second,
		Targets: map[netip.Addr]uint32{peerA: 0b01, peerB: 0b10},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	// Connection 1: report both A (AS 65001) and B (AS 65002) up, then settle.
	c1, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	_, _ = c1.Write(buildPeerUpFrame(peerA, 65001, true))
	_, _ = c1.Write(buildPeerUpFrame(peerB, 65002, true))
	waitForCondition19650(t, 3*time.Second, func() bool {
		return srv.State() == forwarding.EligFresh
	}, "initial settle")

	peers1 := srv.Peers()
	pa1, okA := findPeer19650(peers1, peerA)
	pb1, okB := findPeer19650(peers1, peerB)
	if !okA || !okB || !pa1.Up || pa1.Stale || !pb1.Up || pb1.Stale || pb1.AS != 65002 {
		t.Fatalf("after c1 settle: peers=%+v, want A(up,fresh,65001) and B(up,fresh,65002)", peers1)
	}
	firstBSince := pb1.Since

	// Disconnect c1 -> both A and B become stale.
	_ = c1.Close()
	waitForCondition19650(t, 2*time.Second, func() bool {
		return !srv.Status(false, 0).Stats.Connected
	}, "c1 disconnect")

	for _, p := range srv.Peers() {
		if !p.Stale {
			t.Fatalf("after disconnect peer %s should be stale: %+v", p.Addr, p)
		}
	}

	// Ensure a measurable timestamp delta for B's refreshed Since.
	time.Sleep(25 * time.Millisecond)

	// Connection 2: sender removed A during downtime and only reports B with new AS 65099.
	c2, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	// Immediately after connect (before PeerUp for either peer), A and B MUST
	// both remain Stale even though Stats.Connected is true.
	waitForCondition19650(t, 2*time.Second, func() bool {
		return srv.Status(false, 0).Stats.Connected
	}, "c2 connect")
	if paMid, ok := findPeer19650(srv.Peers(), peerA); !ok || !paMid.Stale {
		t.Fatalf("immediately on c2 connect, unseen peer A must stay stale: ok=%t peer=%+v", ok, paMid)
	}

	// Send PeerUp ONLY for B with updated ASN 65099.
	_, _ = c2.Write(buildPeerUpFrame(peerB, 65099, true))

	// Wait until B is observed on c2: B must be current with new AS/Since while
	// unseen A remains explicitly stale (never marked current).
	waitForCondition19650(t, 2*time.Second, func() bool {
		pb, ok := findPeer19650(srv.Peers(), peerB)
		return ok && !pb.Stale && pb.AS == 65099
	}, "c2 PeerUp for B")

	if paPre, ok := findPeer19650(srv.Peers(), peerA); ok && !paPre.Stale {
		t.Fatalf("during c2 rebuild, omitted peer A falsely became non-stale: %+v", paPre)
	}

	// Once c2 settles, omitted prior-generation peer A must be retired while B
	// stays current with its updated AS and newer Since.
	waitForCondition19650(t, 3*time.Second, func() bool {
		_, stillA := findPeer19650(srv.Peers(), peerA)
		return srv.State() == forwarding.EligFresh && !stillA
	}, "c2 settle and retirement of omitted peer A")

	peers2 := srv.Peers()
	if _, stillA := findPeer19650(peers2, peerA); stillA {
		t.Fatalf("omitted peer A still present after settlement: %+v", peers2)
	}
	pb2, okB2 := findPeer19650(peers2, peerB)
	if !okB2 || !pb2.Up || pb2.Stale || pb2.AS != 65099 || !pb2.Since.After(firstBSince) {
		t.Fatalf("after c2 settle: B=%+v (ok=%t), want up, fresh, AS=65099, Since>%v", pb2, okB2, firstBSince)
	}
}
