package bmp

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/forwarding"
)

func TestTrackerEndOfRIBPublishesUnderContinuousSubSettleUpdates20044(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	tr := NewTracker(2*time.Second, 30*time.Second, 100)
	tr.Connected(now)

	const (
		bitA uint32 = 1 << 0
		bitB uint32 = 1 << 1
	)
	pA := netip.MustParsePrefix("198.51.100.0/24")
	pB := netip.MustParsePrefix("203.0.113.0/24")
	pChurn := netip.MustParsePrefix("192.0.2.0/24")

	// Both peers come up; peer A completes dump + EoR while peer B is still dumping.
	tr.PeerUpBit(bitA, now)
	tr.PeerUpBit(bitB, now.Add(100*time.Millisecond))
	tr.Route(pA, bitA, false, now.Add(200*time.Millisecond))
	tr.EndOfRIB(bitA, now.Add(300*time.Millisecond))

	// Continuous sub-settle updates on peer B (every 1s < 2s settle) BEFORE peer B
	// sends EoR MUST NOT publish a partial dump containing only peer A!
	for step := 1; step <= 4; step++ {
		ts := now.Add(time.Duration(step) * time.Second)
		tr.Route(pChurn, bitB, step%2 == 0, ts)
		if tr.Tick(ts) {
			t.Fatalf("published partial dump at step %d before peer B sent End-of-RIB", step)
		}
	}
	if tr.State() != forwarding.EligPending {
		t.Fatalf("expected EligPending before peer B EoR, got %v", tr.State())
	}

	// Now peer B announces pB and sends End-of-RIB.
	eorTime := now.Add(5 * time.Second)
	tr.Route(pB, bitB, false, eorTime)
	tr.EndOfRIB(bitB, eorTime)

	// Even with continuous sub-settle route churn every 1s (< 2s settle), the
	// tracker MUST become EligFresh within one settle window after all-peers EoR!
	published := false
	for step := 1; step <= 4; step++ {
		ts := eorTime.Add(time.Duration(step) * time.Second)
		tr.Route(pChurn, bitA, step%2 == 0, ts)
		if tr.Tick(ts) {
			published = true
			break
		}
	}
	if !published || tr.State() != forwarding.EligFresh {
		t.Fatalf("busy feed starved after all-peers End-of-RIB: published=%v state=%v", published, tr.State())
	}
	tab := tr.Table()
	if got := tab.LookupAddr(netip.MustParseAddr("198.51.100.1")); got&bitA == 0 {
		t.Fatalf("published table missing peer A prefix: mask=%#x", got)
	}
	if got := tab.LookupAddr(netip.MustParseAddr("203.0.113.1")); got&bitB == 0 {
		t.Fatalf("published table missing peer B prefix: mask=%#x", got)
	}
}

func TestServerBusyFeedBecomesFreshAndStaysConnectedPastIdle20044(t *testing.T) {
	peerA := netip.MustParseAddr("192.0.2.1")
	srv, err := Listen(Config{
		Listen:  "127.0.0.1:0",
		Settle:  300 * time.Millisecond,
		Expiry:  30 * time.Second,
		Idle:    700 * time.Millisecond,
		Targets: map[netip.Addr]uint32{peerA: 1},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = srv.Close() }()

	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Send Initiation, PeerUp, initial route, and post-policy End-of-RIB.
	if _, err := conn.Write(buildInitiationFrame("busy-rtr", "test")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(buildPeerUpFrame(peerA, 65001, true)); err != nil {
		t.Fatal(err)
	}
	pInit := netip.MustParsePrefix("198.51.100.0/24")
	pChurn := netip.MustParsePrefix("203.0.113.0/24")
	if _, err := conn.Write(buildRouteMonFrame(peerA, 65001, true, []netip.Prefix{pInit}, nil, nil, nil)); err != nil {
		t.Fatal(err)
	}
	// Empty post-policy UPDATE = End-of-RIB.
	if _, err := conn.Write(buildRouteMonFrame(peerA, 65001, true, nil, nil, nil, nil)); err != nil {
		t.Fatal(err)
	}

	// Keep pumping sub-settle route updates every 100ms (< 300ms settle) past the
	// 700ms idle deadline: feed MUST transition to Fresh and MUST NOT be dropped!
	deadline := time.Now().Add(1200 * time.Millisecond)
	step := 0
	for time.Now().Before(deadline) {
		step++
		var ann, wd []netip.Prefix
		if step%2 == 0 {
			ann = []netip.Prefix{pChurn}
		} else {
			wd = []netip.Prefix{pChurn}
		}
		if _, err := conn.Write(buildRouteMonFrame(peerA, 65001, true, ann, wd, nil, nil)); err != nil {
			t.Fatalf("busy feed disconnected at step %d: %v (stats=%+v)", step, err, srv.Stats())
		}
		time.Sleep(100 * time.Millisecond)
	}

	if got := srv.State(); got != forwarding.EligFresh {
		t.Fatalf("busy feed state = %v, want EligFresh (stats=%+v)", got, srv.Stats())
	}
	if st := srv.Stats(); st.IdleDrops != 0 || !st.Connected {
		t.Fatalf("busy feed suffered idle drop or disconnect: stats=%+v", st)
	}
}
