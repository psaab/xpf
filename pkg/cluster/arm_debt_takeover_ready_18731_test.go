package cluster

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #18731: an owner carrying dataplane-arm debt must not yield a data RG to a
// secondary peer that is not takeover-ready (even when the peer advertises
// full weight 255 and a live heartbeat echo lease). Once the peer becomes
// takeover-ready, the arm-debt owner yields and the peer promotes cleanly.

func armDebtPair18731(t *testing.T, preempt bool) (owner, peer *Manager) {
	t.Helper()
	cfg := &config.ClusterConfig{
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{{
			ID:             1,
			Preempt:        preempt,
			NodePriorities: map[int]int{0: 200, 1: 100},
		}},
	}
	owner, peer = NewManager(0, 1), NewManager(1, 1)
	owner.UpdateConfig(cfg)
	peer.UpdateConfig(cfg)
	owner.takeoverHoldTime, peer.takeoverHoldTime = 0, 0
	for _, m := range []*Manager{owner, peer} {
		m.SetRGReady(1, true, nil)
		m.SetMonitorWeight(1, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
	}
	exchangeElection12164(owner, peer)
	if !owner.IsLocalPrimary(1) || peer.IsLocalPrimary(1) {
		t.Fatalf("precondition: owner=%v peer=%v, want owner primary only",
			owner.IsLocalPrimary(1), peer.IsLocalPrimary(1))
	}
	t.Cleanup(func() { owner.Stop(); peer.Stop() })
	return owner, peer
}

func exchangeViaWire18731(t *testing.T, owner, peer *Manager) {
	t.Helper()
	decode := func(pkt *HeartbeatPacket) *HeartbeatPacket {
		got, err := UnmarshalHeartbeat(MarshalHeartbeat(pkt))
		if err != nil {
			t.Fatalf("heartbeat wire round-trip: %v", err)
		}
		return got
	}
	owner.handlePeerHeartbeat(decode(peer.buildHeartbeat()))
	peer.handlePeerHeartbeat(decode(owner.buildHeartbeat()))
}

func TestArmDebtDoesNotYieldToNotTakeoverReadyPeer18731(t *testing.T) {
	modes := []struct {
		name    string
		preempt bool
	}{
		{"preempt", true},
		{"non-preempt", false},
	}
	cases := []struct {
		name           string
		holdPeer       func(peer *Manager)
		releasePeer    func(peer *Manager)
		wantPeerWeight int
	}{
		{
			name: "fabric-convergence-not-ready",
			holdPeer: func(peer *Manager) {
				peer.SetRGReady(1, false, []string{"fabric forwarding path not ready"})
			},
			releasePeer: func(peer *Manager) {
				peer.SetRGReady(1, true, nil)
			},
			wantPeerWeight: 255,
		},
		{
			name: "takeover-hold-active",
			holdPeer: func(peer *Manager) {
				peer.SetRGReady(1, false, []string{"rejoining"})
				peer.mu.Lock()
				peer.takeoverHoldTime = time.Hour
				peer.mu.Unlock()
				peer.SetRGReady(1, true, nil)
			},
			releasePeer: func(peer *Manager) {
				peer.mu.Lock()
				peer.groups[1].ReadySince = time.Now().Add(-2 * time.Hour)
				peer.mu.Unlock()
			},
			wantPeerWeight: 255,
		},
		{
			name: "startup-sync-hold",
			holdPeer: func(peer *Manager) {
				peer.SetStartupSyncHold(true)
				peer.SetRGReady(1, false, []string{"session sync startup hold: bulk sync not yet complete"})
			},
			releasePeer: func(peer *Manager) {
				peer.SetStartupSyncHold(false)
				peer.SetRGReady(1, true, nil)
			},
			wantPeerWeight: 1,
		},
	}

	for _, mode := range modes {
		for _, tc := range cases {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				owner, peer := armDebtPair18731(t, mode.preempt)

				tc.holdPeer(peer)
				if got := peer.GroupState(1).Weight; got != tc.wantPeerWeight {
					t.Fatalf("peer weight = %d, want %d", got, tc.wantPeerWeight)
				}
				exchangeViaWire18731(t, owner, peer)
				if pg := owner.PeerGroupStates()[1]; pg.takeoverReady {
					t.Fatalf("peer takeoverReady = true while %s, want false", tc.name)
				}

				// Owner incurs dataplane arm debt (weight drops to floor 1).
				owner.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
				if got := owner.GroupState(1).Weight; got != 1 {
					t.Fatalf("owner arm-debt weight = %d, want 1", got)
				}

				for round := range 8 {
					exchangeViaWire18731(t, owner, peer)
					o, p := owner.IsLocalPrimary(1), peer.IsLocalPrimary(1)
					if !o && !p {
						t.Fatalf("round %d: ownerless window while peer is %s", round, tc.name)
					}
					if !o || p {
						t.Fatalf("round %d: arm-debt owner yielded to not-takeover-ready peer (%s): owner=%v peer=%v",
							round, tc.name, o, p)
					}
				}

				// Positive control: once the peer becomes takeover-ready, the
				// arm-debt owner yields and the peer promotes cleanly.
				tc.releasePeer(peer)
				for range 6 {
					exchangeViaWire18731(t, owner, peer)
				}
				if pg := owner.PeerGroupStates()[1]; !pg.takeoverReady {
					t.Fatal("peer takeoverReady stayed false after release")
				}
				if owner.IsLocalPrimary(1) || !peer.IsLocalPrimary(1) {
					t.Fatalf("after peer became takeover-ready, arm-debt owner did not hand over: owner=%v peer=%v",
						owner.IsLocalPrimary(1), peer.IsLocalPrimary(1))
				}
			})
		}
	}
}

// Direct electRG check pinning verifiedArmDebtPeer (preempt), non-preempt
// arm-debt yield, and committed-primary pin release against takeoverReady.
func TestElectRGArmDebtRequiresPeerTakeoverReady18731(t *testing.T) {
	for _, tc := range []struct {
		name    string
		preempt bool
		pinned  bool
	}{
		{"preempt", true, false},
		{"non-preempt", false, false},
		{"preempt-committed-pin", true, true},
		{"non-preempt-committed-pin", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(0, 1)
			t.Cleanup(m.Stop)
			m.peerAlive = true
			m.peerNodeID = 1
			rg := &RedundancyGroupState{
				GroupID:                  1,
				State:                    StatePrimary,
				Preempt:                  tc.preempt,
				LocalPriority:            200,
				Weight:                   1,
				MonitorFails:             []string{DataplaneArmMonitorIface},
				transferCommitRolePinned: tc.pinned,
				transferCommitRole:       StatePrimary,
			}
			m.groups[1] = rg
			m.publishLocalPrimarySnapLocked()
			m.monitorWeights[monitorKey{rgID: 1, iface: DataplaneArmMonitorIface}] = DataplaneArmMonitorCost

			unreadyPeer := &PeerGroupState{
				GroupID:                 1,
				State:                   StateSecondary,
				Priority:                100,
				Weight:                  255,
				takeoverReady:           false,
				heartbeatEchoSession:    m.LocalProcessToken(),
				heartbeatEchoSequence:   9,
				heartbeatEchoLeaseUntil: time.Now().Add(time.Minute),
			}
			res, reason := m.electRG(rg, unreadyPeer)
			if res == electLocalSecondary {
				t.Fatalf("arm-debt owner yielded to unready peer: res=%v reason=%q", res, reason)
			}
			if tc.pinned && !rg.transferCommitRolePinned {
				t.Fatal("committed-primary pin dropped for an unready peer")
			}

			readyPeer := *unreadyPeer
			readyPeer.takeoverReady = true
			res, reason = m.electRG(rg, &readyPeer)
			if res != electLocalSecondary || reason != armDebtYieldReason {
				t.Fatalf("ready peer did not trigger arm-debt yield: res=%v reason=%q", res, reason)
			}
			if tc.pinned && rg.transferCommitRolePinned {
				t.Fatal("committed-primary pin did not release for a takeover-ready peer")
			}
		})
	}
}

// Mixed-version compatibility: a legacy peer heartbeat carrying no XPFR
// section at weight 255 still maps to takeoverReady=true so #12164 handoff
// continues to work across rolling upgrades.
func TestLegacyPeerWithoutXPFRRemainsTakeoverReady18731(t *testing.T) {
	owner, peer := armDebtPair18731(t, true)
	pkt := peer.buildHeartbeat()
	pkt.NotTakeoverReadyGroups = nil
	wire := MarshalHeartbeat(pkt)
	if bytes.Contains(wire, []byte(heartbeatReadinessMagic)) {
		t.Fatal("empty NotTakeoverReadyGroups must omit XPFR from the wire")
	}
	decoded, err := UnmarshalHeartbeat(wire)
	if err != nil {
		t.Fatalf("unmarshal legacy heartbeat: %v", err)
	}
	owner.handlePeerHeartbeat(decoded)
	if pg := owner.PeerGroupStates()[1]; !pg.takeoverReady {
		t.Fatal("legacy peer at weight 255 without XPFR must remain takeoverReady=true")
	}
}

// Wire contract for the optional XPFR section: round-trip with/without echo
// and clock sections, appended suffix before fixed-tail epoch/auth trailers,
// HMAC authentication coverage, and reservation ahead of best-effort monitors.
func TestHeartbeatReadinessSectionWireContract18731(t *testing.T) {
	basePkt := func(echo, clock bool, notReady []uint8) *HeartbeatPacket {
		p := samplePkt()
		if echo {
			p.HeartbeatSession, p.HeartbeatSequence = 0xA11CE, 7
			p.PeerHeartbeatSession, p.PeerHeartbeatSequence = 0xB0B, 6
		}
		if clock {
			p.WallClockUnixNano = clock18585.UnixNano()
		}
		p.NotTakeoverReadyGroups = notReady
		return p
	}

	for _, echo := range []bool{false, true} {
		for _, clock := range []bool{false, true} {
			oldWire := MarshalHeartbeat(basePkt(echo, clock, nil))
			newWire := MarshalHeartbeat(basePkt(echo, clock, []uint8{1, 2}))
			if !bytes.HasPrefix(newWire, oldWire) {
				t.Fatalf("echo=%v clock=%v: XPFR must be a pure appended suffix", echo, clock)
			}
			got, err := UnmarshalHeartbeat(newWire)
			if err != nil {
				t.Fatalf("echo=%v clock=%v: unmarshal: %v", echo, clock, err)
			}
			if !bytes.Equal(got.NotTakeoverReadyGroups, []uint8{1, 2}) {
				t.Fatalf("echo=%v clock=%v: NotTakeoverReadyGroups=%v, want [1 2]",
					echo, clock, got.NotTakeoverReadyGroups)
			}
		}
	}

	// Keyed frame with epoch: XPFR sits inside the signed body and fixed-tail
	// epoch/auth trailers remain at their exact offsets.
	key := []byte("0123456789abcdef0123456789abcdef")
	const epoch = uint64(1793410000)
	frame := marshalHeartbeatAuthEpoch(basePkt(true, true, []uint8{1}), key, 0xA11CE, 7, epoch)
	if _, _, present := heartbeatAuthTrailer(frame); !present {
		t.Fatal("auth trailer missing at fixed tail")
	}
	if !verifyHeartbeatMAC(frame, key) {
		t.Fatal("MAC verification failed with XPFR present")
	}
	if gotEpoch, ok := heartbeatFrameEpoch(frame, key); !ok || gotEpoch != epoch {
		t.Fatalf("epoch at fixed slot = (%d, %v), want (%d, true)", gotEpoch, ok, epoch)
	}
	decoded, err := UnmarshalHeartbeat(frame)
	if err != nil || !bytes.Equal(decoded.NotTakeoverReadyGroups, []uint8{1}) {
		t.Fatalf("keyed XPFR round-trip: %+v, err=%v", decoded, err)
	}
	idx := bytes.Index(frame, []byte(heartbeatReadinessMagic))
	frame[idx+5] ^= 0xff
	if verifyHeartbeatMAC(frame, key) {
		t.Fatal("tampering with XPFR bytes must break HMAC")
	}

	// Maximal monitor list: XPFR is reserved ahead of best-effort monitors and
	// never breaks HMAC or overflows maxHeartbeatSize.
	maxPkt := basePkt(true, true, []uint8{1, 2, 3})
	for range 250 {
		maxPkt.Monitors = append(maxPkt.Monitors, HeartbeatMonitor{
			RGID: 1, Weight: 1, Up: true, Interface: strings.Repeat("x", 16),
		})
	}
	maxFrame := marshalHeartbeatAuthEpoch(maxPkt, key, 1, 1, epoch)
	if len(maxFrame) > maxHeartbeatSize {
		t.Fatalf("maximal keyed frame %d > %d", len(maxFrame), maxHeartbeatSize)
	}
	if !verifyHeartbeatMAC(maxFrame, key) {
		t.Fatal("maximal keyed frame lost its MAC")
	}
	gotMax, err := UnmarshalHeartbeat(maxFrame)
	if err != nil || !bytes.Equal(gotMax.NotTakeoverReadyGroups, []uint8{1, 2, 3}) {
		t.Fatalf("maximal keyed frame lost XPFR: %+v, err=%v", gotMax, err)
	}
}
