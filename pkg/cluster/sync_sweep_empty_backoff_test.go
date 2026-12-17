package cluster

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	"golang.org/x/sys/unix"
)

func TestPrimaryLivenessScanIntervalBacksOffTo60sWhileShortFlowWakes(t *testing.T) {
	const base = uint64(30_000)
	longKey := dataplane.SessionKey{
		SrcIP: [4]byte{10, 0, 1, 10}, DstIP: [4]byte{10, 0, 2, 20},
		SrcPort: 40000, DstPort: 5201, Protocol: unix.IPPROTO_TCP,
	}
	dp := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			longKey: {
				State:             dataplane.SessStateEstablished,
				Created:           base,
				LastSeen:          base,
				Timeout:           1800,
				TCPHandshakeState: dataplane.TCPHandshakeStateEstablished,
				SessionID:         1,
			},
		},
		sessionCounter: 1,
	}

	ss := NewSessionSync(":0", "10.0.0.2:4785", dp)
	ss.stats.Connected.Store(true)
	ss.peerIncarnationState().peerCapabilityFlags2.Store(uint32(capFlag2PrimaryLiveness))
	ss.IsPrimaryFn = func() bool { return true }
	ss.lastSweepTime = base
	ss.lastPrimaryLivenessSweepTime = base
	ss.testSweepNow = func() uint64 { return base + 1 }

	if got := ss.syncSweep(); got != 1 {
		t.Fatalf("initial sweep sent %d sessions, want 1", got)
	}
	if got := ss.primaryLivenessScanIntervalSeconds.Load(); got != 60 {
		t.Fatalf("long-lived TCP established liveness scan interval = %ds, want 60s", got)
	}
	if got := ss.capSweepIntervalForLiveness(60 * time.Second); got != 60*time.Second {
		t.Fatalf("capSweepIntervalForLiveness(60s) = %v, want 60s", got)
	}

	// Queuing a short-timeout flow must tighten cadence and wake immediately.
	ss.wakeSweepForQueuedSession(unix.IPPROTO_UDP, 4, 4, 0, 0, 0)
	if got := ss.primaryLivenessScanIntervalSeconds.Load(); got != 2 {
		t.Fatalf("short-timeout queued flow liveness scan interval = %ds, want 2s", got)
	}
	select {
	case <-ss.sweepWakeCh:
	default:
		t.Fatal("short-timeout queued flow did not signal sweepWakeCh")
	}
	if got := ss.sweepWakeScanIntervalSeconds.Load(); got != 2 {
		t.Fatalf("sweepWakeScanIntervalSeconds = %ds, want 2s", got)
	}
}

func TestNotifyPrimaryPromotionResets60sBackoffAndWakesSweep(t *testing.T) {
	const base = uint64(40_000)
	shortKey := dataplane.SessionKey{
		SrcIP: [4]byte{10, 0, 1, 11}, DstIP: [4]byte{10, 0, 2, 22},
		SrcPort: 40001, DstPort: 53, Protocol: unix.IPPROTO_UDP,
	}
	dp := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			shortKey: {
				State:     dataplane.SessStateEstablished,
				Created:   base - 10,
				LastSeen:  base - 10,
				Timeout:   2,
				SessionID: 0,
			},
		},
		sessionCounter: 1,
	}

	var isPrimary atomic.Bool
	ss := NewSessionSync(":0", "10.0.0.2:4785", dp)
	ss.stats.Connected.Store(true)
	ss.peerIncarnationState().peerCapabilityFlags2.Store(uint32(capFlag2PrimaryLiveness))
	ss.IsPrimaryFn = func() bool { return isPrimary.Load() }
	completed := make(chan struct{}, 8)
	ss.sessions = completedSweepSessionStore16880{
		SessionStore: livenessProfiledSessionStore16880{
			SessionStore: ss.sessions,
			source:       livenessSweepProfileSource16880{},
		},
		completed: completed,
	}

	var sweepCalls atomic.Uint64
	ss.testSweepNow = func() uint64 {
		n := sweepCalls.Add(1)
		if n == 1 {
			ss.lastSweepTime = base
			ss.lastPrimaryLivenessSweepTime = base
		}
		return base + n
	}

	// Simulate steady-state standby where backoff reached the 60s cap and
	// lastSweepEmpty was latched before failover.
	ss.lastSweepEmpty = true
	ss.lastNewCounter = 1
	ss.lastClosedCounter = 1

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		ss.wg.Wait()
	}()
	ss.StartSyncSweep(ctx)

	// Wait for the initial timer arm (15s active, capped by initial 1s scan) to
	// run as standby and observe a 60s liveness scan interval before promoting.
	select {
	case <-completed:
	case <-time.After(3 * time.Second):
		t.Fatal("initial standby sweep did not complete")
	}
	time.Sleep(50 * time.Millisecond)
	if got := ss.primaryLivenessScanIntervalSeconds.Load(); got != 60 {
		t.Fatalf("standby sweep scan interval = %ds, want 60s cap before promotion", got)
	}

	// Promote standby -> primary: NotifyPrimaryPromotion must immediately reset
	// the 60s backoff to 1s, clear the stale standby lastSweepEmpty latch, and
	// wake StartSyncSweep so the promoted 2s UDP flow gets refreshed promptly
	// instead of sleeping up to 60s.
	isPrimary.Store(true)
	ss.NotifyPrimaryPromotion()
	if got := ss.primaryLivenessScanIntervalSeconds.Load(); got != initialPrimaryLivenessScanIntervalSeconds {
		t.Fatalf("post-promotion liveness scan interval = %ds, want %ds", got, initialPrimaryLivenessScanIntervalSeconds)
	}

	timeout := time.NewTimer(2900 * time.Millisecond)
	defer timeout.Stop()
	for {
		select {
		case frame := <-ss.sendCh:
			if len(frame) < syncHeaderSize {
				t.Fatalf("unexpected short sync frame: len=%d", len(frame))
			}
			if frame[4] != syncMsgSessionV4 {
				t.Fatalf("unexpected sync frame type=%d", frame[4])
			}
			gotKey, gotVal, ok := decodeSessionV4Payload(frame[syncHeaderSize:])
			if !ok {
				t.Fatal("could not decode post-promotion session frame")
			}
			if gotKey == shortKey && gotVal.PrimaryLiveness {
				return
			}
		case <-timeout.C:
			t.Fatal("standby->primary promotion did not wake the 60s sweep timer in time to refresh promoted short-timeout flow")
		}
	}
}
