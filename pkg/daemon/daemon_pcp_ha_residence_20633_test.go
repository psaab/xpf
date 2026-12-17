package daemon

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/pcp"
)

func TestDaemonPCPHASyncSubtractsQueueResidence20633(t *testing.T) {
	baseTime := time.Now().Add(time.Hour).Truncate(time.Second)
	const snapEpoch uint32 = 10000

	newSyncLease := func(inPort, extPort uint16, rem uint32) pcp.SyncLease {
		return pcp.SyncLease{
			Opcode:       pcp.OpMap,
			Proto:        17,
			Rule:         "rs1/r1",
			Pool:         "cgnat",
			Nonce:        pcp.Nonce{byte(inPort & 0xff)},
			Internal:     netip.AddrPortFrom(netip.MustParseAddr("10.0.1.10"), inPort),
			External:     netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), extPort),
			Client:       netip.MustParseAddr("10.0.1.10"),
			RemainingSec: rem,
			Epoch:        snapEpoch,
		}
	}

	t.Run("boot pending replay 20s and 35s delay vs immediate", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			delay     time.Duration
			wantCount int
			wantRem   uint32
		}{
			{name: "immediate", delay: 0, wantCount: 1, wantRem: 30},
			{name: "delayed_20s", delay: 20 * time.Second, wantCount: 1, wantRem: 10},
			{name: "delayed_35s_expired", delay: 35 * time.Second, wantCount: 0, wantRem: 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dp := newDrainingTestPCPClient19869()
				standby, cfg := testPCPDaemonFor19869(t, dp)
				defer standby.stopPCP()

				standby.cluster = cluster.NewManager(1, 1)
				standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

				var clockMu sync.Mutex
				now := baseTime
				standby.pcpHASync.nowFn = func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return now
				}

				// Enqueue into boot-order pending buffer BEFORE standby.reconcilePCP.
				standby.enqueuePeerPCPLeaseSync(cluster.PCPLeaseSyncMsg{
					Op:     cluster.PCPLeaseSyncSnapshot,
					Epoch:  snapEpoch,
					Leases: []pcp.SyncLease{newSyncLease(5060, 41060, 30)},
				})

				// Advance fake clock by tc.delay before standby reconciles and replays pending.
				clockMu.Lock()
				now = baseTime.Add(tc.delay)
				clockMu.Unlock()

				standby.reconcilePCP(cfg)
				standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

				// Wait until pending replay is drained by the inbound worker.
				waitCond20010(t, 2*time.Second, "pending replay drain", func() bool {
					standby.pcpMu.Lock()
					srv := standby.pcpSrv
					standby.pcpMu.Unlock()
					if srv == nil {
						return false
					}
					if tc.wantCount == 0 {
						return srv.Epoch(now) >= snapEpoch
					}
					return len(srv.Leases()) == tc.wantCount
				})

				standby.pcpMu.Lock()
				srv := standby.pcpSrv
				standby.pcpMu.Unlock()
				leases := srv.Leases()
				if len(leases) != tc.wantCount {
					t.Fatalf("standby leases = %d, want %d (pins=%d)", len(leases), tc.wantCount, dp.livePinCount())
				}
				if dp.livePinCount() != tc.wantCount {
					t.Fatalf("standby live pins = %d, want %d", dp.livePinCount(), tc.wantCount)
				}
				if tc.wantCount == 1 {
					if leases[0].LifetimeSec != tc.wantRem {
						t.Fatalf("installed LifetimeSec = %d, want %d", leases[0].LifetimeSec, tc.wantRem)
					}
					wantExp := baseTime.Add(30 * time.Second)
					if !leases[0].Expires.Equal(wantExp) {
						t.Fatalf("installed Expires = %v, want %v (delay=%v)", leases[0].Expires, wantExp, tc.delay)
					}
				}
			})
		}
	})

	t.Run("delayed snapshot retires pre-existing mirror when record elapsed", func(t *testing.T) {
		dp := newDrainingTestPCPClient19869()
		standby, cfg := testPCPDaemonFor19869(t, dp)
		defer standby.stopPCP()
		standby.cluster = cluster.NewManager(1, 1)
		standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

		now := baseTime
		standby.pcpHASync.nowFn = func() time.Time { return now }
		standby.reconcilePCP(cfg)
		standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

		standby.pcpMu.Lock()
		srv := standby.pcpSrv
		standby.pcpMu.Unlock()

		// Seed an existing mirror that was valid at baseTime.
		if !srv.ImportSyncLease(baseTime, newSyncLease(5060, 41060, 300)) {
			t.Fatal("seed existing mirror failed")
		}

		// Snapshot received at baseTime with a 30s remaining grant, applied 35s later:
		// record elapsed in queue so snapshot reconciliation MUST prune the old mirror.
		item := queuedPCPLeaseSyncMsg{
			msg: cluster.PCPLeaseSyncMsg{
				Op:     cluster.PCPLeaseSyncSnapshot,
				Epoch:  snapEpoch + 1,
				Leases: []pcp.SyncLease{newSyncLease(5060, 41060, 30)},
			},
			receivedAt: baseTime,
		}
		now = baseTime.Add(35 * time.Second)
		standby.applyPeerPCPLeaseSyncMsg(item)

		if got := len(srv.Leases()); got != 0 {
			t.Fatalf("expected elapsed snapshot record to retire pre-existing mirror, got %d leases", got)
		}
		if got := dp.livePinCount(); got != 0 {
			t.Fatalf("expected 0 live pins after pruning elapsed record, got %d", got)
		}
	})

	t.Run("outbound queue residence decrements or drops elapsed upsert", func(t *testing.T) {
		primaryDP := newDrainingTestPCPClient19869()
		standbyDP := newDrainingTestPCPClient19869()
		primary, cfg := testPCPDaemonFor19869(t, primaryDP)
		standby, _ := testPCPDaemonFor19869(t, standbyDP)
		defer primary.stopPCP()
		defer standby.stopPCP()

		primary.cluster = cluster.NewManager(0, 1)
		standby.cluster = cluster.NewManager(1, 1)
		primary.rgStates = map[int]*rgStateMachine{1: {active: true}}
		standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

		makePrimaryStandbySyncPair20010(t, primary, standby)

		var recMu sync.Mutex
		var received []cluster.PCPLeaseSyncMsg
		standby.sessionSync.OnPCPLeaseSync = func(msg cluster.PCPLeaseSyncMsg) {
			recMu.Lock()
			received = append(received, clonePCPLeaseSyncMsg(msg))
			recMu.Unlock()
		}

		var clockMu sync.Mutex
		now := baseTime
		primary.pcpHASync.nowFn = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		primary.reconcilePCP(cfg)

		// 30s event enqueued at t=0, sent at t=20s -> wire RemainingSec must be 10.
		clockMu.Lock()
		now = baseTime.Add(20 * time.Second)
		clockMu.Unlock()
		primary.pushPCPLeaseEvent(queuedPCPSyncEvent{
			ev:         pcp.SyncEvent{Kind: pcp.LeaseCreated, Lease: newSyncLease(5061, 41061, 30)},
			enqueuedAt: baseTime,
		})

		waitCond20010(t, 2*time.Second, "outbound 20s-delayed upsert delivery", func() bool {
			recMu.Lock()
			defer recMu.Unlock()
			for _, m := range received {
				if m.Op == cluster.PCPLeaseSyncUpsert && len(m.Leases) == 1 && m.Leases[0].Internal.Port() == 5061 {
					return true
				}
			}
			return false
		})
		recMu.Lock()
		var gotRem uint32
		for _, m := range received {
			if m.Op == cluster.PCPLeaseSyncUpsert && len(m.Leases) == 1 && m.Leases[0].Internal.Port() == 5061 {
				gotRem = m.Leases[0].RemainingSec
			}
		}
		recMu.Unlock()
		if gotRem != 10 {
			t.Fatalf("outbound 20s-delayed RemainingSec = %d, want 10", gotRem)
		}

		// 30s event enqueued at t=0, sent at t=35s -> suppressed (never sent).
		clockMu.Lock()
		now = baseTime.Add(35 * time.Second)
		clockMu.Unlock()
		primary.pushPCPLeaseEvent(queuedPCPSyncEvent{
			ev:         pcp.SyncEvent{Kind: pcp.LeaseCreated, Lease: newSyncLease(5062, 41062, 30)},
			enqueuedAt: baseTime,
		})
		time.Sleep(50 * time.Millisecond)
		recMu.Lock()
		for _, m := range received {
			for _, l := range m.Leases {
				if l.Internal.Port() == 5062 {
					recMu.Unlock()
					t.Fatalf("elapsed 35s-delayed outbound upsert unexpectedly transmitted: %+v", l)
				}
			}
		}
		recMu.Unlock()
	})
}
