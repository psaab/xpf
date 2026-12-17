package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/pcp"
)

func makeLargePCPLeases20645(count int, epoch uint32) []pcp.SyncLease {
	out := make([]pcp.SyncLease, count)
	for i := 0; i < count; i++ {
		inAddr := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
		extAddr := netip.AddrFrom4([4]byte{198, 51, 100, byte((i / 200) + 1)})
		inPort := uint16(2000 + (i % 40000))
		extPort := uint16(20000 + (i % 40000))
		out[i] = pcp.SyncLease{
			Opcode:       pcp.OpMap,
			Proto:        17,
			Rule:         "rs1/r1",
			Pool:         "cgnat",
			Nonce:        pcp.Nonce{byte(i >> 8), byte(i), 0x45},
			Internal:     netip.AddrPortFrom(inAddr, inPort),
			External:     netip.AddrPortFrom(extAddr, extPort),
			Client:       inAddr,
			RemainingSec: 600,
			Epoch:        epoch,
		}
	}
	return out
}

func makeStandbyPCPServer20645(t *testing.T, now time.Time) (*Daemon, *pcp.Server) {
	t.Helper()
	srv := pcp.New(pcp.Config{}, nil, now)
	d := &Daemon{
		pcpSrv:   srv,
		cluster:  cluster.NewManager(1, 1),
		rgStates: map[int]*rgStateMachine{1: {active: false}},
	}
	return d, srv
}

func TestDaemonPCPHASyncChunkedSnapshotPrunesOnlyOnCompleteDelivery20645(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	standby, standbySrv := makeStandbyPCPServer20645(t, now)
	standby.pcpHASync.nowFn = func() time.Time { return now }

	stale := pcp.SyncLease{
		Opcode:       pcp.OpMap,
		Proto:        17,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        pcp.Nonce{0xde, 0xad},
		Internal:     netip.MustParseAddrPort("10.99.0.1:9999"),
		External:     netip.MustParseAddrPort("198.51.100.250:59999"),
		Client:       netip.MustParseAddr("10.99.0.1"),
		RemainingSec: 600,
		Epoch:        5000,
	}
	if !standbySrv.ImportSyncLease(now, stale) {
		t.Fatal("failed to seed stale standby lease")
	}

	active := makeLargePCPLeases20645(4097, 5000)

	// 1. Interrupted delivery before completion: chunk 0 of snapshot 100 imports
	// its 4096 leases without early pruning, then a disconnect (RecvEpoch bump)
	// prevents chunk 1 from completing snapshot 100 — stale lease MUST survive.
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
			Epoch:       5000,
			SnapshotID:  100,
			ChunkIndex:  0,
			ChunkTotal:  2,
			RecvEpoch:   1,
			Incarnation: 10,
			Leases:      active[:4096],
		},
		receivedAt: now,
	})
	if got := len(standbySrv.Leases()); got != 4097 {
		t.Fatalf("after chunk 0 alone: standby lease count = %d, want 4097 (4096 active + 1 stale preserved)", got)
	}

	// Simulate reconnect (RecvEpoch 2) receiving a mismatched/orphaned chunk 1
	// from the old snapshot: must discard partial census and NOT prune stale.
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
			Epoch:       5000,
			SnapshotID:  100,
			ChunkIndex:  1,
			ChunkTotal:  2,
			RecvEpoch:   2,
			Incarnation: 10,
			Leases:      active[4096:],
		},
		receivedAt: now,
	})
	if got := len(standbySrv.Leases()); got != 4098 {
		t.Fatalf("after cross-disconnect chunk 1: standby lease count = %d, want 4098 (stale lease preserved)", got)
	}

	// 2. Complete ordered delivery after reconnect (RecvEpoch 2, SnapshotID 101):
	// chunk 0 must NOT prune early; chunk 1 must prune the stale lease once and
	// converge to exactly the 4097 active records.
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
			Epoch:       5001,
			SnapshotID:  101,
			ChunkIndex:  0,
			ChunkTotal:  2,
			RecvEpoch:   2,
			Incarnation: 10,
			Leases:      active[:4096],
		},
		receivedAt: now,
	})
	if got := len(standbySrv.Leases()); got != 4098 {
		t.Fatalf("after snapshot 101 chunk 0: standby lease count = %d, want 4098 (no early prune)", got)
	}
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
			Epoch:       5001,
			SnapshotID:  101,
			ChunkIndex:  1,
			ChunkTotal:  2,
			RecvEpoch:   2,
			Incarnation: 10,
			Leases:      active[4096:],
		},
		receivedAt: now,
	})
	if got := len(standbySrv.Leases()); got != 4097 {
		t.Fatalf("after snapshot 101 completion: standby lease count = %d, want 4097 (stale pruned)", got)
	}
	for _, l := range standbySrv.Leases() {
		if l.Internal == stale.Internal {
			t.Fatalf("stale lease %s survived completed 4097-record chunked snapshot", stale.Internal)
		}
	}

	// 3. Interruption by live upsert mid-snapshot discards partial census.
	if !standbySrv.ImportSyncLease(now, stale) {
		t.Fatal("failed to re-seed stale lease")
	}
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
			Epoch:       5002,
			SnapshotID:  102,
			ChunkIndex:  0,
			ChunkTotal:  2,
			RecvEpoch:   2,
			Incarnation: 10,
			Leases:      active[:4096],
		},
		receivedAt: now,
	})
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncUpsert,
			Epoch:       5002,
			RecvEpoch:   2,
			Incarnation: 10,
			Leases:      active[4096:],
		},
		receivedAt: now,
	})
	// Late chunk 1 after upsert must not trigger prune.
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
			Epoch:       5002,
			SnapshotID:  102,
			ChunkIndex:  1,
			ChunkTotal:  2,
			RecvEpoch:   2,
			Incarnation: 10,
			Leases:      active[4096:],
		},
		receivedAt: now,
	})
	if got := len(standbySrv.Leases()); got != 4098 {
		t.Fatalf("interrupted census must preserve stale lease: got %d, want 4098", got)
	}

	// 4. Control: small single-frame snapshot still converges and prunes cleanly.
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshot,
			Epoch:       5003,
			RecvEpoch:   2,
			Incarnation: 10,
			Leases:      active[:2],
		},
		receivedAt: now,
	})
	if got := len(standbySrv.Leases()); got != 2 {
		t.Fatalf("small single-frame snapshot lease count = %d, want 2", got)
	}
}

func TestDaemonPCPHASyncMidSnapshotPromotionProtectsNewLocalLease20645(t *testing.T) {
	dp := newDrainingTestPCPClient19869()
	standby, cfg := testPCPDaemonFor19869(t, dp)
	defer standby.stopPCP()

	standby.cluster = cluster.NewManager(1, 1)
	standby.rgStates = map[int]*rgStateMachine{1: {active: false}}
	standby.reconcilePCP(cfg)
	standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

	standby.pcpMu.Lock()
	srv := standby.pcpSrv
	standby.pcpMu.Unlock()

	now := time.Now()
	active := makeLargePCPLeases20645(4, 6000)

	// Chunk 0 arrives while pure standby: starts chunk census at startLocalGen.
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
			Epoch:       6000,
			SnapshotID:  555,
			ChunkIndex:  0,
			ChunkTotal:  2,
			RecvEpoch:   1,
			Incarnation: 1,
			Leases:      active[:2],
		},
		receivedAt: now,
	})

	// Node promotes and admits a brand-new local PCP lease L_new mid-snapshot!
	genBefore := srv.LocalMutationGen()
	sendMapCreate19869(t, srv, "10.0.1.10", 5060, 0x77)
	if srv.LocalMutationGen() <= genBefore {
		t.Fatalf("expected LocalMutationGen to advance on local Handle create: before=%d after=%d",
			genBefore, srv.LocalMutationGen())
	}

	// Even if a stale chunk 1 arrives before RG state flips (the exact TOCTOU
	// window), PruneSyncLeasesIfUnchanged MUST abort because localMutGen changed,
	// so L_new is NEVER pruned!
	standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
		msg: cluster.PCPLeaseSyncMsg{
			Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
			Epoch:       6000,
			SnapshotID:  555,
			ChunkIndex:  1,
			ChunkTotal:  2,
			RecvEpoch:   1,
			Incarnation: 1,
			Leases:      active[2:],
		},
		receivedAt: now,
	})
	foundNew := false
	for _, l := range srv.Leases() {
		if l.Internal == netip.MustParseAddrPort("10.0.1.10:5060") {
			foundNew = true
			break
		}
	}
	if !foundNew {
		t.Fatal("mid-snapshot local lease 10.0.1.10:5060 was pruned during promotion race")
	}

	// Direct PruneSyncLeasesIfUnchanged with stale expectedLocalGen also aborts.
	if pruned, committed := srv.PruneSyncLeasesIfUnchanged(now, active, genBefore); committed || pruned != 0 {
		t.Fatalf("PruneSyncLeasesIfUnchanged with stale gen returned pruned=%d committed=%v, want 0, false", pruned, committed)
	}
}

func TestDaemonPCPHASyncLarge4097EndToEndSessionSyncReconnectPrune20645(t *testing.T) {
	now := time.Now()
	primarySrv := pcp.New(pcp.Config{}, nil, now)
	standbySrv := pcp.New(pcp.Config{}, nil, now)

	primary := &Daemon{
		pcpSrv:   primarySrv,
		cluster:  cluster.NewManager(0, 1),
		rgStates: map[int]*rgStateMachine{1: {active: true}},
	}
	standby := &Daemon{
		pcpSrv:   standbySrv,
		cluster:  cluster.NewManager(1, 1),
		rgStates: map[int]*rgStateMachine{1: {active: false}},
	}
	defer primary.stopPCPHASyncWorkers()
	defer standby.stopPCPHASyncWorkers()

	active := makeLargePCPLeases20645(4097, 7000)
	for _, rec := range active {
		if !primarySrv.ImportSyncLease(now, rec) {
			t.Fatalf("seed primary lease %s failed", rec.Internal)
		}
	}
	stale := pcp.SyncLease{
		Opcode:       pcp.OpMap,
		Proto:        17,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        pcp.Nonce{0xfe, 0xed},
		Internal:     netip.MustParseAddrPort("10.99.0.2:9998"),
		External:     netip.MustParseAddrPort("198.51.100.251:59998"),
		Client:       netip.MustParseAddr("10.99.0.2"),
		RemainingSec: 600,
		Epoch:        7000,
	}
	if !standbySrv.ImportSyncLease(now, stale) {
		t.Fatal("seed standby stale lease failed")
	}

	makePrimaryStandbySyncPair20010(t, primary, standby)
	primary.startPCPHASync()
	standby.startPCPHASync()

	primary.nudgePCPLeaseSync()
	waitCond20010(t, 10*time.Second, "pure standby 4097-record chunked snapshot convergence", func() bool {
		leases := standbySrv.Leases()
		if len(leases) != 4097 {
			return false
		}
		for _, l := range leases {
			if l.Internal == stale.Internal {
				return false
			}
		}
		return true
	})
}
