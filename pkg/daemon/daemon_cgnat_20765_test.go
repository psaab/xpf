package daemon

import (
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestSyncPBABlockLeasesRetainsEmptyDebtUntilWriteSucceeds20765 pins #20765:
//   - After a non-empty PBA snapshot is sent, a failed empty-withdrawal write
//     must NOT clear pbaLastSyncNonEmpty.
//   - The next periodic tick (forceEmpty=false) retries and delivers the empty
//     withdrawal on the surviving fabric without needing a full reconnect.
//   - Subsequent empty ticks stay quiet (zero writes) once the clear succeeds.
//   - Disconnected SessionSync (ErrPBABlockLeaseNotConnected) does not clear
//     debt, and explicit reconnect pushes (forceEmpty=true) still emit an empty
//     flush.
func TestSyncPBABlockLeasesRetainsEmptyDebtUntilWriteSucceeds20765(t *testing.T) {
	t.Run("failed empty write retries on next periodic tick then goes quiet", func(t *testing.T) {
		var currentLeases []dpuserspace.PBABlockSyncWire
		var writeErr error
		var sentCounts []int

		mgr := cluster.NewManager(0, 1)
		t.Cleanup(mgr.Stop)
		d := &Daemon{
			cluster:  mgr,
			rgStates: make(map[int]*rgStateMachine),
			pbaExportSyncLeasesFn: func() ([]dpuserspace.PBABlockSyncWire, error) {
				return currentLeases, nil
			},
			pbaQueueSyncLeasesFn: func(leases []dpuserspace.PBABlockSyncWire) error {
				sentCounts = append(sentCounts, len(leases))
				return writeErr
			},
		}
		d.getOrCreateRGState(1).SetVRRP("reth1", true)

		// 1. Non-empty set delivered.
		currentLeases = []dpuserspace.PBABlockSyncWire{{
			PoolName:     "cgnat-ha",
			SubscriberIP: "100.64.0.10",
			ExternalIP:   "203.0.113.10",
			PortLow:      1024,
			PortHigh:     1087,
		}}
		d.syncPBABlockLeasesToPeer(false)
		if len(sentCounts) != 1 || sentCounts[0] != 1 {
			t.Fatalf("after non-empty sync: sentCounts=%v, want [1]", sentCounts)
		}

		// 2. Last block removed; first empty write fails (e.g. fab0 broken while fab1 survives).
		currentLeases = nil
		writeErr = errors.New("fab0 write reset")
		d.syncPBABlockLeasesToPeer(false)
		if len(sentCounts) != 2 || sentCounts[1] != 0 {
			t.Fatalf("after failed empty sync: sentCounts=%v, want [1 0]", sentCounts)
		}
		if !d.pbaLastSyncNonEmpty.Load() {
			t.Fatal("#20765: pbaLastSyncNonEmpty cleared despite failed empty write")
		}

		// 3. Next periodic tick (forceEmpty=false) retries on surviving fab1 and succeeds.
		writeErr = nil
		d.syncPBABlockLeasesToPeer(false)
		if len(sentCounts) != 3 || sentCounts[2] != 0 {
			t.Fatalf("after retry empty sync: sentCounts=%v, want [1 0 0]", sentCounts)
		}
		if d.pbaLastSyncNonEmpty.Load() {
			t.Fatal("pbaLastSyncNonEmpty should clear once empty write succeeds")
		}

		// 4. Subsequent periodic empty tick is quiet (no redundant write).
		d.syncPBABlockLeasesToPeer(false)
		if len(sentCounts) != 3 {
			t.Fatalf("quiet empty tick wrote unexpectedly: sentCounts=%v, want len 3", sentCounts)
		}

		// 5. Explicit full-reconnect nudge (forceEmpty=true) still pushes empty flush.
		d.syncPBABlockLeasesToPeer(true)
		if len(sentCounts) != 4 || sentCounts[3] != 0 {
			t.Fatalf("reconnect forceEmpty push: sentCounts=%v, want [1 0 0 0]", sentCounts)
		}
	})

	t.Run("disconnected SessionSync and disconnect-during-export preserve empty-flush debt", func(t *testing.T) {
		mgr := cluster.NewManager(0, 1)
		t.Cleanup(mgr.Stop)
		ss := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
		ss.SetPeerSnapshotProtocolVersionForTesting(dpuserspace.MinProtocolPBABlockLease)

		// Simulate peer disconnect during PBAExportSyncLeases: handleDisconnect
		// zeroes peerSnapshotProtocol to 0 and drops active conns mid-export,
		// after the entry PeerSupportsPBABlockLease() check has already passed.
		d := &Daemon{
			cluster:     mgr,
			rgStates:    make(map[int]*rgStateMachine),
			sessionSync: ss,
			pbaExportSyncLeasesFn: func() ([]dpuserspace.PBABlockSyncWire, error) {
				ss.SetPeerSnapshotProtocolVersionForTesting(0)
				return nil, nil
			},
		}
		d.getOrCreateRGState(1).SetVRRP("reth1", true)
		d.pbaLastSyncNonEmpty.Store(true)

		// QueuePBABlockLeases must return ErrPBABlockLeaseNotConnected even
		// though peerSnapshotProtocol was zeroed to 0, keeping debt armed.
		d.syncPBABlockLeasesToPeer(false)
		if !d.pbaLastSyncNonEmpty.Load() {
			t.Fatal("#20765: disconnect-during-export cleared pbaLastSyncNonEmpty as if empty flush succeeded")
		}
	})
}
