package cluster

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func writeFakeProcStat20008(t *testing.T, root string, pid int, state string, startTick uint64) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprintf("%d", pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir fake proc dir: %v", err)
	}
	// Field 1: pid, Field 2: (comm), Field 3: state (rest[0]), ..., Field 22: startTick (rest[19]).
	line := fmt.Sprintf("%d (xpfd) %s 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n", pid, state, startTick)
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(line), 0o644); err != nil {
		t.Fatalf("write fake proc stat: %v", err)
	}
}

// TestLiveSiblingIncarnationAgeAndZombieGuard20008 pins #20008:
//  1. A newer surviving incarnation (higher startTick) MUST chain above an
//     older still-live predecessor's epoch so the peer admits the survivor
//     over any floor the predecessor established.
//  2. An older incarnation (lower startTick) MUST decline to raise above a
//     strictly newer live sibling (#7501) AND return persistOwed=true so a
//     later retry chains if the newer sibling exits and the older survives.
//  3. Zombie ('Z') and dead ('X'/'x') processes in /proc/<pid>/stat are NOT
//     treated as live siblings.
//
// Fail-on-revert: ignoring startTick in the live-sibling guard makes case 1
// decline and leaves the survivor refused by admitAuthed; ignoring /proc state
// makes case 3 decline against a zombie; leaving persistOwed=false on decline
// prevents recovery in case 2 when the newer sibling exits.
func TestLiveSiblingIncarnationAgeAndZombieGuard20008(t *testing.T) {
	boot := localBootIncarnation()
	if !boot.known() {
		t.Fatalf("local boot id unavailable")
	}

	fakeProc := t.TempDir()
	prevProc := procRoot
	procRoot = fakeProc
	t.Cleanup(func() { procRoot = prevProc })

	const (
		olderPID  = 1001
		selfPID   = 1002
		newerPID  = 1003
		zombiePID = 1004
		deadPID   = 1005
	)
	writeFakeProcStat20008(t, fakeProc, olderPID, "S", 100)
	writeFakeProcStat20008(t, fakeProc, selfPID, "S", 200)
	writeFakeProcStat20008(t, fakeProc, newerPID, "S", 300)
	writeFakeProcStat20008(t, fakeProc, zombiePID, "Z", 300)
	writeFakeProcStat20008(t, fakeProc, deadPID, "X", 300)

	self := selfEpochOwner{
		owner: epochOwner{pid: selfPID, startTick: 200, boot: boot},
		ok:    true,
	}

	t.Run("newer_survivor_chains_above_older_live_predecessor", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ha-boot-epoch")
		predEpoch := uint64(time.Now().UnixNano())
		if err := os.WriteFile(path, []byte(formatEpoch7501(predEpoch)), 0o644); err != nil {
			t.Fatalf("seed epoch: %v", err)
		}
		olderOwner := epochOwner{pid: olderPID, startTick: 100, boot: boot}
		if err := writeEpochOwner(path, olderOwner); err != nil {
			t.Fatalf("seed older owner: %v", err)
		}

		// Newer survivor started with a lower wall-clock seed (e.g. predecessor
		// had chained above wall clock or clock stepped back).
		var pub atomic.Uint64
		pub.Store(predEpoch - uint64(time.Second))
		wrote, owed := refineBootEpochReportingWithSelf(path, &pub, 0, self)
		if owed {
			t.Fatalf("persistOwed = true after chaining above older predecessor, want false")
		}
		if got := pub.Load(); got != predEpoch+1 {
			t.Fatalf("#20008: newer survivor published %d, want %d (must chain above older live predecessor)",
				got, predEpoch+1)
		}
		if wrote != predEpoch+1 {
			t.Fatalf("wrote = %d, want %d", wrote, predEpoch+1)
		}
		ownerAfter, ok := readEpochOwner(path)
		if !ok || ownerAfter != self.owner {
			t.Fatalf("sidecar owner = (%+v, %v), want survivor %+v", ownerAfter, ok, self.owner)
		}

		// Peer admission: predecessor latches floor predEpoch; survivor MUST be admitted.
		var peer heartbeatAuthState
		if ok, _ := peer.admitAuthed(true, predEpoch, 0xA008, 1); !ok {
			t.Fatal("fixture: peer rejected predecessor frame")
		}
		if ok, _ := peer.admitAuthed(true, pub.Load(), 0xB008, 1); !ok {
			t.Fatalf("#20008: peer refused survivor epoch %d under floor %d", pub.Load(), peer.peerEpochFloor())
		}
	})

	t.Run("older_incarnation_declines_newer_live_sibling_and_owes_persist_until_exit", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ha-boot-epoch")
		newerEpoch := uint64(time.Now().UnixNano())
		if err := os.WriteFile(path, []byte(formatEpoch7501(newerEpoch)), 0o644); err != nil {
			t.Fatalf("seed epoch: %v", err)
		}
		newerOwner := epochOwner{pid: newerPID, startTick: 300, boot: boot}
		if err := writeEpochOwner(path, newerOwner); err != nil {
			t.Fatalf("seed newer owner: %v", err)
		}

		var pub atomic.Uint64
		pub.Store(newerEpoch - uint64(time.Second))
		before := pub.Load()
		wrote, owed := refineBootEpochReportingWithSelf(path, &pub, 0, self)
		if got := pub.Load(); got != before {
			t.Fatalf("#7501: older incarnation raised to %d above newer live sibling %d", got, newerEpoch)
		}
		if wrote != 0 {
			t.Fatalf("wrote = %d on decline, want 0", wrote)
		}
		if !owed {
			t.Fatal("#20008: decline against live newer sibling must set persistOwed=true for re-evaluation")
		}

		// Now the newer sibling becomes a zombie: retry re-evaluates and chains!
		writeFakeProcStat20008(t, fakeProc, newerPID, "Z", 300)
		wrote2, owed2 := refineBootEpochReportingWithSelf(path, &pub, wrote, self)
		if owed2 {
			t.Fatalf("persistOwed = true after zombie retry, want false")
		}
		if got := pub.Load(); got != newerEpoch+1 || wrote2 != newerEpoch+1 {
			t.Fatalf("#20008: after newer sibling became zombie, retry published=%d wrote=%d, want %d",
				got, wrote2, newerEpoch+1)
		}
	})

	t.Run("zombie_and_dead_owners_are_not_alive", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			pid  int
		}{
			{"zombie_Z", zombiePID},
			{"dead_X", deadPID},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, ok := processStartTick(tc.pid); ok {
					t.Fatalf("processStartTick(%d) = ok, want false for %s", tc.pid, tc.name)
				}
				owner := epochOwner{pid: tc.pid, startTick: 300, boot: boot}
				if epochOwnerAlive(owner) {
					t.Fatalf("epochOwnerAlive(%s) = true, want false", tc.name)
				}
				if epochOwnerBlocksRaise(owner, self) {
					t.Fatalf("epochOwnerBlocksRaise(%s) = true, want false", tc.name)
				}
			})
		}
	})
}
