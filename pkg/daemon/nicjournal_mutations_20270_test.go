package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/nicjournal"
)

type daemonJournalTestNicOps struct {
	ifindices        map[string]int
	procStarts       map[int]uint64
	restoredCoalesce map[string]nicjournal.CoalesceState
	restoredFeatures map[string][]string
}

func (f *daemonJournalTestNicOps) Ifindex(ifname string) (int, error) {
	if idx, ok := f.ifindices[ifname]; ok {
		return idx, nil
	}
	return 0, os.ErrNotExist
}

func (f *daemonJournalTestNicOps) ProcStartTime(pid int) (uint64, error) {
	if st, ok := f.procStarts[pid]; ok {
		return st, nil
	}
	return 0, os.ErrNotExist
}

func (f *daemonJournalTestNicOps) RestoreChannels(string, nicjournal.ChannelState) error { return nil }
func (f *daemonJournalTestNicOps) RestoreRings(string, nicjournal.RingState) error       { return nil }
func (f *daemonJournalTestNicOps) RestoreFeatures(ifname string, feats []string) error {
	f.restoredFeatures[ifname] = append([]string(nil), feats...)
	return nil
}
func (f *daemonJournalTestNicOps) RestorePromisc(string, bool) error { return nil }
func (f *daemonJournalTestNicOps) DetachXDP(string) error            { return nil }
func (f *daemonJournalTestNicOps) RestoreCoalesceContext(_ context.Context, ifname string, c nicjournal.CoalesceState) error {
	f.restoredCoalesce[ifname] = c
	return nil
}

func TestDaemonCoalescenceMutationsJournaledAndRecovered20270(t *testing.T) {
	jPath := filepath.Join(t.TempDir(), "nic-journal.json")
	ops := &daemonJournalTestNicOps{
		ifindices:        map[string]int{"mlx0": 12},
		procStarts:       map[int]uint64{os.Getpid(): 424242},
		restoredCoalesce: map[string]nicjournal.CoalesceState{},
		restoredFeatures: map[string][]string{},
	}
	ctrl, err := dpuserspace.NewNICJournalController(dpuserspace.NICJournalOptions{
		JournalPath: jPath,
		SysNetRoot:  t.TempDir(),
		NicOps:      ops,
	})
	if err != nil {
		t.Fatalf("NewNICJournalController: %v", err)
	}

	d := &Daemon{nicJournal: ctrl}
	prior := newPriorHostTunables()
	prior.onCoalesceMutate = d.journalRecordCoalesce
	prior.onCoalesceRestore = d.journalForgetCoalesce

	execer := &fakeRSSExecutor{
		drivers:  map[string]string{"mlx0": mlx5Driver},
		ethtoolC: map[string][]byte{"mlx0": []byte(mlx5CoalesceProbeAdaptiveOn)},
	}

	// Mutating mlx0 adaptive coalescing from on -> off MUST persist the pre-xpf
	// CoalesceState in the crash journal before writing ethtool -C (#20270).
	applyCoalescence(false, 8, 8, []string{"mlx0"}, execer, prior)

	// Re-open the journal as if xpfd died with SIGKILL and a new process starts.
	ops.procStarts[os.Getpid()] = 999999
	reopened, err := nicjournal.NewJournal(jPath, ops)
	if err != nil {
		t.Fatalf("reopen journal: %v", err)
	}
	snap, ok := reopened.Snapshot()["mlx0"]
	if !ok || snap.Coalesce == nil {
		t.Fatalf("expected mlx0 coalescence persisted in crash journal, got %+v", reopened.Snapshot())
	}
	want := nicjournal.CoalesceState{AdaptiveRX: true, AdaptiveTX: true, RXUsecs: 8, TXUsecs: 8}
	if *snap.Coalesce != want {
		t.Fatalf("journaled Coalesce = %+v, want %+v", *snap.Coalesce, want)
	}
	reps := reopened.RecoverStale()
	if len(reps) != 1 || reps[0].Action != nicjournal.ActionRestored {
		t.Fatalf("RecoverStale = %+v, want ActionRestored", reps)
	}
	if got := ops.restoredCoalesce["mlx0"]; got != want {
		t.Fatalf("restoredCoalesce[mlx0] = %+v, want %+v", got, want)
	}
}

func TestFailedCoalesceApplyDoesNotWipeInheritedDeadOwnerJournal20270(t *testing.T) {
	jPath := filepath.Join(t.TempDir(), "nic-journal.json")
	origCoal := nicjournal.CoalesceState{AdaptiveRX: true, AdaptiveTX: true, RXUsecs: 64, TXUsecs: 64}
	ops := &daemonJournalTestNicOps{
		ifindices:        map[string]int{"mlx0": 12},
		procStarts:       map[int]uint64{os.Getpid(): 424242},
		restoredCoalesce: map[string]nicjournal.CoalesceState{},
		restoredFeatures: map[string][]string{},
	}

	// Seed a dead-owner journal entry with the pre-crash CoalesceState.
	jSeed, err := nicjournal.NewJournal(jPath, ops)
	if err != nil {
		t.Fatalf("NewJournal seed: %v", err)
	}
	if _, err := jSeed.RecordCoalesce("mlx0", origCoal); err != nil {
		t.Fatalf("seed RecordCoalesce: %v", err)
	}
	// Advance PID start time so the seeded entry is now owned by a dead process.
	ops.procStarts[os.Getpid()] = 888888

	ctrl, err := dpuserspace.NewNICJournalController(dpuserspace.NICJournalOptions{
		JournalPath: jPath,
		SysNetRoot:  t.TempDir(),
		NicOps:      ops,
	})
	if err != nil {
		t.Fatalf("NewNICJournalController: %v", err)
	}

	d := &Daemon{nicJournal: ctrl}
	prior := newPriorHostTunables()
	prior.onCoalesceMutate = d.journalRecordCoalesce
	prior.onCoalesceRestore = d.journalForgetCoalesce

	execer := &fakeRSSExecutor{
		drivers:  map[string]string{"mlx0": mlx5Driver},
		ethtoolC: map[string][]byte{"mlx0": []byte(mlx5CoalesceProbeAdaptiveOn)},
		argvErr:  map[string]argvErrSpec{"-C mlx0": {err: errors.New("ethtool -C EBUSY")}},
	}

	// Failed ethtool -C after restart MUST NOT wipe the inherited pre-crash
	// CoalesceState from the journal (#20270).
	applyCoalescence(false, 8, 8, []string{"mlx0"}, execer, prior)

	reopened, err := nicjournal.NewJournal(jPath, ops)
	if err != nil {
		t.Fatalf("reopen journal: %v", err)
	}
	snap, ok := reopened.Snapshot()["mlx0"]
	if !ok || snap.Coalesce == nil || *snap.Coalesce != origCoal {
		t.Fatalf("failed ethtool -C wiped inherited dead-owner Coalesce: got %+v, want %+v", snap.Coalesce, origCoal)
	}
}
