package nicjournal

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

type identityFaultNicOps struct {
	*fakeNicOps
	ifindexErr map[string]error
	calls      []string
}

func newIdentityFaultNicOps() *identityFaultNicOps {
	return &identityFaultNicOps{
		fakeNicOps: newFakeNicOps(),
		ifindexErr: map[string]error{},
	}
}

func (f *identityFaultNicOps) Ifindex(name string) (int, error) {
	if err, ok := f.ifindexErr[name]; ok && err != nil {
		return 0, err
	}
	return f.fakeNicOps.Ifindex(name)
}

func (f *identityFaultNicOps) RestoreChannels(ifname string, ch ChannelState) error {
	f.calls = append(f.calls, "channels:"+ifname)
	return f.fakeNicOps.RestoreChannels(ifname, ch)
}

func (f *identityFaultNicOps) RestoreRings(ifname string, rings RingState) error {
	f.calls = append(f.calls, "rings:"+ifname)
	return f.fakeNicOps.RestoreRings(ifname, rings)
}

func (f *identityFaultNicOps) RestoreFeatures(ifname string, featuresOn []string) error {
	f.calls = append(f.calls, "features:"+ifname)
	return f.fakeNicOps.RestoreFeatures(ifname, featuresOn)
}

func (f *identityFaultNicOps) RestorePromisc(ifname string, on bool) error {
	f.calls = append(f.calls, "promisc:"+ifname)
	return f.fakeNicOps.RestorePromisc(ifname, on)
}

func (f *identityFaultNicOps) DetachXDP(ifname string) error {
	f.calls = append(f.calls, "xdp:"+ifname)
	return f.fakeNicOps.DetachXDP(ifname)
}

func TestRestoreAndRestoreAllSkipRecreatedIfindex20673(t *testing.T) {
	for _, viaRestoreAll := range []bool{false, true} {
		name := "single_restore"
		if viaRestoreAll {
			name = "restore_all_context"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nic-journal.json")
			ops := newIdentityFaultNicOps()
			ops.ifindices["eth0"] = 7
			ops.procStarts[1001] = 11111

			j, err := NewJournal(path, ops)
			if err != nil {
				t.Fatalf("NewJournal: %v", err)
			}
			j.pidFn = func() int { return 1001 }

			promiscOff := false
			if err := j.Record(NicSnapshot{
				Ifname:      "eth0",
				Channels:    &ChannelState{Combined: 4},
				Rings:       &RingState{RXPending: 1024, TXPending: 1024},
				FeaturesOn:  []string{"rx-gro", "rx-lro"},
				Promisc:     &promiscOff,
				XDPAttached: true,
			}); err != nil {
				t.Fatalf("Record: %v", err)
			}

			// Interface is recreated under the same name with a new kernel ifindex.
			ops.ifindices["eth0"] = 8

			var rep RestoreReport
			if viaRestoreAll {
				reps := j.RestoreAllContext(context.Background())
				if len(reps) != 1 {
					t.Fatalf("RestoreAllContext returned %d reports, want 1: %+v", len(reps), reps)
				}
				rep = reps[0]
			} else {
				rep = j.Restore("eth0")
			}

			if rep.Action != ActionDroppedRecreated {
				t.Fatalf("Action = %q, want %q (report=%+v)", rep.Action, ActionDroppedRecreated, rep)
			}
			if len(ops.calls) != 0 {
				t.Fatalf("expected zero restore/detach calls on recreated interface, got %v", ops.calls)
			}
			if _, still := j.Snapshot()["eth0"]; still {
				t.Fatalf("recreated interface entry should be removed from journal")
			}
		})
	}

	t.Run("matching_ifindex_restores_once", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "nic-journal.json")
		ops := newIdentityFaultNicOps()
		ops.ifindices["eth0"] = 7
		ops.procStarts[1001] = 11111

		j, err := NewJournal(path, ops)
		if err != nil {
			t.Fatalf("NewJournal: %v", err)
		}
		j.pidFn = func() int { return 1001 }

		if err := j.Record(NicSnapshot{
			Ifname:      "eth0",
			Channels:    &ChannelState{Combined: 4},
			FeaturesOn:  []string{"rx-gro"},
			XDPAttached: true,
		}); err != nil {
			t.Fatalf("Record: %v", err)
		}

		rep := j.Restore("eth0")
		if rep.Action != ActionRestored {
			t.Fatalf("Action = %q, want %q (err=%v)", rep.Action, ActionRestored, rep.Err)
		}
		if ops.restoredCh["eth0"].Combined != 4 || !ops.detachedXDP["eth0"] || len(ops.restoredFeat["eth0"]) != 1 {
			t.Fatalf("expected full restore on matching ifindex, got ch=%+v feat=%v xdp=%v",
				ops.restoredCh["eth0"], ops.restoredFeat["eth0"], ops.detachedXDP["eth0"])
		}
		if _, still := j.Snapshot()["eth0"]; still {
			t.Fatalf("restored entry should be removed from journal")
		}
	})

	t.Run("indeterminate_ifindex_retains_entry_without_mutation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "nic-journal.json")
		ops := newIdentityFaultNicOps()
		ops.ifindices["eth0"] = 7
		ops.procStarts[1001] = 11111

		j, err := NewJournal(path, ops)
		if err != nil {
			t.Fatalf("NewJournal: %v", err)
		}
		j.pidFn = func() int { return 1001 }

		if err := j.Record(NicSnapshot{
			Ifname:      "eth0",
			Channels:    &ChannelState{Combined: 4},
			XDPAttached: true,
		}); err != nil {
			t.Fatalf("Record: %v", err)
		}

		ops.ifindexErr["eth0"] = errors.New("netlink EAGAIN")
		rep := j.Restore("eth0")
		if rep.Action != ActionFailed || rep.Err == nil {
			t.Fatalf("expected ActionFailed on transient Ifindex error, got %+v", rep)
		}
		if len(ops.calls) != 0 {
			t.Fatalf("expected zero restore calls on indeterminate ifindex, got %v", ops.calls)
		}
		if _, still := j.Snapshot()["eth0"]; !still {
			t.Fatalf("entry must remain retained in journal after transient Ifindex error")
		}

		// Follow-up restore after transient error clears succeeds cleanly.
		delete(ops.ifindexErr, "eth0")
		rep2 := j.Restore("eth0")
		if rep2.Action != ActionRestored {
			t.Fatalf("follow-up Restore = %+v, want %q", rep2, ActionRestored)
		}
	})
}

func TestTransientIfindexErrorRetainsEntryInAdoptAndRecoverStale20675(t *testing.T) {
	t.Run("adopt_for_hitless_retains_on_transient_error_then_adopts", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "nic-journal.json")
		ops := newIdentityFaultNicOps()
		ops.ifindices["eth0"] = 7
		ops.procStarts[1001] = 11111
		ops.procStarts[2002] = 22222

		j1, err := NewJournal(path, ops)
		if err != nil {
			t.Fatalf("NewJournal j1: %v", err)
		}
		j1.pidFn = func() int { return 1001 }
		if err := j1.Record(NicSnapshot{
			Ifname:      "eth0",
			Channels:    &ChannelState{Combined: 8},
			FeaturesOn:  []string{"rx-gro"},
			XDPAttached: true,
		}); err != nil {
			t.Fatalf("j1.Record: %v", err)
		}

		j2, err := NewJournal(path, ops)
		if err != nil {
			t.Fatalf("NewJournal j2: %v", err)
		}
		j2.pidFn = func() int { return 2002 }

		// Inject a transient non-ENOENT error from Ifindex.
		ops.ifindexErr["eth0"] = errors.New("temporary sysfs EIO")
		adopted, err := j2.AdoptForHitless(1001, 11111)
		if err == nil {
			t.Fatal("expected AdoptForHitless to return error on transient Ifindex failure")
		}
		if adopted != 0 {
			t.Fatalf("adopted = %d, want 0 during transient error", adopted)
		}
		snap, ok := j2.Snapshot()["eth0"]
		if !ok {
			t.Fatal("journal entry was dropped on transient Ifindex error during AdoptForHitless")
		}
		if snap.PID != 1001 {
			t.Fatalf("expected original owner PID 1001 preserved, got %d", snap.PID)
		}

		// Clear transient error: follow-up AdoptForHitless adopts the preserved entry.
		delete(ops.ifindexErr, "eth0")
		adopted, err = j2.AdoptForHitless(1001, 11111)
		if err != nil {
			t.Fatalf("follow-up AdoptForHitless: %v", err)
		}
		if adopted != 1 {
			t.Fatalf("follow-up adopted = %d, want 1", adopted)
		}
		snap = j2.Snapshot()["eth0"]
		if snap.PID != 2002 || snap.PIDStart != 22222 {
			t.Fatalf("expected ownership transferred to 2002/22222, got %d/%d", snap.PID, snap.PIDStart)
		}
		if snap.Channels == nil || snap.Channels.Combined != 8 {
			t.Fatalf("preserved pre-XDP channels lost: %+v", snap)
		}
	})

	t.Run("recover_stale_retains_on_transient_error_then_restores", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "nic-journal.json")
		ops := newIdentityFaultNicOps()
		ops.ifindices["eth0"] = 7
		ops.procStarts[1001] = 11111
		ops.procStarts[2002] = 22222

		j1, err := NewJournal(path, ops)
		if err != nil {
			t.Fatalf("NewJournal j1: %v", err)
		}
		j1.pidFn = func() int { return 1001 }
		if err := j1.Record(NicSnapshot{
			Ifname:      "eth0",
			Channels:    &ChannelState{Combined: 6},
			XDPAttached: true,
		}); err != nil {
			t.Fatalf("j1.Record: %v", err)
		}

		// PID 1001 died (start time changed).
		ops.procStarts[1001] = 99999

		j2, err := NewJournal(path, ops)
		if err != nil {
			t.Fatalf("NewJournal j2: %v", err)
		}
		j2.pidFn = func() int { return 2002 }

		ops.ifindexErr["eth0"] = errors.New("netlink EBUSY")
		reps := j2.RecoverStale()
		if len(reps) != 1 || reps[0].Action != ActionFailed || reps[0].Err == nil {
			t.Fatalf("expected ActionFailed report on transient Ifindex error, got %+v", reps)
		}
		if len(ops.calls) != 0 {
			t.Fatalf("expected zero restore calls on indeterminate identity, got %v", ops.calls)
		}
		if _, ok := j2.Snapshot()["eth0"]; !ok {
			t.Fatal("entry was dropped on transient Ifindex error during RecoverStale")
		}

		// Transient error clears: next RecoverStale restores the device cleanly.
		delete(ops.ifindexErr, "eth0")
		reps2 := j2.RecoverStale()
		if len(reps2) != 1 || reps2[0].Action != ActionRestored {
			t.Fatalf("follow-up RecoverStale = %+v, want ActionRestored", reps2)
		}
		if ops.restoredCh["eth0"].Combined != 6 || !ops.detachedXDP["eth0"] {
			t.Fatalf("follow-up RecoverStale did not restore hardware: ch=%+v xdp=%v",
				ops.restoredCh["eth0"], ops.detachedXDP["eth0"])
		}
	})

	t.Run("confirmed_enoent_or_changed_ifindex_still_retires", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "nic-journal.json")
		ops := newIdentityFaultNicOps()
		ops.ifindices["gone0"] = 11
		ops.ifindices["reborn0"] = 12
		ops.procStarts[1001] = 11111
		ops.procStarts[2002] = 22222

		j1, err := NewJournal(path, ops)
		if err != nil {
			t.Fatalf("NewJournal j1: %v", err)
		}
		j1.pidFn = func() int { return 1001 }
		if err := j1.Record(NicSnapshot{Ifname: "gone0", XDPAttached: true}); err != nil {
			t.Fatal(err)
		}
		if err := j1.Record(NicSnapshot{Ifname: "reborn0", XDPAttached: true}); err != nil {
			t.Fatal(err)
		}

		delete(ops.ifindices, "gone0") // confirmed os.ErrNotExist
		ops.ifindices["reborn0"] = 99  // confirmed replacement ifindex

		j2, err := NewJournal(path, ops)
		if err != nil {
			t.Fatalf("NewJournal j2: %v", err)
		}
		j2.pidFn = func() int { return 2002 }

		adopted, err := j2.AdoptForHitless(1001, 11111)
		if err != nil {
			t.Fatalf("AdoptForHitless: %v", err)
		}
		if adopted != 0 {
			t.Fatalf("adopted = %d, want 0", adopted)
		}
		if len(j2.Snapshot()) != 0 {
			t.Fatalf("expected absent and replaced entries retired, remaining: %+v", j2.Snapshot())
		}
	})
}
