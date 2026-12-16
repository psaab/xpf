package nicjournal

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
)

type fakeCoalesceNicOps struct {
	*fakeNicOps
	restoredCoalesce map[string]CoalesceState
	failCoalesce     bool
}

func newFakeCoalesceNicOps() *fakeCoalesceNicOps {
	return &fakeCoalesceNicOps{
		fakeNicOps:       newFakeNicOps(),
		restoredCoalesce: map[string]CoalesceState{},
	}
}

func (f *fakeCoalesceNicOps) RestoreCoalesceContext(ctx context.Context, ifname string, c CoalesceState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.failCoalesce {
		return errors.New("ethtool -C busy")
	}
	f.restoredCoalesce[ifname] = c
	return nil
}

func TestJournalRecordPreservesDeadOwnerResidualFields20270(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nic-journal.json")
	ops := newFakeCoalesceNicOps()
	ops.ifindices["eth0"] = 10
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
		Coalesce:    &CoalesceState{AdaptiveRX: true, AdaptiveTX: true, RXUsecs: 64, TXUsecs: 64},
		FeaturesOn:  []string{"rxvlan", "rx-vlan-stag-hw-parse"},
		XDPAttached: true,
	}); err != nil {
		t.Fatalf("j1.Record: %v", err)
	}

	// Simulate PID 1001 crash and partial recovery failure on channels+coalesce.
	ops.procStarts[1001] = 99999
	ops.failChannels = true
	ops.failCoalesce = true

	j2, err := NewJournal(path, ops)
	if err != nil {
		t.Fatalf("NewJournal j2: %v", err)
	}
	j2.pidFn = func() int { return 2002 }
	reps := j2.RecoverStale()
	if len(reps) != 1 || reps[0].Action != ActionFailed {
		t.Fatalf("expected partial failure on RecoverStale, got %+v", reps)
	}
	if !strings.Contains(reps[0].Hint, "ethtool -C eth0 adaptive-rx on adaptive-tx on rx-usecs 64 tx-usecs 64") {
		t.Fatalf("missing coalesce hint in %q", reps[0].Hint)
	}

	// New daemon now records XDP attachment on eth0: MUST preserve dead owner's
	// retained Channels and Coalesce instead of overwriting them (#20270).
	if err := j2.Record(NicSnapshot{
		Ifname:      "eth0",
		XDPAttached: true,
	}); err != nil {
		t.Fatalf("j2.Record: %v", err)
	}
	snap := j2.Snapshot()["eth0"]
	if snap.PID != 2002 || snap.PIDStart != 22222 {
		t.Fatalf("expected ownership transferred to pid 2002, got pid=%d start=%d", snap.PID, snap.PIDStart)
	}
	if snap.Channels == nil || snap.Channels.Combined != 8 {
		t.Fatalf("dead owner's retained Channels wiped on cross-process Record: %+v", snap)
	}
	wantCoal := CoalesceState{AdaptiveRX: true, AdaptiveTX: true, RXUsecs: 64, TXUsecs: 64}
	if snap.Coalesce == nil || *snap.Coalesce != wantCoal {
		t.Fatalf("dead owner's retained Coalesce wiped on cross-process Record: %+v", snap)
	}
	if !snap.XDPAttached {
		t.Fatalf("expected new daemon's XDPAttached preserved: %+v", snap)
	}

	// Once hardware recovers, RestoreAll restores both inherited and new fields.
	ops.failChannels = false
	ops.failCoalesce = false
	ops.detachedXDP = map[string]bool{}
	restoreReps := j2.RestoreAll()
	if len(restoreReps) != 1 || restoreReps[0].Action != ActionRestored {
		t.Fatalf("RestoreAll failed: %+v", restoreReps)
	}
	if ops.restoredCh["eth0"].Combined != 8 || ops.restoredCoalesce["eth0"] != wantCoal || !ops.detachedXDP["eth0"] {
		t.Fatalf("incomplete restore: ch=%+v coal=%+v xdp=%v",
			ops.restoredCh["eth0"], ops.restoredCoalesce["eth0"], ops.detachedXDP["eth0"])
	}
}

func TestJournalCoalesceForgetAndFeatureRestore20270(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nic-journal.json")
	ops := newFakeCoalesceNicOps()
	ops.ifindices["mlx0"] = 7
	ops.procStarts[3003] = 33333

	j, err := NewJournal(path, ops)
	if err != nil {
		t.Fatalf("NewJournal: %v", err)
	}
	j.pidFn = func() int { return 3003 }
	pre := CoalesceState{AdaptiveRX: true, AdaptiveTX: false, RXUsecs: 16, TXUsecs: 32}
	if err := j.Record(NicSnapshot{
		Ifname:     "mlx0",
		Coalesce:   &pre,
		FeaturesOn: []string{"rxvlan", "rx-vlan-stag-hw-parse"},
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := j.ForgetCoalesce("mlx0"); err != nil {
		t.Fatalf("ForgetCoalesce: %v", err)
	}
	snap := j.Snapshot()["mlx0"]
	if snap.Coalesce != nil {
		t.Fatalf("expected Coalesce cleared after ForgetCoalesce, got %+v", snap.Coalesce)
	}
	wantFeat := []string{"rx-vlan-stag-hw-parse", "rxvlan"}
	sortFeat := append([]string(nil), snap.FeaturesOn...)
	if len(sortFeat) != 2 || (sortFeat[0] != "rxvlan" && sortFeat[1] != "rxvlan") {
		t.Fatalf("ForgetCoalesce disturbed FeaturesOn: %v (want %v)", sortFeat, wantFeat)
	}
	if rep := j.Restore("mlx0"); rep.Action != ActionRestored {
		t.Fatalf("Restore failed: %+v", rep)
	}
	if !reflect.DeepEqual(ops.restoredFeat["mlx0"], []string{"rxvlan", "rx-vlan-stag-hw-parse"}) {
		t.Fatalf("restored features = %v", ops.restoredFeat["mlx0"])
	}
}

func TestLinuxNicOpsDetachXDPReclaimsPinnedLinkBeforeNetlink20270(t *testing.T) {
	pinDir := t.TempDir()
	pinCleared := false
	var gotPinPath string

	ops := &LinuxNicOps{
		LinkPinDir: pinDir,
		linkByName: func(ifname string) (netlink.Link, error) {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: ifname, Index: 17}}, nil
		},
		detachPinnedXDP: func(pinPath string) error {
			gotPinPath = pinPath
			pinCleared = true
			return nil
		},
		linkSetXdpFd: func(_ netlink.Link, fd int) error {
			if fd != -1 {
				t.Fatalf("unexpected xdp fd %d, want -1", fd)
			}
			if !pinCleared {
				return syscall.EBUSY
			}
			return nil
		},
	}

	if err := ops.DetachXDP("eth0"); err != nil {
		t.Fatalf("DetachXDP failed despite pinned-link reclaim: %v", err)
	}
	wantPin := filepath.Join(pinDir, "xdp_17")
	if gotPinPath != wantPin {
		t.Fatalf("reclaimed pin path = %q, want %q", gotPinPath, wantPin)
	}

	hint := RestoreHint(NicSnapshot{Ifname: "eth0", Ifindex: 17, XDPAttached: true})
	if !strings.Contains(hint, "xdp_17") || !strings.Contains(hint, "ip link set dev eth0 xdp off") {
		t.Fatalf("unexpected XDP RestoreHint: %q", hint)
	}
}

type fakePinnedLink struct {
	ops       *[]string
	detachErr error
	unpinErr  error
}

func (f *fakePinnedLink) Detach() error {
	*f.ops = append(*f.ops, "detach")
	return f.detachErr
}

func (f *fakePinnedLink) Unpin() error {
	*f.ops = append(*f.ops, "unpin")
	return f.unpinErr
}

func (f *fakePinnedLink) Close() error {
	*f.ops = append(*f.ops, "close")
	return nil
}

func TestDefaultDetachPinnedXDPOrderAndErrorPropagation20270(t *testing.T) {
	orig := loadPinnedLinkFn
	t.Cleanup(func() { loadPinnedLinkFn = orig })

	t.Run("detaches_before_unpin_and_close", func(t *testing.T) {
		var ops []string
		loadPinnedLinkFn = func(_ string) (pinnedLinkHandle, error) {
			return &fakePinnedLink{ops: &ops}, nil
		}
		if err := defaultDetachPinnedXDP(filepath.Join(t.TempDir(), "xdp_7")); err != nil {
			t.Fatalf("defaultDetachPinnedXDP: %v", err)
		}
		want := []string{"detach", "unpin", "close"}
		if !reflect.DeepEqual(ops, want) {
			t.Fatalf("pinned link op order = %v, want %v", ops, want)
		}
	})

	t.Run("propagates_non_enoent_load_and_detach_errors", func(t *testing.T) {
		loadPinnedLinkFn = func(_ string) (pinnedLinkHandle, error) {
			return nil, errors.New("corrupt bpffs pin")
		}
		if err := defaultDetachPinnedXDP(filepath.Join(t.TempDir(), "xdp_8")); err == nil {
			t.Fatal("expected non-ENOENT load error to propagate")
		}

		var ops []string
		loadPinnedLinkFn = func(_ string) (pinnedLinkHandle, error) {
			return &fakePinnedLink{ops: &ops, detachErr: errors.New("detach EBUSY")}, nil
		}
		if err := defaultDetachPinnedXDP(filepath.Join(t.TempDir(), "xdp_9")); err == nil {
			t.Fatal("expected Detach error to propagate")
		}
	})
}
