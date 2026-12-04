package userspace

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fabricsegment"
)

// TestHelperStatusFeedsFabricSegmentUnstampedDrops18775 (#18775): receiving a
// ProcessStatus with BindingStatus.UnstampedFabricIngressDrops on a fabric
// parent sums drops across queues, feeds fabricsegment.Default(), ignores
// non-fabric interfaces, handles counter resets without wrapping, and issues
// zero extra control-socket RPCs.
func TestHelperStatusFeedsFabricSegmentUnstampedDrops18775(t *testing.T) {
	mon := fabricsegment.NewMonitor(func(ctx context.Context, _ fabricsegment.Link, _ *fabricsegment.Tracker) error {
		<-ctx.Done()
		return nil
	})
	prev := fabricsegment.SwapDefault(mon)
	t.Cleanup(func() {
		mon.Stop()
		fabricsegment.SwapDefault(prev)
	})

	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	var rpcCount atomic.Int64
	m := New()
	m.proc = &exec.Cmd{Process: proc}
	m.lastSnapshot = &ConfigSnapshot{Version: ProtocolVersion, Generation: 1, Config: &config.Config{}}
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		rpcCount.Add(1)
		if req.Type != "update_fabrics" {
			t.Errorf("unexpected control-socket RPC %q", req.Type)
		}
		return nil
	}
	fabrics := []FabricSnapshot{{
		Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 4,
		LocalMAC: "10:66:6a:fe:d9:55", PeerMAC: "10:66:6a:3f:67:60", PeerAddress: "10.99.13.2", Up: true,
	}}
	m.fabricSnapshotBuilder = func(*config.Config) []FabricSnapshot { return fabrics }

	m.SyncFabricState()
	rpcsAfterArm := rpcCount.Load()
	if rpcsAfterArm != 1 {
		t.Fatalf("SyncFabricState issued %d RPCs, want 1 (update_fabrics)", rpcsAfterArm)
	}

	record := func(bindings []BindingStatus) {
		m.mu.Lock()
		status := ProcessStatus{PID: proc.Pid, Bindings: bindings}
		m.recordHelperStatusLocked(&status)
		m.mu.Unlock()
	}

	// Poll 1: baseline 0 on ge-0-0-0 (two queues); non-fabric ge-0-0-1 has drops.
	record([]BindingStatus{
		{Slot: 0, QueueID: 0, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 0},
		{Slot: 1, QueueID: 1, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 0},
		{Slot: 2, QueueID: 0, Interface: "ge-0-0-1", Ifindex: 5, UnstampedFabricIngressDrops: 500},
	})
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("baseline poll raised alarms: %v", alarms)
	}

	// Poll 2: non-fabric ge-0-0-1 climbs sharply, ge-0-0-0 stays at 0 -> still clean.
	record([]BindingStatus{
		{Slot: 0, QueueID: 0, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 0},
		{Slot: 1, QueueID: 1, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 0},
		{Slot: 2, QueueID: 0, Interface: "ge-0-0-1", Ifindex: 5, UnstampedFabricIngressDrops: 9999},
	})
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("non-fabric unstamped drops raised alarms: %v", alarms)
	}

	// Poll 3: ge-0-0-0 drops rise across both queues (3 + 4 = 7) -> raises alarm.
	record([]BindingStatus{
		{Slot: 0, QueueID: 0, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 3},
		{Slot: 1, QueueID: 1, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 4},
		{Slot: 2, QueueID: 0, Interface: "ge-0-0-1", Ifindex: 5, UnstampedFabricIngressDrops: 9999},
	})
	alarms := mon.Alarms()
	if len(alarms) != 1 {
		t.Fatalf("Alarms() = %v, want 1 alarm", alarms)
	}
	for _, want := range []string{"fab0", "ge-0-0-0", "7 frame(s)", "unstamped fabric ingress", "#18775"} {
		if !strings.Contains(alarms[0], want) {
			t.Errorf("alarm %q lacks %q", alarms[0], want)
		}
	}

	// Poll 4 & 5: helper restart resets counters to 0, then 2 new drops arrive -> 9 total, no wrap.
	record([]BindingStatus{
		{Slot: 0, QueueID: 0, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 0},
		{Slot: 1, QueueID: 1, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 0},
	})
	record([]BindingStatus{
		{Slot: 0, QueueID: 0, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 2},
		{Slot: 1, QueueID: 1, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 0},
	})
	alarms = mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "9 frame(s)") {
		t.Fatalf("post-restart Alarms() = %v, want 9 frame(s)", alarms)
	}

	// Zero extra control-socket RPCs across all status publications.
	if got := rpcCount.Load(); got != rpcsAfterArm {
		t.Fatalf("status observations issued %d extra control-socket RPCs, want 0", got-rpcsAfterArm)
	}

	// Removing the fabric retires the link and clears its alarm cleanly.
	fabrics = nil
	m.SyncFabricState()
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after fabric removal = %v, want empty", alarms)
	}
}

// TestSyncFabricStateSeedsUnstampedBaselineFromCachedStatus18775 (#18775):
// when helper status was already observed before a link arms (or re-keys),
// SyncFabricState seeds the new tracker from m.lastStatus with zero extra RPCs
// so historical cumulative drops do not false-alarm and the very next delta
// raises immediately.
func TestSyncFabricStateSeedsUnstampedBaselineFromCachedStatus18775(t *testing.T) {
	mon := fabricsegment.NewMonitor(nil)
	prev := fabricsegment.SwapDefault(mon)
	t.Cleanup(func() {
		mon.Stop()
		fabricsegment.SwapDefault(prev)
	})

	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	var rpcCount atomic.Int64
	m := New()
	m.proc = &exec.Cmd{Process: proc}
	m.lastSnapshot = &ConfigSnapshot{Version: ProtocolVersion, Generation: 1, Config: &config.Config{}}
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		rpcCount.Add(1)
		if req.Type != "update_fabrics" {
			t.Errorf("unexpected control-socket RPC %q", req.Type)
		}
		return nil
	}

	// Helper status arrives before fab0 is armed, carrying 40 historical drops.
	m.mu.Lock()
	initial := ProcessStatus{
		PID: proc.Pid,
		Bindings: []BindingStatus{
			{Slot: 0, QueueID: 0, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 40},
		},
	}
	m.recordHelperStatusLocked(&initial)
	m.mu.Unlock()

	fabrics := []FabricSnapshot{{
		Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 4,
		LocalMAC: "10:66:6a:fe:d9:55", PeerMAC: "10:66:6a:3f:67:60", PeerAddress: "10.99.13.2", Up: true,
	}}
	m.fabricSnapshotBuilder = func(*config.Config) []FabricSnapshot { return fabrics }
	m.SyncFabricState()
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("arming against historical cached drops false-alarmed: %v", alarms)
	}

	// The very next status poll with 45 drops (+5) raises immediately.
	m.mu.Lock()
	next := ProcessStatus{
		PID: proc.Pid,
		Bindings: []BindingStatus{
			{Slot: 0, QueueID: 0, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: 45},
		},
	}
	m.recordHelperStatusLocked(&next)
	m.mu.Unlock()

	alarms := mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "5 frame(s)") || !strings.Contains(alarms[0], "unstamped fabric ingress") {
		t.Fatalf("Alarms() after +5 delta = %v, want 5 frame(s) unstamped fabric ingress", alarms)
	}
	if got := rpcCount.Load(); got != 1 {
		t.Fatalf("total RPCs = %d, want 1 (update_fabrics only)", got)
	}
}
