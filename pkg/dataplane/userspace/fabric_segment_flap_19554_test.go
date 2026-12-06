package userspace

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fabricsegment"
)

// TestSyncFabricStateDualFabricFlapPreservesAlarmHold19554 (#19554):
// in a dual-fabric cluster (fab0 + fab1), when fab1 has a raised tap alarm and
// unstamped-ingress drop alarm and then resamples with PeerMAC=="" (for example
// when fab0's SyncFabricState runs during a fab1 carrier flap or neighbor
// flush), fab1's alarm hold and unstamped baseline are preserved and an
// unresolved status line is emitted instead of retiring and hiding fab1, while
// update_fabrics still delivers PeerMAC=="" to the Rust helper so forwarding
// fails closed. Recovery with the same PeerMAC preserves the tracker; a
// genuine PeerMAC change or fabric removal retires it cleanly.
func TestSyncFabricStateDualFabricFlapPreservesAlarmHold19554(t *testing.T) {
	var mu sync.Mutex
	started := map[string]int{}
	canceled := map[string]int{}
	ctxs := map[string]context.Context{}
	trackers := map[string]*fabricsegment.Tracker{}
	ready := make(chan string, 8)

	mon := fabricsegment.NewMonitor(func(ctx context.Context, link fabricsegment.Link, tr *fabricsegment.Tracker) error {
		mu.Lock()
		started[link.Name]++
		ctxs[link.Name] = ctx
		trackers[link.Name] = tr
		mu.Unlock()
		ready <- link.Name
		<-ctx.Done()
		mu.Lock()
		canceled[link.Name]++
		mu.Unlock()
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
	var lastReq ControlRequest
	m := New()
	m.proc = &exec.Cmd{Process: proc}
	m.lastSnapshot = &ConfigSnapshot{Version: ProtocolVersion, Generation: 1, Config: &config.Config{}}
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		lastReq = req
		return nil
	}

	fab0 := FabricSnapshot{
		Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 4,
		LocalMAC: "10:66:6a:00:00:01", PeerMAC: "10:66:6a:00:00:02", PeerAddress: "10.99.13.2", Up: true,
	}
	fab1 := FabricSnapshot{
		Name: "fab1", ParentInterface: "ge-0/0/3", ParentLinuxName: "ge-0-0-3", ParentIfindex: 7,
		LocalMAC: "10:66:6a:00:00:03", PeerMAC: "10:66:6a:00:00:04", PeerAddress: "10.99.14.2", Up: true,
	}
	fabrics := []FabricSnapshot{fab0, fab1}
	m.fabricSnapshotBuilder = func(*config.Config) []FabricSnapshot {
		cp := make([]FabricSnapshot, len(fabrics))
		copy(cp, fabrics)
		return cp
	}

	waitReady := func(wantCount int) {
		t.Helper()
		for i := 0; i < wantCount; i++ {
			select {
			case <-ready:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for sampler %d/%d", i+1, wantCount)
			}
		}
	}

	// Step 1: Arm both fab0 and fab1 via SyncFabricState.
	m.SyncFabricState()
	waitReady(2)
	if watched := mon.Watched(); len(watched) != 2 {
		t.Fatalf("initial Watched() = %+v, want 2 links", watched)
	}

	// Step 2: Raise BOTH tap foreign-source alarm and unstamped-ingress drop alarm on fab1.
	mu.Lock()
	fab1Tracker := trackers["fab1"]
	mu.Unlock()
	if fab1Tracker == nil {
		t.Fatal("fab1 tracker was not captured")
	}
	foreign, err := net.ParseMAC("18:e8:29:2c:13:7a")
	if err != nil {
		t.Fatalf("ParseMAC: %v", err)
	}
	fab1Tracker.Observe(foreign, time.Now())

	recordDrops := func(fab0Drops, fab1Drops uint64) {
		m.mu.Lock()
		status := ProcessStatus{
			PID: proc.Pid,
			Bindings: []BindingStatus{
				{Slot: 0, QueueID: 0, Interface: "ge-0-0-0", Ifindex: 4, UnstampedFabricIngressDrops: fab0Drops},
				{Slot: 1, QueueID: 0, Interface: "ge-0-0-3", Ifindex: 7, UnstampedFabricIngressDrops: fab1Drops},
			},
		}
		m.recordHelperStatusLocked(&status)
		m.mu.Unlock()
	}
	recordDrops(0, 0)
	recordDrops(0, 5)
	if alarms := mon.Alarms(); len(alarms) != 2 {
		t.Fatalf("Alarms() before flap = %v, want 2 (tap + unstamped)", alarms)
	}

	// Step 3: fab1 flaps (PeerMAC="" while fab0 stays healthy) and SyncFabricState runs.
	fab1Flapped := fab1
	fab1Flapped.PeerMAC = ""
	fab1Flapped.Up = false
	fabrics = []FabricSnapshot{fab0, fab1Flapped}
	m.SyncFabricState()

	// Rust helper must still receive PeerMAC="" for fab1 (fail-closed forwarding degrade).
	if len(lastReq.Fabrics) != 2 || lastReq.Fabrics[1].Name != "fab1" || lastReq.Fabrics[1].PeerMAC != "" {
		t.Fatalf("update_fabrics sent %+v, want fab1 PeerMAC=\"\"", lastReq.Fabrics)
	}

	// fab1 sampler must NOT have been canceled or restarted.
	mu.Lock()
	fab1Ctx := ctxs["fab1"]
	if started["fab1"] != 1 || canceled["fab1"] != 0 || fab1Ctx.Err() != nil {
		t.Fatalf("fab1 sampler disrupted by flap: started=%d canceled=%d ctxErr=%v, want 1, 0, nil",
			started["fab1"], canceled["fab1"], fab1Ctx.Err())
	}
	mu.Unlock()

	// Unstamped-ingress drop feed must remain active for fab1 during the flap.
	recordDrops(0, 9)

	// Alarms must retain fab1's tap alarm, updated unstamped alarm (9 frames),
	// AND emit an unresolved status line for fab1.
	alarms := mon.Alarms()
	if len(alarms) != 3 {
		t.Fatalf("Alarms() during fab1 flap = %v, want 3 (unresolved status + tap + unstamped)", alarms)
	}
	var sawUnresolved, sawTap, sawUnstamped bool
	for _, line := range alarms {
		switch {
		case strings.Contains(line, "fab1 (ge-0-0-3)") && strings.Contains(line, "peer fabric MAC is unresolved"):
			sawUnresolved = true
		case strings.Contains(line, "fab1 (ge-0-0-3)") && strings.Contains(line, "18:e8:29:2c:13:7a"):
			sawTap = true
		case strings.Contains(line, "fab1 (ge-0-0-3)") && strings.Contains(line, "9 frame(s)") && strings.Contains(line, "unstamped fabric ingress"):
			sawUnstamped = true
		}
	}
	if !sawUnresolved || !sawTap || !sawUnstamped {
		t.Fatalf("Alarms() during flap missing expected lines (unresolved=%v tap=%v unstamped=%v): %v",
			sawUnresolved, sawTap, sawUnstamped, alarms)
	}

	// Step 4: fab1 recovers with the SAME PeerMAC -> unresolved warning clears,
	// alarm hold survives, no sampler restart.
	fabrics = []FabricSnapshot{fab0, fab1}
	m.SyncFabricState()
	mu.Lock()
	if started["fab1"] != 1 || canceled["fab1"] != 0 {
		t.Fatalf("fab1 sampler restarted on same-MAC recovery: started=%d canceled=%d",
			started["fab1"], canceled["fab1"])
	}
	mu.Unlock()
	alarms = mon.Alarms()
	if len(alarms) != 2 {
		t.Fatalf("Alarms() after same-MAC recovery = %v, want 2 held alarms", alarms)
	}
	for _, line := range alarms {
		if strings.Contains(line, "unresolved") {
			t.Fatalf("unresolved status line persisted after recovery: %q", line)
		}
	}

	// Step 5: Genuine peer MAC change on fab1 retires old alarms and arms new identity
	// seeded from cached status (9 historical drops must not false-alarm).
	fab1NewPeer := fab1
	fab1NewPeer.PeerMAC = "10:66:6a:00:00:99"
	fabrics = []FabricSnapshot{fab0, fab1NewPeer}
	m.SyncFabricState()
	waitReady(1)
	if fab1Ctx.Err() == nil {
		t.Fatal("old fab1 sampler context was not canceled on genuine peer MAC change")
	}
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after genuine peer MAC change = %v, want empty", alarms)
	}

	// Step 6: Removing fab1 stops only fab1 and leaves fab0 armed.
	fabrics = []FabricSnapshot{fab0}
	m.SyncFabricState()
	watched := mon.Watched()
	if len(watched) != 1 || watched[0].Name != "fab0" {
		t.Fatalf("Watched() after removing fab1 = %+v, want only fab0", watched)
	}
}
