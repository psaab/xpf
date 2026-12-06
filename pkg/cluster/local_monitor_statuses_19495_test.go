package cluster

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

type syncNlHandle19495 struct {
	mu    sync.RWMutex
	links map[string]*mockLink
}

func newSyncNlHandle19495() *syncNlHandle19495 {
	return &syncNlHandle19495{links: make(map[string]*mockLink)}
}

func (h *syncNlHandle19495) LinkByName(name string) (netlink.Link, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if link, ok := h.links[name]; ok {
		return link, nil
	}
	return nil, net.UnknownNetworkError("not found: " + name)
}

func (h *syncNlHandle19495) setLink(name string, up bool) {
	var state netlink.LinkOperState = netlink.OperDown
	if up {
		state = netlink.OperUp
	}
	h.mu.Lock()
	h.links[name] = &mockLink{
		attrs: netlink.LinkAttrs{Name: name, OperState: state},
	}
	h.mu.Unlock()
}

func (h *syncNlHandle19495) deleteLink(name string) {
	h.mu.Lock()
	delete(h.links, name)
	h.mu.Unlock()
}

func TestManagerLocalMonitorStatuses_NilAndNoMonitor19495(t *testing.T) {
	var nilMgr *Manager
	if got := nilMgr.LocalMonitorStatuses(); got != nil {
		t.Fatalf("nil Manager.LocalMonitorStatuses() = %+v, want nil", got)
	}
	// SetMonitorForTesting must also be nil-safe.
	nilMgr.SetMonitorForTesting(nil, nil)

	m := NewManager(0, 1)
	if got := m.LocalMonitorStatuses(); got != nil {
		t.Fatalf("Manager without monitor LocalMonitorStatuses() = %+v, want nil", got)
	}

	mon := NewMonitor(m, nil)
	t.Cleanup(mon.Stop)
	m.mu.Lock()
	m.monitor = mon
	m.mu.Unlock()
	if got := m.LocalMonitorStatuses(); got != nil {
		t.Fatalf("Manager with unpolled monitor LocalMonitorStatuses() = %+v, want nil", got)
	}
}

func TestManagerLocalMonitorStatuses_LiveTransitionsClampAndUpdateGroups19495(t *testing.T) {
	rg := &config.RedundancyGroup{
		ID:             1,
		NodePriorities: map[int]int{0: 200, 1: 100},
		InterfaceMonitors: []*config.InterfaceMonitor{
			{Interface: "ge-0/0/0", Weight: 255},
			{Interface: "ge-0/0/1", Weight: -100},
			{Interface: "ge-0/0/2", Weight: 100000},
			{Interface: "ge-7/0/0", Weight: 200}, // peer node 1 slot -> omitted locally
		},
	}
	cfg := makeConfig(rg)

	m := NewManager(0, 1)
	mon := NewMonitor(m, cfg.RedundancyGroups)
	nlh := newSyncNlHandle19495()
	nlh.setLink("ge-0-0-0", true)
	nlh.setLink("ge-0-0-1", true)
	nlh.setLink("ge-0-0-2", true)
	mon.nlHandle = nlh
	setNoDampening(mon)
	t.Cleanup(mon.Stop)
	m.mu.Lock()
	m.monitor = mon
	m.mu.Unlock()

	m.UpdateConfig(cfg)
	drainEvents(m, 8)

	byIface := func(sts []InterfaceMonitorInfo) map[string]InterfaceMonitorInfo {
		out := make(map[string]InterfaceMonitorInfo, len(sts))
		for _, st := range sts {
			out[st.Interface] = st
		}
		return out
	}

	// Initial poll: all 3 local monitors present in config order and Up;
	// clamped metadata preserved; peer-slot omitted.
	got := m.LocalMonitorStatuses()
	if len(got) != 3 {
		t.Fatalf("LocalMonitorStatuses() len = %d, want 3 (%+v)", len(got), got)
	}
	if got[0].Interface != "ge-0/0/0" || got[1].Interface != "ge-0/0/1" || got[2].Interface != "ge-0/0/2" {
		t.Fatalf("LocalMonitorStatuses() order = %+v, want [ge-0/0/0 ge-0/0/1 ge-0/0/2]", got)
	}
	idx := byIface(got)
	if _, peerPresent := idx["ge-7/0/0"]; peerPresent {
		t.Fatalf("peer-slot interface ge-7/0/0 must not appear in LocalMonitorStatuses: %+v", got)
	}
	if !idx["ge-0/0/0"].Up || idx["ge-0/0/0"].Weight != 255 || idx["ge-0/0/0"].Clamped {
		t.Fatalf("ge-0/0/0 = %+v, want Up=true Weight=255 Clamped=false", idx["ge-0/0/0"])
	}
	if !idx["ge-0/0/1"].Up || idx["ge-0/0/1"].Weight != 0 || idx["ge-0/0/1"].ConfiguredWeight != -100 || !idx["ge-0/0/1"].Clamped {
		t.Fatalf("ge-0/0/1 = %+v, want Up=true Weight=0 ConfiguredWeight=-100 Clamped=true", idx["ge-0/0/1"])
	}
	if !idx["ge-0/0/2"].Up || idx["ge-0/0/2"].Weight != 255 || idx["ge-0/0/2"].ConfiguredWeight != 100000 || !idx["ge-0/0/2"].Clamped {
		t.Fatalf("ge-0/0/2 = %+v, want Up=true Weight=255 ConfiguredWeight=100000 Clamped=true", idx["ge-0/0/2"])
	}

	// Returned slice must be a defensive copy (verify on the exact mutated element).
	mutatedIface := got[0].Interface
	got[0].Up = false
	if fresh := byIface(m.LocalMonitorStatuses()); !fresh[mutatedIface].Up {
		t.Fatalf("mutating returned slice corrupted monitor internal localStatuses for %s", mutatedIface)
	}

	// Post-apply link drop (no config re-apply): ge-0/0/0 OperDown, ge-0/0/1 deleted.
	nlh.setLink("ge-0-0-0", false)
	nlh.deleteLink("ge-0-0-1")
	mon.PollNow()
	drainEvents(m, 8)

	idx = byIface(m.LocalMonitorStatuses())
	if idx["ge-0/0/0"].Up {
		t.Fatalf("ge-0/0/0 after link drop Up = true, want false")
	}
	if idx["ge-0/0/1"].Up || idx["ge-0/0/1"].ConfiguredWeight != -100 || !idx["ge-0/0/1"].Clamped {
		t.Fatalf("ge-0/0/1 after link deletion = %+v, want Up=false ConfiguredWeight=-100 Clamped=true", idx["ge-0/0/1"])
	}
	if !idx["ge-0/0/2"].Up {
		t.Fatalf("ge-0/0/2 should remain Up=true")
	}

	// Recovery without config re-apply.
	nlh.setLink("ge-0-0-0", true)
	mon.PollNow()
	drainEvents(m, 8)
	if !byIface(m.LocalMonitorStatuses())["ge-0/0/0"].Up {
		t.Fatalf("ge-0/0/0 after recovery Up = false, want true")
	}

	// UpdateGroups must BOTH prune removed monitors AND refresh weight/clamp
	// metadata on kept monitors even while the monitor is stopped (PollNow no-op).
	mon.Stop()
	updatedRG := &config.RedundancyGroup{
		ID:             1,
		NodePriorities: map[int]int{0: 200, 1: 100},
		InterfaceMonitors: []*config.InterfaceMonitor{
			{Interface: "ge-0/0/0", Weight: -50}, // changed from 255 to clamped -50
			{Interface: "ge-0/0/1", Weight: 120}, // changed from clamped -100 to in-range 120
		},
	}
	mon.UpdateGroups([]*config.RedundancyGroup{updatedRG})
	pruned := m.LocalMonitorStatuses()
	if len(pruned) != 2 {
		t.Fatalf("LocalMonitorStatuses() after UpdateGroups = %+v, want 2 kept entries", pruned)
	}
	idx = byIface(pruned)
	if _, ok := idx["ge-0/0/2"]; ok {
		t.Fatalf("removed monitor ge-0/0/2 was not pruned by UpdateGroups: %+v", pruned)
	}
	if idx["ge-0/0/0"].Weight != 0 || idx["ge-0/0/0"].ConfiguredWeight != -50 || !idx["ge-0/0/0"].Clamped {
		t.Fatalf("ge-0/0/0 after UpdateGroups weight edit = %+v, want Weight=0 ConfiguredWeight=-50 Clamped=true", idx["ge-0/0/0"])
	}
	if idx["ge-0/0/1"].Weight != 120 || idx["ge-0/0/1"].ConfiguredWeight != 120 || idx["ge-0/0/1"].Clamped {
		t.Fatalf("ge-0/0/1 after UpdateGroups weight edit = %+v, want Weight=120 ConfiguredWeight=120 Clamped=false", idx["ge-0/0/1"])
	}
}

// TestMonitorUpdateGroups_StalePollCycleDoesNotClobberLocalStatuses19495 pins
// the groupsGen guard in pollCycleMode: an in-flight pollCycle that started
// against an older group snapshot must NOT overwrite UpdateGroups's pruned and
// re-weighted localStatuses when it finishes.
func TestMonitorUpdateGroups_StalePollCycleDoesNotClobberLocalStatuses19495(t *testing.T) {
	rgFull := &config.RedundancyGroup{
		ID:             1,
		NodePriorities: map[int]int{0: 200, 1: 100},
		InterfaceMonitors: []*config.InterfaceMonitor{
			{Interface: "ge-0/0/0", Weight: 255},
			{Interface: "ge-0/0/1", Weight: 100},
		},
		IPMonitoring: &config.IPMonitoring{
			Targets: []*config.IPMonitorTarget{{Address: "10.0.0.1", Weight: 50}},
		},
	}
	rgReduced := &config.RedundancyGroup{
		ID:             1,
		NodePriorities: map[int]int{0: 200, 1: 100},
		InterfaceMonitors: []*config.InterfaceMonitor{
			{Interface: "ge-0/0/0", Weight: 77},
		},
	}

	m := NewManager(0, 1)
	mon := NewMonitor(m, []*config.RedundancyGroup{rgFull})
	nlh := newSyncNlHandle19495()
	nlh.setLink("ge-0-0-0", true)
	nlh.setLink("ge-0-0-1", true)
	mon.nlHandle = nlh
	setNoDampening(mon)
	t.Cleanup(mon.Stop)
	m.mu.Lock()
	m.monitor = mon
	m.mu.Unlock()

	// Seed initial localStatuses with both ge-0/0/0 (255) and ge-0/0/1 (100).
	mon.PollNow()
	if got := m.LocalMonitorStatuses(); len(got) != 2 {
		t.Fatalf("precondition: want 2 statuses, got %+v", got)
	}

	// Start a full pollCycle that parks inside probeFn (after snapshotting
	// groups and groupsGen, before committing statuses at the end of Phase 3).
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseProbe := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseProbe()

	mon.probeFn = func(_ context.Context, _ *config.IPMonitorTarget, _ string, _ string) (bool, bool) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return true, true
	}

	pollDone := make(chan struct{})
	go func() {
		mon.pollCycle(context.Background())
		close(pollDone)
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight pollCycle never reached probeFn")
	}

	// While the stale pollCycle is parked, UpdateGroups removes ge-0/0/1 and
	// edits ge-0/0/0 weight to 77 (incrementing groupsGen).
	mon.UpdateGroups([]*config.RedundancyGroup{rgReduced})

	// Release the stale pollCycle and wait for it to finish.
	releaseProbe()
	select {
	case <-pollDone:
	case <-time.After(5 * time.Second):
		t.Fatal("stale pollCycle did not finish after release")
	}

	// The stale pollCycle must NOT have resurrected ge-0/0/1 or restored weight 255.
	got := m.LocalMonitorStatuses()
	if len(got) != 1 || got[0].Interface != "ge-0/0/0" || got[0].Weight != 77 {
		t.Fatalf("stale pollCycle clobbered UpdateGroups localStatuses: got %+v, want single ge-0/0/0 weight=77", got)
	}
}

// TestManagerLocalMonitorStatuses_LockOrderAndConcurrentRace19495 proves:
//  1. Real m.mu -> mon.mu lock-order safety: while mon.mu is held (so
//     LocalMonitorStatuses is blocked inside mon.LocalInterfaceStatuses),
//     m.mu is NOT held — a concurrent m.mu.Lock() acquires immediately.
//  2. No data races under concurrent readers, pollers, and UpdateConfig.
func TestManagerLocalMonitorStatuses_LockOrderAndConcurrentRace19495(t *testing.T) {
	rgFull := &config.RedundancyGroup{
		ID:             1,
		NodePriorities: map[int]int{0: 200, 1: 100},
		InterfaceMonitors: []*config.InterfaceMonitor{
			{Interface: "ge-0/0/0", Weight: 100},
			{Interface: "ge-0/0/1", Weight: 100},
		},
	}
	rgReduced := &config.RedundancyGroup{
		ID:             1,
		NodePriorities: map[int]int{0: 200, 1: 100},
		InterfaceMonitors: []*config.InterfaceMonitor{
			{Interface: "ge-0/0/0", Weight: 100},
		},
	}
	cfgFull := makeConfig(rgFull)
	cfgReduced := makeConfig(rgReduced)

	m := NewManager(0, 1)
	mon := NewMonitor(m, cfgFull.RedundancyGroups)
	nlh := newSyncNlHandle19495()
	nlh.setLink("ge-0-0-0", true)
	nlh.setLink("ge-0-0-1", true)
	mon.nlHandle = nlh
	setNoDampening(mon)
	t.Cleanup(mon.Stop)
	m.mu.Lock()
	m.monitor = mon
	m.mu.Unlock()
	m.UpdateConfig(cfgFull)

	// 1. Real lock-order proof: hold mon.mu directly so LocalMonitorStatuses()
	//    must park on mon.mu inside mon.LocalInterfaceStatuses(). While it is
	//    parked there, m.mu MUST be free (acquirable exclusively immediately).
	//    If LocalMonitorStatuses() nested mon.mu under m.mu.RLock(), this
	//    m.mu.Lock() would deadlock until timeout.
	mon.mu.Lock()
	monLocked := true
	defer func() {
		if monLocked {
			mon.mu.Unlock()
		}
	}()

	readStarted := make(chan struct{})
	readDone := make(chan []InterfaceMonitorInfo, 1)
	go func() {
		close(readStarted)
		readDone <- m.LocalMonitorStatuses()
	}()
	<-readStarted
	// Give the reader a brief moment to enter mon.LocalInterfaceStatuses() and
	// block on mon.mu (also verify it hasn't returned while mon.mu is held).
	select {
	case sts := <-readDone:
		t.Fatalf("LocalMonitorStatuses() returned %+v while mon.mu was held", sts)
	case <-time.After(25 * time.Millisecond):
	}

	mgrLockAcquired := make(chan struct{})
	go func() {
		m.mu.Lock()
		m.mu.Unlock()
		close(mgrLockAcquired)
	}()
	select {
	case <-mgrLockAcquired:
	case <-time.After(2 * time.Second):
		t.Fatal("m.mu.Lock() blocked while LocalMonitorStatuses() was parked on mon.mu — lock-order violation (mon.mu nested under m.mu)")
	}

	mon.mu.Unlock()
	monLocked = false
	select {
	case sts := <-readDone:
		if len(sts) != 2 {
			t.Fatalf("LocalMonitorStatuses() after unlock len = %d, want 2", len(sts))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LocalMonitorStatuses() did not unblock after mon.mu.Unlock()")
	}

	// 2. Concurrent -race hammer: readers, pollers, and UpdateConfig writers.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(3)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = m.LocalMonitorStatuses()
			}
		}
	}()
	go func() {
		defer wg.Done()
		up := false
		for i := 0; i < 60; i++ {
			up = !up
			nlh.setLink("ge-0-0-0", up)
			mon.PollNow()
		}
		close(stop)
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				m.UpdateConfig(cfgReduced)
				m.UpdateConfig(cfgFull)
			}
		}
	}()
	wg.Wait()
	drainEvents(m, 128)
}
