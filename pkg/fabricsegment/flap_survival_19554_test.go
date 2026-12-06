package fabricsegment

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func testDualLinks19554(t *testing.T) (fab0, fab1 Link) {
	t.Helper()
	fab0 = Link{
		Name:          "fab0",
		Parent:        "ge-0-0-0",
		ParentIfindex: 4,
		LocalMAC:      mac(t, "10:66:6a:00:00:01"),
		PeerMAC:       mac(t, "10:66:6a:00:00:02"),
	}
	fab1 = Link{
		Name:          "fab1",
		Parent:        "ge-0-0-3",
		ParentIfindex: 7,
		LocalMAC:      mac(t, "10:66:6a:00:00:03"),
		PeerMAC:       mac(t, "10:66:6a:00:00:04"),
	}
	return fab0, fab1
}

// TestMonitorDualFabricFlapPreservesAlarmHoldAndUnstampedFeed19554 (#19554):
// when fab1 is armed with raised tap and unstamped-ingress alarms and then
// resamples with PeerMAC == nil (for example during a link flap while fab0's
// refresh calls SyncFabricState), Monitor.Update must preserve fab1's sampler,
// tracker, AlarmHold evidence, and unstamped-ingress baseline, emit an
// unresolved status line instead of hiding fab1, and restore clean status on
// recovery with the same peer MAC without restarting the tracker.
func TestMonitorDualFabricFlapPreservesAlarmHoldAndUnstampedFeed19554(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(10_000_000, 0)
	started := map[string]int{}
	canceled := map[string]int{}
	ctxs := map[string]context.Context{}
	var edges []string

	mon := NewMonitor(func(ctx context.Context, link Link, _ *Tracker) error {
		mu.Lock()
		started[link.Name]++
		ctxs[link.Name] = ctx
		mu.Unlock()
		<-ctx.Done()
		mu.Lock()
		canceled[link.Name]++
		mu.Unlock()
		return nil
	})
	mon.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	mon.transition = func(l Link, raised bool, detail string) {
		mu.Lock()
		defer mu.Unlock()
		if raised {
			edges = append(edges, "raise "+l.Name)
			return
		}
		edges = append(edges, "clear "+l.Name+": "+detail)
	}
	defer mon.Stop()

	setNow := func(ts time.Time) {
		mu.Lock()
		now = ts
		mu.Unlock()
	}

	fab0, fab1 := testDualLinks19554(t)
	mon.Update([]Link{fab0, fab1})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return started["fab0"] == 1 && started["fab1"] == 1
	})
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("clean armed dual-fabric Alarms() = %v, want empty", alarms)
	}

	// Raise both tap and unstamped-ingress alarms on fab1.
	fab1Tracker := mon.trackerFor(fab1)
	if fab1Tracker == nil {
		t.Fatal("fab1 tracker was not registered")
	}
	foreign := mac(t, "18:e8:29:2c:13:7a")
	fab1Tracker.Observe(foreign, now)
	mon.ObserveUnstampedIngressDrops(map[string]uint64{fab0.Parent: 0, fab1.Parent: 0})
	mon.ObserveUnstampedIngressDrops(map[string]uint64{fab0.Parent: 0, fab1.Parent: 5})

	alarms := mon.Alarms()
	if len(alarms) != 2 {
		t.Fatalf("Alarms() before flap = %v, want 2 (tap + unstamped)", alarms)
	}

	// Simulate fab1 flap: neighbors flushed -> PeerMAC == nil while fab0 stays armed.
	flappedFab1 := fab1
	flappedFab1.PeerMAC = nil
	tFlap := now.Add(30 * time.Second)
	setNow(tFlap)
	mon.Update([]Link{fab0, flappedFab1})

	// Repeat resample 10s later to prove unresolvedSince does not reset.
	tFlapPlus10 := tFlap.Add(10 * time.Second)
	setNow(tFlapPlus10)
	mon.Update([]Link{fab0, flappedFab1})

	// fab1's sampler and tracker must survive intact with zero clear edges.
	if mon.trackerFor(fab1) != fab1Tracker {
		t.Fatal("fab1 tracker was retired or replaced during transient PeerMAC==nil flap")
	}
	mu.Lock()
	if started["fab1"] != 1 || canceled["fab1"] != 0 || ctxs["fab1"].Err() != nil {
		t.Fatalf("fab1 sampler lifecycle during flap: started=%d canceled=%d ctxErr=%v, want 1, 0, nil",
			started["fab1"], canceled["fab1"], ctxs["fab1"].Err())
	}
	if len(edges) != 2 {
		t.Fatalf("transition edges during flap = %v, want only the 2 initial raises (no premature clear)", edges)
	}
	mu.Unlock()

	// ObserveUnstampedIngressDrops must continue feeding fab1 during the flap.
	mon.ObserveUnstampedIngressDrops(map[string]uint64{fab0.Parent: 0, fab1.Parent: 8})

	alarms = mon.Alarms()
	if len(alarms) != 3 {
		t.Fatalf("Alarms() during flap = %v, want 3 (unresolved status + tap + unstamped)", alarms)
	}
	var sawUnresolved, sawTap, sawUnstamped bool
	for _, line := range alarms {
		switch {
		case strings.Contains(line, "fab1 (ge-0-0-3)") && strings.Contains(line, "peer fabric MAC is unresolved") && strings.Contains(line, "10s"):
			sawUnresolved = true
		case strings.Contains(line, "fab1 (ge-0-0-3)") && strings.Contains(line, "18:e8:29:2c:13:7a"):
			sawTap = true
		case strings.Contains(line, "fab1 (ge-0-0-3)") && strings.Contains(line, "8 frame(s)") && strings.Contains(line, "unstamped fabric ingress"):
			sawUnstamped = true
		}
	}
	if !sawUnresolved || !sawTap || !sawUnstamped {
		t.Fatalf("Alarms() during flap missing expected lines (unresolved=%v tap=%v unstamped=%v): %v",
			sawUnresolved, sawTap, sawUnstamped, alarms)
	}

	// Recovery with the SAME peer MAC inside AlarmHold: unresolved warning clears,
	// existing tracker and both held alarms survive without sampler restart.
	tRecover := tFlap.Add(2 * time.Minute)
	setNow(tRecover)
	mon.Update([]Link{fab0, fab1})

	if mon.trackerFor(fab1) != fab1Tracker {
		t.Fatal("fab1 tracker was replaced on recovery with the same PeerMAC")
	}
	mu.Lock()
	if started["fab1"] != 1 || canceled["fab1"] != 0 {
		t.Fatalf("fab1 sampler restarted on same-MAC recovery: started=%d canceled=%d",
			started["fab1"], canceled["fab1"])
	}
	mu.Unlock()
	alarms = mon.Alarms()
	if len(alarms) != 2 {
		t.Fatalf("Alarms() after same-MAC recovery = %v, want 2 held alarms (unresolved line cleared)", alarms)
	}
	for _, line := range alarms {
		if strings.Contains(line, "unresolved") {
			t.Fatalf("unresolved status line persisted after recovery: %q", line)
		}
	}

	// Past AlarmHold, Tick expires both alarms naturally with paired clears.
	tExpire := tFlapPlus10.Add(AlarmHold + time.Second)
	setNow(tExpire)
	fab1Tracker.Tick(tExpire)
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after AlarmHold expiry = %v, want empty", alarms)
	}
	mu.Lock()
	if len(edges) != 4 {
		t.Fatalf("edges after natural expiry = %v, want 4 (2 raises + 2 clears)", edges)
	}
	mu.Unlock()
}

// TestMonitorFlapThenPeerMACChangeRetiresAndRearms19554 (#19554): when a link
// recovers after a flap with a DIFFERENT resolved PeerMAC (or changes directly
// to a different PeerMAC), Monitor.Update must retire the old tracker, cancel
// the old sampler, and arm a fresh tracker for the new peer identity.
func TestMonitorFlapThenPeerMACChangeRetiresAndRearms19554(t *testing.T) {
	var mu sync.Mutex
	started := map[string]int{}
	canceled := map[string]int{}
	ctxs := map[string]context.Context{}
	var edges []string

	mon := NewMonitor(func(ctx context.Context, link Link, _ *Tracker) error {
		mu.Lock()
		started[link.Name]++
		ctxs[link.Name] = ctx
		mu.Unlock()
		<-ctx.Done()
		mu.Lock()
		canceled[link.Name]++
		mu.Unlock()
		return nil
	})
	mon.transition = func(l Link, raised bool, detail string) {
		mu.Lock()
		defer mu.Unlock()
		if raised {
			edges = append(edges, "raise "+l.Name)
			return
		}
		edges = append(edges, "clear "+l.Name+": "+detail)
	}
	defer mon.Stop()

	fab0, fab1 := testDualLinks19554(t)
	mon.Update([]Link{fab0, fab1})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return started["fab0"] == 1 && started["fab1"] == 1
	})

	oldTracker := mon.trackerFor(fab1)
	oldTracker.Observe(mac(t, "18:e8:29:2c:13:7a"), time.Now())
	mu.Lock()
	oldCtx := ctxs["fab1"]
	mu.Unlock()

	// Transient flap preserves fab1.
	flapped := fab1
	flapped.PeerMAC = nil
	mon.Update([]Link{fab0, flapped})
	if mon.trackerFor(fab1) != oldTracker || oldCtx.Err() != nil {
		t.Fatal("precondition: flap must preserve oldTracker and sampler ctx")
	}

	// Recovery with a DIFFERENT peer MAC must retire oldTracker and arm new identity.
	rekeyed := fab1
	rekeyed.PeerMAC = mac(t, "10:66:6a:00:00:99")
	mon.Update([]Link{fab0, rekeyed})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return started["fab1"] == 2 && canceled["fab1"] == 1
	})
	if oldCtx.Err() == nil {
		t.Fatal("old sampler ctx was not canceled after peer MAC change")
	}
	if mon.trackerFor(fab1) != nil {
		t.Fatal("old fab1 identity remained registered after peer MAC change")
	}
	newTracker := mon.trackerFor(rekeyed)
	if newTracker == nil || newTracker == oldTracker {
		t.Fatal("new fab1 identity was not armed with a fresh tracker")
	}
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after genuine peer MAC change = %v, want empty", alarms)
	}
	mu.Lock()
	if len(edges) != 2 || edges[0] != "raise fab1" || !strings.HasPrefix(edges[1], "clear fab1: ") {
		t.Fatalf("edges after peer MAC change = %v, want [raise fab1, clear fab1: ...]", edges)
	}
	mu.Unlock()
}

// TestMonitorIdentityChangeWhileUnresolvedRetiresOldTracker19554 (#19554):
// an unresolved resample whose parent name, non-zero ifindex, or valid local
// MAC genuinely changed must retire the old tracker (not carry it over to a
// different device) and surface the new link as unarmed until resolved.
func TestMonitorIdentityChangeWhileUnresolvedRetiresOldTracker19554(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, l Link) Link
	}{
		{
			name: "parent_name_changed",
			mutate: func(_ *testing.T, l Link) Link {
				l.Parent = "ge-0-0-4"
				l.PeerMAC = nil
				return l
			},
		},
		{
			name: "parent_ifindex_changed",
			mutate: func(_ *testing.T, l Link) Link {
				l.ParentIfindex = 99
				l.PeerMAC = nil
				return l
			},
		},
		{
			name: "local_mac_changed",
			mutate: func(t *testing.T, l Link) Link {
				l.LocalMAC = mac(t, "10:66:6a:00:00:ee")
				l.PeerMAC = nil
				return l
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var edges []string
			mon := NewMonitor(func(ctx context.Context, _ Link, _ *Tracker) error {
				<-ctx.Done()
				return nil
			})
			mon.transition = func(l Link, raised bool, detail string) {
				mu.Lock()
				defer mu.Unlock()
				if raised {
					edges = append(edges, "raise "+l.Name)
					return
				}
				edges = append(edges, "clear "+l.Name)
			}
			defer mon.Stop()

			fab0, fab1 := testDualLinks19554(t)
			mon.Update([]Link{fab0, fab1})
			mon.trackerFor(fab1).Observe(mac(t, "18:e8:29:2c:13:7a"), time.Now())

			changed := tc.mutate(t, fab1)
			mon.Update([]Link{fab0, changed})

			if mon.trackerFor(fab1) != nil {
				t.Fatalf("%s: old tracker survived a genuine identity change", tc.name)
			}
			mu.Lock()
			gotEdges := append([]string(nil), edges...)
			mu.Unlock()
			if len(gotEdges) != 2 || gotEdges[0] != "raise fab1" || gotEdges[1] != "clear fab1" {
				t.Fatalf("%s: edges = %v, want [raise fab1, clear fab1]", tc.name, gotEdges)
			}
			alarms := mon.Alarms()
			if len(alarms) != 1 || !strings.Contains(alarms[0], "watcher is not running") || !strings.Contains(alarms[0], changed.Parent) {
				t.Fatalf("%s: Alarms() = %v, want single watcher-not-running line for %s", tc.name, alarms, changed.Parent)
			}
		})
	}
}

// TestMonitorUnconfigureRetiresFlappedLink19554 (#19554): removing a fabric
// link from the configured set cancels its sampler and retires its tracker
// cleanly even while it is in the unresolved-peer state.
func TestMonitorUnconfigureRetiresFlappedLink19554(t *testing.T) {
	var mu sync.Mutex
	canceled := map[string]int{}
	var edges []string
	mon := NewMonitor(func(ctx context.Context, link Link, _ *Tracker) error {
		<-ctx.Done()
		mu.Lock()
		canceled[link.Name]++
		mu.Unlock()
		return nil
	})
	mon.transition = func(l Link, raised bool, _ string) {
		mu.Lock()
		defer mu.Unlock()
		if raised {
			edges = append(edges, "raise "+l.Name)
		} else {
			edges = append(edges, "clear "+l.Name)
		}
	}
	defer mon.Stop()

	fab0, fab1 := testDualLinks19554(t)
	mon.Update([]Link{fab0, fab1})
	mon.trackerFor(fab1).Observe(mac(t, "18:e8:29:2c:13:7a"), time.Now())

	// Flap fab1 first.
	flapped := fab1
	flapped.PeerMAC = nil
	mon.Update([]Link{fab0, flapped})
	if mon.trackerFor(fab1) == nil {
		t.Fatal("precondition: flap must preserve fab1")
	}

	// Now unconfigure fab1 completely (absent from links).
	mon.Update([]Link{fab0})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return canceled["fab1"] == 1
	})
	if mon.trackerFor(fab1) != nil {
		t.Fatal("unconfigured fab1 still has a tracker")
	}
	if watched := mon.Watched(); len(watched) != 1 || watched[0].Name != "fab0" {
		t.Fatalf("Watched() after unconfiguring fab1 = %+v, want only fab0", watched)
	}
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after unconfiguring fab1 = %v, want empty", alarms)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(edges) != 2 || edges[0] != "raise fab1" || edges[1] != "clear fab1" {
		t.Fatalf("edges = %v, want [raise fab1, clear fab1]", edges)
	}
}

// TestMonitorNeverArmedConfiguredLinkReportsUnwatched19554 (#19554): a fabric
// link that is configured with an unresolved peer MAC (or absent parent) from
// the start is not armed or sampled, emits a watcher-not-running status line
// so it never reads as clean, and clears that warning once resolved or removed.
func TestMonitorNeverArmedConfiguredLinkReportsUnwatched19554(t *testing.T) {
	var mu sync.Mutex
	started := map[string]int{}
	mon := NewMonitor(func(ctx context.Context, link Link, _ *Tracker) error {
		mu.Lock()
		started[link.Name]++
		mu.Unlock()
		<-ctx.Done()
		return nil
	})
	defer mon.Stop()

	fab0, fab1 := testDualLinks19554(t)
	unarmedPeer := fab1
	unarmedPeer.PeerMAC = nil
	unarmedZero := fab1
	unarmedZero.Name = "fab2"
	unarmedZero.Parent = "ge-0-0-4"
	unarmedZero.PeerMAC = make(net.HardwareAddr, 6)
	unarmedParent := Link{Name: "fab3", Parent: "ge-0-0-5", ParentIfindex: 0}

	mon.Update([]Link{fab0, unarmedPeer, unarmedZero, unarmedParent})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return started["fab0"] == 1
	})
	mu.Lock()
	for _, name := range []string{"fab1", "fab2", "fab3"} {
		if started[name] != 0 {
			t.Errorf("%s must not start a sampler before armable", name)
		}
	}
	mu.Unlock()
	if watched := mon.Watched(); len(watched) != 1 || watched[0].Name != "fab0" {
		t.Fatalf("Watched() = %+v, want only fab0", watched)
	}
	alarms := mon.Alarms()
	if len(alarms) != 3 {
		t.Fatalf("Alarms() for 3 never-armed links = %v, want 3 lines", alarms)
	}
	if !strings.Contains(alarms[0], "fab1 (ge-0-0-3)") || !strings.Contains(alarms[0], "watcher is not running") || !strings.Contains(alarms[0], "peer fabric MAC is unresolved") {
		t.Errorf("alarms[0] = %q, want fab1 watcher-not-running peer unresolved", alarms[0])
	}
	if !strings.Contains(alarms[1], "fab2 (ge-0-0-4)") || !strings.Contains(alarms[1], "watcher is not running") {
		t.Errorf("alarms[1] = %q, want fab2 watcher-not-running", alarms[1])
	}
	if !strings.Contains(alarms[2], "fab3 (ge-0-0-5)") || !strings.Contains(alarms[2], "watcher is not running") || !strings.Contains(alarms[2], "fabric parent interface is unavailable") {
		t.Errorf("alarms[2] = %q, want fab3 watcher-not-running parent unavailable", alarms[2])
	}

	// Resolving fab1 and removing fab2/fab3 clears all warnings.
	mon.Update([]Link{fab0, fab1})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return started["fab1"] == 1
	})
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after fab1 resolved and fab2/fab3 removed = %v, want empty", alarms)
	}
}
