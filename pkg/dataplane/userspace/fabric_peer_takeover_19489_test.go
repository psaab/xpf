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

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fabricsegment"
)

// TestFabricNeighReachableStates19489 (#19489):
// pins the single-source reachability predicate beside FabricNeighUsable:
// only 6-byte MACs in NUD_REACHABLE or NUD_PERMANENT prove active reachability;
// NUD_STALE/DELAY/PROBE/FAILED/INCOMPLETE/NOARP/NONE and short MACs return false.
func TestFabricNeighReachableStates19489(t *testing.T) {
	mac := mustMAC7443(t, peerMAC_15918)
	ip := net.ParseIP(peerV4_15918)
	cases := []struct {
		name  string
		neigh netlink.Neigh
		want  bool
	}{
		{"NUD_REACHABLE", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_REACHABLE}, true},
		{"NUD_PERMANENT", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_PERMANENT}, true},
		{"NUD_STALE", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_STALE}, false},
		{"NUD_DELAY", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_DELAY}, false},
		{"NUD_PROBE", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_PROBE}, false},
		{"NUD_FAILED", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_FAILED}, false},
		{"NUD_INCOMPLETE", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_INCOMPLETE}, false},
		{"NUD_NOARP", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_NOARP}, false},
		{"NUD_NONE", netlink.Neigh{IP: ip, HardwareAddr: mac, State: netlink.NUD_NONE}, false},
		{"short MAC", netlink.Neigh{IP: ip, HardwareAddr: net.HardwareAddr{1, 2, 3}, State: netlink.NUD_REACHABLE}, false},
	}
	for _, tc := range cases {
		if got := FabricNeighReachable(tc.neigh); got != tc.want {
			t.Errorf("%s: FabricNeighReachable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestBuildFabricPeerMACEnforcesPinnedIdentity19489 (#19489):
// once a fabric peer MAC is pinned via RegisterFabricPeerMACConstraint,
// address-matched neighbour resolution must reject a competing MAC claiming
// peerIP rather than redirecting cross-chassis frames to the intruder or
// re-keying the #18719/#18775 fabric-segment watcher.
func TestBuildFabricPeerMACEnforcesPinnedIdentity19489(t *testing.T) {
	local := mustMAC7443(t, localMAC_15918)
	pinned := mustMAC7443(t, peerMAC_15918)
	intruder := decoyMAC_15918

	RegisterFabricPeerMACConstraint(peerV4_15918, pinned)
	t.Cleanup(func() { RegisterFabricPeerMACConstraint(peerV4_15918, nil) })

	t.Run("all tables poisoned fails closed instead of accepting intruder", func(t *testing.T) {
		stubFabricNeighList(t, map[int][]netlink.Neigh{
			overlayIfindex7443: {neigh15918(t, peerV4_15918, intruder)},
			parentIfindex7443:  {neigh15918(t, peerV4_15918, intruder)},
		}, nil)
		if got := buildFabricPeerMAC(overlayIfindex7443, parentIfindex7443, peerV4_15918, local, fabricPeerMACConstraint(peerV4_15918)); got != "" {
			t.Fatalf("buildFabricPeerMAC = %q, want \"\" (pinned %s rejected intruder %s)", got, peerMAC_15918, intruder)
		}
		if res := ResolveFabricPeer(overlayIfindex7443, parentIfindex7443, peerV4_15918, local); len(res.PeerMAC) != 0 {
			t.Fatalf("ResolveFabricPeer = %v, want unresolved on pinned takeover", res.PeerMAC)
		}
	})

	t.Run("overlay poisoned falls through to parent pinned MAC", func(t *testing.T) {
		stubFabricNeighList(t, map[int][]netlink.Neigh{
			overlayIfindex7443: {neigh15918(t, peerV4_15918, intruder)},
			parentIfindex7443:  {neigh15918(t, peerV4_15918, peerMAC_15918)},
		}, nil)
		if got := buildFabricPeerMAC(overlayIfindex7443, parentIfindex7443, peerV4_15918, local, fabricPeerMACConstraint(peerV4_15918)); got != peerMAC_15918 {
			t.Fatalf("buildFabricPeerMAC = %q, want pinned parent %q", got, peerMAC_15918)
		}
		if res := ResolveFabricPeer(overlayIfindex7443, parentIfindex7443, peerV4_15918, local); res.PeerMAC.String() != peerMAC_15918 {
			t.Fatalf("ResolveFabricPeer = %v, want pinned parent %s", res.PeerMAC, peerMAC_15918)
		}
	})

	t.Run("overlay and parent IPv4 poisoned falls through to pinned link-local", func(t *testing.T) {
		orig := fabricNeighListFn
		t.Cleanup(func() { fabricNeighListFn = orig })
		fabricNeighListFn = func(ifindex, family int) ([]netlink.Neigh, error) {
			if family == netlink.FAMILY_V4 {
				return []netlink.Neigh{neigh15918(t, peerV4_15918, intruder)}, nil
			}
			if ifindex == parentIfindex7443 && family == netlink.FAMILY_V6 {
				return []netlink.Neigh{
					neigh15918(t, "fe80::dec0", intruder),
					neigh15918(t, "fe80::b", peerMAC_15918),
				}, nil
			}
			return nil, nil
		}
		if got := buildFabricPeerMAC(overlayIfindex7443, parentIfindex7443, peerV4_15918, local, fabricPeerMACConstraint(peerV4_15918)); got != peerMAC_15918 {
			t.Fatalf("buildFabricPeerMAC = %q, want pinned link-local %q", got, peerMAC_15918)
		}
	})

	t.Run("unpinning allows legitimate new peer MAC", func(t *testing.T) {
		newPeer := "02:00:00:00:00:cc"
		stubFabricNeighList(t, map[int][]netlink.Neigh{
			overlayIfindex7443: {neigh15918(t, peerV4_15918, newPeer)},
		}, nil)
		// Still pinned to old MAC -> refused.
		if got := ResolveFabricPeer(overlayIfindex7443, parentIfindex7443, peerV4_15918, local).PeerMAC; len(got) != 0 {
			t.Fatalf("ResolveFabricPeer while pinned = %v, want unresolved", got)
		}
		// Clear pin (e.g. peer IP/config change or comms restart) -> resolves new MAC.
		RegisterFabricPeerMACConstraint(peerV4_15918, nil)
		if got := ResolveFabricPeer(overlayIfindex7443, parentIfindex7443, peerV4_15918, local).PeerMAC; got.String() != newPeer {
			t.Fatalf("ResolveFabricPeer after unpin = %v, want %s", got, newPeer)
		}
	})
}

// TestBuildFabricSnapshotsAndNeighborsEnforcePin19489 (#19489):
// proves BOTH:
//  1. buildFabricSnapshotsFrom sets PeerMACPinned=true when a constraint is
//     registered (including when PeerMAC="" because neighbors are poisoned) and
//     PeerMACPinned=false when unpinned;
//  2. buildNeighborSnapshots filters out competing MACs for a pinned fabric
//     peer IP on fabric overlay/parent interfaces while keeping the pinned MAC
//     and unrelated interfaces intact.
func TestBuildFabricSnapshotsAndNeighborsEnforcePin19489(t *testing.T) {
	const (
		peerIP   = "10.99.13.2"
		otherIP  = "192.0.2.50"
		otherMAC = "02:00:00:00:00:55"
	)
	pinned := mustMAC7443(t, peerMAC_15918)
	RegisterFabricPeerMACConstraint(peerIP, pinned)
	t.Cleanup(func() { RegisterFabricPeerMACConstraint(peerIP, nil) })

	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				FabricInterface:   "fab0",
				FabricPeerAddress: peerIP,
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fab0":     {Name: "fab0", LocalFabricMember: "ge-0/0/0"},
				"ge-0/0/0": {Name: "ge-0/0/0"},
				"ge-0/0/1": {Name: "ge-0/0/1"},
			},
		},
	}

	// Verify buildFabricSnapshotsFrom marks PeerMACPinned=true when pinned and
	// false when unpinned.
	snaps := buildFabricSnapshotsFrom(cfg, nil)
	if len(snaps) != 1 || !snaps[0].PeerMACPinned {
		t.Fatalf("buildFabricSnapshotsFrom while pinned = %+v, want PeerMACPinned=true", snaps)
	}

	// Stub neighborLinkByNameFn and neighborListFn to simulate poisoned fab0
	// overlay + intact ge-0-0-0 parent + unrelated ge-0-0-1.
	origLinkFn := neighborLinkByNameFn
	origListFn := neighborListFn
	t.Cleanup(func() {
		neighborLinkByNameFn = origLinkFn
		neighborListFn = origListFn
	})
	links := map[string]netlink.Link{
		"fab0":     &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "fab0", Index: 101}},
		"ge-0-0-0": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 21}},
		"ge-0-0-1": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 22}},
	}
	neighborLinkByNameFn = func(name string) (netlink.Link, error) {
		l, ok := links[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		return l, nil
	}
	neighborListFn = func(ifindex, family int) ([]netlink.Neigh, error) {
		if family != netlink.FAMILY_V4 {
			return nil, nil
		}
		switch ifindex {
		case 101: // fab0 overlay poisoned with intruder MAC
			return []netlink.Neigh{neigh15918(t, peerIP, decoyMAC_15918)}, nil
		case 21: // ge-0-0-0 parent still has pinned peer MAC
			return []netlink.Neigh{neigh15918(t, peerIP, peerMAC_15918)}, nil
		case 22: // unrelated non-fabric interface
			return []netlink.Neigh{neigh15918(t, otherIP, otherMAC)}, nil
		default:
			return nil, nil
		}
	}

	got := buildNeighborSnapshots(cfg)
	var sawIntruder, sawPinnedParent, sawOther bool
	for _, n := range got {
		if n.Interface == "fab0" && n.IP == peerIP && n.MAC == decoyMAC_15918 {
			sawIntruder = true
		}
		if n.Interface == "ge-0-0-0" && n.IP == peerIP && n.MAC == peerMAC_15918 {
			sawPinnedParent = true
		}
		if n.Interface == "ge-0-0-1" && n.IP == otherIP && n.MAC == otherMAC {
			sawOther = true
		}
	}
	if sawIntruder {
		t.Fatalf("buildNeighborSnapshots exported poisoned intruder MAC on fab0: %+v", got)
	}
	if !sawPinnedParent || !sawOther {
		t.Fatalf("buildNeighborSnapshots dropped valid entries (pinnedParent=%v other=%v): %+v", sawPinnedParent, sawOther, got)
	}

	// Unpinned: PeerMACPinned must become false.
	RegisterFabricPeerMACConstraint(peerIP, nil)
	snaps = buildFabricSnapshotsFrom(cfg, nil)
	if len(snaps) != 1 || snaps[0].PeerMACPinned {
		t.Fatalf("buildFabricSnapshotsFrom after unpin = %+v, want PeerMACPinned=false", snaps)
	}
}

// TestSyncFabricStatePinnedTakeoverPreservesAlarmsAndBlocksRedirect19489 (#19489):
// when a pinned fabric peer's neighbor table is poisoned by an intruder MAC,
// SyncFabricState must NEVER push the intruder MAC to the Rust helper and must
// NEVER retire an active #18719 tap alarm, #18775 unstamped-ingress alarm, or
// #19489 peer-MAC conflict alarm on fabricsegment.Default().
func TestSyncFabricStatePinnedTakeoverPreservesAlarmsAndBlocksRedirect19489(t *testing.T) {
	const (
		peerIP      = "10.99.13.2"
		localMACStr = "10:66:6a:00:00:01"
		peerMACStr  = "10:66:6a:00:00:02"
		intruderStr = "18:e8:29:2c:13:7a"
	)
	pinnedMAC := mustMAC7443(t, peerMACStr)
	intruderMAC := mustMAC7443(t, intruderStr)
	RegisterFabricPeerMACConstraint(peerIP, pinnedMAC)
	t.Cleanup(func() { RegisterFabricPeerMACConstraint(peerIP, nil) })

	var mu sync.Mutex
	started := 0
	canceled := 0
	var fab0Ctx context.Context
	var fab0Tracker *fabricsegment.Tracker
	ready := make(chan struct{}, 4)

	mon := fabricsegment.NewMonitor(func(ctx context.Context, link fabricsegment.Link, tr *fabricsegment.Tracker) error {
		mu.Lock()
		started++
		fab0Ctx = ctx
		fab0Tracker = tr
		mu.Unlock()
		ready <- struct{}{}
		<-ctx.Done()
		mu.Lock()
		canceled++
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

	var neighMu sync.Mutex
	overlayMAC := peerMACStr
	origNeigh := fabricNeighListFn
	t.Cleanup(func() { fabricNeighListFn = origNeigh })
	fabricNeighListFn = func(ifindex, family int) ([]netlink.Neigh, error) {
		if ifindex == overlayIfindex7443 && family == netlink.FAMILY_V4 {
			neighMu.Lock()
			macStr := overlayMAC
			neighMu.Unlock()
			return []netlink.Neigh{neigh15918(t, peerIP, macStr)}, nil
		}
		return nil, nil
	}
	m.fabricSnapshotBuilder = func(*config.Config) []FabricSnapshot {
		expected := fabricPeerMACConstraint(peerIP)
		resolved := buildFabricPeerMAC(overlayIfindex7443, parentIfindex7443, peerIP, mustMAC7443(t, localMACStr), expected)
		return []FabricSnapshot{{
			Name:            "fab0",
			ParentInterface: "ge-0/0/0",
			ParentLinuxName: "ge-0-0-0",
			ParentIfindex:   parentIfindex7443,
			OverlayLinux:    "fab0",
			OverlayIfindex:  overlayIfindex7443,
			PeerAddress:     peerIP,
			LocalMAC:        localMACStr,
			PeerMAC:         resolved,
			PeerMACPinned:   len(expected) == 6,
			Up:              true,
		}}
	}

	// Step 1: Initial SyncFabricState resolves pinned peer and arms watcher.
	m.SyncFabricState()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fab0 watcher")
	}
	if len(lastReq.Fabrics) != 1 || lastReq.Fabrics[0].PeerMAC != peerMACStr || !lastReq.Fabrics[0].PeerMACPinned {
		t.Fatalf("initial update_fabrics = %+v, want PeerMAC %s with PeerMACPinned=true", lastReq.Fabrics, peerMACStr)
	}

	// Step 2: Raise #18719 tap alarm, #18775 unstamped alarm, and #19489 conflict alarm.
	mu.Lock()
	tr := fab0Tracker
	ctx0 := fab0Ctx
	mu.Unlock()
	tr.Observe(intruderMAC, time.Now())
	m.mu.Lock()
	st0 := ProcessStatus{PID: proc.Pid, Bindings: []BindingStatus{{Interface: "ge-0-0-0", UnstampedFabricIngressDrops: 0}}}
	m.recordHelperStatusLocked(&st0)
	st1 := ProcessStatus{PID: proc.Pid, Bindings: []BindingStatus{{Interface: "ge-0-0-0", UnstampedFabricIngressDrops: 7}}}
	m.recordHelperStatusLocked(&st1)
	m.mu.Unlock()
	mon.ObservePeerMACConflict("ge-0-0-0", peerIP, pinnedMAC, intruderMAC)

	if alarms := mon.Alarms(); len(alarms) != 3 {
		t.Fatalf("Alarms() before takeover = %v, want 3 (tap + unstamped + conflict)", alarms)
	}

	// Step 3: Intruder poisons the neighbor entry for peerIP; SyncFabricState runs.
	neighMu.Lock()
	overlayMAC = intruderStr
	neighMu.Unlock()
	m.SyncFabricState()

	// Rust helper must NOT receive intruder MAC (must fail closed with PeerMAC == "" and PeerMACPinned == true).
	if len(lastReq.Fabrics) != 1 || lastReq.Fabrics[0].PeerMAC != "" || !lastReq.Fabrics[0].PeerMACPinned {
		t.Fatalf("update_fabrics on poisoned neighbor = %+v, want fail-closed PeerMAC \"\" with PeerMACPinned=true", lastReq.Fabrics)
	}

	// Sampler must remain armed on the pinned peer (NOT retired/re-keyed to intruder).
	mu.Lock()
	gotStarted, gotCanceled := started, canceled
	mu.Unlock()
	if gotStarted != 1 || gotCanceled != 0 || ctx0.Err() != nil {
		t.Fatalf("watcher disrupted on takeover: started=%d canceled=%d ctxErr=%v, want 1, 0, nil", gotStarted, gotCanceled, ctx0.Err())
	}
	watched := mon.Watched()
	if len(watched) != 1 || watched[0].PeerMAC.String() != peerMACStr {
		t.Fatalf("Watched() after takeover = %+v, want pinned peer %s preserved", watched, peerMACStr)
	}

	// All three alarms (#18719 tap, #18775 unstamped, #19489 conflict) must survive!
	alarms := mon.Alarms()
	var sawTap, sawUnstamped, sawConflict bool
	for _, line := range alarms {
		switch {
		case strings.Contains(line, "#18719") && strings.Contains(line, intruderStr):
			sawTap = true
		case strings.Contains(line, "#18775") && strings.Contains(line, "7 frame(s)"):
			sawUnstamped = true
		case strings.Contains(line, "#19489") && strings.Contains(line, intruderStr):
			sawConflict = true
		}
	}
	if !sawTap || !sawUnstamped || !sawConflict {
		t.Fatalf("alarms lost after takeover attempt (tap=%v unstamped=%v conflict=%v): %v",
			sawTap, sawUnstamped, sawConflict, alarms)
	}
}
