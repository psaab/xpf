package routing

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type fakeMPLSProvider19810 struct {
	mu     sync.Mutex
	routes []MPLSLabelRoute
	err    error
	calls  atomic.Int32
}

func (f *fakeMPLSProvider19810) ListMPLSLabelRoutes(_ context.Context, _ map[uint32]string) ([]MPLSLabelRoute, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return cloneMPLSLabelRoutes19810(f.routes), nil
}

func (f *fakeMPLSProvider19810) set(routes []MPLSLabelRoute, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes = cloneMPLSLabelRoutes19810(routes)
	f.err = err
}

type fakeMPLSSubscriber19810 struct {
	mu      sync.Mutex
	ch      chan MPLSRouteEvent
	err     error
	subCall atomic.Int32
}

func (s *fakeMPLSSubscriber19810) Subscribe(ctx context.Context) (<-chan MPLSRouteEvent, error) {
	s.subCall.Add(1)
	s.mu.Lock()
	err := s.err
	ch := make(chan MPLSRouteEvent, 64)
	s.ch = ch
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		s.mu.Lock()
		if s.ch == ch {
			s.ch = nil
		}
		close(ch)
		s.mu.Unlock()
	}()
	return ch, nil
}

func (s *fakeMPLSSubscriber19810) emit(ev MPLSRouteEvent) {
	s.mu.Lock()
	ch := s.ch
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- ev:
		default:
		}
	}
}

func testMPLSConfig19810() *config.Config {
	return &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyMPLS: true},
					},
				},
			},
		},
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{
				Interfaces: []string{"ge-0/0/0.0"},
			},
		},
	}
}

func waitForCondition19810(t *testing.T, timeout time.Duration, pred func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pred() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestMPLSWatcherAddReplaceWithdrawAndDebounceCoalescing19810(t *testing.T) {
	prov := &fakeMPLSProvider19810{}
	sub := &fakeMPLSSubscriber19810{}

	var mu sync.Mutex
	var pushes [][]MPLSLabelRoute
	var failNextUpdate atomic.Bool

	w := NewMPLSWatcher(prov, sub, 40*time.Millisecond, time.Hour, func(routes []MPLSLabelRoute) error {
		if failNextUpdate.Swap(false) {
			return errors.New("transient helper ipc error")
		}
		mu.Lock()
		pushes = append(pushes, cloneMPLSLabelRoutes19810(routes))
		mu.Unlock()
		return nil
	})
	defer w.Stop()

	// 1. Unconfigured: zero goroutines, zero provider/subscriber calls.
	w.Apply(context.Background(), &config.Config{})
	if w.Running() {
		t.Fatalf("MPLSWatcher must stay idle when MPLS is unconfigured")
	}
	if prov.calls.Load() != 0 || sub.subCall.Load() != 0 {
		t.Fatalf("expected 0 calls when unconfigured, got prov=%d sub=%d", prov.calls.Load(), sub.subCall.Load())
	}

	// 2. Enable MPLS: initial sync runs.
	w.Apply(context.Background(), testMPLSConfig19810())
	if !w.Running() {
		t.Fatalf("MPLSWatcher should be running after MPLS config commit")
	}
	waitForCondition19810(t, 2*time.Second, func() bool {
		return prov.calls.Load() >= 1 && sub.subCall.Load() == 1
	}, "initial sync")

	callsAfterInit := prov.calls.Load()

	// 3. Burst of 25 rapid AF_MPLS netlink events during debounce window -> coalesced into ONE dump!
	prov.set([]MPLSLabelRoute{
		{InLabel: 700, Action: "swap", OutLabels: []uint32{701}, NextHops: []string{"10.0.0.2"}, Source: "ldp"},
		{InLabel: 710, Action: "php", NextHops: []string{"10.0.0.3"}, Source: "ldp"},
	}, nil)
	for i := 0; i < 25; i++ {
		sub.emit(MPLSRouteEvent{})
	}
	waitForCondition19810(t, 2*time.Second, func() bool {
		snap := w.Snapshot()
		return len(snap) == 2 && snap[0].InLabel == 700 && snap[1].InLabel == 710
	}, "debounced add of labels 700 & 710")

	if delta := prov.calls.Load() - callsAfterInit; delta != 1 {
		t.Fatalf("expected 25 burst events to coalesce into 1 dump, got %d dumps", delta)
	}

	// 4. Replace label 700 (out_label 701 -> 702) with transient onUpdate error first -> retries on next trigger!
	failNextUpdate.Store(true)
	prov.set([]MPLSLabelRoute{
		{InLabel: 700, Action: "swap", OutLabels: []uint32{702}, NextHops: []string{"10.0.1.2"}, Source: "ldp"},
	}, nil)
	sub.emit(MPLSRouteEvent{})
	waitForCondition19810(t, 2*time.Second, func() bool {
		return !failNextUpdate.Load()
	}, "transient update failure consumed")

	// Trigger retry -> now succeeds with replaced route 700->702 (and 710 withdrawn).
	sub.emit(MPLSRouteEvent{})
	waitForCondition19810(t, 2*time.Second, func() bool {
		snap := w.Snapshot()
		return len(snap) == 1 && snap[0].InLabel == 700 && slices.Equal(snap[0].OutLabels, []uint32{702})
	}, "replace label 700 -> 702 and withdraw 710")

	// 5. Withdraw all dynamic routes -> pushes empty set cleanly.
	prov.set(nil, nil)
	sub.emit(MPLSRouteEvent{})
	waitForCondition19810(t, 2*time.Second, func() bool {
		return len(w.Snapshot()) == 0
	}, "withdraw all dynamic routes")

	mu.Lock()
	lastPush := pushes[len(pushes)-1]
	mu.Unlock()
	if len(lastPush) != 0 {
		t.Fatalf("expected empty push on withdrawal, got %+v", lastPush)
	}

	// 6. Disable MPLS config -> watcher stops cleanly.
	w.Apply(context.Background(), &config.Config{})
	if w.Running() {
		t.Fatalf("MPLSWatcher must stop when MPLS config is removed")
	}
}

func TestMPLSWatcherSubscribeFallbackToPeriodicResync19810(t *testing.T) {
	prov := &fakeMPLSProvider19810{
		routes: []MPLSLabelRoute{
			{InLabel: 800, Action: "swap", OutLabels: []uint32{801}, NextHops: []string{"10.0.0.2"}, Source: "bgp"},
		},
	}
	sub := &fakeMPLSSubscriber19810{err: unix.EAFNOSUPPORT}
	w := NewMPLSWatcher(prov, sub, 10*time.Millisecond, 25*time.Millisecond, func(_ []MPLSLabelRoute) error {
		return nil
	})
	defer w.Stop()

	w.Apply(context.Background(), testMPLSConfig19810())
	waitForCondition19810(t, 2*time.Second, func() bool {
		snap := w.Snapshot()
		return len(snap) == 1 && snap[0].InLabel == 800
	}, "initial sync under subscribe fallback")

	// Mutate provider without events; periodic resync must detect the add.
	prov.set([]MPLSLabelRoute{
		{InLabel: 800, Action: "swap", OutLabels: []uint32{801}, NextHops: []string{"10.0.0.2"}, Source: "bgp"},
		{InLabel: 802, Action: "pop", Source: "kernel"},
	}, nil)
	waitForCondition19810(t, 2*time.Second, func() bool {
		return len(w.Snapshot()) == 2
	}, "periodic resync detects new route")
}

func TestConvertNetlinkMPLSRoute19810(t *testing.T) {
	vrfMap := map[uint32]string{101: "cust-a"}
	lookup := func(idx int) (mplsLinkInfo19810, error) {
		switch idx {
		case 10:
			return mplsLinkInfo19810{Name: "ge-0/0/0.0"}, nil
		case 11:
			return mplsLinkInfo19810{Name: "ge-0/0/1.0"}, nil
		case 99:
			return mplsLinkInfo19810{Name: "vrf-cust-a", IsVRF: true, Table: 101}, nil
		default:
			return mplsLinkInfo19810{}, nil
		}
	}

	// RTPROT_STATIC kernel AF_MPLS route must classify as "kernel-static" (never colliding with config "static").
	in200 := 200
	gotStatic, ok, err := convertNetlinkMPLSRoute19810(netlink.Route{
		MPLSDst:   &in200,
		LinkIndex: 10,
		Gw:        net.ParseIP("10.0.0.2"),
		NewDst:    &netlink.MPLSDestination{Labels: []int{201}},
		Protocol:  netlink.RouteProtocol(unix.RTPROT_STATIC),
	}, vrfMap, lookup)
	if err != nil || !ok || gotStatic.Source != "kernel-static" || gotStatic.Action != "swap" {
		t.Fatalf("unexpected RTPROT_STATIC conversion: err=%v ok=%v %+v", err, ok, gotStatic)
	}

	// Mixed ECMP multipath with one labeled swap and one unlabeled PHP leg keeps non-nil empty PathOutLabels[1].
	in300 := 300
	gotMP, ok, err := convertNetlinkMPLSRoute19810(netlink.Route{
		MPLSDst:  &in300,
		Protocol: netlink.RouteProtocol(unix.RTPROT_ZEBRA),
		MultiPath: []*netlink.NexthopInfo{
			{LinkIndex: 10, Hops: 1, Gw: net.ParseIP("10.0.0.2"), NewDst: &netlink.MPLSDestination{Labels: []int{301}}},
			{LinkIndex: 11, Hops: 0, Gw: net.ParseIP("10.0.1.2"), NewDst: nil},
		},
	}, vrfMap, lookup)
	if err != nil || !ok || gotMP.Source != "ldp" || gotMP.Action != "swap" || len(gotMP.PathOutLabels) != 2 || gotMP.PathOutLabels[1] == nil {
		t.Fatalf("unexpected multipath conversion: err=%v ok=%v %+v", err, ok, gotMP)
	}

	// VRF pop resolves known VRF; unknown non-main table fails closed.
	in400 := 400
	gotVRF, ok, err := convertNetlinkMPLSRoute19810(netlink.Route{
		MPLSDst:   &in400,
		LinkIndex: 99,
		Protocol:  netlink.RouteProtocol(unix.RTPROT_BGP),
	}, vrfMap, lookup)
	if err != nil || !ok || gotVRF.Action != "vrf-pop" || gotVRF.Table != "cust-a.inet.0" || gotVRF.TableID == 0 {
		t.Fatalf("unexpected VRF pop conversion: err=%v ok=%v %+v", err, ok, gotVRF)
	}
	in500 := 500
	if _, ok, err := convertNetlinkMPLSRoute19810(netlink.Route{MPLSDst: &in500, Table: 999}, vrfMap, lookup); err != nil || ok {
		t.Fatalf("expected unknown non-main table MPLS route to fail closed, got err=%v ok=%v", err, ok)
	}

	// Non-unicast route types (RTN_BLACKHOLE/UNREACHABLE/PROHIBIT) must fail closed (never "pop").
	for _, rtype := range []int{unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT} {
		inBH := 510
		if got, ok, err := convertNetlinkMPLSRoute19810(netlink.Route{MPLSDst: &inBH, Type: rtype}, vrfMap, lookup); err != nil || ok {
			t.Fatalf("expected non-unicast route type %d to be rejected, got err=%v %+v", rtype, err, got)
		}
	}

	// Illegal outgoing wire labels (router-alert 1, reserved 5, implicit-null 3 inside multi-label stack)
	// must fail closed instead of downgrading to PHP.
	for _, badLabels := range [][]int{{1}, {5}, {200, 3}} {
		inBad := 520
		if got, ok, err := convertNetlinkMPLSRoute19810(netlink.Route{
			MPLSDst:   &inBad,
			LinkIndex: 10,
			Gw:        net.ParseIP("10.0.0.2"),
			NewDst:    &netlink.MPLSDestination{Labels: badLabels},
		}, vrfMap, lookup); err != nil || ok {
			t.Fatalf("expected illegal NewDst labels %v to be rejected, got err=%v %+v", badLabels, err, got)
		}
	}

	// Multipath with ONLY dead/linkdown/VRF legs must fail closed (never emit empty PHP).
	inDead := 530
	if got, ok, err := convertNetlinkMPLSRoute19810(netlink.Route{
		MPLSDst: &inDead,
		MultiPath: []*netlink.NexthopInfo{
			{LinkIndex: 10, Flags: unix.RTNH_F_DEAD, Gw: net.ParseIP("10.0.0.2")},
			{LinkIndex: 11, Flags: unix.RTNH_F_LINKDOWN, Gw: net.ParseIP("10.0.1.2")},
			{LinkIndex: 99, Gw: net.ParseIP("10.0.2.2")}, // VRF link
		},
	}, vrfMap, lookup); err != nil || ok {
		t.Fatalf("expected all-dead/VRF multipath route to be rejected, got err=%v %+v", err, got)
	}

	// FRR ISIS/OSPF/SRTE protocol provenance mapping.
	if got := kernelMPLSRouteSource19810(netlink.RouteProtocol(rtprotFRRISIS19810)); got != "isis" {
		t.Fatalf("RTPROT_ISIS = %q, want isis", got)
	}
	if got := kernelMPLSRouteSource19810(netlink.RouteProtocol(rtprotFRROSPF19810)); got != "ospf" {
		t.Fatalf("RTPROT_OSPF = %q, want ospf", got)
	}
	if got := kernelMPLSRouteSource19810(netlink.RouteProtocol(rtprotFRRSRTE19810)); got != "sr-mpls" {
		t.Fatalf("RTPROT_SRTE = %q, want sr-mpls", got)
	}
}

func TestMPLSWatcherTransientSyncErrorRetriesAutomatically19810(t *testing.T) {
	prov := &fakeMPLSProvider19810{
		routes: []MPLSLabelRoute{
			{InLabel: 900, Action: "swap", OutLabels: []uint32{901}, NextHops: []string{"10.0.0.2"}, Source: "ldp"},
		},
	}
	sub := &fakeMPLSSubscriber19810{}
	var failFirst atomic.Bool
	failFirst.Store(true)

	w := NewMPLSWatcher(prov, sub, 10*time.Millisecond, time.Hour, func(_ []MPLSLabelRoute) error {
		if failFirst.Swap(false) {
			return errors.New("helper warming up")
		}
		return nil
	})
	w.retryInitial = 25 * time.Millisecond
	defer w.Stop()

	// Without sending any netlink event, the bounded retry backoff must recover automatically!
	w.Apply(context.Background(), testMPLSConfig19810())
	waitForCondition19810(t, 2*time.Second, func() bool {
		snap := w.Snapshot()
		return len(snap) == 1 && snap[0].InLabel == 900
	}, "automatic retry recovery without waiting for 1h resync ticker")
}
