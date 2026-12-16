package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/routing"
	"golang.org/x/sys/unix"
)

// TestRouteListenerCatchUpAndErrorCallbackRequestEphemeralKernelVerify20055
// proves that both routeListenerCatchUp (subscription gap) and
// routeListenerErrorCallback (OnReceiveError / ENOBUFS overflow) arm
// EphemeralRIB kernel verification so out-of-band removed ephemeral routes are
// detected and reinstalled on the next sweep (#20055).
func TestRouteListenerCatchUpAndErrorCallbackRequestEphemeralKernelVerify20055(t *testing.T) {
	fake := newDaemonFakeEphemeralNetlink()
	rm := routing.NewManagerWithEphemeralNetlinkForTest(fake, nil)
	defer rm.Close()
	rib := rm.EphemeralRIB()

	if _, err := rib.RegisterSource("cni", 120, time.Hour); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	pfx := netip.MustParsePrefix("10.244.88.1/32")
	if _, err := rib.UpsertRoutes("cni", []routing.EphemeralRoute{{
		Prefix:   pfx,
		NextHops: []routing.EphemeralNextHop{{Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}
	prio := routing.EphemeralRoutePriority(120, 0)
	if !fake.hasRoute(unix.RT_TABLE_MAIN, pfx.String(), prio) {
		t.Fatalf("expected initial ephemeral route in fake kernel")
	}

	d := &Daemon{routing: rm}
	var actuations int
	loop, _ := newTestLoop8915(&actuations)
	now := time.Now().Add(time.Second)

	dropFromFake := func() {
		fake.mu.Lock()
		delete(fake.routes, daemonFakeEphemeralRouteKey{
			table:    unix.RT_TABLE_MAIN,
			dst:      pfx.String(),
			priority: prio,
		})
		fake.mu.Unlock()
	}

	// 1. Non-vacuity: without catch-up or error callback, ExpireNow does not
	// read back the kernel or reinstall the silently removed route.
	dropFromFake()
	rib.ExpireNow(now)
	if fake.hasRoute(unix.RT_TABLE_MAIN, pfx.String(), prio) {
		t.Fatalf("NON-VACUITY: route reinstalled before any callback requested kernel verify")
	}

	// 2. routeListenerCatchUp arms kernel verification and recovers the route.
	d.routeListenerCatchUp(loop)
	now = now.Add(time.Second)
	rib.ExpireNow(now)
	if !fake.hasRoute(unix.RT_TABLE_MAIN, pfx.String(), prio) {
		t.Fatalf("routeListenerCatchUp did not trigger EphemeralRIB kernel verification/reinstall")
	}

	// 3. routeListenerErrorCallback (OnReceiveError / ENOBUFS) also arms
	// kernel verification and recovers the route.
	dropFromFake()
	now = now.Add(time.Second)
	rib.ExpireNow(now)
	if fake.hasRoute(unix.RT_TABLE_MAIN, pfx.String(), prio) {
		t.Fatalf("NON-VACUITY: route reinstalled before routeListenerErrorCallback")
	}
	d.routeListenerErrorCallback(loop)(unix.ENOBUFS)
	now = now.Add(time.Second)
	rib.ExpireNow(now)
	if !fake.hasRoute(unix.RT_TABLE_MAIN, pfx.String(), prio) {
		t.Fatalf("routeListenerErrorCallback did not trigger EphemeralRIB kernel verification/reinstall")
	}
}
