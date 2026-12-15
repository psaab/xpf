package flowexport

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestCollectorConnsSingleEnumerationPerFanoutAndHealth19933 pins #19933:
// for eight healthy collectors, a write fan-out and a health snapshot must
// each invoke localAddrsFn at most once (instead of once per collector), while
// subsequent fan-outs still perform a fresh check.
func TestCollectorConnsSingleEnumerationPerFanoutAndHealth19933(t *testing.T) {
	origProbe := unhealthyProbeInterval
	unhealthyProbeInterval = 30 * time.Second
	t.Cleanup(func() { unhealthyProbeInterval = origProbe })
	origGrace := staleSourceGrace
	staleSourceGrace = 0
	t.Cleanup(func() { staleSourceGrace = origGrace })

	var enumCalls atomic.Int64
	withLocalAddrs(t, func() ([]net.Addr, error) {
		enumCalls.Add(1)
		return assignedCIDRAddrs("192.0.2.1/24", "192.0.2.2/24")()
	})
	dials, made := withDialSeams15073(t, []string{"192.0.2.1:40001"})

	const numCollectors = 8
	cfgs := make([]CollectorConfig, numCollectors)
	for i := range cfgs {
		cfgs[i] = CollectorConfig{Address: "192.0.2.99:2055"}
	}
	cc, err := dialCollectors(cfgs)
	if err != nil {
		t.Fatalf("dialCollectors: %v", err)
	}
	defer cc.close()
	if got := dials.Load(); got != numCollectors {
		t.Fatalf("initial dials = %d, want %d", got, numCollectors)
	}

	// 1. One writeAll fan-out across 8 healthy collectors -> exactly 1 enumeration.
	if ok := cc.writeAll([]byte("pkt1"), "send"); !ok {
		t.Fatal("writeAll(pkt1) = false, want true")
	}
	if got := enumCalls.Load(); got != 1 {
		t.Fatalf("localAddrsFn calls for 8-collector writeAll = %d, want 1 (#19933)", got)
	}

	// 2. One health() read across 8 healthy collectors -> exactly 1 more enumeration.
	h := cc.health()
	if len(h) != numCollectors {
		t.Fatalf("health len = %d, want %d", len(h), numCollectors)
	}
	if got := enumCalls.Load(); got != 2 {
		t.Fatalf("localAddrsFn calls after 8-collector health() = %d, want 2 (#19933)", got)
	}

	// 3. Subsequent writeAll gets a fresh enumeration (total 3).
	if ok := cc.writeAll([]byte("pkt2"), "send"); !ok {
		t.Fatal("writeAll(pkt2) = false, want true")
	}
	if got := enumCalls.Load(); got != 3 {
		t.Fatalf("localAddrsFn calls after second writeAll = %d, want 3", got)
	}
	if got := dials.Load(); got != numCollectors {
		t.Fatalf("dials = %d, want %d (no churn)", got, numCollectors)
	}
	for i, c := range made() {
		if w := c.writes.Load(); w != 2 {
			t.Fatalf("collector[%d] writes = %d, want 2", i, w)
		}
	}
}

// TestCollectorConnsSnapshotExactIPRenumberAndFailOpen19933 verifies that the
// shared snapshot still performs exact-IP renumber detection under on-link
// CIDR masks (#16757) and fails open with zero churn on enumeration errors.
func TestCollectorConnsSnapshotExactIPRenumberAndFailOpen19933(t *testing.T) {
	origGrace := staleSourceGrace
	staleSourceGrace = 0
	t.Cleanup(func() { staleSourceGrace = origGrace })

	// 7 collectors bound to live 192.0.2.2, 1 bound to stale same-subnet 192.0.2.1.
	var enumCalls atomic.Int64
	var failEnum atomic.Bool
	withLocalAddrs(t, func() ([]net.Addr, error) {
		enumCalls.Add(1)
		if failEnum.Load() {
			return nil, errors.New("netlink busy")
		}
		return assignedCIDRAddrs("192.0.2.2/24")()
	})

	locals := []string{
		"192.0.2.2:40001", "192.0.2.2:40002", "192.0.2.2:40003", "192.0.2.2:40004",
		"192.0.2.1:40005", // stale same-subnet source
		"192.0.2.2:40006", "192.0.2.2:40007", "192.0.2.2:40008",
		"192.0.2.2:40009", // replacement dial
	}
	dials, made := withDialSeams15073(t, locals)

	cfgs := make([]CollectorConfig, 8)
	for i := range cfgs {
		cfgs[i] = CollectorConfig{Address: "192.0.2.99:2055"}
	}
	cc, err := dialCollectors(cfgs)
	if err != nil {
		t.Fatalf("dialCollectors: %v", err)
	}
	defer cc.close()

	// Exact-IP renumber: 1 enumeration for all 8, only the 1 stale collector redials.
	if ok := cc.writeAll([]byte("pkt"), "send"); !ok {
		t.Fatal("writeAll = false, want true")
	}
	if got := enumCalls.Load(); got != 1 {
		t.Fatalf("enumCalls = %d, want 1", got)
	}
	if got := dials.Load(); got != 9 {
		t.Fatalf("dials = %d, want 9 (8 initial + 1 stale redial)", got)
	}
	if !made()[4].closed.Load() {
		t.Fatal("stale collector[4] was not replaced and closed")
	}

	// Enumeration failure: fail open with 1 enumeration and 0 redials.
	failEnum.Store(true)
	if ok := cc.writeAll([]byte("pkt2"), "send"); !ok {
		t.Fatal("writeAll on enumeration error = false, want true (fail-open)")
	}
	if got := enumCalls.Load(); got != 2 {
		t.Fatalf("enumCalls after fail-open write = %d, want 2", got)
	}
	if got := dials.Load(); got != 9 {
		t.Fatalf("dials after fail-open write = %d, want 9 (no churn on enumeration failure)", got)
	}
	for i, h := range cc.health() {
		if !h.Healthy {
			t.Fatalf("health[%d] = %+v, want healthy on enumeration failure", i, h)
		}
	}
	if got := enumCalls.Load(); got != 3 {
		t.Fatalf("enumCalls after fail-open health = %d, want 3", got)
	}
}

// TestCollectorConnsPostWriteFailureFreshRecheck19933 verifies that if a
// healthy collector's source is still assigned during preflight but removed
// before its Write fails, the write-failure recovery path performs a fresh
// address check (not reusing the stale preflight snapshot) and redials.
func TestCollectorConnsPostWriteFailureFreshRecheck19933(t *testing.T) {
	origGrace := staleSourceGrace
	staleSourceGrace = 0
	t.Cleanup(func() { staleSourceGrace = origGrace })

	var enumCalls atomic.Int64
	withLocalAddrs(t, func() ([]net.Addr, error) {
		if enumCalls.Add(1) == 1 {
			return assignedCIDRAddrs("192.0.2.1/24")()
		}
		return assignedCIDRAddrs("192.0.2.2/24")()
	})
	dials, made := withDialSeams15073(t, []string{"192.0.2.1:40001", "192.0.2.2:40002"})

	cc, err := dialCollectors([]CollectorConfig{{Address: "192.0.2.99:2055"}})
	if err != nil {
		t.Fatalf("dialCollectors: %v", err)
	}
	defer cc.close()

	made()[0].setErr(errors.New("write udp: sendto: cannot assign requested address"))
	if ok := cc.writeAll([]byte("pkt"), "send"); !ok {
		t.Fatal("writeAll = false, want fresh post-failure check + redial delivery")
	}
	if got := enumCalls.Load(); got != 2 {
		t.Fatalf("enumCalls = %d, want 2 (1 preflight + 1 fresh post-failure recheck)", got)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dials = %d, want 2", got)
	}
	if got := made()[1].writes.Load(); got != 1 {
		t.Fatalf("replacement conn writes = %d, want 1", got)
	}
}
