package routing

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestImportStandaloneAndNonMainBlackholeDefaultNotClusterTerminal19081 proves
// #19081: without positive cluster Null0 provenance (e.g. standalone node or
// non-main routing-instance table), an FRR static blackhole/unreachable default
// at metric 20 MUST NOT be marked ClusterTerminal.
func TestImportStandaloneAndNonMainBlackholeDefaultNotClusterTerminal19081(t *testing.T) {
	t.Cleanup(SetClusterNull0VerifierForTest(nil))
	const vrfTableID = 100
	withRouteLister(t, staticLister(map[[2]int][]netlink.Route{
		{netlink.FAMILY_V4, mainTableID}: {{
			Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority,
			Protocol: netlink.RouteProtocol(rtprotZStatic),
		}},
		{netlink.FAMILY_V6, mainTableID}: {{
			Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority,
			Protocol: netlink.RouteProtocol(rtprotZStatic),
		}},
		{netlink.FAMILY_V4, vrfTableID}: {{
			Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority,
			Protocol: netlink.RouteProtocol(rtprotZStatic),
		}},
		{netlink.FAMILY_V6, vrfTableID}: {{
			Dst: nil, Type: unix.RTN_UNREACHABLE, Priority: clusterNull0KernelPriority,
			Protocol: netlink.RouteProtocol(rtprotZStatic),
		}},
	}))

	got, err := ImportLearnedRoutes([]int{mainTableID, vrfTableID})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("want 4 imported negative defaults, got %d: %+v", len(got), got)
	}
	for _, lr := range got {
		if lr.ClusterTerminal {
			t.Errorf("unverified/non-main default static blackhole was falsely marked ClusterTerminal (#19081): %+v", lr)
		}
	}
}

// TestImportClusterNull0VerifierSeparatesOperatorFromClusterDefault19081 proves
// that fibimport consults ClusterNull0Verifier per family and ONLY for main
// table default candidates:
//   - verified family (v6) gets ClusterTerminal=true;
//   - unverified family (v4 operator discard / covering-discard default) stays
//     ClusterTerminal=false while still being imported as Discard;
//   - non-main table defaults stay ClusterTerminal=false even when the verifier
//     returns true for that family.
func TestImportClusterNull0VerifierSeparatesOperatorFromClusterDefault19081(t *testing.T) {
	const vrfTableID = 100
	calls := map[int]int{}
	t.Cleanup(SetClusterNull0VerifierForTest(func(family int) (bool, error) {
		calls[family]++
		return family == netlink.FAMILY_V6, nil
	}))

	withRouteLister(t, staticLister(map[[2]int][]netlink.Route{
		{netlink.FAMILY_V4, mainTableID}: {
			{Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority, Protocol: netlink.RouteProtocol(rtprotZStatic)},
			{Dst: mustCIDR(t, "192.0.2.0/23"), Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority, Protocol: netlink.RouteProtocol(rtprotZStatic)},
		},
		{netlink.FAMILY_V6, mainTableID}: {
			{Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority, Protocol: netlink.RouteProtocol(rtprotZStatic)},
			{Dst: nil, Type: unix.RTN_UNREACHABLE, Priority: clusterNull0KernelPriority, Protocol: netlink.RouteProtocol(rtprotZStatic)},
		},
		{netlink.FAMILY_V6, vrfTableID}: {
			{Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority, Protocol: netlink.RouteProtocol(rtprotZStatic)},
		},
	}))

	got, err := ImportLearnedRoutes([]int{mainTableID, vrfTableID})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes: %v", err)
	}

	if calls[netlink.FAMILY_V4] != 1 || calls[netlink.FAMILY_V6] != 1 {
		t.Fatalf("verifier call counts = %v, want 1 per family (memoized per dump)", calls)
	}

	var sawMainV4, sawMainV6Discard, sawMainV6Reject, sawVRFV6 bool
	for _, lr := range got {
		switch {
		case lr.TableID == mainTableID && lr.Family == netlink.FAMILY_V4 && lr.Destination == "0.0.0.0/0":
			sawMainV4 = true
			if !lr.Discard || lr.ClusterTerminal {
				t.Errorf("operator v4 default = %+v, want Discard=true ClusterTerminal=false", lr)
			}
		case lr.TableID == mainTableID && lr.Family == netlink.FAMILY_V6 && lr.Destination == "::/0" && lr.Discard:
			sawMainV6Discard = true
			if !lr.ClusterTerminal {
				t.Errorf("verified v6 cluster Null0 = %+v, want ClusterTerminal=true", lr)
			}
		case lr.TableID == mainTableID && lr.Family == netlink.FAMILY_V6 && lr.Destination == "::/0" && lr.Reject:
			sawMainV6Reject = true
			if !lr.ClusterTerminal {
				t.Errorf("verified v6 cluster unreachable = %+v, want ClusterTerminal=true", lr)
			}
		case lr.TableID == vrfTableID && lr.Family == netlink.FAMILY_V6 && lr.Destination == "::/0":
			sawVRFV6 = true
			if lr.ClusterTerminal {
				t.Errorf("non-main VRF default must never carry ClusterTerminal: %+v", lr)
			}
		}
	}
	if !sawMainV4 || !sawMainV6Discard || !sawMainV6Reject || !sawVRFV6 {
		t.Fatalf("missing expected rows: mainV4=%v mainV6Discard=%v mainV6Reject=%v vrfV6=%v (got=%+v)",
			sawMainV4, sawMainV6Discard, sawMainV6Reject, sawVRFV6, got)
	}
}

// TestImportClusterNull0VerifierErrorFailsClosedWithoutAbortingImport19081
// proves a transient zebra/vtysh error forces ClusterTerminal=false even if
// the verifier returned ok=true alongside the error, while still importing the
// kernel route (never blocking snapshot publication).
func TestImportClusterNull0VerifierErrorFailsClosedWithoutAbortingImport19081(t *testing.T) {
	t.Cleanup(SetClusterNull0VerifierForTest(func(family int) (bool, error) {
		return true, errors.New("vtysh timeout")
	}))

	withRouteLister(t, staticLister(map[[2]int][]netlink.Route{
		{netlink.FAMILY_V4, mainTableID}: {{
			Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority,
			Protocol: netlink.RouteProtocol(rtprotZStatic),
		}},
	}))

	got, err := ImportLearnedRoutes([]int{mainTableID})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes aborted on verifier error: %v", err)
	}
	if len(got) != 1 || !got[0].Discard || got[0].ClusterTerminal {
		t.Fatalf("got = %+v, want 1 imported Discard with ClusterTerminal=false", got)
	}
}

// TestImportClusterNull0VerifierSkippedWhenNoCandidatePresent19081 proves the
// verifier is never invoked on healthy primary dumps carrying only unicast or
// non-default blackhole routes (zero vtysh overhead on the common path).
func TestImportClusterNull0VerifierSkippedWhenNoCandidatePresent19081(t *testing.T) {
	called := 0
	t.Cleanup(SetClusterNull0VerifierForTest(func(int) (bool, error) {
		called++
		return true, nil
	}))

	withRouteLister(t, staticLister(map[[2]int][]netlink.Route{
		{netlink.FAMILY_V4, mainTableID}: {
			unicast(nil, "172.16.50.1", rtprotZStatic),
			{Dst: mustCIDR(t, "10.0.0.0/8"), Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority, Protocol: netlink.RouteProtocol(rtprotZStatic)},
		},
		{netlink.FAMILY_V4, 100}: {
			{Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority, Protocol: netlink.RouteProtocol(rtprotZStatic)},
		},
	}))

	if _, err := ImportLearnedRoutes([]int{mainTableID, 100}); err != nil {
		t.Fatalf("ImportLearnedRoutes: %v", err)
	}
	if called != 0 {
		t.Fatalf("verifier was called %d times when no main-table candidate existed, want 0", called)
	}
}

// TestRegisterClusterNull0VerifierTokenIsolation19081 pins that an older
// unregister closure cannot clear a newer registration.
func TestRegisterClusterNull0VerifierTokenIsolation19081(t *testing.T) {
	t.Cleanup(SetClusterNull0VerifierForTest(nil))
	withRouteLister(t, staticLister(map[[2]int][]netlink.Route{
		{netlink.FAMILY_V4, mainTableID}: {{
			Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: clusterNull0KernelPriority,
			Protocol: netlink.RouteProtocol(rtprotZStatic),
		}},
	}))

	unregA := RegisterClusterNull0Verifier(func(int) (bool, error) { return false, nil })
	unregB := RegisterClusterNull0Verifier(func(int) (bool, error) { return true, nil })

	// Unregistering A must NOT clobber B.
	unregA()
	got, err := ImportLearnedRoutes([]int{mainTableID})
	if err != nil || len(got) != 1 || !got[0].ClusterTerminal {
		t.Fatalf("after stale unregA, got=%+v err=%v, want ClusterTerminal=true from B", got, err)
	}

	// Unregistering B restores fail-closed default.
	unregB()
	got, err = ImportLearnedRoutes([]int{mainTableID})
	if err != nil || len(got) != 1 || got[0].ClusterTerminal {
		t.Fatalf("after active unregB, got=%+v err=%v, want ClusterTerminal=false", got, err)
	}
}
