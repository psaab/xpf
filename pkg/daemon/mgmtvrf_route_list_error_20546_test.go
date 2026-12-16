package daemon

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type faultMgmtRouteReconciler20546 struct {
	v4      []netlink.Route
	v6      []netlink.Route
	v4Err   error
	v6Err   error
	deleted []netlink.Route
}

func (f *faultMgmtRouteReconciler20546) RouteListFiltered(family int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
	if family == netlink.FAMILY_V4 {
		if f.v4Err != nil {
			return nil, f.v4Err
		}
		return append([]netlink.Route(nil), f.v4...), nil
	}
	if family == netlink.FAMILY_V6 {
		if f.v6Err != nil {
			return nil, f.v6Err
		}
		return append([]netlink.Route(nil), f.v6...), nil
	}
	return nil, nil
}

func (f *faultMgmtRouteReconciler20546) RouteDel(route *netlink.Route) error {
	f.deleted = append(f.deleted, *route)
	return nil
}

// TestReconcileMgmtVRFRouteDeletesSurfacesListFailure20546 pins #20546:
// a failed RouteListFiltered dump for one address family must still reconcile
// the other family AND return a non-nil joined error so management-route retry
// debt (#11450) stays owed instead of falsely discharging.
func TestReconcileMgmtVRFRouteDeletesSurfacesListFailure20546(t *testing.T) {
	staleV4 := defaultV4Route()
	staleV6 := netlink.Route{
		Dst:      nil,
		Table:    mgmtVRFTableID,
		Protocol: unix.RTPROT_DHCP,
		Family:   netlink.FAMILY_V6,
	}

	t.Run("v4_list_error_continues_v6_and_retains_debt", func(t *testing.T) {
		var d Daemon
		fake := &faultMgmtRouteReconciler20546{
			v4:    []netlink.Route{staleV4},
			v6:    []netlink.Route{staleV6},
			v4Err: netlink.ErrDumpInterrupted,
		}
		err := d.reconcileMgmtVRFRouteDeletes(fake, mgmtVRFTableID, map[string]struct{}{})
		if err == nil {
			t.Fatal("reconcileMgmtVRFRouteDeletes returned nil on IPv4 RouteListFiltered error")
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			t.Fatalf("error = %v, want wrapped ErrDumpInterrupted", err)
		}
		if len(fake.deleted) != 1 || fake.deleted[0].Family != netlink.FAMILY_V6 {
			t.Fatalf("expected IPv6 stale route cleanup to proceed despite IPv4 list failure; deleted=%+v", fake.deleted)
		}

		d.noteMgmtRouteReconcileResult(err)
		if owed, failures, last := d.RoutingReconcileDebt(); !owed || failures != 1 || last == "" {
			t.Fatalf("management route retry debt not retained: owed=%v failures=%d last=%q", owed, failures, last)
		}
	})

	t.Run("v6_list_error_continues_v4_and_discharges_on_recovery", func(t *testing.T) {
		var d Daemon
		listErr := errors.New("injected v6 dump failure")
		fake := &faultMgmtRouteReconciler20546{
			v4:    []netlink.Route{staleV4},
			v6:    []netlink.Route{staleV6},
			v6Err: listErr,
		}
		err := d.reconcileMgmtVRFRouteDeletes(fake, mgmtVRFTableID, map[string]struct{}{})
		if err == nil || !errors.Is(err, listErr) {
			t.Fatalf("error = %v, want wrapped %v", err, listErr)
		}
		if len(fake.deleted) != 1 || fake.deleted[0].Family != netlink.FAMILY_V4 {
			t.Fatalf("expected IPv4 stale route cleanup to proceed despite IPv6 list failure; deleted=%+v", fake.deleted)
		}

		d.noteMgmtRouteReconcileResult(err)
		if owed, _, _ := d.RoutingReconcileDebt(); !owed {
			t.Fatal("retry debt must be owed after v6 list failure")
		}

		// Recovery: clear the injected error and verify clean reconcile discharges debt.
		fake.v6Err = nil
		fake.deleted = nil
		if err := d.reconcileMgmtVRFRouteDeletes(fake, mgmtVRFTableID, map[string]struct{}{}); err != nil {
			t.Fatalf("recovered reconcile error = %v, want nil", err)
		}
		d.noteMgmtRouteReconcileResult(nil)
		if owed, _, _ := d.RoutingReconcileDebt(); owed {
			t.Fatal("retry debt must discharge once listing succeeds cleanly")
		}
	})
}
