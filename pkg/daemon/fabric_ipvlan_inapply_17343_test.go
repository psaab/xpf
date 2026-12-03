package daemon

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/dataplane"
)

// #17343/#19150: with the userspace dataplane active and the XSK bind not yet
// notified, applyFabricIPVLAN creates/reconciles the overlay IN THE APPLY
// through fabricEnsureFn without deleting an existing configured overlay
// (#19150 retired the pre-bind delete and deferredIPVLAN slice capture). A
// creation failure is joined into the commit, and OnXSKBound registers the
// post-bind reconcile that re-reads the active config.

// fakeXSKBindingDP17343 is a userspace dataplane whose XSK bind has not been
// notified. The embedded interface is nil: applyFabricIPVLAN only type-asserts
// the dataplane to userspaceXSKBindingController, so no other method is called.
type fakeXSKBindingDP17343 struct {
	dataplane.RuntimeDataPlane
	onBound func()
}

func (f *fakeXSKBindingDP17343) XSKBoundNotified() bool  { return false }
func (f *fakeXSKBindingDP17343) SetOnXSKBound(fn func()) { f.onBound = fn }

// daemonBeforeXSKBind17343 publishes the fake directly into the dataplane cell:
// setDataplane would also register runtime observers, which type-assert the
// dataplane and would call methods on the nil embedded interface.
func daemonBeforeXSKBind17343() (*Daemon, *fakeXSKBindingDP17343) {
	dp := &fakeXSKBindingDP17343{}
	d := &Daemon{}
	d.dpCell.Store(&dpSlot{v: dp})
	return d, dp
}

func TestApplyFabricIPVLANCreatesInApplyBeforeXSKBind_17343(t *testing.T) {
	var calls []string
	var deleted []string
	withFabricEnsure(t, func(parent, name string, addrs []string) error {
		calls = append(calls, parent+"/"+name)
		return nil
	})
	d, dp := daemonBeforeXSKBind17343()
	d.linkByNameFn = func(name string) (netlink.Link, error) {
		if name == "fab0" {
			return ipvlan8372(name), nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	d.linkDelFn = func(l netlink.Link) error {
		deleted = append(deleted, l.Attrs().Name)
		return nil
	}
	if _, ok := d.dataplane().(userspaceXSKBindingController); !ok {
		t.Fatal("the fake is not a userspaceXSKBindingController; this cell would not reach the pre-bind branch")
	}

	if err := d.applyFabricIPVLAN(fabricCfg6791()); err != nil {
		t.Fatalf("applyFabricIPVLAN returned %v on a healthy pre-bind apply", err)
	}
	if len(deleted) != 0 {
		t.Fatalf("#19150: pre-bind apply deleted configured fabric overlay(s) %v; want zero deletes", deleted)
	}
	if len(calls) != 1 || calls[0] != "ge-0-0-0/fab0" {
		t.Fatalf("fabricEnsureFn ran %d times in the pre-bind apply (%v), want [ge-0-0-0/fab0]: "+
			"the overlay is created in the apply, not deferred to OnXSKBound", len(calls), calls)
	}
	if dp.onBound == nil {
		t.Fatal("no OnXSKBound callback registered: the post-bind reconcile is gone")
	}
}

func TestApplyFabricIPVLANReportsPreBindFailureToTheCommit_17343(t *testing.T) {
	prev := fabricIPVLANRetryDelay
	fabricIPVLANRetryDelay = time.Millisecond
	t.Cleanup(func() { fabricIPVLANRetryDelay = prev })
	boom := errors.New("no such device")
	var deleted []string
	withFabricEnsure(t, func(parent, name string, addrs []string) error { return boom })
	d, _ := daemonBeforeXSKBind17343()
	d.linkByNameFn = func(name string) (netlink.Link, error) {
		if name == "fab0" {
			return ipvlan8372(name), nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	d.linkDelFn = func(l netlink.Link) error {
		deleted = append(deleted, l.Attrs().Name)
		return nil
	}

	err := d.applyFabricIPVLAN(fabricCfg6791())
	if len(deleted) != 0 {
		t.Fatalf("#19150: failing pre-bind apply deleted configured fabric overlay(s) %v; want zero deletes", deleted)
	}
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "fab0") {
		t.Fatalf("applyFabricIPVLAN returned %v before the XSK bind; a failed in-apply "+
			"creation must reach the commit, naming fab0", err)
	}
}
