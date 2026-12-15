package routing

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #19882: dependent LinkByIndex failure on a positive output ifindex must
// propagate as an error so the MPLS watcher retains last-good dynamic state
// and never misclassifies an interface route as local "pop", while a resolved
// non-VRF interface produces "php" and a genuine LinkIndex==0 local route
// still produces "pop".
func TestMPLSLinkLookupFailurePreservesLastGoodAndAvoidsLocalPop19882(t *testing.T) {
	inIf := 400
	inLocal := 401
	var failLink atomic.Bool

	prov := NetlinkMPLSRouteProvider{
		RouteListFiltered: func(_ int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
			return []netlink.Route{
				{
					MPLSDst:   &inIf,
					LinkIndex: 10,
					Table:     unix.RT_TABLE_MAIN,
					Protocol:  netlink.RouteProtocol(unix.RTPROT_ZEBRA),
				},
				{
					MPLSDst:   &inLocal,
					LinkIndex: 0,
					Table:     unix.RT_TABLE_MAIN,
					Protocol:  netlink.RouteProtocol(unix.RTPROT_ZEBRA),
				},
			}, nil
		},
		LinkByIndex: func(idx int) (netlink.Link, error) {
			if failLink.Load() {
				return nil, errors.New("transient netlink link lookup failure")
			}
			if idx == 10 {
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "ge-0/0/0.0"}}, nil
			}
			return nil, netlink.LinkNotFoundError{}
		},
	}

	var updates [][]MPLSLabelRoute
	w := NewMPLSWatcher(prov, &fakeMPLSSubscriber19810{}, 10*time.Millisecond, time.Hour, func(routes []MPLSLabelRoute) error {
		updates = append(updates, routes)
		return nil
	})

	// 1. Healthy pass: positive LinkIndex resolves to "php" on ge-0/0/0.0,
	//    while LinkIndex==0 resolves to genuine local "pop".
	if err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("healthy SyncOnce: %v", err)
	}
	snap := w.Snapshot()
	if len(snap) != 2 {
		t.Fatalf("healthy snapshot len = %d, want 2: %+v", len(snap), snap)
	}
	if snap[0].InLabel != 400 || snap[0].Action != "php" || len(snap[0].EgressInterfaces) != 1 || snap[0].EgressInterfaces[0] != "ge-0/0/0.0" {
		t.Fatalf("resolved interface route = %+v, want php on ge-0/0/0.0", snap[0])
	}
	if snap[1].InLabel != 401 || snap[1].Action != "pop" {
		t.Fatalf("genuine local route = %+v, want pop", snap[1])
	}
	if len(updates) != 1 {
		t.Fatalf("updates len = %d, want 1", len(updates))
	}

	// 2. Inject LinkByIndex failure while route dump still succeeds:
	//    SyncOnce must return an error, NOT invoke onUpdate with a bogus "pop",
	//    and retain the last-good "php" route in w.Snapshot().
	failLink.Store(true)
	if err := w.SyncOnce(context.Background()); err == nil {
		t.Fatalf("expected error on LinkByIndex failure, got nil")
	}
	if len(updates) != 1 {
		t.Fatalf("watcher published update during LinkByIndex failure: updates=%+v", updates)
	}
	retained := w.Snapshot()
	if len(retained) != 2 || retained[0].Action != "php" {
		t.Fatalf("watcher failed to retain last-good php route: %+v", retained)
	}

	// 3. Recovery clears the error and keeps the healthy php + pop state.
	failLink.Store(false)
	if err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("recovery SyncOnce: %v", err)
	}
	if got := w.Snapshot(); len(got) != 2 || got[0].Action != "php" || got[1].Action != "pop" {
		t.Fatalf("post-recovery snapshot = %+v", got)
	}
}
