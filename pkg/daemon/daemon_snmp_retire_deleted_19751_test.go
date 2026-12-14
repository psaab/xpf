package daemon

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestSNMPMonitorRetiresDeletedLinksAndReusedIfIndex19751(t *testing.T) {
	epoch := time.Now().Add(-2 * time.Second)
	tracker := newLastChangeTracker(epoch)

	var (
		mu       sync.Mutex
		traps    []string
		updateCh chan<- netlink.LinkUpdate
		ready    = make(chan struct{}, 1)
	)

	d := &Daemon{
		linkStateList: func() ([]netlink.Link, error) {
			return []netlink.Link{linkFor(5, "ge-0-0-0", true)}, nil
		},
		linkStateSubscribe: func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
			mu.Lock()
			updateCh = ch
			mu.Unlock()
			select {
			case ready <- struct{}{}:
			default:
			}
			go func() {
				<-done
				close(ch)
			}()
			return nil
		},
		linkStateEmit: func(index int, name string, up, _ bool) {
			mu.Lock()
			defer mu.Unlock()
			state := "down"
			if up {
				state = "up"
			}
			traps = append(traps, name+":"+state)
		},
	}
	d.snmpLastChange.Store(tracker)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.monitorLinkState(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("monitorLinkState did not subscribe")
	}

	waitCond := func(desc string, fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	// Wait for initial seed of idx 5.
	waitCond("seed idx 5", func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		_, ok := tracker.prevOper[5]
		return ok
	})

	// Seed a synthetic RETH entry and confirm churn does not evict it.
	rethIdx := snmpRethIndexBase + 1
	tracker.recordTransition(rethIdx, 1, time.Now())

	// Create and delete 25 transient VLAN links; tracker must stay bounded.
	mu.Lock()
	ch := updateCh
	mu.Unlock()
	for i := 100; i < 125; i++ {
		ch <- netlink.LinkUpdate{
			Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
			Link:   linkFor(i, "vlan.tmp", true),
		}
		ch <- netlink.LinkUpdate{
			Header: unix.NlMsghdr{Type: unix.RTM_DELLINK},
			Link:   linkFor(i, "vlan.tmp", false),
		}
	}

	// Create link idx 77 UP, capture its first ifLastChange, delete it, then
	// recreate idx 77 in the SAME oper state (UP) after >=25ms and assert a
	// strictly newer ifLastChange and a fresh linkUp trap.
	ch <- netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:   linkFor(77, "vlan.77", true),
	}
	var firstChange uint32
	waitCond("idx 77 first creation", func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		v, ok := tracker.changed[77]
		if ok && v > 0 {
			firstChange = v
			return true
		}
		return false
	})

	ch <- netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:   linkFor(77, "vlan.77", false),
	}
	waitCond("idx 77 retirement", func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		_, inPrev := tracker.prevOper[77]
		_, inChg := tracker.changed[77]
		_, inAt := tracker.lastAt[77]
		return !inPrev && !inChg && !inAt
	})

	time.Sleep(30 * time.Millisecond)

	ch <- netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:   linkFor(77, "vlan.77", true),
	}
	var secondChange uint32
	waitCond("idx 77 same-state reuse", func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		v, ok := tracker.changed[77]
		if ok && v > firstChange {
			secondChange = v
			return true
		}
		return false
	})
	if secondChange <= firstChange {
		t.Fatalf("reused ifIndex 77 did not get fresh ifLastChange: first=%d second=%d", firstChange, secondChange)
	}

	tracker.mu.Lock()
	// Only live idx 5, reused idx 77, and synthetic RETH should remain.
	if len(tracker.prevOper) != 3 || len(tracker.lastAt) != 3 {
		t.Errorf("tracker maps leaked deleted links: prevOper=%d changed=%d lastAt=%d",
			len(tracker.prevOper), len(tracker.changed), len(tracker.lastAt))
	}
	if _, ok := tracker.prevOper[rethIdx]; !ok {
		t.Errorf("synthetic RETH entry %d was unexpectedly evicted", rethIdx)
	}
	tracker.mu.Unlock()

	mu.Lock()
	var sawUp, sawDown int
	for _, tr := range traps {
		if tr == "vlan.77:up" {
			sawUp++
		}
		if tr == "vlan.77:down" {
			sawDown++
		}
	}
	mu.Unlock()
	if sawUp != 2 || sawDown != 1 {
		t.Errorf("vlan.77 traps up=%d down=%d, want up=2 down=1", sawUp, sawDown)
	}
}

func TestSNMPResyncPrunesAbsentKernelLinksAndPreservesReth19751(t *testing.T) {
	epoch := time.Now().Add(-time.Second)
	tracker := newLastChangeTracker(epoch)

	var listErr error
	liveLinks := []netlink.Link{
		linkFor(1, "lo", true),
		linkFor(10, "ge-0-0-0", true),
		linkFor(20, "vlan.20", true),
	}
	d := &Daemon{
		linkStateList: func() ([]netlink.Link, error) {
			if listErr != nil {
				return nil, listErr
			}
			return liveLinks, nil
		},
	}
	d.snmpLastChange.Store(tracker)

	prevOper := make(map[int]bool)
	if !d.resyncLinkState(prevOper, false) {
		t.Fatal("initial resyncLinkState failed")
	}
	// Add synthetic RETH and lo observation in tracker.
	rethIdx := snmpRethIndexBase + 2
	tracker.observe(1, 1, time.Now())
	tracker.recordTransition(rethIdx, 1, time.Now())
	// Also record a newer-than-resync kernel entry to verify ordering guard.
	futureIdx := 999
	tracker.recordTransition(futureIdx, 1, time.Now().Add(time.Minute))

	// A failed resync must NOT prune anything.
	listErr = errors.New("dump interrupted")
	if d.resyncLinkState(prevOper, true) {
		t.Fatal("expected resyncLinkState to return false on error")
	}
	if _, ok := prevOper[20]; !ok {
		t.Fatal("failed resync pruned prevOper[20]")
	}

	// Now vlan.20 (idx 20) disappeared while unsubscribed; resync must prune 20
	// from both prevOper and tracker while preserving lo (1), ge-0-0-0 (10),
	// synthetic RETH, and future-timestamped entry 999.
	listErr = nil
	liveLinks = []netlink.Link{
		linkFor(1, "lo", true),
		linkFor(10, "ge-0-0-0", true),
	}
	if !d.resyncLinkState(prevOper, true) {
		t.Fatal("post-delete resyncLinkState failed")
	}

	if _, ok := prevOper[20]; ok {
		t.Errorf("prevOper still contains absent ifIndex 20")
	}
	if _, ok := prevOper[10]; !ok {
		t.Errorf("prevOper dropped live ifIndex 10")
	}

	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if _, ok := tracker.prevOper[20]; ok {
		t.Errorf("tracker.prevOper still contains absent ifIndex 20")
	}
	if _, ok := tracker.changed[20]; ok {
		t.Errorf("tracker.changed still contains absent ifIndex 20")
	}
	if _, ok := tracker.lastAt[20]; ok {
		t.Errorf("tracker.lastAt still contains absent ifIndex 20")
	}
	if _, ok := tracker.prevOper[1]; !ok {
		t.Errorf("tracker dropped live loopback ifIndex 1")
	}
	if _, ok := tracker.prevOper[10]; !ok {
		t.Errorf("tracker dropped live ifIndex 10")
	}
	if _, ok := tracker.prevOper[rethIdx]; !ok {
		t.Errorf("tracker dropped synthetic RETH ifIndex %d", rethIdx)
	}
	if _, ok := tracker.prevOper[futureIdx]; !ok {
		t.Errorf("tracker pruned entry %d with newer lastAt timestamp", futureIdx)
	}
}
