package daemon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// TestSNMPMonitorIgnoresAFBridgeDelLink20346 pins #20346:
// Linux bridge-port detach emits an AF_BRIDGE RTM_DELLINK carrying the still-
// existing member interface's ifIndex and name. monitorLinkState must NOT
// retire the member, emit false linkDown/linkUp traps, or restamp
// ifLastChange, while a genuine AF_UNSPEC RTM_DELLINK still retires the link
// and emits linkDown.
func TestSNMPMonitorIgnoresAFBridgeDelLink20346(t *testing.T) {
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

	// Wait for initial seed of idx 5 (oper-up, initial ifLastChange == 0).
	waitCond("seed idx 5", func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		v, ok := tracker.prevOper[5]
		return ok && v == 1
	})

	mu.Lock()
	ch := updateCh
	mu.Unlock()

	// 1. Bridge-port detach: AF_BRIDGE RTM_DELLINK for still-up idx 5.
	ch <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      linkFor(5, "ge-0-0-0", true),
	}
	// 2. Subsequent ordinary link update (still oper-up) + sentinel link to
	// synchronize delivery order without sleeping arbitrarily.
	ch <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      linkFor(5, "ge-0-0-0", true),
	}
	ch <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      linkFor(99, "sentinel0", true),
	}

	waitCond("sentinel0 processed", func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		_, ok := tracker.prevOper[99]
		return ok
	})

	tracker.mu.Lock()
	oper5, ok5 := tracker.prevOper[5]
	changed5 := tracker.changed[5]
	tracker.mu.Unlock()
	if !ok5 || oper5 != 1 {
		t.Fatalf("AF_BRIDGE RTM_DELLINK retired/altered idx 5: ok=%v oper=%d, want ok=true oper=1", ok5, oper5)
	}
	if changed5 != 0 {
		t.Fatalf("AF_BRIDGE RTM_DELLINK + RTM_NEWLINK restamped ifLastChange for idx 5: got %d, want 0", changed5)
	}

	mu.Lock()
	for _, tr := range traps {
		if tr == "ge-0-0-0:down" || tr == "ge-0-0-0:up" {
			t.Fatalf("unexpected trap %q emitted on AF_BRIDGE bridge-port detach", tr)
		}
	}
	mu.Unlock()

	// 3. Positive control: genuine AF_UNSPEC RTM_DELLINK must still retire idx 5
	// and emit a single linkDown trap.
	ch <- netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      linkFor(5, "ge-0-0-0", false),
	}
	waitCond("genuine RTM_DELLINK retires idx 5", func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		_, ok := tracker.prevOper[5]
		return !ok
	})

	mu.Lock()
	var downs int
	for _, tr := range traps {
		if tr == "ge-0-0-0:down" {
			downs++
		}
	}
	mu.Unlock()
	if downs != 1 {
		t.Fatalf("genuine RTM_DELLINK linkDown count = %d, want 1 (traps=%v)", downs, traps)
	}
}
