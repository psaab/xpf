package fabricsegment

import (
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedTransition20821 struct {
	parent string
	raised bool
	detail string
}

func newClockedMonitor20821(start time.Time) (*Monitor, func(time.Time), func() []recordedTransition20821) {
	var mu sync.Mutex
	cur := start
	var events []recordedTransition20821

	mon := NewMonitor(nil)
	mon.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	mon.transition = func(link Link, raised bool, detail string) {
		mu.Lock()
		events = append(events, recordedTransition20821{
			parent: link.Parent,
			raised: raised,
			detail: detail,
		})
		mu.Unlock()
	}
	setNow := func(ts time.Time) {
		mu.Lock()
		cur = ts
		mu.Unlock()
	}
	snapshot := func() []recordedTransition20821 {
		mu.Lock()
		defer mu.Unlock()
		out := make([]recordedTransition20821, len(events))
		copy(out, events)
		return out
	}
	return mon, setNow, snapshot
}

// TestUnarmedPendingConflictExpiresOnObservation20821 verifies that unarmed
// pending peer-MAC conflicts expire on observation past AlarmHold independent
// of whether Alarms() was polled in between, coalesce within AlarmHold, and
// free expired slots in the bounded pendingConflicts map (#20821).
func TestUnarmedPendingConflictExpiresOnObservation20821(t *testing.T) {
	t0 := time.Unix(8_000_000, 0)
	pinned := mac(t, "02:aa:bb:cc:dd:01")
	intruder := mac(t, "18:e8:29:2c:13:7a")

	t.Run("polling_independent_past_hold", func(t *testing.T) {
		monNoPoll, setNoPoll, eventsNoPoll := newClockedMonitor20821(t0)
		defer monNoPoll.Stop()
		monWithPoll, setWithPoll, eventsWithPoll := newClockedMonitor20821(t0)
		defer monWithPoll.Stop()

		// Episode 1 at t0 on both monitors.
		monNoPoll.ObservePeerMACConflict("enp1s0", "10.99.13.2", pinned, intruder)
		monWithPoll.ObservePeerMACConflict("enp1s0", "10.99.13.2", pinned, intruder)

		// Advance strictly past AlarmHold.
		t1 := t0.Add(AlarmHold + time.Second)
		setNoPoll(t1)
		setWithPoll(t1)

		// Poll Alarms() ONLY on monWithPoll between episodes.
		if mid := monWithPoll.Alarms(); len(mid) != 0 {
			t.Fatalf("monWithPoll.Alarms() past AlarmHold = %v, want empty", mid)
		}

		// Episode 2 at t1 on both monitors.
		monNoPoll.ObservePeerMACConflict("enp1s0", "10.99.13.2", pinned, intruder)
		monWithPoll.ObservePeerMACConflict("enp1s0", "10.99.13.2", pinned, intruder)

		evNoPoll := eventsNoPoll()
		evWithPoll := eventsWithPoll()
		if !reflect.DeepEqual(evNoPoll, evWithPoll) {
			t.Fatalf("transitions diverged based on intermediate Alarms() poll:\nnoPoll:   %+v\nwithPoll: %+v", evNoPoll, evWithPoll)
		}
		if len(evNoPoll) != 3 {
			t.Fatalf("transitions = %+v, want 3 (raise, clear, raise)", evNoPoll)
		}
		if !evNoPoll[0].raised || evNoPoll[1].raised || evNoPoll[1].detail != ClearConflictHoldExpired || !evNoPoll[2].raised {
			t.Fatalf("unexpected transition sequence: %+v", evNoPoll)
		}

		alarmsNoPoll := monNoPoll.Alarms()
		alarmsWithPoll := monWithPoll.Alarms()
		if !reflect.DeepEqual(alarmsNoPoll, alarmsWithPoll) {
			t.Fatalf("Alarms() diverged:\nnoPoll:   %v\nwithPoll: %v", alarmsNoPoll, alarmsWithPoll)
		}
		if len(alarmsNoPoll) != 1 || !strings.Contains(alarmsNoPoll[0], "1 event(s)") || strings.Contains(alarmsNoPoll[0], "2 event(s)") {
			t.Fatalf("expected fresh 1-event episode, got %v", alarmsNoPoll)
		}
	})

	t.Run("coalesces_within_hold", func(t *testing.T) {
		mon, setNow, events := newClockedMonitor20821(t0)
		defer mon.Stop()

		mon.ObservePeerMACConflict("enp1s0", "10.99.13.2", pinned, intruder)
		setNow(t0.Add(AlarmHold - time.Second))
		mon.ObservePeerMACConflict("enp1s0", "10.99.13.2", pinned, intruder)

		ev := events()
		if len(ev) != 1 || !ev[0].raised {
			t.Fatalf("within-hold observations emitted %+v, want single raise", ev)
		}
		alarms := mon.Alarms()
		if len(alarms) != 1 || !strings.Contains(alarms[0], "2 event(s)") {
			t.Fatalf("within-hold Alarms() = %v, want coalesced 2 event(s)", alarms)
		}
	})

	t.Run("expired_entries_free_bounded_pending_map", func(t *testing.T) {
		mon, setNow, events := newClockedMonitor20821(t0)
		defer mon.Stop()

		for i := 0; i < maxTrackedMACs; i++ {
			comp := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, byte(i >> 8), byte(i)}
			mon.ObservePeerMACConflict(fmt.Sprintf("fab-old-%03d", i), "10.99.13.2", pinned, comp)
		}
		setNow(t0.Add(AlarmHold + time.Second))

		// Without calling Alarms(), a new parent observation must prune expired
		// entries and succeed instead of dropping against maxTrackedMACs.
		mon.ObservePeerMACConflict("fab-new", "10.99.13.2", pinned, intruder)
		alarms := mon.Alarms()
		if len(alarms) != 1 || !strings.Contains(alarms[0], "fab-new") {
			t.Fatalf("Alarms() after expiry-assisted insert = %v, want fab-new", alarms)
		}
		ev := events()
		var sawNewRaise bool
		var clearCount int
		for _, e := range ev {
			if !e.raised && e.detail == ClearConflictHoldExpired {
				clearCount++
			}
			if e.raised && e.parent == "fab-new" {
				sawNewRaise = true
			}
		}
		if clearCount != maxTrackedMACs || !sawNewRaise {
			t.Fatalf("clearCount=%d (want %d), sawNewRaise=%v", clearCount, maxTrackedMACs, sawNewRaise)
		}
	})
}
