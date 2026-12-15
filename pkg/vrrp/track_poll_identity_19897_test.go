package vrrp

import (
	"sync"
	"testing"
	"time"
)

// #19897: fallback polling (pollTrackedLinks) releases m.mu before linkState
// I/O. If UpdateInstances edits an instance from tracking link A to link B
// (or A -> B -> A) while A's poll is paused in linkState, the stale A
// observation must NOT overwrite B's seeded state, while an unchanged instance
// still tracking A must receive A's polled state.

func TestFallbackPollStaleLinkStateCannotClobberNewTrackedLink_19897(t *testing.T) {
	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	const linkA = "ge-0-0-1"
	const linkB = "ge-0-0-2"

	enteredA := make(chan struct{})
	releaseA := make(chan struct{})
	var enterOnce sync.Once
	var linkAUp sync.Mutex
	aUp := true // initially up during seed; poll observes down

	m.linkState = func(name string) (bool, error) {
		switch name {
		case linkA:
			linkAUp.Lock()
			up := aUp
			linkAUp.Unlock()
			if !up {
				enterOnce.Do(func() { close(enteredA) })
				<-releaseA
			}
			return up, nil
		case linkB:
			return true, nil
		default:
			return true, nil
		}
	}

	editedKey := instanceKey{iface: "ge-0-0-0", groupID: 10, family: "inet"}
	unchangedKey := instanceKey{iface: "ge-0-0-0", groupID: 20, family: "inet"}
	editedVI := seedRunningInstance(m, editedKey, Instance{
		Interface: "ge-0-0-0", Family: "inet", GroupID: 10, Priority: 200,
		TrackInterface: linkA, TrackPriorityCost: 50,
		VirtualAddresses: []string{"10.97.0.1/24"},
	}, 1)
	unchangedVI := seedRunningInstance(m, unchangedKey, Instance{
		Interface: "ge-0-0-0", Family: "inet", GroupID: 20, Priority: 200,
		TrackInterface: linkA, TrackPriorityCost: 50,
		VirtualAddresses: []string{"10.97.0.2/24"},
	}, 1)

	// Mark link A down and start fallback poll; pause inside linkState(linkA).
	linkAUp.Lock()
	aUp = false
	linkAUp.Unlock()

	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		m.pollTrackedLinks()
	}()

	select {
	case <-enteredA:
	case <-time.After(2 * time.Second):
		t.Fatal("pollTrackedLinks did not reach linkState(linkA)")
	}

	// While poll is paused on link A (down), edit editedVI in place to track link B (up).
	if err := m.UpdateInstances([]*Instance{
		{
			Interface: "ge-0-0-0", Family: "inet", GroupID: 10, Priority: 200,
			TrackInterface: linkB, TrackPriorityCost: 50,
			VirtualAddresses: []string{"10.97.0.1/24"},
		},
		{
			Interface: "ge-0-0-0", Family: "inet", GroupID: 20, Priority: 200,
			TrackInterface: linkA, TrackPriorityCost: 50,
			VirtualAddresses: []string{"10.97.0.2/24"},
		},
	}); err != nil {
		close(releaseA)
		t.Fatalf("UpdateInstances A->B edit: %v", err)
	}

	// Confirm B was seeded UP.
	if pri := editedVI.getPriority(); pri != 200 {
		close(releaseA)
		t.Fatalf("editedVI priority after seeding link B = %d, want 200", pri)
	}

	// Release paused poll of link A (down) and wait for completion.
	close(releaseA)
	select {
	case <-pollDone:
	case <-time.After(2 * time.Second):
		t.Fatal("pollTrackedLinks did not complete")
	}

	// Edited instance (now tracking B) must NOT be demoted by stale A poll.
	_, effEdited, editedDown := editedVI.prioritySnapshot()
	if editedDown || effEdited != 200 {
		t.Fatalf("stale poll of link A clobbered link B state: down=%v effective=%d, want false/200",
			editedDown, effEdited)
	}

	// Unchanged instance (still tracking A) MUST receive A's down observation.
	_, effUnchanged, unchangedDown := unchangedVI.prioritySnapshot()
	if !unchangedDown || effUnchanged != 150 {
		t.Fatalf("unchanged instance tracking link A was not demoted: down=%v effective=%d, want true/150",
			unchangedDown, effUnchanged)
	}
}

func TestFallbackPollStaleLinkStateCannotClobberSameNameReplacement_19897(t *testing.T) {
	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	const linkA = "ge-0-0-1"
	const linkB = "ge-0-0-2"

	enteredStaleA := make(chan struct{})
	releaseStaleA := make(chan struct{})
	var mu sync.Mutex
	pollCall := 0

	m.linkState = func(name string) (bool, error) {
		if name == linkB {
			return true, nil
		}
		mu.Lock()
		pollCall++
		call := pollCall
		mu.Unlock()
		if call == 1 {
			// Stale poll observes A as DOWN and pauses.
			close(enteredStaleA)
			<-releaseStaleA
			return false, nil
		}
		// Subsequent seed of A observes A recovered (UP).
		return true, nil
	}

	key := instanceKey{iface: "ge-0-0-0", groupID: 30, family: "inet"}
	vi := seedRunningInstance(m, key, Instance{
		Interface: "ge-0-0-0", Family: "inet", GroupID: 30, Priority: 200,
		TrackInterface: linkA, TrackPriorityCost: 50,
		VirtualAddresses: []string{"10.97.1.1/24"},
	}, 1)

	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		m.pollTrackedLinks()
	}()

	select {
	case <-enteredStaleA:
	case <-time.After(2 * time.Second):
		t.Fatal("pollTrackedLinks did not reach stale linkState(linkA)")
	}

	// Edit A -> B -> A while stale A-down poll is paused.
	if err := m.UpdateInstances([]*Instance{{
		Interface: "ge-0-0-0", Family: "inet", GroupID: 30, Priority: 200,
		TrackInterface: linkB, TrackPriorityCost: 50,
		VirtualAddresses: []string{"10.97.1.1/24"},
	}}); err != nil {
		close(releaseStaleA)
		t.Fatalf("UpdateInstances A->B: %v", err)
	}
	if err := m.UpdateInstances([]*Instance{{
		Interface: "ge-0-0-0", Family: "inet", GroupID: 30, Priority: 200,
		TrackInterface: linkA, TrackPriorityCost: 50,
		VirtualAddresses: []string{"10.97.1.1/24"},
	}}); err != nil {
		close(releaseStaleA)
		t.Fatalf("UpdateInstances B->A: %v", err)
	}

	close(releaseStaleA)
	select {
	case <-pollDone:
	case <-time.After(2 * time.Second):
		t.Fatal("pollTrackedLinks did not complete")
	}

	_, eff, down := vi.prioritySnapshot()
	if down || eff != 200 {
		t.Fatalf("stale A poll clobbered freshly seeded A->B->A replacement: down=%v effective=%d, want false/200",
			down, eff)
	}
}
