package eventengine

import (
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/rpm"
)

func TestVerdictEvictionCannotReviveSupersededActionOnHAPromotion19754(t *testing.T) {
	restorePol := &config.EventPolicy{
		Name:   "restore-wan1",
		Events: []string{"ping_test_completed"},
		AttributesMatch: []string{
			"ping_test_completed.test-owner matches ^wan$",
			"ping_test_completed.test-name matches ^primary$",
		},
		ThenCommands: []string{"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1"},
	}

	e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{restorePol})
	defer e.Close()

	// Park the HA publication gate (standby).
	e.SetPublishEnabled(false)

	// Step 1: recovery arrives and queues a restore action parked on the HA gate.
	e.HandleEvent(probeEvent19381("ping_test_completed", "wan", "primary"))
	waitFor(t, "restore action dequeued and parked on HA gate", func() bool {
		return e.Stats().QueueDepth == 0
	})

	// Step 2: opposing failure arrives for the same probe while standby.
	e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))

	// Step 3: 4,096 distinct unrelated probes report completions while the HA
	// gate stays closed, evicting ("wan", "primary") from byProbe.
	for i := range maxTrackedProbeVerdicts {
		e.HandleEvent(rpm.Event{
			Name:      "ping_test_completed",
			TestOwner: "other",
			TestName:  fmt.Sprintf("probe-%d", i),
		})
	}

	e.mu.Lock()
	if got := len(e.verdicts.byProbe); got != maxTrackedProbeVerdicts {
		e.mu.Unlock()
		t.Fatalf("len(byProbe) = %d, want cap %d", got, maxTrackedProbeVerdicts)
	}
	if _, exists := e.verdicts.byProbe[probeVerdictKey{owner: "wan", test: "primary"}]; exists {
		e.mu.Unlock()
		t.Fatal("expected (wan, primary) to be evicted after 4096 distinct probes")
	}
	e.mu.Unlock()

	// Step 4: HA promotion opens the publication gate. The evicted opposing
	// verdict must NOT revive the stale restore action.
	e.SetPublishEnabled(true)

	waitFor(t, "superseded restore dropped stale after eviction", func() bool {
		return e.Stats().DroppedStale >= 1
	})
	if st := e.Stats(); st.Committed != 0 {
		t.Fatalf("stale restore committed after verdict eviction: stats=%+v", st)
	}
	if hasStaticRoute19381(s, "198.51.100.0/24") {
		t.Fatal("stale restore route was committed after HA promotion despite opposing failure")
	}
}

func TestVerdictEvictionReinsertAndUnrelatedControl19754(t *testing.T) {
	e := New(nil, nil)
	defer e.Close()

	e.mu.Lock()
	defer e.mu.Unlock()

	// Seed an older unrelated probe (seq 1) that will be evicted first.
	e.recordProbeVerdictLocked(probeEvent19381("ping_test_completed", "old", "drop"))

	// Record recovery (seq 2) then opposing failure (seq 3) for target probe.
	seqOldRestore := e.recordProbeVerdictLocked(probeEvent19381("ping_test_completed", "wan", "p1"))
	e.recordProbeVerdictLocked(probeEvent19381("ping_test_failed", "wan", "p1"))

	// Record an unrelated healthy probe (seq 4) that will NOT be evicted when
	// only 1 entry is displaced, then later keep a fresh probe past eviction.
	// Fill up to cap (4096 - 2 already present = 4094 more).
	for i := range maxTrackedProbeVerdicts - 2 {
		e.recordProbeVerdictLocked(probeEvent19381("ping_test_completed", "fill", fmt.Sprintf("t-%d", i)))
	}
	// Evict "old/drop" (unrelated eviction): "wan/p1" is still present, and a
	// newly inserted "live/keep" probe must NOT be treated as superseded.
	seqKeep := e.recordProbeVerdictLocked(probeEvent19381("ping_test_completed", "live", "keep"))
	if e.isVerdictSupersededLocked("ping_test_completed", "live", "keep", seqKeep) {
		t.Fatal("unrelated eviction falsely invalidated live/keep")
	}

	// Now evict "wan/p1" by inserting one more distinct probe.
	e.recordProbeVerdictLocked(probeEvent19381("ping_test_completed", "fill", "evict-p1"))
	if _, ok := e.verdicts.byProbe[probeVerdictKey{owner: "wan", test: "p1"}]; ok {
		t.Fatal("expected wan/p1 to be evicted")
	}
	if !e.isVerdictSupersededLocked("ping_test_completed", "wan", "p1", seqOldRestore) {
		t.Fatal("absent evicted entry returned not-superseded for old restore")
	}

	// Re-inserting wan/p1 with a new completion must keep seqOldRestore
	// superseded while allowing the brand-new completion seqNewRestore.
	seqNewRestore := e.recordProbeVerdictLocked(probeEvent19381("ping_test_completed", "wan", "p1"))
	if !e.isVerdictSupersededLocked("ping_test_completed", "wan", "p1", seqOldRestore) {
		t.Fatal("re-inserting wan/p1 revived pre-eviction seqOldRestore")
	}
	if e.isVerdictSupersededLocked("ping_test_completed", "wan", "p1", seqNewRestore) {
		t.Fatal("fresh post-eviction completion seqNewRestore was falsely superseded")
	}
}
