package feeds

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestAcknowledgeShrinkConvergesOnRotatingFeed19379 is the decisive #19379
// regression: a feed that changes every update-interval previously froze
// permanently after its first refusal because AcknowledgeFeedShrink only armed
// a pending ack for the byte-identical candidate hash, and the next scheduled
// fetch delivered a rotated C1 != C0 that cleared the pending ack and bumped
// the refusal ID. Retaining and installing the exact reviewed candidate C0 on
// ack rebases the epoch immediately so C1 != C0 converges on the next fetch,
// while an unreviewed candidate violating the new epoch is still refused.
func TestAcknowledgeShrinkConvergesOnRotatingFeed19379(t *testing.T) {
	logs := captureShrinkLogs11059(t)
	var updates int
	var historyCallbacks int
	m, server, fs := newShrinkFeed11059(t, "rotating-19379-feed", time.Minute, func() error {
		updates++
		return nil
	})
	m.SetShrinkHighWaterChangedCallback(func() {
		historyCallbacks++
	})
	now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	// 1. Seed 100-prefix epoch E and advance via a 51%-retained non-rebasing rotation.
	originals := epochPrefixes14395(18, 0, 100)
	server.set(epochBody14395(originals), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if updates != 1 || historyCallbacks != 1 {
		t.Fatalf("after seed: updates=%d historyCallbacks=%d, want 1, 1", updates, historyCallbacks)
	}

	step1 := append(append([]string(nil), originals[:51]...), epochPrefixes14395(19, 0, 49)...)
	server.set(epochBody14395(step1), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 100 || m.AllFeeds()[fs.name].ShrinkRefused {
		t.Fatalf("step1 did not install cleanly: prefixes=%d info=%+v", got, m.AllFeeds()[fs.name])
	}

	// 2. Provider rotates to C0 (2% overlap with epoch E) -> refused.
	now = now.Add(30 * time.Second)
	c0 := append(append([]string(nil), originals[:2]...), epochPrefixes14395(19, 0, 49)...)
	c0 = append(c0, epochPrefixes14395(20, 0, 49)...)
	c0Res := mustParse14994(t, epochBody14395(c0))
	m.installSnapshot(fs, c0Res)

	refused := m.AllFeeds()[fs.name]
	if !refused.ShrinkRefused || refused.ShrinkRefusalID != 1 || refused.StaleSince.IsZero() {
		t.Fatalf("C0 was not refused with stale state: %+v", refused)
	}
	updatesBeforeAck := updates
	callbacksBeforeAck := historyCallbacks

	// 3. Operator acknowledges exact candidate C0 -> C0 must install immediately,
	// rebase epoch and durable history, clear refusal/stale state, and publish.
	now = now.Add(15 * time.Second)
	const actor, reason = "operator=alice", "confirmed rotating feed epoch C0"
	if err := m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
		refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
		refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
		actor, reason); err != nil {
		t.Fatalf("AcknowledgeFeedShrink(C0): %v", err)
	}

	afterAck := m.AllFeeds()[fs.name]
	if afterAck.ShrinkRefused || afterAck.ShrinkAckPending || !afterAck.StaleSince.IsZero() || afterAck.LastError != "" {
		t.Fatalf("AcknowledgeFeedShrink(C0) did not clear refusal/stale state immediately: %+v", afterAck)
	}
	if afterAck.Hash != refused.ShrinkCandidateHash || len(m.GetPrefixes(fs.name)) != 100 {
		t.Fatalf("AcknowledgeFeedShrink(C0) did not install exact C0 immediately: hash=%q want=%q count=%d",
			afterAck.Hash, refused.ShrinkCandidateHash, len(m.GetPrefixes(fs.name)))
	}
	if afterAck.ShrinkGuardHighWaterCount != 100 || afterAck.ShrinkGuardHighWaterHash != refused.ShrinkCandidateHash {
		t.Fatalf("AcknowledgeFeedShrink(C0) did not rebase high-water: %+v", afterAck)
	}
	if updates != updatesBeforeAck+1 {
		t.Fatalf("AcknowledgeFeedShrink(C0) did not publish C0: updates=%d want=%d", updates, updatesBeforeAck+1)
	}
	if historyCallbacks != callbacksBeforeAck+1 {
		t.Fatalf("AcknowledgeFeedShrink(C0) did not notify durable history persistence: callbacks=%d want=%d",
			historyCallbacks, callbacksBeforeAck+1)
	}
	snap := m.ShrinkHighWaterSnapshot()
	if len(snap) != 1 || snap[0].EpochHash != refused.ShrinkCandidateHash {
		t.Fatalf("durable snapshot epoch did not rebase to C0: %+v (want EpochHash=%q)", snap, refused.ShrinkCandidateHash)
	}
	if !strings.Contains(logs.String(), "actor=\""+actor+"\"") || !strings.Contains(logs.String(), "reason=\""+reason+"\"") {
		t.Fatalf("audit log omitted actor or reason on immediate ack install:\n%s", logs.String())
	}

	// Advancing past the prior hold-interval must not drop C0 because ack cleared StaleSince.
	now = now.Add(2 * time.Minute)
	m.expireStaleHold(fs)
	if got := len(m.GetPrefixes(fs.name)); got != 100 || m.AllFeeds()[fs.name].HoldDropped {
		t.Fatalf("expireStaleHold dropped acknowledged C0: count=%d info=%+v", got, m.AllFeeds()[fs.name])
	}

	// 4. Next installSnapshot delivers C1 != C0 (provider rotated 1 prefix; 99% overlap
	// with C0, 1% overlap with old epoch E). Must converge cleanly instead of freezing.
	c1 := append(append([]string(nil), c0[1:]...), "198.25.0.1/32")
	c1Res := mustParse14994(t, epochBody14395(c1))
	if c1Res.hash == c0Res.hash {
		t.Fatal("fixture: C1 hash matched C0")
	}
	m.installSnapshot(fs, c1Res)
	afterC1 := m.AllFeeds()[fs.name]
	if afterC1.ShrinkRefused || afterC1.Hash != hashHex14994(c1Res.hash) || len(m.GetPrefixes(fs.name)) != 100 {
		t.Fatalf("rotating feed C1 != C0 failed to converge after ack(C0): info=%+v count=%d", afterC1, len(m.GetPrefixes(fs.name)))
	}

	// 5. Negative security control: an unreviewed candidate C3 that violates the NEW
	// epoch C0 (0% overlap with C0) must still be refused with a new refusal ID and
	// must NEVER be blindly authorized by the prior ack.
	c3 := epochPrefixes14395(30, 0, 100)
	m.installSnapshot(fs, mustParse14994(t, epochBody14395(c3)))
	refusedC3 := m.AllFeeds()[fs.name]
	if !refusedC3.ShrinkRefused || refusedC3.ShrinkRefusalID != refused.ShrinkRefusalID+1 {
		t.Fatalf("unreviewed C3 violating rebased epoch C0 was not refused: %+v", refusedC3)
	}
	if refusedC3.Hash != afterC1.Hash || refusedC3.ShrinkBaselineHash != refused.ShrinkCandidateHash {
		t.Fatalf("C3 refusal altered installed set or wrong epoch baseline: info=%+v wantInstalled=%q wantEpoch=%q",
			refusedC3, afterC1.Hash, refused.ShrinkCandidateHash)
	}
}

// TestAcknowledgeShrinkRotatesCountShrinkAndRejectsUnreviewedDrop19379 covers
// the drastic count-shrink leg: acknowledging a 100->40 shrink installs 40
// immediately so a rotating 40-prefix C1 != C0 installs cleanly, while a later
// unreviewed 40->5 drastic shrink is still refused against the rebased 40 count.
func TestAcknowledgeShrinkRotatesCountShrinkAndRejectsUnreviewedDrop19379(t *testing.T) {
	m, _, fs := newShrinkFeed11059(t, "count-rotate-19379", retainForever, nil)
	m.installSnapshot(fs, mustParse14994(t, shrinkBody11059(100)))

	c0Prefixes := epochPrefixes14395(18, 0, 40)
	c0Res := mustParse14994(t, epochBody14395(c0Prefixes))
	m.installSnapshot(fs, c0Res)
	refused := m.AllFeeds()[fs.name]
	if !refused.ShrinkRefused || refused.ShrinkCandidateOldCount != 100 || refused.ShrinkCandidateNewCount != 40 {
		t.Fatalf("fixture: 100->40 shrink was not refused: %+v", refused)
	}

	if err := m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
		refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
		refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
		"operator=bob", "confirmed shrink to 40 prefixes"); err != nil {
		t.Fatalf("AcknowledgeFeedShrink(40): %v", err)
	}
	if got := len(m.GetPrefixes(fs.name)); got != 40 || m.AllFeeds()[fs.name].ShrinkRefused {
		t.Fatalf("acknowledged 40-prefix shrink did not install immediately: count=%d info=%+v", got, m.AllFeeds()[fs.name])
	}

	// Next fetch rotates 2 prefixes (95% overlap with C0, still 40% of old 100).
	c1Prefixes := append(append([]string(nil), c0Prefixes[2:]...), "198.21.0.1/32", "198.21.0.2/32")
	c1Res := mustParse14994(t, epochBody14395(c1Prefixes))
	m.installSnapshot(fs, c1Res)
	if got := len(m.GetPrefixes(fs.name)); got != 40 || m.AllFeeds()[fs.name].ShrinkRefused || m.AllFeeds()[fs.name].Hash != hashHex14994(c1Res.hash) {
		t.Fatalf("rotating 40-prefix C1 did not install against rebased 40 epoch: count=%d info=%+v", got, m.AllFeeds()[fs.name])
	}

	// Negative control: unreviewed 40->5 drastic shrink is still refused.
	m.installSnapshot(fs, mustParse14994(t, shrinkBody11059(5)))
	afterDrop := m.AllFeeds()[fs.name]
	if !afterDrop.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 40 || afterDrop.ShrinkCandidateOldCount != 40 || afterDrop.ShrinkCandidateNewCount != 5 {
		t.Fatalf("unreviewed 40->5 shrink was not refused against rebased baseline: count=%d info=%+v", len(m.GetPrefixes(fs.name)), afterDrop)
	}
}

// TestAcknowledgeShrinkPostHoldDropAndColdRestartRotating19379 verifies that
// #19379 immediate installation and rotating-feed convergence also hold across
// #12882 post-hold-drop refusals and #14994 cold-restart refusals.
func TestAcknowledgeShrinkPostHoldDropAndColdRestartRotating19379(t *testing.T) {
	t.Run("post_hold_drop_12882", func(t *testing.T) {
		var updates int
		m, _, fs := newShrinkFeed11059(t, "hold-drop-rotate-19379", time.Minute, func() error {
			updates++
			return nil
		})
		now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
		m.now = func() time.Time { return now }

		m.installSnapshot(fs, mustParse14994(t, epochBody14395(epochPrefixes14395(18, 0, 100))))
		c0 := epochPrefixes14395(18, 0, 40)
		m.installSnapshot(fs, mustParse14994(t, epochBody14395(c0)))
		now = now.Add(2 * time.Minute)
		m.expireStaleHold(fs)
		dropped := m.AllFeeds()[fs.name]
		if !dropped.HoldDropped || !dropped.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 0 || updates != 2 {
			t.Fatalf("fixture: post-drop state wrong: count=%d updates=%d info=%+v", len(m.GetPrefixes(fs.name)), updates, dropped)
		}

		if err := m.AcknowledgeFeedShrink(fs.name, dropped.ShrinkRefusalID,
			dropped.ShrinkCandidateHash, dropped.ShrinkBaselineHash,
			dropped.ShrinkCandidateOldCount, dropped.ShrinkCandidateNewCount,
			"operator=alice", "confirmed post-drop candidate C0"); err != nil {
			t.Fatalf("post-drop AcknowledgeFeedShrink(C0): %v", err)
		}
		afterAck := m.AllFeeds()[fs.name]
		if afterAck.HoldDropped || afterAck.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 40 || updates != 3 {
			t.Fatalf("post-drop ack did not install and publish C0 immediately: count=%d updates=%d info=%+v",
				len(m.GetPrefixes(fs.name)), updates, afterAck)
		}

		// Rotating C1 != C0 converges on the next fetch.
		c1 := append(append([]string(nil), c0[1:]...), "198.26.0.1/32")
		c1Res := mustParse14994(t, epochBody14395(c1))
		m.installSnapshot(fs, c1Res)
		if got := len(m.GetPrefixes(fs.name)); got != 40 || m.AllFeeds()[fs.name].ShrinkRefused || m.AllFeeds()[fs.name].Hash != hashHex14994(c1Res.hash) {
			t.Fatalf("post-drop rotating C1 failed to converge: count=%d info=%+v", got, m.AllFeeds()[fs.name])
		}
	})

	t.Run("cold_restart_14994", func(t *testing.T) {
		originals := epochPrefixes14395(18, 0, 100)
		seedRes := mustParse14994(t, epochBody14395(originals))
		snap := []ShrinkHighWater{{
			Name:      "cold-rotate-19379",
			Count:     100,
			Hash:      hashHex14994(seedRes.hash),
			Prefixes:  append([]string(nil), seedRes.prefixes...),
			EpochHash: hashHex14994(seedRes.hash),
		}}
		m2, fs2 := coldManager14994(t, snap, "cold-rotate-19379")

		c0 := epochPrefixes14395(22, 0, 100)
		c0Res := mustParse14994(t, epochBody14395(c0))
		m2.installSnapshot(fs2, c0Res)
		refused := m2.AllFeeds()["cold-rotate-19379"]
		if !refused.ShrinkRefused || len(m2.GetPrefixes("cold-rotate-19379")) != 0 {
			t.Fatalf("fixture: cold-restart disjoint C0 was not refused: count=%d info=%+v", len(m2.GetPrefixes("cold-rotate-19379")), refused)
		}

		if err := m2.AcknowledgeFeedShrink("cold-rotate-19379", refused.ShrinkRefusalID,
			refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
			refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
			"operator=alice", "confirmed cold-restart epoch C0"); err != nil {
			t.Fatalf("cold-restart AcknowledgeFeedShrink(C0): %v", err)
		}
		if got := len(m2.GetPrefixes("cold-rotate-19379")); got != 100 || m2.AllFeeds()["cold-rotate-19379"].ShrinkRefused ||
			m2.AllFeeds()["cold-rotate-19379"].Hash != hashHex14994(c0Res.hash) {
			t.Fatalf("cold-restart ack did not install C0 immediately: count=%d info=%+v", got, m2.AllFeeds()["cold-rotate-19379"])
		}

		c1 := append(append([]string(nil), c0[1:]...), "198.27.0.1/32")
		c1Res := mustParse14994(t, epochBody14395(c1))
		m2.installSnapshot(fs2, c1Res)
		if got := len(m2.GetPrefixes("cold-rotate-19379")); got != 100 || m2.AllFeeds()["cold-rotate-19379"].ShrinkRefused ||
			m2.AllFeeds()["cold-rotate-19379"].Hash != hashHex14994(c1Res.hash) {
			t.Fatalf("cold-restart rotating C1 failed to converge: count=%d info=%+v", got, m2.AllFeeds()["cold-rotate-19379"])
		}
	})
}

// TestAcknowledgeShrinkPreservesMalformedDegradedAndPubDebt19379 checks two
// orthogonal invariants on immediate ack installation:
//  1. #16085 malformed-shrink refusals retain InvalidLines/InvalidSample on
//     immediate install, and subsequent malformed drops remain guarded.
//  2. #5646/#12638 publication debt is recorded when onUpdate rejects the
//     immediate ack install and retried cleanly on the next fetch.
func TestAcknowledgeShrinkPreservesMalformedDegradedAndPubDebt19379(t *testing.T) {
	t.Run("malformed_degraded_16085", func(t *testing.T) {
		m, _, fs := newShrinkFeed11059(t, "malformed-19379", retainForever, nil)
		good := prefixes16085(10)
		m.installSnapshot(fs, mustParse14994(t, body16085(good)))
		m.installSnapshot(fs, mustParse14994(t, body16085(corrupt16085(good, 2, 5, 7))))

		refused := m.AllFeeds()[fs.name]
		if !refused.ShrinkRefused || refused.ShrinkCandidateNewCount != 7 {
			t.Fatalf("fixture: malformed shrink was not refused: %+v", refused)
		}
		if err := m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
			refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
			refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
			"operator=alice", "confirmed degraded 7-prefix set"); err != nil {
			t.Fatalf("AcknowledgeFeedShrink(malformed): %v", err)
		}
		installed := m.AllFeeds()[fs.name]
		if installed.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 7 || !installed.Degraded ||
			installed.InvalidLines != 3 || len(installed.InvalidSample) != 3 {
			t.Fatalf("immediate malformed ack install lost degraded metadata: count=%d info=%+v",
				len(m.GetPrefixes(fs.name)), installed)
		}

		// Subsequent malformed body dropping one of the 7 installed prefixes is still refused.
		installedPrefixes := m.GetPrefixes(fs.name)
		m.installSnapshot(fs, mustParse14994(t, body16085(corrupt16085(installedPrefixes, 0))))
		if after := m.AllFeeds()[fs.name]; !after.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 7 {
			t.Fatalf("subsequent malformed drop was not refused: count=%d info=%+v", len(m.GetPrefixes(fs.name)), after)
		}
	})

	t.Run("publication_debt_retry_5646", func(t *testing.T) {
		var failApply atomic.Bool
		var updates atomic.Int32
		m, _, fs := newShrinkFeed11059(t, "pubdebt-19379", retainForever, func() error {
			updates.Add(1)
			if failApply.Load() {
				return errors.New("simulated dataplane apply rejection")
			}
			return nil
		})
		m.installSnapshot(fs, mustParse14994(t, shrinkBody11059(100)))
		c0Res := mustParse14994(t, shrinkBody11059(40))
		m.installSnapshot(fs, c0Res)
		refused := m.AllFeeds()[fs.name]
		if !refused.ShrinkRefused {
			t.Fatalf("fixture: 100->40 not refused: %+v", refused)
		}

		failApply.Store(true)
		if err := m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
			refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
			refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
			"operator=alice", "confirmed shrink during transient apply failure"); err != nil {
			t.Fatalf("AcknowledgeFeedShrink returned error on rejected apply: %v", err)
		}
		debt := m.AllFeeds()[fs.name]
		if debt.ShrinkRefused || debt.Hash != refused.ShrinkCandidateHash || !debt.PublicationDebt {
			t.Fatalf("rejected ack publish did not record publication debt cleanly: %+v", debt)
		}

		// Next refetch retries publish even when body is identical, clearing debt.
		failApply.Store(false)
		m.installSnapshot(fs, c0Res)
		recovered := m.AllFeeds()[fs.name]
		if recovered.PublicationDebt || recovered.PublishedHash != refused.ShrinkCandidateHash {
			t.Fatalf("next fetch did not clear ack publication debt: %+v", recovered)
		}
		if got := updates.Load(); got != 3 {
			t.Fatalf("onUpdate call count = %d, want 3 (seed, rejected ack, retried fetch)", got)
		}
	})
}

// TestAcknowledgeShrinkRejectsStaleTupleWhenSuperseded19379 verifies that
// retaining refused candidates never relaxes exact-tuple binding: if a newer
// refused candidate C1 supersedes C0 before ack, or a normal acceptable fetch
// clears the refusal, C0's stale tuple is rejected and its retained bytes are
// never installed.
func TestAcknowledgeShrinkRejectsStaleTupleWhenSuperseded19379(t *testing.T) {
	m, _, fs := newShrinkFeed11059(t, "supersede-19379", retainForever, nil)
	m.installSnapshot(fs, mustParse14994(t, shrinkBody11059(100)))

	m.installSnapshot(fs, mustParse14994(t, shrinkBody11059(10)))
	c0Info := m.AllFeeds()[fs.name]
	if !c0Info.ShrinkRefused || c0Info.ShrinkRefusalID != 1 {
		t.Fatalf("fixture: C0 not refused: %+v", c0Info)
	}

	// Provider serves a different refused candidate C1 before operator acks C0.
	m.installSnapshot(fs, mustParse14994(t, shrinkBody11059(8)))
	c1Info := m.AllFeeds()[fs.name]
	if !c1Info.ShrinkRefused || c1Info.ShrinkRefusalID != 2 {
		t.Fatalf("fixture: C1 did not supersede C0: %+v", c1Info)
	}
	if err := m.AcknowledgeFeedShrink(fs.name, c0Info.ShrinkRefusalID,
		c0Info.ShrinkCandidateHash, c0Info.ShrinkBaselineHash,
		c0Info.ShrinkCandidateOldCount, c0Info.ShrinkCandidateNewCount,
		"operator=alice", "stale C0 approval"); err == nil {
		t.Fatal("stale C0 tuple was accepted after C1 superseded it")
	}
	if got := len(m.GetPrefixes(fs.name)); got != 100 {
		t.Fatalf("stale C0 attempt altered installed set: got %d, want 100", got)
	}

	// A normal acceptable candidate (80 >= 50) clears the refusal and its retained body.
	m.installSnapshot(fs, mustParse14994(t, shrinkBody11059(80)))
	if got := len(m.GetPrefixes(fs.name)); got != 80 || m.AllFeeds()[fs.name].ShrinkRefused {
		t.Fatalf("normal candidate did not clear refusal: count=%d info=%+v", got, m.AllFeeds()[fs.name])
	}
	if err := m.AcknowledgeFeedShrink(fs.name, c1Info.ShrinkRefusalID,
		c1Info.ShrinkCandidateHash, c1Info.ShrinkBaselineHash,
		c1Info.ShrinkCandidateOldCount, c1Info.ShrinkCandidateNewCount,
		"operator=alice", "stale C1 approval after recovery"); err == nil {
		t.Fatal("stale C1 tuple was accepted after normal install cleared refusal")
	}
}

// TestAcknowledgeShrinkConcurrentWithFetchNoRace19379 verifies under -race
// (with deterministic channel handshakes, zero sleeps) that when an
// AcknowledgeFeedShrink's onUpdate callback finishes AFTER a concurrent
// installSnapshot has already installed and published a newer rotating
// candidate C1, the slower ack callback never regresses PublishedHash or
// clobbers C1 with spurious PublicationDebt.
func TestAcknowledgeShrinkConcurrentWithFetchNoRace19379(t *testing.T) {
	for _, ackApplyErr := range []error{nil, errors.New("slow ack apply rejected")} {
		name := "ack_apply_ok"
		if ackApplyErr != nil {
			name = "ack_apply_err"
		}
		t.Run(name, func(t *testing.T) {
			var callNum atomic.Int32
			ackInApply := make(chan struct{})
			releaseAckApply := make(chan struct{})

			m, _, fs := newShrinkFeed11059(t, "concurrent-19379", retainForever, func() error {
				switch callNum.Add(1) {
				case 1:
					// Initial seed E.
					return nil
				case 2:
					// AcknowledgeFeedShrink(C0)'s publish — pause here while C1 installs.
					close(ackInApply)
					<-releaseAckApply
					return ackApplyErr
				default:
					// Concurrent C1 publish succeeds while C0's publish is still in flight.
					return nil
				}
			})

			originals := epochPrefixes14395(18, 0, 100)
			m.installSnapshot(fs, mustParse14994(t, epochBody14395(originals)))

			c0 := epochPrefixes14395(20, 0, 100)
			c0Res := mustParse14994(t, epochBody14395(c0))
			m.installSnapshot(fs, c0Res)
			refused := m.AllFeeds()[fs.name]
			if !refused.ShrinkRefused {
				t.Fatalf("fixture: C0 not refused: %+v", refused)
			}

			ackDone := make(chan struct{})
			var ackErr error
			go func() {
				defer close(ackDone)
				ackErr = m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
					refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
					refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
					"operator=alice", "concurrent ack")
			}()

			select {
			case <-ackInApply:
			case <-ackDone:
				t.Fatalf("AcknowledgeFeedShrink returned before invoking onUpdate (err=%v)", ackErr)
			}

			// C0 is already committed and rebased; concurrent fetch delivers C1 (99% of C0).
			c1 := append(append([]string(nil), c0[1:]...), "198.28.0.1/32")
			c1Res := mustParse14994(t, epochBody14395(c1))
			m.installSnapshot(fs, c1Res)

			// Now let C0's slower onUpdate return.
			close(releaseAckApply)
			<-ackDone
			if ackErr != nil {
				t.Fatalf("AcknowledgeFeedShrink failed: %v", ackErr)
			}

			final := m.AllFeeds()[fs.name]
			wantHash := hashHex14994(c1Res.hash)
			if final.Hash != wantHash || final.PublishedHash != wantHash || final.PublicationDebt {
				t.Fatalf("slow ack publish clobbered newer C1 publish state: %+v (want hash/published %q)", final, wantHash)
			}
		})
	}
}

// TestAcknowledgeShrinkPublishGenPreventsSameHashClobber19379 proves that a
// delayed Ack(C0) failure cannot clobber PublicationDebt after a concurrent
// Fetch(C0) with the SAME hash already succeeded: publishGen distinguishes
// the two generations even though fs.hash == H(C0) for both.
func TestAcknowledgeShrinkPublishGenPreventsSameHashClobber19379(t *testing.T) {
	var callNum atomic.Int32
	ackInApply := make(chan struct{})
	releaseAckApply := make(chan struct{})

	m, _, fs := newShrinkFeed11059(t, "samehash-gen-19379", retainForever, func() error {
		switch callNum.Add(1) {
		case 1:
			return nil // seed E
		case 2:
			close(ackInApply)
			<-releaseAckApply
			return errors.New("slow ack(C0) apply rejected")
		default:
			return nil // concurrent fetch(C0) apply succeeds
		}
	})

	originals := epochPrefixes14395(18, 0, 100)
	m.installSnapshot(fs, mustParse14994(t, epochBody14395(originals)))

	c0 := epochPrefixes14395(20, 0, 100)
	c0Res := mustParse14994(t, epochBody14395(c0))
	m.installSnapshot(fs, c0Res)
	refused := m.AllFeeds()[fs.name]
	if !refused.ShrinkRefused {
		t.Fatalf("fixture: C0 not refused: %+v", refused)
	}

	ackDone := make(chan struct{})
	var ackErr error
	go func() {
		defer close(ackDone)
		ackErr = m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
			refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
			refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
			"operator=alice", "same-hash concurrent ack")
	}()

	select {
	case <-ackInApply:
	case <-ackDone:
		t.Fatalf("AcknowledgeFeedShrink returned before invoking onUpdate (err=%v)", ackErr)
	}

	// Concurrent fetch of the SAME C0 hash sees publishedHash != H(C0), publishes, and succeeds.
	m.installSnapshot(fs, c0Res)
	if mid := m.AllFeeds()[fs.name]; mid.PublicationDebt || mid.PublishedHash != refused.ShrinkCandidateHash {
		t.Fatalf("concurrent fetch(C0) did not confirm publish: %+v", mid)
	}

	// Delayed Ack(C0) fails: must NOT clobber the succeeded newer generation with PublicationDebt.
	close(releaseAckApply)
	<-ackDone
	if ackErr != nil {
		t.Fatalf("AcknowledgeFeedShrink failed: %v", ackErr)
	}

	final := m.AllFeeds()[fs.name]
	if final.Hash != refused.ShrinkCandidateHash || final.PublishedHash != refused.ShrinkCandidateHash || final.PublicationDebt {
		t.Fatalf("delayed same-hash Ack(C0) failure clobbered succeeded Fetch(C0): %+v", final)
	}
}

// TestAcknowledgeShrinkPublishGenPreventsABAPubDebtErasure19379 proves that
// publishGen prevents the ABA hazard (Ack(C0) ok delayed across Fetch(C1) ok
// -> Fetch(C0) fail): the stale Ack(C0) ok completion must NOT clear #5646
// PublicationDebt or advance PublishedHash over the failed newer C0 install.
func TestAcknowledgeShrinkPublishGenPreventsABAPubDebtErasure19379(t *testing.T) {
	var callNum atomic.Int32
	ackInApply := make(chan struct{})
	releaseAckApply := make(chan struct{})

	m, _, fs := newShrinkFeed11059(t, "aba-gen-19379", retainForever, func() error {
		switch callNum.Add(1) {
		case 1:
			return nil // seed E
		case 2:
			// Slow Ack(C0) will eventually return nil after ABA.
			close(ackInApply)
			<-releaseAckApply
			return nil
		case 3:
			return nil // Fetch(C1) succeeds
		default:
			return errors.New("Fetch(C0) ABA apply rejected")
		}
	})

	originals := epochPrefixes14395(18, 0, 100)
	m.installSnapshot(fs, mustParse14994(t, epochBody14395(originals)))

	c0 := epochPrefixes14395(20, 0, 100)
	c0Res := mustParse14994(t, epochBody14395(c0))
	m.installSnapshot(fs, c0Res)
	refused := m.AllFeeds()[fs.name]
	if !refused.ShrinkRefused {
		t.Fatalf("fixture: C0 not refused: %+v", refused)
	}

	ackDone := make(chan struct{})
	var ackErr error
	go func() {
		defer close(ackDone)
		ackErr = m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
			refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
			refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
			"operator=alice", "ABA concurrent ack")
	}()

	select {
	case <-ackInApply:
	case <-ackDone:
		t.Fatalf("AcknowledgeFeedShrink returned before invoking onUpdate (err=%v)", ackErr)
	}

	// Step B: C1 (99% of C0) installs and publishes successfully.
	c1 := append(append([]string(nil), c0[1:]...), "198.29.0.1/32")
	c1Res := mustParse14994(t, epochBody14395(c1))
	m.installSnapshot(fs, c1Res)
	c1Hash := hashHex14994(c1Res.hash)
	if mid := m.AllFeeds()[fs.name]; mid.PublishedHash != c1Hash || mid.PublicationDebt {
		t.Fatalf("Step B Fetch(C1) did not confirm publish: %+v", mid)
	}

	// Step A': provider returns to C0, installs C0, but dataplane apply REJECTS it -> PublicationDebt!
	m.installSnapshot(fs, c0Res)
	if beforeRelease := m.AllFeeds()[fs.name]; !beforeRelease.PublicationDebt || beforeRelease.PublishedHash != c1Hash {
		t.Fatalf("Step A' Fetch(C0) rejection did not record publication debt: %+v", beforeRelease)
	}

	// Delayed Ack(C0) now returns nil: must NOT erase Step A''s publication debt.
	close(releaseAckApply)
	<-ackDone
	if ackErr != nil {
		t.Fatalf("AcknowledgeFeedShrink failed: %v", ackErr)
	}

	final := m.AllFeeds()[fs.name]
	if final.Hash != refused.ShrinkCandidateHash || final.PublishedHash != c1Hash || !final.PublicationDebt {
		t.Fatalf("delayed Ack(C0) erased ABA publication debt: %+v (want hash=%q published=%q debt=true)",
			final, refused.ShrinkCandidateHash, c1Hash)
	}
}

// TestAcknowledgeShrinkPublishGenPreventsHoldDropABA19379 verifies the matching
// ABA guard in finishFailure (holdDrop#1 ok delayed across Ack(C0) ok ->
// holdDrop#2 fail): the stale holdDrop#1 ok completion must NOT clear
// holdDrop#2's PublicationDebt or backoff state.
func TestAcknowledgeShrinkPublishGenPreventsHoldDropABA19379(t *testing.T) {
	var callNum atomic.Int32
	drop1InApply := make(chan struct{})
	releaseDrop1Apply := make(chan struct{})

	var clockMu sync.Mutex
	now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)

	m, _, fs := newShrinkFeed11059(t, "holddrop-aba-19379", time.Minute, func() error {
		switch callNum.Add(1) {
		case 1:
			return nil // seed E
		case 2:
			// Slow holdDrop#1 will return nil after Ack(C0) + holdDrop#2 fail.
			close(drop1InApply)
			<-releaseDrop1Apply
			return nil
		case 3:
			return nil // Ack(C0) succeeds
		default:
			return errors.New("holdDrop#2 apply rejected")
		}
	})
	m.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	m.installSnapshot(fs, mustParse14994(t, epochBody14395(epochPrefixes14395(18, 0, 100))))
	c0 := epochPrefixes14395(18, 0, 40)
	c0Res := mustParse14994(t, epochBody14395(c0))
	m.installSnapshot(fs, c0Res)
	refused := m.AllFeeds()[fs.name]
	if !refused.ShrinkRefused {
		t.Fatalf("fixture: C0 not refused: %+v", refused)
	}

	// Expire hold#1 in a goroutine so its onUpdate pauses mid-flight.
	advance(2 * time.Minute)
	drop1Done := make(chan struct{})
	go func() {
		defer close(drop1Done)
		m.expireStaleHold(fs)
	}()
	select {
	case <-drop1InApply:
	case <-drop1Done:
		t.Fatal("holdDrop#1 returned before invoking onUpdate")
	}

	// Ack(C0) installs and publishes C0 cleanly.
	if err := m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
		refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
		refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
		"operator=alice", "recover from holdDrop#1"); err != nil {
		t.Fatalf("AcknowledgeFeedShrink(C0): %v", err)
	}
	c0Hash := hashHex14994(c0Res.hash)

	// New failure + holdDrop#2 whose apply is REJECTED -> PublicationDebt on empty target.
	m.recordFailure(fs, errors.New("origin outage"))
	advance(2 * time.Minute)
	m.expireStaleHold(fs)
	if mid := m.AllFeeds()[fs.name]; !mid.HoldDropped || !mid.PublicationDebt || mid.PublishedHash != c0Hash {
		t.Fatalf("holdDrop#2 rejection did not record publication debt: %+v", mid)
	}

	// Delayed holdDrop#1 returns nil: must NOT clear holdDrop#2's debt or advance PublishedHash.
	close(releaseDrop1Apply)
	<-drop1Done

	final := m.AllFeeds()[fs.name]
	if !final.HoldDropped || !final.PublicationDebt || final.PublishedHash != c0Hash {
		t.Fatalf("delayed holdDrop#1 erased holdDrop#2 publication debt: %+v (want holdDropped=true debt=true published=%q)",
			final, c0Hash)
	}
}

// TestAcknowledgeShrinkFailsClosedWhenRetainedBodyMissing19379 verifies that
// AcknowledgeFeedShrink fails closed (returns an error and never arms a
// deferred pending ack) if a refusal somehow lacks a retained candidate body.
func TestAcknowledgeShrinkFailsClosedWhenRetainedBodyMissing19379(t *testing.T) {
	m, _, fs := newShrinkFeed11059(t, "failclosed-19379", retainForever, nil)
	candRes := mustParse14994(t, shrinkBody11059(5))
	baseRes := mustParse14994(t, shrinkBody11059(100))

	m.mu.Lock()
	fs.shrinkRefused = true
	fs.shrinkRefusalID = 1
	fs.shrinkCandidateHash = candRes.hash
	fs.shrinkBaselineHash = baseRes.hash
	fs.shrinkCandidateOldCount = 100
	fs.shrinkCandidateNewCount = 5
	m.mu.Unlock()

	err := m.AcknowledgeFeedShrink(fs.name, 1,
		hashHex14994(candRes.hash), hashHex14994(baseRes.hash),
		100, 5, "operator=alice", "synthetic missing retained body")
	if err == nil {
		t.Fatal("AcknowledgeFeedShrink succeeded without a retained candidate body (expected fail-closed error)")
	}
	info := m.AllFeeds()[fs.name]
	if !info.ShrinkRefused || info.ShrinkAckPending || len(m.GetPrefixes(fs.name)) != 0 {
		t.Fatalf("fail-closed ack mutated refusal/ack/installed state: %+v", info)
	}
}

// TestAcknowledgeShrinkPublishGenPreservesDebtOnReturnToPublishedHash19379
// pins the Seat-2 concurrency invariant: when a feed returns to
// E == publishedHash while an intermediate Ack(B) publish is in flight
// (prevUnpublished -> needsPublish), arming publishUnconfirmed before release
// and bumping publishGen only when needsPublish ensures a concurrent refetch
// of E cannot silently skip publish and cancel the failing E1 generation's
// publication debt.
func TestAcknowledgeShrinkPublishGenPreservesDebtOnReturnToPublishedHash19379(t *testing.T) {
	var callNum atomic.Int32
	ackBInApply := make(chan struct{})
	releaseAckB := make(chan struct{})
	fetchE1InApply := make(chan struct{})
	releaseFetchE1 := make(chan struct{})

	m, _, fs := newShrinkFeed11059(t, "return-published-19379", retainForever, func() error {
		switch callNum.Add(1) {
		case 1:
			return nil // seed E
		case 2:
			// Ack(B) in flight while provider returns to E.
			close(ackBInApply)
			<-releaseAckB
			return nil
		case 3:
			// Fetch(E) #1 pauses in onUpdate and will fail.
			close(fetchE1InApply)
			<-releaseFetchE1
			return errors.New("Fetch(E)#1 apply rejected")
		case 4:
			// Concurrent Fetch(E) #2 must NOT short-circuit; simulate still-failing apply.
			return errors.New("Fetch(E)#2 apply rejected")
		default:
			// Final Fetch(E) #3 retry succeeds and clears debt.
			return nil
		}
	})

	eRes := mustParse14994(t, epochBody14395(epochPrefixes14395(18, 0, 100)))
	m.installSnapshot(fs, eRes)
	eHash := hashHex14994(eRes.hash)

	bRes := mustParse14994(t, epochBody14395(epochPrefixes14395(18, 0, 40)))
	m.installSnapshot(fs, bRes)
	refused := m.AllFeeds()[fs.name]
	if !refused.ShrinkRefused {
		t.Fatalf("fixture: B not refused: %+v", refused)
	}

	ackBDone := make(chan struct{})
	var ackBErr error
	go func() {
		defer close(ackBDone)
		ackBErr = m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
			refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
			refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
			"operator=alice", "intermediate ack B")
	}()
	select {
	case <-ackBInApply:
	case <-ackBDone:
		t.Fatalf("Ack(B) returned before invoking onUpdate (err=%v)", ackBErr)
	}

	// While Ack(B) is in flight, provider returns to E (40 -> 100 growth installs).
	fetchE1Done := make(chan struct{})
	go func() {
		defer close(fetchE1Done)
		m.installSnapshot(fs, eRes)
	}()
	select {
	case <-fetchE1InApply:
	case <-fetchE1Done:
		t.Fatal("Fetch(E)#1 returned before invoking onUpdate")
	}

	// Concurrent refetch of E while Fetch(E)#1 is still paused in onUpdate must
	// still see publication debt (not !needsPublish) and must not cancel debt.
	m.installSnapshot(fs, eRes)

	// Release both paused publishes: Ack(B) returns nil, Fetch(E)#1 returns error.
	close(releaseFetchE1)
	<-fetchE1Done
	close(releaseAckB)
	<-ackBDone
	if ackBErr != nil {
		t.Fatalf("Ack(B) failed: %v", ackBErr)
	}

	afterFail := m.AllFeeds()[fs.name]
	if !afterFail.PublicationDebt || afterFail.Hash != eHash {
		t.Fatalf("concurrent Fetch(E) erased publication debt after return to publishedHash: %+v", afterFail)
	}

	// Subsequent Fetch(E)#3 retries onUpdate and converges cleanly.
	m.installSnapshot(fs, eRes)
	final := m.AllFeeds()[fs.name]
	if final.PublicationDebt || final.Hash != eHash || final.PublishedHash != eHash {
		t.Fatalf("subsequent Fetch(E) did not clear publication debt: %+v", final)
	}
	if got := callNum.Load(); got != 5 {
		t.Fatalf("onUpdate call count = %d, want 5 (seed, Ack(B), E#1, E#2, E#3)", got)
	}
}
