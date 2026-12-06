package userspace

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestHelperStatusStalenessUsesStatusAnswersAndBound18689(t *testing.T) {
	m := New()
	now := time.Now()
	m.procGen = 1
	m.liveTrack.reset(1, now, false)
	if age, stale := m.HelperStatusAgeAndStale(); age >= 0 || stale {
		t.Fatalf("before a published status age/stale = %s/%v, want undefined/false", age, stale)
	}
	if age := m.liveTrack.statusAnswerAge(now, false); age >= 0 {
		t.Fatalf("before a status answer statusAnswerAge = %s, want undefined", age)
	}

	// #19492: answered-poll liveness and cache-publication freshness are tracked
	// separately. Answering a status poll updates statusAnswerAge (while an
	// unrelated control answer does not), and neither advances cache publication
	// freshness without a published status.
	m.liveTrack.noteAnsweredStatus(1, now.Add(-helperWedgeMinSpan+time.Second))
	m.liveTrack.noteAnswered(1, now) // an unrelated control answer must not refresh status age
	if age := m.liveTrack.statusAnswerAge(time.Now(), false); helperStatusStale(age) || age < helperWedgeMinSpan-time.Second {
		t.Fatalf("other control answer refreshed statusAnswerAge: %s", age)
	}
	if age, stale := m.HelperStatusAgeAndStale(); age >= 0 || stale {
		t.Fatalf("answered poll without cached status populated publication age: %s stale=%v", age, stale)
	}

	m.mu.Lock()
	m.setLastStatusLocked(ProcessStatus{PID: 4242})
	m.mu.Unlock()
	m.liveTrack.notePublishedStatus(1, now.Add(-helperWedgeMinSpan+time.Second))
	m.liveTrack.noteAnswered(1, now)
	m.liveTrack.noteAnsweredStatus(1, time.Now()) // answered-but-unapplied poll must not refresh cache age
	if age, stale := m.HelperStatusAgeAndStale(); stale || age < helperWedgeMinSpan-time.Second {
		t.Fatalf("unapplied answer refreshed published status age: %s stale=%v", age, stale)
	}
	if helperStatusStale(helperWedgeMinSpan - time.Nanosecond) {
		t.Fatal("status age just below helperWedgeMinSpan is stale")
	}
	if !helperStatusStale(helperWedgeMinSpan) {
		t.Fatal("status age at helperWedgeMinSpan is not stale")
	}
	m.liveTrack.notePublishedStatus(1, time.Now())
	if age, stale := m.HelperStatusAgeAndStale(); age < 0 || stale {
		t.Fatalf("one published status did not clear stale: age=%s stale=%v", age, stale)
	}
	m.liveTrack.retire()
	if age, stale := m.HelperStatusAgeAndStale(); age >= 0 || stale {
		t.Fatalf("retired generation retained status age: age=%s stale=%v", age, stale)
	}
	if age := m.liveTrack.statusAnswerAge(time.Now(), true); age >= 0 {
		t.Fatalf("retired generation retained statusAnswerAge: %s", age)
	}
}

func TestPublishedStartupStatusUsesGenerationAgeBeforeFirstPoll18689(t *testing.T) {
	m := New()
	started := time.Now().Add(-helperWedgeMinSpan - time.Second)
	m.liveTrack.reset(1, started, false)

	if age, stale := m.HelperStatusAgeAndStale(); age >= 0 || stale {
		t.Fatalf("without a cached status age/stale = %s/%v, want undefined/false", age, stale)
	}
	m.mu.Lock()
	m.setLastStatusLocked(ProcessStatus{PID: 4242})
	m.mu.Unlock()

	if age, stale := m.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
		t.Fatalf("startup-ping status age/stale = %s/%v, want stale from generation start", age, stale)
	}
	status, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !status.HelperStatusAgeKnown || !status.HelperStatusStale {
		t.Fatalf("startup-ping status age-known/stale = %v/%v, want known/stale", status.HelperStatusAgeKnown, status.HelperStatusStale)
	}
}

func TestUnexpectedExitRetiresStatusAge18689(t *testing.T) {
	m, cmd, _ := spawnSupervisedChild(t)

	m.mu.Lock()
	gen := m.procGen
	started := time.Now().Add(-2 * helperWedgeMinSpan)
	m.liveTrack.reset(gen, started, false)
	m.setLastStatusLocked(ProcessStatus{PID: 4242})
	staleAt := time.Now().Add(-helperWedgeMinSpan - time.Second)
	m.liveTrack.noteAnsweredStatus(gen, staleAt)
	m.liveTrack.notePublishedStatus(gen, staleAt)
	exited := m.procSup.exited
	m.mu.Unlock()

	if age, stale := m.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
		t.Fatalf("live helper status age/stale = %s/%v, want stale before exit", age, stale)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	awaitSupervisor(t, m, exited)
	if age, stale := m.HelperStatusAgeAndStale(); age >= 0 || stale {
		t.Fatalf("departed helper status age/stale = %s/%v, want undefined/false", age, stale)
	}
	if age := m.liveTrack.statusAnswerAge(time.Now(), false); age >= 0 {
		t.Fatalf("departed helper statusAnswerAge = %s, want undefined", age)
	}

	m.mu.Lock()
	m.procGen = gen + 1
	m.liveTrack.reset(gen+1, time.Now(), false)
	m.mu.Unlock()
	if age, stale := m.HelperStatusAgeAndStale(); age >= 0 || stale {
		t.Fatalf("restart before its first publication retained status age: %s/%v, want undefined/false", age, stale)
	}
	m.mu.Lock()
	published := ProcessStatus{PID: 5151}
	m.recordHelperStatusLocked(&published)
	m.mu.Unlock()
	if age, stale := m.HelperStatusAgeAndStale(); age < 0 || stale {
		t.Fatalf("restart's first published status age/stale = %s/%v, want fresh", age, stale)
	}
}

func TestStatusPollAnswersClearStalenessBeforePublicationFence18689(t *testing.T) {
	oldInterval := statusLoopInterval
	statusLoopInterval = 5 * time.Millisecond
	t.Cleanup(func() { statusLoopInterval = oldInterval })

	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "success"},
		{name: "answered_decode_error", err: &statusDecodeError{cause: errors.New("bad status")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := stalePollManager16653(t)
			m.liveTrack.reset(m.procGen, time.Now().Add(-helperWedgeMinSpan-time.Second), false)
			m.mu.Lock()
			m.setLastStatusLocked(ProcessStatus{PID: 4242})
			m.mu.Unlock()
			if status, err := m.Status(); err != nil || !status.HelperStatusStale {
				t.Fatalf("before poll status stale=%v err=%v, want stale", status.HelperStatusStale, err)
			}

			entered := make(chan struct{})
			release := make(chan struct{})
			var calls atomic.Int32
			m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
				if req.Type != "status" {
					return nil
				}
				if calls.Add(1) != 1 {
					return errors.New("later poll is silent")
				}
				close(entered)
				<-release
				if tc.err != nil {
					return tc.err
				}
				*status = *readyHelperStatus()
				status.PID = 5151
				return nil
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				m.statusLoop(ctx, false)
			}()
			t.Cleanup(func() {
				cancel()
				select {
				case <-release:
				default:
					close(release)
				}
				<-done
			})
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("status poll did not enter hook")
			}

			// Simulate a concurrent status mutation while the poll is off-lock.
			// The reply below is fenced from cache publication: it must still
			// update the lock-free answered-status clock before waiting on m.mu
			// (#18689), while NOT clearing cache-publication staleness for the
			// frozen cached status (#19492).
			m.mu.Lock()
			m.setLastStatusLocked(ProcessStatus{PID: 4242})
			close(release)

			deadline := time.Now().Add(2 * time.Second)
			answeredFresh := false
			for time.Now().Before(deadline) {
				if age := m.liveTrack.statusAnswerAge(time.Now(), true); age >= 0 && !helperStatusStale(age) {
					answeredFresh = true
					break
				}
				time.Sleep(time.Millisecond)
			}
			m.mu.Unlock()
			if !answeredFresh {
				t.Fatal("answered status poll did not refresh statusAnswerAge before waiting for m.mu")
			}
			if age, stale := m.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
				t.Fatalf("unapplied/fenced poll cleared cache-publication staleness: age=%s stale=%v, want stale", age, stale)
			}
			status, err := m.Status()
			if err != nil {
				t.Fatal(err)
			}
			if status.PID != 4242 {
				t.Fatalf("fenced poll replaced cached status PID with %d", status.PID)
			}
			if !status.HelperStatusStale || !status.HelperStatusAgeKnown {
				t.Fatalf("frozen cached status view has age-known=%v stale=%v, want known/stale", status.HelperStatusAgeKnown, status.HelperStatusStale)
			}
		})
	}
}

func TestFailedStatusPollDoesNotClearStaleness18689(t *testing.T) {
	oldInterval := statusLoopInterval
	statusLoopInterval = 5 * time.Millisecond
	t.Cleanup(func() { statusLoopInterval = oldInterval })

	m, _ := stalePollManager16653(t)
	m.liveTrack.reset(m.procGen, time.Now().Add(-helperWedgeMinSpan-time.Second), false)
	m.mu.Lock()
	m.setLastStatusLocked(ProcessStatus{PID: 4242})
	m.mu.Unlock()
	entered := make(chan struct{}, 1)
	var calls atomic.Int32
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		if req.Type == "status" && calls.Add(1) == 1 {
			close(entered)
		}
		return errors.New("status transport failed")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.statusLoop(ctx, false)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("status poll did not enter hook")
	}
	time.Sleep(15 * time.Millisecond)
	if age, stale := m.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
		t.Fatalf("failed poll refreshed status age: age=%s stale=%v", age, stale)
	}
	if status, err := m.Status(); err != nil || !status.HelperStatusStale {
		t.Fatalf("status summary view stale=%v err=%v, want stale after failed poll", status.HelperStatusStale, err)
	}
}
