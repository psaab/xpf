// #5380 / #19867: syncSessionRequestOutcomesLocked mirrors a batch of
// session-sync requests to the Rust helper by dialing the dedicated session
// control socket once PER request. Each request fails in bounded time
// (sessionSyncDialTimeout + sessionSyncRoundtripDeadline), and the batch
// fast-fails on the first transport failure (errSessionHelperUnreachable) while
// explicitly marking every unsent tail request with errSessionSyncNotAttempted.
//
// Driving the production syncSessionRequestOutcomesLocked wrapper directly also
// pins its outer lock drop/reacquire discipline and bounded single restamp
// retry on helper generation churn (#19867).
package userspace

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startHungSessionSocket binds the dedicated session socket and ACCEPTS
// connections but never reads or responds — reproducing a helper whose session
// thread is wedged.
func startHungSessionSocket(t *testing.T, sockPath string) (*atomic.Int32, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen hung session socket: %v", err)
	}
	var mu sync.Mutex
	var held []net.Conn
	var accepts atomic.Int32
	firstAccepted := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			select {
			case firstAccepted <- struct{}{}:
			default:
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	})
	return &accepts, firstAccepted
}

func TestSyncSessionRequestOutcomesLockedFastFailsOnHungHelper5380(t *testing.T) {
	dir, err := os.MkdirTemp("", "x5380")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	controlSock := filepath.Join(dir, "control.sock")
	sessionSock := filepath.Join(dir, "userspace-dp-sessions.sock")
	accepts, _ := startHungSessionSocket(t, sessionSock)

	origDial, origRT := sessionSyncDialTimeout, sessionSyncRoundtripDeadline
	sessionSyncDialTimeout = 150 * time.Millisecond
	sessionSyncRoundtripDeadline = 150 * time.Millisecond
	t.Cleanup(func() {
		sessionSyncDialTimeout = origDial
		sessionSyncRoundtripDeadline = origRT
	})

	m := New()
	m.cfg.ControlSocket = controlSock

	const n = 10
	reqs := make([]SessionSyncRequest, n)
	for i := range reqs {
		reqs[i] = SessionSyncRequest{Operation: "delete"}
	}

	type result struct {
		elapsed      time.Duration
		outcomes     []error
		lockRestored bool
	}
	resCh := make(chan result, 1)
	go func() {
		start := time.Now()
		m.mu.Lock()
		outcomes := m.syncSessionRequestOutcomesLocked(reqs...)
		// m.mu MUST be held on return: TryLock must fail while we hold it.
		lockRestored := !m.mu.TryLock()
		m.mu.Unlock()
		resCh <- result{elapsed: time.Since(start), outcomes: outcomes, lockRestored: lockRestored}
	}()

	const bound = 500 * time.Millisecond
	select {
	case res := <-resCh:
		if res.elapsed > bound {
			t.Fatalf("syncSessionRequestOutcomesLocked took %v for %d hung requests; want <%v (#5380/#19867)",
				res.elapsed, n, bound)
		}
		if !res.lockRestored {
			t.Fatalf("syncSessionRequestOutcomesLocked returned without restoring m.mu")
		}
		if len(res.outcomes) != n {
			t.Fatalf("len(outcomes) = %d, want %d", len(res.outcomes), n)
		}
		if !errors.Is(res.outcomes[0], errSessionHelperUnreachable) {
			t.Fatalf("outcomes[0] = %v, want errSessionHelperUnreachable", res.outcomes[0])
		}
		for i := 1; i < n; i++ {
			if !errors.Is(res.outcomes[i], errSessionSyncNotAttempted) {
				t.Fatalf("outcomes[%d] = %v, want errSessionSyncNotAttempted", i, res.outcomes[i])
			}
		}
		if got := accepts.Load(); got != 1 {
			t.Fatalf("hung helper accepted %d connections, want 1", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("syncSessionRequestOutcomesLocked did not return within 5s for %d hung requests (#5380/#19867)", n)
	}
}

// #19867: pin the live outcomes wrapper's lock-drop, single bounded restamp on
// helper replacement, and bounded deadline when the replacement helper is also hung.
func TestSyncSessionRequestOutcomesLockedBoundedSingleRestamp19867(t *testing.T) {
	origDial, origRT := sessionSyncDialTimeout, sessionSyncRoundtripDeadline
	sessionSyncDialTimeout = 150 * time.Millisecond
	sessionSyncRoundtripDeadline = 150 * time.Millisecond
	t.Cleanup(func() {
		sessionSyncDialTimeout = origDial
		sessionSyncRoundtripDeadline = origRT
	})

	t.Run("restamps_once_and_recovers_on_healthy_replacement", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "x19867a")
		if err != nil {
			t.Fatalf("mkdtemp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })

		controlSock := filepath.Join(dir, "control.sock")
		sessionSock := filepath.Join(dir, "userspace-dp-sessions.sock")

		ln, err := net.Listen("unix", sessionSock)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		firstAccepted := make(chan struct{}, 1)
		replacementReady := make(chan struct{})
		var mu sync.Mutex
		var seen []SessionSyncRequest
		var connSeq atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				seq := connSeq.Add(1)
				go func(seq int32, conn net.Conn) {
					defer conn.Close()
					if seq == 1 {
						// First attempt hits old helper: notify churn trigger and stall past deadline.
						select {
						case firstAccepted <- struct{}{}:
						default:
						}
						<-replacementReady
						time.Sleep(250 * time.Millisecond)
						return
					}
					var req ControlRequest
					if json.NewDecoder(conn).Decode(&req) != nil {
						return
					}
					if req.SessionSync != nil {
						mu.Lock()
						seen = append(seen, *req.SessionSync)
						mu.Unlock()
					}
					_ = json.NewEncoder(conn).Encode(ControlResponse{OK: true})
				}(seq, c)
			}
		}()

		m := New()
		m.cfg.ControlSocket = controlSock
		m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
		m.procGen = 1

		const n = 3
		reqs := make([]SessionSyncRequest, n)
		for i := range reqs {
			reqs[i] = SessionSyncRequest{Operation: "delete"}
		}

		// Simulate helper replacement while syncSessionRequestOutcomesLocked has dropped m.mu.
		go func() {
			<-firstAccepted
			m.mu.Lock()
			m.procGen = 2
			m.mu.Unlock()
			close(replacementReady)
		}()

		m.mu.Lock()
		outcomes := m.syncSessionRequestOutcomesLocked(reqs...)
		lockRestored := !m.mu.TryLock()
		m.mu.Unlock()

		if !lockRestored {
			t.Fatalf("m.mu was not restored after restamp retry")
		}
		if len(outcomes) != n {
			t.Fatalf("len(outcomes) = %d, want %d", len(outcomes), n)
		}
		for i, o := range outcomes {
			if o != nil {
				t.Fatalf("outcomes[%d] = %v, want nil after replacement helper recovery", i, o)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if len(seen) != n {
			t.Fatalf("replacement helper saw %d requests, want %d (single bounded restamp)", len(seen), n)
		}
		for i, req := range seen {
			if req.HelperEpoch != 2 {
				t.Fatalf("request %d HelperEpoch = %d, want restamped 2", i, req.HelperEpoch)
			}
		}
	})

	t.Run("bounded_single_restamp_when_replacement_also_hung", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "x19867b")
		if err != nil {
			t.Fatalf("mkdtemp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })

		controlSock := filepath.Join(dir, "control.sock")
		sessionSock := filepath.Join(dir, "userspace-dp-sessions.sock")
		accepts, firstAccepted := startHungSessionSocket(t, sessionSock)

		m := New()
		m.cfg.ControlSocket = controlSock
		m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
		m.procGen = 1

		const n = 10
		reqs := make([]SessionSyncRequest, n)
		for i := range reqs {
			reqs[i] = SessionSyncRequest{Operation: "delete"}
		}

		go func() {
			<-firstAccepted
			m.mu.Lock()
			m.procGen = 2
			m.mu.Unlock()
		}()

		start := time.Now()
		m.mu.Lock()
		outcomes := m.syncSessionRequestOutcomesLocked(reqs...)
		lockRestored := !m.mu.TryLock()
		m.mu.Unlock()
		elapsed := time.Since(start)

		if !lockRestored {
			t.Fatalf("m.mu was not restored on hung replacement")
		}
		// At most 2 deadlines (initial + 1 restamp), well under n * 150ms = 1.5s.
		if elapsed > 900*time.Millisecond {
			t.Fatalf("hung initial + hung replacement took %v, want <900ms (single bounded restamp)", elapsed)
		}
		if got := accepts.Load(); got != 2 {
			t.Fatalf("hung helper accepted %d connections, want 2 (1 initial + 1 restamp)", got)
		}
		if !errors.Is(outcomes[0], errSessionHelperUnreachable) {
			t.Fatalf("outcomes[0] = %v, want errSessionHelperUnreachable", outcomes[0])
		}
		for i := 1; i < n; i++ {
			if !errors.Is(outcomes[i], errSessionSyncNotAttempted) {
				t.Fatalf("outcomes[%d] = %v, want errSessionSyncNotAttempted", i, outcomes[i])
			}
		}
	})
}
