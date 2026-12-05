package userspace

import (
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestClearAllHonorsClearAllDeadlinePastSessionRoundtrip19320 pins #19320:
// ClearAllSessions must arm its session-socket round trip with clearAllDeadline
// (30s) rather than the fixed 3s sessionSyncRoundtripDeadline. A fake helper
// delaying mirror_clear_chunk by 4s (past the 3s default session round trip,
// well inside 30s) fails prematurely with errSessionHelperUnreachable before
// the fix and succeeds with helper-confirmed counts after it.
func TestClearAllHonorsClearAllDeadlinePastSessionRoundtrip19320(t *testing.T) {
	m, sessionSock := newClearOnlyManager10512(t)
	ln, err := net.Listen("unix", sessionSock)
	if err != nil {
		t.Fatalf("listen session socket: %v", err)
	}
	stop := make(chan struct{})
	var stopOnce sync.Once
	doStop := func() {
		stopOnce.Do(func() {
			close(stop)
			_ = ln.Close()
		})
	}

	var (
		wg      sync.WaitGroup
		reqMu   sync.Mutex
		gotReq  ControlRequest
		haveReq bool
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req ControlRequest
		if err := json.NewDecoder(conn).Decode(&req); err != nil {
			return
		}
		reqMu.Lock()
		gotReq = req
		haveReq = true
		reqMu.Unlock()
		// Delay 4s: strictly greater than the default 3s
		// sessionSyncRoundtripDeadline, well inside 30s clearAllDeadline.
		select {
		case <-time.After(4 * time.Second):
		case <-stop:
			return
		}
		_ = json.NewEncoder(conn).Encode(ControlResponse{
			OK:                    true,
			SessionMirrorV4Count:  11,
			SessionMirrorV6Count:  9,
			SessionMirrorComplete: true,
		})
	}()
	t.Cleanup(func() {
		doStop()
		wg.Wait()
	})

	start := time.Now()
	v4, v6, err := m.ClearAllSessions()
	elapsed := time.Since(start)
	doStop()
	wg.Wait()

	if err != nil {
		t.Fatalf("ClearAllSessions failed after %v on a 4s clear (inside %v clearAllDeadline): %v",
			elapsed, clearAllDeadline, err)
	}
	reqMu.Lock()
	req := gotReq
	seen := haveReq
	reqMu.Unlock()
	if !seen || req.Type != "sync_session" || req.SessionSync == nil || req.SessionSync.Operation != "mirror_clear_chunk" {
		t.Fatalf("fake session socket saw seen=%v req=%+v, want sync_session mirror_clear_chunk", seen, req)
	}
	if v4 != 11 || v6 != 9 {
		t.Fatalf("counts = (%d, %d), want (11, 9)", v4, v6)
	}
	if elapsed < 3800*time.Millisecond {
		t.Fatalf("ClearAllSessions returned too early (%v), fake delay did not execute", elapsed)
	}
}

// TestClearAllExpiresAtClearAllDeadline19320 pins that shrinking
// clearAllDeadline below sessionSyncRoundtripDeadline actively bounds the
// transport read deadline rather than waiting out the 3s default.
func TestClearAllExpiresAtClearAllDeadline19320(t *testing.T) {
	orig := clearAllDeadline
	clearAllDeadline = 600 * time.Millisecond
	t.Cleanup(func() { clearAllDeadline = orig })

	m, sessionSock := newClearOnlyManager10512(t)
	ln, err := net.Listen("unix", sessionSock)
	if err != nil {
		t.Fatalf("listen session socket: %v", err)
	}
	release := make(chan struct{})
	var releaseOnce sync.Once
	doRelease := func() {
		releaseOnce.Do(func() {
			close(release)
			_ = ln.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req ControlRequest
		if err := json.NewDecoder(conn).Decode(&req); err != nil {
			return
		}
		<-release
	}()
	t.Cleanup(func() {
		doRelease()
		wg.Wait()
	})

	start := time.Now()
	v4, v6, err := m.ClearAllSessions()
	elapsed := time.Since(start)
	if !errors.Is(err, errSessionHelperUnreachable) {
		t.Fatalf("err = %v, want wrapped errSessionHelperUnreachable", err)
	}
	if v4 != 0 || v6 != 0 {
		t.Fatalf("counts = (%d, %d), want (0, 0)", v4, v6)
	}
	if elapsed > 1800*time.Millisecond {
		t.Fatalf("ClearAllSessions took %v against a 600ms clearAllDeadline (transport ignored clearAllDeadline)", elapsed)
	}
}

// TestUpdateHAWatchdogNotBlockedBySlowClearAll19320 pins #19320: a slow
// ClearAllSessions round trip must NOT hold m.sessionMu and starve concurrent
// UpdateHAWatchdog lease refreshes past the 10s HA watchdog lease window.
func TestUpdateHAWatchdogNotBlockedBySlowClearAll19320(t *testing.T) {
	m, sessionSock := newClearOnlyManager10512(t)
	m.haWatchdogMapWrite = func(int, uint64) error { return nil }
	m.mu.Lock()
	m.helperStatusObserved = true
	m.lastStatus.HaSessionRefreshSupported = true
	m.helperHAStatePublished = true
	m.haGroups[1] = HAGroupStatus{RGID: 1, Active: true, WatchdogTimestamp: 100}
	m.haWatchdogHelperInventory = []HAGroupStatus{{RGID: 1, Active: true, WatchdogTimestamp: 100}}
	m.publishHAWatchdogSnapshotLocked()
	m.mu.Unlock()

	ln, err := net.Listen("unix", sessionSock)
	if err != nil {
		t.Fatalf("listen session socket: %v", err)
	}
	clearEntered := make(chan struct{}, 1)
	releaseClear := make(chan struct{})
	haServed := make(chan ControlRequest, 1)

	var releaseOnce sync.Once
	doRelease := func() {
		releaseOnce.Do(func() {
			close(releaseClear)
			_ = ln.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				var req ControlRequest
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				switch {
				case req.Type == "sync_session" && req.SessionSync != nil && req.SessionSync.Operation == "mirror_clear_chunk":
					select {
					case clearEntered <- struct{}{}:
					default:
					}
					<-releaseClear
					_ = json.NewEncoder(c).Encode(ControlResponse{
						OK:                    true,
						SessionMirrorV4Count:  7,
						SessionMirrorV6Count:  5,
						SessionMirrorComplete: true,
					})
				case req.Type == "update_ha_state":
					select {
					case haServed <- req:
					default:
					}
					_ = json.NewEncoder(c).Encode(ControlResponse{OK: true})
				default:
					_ = json.NewEncoder(c).Encode(ControlResponse{OK: false, Error: "unexpected verb"})
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		doRelease()
		wg.Wait()
	})

	type clearResult struct {
		v4, v6 int
		err    error
	}
	clearDone := make(chan clearResult, 1)
	go func() {
		v4, v6, err := m.ClearAllSessions()
		clearDone <- clearResult{v4: v4, v6: v6, err: err}
	}()

	select {
	case <-clearEntered:
	case <-time.After(5 * time.Second):
		doRelease()
		select {
		case <-clearDone:
		case <-time.After(2 * time.Second):
		}
		t.Fatal("fixture: mirror_clear_chunk never reached fake session socket")
	}

	// While ClearAllSessions is actively parked in flight on the session
	// socket, UpdateHAWatchdog must complete promptly without waiting for it.
	haDone := make(chan error, 1)
	go func() {
		haDone <- m.UpdateHAWatchdog(1, 200)
	}()

	select {
	case err := <-haDone:
		if err != nil {
			doRelease()
			select {
			case <-clearDone:
			case <-time.After(2 * time.Second):
			}
			t.Fatalf("UpdateHAWatchdog failed during in-flight ClearAllSessions: %v", err)
		}
	case <-time.After(1 * time.Second):
		doRelease()
		select {
		case <-haDone:
		case <-time.After(2 * time.Second):
		}
		select {
		case <-clearDone:
		case <-time.After(2 * time.Second):
		}
		t.Fatal("UpdateHAWatchdog blocked >1s behind in-flight ClearAllSessions (sessionMu starvation, #19320)")
	}

	select {
	case req := <-haServed:
		if req.HAState == nil || len(req.HAState.Groups) != 1 || req.HAState.Groups[0].WatchdogTimestamp != 200 {
			doRelease()
			select {
			case <-clearDone:
			case <-time.After(2 * time.Second):
			}
			t.Fatalf("unexpected update_ha_state payload: %+v", req)
		}
	default:
		doRelease()
		select {
		case <-clearDone:
		case <-time.After(2 * time.Second):
		}
		t.Fatal("fake session socket never observed update_ha_state")
	}

	doRelease()
	select {
	case res := <-clearDone:
		if res.err != nil {
			t.Fatalf("ClearAllSessions failed after release: %v", res.err)
		}
		if res.v4 != 7 || res.v6 != 5 {
			t.Fatalf("ClearAllSessions counts = (%d, %d), want (7, 5)", res.v4, res.v6)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ClearAllSessions did not finish after release")
	}
}

// TestClearAllQueuedOnClearMuFailsClosedAfterProcessGenBump19320 pins the
// #19320 R1 process-generation fence: a second ClearAllSessions queued behind
// an in-flight clear on m.clearMu across a helper stop/restart must fail closed
// with errSessionHelperUnreachable without dialing the replacement helper.
func TestClearAllQueuedOnClearMuFailsClosedAfterProcessGenBump19320(t *testing.T) {
	m, sessionSock := newClearOnlyManager10512(t)
	ln, err := net.Listen("unix", sessionSock)
	if err != nil {
		t.Fatalf("listen session socket: %v", err)
	}
	firstEntered := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	var accepted atomic.Int64
	var releaseOnce sync.Once
	doRelease := func() {
		releaseOnce.Do(func() {
			// Keep ln open so a missing processGen fence would dial conn 2 and
			// succeed (fail-on-revert); ln is closed only in t.Cleanup.
			close(releaseFirst)
		})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			idx := accepted.Add(1)
			wg.Add(1)
			go func(c net.Conn, connIdx int64) {
				defer wg.Done()
				defer c.Close()
				var req ControlRequest
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				if connIdx == 1 {
					select {
					case firstEntered <- struct{}{}:
					default:
					}
					<-releaseFirst
				}
				_ = json.NewEncoder(c).Encode(ControlResponse{
					OK:                    true,
					SessionMirrorV4Count:  3,
					SessionMirrorV6Count:  2,
					SessionMirrorComplete: true,
				})
			}(conn, idx)
		}
	}()
	t.Cleanup(func() {
		doRelease()
		_ = ln.Close()
		wg.Wait()
	})

	type clearResult struct {
		v4, v6 int
		err    error
	}
	firstDone := make(chan clearResult, 1)
	go func() {
		v4, v6, err := m.ClearAllSessions()
		firstDone <- clearResult{v4: v4, v6: v6, err: err}
	}()

	select {
	case <-firstEntered:
	case <-time.After(5 * time.Second):
		doRelease()
		select {
		case <-firstDone:
		case <-time.After(2 * time.Second):
		}
		t.Fatal("fixture: first clear never reached fake session socket")
	}

	m.mu.Lock()
	opBeforeSecond := m.sessionOperationID
	m.mu.Unlock()

	secondDone := make(chan clearResult, 1)
	go func() {
		v4, v6, err := m.ClearAllSessions()
		secondDone <- clearResult{v4: v4, v6: v6, err: err}
	}()

	// Wait deterministically until the second clear has stamped its mutation
	// and captured the pre-restart processGen under m.mu, then queued on clearMu.
	waitDeadline := time.Now().Add(5 * time.Second)
	for {
		m.mu.Lock()
		stamped := m.sessionOperationID > opBeforeSecond
		m.mu.Unlock()
		if stamped {
			break
		}
		if time.Now().After(waitDeadline) {
			doRelease()
			select {
			case <-firstDone:
			case <-time.After(2 * time.Second):
			}
			select {
			case <-secondDone:
			case <-time.After(2 * time.Second):
			}
			t.Fatal("fixture: second clear never stamped under m.mu")
		}
		time.Sleep(time.Millisecond)
	}

	// Simulate a helper stop/restart retiring the generation while the second
	// clear is queued behind m.clearMu.
	m.haWatchdogProcessGen.Add(1)
	doRelease()

	select {
	case res := <-firstDone:
		if res.err != nil {
			t.Fatalf("first ClearAllSessions failed: %v", res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first ClearAllSessions did not finish after release")
	}

	select {
	case res := <-secondDone:
		if !errors.Is(res.err, errSessionHelperUnreachable) {
			t.Fatalf("queued post-restart ClearAllSessions err = %v, want wrapped errSessionHelperUnreachable", res.err)
		}
		if res.v4 != 0 || res.v6 != 0 {
			t.Fatalf("queued post-restart ClearAllSessions counts = (%d, %d), want (0, 0)", res.v4, res.v6)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second ClearAllSessions did not finish after release")
	}

	if got := accepted.Load(); got != 1 {
		t.Fatalf("fake session socket accepted %d connections, want 1 (stale queued clear must not dial replacement helper)", got)
	}
}
