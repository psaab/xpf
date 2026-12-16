package api

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/denyaudit"
)

// TestAuthThrottleDashboardBoundedFanOutZero429AndZeroDenials_20135 pins #20135:
//  1. Driving all 16 authenticated Web UI dashboard endpoints with valid Basic
//     credentials at the dashboard's bounded concurrency (2 per tab, and 4 for
//     two simultaneous tabs) through dynamicAuthMiddleware produces ZERO HTTP
//     429s and ZERO rest_api_auth denial audit increments.
//  2. Under a barrier-synchronized slow verifier (modeling cost-12 bcrypt),
//     4 genuinely overlapping valid Basic requests all enter the verifier
//     simultaneously and succeed (peak=4, 0 refusals), whereas 6 genuinely
//     overlapping valid Basic requests (the unthrottled dashboard burst) exceed
//     the 5-in-flight cap and draw 1 refusal — proving the barrier is non-vacuous.
//  3. Concurrent invalid attempts remain capped at authThrottleAccountFailures (5).
func TestAuthThrottleDashboardBoundedFanOutZero429AndZeroDenials_20135(t *testing.T) {
	srv := &Server{}
	srv.auth.Store(&AuthConfig{
		Users: map[string]string{"operator": "correct-dashboard-pass"},
	})
	slot := srv.newAuthSlot()
	handler := srv.dynamicAuthMiddleware(false, slot, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	dashboardPaths := []string{
		"/api/v1/status",
		"/api/v1/interfaces",
		"/api/v1/rates?window=10m",
		"/api/v1/security/vrrp",
		"/api/v1/security/sessions/summary",
		"/api/v1/security/nat/pools",
		"/api/v1/services/flow-exporters",
		"/api/v1/routing/bgp?type=summary",
		"/api/v1/routing/ospf",
		"/api/v1/routes",
		"/api/v1/state/lb",
		"/api/v1/state/lb/agents",
		"/api/v1/state/forwarding",
		"/api/v1/state/bmp",
		"/api/v1/routing/ephemeral/sources",
		"/api/v1/routing/ephemeral/routes",
	}

	for _, tc := range []struct {
		name        string
		concurrency int
	}{
		{name: "single_tab_cap_2", concurrency: 2},
		{name: "two_tabs_cap_4", concurrency: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			beforeDenials := denyaudit.Total(denyaudit.SurfaceRESTAPIAuthFail)
			sem := make(chan struct{}, tc.concurrency)
			var wg sync.WaitGroup
			var status429, statusOther atomic.Int64
			for _, p := range dashboardPaths {
				wg.Add(1)
				sem <- struct{}{}
				go func(path string) {
					defer wg.Done()
					defer func() { <-sem }()
					req := httptest.NewRequest(http.MethodGet, path, nil)
					req.RemoteAddr = "198.51.100.201:44000"
					req.SetBasicAuth("operator", "correct-dashboard-pass")
					rr := httptest.NewRecorder()
					handler.ServeHTTP(rr, req)
					switch rr.Code {
					case http.StatusOK:
					case http.StatusTooManyRequests:
						status429.Add(1)
					default:
						statusOther.Add(1)
					}
				}(p)
			}
			wg.Wait()
			afterDenials := denyaudit.Total(denyaudit.SurfaceRESTAPIAuthFail)
			if status429.Load() != 0 || statusOther.Load() != 0 {
				t.Fatalf("%s: got 429=%d other=%d, want all 16 HTTP 200", tc.name, status429.Load(), statusOther.Load())
			}
			if got := afterDenials - beforeDenials; got != 0 {
				t.Fatalf("%s: rest_api_auth denials advanced by %d, want 0", tc.name, got)
			}
		})
	}

	// Barrier-synchronized slow verifier proving true simultaneous overlap:
	// 4 overlapping valid requests succeed (0 refusals), while 6 overlapping
	// valid requests hit the 5-in-flight cap and produce 1 refusal.
	runBarrierValidBurst := func(t *testing.T, workers, wantAdmitted, wantRefused int) {
		t.Helper()
		tracker := newAuthFailureTracker(nil)
		entered := make(chan struct{}, workers)
		release := make(chan struct{})
		type outcome struct {
			authorized bool
			retry      time.Duration
		}
		results := make(chan outcome, workers)
		var current, peak atomic.Int64
		check := func(AuthConfig, bool, *http.Request) (bool, string, bool) {
			n := current.Add(1)
			for {
				prev := peak.Load()
				if n <= prev || peak.CompareAndSwap(prev, n) {
					break
				}
			}
			entered <- struct{}{}
			<-release
			current.Add(-1)
			return true, "basic:operator", false
		}
		for range workers {
			go func() {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
				r.RemoteAddr = "198.51.100.203:44000"
				r.SetBasicAuth("operator", "correct-dashboard-pass")
				authOK, retry := throttledAuthCheckWithCheck(tracker, AuthConfig{}, true, r, check)
				results <- outcome{authorized: authOK, retry: retry}
			}()
		}
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for i := range wantAdmitted {
			select {
			case <-entered:
			case <-timer.C:
				close(release)
				t.Fatalf("only %d/%d workers entered slow verifier", i, wantAdmitted)
			}
		}
		refused := 0
		for i := range wantRefused {
			select {
			case out := <-results:
				if out.authorized || out.retry <= 0 {
					close(release)
					t.Fatalf("over-cap worker %d = %+v, want refused with retry-after > 0", i, out)
				}
				refused++
			case <-timer.C:
				close(release)
				t.Fatalf("only %d/%d over-cap workers refused before release", i, wantRefused)
			}
		}
		close(release)
		admittedOK := 0
		for range wantAdmitted {
			out := <-results
			if !out.authorized || out.retry != 0 {
				t.Fatalf("admitted valid worker = %+v, want authorized=true retry=0", out)
			}
			admittedOK++
		}
		if peak.Load() != int64(wantAdmitted) || admittedOK != wantAdmitted || refused != wantRefused {
			t.Fatalf("barrier burst(%d): peak=%d ok=%d refused=%d, want peak=%d ok=%d refused=%d",
				workers, peak.Load(), admittedOK, refused, wantAdmitted, wantAdmitted, wantRefused)
		}
	}

	t.Run("barrier_4_overlapping_valid_succeed", func(t *testing.T) {
		runBarrierValidBurst(t, 4, 4, 0)
	})
	t.Run("barrier_6_overlapping_valid_refuses_sixth", func(t *testing.T) {
		runBarrierValidBurst(t, 6, authThrottleAccountFailures, 1)
	})

	// Verify the anti-brute-force concurrent verifier cap remains intact at 5.
	tracker := newAuthFailureTracker(nil)
	entered := make(chan struct{}, authThrottleAccountFailures+4)
	release := make(chan struct{})
	var current, peak atomic.Int64
	check := func(AuthConfig, bool, *http.Request) (bool, string, bool) {
		n := current.Add(1)
		for {
			prev := peak.Load()
			if n <= prev || peak.CompareAndSwap(prev, n) {
				break
			}
		}
		entered <- struct{}{}
		<-release
		current.Add(-1)
		return false, "", true
	}
	results := make(chan time.Duration, authThrottleAccountFailures+4)
	for range authThrottleAccountFailures + 4 {
		go func() {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
			r.RemoteAddr = "198.51.100.202:44000"
			r.SetBasicAuth("operator", "wrong-pass")
			_, retry := throttledAuthCheckWithCheck(tracker, AuthConfig{}, true, r, check)
			results <- retry
		}()
	}
	for range authThrottleAccountFailures {
		<-entered
	}
	refused := 0
	for range 4 {
		if retry := <-results; retry > 0 {
			refused++
		}
	}
	close(release)
	for range authThrottleAccountFailures {
		<-results
	}
	if peak.Load() != int64(authThrottleAccountFailures) || refused != 4 {
		t.Fatalf("anti-brute-force cap regressed: peak=%d refused=%d, want peak=%d refused=4",
			peak.Load(), refused, authThrottleAccountFailures)
	}
}
