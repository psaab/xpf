package ddns

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestSurfaceACheckIPContinuationCursorWithdrawAndForceRefresh19763(t *testing.T) {
	fu := newPerFQDNUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, fu, func() time.Time { return now })
	m.setScopeMinTimeoutForTest(100 * time.Millisecond)

	const numScopes = 8
	scopes := make([]SurfaceAScope, numScopes)
	addrs := make(map[string]string, numScopes)
	for i := range numScopes {
		fqdn := fmt.Sprintf("s%02d.example.net", i)
		sc := surfaceAScope(fqdn, FamilyV4, 0)
		sc.Source = AddressSourceCheckIP
		scopes[i] = sc
		addrs[fqdn] = fmt.Sprintf("198.51.100.%d", i+1)
	}
	goneScope := surfaceAScope("gone.example.net", FamilyV4, 0)
	goneScope.Source = AddressSourceCheckIP

	// Seed all 8 scopes + 1 soon-to-be-removed scope cleanly without tight deadline.
	seedScopes := append(append([]SurfaceAScope(nil), scopes...), goneScope)
	seedObs := func(_ context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		addr := addrs[sc.FQDN]
		if sc.FQDN == goneScope.FQDN {
			addr = "203.0.113.99"
		}
		return AddressObservation{Addr: netip.MustParseAddr(addr)}, true
	}
	if err := m.Reconcile(context.Background(), seedScopes, seedObs, nil, nil); err != nil {
		t.Fatalf("seed Reconcile: %v", err)
	}
	fu.mu.Lock()
	fu.upserts = nil
	fu.deletes = nil
	fu.mu.Unlock()

	// Change the LAST scope's address and remove gone.example.net from config.
	// Every check-IP observation succeeds in 40ms (< 50ms half of 100ms scope
	// floor, so no observe backoff is ever armed). Under a 170ms pass deadline
	// only ~2-3 observations fit per pass.
	addrs["s07.example.net"] = "198.51.100.207"
	var (
		obsMu    sync.Mutex
		observed = make(map[string]int)
	)
	slowHealthyObs := func(obsCtx context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		select {
		case <-time.After(40 * time.Millisecond):
		case <-obsCtx.Done():
			return AddressObservation{}, false
		}
		obsMu.Lock()
		observed[sc.FQDN]++
		obsMu.Unlock()
		return AddressObservation{Addr: netip.MustParseAddr(addrs[sc.FQDN])}, true
	}

	// Pass 1 must reserve time for Pass 2 so gone.example.net withdraws even
	// though Pass 1 cannot finish all 8 check-IP scopes.
	passCtx1, cancel1 := context.WithTimeout(context.Background(), 240*time.Millisecond)
	_ = m.Reconcile(passCtx1, scopes, slowHealthyObs, nil, nil)
	cancel1()

	fu.mu.Lock()
	gotDeletes := append([]string(nil), fu.deletes...)
	fu.mu.Unlock()
	if len(gotDeletes) != 1 {
		t.Fatalf("Pass 1 deletes = %v, want 1 withdrawal of gone.example.net despite saturated Pass 1", gotDeletes)
	}

	// Across bounded continuation passes, the late changed scope s07.example.net
	// must be reached and updated without waiting for backoff.
	publishedLate := false
	for pass := 2; pass <= 6; pass++ {
		passCtx, cancel := context.WithTimeout(context.Background(), 240*time.Millisecond)
		_ = m.Reconcile(passCtx, scopes, slowHealthyObs, nil, nil)
		cancel()

		fu.mu.Lock()
		for _, u := range fu.upserts {
			if u == "s07.example.net=198.51.100.207" {
				publishedLate = true
			}
		}
		fu.mu.Unlock()
		if publishedLate {
			break
		}
	}
	if !publishedLate {
		fu.mu.Lock()
		ups := append([]string(nil), fu.upserts...)
		fu.mu.Unlock()
		t.Fatalf("late changed scope s07.example.net starved across 6 bounded passes; upserts=%v observed=%v", ups, observed)
	}
	if st := m.Stats(); st.BackedOff != 0 {
		t.Fatalf("expected 0 backed-off scopes (healthy check-IP scenario), got %d", st.BackedOff)
	}

	// Verify ForceRefresh intent is retained for scopes not reached before a
	// pass deadline, and each scope is refreshed exactly once across passes.
	// Reset cursor to head by completing one unbounded pass first.
	if err := m.Reconcile(context.Background(), scopes, seedObs, nil, nil); err != nil {
		t.Fatalf("settle Reconcile: %v", err)
	}
	fu.mu.Lock()
	fu.upserts = nil
	fu.mu.Unlock()

	m.ForceRefresh()
	for pass := 1; pass <= 6; pass++ {
		passCtx, cancel := context.WithTimeout(context.Background(), 240*time.Millisecond)
		_ = m.Reconcile(passCtx, scopes, slowHealthyObs, nil, nil)
		cancel()
		m.mu.Lock()
		rem := len(m.forceRefreshPending)
		m.mu.Unlock()
		if rem == 0 {
			break
		}
	}

	fu.mu.Lock()
	forceUpserts := append([]string(nil), fu.upserts...)
	fu.mu.Unlock()
	counts := make(map[string]int, numScopes)
	for _, u := range forceUpserts {
		counts[u]++
	}
	for i := range numScopes {
		fqdn := fmt.Sprintf("s%02d.example.net", i)
		wantKey := fqdn + "=" + addrs[fqdn]
		if counts[wantKey] != 1 {
			t.Errorf("forced refresh count for %s = %d, want exactly 1 (all=%v)", wantKey, counts[wantKey], forceUpserts)
		}
	}
}
