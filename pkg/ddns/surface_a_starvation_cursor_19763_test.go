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
	m.setScopeMinTimeoutForTest(160 * time.Millisecond)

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
	// Every check-IP observation succeeds in 30ms (< 80ms half of 160ms scope
	// floor — 50ms jitter headroom under -race — so no observe backoff is armed).
	// Under a 300ms pass deadline with 160ms minBudget, only ~3-4 observations
	// fit before Pass 1 stops cleanly or hands off to Pass 2.
	addrs["s07.example.net"] = "198.51.100.207"
	var (
		obsMu    sync.Mutex
		observed = make(map[string]int)
	)
	slowHealthyObs := func(obsCtx context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		select {
		case <-time.After(30 * time.Millisecond):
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
	passCtx1, cancel1 := context.WithTimeout(context.Background(), 300*time.Millisecond)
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
		passCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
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
		passCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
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

func TestSurfaceASingleHungCursorScopeAdvancesAndArmsBackoff19763(t *testing.T) {
	fu := newPerFQDNUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, fu, func() time.Time { return now })
	m.setScopeMinTimeoutForTest(120 * time.Millisecond)

	hungScope := surfaceAScope("a-hung.example.net", FamilyV4, 0)
	hungScope.Source = AddressSourceCheckIP
	healthyScope := surfaceAScope("b-healthy.example.net", FamilyV4, 0)
	healthyScope.Source = AddressSourceCheckIP
	goneScope := surfaceAScope("z-gone.example.net", FamilyV4, 0)
	goneScope.Source = AddressSourceCheckIP

	// Seed z-gone so Pass 2 has pending withdrawal work, activating pass1Ctx handoff.
	if err := m.Reconcile(context.Background(), []SurfaceAScope{goneScope}, func(_ context.Context, _ SurfaceAScope) (AddressObservation, bool) {
		return AddressObservation{Addr: netip.MustParseAddr("203.0.113.55")}, true
	}, nil, nil); err != nil {
		t.Fatalf("seed goneScope: %v", err)
	}
	fu.mu.Lock()
	fu.upserts = nil
	fu.deletes = nil
	fu.mu.Unlock()

	// a-hung ignores obsCtx until pass1Ctx expires (simulating a hung check-IP
	// endpoint that consumes the entire Pass 1 window); b-healthy succeeds fast.
	obs := func(obsCtx context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		if sc.FQDN == hungScope.FQDN {
			<-obsCtx.Done()
			// Hold briefly past obsCtx to ensure pass1Ctx also expires when tight.
			time.Sleep(80 * time.Millisecond)
			return AddressObservation{}, false
		}
		return AddressObservation{Addr: netip.MustParseAddr("198.51.100.42")}, true
	}

	// Pass 1: pass1Ctx handoff fires while a-hung is the sole attempted scope.
	// Outer ctx is still alive so observe backoff MUST arm, AND pass1Cursor
	// MUST advance past a-hung instead of wedging on it.
	passCtx1, cancel1 := context.WithTimeout(context.Background(), 260*time.Millisecond)
	_ = m.Reconcile(passCtx1, []SurfaceAScope{hungScope, healthyScope}, obs, nil, nil)
	cancel1()

	m.mu.Lock()
	rtHung := m.runtime[hungScope.scopeID()]
	armedBackoff := rtHung != nil && !rtHung.observeNextEligible.IsZero()
	cursor := m.pass1Cursor
	hasCursor := m.hasPass1Cursor
	m.mu.Unlock()
	if !armedBackoff {
		t.Fatal("hung check-IP scope did not arm observe backoff under pass1Ctx handoff")
	}
	if hasCursor && cursor == hungScope.effectiveKey() {
		t.Fatalf("pass1Cursor wedged on single hung cursor scope %+v", cursor)
	}

	// Pass 2: healthy scope must publish cleanly.
	passCtx2, cancel2 := context.WithTimeout(context.Background(), 260*time.Millisecond)
	_ = m.Reconcile(passCtx2, []SurfaceAScope{hungScope, healthyScope}, obs, nil, nil)
	cancel2()

	fu.mu.Lock()
	ups := append([]string(nil), fu.upserts...)
	fu.mu.Unlock()
	foundHealthy := false
	for _, u := range ups {
		if u == "b-healthy.example.net=198.51.100.42" {
			foundHealthy = true
		}
	}
	if !foundHealthy {
		t.Fatalf("healthy scope starved behind single hung cursor scope; upserts=%v", ups)
	}
}

func TestSurfaceAPass1StartIndexMatchesDaemonSortOrder19763(t *testing.T) {
	// Daemon sorts scopes by (Interface, Unit, Family, PolicyID, FQDN):
	// ge-0/0/0.0 inet, ge-0/0/0.0 inet6, ge-0/0/1.0 inet.
	mk := func(iface string, unit int, fam Family, fqdn string) SurfaceAScope {
		return SurfaceAScope{
			Key: ScopeKey{
				Interface: iface,
				Unit:      unit,
				Family:    fam,
				PolicyID:  "prov",
				FQDN:      fqdn,
			},
			FQDN: fqdn,
		}
	}
	s0 := mk("ge-0/0/0", 0, FamilyV4, "a.example.net")
	s1 := mk("ge-0/0/0", 0, FamilyV6, "b.example.net")
	s2 := mk("ge-0/0/1", 0, FamilyV4, "c.example.net")

	// When cursor pointed at s1 (ge-0/0/0.0 inet6) and s1 is removed, start
	// index must advance to s2 (ge-0/0/1.0 inet, index 1), NOT reset to s0 (0).
	remaining := []SurfaceAScope{s0, s2}
	if got := surfaceAPass1StartIndex(remaining, s1.effectiveKey(), true); got != 1 {
		t.Fatalf("surfaceAPass1StartIndex after removing middle v6 scope = %d, want 1 (ge-0/0/1.0 inet)", got)
	}
}
