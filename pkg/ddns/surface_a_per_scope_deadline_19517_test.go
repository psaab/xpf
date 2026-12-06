package ddns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// surface_a_per_scope_deadline_19517_test.go: #19517 fail-on-revert tests.
//
// Surface A reconcile must isolate later-sorted healthy scopes from earlier-
// sorted hung providers (HTTP or RFC 2136) and hung checkip endpoints:
//   - per-scope bounded sub-deadlines derived from the pass context,
//   - checkip backoff gates observe before burning another external probe,
//   - fresh m.now() per scope + jitter decorrelates error backoffs,
//   - an already-expired/cancelled pass context never writes bogus
//     PublishPending=true or falsely arms backoff on untouched scopes,
//   - parent shutdown cancellation still aborts promptly.

// perFQDNUpdater dispatches each FQDN to either a blocking (hung) path that
// waits for ctx.Done() or a healthy path that records the call immediately.
type perFQDNUpdater struct {
	mu       sync.Mutex
	hang     map[string]bool
	fail     map[string]bool
	upserts  []string
	deletes  []string
	errCalls map[string]int
	onUpsert func(fqdn string)
}

func newPerFQDNUpdater() *perFQDNUpdater {
	return &perFQDNUpdater{
		hang:     map[string]bool{},
		fail:     map[string]bool{},
		errCalls: map[string]int{},
	}
}

func (u *perFQDNUpdater) UpsertLease(ctx context.Context, rec LeaseDNSRecord) error {
	u.mu.Lock()
	hang := u.hang[rec.FQDN]
	fail := u.fail[rec.FQDN]
	cb := u.onUpsert
	u.mu.Unlock()

	if cb != nil {
		cb(rec.FQDN)
	}
	if hang {
		<-ctx.Done()
		u.mu.Lock()
		u.errCalls[rec.FQDN]++
		u.mu.Unlock()
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		u.mu.Lock()
		u.errCalls[rec.FQDN]++
		u.mu.Unlock()
		return err
	}
	if fail {
		u.mu.Lock()
		u.errCalls[rec.FQDN]++
		u.mu.Unlock()
		return errors.New("simulated provider failure")
	}
	u.mu.Lock()
	u.upserts = append(u.upserts, rec.FQDN+"="+rec.Addr.String())
	u.mu.Unlock()
	return nil
}

func (u *perFQDNUpdater) DeleteLease(ctx context.Context, rec LeaseDNSRecord) error {
	u.mu.Lock()
	hang := u.hang[rec.FQDN]
	fail := u.fail[rec.FQDN]
	u.mu.Unlock()

	if hang {
		<-ctx.Done()
		u.mu.Lock()
		u.errCalls[rec.FQDN]++
		u.mu.Unlock()
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		u.mu.Lock()
		u.errCalls[rec.FQDN]++
		u.mu.Unlock()
		return err
	}
	if fail {
		u.mu.Lock()
		u.errCalls[rec.FQDN]++
		u.mu.Unlock()
		return errors.New("simulated withdraw failure")
	}
	u.mu.Lock()
	u.deletes = append(u.deletes, rec.FQDN+"="+rec.Addr.String())
	u.mu.Unlock()
	return nil
}

func scopeFor19517(iface, policy, fqdn string, src AddressSource) SurfaceAScope {
	return SurfaceAScope{
		Key: ScopeKey{
			Family:    FamilyV4,
			Interface: iface,
			Unit:      0,
			PolicyID:  policy,
			FQDN:      fqdn,
		},
		FQDN:   fqdn,
		TTL:    300,
		Source: src,
	}
}

// TestSurfaceAHungProviderDoesNotStarveHealthyLaterScope19517 proves that
// earlier-sorted hung providers time out within their own sub-deadlines and
// leave enough pass budget for a later-sorted healthy scope to publish cleanly
// with no bogus PublishPending or error backoff.
func TestSurfaceAHungProviderDoesNotStarveHealthyLaterScope19517(t *testing.T) {
	up := newPerFQDNUpdater()
	up.hang["hung-a.example.net"] = true
	up.hang["hung-b.example.net"] = true

	var nowMu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, up, func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	})
	m.setScopeMinTimeoutForTest(50 * time.Millisecond)

	scopes := []SurfaceAScope{
		scopeFor19517("ge-0-0-0", "prov-hung-a", "hung-a.example.net", AddressSourceInterface),
		scopeFor19517("ge-0-0-1", "prov-hung-b", "hung-b.example.net", AddressSourceInterface),
		scopeFor19517("ge-0-0-2", "prov-healthy", "healthy.example.net", AddressSourceInterface),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()

	_ = m.Reconcile(ctx, scopes, fixedObserver("203.0.113.10"), nil, nil)

	// Healthy later-sorted scope MUST have published cleanly.
	up.mu.Lock()
	ups := append([]string(nil), up.upserts...)
	up.mu.Unlock()
	if len(ups) != 1 || ups[0] != "healthy.example.net=203.0.113.10" {
		t.Fatalf("#19517: later healthy scope was starved by earlier hung scopes; upserts=%v", ups)
	}

	healthyKey := scopes[2].effectiveKey()
	owned, ok := m.state.get(healthyKey, surfaceAIdentity, "")
	if !ok || owned.PublishPending {
		t.Fatalf("#19517: healthy scope must be confirmed published (not pending); ok=%v owned=%+v", ok, owned)
	}
	if rt := m.runtime[scopes[2].scopeID()]; rt == nil || !rt.nextEligible.IsZero() || rt.lastErr != "" {
		t.Fatalf("#19517: healthy scope must not have error backoff armed; rt=%+v", rt)
	}

	// Both hung scopes must have failed and armed backoff.
	for i := 0; i < 2; i++ {
		rt := m.runtime[scopes[i].scopeID()]
		if rt == nil || rt.nextEligible.IsZero() || rt.lastErr == "" {
			t.Fatalf("#19517: hung scope %s must have error backoff armed; rt=%+v", scopes[i].FQDN, rt)
		}
	}
}

// TestSurfaceAHungCheckIPDoesNotStarveHealthyLaterScope19517 proves that
// earlier-sorted hung checkip scopes time out within their observe sub-deadline,
// let later-sorted healthy scopes publish in the same pass, AND arm observe
// backoff so subsequent passes skip the hung checkip endpoint instead of
// re-burning its probe budget every tick.
func TestSurfaceAHungCheckIPDoesNotStarveHealthyLaterScope19517(t *testing.T) {
	up := newPerFQDNUpdater()
	var nowMu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, up, func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	})
	m.setScopeMinTimeoutForTest(50 * time.Millisecond)

	scopes := []SurfaceAScope{
		scopeFor19517("ge-0-0-0", "prov-chk-a", "chk-a.example.net", AddressSourceCheckIP),
		scopeFor19517("ge-0-0-1", "prov-chk-b", "chk-b.example.net", AddressSourceCheckIP),
		scopeFor19517("ge-0-0-2", "prov-healthy", "healthy.example.net", AddressSourceInterface),
	}

	// Pre-publish chk-a so we also verify a hung checkip timeout on an already-
	// published scope preserves ownership (never withdraws on transient timeout).
	seedObs := func(_ context.Context, _ SurfaceAScope) (AddressObservation, bool) {
		return AddressObservation{Addr: netip.MustParseAddr("203.0.113.19"), Source: AddressSourceCheckIP}, true
	}
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scopes[0]}, seedObs, nil, nil); err != nil {
		t.Fatalf("seed publish chk-a: %v", err)
	}
	up.mu.Lock()
	up.upserts = nil
	up.mu.Unlock()

	var chkCalls atomic.Int32
	obs := func(ctx context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		if sc.Source == AddressSourceCheckIP {
			chkCalls.Add(1)
			<-ctx.Done()
			return AddressObservation{}, false
		}
		return AddressObservation{Addr: netip.MustParseAddr("203.0.113.20"), Source: AddressSourceInterface}, true
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel1()
	_ = m.Reconcile(ctx1, scopes, obs, nil, nil)

	up.mu.Lock()
	ups := append([]string(nil), up.upserts...)
	dels := append([]string(nil), up.deletes...)
	up.mu.Unlock()
	if len(ups) != 1 || ups[0] != "healthy.example.net=203.0.113.20" {
		t.Fatalf("#19517: later healthy scope was starved by earlier hung checkip scopes; upserts=%v", ups)
	}
	if len(dels) != 0 {
		t.Fatalf("#19517: hung checkip timeout must not withdraw already-published scope; deletes=%v", dels)
	}
	if _, stillOwned := m.state.get(scopes[0].effectiveKey(), surfaceAIdentity, ""); !stillOwned {
		t.Fatal("#19517: hung checkip timeout must retain durable ownership on chk-a")
	}
	callsAfterPass1 := chkCalls.Load()
	if callsAfterPass1 != 2 {
		t.Fatalf("expected 2 checkip observe attempts on pass 1, got %d", callsAfterPass1)
	}

	// Pass 2 immediately after (still inside backoff): the hung checkip scopes
	// must NOT re-burn observe().
	nowMu.Lock()
	now = now.Add(time.Second)
	nowMu.Unlock()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel2()
	_ = m.Reconcile(ctx2, scopes, obs, nil, nil)

	if got := chkCalls.Load(); got != callsAfterPass1 {
		t.Fatalf("#19517: backed-off hung checkip scopes must not re-run observe on pass 2; calls %d -> %d",
			callsAfterPass1, got)
	}
	if st := m.Stats(); st.BackedOff < 2 {
		t.Fatalf("#19517: expected backed-off skips for hung checkip scopes on pass 2, got %+v", st)
	}
}

// TestSurfaceACheckIPPublishBackoffSkipsObserve19517 proves that when a checkip
// scope is in publish backoff, subsequent passes check backoff BEFORE burning
// another external checkip HTTP probe.
func TestSurfaceACheckIPPublishBackoffSkipsObserve19517(t *testing.T) {
	up := newPerFQDNUpdater()
	up.fail["chk.example.net"] = true

	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, up, func() time.Time { return now })
	sc := scopeFor19517("ge-0-0-0", "prov-chk", "chk.example.net", AddressSourceCheckIP)

	var obsCalls atomic.Int32
	obs := func(ctx context.Context, _ SurfaceAScope) (AddressObservation, bool) {
		obsCalls.Add(1)
		return AddressObservation{Addr: netip.MustParseAddr("203.0.113.30"), Source: AddressSourceCheckIP}, true
	}

	// Pass 1: observe succeeds, publish fails -> publish backoff armed.
	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, obs, nil, nil); err == nil {
		t.Fatal("expected publish error on pass 1")
	}
	if got := obsCalls.Load(); got != 1 {
		t.Fatalf("pass 1 observe calls = %d, want 1", got)
	}

	// Pass 2 inside publish backoff window: observe MUST NOT run.
	now = now.Add(time.Second)
	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, obs, nil, nil); err != nil {
		t.Fatalf("pass 2 unexpected err: %v", err)
	}
	if got := obsCalls.Load(); got != 1 {
		t.Fatalf("#19517: checkip scope in publish backoff must skip observe before calling it; calls=%d", got)
	}
	if st := m.Stats(); st.BackedOff != 1 {
		t.Fatalf("expected 1 backed-off skip, got %+v", st)
	}
}

// TestSurfaceAExpiredPassCtxDoesNotWritePendingOrArmBackoff19517 proves that
// when the pass context is already expired, Reconcile neither writes bogus
// PublishPending=true rows nor increments UpsertFail/DeleteFail nor arms
// backoff on scopes that never got a chance to run (both Pass 1 and Pass 2).
func TestSurfaceAExpiredPassCtxDoesNotWritePendingOrArmBackoff19517(t *testing.T) {
	up := newPerFQDNUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, up, func() time.Time { return now })

	// Seed one owned record that will be gone-from-config in the expired pass
	// (to cover Pass 2 withdrawal as well as Pass 1 publish).
	oldScope := scopeFor19517("ge-0-0-0", "prov-old", "old.example.net", AddressSourceInterface)
	if err := m.Reconcile(context.Background(), []SurfaceAScope{oldScope}, fixedObserver("203.0.113.40"), nil, nil); err != nil {
		t.Fatalf("seed publish: %v", err)
	}

	newScope := scopeFor19517("ge-0-0-1", "prov-new", "new.example.net", AddressSourceInterface)
	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	err := m.Reconcile(expiredCtx, []SurfaceAScope{newScope}, fixedObserver("203.0.113.41"), nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("#19517: expired pass ctx must return context.DeadlineExceeded, got %v", err)
	}

	// Pass 1 scope must NOT have PublishPending written, UpsertFail incremented, or backoff armed.
	if owned, ok := m.state.get(newScope.effectiveKey(), surfaceAIdentity, ""); ok {
		t.Fatalf("#19517: expired pass ctx must not write bogus PublishPending row; got %+v", owned)
	}
	if rt := m.runtime[newScope.scopeID()]; rt != nil && (!rt.nextEligible.IsZero() || rt.lastErr != "") {
		t.Fatalf("#19517: expired pass ctx must not arm backoff on untouched scope; rt=%+v", rt)
	}
	// Pass 2 scope must NOT have DeleteFail incremented or withdraw backoff armed.
	if rt := m.runtime[oldScope.scopeID()]; rt != nil && (!rt.nextEligible.IsZero() || rt.lastErr != "") {
		t.Fatalf("#19517: expired pass ctx must not arm withdraw backoff on untouched Pass 2 scope; rt=%+v", rt)
	}
	if st := m.Stats(); st.UpsertFail != 0 || st.DeleteFail != 0 {
		t.Fatalf("#19517: expired pass ctx must not count wire failures; stats=%+v", st)
	}
}

// TestSurfaceARefreshesNowPerScopeAndDecorrelatesBackoff19517 proves two
// distinct anti-lockstep properties:
//  1. m.now() is refreshed per scope rather than captured once at pass start,
//     so a later scope records its actual completion timestamp.
//  2. Even when two scopes fail at the exact same clock instant, deterministic
//     per-scope jitter assigns distinct nextEligible timestamps within bounds
//     so retries do not wake up in lock-step.
func TestSurfaceARefreshesNowPerScopeAndDecorrelatesBackoff19517(t *testing.T) {
	// Part 1: clock advances between scopes during one pass.
	var clockMu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	up := newPerFQDNUpdater()
	up.fail["a.example.net"] = true
	up.fail["b.example.net"] = true
	up.onUpsert = func(_ string) {
		clockMu.Lock()
		cur = cur.Add(12 * time.Second)
		clockMu.Unlock()
	}

	m := newSurfaceATestManager(t, up, func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	})

	scA := scopeFor19517("ge-0-0-0", "prov-a", "a.example.net", AddressSourceInterface)
	scB := scopeFor19517("ge-0-0-1", "prov-b", "b.example.net", AddressSourceInterface)
	_ = m.Reconcile(context.Background(), []SurfaceAScope{scA, scB}, fixedObserver("203.0.113.50"), nil, nil)

	rtA := m.runtime[scA.scopeID()]
	rtB := m.runtime[scB.scopeID()]
	if rtA == nil || rtB == nil {
		t.Fatalf("expected runtime state for both scopes; rtA=%+v rtB=%+v", rtA, rtB)
	}
	if !rtB.lastErrAt.After(rtA.lastErrAt) {
		t.Fatalf("#19517: m.now() must be refreshed per scope (got rtA.lastErrAt=%v, rtB.lastErrAt=%v)",
			rtA.lastErrAt, rtB.lastErrAt)
	}

	// Part 1b: clock advances between succeeding scopes -> lastPublished is
	// also refreshed per scope, not stamped from pass start.
	var okClockMu sync.Mutex
	okCur := time.Unix(1_700_000_000, 0)
	upOK := newPerFQDNUpdater()
	upOK.onUpsert = func(_ string) {
		okClockMu.Lock()
		okCur = okCur.Add(7 * time.Second)
		okClockMu.Unlock()
	}
	mOK := newSurfaceATestManager(t, upOK, func() time.Time {
		okClockMu.Lock()
		defer okClockMu.Unlock()
		return okCur
	})
	if err := mOK.Reconcile(context.Background(), []SurfaceAScope{scA, scB}, fixedObserver("203.0.113.51"), nil, nil); err != nil {
		t.Fatalf("ok Reconcile: %v", err)
	}
	okA := mOK.runtime[scA.scopeID()]
	okB := mOK.runtime[scB.scopeID()]
	if okA == nil || okB == nil || !okB.lastPublished.After(okA.lastPublished) {
		t.Fatalf("#19517: lastPublished must be refreshed per scope on success (okA=%+v, okB=%+v)", okA, okB)
	}

	// Part 2: frozen clock (same instant for both scopes) -> jitter still decorrelates.
	frozen := time.Unix(1_700_000_000, 0)
	up2 := newPerFQDNUpdater()
	up2.fail["a.example.net"] = true
	up2.fail["b.example.net"] = true
	m2 := newSurfaceATestManager(t, up2, func() time.Time { return frozen })
	_ = m2.Reconcile(context.Background(), []SurfaceAScope{scA, scB}, fixedObserver("203.0.113.50"), nil, nil)

	r2A := m2.runtime[scA.scopeID()]
	r2B := m2.runtime[scB.scopeID()]
	if r2A == nil || r2B == nil {
		t.Fatalf("expected runtime state for both scopes; r2A=%+v r2B=%+v", r2A, r2B)
	}
	if r2A.nextEligible.Equal(r2B.nextEligible) {
		t.Fatalf("#19517: backoff retries must be decorrelated with jitter (both got nextEligible=%v)", r2A.nextEligible)
	}
	for _, pair := range []struct {
		name string
		rt   *surfaceAState
	}{{"a", r2A}, {"b", r2B}} {
		d := pair.rt.nextEligible.Sub(frozen)
		if d < surfaceABaseBackoff || d > defaultErrorBackoffMax {
			t.Fatalf("#19517: jittered backoff for %s out of range [%v, %v]: got %v",
				pair.name, surfaceABaseBackoff, defaultErrorBackoffMax, d)
		}
	}
}

// TestSurfaceAHungHTTPProviderDoesNotStarveHealthyHTTPScope19517 drives the
// REAL production HTTP backend factory (dyndns2 over loopback httptest servers):
// an earlier-sorted server that hangs until request cancel must not starve a
// later-sorted healthy HTTP server under a bounded pass context.
func TestSurfaceAHungHTTPProviderDoesNotStarveHealthyHTTPScope19517(t *testing.T) {
	releaseHung := make(chan struct{})
	hungSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-releaseHung:
		}
	}))
	defer func() {
		close(releaseHung)
		hungSrv.CloseClientConnections()
		hungSrv.Close()
	}()

	healthyCnt := &dyndns2Counter{}
	healthySrv := httptest.NewServer(healthyCnt.handler())
	defer healthySrv.Close()

	now := time.Unix(1_700_000_000, 0)
	m := newHTTPEngineManager(t, func() time.Time { return now })
	m.setScopeMinTimeoutForTest(50 * time.Millisecond)

	scHung := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-0", Unit: 0, PolicyID: "hung-dd2", FQDN: "hung.example.net"},
		FQDN:   "hung.example.net",
		TTL:    300,
		Source: AddressSourceInterface,
		Provider: &config.DDNSProvider{
			Name: "hung-dd2", Backend: "dyndns2", Server: hungSrv.URL,
			Username: "u", Password: config.NewSecret("p"),
		},
	}
	scHealthy := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-1", Unit: 0, PolicyID: "ok-dd2", FQDN: "ok.example.net"},
		FQDN:   "ok.example.net",
		TTL:    300,
		Source: AddressSourceInterface,
		Provider: &config.DDNSProvider{
			Name: "ok-dd2", Backend: "dyndns2", Server: healthySrv.URL,
			Username: "u", Password: config.NewSecret("p"),
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	_ = m.Reconcile(ctx, []SurfaceAScope{scHung, scHealthy}, fixedObserver("203.0.113.60"), nil, nil)

	healthyCnt.mu.Lock()
	calls, lastIP := healthyCnt.calls, healthyCnt.lastIP
	healthyCnt.mu.Unlock()
	if calls != 1 || lastIP != "203.0.113.60" {
		t.Fatalf("#19517: healthy HTTP scope was starved by earlier hung HTTP server; calls=%d lastIP=%q", calls, lastIP)
	}
	if owned, ok := m.state.get(scHealthy.effectiveKey(), surfaceAIdentity, ""); !ok || owned.PublishPending {
		t.Fatalf("#19517: healthy HTTP scope must be confirmed published; ok=%v owned=%+v", ok, owned)
	}
}

// TestSurfaceAHungRFC2136SOAWalkDoesNotStarveHealthyScope19517 drives the REAL
// RFC 2136 backend: an earlier-sorted scope targeting a black-holed UDP DNS
// server (where uncached soaWalk would otherwise burn 5s per label) must time
// out within its sub-deadline so a later-sorted healthy RFC 2136 scope succeeds.
func TestSurfaceAHungRFC2136SOAWalkDoesNotStarveHealthyScope19517(t *testing.T) {
	// Black-hole UDP socket: binds a local UDP port and never replies.
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole udp: %v", err)
	}
	defer blackhole.Close()

	healthySrv := newFakeDNSServer(t, nil)
	healthySrv.setStateful(true)

	now := time.Unix(1_700_000_000, 0)
	st, err := loadDDNSState(filepath.Join(t.TempDir(), "iface-ddns.json"))
	if err != nil {
		t.Fatalf("loadDDNSState: %v", err)
	}
	m := &SurfaceAManager{
		state:           st,
		runtime:         map[string]*surfaceAState{},
		orphans:         map[string]surfaceAOrphan{},
		newBackend:      productionSurfaceABackend,
		now:             func() time.Time { return now },
		scopeMinTimeout: 50 * time.Millisecond,
	}

	scHung := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-0", Unit: 0, PolicyID: "hung-2136", FQDN: "a.b.c.hung.example.net"},
		FQDN:   "a.b.c.hung.example.net",
		TTL:    300,
		Source: AddressSourceInterface,
		Provider: &config.DDNSProvider{
			Name:            "hung-2136",
			Backend:         "rfc2136",
			RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: blackhole.LocalAddr().String()},
		},
	}
	scHealthy := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-1", Unit: 0, PolicyID: "ok-2136", FQDN: "ok.example.net"},
		FQDN:   "ok.example.net",
		TTL:    300,
		Source: AddressSourceInterface,
		Provider: &config.DDNSProvider{
			Name:            "ok-2136",
			Backend:         "rfc2136",
			RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: healthySrv.addrUDP},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	_ = m.Reconcile(ctx, []SurfaceAScope{scHung, scHealthy}, fixedObserver("203.0.113.70"), nil, nil)

	if owned, ok := m.state.get(scHealthy.effectiveKey(), surfaceAIdentity, ""); !ok || owned.PublishPending {
		t.Fatalf("#19517: healthy RFC 2136 scope was starved by earlier hung SOA walk; ok=%v owned=%+v", ok, owned)
	}
	if !healthySrv.zoneHas(aRR("ok.example.net", "203.0.113.70")) {
		t.Fatal("#19517: healthy RFC 2136 zone did not receive A=203.0.113.70 update")
	}
}

// TestSurfaceAParentShutdownCancelAbortsPromptly19517 proves that cancelling
// the parent context (daemon shutdown) aborts an in-flight scope immediately,
// skips remaining scopes, returns nil (clean shutdown), and does not arm
// spurious error backoff.
func TestSurfaceAParentShutdownCancelAbortsPromptly19517(t *testing.T) {
	entered := make(chan struct{}, 1)
	up := newPerFQDNUpdater()
	up.hang["first.example.net"] = true
	up.onUpsert = func(fqdn string) {
		if fqdn == "first.example.net" {
			select {
			case entered <- struct{}{}:
			default:
			}
		}
	}

	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, up, func() time.Time { return now })

	scopes := []SurfaceAScope{
		scopeFor19517("ge-0-0-0", "prov-a", "first.example.net", AddressSourceInterface),
		scopeFor19517("ge-0-0-1", "prov-b", "second.example.net", AddressSourceInterface),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- m.Reconcile(ctx, scopes, fixedObserver("203.0.113.80"), nil, nil)
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first scope never entered UpsertLease")
	}
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("#19517: parent shutdown cancel must return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("#19517: Reconcile did not abort promptly on parent cancel")
	}

	// Second scope must never have started or written PublishPending.
	if owned, ok := m.state.get(scopes[1].effectiveKey(), surfaceAIdentity, ""); ok {
		t.Fatalf("#19517: second scope must not touch store after shutdown cancel; got %+v", owned)
	}
	// Neither scope should have error backoff armed by clean shutdown.
	for _, sc := range scopes {
		if rt := m.runtime[sc.scopeID()]; rt != nil && !rt.nextEligible.IsZero() {
			t.Fatalf("#19517: parent shutdown cancel must not arm backoff on %s; rt=%+v", sc.FQDN, rt)
		}
	}
}

// TestSurfaceAPass2WithdrawIsolatedFromHungPass1Scope19517 proves that a hung
// Pass 1 scope leaves budget for a healthy Pass 2 gone-from-config withdrawal
// within the same bounded pass context.
func TestSurfaceAPass2WithdrawIsolatedFromHungPass1Scope19517(t *testing.T) {
	up := newPerFQDNUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, up, func() time.Time { return now })
	m.setScopeMinTimeoutForTest(50 * time.Millisecond)

	// Seed a published scope that will be removed in Pass 2.
	removed := scopeFor19517("ge-0-0-1", "prov-rm", "removed.example.net", AddressSourceInterface)
	if err := m.Reconcile(context.Background(), []SurfaceAScope{removed}, fixedObserver("203.0.113.90"), nil, nil); err != nil {
		t.Fatalf("seed publish: %v", err)
	}

	// Now configure a hung Pass 1 scope while `removed` is gone-from-config.
	up.hang["hung.example.net"] = true
	hung := scopeFor19517("ge-0-0-0", "prov-hung", "hung.example.net", AddressSourceInterface)

	ctx, cancel := context.WithTimeout(context.Background(), 1000*time.Millisecond)
	defer cancel()
	_ = m.Reconcile(ctx, []SurfaceAScope{hung}, fixedObserver("203.0.113.91"), nil, nil)

	up.mu.Lock()
	dels := append([]string(nil), up.deletes...)
	up.mu.Unlock()
	if len(dels) != 1 || dels[0] != "removed.example.net=203.0.113.90" {
		t.Fatalf("#19517: Pass 2 withdraw was starved by hung Pass 1 scope; deletes=%v", dels)
	}
	if _, stillOwned := m.state.get(removed.effectiveKey(), surfaceAIdentity, ""); stillOwned {
		t.Fatal("#19517: Pass 2 withdraw must drop ownership once deleted")
	}
}

// TestSurfaceAPendingMultiTargetWithdrawTimeoutArmsBackoff19517 is the R1
// Blocker fail-on-revert proof: withdrawing a PublishPending=true record with
// PriorAddrText != "" (2 delete targets) against a hung provider MUST preserve
// the first target's timeout error, increment DeleteFail, keep ownership, and
// arm withdraw-origin backoff instead of swallowing firstErr as pass-expired
// on the second target iteration (#19517).
func TestSurfaceAPendingMultiTargetWithdrawTimeoutArmsBackoff19517(t *testing.T) {
	up := newPerFQDNUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, up, func() time.Time { return now })
	m.setScopeMinTimeoutForTest(50 * time.Millisecond)

	// 1. Publish confirmed initial addresses for pend (ge-0-0-0) and a second
	//    Pass-2 scope (ge-0-0-2) that will also be removed so pend runs FIRST in
	//    Pass 2 with pass2Remaining == 2 and times out on its own sub-deadline
	//    while parentCtx is still alive.
	sc := scopeFor19517("ge-0-0-0", "prov-pend", "pend.example.net", AddressSourceInterface)
	other := scopeFor19517("ge-0-0-2", "prov-other", "other-rm.example.net", AddressSourceInterface)
	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc, other}, fixedObserver("203.0.113.100"), nil, nil); err != nil {
		t.Fatalf("seed publish A: %v", err)
	}
	// 2. Ambiguous failure publishing B leaves PublishPending=true with PriorAddrText=A.
	up.fail["pend.example.net"] = true
	now = now.Add(time.Minute)
	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc, other}, fixedObserver("203.0.113.101"), nil, nil); err == nil {
		t.Fatal("expected ambiguous publish B failure")
	}
	owned, ok := m.state.get(sc.effectiveKey(), surfaceAIdentity, "")
	if !ok || !owned.PublishPending || owned.PriorAddrText != "203.0.113.100" {
		t.Fatalf("fixture: expected PublishPending=true with PriorAddrText=203.0.113.100, got ok=%v owned=%+v", ok, owned)
	}
	if len(m.withdrawTargets(owned)) != 2 {
		t.Fatalf("fixture: expected 2 withdraw targets, got %v", m.withdrawTargets(owned))
	}

	// 3. Remove BOTH pend and other from config (Pass 2 withdraw) while pend's
	//    provider hangs and other's provider stays healthy. With pass2Remaining=2,
	//    pend's sub-deadline (~500ms) fires while parentCtx still has ~500ms left
	//    (parentCtx.Err() == nil), and other still withdraws cleanly.
	delete(up.fail, "pend.example.net")
	up.hang["pend.example.net"] = true

	now = now.Add(time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 1000*time.Millisecond)
	defer cancel()
	err := m.Reconcile(ctx, nil, fixedObserver("203.0.113.102"), nil, nil)
	if err == nil {
		t.Fatal("#19517: multi-target pending withdraw timeout must return non-nil error (firstErr was swallowed)")
	}
	if st := m.Stats(); st.DeleteFail != 1 {
		t.Fatalf("#19517: multi-target pending withdraw timeout must increment DeleteFail to 1, got %+v", st)
	}
	rt := m.runtime[sc.scopeID()]
	if rt == nil || rt.nextEligible.IsZero() || !rt.backoffFromWithdraw || rt.lastErr == "" {
		t.Fatalf("#19517: multi-target pending withdraw timeout must arm withdraw backoff; rt=%+v", rt)
	}
	if _, stillOwned := m.state.get(sc.effectiveKey(), surfaceAIdentity, ""); !stillOwned {
		t.Fatal("#19517: failed multi-target withdraw must keep ownership")
	}
	if _, otherStillOwned := m.state.get(other.effectiveKey(), surfaceAIdentity, ""); otherStillOwned {
		t.Fatal("#19517: second Pass 2 healthy withdraw must still succeed after pend timed out")
	}
}

// TestSurfaceAScopeBudgetAndBackoffJitter19517 pins the pure budget-slicing,
// minimum floor, checkip observe cap reachability, zero-I/O work counting, and
// jitter invariants directly (#19517).
func TestSurfaceAScopeBudgetAndBackoffJitter19517(t *testing.T) {
	if b, ok := surfaceAScopeBudget(context.Background(), 4, defaultSurfaceAScopeMinTimeout, defaultSurfaceAScopeTimeout); !ok || b != defaultSurfaceAScopeTimeout {
		t.Fatalf("unbounded ctx budget = (%v, %v), want (%v, true)", b, ok, defaultSurfaceAScopeTimeout)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := surfaceAScopeBudget(cancelled, 2, defaultSurfaceAScopeMinTimeout, defaultSurfaceAScopeTimeout); ok {
		t.Fatal("cancelled ctx must return ok=false")
	}
	expired, expCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expCancel()
	if _, ok := surfaceAScopeBudget(expired, 2, defaultSurfaceAScopeMinTimeout, defaultSurfaceAScopeTimeout); ok {
		t.Fatal("expired ctx must return ok=false")
	}

	// Production 60s pass with 2s floor and 16s cap across small and large N.
	pass60, p60Cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer p60Cancel()
	for _, tc := range []struct {
		n       int
		wantMin time.Duration
		wantMax time.Duration
	}{
		{1, 15 * time.Second, 16 * time.Second},
		{4, 14 * time.Second, 15 * time.Second},
		{20, 2500 * time.Millisecond, 3100 * time.Millisecond},
		{60, 2 * time.Second, 2 * time.Second},  // floor kicks in: 60s/60=1s -> 2s
		{120, 2 * time.Second, 2 * time.Second}, // floor kicks in: 60s/120=500ms -> 2s
	} {
		b, ok := surfaceAScopeBudget(pass60, tc.n, defaultSurfaceAScopeMinTimeout, defaultSurfaceAScopeTimeout)
		if !ok || b < tc.wantMin || b > tc.wantMax {
			t.Fatalf("N=%d: surfaceAScopeBudget = (%v, %v), want within [%v, %v]",
				tc.n, b, ok, tc.wantMin, tc.wantMax)
		}
	}

	// When remaining time is smaller than the floor, budget clamps to remaining time.
	tight, tightCancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer tightCancel()
	if b, ok := surfaceAScopeBudget(tight, 5, defaultSurfaceAScopeMinTimeout, defaultSurfaceAScopeTimeout); !ok || b <= 0 || b > 1*time.Second {
		t.Fatalf("rem < floor: budget = (%v, %v), want clamped within (0, 1s]", b, ok)
	}

	// CheckIP observe cap (8s) is reachable inside defaultSurfaceAScopeTimeout (16s).
	scope16, s16Cancel := context.WithTimeout(context.Background(), defaultSurfaceAScopeTimeout)
	defer s16Cancel()
	obsCtx16, obsCancel16 := surfaceACheckIPObserveContext(scope16)
	defer obsCancel16()
	dl16, ok := obsCtx16.Deadline()
	if !ok {
		t.Fatal("checkip observe ctx must have deadline")
	}
	if rem16 := time.Until(dl16); rem16 < 7500*time.Millisecond || rem16 > defaultSurfaceACheckIPObserveTimeout+50*time.Millisecond {
		t.Fatalf("checkip observe budget at 16s scope = %v, want ~%v", rem16, defaultSurfaceACheckIPObserveTimeout)
	}

	// Zero-I/O work counting excludes backed-off checkip scopes in Pass 1 and
	// adopted/unsupported/withdraw-backed-off/orphan records in Pass 2.
	now := time.Unix(1_700_000_000, 0)
	st, err := loadDDNSState(filepath.Join(t.TempDir(), "count-ddns.json"))
	if err != nil {
		t.Fatalf("loadDDNSState: %v", err)
	}
	cm := &SurfaceAManager{
		state:      st,
		runtime:    map[string]*surfaceAState{},
		orphans:    map[string]surfaceAOrphan{},
		newBackend: productionSurfaceABackend,
		now:        func() time.Time { return now },
	}
	scChkBacked := scopeFor19517("ge-0-0-0", "p", "chk-backed.example.net", AddressSourceCheckIP)
	scChkLive := scopeFor19517("ge-0-0-1", "p", "chk-live.example.net", AddressSourceCheckIP)
	scIfBacked := scopeFor19517("ge-0-0-2", "p", "if-backed.example.net", AddressSourceInterface)
	cm.runtime[scChkBacked.scopeID()] = &surfaceAState{observeNextEligible: now.Add(time.Minute)}
	cm.runtime[scIfBacked.scopeID()] = &surfaceAState{nextEligible: now.Add(time.Minute)}
	admitAll := func(ScopeKey) bool { return true }
	if got := cm.countPass1WorkLocked([]SurfaceAScope{scChkBacked, scChkLive, scIfBacked}, admitAll, now); got != 2 {
		t.Fatalf("countPass1WorkLocked = %d, want 2 (backed-off checkip excluded, local interface kept for M03)", got)
	}

	cat := map[string]*config.DDNSProvider{
		"live-prov": {Name: "live-prov", Backend: "dyndns2", Server: "https://ok.example/nic/update"},
	}
	liveFP := backendFingerprint(cat["live-prov"])
	mkOwned := func(iface, policy, fqdn, fp string) ownedRecord {
		return ownedRecord{
			Family: 4, Identity: surfaceAIdentity, FQDN: fqdn, ForwardType: "A",
			AddrText: "203.0.113.1", BackendFingerprint: fp,
		}.withScope(ScopeKey{Family: FamilyV4, Interface: iface, PolicyID: policy, FQDN: fqdn})
	}
	recReal := mkOwned("ge-0-0-0", "live-prov", "real.example.net", liveFP)
	recAdopted := mkOwned("ge-0-0-1", "live-prov", "adopted.example.net", liveFP)
	recUnsup := mkOwned("ge-0-0-2", "live-prov", "unsup.example.net", liveFP)
	recBacked := mkOwned("ge-0-0-3", "live-prov", "backed.example.net", liveFP)
	recGoneOrphan := mkOwned("ge-0-0-4", "gone-prov", "gone.example.net", liveFP)
	recFPOrphan := mkOwned("ge-0-0-5", "live-prov", "fp.example.net", "fp1-0000000000000001")
	cm.runtime[recUnsup.scopeOf().scopePrefix()] = &surfaceAState{withdrawUnsupported: true}
	cm.runtime[recBacked.scopeOf().scopePrefix()] = &surfaceAState{nextEligible: now.Add(time.Minute), backoffFromWithdraw: true}
	liveByPolicy := map[string]struct{}{"live-prov\x00adopted.example.net\x00203.0.113.1": {}}
	gotP2 := cm.countPass2WorkLocked(
		[]ownedRecord{recReal, recAdopted, recUnsup, recBacked, recGoneOrphan, recFPOrphan},
		map[string]SurfaceAScope{}, admitAll, cat, liveByPolicy, nil, now,
	)
	if gotP2 != 1 {
		t.Fatalf("countPass2WorkLocked = %d, want 1 (only recReal should count)", gotP2)
	}

	// Below cap: [backoff, backoff + backoff/4).
	d1 := backoffWithJitter("scope-alpha", 30*time.Second, time.Hour)
	d2 := backoffWithJitter("scope-beta", 30*time.Second, time.Hour)
	if d1 < 30*time.Second || d1 >= 37500*time.Millisecond {
		t.Fatalf("d1 out of [30s, 37.5s): %v", d1)
	}
	if d2 < 30*time.Second || d2 >= 37500*time.Millisecond {
		t.Fatalf("d2 out of [30s, 37.5s): %v", d2)
	}
	if d1 == d2 {
		t.Fatalf("distinct scopes must decorrelate: both got %v", d1)
	}

	// At cap: stays <= maxBackoff and >= 0.75*maxBackoff.
	c1 := backoffWithJitter("scope-alpha", time.Hour, time.Hour)
	c2 := backoffWithJitter("scope-beta", time.Hour, time.Hour)
	if c1 < 45*time.Minute || c1 > time.Hour {
		t.Fatalf("capped c1 out of [45m, 1h]: %v", c1)
	}
	if c2 < 45*time.Minute || c2 > time.Hour {
		t.Fatalf("capped c2 out of [45m, 1h]: %v", c2)
	}
	if c1 == c2 {
		t.Fatalf("distinct scopes at cap must decorrelate: both got %v", c1)
	}
}
