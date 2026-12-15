package ddns

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestSurfaceAScopeMoveWithEndpointChangeDoesNotAdoptOrDropOldOwnership19911(t *testing.T) {
	reg := newEndpointRegistry()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceAProviderChangeManager(t, reg, func() time.Time { return now })

	provA := &config.DDNSProvider{
		Name:            "corp",
		Backend:         "rfc2136",
		RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "198.51.100.10:53"},
	}
	scOld := SurfaceAScope{
		Key:      ScopeKey{Family: FamilyV4, Interface: "wan0", Unit: 0, PolicyID: "corp"},
		FQDN:     "gw.example.net",
		TTL:      300,
		Provider: provA,
	}
	obs := fixedObserver("203.0.113.10")
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scOld}, obs, nil, map[string]*config.DDNSProvider{"corp": provA}); err != nil {
		t.Fatalf("initial publish on wan0/serverA: %v", err)
	}
	if len(reg.get("198.51.100.10:53").upsertNames()) != 1 {
		t.Fatalf("expected 1 publish at serverA")
	}

	// Combine a scope move (wan0 -> wan1) WITH an endpoint change on the SAME
	// provider label "corp" (serverA -> serverB), keeping FQDN and IP identical.
	now = now.Add(time.Minute)
	provB := &config.DDNSProvider{
		Name:            "corp",
		Backend:         "rfc2136",
		RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "198.51.100.20:53"},
	}
	scMoved := SurfaceAScope{
		Key:      ScopeKey{Family: FamilyV4, Interface: "wan1", Unit: 0, PolicyID: "corp"},
		FQDN:     "gw.example.net",
		TTL:      300,
		Provider: provB,
	}
	catB := map[string]*config.DDNSProvider{"corp": provB}
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scMoved}, obs, nil, catB); err != nil {
		t.Fatalf("reconcile moved scope with changed endpoint: %v", err)
	}

	// New scope must be published at serverB.
	if got := len(reg.get("198.51.100.20:53").upsertNames()); got != 1 {
		t.Fatalf("expected 1 publish at serverB, got %d", got)
	}
	// Neither serverA nor serverB may receive a wrong-endpoint delete.
	if got := len(reg.get("198.51.100.20:53").deleteNames()); got != 0 {
		t.Fatalf("unexpected delete at new serverB: %d", got)
	}

	// Both new and old ownership rows MUST be retained, and exactly 1 orphan alarm raised.
	m.mu.Lock()
	_, hasNew := m.state.get(scMoved.effectiveKey(), surfaceAIdentity, "")
	_, hasOld := m.state.get(scOld.effectiveKey(), surfaceAIdentity, "")
	orphanCount := len(m.orphans)
	m.mu.Unlock()
	if !hasNew {
		t.Fatal("missing new ownership record for moved scope wan1")
	}
	if !hasOld {
		t.Fatal("#19911: old ownership record for wan0/serverA was silently adopted and discarded despite endpoint mismatch")
	}
	if orphanCount != 1 {
		t.Fatalf("#19911: orphan alarm count = %d, want 1", orphanCount)
	}

	// Control: a same-endpoint rename (prov-A -> prov-B pointing at serverA) still adopts cleanly.
	now = now.Add(time.Minute)
	regSame := newEndpointRegistry()
	mSame := newSurfaceAProviderChangeManager(t, regSame, func() time.Time { return now })
	p1 := &config.DDNSProvider{
		Name:            "prov-old",
		Backend:         "rfc2136",
		RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "198.51.100.30:53"},
	}
	p2 := &config.DDNSProvider{
		Name:            "prov-new",
		Backend:         "rfc2136",
		RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "198.51.100.30:53"},
	}
	sc1 := SurfaceAScope{Key: ScopeKey{Family: FamilyV4, Interface: "wan0", PolicyID: "prov-old"}, FQDN: "same.example.net", TTL: 300, Provider: p1}
	sc2 := SurfaceAScope{Key: ScopeKey{Family: FamilyV4, Interface: "wan1", PolicyID: "prov-new"}, FQDN: "same.example.net", TTL: 300, Provider: p2}
	if err := mSame.Reconcile(context.Background(), []SurfaceAScope{sc1}, obs, nil, map[string]*config.DDNSProvider{"prov-old": p1}); err != nil {
		t.Fatalf("same-endpoint initial publish: %v", err)
	}
	now = now.Add(time.Minute)
	if err := mSame.Reconcile(context.Background(), []SurfaceAScope{sc2}, obs, nil, map[string]*config.DDNSProvider{"prov-new": p2}); err != nil {
		t.Fatalf("same-endpoint rename+move: %v", err)
	}
	mSame.mu.Lock()
	_, stillHasOld := mSame.state.get(sc1.effectiveKey(), surfaceAIdentity, "")
	sameOrphans := len(mSame.orphans)
	mSame.mu.Unlock()
	if stillHasOld || sameOrphans != 0 {
		t.Fatalf("same-endpoint rename+move must adopt cleanly: stillHasOld=%v orphans=%d", stillHasOld, sameOrphans)
	}
}

func TestSurfaceAProviderAliasesRespectHostnameWideWithdrawGuard19912(t *testing.T) {
	newDyndnsManager := func(t *testing.T, nowFn func() time.Time) *SurfaceAManager {
		t.Helper()
		dir := t.TempDir()
		st, err := loadDDNSState(filepath.Join(dir, "iface-ddns.json"))
		if err != nil {
			t.Fatalf("loadDDNSState: %v", err)
		}
		m := &SurfaceAManager{
			state:       st,
			runtime:     map[string]*surfaceAState{},
			orphans:     map[string]surfaceAOrphan{},
			httpClients: newHTTPClientCache(),
			now:         nowFn,
		}
		m.newBackend = m.resolveBackend
		return m
	}

	t.Run("SameEndpointSameAccountAliasesSuppressOfflineUntilLastFamilyLeaves", func(t *testing.T) {
		log := &dnsReqLog{}
		srv := httptest.NewServer(log.handler("good 203.0.113.5\n"))
		defer srv.Close()

		now := time.Unix(1_700_000_000, 0)
		m := newDyndnsManager(t, func() time.Time { return now })

		provV4 := &config.DDNSProvider{
			Name: "dyndns-v4", Backend: "dyndns2", Server: srv.URL,
			Username: "acct-shared", Password: config.NewSecret("pw-shared"),
		}
		provV6 := &config.DDNSProvider{
			Name: "dyndns-v6", Backend: "dyndns2", Server: srv.URL,
			Username: "acct-shared", Password: config.NewSecret("pw-shared"),
		}
		catalog := map[string]*config.DDNSProvider{
			"dyndns-v4": provV4,
			"dyndns-v6": provV6,
		}
		scV4 := SurfaceAScope{
			Key:  ScopeKey{Family: FamilyV4, Interface: "wan0", PolicyID: "dyndns-v4"},
			FQDN: "edge.example.net", TTL: 300, Provider: provV4,
		}
		scV6 := SurfaceAScope{
			Key:  ScopeKey{Family: FamilyV6, Interface: "wan0", PolicyID: "dyndns-v6"},
			FQDN: "edge.example.net", TTL: 300, Provider: provV6,
		}
		obs := dualStackObserver("203.0.113.5", "2001:db8::5", 0)

		if err := m.Reconcile(context.Background(), []SurfaceAScope{scV4, scV6}, obs, nil, catalog); err != nil {
			t.Fatalf("initial dual-stack alias publish: %v", err)
		}

		// Withdraw ONLY A (via dyndns-v4) while AAAA (via dyndns-v6) remains live.
		now = now.Add(time.Minute)
		if err := m.Reconcile(context.Background(), []SurfaceAScope{scV6}, obs, nil, catalog); err != nil {
			t.Fatalf("withdraw v4 alias: %v", err)
		}
		if _, _, _, offlines := log.snapshot(); offlines != 0 {
			t.Fatalf("#19912: alias withdraw sent offline=YES (%d times) while opposite-family alias at same endpoint+account remained live", offlines)
		}

		// Now withdraw the last remaining family (AAAA via dyndns-v6) -> must emit offline=YES once.
		now = now.Add(time.Minute)
		if err := m.Reconcile(context.Background(), nil, obs, nil, catalog); err != nil {
			t.Fatalf("withdraw last v6 alias: %v", err)
		}
		if _, _, _, offlines := log.snapshot(); offlines != 1 {
			t.Fatalf("#19912: last-family alias withdraw offlines = %d, want 1", offlines)
		}
	})

	t.Run("DistinctAccountsOnSameEndpointStillWithdrawIndependently", func(t *testing.T) {
		log := &dnsReqLog{}
		srv := httptest.NewServer(log.handler("good 203.0.113.5\n"))
		defer srv.Close()

		now := time.Unix(1_700_000_000, 0)
		m := newDyndnsManager(t, func() time.Time { return now })

		provA := &config.DDNSProvider{
			Name: "acct-a", Backend: "dyndns2", Server: srv.URL,
			Username: "user-a", Password: config.NewSecret("pw-a"),
		}
		provB := &config.DDNSProvider{
			Name: "acct-b", Backend: "dyndns2", Server: srv.URL,
			Username: "user-b", Password: config.NewSecret("pw-b"),
		}
		catalog := map[string]*config.DDNSProvider{"acct-a": provA, "acct-b": provB}
		scV4 := SurfaceAScope{
			Key:  ScopeKey{Family: FamilyV4, Interface: "wan0", PolicyID: "acct-a"},
			FQDN: "edge.example.net", TTL: 300, Provider: provA,
		}
		scV6 := SurfaceAScope{
			Key:  ScopeKey{Family: FamilyV6, Interface: "wan0", PolicyID: "acct-b"},
			FQDN: "edge.example.net", TTL: 300, Provider: provB,
		}
		obs := dualStackObserver("203.0.113.5", "2001:db8::5", 0)

		if err := m.Reconcile(context.Background(), []SurfaceAScope{scV4, scV6}, obs, nil, catalog); err != nil {
			t.Fatalf("initial publish: %v", err)
		}
		now = now.Add(time.Minute)
		if err := m.Reconcile(context.Background(), []SurfaceAScope{scV6}, obs, nil, catalog); err != nil {
			t.Fatalf("withdraw acct-a v4: %v", err)
		}
		if _, _, _, offlines := log.snapshot(); offlines != 1 {
			t.Fatalf("#19912: distinct accounts on same endpoint must withdraw independently (offlines = %d, want 1)", offlines)
		}
	})

	t.Run("DuckDNSOmittedServerAndBareHostShareAuthorityKey", func(t *testing.T) {
		pOmitted := &config.DDNSProvider{
			Name: "duck-v4", Backend: "duckdns", Server: "",
			APIToken: config.NewSecret("tok-same"),
		}
		pBare := &config.DDNSProvider{
			Name: "duck-v6", Backend: "duckdns", Server: "www.duckdns.org",
			APIToken: config.NewSecret("tok-same"),
		}
		pSlash := &config.DDNSProvider{
			Name: "duck-slash", Backend: "duckdns", Server: "www.duckdns.org/",
			APIToken: config.NewSecret("tok-same"),
		}
		pFull := &config.DDNSProvider{
			Name: "duck-full", Backend: "duckdns", Server: "https://www.duckdns.org/update",
			APIToken: config.NewSecret("tok-same"),
		}
		pOtherTok := &config.DDNSProvider{
			Name: "duck-other", Backend: "duckdns", Server: "www.duckdns.org",
			APIToken: config.NewSecret("tok-other"),
		}

		kOmitted, ok1 := providerWithdrawAuthorityKey(pOmitted)
		kBare, ok2 := providerWithdrawAuthorityKey(pBare)
		kSlash, ok3 := providerWithdrawAuthorityKey(pSlash)
		kFull, ok4 := providerWithdrawAuthorityKey(pFull)
		kOther, ok5 := providerWithdrawAuthorityKey(pOtherTok)
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
			t.Fatalf("expected all DuckDNS providers to produce authority keys: %v %v %v %v %v", ok1, ok2, ok3, ok4, ok5)
		}
		if kOmitted != kBare || kOmitted != kSlash || kOmitted != kFull {
			t.Fatalf("#19912: DuckDNS endpoint spellings diverged: omitted=%q bare=%q slash=%q full=%q", kOmitted, kBare, kSlash, kFull)
		}
		if kOther == kOmitted {
			t.Fatal("#19912: distinct DuckDNS tokens must not share an authority key")
		}
	})

	t.Run("ConcurrentReconcileDoesNotClobberActiveSiblingIndex", func(t *testing.T) {
		log := &dnsReqLog{}
		srv := httptest.NewServer(log.handler("good 203.0.113.5\n"))
		defer srv.Close()

		now := time.Unix(1_700_000_000, 0)
		m := newDyndnsManager(t, func() time.Time { return now })

		provV4 := &config.DDNSProvider{
			Name: "dyndns-v4", Backend: "dyndns2", Server: srv.URL,
			Username: "acct-shared", Password: config.NewSecret("pw-shared"),
		}
		provV6 := &config.DDNSProvider{
			Name: "dyndns-v6", Backend: "dyndns2", Server: srv.URL,
			Username: "acct-shared", Password: config.NewSecret("pw-shared"),
		}
		catalog := map[string]*config.DDNSProvider{
			"dyndns-v4": provV4,
			"dyndns-v6": provV6,
		}
		scV4 := SurfaceAScope{
			Key:  ScopeKey{Family: FamilyV4, Interface: "wan0", PolicyID: "dyndns-v4"},
			FQDN: "concurrent.example.net", TTL: 300, Provider: provV4,
		}
		scV6 := SurfaceAScope{
			Key:  ScopeKey{Family: FamilyV6, Interface: "wan0", PolicyID: "dyndns-v6"},
			FQDN: "concurrent.example.net", TTL: 300, Provider: provV6,
		}
		obs := dualStackObserver("203.0.113.5", "2001:db8::5", 0)

		if err := m.Reconcile(context.Background(), []SurfaceAScope{scV4, scV6}, obs, nil, catalog); err != nil {
			t.Fatalf("initial dual-stack publish: %v", err)
		}

		// Pass A removes v4 (Pass 2 withdraw) while pausing inside Pass 1
		// observeIO for scV6 (with m.mu released). While Pass A is paused,
		// Pass B runs a full Reconcile to completion and unregisters its own
		// sibling index. Pass A must retain its own sibling index and STILL
		// suppress offline=YES for v4 while v6 stays owned.
		passAEntered := make(chan struct{})
		releasePassA := make(chan struct{})
		obsPassA := func(ctx context.Context, sc SurfaceAScope) (AddressObservation, bool) {
			close(passAEntered)
			<-releasePassA
			return obs(ctx, sc)
		}

		passADone := make(chan error, 1)
		go func() {
			passADone <- m.Reconcile(context.Background(), []SurfaceAScope{scV6}, obsPassA, nil, catalog)
		}()

		<-passAEntered
		// Overlapping Pass B completes while Pass A is inside observeIO.
		if err := m.Reconcile(context.Background(), []SurfaceAScope{scV4, scV6}, obs, nil, catalog); err != nil {
			t.Fatalf("overlapping Pass B: %v", err)
		}
		close(releasePassA)
		if err := <-passADone; err != nil {
			t.Fatalf("Pass A reconcile: %v", err)
		}

		if _, _, _, offlines := log.snapshot(); offlines != 0 {
			t.Fatalf("#19912/#19914: overlapping Reconcile clobbered Pass A sibling index (offlines=%d, want 0)", offlines)
		}
		m.mu.Lock()
		activeRemaining := len(m.activeSiblingIndexes)
		m.mu.Unlock()
		if activeRemaining != 0 {
			t.Fatalf("expected 0 active sibling indices after both passes finished, got %d", activeRemaining)
		}
	})
}
