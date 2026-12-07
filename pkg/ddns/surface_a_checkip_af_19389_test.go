package ddns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// surface_a_checkip_af_19389_test.go: FAIL-ON-REVERT coverage for #19389 —
// (1) Surface A checkip HTTP clients MUST dial strictly over the scope's
// address family (tcp4 for FamilyV4, tcp6 for FamilyV6) on family-isolated
// cached pools, and fail closed on source-address/family mismatch.
// (2) Persistent observation failures (ok=false across repeated passes) MUST
// surface in StatusViews (State=error, LastError, LastErrorAt) and
// SurfaceAStats (ObserveFail, ObserveFailing) while preserving durable
// ownership (never withdrawing on observation failure) and clearing cleanly
// on recovery.

// startDualStackTLSCheckIPServer binds BOTH 127.0.0.1:<port> (tcp4) and
// [::1]:<port> (tcp6) on the same port with a self-signed TLS cert valid for
// localhost, 127.0.0.1, and ::1. Returns the https://localhost:<port>/checkip
// URL, the cert pool, and atomic hit counters for IPv4 vs IPv6 connections.
// Fails the test if the host has no IPv6 loopback or localhost does not
// resolve to both families.
func startDualStackTLSCheckIPServer(t *testing.T, handler http.Handler) (string, *x509.CertPool, *atomic.Int32, *atomic.Int32) {
	t.Helper()

	addrs, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", "localhost")
	if err != nil {
		t.Fatalf("localhost lookup failed: %v", err)
	}
	var has4, has6 bool
	for _, a := range addrs {
		if a.Unmap().Is4() {
			has4 = true
		} else {
			has6 = true
		}
	}
	if !has4 || !has6 {
		t.Fatalf("localhost is not dual-stack on this host (v4=%v v6=%v)", has4, has6)
	}

	var ln4, ln6 net.Listener
	var port int
	for attempt := 0; attempt < 16; attempt++ {
		l4, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp4: %v", err)
		}
		p := l4.Addr().(*net.TCPAddr).Port
		l6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", p))
		if err != nil {
			_ = l4.Close()
			continue
		}
		ln4, ln6, port = l4, l6, p
		break
	}
	if ln4 == nil || ln6 == nil {
		t.Fatal("could not bind matching tcp4/tcp6 loopback port on this host")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		_ = ln4.Close()
		_ = ln6.Close()
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		_ = ln4.Close()
		_ = ln6.Close()
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		_ = ln4.Close()
		_ = ln6.Close()
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	var v4Hits, v6Hits atomic.Int32
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if a, perr := netip.ParseAddr(host); perr == nil && a.Unmap().Is4() {
			v4Hits.Add(1)
		} else {
			v6Hits.Add(1)
		}
		handler.ServeHTTP(w, r)
	})

	srv4 := &http.Server{Handler: wrapped}
	srv6 := &http.Server{Handler: wrapped}
	go func() { _ = srv4.Serve(tls.NewListener(ln4, tlsCfg)) }()
	go func() { _ = srv6.Serve(tls.NewListener(ln6, tlsCfg)) }()
	t.Cleanup(func() {
		_ = srv4.Close()
		_ = srv6.Close()
	})

	return fmt.Sprintf("https://localhost:%d/checkip", port), pool, &v4Hits, &v6Hits
}

// TestCheckIPClientDualStackPinsScopeFamilyAndIsolatesPools19389 is the core
// Half-1 RED-on-revert proof: against a dual-stack TLS checkip endpoint that
// echoes a public IPv4 on IPv4 connections and a public IPv6 on IPv6
// connections, probing FamilyV6 first (warming an HTTP/2 keep-alive connection
// to [::1]) and then FamilyV4 MUST dial tcp6 and tcp4 respectively on separate
// cached pools so BOTH families observe cleanly.
func TestCheckIPClientDualStackPinsScopeFamilyAndIsolatesPools19389(t *testing.T) {
	const (
		pubV4 = "93.184.216.34"
		pubV6 = "2606:4700:4700::1111"
	)
	checkipURL, pool, v4Hits, v6Hits := startDualStackTLSCheckIPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if a, err := netip.ParseAddr(host); err == nil && a.Unmap().Is4() {
			_, _ = w.Write([]byte("ip=" + pubV4 + "\n"))
			return
		}
		_, _ = w.Write([]byte("ip=" + pubV6 + "\n"))
	}))

	m := NewSurfaceAManager()
	m.SetCheckIPRootCAsForTesting(pool)
	prov := &config.DDNSProvider{
		Name:       "dual",
		Backend:    "cloudflare",
		CheckIPURL: checkipURL,
	}

	// Probe FamilyV6 FIRST so an HTTP/2 keep-alive connection to [::1] is warm
	// in the transport pool. Without family pinning + separate pools, the
	// FamilyV4 probe below deterministically reuses the warm [::1] connection
	// (or Happy Eyeballs prefers IPv6) and receives pubV6 -> ok=false.
	c6, err := m.CheckIPClient(prov, FamilyV6)
	if err != nil {
		t.Fatalf("CheckIPClient(FamilyV6): %v", err)
	}
	a6, ok6, err6 := CheckIPBound(context.Background(), c6, checkipURL, false, nil, nil)
	if !ok6 || err6 != nil || a6.String() != pubV6 {
		t.Fatalf("FamilyV6 checkip = (%v, ok=%v, err=%v), want (%s, true, nil)", a6, ok6, err6, pubV6)
	}
	if got := v6Hits.Load(); got != 1 {
		t.Fatalf("FamilyV6 probe must dial tcp6; v6Hits=%d v4Hits=%d", got, v4Hits.Load())
	}

	c4, err := m.CheckIPClient(prov, FamilyV4)
	if err != nil {
		t.Fatalf("CheckIPClient(FamilyV4): %v", err)
	}
	if c4 == c6 {
		t.Fatal("#19389: FamilyV4 and FamilyV6 checkip clients must not share a pool")
	}
	a4, ok4, err4 := CheckIPBound(context.Background(), c4, checkipURL, true, nil, nil)
	if !ok4 || err4 != nil || a4.String() != pubV4 {
		t.Fatalf("FamilyV4 checkip = (%v, ok=%v, err=%v), want (%s, true, nil)", a4, ok4, err4, pubV4)
	}
	if got := v4Hits.Load(); got != 1 {
		t.Fatalf("FamilyV4 probe must dial tcp4 (not reuse [::1] pool or Happy Eyeballs v6); v4Hits=%d v6Hits=%d",
			got, v6Hits.Load())
	}

	// Verify same-family pool reuse across repeated calls.
	c4Again, err := m.CheckIPClient(prov, FamilyV4)
	if err != nil || c4Again != c4 {
		t.Fatalf("FamilyV4 checkip client must be cached and reused (%p vs %p, err=%v)", c4, c4Again, err)
	}
	c6Again, err := m.CheckIPClient(prov, FamilyV6)
	if err != nil || c6Again != c6 {
		t.Fatalf("FamilyV6 checkip client must be cached and reused (%p vs %p, err=%v)", c6, c6Again, err)
	}
}

// TestCheckIPClientCrossFamilyFailsClosed19389 proves that:
// (a) FamilyV6 checkip fails closed against an IPv4-only TLS endpoint (127.0.0.1),
// (b) FamilyV4 checkip fails closed against an IPv6-only TLS endpoint ([::1]),
// (c) a configured source-address in the opposite family fails closed at client
// resolution (so #5327 source-binding is never silently skipped),
// (d) an invalid Family (0) fails closed, and
// (e) family-pinned checkip clients retain guardRedirect.
func TestCheckIPClientCrossFamilyFailsClosed19389(t *testing.T) {
	// (a) FamilyV6 against IPv4-only TLS server (127.0.0.1).
	var v4OnlyHits atomic.Int32
	srv4 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v4OnlyHits.Add(1)
		_, _ = w.Write([]byte("2606:4700:4700::1111\n"))
	}))
	defer srv4.Close()

	m := NewSurfaceAManager()
	pool4 := x509.NewCertPool()
	pool4.AddCert(srv4.Certificate())
	m.SetCheckIPRootCAsForTesting(pool4)

	prov := &config.DDNSProvider{Name: "p", Backend: "cloudflare", CheckIPURL: srv4.URL}
	c6, err := m.CheckIPClient(prov, FamilyV6)
	if err != nil {
		t.Fatalf("CheckIPClient(FamilyV6): %v", err)
	}
	if _, ok, cerr := CheckIPBound(context.Background(), c6, srv4.URL, false, nil, nil); ok || cerr == nil {
		t.Fatalf("FamilyV6 checkip against IPv4-only listener must fail closed; ok=%v err=%v", ok, cerr)
	}
	if hits := v4OnlyHits.Load(); hits != 0 {
		t.Fatalf("FamilyV6 checkip reached IPv4-only listener %d time(s); tcp6 pin missing", hits)
	}

	// (b) FamilyV4 against IPv6-only TLS server ([::1]).
	ln6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6 [::1]: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		_ = ln6.Close()
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "::1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		_ = ln6.Close()
		t.Fatalf("create cert: %v", err)
	}
	cert6, err := x509.ParseCertificate(der)
	if err != nil {
		_ = ln6.Close()
		t.Fatalf("parse cert: %v", err)
	}
	var v6OnlyHits atomic.Int32
	srv6 := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v6OnlyHits.Add(1)
		_, _ = w.Write([]byte("93.184.216.34\n"))
	})}
	go func() {
		_ = srv6.Serve(tls.NewListener(ln6, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		}))
	}()
	t.Cleanup(func() { _ = srv6.Close() })

	pool6 := x509.NewCertPool()
	pool6.AddCert(cert6)
	m6 := NewSurfaceAManager()
	m6.SetCheckIPRootCAsForTesting(pool6)
	v6URL := "https://" + ln6.Addr().String() + "/checkip"
	prov6 := &config.DDNSProvider{Name: "p6", Backend: "cloudflare", CheckIPURL: v6URL}
	c4Only, err := m6.CheckIPClient(prov6, FamilyV4)
	if err != nil {
		t.Fatalf("CheckIPClient(FamilyV4): %v", err)
	}
	if _, ok, cerr := CheckIPBound(context.Background(), c4Only, v6URL, true, nil, nil); ok || cerr == nil {
		t.Fatalf("FamilyV4 checkip against IPv6-only listener must fail closed; ok=%v err=%v", ok, cerr)
	}
	if hits := v6OnlyHits.Load(); hits != 0 {
		t.Fatalf("FamilyV4 checkip reached IPv6-only listener %d time(s); tcp4 pin missing", hits)
	}

	// (c) Configured source-address in opposite family fails closed at bind resolution.
	provV4Src := &config.DDNSProvider{
		Name:            "p-v4src",
		Backend:         "cloudflare",
		RFC2136Endpoint: config.RFC2136Endpoint{SourceAddress: "127.0.0.2"},
	}
	if _, err := m.CheckIPClient(provV4Src, FamilyV6); err == nil {
		t.Fatal("IPv4 source-address with FamilyV6 checkip scope must fail closed at client resolution")
	}
	if _, err := NewCheckIPClientForFamily(provV4Src, FamilyV6); err == nil {
		t.Fatal("NewCheckIPClientForFamily: IPv4 source-address with FamilyV6 must fail closed")
	}
	provV6Src := &config.DDNSProvider{
		Name:            "p-v6src",
		Backend:         "cloudflare",
		RFC2136Endpoint: config.RFC2136Endpoint{SourceAddress: "::1"},
	}
	if _, err := m.CheckIPClient(provV6Src, FamilyV4); err == nil {
		t.Fatal("IPv6 source-address with FamilyV4 checkip scope must fail closed at client resolution")
	}

	// (d) Invalid family (0) fails closed.
	if _, err := m.CheckIPClient(prov, 0); err == nil {
		t.Fatal("CheckIPClient with family=0 must fail closed")
	}
	if _, err := NewCheckIPClientForFamily(prov, 0); err == nil {
		t.Fatal("NewCheckIPClientForFamily with family=0 must fail closed")
	}

	// (e) Family-pinned clients keep guardRedirect.
	c4, err := NewCheckIPClientForFamily(prov, FamilyV4)
	if err != nil {
		t.Fatalf("NewCheckIPClientForFamily(v4): %v", err)
	}
	if c4.CheckRedirect == nil || c6.CheckRedirect == nil {
		t.Fatal("family-pinned checkip clients must carry guardRedirect CheckRedirect policy")
	}
}

// TestSurfaceAReconcileKeepsAndReapsFamilyPinnedCheckIPClients19389 proves
// Reconcile's httpClientCache.reap preserves live family-pinned checkip clients
// across passes (keeping keep-alive pooling intact) and closes+evicts them once
// the scope's binding changes or is removed (#2956 + #19389).
func TestSurfaceAReconcileKeepsAndReapsFamilyPinnedCheckIPClients19389(t *testing.T) {
	var closed []*http.Client
	orig := closeIdleConns
	closeIdleConns = func(cl *http.Client) {
		closed = append(closed, cl)
		orig(cl)
	}
	t.Cleanup(func() { closeIdleConns = orig })

	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, newFakeUpdater(), func() time.Time { return now })
	m.httpClients = newHTTPClientCache()

	provOld := &config.DDNSProvider{
		Name:            "p",
		Backend:         "generic",
		CheckIPURL:      "https://checkip.example/",
		RFC2136Endpoint: config.RFC2136Endpoint{SourceAddress: "192.0.2.10"},
	}
	scOld := SurfaceAScope{
		Key:      ScopeKey{Family: FamilyV4, Interface: "ge-0-0-0", Unit: 0, PolicyID: "p", FQDN: "wan.example.net"},
		FQDN:     "wan.example.net",
		TTL:      300,
		Source:   AddressSourceCheckIP,
		Provider: provOld,
	}

	clOld, err := m.CheckIPClient(provOld, FamilyV4)
	if err != nil {
		t.Fatalf("CheckIPClient(old): %v", err)
	}

	// Pass 1: scope is live -> reap must KEEP clOld.
	_ = m.Reconcile(context.Background(), []SurfaceAScope{scOld}, fixedObserver("93.184.216.34"), nil, map[string]*config.DDNSProvider{"p": provOld})
	if len(closed) != 0 {
		t.Fatalf("live family-pinned checkip client was closed during Reconcile; closed=%d", len(closed))
	}
	clOldAgain, err := m.CheckIPClient(provOld, FamilyV4)
	if err != nil || clOldAgain != clOld {
		t.Fatalf("live family-pinned checkip client was evicted instead of retained (%p vs %p)", clOld, clOldAgain)
	}

	// Pass 2: source-address changes -> reap must close & evict clOld.
	provNew := *provOld
	provNew.SourceAddress = "192.0.2.11"
	scNew := scOld
	scNew.Provider = &provNew
	_ = m.Reconcile(context.Background(), []SurfaceAScope{scNew}, fixedObserver("93.184.216.34"), nil, map[string]*config.DDNSProvider{"p": &provNew})

	var sawOldClosed bool
	for _, cl := range closed {
		if cl == clOld {
			sawOldClosed = true
		}
	}
	if !sawOldClosed {
		t.Fatal("superseded family-pinned checkip client was not closed/reaped when binding changed")
	}
}

// TestSurfaceAPersistentObservationFailureSurfacesAndRecovers19389 is the core
// Half-2 RED-on-revert proof: driving repeated ok=false observations on a
// previously published scope MUST expose persistent observation failure in
// StatusViews (State=error, LastError, LastErrorAt, while keeping Published at
// the stale confirmed IP and never withdrawing ownership) and SurfaceAStats
// (ObserveFail, ObserveFailing), and MUST recover cleanly on ok=true.
func TestSurfaceAPersistentObservationFailureSurfacesAndRecovers19389(t *testing.T) {
	fu := newFakeUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, fu, func() time.Time { return now })

	scOwned := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-0", Unit: 0, PolicyID: "p", FQDN: "owned.example.net"},
		FQDN:   "owned.example.net",
		TTL:    300,
		Source: AddressSourceCheckIP,
	}
	scFresh := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV6, Interface: "ge-0-0-0", Unit: 0, PolicyID: "p", FQDN: "fresh.example.net"},
		FQDN:   "fresh.example.net",
		TTL:    300,
		Source: AddressSourceCheckIP,
	}

	// Publish scOwned cleanly first.
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scOwned}, fixedObserver("93.184.216.34"), nil, nil); err != nil {
		t.Fatalf("initial publish: %v", err)
	}
	if v := onlyViewForFQDN19389(t, m, []SurfaceAScope{scOwned}, "owned.example.net"); v.State != SurfaceAStatePublished || v.Published != "93.184.216.34" || v.LastError != "" {
		t.Fatalf("initial view = %+v, want published/93.184.216.34 with empty LastError", v)
	}

	failObs := func(_ context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		if sc.Key.Family == FamilyV4 {
			return AddressObservation{
				Source: AddressSourceCheckIP,
				Err:    "checkip endpoint returned no usable IPv4 address",
			}, false
		}
		// Simulate bare ok=false (no Err text) as well — engine must still record a reason.
		return AddressObservation{}, false
	}

	// Pass 1 & 2 (below persistent threshold=3): ObserveFail climbs, but
	// transient misses do not prematurely flip published/pending states.
	for pass := 1; pass < surfaceAPersistentObserveFailureThreshold; pass++ {
		now = now.Add(30 * time.Second)
		if err := m.Reconcile(context.Background(), []SurfaceAScope{scOwned, scFresh}, failObs, nil, nil); err != nil {
			t.Fatalf("fail pass %d unexpected err: %v", pass, err)
		}
		st := m.Stats()
		if st.ObserveFail != uint64(pass*2) || st.ObserveFailing != 0 {
			t.Fatalf("pass %d: stats ObserveFail=%d ObserveFailing=%d, want %d / 0",
				pass, st.ObserveFail, st.ObserveFailing, pass*2)
		}
		if v := onlyViewForFQDN19389(t, m, []SurfaceAScope{scOwned, scFresh}, "owned.example.net"); v.State != SurfaceAStatePublished {
			t.Fatalf("pass %d (transient): owned scope state=%q, want %q", pass, v.State, SurfaceAStatePublished)
		}
		if v := onlyViewForFQDN19389(t, m, []SurfaceAScope{scOwned, scFresh}, "fresh.example.net"); v.State != SurfaceAStatePending {
			t.Fatalf("pass %d (transient): never-published scope state=%q, want %q", pass, v.State, SurfaceAStatePending)
		}
	}

	// Pass 3 (reaches persistent threshold): BOTH owned and never-published
	// scopes MUST transition to State=error with LastError + LastErrorAt set,
	// ObserveFailing==2, and ZERO withdraws (never-blackhole rule preserved).
	now = now.Add(30 * time.Second)
	failAt := now
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scOwned, scFresh}, failObs, nil, nil); err != nil {
		t.Fatalf("persistent fail pass unexpected err: %v", err)
	}
	if len(fu.deletes) != 0 {
		t.Fatalf("persistent observation failure must NEVER withdraw ownership; deletes=%v", fu.deletes)
	}
	st := m.Stats()
	if st.Scopes != 1 {
		t.Fatalf("owned record must stay durable across observation failures; Scopes=%d", st.Scopes)
	}
	if st.ObserveFail != uint64(surfaceAPersistentObserveFailureThreshold*2) {
		t.Fatalf("Stats().ObserveFail = %d, want %d", st.ObserveFail, surfaceAPersistentObserveFailureThreshold*2)
	}
	if st.ObserveFailing != 2 {
		t.Fatalf("Stats().ObserveFailing = %d, want 2", st.ObserveFailing)
	}

	vOwned := onlyViewForFQDN19389(t, m, []SurfaceAScope{scOwned, scFresh}, "owned.example.net")
	if vOwned.State != SurfaceAStateError {
		t.Fatalf("#19389: persistently failing owned scope stayed %q; must report %q", vOwned.State, SurfaceAStateError)
	}
	if vOwned.Published != "93.184.216.34" {
		t.Fatalf("Published must retain last confirmed address 93.184.216.34, got %q", vOwned.Published)
	}
	if !strings.Contains(vOwned.LastError, "no usable IPv4 address") {
		t.Fatalf("owned scope LastError = %q, want checkip reason", vOwned.LastError)
	}
	if !vOwned.LastErrorAt.Equal(failAt) {
		t.Fatalf("owned scope LastErrorAt = %v, want %v", vOwned.LastErrorAt, failAt)
	}

	vFresh := onlyViewForFQDN19389(t, m, []SurfaceAScope{scOwned, scFresh}, "fresh.example.net")
	if vFresh.State != SurfaceAStateError || vFresh.LastError == "" || !vFresh.LastErrorAt.Equal(failAt) {
		t.Fatalf("#19389: persistently failing unowned scope must report error + reason + timestamp, got %+v", vFresh)
	}

	// Recovery with UNCHANGED address on scOwned (triggers skipped unchanged, no
	// wire upsert) + removal of unowned scFresh from config: scOwned MUST
	// recover immediately to published with empty LastError, and ObserveFailing
	// MUST drop back to 0.
	upsertsBefore := len(fu.upserts)
	now = now.Add(30 * time.Second)
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scOwned}, fixedObserver("93.184.216.34"), nil, nil); err != nil {
		t.Fatalf("recovery pass unexpected err: %v", err)
	}
	if len(fu.upserts) != upsertsBefore {
		t.Fatalf("recovery with unchanged address should skip wire upsert; upserts %d -> %d", upsertsBefore, len(fu.upserts))
	}
	vRec := onlyViewForFQDN19389(t, m, []SurfaceAScope{scOwned}, "owned.example.net")
	if vRec.State != SurfaceAStatePublished || vRec.LastError != "" || !vRec.LastErrorAt.IsZero() {
		t.Fatalf("after observation recovery, owned scope must return to published with empty LastError; got %+v", vRec)
	}
	if stRec := m.Stats(); stRec.ObserveFailing != 0 {
		t.Fatalf("after recovery + unowned scope removal, ObserveFailing = %d, want 0", stRec.ObserveFailing)
	}

	// Verify credential defense-in-depth: even if an observer puts userinfo in
	// AddressObservation.Err, StatusViews scrubs it via scrubLastErrorText.
	leakyObs := func(_ context.Context, _ SurfaceAScope) (AddressObservation, bool) {
		return AddressObservation{
			Source: AddressSourceCheckIP,
			Err:    "dial https://user:TOP-SECRET-19389@checkip.example/: refused",
		}, false
	}
	for i := 0; i < surfaceAPersistentObserveFailureThreshold; i++ {
		now = now.Add(30 * time.Second)
		_ = m.Reconcile(context.Background(), []SurfaceAScope{scOwned}, leakyObs, nil, nil)
	}
	vScrub := onlyViewForFQDN19389(t, m, []SurfaceAScope{scOwned}, "owned.example.net")
	if strings.Contains(vScrub.LastError, "TOP-SECRET-19389") {
		t.Fatalf("StatusViews leaked userinfo secret from AddressObservation.Err: %q", vScrub.LastError)
	}
}

// TestSurfaceACheckIPTimeoutBackoffEscalatesAndRecovers19389 proves that a hung
// checkip scope preserves #19517 observe backoff AND escalates to
// SurfaceAStateError once consecutive timed-out attempts reach the persistent
// threshold, then recovers cleanly once the endpoint responds.
func TestSurfaceACheckIPTimeoutBackoffEscalatesAndRecovers19389(t *testing.T) {
	fu := newFakeUpdater()
	var nowMu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, fu, func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	})

	sc := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-0", Unit: 0, PolicyID: "p", FQDN: "timeout.example.net"},
		FQDN:   "timeout.example.net",
		TTL:    300,
		Source: AddressSourceCheckIP,
	}
	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("93.184.216.34"), nil, nil); err != nil {
		t.Fatalf("seed publish: %v", err)
	}

	var calls atomic.Int32
	hungObs := func(ctx context.Context, _ SurfaceAScope) (AddressObservation, bool) {
		calls.Add(1)
		<-ctx.Done()
		return AddressObservation{Source: AddressSourceCheckIP}, false
	}

	for attempt := 1; attempt <= surfaceAPersistentObserveFailureThreshold; attempt++ {
		nowMu.Lock()
		now = now.Add(2 * time.Hour) // advance past observe backoff
		nowMu.Unlock()
		// 800ms pass timeout -> ~400ms checkip observe sub-deadline with ~400ms
		// parent headroom so scheduler/GC jitter under -race cannot expire
		// parentCtx before recordObserveFailureLocked runs (#8218).
		ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		_ = m.Reconcile(ctx, []SurfaceAScope{sc}, hungObs, nil, nil)
		cancel()

		// Immediately inside backoff: must NOT re-invoke hungObs.
		before := calls.Load()
		nowMu.Lock()
		now = now.Add(time.Second)
		nowMu.Unlock()
		_ = m.Reconcile(context.Background(), []SurfaceAScope{sc}, hungObs, nil, nil)
		if calls.Load() != before {
			t.Fatalf("attempt %d: backed-off hung checkip scope re-ran observe inside backoff", attempt)
		}
	}

	v := onlyViewForFQDN19389(t, m, []SurfaceAScope{sc}, "timeout.example.net")
	if v.State != SurfaceAStateError || !strings.Contains(v.LastError, "timed out") {
		t.Fatalf("after %d timed-out checkip probes, want State=error with timeout reason; got %+v",
			surfaceAPersistentObserveFailureThreshold, v)
	}
	if st := m.Stats(); st.ObserveFailing != 1 || st.ObserveFail != uint64(surfaceAPersistentObserveFailureThreshold) || st.BackedOff < uint64(surfaceAPersistentObserveFailureThreshold) {
		t.Fatalf("unexpected stats after timed-out checkip probes: %+v", st)
	}

	// Recovery past backoff with a NEW IP publishes the new IP and clears error.
	nowMu.Lock()
	now = now.Add(2 * time.Hour)
	nowMu.Unlock()
	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("93.184.216.35"), nil, nil); err != nil {
		t.Fatalf("recovery publish: %v", err)
	}
	vAfter := onlyViewForFQDN19389(t, m, []SurfaceAScope{sc}, "timeout.example.net")
	if vAfter.State != SurfaceAStatePublished || vAfter.Published != "93.184.216.35" || vAfter.LastError != "" {
		t.Fatalf("after recovery publish, want published/93.184.216.35 with empty LastError; got %+v", vAfter)
	}
}

func onlyViewForFQDN19389(t *testing.T, m *SurfaceAManager, scopes []SurfaceAScope, fqdn string) SurfaceAStatusView {
	t.Helper()
	for _, v := range m.StatusViews(scopes) {
		if v.FQDN == fqdn {
			return v
		}
	}
	t.Fatalf("StatusViews missing row for %q", fqdn)
	return SurfaceAStatusView{}
}

// TestCheckIPNilClientPinsRequestedFamily19389 proves CheckIP(ctx, nil, ...)
// pins its default fallback HTTP client to tcp4/tcp6 matching wantV4 instead of
// using an unpinned dual-stack client (#19389). Uses raw TCP accept counters so
// a regression to unpinned newHTTPClient() fails at the TCP accept count even
// before TLS verification runs (non-vacuous RED-on-revert).
func TestCheckIPNilClientPinsRequestedFamily19389(t *testing.T) {
	startTCPAcceptCounter := func(network, addr string) (string, *atomic.Int32) {
		t.Helper()
		ln, err := net.Listen(network, addr)
		if err != nil {
			t.Fatalf("listen %s %s: %v", network, addr, err)
		}
		var accepts atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				accepts.Add(1)
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			<-done
		})
		return "https://" + ln.Addr().String() + "/checkip", &accepts
	}

	// wantV4=false against an IPv4-only TCP listener must fail closed at tcp6
	// dial without establishing any TCP connection.
	v4URL, tcp4Accepts := startTCPAcceptCounter("tcp4", "127.0.0.1:0")
	if _, ok, err := CheckIP(context.Background(), nil, v4URL, false, nil); ok || err == nil {
		t.Fatalf("CheckIP(nil, v4-only, wantV4=false) = (ok=%v, err=%v), want (false, non-nil)", ok, err)
	}
	if n := tcp4Accepts.Load(); n != 0 {
		t.Fatalf("CheckIP(nil, wantV4=false) established %d TCP connection(s) to IPv4-only listener; nil fallback must pin tcp6", n)
	}

	// wantV4=true against an IPv6-only TCP listener must fail closed at tcp4
	// dial without establishing any TCP connection.
	v6URL, tcp6Accepts := startTCPAcceptCounter("tcp6", "[::1]:0")
	if _, ok, err := CheckIP(context.Background(), nil, v6URL, true, nil); ok || err == nil {
		t.Fatalf("CheckIP(nil, v6-only, wantV4=true) = (ok=%v, err=%v), want (false, non-nil)", ok, err)
	}
	if n := tcp6Accepts.Load(); n != 0 {
		t.Fatalf("CheckIP(nil, wantV4=true) established %d TCP connection(s) to IPv6-only listener; nil fallback must pin tcp4", n)
	}
}

// TestSurfaceAObserveFailureClearedOnRemovedOwnedAndStandby19389 proves that
// persistent observation-failure state (ObserveFailing + SurfaceAStateError +
// observeBackoff) is cleared on:
//  1. a removed-but-still-owned scope (withdraw fails -> stays withdraw-pending
//     in m.state & m.runtime, preserving withdraw error/backoff while clearing
//     observation failure),
//  2. partial HA standby demotion (per-RG gate returns false in Pass 1),
//  3. full HA standby demotion (ClearStandbyObserveFailures), and
//  4. source switch from checkip (with active observe backoff) to interface on
//     ok=true.
func TestSurfaceAObserveFailureClearedOnRemovedOwnedAndStandby19389(t *testing.T) {
	fu := newFakeUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, fu, func() time.Time { return now })

	sc := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-0", Unit: 0, RGOwner: 1, PolicyID: "p", FQDN: "ha.example.net"},
		FQDN:   "ha.example.net",
		TTL:    300,
		Source: AddressSourceCheckIP,
	}
	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("93.184.216.34"), nil, nil); err != nil {
		t.Fatalf("seed publish: %v", err)
	}

	failObs := func(context.Context, SurfaceAScope) (AddressObservation, bool) {
		return AddressObservation{Source: AddressSourceCheckIP, Err: "checkip unreachable"}, false
	}
	drivePersistentFail := func() {
		for i := 0; i < surfaceAPersistentObserveFailureThreshold; i++ {
			now = now.Add(30 * time.Second)
			_ = m.Reconcile(context.Background(), []SurfaceAScope{sc}, failObs, nil, nil)
		}
		if st := m.Stats(); st.ObserveFailing != 1 {
			t.Fatalf("precondition: ObserveFailing=%d, want 1", st.ObserveFailing)
		}
		if v := onlyViewForFQDN19389(t, m, []SurfaceAScope{sc}, "ha.example.net"); v.State != SurfaceAStateError {
			t.Fatalf("precondition: State=%q, want %q", v.State, SurfaceAStateError)
		}
	}

	// (1) Partial HA standby demotion: gate denies RG 1 in Pass 1 -> clears
	// ObserveFailing and SurfaceAStateError while retaining durable ownership.
	drivePersistentFail()
	now = now.Add(30 * time.Second)
	denyRG1 := func(k ScopeKey) bool { return k.RGOwner != 1 }
	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, failObs, denyRG1, nil); err != nil {
		t.Fatalf("partial standby reconcile: %v", err)
	}
	if st := m.Stats(); st.ObserveFailing != 0 || st.Scopes != 1 {
		t.Fatalf("partial standby demotion must clear ObserveFailing while keeping ownership; got %+v", st)
	}
	if v := onlyViewForFQDN19389(t, m, []SurfaceAScope{sc}, "ha.example.net"); v.State != SurfaceAStatePublished || v.LastError != "" {
		t.Fatalf("partial standby demotion view = %+v, want published with empty LastError", v)
	}

	// (2) Full HA standby demotion: ClearStandbyObserveFailures clears
	// ObserveFailing and SurfaceAStateError while preserving durable ownership.
	drivePersistentFail()
	m.ClearStandbyObserveFailures()
	if st := m.Stats(); st.ObserveFailing != 0 || st.Scopes != 1 {
		t.Fatalf("ClearStandbyObserveFailures must clear ObserveFailing while keeping ownership; got %+v", st)
	}
	if v := onlyViewForFQDN19389(t, m, []SurfaceAScope{sc}, "ha.example.net"); v.State != SurfaceAStatePublished || v.LastError != "" {
		t.Fatalf("full standby view = %+v, want published with empty LastError", v)
	}

	// (3) Removed-but-owned scope whose withdraw fails (stays withdraw-pending
	// in m.state & m.runtime): ObserveFailing MUST drop to 0 while withdraw
	// error/backoff remains intact.
	drivePersistentFail()
	fu.failEvery = true
	now = now.Add(30 * time.Second)
	if err := m.Reconcile(context.Background(), nil, failObs, nil, nil); err == nil {
		t.Fatal("expected withdraw failure when fu.failEvery=true")
	}
	if st := m.Stats(); st.ObserveFailing != 0 || st.Scopes != 1 {
		t.Fatalf("removed-but-owned withdraw-pending scope must clear ObserveFailing; got %+v", st)
	}
	rt := m.runtime[sc.scopeID()]
	if rt == nil || rt.observeFailures != 0 || rt.observeFailing || rt.observeErr != "" {
		t.Fatalf("removed-but-owned runtime observe state not cleared: %+v", rt)
	}
	if !rt.backoffFromWithdraw || rt.lastErr == "" {
		t.Fatalf("withdraw error/backoff must remain intact on removed-but-owned scope: %+v", rt)
	}
	fu.failEvery = false

	// (4) Source switch from checkip (with residual observe backoff) to
	// interface on ok=true clears observeNextEligible/observeBackoff.
	rt.observeNextEligible = now.Add(time.Hour)
	rt.observeBackoff = time.Minute
	scIf := sc
	scIf.Source = AddressSourceInterface
	now = now.Add(30 * time.Second)
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scIf}, fixedObserver("93.184.216.34"), nil, nil); err != nil {
		t.Fatalf("source-switch reconcile: %v", err)
	}
	if !rt.observeNextEligible.IsZero() || rt.observeBackoff != 0 {
		t.Fatalf("source switch ok=true must clear residual checkip observe backoff; rt=%+v", rt)
	}
}

// TestSurfaceAUnownedLocalWaitStaysPendingWhileOwnedEscalates19389 proves that
// unowned local dhcp/interface scopes waiting on initial lease/link bring-up
// record diagnostic LastError + ObserveFail without escalating to
// SurfaceAStateError / ObserveFailing, whereas owned local scopes (or any
// checkip scope) DO escalate on persistent failure.
func TestSurfaceAUnownedLocalWaitStaysPendingWhileOwnedEscalates19389(t *testing.T) {
	fu := newFakeUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, fu, func() time.Time { return now })

	scUnownedDHCP := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-0", Unit: 0, PolicyID: "p", FQDN: "unowned-dhcp.example.net"},
		FQDN:   "unowned-dhcp.example.net",
		TTL:    300,
		Source: AddressSourceDHCP,
	}
	scUnownedIf := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-1", Unit: 0, PolicyID: "p", FQDN: "unowned-if.example.net"},
		FQDN:   "unowned-if.example.net",
		TTL:    300,
		Source: AddressSourceInterface,
	}
	scOwnedDHCP := SurfaceAScope{
		Key:    ScopeKey{Family: FamilyV4, Interface: "ge-0-0-2", Unit: 0, PolicyID: "p", FQDN: "owned-dhcp.example.net"},
		FQDN:   "owned-dhcp.example.net",
		TTL:    300,
		Source: AddressSourceDHCP,
	}

	// Seed ownership ONLY on scOwnedDHCP.
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scOwnedDHCP}, fixedObserver("93.184.216.34"), nil, nil); err != nil {
		t.Fatalf("seed owned dhcp: %v", err)
	}

	waitObs := func(_ context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		return AddressObservation{
			Source: sc.Source,
			Err:    "waiting for IPv4 lease on " + sc.Key.Interface,
		}, false
	}
	all := []SurfaceAScope{scUnownedDHCP, scUnownedIf, scOwnedDHCP}
	for i := 0; i < surfaceAPersistentObserveFailureThreshold; i++ {
		now = now.Add(30 * time.Second)
		if err := m.Reconcile(context.Background(), all, waitObs, nil, nil); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
	}

	// Only scOwnedDHCP escalated (ObserveFailing == 1); unowned local scopes
	// stay pending with diagnostic LastError populated.
	if st := m.Stats(); st.ObserveFailing != 1 || st.ObserveFail != uint64(surfaceAPersistentObserveFailureThreshold*3) {
		t.Fatalf("Stats = %+v, want ObserveFailing=1 ObserveFail=%d", st, surfaceAPersistentObserveFailureThreshold*3)
	}
	for _, fqdn := range []string{"unowned-dhcp.example.net", "unowned-if.example.net"} {
		v := onlyViewForFQDN19389(t, m, all, fqdn)
		if v.State != SurfaceAStatePending {
			t.Fatalf("unowned local bring-up scope %s state=%q, want %q", fqdn, v.State, SurfaceAStatePending)
		}
		if !strings.Contains(v.LastError, "waiting for IPv4 lease") {
			t.Fatalf("unowned local bring-up scope %s missing diagnostic LastError: %q", fqdn, v.LastError)
		}
	}
	vOwned := onlyViewForFQDN19389(t, m, all, "owned-dhcp.example.net")
	if vOwned.State != SurfaceAStateError || vOwned.Published != "93.184.216.34" {
		t.Fatalf("owned dhcp scope with persistent observe failure = %+v, want error/93.184.216.34", vOwned)
	}
}
