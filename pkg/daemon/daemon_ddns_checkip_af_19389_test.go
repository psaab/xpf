package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ddns"
	"github.com/psaab/xpf/pkg/dhcp"
)

// daemon_ddns_checkip_af_19389_test.go: end-to-end daemon Surface A coverage
// for #19389:
//   - Dual-stack checkip TLS server with inet + inet6 scopes on ONE provider
//     verifying FamilyV4 dials tcp4 and FamilyV6 dials tcp6 so both observe
//     and publish cleanly.
//   - checkIPProbeWarned re-arms after recovery (and per-family isolation: inet
//     recovery does not suppress an ongoing inet6 warning).
//   - Persistent empty/wrong-family checkip response through d.surfaceAObserver
//     + d.surfaceA.mgr surfaces State=error + LastError in StatusViews and
//     ObserveFail/ObserveFailing in Stats, then recovers back to published.

func startDaemonDualStackTLSCheckIP(t *testing.T, handler http.Handler) (string, *x509.CertPool, *atomic.Int32, *atomic.Int32) {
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

// TestSurfaceADaemonDualStackCheckIPScopesBothObserve19389 drives the full
// daemon Surface A wiring (buildSurfaceAScopes + surfaceAObserver +
// SurfaceAManager.Reconcile) with BOTH inet and inet6 checkip scopes sharing
// ONE provider pointed at a dual-stack TLS checkip server. Both scopes must
// dial their respective address families (tcp4 / tcp6) and publish cleanly.
func TestSurfaceADaemonDualStackCheckIPScopesBothObserve19389(t *testing.T) {
	const (
		pubV4 = "93.184.216.34"
		pubV6 = "2606:4700:4700::1111"
	)
	checkipURL, pool, v4Hits, v6Hits := startDaemonDualStackTLSCheckIP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if a, err := netip.ParseAddr(host); err == nil && a.Unmap().Is4() {
			_, _ = w.Write([]byte(pubV4 + "\n"))
			return
		}
		_, _ = w.Write([]byte(pubV6 + "\n"))
	}))

	var pubMu sync.Mutex
	published := map[string]string{}
	dyndnsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pubMu.Lock()
		published[r.URL.Query().Get("hostname")] = r.URL.Query().Get("myip")
		pubMu.Unlock()
		_, _ = w.Write([]byte("good " + r.URL.Query().Get("myip") + "\n"))
	}))
	t.Cleanup(dyndnsSrv.Close)

	now := time.Unix(1_700_000_000, 0)
	mgr := ddns.NewSurfaceAManagerForTesting(filepath.Join(t.TempDir(), "iface-ddns.json"), nil, func() time.Time { return now })
	mgr.SetCheckIPRootCAsForTesting(pool)
	d := &Daemon{surfaceA: surfaceAState{mgr: mgr}}

	cfg := &config.Config{
		System: config.SystemConfig{
			Services: &config.SystemServicesConfig{
				DynamicDNS: &config.DDNSServicesConfig{
					Providers: map[string]*config.DDNSProvider{
						"dual-prov": {
							Name:       "dual-prov",
							Backend:    "dyndns2",
							Server:     dyndnsSrv.URL,
							Username:   "u",
							Password:   config.NewSecret("p"),
							CheckIPURL: checkipURL,
						},
					},
				},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							DynamicDNSInet: &config.InterfaceDynamicDNSConfig{
								Hostname:      "v4.example.net",
								Provider:      "dual-prov",
								AddressSource: string(ddns.AddressSourceCheckIP),
							},
							DynamicDNSInet6: &config.InterfaceDynamicDNSConfig{
								Hostname:      "v6.example.net",
								Provider:      "dual-prov",
								AddressSource: string(ddns.AddressSourceCheckIP),
							},
						},
					},
				},
			},
		},
	}

	scopes, invalid := d.buildSurfaceAScopes(cfg)
	if len(invalid) != 0 || len(scopes) != 2 {
		t.Fatalf("buildSurfaceAScopes: scopes=%d invalid=%d", len(scopes), len(invalid))
	}
	// Run inet6 FIRST to warm the [::1] HTTP/2 connection pool, then inet.
	ordered := []ddns.SurfaceAScope{scopes[1], scopes[0]}
	if ordered[0].Key.Family != ddns.FamilyV6 || ordered[1].Key.Family != ddns.FamilyV4 {
		t.Fatalf("unexpected family order: %v then %v", ordered[0].Key.Family, ordered[1].Key.Family)
	}
	if err := d.surfaceA.mgr.Reconcile(context.Background(), ordered, d.surfaceAObserver(cfg), nil, cfg.System.Services.DynamicDNS.Providers); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	if v4Hits.Load() != 1 || v6Hits.Load() != 1 {
		t.Fatalf("expected 1 tcp4 and 1 tcp6 checkip dial; got v4=%d v6=%d", v4Hits.Load(), v6Hits.Load())
	}
	pubMu.Lock()
	got4, got6 := published["v4.example.net"], published["v6.example.net"]
	pubMu.Unlock()
	if got4 != pubV4 || got6 != pubV6 {
		t.Fatalf("dual-stack checkip publish mismatch: v4=%q (want %q), v6=%q (want %q)", got4, pubV4, got6, pubV6)
	}
}

// TestCheckIPProbeWarnReArmsAfterRecovery19389 proves checkIPProbeWarned is
// keyed per scope (provider, iface, unit, family, error) and cleared for that
// scope upon recovery so:
//  1. a subsequent recurrence of the SAME failure on that scope warns again,
//  2. FamilyV4 recovery on ge-0/0/0 does NOT clear an ongoing FamilyV6 warning
//     on the same provider/interface, and
//  3. ge-0/0/0 FamilyV4 recovery does NOT clear an ongoing ge-0/0/1 FamilyV4
//     warning on the SAME shared provider (no cross-WAN warning spam).
func TestCheckIPProbeWarnReArmsAfterRecovery19389(t *testing.T) {
	var failWAN1 atomic.Bool
	failWAN1.Store(true)
	srv1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failWAN1.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("93.184.216.34\n"))
	}))
	t.Cleanup(srv1.Close)

	// Separate failing endpoint simulating WAN2 (same Provider.Name, different
	// interface/unit scope).
	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv2.Close)

	rec := captureWarnings(t)
	d := newCheckIPObserverDaemon(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv1.Certificate())
	pool.AddCert(srv2.Certificate())
	d.surfaceA.mgr.SetCheckIPRootCAsForTesting(pool)

	obs := d.surfaceAObserver(&config.Config{})
	scWAN1V4 := ddns.SurfaceAScope{
		Key:      ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/0", Unit: 0},
		FQDN:     "wan1.example.net",
		Source:   ddns.AddressSourceCheckIP,
		Provider: &config.DDNSProvider{Name: "shared-prov", Backend: "dyndns2", CheckIPURL: srv1.URL},
	}
	scWAN1V6 := ddns.SurfaceAScope{
		Key:      ddns.ScopeKey{Family: ddns.FamilyV6, Interface: "ge-0/0/0", Unit: 0},
		FQDN:     "wan1-v6.example.net",
		Source:   ddns.AddressSourceCheckIP,
		Provider: &config.DDNSProvider{Name: "shared-prov", Backend: "dyndns2", CheckIPURL: srv1.URL},
	}
	scWAN2V4 := ddns.SurfaceAScope{
		Key:      ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/1", Unit: 0},
		FQDN:     "wan2.example.net",
		Source:   ddns.AddressSourceCheckIP,
		Provider: &config.DDNSProvider{Name: "shared-prov", Backend: "dyndns2", CheckIPURL: srv2.URL},
	}

	// WAN1 v4 fails twice -> warned once.
	if _, ok := obs(context.Background(), scWAN1V4); ok {
		t.Fatal("503 must not yield an observation")
	}
	if _, ok := obs(context.Background(), scWAN1V4); ok {
		t.Fatal("503 (2) must not yield an observation")
	}
	if n := rec.count(checkIPWarnMsg); n != 1 {
		t.Fatalf("two consecutive 503s on WAN1 v4 logged %d time(s), want 1", n)
	}

	// WAN1 v6 fails (tcp6 dial against 127.0.0.1) -> warned once (total 2).
	if _, ok := obs(context.Background(), scWAN1V6); ok {
		t.Fatal("WAN1 v6 against IPv4-only server must fail closed")
	}
	if n := rec.count(checkIPWarnMsg); n != 2 {
		t.Fatalf("WAN1 v6 failure should add 1 warn (total 2), got %d", n)
	}

	// WAN2 v4 (same provider name, different interface) fails -> warned once (total 3).
	if _, ok := obs(context.Background(), scWAN2V4); ok {
		t.Fatal("WAN2 v4 503 must not yield an observation")
	}
	if n := rec.count(checkIPWarnMsg); n != 3 {
		t.Fatalf("WAN2 v4 failure should add 1 warn (total 3), got %d", n)
	}

	// WAN1 v4 recovers -> MUST clear ONLY (shared-prov, ge-0/0/0, 0, inet).
	failWAN1.Store(false)
	if obsv, ok := obs(context.Background(), scWAN1V4); !ok || obsv.Addr.String() != "93.184.216.34" {
		t.Fatalf("WAN1 v4 recovery probe = (%v, ok=%v), want 93.184.216.34/true", obsv.Addr, ok)
	}

	// Ongoing failures on WAN1 v6 AND WAN2 v4 MUST stay deduped (still 3 total!).
	if _, ok := obs(context.Background(), scWAN1V6); ok {
		t.Fatal("WAN1 v6 should still fail")
	}
	if _, ok := obs(context.Background(), scWAN2V4); ok {
		t.Fatal("WAN2 v4 should still fail")
	}
	if n := rec.count(checkIPWarnMsg); n != 3 {
		t.Fatalf("#19389: WAN1 v4 recovery cleared WAN1 v6 or WAN2 v4 warning dedup! count=%d, want 3", n)
	}

	// Same 503 recurs on WAN1 v4 AFTER recovery -> MUST warn again (total 4).
	failWAN1.Store(true)
	if _, ok := obs(context.Background(), scWAN1V4); ok {
		t.Fatal("recurring 503 must not yield an observation")
	}
	if n := rec.count(checkIPWarnMsg); n != 4 {
		t.Fatalf("#19389: recurring 503 after recovery logged %d total time(s), want 4", n)
	}
}

// TestSurfaceADaemonPersistentEmptyCheckIPSurfacesError19389 drives a real
// daemon observer + SurfaceAManager against a TLS checkip server that first
// answers with a valid IPv4 (scope becomes published), then switches to
// returning an empty/wrong-family body for 3+ passes. StatusViews must stop
// claiming `published` and surface State=error + LastError, Stats must expose
// ObserveFail/ObserveFailing, and recovery must restore `published`.
func TestSurfaceADaemonPersistentEmptyCheckIPSurfacesError19389(t *testing.T) {
	var body atomic.Value
	body.Store("93.184.216.34\n")
	checkipSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(checkipSrv.Close)

	dyndnsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("good " + r.URL.Query().Get("myip") + "\n"))
	}))
	t.Cleanup(dyndnsSrv.Close)

	now := time.Unix(1_700_000_000, 0)
	mgr := ddns.NewSurfaceAManagerForTesting(filepath.Join(t.TempDir(), "iface-ddns.json"), nil, func() time.Time { return now })
	pool := x509.NewCertPool()
	pool.AddCert(checkipSrv.Certificate())
	mgr.SetCheckIPRootCAsForTesting(pool)
	d := &Daemon{surfaceA: surfaceAState{mgr: mgr}}

	cfg := &config.Config{
		System: config.SystemConfig{
			Services: &config.SystemServicesConfig{
				DynamicDNS: &config.DDNSServicesConfig{
					Providers: map[string]*config.DDNSProvider{
						"chk-prov": {
							Name:       "chk-prov",
							Backend:    "dyndns2",
							Server:     dyndnsSrv.URL,
							Username:   "u",
							Password:   config.NewSecret("p"),
							CheckIPURL: checkipSrv.URL,
						},
					},
				},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							DynamicDNSInet: &config.InterfaceDynamicDNSConfig{
								Hostname:      "wan.example.net",
								Provider:      "chk-prov",
								AddressSource: string(ddns.AddressSourceCheckIP),
							},
						},
					},
				},
			},
		},
	}

	scopes, _ := d.buildSurfaceAScopes(cfg)
	obs := d.surfaceAObserver(cfg)

	// Pass 1: healthy publish.
	if err := mgr.Reconcile(context.Background(), scopes, obs, nil, cfg.System.Services.DynamicDNS.Providers); err != nil {
		t.Fatalf("initial publish: %v", err)
	}
	views := mgr.StatusViews(scopes)
	if len(views) != 1 || views[0].State != ddns.SurfaceAStatePublished || views[0].Published != "93.184.216.34" {
		t.Fatalf("initial views = %+v", views)
	}

	// Switch checkip server to return only a wrong-family IPv6 body for 3 passes.
	body.Store("2606:4700:4700::1111\n")
	for i := 0; i < 3; i++ {
		now = now.Add(30 * time.Second)
		if err := mgr.Reconcile(context.Background(), scopes, obs, nil, cfg.System.Services.DynamicDNS.Providers); err != nil {
			t.Fatalf("empty-body pass %d: %v", i, err)
		}
	}

	views = mgr.StatusViews(scopes)
	if len(views) != 1 || views[0].State != ddns.SurfaceAStateError {
		t.Fatalf("#19389: persistent wrong-family checkip must transition owned scope to error; got %+v", views)
	}
	if views[0].Published != "93.184.216.34" {
		t.Fatalf("Published must retain last confirmed IP 93.184.216.34, got %q", views[0].Published)
	}
	if !strings.Contains(views[0].LastError, "no usable IPv4 address") {
		t.Fatalf("LastError = %q, want empty/wrong-family IPv4 diagnostic", views[0].LastError)
	}
	if st := mgr.Stats(); st.ObserveFail != 3 || st.ObserveFailing != 1 || st.Scopes != 1 {
		t.Fatalf("Stats = %+v, want ObserveFail=3 ObserveFailing=1 Scopes=1", st)
	}

	// Recover checkip response -> scope returns to published cleanly.
	body.Store("93.184.216.34\n")
	now = now.Add(30 * time.Second)
	if err := mgr.Reconcile(context.Background(), scopes, obs, nil, cfg.System.Services.DynamicDNS.Providers); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	views = mgr.StatusViews(scopes)
	if len(views) != 1 || views[0].State != ddns.SurfaceAStatePublished || views[0].LastError != "" {
		t.Fatalf("after recovery, want published with empty LastError; got %+v", views)
	}
	if st := mgr.Stats(); st.ObserveFailing != 0 {
		t.Fatalf("after recovery, ObserveFailing = %d, want 0", st.ObserveFailing)
	}
}

// TestSurfaceADaemonLocalObserverDiagnosticsAndFullStandbyClear19389 proves:
//  1. dhcp and interface ok=false paths populate accurate Source + Err diagnostics,
//  2. full HA standby demotion in reconcileSurfaceAOnce (!d.ddnsWriterGateOpen())
//     clears prior ObserveFailing / SurfaceAStateError so a demoted node never
//     stays stuck reporting stale observation errors.
func TestSurfaceADaemonLocalObserverDiagnosticsAndFullStandbyClear19389(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
			},
		},
	}

	// (1a) dhcp source with nil d.dhcp -> Source=dhcp + Err set.
	d := newCheckIPObserverDaemon(t)
	obs := d.surfaceAObserver(cfg)
	scDHCP := ddns.SurfaceAScope{
		Key:    ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/0", Unit: 0},
		FQDN:   "dhcp.example.net",
		Source: ddns.AddressSourceDHCP,
	}
	if got, ok := obs(context.Background(), scDHCP); ok || got.Source != ddns.AddressSourceDHCP || !strings.Contains(got.Err, "dhcp client manager unavailable") {
		t.Fatalf("dhcp nil-manager obs = (%+v, ok=%v)", got, ok)
	}

	// (1b) dhcp source with live manager but no lease yet -> waiting for IPv4 dhcp lease.
	d.dhcp = dhcp.NewManagerForTesting(nil)
	obs = d.surfaceAObserver(cfg)
	if got, ok := obs(context.Background(), scDHCP); ok || got.Source != ddns.AddressSourceDHCP || !strings.Contains(got.Err, "waiting for IPv4 dhcp lease") {
		t.Fatalf("dhcp no-lease obs = (%+v, ok=%v)", got, ok)
	}

	// (1c) interface source diagnostics: link absent, addrlist error, dhcp flush window.
	origLink := netlinkLinkByName
	origAddrs := netlinkAddrList
	t.Cleanup(func() {
		netlinkLinkByName = origLink
		netlinkAddrList = origAddrs
	})
	scIf := ddns.SurfaceAScope{
		Key:    ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/0", Unit: 0},
		FQDN:   "if.example.net",
		Source: ddns.AddressSourceInterface,
	}
	netlinkLinkByName = func(string) (netlink.Link, error) { return nil, errors.New("link not found") }
	if got, ok := obs(context.Background(), scIf); ok || got.Source != ddns.AddressSourceInterface || !strings.Contains(got.Err, "not present in kernel") {
		t.Fatalf("interface missing-link obs = (%+v, ok=%v)", got, ok)
	}
	netlinkLinkByName = func(name string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}, nil
	}
	netlinkAddrList = func(netlink.Link, int) ([]netlink.Addr, error) { return nil, errors.New("netlink EBUSY") }
	if got, ok := obs(context.Background(), scIf); ok || got.Source != ddns.AddressSourceInterface || !strings.Contains(got.Err, "address read failed") {
		t.Fatalf("interface addrlist-err obs = (%+v, ok=%v)", got, ok)
	}
	netlinkAddrList = func(netlink.Link, int) ([]netlink.Addr, error) { return nil, nil }
	if got, ok := obs(context.Background(), scIf); ok || got.Source != ddns.AddressSourceInterface || !strings.Contains(got.Err, "waiting for IPv4 dhcp address") {
		t.Fatalf("interface dhcp-flush obs = (%+v, ok=%v)", got, ok)
	}

	// (2) Full HA standby demotion via reconcileSurfaceAOnce clears prior
	// ObserveFailing and SurfaceAStateError.
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
system {
    services {
        dynamic-dns {
            provider chk {
                backend dyndns2;
                server "https://dyn.example/nic/update";
                username u;
                password p;
                checkip-url "https://checkip.example/";
            }
        }
    }
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                dynamic-dns {
                    hostname "ha.example.net";
                    provider chk;
                    address-source checkip;
                }
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	now := time.Unix(1_700_000_000, 0)
	mgr := ddns.NewSurfaceAManagerForTesting(filepath.Join(t.TempDir(), "ha-ddns.json"), nil, func() time.Time { return now })
	haDaemon := &Daemon{
		store:    store,
		rgStates: make(map[int]*rgStateMachine),
		cluster:  cluster.NewManager(0, 1),
		surfaceA: surfaceAState{mgr: mgr},
	}
	// While primary (RG1 master), drive 3 failed observations -> ObserveFailing=1.
	haDaemon.getOrCreateRGState(1).SetCluster(true)
	scopes, _ := haDaemon.buildSurfaceAScopes(store.ActiveConfig())
	failObs := func(context.Context, ddns.SurfaceAScope) (ddns.AddressObservation, bool) {
		return ddns.AddressObservation{Source: ddns.AddressSourceCheckIP, Err: "checkip unreachable"}, false
	}
	for i := 0; i < 3; i++ {
		now = now.Add(30 * time.Second)
		_ = mgr.Reconcile(context.Background(), scopes, failObs, nil, nil)
	}
	if st := haDaemon.SurfaceAStats(); st == nil || st.ObserveFailing != 1 {
		t.Fatalf("precondition: expected ObserveFailing=1 while primary, got %+v", st)
	}

	// Demote to full standby (all RGs secondary) and run reconcileSurfaceAOnce:
	// writer gate is closed, so ClearStandbyObserveFailures MUST clear ObserveFailing.
	haDaemon.getOrCreateRGState(1).SetCluster(false)
	haDaemon.reconcileSurfaceAOnce(context.Background())
	if st := haDaemon.SurfaceAStats(); st == nil || st.ObserveFailing != 0 {
		t.Fatalf("#19389: full HA standby demotion must clear ObserveFailing, got %+v", st)
	}
	views := haDaemon.SurfaceAStatus()
	if len(views) != 1 || views[0].State == ddns.SurfaceAStateError || views[0].LastError != "" {
		t.Fatalf("#19389: full HA standby demotion must clear SurfaceAStateError/LastError, got %+v", views)
	}
}
