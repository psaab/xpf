package daemon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/sysservices"
)

// addrFakeLn19434 is an in-memory net.Listener whose Addr() returns the
// requested bind address (rather than fakeLn's fixed 127.0.0.1:0) so plural
// dual-stack rows, SurfaceRows, and Prometheus metrics report distinct
// addresses per family.
type addrFakeLn19434 struct {
	addr   string
	closed chan struct{}
	once   sync.Once
}

func (l *addrFakeLn19434) Accept() (net.Conn, error) { <-l.closed; return nil, net.ErrClosed }
func (l *addrFakeLn19434) Close() error              { l.once.Do(func() { close(l.closed) }); return nil }
func (l *addrFakeLn19434) Addr() net.Addr            { return fakeNetAddr19434(l.addr) }
func (l *addrFakeLn19434) isOpen() bool {
	select {
	case <-l.closed:
		return false
	default:
		return true
	}
}

type fakeNetAddr19434 string

func (a fakeNetAddr19434) Network() string { return "tcp" }
func (a fakeNetAddr19434) String() string  { return string(a) }

type addrFakeReg19434 struct {
	mu       sync.Mutex
	byAddr   map[string]*addrFakeLn19434
	failAddr map[string]bool
	binds    map[string]int
}

func newAddrFakeReg19434() *addrFakeReg19434 {
	return &addrFakeReg19434{
		byAddr:   map[string]*addrFakeLn19434{},
		failAddr: map[string]bool{},
		binds:    map[string]int{},
	}
}

func (r *addrFakeReg19434) listen(_, addr string) (net.Listener, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failAddr[addr] {
		return nil, fmt.Errorf("fake bind refused: %s", addr)
	}
	if ln, ok := r.byAddr[addr]; ok && ln.isOpen() {
		return nil, fmt.Errorf("fake bind: listen tcp %s: bind: address already in use", addr)
	}
	ln := &addrFakeLn19434{addr: addr, closed: make(chan struct{})}
	r.byAddr[addr] = ln
	r.binds[addr]++
	return ln, nil
}

func (r *addrFakeReg19434) setFail(addr string, fail bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if fail {
		r.failAddr[addr] = true
	} else {
		delete(r.failAddr, addr)
	}
}

func (r *addrFakeReg19434) get(addr string) *addrFakeLn19434 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byAddr[addr]
}

func (r *addrFakeReg19434) bindCount(addr string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.binds[addr]
}

// scrapeMgmtMetrics19434 scrapes Prometheus /metrics wired to d's live
// ManagementListenerDown and effectiveListeners callbacks, returning the raw
// exposition text.
func scrapeMgmtMetrics19434(t *testing.T, d *Daemon) string {
	t.Helper()
	reg := newAddrFakeReg19434()
	srv := api.NewServer(api.Config{
		Addr:                     "127.0.0.1:18099",
		ListenFunc:               reg.listen,
		ManagementListenerDownFn: d.ManagementListenerDown,
		ManagementListenersFn:    d.effectiveListeners,
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("metrics server start: %v", err)
	}
	defer func() {
		cancel()
		srv.Wait()
	}()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18099/metrics", nil)
	srv.HTTPHandlerForTest().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func assertMetricLine19434(t *testing.T, body, want string) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if line == want {
			return
		}
	}
	t.Fatalf("missing Prometheus line %q in /metrics output:\n%s", want, body)
}

func assertNoMetricPrefix19434(t *testing.T, body, substr string) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, substr) {
			t.Fatalf("unexpected Prometheus line containing %q: %s", substr, line)
		}
	}
}

func customCertWebMgmtConfig19434(iface, certPath, keyPath, secret string) string {
	secret = mgmtAuthTestSecret(secret)
	return "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n" +
		"set system services web-management https interface " + iface + "\n" +
		`set system services web-management https certificate "` + certPath + `"` + "\n" +
		`set system services web-management https private-key "` + keyPath + `"` + "\n" +
		"set system services web-management api-auth expires 2099-01-01\n" +
		`set system services web-management api-auth user webadmin password "` + secret + `"` + "\n"
}

func bootDaemonWebMgmt19434(t *testing.T, k *webMgmtKernelAddrs, reg *addrFakeReg19434, cfgText string) (*Daemon, *managementReconciler, *configstore.Store) {
	t.Helper()
	k.install(t)
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if cfgText != "" {
		mgmtAuthCommit(t, store, cfgText)
	}
	d := &Daemon{applySem: semaphore.NewWeighted(1), store: store}
	d.opts.APIAddr = "127.0.0.1:8080"
	m := newManagementReconciler(d, api.Config{
		ListenFunc:       reg.listen,
		TLSSelfSignedDir: t.TempDir(),
	})
	d.mgmt.Store(m)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		m.wait()
	})
	if err := m.start(ctx); err != nil {
		t.Fatalf("mgmt start: %v", err)
	}
	return d, m, store
}

// TestMgmtBootHTTPSCertPrepFailureVisibleAndRecovered19434 pins the #19434 boot
// certificate-preparation failure path: when custom cert files are absent at
// boot, api.NewServer breaks out of HTTPS planning and Start returns nil. The
// reconciler MUST preserve configured HTTPS intent so status/Prometheus report
// StateFailed and xpf_management_listener_down==1, and reassertMgmtListenersOnce
// recovers automatically once the cert files appear (without an operator commit).
func TestMgmtBootHTTPSCertPrepFailureVisibleAndRecovered19434(t *testing.T) {
	certDir := t.TempDir()
	certPath := filepath.Join(certDir, "cert.pem")
	keyPath := filepath.Join(certDir, "key.pem")

	k := newWebMgmtKernelAddrs()
	k.set(ip4Addr("10.0.0.1"))
	reg := newAddrFakeReg19434()
	cfgText := customCertWebMgmtConfig19434("ge-0/0/0.0", certPath, keyPath, "cert-boot-19434")

	d, m, _ := bootDaemonWebMgmt19434(t, k, reg, cfgText)

	// Retry-debt invariant (#5561): m.cur.tls stays false while nothing serves.
	m.mu.Lock()
	curTLS := m.cur.tls
	m.mu.Unlock()
	if curTLS {
		t.Fatal("m.cur.tls must remain false when zero HTTPS legs are serving (#5561)")
	}

	// #19434 visibility: Failed (NOT Disabled) on singular, plural, SurfaceRows, and Prometheus.
	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateFailed || got.Addr != "10.0.0.1:443" {
		t.Fatalf("effectiveHTTPSListener = %+v, want StateFailed at 10.0.0.1:443", got)
	}
	if rows := m.effectiveHTTPSListeners(); len(rows) != 1 || rows[0].State != sysservices.StateFailed || rows[0].Addr != "10.0.0.1:443" {
		t.Fatalf("effectiveHTTPSListeners = %+v, want [10.0.0.1:443 Failed]", rows)
	}
	ls := d.effectiveListeners()
	if ls.HTTP.State != sysservices.StateDisabled {
		t.Fatalf("HTTP state with api-auth = %+v, want StateDisabled (#10826)", ls.HTTP)
	}
	if ls.HTTPS.State != sysservices.StateFailed || ls.HTTPS.Addr != "10.0.0.1:443" {
		t.Fatalf("effectiveListeners().HTTPS = %+v, want StateFailed at 10.0.0.1:443", ls.HTTPS)
	}
	if !d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = false on boot HTTPS cert-prep failure; #6803 re-assert owner will never retry")
	}

	metrics := scrapeMgmtMetrics19434(t, d)
	assertMetricLine19434(t, metrics, "xpf_management_listener_down 1")
	assertMetricLine19434(t, metrics, `xpf_management_listener_state{address="10.0.0.1:443",state="failed",surface="https"} 1`)
	assertMetricLine19434(t, metrics, `xpf_management_listener_state{address="10.0.0.1:443",state="listening",surface="https"} 0`)

	// Place a valid cert/key on disk and drive the 30s re-assert owner with NO commit.
	seedDurableCert(t, certDir, "fw-19434", "10.0.0.1")
	d.reassertMgmtListenersOnce(context.Background())

	if !m.srv.HTTPSServing() {
		t.Fatal("reassertMgmtListenersOnce did not recover HTTPS after cert files appeared")
	}
	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateListening || got.Addr != "10.0.0.1:443" {
		t.Fatalf("effectiveHTTPSListener after recovery = %+v, want StateListening at 10.0.0.1:443", got)
	}
	if d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = true after HTTPS cert-prep recovery")
	}
	metricsAfter := scrapeMgmtMetrics19434(t, d)
	assertMetricLine19434(t, metricsAfter, "xpf_management_listener_down 0")
	assertMetricLine19434(t, metricsAfter, `xpf_management_listener_state{address="10.0.0.1:443",state="listening",surface="https"} 1`)
	assertMetricLine19434(t, metricsAfter, `xpf_management_listener_state{address="10.0.0.1:443",state="failed",surface="https"} 0`)

	// Healthy follow-up tick must not bounce the recovered socket.
	d.reassertMgmtListenersOnce(context.Background())
	if binds := reg.bindCount("10.0.0.1:443"); binds != 1 {
		t.Fatalf("healthy re-assert tick bounced HTTPS listener: binds = %d, want 1", binds)
	}
}

// TestMgmtBootHTTPSBindFailureAndAPIAuthHTTPSOnly19434 pins the boot bind
// failure path (EADDRINUSE / VRF ENODEV / DAD-tentative) when api-auth disables
// clear HTTP: HTTPS must report StateFailed (never both REST planes Disabled),
// xpf_management_listener_down must be 1, and reassertMgmtListenersOnce must
// recover without a commit.
func TestMgmtBootHTTPSBindFailureAndAPIAuthHTTPSOnly19434(t *testing.T) {
	k := newWebMgmtKernelAddrs()
	k.set(ip4Addr("10.0.0.1"))
	reg := newAddrFakeReg19434()
	reg.setFail("10.0.0.1:443", true)

	d, m, _ := bootDaemonWebMgmt19434(t, k, reg, mgmtAuthConfigFor("ge-0/0/0.0", "bind-boot-19434"))

	ls := d.effectiveListeners()
	if ls.HTTP.State != sysservices.StateDisabled {
		t.Fatalf("HTTP state = %+v, want StateDisabled (api-auth disables clear HTTP)", ls.HTTP)
	}
	if ls.HTTPS.State != sysservices.StateFailed || ls.HTTPS.Addr != "10.0.0.1:443" {
		t.Fatalf("HTTPS state = %+v, want StateFailed at 10.0.0.1:443 (not Disabled)", ls.HTTPS)
	}
	if !d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = false on boot HTTPS bind failure")
	}
	metrics := scrapeMgmtMetrics19434(t, d)
	assertMetricLine19434(t, metrics, "xpf_management_listener_down 1")
	assertMetricLine19434(t, metrics, `xpf_management_listener_state{address="10.0.0.1:443",state="failed",surface="https"} 1`)

	// Clear the bind fault and run one 30s re-assert tick (NO commit).
	reg.setFail("10.0.0.1:443", false)
	d.reassertMgmtListenersOnce(context.Background())

	if !m.srv.HTTPSServing() {
		t.Fatal("reassertMgmtListenersOnce did not recover HTTPS after boot bind fault cleared")
	}
	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateListening || got.Addr != "10.0.0.1:443" {
		t.Fatalf("HTTPS after recovery = %+v, want Listening at 10.0.0.1:443", got)
	}
	if d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = true after recovery")
	}
	if got := d.effectiveListeners().HTTP; got.State != sysservices.StateDisabled {
		t.Fatalf("HTTP state after HTTPS recovery = %+v, want StateDisabled", got)
	}
}

// TestMgmtBootHTTPSPartialDualStackFailureVisibleAndRecovered19434 pins boot
// single-family dual-stack bind failure in BOTH directions (v4 up / v6 failed
// AND v4 failed / v6 up): singular effectiveHTTPSListener MUST report
// StateFailed, plural effectiveHTTPSListeners / Prometheus MUST show the live
// family Listening and the failed family Failed, mgmtListenerDown MUST be true,
// and reassertMgmtListenersOnce MUST recover the failed family while adopting
// (never bouncing) the already-serving sibling.
func TestMgmtBootHTTPSPartialDualStackFailureVisibleAndRecovered19434(t *testing.T) {
	const (
		v4Addr = "10.0.0.1:443"
		v6Addr = "[2001:db8::1]:443"
	)
	cases := []struct {
		name      string
		failAddr  string
		liveAddr  string
		failIndex int
		liveIndex int
	}{
		{
			name:      "v4_live_v6_failed",
			failAddr:  v6Addr,
			liveAddr:  v4Addr,
			failIndex: 1,
			liveIndex: 0,
		},
		{
			name:      "v4_failed_v6_live",
			failAddr:  v4Addr,
			liveAddr:  v6Addr,
			failIndex: 0,
			liveIndex: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newWebMgmtKernelAddrs()
			k.set(
				ip4Addr("10.0.0.1"),
				&net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)},
			)
			reg := newAddrFakeReg19434()
			reg.setFail(tc.failAddr, true)

			d, m, _ := bootDaemonWebMgmt19434(t, k, reg, mgmtAuthConfigFor("ge-0/0/0.0", "dual-boot-19434"))

			liveLn := reg.get(tc.liveAddr)
			if liveLn == nil || !liveLn.isOpen() {
				t.Fatalf("precondition: live family %s must be serving", tc.liveAddr)
			}

			// #19434 (startLocked): partial dual-stack boot failure must retain
			// the live serving leg in m.cur rather than wiping m.cur.tls.
			m.mu.Lock()
			curTLS, curHTTPSAddr := m.cur.tls, m.cur.httpsAddr
			curHTTPSAddrs := append([]string(nil), m.cur.httpsAddrs...)
			m.mu.Unlock()
			if !curTLS || curHTTPSAddr != tc.liveAddr || !mgmtAddrsEqual(curHTTPSAddrs, []string{tc.liveAddr}) {
				t.Fatalf("m.cur after partial dual-stack boot = (tls=%v addr=%q addrs=%v), want (true, %q, [%s])",
					curTLS, curHTTPSAddr, curHTTPSAddrs, tc.liveAddr, tc.liveAddr)
			}
			// mgmtBindStaleAddrs must return nil while every live leg is in want
			// so the healthy family's plural row stays Listening (not Stale).
			if staleAddrs := d.mgmtBindStaleAddrs(true); staleAddrs != nil {
				t.Fatalf("mgmtBindStaleAddrs(true) = %v, want nil while live leg %s is in want", staleAddrs, tc.liveAddr)
			}

			// Singular summary reports Failed (pointing to the failed family).
			if got := m.effectiveHTTPSListener(); got.State != sysservices.StateFailed || got.Addr != tc.failAddr {
				t.Fatalf("effectiveHTTPSListener = %+v, want StateFailed at %s", got, tc.failAddr)
			}
			// Plural rows report BOTH families truthfully in order.
			ls := d.effectiveListeners()
			if ls.HTTPS.State != sysservices.StateFailed || ls.HTTPS.Addr != tc.failAddr {
				t.Fatalf("effectiveListeners().HTTPS = %+v, want StateFailed at %s", ls.HTTPS, tc.failAddr)
			}
			if len(ls.HTTPSs) != 2 {
				t.Fatalf("effectiveListeners().HTTPSs = %+v, want 2 dual-stack rows", ls.HTTPSs)
			}
			if ls.HTTPSs[tc.liveIndex].State != sysservices.StateListening || ls.HTTPSs[tc.liveIndex].Addr != tc.liveAddr {
				t.Fatalf("live row[%d] = %+v, want StateListening at %s", tc.liveIndex, ls.HTTPSs[tc.liveIndex], tc.liveAddr)
			}
			if ls.HTTPSs[tc.failIndex].State != sysservices.StateFailed || ls.HTTPSs[tc.failIndex].Addr != tc.failAddr {
				t.Fatalf("failed row[%d] = %+v, want StateFailed at %s", tc.failIndex, ls.HTTPSs[tc.failIndex], tc.failAddr)
			}
			if !d.mgmtListenerDown() {
				t.Fatal("mgmtListenerDown = false on partial dual-stack HTTPS failure")
			}

			metrics := scrapeMgmtMetrics19434(t, d)
			assertMetricLine19434(t, metrics, "xpf_management_listener_down 1")
			assertMetricLine19434(t, metrics, fmt.Sprintf(`xpf_management_listener_state{address=%q,state="listening",surface="https"} 1`, tc.liveAddr))
			assertMetricLine19434(t, metrics, fmt.Sprintf(`xpf_management_listener_state{address=%q,state="failed",surface="https"} 1`, tc.failAddr))

			// Clear failure on the missing family and tick re-assert (NO commit).
			reg.setFail(tc.failAddr, false)
			d.reassertMgmtListenersOnce(context.Background())

			if !m.srv.HTTPSServing() {
				t.Fatal("reassertMgmtListenersOnce did not recover the failed dual-stack HTTPS family")
			}
			// Already-serving sibling must have been adopted without bouncing.
			if reg.get(tc.liveAddr) != liveLn || !liveLn.isOpen() || reg.bindCount(tc.liveAddr) != 1 {
				t.Fatalf("re-assert bounced the healthy sibling %s (binds=%d)", tc.liveAddr, reg.bindCount(tc.liveAddr))
			}
			lsAfter := d.effectiveListeners()
			if lsAfter.HTTPS.State != sysservices.StateListening {
				t.Fatalf("HTTPS after partial recovery = %+v, want StateListening", lsAfter.HTTPS)
			}
			if len(lsAfter.HTTPSs) != 2 || lsAfter.HTTPSs[0].State != sysservices.StateListening || lsAfter.HTTPSs[1].State != sysservices.StateListening {
				t.Fatalf("HTTPSs after partial recovery = %+v, want both Listening", lsAfter.HTTPSs)
			}
			if d.mgmtListenerDown() {
				t.Fatal("mgmtListenerDown = true after dual-stack HTTPS recovery")
			}
			metricsAfter := scrapeMgmtMetrics19434(t, d)
			assertMetricLine19434(t, metricsAfter, "xpf_management_listener_down 0")
		})
	}
}

// TestMgmtDay2HTTPSEnableFailureVisibleAndRecovered19434 pins day-2 HTTPS
// enable failure (both bind failure and cert-prep failure): committing HTTPS
// onto an HTTP-only daemon whose first HTTPS bind/cert fails MUST report
// StateFailed + xpf_management_listener_down==1 (never StateDisabled) and MUST
// recover automatically via reassertMgmtListenersOnce once the fault clears.
func TestMgmtDay2HTTPSEnableFailureVisibleAndRecovered19434(t *testing.T) {
	t.Run("bind_failure", func(t *testing.T) {
		k := newWebMgmtKernelAddrs()
		k.set(ip4Addr("10.0.0.1"))
		reg := newAddrFakeReg19434()

		// Boot HTTP-only (unconfigured TLS control).
		d, m, store := bootDaemonWebMgmt19434(t, k, reg, "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n")
		if got := m.effectiveHTTPSListener(); got.State != sysservices.StateDisabled {
			t.Fatalf("control: unconfigured TLS = %+v, want StateDisabled", got)
		}
		if d.mgmtListenerDown() {
			t.Fatal("control: unconfigured TLS reported mgmtListenerDown=true")
		}
		assertNoMetricPrefix19434(t, scrapeMgmtMetrics19434(t, d), `surface="https"`)

		// Day-2 commit enables HTTPS while 10.0.0.1:443 fails to bind.
		reg.setFail("10.0.0.1:443", true)
		cfg := mgmtAuthCommit(t, store, mgmtAuthConfigFor("ge-0/0/0.0", "day2-bind-19434"))
		if err := d.reconcileWebManagement(cfg); err == nil {
			t.Fatal("day-2 HTTPS enable was expected to fail bind")
		}

		// Retry debt on m.cur.tls preserved, but status/gate/metrics report Failed.
		m.mu.Lock()
		curTLS := m.cur.tls
		m.mu.Unlock()
		if curTLS {
			t.Fatal("m.cur.tls advanced despite failed day-2 HTTPS enable")
		}
		if got := m.effectiveHTTPSListener(); got.State != sysservices.StateFailed || got.Addr != "10.0.0.1:443" {
			t.Fatalf("effectiveHTTPSListener after failed day-2 enable = %+v, want StateFailed at 10.0.0.1:443", got)
		}
		if !d.mgmtListenerDown() {
			t.Fatal("mgmtListenerDown = false after failed day-2 HTTPS enable")
		}
		metrics := scrapeMgmtMetrics19434(t, d)
		assertMetricLine19434(t, metrics, "xpf_management_listener_down 1")
		assertMetricLine19434(t, metrics, `xpf_management_listener_state{address="10.0.0.1:443",state="failed",surface="https"} 1`)

		// Clear fault and tick re-assert (NO commit).
		reg.setFail("10.0.0.1:443", false)
		d.reassertMgmtListenersOnce(context.Background())

		if !m.srv.HTTPSServing() {
			t.Fatal("reassertMgmtListenersOnce did not recover failed day-2 HTTPS enable")
		}
		if got := m.effectiveHTTPSListener(); got.State != sysservices.StateListening || got.Addr != "10.0.0.1:443" {
			t.Fatalf("effectiveHTTPSListener after day-2 recovery = %+v, want StateListening", got)
		}
		if d.mgmtListenerDown() {
			t.Fatal("mgmtListenerDown = true after day-2 recovery")
		}
	})

	t.Run("cert_prep_failure", func(t *testing.T) {
		certDir := t.TempDir()
		certPath := filepath.Join(certDir, "cert.pem")
		keyPath := filepath.Join(certDir, "key.pem")

		k := newWebMgmtKernelAddrs()
		k.set(ip4Addr("10.0.0.1"))
		reg := newAddrFakeReg19434()

		d, m, store := bootDaemonWebMgmt19434(t, k, reg, "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n")
		cfg := mgmtAuthCommit(t, store, customCertWebMgmtConfig19434("ge-0/0/0.0", certPath, keyPath, "day2-cert-19434"))
		if err := d.reconcileWebManagement(cfg); err == nil {
			t.Fatal("day-2 HTTPS enable with missing cert files was expected to fail")
		}

		if got := m.effectiveHTTPSListener(); got.State != sysservices.StateFailed || got.Addr != "10.0.0.1:443" {
			t.Fatalf("effectiveHTTPSListener after failed day-2 cert-prep = %+v, want StateFailed at 10.0.0.1:443", got)
		}
		if !d.mgmtListenerDown() {
			t.Fatal("mgmtListenerDown = false after failed day-2 cert-prep")
		}
		metrics := scrapeMgmtMetrics19434(t, d)
		assertMetricLine19434(t, metrics, "xpf_management_listener_down 1")
		assertMetricLine19434(t, metrics, `xpf_management_listener_state{address="10.0.0.1:443",state="failed",surface="https"} 1`)

		seedDurableCert(t, certDir, "fw-day2-19434", "10.0.0.1")
		d.reassertMgmtListenersOnce(context.Background())

		if !m.srv.HTTPSServing() {
			t.Fatal("reassertMgmtListenersOnce did not recover HTTPS after cert files appeared")
		}
		if got := m.effectiveHTTPSListener(); got.State != sysservices.StateListening {
			t.Fatalf("effectiveHTTPSListener after cert recovery = %+v, want StateListening", got)
		}
		if d.mgmtListenerDown() {
			t.Fatal("mgmtListenerDown = true after cert recovery")
		}
	})
}

// TestMgmtReverseSkewRecoverHTTPSLegsVisibleAndControllable19434 pins the
// reverse-skew half of #19434: when api.Server.recoverHTTPSLegsIfNeeded brings
// up HTTPS legs out-of-band after an initial cert-prep failure while m.cur.tls
// is still false, status and Prometheus MUST report StateListening (never
// stuck StateDisabled), IP drift MUST still be detected as StateStale and
// re-driven, and disabling HTTPS MUST still tear down the recovered leg.
func TestMgmtReverseSkewRecoverHTTPSLegsVisibleAndControllable19434(t *testing.T) {
	t.Run("visible_and_ip_drift_rebound", func(t *testing.T) {
		certDir := t.TempDir()
		certPath := filepath.Join(certDir, "cert.pem")
		keyPath := filepath.Join(certDir, "key.pem")

		k := newWebMgmtKernelAddrs()
		k.set(ip4Addr("10.0.0.1"))
		reg := newAddrFakeReg19434()

		d, m, _ := bootDaemonWebMgmt19434(t, k, reg, customCertWebMgmtConfig19434("ge-0/0/0.0", certPath, keyPath, "rskew-19434"))
		if got := m.effectiveHTTPSListener(); got.State != sysservices.StateFailed {
			t.Fatalf("precondition: boot cert-prep failure = %+v, want StateFailed", got)
		}

		// Out-of-band cert monitor recovery (m.cur.tls stays false).
		seedDurableCert(t, certDir, "fw-rskew-19434", "10.0.0.1")
		m.srv.RefreshManagementTLSCertificateForTest()

		if !m.srv.HTTPSServing() {
			t.Fatal("precondition: RefreshManagementTLSCertificateForTest did not recover HTTPS leg")
		}
		m.mu.Lock()
		curTLS := m.cur.tls
		m.mu.Unlock()
		if curTLS {
			t.Fatal("precondition: reverse-skew test expects m.cur.tls to remain false after out-of-band recovery")
		}

		if got := m.effectiveHTTPSListener(); got.State != sysservices.StateListening || got.Addr != "10.0.0.1:443" {
			t.Fatalf("effectiveHTTPSListener under reverse skew = %+v, want StateListening at 10.0.0.1:443 (never Disabled)", got)
		}
		if got := d.effectiveListeners().HTTPS; got.State != sysservices.StateListening || got.Addr != "10.0.0.1:443" {
			t.Fatalf("effectiveListeners().HTTPS under reverse skew = %+v, want StateListening", got)
		}
		if d.mgmtListenerDown() {
			t.Fatal("mgmtListenerDown = true while out-of-band recovered HTTPS leg is healthy")
		}
		metrics := scrapeMgmtMetrics19434(t, d)
		assertMetricLine19434(t, metrics, "xpf_management_listener_down 0")
		assertMetricLine19434(t, metrics, `xpf_management_listener_state{address="10.0.0.1:443",state="listening",surface="https"} 1`)

		// Interface IP drifts while m.cur.tls is still false: mgmtBindStaleLegs
		// and mgmtBindStaleAddrs MUST detect the drift (both singular and plural
		// rows -> Stale, Prometheus state="stale"==1) and reassert MUST rebind.
		k.set(ip4Addr("10.0.0.9"))
		_, httpsStale, ok := d.mgmtBindStaleLegs()
		if !ok || !httpsStale {
			t.Fatalf("mgmtBindStaleLegs under reverse-skew IP drift = (httpsStale=%v, ok=%v), want true/true", httpsStale, ok)
		}
		lsDrift := d.effectiveListeners()
		if lsDrift.HTTPS.State != sysservices.StateStale {
			t.Fatalf("HTTPS state after IP drift under reverse skew = %+v, want StateStale", lsDrift.HTTPS)
		}
		if len(lsDrift.HTTPSs) != 1 || lsDrift.HTTPSs[0].Addr != "10.0.0.1:443" || lsDrift.HTTPSs[0].State != sysservices.StateStale {
			t.Fatalf("HTTPSs after IP drift under reverse skew = %+v, want [{10.0.0.1:443 StateStale}]", lsDrift.HTTPSs)
		}
		if !d.mgmtListenerDown() {
			t.Fatal("mgmtListenerDown = false after IP drift under reverse skew")
		}
		metricsDrift := scrapeMgmtMetrics19434(t, d)
		assertMetricLine19434(t, metricsDrift, "xpf_management_listener_down 1")
		assertMetricLine19434(t, metricsDrift, `xpf_management_listener_state{address="10.0.0.1:443",state="stale",surface="https"} 1`)

		d.reassertMgmtListenersOnce(context.Background())

		if got := d.effectiveListeners().HTTPS; got.State != sysservices.StateListening || got.Addr != "10.0.0.9:443" {
			t.Fatalf("HTTPS after reassert rebind = %+v, want StateListening at 10.0.0.9:443", got)
		}
		if d.mgmtListenerDown() {
			t.Fatal("mgmtListenerDown = true after reassert rebind")
		}
	})

	t.Run("disable_stops_out_of_band_recovered_leg", func(t *testing.T) {
		certDir := t.TempDir()
		certPath := filepath.Join(certDir, "cert.pem")
		keyPath := filepath.Join(certDir, "key.pem")

		k := newWebMgmtKernelAddrs()
		k.set(ip4Addr("10.0.0.1"))
		reg := newAddrFakeReg19434()

		d, m, store := bootDaemonWebMgmt19434(t, k, reg, customCertWebMgmtConfig19434("ge-0/0/0.0", certPath, keyPath, "rskew-dis-19434"))
		seedDurableCert(t, certDir, "fw-rskew-dis-19434", "10.0.0.1")
		m.srv.RefreshManagementTLSCertificateForTest()
		if !m.srv.HTTPSServing() {
			t.Fatal("precondition: out-of-band recovery did not bring HTTPS up")
		}
		recoveredLn := reg.get("10.0.0.1:443")

		// Operator disables web-management HTTPS while m.cur.tls is still false.
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if _, err := store.LoadSet("delete system services web-management\n"); err != nil {
			t.Fatalf("LoadSet: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		store.ExitConfigure()

		if err := d.reconcileWebManagement(store.ActiveConfig()); err != nil {
			t.Fatalf("reconcileWebManagement(disable): %v", err)
		}
		if m.srv.HTTPSServing() {
			t.Fatal("disabling HTTPS left an out-of-band recovered HTTPS leg serving")
		}
		if got := m.effectiveHTTPSListener(); got.State != sysservices.StateDisabled {
			t.Fatalf("effectiveHTTPSListener after disable = %+v, want StateDisabled", got)
		}
		if rows := m.effectiveHTTPSListeners(); len(rows) != 0 {
			t.Fatalf("effectiveHTTPSListeners after disable = %+v, want nil", rows)
		}
		if d.mgmtListenerDown() {
			t.Fatal("mgmtListenerDown = true after clean HTTPS disable")
		}
		assertNoMetricPrefix19434(t, scrapeMgmtMetrics19434(t, d), `surface="https"`)
		if recoveredLn != nil {
			select {
			case <-recoveredLn.closed:
			case <-time.After(3 * time.Second):
				t.Fatal("out-of-band recovered HTTPS listener was not closed after disable")
			}
		}
	})
}

// TestMgmtCleanDisableAfterFailedHTTPS19434 verifies that disabling HTTPS after
// a failed boot (cert-prep or bind) cleanly clears StateFailed back to
// StateDisabled, drops the https Prometheus series, clears mgmtListenerDown,
// and disarms api.Server's tlsDesiredConfigured so a later cert refresh never
// resurrects a disabled HTTPS listener.
func TestMgmtCleanDisableAfterFailedHTTPS19434(t *testing.T) {
	certDir := t.TempDir()
	certPath := filepath.Join(certDir, "cert.pem")
	keyPath := filepath.Join(certDir, "key.pem")

	k := newWebMgmtKernelAddrs()
	k.set(ip4Addr("10.0.0.1"))
	reg := newAddrFakeReg19434()

	d, m, store := bootDaemonWebMgmt19434(t, k, reg, customCertWebMgmtConfig19434("ge-0/0/0.0", certPath, keyPath, "clean-dis-19434"))
	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateFailed {
		t.Fatalf("precondition: boot cert failure = %+v, want StateFailed", got)
	}
	if !d.mgmtListenerDown() {
		t.Fatal("precondition: mgmtListenerDown = false on failed boot")
	}

	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet("delete system services web-management\n"); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()

	if err := d.reconcileWebManagement(store.ActiveConfig()); err != nil {
		t.Fatalf("reconcileWebManagement(disable): %v", err)
	}
	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateDisabled {
		t.Fatalf("effectiveHTTPSListener after disable = %+v, want StateDisabled", got)
	}
	if rows := m.effectiveHTTPSListeners(); len(rows) != 0 {
		t.Fatalf("effectiveHTTPSListeners after disable = %+v, want nil", rows)
	}
	if d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = true after disabling failed HTTPS")
	}
	metrics := scrapeMgmtMetrics19434(t, d)
	assertMetricLine19434(t, metrics, "xpf_management_listener_down 0")
	assertNoMetricPrefix19434(t, metrics, `surface="https"`)

	// Dropping valid cert files and ticking the cert monitor MUST NOT resurrect
	// the disabled HTTPS listener.
	seedDurableCert(t, certDir, "fw-clean-dis-19434", "10.0.0.1")
	m.srv.RefreshManagementTLSCertificateForTest()
	if m.srv.HTTPSServing() || len(m.srv.ServingHTTPSBindings()) > 0 {
		t.Fatal("cert monitor resurrected a disabled HTTPS listener after clean disable")
	}
	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateDisabled {
		t.Fatalf("HTTPS state after cert monitor tick on disabled plane = %+v, want StateDisabled", got)
	}
}

// TestMgmtDay2HTTPSFailedMoveRetainedAndRollback19434 pins the retained-leg
// day-2 address move and rollback invariants (#19434):
//  1. Moving healthy 10.0.0.1:443 -> 10.0.0.2:443 when 10.0.0.2:443 fails to
//     bind retains 10.0.0.1:443 and reports StateStale (never Listening) on
//     singular, plural, and Prometheus, with mgmtListenerDown() == true.
//  2. Rolling back to 10.0.0.1:443 must still invoke ReconcileHTTPSAddrs (via
//     prevHTTPSDesiredAddrs mismatch) to reset api.Server's httpsDesiredAddrs
//     and httpsBindHosts back to 10.0.0.1 without bouncing the live socket —
//     so an out-of-band recoverHTTPSLegsIfNeeded later never binds abandoned
//     10.0.0.2:443.
//  3. Moving forward to 10.0.0.2:443 and clearing the fault converges via
//     reassertMgmtListenersOnce without a commit.
func TestMgmtDay2HTTPSFailedMoveRetainedAndRollback19434(t *testing.T) {
	certDir := t.TempDir()
	certPath := filepath.Join(certDir, "cert.pem")
	keyPath := filepath.Join(certDir, "key.pem")
	seedDurableCert(t, certDir, "fw-move-19434-v1", "10.0.0.1")

	prevIfaceAddrs := interfaceAddrsByName
	t.Cleanup(func() { interfaceAddrsByName = prevIfaceAddrs })
	interfaceAddrsByName = func(kernelName string) ([]net.Addr, error) {
		switch kernelName {
		case "ge-0-0-0":
			return []net.Addr{ip4Addr("10.0.0.1")}, nil
		case "ge-0-0-1":
			return []net.Addr{ip4Addr("10.0.0.2")}, nil
		}
		return nil, fmt.Errorf("no such kernel interface: %s", kernelName)
	}

	cfgForIface := func(iface string) string {
		secret := mgmtAuthTestSecret("move-19434")
		return "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n" +
			"set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.2/24\n" +
			"set system services web-management https interface " + iface + "\n" +
			`set system services web-management https certificate "` + certPath + `"` + "\n" +
			`set system services web-management https private-key "` + keyPath + `"` + "\n" +
			"set system services web-management api-auth expires 2099-01-01\n" +
			`set system services web-management api-auth user webadmin password "` + secret + `"` + "\n"
	}

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	mgmtAuthCommit(t, store, cfgForIface("ge-0/0/0.0"))
	reg := newAddrFakeReg19434()
	d := &Daemon{applySem: semaphore.NewWeighted(1), store: store}
	d.opts.APIAddr = "127.0.0.1:8080"
	m := newManagementReconciler(d, api.Config{
		ListenFunc:       reg.listen,
		TLSSelfSignedDir: t.TempDir(),
	})
	d.mgmt.Store(m)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		m.wait()
	})
	if err := m.start(ctx); err != nil {
		t.Fatalf("mgmt start: %v", err)
	}
	origLn := reg.get("10.0.0.1:443")
	if origLn == nil || !origLn.isOpen() {
		t.Fatal("precondition: 10.0.0.1:443 must be open after start")
	}

	// 1. Fail day-2 move to 10.0.0.2:443: 10.0.0.1:443 is retained as Stale.
	reg.setFail("10.0.0.2:443", true)
	moveCfg := mgmtAuthCommit(t, store, cfgForIface("ge-0/0/1.0"))
	if err := d.reconcileWebManagement(moveCfg); err == nil {
		t.Fatal("day-2 move to 10.0.0.2:443 was expected to fail")
	}
	if !origLn.isOpen() {
		t.Fatal("failed day-2 move closed the retained 10.0.0.1:443 listener")
	}
	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateStale || got.Addr != "10.0.0.1:443" {
		t.Fatalf("effectiveHTTPSListener on retained move = %+v, want StateStale at 10.0.0.1:443", got)
	}
	if rows := m.effectiveHTTPSListeners(); len(rows) != 1 || rows[0].State != sysservices.StateStale || rows[0].Addr != "10.0.0.1:443" {
		t.Fatalf("effectiveHTTPSListeners on retained move = %+v, want [{10.0.0.1:443 StateStale}]", rows)
	}
	if !d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = false while day-2 move retained old address")
	}
	metricsStale := scrapeMgmtMetrics19434(t, d)
	assertMetricLine19434(t, metricsStale, "xpf_management_listener_down 1")
	assertMetricLine19434(t, metricsStale, `xpf_management_listener_state{address="10.0.0.1:443",state="stale",surface="https"} 1`)

	// 2. Roll back to 10.0.0.1:443: must adopt live leg without bounce AND reset
	// api.Server's httpsDesiredAddrs back to 10.0.0.1:443.
	rollbackCfg := mgmtAuthCommit(t, store, cfgForIface("ge-0/0/0.0"))
	if err := d.reconcileWebManagement(rollbackCfg); err != nil {
		t.Fatalf("rollback reconcile to 10.0.0.1:443: %v", err)
	}
	if reg.bindCount("10.0.0.1:443") != 1 || !origLn.isOpen() {
		t.Fatalf("rollback bounced live 10.0.0.1:443 leg (binds=%d, open=%v)", reg.bindCount("10.0.0.1:443"), origLn.isOpen())
	}
	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateListening || got.Addr != "10.0.0.1:443" {
		t.Fatalf("effectiveHTTPSListener after rollback = %+v, want StateListening at 10.0.0.1:443", got)
	}
	if d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = true after rollback to live address")
	}

	// RED-on-revert proof for prevHTTPSDesiredAddrs rollback reset: free
	// 10.0.0.2:443, kill 10.0.0.1:443, rotate custom cert, and trigger
	// recoverHTTPSLegsIfNeeded. If rollback skipped ReconcileHTTPSAddrs,
	// api.Server would still hold httpsDesiredAddrs=["10.0.0.2:443"] and bind
	// the abandoned address.
	reg.setFail("10.0.0.2:443", false)
	_ = origLn.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !m.srv.HTTPSServing() {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if m.srv.HTTPSServing() {
		t.Fatal("precondition: killed 10.0.0.1:443 leg did not stop serving")
	}
	seedDurableCert(t, certDir, "fw-move-19434-v2", "10.0.0.1")
	m.srv.RefreshManagementTLSCertificateForTest()

	if binds := reg.bindCount("10.0.0.2:443"); binds != 0 {
		t.Fatalf("abandoned 10.0.0.2:443 was bound %d time(s) after rollback; rollback skipped ReconcileHTTPSAddrs (#19434)", binds)
	}
	if binds := reg.bindCount("10.0.0.1:443"); binds != 2 {
		t.Fatalf("10.0.0.1:443 binds after rollback cert recovery = %d, want 2", binds)
	}

	// 3. Forward recovery: fail move to 10.0.0.2:443 again, clear fault, and
	// let reassertMgmtListenersOnce converge without a commit.
	reg.setFail("10.0.0.2:443", true)
	moveCfg2 := mgmtAuthCommit(t, store, cfgForIface("ge-0/0/1.0"))
	if err := d.reconcileWebManagement(moveCfg2); err == nil {
		t.Fatal("second day-2 move to 10.0.0.2:443 was expected to fail")
	}
	reg.setFail("10.0.0.2:443", false)
	d.reassertMgmtListenersOnce(context.Background())

	if got := m.effectiveHTTPSListener(); got.State != sysservices.StateListening || got.Addr != "10.0.0.2:443" {
		t.Fatalf("effectiveHTTPSListener after forward reassert recovery = %+v, want StateListening at 10.0.0.2:443", got)
	}
	if d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = true after forward reassert recovery")
	}
}

// TestMgmtCrossFamilyRetainedLegPreservesUnboundIPv4Slot19434 pins that a
// retained IPv6 leg (slot 1) never steals an unbound IPv4 desired slot (slot 0)
// when a partial dual-stack plane [nil, v6_old] moves to [v4_new, v6_new] and
// both new binds fail, and pins desired-address deduplication for direct
// callers.
func TestMgmtCrossFamilyRetainedLegPreservesUnboundIPv4Slot19434(t *testing.T) {
	const (
		v4Old = "10.0.0.1:443"
		v6Old = "[2001:db8::1]:443"
		v4New = "10.0.0.2:443"
		v6New = "[2001:db8::2]:443"
	)
	reg := newAddrFakeReg19434()
	reg.setFail(v4Old, true)

	d := &Daemon{applySem: semaphore.NewWeighted(1)}
	m := newManagementReconciler(d, api.Config{
		ListenFunc:       reg.listen,
		TLSSelfSignedDir: t.TempDir(),
	})
	d.mgmt.Store(m)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		m.wait()
	})

	bootCfg := api.Config{
		Addr:             "127.0.0.1:18080",
		TLS:              true,
		HTTPSAddr:        v4Old,
		HTTPSAddrs:       []string{v4Old, v6Old},
		ListenFunc:       reg.listen,
		TLSSelfSignedDir: m.baseCfg.TLSSelfSignedDir,
	}
	if err := m.startTo(ctx, bootCfg); err != nil {
		t.Fatalf("startTo partial dual-stack: %v", err)
	}
	if ln := reg.get(v6Old); ln == nil || !ln.isOpen() {
		t.Fatalf("precondition: %s must be serving in slot 1", v6Old)
	}

	// Move to [v4New, v6New] with both new binds failing: slot 0 stays nil,
	// slot 1 retains v6Old.
	reg.setFail(v4New, true)
	reg.setFail(v6New, true)
	moveCfg := api.Config{
		Addr:             "127.0.0.1:18080",
		TLS:              true,
		HTTPSAddr:        v4New,
		HTTPSAddrs:       []string{v4New, v6New},
		ListenFunc:       reg.listen,
		TLSSelfSignedDir: m.baseCfg.TLSSelfSignedDir,
	}
	if err := m.reconcileTo(moveCfg); err == nil {
		t.Fatal("reconcileTo [v4New, v6New] was expected to fail")
	}

	rows := m.effectiveHTTPSListeners()
	if len(rows) != 2 {
		t.Fatalf("effectiveHTTPSListeners = %+v, want 2 dual-stack rows", rows)
	}
	if rows[0].Addr != v4New || rows[0].State != sysservices.StateFailed {
		t.Fatalf("slot 0 = %+v, want {%s StateFailed} — retained IPv6 leg must not steal unbound IPv4 slot (#19434)", rows[0], v4New)
	}
	if rows[1].Addr != v6Old || rows[1].State != sysservices.StateStale {
		t.Fatalf("slot 1 = %+v, want {%s StateStale}", rows[1], v6Old)
	}
	if single := m.effectiveHTTPSListener(); single.Addr != v4New || single.State != sysservices.StateFailed {
		t.Fatalf("effectiveHTTPSListener = %+v, want {%s StateFailed}", single, v4New)
	}
	metrics := scrapeMgmtMetrics19434(t, d)
	assertMetricLine19434(t, metrics, "xpf_management_listener_down 1")
	assertMetricLine19434(t, metrics, fmt.Sprintf(`xpf_management_listener_state{address=%q,state="failed",surface="https"} 1`, v4New))
	assertMetricLine19434(t, metrics, fmt.Sprintf(`xpf_management_listener_state{address=%q,state="stale",surface="https"} 1`, v6Old))

	// Deduplication guard: direct callers passing duplicate desired HTTPS
	// addresses must not produce duplicate plural rows / Prometheus tuples.
	regDup := newAddrFakeReg19434()
	regDup.setFail("10.0.0.5:443", true)
	dDup := &Daemon{applySem: semaphore.NewWeighted(1)}
	mDup := newManagementReconciler(dDup, api.Config{
		ListenFunc:       regDup.listen,
		TLSSelfSignedDir: t.TempDir(),
	})
	dDup.mgmt.Store(mDup)
	ctxDup, cancelDup := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancelDup()
		mDup.wait()
	})
	if err := mDup.startTo(ctxDup, api.Config{
		Addr:             "127.0.0.1:18081",
		TLS:              true,
		HTTPSAddr:        "10.0.0.5:443",
		HTTPSAddrs:       []string{"10.0.0.5:443", "10.0.0.5:443"},
		ListenFunc:       regDup.listen,
		TLSSelfSignedDir: mDup.baseCfg.TLSSelfSignedDir,
	}); err != nil {
		t.Fatalf("startTo duplicate HTTPSAddrs: %v", err)
	}
	if dupRows := mDup.effectiveHTTPSListeners(); len(dupRows) != 1 || dupRows[0].Addr != "10.0.0.5:443" || dupRows[0].State != sysservices.StateFailed {
		t.Fatalf("duplicate HTTPSAddrs rows = %+v, want 1 deduplicated Failed row", dupRows)
	}
	// Must scrape cleanly with zero duplicate Prometheus series panics/errors.
	metricsDup := scrapeMgmtMetrics19434(t, dDup)
	assertMetricLine19434(t, metricsDup, `xpf_management_listener_state{address="10.0.0.5:443",state="failed",surface="https"} 1`)
}
