package daemon

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ddns"
)

// TestSurfaceADaemonHungCheckIPDoesNotStarveHealthyScope19517 exercises the
// full daemon Surface A wiring (buildSurfaceAScopes deterministic sort +
// surfaceAObserver with a real black-holed TLS checkip endpoint +
// SurfaceAManager.Reconcile with a real loopback dyndns2 HTTP provider) under
// a bounded pass context (#19517):
//   - ge-0/0/0 (earlier-sorted, address-source checkip) points at a hung TLS
//     checkip server,
//   - ge-0/0/1 (later-sorted, address-source interface with a public static
//     address) points at a healthy HTTP dyndns2 server.
//
// Pass 1 must let ge-0/0/1 publish cleanly without being starved by ge-0/0/0,
// and Pass 2 shortly after must skip re-probing the backed-off hung checkip
// server.
func TestSurfaceADaemonHungCheckIPDoesNotStarveHealthyScope19517(t *testing.T) {
	// Stub netlink so ge-0/0/1 reports present-but-no-dynamic-addr, falling
	// back to its configured public static address deterministically.
	origLink := netlinkLinkByName
	origAddrs := netlinkAddrList
	netlinkLinkByName = func(name string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}, nil
	}
	netlinkAddrList = func(_ netlink.Link, _ int) ([]netlink.Addr, error) {
		return nil, nil
	}
	t.Cleanup(func() {
		netlinkLinkByName = origLink
		netlinkAddrList = origAddrs
	})

	// Black-holed TLS checkip endpoint.
	var checkipHits atomic.Int32
	done := make(chan struct{})
	hungCheckIP := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		checkipHits.Add(1)
		select {
		case <-r.Context().Done():
		case <-done:
		}
	}))
	t.Cleanup(func() {
		close(done)
		hungCheckIP.CloseClientConnections()
		hungCheckIP.Close()
	})

	// Healthy loopback HTTP dyndns2 endpoint for the later-sorted scope.
	var healthyHits atomic.Int32
	var healthyIPMu sync.Mutex
	var healthyIP string
	healthyProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		healthyHits.Add(1)
		healthyIPMu.Lock()
		healthyIP = r.URL.Query().Get("myip")
		healthyIPMu.Unlock()
		_, _ = w.Write([]byte("good " + r.URL.Query().Get("myip") + "\n"))
	}))
	t.Cleanup(healthyProv.Close)

	var clockMu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	mgr := ddns.NewSurfaceAManagerForTesting(filepath.Join(t.TempDir(), "iface-ddns.json"), nil, func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})
	pool := x509.NewCertPool()
	pool.AddCert(hungCheckIP.Certificate())
	mgr.SetCheckIPRootCAsForTesting(pool)

	d := &Daemon{surfaceA: surfaceAState{mgr: mgr}}

	cfg := &config.Config{
		System: config.SystemConfig{
			Services: &config.SystemServicesConfig{
				DynamicDNS: &config.DDNSServicesConfig{
					Providers: map[string]*config.DDNSProvider{
						"prov-hung": {
							Name:       "prov-hung",
							Backend:    "dyndns2",
							Server:     healthyProv.URL,
							Username:   "u",
							Password:   config.NewSecret("p"),
							CheckIPURL: hungCheckIP.URL,
						},
						"prov-ok": {
							Name:     "prov-ok",
							Backend:  "dyndns2",
							Server:   healthyProv.URL,
							Username: "u",
							Password: config.NewSecret("p"),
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
								Hostname:      "hung-chk.example.net",
								Provider:      "prov-hung",
								AddressSource: string(ddns.AddressSourceCheckIP),
							},
						},
					},
				},
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:    0,
							Addresses: []string{"93.184.216.34/24"},
							DynamicDNSInet: &config.InterfaceDynamicDNSConfig{
								Hostname: "healthy-if.example.net",
								Provider: "prov-ok",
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
	if scopes[0].Key.Interface != "ge-0/0/0" || scopes[1].Key.Interface != "ge-0/0/1" {
		t.Fatalf("expected deterministic sort ge-0/0/0 before ge-0/0/1, got %q then %q",
			scopes[0].Key.Interface, scopes[1].Key.Interface)
	}

	// Pass 1 under a bounded 4s pass ctx using the real production 2s floor:
	// ge-0/0/0 hangs checkip (1s observe sub-deadline), ge-0/0/1 MUST publish.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel1()
	if err := d.surfaceA.mgr.Reconcile(ctx1, scopes, d.surfaceAObserver(cfg), nil, cfg.System.Services.DynamicDNS.Providers); err != nil {
		t.Fatalf("pass 1 unexpected error: %v", err)
	}

	healthyIPMu.Lock()
	gotIP := healthyIP
	healthyIPMu.Unlock()
	if healthyHits.Load() != 1 || gotIP != "93.184.216.34" {
		t.Fatalf("#19517: later-sorted healthy scope did not publish; hits=%d ip=%q", healthyHits.Load(), gotIP)
	}
	hitsAfterPass1 := checkipHits.Load()
	if hitsAfterPass1 != 1 {
		t.Fatalf("expected 1 checkip probe on pass 1, got %d", hitsAfterPass1)
	}

	// Pass 2 immediately after (inside observe backoff): hung checkip must NOT be re-probed.
	clockMu.Lock()
	now = now.Add(time.Second)
	clockMu.Unlock()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel2()
	if err := d.surfaceA.mgr.Reconcile(ctx2, scopes, d.surfaceAObserver(cfg), nil, cfg.System.Services.DynamicDNS.Providers); err != nil {
		t.Fatalf("pass 2 unexpected error: %v", err)
	}
	if got := checkipHits.Load(); got != hitsAfterPass1 {
		t.Fatalf("#19517: backed-off hung checkip scope must not re-probe on pass 2; hits %d -> %d",
			hitsAfterPass1, got)
	}
}
