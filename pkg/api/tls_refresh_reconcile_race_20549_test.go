package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestTLSCertRefreshReconcileRace_20549 overlaps forced generated-certificate
// refreshes (holding tlsCertificateMu) with concurrent ReconcileHTTPSAddrs
// mutations (writing httpsBindHosts, httpsLegs, and httpsServers under lifeMu),
// verifying both race-freedom under -race and coherent SAN host sets without
// reversing the #16706 lifeMu -> tlsCertificateMu lock order (#20549).
func TestTLSCertRefreshReconcileRace_20549(t *testing.T) {
	certA := mintCert(t, "fw", "127.0.0.1")
	certB := mintCert(t, "fw", "127.0.0.2")

	var mintCount atomic.Int64
	s := NewServer(Config{
		TLS:              true,
		HTTPSAddr:        "127.0.0.1:8443",
		TLSSelfSignedDir: t.TempDir(),
		ListenFunc: func(string, string) (net.Listener, error) {
			return newStubLn(), nil
		},
	})
	s.certGen = func(bindHosts []string) (tls.Certificate, *x509.Certificate, error) {
		n := mintCount.Add(1)
		if n%2 == 0 {
			return certA, nil, nil
		}
		return certB, nil, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.lifeMu.Lock()
	s.rootCtx = ctx
	s.lifeMu.Unlock()
	s.tlsDesiredConfigured.Store(true)
	s.tlsDesired.Store(true)

	// Make every refresh tick force a re-mint by clearing/invalidating the slot
	// before calling refreshManagementTLSCertificate, while another goroutine
	// continuously reconciles HTTPS addresses between single-stack, dual-stack,
	// and disabled sets (mutating httpsBindHosts, httpsLegs, httpsServers).
	startBarrier := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		<-startBarrier
		for i := 0; i < 60; i++ {
			s.tlsCertificateMu.Lock()
			s.tlsCertificateSlot.state.Store(nil)
			s.tlsCertificateMu.Unlock()
			s.refreshManagementTLSCertificate()
		}
	}()

	go func() {
		defer wg.Done()
		<-startBarrier
		addrSets := [][]string{
			{"127.0.0.1:8443"},
			{"127.0.0.1:8443", "127.0.0.2:8443"},
			{"127.0.0.2:8443"},
			nil,
		}
		for i := 0; i < 60; i++ {
			addrs := addrSets[i%len(addrSets)]
			useTLS := len(addrs) > 0
			if err := s.ReconcileHTTPSAddrs(useTLS, addrs); err != nil {
				t.Errorf("ReconcileHTTPSAddrs(%v, %v): %v", useTLS, addrs, err)
				return
			}
			// Re-arm tlsDesiredConfigured so refresh ticks keep exercising recovery/re-mint.
			s.tlsDesiredConfigured.Store(true)
		}
	}()

	close(startBarrier)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("timeout waiting for concurrent TLS refresh and HTTPS reconcile (possible lock-order deadlock)")
	}

	if err := s.ReconcileHTTPSAddrs(true, []string{"127.0.0.1:8443", "127.0.0.2:8443"}); err != nil {
		t.Fatalf("final ReconcileHTTPSAddrs: %v", err)
	}
	hosts := bindHostsForCertGen(s, "127.0.0.1")
	seen := map[string]bool{}
	for _, h := range hosts {
		seen[h] = true
	}
	if !seen["127.0.0.1"] || !seen["127.0.0.2"] {
		t.Fatalf("final bindHostsForCertGen = %v, want coherent union containing 127.0.0.1 and 127.0.0.2", hosts)
	}
	if mintCount.Load() == 0 {
		t.Fatal("expected at least one certGen invocation during concurrent refresh")
	}

	cancel()
	s.Wait()
}
