package grpcapi

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/feeds"
)

// TestGRPCShowDynamicAddressWholeSpaceUnionShowsUnresolved_20560 pins #20560
// on the remote gRPC show renderer: two ready, published, non-stale half-space
// feeds with zero publication debt must render "Enforced: unresolved" instead
// of "Enforced: current prefixes".
func TestGRPCShowDynamicAddressWholeSpaceUnionShowsUnresolved_20560(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "low") {
			_, _ = w.Write([]byte("0.0.0.0/1\n"))
			return
		}
		_, _ = w.Write([]byte("128.0.0.0/1\n"))
	}))
	defer srv.Close()

	mgr := feeds.New(func() error { return nil })
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	mgr.SetLabFeedTLSRoots(pool)
	mgr.SetPrivateFeedAllowlist([]netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	})

	daCfg := &config.DynamicAddressConfig{
		FeedServers: map[string]*config.FeedServer{
			"half-low":  {Name: "half-low", URL: srv.URL + "/low", UpdateInterval: 3600},
			"half-high": {Name: "half-high", URL: srv.URL + "/high", UpdateInterval: 3600},
		},
		AddressBindings: map[string]*config.AddressBinding{
			"all-v4": {
				Name:      "all-v4",
				FeedNames: []string{"half-low", "half-high"},
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		mgr.StopAll()
	}()
	mgr.Apply(ctx, daCfg)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rf := mgr.AllFeeds()
		if rf["half-low"].Prefixes == 1 && !rf["half-low"].PublicationDebt &&
			rf["half-high"].Prefixes == 1 && !rf["half-high"].PublicationDebt {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{DynamicAddress: *daCfg},
	}
	s := &Server{feedsFn: mgr.AllFeeds}
	var buf strings.Builder
	s.showDynamicAddress(cfg, &buf)
	got := buf.String()
	if strings.Contains(got, "Enforced: current prefixes") {
		t.Fatalf("gRPC renderer falsely reported current prefixes for whole-space union binding:\n%s", got)
	}
	if !strings.Contains(got, "Enforced: unresolved:") || !strings.Contains(got, "whole address space") {
		t.Fatalf("gRPC renderer did not report unresolved whole-space union:\n%s", got)
	}
}
