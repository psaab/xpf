package client_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/client"
)

// #19604: CompareConfig must reject negative rollback selectors before issuing
// any HTTP request (never silently falling back to active-vs-candidate), while
// 0 and positive rollback selectors compare their respective baselines.
func TestCompareConfigRejectsNegativeRollbackAndDistinguishesBaselines_19604(t *testing.T) {
	// 1. Direct wire guard: negative rollback must fail locally with 0 HTTP hits.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cRaw := client.New(srv.URL)
	defer cRaw.Close()

	for _, neg := range []int{-1, -42} {
		if diff, err := cRaw.CompareConfig(context.Background(), neg); err == nil {
			t.Fatalf("#19604: CompareConfig(%d) returned nil error (diff=%q), want rejection", neg, diff)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("#19604: CompareConfig(<0) sent %d HTTP requests, want 0", got)
	}

	// 2. End-to-end against real API server with distinguishable baselines:
	//    rollback 1 = "host-gen1", active (0) = "host-gen2", candidate = "host-gen3".
	c, store := startSDKTestServer(t, nil, nil)
	defer c.Close()

	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.Set([]string{"system", "host-name", "host-gen1"}); err != nil {
		t.Fatalf("Set gen1: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit gen1: %v", err)
	}
	if err := store.Set([]string{"system", "host-name", "host-gen2"}); err != nil {
		t.Fatalf("Set gen2: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit gen2: %v", err)
	}
	if err := store.Set([]string{"system", "host-name", "host-gen3"}); err != nil {
		t.Fatalf("Set gen3: %v", err)
	}

	ctx := context.Background()
	if _, err := c.CompareConfig(ctx, -1); err == nil {
		t.Fatalf("#19604: CompareConfig(-1) succeeded against live server, want error")
	}

	diff0, err := c.CompareConfig(ctx, 0)
	if err != nil {
		t.Fatalf("CompareConfig(0): %v", err)
	}
	if !strings.Contains(diff0, "-    host-name host-gen2;") || !strings.Contains(diff0, "+    host-name host-gen3;") {
		t.Fatalf("CompareConfig(0) unexpected diff:\n%s", diff0)
	}

	diff1, err := c.CompareConfig(ctx, 1)
	if err != nil {
		t.Fatalf("CompareConfig(1): %v", err)
	}
	if !strings.Contains(diff1, "-    host-name host-gen1;") || !strings.Contains(diff1, "+    host-name host-gen3;") {
		t.Fatalf("CompareConfig(1) unexpected diff:\n%s", diff1)
	}
}
