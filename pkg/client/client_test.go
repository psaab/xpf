package client_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/client"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/routing"
)

const sdkTestConfig = `
system {
    host-name sdk-router;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.10.0.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
routing-options {
    static {
        route 10.20.0.0/16 next-hop 10.10.0.254;
    }
}
`

func startSDKTestServer(t *testing.T, eph *routing.EphemeralRIB, evBuf *logging.EventBuffer) (*client.Client, *configstore.Store) {
	t.Helper()
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(sdkTestConfig); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("initial Commit: %v", err)
	}
	store.ExitConfigure()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()

	srv := api.NewServer(api.Config{
		Addr:         addr,
		Store:        store,
		EventBuf:     evBuf,
		EphemeralRIB: eph,
		ListenFunc: func(_, _ string) (net.Listener, error) {
			return ln, nil
		},
		PeerLookupFn: func(_, _ net.Addr) authz.PeerIdentity {
			return authz.PeerIdentity{OK: true, Local: true, UID: 0}
		},
		CommitFn: func(_ context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error) {
			_, gen, err := store.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return store.CommitWithDescriptionGenAs(authority, comment, gen)
		},
		CommitConfirmedFn: func(_ context.Context, authority configstore.CommitAuthority, minutes int) (*config.Config, error) {
			_, gen, err := store.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return store.CommitConfirmedGenAs(authority, minutes, gen)
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})

	c := client.New("http://" + addr)
	// Wait until server accepts requests.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := c.Status(context.Background()); err == nil {
			return c, store
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("API server did not become ready")
	return nil, nil
}

func TestClientConfigCRUDETagAndDiffImpact(t *testing.T) {
	ctx := context.Background()
	c, _ := startSDKTestServer(t, nil, nil)

	// 1. Operational state queries.
	st, err := c.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.ConfigLoaded {
		t.Fatalf("expected ConfigLoaded=true, got %+v", st)
	}
	routes, err := c.Routes(ctx)
	if err != nil || len(routes) != 1 || routes[0].Destination != "10.20.0.0/16" {
		t.Fatalf("Routes = %+v, err=%v", routes, err)
	}

	// 2. Read active config + strong ETag + If-None-Match 304.
	cfg, etag1, err := c.GetConfig(ctx)
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if cfg.System.HostName != "sdk-router" {
		t.Fatalf("HostName = %q, want sdk-router", cfg.System.HostName)
	}
	if etag1 == "" {
		t.Fatal("expected non-empty strong ETag from GetConfig")
	}
	if _, _, err := c.GetConfig(ctx, client.IfNoneMatch(etag1)); !client.IsNotModified(err) {
		t.Fatalf("expected 304 Not Modified, got %v", err)
	}

	// 3. Preview restart-impact diff via POST /api/v1/config/diff (no mutation).
	proposed := sdkTestConfig + "\ninterfaces { ge-0/0/1 { unit 0 { family inet { address 192.0.2.1/24; } } } }\n"
	diffRes, err := c.DiffConfig(ctx, proposed)
	if err != nil {
		t.Fatalf("DiffConfig POST: %v", err)
	}
	if diffRes.Impact == nil || diffRes.Impact.MaxImpact != config.ImpactPortRestart || !diffRes.Impact.PortRestart {
		t.Fatalf("expected ImpactPortRestart for new port, got %+v", diffRes.Impact)
	}

	// 4. Enter config session, verify stale If-Match returns 412 with current ETag, then retry with current ETag.
	if _, err := c.EnterConfig(ctx); err != nil {
		t.Fatalf("EnterConfig: %v", err)
	}
	defer func() { _ = c.ExitConfig(ctx) }()

	_, err = c.SetConfig(ctx, "system host-name sdk-router-v2", client.IfMatch("stale-etag-value"))
	currentETag, is412 := client.IsPreconditionFailed(err)
	if !is412 {
		t.Fatalf("expected 412 Precondition Failed on stale If-Match, got %v", err)
	}
	if currentETag != etag1 {
		t.Fatalf("412 currentETag = %q, want %q", currentETag, etag1)
	}

	candETag, err := c.SetConfig(ctx, "system host-name sdk-router-v2", client.IfMatch(currentETag))
	if err != nil {
		t.Fatalf("SetConfig with current ETag: %v", err)
	}
	if candETag == "" || candETag == etag1 {
		t.Fatalf("expected candidate ETag to change: old=%q new=%q", etag1, candETag)
	}

	// Verify GET /api/v1/config/diff sees hot-snapshot impact.
	liveDiff, err := c.DiffConfig(ctx, "")
	if err != nil {
		t.Fatalf("DiffConfig GET: %v", err)
	}
	if liveDiff.Impact == nil || liveDiff.Impact.MaxImpact != config.ImpactHotSnapshot {
		t.Fatalf("expected ImpactHotSnapshot for hostname change, got %+v", liveDiff.Impact)
	}

	// Commit with stale active ETag fails 412; commit with matching active ETag succeeds.
	if _, _, err := c.Commit(ctx, client.IfMatch("wrong-active-etag")); err == nil {
		t.Fatal("expected 412 on stale commit If-Match")
	} else if cur, ok := client.IsPreconditionFailed(err); !ok || cur != etag1 {
		t.Fatalf("expected 412 with current=%q, got ok=%v cur=%q err=%v", etag1, ok, cur, err)
	}

	if _, err := c.CommitCheck(ctx); err != nil {
		t.Fatalf("CommitCheck: %v", err)
	}
	_, etag2, err := c.Commit(ctx, client.IfMatch(etag1))
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if etag2 == "" || etag2 == etag1 {
		t.Fatalf("active ETag did not advance on commit: %q -> %q", etag1, etag2)
	}

	shown, shownETag, err := c.ShowConfig(ctx, "active", "set", "")
	if err != nil {
		t.Fatalf("ShowConfig: %v", err)
	}
	if !strings.Contains(shown, "set system host-name sdk-router-v2") {
		t.Fatalf("ShowConfig missing updated host-name:\n%s", shown)
	}
	if shownETag == "" {
		t.Fatal("expected non-empty representation ETag from ShowConfig")
	}
	// If-None-Match with the same representation returns 304 Not Modified.
	if _, _, err := c.ShowConfig(ctx, "active", "set", "", client.IfNoneMatch(shownETag)); !client.IsNotModified(err) {
		t.Fatalf("expected 304 on ShowConfig If-None-Match, got %v", err)
	}
	// Different format produces a distinct representation ETag.
	_, jsonETag, err := c.ShowConfig(ctx, "active", "json", "")
	if err != nil {
		t.Fatalf("ShowConfig json: %v", err)
	}
	if jsonETag == "" || jsonETag == shownETag {
		t.Fatalf("expected distinct ETags for set (%q) vs json (%q)", shownETag, jsonETag)
	}

	// CommitConfirmed + ConfirmCommit propagate ETag cleanly.
	if _, err := c.SetConfig(ctx, "system host-name sdk-router-v3"); err != nil {
		t.Fatalf("SetConfig v3: %v", err)
	}
	_, etag3, err := c.CommitConfirmed(ctx, 10, client.IfMatch(etag2))
	if err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	if etag3 == "" || etag3 == etag2 {
		t.Fatalf("expected CommitConfirmed ETag to advance: %q -> %q", etag2, etag3)
	}
	confirmETag, err := c.ConfirmCommit(ctx, client.IfMatch(etag3))
	if err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}
	if confirmETag != etag3 {
		t.Fatalf("ConfirmCommit ETag = %q, want %q", confirmETag, etag3)
	}
}

func TestClientEphemeralRIBLeaseLifecycle(t *testing.T) {
	ctx := context.Background()
	eph := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{
		MinTTL:        1 * time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: 50 * time.Millisecond,
	})
	t.Cleanup(eph.Close)

	c, _ := startSDKTestServer(t, eph, nil)

	// Register two sources with different preferences.
	srcA, err := c.RegisterEphemeralSource(ctx, "anycast-primary", api.EphemeralSourceRequest{
		Preference: 110,
		TTLSeconds: 30,
	})
	if err != nil {
		t.Fatalf("RegisterEphemeralSource primary: %v", err)
	}
	if srcA.Name != "anycast-primary" || srcA.Preference != 110 {
		t.Fatalf("unexpected source info: %+v", srcA)
	}

	if _, err := c.RegisterEphemeralSource(ctx, "anycast-backup", api.EphemeralSourceRequest{
		Preference: 160,
		TTLSeconds: 30,
	}); err != nil {
		t.Fatalf("RegisterEphemeralSource backup: %v", err)
	}

	// Both advertise 198.51.100.50/32; primary (pref 110) must win.
	if _, err := c.UpsertEphemeralRoutes(ctx, "anycast-backup", []api.EphemeralRouteSpec{
		{Prefix: "198.51.100.50/32", NextHop: "10.10.0.20"},
	}); err != nil {
		t.Fatalf("Upsert backup: %v", err)
	}
	res, err := c.UpsertEphemeralRoutes(ctx, "anycast-primary", []api.EphemeralRouteSpec{
		{Prefix: "198.51.100.50/32", NextHop: "10.10.0.10", Tag: 7},
		{Prefix: "198.51.100.51/32", Discard: true},
	})
	if err != nil {
		t.Fatalf("Upsert primary: %v", err)
	}
	if res.RouteCount != 2 || res.Installed != 2 {
		t.Fatalf("unexpected upsert result: %+v", res)
	}

	active, err := c.ListEphemeralRoutes(ctx, "main", true)
	if err != nil {
		t.Fatalf("ListEphemeralRoutes: %v", err)
	}
	if len(active) != 2 {
		t.Fatalf("expected 2 active routes, got %+v", active)
	}
	for _, r := range active {
		if r.Prefix == "198.51.100.50/32" && r.Source != "anycast-primary" {
			t.Fatalf("expected anycast-primary to win 198.51.100.50/32, got %+v", r)
		}
	}

	// Declarative sync removes 198.51.100.51/32 from primary.
	syncRes, err := c.SyncEphemeralRoutes(ctx, "anycast-primary", []api.EphemeralRouteSpec{
		{Prefix: "198.51.100.50/32", NextHop: "10.10.0.10", Tag: 7},
	})
	if err != nil {
		t.Fatalf("SyncEphemeralRoutes: %v", err)
	}
	if syncRes.RouteCount != 1 || syncRes.Withdrawn != 1 {
		t.Fatalf("unexpected sync result: %+v", syncRes)
	}

	// Unregister primary -> backup immediately wins 198.51.100.50/32.
	if err := c.DeleteEphemeralSource(ctx, "anycast-primary"); err != nil {
		t.Fatalf("DeleteEphemeralSource: %v", err)
	}
	active, err = c.ListEphemeralRoutes(ctx, "main", true)
	if err != nil {
		t.Fatalf("ListEphemeralRoutes after delete: %v", err)
	}
	if len(active) != 1 || active[0].Source != "anycast-backup" {
		t.Fatalf("expected backup takeover, got %+v", active)
	}

	// Delete individual route from backup.
	if err := c.DeleteEphemeralRoute(ctx, "anycast-backup", "main", "198.51.100.50/32"); err != nil {
		t.Fatalf("DeleteEphemeralRoute: %v", err)
	}
	active, err = c.ListEphemeralRoutes(ctx, "main", true)
	if err != nil {
		t.Fatalf("ListEphemeralRoutes after route delete: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("expected 0 active routes, got %+v", active)
	}

	// Unknown source returns 404.
	if _, err := c.GetEphemeralSource(ctx, "nonexistent"); !client.IsNotFound(err) {
		t.Fatalf("expected 404 for unknown source, got %v", err)
	}
}

func TestClientSSEEventStream(t *testing.T) {
	evBuf := logging.NewEventBuffer(64)
	c, _ := startSDKTestServer(t, nil, evBuf)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ch, err := c.StreamEvents(ctx, "session")
	if err != nil {
		t.Fatalf("StreamEvents: %v", err)
	}

	// Publish a matching session event and verify it arrives over SSE.
	evBuf.Add(logging.EventRecord{
		Time:       time.Now(),
		Type:       "SESSION_OPEN",
		SrcAddr:    "10.10.0.5:12345",
		DstAddr:    "198.51.100.1:443",
		Protocol:   "TCP",
		Action:     "permit",
		PolicyName: "allow-web",
	})

	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("SSE channel closed before receiving event")
		}
		if ev.Event != "SESSION_OPEN" {
			t.Fatalf("SSE event = %q, want SESSION_OPEN", ev.Event)
		}
		var payload map[string]any
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			t.Fatalf("unmarshal SSE payload: %v (raw=%s)", err, ev.Data)
		}
		if payload["policy"] != "allow-web" && payload["policy_name"] != "allow-web" {
			t.Fatalf("unexpected SSE payload: %v", payload)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for SSE event")
	}

	// Cancelling context cleanly closes the stream channel.
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			// Drain any buffered frame then wait for close.
			for range ch {
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SSE channel did not close after context cancellation")
	}
}

func TestClientConcurrencyTransportSafetyAndSSEValidation(t *testing.T) {
	// 1. WithTimeout must not mutate caller's shared *http.Client.
	sharedHC := &http.Client{Timeout: 42 * time.Second}
	cTmp := client.New("http://127.0.0.1:1", client.WithHTTPClient(sharedHC), client.WithTimeout(3*time.Second))
	defer cTmp.Close()
	if sharedHC.Timeout != 42*time.Second {
		t.Fatalf("WithTimeout mutated caller's shared *http.Client: got %v", sharedHC.Timeout)
	}

	// 2. Concurrent SetSession/Session/GetConfig calls must be -race clean.
	c, _ := startSDKTestServer(t, nil, nil)
	defer c.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if id%2 == 0 {
					c.SetSession("rest-0123456789abcdef0123456789abcdef")
					_ = c.Session()
				} else {
					_, _, _ = c.GetConfig(context.Background())
				}
			}
		}(i)
	}
	wg.Wait()

	// 3. SSE rejects non-text/event-stream Content-Type.
	badTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer badTS.Close()
	badClient := client.New(badTS.URL)
	defer badClient.Close()
	if _, err := badClient.StreamEvents(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "text/event-stream") {
		t.Fatalf("expected SSE Content-Type rejection, got %v", err)
	}

	// 4. SSE surfaces scanner errors (e.g., token > 1 MiB scanner max) via SSEEvent.Err.
	errTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: " + strings.Repeat("x", (1<<20)+64) + "\n\n"))
	}))
	defer errTS.Close()
	errClient := client.New(errTS.URL)
	defer errClient.Close()
	ch, err := errClient.StreamEvents(context.Background(), "")
	if err != nil {
		t.Fatalf("StreamEvents oversized line: %v", err)
	}
	var gotErr error
	for ev := range ch {
		if ev.Err != nil {
			gotErr = ev.Err
		}
	}
	if gotErr == nil {
		t.Fatal("expected SSEEvent.Err on scanner overflow, got clean EOF")
	}
}
