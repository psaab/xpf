package cli

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/feeds"
)

func TestLocalDynamicAddressShrinkAckRequiresConfigPermissionAndInstallsCurrentCandidate11059(t *testing.T) {
	var mu sync.RWMutex
	prefixCount := 100
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		count := prefixCount
		mu.RUnlock()
		for i := 0; i < count; i++ {
			_, _ = fmt.Fprintf(w, "198.51.100.%d/32\n", i)
		}
	}))
	defer server.Close()

	manager := feeds.New(nil)
	manager.SetPrivateFeedAllowlist([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	{
		pool := x509.NewCertPool()
		pool.AddCert(server.Certificate())
		manager.SetLabFeedTLSRoots(pool)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		manager.StopAll()
	}()
	manager.Apply(ctx, &config.DynamicAddressConfig{FeedServers: map[string]*config.FeedServer{
		"test-server": {
			Name: "test-server", URL: server.URL, FeedName: "ack-feed", UpdateInterval: 1,
		},
	}})

	waitForFeed := func(t *testing.T, predicate func(feeds.FeedInfo) bool) feeds.FeedInfo {
		t.Helper()
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			info, ok := manager.AllFeeds()["ack-feed"]
			if ok && predicate(info) {
				return info
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for feed state: %+v", manager.AllFeeds()["ack-feed"])
		return feeds.FeedInfo{}
	}
	waitForFeed(t, func(info feeds.FeedInfo) bool { return info.Prefixes == 100 && !info.LastFetch.IsZero() })

	mu.Lock()
	prefixCount = 5
	mu.Unlock()
	refused := waitForFeed(t, func(info feeds.FeedInfo) bool { return info.ShrinkRefused })

	configPath := filepath.Join(t.TempDir(), "xpf.conf")
	store := newConfigStore(t, configPath)
	cli := &CLI{
		store:      store,
		uid:        4242,
		username:   "operator",
		userClass:  "operator",
		feedsFn:    manager.AllFeeds,
		feedsAckFn: manager.AcknowledgeFeedShrink,
	}
	command := fmt.Sprintf("request security dynamic-address acknowledge-shrink ack-feed candidate-id %d candidate-hash %s baseline-hash %s old-count %d new-count %d reason provider confirmed intended scope", refused.ShrinkRefusalID, refused.ShrinkCandidateHash, refused.ShrinkBaselineHash, refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount)
	if err := cli.dispatchOperational(command); err == nil || !strings.Contains(err.Error(), "requires a higher login class") {
		t.Fatalf("operator class did not require configure permission: %v", err)
	}
	if info := manager.AllFeeds()["ack-feed"]; !info.ShrinkRefused || info.ShrinkAckPending {
		t.Fatalf("permission-denied acknowledgement changed feed state: %+v", info)
	}

	cli.userClass = "super-user"
	staleBaselineCommand := strings.Replace(
		command,
		"baseline-hash "+refused.ShrinkBaselineHash,
		"baseline-hash "+strings.Repeat("0", 64),
		1,
	)
	if err := cli.dispatchOperational(staleBaselineCommand); err == nil ||
		!strings.Contains(err.Error(), "refusal candidate tuple is stale") {
		t.Fatalf("local command accepted stale baseline hash: %v", err)
	}
	if info := manager.AllFeeds()["ack-feed"]; !info.ShrinkRefused || info.ShrinkAckPending {
		t.Fatalf("stale baseline acknowledgement changed feed state: %+v", info)
	}
	captureStdout(t, func() {
		if err := cli.dispatchOperational(command); err != nil {
			t.Fatalf("authorized local acknowledgement: %v", err)
		}
	})
	// #19379: acknowledging a retained refused candidate installs it immediately
	// rather than leaving it pending until the next scheduled fetch.
	installed := manager.AllFeeds()["ack-feed"]
	if installed.Prefixes != 5 || installed.Hash != refused.ShrinkCandidateHash ||
		installed.ShrinkRefused || installed.ShrinkAckPending {
		t.Fatalf("local command did not install the acknowledged candidate immediately: %+v", installed)
	}
	if installed.ShrinkRefusalID != refused.ShrinkRefusalID {
		t.Fatalf("acknowledgement installed an unrelated candidate: refusal ID changed %d -> %d", refused.ShrinkRefusalID, installed.ShrinkRefusalID)
	}

	rawJournal, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), ".config.journal"))
	if err != nil {
		t.Fatalf("read local acknowledgement journal: %v", err)
	}
	wantActor := "source=local-shell;uid=4242;user=operator;class=super-user;session=none"
	if !strings.Contains(string(rawJournal), wantActor) {
		t.Fatalf("local acknowledgement journal omitted authenticated actor %q: %s", wantActor, rawJournal)
	}
	wantDetail := fmt.Sprintf(`dynamic-address-shrink-ack feed=\"ack-feed\" candidate_id=%d candidate_sha256=\"%s\" baseline_sha256=\"%s\" old_count=%d new_count=%d reason=\"provider confirmed intended scope\"`,
		refused.ShrinkRefusalID, refused.ShrinkCandidateHash, refused.ShrinkBaselineHash, refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount)
	if !strings.Contains(string(rawJournal), wantDetail) {
		t.Fatalf("local acknowledgement journal omitted candidate tuple %q: %s", wantDetail, rawJournal)
	}
}
