package feeds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func trustLabLoopback19380(m *Manager, ts *httptest.Server) {
	trustLabFeedServer(m, ts)
	m.SetPrivateFeedAllowlist([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
}

func applyFeedConfig19380(t *testing.T, m *Manager, serverName, feedName, rawURL string, holdSeconds, minOldCount, minRetainPercent, minDrop int) *feedState {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Apply(ctx, &config.DynamicAddressConfig{
		FeedServers: map[string]*config.FeedServer{
			serverName: {
				Name:                        serverName,
				URL:                         rawURL,
				FeedName:                    feedName,
				UpdateInterval:              3600,
				HoldInterval:                holdSeconds,
				ShrinkGuardMinOldCount:      minOldCount,
				ShrinkGuardMinRetainPercent: minRetainPercent,
				ShrinkGuardMinDrop:          minDrop,
			},
		},
	})
	m.mu.RLock()
	fs := m.feeds[feedName]
	m.mu.RUnlock()
	if fs == nil {
		t.Fatalf("Apply did not register feed %q", feedName)
	}
	select {
	case <-fs.done:
	case <-time.After(time.Second):
		t.Fatalf("cancelled producer for %q did not exit", feedName)
	}
	return fs
}

func assertFeedHealthy19380(t *testing.T, m *Manager, feedName, wantHash string, wantCount int) {
	t.Helper()
	info := m.AllFeeds()[feedName]
	if info.ShrinkRefused {
		t.Fatalf("feed %q was unexpectedly refused: %+v", feedName, info)
	}
	if info.LastError != "" {
		t.Fatalf("feed %q has unexpected LastError: %q (info=%+v)", feedName, info.LastError, info)
	}
	if !info.StaleSince.IsZero() {
		t.Fatalf("feed %q unexpectedly entered STALE at %v (info=%+v)", feedName, info.StaleSince, info)
	}
	if info.HoldDropped {
		t.Fatalf("feed %q was unexpectedly dropped under hold-interval: %+v", feedName, info)
	}
	if info.Hash != wantHash {
		t.Fatalf("feed %q hash = %q, want %q", feedName, info.Hash, wantHash)
	}
	if got := len(m.GetPrefixes(feedName)); got != wantCount {
		t.Fatalf("feed %q installed prefix count = %d, want %d", feedName, got, wantCount)
	}
}

// TestEpochChurnIdenticalRefetchAfterRetainPercentTightening19380 verifies
// #19380: after a commit tightens shrink-guard-min-retain-percent via Apply,
// refetching the unchanged already-installed snapshot must be accepted
// without tripping epoch content churn, entering STALE, or dropping under
// hold-interval — while a DIFFERENT candidate that still falls below the
// tightened floor against the preserved epoch remains refused.
func TestEpochChurnIdenticalRefetchAfterRetainPercentTightening19380(t *testing.T) {
	cases := []struct {
		name           string
		buildInstalled func(epoch []string) []string
		buildChanged   func(epoch []string) []string
		wantCount      int
	}{
		{
			name: "rotated_equal_count",
			buildInstalled: func(epoch []string) []string {
				return append(append([]string(nil), epoch[:60]...), epochPrefixes14395(19, 0, 40)...)
			},
			buildChanged: func(epoch []string) []string {
				return append(append([]string(nil), epoch[:60]...), epochPrefixes14395(20, 0, 40)...)
			},
			wantCount: 100,
		},
		{
			name: "sub_high_water_shrink",
			buildInstalled: func(epoch []string) []string {
				return append([]string(nil), epoch[:60]...)
			},
			buildChanged: func(epoch []string) []string {
				return append([]string(nil), epoch[:65]...)
			},
			wantCount: 60,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const feedName = "tighten-retain-feed"
			server := &bodyServer{}
			ts := httptest.NewTLSServer(server.handler())
			t.Cleanup(ts.Close)

			var updates int
			m := New(func() error {
				updates++
				return nil
			})
			trustLabLoopback19380(m, ts)
			now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
			m.now = func() time.Time { return now }

			// 1. Bootstrap 100-entry epoch E at default thresholds (50% floor).
			fs := applyFeedConfig19380(t, m, "srv", feedName, ts.URL, 60, 0, 0, 0)
			epoch := epochPrefixes14395(18, 0, 100)
			server.set(epochBody14395(epoch), http.StatusOK)
			m.fetchFeed(context.Background(), fs)
			epochInfo := m.AllFeeds()[feedName]
			assertFeedHealthy19380(t, m, feedName, epochInfo.Hash, 100)
			if updates != 1 {
				t.Fatalf("updates after bootstrap = %d, want 1", updates)
			}

			// 2. Install 60%-retained update U under default 50% floor.
			now = now.Add(time.Minute)
			installed := tc.buildInstalled(epoch)
			installedBody := epochBody14395(installed)
			server.set(installedBody, http.StatusOK)
			m.fetchFeed(context.Background(), fs)
			installedInfo := m.AllFeeds()[feedName]
			if installedInfo.Hash == epochInfo.Hash {
				t.Fatal("fixture: 60%-retained update did not change hash")
			}
			assertFeedHealthy19380(t, m, feedName, installedInfo.Hash, tc.wantCount)
			if updates != 2 {
				t.Fatalf("updates after 60%%-retained install = %d, want 2", updates)
			}

			// 3. Apply tightened shrink-guard-min-retain-percent=80 with hold-interval=60s.
			now = now.Add(time.Minute)
			fs = applyFeedConfig19380(t, m, "srv", feedName, ts.URL, 60, 0, 80, 0)

			// 4. Refetch identical body U -> must be accepted, not refused/STALE.
			server.set(installedBody, http.StatusOK)
			m.fetchFeed(context.Background(), fs)
			assertFeedHealthy19380(t, m, feedName, installedInfo.Hash, tc.wantCount)
			if updates != 2 {
				t.Fatalf("identical refetch triggered unexpected republish: updates=%d, want 2", updates)
			}

			// 5. Advance past hold-interval and refetch identical body again -> must
			// stay healthy and NEVER drop under hold-interval.
			now = now.Add(2 * time.Minute)
			m.fetchFeed(context.Background(), fs)
			m.expireStaleHold(fs)
			assertFeedHealthy19380(t, m, feedName, installedInfo.Hash, tc.wantCount)
			if updates != 2 {
				t.Fatalf("identical refetch past hold-interval changed updates=%d, want 2", updates)
			}

			// 6. Verify the epoch baseline was NOT silently rebased by identical
			// refetches: a DIFFERENT candidate below 80% of epoch E MUST be refused.
			now = now.Add(time.Minute)
			changed := tc.buildChanged(epoch)
			server.set(epochBody14395(changed), http.StatusOK)
			m.fetchFeed(context.Background(), fs)
			refused := m.AllFeeds()[feedName]
			if !refused.ShrinkRefused {
				t.Fatalf("changed candidate below tightened 80%% floor was not refused: %+v", refused)
			}
			if refused.Hash != installedInfo.Hash || len(m.GetPrefixes(feedName)) != tc.wantCount {
				t.Fatalf("refused changed candidate altered installed set: info=%+v count=%d", refused, len(m.GetPrefixes(feedName)))
			}
			if refused.ShrinkBaselineHash != epochInfo.Hash {
				t.Fatalf("refusal baseline hash = %q, want preserved epoch hash %q (info=%+v)", refused.ShrinkBaselineHash, epochInfo.Hash, refused)
			}
			if refused.ShrinkCandidateOldCount != 100 {
				t.Fatalf("refusal old count = %d, want epoch 100 (info=%+v)", refused.ShrinkCandidateOldCount, refused)
			}
			if !strings.Contains(refused.LastError, "epoch") {
				t.Fatalf("refusal error does not reference epoch baseline: %q", refused.LastError)
			}

			// 7. Rolling back to serving the already-installed body clears the
			// refusal cleanly without rebasing the epoch.
			now = now.Add(10 * time.Second)
			server.set(installedBody, http.StatusOK)
			m.fetchFeed(context.Background(), fs)
			assertFeedHealthy19380(t, m, feedName, installedInfo.Hash, tc.wantCount)
			snap := m.ShrinkHighWaterSnapshot()
			if len(snap) != 1 || snap[0].EpochHash != epochInfo.Hash {
				t.Fatalf("identical refetch mutated durable epoch baseline: %+v (want EpochHash=%q)", snap, epochInfo.Hash)
			}
		})
	}
}

// TestEpochChurnIdenticalRefetchAfterMinOldCountLowered19380 verifies the
// lowered shrink-guard-min-old-count leg of #19380: a small feed whose epoch
// was recorded below the default min-old-count (32) and legitimately rotated
// must NOT self-refuse, go STALE, or drop under hold-interval after Apply
// lowers shrink-guard-min-old-count below the epoch size, while a subsequent
// changed candidate below the floor against the preserved epoch is refused.
func TestEpochChurnIdenticalRefetchAfterMinOldCountLowered19380(t *testing.T) {
	const feedName = "lower-min-old-feed"
	server := &bodyServer{}
	ts := httptest.NewTLSServer(server.handler())
	t.Cleanup(ts.Close)

	var updates int
	m := New(func() error {
		updates++
		return nil
	})
	trustLabLoopback19380(m, ts)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	// 1. Bootstrap 20-entry epoch E (below default min-old-count=32).
	fs := applyFeedConfig19380(t, m, "srv", feedName, ts.URL, 60, 0, 0, 0)
	epoch := epochPrefixes14395(18, 0, 20)
	server.set(epochBody14395(epoch), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	epochInfo := m.AllFeeds()[feedName]
	assertFeedHealthy19380(t, m, feedName, epochInfo.Hash, 20)

	// 2. Rotate to a drifted 20-entry set U (25% overlap with E; exempt at default 32).
	now = now.Add(time.Minute)
	installed := append(append([]string(nil), epoch[:5]...), epochPrefixes14395(19, 0, 15)...)
	installedBody := epochBody14395(installed)
	server.set(installedBody, http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	installedInfo := m.AllFeeds()[feedName]
	if installedInfo.Hash == epochInfo.Hash {
		t.Fatal("fixture: rotated small feed did not change hash")
	}
	assertFeedHealthy19380(t, m, feedName, installedInfo.Hash, 20)
	if updates != 2 {
		t.Fatalf("updates before threshold change = %d, want 2", updates)
	}

	// 3. Apply lowered shrink-guard-min-old-count=10 with hold-interval=60s.
	now = now.Add(time.Minute)
	fs = applyFeedConfig19380(t, m, "srv", feedName, ts.URL, 60, 10, 0, 0)

	// 4. Refetch identical body U -> must be accepted and survive past hold-interval.
	server.set(installedBody, http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	assertFeedHealthy19380(t, m, feedName, installedInfo.Hash, 20)

	now = now.Add(2 * time.Minute)
	m.fetchFeed(context.Background(), fs)
	m.expireStaleHold(fs)
	assertFeedHealthy19380(t, m, feedName, installedInfo.Hash, 20)
	if updates != 2 {
		t.Fatalf("identical refetch after min-old-count lowering changed updates=%d, want 2", updates)
	}

	// 5. Negative control: a DIFFERENT drifted 20-entry candidate V (25% < 50% of
	// preserved epoch E) MUST be refused against the 20-entry epoch baseline.
	now = now.Add(time.Minute)
	changed := append(append([]string(nil), epoch[:5]...), epochPrefixes14395(20, 0, 15)...)
	server.set(epochBody14395(changed), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	refused := m.AllFeeds()[feedName]
	if !refused.ShrinkRefused {
		t.Fatalf("changed candidate below 50%% floor after min-old-count=10 was not refused: %+v", refused)
	}
	if refused.Hash != installedInfo.Hash || len(m.GetPrefixes(feedName)) != 20 {
		t.Fatalf("refused candidate altered installed set: info=%+v count=%d", refused, len(m.GetPrefixes(feedName)))
	}
	if refused.ShrinkBaselineHash != epochInfo.Hash || refused.ShrinkCandidateOldCount != 20 {
		t.Fatalf("refusal did not bind preserved 20-entry epoch baseline: %+v (want hash %q)", refused, epochInfo.Hash)
	}
	if !strings.Contains(refused.LastError, "epoch") {
		t.Fatalf("refusal error does not reference epoch baseline: %q", refused.LastError)
	}
}

// TestRememberedEpochStillRefusesOnNoSnapshotAfterTightening19380 verifies
// the security boundary of the identical-refetch exemption: when a feed has
// NO live installed snapshot (cold restart with restored shrink history),
// serving a previously-installed equal-count rotated set whose hash matches
// shrinkHighWaterHash but violates the tightened retain floor against the
// remembered epoch MUST still be refused (#14994 preserved).
func TestRememberedEpochStillRefusesOnNoSnapshotAfterTightening19380(t *testing.T) {
	const feedName = "cold-tighten-feed"
	server := &bodyServer{}
	ts := httptest.NewTLSServer(server.handler())
	t.Cleanup(ts.Close)

	m := New(nil)
	trustLabLoopback19380(m, ts)
	fs := applyFeedConfig19380(t, m, "srv", feedName, ts.URL, 0, 0, 0, 0)

	epoch := epochPrefixes14395(18, 0, 100)
	server.set(epochBody14395(epoch), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	epochInfo := m.AllFeeds()[feedName]

	rotated := append(append([]string(nil), epoch[:60]...), epochPrefixes14395(19, 0, 40)...)
	rotatedBody := epochBody14395(rotated)
	server.set(rotatedBody, http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	rotatedInfo := m.AllFeeds()[feedName]
	if rotatedInfo.ShrinkGuardHighWaterHash != rotatedInfo.Hash {
		t.Fatalf("fixture: equal-count rotation did not advance high-water hash: %+v", rotatedInfo)
	}

	snap := m.ShrinkHighWaterSnapshot()
	if len(snap) != 1 || snap[0].EpochHash != epochInfo.Hash || snap[0].Hash != rotatedInfo.Hash {
		t.Fatalf("fixture snapshot mismatch: %+v", snap)
	}

	// Cold restart with tightened min-retain-percent=80 and NO live snapshot.
	m2 := New(nil)
	trustLabLoopback19380(m2, ts)
	m2.RestoreShrinkHighWater(snap)
	fs2 := applyFeedConfig19380(t, m2, "srv", feedName, ts.URL, 0, 0, 80, 0)

	// First fetch serves the rotated set (hash == remembered high-water hash,
	// 60% < 80% of remembered epoch). Because no snapshot is installed
	// (changed == true), it must be refused against the remembered epoch.
	server.set(rotatedBody, http.StatusOK)
	m2.fetchFeed(context.Background(), fs2)
	refused := m2.AllFeeds()[feedName]
	if !refused.ShrinkRefused || len(m2.GetPrefixes(feedName)) != 0 {
		t.Fatalf("no-snapshot rotated candidate bypassed tightened remembered epoch: prefixes=%d info=%+v", len(m2.GetPrefixes(feedName)), refused)
	}
	if refused.ShrinkBaselineHash != epochInfo.Hash || refused.ShrinkCandidateOldCount != 100 {
		t.Fatalf("no-snapshot refusal did not bind remembered epoch: %+v (want hash %q)", refused, epochInfo.Hash)
	}
}
