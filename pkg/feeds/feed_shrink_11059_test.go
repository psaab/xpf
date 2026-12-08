package feeds

import (
	"bytes"
	"context"
	"crypto/x509"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// shrinkBody11059 creates distinct canonical /32 rows without crossing a
// whole-address-space union. 50k rows stays comfortably under parseFeed's caps.
func shrinkBody11059(count int) string {
	var body strings.Builder
	for i := range count {
		addr := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		body.WriteString(addr.String())
		body.WriteString("/32\n")
	}
	return body.String()
}

var shrinkCert11059 *x509.Certificate

func newShrinkFeed11059(t *testing.T, name string, hold time.Duration, onUpdate func() error) (*Manager, *bodyServer, *feedState) {
	t.Helper()
	server := &bodyServer{}
	ts := httptest.NewTLSServer(server.handler())
	t.Cleanup(ts.Close)
	m := New(onUpdate)
	shrinkCert11059 = ts.Certificate()
	trustLabFeedServer(m, ts)
	fs := m.newFeed(name, ts.URL, hold)
	return m, server, fs
}

func captureShrinkLogs11059(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

func TestShrinkRefusalBoundariesThroughFetchFeed11059(t *testing.T) {
	var updates int
	m, server, fs := newShrinkFeed11059(t, "boundary-feed", retainForever, func() error {
		updates++
		return nil
	})

	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	lastSuccess := fs.lastSuccess
	if lastSuccess.IsZero() {
		t.Fatal("initial install did not stamp success")
	}

	server.set(shrinkBody11059(49), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 100 {
		t.Fatalf("100→49 replaced last-good: got %d prefixes, want 100", got)
	}
	info := m.AllFeeds()[fs.name]
	if !info.ShrinkRefused || info.ShrinkRefusalID != 1 ||
		info.ShrinkCandidateOldCount != 100 || info.ShrinkCandidateNewCount != 49 ||
		info.ShrinkRefusalCount != 1 || info.ShrinkCandidateHash == "" {
		t.Fatalf("refused candidate status = %+v", info)
	}
	if fs.lastSuccess != lastSuccess || !strings.Contains(info.LastError, "drastic shrink refused") || info.StaleSince.IsZero() {
		t.Fatalf("refusal did not retain success/stale status: %+v", info)
	}
	if updates != 1 {
		t.Fatalf("refused candidate published %d updates, want initial install only", updates)
	}

	// Exactly 50% retained is not below the default floor; this valid candidate
	// must install through the HTTP fetch path, clearing the earlier refusal.
	server.set(shrinkBody11059(50), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 50 {
		t.Fatalf("100→50 did not install: got %d prefixes, want 50", got)
	}
	info = m.AllFeeds()[fs.name]
	if info.ShrinkRefused || info.ShrinkAckPending || !info.StaleSince.IsZero() ||
		info.ShrinkRefusalCount != 1 {
		t.Fatalf("accepted boundary candidate did not clear active refusal: %+v", info)
	}
	if updates != 2 {
		t.Fatalf("updates = %d, want initial install and accepted boundary candidate", updates)
	}
}

func TestShrinkRefusalWarnCadenceAndCounter11059(t *testing.T) {
	logs := captureShrinkLogs11059(t)
	m, server, fs := newShrinkFeed11059(t, "warn-feed", retainForever, nil)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	server.set(shrinkBody11059(5), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	now = now.Add(10 * time.Minute)
	m.fetchFeed(context.Background(), fs)
	if got := strings.Count(logs.String(), "drastic shrink REFUSED"); got != 1 {
		t.Fatalf("Warn refusal count after repeated fetch = %d, want 1:\n%s", got, logs.String())
	}
	now = now.Add(50 * time.Minute)
	m.fetchFeed(context.Background(), fs)
	if got := strings.Count(logs.String(), "drastic shrink REFUSED"); got != 2 {
		t.Fatalf("hourly re-Warn count = %d, want 2:\n%s", got, logs.String())
	}
	info := m.AllFeeds()[fs.name]
	if !info.ShrinkRefused || info.ShrinkRefusalCount != 3 {
		t.Fatalf("persistent refusal is not exposed as a live alarm/counter: %+v", info)
	}
}

// TestShrinkAckIsBoundToCurrentCandidate11059 verifies that an acknowledgement
// is bound to the exact reviewed candidate: acknowledging candidate A installs
// only A immediately (#19379) and never authorizes a later unreviewed drastic
// shrink B, and a stale tuple for A is rejected after B becomes the active
// refusal.
func TestShrinkAckIsBoundToCurrentCandidate11059(t *testing.T) {
	logs := captureShrinkLogs11059(t)
	m, server, fs := newShrinkFeed11059(t, "candidate-feed", retainForever, nil)
	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)

	// Candidate A (40 prefixes) trips the 50% floor against 100.
	server.set(shrinkBody11059(40), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	first := m.AllFeeds()[fs.name]
	if err := m.AcknowledgeFeedShrink(fs.name, first.ShrinkRefusalID, first.ShrinkCandidateHash, first.ShrinkBaselineHash, first.ShrinkCandidateOldCount, first.ShrinkCandidateNewCount, "operator=alice", "provider confirmed the intended scope"); err != nil {
		t.Fatalf("acknowledging candidate A: %v", err)
	}
	if got := len(m.GetPrefixes(fs.name)); got != 40 {
		t.Fatalf("acknowledging candidate A did not install exact candidate immediately: got %d prefixes, want 40", got)
	}

	// Candidate B (4 prefixes) trips the shrink guard against the rebased 40-prefix
	// epoch. Candidate A's acknowledgement must not authorize B; a new refusal
	// sequence is exposed for review while candidate A remains enforced.
	server.set(shrinkBody11059(4), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 40 {
		t.Fatalf("candidate B used candidate A's acknowledgement: installed %d prefixes, want 40", got)
	}
	info := m.AllFeeds()[fs.name]
	if !info.ShrinkRefused || info.ShrinkAckPending ||
		info.ShrinkRefusalID != first.ShrinkRefusalID+1 ||
		info.ShrinkCandidateNewCount != 4 {
		t.Fatalf("candidate B refusal/ack state = %+v", info)
	}
	if got := strings.Count(logs.String(), "drastic shrink REFUSED"); got != 2 {
		t.Fatalf("new candidate did not get its own initial Warn: count=%d\n%s", got, logs.String())
	}
	if err := m.AcknowledgeFeedShrink(fs.name, first.ShrinkRefusalID, first.ShrinkCandidateHash, first.ShrinkBaselineHash, first.ShrinkCandidateOldCount, first.ShrinkCandidateNewCount, "operator=alice", "stale approval"); err == nil {
		t.Fatal("stale candidate ID was accepted")
	}
}

func TestShrinkAckRefusesReusedCandidateID11059(t *testing.T) {
	m, server, fs := newShrinkFeed11059(t, "restarted-feed", retainForever, nil)
	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	server.set(shrinkBody11059(5), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	first := m.AllFeeds()[fs.name]
	if !first.ShrinkRefused || first.ShrinkRefusalID != 1 {
		t.Fatalf("candidate A state = %+v", first)
	}

	// StopAll and feed recreation reset the per-feed refusal ID just like a
	// manager restart, but must not make the old content approval reusable.
	m.StopAll()
	fs = m.newFeed(fs.name, fs.url, retainForever)
	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	candidateB := strings.Replace(shrinkBody11059(5), "198.18.0.0/32", "198.19.0.0/32", 1)
	server.set(candidateB, http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	second := m.AllFeeds()[fs.name]
	if !second.ShrinkRefused || second.ShrinkRefusalID != first.ShrinkRefusalID ||
		second.ShrinkCandidateHash == first.ShrinkCandidateHash ||
		second.ShrinkCandidateOldCount != first.ShrinkCandidateOldCount ||
		second.ShrinkCandidateNewCount != first.ShrinkCandidateNewCount {
		t.Fatalf("recreated candidate B did not reuse ID with a different hash: A=%+v B=%+v", first, second)
	}

	if err := m.AcknowledgeFeedShrink(fs.name, first.ShrinkRefusalID, first.ShrinkCandidateHash, first.ShrinkBaselineHash, first.ShrinkCandidateOldCount, first.ShrinkCandidateNewCount, "operator=alice", "stale candidate A approval"); err == nil {
		t.Fatal("candidate A tuple authorized candidate B after ID reuse")
	}
	if got := m.AllFeeds()[fs.name]; !got.ShrinkRefused || got.ShrinkAckPending || got.ShrinkCandidateHash != second.ShrinkCandidateHash {
		t.Fatalf("stale tuple changed candidate B state: %+v", got)
	}

	if err := m.AcknowledgeFeedShrink(fs.name, second.ShrinkRefusalID, second.ShrinkCandidateHash, second.ShrinkBaselineHash, second.ShrinkCandidateOldCount-1, second.ShrinkCandidateNewCount, "operator=alice", "stale old count"); err == nil {
		t.Fatal("candidate tuple with a stale old count was accepted")
	}
	if err := m.AcknowledgeFeedShrink(fs.name, second.ShrinkRefusalID, second.ShrinkCandidateHash, second.ShrinkBaselineHash, second.ShrinkCandidateOldCount, second.ShrinkCandidateNewCount+1, "operator=alice", "stale new count"); err == nil {
		t.Fatal("candidate tuple with a stale new count was accepted")
	}
	if err := m.AcknowledgeFeedShrink(fs.name, second.ShrinkRefusalID, second.ShrinkCandidateHash, second.ShrinkBaselineHash, second.ShrinkCandidateOldCount, second.ShrinkCandidateNewCount, "operator=alice", "reviewed candidate B"); err != nil {
		t.Fatalf("current candidate B tuple was rejected: %v", err)
	}
	m.fetchFeed(context.Background(), fs)
	got := m.GetPrefixes(fs.name)
	foundBPrefix := false
	for _, prefix := range got {
		if prefix == "198.19.0.0/32" {
			foundBPrefix = true
			break
		}
	}
	if len(got) != 5 || !foundBPrefix {
		t.Fatalf("fresh candidate B approval did not install exact content: %v", got)
	}
}

func TestNormalInstallClearsPendingShrinkAck11059(t *testing.T) {
	m, server, fs := newShrinkFeed11059(t, "normal-feed", retainForever, nil)
	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	server.set(shrinkBody11059(5), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	refused := m.AllFeeds()[fs.name]
	if !refused.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 100 {
		t.Fatalf("fixture: 100→5 was not refused: %+v", refused)
	}

	// Normal 100→80 install clears the active refusal and its retained candidate
	// so the earlier refusal tuple can no longer be acknowledged (#19379).
	server.set(shrinkBody11059(80), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 80 {
		t.Fatalf("normal 100→80 candidate did not install: got %d prefixes", got)
	}
	info := m.AllFeeds()[fs.name]
	if info.ShrinkRefused || info.ShrinkAckPending || info.ShrinkCandidateHash != "" {
		t.Fatalf("normal install did not clear active refusal: %+v", info)
	}
	if err := m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID, refused.ShrinkCandidateHash, refused.ShrinkBaselineHash, refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount, "operator=alice", "stale post-recovery ack"); err == nil {
		t.Fatal("stale refusal tuple was accepted after normal 100→80 install cleared refusal")
	}
}

func TestShrinkAckRequiresReasonAndInstallsExactCandidate11059(t *testing.T) {
	logs := captureShrinkLogs11059(t)
	m, server, fs := newShrinkFeed11059(t, "ack-feed", retainForever, nil)
	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	server.set(shrinkBody11059(5), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	info := m.AllFeeds()[fs.name]
	if err := m.AcknowledgeFeedShrink(fs.name, info.ShrinkRefusalID, info.ShrinkCandidateHash, info.ShrinkBaselineHash, info.ShrinkCandidateOldCount, info.ShrinkCandidateNewCount, "operator=alice", "   "); err == nil {
		t.Fatal("empty acknowledgement reason was accepted")
	}
	if err := m.AcknowledgeFeedShrink(fs.name, info.ShrinkRefusalID, info.ShrinkCandidateHash, info.ShrinkBaselineHash, info.ShrinkCandidateOldCount, info.ShrinkCandidateNewCount, "", "reason"); err == nil {
		t.Fatal("missing authenticated actor was accepted")
	}
	if err := m.AcknowledgeFeedShrink(fs.name, info.ShrinkRefusalID, info.ShrinkCandidateHash, info.ShrinkBaselineHash, info.ShrinkCandidateOldCount, info.ShrinkCandidateNewCount, "operator=alice", "reason\u0085text"); err == nil {
		t.Fatal("acknowledgement reason with a Unicode control character was accepted")
	}
	const actor, reason = "source=grpc;user=alice", "provider incident INC-42 verified"
	if err := m.AcknowledgeFeedShrink(fs.name, info.ShrinkRefusalID, info.ShrinkCandidateHash, info.ShrinkBaselineHash, info.ShrinkCandidateOldCount, info.ShrinkCandidateNewCount, actor, reason); err != nil {
		t.Fatalf("acknowledging current candidate: %v", err)
	}
	// #19379: acknowledging a retained refused candidate installs it immediately
	// with full audit logging instead of waiting for the next fetch.
	if got := len(m.GetPrefixes(fs.name)); got != 5 {
		t.Fatalf("acknowledged exact candidate did not install immediately: got %d prefixes", got)
	}
	if installed := m.AllFeeds()[fs.name]; installed.ShrinkRefused || installed.ShrinkAckPending ||
		installed.Hash != info.ShrinkCandidateHash {
		t.Fatalf("successful acknowledged install retained refusal state or wrong hash: %+v", installed)
	}
	if !strings.Contains(logs.String(), "actor=\""+actor+"\"") || !strings.Contains(logs.String(), "reason=\""+reason+"\"") {
		t.Fatalf("override log omitted authenticated actor or reason:\n%s", logs.String())
	}
	// Subsequent refetch of the same candidate stays clean and idempotent.
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 5 {
		t.Fatalf("post-ack refetch altered installed prefixes: got %d", got)
	}
	if after := m.AllFeeds()[fs.name]; after.ShrinkRefused || after.ShrinkAckPending {
		t.Fatalf("post-ack refetch re-refused installed candidate: %+v", after)
	}
}

func TestShrinkRefusalRespectsConfiguredHoldInterval11059(t *testing.T) {
	var updates int
	m, server, fs := newShrinkFeed11059(t, "held-feed", time.Minute, func() error {
		updates++
		return nil
	})
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	server.set(shrinkBody11059(5), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 100 {
		t.Fatalf("first refusal changed last-good set: got %d prefixes", got)
	}

	now = now.Add(time.Minute)
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 0 {
		t.Fatalf("expired explicit hold interval retained %d prefixes, want drop-to-empty", got)
	}
	info := m.AllFeeds()[fs.name]
	if !info.HoldDropped || !info.ShrinkRefused || !strings.Contains(info.LastError, "drastic shrink refused") {
		t.Fatalf("hold expiry dropped the snapshot but not the refusal state: %+v", info)
	}
	if updates != 2 {
		t.Fatalf("hold-expiry publication count = %d, want initial install plus drop", updates)
	}
}

func TestShrinkGuardBootstrapExemption11059(t *testing.T) {
	m, server, fs := newShrinkFeed11059(t, "bootstrap-feed", retainForever, nil)
	server.set(shrinkBody11059(5), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if got := len(m.GetPrefixes(fs.name)); got != 5 {
		t.Fatalf("bootstrap candidate was not installed: got %d prefixes", got)
	}
	if info := m.AllFeeds()[fs.name]; info.ShrinkRefused || info.ShrinkRefusalCount != 0 {
		t.Fatalf("bootstrap install incorrectly tripped shrink guard: %+v", info)
	}
}

func TestShrinkGuardRuntimeConfigAndSafeLenientFallback11059(t *testing.T) {
	makeAppliedFeed := func(t *testing.T, fsCfg *config.FeedServer) (*Manager, *feedState) {
		t.Helper()
		m := New(nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		m.Apply(ctx, &config.DynamicAddressConfig{
			FeedServers: map[string]*config.FeedServer{"server": fsCfg},
		})
		m.mu.RLock()
		fs := m.feeds[fsCfg.FeedName]
		m.mu.RUnlock()
		if fs == nil {
			t.Fatal("Apply did not create configured feed")
		}
		select {
		case <-fs.done:
		case <-time.After(time.Second):
			t.Fatal("cancelled refresh loop did not exit")
		}
		return m, fs
	}
	makeConfig := func() *config.FeedServer {
		return &config.FeedServer{
			Name: "server", URL: "https://192.0.2.1/list", FeedName: "configured-feed",
			ShrinkGuardMinOldCount: 100, ShrinkGuardMinRetainPercent: 75, ShrinkGuardMinDrop: 10,
		}
	}

	m, fs := makeAppliedFeed(t, makeConfig())
	if got := fs.shrinkGuard; got != (shrinkGuardThresholds{minOldCount: 100, minRetainPercent: 75, minDrop: 10}) {
		t.Fatalf("committed runtime thresholds = %+v, want old=100 retain=75 drop=10", got)
	}
	baseline, err := parseFeed(strings.NewReader(shrinkBody11059(100)))
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := parseFeed(strings.NewReader(shrinkBody11059(70)))
	if err != nil {
		t.Fatal(err)
	}
	m.installSnapshot(fs, baseline)
	m.installSnapshot(fs, candidate)
	if got := len(m.GetPrefixes(fs.name)); got != 100 || !m.AllFeeds()[fs.name].ShrinkRefused {
		t.Fatalf("runtime 75%% threshold did not refuse 100→70: prefixes=%d info=%+v", got, m.AllFeeds()[fs.name])
	}

	bad := makeConfig()
	bad.ShrinkGuardMinOldCount = -1
	bad.ShrinkGuardMinRetainPercent = 101
	bad.ShrinkGuardMinDrop = config.MaxDynamicAddressFeedPrefixes
	mBad, fsBad := makeAppliedFeed(t, bad)
	if got := fsBad.shrinkGuard; got != defaultShrinkGuardThresholds {
		t.Fatalf("malformed lenient values did not fall back safely: got %+v want %+v", got, defaultShrinkGuardThresholds)
	}
	mBad.StopAll()
}

func TestShrinkGuardThresholdBoundaries11059(t *testing.T) {
	for _, tc := range []struct {
		old, next int
		want      bool
	}{
		{50_000, 5, true},
		{100, 49, true},
		{100, 50, false},
		{100, 80, false},
		{20, 1, false},
		{32, 15, true},
	} {
		if got := shrinkGuardTripped(tc.old, tc.next); got != tc.want {
			t.Errorf("shrinkGuardTripped(%d, %d) = %v, want %v", tc.old, tc.next, got, tc.want)
		}
	}
}

func TestApplyDropsPendingShrinkAcknowledgement11059(t *testing.T) {
	m, server, fs := newShrinkFeed11059(t, "reconfigured-feed", retainForever, nil)
	server.set(shrinkBody11059(100), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	server.set(shrinkBody11059(5), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	before := m.AllFeeds()[fs.name]
	if !before.ShrinkRefused {
		t.Fatalf("refusal was not recorded before reconfigure: %+v", before)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Apply(ctx, &config.DynamicAddressConfig{
		FeedServers: map[string]*config.FeedServer{
			"server": {
				Name: "server", URL: fs.url, FeedName: fs.name,
				UpdateInterval: 3600,
			},
		},
	})
	m.mu.RLock()
	replacement := m.feeds[fs.name]
	m.mu.RUnlock()
	if replacement == nil {
		t.Fatal("same-name feed disappeared during Apply")
	}
	select {
	case <-replacement.done:
	case <-time.After(time.Second):
		t.Fatal("cancelled replacement producer did not exit")
	}

	after := m.AllFeeds()[fs.name]
	if after.Prefixes != 100 || after.ShrinkAckPending || after.ShrinkRefused ||
		after.ShrinkRefusalCount != before.ShrinkRefusalCount {
		t.Fatalf("Apply did not preserve last-good/counter while dropping refused candidate: before=%+v after=%+v", before, after)
	}
	if err := m.AcknowledgeFeedShrink(fs.name, before.ShrinkRefusalID, before.ShrinkCandidateHash, before.ShrinkBaselineHash, before.ShrinkCandidateOldCount, before.ShrinkCandidateNewCount, "operator=alice", "stale ack"); err == nil {
		t.Fatal("pre-Apply refusal ID remained acknowledgeable after candidate reset")
	}
}

func TestShrinkAckBindsLastGoodBaseline11059(t *testing.T) {
	m, server, initialFS := newShrinkFeed11059(t, "baseline-bound-feed", retainForever, nil)
	baselineA := shrinkBody11059(100)
	baselineB := strings.ReplaceAll(baselineA, "198.18.", "198.19.")
	candidateBody := shrinkBody11059(5)
	refuse := func(t *testing.T, manager *Manager, fs *feedState, baseline string) FeedInfo {
		t.Helper()
		server.set(baseline, http.StatusOK)
		manager.fetchFeed(context.Background(), fs)
		server.set(candidateBody, http.StatusOK)
		manager.fetchFeed(context.Background(), fs)
		info := manager.AllFeeds()[fs.name]
		if !info.ShrinkRefused || info.ShrinkCandidateHash == "" ||
			info.ShrinkBaselineHash == "" || info.ShrinkCandidateOldCount != 100 ||
			info.ShrinkCandidateNewCount != 5 {
			t.Fatalf("refused candidate state = %+v", info)
		}
		return info
	}
	assertSameCandidateAcrossBaselines := func(t *testing.T, first, second FeedInfo) {
		t.Helper()
		if first.ShrinkRefusalID != second.ShrinkRefusalID ||
			first.ShrinkCandidateHash != second.ShrinkCandidateHash ||
			first.ShrinkCandidateOldCount != second.ShrinkCandidateOldCount ||
			first.ShrinkCandidateNewCount != second.ShrinkCandidateNewCount ||
			first.ShrinkBaselineHash == second.ShrinkBaselineHash {
			t.Fatalf("refusal tuples did not isolate the changed baseline: A=%+v B=%+v", first, second)
		}
	}
	assertStaleRejectedAndCurrentAccepted := func(t *testing.T, manager *Manager, fs *feedState, stale, current FeedInfo) {
		t.Helper()
		if err := manager.AcknowledgeFeedShrink(fs.name, stale.ShrinkRefusalID, stale.ShrinkCandidateHash,
			stale.ShrinkBaselineHash, stale.ShrinkCandidateOldCount, stale.ShrinkCandidateNewCount,
			"operator=alice", "stale baseline approval"); err == nil {
			t.Fatal("same candidate approval from a different last-good baseline was accepted")
		}
		afterStale := manager.AllFeeds()[fs.name]
		if !afterStale.ShrinkRefused || afterStale.ShrinkAckPending ||
			afterStale.Prefixes != 100 || afterStale.ShrinkBaselineHash != current.ShrinkBaselineHash {
			t.Fatalf("stale tuple changed current refusal: %+v", afterStale)
		}
		if err := manager.AcknowledgeFeedShrink(fs.name, current.ShrinkRefusalID, current.ShrinkCandidateHash,
			current.ShrinkBaselineHash, current.ShrinkCandidateOldCount, current.ShrinkCandidateNewCount,
			"operator=alice", "reviewed current baseline and candidate"); err != nil {
			t.Fatalf("same-baseline current tuple was rejected: %v", err)
		}
		manager.fetchFeed(context.Background(), fs)
		installed := manager.AllFeeds()[fs.name]
		if installed.Prefixes != current.ShrinkCandidateNewCount ||
			installed.Hash != current.ShrinkCandidateHash ||
			installed.ShrinkRefused || installed.ShrinkAckPending {
			t.Fatalf("current same-baseline acknowledgement did not install exact candidate: %+v", installed)
		}
	}

	// The current tuple remains a valid one-shot acknowledgement when its
	// baseline is unchanged.
	control := New(nil)
	{
		pool := x509.NewCertPool()
		pool.AddCert(shrinkCert11059)
		control.SetLabFeedTLSRoots(pool)
	}
	controlFS := control.newFeed(initialFS.name, initialFS.url, retainForever)
	controlInfo := refuse(t, control, controlFS, baselineA)
	if err := control.AcknowledgeFeedShrink(controlFS.name, controlInfo.ShrinkRefusalID,
		controlInfo.ShrinkCandidateHash, controlInfo.ShrinkBaselineHash,
		controlInfo.ShrinkCandidateOldCount, controlInfo.ShrinkCandidateNewCount,
		"operator=alice", "reviewed unchanged baseline"); err != nil {
		t.Fatalf("same-baseline positive control was rejected: %v", err)
	}
	control.fetchFeed(context.Background(), controlFS)
	if installed := control.AllFeeds()[controlFS.name]; installed.Prefixes != 5 ||
		installed.Hash != controlInfo.ShrinkCandidateHash || installed.ShrinkRefused {
		t.Fatalf("same-baseline positive control failed to install: %+v", installed)
	}

	// Remove/recreate with a different 100-prefix last-good snapshot. The
	// refusal ID, candidate bytes, and counts intentionally all repeat.
	removed := refuse(t, m, initialFS, baselineA)
	m.StopAll()
	recreatedFS := m.newFeed(initialFS.name, initialFS.url, retainForever)
	recreated := refuse(t, m, recreatedFS, baselineB)
	assertSameCandidateAcrossBaselines(t, removed, recreated)
	assertStaleRejectedAndCurrentAccepted(t, m, recreatedFS, removed, recreated)

	// A fresh manager reproduces the same ID reuse across restart while the
	// changed baseline is the only differing field in the refused tuple.
	beforeRestart := New(nil)
	{
		pool := x509.NewCertPool()
		pool.AddCert(shrinkCert11059)
		beforeRestart.SetLabFeedTLSRoots(pool)
	}
	beforeRestartFS := beforeRestart.newFeed(initialFS.name, initialFS.url, retainForever)
	restartOld := refuse(t, beforeRestart, beforeRestartFS, baselineA)
	afterRestart := New(nil)
	{
		pool := x509.NewCertPool()
		pool.AddCert(shrinkCert11059)
		afterRestart.SetLabFeedTLSRoots(pool)
	}
	afterRestartFS := afterRestart.newFeed(initialFS.name, initialFS.url, retainForever)
	restartCurrent := refuse(t, afterRestart, afterRestartFS, baselineB)
	assertSameCandidateAcrossBaselines(t, restartOld, restartCurrent)
	assertStaleRejectedAndCurrentAccepted(t, afterRestart, afterRestartFS, restartOld, restartCurrent)
}
