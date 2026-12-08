package feeds

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19378: a persistently-degraded feed carrying an unchanged constant stray
// line (CSV header, banner, etc.) previously froze permanently under the
// #16085 malformed-shrink guard: every later rotation that dropped even one
// installed prefix was refused whole, so new deny entries were never
// installed. These tests verify:
//  1. Leading UTF-8 BOM on line 1 and full-line `;` comments parse cleanly
//     without false-positive degradation (while mid-file BOM stays invalid).
//  2. Constant stray lines that remain legitimately degraded (#2993) allow
//     normal prefix rotations and new deny entries to install when the
//     invalid-line count and deterministic digest match the installed
//     baseline.
//  3. New malformed lines (count increase) and same-count substitutions
//     (changed digest) still refuse fail-closed under #16085.
//  4. #11059 count-shrink and #14395 epoch-churn guards still refuse
//     fail-closed unconditionally even with an identical constant stray line.
//  5. #19379 AcknowledgeFeedShrink (including after #12882 hold-drop) and
//     #5282 Manager.Apply carry-forward establish/preserve the invalid-line
//     baseline so subsequent rotations converge while new corruption refuses.

func withHeader19378(header []string, prefixes []string) string {
	lines := make([]string, 0, len(header)+len(prefixes))
	lines = append(lines, header...)
	lines = append(lines, prefixes...)
	return body16085(lines)
}

// TestPersistentDegradedFeedRotatesAndInstallsNewDenyEntries19378 is the
// decisive #19378 regression: a persistently-degraded feed with a constant
// CSV header (or reordered constant banners) rotates prefixes and installs
// new deny entries cleanly while staying truthfully marked Degraded (#2993),
// and feeds using `;` comments or a leading UTF-8 BOM parse cleanly.
func TestPersistentDegradedFeedRotatesAndInstallsNewDenyEntries19378(t *testing.T) {
	t.Run("csv_header_constant_stray_line", func(t *testing.T) {
		updates := 0
		m, server, fs := newShrinkFeed11059(t, "csv-header-19378", retainForever, func() error {
			updates++
			return nil
		})
		header := []string{"cidr,description"}
		initial := prefixes16085(10)
		server.set(withHeader19378(header, initial), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		seedInfo := m.AllFeeds()[fs.name]
		if len(m.GetPrefixes(fs.name)) != 10 || !seedInfo.Degraded || seedInfo.InvalidLines != 1 || seedInfo.ShrinkRefused {
			t.Fatalf("seed install unexpected: count=%d info=%+v", len(m.GetPrefixes(fs.name)), seedInfo)
		}
		if updates != 1 {
			t.Fatalf("seed publish count = %d, want 1", updates)
		}

		// Provider withdraws initial[9] and adds two new deny entries while
		// keeping the exact same constant CSV header.
		rotated := append(append([]string(nil), initial[:9]...), "198.18.199.1/32", "198.18.199.2/32")
		server.set(withHeader19378(header, rotated), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		got := m.GetPrefixes(fs.name)
		afterInfo := m.AllFeeds()[fs.name]
		if afterInfo.ShrinkRefused {
			t.Fatalf("constant CSV header froze normal rotation under #16085: %+v", afterInfo)
		}
		if len(got) != 11 || !slices.Contains(got, "198.18.199.1/32") || !slices.Contains(got, "198.18.199.2/32") || slices.Contains(got, initial[9]) {
			t.Fatalf("rotated prefixes did not install cleanly: got=%v", got)
		}
		if !afterInfo.Degraded || afterInfo.InvalidLines != 1 {
			t.Fatalf("degraded telemetry (#2993) lost after rotation: %+v", afterInfo)
		}
		if updates != 2 {
			t.Fatalf("rotation publish count = %d, want 2", updates)
		}

		// Binding overlay enforces the new deny entries.
		daCfg := &config.DynamicAddressConfig{
			AddressBindings: map[string]*config.AddressBinding{
				"deny-bind": {Name: "deny-bind", FeedNames: []string{fs.name}},
			},
		}
		overlay := m.SnapshotForBindings(daCfg)["deny-bind"]
		if !slices.Contains(overlay, "198.18.199.1/32") || !slices.Contains(overlay, "198.18.199.2/32") {
			t.Fatalf("new deny entries missing from enforced binding overlay: %v", overlay)
		}
	})

	t.Run("reordered_constant_banners_multiset_digest", func(t *testing.T) {
		m, server, fs := newShrinkFeed11059(t, "banner-reorder-19378", retainForever, nil)
		initial := prefixes16085(10)
		server.set(withHeader19378([]string{"BANNER-TOP", "FOOTER-LINE"}, initial), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		rotated := append(append([]string(nil), initial[1:]...), "198.18.199.9/32")
		server.set(withHeader19378([]string{"FOOTER-LINE", "BANNER-TOP"}, rotated), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		info := m.AllFeeds()[fs.name]
		got := m.GetPrefixes(fs.name)
		if info.ShrinkRefused || !info.Degraded || info.InvalidLines != 2 || !slices.Contains(got, "198.18.199.9/32") {
			t.Fatalf("reordered identical banners did not install cleanly: got=%v info=%+v", got, info)
		}
	})

	t.Run("semicolon_comment_and_utf8_bom_not_degraded", func(t *testing.T) {
		// Leading UTF-8 BOM directly before first CIDR + `;` Spamhaus-style comments.
		initial := prefixes16085(10)
		body1 := "\xef\xbb\xbf" + initial[0] + "\n" +
			"; Spamhaus DROP header comment\n" +
			"  ; indented semicolon comment\n" +
			body16085(initial[1:])
		m, server, fs := newShrinkFeed11059(t, "bom-semi-19378", retainForever, nil)
		server.set(body1, http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		info1 := m.AllFeeds()[fs.name]
		got1 := m.GetPrefixes(fs.name)
		if info1.Degraded || info1.InvalidLines != 0 || len(got1) != 10 || !slices.Contains(got1, initial[0]) {
			t.Fatalf("BOM + semicolon feed falsely degraded or dropped first prefix: count=%d info=%+v", len(got1), info1)
		}

		// Leading UTF-8 BOM before a `;` comment on line 1 + prefix rotation.
		rotated := append(append([]string(nil), initial[:9]...), "198.18.199.50/32")
		body2 := "\xef\xbb\xbf; Spamhaus DROP updated\n" + body16085(rotated)
		server.set(body2, http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		info2 := m.AllFeeds()[fs.name]
		got2 := m.GetPrefixes(fs.name)
		if info2.Degraded || info2.InvalidLines != 0 || info2.ShrinkRefused || !slices.Contains(got2, "198.18.199.50/32") {
			t.Fatalf("BOM + semicolon rotation failed: got=%v info=%+v", got2, info2)
		}

		// Negative control: UTF-8 BOM on line 2 (mid-file binary corruption)
		// must NOT be stripped silently.
		midBOM, err := parseFeed(strings.NewReader("192.0.2.0/24\n\xef\xbb\xbf198.51.100.0/24\n"))
		if err != nil {
			t.Fatalf("parseFeed(mid-file BOM): %v", err)
		}
		if midBOM.invalidLines != 1 || len(midBOM.prefixes) != 1 {
			t.Fatalf("mid-file BOM was silently stripped: prefixes=%v invalidLines=%d", midBOM.prefixes, midBOM.invalidLines)
		}
	})
}

// TestPersistentDegradedFeedNewCorruptionStillRefused19378 verifies that a
// persistently-degraded feed (invalidLines=1) encountering a NEW malformed
// line (invalidLines=2) that drops an installed prefix is STILL refused
// fail-closed by #16085.
func TestPersistentDegradedFeedNewCorruptionStillRefused19378(t *testing.T) {
	updates := 0
	m, server, fs := newShrinkFeed11059(t, "new-corrupt-19378", retainForever, func() error {
		updates++
		return nil
	})
	header := []string{"cidr,description"}
	initial := prefixes16085(10)
	server.set(withHeader19378(header, initial), http.StatusOK)
	m.fetchFeed(context.Background(), fs)
	if updates != 1 || len(m.GetPrefixes(fs.name)) != 10 {
		t.Fatalf("seed failed: updates=%d count=%d", updates, len(m.GetPrefixes(fs.name)))
	}

	// Keep the constant header AND corrupt initial[4] -> invalidLines increases 1 -> 2.
	corrupted := append([]string(nil), initial...)
	corrupted[4] = "203.0.113.999/24"
	server.set(withHeader19378(header, corrupted), http.StatusOK)
	m.fetchFeed(context.Background(), fs)

	info := m.AllFeeds()[fs.name]
	if !info.ShrinkRefused || info.ShrinkCandidateOldCount != 10 || info.ShrinkCandidateNewCount != 9 {
		t.Fatalf("new malformed line (1->2) was not refused fail-closed: %+v", info)
	}
	if !strings.Contains(info.ShrinkCandidateReason, "malformed lines dropped previously-enforced prefixes") {
		t.Fatalf("refusal reason unexpected: %q", info.ShrinkCandidateReason)
	}
	if len(m.GetPrefixes(fs.name)) != 10 || updates != 1 {
		t.Fatalf("refused candidate replaced snapshot or published: count=%d updates=%d", len(m.GetPrefixes(fs.name)), updates)
	}
	// Installed degraded metadata must remain the installed baseline (1), not 2.
	if !info.Degraded || info.InvalidLines != 1 {
		t.Fatalf("refused candidate overwrote installed invalid count: %+v", info)
	}
}

// TestPersistentDegradedFeedSameCountSubstitutionRefused19378 pins the
// substitution attack boundary: if the constant stray header disappears and a
// real prefix turns malformed (keeping invalidLines == 1, same count,
// DIFFERENT invalid-line digest!), #16085 MUST still refuse fail-closed.
func TestPersistentDegradedFeedSameCountSubstitutionRefused19378(t *testing.T) {
	t.Run("single_stray_line_substituted", func(t *testing.T) {
		updates := 0
		m, server, fs := newShrinkFeed11059(t, "subst-1-19378", retainForever, func() error {
			updates++
			return nil
		})
		initial := prefixes16085(10)
		server.set(withHeader19378([]string{"cidr,description"}, initial), http.StatusOK)
		m.fetchFeed(context.Background(), fs)
		if updates != 1 || len(m.GetPrefixes(fs.name)) != 10 {
			t.Fatalf("seed failed: updates=%d count=%d", updates, len(m.GetPrefixes(fs.name)))
		}

		// Header vanishes, initial[4] becomes malformed -> invalidLines stays 1,
		// digest changes, installed prefix initial[4] is dropped.
		substituted := append([]string(nil), initial...)
		substituted[4] = "203.0.113.999/24"
		server.set(body16085(substituted), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		info := m.AllFeeds()[fs.name]
		if !info.ShrinkRefused || info.ShrinkCandidateOldCount != 10 || info.ShrinkCandidateNewCount != 9 {
			t.Fatalf("same-count substitution (header -> corrupted prefix) was NOT refused: %+v", info)
		}
		if len(m.GetPrefixes(fs.name)) != 10 || updates != 1 {
			t.Fatalf("substituted candidate altered installed set or published: count=%d updates=%d", len(m.GetPrefixes(fs.name)), updates)
		}
	})

	t.Run("two_stray_lines_partial_substitution", func(t *testing.T) {
		m, server, fs := newShrinkFeed11059(t, "subst-2-19378", retainForever, nil)
		initial := prefixes16085(10)
		server.set(withHeader19378([]string{"cidr,description", "END-OF-FEED"}, initial), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		// Keep header, drop footer, corrupt initial[2] -> invalidLines stays 2, digest changes.
		substituted := append([]string(nil), initial...)
		substituted[2] = "not-a-valid-cidr"
		server.set(withHeader19378([]string{"cidr,description"}, substituted), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		info := m.AllFeeds()[fs.name]
		if !info.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 10 {
			t.Fatalf("2-line partial substitution was NOT refused: count=%d info=%+v", len(m.GetPrefixes(fs.name)), info)
		}
	})
}

// TestPersistentDegradedFeedCatastrophicShrinkAndChurnStillRefused19378
// verifies that exempting an unchanged constant stray line from #16085 NEVER
// weakens the #11059 count-shrink or #14395 epoch-churn guards.
func TestPersistentDegradedFeedCatastrophicShrinkAndChurnStillRefused19378(t *testing.T) {
	header := []string{"cidr,description"}

	t.Run("count_shrink_11059", func(t *testing.T) {
		m, server, fs := newShrinkFeed11059(t, "shrink-11059-19378", retainForever, nil)
		seed := epochPrefixes14395(18, 0, 100)
		server.set(withHeader19378(header, seed), http.StatusOK)
		m.fetchFeed(context.Background(), fs)
		if got := len(m.GetPrefixes(fs.name)); got != 100 {
			t.Fatalf("seed count = %d, want 100", got)
		}

		// Catastrophic 100 -> 10 shrink with the exact same constant header.
		server.set(withHeader19378(header, seed[:10]), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		info := m.AllFeeds()[fs.name]
		if !info.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 100 ||
			info.ShrinkCandidateOldCount != 100 || info.ShrinkCandidateNewCount != 10 ||
			!strings.Contains(info.ShrinkCandidateReason, "cumulative high-water shrink") {
			t.Fatalf("100->10 shrink with constant header was not refused by #11059: count=%d info=%+v", len(m.GetPrefixes(fs.name)), info)
		}
	})

	t.Run("epoch_churn_14395", func(t *testing.T) {
		m, server, fs := newShrinkFeed11059(t, "churn-14395-19378", retainForever, nil)
		seed := epochPrefixes14395(18, 0, 100)
		server.set(withHeader19378(header, seed), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		// Equal-count wholly disjoint swap with the exact same constant header.
		disjoint := epochPrefixes14395(22, 0, 100)
		server.set(withHeader19378(header, disjoint), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		info := m.AllFeeds()[fs.name]
		if !info.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 100 ||
			!strings.Contains(info.ShrinkCandidateReason, "epoch retained content overlap below floor") {
			t.Fatalf("disjoint 100->100 swap with constant header was not refused by #14395: count=%d info=%+v", len(m.GetPrefixes(fs.name)), info)
		}
	})
}

// TestAcknowledgeNewlyDegradedCandidateEstablishesBaseline19378 verifies that
// acknowledging a newly-degraded candidate via #19379 AcknowledgeFeedShrink
// (both live and after #12882 hold-drop) establishes its invalidLines and
// invalidDigest as the installed baseline so subsequent rotations carrying
// that same stray line converge instead of re-freezing, while any new or
// substituted malformed line is still refused fail-closed.
func TestAcknowledgeNewlyDegradedCandidateEstablishesBaseline19378(t *testing.T) {
	t.Run("live_ack_establishes_baseline", func(t *testing.T) {
		m, server, fs := newShrinkFeed11059(t, "ack-degraded-19378", retainForever, nil)
		clean := prefixes16085(10)
		server.set(body16085(clean), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		// Provider introduces a permanent CSV header AND rotates clean[9] -> new1.
		header := []string{"cidr,reason"}
		cand1 := append(append([]string(nil), clean[:9]...), "198.18.210.1/32")
		server.set(withHeader19378(header, cand1), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		refused := m.AllFeeds()[fs.name]
		if !refused.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 10 {
			t.Fatalf("newly-degraded rotation was not refused initially: count=%d info=%+v", len(m.GetPrefixes(fs.name)), refused)
		}

		if err := m.AcknowledgeFeedShrink(fs.name, refused.ShrinkRefusalID,
			refused.ShrinkCandidateHash, refused.ShrinkBaselineHash,
			refused.ShrinkCandidateOldCount, refused.ShrinkCandidateNewCount,
			"operator=alice", "provider added permanent CSV header"); err != nil {
			t.Fatalf("AcknowledgeFeedShrink: %v", err)
		}
		afterAck := m.AllFeeds()[fs.name]
		if afterAck.ShrinkRefused || !afterAck.Degraded || afterAck.InvalidLines != 1 ||
			!slices.Contains(m.GetPrefixes(fs.name), "198.18.210.1/32") {
			t.Fatalf("ack did not install degraded candidate cleanly: prefixes=%v info=%+v", m.GetPrefixes(fs.name), afterAck)
		}

		// Subsequent rotation with the exact same header must converge cleanly.
		cand2 := append(append([]string(nil), clean[:8]...), "198.18.210.1/32", "198.18.210.2/32")
		server.set(withHeader19378(header, cand2), http.StatusOK)
		m.fetchFeed(context.Background(), fs)
		afterRot := m.AllFeeds()[fs.name]
		got := m.GetPrefixes(fs.name)
		if afterRot.ShrinkRefused || !afterRot.Degraded || afterRot.InvalidLines != 1 ||
			!slices.Contains(got, "198.18.210.2/32") || slices.Contains(got, clean[8]) {
			t.Fatalf("post-ack rotation with same header re-froze: got=%v info=%+v", got, afterRot)
		}

		// Negative control: same-count substitution after ack must still refuse.
		badSub := append([]string(nil), cand2...)
		badSub[0] = "corrupted-after-ack"
		server.set(body16085(badSub), http.StatusOK)
		m.fetchFeed(context.Background(), fs)
		if afterBad := m.AllFeeds()[fs.name]; !afterBad.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 10 {
			t.Fatalf("post-ack substitution was not refused: count=%d info=%+v", len(m.GetPrefixes(fs.name)), afterBad)
		}
	})

	t.Run("post_hold_drop_ack_establishes_baseline", func(t *testing.T) {
		m, server, fs := newShrinkFeed11059(t, "hold-ack-degraded-19378", time.Minute, nil)
		now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
		m.now = func() time.Time { return now }

		clean := prefixes16085(10)
		server.set(body16085(clean), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		header := []string{"cidr,reason"}
		cand1 := append(append([]string(nil), clean[:9]...), "198.18.211.1/32")
		server.set(withHeader19378(header, cand1), http.StatusOK)
		m.fetchFeed(context.Background(), fs)

		// Hold expires: snapshot drops to empty, refusal & retained body survive (#12882).
		now = now.Add(2 * time.Minute)
		m.expireStaleHold(fs)
		dropped := m.AllFeeds()[fs.name]
		if !dropped.HoldDropped || !dropped.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 0 {
			t.Fatalf("fixture: post-drop state wrong: count=%d info=%+v", len(m.GetPrefixes(fs.name)), dropped)
		}

		if err := m.AcknowledgeFeedShrink(fs.name, dropped.ShrinkRefusalID,
			dropped.ShrinkCandidateHash, dropped.ShrinkBaselineHash,
			dropped.ShrinkCandidateOldCount, dropped.ShrinkCandidateNewCount,
			"operator=alice", "confirmed degraded candidate post-drop"); err != nil {
			t.Fatalf("post-drop AcknowledgeFeedShrink: %v", err)
		}

		// Subsequent rotation with same header converges cleanly.
		cand2 := append(append([]string(nil), clean[:8]...), "198.18.211.1/32", "198.18.211.2/32")
		server.set(withHeader19378(header, cand2), http.StatusOK)
		m.fetchFeed(context.Background(), fs)
		if after := m.AllFeeds()[fs.name]; after.ShrinkRefused || !slices.Contains(m.GetPrefixes(fs.name), "198.18.211.2/32") {
			t.Fatalf("post-drop ack rotation re-froze: prefixes=%v info=%+v", m.GetPrefixes(fs.name), after)
		}
	})
}

// TestPersistentDegradedBaselineCarriedAcrossApply19378 verifies that
// Manager.Apply (#5282 carryForwardSnapshot) preserves invalidDigest alongside
// invalidLines so a same-name reconfigure does not re-freeze a persistently-
// degraded feed on its next rotation while still refusing substitutions.
func TestPersistentDegradedBaselineCarriedAcrossApply19378(t *testing.T) {
	m, server, fs := newShrinkFeed11059(t, "carry-degraded-19378", retainForever, nil)
	header := []string{"cidr,description"}
	initial := prefixes16085(10)
	server.set(withHeader19378(header, initial), http.StatusOK)
	m.fetchFeed(context.Background(), fs)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Apply(ctx, &config.DynamicAddressConfig{
		FeedServers: map[string]*config.FeedServer{
			"server": {
				Name:           "server",
				URL:            fs.url,
				FeedName:       fs.name,
				UpdateInterval: 1800,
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

	// Normal rotation with the exact same header succeeds after Apply.
	rotated := append(append([]string(nil), initial[:9]...), "198.18.220.1/32")
	server.set(withHeader19378(header, rotated), http.StatusOK)
	m.fetchFeed(context.Background(), replacement)
	if info := m.AllFeeds()[fs.name]; info.ShrinkRefused || !slices.Contains(m.GetPrefixes(fs.name), "198.18.220.1/32") {
		t.Fatalf("Apply dropped invalidDigest baseline and froze rotation: prefixes=%v info=%+v", m.GetPrefixes(fs.name), info)
	}

	// Substitution after Apply still refuses fail-closed.
	badSub := append([]string(nil), rotated...)
	badSub[0] = "corrupted-post-apply"
	server.set(body16085(badSub), http.StatusOK)
	m.fetchFeed(context.Background(), replacement)
	if info := m.AllFeeds()[fs.name]; !info.ShrinkRefused {
		t.Fatalf("post-Apply substitution was not refused: %+v", info)
	}
}

// TestInvalidLineHasherFallbackAndZeroBaselineFailClosed19378 pins the
// invalid-line streaming fallback above 4096 stray lines (> maxSortedInvalidHashes)
// and verifies that an installed degraded baseline with an unset (zero) digest
// still fails closed when a candidate drops an installed prefix.
func TestInvalidLineHasherFallbackAndZeroBaselineFailClosed19378(t *testing.T) {
	const largeInvalidCount = 4105 // > maxSortedInvalidHashes (4096)
	buildLargeInvalid := func(prefixes []string, mutateIdx int) string {
		var b strings.Builder
		for _, p := range prefixes {
			b.WriteString(p)
			b.WriteByte('\n')
		}
		for i := range largeInvalidCount {
			if i == mutateIdx {
				fmt.Fprintf(&b, "mutated-stray-%d\n", i)
			} else {
				fmt.Fprintf(&b, "stray-line-%d\n", i)
			}
		}
		return b.String()
	}

	m, _, fs := newShrinkFeed11059(t, "large-invalid-19378", retainForever, nil)
	initial := prefixes16085(10)
	resA, err := parseFeed(strings.NewReader(buildLargeInvalid(initial, -1)))
	if err != nil {
		t.Fatalf("parseFeed(large A): %v", err)
	}
	if resA.invalidLines != largeInvalidCount {
		t.Fatalf("invalidLines = %d, want %d", resA.invalidLines, largeInvalidCount)
	}
	m.installSnapshot(fs, resA)

	// Identical >4096 stray lines + rotated prefix must install cleanly via streaming digest.
	rotated := append(append([]string(nil), initial[:9]...), "198.18.230.1/32")
	resRot, err := parseFeed(strings.NewReader(buildLargeInvalid(rotated, -1)))
	if err != nil {
		t.Fatalf("parseFeed(large rotated): %v", err)
	}
	m.installSnapshot(fs, resRot)
	if info := m.AllFeeds()[fs.name]; info.ShrinkRefused || !slices.Contains(m.GetPrefixes(fs.name), "198.18.230.1/32") {
		t.Fatalf("large identical stray-line rotation was refused: info=%+v", info)
	}

	// Single-line mutation in the streaming tail + dropped prefix must refuse fail-closed.
	dropped := append([]string(nil), rotated[:9]...)
	resMut, err := parseFeed(strings.NewReader(buildLargeInvalid(dropped, largeInvalidCount-2)))
	if err != nil {
		t.Fatalf("parseFeed(large mutated): %v", err)
	}
	m.installSnapshot(fs, resMut)
	if info := m.AllFeeds()[fs.name]; !info.ShrinkRefused || len(m.GetPrefixes(fs.name)) != 10 {
		t.Fatalf("single-line mutation in streaming fallback was not refused: count=%d info=%+v", len(m.GetPrefixes(fs.name)), info)
	}

	// Zero/unset baseline digest must always fail closed even if invalidLines matches.
	mZero, _, fsZero := newShrinkFeed11059(t, "zero-digest-19378", retainForever, nil)
	seedPrefixes := canonicalize(prefixes16085(5))
	mZero.installSnapshot(fsZero, fetchResult{
		prefixes:     seedPrefixes,
		hash:         hashPrefixes(seedPrefixes),
		invalidLines: 1,
	})
	subsetPrefixes := append([]string(nil), seedPrefixes[:4]...)
	mZero.installSnapshot(fsZero, fetchResult{
		prefixes:     subsetPrefixes,
		hash:         hashPrefixes(subsetPrefixes),
		invalidLines: 1,
	})
	if info := mZero.AllFeeds()[fsZero.name]; !info.ShrinkRefused || len(mZero.GetPrefixes(fsZero.name)) != 5 {
		t.Fatalf("zero/unset baseline digest failed to refuse dropped prefix: count=%d info=%+v", len(mZero.GetPrefixes(fsZero.name)), info)
	}
}
