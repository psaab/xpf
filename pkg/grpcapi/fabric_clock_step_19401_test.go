package grpcapi

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestFabricConnGateRefusalLogSurvivesBackwardClockStep19401(t *testing.T) {
	t.Run("allowRefusalLog_boundaries_and_reanchor", func(t *testing.T) {
		g := newFabricConnGate(8, 2, nil)
		t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

		if !g.allowRefusalLog(t0) {
			t.Fatal("first fabric refusal log must be admitted")
		}
		if g.allowRefusalLog(t0.Add(500 * time.Millisecond)) {
			t.Fatal("control: fabric refusal log within 1s must be suppressed")
		}

		// Backward wall-clock step must admit and re-anchor.
		tBack := t0.Add(-time.Hour)
		if !g.allowRefusalLog(tBack) {
			t.Fatal("#19401: backward wall-clock step must not silence fabric refusal logs")
		}
		if g.allowRefusalLog(tBack.Add(500 * time.Millisecond)) {
			t.Fatal("control: fabric refusal log within 1s of re-anchor must be suppressed")
		}
		if !g.allowRefusalLog(tBack.Add(time.Second)) {
			t.Fatal("control: fabric refusal log after 1s post-reanchor must be admitted")
		}

		// Real monotonic time.Now() preserves monotonic ordering across offsets.
		g.lastRefusalLog.Store(nil)
		mono := time.Now()
		if !g.allowRefusalLog(mono) {
			t.Fatal("first monotonic fabric refusal log must be admitted")
		}
		if g.allowRefusalLog(mono.Add(500 * time.Millisecond)) {
			t.Fatal("monotonic follow-up within 1s must be suppressed")
		}
		if !g.allowRefusalLog(mono.Add(time.Second)) {
			t.Fatal("monotonic call at 1s expiry must be admitted")
		}
	})

	t.Run("noteRefusal_reanchors_after_backward_step", func(t *testing.T) {
		g := newFabricConnGate(8, 2, nil)
		futureWall := time.Now().Round(0).Add(time.Hour)
		g.lastRefusalLog.Store(&futureWall)

		g.noteRefusal(&net.TCPAddr{IP: net.ParseIP("10.99.9.9"), Port: 40000})
		if got := g.refusalsCount(); got != 1 {
			t.Fatalf("refusals = %d, want 1", got)
		}
		after := g.lastRefusalLog.Load()
		if after == nil || after == &futureWall {
			t.Fatal("#19401: fabric noteRefusal stayed pinned at pre-step timestamp after backward wall-clock step")
		}
	})
}

func TestFabricAuthSkewThrottleSurvivesBackwardClockStep19401(t *testing.T) {
	key := skewTestKey()
	keys := [][]byte{key}
	t0 := time.Unix(1785600000, 0)
	s := &Server{}
	s.fabricAuthKeyFn = func() []byte { return key }

	first := s.noteFabricAuthSkew(keys, tokenAtOffset(t, key, t0, 150*time.Second, ""), t0, "")
	if !strings.Contains(first, "the PSK is correct") {
		t.Fatalf("setup: first scan clause = %q, want clock-skew clause", first)
	}
	stamped0 := s.fabricSkew.lastScanAt.Load()
	if stamped0 == nil {
		t.Fatal("setup: lastScanAt was not recorded")
	}

	// Within the 5s interval: throttled (reuses cached clause, does not re-scan).
	if got := s.noteFabricAuthSkew(keys, strings.Repeat("cd", 32), t0.Add(time.Second), ""); got != first {
		t.Fatalf("control: within-interval call re-scanned (got %q, want cached %q)", got, first)
	}
	if s.fabricSkew.lastScanAt.Load() != stamped0 {
		t.Fatal("control: lastScanAt moved on a throttled call")
	}

	// Backward wall-clock step (-1h): must NOT stay pinned in the throttle;
	// an unexplained token must actually scan (returning "") and re-anchor
	// lastScanAt to the stepped-back time.
	tBack := t0.Add(-time.Hour)
	if got := s.noteFabricAuthSkew(keys, strings.Repeat("cd", 32), tBack, ""); got != "" {
		t.Fatalf("#19401: backward wall-clock step pinned skew-scan throttle (got cached %q, want fresh scan result \"\")", got)
	}
	stampedBack := s.fabricSkew.lastScanAt.Load()
	if stampedBack == nil || stampedBack == stamped0 || !stampedBack.Equal(tBack) {
		t.Fatalf("#19401: lastScanAt = %v, want re-anchored at %v", stampedBack, tBack)
	}

	// Subsequent forward call inside 5s of re-anchored timestamp must throttle again.
	if got := s.noteFabricAuthSkew(keys, strings.Repeat("cd", 32), tBack.Add(time.Second), ""); got != first {
		t.Fatalf("control: call within 5s of re-anchored scan was not throttled (got %q, want cached %q)", got, first)
	}
	if s.fabricSkew.lastScanAt.Load() != stampedBack {
		t.Fatal("control: lastScanAt moved on throttled call after re-anchor")
	}

	// Exact 5s forward boundary after re-anchor must expire the throttle and re-scan.
	tExpire := tBack.Add(fabricAuthSkewScanInterval)
	if got := s.noteFabricAuthSkew(keys, strings.Repeat("cd", 32), tExpire, ""); got != "" {
		t.Fatalf("control: call at exact 5s boundary stayed throttled (got %q, want fresh scan \"\")", got)
	}
	stampedExpire := s.fabricSkew.lastScanAt.Load()
	if stampedExpire == nil || stampedExpire == stampedBack || !stampedExpire.Equal(tExpire) {
		t.Fatalf("control: lastScanAt at expiry = %v, want %v", stampedExpire, tExpire)
	}

	// Real monotonic time.Now() preserves monotonic ordering across deterministic offsets.
	s.fabricSkew.lastScanAt.Store(nil)
	mono := time.Now()
	if got := s.noteFabricAuthSkew(keys, strings.Repeat("cd", 32), mono, ""); got != "" {
		t.Fatalf("monotonic initial scan returned %q, want \"\"", got)
	}
	stampedMono := s.fabricSkew.lastScanAt.Load()
	if got := s.noteFabricAuthSkew(keys, strings.Repeat("cd", 32), mono.Add(fabricAuthSkewScanInterval/2), ""); got != first {
		t.Fatalf("monotonic within-interval call was not throttled (got %q, want cached %q)", got, first)
	}
	if s.fabricSkew.lastScanAt.Load() != stampedMono {
		t.Fatal("monotonic lastScanAt moved on throttled call")
	}
	if got := s.noteFabricAuthSkew(keys, strings.Repeat("cd", 32), mono.Add(fabricAuthSkewScanInterval), ""); got != "" {
		t.Fatalf("monotonic expiry call stayed throttled (got %q, want \"\")", got)
	}
	if s.fabricSkew.lastScanAt.Load() == stampedMono {
		t.Fatal("monotonic lastScanAt did not advance on expiry")
	}
}
