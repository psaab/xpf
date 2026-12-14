package userspace

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/geoip"
)

// TestGeoIPUpdateRetryBackoffAndAckConvergence_19715 pins #19715:
//   1. A failed update_geoip RPC leaves geoIPSyncPending=true and does NOT
//      advance geoIPAckedGen.
//   2. Steady-state syncSnapshotLocked replays m.lastGeoIP with bounded
//      exponential backoff (2s -> 4s -> ... -> 30s cap), preventing a #3970
//      control-socket storm on rapid status ticks.
//   3. A subsequent successful retry advances geoIPAckedGen and clears pending.
//   4. Full-snapshot replay ack and helper-restart reset keep acked generation
//      accurate across compiles and restarts.
func TestGeoIPUpdateRetryBackoffAndAckConvergence_19715(t *testing.T) {
	now := time.Unix(1_730_000_000, 0)
	var failCalls int
	var reqCount int
	var lastSentGen uint64

	m := &Manager{
		proc:              &exec.Cmd{Process: &os.Process{Pid: 4242}},
		publishedSnapshot: 1,
		lastSnapshot:      &ConfigSnapshot{Generation: 1},
		geoIPNowFn:        func() time.Time { return now },
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			if req.Type != "update_geoip" {
				return nil
			}
			reqCount++
			if req.GeoIP != nil {
				lastSentGen = req.GeoIP.Generation
			}
			if failCalls > 0 {
				failCalls--
				return errors.New("transient helper socket error")
			}
			return nil
		},
	}

	// 1. Initial UpdateGeoIP fails -> desired=7, acked=0, pending=true.
	failCalls = 2
	snap := &geoip.TableSnapshot{
		Generation: 7,
		CountryV4:  []geoip.CountryPrefixEntry{{Prefix: "1.1.1.0/24", Country: "US"}},
	}
	if err := m.UpdateGeoIP(snap); err == nil {
		t.Fatal("expected initial UpdateGeoIP to fail")
	}
	if reqCount != 1 {
		t.Fatalf("initial reqCount = %d, want 1", reqCount)
	}
	des, ack, pend := m.GeoIPSyncGenerations()
	if des != 7 || ack != 0 || !pend {
		t.Fatalf("after failed push: desired=%d acked=%d pending=%v, want 7/0/true", des, ack, pend)
	}

	// 2. Rapid status ticks BEFORE 2s backoff must NOT hammer the control socket.
	now = now.Add(500 * time.Millisecond)
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if reqCount != 1 {
		t.Fatalf("backoff violated before 2s: reqCount = %d, want 1", reqCount)
	}

	// 3. Advance past 2s -> retry runs and fails (attempt 2 -> next backoff 4s).
	now = now.Add(2 * time.Second)
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if reqCount != 2 {
		t.Fatalf("expected 1 retry after 2s backoff, got reqCount=%d", reqCount)
	}
	des, ack, pend = m.GeoIPSyncGenerations()
	if des != 7 || ack != 0 || !pend {
		t.Fatalf("after 2nd failed push: desired=%d acked=%d pending=%v, want 7/0/true", des, ack, pend)
	}

	// 4. Advance only 3s (still inside 4s exponential backoff) -> no retry yet.
	now = now.Add(3 * time.Second)
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if reqCount != 2 {
		t.Fatalf("exponential 4s backoff violated at +3s: reqCount=%d, want 2", reqCount)
	}

	// 5. Advance +2s (total +5s >= 4s) -> retry succeeds -> converges!
	now = now.Add(2 * time.Second)
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if reqCount != 3 || lastSentGen != 7 {
		t.Fatalf("expected successful retry at gen 7, got reqCount=%d lastSentGen=%d", reqCount, lastSentGen)
	}
	des, ack, pend = m.GeoIPSyncGenerations()
	if des != 7 || ack != 7 || pend {
		t.Fatalf("after convergence: desired=%d acked=%d pending=%v, want 7/7/false", des, ack, pend)
	}

	// 6. Helper restart resets ackedGen to 0 and re-arms pending; full-snapshot
	// replay ack advances ackedGen back to 7 and clears pending.
	m.mu.Lock()
	m.resetGeoIPHelperAckLocked()
	m.mu.Unlock()
	des, ack, pend = m.GeoIPSyncGenerations()
	if des != 7 || ack != 0 || !pend {
		t.Fatalf("after helper restart reset: desired=%d acked=%d pending=%v, want 7/0/true", des, ack, pend)
	}
	m.mu.Lock()
	m.noteSnapshotGeoIPAckedLocked(m.lastGeoIP)
	m.mu.Unlock()
	des, ack, pend = m.GeoIPSyncGenerations()
	if des != 7 || ack != 7 || pend {
		t.Fatalf("after full-snapshot replay ack: desired=%d acked=%d pending=%v, want 7/7/false", des, ack, pend)
	}

	// 7. Verify backoff cap stays bounded at geoIPRetryMaxBackoff (30s).
	if got := geoIPRetryDelay(20); got != geoIPRetryMaxBackoff {
		t.Fatalf("geoIPRetryDelay(20) = %v, want %v", got, geoIPRetryMaxBackoff)
	}
}
