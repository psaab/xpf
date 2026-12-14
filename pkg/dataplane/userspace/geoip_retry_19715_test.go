package userspace

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/geoip"
)

// TestGeoIPUpdateRetryBackoffAndAckConvergence_19715 pins #19715:
//  1. A failed update_geoip RPC leaves geoIPSyncPending=true and does NOT
//     advance geoIPAckedGen.
//  2. Steady-state syncSnapshotLocked replays m.lastGeoIP with bounded
//     exponential backoff (2s -> 4s -> ... -> 30s cap), preventing a #3970
//     control-socket storm on rapid status ticks.
//  3. A subsequent successful retry advances geoIPAckedGen and clears pending.
//  4. Full-snapshot replay ack and helper-restart reset keep acked generation
//     accurate across compiles and restarts.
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

// TestGeoIPStaleCompileRefreshAckRearmAndMonotonicGuard_19715 pins the #19715
// review findings:
//  1. applyCompiledSnapshot refreshes snap.GeoIP from m.lastGeoIP under m.mu so
//     a concurrent UpdateGeoIP(Gen 2) is never overwritten by a stale Compile
//     that sampled Gen 1 before dropping m.mu.
//  2. markGeoIPAckedLocked(1) when geoIPDesiredGen==2 re-arms immediate replay
//     instead of leaving geoIPSyncPending=false permanently.
//  3. UpdateGeoIP rejects out-of-order stale generations (< geoIPDesiredGen).
//  4. UpdateGeoIP while helper is not running returns geoip.ErrSyncDeferred and
//     does not advance geoIPAckedGen.
func TestGeoIPStaleCompileRefreshAckRearmAndMonotonicGuard_19715(t *testing.T) {
	// Part 1 & 2: applyCompiledSnapshot refreshes stale snap.GeoIP + markGeoIPAckedLocked re-arms.
	m := New()
	gen1 := &GeoIPTableSnapshot{Generation: 1, CountryV4: []GeoIPCountryEntrySnapshot{{Prefix: "1.1.1.0/24", Country: "US"}}}
	gen2 := &GeoIPTableSnapshot{Generation: 2, CountryV4: []GeoIPCountryEntrySnapshot{{Prefix: "8.8.8.0/24", Country: "US"}}}
	m.mu.Lock()
	m.lastGeoIP = gen2
	m.geoIPDesiredGen = 2
	m.geoIPAckedGen = 2
	m.geoIPSyncPending = false
	m.mu.Unlock()

	staleSnap := &ConfigSnapshot{Generation: 10, GeoIP: gen1}
	cfg := &config.Config{}
	_, _ = m.applyCompiledSnapshot(cfg, &dataplane.CompileResult{}, staleSnap, deriveUserspaceConfig(cfg), deriveUserspaceCapabilities(cfg))
	if staleSnap.GeoIP == nil || staleSnap.GeoIP.Generation != 2 {
		t.Fatalf("applyCompiledSnapshot kept stale GeoIP %+v, want Gen 2", staleSnap.GeoIP)
	}

	// If a stale ack (Gen 1) somehow lands while desired is Gen 2, pending MUST re-arm.
	m.mu.Lock()
	m.geoIPSyncPending = false
	m.geoIPRetryAttempts = 5
	m.geoIPNextRetryAt = time.Now().Add(time.Minute)
	m.markGeoIPAckedLocked(1)
	des, ack, pend := m.geoIPDesiredGen, m.geoIPAckedGen, m.geoIPSyncPending
	attempts := m.geoIPRetryAttempts
	nextAt := m.geoIPNextRetryAt
	m.mu.Unlock()
	if des != 2 || ack != 1 || !pend || attempts != 0 || !nextAt.IsZero() {
		t.Fatalf("stale ack did not re-arm immediate replay: des=%d ack=%d pend=%v attempts=%d nextAt=%v",
			des, ack, pend, attempts, nextAt)
	}

	// Part 3: Out-of-order UpdateGeoIP(Gen 1) after Gen 2 is ignored.
	var rpcGens []uint64
	m2 := &Manager{
		proc: &exec.Cmd{Process: &os.Process{Pid: 4242}},
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			if req.Type == "update_geoip" && req.GeoIP != nil {
				rpcGens = append(rpcGens, req.GeoIP.Generation)
			}
			return nil
		},
	}
	if err := m2.UpdateGeoIP(&geoip.TableSnapshot{Generation: 2}); err != nil {
		t.Fatalf("UpdateGeoIP(2): %v", err)
	}
	if err := m2.UpdateGeoIP(&geoip.TableSnapshot{Generation: 1}); err != nil {
		t.Fatalf("UpdateGeoIP(1) stale: %v", err)
	}
	if len(rpcGens) != 1 || rpcGens[0] != 2 {
		t.Fatalf("stale UpdateGeoIP(1) was dispatched: rpcGens=%v, want [2]", rpcGens)
	}
	if d, a, p := m2.GeoIPSyncGenerations(); d != 2 || a != 2 || p {
		t.Fatalf("after stale UpdateGeoIP(1): des=%d ack=%d pend=%v, want 2/2/false", d, a, p)
	}

	// Part 4: UpdateGeoIP with m.proc == nil returns ErrSyncDeferred without advancing ackedGen.
	m3 := &Manager{}
	err := m3.UpdateGeoIP(&geoip.TableSnapshot{Generation: 3})
	if !errors.Is(err, geoip.ErrSyncDeferred) {
		t.Fatalf("UpdateGeoIP with nil proc = %v, want ErrSyncDeferred", err)
	}
	if d, a, p := m3.GeoIPSyncGenerations(); d != 3 || a != 0 || !p {
		t.Fatalf("after deferred UpdateGeoIP: des=%d ack=%d pend=%v, want 3/0/true", d, a, p)
	}
}
