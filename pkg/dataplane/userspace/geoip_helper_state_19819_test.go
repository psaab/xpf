package userspace

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/geoip"
)

// TestGeoIPHelperStateTracksAckedCountsAndResetsOnRestart_19819 pins #19819:
//   - deferred UpdateGeoIP (proc == nil) leaves acknowledged generation and counts at 0
//   - successful UpdateGeoIP records exact acknowledged generation and prefix counts
//   - a failed subsequent UpdateGeoIP preserves the older acknowledged table counts
//   - successful retry converges to the new generation and counts
//   - helper restart (resetGeoIPHelperAckLocked) immediately invalidates
//     acknowledged generation and counts back to 0 until re-acknowledged
func TestGeoIPHelperStateTracksAckedCountsAndResetsOnRestart_19819(t *testing.T) {
	now := time.Unix(1_730_000_000, 0)
	var failRPC bool
	m := &Manager{
		publishedSnapshot: 1,
		lastSnapshot:      &ConfigSnapshot{Generation: 1},
		geoIPNowFn:        func() time.Time { return now },
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			if req.Type == "update_geoip" && failRPC {
				return errors.New("helper rpc failed")
			}
			return nil
		},
	}

	gen1 := &geoip.TableSnapshot{
		Generation: 1,
		CountryV4: []geoip.CountryPrefixEntry{
			{Prefix: "1.1.1.0/24", Country: "US"},
			{Prefix: "8.8.8.0/24", Country: "US"},
		},
		ASNV4: []geoip.ASNPrefixEntry{
			{Prefix: "1.1.1.0/24", ASN: 13335},
		},
	}

	// 1. Deferred helper (proc == nil): acked generation and counts MUST remain 0.
	if err := m.UpdateGeoIP(gen1); !errors.Is(err, geoip.ErrSyncDeferred) {
		t.Fatalf("UpdateGeoIP with nil proc = %v, want ErrSyncDeferred", err)
	}
	hs := m.GeoIPHelperState()
	if hs.AcknowledgedGeneration != 0 || hs.Counts != (geoip.RecordCounts{}) {
		t.Fatalf("deferred GeoIPHelperState = %+v, want zero", hs)
	}

	// 2. Helper starts and acknowledges gen 1.
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 4242}}
	m.mu.Lock()
	m.replayPendingGeoIPLocked()
	m.mu.Unlock()
	hs = m.GeoIPHelperState()
	wantGen1 := geoip.RecordCounts{CountryV4: 2, ASNV4: 1}
	if hs.AcknowledgedGeneration != 1 || hs.Counts != wantGen1 {
		t.Fatalf("acked gen1 GeoIPHelperState = %+v, want gen=1 counts=%+v", hs, wantGen1)
	}

	// 3. Gen 2 push fails -> helper STILL reports gen 1 counts, NOT gen 2 counts.
	gen2 := &geoip.TableSnapshot{
		Generation: 2,
		CountryV4: []geoip.CountryPrefixEntry{
			{Prefix: "1.1.1.0/24", Country: "US"},
			{Prefix: "8.8.8.0/24", Country: "US"},
			{Prefix: "9.9.9.0/24", Country: "CH"},
		},
		CountryV6: []geoip.CountryPrefixEntry{
			{Prefix: "2001:db8::/32", Country: "DE"},
		},
	}
	failRPC = true
	if err := m.UpdateGeoIP(gen2); err == nil {
		t.Fatal("expected gen2 UpdateGeoIP to fail")
	}
	hs = m.GeoIPHelperState()
	if hs.AcknowledgedGeneration != 1 || hs.Counts != wantGen1 {
		t.Fatalf("after failed gen2: GeoIPHelperState = %+v, want preserved gen=1 counts=%+v", hs, wantGen1)
	}

	// 4. Retry succeeds after backoff -> converges to gen 2 counts.
	failRPC = false
	now = now.Add(3 * time.Second)
	m.mu.Lock()
	m.replayPendingGeoIPLocked()
	m.mu.Unlock()
	hs = m.GeoIPHelperState()
	wantGen2 := geoip.RecordCounts{CountryV4: 3, CountryV6: 1}
	if hs.AcknowledgedGeneration != 2 || hs.Counts != wantGen2 {
		t.Fatalf("after gen2 convergence: GeoIPHelperState = %+v, want gen=2 counts=%+v", hs, wantGen2)
	}

	// 5. Helper restart immediately invalidates helper generation and counts to 0.
	m.mu.Lock()
	m.resetGeoIPHelperAckLocked()
	m.mu.Unlock()
	hs = m.GeoIPHelperState()
	if hs.AcknowledgedGeneration != 0 || hs.Counts != (geoip.RecordCounts{}) {
		t.Fatalf("after helper restart: GeoIPHelperState = %+v, want zero", hs)
	}
}
