package daemon

import (
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/geoip"
	"github.com/psaab/xpf/pkg/lb"
)

var (
	_ geoIPUpdater            = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
	_ geoIPAckQuerier         = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
	_ geoIPHelperStateQuerier = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
)

// TestReadLBStatsNilDataplaneReturnsError_19821 pins #19821:
// when no LB-capable dataplane is attached, Daemon.readLBStats must return an
// error (unavailable measurement) rather than empty statistics with nil error,
// so StateSnapshot.DataplaneStatsOK is false.
func TestReadLBStatsNilDataplaneReturnsError_19821(t *testing.T) {
	d := &Daemon{}
	if stats, err := d.readLBStats(); err == nil || stats != nil {
		t.Fatalf("readLBStats() with nil dataplane = (%+v, %v), want (nil, error)", stats, err)
	}

	d.lb = lb.New(d.pushLBProgram, d.readLBStats)
	if err := d.lb.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true},
				},
			},
		},
	}); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}

	st := d.lbState()
	if st.DataplaneStatsOK {
		t.Fatalf("lbState() with absent dataplane reported DataplaneStatsOK=true, want false")
	}
	if len(st.VIPs) != 1 || len(st.VIPs[0].Backends) != 1 || !st.VIPs[0].Backends[0].StatsUnavailable {
		t.Fatalf("lbState() backend stats should be marked unavailable: %+v", st.VIPs)
	}
}

type fakeGeoIPHelperDP struct {
	dataplane.RuntimeDataPlane
	state geoip.HelperSyncState
}

func (f *fakeGeoIPHelperDP) UpdateGeoIP(*geoip.TableSnapshot) error {
	return geoip.ErrSyncDeferred
}

func (f *fakeGeoIPHelperDP) GeoIPHelperState() geoip.HelperSyncState {
	return f.state
}

// TestDaemonGeoIPHelperStateWiring_19819 pins #19819:
// Daemon.initGeoIP wires GeoIPHelperState from the dataplane into geoip.Manager
// so GeoIPStatus surfaces live helper-acknowledged generation & counts
// (including zero after helper restart) separately from local compiled counts.
func TestDaemonGeoIPHelperStateWiring_19819(t *testing.T) {
	d := &Daemon{}
	dp := &fakeGeoIPHelperDP{
		state: geoip.HelperSyncState{
			AcknowledgedGeneration: 2,
			Counts: geoip.RecordCounts{
				CountryV4: 42,
				CountryV6: 17,
				ASNV4:     31,
				ASNV6:     9,
			},
		},
	}
	d.setDataplane(dp)
	d.initGeoIP()

	st := d.GeoIPStatus()
	if st.AcknowledgedGeneration != 2 ||
		st.HelperNetsCountryV4 != 42 ||
		st.HelperNetsCountryV6 != 17 ||
		st.HelperNetsASNV4 != 31 ||
		st.HelperNetsASNV6 != 9 {
		t.Fatalf("GeoIPStatus did not surface helper state: %+v", st)
	}

	// Simulate helper restart resetting helper state to zero.
	dp.state = geoip.HelperSyncState{}
	stAfter := d.GeoIPStatus()
	if stAfter.AcknowledgedGeneration != 0 || stAfter.HelperNetsCountryV4 != 0 || stAfter.HelperNetsASNV4 != 0 {
		t.Fatalf("GeoIPStatus failed to reflect helper restart invalidation: %+v", stAfter)
	}
}

// TestDaemonGeoIPLegacyAdapterWiring_19818_19819 pins production wiring where
// d.dataplane() is *userspace.LegacyDataPlaneAdapter: pushGeoIPSnapshotErr and
// GeoIPStatus must both reach the underlying userspace.Manager through the
// adapter (deferred sync before helper start, exact desired/acked/pending state,
// and nil-manager safe fallback).
func TestDaemonGeoIPLegacyAdapterWiring_19818_19819(t *testing.T) {
	mgr := dpuserspace.New()
	adapter := dpuserspace.NewLegacyDataPlaneAdapter(mgr)

	d := &Daemon{}
	d.setDataplane(adapter)
	d.initGeoIP()

	snap := &geoip.TableSnapshot{
		Generation: 3,
		CountryV4:  []geoip.CountryPrefixEntry{{Prefix: "1.1.1.0/24", Country: "US"}},
		ASNV4:      []geoip.ASNPrefixEntry{{Prefix: "1.1.1.0/24", ASN: 13335}},
	}
	// Helper is not running yet -> adapter forwards to mgr.UpdateGeoIP and returns ErrSyncDeferred.
	if err := d.pushGeoIPSnapshotErr(snap); !errors.Is(err, geoip.ErrSyncDeferred) {
		t.Fatalf("pushGeoIPSnapshotErr via LegacyDataPlaneAdapter = %v, want ErrSyncDeferred", err)
	}
	des, ack, pending := mgr.GeoIPSyncGenerations()
	if des != 3 || ack != 0 || !pending {
		t.Fatalf("underlying userspace.Manager did not receive UpdateGeoIP via adapter: (%d,%d,%v), want (3,0,true)", des, ack, pending)
	}
	if st := d.GeoIPStatus(); st.AcknowledgedGeneration != 0 || st.HelperNetsCountryV4 != 0 {
		t.Fatalf("GeoIPStatus before helper ack = %+v, want acked=0 counts=0", st)
	}
}
