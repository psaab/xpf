package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/geoip"
	"github.com/psaab/xpf/pkg/lb"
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
