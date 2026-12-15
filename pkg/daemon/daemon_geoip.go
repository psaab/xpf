package daemon

import (
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/geoip"
)

type geoIPUpdater interface {
	UpdateGeoIP(*geoip.TableSnapshot) error
}

type geoIPAckQuerier interface {
	GeoIPSyncGenerations() (desired, acked uint64, pending bool)
}

type geoIPHelperStateQuerier interface {
	GeoIPHelperState() geoip.HelperSyncState
}

// initGeoIP constructs the daemon-owned GeoIP manager once at boot so CLI and
// dataplane callbacks hold a stable pointer (#19584).
func (d *Daemon) initGeoIP() {
	if d.geoip != nil {
		return
	}
	d.geoip = geoip.NewManager(nil)
	d.geoip.SetOnUpdateChecked(d.pushGeoIPSnapshotErr)
	d.geoip.SetHelperStateQuery(func() geoip.HelperSyncState {
		dp := d.dataplane()
		if q, ok := dp.(geoIPHelperStateQuerier); ok {
			return q.GeoIPHelperState()
		}
		if q, ok := dp.(geoIPAckQuerier); ok {
			_, acked, _ := q.GeoIPSyncGenerations()
			return geoip.HelperSyncState{AcknowledgedGeneration: acked}
		}
		return geoip.HelperSyncState{}
	})
}

func (d *Daemon) pushGeoIPSnapshotErr(snap *geoip.TableSnapshot) error {
	dp := d.dataplane()
	if dp == nil {
		return geoip.ErrSyncDeferred
	}
	if up, ok := dp.(geoIPUpdater); ok {
		if err := up.UpdateGeoIP(snap); err != nil {
			if !errors.Is(err, geoip.ErrSyncDeferred) {
				slog.Warn("geoip: failed to push table update to userspace dataplane", "err", err)
			}
			return err
		}
	}
	return nil
}

// reconcileGeoIP applies the committed `services geoip` stanza to the live
// GeoIP manager, preserving last-known-good databases on load/parse errors.
func (d *Daemon) reconcileGeoIP(cfg *config.Config) {
	if d.geoip == nil {
		return
	}
	var mcfg geoip.ManagerConfig
	if cfg != nil && cfg.Services.GeoIP != nil {
		g := cfg.Services.GeoIP
		mcfg.CountryDBPath = g.CountryDB
		mcfg.ASNDBPath = g.ASNDB
		mcfg.StateDir = filepath.Join("/var/lib/xpf", "geoip")
		if g.AutoUpdate != nil {
			mcfg.AutoUpdate = true
			mcfg.Provider = geoip.Provider(g.AutoUpdate.Provider)
			mcfg.URL = g.AutoUpdate.URL
			mcfg.ASNURL = g.AutoUpdate.ASNURL
			mcfg.Token = g.AutoUpdate.APIToken.Reveal()
			mcfg.Interval = config.SecondsToDuration(g.AutoUpdate.Interval, 24*time.Hour)
			mcfg.ExpectedSHA256 = g.AutoUpdate.SHA256
			mcfg.ASNSHA256 = g.AutoUpdate.ASNSHA256
		}
	}
	if err := d.geoip.ApplyConfig(mcfg); err != nil {
		slog.Warn("geoip: database reload failed; retaining last-known-good state", "err", err)
	}
}

// GeoIPStatus returns the live GeoIP manager status (zero value when uninitialized).
func (d *Daemon) GeoIPStatus() geoip.Status {
	if d.geoip == nil {
		return geoip.Status{}
	}
	return d.geoip.Status()
}

// GeoIPLookup queries the loaded GeoIP databases for ip.
func (d *Daemon) GeoIPLookup(ip netip.Addr) geoip.LookupResult {
	if d.geoip == nil {
		return geoip.LookupResult{IP: ip}
	}
	return d.geoip.Lookup(ip)
}
