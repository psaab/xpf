package daemon

import "github.com/psaab/xpf/pkg/geoip"

// GeoIPView returns an atomic, generation-identified GeoIP LookupView captured
// under a single Manager read lock so policy simulations never tear across
// concurrent GeoIP reloads or clears (#19639).
func (d *Daemon) GeoIPView() geoip.LookupView {
	if d.geoip == nil {
		return geoip.LookupView{}
	}
	return d.geoip.LookupView()
}
