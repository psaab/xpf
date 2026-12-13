package userspace

import (
	"log/slog"

	"github.com/psaab/xpf/pkg/geoip"
)

// GeoIPSnapshotFromTable converts a pkg/geoip TableSnapshot into the
// userspace-dp wire DTO.
func GeoIPSnapshotFromTable(src *geoip.TableSnapshot) *GeoIPTableSnapshot {
	if src == nil {
		return nil
	}
	out := &GeoIPTableSnapshot{
		Generation: src.Generation,
	}
	if len(src.CountryV4) > 0 {
		out.CountryV4 = make([]GeoIPCountryEntrySnapshot, len(src.CountryV4))
		for i, e := range src.CountryV4 {
			out.CountryV4[i] = GeoIPCountryEntrySnapshot{Prefix: e.Prefix, Country: e.Country}
		}
	}
	if len(src.CountryV6) > 0 {
		out.CountryV6 = make([]GeoIPCountryEntrySnapshot, len(src.CountryV6))
		for i, e := range src.CountryV6 {
			out.CountryV6[i] = GeoIPCountryEntrySnapshot{Prefix: e.Prefix, Country: e.Country}
		}
	}
	if len(src.ASNV4) > 0 {
		out.ASNV4 = make([]GeoIPASNEntrySnapshot, len(src.ASNV4))
		for i, e := range src.ASNV4 {
			out.ASNV4[i] = GeoIPASNEntrySnapshot{Prefix: e.Prefix, ASN: e.ASN}
		}
	}
	if len(src.ASNV6) > 0 {
		out.ASNV6 = make([]GeoIPASNEntrySnapshot, len(src.ASNV6))
		for i, e := range src.ASNV6 {
			out.ASNV6[i] = GeoIPASNEntrySnapshot{Prefix: e.Prefix, ASN: e.ASN}
		}
	}
	return out
}

// UpdateGeoIP atomically pushes a newly compiled GeoIP table to the running
// Rust helper via the `update_geoip` control verb (zero locks, zero packet
// drops, zero session resets). Retains the table on m.lastGeoIP so subsequent
// full Compile() snapshots or helper restarts replay it without bloating
// m.lastSnapshot / state.json.
func (m *Manager) UpdateGeoIP(src *geoip.TableSnapshot) error {
	wire := GeoIPSnapshotFromTable(src)
	if wire == nil {
		wire = &GeoIPTableSnapshot{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastGeoIP = wire
	if m.lastSnapshot != nil {
		// #9520: out-of-band partial update invalidates prior snapshot digest.
		m.lastSnapshot.ContentDigest = ""
	}
	if m.proc == nil || m.proc.Process == nil {
		return nil
	}
	var status ProcessStatus
	req := ControlRequest{
		Type:  "update_geoip",
		GeoIP: wire,
	}
	if err := m.requestLocked(req, &status); err != nil {
		slog.Debug("userspace: failed to push geoip table update", "err", err)
		return err
	}
	return nil
}
