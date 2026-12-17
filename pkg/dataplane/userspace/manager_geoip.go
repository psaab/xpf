package userspace

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/geoip"
)

const (
	geoIPRetryBaseBackoff = 2 * time.Second
	geoIPRetryMaxBackoff  = 30 * time.Second
)

// geoIPControlRequestCap caps a serialized update_geoip request before it can
// replace m.lastGeoIP (#19986). Production keeps this equal to
// MaxControlRequestBytes; unit tests in package userspace may temporarily
// lower it to exercise the over-cap path without allocating a 64 MiB table.
var geoIPControlRequestCap = MaxControlRequestBytes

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

func (m *Manager) geoIPNow() time.Time {
	if m.geoIPNowFn != nil {
		return m.geoIPNowFn()
	}
	return time.Now()
}

func geoIPRetryDelay(attempts int) time.Duration {
	if attempts <= 1 {
		return geoIPRetryBaseBackoff
	}
	d := geoIPRetryBaseBackoff
	for i := 1; i < attempts && d < geoIPRetryMaxBackoff; i++ {
		d *= 2
		if d > geoIPRetryMaxBackoff {
			return geoIPRetryMaxBackoff
		}
	}
	return d
}

// GeoIPSyncGenerations reports the latest loaded GeoIP generation, the latest
// generation acknowledged by the live helper, and whether a replay is pending
// (#19715).
func (m *Manager) GeoIPSyncGenerations() (desired, acked uint64, pending bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.geoIPDesiredGen, m.geoIPAckedGen, m.geoIPSyncPending
}

func geoIPRecordCounts(sent *GeoIPTableSnapshot) geoip.RecordCounts {
	if sent == nil {
		return geoip.RecordCounts{}
	}
	return geoip.RecordCounts{
		CountryV4: len(sent.CountryV4),
		CountryV6: len(sent.CountryV6),
		ASNV4:     len(sent.ASNV4),
		ASNV6:     len(sent.ASNV6),
	}
}

// GeoIPHelperState reports the latest GeoIP generation and prefix counts
// acknowledged as active by the live userspace-dp helper (#19819).
func (m *Manager) GeoIPHelperState() geoip.HelperSyncState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return geoip.HelperSyncState{
		AcknowledgedGeneration: m.geoIPAckedGen,
		Counts:                 m.geoIPAckedCounts,
	}
}

func (m *Manager) markGeoIPSnapshotAckedLocked(sent *GeoIPTableSnapshot) {
	if sent == nil {
		return
	}
	m.geoIPAckedCounts = geoIPRecordCounts(sent)
	m.markGeoIPAckedLocked(sent.Generation)
}

func (m *Manager) markGeoIPAckedLocked(gen uint64) {
	m.geoIPAckedGen = gen
	if m.lastGeoIP == nil || m.geoIPDesiredGen == gen {
		m.geoIPSyncPending = false
		m.geoIPRetryAttempts = 0
		m.geoIPNextRetryAt = time.Time{}
	} else {
		// A stale snapshot landed while a newer GeoIP generation is desired;
		// re-arm immediate replay so the helper converges to geoIPDesiredGen (#19715).
		m.geoIPSyncPending = true
		m.geoIPRetryAttempts = 0
		m.geoIPNextRetryAt = time.Time{}
	}
}

func (m *Manager) noteSnapshotGeoIPAckedLocked(sent *GeoIPTableSnapshot) {
	if sent == nil {
		return
	}
	m.markGeoIPSnapshotAckedLocked(sent)
}

func (m *Manager) resetGeoIPHelperAckLocked() {
	m.geoIPAckedGen = 0
	m.geoIPAckedCounts = geoip.RecordCounts{}
	m.geoIPRetryAttempts = 0
	m.geoIPNextRetryAt = time.Time{}
	m.geoIPSyncPending = m.lastGeoIP != nil
}

// preflightGeoIPUpdateSize validates that wire serializes within the
// control-socket request cap BEFORE UpdateGeoIP replaces m.lastGeoIP (#19986,
// #20715). Retaining a table that fits update_geoip alone but pushes the
// prepared full apply_snapshot over the same cap would poison subsequent full
// compiles and helper restarts pre-dial.
func preflightGeoIPUpdateSize(wire *GeoIPTableSnapshot, baseSnapshot *ConfigSnapshot) error {
	capBytes := geoIPControlRequestCap
	if capBytes <= 0 || capBytes > MaxControlRequestBytes {
		capBytes = MaxControlRequestBytes
	}
	checkReq := func(req *ControlRequest, label string) error {
		body, err := marshalControlRequest(req)
		if err != nil {
			return &knownUnsentError{
				msg:   err.Error(),
				cause: errors.Join(errControlRequestEncode, err),
			}
		}
		if len(body) > capBytes {
			return &knownUnsentError{
				msg: fmt.Sprintf(
					"userspace control request %q is %d bytes, exceeding the dataplane "+
						"control-socket limit of %d bytes; refusing oversized GeoIP table "+
						"and retaining the previously active GeoIP table",
					label, len(body), capBytes),
				cause: errControlRequestTooLarge,
			}
		}
		return nil
	}
	if err := checkReq(&ControlRequest{
		Type:  "update_geoip",
		GeoIP: wire,
	}, "update_geoip"); err != nil {
		return err
	}
	if baseSnapshot != nil {
		combined := *baseSnapshot
		combined.GeoIP = wire
		// Stamp a 64-hex placeholder matching the SHA-256 content_digest
		// emitted at publish time so preflight does not undercount by 84 bytes
		// (#20715).
		combined.ContentDigest = strings.Repeat("0", 64)
		// Use a 14-byte placeholder type matching the full-snapshot verb length
		// so the serialized envelope size is exact without adding a second
		// apply_snapshot literal site (#9520, #20715).
		if err := checkReq(&ControlRequest{
			Type:     "full_snap_size",
			Snapshot: &combined,
		}, "combined_full_snapshot"); err != nil {
			return err
		}
	}
	return nil
}

// UpdateGeoIP atomically pushes a newly compiled GeoIP table to the running
// Rust helper via the `update_geoip` control verb (zero locks, zero packet
// drops, zero session resets). Retains the table on m.lastGeoIP so subsequent
// full Compile() snapshots, helper restarts, and bounded steady-state retries
// replay it until the helper acknowledges the generation (#19584, #19715).
func (m *Manager) UpdateGeoIP(src *geoip.TableSnapshot) error {
	wire := GeoIPSnapshotFromTable(src)
	if wire == nil {
		wire = &GeoIPTableSnapshot{}
	}
	// #19986/#20715: preflight both update_geoip and the combined full
	// apply_snapshot off-lock before replacing m.lastGeoIP, re-checking the
	// sampled snapshot generation once under m.mu before committing desired state.
	var snapCopy *ConfigSnapshot
	var snapGen uint64
	var snapPtr *ConfigSnapshot
	m.mu.Lock()
	if m.lastSnapshot != nil {
		cp := *m.lastSnapshot
		snapCopy = &cp
		snapGen = m.generation
		snapPtr = m.lastSnapshot
	}
	m.mu.Unlock()

	if err := preflightGeoIPUpdateSize(wire, snapCopy); err != nil {
		slog.Warn("userspace: rejecting oversized geoip table update; retaining previous table",
			"generation", wire.Generation, "err", err)
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// #19715: reject out-of-order stale generations so an older concurrent
	// reload can never overwrite or resurrect a newer GeoIP table.
	if wire.Generation != 0 && wire.Generation < m.geoIPDesiredGen {
		return nil
	}
	// #20715: if m.lastSnapshot changed while preflight ran off-lock, re-check
	// against the live prepared snapshot before mutating m.lastGeoIP.
	if m.lastSnapshot != nil && (m.lastSnapshot != snapPtr || m.generation != snapGen) {
		liveCopy := *m.lastSnapshot
		if err := preflightGeoIPUpdateSize(wire, &liveCopy); err != nil {
			slog.Warn("userspace: rejecting oversized geoip table update after snapshot change; retaining previous table",
				"generation", wire.Generation, "err", err)
			return err
		}
	}
	prevGeoIP := m.lastGeoIP
	prevDesiredGen := m.geoIPDesiredGen
	prevSyncPending := m.geoIPSyncPending
	prevRetryAttempts := m.geoIPRetryAttempts
	prevNextRetryAt := m.geoIPNextRetryAt
	var prevDigest string
	if m.lastSnapshot != nil {
		prevDigest = m.lastSnapshot.ContentDigest
	}
	m.lastGeoIP = wire
	m.geoIPDesiredGen = wire.Generation
	m.geoIPSyncPending = true
	m.geoIPRetryAttempts = 0
	m.geoIPNextRetryAt = time.Time{}
	if m.lastSnapshot != nil {
		// #9520: out-of-band partial update invalidates prior snapshot digest.
		m.lastSnapshot.ContentDigest = ""
	}
	if m.proc == nil || m.proc.Process == nil {
		return geoip.ErrSyncDeferred
	}
	var status ProcessStatus
	req := ControlRequest{
		Type:  "update_geoip",
		GeoIP: wire,
	}
	if err := m.requestLocked(req, &status); err != nil {
		if errors.Is(err, errControlRequestTooLarge) || errors.Is(err, errControlRequestEncode) {
			m.lastGeoIP = prevGeoIP
			m.geoIPDesiredGen = prevDesiredGen
			m.geoIPSyncPending = prevSyncPending
			m.geoIPRetryAttempts = prevRetryAttempts
			m.geoIPNextRetryAt = prevNextRetryAt
			if m.lastSnapshot != nil {
				m.lastSnapshot.ContentDigest = prevDigest
			}
			slog.Warn("userspace: restored previous geoip table after deterministic send refusal",
				"generation", wire.Generation, "err", err)
			return err
		}
		m.geoIPRetryAttempts = 1
		m.geoIPNextRetryAt = m.geoIPNow().Add(geoIPRetryDelay(m.geoIPRetryAttempts))
		slog.Debug("userspace: failed to push geoip table update", "err", err)
		return err
	}
	m.markGeoIPSnapshotAckedLocked(wire)
	return nil
}

// replayPendingGeoIPLocked retries an unacknowledged GeoIP table push in steady
// state using bounded exponential backoff so a transient helper error converges
// automatically without causing a control-socket storm (#19715, #3970).
// Caller holds m.mu.
func (m *Manager) replayPendingGeoIPLocked() {
	if !m.geoIPSyncPending || m.lastGeoIP == nil || m.proc == nil || m.proc.Process == nil {
		return
	}
	now := m.geoIPNow()
	if !m.geoIPNextRetryAt.IsZero() && now.Before(m.geoIPNextRetryAt) {
		return
	}
	wire := m.lastGeoIP
	var status ProcessStatus
	req := ControlRequest{
		Type:  "update_geoip",
		GeoIP: wire,
	}
	if err := m.requestLocked(req, &status); err != nil {
		m.geoIPRetryAttempts++
		m.geoIPNextRetryAt = now.Add(geoIPRetryDelay(m.geoIPRetryAttempts))
		slog.Debug("userspace: retry geoip table update failed",
			"generation", wire.Generation, "attempt", m.geoIPRetryAttempts, "err", err)
		return
	}
	m.markGeoIPSnapshotAckedLocked(wire)
}

var (
	_ interface {
		UpdateGeoIP(*geoip.TableSnapshot) error
		GeoIPSyncGenerations() (desired, acked uint64, pending bool)
		GeoIPHelperState() geoip.HelperSyncState
	} = (*Manager)(nil)
	_ interface {
		UpdateGeoIP(*geoip.TableSnapshot) error
		GeoIPSyncGenerations() (desired, acked uint64, pending bool)
		GeoIPHelperState() geoip.HelperSyncState
	} = (*LegacyDataPlaneAdapter)(nil)
)

// UpdateGeoIP forwards live GeoIP table updates through the legacy dataplane
// adapter used by Daemon in production userspace mode (#19818, #19819).
func (a *LegacyDataPlaneAdapter) UpdateGeoIP(src *geoip.TableSnapshot) error {
	m, err := a.managerOrErr()
	if err != nil {
		return geoip.ErrSyncDeferred
	}
	return m.UpdateGeoIP(src)
}

// GeoIPSyncGenerations forwards GeoIP generation queries through the legacy
// dataplane adapter (#19819).
func (a *LegacyDataPlaneAdapter) GeoIPSyncGenerations() (desired, acked uint64, pending bool) {
	m, err := a.managerOrErr()
	if err != nil {
		return 0, 0, false
	}
	return m.GeoIPSyncGenerations()
}

// GeoIPHelperState forwards live helper-acknowledged GeoIP generation and
// prefix counts through the legacy dataplane adapter (#19819).
func (a *LegacyDataPlaneAdapter) GeoIPHelperState() geoip.HelperSyncState {
	m, err := a.managerOrErr()
	if err != nil {
		return geoip.HelperSyncState{}
	}
	return m.GeoIPHelperState()
}
