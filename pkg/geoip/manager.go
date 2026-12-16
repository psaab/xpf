package geoip

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrSyncDeferred is returned by a checked dataplane push callback when the
// snapshot has been queued for replay once the dataplane helper starts, rather
// than failed. The manager keeps local status healthy while leaving
// AcknowledgedGeneration behind until the helper actually acknowledges it
// (#19715).
var ErrSyncDeferred = errors.New("geoip: dataplane helper not running; sync deferred")

// CountryPrefixEntry is one canonical prefix -> country mapping for dataplane
// trie compilation.
type CountryPrefixEntry struct {
	Prefix  string `json:"prefix"`
	Country string `json:"country"` // 2-letter uppercase ISO 3166-1 alpha-2
}

// ASNPrefixEntry is one canonical prefix -> ASN mapping for dataplane trie
// compilation.
type ASNPrefixEntry struct {
	Prefix string `json:"prefix"`
	ASN    uint32 `json:"asn"`
}

// TableSnapshot is the compiled, immutable prefix set pushed to userspace-dp
// to build its lock-free multibit tries.
type TableSnapshot struct {
	Generation uint64               `json:"generation"`
	CountryV4  []CountryPrefixEntry `json:"country_v4,omitempty"`
	CountryV6  []CountryPrefixEntry `json:"country_v6,omitempty"`
	ASNV4      []ASNPrefixEntry     `json:"asn_v4,omitempty"`
	ASNV6      []ASNPrefixEntry     `json:"asn_v6,omitempty"`
}

// ManagerConfig configures the runtime GeoIP Manager.
type ManagerConfig struct {
	CountryDBPath string
	ASNDBPath     string
	StateDir      string // fallback directory for auto-updated DBs when paths are unset

	AutoUpdate     bool
	Provider       Provider
	URL            string
	ASNURL         string
	Token          string
	Interval       time.Duration
	ExpectedSHA256 string
	ASNSHA256      string
}

// RecordCounts holds compiled GeoIP prefix counts by database kind and IP
// family (#19819).
type RecordCounts struct {
	CountryV4 int
	CountryV6 int
	ASNV4     int
	ASNV6     int
}

// HelperSyncState reports the dataplane helper's latest acknowledged GeoIP
// generation and active prefix counts (#19819).
type HelperSyncState struct {
	AcknowledgedGeneration uint64
	Counts                 RecordCounts
}

func snapshotCounts(snap *TableSnapshot) RecordCounts {
	if snap == nil {
		return RecordCounts{}
	}
	return RecordCounts{
		CountryV4: len(snap.CountryV4),
		CountryV6: len(snap.CountryV6),
		ASNV4:     len(snap.ASNV4),
		ASNV6:     len(snap.ASNV6),
	}
}

// Status describes the live GeoIP manager state for CLI and metrics.
type Status struct {
	Configured             bool
	CountryDB              *Meta
	ASNDB                  *Meta
	Generation             uint64
	AcknowledgedGeneration uint64
	Countries              int
	ASNs                   int
	NetsCountryV4          int
	NetsCountryV6          int
	NetsASNV4              int
	NetsASNV6              int
	HelperNetsCountryV4    int
	HelperNetsCountryV6    int
	HelperNetsASNV4        int
	HelperNetsASNV6        int
	AutoUpdateEnabled      bool
	Provider               string
	Interval               time.Duration
	LastRefresh            time.Time
	LastRefreshStatus      string
	LastError              string
	ReloadCount            uint64
}

type etagScope struct {
	provider       Provider
	url            string
	dest           string
	expectedSHA256 string
}

type fileStamp struct {
	path    string
	size    int64
	modTime int64
	valid   bool
}

func statFileStamp(path string) fileStamp {
	if path == "" {
		return fileStamp{}
	}
	st, err := os.Stat(path)
	if err != nil {
		return fileStamp{path: path}
	}
	return fileStamp{
		path:    path,
		size:    st.Size(),
		modTime: st.ModTime().UnixNano(),
		valid:   true,
	}
}

// Manager owns the active GeoIP databases, compiles dataplane prefix snapshots,
// and optionally runs scheduled auto-update refreshes while always preserving
// the last-known-good databases on download or parse errors.
type Manager struct {
	mu           sync.RWMutex
	cfg          ManagerConfig
	country      *DB
	asn          *DB
	countryStamp fileStamp
	asnStamp     fileStamp
	snapshot     *TableSnapshot
	status       Status

	countryETag      string
	countryETagURL   string
	countryETagScope etagScope
	countryETagStamp fileStamp
	asnETag          string
	asnETagURL       string
	asnETagScope     etagScope
	asnETagStamp     fileStamp

	onUpdate         func(*TableSnapshot)
	onUpdateErr      func(*TableSnapshot) error
	ackQuery         func() uint64
	helperStateQuery func() HelperSyncState
	ackedGen         uint64
	ackedCounts      RecordCounts

	// dispatchMu serializes snapshot delivery strictly outside mu so an older
	// goroutine can never dispatch a stale generation after a newer one (#19715).
	dispatchMu sync.Mutex

	// refreshSem serializes RefreshNow cycles strictly outside mu and
	// dispatchMu while remaining context-cancellable so Close/ApplyConfig
	// cannot stall behind an external RefreshNow (#20045).
	refreshSemOnce sync.Once
	refreshSem     chan struct{}

	// newTicker is an injectable timer seam for deterministic scheduler tests
	// (#19708); nil uses time.NewTicker.
	newTicker func(time.Duration) (<-chan time.Time, func())

	// newTimer is an injectable one-shot timer seam for deterministic catch-up
	// and retry-backoff tests (#20045); nil uses time.NewTimer.
	newTimer func(time.Duration) (<-chan time.Time, func())

	// nowFn is an injectable UTC clock seam for deterministic monthly URL and
	// refresh tests (#19817); nil uses time.Now().UTC().
	nowFn func() time.Time

	// configMu serializes ApplyConfig and Close strictly outside loopMu and mu
	// so concurrent config reapplies or shutdown can never leak a loop (#19708).
	configMu sync.Mutex

	loopMu     sync.Mutex
	closed     bool
	loopActive bool
	loopSched  refreshScheduleConfig
	loopCancel context.CancelFunc
	loopDone   chan struct{}
}

type refreshScheduleConfig struct {
	AutoUpdate     bool
	Provider       Provider
	URL            string
	ASNURL         string
	Token          string
	Interval       time.Duration
	ExpectedSHA256 string
	ASNSHA256      string
	StateDir       string
	CountryDBPath  string
	ASNDBPath      string
}

func scheduleConfigOf(cfg ManagerConfig) refreshScheduleConfig {
	return refreshScheduleConfig{
		AutoUpdate:     cfg.AutoUpdate,
		Provider:       cfg.Provider,
		URL:            cfg.URL,
		ASNURL:         cfg.ASNURL,
		Token:          cfg.Token,
		Interval:       cfg.Interval,
		ExpectedSHA256: cfg.ExpectedSHA256,
		ASNSHA256:      cfg.ASNSHA256,
		StateDir:       cfg.StateDir,
		CountryDBPath:  cfg.CountryDBPath,
		ASNDBPath:      cfg.ASNDBPath,
	}
}

// NewManager creates a new GeoIP Manager. onUpdate (optional) is invoked
// whenever the active TableSnapshot changes.
func NewManager(onUpdate func(*TableSnapshot)) *Manager {
	return &Manager{
		onUpdate:   onUpdate,
		refreshSem: make(chan struct{}, 1),
	}
}

func (m *Manager) acquireRefresh(ctx context.Context) error {
	m.refreshSemOnce.Do(func() {
		if m.refreshSem == nil {
			m.refreshSem = make(chan struct{}, 1)
		}
	})
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case m.refreshSem <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	m.refreshSem <- struct{}{}
	return nil
}

func (m *Manager) releaseRefresh() {
	<-m.refreshSem
}

// SetOnUpdate sets or replaces the reload callback.
func (m *Manager) SetOnUpdate(fn func(*TableSnapshot)) {
	m.mu.Lock()
	m.onUpdate = fn
	m.onUpdateErr = nil
	m.mu.Unlock()
}

// SetOnUpdateChecked installs an error-returning reload callback so the manager
// tracks helper-acknowledged versus loaded generations and retries an
// unacknowledged snapshot on subsequent unchanged refresh cycles (#19715).
func (m *Manager) SetOnUpdateChecked(fn func(*TableSnapshot) error) {
	m.mu.Lock()
	m.onUpdateErr = fn
	m.mu.Unlock()
}

// SetAckQuery installs a read-only query returning the latest GeoIP generation
// acknowledged by the dataplane helper (e.g. after background replay), so the
// manager avoids redundant full-table pushes and reports accurate ack state
// (#19715).
func (m *Manager) SetAckQuery(fn func() uint64) {
	m.mu.Lock()
	m.ackQuery = fn
	m.mu.Unlock()
}

// SetHelperStateQuery installs a read-only query returning the live dataplane
// helper's acknowledged GeoIP generation and active prefix counts (#19819).
// When set, it is the authoritative source of helper state (including reset to
// zero across helper restarts).
func (m *Manager) SetHelperStateQuery(fn func() HelperSyncState) {
	m.mu.Lock()
	m.helperStateQuery = fn
	m.mu.Unlock()
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) currentHelperState() HelperSyncState {
	m.mu.RLock()
	acked := m.ackedGen
	counts := m.ackedCounts
	snap := m.snapshot
	ackQuery := m.ackQuery
	helperStateQuery := m.helperStateQuery
	m.mu.RUnlock()

	if helperStateQuery != nil {
		return helperStateQuery()
	}
	if ackQuery != nil {
		if q := ackQuery(); q > acked {
			acked = q
			if snap != nil && snap.Generation == q {
				counts = snapshotCounts(snap)
			}
		}
	}
	return HelperSyncState{
		AcknowledgedGeneration: acked,
		Counts:                 counts,
	}
}

// AcknowledgedGeneration returns the latest TableSnapshot generation
// acknowledged by the onUpdateChecked callback or dataplane ack query (or equal
// to loaded Generation when only an unchecked callback is installed) (#19715).
func (m *Manager) AcknowledgedGeneration() uint64 {
	return m.currentHelperState().AcknowledgedGeneration
}

func (m *Manager) dispatchSnapshot() error {
	m.dispatchMu.Lock()
	defer m.dispatchMu.Unlock()

	m.mu.RLock()
	snap := m.snapshot
	cbErr := m.onUpdateErr
	cb := m.onUpdate
	m.mu.RUnlock()

	if snap == nil {
		return nil
	}
	hs := m.currentHelperState()
	acked := hs.AcknowledgedGeneration
	if acked > 0 {
		m.mu.Lock()
		if acked > m.ackedGen {
			m.ackedGen = acked
			m.ackedCounts = hs.Counts
		}
		m.mu.Unlock()
	}
	if snap.Generation > 0 && acked >= snap.Generation {
		return nil
	}
	if cbErr != nil {
		if err := cbErr(snap); err != nil {
			return err
		}
		m.mu.Lock()
		if snap.Generation >= m.ackedGen {
			m.ackedGen = snap.Generation
			m.ackedCounts = snapshotCounts(snap)
		}
		m.mu.Unlock()
		return nil
	}
	if cb != nil {
		cb(snap)
	}
	m.mu.Lock()
	if snap.Generation >= m.ackedGen {
		m.ackedGen = snap.Generation
		m.ackedCounts = snapshotCounts(snap)
	}
	m.mu.Unlock()
	return nil
}

// dispatchSnapshotWithOutcome delivers the latest compiled snapshot to the
// dataplane and records partial/error status on real publication failures while
// treating ErrSyncDeferred as non-fatal pending synchronization (#19715, #19818).
func (m *Manager) dispatchSnapshotWithOutcome(priorErr error) error {
	pushErr := m.dispatchSnapshot()
	if pushErr != nil && !errors.Is(pushErr, ErrSyncDeferred) {
		m.mu.Lock()
		m.status.LastRefresh = m.now()
		m.status.LastRefreshStatus = "partial"
		if priorErr == nil {
			m.status.LastError = RedactURL(pushErr.Error())
		} else {
			m.status.LastError = RedactURL(fmt.Sprintf("%v; dataplane sync: %v", priorErr, pushErr))
		}
		m.mu.Unlock()
		return pushErr
	}
	return nil
}

func validateAutoUpdateSource(cfg ManagerConfig) error {
	if !cfg.AutoUpdate {
		return nil
	}
	if cfg.Provider == ProviderCustom && cfg.URL == "" && cfg.ASNURL == "" {
		return fmt.Errorf("custom provider requires at least one of url or asn-url")
	}
	if cfg.Provider == "" && cfg.URL == "" && cfg.ASNURL == "" {
		return fmt.Errorf("geoip auto-update requires a provider (dbip, ipinfo, maxmind, or custom)")
	}
	return validateAutoUpdateDestinations(cfg)
}

// validateAutoUpdateDestinations confines auto-update write destinations
// strictly inside StateDir with symlink-safe canonical resolution before any
// filesystem read/write or network request executes (#20125).
func validateAutoUpdateDestinations(cfg ManagerConfig) error {
	if !cfg.AutoUpdate || cfg.StateDir == "" {
		return nil
	}
	countryDest, asnDest := resolveAutoPaths(cfg)
	willDownloadCountry := countryDest != "" && (cfg.Provider != ProviderCustom || cfg.URL != "")
	willDownloadASN := cfg.Provider != ProviderIPinfo && asnDest != "" && (cfg.Provider != ProviderCustom || cfg.ASNURL != "")
	if willDownloadCountry {
		if err := validateAutoDownloadDest(cfg.StateDir, "country-db", countryDest); err != nil {
			return err
		}
	}
	if willDownloadASN {
		if err := validateAutoDownloadDest(cfg.StateDir, "asn-db", asnDest); err != nil {
			return err
		}
	}
	return nil
}

func validateAutoDownloadDest(stateDir, label, dest string) error {
	if !filepath.IsAbs(dest) {
		return fmt.Errorf("geoip %s auto-update destination %q must be an absolute path inside state directory %q", label, dest, stateDir)
	}
	if strings.HasSuffix(dest, string(filepath.Separator)) {
		return fmt.Errorf("geoip %s auto-update destination %q must not have a trailing slash", label, dest)
	}
	for _, seg := range strings.Split(dest, string(filepath.Separator)) {
		if seg == "." || seg == ".." {
			return fmt.Errorf("geoip %s auto-update destination %q must not contain %q traversal segments", label, dest, seg)
		}
	}

	cleanDest := filepath.Clean(dest)
	cleanState := filepath.Clean(stateDir)
	base := canonicalGeoIPPath(stateDir)

	// Select the matching state-directory root prefix and walk every existing
	// path component downward with os.Lstat so neither leaf symlinks nor
	// dangling/live ancestor symlinks can bypass confinement (#20125).
	walkRoot := cleanState
	rel, err := filepath.Rel(cleanState, cleanDest)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		walkRoot = base
		rel, err = filepath.Rel(base, cleanDest)
		if err != nil || rel == "." || rel == ".." ||
			strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return fmt.Errorf("geoip %s auto-update destination %q escapes state directory %q", label, dest, stateDir)
		}
	}

	cur := walkRoot
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				break
			}
			return fmt.Errorf("geoip %s auto-update destination %q stat %q: %w", label, dest, cur, lerr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("geoip %s auto-update destination %q must not be or traverse a symlink (%q)", label, dest, cur)
		}
	}

	canon := canonicalGeoIPPath(cleanDest)
	canonRel, err := filepath.Rel(base, canon)
	if err != nil || canonRel == "." || canonRel == ".." ||
		strings.HasPrefix(canonRel, ".."+string(filepath.Separator)) || filepath.IsAbs(canonRel) {
		return fmt.Errorf("geoip %s auto-update destination %q escapes state directory %q", label, dest, stateDir)
	}
	return nil
}

func cleanPathOrEmpty(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}

// canonicalGeoIPPath resolves relative paths and symlinked ancestor
// directories (even when the target leaf does not yet exist) so aliasing paths
// for separate country/ASN downloads are detected reliably (#19714).
func canonicalGeoIPPath(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, 1+len(tail))
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

// ApplyConfig reconciles the Manager against cfg: loads configured local DB
// files (preserving last-known-good on error if a DB was already loaded), and
// starts or stops the auto-update refresh goroutine. No-ops cleanly when GeoIP
// is unconfigured and already empty, or when already closed.
func (m *Manager) ApplyConfig(cfg ManagerConfig) error {
	m.configMu.Lock()
	defer m.configMu.Unlock()

	sched := scheduleConfigOf(cfg)
	destErr := validateAutoUpdateDestinations(cfg)
	autoErr := validateAutoUpdateSource(cfg)
	wantLoop := cfg.AutoUpdate && cfg.Interval > 0 && autoErr == nil

	m.loopMu.Lock()
	if m.closed {
		m.loopMu.Unlock()
		return nil
	}
	keepLoop := m.loopActive && wantLoop && m.loopSched == sched
	m.loopMu.Unlock()

	if !keepLoop {
		m.stopLoop()
	}

	newCPath, newAPath := resolveAutoPaths(cfg)
	newCScope := etagScope{provider: cfg.Provider, url: cfg.URL, dest: cleanPathOrEmpty(newCPath), expectedSHA256: cfg.ExpectedSHA256}
	newAScope := etagScope{provider: cfg.Provider, url: cfg.ASNURL, dest: cleanPathOrEmpty(newAPath), expectedSHA256: cfg.ASNSHA256}
	m.mu.Lock()
	m.cfg = cfg
	if m.countryETagScope != newCScope {
		m.countryETag = ""
		m.countryETagURL = ""
		m.countryETagScope = etagScope{}
		m.countryETagStamp = fileStamp{}
	}
	if m.asnETagScope != newAScope {
		m.asnETag = ""
		m.asnETagURL = ""
		m.asnETagScope = etagScope{}
		m.asnETagStamp = fileStamp{}
	}
	wasConfigured := m.status.Configured
	nowConfigured := cfg.CountryDBPath != "" || cfg.ASNDBPath != "" || cfg.AutoUpdate
	m.status.Configured = nowConfigured
	if !wasConfigured && nowConfigured {
		// #20358: Clear any prior removal convergence status when GeoIP is
		// freshly enabled or re-enabled so refresh-health metrics stay omitted
		// until a new load or refresh actually completes.
		m.status.LastRefresh = time.Time{}
		m.status.LastRefreshStatus = ""
		m.status.LastError = ""
	}
	m.status.AutoUpdateEnabled = cfg.AutoUpdate && autoErr == nil
	m.status.Provider = string(cfg.Provider)
	m.status.Interval = cfg.Interval
	m.mu.Unlock()

	var loadErr error
	if destErr != nil {
		loadErr = destErr
	} else if cfg.CountryDBPath != "" || cfg.ASNDBPath != "" {
		loadErr = m.ReloadFromDisk()
	} else if cfg.AutoUpdate {
		// #19709: Auto-update without explicit country-db/asn-db resolves
		// default destinations under StateDir. Load any existing downloaded
		// files on boot/reapply without wiping active tables or pushing an
		// empty snapshot when files have not yet been downloaded.
		if autoErr == nil {
			if cPath, aPath := activeLoadPaths(cfg); cPath != "" || aPath != "" {
				loadErr = m.ReloadFromDisk()
			}
		}
	} else {
		// Cleared config: only bump generation & notify dataplane if a DB was
		// previously loaded (avoid churn on unrelated commits when unconfigured),
		// or retry publishing a previously unacknowledged empty snapshot (#19818).
		m.mu.Lock()
		hadData := m.country != nil || m.asn != nil ||
			(m.snapshot != nil && (len(m.snapshot.CountryV4) > 0 || len(m.snapshot.CountryV6) > 0 ||
				len(m.snapshot.ASNV4) > 0 || len(m.snapshot.ASNV6) > 0))
		m.country = nil
		m.asn = nil
		m.countryStamp = fileStamp{}
		m.asnStamp = fileStamp{}
		m.status.CountryDB = nil
		m.status.ASNDB = nil
		m.status.Countries = 0
		m.status.ASNs = 0
		m.status.NetsCountryV4 = 0
		m.status.NetsCountryV6 = 0
		m.status.NetsASNV4 = 0
		m.status.NetsASNV6 = 0
		var empty *TableSnapshot
		if hadData {
			m.status.Generation++
			empty = &TableSnapshot{Generation: m.status.Generation}
			m.snapshot = empty
		}
		existingSnap := m.snapshot
		m.mu.Unlock()
		needDispatch := empty != nil ||
			(existingSnap != nil && existingSnap.Generation > 0 && m.AcknowledgedGeneration() < existingSnap.Generation)
		if !needDispatch {
			// #20358: Clear stale refresh outcome when unconfigured with no
			// pending empty-snapshot push (keep #19818 convergence status when
			// an empty snapshot is dispatched below).
			m.mu.Lock()
			m.status.LastRefresh = time.Time{}
			m.status.LastRefreshStatus = ""
			m.status.LastError = ""
			m.mu.Unlock()
		} else {
			if pushErr := m.dispatchSnapshotWithOutcome(nil); pushErr != nil {
				loadErr = pushErr
			} else {
				m.mu.Lock()
				m.status.LastRefresh = m.now()
				m.status.LastRefreshStatus = "ok"
				m.status.LastError = ""
				m.mu.Unlock()
			}
		}
	}

	if autoErr != nil {
		// #19814: diagnose legacy invalid auto-update configs (e.g. interval-only
		// with no provider/URLs) instead of silently scheduling a no-op timer.
		m.recordError(autoErr)
		if loadErr == nil {
			loadErr = autoErr
		}
	}

	if wantLoop && !keepLoop {
		m.startLoop(sched)
	}
	return loadErr
}

// Close stops background refresh goroutines and marks the manager closed so no
// subsequent ApplyConfig can start a new goroutine.
func (m *Manager) Close() {
	m.configMu.Lock()
	defer m.configMu.Unlock()

	m.loopMu.Lock()
	m.closed = true
	m.loopActive = false
	cancel := m.loopCancel
	done := m.loopDone
	m.loopCancel = nil
	m.loopDone = nil
	m.loopMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}

	m.mu.Lock()
	m.country = nil
	m.asn = nil
	m.countryStamp = fileStamp{}
	m.asnStamp = fileStamp{}
	m.mu.Unlock()
}

func resolveAutoPaths(cfg ManagerConfig) (countryPath, asnPath string) {
	countryPath = cfg.CountryDBPath
	asnPath = cfg.ASNDBPath
	if cfg.AutoUpdate && cfg.StateDir != "" {
		if countryPath == "" && (cfg.Provider != ProviderCustom || cfg.URL != "") {
			countryPath = filepath.Join(cfg.StateDir, DefaultFileName(DownloadRequest{Provider: cfg.Provider, ASN: false}))
		}
		if asnPath == "" && cfg.Provider != ProviderIPinfo && (cfg.Provider != ProviderCustom || cfg.ASNURL != "") {
			asnPath = filepath.Join(cfg.StateDir, DefaultFileName(DownloadRequest{Provider: cfg.Provider, ASN: true}))
		}
	}
	return countryPath, asnPath
}

// activeLoadPaths returns the country and ASN paths that ReloadFromDisk should
// open for cfg. Explicit paths are always returned (missing explicit paths
// fail reload); auto-update default paths under StateDir are included once the
// file exists on disk (#19709).
func activeLoadPaths(cfg ManagerConfig) (countryPath, asnPath string) {
	autoC, autoA := resolveAutoPaths(cfg)
	if cfg.CountryDBPath != "" {
		countryPath = cfg.CountryDBPath
	} else if autoC != "" && statFileStamp(autoC).valid {
		countryPath = autoC
	}
	if cfg.ASNDBPath != "" {
		asnPath = cfg.ASNDBPath
	} else if autoA != "" && statFileStamp(autoA).valid {
		asnPath = autoA
	}
	return countryPath, asnPath
}

func (m *Manager) needsReload() bool {
	m.mu.RLock()
	cfg := m.cfg
	prevCountry := m.country
	prevASN := m.asn
	prevCountryStamp := m.countryStamp
	prevASNStamp := m.asnStamp
	m.mu.RUnlock()

	cPath, aPath := activeLoadPaths(cfg)
	if cPath != "" {
		cStamp := statFileStamp(cPath)
		if prevCountry == nil || !cStamp.valid || cStamp != prevCountryStamp {
			return true
		}
	}
	if aPath != "" {
		aStamp := statFileStamp(aPath)
		if prevASN == nil || !aStamp.valid || aStamp != prevASNStamp {
			return true
		}
	}
	return false
}

// ReloadFromDisk opens and validates the configured country and ASN MMDB files,
// extracts their prefix tables, and atomically swaps the live state. If the
// configured files are unchanged on disk since the last successful load, this
// is a no-op. If opening or walking fails, the last-known-good state is
// preserved untouched.
func (m *Manager) ReloadFromDisk() error {
	_, err := m.reloadFromDisk(context.Background(), nil)
	return err
}

func (m *Manager) reloadFromDisk(ctx context.Context, partialErr error) (bool, error) {
	m.mu.RLock()
	cfg := m.cfg
	prevCountry := m.country
	prevASN := m.asn
	prevCountryStamp := m.countryStamp
	prevASNStamp := m.asnStamp
	m.mu.RUnlock()

	countryPath, asnPath := activeLoadPaths(cfg)
	if countryPath == "" && asnPath == "" {
		return false, nil
	}
	cStamp := statFileStamp(countryPath)
	aStamp := statFileStamp(asnPath)
	countryUnchanged := (countryPath == "" && prevCountry == nil) ||
		(countryPath != "" && prevCountry != nil && cStamp.valid && cStamp == prevCountryStamp)
	asnUnchanged := (asnPath == "" && (prevASN == nil || (prevASN == prevCountry && countryUnchanged))) ||
		(asnPath != "" && prevASN != nil && aStamp.valid && aStamp == prevASNStamp)
	if countryUnchanged && asnUnchanged {
		if partialErr != nil {
			m.mu.Lock()
			m.status.LastRefresh = time.Now().UTC()
			m.status.LastRefreshStatus = "partial"
			m.status.LastError = RedactURL(partialErr.Error())
			m.mu.Unlock()
		}
		return true, nil
	}

	var newCountry *DB
	var newASN *DB
	var err error

	if countryPath != "" {
		newCountry, err = Open(countryPath)
		if err != nil {
			m.recordError(err)
			return false, err
		}
		if !newCountry.Meta().Kind.Answers(KindCountry) {
			_ = newCountry.Close()
			err = fmt.Errorf("geoip country-db %s answers %s, not country", countryPath, newCountry.Meta().Kind)
			m.recordError(err)
			return false, err
		}
	}

	if asnPath != "" {
		if asnPath == countryPath && newCountry != nil && newCountry.Meta().Kind.Answers(KindASN) {
			newASN = newCountry
		} else {
			newASN, err = Open(asnPath)
			if err != nil {
				if newCountry != nil {
					_ = newCountry.Close()
				}
				m.recordError(err)
				return false, err
			}
			if !newASN.Meta().Kind.Answers(KindASN) {
				_ = newASN.Close()
				if newCountry != nil {
					_ = newCountry.Close()
				}
				err = fmt.Errorf("geoip asn-db %s answers %s, not asn", asnPath, newASN.Meta().Kind)
				m.recordError(err)
				return false, err
			}
		}
	} else if newCountry != nil && newCountry.Meta().Kind == KindBoth {
		// Combined file (e.g. IPinfo Lite) configured as country-db also answers ASN.
		newASN = newCountry
	}

	snap, countries, asns, err := buildTableSnapshotContext(ctx, newCountry, newASN)
	if err != nil {
		if newASN != nil && newASN != newCountry {
			_ = newASN.Close()
		}
		if newCountry != nil {
			_ = newCountry.Close()
		}
		m.recordError(err)
		return false, err
	}

	m.loopMu.Lock()
	closed := m.closed
	m.loopMu.Unlock()
	if closed {
		if newASN != nil && newASN != newCountry {
			_ = newASN.Close()
		}
		if newCountry != nil {
			_ = newCountry.Close()
		}
		return false, nil
	}

	m.mu.Lock()
	m.country = newCountry
	m.asn = newASN
	m.countryStamp = cStamp
	m.asnStamp = aStamp
	m.status.Generation++
	snap.Generation = m.status.Generation
	m.snapshot = snap
	m.status.ReloadCount++
	m.status.Countries = countries
	m.status.ASNs = asns
	m.status.NetsCountryV4 = len(snap.CountryV4)
	m.status.NetsCountryV6 = len(snap.CountryV6)
	m.status.NetsASNV4 = len(snap.ASNV4)
	m.status.NetsASNV6 = len(snap.ASNV6)
	m.status.LastRefresh = time.Now().UTC()
	// #19711: write partial status atomically under the same lock BEFORE
	// synchronous dataplane dispatch so concurrent readers/scrapes never see a
	// torn "ok" window when a companion product download failed.
	if partialErr != nil {
		m.status.LastRefreshStatus = "partial"
		m.status.LastError = RedactURL(partialErr.Error())
	} else {
		m.status.LastRefreshStatus = "ok"
		m.status.LastError = ""
	}
	if newCountry != nil {
		cm := newCountry.Meta()
		m.status.CountryDB = &cm
	} else {
		m.status.CountryDB = nil
	}
	if newASN != nil {
		am := newASN.Meta()
		m.status.ASNDB = &am
	} else {
		m.status.ASNDB = nil
	}
	m.mu.Unlock()

	// #19715/#19818: surface real helper push failures while keeping the loaded
	// snapshot intact; ErrSyncDeferred means the helper is not running yet and
	// replayPendingGeoIPLocked will deliver it once started.
	if pushErr := m.dispatchSnapshotWithOutcome(partialErr); pushErr != nil {
		return true, pushErr
	}
	return true, nil
}

// RefreshNow triggers an immediate auto-update download cycle (respecting ETag
// and preserving last-known-good on error) and reloads from disk if updated.
func (m *Manager) RefreshNow(ctx context.Context) error {
	if err := m.acquireRefresh(ctx); err != nil {
		return err
	}
	defer m.releaseRefresh()

	m.mu.RLock()
	cfg := m.cfg
	cETag := m.countryETag
	cETagURL := m.countryETagURL
	cETagScope := m.countryETagScope
	cETagStamp := m.countryETagStamp
	aETag := m.asnETag
	aETagURL := m.asnETagURL
	aETagScope := m.asnETagScope
	aETagStamp := m.asnETagStamp
	m.mu.RUnlock()

	if !cfg.AutoUpdate {
		return nil
	}
	if err := validateAutoUpdateSource(cfg); err != nil {
		m.recordError(err)
		return err
	}

	now := m.now()
	changed := false
	var firstErr error

	countryDest, asnDest := resolveAutoPaths(cfg)
	willDownloadCountry := countryDest != "" && (cfg.Provider != ProviderCustom || cfg.URL != "")
	willDownloadASN := cfg.Provider != ProviderIPinfo && asnDest != "" && (cfg.Provider != ProviderCustom || cfg.ASNURL != "")
	// #19714: refuse before network/file mutation if two independent downloads
	// resolve (even via relative paths or symlinks) to the same destination.
	if willDownloadCountry && willDownloadASN && canonicalGeoIPPath(countryDest) == canonicalGeoIPPath(asnDest) {
		err := fmt.Errorf("country-db and asn-db resolve to the same download destination %q", filepath.Clean(countryDest))
		m.recordError(err)
		return err
	}
	cScope := etagScope{provider: cfg.Provider, url: cfg.URL, dest: cleanPathOrEmpty(countryDest), expectedSHA256: cfg.ExpectedSHA256}
	cCurStamp := statFileStamp(countryDest)
	if cETagScope != cScope || !cCurStamp.valid || cCurStamp != cETagStamp {
		cETag = ""
		cETagURL = ""
	}
	aScope := etagScope{provider: cfg.Provider, url: cfg.ASNURL, dest: cleanPathOrEmpty(asnDest), expectedSHA256: cfg.ASNSHA256}
	aCurStamp := statFileStamp(asnDest)
	if aETagScope != aScope || !aCurStamp.valid || aCurStamp != aETagStamp {
		aETag = ""
		aETagURL = ""
	}
	type pendingETag struct {
		update bool
		etag   string
		url    string
		scope  etagScope
		stamp  fileStamp
	}
	var pendCountry, pendASN pendingETag
	commitETags := func() {
		if !pendCountry.update && !pendASN.update {
			return
		}
		m.mu.Lock()
		if pendCountry.update {
			if pendCountry.etag != "" {
				m.countryETag = pendCountry.etag
				m.countryETagURL = pendCountry.url
				m.countryETagScope = pendCountry.scope
				m.countryETagStamp = pendCountry.stamp
			} else {
				// #19710: HTTP 200 without an ETag (whether bytes changed or
				// matched) must clear stale cached ETag so future refreshes do
				// not send an obsolete validator.
				m.countryETag = ""
				m.countryETagURL = ""
				m.countryETagScope = etagScope{}
				m.countryETagStamp = fileStamp{}
			}
		}
		if pendASN.update {
			if pendASN.etag != "" {
				m.asnETag = pendASN.etag
				m.asnETagURL = pendASN.url
				m.asnETagScope = pendASN.scope
				m.asnETagStamp = pendASN.stamp
			} else {
				m.asnETag = ""
				m.asnETagURL = ""
				m.asnETagScope = etagScope{}
				m.asnETagStamp = fileStamp{}
			}
		}
		m.mu.Unlock()
	}

	if willDownloadCountry {
		res, err := DownloadWithFallback(ctx, DownloadRequest{
			Provider:       cfg.Provider,
			URL:            cfg.URL,
			ASN:            false,
			Token:          cfg.Token,
			Dest:           filepath.Clean(countryDest),
			ETag:           cETag,
			ETagURL:        cETagURL,
			ExpectedSHA256: cfg.ExpectedSHA256,
			Now:            now,
		})
		if err != nil {
			firstErr = err
		} else {
			newStamp := statFileStamp(countryDest)
			// #20045: On confirmed 304 / identical-SHA up-to-date verification,
			// refresh on-disk mtime so subsequent restarts see the confirmed
			// freshness age instead of re-downloading immediately. Preserve
			// m.countryStamp when already loaded from the same file so
			// needsReload() does not trigger a redundant reload.
			if res.NotModified && newStamp.valid && os.Chtimes(countryDest, now, now) == nil {
				if updated := statFileStamp(countryDest); updated.valid {
					m.mu.Lock()
					if m.countryStamp == cCurStamp {
						m.countryStamp = updated
					}
					if m.asn == m.country && m.asnStamp == cCurStamp {
						m.asnStamp = updated
					}
					m.mu.Unlock()
					newStamp = updated
				}
			}
			// #20046: Stage ETag update and commit only after reloadFromDisk
			// confirms the downloaded file loads cleanly.
			pendCountry = pendingETag{
				update: true,
				etag:   res.ETag,
				url:    res.URL,
				scope:  cScope,
				stamp:  newStamp,
			}
			if !res.NotModified {
				changed = true
			}
		}
	}

	// IPinfo Lite carries both country and ASN in one file; skip separate ASN fetch.
	if cfg.Provider != ProviderIPinfo {
		if asnDest != "" && (cfg.Provider != ProviderCustom || cfg.ASNURL != "") {
			res, err := DownloadWithFallback(ctx, DownloadRequest{
				Provider:       cfg.Provider,
				URL:            cfg.ASNURL,
				ASN:            true,
				Token:          cfg.Token,
				Dest:           filepath.Clean(asnDest),
				ETag:           aETag,
				ETagURL:        aETagURL,
				ExpectedSHA256: cfg.ASNSHA256,
				Now:            now,
			})
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				newStamp := statFileStamp(asnDest)
				if res.NotModified && newStamp.valid && os.Chtimes(asnDest, now, now) == nil {
					if updated := statFileStamp(asnDest); updated.valid {
						m.mu.Lock()
						if m.asnStamp == aCurStamp {
							m.asnStamp = updated
						}
						m.mu.Unlock()
						newStamp = updated
					}
				}
				pendASN = pendingETag{
					update: true,
					etag:   res.ETag,
					url:    res.URL,
					scope:  aScope,
					stamp:  newStamp,
				}
				if !res.NotModified {
					changed = true
				}
			}
		}
	}

	if changed || m.needsReload() {
		loaded, err := m.reloadFromDisk(ctx, firstErr)
		if loaded {
			commitETags()
		}
		if err != nil {
			if firstErr != nil {
				return firstErr
			}
			return err
		}
	} else if firstErr != nil {
		commitETags()
		m.recordError(firstErr)
		return firstErr
	} else {
		commitETags()
		// #19715: even when disk/HTTP bytes are unchanged, retry pushing the
		// latest snapshot if the dataplane has not yet acknowledged it.
		m.mu.RLock()
		pendingSnap := m.snapshot
		m.mu.RUnlock()
		if pendingSnap != nil && m.AcknowledgedGeneration() < pendingSnap.Generation {
			if err := m.dispatchSnapshotWithOutcome(nil); err != nil {
				return err
			}
		}
		m.mu.Lock()
		m.status.LastRefresh = m.now()
		m.status.LastRefreshStatus = "up-to-date"
		m.status.LastError = ""
		m.mu.Unlock()
	}
	return firstErr
}

// Snapshot returns the latest compiled TableSnapshot (nil if never loaded).
func (m *Manager) Snapshot() *TableSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snapshot
}

// Status returns a copy of the current GeoIP status.
func (m *Manager) Status() Status {
	m.mu.RLock()
	st := m.status
	if st.CountryDB != nil {
		cp := *st.CountryDB
		st.CountryDB = &cp
	}
	if st.ASNDB != nil {
		cp := *st.ASNDB
		st.ASNDB = &cp
	}
	m.mu.RUnlock()

	hs := m.currentHelperState()
	st.AcknowledgedGeneration = hs.AcknowledgedGeneration
	st.HelperNetsCountryV4 = hs.Counts.CountryV4
	st.HelperNetsCountryV6 = hs.Counts.CountryV6
	st.HelperNetsASNV4 = hs.Counts.ASNV4
	st.HelperNetsASNV6 = hs.Counts.ASNV6
	return st
}

// Lookup queries the currently loaded databases for ip (used by CLI
// `show services geoip lookup <ip>`), matching LookupView and dataplane
// transition-address fallback semantics (#20274).
func (m *Manager) Lookup(ip netip.Addr) LookupResult {
	m.mu.RLock()
	cDB := m.country
	aDB := m.asn
	m.mu.RUnlock()

	return lookupDBsWithTransitionFallback(cDB, aDB, ip)
}

func (m *Manager) recordError(err error) {
	m.mu.Lock()
	m.status.LastRefresh = time.Now().UTC()
	m.status.LastRefreshStatus = "error"
	m.status.LastError = RedactURL(err.Error())
	m.mu.Unlock()
}

const (
	geoIPRetryBaseDelay = 30 * time.Second
	geoIPRetryMaxDelay  = 15 * time.Minute
)

func requiredAutoDestinations(cfg ManagerConfig) []string {
	if !cfg.AutoUpdate {
		return nil
	}
	countryDest, asnDest := resolveAutoPaths(cfg)
	var dests []string
	if countryDest != "" && (cfg.Provider != ProviderCustom || cfg.URL != "") {
		dests = append(dests, countryDest)
	}
	if cfg.Provider != ProviderIPinfo && asnDest != "" && (cfg.Provider != ProviderCustom || cfg.ASNURL != "") {
		dests = append(dests, asnDest)
	}
	return dests
}

// autoRefreshDue inspects required auto-update destinations against now and
// cfg.Interval. It returns dueNow=true if any required destination is missing
// or older than cfg.Interval, or otherwise the shortest remaining duration
// until the oldest destination becomes due (#20045).
func autoRefreshDue(cfg ManagerConfig, now time.Time) (dueNow bool, nextDue time.Duration) {
	dests := requiredAutoDestinations(cfg)
	if len(dests) == 0 || cfg.Interval <= 0 {
		return false, 0
	}
	minRem := cfg.Interval
	for _, dest := range dests {
		st, err := os.Stat(dest)
		if err != nil {
			return true, 0
		}
		age := now.Sub(st.ModTime().UTC())
		if age >= cfg.Interval {
			return true, 0
		}
		if age > 0 {
			if rem := cfg.Interval - age; rem < minRem {
				minRem = rem
			}
		}
	}
	return false, minRem
}

func nextGeoIPRetryDelay(prev, interval time.Duration, addJitter bool) time.Duration {
	maxDelay := geoIPRetryMaxDelay
	if interval > 0 && interval < maxDelay {
		maxDelay = interval
	}
	base := geoIPRetryBaseDelay
	if base > maxDelay {
		base = maxDelay
	}
	d := base
	if prev > 0 {
		d = prev * 2
		if d > maxDelay {
			d = maxDelay
		}
	}
	if addJitter && d > 0 {
		jitterSpan := d / 5
		if jitterSpan > 0 {
			d += time.Duration(rand.Int64N(int64(jitterSpan) + 1))
			if d > maxDelay {
				d = maxDelay
			}
		}
	}
	return d
}

func (m *Manager) startLoop(sched refreshScheduleConfig) {
	for {
		m.loopMu.Lock()
		if m.closed {
			m.loopMu.Unlock()
			return
		}
		if m.loopCancel != nil {
			oldCancel := m.loopCancel
			oldDone := m.loopDone
			m.loopActive = false
			m.loopCancel = nil
			m.loopDone = nil
			m.loopMu.Unlock()
			oldCancel()
			<-oldDone
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		m.loopActive = true
		m.loopSched = sched
		m.loopCancel = cancel
		m.loopDone = done
		tickerFactory := m.newTicker
		timerFactory := m.newTimer
		m.loopMu.Unlock()

		go func() {
			defer close(done)
			var ch <-chan time.Time
			var stopTicker func()
			resetTicker := func() {
				if stopTicker != nil {
					stopTicker()
					stopTicker = nil
				}
				if tickerFactory != nil {
					ch, stopTicker = tickerFactory(sched.Interval)
				} else {
					t := time.NewTicker(sched.Interval)
					ch, stopTicker = t.C, t.Stop
				}
			}
			resetTicker()
			defer func() {
				if stopTicker != nil {
					stopTicker()
				}
			}()

			var oneShotCh <-chan time.Time
			var stopOneShot func()
			disarmOneShot := func() {
				if stopOneShot != nil {
					stopOneShot()
					stopOneShot = nil
				}
				oneShotCh = nil
			}
			defer disarmOneShot()

			armOneShot := func(d time.Duration) {
				disarmOneShot()
				if d <= 0 {
					return
				}
				if timerFactory != nil {
					oneShotCh, stopOneShot = timerFactory(d)
					return
				}
				t := time.NewTimer(d)
				oneShotCh = t.C
				stopOneShot = func() {
					if !t.Stop() {
						select {
						case <-t.C:
						default:
						}
					}
				}
			}

			var retryDelay time.Duration
			runRefresh := func() {
				if ctx.Err() != nil {
					return
				}
				err := m.RefreshNow(ctx)
				if err == nil {
					retryDelay = 0
					disarmOneShot()
					return
				}
				if ctx.Err() != nil {
					return
				}
				m.mu.RLock()
				curCfg := m.cfg
				m.mu.RUnlock()
				if stillDue, _ := autoRefreshDue(curCfg, m.now()); stillDue {
					retryDelay = nextGeoIPRetryDelay(retryDelay, sched.Interval, timerFactory == nil)
					armOneShot(retryDelay)
				} else {
					retryDelay = 0
					disarmOneShot()
				}
			}

			// #20045: On loop startup, fetch immediately if any required
			// destination is missing or overdue, or arm a remaining-age timer
			// so restarts do not push out an already-aged DB by a full interval.
			m.mu.RLock()
			initCfg := m.cfg
			m.mu.RUnlock()
			dueNow, nextDue := autoRefreshDue(initCfg, m.now())
			if dueNow {
				runRefresh()
			} else if nextDue > 0 && nextDue < sched.Interval {
				armOneShot(nextDue)
			}

			for {
				select {
				case <-ctx.Done():
					return
				case <-ch:
					runRefresh()
				case <-oneShotCh:
					disarmOneShot()
					runRefresh()
					// #20045: Reset periodic ticker after catch-up/retry so a
					// duplicate refresh does not fire at the old T+Interval.
					resetTicker()
				}
			}
		}()
		return
	}
}

func (m *Manager) stopLoop() {
	m.loopMu.Lock()
	cancel := m.loopCancel
	done := m.loopDone
	m.loopActive = false
	m.loopCancel = nil
	m.loopDone = nil
	m.loopMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func buildTableSnapshot(countryDB, asnDB *DB) (*TableSnapshot, int, int, error) {
	return buildTableSnapshotContext(context.Background(), countryDB, asnDB)
}

func buildTableSnapshotContext(ctx context.Context, countryDB, asnDB *DB) (*TableSnapshot, int, int, error) {
	snap := &TableSnapshot{}
	countrySeen := make(map[CountryCode]struct{}, 256)
	asnSeen := make(map[uint32]struct{}, 1024)

	if countryDB != nil {
		err := countryDB.EachCountryContext(ctx, func(p netip.Prefix, cc CountryCode) {
			countrySeen[cc] = struct{}{}
			entry := CountryPrefixEntry{Prefix: p.String(), Country: cc.String()}
			if p.Addr().Is4() {
				snap.CountryV4 = append(snap.CountryV4, entry)
			} else {
				snap.CountryV6 = append(snap.CountryV6, entry)
			}
		})
		if err != nil {
			return nil, 0, 0, err
		}
		if len(snap.CountryV4) == 0 && len(snap.CountryV6) == 0 {
			return nil, 0, 0, fmt.Errorf("geoip country database %q contains no usable country records", countryDB.Meta().Type)
		}
	}
	if asnDB != nil {
		err := asnDB.EachASNContext(ctx, func(p netip.Prefix, asn uint32) {
			asnSeen[asn] = struct{}{}
			entry := ASNPrefixEntry{Prefix: p.String(), ASN: asn}
			if p.Addr().Is4() {
				snap.ASNV4 = append(snap.ASNV4, entry)
			} else {
				snap.ASNV6 = append(snap.ASNV6, entry)
			}
		})
		if err != nil {
			return nil, 0, 0, err
		}
		if len(snap.ASNV4) == 0 && len(snap.ASNV6) == 0 {
			return nil, 0, 0, fmt.Errorf("geoip ASN database %q contains no usable ASN records", asnDB.Meta().Type)
		}
	}
	return snap, len(countrySeen), len(asnSeen), nil
}
