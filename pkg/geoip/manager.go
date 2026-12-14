package geoip

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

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

// Status describes the live GeoIP manager state for CLI and metrics.
type Status struct {
	Configured        bool
	CountryDB         *Meta
	ASNDB             *Meta
	Generation        uint64
	Countries         int
	ASNs              int
	NetsCountryV4     int
	NetsCountryV6     int
	NetsASNV4         int
	NetsASNV6         int
	AutoUpdateEnabled bool
	Provider          string
	Interval          time.Duration
	LastRefresh       time.Time
	LastRefreshStatus string
	LastError         string
	ReloadCount       uint64
}

type etagScope struct {
	provider Provider
	url      string
	dest     string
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
	countryETagScope etagScope
	asnETag          string
	asnETagScope     etagScope

	onUpdate    func(*TableSnapshot)
	onUpdateErr func(*TableSnapshot) error
	ackedGen    uint64

	// newTicker is an injectable timer seam for deterministic scheduler tests
	// (#19708); nil uses time.NewTicker.
	newTicker func(time.Duration) (<-chan time.Time, func())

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
		onUpdate: onUpdate,
	}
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

// AcknowledgedGeneration returns the latest TableSnapshot generation
// acknowledged by the onUpdateChecked callback (or equal to loaded Generation
// when only an unchecked callback is installed) (#19715).
func (m *Manager) AcknowledgedGeneration() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ackedGen
}

func (m *Manager) dispatchSnapshot(snap *TableSnapshot) error {
	if snap == nil {
		return nil
	}
	m.mu.RLock()
	cbErr := m.onUpdateErr
	cb := m.onUpdate
	m.mu.RUnlock()
	if cbErr != nil {
		if err := cbErr(snap); err != nil {
			return err
		}
		m.mu.Lock()
		if snap.Generation > m.ackedGen {
			m.ackedGen = snap.Generation
		}
		m.mu.Unlock()
		return nil
	}
	if cb != nil {
		cb(snap)
	}
	m.mu.Lock()
	if snap.Generation > m.ackedGen {
		m.ackedGen = snap.Generation
	}
	m.mu.Unlock()
	return nil
}

// ApplyConfig reconciles the Manager against cfg: loads configured local DB
// files (preserving last-known-good on error if a DB was already loaded), and
// starts or stops the auto-update refresh goroutine. No-ops cleanly when GeoIP
// is unconfigured and already empty, or when already closed.
func (m *Manager) ApplyConfig(cfg ManagerConfig) error {
	sched := scheduleConfigOf(cfg)
	wantLoop := cfg.AutoUpdate && cfg.Interval > 0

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
	newCScope := etagScope{provider: cfg.Provider, url: cfg.URL, dest: newCPath}
	newAScope := etagScope{provider: cfg.Provider, url: cfg.ASNURL, dest: newAPath}
	m.mu.Lock()
	m.cfg = cfg
	if m.countryETagScope != newCScope {
		m.countryETag = ""
		m.countryETagScope = etagScope{}
	}
	if m.asnETagScope != newAScope {
		m.asnETag = ""
		m.asnETagScope = etagScope{}
	}
	m.status.Configured = cfg.CountryDBPath != "" || cfg.ASNDBPath != "" || cfg.AutoUpdate
	m.status.AutoUpdateEnabled = cfg.AutoUpdate
	m.status.Provider = string(cfg.Provider)
	m.status.Interval = cfg.Interval
	m.mu.Unlock()

	var loadErr error
	if cfg.CountryDBPath != "" || cfg.ASNDBPath != "" {
		loadErr = m.ReloadFromDisk()
	} else if cfg.AutoUpdate {
		// #19709: Auto-update without explicit country-db/asn-db resolves
		// default destinations under StateDir. Load any existing downloaded
		// files on boot/reapply without wiping active tables or pushing an
		// empty snapshot when files have not yet been downloaded.
		if cPath, aPath := activeLoadPaths(cfg); cPath != "" || aPath != "" {
			loadErr = m.ReloadFromDisk()
		}
	} else {
		// Cleared config: only bump generation & notify dataplane if a DB was
		// previously loaded (avoid churn on unrelated commits when unconfigured).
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
		m.mu.Unlock()
		if empty != nil {
			_ = m.dispatchSnapshot(empty)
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
	m.mu.RLock()
	cfg := m.cfg
	prevCountry := m.country
	prevASN := m.asn
	prevCountryStamp := m.countryStamp
	prevASNStamp := m.asnStamp
	m.mu.RUnlock()

	countryPath, asnPath := activeLoadPaths(cfg)
	if countryPath == "" && asnPath == "" {
		return nil
	}
	cStamp := statFileStamp(countryPath)
	aStamp := statFileStamp(asnPath)
	countryUnchanged := (countryPath == "" && prevCountry == nil) ||
		(countryPath != "" && prevCountry != nil && cStamp.valid && cStamp == prevCountryStamp)
	asnUnchanged := (asnPath == "" && (prevASN == nil || (prevASN == prevCountry && countryUnchanged))) ||
		(asnPath != "" && prevASN != nil && aStamp.valid && aStamp == prevASNStamp)
	if countryUnchanged && asnUnchanged {
		return nil
	}

	var newCountry *DB
	var newASN *DB
	var err error

	if countryPath != "" {
		newCountry, err = Open(countryPath)
		if err != nil {
			m.recordError(err)
			return err
		}
		if !newCountry.Meta().Kind.Answers(KindCountry) {
			_ = newCountry.Close()
			err = fmt.Errorf("geoip country-db %s answers %s, not country", countryPath, newCountry.Meta().Kind)
			m.recordError(err)
			return err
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
				return err
			}
			if !newASN.Meta().Kind.Answers(KindASN) {
				_ = newASN.Close()
				if newCountry != nil {
					_ = newCountry.Close()
				}
				err = fmt.Errorf("geoip asn-db %s answers %s, not asn", asnPath, newASN.Meta().Kind)
				m.recordError(err)
				return err
			}
		}
	} else if newCountry != nil && newCountry.Meta().Kind == KindBoth {
		// Combined file (e.g. IPinfo Lite) configured as country-db also answers ASN.
		newASN = newCountry
	}

	snap, countries, asns, err := buildTableSnapshot(newCountry, newASN)
	if err != nil {
		if newASN != nil && newASN != newCountry {
			_ = newASN.Close()
		}
		if newCountry != nil {
			_ = newCountry.Close()
		}
		m.recordError(err)
		return err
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
	m.status.LastRefreshStatus = "ok"
	m.status.LastError = ""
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

	_ = m.dispatchSnapshot(snap)
	return nil
}

// RefreshNow triggers an immediate auto-update download cycle (respecting ETag
// and preserving last-known-good on error) and reloads from disk if updated.
func (m *Manager) RefreshNow(ctx context.Context) error {
	m.mu.RLock()
	cfg := m.cfg
	cETag := m.countryETag
	cETagScope := m.countryETagScope
	aETag := m.asnETag
	aETagScope := m.asnETagScope
	m.mu.RUnlock()

	if !cfg.AutoUpdate {
		return nil
	}
	if cfg.Provider == ProviderCustom && cfg.URL == "" && cfg.ASNURL == "" {
		err := fmt.Errorf("custom provider requires at least one of url or asn-url")
		m.recordError(err)
		return err
	}
	if cfg.Provider == "" && cfg.URL == "" && cfg.ASNURL == "" {
		return nil
	}

	changed := false
	var firstErr error

	countryDest, asnDest := resolveAutoPaths(cfg)
	willDownloadCountry := countryDest != "" && (cfg.Provider != ProviderCustom || cfg.URL != "")
	willDownloadASN := cfg.Provider != ProviderIPinfo && asnDest != "" && (cfg.Provider != ProviderCustom || cfg.ASNURL != "")
	// #19714: refuse before network/file mutation if two independent downloads
	// resolve to the same destination path.
	if willDownloadCountry && willDownloadASN && filepath.Clean(countryDest) == filepath.Clean(asnDest) {
		err := fmt.Errorf("country-db and asn-db resolve to the same download destination %q", filepath.Clean(countryDest))
		m.recordError(err)
		return err
	}
	cScope := etagScope{provider: cfg.Provider, url: cfg.URL, dest: countryDest}
	if cETagScope != cScope || !statFileStamp(countryDest).valid {
		cETag = ""
	}
	aScope := etagScope{provider: cfg.Provider, url: cfg.ASNURL, dest: asnDest}
	if aETagScope != aScope || !statFileStamp(asnDest).valid {
		aETag = ""
	}
	if willDownloadCountry {
		res, err := DownloadWithFallback(ctx, DownloadRequest{
			Provider:       cfg.Provider,
			URL:            cfg.URL,
			ASN:            false,
			Token:          cfg.Token,
			Dest:           countryDest,
			ETag:           cETag,
			ExpectedSHA256: cfg.ExpectedSHA256,
		})
		if err != nil {
			firstErr = err
		} else {
			m.mu.Lock()
			if res.ETag != "" {
				m.countryETag = res.ETag
				m.countryETagScope = cScope
			}
			m.mu.Unlock()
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
				Dest:           asnDest,
				ETag:           aETag,
				ExpectedSHA256: cfg.ASNSHA256,
			})
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				m.mu.Lock()
				if res.ETag != "" {
					m.asnETag = res.ETag
					m.asnETagScope = aScope
				}
				m.mu.Unlock()
				if !res.NotModified {
					changed = true
				}
			}
		}
	}

	if changed || m.needsReload() {
		if err := m.ReloadFromDisk(); err != nil {
			return err
		}
		// #19711: ReloadFromDisk succeeded for the updated dataset, but if the
		// companion product's download failed, preserve the partial failure in
		// published status so scheduled refreshes never mask a stale product as
		// "ok" (and Prometheus xpf_geoip_last_refresh_success reports 0).
		if firstErr != nil {
			m.mu.Lock()
			m.status.LastRefresh = time.Now().UTC()
			m.status.LastRefreshStatus = "partial"
			m.status.LastError = RedactURL(firstErr.Error())
			m.mu.Unlock()
		}
	} else if firstErr != nil {
		m.recordError(firstErr)
		return firstErr
	} else {
		// #19715: even when disk/HTTP bytes are unchanged, retry pushing the
		// latest snapshot if the dataplane has not yet acknowledged it.
		m.mu.RLock()
		pendingSnap := m.snapshot
		needsAck := pendingSnap != nil && m.ackedGen < pendingSnap.Generation
		m.mu.RUnlock()
		if needsAck {
			if err := m.dispatchSnapshot(pendingSnap); err != nil {
				m.recordError(err)
				return err
			}
		}
		m.mu.Lock()
		m.status.LastRefresh = time.Now().UTC()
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
	defer m.mu.RUnlock()
	st := m.status
	if st.CountryDB != nil {
		cp := *st.CountryDB
		st.CountryDB = &cp
	}
	if st.ASNDB != nil {
		cp := *st.ASNDB
		st.ASNDB = &cp
	}
	return st
}

// Lookup queries the currently loaded databases for ip (used by CLI
// `show services geoip lookup <ip>`).
func (m *Manager) Lookup(ip netip.Addr) LookupResult {
	m.mu.RLock()
	cDB := m.country
	aDB := m.asn
	m.mu.RUnlock()

	res := LookupResult{IP: ip}
	if cDB != nil {
		cc, pfx := cDB.LookupCountry(ip)
		if cc != CountryUnknown {
			res.Country = cc
			res.CountryNet = pfx
			res.FoundCountry = true
		}
	}
	if aDB != nil {
		asn, org, pfx := aDB.LookupASN(ip)
		if asn != 0 {
			res.ASN = asn
			res.ASOrg = org
			res.ASNNet = pfx
			res.FoundASN = true
		}
	}
	return res
}

func (m *Manager) recordError(err error) {
	m.mu.Lock()
	m.status.LastRefresh = time.Now().UTC()
	m.status.LastRefreshStatus = "error"
	m.status.LastError = RedactURL(err.Error())
	m.mu.Unlock()
}

func (m *Manager) startLoop(sched refreshScheduleConfig) {
	m.loopMu.Lock()
	defer m.loopMu.Unlock()
	if m.closed {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.loopActive = true
	m.loopSched = sched
	m.loopCancel = cancel
	m.loopDone = done
	tickerFactory := m.newTicker
	go func() {
		defer close(done)
		var ch <-chan time.Time
		var stop func()
		if tickerFactory != nil {
			ch, stop = tickerFactory(sched.Interval)
		} else {
			t := time.NewTicker(sched.Interval)
			ch, stop = t.C, t.Stop
		}
		defer stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				_ = m.RefreshNow(ctx)
			}
		}
	}()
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
	snap := &TableSnapshot{}
	countrySeen := make(map[CountryCode]struct{}, 256)
	asnSeen := make(map[uint32]struct{}, 1024)

	if countryDB != nil {
		err := countryDB.EachCountry(func(p netip.Prefix, cc CountryCode) {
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
	}
	if asnDB != nil {
		err := asnDB.EachASN(func(p netip.Prefix, asn uint32) {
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
	}
	return snap, len(countrySeen), len(asnSeen), nil
}
