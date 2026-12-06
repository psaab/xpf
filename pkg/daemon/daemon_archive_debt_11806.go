package daemon

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sort"
	"sync"
	"time"
)

// archiveSiteLane tracks per-site single-flight execution, coalesced follow-up
// work, in-flight cancellation, and consecutive-failure backoff (#19264).
// Keeping at most one active worker per site preserves per-site upload ordering
// (never allowing an older snapshot to overwrite a newer one on the same remote
// filename) without letting a black-holed site stall healthy sites or pile up
// unbounded queued goroutines.
type archiveSiteLane struct {
	running        bool
	pending        bool
	pendingCtx     context.Context
	cancelInFlight context.CancelFunc
	consecFailures uint32
	lastFailureAt  time.Time
}

// remoteArchiveDebt retains only the sites still owed a copy of the current
// config. Starting a newer attempt replaces the prior site's debt; results
// from older asynchronous uploads cannot discharge or re-arm the newer copy.
type remoteArchiveDebt struct {
	mu         sync.Mutex
	generation uint64
	siteGen    map[string]uint64
	pending    map[string]struct{}
	failures   uint64
	lanes      map[string]*archiveSiteLane
	stopped    bool
	workers    sync.WaitGroup
}

func (d *remoteArchiveDebt) laneLocked(site string) *archiveSiteLane {
	if d.lanes == nil {
		d.lanes = make(map[string]*archiveSiteLane)
	}
	lane := d.lanes[site]
	if lane == nil {
		lane = &archiveSiteLane{}
		d.lanes[site] = lane
	}
	return lane
}

func (d *remoteArchiveDebt) beginSiteLocked(site string) uint64 {
	d.generation++
	gen := d.generation
	if d.pending == nil {
		d.pending = make(map[string]struct{})
	}
	if d.siteGen == nil {
		d.siteGen = make(map[string]uint64)
	}
	d.pending[site] = struct{}{}
	d.siteGen[site] = gen
	return gen
}

func (d *remoteArchiveDebt) begin(sites []string) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.generation++
	gen := d.generation
	if d.siteGen == nil {
		d.siteGen = make(map[string]uint64, len(sites))
	}
	d.pending = make(map[string]struct{}, len(sites))
	for _, site := range sites {
		d.pending[site] = struct{}{}
		d.siteGen[site] = gen
	}
	return gen
}

func (d *remoteArchiveDebt) record(generation uint64, site string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	stale := d.siteGen[site] != generation
	// Intentional cancellation of a withdrawn/superseded attempt is not an
	// upload failure (#19264).
	if err != nil && !(stale && errors.Is(err, context.Canceled)) {
		d.failures++
	}
	if stale {
		return
	}
	if err == nil {
		delete(d.pending, site)
		if lane := d.lanes[site]; lane != nil {
			lane.consecFailures = 0
			lane.lastFailureAt = time.Time{}
		}
		return
	}
	if d.pending == nil {
		d.pending = make(map[string]struct{})
	}
	d.pending[site] = struct{}{}
	lane := d.laneLocked(site)
	if lane.consecFailures < math.MaxUint32 {
		lane.consecFailures++
	}
	lane.lastFailureAt = time.Now()
}

// retain drops debt and queued follow-up work for sites no longer configured
// while preserving outstanding obligations for sites that remain. Unchanged
// membership keeps each retained site's generation stable so an in-flight
// success can still discharge its debt. Any in-flight transfers for withdrawn
// sites are returned as cancel funcs for the caller to invoke outside mu.
func (d *remoteArchiveDebt) retain(sites []string) []context.CancelFunc {
	d.mu.Lock()
	defer d.mu.Unlock()
	keep := make(map[string]struct{}, len(sites))
	for _, site := range sites {
		keep[site] = struct{}{}
	}
	var cancels []context.CancelFunc
	for site := range d.pending {
		if _, configured := keep[site]; !configured {
			delete(d.pending, site)
			if lane := d.lanes[site]; lane != nil && lane.running {
				d.generation++
				if d.siteGen == nil {
					d.siteGen = make(map[string]uint64)
				}
				d.siteGen[site] = d.generation
			} else {
				delete(d.siteGen, site)
			}
		}
	}
	if len(d.pending) == 0 {
		d.pending = nil
	}
	for site, lane := range d.lanes {
		if _, configured := keep[site]; configured {
			continue
		}
		lane.pending = false
		lane.pendingCtx = nil
		lane.consecFailures = 0
		lane.lastFailureAt = time.Time{}
		if lane.running {
			d.generation++
			if d.siteGen == nil {
				d.siteGen = make(map[string]uint64)
			}
			d.siteGen[site] = d.generation
			if lane.cancelInFlight != nil {
				cancels = append(cancels, lane.cancelInFlight)
			}
		} else {
			delete(d.lanes, site)
			delete(d.siteGen, site)
		}
	}
	return cancels
}

func (d *remoteArchiveDebt) cancelAllInFlight() []context.CancelFunc {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = true
	var cancels []context.CancelFunc
	for site, lane := range d.lanes {
		lane.pending = false
		lane.pendingCtx = nil
		if lane.running {
			// Bump siteGen so a worker that has not yet stored cancelInFlight
			// bails before launching scp/transfer (#19264).
			d.generation++
			if d.siteGen == nil {
				d.siteGen = make(map[string]uint64)
			}
			d.siteGen[site] = d.generation
			if lane.cancelInFlight != nil {
				cancels = append(cancels, lane.cancelInFlight)
			}
		}
	}
	return cancels
}

func (d *remoteArchiveDebt) waitWorkersTimeout(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		d.workers.Wait()
		close(done)
	}()
	if timeout <= 0 {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func (d *remoteArchiveDebt) hasPending() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.pending) > 0
}

func (d *remoteArchiveDebt) sites() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.pending) == 0 {
		return nil
	}
	sites := make([]string, 0, len(d.pending))
	for site := range d.pending {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	return sites
}

// archiveRetryBackoff returns the minimum cooldown after a failure before the
// debt-reassert loop retries the same site again (#19264). The first failure
// retries on the next tick (0 cooldown); consecutive failures back off
// exponentially in multiples of interval (2x, 4x, 8x, capped at 16x) so a
// black-holed site does not stay continuously in-flight.
func archiveRetryBackoff(consecFailures uint32, interval time.Duration) time.Duration {
	if consecFailures <= 1 || interval <= 0 {
		return 0
	}
	shift := consecFailures - 1
	if shift > 4 {
		shift = 4
	}
	mult := time.Duration(1 << shift)
	if interval > math.MaxInt64/mult {
		return time.Duration(math.MaxInt64)
	}
	return interval * mult
}

var remoteArchiveDebtReassertInterval = 30 * time.Second

// remoteArchiveDebtReassertLoop retries transfer-on-commit-only failures; the
// periodic timer remains an additional retry opportunity, not the debt owner.
func (d *Daemon) remoteArchiveDebtReassertLoop(ctx context.Context) {
	interval := remoteArchiveDebtReassertInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.reassertRemoteArchiveDebtOnce(ctx, interval)
		}
	}
}

// reassertRemoteArchiveDebtOnce retries pending site debt without enqueuing
// unbounded work when idle or while a site transfer is already in flight.
// Active-config reads, site retention, and dispatch serialize under
// d.enqueueArchive so a stale reassert tick cannot race a concurrent commit
// adding a new site (#11806/#19264).
func (d *Daemon) reassertRemoteArchiveDebtOnce(ctx context.Context, interval time.Duration) {
	if ctx.Err() != nil || d.store == nil {
		return
	}
	if !d.archiveDebt.hasPending() {
		return
	}
	d.enqueueArchive(func() {
		if ctx.Err() != nil || d.store == nil || !d.archiveDebt.hasPending() {
			return
		}
		active := d.store.ActiveConfig()
		var configured []string
		if active != nil && active.System.Archival != nil {
			archival := active.System.Archival
			if archival.TransferOnCommit || archival.TransferInterval > 0 {
				configured = archival.ArchiveSites
			}
		}
		d.retainArchiveSites(configured)
		// #19524: while SSH host-key trust convergence is owed, hold retained
		// pending sites without dispatching so retries do not accrue archive
		// failure counts or exponential backoff and dispatch immediately on
		// the next tick after trust converges. archiveSingleSiteAttempt and
		// (*Daemon).scpArchiveTransfer retain the fail-closed gate as defense
		// in depth.
		if d.sshKnownHostsOwed() {
			return
		}
		pending := d.archiveDebt.sites()
		if len(pending) == 0 {
			return
		}
		if started := d.dispatchArchiveSites(ctx, pending, false, interval); started > 0 {
			slog.Info("retrying current-config remote archive debt",
				"sites", started, "issue", "#11806")
		}
	})
}

func (d *Daemon) retainArchiveSites(sites []string) {
	for _, cancel := range d.archiveDebt.retain(sites) {
		cancel()
	}
}

func (d *Daemon) cancelInFlightArchives() {
	for _, cancel := range d.archiveDebt.cancelAllInFlight() {
		cancel()
	}
}

func (d *remoteArchiveDebt) status() (pendingSites, failures uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return uint64(len(d.pending)), d.failures
}

// RemoteArchiveStatus returns the number of archive sites still owed a copy
// of the current config and the cumulative number of failed site attempts.
func (d *Daemon) RemoteArchiveStatus() (pendingSites, failures uint64) {
	return d.archiveDebt.status()
}
