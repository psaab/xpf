package fabricsegment

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// sampleFunc runs a sampler for link until ctx is done, feeding tracker. It
// returns nil when ctx ended it, or the error that stopped it early; the
// Monitor then restarts it with backoff. The production implementation is
// the AF_PACKET tap (sampler_linux.go); tests inject their own.
type sampleFunc func(ctx context.Context, link Link, tracker *Tracker) error

// Restart backoff for a sampler that stopped on its own (#18751 review: a
// stopped sampler used to stay registered and was never restarted, so the
// link went blind and a raised alarm never cleared).
const (
	restartBackoffMin = 5 * time.Second
	restartBackoffMax = 5 * time.Minute
	// A sampler that ran at least this long before stopping starts a new
	// failure streak: its next exit is logged again and the backoff resets.
	stableRun = time.Minute
)

// Monitor owns one supervised sampler per armed fabric link.
type Monitor struct {
	mu         sync.Mutex
	sample     sampleFunc
	now        func() time.Time
	backoffMin time.Duration
	backoffMax time.Duration
	transition func(Link, bool, string) // alarm edges; logTransition in production
	// wait sleeps out a restart delay, ticking the tracker; false if ctx
	// ended first. waitTicking in production; tests use a fake clock.
	wait             func(ctx context.Context, tracker *Tracker, d time.Duration) bool
	running          map[string]*monitored       // by Link.key()
	unarmed          map[string]*unarmedLink     // configured links not armed, by Link.Name (#19554)
	pendingConflicts map[string]*pendingConflict // conflicts observed before link armed, by Parent (#19489)
}

type pendingConflict struct {
	parent       string
	peerIP       string
	pinnedMAC    net.HardwareAddr
	sources      map[string]*sourceRecord
	overflow     uint64
	overflowLast time.Time
	loggedRaise  bool
}

type pendingTransition struct {
	link   Link
	raised bool
	detail string
}

func (m *Monitor) unarmedLinkNameLocked(parent string) string {
	for _, u := range m.unarmed {
		if u.link.Parent == parent {
			return u.link.Name
		}
	}
	return ""
}

// prunePendingConflictsLocked expires unarmed pending peer-MAC conflict
// evidence older than AlarmHold using one shared age rule for observation,
// status reads, and arming merges (#20821). Returned clear transitions must be
// delivered outside m.mu.
func (m *Monitor) prunePendingConflictsLocked(now time.Time) []pendingTransition {
	if len(m.pendingConflicts) == 0 {
		return nil
	}
	var clears []pendingTransition
	for parent, pc := range m.pendingConflicts {
		for key, rec := range pc.sources {
			if now.Sub(rec.lastSeen) > AlarmHold {
				delete(pc.sources, key)
			}
		}
		if pc.overflow > 0 && now.Sub(pc.overflowLast) > AlarmHold {
			pc.overflow = 0
			pc.overflowLast = time.Time{}
		}
		if len(pc.sources) == 0 && pc.overflow == 0 {
			delete(m.pendingConflicts, parent)
			if pc.loggedRaise {
				clears = append(clears, pendingTransition{
					link: Link{
						Name:    m.unarmedLinkNameLocked(parent),
						Parent:  parent,
						PeerMAC: pc.pinnedMAC,
					},
					raised: false,
					detail: ClearConflictHoldExpired,
				})
			}
		}
	}
	sort.Slice(clears, func(i, j int) bool {
		if clears[i].link.Parent != clears[j].link.Parent {
			return clears[i].link.Parent < clears[j].link.Parent
		}
		return clears[i].link.Name < clears[j].link.Name
	})
	return clears
}

func emitPendingTransitions(cb func(Link, bool, string), transitions []pendingTransition) {
	if cb == nil {
		return
	}
	for _, tr := range transitions {
		cb(tr.link, tr.raised, tr.detail)
	}
}

type monitored struct {
	link    Link
	tracker *Tracker
	cancel  context.CancelFunc
	// Guarded by Monitor.mu.
	down            bool      // the sampler stopped and is waiting to restart
	downSince       time.Time // start of the current failure streak
	lastErr         string
	streak          bool // an exit has been logged and no stable run followed
	peerUnresolved  bool // same link resampled transiently unarmable (#19554)
	unresolvedSince time.Time
	unresolvedWhy   string
}

type unarmedLink struct {
	link  Link
	since time.Time
	why   string
}

// NewMonitor returns a monitor that starts samplers with sample.
func NewMonitor(sample sampleFunc) *Monitor {
	return &Monitor{
		sample:           sample,
		now:              time.Now,
		backoffMin:       restartBackoffMin,
		backoffMax:       restartBackoffMax,
		transition:       logTransition,
		wait:             waitTicking,
		running:          map[string]*monitored{},
		unarmed:          map[string]*unarmedLink{},
		pendingConflicts: map[string]*pendingConflict{},
	}
}

var (
	defaultMu      sync.Mutex
	defaultMonitor *Monitor
)

// Default is the process-wide monitor the userspace dataplane manager feeds
// (SyncFabricState) and `show chassis cluster status` reads.
func Default() *Monitor {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	if defaultMonitor == nil {
		defaultMonitor = NewMonitor(runTapSampler)
	}
	return defaultMonitor
}

// SwapDefault installs m as the process-wide monitor and returns the one it
// replaced (nil if none had been created). Tests use it to observe what the
// daemon feeds the watcher; production code never calls it.
func SwapDefault(m *Monitor) *Monitor {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	prev := defaultMonitor
	defaultMonitor = m
	return prev
}

// Armable reports whether link has everything the watcher needs: a parent
// netdev and BOTH fabric MACs. Without the peer MAC every peer frame would
// read as foreign, so a link is not armed until the peer resolves.
func Armable(link Link) bool {
	return link.ParentIfindex > 0 && validMAC(link.LocalMAC) && validMAC(link.PeerMAC)
}

// sameLinkUnresolved reports whether incoming names the same configured
// fabric link as existing while transiently unarmable (typically a link flap
// or neighbor flush clearing PeerMAC, or a parent netdev momentarily absent).
// A different fabric name, parent name, non-zero ifindex, or valid local/peer
// MAC is a genuine identity change and returns false so Update retires the old
// tracker (#19554).
func sameLinkUnresolved(existing, incoming Link) bool {
	if incoming.Name == "" || incoming.Name != existing.Name || incoming.Parent != existing.Parent {
		return false
	}
	if incoming.ParentIfindex > 0 && incoming.ParentIfindex != existing.ParentIfindex {
		return false
	}
	if validMAC(incoming.LocalMAC) && !macEqual(incoming.LocalMAC, existing.LocalMAC) {
		return false
	}
	if validMAC(incoming.PeerMAC) && !macEqual(incoming.PeerMAC, existing.PeerMAC) {
		return false
	}
	return !Armable(incoming)
}

func unarmableReason(link Link) string {
	if link.ParentIfindex <= 0 || !validMAC(link.LocalMAC) {
		return "fabric parent interface is unavailable"
	}
	return "peer fabric MAC is unresolved"
}

func linkLabel(name, parent string) string {
	if parent == "" {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, parent)
}

func nonNegDuration(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

// Update replaces the watched set with links. A link whose identity (parent,
// either MAC) is unchanged keeps its sampler and its evidence; a previously
// armed link that resamples transiently unarmable on the same parent (for
// example PeerMAC cleared by a link flap or neighbor flush) retains its
// sampler, tracker, and AlarmHold evidence while surfacing an unresolved
// status warning until the peer resolves or the link is re-keyed/removed
// (#19554). A changed or removed link's sampler stops and its tracker is
// retired (a raised alarm logs its clear). Configured links that are not yet
// armable are not sampled, and are reported as unwatched in Alarms.
func (m *Monitor) Update(links []Link) {
	if m == nil {
		return
	}
	want := map[string]Link{}
	wantNames := map[string]struct{}{}
	unresolvedByName := map[string]Link{}
	for _, link := range links {
		if Armable(link) {
			want[link.key()] = link
			if link.Name != "" {
				wantNames[link.Name] = struct{}{}
			}
			continue
		}
		if link.Name != "" {
			unresolvedByName[link.Name] = link
		}
	}
	for name := range wantNames {
		delete(unresolvedByName, name)
	}

	type unresolvedEdge struct {
		link       Link
		unresolved bool
		why        string
	}
	var retired []*monitored
	var edges []unresolvedEdge

	m.mu.Lock()
	now := m.now()
	expiredPending := m.prunePendingConflictsLocked(now)
	cb := m.transition
	preserved := map[string]struct{}{}
	for key, mon := range m.running {
		if _, ok := want[key]; ok {
			if mon.peerUnresolved {
				mon.peerUnresolved = false
				mon.unresolvedSince = time.Time{}
				mon.unresolvedWhy = ""
				edges = append(edges, unresolvedEdge{link: mon.link, unresolved: false})
			}
			continue
		}
		if incoming, ok := unresolvedByName[mon.link.Name]; ok && sameLinkUnresolved(mon.link, incoming) {
			why := unarmableReason(incoming)
			if !mon.peerUnresolved {
				mon.peerUnresolved = true
				mon.unresolvedSince = now
				edges = append(edges, unresolvedEdge{link: mon.link, unresolved: true, why: why})
			}
			mon.unresolvedWhy = why
			preserved[mon.link.Name] = struct{}{}
			continue
		}
		mon.cancel()
		delete(m.running, key)
		retired = append(retired, mon)
	}
	for key, link := range want {
		if _, ok := m.running[key]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		tr := NewTracker(link, m.transition)
		if pc, ok := m.pendingConflicts[link.Parent]; ok {
			delete(m.pendingConflicts, link.Parent)
			if !validMAC(pc.pinnedMAC) || macEqual(pc.pinnedMAC, link.PeerMAC) {
				tr.mergePendingConflict(pc.peerIP, pc.sources, pc.overflow, pc.overflowLast, now)
			}
		}
		mon := &monitored{link: link, tracker: tr, cancel: cancel}
		m.running[key] = mon
		if m.sample != nil {
			go m.supervise(ctx, mon)
		}
	}
	nextUnarmed := make(map[string]*unarmedLink, len(unresolvedByName))
	for name, link := range unresolvedByName {
		if _, ok := preserved[name]; ok {
			continue
		}
		why := unarmableReason(link)
		since := now
		if prev, ok := m.unarmed[name]; ok && prev.link.Parent == link.Parent && prev.why == why {
			since = prev.since
		}
		nextUnarmed[name] = &unarmedLink{link: link, since: since, why: why}
	}
	m.unarmed = nextUnarmed
	// #19489: clear pending conflicts on full stop/removal or when a parent is
	// no longer configured/unarmed.
	if len(links) == 0 {
		m.pendingConflicts = map[string]*pendingConflict{}
	} else if len(m.pendingConflicts) > 0 {
		configuredParents := map[string]struct{}{}
		for _, mon := range m.running {
			if mon.link.Parent != "" {
				configuredParents[mon.link.Parent] = struct{}{}
			}
		}
		for _, u := range m.unarmed {
			if u.link.Parent != "" {
				configuredParents[u.link.Parent] = struct{}{}
			}
		}
		for parent := range m.pendingConflicts {
			if _, ok := configuredParents[parent]; !ok {
				delete(m.pendingConflicts, parent)
			}
		}
	}
	m.mu.Unlock()
	emitPendingTransitions(cb, expiredPending)

	for _, e := range edges {
		if e.unresolved {
			slog.Warn("fabric segment: peer resolution lost on armed link; retaining watcher and alarm hold (#19554)",
				"fabric", e.link.Name, "parent", e.link.Parent, "last_peer_mac", e.link.PeerMAC.String(), "reason", e.why)
			continue
		}
		slog.Info("fabric segment: peer resolution restored on armed link (#19554)",
			"fabric", e.link.Name, "parent", e.link.Parent, "peer_mac", e.link.PeerMAC.String())
	}
	for _, mon := range retired {
		mon.tracker.Retire("fabric link identity changed or removed")
	}
}

// supervise runs mon's sampler until ctx is done, restarting it with
// exponential backoff whenever it stops on its own. The tracker (and any
// raised alarm) survives a restart. While the sampler is down the hold clock
// keeps running, so a raised alarm still clears on schedule.
func (m *Monitor) supervise(ctx context.Context, mon *monitored) {
	var backoff time.Duration
	for {
		started := m.now()
		err := m.sample(ctx, mon.link, mon.tracker)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("sampler returned without an error")
		}
		ranFor := m.now().Sub(started)
		backoff = restartDelay(backoff, ranFor, m.backoffMin, m.backoffMax)
		m.markDown(mon, err, ranFor >= stableRun, backoff)
		if !m.wait(ctx, mon.tracker, backoff) {
			return
		}
		m.mu.Lock()
		mon.down = false
		m.mu.Unlock()
	}
}

// restartDelay is the wait before restarting a sampler that ran for ranFor
// and stopped, given the previous delay (0 before the first stop): min after
// the first stop or after a stable run, otherwise double the previous delay,
// capped at max.
func restartDelay(prev, ranFor, min, max time.Duration) time.Duration {
	if prev == 0 || ranFor >= stableRun {
		return min
	}
	d := 2 * prev
	if d > max {
		d = max
	}
	return d
}

func (m *Monitor) markDown(mon *monitored, err error, stable bool, retry time.Duration) {
	m.mu.Lock()
	if stable {
		mon.streak = false
	}
	first := !mon.streak
	mon.streak = true
	if first {
		mon.downSince = m.now()
	}
	mon.down = true
	mon.lastErr = err.Error()
	m.mu.Unlock()
	if first {
		slog.Warn("fabric segment: watcher stopped; restarting with backoff (#18719)",
			"fabric", mon.link.Name, "parent", mon.link.Parent, "err", err, "retry_in", retry.String())
		return
	}
	slog.Debug("fabric segment: watcher restart failed (#18719)",
		"fabric", mon.link.Name, "parent", mon.link.Parent, "err", err, "retry_in", retry.String())
}

// waitTicking sleeps d (in steps of at most a second, ticking tracker) and
// reports false if ctx ended first. A clear while waiting is reported as
// ClearWatcherDown: the sampler is down, so the window passed unobserved.
func waitTicking(ctx context.Context, tracker *Tracker, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return true
		}
		if left > time.Second {
			left = time.Second
		}
		t := time.NewTimer(left)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-t.C:
		}
		tracker.tick(time.Now(), ClearWatcherDown)
	}
}

// ObserveUnstampedIngressDrops feeds per-parent cumulative unstamped
// fabric-ingress drop counts (from the helper's ProcessStatus.Bindings, summed
// per binding Interface) into every armed fabric link whose Parent is present
// in dropsByParent (#18775). Parents absent from dropsByParent are left
// untouched so partial or binding-less status payloads do not reset baselines.
// Non-fabric interfaces in dropsByParent are ignored.
func (m *Monitor) ObserveUnstampedIngressDrops(dropsByParent map[string]uint64) {
	if m == nil || len(dropsByParent) == 0 {
		return
	}
	type target struct {
		tracker *Tracker
		total   uint64
	}
	m.mu.Lock()
	now := m.now()
	var targets []target
	for _, mon := range m.running {
		if total, ok := dropsByParent[mon.link.Parent]; ok {
			targets = append(targets, target{tracker: mon.tracker, total: total})
		}
	}
	m.mu.Unlock()
	for _, tgt := range targets {
		tgt.tracker.ObserveUnstampedIngressDrops(tgt.total, now)
	}
}

// ObservePeerMACConflict records that competingMAC claimed peerIP in the
// kernel neighbor table while the fabric link on parent was pinned to
// pinnedMAC (#19489). Armed links matching parent (and pinnedMAC when valid)
// record directly on their Tracker; if parent is not yet armed in m.running,
// the conflict is held in pendingConflicts (bounded, 15m AlarmHold) so it
// surfaces in Alarms immediately and merges into the Tracker once Update arms
// the link.
func (m *Monitor) ObservePeerMACConflict(parent, peerIP string, pinnedMAC, competingMAC net.HardwareAddr) {
	if m == nil || parent == "" || !validMAC(competingMAC) || competingMAC[0]&1 != 0 {
		return
	}
	if validMAC(pinnedMAC) && macEqual(competingMAC, pinnedMAC) {
		return
	}
	m.mu.Lock()
	now := m.now()
	var targets []*Tracker
	parentArmed := false
	for _, mon := range m.running {
		if mon.link.Parent != parent {
			continue
		}
		parentArmed = true
		if validMAC(pinnedMAC) && !macEqual(mon.link.PeerMAC, pinnedMAC) {
			continue
		}
		targets = append(targets, mon.tracker)
	}
	if len(targets) > 0 {
		m.mu.Unlock()
		for _, tr := range targets {
			tr.ObservePeerMACConflict(peerIP, competingMAC, now)
		}
		return
	}
	if parentArmed {
		// Parent is already armed with a different PeerMAC (stale pin mismatch).
		m.mu.Unlock()
		return
	}
	if m.pendingConflicts == nil {
		m.pendingConflicts = map[string]*pendingConflict{}
	}
	expiredPending := m.prunePendingConflictsLocked(now)
	pc, ok := m.pendingConflicts[parent]
	if !ok {
		if len(m.pendingConflicts) >= maxTrackedMACs {
			cb := m.transition
			m.mu.Unlock()
			emitPendingTransitions(cb, expiredPending)
			return
		}
		pc = &pendingConflict{
			parent:  parent,
			sources: map[string]*sourceRecord{},
		}
		m.pendingConflicts[parent] = pc
	}
	if peerIP != "" {
		pc.peerIP = peerIP
	}
	if validMAC(pinnedMAC) {
		cp := make(net.HardwareAddr, 6)
		copy(cp, pinnedMAC)
		pc.pinnedMAC = cp
	}
	key := competingMAC.String()
	if rec, exists := pc.sources[key]; exists {
		rec.lastSeen = now
		rec.frames++
	} else if len(pc.sources) < maxTrackedMACs {
		pc.sources[key] = &sourceRecord{firstSeen: now, lastSeen: now, frames: 1}
	} else {
		pc.overflow++
		pc.overflowLast = now
	}
	fire := !pc.loggedRaise
	var fireLink Link
	var summary string
	if fire {
		pc.loggedRaise = true
		linkName := m.unarmedLinkNameLocked(parent)
		fireLink = Link{Name: linkName, Parent: parent, PeerMAC: pc.pinnedMAC}
		summary = formatConflictSummary(linkName, parent, pc.peerIP, pc.pinnedMAC, pc.sources, pc.overflow, pc.overflowLast, now)
	}
	cb := m.transition
	m.mu.Unlock()
	emitPendingTransitions(cb, expiredPending)
	if fire && cb != nil {
		cb(fireLink, true, summary)
	}
}

// Alarms returns the operator-facing lines, ordered by link name: a raised
// alarm, a "watcher not running" line for a link whose sampler is down or not
// yet armed, and an unresolved-peer warning for an armed link holding its last
// known peer across a transient neighbor flush (an unwatched or unresolved link
// must not read as a clean one).
func (m *Monitor) Alarms() []string {
	if m == nil {
		return nil
	}
	type row struct {
		name            string
		parent          string
		mon             *monitored
		down            bool
		downSince       time.Time
		lastErr         string
		peerUnresolved  bool
		unresolvedSince time.Time
		unresolvedWhy   string
		unarmed         bool
		unarmedSince    time.Time
		unarmedWhy      string
		pendingConflict string
	}
	m.mu.Lock()
	now := m.now()
	rows := make([]row, 0, len(m.running)+len(m.unarmed)+len(m.pendingConflicts))
	for _, mon := range m.running {
		rows = append(rows, row{
			name:            mon.link.Name,
			parent:          mon.link.Parent,
			mon:             mon,
			down:            mon.down,
			downSince:       mon.downSince,
			lastErr:         mon.lastErr,
			peerUnresolved:  mon.peerUnresolved,
			unresolvedSince: mon.unresolvedSince,
			unresolvedWhy:   mon.unresolvedWhy,
		})
	}
	unarmedByParent := make(map[string]string, len(m.unarmed))
	for _, u := range m.unarmed {
		if u.link.Parent != "" {
			unarmedByParent[u.link.Parent] = u.link.Name
		}
		rows = append(rows, row{
			name:         u.link.Name,
			parent:       u.link.Parent,
			unarmed:      true,
			unarmedSince: u.since,
			unarmedWhy:   u.why,
		})
	}
	expiredPending := m.prunePendingConflictsLocked(now)
	for parent, pc := range m.pendingConflicts {
		linkName := unarmedByParent[parent]
		rows = append(rows, row{
			name:            linkName,
			parent:          parent,
			pendingConflict: formatConflictSummary(linkName, parent, pc.peerIP, pc.pinnedMAC, pc.sources, pc.overflow, pc.overflowLast, now),
		})
	}
	cb := m.transition
	m.mu.Unlock()
	emitPendingTransitions(cb, expiredPending)
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].name != rows[j].name {
			return rows[i].name < rows[j].name
		}
		if rows[i].parent != rows[j].parent {
			return rows[i].parent < rows[j].parent
		}
		if rows[i].unarmed != rows[j].unarmed {
			return !rows[i].unarmed && rows[j].unarmed
		}
		return rows[i].pendingConflict < rows[j].pendingConflict
	})
	var out []string
	for _, r := range rows {
		if r.pendingConflict != "" {
			out = append(out, r.pendingConflict)
			continue
		}
		if r.unarmed {
			ago := nonNegDuration(now.Sub(r.unarmedSince)).Round(time.Second)
			out = append(out, fmt.Sprintf("fabric link %s: the fabric-segment watcher is not running (%s for %s); non-peer source MACs on this link are not being watched until peer resolves (#19554)",
				linkLabel(r.name, r.parent), r.unarmedWhy, ago))
			continue
		}
		if r.down {
			out = append(out, fmt.Sprintf("fabric link %s (%s): the fabric-segment watcher is not running (down %s: %s); non-peer source MACs on this link are not being watched, retrying (#18719)",
				r.mon.link.Name, r.mon.link.Parent, nonNegDuration(now.Sub(r.downSince)).Round(time.Second), strings.TrimSpace(r.lastErr)))
		} else if r.peerUnresolved {
			ago := nonNegDuration(now.Sub(r.unresolvedSince)).Round(time.Second)
			out = append(out, fmt.Sprintf("fabric link %s: %s (for %s); retaining watcher on last known peer %s and preserving alarm evidence until peer resolves (#19554)",
				linkLabel(r.name, r.parent), r.unresolvedWhy, ago, r.mon.link.PeerMAC))
		}
		if line := r.mon.tracker.Alarm(now); line != "" {
			out = append(out, line)
		}
		if line := r.mon.tracker.UnstampedAlarm(now); line != "" {
			out = append(out, line)
		}
		if line := r.mon.tracker.ConflictAlarm(now); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// HasWatched reports whether any fabric link is currently armed, without
// allocating or sorting a link snapshot (#18775).
func (m *Monitor) HasWatched() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	n := len(m.running)
	m.mu.Unlock()
	return n > 0
}

// Watched returns the armed links, ordered by name.
func (m *Monitor) Watched() []Link {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	out := make([]Link, 0, len(m.running))
	for _, mon := range m.running {
		out = append(out, mon.link)
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Stop cancels every sampler.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.Update(nil)
}

// tracker returns the tracker for a running link key (tests).
func (m *Monitor) trackerFor(link Link) *Tracker {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mon, ok := m.running[link.key()]; ok {
		return mon.tracker
	}
	return nil
}

// logTransition records the alarm edges once each, so the journal carries
// when the segment stopped (or resumed) looking private.
func logTransition(link Link, raised bool, detail string) {
	if raised {
		if strings.Contains(detail, "claimed pinned fabric peer") {
			slog.Warn("fabric segment: competing MAC claimed pinned fabric peer address (#19489)",
				"fabric", link.Name, "parent", link.Parent, "detail", detail)
			return
		}
		if strings.Contains(detail, "unstamped fabric ingress") {
			slog.Warn("fabric segment: unstamped fabric-ingress drops on the fabric link (#18775)",
				"fabric", link.Name, "parent", link.Parent, "detail", detail)
			return
		}
		slog.Warn("fabric segment: non-peer source MAC on the fabric link (#18719)",
			"fabric", link.Name, "parent", link.Parent, "detail", detail)
		return
	}
	if detail == ClearConflictHoldExpired {
		slog.Info("fabric segment: peer MAC conflict alarm cleared (#19489)",
			"fabric", link.Name, "parent", link.Parent, "reason", detail, "hold", AlarmHold.String())
		return
	}
	if reason, ok := strings.CutPrefix(detail, ClearConflictRetiredPrefix); ok {
		slog.Info("fabric segment: peer MAC conflict alarm cleared (#19489)",
			"fabric", link.Name, "parent", link.Parent, "reason", reason, "hold", AlarmHold.String())
		return
	}
	if detail == ClearUnstampedHoldExpired {
		slog.Info("fabric segment: unstamped fabric-ingress alarm cleared (#18775)",
			"fabric", link.Name, "parent", link.Parent, "reason", detail, "hold", AlarmHold.String())
		return
	}
	if reason, ok := strings.CutPrefix(detail, ClearUnstampedRetiredPrefix); ok {
		slog.Info("fabric segment: unstamped fabric-ingress alarm cleared (#18775)",
			"fabric", link.Name, "parent", link.Parent, "reason", reason, "hold", AlarmHold.String())
		return
	}
	slog.Info("fabric segment: alarm cleared (#18719)",
		"fabric", link.Name, "parent", link.Parent, "reason", detail, "hold", AlarmHold.String())
}
