package daemon

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// dnsAddressRefreshInterval is the periodic re-resolution cadence for
// dns-name address-book entries (#15673). DNS answers change outside config
// commits, so the daemon re-resolves on this ticker and republishes through
// the normal apply path when an answer changes.
var dnsAddressRefreshInterval = 5 * time.Minute

// markDNSResolved records cfg as already resolved from base outside
// applySem (#16601) so resolveDNSBeforeApply does not resolve it again.
func (d *Daemon) markDNSResolved(cfg, base *config.Config) {
	if cfg == nil {
		return
	}
	d.dnsRefreshMu.Lock()
	defer d.dnsRefreshMu.Unlock()
	if d.dnsResolvedConfigs == nil {
		d.dnsResolvedConfigs = make(map[*config.Config]*config.Config)
	}
	d.dnsResolvedConfigs[cfg] = base
}

func (d *Daemon) resolvedDNSBase(cfg *config.Config) *config.Config {
	if cfg == nil {
		return nil
	}
	d.dnsRefreshMu.Lock()
	defer d.dnsRefreshMu.Unlock()
	return d.dnsResolvedConfigs[cfg]
}

func (d *Daemon) isDNSResolved(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	d.dnsRefreshMu.Lock()
	defer d.dnsRefreshMu.Unlock()
	_, ok := d.dnsResolvedConfigs[cfg]
	return ok
}

func (d *Daemon) consumeDNSResolved(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	d.dnsRefreshMu.Lock()
	defer d.dnsRefreshMu.Unlock()
	_, ok := d.dnsResolvedConfigs[cfg]
	if ok {
		delete(d.dnsResolvedConfigs, cfg)
	}
	return ok
}

// resolveDNSBeforeApply resolves dns-name entries OUTSIDE applySem
// (#16601) and returns the config to apply. Marked configs (refresher
// clone) return as-is. Every other config is resolved into a private
// CloneForDNSRefresh clone and that clone is returned: the argument is
// NEVER written through (#16687). Before #16687 the owned-config arm
// resolved a throwaway clone for the network work and then called
// PopulateDNSFromCache(cfg) on the caller's pointer — safe only while
// every caller owned its pointer, and a published-config race the
// moment any caller (commit, sync, rollback, debt retry) handed in the
// store's ActiveConfig() or the frozen confirmPrevCfg, both of which
// several callers do. Returning the clone for every arm makes the
// no-write-through-published-pointer contract hold by construction,
// independent of caller provenance. Callers that need the caller's
// pointer identity (digest/stamp keying) already tolerate a DNS clone:
// recordAppliedDNSBaseline uses the recorded source pointer to determine
// whether the clone belongs to the currently published generation.
func (d *Daemon) resolveDNSBeforeApply(cfg *config.Config) *config.Config {
	if cfg == nil || !config.HasDNSNames(cfg) {
		return cfg
	}
	if d.isDNSResolved(cfg) {
		return cfg
	}
	clone := cfg.CloneForDNSRefresh()
	config.RefreshDNSAddressBooks(clone)
	d.markDNSResolved(clone, cfg)
	return clone
}

func compileDNSRefreshTree(tree *config.ConfigTree, nodeID int) (*config.Config, error) {
	if nodeID >= 0 {
		return config.CompileConfigForNodeLenient(tree, nodeID)
	}
	return config.CompileConfigLenient(tree)
}

// resolveCandidateDNSBeforeApply refreshes the current candidate's DNS
// answers before a commit acquires applySem. CandidateGateSample returns an
// immutable tree and its generation together; this pass expands node groups
// with the local node ID before DNS extraction. The commit preflight checks
// that generation before promoting a DNS-bearing candidate, so a concurrent
// edit cannot introduce names that this pass did not refresh.
func (d *Daemon) resolveCandidateDNSBeforeApply() uint64 {
	if d == nil || d.store == nil {
		return 0
	}
	tree, generation, _ := d.store.CandidateGateSample()
	if tree == nil {
		return generation
	}
	cfg, err := compileDNSRefreshTree(tree, d.store.NodeID())
	if err != nil {
		return generation
	}
	if config.HasDNSNames(cfg) {
		config.RefreshDNSAddressBooks(cfg)
	}
	return generation
}

// dnsBookHasNames reports whether cfg carries any dns-name entry.
func dnsBookHasNames(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	has := false
	scan := func(b *config.AddressBook) {
		if b == nil {
			return
		}
		for _, a := range b.Addresses {
			if a != nil && a.DNSName != "" {
				has = true
			}
		}
	}
	scan(cfg.Security.AddressBook)
	for _, nb := range cfg.Security.NamedAddressBooks {
		if nb != nil {
			scan(&nb.AddressBook)
		}
	}
	for _, z := range cfg.Security.Zones {
		if z != nil {
			scan(z.AddressBook)
		}
	}
	return has
}

// snapshotDNSAnswers captures scoped DNS state (prefixes, failure flag, and
// unresolved flag) for every dns-name entry (#17723, #19252). Published configs
// are immutable (#16687): their DNS fields change only by publishing a new
// generation, so readers need no applySem. The enumeration itself lives in
// config.DNSAnswersSnapshot so the userspace hybrid guard compares exactly
// the same identities and enforcement-relevant fields (#16606).
func snapshotDNSAnswers(cfg *config.Config) map[string]config.DNSAnswerState {
	return config.DNSAnswersSnapshot(cfg)
}

func dnsAnswersEqual(a, b map[string]config.DNSAnswerState) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || va.DNSLookupFailed != vb.DNSLookupFailed || va.DNSUnresolved != vb.DNSUnresolved || len(va.Prefixes) != len(vb.Prefixes) {
			return false
		}
		for i := range va.Prefixes {
			if va.Prefixes[i] != vb.Prefixes[i] {
				return false
			}
		}
	}
	return true
}

// cloneDNSAnswers deep-copies an answer snapshot for baseline storage.
func cloneDNSAnswers(in map[string]config.DNSAnswerState) map[string]config.DNSAnswerState {
	out := make(map[string]config.DNSAnswerState, len(in))
	for k, v := range in {
		v.Prefixes = append([]string(nil), v.Prefixes...)
		out[k] = v
	}
	return out
}

// refreshDNSOnce performs one periodic dns-name refresh tick (#15933).
//
// Protocol (deliberately simple — #15962 round-2 removed the lease
// design): the tick takes a coherent snapshot of the published
// generation's DNS state (DNS-field reads and CloneForDNSRefresh) UNDER
// applySem — short, with no I/O — then releases the semaphore before
// any network resolution. Resolution runs outside the lock into the
// private clone. Publication re-acquires applySem and applies ONLY if
// the base generation is still active, else discards; a background
// apply may publish a newer clone of the same generation in between,
// which is harmless: the generation check, not answer stability,
// decides publication. Baseline = actually-applied answers read back
// under applySem at applyConfigLocked exit (B2), so a background
// re-apply of the same generation reconciles it and a flap-back is
// detected next tick.
func (d *Daemon) refreshDNSOnce() {
	if d.store == nil || !d.hasApplyLock() {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	permit, ok := d.beginBackgroundApplyLock(d.backgroundApplyCtx(), "dnsAddressRefreshSnapshot")
	if !ok {
		return
	}
	defer permit.Release()
	if d.store.ActiveConfig() != cfg {
		return
	}
	if !dnsBookHasNames(cfg) {
		return
	}
	baseGeneration := d.store.ActiveConfigGeneration()
	before := snapshotDNSAnswers(cfg)
	if baseline := d.dnsBaselineFor(cfg); baseline != nil {
		before = baseline
	}
	refreshed := cfg.CloneForDNSRefresh()
	permit.Release()

	config.RefreshDNSAddressBooks(refreshed)
	d.markDNSResolved(refreshed, cfg)
	after := snapshotDNSAnswers(refreshed)
	logDNSStaleRefreshStatus(before, after)
	if dnsAnswersEqual(before, after) {
		// No change: drop the marker; the clone is discarded.
		d.consumeDNSResolved(refreshed)
		return
	}
	slog.Info("dns-name address-book answer changed, recompiling dataplane")
	// Baseline is written ONLY inside applyDNSRefreshedConfig's
	// applySem hold (publish + actually-applied read-back, recorded
	// unconditionally — inside the single hold the read-back IS the
	// newest applied state, so no CAS is needed or correct). There is
	// NO baseline write after the semaphore is released.
	if _, err := d.applyDNSRefreshedConfig(cfg, refreshed, baseGeneration); err != nil {
		slog.Warn("dns-name refresh re-apply failed", "err", err)
	}
}

// formatDNSIdentityForLog strips the internal length prefix from a
// config.DNSAnswersSnapshot identity key ("7:global/partner" -> "global/partner")
// so operator warnings print clean scoped names (#19445).
func formatDNSIdentityForLog(key string) string {
	if _, rest, ok := strings.Cut(key, ":"); ok && rest != "" {
		return rest
	}
	return key
}

// logDNSStaleRefreshStatus emits edge-triggered structured operator warnings
// when a refresh tick transitions an entry into stale-while-error retention,
// expires stale prefixes past config.DNSMaxStaleAge, or clears prior prefixes
// on authoritative NXDOMAIN/NODATA (#19445). Unchanged ticks stay silent.
func logDNSStaleRefreshStatus(before, after map[string]config.DNSAnswerState) {
	var staleRetained, staleExpired, authoritativeCleared []string
	for k, cur := range after {
		prev, hasPrev := before[k]
		label := formatDNSIdentityForLog(k)
		switch {
		case cur.DNSLookupFailed && len(cur.Prefixes) > 0:
			if !hasPrev || !prev.DNSLookupFailed || len(prev.Prefixes) == 0 {
				staleRetained = append(staleRetained, label)
			}
		case cur.DNSLookupFailed && len(cur.Prefixes) == 0:
			if hasPrev && len(prev.Prefixes) > 0 {
				staleExpired = append(staleExpired, label)
			}
		case !cur.DNSLookupFailed && !cur.DNSUnresolved && len(cur.Prefixes) == 0:
			if hasPrev && len(prev.Prefixes) > 0 {
				authoritativeCleared = append(authoritativeCleared, label)
			}
		}
	}
	if len(staleRetained) > 0 {
		sort.Strings(staleRetained)
		slog.Warn("dns-name address-book lookup failed, retaining stale last-good addresses",
			"entries", staleRetained,
			"max_stale_age", config.DNSMaxStaleAge)
	}
	if len(staleExpired) > 0 {
		sort.Strings(staleExpired)
		slog.Warn("dns-name address-book stale last-good addresses expired, failing closed",
			"entries", staleExpired,
			"max_stale_age", config.DNSMaxStaleAge)
	}
	if len(authoritativeCleared) > 0 {
		sort.Strings(authoritativeCleared)
		slog.Warn("dns-name address-book resolved authoritatively empty (NXDOMAIN/NODATA), clearing prior addresses",
			"entries", authoritativeCleared)
	}
}

// dnsBaselineFor returns the recorded applied answers for cfg, or nil.
// #16601: after #16606 publishes a refreshed clone, the active pointer
// is the clone; a baseline recorded under the previous active pointer
// (background apply of that generation) still describes the same
// authored generation, so fall back to it when the pointer differs
// but a baseline exists. Generation changes record a new baseline or
// clear it, so the fallback cannot cross generations in practice
// (commits record/clear under applySem before the next tick reads).
func (d *Daemon) dnsBaselineFor(cfg *config.Config) map[string]config.DNSAnswerState {
	d.dnsRefreshMu.Lock()
	defer d.dnsRefreshMu.Unlock()
	if d.lastDNSRefreshAnswers == nil {
		return nil
	}
	if d.lastDNSRefreshBase == cfg {
		return cloneDNSAnswers(d.lastDNSRefreshAnswers)
	}
	// Fallback: any recorded baseline (see above).
	return cloneDNSAnswers(d.lastDNSRefreshAnswers)
}

func (d *Daemon) clearDNSBaseline() {
	d.dnsRefreshMu.Lock()
	d.lastDNSRefreshBase = nil
	d.lastDNSRefreshAnswers = nil
	d.dnsRefreshMu.Unlock()
}

// recordAppliedDNSBaseline reconciles the refresher baseline after a
// NON-refresher apply completes (under applySem): on failure the baseline
// is invalidated; on success of the active generation it is replaced by
// what that apply actually resolved. This closes the flap-back desync
// (#15962 B2) without refreshing on every apply.
//
// #17744: a successful ordinary apply whose cfg is a DNS-resolved clone
// of the still-active generation must PUBLISH that clone
// (Store.PublishRefreshedDNS, the same base-CAS the #16606 refresher
// uses) before recording the baseline, and the baseline is keyed to the
// clone actually published — never to the stale active pointer the clone
// was resolved from. Recording the clone's answers against the old
// pointer left store.ActiveConfig() (and every reader keyed to it: the
// scheduler, the userspace manager compile guard, the policymatch query
// cache) on the stale answers while the baseline already claimed the
// fresh ones, so the next refresh tick compared equal against the
// baseline and never repaired the store. Publishing first is safe
// because PublishRefreshedDNS never touches the persisted operator tree
// (DNS answers are runtime state) and refuses the swap when base is no
// longer active, so a newer promoted generation is never overwritten.
// When the applied clone carries the SAME answers as the active
// generation there is nothing to publish: the baseline is recorded
// against the active pointer and the store generation does not churn.
// The periodic refresher clone is explicitly excluded from this
// ordinary-apply path: applyDNSRefreshedConfig owns its base-CAS
// publication and baseline record.
func (d *Daemon) recordAppliedDNSBaseline(cfg *config.Config, applyErr error) {
	if cfg == nil {
		return
	}
	if d.applyBodyForTest != nil {
		return
	}
	if cfg == d.dnsRefreshApplying {
		if applyErr != nil {
			d.clearDNSBaseline()
		}
		return
	}
	base := cfg
	isCloneOfActive := false
	if d.store != nil {
		active := d.store.ActiveConfig()
		if active != nil && active != cfg && dnsBookHasNames(cfg) &&
			d.resolvedDNSBase(cfg) == active {
			base = active
			isCloneOfActive = true
		}
	}
	if applyErr != nil {
		if d.store != nil && (d.store.ActiveConfig() == cfg || isCloneOfActive) {
			d.clearDNSBaseline()
		}
		return
	}
	if d.store == nil || !dnsBookHasNames(cfg) {
		return
	}
	if !isCloneOfActive && d.store.ActiveConfig() != cfg {
		return
	}
	if isCloneOfActive {
		answers := snapshotDNSAnswers(cfg)
		if dnsAnswersEqual(answers, snapshotDNSAnswers(base)) {
			// Unchanged answers: the applied clone adds nothing over
			// the published generation; skip the republish so the
			// store generation does not churn on every ordinary apply.
			d.recordDNSBaselineForce(base, answers)
			return
		}
		if !d.store.PublishRefreshedDNS(base, cfg) {
			// The base stopped being active, so this resolved clone
			// was superseded and must not become a baseline for the
			// newly active config.
			d.clearDNSBaseline()
			return
		}
		d.recordDNSBaselineForce(cfg, answers)
		return
	}
	d.recordDNSBaselineForce(base, snapshotDNSAnswers(cfg))
}

// recordDNSBaselineForce unconditionally sets the baseline (under
// applySem at a real apply exit, where the writer IS the newest).
func (d *Daemon) recordDNSBaselineForce(cfg *config.Config, answers map[string]config.DNSAnswerState) {
	d.dnsRefreshMu.Lock()
	d.lastDNSRefreshBase = cfg
	d.lastDNSRefreshAnswers = cloneDNSAnswers(answers)
	d.dnsRefreshMu.Unlock()
}

// applyDNSRefreshedConfig applies a privately refreshed DNS copy for the
// captured active operator generation under applySem and records the
// actually-applied baseline UNCONDITIONALLY in the same hold: the read-back
// is by construction the newest applied state (any competing record was
// written before this hold began and has just been superseded on the
// dataplane), so a CAS would only ever drop the newest record
// (round-4 B1). Returns (true,nil) only when actually applied.
//
// #16606: on success, the refreshed clone is published as the store's
// compiled active config (Store.PublishRefreshedDNSForGeneration) under
// this same applySem hold. Before this, the clone lived only in the
// dataplane's lastSnapshot: store.ActiveConfig() kept the stale
// answers, so the next scheduler edge or route-overlay republish
// rebuilt address-book rows from the stale generation and silently
// re-shipped the old answer. Publishing the applied clone keeps the
// store, the baseline, and the helper on exactly the same answers. The
// baseline is keyed to the published clone.
//
// #17744: the pre-apply base check is deliberately NOT retained here.
// A same-generation ordinary apply may have published a newer
// same-authored clone (carrying the dataplane's current answers) while
// this tick's resolution was in flight; this tick's apply lands LAST
// under applySem, so the store must converge to the just-applied clone.
// Publication is gated on the clone's authored generation (the
// operator-tree hash) matching the current active generation, so a
// newer operator generation promoted in the window is never
// overwritten: only the runtime DNS answers of THIS generation are
// replaced, and the baseline is keyed to the published clone.
// The no-baseline-on-failure contract is unchanged: publication happens
// only after a successful apply.
// baseGeneration is captured with the refresh snapshot. When omitted, the
// helper retains the exact-base pointer guard for direct callers.
func (d *Daemon) applyDNSRefreshedConfig(base, refreshed *config.Config, baseGeneration ...string) (bool, error) {
	generationBound := len(baseGeneration) == 1
	if len(baseGeneration) > 1 {
		d.consumeDNSResolved(refreshed)
		return false, nil
	}
	permit, ok := d.beginBackgroundApplyLock(d.backgroundApplyCtx(), "dnsAddressRefresh")
	if !ok {
		// The refresh clone is marked before this call; admission refusal
		// must not retain that marker.
		d.consumeDNSResolved(refreshed)
		return false, nil
	}
	defer func() {
		// Consume before releasing applySem so a superseded clone cannot
		// remain marked for the next serialized apply.
		d.consumeDNSResolved(refreshed)
		permit.Release()
	}()
	// #17744: publication is gated on the authored-generation match
	// below rather than the base pointer, because a same-generation
	// ordinary apply may have published a newer same-authored clone
	// while this tick's resolution was in flight.
	if d.store == nil || base == nil {
		return false, nil
	}
	generation := ""
	if generationBound {
		generation = baseGeneration[0]
		if generation == "" || d.store.ActiveConfigGeneration() != generation {
			return false, nil
		}
	} else {
		// Preserve the exact-base guard for direct callers that did not
		// capture an operator generation with their snapshot.
		if d.store.ActiveConfig() != base {
			return false, nil
		}
		generation = d.store.ActiveConfigGeneration()
	}
	if d.applyBodyForTest != nil {
		d.applyBodyForTest(refreshed)
		d.policyInvalidationPublishLanded = true
		if !d.store.PublishRefreshedDNSForGeneration(generation, refreshed) {
			return false, nil
		}
		d.recordDNSBaselineForce(refreshed, snapshotDNSAnswers(refreshed))
		// Test hook: PublishLanded was forced true just above, so this
		// stamps exactly when the pre-helper hook gate did (store is
		// already known non-nil here; the helper re-checks it).
		d.stampActiveAppliedIfConvergedUnderSem(nil)
		return true, nil
	}
	// #16601: consume the refresher marker BEFORE the apply so
	// the resolve stage does not repeat DNS I/O. The apply-deferred
	// baseline recognizes this clone via dnsRefreshApplying and
	// leaves publication + baseline to this helper.
	d.consumeDNSResolved(refreshed)
	d.dnsRefreshApplying = refreshed
	defer func() { d.dnsRefreshApplying = nil }()
	err := d.applyConfigLocked(context.Background(), refreshed)
	if err != nil {
		return false, err
	}
	// Publish AFTER the real apply: recordAppliedDNSBaseline recognized
	// dnsRefreshApplying and did not record or publish the refresher clone;
	// these answers are stored only after the generation-CAS succeeds below.
	if !d.store.PublishRefreshedDNSForGeneration(generation, refreshed) {
		// The published generation is a different authored generation
		// now: a newer operator generation was promoted concurrently
		// and the refreshed apply was superseded. Do not claim this
		// generation's baseline.
		return false, nil
	}
	d.recordDNSBaselineForce(refreshed, snapshotDNSAnswers(refreshed))
	d.stampActiveAppliedIfConvergedUnderSem(nil)
	return true, nil
}

// startDNSAddressRefresher launches the periodic dns-name re-resolution
// goroutine. It is a no-op when the daemon has no store; each tick takes a
// coherent snapshot under the apply lock, resolves on a private copy, and
// applies only on a real change. Runs for the daemon lifetime (parent ctx
// is never cancelled by design; see daemonCtx).
func (d *Daemon) startDNSAddressRefresher() {
	if d.store == nil {
		return
	}
	ctx := d.daemonCtx
	if ctx == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(dnsAddressRefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				d.refreshDNSOnce()
			}
		}
	}()
}
