package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #19097: re-apply the per-boot RSS hash key after a VF reset, VF unbind/rebind,
// devlink reload, or module reload.
//
// CompileConfig programs the per-boot Toeplitz key via tuneInterfaceBuffers ->
// applyAndRecordRSSHashKey -> ethtool -X <if> hkey <key> on startup and config
// commit. Normal link DOWN/UP (ndo_stop/ndo_open, including RETH MAC
// programming) and MAC changes keep the NIC's RSS key and preserve the netdev's
// ifindex without emitting RTM_DELLINK. A driver/profile re-init that
// re-registers the netdev produces RTM_NEWLINK with a new ifindex (or
// RTM_DELLINK followed by RTM_NEWLINK for the same name) and resets the NIC to
// the kernel's default RSS key.
//
// RSSKeyReapplier tracks the exact set of data interfaces configured by
// CompileConfig alongside their last-known ifindex, observed vs applied state,
// and cached per-boot key. It hooks into the daemon's existing always-on RTNL
// link watch (transitGateWatch) and re-applies the cached per-boot key on a
// single bounded worker goroutine with exponential backoff retry on transient
// ethtool errors (e.g. EBUSY/EAGAIN/ENODEV while a VF finishes channel init).

const (
	rssRetryInitialBackoff = 100 * time.Millisecond
	rssRetryMaxBackoff     = 10 * time.Second
	rssResyncRetryBackoff  = 1 * time.Second
	rssRetryMaxAttempts    = 12
)

// SetRSSBootKeyPathForTest redirects rssBootKeyPath to path for tests in other
// packages (such as pkg/daemon TestMain) so no test writes /run/xpf (#19097).
// Kept in this file so pkg/dataplane/rss_boot_key.go stays untouched.
func SetRSSBootKeyPathForTest(path string) (restore func()) {
	old := rssBootKeyPath
	rssBootKeyPath = path
	return func() { rssBootKeyPath = old }
}

// isRSSHashKeyLink reports whether link is an eligible physical/VF data-plane
// interface for per-boot RSS hash key programming. Virtual/pseudo link kinds
// that never carry hardware RSS keys (VLAN children, loopback, tunnels,
// IPVLAN, macvlan, veth, overlays, bridges, bonds, VRFs) are excluded so
// CompileConfig and RSSKeyReapplier agree on the exact same interface set.
func isRSSHashKeyLink(link netlink.Link) bool {
	if link == nil {
		return false
	}
	attrs := link.Attrs()
	if attrs == nil || attrs.Name == "" {
		return false
	}
	if attrs.Name == "lo" || attrs.Flags&net.FlagLoopback != 0 {
		return false
	}
	if attrs.EncapType != "" && !netdevCarriesEthernetFraming(attrs.EncapType) {
		return false
	}
	switch link.Type() {
	case "vlan", "ipvlan", "ipvtap", "macvlan", "macvtap",
		"tuntap", "tun", "tap",
		"xfrm", "gre", "gretap", "ip6tnl", "ip6gre", "ip6gretap",
		"sit", "ipip", "vti", "vti6", "wireguard",
		"vxlan", "geneve", "veth",
		"bridge", "vrf", "bond":
		return false
	}
	return true
}

// isRSSHashKeyTrackableLink reports whether link should be tracked by
// RSSKeyReapplier across link events. In addition to isRSSHashKeyLink, it
// excludes synthetic "dummy" interfaces (kept eligible for one-shot
// tuneInterfaceBuffers so legacy #11057 dummy-link tests continue to run
// ethtool -X unchanged, while never being tracked as real NICs).
func isRSSHashKeyTrackableLink(link netlink.Link) bool {
	if !isRSSHashKeyLink(link) {
		return false
	}
	return link.Type() != "dummy"
}

// isRSSUnsupported reports whether an ethtool -X hkey error indicates the
// driver does not support setting an RSS hash key (e.g., virtio fabric parent).
// Transient errors (EBUSY/EAGAIN/ENODEV during a reset) return false so the
// interface remains tracked and retries until recovered.
func isRSSUnsupported(out []byte, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP) {
		return true
	}
	lower := strings.ToLower(string(out) + " " + err.Error())
	return strings.Contains(lower, "operation not supported") ||
		strings.Contains(lower, "not supported")
}

// runEthtoolContextHook, when non-nil, overrides context-aware ethtool calls
// in tests that want to observe ctx cancellation directly.
var runEthtoolContextHook func(ctx context.Context, args ...string) ([]byte, error)

// runEthtoolWithContext runs ethtool respecting ctx cancellation so daemon
// shutdown is never blocked by a wedged NIC ioctl. In production (when no test
// replaced runEthtool or runEthtoolContextHook), it executes exec.CommandContext
// derived from ctx. If a test replaced runEthtool directly, it delegates to
// that fake after checking ctx.Err().
func runEthtoolWithContext(ctx context.Context, args ...string) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if h := runEthtoolContextHook; h != nil {
		return h(ctx, args...)
	}
	if reflect.ValueOf(runEthtool).Pointer() != reflect.ValueOf(defaultRunEthtool).Pointer() {
		return runEthtool(args...)
	}
	return execEthtoolContext(ctx, args...)
}

// applyRSSHashKeyWithKey runs `ethtool -X <name> hkey <key>` through the
// package runEthtool seam. Key material is never logged.
func applyRSSHashKeyWithKey(name string, key [rssHashKeySize]byte) ([]byte, error) {
	return runEthtool("-X", name, "hkey", formatRSSHashKey(key))
}

// applyRSSHashKeyWithContext runs `ethtool -X <name> hkey <key>` respecting ctx
// cancellation. Key material is never logged.
func applyRSSHashKeyWithContext(ctx context.Context, name string, key [rssHashKeySize]byte) ([]byte, error) {
	return runEthtoolWithContext(ctx, "-X", name, "hkey", formatRSSHashKey(key))
}

// SetRunEthtoolForTest swaps the package runEthtool seam for deterministic unit
// tests in other packages (e.g., pkg/daemon) and returns a restore function.
// Callers must install before launching background workers and restore after
// workers have exited.
func SetRunEthtoolForTest(fn func(args ...string) ([]byte, error)) (restore func()) {
	old := runEthtool
	runEthtool = fn
	return func() { runEthtool = old }
}

// SetRunEthtoolContextForTest swaps the context-aware ethtool hook used by
// RSSKeyReapplier so tests can assert ctx propagation and immediate shutdown
// abort. Callers must install before launching workers and restore after exit.
func SetRunEthtoolContextForTest(fn func(ctx context.Context, args ...string) ([]byte, error)) (restore func()) {
	old := runEthtoolContextHook
	runEthtoolContextHook = fn
	return func() { runEthtoolContextHook = old }
}

type rssTrackedIface struct {
	ifindex    int
	deleted    bool
	needsApply bool
	retryCount int
	nextRetry  time.Time
	gen        uint64
	key        [rssHashKeySize]byte
	hasKey     bool
}

type rssApplyTask struct {
	name    string
	ifindex int
	gen     uint64
	key     [rssHashKeySize]byte
	hasKey  bool
}

// RSSKeyReapplier tracks RSS-configured data interfaces and re-applies the
// cached per-boot RSS hash key asynchronously on netdev re-registration.
//
// All event-handling methods (OnLinkUpdate, QueueResync, SyncFromApplyResult,
// SyncFromCompileResult) are strictly non-blocking and safe for concurrent use.
// Re-application and transient-error retry work is coalesced per interface and
// serialized on the single goroutine running Run(ctx).
type RSSKeyReapplier struct {
	mu            sync.Mutex
	gen           uint64
	tracked       map[string]*rssTrackedIface
	resync        bool
	resyncRetries int
	resyncNext    time.Time
	wake          chan struct{}

	// Optional seams for tests; nil/zero uses production defaults.
	listLinks      func() ([]netlink.Link, error)
	initialBackoff time.Duration
	maxBackoff     time.Duration
	resyncBackoff  time.Duration
	maxRetries     int
	nowFn          func() time.Time
}

// NewRSSKeyReapplier constructs an empty RSSKeyReapplier ready to receive
// SyncFromApplyResult / OnLinkUpdate calls and be driven by Run(ctx).
func NewRSSKeyReapplier() *RSSKeyReapplier {
	return &RSSKeyReapplier{
		tracked: make(map[string]*rssTrackedIface),
		wake:    make(chan struct{}, 1),
	}
}

// SetListLinksForTest overrides the netlink.LinkList call used by QueueResync
// recovery. Returns a restore function.
func (r *RSSKeyReapplier) SetListLinksForTest(fn func() ([]netlink.Link, error)) (restore func()) {
	if r == nil {
		return func() {}
	}
	r.mu.Lock()
	old := r.listLinks
	r.listLinks = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		r.listLinks = old
		r.mu.Unlock()
	}
}

// SetRetryBackoffForTest overrides the transient-error retry backoff parameters
// so tests can exercise retry convergence without wall-clock waits.
func (r *RSSKeyReapplier) SetRetryBackoffForTest(initial, maxD, resync time.Duration, maxRetries int) (restore func()) {
	if r == nil {
		return func() {}
	}
	r.mu.Lock()
	oldInit, oldMax, oldResync, oldMaxRet := r.initialBackoff, r.maxBackoff, r.resyncBackoff, r.maxRetries
	r.initialBackoff = initial
	r.maxBackoff = maxD
	r.resyncBackoff = resync
	r.maxRetries = maxRetries
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		r.initialBackoff = oldInit
		r.maxBackoff = oldMax
		r.resyncBackoff = oldResync
		r.maxRetries = oldMaxRet
		r.mu.Unlock()
	}
}

func (r *RSSKeyReapplier) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func (r *RSSKeyReapplier) retryDelayLocked(attempt int) time.Duration {
	base := r.initialBackoff
	if base <= 0 {
		base = rssRetryInitialBackoff
	}
	capD := r.maxBackoff
	if capD <= 0 {
		capD = rssRetryMaxBackoff
	}
	shift := attempt - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 10 {
		shift = 10
	}
	d := base << uint(shift)
	if d > capD || d <= 0 {
		d = capD
	}
	return d
}

func (r *RSSKeyReapplier) resyncDelayLocked(attempt int) time.Duration {
	base := r.resyncBackoff
	if base <= 0 {
		base = rssResyncRetryBackoff
	}
	capD := r.maxBackoff
	if capD <= 0 {
		capD = rssRetryMaxBackoff
	}
	shift := attempt - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 10 {
		shift = 10
	}
	d := base << uint(shift)
	if d > capD || d <= 0 {
		d = capD
	}
	return d
}

func (r *RSSKeyReapplier) maxRetryAttemptsLocked() int {
	if r.maxRetries > 0 {
		return r.maxRetries
	}
	return rssRetryMaxAttempts
}

// SyncFromApplyResult updates the tracked interface set to match the exact set
// of data interfaces whose RSS hash key was programmed in CompileConfig.
// Removed interfaces are untracked. Interfaces that hit a transient ethtool
// error during CompileConfig (RSSHashKeyPending) are queued for immediate retry.
// A nil result is a no-op (preserving previously tracked interfaces).
func (r *RSSKeyReapplier) SyncFromApplyResult(res *ApplyResult) {
	if r == nil || res == nil {
		return
	}
	r.syncConfigured(res.RSSHashKeyIfaces, res.RSSHashKeyPending, res.rssHashKey, res.rssHashKeySet)
}

// SyncFromCompileResult updates the tracked interface set directly from a
// CompileResult. A nil result is a no-op.
func (r *RSSKeyReapplier) SyncFromCompileResult(res *CompileResult) {
	if r == nil || res == nil {
		return
	}
	r.syncConfigured(res.rssHashKeyIfaces, res.rssHashKeyPending, res.rssHashKey, res.rssHashKeySet)
}

func (r *RSSKeyReapplier) syncConfigured(ifaces map[string]int, pending map[string]bool, key [rssHashKeySize]byte, hasKey bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	next := make(map[string]*rssTrackedIface, len(ifaces))
	needWake := false

	for name, compileIdx := range ifaces {
		if name == "" || compileIdx <= 0 {
			continue
		}
		compilePending := pending[name]
		prev, existed := r.tracked[name]
		if !existed {
			r.gen++
			entry := &rssTrackedIface{
				ifindex:    compileIdx,
				deleted:    false,
				needsApply: compilePending,
				gen:        r.gen,
				key:        key,
				hasKey:     hasKey,
			}
			next[name] = entry
			if entry.needsApply {
				needWake = true
			}
			continue
		}

		// Interface was already tracked. Guard against racing with a
		// concurrent OnLinkUpdate that observed a newer ifindex, a DELLINK, or
		// an uncompleted re-apply while CompileConfig was running.
		if prev.ifindex == compileIdx {
			r.gen++
			if prev.deleted {
				// A DELLINK for this ifindex arrived while CompileConfig was
				// finishing: preserve deleted=true and reconcile against live
				// kernel links instead of blindly clearing deleted.
				prev.gen = r.gen
				if hasKey {
					prev.key = key
					prev.hasKey = true
				}
				next[name] = prev
				r.resync = true
				r.resyncRetries = 0
				r.resyncNext = time.Time{}
				needWake = true
				continue
			}
			// CompileConfig just ran on this exact live ifindex.
			prev.gen = r.gen
			prev.needsApply = compilePending
			prev.retryCount = 0
			prev.nextRetry = time.Time{}
			if hasKey {
				prev.key = key
				prev.hasKey = true
			}
			next[name] = prev
			if prev.needsApply {
				needWake = true
			}
			continue
		}

		// prev.ifindex != compileIdx.
		if prev.deleted || prev.needsApply || prev.ifindex > compileIdx {
			// Concurrent netlink traffic observed a newer ifindex, a pending
			// re-apply, or a disappearance while CompileConfig used an older
			// snapshot. Never regress ifindex backwards or drop needsApply;
			// reconcile against live kernel links.
			r.gen++
			prev.gen = r.gen
			if hasKey {
				prev.key = key
				prev.hasKey = true
			}
			if compilePending && !prev.deleted {
				prev.needsApply = true
				prev.retryCount = 0
				prev.nextRetry = time.Time{}
			}
			next[name] = prev
			r.resync = true
			r.resyncRetries = 0
			r.resyncNext = time.Time{}
			needWake = true
			continue
		}

		// compileIdx > prev.ifindex with !prev.deleted and !prev.needsApply:
		// CompileConfig already observed and programmed the newer ifindex.
		r.gen++
		next[name] = &rssTrackedIface{
			ifindex:    compileIdx,
			deleted:    false,
			needsApply: compilePending,
			gen:        r.gen,
			key:        key,
			hasKey:     hasKey,
		}
		if compilePending {
			needWake = true
		}
	}

	r.tracked = next
	if len(r.tracked) == 0 {
		r.resync = false
		r.resyncRetries = 0
		r.resyncNext = time.Time{}
	}
	if needWake {
		r.signalWake()
	}
}

// TrackedIfindex returns the currently tracked ifindex for name, if any.
func (r *RSSKeyReapplier) TrackedIfindex(name string) (int, bool) {
	if r == nil || name == "" {
		return 0, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.tracked[name]
	if !ok {
		return 0, false
	}
	return entry.ifindex, true
}

// OnLinkUpdate processes one RTNL link notification without blocking.
//   - RTM_DELLINK marks a matching tracked interface as disappeared and cancels
//     any pending re-apply/retry for the vanished device.
//   - RTM_NEWLINK triggers a bounded asynchronous RSS key re-apply ONLY when
//     the tracked interface's ifindex changed, it previously saw RTM_DELLINK,
//     or a previous transient apply failure still needs recovery (needsApply).
//     Normal link DOWN/UP and MAC changes on a cleanly applied interface keep
//     the same ifindex without DELLINK and do not invoke ethtool -X.
func (r *RSSKeyReapplier) OnLinkUpdate(update netlink.LinkUpdate) {
	if r == nil {
		return
	}
	if update.Header.Type != unix.RTM_NEWLINK && update.Header.Type != unix.RTM_DELLINK {
		return
	}
	// #20705: AF_BRIDGE link notifications (such as bridge-port detach
	// RTM_DELLINK) are bridge-membership events for a still-existing netdev,
	// not physical device deletions or rebinds; never mark entry.deleted or
	// wipe pending retry/needsApply state on bridge-family events.
	if update.IfInfomsg.Family == unix.AF_BRIDGE {
		return
	}

	var name string
	var index int
	if update.Link != nil {
		if attrs := update.Link.Attrs(); attrs != nil {
			name = attrs.Name
			index = attrs.Index
		}
	}
	if index == 0 {
		index = int(update.IfInfomsg.Index)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.tracked) == 0 {
		return
	}

	switch update.Header.Type {
	case unix.RTM_DELLINK:
		if name != "" {
			entry, ok := r.tracked[name]
			if !ok {
				return
			}
			// Ignore a stale out-of-order DELLINK for an older ifindex after
			// the interface already re-registered under a newer ifindex.
			if index > 0 && entry.ifindex > 0 && entry.ifindex != index {
				return
			}
			r.gen++
			entry.gen = r.gen
			entry.deleted = true
			entry.needsApply = false
			entry.retryCount = 0
			entry.nextRetry = time.Time{}
			return
		}
		if index > 0 {
			for _, entry := range r.tracked {
				if entry.ifindex == index {
					r.gen++
					entry.gen = r.gen
					entry.deleted = true
					entry.needsApply = false
					entry.retryCount = 0
					entry.nextRetry = time.Time{}
				}
			}
		}

	case unix.RTM_NEWLINK:
		if name == "" || index <= 0 {
			return
		}
		entry, ok := r.tracked[name]
		if !ok {
			return
		}
		if !entry.deleted && entry.ifindex == index && !entry.needsApply {
			return
		}
		r.gen++
		entry.gen = r.gen
		entry.ifindex = index
		entry.deleted = false
		entry.needsApply = true
		entry.retryCount = 0
		entry.nextRetry = time.Time{}
		r.signalWake()
	}
}

// QueueResync schedules a non-blocking kernel link-table check on the worker
// goroutine (e.g. after a netlink ENOBUFS resubscribe) to catch any VF reset
// that occurred while link notifications were dropped. When no interfaces are
// tracked it is a no-op and performs no syscalls.
func (r *RSSKeyReapplier) QueueResync() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if len(r.tracked) == 0 {
		r.mu.Unlock()
		return
	}
	r.resync = true
	r.resyncRetries = 0
	r.resyncNext = time.Time{}
	r.signalWake()
	r.mu.Unlock()
}

func (r *RSSKeyReapplier) signalWake() {
	if r.wake == nil {
		return
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Run drains coalesced RSS key re-applications, gap resyncs, and bounded
// exponential-backoff retries on a single goroutine until ctx is cancelled.
func (r *RSSKeyReapplier) Run(ctx context.Context) {
	if r == nil || ctx == nil {
		return
	}
	for {
		if !r.drainDue(ctx) {
			return
		}
		delay, hasTimer := r.nextTimerDelay()
		if !hasTimer {
			select {
			case <-ctx.Done():
				return
			case <-r.wake:
			}
			continue
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-r.wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

func (r *RSSKeyReapplier) nextTimerDelay() (time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	var earliest time.Time
	hasAny := false

	consider := func(at time.Time) {
		if !hasAny || at.Before(earliest) {
			earliest = at
			hasAny = true
		}
	}

	if r.resync && len(r.tracked) > 0 {
		if r.resyncNext.IsZero() {
			return 0, true
		}
		consider(r.resyncNext)
	}
	maxRet := r.maxRetryAttemptsLocked()
	for _, entry := range r.tracked {
		if entry.deleted || !entry.needsApply {
			continue
		}
		if entry.nextRetry.IsZero() {
			if entry.retryCount == 0 {
				return 0, true
			}
			// Exhausted automatic timer retries; wait for next RTM_NEWLINK/QueueResync.
			continue
		}
		if entry.retryCount <= maxRet {
			consider(entry.nextRetry)
		}
	}
	if !hasAny {
		return 0, false
	}
	delay := earliest.Sub(now)
	if delay < 0 {
		delay = 0
	}
	return delay, true
}

func (r *RSSKeyReapplier) drainDue(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}

	// Handle any due gap resync first so missed ifindex changes become due.
	now := r.now()
	r.mu.Lock()
	doResync := r.resync && len(r.tracked) > 0 && (r.resyncNext.IsZero() || !now.Before(r.resyncNext))
	var resyncSnapGen uint64
	var lister func() ([]netlink.Link, error)
	if doResync {
		r.resync = false
		r.resyncNext = time.Time{}
		resyncSnapGen = r.gen
		lister = r.listLinks
	}
	r.mu.Unlock()

	if doResync {
		if lister == nil {
			lister = netlink.LinkList
		}
		links, err := lister()
		if ctx.Err() != nil {
			return false
		}
		if err != nil {
			r.mu.Lock()
			if len(r.tracked) > 0 {
				r.resyncRetries++
				if r.resyncRetries <= r.maxRetryAttemptsLocked() {
					r.resync = true
					r.resyncNext = r.now().Add(r.resyncDelayLocked(r.resyncRetries))
				}
			}
			r.mu.Unlock()
			slog.Warn("RSS hash key re-apply: link resync failed", "err", err)
		} else {
			r.reconcileLinks(links, resyncSnapGen)
		}
	}

	for {
		if ctx.Err() != nil {
			return false
		}
		task, ok := r.popNextDue()
		if !ok {
			return true
		}
		r.applyOne(ctx, task)
	}
}

func (r *RSSKeyReapplier) reconcileLinks(links []netlink.Link, snapGen uint64) {
	present := make(map[string]int, len(links))
	for _, l := range links {
		if l == nil {
			continue
		}
		attrs := l.Attrs()
		if attrs == nil || attrs.Name == "" || attrs.Index <= 0 {
			continue
		}
		present[attrs.Name] = attrs.Index
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.resyncRetries = 0
	r.resyncNext = time.Time{}
	for name, entry := range r.tracked {
		// Generation fence: skip any entry mutated by a newer OnLinkUpdate or
		// SyncFromApplyResult while netlink.LinkList() was in flight so stale
		// snapshot data can never roll ifindex backwards or drop needsApply.
		if entry.gen > snapGen {
			continue
		}
		idx, ok := present[name]
		if !ok {
			if !entry.deleted {
				r.gen++
				entry.gen = r.gen
				entry.deleted = true
				entry.needsApply = false
				entry.retryCount = 0
				entry.nextRetry = time.Time{}
			}
			continue
		}
		if entry.deleted || entry.ifindex != idx {
			r.gen++
			entry.gen = r.gen
			entry.ifindex = idx
			entry.deleted = false
			entry.needsApply = true
			entry.retryCount = 0
			entry.nextRetry = time.Time{}
			continue
		}
		if entry.needsApply {
			// Interface still owed a key apply after an earlier transient error:
			// re-arm immediate retry on gap resync.
			entry.retryCount = 0
			entry.nextRetry = time.Time{}
		}
	}
}

func (r *RSSKeyReapplier) popNextDue() (rssApplyTask, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	var best string
	for name, entry := range r.tracked {
		if entry.deleted || !entry.needsApply {
			continue
		}
		if entry.nextRetry.IsZero() {
			if entry.retryCount > 0 {
				// Exhausted automatic timer retries.
				continue
			}
		} else if now.Before(entry.nextRetry) {
			continue
		}
		if best == "" || name < best {
			best = name
		}
	}
	if best == "" {
		return rssApplyTask{}, false
	}
	entry := r.tracked[best]
	return rssApplyTask{
		name:    best,
		ifindex: entry.ifindex,
		gen:     entry.gen,
		key:     entry.key,
		hasKey:  entry.hasKey,
	}, true
}

func (r *RSSKeyReapplier) applyOne(ctx context.Context, task rssApplyTask) {
	key := task.key
	if !task.hasKey {
		var err error
		key, err = rssHashKeyForBoot()
		if err != nil {
			slog.Warn("RSS hash key re-apply: failed to load per-boot key",
				"interface", task.name, "err", err)
			r.recordApplyOutcome(task, nil, err)
			return
		}
	}
	out, err := applyRSSHashKeyWithContext(ctx, task.name, key)
	if ctx.Err() != nil {
		return
	}
	r.recordApplyOutcome(task, out, err)
	if err != nil {
		slog.Warn("RSS hash key re-apply: ethtool -X failed",
			"interface", task.name, "ifindex", task.ifindex,
			"err", fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(out))))
		return
	}
	slog.Info("RSS hash key re-applied after interface re-registration",
		"interface", task.name, "ifindex", task.ifindex)
}

func (r *RSSKeyReapplier) recordApplyOutcome(task rssApplyTask, out []byte, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	entry, ok := r.tracked[task.name]
	if !ok || entry.deleted || entry.gen != task.gen {
		// Untracked, deleted, or superseded by a newer link/config event while
		// ethtool -X was in flight: do not clobber the newer state.
		return
	}
	if err == nil {
		entry.needsApply = false
		entry.retryCount = 0
		entry.nextRetry = time.Time{}
		return
	}
	if isRSSUnsupported(out, err) {
		// Driver permanently refuses RSS key setting: stop retrying.
		entry.needsApply = false
		entry.retryCount = 0
		entry.nextRetry = time.Time{}
		return
	}
	// Transient error (e.g. EBUSY/EAGAIN/ENODEV during VF channel init): keep
	// needsApply=true and schedule bounded exponential-backoff retry.
	entry.retryCount++
	if entry.retryCount <= r.maxRetryAttemptsLocked() {
		entry.nextRetry = r.now().Add(r.retryDelayLocked(entry.retryCount))
	} else {
		// Automatic timer retries exhausted; keep needsApply=true so any
		// subsequent RTM_NEWLINK (carrier up) or QueueResync recovers it.
		entry.nextRetry = time.Time{}
	}
}
