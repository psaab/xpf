package tailscale

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// maxDataplaneAllowedIPsPerPeer mirrors userspace-dp's MAX_ALLOWED_IPS_PER_PEER (#20163).
const maxDataplaneAllowedIPsPerPeer = 256

// pendingRemoteCleanup retains an owed remote route withdrawal or ephemeral
// deregistration along with its original coordinator client and node identity
// after a failed Stop (#20718), HA demotion (#19625), or live coordinator
// switch (#20712).
type pendingRemoteCleanup struct {
	serverURL      string
	proto          string
	ctrl           ControlClient
	nodePub        Key
	withdrawRoutes bool
	deregister     bool
	attempts       int
	nextRetryAt    time.Time
}

const (
	coordCleanupBaseBackoff = 10 * time.Second
	coordCleanupMaxBackoff  = 5 * time.Minute
)

func coordCleanupBackoff(attempts int) time.Duration {
	if attempts <= 0 {
		return 0
	}
	d := coordCleanupBaseBackoff
	for i := 1; i < attempts && d < coordCleanupMaxBackoff; i++ {
		d *= 2
	}
	if d > coordCleanupMaxBackoff {
		return coordCleanupMaxBackoff
	}
	return d
}

func (p *pendingRemoteCleanup) empty() bool {
	return p == nil || p.ctrl == nil || p.nodePub.IsZero() || (!p.withdrawRoutes && !p.deregister)
}

func (p *pendingRemoteCleanup) clone() *pendingRemoteCleanup {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (p *pendingRemoteCleanup) matchesTarget(serverURL, proto string, nodePub Key) bool {
	return p != nil && p.serverURL == serverURL && p.proto == proto && p.nodePub == nodePub
}

// appendUniqueRemoteCleanup merges item into list keyed by (serverURL, proto,
// nodePub) so repeated switches/stops never accumulate duplicate obligations or
// leak replaced clients (#20712, #20718). Returns any replaced distinct client
// to be closed by the caller outside locks.
func appendUniqueRemoteCleanup(list []*pendingRemoteCleanup, item *pendingRemoteCleanup) ([]*pendingRemoteCleanup, ControlClient) {
	if item.empty() {
		return list, nil
	}
	for i, existing := range list {
		if existing != nil && existing.matchesTarget(item.serverURL, item.proto, item.nodePub) {
			var replaced ControlClient
			if existing.ctrl != nil && existing.ctrl != item.ctrl {
				replaced = existing.ctrl
			}
			merged := item.clone()
			merged.withdrawRoutes = existing.withdrawRoutes || item.withdrawRoutes
			merged.deregister = existing.deregister || item.deregister
			list[i] = merged
			return list, replaced
		}
	}
	return append(list, item.clone()), nil
}

// closeUniqueControlClients closes every non-nil client in clients that is not
// present in keep, closing each distinct client at most once.
func closeUniqueControlClients(keep []ControlClient, clients ...ControlClient) {
	closed := make([]ControlClient, 0, len(clients))
	for _, cl := range clients {
		if cl == nil {
			continue
		}
		skip := false
		for _, k := range keep {
			if k == cl {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		for _, prev := range closed {
			if prev == cl {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		closed = append(closed, cl)
		closeControlClient(cl)
	}
}

// boundedSwitchCleanupContext bounds an old-coordinator retirement attempt
// during a live switch so a blackholed previous coordinator cannot exhaust the
// caller's deadline before Register on the healthy new coordinator (#20712).
func boundedSwitchCleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil || ctx.Err() != nil {
		return context.WithTimeout(context.Background(), stopDeregisterTimeout)
	}
	dur := stopDeregisterTimeout
	if deadline, ok := ctx.Deadline(); ok {
		rem := time.Until(deadline)
		if rem <= 0 {
			return context.WithTimeout(ctx, time.Millisecond)
		}
		half := rem / 2
		if half < dur {
			dur = half
		}
		if dur < time.Millisecond {
			dur = time.Millisecond
		}
	}
	return context.WithTimeout(ctx, dur)
}

func executeRemoteCleanup(ctx context.Context, p *pendingRemoteCleanup) []string {
	if p.empty() {
		return nil
	}
	var errs []string
	dctx, dcancel := boundedContext(ctx, stopDeregisterTimeout)
	defer dcancel()
	if p.withdrawRoutes {
		if _, err := p.ctrl.UpdateRoutes(dctx, RouteUpdateRequest{
			PublicKeyHex:     p.nodePub.Hex(),
			AdvertisedRoutes: nil,
		}); err != nil {
			errs = append(errs, fmt.Sprintf("withdraw remote routes: %s", SanitizeError(err.Error())))
		} else {
			p.withdrawRoutes = false
		}
	}
	if p.deregister {
		if err := p.ctrl.Deregister(dctx, p.nodePub.Hex()); err != nil {
			errs = append(errs, fmt.Sprintf("deregister: %s", SanitizeError(err.Error())))
		} else {
			p.deregister = false
		}
	}
	return errs
}

// executeRemoteCleanups runs every non-empty remote cleanup in items,
// returning those that still have remaining work, any clients whose obligations
// completed (for closing outside locks), and all sanitized errors.
func executeRemoteCleanups(ctx context.Context, items []*pendingRemoteCleanup) (remaining []*pendingRemoteCleanup, drainedClients []ControlClient, errs []string) {
	for _, p := range items {
		if p.empty() {
			if p != nil && p.ctrl != nil {
				drainedClients = append(drainedClients, p.ctrl)
			}
			continue
		}
		cp := p.clone()
		if rErrs := executeRemoteCleanup(ctx, cp); len(rErrs) > 0 {
			errs = append(errs, rErrs...)
		}
		if !cp.empty() {
			remaining = append(remaining, cp)
		} else if cp.ctrl != nil {
			drainedClients = append(drainedClients, cp.ctrl)
		}
	}
	return remaining, drainedClients, errs
}

func remoteCleanupClients(items []*pendingRemoteCleanup) []ControlClient {
	out := make([]ControlClient, 0, len(items))
	for _, p := range items {
		if p != nil && p.ctrl != nil {
			out = append(out, p.ctrl)
		}
	}
	return out
}

func (p *pendingStandbyCleanup) clone() *pendingStandbyCleanup {
	if p == nil {
		return nil
	}
	cp := &pendingStandbyCleanup{gen: p.gen}
	if len(p.remotes) > 0 {
		cp.remotes = make([]*pendingRemoteCleanup, len(p.remotes))
		for i, r := range p.remotes {
			cp.remotes[i] = r.clone()
		}
	}
	return cp
}

func (p *pendingStandbyCleanup) hasWork() bool {
	if p == nil {
		return false
	}
	for _, r := range p.remotes {
		if !r.empty() {
			return true
		}
	}
	return false
}

// prefixesEqual compares two canonical prefix slices for set equality (#20706).
func prefixesEqual(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	counts := make(map[netip.Prefix]int, len(a))
	for _, p := range a {
		counts[p.Masked()]++
	}
	for _, p := range b {
		m := p.Masked()
		n, ok := counts[m]
		if !ok || n == 0 {
			return false
		}
		if n == 1 {
			delete(counts, m)
		} else {
			counts[m] = n - 1
		}
	}
	return len(counts) == 0
}

// pendingDataplaneRelease tracks an owed dataplane release, local route
// withdrawal, or remote coordinator withdrawal/deregistration after a failed
// Stop/service deletion (#20184, #20718).
type pendingDataplaneRelease struct {
	gen             uint64
	iface           string
	routingInstance string
	releaseDP       bool
	withdrawRoutes  bool
	remotes         []*pendingRemoteCleanup
}

func (p *pendingDataplaneRelease) clone() *pendingDataplaneRelease {
	if p == nil {
		return nil
	}
	cp := *p
	if len(p.remotes) > 0 {
		cp.remotes = make([]*pendingRemoteCleanup, len(p.remotes))
		for i, r := range p.remotes {
			cp.remotes[i] = r.clone()
		}
	}
	return &cp
}

func (p *pendingDataplaneRelease) hasWork() bool {
	if p == nil {
		return false
	}
	if p.releaseDP || p.withdrawRoutes {
		return true
	}
	for _, r := range p.remotes {
		if !r.empty() {
			return true
		}
	}
	return false
}

// HasPendingRelease reports whether an earlier Stop/service deletion failed to
// release the userspace dataplane claim, withdraw local routes, or complete
// remote coordinator withdrawal/deregistration (#20184, #20718).
func (c *Controller) HasPendingRelease() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pendingRelease != nil && c.pendingRelease.hasWork() && (c.cfg == nil || !c.haActive)
}

// RetryPendingRelease retries any owed dataplane release, local route
// withdrawal, or remote coordinator cleanup from an earlier failed Stop/service
// deletion without repeating already-succeeded local releases (#20184, #20718).
func (c *Controller) RetryPendingRelease(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.retryPendingReleaseOp(ctx)
}

func (c *Controller) retryPendingReleaseOp(ctx context.Context) error {
	c.mu.Lock()
	if c.pendingRelease == nil || !c.pendingRelease.hasWork() || (c.cfg != nil && c.haActive) {
		c.mu.Unlock()
		return nil
	}
	pending := c.pendingRelease.clone()
	dp := c.dp
	routes := c.routes
	c.mu.Unlock()

	var errs []string
	if pending.releaseDP && dp != nil {
		if _, err := dp.TailscaleClaim(dpuserspace.TailscaleClaimRequest{
			Interface: pending.iface,
			Release:   true,
		}); err != nil {
			errs = append(errs, fmt.Sprintf("release dataplane: %s", SanitizeError(err.Error())))
		} else {
			pending.releaseDP = false
		}
	} else if dp == nil {
		pending.releaseDP = false
	}
	if pending.withdrawRoutes && routes != nil {
		if err := routes.SyncTailscaleRoutes(pending.iface, pending.routingInstance, nil); err != nil {
			errs = append(errs, fmt.Sprintf("withdraw routes: %s", SanitizeError(err.Error())))
		} else {
			pending.withdrawRoutes = false
		}
	} else if routes == nil {
		pending.withdrawRoutes = false
	}
	remainingRemotes, drainedClients, remErrs := executeRemoteCleanups(ctx, pending.remotes)
	errs = append(errs, remErrs...)
	pending.remotes = remainingRemotes

	c.mu.Lock()
	// Fenced against a replacement service taking over while cleanup was in flight.
	if (c.cfg != nil && c.haActive) || c.pendingRelease == nil || c.pendingRelease.gen != pending.gen {
		keep := make([]ControlClient, 0, 1+len(c.pendingCoordCleanups))
		if c.control != nil {
			keep = append(keep, c.control)
		}
		keep = append(keep, remoteCleanupClients(c.pendingCoordCleanups)...)
		if c.pendingRelease != nil {
			keep = append(keep, remoteCleanupClients(c.pendingRelease.remotes)...)
		}
		c.mu.Unlock()
		toClose := append(drainedClients, remoteCleanupClients(remainingRemotes)...)
		closeUniqueControlClients(keep, toClose...)
		return nil
	}
	if pending.hasWork() {
		c.pendingRelease = pending.clone()
		c.lastErr = SanitizeError(strings.Join(errs, "; "))
		keep := remoteCleanupClients(c.pendingRelease.remotes)
		c.mu.Unlock()
		closeUniqueControlClients(keep, drainedClients...)
		return fmt.Errorf("tailscale release retry incomplete: %s", strings.Join(errs, "; "))
	}
	c.pendingRelease = nil
	c.lastErr = ""
	c.mu.Unlock()
	closeUniqueControlClients(nil, drainedClients...)
	return nil
}

// HasPendingCoordCleanups reports whether an earlier live coordinator switch
// (or replacement onto a different coordinator) still owes remote withdrawal
// or ephemeral deregistration against a previously used coordinator (#20712).
// Deliberately decoupled from NeedsActiveReconcile so an unreachable old
// coordinator never blocks STUN, SyncMap, or endpoint publishing on the live
// coordinator.
func (c *Controller) HasPendingCoordCleanups() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pendingCoordCleanups {
		if !p.empty() {
			return true
		}
	}
	return false
}

// liveControlClientsLocked returns every ControlClient currently referenced by
// c.control or any retained cleanup queue under c.mu so callers never close or
// zeroize a client still owed remote withdrawal/deregistration (#20712, #20718).
func (c *Controller) liveControlClientsLocked() []ControlClient {
	keep := make([]ControlClient, 0, 1+len(c.pendingCoordCleanups))
	if c.control != nil {
		keep = append(keep, c.control)
	}
	keep = append(keep, remoteCleanupClients(c.pendingCoordCleanups)...)
	if c.pendingCleanup != nil {
		keep = append(keep, remoteCleanupClients(c.pendingCleanup.remotes)...)
	}
	if c.pendingRelease != nil {
		keep = append(keep, remoteCleanupClients(c.pendingRelease.remotes)...)
	}
	return keep
}

// isClientRetainedLocked reports whether cl is referenced by any deferred
// remote cleanup queue under c.mu so active reconciliation constructs a fresh
// client rather than mutating keys on a retained cleanup client (#20712).
func (c *Controller) isClientRetainedLocked(cl ControlClient) bool {
	if cl == nil {
		return false
	}
	for _, p := range c.pendingCoordCleanups {
		if !p.empty() && p.ctrl == cl {
			return true
		}
	}
	if c.pendingCleanup != nil {
		for _, p := range c.pendingCleanup.remotes {
			if !p.empty() && p.ctrl == cl {
				return true
			}
		}
	}
	if c.pendingRelease != nil {
		for _, p := range c.pendingRelease.remotes {
			if !p.empty() && p.ctrl == cl {
				return true
			}
		}
	}
	return false
}

// RetryPendingCoordCleanups retries deferred remote cleanup against previously
// departed coordinators without re-running healthy active registration or
// dataplane claims (#20712). Explicit calls bypass exponential backoff.
func (c *Controller) RetryPendingCoordCleanups(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.retryPendingCoordCleanupsOp(ctx, nil, false)
}

// fencePendingCoordCleanupsLocked drops any queued old-coordinator cleanup that
// targets the coordinator + nodePub the controller has now freshly registered
// with so an obsolete failed withdrawal can never clobber a live registration
// (#20712).
func (c *Controller) fencePendingCoordCleanupsLocked(serverURL, proto string, nodePub Key) []ControlClient {
	if len(c.pendingCoordCleanups) == 0 {
		return nil
	}
	var toClose []ControlClient
	kept := c.pendingCoordCleanups[:0]
	for _, p := range c.pendingCoordCleanups {
		if p.empty() || p.matchesTarget(serverURL, proto, nodePub) {
			if p != nil && p.ctrl != nil {
				toClose = append(toClose, p.ctrl)
			}
			continue
		}
		kept = append(kept, p)
	}
	c.pendingCoordCleanups = kept
	return toClose
}

// retryPendingCoordCleanupsOp retries failed old-coordinator withdrawals saved
// during earlier live coordinator switches (#20712). When skip is non-nil, the
// entry matching skip's target is left untouched so a freshly failed switch is
// never double-attempted in the same reconcileOp call. When respectBackoff is
// true (opportunistic SyncMap/post-reconcile drains), entries with a future
// nextRetryAt are deferred without stalling the active control loop. Caller
// holds c.opMu.
func (c *Controller) retryPendingCoordCleanupsOp(ctx context.Context, skip *pendingRemoteCleanup, respectBackoff bool) error {
	now := c.nowFn()
	c.mu.Lock()
	if len(c.pendingCoordCleanups) == 0 {
		c.mu.Unlock()
		return nil
	}
	snap := make([]*pendingRemoteCleanup, len(c.pendingCoordCleanups))
	for i, p := range c.pendingCoordCleanups {
		snap[i] = p.clone()
	}
	liveReg := c.registered
	curURL := c.controlServerURL
	curProto := c.controlProto
	curPub := c.ackedNodePub
	if curPub.IsZero() {
		curPub = c.nodePub
	}
	c.mu.Unlock()

	var stillPending []*pendingRemoteCleanup
	var toClose []ControlClient
	var errs []string
	for _, p := range snap {
		if p.empty() {
			if p != nil && p.ctrl != nil {
				toClose = append(toClose, p.ctrl)
			}
			continue
		}
		if liveReg && p.matchesTarget(curURL, curProto, curPub) {
			if p.ctrl != nil {
				toClose = append(toClose, p.ctrl)
			}
			continue
		}
		if skip != nil && p.matchesTarget(skip.serverURL, skip.proto, skip.nodePub) {
			stillPending = append(stillPending, p)
			continue
		}
		if respectBackoff && !p.nextRetryAt.IsZero() && now.Before(p.nextRetryAt) {
			stillPending = append(stillPending, p)
			continue
		}
		if ctx != nil && ctx.Err() != nil {
			stillPending = append(stillPending, p)
			continue
		}
		sctx, scancel := boundedSwitchCleanupContext(ctx)
		rErrs := executeRemoteCleanup(sctx, p)
		scancel()
		if len(rErrs) > 0 && !p.empty() {
			errs = append(errs, rErrs...)
			p.attempts++
			p.nextRetryAt = c.nowFn().Add(coordCleanupBackoff(p.attempts))
			stillPending = append(stillPending, p)
		} else if p.ctrl != nil {
			toClose = append(toClose, p.ctrl)
		}
	}

	c.mu.Lock()
	c.pendingCoordCleanups = stillPending
	keep := c.liveControlClientsLocked()
	c.mu.Unlock()
	closeUniqueControlClients(keep, toClose...)
	if len(errs) > 0 {
		return fmt.Errorf("tailscale old coordinator cleanup incomplete: %s", strings.Join(errs, "; "))
	}
	return nil
}

// invalidateExpiredSessionOp clears registration trust, withdraws local routes,
// and evicts dataplane peers when the control plane rejects/expires the node
// session (#19969). Caller holds c.opMu.
func (c *Controller) invalidateExpiredSessionOp(cfg *config.TailscaleConfig, cause error) {
	c.mu.Lock()
	dp := c.dp
	routes := c.routes
	c.registered = false
	c.ackedRegCfg = nil
	c.ackedNodePub.Zero()
	c.ackedEndpoints = nil
	c.peers = nil
	c.selfIPs = nil
	c.acceptedRoutes = nil
	c.hasPacketFilter = false
	c.packetFilter = nil
	clear(c.learnedEndpoints)
	clear(c.mapEndpoints)
	clear(c.peerDERPActive)
	if cause != nil {
		c.lastErr = SanitizeError(cause.Error())
	}
	c.mu.Unlock()

	if dp != nil && cfg != nil {
		_, _ = dp.TailscaleSyncPeers(dpuserspace.TailscalePeerSyncRequest{
			Interface: cfg.Interface,
			Peers:     nil,
		})
	}
	if routes != nil && cfg != nil {
		_ = routes.SyncTailscaleRoutes(cfg.Interface, cfg.RoutingInstance, nil)
	}
}

// buildWirePeers validates and converts peers for userspace-dp sync (#20163):
// invalid/unspecified/zoned endpoints degrade to DERP-only (""), while peers
// with invalid/zero pubkeys or exceeding maxDataplaneAllowedIPsPerPeer are
// omitted and reported rather than poisoning the whole snapshot or installing
// blackhole routes for un-admitted peers.
func buildWirePeers(peers []PeerInfo) (wirePeers []dpuserspace.TailscalePeerWire, admitted []PeerInfo, refused []string) {
	wirePeers = make([]dpuserspace.TailscalePeerWire, 0, len(peers))
	admitted = make([]PeerInfo, 0, len(peers))
	for _, p := range peers {
		k, err := ParseKeyHex(p.PublicKeyHex)
		if err != nil || k.IsZero() {
			refused = append(refused, fmt.Sprintf("peer %q refused: invalid or zero public key", p.PublicKeyHex))
			continue
		}
		if len(p.AllowedIPs) > maxDataplaneAllowedIPsPerPeer {
			refused = append(refused, fmt.Sprintf("peer %s refused: %d allowed IPs exceeds cap %d",
				p.PublicKeyHex[:min(12, len(p.PublicKeyHex))], len(p.AllowedIPs), maxDataplaneAllowedIPsPerPeer))
			continue
		}
		ep := ""
		if valid, ok := sanitizeEndpoint(p.ActiveEndpoint); ok {
			ep = valid.String()
		} else {
			for _, cand := range p.Endpoints {
				if valid, ok := sanitizeEndpoint(cand); ok {
					ep = valid.String()
					break
				}
			}
		}
		allowed := make([]string, 0, len(p.AllowedIPs))
		for _, a := range p.AllowedIPs {
			if a.IsValid() {
				allowed = append(allowed, a.Masked().String())
			}
		}
		wirePeers = append(wirePeers, dpuserspace.TailscalePeerWire{
			PublicKeyHex: p.PublicKeyHex,
			Endpoint:     ep,
			AllowedIPs:   allowed,
			DERPRegion:   p.DERPRegion,
		})
		admitted = append(admitted, p)
	}
	return wirePeers, admitted, refused
}

// HasPendingStandbyCleanup reports whether an earlier HA demotion left remote
// coordinator route withdrawal or deregistration incomplete (#19625).
func (c *Controller) HasPendingStandbyCleanup() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.haActive && c.pendingCleanup != nil && c.pendingCleanup.gen == c.haGen && c.pendingCleanup.hasWork()
}

// RetryPendingStandbyCleanup retries generation-bound remote standby cleanup
// owed from an earlier failed HA demotion, refusing to run if the node has
// since promoted to a newer HA epoch (#19625).
func (c *Controller) RetryPendingStandbyCleanup(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	if c.haActive || c.pendingCleanup == nil || c.pendingCleanup.gen != c.haGen || !c.pendingCleanup.hasWork() {
		c.mu.Unlock()
		return nil
	}
	pending := c.pendingCleanup.clone()
	c.mu.Unlock()

	remaining, drained, errs := executeRemoteCleanups(ctx, pending.remotes)

	c.mu.Lock()
	if c.haActive || c.haGen != pending.gen {
		keep := make([]ControlClient, 0, 1+len(c.pendingCoordCleanups))
		if c.control != nil {
			keep = append(keep, c.control)
		}
		keep = append(keep, remoteCleanupClients(c.pendingCoordCleanups)...)
		c.mu.Unlock()
		closeUniqueControlClients(keep, append(drained, remoteCleanupClients(remaining)...)...)
		return nil
	}
	if len(remaining) > 0 {
		c.pendingCleanup = &pendingStandbyCleanup{
			gen:     pending.gen,
			remotes: remaining,
		}
		c.lastErr = SanitizeError(strings.Join(errs, "; "))
		keep := append([]ControlClient{c.control}, remoteCleanupClients(remaining)...)
		c.mu.Unlock()
		closeUniqueControlClients(keep, drained...)
		return fmt.Errorf("tailscale standby cleanup retry incomplete: %s", strings.Join(errs, "; "))
	}
	c.pendingCleanup = nil
	c.lastErr = ""
	keep := []ControlClient{c.control}
	c.mu.Unlock()
	closeUniqueControlClients(keep, drained...)
	return nil
}

// Stop shuts down the Tailscale controller, releases the AF_XDP UDP claim,
// deregisters ephemeral nodes with a bounded context, and zeroizes key material.
func (c *Controller) Stop(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.stopOp(ctx)
}

func (c *Controller) stopOp(ctx context.Context) error {
	c.mu.Lock()
	cfg := cloneTailscaleConfig(c.cfg)
	ctrl := c.control
	ctrlURL := c.controlServerURL
	ctrlProto := c.controlProto
	dp := c.dp
	routes := c.routes
	registered := c.registered
	nodePub := c.nodePub
	ackedRegCfg := cloneTailscaleConfig(c.ackedRegCfg)
	ackedNodePub := c.ackedNodePub
	advertised := append([]netip.Prefix(nil), c.advertised...)
	var pending *pendingStandbyCleanup
	if c.pendingCleanup != nil {
		pending = c.pendingCleanup.clone()
	}
	var pendingRel *pendingDataplaneRelease
	if c.pendingRelease != nil {
		pendingRel = c.pendingRelease.clone()
	}
	var pendingCoords []*pendingRemoteCleanup
	if len(c.pendingCoordCleanups) > 0 {
		pendingCoords = make([]*pendingRemoteCleanup, len(c.pendingCoordCleanups))
		for i, p := range c.pendingCoordCleanups {
			pendingCoords[i] = p.clone()
		}
	}
	c.mu.Unlock()

	if cfg == nil && pendingRel != nil && len(pendingCoords) == 0 {
		return c.retryPendingReleaseOp(ctx)
	}

	// #20718 & #20712: collect and execute ALL owed remote cleanups (live
	// registration, inherited standby cleanup, queued old-coordinator switches,
	// and carried-forward pendingRelease remotes from an earlier failed Stop)
	// and retain any still-failing entries on c.pendingRelease so Stop reports
	// incomplete cleanup and RetryPendingRelease drains them without repeating
	// already-succeeded local releases.
	var stopErrs []string
	var owedRemotes []*pendingRemoteCleanup
	var allCandidateClients []ControlClient
	if ctrl != nil {
		allCandidateClients = append(allCandidateClients, ctrl)
	}
	addOwed := func(item *pendingRemoteCleanup) {
		if item != nil && item.ctrl != nil {
			allCandidateClients = append(allCandidateClients, item.ctrl)
		}
		if item.empty() {
			return
		}
		var rep ControlClient
		owedRemotes, rep = appendUniqueRemoteCleanup(owedRemotes, item)
		if rep != nil {
			allCandidateClients = append(allCandidateClients, rep)
		}
	}
	if registered && ctrl != nil && cfg != nil {
		pub := ackedNodePub
		if pub.IsZero() {
			pub = nodePub
		}
		if !pub.IsZero() {
			dereg := cfg.Ephemeral || (ackedRegCfg != nil && ackedRegCfg.Ephemeral)
			withdraw := !dereg && (len(advertised) > 0 || len(cfg.EffectiveAdvertisePrefixes()) > 0)
			if dereg || withdraw {
				addOwed(&pendingRemoteCleanup{
					serverURL:      ctrlURL,
					proto:          ctrlProto,
					ctrl:           ctrl,
					nodePub:        pub,
					withdrawRoutes: withdraw,
					deregister:     dereg,
				})
			}
		}
	}
	if pending != nil {
		for _, r := range pending.remotes {
			addOwed(r)
		}
	}
	for _, r := range pendingCoords {
		addOwed(r)
	}
	if pendingRel != nil {
		for _, r := range pendingRel.remotes {
			addOwed(r)
		}
	}
	retainedRemotes, drainedClients, rErrs := executeRemoteCleanups(ctx, owedRemotes)
	stopErrs = append(stopErrs, rErrs...)
	allCandidateClients = append(allCandidateClients, drainedClients...)

	needReleaseRetry := false
	needRouteRetry := false
	relIface := ""
	relRI := ""
	if cfg != nil {
		relIface = cfg.Interface
		relRI = cfg.RoutingInstance
	} else if pendingRel != nil {
		relIface = pendingRel.iface
		relRI = pendingRel.routingInstance
	}
	if dp != nil && (cfg != nil || (pendingRel != nil && pendingRel.releaseDP)) {
		if _, err := dp.TailscaleClaim(dpuserspace.TailscaleClaimRequest{
			Interface: relIface,
			Release:   true,
		}); err != nil {
			needReleaseRetry = true
			stopErrs = append(stopErrs, fmt.Sprintf("release dataplane: %s", SanitizeError(err.Error())))
		}
	}
	if routes != nil && (cfg != nil || (pendingRel != nil && pendingRel.withdrawRoutes)) {
		if err := routes.SyncTailscaleRoutes(relIface, relRI, nil); err != nil {
			needRouteRetry = true
			stopErrs = append(stopErrs, fmt.Sprintf("withdraw routes: %s", SanitizeError(err.Error())))
		}
	}

	c.mu.Lock()
	c.registered = false
	c.dataplaneActive = false
	c.claimedLogicalIdx = 0
	c.haActive = false
	c.haGen++
	c.standbyTakeoverReady = false
	c.standbyReadinessErr = ""
	c.pendingCleanup = nil
	c.pendingCoordCleanups = nil
	if needReleaseRetry || needRouteRetry || len(retainedRemotes) > 0 {
		c.pendingRelease = &pendingDataplaneRelease{
			gen:             c.haGen,
			iface:           relIface,
			routingInstance: relRI,
			releaseDP:       needReleaseRetry,
			withdrawRoutes:  needRouteRetry,
			remotes:         retainedRemotes,
		}
		c.lastErr = SanitizeError(strings.Join(stopErrs, "; "))
	} else {
		c.pendingRelease = nil
	}
	c.ackedRegCfg = nil
	c.ackedNodePub.Zero()
	c.ackedEndpoints = nil
	c.cfg = nil
	c.control = nil
	c.controlServerURL = ""
	c.controlProto = ""
	var oldDERP DERPTransport
	if !c.derpExplicit {
		oldDERP = c.derpTransport
		c.derpTransport = nil
	}
	c.peers = nil
	c.derpRegions = nil
	c.hasPacketFilter = false
	c.packetFilter = nil
	clear(c.learnedEndpoints)
	clear(c.mapEndpoints)
	clear(c.peerDERPActive)
	c.selfIPs = nil
	c.advertised = nil
	c.acceptedRoutes = nil
	c.lastDPStatus = nil
	c.reflexiveAddr = netip.AddrPort{}
	c.machinePriv.Zero()
	c.machinePub.Zero()
	c.nodePriv.Zero()
	c.discoPriv.Zero()
	c.nodePub.Zero()
	c.discoPub.Zero()
	c.identityPersisted = false
	c.identityStateDir = ""
	clear(c.lastAuthKeyHash[:])
	clear(c.pendingSTUN)
	c.mu.Unlock()
	closeDERPTransport(oldDERP)
	closeUniqueControlClients(remoteCleanupClients(retainedRemotes), allCandidateClients...)
	if len(stopErrs) > 0 {
		return fmt.Errorf("tailscale stop incomplete: %s", strings.Join(stopErrs, "; "))
	}
	return nil
}
