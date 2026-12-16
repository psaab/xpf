package routing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// linkOps is the narrow netlink surface the interface domains
// (tunnel, xfrm, bond, reth) use for link/address lifecycle. Satisfied
// by *netlink.Handle in production; tests substitute a fake.
type linkOps interface {
	LinkByName(name string) (netlink.Link, error)
	LinkAdd(netlink.Link) error
	LinkDel(netlink.Link) error
	LinkSetUp(netlink.Link) error
	LinkSetDown(netlink.Link) error
	LinkSetMaster(netlink.Link, netlink.Link) error
	LinkSetNoMaster(netlink.Link) error
	LinkSetMTU(netlink.Link, int) error
	LinkList() ([]netlink.Link, error)
	AddrAdd(netlink.Link, *netlink.Addr) error
	AddrDel(netlink.Link, *netlink.Addr) error
	AddrList(netlink.Link, int) ([]netlink.Addr, error)
}

// vrfBinder is the cross-domain dependency tunnel apply needs to bind a
// tunnel interface to a routing-instance VRF. Satisfied by *vrfManager.
// BindInterfaceToVRF takes no lock, so calling it while holding the
// tunnel lock introduces no lock-ordering cycle (see vrf.go).
type vrfBinder interface {
	BindInterfaceToVRF(ifaceName, instanceName string) error
}

// TunnelStatus holds the status of a tunnel interface.
type TunnelStatus struct {
	Name        string
	Source      string
	Destination string
	State       string // "up" or "down"
	Addresses   []string
	// KeepaliveUp is tri-state (#1918): non-nil true/false when liveness is
	// KNOWN (probe succeeded/failed), and nil when EITHER no keepalive is
	// configured OR liveness is currently UNKNOWN (ProbeUnsupported —
	// hold-on-unknown). The two nil cases are distinguished by
	// KeepaliveInfo: "" → not configured; "unknown (...)" → configured but
	// liveness unknown.
	KeepaliveUp   *bool
	KeepaliveInfo string // human-readable keepalive status
}

// tunnelManager owns GRE/IPIP tunnel lifecycle and per-tunnel keepalive
// goroutines. The mu field replaces the tunnel slice of the former
// shared Manager.ifaceMu; keepalives belong to this domain (their only
// user is tunnel apply/clear), so mu protects both tunnels and the
// keepalives map as one cohesive critical section.
type tunnelLivenessChangeCallback func(tunnelName string, up bool)

type tunnelManager struct {
	ops       linkOps
	vrfBinder vrfBinder

	// prober performs the keepalive ICMP echo. nil → the production
	// icmpProber (lazily resolved by keepaliveProber). Tests inject a
	// deterministic fake (#1918).
	prober tunnelProber

	// writeSysctl writes a procfs sysctl path for managed tunnel devices.
	// nil → writeProcSysctl. Immutable after construction so keepaliveTick
	// can invoke ensureKeepAddrOnDown without taking mu (#19367).
	writeSysctl func(path, value string) error

	mu         sync.Mutex
	tunnels    []string                    // tunnels successfully applied this round (GetStatus source)
	keepalives map[string]*keepaliveRunner // tunnel name -> runner
	// livenessChange is atomically replaceable because the keepalive runner
	// reads it without taking the tunnel manager lock.
	livenessChange atomic.Pointer[tunnelLivenessChangeCallback]

	// linkGen is the per-tunnel monotonic generation counter (#1918 §6
	// Axis D, defense-in-depth recreate guard). The MAP structure is
	// mutated only under mu (by Apply, via bumpLinkGenLocked); the counter
	// values are *atomic.Uint64 so a keepalive runner can Load() them
	// lock-free at tick time without ever taking mu (AGY r5 deadlock
	// note). Apply bumps the counter on a tunnel link create/recreate so a
	// stale runner captured at the old generation drops its LinkSet*.
	linkGen map[string]*atomic.Uint64

	// Reconcile-in-place state (#1884). All lazily initialized by Apply.
	//
	// ownedNames: ALL non-WireGuard tunnel names from the LAST Apply's
	// DESIRED set (plus names whose removal LinkDel failed, retained for
	// retry). The removal diff and the adoption decision both key off
	// this — NOT off the success-tracked t.tunnels, whose
	// failure-continue paths can leave a live kernel link untracked.
	ownedNames map[string]bool
	// appliedAddrs: per tunnel, the address set this manager itself
	// ensured (successful adds + present-and-wanted + link-local whose
	// stale-delete failed). Gates stale LINK-LOCAL deletion: a
	// configured fe80 we applied is removable; the kernel's autoconf
	// fe80 is never touched.
	appliedAddrs map[string]map[string]bool
	// appliedRI: per tunnel, the routing-instance whose VRF this
	// manager successfully bound — or directly OBSERVED as the link's
	// master for a step-0a `routing-instances <ri> interface` list
	// bind. Invariant (#1884 r6-r8): a claim is only ever written from
	// a successful bind or a master observation, never an intent.
	// Unbind on config-wants-none is identity-gated against
	// vrf-<claim>.
	appliedRI map[string]string
	// wgConfigured: WireGuard tunnel names configured at the LAST Apply
	// (plus names whose address prune left residual tracked addresses,
	// retained for retry). NEVER feeds the LinkDel removal loop — WG
	// links persist (#1432 S2a). Drives the WG address-prune-on-removal
	// diff (#1919): a WG tunnel removed from config keeps its persistent
	// wgN link but has the kernel addresses this manager applied pruned
	// away, so they no longer route. The link-itself diff still excludes
	// WG (the link is kept); this set exists solely so removal can find
	// the now-absent WG name and reconcile its addresses to empty.
	wgConfigured map[string]bool
	// appliedEndpoints records configured {Source, Destination} per tunnel
	// applied in the latest round so GetStatus reports endpoints for
	// AnchorOnly TUN devices (which carry no kernel GRE/IPIP attributes, #20519).
	appliedEndpoints map[string][2]string
}

// ensureReconcileStateLocked lazily initializes the reconcile maps so
// directly-constructed managers (tests, façade) need no constructor
// changes. Caller MUST hold mu.
func (t *tunnelManager) ensureReconcileStateLocked() {
	if t.ownedNames == nil {
		t.ownedNames = map[string]bool{}
	}
	if t.appliedAddrs == nil {
		t.appliedAddrs = map[string]map[string]bool{}
	}
	if t.appliedRI == nil {
		t.appliedRI = map[string]string{}
	}
	if t.wgConfigured == nil {
		t.wgConfigured = map[string]bool{}
	}
	if t.keepalives == nil {
		t.keepalives = map[string]*keepaliveRunner{}
	}
	if t.linkGen == nil {
		t.linkGen = map[string]*atomic.Uint64{}
	}
	if t.appliedEndpoints == nil {
		t.appliedEndpoints = map[string][2]string{}
	}
}

// linkGenForLocked returns the (lazily created) generation counter for a
// tunnel name. Caller MUST hold mu.
func (t *tunnelManager) linkGenForLocked(name string) *atomic.Uint64 {
	g, ok := t.linkGen[name]
	if !ok {
		g = &atomic.Uint64{}
		t.linkGen[name] = g
	}
	return g
}

// bumpLinkGenLocked advances a tunnel's generation token. Called by
// Apply whenever it CREATES or RECREATES the kernel link for a tunnel,
// so any keepalive runner still holding the previous generation drops
// its netlink op (#1918 §6 Axis D defense-in-depth). Caller MUST hold
// mu.
func (t *tunnelManager) bumpLinkGenLocked(name string) {
	t.linkGenForLocked(name).Add(1)
}

// drainForRecreateLocked cancels+drains any keepalive runner for name
// and bumps its link generation (#1918 §6 Axis D F7). Both apply paths
// call it BEFORE a delete+recreate so no stale runner tick can
// LinkSet* a recreated device that reused the ifindex; linkGen is the
// lock-free defense-in-depth backstop. Caller MUST hold mu.
func (t *tunnelManager) drainForRecreateLocked(name string) {
	t.stopKeepaliveLocked(name)
	t.bumpLinkGenLocked(name)
}

// keepaliveTransportInstance is the single encoding of the
// transport-instance rule (#17039): an AnchorOnly tunnel's probes ride
// its configured routing instance, a legacy kernel tunnel's probes use
// the main FIB (empty) because buildKernelTunnelLink leaves the
// device's lower-link selector unset, so its outer route lookup is the
// main table regardless of the interface's VRF binding.
func keepaliveTransportInstance(tc *config.TunnelConfig) string {
	if tc.AnchorOnly {
		return tc.RoutingInstance
	}
	return ""
}

// reconcileKeepaliveLocked is the shared keepalive tail of
// applyAnchorLocked and applyKernelTunnelLocked (#17039, formerly two
// hand-kept copies that drifted in #4071/#4076): retain an
// identity-unchanged runner so probe state survives commits, restart
// it on identity change or (re)create, and stop it when keepalive is
// removed. It runs finishTunnelLocked itself because the retained-
// and-DOWN case must SKIP the LinkSetUp: keepaliveLoop's
// down-transition is gated on state.Up==true, so re-upping the link
// here would strand it admin UP forever while probes keep failing.
// kind is the finishTunnelLocked log label ("tunnel anchor" /
// "tunnel"). Returns finishTunnelLocked's error (#5355 fail-closed).
// Caller MUST hold mu.
func (t *tunnelManager) reconcileKeepaliveLocked(tc *config.TunnelConfig, link netlink.Link, created bool, kind string) error {
	runner, hasRunner := t.keepalives[tc.Name]
	restartKA := tc.Keepalive > 0 && (!hasRunner || created || !runner.matches(tc))
	skipUp := false
	switch {
	case hasRunner && (tc.Keepalive <= 0 || restartKA):
		// Stop and drain any doomed runner BEFORE finishTunnelLocked mutates
		// VRF membership, admin state, or addresses so the retiring goroutine
		// cannot concurrently recover and restore stale/removed addresses onto
		// the updated link (#19367).
		t.stopKeepaliveLocked(tc.Name)
	case tc.Keepalive > 0 && hasRunner:
		runner.state.mu.Lock()
		skipUp = !runner.state.Up
		runner.state.mu.Unlock()
		// Sync configured addresses BEFORE finishTunnelLocked reconciles
		// them so a concurrent recovery tick never restores an address this
		// commit is removing (#19367).
		runner.state.setConfiguredAddrs(tc.Addresses)
	}

	finishErr := t.finishTunnelLocked(tc, link, skipUp, kind)

	if tc.Keepalive > 0 && restartKA {
		// Runs AFTER finishTunnelLocked so the fresh runner probes the
		// updated device with its converged addresses and VRF binding.
		// tc.Source is the probe bind endpoint (#1918 §5c).
		t.startKeepalive(tc.Name, keepaliveTransportInstance(tc), tc.Source, tc.Destination, tc.Keepalive, tc.KeepaliveRetry, tc.Addresses)
	}
	return finishErr
}

func (t *tunnelManager) setLivenessChangeCallback(callback func(tunnelName string, up bool)) {
	if callback == nil {
		t.livenessChange.Store(nil)
		return
	}
	typed := tunnelLivenessChangeCallback(callback)
	t.livenessChange.Store(&typed)
}

// Apply reconciles the kernel tunnel devices against the desired config
// WITHOUT the historical clear-all + delete-and-recreate (#1884): an
// untouched tunnel keeps its netdev (stable ifindex — no FRR route churn,
// no userspace-dp TUN-reader death per commit, see #1881), tunnels removed
// from config are deleted via a set-diff against the previous desired set,
// and a bounded LinkList sweep reaps untracked xpf tunnel orphans left by
// a daemon restart (#11443). A device is recreated only when the existing
// kernel link is genuinely incompatible. Keepalive probes (legacy
// non-anchor branch only) are reconciled by identity instead of being
// restarted every apply.
func (t *tunnelManager) Apply(tunnels []*config.TunnelConfig) error {
	// mu is held across the WHOLE netlink+exec reconcile deliberately (not
	// just a small state-read section): the reconcile INTERLEAVES shared-map
	// reads/writes (ownedNames, appliedAddrs, appliedRI, wgConfigured,
	// tunnels) with the netlink LinkDel/LinkAdd it drives — per-tunnel
	// removal/adoption decisions are made FROM the maps and the failure
	// retries are written BACK into them, and every applyKernelTunnelLocked/
	// applyAnchorLocked/applyWireguardTunLocked helper requires the lock.
	// Two concurrent Apply/Clear calls would race both the maps AND the
	// kernel link state (double-delete, delete-during-recreate), so the wide
	// scope serializes them. There is no isolable critical section to narrow
	// to. GetStatus (below) is the counter-case that CAN narrow — it only
	// snapshots names under the lock, then probes netlink read-only unlocked.
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ensureReconcileStateLocked()

	// errs accumulates GENUINE reconcile failures (a removed tunnel's
	// LinkDel, and each per-tunnel apply's create/find/up/delete) so the
	// commit fails closed (#5355, sibling of the #5310 xfrmManager fix).
	// Before this Apply logged every such failure and returned nil
	// UNCONDITIONALLY — a GRE/tunnel LinkAdd/LinkSetUp/LinkDel failure
	// reported a SUCCESSFUL commit while the interface was absent (fail-open
	// false convergence). Tolerated idempotent conditions never append: a
	// still-present compatible tunnel is adopted in place (reuse, not a
	// LinkAdd), a delete of an already-gone tunnel is a no-op, and a
	// TRANSIENT lookup that only defers the reconcile retains+retries
	// without erroring. The #5354 tail-join in applyInterfaceReconcile
	// surfaces the returned error into the commit result.
	var errs []error

	desired := make(map[string]bool, len(tunnels))
	wgDesired := map[string]bool{}
	for _, tc := range tunnels {
		// WireGuard TUNs stay untracked/persistent (#1432 S2a, AGY
		// Hazard B) and are excluded from the removal diff.
		if tc.Mode == config.TunnelModeWireGuard {
			wgDesired[tc.Name] = true
		} else {
			desired[tc.Name] = true
		}
	}
	// #11443: tracked diffs cannot see links left behind when xpfd was
	// down during a config removal. Re-scan only the xpf tunnel namespaces
	// and recognized kernel link types; all other or wrongly-typed links
	// remain untouched. Existing ownership state still drives the tracked
	// retry paths below, so this pass handles only previously-untracked
	// candidates.
	if links, err := t.ops.LinkList(); err != nil {
		slog.Warn("tunnel orphan reap: LinkList failed; retrying on next apply", "err", err)
	} else {
		for _, link := range links {
			if link == nil || link.Attrs() == nil {
				continue
			}
			name := link.Attrs().Name
			if desired[name] || wgDesired[name] ||
				t.ownedNames[name] || t.wgConfigured[name] {
				continue
			}
			isWireGuardName := strings.HasPrefix(name, "wg")
			isTunnelName := strings.HasPrefix(name, "gr-") || strings.HasPrefix(name, "ip-")
			if !isWireGuardName && !isTunnelName {
				continue
			}
			// A TUN cannot reveal whether its absent config used
			// mode=wireguard or an AnchorOnly GRE/IPIP endpoint. Keep every
			// persistent TUN (including gr-*/ip-* names) and prune addresses
			// instead; this avoids killing a live Rust WG attachment after a
			// restart while still removing connected routes from the FIB.
			if tun, ok := link.(*netlink.Tuntap); ok {
				if tun.Mode == netlink.TUNTAP_MODE_TUN {
					t.pruneOrphanTUNLocked(link, name)
				}
				continue
			}
			switch link.(type) {
			case *netlink.Gretun, *netlink.Iptun, *netlink.Ip6tnl:
				if err := t.ops.LinkDel(link); err != nil && !isLinkNotFound(err) {
					slog.Warn("tunnel orphan reap: LinkDel failed",
						"name", name, "err", err)
					errs = append(errs, fmt.Errorf("delete orphan tunnel %s: %w", name, err))
					continue
				}
				delete(t.appliedAddrs, name)
				delete(t.appliedRI, name)
				slog.Info("tunnel orphan reaped", "name", name)
			}
		}
	}

	// oldOwned is the ENTRY-TIME ownership snapshot — the adoption
	// authority for the per-tunnel loop below (#1884 r2 Codex F1: the
	// rewritten set would mark every desired tunnel "owned" and make
	// adoption unreachable). next starts as the desired set; removal
	// failures retain their names so the next Apply retries instead of
	// orphaning a live link (r2 Codex F5).
	oldOwned := t.ownedNames
	next := make(map[string]bool, len(desired))
	for name := range desired {
		next[name] = true
	}
	for name := range oldOwned {
		if desired[name] {
			continue
		}
		if wgDesired[name] {
			// Same-name non-WG→WG transition: this name is being (re)claimed
			// as a persistent WireGuard tunnel by the apply loop below. WG
			// links are intentionally untracked in ownedNames and must NEVER
			// be torn by the removal diff (#1432 S2a). Hand off WITHOUT
			// deleting the link AND WITHOUT retaining ownedNames — retaining
			// would leave the active WG link in ownedNames and let a later
			// Apply LinkDel it (Codex r3 inverse-handoff hole).
			//
			// PRESERVE appliedAddrs (Codex r4): applyWireguardTunLocked's
			// reconcile needs the applied set to gate LINK-LOCAL deletion —
			// a configured fe80 this manager applied as the anchor must be
			// deletable by the WG reconcile (it is absent from the new WG
			// desired set), not re-classified as foreign and leaked. This
			// mirrors the forward WG→non-WG handoff, which also keeps
			// appliedAddrs. PRESERVE appliedRI too (#5120): WG now reconciles
			// its VRF through the shared claim machinery, so a prior anchor
			// VRF claim must carry into applyWireguardTunLocked's reconcile —
			// a reused anchor TUN keeps its kernel master across the handoff,
			// and dropping the claim would leave an empty appliedRI that
			// skips the identity-gated unbind, stranding an anchor→WG-no-RI
			// device enslaved to the old VRF. (A GRE→WG handoff deletes and
			// recreates the link, so the fresh TUN has master==0 and the
			// carried claim self-clears in the reconcile.)
			t.stopKeepaliveLocked(name)
			continue
		}
		t.stopKeepaliveLocked(name)
		if released, relErr := releaseOwnedLink(t.ops, "tunnel", name, alwaysOurs); relErr != nil {
			// Shared release skeleton (#17020): a transient LinkByName
			// error (EBUSY/netlink/timeout) has NOT proven the device
			// gone and has NOT deleted it — retain ownership so the
			// next Apply retries, or the live link (and stale
			// addresses on it) is orphaned (#1919 r2). A genuine
			// LinkDel failure likewise retains AND fails the commit
			// closed (#5355). tunnel passes alwaysOurs: its removal
			// path has always deleted whatever wears the tracked
			// name (#17020 recorded policy).
			next[name] = true // retain ownership; retry next apply
			if errors.Is(relErr, errLinkDelFailed) {
				// Only a genuine LinkDel failure fails the commit
				// (#5355); a transient lookup defers silently to
				// the next Apply, exactly as before #17020.
				errs = append(errs, relErr)
			}
			continue
		} else if !released {
			// Unreachable with alwaysOurs (every !released outcome
			// carries a non-nil error); retain defensively.
			next[name] = true
			continue
		}
		delete(t.appliedAddrs, name)
		delete(t.appliedRI, name)
	}
	t.ownedNames = next
	t.tunnels = nil // success-tracked (GetStatus); rebuilt below
	t.appliedEndpoints = make(map[string][2]string, len(tunnels))

	// WireGuard address-prune-on-removal diff (#1919). WG links persist
	// (#1432 S2a) and are deliberately excluded from `desired`/ownedNames
	// above, so the GRE removal loop never visits them and the per-tunnel
	// apply loop below only reconciles addresses for STILL-configured WG.
	// A WG tunnel removed from config therefore leaks the kernel addresses
	// this manager applied to its persistent wgN device. wgConfigured
	// records the WG names tracked at the last Apply; here we prune the
	// addresses of any that disappeared while KEEPING the link.
	// (wgDesired is computed once at the top of Apply.)
	oldWG := t.wgConfigured
	nextWG := make(map[string]bool, len(wgDesired))
	for name := range wgDesired {
		nextWG[name] = true
	}
	for name := range oldWG {
		if wgDesired[name] {
			continue // still configured as WG; reconciled by the apply loop below
		}
		if desired[name] {
			// Same-name WG→non-WG mode transition (e.g. wg0 reconfigured as
			// a GRE/anchor tunnel of the same name). The name is now owned by
			// the non-WG apply path, which reconciles its addresses itself
			// (reconcileLinkAddrsLocked deletes the stale WG addresses against
			// the new desired set). Running the WG prune here would race that
			// path and could delete the newly-configured non-WG address, or —
			// on a prune AddrDel retry — persist in nextWG and prune the
			// active tunnel on a later Apply (Codex r1 MAJOR). Hand ownership
			// to the non-WG path: drop from WG tracking, keep appliedAddrs so
			// the non-WG reconcile can still gate its link-locals correctly.
			continue
		}
		link, err := t.ops.LinkByName(name)
		if err != nil {
			if isLinkNotFound(err) {
				// Device genuinely gone (manual `ip link del`, or never
				// existed). Nothing to prune; drop tracking. The VRF binding
				// died with the device, so clear any claim too (#5120) —
				// there is nothing left to unbind.
				delete(t.appliedAddrs, name)
				delete(t.appliedRI, name)
			} else {
				// Transient lookup error (EBUSY/netlink/timeout): we cannot
				// conclude the device is clean. Retain the name AND its
				// tracked address set so the next Apply retries the prune —
				// dropping here would forget a still-leaked address forever
				// (#1919 r1 Codex/AGY MAJOR). The appliedRI claim is left
				// intact so the next Apply also retries the VRF unbind (#5120).
				slog.Warn("failed to look up wireguard tun for address prune",
					"name", name, "err", err)
				nextWG[name] = true
			}
			continue
		}
		failed, retry := t.pruneAppliedAddrsLocked(link, name, t.appliedAddrs[name])
		// Identity-gated VRF unbind (#5120): the persistent wgN link is KEPT
		// (S2a), but a WG tunnel removed from config must not linger enslaved
		// to the VRF it last claimed. Mirror the RI-removal unbind in
		// reconcileVRFClaimLocked — retain the claim and retry on transient
		// failure.
		unbindRetry := t.unbindVRFClaimLocked(name, link)
		if retry || unbindRetry {
			// Could not prove the device clean (an AddrDel failed, AddrList
			// itself failed, or the VRF unbind hit a transient error). Carry
			// the residual address set forward (it gates link-local deletion
			// next pass) and retry next Apply. A retained appliedRI claim
			// (unbindRetry) is revisited on that retry.
			t.appliedAddrs[name] = failed
			nextWG[name] = true
			continue
		}
		// Proven clean: drop tracking so the next Apply is a no-op for this
		// name (idempotent — it is in neither wgDesired nor nextWG).
		delete(t.appliedAddrs, name)
	}
	t.wgConfigured = nextWG

	for _, tc := range tunnels {
		// WireGuard TUNs are persistent (#1432 S2a, AGY Hazard B): never
		// delete-and-recreate on reload — that would flap wgN and destroy
		// its addresses + FRR routes every commit. applyWireguardTunLocked
		// reuses an existing wgN in place.
		if tc.Mode == config.TunnelModeWireGuard {
			if err := t.applyWireguardTunLocked(tc); err != nil {
				slog.Warn("failed to apply wireguard tunnel",
					"name", tc.Name, "err", err)
				// #5355: surface the WG create/replace/bring-up failure so
				// the commit fails closed; the sentinel-driven ownedNames
				// re-retain below is orthogonal to the aggregation.
				errs = append(errs, fmt.Errorf("apply wireguard tunnel %s: %w", tc.Name, err))
				// Re-retain ownedNames ONLY when a stale NON-WG link remains
				// under this name (incompatible same-name link whose
				// replacement LinkDel failed — errWGIncompatibleLinkRetained).
				// The inverse-handoff guard above dropped the name from
				// ownedNames, and the WG prune path only touches addresses,
				// never the link, so without this the stale non-WG link would
				// be orphaned (Codex r5). A future Apply then retries the
				// non-WG cleanup (LinkDel on config-remove or WG re-replace).
				//
				// Do NOT re-retain on any OTHER error (transient lookup,
				// failed create): those either left no link or left a HEALTHY
				// persistent WG link, which must stay untracked — re-adding it
				// would let a later removal LinkDel the live wgN (#1432 S2a,
				// Codex r6 create-failure counterexample).
				if errors.Is(err, errWGIncompatibleLinkRetained) {
					t.ownedNames[tc.Name] = true
				}
			}
			continue
		}
		// Adoption = this manager did NOT own the name at the last
		// apply (daemon restart, wireguard→gre same-name flip, foreign
		// but compatible TUN). Decided from the entry-time snapshot for
		// BOTH the plain-reuse and the LinkAdd-EEXIST paths.
		adopting := !oldOwned[tc.Name]
		if tc.AnchorOnly {
			if err := t.applyAnchorLocked(tc, adopting); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := t.applyKernelTunnelLocked(tc); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// pruneOrphanTUNLocked keeps an untracked persistent TUN, removes its
// address-derived connected routes, and disables it so even an unowned
// link-local address cannot retain an active connected route.
func (t *tunnelManager) pruneOrphanTUNLocked(link netlink.Link, name string) {
	if err := t.ops.LinkSetDown(link); err != nil {
		slog.Warn("tunnel orphan reap: failed to bring TUN down",
			"name", name, "err", err)
	}
	failed, retry := t.pruneAppliedAddrsLocked(link, name, t.appliedAddrs[name])
	unbindRetry := t.unbindVRFClaimLocked(name, link)
	if retry || unbindRetry {
		t.appliedAddrs[name] = failed
		return
	}
	delete(t.appliedAddrs, name)
	delete(t.appliedRI, name)
}

// anchorReusable reports whether an existing link can serve as the
// userspace-dp TUN anchor in place (#1884 A.3): it must be a TUN (not
// TAP/dummy/gre), carry NO_PI (the Rust side opens IFF_TUN|IFF_NO_PI —
// userspace-dp/src/slowpath.rs; a PI-enabled foreign TUN would break
// attach where recreate heals it), and be persistent (a non-persistent
// TUN held alive only by a foreign fd would evaporate when that fd
// closes). Kernel readback reconstructs Mode/NO_PI/persist via
// IFLA_TUN_*; the obsolete ONE_QUEUE flag is not reported and not
// checked.
func anchorReusable(link netlink.Link) bool {
	tt, ok := link.(*netlink.Tuntap)
	if !ok || tt.Mode != netlink.TUNTAP_MODE_TUN {
		return false
	}
	if tt.Flags&netlink.TUNTAP_NO_PI == 0 {
		return false
	}
	return !tt.NonPersist
}

// applyAnchorLocked reconciles one AnchorOnly TUN device (the
// production userspace-dp path). Caller MUST hold mu.
//
// #4071: the #1918 keepalive engine now runs on the anchor path too. A
// configured `keepalive`/`keepalive-retry` on a GRE anchor tunnel starts
// the ICMP-echo prober whose down-action LinkSetDowns the anchor TUN on
// peer death — the Junos-faithful "gr-/st0 interface-down →
// route-withdrawal" semantic. The prober is dataplane-agnostic (raw ICMP
// over the underlay FIB), identical to the legacy branch's runner; only
// the START/STOP wiring differs. The keepalive is reconciled by identity
// exactly like applyKernelTunnelLocked: an unchanged runner is retained
// across applies (probe state survives commits), restarted on a config
// change, and stopped when keepalive is removed.
//
// #5355: returns a non-nil error on a GENUINE reconcile failure (the
// replace LinkDel, the create LinkAdd, or the finishTunnelLocked
// LinkSetUp) so Apply can aggregate it and fail the commit closed —
// mirroring xfrmManager.Apply (#5310). A plain reuse/adopt of an
// already-present compatible anchor is NOT a failure and returns nil.
func (t *tunnelManager) applyAnchorLocked(tc *config.TunnelConfig, adopting bool) error {
	// Drain-before-recreate + linkGen bump (#1918 §6 Axis D F7, ported to
	// the anchor path in #4071). Decide up front whether this apply will
	// recreate the anchor TUN. If so, CANCEL + DRAIN any existing keepalive
	// runner BEFORE the LinkDel/LinkAdd and bump the generation, so no
	// stale runner tick can LinkSet* a recreated device that reused the
	// ifindex; linkGen is the lock-free defense-in-depth backstop. A
	// TRANSIENT lookup error is NOT a recreate: the LinkAdd-EEXIST fallback
	// below adopts a still-present TUN in place, so draining a live runner
	// then would needlessly reset probe state (mirrors the legacy branch's
	// transient-lookup discipline, TestApplyTransientLookupKeepsRunner).
	existing, lookupErr := t.ops.LinkByName(tc.Name)
	willRecreate := false
	switch {
	case lookupErr == nil:
		willRecreate = !anchorReusable(existing)
	case isLinkNotFound(lookupErr):
		willRecreate = true
	}
	if willRecreate {
		// No keepalive restart on the failed-replace early return
		// below (deliberate, #17039): the surviving link is a
		// non-TUN device the config is replacing, not the anchor the
		// probes target, so restarting probes against it would probe
		// the wrong device. The apply fails closed and the next apply
		// restarts keepalive against the recreated anchor (contrast
		// applyKernelTunnelLocked, whose surviving link IS the wanted
		// kind and is restarted there).
		t.drainForRecreateLocked(tc.Name)
	}

	var link netlink.Link
	created := false
	if lookupErr == nil {
		if anchorReusable(existing) {
			// Operate on the kernel-fetched link (real ifindex and
			// attributes), never a fresh ifindex-less struct (#1706).
			link = existing
			slog.Debug("tunnel anchor reused", "name", tc.Name)
		} else {
			slog.Info("replacing non-TUN tunnel anchor",
				"name", tc.Name, "type", existing.Type())
			if delErr := t.ops.LinkDel(existing); delErr != nil {
				slog.Warn("failed to replace tunnel anchor",
					"name", tc.Name, "err", delErr)
				return fmt.Errorf("replace tunnel anchor %s: %w", tc.Name, delErr)
			}
		}
	}
	if link == nil {
		anchor := &netlink.Tuntap{
			LinkAttrs:  netlink.LinkAttrs{Name: tc.Name},
			Mode:       netlink.TUNTAP_MODE_TUN,
			Flags:      netlink.TUNTAP_NO_PI | netlink.TUNTAP_ONE_QUEUE,
			Queues:     1,
			NonPersist: false,
		}
		if addErr := t.ops.LinkAdd(anchor); addErr != nil {
			// LinkAdd-EEXIST / transient-lookup race (#1706): exactly
			// ONE re-lookup; a compatible TUN is adopted via the
			// KERNEL-FETCHED link (its Fds is nil, so the
			// closeTuntapFiles below is skipped with it); anything else
			// fails this apply (no unbounded retry).
			existingAdopt, lkErr := t.ops.LinkByName(tc.Name)
			if lkErr != nil || !anchorReusable(existingAdopt) {
				slog.Warn("failed to create tunnel anchor",
					"name", tc.Name, "err", addErr)
				return fmt.Errorf("create tunnel anchor %s: %w", tc.Name, addErr)
			}
			slog.Info("tunnel anchor already exists as TUN, reusing",
				"name", tc.Name)
			link = existingAdopt
		} else {
			closeTuntapFiles(anchor.Fds)
			link = anchor
			created = true
			// TUNSETIFF may ignore LinkAttrs.MTU (#1432 Codex r4
			// precedent), and the compiler MTU stage restores only
			// ZONED interfaces — set explicitly so the derived (or
			// configured) MTU on an unzoned tunnel is live too
			// (#1884 r2/r4). #16517: an unconfigured native-GRE anchor
			// never keeps the kernel TUN default 1500; it is created
			// at anchorDesiredMTU (underlay minus GRE overhead).
			if want, ok := anchorDesiredMTU(tc); ok {
				if mtuErr := t.ops.LinkSetMTU(link, want); mtuErr != nil {
					slog.Warn("failed to set tunnel anchor mtu",
						"name", tc.Name, "mtu", want, "err", mtuErr)
				}
			}
			slog.Info("tunnel anchor created", "name", tc.Name, "mode", "tun")
		}
	}
	// #4076: a genuine (re)create ALWAYS gets a fresh generation. The
	// up-front willRecreate block bumps for the CLASSIFIED recreate
	// (reusable-mismatch / not-found). But a TRANSIENT (non-not-found)
	// lookup error masks the recreate there — willRecreate stays false
	// because the switch has no `default` (unlike the legacy branch's
	// `default: return`) — while the device had actually VANISHED, so the
	// LinkAdd above SUCCEEDED and `created` is now true against a NEW
	// device. Bump the generation here so a keepalive runner still holding
	// the previous generation drops its netlink op (the lock-free gen
	// guard in keepaliveTick) before it can LinkSet* the fresh device in
	// the µs window before startKeepalive drains it. Guarded on
	// !willRecreate so the classified-recreate path (already bumped
	// up-front) is not double-bumped, and gated on `created` so a plain
	// reuse/adopt reconcile never needlessly bumps (no per-apply
	// re-resolve of a stable keepalive). fable-161 F-063 follow-up.
	if created && !willRecreate {
		t.bumpLinkGenLocked(tc.Name)
	}
	if !created {
		t.reconcileAnchorMTULocked(tc, link, adopting)
	}

	// Keepalive reconcile: shared tail in reconcileKeepaliveLocked
	// (#4071 identity reconcile, unified in #17039). When willRecreate
	// drained the runner above, hasRunner is false → a fresh one starts.
	return t.reconcileKeepaliveLocked(tc, link, created, "tunnel anchor")
}

// greAnchorOverheadV4/V6 is the per-packet outer encapsulation overhead
// a native-GRE encap adds before the optional GRE key/sequence bytes: outer IP
// header + base GRE header. Must mirror userspace-dp forwarding/mss.rs
// native_gre_inner_mtu: transport MTU minus outer IP (20 v4 / 40 v6)
// minus GRE (4, +4 when keyed, +4 when sequence-numbers enabled — added in
// anchorDesiredMTU).
const (
	greOverheadV4 = 20 + 4 // 24
	greOverheadV6 = 40 + 4 // 44
)

// greDefaultOuterMTU is the assumed underlay MTU for the GRE anchor
// default when no MTU is configured, mirroring wgDefaultOuterMTU and
// the Rust tunnel_outer_mtu 1500 fallback. The Rust encap guard still
// enforces the REAL resolved transport MTU per packet, so on a
// non-1500 underlay the guard remains authoritative; for LOCAL-origin
// traffic this anchor MTU is the signal the kernel uses for PMTUD/MSS,
// so it must be the overhead-aware value, not 1500.
const greDefaultOuterMTU = 1500

// anchorDesiredMTU returns the MTU an AnchorOnly TUN should carry and
// whether it should be written at all (#16517):
//   - tc.MTU > 0: the operator value wins verbatim (the 1400 control).
//   - tc.MTU == 0 && native GRE ("" / gre / ip6gre): derive from
//     greDefaultOuterMTU minus the family overhead, where the family
//     comes from the outer endpoints exactly as the snapshot emitter
//     derives OuterFamily (destination first, then source; v6 if that
//     endpoint parses as v6). A keyed tunnel charges 4 GRE key bytes and
//     sequence-numbers charges 4 GRE sequence bytes (#20101). This mirrors
//     native_gre_inner_mtu for a 1500 transport: 1476/1472/1468 (v4),
//     1456/1452/1448 (v6).
//   - Otherwise (IPIP — no native encap in the dataplane — or an
//     unparseable/missing endpoint pair): no derived value; ok=false
//     so callers preserve the pre-#16517 ownership behaviour exactly
//     (created anchors keep the kernel default, owned reuse untouched,
//     adoption normalized by the caller where it previously was).
func anchorDesiredMTU(tc *config.TunnelConfig) (int, bool) {
	if tc == nil {
		return 0, false
	}
	if tc.MTU > 0 {
		return tc.MTU, true
	}
	switch tc.Mode {
	case config.TunnelModeUnset, config.TunnelModeGRE, config.TunnelModeIP6GRE:
	default:
		return 0, false
	}
	isV6 := false
	seen := false
	for _, s := range []string{tc.Destination, tc.Source} {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		seen = true
		isV6 = ip.To4() == nil
		break
	}
	if !seen {
		return 0, false
	}
	overhead := greOverheadV4
	if isV6 {
		overhead = greOverheadV6
	}
	if tc.Key != 0 {
		overhead += 4
	}
	if tc.SequenceNumbers {
		overhead += 4
	}
	return greDefaultOuterMTU - overhead, true
}

// reconcileAnchorMTULocked applies the #1884 MTU ownership rule to a
// reused/adopted anchor:
//   - tc.MTU > 0: the config value is reconciled on EVERY reuse. The
//     compiler stage restores MTU only through the zone interface
//     path, so an UNZONED tunnel's configured MTU has no other writer;
//     for zoned tunnels both writers derive the same value from the
//     same config and both guard with !=, so there is no fighting.
//   - tc.MTU == 0 && adopting: normalize to anchorDesiredMTU for a
//     native-GRE anchor (#16517 — was a literal 1500, which reset a
//     correctly reduced 1476 device back into the silent-drop band);
//     for other modes keep the one-time TUN-default 1500 normalization
//     that repairs the wireguard→gre same-name flip, where the leftover
//     WG device carries the reduced WG MTU that the userspace snapshot
//     would otherwise publish into tunnel endpoints.
//   - tc.MTU == 0 && owned: for a native-GRE anchor whose live MTU
//     still exceeds the derived inner MTU, lower it once to the derived
//     value (#16517 upgrade path: anchors created before the fix sit
//     at 1500 and would never be adopted again, so owned reuse is the
//     only repair). The write is LOWER-ONLY and fires only while the
//     live value is above the budget, so an operator/out-of-band
//     smaller MTU (e.g. a hand-set 1400) is never raised and there is
//     no per-commit fighting: once lowered, live == derived.
//   - tc.MTU == 0 && owned && non-GRE: never touched.
func (t *tunnelManager) reconcileAnchorMTULocked(tc *config.TunnelConfig, link netlink.Link, adopting bool) {
	want := 0
	lowerOnly := false
	switch {
	case tc.MTU > 0:
		want = tc.MTU
	case adopting:
		if derived, ok := anchorDesiredMTU(tc); ok {
			want = derived
		} else {
			want = 1500
		}
	default: // owned, unconfigured
		derived, ok := anchorDesiredMTU(tc)
		if !ok {
			return
		}
		want = derived
		lowerOnly = true
	}
	if lowerOnly && link.Attrs().MTU <= want {
		return
	}
	if link.Attrs().MTU == want {
		return
	}
	if mtuErr := t.ops.LinkSetMTU(link, want); mtuErr != nil {
		slog.Warn("failed to set tunnel anchor mtu",
			"name", tc.Name, "mtu", want, "err", mtuErr)
		return
	}
	slog.Info("tunnel anchor mtu set", "name", tc.Name, "mtu", want)
}

// needsIP6GREEncapLimitNone reports whether a newly created IPv6 GRE
// kernel tunnel needs the `ip link set ... type ip6gre encaplimit none`
// exec: IPv6 family with a GRE-kind mode ("gre", explicit "ip6gre", or
// the "" default which Gretun also renders as ip6gre) (#15765).
func needsIP6GREEncapLimitNone(mode config.TunnelMode, isIPv6 bool) bool {
	return isIPv6 && (mode == config.TunnelModeGRE || mode == config.TunnelModeIP6GRE || mode == config.TunnelModeUnset)
}

// buildKernelTunnelLink constructs the desired netlink link for the
// legacy (non-anchor) kernel tunnel branch.
func buildKernelTunnelLink(tc *config.TunnelConfig, localIP, remoteIP net.IP, ttl uint8, isIPv6 bool) netlink.Link {
	switch tc.Mode {
	case config.TunnelModeIPIP:
		if isIPv6 {
			// IPIP over IPv6: use ip6tnl with IPPROTO_IPIP
			return &netlink.Ip6tnl{
				LinkAttrs: netlink.LinkAttrs{Name: tc.Name},
				Local:     localIP,
				Remote:    remoteIP,
				Ttl:       ttl,
				Proto:     4, // IPPROTO_IPIP
			}
		}
		return &netlink.Iptun{
			LinkAttrs: netlink.LinkAttrs{Name: tc.Name},
			Local:     localIP,
			Remote:    remoteIP,
			Ttl:       ttl,
		}
	default: // "gre" or ""
		// Gretun.Type() auto-detects IPv6 → returns "ip6gre"
		greLink := &netlink.Gretun{
			LinkAttrs: netlink.LinkAttrs{Name: tc.Name},
			Local:     localIP,
			Remote:    remoteIP,
			Ttl:       ttl,
		}
		if tc.Key > 0 {
			greLink.IKey = tc.Key
			greLink.OKey = tc.Key
		}
		return greLink
	}
}

// ipEqual is net.IP.Equal with nil-tolerance. The kernel returns
// 4-byte v4 slices while net.ParseIP yields 16-byte forms — never
// compare these bytewise.
func ipEqual(a, b net.IP) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(b)
}

// legacyTunnelMatches reports whether an existing kernel tunnel link
// already matches the desired one, comparing ONLY the config-driven
// attributes: concrete type + Type() string (catches v4↔v6 family
// flips — both "gre" and "ip6gre" deserialize to *Gretun with a
// family-derived Type()), endpoints, defaulted TTL, GRE keys, and the
// ip6tnl Proto. Kernel-populated or post-create-mutated fields (PMtu,
// Tos, flags, encap-limit — mutated by the `ip ... encaplimit none`
// exec) are deliberately NOT compared: a false "changed" verdict would
// silently restore the per-commit flap this code removes (#1884 A.6).
func legacyTunnelMatches(existing, desired netlink.Link) bool {
	switch d := desired.(type) {
	case *netlink.Gretun:
		e, ok := existing.(*netlink.Gretun)
		return ok && e.Type() == d.Type() &&
			ipEqual(e.Local, d.Local) && ipEqual(e.Remote, d.Remote) &&
			e.Ttl == d.Ttl && e.IKey == d.IKey && e.OKey == d.OKey
	case *netlink.Iptun:
		e, ok := existing.(*netlink.Iptun)
		return ok && ipEqual(e.Local, d.Local) &&
			ipEqual(e.Remote, d.Remote) && e.Ttl == d.Ttl
	case *netlink.Ip6tnl:
		e, ok := existing.(*netlink.Ip6tnl)
		return ok && ipEqual(e.Local, d.Local) &&
			ipEqual(e.Remote, d.Remote) && e.Ttl == d.Ttl &&
			e.Proto == d.Proto
	default:
		return false
	}
}

// applyKernelTunnelLocked reconciles one legacy (non-anchor) kernel
// GRE/IPIP tunnel device, reachable only via the standalone-CLI apply
// path (the daemon always sets AnchorOnly). Compare-then-decide:
// identical config-driven attrs reuse the device in place; any real
// change is a legitimate delete+recreate. Caller MUST hold mu.
// The legacy kernel GRE/IPIP device's lower-link selector is unset
// (`buildKernelTunnelLink` leaves `Link` zero), so its outer route
// lookup uses the main FIB. `tc.RoutingInstance` only VRF-binds the
// tunnel interface; keepalive probes on this path use the empty
// transport instance keepaliveTransportInstance yields for non-anchor
// tunnels, matching the kernel's outer lookup.
//
// #5355: returns a non-nil error on a GENUINE reconcile failure (the
// replace LinkDel, the create LinkAdd, or the finishTunnelLocked
// LinkSetUp) so Apply can aggregate it and fail the commit closed. An
// invalid-endpoint config or a TRANSIENT lookup deferral is NOT a
// fail-closed condition — the former is a config error (warn), the
// latter self-heals on the next apply — so both return nil.
func (t *tunnelManager) applyKernelTunnelLocked(tc *config.TunnelConfig) error {
	localIP := net.ParseIP(tc.Source)
	remoteIP := net.ParseIP(tc.Destination)
	if localIP == nil || remoteIP == nil {
		slog.Warn("invalid tunnel endpoints",
			"name", tc.Name, "src", tc.Source, "dst", tc.Destination)
		return nil
	}

	ttl := tc.TTL
	if ttl == 0 {
		ttl = 64
	}
	isIPv6 := localIP.To4() == nil
	desired := buildKernelTunnelLink(tc, localIP, remoteIP, uint8(ttl), isIPv6)

	// #1918 §6 Axis D F7 — drain-before-recreate. Decide up front whether
	// this apply will recreate (delete + re-add) the kernel link. If so,
	// CANCEL + DRAIN any existing keepalive runner BEFORE the LinkDel /
	// LinkAdd, so no stale runner goroutine can be mid-LinkSet* while the
	// link is recreated and the kernel reuses its ifindex (the F7
	// counterexample). The drain is the real serializer; it already
	// existed inside startKeepalive but ran AFTER the recreate. After the
	// drain the old runner's goroutine has returned and cannot issue any
	// further LinkSet*. linkGen is the defense-in-depth backstop.
	//
	// A lookup error must be classified (Codex PR #1947 r1 HIGH): only a
	// genuine NOT-FOUND means "absent → create". Any OTHER lookup error
	// (EBUSY / transport hiccup) is TRANSIENT — it does NOT mean the link
	// is gone, so we must NOT drain the live keepalive runner and must NOT
	// fall through to a LinkAdd that would EEXIST. Abort and retry next
	// apply, exactly like a transient LinkDel failure below.
	willRecreate := false
	var existing netlink.Link
	e, lookupErr := t.ops.LinkByName(tc.Name)
	switch {
	case lookupErr == nil:
		existing = e
		willRecreate = !legacyTunnelMatches(e, desired)
	case isLinkNotFound(lookupErr):
		// Absent → the LinkAdd below is a (re)create.
		willRecreate = true
	default:
		// Transient lookup error: leave the runner and any live link
		// untouched; retry on the next apply. Not a fail-closed condition
		// (#5355) — the device state is unknown, not proven-broken, and
		// the next apply reconciles it.
		slog.Warn("tunnel lookup failed transiently; deferring apply",
			"name", tc.Name, "err", lookupErr)
		return nil
	}
	if willRecreate {
		// Drain the stale runner first; bump the generation so any runner
		// that somehow survives (future code paths) drops its netlink op.
		t.drainForRecreateLocked(tc.Name)
	}

	var link netlink.Link
	created := false
	if existing != nil {
		if !willRecreate {
			link = existing // kernel-fetched, real ifindex (#1706)
			slog.Debug("tunnel reused", "name", tc.Name)
		} else {
			if delErr := t.ops.LinkDel(existing); delErr != nil {
				slog.Warn("failed to replace existing tunnel link",
					"name", tc.Name, "existing_type", existing.Type(), "err", delErr)
				// The recreate failed but the OLD link is still live. We
				// already drained its keepalive runner before the LinkDel
				// (F7 ordering). Restart it against the surviving link so a
				// transient LinkDel failure does not silently leave the
				// tunnel running with NO keepalive until the next successful
				// apply (Copilot PR #1947 r3). Safe because the link was NOT
				// recreated — the restarted runner captures the just-bumped
				// generation and probes the same device.
				if tc.Keepalive > 0 {
					t.startKeepalive(tc.Name, keepaliveTransportInstance(tc), tc.Source, tc.Destination, tc.Keepalive, tc.KeepaliveRetry, tc.Addresses)
				}
				return fmt.Errorf("replace tunnel %s: %w", tc.Name, delErr)
			}
			slog.Info("replaced tunnel link with changed parameters",
				"name", tc.Name, "existing_type", existing.Type())
		}
	}
	if link == nil {
		if addErr := t.ops.LinkAdd(desired); addErr != nil {
			slog.Warn("failed to create tunnel",
				"name", tc.Name, "mode", tc.Mode, "err", addErr)
			return fmt.Errorf("create tunnel %s: %w", tc.Name, addErr)
		}
		link = desired
		created = true

		// IPv6 GRE: disable encaplimit to avoid adding an IPv6
		// Destination Options extension header. Many transit networks
		// drop IPv6 packets with extension headers (RFC 7872). Runs
		// only on a real (re)create — it is a per-create device attr
		// and the 15s-bounded exec must not run per commit (#1884).
		if needsIP6GREEncapLimitNone(tc.Mode, isIPv6) {
			// Timeout-bounded (#1794/#1800): Apply runs under
			// applyConfigLocked's applySem (daemon_apply.go
			// ApplyTunnels), so a wedged `ip` would block every commit.
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			ipCmd := exec.CommandContext(ctx, "ip", "link", "set", tc.Name,
				"type", "ip6gre", "encaplimit", "none")
			// WaitDelay caps the post-SIGKILL pipe-drain window.
			ipCmd.WaitDelay = 5 * time.Second
			out, err := ipCmd.CombinedOutput()
			cancel()
			if err != nil {
				slog.Warn("failed to set tunnel encaplimit",
					"name", tc.Name, "err", err, "output", string(out))
			}
		}
		if tc.MTU > 0 {
			if mtuErr := t.ops.LinkSetMTU(link, tc.MTU); mtuErr != nil {
				slog.Warn("failed to set tunnel mtu",
					"name", tc.Name, "mtu", tc.MTU, "err", mtuErr)
			}
		}
		slog.Info("tunnel created", "name", tc.Name,
			"src", tc.Source, "dst", tc.Destination)
	} else if tc.MTU > 0 && link.Attrs().MTU != tc.MTU {
		// Config-owned MTU reconcile on reuse (#1884 r5). No
		// adoption-default normalization here: kernel GRE/IPIP devices
		// have protocol-specific default MTUs (1476/1462/...), not the
		// TUN 1500.
		if mtuErr := t.ops.LinkSetMTU(link, tc.MTU); mtuErr != nil {
			slog.Warn("failed to set tunnel mtu",
				"name", tc.Name, "mtu", tc.MTU, "err", mtuErr)
		}
	}

	// Keepalive reconcile: shared tail in reconcileKeepaliveLocked
	// (#1884 A.7 identity reconcile, unified in #17039).
	return t.reconcileKeepaliveLocked(tc, link, created, "tunnel")
}

// validSysctlDevName reports whether name is safe to interpolate into
// /proc/sys/net/ipv6/conf/<name>/keep_addr_on_down (#19367). Rejects
// path-traversal components, separators, NUL bytes, and the pseudo-directories
// "all" and "default".
func validSysctlDevName(name string) bool {
	if name == "" || name == "." || name == ".." || name == "all" || name == "default" {
		return false
	}
	return !strings.ContainsAny(name, "/\\\x00")
}

// writeProcSysctl writes a procfs sysctl via fsatomic.WriteKernelKnob
// (read-compare-write, #17068 / #1916).
func writeProcSysctl(path, value string) error {
	_, err := fsatomic.WriteKernelKnob(path, value)
	return err
}

// ensureKeepAddrOnDown sets net.ipv6.conf.<name>.keep_addr_on_down = 1 so
// Linux's addrconf_ifdown does not flush static IPv6 addresses and connected
// routes when keepalive (or VRF enslavement) brings the tunnel device down
// (#19367). Safe to call without holding t.mu: t.writeSysctl is immutable
// after construction. When t.writeSysctl is nil, real procfs is only touched
// if t.ops is a live *netlink.Handle so fake-linkOps unit tests never attempt
// writes to host /proc/sys.
func (t *tunnelManager) ensureKeepAddrOnDown(name, kind string) {
	write := t.writeSysctl
	if write == nil {
		if _, isReal := t.ops.(*netlink.Handle); !isReal {
			return
		}
		write = writeProcSysctl
	}
	if !validSysctlDevName(name) {
		slog.Warn("skipping keep_addr_on_down sysctl for unsafe interface name",
			"name", name, "kind", kind)
		return
	}
	path := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/keep_addr_on_down", name)
	if err := write(path, "1"); err != nil {
		slog.Warn("failed to set keep_addr_on_down on "+kind,
			"name", name, "path", path, "err", err)
	}
}

// finishTunnelLocked is the shared apply tail: per-device keep_addr_on_down,
// VRF claim reconcile, admin-up (unless a retained keepalive runner holds the
// tunnel down), symmetric address reconciliation, and success tracking. Caller
// MUST hold mu; link is the kernel-fetched (or just-created) device.
//
// Ordering (#19367): keep_addr_on_down=1 and VRF enslavement precede LinkSetUp
// and reconcileLinkAddrsLocked so Linux addrconf_ifdown / vrf_add_slave never
// flush newly added IPv6 addresses, routes never transiently land in main
// before VRF bind, and appliedAddrs[tc.Name] reflects the kernel state.
//
// It returns a non-nil error only on a GENUINE bring-up failure (#5355):
// a LinkSetUp that fails leaves the tunnel device present but admin-DOWN,
// so the commit must fail closed rather than report a converged tunnel
// that carries no traffic. Address/VRF reconcile still run best-effort
// (they retain+retry their own state on transient failure) and are NOT
// folded into the fail-closed signal — matching the xfrmManager.Apply
// scope (#5310), which surfaces only create/find/up/delete link
// failures.
func (t *tunnelManager) finishTunnelLocked(tc *config.TunnelConfig, link netlink.Link, skipUp bool, kind string) error {
	t.ensureKeepAddrOnDown(tc.Name, kind)
	t.reconcileVRFClaimLocked(tc, link)
	var upErr error
	if skipUp {
		slog.Debug("skipping link up: keepalive holds tunnel down",
			"name", tc.Name)
	} else if err := t.ops.LinkSetUp(link); err != nil {
		slog.Warn("failed to bring up "+kind, "name", tc.Name, "err", err)
		upErr = fmt.Errorf("bring up %s %s: %w", kind, tc.Name, err)
	}
	t.appliedAddrs[tc.Name] = t.reconcileLinkAddrsLocked(
		link, tc.Name, tc.Addresses, t.appliedAddrs[tc.Name], kind)
	t.tunnels = append(t.tunnels, tc.Name)
	t.appliedEndpoints[tc.Name] = [2]string{tc.Source, tc.Destination}
	return upErr
}

// reconcileLinkAddrsLocked symmetrically reconciles a link's addresses
// against the configured set: add configured-but-missing, delete
// present-but-unconfigured — EXCEPT link-local addresses, which are
// deleted only when this manager itself applied them (`applied`
// gate). The kernel's autoconf fe80 must never be deleted, while a
// CONFIGURED fe80 removed from config must not leak forever (#1884 r1
// Codex F2; extended to the WG branch in #1905). applied == nil (the
// first apply for a link this manager has not tracked yet — restart
// adoption) means no link-local deletion at all.
//
// Returns the new applied set: successful adds + present-and-wanted +
// link-local addresses whose stale-delete FAILED (kept tracked so the
// next apply retries — r2 Codex F4).
func (t *tunnelManager) reconcileLinkAddrsLocked(link netlink.Link, name string, addrs []string, applied map[string]bool, kind string) map[string]bool {
	want := make(map[string]bool, len(addrs))
	for _, addrStr := range addrs {
		addr, parseErr := netlink.ParseAddr(addrStr)
		if parseErr != nil {
			slog.Warn("invalid "+kind+" address",
				"name", name, "addr", addrStr, "err", parseErr)
			continue
		}
		want[addr.IPNet.String()] = true
	}
	newApplied := make(map[string]bool, len(want))
	existing := map[string]bool{}
	list, listErr := t.ops.AddrList(link, netlink.FAMILY_ALL)
	if listErr != nil {
		// Cannot enumerate: we cannot classify present addresses this pass,
		// so we delete nothing AND must NOT lose link-local OWNERSHIP. A
		// configured fe80 we previously applied that is absent from `want`
		// (mid-removal) would otherwise fall to the AddrAdd branch below
		// (returns EEXIST in real netlink), leave newApplied empty, and so
		// be re-classified as foreign on the next pass — permanently leaking
		// it on a later WG removal prune (Codex #1919 r1 MAJOR). Carry the
		// prior applied link-locals forward so the gate stays correct.
		// Non-link-local ownership is not gated by `applied`, so it need not
		// be preserved here.
		slog.Warn("failed to list "+kind+" addresses for reconcile",
			"name", name, "err", listErr)
		for key := range applied {
			if addr, err := netlink.ParseAddr(key); err == nil &&
				addr.IP != nil && addr.IP.IsLinkLocalUnicast() {
				newApplied[key] = true
			}
		}
	}
	if listErr == nil {
		for i := range list {
			a := list[i]
			key := a.IPNet.String()
			existing[key] = true
			if want[key] {
				continue
			}
			if a.IP == nil {
				// Defensive: the pre-#1884 WG block only deleted
				// addresses with a non-nil IP; keep that byte-identical
				// (and never delete something we cannot classify).
				continue
			}
			if a.IP.IsLinkLocalUnicast() && (applied == nil || !applied[key]) {
				// Kernel-managed or foreign link-local: never delete.
				continue
			}
			if delErr := t.ops.AddrDel(link, &a); delErr != nil {
				slog.Warn("failed to remove stale "+kind+" address",
					"name", name, "addr", key, "err", delErr)
				if a.IP != nil && a.IP.IsLinkLocalUnicast() {
					newApplied[key] = true // retry next apply
				}
			} else {
				slog.Info("removed stale "+kind+" address",
					"name", name, "addr", key)
			}
		}
	}
	for _, addrStr := range addrs {
		addr, parseErr := netlink.ParseAddr(addrStr)
		if parseErr != nil {
			continue
		}
		key := addr.IPNet.String()
		if existing[key] {
			newApplied[key] = true
			continue
		}
		if addErr := t.ops.AddrAdd(link, addr); addErr != nil {
			if errors.Is(addErr, unix.EEXIST) {
				// The address is already present — idempotent success, not a
				// failure. This is the common outcome after an AddrList
				// enumeration failure above (we could not see it in
				// `existing`, so it fell through to this add). Track it as
				// applied and log at Debug to avoid misleading Warn noise
				// (Copilot PR #1950).
				newApplied[key] = true
				slog.Debug("'"+kind+"' address already present",
					"name", name, "addr", addrStr)
			} else {
				slog.Warn("failed to add "+kind+" address",
					"name", name, "addr", addrStr, "err", addErr)
			}
		} else {
			newApplied[key] = true
		}
	}
	return newApplied
}

// pruneAppliedAddrsLocked deletes the addresses on a WG link being pruned
// (config-removal of a persistent wgN, #1919), KEEPING the link itself
// (#1432 S2a invariant — never LinkDel a wgN here). It deletes every
// present non-link-local address (the manager owns the device's
// non-link-local address set, identical to reconcileLinkAddrsLocked's
// steady-state semantics) plus configured/applied link-locals; the
// kernel autoconf / foreign fe80 is never touched (same gate as
// reconcileLinkAddrsLocked at the link-local check).
//
// It returns (failed, retry):
//   - failed: addresses whose AddrDel FAILED, across ALL families. This
//     is carried forward as the new appliedAddrs[name] so the link-local
//     gate stays correct on the retry pass.
//   - retry:  true when the device could NOT be proven clean this pass —
//     either an AddrDel failed OR AddrList itself failed. AddrList failure
//     means we cannot enumerate, hence cannot conclude clean, so we retry
//     unconditionally even when the prior applied set was empty (#1919 r2
//     Codex MAJOR: an empty applied with a real stale address must still
//     retry). The caller retains the name in wgConfigured on retry, NOT on
//     len(failed)>0 — decoupling enumerate-failed from delete-failed.
//
// Distinct from reconcileLinkAddrsLocked (left untouched, frozen #1884
// contract): that function only records a FAILED non-link-local delete
// when the address is link-local, so its return cannot drive a
// non-link-local retry signal (#1919 r1 MAJOR). This helper records every
// family's failed delete.
//
// Caller MUST hold mu.
func (t *tunnelManager) pruneAppliedAddrsLocked(link netlink.Link, name string, applied map[string]bool) (map[string]bool, bool) {
	list, err := t.ops.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		// Cannot enumerate ⇒ cannot conclude the device is clean. Keep the
		// existing tracked set (so the link-local gate stays correct next
		// pass) and signal retry unconditionally — even if applied is empty.
		slog.Warn("failed to list wireguard tun addresses for prune",
			"name", name, "err", err)
		return applied, true
	}
	failed := map[string]bool{}
	for i := range list {
		a := list[i]
		if a.IP == nil {
			continue // unclassifiable: never delete (parity with reconcile)
		}
		key := a.IPNet.String()
		if a.IP.IsLinkLocalUnicast() && (applied == nil || !applied[key]) {
			continue // kernel autoconf / foreign link-local: never delete
		}
		if delErr := t.ops.AddrDel(link, &a); delErr != nil {
			slog.Warn("failed to prune wireguard tun address",
				"name", name, "addr", key, "err", delErr)
			failed[key] = true // ALL families (the #1919 r1 MAJOR fix)
		} else {
			slog.Info("pruned wireguard tun address (removed from config)",
				"name", name, "addr", key)
		}
	}
	return failed, len(failed) > 0
}

// reconcileVRFClaimLocked runs the #1884 A.5 ordered claim procedure.
// The claim invariant (r6-r8): t.appliedRI[name] is only ever written
// from a SUCCESSFUL BindInterfaceToVRF or a direct observation of the
// link's master — never from intent — so the identity-gated unbind
// below can neither strand a master we own nor touch one we do not.
//
//  1. stanza RI nonempty: bind; on success claim = stanza RI (stanza
//     wins over a coexisting 0a list bind — today's effective apply
//     order); on failure fall through to observation.
//  2. stanza failed or empty, RIListMember nonempty: never unbind (0a
//     owns list binds — the VETO); claim transfers to the list RI only
//     when the observed master IS vrf-<RIListMember>, else the prior
//     claim is retained.
//  3. config wants no RI: identity-gated unbind of vrf-<claim>. Claim
//     clears on successful unbind / identity mismatch (master not
//     ours) / VRF device not-found (kernel already freed the slaves);
//     it is RETAINED on transient errors so the next apply retries.
//
// Caller MUST hold mu.
func (t *tunnelManager) reconcileVRFClaimLocked(tc *config.TunnelConfig, link netlink.Link) {
	name := tc.Name
	if tc.RoutingInstance != "" {
		if err := t.vrfBinder.BindInterfaceToVRF(name, tc.RoutingInstance); err != nil {
			slog.Warn("failed to bind tunnel to VRF",
				"name", name, "vrf", tc.RoutingInstance, "err", err)
			// r7/r8: a FAILED bind must not blind-write the claim (the
			// kernel may still carry the previous master, or a 0a list
			// bind). Observation may take the claim; else retain.
			t.observeListClaimLocked(tc, link)
			return
		}
		t.appliedRI[name] = tc.RoutingInstance
		return
	}
	if tc.RIListMember != "" {
		// Unbind VETO: a stanza→list move must never strip the 0a
		// bind (r4 convergent counterexample).
		t.observeListClaimLocked(tc, link)
		return
	}

	// config wants no RI (step 3): identity-gated unbind of the prior
	// claim, shared with the WireGuard config-removal path (#5120).
	t.unbindVRFClaimLocked(name, link)
}

// unbindVRFClaimLocked runs the identity-gated unbind half of the #1884
// A.5 claim procedure for a tunnel whose desired routing-instance is now
// empty — either because the `routing-instance` stanza was removed from a
// still-configured tunnel (reconcileVRFClaimLocked step 3) or because the
// whole tunnel was removed and its persistent link is being reconciled
// (#5120, the WireGuard removal path — the wgN link is KEPT but must not
// linger enslaved to a VRF it should no longer be in). For an unclaimed
// persistent link (daemon restart / orphan sweep), it discovers the current
// master by index and detaches it only when LinkList confirms a `vrf-*`
// netlink.Vrf; foreign masters remain untouched.
//
// The appliedRI claim clears on a successful unbind, on master==0 (already
// unbound), on an identity mismatch (master not ours), or when the VRF
// device is not-found (deleting a VRF frees its slaves). It is RETAINED —
// and the function returns retry=true — on transient LinkList/VRF lookup
// errors or LinkSetNoMaster failure so the caller re-runs the reconcile on
// the next Apply. Caller MUST hold mu.
func (t *tunnelManager) unbindVRFClaimLocked(name string, link netlink.Link) (retry bool) {
	claim := t.appliedRI[name]
	master := link.Attrs().MasterIndex
	if master == 0 {
		// Nothing is bound — whatever we once bound is already gone.
		delete(t.appliedRI, name)
		return false
	}
	var vrf netlink.Link
	if claim == "" {
		// Claims are process-local, but persistent tunnel links survive a
		// restart. Recover only a positively identified managed VRF master;
		// never detach an unclaimed link from a bridge or another foreign
		// master.
		links, err := t.ops.LinkList()
		if err != nil {
			slog.Warn("tunnel VRF unbind: LinkList failed; retrying on next apply",
				"name", name, "err", err)
			return true
		}
		for _, candidate := range links {
			if candidate == nil || candidate.Attrs() == nil ||
				candidate.Attrs().Index != master ||
				!strings.HasPrefix(candidate.Attrs().Name, "vrf-") {
				continue
			}
			if _, ok := candidate.(*netlink.Vrf); ok {
				vrf = candidate
				break
			}
		}
		if vrf == nil {
			return false
		}
	} else {
		var err error
		vrf, err = t.ops.LinkByName(VRFDeviceName(claim))
		if err != nil {
			if isLinkNotFound(err) {
				// The VRF device is gone; deleting a master frees its
				// slaves, so the current master cannot be ours.
				delete(t.appliedRI, name)
				return false
			}
			// Transient lookup error: retain the claim, retry next apply.
			return true
		}
	}
	masterVRF, ok := vrf.(*netlink.Vrf)
	if !ok || masterVRF == nil || masterVRF.Attrs() == nil || masterVRF.Attrs().Index != master {
		// A same-name non-VRF link or a stale claim is not the current
		// master. An unclaimed mismatch is foreign and remains untouched.
		delete(t.appliedRI, name)
		return false
	}
	if err := t.ops.LinkSetNoMaster(link); err != nil {
		slog.Warn("failed to unbind tunnel from VRF",
			"name", name, "vrf", masterVRF.Attrs().Name, "err", err)
		return true // retain claim; retry next apply
	}
	slog.Info("tunnel unbound from routing-instance",
		"name", name, "vrf", masterVRF.Attrs().Name)
	delete(t.appliedRI, name)
	return false
}

// observeListClaimLocked transfers the appliedRI claim to the
// routing-instance list member ONLY when the link's current master is
// OBSERVED to be that RI's VRF device (#1884 r6/r8: a blind transfer
// after a failed 0a bind would record an RI the kernel never took and
// later strand the real master on a mismatch-clear). On any
// non-observation the previous nonempty claim is retained. Caller MUST
// hold mu.
func (t *tunnelManager) observeListClaimLocked(tc *config.TunnelConfig, link netlink.Link) {
	if tc.RIListMember == "" {
		return
	}
	master := link.Attrs().MasterIndex
	if master == 0 {
		return // 0a bind absent or failed: no observation, retain prior
	}
	vrf, err := t.ops.LinkByName(VRFDeviceName(tc.RIListMember))
	if err != nil {
		return // retain prior claim
	}
	masterVRF, ok := vrf.(*netlink.Vrf)
	if ok && masterVRF != nil && masterVRF.Attrs() != nil && masterVRF.Attrs().Index == master {
		t.appliedRI[tc.Name] = tc.RIListMember
	}
}

// Clear removes all previously created tunnel interfaces.
func (t *tunnelManager) Clear() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.clearLocked()
}

// clearLocked is the lock-free body of Clear. Caller must hold mu.
// Apply no longer uses it (#1884 reconcile-in-place); it remains the
// explicit delete-everything path for ClearTunnels. It deletes the
// UNION of the success-tracked list and the ownership set: a
// per-tunnel apply failure leaves the name in ownedNames but not in
// t.tunnels (failure-continue before finishTunnelLocked), and the
// delete-everything contract must still cover that live link (Codex
// PR #1903 r1 MINOR).
func (t *tunnelManager) clearLocked() error {
	t.stopAllKeepalivesLocked()
	names := make(map[string]bool, len(t.tunnels)+len(t.ownedNames))
	for _, name := range t.tunnels {
		names[name] = true
	}
	for name := range t.ownedNames {
		names[name] = true
	}
	var errs []error
	failed := map[string]bool{}
	for name := range names {
		// Shared release skeleton (#17020): released=true ONLY on a
		// genuine not-found or a successful LinkDel. A transient
		// lookup failure is not absence (#7529) and a failed LinkDel
		// leaves the tunnel in the kernel (#4901): both retain
		// ownership (ownedNames is rebuilt from `failed` below) and
		// surface the error, so a post-Clear Apply's removal diff
		// retries the delete instead of orphaning a live link with
		// stale addresses and XFRM if_id state.
		released, relErr := releaseOwnedLink(t.ops, "tunnel", name, alwaysOurs)
		if relErr != nil {
			errs = append(errs, relErr)
			failed[name] = true
			continue
		}
		if !released {
			// Unreachable with alwaysOurs; retain defensively.
			failed[name] = true
		}
	}
	t.tunnels = nil
	t.appliedEndpoints = nil
	// Reset the reconcile state with the devices: a post-Clear Apply
	// adopts whatever survives instead of trusting stale ownership.
	// #4901: EXCEPT the names whose LinkDel failed — retain their ownership so
	// the next Apply retries the delete rather than orphaning the link.
	if len(failed) > 0 {
		t.ownedNames = failed
	} else {
		t.ownedNames = nil
	}
	t.appliedAddrs = nil
	t.appliedRI = nil
	// Reset the WG-removal-prune tracking too (#1919). Clear does NOT delete
	// WG links (they are persistent and not in tunnels/ownedNames) — only the
	// tracking map is dropped so a post-Clear Apply re-adopts cleanly.
	//
	// #8996: whether Clear should ALSO flush WG addresses was deferred here to
	// #1434 for a long time and is now DECIDED: it must not, and the reason is
	// in the code beside this rather than a matter of taste. The link is kept
	// by #1432 S2a precisely because tearing one flaps the device and destroys
	// the live peer/session and the FRR routes over it. Flushing the ADDRESSES
	// destroys the connected route and the address that live session is using —
	// the same harm S2a exists to prevent, one level down — while leaving the
	// device up to imply it still works.
	//
	// Address hygiene on config REMOVAL is already handled, by a mechanism that
	// can tell removal from teardown: Apply's #1919 WG-removal diff prunes a WG
	// name that DISAPPEARED from config while keeping its link. Clear is not a
	// removal and must not borrow that behaviour.
	//
	// WHAT DROPPING THE MAP COSTS, so it is not rediscovered as a defect: a WG
	// tunnel removed from config ACROSS a Clear boundary is not in oldWG at the
	// next Apply, so the #1919 prune cannot see it. That is the SAME
	// restart-adoption limitation this manager already documents (a WG tunnel
	// removed while the daemon was DOWN is not in wgConfigured on the next
	// start) reached by a second route — the manager prunes only what it
	// tracked applying — rather than a new gap.
	//
	// Pinned by TestClearTunnelsKeepsWireguardAddresses8996.
	t.wgConfigured = nil
	// clearLocked drains every keepalive runner first
	// (stopAllKeepalivesLocked above), so no live runner holds a stale
	// linkGen pointer; dropping the map is safe and prevents removed names
	// from leaking generation counters (#1918).
	t.linkGen = nil
	return errors.Join(errs...)
}

// GetStatus returns the status of managed tunnel interfaces.
func (t *tunnelManager) GetStatus() ([]TunnelStatus, error) {
	// #848: snapshot tunnel names under mu, then iterate without the
	// lock so a long netlink probe can't block applyConfig.
	t.mu.Lock()
	names := append([]string(nil), t.tunnels...)
	endpoints := make(map[string][2]string, len(t.appliedEndpoints))
	for k, v := range t.appliedEndpoints {
		endpoints[k] = v
	}
	t.mu.Unlock()

	var result []TunnelStatus
	for _, name := range names {
		ts := TunnelStatus{Name: name, State: "down"}

		link, err := t.ops.LinkByName(name)
		if err != nil {
			ts.State = "not found"
			result = append(result, ts)
			continue
		}

		if link.Attrs().Flags&net.FlagUp != 0 {
			ts.State = "up"
		}

		switch tun := link.(type) {
		case *netlink.Gretun:
			ts.Source = tun.Local.String()
			ts.Destination = tun.Remote.String()
		case *netlink.Iptun:
			ts.Source = tun.Local.String()
			ts.Destination = tun.Remote.String()
		case *netlink.Ip6tnl:
			ts.Source = tun.Local.String()
			ts.Destination = tun.Remote.String()
		}
		if ep, ok := endpoints[name]; ok {
			if ts.Source == "" {
				ts.Source = ep[0]
			}
			if ts.Destination == "" {
				ts.Destination = ep[1]
			}
		}

		addrs, err := t.ops.AddrList(link, netlink.FAMILY_ALL)
		if err == nil {
			for _, a := range addrs {
				ts.Addresses = append(ts.Addresses, a.IPNet.String())
			}
		}

		// Add keepalive info.
		if ks := t.GetKeepaliveState(name); ks != nil {
			ks.mu.Lock()
			switch {
			case ks.Unknown:
				// Hold-on-unknown (#1918 §6 Axis C): the prober could not
				// verify liveness. KeepaliveUp stays nil ("liveness
				// unknown") — never reported up — and the info string tells
				// the operator why so they can fix the sysctl/caps. A
				// sustained transient unknown carries the escalated errno.
				ts.KeepaliveUp = nil
				switch {
				case ks.UnknownKind == UnsupportedTransient:
					ts.KeepaliveInfo = fmt.Sprintf(
						"unknown (%s; %d consecutive)",
						ks.UnknownErrno, ks.unknownStreak)
				case ks.UnknownErrno != "":
					// Structural with a captured reason (the real syscall/config
					// detail): show it so the operator can fix the root cause.
					ts.KeepaliveInfo = fmt.Sprintf(
						"unknown (ICMP probe unavailable: %s)", ks.UnknownErrno)
				default:
					ts.KeepaliveInfo = "unknown (ICMP probe unavailable)"
				}
			default:
				up := ks.Up
				ts.KeepaliveUp = &up
				if up {
					ts.KeepaliveInfo = fmt.Sprintf("up (interval %ds, %d retries)",
						ks.Interval, ks.MaxRetries)
				} else {
					ts.KeepaliveInfo = fmt.Sprintf("down (%d consecutive failures)",
						ks.Failures)
				}
			}
			ks.mu.Unlock()
		}

		result = append(result, ts)
	}
	return result, nil
}
