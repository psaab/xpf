// Package daemon: neighbor listener + force-probe (issue #1197).
//
// This file implements the event-driven kernel-as-authority
// neighbor reconciliation that replaces the buggy periodic
// preinstall mechanism.
//
// Design (per docs/pr/1197-neighbor-snapshot/plan.md v7):
//
//  1. neighborListener subscribes to RTM_NEWNEIGH/DELNEIGH netlink
//     events; on relevant changes (MAC change, eviction, transition
//     to unusable) triggers Manager.RegenerateNeighborSnapshot()
//     via a 100ms debouncer.
//
//  2. forceProbeNeighbors periodically (15s tick) sends ARP/NS
//     probes for all monitored neighbors INCLUDING those in
//     NUD_STALE/PROBE/DELAY (unlike resolveNeighbors which skips
//     them). Probe replies update kernel ARP → RTM_NEWNEIGH fires
//     → listener regenerates snapshot.
//
//  3. On RG takeover (VRRP MASTER), forceProbeNeighbors is called
//     to re-validate stale entries on the new active.
//
// Trust model: kernel ARP/NDP is authoritative; xpfd listens and
// proactively probes. xpfd no longer pushes neighbor entries into
// the kernel table.
package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/envknob"
	"github.com/psaab/xpf/pkg/l2announce"
	"github.com/vishvananda/netlink"
)

// usableNUD is the set of NUD states the userspace dataplane accepts as
// resolved neighbors for forwarding. It mirrors the Rust snapshot and state
// classifiers; NUD_NOARP is excluded because a NOARP row can map a directed
// broadcast destination to Ethernet's all-ones MAC instead of resolving a
// unicast peer.
//
// NUD_NONE (state==0) is INTENTIONALLY excluded — Rust treats "none" as
// unknown, and state-0 entries have no learned MAC info, so they are filtered
// out at publish time (see neighborSnapshotPublishable).
const usableNUD = netlink.NUD_REACHABLE | netlink.NUD_STALE |
	netlink.NUD_DELAY | netlink.NUD_PROBE | netlink.NUD_PERMANENT

// neighborProbeMaxTargetsDefault caps the per-tick force-probe
// target count by default. Override via env
// XPF_NEIGHBOR_PROBE_MAX_TARGETS (or deprecated alias
// BPFRX_NEIGHBOR_PROBE_MAX_TARGETS) for sites with very large
// address-books. Read once at daemon construction via
// readNeighborProbeMaxTargets (#17330, #17331).
const (
	neighborProbeMaxTargetsEnv       = "XPF_NEIGHBOR_PROBE_MAX_TARGETS"
	neighborProbeMaxTargetsLegacyEnv = "BPFRX_NEIGHBOR_PROBE_MAX_TARGETS"
	neighborProbeMaxTargetsDefault   = 256
	neighborProbeMaxTargetsMax       = 65536
)

// readNeighborProbeMaxTargets reads and validates the per-tick probe-target
// cap once at daemon construction. Canonical XPF_NEIGHBOR_PROBE_MAX_TARGETS
// takes precedence over deprecated alias BPFRX_NEIGHBOR_PROBE_MAX_TARGETS.
// Invalid or out-of-range values emit a one-time warning and fall back to
// neighborProbeMaxTargetsDefault.
func readNeighborProbeMaxTargets() int {
	return envknob.PositiveIntWithAlias(
		neighborProbeMaxTargetsEnv,
		neighborProbeMaxTargetsLegacyEnv,
		neighborProbeMaxTargetsDefault,
		neighborProbeMaxTargetsMax,
	)
}

// neighborProbeMaxTargetsCap returns the daemon's cached per-tick force-probe
// target cap, falling back to neighborProbeMaxTargetsDefault when d is nil or
// zero-initialized in unit tests.
func (d *Daemon) neighborProbeMaxTargetsCap() int {
	if d != nil && d.neighborProbeMaxTargets > 0 {
		return d.neighborProbeMaxTargets
	}
	return neighborProbeMaxTargetsDefault
}

// neighborSnapshotProvider is the dataplane Manager interface
// used by the listener to query/regenerate snapshot state.
type neighborSnapshotProvider interface {
	RegenerateNeighborSnapshot()
	LookupSnapshotNeighbor(ifindex int, ip net.IP) *userspace.NeighborSnapshot
	SnapshotHasIfindex(ifindex int) bool
	IsMonitoredIfindex(ifindex int) bool
}

// neighborListener runs the netlink RTM_NEWNEIGH/DELNEIGH event
// loop. Triggers Manager.RegenerateNeighborSnapshot() when a
// monitored neighbor's forwarding-effective state changes.
//
// Resubscribe loop: kernel multicast can lose events under load;
// nlWatch owns one subscription lifetime and re-establishes on close (#17064).
//
// Safety net: a 60s ticker triggers full reconciliation
// regardless of events, in case multicast lost the relevant
// notification.
func (d *Daemon) neighborListener(ctx context.Context) {
	regenDebounce := make(chan struct{}, 1)
	debounceMs := 100 * time.Millisecond
	go d.regenDebouncer(ctx, regenDebounce, debounceMs)

	safetyTick := time.NewTicker(60 * time.Second)
	defer safetyTick.Stop()

	// nlWatch owns subscribe/done/backoff (#17064); the 60s safety tick
	// rides the Watch arm so it keeps firing across resubscribes, and
	// the default Neigh subscriber keeps ListExisting + 1MiB RcvBuf.
	nlWatch[netlink.NeighUpdate]{
		Name: "neighbor",
		Buf:  1024,
		OnEvent: func(u netlink.NeighUpdate) {
			if !d.isMonitoredNeighbor(u.LinkIndex) {
				return
			}
			if d.shouldTriggerRegen(u) {
				d.triggerRegen(regenDebounce)
			}
		},
		Watch: func() <-chan time.Time { return safetyTick.C },
		WatchTick: func() bool {
			d.triggerRegen(regenDebounce)
			return false
		},
	}.Run(ctx)
}

// regenDebouncer coalesces regen requests so a burst of events
// (e.g., GARP storm during failover) produces one snapshot
// regeneration. Uses a same-goroutine timer-channel pattern to
// avoid races with time.AfterFunc callbacks.
func (d *Daemon) regenDebouncer(
	ctx context.Context,
	ch chan struct{},
	delay time.Duration,
) {
	var timer *time.Timer
	var timerC <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-ch:
			if timer == nil {
				timer = time.NewTimer(delay)
				timerC = timer.C
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(delay)
				timerC = timer.C
			}
		case <-timerC:
			provider := d.neighborProvider()
			if provider != nil {
				provider.RegenerateNeighborSnapshot()
			}
			d.nudgeRethNeighborSync()
			timerC = nil
		}
	}
}

// triggerRegen sends a non-blocking signal to the debouncer. If
// a request is already pending, drops this one (the debounced
// regen will see the latest kernel state regardless).
func (d *Daemon) triggerRegen(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// isMonitoredNeighbor returns true if linkIndex belongs to an
// interface enumerated by buildNeighborSnapshots, OR if the
// current snapshot already contains entries for that ifindex
// (snapshot-key fallback for runtime ifindex drift — delete
// events on disappeared links must still be processed).
//
// Codex code-review #2: previously called
// userspace.MonitoredInterfaceLinkIndexes(cfg) on every event,
// which makes O(N) netlink LinkByName calls per N configured
// interfaces. Now reads the cached set from the manager;
// rebuilt only on snapshot publish.
func (d *Daemon) isMonitoredNeighbor(linkIndex int) bool {
	provider := d.neighborProvider()
	if provider == nil {
		return false
	}
	if provider.IsMonitoredIfindex(linkIndex) {
		return true
	}
	if provider.SnapshotHasIfindex(linkIndex) {
		return true
	}
	return false
}

// shouldTriggerRegen filters forwarding-irrelevant churn. Returns
// true when the snapshot should be regenerated; false on harmless
// aging transitions (REACHABLE↔STALE↔DELAY↔PROBE on same MAC).
func (d *Daemon) shouldTriggerRegen(u netlink.NeighUpdate) bool {
	return shouldTriggerRegenWithProvider(u, d.neighborProvider())
}

// shouldTriggerRegenWithProvider is the pure decision logic for
// the listener event filter. Extracted so tests can inject a
// stub provider without wiring a full Daemon/dataplane.
func shouldTriggerRegenWithProvider(u netlink.NeighUpdate, provider neighborSnapshotProvider) bool {
	switch u.Type {
	case syscall.RTM_DELNEIGH:
		// Kernel evicted the entry; snapshot must drop it
		// immediately so userspace-dp doesn't keep forwarding
		// to a removed neighbor.
		return true
	case syscall.RTM_NEWNEIGH:
		hasMAC := u.HardwareAddr != nil && len(u.HardwareAddr) > 0
		// Composite-state safety: a state with both usable bits and a
		// known-unusable bit must not be classified as resolved.
		usable := u.State&usableNUD != 0 &&
			u.State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE|netlink.NUD_NOARP) == 0
		// "unusable" covers state==0/NONE/FAILED/INCOMPLETE/NOARP and
		// composite states that include any known-unusable bit.
		unusable := !usable

		var existing *userspace.NeighborSnapshot
		if provider != nil {
			existing = provider.LookupSnapshotNeighbor(u.LinkIndex, u.IP)
		}
		if existing == nil {
			// New entry: trigger only if it's publishable.
			return hasMAC && usable
		}
		// MAC change → always trigger (the bug-class case).
		if hasMAC {
			existingMAC, err := net.ParseMAC(existing.MAC)
			if err != nil || !bytes.Equal(existingMAC, u.HardwareAddr) {
				return true
			}
		}
		// Transition to unusable → snapshot must drop entry.
		// Includes NUD_FAILED, NUD_INCOMPLETE, NUD_NOARP, NUD_NONE (state==0).
		if unusable {
			return true
		}
		// Same MAC, still usable: harmless aging churn; skip.
		return false
	}
	return false
}

// neighborProvider returns the dataplane manager's neighbor
// snapshot interface, or nil if the dataplane doesn't expose
// the methods (defensive: tests / non-userspace dataplanes).
func (d *Daemon) neighborProvider() neighborSnapshotProvider {
	p, ok := d.dataplane().(neighborSnapshotProvider)
	if !ok {
		return nil
	}
	return p
}

// criticality levels for force-probe target prioritization.
// Higher value = probed earlier within a stale-tier bucket.
// Per Copilot review: a single boolean conflated address-book
// hosts with real next-hops, so under cap pressure a large
// address-book could crowd out gateways and fabric peers.
const (
	criticalityNormal  = 0 // snapshot-only entries (already-resolved peers)
	criticalityNextHop = 1 // configured next-hops, NAT destinations
	criticalityFabric  = 2 // cluster fabric peers (highest)
)

// probeTarget is one entry in the force-probe target list.
type probeTarget struct {
	ip          net.IP
	linkIndex   int
	state       uint16 // current kernel NUD state (bitmask)
	criticality int    // see criticality* constants
}

// probeTier classifies a target's current state for tiered
// probing: tier1 (most likely to need re-validation) → tier3.
//
// Tier 1: states at risk of stale forwarding
//
//	(STALE, PROBE, DELAY, FAILED, INCOMPLETE, NONE/missing)
//
// Tier 2: REACHABLE on fabric/next-hop targets (criticality > Normal)
// Tier 3: everything else
func probeTier(state uint16, criticality int) int {
	stale := uint16(netlink.NUD_STALE | netlink.NUD_PROBE |
		netlink.NUD_DELAY | netlink.NUD_FAILED |
		netlink.NUD_INCOMPLETE)
	if state == 0 || state&stale != 0 {
		return 1
	}
	if state&netlink.NUD_REACHABLE != 0 && criticality > criticalityNormal {
		return 2
	}
	return 3
}

// sortProbeTargets orders equal-priority targets by stable keys so map-backed
// snapshot enumeration cannot change which neighbors fall inside a capped
// probe window.
func sortProbeTargets(targets []probeTarget) {
	sort.Slice(targets, func(i, j int) bool {
		ti := probeTier(targets[i].state, targets[i].criticality)
		tj := probeTier(targets[j].state, targets[j].criticality)
		if ti != tj {
			return ti < tj
		}
		if targets[i].criticality != targets[j].criticality {
			return targets[i].criticality > targets[j].criticality
		}
		if targets[i].linkIndex != targets[j].linkIndex {
			return targets[i].linkIndex < targets[j].linkIndex
		}
		return compareProbeIP(targets[i].ip, targets[j].ip) < 0
	})
}

// compareProbeIP compares addresses without formatting them on every sort
// comparison. IPv4 is ordered before IPv6 and is normalized across 4-byte and
// IPv4-mapped 16-byte representations.
func compareProbeIP(a, b net.IP) int {
	a4, b4 := a.To4(), b.To4()
	switch {
	case a4 != nil && b4 != nil:
		return bytes.Compare(a4, b4)
	case a4 != nil:
		return -1
	case b4 != nil:
		return 1
	default:
		return bytes.Compare(a, b)
	}
}

// forceProbeWindow chooses this tick's bounded window within the ordered target
// list. Advancing by one full window ensures capped sets are revisited fairly.
func (d *Daemon) forceProbeWindow(targetCount, maxTargets int) (start, count int) {
	if targetCount <= 0 || maxTargets <= 0 {
		return 0, 0
	}
	if targetCount <= maxTargets {
		return 0, targetCount
	}
	previous := d.neighborGuards.forceProbeCursor.Add(uint64(maxTargets)) - uint64(maxTargets)
	return int(previous % uint64(targetCount)), maxTargets
}

// forceProbeNeighbors sends ARP/IPv6 NS probes for all monitored
// neighbor targets, REGARDLESS of NUD state. Distinct from
// resolveNeighborsInner which skips REACHABLE/STALE/PERMANENT —
// that semantics is right for activation priming, but wrong for
// steady-state staleness reconciliation (#1197).
//
// Targets are tier-prioritized (stale-risk first, then critical
// next-hops, then rest) and capped at neighborProbeMaxTargets. The
// capped window rotates deterministically so no equal-priority target
// is starved by the cap.
func (d *Daemon) forceProbeNeighbors(cfg *config.Config) {
	if cfg == nil {
		return
	}
	targets := d.collectMonitoredNeighbors(cfg)
	if len(targets) == 0 {
		return
	}
	cap := d.neighborProbeMaxTargetsCap()
	start, count := d.forceProbeWindow(len(targets), cap)
	// Review of #18625: both lines fired on every 15 s tick on every node.
	// The truncation Warn is now edge-triggered, and the count logs at Debug.
	d.neighborWarmHealth.noteProbeTruncation(count < len(targets), len(targets), cap)
	slog.Debug("force-probe neighbors", "count", count)
	for i := range count {
		index := start + i
		if index >= len(targets) {
			index -= len(targets)
		}
		t := targets[index]
		link, err := netlink.LinkByIndex(t.linkIndex)
		if err != nil {
			continue
		}
		ifName := link.Attrs().Name
		go func(ip net.IP, iface string) {
			if ip.To4() == nil {
				if err := l2announce.SendNDSolicitationFromInterface(iface, ip); err != nil {
					slog.Debug("force-probe: IPv6 NS failed",
						"iface", iface, "ip", ip, "err", err)
				}
			}
			sendICMPProbe(iface, ip)
		}(t.ip, ifName)
	}
}

// collectMonitoredNeighbors returns the deduped union of targets we want to
// keep ARP/NDP-warm:
//  1. Snapshot keys (entries we've published to userspace-dp)
//  2. Fabric peer IPs
//
// resolveNeighbors owns the configured-target list; this collector adds
// snapshot entries (including configured neighbors already published) and
// fabric peers for steady-state revalidation.
// Targets are returned in deterministic priority order: tier, criticality, link
// index, then IP address.
func (d *Daemon) collectMonitoredNeighbors(cfg *config.Config) []probeTarget {
	return d.collectMonitoredNeighborsWith(cfg, defaultCriticalGatewayResolveOps())
}

func (d *Daemon) collectMonitoredNeighborsWith(
	cfg *config.Config,
	gwOps criticalGatewayResolveOps,
) []probeTarget {
	if gwOps.linkByName == nil {
		gwOps.linkByName = netlink.LinkByName
	}
	listNeigh := d.neighListFn
	if listNeigh == nil {
		listNeigh = netlink.NeighList
	}
	type key struct {
		linkIndex int
		ip        string
	}
	seenIdx := make(map[key]int)
	var targets []probeTarget

	// Helper: NUD state lookup via NeighList per (ifindex, family).
	// Copilot review: previous arithmetic encoding `ifindex*2+family`
	// collides — netlink.FAMILY_V4=2, FAMILY_V6=10 → (if=1,v6) and
	// (if=5,v4) both produce 12. Use a struct key instead.
	type stateCacheKey struct {
		ifindex int
		family  int
	}
	stateCache := make(map[stateCacheKey]map[string]uint16)
	getState := func(ifindex int, ip net.IP) uint16 {
		family := netlink.FAMILY_V4
		if ip.To4() == nil {
			family = netlink.FAMILY_V6
		}
		k := stateCacheKey{ifindex, family}
		if m, ok := stateCache[k]; ok {
			return m[ip.String()]
		}
		neighs, err := listNeigh(ifindex, family)
		m := make(map[string]uint16)
		if err == nil {
			for _, n := range neighs {
				if n.IP != nil {
					m[n.IP.String()] = uint16(n.State)
				}
			}
		}
		stateCache[k] = m
		return m[ip.String()]
	}

	addTarget := func(ip net.IP, linkIndex int, criticality int) {
		if ip == nil || linkIndex <= 0 {
			return
		}
		k := key{linkIndex, ip.String()}
		if idx, exists := seenIdx[k]; exists {
			if criticality > targets[idx].criticality {
				targets[idx].criticality = criticality
			}
			return
		}
		seenIdx[k] = len(targets)
		st := getState(linkIndex, ip)
		targets = append(targets, probeTarget{
			ip:          ip,
			linkIndex:   linkIndex,
			state:       st,
			criticality: criticality,
		})
	}

	// Source 1: snapshot keys (publishable-only).
	// Copilot review: SnapshotNeighbors walks raw lastSnapshot.Neighbors,
	// which can include filtered-out entries (FAILED/INCOMPLETE/none/
	// malformed MAC). Those entries are NOT in userspace-dp's neighbor
	// table — probing them is fine but they aren't load-bearing for
	// forwarding-correctness. The neighborIndex reflects publishable-
	// only entries (we built it that way after publish-success), so
	// use that as the source for snapshot keys.
	//
	// #2114: provider and indexEnumerator derive from ONE dataplane load
	// (plan §5.3 rule 4).
	if rt := d.dataplane(); rt != nil {
		_, isProvider := rt.(neighborSnapshotProvider)
		type indexEnumerator interface {
			ForEachSnapshotNeighbor(fn func(ifindex int, ip net.IP))
		}
		if e, ok := rt.(indexEnumerator); ok && isProvider {
			// #18617: never force-probe a cluster-owned address. The kernel
			// can hold a neighbour entry for the source-NAT pool / proxy-ARP
			// address (an earlier probe resolved it to whichever node
			// answers ARP for it); an ICMP probe to it re-enters that node's
			// dataplane as transit sourced from the cluster's own address and
			// is default-denied there. The owned set is built once per pass.
			plan := d.neighborWarmPlan(cfg)
			ownedSkipped := 0
			e.ForEachSnapshotNeighbor(func(ifindex int, ip net.IP) {
				if a, ok := netip.AddrFromSlice(ip); ok && plan.owns(a.Unmap()) {
					ownedSkipped++
					return
				}
				addTarget(ip, ifindex, criticalityNormal)
			})
			if ownedSkipped > 0 {
				slog.Debug("force-probe: skipped cluster-owned neighbour entries", "count", ownedSkipped)
			}
		}
	}

	// (Source 2 removed per Copilot review.)
	// Configured next-hops + NAT + address-book targets are
	// covered by resolveNeighborsInner (which has skip-stale
	// semantics — appropriate for "fill in missing" rather than
	// "re-validate stale"). Including them here would duplicate
	// every probe at all 3 call sites (startup, 15s tick, VRRP
	// takeover) — exactly when minimizing ARP burst matters most.
	//
	// forceProbeNeighbors's job is to RE-VALIDATE entries we've
	// already seen (snapshot keys) and the cluster fabric peers
	// that must stay warm. Cold-start "fill missing" is
	// resolveNeighbors's responsibility.

	// Source 2 (#19232): configured route gateways (static routes, DHCP
	// gateways, backup router) get criticalityNextHop so they are never
	// crowded out by normal snapshot entries under cap pressure and still get
	// re-probed if kernel GC evicted them from the snapshot. Cluster-owned
	// addresses and standby RETHs are already filtered out by
	// collectCriticalGatewayTargetsWith.
	for _, gw := range d.collectCriticalGatewayTargetsWith(cfg, gwOps) {
		addTarget(gw.neighborIP, gw.linkIndex, criticalityNextHop)
	}

	// Source 3: fabric peers (probed via fabric overlay link). Copy only
	// the fabricMu-guarded fields — refreshCh belongs to clusterCommsMu.
	d.fabricMu.RLock()
	var fabricSlots [2]struct {
		peerIP  net.IP
		overlay string
	}
	for i := range d.fabricSlots {
		fabricSlots[i].peerIP = d.fabricSlots[i].peerIP
		fabricSlots[i].overlay = d.fabricSlots[i].overlay
	}
	d.fabricMu.RUnlock()
	for _, s := range fabricSlots {
		if s.peerIP != nil && s.overlay != "" {
			if link, err := gwOps.linkByName(s.overlay); err == nil {
				addTarget(s.peerIP, link.Attrs().Index, criticalityFabric)
			}
		}
	}

	sortProbeTargets(targets)
	return targets
}

// (collectResolveTargets was sketched here but removed: the
// existing resolveNeighborsInner already covers configured
// next-hops at activation, and snapshot keys cover the
// steady-state set. Re-derivation here would just drift.)
