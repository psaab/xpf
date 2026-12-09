// Package daemon implements the xpf daemon lifecycle.
package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/l2announce"
	"github.com/vishvananda/netlink"
)

// #1197: preinstallSnapshotNeighbors was deleted. It unconditionally
// pushed the userspace-dp's in-memory neighbor snapshot back into
// the kernel ARP table every 15s, which would revert kernel-learned
// fresher MACs to stale snapshot MACs and break forwarding until
// xpfd restart. The replacement is event-driven: see
// daemon_neighbor_listener.go for the RTM_NEWNEIGH/DELNEIGH listener
// (kernel-as-authority) and forceProbeNeighbors for the periodic
// proactive ARP/NS probe that keeps kernel entries fresh.

// resolveNeighbors proactively triggers ARP/NDP resolution for all known
// next-hops, gateways, NAT destinations, and address-book host entries.
// This ensures bpf_fib_lookup returns SUCCESS (with valid MAC addresses)
// instead of NO_NEIGH for the first packet.
//
// Runtime: the synchronous portion collects targets via netlink RouteGet +
// NeighList (~1-2ms each), then fires ICMP/NS probes as goroutines. For a
// typical config with 2-5 next-hops, the blocking phase completes in <10ms.
// The 500ms sleep at the end waits for ARP replies; callers that cannot
// afford the sleep should invoke this from a goroutine.
func (d *Daemon) resolveNeighbors(cfg *config.Config) {
	d.resolveNeighborsInner(cfg, true)
}

// neighborProbeTarget is the (IP, linkIndex) pair for a neighbor
// xpfd wants to probe via ARP/NDP. Used by both resolveNeighborsInner
// and forceProbeNeighbors (#1197).
type neighborProbeTarget struct {
	neighborIP net.IP
	linkIndex  int
}

// collectNeighborProbeTargets returns the deduped target list
// xpfd actively cares about: static-route next-hops, DHCP gateways,
// backup router, DNAT pool addresses, static NAT translated
// addresses, address-book host entries (/32 and /128 only).
//
// #1197: extracted from resolveNeighborsInner so both that
// function and forceProbeNeighbors share one source of truth for
// the configured-target set.
func (d *Daemon) collectNeighborProbeTargets(cfg *config.Config) []neighborProbeTarget {
	var targets []neighborProbeTarget
	seen := make(map[string]bool)
	if cfg == nil {
		return nil
	}

	addByLink := func(ip net.IP, linkIndex int) {
		key := fmt.Sprintf("%s@%d", ip, linkIndex)
		if seen[key] {
			return
		}
		seen[key] = true
		targets = append(targets, neighborProbeTarget{neighborIP: ip, linkIndex: linkIndex})
	}

	addByIP := func(ipStr string) {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return
		}
		routes, err := netlink.RouteGet(ip)
		if err != nil || len(routes) == 0 {
			return
		}
		neighborIP := ip
		if gw := routes[0].Gw; gw != nil && !gw.IsUnspecified() {
			neighborIP = gw
		}
		addByLink(neighborIP, routes[0].LinkIndex)
	}

	addByName := func(ipStr, ifName string) {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return
		}
		resolved := resolveJunosIfName(cfg, ifName)
		link, err := netlink.LinkByName(resolved)
		if err != nil {
			return
		}
		addByLink(ip, link.Attrs().Index)
	}

	addByIPOrConfig := func(ipStr string) {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return
		}
		routes, err := netlink.RouteGet(ip)
		if err == nil && len(routes) > 0 {
			neighborIP := ip
			if gw := routes[0].Gw; gw != nil && !gw.IsUnspecified() {
				neighborIP = gw
			}
			addByLink(neighborIP, routes[0].LinkIndex)
			return
		}
		for name, ifc := range cfg.Interfaces.Interfaces {
			if ifc == nil {
				continue
			}
			for unitNum, unit := range ifc.Units {
				if unit == nil {
					continue
				}
				for _, addrStr := range unit.Addresses {
					_, ipNet, err := net.ParseCIDR(addrStr)
					if err != nil || !ipNet.Contains(ip) {
						continue
					}
					linuxName := resolveJunosIfName(cfg, name)
					if unit.VlanID > 0 {
						linuxName = fmt.Sprintf("%s.%d", linuxName, unit.VlanID)
					} else if unitNum != 0 {
						linuxName = fmt.Sprintf("%s.%d", linuxName, unitNum)
					}
					link, err := netlink.LinkByName(linuxName)
					if err != nil {
						continue
					}
					addByLink(ip, link.Attrs().Index)
					return
				}
			}
		}
	}

	// 1. Static route next-hops.
	// Build the combined list in a fresh slice — appending Inet6StaticRoutes
	// onto cfg.RoutingOptions.StaticRoutes directly would write into that
	// slice's backing array when it has spare capacity (cap > len), mutating
	// the shared active-config object. resolveNeighbors runs concurrently with
	// VRRP-transition and config-apply callers (and, post-#1780, in a guarded
	// goroutine), so that in-place append is a data race on shared config
	// (AGY #1781 r1). A pre-sized copy avoids touching the config's arrays.
	allStaticRoutes := make([]*config.StaticRoute, 0,
		len(cfg.RoutingOptions.StaticRoutes)+len(cfg.RoutingOptions.Inet6StaticRoutes))
	allStaticRoutes = append(allStaticRoutes, cfg.RoutingOptions.StaticRoutes...)
	allStaticRoutes = append(allStaticRoutes, cfg.RoutingOptions.Inet6StaticRoutes...)
	for _, sr := range allStaticRoutes {
		if sr.Discard || sr.Reject {
			continue
		}
		for _, nh := range sr.NextHops {
			if nh.Address == "" {
				continue
			}
			if nh.Interface != "" {
				addByName(nh.Address, nh.Interface)
			} else {
				addByIPOrConfig(nh.Address)
			}
		}
	}
	for _, ri := range cfg.RoutingInstances {
		// Same copy-safety as above: never append onto the config's own
		// StaticRoutes backing array (AGY #1781 r1).
		riStaticRoutes := make([]*config.StaticRoute, 0,
			len(ri.StaticRoutes)+len(ri.Inet6StaticRoutes))
		riStaticRoutes = append(riStaticRoutes, ri.StaticRoutes...)
		riStaticRoutes = append(riStaticRoutes, ri.Inet6StaticRoutes...)
		for _, sr := range riStaticRoutes {
			if sr.Discard || sr.Reject {
				continue
			}
			for _, nh := range sr.NextHops {
				if nh.Address == "" {
					continue
				}
				if nh.Interface != "" {
					addByName(nh.Address, nh.Interface)
				} else {
					addByIPOrConfig(nh.Address)
				}
			}
		}
	}

	// 2. DHCP-learned gateways
	if d.dhcp != nil {
		for _, lease := range d.dhcp.Leases() {
			if lease.Gateway.IsValid() {
				addByName(lease.Gateway.String(), lease.Interface)
			}
		}
	}

	// 3. Backup router next-hop
	if cfg.System.BackupRouter != "" {
		addByIP(cfg.System.BackupRouter)
	}

	// 4. DNAT pool addresses
	if cfg.Security.NAT.Destination != nil {
		for _, pool := range cfg.Security.NAT.Destination.Pools {
			if pool.Address != "" {
				addByIP(stripCIDR(pool.Address))
			}
		}
	}

	// 5. Static NAT translated addresses
	for _, rs := range cfg.Security.NAT.Static {
		for _, rule := range rs.Rules {
			if rule.Then != "" {
				addByIP(stripCIDR(rule.Then))
			}
		}
	}

	// 6. Address-book host entries (/32 and /128 only)
	if cfg.Security.AddressBook != nil {
		for _, addr := range cfg.Security.AddressBook.Addresses {
			ip, ipNet, err := net.ParseCIDR(addr.Value)
			if err != nil {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if ones == bits {
				addByIP(ip.String())
			}
		}
	}

	return targets
}

// neighborResolveOps carries the netlink/probe operations
// resolveNeighborTargets needs (#15952). Production passes the real
// netlink entry points plus the warmup probe closure; tests pass
// synthetics so the pass runs without touching the host neighbor table.
type neighborResolveOps struct {
	linkByIndex func(ifindex int) (netlink.Link, error)
	listNeigh   func(ifindex, family int) ([]netlink.Neigh, error)
	probe       func(ip net.IP, iface string)
}

// neighborFamilyKey keys the per-pass interface-name and
// usable-neighbor snapshots (#15952).
type neighborFamilyKey struct {
	linkIndex int
	family    int
}

// resolveNeighborTargets probes every target whose neighbor is not
// already usable, snapshotting each link's interface name on first use
// and each (linkIndex, family) neighbor table on first use per pass
// (#15952). Each snapshot is frozen for the rest of the pass and taken
// before that pair's remaining targets are probed, so an entry that
// becomes usable mid-pass may draw one harmless extra probe, while an
// entry usable when its table was snapshotted is never probed. It
// returns the number of targets probed.
func resolveNeighborTargets(targets []neighborProbeTarget, ops neighborResolveOps) int {
	probe := ops.probe
	if probe == nil {
		probe = func(net.IP, string) {}
	}
	ifNames := make(map[int]string)
	ifFailed := make(map[int]bool)
	ifName := func(linkIndex int) (string, bool) {
		if name, ok := ifNames[linkIndex]; ok {
			return name, true
		}
		if ifFailed[linkIndex] {
			return "", false
		}
		link, err := ops.linkByIndex(linkIndex)
		if err != nil || link == nil || link.Attrs() == nil {
			ifFailed[linkIndex] = true
			return "", false
		}
		name := link.Attrs().Name
		ifNames[linkIndex] = name
		return name, true
	}
	usable := make(map[neighborFamilyKey]map[string]struct{})
	isUsable := func(t neighborProbeTarget, family int) bool {
		key := neighborFamilyKey{linkIndex: t.linkIndex, family: family}
		set, ok := usable[key]
		if !ok {
			set = make(map[string]struct{})
			neighs, _ := ops.listNeigh(t.linkIndex, family)
			for _, n := range neighs {
				if n.IP != nil && (n.State&(netlink.NUD_REACHABLE|netlink.NUD_STALE|netlink.NUD_PERMANENT)) != 0 {
					set[n.IP.String()] = struct{}{}
				}
			}
			usable[key] = set
		}
		_, ok = set[t.neighborIP.String()]
		return ok
	}

	resolved := 0
	for _, t := range targets {
		ifName, ok := ifName(t.linkIndex)
		if !ok {
			continue
		}
		family := netlink.FAMILY_V4
		if t.neighborIP.To4() == nil {
			family = netlink.FAMILY_V6
		}
		// Skip if neighbor already exists and is usable.
		if isUsable(t, family) {
			continue
		}
		resolved++
		probe(t.neighborIP, ifName)
	}
	return resolved
}

func (d *Daemon) resolveNeighborsInner(cfg *config.Config, waitForReplies bool) {
	// #1197 v3 (Codex code-review #5): use the shared
	// collectNeighborProbeTargets helper instead of duplicating
	// the target-collection logic inline. This is the canonical
	// target source — drift between resolveNeighborsInner and
	// forceProbeNeighbors is impossible.
	targets := d.collectNeighborProbeTargets(cfg)

	listNeigh := d.neighListFn
	if listNeigh == nil {
		listNeigh = netlink.NeighList
	}
	resolved := resolveNeighborTargets(targets, neighborResolveOps{
		linkByIndex: netlink.LinkByIndex,
		listNeigh:   listNeigh,
		probe: func(ip net.IP, iface string) {
			// Trigger proactive neighbor discovery.
			// IPv4 continues to use ping so the kernel owns ARP resolution.
			// IPv6 additionally sends an explicit NS before pinging so the
			// failover path also nudges peer neighbor caches directly.
			go func(ip net.IP, iface string) {
				if ip.To4() == nil {
					if err := l2announce.SendNDSolicitationFromInterface(iface, ip); err != nil {
						slog.Debug("neighbor warmup: IPv6 NS probe failed",
							"iface", iface, "ip", ip, "err", err)
					}
				}
				sendICMPProbe(iface, ip)
			}(ip, iface)
		},
	})

	if resolved > 0 {
		// #18617: Debug, not Info. scheduleStandbyNeighborRefresh runs this on
		// every synced-session install (at most once a second), so an Info
		// line here was a per-second log under steady HA load.
		slog.Debug("proactive neighbor resolution", "resolving", resolved, "total_targets", len(targets))
		if waitForReplies {
			// Brief pause to allow ARP responses
			time.Sleep(500 * time.Millisecond)
		}
	}
}

type snapshotNeighborIfindexSource interface {
	ForEachSnapshotNeighbor(func(ifindex int, ip net.IP))
}

// monitoredNeighborIfindexes returns the allowlist of kernel link indexes
// the failed-neighbor sweep may touch: configured interfaces resolved to
// their live ifindexes, plus snapshot-supplied ifindexes. Snapshot entries
// with non-positive ifindexes are ignored.
func monitoredNeighborIfindexes(cfg *config.Config, snapshotNeighbors snapshotNeighborIfindexSource) map[int]struct{} {
	allowed := userspace.MonitoredInterfaceLinkIndexes(cfg)
	if snapshotNeighbors != nil {
		snapshotNeighbors.ForEachSnapshotNeighbor(func(ifindex int, _ net.IP) {
			if ifindex > 0 {
				allowed[ifindex] = struct{}{}
			}
		})
	}
	return allowed
}

// failedNeighborCleanupKey uniquely identifies a cleaned neighbor entry for
// priority classification and non-priority reprobe cooldown (#19232).
type failedNeighborCleanupKey struct {
	ifindex int
	ip      string
}

const (
	// defaultFailedNeighborReprobeCap caps how many non-priority NUD_FAILED
	// entries cleanFailedNeighborsOnIfindexes may proactively reprobe in one 5s
	// pass (#19232). All NUD_FAILED entries are still deleted to reclaim kernel
	// neighbor table slots, while priority gateways are reprobed unconditionally
	// ahead of non-priority entries.
	defaultFailedNeighborReprobeCap = 16
	// failedNeighborReprobeCooldown suppresses repeated 5s reprobe churn for a
	// non-priority dead host after its initial failed-cleanup reprobe (#19232).
	failedNeighborReprobeCooldown = 60 * time.Second
	// maxFailedNeighborCooldownEntries bounds in-memory cooldown tracking under
	// a wide connected-subnet scan.
	maxFailedNeighborCooldownEntries = 4096
)

// failedNeighborCleanupOps carries the netlink/probe operations
// cleanFailedNeighborsOnIfindexes needs. Production passes the real
// netlink entry points plus probeFailedNeighbor; tests pass synthetics
// so the sweep runs without touching the host neighbor table.
type failedNeighborCleanupOps struct {
	listNeigh   func(ifindex, family int) ([]netlink.Neigh, error)
	linkByIndex func(ifindex int) (netlink.Link, error)
	deleteNeigh func(*netlink.Neigh) error
	probe       func(ip net.IP, iface string)
	// Optional #19232 anti-amplification controls:
	// maxReprobes caps non-priority reprobes per pass (<= 0 uses
	// defaultFailedNeighborReprobeCap).
	maxReprobes int
	// priorityKeys are always reprobed ahead of normal entries and are exempt
	// from the non-priority cap and cooldown.
	priorityKeys map[failedNeighborCleanupKey]struct{}
	// shouldReprobeNonPriority optionally suppresses repeated reprobes of the
	// same dead non-priority host across consecutive 5s cleanup ticks.
	shouldReprobeNonPriority func(key failedNeighborCleanupKey) bool
}

// cleanFailedNeighborsOnIfindexes deletes NUD_FAILED entries on exactly the
// allowed ifindexes, then reprobes cleaned peers with priority for configured
// gateways/known neighbors and a strict per-pass cap on non-priority reprobes
// so an on-link scan cannot amplify dead-host churn every 5s (#19232). Rows
// whose LinkIndex does not match the listed ifindex are ignored. It returns
// the number of deleted entries.
func cleanFailedNeighborsOnIfindexes(allowed map[int]struct{}, ops failedNeighborCleanupOps) int {
	if len(allowed) == 0 {
		return 0
	}
	type probe struct {
		ifindex int
		ip      net.IP
		iface   string
	}
	var priorityProbes []probe
	var normalProbes []probe
	cleaned := 0
	ifindexes := make([]int, 0, len(allowed))
	for ifindex := range allowed {
		ifindexes = append(ifindexes, ifindex)
	}
	sort.Ints(ifindexes)
	for _, ifindex := range ifindexes {
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			neighs, err := ops.listNeigh(ifindex, family)
			if err != nil {
				continue
			}
			for i := range neighs {
				if neighs[i].LinkIndex != ifindex {
					continue
				}
				if neighs[i].State&netlink.NUD_FAILED != 0 {
					// Capture interface name for probing before delete.
					link, linkErr := ops.linkByIndex(neighs[i].LinkIndex)
					if err := ops.deleteNeigh(&neighs[i]); err == nil {
						cleaned++
						if linkErr == nil && neighs[i].IP != nil {
							entry := probe{
								ifindex: neighs[i].LinkIndex,
								ip:      neighs[i].IP,
								iface:   link.Attrs().Name,
							}
							key := failedNeighborCleanupKey{
								ifindex: neighs[i].LinkIndex,
								ip:      neighs[i].IP.String(),
							}
							if _, isPriority := ops.priorityKeys[key]; isPriority {
								priorityProbes = append(priorityProbes, entry)
							} else {
								normalProbes = append(normalProbes, entry)
							}
						}
					}
				}
			}
		}
	}
	if cleaned > 0 {
		slog.Debug("cleaned failed neighbor entries", "count", cleaned)
	}
	sortProbes := func(list []probe) {
		sort.Slice(list, func(i, j int) bool {
			if list[i].ifindex != list[j].ifindex {
				return list[i].ifindex < list[j].ifindex
			}
			return compareProbeIP(list[i].ip, list[j].ip) < 0
		})
	}
	sortProbes(priorityProbes)
	sortProbes(normalProbes)

	// Reprobe priority targets (configured gateways, snapshot neighbors, fabric
	// peers) first so an on-link scan flood can never starve gateway recovery.
	priorityLimit := neighborProbeMaxTargetsDefault
	if len(priorityProbes) > priorityLimit {
		priorityProbes = priorityProbes[:priorityLimit]
	}
	for _, p := range priorityProbes {
		ops.probe(p.ip, p.iface)
	}

	nonPriorityCap := ops.maxReprobes
	if nonPriorityCap <= 0 {
		nonPriorityCap = defaultFailedNeighborReprobeCap
	}
	normalReprobed := 0
	for _, p := range normalProbes {
		if normalReprobed >= nonPriorityCap {
			break
		}
		if ops.shouldReprobeNonPriority != nil {
			key := failedNeighborCleanupKey{ifindex: p.ifindex, ip: p.ip.String()}
			if !ops.shouldReprobeNonPriority(key) {
				continue
			}
		}
		normalReprobed++
		ops.probe(p.ip, p.iface)
	}
	return cleaned
}

// probeFailedNeighbor solicits one cleaned peer: an ARP probe for IPv4,
// an explicit Neighbor Solicitation for IPv6.
func probeFailedNeighbor(ip net.IP, iface string) {
	if ip.To4() != nil {
		// Neighbor-table reprobe (not a VIP move): use the interface
		// primary as the ARP sender, preserving the self-resolved
		// sender SendARPProbe used before #2152.
		sender, perr := l2announce.PrimaryIPv4(iface)
		if perr != nil {
			slog.Debug("failed-neighbor reprobe: no IPv4 sender",
				"iface", iface, "ip", ip, "err", perr)
			return
		}
		if err := l2announce.SendARPProbe(iface, sender, ip); err != nil {
			slog.Debug("failed-neighbor reprobe: IPv4 ARP probe failed",
				"iface", iface, "ip", ip, "err", err)
		}
		return
	}
	if err := l2announce.SendNDSolicitationFromInterface(iface, ip); err != nil {
		slog.Debug("failed-neighbor reprobe: IPv6 NS failed",
			"iface", iface, "ip", ip, "err", err)
	}
}

// cleanFailedNeighbors deletes NUD_FAILED entries only on configured
// interfaces and interfaces represented by the current neighbor snapshot, then
// proactively probes those peers so kernel ARP/NDP state recovers quickly.
//
// When a host goes down, the kernel marks its ARP/NDP entry as FAILED and
// retains it for ~60 seconds (gc_staletime). During that window, packets
// XDP_PASS'd for NO_NEIGH resolution are silently dropped by the kernel
// because it refuses to re-resolve a FAILED entry. Deleting the entry and
// pinging ensures ARP/NDP is resolved before the next forwarded packet.
func (d *Daemon) cleanFailedNeighbors() int {
	var cfg *config.Config
	if d.store != nil {
		cfg = d.store.ActiveConfig()
	}
	snapshotNeighbors, _ := d.dataplane().(snapshotNeighborIfindexSource)
	allowed := monitoredNeighborIfindexes(cfg, snapshotNeighbors)
	listNeighs := d.neighListFn
	if listNeighs == nil {
		listNeighs = netlink.NeighList
	}
	priorityKeys := d.collectFailedNeighborPriorityKeys(cfg, snapshotNeighbors)
	return cleanFailedNeighborsOnIfindexes(allowed, failedNeighborCleanupOps{
		listNeigh:    listNeighs,
		linkByIndex:  netlink.LinkByIndex,
		deleteNeigh:  netlink.NeighDel,
		probe:        probeFailedNeighbor,
		maxReprobes:  defaultFailedNeighborReprobeCap,
		priorityKeys: priorityKeys,
		shouldReprobeNonPriority: func(key failedNeighborCleanupKey) bool {
			return d.neighborGuards.allowFailedReprobe(key, time.Now())
		},
	})
}

// collectFailedNeighborPriorityKeys builds the set of known priority neighbors
// (configured gateways/targets, snapshot-published neighbors, and fabric peers)
// that cleanFailedNeighbors should always reprobe ahead of arbitrary dead scan
// hosts (#19232).
func (d *Daemon) collectFailedNeighborPriorityKeys(
	cfg *config.Config,
	snapshotNeighbors snapshotNeighborIfindexSource,
) map[failedNeighborCleanupKey]struct{} {
	priority := make(map[failedNeighborCleanupKey]struct{})
	for _, t := range d.collectNeighborProbeTargets(cfg) {
		if t.linkIndex > 0 && t.neighborIP != nil {
			priority[failedNeighborCleanupKey{ifindex: t.linkIndex, ip: t.neighborIP.String()}] = struct{}{}
		}
	}
	if snapshotNeighbors != nil {
		snapshotNeighbors.ForEachSnapshotNeighbor(func(ifindex int, ip net.IP) {
			if ifindex > 0 && ip != nil {
				priority[failedNeighborCleanupKey{ifindex: ifindex, ip: ip.String()}] = struct{}{}
			}
		})
	}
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
			if link, err := netlink.LinkByName(s.overlay); err == nil {
				priority[failedNeighborCleanupKey{ifindex: link.Attrs().Index, ip: s.peerIP.String()}] = struct{}{}
			}
		}
	}
	return priority
}

// criticalGatewayResolveOps provides injectable netlink lookups for
// collectCriticalGatewayTargetsWith and refreshCriticalNeighborsWith (#19232).
type criticalGatewayResolveOps struct {
	linkByName  func(string) (netlink.Link, error)
	linkByIndex func(int) (netlink.Link, error)
	routeGet    func(net.IP) ([]netlink.Route, error)
	probe       func(iface string, ip net.IP)
}

func defaultCriticalGatewayResolveOps() criticalGatewayResolveOps {
	return criticalGatewayResolveOps{
		linkByName:  netlink.LinkByName,
		linkByIndex: netlink.LinkByIndex,
		routeGet:    netlink.RouteGet,
		probe: func(iface string, ip net.IP) {
			if ip.To4() == nil {
				if err := l2announce.SendNDSolicitationFromInterface(iface, ip); err != nil {
					slog.Debug("critical-neighbor refresh: IPv6 NS failed",
						"iface", iface, "ip", ip, "err", err)
				}
			}
			sendICMPProbe(iface, ip)
		},
	}
}

const criticalNeighborRefreshConcurrency = 8

// collectCriticalGatewayTargets returns configured route next-hops (static
// routes, DHCP gateways, backup router) and HA fabric peers owned by this node,
// excluding cluster-owned addresses and standby RETH interfaces (#18617, #19232).
func (d *Daemon) collectCriticalGatewayTargets(cfg *config.Config) []neighborProbeTarget {
	return d.collectCriticalGatewayTargetsWith(cfg, defaultCriticalGatewayResolveOps())
}

func (d *Daemon) collectCriticalGatewayTargetsWith(
	cfg *config.Config,
	ops criticalGatewayResolveOps,
) []neighborProbeTarget {
	if cfg == nil {
		return nil
	}
	if ops.linkByName == nil {
		ops.linkByName = netlink.LinkByName
	}
	if ops.linkByIndex == nil {
		ops.linkByIndex = netlink.LinkByIndex
	}
	if ops.routeGet == nil {
		ops.routeGet = netlink.RouteGet
	}
	plan := d.neighborWarmPlan(cfg)
	rgIndex := cfg.RefRGIndexFor()
	rgPrimary := d.neighborWarmPlanInputs.rgPrimary
	if rgPrimary == nil {
		rgPrimary = func(rg int) bool {
			return d.cluster != nil && d.cluster.IsLocalPrimary(rg)
		}
	}
	isRefHeld := func(ref string) bool {
		if rg, owned := rgIndex.Lookup(ref); owned && rg > 0 {
			return rgPrimary(rg)
		}
		return true
	}
	// Map resolved Linux device names (base + unit VLAN/subinterface names) to
	// owning RG so unqualified RouteGet results can never resolve onto a
	// standby RETH interface (#18617).
	linuxNameRG := make(map[string]int)
	for key, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		rg, owned := rgIndex.Lookup(key)
		if !owned || rg <= 0 {
			continue
		}
		ifcName := ifc.Name
		if ifcName == "" {
			ifcName = key
		}
		linuxNameRG[cfg.ResolveKernelIfName(ifcName)] = rg
		for unitNum, unit := range ifc.Units {
			if unit == nil {
				continue
			}
			linuxNameRG[unitLinuxName(cfg, ifcName, unitNum, unit)] = rg
			linuxNameRG[cfg.ResolveKernelIfName(fmt.Sprintf("%s.%d", ifcName, unitNum))] = rg
		}
	}
	isLinuxNameHeld := func(linuxName string) bool {
		if rg, ok := linuxNameRG[linuxName]; ok && rg > 0 {
			return rgPrimary(rg)
		}
		return true
	}

	seen := make(map[failedNeighborCleanupKey]struct{})
	var out []neighborProbeTarget
	add := func(ip net.IP, linkIndex int) {
		if ip == nil || linkIndex <= 0 {
			return
		}
		if a, ok := netip.AddrFromSlice(ip); ok && plan.owns(a.Unmap()) {
			return
		}
		k := failedNeighborCleanupKey{ifindex: linkIndex, ip: ip.String()}
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		out = append(out, neighborProbeTarget{neighborIP: ip, linkIndex: linkIndex})
	}
	addByName := func(ipStr, ifName string, checkPlanNotHeld bool) {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return
		}
		if !isRefHeld(ifName) {
			return
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			_, verdict := plan.classify(a.Unmap())
			if verdict == neighborWarmOwned || (checkPlanNotHeld && verdict == neighborWarmNotHeld) {
				return
			}
		}
		linuxName := cfg.ResolveKernelIfName(ifName)
		if !isLinuxNameHeld(linuxName) {
			return
		}
		link, err := ops.linkByName(linuxName)
		if err != nil {
			return
		}
		add(ip, link.Attrs().Index)
	}
	addByIP := func(ipStr string) {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return
		}
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			return
		}
		addr := a.Unmap()
		ifname, verdict := plan.classify(addr)
		switch verdict {
		case neighborWarmOwned, neighborWarmNotHeld:
			// Never probe cluster-owned addresses or prefixes belonging to a
			// standby/not-yet-held RETH (#18617).
			return
		case neighborWarmProbe:
			if !isLinuxNameHeld(ifname) {
				return
			}
			if link, err := ops.linkByName(ifname); err == nil {
				add(ip, link.Attrs().Index)
			}
			return
		case neighborWarmRouted:
			routes, err := ops.routeGet(ip)
			if err != nil || len(routes) == 0 {
				return
			}
			nhIP := ip
			if gw := routes[0].Gw; gw != nil && !gw.IsUnspecified() {
				nhIP = gw
			}
			if nha, ok := netip.AddrFromSlice(nhIP); ok {
				_, nhVerdict := plan.classify(nha.Unmap())
				if nhVerdict == neighborWarmOwned || nhVerdict == neighborWarmNotHeld {
					return
				}
			}
			link, err := ops.linkByIndex(routes[0].LinkIndex)
			if err != nil || link == nil {
				return
			}
			if !isLinuxNameHeld(link.Attrs().Name) {
				return
			}
			add(nhIP, routes[0].LinkIndex)
		}
	}
	addDefaultStatic := func(routes []*config.StaticRoute) {
		for _, sr := range routes {
			if sr == nil || sr.Discard || sr.Reject {
				continue
			}
			for _, nh := range sr.NextHops {
				if nh.Address == "" {
					continue
				}
				if nh.Interface != "" {
					addByName(nh.Address, nh.Interface, true)
				} else {
					addByIP(nh.Address)
				}
			}
		}
	}
	addDefaultStatic(cfg.RoutingOptions.StaticRoutes)
	addDefaultStatic(cfg.RoutingOptions.Inet6StaticRoutes)

	// VRF routing instances: resolve strictly within each instance's bound
	// interfaces. Never call main-table netlink.RouteGet for VRF routes.
	type riPrefix struct {
		prefix    netip.Prefix
		linuxName string
		held      bool
	}
	addRIStatic := func(ri *config.RoutingInstanceConfig, routes []*config.StaticRoute, prefixes []riPrefix) {
		for _, sr := range routes {
			if sr == nil || sr.Discard || sr.Reject {
				continue
			}
			for _, nh := range sr.NextHops {
				if nh.Address == "" {
					continue
				}
				if nh.Interface != "" {
					addByName(nh.Address, nh.Interface, false)
					continue
				}
				ip := net.ParseIP(nh.Address)
				if ip == nil {
					continue
				}
				a, ok := netip.AddrFromSlice(ip)
				if !ok {
					continue
				}
				addr := a.Unmap()
				if plan.owns(addr) {
					continue
				}
				bestIdx := -1
				for i, p := range prefixes {
					if !p.prefix.Contains(addr) {
						continue
					}
					if bestIdx < 0 || p.prefix.Bits() > prefixes[bestIdx].prefix.Bits() {
						bestIdx = i
					}
				}
				if bestIdx < 0 || !prefixes[bestIdx].held {
					continue
				}
				if link, err := ops.linkByName(prefixes[bestIdx].linuxName); err == nil {
					add(ip, link.Attrs().Index)
				}
			}
		}
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		var riPrefixes []riPrefix
		for _, ifRef := range ri.Interfaces {
			s := cfg.SplitInterfaceUnitRef(ifRef)
			ifc, ok := cfg.Interfaces.Interfaces[s.Base]
			if !ok || ifc == nil {
				continue
			}
			unitNum := 0
			if s.HasUnit {
				if parsed, err := strconv.Atoi(s.UnitTok); err == nil {
					unitNum = parsed
				}
			}
			unit := ifc.Units[unitNum]
			if unit == nil {
				continue
			}
			linuxName := cfg.ResolveKernelIfName(ifRef)
			held := isRefHeld(ifRef) && isLinuxNameHeld(linuxName)
			for _, addrStr := range unit.Addresses {
				if pfx, ok := netipPrefixFromCIDR(addrStr); ok && pfx.Bits() < pfx.Addr().BitLen() {
					riPrefixes = append(riPrefixes, riPrefix{
						prefix:    netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked(),
						linuxName: linuxName,
						held:      held,
					})
				}
			}
		}
		addRIStatic(ri, ri.StaticRoutes, riPrefixes)
		addRIStatic(ri, ri.Inet6StaticRoutes, riPrefixes)
	}

	if d.dhcp != nil {
		for _, lease := range d.dhcp.Leases() {
			if lease.Gateway.IsValid() {
				addByName(lease.Gateway.String(), lease.Interface, true)
			}
		}
	}
	if cfg.System.BackupRouter != "" {
		addByIP(cfg.System.BackupRouter)
	}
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
			if link, err := ops.linkByName(s.overlay); err == nil {
				add(s.peerIP, link.Attrs().Index)
			}
		}
	}
	return out
}

// refreshCriticalNeighbors probes configured route gateways and HA fabric peers
// on the 5s tick so their kernel neighbor entries stay inside Linux's 5s
// forced-GC grace window even when AF_XDP transit bypasses kernel TX (#19232).
func (d *Daemon) refreshCriticalNeighbors(cfg *config.Config) {
	d.refreshCriticalNeighborsWith(cfg, defaultCriticalGatewayResolveOps())
}

func (d *Daemon) refreshCriticalNeighborsWith(cfg *config.Config, ops criticalGatewayResolveOps) {
	if ops.linkByIndex == nil {
		ops.linkByIndex = netlink.LinkByIndex
	}
	if ops.probe == nil {
		ops.probe = defaultCriticalGatewayResolveOps().probe
	}
	targets := d.collectCriticalGatewayTargetsWith(cfg, ops)
	if len(targets) == 0 {
		return
	}
	if maxTargets := d.neighborProbeMaxTargetsCap(); maxTargets > 0 && len(targets) > maxTargets {
		targets = targets[:maxTargets]
	}
	sem := make(chan struct{}, criticalNeighborRefreshConcurrency)
	var wg sync.WaitGroup
	for _, t := range targets {
		link, err := ops.linkByIndex(t.linkIndex)
		if err != nil || link == nil {
			continue
		}
		ifName := link.Attrs().Name
		sem <- struct{}{}
		wg.Add(1)
		go func(ip net.IP, iface string) {
			defer wg.Done()
			defer func() { <-sem }()
			ops.probe(iface, ip)
		}(t.neighborIP, ifName)
	}
	wg.Wait()
}

// runPeriodicNeighborResolution manages periodic neighbor upkeep:
//   - Every 5 seconds: clean NUD_FAILED neighbor entries so the kernel
//     retries ARP/NDP on the next forwarded packet (fast recovery).
//   - Every 15 seconds: proactively resolve known forwarding targets
//     (gateways, DNAT pools, etc.) to keep ARP/NDP entries warm.
//   - In cluster mode: continuously refresh snapshot-learned neighbors and
//     session-derived neighbor cache entries so standby forwarding stays ready
//     without activation-time warmup.
//
// neighborPeriodicGuards groups the #1780 Path A per-phase supervision state
// for runPeriodicNeighborResolution. Each periodic phase runs in a guarded
// goroutine so a hung netlink/probe syscall in one phase can never freeze the
// for-select loop (the observed 17.5h stall). The in-flight bools skip a phase
// while a prior pass is still running (no overlap / netlink-socket leak — a
// stuck syscall can't be cancelled, so we leak at most one goroutine per phase,
// never a growing pile). The *LastSuccessNanos UnixNano feeds the
// neighbor_periodic_last_success_age_seconds{phase} gauge so a stalled phase is
// observable.
//
// This type was extracted from the flat Daemon fields as increment 2 of the
// #4407 Daemon god-struct decomposition — pure field grouping, no
// behavior/locking change. The fields keep their exact atomic types and are
// reached as d.neighborGuards.<field>; the runGuardedNeighborPhase helper still
// takes &-pointers to the addressable struct fields.
type neighborPeriodicGuards struct {
	// warmInFlight guards warmNeighborCache (the HA session-walk warmup) so a
	// pass that exceeds one tick interval does not overlap itself;
	// warmLastSuccessNanos records its last successful completion.
	warmInFlight atomic.Bool
	// resolveInFlight / forceProbeInFlight / cleanFailedInFlight are the
	// per-phase overlap guards for the resolve, force-probe, and clean phases.
	resolveInFlight     atomic.Bool
	forceProbeInFlight  atomic.Bool
	cleanFailedInFlight atomic.Bool
	// forceProbeCursor advances the start of each capped probe window so
	// equal-priority neighbors are all revisited within bounded ticks.
	forceProbeCursor atomic.Uint64
	// *LastSuccessNanos hold the wall-clock UnixNano of each phase's last
	// successful completion (0 = never), feeding the phase-age watchdog gauge.
	resolveLastSuccessNanos     atomic.Int64
	forceProbeLastSuccessNanos  atomic.Int64
	cleanFailedLastSuccessNanos atomic.Int64
	warmLastSuccessNanos        atomic.Int64
	// loopStarted gates the phase-age gauge: it is set once
	// runPeriodicNeighborResolution actually starts (the loop only runs when
	// the dataplane is enabled with active config). Without it, a daemon that
	// never starts the loop would report every phase as a forever-climbing
	// "wedged" age — a false positive (Codex #1781 r1).
	loopStarted atomic.Bool
	// #19232: bounded cooldown table suppressing repeated 5s failed-neighbor
	// reprobes for non-priority dead hosts.
	failedReprobeMu   sync.Mutex
	failedReprobeLast map[failedNeighborCleanupKey]time.Time
}

// allowFailedReprobe returns true iff `key` has not been reprobed as a
// non-priority NUD_FAILED entry within failedNeighborReprobeCooldown (#19232).
// Prunes expired entries when at capacity and fails closed if still full.
func (g *neighborPeriodicGuards) allowFailedReprobe(key failedNeighborCleanupKey, now time.Time) bool {
	g.failedReprobeMu.Lock()
	defer g.failedReprobeMu.Unlock()
	if g.failedReprobeLast == nil {
		g.failedReprobeLast = make(map[failedNeighborCleanupKey]time.Time)
	}
	if last, ok := g.failedReprobeLast[key]; ok && now.Sub(last) < failedNeighborReprobeCooldown {
		return false
	}
	if len(g.failedReprobeLast) >= maxFailedNeighborCooldownEntries {
		for k, ts := range g.failedReprobeLast {
			if now.Sub(ts) >= failedNeighborReprobeCooldown {
				delete(g.failedReprobeLast, k)
			}
		}
		if len(g.failedReprobeLast) >= maxFailedNeighborCooldownEntries {
			return false
		}
	}
	g.failedReprobeLast[key] = now
	return true
}

// NeighborPeriodicPhaseAges returns, per periodic-neighbor-maintenance phase,
// the seconds since that phase last completed successfully — the #1780 Path A
// stall diagnostic. A phase frozen by a hung netlink/probe syscall shows a
// growing age while the healthy phases stay near 0; a phase that has never
// completed reports its age since the loop started so a never-running phase
// still flags. Surfaced as the
// xpf_daemon_neighbor_periodic_last_success_age_seconds{phase} gauge.
//
// To avoid false positives (Codex #1781 r1), it reports nothing until the
// periodic loop has actually started (the loop only runs when the dataplane
// is enabled with active config), and it omits the "warm" phase on a
// standalone firewall, since warmNeighborCache only runs under HA
// (maintainClusterNeighborReadiness no-ops when d.cluster == nil and so never
// updates warmLastSuccessNanos).
func (d *Daemon) NeighborPeriodicPhaseAges() map[string]float64 {
	if !d.neighborGuards.loopStarted.Load() {
		return nil
	}
	now := time.Now()
	// Clamp to >= 0: ages are wall-clock subtractions, so a backward clock
	// step (NTP/RTC adjustment) could otherwise emit a negative age, which is
	// nonsensical for a watchdog gauge (Copilot #1781 r2; mirrors the
	// clock-step floor in shouldScheduleStandbyNeighborRefresh).
	age := func(lastNanos int64) float64 {
		var sec float64
		if lastNanos == 0 {
			sec = now.Sub(d.startTime).Seconds()
		} else {
			sec = now.Sub(time.Unix(0, lastNanos)).Seconds()
		}
		if sec < 0 {
			sec = 0
		}
		return sec
	}
	ages := map[string]float64{
		"resolve":      age(d.neighborGuards.resolveLastSuccessNanos.Load()),
		"force_probe":  age(d.neighborGuards.forceProbeLastSuccessNanos.Load()),
		"clean_failed": age(d.neighborGuards.cleanFailedLastSuccessNanos.Load()),
	}
	// The warm phase only exists under HA; reporting it standalone would be a
	// forever-climbing false "wedge".
	if d.cluster != nil {
		ages["warm"] = age(d.neighborGuards.warmLastSuccessNanos.Load())
	}
	return ages
}

// runGuardedNeighborPhase runs one periodic neighbor-maintenance phase in a
// guarded goroutine so a hung netlink/probe syscall in that phase can NEVER
// freeze the runPeriodicNeighborResolution for-select loop (#1780 Path A: a
// blocking synchronous handler was observed wedging the whole loop ~17.5h,
// aging out data-path next-hops and causing cold-connect hangs). If a prior
// pass is still in flight, the tick is skipped rather than launching an
// overlapping pass — a stuck netlink syscall cannot be cancelled, so a second
// goroutine would only leak another socket; skipping caps the leak at one
// goroutine per phase, and the stalled phase becomes observable via its
// growing last-success-age gauge while every OTHER phase keeps running. On
// normal completion the phase records its success timestamp; a transient hang
// self-heals because the next tick relaunches once the prior pass returns.
func (d *Daemon) runGuardedNeighborPhase(inFlight *atomic.Bool, lastSuccess *atomic.Int64, fn func()) {
	if !inFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() {
			lastSuccess.Store(time.Now().UnixNano())
			inFlight.Store(false)
		}()
		fn()
	}()
}

func (d *Daemon) runPeriodicNeighborResolution(ctx context.Context) {
	// Mark the loop live so NeighborPeriodicPhaseAges reports phase ages only
	// once supervision is actually running (avoids the never-started false
	// positive — Codex #1781 r1).
	d.neighborGuards.loopStarted.Store(true)

	// #1780 Path A: each phase runs via runGuardedNeighborPhase (a guarded
	// goroutine) so one hung netlink/probe phase cannot freeze this loop.
	// WHAT each phase does is unchanged — only HOW it is supervised.
	resolvePass := func() {
		if cfg := d.store.ActiveConfig(); cfg != nil {
			d.resolveNeighbors(cfg)
		}
	}
	// #1197: force-probe ALL monitored neighbors (including STALE/DELAY/PROBE)
	// so the kernel re-validates entries resolveNeighbors would skip. Replies
	// update kernel ARP → RTM_NEWNEIGH → listener regenerates snapshot.
	forceProbePass := func() {
		if cfg := d.store.ActiveConfig(); cfg != nil {
			d.forceProbeNeighbors(cfg)
		}
	}
	// cleanFailedNeighbors returns a count; discard it for the void phase fn.
	// #19232: also refresh configured gateways & fabric peers on the 5s tick so
	// they stay inside Linux's 5s forced-GC grace window across AF_XDP transit.
	cleanPass := func() {
		d.cleanFailedNeighbors()
		if cfg := d.store.ActiveConfig(); cfg != nil {
			d.refreshCriticalNeighbors(cfg)
		}
	}
	// maintainClusterNeighborReadiness self-gates on d.cluster, but the prior
	// (pre-#1780) loop only invoked it when ActiveConfig() != nil; preserve
	// that gate exactly so this change stays HOW-only, not WHAT (Claude SMR
	// #1781 r1). It is called inline rather than via runGuardedNeighborPhase
	// because its only synchronous work is a nil check + a CAS — the heavy
	// session-walk warmNeighborCache already runs in its own goroutine guarded
	// by neighborWarmupInFlight, so maintain cannot freeze this loop.
	maintainPass := func() {
		if cfg := d.store.ActiveConfig(); cfg != nil {
			d.maintainClusterNeighborReadiness()
		}
	}

	// resolveTick is the 15s pass: resolve + force-probe (both guarded) +
	// maintain. cleanTick is the 5s pass: clean (guarded).
	resolveTick := func() {
		d.runGuardedNeighborPhase(&d.neighborGuards.resolveInFlight, &d.neighborGuards.resolveLastSuccessNanos, resolvePass)
		d.runGuardedNeighborPhase(&d.neighborGuards.forceProbeInFlight, &d.neighborGuards.forceProbeLastSuccessNanos, forceProbePass)
		maintainPass()
	}
	cleanTick := func() {
		d.runGuardedNeighborPhase(&d.neighborGuards.cleanFailedInFlight, &d.neighborGuards.cleanFailedLastSuccessNanos, cleanPass)
	}

	// Immediate first run — don't wait for first tick. force-probe is
	// intentionally skipped here (it needs a snapshot that doesn't exist yet
	// at startup; it joins on the first 15s tick with a non-overlapping set),
	// so the immediate pass is resolve + maintain + clean, matching the
	// pre-#1780 startup sequence exactly.
	d.runGuardedNeighborPhase(&d.neighborGuards.resolveInFlight, &d.neighborGuards.resolveLastSuccessNanos, resolvePass)
	maintainPass()
	cleanTick()

	const (
		cleanInterval   = 5 * time.Second
		resolveInterval = 15 * time.Second
	)
	d.neighborPeriodicLoop(ctx, cleanInterval, resolveInterval, cleanTick, resolveTick)
}

// neighborPeriodicLoop is the supervised for-select core of
// runPeriodicNeighborResolution, split out so a unit test can drive it with
// fast intervals and synthetic phase closures and prove the no-freeze
// invariant end-to-end: a wedged resolveTick phase must not stop cleanTick
// from firing (Codex #1781 r1). The loop itself never blocks — each tick
// callback is expected to dispatch its work via runGuardedNeighborPhase (a
// guarded goroutine) or be O(1) — so the select keeps servicing both tickers
// regardless of any single phase hanging.
func (d *Daemon) neighborPeriodicLoop(ctx context.Context, cleanInterval, resolveInterval time.Duration, cleanTick, resolveTick func()) {
	cleanTicker := time.NewTicker(cleanInterval)
	resolveTicker := time.NewTicker(resolveInterval)
	defer cleanTicker.Stop()
	defer resolveTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-cleanTicker.C:
			cleanTick()
		case <-resolveTicker.C:
			resolveTick()
		}
	}
}

// maintainClusterNeighborReadiness runs every 15 seconds (via the resolve
// ticker in runPeriodicNeighborResolution) when HA is active. It refreshes
// kernel neighbor entries and spawns warmNeighborCache which iterates the
// full session table and sends one UDP probe per unique src/dst IP. The
// session walk can be large; an atomic guard prevents overlapping runs if
// a single pass exceeds one tick interval.
func (d *Daemon) maintainClusterNeighborReadiness() {
	if d.cluster == nil {
		return
	}
	// #1197: preinstall removed; the listener (daemon_neighbor_listener.go)
	// keeps the snapshot in sync with kernel via netlink events,
	// and the periodic forceProbeNeighbors tick keeps kernel entries
	// fresh via proactive ARP/NS.
	if !d.neighborGuards.warmInFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() {
			d.neighborGuards.warmLastSuccessNanos.Store(time.Now().UnixNano())
			d.neighborGuards.warmInFlight.Store(false)
		}()
		d.warmNeighborCache()
	}()
}
