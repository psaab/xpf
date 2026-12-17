package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/fnv"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #18621: Peer RETH neighbor sync over SessionSync.
//
// Primary nodes collect publishable unicast neighbors on locally-primary RETH
// logical units and push them to the standby peer over syncMsgRethNeighbors
// (type 54). The standby resolves (RethName, Unit, VlanID) against its own
// ActiveConfig() to its local Linux ifindex and installs them into the
// userspace helper as bounded PEER_SYNCED hints via sync_standby_neighbors.
//
// Cadence: 30s periodic reconcile (3x faster than the Rust 90s peer-synced
// TTL) plus a debounced event-driven nudge (1s debounce / 2s minimum push
// interval, content-equal deduplicated) and immediate nudges on peer connect,
// peer capability learn, bulk-ack, and RG ownership transitions.
const (
	rethNeighborSyncInterval    = 30 * time.Second
	rethNeighborSyncDebounce    = 1 * time.Second
	rethNeighborSyncMinInterval = 2 * time.Second

	maxSyncedRethNameLen = 64
	maxSyncedOwnerRGIDs  = 256
)

type rethNeighborSyncState struct {
	nudgeCh     chan struct{}
	immediateCh chan struct{}
	recvCh      chan struct{}

	mu         sync.Mutex
	lastSentFP uint64
	hasSent    bool
	lastSentAt time.Time

	// Per-RG latest-wins coalescing map for received peer RETH neighbor
	// snapshots so SessionSync.receiveLoop returns immediately without running
	// netlink or helper control-socket I/O on the read loop (#18621) and
	// disjoint complete updates (including explicit empty withdrawals) for one
	// RG cannot be overwritten by a later snapshot covering another RG (#20756).
	// recvEpoch bumps on clearStandbyNeighborsCache so an in-flight apply cannot
	// resurrect stale entries across a peer disconnect or capability downgrade.
	recvMu      sync.Mutex
	pendingByRG map[int][]cluster.SyncedRethNeighbor
	recvEpoch   uint64

	// Test seams (nil in production).
	syncStandbyNeighborsFn  func(rgIDs []int, neighbors []dpuserspace.NeighborSnapshot) error
	clearStandbyNeighborsFn func()
	rgPrimaryFn             func(rg int) bool
}

func (d *Daemon) rethNeighborRGPrimary(rg int) bool {
	if d == nil {
		return false
	}
	if d.rethNeighSync.rgPrimaryFn != nil {
		return d.rethNeighSync.rgPrimaryFn(rg)
	}
	return d.cluster != nil && d.cluster.IsLocalPrimary(rg)
}

func (d *Daemon) rethNeighborLinkByName(name string) (netlink.Link, error) {
	if d != nil && d.linkByNameFn != nil {
		return d.linkByNameFn(name)
	}
	return netlink.LinkByName(name)
}

func (d *Daemon) rethNeighborList(ifindex, family int) ([]netlink.Neigh, error) {
	if d != nil && d.neighListFn != nil {
		return d.neighListFn(ifindex, family)
	}
	return netlink.NeighList(ifindex, family)
}

// directedBroadcastV4 returns the directed broadcast IPv4 address for a
// prefix with prefix length < 31, or (invalid, false) for /31, /32, or IPv6.
func directedBroadcastV4(pfx netip.Prefix) (netip.Addr, bool) {
	addr := pfx.Addr().Unmap()
	if !addr.Is4() {
		return netip.Addr{}, false
	}
	bits := pfx.Bits()
	if bits < 0 || bits >= 31 {
		return netip.Addr{}, false
	}
	b := addr.As4()
	u := binary.BigEndian.Uint32(b[:])
	hostMask := uint32(0xffffffff) >> uint(bits)
	bcast := u | hostMask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], bcast)
	return netip.AddrFrom4(out), true
}

func unitDirectedBroadcastsV4(unit *config.InterfaceUnit) map[netip.Addr]struct{} {
	if unit == nil || len(unit.Addresses) == 0 {
		return nil
	}
	var out map[netip.Addr]struct{}
	for _, cidr := range unit.Addresses {
		pfx, ok := netipPrefixFromCIDR(cidr)
		if !ok {
			continue
		}
		if bcast, ok := directedBroadcastV4(pfx); ok {
			if out == nil {
				out = make(map[netip.Addr]struct{})
			}
			out[bcast] = struct{}{}
		}
	}
	return out
}

func isSyncableUnicastMAC(mac net.HardwareAddr) bool {
	if len(mac) != 6 {
		return false
	}
	if mac[0]&1 != 0 {
		return false
	}
	return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}

func isSyncableUnicastIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return false
	}
	if addr.Is4() {
		b := addr.As4()
		if b == [4]byte{255, 255, 255, 255} {
			return false
		}
	}
	return true
}

// buildOwnedRethNeighborSnapshot collects all publishable unicast kernel
// neighbors on locally-primary RETH units (IsLocalPrimary(rg)), excluding
// cluster-owned VIPs, interface addresses, SNAT pools, proxy-ARP addresses,
// directed/limited broadcasts, and multicast addresses. Output is sorted
// deterministically and capped at cluster.MaxSyncedRethNeighbors (4096).
func (d *Daemon) buildOwnedRethNeighborSnapshot(cfg *config.Config) cluster.RethNeighborSnapshot {
	if cfg == nil {
		return cluster.RethNeighborSnapshot{}
	}
	rgOwners := cfg.RethRGOwners()
	if len(rgOwners) == 0 {
		return cluster.RethNeighborSnapshot{}
	}

	// Deterministic RETH ordering and locally-primary RG discovery.
	rethNames := make([]string, 0, len(rgOwners))
	ownerRGSet := make(map[int]struct{})
	incompleteRG := make(map[int]bool)
	for rethName, rg := range rgOwners {
		if rg <= 0 || rg > 0xffff || !d.rethNeighborRGPrimary(rg) {
			continue
		}
		if len(rethName) == 0 || len(rethName) > maxSyncedRethNameLen {
			incompleteRG[rg] = true
			continue
		}
		rethNames = append(rethNames, rethName)
		ownerRGSet[rg] = struct{}{}
	}
	if len(ownerRGSet) == 0 {
		return cluster.RethNeighborSnapshot{}
	}
	sort.Strings(rethNames)
	candidateRGIDs := make([]int, 0, len(ownerRGSet))
	for rg := range ownerRGSet {
		candidateRGIDs = append(candidateRGIDs, rg)
	}
	sort.Ints(candidateRGIDs)
	var allowedOwnerRG map[int]struct{}
	anyIncomplete := false
	if len(candidateRGIDs) > maxSyncedOwnerRGIDs {
		candidateRGIDs = candidateRGIDs[:maxSyncedOwnerRGIDs]
		anyIncomplete = true
		allowedOwnerRG = make(map[int]struct{}, len(candidateRGIDs))
		for _, rg := range candidateRGIDs {
			allowedOwnerRG[rg] = struct{}{}
		}
	}

	plan := d.neighborWarmPlan(cfg)

	type dedupKey struct {
		rethName string
		unit     uint16
		vlanID   uint16
		family   uint8
		addr     netip.Addr
	}
	seen := make(map[dedupKey]struct{})
	entriesByRG := make(map[int][]cluster.SyncedRethNeighbor, len(candidateRGIDs))

	for _, rethName := range rethNames {
		rg := rgOwners[rethName]
		if rg <= 0 || rg > 0xffff {
			continue
		}
		if allowedOwnerRG != nil {
			if _, ok := allowedOwnerRG[rg]; !ok {
				continue
			}
		}
		if incompleteRG[rg] {
			continue
		}
		ifc := cfg.Interfaces.Interfaces[rethName]
		if ifc == nil {
			incompleteRG[rg] = true
			continue
		}
		ifcName := ifc.Name
		if ifcName == "" {
			ifcName = rethName
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for uNum, unit := range ifc.Units {
			if unit == nil {
				continue
			}
			if uNum < 0 || uNum > 0xffff {
				incompleteRG[rg] = true
				continue
			}
			unitNums = append(unitNums, uNum)
		}
		sort.Ints(unitNums)

		for _, uNum := range unitNums {
			if incompleteRG[rg] {
				break
			}
			unit := ifc.Units[uNum]
			if unit.VlanID < 0 || unit.VlanID > 4094 {
				incompleteRG[rg] = true
				break
			}
			ifname := unitLinuxName(cfg, ifcName, uNum, unit)
			link, err := d.rethNeighborLinkByName(ifname)
			if err != nil || link == nil || link.Attrs() == nil || link.Attrs().Index <= 0 {
				// #20345: failed link lookup means this RG's collection is
				// incomplete; omit it from authoritative OwnerRGIDs so the
				// standby keeps its existing warm hints.
				incompleteRG[rg] = true
				break
			}
			ifindex := link.Attrs().Index
			bcasts := unitDirectedBroadcastsV4(unit)

			for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
				if incompleteRG[rg] {
					break
				}
				neighs, err := d.rethNeighborList(ifindex, fam)
				if err != nil {
					// #20345: failed family dump means this RG is partial;
					// never claim full coverage for it.
					incompleteRG[rg] = true
					break
				}
				wireFam := uint8(4)
				if fam == netlink.FAMILY_V6 {
					wireFam = 6
				}
				for _, n := range neighs {
					if n.Flags&netlink.NTF_PROXY != 0 {
						continue
					}
					if n.State&usableNUD == 0 ||
						n.State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE|netlink.NUD_NOARP) != 0 {
						continue
					}
					if !isSyncableUnicastMAC(n.HardwareAddr) {
						continue
					}
					addr, ok := netip.AddrFromSlice(n.IP)
					if !ok {
						continue
					}
					addr = addr.Unmap()
					if (wireFam == 4 && !addr.Is4()) || (wireFam == 6 && !addr.Is6()) {
						continue
					}
					if !isSyncableUnicastIP(addr) {
						continue
					}
					if _, isBcast := bcasts[addr]; isBcast {
						continue
					}
					if plan.owns(addr) {
						continue
					}
					dk := dedupKey{
						rethName: rethName,
						unit:     uint16(uNum),
						vlanID:   uint16(unit.VlanID),
						family:   wireFam,
						addr:     addr,
					}
					if _, dup := seen[dk]; dup {
						continue
					}
					seen[dk] = struct{}{}

					// #20345: bound per-RG collection memory and mark the RG
					// incomplete rather than truncating it silently under an
					// authoritative OwnerRGIDs claim.
					if len(entriesByRG[rg]) >= cluster.MaxSyncedRethNeighbors {
						incompleteRG[rg] = true
						break
					}

					var ipCopy net.IP
					if wireFam == 4 {
						a4 := addr.As4()
						ipCopy = net.IP(append([]byte(nil), a4[:]...))
					} else {
						a16 := addr.As16()
						ipCopy = net.IP(append([]byte(nil), a16[:]...))
					}
					macCopy := make(net.HardwareAddr, 6)
					copy(macCopy, n.HardwareAddr[:6])
					entriesByRG[rg] = append(entriesByRG[rg], cluster.SyncedRethNeighbor{
						RethName: rethName,
						Unit:     uint16(uNum),
						VlanID:   uint16(unit.VlanID),
						RGID:     uint16(rg),
						Family:   wireFam,
						IP:       ipCopy,
						MAC:      macCopy,
					})
				}
			}
		}
	}

	// #20345: pack ONLY completely collected whole RGs into the bounded
	// snapshot. Any RG with a collection error or whose entries exceed the
	// remaining MaxSyncedRethNeighbors budget is omitted from OwnerRGIDs and
	// Entries so the standby preserves its prior warm PEER_SYNCED hints
	// instead of pruning omitted entries. Complete empty RGs fit with 0
	// entries and still prune stale hints.
	completeOwnerRGIDs := make([]int, 0, len(candidateRGIDs))
	entries := make([]cluster.SyncedRethNeighbor, 0)
	var omittedRGs []int
	for _, rg := range candidateRGIDs {
		if incompleteRG[rg] {
			anyIncomplete = true
			omittedRGs = append(omittedRGs, rg)
			continue
		}
		rgEntries := entriesByRG[rg]
		if len(entries)+len(rgEntries) > cluster.MaxSyncedRethNeighbors {
			anyIncomplete = true
			omittedRGs = append(omittedRGs, rg)
			continue
		}
		sort.Slice(rgEntries, func(i, j int) bool {
			if rgEntries[i].RethName != rgEntries[j].RethName {
				return rgEntries[i].RethName < rgEntries[j].RethName
			}
			if rgEntries[i].Unit != rgEntries[j].Unit {
				return rgEntries[i].Unit < rgEntries[j].Unit
			}
			if rgEntries[i].VlanID != rgEntries[j].VlanID {
				return rgEntries[i].VlanID < rgEntries[j].VlanID
			}
			if rgEntries[i].Family != rgEntries[j].Family {
				return rgEntries[i].Family < rgEntries[j].Family
			}
			return bytes.Compare(rgEntries[i].IP, rgEntries[j].IP) < 0
		})
		completeOwnerRGIDs = append(completeOwnerRGIDs, rg)
		entries = append(entries, rgEntries...)
	}
	var flags uint8
	if anyIncomplete {
		flags |= cluster.RethNeighborFlagIncomplete
		slog.Debug("cluster: omitted incomplete or cap-exceeding RGs from RETH neighbor sync snapshot (#20345)",
			"omitted_rgs", omittedRGs, "complete_rgs", completeOwnerRGIDs, "entries", len(entries))
	}

	return cluster.RethNeighborSnapshot{
		Flags:      flags,
		OwnerRGIDs: completeOwnerRGIDs,
		Entries:    entries,
	}
}

// wireRethNeighborSyncCallbacks installs the SessionSync receive handler for
// syncMsgRethNeighbors (#18621). Must be called before ss.Start.
//
// The callback only updates a latest-wins coalescing slot and signals
// runRethNeighborApplyLoop so SessionSync.receiveLoop never runs netlink or
// helper control-socket I/O on the read loop.
func (d *Daemon) wireRethNeighborSyncCallbacks(ss *cluster.SessionSync) {
	if ss == nil {
		return
	}
	ss.OnRethNeighborsReceived = func(snap cluster.RethNeighborSnapshot) {
		d.enqueueReceivedRethNeighbors(snap)
	}
}

func (d *Daemon) enqueueReceivedRethNeighbors(snap cluster.RethNeighborSnapshot) {
	if d == nil || len(snap.OwnerRGIDs) == 0 {
		return
	}
	byRG := make(map[int][]cluster.SyncedRethNeighbor, len(snap.OwnerRGIDs))
	for _, rg := range snap.OwnerRGIDs {
		if rg <= 0 {
			continue
		}
		if _, exists := byRG[rg]; !exists {
			byRG[rg] = nil
		}
	}
	if len(byRG) == 0 {
		return
	}
	for _, e := range snap.Entries {
		rg := int(e.RGID)
		if _, authorized := byRG[rg]; !authorized {
			continue
		}
		byRG[rg] = append(byRG[rg], e)
	}

	d.rethNeighSync.recvMu.Lock()
	if d.rethNeighSync.pendingByRG == nil {
		d.rethNeighSync.pendingByRG = make(map[int][]cluster.SyncedRethNeighbor, len(byRG))
	}
	for rg, entries := range byRG {
		if _, exists := d.rethNeighSync.pendingByRG[rg]; !exists && len(d.rethNeighSync.pendingByRG) >= maxSyncedOwnerRGIDs {
			continue
		}
		d.rethNeighSync.pendingByRG[rg] = entries
	}
	ch := d.rethNeighSync.recvCh
	d.rethNeighSync.recvMu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (d *Daemon) clearStandbyNeighborsManager() {
	if d == nil {
		return
	}
	if fn := d.rethNeighSync.clearStandbyNeighborsFn; fn != nil {
		fn()
		return
	}
	if mgr := d.persistentNatLeaseManager(); mgr != nil {
		mgr.ClearStandbyNeighbors()
	}
}

// clearStandbyNeighborsCache clears any pending/cached peer standby RETH
// neighbor state on peer disconnect or capability downgrade (#18621).
func (d *Daemon) clearStandbyNeighborsCache() {
	if d == nil {
		return
	}
	d.rethNeighSync.recvMu.Lock()
	d.rethNeighSync.pendingByRG = nil
	d.rethNeighSync.recvEpoch++
	d.rethNeighSync.recvMu.Unlock()

	d.rethNeighSync.mu.Lock()
	d.rethNeighSync.hasSent = false
	d.rethNeighSync.lastSentFP = 0
	d.rethNeighSync.mu.Unlock()

	d.clearStandbyNeighborsManager()
}

// runRethNeighborApplyLoop drains per-RG coalesced received peer RETH neighbor
// snapshots asynchronously for the lifetime of a cluster-comms epoch (#18621, #20756).
func (d *Daemon) runRethNeighborApplyLoop(ctx context.Context) {
	if d == nil || d.rethNeighSync.recvCh == nil {
		return
	}
	recvCh := d.rethNeighSync.recvCh
	for {
		select {
		case <-ctx.Done():
			return
		case <-recvCh:
			d.drainPendingReceivedRethNeighbors()
		}
	}
}

func (d *Daemon) drainPendingReceivedRethNeighbors() {
	for {
		d.rethNeighSync.recvMu.Lock()
		if len(d.rethNeighSync.pendingByRG) == 0 {
			d.rethNeighSync.recvMu.Unlock()
			return
		}
		pending := d.rethNeighSync.pendingByRG
		d.rethNeighSync.pendingByRG = nil
		epoch := d.rethNeighSync.recvEpoch
		d.rethNeighSync.recvMu.Unlock()

		rgs := make([]int, 0, len(pending))
		totalEntries := 0
		for rg, entries := range pending {
			rgs = append(rgs, rg)
			totalEntries += len(entries)
		}
		sort.Ints(rgs)
		allEntries := make([]cluster.SyncedRethNeighbor, 0, totalEntries)
		for _, rg := range rgs {
			allEntries = append(allEntries, pending[rg]...)
		}
		snap := cluster.RethNeighborSnapshot{
			OwnerRGIDs: rgs,
			Entries:    allEntries,
		}
		d.applyReceivedRethNeighborsAtEpoch(snap, epoch)
	}
}

// applyReceivedRethNeighbors validates a peer RETH neighbor snapshot against
// the local ActiveConfig(), resolves each (RethName, Unit, VlanID) to its
// local Linux ifindex, drops active-RG, invalid, VIP/self, broadcast, and
// mismatched-VLAN rows, and forwards the resulting standby set to the
// userspace helper manager.
func (d *Daemon) applyReceivedRethNeighbors(snap cluster.RethNeighborSnapshot) {
	if d == nil {
		return
	}
	d.rethNeighSync.recvMu.Lock()
	epoch := d.rethNeighSync.recvEpoch
	d.rethNeighSync.recvMu.Unlock()
	d.applyReceivedRethNeighborsAtEpoch(snap, epoch)
}

func (d *Daemon) applyReceivedRethNeighborsAtEpoch(snap cluster.RethNeighborSnapshot, epoch uint64) {
	if d == nil || d.store == nil {
		return
	}
	if d.rethNeighSync.rgPrimaryFn == nil && d.cluster == nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	syncFn := d.rethNeighSync.syncStandbyNeighborsFn
	if syncFn == nil {
		mgr := d.persistentNatLeaseManager()
		if mgr == nil {
			return
		}
		syncFn = mgr.SyncStandbyNeighbors
	}

	// Only accept RGs (> 0) for which this node is NOT locally primary.
	standbyRGSet := make(map[int]struct{}, len(snap.OwnerRGIDs))
	for _, rg := range snap.OwnerRGIDs {
		if rg <= 0 || d.rethNeighborRGPrimary(rg) {
			continue
		}
		standbyRGSet[rg] = struct{}{}
	}

	rgOwners := cfg.RethRGOwners()
	plan := d.neighborWarmPlan(cfg)

	type unitCacheKey struct {
		rethName string
		unit     uint16
		vlanID   uint16
		rgID     uint16
	}
	type resolvedUnit struct {
		ok        bool
		lookupErr bool
		ifname    string
		ifindex   int
		bcasts    map[netip.Addr]struct{}
	}
	unitCache := make(map[unitCacheKey]resolvedUnit)
	resolveUnit := func(k unitCacheKey) resolvedUnit {
		if cached, ok := unitCache[k]; ok {
			return cached
		}
		res := resolvedUnit{}
		if ownerRG, ok := rgOwners[k.rethName]; ok && ownerRG == int(k.rgID) {
			if ifc := cfg.Interfaces.Interfaces[k.rethName]; ifc != nil {
				if unit := ifc.Units[int(k.unit)]; unit != nil && unit.VlanID == int(k.vlanID) {
					ifcName := ifc.Name
					if ifcName == "" {
						ifcName = k.rethName
					}
					ifname := unitLinuxName(cfg, ifcName, int(k.unit), unit)
					if link, err := d.rethNeighborLinkByName(ifname); err == nil && link != nil && link.Attrs() != nil && link.Attrs().Index > 0 {
						res = resolvedUnit{
							ok:      true,
							ifname:  ifname,
							ifindex: link.Attrs().Index,
							bcasts:  unitDirectedBroadcastsV4(unit),
						}
					} else {
						// #20752: transient local link lookup failure for a
						// matching configured standby unit must NOT convert a
						// complete RG snapshot into a partial replacement that
						// prunes existing PEER_SYNCED hints on that unit.
						res = resolvedUnit{lookupErr: true}
					}
				}
			}
		}
		unitCache[k] = res
		return res
	}

	type resolvedWithRG struct {
		rgID int
		snap dpuserspace.NeighborSnapshot
	}
	failedLookupRGs := make(map[int]struct{})
	resolvedWithRGList := make([]resolvedWithRG, 0, len(snap.Entries))
	for _, e := range snap.Entries {
		if e.RGID == 0 || d.rethNeighborRGPrimary(int(e.RGID)) {
			continue
		}
		// #20345: only accept entries for RGs explicitly declared complete in
		// snap.OwnerRGIDs; never expand standbyRGSet from an unowned/partial
		// entry and trigger Pass-1 pruning on an incomplete RG.
		if _, authorized := standbyRGSet[int(e.RGID)]; !authorized {
			continue
		}
		if !isSyncableUnicastMAC(e.MAC) {
			continue
		}
		addr, ok := netip.AddrFromSlice(e.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		var familyStr string
		switch e.Family {
		case 4:
			if !addr.Is4() {
				continue
			}
			familyStr = "inet"
		case 6:
			if !addr.Is6() {
				continue
			}
			familyStr = "inet6"
		default:
			continue
		}
		if !isSyncableUnicastIP(addr) || plan.owns(addr) {
			continue
		}
		ru := resolveUnit(unitCacheKey{
			rethName: e.RethName,
			unit:     e.Unit,
			vlanID:   e.VlanID,
			rgID:     e.RGID,
		})
		if ru.lookupErr {
			failedLookupRGs[int(e.RGID)] = struct{}{}
			continue
		}
		if !ru.ok {
			continue
		}
		if _, isBcast := ru.bcasts[addr]; isBcast {
			continue
		}
		resolvedWithRGList = append(resolvedWithRGList, resolvedWithRG{
			rgID: int(e.RGID),
			snap: dpuserspace.NeighborSnapshot{
				Interface: ru.ifname,
				Ifindex:   ru.ifindex,
				Family:    familyStr,
				IP:        addr.String(),
				MAC:       e.MAC.String(),
				State:     "reachable",
				LinkLocal: addr.IsLinkLocalUnicast(),
			},
		})
	}

	if len(failedLookupRGs) > 0 {
		for rg := range failedLookupRGs {
			delete(standbyRGSet, rg)
		}
		slog.Debug("cluster: excluded standby RGs with transient local link lookup failure from neighbor replacement (#20752)",
			"excluded_rgs", len(failedLookupRGs))
	}
	resolved := make([]dpuserspace.NeighborSnapshot, 0, len(resolvedWithRGList))
	for _, item := range resolvedWithRGList {
		if _, failed := failedLookupRGs[item.rgID]; failed {
			continue
		}
		resolved = append(resolved, item.snap)
	}

	if len(standbyRGSet) == 0 {
		return
	}
	standbyRGs := make([]int, 0, len(standbyRGSet))
	for rg := range standbyRGSet {
		standbyRGs = append(standbyRGs, rg)
	}
	sort.Ints(standbyRGs)

	d.rethNeighSync.recvMu.Lock()
	staleEpoch := d.rethNeighSync.recvEpoch != epoch
	d.rethNeighSync.recvMu.Unlock()
	if staleEpoch {
		return
	}

	if err := syncFn(standbyRGs, resolved); err != nil {
		slog.Debug("cluster: standby RETH neighbor sync to helper failed",
			"rgs", standbyRGs, "count", len(resolved), "err", err)
	}

	// If a peer disconnect or capability downgrade raced with the off-lock
	// syncFn call above, re-clear Manager's standby neighbor cache so this
	// superseded apply cannot resurrect stale MACs. Because
	// runRethNeighborApplyLoop is single-threaded, no newer epoch apply can
	// have started yet.
	d.rethNeighSync.recvMu.Lock()
	staleAfter := d.rethNeighSync.recvEpoch != epoch
	d.rethNeighSync.recvMu.Unlock()
	if staleAfter {
		d.clearStandbyNeighborsManager()
	}
}

// nudgeRethNeighborSync schedules a debounced RETH neighbor sync push (1s
// debounce, 2s minimum push interval, content-equal deduplicated).
func (d *Daemon) nudgeRethNeighborSync() {
	if d == nil || d.rethNeighSync.nudgeCh == nil {
		return
	}
	select {
	case d.rethNeighSync.nudgeCh <- struct{}{}:
	default:
	}
}

// nudgeRethNeighborSyncImmediate schedules an immediate forced RETH neighbor
// sync push (peer connect, peer capability learn, bulk-ack, RG transition).
func (d *Daemon) nudgeRethNeighborSyncImmediate() {
	if d == nil || d.rethNeighSync.immediateCh == nil {
		return
	}
	select {
	case d.rethNeighSync.immediateCh <- struct{}{}:
	default:
	}
}

func fingerprintRethNeighborSnapshot(snap cluster.RethNeighborSnapshot) uint64 {
	h := fnv.New64a()
	var buf [8]byte
	_, _ = h.Write([]byte{snap.Flags})
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(snap.OwnerRGIDs)))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(snap.Entries)))
	_, _ = h.Write(buf[:])
	for _, rg := range snap.OwnerRGIDs {
		binary.LittleEndian.PutUint32(buf[:4], uint32(rg))
		_, _ = h.Write(buf[:4])
	}
	for _, e := range snap.Entries {
		_, _ = h.Write([]byte(e.RethName))
		_, _ = h.Write([]byte{0, e.Family})
		binary.LittleEndian.PutUint16(buf[0:2], e.Unit)
		binary.LittleEndian.PutUint16(buf[2:4], e.VlanID)
		binary.LittleEndian.PutUint16(buf[4:6], e.RGID)
		_, _ = h.Write(buf[:6])
		_, _ = h.Write(e.IP)
		_, _ = h.Write(e.MAC)
	}
	return h.Sum64()
}

func (d *Daemon) pushOwnedRethNeighborsOnce(force bool) bool {
	if d == nil || d.store == nil {
		return false
	}
	ss := d.getSessionSync()
	if ss == nil || !ss.IsConnected() || !ss.RethNeighborSyncCapable() {
		return false
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return false
	}
	snap := d.buildOwnedRethNeighborSnapshot(cfg)
	if len(snap.OwnerRGIDs) == 0 {
		d.rethNeighSync.mu.Lock()
		d.rethNeighSync.hasSent = false
		d.rethNeighSync.lastSentFP = 0
		d.rethNeighSync.mu.Unlock()
		return false
	}
	fp := fingerprintRethNeighborSnapshot(snap)
	d.rethNeighSync.mu.Lock()
	if !force && d.rethNeighSync.hasSent && d.rethNeighSync.lastSentFP == fp {
		d.rethNeighSync.mu.Unlock()
		return false
	}
	d.rethNeighSync.mu.Unlock()

	if !ss.QueueRethNeighbors(snap) {
		return false
	}
	d.rethNeighSync.mu.Lock()
	d.rethNeighSync.hasSent = true
	d.rethNeighSync.lastSentFP = fp
	d.rethNeighSync.lastSentAt = time.Now()
	d.rethNeighSync.mu.Unlock()
	return true
}

// runRethNeighborSyncLoop runs for the lifetime of a cluster-comms epoch,
// periodically (30s) reconciling locally-primary RETH neighbors to the standby
// peer and reacting to debounced neighbor-change nudges (1s debounce / 2s min
// interval) and immediate lifecycle nudges (peer connect, bulk-ack, RG change).
func (d *Daemon) runRethNeighborSyncLoop(ctx context.Context) {
	ticker := time.NewTicker(rethNeighborSyncInterval)
	defer ticker.Stop()

	var debounceTimer *time.Timer
	var debounceC <-chan time.Time
	stopDebounce := func() {
		if debounceTimer != nil {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceC = nil
		}
	}
	defer stopDebounce()

	armDebounce := func() {
		delay := rethNeighborSyncDebounce
		d.rethNeighSync.mu.Lock()
		if !d.rethNeighSync.lastSentAt.IsZero() {
			if since := time.Since(d.rethNeighSync.lastSentAt); since < rethNeighborSyncMinInterval {
				if rem := rethNeighborSyncMinInterval - since; rem > delay {
					delay = rem
				}
			}
		}
		d.rethNeighSync.mu.Unlock()
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(delay)
			debounceC = debounceTimer.C
		} else {
			stopDebounce()
			debounceTimer.Reset(delay)
			debounceC = debounceTimer.C
		}
	}

	nudgeCh := d.rethNeighSync.nudgeCh
	immediateCh := d.rethNeighSync.immediateCh

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stopDebounce()
			d.pushOwnedRethNeighborsOnce(true)
		case <-immediateCh:
			stopDebounce()
			d.pushOwnedRethNeighborsOnce(true)
		case <-nudgeCh:
			armDebounce()
		case <-debounceC:
			debounceC = nil
			d.pushOwnedRethNeighborsOnce(false)
		}
	}
}
