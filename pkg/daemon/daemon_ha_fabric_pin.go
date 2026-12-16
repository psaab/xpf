package daemon

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/fabricsegment"
)

const (
	// fabricPeerConflictLogInterval rate-limits repeated daemon WARN logs for
	// the same competing MAC claiming a pinned fabric peer IP (#19489).
	fabricPeerConflictLogInterval = 30 * time.Second
	// fabricPeerConflictLogMinInterval caps the per-slot daemon WARN rate
	// across ALL competing MACs so alternating MACs (M1/M2) cannot flood logs
	// (#19489).
	fabricPeerConflictLogMinInterval = 5 * time.Second
	fabricPeerConflictLogMaxMACs     = 8

	// fabricIncarnationProbeBackoffMin/Max bound active reachability re-probe
	// retries after a peer incarnation change while the neighbor entry is still
	// NUD_STALE (avoiding both a permanent stale-window and a 2s RPC storm).
	fabricIncarnationProbeBackoffMin = 2 * time.Second
	fabricIncarnationProbeBackoffMax = 60 * time.Second

	// fabricMemberSwapGrace expires an unused live member-interfaces swap
	// window if the pinned peer stays freshly reachable on the old MAC.
	fabricMemberSwapGrace = 5 * time.Minute
)

// fabricPeerIncarnation snapshots the control-plane peer incarnation signals
// used to distinguish a legitimate peer restart or chassis replacement from an
// unauthorized L2 takeover of peerIP (#19489).
type fabricPeerIncarnation struct {
	bootEpoch        uint64
	bootEpochLatched bool
	bootInc          string // hex boot_id, "" when unknown (never "none")
}

// fabricNeighCandidate is one usable address-matched neighbour entry collected
// across [overlayIdx, parentIdx] during a fabric refresh pass (#19489).
type fabricNeighCandidate struct {
	mac       net.HardwareAddr
	reachable bool
}

func (s *fabricSlot) pinnedIncarnation() fabricPeerIncarnation {
	return fabricPeerIncarnation{
		bootEpoch:        s.pinnedBootEpoch,
		bootEpochLatched: s.pinnedBootEpochLatched,
		bootInc:          s.pinnedBootInc,
	}
}

func (s *fabricSlot) setPinnedIncarnationLocked(inc fabricPeerIncarnation) {
	s.pinnedBootEpoch = inc.bootEpoch
	s.pinnedBootEpochLatched = inc.bootEpochLatched
	s.pinnedBootInc = inc.bootInc
	s.awaitingBootIncFrom = ""
	s.awaitingBootEpochFloor = 0
	s.awaitingBootEpochPending = false
}

// latchPendingIncarnationLocked records initial or trailing-reboot incarnation
// signals while refusing to re-latch a pre-reboot sibling value whose
// replacement has not arrived yet (#19489).
func (s *fabricSlot) latchPendingIncarnationLocked(cur fabricPeerIncarnation) {
	if !s.pinnedBootEpochLatched && cur.bootEpochLatched {
		if !s.awaitingBootEpochPending || cur.bootEpoch > s.awaitingBootEpochFloor {
			s.pinnedBootEpoch = cur.bootEpoch
			s.pinnedBootEpochLatched = true
			s.awaitingBootEpochFloor = 0
			s.awaitingBootEpochPending = false
		}
	}
	if s.pinnedBootInc == "" && cur.bootInc != "" {
		if s.awaitingBootIncFrom == "" || cur.bootInc != s.awaitingBootIncFrom {
			s.pinnedBootInc = cur.bootInc
			s.awaitingBootIncFrom = ""
		}
	}
}

func (s *fabricSlot) clearIncarnationProbeStateLocked() {
	s.lastIncarnationProbeKey = ""
	s.lastIncarnationProbeAt = time.Time{}
	s.incarnationProbeBackoff = 0
}

func (s *fabricSlot) clearConflictLogStateLocked() {
	s.lastConflictLog = time.Time{}
	s.conflictLogByMAC = nil
}

func (s *fabricSlot) clearPinStateLocked() {
	s.pinGen++
	s.peerMAC = nil
	s.pinnedBootEpoch = 0
	s.pinnedBootEpochLatched = false
	s.pinnedBootInc = ""
	s.awaitingBootIncFrom = ""
	s.awaitingBootEpochFloor = 0
	s.awaitingBootEpochPending = false
	s.memberSwapOldMAC = nil
	s.memberSwapSince = time.Time{}
	s.clearIncarnationProbeStateLocked()
	s.clearConflictLogStateLocked()
	s.forceReachableProbePending = false
}

// fabricSlotPinGen reads the current pin generation for slot under fabricMu.
func (d *Daemon) fabricSlotPinGen(slot int) uint64 {
	d.fabricMu.RLock()
	defer d.fabricMu.RUnlock()
	return d.fabricSlots[slot].pinGen
}

// peerIncarnationChanged reports whether cur proves a different peer
// incarnation than pinned. Unknown -> known is initial learning of the pinned
// peer's incarnation rather than a restart, so both sides must be known and
// distinct.
func peerIncarnationChanged(pinned, cur fabricPeerIncarnation) (bool, string) {
	if pinned.bootEpochLatched && cur.bootEpochLatched && cur.bootEpoch > pinned.bootEpoch {
		return true, fmt.Sprintf("peer boot epoch advanced (%d -> %d)", pinned.bootEpoch, cur.bootEpoch)
	}
	if pinned.bootInc != "" && cur.bootInc != "" && cur.bootInc != pinned.bootInc {
		return true, fmt.Sprintf("peer boot incarnation changed (%s -> %s)", pinned.bootInc, cur.bootInc)
	}
	return false, ""
}

// validFabricPeerCandidateMAC rejects non-6-byte, all-zero, multicast/group,
// and local-parent MACs before pinning or rotating fabric peer identity (#19489).
func validFabricPeerCandidateMAC(mac, localMAC net.HardwareAddr) bool {
	if len(mac) != 6 || mac[0]&1 != 0 {
		return false
	}
	allZero := true
	for _, b := range mac {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return false
	}
	if len(localMAC) == 6 && bytes.Equal(mac, localMAC) {
		return false
	}
	return true
}

// currentFabricPeerIncarnation reads the cluster's current peer incarnation
// signals outside fabricMu and clusterCommsMu.
func (d *Daemon) currentFabricPeerIncarnation() fabricPeerIncarnation {
	if d.fabricPeerIncarnationFn != nil {
		return d.fabricPeerIncarnationFn()
	}
	var inc fabricPeerIncarnation
	if d.cluster != nil {
		inc.bootEpoch, inc.bootEpochLatched = d.cluster.PeerBootEpoch()
	}
	if ss := d.getSessionSync(); ss != nil {
		if raw := ss.PeerBootIncarnation().String(); raw != "" && raw != "none" {
			inc.bootInc = raw
		}
	}
	return inc
}

// observeFabricPeerIncarnation latches initial boot epoch / boot incarnation
// onto any pinned fabric slot that pinned before the control plane learned the
// peer's identity, and queues a rate-limited active reachability probe +
// refresh when a proven peer incarnation change is visible (#19489).
func (d *Daemon) observeFabricPeerIncarnation() {
	cur := d.currentFabricPeerIncarnation()
	if !cur.bootEpochLatched && cur.bootInc == "" {
		return
	}
	now := time.Now()
	incKey := fmt.Sprintf("%d:%t:%s", cur.bootEpoch, cur.bootEpochLatched, cur.bootInc)
	var wake [2]bool
	d.fabricMu.Lock()
	for i := range d.fabricSlots {
		s := &d.fabricSlots[i]
		if len(s.peerMAC) != 6 {
			continue
		}
		if changed, _ := peerIncarnationChanged(s.pinnedIncarnation(), cur); changed {
			if s.lastIncarnationProbeKey != incKey {
				s.lastIncarnationProbeKey = incKey
				s.lastIncarnationProbeAt = now
				s.incarnationProbeBackoff = fabricIncarnationProbeBackoffMin
				s.probePending = true
				s.forceReachableProbePending = true
				wake[i] = true
			} else if now.Sub(s.lastIncarnationProbeAt) >= s.incarnationProbeBackoff {
				s.lastIncarnationProbeAt = now
				next := s.incarnationProbeBackoff * 2
				if next <= 0 {
					next = fabricIncarnationProbeBackoffMin
				}
				if next > fabricIncarnationProbeBackoffMax {
					next = fabricIncarnationProbeBackoffMax
				}
				s.incarnationProbeBackoff = next
				s.probePending = true
				s.forceReachableProbePending = true
				wake[i] = true
			}
			continue
		}
		s.clearIncarnationProbeStateLocked()
		s.latchPendingIncarnationLocked(cur)
	}
	d.fabricMu.Unlock()
	if wake[0] || wake[1] {
		d.triggerFabricRefreshSlots(wake)
	}
}

// triggerFabricRefreshSlots wakes only the selected fabric slot refresh
// channels (non-blocking), avoiding unnecessary sibling churn (#19489).
func (d *Daemon) triggerFabricRefreshSlots(slots [2]bool) {
	chans := d.snapshotFabricRefreshChans()
	for i, ch := range chans {
		if !slots[i] {
			continue
		}
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// otherSlotPinnedMACLocked returns another slot's active 6-byte pinned MAC for
// ip, or nil when no sibling slot holds a pin for ip (#19489).
func (d *Daemon) otherSlotPinnedMACLocked(ip net.IP, excludeSlot int) net.HardwareAddr {
	if ip == nil {
		return nil
	}
	for i := range d.fabricSlots {
		if i != excludeSlot &&
			d.fabricSlots[i].peerIP != nil &&
			d.fabricSlots[i].peerIP.Equal(ip) &&
			len(d.fabricSlots[i].peerMAC) == 6 {
			out := make(net.HardwareAddr, 6)
			copy(out, d.fabricSlots[i].peerMAC)
			return out
		}
	}
	return nil
}

// syncClearedPeerConstraintLocked drops the userspace constraint for peerIP
// unless another slot actively pins that IP (in which case the sibling's pin
// is preserved) (#19489).
func (d *Daemon) syncClearedPeerConstraintLocked(peerIP net.IP, excludeSlot int) {
	if peerIP == nil {
		return
	}
	if siblingMAC := d.otherSlotPinnedMACLocked(peerIP, excludeSlot); len(siblingMAC) == 6 {
		dpuserspace.RegisterFabricPeerMACConstraint(peerIP.String(), siblingMAC)
		return
	}
	dpuserspace.RegisterFabricPeerMACConstraint(peerIP.String(), nil)
}

// seedFabricMemberSigs snapshots initial fabric member-interfaces signatures
// from d.store synchronously before spawning populateFabricFwdSlot goroutines
// so background populate loops never race on d.store and day-2 member swaps
// are detected from boot config (#19489).
func (d *Daemon) seedFabricMemberSigs(generation uint64, cc *config.ClusterConfig) {
	if cc == nil || d.store == nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	sigs := [2]string{
		fabricPeerMemberSignature(cfg, cc, 0),
		fabricPeerMemberSignature(cfg, cc, 1),
	}
	if sigs[0] == "" && sigs[1] == "" {
		return
	}
	d.clusterCommsMu.Lock()
	defer d.clusterCommsMu.Unlock()
	if d.clusterCommsGen != generation {
		return
	}
	d.fabricMu.Lock()
	for slot := range sigs {
		if sigs[slot] != "" && d.fabricSlots[slot].memberSig == "" {
			d.fabricSlots[slot].memberSig = sigs[slot]
		}
	}
	d.fabricMu.Unlock()
}

// fabricPeerMemberSignature returns a canonical sorted signature of the
// REMOTE PEER's fabric member-interfaces for slot (0 = primary fabric,
// 1 = secondary fabric) (#19489, #20129).
//
// Keying the live member-swap rotation window on the remote peer's member
// identity (rather than the local selected fab's full member list) fixes the
// shipped single-fabric split-stanza topology where node 0 selects fab0
// (ge-0/...) and node 1 selects fab1 (ge-7/...): a peer NIC swap changes the
// observer's peer-member signature and authorizes rotation without opening a
// spurious rotation window on the swapping node for its unchanged peer.
func fabricPeerMemberSignature(cfg *config.Config, cc *config.ClusterConfig, slot int) string {
	if cfg == nil {
		return ""
	}
	if cc == nil {
		cc = cfg.Chassis.Cluster
	}
	if cc == nil {
		return ""
	}
	var localFab string
	switch slot {
	case 0:
		localFab = cc.FabricInterface
	case 1:
		localFab = cc.Fabric1Interface
	default:
		return ""
	}
	if localFab == "" {
		return ""
	}

	collectPeerMembers := func(fabName string) []string {
		ifCfg := cfg.Interfaces.Interfaces[fabName]
		if ifCfg == nil {
			return nil
		}
		var out []string
		seen := make(map[string]struct{}, len(ifCfg.FabricMembers))
		for _, m := range ifCfg.FabricMembers {
			if m == "" {
				continue
			}
			if ifSlot := config.InterfaceSlot(m); ifSlot >= 0 {
				if config.SlotToNodeID(ifSlot) == cc.NodeID {
					continue
				}
			} else if ifCfg.LocalFabricMember != "" && m == ifCfg.LocalFabricMember {
				continue
			}
			if _, dup := seen[m]; !dup {
				seen[m] = struct{}{}
				out = append(out, m)
			}
		}
		return out
	}

	members := collectPeerMembers(localFab)
	// Shipped single-fabric split-stanza topology (#20129): when slot 0 is the
	// sole active fabric (Fabric1Interface == "") and localFab lists only local
	// members, the remote peer's members live under the sibling fab stanza
	// (fab0 <-> fab1).
	if len(members) == 0 && slot == 0 && cc.Fabric1Interface == "" {
		var siblingFab string
		switch localFab {
		case "fab0":
			siblingFab = "fab1"
		case "fab1":
			siblingFab = "fab0"
		}
		if siblingFab != "" {
			members = collectPeerMembers(siblingFab)
		}
	}
	if len(members) == 0 {
		return ""
	}
	sort.Strings(members)
	return strings.Join(members, ",")
}

// reconcileFabricMemberPins opens a live peer-MAC rotation window when an
// explicit config apply changes a fabric peer's member-interfaces set (for
// example a live peer fabric NIC swap without rebooting the peer chassis)
// (#19489, #20129).
//
// Crucially, on an RG0 primary committing BEFORE config-sync reaches the peer,
// the old peer MAC stays pinned for hitless forwarding while memberSwapOldMAC
// authorizes automatic rotation once the peer switches to a different
// reachable MAC — preventing immediate re-pinning of the old MAC from locking
// out the incoming swap.
func (d *Daemon) reconcileFabricMemberPins(cfg *config.Config) {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return
	}
	cc := cfg.Chassis.Cluster
	sigs := [2]string{
		fabricPeerMemberSignature(cfg, cc, 0),
		fabricPeerMemberSignature(cfg, cc, 1),
	}
	type swapped struct {
		label  string
		peerIP string
		oldMAC string
		oldSig string
		newSig string
	}
	var changed []swapped
	var wake [2]bool
	now := time.Now()
	d.fabricMu.Lock()
	for slot := range d.fabricSlots {
		sig := sigs[slot]
		if sig == "" {
			continue
		}
		s := &d.fabricSlots[slot]
		if s.memberSig == "" {
			s.memberSig = sig
			continue
		}
		if s.memberSig == sig {
			continue
		}
		oldSig := s.memberSig
		s.memberSig = sig
		s.pinGen++
		if len(s.peerMAC) != 6 {
			continue
		}
		oldMAC := make(net.HardwareAddr, 6)
		copy(oldMAC, s.peerMAC)
		s.memberSwapOldMAC = oldMAC
		s.memberSwapSince = now
		s.probePending = true
		s.forceReachableProbePending = true
		wake[slot] = true
		peer := ""
		if s.peerIP != nil {
			peer = s.peerIP.String()
		}
		changed = append(changed, swapped{
			label:  s.name,
			peerIP: peer,
			oldMAC: oldMAC.String(),
			oldSig: oldSig,
			newSig: sig,
		})
	}
	d.fabricMu.Unlock()
	for _, c := range changed {
		slog.Info("cluster: "+c.label+" member-interfaces changed; arming live fabric peer MAC rotation window (#19489)",
			"peer", c.peerIP, "current_peer_mac", c.oldMAC, "old_members", c.oldSig, "new_members", c.newSig)
	}
	if wake[0] || wake[1] {
		d.triggerFabricRefreshSlots(wake)
	}
}

// shouldLogFabricConflictLocked enforces both a per-slot minimum log interval
// (5s across all competing MACs so alternating M1/M2 cannot flood logs) and a
// per-MAC throttle (30s for the same competing MAC), bounded to
// fabricPeerConflictLogMaxMACs entries (#19489).
func (s *fabricSlot) shouldLogFabricConflictLocked(mac net.HardwareAddr, now time.Time) bool {
	if !s.lastConflictLog.IsZero() && now.Sub(s.lastConflictLog) < fabricPeerConflictLogMinInterval {
		return false
	}
	key := mac.String()
	if s.conflictLogByMAC != nil {
		if prev, ok := s.conflictLogByMAC[key]; ok && now.Sub(prev) < fabricPeerConflictLogInterval {
			return false
		}
	} else {
		s.conflictLogByMAC = make(map[string]time.Time, fabricPeerConflictLogMaxMACs)
	}
	if _, exists := s.conflictLogByMAC[key]; !exists && len(s.conflictLogByMAC) >= fabricPeerConflictLogMaxMACs {
		var oldestKey string
		var oldestTime time.Time
		for k, ts := range s.conflictLogByMAC {
			if oldestKey == "" || ts.Before(oldestTime) {
				oldestKey = k
				oldestTime = ts
			}
		}
		if oldestKey != "" {
			delete(s.conflictLogByMAC, oldestKey)
		}
	}
	s.conflictLogByMAC[key] = now
	s.lastConflictLog = now
	return true
}

// applyRotationIncarnationLocked updates the slot's pinned incarnation after
// rotating to a new MAC. When one signal (bootEpoch vs bootInc) authorized the
// rotation while the sibling signal of the same OS reboot has not yet arrived,
// clear the stale sibling signal so it latches via unknown -> known instead of
// opening a second rotation window (#19489).
func (s *fabricSlot) applyRotationIncarnationLocked(cur fabricPeerIncarnation, rotatedByIncarnation bool) {
	if !rotatedByIncarnation {
		s.latchPendingIncarnationLocked(cur)
		return
	}
	epochAdvanced := s.pinnedBootEpochLatched && cur.bootEpochLatched && cur.bootEpoch > s.pinnedBootEpoch
	bootIncSwitched := s.pinnedBootInc != "" && cur.bootInc != "" && cur.bootInc != s.pinnedBootInc
	switch {
	case epochAdvanced && !bootIncSwitched:
		s.pinnedBootEpoch = cur.bootEpoch
		s.pinnedBootEpochLatched = true
		s.awaitingBootEpochFloor = 0
		s.awaitingBootEpochPending = false
		// Ignore the still-stale pre-reboot bootInc until BulkStart delivers
		// a new bootInc so intermediate ticks cannot re-latch the old value
		// and open a second rotation window (#19489).
		if s.pinnedBootInc != "" {
			s.awaitingBootIncFrom = s.pinnedBootInc
			s.pinnedBootInc = ""
		}
	case bootIncSwitched && !epochAdvanced:
		s.pinnedBootInc = cur.bootInc
		s.awaitingBootIncFrom = ""
		// Symmetrically ignore the still-stale pre-reboot bootEpoch until
		// heartbeats deliver an epoch above the pre-reboot floor (#19489).
		if s.pinnedBootEpochLatched {
			s.awaitingBootEpochFloor = s.pinnedBootEpoch
			s.awaitingBootEpochPending = true
			s.pinnedBootEpoch = 0
			s.pinnedBootEpochLatched = false
		}
	default:
		if cur.bootEpochLatched {
			s.pinnedBootEpoch = cur.bootEpoch
			s.pinnedBootEpochLatched = true
			s.awaitingBootEpochFloor = 0
			s.awaitingBootEpochPending = false
		}
		if cur.bootInc != "" {
			s.pinnedBootInc = cur.bootInc
			s.awaitingBootIncFrom = ""
		}
	}
}

// rememberFabricPeerMAC records a peer MAC learned from an ADDRESS-MATCHED
// neighbour entry — i.e. the MAC that actually answered for the configured
// fabric peer address (#6554, #19489). This pins the peer identity enforced by
// both address-matched resolution and the NDP link-local fallback. It is
// deliberately NOT called from the fallback: a fallback result must never
// promote itself into the identity it is checked against.
func (d *Daemon) rememberFabricPeerMAC(ctx context.Context, generation uint64, slot int, peerIP net.IP, mac net.HardwareAddr) bool {
	return d.reconcileFabricPeerMACObservations(
		ctx, generation, slot, "", nil, peerIP, d.fabricSlotPinGen(slot),
		[]fabricNeighCandidate{{mac: mac, reachable: true}},
	)
}

// reconcileFabricPeerMACObservations processes all usable address-matched
// neighbor candidates collected across [overlayIdx, parentIdx] for peerIP
// (#19489):
//   - Rejects invalid, zero, multicast, and localMAC candidates.
//   - Aborts if slot.pinGen changed since candidates were read (stale scan).
//   - Unpinned: pins the first valid candidate (overlay priority).
//   - Pinned: prefers the pinned MAC; closes a post-restart incarnation window
//     once pinned MAC is confirmed FabricNeighReachable; rotates to a competing
//     MAC ONLY when authorized (incarnation change or active live member swap),
//     the competing MAC is FabricNeighReachable, and the pinned MAC is NOT
//     concurrently FabricNeighReachable; reports every rejected competing MAC
//     (on overlay or parent) via rate-limited daemon WARN and
//     fabricsegment.Default().ObservePeerMACConflict.
func (d *Daemon) reconcileFabricPeerMACObservations(
	ctx context.Context,
	generation uint64,
	slot int,
	fabIface string,
	localMAC net.HardwareAddr,
	peerIP net.IP,
	pinGenBefore uint64,
	candidates []fabricNeighCandidate,
) bool {
	if peerIP == nil || len(candidates) == 0 {
		return false
	}
	var valid []fabricNeighCandidate
	for _, c := range candidates {
		if !validFabricPeerCandidateMAC(c.mac, localMAC) {
			continue
		}
		cp := make(net.HardwareAddr, 6)
		copy(cp, c.mac)
		valid = append(valid, fabricNeighCandidate{mac: cp, reachable: c.reachable})
	}
	if len(valid) == 0 {
		return false
	}

	// Sample peer incarnation outside clusterCommsMu and fabricMu so lock
	// ordering never nests cluster/session-sync locks inside daemon fabric locks.
	curInc := d.currentFabricPeerIncarnation()
	if !d.lockCurrentFabricGeneration(ctx, generation) {
		return false
	}

	type conflictReport struct {
		label       string
		parentIface string
		pinnedMAC   net.HardwareAddr
		observedMAC net.HardwareAddr
		shouldLog   bool
	}
	type rotationReport struct {
		label       string
		parentIface string
		oldMAC      net.HardwareAddr
		newMAC      net.HardwareAddr
		reason      string
	}
	var conflicts []conflictReport
	var rotation *rotationReport
	var probeSlot [2]bool
	accepted := false

	d.fabricMu.Lock()
	s := &d.fabricSlots[slot]
	if s.peerIP == nil || !s.peerIP.Equal(peerIP) || s.pinGen != pinGenBefore {
		d.fabricMu.Unlock()
		d.clusterCommsMu.Unlock()
		return false
	}
	parentIface := fabIface
	if parentIface == "" {
		parentIface = s.iface
	}
	label := s.name
	now := time.Now()

	// Branch 1: unpinned — pin the first valid candidate (overlay priority).
	if len(s.peerMAC) != 6 {
		chosen := valid[0].mac
		s.peerMAC = chosen
		s.setPinnedIncarnationLocked(curInc)
		s.memberSwapOldMAC = nil
		s.memberSwapSince = time.Time{}
		s.clearIncarnationProbeStateLocked()
		s.clearConflictLogStateLocked()
		dpuserspace.RegisterFabricPeerMACConstraint(s.peerIP.String(), chosen)
		accepted = true
		d.fabricMu.Unlock()
		d.clusterCommsMu.Unlock()
		return accepted
	}

	// Branch 2: pinned — partition observations into pinned vs distinct competing MACs.
	pinnedSeen := false
	pinnedReachable := false
	var competing []fabricNeighCandidate
	competingIdx := make(map[string]int, len(valid))
	for _, c := range valid {
		if bytes.Equal(c.mac, s.peerMAC) {
			pinnedSeen = true
			if c.reachable {
				pinnedReachable = true
			}
			continue
		}
		key := c.mac.String()
		if idx, exists := competingIdx[key]; exists {
			if c.reachable {
				competing[idx].reachable = true
			}
			continue
		}
		competingIdx[key] = len(competing)
		competing = append(competing, c)
	}

	incChanged, incReason := peerIncarnationChanged(s.pinnedIncarnation(), curInc)
	memberSwapActive := len(s.memberSwapOldMAC) == 6 && bytes.Equal(s.peerMAC, s.memberSwapOldMAC)
	if memberSwapActive && pinnedReachable && !s.memberSwapSince.IsZero() && now.Sub(s.memberSwapSince) >= fabricMemberSwapGrace {
		s.memberSwapOldMAC = nil
		s.memberSwapSince = time.Time{}
		memberSwapActive = false
	}

	// Learn unknown -> known initial or trailing-reboot incarnation whenever
	// the pinned MAC is seen (without re-latching a stale pre-reboot sibling).
	if pinnedSeen {
		s.latchPendingIncarnationLocked(curInc)
	}

	// If pinned MAC is freshly reachable: confirm pin, close any pending
	// incarnation rotation window, never rotate to a competing MAC, and still
	// report any competing MAC observed on overlay or parent.
	if pinnedReachable {
		if incChanged {
			s.applyRotationIncarnationLocked(curInc, true)
			s.clearIncarnationProbeStateLocked()
		}
		if len(competing) == 0 {
			s.clearConflictLogStateLocked()
		}
		dpuserspace.RegisterFabricPeerMACConstraint(s.peerIP.String(), s.peerMAC)
		accepted = true
		for _, c := range competing {
			pinnedCopy := append(net.HardwareAddr(nil), s.peerMAC...)
			conflicts = append(conflicts, conflictReport{
				label:       label,
				parentIface: parentIface,
				pinnedMAC:   pinnedCopy,
				observedMAC: c.mac,
				shouldLog:   s.shouldLogFabricConflictLocked(c.mac, now),
			})
		}
		d.fabricMu.Unlock()
		d.clusterCommsMu.Unlock()
	} else {
		// Pinned MAC is either absent or only NUD_STALE/DELAY/PROBE.
		// Check whether an authorized rotation to a REACHABLE competing MAC applies.
		var rotTarget *fabricNeighCandidate
		rotReason := ""
		rotatedByIncarnation := false
		if incChanged || memberSwapActive {
			for i := range competing {
				if competing[i].reachable {
					rotTarget = &competing[i]
					if incChanged {
						rotReason = incReason
						rotatedByIncarnation = true
					} else {
						rotReason = "fabric member-interfaces changed"
					}
					break
				}
			}
		}

		if rotTarget != nil {
			oldMAC := append(net.HardwareAddr(nil), s.peerMAC...)
			s.peerMAC = rotTarget.mac
			s.applyRotationIncarnationLocked(curInc, rotatedByIncarnation)
			s.memberSwapOldMAC = nil
			s.memberSwapSince = time.Time{}
			s.clearIncarnationProbeStateLocked()
			s.clearConflictLogStateLocked()
			dpuserspace.RegisterFabricPeerMACConstraint(s.peerIP.String(), rotTarget.mac)
			accepted = true
			rotation = &rotationReport{
				label:       label,
				parentIface: parentIface,
				oldMAC:      oldMAC,
				newMAC:      rotTarget.mac,
				reason:      rotReason,
			}
			// Report any OTHER competing MAC alongside the chosen replacement.
			for _, c := range competing {
				if bytes.Equal(c.mac, rotTarget.mac) {
					continue
				}
				pinnedCopy := append(net.HardwareAddr(nil), s.peerMAC...)
				conflicts = append(conflicts, conflictReport{
					label:       label,
					parentIface: parentIface,
					pinnedMAC:   pinnedCopy,
					observedMAC: c.mac,
					shouldLog:   s.shouldLogFabricConflictLocked(c.mac, now),
				})
			}
		} else {
			if pinnedSeen {
				if len(competing) == 0 {
					s.clearConflictLogStateLocked()
				}
				dpuserspace.RegisterFabricPeerMACConstraint(s.peerIP.String(), s.peerMAC)
				accepted = true
			}
			if (incChanged || memberSwapActive) && len(competing) > 0 {
				// Authorized rotation window is open and competing MAC(s)
				// arrived as NUD_STALE (e.g. via ARP/GARP on a live
				// member-interfaces swap or peer reboot). Actively probe
				// reachability instead of raising a false takeover alarm so
				// Linux drives NUD_STALE -> NUD_PROBE -> NUD_REACHABLE and
				// rotation completes automatically (#19489).
				if now.Sub(s.lastProbe) >= 2*time.Second {
					s.lastProbe = now
					s.probePending = true
					s.forceReachableProbePending = true
					probeSlot[slot] = true
				}
			} else {
				for _, c := range competing {
					pinnedCopy := append(net.HardwareAddr(nil), s.peerMAC...)
					conflicts = append(conflicts, conflictReport{
						label:       label,
						parentIface: parentIface,
						pinnedMAC:   pinnedCopy,
						observedMAC: c.mac,
						shouldLog:   s.shouldLogFabricConflictLocked(c.mac, now),
					})
				}
			}
		}
		d.fabricMu.Unlock()
		d.clusterCommsMu.Unlock()
	}

	if probeSlot[0] || probeSlot[1] {
		d.triggerFabricRefreshSlots(probeSlot)
	}

	if rotation != nil {
		slog.Info("cluster: rotating pinned "+rotation.label+" peer MAC (#19489)",
			"interface", rotation.parentIface,
			"peer", peerIP.String(),
			"old_peer_mac", rotation.oldMAC.String(),
			"new_peer_mac", rotation.newMAC.String(),
			"reason", rotation.reason)
	}
	for _, c := range conflicts {
		if c.shouldLog {
			slog.Warn("cluster: refusing competing MAC claiming pinned "+c.label+" peer address (#19489)",
				"interface", c.parentIface,
				"peer", peerIP.String(),
				"pinned_mac", c.pinnedMAC.String(),
				"observed_mac", c.observedMAC.String())
		}
		fabricsegment.Default().ObservePeerMACConflict(c.parentIface, peerIP.String(), c.pinnedMAC, c.observedMAC)
	}
	return accepted
}
