package vrrp

import (
	"fmt"
	"log/slog"
	"sort"

	"github.com/psaab/xpf/pkg/config"
)

// vipClaimKey identifies one canonical VIP claim: resolved interface plus
// the VIP's own address family and canonical host identity (#14407).
type vipClaimKey struct {
	iface  string
	family string
	host   string
}

// vipClaimKeyFor returns the claim key for one VIP string, or false when the
// VIP does not parse (left to the existing parse-error paths).
func vipClaimKeyFor(iface, vip string) (vipClaimKey, bool) {
	host, family, ok := parseVIPIdentity(vip)
	if !ok {
		return vipClaimKey{}, false
	}
	return vipClaimKey{iface: iface, family: family, host: host}, true
}

// parseVIPIdentity canonicalizes a VIP to its host identity and family.
// CIDR and bare spellings of the same host collide; different prefixes on
// the same host also collide, because both elections would install the
// same host address. The parse is config.ParseVRRPVIP (#17150).
func parseVIPIdentity(vip string) (host, family string, ok bool) {
	p, ok := config.ParseVRRPVIP(vip)
	if !ok {
		return "", "", false
	}
	family = "inet6"
	if p.Addr().Is4() {
		family = "inet"
	}
	return p.Addr().String(), family, true
}

// secondVIPClaimant reports whether inst claims a VIP already claimed by a
// DIFFERENT instance key. It returns the conflicting VIP spelling and the
// first claimant's key.
func secondVIPClaimant(claims map[vipClaimKey]instanceKey, self instanceKey, inst *Instance) (string, instanceKey, bool) {
	for _, vip := range inst.VirtualAddresses {
		ck, ok := vipClaimKeyFor(inst.Interface, vip)
		if !ok {
			continue
		}
		if first, exists := claims[ck]; exists && first != self {
			return vip, first, true
		}
	}
	return "", instanceKey{}, false
}

// VIP transfer coordination across running instances (#19895) and typed
// pending-rebind helpers (#19899).
//
// When a commit moves a VIP X from running group A to running group B on the
// same interface, iterating desiredMap in random map order can update B first:
// B's AddrAdd sees EEXIST while A still holds X, records X as applied, and
// then A's removal deletes X from the kernel — leaving B advertising an absent
// VIP with no divergence flagged. Even when A is BACKUP, its best-effort
// removal sweep would delete X after MASTER B added it.
//
// Coordinating old vs desired claims per interface/address resolves source
// withdrawals first and gates target installation/adoption on live ownership
// so destination updates never race or outrun a failed source withdrawal.

func compareInstanceKeys(a, b instanceKey) bool {
	if a.iface != b.iface {
		return a.iface < b.iface
	}
	if a.groupID != b.groupID {
		return a.groupID < b.groupID
	}
	return a.family < b.family
}

func sortedDesiredKeys(desiredMap map[instanceKey]*Instance, first map[instanceKey]struct{}) []instanceKey {
	keys := make([]instanceKey, 0, len(desiredMap))
	for k := range desiredMap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		_, iFirst := first[keys[i]]
		_, jFirst := first[keys[j]]
		if iFirst != jFirst {
			return iFirst
		}
		return compareInstanceKeys(keys[i], keys[j])
	})
	return keys
}

func buildDesiredVIPClaims(desiredMap map[instanceKey]*Instance) map[vipClaimKey]instanceKey {
	claims := make(map[vipClaimKey]instanceKey)
	for key, inst := range desiredMap {
		for _, vip := range inst.VirtualAddresses {
			if ck, ok := vipClaimKeyFor(inst.Interface, vip); ok {
				claims[ck] = key
			}
		}
	}
	return claims
}

// liveVIPIndex tracks which live instances currently hold each canonical
// (interface, family, host) VIP claim so Phase 2 can verify no other live
// instance still owns a transferred VIP before installing or adopting it.
type liveVIPIndex struct {
	byClaim map[vipClaimKey]map[instanceKey]struct{}
	byKey   map[instanceKey][]vipClaimKey
}

func buildLiveVIPIndex(instances map[instanceKey]*vrrpInstance) *liveVIPIndex {
	idx := &liveVIPIndex{
		byClaim: make(map[vipClaimKey]map[instanceKey]struct{}),
		byKey:   make(map[instanceKey][]vipClaimKey, len(instances)),
	}
	for key, vi := range instances {
		idx.replace(key, key.iface, vi.vipsSnapshot())
	}
	return idx
}

func (idx *liveVIPIndex) replace(key instanceKey, iface string, vips []string) {
	for _, oldClaim := range idx.byKey[key] {
		if owners := idx.byClaim[oldClaim]; owners != nil {
			delete(owners, key)
			if len(owners) == 0 {
				delete(idx.byClaim, oldClaim)
			}
		}
	}
	delete(idx.byKey, key)
	if len(vips) == 0 {
		return
	}
	claims := make([]vipClaimKey, 0, len(vips))
	for _, vip := range vips {
		ck, ok := vipClaimKeyFor(iface, vip)
		if !ok {
			continue
		}
		owners := idx.byClaim[ck]
		if owners == nil {
			owners = make(map[instanceKey]struct{}, 1)
			idx.byClaim[ck] = owners
		}
		owners[key] = struct{}{}
		claims = append(claims, ck)
	}
	idx.byKey[key] = claims
}

// partitionDesired splits desired VIPs into those not held by any other live
// instance and reports the first blocked VIP and its current owner if any.
func (idx *liveVIPIndex) partitionDesired(self instanceKey, iface string, desired []string) (allowed []string, blockedVIP string, blocker instanceKey) {
	allowed = make([]string, 0, len(desired))
	for _, vip := range desired {
		ck, ok := vipClaimKeyFor(iface, vip)
		if !ok {
			allowed = append(allowed, vip)
			continue
		}
		if owner, held := idx.otherOwner(ck, self); held {
			if blockedVIP == "" {
				blockedVIP = vip
				blocker = owner
			}
			continue
		}
		allowed = append(allowed, vip)
	}
	return allowed, blockedVIP, blocker
}

func (idx *liveVIPIndex) otherOwner(ck vipClaimKey, self instanceKey) (instanceKey, bool) {
	owners := idx.byClaim[ck]
	if len(owners) == 0 {
		return instanceKey{}, false
	}
	var found instanceKey
	have := false
	for k := range owners {
		if k == self {
			continue
		}
		if !have || compareInstanceKeys(k, found) {
			found = k
			have = true
		}
	}
	return found, have
}

// withdrawTransferredVIPsLocked withdraws any VIP currently held by a retained
// live instance when a DIFFERENT key in desiredMap now claims that canonical
// (interface, family, host) VIP (#19895). Caller MUST hold m.mu.Lock.
func (m *Manager) withdrawTransferredVIPsLocked(
	desiredMap map[instanceKey]*Instance,
	buildFailReason map[instanceKey]string,
) (withdrawFailed map[instanceKey]string, rebindSources map[instanceKey]struct{}) {
	if len(m.instances) == 0 || len(desiredMap) == 0 {
		return nil, nil
	}
	desiredClaims := buildDesiredVIPClaims(desiredMap)
	if len(desiredClaims) == 0 {
		return nil, nil
	}
	liveKeys := make([]instanceKey, 0, len(m.instances))
	for k := range m.instances {
		liveKeys = append(liveKeys, k)
	}
	sort.Slice(liveKeys, func(i, j int) bool {
		return compareInstanceKeys(liveKeys[i], liveKeys[j])
	})

	for _, oldKey := range liveKeys {
		existing := m.instances[oldKey]
		inst, inDesired := desiredMap[oldKey]
		if !inDesired {
			continue
		}
		oldVIPs := existing.vipsSnapshot()
		if len(oldVIPs) == 0 {
			continue
		}
		wantIDs := make(map[string]struct{}, len(inst.VirtualAddresses))
		for _, vip := range inst.VirtualAddresses {
			wantIDs[config.VRRPVIPIdentity(vip)] = struct{}{}
		}
		keepVIPs := make([]string, 0, len(oldVIPs))
		hasTransfer := false
		for _, vip := range oldVIPs {
			if ck, ok := vipClaimKeyFor(oldKey.iface, vip); ok {
				if newOwner, claimed := desiredClaims[ck]; claimed && newOwner != oldKey {
					hasTransfer = true
					continue
				}
			}
			// Drop all VIPs being removed from oldKey in this commit (not only
			// transferred ones) so keepVIPs ⊆ inst.VirtualAddresses. Passing
			// checkAdvertCapacityForMTU(inst.VirtualAddresses, effectiveMTU)
			// below then guarantees keepVIPs also fits on a shrinking MTU
			// without triggering spurious MASTER demotion (#19895).
			if _, stillWanted := wantIDs[config.VRRPVIPIdentity(vip)]; stillWanted {
				keepVIPs = append(keepVIPs, vip)
			}
		}
		if !hasTransfer {
			continue
		}

		probe, probeErr := m.resolveIface(inst.Interface)
		probeMTU := 0
		if probeErr == nil {
			probeMTU = ifaceMTU(probe)
		}
		ifindexChanged := false
		if probeErr == nil {
			if probe.Index != existing.iface.Index {
				ifindexChanged = true
				m.setPendingRebindLocked(oldKey, "")
			} else {
				delete(m.pendingRebind, oldKey)
			}
		} else if m.hasPendingRebindLocked(oldKey) {
			ifindexChanged = true
		}
		if ifindexChanged {
			// Record rebind source ordering, but STILL withdraw transferred
			// VIPs below: removeVIPsResultLocked resolves by interface name
			// (not stale existing.iface.Index), and keeping m.pendingRebind
			// set ensures Phase 2 performs the full socket rebind without
			// livelocking a VIP swap cycle under ifindex drift (#19895/#19899).
			if rebindSources == nil {
				rebindSources = make(map[instanceKey]struct{})
			}
			rebindSources[oldKey] = struct{}{}
		}

		effectiveMTU := probeMTU
		if effectiveMTU <= 0 {
			effectiveMTU = existing.getIfaceMTU()
		}
		if err := checkAdvertCapacityForMTU(inst.VirtualAddresses, effectiveMTU); err != nil {
			// Source's desired set is MTU-blocked, so it retains its old set
			// and liveVIPIndex will defer target installation until resolved.
			continue
		}

		if err := existing.updateVIPsWithMTU(keepVIPs, probeMTU); err != nil {
			slog.Warn("vrrp: failed to withdraw transferred VIP from former owner; deferring destination installation",
				"key", existing.key(), "err", err)
			if withdrawFailed == nil {
				withdrawFailed = make(map[instanceKey]string)
			}
			withdrawFailed[oldKey] = err.Error()
			buildFailReason[oldKey] = err.Error()
		}
	}
	return withdrawFailed, rebindSources
}

func (m *Manager) hasPendingRebindLocked(key instanceKey) bool {
	if len(m.pendingRebind) == 0 {
		return false
	}
	_, ok := m.pendingRebind[key]
	return ok
}

func (m *Manager) setPendingRebindLocked(key instanceKey, reason string) {
	if m.pendingRebind == nil {
		m.pendingRebind = make(map[instanceKey]string)
	}
	if reason == "" {
		if prev, ok := m.pendingRebind[key]; ok {
			m.pendingRebind[key] = prev
			return
		}
	}
	m.pendingRebind[key] = reason
}

func formatVIPTransferPendingReason(vip string, blocker instanceKey) string {
	return fmt.Sprintf("VIP transfer pending: %s still held by %s",
		vip, StateKey(blocker.iface, blocker.groupID, blocker.family))
}

// refreshExistingInstanceMTU updates a running instance's cached MTU (when
// probeMTU > 0) or preserves an existing advertCapacityErr in buildFailReason
// during a transient resolveIface failure (#19453).
func (m *Manager) refreshExistingInstanceMTU(existing *vrrpInstance, key instanceKey, probeMTU int, buildFailReason map[instanceKey]string) {
	if probeMTU > 0 {
		if mtuErr := existing.updateInterfaceMTU(probeMTU); mtuErr != nil {
			if _, already := buildFailReason[key]; !already {
				buildFailReason[key] = fmt.Sprintf(
					"virtual addresses exceed interface MTU %d: %v", probeMTU, mtuErr)
			}
		}
		return
	}
	if capErr := existing.getAdvertCapacityErr(); capErr != nil {
		if _, already := buildFailReason[key]; !already {
			buildFailReason[key] = fmt.Sprintf(
				"virtual addresses exceed interface MTU: %v", capErr)
		}
	}
}

// vipsEqual compares ordered configured representations. Spelling/order-only
// changes must reach updateVIPs, whose delta compares parsed identities and
// adopts the desired representation without kernel actuation.
func vipsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
