package pcp

import (
	"container/heap"
	"net/netip"
	"slices"
	"time"
)

// SyncEpoch aligns this server's epoch base with an HA peer's reported epoch
// so failover preserves monotonic epoch continuity (RFC 6887 §8.5).
func (s *Server) SyncEpoch(peerEpoch uint32, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if peerEpoch > s.epochLocked(now) {
		s.epoch = now.Add(-time.Duration(peerEpoch) * time.Second)
	}
}

// ExportSyncLeases exports all active leases with remaining lifetimes for HA sync.
func (s *Server) ExportSyncLeases(now time.Time) []SyncLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	epoch := s.epochLocked(now)
	out := make([]SyncLease, 0, len(s.leases))
	for _, l := range s.leases {
		rem := l.remaining(now)
		if rem == 0 {
			continue
		}
		out = append(out, l.syncRecord(now, epoch))
	}
	return out
}

// ImportSyncLease installs or refreshes an HA-replicated lease on the standby
// node, pinning the exact external tuple in the local dataplane without
// holding `s.mu` across backend RPCs.
func (s *Server) ImportSyncLease(now time.Time, rec SyncLease) bool {
	if rec.RemainingSec == 0 || !rec.Internal.IsValid() || !rec.External.IsValid() {
		return false
	}
	inAddr := rec.Internal.Addr().Unmap()
	extAddr := rec.External.Addr().Unmap()
	var remoteKey netip.AddrPort
	if rec.Opcode == OpPeer {
		remoteKey = rec.Remote
	}
	key := leaseKey{vrf: rec.VRF, proto: rec.Proto, inAddr: inAddr, inPort: rec.Internal.Port(), remote: remoteKey}
	filtersCopy := slices.Clone(rec.Filters)

	s.mu.Lock()
	if rec.Epoch > s.epochLocked(now) {
		s.epoch = now.Add(-time.Duration(rec.Epoch) * time.Second)
	}
	if s.inFlight[key] {
		s.mu.Unlock()
		return false
	}
	s.inFlight[key] = true
	existing := s.leases[key]
	var existingGrant PinGrant
	var existingPool string
	var existingRule string
	var staleGrant PinGrant
	var staleEv LeaseEvent
	var replacedStale bool
	hasExisting := existing != nil
	if hasExisting {
		if existing.grant.ExtAddr.Unmap() != extAddr || existing.grant.ExtPort != rec.External.Port() {
			// Primary reassigned this internal tuple to a new external mapping;
			// unpin the obsolete local pin before installing the new one (#20010).
			staleGrant, staleEv = s.unlinkLocked(existing, LeaseDeleted)
			delete(s.leases, key)
			hasExisting = false
			replacedStale = true
		} else {
			existingGrant = existing.grant
			existingPool = existing.pool
			existingRule = existing.rule
		}
	}
	startGen := s.resetGen
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.inFlight, key)
		s.mu.Unlock()
	}()

	if replacedStale && s.backend != nil {
		s.backend.Unpin(staleGrant)
		s.backend.Log(staleEv)
	}

	if hasExisting {
		renewRule := rec.Rule
		if renewRule == "" {
			renewRule = existingRule
		}
		refreshedGrant := existingGrant
		if s.backend != nil {
			var st PinStatus
			refreshedGrant, st = s.backend.Renew(PinRenewReq{
				Grant:       existingGrant,
				Proto:       rec.Proto,
				InAddr:      inAddr,
				InPort:      rec.Internal.Port(),
				VRF:         rec.VRF,
				Rule:        renewRule,
				Pool:        existingPool,
				LifetimeSec: rec.RemainingSec,
				Nonce:       rec.Nonce,
				Opcode:      rec.Opcode,
				Filters:     filtersCopy,
				Remote:      rec.Remote,
			})
			if st != PinOK {
				return false
			}
		}
		s.mu.Lock()
		if cur := s.leases[key]; cur != nil && s.resetGen == startGen {
			cur.grant = refreshedGrant
			cur.nonce = rec.Nonce
			cur.opcode = rec.Opcode
			cur.rule = renewRule
			cur.remote = rec.Remote
			cur.filters = filtersCopy
			cur.lifetimeSec = rec.RemainingSec
			newExp := now.Add(time.Duration(rec.RemainingSec) * time.Second)
			if !newExp.Equal(cur.expires) {
				cur.expires = newExp
				s.expiry.fix(cur)
			}
			info := cur.info()
			s.mu.Unlock()
			s.stats.synced.Add(1)
			if s.backend != nil {
				s.backend.Log(LeaseEvent{Kind: LeaseSynced, Lease: info})
			}
			return true
		}
		s.mu.Unlock()
		if s.backend != nil {
			s.backend.Unpin(refreshedGrant)
		}
		return false
	}

	var grant PinGrant
	if s.backend != nil {
		g, st := s.backend.Pin(PinReq{
			Proto:         rec.Proto,
			InAddr:        inAddr,
			InPort:        rec.Internal.Port(),
			VRF:           rec.VRF,
			Rule:          rec.Rule,
			Pool:          rec.Pool,
			ExtAddr:       extAddr,
			SuggestedIP:   extAddr,
			PreferPort:    rec.External.Port(),
			PreferFailure: true,
			LifetimeSec:   rec.RemainingSec,
			Nonce:         rec.Nonce,
			Opcode:        rec.Opcode,
			Filters:       filtersCopy,
			Remote:        rec.Remote,
		})
		if st != PinOK {
			return false
		}
		grant = g
	} else {
		grant = PinGrant{ExtAddr: extAddr, ExtPort: rec.External.Port(), Pool: rec.Pool, Created: true}
	}

	s.mu.Lock()
	if s.resetGen != startGen || s.leases[key] != nil {
		s.mu.Unlock()
		if s.backend != nil {
			s.backend.Unpin(grant)
		}
		return false
	}
	l := &lease{
		key:         key,
		opcode:      rec.Opcode,
		rule:        rec.Rule,
		pool:        rec.Pool,
		nonce:       rec.Nonce,
		client:      rec.Client.Unmap(),
		remote:      rec.Remote,
		filters:     filtersCopy,
		grant:       grant,
		lifetimeSec: rec.RemainingSec,
		created:     now,
		expires:     now.Add(time.Duration(rec.RemainingSec) * time.Second),
		heapIdx:     -1,
	}
	s.leases[key] = l
	s.perSub[subKey{rec.VRF, inAddr}]++
	heap.Push(&s.expiry, l)
	info := l.info()
	s.mu.Unlock()

	s.stats.synced.Add(1)
	if s.backend != nil {
		s.backend.Log(LeaseEvent{Kind: LeaseSynced, Lease: info})
	}
	return true
}

// DeleteSyncLease removes an HA-replicated lease whose primary deleted,
// expired, or cleared it (#20010). It unpins the local dataplane entry and
// updates epoch monotonicity without invoking s.syncHook so bidirectional HA
// sync never echo-loops.
func (s *Server) DeleteSyncLease(now time.Time, rec SyncLease) bool {
	if !rec.Internal.IsValid() {
		return false
	}
	inAddr := rec.Internal.Addr().Unmap()
	var remoteKey netip.AddrPort
	if rec.Opcode == OpPeer {
		remoteKey = rec.Remote
	}
	key := leaseKey{vrf: rec.VRF, proto: rec.Proto, inAddr: inAddr, inPort: rec.Internal.Port(), remote: remoteKey}

	s.mu.Lock()
	if rec.Epoch > s.epochLocked(now) {
		s.epoch = now.Add(-time.Duration(rec.Epoch) * time.Second)
	}
	if s.inFlight[key] {
		s.mu.Unlock()
		return false
	}
	existing := s.leases[key]
	if existing == nil {
		s.mu.Unlock()
		return false
	}
	// Reject an obsolete delete for a different lease incarnation (#20638).
	var zeroNonce Nonce
	if rec.Nonce != zeroNonce && existing.nonce != rec.Nonce {
		s.mu.Unlock()
		return false
	}
	if rec.External.IsValid() {
		existingExt := netip.AddrPortFrom(existing.grant.ExtAddr, existing.grant.ExtPort)
		if existingExt != rec.External {
			s.mu.Unlock()
			return false
		}
	}
	grant, ev := s.unlinkLocked(existing, LeaseDeleted)
	delete(s.leases, key)
	s.mu.Unlock()

	if s.backend != nil {
		s.backend.Unpin(grant)
		s.backend.Log(ev)
	}
	s.stats.synced.Add(1)
	return true
}

// LocalMutationGen returns the monotonic local lease mutation counter, which
// increments under s.mu on every local Handle/Clear mutation independent of
// syncHook so HA snapshot pruning can abort atomically if this node promoted
// and admitted a new local lease mid-snapshot (#20645).
func (s *Server) LocalMutationGen() uint64 {
	s.mu.Lock()
	gen := s.localMutGen
	s.mu.Unlock()
	return gen
}

// queueSyncLocked records an HA sync mutation in strict commit order while s.mu
// is held, without performing any backend I/O or invoking user callbacks under
// s.mu (#20638). Non-expiry local mutations also advance localMutGen regardless
// of whether syncHook is installed (#20645).
func (s *Server) queueSyncLocked(ev SyncEvent) {
	if ev.Kind != LeaseExpired {
		s.localMutGen++
	}
	if s.syncHook == nil {
		return
	}
	s.syncSeq++
	ev.Seq = s.syncSeq
	s.syncPending = append(s.syncPending, ev)
}

// flushSyncEvents delivers queued HA sync mutations in exact commit order under
// s.syncEmitMu (strictly outside s.mu and before slow backend Unpin/Log I/O),
// preventing a delayed Clear/Expire callback from reordering behind a subsequent
// recreation of the same key (#20638).
func (s *Server) flushSyncEvents() {
	s.syncEmitMu.Lock()
	defer s.syncEmitMu.Unlock()
	for {
		s.mu.Lock()
		if len(s.syncPending) == 0 {
			s.mu.Unlock()
			return
		}
		batch := s.syncPending
		s.syncPending = nil
		hook := s.syncHook
		s.mu.Unlock()
		if hook == nil {
			return
		}
		for _, ev := range batch {
			hook(ev)
		}
	}
}

// PruneSyncLeases removes any active local leases whose key is absent from an
// authoritative complete HA peer snapshot (#20010). It unpins stale dataplane
// entries without invoking s.syncHook so bidirectional HA sync never loops.
func (s *Server) PruneSyncLeases(now time.Time, keep []SyncLease) int {
	n, _ := s.pruneSyncLeasesInternal(now, keep, false, 0)
	return n
}

// PruneSyncLeasesIfUnchanged removes stale local leases absent from keep only
// if s.localMutGen still equals expectedLocalGen under s.mu, preventing a
// promotion-time local lease created mid-snapshot from being pruned (#20645).
// Returns (prunedCount, committed); committed is false when aborted.
func (s *Server) PruneSyncLeasesIfUnchanged(now time.Time, keep []SyncLease, expectedLocalGen uint64) (int, bool) {
	return s.pruneSyncLeasesInternal(now, keep, true, expectedLocalGen)
}

func (s *Server) pruneSyncLeasesInternal(now time.Time, keep []SyncLease, checkGen bool, expectedLocalGen uint64) (int, bool) {
	keepSet := make(map[leaseKey]struct{}, len(keep))
	for _, rec := range keep {
		if !rec.Internal.IsValid() {
			continue
		}
		var remoteKey netip.AddrPort
		if rec.Opcode == OpPeer {
			remoteKey = rec.Remote
		}
		k := leaseKey{
			vrf:    rec.VRF,
			proto:  rec.Proto,
			inAddr: rec.Internal.Addr().Unmap(),
			inPort: rec.Internal.Port(),
			remote: remoteKey,
		}
		keepSet[k] = struct{}{}
	}

	s.mu.Lock()
	if checkGen && s.localMutGen != expectedLocalGen {
		s.mu.Unlock()
		return 0, false
	}
	var toUnpin []PinGrant
	var toLog []LeaseEvent
	for k, l := range s.leases {
		if _, ok := keepSet[k]; ok || s.inFlight[k] {
			continue
		}
		grant, ev := s.unlinkLocked(l, LeaseDeleted)
		toUnpin = append(toUnpin, grant)
		toLog = append(toLog, ev)
		delete(s.leases, k)
	}
	s.mu.Unlock()

	if len(toUnpin) == 0 {
		return 0, true
	}
	if s.backend != nil {
		for _, g := range toUnpin {
			s.backend.Unpin(g)
		}
		for _, ev := range toLog {
			s.backend.Log(ev)
		}
	}
	s.stats.synced.Add(uint64(len(toUnpin)))
	return len(toUnpin), true
}

// Stats returns a snapshot of server counters and active gauge values.
func (s *Server) Stats(now time.Time) Stats {
	s.runPreCheck(now)
	st := &s.stats
	var out Stats
	out.Requests = st.requests.Load()
	out.Announce = st.announce.Load()
	out.Map = st.mapN.Load()
	out.Peer = st.peer.Load()
	for i := range st.responses {
		out.Responses[i] = st.responses[i].Load()
	}
	out.DropNotInside = st.notInside.Load()
	out.DropNotSubscriber = st.notSubscriber.Load()
	out.DropRateLimited = st.rateLimited.Load()
	out.DropQueueFull = st.queueFull.Load()
	out.DropShort = st.short.Load()
	out.FilterDenied = st.filterDenied.Load()
	out.ThirdPartyRefused = st.thirdPartyRefused.Load()
	out.LocalTarget = st.localTarget.Load()
	out.NonceMismatch = st.nonceMismatch.Load()
	out.AddressMismatch = st.addrMismatch.Load()
	out.BackendBusy = st.busy.Load()
	out.Created = st.created.Load()
	out.Adopted = st.adopted.Load()
	out.Refreshed = st.refreshed.Load()
	out.Deleted = st.deleted.Load()
	out.Expired = st.expired.Load()
	out.Cleared = st.cleared.Load()
	out.Synced = st.synced.Load()
	s.mu.Lock()
	out.Active = len(s.leases)
	out.Epoch = s.epochLocked(now)
	s.mu.Unlock()
	return out
}
