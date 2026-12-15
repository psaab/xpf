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
	hasExisting := existing != nil
	if hasExisting {
		existingGrant = existing.grant
		existingPool = existing.pool
		existingRule = existing.rule
	}
	startGen := s.resetGen
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.inFlight, key)
		s.mu.Unlock()
	}()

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
			if newExp.After(cur.expires) {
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
