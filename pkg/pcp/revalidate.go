package pcp

import (
	"net/netip"
	"time"
)

// LeaseValidation carries the immutable NAT selector and external tuple of an
// active PCP lease passed to Server.RevalidateLeases after a NAT pool or rule
// configuration change (#20009).
type LeaseValidation struct {
	Opcode   uint8
	Proto    uint8
	VRF      uint32
	Rule     string
	Pool     string
	Client   netip.Addr
	Internal netip.AddrPort
	External netip.AddrPort
}

// RevalidateLeases checks every active lease against valid and unlinks/unpins
// any lease whose NAT rule, pool, external IP, or port range is no longer valid
// after a configuration edit (#20009). When any lease is invalidated, the
// RFC 6887 §8.5 epoch resets so clients detect the state change promptly.
func (s *Server) RevalidateLeases(now time.Time, valid func(LeaseValidation) bool) int {
	if valid == nil {
		return 0
	}
	s.runPreCheck(now)
	s.mu.Lock()
	var syncEvents []SyncEvent
	var toUnpin []PinGrant
	var toLog []LeaseEvent
	epoch := s.epochLocked(now)
	n := 0
	for k, l := range s.leases {
		lv := LeaseValidation{
			Opcode:   l.opcode,
			Proto:    l.key.proto,
			VRF:      l.key.vrf,
			Rule:     l.rule,
			Pool:     l.pool,
			Client:   l.client,
			Internal: netip.AddrPortFrom(l.key.inAddr, l.key.inPort),
			External: netip.AddrPortFrom(l.grant.ExtAddr, l.grant.ExtPort),
		}
		if valid(lv) {
			continue
		}
		if s.syncHook != nil {
			syncEvents = append(syncEvents, SyncEvent{Kind: LeaseCleared, Lease: l.syncRecord(now, epoch)})
		}
		grant, ev := s.unlinkLocked(l, LeaseCleared)
		toUnpin = append(toUnpin, grant)
		toLog = append(toLog, ev)
		delete(s.leases, k)
		n++
	}
	if n > 0 {
		s.epoch = now
		s.resetGen++
	}
	hook := s.syncHook
	s.mu.Unlock()

	if s.backend != nil {
		for _, g := range toUnpin {
			s.backend.Unpin(g)
		}
		for _, ev := range toLog {
			s.backend.Log(ev)
		}
	}
	s.stats.cleared.Add(uint64(n))
	if hook != nil {
		for _, ev := range syncEvents {
			hook(ev)
		}
	}
	return n
}
