package dhcp

import (
	"net/netip"
	"time"
)

// clearDeprecatedForLiveLocked removes any deprecated entry for iface whose
// effective downstream RA interface AND derived prefix match a newly live
// announcement (#19266, #20680). Reacquiring the same parent prefix on a
// different RA target (e.g. moving lan0 -> lan1) preserves the previous LAN's
// PreferredLifetime=0 deprecation row until expiry. Caller holds m.mu.
func (m *Manager) clearDeprecatedForLiveLocked(iface string, live []DelegatedPrefix) bool {
	deps := m.deprecatedPDs[iface]
	if len(deps) == 0 || len(live) == 0 {
		return false
	}
	opts := m.v6RAOptsLocked(iface)
	if opts == nil || opts.RAIface == "" {
		return false
	}
	liveDerived := make(map[netip.Prefix]struct{}, len(live))
	for _, p := range live {
		if !p.Prefix.IsValid() {
			continue
		}
		if sub := DeriveSubPrefix(p.Prefix, opts.PDSubLen); sub.IsValid() {
			liveDerived[sub.Masked()] = struct{}{}
		}
	}
	if len(liveDerived) == 0 {
		return false
	}
	kept := make([]deprecatedPD, 0, len(deps))
	changed := false
	for _, entry := range deps {
		entryDerived := DeriveSubPrefix(entry.dp.Prefix, entry.subPrefLen)
		if entry.raIface == opts.RAIface && entryDerived.IsValid() {
			if _, back := liveDerived[entryDerived.Masked()]; back {
				changed = true
				continue
			}
		}
		kept = append(kept, entry)
	}
	if !changed {
		return false
	}
	if len(kept) == 0 {
		delete(m.deprecatedPDs, iface)
		m.stopDeprecatedPDPruneTimerLocked(iface)
	} else {
		m.deprecatedPDs[iface] = kept
	}
	return true
}

// recordDeprecatedPDsWithOptsLocked is recordDeprecatedPDsLocked with an
// explicit DHCPv6Options snapshot so Reconcile can deprecate a stopped or
// modified client's live PDs using its prior RA target before overwriting or
// deleting m.v6opts[iface] (#20382). Caller holds m.mu.
func (m *Manager) recordDeprecatedPDsWithOptsLocked(iface string, departed []DelegatedPrefix, opts *DHCPv6Options, now time.Time) bool {
	changed := m.pruneExpiredDeprecatedForIfaceLocked(iface, now)
	if len(departed) == 0 {
		return changed
	}
	if opts == nil || opts.RAIface == "" {
		return changed
	}
	if m.deprecatedPDs == nil {
		m.deprecatedPDs = make(map[string][]deprecatedPD)
	}
	deps := m.deprecatedPDs[iface]
	for _, old := range departed {
		if !old.Prefix.IsValid() {
			continue
		}
		var depValid time.Duration
		if exp := old.ExpiresAt(); !exp.IsZero() {
			remValid := exp.Sub(now)
			if remValid <= 0 {
				continue
			}
			depValid = min(remValid, maxDeprecatedPDValidLifetime)
		} else if old.ValidLifetime > 0 {
			depValid = min(old.ValidLifetime, maxDeprecatedPDValidLifetime)
		} else {
			depValid = maxDeprecatedPDValidLifetime
		}
		depValid = depValid / time.Second * time.Second
		if depValid <= 0 {
			continue
		}
		masked := old.Prefix.Masked()
		entry := deprecatedPD{
			dp: DelegatedPrefix{
				Interface:         iface,
				Prefix:            masked,
				PreferredLifetime: 0,
				ValidLifetime:     depValid,
				Obtained:          now,
				Pinned:            old.Pinned,
			},
			raIface:    opts.RAIface,
			subPrefLen: opts.PDSubLen,
		}
		newExp := entry.dp.ExpiresAt()
		updated := false
		for i := range deps {
			if deps[i].dp.Prefix == masked && deps[i].raIface == opts.RAIface && deps[i].subPrefLen == opts.PDSubLen {
				pinned := deps[i].dp.Pinned || entry.dp.Pinned
				if oldExp := deps[i].dp.ExpiresAt(); oldExp.IsZero() || (!newExp.IsZero() && newExp.Before(oldExp)) {
					entry.dp.Pinned = pinned
					deps[i] = entry
					changed = true
				} else if pinned && !deps[i].dp.Pinned {
					deps[i].dp.Pinned = true
					changed = true
				}
				updated = true
				break
			}
		}
		if !updated {
			deps = append(deps, entry)
			changed = true
		}
	}
	for len(deps) > maxDeprecatedPDsPerIface {
		evictIdx := 0
		evictExp := deps[0].dp.ExpiresAt()
		for i := 1; i < len(deps); i++ {
			exp := deps[i].dp.ExpiresAt()
			if evictExp.IsZero() || (!exp.IsZero() && exp.Before(evictExp)) {
				evictIdx = i
				evictExp = exp
			}
		}
		deps = append(deps[:evictIdx], deps[evictIdx+1:]...)
		changed = true
	}
	if len(deps) == 0 {
		delete(m.deprecatedPDs, iface)
	} else {
		m.deprecatedPDs[iface] = deps
	}
	return changed
}

// deprecateClientPDsOnStopLocked transitions a stopping or restarting DHCPv6
// client's live delegated prefixes into m.deprecatedPDs (PreferredLifetime=0,
// bounded ValidLifetime <= 2h) rather than wiping both maps, so buildRAConfigs
// advertises PreferredLifetime=0 instead of dropping the PIO or sending a
// positive-lifetime PD-only goodbye (#20382). Returns true when any live PD
// departed or deprecated state changed (meaning callers should recompile RA).
// Caller holds m.mu.
func (m *Manager) deprecateClientPDsOnStopLocked(iface string, opts *DHCPv6Options, now time.Time) bool {
	oldPDs := m.delegatedPDs[iface]
	delete(m.delegatedPDs, iface)
	var depChanged bool
	if opts != nil {
		depChanged = m.recordDeprecatedPDsWithOptsLocked(iface, oldPDs, opts, now)
	} else {
		depChanged = m.recordDeprecatedPDsLocked(iface, oldPDs, now)
	}
	if len(m.deprecatedPDs[iface]) > 0 {
		m.scheduleDeprecatedPDPruneLocked(iface)
	} else {
		m.stopDeprecatedPDPruneTimerLocked(iface)
	}
	return len(oldPDs) > 0 || depChanged
}

type deprecatedPruneTimer struct {
	timer *time.Timer
	gen   uint64
}

// scheduleDeprecatedPDPruneLocked arms a per-interface timer to prune retained
// deprecated PDs after a client stops (when no runDHCPv6 goroutine remains to
// wake on allExpiringPDsForWake) (#20382). Caller holds m.mu.
func (m *Manager) scheduleDeprecatedPDPruneLocked(iface string) {
	m.stopDeprecatedPDPruneTimerLocked(iface)
	if m.resetFenced || m.quiesced {
		return
	}
	deps := m.deprecatedPDs[iface]
	if len(deps) == 0 {
		return
	}
	var earliest time.Time
	for _, dep := range deps {
		exp := dep.dp.ExpiresAt()
		if exp.IsZero() {
			continue
		}
		if earliest.IsZero() || exp.Before(earliest) {
			earliest = exp
		}
	}
	if earliest.IsZero() {
		return
	}
	delay := earliest.Sub(dhcpTimeNow())
	if delay < 0 {
		delay = 0
	}
	if m.deprecatedPruneTimers == nil {
		m.deprecatedPruneTimers = make(map[string]deprecatedPruneTimer)
	}
	m.deprecatedPruneSeq++
	gen := m.deprecatedPruneSeq
	timer := time.AfterFunc(delay, func() {
		m.pruneDeprecatedPDOnTimer(iface, gen)
	})
	m.deprecatedPruneTimers[iface] = deprecatedPruneTimer{
		timer: timer,
		gen:   gen,
	}
}

func (m *Manager) pruneDeprecatedPDOnTimer(iface string, gen uint64) {
	m.mu.Lock()
	entry, ok := m.deprecatedPruneTimers[iface]
	if m.resetFenced || m.quiesced || !ok || entry.gen != gen {
		m.mu.Unlock()
		return
	}
	delete(m.deprecatedPruneTimers, iface)
	pruned := m.pruneExpiredDeprecatedForIfaceLocked(iface, dhcpTimeNow())
	if len(m.deprecatedPDs[iface]) > 0 {
		m.scheduleDeprecatedPDPruneLocked(iface)
	}
	m.mu.Unlock()
	if pruned {
		m.scheduleRecompile()
	}
}

func (m *Manager) stopDeprecatedPDPruneTimerLocked(iface string) {
	if entry, ok := m.deprecatedPruneTimers[iface]; ok {
		if entry.timer != nil {
			entry.timer.Stop()
		}
		delete(m.deprecatedPruneTimers, iface)
	}
}

func (m *Manager) stopAllDeprecatedPDPruneTimersLocked() {
	for iface, entry := range m.deprecatedPruneTimers {
		if entry.timer != nil {
			entry.timer.Stop()
		}
		delete(m.deprecatedPruneTimers, iface)
	}
}
