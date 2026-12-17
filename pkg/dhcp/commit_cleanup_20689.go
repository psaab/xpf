package dhcp

import (
	"log/slog"
	"net/netip"
	"time"
)

const (
	maxPendingAddrCleanups         = 64
	defaultAddrCleanupRetryInitial = 250 * time.Millisecond
	defaultAddrCleanupRetryMax     = 30 * time.Second
	maxAddrCleanupAttempts         = 12
)

// addrCleanupRetryInitial is a package seam so tests can drive retry backoff
// deterministically without wall-clock sleeps (#20689).
var addrCleanupRetryInitial = defaultAddrCleanupRetryInitial

type pendingAddrCleanupKey struct {
	iface   string
	address netip.Prefix
}

type pendingAddrCleanupEntry struct {
	key         clientKey
	lease       Lease
	attempts    int
	nextRetryAt time.Time
}

func (m *Manager) cancelPendingAddrCleanup(iface string, addr netip.Prefix) {
	if !addr.IsValid() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pendingAddrCleanups) == 0 {
		return
	}
	targetIP := addr.Addr()
	for ck := range m.pendingAddrCleanups {
		if ck.iface == iface && ck.address.Addr() == targetIP {
			delete(m.pendingAddrCleanups, ck)
		}
	}
	if len(m.pendingAddrCleanups) == 0 {
		m.stopAddrCleanupTimerLocked()
	}
}

func (m *Manager) recordPendingAddrCleanupLocked(key clientKey, prev *Lease) {
	if prev == nil || !prev.Address.IsValid() {
		return
	}
	if m.quiesced || m.resetFenced {
		return
	}
	// Do not record debt if a live lease on this interface already owns the address.
	if m.addressOwnedByLiveLeaseLocked(key.iface, prev.Address) {
		return
	}
	if m.pendingAddrCleanups == nil {
		m.pendingAddrCleanups = make(map[pendingAddrCleanupKey]*pendingAddrCleanupEntry)
	}
	ck := pendingAddrCleanupKey{iface: key.iface, address: prev.Address}
	if _, exists := m.pendingAddrCleanups[ck]; !exists && len(m.pendingAddrCleanups) >= maxPendingAddrCleanups {
		// Evict the entry with the most attempts to keep debt strictly bounded.
		var evictKey pendingAddrCleanupKey
		maxAtt := -1
		for k, e := range m.pendingAddrCleanups {
			if e.attempts > maxAtt {
				maxAtt = e.attempts
				evictKey = k
			}
		}
		delete(m.pendingAddrCleanups, evictKey)
	}
	now := dhcpTimeNow()
	m.pendingAddrCleanups[ck] = &pendingAddrCleanupEntry{
		key:         key,
		lease:       *prev,
		attempts:    0,
		nextRetryAt: now.Add(addrCleanupRetryInitial),
	}
	m.scheduleAddrCleanupTimerLocked(now)
}

func (m *Manager) addressOwnedByLiveLeaseLocked(iface string, addr netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	for k, l := range m.leases {
		if k.iface == iface && l != nil && l.Address.IsValid() && l.Address.Addr() == addr.Addr() {
			return true
		}
	}
	return false
}

func (m *Manager) scheduleAddrCleanupTimerLocked(now time.Time) {
	if m.quiesced || m.resetFenced || len(m.pendingAddrCleanups) == 0 {
		m.stopAddrCleanupTimerLocked()
		return
	}
	var earliest time.Time
	for _, e := range m.pendingAddrCleanups {
		if earliest.IsZero() || e.nextRetryAt.Before(earliest) {
			earliest = e.nextRetryAt
		}
	}
	delay := earliest.Sub(now)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	m.stopAddrCleanupTimerLocked()
	m.addrCleanupSeq++
	gen := m.addrCleanupSeq
	m.addrCleanupTimer = time.AfterFunc(delay, func() {
		m.retryPendingAddrCleanups(gen)
	})
}

func (m *Manager) stopAddrCleanupTimerLocked() {
	m.addrCleanupSeq++
	if m.addrCleanupTimer != nil {
		m.addrCleanupTimer.Stop()
		m.addrCleanupTimer = nil
	}
}

func (m *Manager) stopPendingAddrCleanupsLocked() {
	m.stopAddrCleanupTimerLocked()
	clear(m.pendingAddrCleanups)
}

// retryPendingAddrCleanups retries due stale-address removals with ownership
// verification before each netlink call (#20689). When gen == 0 (explicit test
// or manual flush), all pending entries are attempted immediately.
func (m *Manager) retryPendingAddrCleanups(gen uint64) {
	now := dhcpTimeNow()
	m.mu.Lock()
	if m.quiesced || m.resetFenced || (gen != 0 && gen != m.addrCleanupSeq) {
		m.mu.Unlock()
		return
	}
	type workItem struct {
		ck    pendingAddrCleanupKey
		lease Lease
	}
	var due []workItem
	for ck, e := range m.pendingAddrCleanups {
		if m.addressOwnedByLiveLeaseLocked(ck.iface, ck.address) {
			delete(m.pendingAddrCleanups, ck)
			continue
		}
		if gen == 0 || !now.Before(e.nextRetryAt) {
			due = append(due, workItem{ck: ck, lease: e.lease})
		}
	}
	m.mu.Unlock()

	for _, item := range due {
		if hook := m.beforeRetryRemoveAddrForTest; hook != nil {
			hook(item.ck.iface, item.ck.address)
		}
		// Hold addrOpMu across ownership re-check, kernel removal, and debt
		// update so a concurrent commitLease cannot reissue this IP in flight
		// (#20689). Lock order: addrOpMu -> m.mu.
		m.addrOpMu.Lock()
		m.mu.Lock()
		if m.quiesced || m.resetFenced {
			m.mu.Unlock()
			m.addrOpMu.Unlock()
			return
		}
		if m.addressOwnedByLiveLeaseLocked(item.ck.iface, item.ck.address) {
			delete(m.pendingAddrCleanups, item.ck)
			m.mu.Unlock()
			m.addrOpMu.Unlock()
			continue
		}
		if _, stillPending := m.pendingAddrCleanups[item.ck]; !stillPending {
			m.mu.Unlock()
			m.addrOpMu.Unlock()
			continue
		}
		m.mu.Unlock()

		leaseCopy := item.lease
		outcome, err := m.removeAddress(item.ck.iface, &leaseCopy)

		m.mu.Lock()
		entry, stillPending := m.pendingAddrCleanups[item.ck]
		if !stillPending {
			m.mu.Unlock()
			m.addrOpMu.Unlock()
			continue
		}
		if outcome == addrRemoveDeleted || outcome == addrRemoveAbsent {
			delete(m.pendingAddrCleanups, item.ck)
			m.mu.Unlock()
			m.addrOpMu.Unlock()
			continue
		}
		entry.attempts++
		if entry.attempts >= maxAddrCleanupAttempts {
			slog.Warn("DHCP: dropping stale address cleanup debt after bounded retries",
				"interface", item.ck.iface, "address", item.ck.address, "attempts", entry.attempts, "err", err)
			delete(m.pendingAddrCleanups, item.ck)
			m.mu.Unlock()
			m.addrOpMu.Unlock()
			continue
		}
		backoff := addrCleanupRetryInitial << min(entry.attempts, 8)
		if backoff > defaultAddrCleanupRetryMax {
			backoff = defaultAddrCleanupRetryMax
		}
		entry.nextRetryAt = dhcpTimeNow().Add(backoff)
		m.mu.Unlock()
		m.addrOpMu.Unlock()
	}

	m.mu.Lock()
	m.scheduleAddrCleanupTimerLocked(dhcpTimeNow())
	m.mu.Unlock()
}

// PendingAddrCleanupCount returns the count of retained stale-address cleanup
// obligations awaiting retry (#20689).
func (m *Manager) PendingAddrCleanupCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pendingAddrCleanups)
}
