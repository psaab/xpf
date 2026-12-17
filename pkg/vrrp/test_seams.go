// Test-only helpers for pkg/vrrp.Manager. They live in the production
// package so external package tests (such as pkg/daemon HA cells) can drive
// manager-owned state without opening sockets or mutating host networking.
// Not for production callers.
package vrrp

import (
	"errors"
	"net"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

// SeedInstanceForTesting installs an instance with the requested state and
// configures this manager to preserve it through UpdateInstances without
// sockets, run-loop goroutines, or a host netlink address subscription. It is
// for tests that need reconcile to consume the manager's authoritative
// InstanceStates inventory rather than directly seeding a caller-side state
// machine. The supplied Instance must match the desired instance config used
// by UpdateInstances.
func (m *Manager) SeedInstanceForTesting(inst Instance, state VRRPState) {
	m.mu.Lock()
	defer m.mu.Unlock()

	iface := &net.Interface{Name: inst.Interface, Index: 1}
	vi := newInstance(inst, iface, m.eventCh, m.onEventDrop)
	vi.onStateChange = m.notifyLeaderStateChange
	vi.setState(state)
	// No run goroutine exists for this fixture. Mark it stopped so the
	// lifecycle seam can safely tear it down through either UpdateInstances
	// or Manager.Stop without waiting for an unstarted goroutine.
	close(vi.stopped)
	m.instances[instanceKey{iface: inst.Interface, groupID: inst.GroupID, family: inst.Family}] = vi
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 1}, nil
	}
	m.openInstanceSocket = func(*vrrpInstance) error { return nil }
	m.runInstance = func(vi *vrrpInstance) { close(vi.stopped) }
	m.stopInstance = func(vi *vrrpInstance) { vi.stop() }
	m.subscribeAddrs = func(chan<- netlink.AddrUpdate, <-chan struct{}) error {
		return errors.New("address watcher disabled by test fixture")
	}
}

// SetTrackDownForTesting flips the tracked-link down flag on a seeded or
// running instance so external status-surface tests (REST/gRPC/CLI) can verify
// effective-priority demotion and recovery without host netlink events (#19655).
func (m *Manager) SetTrackDownForTesting(iface string, groupID int, family string, down bool) bool {
	m.mu.RLock()
	vi := m.instances[instanceKey{iface: iface, groupID: groupID, family: family}]
	m.mu.RUnlock()
	if vi == nil {
		return false
	}
	vi.setTrackDown(down)
	return true
}

// ConfigureBuildSeamsForTesting installs custom interface-resolution and no-op
// socket/run seams on a Manager so external tests can drive UpdateInstances
// through missing-interface, partial-build, and retry-recovery lifecycles
// without touching host networking (#19656).
func (m *Manager) ConfigureBuildSeamsForTesting(
	resolve func(name string) (*net.Interface, error),
	initialState VRRPState,
) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resolveIface = resolve
	m.openInstanceSocket = func(*vrrpInstance) error { return nil }
	m.runInstance = func(vi *vrrpInstance) {
		vi.setState(initialState)
		close(vi.stopped)
	}
	m.stopInstance = func(vi *vrrpInstance) { vi.stop() }
	m.subscribeAddrs = func(chan<- netlink.AddrUpdate, <-chan struct{}) error {
		return errors.New("address watcher disabled by test fixture")
	}
}

// Test seams for the #17052 mode-parity cell (pkg/cluster/test_seams.go
// precedent): the daemon parity test must observe the REAL VRRP VIP leg
// (CollectRethInstances -> sendGARPReservedMode), which needs the
// package burst seams swapped. Production never calls these.

// SetGARPSeamsForTesting swaps the burst/probe senders and returns a
// restore function.
func SetGARPSeamsForTesting(
	garp func(iface string, ip net.IP, count int, stillValid l2announce.BurstStillValid) error,
	na func(iface string, ip net.IP, count int, stillValid l2announce.BurstStillValid) error,
	probe func(iface string, senderIP, targetIP net.IP) error,
) (restore func()) {
	origG, origN, origP := garpBurstFn, naBurstFn, arpProbeFn
	garpBurstFn, naBurstFn, arpProbeFn = garp, na, probe
	return func() { garpBurstFn, naBurstFn, arpProbeFn = origG, origN, origP }
}

// SendGARPReservedModeForTesting drives one collected RETH instance set
// through the real reserved-mode sender at MASTER and returns the
// ordered (iface, IP) pairs the burst seams observed. Callers install
// capturing seams via SetGARPSeamsForTesting first.
func SendGARPReservedModeForTesting(cfg *config.Config, rgID int) [][2]string {
	instances := CollectRethInstances(cfg, map[int]int{rgID: 200})
	var out [][2]string
	// Observation happens through the caller's seams; this driver only
	// needs ordering, which the seams record. The pairs are rebuilt
	// from the collected instances in send order.
	for _, inst := range instances {
		vi := newInstance(*inst, &net.Interface{Name: inst.Interface}, make(chan VRRPEvent, 8), nil)
		vi.setState(StateMaster)
		epoch := vi.garpEpoch.Add(1)
		count, _ := l2announce.EffectiveAnnounceBurstCount(inst.GARPCount, config.ClampGratuitousARPCount)
		vi.sendGARPReservedMode(append([]string(nil), inst.VirtualAddresses...), epoch, vi.ownerGen.Load(), count, false)
		for _, vip := range inst.VirtualAddresses {
			ip, _, err := net.ParseCIDR(vip)
			if err != nil {
				continue
			}
			out = append(out, [2]string{inst.Interface, ip.String()})
		}
	}
	return out
}
