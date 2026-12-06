package dhcp

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
)

// Test-only helpers for pkg/dhcp.Manager. Lives in the production
// package so external packages (e.g. pkg/api tests) can use these
// without internal-export tricks. Not for production callers.

// SetRecompileDebounceForTesting overrides the process-wide debounce used by
// scheduleRecompile and returns a restore function. External package tests use
// it to make the real lease-callback timer deterministic; callers must not use
// it from production code paths or parallel tests.
func SetRecompileDebounceForTesting(delay time.Duration) func() {
	previous := recompileDebounce
	recompileDebounce = delay
	return func() { recompileDebounce = previous }
}

// SetClockForTesting overrides the clock used for delegated-prefix expiry and
// deprecation windows (#19266) and returns a restore function. Callers must
// not use it from production code paths or parallel tests.
func SetClockForTesting(fn func() time.Time) func() {
	prev := dhcpTimeNow
	dhcpTimeNow = fn
	return func() { dhcpTimeNow = prev }
}

// SeedLeaseForTesting installs a lease record for tests. Callers
// must not use this from production code paths.
func (m *Manager) SeedLeaseForTesting(ifaceName string, af AddressFamily, lease *Lease) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.leases == nil {
		m.leases = make(map[clientKey]*Lease)
	}
	m.leases[clientKey{iface: ifaceName, family: af}] = lease
}

// CommitLeaseForTesting drives the production commitLease path (store +
// notifyLeaseStateChanged, including the unchanged-lease hook on the
// caller's goroutine) without wire traffic, so daemon-package tests can
// model a client goroutine committing a renewal through the real hook
// (#16559). Callers must not use this from production code paths.
func (m *Manager) CommitLeaseForTesting(ifaceName string, af AddressFamily, lease, prev *Lease) error {
	return m.commitLease(clientKey{iface: ifaceName, family: af}, lease, prev, nil, nil, false)
}

// CommitLeaseWithPDsForTesting drives commitLease with an already-reconciled
// PD set (#16773), so daemon-package tests can model a fixed-lifetime PD
// renewal (fresh Obtained, identical granted lifetimes) through the real
// content-change predicates instead of seeding the PD map directly — seeding
// would bypass the very notify path under test. Callers must not use this
// from production code paths.
func (m *Manager) CommitLeaseWithPDsForTesting(ifaceName string, lease, prev *Lease, prefixes, prevPDs []DelegatedPrefix) error {
	return m.commitLease(clientKey{iface: ifaceName, family: AFInet6}, lease, prev, prefixes, prevPDs, true)
}

// SeedDelegatedPrefixesForTesting installs the IA_PD delegations recorded for
// ifaceName, replacing any already held for it. It lets a caller outside pkg/dhcp
// (the #9413 REST handler cell) drive DelegatedPrefixes() without real DHCPv6
// traffic. Callers must not use this from production code paths.
func (m *Manager) SeedDelegatedPrefixesForTesting(ifaceName string, pds []DelegatedPrefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.delegatedPDs == nil {
		m.delegatedPDs = make(map[string][]DelegatedPrefix)
	}
	// Test fixtures carry wall-clock Obtained values in the past; without
	// this, #14598 expiry pruning would treat them as long-expired. Stamp
	// a zero Obtained (no clock) so seeded prefixes stay live.
	cp := append([]DelegatedPrefix(nil), pds...)
	for i := range cp {
		cp[i].Obtained = time.Time{}
	}
	m.delegatedPDs[ifaceName] = cp
}

// NewManagerForTesting builds a Manager without a netlink handle and
// with the per-client run goroutine replaced by runClient, so reconcile
// and registry behavior can be tested without real DHCP traffic or
// netlink access. runClient should block on ctx.Done() to model a
// long-running client, or return early to model a terminal exit.
func NewManagerForTesting(runClient func(ctx context.Context, ifaceName string, af AddressFamily)) *Manager {
	return NewManagerForTestingWithHooks(runClient, nil)
}

// SetStateDirForTesting points a test manager at a lease/DUID state
// directory (#16566), so persistence and re-adoption can be exercised
// without New()'s netlink handle.
func (m *Manager) SetStateDirForTesting(dir string) { m.stateDir = dir }

// SetKernelHasAddressForTesting installs the kernel-address seam used
// by lease re-adoption (#16566).
func (m *Manager) SetKernelHasAddressForTesting(fn func(ifaceName string, lease *Lease) bool) {
	m.kernelHasAddressForTest = fn
}

// NewManagerForTestingWithHooks is NewManagerForTesting with the
// gateway-change hook wired (#1844). A constructor variant — not a
// setter — so the production immutability of onGatewayChange holds in
// tests too.
func NewManagerForTestingWithHooks(runClient func(ctx context.Context, ifaceName string, af AddressFamily), onGatewayChange func()) *Manager {
	return &Manager{
		clients:          make(map[clientKey]*dhcpClient),
		leases:           make(map[clientKey]*Lease),
		delegatedPDs:     make(map[string][]DelegatedPrefix),
		deprecatedPDs:    make(map[string][]deprecatedPD),
		duids:            make(map[string]dhcpv6.DUID),
		duidTypes:        make(map[string]string),
		v4opts:           make(map[string]*DHCPv4Options),
		v6opts:           make(map[string]*DHCPv6Options),
		runClientForTest: runClient,
		onGatewayChange:  onGatewayChange,
	}
}

// SeedDelegatedPrefixesForRATesting installs delegated prefixes under
// sourceIface (preserving the given slice order within that source) and points
// that source's DHCPv6 RA target at raIface, so DelegatedPrefixesForRA surfaces
// them. Calling it with distinct sourceIface values but the same raIface models
// several PD sources feeding one RA interface — the cross-source iteration order
// is then map-nondeterministic, exactly the #6036 hash-flap input. Test-only;
// not for production callers.
func (m *Manager) SeedDelegatedPrefixesForRATesting(sourceIface, raIface string, pds []DelegatedPrefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.delegatedPDs[sourceIface] = append(m.delegatedPDs[sourceIface], pds...)
	m.clearDeprecatedForLiveLocked(sourceIface, pds)
	opts := m.v6opts[sourceIface]
	if opts == nil {
		opts = &DHCPv6Options{}
		m.v6opts[sourceIface] = opts
	}
	opts.RAIface = raIface
}

// ReplaceDelegatedPrefixesForTesting replaces the stored PD set for
// sourceIface (preserving the given order) while keeping the RA target
// installed by SeedDelegatedPrefixesForRATesting (#16773). It models the
// stored state after a renewal commit without re-seeding the target map.
// Callers must not use this from production code paths.
func (m *Manager) ReplaceDelegatedPrefixesForTesting(sourceIface string, pds []DelegatedPrefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(pds) == 0 {
		delete(m.delegatedPDs, sourceIface)
		return
	}
	m.delegatedPDs[sourceIface] = append([]DelegatedPrefix(nil), pds...)
	m.clearDeprecatedForLiveLocked(sourceIface, pds)
}

// RunningClientHandlesForTesting returns an opaque handle per running
// client keyed "iface/4" or "iface/6". Handles compare equal across
// calls iff the same client goroutine is still registered — tests use
// this to assert a reconcile did (or did not) restart a client.
func (m *Manager) RunningClientHandlesForTesting() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]any, len(m.clients))
	for k, dc := range m.clients {
		out[fmt.Sprintf("%s/%d", k.iface, k.family)] = dc
	}
	return out
}

// HasOptionStateForTesting reports desired-set membership for a client
// key (the option-state map entry Reconcile installs for desired
// clients and deletes for removed ones). Tests use it to observe the
// Renew-vs-Reconcile removal window deterministically.
func (m *Manager) HasOptionStateForTesting(ifaceName string, af AddressFamily) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if af == AFInet {
		_, ok := m.v4opts[ifaceName]
		return ok
	}
	_, ok := m.v6opts[ifaceName]
	return ok
}

// ProtectedIPv6PrefixesForTesting snapshots the set installed by
// SetProtectedIPv6Prefixes, so callers outside pkg/dhcp (the daemon wiring
// test) can assert what the daemon installed without real DHCPv6 traffic.
// Callers must not use this from production code paths.
func (m *Manager) ProtectedIPv6PrefixesForTesting() []netip.Prefix {
	return m.protectedIPv6Prefixes()
}

// ProtectedIPv4PrefixesForTesting snapshots the set installed by
// SetProtectedIPv4Prefixes (#14728). Callers must not use this from
// production code paths.
func (m *Manager) ProtectedIPv4PrefixesForTesting() []netip.Prefix {
	return m.protectedIPv4Prefixes()
}
