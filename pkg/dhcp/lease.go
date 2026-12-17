// lease.go holds the DHCP Lease value type, its classless-route
// helper type, and the read-only lease accessors. Split verbatim from
// dhcp.go (#6430); lease commit/diff lifecycle lives in commit.go.
package dhcp

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
)

// Lease holds the result of a DHCP negotiation.
type Lease struct {
	Interface string
	Family    AddressFamily
	Address   netip.Prefix
	Gateway   netip.Addr
	DNS       []netip.Addr
	// DomainSearch holds the DHCPv6 Domain Search List (Option 24,
	// RFC 3646) from the Reply — populated only when the client requested
	// it via `req-option domain-name` (#15693; previously requested on the
	// wire but never parsed). Consumed by the daemon's DNS merge as
	// resolver search domains (validated there like static domain-search).
	DomainSearch []string
	LeaseTime    time.Duration
	Obtained     time.Time

	// RenewAt / RebindAt are the server-supplied T1/T2 renewal timers
	// (#16553): DHCPv6 IA_NA T1/T2 or DHCPv4 options 58/59. Zero means
	// the server did not supply that timer, in which case the renewal
	// schedule falls back to the RFC default for that tier (0.5 /
	// 0.875 of the shortest held valid lifetime). They are durations
	// from Obtained, not remaining times.
	RenewAt  time.Duration
	RebindAt time.Duration

	// ClasslessRoutes holds RFC 3442 routes learned from DHCPv4 option 121/249
	// and IPv6 Route Information options learned from Router Advertisements.
	// The default route, when represented here, is programmed through the same
	// DHCP route consumers as more-specific routes.
	ClasslessRoutes []LeaseRoute

	// raGatewayExpiresAt is the absolute Router Advertisement expiry for
	// Gateway. It is bounded by the current DHCP lease deadline when used.
	// raPersistedGatewayExp / raPersistedRouteExp track the RA expiry
	// watermarks last written to disk so periodic 30s RA refreshes avoid
	// rewriting the durable lease file when nothing meaningful changed (#19360).
	raGatewayExpiresAt    time.Time
	raGatewayPreference   int
	raRouteExpires        map[raRouteKey]time.Time
	raPersistedGatewayExp time.Time
	raPersistedRouteExp   map[raRouteKey]time.Time
	raPersistDirty        bool
	leaseExpiryApplies    bool

	// serverID is the DHCPv4 server-identifier (option 54) from the ACK
	// that granted this lease. It is the unicast destination for the
	// RFC 2131 §4.3.6 RENEWING DHCPREQUEST at T1. Unexported: internal
	// renewal state, not part of the public lease surface. A change is
	// included in leaseContentChanged so a rebinding server transition is
	// visible to downstream consumers.
	serverID netip.Addr

	// v6ServerDUID is the DHCPv6 Server-Identifier (DUID) from the Reply
	// that granted this lease, echoed in the RFC 8415 §18.2.4 RENEW so
	// the original server matches the binding. Unexported; a change is
	// included in leaseContentChanged for the same reason as serverID.
	v6ServerDUID dhcpv6.DUID

	// ianaCarriedForward records that parseV6ReplyChecked / carryForwardV6IANA
	// retained the prior IA_NA binding because a Renew/Rebind Reply carried a
	// live IA_PD without a usable IA_NA (#15071, #19284). Unexported internal
	// scheduling state so runV6RenewalCycle advances the carried IA_NA toward
	// T2 REBIND rather than spinning T1 RENEW against its stale Obtained.
	ianaCarriedForward bool
}

// RemainingLifetimes returns the lease's remaining preferred/valid
// lifetimes at now, decayed at whole-second granularity like
// DelegatedPrefix.RemainingLifetimes. LeaseTime is the IA_NA/ACK valid
// lifetime; the preferred lifetime is not carried separately, so both
// report the same remaining valid lifetime (#15071). Infinite leases
// report infiniteLifetime; expired leases report 0.
func (l *Lease) RemainingLifetimes(now time.Time) (pref, valid time.Duration) {
	if l == nil || l.LeaseTime <= 0 {
		return 0, 0
	}
	valid = l.LeaseTime
	if valid >= infiniteLifetime {
		return infiniteLifetime, infiniteLifetime
	}
	if l.Obtained.IsZero() {
		return valid, valid
	}
	elapsed := now.Sub(l.Obtained)
	if elapsed < 0 {
		elapsed = 0
	}
	elapsed = elapsed / time.Second * time.Second
	valid -= elapsed
	if valid < 0 {
		valid = 0
	}
	return valid, valid
}

// ExpiresAt returns Obtained+LeaseTime, or zero if infinite/unknown.
func (l *Lease) ExpiresAt() time.Time {
	if l == nil || l.Obtained.IsZero() || l.LeaseTime <= 0 || l.LeaseTime >= infiniteLifetime {
		return time.Time{}
	}
	return l.Obtained.Add(l.LeaseTime)
}

// sameDUID compares DHCPv6 DUID values without relying on interface
// comparability: DUID implementations contain byte slices.
func sameDUID(a, b dhcpv6.DUID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(b)
}

// LeaseRoute is one classless static route (destination prefix plus gateway)
// learned from DHCPv4 option 121/249 or an IPv6 Route Information option.
// The comparable fields are the route identity consumed by downstream code.
type LeaseRoute struct {
	Destination netip.Prefix
	Gateway     netip.Addr
}

// Leases returns a snapshot of all current DHCP leases.
func (m *Manager) Leases() []*Lease {
	m.mu.Lock()
	defer m.mu.Unlock()

	result := make([]*Lease, 0, len(m.leases))
	for _, l := range m.leases {
		lc := *l
		result = append(result, &lc)
	}
	return result
}

// LeasesAndDelegatedPrefixes returns an atomic snapshot of all current DHCP
// leases and live delegated prefixes captured under a single lock acquisition
// so callers never observe an address lease from before a commit paired with
// delegated prefixes from after it (#20726). Expired delegations are pruned
// under the lock and any resulting recompile is scheduled after unlock.
func (m *Manager) LeasesAndDelegatedPrefixes() ([]*Lease, []DelegatedPrefix) {
	now := dhcpTimeNow()
	m.mu.Lock()
	changed := m.pruneExpiredDelegatedLocked(now)
	leases := make([]*Lease, 0, len(m.leases))
	for _, l := range m.leases {
		lc := *l
		if len(l.DNS) > 0 {
			lc.DNS = append([]netip.Addr(nil), l.DNS...)
		}
		if len(l.DomainSearch) > 0 {
			lc.DomainSearch = append([]string(nil), l.DomainSearch...)
		}
		if len(l.ClasslessRoutes) > 0 {
			lc.ClasslessRoutes = append([]LeaseRoute(nil), l.ClasslessRoutes...)
		}
		leases = append(leases, &lc)
	}
	var pds []DelegatedPrefix
	for _, list := range m.delegatedPDs {
		pds = append(pds, list...)
	}
	m.mu.Unlock()
	if changed {
		m.scheduleRecompile()
	}
	return leases, pds
}

// FormatInterfaceAnnotation renders a lease's valid address and gateway for
// `show interfaces` CLI/gRPC views without printing zero-value netip strings
// ("invalid Prefix" / "invalid IP") on addressless or gatewayless leases
// such as PD-only DHCPv6 (#20856). Returns "" when neither field is valid.
func (l *Lease) FormatInterfaceAnnotation() string {
	if l == nil {
		return ""
	}
	hasAddr := l.Address.IsValid()
	hasGW := l.Gateway.IsValid()
	switch {
	case hasAddr && hasGW:
		return fmt.Sprintf("Address: %s, Gateway: %s", l.Address, l.Gateway)
	case hasAddr:
		return fmt.Sprintf("Address: %s", l.Address)
	case hasGW:
		return fmt.Sprintf("Gateway: %s", l.Gateway)
	default:
		return ""
	}
}

// FormatCompactAnnotation renders a lease's valid address and gateway for
// compact single-line REST interface detail output without printing zero-value
// netip strings ("invalid Prefix" / "invalid IP") on addressless or
// gatewayless leases (#20856).
func (l *Lease) FormatCompactAnnotation() string {
	if l == nil {
		return ""
	}
	hasAddr := l.Address.IsValid()
	hasGW := l.Gateway.IsValid()
	switch {
	case hasAddr && hasGW:
		return fmt.Sprintf("%s (gw %s)", l.Address, l.Gateway)
	case hasAddr:
		return l.Address.String()
	case hasGW:
		return fmt.Sprintf("none (gw %s)", l.Gateway)
	default:
		return "none"
	}
}

// LeaseFor returns the current lease for a specific interface/family, or nil.
func (m *Manager) LeaseFor(ifaceName string, af AddressFamily) *Lease {
	m.mu.Lock()
	defer m.mu.Unlock()

	l, ok := m.leases[clientKey{iface: ifaceName, family: af}]
	if !ok {
		return nil
	}
	lc := *l
	return &lc
}

// #1715: the DHCP client no longer writes /etc/resolv.conf. DNS
// ownership moved to the daemon's single applySem-locked reconcileDNS,
// which reads DHCP-learned servers from Leases() (lease.DNS is populated
// for both families) and merges them with static `system name-server`.
// The client only stores the lease and fires the debounced
// onAddressChange callback (scheduleRecompile), which the daemon routes
// to reconcileDNSFromDHCP. The former installDNS file write — which
// wrote through the dangling resolv.conf symlink and failed silently,
// and which clobbered the other family's servers with no merge — is
// removed.
