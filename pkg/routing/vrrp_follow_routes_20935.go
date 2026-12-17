package routing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// VRRPFollowRouteProtocol tags Active-gated VRRP follower connected subnet
// routes installed by VRRPFollowRouteManager (#20935) so BGP redistribute
// connected observes them without colliding with kernel IFA routes.
const VRRPFollowRouteProtocol = unix.RTPROT_BOOT

// ExtractConnectedSubnets20935 extracts canonical connected subnet prefixes
// from VRRP follower VIP CIDRs (#20935). Only VIPs written with a prefix length
// shorter than the host width (/1../31 for IPv4, /1../127 for IPv6) bring a
// connected subnet route; bare host addresses (/32, /128, or maskless) do not.
func ExtractConnectedSubnets20935(vips []string) []netip.Prefix {
	if len(vips) == 0 {
		return nil
	}
	seen := make(map[netip.Prefix]struct{}, len(vips))
	out := make([]netip.Prefix, 0, len(vips))
	for _, raw := range vips {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.IsValid() {
			continue
		}
		a := p.Addr().Unmap()
		p = netip.PrefixFrom(a, p.Bits())
		if p.Bits() <= 0 || p.Bits() >= a.BitLen() {
			continue
		}
		masked := p.Masked()
		if _, dup := seen[masked]; dup {
			continue
		}
		seen[masked] = struct{}{}
		out = append(out, masked)
	}
	sort.Slice(out, func(i, j int) bool {
		if cmp := out[i].Addr().Compare(out[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

type vrrpFollowActiveEntry struct {
	iface     string
	linkIndex int
	table     int
	prefixes  []netip.Prefix
}

// VRRPFollowRouteManager implements vrrp.ConnectedRouteHandler (#20935): it
// installs link-scoped connected subnet routes for follower VRRP instances
// while they are MASTER and withdraws them immediately on BACKUP or shutdown.
type VRRPFollowRouteManager struct {
	mu       sync.Mutex
	table    int
	active   map[string]vrrpFollowActiveEntry
	onChange func(activeSubnets []netip.Prefix)

	// Injectable netlink seams for unit tests (defaults set in constructor).
	linkByNameFn   func(name string) (netlink.Link, error)
	routeReplaceFn func(route *netlink.Route) error
	routeDelFn     func(route *netlink.Route) error
}

// NewVRRPFollowRouteManager creates a route manager targeting table (0 = main).
func NewVRRPFollowRouteManager(table int) *VRRPFollowRouteManager {
	if table == 0 {
		table = unix.RT_TABLE_MAIN
	}
	return &VRRPFollowRouteManager{
		table:          table,
		active:         make(map[string]vrrpFollowActiveEntry),
		linkByNameFn:   netlink.LinkByName,
		routeReplaceFn: netlink.RouteReplace,
		routeDelFn:     netlink.RouteDel,
	}
}

// SetOnChange registers a callback invoked with the sorted active connected
// subnet list whenever follower route membership changes (e.g. for BGP
// `redistribute connected` re-origination).
func (m *VRRPFollowRouteManager) SetOnChange(fn func(activeSubnets []netip.Prefix)) {
	m.mu.Lock()
	m.onChange = fn
	m.mu.Unlock()
}

// Activate installs all connected subnet routes carried by vips on iface for
// follower key, withdrawing any stale prefixes from an earlier VIP set.
func (m *VRRPFollowRouteManager) Activate(key, iface string, vips []string) error {
	desired := ExtractConnectedSubnets20935(vips)

	m.mu.Lock()
	if len(desired) == 0 {
		// No subnet-bearing VIPs: withdraw any previously active routes for key.
		err := m.deactivateLocked(key)
		cb, snapshot := m.onChange, m.allActiveSubnetsLocked()
		m.mu.Unlock()
		if cb != nil {
			cb(snapshot)
		}
		return err
	}

	link, err := m.linkByNameFn(iface)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("vrrp follow route activate %s (%s): %w", key, iface, err)
	}
	linkIdx := link.Attrs().Index

	// Withdraw stale prefixes if key was already active with a different set or link.
	if prev, ok := m.active[key]; ok {
		desiredSet := make(map[netip.Prefix]struct{}, len(desired))
		for _, p := range desired {
			desiredSet[p] = struct{}{}
		}
		for _, oldP := range prev.prefixes {
			if prev.linkIndex != linkIdx {
				_ = m.deleteRouteLocked(prev.linkIndex, prev.table, oldP)
				continue
			}
			if _, keep := desiredSet[oldP]; !keep {
				_ = m.deleteRouteLocked(prev.linkIndex, prev.table, oldP)
			}
		}
	}

	// Install desired connected routes (fail-closed rollback on error).
	installed := make([]netip.Prefix, 0, len(desired))
	for _, p := range desired {
		r := buildFollowConnectedRoute(linkIdx, m.table, p)
		if err := m.routeReplaceFn(&r); err != nil {
			for _, undo := range installed {
				_ = m.deleteRouteLocked(linkIdx, m.table, undo)
			}
			m.mu.Unlock()
			return fmt.Errorf("vrrp follow route replace %s dev %s: %w", p, iface, err)
		}
		installed = append(installed, p)
	}

	m.active[key] = vrrpFollowActiveEntry{
		iface:     iface,
		linkIndex: linkIdx,
		table:     m.table,
		prefixes:  installed,
	}
	cb, snapshot := m.onChange, m.allActiveSubnetsLocked()
	m.mu.Unlock()

	if cb != nil {
		cb(snapshot)
	}
	return nil
}

// Deactivate withdraws all connected subnet routes installed for follower key.
func (m *VRRPFollowRouteManager) Deactivate(key string) error {
	m.mu.Lock()
	err := m.deactivateLocked(key)
	cb, snapshot := m.onChange, m.allActiveSubnetsLocked()
	m.mu.Unlock()

	if cb != nil {
		cb(snapshot)
	}
	return err
}

// ActiveSubnets returns a copy of the currently active connected subnets for key.
func (m *VRRPFollowRouteManager) ActiveSubnets(key string) []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.active[key]
	if !ok || len(e.prefixes) == 0 {
		return nil
	}
	out := make([]netip.Prefix, len(e.prefixes))
	copy(out, e.prefixes)
	return out
}

// AllActiveSubnets returns the deduplicated sorted union of all active
// connected subnets across every Active VRRP follower.
func (m *VRRPFollowRouteManager) AllActiveSubnets() []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.allActiveSubnetsLocked()
}

func (m *VRRPFollowRouteManager) allActiveSubnetsLocked() []netip.Prefix {
	seen := make(map[netip.Prefix]struct{})
	var out []netip.Prefix
	for _, e := range m.active {
		for _, p := range e.prefixes {
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if cmp := out[i].Addr().Compare(out[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

func (m *VRRPFollowRouteManager) deactivateLocked(key string) error {
	e, ok := m.active[key]
	if !ok {
		return nil
	}
	var firstErr error
	for _, p := range e.prefixes {
		if err := m.deleteRouteLocked(e.linkIndex, e.table, p); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	delete(m.active, key)
	return firstErr
}

func (m *VRRPFollowRouteManager) deleteRouteLocked(linkIdx, table int, p netip.Prefix) error {
	r := buildFollowConnectedRoute(linkIdx, table, p)
	err := m.routeDelFn(&r)
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func buildFollowConnectedRoute(linkIdx, table int, p netip.Prefix) netlink.Route {
	a := p.Addr()
	ip := net.IP(a.AsSlice())
	mask := net.CIDRMask(p.Bits(), a.BitLen())
	return netlink.Route{
		LinkIndex: linkIdx,
		Dst:       &net.IPNet{IP: ip, Mask: mask},
		Scope:     netlink.SCOPE_LINK,
		Protocol:  VRRPFollowRouteProtocol,
		Table:     table,
	}
}
