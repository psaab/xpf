package dhcp

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// lease_persist.go holds the durable DHCP lease store (#16566).
//
// Before this, a graceful restart survived only as a kernel address:
// Manager.New started with empty lease state, the startup apply rendered
// the managed FRR section / DNS / PD-RA from an empty Leases(), and the
// client restarted at DISCOVER/SOLICIT. A restart during an upstream
// DHCP outage therefore withdrew the DHCP-learned routes for the whole
// outage even though the old lease was still valid.
//
// The fix persists every committed lease (plus its delegated prefixes)
// durably at commit time. Manager.New re-adopts an unexpired persisted
// lease when the kernel still holds its address, so the startup apply
// renders it immediately; the run loop then resumes in the renewal cycle
// (v4 RENEWING REQUEST / v6 RENEW) instead of DISCOVER/SOLICIT, falling
// back to full acquisition on NAK/NoBinding, refusal, or expiry.

// leaseStateVersion is the on-disk schema version. A file with any other
// version is discarded (leases are re-acquired; the DUID store is
// separate and untouched).
const leaseStateVersion = 1

type persistedLease struct {
	Version              int              `json:"version"`
	Interface            string           `json:"interface"`
	Family               int              `json:"family"`
	Address              string           `json:"address,omitempty"`
	Gateway              string           `json:"gateway,omitempty"`
	DNS                  []string         `json:"dns,omitempty"`
	DomainSearch         []string         `json:"domain_search,omitempty"`
	LeaseTimeNs          int64            `json:"lease_time_ns"`
	ObtainedUnix         int64            `json:"obtained_unix"`
	RenewAtNs            int64            `json:"renew_at_ns,omitempty"`
	RebindAtNs           int64            `json:"rebind_at_ns,omitempty"`
	RAGatewayExpiresUnix int64            `json:"ra_gateway_expires_unix,omitempty"`
	RAGatewayPreference  int              `json:"ra_gateway_preference,omitempty"`
	Routes               []persistedRoute `json:"routes,omitempty"`
	ServerID             string           `json:"server_id,omitempty"`
	ServerDUID           string           `json:"server_duid,omitempty"`
	ClientDUID           string           `json:"client_duid,omitempty"`
	BootID               string           `json:"boot_id,omitempty"`
	MachineID            string           `json:"machine_id,omitempty"`
	PDs                  []persistedPD    `json:"pds,omitempty"`
}

// Deployment-identity readers for persisted lease binding (#19263).
// Package vars only so unit tests can simulate a reboot (boot_id change) or
// zeroize machine-id rotation without mutating host files.
var (
	leaseBootIDFn = func() string {
		return readTrimmedIDFile("/proc/sys/kernel/random/boot_id")
	}
	leaseMachineIDFn = func() string {
		return readTrimmedIDFile("/etc/machine-id")
	}
)

func readTrimmedIDFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func currentLeaseBootID() string {
	if leaseBootIDFn == nil {
		return ""
	}
	return leaseBootIDFn()
}

func currentLeaseMachineID() string {
	if leaseMachineIDFn == nil {
		return ""
	}
	return leaseMachineIDFn()
}

// currentClientDUIDHex returns the hex-encoded bytes of the active DHCPv6
// client DUID for ifaceName (cached in m.duids or persisted in stateDir),
// validating against the normalized DUID type (matching getDUID / fingerprintV6,
// #5855). It never generates or writes a new DUID.
func (m *Manager) currentClientDUIDHex(ifaceName, wantDUIDType string) (string, bool) {
	m.mu.Lock()
	cached := m.duids[ifaceName]
	if wantDUIDType == "" {
		wantDUIDType = m.duidTypes[ifaceName]
	}
	m.mu.Unlock()

	want := normalizeDUIDType(wantDUIDType)
	if cached != nil {
		if actualDUIDType(cached) == want {
			return hex.EncodeToString(cached.ToBytes()), true
		}
	}
	if m.stateDir == "" {
		return "", false
	}
	persisted, err := m.loadDUID(ifaceName)
	if err != nil || persisted == nil {
		return "", false
	}
	if actualDUIDType(persisted) != want {
		return "", false
	}
	return hex.EncodeToString(persisted.ToBytes()), true
}

type persistedRoute struct {
	Destination   string `json:"destination"`
	Gateway       string `json:"gateway"`
	RAExpiresUnix int64  `json:"ra_expires_unix,omitempty"`
}

type persistedPD struct {
	Prefix       string `json:"prefix"`
	PreferredNs  int64  `json:"preferred_ns"`
	ValidNs      int64  `json:"valid_ns"`
	ObtainedUnix int64  `json:"obtained_unix"`
	RenewAtNs    int64  `json:"renew_at_ns,omitempty"`
	RebindAtNs   int64  `json:"rebind_at_ns,omitempty"`
	Pinned       bool   `json:"pinned,omitempty"`
}

// leaseStatePath returns the durable lease-state file for a client key.
// Reuses the DUID path validation (traversal-safe interface names, direct
// child of stateDir, #4857).
func (m *Manager) leaseStatePath(ifaceName string, af AddressFamily) (string, error) {
	if !validInterfaceName(ifaceName) {
		return "", fmt.Errorf("invalid interface name %q for lease-state path", ifaceName)
	}
	suffix := "4"
	if af == AFInet6 {
		suffix = "6"
	}
	p := filepath.Join(m.stateDir, "dhcp-lease-"+ifaceName+"-v"+suffix)
	if filepath.Dir(p) != filepath.Clean(m.stateDir) {
		return "", fmt.Errorf("refusing lease-state path outside state dir for interface %q", ifaceName)
	}
	return p, nil
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func prefixString(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return p.String()
}

func (l *Lease) toPersisted(pds []DelegatedPrefix) persistedLease {
	pl := persistedLease{
		Version:      leaseStateVersion,
		Interface:    l.Interface,
		Family:       int(l.Family),
		Address:      prefixString(l.Address),
		Gateway:      addrString(l.Gateway),
		LeaseTimeNs:  int64(l.LeaseTime),
		ObtainedUnix: l.Obtained.Unix(),
		RenewAtNs:    int64(l.RenewAt),
		RebindAtNs:   int64(l.RebindAt),
		DomainSearch: append([]string(nil), l.DomainSearch...),
		ServerID:     addrString(l.serverID),
	}
	for _, d := range l.DNS {
		pl.DNS = append(pl.DNS, d.String())
	}
	if l.Family == AFInet6 {
		if !l.raGatewayExpiresAt.IsZero() {
			pl.RAGatewayExpiresUnix = l.raGatewayExpiresAt.Unix()
		}
		pl.RAGatewayPreference = l.raGatewayPreference
	}
	for _, r := range l.ClasslessRoutes {
		pr := persistedRoute{
			Destination: prefixString(r.Destination),
			Gateway:     addrString(r.Gateway),
		}
		if l.Family == AFInet6 {
			if exp, ok := l.raRouteExpires[leaseRouteKey(r)]; ok && !exp.IsZero() {
				pr.RAExpiresUnix = exp.Unix()
			}
		}
		pl.Routes = append(pl.Routes, pr)
	}
	if l.v6ServerDUID != nil {
		pl.ServerDUID = hex.EncodeToString(l.v6ServerDUID.ToBytes())
	}
	for _, pd := range pds {
		pl.PDs = append(pl.PDs, persistedPD{
			Prefix:       prefixString(pd.Prefix),
			PreferredNs:  int64(pd.PreferredLifetime),
			ValidNs:      int64(pd.ValidLifetime),
			ObtainedUnix: pd.Obtained.Unix(),
			RenewAtNs:    int64(pd.RenewAt),
			RebindAtNs:   int64(pd.RebindAt),
			Pinned:       pd.Pinned,
		})
	}
	return pl
}

func (pl persistedLease) toLease() (*Lease, []DelegatedPrefix, error) {
	if pl.Version != leaseStateVersion {
		return nil, nil, fmt.Errorf("lease-state version %d, want %d", pl.Version, leaseStateVersion)
	}
	lease := &Lease{
		Interface:    pl.Interface,
		Family:       AddressFamily(pl.Family),
		LeaseTime:    time.Duration(pl.LeaseTimeNs),
		Obtained:     time.Unix(pl.ObtainedUnix, 0),
		RenewAt:      time.Duration(pl.RenewAtNs),
		RebindAt:     time.Duration(pl.RebindAtNs),
		DomainSearch: append([]string(nil), pl.DomainSearch...),
	}
	if pl.Address != "" {
		p, err := netip.ParsePrefix(pl.Address)
		if err != nil {
			return nil, nil, err
		}
		lease.Address = p
	}
	if pl.Gateway != "" {
		a, err := netip.ParseAddr(pl.Gateway)
		if err != nil {
			return nil, nil, err
		}
		lease.Gateway = a
	}
	for _, s := range pl.DNS {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, nil, err
		}
		lease.DNS = append(lease.DNS, a)
	}
	if pl.RAGatewayExpiresUnix < 0 {
		return nil, nil, fmt.Errorf("negative ra_gateway_expires_unix %d", pl.RAGatewayExpiresUnix)
	}
	if lease.Family == AFInet6 && lease.Gateway.IsValid() && pl.RAGatewayExpiresUnix > 0 {
		lease.raGatewayExpiresAt = time.Unix(pl.RAGatewayExpiresUnix, 0)
		lease.raGatewayPreference = pl.RAGatewayPreference
	}
	seenRoutes := make(map[raRouteKey]struct{}, len(pl.Routes))
	droppedRoutes := 0
	for _, r := range pl.Routes {
		d, err := netip.ParsePrefix(r.Destination)
		if err != nil {
			return nil, nil, err
		}
		g, err := netip.ParseAddr(r.Gateway)
		if err != nil {
			return nil, nil, err
		}
		if r.RAExpiresUnix < 0 {
			return nil, nil, fmt.Errorf("negative ra_expires_unix %d for %s", r.RAExpiresUnix, r.Destination)
		}
		route := LeaseRoute{Destination: d.Masked(), Gateway: g.WithZone("")}
		key := leaseRouteKey(route)
		if _, dup := seenRoutes[key]; dup {
			continue
		}
		if lease.Family == AFInet6 && len(lease.ClasslessRoutes) >= maxRARoutesPerLease {
			droppedRoutes++
			continue
		}
		seenRoutes[key] = struct{}{}
		lease.ClasslessRoutes = append(lease.ClasslessRoutes, route)
		if lease.Family == AFInet6 && r.RAExpiresUnix > 0 {
			if lease.raRouteExpires == nil {
				lease.raRouteExpires = make(map[raRouteKey]time.Time)
			}
			lease.raRouteExpires[key] = time.Unix(r.RAExpiresUnix, 0)
		}
	}
	if droppedRoutes > 0 {
		slog.Warn("DHCPv6: capped persisted RA routes on load",
			"interface", pl.Interface, "limit", maxRARoutesPerLease, "dropped", droppedRoutes)
	}
	if pl.ServerID != "" {
		a, err := netip.ParseAddr(pl.ServerID)
		if err != nil {
			return nil, nil, err
		}
		lease.serverID = a
	}
	if pl.ServerDUID != "" {
		b, err := hex.DecodeString(pl.ServerDUID)
		if err != nil {
			return nil, nil, err
		}
		d, err := dhcpv6.DUIDFromBytes(b)
		if err != nil {
			return nil, nil, err
		}
		lease.v6ServerDUID = d
	}
	lease.leaseExpiryApplies = true
	var pds []DelegatedPrefix
	for _, pp := range pl.PDs {
		p, err := netip.ParsePrefix(pp.Prefix)
		if err != nil {
			return nil, nil, err
		}
		pds = append(pds, DelegatedPrefix{
			Interface:         pl.Interface,
			Prefix:            p,
			PreferredLifetime: time.Duration(pp.PreferredNs),
			ValidLifetime:     time.Duration(pp.ValidNs),
			Obtained:          time.Unix(pp.ObtainedUnix, 0),
			RenewAt:           time.Duration(pp.RenewAtNs),
			RebindAt:          time.Duration(pp.RebindAtNs),
			Pinned:            pp.Pinned,
		})
	}
	return lease, pds, nil
}

// persistLease durably stores the committed lease for key (DurableState,
// #1894). Called from commitLease / commitRouterAdvertisementState AFTER the
// in-memory store. Errors are logged, never returned as an error: a persist
// failure must not fail the commit or drop a live lease — the worst case
// degrades to the pre-#16566 restart behavior for that lease. Returns true iff
// no disk write was needed (m.stateDir == "") or the durable write succeeded,
// so callers only advance RA persisted-expiry watermarks after confirmed disk
// writes (#19360).
// Every committed lease is persisted, including address-less v6 leases.
func (m *Manager) persistLease(key clientKey, lease *Lease) bool {
	if lease == nil || m.stateDir == "" {
		return true
	}
	m.mu.Lock()
	if m.resetFenced {
		m.mu.Unlock()
		return false
	}
	var pds []DelegatedPrefix
	if key.family == AFInet6 {
		pds = append(pds, m.delegatedPDs[key.iface]...)
	}
	m.mu.Unlock()

	path, err := m.leaseStatePath(key.iface, key.family)
	if err != nil {
		slog.Warn("DHCP: lease-state path", "interface", key.iface, "err", err)
		return false
	}
	pl := lease.toPersisted(pds)
	pl.BootID = currentLeaseBootID()
	pl.MachineID = currentLeaseMachineID()
	if key.family == AFInet6 {
		if duidHex, ok := m.currentClientDUIDHex(key.iface, ""); ok {
			pl.ClientDUID = duidHex
		}
	}
	data, err := json.Marshal(pl)
	if err != nil {
		slog.Warn("DHCP: marshal lease state", "interface", key.iface, "err", err)
		return false
	}
	m.persistMu.RLock()
	defer m.persistMu.RUnlock()
	if m.persistFenced {
		return false
	}
	if err := fsatomic.MkdirAllDurable(m.stateDir, 0755); err != nil {
		slog.Warn("DHCP: lease-state mkdir", "interface", key.iface, "err", err)
		return false
	}
	if err := fsatomic.WriteFileDurable(path, data, 0644); err != nil {
		slog.Warn("DHCP: persist lease state failed (restart will re-acquire)",
			"interface", key.iface, "family", key.family, "err", err)
		return false
	}
	return true
}

// deletePersistedLease removes the durable lease state for key. Used on
// terminal teardown (expiry/NAK/finish/Renew deconfigure). Best-effort.
func (m *Manager) deletePersistedLease(key clientKey) {
	if m.stateDir == "" {
		return
	}
	path, err := m.leaseStatePath(key.iface, key.family)
	if err != nil {
		return
	}
	m.persistMu.RLock()
	defer m.persistMu.RUnlock()
	if m.persistFenced {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		slog.Warn("DHCP: remove lease state", "interface", key.iface, "err", err)
		return
	}
	if err == nil {
		_ = fsatomic.SyncDir(m.stateDir)
	}
}

// loadPersistedLease reads and validates one persisted lease. ok=false
// (with the file removed) when absent, corrupt, expired, or its deployment /
// client identity (boot ID, machine ID, or DHCPv6 client DUID) no longer
// matches; now is passed for testability.
func (m *Manager) loadPersistedLease(key clientKey, wantDUIDType string, now time.Time) (*Lease, []DelegatedPrefix, bool) {
	if m.stateDir == "" {
		return nil, nil, false
	}
	path, err := m.leaseStatePath(key.iface, key.family)
	if err != nil {
		return nil, nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, false
	}
	var pl persistedLease
	if err := json.Unmarshal(data, &pl); err != nil {
		slog.Warn("DHCP: discarding corrupt lease state", "interface", key.iface, "err", err)
		m.deletePersistedLease(key)
		return nil, nil, false
	}
	lease, pds, err := pl.toLease()
	if err != nil {
		slog.Warn("DHCP: discarding invalid lease state", "interface", key.iface, "err", err)
		m.deletePersistedLease(key)
		return nil, nil, false
	}
	if lease.Interface != key.iface || lease.Family != key.family {
		m.deletePersistedLease(key)
		return nil, nil, false
	}
	if lease.LeaseTime <= 0 && key.family != AFInet6 {
		m.deletePersistedLease(key)
		return nil, nil, false
	}
	// #19263: persisted leases are for same-boot graceful restart (#16566) and
	// must never cross a reboot, appliance machine-id rotation, or DHCPv6
	// client DUID reset/rotation. Address-less DHCPv6 leases (PD-only and
	// stateless) have no kernel address for kernelHasAddress to verify, so they
	// fail closed whenever boot identity or client DUID identity is missing,
	// unreadable, or changed.
	curBoot := currentLeaseBootID()
	if pl.BootID != "" {
		if curBoot == "" || pl.BootID != curBoot {
			slog.Info("DHCP: persisted lease boot ID mismatch, discarding",
				"interface", key.iface, "family", key.family)
			m.deletePersistedLease(key)
			return nil, nil, false
		}
	} else if !lease.Address.IsValid() {
		slog.Info("DHCP: address-less persisted lease missing boot ID, discarding",
			"interface", key.iface, "family", key.family)
		m.deletePersistedLease(key)
		return nil, nil, false
	}
	curMachine := currentLeaseMachineID()
	if pl.MachineID != "" {
		if curMachine == "" || pl.MachineID != curMachine {
			slog.Info("DHCP: persisted lease machine ID mismatch, discarding",
				"interface", key.iface, "family", key.family)
			m.deletePersistedLease(key)
			return nil, nil, false
		}
	} else if !lease.Address.IsValid() && curMachine != "" {
		slog.Info("DHCP: address-less persisted lease missing machine ID, discarding",
			"interface", key.iface, "family", key.family)
		m.deletePersistedLease(key)
		return nil, nil, false
	}
	if key.family == AFInet6 {
		curDUIDHex, hasCurDUID := m.currentClientDUIDHex(key.iface, wantDUIDType)
		if pl.ClientDUID != "" {
			if !hasCurDUID || curDUIDHex != pl.ClientDUID {
				slog.Info("DHCPv6: persisted lease client DUID mismatch, discarding",
					"interface", key.iface)
				m.deletePersistedLease(key)
				return nil, nil, false
			}
		} else if !lease.Address.IsValid() {
			slog.Info("DHCPv6: address-less persisted lease missing client DUID binding, discarding",
				"interface", key.iface)
			m.deletePersistedLease(key)
			return nil, nil, false
		}
	}
	// Expired finite leases are never re-adopted.
	if exp := lease.ExpiresAt(); !exp.IsZero() && !now.Before(exp) {
		m.deletePersistedLease(key)
		return nil, nil, false
	}
	lease.Obtained = anchorToMonotonic(lease.Obtained, now)
	if lease.Family == AFInet6 {
		hadGateway := lease.Gateway.IsValid()
		routeCountBefore := len(lease.ClasslessRoutes)
		synthesizedFallback := false
		if !lease.raGatewayExpiresAt.IsZero() {
			lease.raGatewayExpiresAt = anchorDeadlineToMonotonic(lease.raGatewayExpiresAt, now, maxRARouteLifetime)
		} else if lease.Gateway.IsValid() {
			// Legacy persisted IPv6 lease file without ra_gateway_expires_unix (#19360):
			// bound re-adopted RA gateway to maxRARouteLifetime so it still expires
			// cleanly after restart instead of surviving indefinitely.
			lease.raGatewayExpiresAt = now.Add(maxRARouteLifetime)
			synthesizedFallback = true
		}
		for _, route := range lease.ClasslessRoutes {
			rkey := leaseRouteKey(route)
			if exp, ok := lease.raRouteExpires[rkey]; ok && !exp.IsZero() {
				lease.raRouteExpires[rkey] = anchorDeadlineToMonotonic(exp, now, maxRARouteLifetime)
			} else {
				// Legacy persisted IPv6 lease file without ra_expires_unix (#19360):
				// bound re-adopted routes to maxRARouteLifetime so they still expire
				// cleanly after restart instead of surviving indefinitely.
				if lease.raRouteExpires == nil {
					lease.raRouteExpires = make(map[raRouteKey]time.Time, len(lease.ClasslessRoutes))
				}
				lease.raRouteExpires[rkey] = now.Add(maxRARouteLifetime)
				synthesizedFallback = true
			}
		}
		expireIPv6RouterState(lease, now)
		prunedOnLoad := (hadGateway && !lease.Gateway.IsValid()) || len(lease.ClasslessRoutes) != routeCountBefore
		lease.raPersistedGatewayExp = lease.raGatewayExpiresAt
		lease.raPersistedRouteExp = cloneRARouteExpiries(lease.raRouteExpires)
		if synthesizedFallback || prunedOnLoad || len(pl.Routes) != len(lease.ClasslessRoutes) {
			lease.raPersistDirty = true
		}
	}
	// Drop already-expired PDs.
	live := pds[:0]
	for _, pd := range pds {
		if !pd.Expired(now) {
			pd.Obtained = anchorToMonotonic(pd.Obtained, now)
			live = append(live, pd)
		}
	}
	return lease, live, true
}

// anchorToMonotonic attaches now's monotonic clock reading to a wall-only
// persisted timestamp while preserving its exact wall-clock instant, so
// subsequent NTP wall-clock steps do not skew lease or PD decay (#19523).
// If ts is ahead of now (pre-restart backward wall-clock step), elapsed age
// is clamped to 0 (returning now) so the monotonic deadline never inflates
// beyond the granted lifetime (matching anchoredRenewalDeadlines and
// RemainingLifetimes, #19283).
func anchorToMonotonic(ts, now time.Time) time.Time {
	if ts.IsZero() || !config.HasMonotonic(now) || config.HasMonotonic(ts) {
		return ts
	}
	elapsed := now.Sub(ts)
	if elapsed == math.MaxInt64 || elapsed == math.MinInt64 {
		return ts
	}
	if elapsed < 0 {
		return now
	}
	return now.Add(-elapsed)
}

// anchorDeadlineToMonotonic attaches now's monotonic clock reading to a
// wall-only persisted future deadline while clamping remaining lifetime to
// [0, maxRemaining] (#19360, #19523). Already-elapsed deadlines return now
// so expireIPv6RouterState prunes them immediately on load.
func anchorDeadlineToMonotonic(deadline, now time.Time, maxRemaining time.Duration) time.Time {
	if deadline.IsZero() {
		return time.Time{}
	}
	remaining := deadline.Sub(now)
	if remaining <= 0 {
		return now
	}
	if maxRemaining > 0 && remaining > maxRemaining {
		remaining = maxRemaining
	}
	return now.Add(remaining)
}

// kernelHasAddress reports whether the kernel still holds the lease
// address on ifaceName. Tests without a netlink handle (nlHandle==nil)
// or with the seam set report true so the re-adoption path is exercised
// without a live interface; production queries AddrList.
func (m *Manager) kernelHasAddress(ifaceName string, lease *Lease) bool {
	if lease == nil || !lease.Address.IsValid() {
		// Address-less (PD-only / stateless) leases need no kernel check.
		return true
	}
	if m.kernelHasAddressForTest != nil {
		return m.kernelHasAddressForTest(ifaceName, lease)
	}
	if m.nlHandle == nil {
		return true
	}
	link, err := m.nlHandle.LinkByName(ifaceName)
	if err != nil {
		return false
	}
	addrs, err := m.nlHandle.AddrList(link, 0)
	if err != nil {
		return false
	}
	want := lease.Address.Addr()
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		if got, ok := netip.AddrFromSlice(a.IPNet.IP); ok && got.Unmap() == want.Unmap() {
			return true
		}
	}
	return false
}

// loadVerifiedPersistedLease reads, validates, and kernel-verifies the
// persisted lease for key without mutating in-memory lease maps (#18989).
// On any validation or kernel-address failure the stale persisted file is
// removed so an expired or kernel-absent address is never resurrected.
// Callers install the returned lease atomically under m.mu via
// installAdoptedLeaseLocked after verifying preconditions (no running client,
// still desired, no concurrent lease).
func (m *Manager) loadVerifiedPersistedLease(key clientKey, wantDUIDType string) (*Lease, []DelegatedPrefix) {
	lease, pds, ok := m.loadPersistedLease(key, wantDUIDType, time.Now())
	if !ok {
		return nil, nil
	}
	if !m.kernelHasAddress(key.iface, lease) {
		slog.Info("DHCP: persisted lease address not in kernel, discarding",
			"interface", key.iface, "family", key.family, "address", lease.Address)
		m.deletePersistedLease(key)
		return nil, nil
	}
	return lease, pds
}

// installAdoptedLeaseLocked installs a verified persisted lease (+PDs for v6)
// into the in-memory maps ONLY if no lease is already present for key.
// Caller MUST hold m.mu. Returns true iff the lease was installed.
func (m *Manager) installAdoptedLeaseLocked(key clientKey, lease *Lease, pds []DelegatedPrefix) bool {
	if lease == nil || m.leases[key] != nil {
		return false
	}
	m.leases[key] = lease
	if key.family == AFInet6 {
		if len(pds) > 0 {
			m.delegatedPDs[key.iface] = pds
			m.clearDeprecatedForLiveLocked(key.iface, pds)
		} else {
			delete(m.delegatedPDs, key.iface)
		}
	}
	return true
}

type prunedOrphanLease struct {
	key   clientKey
	lease *Lease
}

// pruneOrphanLeasesLocked removes any in-memory lease or delegated-prefix
// record that has NO running client in m.clients and is either NOT in desired
// or already expired (#18989). This closes two aborting-apply gaps where
// AdoptPersistedLeases installed a lease before an early apply abort (before
// Reconcile/Start ever registered a client):
//   - a subsequent commit removes DHCP from that interface (without orphan
//     pruning, Reconcile only stops entries in m.clients and the stale lease
//     would remain in Leases() indefinitely), or
//   - the unstarted adopted lease expires before the next apply while DHCP
//     remains configured (without expiry pruning, applyMgmtVRFRoutes would
//     keep programming a route for an already-expired lease).
//
// Running clients in m.clients are never touched here (they own their own
// lifecycle and expiry timers). Caller MUST hold m.mu.
func (m *Manager) pruneOrphanLeasesLocked(desired map[clientKey]ClientSpec) []prunedOrphanLease {
	now := time.Now()
	var pruned []prunedOrphanLease
	for key, lease := range m.leases {
		if _, running := m.clients[key]; running {
			continue
		}
		expired := false
		if lease != nil {
			if exp := lease.ExpiresAt(); !exp.IsZero() && !now.Before(exp) {
				expired = true
			}
		}
		if _, ok := desired[key]; ok && !expired {
			continue
		}
		delete(m.leases, key)
		if key.family == AFInet6 {
			delete(m.delegatedPDs, key.iface)
		}
		pruned = append(pruned, prunedOrphanLease{key: key, lease: lease})
	}
	for iface := range m.delegatedPDs {
		k6 := clientKey{iface: iface, family: AFInet6}
		if _, running := m.clients[k6]; running {
			continue
		}
		if _, ok := desired[k6]; ok {
			continue
		}
		delete(m.delegatedPDs, iface)
	}
	for iface := range m.deprecatedPDs {
		k6 := clientKey{iface: iface, family: AFInet6}
		if _, running := m.clients[k6]; running {
			continue
		}
		if _, ok := desired[k6]; ok {
			continue
		}
		// #20382: keep unexpired deprecated PDs after client removal so RA
		// emits PreferredLifetime=0 until their bounded deprecation window
		// elapses; prune only entries already past expiry.
		m.pruneExpiredDeprecatedForIfaceLocked(iface, now)
		if len(m.deprecatedPDs[iface]) == 0 {
			m.stopDeprecatedPDPruneTimerLocked(iface)
		}
	}
	for iface := range m.adoptedV6RAOpts {
		k6 := clientKey{iface: iface, family: AFInet6}
		if _, ok := desired[k6]; !ok {
			delete(m.adoptedV6RAOpts, iface)
		}
	}
	return pruned
}

// cleanupPrunedOrphans completes the out-of-lock teardown (persisted-file
// removal and gateway-change notification) for orphan leases removed by
// pruneOrphanLeasesLocked.
func (m *Manager) cleanupPrunedOrphans(pruned []prunedOrphanLease) {
	if len(pruned) == 0 {
		return
	}
	gwChanged := false
	for _, p := range pruned {
		m.deletePersistedLease(p.key)
		if p.lease != nil && p.lease.Gateway.IsValid() {
			gwChanged = true
		}
	}
	if gwChanged {
		m.fireGatewayChange()
	}
}

// adoptedLease returns the lease Start already re-adopted for key (plus
// its PDs), so run loops can resume in the renewal cycle. Nil when no
// lease was adopted.
func (m *Manager) adoptedLease(key clientKey) (*Lease, []DelegatedPrefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lease := m.leases[key]
	if lease == nil {
		return nil, nil
	}
	var pds []DelegatedPrefix
	if key.family == AFInet6 {
		pds = append(pds, m.delegatedPDs[key.iface]...)
	}
	return lease, pds
}
