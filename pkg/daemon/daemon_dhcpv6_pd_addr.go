package daemon

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/vipstamp"
)

// Seams over netlink and wall clock so DHCPv6-PD LAN address reconciliation is
// deterministically testable without root (#19359). Production leaves these at
// vipstamp / netlink / time.Now.
var (
	pdAddrDumpFn        = vipstamp.Dump
	pdAddrAddFn         = vipstamp.AddDHCPv6PD
	pdAddrAdoptStaticFn = vipstamp.AdoptAsStatic
	pdAddrDelFn         = vipstamp.Del
	pdAddrLinkByNameFn  = netlink.LinkByName
	pdAddrLinkByIndexFn = netlink.LinkByIndex
	pdAddrTimeNowFn     = time.Now
)

// dhcpv6PDDesiredAddr represents one desired PD-derived IPv6 router address
// to install on a downstream update-router-advertisement netdev (#19359).
type dhcpv6PDDesiredAddr struct {
	Netdev    string
	Prefix    netip.Prefix // host address + sub-prefix length (e.g. 2600:1234:1000::1/64)
	SubPrefix netip.Prefix // masked sub-prefix (e.g. 2600:1234:1000::/64)
	ValidLft  uint32       // kernel IFA_CACHEINFO valid lifetime in seconds (0 = omit)
	PrefLft   uint32       // kernel IFA_CACHEINFO preferred lifetime in seconds
	Infinite  bool
}

type dhcpv6PDAddrKey struct {
	netdev string
	prefix netip.Prefix
}

type dhcpv6PDNetdevAddrKey struct {
	netdev string
	addr   netip.Addr
}

func overlapsAnyIPv6Prefix(p netip.Prefix, list []netip.Prefix) bool {
	for _, other := range list {
		if config.IPv6PrefixesOverlap(p, other) {
			return true
		}
	}
	return false
}

// dhcpv6PDAllowedBySafety reports whether delegatedPrefix (and optional derived
// subPrefix) passes the #10856 class/overlap policy or qualifies for a scoped
// #12533 pinned-prefix exception.
//
// Rejects /0 unconditionally before pin exemption, and when unpinned validates
// BOTH the delegated parent prefix and the derived sub-prefix against blocked
// classes and configured prefixes so a wide parent (e.g. 2000::/3 spanning
// documentation or configured space) cannot slip past because its first /64
// happens to be disjoint.
func dhcpv6PDAllowedBySafety(delegatedPrefix, subPrefix netip.Prefix, pinned bool, pins, protected []netip.Prefix) bool {
	if !delegatedPrefix.IsValid() || !delegatedPrefix.Addr().Is6() || delegatedPrefix.Addr().Is4In6() || delegatedPrefix.Bits() <= 0 {
		return false
	}
	maskedParent := delegatedPrefix.Masked()
	hasSub := subPrefix.IsValid()
	var maskedSub netip.Prefix
	if hasSub {
		if !subPrefix.Addr().Is6() || subPrefix.Addr().Is4In6() || subPrefix.Bits() <= 0 {
			return false
		}
		maskedSub = subPrefix.Masked()
	}
	pinExempt := pinned && config.PinnedDelegatedPrefixesCover(pins, maskedParent) &&
		(!hasSub || config.PinnedDelegatedPrefixesCover(pins, maskedSub))
	if pinExempt {
		return true
	}
	if config.DelegatedIPv6PrefixRefusalReason(maskedParent) != "" {
		return false
	}
	if overlapsAnyIPv6Prefix(maskedParent, protected) {
		return false
	}
	if hasSub {
		if config.DelegatedIPv6PrefixRefusalReason(maskedSub) != "" {
			return false
		}
		if overlapsAnyIPv6Prefix(maskedSub, protected) {
			return false
		}
	}
	return true
}

// isRAInterfaceDisabled reports whether the authored update-router-advertisement
// target interface or logical unit (or its local RETH physical member) is
// administratively disabled in cfg. Uses ResolveUnitRefByLinuxName so slash/dash
// cross-spellings and declared dotted interface names resolve identically to
// other config/runtime consumers (#19010).
func isRAInterfaceDisabled(cfg *config.Config, raIface string) bool {
	if cfg == nil || raIface == "" {
		return false
	}
	base, unitNum, validUnit := cfg.ResolveUnitRefByLinuxName(raIface)
	if ifc := cfg.Interfaces.Interfaces[base]; ifc != nil {
		if ifc.Disable {
			return true
		}
		if validUnit {
			if unit := ifc.Units[unitNum]; unit != nil && unit.Disable {
				return true
			}
		}
		if _, _, hasExplicit := strings.Cut(raIface, "."); !hasExplicit && len(ifc.Units) > 0 {
			allDisabled := true
			for _, u := range ifc.Units {
				if u == nil || !u.Disable {
					allDisabled = false
					break
				}
			}
			if allDisabled {
				return true
			}
		}
	}
	if phys := cfg.ResolveReth(base); phys != "" && phys != base {
		if physIfc := cfg.Interfaces.Interfaces[phys]; physIfc != nil && physIfc.Disable {
			return true
		}
	}
	return false
}

// configuredPDTargetsInConfig returns the set of active (wanLeaseKey, raNetdev)
// pairs configured via enabled `update-router-advertisement` stanzas in cfg.
// Filtering desiredDHCPv6PDAddresses against this set ensures that a commit
// removing `update-router-advertisement` withdraws the PD LAN address on the
// first pass after applyDataplaneAndHACore instead of flapping before
// reconcileDHCPClients runs at the end of applyServicesReconcile.
func configuredPDTargetsInConfig(cfg *config.Config) map[string]map[string]bool {
	if cfg == nil {
		return nil
	}
	var out map[string]map[string]bool
	for ifName, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil || ifc.Disable {
			continue
		}
		for _, unit := range ifc.Units {
			if unit == nil || unit.Disable || unit.DHCPv6Client == nil || unit.DHCPv6Client.UpdateRAInterface == "" {
				continue
			}
			wanKey := config.DHCPLeaseIfName(ifName, unit)
			raNetdev := cfg.ResolveKernelIfName(unit.DHCPv6Client.UpdateRAInterface)
			if wanKey == "" || raNetdev == "" {
				continue
			}
			if out == nil {
				out = make(map[string]map[string]bool)
			}
			if out[wanKey] == nil {
				out[wanKey] = make(map[string]bool)
			}
			out[wanKey][raNetdev] = true
		}
	}
	return out
}

// configuredIPv6PrefixesByNetdev collects every statically configured IPv6
// prefix on enabled interface units, keyed by resolved Linux netdev name.
// Used to avoid installing (or later deleting) a dynamic PD LAN address when
// the operator already configured a static IPv6 address in the same sub-prefix
// under a #12533 pinned-prefix exception.
func configuredIPv6PrefixesByNetdev(cfg *config.Config) map[string][]netip.Prefix {
	if cfg == nil {
		return nil
	}
	out := make(map[string][]netip.Prefix)
	for ifName, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil || ifc.Disable || ifc.RedundantParent != "" {
			continue
		}
		for unitNum, unit := range ifc.Units {
			if unit == nil || unit.Disable || len(unit.Addresses) == 0 {
				continue
			}
			netdev := cfg.ResolveKernelIfName(fmt.Sprintf("%s.%d", ifName, unitNum))
			if netdev == "" {
				continue
			}
			for _, raw := range unit.Addresses {
				p, err := netip.ParsePrefix(raw)
				if err != nil {
					addr, aerr := netip.ParseAddr(raw)
					if aerr != nil || !addr.Is6() || addr.Is4In6() {
						continue
					}
					p = netip.PrefixFrom(addr, 128)
				}
				if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() {
					continue
				}
				out[netdev] = append(out[netdev], p.Masked())
			}
		}
	}
	return out
}

// pdDesiredCandidateWins reports whether cand should replace prev when two
// delegations derive the same IPv6 host address on the same netdev.
// Deterministic tie-break: longest prefix length first, then longest lifetime
// (infinite > permanent/0 > larger finite ValidLft).
func pdDesiredCandidateWins(cand, prev dhcpv6PDDesiredAddr) bool {
	if cand.Prefix.Bits() != prev.Prefix.Bits() {
		return cand.Prefix.Bits() > prev.Prefix.Bits()
	}
	if prev.Infinite != cand.Infinite {
		return cand.Infinite
	}
	if prev.Infinite {
		return false
	}
	if prev.ValidLft == 0 && cand.ValidLft != 0 {
		return false
	}
	if cand.ValidLft == 0 && prev.ValidLft != 0 {
		return true
	}
	return cand.ValidLft > prev.ValidLft
}

// desiredDHCPv6PDAddresses is the pure planner that maps live DHCPv6-PD RA
// mappings to the desired PD-derived IPv6 router addresses on downstream LAN
// netdevs (#19359).
//
// Invariants enforced:
//   - Only live, non-expired delegated prefixes matching an enabled
//     update-router-advertisement target in cfg with a valid non-/0 sub-prefix
//     produce an address (`::1/<subLen>` for `<128`, or `/128` for `/128`).
//   - Enforces the same #10856 class/overlap and #12533 pinned-prefix gates as
//     the decoder and RA sender across BOTH parent and derived sub-prefix.
//   - Skips disabled interfaces/units.
//   - In cluster mode, enforces the exact same RG ownership and peer-slot gates
//     as clusterRAConfigSets: standby nodes never install active PD LAN
//     addresses on RG-owned RETH interfaces, while local non-RG interfaces stay
//     active on their owning node.
//   - Skips installing a dynamic address when the target netdev already carries
//     a statically configured IPv6 prefix overlapping the sub-prefix (e.g. under
//     a #12533 pinned-prefix), preserving operator static ownership.
//   - Deduplicates by (netdev, addr) so conflicting prefix lengths for the same
//     IPv6 host address on one netdev resolve deterministically.
func desiredDHCPv6PDAddresses(
	cfg *config.Config,
	livePDs []dhcp.PDRAMapping,
	pinsFor func(string) []netip.Prefix,
	masters map[int]bool,
	now time.Time,
) []dhcpv6PDDesiredAddr {
	if cfg == nil || len(livePDs) == 0 {
		return nil
	}
	configuredTargets := configuredPDTargetsInConfig(cfg)
	if len(configuredTargets) == 0 {
		return nil
	}
	protectedPD := config.ConfiguredIPv6Prefixes(cfg)
	configuredByNetdev := configuredIPv6PrefixesByNetdev(cfg)

	isCluster := cfg.Chassis.Cluster != nil
	var ownedIfaces, rgScopedIfaces map[string]bool
	localNodeID := -1
	if isCluster {
		localNodeID = cfg.Chassis.Cluster.NodeID
		ownedIfaces = make(map[string]bool)
		rgScopedIfaces = make(map[string]bool)
		for _, name := range rethInterfacesMatchingRG(cfg, func(rgID int) bool { return masters[rgID] }) {
			ownedIfaces[name] = true
		}
		for _, name := range rethInterfacesMatchingRG(cfg, func(int) bool { return true }) {
			rgScopedIfaces[name] = true
		}
	}

	byAddr := make(map[dhcpv6PDNetdevAddrKey]dhcpv6PDDesiredAddr)
	for _, mapping := range livePDs {
		if mapping.RAIface == "" {
			continue
		}
		if mapping.ValidLifetime > 0 && !mapping.Obtained.IsZero() {
			if _, remValid := mapping.RemainingLifetimes(now); remValid <= 0 {
				continue
			}
		}
		subPrefix := dhcp.DeriveSubPrefix(mapping.Prefix, mapping.SubPrefLen)
		if !subPrefix.IsValid() || !subPrefix.Addr().Is6() || subPrefix.Addr().Is4In6() {
			continue
		}
		var pins []netip.Prefix
		if pinsFor != nil {
			pins = pinsFor(mapping.Interface)
		}
		if !dhcpv6PDAllowedBySafety(mapping.Prefix, subPrefix, mapping.Pinned, pins, protectedPD) {
			continue
		}
		if isRAInterfaceDisabled(cfg, mapping.RAIface) {
			continue
		}
		netdev := cfg.ResolveKernelIfName(mapping.RAIface)
		if netdev == "" || !configuredTargets[mapping.Interface][netdev] {
			continue
		}
		if isCluster {
			if !rgScopedIfaces[netdev] && isPeerSlotInterface16685(stripUntaggedUnitSuffix(netdev), localNodeID) {
				continue
			}
			if rgScopedIfaces[netdev] && !ownedIfaces[netdev] {
				continue
			}
		}
		maskedSub := subPrefix.Masked()
		if overlapsAnyIPv6Prefix(maskedSub, configuredByNetdev[netdev]) {
			continue
		}
		addrPrefix := dhcp.DeriveSubPrefixAddress(maskedSub)
		if !addrPrefix.IsValid() {
			continue
		}
		validLft, prefLft := mapping.KernelAddrLifetimes(now)
		cand := dhcpv6PDDesiredAddr{
			Netdev:    netdev,
			Prefix:    addrPrefix,
			SubPrefix: maskedSub,
			ValidLft:  validLft,
			PrefLft:   prefLft,
			Infinite:  validLft == ^uint32(0),
		}
		key := dhcpv6PDNetdevAddrKey{netdev: netdev, addr: addrPrefix.Addr().Unmap()}
		if prev, exists := byAddr[key]; exists && !pdDesiredCandidateWins(cand, prev) {
			continue
		}
		byAddr[key] = cand
	}

	if len(byAddr) == 0 {
		return nil
	}
	out := make([]dhcpv6PDDesiredAddr, 0, len(byAddr))
	for _, entry := range byAddr {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Netdev != out[j].Netdev {
			return out[i].Netdev < out[j].Netdev
		}
		return out[i].Prefix.String() < out[j].Prefix.String()
	})
	return out
}

// dhcpv6PDReconcilePlan is the pure diff between desired PD LAN addresses and
// live kernel IPv6 address rows.
type dhcpv6PDReconcilePlan struct {
	Add             []dhcpv6PDDesiredAddr
	Refresh         []dhcpv6PDDesiredAddr
	Del             []vipstamp.Row
	AdoptStatic     []vipstamp.Row
	ForeignConflict []dhcpv6PDDesiredAddr
	DelNetdev       map[string]bool
}

// planDHCPv6PDAddrReconcile computes exclusive adds, in-place lifetime
// refreshes, static-takeover handovers, foreign-collision skips, and deletes.
//
// Invariants:
//   - Only kernel rows carrying vipstamp.ProtoDHCPv6PD are eligible for
//     deletion or static handover; static addresses, direct-VIP rows
//     (Proto 0xbf), VRRP VIPs, link-locals, and WAN DHCP leases are never
//     deleted or overwritten.
//   - If a ProtoDHCPv6PD row leaves desired AND now matches a configured static
//     address on its netdev (`configured[netdev][identity]`), it is scheduled
//     in AdoptStatic (in-place replace to IFA_PROTO=0, permanent lifetimes)
//     instead of Del so the operator's static address survives without expiry
//     or traffic drop.
//   - If any non-ProtoDHCPv6PD IPv6 row already occupies (netdev, addr), the
//     desired entry is placed in ForeignConflict rather than Add so a foreign,
//     manual, VRRP, or direct-VIP address is preserved fail-safely.
func planDHCPv6PDAddrReconcile(
	desired []dhcpv6PDDesiredAddr,
	rows []resolvedAddrRow,
	configured map[string]map[string]bool,
) dhcpv6PDReconcilePlan {
	desiredByKey := make(map[dhcpv6PDAddrKey]dhcpv6PDDesiredAddr, len(desired))
	for _, d := range desired {
		desiredByKey[dhcpv6PDAddrKey{netdev: d.Netdev, prefix: d.Prefix}] = d
	}

	stampedPresent := make(map[dhcpv6PDAddrKey]bool)
	foreignPresent := make(map[dhcpv6PDNetdevAddrKey]bool)
	var plan dhcpv6PDReconcilePlan
	for _, r := range rows {
		if r.Netdev == "" || !r.Prefix.IsValid() || !r.Prefix.Addr().Is6() {
			continue
		}
		if !r.DHCPv6PDStamped() {
			foreignPresent[dhcpv6PDNetdevAddrKey{netdev: r.Netdev, addr: r.Prefix.Addr().Unmap()}] = true
			continue
		}
		key := dhcpv6PDAddrKey{netdev: r.Netdev, prefix: r.Prefix}
		if _, wanted := desiredByKey[key]; wanted {
			stampedPresent[key] = true
			continue
		}
		if configured != nil && configured[r.Netdev][r.Identity()] {
			plan.AdoptStatic = append(plan.AdoptStatic, r.Row)
			continue
		}
		plan.Del = append(plan.Del, r.Row)
		if plan.DelNetdev == nil {
			plan.DelNetdev = make(map[string]bool)
		}
		plan.DelNetdev[r.Netdev] = true
	}

	for _, d := range desired {
		key := dhcpv6PDAddrKey{netdev: d.Netdev, prefix: d.Prefix}
		if stampedPresent[key] {
			if d.ValidLft > 0 || d.PrefLft > 0 {
				plan.Refresh = append(plan.Refresh, d)
			}
			continue
		}
		if foreignPresent[dhcpv6PDNetdevAddrKey{netdev: d.Netdev, addr: d.Prefix.Addr().Unmap()}] {
			plan.ForeignConflict = append(plan.ForeignConflict, d)
			continue
		}
		plan.Add = append(plan.Add, d)
	}
	return plan
}

// nonRethStaticAddressIdentitiesByNetdev returns cfg.AddressIdentitiesByNetdev()
// with all RG-scoped RETH netdevs excluded (#19359). Static IFA_PROTO=0 handover
// (AdoptAsStatic) applies ONLY to non-RETH static interfaces owned by
// reconcileInterfaceAddresses; RETH VIPs are strictly owned by direct-VIP (0xbf)
// or VRRP on the active RG owner, so a stale 0xbe row on a RETH netdev must
// always be deleted (plan.Del) rather than promoted into a permanent unstamped
// address on a standby node.
func nonRethStaticAddressIdentitiesByNetdev(cfg *config.Config) map[string]map[string]bool {
	if cfg == nil {
		return nil
	}
	configured := cfg.AddressIdentitiesByNetdev()
	if len(configured) == 0 {
		return configured
	}
	for _, name := range rethInterfacesMatchingRG(cfg, func(int) bool { return true }) {
		delete(configured, name)
	}
	return configured
}

// reconcileDHCPv6PDAddresses converges kernel ProtoDHCPv6PD-stamped IPv6 router
// addresses on update-router-advertisement netdevs to the current live PD set
// and HA RG ownership (#19359).
//
// Returns converged=true when every planned operation succeeded (or nothing was
// owed), and converged=false on any transient dump/link/netlink failure so
// callers (reconcileClusterRAServices / reconcileStandaloneRAServices) keep
// their digest unlatched and retry automatically.
func (d *Daemon) reconcileDHCPv6PDAddresses(cfg *config.Config) (converged bool) {
	if d == nil || cfg == nil || d.opts.NoDataplane || d.inBootstrap() || d.isResetting() || d.directVIPShuttingDown.Load() {
		return true
	}
	if d.dhcp == nil && !d.pdAddrActive.Load() && !d.pdAddrDirty.Load() {
		return true
	}

	d.pdAddrReconcileMu.Lock()
	defer d.pdAddrReconcileMu.Unlock()

	// Re-check lifecycle latches under pdAddrReconcileMu to close shutdown /
	// bootstrap / reset TOCTOU races with removeDHCPv6PDAddressesForRG.
	if d.inBootstrap() || d.isResetting() || d.directVIPShuttingDown.Load() {
		return true
	}

	var livePDs []dhcp.PDRAMapping
	var pinsFor func(string) []netip.Prefix
	if d.dhcp != nil {
		livePDs = d.dhcp.DelegatedPrefixesForRA()
		pinsFor = d.dhcp.PinnedPrefixesForRA
	}
	masters := d.snapshotRethMasterState()
	desired := desiredDHCPv6PDAddresses(cfg, livePDs, pinsFor, masters, pdAddrTimeNowFn())

	// Fast path: once post-boot cleanup has verified no leftover ProtoDHCPv6PD
	// rows remain and nothing is desired, tracked active, or dirty from a prior
	// failed reconcile, skip netlink I/O.
	if len(desired) == 0 && !d.pdAddrActive.Load() && d.pdAddrBootCleaned.Load() && !d.pdAddrDirty.Load() {
		return true
	}

	rawRows, err := pdAddrDumpFn()
	if err != nil {
		d.pdAddrDirty.Store(true)
		slog.Warn("dhcpv6-pd: address ownership dump failed; skipping PD LAN address reconcile", "err", err)
		return false
	}
	d.pdAddrBootCleaned.Store(true)

	idxToName := make(map[int]string)
	var resolved []resolvedAddrRow
	stampedCount := 0
	unresolvedStamped := false
	for _, r := range rawRows {
		if !r.Prefix.IsValid() || !r.Prefix.Addr().Is6() {
			continue
		}
		if r.DHCPv6PDStamped() {
			stampedCount++
		}
		name, ok := idxToName[r.LinkIndex]
		if !ok {
			if link, lerr := pdAddrLinkByIndexFn(r.LinkIndex); lerr == nil && link != nil && link.Attrs() != nil {
				name = link.Attrs().Name
			}
			idxToName[r.LinkIndex] = name
		}
		if r.DHCPv6PDStamped() && name == "" {
			// #19762: do not blindly delete an unidentified row, and do not
			// report converged=true while a stamped PD row could not be
			// resolved to a netdev — keep retry debt open until the lookup
			// recovers or the link disappears from the dump.
			unresolvedStamped = true
			slog.Warn("dhcpv6-pd: failed to resolve link name for stamped PD LAN address; deferring withdrawal",
				"ifindex", r.LinkIndex, "addr", r.Prefix.String())
		}
		resolved = append(resolved, resolvedAddrRow{Row: r, Netdev: name})
	}

	plan := planDHCPv6PDAddrReconcile(desired, resolved, nonRethStaticAddressIdentitiesByNetdev(cfg))
	changedNetdevs := make(map[string]bool)
	remainingStamped := stampedCount
	converged = !unresolvedStamped

	for _, conflict := range plan.ForeignConflict {
		slog.Warn("dhcpv6-pd: preserving existing non-PD address occupying target LAN IP",
			"iface", conflict.Netdev, "addr", conflict.Prefix.String())
	}

	for _, adopt := range plan.AdoptStatic {
		if err := pdAddrAdoptStaticFn(adopt.LinkIndex, adopt.Prefix); err != nil {
			if vipstamp.GoneErr(err) {
				remainingStamped--
				continue
			}
			converged = false
			slog.Warn("dhcpv6-pd: failed to hand PD LAN address over to static config",
				"ifindex", adopt.LinkIndex, "addr", adopt.Prefix.String(), "err", err)
			continue
		}
		remainingStamped--
		if name := idxToName[adopt.LinkIndex]; name != "" {
			slog.Info("dhcpv6-pd: handed PD LAN address over to static config (cleared stamp, set permanent lifetimes)",
				"iface", name, "addr", adopt.Prefix.String())
		}
	}

	for _, del := range plan.Del {
		if err := pdAddrDelFn(del); err != nil && !vipstamp.GoneErr(err) {
			converged = false
			slog.Warn("dhcpv6-pd: failed to remove stale PD LAN address",
				"ifindex", del.LinkIndex, "addr", del.Prefix.String(), "err", err)
			continue
		}
		remainingStamped--
		if name := idxToName[del.LinkIndex]; name != "" {
			changedNetdevs[name] = true
			slog.Info("dhcpv6-pd: removed withdrawn/inactive PD LAN address",
				"iface", name, "addr", del.Prefix.String())
		}
	}

	linkByName := make(map[string]int)
	lookupIndex := func(netdev string) (int, bool) {
		if idx, ok := linkByName[netdev]; ok {
			return idx, idx > 0
		}
		link, lerr := pdAddrLinkByNameFn(netdev)
		if lerr != nil || link == nil || link.Attrs() == nil {
			linkByName[netdev] = 0
			return 0, false
		}
		idx := link.Attrs().Index
		linkByName[netdev] = idx
		return idx, idx > 0
	}

	for _, add := range plan.Add {
		idx, ok := lookupIndex(add.Netdev)
		if !ok {
			converged = false
			slog.Warn("dhcpv6-pd: target RA interface not found for PD LAN address",
				"iface", add.Netdev, "addr", add.Prefix.String())
			continue
		}
		// Exclusive create (replace=false -> NLM_F_CREATE|NLM_F_EXCL) so a
		// racing foreign/VRRP/direct-VIP address fails with EEXIST instead of
		// having its IFA_PROTO overwritten to ProtoDHCPv6PD.
		if err := pdAddrAddFn(idx, add.Prefix, add.ValidLft, add.PrefLft, false); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				slog.Warn("dhcpv6-pd: target LAN address already exists on kernel; preserving existing owner",
					"iface", add.Netdev, "addr", add.Prefix.String())
				continue
			}
			converged = false
			slog.Warn("dhcpv6-pd: failed to install PD LAN address",
				"iface", add.Netdev, "addr", add.Prefix.String(), "err", err)
			continue
		}
		remainingStamped++
		changedNetdevs[add.Netdev] = true
		slog.Info("dhcpv6-pd: installed PD-derived LAN address",
			"iface", add.Netdev, "addr", add.Prefix.String(),
			"valid_lft", add.ValidLft, "pref_lft", add.PrefLft)
	}

	for _, ref := range plan.Refresh {
		idx, ok := lookupIndex(ref.Netdev)
		if !ok {
			converged = false
			slog.Warn("dhcpv6-pd: target RA interface not found for PD LAN lifetime refresh",
				"iface", ref.Netdev, "addr", ref.Prefix.String())
			continue
		}
		// In-place replace (replace=true -> NLM_F_CREATE|NLM_F_REPLACE) strictly
		// on rows already proved ProtoDHCPv6PD-stamped in the dump above.
		if err := pdAddrAddFn(idx, ref.Prefix, ref.ValidLft, ref.PrefLft, true); err != nil {
			converged = false
			slog.Warn("dhcpv6-pd: failed to refresh PD LAN address lifetimes",
				"iface", ref.Netdev, "addr", ref.Prefix.String(), "err", err)
		}
	}

	d.pdAddrActive.Store(len(desired) > 0 || remainingStamped > 0)
	d.pdAddrDirty.Store(!converged)
	if len(changedNetdevs) > 0 {
		// #20001: any added or removed PD LAN address changes the set of local
		// destination addresses covered by inet xpf_hostinbound. Record the
		// change so callers outside applySem/raReconcileMu rebuild host-inbound
		// rules from a fresh kernel snapshot and retry on failure.
		d.pdHostInboundSeq.Add(1)
	}
	d.queueDHCPv6PDSnapshotRefresh(cfg, changedNetdevs)
	return converged
}

// pdHostInboundNeedsRefresh reports whether a PD LAN address change has not
// yet been covered by a subsequent successful applyHostInboundFilter (#20001).
func (d *Daemon) pdHostInboundNeedsRefresh() bool {
	if d == nil {
		return false
	}
	return d.pdHostInboundSeq.Load() > d.pdHostInboundAppliedSeq.Load()
}

// markPDHostInboundApplied advances pdHostInboundAppliedSeq monotonically to
// seq after applyHostInboundFilterWithOverlay succeeds (#20001).
func (d *Daemon) markPDHostInboundApplied(seq uint64) {
	if d == nil || seq == 0 {
		return
	}
	for {
		cur := d.pdHostInboundAppliedSeq.Load()
		if cur >= seq {
			return
		}
		if d.pdHostInboundAppliedSeq.CompareAndSwap(cur, seq) {
			return
		}
	}
}

// reconcilePDHostInboundHeld rebuilds inet xpf_hostinbound when
// reconcileDHCPv6PDAddresses added or removed a PD LAN address (#20001).
// Callers MUST already hold applySem and MUST NOT hold raReconcileMu or
// pdAddrReconcileMu (lock order: applySem -> raReconcileMu -> pdAddrReconcileMu).
func (d *Daemon) reconcilePDHostInboundHeld(cfg *config.Config, reason string) bool {
	if d == nil || cfg == nil || d.opts.NoDataplane {
		return true
	}
	if !d.pdHostInboundNeedsRefresh() {
		return true
	}
	beginHostAuthAuthority14969()
	if err := d.applyHostInboundFilter(cfg); err != nil {
		slog.Warn("dhcpv6-pd: failed to rebuild host-inbound filter after PD LAN address change; will retry",
			"reason", reason, "err", err)
		return false
	}
	return true
}

// reconcilePDHostInbound rebuilds inet xpf_hostinbound under applySem whenever
// reconcileDHCPv6PDAddresses added or removed a PD LAN address outside an
// applySem-held path (e.g. HA RG promotion or periodic cluster RA reconcile,
// #20001). Callers MUST NOT hold applySem, raReconcileMu, or pdAddrReconcileMu.
func (d *Daemon) reconcilePDHostInbound(reason string) bool {
	if d == nil || d.store == nil || d.opts.NoDataplane || !d.hasApplyLock() {
		return true
	}
	if !d.pdHostInboundNeedsRefresh() {
		return true
	}
	permit, ok := d.acquireApplyForBackground(d.applyCancelCtx(), applyBgOpts{
		who:             "reconcilePDHostInbound",
		retestFence:     true,
		retestBootstrap: true,
		retestReset:     true,
		retestCtx:       true,
	})
	if !ok {
		return false
	}
	defer permit.Release()
	return d.reconcilePDHostInboundHeld(d.store.ActiveConfig(), reason)
}

// removeDHCPv6PDAddressesForRG removes any ProtoDHCPv6PD-stamped IPv6 addresses
// on RETH interfaces belonging to rgID during cluster shutdown teardown (#19359).
// Runs outside directVIPMu (takes only leaf pdAddrReconcileMu). The fast-path
// skip requires BOTH !pdAddrActive AND pdAddrBootCleaned so a pre-first-
// reconcile shutdown still sweeps any inherited 0xbe rows from a prior crash.
func (d *Daemon) removeDHCPv6PDAddressesForRG(rgID int) {
	if d == nil || d.store == nil || d.opts.NoDataplane {
		return
	}
	if !d.pdAddrActive.Load() && d.pdAddrBootCleaned.Load() {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	rgIfaces := make(map[string]bool)
	for _, name := range rethInterfacesForRG(cfg, rgID) {
		rgIfaces[name] = true
	}
	if len(rgIfaces) == 0 {
		return
	}

	d.pdAddrReconcileMu.Lock()
	defer d.pdAddrReconcileMu.Unlock()

	if !d.pdAddrActive.Load() && d.pdAddrBootCleaned.Load() {
		return
	}
	rawRows, err := pdAddrDumpFn()
	if err != nil {
		return
	}
	d.pdAddrBootCleaned.Store(true)

	idxToName := make(map[int]string)
	remainingStamped := 0
	for _, r := range rawRows {
		if !r.DHCPv6PDStamped() {
			continue
		}
		remainingStamped++
		name, ok := idxToName[r.LinkIndex]
		if !ok {
			if link, lerr := pdAddrLinkByIndexFn(r.LinkIndex); lerr == nil && link != nil && link.Attrs() != nil {
				name = link.Attrs().Name
			}
			idxToName[r.LinkIndex] = name
		}
		if !rgIfaces[name] {
			continue
		}
		if err := pdAddrDelFn(r); err != nil && !vipstamp.GoneErr(err) {
			slog.Warn("dhcpv6-pd: failed to remove RG PD LAN address on shutdown",
				"rg", rgID, "iface", name, "addr", r.Prefix.String(), "err", err)
		} else {
			remainingStamped--
			slog.Info("dhcpv6-pd: removed RG PD LAN address on shutdown",
				"rg", rgID, "iface", name, "addr", r.Prefix.String())
		}
	}
	d.pdAddrActive.Store(remainingStamped > 0)
}

// queueDHCPv6PDSnapshotRefresh wakes the debounced interface-link snapshot
// refresher whenever a PD LAN address was added or removed so the userspace
// dataplane republishes the updated interface addresses and connected /64 route.
func (d *Daemon) queueDHCPv6PDSnapshotRefresh(cfg *config.Config, changed map[string]bool) {
	if len(changed) == 0 {
		return
	}
	wake := d.interfaceLinkRefreshWake.Load()
	if wake == nil || *wake == nil {
		return
	}
	netdevs := make([]string, 0, len(changed))
	for netdev := range changed {
		netdevs = append(netdevs, netdev)
	}
	sort.Strings(netdevs)
	for _, netdev := range netdevs {
		if dpuserspace.ConfiguredInterfaceLinkName(cfg, netdev) {
			wakeInterfaceLinkSnapshotFn(*wake, netdev)
		}
	}
}

func (d *Daemon) dhcpPDCount() int {
	if d == nil || d.dhcp == nil {
		return 0
	}
	return len(d.dhcp.DelegatedPrefixes())
}
