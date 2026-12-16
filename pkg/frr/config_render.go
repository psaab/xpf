// config_render.go holds the non-protocol FRR config rendering helpers:
//
//   - generateInterfaceSettings: per-interface bandwidth + point-to-point hints
//     emitted before protocol config so OSPF auto-cost picks up bandwidth.
//   - generateStaticRoute:       per-prefix `ip route` / `ipv6 route` emission
//     with RETH name translation and IPv6 next-hop
//     interface resolution.
//   - renderGenerateRoutes:      blackhole static routes for `generate` routes.
//   - renderDHCPDefaults:        DHCP-learned default routes (AD 200), with
//     suppression when explicit static defaults exist.
//   - renderClusterModeDefaults: cluster-mode blackhole defaults (AD 250).
//   - resolveECMP:               forwarding-table export policy → ecmpMaxPaths
//     and (side effect) fc.ConsistentHash.
package frr

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
)

var errFRRRIBInventoryIncomplete = errors.New("incomplete same-table RIB inventory")

// DeclaredNetdevsForConfig builds the authored-interface → kernel-device map
// consumed by static-route rendering. In addition to interface declarations,
// it resolves every static-route interface reference and VPN bind spelling
// through Config.SecureTunnelUnitNetdev. That resolver must see the authored
// bind-interface because a bare st0 and explicit st0.0 can derive one if_id
// under different device names (#9942).
//
// Both daemon and standalone CLI FRR assembly paths use this constructor so
// their managed sections cannot disagree about secure-tunnel route devices.
func DeclaredNetdevsForConfig(cfg *config.Config, inferredIPv6 map[string]map[string]string) map[string]string {
	declared := make(map[string]string)
	if cfg == nil {
		return declared
	}
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		linuxName := config.LinuxIfName(name)
		declared[name] = linuxName
		declared[linuxName] = linuxName
	}

	refs := make([]string, 0)
	appendRouteIfaces := func(routes []*config.StaticRoute) {
		for _, sr := range routes {
			if sr == nil {
				continue
			}
			for _, nh := range sr.NextHops {
				if nh.Interface != "" {
					refs = append(refs, nh.Interface)
				}
			}
		}
	}
	appendRouteIfaces(cfg.RoutingOptions.StaticRoutes)
	appendRouteIfaces(cfg.RoutingOptions.Inet6StaticRoutes)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		appendRouteIfaces(ri.StaticRoutes)
		appendRouteIfaces(ri.Inet6StaticRoutes)
	}
	for _, byGateway := range inferredIPv6 {
		for _, iface := range byGateway {
			if iface != "" {
				refs = append(refs, iface)
			}
		}
	}
	for _, vpn := range cfg.Security.IPsec.VPNs {
		if vpn != nil && vpn.BindInterface != "" {
			refs = append(refs, vpn.BindInterface)
		}
	}
	addSecureTunnelNetdevs(declared, refs, cfg.SecureTunnelUnitNetdev)
	return declared
}

// addSecureTunnelNetdevs installs resolver results under both authored and
// Linux spellings. A map entry is added only when the config owns the secure
// tunnel reference, preserving ordinary interfaces' legacy `.0` behavior.
func addSecureTunnelNetdevs(declared map[string]string, refs []string, resolve func(string) (string, bool)) {
	if declared == nil || resolve == nil {
		return
	}
	seen := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if ref == "" {
			continue
		}
		if _, ok := seen[ref]; ok {
			continue
		}
		seen[ref] = struct{}{}
		dev, ok := resolve(ref)
		if !ok || dev == "" {
			continue
		}
		declared[ref] = dev
		declared[config.LinuxIfName(ref)] = dev
		declared[dev] = dev
	}
}

// generateInterfaceSettings emits FRR interface blocks for bandwidth and
// point-to-point network type. These are emitted before protocol config so
// OSPF auto-cost picks up the correct bandwidth.
func (m *Manager) generateInterfaceSettings(fc *FullConfig) string {
	if len(fc.InterfaceBandwidths) == 0 && len(fc.InterfacePointToPoint) == 0 {
		return ""
	}

	// Build the explicit-network-type set from OSPF fragments that survive the
	// same first-area rule as protocol rendering — across the global OSPF
	// config and every routing instance (#14138: an explicit type authored
	// only under a VRF instance is the same authority and must suppress the
	// generated point-to-point line). Equivalent-area fragments union their
	// settings; later fragments assigned to another area are dropped and
	// must not suppress the generated point-to-point line.
	ospfNetworkType := make(map[string]bool)
	collectNetworkTypes := func(ospf *config.OSPFConfig) {
		if ospf == nil || ospf.Disable {
			return
		}
		rendered, _, _ := collectOSPFv2Interfaces19255(ospf, false)
		for name, state := range rendered {
			if state.settings.NetworkType != "" {
				ospfNetworkType[name] = true
			}
		}
	}
	collectNetworkTypes(fc.OSPF)
	for i := range fc.Instances {
		collectNetworkTypes(fc.Instances[i].OSPF)
	}

	// Collect all interface names that need settings.
	ifaces := make(map[string]bool)
	for name, bw := range fc.InterfaceBandwidths {
		if bw > 0 {
			ifaces[name] = true
		}
	}
	for name := range fc.InterfacePointToPoint {
		if fc.InterfacePointToPoint[name] && !ospfNetworkType[name] {
			ifaces[name] = true
		}
	}

	// Sort for deterministic output.
	names := make([]string, 0, len(ifaces))
	for name := range ifaces {
		names = append(names, name)
	}
	sort.Strings(names)

	// FRR zebra's `bandwidth` YANG leaf (`frr-zebra.yang`) takes
	// megabits/sec in range 1..1000000 (`bandwidth (1-1000000)`).
	// Values below 1 Mbps floor to 1 (FRR rejects 0); values above
	// 1 Tbps clamp to 1_000_000 so vtysh does not reject the line
	// and fail the managed reload (#14977, #19297).
	const frrMaxInterfaceBandwidthMbps = 1_000_000

	var b strings.Builder
	for _, name := range names {
		// #14977: never interpolate an interface name that is not a
		// single FRR token (same belt as protocol interfaces, #9405);
		// the raw value could split the line or inject a statement.
		if !validFRRInterfaceOperand(name) {
			slog.Warn("frr: omitting interface settings for an unrenderable interface name (#14977)",
				"interface", sanitizeFRRValue(name))
			continue
		}
		fmt.Fprintf(&b, "interface %s\n", name)
		if bw, ok := fc.InterfaceBandwidths[name]; ok && bw > 0 {
			// FRR zebra `bandwidth` takes whole megabits/sec (1..1000000).
			// Truncate fractional Mbps toward zero (conservative for OSPF
			// auto-cost and overflow-free for MaxUint64) with a floor of 1.
			mbps := bw / 1_000_000
			if mbps == 0 {
				mbps = 1
			} else if mbps > frrMaxInterfaceBandwidthMbps {
				slog.Warn("frr: clamping interface bandwidth to the FRR maximum (#19297)",
					"interface", sanitizeFRRValue(name), "mbps", mbps, "max_mbps", frrMaxInterfaceBandwidthMbps)
				mbps = frrMaxInterfaceBandwidthMbps
			}
			fmt.Fprintf(&b, " bandwidth %d\n", mbps)
		}
		if fc.InterfacePointToPoint[name] && !ospfNetworkType[name] {
			b.WriteString(" ip ospf network point-to-point\n")
		}
		b.WriteString("exit\n!\n")
	}
	return b.String()
}

// staticRouteRendersFIB reports whether generateStaticRouteInTable emits at
// least one FRR FIB line for sr. It mirrors that renderer's emit structure:
// no-install, next-table and mismatched-family routes emit nothing; discard/
// reject routes emit a negative route; other routes need at least one next-hop.
//
// A zero-next-hop, non-discard route (e.g. the last ECMP next-hop of a static
// default was deleted, #3872) renders nothing and must not suppress the
// DHCP-learned fallback (#5519).
func staticRouteRendersFIB(sr *config.StaticRoute) bool {
	return config.StaticRouteRendersFIB(sr)
}

const (
	dhcpRoutePreference       = 200
	frrStaticRouteDistanceMax = config.MaxStaticRoutePreference // 255 is zebra's DISTANCE_INFINITY sentinel.
)

// staticRouteBeatsDHCP reports whether an emitted static route has an
// effective distance no worse than the DHCP route. An omitted Junos static
// preference is 5 and is rendered explicitly, so DHCP's distance 200 remains
// less preferred. Qualified next-hops override the route-level preference;
// any emitted next-hop at or below the DHCP preference can suppress DHCP.
func staticRouteBeatsDHCP(sr *config.StaticRoute) bool {
	if !staticRouteRendersFIB(sr) {
		return false
	}
	if sr.Discard || sr.Reject {
		return effectiveStaticRouteDistance(sr.Preference) <= dhcpRoutePreference
	}
	for _, nh := range sr.NextHops {
		preference := sr.Preference
		if nh.HasPreference {
			preference = nh.Preference
		}
		if effectiveStaticRouteDistance(preference) <= dhcpRoutePreference {
			return true
		}
	}
	return false
}

func effectiveStaticRouteDistance(preference int) int {
	if preference <= 0 {
		return config.DefaultStaticRoutePreference
	}
	if preference > frrStaticRouteDistanceMax {
		return frrStaticRouteDistanceMax
	}
	return preference
}

func clampFRRStaticRouteDistance(preference int) int {
	if preference < 0 {
		slog.Warn("static route preference is negative; normalizing to default distance (#19464)",
			"preference", preference, "default", config.DefaultStaticRoutePreference)
		return config.DefaultStaticRoutePreference
	}
	if preference > frrStaticRouteDistanceMax {
		slog.Warn("static route preference exceeds FRR's installable distance; clamping (#12060)",
			"preference", preference, "maximum", frrStaticRouteDistanceMax)
		return frrStaticRouteDistanceMax
	}
	// Zero is an omitted Junos preference; render its default distance 5.
	if preference == 0 {
		return config.DefaultStaticRoutePreference
	}
	return preference
}

func clampFRRGenerateRouteDistance(preference int) int {
	if preference > frrStaticRouteDistanceMax {
		slog.Warn("generate route preference exceeds FRR's installable distance; clamping (#19270)",
			"preference", preference, "maximum", frrStaticRouteDistanceMax)
		return frrStaticRouteDistanceMax
	}
	return config.EffectiveGenerateRoutePreference(preference)
}

func renderStaticRouteWithISISDistanceGuard17735(m *Manager, sr *config.StaticRoute, vrfName string, tableID int, rethMap map[string]string, ipv6NextHopInterfaces map[string]map[string]string, declaredNetdevs map[string]string, ifNameResolver func(string) string, isis *config.ISISConfig) string {
	if sr == nil {
		return ""
	}
	if sr.NoInstall || sr.NextTable != "" {
		return ""
	}
	if config.ISISDistanceActive(isis) {
		if len(sr.NextHops) == 0 {
			if config.ISISStaticDistanceConflict(sr.Preference) {
				slog.Warn("frr: withholding static route whose Junos preference cannot be represented against FRR's fixed IS-IS distance (#17735)",
					"destination", sr.Destination, "preference", sr.Preference)
				return ""
			}
		} else {
			for _, hop := range sr.NextHops {
				effective := sr.Preference
				if hop.HasPreference {
					effective = hop.Preference
				}
				if config.ISISStaticDistanceConflict(effective) {
					slog.Warn("frr: withholding static route whose Junos preference cannot be represented against FRR's fixed IS-IS distance (#17735)",
						"destination", sr.Destination, "preference", effective)
					return ""
				}
			}
		}
	}
	return m.generateStaticRouteInTable(sr, vrfName, tableID, rethMap, ipv6NextHopInterfaces, declaredNetdevs, ifNameResolver)
}

// frrClasslessOperatorPrefixes extracts renderable configured static prefixes
// in the same FRR table/family whose effective distance beats DHCP's 200.
// Scans both StaticRoutes and Inet6StaticRoutes and filters by actual parsed
// prefix family so bare-block IPv6 statics protect against more-specific
// learned RA-RIO / DHCPv6 prefixes (#20230).
func frrClasslessOperatorPrefixes(fc *FullConfig, dr DHCPRoute) []netip.Prefix {
	if fc == nil {
		return nil
	}
	var primary, secondary []*config.StaticRoute
	if dr.VRF != "" {
		for _, inst := range fc.Instances {
			if inst.Name != dr.VRF {
				continue
			}
			primary = inst.StaticRoutes
			secondary = inst.Inet6StaticRoutes
			break
		}
	} else {
		primary = fc.StaticRoutes
		secondary = fc.Inet6StaticRoutes
	}
	out := make([]netip.Prefix, 0, len(primary)+len(secondary))
	seen := make(map[netip.Prefix]struct{}, len(primary)+len(secondary))
	collect := func(routes []*config.StaticRoute) {
		for _, sr := range routes {
			if sr == nil || !staticRouteBeatsDHCP(sr) || config.StaticRouteNextHopFamilyMismatchReason(sr) != "" {
				continue
			}
			p, err := netip.ParsePrefix(sr.Destination)
			if err != nil {
				continue
			}
			isV6 := p.Addr().Is6() && !p.Addr().Is4In6()
			if isV6 != dr.IsIPv6 {
				continue
			}
			masked := p.Masked()
			if _, dup := seen[masked]; dup {
				continue
			}
			seen[masked] = struct{}{}
			out = append(out, masked)
		}
	}
	collect(primary)
	collect(secondary)
	return out
}

// ClasslessAdmitFacts projects an FRR FullConfig and candidate DHCP/RIO
// classless route into the backend-independent admission facts evaluated by
// pkg/dhcp.EvaluateClasslessAdmit (#17329).
func ClasslessAdmitFacts(fc *FullConfig, dr DHCPRoute) dhcp.ClasslessAdmitFacts {
	var facts dhcp.ClasslessAdmitFacts
	if fc == nil {
		return facts
	}
	if learned, err := netip.ParsePrefix(dr.Destination); err == nil {
		facts.Learned = learned
	}
	if fc.RIBRouteInventoryFailed {
		facts.InventoryErr = errFRRRIBInventoryIncomplete
	}
	facts.Operators = frrClasslessOperatorPrefixes(fc, dr)
	for _, route := range fc.ConnectedRoutes {
		if route.VRF != dr.VRF {
			continue
		}
		if p, err := netip.ParsePrefix(route.Destination); err == nil {
			facts.Connected = append(facts.Connected, p.Masked())
		}
	}
	for _, route := range fc.RIBRoutes {
		if route.VRF != dr.VRF {
			continue
		}
		if p, err := netip.ParsePrefix(route.Destination); err == nil {
			facts.Dynamic = append(facts.Dynamic, p.Masked())
		}
	}
	for _, route := range fc.PreferredRoutes {
		if route.RoutingInstance != dr.VRF {
			continue
		}
		if p, err := netip.ParsePrefix(route.Destination); err == nil {
			facts.Dynamic = append(facts.Dynamic, p.Masked())
		}
	}
	return facts
}

// dhcpClasslessCoveredByStatic reports the rendered static route that contains
// a DHCP-learned classless prefix in the same FRR table via the shared
// classless covering predicate (#9943, #17329).
func dhcpClasslessCoveredByStatic(fc *FullConfig, dr DHCPRoute) string {
	if fc == nil || dr.Destination == "" {
		return ""
	}
	learned, err := netip.ParsePrefix(dr.Destination)
	if err != nil {
		return ""
	}
	if cov, ok := dhcp.ClasslessCoveringPrefix(frrClasslessOperatorPrefixes(fc, dr), learned, false); ok {
		return cov.String()
	}
	return ""
}

// memoizeIfNameResolver19366 caches per-render results of fc.IfNameResolver
// (Config.ResolveKernelIfName) so static-route rendering and #19050 HA fast
// install do not rebuild Config.TunnelNameMap() once per route next-hop.
// Nil input returns nil to preserve nil-resolver fallback semantics.
func memoizeIfNameResolver19366(resolver func(string) string) func(string) string {
	if resolver == nil {
		return nil
	}
	cache := make(map[string]string)
	return func(ref string) string {
		if resolved, ok := cache[ref]; ok {
			return resolved
		}
		resolved := resolver(ref)
		cache[ref] = resolved
		return resolved
	}
}

// declaredAuthoredKey returns the authored config key in declaredNetdevs that
// corresponds to (ifName, dev). When ifName != dev, ifName itself is already
// the authored key (e.g. "ge-0/0/5.0" -> "ge-0-0-5.0"). When ifName == dev
// (dash-spelled ref such as "ge-0-0-5.0"), it looks for a non-identical
// authored key in declaredNetdevs mapping to dev (e.g. "ge-0/0/5.0") so
// Config.ResolveKernelIfName hits the exact c.Interfaces.Interfaces[k] arm
// instead of falling through to unit parsing on the undotted base.
func declaredAuthoredKey(ifName, dev string, declaredNetdevs map[string]string) string {
	if ifName != dev {
		return ifName
	}
	best := ""
	for k, v := range declaredNetdevs {
		if v == dev && k != dev {
			if best == "" || k < best {
				best = k
			}
		}
	}
	if best != "" {
		return best
	}
	return ifName
}

// lookupRethMapEntry looks up an exact RETH mapping for key in rethMap without
// splitting on ".". It checks rethMap[key], any authored/Linux spelling
// paired in declaredNetdevs, and finally any rethMap key whose LinuxIfName
// equals key (deterministic lexicographical tie-break) so slash-keyed RETH
// entries like "ge-0/0/9.0" match dash-spelled references like "ge-0-0-9.0".
func lookupRethMapEntry(key string, rethMap, declaredNetdevs map[string]string) (string, bool) {
	if len(rethMap) == 0 || key == "" {
		return "", false
	}
	if phys, ok := rethMap[key]; ok {
		return phys, true
	}
	if dev, ok := declaredNetdevs[key]; ok && dev != "" {
		if dev != key {
			if phys, ok := rethMap[dev]; ok {
				return phys, true
			}
		}
		if authored := declaredAuthoredKey(key, dev, declaredNetdevs); authored != "" && authored != key {
			if phys, ok := rethMap[authored]; ok {
				return phys, true
			}
		}
	}
	var bestKey, bestPhys string
	for k, phys := range rethMap {
		if config.LinuxIfName(k) == key {
			if bestKey == "" || k < bestKey {
				bestKey = k
				bestPhys = phys
			}
		}
	}
	if bestKey != "" {
		return bestPhys, true
	}
	return "", false
}

// applyStaticRethMap translates a RETH prefix in a static-route interface
// operand (e.g. "reth0" or "reth0.50") to its local physical member name
// (e.g. "ge-0-0-2" or "ge-0-0-2.50") while honoring exact-declared dotted
// interfaces (#8994/#19437).
//
// Precedence:
//  1. Exact match in rethMap (raw or Linux-spelled; covers bare RETHs like
//     `reth0` / `bond0` and declared dotted structural RETH owners like
//     `bond0.0` or `ge-0/0/9.0`).
//  2. If ifName is dotted and itself or any longer dotted prefix (e.g.
//     `bond0.0` in `bond0.0.50`) is present in declaredNetdevs, do NOT split
//     on the first dot to match a shorter RETH base (`bond0`): if that longest
//     declared dotted prefix is itself in rethMap, translate that prefix;
//     otherwise return ifName unchanged.
//  3. Otherwise split at the first dot and translate rethMap[base] if present.
func applyStaticRethMap(ifName string, rethMap, declaredNetdevs map[string]string) string {
	if len(rethMap) == 0 || ifName == "" {
		return ifName
	}
	if phys, ok := lookupRethMapEntry(ifName, rethMap, declaredNetdevs); ok {
		return config.LinuxIfName(phys)
	}
	if strings.Contains(ifName, ".") && len(declaredNetdevs) > 0 {
		if _, ok := declaredNetdevs[ifName]; ok {
			return ifName
		}
		for i := len(ifName) - 1; i > 0; i-- {
			if ifName[i] != '.' {
				continue
			}
			prefix := ifName[:i]
			if !strings.Contains(prefix, ".") {
				break
			}
			if _, ok := declaredNetdevs[prefix]; ok {
				if phys, isReth := lookupRethMapEntry(prefix, rethMap, declaredNetdevs); isReth {
					return config.LinuxIfName(phys) + ifName[i:]
				}
				return ifName
			}
		}
	}
	parts := strings.SplitN(ifName, ".", 2)
	if phys, ok := lookupRethMapEntry(parts[0], rethMap, declaredNetdevs); ok {
		phys = config.LinuxIfName(phys)
		if len(parts) == 2 {
			return phys + "." + parts[1]
		}
		return phys
	}
	return ifName
}

// resolveStaticNextHopIfName resolves a static route's egress interface operand
// to the Linux kernel device name FRR staticd expects (#19366).
//
// Explicit operands (inferred == false) are operator-authored Junos references
// (for example `ge-0/0/1.0`, `ge-0/0/1.100`, `reth0.100`, declared dotted
// `eth0.0`/`ge-0/0/5.0`, `st0.0`, `gr-0/0/0.0`, or an undeclared kernel name).
// When ifNameResolver (Config.ResolveKernelIfName) is wired, it handles Junos
// unit-to-VLAN translation, unit-0 collapse, RETH member mapping, tunnels, and
// IRB bridges while preserving declared dotted interfaces and resolver-owned
// secure tunnels (#9821, #9942).
//
// Inferred operands (inferred == true) come from IPv6NextHopInterfaces, which
// already resolved unit numbers to VLAN IDs via LogicalUnitDeviceKey; they must
// NOT be re-parsed as Junos unit refs through ifNameResolver (a unit numbered
// 50 with a different vlan-id would collide with a VLAN-50 suffix), so they
// take only declared-netdev, legacy `.0`, RETH-map, and slash-to-dash fallback.
func resolveStaticNextHopIfName(
	ifName string,
	inferred bool,
	ifNameResolver func(string) string,
	declaredNetdevs map[string]string,
	rethMap map[string]string,
) string {
	if ifName == "" {
		return ""
	}
	if !inferred && ifNameResolver != nil {
		// #9821/#9942: a dotted declared netdev or resolver-owned secure-tunnel
		// entry in declaredNetdevs (including dash-spelled aliases such as
		// `ge-0-0-5.0` alongside `ge-0/0/5`) takes precedence before unit
		// parsing. Resolve via the authored key in declaredNetdevs so both
		// exact rethMap probes and Config.ResolveKernelIfName hit the exact
		// declared stanza (`c.Interfaces.Interfaces[authoredKey]`) first,
		// preserving declared dotted non-RETH interfaces while resolving
		// declared dotted structural RETH owners (`bond1.0`, `ge-0/0/9.0`,
		// #19437) even when rethMap is nil (standalone CLI apply).
		if dev, ok := declaredNetdevs[ifName]; ok && strings.Contains(dev, ".") {
			authoredKey := declaredAuthoredKey(ifName, dev, declaredNetdevs)
			if phys, isReth := lookupRethMapEntry(authoredKey, rethMap, declaredNetdevs); isReth {
				return config.LinuxIfName(phys)
			}
			if resolved := ifNameResolver(authoredKey); resolved != "" {
				return config.LinuxIfName(resolved)
			}
			return config.LinuxIfName(dev)
		}
		if resolved := ifNameResolver(ifName); resolved != "" {
			ifName = resolved
		}
		// When declaredNetdevs is populated, preserve legacy `.0` collapse for
		// unit-less / unmodeled refs (e.g. `wan0.0` with no unit 0 stanza,
		// #9942) while keeping declared dotted devices and bound secure tunnels
		// (e.g. `ge-0-0-5.0`, `eth0.0`, `st0.0`) intact.
		if declaredNetdevs != nil {
			if _, isDeclared := declaredNetdevs[ifName]; !isDeclared && strings.HasSuffix(ifName, ".0") {
				ifName = ifName[:len(ifName)-2]
			}
		}
		// Do NOT re-run applyStaticRethMap here: ifNameResolver
		// (Config.ResolveKernelIfName) already owns RETH resolution with
		// #8994/#19437 exact-declared-first precedence, so re-splitting would
		// corrupt a declared dotted interface (`bond0.0` / `bond0.0.50`) whose
		// prefix matches a RETH base (`bond0`).
		return config.LinuxIfName(ifName)
	}

	// Nil-resolver fallback (direct unit tests) or already VLAN-resolved
	// inferred IPv6 next-hop interface. Check exact RETH ownership first so
	// slash-keyed declared dotted structural RETHs (`ge-0/0/9.0`) resolve
	// before dev normalization or `.0` stripping.
	if phys, isReth := lookupRethMapEntry(ifName, rethMap, declaredNetdevs); isReth {
		return config.LinuxIfName(phys)
	}
	if dev, ok := declaredNetdevs[ifName]; ok {
		ifName = dev
	} else if strings.HasSuffix(ifName, ".0") {
		// Strip Junos default unit suffix ".0" (e.g. "wan0.0" -> "wan0")
		// for FRR kernel names. VLAN suffixes like ".50" in "wan0.50"
		// are real kernel interface names and must NOT be stripped.
		ifName = ifName[:len(ifName)-2]
	}
	return config.LinuxIfName(applyStaticRethMap(ifName, rethMap, declaredNetdevs))
}

// generateStaticRoute produces FRR static route commands.
// Multiple next-hops produce one line each (FRR creates ECMP).
// Routes with NextTable are handled via ip rule (policy routing), not FRR.
// declaredNetdevs maps declared interface names (both spellings) to kernel
// devices (#9821); nil renders fallback behavior without an IfNameResolver.
func (m *Manager) generateStaticRoute(sr *config.StaticRoute, vrfName string, rethMap map[string]string, ipv6NextHopInterfaces map[string]map[string]string, declaredNetdevs map[string]string) string {
	return m.generateStaticRouteInTable(sr, vrfName, 0, rethMap, ipv6NextHopInterfaces, declaredNetdevs, nil)
}

// generateStaticRouteInTable is generateStaticRoute with an optional
// kernel routing-table override (#1827 PR-2). tableID > 0 emits a
// trailing "table <id>" so the route is installed into that kernel
// table instead of the default one — this is how `instance-type
// forwarding` routing instances render: no VRF device exists, but
// their routes belong in the instance's dedicated table (the same
// table the FBF/PBR `ip rule`s point at and the same table the
// userspace dataplane files under `<ri>.inet.0`). vrfName and tableID
// are mutually exclusive: FRR only accepts `table` on default-VRF
// statics, and forwarding instances always render with vrfName == "".
// ifNameResolver (Config.ResolveKernelIfName, #19366) resolves explicit
// Junos unit references (`ge-0/0/1.0`, `ge-0/0/1.100`, `reth0.100`) to
// kernel device names while declaredNetdevs preserves declared dotted
// interfaces and bound secure tunnels (#9821, #9942).
func (m *Manager) generateStaticRouteInTable(sr *config.StaticRoute, vrfName string, tableID int, rethMap map[string]string, ipv6NextHopInterfaces map[string]map[string]string, declaredNetdevs map[string]string, ifNameResolver func(string) string) string {
	if sr.NextTable != "" {
		return "" // handled via ip rule in routing package
	}
	if sr.NoInstall {
		return ""
	}

	// #11421: strict validation and the helper's snapshot exclusion share this
	// predicate. On a tolerant load / peer sync, omit the whole route rather
	// than emitting an FRR route the userspace FIB cannot represent.
	if reason := config.StaticRouteNextHopFamilyMismatchReason(sr); reason != "" {
		slog.Warn("frr: skipping a static route with a mismatched address family (#11421)",
			"destination", sr.Destination, "reason", reason)
		return ""
	}
	// #6795: final operand-validity belt. Destination is a RAW STRING from the
	// parser, and it is interpolated into every `ip route` line this function
	// emits. A malformed value fails the WHOLE frr-reload — one vtysh
	// add-batch exits non-zero on any CMD_WARNING_CONFIG_FAILED — so a single
	// bad route takes every other route on the box with it; a value carrying
	// whitespace additionally splits into extra operands or an extra statement.
	// Commit validates it, but the tolerant load / HA config-sync paths only
	// warn (#1960 no-brick), so the renderer is the last place to stop it.
	// Skipping THIS route is the fail-closed answer: the alternative is losing
	// the entire managed section.
	if !validFRRRoutePrefix(sr.Destination) {
		return ""
	}
	isV6 := config.FRRAddrFamily(sr.Destination) == "v6"
	prefix := "ip"
	if isV6 {
		prefix = "ipv6"
	}

	vrfPart := ""
	if vrfName != "" {
		// Render belt (#5557): route the routing-instance name through
		// sanitizeFRRValue. The name is validated at commit, but the tolerant
		// load / HA config-sync paths only warn (#1960 no-brick), so a control
		// character reaching here could otherwise inject a second vtysh line
		// into the managed frr.conf. This is the single interpolation point for
		// the static-route `vrf <name>` clause, so it covers every static route
		// the function renders (v4/v6, discard/reject, ECMP). The routing
		// instance name reaches FRR through THREE vrf-interpolation sites, all
		// now sanitized: this static route, the `router <proto> ... vrf` clauses
		// (policy_render.go generateProtocols), and the `bfd` block's
		// `peer ... vrf` clause (policy_render.go bfdSection.render).
		vrfPart = " vrf " + sanitizeFRRValue(vrfName)
	} else if tableID > 0 {
		vrfPart = fmt.Sprintf(" table %d", tableID)
	}

	// Negative routes (no next-hop, single line). Junos `discard` and `reject`
	// both install an active route so matching traffic is dropped instead of
	// following a less-specific route, but differ in what the source sees:
	//   - discard → FRR Null0 (RTN_BLACKHOLE): silent drop, no ICMP.
	//   - reject  → FRR reject (RTN_UNREACHABLE): drop + ICMP unreachable.
	// Without this, a committed reject compiled to a no-next-hop route rendered
	// nothing (#5298) and the traffic fell through to the default — a fail-wide.
	if sr.Discard || sr.Reject {
		nexthop := "Null0"
		if sr.Reject {
			nexthop = "reject"
		}
		distance := clampFRRStaticRouteDistance(sr.Preference)
		if distance > 0 {
			return fmt.Sprintf("%s route %s %s %d%s\n", prefix, sr.Destination, nexthop, distance, vrfPart)
		}
		return fmt.Sprintf("%s route %s %s%s\n", prefix, sr.Destination, nexthop, vrfPart)
	}

	// A route with NO next-hops and no discard/reject action is incomplete —
	// e.g. every gateway of an ECMP `next-hop [ a b ]` list was deleted (#3872
	// delete-side). Render NOTHING rather than a Null0 blackhole: silently
	// blackholing traffic that would otherwise fall through to a default /
	// more-specific route is a fail-wide. (An explicit `discard`/`reject`
	// above still renders its negative-route line.) Gated through the shared
	// staticRouteRendersFIB predicate: at this point NextTable is empty and
	// discard/reject are already handled above, so this reduces exactly to
	// len(sr.NextHops) == 0 — but routing it through the predicate keeps this
	// emit test and renderDHCPDefaults' suppression test from drifting (#5519).
	if !staticRouteRendersFIB(sr) {
		return ""
	}

	// One line per next-hop → FRR creates ECMP.
	labelPart := formatFRRStaticRouteLabels(sr)
	var b strings.Builder
	for _, nh := range sr.NextHops {
		// #9821/#9942/#19366: resolve explicit next-hop interface references
		// through IfNameResolver (Config.ResolveKernelIfName) while preserving
		// declared dotted netdevs and bound secure tunnels; inferred IPv6
		// logical interfaces bypass unit re-parsing and apply RETH + Linux
		// naming.
		ifName := nh.Interface
		inferred := false
		if isV6 && ifName == "" && nh.Address != "" {
			ifName = ipv6NextHopInterfaces[vrfName][nh.Address]
			inferred = ifName != ""
		}
		ifName = resolveStaticNextHopIfName(ifName, inferred, ifNameResolver, declaredNetdevs, rethMap)

		// #6795: the same belt on the next-hop operands. Address and ifName are
		// raw strings assembled from config, RETH resolution and a `.vlan`
		// suffix; either can reach here malformed on the tolerant load /
		// peer-sync path. An unparseable gateway fails the frr-reload; one
		// carrying whitespace splits into extra operands or an extra statement.
		// Dropping the individual NEXT-HOP (not the whole route) for these
		// operand-shape failures is the right granularity: an ECMP list with
		// one malformed member should still install its good members, and the
		// no-next-hop case below renders nothing rather than a Null0 blackhole.
		if nh.Address != "" && !validFRRNextHopAddress(nh.Address) {
			continue
		}
		if ifName != "" && !validFRRInterfaceOperand(ifName) {
			continue
		}
		var nexthop string
		switch {
		case nh.Address != "" && ifName != "":
			nexthop = nh.Address + " " + ifName
		case nh.Address != "":
			nexthop = nh.Address
		case ifName != "":
			nexthop = ifName
		default:
			continue
		}
		// Per-next-hop admin distance (#3871): a qualified-next-hop carries
		// its own preference (HasPreference) and renders as a FLOATING backup
		// at that distance; a plain next-hop uses the route-level distance so
		// a `next-hop [ a b ]` list stays equal-cost ECMP. FRR installs the
		// lowest-distance reachable next-hop and fails over to the higher-
		// distance one only when the primary is down. QNH metric is independent
		// of static-route distance and is applied by the IGP redistribution
		// route-map (#11447).
		dist := sr.Preference
		if nh.HasPreference {
			dist = nh.Preference
		}
		dist = clampFRRStaticRouteDistance(dist)
		if dist > 0 {
			fmt.Fprintf(&b, "%s route %s %s %d%s%s\n", prefix, sr.Destination, nexthop, dist, labelPart, vrfPart)
		} else {
			fmt.Fprintf(&b, "%s route %s %s%s%s\n", prefix, sr.Destination, nexthop, labelPart, vrfPart)
		}
	}
	return b.String()
}

// formatFRRStaticRouteLabels formats outgoing MPLS imposition labels into FRR's
// canonical ` label L1/L2/...` static-route clause (#20030). FRR staticd's
// mpls_str2label accepts 16..=1048575 (max 16 labels) and fails the reload on
// reserved labels 0..15 (including explicit-null 0/2), so any out-of-range
// label or oversized stack omits the FRR label clause with a warning instead
// of breaking frr-reload.
func formatFRRStaticRouteLabels(sr *config.StaticRoute) string {
	if sr == nil || len(sr.Labels) == 0 {
		return ""
	}
	if len(sr.Labels) > config.MaxMPLSStackDepth {
		slog.Warn("frr: omitting static-route MPLS labels exceeding max stack depth (#20030)",
			"destination", sr.Destination, "depth", len(sr.Labels), "max", config.MaxMPLSStackDepth)
		return ""
	}
	parts := make([]string, len(sr.Labels))
	for i, lbl := range sr.Labels {
		if lbl < config.MinMPLSLocalLabel || lbl > config.MaxMPLSLabel {
			slog.Warn("frr: omitting static-route MPLS label unsupported by FRR staticd (reserved 0-15 or >1048575); userspace transit imposition remains active (#20030)",
				"destination", sr.Destination, "label", lbl)
			return ""
		}
		parts[i] = strconv.FormatUint(uint64(lbl), 10)
	}
	return " label " + strings.Join(parts, "/")
}

// renderGenerateRoutes emits one blackhole static route per generate-route
// (Junos `routing-options generate route X`). v4 vs v6 is picked by the
// presence of ":" in the prefix.
//
// #11456: a route carrying a contributing-route policy renders NOTHING. The
// policy selects which active routes generate the aggregate; xpf has no
// policy evaluator and no full contributor feed at render time (RIBRoutes is
// DHCP-classless-scoped), so a policy-bearing aggregate has zero VERIFIED
// contributors and fails closed. Rendering it unconditionally (the pre-fix
// behavior) installed an aggregate no contributor supports, which
// redistribution could then advertise. A policy-less generate route keeps its
// established unconditional-blackhole meaning.
//
// #11781: Junos normally inherits a forwarding next-hop from the primary
// contributor when `discard` is absent. xpf does not implement that
// inheritance, so the established blackhole behavior is preserved and
// validateGenerateRouteDiscardWarnings reports the mismatch to operators.
//
// #19270: every rendered blackhole carries an explicit administrative distance
// defaulting to Junos's generate/aggregate preference (130), or the operator's
// configured `preference` (1..254). Without an explicit distance FRR staticd
// installs the blackhole at distance 1, outranking same-prefix static (5),
// OSPF (10/150), IS-IS (115), RIP (100), BGP (170), and DHCP (200) routes.
func renderGenerateRoutes(b *strings.Builder, fc *FullConfig) {
	if len(fc.GenerateRoutes) == 0 {
		return
	}
	wrote := false
	isisActive := config.ISISDistanceActive(fc.ISIS)
	for _, gr := range fc.GenerateRoutes {
		if gr == nil {
			continue
		}
		// #11456: fail closed on a contributing-route policy. See above.
		if gr.Policy != "" {
			continue
		}
		// #6795: same belt. A generate-route renders a blackhole, so a
		// malformed prefix here fails the frr-reload and takes every route with
		// it — and a blackhole is the one route shape where a mangled operand
		// could silently widen what is dropped.
		if !validFRRRoutePrefix(gr.Prefix) {
			continue
		}
		dist := clampFRRGenerateRouteDistance(gr.Preference)
		if isisActive && config.ISISStaticDistanceConflict(dist) {
			slog.Warn("frr: withholding generate route whose Junos preference cannot be represented against FRR's fixed IS-IS distance (#17735/#19270)",
				"prefix", gr.Prefix, "preference", dist)
			continue
		}
		if strings.Contains(gr.Prefix, ":") {
			fmt.Fprintf(b, "ipv6 route %s blackhole %d\n", gr.Prefix, dist)
		} else {
			fmt.Fprintf(b, "ip route %s blackhole %d\n", gr.Prefix, dist)
		}
		wrote = true
	}
	if wrote {
		b.WriteString("!\n")
	}
}

// instanceRouteTarget resolves a BARE routing-instance name (as carried by
// DHCPRoute.VRF and RouteOverlayEntry.RoutingInstance) to the FRR rendering
// target for a route that belongs to it.
//
// The bare name is NOT a namespace FRR knows. A `virtual-router` instance is
// backed by the kernel device `vrf-<name>` (pkg/routing/vrf.go), which is what
// InstanceConfig.VRFName carries; an `instance-type forwarding` instance has no
// VRF device at all, so daemon_ipmon.go sets VRFName="" and its routes belong in
// the instance's dedicated kernel table (#1827 PR-2 — the same table the FBF
// `ip rule`s and the dataplane's `<ri>.inet.0` snapshot target).
//
// A lookup MISS falls back to the historical "vrf-<name>" rendering, per the
// InstanceConfig.Name doc, rather than to the bare name or to nothing.
//
// #9136 extracted this from renderPreferredRoutes so renderDHCPDefaults cannot
// disagree with it. It had: renderDHCPDefaults interpolated the bare name, so a
// DHCP-learned tenant default named a VRF that does not exist, and a forwarding
// instance was given a `vrf` clause it can never have.
func instanceRouteTarget(instances []InstanceConfig, name string) (vrfName string, tableID int) {
	if name == "" {
		return "", 0
	}
	vrfName = "vrf-" + name
	for i := range instances {
		if instances[i].Name != name {
			continue
		}
		vrfName = instances[i].VRFName
		if vrfName == "" {
			tableID = instances[i].TableID
		}
		break
	}
	return vrfName, tableID
}

// renderDHCPDefaults emits DHCP-learned routes at admin distance 200: the
// default route (option-3 gateway or the option-121 0.0.0.0/0 entry) plus
// RFC 3442 classless static routes (option 121 / legacy 249). A rendered
// static route or a live same-table RIB route suppresses a learned classless
// route when it contains that prefix, because the more-specific learned route
// would otherwise override the existing path by longest-prefix match. The
// default route keeps its existing same-prefix suppression and renderability
// rules.
// XPF_DHCP_TRUST_CLASSLESS_OVERRIDE=1 is an explicit operator escape hatch:
// covered classless routes render again, with a loud warning at every render.
// Both families bind the route to the originating interface when the lease
// records one (dr.Interface != ""), so in multi-WAN / shared-gateway-IP
// deployments the kernel can pick the correct egress.
func renderDHCPDefaults(b *strings.Builder, fc *FullConfig) {
	if len(fc.DHCPRoutes) == 0 {
		return
	}
	trust := dhcp.TrustClasslessOverride()
	// A static default suppresses DHCP only when it renders an FIB entry at an
	// effective distance no worse than DHCP's 200. Qualified next-hops use
	// their own preference; a floating backup above 200 must not mask the
	// DHCP primary. #5519's empty-route guard remains part of this predicate.
	// #8963: suppression is PER-VRF. The comparison read only the top-level
	// static lists, so a static default INSIDE a routing instance neither
	// suppressed nor was suppressed by the DHCP-learned one -- the instance
	// could end up with both, and the default context's static could suppress
	// a DHCP default that belongs to an instance entirely.
	//
	// Keyed on the same VRF name the route carries, with "" the default
	// context, so the existing top-level behaviour is the "" entry and is
	// unchanged.
	hasV4Default := map[string]bool{}
	hasV6Default := map[string]bool{}
	markStaticDefaults := func(vrf string, routes []*config.StaticRoute) {
		for _, sr := range routes {
			if sr == nil || !staticRouteBeatsDHCP(sr) || config.StaticRouteNextHopFamilyMismatchReason(sr) != "" {
				continue
			}
			switch sr.Destination {
			case "0.0.0.0/0":
				hasV4Default[vrf] = true
			case "::/0":
				hasV6Default[vrf] = true
			}
		}
	}
	markStaticDefaults("", fc.StaticRoutes)
	markStaticDefaults("", fc.Inet6StaticRoutes)
	for _, inst := range fc.Instances {
		if inst.Name == "" {
			continue
		}
		markStaticDefaults(inst.Name, inst.StaticRoutes)
		markStaticDefaults(inst.Name, inst.Inet6StaticRoutes)
	}
	wrote := false
	for _, dr := range fc.DHCPRoutes {
		// #19359: RFC 7084 WPD-5 discard/blackhole route for a DHCPv6-PD
		// delegated block. Rendered at DHCP admin distance 200 so any connected
		// sub-prefix (distance 0 / longer prefix) or operator static (distance 5)
		// wins while unassigned sub-prefixes drop instead of looping out ::/0.
		if dr.Discard {
			p, err := netip.ParsePrefix(dr.Destination)
			if err != nil || !p.IsValid() || !validFRRRoutePrefix(dr.Destination) || p.Bits() <= 0 ||
				(dr.IsIPv6 && (!p.Addr().Is6() || p.Addr().Is4In6())) ||
				(!dr.IsIPv6 && !p.Addr().Is4()) {
				slog.Warn("frr: omitting a DHCP discard route with an unrenderable or default destination (#19359)",
					"destination", sanitizeFRRValue(dr.Destination), "ipv6", dr.IsIPv6, "vrf", dr.VRF)
				continue
			}
			vrfPart := ""
			if vrfName, tableID := instanceRouteTarget(fc.Instances, dr.VRF); vrfName != "" {
				vrfPart = " vrf " + sanitizeFRRValue(vrfName)
			} else if tableID > 0 {
				vrfPart = fmt.Sprintf(" table %d", tableID)
			}
			if dr.IsIPv6 {
				fmt.Fprintf(b, "ipv6 route %s Null0 %d%s\n", p.Masked().String(), dhcpRoutePreference, vrfPart)
			} else {
				fmt.Fprintf(b, "ip route %s Null0 %d%s\n", p.Masked().String(), dhcpRoutePreference, vrfPart)
			}
			wrote = true
			continue
		}
		// Empty Destination means the ordinary default-router gateway. A
		// non-empty value is a classless route from DHCPv4 or IPv6 RIO;
		// explicit IPv6 ::/0 must follow the same classless safety gates.
		dest := dr.Destination
		isDefault := dest == "" || dest == "0.0.0.0/0"
		if isDefault {
			// Only a rendered static default at distance <= 200 suppresses
			// DHCP; a floating backup or high-distance negative route leaves
			// the DHCP primary available (#11424).
			if dr.IsIPv6 {
				dest = "::/0"
				if hasV6Default[dr.VRF] {
					continue
				}
			} else {
				dest = "0.0.0.0/0"
				if hasV4Default[dr.VRF] {
					continue
				}
			}
		} else {
			verdict := dhcp.EvaluateClasslessAdmit(ClasslessAdmitFacts(fc, dr), trust)
			dhcp.LogClasslessAdmitVerdict(verdict, dhcp.ClasslessAdmitLogContext{
				Backend:     dhcp.ClasslessBackendFRR,
				Destination: dest,
				Gateway:     dr.Gateway,
				VRF:         dr.VRF,
			})
			if !verdict.Admit {
				continue
			}
		}
		// #14977: dest (default-normalized or classless) and dr.Gateway
		// are interpolated raw into `ip route <dest> <gw> ...`. An empty,
		// zoned, spaced or otherwise unparseable gateway — or a malformed
		// classless destination the safety helpers above pass through
		// silently (they return "" on parse error) — makes vtysh reject
		// the line and fail the WHOLE managed reload, the same blast
		// radius the static renderer belts against (#6795). Drop only
		// this route; its healthy siblings still render.
		if !validFRRRoutePrefix(dest) || !validFRRNextHopAddress(dr.Gateway) {
			slog.Warn("frr: omitting a DHCP-learned route with an unrenderable destination or gateway (#14977)",
				"destination", sanitizeFRRValue(dest), "gateway", sanitizeFRRValue(dr.Gateway), "vrf", dr.VRF)
			continue
		}
		// #9136: dr.VRF is the BARE instance name (the suppression maps above
		// key on it, and are internally consistent that way). FRR knows the
		// kernel namespace, not the Junos one, so resolve through the shared
		// instanceRouteTarget — `vrf vrf-<name>` for a virtual-router,
		// `table <id>` for a forwarding instance, which has no VRF device.
		// This previously emitted `vrf <bare>`, naming a VRF that does not
		// exist, so the tenant's DHCP-learned default never reached its table.
		//
		// #8963: the clause goes through sanitizeFRRValue for the same #5557
		// reason the static-route clause is sanitized — the tolerant load / HA
		// config-sync paths only warn, so a control character reaching here
		// could inject a second vtysh line into the managed frr.conf. This is
		// the single interpolation point for the DHCP route's vrf clause,
		// matching how the static renderer keeps that property. The `table`
		// arm needs no belt: TableID is an int.
		vrfPart := ""
		if vrfName, tableID := instanceRouteTarget(fc.Instances, dr.VRF); vrfName != "" {
			vrfPart = " vrf " + sanitizeFRRValue(vrfName)
		} else if tableID > 0 {
			vrfPart = fmt.Sprintf(" table %d", tableID)
		}
		if dr.IsIPv6 {
			if ifn, drop := dhcpRouteInterface(dr); drop {
				// #9501: unusable interface operand on a link-local gateway; the route is dropped.
			} else if ifn != "" {
				fmt.Fprintf(b, "ipv6 route %s %s %s %d%s\n", dest, dr.Gateway, ifn, dhcpRoutePreference, vrfPart)
			} else {
				fmt.Fprintf(b, "ipv6 route %s %s %d%s\n", dest, dr.Gateway, dhcpRoutePreference, vrfPart)
			}
		} else {
			if ifn, drop := dhcpRouteInterface(dr); drop {
				// #9501: unusable interface operand on a link-local gateway; the route is dropped.
			} else if ifn != "" {
				fmt.Fprintf(b, "ip route %s %s %s %d%s\n", dest, dr.Gateway, ifn, dhcpRoutePreference, vrfPart)
			} else {
				fmt.Fprintf(b, "ip route %s %s %d%s\n", dest, dr.Gateway, dhcpRoutePreference, vrfPart)
			}
		}
		wrote = true
	}
	if wrote {
		b.WriteString("!\n")
	}
}

// renderPreferredRoutes emits the ip-monitoring effective-route overlay
// (#1827 PR-1b) as DISTANCE-1 statics — Static/1 on SRX — into the
// master table, the entry's routing-instance VRF, or (for
// `instance-type forwarding` instances, #1827 PR-2) the instance's
// dedicated kernel table. The overlay is already winner-resolved (one
// entry per (instance, prefix), pkg/ipmon §4.1), so emission is
// mechanical. Reuses generateStaticRouteInTable so RETH name
// translation behaves exactly like configured statics.
func (m *Manager) renderPreferredRoutes(b *strings.Builder, fc *FullConfig) {
	if len(fc.PreferredRoutes) == 0 {
		return
	}
	for _, entry := range fc.PreferredRoutes {
		vrfName, tableID := instanceRouteTarget(fc.Instances, entry.RoutingInstance)
		sr := &config.StaticRoute{
			Destination: entry.Destination,
			Preference:  1,
			NextHops:    []config.NextHopEntry{{Address: entry.NextHop}},
		}
		b.WriteString(m.generateStaticRouteInTable(sr, vrfName, tableID, fc.RethMap, fc.IPv6NextHopInterfaces, fc.DeclaredNetdevs, fc.IfNameResolver))
	}
	b.WriteString("!\n")
}

// clusterNull0Tag15158 is the reserved FRR route tag carried only by the
// internal cluster-mode Null0 defaults (#15158). FRR static routes accept
// `tag (1-4294967295)` (stable/10.6 staticd DEFPY ip_route/ipv6_route), and
// route-maps can `match tag` on it, so tagging is the mechanism that lets
// redistribution tell the internal defaults apart from an operator static
// default at the same prefix. The tag is never rendered on operator routes.
const clusterNull0Tag15158 = 2500

// clusterNull0DenySeq15158 is the leading sequence of every generated
// redistribute map in cluster mode. It sits below every existing first
// sequence (all generated maps start at 10), so prepending it renumbers
// nothing and cannot push a map past the FRR sequence ceiling.
const clusterNull0DenySeq15158 = 5

// clusterNull0DenyRouteMap15158 guards a bare `redistribute static`, which
// has no policy route-map to carry the tag deny. Its name ends in the
// reserved redist suffix, so an operator policy-statement cannot claim it
// at commit (config.ReservedRedistSuffix); ApplyFull also refuses a
// tolerant-load collision.
const clusterNull0DenyRouteMap15158 = "xpf-cluster-null0" + config.ReservedRedistSuffix

// clusterTagDeny15158 renders the leading deny sequence that keeps the
// tagged internal defaults out of a generated redistribute map. Untagged
// routes (every operator static) do not match and fall through unchanged.
func clusterTagDeny15158(routeMap string) string {
	return fmt.Sprintf("route-map %s deny %d\n match tag %d\nexit\n", frrName(routeMap), clusterNull0DenySeq15158, clusterNull0Tag15158)
}

// renderClusterNull0DenyRouteMap15158 defines the bare-redistribute guard
// map: deny the tagged internal defaults, permit everything else (the
// bare token's historical unfiltered meaning for operator routes).
func renderClusterNull0DenyRouteMap15158(fc *FullConfig) string {
	if fc == nil || !fc.ClusterMode {
		return ""
	}
	return clusterTagDeny15158(clusterNull0DenyRouteMap15158) +
		fmt.Sprintf("route-map %s permit %d\nexit\n!\n", frrName(clusterNull0DenyRouteMap15158), clusterNull0DenySeq15158+5)
}

// renderClusterModeDefaults emits cluster-mode blackhole default routes
// (admin distance 250) for both address families. When the WAN VIP moves to
// the peer and FRR withdraws the real default, this blackhole makes
// bpf_fib_lookup return BLACKHOLE (not NOT_FWDED), triggering zone-encoded
// fabric redirect for new connections. AD=250 ensures real defaults (AD=5,
// DHCP AD=200) take priority.
//
// #15158: the routes carry clusterNull0Tag15158 and every generated
// redistribute map denies that tag first. They are an internal fabric
// safety net, not operator routes: untagged they were selectable by
// `from protocol static`, so BGP origination (#14586) and RIP/OSPF/IS-IS
// export advertised a blackhole 0.0.0.0/0 / ::/0 whenever the real default
// was lost. An operator static default stays untagged and exportable.
func renderClusterModeDefaults(b *strings.Builder, fc *FullConfig) {
	if !fc.ClusterMode {
		return
	}
	fmt.Fprintf(b, "ip route 0.0.0.0/0 Null0 tag %d %d\n", clusterNull0Tag15158, ClusterNull0AdminDistance)
	fmt.Fprintf(b, "ipv6 route ::/0 Null0 tag %d %d\n", clusterNull0Tag15158, ClusterNull0AdminDistance)
	b.WriteString("!\n")
}

// resolveECMP inspects the forwarding-table export policy referenced by
// fc.ForwardingTableExport and returns the ecmpMaxPaths value that should
// be applied to BGP/OSPF.
//
// Side effect: sets fc.ConsistentHash to true when the policy uses
// "load-balance consistent-hash". The daemon reads fc.ConsistentHash after
// ApplyFull returns to decide whether to flip
// net.ipv4.fib_multipath_hash_policy=1 for L4 ECMP hashing. Audited callers
// of ApplyFull read fc.ConsistentHash only after ApplyFull returns, so the
// mid-call mutation is safe.
func resolveECMP(fc *FullConfig) int {
	ecmpMaxPaths := 0
	if fc.ForwardingTableExport == "" || fc.PolicyOptions == nil {
		return ecmpMaxPaths
	}
	ps, ok := fc.PolicyOptions.PolicyStatements[fc.ForwardingTableExport]
	if !ok || ps == nil {
		return ecmpMaxPaths
	}
	checkLoadBalance := func(term *config.PolicyTerm, rejected bool) {
		if term == nil || rejected || term.Action == "reject" {
			return
		}
		if term.LoadBalance != "" {
			ecmpMaxPaths = 64
		}
		if term.LoadBalance == "consistent-hash" {
			fc.ConsistentHash = true
		}
	}
	for _, term := range ps.Terms {
		checkLoadBalance(term, false)
	}
	checkLoadBalance(ps.DefaultThen, ps.DefaultAction == "reject")
	return ecmpMaxPaths
}
