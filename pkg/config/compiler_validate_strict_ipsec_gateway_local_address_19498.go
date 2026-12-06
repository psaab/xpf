package config

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// CanonicalIPsecLocalAddress returns a canonical comparison key for an IPsec
// local-address value (#19498): literal IPs normalize via netip.ParseAddr (so
// equivalent IPv6 spellings such as "2001:db8:0::1" and "2001:DB8::1" compare
// equal while preserving IPv6 link-local zones and keeping IPv4 distinct from
// IPv4-mapped IPv6), and dotted hostnames normalize case-insensitively without
// a trailing root dot. Comma-separated tolerant/direct values normalize per
// entry. Empty input returns "".
func CanonicalIPsecLocalAddress(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, ",") {
		return canonicalSingleIPsecLocalAddress(s)
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if c := canonicalSingleIPsecLocalAddress(strings.TrimSpace(p)); c != "" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return s
	}
	return strings.Join(out, ",")
}

func canonicalSingleIPsecLocalAddress(s string) string {
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String()
	}
	if isPlausibleHostname(s) {
		return strings.ToLower(strings.TrimSuffix(s, "."))
	}
	return s
}

// IPsecGatewayRemoteFamilyHint determines the address family (4, 6, or 0 for
// either) that a gateway's external-interface local-address should match. A
// literal remote address classifies directly and a dynamic-hostname gateway is
// responder-only (#14590), so no DNS lookup ever runs. Shared between
// pkg/config (#19498) and pkg/ipsec PrepareConfig so commit validation and
// rendering derive identical family hints.
func IPsecGatewayRemoteFamilyHint(gw *IPsecGateway) int {
	if gw == nil {
		return 0
	}
	if addrs := gw.EffectiveAddresses(); len(addrs) > 0 {
		return IPsecEndpointFamilyHint(addrs)
	}
	if gw.DynamicHostname != "" {
		return IPsecEndpointListFamilyHint(gw.DynamicHostname)
	}
	return 0
}

// ResolveIPsecConfiguredInterfaceAddress resolves a gateway's configured
// external-interface local address from cfg alone for the requested address
// family (4, 6, or 0 for either). Shared between pkg/config (#19498) and
// pkg/ipsec (policy_addr.go) so commit-time validation and PrepareConfig agree
// identically on unit selection, primary/preferred/VRRP precedence, IPv6
// global-wins, and link-local zone qualification.
func ResolveIPsecConfiguredInterfaceAddress(cfg *Config, ifaceRef string, family int) string {
	if cfg == nil || ifaceRef == "" {
		return ""
	}
	ref := cfg.SplitInterfaceUnitRef(ifaceRef)
	base := ref.Base
	unitNum := 0
	if ref.HasUnit {
		if n, err := strconv.Atoi(ref.UnitTok); err == nil {
			unitNum = n
		}
	}

	ifc := cfg.Interfaces.Interfaces[base]
	if ifc == nil {
		return ""
	}

	// A link-local result needs the kernel device of the selected unit,
	// not merely the configured base. ResolveKernelIfName handles VLAN
	// IDs, IRB bridge devices, unit-0 collapse and RETH mapping.
	kernelZone := func(ref string) string {
		if resolved := cfg.ResolveKernelIfName(ref); resolved != "" {
			return resolved
		}
		if resolved := LinuxIfName(cfg.ResolveReth(base)); resolved != "" {
			return resolved
		}
		// Keep the prior non-empty zone when RETH resolution is
		// degenerate: an unqualified link-local address loses the
		// interface disambiguation entirely.
		return LinuxIfName(base)
	}

	if unit, ok := ifc.Units[unitNum]; ok {
		if addr := SelectIPsecUnitAddress(unit, family); addr != "" {
			return ZoneQualifyIPsecAddress(addr, kernelZone(ifaceRef))
		}
	}

	if !ref.HasUnit && len(ifc.Units) > 0 {
		unitIDs := make([]int, 0, len(ifc.Units))
		for id := range ifc.Units {
			unitIDs = append(unitIDs, id)
		}
		sort.Ints(unitIDs)
		for _, id := range unitIDs {
			if addr := SelectIPsecUnitAddress(ifc.Units[id], family); addr != "" {
				return ZoneQualifyIPsecAddress(addr, kernelZone(fmt.Sprintf("%s.%d", base, id)))
			}
		}
	}

	return ""
}

// SelectIPsecUnitAddress chooses one configured address from unit for family,
// respecting per-family primary/preferred precedence (#15653), VRRP virtual
// addresses (#13125), and order-independent IPv6 global-wins (#2885).
func SelectIPsecUnitAddress(unit *InterfaceUnit, family int) string {
	if unit == nil {
		return ""
	}

	candidates := make([]string, 0, 4+len(unit.Addresses))
	candidates = append(candidates, unit.PrimaryAddressForFamily(false), unit.PrimaryAddressForFamily(true),
		unit.PreferredAddressForFamily(false), unit.PreferredAddressForFamily(true))
	candidates = append(candidates, unit.Addresses...)
	groupIDs := make([]string, 0, len(unit.VRRPGroups))
	for id := range unit.VRRPGroups {
		groupIDs = append(groupIDs, id)
	}
	sort.Strings(groupIDs)
	for _, id := range groupIDs {
		if group := unit.VRRPGroups[id]; group != nil {
			candidates = append(candidates, group.VirtualAddresses...)
		}
	}
	return SelectIPsecFamilyAddress(candidates, family)
}

// SelectIPsecFamilyAddress chooses one address from candidates for the
// requested family. For family 6 it scans twice so global-unicast addresses
// always win over link-local (fe80::/10) regardless of enumeration order (#2885).
func SelectIPsecFamilyAddress(candidates []string, family int) string {
	if family == 6 {
		for _, c := range candidates {
			if ip := bareIPsecIPGlobalOnly(c); ip != "" {
				return ip
			}
		}
	}
	for _, c := range candidates {
		if ip := bareIPsecIP(c, family); ip != "" {
			return ip
		}
	}
	return ""
}

func bareIPsecIP(addr string, family int) string {
	ip := parseBareIPsecIP(addr)
	if ip == nil {
		return ""
	}
	return MatchIPsecAddressFamily(ip, family)
}

func bareIPsecIPGlobalOnly(addr string) string {
	ip := parseBareIPsecIP(addr)
	if ip == nil || !ip.IsGlobalUnicast() || ip.To4() != nil {
		return ""
	}
	return MatchIPsecAddressFamily(ip, 6)
}

func parseBareIPsecIP(addr string) net.IP {
	if addr == "" {
		return nil
	}
	if ip, _, err := net.ParseCIDR(addr); err == nil {
		return ip
	}
	return net.ParseIP(addr)
}

// ZoneQualifyIPsecAddress appends the IPv6 zone (%<iface>) to a link-local
// source address so strongSwan/the kernel can disambiguate fe80:: (#2885).
func ZoneQualifyIPsecAddress(addr, ifaceName string) string {
	if ifaceName == "" || strings.Contains(addr, "%") {
		return addr
	}
	if ip := net.ParseIP(addr); ip != nil && ip.IsLinkLocalUnicast() && ip.To4() == nil {
		return addr + "%" + ifaceName
	}
	return addr
}

// MatchIPsecAddressFamily validates and formats ip for the requested IPsec
// local-address family (4, 6, or 0 for family-agnostic global unicast).
func MatchIPsecAddressFamily(ip net.IP, family int) string {
	if ip == nil {
		return ""
	}
	if !ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast() {
		return ""
	}
	switch family {
	case 4:
		if ip.IsLinkLocalUnicast() {
			return ""
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
	case 6:
		if ip.To4() == nil {
			return ip.String()
		}
	default:
		if ip.IsLinkLocalUnicast() {
			return ""
		}
		return ip.String()
	}
	return ""
}

type ipsecEffectiveLocalAddress19498 struct {
	canonical            string
	display              string
	dynamicExternalIface bool
}

func (a ipsecEffectiveLocalAddress19498) matches(b ipsecEffectiveLocalAddress19498) bool {
	if a.dynamicExternalIface || b.dynamicExternalIface {
		// Two VPNs inheriting the same gateway's runtime-resolved
		// external-interface always receive the same PrepareConfig address,
		// whereas an explicit vpn local-address cannot be guaranteed to agree
		// with a runtime/DHCP external-interface address.
		return a.dynamicExternalIface && b.dynamicExternalIface
	}
	return a.canonical == b.canonical
}

func ipsecGatewayDefaultLocalAddress19498(cfg *Config, gw *IPsecGateway) ipsecEffectiveLocalAddress19498 {
	if gw == nil {
		return ipsecEffectiveLocalAddress19498{
			display: "unpinned (no local-address or external-interface configured)",
		}
	}
	if gw.LocalAddress != "" {
		return ipsecEffectiveLocalAddress19498{
			canonical: CanonicalIPsecLocalAddress(gw.LocalAddress),
			display:   fmt.Sprintf("gateway local-address %q", gw.LocalAddress),
		}
	}
	if gw.ExternalIface != "" {
		family := IPsecGatewayRemoteFamilyHint(gw)
		// PrepareConfig consults the live kernel for the remote family
		// before any cross-family fallback (which may return SLAAC,
		// fe80:: link-local IPv6, or a runtime/DHCP address). Therefore,
		// whenever no configured address matches family, treat the
		// gateway default as runtime-resolved rather than speculating on
		// a cross-family fallback.
		if addr := ResolveIPsecConfiguredInterfaceAddress(cfg, gw.ExternalIface, family); addr != "" {
			return ipsecEffectiveLocalAddress19498{
				canonical: CanonicalIPsecLocalAddress(addr),
				display:   fmt.Sprintf("external-interface %q address %q", gw.ExternalIface, addr),
			}
		}
		return ipsecEffectiveLocalAddress19498{
			display:              fmt.Sprintf("runtime-resolved external-interface %q", gw.ExternalIface),
			dynamicExternalIface: true,
		}
	}
	return ipsecEffectiveLocalAddress19498{
		display: "unpinned (no local-address or external-interface configured)",
	}
}

// validateIPsecGatewayLocalAddressStrict rejects configs where two or more
// IPsec VPNs reference the SAME named IKE gateway but resolve to different
// effective local-address values (#19498).
//
// Since #15024, VPNs sharing one named gateway fold into a single swanctl
// connection with one `local_addrs` setting. Previously, strict commit allowed
// differing per-VPN `local-address` values (or one VPN override differing from
// the gateway's `local-address` / `external-interface` default), and then the
// renderer silently skipped every later-sorted VPN whose effective local
// address differed from the first sorted member's.
//
// Canonical equivalence is honored (e.g. "2001:db8:0::1" and "2001:db8::1", or
// a VPN explicitly repeating the gateway's local-address / configured
// external-interface primary IP). Both VPNs omitting `local-address` on a
// dynamic/DHCP external-interface or unpinned gateway also agree and commit.
// Strict on commit / commit-check; tolerant load / peer-sync downgrades to a
// warning (lenientIPsecGatewayLocalAddress19498) while the pkg/ipsec render
// belt skips the conflicting sibling with an accurate local-address warning.
func validateIPsecGatewayLocalAddressStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	ipsec := &cfg.Security.IPsec
	if len(ipsec.VPNs) < 2 || len(ipsec.Gateways) == 0 {
		return nil
	}

	vpnNames := make([]string, 0, len(ipsec.VPNs))
	for name := range ipsec.VPNs {
		vpnNames = append(vpnNames, name)
	}
	sort.Strings(vpnNames)

	byGateway := make(map[string][]string)
	for _, vpnName := range vpnNames {
		vpn := ipsec.VPNs[vpnName]
		if vpn == nil {
			continue
		}
		if gwName, gw, _ := ipsec.ResolveVPNGateway(vpn); gw != nil {
			byGateway[gwName] = append(byGateway[gwName], vpnName)
		}
	}
	if len(byGateway) == 0 {
		return nil
	}

	gwNames := make([]string, 0, len(byGateway))
	for gwName := range byGateway {
		if len(byGateway[gwName]) >= 2 {
			gwNames = append(gwNames, gwName)
		}
	}
	sort.Strings(gwNames)

	for _, gwName := range gwNames {
		gw := ipsec.Gateways[gwName]
		if gw == nil {
			continue
		}
		gwDefault := ipsecGatewayDefaultLocalAddress19498(cfg, gw)
		members := byGateway[gwName]
		effectiveFor := func(vpn *IPsecVPN) ipsecEffectiveLocalAddress19498 {
			if vpn != nil && vpn.LocalAddr != "" {
				return ipsecEffectiveLocalAddress19498{
					canonical: CanonicalIPsecLocalAddress(vpn.LocalAddr),
					display:   fmt.Sprintf("local-address %q", vpn.LocalAddr),
				}
			}
			return gwDefault
		}

		firstVPN := members[0]
		firstAddr := effectiveFor(ipsec.VPNs[firstVPN])
		for _, vpnName := range members[1:] {
			curAddr := effectiveFor(ipsec.VPNs[vpnName])
			if !firstAddr.matches(curAddr) {
				return fmt.Errorf("security ipsec vpn %q and %q: both reference ike gateway %q "+
					"but resolve to different effective local-address values (%s vs %s); "+
					"one IKE gateway shares one swanctl connection and one local_addrs "+
					"(a conflicting sibling VPN would be skipped at render) — configure one "+
					"consistent local-address on gateway %q or on every VPN sharing it, "+
					"or use distinct ike gateways (#19498)",
					firstVPN, vpnName, gwName, firstAddr.display, curAddr.display, gwName)
			}
		}
	}
	return nil
}
