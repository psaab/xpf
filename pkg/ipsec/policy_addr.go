package ipsec

import (
	"net"
	"strconv"

	"github.com/psaab/xpf/pkg/config"
)

// PrepareConfig resolves runtime-only IPsec values from the full config.
// The returned config is a deep copy that can be safely mutated by the IPsec
// runtime without affecting the active config tree.
func PrepareConfig(cfg *config.Config) *config.IPsecConfig {
	if cfg == nil {
		return nil
	}
	// Family hints are pure: a literal remote address classifies directly
	// and a dynamic-hostname gateway is responder-only (#14590), so no DNS
	// lookup ever runs on the synchronous commit/apply path.
	familyHints := resolveGatewayFamilyHints(cfg.Security.IPsec.Gateways)
	return prepareConfig(cfg, func(name string, gw *config.IPsecGateway) string {
		return resolveInterfaceAddress(cfg, gw.ExternalIface, familyHints[name])
	})
}

// prepareConfig is PrepareConfig's deep copy. localAddr supplies the local address of
// every gateway that sets external-interface and no local-address; nothing else is
// resolved.
func prepareConfig(cfg *config.Config, localAddr func(name string, gw *config.IPsecGateway) string) *config.IPsecConfig {
	src := &cfg.Security.IPsec
	out := &config.IPsecConfig{
		IKEProposals: make(map[string]*config.IKEProposal, len(src.IKEProposals)),
		IKEPolicies:  make(map[string]*config.IKEPolicy, len(src.IKEPolicies)),
		Gateways:     make(map[string]*config.IPsecGateway, len(src.Gateways)),
		Proposals:    make(map[string]*config.IPsecProposal, len(src.Proposals)),
		Policies:     make(map[string]*config.IPsecPolicyDef, len(src.Policies)),
		VPNs:         make(map[string]*config.IPsecVPN, len(src.VPNs)),
	}

	for name, prop := range src.IKEProposals {
		cp := *prop
		out.IKEProposals[name] = &cp
	}
	for name, pol := range src.IKEPolicies {
		cp := *pol
		out.IKEPolicies[name] = &cp
	}
	for name, gw := range src.Gateways {
		cp := *gw
		if gw.Addresses != nil {
			cp.Addresses = append([]string(nil), gw.Addresses...)
		}
		if cp.LocalAddress == "" && cp.ExternalIface != "" {
			cp.LocalAddress = localAddr(name, gw)
		}
		out.Gateways[name] = &cp
	}
	for name, prop := range src.Proposals {
		cp := *prop
		out.Proposals[name] = &cp
	}
	for name, pol := range src.Policies {
		cp := *pol
		out.Policies[name] = &cp
	}
	for name, vpn := range src.VPNs {
		cp := *vpn
		if vpn.InlineEndpoints != nil {
			cp.InlineEndpoints = append([]string(nil), vpn.InlineEndpoints...)
		}
		if vpn.TrafficSelectors != nil {
			cp.TrafficSelectors = make(map[string]*config.IPsecTrafficSelector, len(vpn.TrafficSelectors))
			for tsName, ts := range vpn.TrafficSelectors {
				tsCopy := *ts
				cp.TrafficSelectors[tsName] = &tsCopy
			}
		}
		out.VPNs[name] = &cp
	}

	return out
}

// HasDHCPBoundGateway reports whether any IPsec gateway resolves its
// local bind address DYNAMICALLY from a DHCP-managed interface — i.e.
// the gateway sets external-interface, carries no explicit
// local-address (so PrepareConfig resolves local_addrs at apply time),
// and the referenced interface unit is DHCP/DHCPv6-managed. Such a
// gateway's swanctl local_addrs tracks the lease, so a runtime lease
// change (DHCP renew to a new address) must trigger a swanctl
// re-render; otherwise strongSwan keeps binding to the stale IP and the
// tunnel cannot re-establish (#2884).
//
// It returns false when no gateway is lease-dependent, letting the
// daemon skip the swanctl re-render on unrelated DHCP lease refreshes
// (e.g. a management-only interface no IPsec gateway uses) and avoid an
// SA-resetting reload storm.
func HasDHCPBoundGateway(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, gw := range cfg.Security.IPsec.Gateways {
		if gw == nil || gw.ExternalIface == "" || gw.LocalAddress != "" {
			continue
		}
		if interfaceRefIsDHCP(cfg, gw.ExternalIface) {
			return true
		}
	}
	return false
}

func interfaceRefUnit(cfg *config.Config, ifaceRef string) (*config.InterfaceConfig, int, bool) {
	if cfg == nil {
		return nil, 0, false
	}
	ref := cfg.SplitInterfaceUnitRef(ifaceRef)
	ifc := cfg.Interfaces.Interfaces[ref.Base]
	if ifc == nil {
		return nil, 0, false
	}
	if !ref.HasUnit {
		return ifc, 0, true
	}
	unitNum, err := strconv.Atoi(ref.UnitTok)
	if err != nil {
		return nil, 0, false
	}
	return ifc, unitNum, true
}

// interfaceRefIsDHCP reports whether the interface reference (e.g.
// "ge-0/0/0" or "ge-0/0/0.0") names a unit configured for DHCPv4 or
// DHCPv6. A bare reference (no unit) matches if ANY of the interface's
// units is DHCP-managed. Mirrors resolveConfiguredInterfaceAddress's
// base/unit parsing so the two derivations cannot drift.
func interfaceRefIsDHCP(cfg *config.Config, ifaceRef string) bool {
	// RETH gateway references resolve to a physical member on bondless
	// clusters; check both the logical RETH unit and its active member.
	refs := []string{ifaceRef}
	if cfg != nil {
		if resolved := cfg.ResolveReth(ifaceRef); resolved != ifaceRef {
			refs = append(refs, resolved)
		}
	}
	for _, ref := range refs {
		ifc, unitNum, ok := interfaceRefUnit(cfg, ref)
		if !ok {
			continue
		}
		split := cfg.SplitInterfaceUnitRef(ref)
		if split.HasUnit {
			unit := ifc.Units[unitNum]
			if unit != nil && (unit.DHCP || unit.DHCPv6) {
				return true
			}
			continue
		}
		for _, unit := range ifc.Units {
			if unit != nil && (unit.DHCP || unit.DHCPv6) {
				return true
			}
		}
	}
	return false
}

// resolveInterfaceAddress selects the local-address to bind for an IKE SA
// from the external interface, constrained to the remote gateway's address
// family. family is the resolved remote family hint (4, 6, or 0 for
// "either" — see gatewayRemoteFamilyHint). Constraining by family is what
// keeps a dual-stack appliance from sourcing the SA out of the wrong family
// vs the resolved peer (#2757): if the remote is/resolves to IPv6, the IPv6
// local-address is chosen, and vice versa.
//
// If the constrained family yields no local-address on the interface (the
// interface is single-stack in the other family), we fall back to a
// family-agnostic selection. A complete miss still returns ""; renderConfig
// treats that as an unresolved external-interface and skips the VPN rather
// than omitting local_addrs and allowing a bind to every local interface.
func resolveInterfaceAddress(cfg *config.Config, ifaceRef string, family int) string {
	if addr := resolveInterfaceAddressFamily(cfg, ifaceRef, family); addr != "" {
		return addr
	}
	if family != 0 {
		// The remote family has no matching local-address on this
		// interface — fall back to whatever the interface offers, then
		// report an empty result if neither family has an address.
		return resolveInterfaceAddressFamily(cfg, ifaceRef, 0)
	}
	return ""
}

func resolveInterfaceAddressFamily(cfg *config.Config, ifaceRef string, family int) string {
	if addr := resolveConfiguredInterfaceAddress(cfg, ifaceRef, family); addr != "" {
		return addr
	}

	resolvedRef := cfg.ResolveReth(ifaceRef)
	// ResolveKernelIfName maps Junos unit refs to the netdev actually
	// created by the kernel (unit-0 collapse, VLAN ID, IRB bridge, and
	// tunnel mapping). LinuxIfName only rewrites slashes and therefore
	// leaves unit suffixes that net.InterfaceByName cannot resolve.
	for _, name := range []string{
		cfg.ResolveKernelIfName(ifaceRef),
		cfg.ResolveKernelIfName(resolvedRef),
		config.LinuxIfName(resolvedRef),
		config.LinuxIfName(ifaceRef),
	} {
		if addr := resolveKernelInterfaceAddress(name, family); addr != "" {
			return addr
		}
	}

	return ""
}

// resolveGatewayFamilyHints computes the remote address-family hint for every
// gateway that needs an external-interface local-address resolution
// (LocalAddress unset, ExternalIface set), keyed by gateway name. The hint
// is pure — a literal address classifies directly and a dynamic-hostname
// gateway is responder-only with no remote family (#14590) — so no DNS
// lookup and no worker pool are involved.
func resolveGatewayFamilyHints(gateways map[string]*config.IPsecGateway) map[string]int {
	hints := make(map[string]int, len(gateways))
	for name, gw := range gateways {
		if gw == nil || gw.LocalAddress != "" || gw.ExternalIface == "" {
			continue
		}
		hints[name] = gatewayRemoteFamilyHint(gw)
	}
	return hints
}

// gatewayRemoteFamilyHint determines the address family (4, 6, or 0 for
// either) that the local-address for this gateway must match. Delegates to
// config.IPsecGatewayRemoteFamilyHint so commit-time validation (#19498) and
// PrepareConfig share one pure derivation with no DNS lookup (#14590).
func gatewayRemoteFamilyHint(gw *config.IPsecGateway) int {
	return config.IPsecGatewayRemoteFamilyHint(gw)
}

// prepareConfigFromConfig is PrepareConfig resolved from the configuration ALONE (#9641).
// It replays a stored generation's render without the kernel, which cannot be
// replayed for the past. runtime names every gateway whose production local
// address could have come from the kernel, and that gateway's LocalAddress is
// left empty here.
//
// It mirrors resolveInterfaceAddress. Production takes the configured unit
// address for the remote family hint when there is one, and asks the kernel
// only when there is not. So a configured address found here is exactly
// production's answer, and a miss is runtime. The hint is pure (#14590): a
// dynamic hostname is a responder identity, never DNS-resolved, so it is
// family-agnostic unless it is an IP literal.
func prepareConfigFromConfig(cfg *config.Config) (*config.IPsecConfig, map[string]bool) {
	runtime := map[string]bool{}
	if cfg == nil {
		return nil, runtime
	}
	out := prepareConfig(cfg, func(name string, gw *config.IPsecGateway) string {
		family := gatewayRemoteFamilyHint(gw)
		addr := resolveConfiguredInterfaceAddress(cfg, gw.ExternalIface, family)
		if addr == "" && family != 0 {
			// Match resolveInterfaceAddress's single-stack fallback. The
			// preferred family may be absent while the interface still has
			// a usable configured address from the other family.
			addr = resolveConfiguredInterfaceAddress(cfg, gw.ExternalIface, 0)
		}
		if addr == "" {
			runtime[name] = true
		}
		return addr
	})
	return out, runtime
}

func resolveConfiguredInterfaceAddress(cfg *config.Config, ifaceRef string, family int) string {
	return config.ResolveIPsecConfiguredInterfaceAddress(cfg, ifaceRef, family)
}

func selectUnitAddress(unit *config.InterfaceUnit, family int) string {
	return config.SelectIPsecUnitAddress(unit, family)
}

func resolveKernelInterfaceAddress(ifaceName string, family int) string {
	if ifaceName == "" {
		return ""
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	candidates := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		candidates = append(candidates, addr.String())
	}
	// A global address always wins over a link-local one regardless of
	// kernel enumeration order (#2885); zone-qualify a link-local result with
	// the interface name so strongSwan can disambiguate fe80:: on a
	// multi-interface box.
	if addr := selectFamilyAddress(candidates, family); addr != "" {
		return zoneQualify(addr, ifaceName)
	}
	return ""
}

// selectFamilyAddress chooses one address from candidates for the requested
// family, delegating to config.SelectIPsecFamilyAddress (#2885, #19498).
func selectFamilyAddress(candidates []string, family int) string {
	return config.SelectIPsecFamilyAddress(candidates, family)
}

// zoneQualify appends the IPv6 zone (%<iface>) to a link-local source address,
// delegating to config.ZoneQualifyIPsecAddress (#2885, #19498).
func zoneQualify(addr, ifaceName string) string {
	return config.ZoneQualifyIPsecAddress(addr, ifaceName)
}

func addressFamilyHint(addr string) int {
	return config.IPsecEndpointListFamilyHint(addr)
}

func matchFamily(ip net.IP, family int) string {
	return config.MatchIPsecAddressFamily(ip, family)
}
