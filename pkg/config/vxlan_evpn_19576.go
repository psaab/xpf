package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
)

// evpnVNIComparisons counts EVPN extended-vni-list lookup/comparison steps
// during assembly and BridgeDomainEVPNEnabled queries so tests can verify O(V)
// assembly and O(1) membership lookups (#20924).
var evpnVNIComparisons atomic.Int64

const (
	minVXLANVNI19576 = 1
	maxVXLANVNI19576 = 16777215 // 2^24 - 1 (RFC 7348)
)

// compileBridgeDomainVXLAN19576 compiles `bridge-domains <bd> vxlan { ... }`
// in both hierarchical and flat-set AST shapes (#19576).
func compileBridgeDomainVXLAN19576(bdLeaves *Node, bd *BridgeDomainConfig, lenient bool, warnings *[]string) error {
	if bdLeaves == nil || bd == nil {
		return nil
	}
	vxlanNodes := bdLeaves.FindChildren("vxlan")
	if len(vxlanNodes) == 0 {
		return nil
	}
	var vxSchema *schemaNode
	if schemaBridgeDomains != nil && schemaBridgeDomains.wildcard != nil {
		vxSchema = schemaBridgeDomains.wildcard.children["vxlan"]
	}
	if bd.VXLAN == nil {
		bd.VXLAN = &BridgeVXLANConfig{}
	}
	vx := bd.VXLAN

	for _, vxNode := range vxlanNodes {
		if vxNode == nil {
			continue
		}
		var children []*Node
		if vxSchema != nil {
			children = expandFlatRun(hoistAndSplitRun8939(packedTopChildren(vxNode, vxSchema), vxSchema), vxSchema)
		} else {
			children = vxNode.Children
		}
		for _, child := range children {
			if child == nil {
				continue
			}
			if err := applyBridgeVXLANChild19576(bd.Name, vx, child, lenient, warnings); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyBridgeVXLANChild19576(bdName string, vx *BridgeVXLANConfig, child *Node, lenient bool, warnings *[]string) error {
	switch child.Name() {
	case "vni":
		raw := strings.TrimSpace(nodeVal(child))
		vx.vniExplicit = true
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || n < minVXLANVNI19576 || n > maxVXLANVNI19576 {
			msg := fmt.Sprintf("invalid vxlan vni %q (must be %d-%d)", raw, minVXLANVNI19576, maxVXLANVNI19576)
			vx.invalidVXLANOptions = append(vx.invalidVXLANOptions, msg)
			if err := recordOrRejectBridgeOpt19575(fmt.Sprintf("bridge-domain %s: %s", bdName, msg), lenient, warnings); err != nil {
				return err
			}
			return nil
		}
		vx.VNI = uint32(n)
	case "ingress-node-replication":
		vx.IngressNodeReplication = true
		vx.EVPN = true
	case "static-remote-vtep":
		for _, raw := range multiLeafAuthoredValues(child) {
			v := strings.TrimSpace(raw)
			if v != "" {
				// #20741: canonicalize accepted VTEP addresses (including
				// unmapping IPv4-mapped IPv6 spellings like ::ffff:192.0.2.2)
				// before dedup and storage so snapshot lowering and Rust
				// build.rs see the same IPv4/IPv6 address family that strict
				// validation approved.
				if addr, err := parseStrictVTEPAddr19576(v); err == nil {
					v = addr.String()
				}
				vx.StaticRemoteVTEPs = appendUniqueString(vx.StaticRemoteVTEPs, v)
			}
		}
	case "source-interface":
		if v := strings.TrimSpace(nodeVal(child)); v != "" {
			vx.SourceInterface = v
		}
	case "source-address":
		if v := strings.TrimSpace(nodeVal(child)); v != "" {
			if addr, err := parseStrictVTEPAddr19576(v); err == nil {
				v = addr.String()
			}
			vx.SourceAddress = v
		}
	case "underlay-routing-instance":
		if v := strings.TrimSpace(nodeVal(child)); v != "" {
			vx.UnderlayRoutingInstance = v
		}
	case "dst-port":
		raw := strings.TrimSpace(nodeVal(child))
		vx.dstPortExplicit = true
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			msg := fmt.Sprintf("invalid vxlan dst-port %q (must be 1-65535)", raw)
			vx.invalidVXLANOptions = append(vx.invalidVXLANOptions, msg)
			if err := recordOrRejectBridgeOpt19575(fmt.Sprintf("bridge-domain %s: %s", bdName, msg), lenient, warnings); err != nil {
				return err
			}
			return nil
		}
		vx.DstPort = n
	}
	return nil
}

// compileProtocolsEVPN19576 compiles `protocols evpn { ... }` into proto.EVPN (#19576).
func compileProtocolsEVPN19576(node *Node, proto *ProtocolsConfig, lenient bool, warnings *[]string) error {
	if node == nil || proto == nil {
		return nil
	}
	evpnNodes := node.FindChildren("evpn")
	if len(evpnNodes) == 0 {
		return nil
	}
	evpnSchema := schemaProtocols.children["evpn"]
	if proto.EVPN == nil {
		proto.EVPN = &EVPNConfig{}
	}
	ev := proto.EVPN
	for _, evNode := range evpnNodes {
		if evNode == nil {
			continue
		}
		children := expandFlatRun(hoistAndSplitRun8939(packedTopChildren(evNode, evpnSchema), evpnSchema), evpnSchema)
		for _, child := range children {
			if child == nil {
				continue
			}
			switch child.Name() {
			case "encapsulation":
				if v := strings.ToLower(strings.TrimSpace(nodeVal(child))); v != "" {
					ev.Encapsulation = v
				}
			case "extended-vni-list":
				for _, raw := range multiLeafAuthoredValues(child) {
					tok := strings.ToLower(strings.TrimSpace(raw))
					if tok == "" {
						continue
					}
					if tok == "all" {
						ev.ExtendedVNIAll = true
						continue
					}
					n, err := strconv.ParseUint(tok, 10, 32)
					if err != nil || n < minVXLANVNI19576 || n > maxVXLANVNI19576 {
						msg := fmt.Sprintf("protocols evpn: invalid extended-vni-list entry %q (must be 'all' or %d-%d)",
							raw, minVXLANVNI19576, maxVXLANVNI19576)
						ev.invalidEVPNOptions = append(ev.invalidEVPNOptions, msg)
						if err := recordOrRejectBridgeOpt19575(msg, lenient, warnings); err != nil {
							return err
						}
						continue
					}
					if ev.extendedVNISet == nil || ev.extendedVNISetLen != len(ev.ExtendedVNIList) {
						ev.extendedVNISet = make(map[uint32]struct{}, len(ev.ExtendedVNIList)+1)
						for _, existing := range ev.ExtendedVNIList {
							ev.extendedVNISet[existing] = struct{}{}
						}
						ev.extendedVNISetLen = len(ev.ExtendedVNIList)
					}
					vni := uint32(n)
					evpnVNIComparisons.Add(1)
					if _, dup := ev.extendedVNISet[vni]; !dup {
						ev.extendedVNISet[vni] = struct{}{}
						ev.ExtendedVNIList = append(ev.ExtendedVNIList, vni)
						ev.extendedVNISetLen = len(ev.ExtendedVNIList)
					}
				}
			case "default-gateway":
				if v := strings.ToLower(strings.TrimSpace(nodeVal(child))); v != "" {
					ev.DefaultGateway = v
				}
			case "multicast-mode":
				if v := strings.ToLower(strings.TrimSpace(nodeVal(child))); v != "" {
					ev.MulticastMode = v
				}
			}
		}
	}
	return nil
}

// applyBGPFamilyEVPN19576 parses `family evpn [signaling]` at BGP group or neighbor scope.
// Bare `family evpn` or `family evpn signaling` activates L2VPN EVPN; unknown SAFIs
// under `family evpn` fail closed on strict commit and record unsupportedSAFI=true
// on tolerant load so FRR never falls back to default IPv4 unicast activation (#11815/#19576).
func applyBGPFamilyEVPN19576(famNode *Node, scope string, opts compileOpts, warnings *[]string) (signaling bool, unsupportedSAFI bool, err error) {
	if famNode == nil {
		return true, false, nil
	}
	sawSAFI := false
	var bad []string
	accept := func(tok string) {
		sawSAFI = true
		if tok == "signaling" {
			signaling = true
			return
		}
		bad = appendUniqueString(bad, tok)
	}
	if len(famNode.Keys) >= 3 && famNode.Keys[0] == "family" {
		accept(famNode.Keys[2])
	} else if len(famNode.Keys) >= 2 && famNode.Keys[0] == "evpn" {
		accept(famNode.Keys[1])
	}
	for _, child := range famNode.Children {
		if child != nil && child.Name() != "" {
			accept(child.Name())
		}
	}
	if !sawSAFI {
		signaling = true
	}
	if len(bad) == 0 {
		return signaling, false, nil
	}
	msg := fmt.Sprintf("%s: unsupported EVPN SAFI %q (only \"signaling\" is supported)", scope, strings.Join(bad, ", "))
	if !opts.lenientBGPSAFI11815 {
		return false, true, fmt.Errorf("%s", msg)
	}
	if warnings != nil {
		*warnings = append(*warnings, msg+" (ignored on tolerant load)")
	}
	return signaling, true, nil
}

// compileBGPGroupFamily19576 dispatches `protocols bgp group <g> family` for
// inet, inet6, and evpn in both compact and braced AST forms (#19576).
func compileBGPGroupFamily19576(
	child *Node,
	groupName string,
	applyGroupFamily func(fn *Node, family string) error,
	familyEVPN *bool,
	unsupportedEVPN *bool,
	opts compileOpts,
	warnings *[]string,
) error {
	applyOne := func(fn *Node, fam string) error {
		switch fam {
		case "inet", "inet6":
			return applyGroupFamily(fn, fam)
		case "evpn":
			ev, badSAFI, err := applyBGPFamilyEVPN19576(fn, fmt.Sprintf("BGP group %q family evpn", groupName), opts, warnings)
			if err != nil {
				return err
			}
			*familyEVPN = *familyEVPN || ev
			if badSAFI {
				*unsupportedEVPN = true
			}
		}
		return nil
	}
	if len(child.Keys) >= 2 {
		return applyOne(child, child.Keys[1])
	}
	for _, fc := range child.Children {
		if err := applyOne(fc, fc.Name()); err != nil {
			return err
		}
	}
	return nil
}

// ResolveBridgeVXLANLocalIP resolves the local VTEP IP for a bridge domain from
// `SourceAddress` or `SourceInterface` against `cfg.Interfaces`.
func ResolveBridgeVXLANLocalIP(cfg *Config, vx *BridgeVXLANConfig) (netip.Addr, bool) {
	if vx == nil {
		return netip.Addr{}, false
	}
	if vx.SourceAddress != "" {
		addr, err := parseStrictVTEPAddr19576(vx.SourceAddress)
		if err == nil {
			return addr, true
		}
		return netip.Addr{}, false
	}
	if vx.SourceInterface == "" || cfg == nil || cfg.Interfaces.Interfaces == nil {
		return netip.Addr{}, false
	}
	base, unitNum, err := SplitVXLANInterfaceUnitRef(vx.SourceInterface)
	if err != nil {
		return netip.Addr{}, false
	}
	ifc := cfg.Interfaces.Interfaces[base]
	if ifc == nil {
		return netip.Addr{}, false
	}
	u := ifc.Units[unitNum]
	if u == nil {
		return netip.Addr{}, false
	}
	for _, raw := range u.Addresses {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			addr := pfx.Addr().Unmap()
			if isValidUnicastVTEPAddr19576(addr) {
				return addr, true
			}
		} else if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			addr = addr.Unmap()
			if isValidUnicastVTEPAddr19576(addr) {
				return addr, true
			}
		}
	}
	return netip.Addr{}, false
}

// BridgeDomainEVPNEnabled reports whether EVPN control plane is enabled for `bd`.
func BridgeDomainEVPNEnabled(cfg *Config, bd *BridgeDomainConfig) bool {
	if bd == nil || bd.VXLAN == nil || bd.VXLAN.VNI == 0 {
		return false
	}
	if bd.VXLAN.EVPN || bd.VXLAN.IngressNodeReplication {
		return true
	}
	if cfg != nil && cfg.Protocols.EVPN != nil {
		ev := cfg.Protocols.EVPN
		if ev.ExtendedVNIAll {
			return true
		}
		if ev.extendedVNISet != nil && ev.extendedVNISetLen == len(ev.ExtendedVNIList) {
			evpnVNIComparisons.Add(1)
			_, ok := ev.extendedVNISet[bd.VXLAN.VNI]
			return ok
		}
		for _, v := range ev.ExtendedVNIList {
			evpnVNIComparisons.Add(1)
			if v == bd.VXLAN.VNI {
				return true
			}
		}
	}
	return false
}

// validateVXLANEVPNStrict19576 validates all VXLAN bridge-domain bindings and
// `protocols evpn` settings fail-closed at commit time (#19576).
func validateVXLANEVPNStrict19576(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	if ev := cfg.Protocols.EVPN; ev != nil {
		if len(ev.invalidEVPNOptions) > 0 {
			return fmt.Errorf("%s", ev.invalidEVPNOptions[0])
		}
		if ev.Encapsulation != "" && ev.Encapsulation != "vxlan" {
			return fmt.Errorf("protocols evpn: unsupported encapsulation %q (only \"vxlan\" is supported)", ev.Encapsulation)
		}
		if ev.DefaultGateway != "" &&
			ev.DefaultGateway != "do-not-advertise" &&
			ev.DefaultGateway != "no-gateway-community" &&
			ev.DefaultGateway != "advertise" {
			return fmt.Errorf("protocols evpn: invalid default-gateway %q (must be do-not-advertise, no-gateway-community, or advertise)", ev.DefaultGateway)
		}
		if ev.MulticastMode != "" && ev.MulticastMode != "ingress-replication" {
			return fmt.Errorf("protocols evpn: invalid multicast-mode %q (only \"ingress-replication\" is supported)", ev.MulticastMode)
		}
		for _, vni := range ev.ExtendedVNIList {
			if vni < minVXLANVNI19576 || vni > maxVXLANVNI19576 {
				return fmt.Errorf("protocols evpn: extended-vni-list VNI %d out of range (%d-%d)",
					vni, minVXLANVNI19576, maxVXLANVNI19576)
			}
		}
	}

	riSet := make(map[string]bool, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri != nil && ri.Name != "" {
			riSet[ri.Name] = true
		}
	}

	seenVNIs := make(map[uint32]string)
	for _, bd := range cfg.BridgeDomains {
		if bd == nil || bd.VXLAN == nil {
			continue
		}
		vx := bd.VXLAN
		if len(vx.invalidVXLANOptions) > 0 {
			return fmt.Errorf("bridge-domain %s: %s", bd.Name, vx.invalidVXLANOptions[0])
		}
		if vx.VNI < minVXLANVNI19576 || vx.VNI > maxVXLANVNI19576 {
			return fmt.Errorf("bridge-domain %s: vxlan vni %d out of range (%d-%d)",
				bd.Name, vx.VNI, minVXLANVNI19576, maxVXLANVNI19576)
		}
		if prevBD, dup := seenVNIs[vx.VNI]; dup {
			return fmt.Errorf("bridge-domain %s: duplicate vxlan vni %d (already bound to bridge-domain %s)",
				bd.Name, vx.VNI, prevBD)
		}
		seenVNIs[vx.VNI] = bd.Name

		if vx.dstPortExplicit && (vx.DstPort < 1 || vx.DstPort > 65535) {
			return fmt.Errorf("bridge-domain %s: vxlan dst-port %d out of range (1-65535)", bd.Name, vx.DstPort)
		}
		if vx.UnderlayRoutingInstance != "" && !riSet[vx.UnderlayRoutingInstance] {
			return fmt.Errorf("bridge-domain %s: vxlan underlay-routing-instance %q is not a declared routing-instance",
				bd.Name, vx.UnderlayRoutingInstance)
		}
		if vx.SourceInterface != "" {
			base, unitNum, err := SplitVXLANInterfaceUnitRef(vx.SourceInterface)
			if err != nil {
				return fmt.Errorf("bridge-domain %s: invalid vxlan source-interface %q: %w",
					bd.Name, vx.SourceInterface, err)
			}
			ifc := cfg.Interfaces.Interfaces[base]
			if ifc == nil || ifc.Units[unitNum] == nil {
				return fmt.Errorf("bridge-domain %s: vxlan source-interface %q is not a declared interface unit",
					bd.Name, vx.SourceInterface)
			}
		}

		var localAddr netip.Addr
		if vx.SourceAddress != "" {
			addr, err := parseStrictVTEPAddr19576(vx.SourceAddress)
			if err != nil {
				return fmt.Errorf("bridge-domain %s: invalid vxlan source-address %q: %w", bd.Name, vx.SourceAddress, err)
			}
			localAddr = addr
		} else if vx.SourceInterface != "" {
			addr, ok := ResolveBridgeVXLANLocalIP(cfg, vx)
			if !ok {
				return fmt.Errorf("bridge-domain %s: vxlan source-interface %q has no valid unicast IP address",
					bd.Name, vx.SourceInterface)
			}
			localAddr = addr
		} else {
			return fmt.Errorf("bridge-domain %s: vxlan requires either source-address or source-interface", bd.Name)
		}

		for _, rawRemote := range vx.StaticRemoteVTEPs {
			remoteAddr, err := parseStrictVTEPAddr19576(rawRemote)
			if err != nil {
				return fmt.Errorf("bridge-domain %s: invalid vxlan static-remote-vtep %q: %w", bd.Name, rawRemote, err)
			}
			if localAddr.IsValid() {
				if remoteAddr == localAddr {
					return fmt.Errorf("bridge-domain %s: vxlan static-remote-vtep %s must not equal local VTEP address",
						bd.Name, remoteAddr)
				}
				if remoteAddr.Is4() != localAddr.Is4() {
					return fmt.Errorf("bridge-domain %s: vxlan static-remote-vtep %s address family does not match local VTEP %s",
						bd.Name, remoteAddr, localAddr)
				}
			}
		}
	}
	// FRR bgpd rejects `address-family l2vpn evpn` inside VRF `router bgp <asn> vrf <name>`
	// stanzas — reject `routing-instances <ri> protocols bgp ... family evpn` at commit (#19576).
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.BGP == nil {
			continue
		}
		for _, n := range ri.BGP.Neighbors {
			if n != nil && n.FamilyEVPN {
				return fmt.Errorf("routing-instance %s: protocols bgp neighbor %s: family evpn is only supported in the master routing instance (FRR l2vpn evpn cannot be configured inside a VRF)",
					ri.Name, n.Address)
			}
		}
	}
	return nil
}

func parseStrictVTEPAddr19576(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		return netip.Addr{}, fmt.Errorf("must be a bare IP address without prefix length")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("not a valid IP address")
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("IPv6 zone ID is not permitted")
	}
	addr = addr.Unmap()
	if !isValidUnicastVTEPAddr19576(addr) {
		return netip.Addr{}, fmt.Errorf("must be a unicast non-unspecified non-multicast IP address")
	}
	return addr, nil
}

func isValidUnicastVTEPAddr19576(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
		return false
	}
	if addr.Is4() && addr == netip.MustParseAddr("255.255.255.255") {
		return false
	}
	return true
}

// SplitVXLANInterfaceUnitRef splits an interface reference (`lo0`, `lo0.0`, `reth0.10`)
// strictly using CanonicalLogicalUnit, failing closed on malformed or multi-dot units (#19576).
func SplitVXLANInterfaceUnitRef(ref string) (string, int, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "", 0, fmt.Errorf("interface reference is empty")
	}
	base, unitStr, hasDot := strings.Cut(trimmed, ".")
	if !hasDot {
		return trimmed, 0, nil
	}
	if base == "" || strings.Contains(unitStr, ".") {
		return "", 0, fmt.Errorf("malformed interface unit %q", ref)
	}
	unitNum, _, err := CanonicalLogicalUnit(unitStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid logical unit %q: %w", unitStr, err)
	}
	return base, unitNum, nil
}
