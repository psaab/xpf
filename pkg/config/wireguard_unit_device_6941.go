package config

// WireGuard unit device resolution (#6941), split out of
// compiler_interfaces.go: adding the rule and its rationale there pushed that
// file past the 1500 LOC [WATCH] modularity floor
// (pkg/refactoraudit). The rule is a self-contained question about ONE leaf --
// which Linux device a unit's tunnel stanza resolves to -- so it reads better
// beside its own reasoning than inline in the interface compiler.

// unitSharesInterfaceWireguardDevice reports whether a unit's own `tunnel`
// stanza should resolve to the INTERFACE's Linux device rather than its own
// "uN" device (#6941).
//
// True only when the interface carries `tunnel mode wireguard` AND the unit
// does not override the mode. Both halves are load-bearing.
//
// WHY THE UNIT SHARES THE DEVICE. An interface-level WireGuard interface is
// ONE persistent TUN, and the emitter produces exactly ONE endpoint for it,
// keyed by the lowest configured unit ref (#1910). At most one device can
// therefore ever carry its WireGuard traffic. Giving such a unit its own
// device produced a netdev that could not:
//
//   - it holds the unit's ADDRESSES, because address placement follows this
//     same name; and
//   - it can hold no endpoint of its own, because the interface's single
//     endpoint binds whichever device the LOWEST unit resolves to.
//
// So whenever the lowest configured unit was not the one carrying the tunnel
// stanza, the unit's addresses sat on one device while the WireGuard engine
// serving that unit's peers ran on another, and routing materialised the loser
// as an orphan. This became reachable rather than merely latent once #7786
// made those per-unit peers actually install: before it, they were discarded,
// so the orphan device referenced nothing.
//
// WHY A MODE-OVERRIDING UNIT KEEPS ITS OWN DEVICE. A unit that writes
// `tunnel mode gre` (or ip6gre/ipip) under a WireGuard interface is a different
// kind of tunnel, and collectAppliedTunnels emits a TunnelConfig per record
// while pkg/routing/tunnel.go keys its desired set by Name. Sharing the name
// would hand routing two records for ONE device with DIFFERENT modes — one
// taking the applyWireguardTunLocked path and one the kernel-tunnel/anchor path
// — which is a conflict rather than the benign same-name/same-mode sharing that
// key already relies on. Every mode-overriding unit (including unit 0, #19424)
// therefore gets its own "uN" device (`wg0u0`, `wg0u3`, ...) and emits its own
// tunnel endpoint, while interface-level WireGuard keeps the base device.
//
// A per-unit WireGuard interface with NO interface-level stanza is likewise
// untouched: each of its units emits its own endpoint through the per-unit
// branch, so each genuinely needs its own device.
func unitSharesInterfaceWireguardDevice(ifc *InterfaceConfig, unitTunnelNode *Node) bool {
	if ifc == nil || ifc.Tunnel == nil || ifc.Tunnel.Mode != TunnelModeWireGuard {
		return false
	}
	// Read the unit's authored mode directly (raw braced children and
	// expanded flat-set runs, matching applyTunnelProps17236 / #14440 / #9156).
	// An absent `mode` means the unit inherits the interface's WireGuard mode.
	if unitTunnelNode == nil {
		return true
	}
	mode := ""
	for _, prop := range unitTunnelNode.Children {
		if prop.Name() == "mode" && nodeVal(prop) != "" {
			mode = nodeVal(prop)
		}
	}
	for _, prop := range tunnelRunChildren9156(unitTunnelNode) {
		if prop.Name() == "mode" && nodeVal(prop) != "" {
			mode = nodeVal(prop)
		}
	}
	if mode == "" {
		return true
	}
	return mode == string(TunnelModeWireGuard)
}

// unitUsesDedicatedTunnelDevice reports whether a unit with its own `tunnel`
// stanza should resolve to a dedicated "<base>u<N>" Linux device (#6941, #19424).
//
//   - Under an interface-level `tunnel mode wireguard`, the base device belongs
//     to the authoritative WireGuard TUN: WG-sharing units stay on the base
//     device (#6941), while EVERY mode-overriding unit — including unit 0
//     (#19424) — gets its own "<base>u<N>" device so it never collides on
//     LinuxName/ifindex with the WireGuard device.
//   - Under a non-WG or nil interface-level tunnel, unit 0 uses the base
//     device and unit N>0 uses "<base>u<N>".
func unitUsesDedicatedTunnelDevice(ifc *InterfaceConfig, unitNum int, unitTunnelNode *Node) bool {
	if unitSharesInterfaceWireguardDevice(ifc, unitTunnelNode) {
		return false
	}
	return unitNum > 0 || (ifc != nil && ifc.Tunnel != nil && ifc.Tunnel.Mode == TunnelModeWireGuard)
}
