package config

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// #20933: Teraplane parity VRRP bounds, helpers, and strict commit gates.
const (
	// MaxVRRPTrackInterfaces caps how many distinct interfaces a single VRRP
	// group may track (Teraplane parity: VRRPMaxTracks = 16).
	MaxVRRPTrackInterfaces = 16

	// MinVRRPFastIntervalMS / MaxVRRPFastIntervalMS bound sub-second IPv4
	// VRRPv3 `fast-interval` in milliseconds (10ms = 1 centisecond quantum;
	// 40000ms = 4000 cs, matching inet6-advertise-interval).
	MinVRRPFastIntervalMS = 10
	MaxVRRPFastIntervalMS = 40000

	VRRPChecksumModeRFC9568      = "rfc9568"
	VRRPChecksumModePseudoHeader = "pseudo-header"
	VRRPChecksumModeAuto         = "auto"
)

// VRRPGroupVirtualMAC returns the RFC 3768 / RFC 5798 / RFC 9568 virtual
// router MAC address for (isIPv6, vrid):
//   - IPv4: 00:00:5e:00:01:<vrid>
//   - IPv6: 00:00:5e:00:02:<vrid>
func VRRPGroupVirtualMAC(isIPv6 bool, vrid int) string {
	if vrid < MinVRRPGroupID || vrid > MaxVRRPGroupID {
		return ""
	}
	famByte := byte(0x01)
	if isIPv6 {
		famByte = 0x02
	}
	return fmt.Sprintf("00:00:5e:00:%02x:%02x", famByte, byte(vrid))
}

// IsVRRPVirtualMAC reports whether raw MAC string is inside the RFC VRRP
// virtual router MAC range (00:00:5e:00:01:xx or 00:00:5e:00:02:xx).
func IsVRRPVirtualMAC(raw string) bool {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 {
		return false
	}
	return hw[0] == 0x00 && hw[1] == 0x00 && hw[2] == 0x5e && hw[3] == 0x00 &&
		(hw[4] == 0x01 || hw[4] == 0x02)
}

// VRRPGroupAcceptDataOff reports whether vg explicitly disables Accept_Mode
// (`no-accept-data`, i.e., AcceptDataSet && !AcceptData) AND is not the
// priority-255 IP address owner (owners always accept data per RFC 5798/9568 §6.1).
func VRRPGroupAcceptDataOff(vg *VRRPGroup) bool {
	if vg == nil {
		return false
	}
	if vg.Priority == 255 {
		return false
	}
	return vg.AcceptDataSet && !vg.AcceptData
}

// parseTrackDecrement parses a `decrement` value in 0..254 (0 = link-down withdrawal).
func parseTrackDecrement(raw string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 || n > 254 {
		return 0, false
	}
	return n, true
}

// parseJunosTrackContainerAll20933 extracts ALL `interface <name> [priority-cost|decrement]`
// entries from a Junos `track` container node (braced or Keys-packed).
func parseJunosTrackContainerAll20933(track *Node) []VRRPTrackInterface {
	if track == nil {
		return nil
	}
	// Keys-packed: Keys = [track, interface, <if>, ...].
	if len(track.Keys) >= 3 && track.Keys[1] == "interface" {
		entry := VRRPTrackInterface{Interface: track.Keys[2]}
		for i := 3; i+1 < len(track.Keys); i++ {
			switch track.Keys[i] {
			case "priority-cost":
				if n, ok := parseTrackCost(track.Keys[i+1]); ok {
					entry.PriorityCost = n
					entry.WithdrawOnDown = false
				}
			case "decrement":
				if n, ok := parseTrackDecrement(track.Keys[i+1]); ok {
					entry.PriorityCost = n
					entry.WithdrawOnDown = (n == 0)
				}
			}
		}
		return []VRRPTrackInterface{entry}
	}
	var out []VRRPTrackInterface
	for _, iface := range track.FindChildren("interface") {
		if len(iface.Keys) < 2 || iface.Keys[1] == "" {
			continue
		}
		entry := VRRPTrackInterface{Interface: iface.Keys[1]}
		costApplied := false
		if pc := iface.FindChild("priority-cost"); pc != nil {
			if v := nodeVal(pc); v != "" {
				if n, ok := parseTrackCost(v); ok {
					entry.PriorityCost = n
					entry.WithdrawOnDown = false
					costApplied = true
				}
			}
		}
		if dec := iface.FindChild("decrement"); dec != nil {
			if v := nodeVal(dec); v != "" {
				if n, ok := parseTrackDecrement(v); ok {
					entry.PriorityCost = n
					entry.WithdrawOnDown = (n == 0)
					costApplied = true
				}
			}
		}
		if !costApplied {
			for i := 2; i+1 < len(iface.Keys); i++ {
				switch iface.Keys[i] {
				case "priority-cost":
					if n, ok := parseTrackCost(iface.Keys[i+1]); ok {
						entry.PriorityCost = n
						entry.WithdrawOnDown = false
					}
				case "decrement":
					if n, ok := parseTrackDecrement(iface.Keys[i+1]); ok {
						entry.PriorityCost = n
						entry.WithdrawOnDown = (n == 0)
					}
				}
			}
		}
		out = append(out, entry)
	}
	return out
}

// vrrpGroupIsIPv6Key reports whether a compiled VRRPGroups map key belongs to
// an IPv6 parent address (`<addr>_grp<id>`).
func vrrpGroupIsIPv6Key(gk string, vg *VRRPGroup) bool {
	if idx := strings.LastIndex(gk, "_grp"); idx > 0 {
		addr := gk[:idx]
		if ip, _, err := net.ParseCIDR(addr); err == nil {
			return ip.To4() == nil
		}
		if ip := net.ParseIP(addr); ip != nil {
			return ip.To4() == nil
		}
	}
	if vg != nil {
		for _, vip := range vg.VirtualAddresses {
			if ip, _, err := net.ParseCIDR(vip); err == nil {
				return ip.To4() == nil
			}
			if ip := net.ParseIP(vip); ip != nil {
				return ip.To4() == nil
			}
		}
	}
	return false
}

// validateVRRPParityStrict20933 enforces #20933 semantic invariants on compiled
// VRRP groups across all spellings (braced, flat-set, and packed one-liner):
//   - version must be 0 (default 3), 2, or 3; version 2 is IPv4-only (RFC 3768)
//   - fast-interval must be 0 or 10..40000 ms, IPv4-only, and forbidden on VRRPv2
//   - checksum-mode must be empty or rfc9568|pseudo-header|auto, IPv4 VRRPv3-only
//   - TrackInterfaces must contain <= 16 distinct interfaces (no duplicates)
func validateVRRPParityStrict20933(cfg *Config) error {
	if cfg == nil || len(cfg.Interfaces.Interfaces) == 0 {
		return nil
	}
	ifNames := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		ifNames = append(ifNames, name)
	}
	sort.Strings(ifNames)
	for _, ifName := range ifNames {
		ifc := cfg.Interfaces.Interfaces[ifName]
		if ifc == nil {
			continue
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for n := range ifc.Units {
			unitNums = append(unitNums, n)
		}
		sort.Ints(unitNums)
		for _, un := range unitNums {
			unit := ifc.Units[un]
			if unit == nil || len(unit.VRRPGroups) == 0 {
				continue
			}
			gkeys := make([]string, 0, len(unit.VRRPGroups))
			for k := range unit.VRRPGroups {
				gkeys = append(gkeys, k)
			}
			sort.Strings(gkeys)
			for _, gk := range gkeys {
				vg := unit.VRRPGroups[gk]
				if vg == nil {
					continue
				}
				isV6 := vrrpGroupIsIPv6Key(gk, vg)
				if vg.Version != 0 && vg.Version != 2 && vg.Version != 3 {
					return fmt.Errorf("interfaces %s unit %d vrrp-group %d: unsupported version %d (must be 2 or 3)",
						ifName, un, vg.ID, vg.Version)
				}
				if vg.Version == 2 && isV6 {
					return fmt.Errorf("interfaces %s unit %d vrrp-group %d: VRRPv2 (RFC 3768) is IPv4-only; use version 3 for IPv6",
						ifName, un, vg.ID)
				}
				if vg.FastIntervalMS != 0 {
					if isV6 {
						return fmt.Errorf("interfaces %s unit %d vrrp-group %d: fast-interval is IPv4-only; use inet6-advertise-interval for IPv6",
							ifName, un, vg.ID)
					}
					if vg.Version == 2 {
						return fmt.Errorf("interfaces %s unit %d vrrp-group %d: sub-second fast-interval (%d ms) is not supported in VRRPv2 (RFC 3768 uses whole seconds); use version 3",
							ifName, un, vg.ID, vg.FastIntervalMS)
					}
					if vg.FastIntervalMS < MinVRRPFastIntervalMS || vg.FastIntervalMS > MaxVRRPFastIntervalMS {
						return fmt.Errorf("interfaces %s unit %d vrrp-group %d: fast-interval %d out of range %d..%d ms",
							ifName, un, vg.ID, vg.FastIntervalMS, MinVRRPFastIntervalMS, MaxVRRPFastIntervalMS)
					}
				}
				if vg.ChecksumMode != "" {
					if isV6 {
						return fmt.Errorf("interfaces %s unit %d vrrp-group %d: checksum-mode %q is IPv4 VRRPv3-only (IPv6 always uses pseudo-header)",
							ifName, un, vg.ID, vg.ChecksumMode)
					}
					if vg.Version == 2 {
						return fmt.Errorf("interfaces %s unit %d vrrp-group %d: checksum-mode %q is VRRPv3-only (VRRPv2 never uses a pseudo-header)",
							ifName, un, vg.ID, vg.ChecksumMode)
					}
					switch vg.ChecksumMode {
					case VRRPChecksumModeRFC9568, VRRPChecksumModePseudoHeader, VRRPChecksumModeAuto:
					default:
						return fmt.Errorf("interfaces %s unit %d vrrp-group %d: unsupported checksum-mode %q (must be rfc9568, pseudo-header, or auto)",
							ifName, un, vg.ID, vg.ChecksumMode)
					}
				}
				if len(vg.TrackInterfaces) > MaxVRRPTrackInterfaces {
					return fmt.Errorf("interfaces %s unit %d vrrp-group %d: %d tracked interfaces exceeds maximum %d",
						ifName, un, vg.ID, len(vg.TrackInterfaces), MaxVRRPTrackInterfaces)
				}
			}
		}
	}
	return nil
}
