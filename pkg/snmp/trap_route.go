package snmp

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// trapDialTimeout bounds trap UDP dials and hostname resolution for a single
// target so one unresponsive target cannot monopolize the serial trap worker.
const trapDialTimeout = 2 * time.Second

// trapRouteCandidate summarizes the best deliverable kernel FIB route found
// for a target IP in one routing context (either the unbound main routing
// context or a configured management VRF).
type trapRouteCandidate struct {
	reachable bool
	prefixLen int
}

// lookupTrapRoutesFn, lookupTrapZoneVRFMatchFn, lookupTrapIPsFn,
// sendTrapOnVRFFn, and agentAddrForTargetOnVRFFn are seams for deterministic
// unit tests; production always uses the OS/netlink and standard-library
// implementations.
var (
	lookupTrapRoutesFn        = lookupTrapRoutesOS
	lookupTrapZoneVRFMatchFn  = lookupTrapZoneVRFMatchOS
	lookupTrapIPsFn           = lookupTrapIPsDefault
	sendTrapOnVRFFn           = sendTrapOnVRF
	agentAddrForTargetOnVRFFn = agentAddrForTargetOnVRF
)

func lookupTrapIPsDefault(host string, timeout time.Duration) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// chooseTrapRoutingDevice selects between the main routing context ("") and
// vrfDevice for one target IP from the FIB lookup results in both contexts
// (#19338).
//
// Policy:
//   - No management VRF configured (vrfDevice == ""): always use main ("").
//   - Only one context has a deliverable route: use that context. This keeps
//     #11427 management-only receivers on vrf-mgmt while letting in-band
//     receivers on data interfaces leave via the main table.
//   - Both contexts have a deliverable route: use the strictly more-specific
//     (longer-prefix) match so an in-band connected/static route in main (for
//     example trust0's /24 or /64) is never silently misrouted out a vrf-mgmt
//     default route (0.0.0.0/0 or ::/0), and a management subnet/static in
//     vrf-mgmt is never misrouted out a main default route.
//   - Equal prefix length in both contexts (e.g. both carry a default route):
//     prefer vrfDevice to preserve #11427 management-VRF backward compatibility.
//   - Neither context has a deliverable route: return (vrfDevice, false) so
//     the subsequent dial surfaces the kernel error and increments
//     trapsDropped rather than misreporting success.
func chooseTrapRoutingDevice(vrfDevice string, mainCand, vrfCand trapRouteCandidate) (device string, reachable bool) {
	if vrfDevice == "" {
		return "", mainCand.reachable
	}
	switch {
	case vrfCand.reachable && !mainCand.reachable:
		return vrfDevice, true
	case mainCand.reachable && !vrfCand.reachable:
		return "", true
	case vrfCand.reachable && mainCand.reachable:
		if mainCand.prefixLen > vrfCand.prefixLen {
			return "", true
		}
		return vrfDevice, true
	default:
		return vrfDevice, false
	}
}

// resolveTrapTargetAndDevice normalizes target and selects the concrete dial
// address and routing device ("" for the default/main routing context, or
// vrfDevice for the management VRF) shared by both trap transmission and
// SNMPv1 agent-addr source probing (#19338).
//
// When vrfDevice is empty it performs no netlink or DNS lookup and returns the
// normalized target with "". For hostname targets with a management VRF active,
// it resolves once within the dial timeout budget and selects the first
// resolved IP with a deliverable route (along with its winning routing
// context), avoiding duplicate DNS lookups on failure.
func resolveTrapTargetAndDevice(target, vrfDevice string) (dialAddr, device string, err error) {
	addr := normalizeTrapDialAddr(target)
	if vrfDevice == "" {
		return addr, "", nil
	}
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || host == "" {
		return addr, vrfDevice, nil
	}

	// IPv6 link-local literal with an explicit zone (e.g. fe80::2%fxp0):
	// route selection follows the zone interface's VRF membership directly.
	// Non-link-local IP literals carrying a bogus %zone suffix do NOT take the
	// zone branch and instead classify via the dual-FIB lookup so a global
	// address cannot bypass management-VRF selection (#19338).
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		if ip := net.ParseIP(host[:idx]); ip != nil {
			if ip.To4() == nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
				if lookupTrapZoneVRFMatchFn(host[idx+1:], vrfDevice) {
					return addr, vrfDevice, nil
				}
				return addr, "", nil
			}
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
			}
			mainCand, vrfCand := lookupTrapRoutesFn(ip, vrfDevice)
			dev, _ := chooseTrapRoutingDevice(vrfDevice, mainCand, vrfCand)
			return addr, dev, nil
		}
	}

	// IP literal (IPv4, IPv6, or IPv4-mapped IPv6).
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		mainCand, vrfCand := lookupTrapRoutesFn(ip, vrfDevice)
		dev, _ := chooseTrapRoutingDevice(vrfDevice, mainCand, vrfCand)
		return addr, dev, nil
	}

	// Hostname target: resolve once and pick the first reachable IP with its
	// winning routing context.
	ips, lookupErr := lookupTrapIPsFn(host, trapDialTimeout)
	if lookupErr != nil {
		return "", "", lookupErr
	}
	var firstIP net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if firstIP == nil {
			firstIP = ip
		}
		mainCand, vrfCand := lookupTrapRoutesFn(ip, vrfDevice)
		if dev, reachable := chooseTrapRoutingDevice(vrfDevice, mainCand, vrfCand); reachable {
			return net.JoinHostPort(ip.String(), port), dev, nil
		}
	}
	if firstIP != nil {
		return net.JoinHostPort(firstIP.String(), port), vrfDevice, nil
	}
	return "", "", fmt.Errorf("lookup %s: no usable IP address", host)
}
