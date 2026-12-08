//go:build !linux

package snmp

import "net"

func lookupTrapRoutesOS(_ net.IP, _ string) (mainCand, vrfCand trapRouteCandidate) {
	return trapRouteCandidate{}, trapRouteCandidate{}
}

func lookupTrapZoneVRFMatchOS(_, _ string) bool {
	return false
}
