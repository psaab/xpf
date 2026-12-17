package vrrp

import (
	"net"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

// IRBBridgeMember describes one enabled bridge-domain member port backing a
// pure-userspace `irb.<unit>` gateway (#20934).
type IRBBridgeMember struct {
	UnitRef         string
	LinuxName       string
	ParentLinuxName string
	VLANID          int
}

// ResolveIRBBridgeMembers resolves an `irb.<unit>` interface to its owning
// bridge domain and enabled member ports (#20934). Returns isIRB=false when
// irbRef is not a bridge-domain routing interface.
func ResolveIRBBridgeMembers(cfg *config.Config, irbRef string, tunMap map[string]string) (bdName string, members []IRBBridgeMember, isIRB bool) {
	if cfg == nil || !strings.HasPrefix(irbRef, "irb.") {
		return "", nil, false
	}
	bd := cfg.BridgeDomainForIRB(irbRef)
	if bd == nil {
		return "", nil, false
	}
	refs := cfg.BridgeDomainEnabledMemberUnits(bd)
	out := make([]IRBBridgeMember, 0, len(refs))
	for _, ref := range refs {
		base, unitStr, hasDot := strings.Cut(ref, ".")
		linuxName := cfg.ResolveKernelIfNameWith(ref, tunMap)
		parentLinux := cfg.ResolveKernelIfNameWith(base, tunMap)
		vlanID := 0
		if hasDot && cfg.Interfaces.Interfaces != nil {
			if parsedUnit, err := strconv.Atoi(strings.TrimSpace(unitStr)); err == nil {
				if ifc := cfg.Interfaces.Interfaces[base]; ifc != nil {
					if u := ifc.Units[parsedUnit]; u != nil && u.VlanID > 0 {
						vlanID = u.VlanID
					}
				}
			}
		}
		out = append(out, IRBBridgeMember{
			UnitRef:         ref,
			LinuxName:       linuxName,
			ParentLinuxName: parentLinux,
			VLANID:          vlanID,
		})
	}
	return bd.Name, out, true
}

// IRBBridgeLinkUp evaluates member-driven operational link state for an IRB
// bridge domain (#20934): an IRB gateway is up iff at least one enabled member
// port is operationally up.
func IRBBridgeLinkUp(members []IRBBridgeMember, linkStateFn func(string) (bool, error)) bool {
	if len(members) == 0 || linkStateFn == nil {
		return false
	}
	for _, m := range members {
		name := m.LinuxName
		if name == "" {
			name = m.ParentLinuxName
		}
		if name == "" {
			continue
		}
		if up, err := linkStateFn(name); err == nil && up {
			return true
		}
	}
	return false
}

// BuildIRBFloodAnnounceTargets builds per-member GARP / unsolicited NA targets
// carrying the RFC VRRP virtual MAC for flooding across an IRB bridge domain's
// enabled member ports (#20934).
func BuildIRBFloodAnnounceTargets(members []IRBBridgeMember, vrid uint8, vips []string, burst int) []l2announce.AnnounceTarget {
	if len(members) == 0 || len(vips) == 0 || vrid == 0 {
		return nil
	}
	if burst <= 0 {
		burst = l2announce.DefaultAnnounceBurstCount
	}
	var targets []l2announce.AnnounceTarget
	seen := make(map[string]struct{}, len(members))
	for _, m := range members {
		iface := m.LinuxName
		if iface == "" {
			iface = m.ParentLinuxName
		}
		if iface == "" {
			continue
		}
		if _, dup := seen[iface]; dup {
			continue
		}
		seen[iface] = struct{}{}
		for _, cidr := range vips {
			ip, ipNet, err := net.ParseCIDR(cidr)
			if err != nil {
				if bare := net.ParseIP(strings.TrimSpace(cidr)); bare != nil {
					ip = bare
				} else {
					continue
				}
			}
			isV6 := ip.To4() == nil
			t := l2announce.AnnounceTarget{
				Iface:  iface,
				IP:     ip,
				SrcMAC: VirtualMAC(isV6, vrid),
				Kind:   l2announce.AnnounceVIP,
				Burst:  burst,
			}
			if !isV6 && ipNet != nil {
				if gw, ok := GatewayProbeTarget(ipNet); ok && !gw.Equal(ip.To4()) {
					t.ProbeIP = gw
				}
			}
			targets = append(targets, t)
		}
	}
	return targets
}

// irbMemberNames returns all resolved kernel device names backing an IRB
// instance's bridge domain (#20934).
func (vi *vrrpInstance) irbMemberNames() []string {
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	if !vi.cfg.IsIRB || len(vi.cfg.BridgeMembers) == 0 {
		return nil
	}
	out := make([]string, 0, len(vi.cfg.BridgeMembers))
	for _, m := range vi.cfg.BridgeMembers {
		name := m.LinuxName
		if name == "" {
			name = m.ParentLinuxName
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// syncIRBMemberLinkState evaluates IRBBridgeLinkUp against linkStateFn and
// sets/clears vi.irbAllMembersDown, waking the run loop on transitions (#20934).
func (vi *vrrpInstance) syncIRBMemberLinkState(linkStateFn func(string) (bool, error)) {
	vi.mu.RLock()
	isIRB := vi.cfg.IsIRB
	members := append([]IRBBridgeMember(nil), vi.cfg.BridgeMembers...)
	vi.mu.RUnlock()
	if !isIRB || len(members) == 0 {
		return
	}
	allDown := !IRBBridgeLinkUp(members, linkStateFn)
	vi.mu.Lock()
	changed := vi.irbAllMembersDown != allDown
	vi.irbAllMembersDown = allDown
	vi.mu.Unlock()
	if changed {
		select {
		case vi.configUpdatedCh <- struct{}{}:
		default:
		}
	}
}
