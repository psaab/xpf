package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// parseVRRPFollowNode20935 parses a VRRP `follow` statement into VRRPFollowConfig (#20935).
// Supports:
//   - hierarchical: `follow { interface ge-0/0/0.0 { vrrp-group 10; } }`
//   - flat-set: `follow interface ge-0/0/0.0 vrrp-group 10`
//   - Keys-packed one-liner: `[follow, interface, ge-0/0/0.0, vrrp-group, 10]`
func parseVRRPFollowNode20935(prop *Node) *VRRPFollowConfig {
	if prop == nil {
		return nil
	}
	// Keys-packed: [follow, interface, <if>, vrrp-group, <id>]
	if len(prop.Keys) >= 5 && prop.Keys[1] == "interface" && prop.Keys[3] == "vrrp-group" {
		id, err := strconv.Atoi(strings.TrimSpace(prop.Keys[4]))
		if err != nil {
			return nil
		}
		return &VRRPFollowConfig{
			Interface: strings.TrimSpace(prop.Keys[2]),
			GroupID:   id,
		}
	}
	for _, inst := range namedInstances(prop.FindChildren("interface")) {
		ifName := strings.TrimSpace(inst.name)
		if ifName == "" {
			continue
		}
		var idRaw string
		if vgNode := inst.node.FindChild("vrrp-group"); vgNode != nil {
			idRaw = nodeVal(vgNode)
		} else {
			for i := 1; i+1 < len(inst.node.Keys); i++ {
				if inst.node.Keys[i] == "vrrp-group" {
					idRaw = inst.node.Keys[i+1]
					break
				}
			}
		}
		if idRaw == "" {
			continue
		}
		id, err := strconv.Atoi(strings.TrimSpace(idRaw))
		if err != nil {
			continue
		}
		return &VRRPFollowConfig{
			Interface: ifName,
			GroupID:   id,
		}
	}
	return nil
}

// splitVRRPFollowIfRef splits a follow interface reference into (ifName, unitNum).
// Examples: "ge-0/0/0.100" -> ("ge-0/0/0", 100), "irb.10" -> ("irb", 10),
// "ge-0/0/0" -> ("ge-0/0/0", 0).
func splitVRRPFollowIfRef(ref string) (string, int) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", 0
	}
	if dot := strings.LastIndexByte(ref, '.'); dot > 0 && dot+1 < len(ref) {
		if u, err := strconv.Atoi(ref[dot+1:]); err == nil && u >= 0 {
			return ref[:dot], u
		}
	}
	return ref, 0
}

// ResolveVRRPFollowLeader resolves the leader VRRP group referenced by follow (#20935).
// Prefers a leader group matching `family` ("inet" or "inet6"), falling back to the
// opposite family if the leader interface/unit only runs a single-family group with that
// VRID (matching Teraplane VRRPGroup.Leader semantics). Returns ok=false when the leader
// interface, unit, or VRRP group does not exist or is disabled.
func (c *Config) ResolveVRRPFollowLeader(family string, follow *VRRPFollowConfig) (leaderIf string, leaderUnit int, leaderFamily string, leaderGroup *VRRPGroup, ok bool) {
	return c.resolveVRRPFollowLeaderExcluding(nil, family, follow)
}

// ResolveVRRPFollowLeaderFor resolves the leader for follower `self`, skipping
// `self` when an opposite-family leader exists on the same unit (#20935).
func (c *Config) ResolveVRRPFollowLeaderFor(self *VRRPGroup, family string, follow *VRRPFollowConfig) (leaderIf string, leaderUnit int, leaderFamily string, leaderGroup *VRRPGroup, ok bool) {
	return c.resolveVRRPFollowLeaderExcluding(self, family, follow)
}

func (c *Config) resolveVRRPFollowLeaderExcluding(self *VRRPGroup, family string, follow *VRRPFollowConfig) (leaderIf string, leaderUnit int, leaderFamily string, leaderGroup *VRRPGroup, ok bool) {
	if c == nil || follow == nil || follow.Interface == "" {
		return "", 0, "", nil, false
	}
	ifName, unitNum := splitVRRPFollowIfRef(follow.Interface)
	ifc := c.Interfaces.Interfaces[ifName]
	if ifc == nil || ifc.Disable {
		return "", 0, "", nil, false
	}
	unit := ifc.Units[unitNum]
	if unit == nil || unit.Disable || len(unit.VRRPGroups) == 0 {
		return "", 0, "", nil, false
	}
	gkeys := make([]string, 0, len(unit.VRRPGroups))
	for k := range unit.VRRPGroups {
		gkeys = append(gkeys, k)
	}
	sort.Strings(gkeys)

	var fallbackFam string
	var fallbackGroup *VRRPGroup
	var selfFam string
	for _, gk := range gkeys {
		lg := unit.VRRPGroups[gk]
		if lg == nil || lg.ID != follow.GroupID {
			continue
		}
		lgFam := "inet"
		if vrrpGroupIsIPv6Key(gk, lg) {
			lgFam = "inet6"
		}
		// Never match the follower itself (or a same-family follower when an
		// opposite-family non-follower leader exists on the same unit).
		if self != nil && lg == self {
			selfFam = lgFam
			continue
		}
		if family == "" || lgFam == family {
			if lg.Follow == nil || fallbackGroup == nil {
				return ifName, unitNum, lgFam, lg, true
			}
		}
		if fallbackGroup == nil || (fallbackGroup.Follow != nil && lg.Follow == nil) {
			fallbackFam = lgFam
			fallbackGroup = lg
		}
	}
	if fallbackGroup != nil {
		return ifName, unitNum, fallbackFam, fallbackGroup, true
	}
	if self != nil && selfFam != "" {
		return ifName, unitNum, selfFam, self, true
	}
	return "", 0, "", nil, false
}

// validateVRRPFollowStrict20935 enforces VRRP follower invariants at commit time (#20935):
//   - follow target must name an existing, enabled interface/unit with the referenced VRID;
//   - self-follow is forbidden;
//   - chained/cyclic follow (following another follower) is forbidden;
//   - election-only knobs (priority, preempt/no-preempt, advertise-interval, fast-interval,
//     inet6-advertise-interval, version, checksum-mode, track, authentication) are forbidden
//     on a follower because a follower runs no election and emits no adverts.
func validateVRRPFollowStrict20935(cfg *Config) error {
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
		if ifc == nil || ifc.Disable {
			continue
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for n := range ifc.Units {
			unitNums = append(unitNums, n)
		}
		sort.Ints(unitNums)
		for _, un := range unitNums {
			unit := ifc.Units[un]
			if unit == nil || unit.Disable || len(unit.VRRPGroups) == 0 {
				continue
			}
			gkeys := make([]string, 0, len(unit.VRRPGroups))
			for k := range unit.VRRPGroups {
				gkeys = append(gkeys, k)
			}
			sort.Strings(gkeys)
			for _, gk := range gkeys {
				vg := unit.VRRPGroups[gk]
				if vg == nil || vg.Follow == nil {
					continue
				}
				fam := "inet"
				if vrrpGroupIsIPv6Key(gk, vg) {
					fam = "inet6"
				}
				where := fmt.Sprintf("interfaces %s unit %d vrrp-group %d", ifName, un, vg.ID)
				if vg.Follow.Interface == "" || vg.Follow.GroupID < MinVRRPGroupID || vg.Follow.GroupID > MaxVRRPGroupID {
					return fmt.Errorf("%s: invalid follow target %q vrrp-group %d",
						where, vg.Follow.Interface, vg.Follow.GroupID)
				}
				// Reject election-only knobs on followers.
				if vg.PrioritySet {
					return fmt.Errorf("%s: follower cannot set priority (followers run no election)", where)
				}
				if vg.PreemptSet || vg.PreemptHoldTime != 0 {
					return fmt.Errorf("%s: follower cannot set preempt/no-preempt (followers run no election)", where)
				}
				if vg.AdvertiseInterval != 0 || vg.FastIntervalMS != 0 || vg.Inet6AdvertiseIntervalMS != 0 {
					return fmt.Errorf("%s: follower cannot set advertisement intervals (followers emit no adverts)", where)
				}
				if vg.Version != 0 {
					return fmt.Errorf("%s: follower cannot set version (followers emit no adverts)", where)
				}
				if vg.ChecksumMode != "" {
					return fmt.Errorf("%s: follower cannot set checksum-mode (followers emit no adverts)", where)
				}
				if len(vg.TrackInterfaces) > 0 || vg.TrackInterface != "" || vg.TrackPriorityDelta != 0 {
					return fmt.Errorf("%s: follower cannot configure track interfaces (track on the leader instead)", where)
				}
				if vg.AuthType != "" || vg.AuthKey.Reveal() != "" {
					return fmt.Errorf("%s: follower cannot configure authentication (followers emit no adverts)", where)
				}

				leaderIf, leaderUnit, leaderFam, leaderGroup, ok := cfg.resolveVRRPFollowLeaderExcluding(vg, fam, vg.Follow)
				if !ok {
					return fmt.Errorf("%s: follow target %s vrrp-group %d not found or disabled",
						where, vg.Follow.Interface, vg.Follow.GroupID)
				}
				if leaderIf == ifName && leaderUnit == un && leaderGroup.ID == vg.ID && leaderFam == fam {
					return fmt.Errorf("%s: cannot follow itself", where)
				}
				if leaderGroup.Follow != nil {
					return fmt.Errorf("%s: cannot follow %s.%d vrrp-group %d because it is itself a follower (chained or cyclic follow is forbidden)",
						where, leaderIf, leaderUnit, leaderGroup.ID)
				}
			}
		}
	}
	return nil
}
