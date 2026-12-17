// Package vrrp manages native VRRPv3 instances for VRRP high availability.
package vrrp

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// MinVRID / MaxVRID bound the VRRP Virtual Router ID that may be advertised on
// the wire. RFC 5798 §5.2.3 defines the VRID as an 8-bit field with a valid
// range of 1..255; 0 is not a usable VRID. The state machine truncates the
// configured GroupID straight onto that byte (instance.go writes
// `uint8(vi.cfg.GroupID)` into the VRID field), so an out-of-range GroupID that
// slips past the config-layer commit gate (validateVRRPGroupIDStrict) on a
// lenient / HA-sync load would otherwise advertise VRID 0 (peer discards) or an
// aliased VRID. The manager range-checks GroupID against these bounds at
// instance creation (#4573) and refuses to build such an instance.
const (
	MinVRID = 1
	MaxVRID = 255
)

// rethVRID is the single checked constructor for the synthesized RETH VRID.
// Keep the range check alongside the 100+RG arithmetic: the config validator
// and the tolerant runtime both need the same boundary, while callers that
// only have an RG id must not duplicate an unchecked addition.
func rethVRID(rgID int) (int, bool) {
	const base = config.RethVRRPGroupIDBase
	if rgID <= 0 || rgID > MaxVRID-base {
		return 0, false
	}
	return base + rgID, true
}

// Instance describes a single VRRP instance.
type Instance struct {
	Interface string
	// Family is the address family this instance advertises: "inet" (IPv4) or
	// "inet6" (IPv6). It is part of the manager instance identity (#5083) so a
	// dual-stack VRRP group — an IPv4 and an IPv6 group sharing one unit AND one
	// VRID — yields TWO distinct instances instead of colliding on
	// (interface, VRID) and silently dropping a family (last-wins). The generic
	// collector (CollectInstances) sets it per Junos family address; the RETH
	// collector (CollectRethInstances) deliberately leaves it empty because a
	// RETH sub-interface carries mixed v4+v6 VIPs on ONE instance that
	// family-detects each VIP at advert time.
	Family            string
	GroupID           int
	Priority          int
	Preempt           bool
	PreemptHoldTime   int // seconds a higher-priority backup waits before preempting a live lower-priority master; 0 = immediate
	AcceptData        bool
	AcceptDataSet     bool     // #20933: explicit accept-data / no-accept-data authored
	Version           int      // #20933: 0/3 = VRRPv3, 2 = VRRPv2 (RFC 3768, IPv4-only)
	ChecksumMode      string   // #20933: "", "pseudo-header", "rfc9568", or "auto"
	UseVirtualMAC     bool     // #20933: emit RFC virtual MACs (00:00:5e:00:01/02:<vrid>) on standalone VRRP
	AdvertiseInterval int      // milliseconds (wire format is centiseconds; v2 whole seconds)
	VirtualAddresses  []string // CIDR notation
	AuthType          string   // "" or "md5"
	AuthKey           string
	TrackInterface    string            // first tracked interface mirror
	TrackPriorityCost int               // first tracked interface cost mirror
	TrackInterfaces   []TrackEntry      // #20933: multi-interface tracking (up to 16)
	IsIRB             bool              // #20934: true when running on a bridge-domain irb.<unit> gateway
	BridgeDomain      string            // #20934: owning bridge domain name when IsIRB is true
	BridgeMembers     []IRBBridgeMember // #20934: enabled bridge-domain member ports for IRB flooding & link state
	Follow            *FollowTarget     // #20935: silent follower target; nil for normal election instances
	GARPCount         int               // gratuitous ARP count per VIP on failover; 0 = default (3)
}

// vrrpTunnelNameMapFn is the vrrp-side twin of pkg/config's tunnelNameMapFn
// (#8862) and pkg/dhcpserver's keaTunnelNameMapFn (#18923). Production holds
// (*config.Config).TunnelNameMap; tests swap it to count builds and assert
// zero builds for group-less configs and at most one build otherwise (#19901).
var vrrpTunnelNameMapFn = (*config.Config).TunnelNameMap

// resolveTrackInterface maps a configured track-interface ref to the kernel
// device the link watcher and netlink lookups must use (#15048), reusing the
// caller's lazily hoisted tunnel-name map (#19901). An empty ref stays empty
// (tracking not configured) and must not be passed to the resolver, which
// would fabricate a name for it.
func resolveTrackInterface(cfg *config.Config, ref string, tunMap map[string]string) string {
	if ref == "" {
		return ""
	}
	return cfg.ResolveKernelIfNameWith(ref, tunMap)
}

// CollectInstances extracts VRRP instances from the interface config.
func CollectInstances(cfg *config.Config) []*Instance {
	if cfg == nil {
		return nil
	}
	rethToPhys := cfg.RethToPhysical()
	var tunMap map[string]string
	var tunMapBuilt bool
	getTunMap := func() map[string]string {
		if !tunMapBuilt {
			tunMap = vrrpTunnelNameMapFn(cfg)
			tunMapBuilt = true
		}
		return tunMap
	}
	var instances []*Instance
	for _, ifName := range sortedIfNames(cfg) {
		ifc := cfg.Interfaces.Interfaces[ifName]
		// #16834/#19478: a disabled interface (or a RETH whose local physical
		// member is disabled on this node) owns no address and must not run
		// standalone VRRP — the same premise #15763/#13149 use to drop its
		// VIPs from every host-inbound drop scope. Without this gate the group
		// still claims MASTER and installs its VIP on a down netdev, so
		// the kernel input chain falls through to policy accept for
		// VIP-destined host traffic (fail-open). CollectRethInstances
		// already skips ifc.Disable (#16590) and intentionally retains
		// member-only disable so checkVIPReadinessForConfig detects link-down
		// and fails over the RG to the healthy peer.
		if ifc == nil || ifc.Disable {
			continue
		}
		if physName, ok := rethToPhys[ifName]; ok {
			if member := cfg.Interfaces.Interfaces[physName]; member != nil && member.Disable {
				continue
			}
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for unitNum := range ifc.Units {
			unitNums = append(unitNums, unitNum)
		}
		sort.Ints(unitNums)
		for _, unitNum := range unitNums {
			unit := ifc.Units[unitNum]
			// #16834: a disabled unit owns no address (see the
			// interface gate above); its vrrp-groups must not run.
			// #19901: skip units without any non-nil VRRP groups BEFORE
			// resolving kernel interface names so group-less configs never
			// build a TunnelNameMap.
			if unit == nil || unit.Disable || len(unit.VRRPGroups) == 0 {
				continue
			}
			groupKeys := make([]string, 0, len(unit.VRRPGroups))
			for vgKey, vg := range unit.VRRPGroups {
				if vg != nil {
					groupKeys = append(groupKeys, vgKey)
				}
			}
			if len(groupKeys) == 0 {
				continue
			}
			sort.Strings(groupKeys)
			// Resolve the CONFIGURED interface+unit to its KERNEL device name
			// via the SSOT resolver (#5083), reusing one lazily constructed
			// tunnel-name map per CollectInstances call (#19901). Storing the
			// raw Junos name (ge-0/0/0) with no unit — as this collector did
			// before — made the manager's net.InterfaceByName("ge-0/0/0") fail
			// so NO instance was ever built for a slash-named interface, and
			// two units sharing a VRID both stored the bare base name and
			// collided on the manager key. ResolveKernelIfNameWith translates
			// the slash form, applies reth resolution, and appends the unit's
			// VLAN tag / unit-number suffix so a VLAN sub-interface
			// (ge-0/0/0.100 → ge-0-0-0.100) and a non-zero unit map to the
			// exact netdev InterfaceByName expects.
			tm := getTunMap()
			unitRef := fmt.Sprintf("%s.%d", ifName, unitNum)
			kernelIf := cfg.ResolveKernelIfNameWith(unitRef, tm)
			bdName, bridgeMembers, isIRB := ResolveIRBBridgeMembers(cfg, unitRef, tm)
			for _, vgKey := range groupKeys {
				vg := unit.VRRPGroups[vgKey]
				vips := config.DedupeVRRPVIPs(vg.VirtualAddresses)
				var resolvedTracks []TrackEntry
				if len(vg.TrackInterfaces) > 0 {
					resolvedTracks = make([]TrackEntry, 0, len(vg.TrackInterfaces))
					for _, tr := range vg.TrackInterfaces {
						resolvedTracks = append(resolvedTracks, TrackEntry{
							Interface:      resolveTrackInterface(cfg, tr.Interface, tm),
							PriorityCost:   tr.PriorityCost,
							WithdrawOnDown: tr.WithdrawOnDown,
						})
					}
				} else if vg.TrackInterface != "" {
					resolvedTracks = []TrackEntry{{
						Interface:    resolveTrackInterface(cfg, vg.TrackInterface, tm),
						PriorityCost: vg.TrackPriorityDelta,
					}}
				}
				inst := &Instance{
					Interface:         kernelIf,
					Family:            vrrpGroupFamily(vips, vgKey),
					GroupID:           vg.ID,
					Priority:          vg.Priority,
					Preempt:           vg.Preempt,
					PreemptHoldTime:   vg.PreemptHoldTime,
					AcceptData:        vg.AcceptData,
					AcceptDataSet:     vg.AcceptDataSet,
					Version:           vg.Version,
					ChecksumMode:      vg.ChecksumMode,
					UseVirtualMAC:     true, // standalone VRRP uses RFC virtual MACs (#20933)
					AdvertiseInterval: vg.AdvertiseInterval,
					VirtualAddresses:  vips,
					AuthType:          vg.AuthType,
					AuthKey:           vg.AuthKey.Reveal(),
					TrackInterface:    resolveTrackInterface(cfg, vg.TrackInterface, tm),
					TrackPriorityCost: vg.TrackPriorityDelta,
					TrackInterfaces:   resolvedTracks,
					IsIRB:             isIRB,
					BridgeDomain:      bdName,
					BridgeMembers:     bridgeMembers,
				}
				if vg.Follow != nil {
					if lif, lunit, lfam, _, ok := cfg.ResolveVRRPFollowLeaderFor(vg, inst.Family, vg.Follow); ok {
						inst.Follow = &FollowTarget{
							Interface: cfg.ResolveKernelIfNameWith(fmt.Sprintf("%s.%d", lif, lunit), tm),
							Family:    lfam,
							GroupID:   vg.Follow.GroupID,
						}
					} else {
						inst.Follow = &FollowTarget{
							Interface: cfg.ResolveKernelIfNameWith(vg.Follow.Interface, tm),
							Family:    inst.Family,
							GroupID:   vg.Follow.GroupID,
						}
					}
				}
				// #16558 / #20933: Junos inet6-advertise-interval (IPv6) and
				// fast-interval (IPv4 VRRPv3) are already milliseconds and take
				// precedence over the whole-second AdvertiseInterval.
				if vg.Inet6AdvertiseIntervalMS > 0 && inst.Family == "inet6" {
					inst.AdvertiseInterval = vg.Inet6AdvertiseIntervalMS
				} else if vg.FastIntervalMS > 0 && inst.Family != "inet6" && vg.Version != 2 {
					inst.AdvertiseInterval = vg.FastIntervalMS
				} else if inst.AdvertiseInterval == 0 {
					inst.AdvertiseInterval = 1000 // default 1s
				} else {
					inst.AdvertiseInterval *= 1000 // config seconds → ms
				}
				instances = append(instances, inst)
			}
		}
	}
	return instances
}

// CollectRethInstances generates VRRP instances for RETH interfaces that have
// a RedundancyGroup > 0. These provide VRRP-backed failover for HA cluster
// RETH interfaces. VRID = 100 + redundancyGroupID.
//
// The advertisement interval defaults to 30ms for sub-100ms failover detection.
// Override via chassis cluster reth-advertise-interval in config.
// GARP counts are read per-RG from chassis cluster redundancy-group gratuitous-arp-count.
func CollectRethInstances(cfg *config.Config, localPriority map[int]int) []*Instance {
	if cfg == nil {
		return nil
	}
	// When no-reth-vrrp is set, the cluster state machine directly manages
	// VIPs/GARPs — skip RETH VRRP instance creation.
	if cc := cfg.Chassis.Cluster; cc != nil && !cc.UsesRethVRRP() {
		return nil
	}

	// Read cluster-level settings for RETH VRRP instances.
	advertInterval := 30 // 30ms default for sub-100ms failover
	garpCounts := map[int]int{}
	preemptMap := map[int]bool{}
	if cc := cfg.Chassis.Cluster; cc != nil {
		if cc.RethAdvertiseInterval > 0 {
			advertInterval = cc.RethAdvertiseInterval
		}
		for _, rg := range cc.RedundancyGroups {
			// #6780: skip a present-but-nil redundancy-group. Every sibling
			// walk of this slice already guards it (compiler_validate_warn.go,
			// compiler_validate_strict_chassis.go); this collector was the
			// outlier.
			if rg == nil {
				continue
			}
			if rg.GratuitousARPCount > 0 {
				garpCounts[rg.ID] = rg.GratuitousARPCount
			}
			preemptMap[rg.ID] = rg.Preempt
		}
	}

	// #17140: the ONE RETH VIP walk lives in pkg/config (RethVIPsByRG).
	// This collector only wraps each (RG, sub-interface, VIPs) entry in an
	// Instance with the per-RG scalars. RG 0, out-of-range VRIDs and empty
	// VIP sets are skipped here, at the caller, because the direct
	// collector is legitimately queried for group 0 (see RethRGOwners).
	byRG := cfg.RethVIPsByRG()

	// Pin deterministic order: RG ascending, then sub-interface name.
	// Instance order must not depend on map iteration: the manager's
	// UpdateInstances is first-wins in desired order — a duplicate
	// (interface, VRID, family) identity and a second election claiming
	// an already-claimed VIP (secondVIPClaimant) are both refused
	// keeping the first claimant — and the CLI/REST/gRPC display
	// handlers render instances in append order. vipsEqual is not the
	// consumer: it compares a single instance's VIP slice, not the
	// order of instances in this slice.
	rgIDs := make([]int, 0, len(byRG))
	for rgID := range byRG {
		if rgID <= 0 {
			continue
		}
		rgIDs = append(rgIDs, rgID)
	}
	sort.Ints(rgIDs)

	var instances []*Instance
	for _, rgID := range rgIDs {
		vrid, validVRID := rethVRID(rgID)
		if !validVRID {
			slog.Warn("vrrp: skipping RETH instance with out-of-range VRID",
				"rg_id", rgID,
				"valid_range", fmt.Sprintf("%d..%d", MinVRID, MaxVRID))
			continue
		}

		// #14404: an RG present in localPriority with value 0 is the
		// kernel-upgrade hold suppression (cluster.LocalPriorities held
		// branch) — preserve it. Only an ABSENT RG defaults to secondary
		// priority 100. Defaulting an explicit 0 to 100 would re-arm the
		// held candidate's VRRP election.
		pri, priPresent := localPriority[rgID]
		if !priPresent {
			pri = 100 // default to secondary priority
		}

		gc := garpCounts[rgID] // 0 = use default (3)

		perIface := byRG[rgID]
		subIfaces := make([]string, 0, len(perIface))
		for subIface := range perIface {
			subIfaces = append(subIfaces, subIface)
		}
		sort.Strings(subIfaces)
		for _, subIface := range subIfaces {
			vips := perIface[subIface]
			if len(vips) == 0 {
				continue
			}
			instances = append(instances, &Instance{
				Interface:         subIface,
				GroupID:           vrid,
				Priority:          pri,
				Preempt:           preemptMap[rgID],
				AcceptData:        true,
				AdvertiseInterval: advertInterval,
				GARPCount:         gc,
				VirtualAddresses:  append([]string(nil), vips...),
			})
		}
	}
	return instances
}

// RethVIPsForRG returns the VIPs (CIDR strings) per Linux interface name for
// RETH interfaces belonging to the given redundancy group. The derivation
// lives in pkg/config (Config.RethVIPsForRG) so the cluster ip-monitor
// probe source (#15038) shares exactly the installed set; this wrapper
// keeps the historical vrrp call sites unchanged.
func RethVIPsForRG(cfg *config.Config, rgID int) map[string][]string {
	return cfg.RethVIPsForRG(rgID)
}

// StateKey builds the map key that Manager.States() / RXDropStats() index a
// running instance's state under, and that the display consumers (pkg/api,
// pkg/grpcapi, pkg/cli) reconstruct from a collected Instance to correlate it
// with that state. It is the single source of truth for the format so the two
// sides can never drift (#5083). A dual-stack generic VRRP group produces two
// instances that share (interface, VRID) and differ ONLY by family, so family
// is part of the key. RETH alone leaves Family empty and keeps the historical
// "VI_<iface>_<vrid>" form; every generic instance carries inet/inet6.
func StateKey(iface string, groupID int, family string) string {
	if family == "" {
		return fmt.Sprintf("VI_%s_%d", iface, groupID)
	}
	return fmt.Sprintf("VI_%s_%d_%s", iface, groupID, family)
}

// vrrpGroupFamily returns the address family ("inet" or "inet6") of a VRRP
// group. parseVRRPGroups keys each group "<address-CIDR>_grp<id>", so the
// address the group hangs off is the authoritative family even on a lenient
// load containing a malformed/cross-family VIP. Hand-built Config values may
// not carry that key shape, so the first parseable VIP is the compatibility
// fallback. Defaults to "inet" only when neither source is parseable.
func vrrpGroupFamily(vips []string, groupKey string) string {
	if i := strings.LastIndex(groupKey, "_grp"); i > 0 {
		if fam := familyOfAddrs([]string{groupKey[:i]}); fam != "" {
			return fam
		}
	}
	if fam := familyOfAddrs(vips); fam != "" {
		return fam
	}
	return "inet"
}

// familyOfAddrs reports the family of the first parseable address in addrs
// ("inet" for IPv4, "inet6" for IPv6), via config.ParseVRRPVIP (#17150).
// Returns "" when none parse.
func familyOfAddrs(addrs []string) string {
	for _, a := range addrs {
		if p, ok := config.ParseVRRPVIP(a); ok {
			if p.Addr().Is4() {
				return "inet"
			}
			return "inet6"
		}
	}
	return ""
}

// sortedIfNames returns sorted interface names from config for deterministic iteration.
func sortedIfNames(cfg *config.Config) []string {
	names := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
