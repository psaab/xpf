package userspace

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// virtualIRBIfindexBase is the high virtual ifindex band assigned to pure-userspace
// `irb.<unit>` BVIs when no Linux kernel bridge device exists (`br-<bd>`).
// Kept strictly below MAX_BINDING_IFINDEX (65536) and well above real NIC ifindexes.
const virtualIRBIfindexBase = 60000

func deriveBVIMAC19575(bdName string, bdOrdinal int) string {
	return config.DeriveBridgeDomainBVIMAC(bdName, bdOrdinal)
}

func virtualIRBIfindex19575(irbName string, bdOrdinal int) int {
	if _, unitStr, ok := strings.Cut(irbName, "."); ok {
		if n, err := strconv.Atoi(unitStr); err == nil && n >= 0 && n < 5000 {
			return virtualIRBIfindexBase + n
		}
	}
	return virtualIRBIfindexBase + 5000 + bdOrdinal
}

// isVirtualIRBInterfaceRow19575 identifies pure-userspace `irb.<unit>` rows backed by
// a synthetic ifindex in the virtual IRB band so `revalidateSnapshotIfindexesInPlace`
// does not drop them for lacking a Linux kernel bridge device.
func isVirtualIRBInterfaceRow19575(row InterfaceSnapshot) bool {
	return strings.HasPrefix(row.Name, "irb.") && row.Ifindex >= virtualIRBIfindexBase
}

// ensureIRBInterfaceSnapshots19575 ensures every `irb.<unit>` interface bound to a
// bridge domain has a valid positive ifindex, BVI MAC, MTU, and LinkUp=true (when
// not admin-disabled) BEFORE `stampEgressZones` and route snapshot construction.
func ensureIRBInterfaceSnapshots19575(cfg *config.Config, rows []InterfaceSnapshot) []InterfaceSnapshot {
	if cfg == nil || len(cfg.BridgeDomains) == 0 {
		return rows
	}
	irbToBD := make(map[string]int, len(cfg.BridgeDomains))
	for i, bd := range cfg.BridgeDomains {
		if bd != nil && bd.RoutingInterface != "" {
			irbToBD[bd.RoutingInterface] = i
		}
	}
	if len(irbToBD) == 0 {
		return rows
	}
	for i := range rows {
		bdOrd, ok := irbToBD[rows[i].Name]
		if !ok {
			continue
		}
		bd := cfg.BridgeDomains[bdOrd]
		if rows[i].Ifindex <= 0 {
			rows[i].Ifindex = virtualIRBIfindex19575(rows[i].Name, bdOrd)
		}
		if rows[i].HardwareAddr == "" {
			if bd.BviMAC != "" {
				rows[i].HardwareAddr = bd.BviMAC
			} else {
				rows[i].HardwareAddr = deriveBVIMAC19575(bd.Name, bdOrd)
			}
		}
		if rows[i].MTU <= 0 {
			rows[i].MTU = 1500
		}
		if !rows[i].AdminDisabled {
			up := true
			rows[i].LinkUp = &up
		}
	}
	return rows
}

// buildBridgeDomainSnapshots lowers `cfg.BridgeDomains` and `family bridge` /
// `family ethernet-switching` member units into wire `BridgeDomainSnapshot` rows (#19575).
func buildBridgeDomainSnapshots(cfg *config.Config, ifaces []InterfaceSnapshot) []BridgeDomainSnapshot {
	if cfg == nil || len(cfg.BridgeDomains) == 0 {
		return nil
	}
	ifaceByName := make(map[string]InterfaceSnapshot, len(ifaces))
	for _, row := range ifaces {
		ifaceByName[row.Name] = row
	}
	out := make([]BridgeDomainSnapshot, 0, len(cfg.BridgeDomains))
	for bdIdx, bd := range cfg.BridgeDomains {
		if bd == nil || bd.Name == "" {
			continue
		}
		out = append(out, buildOneBridgeDomainSnapshot19575(cfg, bd, bdIdx, ifaceByName))
	}
	return out
}

func buildOneBridgeDomainSnapshot19575(
	cfg *config.Config,
	bd *config.BridgeDomainConfig,
	bdIdx int,
	ifaceByName map[string]InterfaceSnapshot,
) BridgeDomainSnapshot {
	snap := BridgeDomainSnapshot{
		Name:             bd.Name,
		RoutingInterface: bd.RoutingInterface,
		MacTableSize:     uint32(max(bd.MacTableSize, 0)),
		MacAgingSeconds:  uint32(max(bd.MacAgingSeconds, 0)),
		FilterInput:      bd.FilterInput,
		FilterOutput:     bd.FilterOutput,
	}
	if len(bd.VlanIDs) > 0 {
		snap.VlanIDs = append([]int(nil), bd.VlanIDs...)
	}
	populateBridgeDomainBVI19575(&snap, bd, bdIdx, ifaceByName)
	snap.Members = collectBridgeDomainMembers19575(cfg, bd, ifaceByName)
	for _, sm := range bd.StaticMACs {
		snap.StaticMACs = append(snap.StaticMACs, BridgeStaticMacSnapshot{
			MAC:       sm.MAC,
			Interface: sm.Interface,
			VlanID:    sm.VlanID,
		})
	}
	snap.VXLAN = buildBridgeVXLANSnapshot19576(cfg, bd, ifaceByName)
	return snap
}

func populateBridgeDomainBVI19575(
	snap *BridgeDomainSnapshot,
	bd *config.BridgeDomainConfig,
	bdIdx int,
	ifaceByName map[string]InterfaceSnapshot,
) {
	if bd.RoutingInterface == "" {
		return
	}
	row, ok := ifaceByName[bd.RoutingInterface]
	if ok && row.Ifindex > 0 {
		snap.IRBIfindex = row.Ifindex
	} else {
		snap.IRBIfindex = virtualIRBIfindex19575(bd.RoutingInterface, bdIdx)
	}
	switch {
	case bd.BviMAC != "":
		snap.BviMAC = bd.BviMAC
	case ok && row.HardwareAddr != "":
		snap.BviMAC = row.HardwareAddr
	default:
		snap.BviMAC = deriveBVIMAC19575(bd.Name, bdIdx)
	}
}

// isBridgeMemberAdminDisabled20131 reports whether an explicit or implicit
// bridge-domain member (or its parent / redundant parent) is admin-disabled
// and must be omitted from L2 ingress, learning, flooding, and BVI steering
// (#20131).
func isBridgeMemberAdminDisabled20131(
	cfg *config.Config,
	unitRef string,
	ifaceByName map[string]InterfaceSnapshot,
) bool {
	if row, ok := ifaceByName[unitRef]; ok && row.AdminDisabled {
		return true
	}
	baseName, unitNum := splitUnitRef19575(unitRef)
	if parentRow, ok := ifaceByName[baseName]; ok && parentRow.AdminDisabled {
		return true
	}
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return false
	}
	ifCfg := cfg.Interfaces.Interfaces[baseName]
	if ifCfg == nil {
		return false
	}
	if ifCfg.Disable {
		return true
	}
	var redundantParent *config.InterfaceConfig
	if ifCfg.RedundantParent != "" {
		redundantParent = cfg.Interfaces.Interfaces[ifCfg.RedundantParent]
		if redundantParent != nil && redundantParent.Disable {
			return true
		}
	}
	// Check the unit's own Disable flag even for bare refs like "ge-0/0/1"
	// (where splitUnitRef19575 resolves unitNum == 0) (#20131).
	if u := ifCfg.Units[unitNum]; u != nil && u.Disable {
		return true
	}
	if redundantParent != nil {
		if u := redundantParent.Units[unitNum]; u != nil && u.Disable {
			return true
		}
	}
	return false
}

func collectBridgeDomainMembers19575(
	cfg *config.Config,
	bd *config.BridgeDomainConfig,
	ifaceByName map[string]InterfaceSnapshot,
) []BridgeMemberSnapshot {
	bdVlanSet := make(map[int]bool, len(bd.VlanIDs))
	for _, v := range bd.VlanIDs {
		bdVlanSet[v] = true
	}
	var members []BridgeMemberSnapshot
	// Deduplicate by (unitRef, resolvedVID) AND avoid duplicate emission when a unit is
	// listed in BOTH `bridge-domains <bd> interface <unit>` AND `family bridge`.
	seenUnit := make(map[string]int) // unitRef -> index in members (for non-trunk or explicit)
	seenKey := make(map[string]bool)

	addMember := func(unitRef string, explicitVlan int, forceAccess bool) {
		if isBridgeMemberAdminDisabled20131(cfg, unitRef, ifaceByName) {
			return
		}
		mem := buildBridgeMemberSnapshot19575(cfg, unitRef, explicitVlan, forceAccess, ifaceByName)
		key := fmt.Sprintf("%s@%d", unitRef, mem.VlanID)
		if seenKey[key] {
			return
		}
		if prevIdx, exists := seenUnit[unitRef]; exists && (members[prevIdx].VlanID == 0 || mem.VlanID == 0) {
			// Prefer the more specific VLAN-carrying entry if the same unit was listed both
			// bare under `bridge-domains interface` and with a VLAN under `family bridge`.
			if members[prevIdx].VlanID == 0 && mem.VlanID > 0 {
				members[prevIdx] = mem
				seenKey[key] = true
			}
			return
		}
		seenKey[key] = true
		seenUnit[unitRef] = len(members)
		members = append(members, mem)
	}

	for _, m := range bd.Members {
		if m != "" {
			addMember(m, 0, false)
		}
	}
	if cfg.Interfaces.Interfaces == nil || len(bdVlanSet) == 0 {
		return members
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
		for num := range ifc.Units {
			unitNums = append(unitNums, num)
		}
		sort.Ints(unitNums)
		for _, num := range unitNums {
			u := ifc.Units[num]
			if u == nil || u.Disable || !u.FamilyBridge {
				continue
			}
			ref := fmt.Sprintf("%s.%d", ifName, num)
			for _, vid := range u.BridgeVLANMembers {
				if !bdVlanSet[vid] {
					continue
				}
				if u.BridgeMode == "access" {
					addMember(ref, 0, true)
				} else {
					addMember(ref, vid, false)
				}
			}
		}
	}
	return members
}

func buildBridgeMemberSnapshot19575(
	cfg *config.Config,
	unitRef string,
	explicitVlan int,
	forceAccess bool,
	ifaceByName map[string]InterfaceSnapshot,
) BridgeMemberSnapshot {
	baseName, unitNum := splitUnitRef19575(unitRef)
	var unitCfg *config.InterfaceUnit
	var ifCfg *config.InterfaceConfig
	if cfg.Interfaces.Interfaces != nil {
		ifCfg = cfg.Interfaces.Interfaces[baseName]
		if ifCfg != nil && ifCfg.Units != nil {
			unitCfg = ifCfg.Units[unitNum]
		}
	}

	row, hasRow := ifaceByName[unitRef]
	if !hasRow {
		row = ifaceByName[baseName]
	}
	parentRow, hasParent := ifaceByName[baseName]

	bindIfindex := row.ParentIfindex
	if bindIfindex <= 0 {
		if hasParent && parentRow.Ifindex > 0 {
			bindIfindex = parentRow.Ifindex
		} else {
			bindIfindex = row.Ifindex
		}
	}
	ifindex := row.Ifindex
	if ifindex <= 0 {
		ifindex = bindIfindex
	}

	// Preserve explicit access-port intent (#19658): access members always carry
	// untagged wire frames (VlanID 0, NativeVlanID 0) and must never inherit a
	// tagged logical unit's VlanID or kernel VLAN subinterface row.VLANID.
	isAccess := forceAccess || (unitCfg != nil && unitCfg.FamilyBridge && unitCfg.BridgeMode == "access")
	vid := explicitVlan
	if isAccess {
		vid = 0
	} else if vid <= 0 {
		if row.VLANID > 0 {
			vid = row.VLANID
		} else if unitCfg != nil && unitCfg.VlanID > 0 {
			vid = unitCfg.VlanID
		}
	}
	nativeVID := 0
	if !isAccess {
		nativeVID = row.NativeVLANID
		if nativeVID <= 0 && unitCfg != nil && unitCfg.BridgeNativeVLAN > 0 {
			nativeVID = unitCfg.BridgeNativeVLAN
		}
		if nativeVID <= 0 && ifCfg != nil && ifCfg.NativeVlanID > 0 {
			nativeVID = ifCfg.NativeVlanID
		}
	}

	parentLinux := row.ParentLinuxName
	if parentLinux == "" && hasParent {
		parentLinux = parentRow.LinuxName
	}
	linuxName := row.LinuxName
	if linuxName == "" {
		linuxName = config.LinuxIfName(baseName)
	}

	mem := BridgeMemberSnapshot{
		Name:            unitRef,
		LinuxName:       linuxName,
		ParentLinuxName: parentLinux,
		Ifindex:         ifindex,
		BindIfindex:     bindIfindex,
		VlanID:          vid,
		NativeVlanID:    nativeVID,
		MTU:             row.MTU,
		RedundancyGroup: row.RedundancyGroup,
		LinkUp:          row.LinkUp,
	}
	if unitCfg != nil {
		mem.FilterInput = unitCfg.FilterInputBridge
		mem.FilterOutput = unitCfg.FilterOutputBridge
		mem.VlanRewriteAction = unitCfg.L2VlanRewriteAction
		mem.VlanRewriteVID = unitCfg.L2VlanRewriteVID
		if mem.MTU <= 0 && unitCfg.MTU > 0 {
			mem.MTU = unitCfg.MTU
		}
	}
	return mem
}

func splitUnitRef19575(ref string) (string, int) {
	base, unitStr, ok := strings.Cut(ref, ".")
	if !ok {
		return ref, 0
	}
	n, err := strconv.Atoi(unitStr)
	if err != nil {
		return base, 0
	}
	return base, n
}

// l2FilterUnrepresentableMACSentinel20535 is emitted into
// L2FilterTermSnapshot.SourceMACs when a leniently-loaded or peer-synced L2
// filter term carries UnknownFrom, ValuelessFrom, or conflicting terminal
// actions (#20535). Rust's L2MacMatch::parse rejects this token (setting
// never_match=true so a term can never widen to a wildcard), and Go's
// pre-publish/send gate refuses the candidate snapshot before teardown so the
// previous good L2 filter remains active (mirroring inet FromUnrepresentable).
const l2FilterUnrepresentableMACSentinel20535 = "__unrepresentable_from__"

// buildL2FilterSnapshots compiles `cfg.Firewall.FiltersBridge` into wire L2FilterSnapshot rows (#19575).
func buildL2FilterSnapshots(cfg *config.Config) []L2FilterSnapshot {
	if cfg == nil || len(cfg.Firewall.FiltersBridge) == 0 {
		return nil
	}
	names := make([]string, 0, len(cfg.Firewall.FiltersBridge))
	for name := range cfg.Firewall.FiltersBridge {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]L2FilterSnapshot, 0, len(names))
	for _, name := range names {
		f := cfg.Firewall.FiltersBridge[name]
		if f == nil {
			continue
		}
		terms := make([]L2FilterTermSnapshot, 0, len(f.Terms))
		for _, t := range f.Terms {
			if t == nil {
				continue
			}
			srcMACs := append([]string(nil), t.SourceMACs...)
			if len(t.UnknownFrom) > 0 || len(t.ValuelessFrom) > 0 || config.FilterHasConflictingTerminalActions(t.TerminalActions) {
				srcMACs = append(srcMACs, l2FilterUnrepresentableMACSentinel20535)
			}
			terms = append(terms, L2FilterTermSnapshot{
				Name:         t.Name,
				SourceMACs:   srcMACs,
				DestMACs:     append([]string(nil), t.DestMACs...),
				EtherTypes:   append([]string(nil), t.EtherTypes...),
				VlanIDs:      append([]int(nil), t.VlanIDs...),
				InnerVlanIDs: append([]int(nil), t.InnerVlanIDs...),
				VlanPCPs:     append([]int(nil), t.VlanPCPs...),
				Action:       string(t.Action),
				Count:        t.Count,
				PolicerName:  t.Policer,
				NextTerm:     t.NextTerm,
			})
		}
		out = append(out, L2FilterSnapshot{
			Name:  name,
			Terms: terms,
		})
	}
	return out
}

func bridgeMemberBindTarget19575(m BridgeMemberSnapshot) (string, int) {
	linuxName := m.ParentLinuxName
	if linuxName == "" {
		linuxName = m.LinuxName
	}
	ifindex := m.BindIfindex
	if ifindex <= 0 {
		ifindex = m.Ifindex
	}
	return linuxName, ifindex
}

// buildUserspaceBridgeDomainIngressIfindexes returns the set of bind ifindexes
// participating in at least one bridge domain, used to set bit 2
// (`userspaceIngressIfaceFlagBridgeDomain`) in `userspace_ingress_ifaces{,_fast}`.
func buildUserspaceBridgeDomainIngressIfindexes(snapshot *ConfigSnapshot) map[uint32]struct{} {
	if snapshot == nil || len(snapshot.BridgeDomains) == 0 {
		return nil
	}
	refused := buildUserspaceRefusedNetdevs(snapshot)
	out := make(map[uint32]struct{})
	for _, bd := range snapshot.BridgeDomains {
		for _, m := range bd.Members {
			linuxName, ifindex := bridgeMemberBindTarget19575(m)
			if ifindex <= 0 || refused.refusesNetdev(linuxName, ifindex) {
				continue
			}
			out[uint32(ifindex)] = struct{}{}
		}
	}
	return out
}

func appendBridgeDomainIngressIfindexes19575(
	snapshot *ConfigSnapshot,
	refused userspaceRefusedNetdevs,
	seen map[uint32]bool,
	out []uint32,
) []uint32 {
	for _, bd := range snapshot.BridgeDomains {
		for _, m := range bd.Members {
			linuxName, ifindex := bridgeMemberBindTarget19575(m)
			if ifindex <= 0 || refused.refusesNetdev(linuxName, ifindex) {
				continue
			}
			key := uint32(ifindex)
			if !seen[key] {
				seen[key] = true
				out = append(out, key)
			}
		}
	}
	return out
}

func appendBridgeDomainBoundNetdevs19575(
	snapshot *ConfigSnapshot,
	refused userspaceRefusedNetdevs,
	add func(string),
) {
	for _, bd := range snapshot.BridgeDomains {
		for _, m := range bd.Members {
			linuxName, ifindex := bridgeMemberBindTarget19575(m)
			if linuxName == "" || refused.refusesNetdev(linuxName, ifindex) {
				continue
			}
			add(linuxName)
		}
	}
}

func writeBridgeDomainPlanKey19575(
	b *strings.Builder,
	snapshot *ConfigSnapshot,
	refused userspaceRefusedNetdevs,
) {
	for _, bd := range snapshot.BridgeDomains {
		for _, m := range bd.Members {
			linuxName, ifindex := bridgeMemberBindTarget19575(m)
			if linuxName == "" || ifindex <= 0 || refused.refusesNetdev(linuxName, ifindex) {
				continue
			}
			rx := planKeyEffectiveRXQueues(0, linuxName)
			if rx < 1 {
				rx = 1
			}
			fmt.Fprintf(b, "bd_member=%s/%s/%d/%d;", bd.Name, linuxName, ifindex, rx)
		}
	}
}
