package dataplane

import (
	"sort"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
)

// sortedUnitNumbers20120 returns the configured unit numbers of units in
// deterministic ascending numeric order so networkd model emission never
// depends on Go map iteration order (#20120).
func sortedUnitNumbers20120(units map[int]*config.InterfaceUnit) []int {
	if len(units) == 0 {
		return nil
	}
	nums := make([]int, 0, len(units))
	for n := range units {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	return nums
}

// hasSingleTagUnitOnOuterVID20120 reports whether effectiveCfg declares a
// single-tag (non-QinQ) unit claiming outerVID, in which case that unit already
// owns "<parent>.<outerVID>" as a host-addressed sub-interface.
func hasSingleTagUnitOnOuterVID20120(effectiveCfg *config.InterfaceConfig, outerVID int) bool {
	if effectiveCfg == nil {
		return false
	}
	for _, u := range effectiveCfg.Units {
		if u != nil && u.VlanID == outerVID && u.InnerVlanID == 0 {
			return true
		}
	}
	return false
}

// ensureQinQOuterCarrierNetworkdModel20120 emits one IsVLANParent networkd row
// for the shared outer S-VLAN carrier "<parent>.<outerVID>" of stacked QinQ
// units (#20120). Emitting it as a carrier parent keeps the outer 802.1ad link
// managed and UP with no unit addresses while each inner QinQ unit emits its
// own dedicated stacked inner .network row.
func ensureQinQOuterCarrierNetworkdModel20120(
	_ *config.Config,
	result *CompileResult,
	seen map[string]bool,
	ifCfg, effectiveCfg *config.InterfaceConfig,
	linuxName string,
	outerVID int,
	outerMTU int,
	mgmtVRFName string,
	protectedMgmt map[string]bool,
) {
	if hasSingleTagUnitOnOuterVID20120(effectiveCfg, outerVID) {
		return
	}
	outerName := config.QinQOuterCarrierName(linuxName, outerVID)
	if seen[outerName] {
		return
	}
	seen[outerName] = true
	result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
		Name:              outerName,
		IsVLANParent:      true,
		Disable:           qinQOuterCarrierDisabled(ifCfg, effectiveCfg, outerVID),
		MTU:               outerMTU,
		VRFName:           mgmtVRFName,
		RequiredForOnline: isProtectedMgmtOnline(protectedMgmt, outerName),
	})
}
