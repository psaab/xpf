package frr

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// renderBGPL2VPNEVPN19576 emits the FRR `address-family l2vpn evpn` block when
// at least one valid BGP neighbor enables `family evpn signaling` (#19576) and
// attaches effective neighbor/group/global import and export route-maps
// (#20114).
func (m *Manager) renderBGPL2VPNEVPN19576(b *strings.Builder, bgp *config.BGPConfig, evpnNeighbors []*config.BGPNeighbor, globalExportChain, globalImportChain []string, policyOptions *config.PolicyOptionsConfig, carvedSingles, carvedComposed map[string]bool) {
	if len(evpnNeighbors) == 0 || bgp == nil {
		return
	}
	b.WriteString(" !\n address-family l2vpn evpn\n")
	for _, n := range evpnNeighbors {
		fmt.Fprintf(b, "  neighbor %s activate\n", n.Address)
		renderBGPRouteReflectorClient14585(b, bgp.LocalAS, n)
		// #20114: reuse the effective policy-chain resolvers in l2vpn evpn.
		// Export uses bgpNeighborExportChainRef (not bgpNeighborExportRef) so
		// unicast #15157 origination does not attach `match source-protocol bgp`
		// to policy-less EVPN peers advertising local VTEPs via advertise-all-vni.
		rm := bgpNeighborExportChainRef(n, bgp, globalExportChain, policyOptions)
		if alias := m.narrowedAliasRef10129(n, bgp, globalExportChain, policyOptions, true); alias != "" {
			rm = alias
		}
		if rm != "" {
			fmt.Fprintf(b, "  neighbor %s route-map %s out\n", n.Address, frrName(rm))
		}
		rm = bgpNeighborImportRefWithCarved19329(n, bgp, globalImportChain, policyOptions, carvedSingles, carvedComposed)
		if alias := m.narrowedAliasRef10129(n, bgp, globalImportChain, policyOptions, false); alias != "" {
			rm = alias
		}
		if rm != "" {
			fmt.Fprintf(b, "  neighbor %s route-map %s in\n", n.Address, frrName(rm))
		}
	}
	b.WriteString("  advertise-all-vni\n")
	b.WriteString(" exit-address-family\n")
}
