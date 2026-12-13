package frr

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// renderBGPL2VPNEVPN19576 emits the FRR `address-family l2vpn evpn` block when
// at least one valid BGP neighbor enables `family evpn signaling` (#19576).
func renderBGPL2VPNEVPN19576(b *strings.Builder, bgp *config.BGPConfig, evpnNeighbors []*config.BGPNeighbor) {
	if len(evpnNeighbors) == 0 || bgp == nil {
		return
	}
	b.WriteString(" !\n address-family l2vpn evpn\n")
	for _, n := range evpnNeighbors {
		fmt.Fprintf(b, "  neighbor %s activate\n", n.Address)
		renderBGPRouteReflectorClient14585(b, bgp.LocalAS, n)
	}
	b.WriteString("  advertise-all-vni\n")
	b.WriteString(" exit-address-family\n")
}
