package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestRenderBGPL2VPNEVPN19576(t *testing.T) {
	m := New()
	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			BGP: &config.BGPConfig{
				LocalAS:  65001,
				RouterID: "10.255.0.1",
				Neighbors: []*config.BGPNeighbor{
					{
						Address:              "10.255.0.2",
						PeerAS:               65001,
						LocalAddress:         "10.255.0.1",
						FamilyEVPN:           true,
						RouteReflectorClient: true,
					},
					{
						Address:    "10.255.0.3",
						PeerAS:     65002,
						FamilyInet: true,
						FamilyEVPN: true,
					},
				},
			},
		},
	}

	var b strings.Builder
	m.renderBGP16125(&b, cfg.Protocols.BGP, cfg.Protocols.BGP.Neighbors, "", "", 0, nil, nil, nil, nil, nil, false, newBFDSection())
	got := b.String()

	for _, want := range []string{
		"address-family ipv4 unicast\n",
		"  no neighbor 10.255.0.2 activate\n",
		"  neighbor 10.255.0.3 activate\n",
		"address-family l2vpn evpn\n",
		"  neighbor 10.255.0.2 activate\n",
		"  neighbor 10.255.0.2 route-reflector-client\n",
		"  neighbor 10.255.0.3 activate\n",
		"  advertise-all-vni\n",
		" exit-address-family\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered BGP config missing %q\ngot:\n%s", want, got)
		}
	}

	// #19576 defense-in-depth belt: VRF BGP stanzas MUST NEVER emit `address-family l2vpn evpn`.
	var vrfBuf strings.Builder
	m.renderBGP16125(&vrfBuf, cfg.Protocols.BGP, cfg.Protocols.BGP.Neighbors, "vrf-a", " vrf vrf-a", 0, nil, nil, nil, nil, nil, false, newBFDSection())
	if strings.Contains(vrfBuf.String(), "address-family l2vpn evpn") {
		t.Fatalf("VRF BGP stanza must not render address-family l2vpn evpn:\n%s", vrfBuf.String())
	}
}
