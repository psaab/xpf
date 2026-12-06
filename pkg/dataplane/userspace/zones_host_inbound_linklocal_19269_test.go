package userspace

import (
	"net"
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// TestLateLinkLocalViewAndLocalMapDivergence19269 pins the cross-layer
// precondition of #19269:
//   - At commit/apply time with carrier down, BuildZoneHostInboundViewsFromSnapshots
//     sees only the configured static IPv4 address (V6Addrs is empty) while
//     recording the unit's ingress netdev (ge-0-0-1) so structural fe80::/10
//     host-inbound enforcement can govern any link-local that appears later.
//   - Once carrier rises and Linux addrconf assigns fe80::, the 1 Hz XDP
//     classifier sync (buildDesiredLocalAddressSetsWithExclusions) adds the
//     late fe80:: to USERSPACE_LOCAL_V6 so the XDP shim passes it to the
//     kernel input chain.
//   - Lifeline interfaces (fxp0) remain excluded from both zone and unzoned
//     ingress scopes.
func TestLateLinkLocalViewAndLocalMapDivergence19269(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"198.51.100.1/24"}},
						100: {
							Number:    100,
							VlanID:    100,
							Addresses: []string{"198.51.101.1/24"},
						},
					},
				},
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.255.0.1/24"}},
					},
				},
			},
		},
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"untrust": {
					Name:       "untrust",
					Interfaces: []string{"ge-0/0/1.0", "ge-0/0/1.100"},
					HostInboundTraffic: &config.HostInboundTraffic{
						SystemServices: []string{"ping"},
					},
					InterfaceHostInbound: map[string]*config.HostInboundTraffic{
						"ge-0/0/1.100": {SystemServices: []string{"ssh"}},
					},
				},
			},
		},
	}

	// Carrier-down snapshot at commit time: static IPv4 only, NO fe80:: yet.
	snaps := []InterfaceSnapshot{
		{
			Name:      "ge-0/0/1.0",
			LinuxName: "ge-0-0-1",
			Zone:      "untrust",
			Ifindex:   11,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "198.51.100.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name:      "ge-0/0/1.100",
			LinuxName: "ge-0-0-1.100",
			Zone:      "untrust",
			Ifindex:   12,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "198.51.101.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name:      "fxp0.0",
			LinuxName: "fxp0",
			Ifindex:   2,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.255.0.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
	}

	views := BuildZoneHostInboundViewsFromSnapshots(cfg, snaps)
	if len(views) != 2 {
		t.Fatalf("expected 2 untrust views (zone-default + .100 override), got %d: %+v", len(views), views)
	}
	var sawBase, sawVLAN bool
	for _, v := range views {
		if len(v.V6Addrs) != 0 {
			t.Fatalf("carrier-down view %+v unexpectedly carries V6Addrs", v)
		}
		if slices.Contains(v.IngressNetdevs, "fxp0") {
			t.Fatalf("lifeline fxp0 leaked into view IngressNetdevs: %+v", v)
		}
		if slices.Contains(v.IngressNetdevs, "ge-0-0-1") {
			sawBase = true
			if !slices.Equal(v.SystemServices, []string{"ping"}) {
				t.Fatalf("ge-0-0-1 view services = %v, want [ping]", v.SystemServices)
			}
		}
		if slices.Contains(v.IngressNetdevs, "ge-0-0-1.100") {
			sawVLAN = true
			if !slices.Equal(v.SystemServices, []string{"ssh"}) {
				t.Fatalf("ge-0-0-1.100 view services = %v, want [ssh]", v.SystemServices)
			}
		}
	}
	if !sawBase || !sawVLAN {
		t.Fatalf("missing ingress netdevs: sawBase=%t sawVLAN=%t views=%+v", sawBase, sawVLAN, views)
	}
	unzonedIIF, unzonedSDIF := BuildUnzonedHostInboundIngressNetdevsFromSnapshots(cfg, snaps, views)
	if slices.Contains(unzonedIIF, "fxp0") || slices.Contains(unzonedSDIF, "fxp0") {
		t.Fatalf("lifeline fxp0 leaked into unzoned ingress sets: iif=%v sdif=%v", unzonedIIF, unzonedSDIF)
	}

	// Carrier rises later: kernel creates EUI-64 fe80:: on ifindex 11 (ge-0-0-1).
	// The 1 Hz XDP classifier poll installs it into USERSPACE_LOCAL_V6.
	lateLL := net.ParseIP("fe80::20c:29ff:fe12:3456").To16()
	var wantKey [16]byte
	copy(wantKey[:], lateLL)

	m := &Manager{
		addrListForLocalSyncHook: func(_ netlink.Link, family int) ([]netlink.Addr, error) {
			if family != netlink.FAMILY_V6 {
				return nil, nil
			}
			return []netlink.Addr{{
				IPNet:     &net.IPNet{IP: lateLL, Mask: net.CIDRMask(64, 128)},
				LinkIndex: 11,
				Scope:     int(netlink.SCOPE_LINK),
			}}, nil
		},
	}
	_, desiredV6, complete := m.buildDesiredLocalAddressSetsWithExclusions(
		&ConfigSnapshot{Interfaces: snaps}, nil, nil,
	)
	if !complete {
		t.Fatal("expected enumComplete=true")
	}
	if _, ok := desiredV6[userspaceShimLocalV6Key{Domain: 0, Addr: wantKey}]; !ok {
		t.Fatalf("late fe80:: was not added to USERSPACE_LOCAL_V6 desired set: %+v", desiredV6)
	}
}
