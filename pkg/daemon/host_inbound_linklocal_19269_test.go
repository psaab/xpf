package daemon

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/vishvananda/netlink"
)

// #19269: end-to-end daemon oracle proof from config + carrier-down snapshots
// (zero fe80:: addresses at commit time) through BuildZoneHostInboundViewsFromSnapshots,
// BuildUnzonedHostInboundIngressNetdevsFromSnapshots, buildHostInboundFilterPayloadWithUnzonedIngress,
// and buildHostInboundFencePayloadWithIngress.
//
// RED-on-revert: without structural fe80::/10 ingress-zone enforcement in the
// host-inbound table and cold-boot fence, a carrier-down static-v4 interface
// produces zero fe80::/10 rules in the rendered ruleset.

func TestHostInboundLateLinkLocalCoveredWithoutSnapshotAddr19269(t *testing.T) {
	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID:        1,
				NodeID:           0,
				ControlInterface: "em0",
				FabricInterface:  "fab0",
			},
		},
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
				"ge-0/0/2": {
					Name: "ge-0/0/2",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.0.2.1/24"}},
					},
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.0.3.1/24"}},
					},
				},
				"ge-0/0/4": {
					Name: "ge-0/0/4",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.0.4.1/24"}},
					},
				},
				"ge-0/0/5": {
					Name: "ge-0/0/5",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.0.5.1/24"}},
					},
				},
				"ge-0/0/6": {
					Name: "ge-0/0/6",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.0.6.1/24"}},
					},
				},
				"ge-0/0/7": {
					Name: "ge-0/0/7",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.0.7.1/24"}},
					},
				},
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.255.0.1/24"}},
					},
				},
				"em0": {
					Name: "em0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"129.16.0.1/24"}},
					},
				},
				"fab0": {
					Name: "fab0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.99.0.1/24"}},
					},
				},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{
				Name:         "blue",
				InstanceType: "virtual-router",
				// ge-0/0/5.0 (zoned vrf-zone), ge-0/0/6.0 (unzoned VRF slave),
				// ge-0/0/7.0 (zoned vrf-peer -> makes vrf-blue ambiguous), and
				// fxp0.0 (lifeline co-member that ambiguous drop must exclude).
				Interfaces: []string{"ge-0/0/5.0", "ge-0/0/6.0", "ge-0/0/7.0", "fxp0.0"},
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
				"open": {
					Name:       "open",
					Interfaces: []string{"ge-0/0/2.0"},
					HostInboundTraffic: &config.HostInboundTraffic{
						SystemServices: []string{"any-service"},
					},
				},
				"ndp-off": {
					Name:       "ndp-off",
					Interfaces: []string{"ge-0/0/3.0"},
					HostInboundTraffic: &config.HostInboundTraffic{
						SystemServices: []string{"ping"},
					},
				},
				"vrf-zone": {
					Name:       "vrf-zone",
					Interfaces: []string{"ge-0/0/5.0"},
					HostInboundTraffic: &config.HostInboundTraffic{
						SystemServices: []string{"ssh"},
					},
				},
				"vrf-peer": {
					Name:       "vrf-peer",
					Interfaces: []string{"ge-0/0/7.0"},
					HostInboundTraffic: &config.HostInboundTraffic{
						SystemServices: []string{"ping"},
					},
				},
			},
		},
	}

	// Carrier-down snapshots: static IPv4 only, ZERO fe80:: addresses.
	snaps := []dpuserspace.InterfaceSnapshot{
		{
			Name: "ge-0/0/1.0", LinuxName: "ge-0-0-1", Zone: "untrust", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "198.51.100.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "ge-0/0/1.100", LinuxName: "ge-0-0-1.100", Zone: "untrust", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "198.51.101.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "ge-0/0/2.0", LinuxName: "ge-0-0-2", Zone: "open", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.0.2.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "ge-0/0/3.0", LinuxName: "ge-0-0-3", Zone: "ndp-off", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.0.3.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "ge-0/0/4.0", LinuxName: "ge-0-0-4", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.0.4.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "ge-0/0/5.0", LinuxName: "ge-0-0-5", Zone: "vrf-zone", RoutingInstance: "blue", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.0.5.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "ge-0/0/6.0", LinuxName: "ge-0-0-6", RoutingInstance: "blue", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.0.6.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "ge-0/0/7.0", LinuxName: "ge-0-0-7", Zone: "vrf-peer", RoutingInstance: "blue", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.0.7.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "fxp0.0", LinuxName: "fxp0", RoutingInstance: "blue", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.255.0.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "em0.0", LinuxName: "em0", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "129.16.0.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name: "fab0.0", LinuxName: "fab0", IsUnit: true,
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.99.0.1/24", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
	}

	views := dpuserspace.BuildZoneHostInboundViewsFromSnapshots(cfg, snaps)
	for i := range views {
		if views[i].Zone == "ndp-off" {
			views[i].ProtocolsExcept = []string{"ndp"}
		}
	}
	unzonedV4, unzonedV6 := dpuserspace.BuildUnzonedHostInboundAddrsFromSnapshots(cfg, snaps)
	unzonedIIF, unzonedSDIF := dpuserspace.BuildUnzonedHostInboundIngressNetdevsFromSnapshots(cfg, snaps, views)
	for _, v := range views {
		if len(v.V6Addrs) != 0 {
			t.Fatalf("precondition failed: view %+v has V6Addrs", v)
		}
	}
	if len(unzonedV6) != 0 {
		t.Fatalf("precondition failed: unzonedV6=%v", unzonedV6)
	}

	payload := buildHostInboundFilterPayloadWithUnzonedIngress(
		views, unzonedV4, unzonedV6, unzonedIIF, unzonedSDIF,
		nil, nil, true, nil, nil, nil, dhcpBackstopLists{},
	)

	untrustDrop := xnft.HostInboundDenyCounterName("untrust", "ip6")
	ndpOffDrop := xnft.HostInboundDenyCounterName("ndp-off", "ip6")
	vrfDrop := xnft.HostInboundDenyCounterName("vrf-zone", "ip6")
	unzonedDrop := xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip6")
	ndAccept := xnft.HostInboundAcceptCounterName(xnft.HostInboundAcceptICMP6ND)

	// Required rules across all scopes (direct, override, any-service, ndp-off,
	// VRF zoned twins, ambiguous VRF master with lifeline exclusion, unzoned direct,
	// and unzoned VRF slave twins).
	for _, want := range []string{
		"  counter " + untrustDrop + " {",
		"  counter " + ndpOffDrop + " {",
		"  counter " + vrfDrop + " {",
		"  counter " + unzonedDrop + " {",
		// untrust base unit: ND accept + ping accept + counted drop on fe80::/10.
		`    iifname "ge-0-0-1" ip6 daddr fe80::/10 icmpv6 type { 133, 134, 135, 136 } counter name "` + ndAccept + `" accept`,
		`    iifname "ge-0-0-1" ip6 daddr fe80::/10 icmpv6 type echo-request accept`,
		`    iifname "ge-0-0-1" ip6 daddr fe80::/10 counter name "` + untrustDrop + `" drop`,
		// untrust VLAN override unit: ssh accept + counted drop on fe80::/10.
		`    iifname "ge-0-0-1.100" ip6 daddr fe80::/10 tcp dport 22 accept`,
		`    iifname "ge-0-0-1.100" ip6 daddr fe80::/10 counter name "` + untrustDrop + `" drop`,
		// open (any-service): bare accept on fe80::/10.
		`    iifname "ge-0-0-2" ip6 daddr fe80::/10 accept`,
		// ndp-off: ping accept + counted drop on fe80::/10 (NO ND accept).
		`    iifname "ge-0-0-3" ip6 daddr fe80::/10 icmpv6 type echo-request accept`,
		`    iifname "ge-0-0-3" ip6 daddr fe80::/10 counter name "` + ndpOffDrop + `" drop`,
		// vrf-zone: both master+sdifname and member-iifname twins on fe80::/10.
		`    iifname "vrf-blue" meta sdifname "ge-0-0-5" ip6 daddr fe80::/10 tcp dport 22 accept`,
		`    iifname "vrf-blue" meta sdifname "ge-0-0-5" ip6 daddr fe80::/10 counter name "` + vrfDrop + `" drop`,
		`    iifname "ge-0-0-5" ip6 daddr fe80::/10 tcp dport 22 accept`,
		`    iifname "ge-0-0-5" ip6 daddr fe80::/10 counter name "` + vrfDrop + `" drop`,
		// ambiguous VRF master: counted fe80::/10 drop excluding lifeline fxp0.
		`    iifname "vrf-blue" meta sdifname != "fxp0" ip6 daddr fe80::/10 counter name "` + unzonedDrop + `" drop`,
		// unzoned direct non-lifeline: counted drop on fe80::/10.
		`    iifname "ge-0-0-4" ip6 daddr fe80::/10 counter name "` + unzonedDrop + `" drop`,
		// unzoned VRF slave: both sdifname and iifname twins with counted drop on fe80::/10.
		`    meta sdifname "ge-0-0-6" ip6 daddr fe80::/10 counter name "` + unzonedDrop + `" drop`,
		`    iifname "ge-0-0-6" ip6 daddr fe80::/10 counter name "` + unzonedDrop + `" drop`,
	} {
		if !strings.Contains(payload, want) {
			t.Errorf("steady-state payload missing %q\npayload:\n%s", want, payload)
		}
	}

	// Forbidden rules: ssh on untrust base, ND on ndp-off, drop on open, any rule targeting lifelines.
	for _, forbid := range []string{
		`iifname "ge-0-0-1" ip6 daddr fe80::/10 tcp dport 22 accept`,
		`iifname "ge-0-0-3" ip6 daddr fe80::/10 icmpv6 type { 133, 134, 135, 136 }`,
		`iifname "ge-0-0-2" ip6 daddr fe80::/10 counter name`,
		`iifname "fxp0"`,
		`iifname "em0"`,
		`iifname "fab0"`,
	} {
		if strings.Contains(payload, forbid) {
			t.Errorf("steady-state payload must not contain %q\npayload:\n%s", forbid, payload)
		}
	}

	// Ordering: reply-direction established accept precedes fe80::/10 ingress
	// drop, which precedes residual established accept.
	replyEstAt := strings.Index(payload, "    ct state established,related ct direction reply accept")
	llDropAt := strings.Index(payload, `    iifname "ge-0-0-1" ip6 daddr fe80::/10 counter name "`+untrustDrop+`" drop`)
	residualAt := strings.Index(payload, "    ct state established,related accept")
	if replyEstAt < 0 || llDropAt < 0 || residualAt < 0 || !(replyEstAt < llDropAt && llDropAt < residualAt) {
		t.Fatalf("ordering broken (want replyEst < fe80Drop < residualEst; got %d, %d, %d):\n%s",
			replyEstAt, llDropAt, residualAt, payload)
	}

	// Cold-boot fence must drop fe80::/10 across ALL 5 scopes (direct zoned,
	// VRF zoned twins, ambiguous VRF master excluding lifeline fxp0, unzoned
	// direct, and unzoned VRF slave twins) AFTER ND admits, established accept,
	// and DHCPv6 reply admits, and never target lifelines.
	fence := buildHostInboundFencePayloadWithIngress(
		views, unzonedV4, unzonedV6, nil, nil, nil, nil, unzonedIIF, unzonedSDIF,
		dhcpBackstopLists{admitV6: []string{"ge-0-0-1"}},
	)
	ndAt := strings.Index(fence, `    iifname "ge-0-0-1" ip6 daddr fe80::/10 icmpv6 type { 133, 134, 135, 136 } accept`)
	estAt := strings.Index(fence, "    ct state established,related accept")
	dhcpv6At := strings.Index(fence, `    iifname "ge-0-0-1" meta nfproto ipv6 ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept`)
	fenceDropAt := strings.Index(fence, `    iifname "ge-0-0-1" ip6 daddr fe80::/10 drop`)
	if ndAt < 0 || estAt < 0 || dhcpv6At < 0 || fenceDropAt < 0 {
		t.Fatalf("cold-boot fence missing required rules (nd=%d est=%d dhcpv6=%d drop=%d):\n%s",
			ndAt, estAt, dhcpv6At, fenceDropAt, fence)
	}
	if !(ndAt < estAt && estAt < dhcpv6At && dhcpv6At < fenceDropAt) {
		t.Fatalf("cold-boot fence order violated (want nd < est < dhcpv6 < drop; got %d, %d, %d, %d):\n%s",
			ndAt, estAt, dhcpv6At, fenceDropAt, fence)
	}
	for _, want := range []string{
		`    iifname "ge-0-0-4" ip6 daddr fe80::/10 drop`,
		`    meta sdifname "ge-0-0-6" ip6 daddr fe80::/10 drop`,
		`    iifname "ge-0-0-6" ip6 daddr fe80::/10 drop`,
		`    iifname "vrf-blue" meta sdifname "ge-0-0-5" ip6 daddr fe80::/10 drop`,
		`    iifname "ge-0-0-5" ip6 daddr fe80::/10 drop`,
		`    iifname "vrf-blue" meta sdifname != "fxp0" ip6 daddr fe80::/10 drop`,
	} {
		idx := strings.Index(fence, want)
		if idx < 0 || idx <= dhcpv6At {
			t.Errorf("cold-boot fence missing or misordered %q (idx=%d dhcpv6=%d):\n%s", want, idx, dhcpv6At, fence)
		}
	}
	for _, forbid := range []string{`iifname "fxp0"`, `iifname "em0"`, `iifname "fab0"`} {
		if strings.Contains(fence, forbid) {
			t.Errorf("cold-boot fence must not touch lifeline %q:\n%s", forbid, fence)
		}
	}
}

// TestHostInboundLateLinkLocalJunosHostPrograms19269 verifies the len(programs) > 0
// oracle layout for both an any-service zone and a restricted zone with fine
// to-zone junos-host programs (#16862 + #19269).
func TestHostInboundLateLinkLocalJunosHostPrograms19269(t *testing.T) {
	views := []dpuserspace.ZoneHostInboundView{
		{
			Zone:           "untrust",
			SystemServices: []string{"ping"},
			V4Addrs:        []string{"198.51.100.1"},
			IngressNetdevs: []string{"ge-0-0-1"},
		},
		{
			Zone:           "open",
			SystemServices: []string{"any-service"},
			V4Addrs:        []string{"10.0.2.1"},
			IngressNetdevs: []string{"ge-0-0-2"},
		},
	}
	programs := []dpuserspace.JunosHostProgram{
		{
			Zone:           "untrust",
			IngressIfnames: []string{"ge-0-0-1"},
			RulesV6: []config.JunosHostDenyRule{{
				Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop,
			}},
		},
		{
			Zone:           "open",
			IngressIfnames: []string{"ge-0-0-2"},
			RulesV6: []config.JunosHostDenyRule{{
				Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop,
			}},
		},
	}

	payload := buildHostInboundFilterPayload(views, nil, nil, programs, nil, true)
	ndAccept := xnft.HostInboundAcceptCounterName(xnft.HostInboundAcceptICMP6ND)
	untrustDrop := xnft.HostInboundDenyCounterName("untrust", "ip6")
	untrustJumpLine := `    iifname "ge-0-0-1" jump ` + xnft.HostInboundJunosHostChainName(0, "untrust")
	openJumpLine := `    iifname "ge-0-0-2" jump ` + xnft.HostInboundJunosHostChainName(1, "open")

	// Restricted zone: fe80::/10 ND admit BEFORE jump; ping accept + counted drop AFTER jump.
	uND := strings.Index(payload, `    iifname "ge-0-0-1" ip6 daddr fe80::/10 icmpv6 type { 133, 134, 135, 136 } counter name "`+ndAccept+`" accept`)
	uJump := strings.Index(payload, untrustJumpLine)
	uPing := strings.Index(payload, `    iifname "ge-0-0-1" ip6 daddr fe80::/10 icmpv6 type echo-request accept`)
	uDrop := strings.Index(payload, `    iifname "ge-0-0-1" ip6 daddr fe80::/10 counter name "`+untrustDrop+`" drop`)
	if !(uND >= 0 && uJump > uND && uPing > uJump && uDrop > uPing) {
		t.Fatalf("restricted junos-host ordering broken (nd=%d jump=%d ping=%d drop=%d):\n%s",
			uND, uJump, uPing, uDrop, payload)
	}

	// any-service zone with fine program: fe80::/10 ND admit BEFORE jump; bare accept AFTER jump.
	oND := strings.Index(payload, `    iifname "ge-0-0-2" ip6 daddr fe80::/10 icmpv6 type { 133, 134, 135, 136 } counter name "`+ndAccept+`" accept`)
	oJump := strings.Index(payload, openJumpLine)
	oAccept := strings.Index(payload, `    iifname "ge-0-0-2" ip6 daddr fe80::/10 accept`)
	if !(oND >= 0 && oJump > oND && oAccept > oJump) {
		t.Fatalf("any-service junos-host ordering broken (nd=%d jump=%d accept=%d):\n%s",
			oND, oJump, oAccept, payload)
	}
}
