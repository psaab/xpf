package frr

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

const (
	// FRR bgpd built-in defaults when `distance bgp` is not configured
	// for a given (afi, safi): eBGP 20, iBGP 200, local 200.
	frrDefaultEBGPDistance  = 20
	frrDefaultIBGPDistance  = 200
	frrDefaultLocalDistance = 200
)

type bgpAFDistance19363 struct {
	ebgp, ibgp, local int
}

type parsedBGPStanza19363 struct {
	header         string
	ipv4           bgpAFDistance19363
	ipv6           bgpAFDistance19363
	hasRouterLevel bool
	hasIPv6AF      bool
	hasIPv6AFDist  bool
}

// parseBGPDistances19363 parses every `router bgp` stanza in rendered and
// computes the effective IPv4-unicast and IPv6-unicast BGP distances under
// FRR bgpd's real per-(afi,safi) scoping: router-level `distance bgp`
// configures `[AFI_IP][SAFI_UNICAST]` only; `[AFI_IP6][SAFI_UNICAST]` stays
// at FRR's defaults (20/200/200) unless configured inside
// `address-family ipv6 unicast`. Any `distance bgp` line outside a `router
// bgp` stanza or duplicated within the same stanza scope fails the test.
func parseBGPDistances19363(t *testing.T, rendered string) []parsedBGPStanza19363 {
	t.Helper()
	var stanzas []parsedBGPStanza19363
	var cur *parsedBGPStanza19363
	af := ""
	ipv4AFDistSeen := false

	parseTriple := func(line string) bgpAFDistance19363 {
		fields := strings.Fields(line)
		if len(fields) != 5 || fields[0] != "distance" || fields[1] != "bgp" {
			t.Fatalf("malformed distance bgp line %q", line)
		}
		e, err1 := strconv.Atoi(fields[2])
		i, err2 := strconv.Atoi(fields[3])
		l, err3 := strconv.Atoi(fields[4])
		if err1 != nil || err2 != nil || err3 != nil {
			t.Fatalf("non-integer distance bgp line %q", line)
		}
		return bgpAFDistance19363{ebgp: e, ibgp: i, local: l}
	}

	for _, line := range strings.Split(rendered, "\n") {
		if strings.HasPrefix(line, "router bgp ") {
			stanzas = append(stanzas, parsedBGPStanza19363{
				header: line,
				ipv4: bgpAFDistance19363{
					ebgp:  frrDefaultEBGPDistance,
					ibgp:  frrDefaultIBGPDistance,
					local: frrDefaultLocalDistance,
				},
				ipv6: bgpAFDistance19363{
					ebgp:  frrDefaultEBGPDistance,
					ibgp:  frrDefaultIBGPDistance,
					local: frrDefaultLocalDistance,
				},
			})
			cur = &stanzas[len(stanzas)-1]
			af = ""
			ipv4AFDistSeen = false
			continue
		}
		if cur == nil {
			if strings.HasPrefix(strings.TrimSpace(line), "distance bgp ") {
				t.Fatalf("distance bgp line outside router bgp stanza: %q", line)
			}
			continue
		}
		if line == "exit" {
			cur = nil
			af = ""
			ipv4AFDistSeen = false
			continue
		}
		switch line {
		case " address-family ipv4 unicast":
			af = bgpInet4AF11374
			continue
		case " address-family ipv6 unicast":
			af = bgpInet6AF11374
			cur.hasIPv6AF = true
			continue
		case " exit-address-family":
			af = ""
			continue
		}
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "distance bgp ") {
			continue
		}
		d := parseTriple(trimmed)
		switch af {
		case "":
			if !strings.HasPrefix(line, " distance bgp ") {
				t.Fatalf("router-level distance bgp has unexpected indent %q", line)
			}
			if cur.hasRouterLevel {
				t.Fatalf("duplicate router-level distance bgp in %q: %q", cur.header, line)
			}
			cur.ipv4 = d
			cur.hasRouterLevel = true
		case bgpInet4AF11374:
			if !strings.HasPrefix(line, "  distance bgp ") {
				t.Fatalf("ipv4-AF distance bgp has unexpected indent %q", line)
			}
			if ipv4AFDistSeen {
				t.Fatalf("duplicate ipv4-AF distance bgp in %q: %q", cur.header, line)
			}
			cur.ipv4 = d
			ipv4AFDistSeen = true
		case bgpInet6AF11374:
			if !strings.HasPrefix(line, "  distance bgp ") {
				t.Fatalf("ipv6-AF distance bgp has unexpected indent %q", line)
			}
			if cur.hasIPv6AFDist {
				t.Fatalf("duplicate ipv6-AF distance bgp in %q: %q", cur.header, line)
			}
			cur.ipv6 = d
			cur.hasIPv6AFDist = true
		}
	}
	return stanzas
}

// parseOSPFDistances19363 extracts (internal, external) distances from a
// rendered `router ospf` or `router ospf6` stanza, falling back to FRR's
// default 110 if absent.
func parseOSPFDistances19363(t *testing.T, rendered, keyword string) (internal, external int) {
	t.Helper()
	internal, external = 110, 110
	prefix := " distance " + keyword + " "
	for _, line := range strings.Split(rendered, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line)
		for i := 2; i+1 < len(fields); i += 2 {
			v, err := strconv.Atoi(fields[i+1])
			if err != nil {
				t.Fatalf("non-integer %s distance in %q", keyword, line)
			}
			switch fields[i] {
			case "intra-area":
				internal = v
			case "external":
				external = v
			}
		}
	}
	return internal, external
}

// parseRIPDistance19363 extracts the distance from a rendered `router rip`
// stanza, falling back to FRR's default 120 if absent.
func parseRIPDistance19363(t *testing.T, rendered string) int {
	t.Helper()
	inRIP := false
	for _, line := range strings.Split(rendered, "\n") {
		if strings.HasPrefix(line, "router rip") {
			inRIP = true
			continue
		}
		if inRIP && line == "exit" {
			inRIP = false
			continue
		}
		if inRIP && strings.HasPrefix(line, " distance ") {
			fields := strings.Fields(line)
			if len(fields) == 2 {
				v, err := strconv.Atoi(fields[1])
				if err != nil {
					t.Fatalf("non-integer rip distance in %q", line)
				}
				return v
			}
		}
	}
	return 120
}

// #16620 (R3-A10-04): Junos static preferences render verbatim as FRR static
// distances, so every protocol with an FRR distance knob is pinned to its
// Junos preference, per instance and globally:
//
//	distance ospf intra-area 10 inter-area 10 external 150
//	distance ospf6 intra-area 10 inter-area 10 external 150
//	distance bgp 170 170 170
//	distance 100            (RIP)
//
// FRR has no IS-IS distance knob and zebra keeps 115. #17735 therefore
// rejects same-table RIP+IS-IS and static preferences 15..114 with IS-IS;
// tolerant rendering withholds the conflicting routes.

func TestProtocolDistancesRenderJunosScale16620(t *testing.T) {
	m := New()
	ospf := &config.OSPFConfig{RouterID: "10.0.0.1"}
	ospfv3 := &config.OSPFv3Config{RouterID: "10.0.0.1"}
	bgp := &config.BGPConfig{LocalAS: 65001, RouterID: "10.0.0.1"}
	rip := &config.RIPConfig{Interfaces: []string{"trust0"}}
	isis := &config.ISISConfig{NET: "49.0001.0100.0000.0001.00", Level: "level-2"}

	got := m.generateProtocols(ospf, ospfv3, bgp, rip, isis, "", 0, nil, nil)
	for _, want := range []string{
		"router ospf\n" + junosOSPFDistanceLine,
		"router ospf6\n" + junosOSPF6DistanceLine,
		"router bgp 65001\n",
		junosBGPDistanceLine,
		"router rip\n" + junosRIPDistanceLine,
		"router isis xpf\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing Junos distance rendering %q:\n%s", want, got)
		}
	}
	// Disabled protocols render nothing, distance lines included.
	disabled := m.generateProtocols(
		&config.OSPFConfig{Disable: true},
		&config.OSPFv3Config{Disable: true},
		&config.BGPConfig{LocalAS: 65001, Disable: true},
		&config.RIPConfig{Disable: true},
		&config.ISISConfig{Disable: true},
		"", 0, nil, nil)
	for _, bad := range []string{"distance ospf", "distance ospf6", "distance bgp", "distance 100"} {
		if strings.Contains(disabled, bad) {
			t.Errorf("disabled protocol rendered %q:\n%s", bad, disabled)
		}
	}
	// A BGP stanza with no AS renders nothing (no distance either).
	if got := m.generateProtocols(nil, nil, &config.BGPConfig{}, nil, nil, "", 0, nil, nil); strings.Contains(got, "distance") {
		t.Errorf("LocalAS==0 BGP rendered a distance line:\n%s", got)
	}
}

func TestProtocolDistancesRenderPerVRF16620(t *testing.T) {
	fc := &FullConfig{
		OSPF: &config.OSPFConfig{RouterID: "10.0.0.1"},
		BGP:  &config.BGPConfig{LocalAS: 65001},
		Instances: []InstanceConfig{{
			Name:    "cust",
			VRFName: "vrf-cust",
			OSPF:    &config.OSPFConfig{RouterID: "10.0.1.1"},
			OSPFv3:  &config.OSPFv3Config{RouterID: "10.0.1.1"},
			BGP:     &config.BGPConfig{LocalAS: 65002},
			RIP:     &config.RIPConfig{Interfaces: []string{"trust0"}},
			ISIS:    &config.ISISConfig{NET: "49.0001.0100.0000.0002.00", Level: "level-1"},
		}},
	}
	got := New().buildManagedSection(fc)
	for _, want := range []string{
		"router ospf vrf vrf-cust\n" + junosOSPFDistanceLine,
		"router ospf6 vrf vrf-cust\n" + junosOSPF6DistanceLine,
		"router bgp 65002 vrf vrf-cust\n",
		"router rip vrf vrf-cust\n" + junosRIPDistanceLine,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("per-VRF missing %q:\n%s", want, got)
		}
	}
	// BGP distance: router-level once per stanza (global + VRF) via exact
	// AF-scoped parsing rather than substring counting (since AF-indented
	// "  distance bgp ..." contains " distance bgp ...").
	stanzas := parseBGPDistances19363(t, got)
	if len(stanzas) != 2 {
		t.Fatalf("parsed %d router bgp stanzas, want 2 (global + VRF):\n%s", len(stanzas), got)
	}
	for _, st := range stanzas {
		want170 := bgpAFDistance19363{ebgp: 170, ibgp: 170, local: 170}
		if !st.hasRouterLevel || st.ipv4 != want170 {
			t.Errorf("stanza %q IPv4 BGP distance = %+v (routerLevel=%v), want %+v:\n%s",
				st.header, st.ipv4, st.hasRouterLevel, want170, got)
		}
	}
	if n := strings.Count(got, junosOSPFDistanceLine); n != 2 {
		t.Errorf("distance ospf rendered %d times, want 2 (global + VRF):\n%s", n, got)
	}
}

// zebraWinner mirrors zebra's same-prefix arbitration: the lowest
// administrative distance wins; a tie keeps the incumbent (here the
// protocol route, matching zebra's first-installed preference closely
// enough for the strict-inequality cases under test).
func zebraWinner16620(staticPref, protocolDist int) string {
	if staticPref < protocolDist {
		return "static"
	}
	return "protocol"
}

// TestJunosArbitration16620 renders a dual-stack config, parses the
// actually-rendered AF-scoped FRR distances (IPv4 and IPv6 BGP, OSPFv2,
// OSPFv3, RIP), and compares every Junos static preference 1..254 against
// independently stated Junos preferences. IS-IS's unrepresentable window is
// not accepted as a live divergence: #17735's config gate rejects it, and
// its tolerant renderer withholds the conflicting route.
func TestJunosArbitration16620(t *testing.T) {
	rendered := New().generateProtocols(
		&config.OSPFConfig{RouterID: "10.0.0.1"},
		&config.OSPFv3Config{RouterID: "10.0.0.1"},
		&config.BGPConfig{
			LocalAS:  65001,
			RouterID: "10.0.0.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002},
				{Address: "2001:db8::1", PeerAS: 65002},
			},
		},
		&config.RIPConfig{Interfaces: []string{"trust0"}},
		&config.ISISConfig{NET: "49.0001.0100.0000.0001.00", Level: "level-2"},
		"", 0, nil, nil,
	)
	ospfInt, ospfExt := parseOSPFDistances19363(t, rendered, "ospf")
	ospf6Int, ospf6Ext := parseOSPFDistances19363(t, rendered, "ospf6")
	ripDist := parseRIPDistance19363(t, rendered)
	bgpStanzas := parseBGPDistances19363(t, rendered)
	if len(bgpStanzas) != 1 {
		t.Fatalf("parsed %d BGP stanzas, want 1:\n%s", len(bgpStanzas), rendered)
	}
	bgp := bgpStanzas[0]
	if !bgp.hasIPv6AF || !bgp.hasIPv6AFDist {
		t.Fatalf("dual-stack BGP stanza missing IPv6 AF distance:\n%s", rendered)
	}

	type proto struct {
		name     string
		junos    int
		rendered int // effective distance parsed from the rendered managed section
	}
	protos := []proto{
		{"ospf-internal", 10, ospfInt},
		{"ospf-external", 150, ospfExt},
		{"ospfv3-internal", 10, ospf6Int},
		{"ospfv3-external", 150, ospf6Ext},
		{"bgp-ipv4-external", 170, bgp.ipv4.ebgp},
		{"bgp-ipv4-internal", 170, bgp.ipv4.ibgp},
		{"bgp-ipv6-external", 170, bgp.ipv6.ebgp},
		{"bgp-ipv6-internal", 170, bgp.ipv6.ibgp},
		{"rip", 100, ripDist},
		{"isis-level-1", 15, frrISISFixedDistance},
		{"isis-level-2", 18, frrISISFixedDistance},
	}
	for _, p := range protos {
		t.Run(p.name, func(t *testing.T) {
			divergent := 0
			for pref := 1; pref <= 254; pref++ {
				junosWinner := zebraWinner16620(pref, p.junos)
				frrWinner := zebraWinner16620(pref, p.rendered)
				if junosWinner == frrWinner {
					continue
				}
				// The renderer still cannot express this Junos winner.
				// It is counted only because strict config validation
				// rejects this preference and tolerant rendering omits it.
				if strings.HasPrefix(p.name, "isis-") &&
					pref >= p.junos && pref < frrISISFixedDistance &&
					config.ISISStaticDistanceConflict(pref) {
					divergent++
					continue
				}
				t.Fatalf("preference %d: Junos winner %s (vs %d), rendered winner %s (vs %d)",
					pref, junosWinner, p.junos, frrWinner, p.rendered)
			}
			if strings.HasPrefix(p.name, "isis-") {
				want := frrISISFixedDistance - p.junos
				if divergent != want {
					t.Fatalf("IS-IS preferences explicitly refused = %d, want %d", divergent, want)
				}
			} else if divergent != 0 {
				t.Fatalf("unexpected divergences: %d", divergent)
			}
		})
	}

	// Acceptance cases for both IPv4 and IPv6 using parsed rendered distances.
	if got := zebraWinner16620(180, bgp.ipv4.ibgp); got != "protocol" {
		t.Errorf("IPv4 preference 180 must lose to iBGP (%d), got %s", bgp.ipv4.ibgp, got)
	}
	if got := zebraWinner16620(180, bgp.ipv6.ibgp); got != "protocol" {
		t.Errorf("IPv6 preference 180 must lose to iBGP (%d), got %s", bgp.ipv6.ibgp, got)
	}
	if got := zebraWinner16620(100, bgp.ipv6.ebgp); got != "static" {
		t.Errorf("IPv6 preference 100 must beat eBGP (%d), got %s", bgp.ipv6.ebgp, got)
	}
	if got := zebraWinner16620(12, ospfInt); got != "protocol" {
		t.Errorf("preference 12 must lose to OSPF internal (%d), got %s", ospfInt, got)
	}
	// Counter-case: preference 120 meant to beat OSPF external (150)
	// must now win (it lost to FRR's old flat OSPF 110).
	if got := zebraWinner16620(120, ospfExt); got != "static" {
		t.Errorf("preference 120 must beat OSPF external (%d), got %s", ospfExt, got)
	}
	// Omitted preference = Junos 5 still beats every dynamic protocol.
	for _, p := range protos {
		if got := zebraWinner16620(5, p.rendered); got != "static" {
			t.Errorf("default static preference 5 must beat %s (%d), got %s", p.name, p.rendered, got)
		}
	}
}

// TestRenderedStaticKeepsVerbatimPreference16620 pins that statics are
// NOT translated: the operator's Junos integer reaches FRR unchanged
// (including via the end-to-end compiler), while the protocol stanzas
// carry the Junos distances that make the arbitration come out right.
func TestRenderedStaticKeepsVerbatimPreference16620(t *testing.T) {
	compiled := compileQNHMetricConfig11447(t,
		"set routing-options static route 0.0.0.0/0 next-hop 192.0.2.1 preference 180",
		"set routing-options static route 10.0.0.0/8 next-hop 192.0.2.1 preference 12",
		"set protocols bgp local-as 65001",
		"set protocols bgp group PEERS type internal",
		"set protocols bgp group PEERS neighbor 10.0.0.2 peer-as 65001",
		"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
	)
	fc := &FullConfig{
		StaticRoutes:  compiled.RoutingOptions.StaticRoutes,
		BGP:           compiled.Protocols.BGP,
		OSPF:          compiled.Protocols.OSPF,
		PolicyOptions: &compiled.PolicyOptions,
	}
	got := New().buildManagedSection(fc)
	for _, want := range []string{
		"ip route 0.0.0.0/0 192.0.2.1 180\n",
		"ip route 10.0.0.0/8 192.0.2.1 12\n",
		junosBGPDistanceLine,
		junosOSPFDistanceLine,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
}

// JunosProtocolDistance is the helper-FIB comparison scale; IS-IS is
// intentionally Junos 15 rather than zebra's unconfigurable distance 115.
func TestJunosProtocolDistanceTable16620(t *testing.T) {
	cases := map[string]int{
		"ospf": 10, "ospf6": 10, "isis": 15, "rip": 100, "bgp": 170,
	}
	for proto, want := range cases {
		if got, ok := JunosProtocolDistance(proto); !ok || got != want {
			t.Errorf("JunosProtocolDistance(%q) = %d,%v want %d,true", proto, got, ok, want)
		}
	}
	if _, ok := JunosProtocolDistance("static"); ok {
		t.Error("static must not report a protocol distance")
	}
	if junosISISPreference("level-1") != 15 || junosISISPreference("level-2") != 18 || junosISISPreference("level-1-2") != 18 {
		t.Errorf("Junos IS-IS preferences: L1=%d L2=%d", junosISISPreference("level-1"), junosISISPreference("level-2"))
	}
	_ = fmt.Sprint
}

// #19363: router-level `distance bgp 170 170 170` is scoped by bgpd to IPv4
// unicast only; IPv6 unicast must carry its own `  distance bgp 170 170 170`
// inside `address-family ipv6 unicast` for both global and per-VRF stanzas,
// covering native IPv6 peers, IPv4-peered `family inet6 unicast` (RFC 5549),
// and IPv6 redistribution without IPv6 neighbors.
func TestBGPIPv6DistancePerAFGlobalAndVRF19363(t *testing.T) {
	fc := &FullConfig{
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "10.0.0.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002},
				{Address: "2001:db8::1", PeerAS: 65002},
			},
		},
		Instances: []InstanceConfig{
			{
				Name:    "v6peer",
				VRFName: "vrf-v6peer",
				BGP: &config.BGPConfig{
					LocalAS:  65010,
					RouterID: "10.0.1.1",
					Neighbors: []*config.BGPNeighbor{
						{Address: "2001:db8:1::1", PeerAS: 65011},
					},
				},
			},
			{
				Name:    "rfc5549",
				VRFName: "vrf-rfc5549",
				BGP: &config.BGPConfig{
					LocalAS:  65020,
					RouterID: "10.0.2.1",
					Neighbors: []*config.BGPNeighbor{
						{Address: "192.0.2.50", PeerAS: 65021, FamilyInet6: true},
					},
				},
			},
			{
				Name:    "v6redist",
				VRFName: "vrf-v6redist",
				BGP: &config.BGPConfig{
					LocalAS:  65030,
					RouterID: "10.0.3.1",
					Export:   []string{"static"},
					Neighbors: []*config.BGPNeighbor{
						{Address: "192.0.2.60", PeerAS: 65031},
					},
				},
			},
			{
				Name:    "v4only",
				VRFName: "vrf-v4only",
				BGP: &config.BGPConfig{
					LocalAS:  65040,
					RouterID: "10.0.4.1",
					Neighbors: []*config.BGPNeighbor{
						{Address: "192.0.2.99", PeerAS: 65041},
					},
				},
			},
		},
	}

	got := New().buildManagedSection(fc)
	stanzas := parseBGPDistances19363(t, got)
	if len(stanzas) != 5 {
		t.Fatalf("parsed %d BGP stanzas, want 5:\n%s", len(stanzas), got)
	}

	want170 := bgpAFDistance19363{ebgp: 170, ibgp: 170, local: 170}
	wantByHeader := map[string]bool{
		"router bgp 65001":                  true,
		"router bgp 65010 vrf vrf-v6peer":   true,
		"router bgp 65020 vrf vrf-rfc5549":  true,
		"router bgp 65030 vrf vrf-v6redist": true,
		"router bgp 65040 vrf vrf-v4only":   false,
	}
	for _, st := range stanzas {
		wantIPv6, ok := wantByHeader[st.header]
		if !ok {
			t.Fatalf("unexpected router bgp stanza %q:\n%s", st.header, got)
		}
		if !st.hasRouterLevel || st.ipv4 != want170 {
			t.Errorf("%q IPv4 distance = %+v (routerLevel=%v), want %+v:\n%s",
				st.header, st.ipv4, st.hasRouterLevel, want170, got)
		}
		if wantIPv6 {
			if !st.hasIPv6AF || !st.hasIPv6AFDist || st.ipv6 != want170 {
				t.Errorf("%q IPv6 AF distance = %+v (hasAF=%v hasDist=%v), want %+v:\n%s",
					st.header, st.ipv6, st.hasIPv6AF, st.hasIPv6AFDist, want170, got)
			}
		} else {
			if st.hasIPv6AF || st.hasIPv6AFDist {
				t.Errorf("%q IPv4-only stanza must not open IPv6 AF (hasAF=%v hasDist=%v):\n%s",
					st.header, st.hasIPv6AF, st.hasIPv6AFDist, got)
			}
		}
	}
}

// #19363: end-to-end compiled Junos IPv6 config with statics (default 5,
// preference 100, floating backup preference 180), OSPFv3 (10/10/150), and
// IPv6 eBGP + iBGP peers. Parses the rendered AF-scoped distances and proves
// every IPv6 arbitration outcome matches Junos (not FRR's 20 eBGP / 200 iBGP).
func TestBGPIPv6StaticAndOSPFv3Arbitration19363(t *testing.T) {
	compiled := compileQNHMetricConfig11447(t,
		"set routing-options rib inet6.0 static route 2001:db8:1::/48 next-hop 2001:db8::fe",
		"set routing-options rib inet6.0 static route 2001:db8:2::/48 next-hop 2001:db8::fe preference 100",
		"set routing-options rib inet6.0 static route 2001:db8:3::/48 next-hop 2001:db8::fe preference 180",
		"set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
		"set protocols bgp local-as 65001",
		"set protocols bgp group EBGP6 type external",
		"set protocols bgp group EBGP6 neighbor 2001:db8::1 peer-as 65002",
		"set protocols bgp group IBGP6 type internal",
		"set protocols bgp group IBGP6 neighbor 2001:db8::2 peer-as 65001",
	)
	fc := &FullConfig{
		Inet6StaticRoutes: compiled.RoutingOptions.Inet6StaticRoutes,
		OSPFv3:            compiled.Protocols.OSPFv3,
		BGP:               compiled.Protocols.BGP,
		PolicyOptions:     &compiled.PolicyOptions,
	}
	got := New().buildManagedSection(fc)

	for _, want := range []string{
		"ipv6 route 2001:db8:1::/48 2001:db8::fe 5\n",
		"ipv6 route 2001:db8:2::/48 2001:db8::fe 100\n",
		"ipv6 route 2001:db8:3::/48 2001:db8::fe 180\n",
		junosOSPF6DistanceLine,
		junosBGPDistanceLine,
		junosBGPAFDistanceLine,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in rendered IPv6 config:\n%s", want, got)
		}
	}

	ospf6Int, ospf6Ext := parseOSPFDistances19363(t, got, "ospf6")
	stanzas := parseBGPDistances19363(t, got)
	if len(stanzas) != 1 {
		t.Fatalf("parsed %d BGP stanzas, want 1:\n%s", len(stanzas), got)
	}
	bgp6 := stanzas[0].ipv6

	// Verify IPv6 static pref 5, 100, 180 vs OSPFv3 (10/150) & IPv6 eBGP/iBGP (170).
	checks := []struct {
		desc       string
		staticPref int
		protoDist  int
		want       string
	}{
		{"static(5) vs OSPFv3-internal", 5, ospf6Int, "static"},
		{"static(5) vs OSPFv3-external", 5, ospf6Ext, "static"},
		{"static(5) vs IPv6-eBGP", 5, bgp6.ebgp, "static"},
		{"static(5) vs IPv6-iBGP", 5, bgp6.ibgp, "static"},
		{"static(100) vs OSPFv3-internal", 100, ospf6Int, "protocol"},
		{"static(100) vs OSPFv3-external", 100, ospf6Ext, "static"},
		{"static(100) vs IPv6-eBGP", 100, bgp6.ebgp, "static"},
		{"static(100) vs IPv6-iBGP", 100, bgp6.ibgp, "static"},
		{"static(180) vs OSPFv3-internal", 180, ospf6Int, "protocol"},
		{"static(180) vs OSPFv3-external", 180, ospf6Ext, "protocol"},
		{"static(180) vs IPv6-eBGP", 180, bgp6.ebgp, "protocol"},
		{"static(180) vs IPv6-iBGP", 180, bgp6.ibgp, "protocol"},
	}
	for _, c := range checks {
		if w := zebraWinner16620(c.staticPref, c.protoDist); w != c.want {
			t.Errorf("%s (static=%d proto=%d): got winner %s, want %s",
				c.desc, c.staticPref, c.protoDist, w, c.want)
		}
	}
	// OSPFv3 external (150) must beat IPv6 eBGP (170) and IPv6 iBGP (170).
	if !(ospf6Ext < bgp6.ebgp && ospf6Ext < bgp6.ibgp) {
		t.Errorf("OSPFv3 external (%d) must beat IPv6 eBGP (%d) and iBGP (%d)",
			ospf6Ext, bgp6.ebgp, bgp6.ibgp)
	}
}

// #19363: validate rendered global + per-VRF IPv6 AF `distance bgp 170 170 170`
// against real FRR vtysh when installed (reuses the #16723 oracle).
func TestBGPIPv6DistanceAcceptedByFRR19363(t *testing.T) {
	fc := &FullConfig{
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "10.0.0.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002},
				{Address: "2001:db8::1", PeerAS: 65002},
			},
		},
		Instances: []InstanceConfig{{
			Name:    "cust",
			VRFName: "vrf-cust",
			BGP: &config.BGPConfig{
				LocalAS:  65010,
				RouterID: "10.0.1.1",
				Neighbors: []*config.BGPNeighbor{
					{Address: "2001:db8:1::1", PeerAS: 65011},
				},
			},
		}},
	}
	rendered := New().buildManagedSection(fc)
	stanzas := parseBGPDistances19363(t, rendered)
	if len(stanzas) != 2 {
		t.Fatalf("parsed %d BGP stanzas, want 2 (global + VRF):\n%s", len(stanzas), rendered)
	}
	want170 := bgpAFDistance19363{ebgp: 170, ibgp: 170, local: 170}
	for _, st := range stanzas {
		if !st.hasRouterLevel || st.ipv4 != want170 {
			t.Errorf("%q IPv4 distance = %+v (routerLevel=%v), want %+v:\n%s",
				st.header, st.ipv4, st.hasRouterLevel, want170, rendered)
		}
		if !st.hasIPv6AF || !st.hasIPv6AFDist || st.ipv6 != want170 {
			t.Errorf("%q IPv6 AF distance = %+v (hasAF=%v hasDist=%v), want %+v:\n%s",
				st.header, st.ipv6, st.hasIPv6AF, st.hasIPv6AFDist, want170, rendered)
		}
	}
	bgpdOracleConfig16723(t, rendered)
}
