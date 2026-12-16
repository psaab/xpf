package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestFromProtocolOSPFMatchesBothOSPFv2AndOSPFv3_20201 verifies Junos
// routing-policy `from protocol ospf` semantics across route-map rendering,
// sequence counting, and BGP IPv4/IPv6 redistribution:
//   - generic `ospf` matches both `ospf` (OSPFv2) and `ospf6` (OSPFv3);
//   - an `ospf` reject guard before a catch-all accept blocks OSPFv3 routes
//     in both the route-map and the `ospf6` redistribute filter;
//   - an `ospf` accept export enrolls both `redistribute ospf` (IPv4) and
//     `redistribute ospf6` (IPv6);
//   - explicit `ospf2` and `ospf3` remain strictly version-specific, and
//     combining `ospf` with `ospf2`/`ospf3` produces no duplicate sequences.
func TestFromProtocolOSPFMatchesBothOSPFv2AndOSPFv3_20201(t *testing.T) {
	m := New()

	t.Run("reject_guard_before_catchall_accept_blocks_ospf6", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PolicyStatements: map[string]*config.PolicyStatement{
				"NO-OSPF": {
					Name: "NO-OSPF",
					Terms: []*config.PolicyTerm{
						{Name: "block-ospf", FromProtocols: []string{"ospf"}, Action: "reject"},
						{Name: "allow-rest", Action: "accept"},
					},
				},
			},
		}
		bgp := &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "10.0.0.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "2001:db8::2", PeerAS: 65002, FamilyInet6: true, Export: []string{"NO-OSPF"}},
			},
		}
		got := m.buildManagedSection(&FullConfig{BGP: bgp, PolicyOptions: po})

		// The neighbor route-map must deny BOTH ospf and ospf6 before the catch-all permit.
		rmBlock := routeMapBlock11447(got, "NO-OSPF")
		if !strings.Contains(rmBlock, " match source-protocol ospf\n") || !strings.Contains(rmBlock, " match source-protocol ospf6\n") {
			t.Fatalf("NO-OSPF route-map missing ospf or ospf6 reject guard:\n%s", rmBlock)
		}
		// If ospf6 is enrolled in IPv6 redistribution via the catch-all accept,
		// its per-protocol map MUST retain the deny guard BEFORE the permit.
		if strings.Contains(got, "NO-OSPF-ospf6-xpf-redist") {
			rm6 := routeMapBlock11447(got, "NO-OSPF-ospf6-xpf-redist")
			denyIdx := strings.Index(rm6, "route-map NO-OSPF-ospf6-xpf-redist deny ")
			permitIdx := strings.Index(rm6, "route-map NO-OSPF-ospf6-xpf-redist permit ")
			if denyIdx < 0 || (permitIdx >= 0 && denyIdx > permitIdx) {
				t.Fatalf("NO-OSPF-ospf6-xpf-redist lost reject guard before catch-all permit:\n%s", rm6)
			}
		}
		if seqCount := config.RouteMapSequenceCount(po, po.PolicyStatements["NO-OSPF"]); seqCount != 3 {
			t.Fatalf("RouteMapSequenceCount(NO-OSPF) = %d, want 3 (ospf deny + ospf6 deny + catch-all permit)", seqCount)
		}
	})

	t.Run("accept_export_enrolls_both_ospf_v4_and_ospf6_v6", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PolicyStatements: map[string]*config.PolicyStatement{
				"EXP-OSPF": {
					Name: "EXP-OSPF",
					Terms: []*config.PolicyTerm{
						{Name: "t1", FromProtocols: []string{"ospf"}, Action: "accept"},
					},
					DefaultAction: "reject",
				},
			},
		}
		bgp := &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "10.0.0.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "10.0.0.2", PeerAS: 65002, FamilyInet: true, Export: []string{"EXP-OSPF"}},
				{Address: "2001:db8::2", PeerAS: 65002, FamilyInet6: true, Export: []string{"EXP-OSPF"}},
			},
		}
		got := m.buildManagedSection(&FullConfig{BGP: bgp, PolicyOptions: po})
		top, af6 := bgpRedistLines14586(t, got)
		assertRedistSet14586(t, "router bgp", top, []string{
			" redistribute ospf route-map EXP-OSPF-ospf-xpf-redist",
		})
		assertRedistSet14586(t, "address-family ipv6 unicast", af6, []string{
			"  redistribute ospf6 route-map EXP-OSPF-ospf6-xpf-redist",
		})
	})

	t.Run("explicit_ospf2_and_ospf3_stay_version_specific_and_dedup", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PolicyStatements: map[string]*config.PolicyStatement{
				"ONLY-V2": {
					Name:          "ONLY-V2",
					Terms:         []*config.PolicyTerm{{Name: "t1", FromProtocols: []string{"ospf2"}, Action: "accept"}},
					DefaultAction: "reject",
				},
				"ONLY-V3": {
					Name:          "ONLY-V3",
					Terms:         []*config.PolicyTerm{{Name: "t1", FromProtocols: []string{"ospf3"}, Action: "accept"}},
					DefaultAction: "reject",
				},
				"DEDUP": {
					Name:          "DEDUP",
					Terms:         []*config.PolicyTerm{{Name: "t1", FromProtocols: []string{"ospf", "ospf2", "ospf3"}, Action: "accept"}},
					DefaultAction: "reject",
				},
			},
		}
		got := m.generatePolicyOptions(po)

		v2Block := routeMapBlock11447(got, "ONLY-V2")
		if !strings.Contains(v2Block, " match source-protocol ospf\n") || strings.Contains(v2Block, " match source-protocol ospf6\n") {
			t.Fatalf("ONLY-V2 must match ospf only:\n%s", v2Block)
		}
		v3Block := routeMapBlock11447(got, "ONLY-V3")
		if !strings.Contains(v3Block, " match source-protocol ospf6\n") || strings.Contains(v3Block, " match source-protocol ospf\n") {
			t.Fatalf("ONLY-V3 must match ospf6 only:\n%s", v3Block)
		}
		dedupBlock := routeMapBlock11447(got, "DEDUP")
		if strings.Count(dedupBlock, " match source-protocol ospf\n") != 1 || strings.Count(dedupBlock, " match source-protocol ospf6\n") != 1 {
			t.Fatalf("DEDUP must emit each of ospf and ospf6 exactly once:\n%s", dedupBlock)
		}
		if seqCount := config.RouteMapSequenceCount(po, po.PolicyStatements["DEDUP"]); seqCount != 2 {
			t.Fatalf("RouteMapSequenceCount(DEDUP) = %d, want 2", seqCount)
		}
	})
}
