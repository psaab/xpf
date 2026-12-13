package config

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

type impactShape struct {
	name  string
	sys   string
	lan   string
	wan   string
	extra string
	third bool
}

func (s impactShape) text() string {
	var b strings.Builder
	b.WriteString("system {\n    host-name impact-test;\n")
	if s.sys != "" {
		b.WriteString("    " + s.sys + "\n")
	}
	b.WriteString("}\ninterfaces {\n")
	b.WriteString("    ge-0/0/0 {\n")
	if s.lan != "" {
		b.WriteString("        " + s.lan + "\n")
	}
	b.WriteString("        unit 0 {\n            family inet {\n                address 10.0.0.1/24;\n            }\n        }\n    }\n")
	b.WriteString("    ge-0/0/1 {\n")
	if s.wan != "" {
		b.WriteString("        " + s.wan + "\n")
	}
	b.WriteString("        unit 0 {\n            family inet {\n                address 203.0.113.1/30;\n            }\n        }\n    }\n")
	if s.third {
		b.WriteString("    ge-0/0/2 {\n        unit 0 {\n            family inet {\n                address 192.0.2.1/24;\n            }\n        }\n    }\n")
	}
	b.WriteString("}\n")
	if s.extra != "" {
		b.WriteString(s.extra + "\n")
	}
	return b.String()
}

var impactShapes = []impactShape{
	{name: "plain"},
	{name: "third-port", third: true},
	{name: "mtu-9000", lan: "mtu 9000;"},
	{name: "vlan-tagging", lan: "vlan-tagging;"},
	{name: "description-only", lan: `description "LAN uplink";`},
	{name: "dataplane-userspace", sys: "dataplane-type userspace;"},
	{name: "web-mgmt", sys: "services { web-management { http { port 8080; } } }"},
	{name: "snmp", extra: "snmp { location rack-1; }"},
	{name: "ssh", sys: "services { ssh { root-login deny; } }"},
	{name: "dhcp-server", sys: "services { dhcp-local-server { group g1 { interface ge-0/0/0.0; } } }"},
	{name: "dhcpv6-server", sys: "services { dhcpv6-local-server { group g1 { interface ge-0/0/0.0; } } }"},
	{name: "security-policy", extra: "security { policies { default-policy deny-all; } }"},
	{name: "security-nat", extra: "security { nat { source { rule-set rs1 { from zone trust; to zone untrust; rule r1 { match { source-address 10.0.0.0/24; } then { source-nat { interface; } } } } } } }"},
	{name: "security-ipsec", extra: "security { ike { policy p1 { mode main; proposal-set standard; pre-shared-key ascii-text testpsk; } } }"},
	{name: "static-route", extra: "routing-options { static { route 0.0.0.0/0 next-hop 203.0.113.2; } }"},
	{name: "bgp", extra: "protocols { bgp { group ext { peer-as 65002; neighbor 203.0.113.2; } } }"},
	{name: "ospf", extra: "protocols { ospf { area 0.0.0.0 { interface ge-0/0/0.0; } } }"},
	{name: "chassis-cluster", extra: "chassis { cluster { cluster-id 1; node 0; } }"},
	{name: "flow-export", extra: "services { flow-monitoring { version9 { template t1 { flow-active-timeout 60; } } } }"},
}

func mustParseTree(t *testing.T, src string) *ConfigTree {
	t.Helper()
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse failed: %v\n%s", errs, src)
	}
	return tree
}

// TestEveryRestartSaysWhy pairwise-diffs every config shape in both directions
// and enforces the structural invariant:
//   - Every PortRestart or ServiceRestart change MUST supply a non-empty
//     RestartWhy AND RestartCost.
//   - Every HotSnapshot or None change MUST have PortRestart == false and
//     RestartWhy == "".
func TestEveryRestartSaysWhy(t *testing.T) {
	trees := make([]*ConfigTree, len(impactShapes))
	for i, s := range impactShapes {
		trees[i] = mustParseTree(t, s.text())
	}

	seen := map[string]int{}
	restarts, hot := 0, 0
	for i := range trees {
		for j := range trees {
			plan := PlanConfigImpact(trees[i], trees[j])
			if i == j {
				if plan.MaxImpact != ImpactNone || len(plan.Changes) != 0 {
					t.Errorf("%s -> %s: identical configs produced impact %s (%d changes)",
						impactShapes[i].name, impactShapes[j].name, plan.MaxImpact, len(plan.Changes))
				}
				continue
			}
			for _, ch := range plan.Changes {
				isRestart := ch.Impact == ImpactPortRestart || ch.Impact == ImpactServiceRestart
				switch {
				case isRestart && ch.RestartWhy == "":
					t.Errorf("%s -> %s: %s (%s) has impact %s with empty RestartWhy",
						impactShapes[i].name, impactShapes[j].name, ch.Path, ch.Kind, ch.Impact)
				case isRestart && ch.RestartCost == "":
					t.Errorf("%s -> %s: %s (%s) has impact %s with empty RestartCost",
						impactShapes[i].name, impactShapes[j].name, ch.Path, ch.Kind, ch.Impact)
				case !isRestart && ch.RestartWhy != "":
					t.Errorf("%s -> %s: %s (%s) is %s but carries RestartWhy %q",
						impactShapes[i].name, impactShapes[j].name, ch.Path, ch.Kind, ch.Impact, ch.RestartWhy)
				case ch.Impact == ImpactPortRestart && !ch.PortRestart:
					t.Errorf("%s -> %s: %s has ImpactPortRestart without PortRestart=true",
						impactShapes[i].name, impactShapes[j].name, ch.Path)
				case ch.Impact != ImpactPortRestart && ch.PortRestart:
					t.Errorf("%s -> %s: %s has PortRestart=true with impact %s",
						impactShapes[i].name, impactShapes[j].name, ch.Path, ch.Impact)
				}
				if isRestart {
					restarts++
					seen[ch.RestartWhy]++
				} else {
					hot++
				}
			}
		}
	}

	for _, want := range []string{
		"new interface port",
		"interface port removed",
		"port mtu changed",
		"port vlan-tagging changed",
		"dataplane engine dataplane-type changed",
		"web-management listener, TLS, or api-auth settings changed",
		"SNMP agent configuration changed",
		"SSH daemon configuration changed",
		"DHCP server configuration changed",
		"IPsec/IKE (ike) configuration changed",
		"BGP routing protocol configuration changed",
		"OSPF routing protocol (ospf) configuration changed",
		"chassis cluster HA settings changed",
		"flow-monitoring exporter/template settings changed",
	} {
		if seen[want] == 0 {
			t.Errorf("matrix never produced expected RestartWhy %q", want)
		}
	}

	if restarts == 0 || hot == 0 {
		t.Fatalf("matrix is one-sided: %d restarts, %d hot-snapshot", restarts, hot)
	}
	if t.Failed() || testing.Verbose() {
		var keys []string
		for k, n := range seen {
			keys = append(keys, fmt.Sprintf("%s (x%d)", k, n))
		}
		sort.Strings(keys)
		t.Logf("%d restarting changes, %d hot-snapshot; reasons:\n  %s", restarts, hot, strings.Join(keys, "\n  "))
	}
}

// TestHotSnapshotChangesNeverRestart pins that live RCU-swappable features
// (policies, NAT, static routes, interface descriptions) never escalate to
// port or service restarts in either direction.
func TestHotSnapshotChangesNeverRestart(t *testing.T) {
	byName := make(map[string]*ConfigTree, len(impactShapes))
	for _, s := range impactShapes {
		byName[s.name] = mustParseTree(t, s.text())
	}
	livePairs := [][2]string{
		{"plain", "description-only"},
		{"plain", "security-policy"},
		{"plain", "security-nat"},
		{"plain", "static-route"},
		{"security-policy", "security-nat"},
		{"security-nat", "static-route"},
	}
	for _, pair := range livePairs {
		for _, dir := range [][2]string{{pair[0], pair[1]}, {pair[1], pair[0]}} {
			plan := PlanConfigImpact(byName[dir[0]], byName[dir[1]])
			if len(plan.Changes) == 0 {
				t.Errorf("%s -> %s: expected hot-snapshot changes, got none", dir[0], dir[1])
			}
			if plan.MaxImpact != ImpactHotSnapshot {
				t.Errorf("%s -> %s: MaxImpact = %s, want %s (plan:\n%s)",
					dir[0], dir[1], plan.MaxImpact, ImpactHotSnapshot, RenderImpactPlan(plan))
			}
			if plan.PortRestart {
				t.Errorf("%s -> %s: unexpectedly set PortRestart=true", dir[0], dir[1])
			}
		}
	}
}

func TestRenderImpactPlanFormatting(t *testing.T) {
	empty := PlanConfigImpact(mustParseTree(t, impactShapes[0].text()), mustParseTree(t, impactShapes[0].text()))
	if got := RenderImpactPlan(empty); !strings.Contains(got, "impact: none") {
		t.Fatalf("empty render = %q", got)
	}

	oldT := mustParseTree(t, impactShapes[0].text())
	newT := mustParseTree(t, impactShape{third: true, extra: "protocols { bgp { group ext { peer-as 65002; neighbor 203.0.113.2; } } }"}.text())
	plan := PlanConfigImpact(oldT, newT)
	rendered := RenderImpactPlan(plan)
	if !strings.Contains(rendered, "port-restart") || !strings.Contains(rendered, "new interface port") {
		t.Fatalf("missing port-restart reason in render:\n%s", rendered)
	}
	if !strings.Contains(rendered, "service-restart") || !strings.Contains(rendered, "BGP routing protocol configuration changed") {
		t.Fatalf("missing service-restart reason in render:\n%s", rendered)
	}
}

func TestPlanConfigImpactEdgeCases(t *testing.T) {
	// 1. Annotation/comment-only edits produce ImpactNone.
	base := mustParseTree(t, "system { host-name fw1; }\ninterfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } } }\n")
	annotated := base.Clone()
	if err := annotated.AnnotatePath([]string{"interfaces", "ge-0/0/0"}, "uplink note"); err != nil {
		t.Fatalf("AnnotatePath: %v", err)
	}
	if plan := PlanConfigImpact(base, annotated); plan.MaxImpact != ImpactNone || len(plan.Changes) != 0 {
		t.Fatalf("annotation-only edit should be ImpactNone, got %s (%d changes)", plan.MaxImpact, len(plan.Changes))
	}

	// 2. Packed unit statement (`unit 0 vlan-id 100;`) + duplex/fabric-options trigger port-restart.
	packedBase := mustParseTree(t, "interfaces { ge-0/0/0 { unit 0 vlan-id 100; } }\n")
	packedNew := mustParseTree(t, "interfaces { ge-0/0/0 { duplex full-duplex; unit 0 vlan-id 200; } }\n")
	planPacked := PlanConfigImpact(packedBase, packedNew)
	if planPacked.MaxImpact != ImpactPortRestart || !planPacked.PortRestart {
		t.Fatalf("packed unit vlan-id + duplex edit should be port-restart, got %+v", planPacked)
	}
	if len(planPacked.Changes) == 0 || !strings.Contains(planPacked.Changes[0].RestartWhy, "duplex") || !strings.Contains(planPacked.Changes[0].RestartWhy, "unit vlan-id") {
		t.Fatalf("unexpected RestartWhy for packed unit + duplex: %+v", planPacked.Changes)
	}

	// 3. Groups / apply-groups edits expand before classification.
	grpOld := mustParseTree(t, `
groups {
    node0 {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups "${node}";
`)
	grpNew := mustParseTree(t, `
groups {
    node0 {
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
        }
    }
}
apply-groups "${node}";
`)
	planGrp := PlanConfigImpact(grpOld, grpNew)
	if planGrp.MaxImpact != ImpactPortRestart || !planGrp.PortRestart {
		t.Fatalf("groups mtu edit should expand to port-restart, got %+v", planGrp)
	}

	// 4. Routing-instance forwarding-options dhcp-relay -> service-restart;
	// VRF interface change -> scoped RestartCost (NOT "all dataplane ports").
	riOld := mustParseTree(t, "routing-instances { blue { instance-type virtual-router; interface ge-0/0/0.0; } }\n")
	riRelay := mustParseTree(t, "routing-instances { blue { instance-type virtual-router; interface ge-0/0/0.0; forwarding-options { dhcp-relay { group g1 { interface ge-0/0/0.0; } } } } }\n")
	planRelay := PlanConfigImpact(riOld, riRelay)
	if planRelay.MaxImpact != ImpactServiceRestart {
		t.Fatalf("RI forwarding-options dhcp-relay should be service-restart, got %+v", planRelay)
	}

	riIface := mustParseTree(t, "routing-instances { blue { instance-type virtual-router; interface ge-0/0/0.0; interface ge-0/0/1.0; } }\n")
	planVRF := PlanConfigImpact(riOld, riIface)
	if planVRF.MaxImpact != ImpactPortRestart {
		t.Fatalf("RI interface edit should be port-restart, got %+v", planVRF)
	}
	if strings.Contains(planVRF.RestartCost, "all dataplane ports") {
		t.Fatalf("VRF change must not claim all dataplane ports reset: %q", planVRF.RestartCost)
	}
	if !strings.Contains(planVRF.RestartCost, "VRF blue") {
		t.Fatalf("expected scoped VRF RestartCost, got %q", planVRF.RestartCost)
	}
}
