package daemon

import (
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #18729: explicit lo0 filter terms (such as `term deny-all { then discard; }`)
// must NEVER drop internal RE traffic (`iif lo`: gRPC 127.0.0.1:50051, REST
// 127.0.0.1:8080, FRR IPC) or internal cluster links (control link, fabric).
// Both the text oracle (buildLo0FilterPayload) and the netlink spec
// (toNftLo0Spec) must place the ordered internal-traffic exemption strictly
// AFTER the #16841 zero-hop-limit drop and strictly BEFORE the first operator
// lo0 rule, while leaving fxp0 and zone data ports governed by operator terms.

func lo0ExplicitDenyCfg18729(cluster bool) *config.Config {
	cfg := &config.Config{}
	cfg.System.Lo0FilterInputV4 = "protect-re"
	cfg.System.Lo0FilterInputV6 = "protect-re6"
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"protect-re": {Name: "protect-re", Terms: []*config.FirewallFilterTerm{
			{Name: "ssh", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: config.FilterActionAccept},
			{Name: "deny-all", Action: config.FilterActionDiscard},
		}},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"protect-re6": {Name: "protect-re6", Terms: []*config.FirewallFilterTerm{
			{Name: "deny-all6", Action: config.FilterActionDiscard},
		}},
	}
	if cluster {
		cfg.Chassis.Cluster = &config.ClusterConfig{ControlInterface: "em0"}
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"em0":      {Name: "em0", Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.99.0.1/24"}}}},
			"fab0":     {Name: "fab0", FabricMembers: []string{"ge-0/0/0"}},
			"fxp0":     {Name: "fxp0", Units: map[int]*config.InterfaceUnit{0: {Number: 0, DHCP: true}}},
			"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
		}
	}
	return cfg
}

func TestLo0OracleInternalExemptBeforeFirstOperatorRuleStandalone18729(t *testing.T) {
	cfg := lo0ExplicitDenyCfg18729(false)
	payload := buildLo0FilterPayload(cfg, "protect-re", "protect-re6")
	lines := strings.Split(payload, "\n")

	zeroHop := lineIndex18728(t, lines, "ip6 hoplimit 0 fib daddr type { local, anycast } drop")
	exemptLo := lineIndex18728(t, lines, `    iifname "lo" accept`)
	vrf4 := lineIndex18728(t, lines, `    meta nfproto ipv4 iifname "vrf-mgmt" meta sdifname "vrf-mgmt" accept`)
	vrf6 := lineIndex18728(t, lines, `    meta nfproto ipv6 iifname "vrf-mgmt" meta mark & 0x80000000 == 0x80000000 accept`)
	firstOp := lineIndex18728(t, lines, "    meta nfproto ipv4 meta l4proto 6 th dport 22 accept")
	deny4 := lineIndex18728(t, lines, "    meta nfproto ipv4 drop")
	deny6 := lineIndex18728(t, lines, "    meta nfproto ipv6 drop")

	if !(zeroHop < exemptLo && exemptLo < vrf4 && vrf4 < vrf6 && vrf6 < firstOp && firstOp < deny4 && deny4 < deny6) {
		t.Fatalf("unexpected rule order zeroHop=%d exemptLo=%d vrf4=%d vrf6=%d firstOp=%d deny4=%d deny6=%d:\n%s",
			zeroHop, exemptLo, vrf4, vrf6, firstOp, deny4, deny6, payload)
	}
	wantOut := `    meta nfproto ipv6 oifname "vrf-mgmt" meta mark 0x00000000 meta mark set 0x80000000`
	if !strings.Contains(payload, wantOut+"\n") {
		t.Fatalf("explicit deny-all IPv6 filter must still emit output mark rule %q:\n%s", wantOut, payload)
	}

	// Netlink spec carries InternalExemptNetdevs even when both families have
	// explicit catch-all terms (ImplicitDiscardV4/V6 both false).
	spec := toNftLo0Spec(cfg, "protect-re", "protect-re6")
	if spec.ImplicitDiscardV4 || spec.ImplicitDiscardV6 {
		t.Fatalf("explicit catch-all filters must not set implicit discard: %+v", spec)
	}
	if !reflect.DeepEqual(spec.InternalExemptNetdevs, []string{"lo"}) {
		t.Fatalf("InternalExemptNetdevs = %v, want [lo]", spec.InternalExemptNetdevs)
	}
}

func TestLo0OracleInternalExemptBeforeFirstOperatorRuleClusterVRF18729(t *testing.T) {
	cfg := lo0ExplicitDenyCfg18729(true)
	payload := buildLo0FilterPayload(cfg, "protect-re", "protect-re6")
	lines := strings.Split(payload, "\n")

	zeroHop := lineIndex18728(t, lines, "ip6 hoplimit 0 fib daddr type { local, anycast } drop")
	exemptIif := lineIndex18728(t, lines, `    iifname { "lo", "em0", "fab0", "ge-0-0-0" } accept`)
	exemptSdif := lineIndex18728(t, lines, `    iifname "vrf-mgmt" meta sdifname { "em0", "fab0", "ge-0-0-0" } accept`)
	vrf4 := lineIndex18728(t, lines, `    meta nfproto ipv4 iifname "vrf-mgmt" meta sdifname "vrf-mgmt" accept`)
	vrf6 := lineIndex18728(t, lines, `    meta nfproto ipv6 iifname "vrf-mgmt" meta mark & 0x80000000 == 0x80000000 accept`)
	firstOp := lineIndex18728(t, lines, "    meta nfproto ipv4 meta l4proto 6 th dport 22 accept")
	deny4 := lineIndex18728(t, lines, "    meta nfproto ipv4 drop")
	deny6 := lineIndex18728(t, lines, "    meta nfproto ipv6 drop")

	if !(zeroHop < exemptIif && exemptIif < exemptSdif && exemptSdif < vrf4 && vrf4 < vrf6 && vrf6 < firstOp && firstOp < deny4 && deny4 < deny6) {
		t.Fatalf("unexpected cluster rule order zeroHop=%d iif=%d sdif=%d vrf4=%d vrf6=%d firstOp=%d deny4=%d deny6=%d:\n%s",
			zeroHop, exemptIif, exemptSdif, vrf4, vrf6, firstOp, deny4, deny6, payload)
	}
	// Management port fxp0 and data port ge-0-0-1 must NEVER be exempted.
	for _, forbidden := range []string{`"fxp0"`, `"ge-0-0-1"`} {
		if strings.Contains(payload, forbidden) {
			t.Errorf("non-internal interface %s leaked into lo0 payload:\n%s", forbidden, payload)
		}
	}

	spec := toNftLo0Spec(cfg, "protect-re", "protect-re6")
	wantExempt := []string{"lo", "em0", "fab0", "ge-0-0-0"}
	if !reflect.DeepEqual(spec.InternalExemptNetdevs, wantExempt) {
		t.Fatalf("InternalExemptNetdevs = %v, want %v", spec.InternalExemptNetdevs, wantExempt)
	}
	if !reflect.DeepEqual(spec.InternalVRFMasters, []string{"vrf-mgmt"}) {
		t.Fatalf("InternalVRFMasters = %v, want [vrf-mgmt]", spec.InternalVRFMasters)
	}
}
