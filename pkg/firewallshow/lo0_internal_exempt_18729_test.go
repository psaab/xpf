package firewallshow

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #18729: `show firewall` renders the ordered internal-traffic exemption
// strictly ahead of the first authored term for lo0-bound input filters
// (both standalone and cluster) and omits it for non-lo0 filters.
func TestWriteLo0InternalExemption18729(t *testing.T) {
	cfg := &config.Config{}
	cfg.System.Lo0FilterInputV4 = "protect-re"
	cfg.System.Lo0FilterInputV6 = "protect-re6"
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"protect-re": {
			Name: "protect-re",
			Terms: []*config.FirewallFilterTerm{
				{Name: "deny-all", Action: config.FilterActionDiscard},
			},
		},
		"edge": {
			Name: "edge",
			Terms: []*config.FirewallFilterTerm{
				{Name: "t1", Action: config.FilterActionAccept},
			},
		},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"protect-re6": {
			Name: "protect-re6",
			Terms: []*config.FirewallFilterTerm{
				{Name: "deny-all6", Action: config.FilterActionDiscard},
			},
		},
	}

	// Standalone: lo only, rendered BEFORE Term: deny-all.
	var buf strings.Builder
	WriteAllFilters(&buf, cfg)
	out := buf.String()
	loLine := "  Internal exemption (lo0 input, evaluated before all terms): accept iif lo (loopback)\n"
	if strings.Count(out, loLine) != 2 {
		t.Fatalf("expected standalone internal exemption on both lo0 families (count 2), got:\n%s", out)
	}
	if strings.Index(out, loLine) > strings.Index(out, "  Term: deny-all\n") {
		t.Fatalf("internal exemption must appear BEFORE Term: deny-all:\n%s", out)
	}
	// Non-lo0 filter ("edge") must NOT carry the exemption.
	edgeIdx := strings.Index(out, "Filter: edge (family inet)\n")
	if edgeIdx < 0 {
		t.Fatalf("missing edge filter:\n%s", out)
	}
	edgeEnd := strings.Index(out[edgeIdx:], "\n\n")
	edgeBlock := out[edgeIdx : edgeIdx+edgeEnd]
	if strings.Contains(edgeBlock, "Internal exemption") {
		t.Fatalf("non-lo0 filter must not render lo0 internal exemption:\n%s", edgeBlock)
	}

	// Cluster: lists lo, em0, fab0, ge-0-0-0 (never fxp0).
	cfg.Chassis.Cluster = &config.ClusterConfig{ControlInterface: "em0"}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"em0":  {Name: "em0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
		"fab0": {Name: "fab0", FabricMembers: []string{"ge-0/0/0"}},
		"fxp0": {Name: "fxp0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
	}
	buf.Reset()
	WriteAllFilters(&buf, cfg)
	clusterOut := buf.String()
	wantCluster := "  Internal exemption (lo0 input, evaluated before all terms): accept iif lo, em0, fab0, ge-0-0-0 (loopback and cluster control/fabric links; VRF-aware)\n"
	if strings.Count(clusterOut, wantCluster) != 2 {
		t.Fatalf("expected cluster internal exemption on both lo0 families, got:\n%s", clusterOut)
	}
	if strings.Contains(clusterOut, "fxp0") {
		t.Fatalf("cluster internal exemption must never list fxp0:\n%s", clusterOut)
	}
}
