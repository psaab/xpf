package firewallshow

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestWriteAllFiltersRendersBridgeOnlyConfig20284 proves #20284:
// a bridge-only firewall configuration must NOT report "No firewall filters
// configured"; WriteAllFilters and HasAnyFilters must include FiltersBridge
// and render all L2 match criteria (MACs, ether-type, VLAN IDs, inner VLAN IDs,
// VLAN PCP) alongside term actions and counters.
func TestWriteAllFiltersRendersBridgeOnlyConfig20284(t *testing.T) {
	cfg := &config.Config{
		Firewall: config.FirewallConfig{
			FiltersBridge: map[string]*config.FirewallFilter{
				"l2-acl": {
					Name: "l2-acl",
					Terms: []*config.FirewallFilterTerm{
						{
							Name:         "drop-arp",
							SourceMACs:   []string{"00:11:22:33:44:55"},
							DestMACs:     []string{"ff:ff:ff:ff:ff:ff"},
							EtherTypes:   []string{"0x0806"},
							VlanIDs:      []int{100},
							InnerVlanIDs: []int{200},
							VlanPCPs:     []int{5},
							Count:        "arp-drops",
							Action:       config.FilterActionDiscard,
						},
						{
							Name:   "allow-all",
							Action: config.FilterActionAccept,
						},
					},
				},
			},
		},
	}

	if !HasAnyFilters(cfg) {
		t.Fatalf("HasAnyFilters(bridge-only) = false, want true")
	}

	var buf strings.Builder
	WriteAllFilters(&buf, cfg)
	out := buf.String()

	if strings.Contains(out, "No firewall filters configured") {
		t.Fatalf("bridge-only config rendered false no-filters notice:\n%s", out)
	}
	wantSubstrings := []string{
		"Filter: l2-acl (family bridge)",
		"Term: drop-arp",
		"from source-mac-address 00:11:22:33:44:55",
		"from destination-mac-address ff:ff:ff:ff:ff:ff",
		"from ether-type 0x0806",
		"from vlan-id 100",
		"from inner-vlan-id 200",
		"from vlan-pcp 5",
		"then count arp-drops",
		"then discard",
		"Term: allow-all",
		"then accept",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(out, want) {
			t.Fatalf("WriteAllFilters output missing %q:\n%s", want, out)
		}
	}
}

func TestHasAnyFiltersEmptyConfig20284(t *testing.T) {
	if HasAnyFilters(nil) {
		t.Fatalf("HasAnyFilters(nil) = true, want false")
	}
	cfg := &config.Config{}
	if HasAnyFilters(cfg) {
		t.Fatalf("HasAnyFilters(empty) = true, want false")
	}
	var buf strings.Builder
	WriteAllFilters(&buf, cfg)
	if !strings.Contains(buf.String(), "No firewall filters configured") {
		t.Fatalf("empty config output = %q, want No firewall filters configured", buf.String())
	}
}
