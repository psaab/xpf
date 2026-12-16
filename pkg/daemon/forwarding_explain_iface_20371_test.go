package daemon

import (
	"net/netip"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
)

func TestBuildForwardingProgramConfigExplainInterfaceAliases20371(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0:   {Number: 0},
						100: {Number: 100, VlanID: 100},
					},
				},
				"ge-0/0/5": {
					Name: "ge-0/0/5",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			ForwardingGroups: map[string]*config.ForwardingGroupConfig{
				"wan": {
					Name: "wan",
					Members: map[string]*config.ForwardingMemberConfig{
						"isp-a": {Name: "isp-a", NextHop: "192.0.2.1", Interface: "ge-0/0/0.0", Weight: 100},
					},
				},
			},
			ForwardingPolicies: map[string]*config.ForwardingPolicyConfig{
				"lan-steer": {
					Name:             "lan-steer",
					AttachInterfaces: []string{"ge-0/0/1.0"},
					Terms: []*config.ForwardingPolicyTermConfig{
						{Name: "all", ForwardingGroup: "wan"},
					},
				},
			},
		},
	}

	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(buildForwardingProgramConfig(cfg)); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	for _, spelling := range []string{"ge-0/0/1.0", "ge-0/0/1", "ge-0-0-1", "ge-0-0-1.0"} {
		ex, err := mgr.Explain(forwarding.ExplainRequest{
			Interface:  spelling,
			Src:        netip.MustParseAddr("10.0.0.10"),
			Dst:        netip.MustParseAddr("203.0.113.5"),
			Proto:      6,
			SrcPort:    40000,
			DstPort:    443,
			SrcPortSet: true,
		})
		if err != nil {
			t.Fatalf("Explain(%q) error: %v", spelling, err)
		}
		if ex.Decision != "member" || ex.Policy != "lan-steer" || ex.Member != "isp-a" {
			t.Fatalf("Explain(%q) = %+v, want member isp-a via lan-steer", spelling, ex)
		}
	}

	// Valid configured unattached interface (unit 100 and ge-0/0/5) returns FIB.
	for _, unattached := range []string{"ge-0/0/1.100", "ge-0-0-1.100", "ge-0/0/5.0", "ge-0/0/5", "ge-0-0-5"} {
		ex, err := mgr.Explain(forwarding.ExplainRequest{
			Interface:  unattached,
			Src:        netip.MustParseAddr("10.0.0.10"),
			Dst:        netip.MustParseAddr("203.0.113.5"),
			Proto:      6,
			SrcPort:    40000,
			DstPort:    443,
			SrcPortSet: true,
		})
		if err != nil {
			t.Fatalf("Explain(%q) error: %v", unattached, err)
		}
		if ex.Decision != "fib" || ex.Policy != "" {
			t.Fatalf("Explain(%q) = %+v, want unattached fib", unattached, ex)
		}
	}

	// Unknown / typo interface must return an error, never a confident FIB verdict.
	for _, bad := range []string{"ge-0/0/9.0", "ge-0/0/9", "ge-0-0-9", "ge-0/0/1.200"} {
		if ex, err := mgr.Explain(forwarding.ExplainRequest{
			Interface:  bad,
			Src:        netip.MustParseAddr("10.0.0.10"),
			Dst:        netip.MustParseAddr("203.0.113.5"),
			Proto:      6,
			SrcPort:    40000,
			DstPort:    443,
			SrcPortSet: true,
		}); err == nil {
			t.Fatalf("Explain(%q) unexpectedly succeeded with %+v, want unknown-interface error", bad, ex)
		}
	}
}
