package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
)

func TestBuildForwardingProgramConfigResolvesApplicationIDs19645(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"corp-app": {Protocol: "tcp", DestinationPort: 443},
				},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			ForwardingGroups: map[string]*config.ForwardingGroupConfig{
				"g1": {
					Name: "g1",
					Members: map[string]*config.ForwardingMemberConfig{
						"m1": {Name: "m1", NextHop: "198.51.101.1", Weight: 100},
					},
				},
			},
			ForwardingPolicies: map[string]*config.ForwardingPolicyConfig{
				"p1": {
					Name:             "p1",
					AttachInterfaces: []string{"ge-0/0/1.0"},
					Terms: []*config.ForwardingPolicyTermConfig{
						{
							Name:            "t-apps",
							Applications:    []string{"junos:TLS", "corp-app"},
							ForwardingGroup: "g1",
						},
						{
							Name:            "t-unknown",
							Applications:    []string{"no-such-app"},
							ForwardingGroup: "g1",
						},
					},
				},
			},
		},
	}

	prog := buildForwardingProgramConfig(cfg)
	if len(prog.Policies) != 1 || len(prog.Policies[0].Terms) != 2 {
		t.Fatalf("unexpected program: %+v", prog)
	}
	wantTLS, _ := appid.ResolveAppIDByName(cfg, "junos:TLS")
	wantCustom, _ := appid.ResolveAppIDByName(cfg, "corp-app")

	t0 := prog.Policies[0].Terms[0]
	if len(t0.AppIDs) != 2 || t0.AppIDs[0] != uint32(wantTLS) || t0.AppIDs[1] != uint32(wantCustom) {
		t.Fatalf("t-apps AppIDs = %v, want [%d %d]", t0.AppIDs, wantTLS, wantCustom)
	}
	t1 := prog.Policies[0].Terms[1]
	if len(t1.AppIDs) != 1 || t1.AppIDs[0] != forwarding.UnmatchedAppIDSentinel {
		t.Fatalf("t-unknown AppIDs = %v, want sentinel [%#x]", t1.AppIDs, forwarding.UnmatchedAppIDSentinel)
	}
}
