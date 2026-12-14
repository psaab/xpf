package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
)

func TestInstallForwardingGroupsPopulatesAppIDsAndFailsClosedOnUnknown19645(t *testing.T) {
	var captured *ForwardingGroupsInstallRequest
	mgr := &Manager{
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			if req.Type == "forwarding_groups_install" {
				captured = req.ForwardingGroupsInstall
			}
			return nil
		},
	}

	tlsID, ok := appid.ResolveAppIDByName(nil, "junos:TLS")
	if !ok || tlsID == 0 {
		t.Fatalf("ResolveAppIDByName(junos:TLS) = (%d, %t), want nonzero", tlsID, ok)
	}
	customCfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"corp-video": {Protocol: "tcp", DestinationPort: 443},
				},
			},
		},
	}
	customID, ok := appid.ResolveAppIDByName(customCfg, "corp-video")
	if !ok || customID == 0 {
		t.Fatalf("ResolveAppIDByName(corp-video) = (%d, %t), want nonzero", customID, ok)
	}

	spec := forwarding.ProgramDataplaneSpec{
		Groups: []forwarding.GroupDataplaneSpec{
			{Name: "grp-app", Members: []forwarding.MemberDataplaneSpec{{ID: 4, Name: "m1", NextHop: "198.51.101.1", Weight: 100, Live: true, Eligible: true}}},
		},
		Policies: []forwarding.PolicyDataplaneSpec{
			{
				Name:       "pol-app",
				Interfaces: []string{"ge-0/0/1.0"},
				Terms: []forwarding.TermDataplaneSpec{
					{
						Name:         "resolved-custom",
						Applications: []string{"corp-video"},
						AppIDs:       []uint32{uint32(customID)},
						GroupIndex:   0,
					},
					{
						Name:         "fallback-builtin",
						Applications: []string{"junos:TLS"},
						GroupIndex:   0,
					},
					{
						Name:         "unknown-app-fail-closed",
						Applications: []string{"nonexistent-app-xyz"},
						GroupIndex:   0,
					},
					{
						Name:       "wildcard-default",
						GroupIndex: -1,
					},
				},
			},
		},
	}

	if err := mgr.InstallForwardingGroups(spec); err != nil {
		t.Fatalf("InstallForwardingGroups: %v", err)
	}
	if captured == nil || len(captured.Policies) != 1 || len(captured.Policies[0].Terms) != 4 {
		t.Fatalf("captured payload = %+v", captured)
	}
	terms := captured.Policies[0].Terms
	if len(terms[0].AppIDs) != 1 || terms[0].AppIDs[0] != uint32(customID) {
		t.Fatalf("term[0] AppIDs = %v, want [%d]", terms[0].AppIDs, customID)
	}
	if len(terms[1].AppIDs) != 1 || terms[1].AppIDs[0] != uint32(tlsID) {
		t.Fatalf("term[1] AppIDs = %v, want [%d]", terms[1].AppIDs, tlsID)
	}
	if len(terms[2].AppIDs) != 1 || terms[2].AppIDs[0] != forwarding.UnmatchedAppIDSentinel {
		t.Fatalf("term[2] unknown app must fail closed with sentinel %#x, got %v", forwarding.UnmatchedAppIDSentinel, terms[2].AppIDs)
	}
	if len(terms[3].AppIDs) != 0 {
		t.Fatalf("term[3] wildcard default must have empty AppIDs, got %v", terms[3].AppIDs)
	}
}
