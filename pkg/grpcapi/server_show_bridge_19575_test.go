package grpcapi

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestShowBridgeDomainsAndMACTable19575(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"bridge-domains bd100 vlan-id 100",
		"bridge-domains bd100 routing-interface irb.100",
		"bridge-domains bd100 bvi-mac 02:bf:bd:00:01:00",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	srv := NewServer("", Config{Store: store})

	resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "bridge-domains"})
	if err != nil {
		t.Fatalf("ShowText(bridge-domains): %v", err)
	}
	if !strings.Contains(resp.Output, "Bridge domain: bd100") || !strings.Contains(resp.Output, "02:bf:bd:00:01:00") {
		t.Fatalf("unexpected ShowText(bridge-domains) output:\n%s", resp.Output)
	}

	resp, err = srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "bridge-mac-table"})
	if err != nil {
		t.Fatalf("ShowText(bridge-mac-table): %v", err)
	}
	if !strings.Contains(resp.Output, "Ethernet switching table:") {
		t.Fatalf("unexpected ShowText(bridge-mac-table) output:\n%s", resp.Output)
	}

	resp, err = srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "ethernet-switching-table"})
	if err != nil {
		t.Fatalf("ShowText(ethernet-switching-table): %v", err)
	}
	if !strings.Contains(resp.Output, "Ethernet switching table:") {
		t.Fatalf("unexpected ShowText(ethernet-switching-table) output:\n%s", resp.Output)
	}
}

func TestBridgeGRPCAuthZArgumentForms19575(t *testing.T) {
	cfg := &config.Config{}
	cfg.System.Login = &config.LoginConfig{
		Classes: []*config.LoginClass{
			{
				Name:              "ops",
				DenyCommands:      `(^show bridge domain secret$)|(^show bridge mac-table secret$)|(^show ethernet-switching table bridge-domain secret$)|(^clear bridge mac-table secret$)|(^clear ethernet-switching table secret$)`,
				DenyLeavesPresent: []string{"deny-commands"},
			},
		},
	}

	denyCases := []struct {
		name   string
		method string
		req    any
	}{
		{"ShowText bridge-domains via Filter", "ShowText", &pb.ShowTextRequest{Topic: "bridge-domains", Filter: " secret "}},
		{"ShowText bridge-domains packed", "ShowText", &pb.ShowTextRequest{Topic: "bridge-domains:secret"}},
		{"ShowText bridge-mac-table via Filter", "ShowText", &pb.ShowTextRequest{Topic: "bridge-mac-table", Filter: "secret"}},
		{"ShowText ethernet-switching-table via Filter", "ShowText", &pb.ShowTextRequest{Topic: "ethernet-switching-table", Filter: "secret"}},
		{"ShowText ethernet-switching-table packed", "ShowText", &pb.ShowTextRequest{Topic: "ethernet-switching-table:secret"}},
		{"ShowText invalid multi-token filter fails closed", "ShowText", &pb.ShowTextRequest{Topic: "bridge-domains", Filter: "bd1 extra"}},
		{"SystemAction clear-bridge-mac-table target", "SystemAction", &pb.SystemActionRequest{Action: "clear-bridge-mac-table", Target: " secret "}},
		{"SystemAction clear-ethernet-switching-table target", "SystemAction", &pb.SystemActionRequest{Action: "clear-ethernet-switching-table", Target: "secret"}},
		{"SystemAction invalid multi-token target fails closed", "SystemAction", &pb.SystemActionRequest{Action: "clear-bridge-mac-table", Target: "bd1 extra"}},
	}
	for _, tc := range denyCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := gateDecide7172(t, cfg, tc.method, tc.req); err == nil {
				t.Fatalf("expected deny-secret to deny %s (%s)", tc.method, tc.name)
			}
		})
	}

	// Non-secret bridge domain must be allowed under deny-secret.
	for _, tc := range []struct {
		name   string
		method string
		req    any
	}{
		{"ShowText bridge-domains bd100", "ShowText", &pb.ShowTextRequest{Topic: "bridge-domains", Filter: "bd100"}},
		{"ShowText ethernet-switching-table bd100", "ShowText", &pb.ShowTextRequest{Topic: "ethernet-switching-table:bd100"}},
		{"SystemAction clear-bridge-mac-table bd100", "SystemAction", &pb.SystemActionRequest{Action: "clear-bridge-mac-table", Target: "bd100"}},
		{"SystemAction clear-ethernet-switching-table bd100", "SystemAction", &pb.SystemActionRequest{Action: "clear-ethernet-switching-table", Target: "bd100"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := gateDecide7172(t, cfg, tc.method, tc.req); err != nil {
				t.Fatalf("expected deny-secret to allow %s (%s), got: %v", tc.method, tc.name, err)
			}
		})
	}
}
