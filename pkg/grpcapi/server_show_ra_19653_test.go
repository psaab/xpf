package grpcapi

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	xpfv1 "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/ra"
)

func TestShowTextIPv6RouterAdvertisementFailedSender19653(t *testing.T) {
	const missingIface = "xpf-missing-19653"
	if _, err := net.InterfaceByName(missingIface); err == nil {
		t.Fatalf("host unexpectedly has missing-interface name %q", missingIface)
	}

	raMgr := ra.New()
	defer func() { _ = raMgr.Clear() }()
	if err := raMgr.Apply([]*config.RAInterfaceConfig{
		{
			Interface:      missingIface,
			MaxAdvInterval: 600,
			MinAdvInterval: 200,
		},
	}); err == nil {
		t.Fatal("ra.Manager.Apply with missing netdev returned nil; want error")
	}

	srv := &Server{raMgr: raMgr}
	resp, err := srv.ShowText(context.Background(), &xpfv1.ShowTextRequest{
		Topic: "ipv6-router-advertisement",
	})
	if err != nil {
		t.Fatalf("ShowText(ipv6-router-advertisement): %v", err)
	}

	var want bytes.Buffer
	ra.FormatSenderStatus(&want, raMgr.Status())
	if resp.Output != want.String() {
		t.Fatalf("gRPC ShowText diverged from shared ra.FormatSenderStatus:\n--- got ---\n%s\n--- want ---\n%s", resp.Output, want.String())
	}
	if !strings.Contains(resp.Output, "State:              failed (sender not started; not advertising)") {
		t.Errorf("gRPC ShowText output missing explicit failed state:\n%s", resp.Output)
	}
	if !strings.Contains(resp.Output, "Configured lifetime:") {
		t.Errorf("gRPC ShowText output missing configured-option distinction:\n%s", resp.Output)
	}
}
