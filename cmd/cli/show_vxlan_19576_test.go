package main

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type vxlanCLIFakeClient19576 struct {
	pb.BpfrxServiceClient
	topics []string
}

func (f *vxlanCLIFakeClient19576) ShowText(_ context.Context, req *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	f.topics = append(f.topics, req.GetTopic())
	return &pb.ShowTextResponse{Output: "ok\n"}, nil
}

func TestRemoteVxlanEvpnCLIDispatchAndValidation19576(t *testing.T) {
	fake := &vxlanCLIFakeClient19576{}
	c := &ctl{client: fake}

	// Reject malformed / trailing / pipe inputs before calling gRPC.
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"unknown evpn subcommand", func() error { return c.handleShowEVPN([]string{"bogus"}) }},
		{"evpn database unexpected bare arg", func() error { return c.handleShowEVPN([]string{"database", "bd100"}) }},
		{"evpn database missing bd name", func() error { return c.handleShowEVPN([]string{"database", "bridge-domain"}) }},
		{"evpn database trailing junk", func() error { return c.handleShowEVPN([]string{"database", "bridge-domain", "bd100", "extra"}) }},
		{"evpn database pipe token", func() error { return c.handleShowEVPN([]string{"database", "bridge-domain", "bd100|match"}) }},
		{"ethernet-switching vxlan trailing arg", func() error { return c.handleShowEthernetSwitching([]string{"vxlan-tunnel-end-point", "extra"}) }},
	} {
		if err := tc.call(); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
	if len(fake.topics) != 0 {
		t.Fatalf("rejected commands must not invoke ShowText, got %v", fake.topics)
	}

	// Prefix resolution and exact topic packing.
	if err := c.handleShowEVPN([]string{"dat"}); err != nil {
		t.Fatalf("show evpn dat: %v", err)
	}
	if err := c.handleShowEVPN([]string{"dat", "bri", "bd100"}); err != nil {
		t.Fatalf("show evpn dat bri bd100: %v", err)
	}
	if err := c.handleShowEthernetSwitching([]string{"vxl"}); err != nil {
		t.Fatalf("show ethernet-switching vxl: %v", err)
	}

	want := []string{"evpn-database", "evpn-database:bd100", "ethernet-switching-vxlan-vtep"}
	if len(fake.topics) != len(want) {
		t.Fatalf("ShowText topics = %v, want %v", fake.topics, want)
	}
	for i := range want {
		if fake.topics[i] != want[i] {
			t.Fatalf("ShowText topic[%d] = %q, want %q", i, fake.topics[i], want[i])
		}
	}
}
