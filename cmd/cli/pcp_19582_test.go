package main

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type pcpCLIFakeClient struct {
	pb.BpfrxServiceClient

	showTopics []string
	sysReqs    []*pb.SystemActionRequest
}

func (f *pcpCLIFakeClient) ShowText(_ context.Context, in *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	f.showTopics = append(f.showTopics, in.GetTopic())
	return &pb.ShowTextResponse{Output: "ok\n"}, nil
}

func (f *pcpCLIFakeClient) SystemAction(_ context.Context, in *pb.SystemActionRequest, _ ...grpc.CallOption) (*pb.SystemActionResponse, error) {
	f.sysReqs = append(f.sysReqs, in)
	return &pb.SystemActionResponse{Message: "Cleared 1 PCP mapping(s)"}, nil
}

func TestRemoteCLIPCPShowAndClear19582(t *testing.T) {
	fake := &pcpCLIFakeClient{}
	c := &ctl{client: fake}

	for _, args := range [][]string{
		{"pcp"},
		{"pcp", "mappings"},
		{"pcp", "statistics"},
	} {
		if err := c.handleShowNAT(args); err != nil {
			t.Fatalf("handleShowNAT(%v): %v", args, err)
		}
	}
	wantTopics := []string{"nat-pcp", "nat-pcp-mappings", "nat-pcp-statistics"}
	if len(fake.showTopics) != len(wantTopics) {
		t.Fatalf("showTopics = %v, want %v", fake.showTopics, wantTopics)
	}
	for i, want := range wantTopics {
		if fake.showTopics[i] != want {
			t.Fatalf("showTopics[%d] = %q, want %q", i, fake.showTopics[i], want)
		}
	}
	if err := c.handleShowNAT([]string{"pcp", "bogus"}); err == nil {
		t.Fatal("expected usage error for unknown show security nat pcp subcommand")
	}

	if err := c.handleClearSecurity([]string{"nat", "pcp"}); err != nil {
		t.Fatalf("clear security nat pcp: %v", err)
	}
	if err := c.handleClearSecurity([]string{"nat", "pcp", "address", "100.64.0.10"}); err != nil {
		t.Fatalf("clear security nat pcp address: %v", err)
	}
	if err := c.handleClearSecurity([]string{"nat", "pcp", "address", "not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	if err := c.handleClearSecurity([]string{"nat", "pcp", "extra"}); err == nil {
		t.Fatal("expected usage error for stray clear argument")
	}

	if len(fake.sysReqs) != 2 {
		t.Fatalf("sysReqs len = %d, want 2", len(fake.sysReqs))
	}
	if fake.sysReqs[0].GetAction() != "clear-nat-pcp" || fake.sysReqs[0].GetTarget() != "" {
		t.Fatalf("sysReqs[0] = %+v, want clear-nat-pcp with empty target", fake.sysReqs[0])
	}
	if fake.sysReqs[1].GetAction() != "clear-nat-pcp" || fake.sysReqs[1].GetTarget() != "100.64.0.10" {
		t.Fatalf("sysReqs[1] = %+v, want clear-nat-pcp target=100.64.0.10", fake.sysReqs[1])
	}
}
