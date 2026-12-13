package main

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type cgnatCLIFakeClient struct {
	pb.BpfrxServiceClient

	showTopics []string
	sysReqs    []*pb.SystemActionRequest
}

func (f *cgnatCLIFakeClient) ShowText(_ context.Context, in *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	f.showTopics = append(f.showTopics, in.GetTopic())
	return &pb.ShowTextResponse{Output: "CGNAT ok\n"}, nil
}

func (f *cgnatCLIFakeClient) SystemAction(_ context.Context, in *pb.SystemActionRequest, _ ...grpc.CallOption) (*pb.SystemActionResponse, error) {
	f.sysReqs = append(f.sysReqs, in)
	return &pb.SystemActionResponse{Message: "Emitted 1 NAT attribution test event(s)"}, nil
}

func (f *cgnatCLIFakeClient) GetNATPoolStats(_ context.Context, _ *pb.GetNATPoolStatsRequest, _ ...grpc.CallOption) (*pb.GetNATPoolStatsResponse, error) {
	return &pb.GetNATPoolStatsResponse{
		TotalActiveTranslations: 10,
		Pools: []*pb.NATPoolStats{
			{Name: "cgnat", Address: "203.0.113.0/28", TotalPorts: 1000, UsedPorts: 10, AvailablePorts: 990, Utilization: "1.0%"},
		},
	}, nil
}

func TestRemoteCLICGNATCommands19581(t *testing.T) {
	fake := &cgnatCLIFakeClient{}
	c := &ctl{client: fake}

	// show security nat consistency
	if err := c.handleShowNAT([]string{"consistency"}); err != nil {
		t.Fatalf("handleShowNAT(consistency): %v", err)
	}
	if err := c.handleShowNAT([]string{"consistency", "extra"}); err == nil {
		t.Fatal("expected usage error for extra arg to show security nat consistency")
	}

	// show security nat source summary also fetches nat-source-cgnat-summary
	if err := c.handleShowNAT([]string{"source", "summary"}); err != nil {
		t.Fatalf("handleShowNAT(source summary): %v", err)
	}

	wantTopics := []string{"nat-consistency", "nat-source-cgnat-summary"}
	if len(fake.showTopics) != len(wantTopics) {
		t.Fatalf("showTopics = %v, want %v", fake.showTopics, wantTopics)
	}
	for i, want := range wantTopics {
		if fake.showTopics[i] != want {
			t.Fatalf("showTopics[%d] = %q, want %q", i, fake.showTopics[i], want)
		}
	}

	// request security nat test-logging
	if err := c.handleRequestSecurity([]string{"nat", "test-logging"}); err != nil {
		t.Fatalf("request security nat test-logging: %v", err)
	}
	if err := c.handleRequestSecurity([]string{"nat", "bogus"}); err == nil {
		t.Fatal("expected error for unknown request security nat subcommand")
	}
	if err := c.handleRequestSecurity([]string{"nat", "test-logging", "extra"}); err == nil {
		t.Fatal("expected usage error for extra arg to request security nat test-logging")
	}
	if len(fake.sysReqs) != 1 || fake.sysReqs[0].GetAction() != "nat-test-logging" {
		t.Fatalf("unexpected sysReqs: %+v", fake.sysReqs)
	}
}
