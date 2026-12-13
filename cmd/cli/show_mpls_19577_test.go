package main

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type mplsCLIFakeClient struct {
	pb.BpfrxServiceClient
	showTopics []string
}

func (f *mplsCLIFakeClient) ShowText(_ context.Context, in *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	f.showTopics = append(f.showTopics, in.GetTopic())
	return &pb.ShowTextResponse{Output: "ok\n"}, nil
}

func TestRemoteCLIMPLSDispatch19577(t *testing.T) {
	fake := &mplsCLIFakeClient{}
	c := &ctl{client: fake}

	for _, args := range [][]string{
		{"mpls", "label-table"},
		{"mpls", "lsp"},
		{"mpls", "interface"},
		{"route", "table", "mpls.0"},
	} {
		if err := c.handleShow(args); err != nil {
			t.Fatalf("handleShow(%v): %v", args, err)
		}
	}
	wantTopics := []string{"mpls-label-table", "mpls-lsp", "mpls-interface", "route-table:mpls.0"}
	if len(fake.showTopics) != len(wantTopics) {
		t.Fatalf("showTopics = %v, want %v", fake.showTopics, wantTopics)
	}
	for i, want := range wantTopics {
		if fake.showTopics[i] != want {
			t.Fatalf("showTopics[%d] = %q, want %q", i, fake.showTopics[i], want)
		}
	}

	for _, bad := range [][]string{
		{"mpls", "bogus"},
		{"mpls", "label-table", "extra"},
		{"mpls", "lsp", "extra"},
		{"mpls", "interface", "extra"},
	} {
		if err := c.handleShow(bad); err == nil {
			t.Fatalf("expected error for handleShow(%v)", bad)
		}
	}
}
