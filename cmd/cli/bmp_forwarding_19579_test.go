package main

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type bmpForwardingRecorder19579 struct {
	pb.BpfrxServiceClient
	topics []string
}

func (f *bmpForwardingRecorder19579) ShowText(_ context.Context, req *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	f.topics = append(f.topics, req.Topic)
	return &pb.ShowTextResponse{Output: "ok:" + req.Topic + "\n"}, nil
}

func TestBMPAndForwardingRemoteCLIDispatch19579(t *testing.T) {
	rec := &bmpForwardingRecorder19579{}
	c := &ctl{client: rec}

	cases := []struct {
		fn        func() error
		wantTopic string
	}{
		{func() error { return c.handleShow([]string{"routing", "bmp"}) }, "bmp"},
		{func() error { return c.handleShow([]string{"routing", "bmp", "sessions"}) }, "bmp-sessions"},
		{func() error { return c.handleShow([]string{"routing", "bmp", "prov"}) }, "bmp-provenance"},
		{func() error { return c.handleShow([]string{"bmp", "provenance"}) }, "bmp-provenance"},
		{func() error { return c.handleShow([]string{"forwarding-groups"}) }, "forwarding-groups"},
		{func() error { return c.handleShow([]string{"forwarding-groups", "wan"}) }, "forwarding-groups:wan"},
		{func() error { return c.handleShow([]string{"forwarding-policy"}) }, "forwarding-policy"},
		{func() error { return c.handleShow([]string{"forwarding-policy", "steer"}) }, "forwarding-policy:steer"},
		{func() error {
			return c.handleTest([]string{"forwarding", "interface", "ge-0/0/3.0", "source-ip", "10.0.0.1", "destination-ip", "203.0.113.5", "protocol", "tcp"})
		}, "test-forwarding:interface=ge-0/0/3.0,source-ip=10.0.0.1,destination-ip=203.0.113.5,protocol=tcp"},
	}

	for i, tc := range cases {
		before := len(rec.topics)
		if err := tc.fn(); err != nil {
			t.Fatalf("case[%d] failed: %v", i, err)
		}
		if len(rec.topics) != before+1 || rec.topics[before] != tc.wantTopic {
			t.Fatalf("case[%d] topic = %v, want %q", i, rec.topics[before:], tc.wantTopic)
		}
	}

	// Missing required selectors must error without issuing an RPC.
	before := len(rec.topics)
	if err := c.handleTest([]string{"forwarding", "interface", "ge-0/0/3.0"}); err == nil {
		t.Fatalf("expected error for incomplete test forwarding")
	}
	if len(rec.topics) != before {
		t.Fatalf("unexpected RPC issued on invalid test forwarding: %v", rec.topics[before:])
	}
}
