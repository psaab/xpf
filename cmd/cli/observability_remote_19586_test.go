package main

import (
	"context"
	"encoding/json"
	"testing"

	"google.golang.org/grpc"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

type fakeObsClient19586 struct {
	pb.BpfrxServiceClient
	showTopics []string
	actions    []*pb.SystemActionRequest
}

func (f *fakeObsClient19586) ShowText(
	_ context.Context, req *pb.ShowTextRequest, _ ...grpc.CallOption,
) (*pb.ShowTextResponse, error) {
	f.showTopics = append(f.showTopics, req.Topic)
	return &pb.ShowTextResponse{Output: "ok:" + req.Topic + "\n"}, nil
}

func (f *fakeObsClient19586) SystemAction(
	_ context.Context, req *pb.SystemActionRequest, _ ...grpc.CallOption,
) (*pb.SystemActionResponse, error) {
	f.actions = append(f.actions, req)
	return &pb.SystemActionResponse{Message: "ok:" + req.Action}, nil
}

func TestRemoteObservabilityShowAndRequestDispatch19586(t *testing.T) {
	fake := &fakeObsClient19586{}
	c := &ctl{client: fake}

	if err := c.handleShow([]string{"security", "packet-trace"}); err != nil {
		t.Fatalf("show security packet-trace: %v", err)
	}
	if err := c.handleShow([]string{"dataplane", "profile"}); err != nil {
		t.Fatalf("show dataplane profile: %v", err)
	}
	if err := c.handleShow([]string{"dataplane", "pro"}); err != nil {
		t.Fatalf("show dataplane pro: %v", err)
	}
	wantTopics := []string{"security-packet-trace", "dataplane-profile", "dataplane-profile"}
	if len(fake.showTopics) != len(wantTopics) {
		t.Fatalf("ShowText topics = %v, want %v", fake.showTopics, wantTopics)
	}
	for i, want := range wantTopics {
		if fake.showTopics[i] != want {
			t.Fatalf("ShowText[%d] = %q, want %q", i, fake.showTopics[i], want)
		}
	}

	if err := c.handleRequest([]string{
		"security", "packet-trace", "start",
		"protocol", "tcp", "count", "16", "timeout", "30",
	}); err != nil {
		t.Fatalf("request security packet-trace start: %v", err)
	}
	if err := c.handleRequest([]string{"security", "packet-trace", "stop"}); err != nil {
		t.Fatalf("request security packet-trace stop: %v", err)
	}
	if err := c.handleRequest([]string{
		"dataplane", "profile", "start",
		"stride", "16", "timeout", "30", "reset",
	}); err != nil {
		t.Fatalf("request dataplane profile start: %v", err)
	}
	if err := c.handleRequest([]string{"dataplane", "profile", "stop"}); err != nil {
		t.Fatalf("request dataplane profile stop: %v", err)
	}
	if err := c.handleRequest([]string{"dataplane", "profile", "reset"}); err != nil {
		t.Fatalf("request dataplane profile reset: %v", err)
	}

	wantActions := []string{
		"security-packet-trace-start",
		"security-packet-trace-stop",
		"dataplane-profile-start",
		"dataplane-profile-stop",
		"dataplane-profile-reset",
	}
	if len(fake.actions) != len(wantActions) {
		t.Fatalf("SystemAction count = %d, want %d", len(fake.actions), len(wantActions))
	}
	for i, want := range wantActions {
		if fake.actions[i].Action != want {
			t.Fatalf("SystemAction[%d] = %q, want %q", i, fake.actions[i].Action, want)
		}
	}

	var traceReq dpuserspace.TraceControlRequest
	if err := json.Unmarshal([]byte(fake.actions[0].Target), &traceReq); err != nil {
		t.Fatalf("unmarshal trace start target: %v", err)
	}
	if traceReq.Protocol != "tcp" || traceReq.MaxPackets != 16 || traceReq.TimeoutSecs != 30 {
		t.Fatalf("trace start target = %+v, want protocol=tcp max=16 timeout=30", traceReq)
	}

	var profReq dpuserspace.ProfileControlRequest
	if err := json.Unmarshal([]byte(fake.actions[2].Target), &profReq); err != nil {
		t.Fatalf("unmarshal profile start target: %v", err)
	}
	if profReq.Stride != 16 || profReq.TimeoutSecs != 30 || !profReq.Reset {
		t.Fatalf("profile start target = %+v, want stride=16 timeout=30 reset=true", profReq)
	}

	// Trailing unexpected args must fail closed without issuing an RPC.
	prevShow := len(fake.showTopics)
	prevAct := len(fake.actions)
	if err := c.handleShow([]string{"security", "packet-trace", "extra"}); err == nil {
		t.Fatalf("expected error for trailing arg on show security packet-trace")
	}
	if err := c.handleRequest([]string{"security", "packet-trace", "stop", "extra"}); err == nil {
		t.Fatalf("expected error for trailing arg on request security packet-trace stop")
	}
	if err := c.handleRequest([]string{"dataplane", "profile", "reset", "extra"}); err == nil {
		t.Fatalf("expected error for trailing arg on request dataplane profile reset")
	}
	if len(fake.showTopics) != prevShow || len(fake.actions) != prevAct {
		t.Fatalf("fail-closed trailing args issued unexpected RPCs")
	}
}
