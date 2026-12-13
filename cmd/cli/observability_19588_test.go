package main

import (
	"context"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type fakeObservabilityClient19588 struct {
	pb.BpfrxServiceClient
	lastTopic  string
	lastAction string
}

func (f *fakeObservabilityClient19588) ShowText(_ context.Context, req *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	f.lastTopic = req.Topic
	return &pb.ShowTextResponse{Output: "ok:" + req.Topic + "\n"}, nil
}

func (f *fakeObservabilityClient19588) SystemAction(_ context.Context, req *pb.SystemActionRequest, _ ...grpc.CallOption) (*pb.SystemActionResponse, error) {
	f.lastAction = req.Action
	return &pb.SystemActionResponse{Message: "Flow test-export: protocol=ipfix family=inet instance=default collectors=1 status=sent"}, nil
}

func TestRemoteShowInterfacesRates_19588(t *testing.T) {
	fc := &fakeObservabilityClient19588{}
	c := &ctl{client: fc}

	for _, tc := range []struct {
		args      []string
		wantTopic string
	}{
		{[]string{"rates"}, "interfaces-rates"},
		{[]string{"rates", "1s"}, "interfaces-rates-1s"},
		{[]string{"rates", "1m"}, "interfaces-rates-1m"},
	} {
		fc.lastTopic = ""
		if err := c.showInterfaces(tc.args); err != nil {
			t.Fatalf("showInterfaces(%v) error = %v", tc.args, err)
		}
		if fc.lastTopic != tc.wantTopic {
			t.Errorf("showInterfaces(%v) topic = %q, want %q", tc.args, fc.lastTopic, tc.wantTopic)
		}
	}

	for _, bad := range [][]string{
		{"rates", "5m"},
		{"rates", "1s", "extra"},
		{"ge-0/0/0", "rates"},
	} {
		if err := c.showInterfaces(bad); err == nil {
			t.Errorf("showInterfaces(%v) = nil, want rejection", bad)
		}
	}
}

func TestRemoteRequestServicesFlowMonitoringTestExport_19588(t *testing.T) {
	fc := &fakeObservabilityClient19588{}
	c := &ctl{client: fc}

	if err := c.handleRequest([]string{"services", "flow-monitoring", "test-export"}); err != nil {
		t.Fatalf("handleRequest(services flow-monitoring test-export) = %v", err)
	}
	if fc.lastAction != "flow-export-test" {
		t.Errorf("SystemAction = %q, want %q", fc.lastAction, "flow-export-test")
	}

	if err := c.handleRequest([]string{"services", "flow-monitoring", "test-export", "extra"}); err == nil || !strings.Contains(err.Error(), "does not accept arguments") {
		t.Errorf("expected trailing-arg rejection, got %v", err)
	}
	if err := c.handleRequest([]string{"services", "flow-monitoring", "bogus"}); err == nil {
		t.Errorf("expected unknown subcommand error")
	}
	if err := c.handleRequest([]string{"services", "bogus"}); err == nil {
		t.Errorf("expected unknown services target error")
	}
}
