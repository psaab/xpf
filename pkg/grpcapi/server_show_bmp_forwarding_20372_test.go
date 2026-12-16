package grpcapi

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/forwarding"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestGRPCTestForwardingUsesSharedParserAndProtoTable20372 verifies #20372:
// gRPC `showTestForwarding` delegates to cmdtree.ParseTestForwardingTopic so
// it accepts named gre/esp protocols (matching console/remote CLI and REST)
// and rejects duplicate selectors, unknown selectors, reserved delimiter
// characters, and invalid protocols identically to the other surfaces.
func TestGRPCTestForwardingUsesSharedParserAndProtoTable20372(t *testing.T) {
	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name:         "wan",
			RoutingTable: forwarding.DefaultTable,
			Fallback:     forwarding.FallbackDrop,
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 100},
			},
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "steer",
			Interfaces: []string{"ge-0/0/3.0"},
			Terms: []forwarding.TermSpec{
				{Name: "gre-term", Protocols: []uint8{47}, Group: "wan"},
				{Name: "esp-term", Protocols: []uint8{50}, Group: "wan"},
			},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	s := &Server{
		forwardingMgrFn: func() *forwarding.Manager { return mgr },
	}

	for _, tc := range []struct {
		name     string
		proto    string
		wantTerm string
	}{
		{name: "gre", proto: "gre", wantTerm: "term=gre-term"},
		{name: "GRE-upper", proto: "GRE", wantTerm: "term=gre-term"},
		{name: "esp", proto: "esp", wantTerm: "term=esp-term"},
		{name: "numeric-47", proto: "47", wantTerm: "term=gre-term"},
	} {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			var buf strings.Builder
			resp, err := s.showTestForwarding(&pb.ShowTextRequest{
				Topic: "test-forwarding:interface=ge-0/0/3.0,source-ip=10.0.0.1,destination-ip=203.0.113.5,protocol=" + tc.proto,
			}, &buf)
			if err != nil {
				t.Fatalf("showTestForwarding(protocol=%s) error: %v", tc.proto, err)
			}
			if !strings.Contains(resp.Output, tc.wantTerm) {
				t.Fatalf("showTestForwarding(protocol=%s) output = %q, want %q", tc.proto, resp.Output, tc.wantTerm)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		topic string
	}{
		{
			name:  "duplicate-destination-ip",
			topic: "test-forwarding:interface=ge-0/0/3.0,source-ip=10.0.0.1,destination-ip=203.0.113.5,destination-ip=198.51.100.9",
		},
		{
			name:  "unknown-selector",
			topic: "test-forwarding:interface=ge-0/0/3.0,source-ip=10.0.0.1,destination-ip=203.0.113.5,bogus=1",
		},
		{
			name:  "reserved-char-in-value",
			topic: "test-forwarding:interface=ge-0/0/3.0,source-ip=10.0.0.1,destination-ip=203.0.113.5,application=foo=bar",
		},
		{
			name:  "invalid-protocol",
			topic: "test-forwarding:interface=ge-0/0/3.0,source-ip=10.0.0.1,destination-ip=203.0.113.5,protocol=bogusproto",
		},
		{
			name:  "missing-required",
			topic: "test-forwarding:interface=ge-0/0/3.0,source-ip=10.0.0.1",
		},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			var buf strings.Builder
			_, err := s.showTestForwarding(&pb.ShowTextRequest{Topic: tc.topic}, &buf)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("showTestForwarding(%s) code = %v (err=%v), want InvalidArgument", tc.name, status.Code(err), err)
			}
		})
	}
}
