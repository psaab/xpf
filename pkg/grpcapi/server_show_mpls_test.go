package grpcapi

import (
	"context"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestShowTextMPLSTopics19577(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		topic string
		want  string
	}{
		{"mpls-label-table", "mpls.0:"},
		{"mpls-lsp", "MPLS LSPs:"},
		{"mpls-interface", "MPLS interfaces:"},
		{"route-table:mpls.0", "mpls.0:"},
	} {
		resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: tc.topic})
		if err != nil {
			t.Fatalf("ShowText(%q): %v", tc.topic, err)
		}
		if !strings.Contains(resp.Output, tc.want) {
			t.Fatalf("ShowText(%q) = %q, want substring %q", tc.topic, resp.Output, tc.want)
		}
	}
}
