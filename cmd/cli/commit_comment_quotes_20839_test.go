package main

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type commitCommentRecorder20839 struct {
	pb.BpfrxServiceClient
	lastComment string
	calls       int
}

func (f *commitCommentRecorder20839) Commit(
	_ context.Context, req *pb.CommitRequest, _ ...grpc.CallOption,
) (*pb.CommitResponse, error) {
	f.calls++
	f.lastComment = req.GetComment()
	return &pb.CommitResponse{}, nil
}

func (f *commitCommentRecorder20839) GetStatus(
	_ context.Context, _ *pb.GetStatusRequest, _ ...grpc.CallOption,
) (*pb.GetStatusResponse, error) {
	return &pb.GetStatusResponse{}, nil
}

// TestRemoteCommitCommentStripsOnlyOneMatchedQuoteLayer20839 verifies #20839:
// remote `commit comment` must use cliterm.StripSurroundingQuotes rather than
// strings.Trim cutset stripping, preserving unmatched trailing apostrophes,
// mismatched quote ends, and inner layers of nested quotes.
func TestRemoteCommitCommentStripsOnlyOneMatchedQuoteLayer20839(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{
			name: "trailing_unmatched_apostrophe",
			line: "commit comment fix for users'",
			want: "fix for users'",
		},
		{
			name: "nested_double_quotes_peel_one_layer",
			line: `commit comment ""inner note""`,
			want: `"inner note"`,
		},
		{
			name: "mismatched_quote_ends_preserved",
			line: `commit comment 'mixed"`,
			want: `'mixed"`,
		},
		{
			name: "normal_double_quoted_comment",
			line: `commit comment "deploy BGP fix"`,
			want: "deploy BGP fix",
		},
		{
			name: "normal_single_quoted_comment",
			line: `commit comment 'deploy BGP fix'`,
			want: "deploy BGP fix",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &commitCommentRecorder20839{}
			c := configModeCtl(rec)
			if err := c.dispatchConfig(tc.line); err != nil {
				t.Fatalf("dispatchConfig(%q) err = %v", tc.line, err)
			}
			if rec.calls != 1 {
				t.Fatalf("Commit calls = %d, want 1", rec.calls)
			}
			if rec.lastComment != tc.want {
				t.Fatalf("CommitRequest.Comment = %q, want %q", rec.lastComment, tc.want)
			}
		})
	}
}
