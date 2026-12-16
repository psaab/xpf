package main

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type completeStubClient20243 struct {
	pb.BpfrxServiceClient
	candidates []string
}

func (s *completeStubClient20243) Complete(
	_ context.Context, _ *pb.CompleteRequest, _ ...grpc.CallOption,
) (*pb.CompleteResponse, error) {
	cands := append([]string(nil), s.candidates...)
	return &pb.CompleteResponse{Candidates: cands}, nil
}

// TestRemoteCompleterDoOverTypedDoesNotPanic20243 verifies #20243:
// over-typed or non-prefix partials on both single-candidate and multi-candidate
// remote completion paths must return no completion rather than panicking with
// slice bounds out of range, while genuine prefix completions still work.
func TestRemoteCompleterDoOverTypedDoesNotPanic20243(t *testing.T) {
	t.Run("multi_candidate_overtyped_no_panic", func(t *testing.T) {
		rc := &remoteCompleter{
			ctl: &ctl{client: &completeStubClient20243{candidates: []string{"filter", "flow"}}},
		}
		line := []rune("show f zzzzz")
		sugg, length := rc.Do(line, len(line))
		if sugg != nil || length != 0 {
			t.Fatalf("Do(%q) = (%v, %d), want (nil, 0)", string(line), sugg, length)
		}
	})

	t.Run("single_candidate_overtyped_no_panic", func(t *testing.T) {
		rc := &remoteCompleter{
			ctl: &ctl{client: &completeStubClient20243{candidates: []string{"flow"}}},
		}
		line := []rune("show f zzzzz")
		sugg, length := rc.Do(line, len(line))
		if sugg != nil || length != 0 {
			t.Fatalf("Do(%q) = (%v, %d), want (nil, 0)", string(line), sugg, length)
		}
	})

	t.Run("unrelated_same_length_partial_no_insertion", func(t *testing.T) {
		rc := &remoteCompleter{
			ctl: &ctl{client: &completeStubClient20243{candidates: []string{"firewall", "flow"}}},
		}
		line := []rune("show z")
		sugg, length := rc.Do(line, len(line))
		if sugg != nil || length != 0 {
			t.Fatalf("Do(%q) = (%v, %d), want (nil, 0)", string(line), sugg, length)
		}
	})

	t.Run("pipe_overtyped_no_panic", func(t *testing.T) {
		rc := &remoteCompleter{
			ctl: &ctl{client: &completeStubClient20243{candidates: []string{"match", "more"}}},
		}
		line := []rune("show route | mzzzzz")
		sugg, length := rc.Do(line, len(line))
		if sugg != nil || length != 0 {
			t.Fatalf("Do(%q) = (%v, %d), want (nil, 0)", string(line), sugg, length)
		}
	})

	t.Run("genuine_prefix_still_completes", func(t *testing.T) {
		rcSingle := &remoteCompleter{
			ctl: &ctl{client: &completeStubClient20243{candidates: []string{"interfaces"}}},
		}
		line := []rune("show int")
		sugg, length := rcSingle.Do(line, len(line))
		if len(sugg) != 1 || string(sugg[0]) != "erfaces " || length != len("int") {
			t.Fatalf("single Do(%q) = (%q, %d), want ([\"erfaces \"], 3)", string(line), sugg, length)
		}

		rcMulti := &remoteCompleter{
			ctl: &ctl{client: &completeStubClient20243{candidates: []string{"firewall", "firehose"}}},
		}
		line2 := []rune("show f")
		sugg2, length2 := rcMulti.Do(line2, len(line2))
		if len(sugg2) != 1 || string(sugg2[0]) != "ire" || length2 != len("f") {
			t.Fatalf("multi Do(%q) = (%q, %d), want ([\"ire\"], 1)", string(line2), sugg2, length2)
		}
	})
}
