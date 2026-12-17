package main

import (
	"context"
	"os"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type showTextStub20629 struct {
	pb.BpfrxServiceClient
	out string
}

func (s *showTextStub20629) ShowText(
	_ context.Context, _ *pb.ShowTextRequest, _ ...grpc.CallOption,
) (*pb.ShowTextResponse, error) {
	return &pb.ShowTextResponse{Output: s.out}, nil
}

// TestRemoteDispatchWithPipePropagatesStdoutWriteError20629 verifies #20629:
// when the RPC succeeds but writing filtered output to stdout fails (e.g.
// closed/broken redirected destination), dispatchWithPipe must return a
// non-nil error while still restoring os.Stdout and letting the producer finish.
func TestRemoteDispatchWithPipePropagatesStdoutWriteError20629(t *testing.T) {
	for _, tc := range []struct {
		name     string
		pipeType string
		pipeArg  string
	}{
		{name: "count", pipeType: "count", pipeArg: ""},
		{name: "match", pipeType: "match", pipeArg: "hit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe: %v", err)
			}
			// Close the write end immediately so FilterStream writes fail with EBADF/ErrClosed.
			_ = r.Close()
			_ = w.Close()

			orig := os.Stdout
			os.Stdout = w
			defer func() { os.Stdout = orig }()

			c := &ctl{client: &showTextStub20629{out: strings.Repeat("hit line\n", 10)}}
			err = c.dispatchWithPipe("show version", tc.pipeType, tc.pipeArg)
			if err == nil {
				t.Fatalf("dispatchWithPipe(%s) succeeded despite closed stdout destination (#20629)", tc.pipeType)
			}
			if os.Stdout != w {
				t.Fatalf("os.Stdout was not restored to caller stdout after dispatchWithPipe")
			}
		})
	}
}

// TestRemoteCompleterUTF8RuneDivergence20841 verifies #20841 on the remote
// completion frontend: café/cafè from partial "caf" inserts nothing (no U+FFFD),
// while café1/café2 inserts exactly "é".
func TestRemoteCompleterUTF8RuneDivergence20841(t *testing.T) {
	t.Run("divergent_accented_inserts_nothing", func(t *testing.T) {
		rc := &remoteCompleter{
			ctl: &ctl{client: &completeStubClient20243{candidates: []string{"café", "cafè"}}},
		}
		line := []rune("show security zones security-zone caf")
		sugg, length := rc.Do(line, len(line))
		if sugg != nil || length != 0 {
			t.Fatalf("Do(café/cafè) = (%q, %d), want (nil, 0)", sugg, length)
		}
	})

	t.Run("shared_accented_rune_inserts_exact_rune", func(t *testing.T) {
		rc := &remoteCompleter{
			ctl: &ctl{client: &completeStubClient20243{candidates: []string{"café1", "café2"}}},
		}
		line := []rune("show security zones security-zone caf")
		sugg, length := rc.Do(line, len(line))
		if len(sugg) != 1 || string(sugg[0]) != "é" {
			t.Fatalf("Do(café1/café2) = (%q, %d), want ([é], 3)", sugg, length)
		}
	})
}
