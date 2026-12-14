package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type impactRecorderClient struct {
	pb.BpfrxServiceClient
	compareCalls    []*pb.ShowCompareRequest
	showConfigRuns  int
	commitCheckRun  int
	globalOutput    string
	scopedOutput    string
	legacyNoSupport bool
}

func (f *impactRecorderClient) ShowConfig(_ context.Context, _ *pb.ShowConfigRequest, _ ...grpc.CallOption) (*pb.ShowConfigResponse, error) {
	f.showConfigRuns++
	return &pb.ShowConfigResponse{}, nil
}

func (f *impactRecorderClient) ShowCompare(_ context.Context, in *pb.ShowCompareRequest, _ ...grpc.CallOption) (*pb.ShowCompareResponse, error) {
	f.compareCalls = append(f.compareCalls, in)
	if f.legacyNoSupport {
		return &pb.ShowCompareResponse{Output: "--- active\n+++ candidate\n"}, nil
	}
	if len(in.GetPath()) > 0 {
		return &pb.ShowCompareResponse{Output: f.scopedOutput, ImpactComputed: true}, nil
	}
	return &pb.ShowCompareResponse{Output: f.globalOutput, ImpactComputed: true}, nil
}

func (f *impactRecorderClient) CommitCheck(_ context.Context, _ *pb.CommitCheckRequest, _ ...grpc.CallOption) (*pb.CommitCheckResponse, error) {
	f.commitCheckRun++
	return &pb.CommitCheckResponse{}, nil
}

func captureRemoteStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String()
}

func TestShowCompareImpactAndCommitCheckImpactRemote19589(t *testing.T) {
	fake := &impactRecorderClient{
		globalOutput: "Commit impact plan: 2 change(s) [1 port-restart, 1 hot-snapshot]; max impact: port-restart\n  ~ [port-restart] interfaces ge-0/0/0 (interface) — port mtu changed\n  ~ [hot-snapshot] system host-name (system)\n",
		scopedOutput: "Commit impact plan: 1 change(s) [1 port-restart]; max impact: port-restart\n  ~ [port-restart] interfaces ge-0/0/0 (interface) — port mtu changed\n",
	}
	c := &ctl{client: fake}

	// 1. `show | compare impact` delegates to server-side ShowCompare{Impact: true} (never ShowConfig).
	out := captureRemoteStdout(t, func() {
		if err := c.handleConfigShow([]string{"|", "compare", "impact"}, nil); err != nil {
			t.Fatalf("handleConfigShow compare impact: %v", err)
		}
	})
	if fake.showConfigRuns != 0 {
		t.Fatalf("#19605/#19607: remote compare impact called ShowConfig %d times, want 0 (must plan server-side via ShowCompare)", fake.showConfigRuns)
	}
	if len(fake.compareCalls) != 1 || !fake.compareCalls[0].GetImpact() || len(fake.compareCalls[0].GetPath()) != 0 {
		t.Fatalf("expected single global ShowCompare{Impact:true}, got %+v", fake.compareCalls)
	}
	if !strings.Contains(out, "port-restart") || !strings.Contains(out, "port mtu changed") || !strings.Contains(out, "system host-name") {
		t.Fatalf("unexpected global compare impact output:\n%s", out)
	}

	// 2. Scoped `show interfaces | compare impact` sends Path=["interfaces"] + Impact=true.
	fake.compareCalls = nil
	scopedOut := captureRemoteStdout(t, func() {
		if err := c.handleConfigShow([]string{"interfaces", "|", "compare", "impact"}, nil); err != nil {
			t.Fatalf("handleConfigShow scoped compare impact: %v", err)
		}
	})
	if len(fake.compareCalls) != 1 || !fake.compareCalls[0].GetImpact() || len(fake.compareCalls[0].GetPath()) != 1 || fake.compareCalls[0].GetPath()[0] != "interfaces" {
		t.Fatalf("expected scoped ShowCompare{Impact:true, Path:[interfaces]}, got %+v", fake.compareCalls)
	}
	if !strings.Contains(scopedOut, "port mtu changed") {
		t.Fatalf("expected mtu change in scoped output:\n%s", scopedOut)
	}
	if strings.Contains(scopedOut, "system host-name") {
		t.Fatalf("scoped output leaked out-of-scope system change:\n%s", scopedOut)
	}

	// 3. `commit check impact` and `commit check --impact` run CommitCheck + server-side ShowCompare{Impact:true}.
	for _, arg := range []string{"impact", "--impact"} {
		fake.commitCheckRun = 0
		fake.compareCalls = nil
		checkOut := captureRemoteStdout(t, func() {
			if err := c.handleCommit([]string{"check", arg}); err != nil {
				t.Fatalf("handleCommit check %s: %v", arg, err)
			}
		})
		if fake.commitCheckRun != 1 {
			t.Fatalf("commit check %s did not invoke CommitCheck", arg)
		}
		if len(fake.compareCalls) != 1 || !fake.compareCalls[0].GetImpact() {
			t.Fatalf("commit check %s expected ShowCompare{Impact:true}, got %+v", arg, fake.compareCalls)
		}
		if !strings.Contains(checkOut, "port mtu changed") || !strings.Contains(checkOut, "configuration check succeeds") {
			t.Fatalf("unexpected commit check %s output:\n%s", arg, checkOut)
		}
	}

	// 4. Rolling-upgrade safety (#19605): an older daemon that ignores
	// ShowCompareRequest.impact leaves ImpactComputed=false and returns a raw
	// unified diff; the CLI must fail closed instead of printing it as impact.
	fake.legacyNoSupport = true
	var legacyErr error
	legacyOut := captureRemoteStdout(t, func() {
		legacyErr = c.handleConfigShow([]string{"|", "compare", "impact"}, nil)
	})
	if legacyErr == nil || !strings.Contains(legacyErr.Error(), "daemon does not support server-side compare impact") {
		t.Fatalf("#19605 rolling-upgrade: err = %v, want unsupported server-side compare impact error", legacyErr)
	}
	if strings.Contains(legacyOut, "+++ candidate") {
		t.Fatalf("#19605 rolling-upgrade: CLI printed raw unified diff on unsupported daemon:\n%s", legacyOut)
	}
}
