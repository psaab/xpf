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
	activeSet      string
	candSet        string
	showCalls      []*pb.ShowConfigRequest
	commitCheckRun int
}

func (f *impactRecorderClient) ShowConfig(_ context.Context, in *pb.ShowConfigRequest, _ ...grpc.CallOption) (*pb.ShowConfigResponse, error) {
	f.showCalls = append(f.showCalls, in)
	if in.GetTarget() == pb.ConfigTarget_ACTIVE {
		return &pb.ShowConfigResponse{Output: f.activeSet}, nil
	}
	return &pb.ShowConfigResponse{Output: f.candSet}, nil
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
		activeSet: strings.Join([]string{
			"set system host-name box1",
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		}, "\n") + "\n",
		candSet: strings.Join([]string{
			"set system host-name box2",
			"set interfaces ge-0/0/0 mtu 9000",
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		}, "\n") + "\n",
	}
	c := &ctl{client: fake}

	// 1. `show | compare impact` renders both port-restart and hot-snapshot changes.
	out := captureRemoteStdout(t, func() {
		if err := c.handleConfigShow([]string{"|", "compare", "impact"}, nil); err != nil {
			t.Fatalf("handleConfigShow compare impact: %v", err)
		}
	})
	if !strings.Contains(out, "port-restart") || !strings.Contains(out, "port mtu changed") {
		t.Fatalf("expected port-restart mtu in output:\n%s", out)
	}
	if !strings.Contains(out, "system host-name") {
		t.Fatalf("expected system host-name in global output:\n%s", out)
	}

	// 2. Scoped `show interfaces | compare impact` passes Path=["interfaces"] and excludes system changes.
	fake.showCalls = nil
	scopedOut := captureRemoteStdout(t, func() {
		if err := c.handleConfigShow([]string{"interfaces", "|", "compare", "impact"}, nil); err != nil {
			t.Fatalf("handleConfigShow scoped compare impact: %v", err)
		}
	})
	if len(fake.showCalls) != 2 || len(fake.showCalls[0].GetPath()) != 1 || fake.showCalls[0].GetPath()[0] != "interfaces" {
		t.Fatalf("expected scoped ShowConfig calls with Path=[interfaces], got %+v", fake.showCalls)
	}
	if !strings.Contains(scopedOut, "port mtu changed") {
		t.Fatalf("expected mtu change in scoped output:\n%s", scopedOut)
	}
	if strings.Contains(scopedOut, "system host-name") {
		t.Fatalf("scoped output leaked out-of-scope system change:\n%s", scopedOut)
	}

	// 3. `commit check impact` and `commit check --impact` run CommitCheck + render impact plan.
	for _, arg := range []string{"impact", "--impact"} {
		fake.commitCheckRun = 0
		checkOut := captureRemoteStdout(t, func() {
			if err := c.handleCommit([]string{"check", arg}); err != nil {
				t.Fatalf("handleCommit check %s: %v", arg, err)
			}
		})
		if fake.commitCheckRun != 1 {
			t.Fatalf("commit check %s did not invoke CommitCheck", arg)
		}
		if !strings.Contains(checkOut, "port mtu changed") || !strings.Contains(checkOut, "configuration check succeeds") {
			t.Fatalf("unexpected commit check %s output:\n%s", arg, checkOut)
		}
	}
}
