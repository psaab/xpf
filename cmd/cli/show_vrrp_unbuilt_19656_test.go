package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestRemoteShowVRRPUnbuiltFailedInstance19656(t *testing.T) {
	const errReason = "interface ge-0-0-9: link not found"
	fake := &vrrpFake15690{resp: &pb.GetVRRPStatusResponse{
		Instances: []*pb.VRRPInstanceInfo{
			{
				Interface:         "ge-0-0-9",
				GroupId:           42,
				State:             "UNBUILT",
				Priority:          100,
				EffectivePriority: 0,
				VirtualAddresses:  []string{"10.0.99.1/24"},
				Preempt:           true,
				FailureReason:     errReason,
			},
		},
	}}
	c := &ctl{client: fake}

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := c.showVRRP()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("showVRRP: %v", runErr)
	}

	out := buf.String()
	var rowLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "ge-0-0-9") {
			rowLine = line
			break
		}
	}
	fields := strings.Fields(rowLine)
	if len(fields) < 5 || fields[2] != "UNBUILT" || fields[3] != "0" {
		t.Fatalf("remote CLI unbuilt row = %q (fields=%v), want State=UNBUILT EffPrio=0\nfull:\n%s", rowLine, fields, out)
	}
	if !strings.Contains(out, "  Error: "+errReason) {
		t.Fatalf("remote CLI output missing '  Error: %s':\n%s", errReason, out)
	}
}
