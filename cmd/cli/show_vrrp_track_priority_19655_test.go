package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestRemoteShowVRRPEffectivePriorityTrackDown19655(t *testing.T) {
	fake := &vrrpFake15690{resp: &pb.GetVRRPStatusResponse{
		Instances: []*pb.VRRPInstanceInfo{
			{
				Interface:         "ge-0-0-1",
				GroupId:           10,
				State:             "MASTER",
				Priority:          100,
				EffectivePriority: 50,
				TrackDown:         true,
				VirtualAddresses:  []string{"10.0.55.1/24"},
				Preempt:           true,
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
		if strings.HasPrefix(line, "ge-0-0-1") {
			rowLine = line
			break
		}
	}
	fields := strings.Fields(rowLine)
	if len(fields) < 6 || fields[3] != "50" || fields[4] != "100" || fields[5] != "down" {
		t.Fatalf("remote CLI row = %q (fields=%v), want EffPrio=50 CfgPrio=100 Track=down\nfull:\n%s", rowLine, fields, out)
	}
}
