package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/metadata"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

type summaryStatusDP20875 struct {
	dataplane.DataPlane
	statusCalls atomic.Int32
	status      dpuserspace.ProcessStatus
}

func (d *summaryStatusDP20875) IsLoaded() bool { return false }

func (d *summaryStatusDP20875) Status() (dpuserspace.ProcessStatus, error) {
	d.statusCalls.Add(1)
	return d.status, nil
}

type captureOneFrameStream20875 struct {
	ctx    context.Context
	cancel context.CancelFunc
	frames []string
}

func (s *captureOneFrameStream20875) Context() context.Context     { return s.ctx }
func (s *captureOneFrameStream20875) SetHeader(metadata.MD) error  { return nil }
func (s *captureOneFrameStream20875) SendHeader(metadata.MD) error { return nil }
func (s *captureOneFrameStream20875) SetTrailer(metadata.MD)       {}
func (s *captureOneFrameStream20875) SendMsg(any) error            { return nil }
func (s *captureOneFrameStream20875) RecvMsg(any) error            { return nil }

func (s *captureOneFrameStream20875) Send(resp *pb.MonitorInterfaceResponse) error {
	s.frames = append(s.frames, resp.GetFrame())
	s.cancel()
	return nil
}

func TestMonitorInterfaceSummaryUsesSingleStatusAndIndexedBindings20875(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"set interfaces lo unit 0",
		"set security zones security-zone trust interfaces lo.0",
	} {
		if _, err := store.LoadSet(cmd); err != nil {
			t.Fatalf("LoadSet(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	dp := &summaryStatusDP20875{
		status: dpuserspace.ProcessStatus{
			Enabled:         true,
			ForwardingArmed: true,
			Bindings: []dpuserspace.BindingStatus{
				{Interface: "lo", QueueID: 0, Ready: true, Bound: true, RXPackets: 10, RXBytes: 1000, TXPackets: 5, TXBytes: 500},
				{Interface: "lo", QueueID: 1, Ready: true, Bound: true, RXPackets: 20, RXBytes: 2000, TXPackets: 15, TXBytes: 1500},
				{Interface: "other0", QueueID: 0, Ready: true, Bound: true, RXPackets: 99, RXBytes: 9999, TXPackets: 88, TXBytes: 8888},
			},
		},
	}

	srv := NewServer("", Config{Store: store, DP: dp})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &captureOneFrameStream20875{ctx: ctx, cancel: cancel}

	err := srv.MonitorInterface(&pb.MonitorInterfaceRequest{}, stream)
	if err != nil && err != context.Canceled {
		t.Fatalf("MonitorInterface(summary): %v", err)
	}
	if len(stream.frames) != 1 {
		t.Fatalf("captured %d frames, want 1", len(stream.frames))
	}
	if got := dp.statusCalls.Load(); got != 1 {
		t.Fatalf("summary poll invoked Status() %d times, want 1", got)
	}
	if !strings.Contains(stream.frames[0], "lo") {
		t.Fatalf("summary frame missing lo row:\n%s", stream.frames[0])
	}
}
