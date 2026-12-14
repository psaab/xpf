package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/vrrp"
)

func TestGetVRRPStatusReportsEffectivePriorityDuringTrackDemotion19655(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	lines := []string{
		"set interfaces ge-0/0/2 unit 0 family inet address 10.0.56.2/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 virtual-address 10.0.55.1",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 priority 100",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 track interface ge-0/0/2 priority-cost 50",
	}
	if _, err := store.LoadSet(strings.Join(lines, "\n")); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	collected := vrrp.CollectInstances(store.ActiveConfig())
	if len(collected) != 1 {
		t.Fatalf("CollectInstances len = %d, want 1", len(collected))
	}
	inst := *collected[0]

	mgr := vrrp.NewManager()
	t.Cleanup(mgr.Stop)
	mgr.SeedInstanceForTesting(inst, vrrp.StateMaster)

	srv := &Server{store: store, vrrpMgr: mgr}

	// Tracked link UP.
	resp, err := srv.GetVRRPStatus(context.Background(), &pb.GetVRRPStatusRequest{})
	if err != nil {
		t.Fatalf("GetVRRPStatus (up): %v", err)
	}
	if len(resp.Instances) != 1 {
		t.Fatalf("instances len = %d, want 1", len(resp.Instances))
	}
	row := resp.Instances[0]
	if row.Priority != 100 || row.EffectivePriority != 100 || row.TrackDown {
		t.Fatalf("track up: got pri=%d eff=%d track_down=%t, want 100/100/false", row.Priority, row.EffectivePriority, row.TrackDown)
	}

	// Tracked link DOWN.
	if !mgr.SetTrackDownForTesting(inst.Interface, inst.GroupID, inst.Family, true) {
		t.Fatal("SetTrackDownForTesting(true) returned false")
	}
	resp, err = srv.GetVRRPStatus(context.Background(), &pb.GetVRRPStatusRequest{})
	if err != nil {
		t.Fatalf("GetVRRPStatus (down): %v", err)
	}
	row = resp.Instances[0]
	if row.Priority != 100 || row.EffectivePriority != 50 || !row.TrackDown {
		t.Fatalf("track down: got pri=%d eff=%d track_down=%t, want 100/50/true", row.Priority, row.EffectivePriority, row.TrackDown)
	}
	if !strings.Contains(resp.ServiceStatus, "priority=50") {
		t.Fatalf("track down ServiceStatus = %q, want priority=50", resp.ServiceStatus)
	}

	// Tracked link RECOVERED.
	if !mgr.SetTrackDownForTesting(inst.Interface, inst.GroupID, inst.Family, false) {
		t.Fatal("SetTrackDownForTesting(false) returned false")
	}
	resp, err = srv.GetVRRPStatus(context.Background(), &pb.GetVRRPStatusRequest{})
	if err != nil {
		t.Fatalf("GetVRRPStatus (recovered): %v", err)
	}
	row = resp.Instances[0]
	if row.Priority != 100 || row.EffectivePriority != 100 || row.TrackDown {
		t.Fatalf("track recovered: got pri=%d eff=%d track_down=%t, want 100/100/false", row.Priority, row.EffectivePriority, row.TrackDown)
	}
}
