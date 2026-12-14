package grpcapi

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/vrrp"
)

func TestGetVRRPStatusUnbuiltPartialAndRecovered19656(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	lines := []string{
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 virtual-address 10.0.55.1",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 priority 100",
		"set interfaces ge-0/0/2 unit 0 family inet address 10.0.56.2/24 vrrp-group 20 virtual-address 10.0.56.1",
		"set interfaces ge-0/0/2 unit 0 family inet address 10.0.56.2/24 vrrp-group 20 priority 110",
	}
	if _, err := store.LoadSet(strings.Join(lines, "\n")); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	collected := vrrp.CollectInstances(store.ActiveConfig())
	present := map[string]bool{}
	mgr := vrrp.NewManager()
	t.Cleanup(mgr.Stop)
	mgr.ConfigureBuildSeamsForTesting(func(name string) (*net.Interface, error) {
		if !present[name] {
			return nil, errors.New("no such network interface")
		}
		return &net.Interface{Index: 3, Name: name, MTU: 1500}, nil
	}, vrrp.StateBackup)

	srv := &Server{store: store, vrrpMgr: mgr}

	// All desired fail.
	if err := mgr.UpdateInstances(collected); err != nil {
		t.Fatalf("UpdateInstances (all missing): %v", err)
	}
	resp, err := srv.GetVRRPStatus(context.Background(), &pb.GetVRRPStatusRequest{})
	if err != nil {
		t.Fatalf("GetVRRPStatus (all missing): %v", err)
	}
	if strings.Contains(resp.ServiceStatus, "no instances configured") ||
		!strings.Contains(resp.ServiceStatus, "VRRP: 2 desired, 0 running, 2 failed") {
		t.Fatalf("all-failed gRPC ServiceStatus = %q", resp.ServiceStatus)
	}
	for _, row := range resp.Instances {
		if row.State != "UNBUILT" || row.FailureReason == "" || row.EffectivePriority != 0 {
			t.Fatalf("all-failed gRPC row = %+v, want State=UNBUILT with FailureReason", row)
		}
	}

	// Partial build.
	present[collected[0].Interface] = true
	if err := mgr.UpdateInstances(collected); err != nil {
		t.Fatalf("UpdateInstances (partial): %v", err)
	}
	resp, err = srv.GetVRRPStatus(context.Background(), &pb.GetVRRPStatusRequest{})
	if err != nil {
		t.Fatalf("GetVRRPStatus (partial): %v", err)
	}
	if !strings.Contains(resp.ServiceStatus, "VRRP: 2 desired, 1 running, 1 failed") {
		t.Fatalf("partial gRPC ServiceStatus = %q", resp.ServiceStatus)
	}

	// Retry recovery.
	present[collected[1].Interface] = true
	if err := mgr.UpdateInstances(collected); err != nil {
		t.Fatalf("UpdateInstances (recovered): %v", err)
	}
	resp, err = srv.GetVRRPStatus(context.Background(), &pb.GetVRRPStatusRequest{})
	if err != nil {
		t.Fatalf("GetVRRPStatus (recovered): %v", err)
	}
	if !strings.Contains(resp.ServiceStatus, "VRRP: 2 instance(s) running") {
		t.Fatalf("recovered gRPC ServiceStatus = %q", resp.ServiceStatus)
	}
	for _, row := range resp.Instances {
		if row.State != "BACKUP" || row.FailureReason != "" {
			t.Fatalf("recovered gRPC row = %+v, want BACKUP with empty FailureReason", row)
		}
	}
}
