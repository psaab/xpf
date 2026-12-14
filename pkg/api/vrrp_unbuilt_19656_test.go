package api

import (
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/vrrp"
)

func newTwoGroupVRRPStore19656(t *testing.T) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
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
	return store
}

func TestRESTVRRPUnbuiltPartialAndRecovered19656(t *testing.T) {
	store := newTwoGroupVRRPStore19656(t)
	collected := vrrp.CollectInstances(store.ActiveConfig())
	if len(collected) != 2 {
		t.Fatalf("CollectInstances len = %d, want 2", len(collected))
	}

	present := map[string]bool{}
	mgr := vrrp.NewManager()
	t.Cleanup(mgr.Stop)
	mgr.ConfigureBuildSeamsForTesting(func(name string) (*net.Interface, error) {
		if !present[name] {
			return nil, errors.New("no such network interface")
		}
		return &net.Interface{Index: 3, Name: name, MTU: 1500}, nil
	}, vrrp.StateBackup)

	s := NewServer(Config{Addr: "127.0.0.1:0", Store: store, VRRPMgr: mgr})

	// 1. All desired fail: service status reports desired/running/failed and rows are UNBUILT (not INIT).
	if err := mgr.UpdateInstances(collected); err != nil {
		t.Fatalf("UpdateInstances (all missing): %v", err)
	}
	resp := vrrpStatusVia19655(t, s)
	if strings.Contains(resp.ServiceStatus, "no instances configured") ||
		!strings.Contains(resp.ServiceStatus, "VRRP: 2 desired, 0 running, 2 failed") {
		t.Fatalf("all-failed REST ServiceStatus = %q", resp.ServiceStatus)
	}
	for _, row := range resp.Instances {
		if row.State != "UNBUILT" || row.FailureReason == "" || row.EffectivePriority != 0 {
			t.Fatalf("all-failed REST row = %+v, want State=UNBUILT with FailureReason and EffectivePriority=0", row)
		}
	}

	// 2. Partial build: first interface appears.
	present[collected[0].Interface] = true
	if err := mgr.UpdateInstances(collected); err != nil {
		t.Fatalf("UpdateInstances (partial): %v", err)
	}
	resp = vrrpStatusVia19655(t, s)
	if !strings.Contains(resp.ServiceStatus, "VRRP: 2 desired, 1 running, 1 failed") {
		t.Fatalf("partial REST ServiceStatus = %q", resp.ServiceStatus)
	}
	states := map[string]VRRPInstanceInfo{}
	for _, row := range resp.Instances {
		states[row.Interface] = row
	}
	if states[collected[0].Interface].State != "BACKUP" || states[collected[0].Interface].FailureReason != "" {
		t.Fatalf("built row = %+v, want BACKUP with empty FailureReason", states[collected[0].Interface])
	}
	if states[collected[1].Interface].State != "UNBUILT" || states[collected[1].Interface].FailureReason == "" {
		t.Fatalf("unbuilt row = %+v, want UNBUILT with FailureReason", states[collected[1].Interface])
	}

	// 3. Recovery: second interface appears.
	present[collected[1].Interface] = true
	if err := mgr.UpdateInstances(collected); err != nil {
		t.Fatalf("UpdateInstances (recovered): %v", err)
	}
	resp = vrrpStatusVia19655(t, s)
	if !strings.Contains(resp.ServiceStatus, "VRRP: 2 instance(s) running") {
		t.Fatalf("recovered REST ServiceStatus = %q", resp.ServiceStatus)
	}
	for _, row := range resp.Instances {
		if row.State != "BACKUP" || row.FailureReason != "" || row.EffectivePriority != row.Priority {
			t.Fatalf("recovered REST row = %+v, want BACKUP with cleared FailureReason", row)
		}
	}
}
