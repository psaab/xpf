package cli

import (
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/vrrp"
)

func TestShowVRRPUnbuiltPartialAndRecovered19656(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	lines := []string{
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 virtual-address 10.0.55.1",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 priority 100",
	}
	if _, err := store.LoadSet(strings.Join(lines, "\n")); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	collected := vrrp.CollectInstances(store.ActiveConfig())
	present := false
	mgr := vrrp.NewManager()
	t.Cleanup(mgr.Stop)
	mgr.ConfigureBuildSeamsForTesting(func(name string) (*net.Interface, error) {
		if !present {
			return nil, errors.New("no such network interface")
		}
		return &net.Interface{Index: 3, Name: name, MTU: 1500}, nil
	}, vrrp.StateBackup)

	c := &CLI{store: store, vrrpMgr: mgr}

	// Missing interface: must report desired/running/failed + UNBUILT row + Error line.
	if err := mgr.UpdateInstances(collected); err != nil {
		t.Fatalf("UpdateInstances (missing): %v", err)
	}
	unbuiltOut := captureStdout(t, func() {
		if err := c.showVRRP(); err != nil {
			t.Fatalf("showVRRP (unbuilt): %v", err)
		}
	})
	if strings.Contains(unbuiltOut, "no instances configured") {
		t.Fatalf("local CLI falsely reported no instances configured:\n%s", unbuiltOut)
	}
	if !strings.Contains(unbuiltOut, "VRRP: 1 desired, 0 running, 1 failed") ||
		!strings.Contains(unbuiltOut, "UNBUILT") ||
		!strings.Contains(unbuiltOut, "Error:") {
		t.Fatalf("local CLI missing unbuilt diagnostics:\n%s", unbuiltOut)
	}

	// Retry recovery: running cleanly.
	present = true
	if err := mgr.UpdateInstances(collected); err != nil {
		t.Fatalf("UpdateInstances (recovered): %v", err)
	}
	recOut := captureStdout(t, func() {
		if err := c.showVRRP(); err != nil {
			t.Fatalf("showVRRP (recovered): %v", err)
		}
	})
	if !strings.Contains(recOut, "VRRP: 1 instance(s) running") || !strings.Contains(recOut, "BACKUP") || strings.Contains(recOut, "UNBUILT") {
		t.Fatalf("local CLI recovered output unexpected:\n%s", recOut)
	}
}
