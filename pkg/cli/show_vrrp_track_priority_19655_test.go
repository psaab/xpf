package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/vrrp"
)

func TestShowVRRPDisplaysEffectiveAndConfiguredPriority19655(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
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

	c := &CLI{store: store, vrrpMgr: mgr}

	// Tracked link UP.
	upOut := captureStdout(t, func() {
		if err := c.showVRRP(); err != nil {
			t.Fatalf("showVRRP (up): %v", err)
		}
	})
	if !strings.Contains(upOut, "EffPrio") || !strings.Contains(upOut, "CfgPrio") {
		t.Fatalf("showVRRP missing EffPrio/CfgPrio headers:\n%s", upOut)
	}
	if strings.Contains(upOut, "down") {
		t.Fatalf("showVRRP should not report track down when link is up:\n%s", upOut)
	}

	// Tracked link DOWN.
	if !mgr.SetTrackDownForTesting(inst.Interface, inst.GroupID, inst.Family, true) {
		t.Fatal("SetTrackDownForTesting(true) returned false")
	}
	downOut := captureStdout(t, func() {
		if err := c.showVRRP(); err != nil {
			t.Fatalf("showVRRP (down): %v", err)
		}
	})
	var rowLine string
	for _, line := range strings.Split(downOut, "\n") {
		if strings.HasPrefix(line, inst.Interface) {
			rowLine = line
			break
		}
	}
	if rowLine == "" {
		t.Fatalf("instance row for %q missing:\n%s", inst.Interface, downOut)
	}
	fields := strings.Fields(rowLine)
	// Interface Group State EffPrio CfgPrio Track VIP Preempt
	if len(fields) < 6 || fields[3] != "50" || fields[4] != "100" || fields[5] != "down" {
		t.Fatalf("track-down CLI row = %q (fields=%v), want EffPrio=50 CfgPrio=100 Track=down", rowLine, fields)
	}

	// Tracked link RECOVERED.
	if !mgr.SetTrackDownForTesting(inst.Interface, inst.GroupID, inst.Family, false) {
		t.Fatal("SetTrackDownForTesting(false) returned false")
	}
	recOut := captureStdout(t, func() {
		if err := c.showVRRP(); err != nil {
			t.Fatalf("showVRRP (recovered): %v", err)
		}
	})
	rowLine = ""
	for _, line := range strings.Split(recOut, "\n") {
		if strings.HasPrefix(line, inst.Interface) {
			rowLine = line
			break
		}
	}
	fields = strings.Fields(rowLine)
	if len(fields) < 6 || fields[3] != "100" || fields[4] != "100" || fields[5] != "ok" {
		t.Fatalf("track-recovered CLI row = %q (fields=%v), want EffPrio=100 CfgPrio=100 Track=ok", rowLine, fields)
	}
}
