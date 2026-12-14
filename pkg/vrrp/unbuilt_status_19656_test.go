package vrrp

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestStatusDistinguishesEmptyAllFailedPartialAndRecovered19656(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.Stop)

	present := map[string]bool{}
	m.ConfigureBuildSeamsForTesting(func(name string) (*net.Interface, error) {
		if !present[name] {
			return nil, errors.New("no such network interface")
		}
		return &net.Interface{Index: 5, Name: name, MTU: 1500}, nil
	}, StateBackup)

	// 1. No desired instances -> truly unconfigured.
	if got := m.Status(); !strings.Contains(got, "VRRP: no instances configured") {
		t.Fatalf("empty status = %q, want 'no instances configured'", got)
	}

	instA := &Instance{
		Interface:         "ge-0-0-1",
		GroupID:           10,
		Family:            "inet",
		Priority:          100,
		AdvertiseInterval: 1000,
		VirtualAddresses:  []string{"10.0.55.1/24"},
	}
	instB := &Instance{
		Interface:         "ge-0-0-2",
		GroupID:           20,
		Family:            "inet",
		Priority:          110,
		AdvertiseInterval: 1000,
		VirtualAddresses:  []string{"10.0.56.1/24"},
	}

	// 2. All desired fail to resolve: must NOT claim no instances configured.
	if err := m.UpdateInstances([]*Instance{instA, instB}); err != nil {
		t.Fatalf("UpdateInstances (all missing): %v", err)
	}
	allFailed := m.Status()
	if strings.Contains(allFailed, "no instances configured") {
		t.Fatalf("all-failed status falsely claims unconfigured:\n%s", allFailed)
	}
	if !strings.Contains(allFailed, "VRRP: 2 desired, 0 running, 2 failed") {
		t.Fatalf("all-failed status missing desired/running/failed counts:\n%s", allFailed)
	}
	if !strings.Contains(allFailed, "VI_ge-0-0-1_10_inet: state=UNBUILT, error=") ||
		!strings.Contains(allFailed, "VI_ge-0-0-2_20_inet: state=UNBUILT, error=") {
		t.Fatalf("all-failed status missing keyed failure reasons:\n%s", allFailed)
	}
	running, unbuilt := m.RuntimeStatusSnapshot()
	if len(running) != 0 || len(unbuilt) != 2 {
		t.Fatalf("all-failed snapshot: running=%d unbuilt=%d, want 0/2", len(running), len(unbuilt))
	}

	// 3. Partial build: ge-0-0-1 appears while ge-0-0-2 is still missing.
	present["ge-0-0-1"] = true
	if err := m.UpdateInstances([]*Instance{instA, instB}); err != nil {
		t.Fatalf("UpdateInstances (partial): %v", err)
	}
	partial := m.Status()
	if !strings.Contains(partial, "VRRP: 2 desired, 1 running, 1 failed") {
		t.Fatalf("partial status missing 2 desired, 1 running, 1 failed:\n%s", partial)
	}
	if !strings.Contains(partial, "VI_ge-0-0-1_10_inet: state=BACKUP") ||
		!strings.Contains(partial, "VI_ge-0-0-2_20_inet: state=UNBUILT, error=") {
		t.Fatalf("partial status missing running/unbuilt lines:\n%s", partial)
	}

	// 4. Retry recovery: ge-0-0-2 appears and both run cleanly.
	present["ge-0-0-2"] = true
	if err := m.UpdateInstances([]*Instance{instA, instB}); err != nil {
		t.Fatalf("UpdateInstances (recovered): %v", err)
	}
	recovered := m.Status()
	if !strings.Contains(recovered, "VRRP: 2 instance(s) running") {
		t.Fatalf("recovered status = %q, want '2 instance(s) running'", recovered)
	}
	if strings.Contains(recovered, "UNBUILT") || strings.Contains(recovered, "failed") {
		t.Fatalf("recovered status should not contain stale failures:\n%s", recovered)
	}
	running, unbuilt = m.RuntimeStatusSnapshot()
	if len(running) != 2 || len(unbuilt) != 0 {
		t.Fatalf("recovered snapshot: running=%d unbuilt=%d, want 2/0", len(running), len(unbuilt))
	}
}
