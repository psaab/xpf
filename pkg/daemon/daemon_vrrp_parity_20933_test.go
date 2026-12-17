package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/vrrp"
)

func TestStandaloneVRRPEventWakesSnapshotRefreshAndLiveProvider20933(t *testing.T) {
	d := &Daemon{}
	wake := make(chan string, 1)
	d.interfaceLinkRefreshWake.Store(&wake)

	d.onStandaloneVRRPEvent20933(vrrp.VRRPEvent{
		Interface: "ge-0-0-0",
		Family:    "inet",
		GroupID:   10,
		State:     vrrp.StateMaster,
	})
	select {
	case got := <-wake:
		if got != "ge-0-0-0" {
			t.Fatalf("expected snapshot refresh wake for ge-0-0-0, got %q", got)
		}
	default:
		t.Fatal("expected non-blocking snapshot refresh wake on standalone VRRP MASTER event")
	}

	// Verify live active map only marks StateMaster instances active.
	m := activeVRRPMapFromStates20933([]vrrp.VRRPEvent{
		{Interface: "ge-0-0-0", GroupID: 10, Family: "inet", State: vrrp.StateMaster},
		{Interface: "ge-0-0-0", GroupID: 20, Family: "inet", State: vrrp.StateBackup},
		{Interface: "br-bd100", GroupID: 30, Family: "inet6", State: vrrp.StateMaster},
	})
	if !m[userspace.VRRPActiveKey{LinuxIf: "ge-0-0-0", GroupID: 10, Family: "inet"}] {
		t.Fatal("expected MASTER group 10 active")
	}
	if m[userspace.VRRPActiveKey{LinuxIf: "ge-0-0-0", GroupID: 20, Family: "inet"}] {
		t.Fatal("BACKUP group 20 must NOT be active")
	}
	if !m[userspace.VRRPActiveKey{LinuxIf: "br-bd100", GroupID: 30, Family: "inet6"}] {
		t.Fatal("expected MASTER IRB group 30 active")
	}
}
