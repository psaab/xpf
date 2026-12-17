package userspace

import (
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestCollectUnitVRRPSnapshotFields20933(t *testing.T) {
	unit := &config.InterfaceUnit{
		VRRPGroups: map[string]*config.VRRPGroup{
			"10.0.0.2/24_grp10": {
				ID:               10,
				Priority:         100,
				AcceptData:       false,
				AcceptDataSet:    true,
				VirtualAddresses: []string{"10.0.0.1/24"},
			},
			"10.0.0.2/24_grp20": {
				ID:               20,
				Priority:         255, // owner always accepts data even with no-accept-data
				AcceptData:       false,
				AcceptDataSet:    true,
				VirtualAddresses: []string{"10.0.0.2/24"},
			},
			"2001:db8::2/64_grp30": {
				ID:               30,
				Priority:         150,
				AcceptData:       false,
				AcceptDataSet:    true,
				VirtualAddresses: []string{"2001:db8::1/64"},
			},
		},
	}

	// Fail-closed when no groups are MASTER (nil active map): zero vMACs admitted!
	vmacsBackup, noAcceptBackup := collectUnitVRRPSnapshotFieldsWithState20933("ge-0-0-0", unit, nil)
	if len(vmacsBackup) != 0 {
		t.Fatalf("BACKUP/nil active state must admit 0 vMACs, got %v", vmacsBackup)
	}
	// Non-owner no-accept-data VIPs include v4 VIP + v6 VIP + RFC 9568 v6 virtual link-local.
	wantNoAccept := []string{"10.0.0.1", "2001:db8::1", "fe80::200:5eff:fe00:21e"}
	if !reflect.DeepEqual(noAcceptBackup, wantNoAccept) {
		t.Fatalf("noAcceptIPs = %v, want %v", noAcceptBackup, wantNoAccept)
	}

	// Only MASTER groups (VRID 10 inet + VRID 30 inet6; VRID 20 still BACKUP) emit vMACs.
	active := map[VRRPActiveKey]bool{
		{LinuxIf: "ge-0-0-0", GroupID: 10, Family: "inet"}:  true,
		{LinuxIf: "ge-0-0-0", GroupID: 20, Family: "inet"}:  false,
		{LinuxIf: "ge-0-0-0", GroupID: 30, Family: "inet6"}: true,
	}
	vmacsMaster, noAcceptMaster := collectUnitVRRPSnapshotFieldsWithState20933("ge-0-0-0", unit, active)
	wantVMACs := []string{"00:00:5e:00:01:0a", "00:00:5e:00:02:1e"}
	if !reflect.DeepEqual(vmacsMaster, wantVMACs) {
		t.Fatalf("MASTER vmacs = %v, want %v", vmacsMaster, wantVMACs)
	}
	if !reflect.DeepEqual(noAcceptMaster, wantNoAccept) {
		t.Fatalf("MASTER noAcceptIPs = %v, want %v", noAcceptMaster, wantNoAccept)
	}

	// Provider hook drives applyUnitVRRPSnapshot20933 end-to-end and cleans up on nil.
	SetLiveActiveVRRPProvider20933(func() map[VRRPActiveKey]bool { return active })
	defer SetLiveActiveVRRPProvider20933(nil)
	snap := InterfaceSnapshot{LinuxName: "ge-0-0-0"}
	applyUnitVRRPSnapshot20933(&snap, unit)
	if !reflect.DeepEqual(snap.VRRPVirtualMACs, wantVMACs) {
		t.Fatalf("provider-backed VRRPVirtualMACs = %v, want %v", snap.VRRPVirtualMACs, wantVMACs)
	}
}
