package grpcapi

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/vishvananda/netlink"
)

type fakeSyncStats19343 struct {
	connected bool
}

func (f fakeSyncStats19343) Stats() cluster.SyncStatsSnapshot {
	return cluster.SyncStatsSnapshot{Connected: f.connected}
}
func (f fakeSyncStats19343) IsConnected() bool                     { return f.connected }
func (f fakeSyncStats19343) PeerSessionSyncWireVersion() uint16    { return 0 }
func (f fakeSyncStats19343) UnauthenticatedSessionConns() []string { return nil }
func (f fakeSyncStats19343) RetiredKeySessionConns() []string      { return nil }
func (f fakeSyncStats19343) ColdPrimeDebtStatus() (bool, string)   { return false, "" }

type fakeUserspaceDP19343 struct {
	*dataplane.Manager
	status dpuserspace.ProcessStatus
	err    error
}

func (f *fakeUserspaceDP19343) Status() (dpuserspace.ProcessStatus, error) {
	if f.err != nil {
		return dpuserspace.ProcessStatus{}, f.err
	}
	return f.status, nil
}

func fakeFabricLink19343(name string, oper netlink.LinkOperState) netlink.Link {
	flags := net.Flags(0)
	if oper == netlink.OperUp {
		flags = net.FlagUp
	}
	return &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{
			Name:      name,
			OperState: oper,
			Flags:     flags,
		},
	}
}

func validFabricSnapshot19343(name, parent, parentLinux string, ifidx int, peer, localMAC, peerMAC string) dpuserspace.FabricSnapshot {
	return dpuserspace.FabricSnapshot{
		Name:            name,
		ParentInterface: parent,
		ParentLinuxName: parentLinux,
		ParentIfindex:   ifidx,
		PeerAddress:     peer,
		LocalMAC:        localMAC,
		PeerMAC:         peerMAC,
		Up:              true,
	}
}

func newDualFabricStore19343(t *testing.T) *configstore.Store {
	t.Helper()
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"chassis cluster cluster-id 1 node 0",
		"chassis cluster authentication-key test-cluster-psk-19343-abcdef0123456789",
		"chassis cluster control-interface em0",
		"chassis cluster peer-address 10.99.0.2",
		"chassis cluster fabric-interface fab0",
		"chassis cluster fabric-peer-address 10.99.13.2",
		"chassis cluster fabric1-interface fab1",
		"chassis cluster fabric1-peer-address 10.99.14.2",
		"interfaces fab0 fabric-options member-interfaces ge-0/0/7",
		"interfaces fab0 fabric-options member-interfaces ge-7/0/7",
		"interfaces fab1 fabric-options member-interfaces ge-0/0/8",
		"interfaces fab1 fabric-options member-interfaces ge-7/0/8",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return store
}

func fabricRowsFromOutput19343(out string) []string {
	lines := strings.Split(out, "\n")
	inSection := false
	var rows []string
	for _, line := range lines {
		if strings.TrimSpace(line) == "Fabric interfaces:" {
			inSection = true
			continue
		}
		if !inSection {
			continue
		}
		if strings.TrimSpace(line) == "" {
			break
		}
		if strings.Contains(line, "Child-interface") || strings.Contains(line, "(Physical/Monitored)") {
			continue
		}
		rows = append(rows, line)
	}
	return rows
}

// TestGRPCBuildInterfacesInputFabricLiveState19343 verifies that the gRPC
// show-chassis-cluster-interfaces builder probes real per-fabric kernel
// carrier and userspace FabricSnapshot installability rather than stamping
// control-link session-sync TCP connectedness onto fab0/fab1 (#19343).
func TestGRPCBuildInterfacesInputFabricLiveState19343(t *testing.T) {
	links := map[string]netlink.Link{
		"ge-0-0-7": fakeFabricLink19343("ge-0-0-7", netlink.OperDown),
		"ge-0-0-8": fakeFabricLink19343("ge-0-0-8", netlink.OperUp),
	}
	origLinkByName := clusterInterfacesLinkByName
	clusterInterfacesLinkByName = func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("no link %q", name)
	}
	t.Cleanup(func() { clusterInterfacesLinkByName = origLinkByName })

	store := newDualFabricStore19343(t)
	cm := cluster.NewManager(0, 1)
	cm.SetSyncTransport("control-link")
	cm.SetSyncStats(fakeSyncStats19343{connected: true})

	srv := &Server{
		store:   store,
		cluster: cm,
	}

	// 1. Non-userspace backend: control-link sync connected, fab0 Down, fab1 Up.
	input := srv.buildInterfacesInput()
	out := cm.FormatInterfaces(input)
	if !strings.Contains(out, "Sync link status (control-link): Up\n") {
		t.Fatalf("want control-link sync Up:\n%s", out)
	}
	if !strings.Contains(out, "Fabric link status: Up\n") {
		t.Fatalf("want Fabric link status Up while fab1 is up:\n%s", out)
	}
	rows := fabricRowsFromOutput19343(out)
	if len(rows) != 4 {
		t.Fatalf("want 4 fabric member rows (2 per fabric), got %d: %q", len(rows), rows)
	}
	if !strings.Contains(rows[0], "fab0") || !strings.Contains(rows[0], "ge-0/0/7") || !strings.Contains(rows[0], "Down  /  Down") {
		t.Errorf("gRPC fab0 local member row must render Down / Down, got %q", rows[0])
	}
	if !strings.Contains(rows[1], "ge-7/0/7") || !strings.Contains(rows[1], "Down  /  Down") {
		t.Errorf("gRPC fab0 peer-slot member row must fail honest as Down / Down on node 0, got %q", rows[1])
	}
	if !strings.Contains(rows[2], "fab1") || !strings.Contains(rows[2], "ge-0/0/8") || !strings.Contains(rows[2], "Up  /  Up") {
		t.Errorf("gRPC fab1 local member row must render Up / Up, got %q", rows[2])
	}
	if !strings.Contains(rows[3], "ge-7/0/8") || !strings.Contains(rows[3], "Down  /  Down") {
		t.Errorf("gRPC fab1 peer-slot member row must fail honest as Down / Down on node 0, got %q", rows[3])
	}

	// 2. Userspace FabricSnapshot refines Monitored state: fab0 carrier Up but
	// peer MAC unresolved renders Up / Down; fab1 resolved renders Up / Up.
	links["ge-0-0-7"] = fakeFabricLink19343("ge-0-0-7", netlink.OperUp)
	fab0Unresolved := validFabricSnapshot19343("fab0", "ge-0/0/7", "ge-0-0-7", 7, "10.99.13.2", "02:aa:bb:cc:dd:01", "")
	fab1Ready := validFabricSnapshot19343("fab1", "ge-0/0/8", "ge-0-0-8", 8, "10.99.14.2", "02:aa:bb:cc:dd:11", "02:aa:bb:cc:dd:ee")
	srv.dp = &fakeUserspaceDP19343{
		Manager: dataplane.New(),
		status:  dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{fab0Unresolved, fab1Ready}},
	}
	outSnap := cm.FormatInterfaces(srv.buildInterfacesInput())
	rows = fabricRowsFromOutput19343(outSnap)
	if len(rows) != 4 {
		t.Fatalf("want 4 fabric rows with userspace snapshot, got %d: %q", len(rows), rows)
	}
	if !strings.Contains(rows[0], "ge-0/0/7") || !strings.Contains(rows[0], "Up  /  Down") {
		t.Errorf("gRPC fab0 local member with unresolved PeerMAC must render Up / Down, got %q", rows[0])
	}
	if !strings.Contains(rows[2], "ge-0/0/8") || !strings.Contains(rows[2], "Up  /  Up") {
		t.Errorf("gRPC fab1 local member with resolved PeerMAC must render Up / Up, got %q", rows[2])
	}

	// 3. Control-link sync drops while both fabrics are healthy: local members stay Up / Up.
	cm.SetSyncStats(fakeSyncStats19343{connected: false})
	fab0Ready := validFabricSnapshot19343("fab0", "ge-0/0/7", "ge-0-0-7", 7, "10.99.13.2", "02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:02")
	srv.dp = &fakeUserspaceDP19343{
		Manager: dataplane.New(),
		status:  dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{fab0Ready, fab1Ready}},
	}
	outSyncDown := cm.FormatInterfaces(srv.buildInterfacesInput())
	if !strings.Contains(outSyncDown, "Sync link status (control-link): Down\n") {
		t.Fatalf("want control-link sync Down:\n%s", outSyncDown)
	}
	if !strings.Contains(outSyncDown, "Fabric link status: Up\n") {
		t.Fatalf("want Fabric link status Up while control-link sync is down:\n%s", outSyncDown)
	}
	rows = fabricRowsFromOutput19343(outSyncDown)
	if !strings.Contains(rows[0], "ge-0/0/7") || !strings.Contains(rows[0], "Up  /  Up") {
		t.Errorf("gRPC fab0 local member must stay Up / Up when control-link sync drops, got %q", rows[0])
	}
	if !strings.Contains(rows[2], "ge-0/0/8") || !strings.Contains(rows[2], "Up  /  Up") {
		t.Errorf("gRPC fab1 local member must stay Up / Up when control-link sync drops, got %q", rows[2])
	}

	// 4. Active userspace backend failure/degraded modes must fail honest as Up / Down.
	cm.SetSyncStats(fakeSyncStats19343{connected: true})
	degradedCases := []struct {
		name      string
		dp        *fakeUserspaceDP19343
		wantFab0  string
		wantFab1  string
		wantHdrUp bool
	}{
		{
			name:     "helper error",
			dp:       &fakeUserspaceDP19343{Manager: dataplane.New(), err: errors.New("helper socket closed")},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Down", wantHdrUp: false,
		},
		{
			name:     "helper status stale",
			dp:       &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{HelperStatusStale: true, Fabrics: []dpuserspace.FabricSnapshot{fab0Ready, fab1Ready}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Down", wantHdrUp: false,
		},
		{
			name:     "empty fabrics slice",
			dp:       &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Down", wantHdrUp: false,
		},
		{
			name:     "partial snapshot omitting fab1",
			dp:       &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{fab0Ready}}},
			wantFab0: "Up  /  Up", wantFab1: "Up  /  Down", wantHdrUp: true,
		},
		{
			name: "fab0 Up false",
			dp: &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.Up = false; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 ParentUnbindable true",
			dp: &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.ParentUnbindable = true; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 PeerAddress empty",
			dp: &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.PeerAddress = ""; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 ParentIfindex zero",
			dp: &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.ParentIfindex = 0; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 zero PeerMAC",
			dp: &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.PeerMAC = "00:00:00:00:00:00"; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 multicast PeerMAC",
			dp: &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.PeerMAC = "01:00:5e:00:00:01"; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 8-byte PeerMAC",
			dp: &fakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.PeerMAC = "02:aa:bb:cc:dd:ee:00:11"; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
	}
	for _, tc := range degradedCases {
		t.Run(tc.name, func(t *testing.T) {
			srv.dp = tc.dp
			got := cm.FormatInterfaces(srv.buildInterfacesInput())
			wantHdr := "Fabric link status: Down\n"
			if tc.wantHdrUp {
				wantHdr = "Fabric link status: Up\n"
			}
			if !strings.Contains(got, wantHdr) {
				t.Errorf("%s: want %q in:\n%s", tc.name, wantHdr, got)
			}
			gotRows := fabricRowsFromOutput19343(got)
			if len(gotRows) != 4 {
				t.Fatalf("%s: want 4 rows, got %d: %q", tc.name, len(gotRows), gotRows)
			}
			if !strings.Contains(gotRows[0], tc.wantFab0) {
				t.Errorf("%s: fab0 row = %q, want %q", tc.name, gotRows[0], tc.wantFab0)
			}
			if !strings.Contains(gotRows[2], tc.wantFab1) {
				t.Errorf("%s: fab1 row = %q, want %q", tc.name, gotRows[2], tc.wantFab1)
			}
		})
	}

	// Ensure ActiveConfig still carries both fabric names in legacy fields too.
	cfg := store.ActiveConfig()
	if cfg.Chassis.Cluster.FabricInterface != "fab0" || cfg.Chassis.Cluster.Fabric1Interface != "fab1" {
		t.Fatalf("unexpected fixture cluster config: %+v", cfg.Chassis.Cluster)
	}
	if input.FabricInterface != "fab0" || input.Fabric1Interface != "fab1" {
		t.Errorf("legacy InterfacesInput fabric names drifted: %+v", input)
	}
	if _, ok := config.LookupInterface(cfg, "fab0"); !ok {
		t.Fatal("fixture missing fab0 interface")
	}
}
