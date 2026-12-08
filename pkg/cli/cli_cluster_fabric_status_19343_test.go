package cli

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/vishvananda/netlink"
)

type cliFakeSyncStats19343 struct {
	connected bool
}

func (f cliFakeSyncStats19343) Stats() cluster.SyncStatsSnapshot {
	return cluster.SyncStatsSnapshot{Connected: f.connected}
}
func (f cliFakeSyncStats19343) IsConnected() bool                     { return f.connected }
func (f cliFakeSyncStats19343) PeerSessionSyncWireVersion() uint16    { return 0 }
func (f cliFakeSyncStats19343) UnauthenticatedSessionConns() []string { return nil }
func (f cliFakeSyncStats19343) RetiredKeySessionConns() []string      { return nil }
func (f cliFakeSyncStats19343) ColdPrimeDebtStatus() (bool, string)   { return false, "" }

type cliFakeUserspaceDP19343 struct {
	*dataplane.Manager
	status dpuserspace.ProcessStatus
	err    error
}

func (f *cliFakeUserspaceDP19343) Status() (dpuserspace.ProcessStatus, error) {
	if f.err != nil {
		return dpuserspace.ProcessStatus{}, f.err
	}
	return f.status, nil
}

func cliFakeFabricLink19343(name string, oper netlink.LinkOperState) netlink.Link {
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

func cliValidFabricSnapshot19343(name, parent, parentLinux string, ifidx int, peer, localMAC, peerMAC string) dpuserspace.FabricSnapshot {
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

func newCLIDualFabricStore19343(t *testing.T) *configstore.Store {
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

func cliFabricRowsFromOutput19343(out string) []string {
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

// TestCLIBuildInterfacesInputFabricLiveState19343 pins local-CLI parity with
// gRPC for #19343: fab0/fab1 Physical/Monitored rows reflect real per-fabric
// kernel carrier and userspace FabricSnapshot installability independently of
// control-link session-sync TCP state.
func TestCLIBuildInterfacesInputFabricLiveState19343(t *testing.T) {
	links := map[string]netlink.Link{
		"ge-0-0-7": cliFakeFabricLink19343("ge-0-0-7", netlink.OperDown),
		"ge-0-0-8": cliFakeFabricLink19343("ge-0-0-8", netlink.OperUp),
	}
	origLinkByName := clusterInterfacesLinkByName
	clusterInterfacesLinkByName = func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("no link %q", name)
	}
	t.Cleanup(func() { clusterInterfacesLinkByName = origLinkByName })

	store := newCLIDualFabricStore19343(t)
	cm := cluster.NewManager(0, 1)
	cm.SetSyncTransport("control-link")
	cm.SetSyncStats(cliFakeSyncStats19343{connected: true})

	c := &CLI{
		store:   store,
		cluster: cm,
	}

	// 1. Non-userspace backend: control-link sync connected, fab0 Down, fab1 Up.
	out := cm.FormatInterfaces(c.buildInterfacesInput())
	if !strings.Contains(out, "Sync link status (control-link): Up\n") {
		t.Fatalf("want control-link sync Up:\n%s", out)
	}
	if !strings.Contains(out, "Fabric link status: Up\n") {
		t.Fatalf("want Fabric link status Up while fab1 is up:\n%s", out)
	}
	rows := cliFabricRowsFromOutput19343(out)
	if len(rows) != 4 {
		t.Fatalf("want 4 fabric member rows (2 per fabric), got %d: %q", len(rows), rows)
	}
	if !strings.Contains(rows[0], "fab0") || !strings.Contains(rows[0], "ge-0/0/7") || !strings.Contains(rows[0], "Down  /  Down") {
		t.Errorf("CLI fab0 local member row must render Down / Down, got %q", rows[0])
	}
	if !strings.Contains(rows[1], "ge-7/0/7") || !strings.Contains(rows[1], "Down  /  Down") {
		t.Errorf("CLI fab0 peer-slot member row must fail honest as Down / Down on node 0, got %q", rows[1])
	}
	if !strings.Contains(rows[2], "fab1") || !strings.Contains(rows[2], "ge-0/0/8") || !strings.Contains(rows[2], "Up  /  Up") {
		t.Errorf("CLI fab1 local member row must render Up / Up, got %q", rows[2])
	}
	if !strings.Contains(rows[3], "ge-7/0/8") || !strings.Contains(rows[3], "Down  /  Down") {
		t.Errorf("CLI fab1 peer-slot member row must fail honest as Down / Down on node 0, got %q", rows[3])
	}

	// 2. Userspace FabricSnapshot: fab0 carrier Up with unresolved PeerMAC renders Up / Down.
	links["ge-0-0-7"] = cliFakeFabricLink19343("ge-0-0-7", netlink.OperUp)
	fab0Unresolved := cliValidFabricSnapshot19343("fab0", "ge-0/0/7", "ge-0-0-7", 7, "10.99.13.2", "02:aa:bb:cc:dd:01", "")
	fab1Ready := cliValidFabricSnapshot19343("fab1", "ge-0/0/8", "ge-0-0-8", 8, "10.99.14.2", "02:aa:bb:cc:dd:11", "02:aa:bb:cc:dd:ee")
	c.dp = &cliFakeUserspaceDP19343{
		Manager: dataplane.New(),
		status:  dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{fab0Unresolved, fab1Ready}},
	}
	outSnap := cm.FormatInterfaces(c.buildInterfacesInput())
	rows = cliFabricRowsFromOutput19343(outSnap)
	if len(rows) != 4 {
		t.Fatalf("want 4 fabric rows with userspace snapshot, got %d: %q", len(rows), rows)
	}
	if !strings.Contains(rows[0], "ge-0/0/7") || !strings.Contains(rows[0], "Up  /  Down") {
		t.Errorf("CLI fab0 local member with unresolved PeerMAC must render Up / Down, got %q", rows[0])
	}
	if !strings.Contains(rows[2], "ge-0/0/8") || !strings.Contains(rows[2], "Up  /  Up") {
		t.Errorf("CLI fab1 local member with resolved PeerMAC must render Up / Up, got %q", rows[2])
	}

	// 3. Control-link sync disconnected while both fabrics are healthy: local members stay Up / Up.
	cm.SetSyncStats(cliFakeSyncStats19343{connected: false})
	fab0Ready := cliValidFabricSnapshot19343("fab0", "ge-0/0/7", "ge-0-0-7", 7, "10.99.13.2", "02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:02")
	c.dp = &cliFakeUserspaceDP19343{
		Manager: dataplane.New(),
		status:  dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{fab0Ready, fab1Ready}},
	}
	outSyncDown := cm.FormatInterfaces(c.buildInterfacesInput())
	if !strings.Contains(outSyncDown, "Sync link status (control-link): Down\n") {
		t.Fatalf("want control-link sync Down:\n%s", outSyncDown)
	}
	if !strings.Contains(outSyncDown, "Fabric link status: Up\n") {
		t.Fatalf("want Fabric link status Up while control-link sync is down:\n%s", outSyncDown)
	}
	rows = cliFabricRowsFromOutput19343(outSyncDown)
	if !strings.Contains(rows[0], "ge-0/0/7") || !strings.Contains(rows[0], "Up  /  Up") {
		t.Errorf("CLI fab0 local member must stay Up / Up when control-link sync drops, got %q", rows[0])
	}
	if !strings.Contains(rows[2], "ge-0/0/8") || !strings.Contains(rows[2], "Up  /  Up") {
		t.Errorf("CLI fab1 local member must stay Up / Up when control-link sync drops, got %q", rows[2])
	}

	// 4. Active userspace backend failure/degraded modes must fail honest as Up / Down.
	cm.SetSyncStats(cliFakeSyncStats19343{connected: true})
	degradedCases := []struct {
		name      string
		dp        *cliFakeUserspaceDP19343
		wantFab0  string
		wantFab1  string
		wantHdrUp bool
	}{
		{
			name:     "helper error",
			dp:       &cliFakeUserspaceDP19343{Manager: dataplane.New(), err: errors.New("helper socket closed")},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Down", wantHdrUp: false,
		},
		{
			name:     "helper status stale",
			dp:       &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{HelperStatusStale: true, Fabrics: []dpuserspace.FabricSnapshot{fab0Ready, fab1Ready}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Down", wantHdrUp: false,
		},
		{
			name:     "empty fabrics slice",
			dp:       &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Down", wantHdrUp: false,
		},
		{
			name:     "partial snapshot omitting fab1",
			dp:       &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{fab0Ready}}},
			wantFab0: "Up  /  Up", wantFab1: "Up  /  Down", wantHdrUp: true,
		},
		{
			name: "fab0 Up false",
			dp: &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.Up = false; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 ParentUnbindable true",
			dp: &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.ParentUnbindable = true; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 PeerAddress empty",
			dp: &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.PeerAddress = ""; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 ParentIfindex zero",
			dp: &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.ParentIfindex = 0; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 zero PeerMAC",
			dp: &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.PeerMAC = "00:00:00:00:00:00"; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 multicast PeerMAC",
			dp: &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.PeerMAC = "01:00:5e:00:00:01"; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
		{
			name: "fab0 8-byte PeerMAC",
			dp: &cliFakeUserspaceDP19343{Manager: dataplane.New(), status: dpuserspace.ProcessStatus{Fabrics: []dpuserspace.FabricSnapshot{
				func() dpuserspace.FabricSnapshot { f := fab0Ready; f.PeerMAC = "02:aa:bb:cc:dd:ee:00:11"; return f }(),
				fab1Ready,
			}}},
			wantFab0: "Up  /  Down", wantFab1: "Up  /  Up", wantHdrUp: true,
		},
	}
	for _, tc := range degradedCases {
		t.Run(tc.name, func(t *testing.T) {
			c.dp = tc.dp
			got := cm.FormatInterfaces(c.buildInterfacesInput())
			wantHdr := "Fabric link status: Down\n"
			if tc.wantHdrUp {
				wantHdr = "Fabric link status: Up\n"
			}
			if !strings.Contains(got, wantHdr) {
				t.Errorf("%s: want %q in:\n%s", tc.name, wantHdr, got)
			}
			gotRows := cliFabricRowsFromOutput19343(got)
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
}
