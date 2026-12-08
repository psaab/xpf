package cluster

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

type fakeSyncStats19343 struct {
	connected bool
}

func (f fakeSyncStats19343) Stats() SyncStatsSnapshot {
	return SyncStatsSnapshot{Connected: f.connected}
}
func (f fakeSyncStats19343) IsConnected() bool                     { return f.connected }
func (f fakeSyncStats19343) PeerSessionSyncWireVersion() uint16    { return 0 }
func (f fakeSyncStats19343) UnauthenticatedSessionConns() []string { return nil }
func (f fakeSyncStats19343) RetiredKeySessionConns() []string      { return nil }
func (f fakeSyncStats19343) ColdPrimeDebtStatus() (bool, string)   { return false, "" }

func findFabricRows19343(out string) []string {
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

func fakeNetlink19343(name string, oper netlink.LinkOperState) netlink.Link {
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

// TestFormatInterfacesControlLinkDualFabricDivergesFromSync19343 pins the
// #19343 acceptance criterion: in a control-link sync cluster with sync
// connected, fab0 member down and fab1 member up must render independent
// per-fabric physical/monitored states diverging from session-sync state.
func TestFormatInterfacesControlLinkDualFabricDivergesFromSync19343(t *testing.T) {
	m := NewManager(0, 1)
	m.SetSyncTransport("control-link")
	m.SetSyncStats(fakeSyncStats19343{connected: true})

	out := m.FormatInterfaces(InterfacesInput{
		ControlInterface: "em0",
		FabricInterface:  "fab0",
		FabricMembers:    []string{"ge-0/0/7"},
		Fabric1Interface: "fab1",
		Fabric1Members:   []string{"ge-0/0/8"},
		Fabrics: []FabricInterfaceInfo{
			{
				Name:        "fab0",
				PhysicalUp:  false,
				MonitoredUp: false,
				Members:     []FabricMemberInfo{{Name: "ge-0/0/7", PhysicalUp: false, MonitoredUp: false}},
			},
			{
				Name:        "fab1",
				PhysicalUp:  true,
				MonitoredUp: true,
				Members:     []FabricMemberInfo{{Name: "ge-0/0/8", PhysicalUp: true, MonitoredUp: true}},
			},
		},
	})

	if !strings.Contains(out, "Sync link status (control-link): Up\n") {
		t.Fatalf("expected control-link sync status Up, got:\n%s", out)
	}
	if !strings.Contains(out, "Fabric link status: Up\n") {
		t.Fatalf("expected Fabric link status Up while fab1 is up, got:\n%s", out)
	}
	rows := findFabricRows19343(out)
	if len(rows) != 2 {
		t.Fatalf("expected 2 fabric rows, got %d: %q\nfull:\n%s", len(rows), rows, out)
	}
	if !strings.Contains(rows[0], "fab0") || !strings.Contains(rows[0], "ge-0/0/7") || !strings.Contains(rows[0], "Down  /  Down") {
		t.Errorf("fab0 row must render Down / Down despite connected control-link sync, got %q", rows[0])
	}
	if !strings.Contains(rows[1], "fab1") || !strings.Contains(rows[1], "ge-0/0/8") || !strings.Contains(rows[1], "Up  /  Up") {
		t.Errorf("fab1 row must render Up / Up independently of fab0, got %q", rows[1])
	}

	// Both fabrics down while control-link sync is up: Fabric link status must
	// drop to Down even though Sync link status (control-link) stays Up.
	bothDown := m.FormatInterfaces(InterfacesInput{
		ControlInterface: "em0",
		Fabrics: []FabricInterfaceInfo{
			{Name: "fab0", Members: []FabricMemberInfo{{Name: "ge-0/0/7", PhysicalUp: false, MonitoredUp: false}}},
			{Name: "fab1", Members: []FabricMemberInfo{{Name: "ge-0/0/8", PhysicalUp: false, MonitoredUp: false}}},
		},
	})
	if !strings.Contains(bothDown, "Sync link status (control-link): Up\n") {
		t.Fatalf("expected control-link sync status Up, got:\n%s", bothDown)
	}
	if !strings.Contains(bothDown, "Fabric link status: Down\n") {
		t.Fatalf("expected Fabric link status Down when both fabrics are down, got:\n%s", bothDown)
	}
}

// TestFormatInterfacesControlLinkSyncDownHealthyFabricStaysUp19343 verifies the
// converse of #19343: when control-link session sync disconnects while fabric
// links are physically and operationally healthy, fabric link and child rows
// stay Up rather than collapsing to Down.
func TestFormatInterfacesControlLinkSyncDownHealthyFabricStaysUp19343(t *testing.T) {
	m := NewManager(0, 1)
	m.SetSyncTransport("control-link")
	m.SetSyncStats(fakeSyncStats19343{connected: false})

	out := m.FormatInterfaces(InterfacesInput{
		ControlInterface: "em0",
		Fabrics: []FabricInterfaceInfo{
			{
				Name:        "fab0",
				PhysicalUp:  true,
				MonitoredUp: true,
				Members:     []FabricMemberInfo{{Name: "ge-0/0/7", PhysicalUp: true, MonitoredUp: true}},
			},
			{
				Name:        "fab1",
				PhysicalUp:  true,
				MonitoredUp: true,
				Members:     []FabricMemberInfo{{Name: "ge-0/0/8", PhysicalUp: true, MonitoredUp: true}},
			},
		},
	})

	if !strings.Contains(out, "Sync link status (control-link): Down\n") {
		t.Fatalf("expected control-link sync status Down, got:\n%s", out)
	}
	if !strings.Contains(out, "Fabric link status: Up\n") {
		t.Fatalf("expected Fabric link status Up when fabrics are healthy, got:\n%s", out)
	}
	rows := findFabricRows19343(out)
	if len(rows) != 2 {
		t.Fatalf("expected 2 fabric rows, got %d: %q", len(rows), rows)
	}
	for i, row := range rows {
		if !strings.Contains(row, "Up  /  Up") {
			t.Errorf("row[%d] must stay Up / Up while control-link sync is down, got %q", i, row)
		}
	}
}

// TestFormatInterfacesPhysicalUpMonitoredDownAndMultiMember19343 verifies
// independent Physical vs Monitored columns, single-fabric memberless rows, and
// multi-member fabric bonds.
func TestFormatInterfacesPhysicalUpMonitoredDownAndMultiMember19343(t *testing.T) {
	m := NewManager(0, 1)
	m.SetSyncTransport("control-link")
	m.SetSyncStats(fakeSyncStats19343{connected: true})

	t.Run("physical up monitored down", func(t *testing.T) {
		out := m.FormatInterfaces(InterfacesInput{
			Fabrics: []FabricInterfaceInfo{
				{
					Name:        "fab0",
					PhysicalUp:  true,
					MonitoredUp: false,
					Members:     []FabricMemberInfo{{Name: "ge-0/0/7", PhysicalUp: true, MonitoredUp: false}},
				},
			},
		})
		if !strings.Contains(out, "Fabric link status: Down\n") {
			t.Fatalf("expected Fabric link status Down when monitored state is down, got:\n%s", out)
		}
		rows := findFabricRows19343(out)
		if len(rows) != 1 || !strings.Contains(rows[0], "Up  /  Down") {
			t.Fatalf("expected single row with Up / Down, got %q", rows)
		}
	})

	t.Run("multi-member bond partial up", func(t *testing.T) {
		out := m.FormatInterfaces(InterfacesInput{
			Fabrics: []FabricInterfaceInfo{
				{
					Name:        "fab0",
					PhysicalUp:  true,
					MonitoredUp: true,
					Members: []FabricMemberInfo{
						{Name: "fab0-m0", PhysicalUp: true, MonitoredUp: true},
						{Name: "fab0-m1", PhysicalUp: false, MonitoredUp: false},
					},
				},
			},
		})
		if !strings.Contains(out, "Fabric link status: Up\n") {
			t.Fatalf("expected Fabric link status Up with one active bond member, got:\n%s", out)
		}
		rows := findFabricRows19343(out)
		if len(rows) != 2 {
			t.Fatalf("expected 2 member rows, got %d: %q", len(rows), rows)
		}
		if !strings.Contains(rows[0], "fab0") || !strings.Contains(rows[0], "fab0-m0") || !strings.Contains(rows[0], "Up  /  Up") {
			t.Errorf("first bond member row mismatch: %q", rows[0])
		}
		if strings.Contains(rows[1], "fab0 ") || !strings.Contains(rows[1], "fab0-m1") || !strings.Contains(rows[1], "Down  /  Down") {
			t.Errorf("second bond member row mismatch: %q", rows[1])
		}
	})

	t.Run("memberless single fabric", func(t *testing.T) {
		out := m.FormatInterfaces(InterfacesInput{
			Fabrics: []FabricInterfaceInfo{
				{Name: "fab0", PhysicalUp: true, MonitoredUp: true},
			},
		})
		if !strings.Contains(out, "Fabric link status: Up\n") {
			t.Fatalf("expected Fabric link status Up for memberless fab0, got:\n%s", out)
		}
		rows := findFabricRows19343(out)
		if len(rows) != 1 || !strings.Contains(rows[0], "fab0") || !strings.Contains(rows[0], "Up  /  Up") {
			t.Fatalf("memberless fab0 row mismatch: %q", rows)
		}
	})
}

// TestFormatInterfacesLegacyUnprobedFailsHonest19343 ensures that callers
// populating only legacy FabricInterface/FabricMembers without live Fabrics do
// not inherit Up from control-link session sync.
func TestFormatInterfacesLegacyUnprobedFailsHonest19343(t *testing.T) {
	m := NewManager(0, 1)
	m.SetSyncTransport("control-link")
	m.SetSyncStats(fakeSyncStats19343{connected: true})

	out := m.FormatInterfaces(InterfacesInput{
		ControlInterface: "em0",
		FabricInterface:  "fab0",
		FabricMembers:    []string{"ge-0/0/7"},
	})
	if !strings.Contains(out, "Sync link status (control-link): Up\n") {
		t.Fatalf("expected control-link sync Up, got:\n%s", out)
	}
	if !strings.Contains(out, "Fabric link status: Down\n") {
		t.Fatalf("unprobed fabric must fail honest as Down, got:\n%s", out)
	}
	rows := findFabricRows19343(out)
	if len(rows) != 1 || !strings.Contains(rows[0], "Down  /  Down") {
		t.Fatalf("unprobed fab0 row must render Down / Down, got %q", rows)
	}
}

// TestBuildFabricInterfacesProbesKernelAndMonitoredState19343 exercises
// BuildFabricInterfaces across control-link, userspace-monitored, stale
// snapshot on carrier drop, legacy fabric sync transport, and memberless fabric.
func TestBuildFabricInterfacesProbesKernelAndMonitoredState19343(t *testing.T) {
	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ControlInterface: "em0",
				FabricInterface:  "fab0",
				Fabric1Interface: "fab1",
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fab0": {Name: "fab0", FabricMembers: []string{"ge-0/0/7"}},
				"fab1": {Name: "fab1", FabricMembers: []string{"ge-0/0/8"}},
			},
		},
	}

	links := map[string]netlink.Link{
		"ge-0-0-7": fakeNetlink19343("ge-0-0-7", netlink.OperDown),
		"ge-0-0-8": fakeNetlink19343("ge-0-0-8", netlink.OperUp),
	}
	linkByName := func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("link %q not found", name)
	}

	m := NewManager(0, 1)
	m.SetSyncTransport("control-link")
	m.SetSyncStats(fakeSyncStats19343{connected: true})

	// 1. Control-link without userspace snapshot: carrier state drives each fabric independently.
	fabs := BuildFabricInterfaces(cfg, m, linkByName, nil)
	if len(fabs) != 2 {
		t.Fatalf("got %d fabrics, want 2", len(fabs))
	}
	if fabs[0].Name != "fab0" || fabs[0].PhysicalUp || fabs[0].MonitoredUp || fabs[0].Members[0].PhysicalUp || fabs[0].Members[0].MonitoredUp {
		t.Errorf("fab0 should be Down/Down, got %+v", fabs[0])
	}
	if fabs[1].Name != "fab1" || !fabs[1].PhysicalUp || !fabs[1].MonitoredUp || !fabs[1].Members[0].PhysicalUp || !fabs[1].Members[0].MonitoredUp {
		t.Errorf("fab1 should be Up/Up, got %+v", fabs[1])
	}

	// 2. Stale monitoredByName["fab0"]=true must NOT override live kernel OperDown.
	fabs = BuildFabricInterfaces(cfg, m, linkByName, map[string]bool{"fab0": true, "fab1": true})
	if fabs[0].PhysicalUp || fabs[0].MonitoredUp || fabs[0].Members[0].PhysicalUp || fabs[0].Members[0].MonitoredUp {
		t.Errorf("carrier-down fab0 must override stale monitored=true, got %+v", fabs[0])
	}

	// 3. Carrier up + userspace monitored false (e.g. unresolved PeerMAC) => Up / Down.
	links["ge-0-0-7"] = fakeNetlink19343("ge-0-0-7", netlink.OperUp)
	fabs = BuildFabricInterfaces(cfg, m, linkByName, map[string]bool{"fab0": false, "fab1": true})
	if !fabs[0].PhysicalUp || fabs[0].MonitoredUp || !fabs[0].Members[0].PhysicalUp || fabs[0].Members[0].MonitoredUp {
		t.Errorf("fab0 carrier up + monitored false should be Up/Down, got %+v", fabs[0])
	}
	if !fabs[1].PhysicalUp || !fabs[1].MonitoredUp {
		t.Errorf("fab1 should remain Up/Up, got %+v", fabs[1])
	}

	// 4. Legacy fabric sync transport without userspace snapshot: carrier + sync state.
	links["ge-0-0-7"] = fakeNetlink19343("ge-0-0-7", netlink.OperUp)
	links["ge-0-0-8"] = fakeNetlink19343("ge-0-0-8", netlink.OperDown)
	legacy := NewManager(0, 1)
	legacy.SetSyncTransport("fabric")
	legacy.SetSyncStats(fakeSyncStats19343{connected: false})
	fabs = BuildFabricInterfaces(cfg, legacy, linkByName, nil)
	if !fabs[0].PhysicalUp || fabs[0].MonitoredUp {
		t.Errorf("legacy fabric transport with carrier up and sync down should be Up/Down, got %+v", fabs[0])
	}
	if fabs[1].PhysicalUp || fabs[1].MonitoredUp {
		t.Errorf("legacy fabric transport with carrier down should be Down/Down, got %+v", fabs[1])
	}
	legacy.SetSyncStats(fakeSyncStats19343{connected: true})
	fabs = BuildFabricInterfaces(cfg, legacy, linkByName, nil)
	if !fabs[0].PhysicalUp || !fabs[0].MonitoredUp {
		t.Errorf("legacy fabric transport with carrier up and sync up should be Up/Up, got %+v", fabs[0])
	}
	if fabs[1].PhysicalUp || fabs[1].MonitoredUp {
		t.Errorf("legacy fabric transport with fab1 carrier down must stay Down/Down even when sync is up, got %+v", fabs[1])
	}

	// 5. Memberless fabric probes fab0 kernel link directly.
	memberlessCfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{FabricInterface: "fab0"},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fab0": {Name: "fab0"},
			},
		},
	}
	links["fab0"] = fakeNetlink19343("fab0", netlink.OperUp)
	fabs = BuildFabricInterfaces(memberlessCfg, m, linkByName, nil)
	if len(fabs) != 1 || len(fabs[0].Members) != 0 || !fabs[0].PhysicalUp || !fabs[0].MonitoredUp {
		t.Errorf("memberless fab0 should probe fab0 directly as Up/Up, got %+v", fabs)
	}

	// 6. Active userspace backend (non-nil monitoredByName) is authoritative:
	// empty map or omitted fabric key must fail honest as Monitored=Down.
	links["ge-0-0-7"] = fakeNetlink19343("ge-0-0-7", netlink.OperUp)
	links["ge-0-0-8"] = fakeNetlink19343("ge-0-0-8", netlink.OperUp)
	fabs = BuildFabricInterfaces(cfg, m, linkByName, map[string]bool{})
	if !fabs[0].PhysicalUp || fabs[0].MonitoredUp || !fabs[1].PhysicalUp || fabs[1].MonitoredUp {
		t.Errorf("non-nil empty monitoredByName must fail honest as Up/Down, got %+v", fabs)
	}
	fabs = BuildFabricInterfaces(cfg, m, linkByName, map[string]bool{"fab0": true})
	if !fabs[0].PhysicalUp || !fabs[0].MonitoredUp {
		t.Errorf("present fab0=true should be Up/Up, got %+v", fabs[0])
	}
	if !fabs[1].PhysicalUp || fabs[1].MonitoredUp {
		t.Errorf("omitted fab1 in non-nil monitoredByName must fail honest as Up/Down, got %+v", fabs[1])
	}

	// 7. Legacy fabric sync transport with non-nil monitoredByName still forces
	// MonitoredUp=false when session sync is disconnected.
	legacy.SetSyncStats(fakeSyncStats19343{connected: false})
	fabs = BuildFabricInterfaces(cfg, legacy, linkByName, map[string]bool{"fab0": true, "fab1": true})
	if !fabs[0].PhysicalUp || fabs[0].MonitoredUp || !fabs[1].PhysicalUp || fabs[1].MonitoredUp {
		t.Errorf("legacy fabric transport with disconnected sync must force Monitored=Down even with monitoredByName=true, got %+v", fabs)
	}
}

// TestFormatInterfacesLegacyTransportAndDefensivePolish19343 pins legacy
// SyncTransport="fabric" headers (no control-link line), duplicate legacy
// fabric deduplication, and defensive PhysicalUp&&MonitoredUp rendering.
func TestFormatInterfacesLegacyTransportAndDefensivePolish19343(t *testing.T) {
	t.Run("legacy fabric transport with fabrics down ignores syncUp", func(t *testing.T) {
		m := NewManager(0, 1)
		m.SetSyncTransport("fabric")
		m.SetSyncStats(fakeSyncStats19343{connected: true})

		out := m.FormatInterfaces(InterfacesInput{
			Fabrics: []FabricInterfaceInfo{
				{Name: "fab0", Members: []FabricMemberInfo{{Name: "ge-0/0/7", PhysicalUp: false, MonitoredUp: false}}},
			},
		})
		if strings.Contains(out, "Sync link status (control-link):") {
			t.Errorf("legacy fabric transport must not print control-link sync line:\n%s", out)
		}
		if !strings.Contains(out, "Fabric link status: Down\n") {
			t.Errorf("legacy fabric transport with all fabrics down must print Fabric link status: Down:\n%s", out)
		}
	})

	t.Run("legacy fabric transport with no fabrics falls back to syncUp", func(t *testing.T) {
		m := NewManager(0, 1)
		m.SetSyncTransport("fabric")
		m.SetSyncStats(fakeSyncStats19343{connected: true})
		outUp := m.FormatInterfaces(InterfacesInput{})
		if strings.Contains(outUp, "Sync link status (control-link):") {
			t.Errorf("legacy fabric transport must not print control-link sync line:\n%s", outUp)
		}
		if !strings.Contains(outUp, "Fabric link status: Up\n") {
			t.Errorf("legacy fabric transport with no fabrics and syncUp=true must print Fabric link status: Up:\n%s", outUp)
		}

		m.SetSyncStats(fakeSyncStats19343{connected: false})
		outDown := m.FormatInterfaces(InterfacesInput{})
		if !strings.Contains(outDown, "Fabric link status: Down\n") {
			t.Errorf("legacy fabric transport with no fabrics and syncUp=false must print Fabric link status: Down:\n%s", outDown)
		}
	})

	t.Run("duplicate legacy fabric names deduplicate and physical-down suppresses monitored-up", func(t *testing.T) {
		m := NewManager(0, 1)
		m.SetSyncTransport("control-link")
		m.SetSyncStats(fakeSyncStats19343{connected: true})

		dedup := m.FormatInterfaces(InterfacesInput{
			FabricInterface:  "fab0",
			FabricMembers:    []string{"ge-0/0/7"},
			Fabric1Interface: "fab0",
			Fabric1Members:   []string{"ge-0/0/7"},
		})
		if rows := findFabricRows19343(dedup); len(rows) != 1 {
			t.Errorf("duplicate legacy FabricInterface/Fabric1Interface must emit 1 row, got %d: %q", len(rows), rows)
		}

		contradictory := m.FormatInterfaces(InterfacesInput{
			Fabrics: []FabricInterfaceInfo{
				{Name: "fab0", Members: []FabricMemberInfo{{Name: "ge-0/0/7", PhysicalUp: false, MonitoredUp: true}}},
				{Name: "fab1", PhysicalUp: false, MonitoredUp: true},
			},
		})
		if !strings.Contains(contradictory, "Fabric link status: Down\n") {
			t.Errorf("contradictory physical-down fabric must keep Fabric link status Down:\n%s", contradictory)
		}
		rows := findFabricRows19343(contradictory)
		if len(rows) != 2 {
			t.Fatalf("expected 2 rows, got %d: %q", len(rows), rows)
		}
		for i, row := range rows {
			if !strings.Contains(row, "Down  /  Down") {
				t.Errorf("row[%d] with PhysicalUp=false must defensively render Down / Down, got %q", i, row)
			}
		}
	})
}
