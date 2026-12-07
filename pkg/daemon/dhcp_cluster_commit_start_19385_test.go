package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcpserver"
)

const (
	kea4Svc19385 = "kea-dhcp4-server"
	kea6Svc19385 = "kea-dhcp6-server"
)

// fakeSystemd19385 tracks per-unit active state across real
// applyServicesReconcile -> ApplyClusterCommitWithLeaseAuthority calls so
// daemon-level tests exercise the real Manager reconcile path end to end.
type fakeSystemd19385 struct {
	mu     sync.Mutex
	active map[string]bool
	calls  []string
}

func newFakeSystemd19385(initial map[string]bool) *fakeSystemd19385 {
	active := make(map[string]bool, len(initial))
	for k, v := range initial {
		active[k] = v
	}
	return &fakeSystemd19385{active: active}
}

func (f *fakeSystemd19385) run(args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	if len(args) < 2 {
		return nil
	}
	switch args[0] {
	case "restart":
		f.active[args[1]] = true
	case "stop":
		f.active[args[1]] = false
	}
	return nil
}

func (f *fakeSystemd19385) isActive(unit string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active[unit]
}

func (f *fakeSystemd19385) setActive(unit string, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active[unit] = on
}

func (f *fakeSystemd19385) snapshotCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeSystemd19385) resetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func (f *fakeSystemd19385) countCall(want string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == want {
			n++
		}
	}
	return n
}

func newClusterDHCPCommitDaemon19385(t *testing.T, nodeID int, primaryRGs []int, sd *fakeSystemd19385) (*Daemon, *dhcpserver.Manager, string, string) {
	t.Helper()
	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea-dhcp4.conf")
	conf6 := filepath.Join(dir, "kea-dhcp6.conf")
	mgr := dhcpserver.NewManagerForTesting(conf4, conf6, sd.run, sd.isActive)

	cm := cluster.NewManager(nodeID, 1)
	d := &Daemon{
		rgStates:   make(map[int]*rgStateMachine),
		cluster:    cm,
		dhcpServer: mgr,
	}
	for _, rg := range primaryRGs {
		cm.SetGroupStateForTesting(rg, cluster.StatePrimary)
		d.getOrCreateRGState(rg).SetCluster(true)
		d.getOrCreateRGState(rg).SetVRRP("reth"+string(rune('0'+rg)), true)
	}
	return d, mgr, conf4, conf6
}

func clusterDHCPDualStackConfig19385(nodeID int, rg1RangeHigh string) *config.Config {
	return &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID: 1,
				NodeID:    nodeID,
				RedundancyGroups: []*config.RedundancyGroup{
					{ID: 1},
				},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth1": {
					Name:            "reth1",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.0.61.1/24", "2001:db8:61::1/64"}},
					},
				},
				"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth1"},
				"ge-7/0/1": {Name: "ge-7/0/1", RedundantParent: "reth1"},
			},
		},
		System: config.SystemConfig{
			DHCPServer: config.DHCPServerConfig{
				DHCPLocalServer: &config.DHCPLocalServerConfig{
					Groups: map[string]*config.DHCPServerGroup{
						"lan4": {
							Name:       "lan4",
							Interfaces: []string{"reth1.0"},
							Pools: []*config.DHCPPool{{
								Name:      "p4",
								Subnet:    "10.0.61.0/24",
								RangeLow:  "10.0.61.100",
								RangeHigh: rg1RangeHigh,
							}},
						},
					},
				},
				DHCPv6LocalServer: &config.DHCPLocalServerConfig{
					Groups: map[string]*config.DHCPServerGroup{
						"lan6": {
							Name:       "lan6",
							Interfaces: []string{"reth1.0"},
							Pools: []*config.DHCPPool{{
								Name:      "p6",
								Subnet:    "2001:db8:61::/64",
								RangeLow:  "2001:db8:61::100",
								RangeHigh: "2001:db8:61::200",
							}},
						},
					},
				},
			},
		},
	}
}

// TestClusterCommitFirstTimeDHCPAddStartsInactiveKea19385 pins scenario (1) of
// #19385: on a running HA primary whose RG1 is already MASTER (no RG ownership
// edge fires), committing a first-time DHCPv4+DHCPv6 server config starts both
// inactive Kea units, writes the resolved member configs, publishes lease
// authority, and skips restarts on a subsequent identical commit.
func TestClusterCommitFirstTimeDHCPAddStartsInactiveKea19385(t *testing.T) {
	sd := newFakeSystemd19385(nil)
	d, mgr, conf4, conf6 := newClusterDHCPCommitDaemon19385(t, 0, []int{1}, sd)
	cfg := clusterDHCPDualStackConfig19385(0, "10.0.61.200")

	if _, dhcpErr := d.applyServicesReconcile(cfg); dhcpErr != nil {
		t.Fatalf("first-time DHCP cluster commit failed: %v", dhcpErr)
	}
	if !sd.isActive(kea4Svc19385) || !sd.isActive(kea6Svc19385) {
		t.Fatalf("first-time cluster commit left Kea inactive (v4=%v v6=%v calls=%v)",
			sd.isActive(kea4Svc19385), sd.isActive(kea6Svc19385), sd.snapshotCalls())
	}
	raw4, err := os.ReadFile(conf4)
	if err != nil || !strings.Contains(string(raw4), "ge-0-0-1") {
		t.Fatalf("kea4 config missing resolved member ge-0-0-1: err=%v raw=%q", err, string(raw4))
	}
	raw6, err := os.ReadFile(conf6)
	if err != nil || !strings.Contains(string(raw6), "ge-0-0-1") {
		t.Fatalf("kea6 config missing resolved member ge-0-0-1: err=%v raw=%q", err, string(raw6))
	}
	gen4, scopes4, applied4 := mgr.LeaseAuthorityResult(4)
	if gen4 == 0 || !applied4 || len(scopes4) != 1 || !scopes4[0].Served || !scopes4[0].Applied {
		t.Fatalf("v4 lease authority not proven after first-time start: gen=%d scopes=%+v applied=%v", gen4, scopes4, applied4)
	}
	gen6, scopes6, applied6 := mgr.LeaseAuthorityResult(6)
	if gen6 == 0 || !applied6 || len(scopes6) != 1 || !scopes6[0].Served || !scopes6[0].Applied {
		t.Fatalf("v6 lease authority not proven after first-time start: gen=%d scopes=%+v applied=%v", gen6, scopes6, applied6)
	}

	// Second identical commit while Kea is healthy/active must NOT restart Kea (#10896).
	sd.resetCalls()
	if _, dhcpErr := d.applyServicesReconcile(cfg); dhcpErr != nil {
		t.Fatalf("second identical commit failed: %v", dhcpErr)
	}
	if calls := sd.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("identical commit on healthy active Kea must not churn systemctl, got calls=%v", calls)
	}
}

// TestClusterCommitRecoversDeadKeaOnRGOwner19385 pins scenario (2) of #19385
// (witnessed live on the loss cluster in docs/log/9729.md:118): when Kea has
// crashed/failed on the RG owner, both an unchanged re-commit and a corrective
// commit restart the dead unit without requiring an RG failover edge.
func TestClusterCommitRecoversDeadKeaOnRGOwner19385(t *testing.T) {
	sd := newFakeSystemd19385(nil)
	d, mgr, conf4, _ := newClusterDHCPCommitDaemon19385(t, 0, []int{1}, sd)
	cfg := clusterDHCPDualStackConfig19385(0, "10.0.61.200")

	if _, dhcpErr := d.applyServicesReconcile(cfg); dhcpErr != nil {
		t.Fatalf("initial commit: %v", dhcpErr)
	}
	if !sd.isActive(kea4Svc19385) {
		t.Fatalf("precondition: kea4 must be active")
	}

	// Simulate Kea crash/failed state (unitIsActive returns false, nil).
	sd.setActive(kea4Svc19385, false)
	sd.resetCalls()

	// Unchanged config re-commit recovers dead Kea4 while leaving healthy Kea6 untouched.
	if _, dhcpErr := d.applyServicesReconcile(cfg); dhcpErr != nil {
		t.Fatalf("same-config recovery commit: %v", dhcpErr)
	}
	if !sd.isActive(kea4Svc19385) || sd.countCall("restart "+kea4Svc19385) != 1 {
		t.Fatalf("dead kea4 not recovered on same-config commit: active=%v calls=%v", sd.isActive(kea4Svc19385), sd.snapshotCalls())
	}
	if sd.countCall("restart "+kea6Svc19385) != 0 {
		t.Fatalf("healthy unchanged kea6 was restarted unnecessarily: calls=%v", sd.snapshotCalls())
	}
	genAfterSame := mgr.AppliedGeneration(4)
	if genAfterSame == 0 {
		t.Fatal("AppliedGeneration(4) did not advance after same-config recovery")
	}

	// Crash again, then recover with a corrective config change.
	sd.setActive(kea4Svc19385, false)
	sd.resetCalls()
	cfgFixed := clusterDHCPDualStackConfig19385(0, "10.0.61.220")
	if _, dhcpErr := d.applyServicesReconcile(cfgFixed); dhcpErr != nil {
		t.Fatalf("corrective recovery commit: %v", dhcpErr)
	}
	if !sd.isActive(kea4Svc19385) || sd.countCall("restart "+kea4Svc19385) != 1 {
		t.Fatalf("dead kea4 not recovered on corrective commit: active=%v calls=%v", sd.isActive(kea4Svc19385), sd.snapshotCalls())
	}
	raw4, err := os.ReadFile(conf4)
	if err != nil || !strings.Contains(string(raw4), "10.0.61.220") {
		t.Fatalf("kea4 config not updated by corrective commit: err=%v raw=%q", err, string(raw4))
	}
	if mgr.AppliedGeneration(4) <= genAfterSame {
		t.Fatalf("AppliedGeneration(4) did not advance on corrective commit: got %d <= %d", mgr.AppliedGeneration(4), genAfterSame)
	}
}

// TestClusterCommitStartsNodeLocalDHCPOnNeverMasterStandby19385 pins scenario
// (3) of #19385: a standby node that owns NO redundancy group (and may never
// observe an RG promotion edge) must still start an inactive Kea unit for its
// local node-local DHCP groups (!rgScoped[norm], #6520) while excluding both
// unowned RG interfaces and peer-slot interfaces (#16685).
func TestClusterCommitStartsNodeLocalDHCPOnNeverMasterStandby19385(t *testing.T) {
	sd := newFakeSystemd19385(nil)
	// Node 1 is STANDBY for RG1 (no mastered RGs at all).
	d, _, conf4, conf6 := newClusterDHCPCommitDaemon19385(t, 1, nil, sd)

	cfg := clusterDHCPDualStackConfig19385(1, "10.0.61.200")
	cfg.Interfaces.Interfaces["fxp0"] = &config.InterfaceConfig{
		Name: "fxp0",
		Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, Addresses: []string{"192.168.99.2/24"}},
		},
	}
	cfg.Interfaces.Interfaces["ge-0/0/5"] = &config.InterfaceConfig{
		Name: "ge-0/0/5",
		Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, Addresses: []string{"10.0.95.1/24"}},
		},
	}
	cfg.System.DHCPServer.DHCPLocalServer.Groups["mgmt-local"] = &config.DHCPServerGroup{
		Name:       "mgmt-local",
		Interfaces: []string{"fxp0.0"},
		Pools: []*config.DHCPPool{{
			Name:      "mgmt-p",
			Subnet:    "192.168.99.0/24",
			RangeLow:  "192.168.99.10",
			RangeHigh: "192.168.99.20",
		}},
	}
	cfg.System.DHCPServer.DHCPLocalServer.Groups["peer-slot-only"] = &config.DHCPServerGroup{
		Name:       "peer-slot-only",
		Interfaces: []string{"ge-0/0/5.0"},
		Pools: []*config.DHCPPool{{
			Name:      "peer-p",
			Subnet:    "10.0.95.0/24",
			RangeLow:  "10.0.95.10",
			RangeHigh: "10.0.95.20",
		}},
	}

	if _, dhcpErr := d.applyServicesReconcile(cfg); dhcpErr != nil {
		t.Fatalf("standby node-local cluster commit failed: %v", dhcpErr)
	}
	if !sd.isActive(kea4Svc19385) || sd.countCall("restart "+kea4Svc19385) != 1 {
		t.Fatalf("node-local v4 DHCP stayed dark on never-master standby: active=%v calls=%v",
			sd.isActive(kea4Svc19385), sd.snapshotCalls())
	}
	// v6 only had RG1 (unowned on standby), so kea6 must remain stopped.
	if sd.isActive(kea6Svc19385) || sd.countCall("restart "+kea6Svc19385) != 0 {
		t.Fatalf("unowned RG-only v6 must stay stopped on standby: active=%v calls=%v",
			sd.isActive(kea6Svc19385), sd.snapshotCalls())
	}
	if _, err := os.Stat(conf6); !os.IsNotExist(err) {
		t.Fatalf("unowned v6 config should not exist on standby: %v", err)
	}
	raw4, err := os.ReadFile(conf4)
	if err != nil {
		t.Fatalf("read kea4 conf: %v", err)
	}
	text4 := string(raw4)
	if !strings.Contains(text4, "fxp0") {
		t.Fatalf("standby kea4 conf missing local interface fxp0: %s", text4)
	}
	if strings.Contains(text4, "ge-7-0-1") || strings.Contains(text4, "ge-0-0-1") || strings.Contains(text4, "ge-0-0-5") {
		t.Fatalf("standby kea4 conf leaked unowned RG or peer-slot interface: %s", text4)
	}
}

// TestClusterCommitNonOwnerStandbyRGOnlyStaysStopped19385 is the non-owner
// negative control for #19385: a standby node with ONLY RG-scoped DHCP groups
// derives desired == nil and must never start Kea — and must stop any stale
// active Kea unit via clearFamilyLocked.
func TestClusterCommitNonOwnerStandbyRGOnlyStaysStopped19385(t *testing.T) {
	t.Run("inactive standby stays stopped with zero systemctl calls", func(t *testing.T) {
		sd := newFakeSystemd19385(nil)
		d, mgr, conf4, conf6 := newClusterDHCPCommitDaemon19385(t, 1, nil, sd)
		cfg := clusterDHCPDualStackConfig19385(1, "10.0.61.200")

		if _, dhcpErr := d.applyServicesReconcile(cfg); dhcpErr != nil {
			t.Fatalf("standby commit failed: %v", dhcpErr)
		}
		if sd.isActive(kea4Svc19385) || sd.isActive(kea6Svc19385) || len(sd.snapshotCalls()) != 0 {
			t.Fatalf("non-owner standby must stay stopped with zero systemctl calls; active=%v calls=%v",
				sd.active, sd.snapshotCalls())
		}
		for _, p := range []string{conf4, conf6} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("non-owner standby must not leave config %s behind", p)
			}
		}
		_, scopes4, _ := mgr.LeaseAuthorityResult(4)
		for _, sc := range scopes4 {
			if sc.Served {
				t.Fatalf("non-owner standby must not advertise Served=true: %+v", scopes4)
			}
		}
	})

	t.Run("stale active Kea on standby is stopped and cleared", func(t *testing.T) {
		sd := newFakeSystemd19385(map[string]bool{kea4Svc19385: true, kea6Svc19385: true})
		d, _, conf4, conf6 := newClusterDHCPCommitDaemon19385(t, 1, nil, sd)
		for _, p := range []string{conf4, conf6} {
			if err := os.WriteFile(p, []byte("{}"), 0640); err != nil {
				t.Fatal(err)
			}
		}
		cfg := clusterDHCPDualStackConfig19385(1, "10.0.61.200")

		if _, dhcpErr := d.applyServicesReconcile(cfg); dhcpErr != nil {
			t.Fatalf("standby clear commit failed: %v", dhcpErr)
		}
		if sd.isActive(kea4Svc19385) || sd.isActive(kea6Svc19385) {
			t.Fatalf("stale Kea units not stopped on non-owner standby: active=%v calls=%v",
				sd.active, sd.snapshotCalls())
		}
		if sd.countCall("restart "+kea4Svc19385) != 0 || sd.countCall("restart "+kea6Svc19385) != 0 {
			t.Fatalf("non-owner standby must never restart Kea: calls=%v", sd.snapshotCalls())
		}
		if sd.countCall("stop "+kea4Svc19385) != 1 || sd.countCall("stop "+kea6Svc19385) != 1 {
			t.Fatalf("expected one stop per stale active unit: calls=%v", sd.snapshotCalls())
		}
		for _, p := range []string{conf4, conf6} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("stale config %s was not removed", p)
			}
		}
	})
}

// TestClusterCommitMixedFamilyOwnershipStartsOwnedClearsStandby19385 verifies
// active/active mixed-family ownership: node 0 masters RG1 (v4 only) and is
// standby for RG2 (v6 only) -> commit starts inactive kea4 and stops stale kea6.
func TestClusterCommitMixedFamilyOwnershipStartsOwnedClearsStandby19385(t *testing.T) {
	sd := newFakeSystemd19385(map[string]bool{kea6Svc19385: true})
	d, _, conf4, conf6 := newClusterDHCPCommitDaemon19385(t, 0, []int{1}, sd)
	if err := os.WriteFile(conf6, []byte("{}"), 0640); err != nil {
		t.Fatal(err)
	}
	cfg := clusterDHCPDualStackConfig19385(0, "10.0.61.200")
	cfg.Chassis.Cluster.RedundancyGroups = append(cfg.Chassis.Cluster.RedundancyGroups, &config.RedundancyGroup{ID: 2})
	cfg.Interfaces.Interfaces["reth2"] = &config.InterfaceConfig{
		Name:            "reth2",
		RedundancyGroup: 2,
		Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, Addresses: []string{"2001:db8:62::1/64"}},
		},
	}
	cfg.Interfaces.Interfaces["ge-0/0/2"] = &config.InterfaceConfig{Name: "ge-0/0/2", RedundantParent: "reth2"}
	cfg.System.DHCPServer.DHCPv6LocalServer.Groups["lan6"].Interfaces = []string{"reth2.0"}
	cfg.System.DHCPServer.DHCPv6LocalServer.Groups["lan6"].Pools[0].Subnet = "2001:db8:62::/64"
	cfg.System.DHCPServer.DHCPv6LocalServer.Groups["lan6"].Pools[0].RangeLow = "2001:db8:62::100"
	cfg.System.DHCPServer.DHCPv6LocalServer.Groups["lan6"].Pools[0].RangeHigh = "2001:db8:62::200"

	if _, dhcpErr := d.applyServicesReconcile(cfg); dhcpErr != nil {
		t.Fatalf("mixed-family cluster commit failed: %v", dhcpErr)
	}
	if !sd.isActive(kea4Svc19385) || sd.countCall("restart "+kea4Svc19385) != 1 {
		t.Fatalf("owned RG1 v4 did not start: active=%v calls=%v", sd.isActive(kea4Svc19385), sd.snapshotCalls())
	}
	if sd.isActive(kea6Svc19385) || sd.countCall("stop "+kea6Svc19385) != 1 {
		t.Fatalf("standby RG2 v6 was not stopped: active=%v calls=%v", sd.isActive(kea6Svc19385), sd.snapshotCalls())
	}
	if _, err := os.Stat(conf4); err != nil {
		t.Fatalf("owned v4 conf missing: %v", err)
	}
	if _, err := os.Stat(conf6); !os.IsNotExist(err) {
		t.Fatalf("standby v6 conf not removed: %v", err)
	}
}
