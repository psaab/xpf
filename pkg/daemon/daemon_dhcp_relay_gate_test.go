package daemon

import (
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #2456: the DHCP-relay master-state gate. On a shared client segment both the
// cluster MASTER and the BACKUP node receive the client broadcast; only the
// MASTER for the relay interface's redundancy group may forward it upstream.
// These tests cover the daemon-side gate (relayMasterGateOpen) and its
// interface→RG resolver (relayInterfaceRG).

func TestRelayInterfaceRG(t *testing.T) {
	cfg := &config.Config{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"reth0":    {Name: "reth0", RedundancyGroup: 1},
		"reth1":    {Name: "reth1", RedundancyGroup: 2},
		"ge-0/0/3": {Name: "ge-0/0/3", RedundancyGroup: 0}, // non-HA
	}
	cases := []struct {
		iface string
		want  int
	}{
		{"reth0.0", 1},    // unit suffix stripped → base reth0 → RG 1
		{"reth0", 1},      // bare base name
		{"reth1.5", 2},    // VLAN unit
		{"ge-0/0/3.0", 0}, // non-RG interface
		{"unknown.0", 0},  // not in config
	}
	for _, tc := range cases {
		if got := relayInterfaceRG(cfg, tc.iface); got != tc.want {
			t.Errorf("relayInterfaceRG(%q) = %d, want %d", tc.iface, got, tc.want)
		}
	}
	// nil config and nil interface table are both safe (→ 0).
	if got := relayInterfaceRG(nil, "reth0.0"); got != 0 {
		t.Errorf("relayInterfaceRG(nil,...) = %d, want 0", got)
	}
}

// TestRelayMasterGateStandaloneAlwaysRelays: no cluster manager → standalone →
// gate always open (relay every request), without touching the store.
func TestRelayMasterGateStandaloneAlwaysRelays(t *testing.T) {
	d := &Daemon{rgStates: make(map[int]*rgStateMachine)}
	if !d.relayMasterGateOpen("reth0.0") {
		t.Fatal("standalone node must always relay (gate open)")
	}
}

// gateTestDaemon builds a cluster-mode Daemon whose active config maps reth0 to
// RG 1 and reth1 to RG 2, with a relay group on reth0.0. It is the substrate
// for the master/backup branch tests.
func gateTestDaemon(t *testing.T) *Daemon {
	t.Helper()
	dir := t.TempDir()
	s, err := configstore.New(filepath.Join(dir, "xpf.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadSet(
		"set interfaces reth0 redundant-ether-options redundancy-group 1\n" +
			"set interfaces reth0 unit 0 family inet address 10.0.61.1/24\n" +
			"set interfaces reth1 redundant-ether-options redundancy-group 2\n" +
			"set interfaces ge-0/0/3 unit 0 family inet address 10.0.30.1/24\n" +
			"set forwarding-options dhcp-relay server-group sg 192.0.2.1\n" +
			"set forwarding-options dhcp-relay group g active-server-group sg\n" +
			"set forwarding-options dhcp-relay group g interface reth0.0\n",
	); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return &Daemon{
		store:    s,
		rgStates: make(map[int]*rgStateMachine),
		cluster:  cluster.NewManager(0, 1),
	}
}

// TestRelayMasterGateMasterRelays: cluster MASTER for the relay interface's RG
// (reth0 → RG 1) → gate open.
func TestRelayMasterGateMasterRelays(t *testing.T) {
	d := gateTestDaemon(t)
	// All VRRP instances MASTER for RG 1 → rg active. isRethMasterState reads
	// AllVRRPMaster; with no per-instance entries SetCluster(true) drives
	// active via the cluster-primary path used by the other HA gates.
	d.getOrCreateRGState(1).SetVRRP("reth0", true)
	if !d.relayMasterGateOpen("reth0.0") {
		t.Fatal("MASTER for the relay RG must relay (gate open)")
	}
}

// TestRelayMasterGateBackupDrops: cluster BACKUP for the relay interface's RG
// → gate closed (drop, do not duplicate-relay).
func TestRelayMasterGateBackupDrops(t *testing.T) {
	d := gateTestDaemon(t)
	d.getOrCreateRGState(1).SetVRRP("reth0", false) // BACKUP for RG 1
	if d.relayMasterGateOpen("reth0.0") {
		t.Fatal("BACKUP for the relay RG must NOT relay (gate closed)")
	}
}

// TestRelayMasterGateFailoverReevaluates: the gate is re-read live, so a node
// that transitions BACKUP→MASTER for the relay RG starts relaying with no
// restart (mirrors the established per-RG gate re-evaluation).
func TestRelayMasterGateFailoverReevaluates(t *testing.T) {
	d := gateTestDaemon(t)
	d.getOrCreateRGState(1).SetVRRP("reth0", false)
	if d.relayMasterGateOpen("reth0.0") {
		t.Fatal("pre-failover BACKUP must have gate closed")
	}
	// Failover: become MASTER for RG 1.
	d.getOrCreateRGState(1).SetVRRP("reth0", true)
	if !d.relayMasterGateOpen("reth0.0") {
		t.Fatal("post-failover MASTER must have gate open (live re-eval, no restart)")
	}
}

// TestRelayMasterGateNonRGInterfaceRelays: a relay on a non-RG-owned interface
// (RG 0) is not a duplicate-relay hazard → always relays, even in cluster mode.
func TestRelayMasterGateNonRGInterfaceRelays(t *testing.T) {
	d := gateTestDaemon(t)
	// This node is BACKUP for RG 1, but ge-0/0/3 is not RG-owned.
	d.getOrCreateRGState(1).SetVRRP("reth0", false)
	if !d.relayMasterGateOpen("ge-0/0/3.0") {
		t.Fatal("non-RG-owned relay interface must always relay")
	}
}

// gateClusterTestDaemon builds a cluster-mode Daemon with an explicit chassis
// cluster stanza (plus extraClusterSet mode flags). When configureClusterMgr is
// true, the cluster.Manager is loaded with the compiled ClusterConfig so
// LocalGroupPrimary tracks RG 1 live.
func gateClusterTestDaemon(t *testing.T, extraClusterSet string, configureClusterMgr bool) *Daemon {
	t.Helper()
	dir := t.TempDir()
	s, err := configstore.New(filepath.Join(dir, "xpf.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadSet(
		"set chassis cluster cluster-id 1\n" +
			"set chassis cluster authentication-key test-cluster-psk-19212\n" +
			"set chassis cluster control-interface em0\n" +
			"set chassis cluster peer-address 10.99.0.2\n" +
			"set interfaces em0 unit 0 family inet address 10.99.0.1/24\n" +
			"set chassis cluster reth-count 2\n" +
			"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
			"set chassis cluster redundancy-group 1 node 1 priority 100\n" +
			"set chassis cluster redundancy-group 2 node 0 priority 100\n" +
			"set chassis cluster redundancy-group 2 node 1 priority 200\n" +
			extraClusterSet +
			"set interfaces reth0 redundant-ether-options redundancy-group 1\n" +
			"set interfaces reth0 unit 0 family inet address 10.0.61.1/24\n" +
			"set interfaces reth1 redundant-ether-options redundancy-group 2\n" +
			"set interfaces reth1 unit 0 family inet address 10.0.62.1/24\n" +
			"set interfaces ge-0/0/3 unit 0 family inet address 10.0.30.1/24\n" +
			"set forwarding-options dhcp-relay server-group sg 192.0.2.1\n" +
			"set forwarding-options dhcp-relay group g active-server-group sg\n" +
			"set forwarding-options dhcp-relay group g interface reth0.0\n",
	); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	cm := cluster.NewManager(0, 1)
	if configureClusterMgr {
		cm.UpdateConfig(s.ActiveConfig().Chassis.Cluster)
	}
	return &Daemon{
		store:    s,
		rgStates: make(map[int]*rgStateMachine),
		cluster:  cm,
	}
}

// #19212: in default private-RG-election mode (UsesRethVRRP() == false), zero
// RETH VRRP instances exist on either node. relayMasterGateOpen must track
// cluster RG primaryship (and respect kernel-upgrade holds) instead of reading
// AllVRRPMaster() which is permanently false with an empty VRRP map.
func TestRelayMasterGatePrivateRGElectionZeroVRRP_19212(t *testing.T) {
	t.Run("rgStateMachine Reconcile with empty VRRP map", func(t *testing.T) {
		d := gateClusterTestDaemon(t, "", false)
		cc := d.store.ActiveConfig().Chassis.Cluster
		if cc == nil || cc.RethOwnershipMode() != config.RethPrivateRG || cc.UsesRethVRRP() {
			t.Fatalf("expected default RethPrivateRG (!UsesRethVRRP), got cc=%+v", cc)
		}

		// Initial unknown/inactive state fails closed.
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("initial inactive RG must keep relay gate closed")
		}

		// Periodic reconcile feeds empty VRRP map in private-RG-election mode.
		s := d.getOrCreateRGState(1)
		s.Reconcile(true, map[string]bool{})
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("primary RG with zero VRRP instances must open relay gate")
		}

		// Demotion to secondary closes the gate.
		s.Reconcile(false, map[string]bool{})
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("secondary RG with zero VRRP instances must close relay gate")
		}

		// Failover back to primary re-opens the gate live.
		s.Reconcile(true, map[string]bool{})
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("post-failover primary RG must open relay gate")
		}

		// Mirrored rgStateMachine kernel-upgrade hold blocks relay.
		s.SetKernelUpgradeHold(true)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("rgStateMachine kernel-upgrade hold must close relay gate")
		}
		s.SetKernelUpgradeHold(false)
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("clearing rgStateMachine kernel-upgrade hold must re-open relay gate")
		}

		// Cluster-level kernel-upgrade hold blocks relay even before mirror sync.
		d.cluster.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("cluster kernel-upgrade hold must close relay gate")
		}
		d.cluster.ClearKernelUpgradeHold()
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("clearing cluster kernel-upgrade hold must re-open relay gate")
		}
	})

	t.Run("live cluster manager primary secondary failover and hold", func(t *testing.T) {
		d := gateClusterTestDaemon(t, "", true)
		// Initial StateSecondary -> gate closed.
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("secondary cluster RG must keep relay gate closed")
		}
		// Non-RG interface always relays even when RG 1 is secondary.
		if !d.relayMasterGateOpen("ge-0/0/3.0") {
			t.Fatal("non-RG interface must always relay")
		}

		// Promote RG 1 to primary with zero VRRP instances; RG 2 stays secondary.
		d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("primary cluster RG must open relay gate with zero VRRP instances")
		}
		if d.relayMasterGateOpen("reth1.0") {
			t.Fatal("secondary RG 2 interface must remain closed while RG 1 is primary")
		}

		// Demote to secondary and secondary-hold -> gate closed.
		d.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("secondary cluster RG must close relay gate")
		}
		d.cluster.SetGroupStateForTesting(1, cluster.StateSecondaryHold)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("secondary-hold cluster RG must close relay gate")
		}

		// Failover back to primary -> gate opens.
		d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("failover to primary cluster RG must open relay gate")
		}

		// RG-level kernel-upgrade hold closes gate even if cluster state is primary.
		d.getOrCreateRGState(1).SetKernelUpgradeHold(true)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("mirrored RG kernel-upgrade hold must close relay gate")
		}
		d.getOrCreateRGState(1).SetKernelUpgradeHold(false)
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("clearing mirrored RG kernel-upgrade hold must re-open relay gate")
		}

		// Cluster SetKernelUpgradeHold demotes + holds -> gate closed.
		d.cluster.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("cluster SetKernelUpgradeHold must close relay gate")
		}
	})
}

// #19212: explicit no-reth-vrrp (RethDirectNoVRRP) also has UsesRethVRRP()==false
// and zero VRRP instances, so it must gate on cluster RG ownership identically.
func TestRelayMasterGateNoRethVRRPZeroVRRP_19212(t *testing.T) {
	noRethSet := "set chassis cluster no-private-rg-election\nset chassis cluster no-reth-vrrp\n"

	t.Run("rgStateMachine Reconcile with empty VRRP map", func(t *testing.T) {
		d := gateClusterTestDaemon(t, noRethSet, false)
		cc := d.store.ActiveConfig().Chassis.Cluster
		if cc == nil || cc.RethOwnershipMode() != config.RethDirectNoVRRP || cc.UsesRethVRRP() {
			t.Fatalf("expected RethDirectNoVRRP (!UsesRethVRRP), got cc=%+v", cc)
		}

		s := d.getOrCreateRGState(1)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("initial inactive RG must keep relay gate closed")
		}
		s.Reconcile(true, map[string]bool{})
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("no-reth-vrrp primary RG must open relay gate")
		}
		s.Reconcile(false, map[string]bool{})
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("no-reth-vrrp secondary RG must close relay gate")
		}
	})

	t.Run("live cluster manager primary secondary and hold", func(t *testing.T) {
		d := gateClusterTestDaemon(t, noRethSet, true)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("no-reth-vrrp secondary cluster RG must keep relay gate closed")
		}
		d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("no-reth-vrrp primary cluster RG must open relay gate")
		}
		d.cluster.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("no-reth-vrrp kernel-upgrade hold must close relay gate")
		}
	})
}

// #19212: explicit no-private-rg-election (legacy RethVRRP, UsesRethVRRP()==true)
// retains strict VRRP ownership gating via AllVRRPMaster().
func TestRelayMasterGateLegacyVRRPModePreserved_19212(t *testing.T) {
	legacySet := "set chassis cluster no-private-rg-election\n"
	d := gateClusterTestDaemon(t, legacySet, true)
	cc := d.store.ActiveConfig().Chassis.Cluster
	if cc == nil || cc.RethOwnershipMode() != config.RethVRRP || !cc.UsesRethVRRP() {
		t.Fatalf("expected legacy RethVRRP (UsesRethVRRP), got cc=%+v", cc)
	}

	// Even when cluster primary and Reconcile(true, {}), zero VRRP instances
	// must fail closed in legacy VRRP mode.
	d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)
	s := d.getOrCreateRGState(1)
	s.Reconcile(true, map[string]bool{})
	if d.relayMasterGateOpen("reth0.0") {
		t.Fatal("legacy VRRP mode with zero VRRP instances must fail closed")
	}

	// VRRP MASTER opens the gate; VRRP BACKUP closes it.
	s.SetVRRP("reth0", true)
	if !d.relayMasterGateOpen("reth0.0") {
		t.Fatal("legacy VRRP mode with VRRP MASTER must open relay gate")
	}
	s.SetVRRP("reth0", false)
	if d.relayMasterGateOpen("reth0.0") {
		t.Fatal("legacy VRRP mode with VRRP BACKUP must close relay gate")
	}
}

// #19212: relayMasterGateOpen runs per incoming DHCP packet and must remain
// strictly read-only on d.rgStates (never inserting ghost rgStateMachine
// entries for uninitialized, untracked, or negative RGs).
func TestRelayMasterGateReadOnlyLookupAndNegativeRG_19212(t *testing.T) {
	t.Run("rgOwnershipOwner with nil rgState opens without mutating rgStates", func(t *testing.T) {
		d := gateClusterTestDaemon(t, "", true)
		d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)
		if !d.relayMasterGateOpen("reth0.0") {
			t.Fatal("primary cluster RG with nil rgState must open relay gate")
		}
		if len(d.rgStates) != 0 {
			t.Fatalf("relayMasterGateOpen mutated d.rgStates: len=%d, want 0", len(d.rgStates))
		}
	})

	t.Run("rgOwnershipUnknown with nil rgState closes without mutating rgStates", func(t *testing.T) {
		d := gateClusterTestDaemon(t, "", false)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("untracked cluster RG with nil rgState must keep relay gate closed")
		}
		if len(d.rgStates) != 0 {
			t.Fatalf("relayMasterGateOpen mutated d.rgStates: len=%d, want 0", len(d.rgStates))
		}
	})

	t.Run("legacy VRRP with nil rgState closes without mutating rgStates", func(t *testing.T) {
		d := gateClusterTestDaemon(t, "set chassis cluster no-private-rg-election\n", true)
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("legacy VRRP mode with nil rgState must keep relay gate closed")
		}
		if len(d.rgStates) != 0 {
			t.Fatalf("relayMasterGateOpen mutated d.rgStates: len=%d, want 0", len(d.rgStates))
		}
	})

	t.Run("negative RG fails closed without mutating rgStates", func(t *testing.T) {
		d := gateClusterTestDaemon(t, "", true)
		cfg := d.store.ActiveConfig()
		cfg.Interfaces.Interfaces["reth0"].RedundancyGroup = -1
		if rg, owned := d.relayRefRGIndexFor(cfg).Lookup("reth0.0"); !owned || rg != -1 {
			t.Fatalf("precondition: Lookup(reth0.0) = (%d, %v), want (-1, true)", rg, owned)
		}
		if d.relayMasterGateOpen("reth0.0") {
			t.Fatal("negative RG must fail closed")
		}
		if len(d.rgStates) != 0 {
			t.Fatalf("negative RG lookup mutated d.rgStates: len=%d, want 0", len(d.rgStates))
		}
	})
}
