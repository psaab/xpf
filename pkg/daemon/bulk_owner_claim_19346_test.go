package daemon

import (
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type hookExporterDP19346 struct {
	dataplane.RuntimeDataPlane
	exporter *hookExporter19346
}

func (d *hookExporterDP19346) ExportOwnerRGSessionsPagedStream(rgIDs []int, sink dpuserspace.OwnerRGExportPageSink) (dpuserspace.ProcessStatus, int, error) {
	return d.exporter.ExportOwnerRGSessionsPagedStream(rgIDs, sink)
}

type hookExporter19346 struct {
	onExport func(rgIDs []int)
	gotRGIDs []int
	deltas   []dpuserspace.SessionDeltaInfo
}

func (e *hookExporter19346) ExportOwnerRGSessionsPagedStream(rgIDs []int, sink dpuserspace.OwnerRGExportPageSink) (dpuserspace.ProcessStatus, int, error) {
	e.gotRGIDs = append([]int(nil), rgIDs...)
	if e.onExport != nil {
		e.onExport(rgIDs)
	}
	if len(e.deltas) > 0 {
		if err := sink.OnOwnerRGExportPage(append([]dpuserspace.SessionDeltaInfo(nil), e.deltas...)); err != nil {
			return dpuserspace.ProcessStatus{}, 0, err
		}
	}
	return dpuserspace.ProcessStatus{}, len(e.deltas), nil
}

// TestUserspaceBulkSnapshotCarriesOwnerRGClaim19346 verifies that
// userspaceBulkSnapshotWithConfig attaches HasOwnerRGClaim=true and the exact
// exported owner-RG set to BulkSnapshot — including an explicit empty claim
// when the sender owns 0 RGs (#6031 + #19346).
func TestUserspaceBulkSnapshotCarriesOwnerRGClaim19346(t *testing.T) {
	d, ss, cfg := snapshot6031Daemon()

	emptyExp := &recordingExporter{}
	snapEmpty, err := d.userspaceBulkSnapshotWithConfig(emptyExp, ss, cfg, nil)
	if err != nil {
		t.Fatalf("empty owned-RG snapshot error = %v", err)
	}
	if !snapEmpty.HasOwnerRGClaim || len(snapEmpty.OwnerRGIDs) != 0 {
		t.Fatalf("#19346: empty owned-RG snapshot = (HasOwnerRGClaim=%v, OwnerRGIDs=%v), want (true, [])",
			snapEmpty.HasOwnerRGClaim, snapEmpty.OwnerRGIDs)
	}

	ownedExp := &recordingExporter{deltas: []dpuserspace.SessionDeltaInfo{transitDelta6031(39906)}}
	snapOwned, err := d.userspaceBulkSnapshotWithConfig(ownedExp, ss, cfg, []int{1, 4})
	if err != nil {
		t.Fatalf("owned-RG snapshot error = %v", err)
	}
	if !snapOwned.HasOwnerRGClaim || len(snapOwned.OwnerRGIDs) != 2 || snapOwned.OwnerRGIDs[0] != 1 || snapOwned.OwnerRGIDs[1] != 4 {
		t.Fatalf("#19346: owned-RG snapshot = (HasOwnerRGClaim=%v, OwnerRGIDs=%v), want (true, [1 4])",
			snapOwned.HasOwnerRGClaim, snapOwned.OwnerRGIDs)
	}
}

// TestUserspaceBulkSnapshotDropsRGOnMidExportDemotion19346 drives the real
// Daemon.userspaceBulkSnapshot() entry point: when RG 1 demotes (or flips away
// and back, advancing mastershipGen) while ExportOwnerRGSessionsPagedStream is
// running, RG 1 is dropped from snap.OwnerRGIDs so BulkStart never claims an RG
// whose ownership moved mid-export.
func TestUserspaceBulkSnapshotDropsRGOnMidExportDemotion19346(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range []string{
		"chassis cluster cluster-id 1",
		"chassis cluster node 0",
		"chassis cluster redundancy-group 0 node 0 priority 200",
		"chassis cluster redundancy-group 0 node 1 priority 100",
		"chassis cluster redundancy-group 1 node 0 priority 200",
		"chassis cluster redundancy-group 1 node 1 priority 100",
		"chassis cluster authentication-key test-cluster-psk-19346",
		"chassis cluster no-private-rg-election",
		"security zones security-zone lan",
		"security zones security-zone wan",
	} {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("set %q: %v", line, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	cfg := store.ActiveConfig()

	mgr := cluster.NewManager(0, 1)
	t.Cleanup(mgr.Stop)
	mgr.UpdateConfig(cfg.Chassis.Cluster)
	mgr.SetGroupStateForTesting(0, cluster.StatePrimary)
	mgr.SetGroupStateForTesting(1, cluster.StatePrimary)

	ss := &cluster.SessionSync{
		IsPrimaryFn:      func() bool { return mgr.IsLocalPrimary(0) },
		IsPrimaryForRGFn: func(rgID int) bool { return mgr.IsLocalPrimary(rgID) },
	}
	exporter := &hookExporter19346{
		onExport: func([]int) {
			// Demote RG 1 mid-export while RG 0 remains primary.
			mgr.SetGroupStateForTesting(1, cluster.StateSecondary)
		},
	}
	d := &Daemon{
		cluster:     mgr,
		store:       store,
		sessionSync: ss,
	}
	d.setDataplane(&hookExporterDP19346{exporter: exporter})

	snap, err := d.userspaceBulkSnapshot()
	if err != nil {
		t.Fatalf("userspaceBulkSnapshot() error = %v", err)
	}
	if len(exporter.gotRGIDs) != 2 {
		t.Fatalf("precondition: exporter received RGs %v, want [0 1]", exporter.gotRGIDs)
	}
	if !snap.HasOwnerRGClaim {
		t.Fatal("#19346: HasOwnerRGClaim must remain true after dropping unstable RG")
	}
	if len(snap.OwnerRGIDs) != 1 || snap.OwnerRGIDs[0] != 0 {
		t.Fatalf("#19346: post-demotion OwnerRGIDs = %v, want [0] (RG 1 dropped after mid-export demotion)", snap.OwnerRGIDs)
	}

	// Flip-away and flip-back mid-export (same endpoint state Primary, bumped
	// mastershipGen): RG 1 must STILL be dropped from the claim.
	mgr.SetGroupStateForTesting(1, cluster.StatePrimary)
	exporter.onExport = func([]int) {
		mgr.SetGroupStateForTesting(1, cluster.StateSecondary)
		mgr.SetGroupStateForTesting(1, cluster.StatePrimary)
	}
	snap2, err := d.userspaceBulkSnapshot()
	if err != nil {
		t.Fatalf("userspaceBulkSnapshot() (flip-back) error = %v", err)
	}
	if len(snap2.OwnerRGIDs) != 1 || snap2.OwnerRGIDs[0] != 0 {
		t.Fatalf("#19346: flip-away/flip-back OwnerRGIDs = %v, want [0] (generation bump must drop RG 1)", snap2.OwnerRGIDs)
	}
}
