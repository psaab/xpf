package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

const (
	// Shared ${node} cluster config without /etc/xpf/node-id: daemon compiles
	// via the #15031 node0 fallback and constructs d.cluster.
	filelessNode0FallbackClusterText19402 = `
groups {
    node0 {
        chassis {
            cluster {
                cluster-id 1;
                node 0;
            }
        }
    }
    node1 {
        chassis {
            cluster {
                cluster-id 1;
                node 1;
            }
        }
    }
}
apply-groups "${node}";
`

	// Explicit per-node chassis cluster leaf without /etc/xpf/node-id.
	filelessExplicitNode1ClusterText19402 = `
chassis {
    cluster {
        cluster-id 2;
        node 1;
    }
}
`

	// Encrypted active config containing chassis cluster (requires master.key).
	filelessEncryptedClusterText19402 = `
system {
    master-password {
        pseudorandom-function hmac-sha256;
    }
}
chassis {
    cluster {
        cluster-id 3;
        node 0;
    }
}
`

	// Standalone config whose only chassis cluster stanza is inactive: must
	// compile with Chassis.Cluster == nil and allow standalone cuts.
	standaloneInactiveClusterText19402 = `
system {
    host-name standalone-cluster-lab;
}
inactive: chassis {
    cluster {
        cluster-id 1;
        node 0;
    }
}
`
)

func writeCommittedActiveConfig19402(t *testing.T, dbDir, text string) {
	t.Helper()
	tree, errs := config.NewParser(text).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse config fixture: %v", errs)
	}
	db, err := configstore.NewDB(dbDir)
	if err != nil {
		t.Fatalf("NewDB(%s): %v", dbDir, err)
	}
	if err := db.WriteActive(tree); err != nil {
		t.Fatalf("WriteActive(%s): %v", dbDir, err)
	}
}

func TestCheckClusterMembership_19402(t *testing.T) {
	t.Run("absent node-id and absent configdb is standalone and non-mutating", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")

		m, err := CheckClusterMembership(nodeID, dbDir)
		if err != nil {
			t.Fatalf("CheckClusterMembership: unexpected error: %v", err)
		}
		if m.Clustered {
			t.Fatalf("expected standalone, got clustered (%s)", m.Reason)
		}
		if _, serr := os.Stat(dbDir); !os.IsNotExist(serr) {
			t.Fatalf("read-only check created missing configdb dir %s (stat err=%v)", dbDir, serr)
		}
	})

	t.Run("absent node-id and empty configdb dir is standalone", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			t.Fatal(err)
		}

		m, err := CheckClusterMembership(nodeID, dbDir)
		if err != nil {
			t.Fatalf("CheckClusterMembership: unexpected error: %v", err)
		}
		if m.Clustered {
			t.Fatalf("expected standalone for empty configdb dir, got clustered (%s)", m.Reason)
		}
	})

	t.Run("standalone config with inactive chassis cluster is standalone", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		writeCommittedActiveConfig19402(t, dbDir, standaloneInactiveClusterText19402)

		m, err := CheckClusterMembership(nodeID, dbDir)
		if err != nil {
			t.Fatalf("CheckClusterMembership: unexpected error: %v", err)
		}
		if m.Clustered {
			t.Fatalf("inactive chassis cluster must classify standalone, got clustered (%s)", m.Reason)
		}
	})

	for _, tc := range []struct {
		name string
		text string
	}{
		{name: "file-less node0 fallback shared config", text: filelessNode0FallbackClusterText19402},
		{name: "file-less explicit chassis cluster node 1", text: filelessExplicitNode1ClusterText19402},
		{name: "file-less encrypted chassis cluster config", text: filelessEncryptedClusterText19402},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			nodeID := filepath.Join(root, "node-id")
			dbDir := filepath.Join(root, ".configdb")
			writeCommittedActiveConfig19402(t, dbDir, tc.text)

			m, err := CheckClusterMembership(nodeID, dbDir)
			if err != nil {
				t.Fatalf("CheckClusterMembership: unexpected error: %v", err)
			}
			if !m.Clustered {
				t.Fatalf("expected clustered for %s without node-id, got standalone", tc.name)
			}
			if !strings.Contains(m.Reason, "chassis cluster") {
				t.Errorf("reason %q does not identify committed chassis cluster config", m.Reason)
			}
		})
	}

	t.Run("encrypted config with missing master key fails closed", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		writeCommittedActiveConfig19402(t, dbDir, filelessEncryptedClusterText19402)
		if err := os.Remove(filepath.Join(dbDir, "master.key")); err != nil {
			t.Fatalf("remove master.key: %v", err)
		}

		m, err := CheckClusterMembership(nodeID, dbDir)
		if err == nil {
			t.Fatalf("expected fail-closed error with missing master.key, got (%+v, nil)", m)
		}
		if m.Clustered {
			t.Errorf("expected Clustered=false on indeterminate error, got true")
		}
	})

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{name: "corrupt json", payload: "{truncated"},
		{name: "null body", payload: "null"},
		{name: "unknown top-level key", payload: `{"bogus":{}}`},
		{name: "malformed envelope", payload: "#xpf-config-envelope v=\n{}"},
	} {
		t.Run("corrupt active.json fails closed: "+tc.name, func(t *testing.T) {
			root := t.TempDir()
			nodeID := filepath.Join(root, "node-id")
			dbDir := filepath.Join(root, ".configdb")
			mkfile(t, filepath.Join(dbDir, "active.json"), tc.payload)

			m, err := CheckClusterMembership(nodeID, dbDir)
			if err == nil {
				t.Fatalf("expected fail-closed error for %s, got (%+v, nil)", tc.name, m)
			}
		})
	}

	t.Run("symlinked configdb dir fails closed", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		realDir := filepath.Join(root, "real-configdb")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		dbLink := filepath.Join(root, ".configdb")
		if err := os.Symlink(realDir, dbLink); err != nil {
			t.Fatal(err)
		}

		if _, err := CheckClusterMembership(nodeID, dbLink); err == nil {
			t.Fatal("expected fail-closed error for symlinked configdb dir, got nil")
		}
	})
}

func TestClusterGate_FilelessClusteredRunRefusedBeforeStop_19402(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
	}{
		{name: "node0 fallback", text: filelessNode0FallbackClusterText19402},
		{name: "explicit node 1", text: filelessExplicitNode1ClusterText19402},
		{name: "encrypted cluster", text: filelessEncryptedClusterText19402},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := newFakeSystem(t, "2.0.0")
			r, cfg := testEnv(t, fs)
			seedInitialCurrent(t, r, cfg, "1.0.0")
			writeCommittedActiveConfig19402(t, cfg.ConfigDBDir, tc.text)

			if _, err := os.Stat(cfg.NodeIDPath); !os.IsNotExist(err) {
				t.Fatalf("precondition: node-id must be absent (err=%v)", err)
			}

			err := r.Run(Options{})
			if err == nil {
				t.Fatal("expected bare standalone Run on file-less cluster member to be refused, got nil")
			}
			if !strings.Contains(err.Error(), "refuse-standalone-cut-on-clustered-node") {
				t.Fatalf("error is not the clustered-node gate: %v", err)
			}
			if !strings.Contains(err.Error(), "--rolling") {
				t.Fatalf("clustered-node error must recommend --rolling: %v", err)
			}
			assertNoDestructiveCalls(t, fs)
			if !fs.unitRunning {
				t.Error("daemon was stopped despite file-less cluster refusal")
			}
			if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
				t.Error("journal persisted despite pre-lock clustered refusal")
			}
			if got := currentTarget(t, cfg); got != "1.0.0" {
				t.Errorf("current moved off 1.0.0: %q", got)
			}
		})
	}
}

func TestClusterGate_FilelessCorruptConfigDBRunFailsClosed_19402(t *testing.T) {
	fs := newFakeSystem(t, "2.0.0")
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")
	mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"), "{corrupt-not-json")

	err := r.Run(Options{})
	if err == nil {
		t.Fatal("expected bare Run with corrupt active.json to fail closed, got nil")
	}
	if !strings.Contains(err.Error(), "refuse-standalone-cut-indeterminate-cluster-membership") {
		t.Fatalf("error is not the indeterminate-membership gate: %v", err)
	}
	if !strings.Contains(err.Error(), "--rolling") {
		t.Fatalf("indeterminate error must recommend --rolling: %v", err)
	}
	assertNoDestructiveCalls(t, fs)
	if !fs.unitRunning {
		t.Error("daemon was stopped despite corrupt config DB fail-closed refusal")
	}
	if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
		t.Error("journal persisted despite indeterminate refusal")
	}
}

func TestClusterGate_FilelessClusteredRollbackRefusedBeforeStop_19402(t *testing.T) {
	for _, tc := range []struct {
		name      string
		setup     func(t *testing.T, dbDir string)
		wantMatch string
	}{
		{
			name: "node0 fallback clustered",
			setup: func(t *testing.T, dbDir string) {
				writeCommittedActiveConfig19402(t, dbDir, filelessNode0FallbackClusterText19402)
			},
			wantMatch: "refusing standalone rollback on clustered node",
		},
		{
			name: "explicit node 1 clustered",
			setup: func(t *testing.T, dbDir string) {
				writeCommittedActiveConfig19402(t, dbDir, filelessExplicitNode1ClusterText19402)
			},
			wantMatch: "refusing standalone rollback on clustered node",
		},
		{
			name: "corrupt config db fail closed",
			setup: func(t *testing.T, dbDir string) {
				mkfile(t, filepath.Join(dbDir, "active.json"), "{corrupt")
			},
			wantMatch: "refusing standalone rollback with indeterminate cluster membership",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
			tc.setup(t, fx.cfg.ConfigDBDir)

			if _, err := os.Stat(fx.cfg.NodeIDPath); !os.IsNotExist(err) {
				t.Fatalf("precondition: node-id must be absent (err=%v)", err)
			}

			err := fx.r.RollbackTo("", RollbackOptions{})
			if err == nil {
				t.Fatalf("expected standalone RollbackTo (%s) to be refused, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantMatch) {
				t.Fatalf("RollbackTo error = %v, want substring %q", err, tc.wantMatch)
			}
			if !strings.Contains(err.Error(), "--rollback --rolling") {
				t.Fatalf("RollbackTo error must direct to --rollback --rolling: %v", err)
			}
			assertNoDestructiveCalls(t, fx.fs)
			if !fx.fs.unitRunning {
				t.Error("daemon was stopped despite standalone rollback refusal")
			}
			if _, serr := os.Stat(fx.cfg.ConfigDBDir + ".old"); !os.IsNotExist(serr) {
				t.Error(".configdb.old created despite pre-STOP rollback refusal")
			}
			if _, serr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(serr) {
				t.Error("journal written despite pre-STOP rollback refusal")
			}
			if got := currentTarget(t, fx.cfg); got != "2.0.0" {
				t.Errorf("current moved off 2.0.0: %q", got)
			}
		})
	}
}

func TestClusterGate_FilelessClusteredRollingNotBlocked_19402(t *testing.T) {
	t.Run("rolling upgrade succeeds on file-less cluster member", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		writeCommittedActiveConfig19402(t, cfg.ConfigDBDir, filelessNode0FallbackClusterText19402)

		cl := &fakeCluster{peerAlive: true, synced: true, compatible: true, peerReady: true, drainAfter: 2}
		if err := runRollingWith(r, cl, fastRC()); err != nil {
			t.Fatalf("rolling cut on file-less cluster member must succeed: %v", err)
		}
		if got := currentTarget(t, cfg); got != "2.0.0" {
			t.Errorf("rolling cut did not flip to 2.0.0: current=%q", got)
		}
	})

	t.Run("coordinated rollback succeeds on file-less cluster member", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		writeCommittedActiveConfig19402(t, fx.cfg.ConfigDBDir, filelessNode0FallbackClusterText19402)

		if err := fx.r.RollbackTo("", RollbackOptions{ClusterCoordinated: true}); err != nil {
			t.Fatalf("coordinated rollback on file-less cluster member must succeed: %v", err)
		}
		if got := currentTarget(t, fx.cfg); got != "1.0.0" {
			t.Errorf("coordinated rollback did not flip to 1.0.0: current=%q", got)
		}
	})

	t.Run("standalone with inactive chassis cluster still cuts over", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		writeCommittedActiveConfig19402(t, cfg.ConfigDBDir, standaloneInactiveClusterText19402)

		if err := r.Run(Options{}); err != nil {
			t.Fatalf("standalone node with inactive chassis cluster must proceed: %v", err)
		}
		if got := currentTarget(t, cfg); got != "2.0.0" {
			t.Errorf("standalone cut did not flip to 2.0.0: current=%q", got)
		}
	})

	t.Run("post-STOP resume with clustered pre-STOP snapshot still refuses", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		snapDir := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
		writeCommittedActiveConfig19402(t, snapDir, filelessNode0FallbackClusterText19402)
		mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"),
			"#xpf-config-envelope v=99 writer=future ast=1 min-reader=99 rollback-fmt=1\n{}")
		j := &Journal{
			State:           StateFlipped,
			TargetVersion:   "2.0.0",
			PreviousVersion: "1.0.0",
			DBSnapshotPath:  snapDir,
		}
		if err := r.saveJournal(j); err != nil {
			t.Fatal(err)
		}

		err := r.Run(Options{})
		if err == nil || !strings.Contains(err.Error(), "refuse-standalone-cut-on-clustered-node") {
			t.Fatalf("post-STOP resume with clustered snapshot: err = %v, want clustered-node refusal", err)
		}
		assertNoDestructiveCalls(t, fs)
	})

	t.Run("post-STOP resume with missing, empty, or unconfined snapshot fails closed", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mkSnap func(t *testing.T, cfg Config) string
		}{
			{
				name: "missing snapshot dir",
				mkSnap: func(t *testing.T, cfg Config) string {
					return filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
				},
			},
			{
				name: "empty snapshot dir without active.json",
				mkSnap: func(t *testing.T, cfg Config) string {
					d := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
					if err := os.MkdirAll(d, 0o700); err != nil {
						t.Fatal(err)
					}
					return d
				},
			},
			{
				name: "unconfined snapshot outside VersionsDir",
				mkSnap: func(t *testing.T, cfg Config) string {
					d := filepath.Join(t.TempDir(), ".2.0.0.dbsnap")
					writeCommittedActiveConfig19402(t, d, standaloneInactiveClusterText19402)
					return d
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fs := newFakeSystem(t, "2.0.0")
				r, cfg := testEnv(t, fs)
				seedInitialCurrent(t, r, cfg, "1.0.0")
				mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"),
					"#xpf-config-envelope v=99 writer=future ast=1 min-reader=99 rollback-fmt=1\n{}")
				j := &Journal{
					State:           StateFlipped,
					TargetVersion:   "2.0.0",
					PreviousVersion: "1.0.0",
					DBSnapshotPath:  tc.mkSnap(t, cfg),
				}
				if err := r.saveJournal(j); err != nil {
					t.Fatal(err)
				}
				err := r.Run(Options{})
				if err == nil || !strings.Contains(err.Error(), "refuse-standalone-cut-indeterminate-cluster-membership") {
					t.Fatalf("%s: err = %v, want indeterminate fail-closed refusal", tc.name, err)
				}
				assertNoDestructiveCalls(t, fs)
			})
		}
	})

	t.Run("post-STOP resume never bypasses symlinked live ConfigDBDir", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		snapDir := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
		writeCommittedActiveConfig19402(t, snapDir, standaloneInactiveClusterText19402)
		realDir := filepath.Join(t.TempDir(), "real-db")
		writeCommittedActiveConfig19402(t, realDir, standaloneInactiveClusterText19402)
		if err := os.RemoveAll(cfg.ConfigDBDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, cfg.ConfigDBDir); err != nil {
			t.Fatal(err)
		}
		j := &Journal{
			State:           StateFlipped,
			TargetVersion:   "2.0.0",
			PreviousVersion: "1.0.0",
			DBSnapshotPath:  snapDir,
		}
		if err := r.saveJournal(j); err != nil {
			t.Fatal(err)
		}
		err := r.Run(Options{})
		if err == nil || !strings.Contains(err.Error(), "refuse-standalone-cut-indeterminate-cluster-membership") {
			t.Fatalf("symlinked live ConfigDBDir err = %v, want indeterminate refusal", err)
		}
		assertNoDestructiveCalls(t, fs)
	})

	t.Run("post-STOP standalone resume with future live envelope succeeds via pre-STOP snapshot", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		snapDir := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
		writeCommittedActiveConfig19402(t, snapDir, standaloneInactiveClusterText19402)
		mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"),
			"#xpf-config-envelope v=99 writer=future ast=1 min-reader=99 rollback-fmt=1\n{}")
		j := &Journal{
			State:           StateFlipped,
			TargetVersion:   "2.0.0",
			PreviousVersion: "1.0.0",
			DBSnapshotPath:  snapDir,
		}
		if err := r.saveJournal(j); err != nil {
			t.Fatal(err)
		}
		m, err := r.CheckClusterMembership()
		if err != nil {
			t.Fatalf("standalone post-STOP resume CheckClusterMembership: unexpected error: %v", err)
		}
		if m.Clustered {
			t.Fatalf("standalone post-STOP resume classified clustered: %+v", m)
		}
	})

	t.Run("mid-swap DB restore crash with absent live ConfigDBDir consults snapshot and refuses clustered", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		snapDir := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
		writeCommittedActiveConfig19402(t, snapDir, filelessNode0FallbackClusterText19402)
		// Simulate crash between os.Rename(ConfigDBDir, .old) and os.Rename(.restore.partial, ConfigDBDir).
		if err := os.Rename(cfg.ConfigDBDir, cfg.ConfigDBDir+".old"); err != nil {
			t.Fatal(err)
		}
		j := &Journal{
			State:           StateRollingBack,
			TargetVersion:   "2.0.0",
			PreviousVersion: "1.0.0",
			DBSnapshotPath:  snapDir,
		}
		if err := r.saveJournal(j); err != nil {
			t.Fatal(err)
		}
		err := r.Run(Options{})
		if err == nil || !strings.Contains(err.Error(), "refuse-standalone-cut-on-clustered-node") {
			t.Fatalf("mid-swap Run err = %v, want clustered-node refusal", err)
		}
		rbErr := r.RollbackTo("", RollbackOptions{})
		if rbErr == nil || !strings.Contains(rbErr.Error(), "refusing standalone rollback on clustered node") {
			t.Fatalf("mid-swap RollbackTo err = %v, want clustered-node refusal", rbErr)
		}
		assertNoDestructiveCalls(t, fs)
	})

	t.Run("absent active.json with surviving #10297 history marker fails closed", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		if err := os.Remove(filepath.Join(cfg.ConfigDBDir, "active.json")); err != nil {
			t.Fatal(err)
		}
		mkfile(t, filepath.Join(cfg.ConfigDBDir, "confirm.json"), "{}\n")

		err := r.Run(Options{})
		if err == nil || !strings.Contains(err.Error(), "refuse-standalone-cut-indeterminate-cluster-membership") ||
			!strings.Contains(err.Error(), "#10297") {
			t.Fatalf("absent active.json with confirm.json err = %v, want #10297 fail-closed refusal", err)
		}
		assertNoDestructiveCalls(t, fs)
	})

	t.Run("future live envelope v=99 fails closed without mislabeling as malformed, and standalone rollback live=v1 snap=v99 hits skew gate", func(t *testing.T) {
		fs := newFakeSystem(t, "2.0.0")
		r, cfg := testEnv(t, fs)
		seedInitialCurrent(t, r, cfg, "1.0.0")
		mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"),
			"#xpf-config-envelope v=99 writer=future ast=1 min-reader=99 rollback-fmt=1 committed=1\n{}")

		err := r.Run(Options{})
		if err == nil || !strings.Contains(err.Error(), "refuse-standalone-cut-indeterminate-cluster-membership") {
			t.Fatalf("future live envelope Run err = %v, want indeterminate refusal", err)
		}
		if strings.Contains(err.Error(), "malformed live config DB envelope") {
			t.Fatalf("future live envelope must not be mislabeled as malformed: %v", err)
		}
		assertNoDestructiveCalls(t, fs)

		// Standalone rollback with readable v=1 live DB and v=99 snapshot still hits skew gate.
		skew := "#xpf-config-envelope v=99 writer=9.9.9 ast=1 min-reader=99 rollback-fmt=1 committed=1\n"
		fx := setupRollback(t, "2.0.0", "1.0.0", skew)
		mkfile(t, fx.liveActive, rollbackV1Snap+`{"Children":[{"Keys":["system","host-name","live"]}]}`)
		rbErr := fx.r.RollbackTo("", RollbackOptions{})
		if rbErr == nil || !strings.Contains(rbErr.Error(), "99") || !strings.Contains(rbErr.Error(), "exceeds target reader") {
			t.Fatalf("standalone rollback live=v1 snap=v99 err = %v, want snapshot skew refusal", rbErr)
		}
		assertNoDestructiveCalls(t, fx.fs)

		// Standalone rollback with v=99 live DB fails closed at #19402 cluster gate pre-STOP.
		fx2 := setupRollback(t, "2.0.0", "1.0.0", skew)
		rbErr2 := fx2.r.RollbackTo("", RollbackOptions{})
		if rbErr2 == nil || !strings.Contains(rbErr2.Error(), "indeterminate cluster membership") {
			t.Fatalf("standalone rollback live=v99 err = %v, want indeterminate cluster membership refusal", rbErr2)
		}
		assertNoDestructiveCalls(t, fx2.fs)
	})
}
