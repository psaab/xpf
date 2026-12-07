package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/upgrade"
)

func writeActiveConfigForClusterTest19402(t *testing.T, dbDir, text string) {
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

func newTestRunnerForClusterCheck19402(t *testing.T, root, nodeID, dbDir string) *upgrade.Runner {
	t.Helper()
	r, err := upgrade.NewRunner(upgrade.Config{
		VersionsDir: filepath.Join(root, "versions"),
		ConfigDBDir: dbDir,
		JournalPath: filepath.Join(root, "versions", "upgrade.state"),
		NodeIDPath:  nodeID,
		Sys:         upgrade.NewSystem("xpfd"),
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return r
}

func writeTestJournal19402(t *testing.T, journalPath string, j upgrade.Journal) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(journalPath), 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journalPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestClassifyCommand_CheckCluster_19402(t *testing.T) {
	if got := classifyCommand([]string{"xpfd", "check-cluster"}); got != cmdCheckCluster {
		t.Fatalf("classifyCommand(check-cluster) = %d, want cmdCheckCluster (%d)", got, cmdCheckCluster)
	}
}

func TestRunCheckClusterSubcommand_19402(t *testing.T) {
	t.Run("standalone absent db", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		var stdout, stderr bytes.Buffer

		rc := runCheckClusterSubcommand([]string{
			"--node-id-file", nodeID,
			"--configdb-dir", dbDir,
		}, &stdout, &stderr)
		if rc != 0 {
			t.Fatalf("rc = %d, want 0 (stdout=%q stderr=%q)", rc, stdout.String(), stderr.String())
		}
		if strings.TrimSpace(stdout.String()) != "standalone" {
			t.Fatalf("stdout = %q, want standalone", stdout.String())
		}
		if _, err := os.Stat(dbDir); !os.IsNotExist(err) {
			t.Fatalf("check-cluster created missing configdb dir %s", dbDir)
		}
	})

	t.Run("node-id present", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		if err := os.WriteFile(nodeID, []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer

		rc := runCheckClusterSubcommand([]string{
			"--node-id-file", nodeID,
			"--configdb-dir", dbDir,
		}, &stdout, &stderr)
		if rc != exitCodeClustered {
			t.Fatalf("rc = %d, want %d (stdout=%q stderr=%q)", rc, exitCodeClustered, stdout.String(), stderr.String())
		}
		if !strings.HasPrefix(stdout.String(), "clustered: ") {
			t.Fatalf("stdout = %q, want 'clustered: ...'", stdout.String())
		}
	})

	t.Run("file-less node0 fallback cluster config", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		writeActiveConfigForClusterTest19402(t, dbDir, `
groups {
    node0 {
        chassis {
            cluster {
                cluster-id 1;
                node 0;
            }
        }
    }
}
apply-groups "${node}";
`)
		var stdout, stderr bytes.Buffer

		rc := runCheckClusterSubcommand([]string{
			"--node-id-file", nodeID,
			"--configdb-dir", dbDir,
		}, &stdout, &stderr)
		if rc != exitCodeClustered {
			t.Fatalf("rc = %d, want %d (stdout=%q stderr=%q)", rc, exitCodeClustered, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "chassis cluster") {
			t.Fatalf("stdout = %q, want chassis cluster reason", stdout.String())
		}
	})

	t.Run("corrupt configdb fails closed with rc 1", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dbDir, "active.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer

		rc := runCheckClusterSubcommand([]string{
			"--node-id-file", nodeID,
			"--configdb-dir", dbDir,
		}, &stdout, &stderr)
		if rc != 1 {
			t.Fatalf("rc = %d, want 1 (stdout=%q stderr=%q)", rc, stdout.String(), stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("corrupt DB must emit nothing on stdout, got %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "check-cluster:") {
			t.Fatalf("stderr = %q, want check-cluster diagnostic", stderr.String())
		}
	})

	t.Run("unexpected positional args return rc 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rc := runCheckClusterSubcommand([]string{"extra"}, &stdout, &stderr)
		if rc != 2 {
			t.Fatalf("rc = %d, want 2", rc)
		}
	})
}

func TestCheckStandaloneUpgradeAllowed_19402(t *testing.T) {
	t.Run("file-less clustered config refused with rolling guidance", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		writeActiveConfigForClusterTest19402(t, dbDir, `
chassis {
    cluster {
        cluster-id 1;
        node 1;
    }
}
`)
		r := newTestRunnerForClusterCheck19402(t, root, nodeID, dbDir)
		err := checkStandaloneUpgradeAllowed(r)
		if err == nil {
			t.Fatal("expected bare standalone upgrade on file-less cluster member to be refused")
		}
		if !strings.Contains(err.Error(), "chassis cluster") || !strings.Contains(err.Error(), "--rolling") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("corrupt configdb fails closed", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dbDir, "active.json"), []byte("null"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := newTestRunnerForClusterCheck19402(t, root, nodeID, dbDir)
		err := checkStandaloneUpgradeAllowed(r)
		if err == nil {
			t.Fatal("expected corrupt config DB to fail closed")
		}
		if !strings.Contains(err.Error(), "cannot determine cluster membership") || !strings.Contains(err.Error(), "--rolling") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("standalone config allowed", func(t *testing.T) {
		root := t.TempDir()
		nodeID := filepath.Join(root, "node-id")
		dbDir := filepath.Join(root, ".configdb")
		writeActiveConfigForClusterTest19402(t, dbDir, `
system {
    host-name standalone-box;
}
`)
		r := newTestRunnerForClusterCheck19402(t, root, nodeID, dbDir)
		if err := checkStandaloneUpgradeAllowed(r); err != nil {
			t.Fatalf("standalone config must be allowed: %v", err)
		}
	})

	for _, state := range []upgrade.State{upgrade.StateFlipped, upgrade.StateRollingBack} {
		t.Run("post-STOP journal "+string(state)+" with too-new live DB allows standalone snapshot and refuses clustered snapshot", func(t *testing.T) {
			// Standalone pre-STOP snapshot -> allowed so crash recovery is never stranded.
			root := t.TempDir()
			nodeID := filepath.Join(root, "node-id")
			dbDir := filepath.Join(root, ".configdb")
			if err := os.MkdirAll(dbDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dbDir, "active.json"),
				[]byte("#xpf-config-envelope v=99 writer=future ast=1 min-reader=99 rollback-fmt=1 committed=1\n{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			snapDir := filepath.Join(root, "versions", ".2.0.0.dbsnap")
			writeActiveConfigForClusterTest19402(t, snapDir, "system { host-name standalone-box; }\n")
			writeTestJournal19402(t, filepath.Join(root, "versions", "upgrade.state"), upgrade.Journal{
				State:           state,
				TargetVersion:   "2.0.0",
				PreviousVersion: "1.0.0",
				DBSnapshotPath:  snapDir,
			})
			r := newTestRunnerForClusterCheck19402(t, root, nodeID, dbDir)
			if err := checkStandaloneUpgradeAllowed(r); err != nil {
				t.Fatalf("post-STOP %s standalone crash recovery must be allowed by CLI gate: %v", state, err)
			}

			// Clustered pre-STOP snapshot -> refused even on post-STOP journal.
			writeActiveConfigForClusterTest19402(t, snapDir, "chassis { cluster { cluster-id 1; node 0; } }\n")
			err := checkStandaloneUpgradeAllowed(r)
			if err == nil || !strings.Contains(err.Error(), "chassis cluster") || !strings.Contains(err.Error(), "--rolling") {
				t.Fatalf("post-STOP %s clustered snapshot must be refused, got: %v", state, err)
			}
		})
	}
}

func TestDefaultUpgradeControlSocket_ReadOnlyNoMutate_19402(t *testing.T) {
	dbDir := filepath.Join(t.TempDir(), ".configdb")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tmpFile := filepath.Join(dbDir, ".active.json.tmp-19402")
	if err := os.WriteFile(tmpFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	_ = defaultUpgradeControlSocket(dbDir)

	fi, err := os.Stat(dbDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o755 {
		t.Fatalf("defaultUpgradeControlSocket mutated dir mode to %04o, want 0755", got)
	}
	if _, err := os.Stat(tmpFile); err != nil {
		t.Fatalf("defaultUpgradeControlSocket swept temp file: %v", err)
	}
}
