package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckClusterMembershipFailsClosedOnRollbackSlot20332 verifies that a
// file-less cluster member with absent node-id and absent active.json but a
// surviving numbered text rollback slot (`xpf.conf.1`) fails closed instead of
// classifying as standalone (#20332).
func TestCheckClusterMembershipFailsClosedOnRollbackSlot20332(t *testing.T) {
	root := t.TempDir()
	nodeIDPath := filepath.Join(root, "cluster-node-id")
	dbDir := filepath.Join(root, ".configdb")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir .configdb: %v", err)
	}

	// Control: genuinely fresh host with no node-id, no active.json, and no
	// rollback slots classifies as standalone.
	mem, err := CheckClusterMembership(nodeIDPath, dbDir)
	if err != nil {
		t.Fatalf("fresh CheckClusterMembership: %v", err)
	}
	if mem.Clustered {
		t.Fatalf("fresh host classified as clustered: %+v", mem)
	}

	// Surviving xpf.conf.1 with absent active.json must fail closed (#10297/#20332).
	if err := os.WriteFile(filepath.Join(root, "xpf.conf.1"), []byte("chassis { cluster { cluster-id 1; } }\n"), 0o600); err != nil {
		t.Fatalf("write xpf.conf.1: %v", err)
	}
	if _, err := CheckClusterMembership(nodeIDPath, dbDir); err == nil {
		t.Fatal("CheckClusterMembership classified absent-active + xpf.conf.1 as standalone; want fail-closed error")
	} else if !strings.Contains(err.Error(), "history/recovery markers") {
		t.Fatalf("unexpected error: %v", err)
	}
}
