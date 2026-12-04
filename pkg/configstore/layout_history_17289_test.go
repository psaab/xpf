package configstore

import (
	"os"
	"path/filepath"
	"testing"
)

// TestHistoryArtifactNamesBothBootPredicatesParity_17289 pins #17289 (R4-Q27-03):
//   - Every artifact name listed in historyArtifactNames causes BOTH boot
//     predicates (Store.absentActiveHasRecoveryMarkers and
//     TransitGateOwnedOnDisk) to return true.
//   - Negative controls (empty .configdb, unknown file, master.key alone, and
//     the removed dead rollback.1.json name) cause BOTH predicates to return
//     false.
func TestHistoryArtifactNamesBothBootPredicatesParity_17289(t *testing.T) {
	if len(historyArtifactNames) == 0 {
		t.Fatal("historyArtifactNames must not be empty")
	}

	// Keep TransitGateOwnedOnDisk hermetic from host /var/lib/xpf state.
	origOwnership := TransitOwnershipRecordPath
	TransitOwnershipRecordPath = filepath.Join(t.TempDir(), "no-transit-ownership-record")
	t.Cleanup(func() { TransitOwnershipRecordPath = origOwnership })

	for _, name := range historyArtifactNames {
		t.Run("positive/"+name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "xpf.conf")
			s := newTestStoreAt(t, cfgPath)
			artifact := filepath.Join(dbDirFor(cfgPath), name)
			if err := os.WriteFile(artifact, []byte("{}\n"), 0o600); err != nil {
				t.Fatalf("seed %s: %v", artifact, err)
			}
			if !s.absentActiveHasRecoveryMarkers() {
				t.Errorf("absentActiveHasRecoveryMarkers() = false for %q, want true", name)
			}
			if !TransitGateOwnedOnDisk(cfgPath) {
				t.Errorf("TransitGateOwnedOnDisk() = false for %q, want true", name)
			}
		})
	}

	negatives := []struct {
		name     string
		filename string // empty => leave .configdb empty
	}{
		{name: "empty_configdb", filename: ""},
		{name: "unknown_file", filename: "unrelated-note.txt"},
		{name: "master_key_alone", filename: "master.key"},
		{name: "dead_rollback_json", filename: "rollback.1.json"},
	}
	for _, tc := range negatives {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "xpf.conf")
			s := newTestStoreAt(t, cfgPath)
			if tc.filename != "" {
				p := filepath.Join(dbDirFor(cfgPath), tc.filename)
				if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
					t.Fatalf("seed %s: %v", p, err)
				}
			}
			if s.absentActiveHasRecoveryMarkers() {
				t.Errorf("absentActiveHasRecoveryMarkers() = true for %q, want false", tc.filename)
			}
			if TransitGateOwnedOnDisk(cfgPath) {
				t.Errorf("TransitGateOwnedOnDisk() = true for %q, want false", tc.filename)
			}
		})
	}
}
