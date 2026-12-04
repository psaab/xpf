package configstore

import "path/filepath"

// configDBDirName is the single source of truth for the config DB directory
// name under the configuration root (#17289). Every non-test path builder in
// pkg/configstore derives the DB directory via dbDirFor or dbDirIn rather than
// repeating this literal.
const configDBDirName = ".configdb"

// defaultRollbackHistoryMax is the fixed numbered rollback-slot retention
// shared by Store construction (New) and read-only boot probes
// (TransitGateOwnedOnDisk) so their slot bounds cannot drift (#17289).
const defaultRollbackHistoryMax = 50

// dbDirIn returns the config DB directory inside configDir.
func dbDirIn(configDir string) string {
	return filepath.Join(configDir, configDBDirName)
}

// dbDirFor returns the config DB directory alongside configFile.
func dbDirFor(configFile string) string {
	return dbDirIn(filepath.Dir(configFile))
}

// historyArtifactNames is the single source of truth for .configdb artifact
// filenames that prove this store previously persisted configuration history
// even when active.json is absent (#17289). Both boot predicates
// (Store.absentActiveHasRecoveryMarkers and TransitGateOwnedOnDisk) consult
// this list via isHistoryArtifactName.
//
// Deliberately excluded:
//   - master.key: encrypted first-boot persistence creates it before the first
//     active write, so a failed first write must not brick genuine bootstrap.
//   - rollback.*.json: dead DB rollback slot names removed in #13469 (no build
//     ever wrote them in production).
//   - rollback-meta.json, unshared.json, first-commit-hostauth-closeout.json:
//     auxiliary sidecars (metadata paired with numbered text slots, HA unshared
//     alarm mark, and uncommitted first-commit host-auth cleanup record) that
//     do not independently stand in for committed config history.
var historyArtifactNames = []string{
	"confirm.json",
	firstCommitTeardownMarkerBase,
	apiAuthMigrationStagingFilename,
}

// isHistoryArtifactName reports whether name is one of the canonical .configdb
// history/recovery markers in historyArtifactNames.
func isHistoryArtifactName(name string) bool {
	for _, want := range historyArtifactNames {
		if name == want {
			return true
		}
	}
	return false
}
