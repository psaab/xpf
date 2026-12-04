package configstore

import "github.com/psaab/xpf/pkg/config"

// compileTreeStrict is the test-facing wrapper over
// compileTreeStrictWithPackedTailGate18771 with packed-tail gate disabled and
// no prior active config (current nil).
func compileTreeStrict(tree *config.ConfigTree, nodeID int) (*config.Config, error) {
	return compileTreeStrictWithPackedTailGate18771(tree, nodeID, false)
}
