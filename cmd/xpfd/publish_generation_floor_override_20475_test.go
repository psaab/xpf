package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/upgrade"
)

func TestGatePublishOnBinaryFloorOverride20475(t *testing.T) {
	dir := t.TempDir()
	floorPath := filepath.Join(dir, "binary-floor")
	if err := os.WriteFile(floorPath, []byte("1.2.3\n"), 0o644); err != nil {
		t.Fatalf("write floor: %v", err)
	}

	// Default (unset) and non-"1" values still fail closed.
	for _, val := range []string{"", "0", "true", "yes"} {
		t.Setenv(upgrade.BinaryFloorDowngradeOverrideEnv, val)
		if err := gatePublishOnBinaryFloor(floorPath, "1.2.2"); err == nil || !strings.Contains(err.Error(), "BELOW") {
			t.Fatalf("override=%q: below-floor publish must refuse, got: %v", val, err)
		}
	}

	// Exact "1" authorizes the deliberate below-floor publish.
	t.Setenv(upgrade.BinaryFloorDowngradeOverrideEnv, "1")
	if err := gatePublishOnBinaryFloor(floorPath, "1.2.2"); err != nil {
		t.Fatalf("override=1: below-floor publish must succeed, got: %v", err)
	}
	// Invalid/unorderable package metadata is still rejected before floor check.
	if err := gatePublishOnBinaryFloor(floorPath, ""); err == nil {
		t.Fatal("override=1: empty package version must still fail validation")
	}
}
