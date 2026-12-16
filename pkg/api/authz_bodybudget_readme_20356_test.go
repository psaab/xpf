package api

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
)

// TestBodyBudgetREADMETierParity_20356 pins the pkg/api/README.md body-tier
// ladder description against mutationBodyTierCeilings so the README cannot
// drift back to claiming a live tier row is absent (#20356).
func TestBodyBudgetREADMETierParity_20356(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read pkg/api/README.md: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "It is gone; the unlisted-permission fallback") {
		t.Fatalf("pkg/api/README.md still claims the PermControl tier row is gone")
	}

	const mib = 1024 * 1024
	for perm, ceiling := range mutationBodyTierCeilings {
		name := authz.PermissionName(perm)
		if name == "configure" {
			name = "config"
		}
		if name == "maintenance" {
			name = "maint"
		}
		want := fmt.Sprintf("%s %d MiB", name, ceiling/mib)
		if !strings.Contains(text, want) {
			t.Errorf("pkg/api/README.md missing body-tier entry %q for permission %q", want, authz.PermissionName(perm))
		}
	}
}
