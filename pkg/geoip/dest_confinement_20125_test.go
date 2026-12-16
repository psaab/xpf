package geoip

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAutoUpdateDestinationConfinement20125 verifies that auto-update refuses
// destinations escaping StateDir (including direct outside paths, traversal,
// and symlinked leaf/ancestor escapes) before any network request or
// filesystem mutation occurs (#20125).
func TestAutoUpdateDestinationConfinement20125(t *testing.T) {
	stateDir := t.TempDir()
	outsideDir := t.TempDir()
	sentinel := filepath.Join(outsideDir, "sentinel")
	const sentinelBody = "untouched-host-file"
	if err := os.WriteFile(sentinel, []byte(sentinelBody), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	symlinkLeaf := filepath.Join(stateDir, "link-leaf.mmdb")
	if err := os.Symlink(sentinel, symlinkLeaf); err != nil {
		t.Fatalf("symlink leaf: %v", err)
	}
	symlinkSubdir := filepath.Join(stateDir, "link-sub")
	if err := os.Symlink(outsideDir, symlinkSubdir); err != nil {
		t.Fatalf("symlink subdir: %v", err)
	}
	danglingSubdir := filepath.Join(stateDir, "dangling-sub")
	if err := os.Symlink(filepath.Join(outsideDir, "does-not-exist-yet"), danglingSubdir); err != nil {
		t.Fatalf("dangling symlink subdir: %v", err)
	}

	cases := []struct {
		name string
		dest string
	}{
		{"outside_absolute_path", sentinel},
		{"dotdot_escape", stateDir + "/../" + filepath.Base(outsideDir) + "/sentinel"},
		{"symlink_dotdot_escape", stateDir + "/link-sub/../" + filepath.Base(outsideDir) + "/sentinel"},
		{"symlink_leaf_escape", symlinkLeaf},
		{"symlink_subdir_escape", filepath.Join(symlinkSubdir, "sentinel")},
		{"dangling_symlink_ancestor", filepath.Join(danglingSubdir, "country.mmdb")},
		{"relative_path", "country.mmdb"},
		{"trailing_slash_symlink", symlinkSubdir + "/"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewManager(nil)
			t.Cleanup(mgr.Close)

			cfg := ManagerConfig{
				StateDir:      stateDir,
				CountryDBPath: tc.dest,
				AutoUpdate:    true,
				Provider:      ProviderCustom,
				URL:           "https://geo.example.com/country.mmdb",
				Interval:      time.Hour,
			}
			isConfinementErr := func(err error) bool {
				if err == nil {
					return false
				}
				msg := err.Error()
				return strings.Contains(msg, "escapes state directory") ||
					strings.Contains(msg, "symlink") ||
					strings.Contains(msg, "traversal") ||
					strings.Contains(msg, "absolute path") ||
					strings.Contains(msg, "trailing slash")
			}
			err := mgr.ApplyConfig(cfg)
			if !isConfinementErr(err) {
				t.Fatalf("ApplyConfig(%s) = %v, want confinement/symlink/traversal rejection", tc.name, err)
			}
			rerr := mgr.RefreshNow(context.Background())
			if !isConfinementErr(rerr) {
				t.Fatalf("RefreshNow(%s) = %v, want confinement/symlink/traversal rejection", tc.name, rerr)
			}

			// Sentinel file must remain byte-for-byte untouched.
			got, rErr := os.ReadFile(sentinel)
			if rErr != nil {
				t.Fatalf("read sentinel: %v", rErr)
			}
			if string(got) != sentinelBody {
				t.Fatalf("sentinel was mutated: got %q, want %q", string(got), sentinelBody)
			}
		})
	}
}
