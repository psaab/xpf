package factoryreset

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #20171: factory reset must erase Tailscale machine, node, and disco private
// keys (node-identity.json and crash temps .node-identity-*.tmp) from every
// configured persistent state-dir outside the erased config root, preserve
// unrelated files and ephemeral/unconfigured paths, and fail closed on symlinks
// or verification failure.

func TestZeroizeErasesPersistentTailscaleIdentityFromActiveConfig20171(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	configDir := filepath.Join(root, "etc", "xpf")
	stateDir := filepath.Join(root, "var", "lib", "custom-tailscale")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(stateDir, "node-identity.json")
	tmpPath := filepath.Join(stateDir, ".node-identity-0123456789abcdef.tmp")
	unrelatedPath := filepath.Join(stateDir, "operator-notes.txt")
	if err := os.WriteFile(idPath, []byte(`{"machine_priv_hex":"aa","node_priv_hex":"bb","disco_priv_hex":"cc"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpPath, []byte(`{"machine_priv_hex":"aa"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelatedPath, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				StateDir: stateDir,
			},
		},
	}
	inv := ZeroizeLogInventoryFromConfig(cfg)
	if len(inv.TailscaleStateDirs) != 1 || inv.TailscaleStateDirs[0] != stateDir {
		t.Fatalf("ZeroizeLogInventoryFromConfig TailscaleStateDirs = %v, want [%s]", inv.TailscaleStateDirs, stateDir)
	}

	if err := PerformZeroizeWipeWithLogInventory(configDir, "xpf.conf", "", inv); err != nil {
		t.Fatalf("PerformZeroizeWipeWithLogInventory: %v", err)
	}
	if _, err := os.Lstat(idPath); !os.IsNotExist(err) {
		t.Fatalf("node-identity.json survived zeroize (err=%v)", err)
	}
	if _, err := os.Lstat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("crash temp .node-identity-*.tmp survived zeroize (err=%v)", err)
	}
	// Unrelated operator files inside the custom state-dir must stay intact.
	if _, err := os.Lstat(unrelatedPath); err != nil {
		t.Fatalf("unrelated file in state-dir was unexpectedly deleted: %v", err)
	}
}

func TestZeroizeDiscoversTailscaleStateDirFromOnDiskConfig20171(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	configDir := filepath.Join(root, "etc", "xpf")
	stateDir := filepath.Join(root, "srv", "ts-state")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(stateDir, "node-identity.json")
	if err := os.WriteFile(idPath, []byte(`{"machine_priv_hex":"11","node_priv_hex":"22","disco_priv_hex":"33"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	confText := "services {\n    tailscale {\n        state-dir " + stateDir + ";\n    }\n}\n"
	if err := os.WriteFile(filepath.Join(configDir, "xpf.conf"), []byte(confText), 0o600); err != nil {
		t.Fatal(err)
	}

	// PerformZeroizeWipe passes empty inventory: on-disk discovery must still
	// capture state-dir before wipeConfigDir deletes xpf.conf.
	if err := PerformZeroizeWipe(configDir, "xpf.conf", ""); err != nil {
		t.Fatalf("PerformZeroizeWipe: %v", err)
	}
	if _, err := os.Lstat(idPath); !os.IsNotExist(err) {
		t.Fatalf("node-identity.json survived on-disk config discovery zeroize (err=%v)", err)
	}
}

func TestZeroizeLeavesEphemeralAndUnconfiguredTailscalePathsUntouched20171(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	configDir := filepath.Join(root, "etc", "xpf")
	ephDir := filepath.Join(root, "var", "lib", "ephemeral-dir")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ephDir, 0o700); err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(ephDir, "node-identity.json")
	if err := os.WriteFile(idPath, []byte(`{"node_priv_hex":"keep"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				StateDir:  ephDir,
				Ephemeral: true,
			},
		},
	}
	inv := ZeroizeLogInventoryFromConfig(cfg)
	if len(inv.TailscaleStateDirs) != 0 {
		t.Fatalf("ephemeral config must not collect TailscaleStateDirs, got %v", inv.TailscaleStateDirs)
	}
	if err := PerformZeroizeWipeWithLogInventory(configDir, "xpf.conf", "", inv); err != nil {
		t.Fatalf("PerformZeroizeWipeWithLogInventory: %v", err)
	}
	if _, err := os.Lstat(idPath); err != nil {
		t.Fatalf("ephemeral state-dir file was unexpectedly removed: %v", err)
	}
}

func TestZeroizeTailscaleSymlinkReportsIncomplete20171(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	configDir := filepath.Join(root, "etc", "xpf")
	stateDir := filepath.Join(root, "var", "lib", "ts-link")
	targetFile := filepath.Join(root, "external-key.json")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, filepath.Join(stateDir, "node-identity.json")); err != nil {
		t.Fatal(err)
	}

	inv := ZeroizeLogInventory{TailscaleStateDirs: []string{stateDir}}
	err := PerformZeroizeWipeWithLogInventory(configDir, "xpf.conf", "", inv)
	if err == nil {
		t.Fatal("zeroize reported clean despite symlinked Tailscale node-identity.json")
	}
	var symErr *configstore.FactoryResetSymlinkError
	if !errors.As(err, &symErr) {
		t.Fatalf("expected FactoryResetSymlinkError, got %v", err)
	}
	if _, statErr := os.Stat(targetFile); statErr != nil {
		t.Fatalf("symlink target was touched: %v", statErr)
	}
}

func TestZeroizeTailscaleAncestorAndDirSymlinksAndUnsafePathsFailClosed20171(t *testing.T) {
	t.Run("live ancestor symlink", func(t *testing.T) {
		root := t.TempDir()
		restore := RedirectWipePathsForTesting(root)
		defer restore()

		configDir := filepath.Join(root, "etc", "xpf")
		realBase := filepath.Join(root, "real-base")
		realLeaf := filepath.Join(realBase, "ts")
		linkBase := filepath.Join(root, "link-base")
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realLeaf, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realLeaf, "node-identity.json"), []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realBase, linkBase); err != nil {
			t.Fatal(err)
		}

		stateDir := filepath.Join(linkBase, "ts")
		err := PerformZeroizeWipeWithLogInventory(configDir, "xpf.conf", "", ZeroizeLogInventory{
			TailscaleStateDirs: []string{stateDir},
		})
		if err == nil {
			t.Fatal("zeroize reported clean despite live ancestor symlink")
		}
		var symErr *configstore.FactoryResetSymlinkError
		if !errors.As(err, &symErr) {
			t.Fatalf("want FactoryResetSymlinkError, got %v", err)
		}
		if verr := wipeVerifyTailscaleStateDirs([]string{stateDir}); verr == nil {
			t.Fatal("final verification accepted live ancestor symlink")
		}
		if _, serr := os.Stat(filepath.Join(realLeaf, "node-identity.json")); serr != nil {
			t.Fatalf("identity through live ancestor symlink was touched: %v", serr)
		}
	})

	t.Run("dangling ancestor symlink", func(t *testing.T) {
		root := t.TempDir()
		restore := RedirectWipePathsForTesting(root)
		defer restore()

		configDir := filepath.Join(root, "etc", "xpf")
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			t.Fatal(err)
		}
		dangling := filepath.Join(root, "dangling-parent")
		if err := os.Symlink(filepath.Join(root, "nonexistent-target"), dangling); err != nil {
			t.Fatal(err)
		}

		stateDir := filepath.Join(dangling, "ts")
		err := PerformZeroizeWipeWithLogInventory(configDir, "xpf.conf", "", ZeroizeLogInventory{
			TailscaleStateDirs: []string{stateDir},
		})
		if err == nil {
			t.Fatal("zeroize treated dangling ancestor symlink ENOENT as clean")
		}
		var symErr *configstore.FactoryResetSymlinkError
		if !errors.As(err, &symErr) {
			t.Fatalf("want FactoryResetSymlinkError for dangling ancestor symlink, got %v", err)
		}
		if verr := wipeVerifyTailscaleStateDirs([]string{stateDir}); verr == nil {
			t.Fatal("final verification treated dangling ancestor symlink as absent/clean")
		}
	})

	t.Run("symlinked state-dir", func(t *testing.T) {
		root := t.TempDir()
		restore := RedirectWipePathsForTesting(root)
		defer restore()

		configDir := filepath.Join(root, "etc", "xpf")
		realDir := filepath.Join(root, "real-ts")
		linkDir := filepath.Join(root, "link-ts")
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, "node-identity.json"), []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}

		err := PerformZeroizeWipeWithLogInventory(configDir, "xpf.conf", "", ZeroizeLogInventory{
			TailscaleStateDirs: []string{linkDir},
		})
		if err == nil {
			t.Fatal("zeroize reported clean despite symlinked state-dir")
		}
		var symErr *configstore.FactoryResetSymlinkError
		if !errors.As(err, &symErr) {
			t.Fatalf("want FactoryResetSymlinkError for symlinked state-dir, got %v", err)
		}
		if _, serr := os.Stat(filepath.Join(realDir, "node-identity.json")); serr != nil {
			t.Fatalf("identity inside symlinked state-dir target was touched: %v", serr)
		}
	})

	t.Run("non-absolute and dotdot paths rejected before clean", func(t *testing.T) {
		root := t.TempDir()
		restore := RedirectWipePathsForTesting(root)
		defer restore()

		configDir := filepath.Join(root, "etc", "xpf")
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"relative/tailscale", filepath.Join(root, "a") + "/../ts"} {
			err := PerformZeroizeWipeWithLogInventory(configDir, "xpf.conf", "", ZeroizeLogInventory{
				TailscaleStateDirs: []string{bad},
			})
			if err == nil {
				t.Fatalf("zeroize accepted unsafe Tailscale state-dir %q", bad)
			}
			if verr := wipeVerifyTailscaleStateDirs([]string{bad}); verr == nil {
				t.Fatalf("final verification accepted unsafe Tailscale state-dir %q", bad)
			}
			// Verify ZeroizeLogInventoryFromConfig preserves raw ".." instead of cleaning it away.
			inv := ZeroizeLogInventoryFromConfig(&config.Config{
				Services: config.ServicesConfig{
					Tailscale: &config.TailscaleConfig{StateDir: bad},
				},
			})
			if len(inv.TailscaleStateDirs) != 1 || inv.TailscaleStateDirs[0] != bad {
				t.Fatalf("ZeroizeLogInventoryFromConfig mutated unsafe state-dir %q -> %v", bad, inv.TailscaleStateDirs)
			}
			if strings.Contains(bad, "..") && !hasDotDotSegment(inv.TailscaleStateDirs[0]) {
				t.Fatalf("raw '..' segment was collapsed from %q", bad)
			}
		}
	})
}

func TestZeroizeDiscoversInterfaceTailscaleStateDirFromConfigDB20171(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	configDir := filepath.Join(root, "etc", "xpf")
	stateDir := filepath.Join(root, "srv", "iface-ts-state")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(stateDir, "node-identity.json")
	if err := os.WriteFile(idPath, []byte(`{"machine_priv_hex":"aa","node_priv_hex":"bb","disco_priv_hex":"cc"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	confText := "interfaces {\n    ts0 {\n        tailscale {\n            state-dir " + stateDir + ";\n        }\n    }\n}\n"
	tree, parseErrs := config.NewParser(confText).Parse()
	if len(parseErrs) > 0 {
		t.Fatalf("parse interface tailscale config: %v", parseErrs)
	}
	db, err := configstore.NewDB(filepath.Join(configDir, ".configdb"))
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	if err := db.WriteActive(tree); err != nil {
		t.Fatalf("WriteActive: %v", err)
	}

	// No text xpf.conf and empty inventory: must discover interfaces ts0
	// tailscale state-dir directly from .configdb/active.json before wipe.
	if err := PerformZeroizeWipe(configDir, "xpf.conf", ""); err != nil {
		t.Fatalf("PerformZeroizeWipe: %v", err)
	}
	if _, err := os.Lstat(idPath); !os.IsNotExist(err) {
		t.Fatalf("interfaces tailscale node-identity.json survived .configdb discovery zeroize (err=%v)", err)
	}
}
