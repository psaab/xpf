package dataplane

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// #19095: parent-directory and ancestor hardening for the per-boot RSS hash
// key store. Both reads and atomic writes walk top-down from rssBootKeyRootDir
// ("/" in production) via openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),
// fstat-validate every ancestor and the final parent dir, and run all file
// operations relative to the verified dirfd.

// Capture the compiled-in default before TestMain redirects rssBootKeyRootDir
// to its throwaway directory.
var rssBootKeyCompiledRootDir = rssBootKeyRootDir

// rssTestDirRoot creates an isolated tempdir and points rssBootKeyRootDir at
// it for the test's lifetime. NOT safe with t.Parallel().
func rssTestDirRoot(t *testing.T) (base, bootPath string) {
	t.Helper()
	base = t.TempDir()
	origRoot := rssBootKeyRootDir
	rssBootKeyRootDir = base
	t.Cleanup(func() { rssBootKeyRootDir = origRoot })
	bootPath = filepath.Join(base, "boot_id")
	if err := os.WriteFile(bootPath, []byte(strings.ToUpper(rssTestBootA)+"\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	return base, bootPath
}

func rssAssertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("unexpected temp file left in %s: %s", dir, e.Name())
		}
	}
}

func rssSeedKeyFile(t *testing.T, dir, bootID string, fill byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "rss-hash-key")
	if err := writeRSSBootKeyFile(keyPath, bootID, rssTestKey(fill)); err != nil {
		t.Fatalf("seed key file %s: %v", keyPath, err)
	}
	return keyPath
}

func TestRSSBootKeyRootDirDefaultsToRoot19095(t *testing.T) {
	if rssBootKeyCompiledRootDir != "/" {
		t.Fatalf("compiled-in rssBootKeyRootDir = %q, want \"/\"", rssBootKeyCompiledRootDir)
	}
}

func TestRSSBootKeyDirTrustDecision19095(t *testing.T) {
	const selfUID = 1000
	for _, tc := range []struct {
		name    string
		st      *unix.Stat_t
		wantSub string
	}{
		{"root-owned 0750 is trusted", &unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o750}, ""},
		{"root-owned 0755 is trusted", &unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o755}, ""},
		{"own-uid 0700 is trusted", &unix.Stat_t{Uid: selfUID, Mode: unix.S_IFDIR | 0o700}, ""},
		{"own-uid 0750 is trusted", &unix.Stat_t{Uid: selfUID, Mode: unix.S_IFDIR | 0o750}, ""},
		{"nil stat is refused", nil, "missing stat metadata"},
		{"non-directory is refused", &unix.Stat_t{Uid: 0, Mode: unix.S_IFREG | 0o600}, "not a directory"},
		{"foreign owner is refused", &unix.Stat_t{Uid: 65534, Mode: unix.S_IFDIR | 0o750}, "owned by uid 65534"},
		{"group-writable 0770 is refused even for root", &unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o770}, "0770"},
		{"group-writable 0775 is refused", &unix.Stat_t{Uid: selfUID, Mode: unix.S_IFDIR | 0o775}, "0775"},
		{"world-writable 0777 is refused", &unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o777}, "0777"},
		{"world-writable 0757 is refused", &unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o757}, "0757"},
		{"sticky world-writable 1777 immediate parent is refused", &unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | unix.S_ISVTX | 0o777}, "1777"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := rssBootKeyDirTrustError("/run/xpf", tc.st, selfUID)
			if tc.wantSub == "" {
				if err != nil {
					t.Fatalf("rssBootKeyDirTrustError = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("rssBootKeyDirTrustError = nil, want refusal containing %q", tc.wantSub)
			}
			if !errors.Is(err, errUntrustedRSSBootKeyDir) {
				t.Fatalf("err %v does not wrap errUntrustedRSSBootKeyDir", err)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestRSSBootKeyAncestorTrustDecision19095(t *testing.T) {
	const selfUID = 1000
	const selfGID = 1000
	for _, tc := range []struct {
		name    string
		st      *unix.Stat_t
		wantSub string
	}{
		{"root 0755 ancestor is trusted", &unix.Stat_t{Uid: 0, Gid: 0, Mode: unix.S_IFDIR | 0o755}, ""},
		{"own-uid 0700 ancestor is trusted", &unix.Stat_t{Uid: selfUID, Gid: selfGID, Mode: unix.S_IFDIR | 0o700}, ""},
		{"sticky world-writable root /tmp is trusted", &unix.Stat_t{Uid: 0, Gid: 0, Mode: unix.S_IFDIR | unix.S_ISVTX | 0o777}, ""},
		{"root-group writable ancestor is trusted", &unix.Stat_t{Uid: 0, Gid: 0, Mode: unix.S_IFDIR | 0o770}, ""},
		{"own-group writable ancestor is trusted", &unix.Stat_t{Uid: selfUID, Gid: selfGID, Mode: unix.S_IFDIR | 0o770}, ""},
		{"sticky foreign-group writable root-owned ancestor is trusted", &unix.Stat_t{Uid: 0, Gid: 4242, Mode: unix.S_IFDIR | unix.S_ISVTX | 0o770}, ""},
		{"nil stat is refused", nil, "missing stat metadata"},
		{"non-directory ancestor is refused", &unix.Stat_t{Uid: 0, Gid: 0, Mode: unix.S_IFREG | 0o755}, "not a directory"},
		{"foreign-owned 0755 ancestor is refused", &unix.Stat_t{Uid: 65534, Gid: 0, Mode: unix.S_IFDIR | 0o755}, "owned by uid 65534"},
		{"foreign-owned sticky 1777 ancestor is refused", &unix.Stat_t{Uid: 65534, Gid: 0, Mode: unix.S_IFDIR | unix.S_ISVTX | 0o777}, "owned by uid 65534"},
		{"non-sticky world-writable ancestor is refused", &unix.Stat_t{Uid: 0, Gid: 0, Mode: unix.S_IFDIR | 0o777}, "world-writable without sticky bit"},
		{"non-sticky foreign-group writable ancestor is refused", &unix.Stat_t{Uid: 0, Gid: 4242, Mode: unix.S_IFDIR | 0o770}, "group-writable without sticky bit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := rssBootKeyAncestorTrustError("/run", tc.st, selfUID, selfGID)
			if tc.wantSub == "" {
				if err != nil {
					t.Fatalf("rssBootKeyAncestorTrustError = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("rssBootKeyAncestorTrustError = nil, want refusal containing %q", tc.wantSub)
			}
			if !errors.Is(err, errUntrustedRSSBootKeyDir) {
				t.Fatalf("err %v does not wrap errUntrustedRSSBootKeyDir", err)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestRSSBootKeyInvalidPathRejected19095(t *testing.T) {
	for _, bad := range []string{
		"",
		"rss-hash-key",
		"./rss-hash-key",
		"run/xpf/rss-hash-key",
		"/",
		".",
		"..",
		"/run/xpf/",
		"/run/xpf/.",
		"/run/xpf/..",
		"/run/link/../xpf/rss-hash-key",
		"/run/./xpf/rss-hash-key",
		"/run/xpf/key\x00bad",
	} {
		if _, err := readRSSBootKeyFile(bad, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) {
			t.Errorf("readRSSBootKeyFile(%q) = %v, want errUntrustedRSSBootKeyDir", bad, err)
		}
		if err := writeRSSBootKeyFile(bad, rssTestBootA, rssTestKey(0x11)); !errors.Is(err, errUntrustedRSSBootKeyDir) {
			t.Errorf("writeRSSBootKeyFile(%q) = %v, want errUntrustedRSSBootKeyDir", bad, err)
		}
	}
}

func TestRSSBootKeyRefusesSymlinkParent19095(t *testing.T) {
	t.Run("symlink to safe directory refused on read and write", func(t *testing.T) {
		base, bootPath := rssTestDirRoot(t)
		safeDir := filepath.Join(base, "safe")
		realKeyPath := rssSeedKeyFile(t, safeDir, rssTestBootA, 0x11)
		origBytes, err := os.ReadFile(realKeyPath)
		if err != nil {
			t.Fatal(err)
		}

		linkParent := filepath.Join(base, "link-xpf")
		if err := os.Symlink(safeDir, linkParent); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(linkParent, "rss-hash-key")

		if _, err := readRSSBootKeyFile(keyPath, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) || (!errors.Is(err, unix.ENOTDIR) && !errors.Is(err, unix.ELOOP)) {
			t.Fatalf("readRSSBootKeyFile through symlink parent = %v, want errUntrustedRSSBootKeyDir + ENOTDIR/ELOOP", err)
		}
		if err := writeRSSBootKeyFile(keyPath, rssTestBootA, rssTestKey(0x22)); !errors.Is(err, errUntrustedRSSBootKeyDir) || (!errors.Is(err, unix.ENOTDIR) && !errors.Is(err, unix.ELOOP)) {
			t.Fatalf("writeRSSBootKeyFile through symlink parent = %v, want errUntrustedRSSBootKeyDir + ENOTDIR/ELOOP", err)
		}

		got1, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x33))
		if err != nil || got1 != rssTestKey(0x33) {
			t.Fatalf("loadOrCreateBootRSSKey(1) = (%x, %v), want fresh ephemeral key 0x33 and nil err", got1, err)
		}
		got2, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x44))
		if err != nil || got2 != rssTestKey(0x44) {
			t.Fatalf("loadOrCreateBootRSSKey(2) = (%x, %v), want fresh ephemeral key 0x44 and nil err", got2, err)
		}

		afterBytes, err := os.ReadFile(realKeyPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterBytes) != string(origBytes) {
			t.Fatalf("symlink target file was modified through refused symlink parent")
		}
		rssAssertNoTempFiles(t, safeDir)
	})

	t.Run("dangling symlink parent refused without creating target", func(t *testing.T) {
		base, bootPath := rssTestDirRoot(t)
		missingTarget := filepath.Join(base, "must-not-be-created")
		linkParent := filepath.Join(base, "dangling-xpf")
		if err := os.Symlink(missingTarget, linkParent); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(linkParent, "rss-hash-key")

		if _, err := readRSSBootKeyFile(keyPath, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) {
			t.Fatalf("readRSSBootKeyFile through dangling symlink parent = %v, want errUntrustedRSSBootKeyDir", err)
		}
		if err := writeRSSBootKeyFile(keyPath, rssTestBootA, rssTestKey(0x22)); !errors.Is(err, errUntrustedRSSBootKeyDir) {
			t.Fatalf("writeRSSBootKeyFile through dangling symlink parent = %v, want errUntrustedRSSBootKeyDir", err)
		}
		got, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x34))
		if err != nil || got != rssTestKey(0x34) {
			t.Fatalf("loadOrCreateBootRSSKey = (%x, %v), want fresh ephemeral key 0x34 and nil err", got, err)
		}
		if _, statErr := os.Lstat(missingTarget); !os.IsNotExist(statErr) {
			t.Fatalf("dangling symlink target %s was created (stat err %v)", missingTarget, statErr)
		}
	})

	t.Run("intermediate symlink with existing safe leaf refused on read and write", func(t *testing.T) {
		base, bootPath := rssTestDirRoot(t)
		safeTarget := filepath.Join(base, "safe-target")
		safeLeaf := filepath.Join(safeTarget, "xpf")
		realKeyPath := rssSeedKeyFile(t, safeLeaf, rssTestBootA, 0x15)
		origBytes, err := os.ReadFile(realKeyPath)
		if err != nil {
			t.Fatal(err)
		}

		linkMid := filepath.Join(base, "linkMid")
		if err := os.Symlink(safeTarget, linkMid); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(linkMid, "xpf", "rss-hash-key")

		if _, err := readRSSBootKeyFile(keyPath, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), linkMid) {
			t.Fatalf("readRSSBootKeyFile through intermediate symlink = %v, want errUntrustedRSSBootKeyDir naming %s", err, linkMid)
		}
		if err := writeRSSBootKeyFile(keyPath, rssTestBootA, rssTestKey(0x26)); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), linkMid) {
			t.Fatalf("writeRSSBootKeyFile through intermediate symlink = %v, want errUntrustedRSSBootKeyDir naming %s", err, linkMid)
		}
		got, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x36))
		if err != nil || got != rssTestKey(0x36) {
			t.Fatalf("loadOrCreateBootRSSKey through intermediate symlink = (%x, %v), want ephemeral 0x36", got, err)
		}
		afterBytes, err := os.ReadFile(realKeyPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterBytes) != string(origBytes) {
			t.Fatalf("existing leaf behind intermediate symlink was modified despite refusal")
		}
		rssAssertNoTempFiles(t, safeLeaf)
	})

	t.Run("symlink intermediate directory refused on missing leaf write", func(t *testing.T) {
		base, _ := rssTestDirRoot(t)
		safeTarget := filepath.Join(base, "safe-target")
		if err := os.Mkdir(safeTarget, 0o750); err != nil {
			t.Fatal(err)
		}
		linkMid := filepath.Join(base, "run")
		if err := os.Symlink(safeTarget, linkMid); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(linkMid, "xpf", "rss-hash-key")
		if err := writeRSSBootKeyFile(keyPath, rssTestBootA, rssTestKey(0x25)); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), linkMid) {
			t.Fatalf("writeRSSBootKeyFile through intermediate symlink = %v, want errUntrustedRSSBootKeyDir naming %s", err, linkMid)
		}
		if _, statErr := os.Lstat(filepath.Join(safeTarget, "xpf")); !os.IsNotExist(statErr) {
			t.Fatalf("write created subdirectory inside intermediate symlink target (stat err %v)", statErr)
		}
	})

	t.Run("intermediate symlink 2 levels above missing leaf refused on write", func(t *testing.T) {
		base, _ := rssTestDirRoot(t)
		safeTarget := filepath.Join(base, "safe-target")
		existingA := filepath.Join(safeTarget, "a")
		if err := os.MkdirAll(existingA, 0o750); err != nil {
			t.Fatal(err)
		}
		linkMid := filepath.Join(base, "linkMid")
		if err := os.Symlink(safeTarget, linkMid); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(linkMid, "a", "b", "rss-hash-key")
		if err := writeRSSBootKeyFile(keyPath, rssTestBootA, rssTestKey(0x27)); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), linkMid) {
			t.Fatalf("writeRSSBootKeyFile through 2-level intermediate symlink = %v, want errUntrustedRSSBootKeyDir naming %s", err, linkMid)
		}
		if _, statErr := os.Lstat(filepath.Join(existingA, "b")); !os.IsNotExist(statErr) {
			t.Fatalf("write created %s through 2-level intermediate symlink (stat err %v)", filepath.Join(existingA, "b"), statErr)
		}
	})
}

func TestRSSBootKeyRefusesWritableParentModes19095(t *testing.T) {
	cases := []struct {
		name string
		mode os.FileMode
	}{
		{"group-writable 0770", 0o770},
		{"group-writable 0775", 0o775},
		{"world-writable 0777", 0o777},
		{"world-writable 0757", 0o757},
		{"sticky world-writable 1777", 0o777 | os.ModeSticky},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base, bootPath := rssTestDirRoot(t)
			parentDir := filepath.Join(base, "xpf")
			keyPath := rssSeedKeyFile(t, parentDir, rssTestBootA, 0x11)
			origBytes, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			// Defeat ambient umask so the hostile permission bits are live on disk.
			if err := os.Chmod(parentDir, tc.mode); err != nil {
				t.Fatal(err)
			}

			if _, err := readRSSBootKeyFile(keyPath, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) {
				t.Fatalf("readRSSBootKeyFile in %s parent = %v, want errUntrustedRSSBootKeyDir", tc.name, err)
			}
			if err := writeRSSBootKeyFile(keyPath, rssTestBootA, rssTestKey(0x22)); !errors.Is(err, errUntrustedRSSBootKeyDir) {
				t.Fatalf("writeRSSBootKeyFile in %s parent = %v, want errUntrustedRSSBootKeyDir", tc.name, err)
			}

			got1, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x61))
			if err != nil || got1 != rssTestKey(0x61) {
				t.Fatalf("loadOrCreateBootRSSKey(1) = (%x, %v), want ephemeral 0x61 and nil err", got1, err)
			}
			got2, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x62))
			if err != nil || got2 != rssTestKey(0x62) {
				t.Fatalf("loadOrCreateBootRSSKey(2) = (%x, %v), want ephemeral 0x62 and nil err", got2, err)
			}

			afterBytes, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(afterBytes) != string(origBytes) {
				t.Fatalf("file in %s parent was overwritten despite refusal", tc.name)
			}
			rssAssertNoTempFiles(t, parentDir)
		})
	}
}

// NOT t.Parallel(): mutates package-level rssBootKeyFstatDir and rssBootKeyRootDir.
func TestRSSBootKeyRefusesUntrustedOwnerParent19095(t *testing.T) {
	t.Run("foreign-owned immediate parent", func(t *testing.T) {
		base, bootPath := rssTestDirRoot(t)
		parentDir := filepath.Join(base, "xpf")
		keyPath := rssSeedKeyFile(t, parentDir, rssTestBootA, 0x11)
		origBytes, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		var parentSt unix.Stat_t
		if err := unix.Stat(parentDir, &parentSt); err != nil {
			t.Fatal(err)
		}

		origFstatDir := rssBootKeyFstatDir
		t.Cleanup(func() { rssBootKeyFstatDir = origFstatDir })
		rssBootKeyFstatDir = func(fd int, st *unix.Stat_t) error {
			if err := fstatNoEINTR(fd, st); err != nil {
				return err
			}
			if st.Dev == parentSt.Dev && st.Ino == parentSt.Ino {
				st.Uid = 65534
			}
			return nil
		}

		if _, err := readRSSBootKeyFile(keyPath, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), parentDir) || !strings.Contains(err.Error(), "uid 65534") {
			t.Fatalf("readRSSBootKeyFile in foreign-owned parent = %v, want errUntrustedRSSBootKeyDir naming %s and uid 65534", err, parentDir)
		}
		if err := writeRSSBootKeyFile(keyPath, rssTestBootA, rssTestKey(0x22)); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), parentDir) || !strings.Contains(err.Error(), "uid 65534") {
			t.Fatalf("writeRSSBootKeyFile in foreign-owned parent = %v, want errUntrustedRSSBootKeyDir naming %s and uid 65534", err, parentDir)
		}

		got1, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x71))
		if err != nil || got1 != rssTestKey(0x71) {
			t.Fatalf("loadOrCreateBootRSSKey(1) = (%x, %v), want ephemeral 0x71 and nil err", got1, err)
		}
		got2, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x72))
		if err != nil || got2 != rssTestKey(0x72) {
			t.Fatalf("loadOrCreateBootRSSKey(2) = (%x, %v), want ephemeral 0x72 and nil err", got2, err)
		}

		afterBytes, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterBytes) != string(origBytes) {
			t.Fatalf("file in foreign-owned parent was overwritten despite refusal")
		}
		rssAssertNoTempFiles(t, parentDir)
	})

	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"foreign-owned 0755 ancestor", 0o755},
		{"foreign-owned sticky 1777 ancestor", 0o777 | os.ModeSticky},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, bootPath := rssTestDirRoot(t)
			ancestorDir := filepath.Join(base, "run")
			parentDir := filepath.Join(ancestorDir, "xpf")
			keyPath := rssSeedKeyFile(t, parentDir, rssTestBootA, 0x11)
			origBytes, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(ancestorDir, tc.mode); err != nil {
				t.Fatal(err)
			}
			var ancSt unix.Stat_t
			if err := unix.Stat(ancestorDir, &ancSt); err != nil {
				t.Fatal(err)
			}

			origFstatDir := rssBootKeyFstatDir
			t.Cleanup(func() { rssBootKeyFstatDir = origFstatDir })
			rssBootKeyFstatDir = func(fd int, st *unix.Stat_t) error {
				if err := fstatNoEINTR(fd, st); err != nil {
					return err
				}
				if st.Dev == ancSt.Dev && st.Ino == ancSt.Ino {
					st.Uid = 65534
				}
				return nil
			}

			if _, err := readRSSBootKeyFile(keyPath, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), ancestorDir) || !strings.Contains(err.Error(), "uid 65534") {
				t.Fatalf("readRSSBootKeyFile under %s = %v, want errUntrustedRSSBootKeyDir naming %s and uid 65534", tc.name, err, ancestorDir)
			}
			if err := writeRSSBootKeyFile(keyPath, rssTestBootA, rssTestKey(0x23)); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), ancestorDir) || !strings.Contains(err.Error(), "uid 65534") {
				t.Fatalf("writeRSSBootKeyFile under %s = %v, want errUntrustedRSSBootKeyDir naming %s and uid 65534", tc.name, err, ancestorDir)
			}
			got, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x73))
			if err != nil || got != rssTestKey(0x73) {
				t.Fatalf("loadOrCreateBootRSSKey under %s = (%x, %v), want ephemeral 0x73", tc.name, got, err)
			}
			afterBytes, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(afterBytes) != string(origBytes) {
				t.Fatalf("file under %s was overwritten despite refusal", tc.name)
			}
			rssAssertNoTempFiles(t, parentDir)
		})
	}
}

func TestRSSBootKeyAncestorTrustEndToEnd19095(t *testing.T) {
	t.Run("refuses non-sticky world-writable ancestor on read and write", func(t *testing.T) {
		base, bootPath := rssTestDirRoot(t)
		swappable := filepath.Join(base, "swappable")
		if err := os.Mkdir(swappable, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(swappable, 0o777); err != nil {
			t.Fatal(err)
		}

		// Case A: existing 0750 child under swappable ancestor.
		existingDir := filepath.Join(swappable, "xpf")
		if err := os.Mkdir(existingDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(existingDir, 0o750); err != nil {
			t.Fatal(err)
		}
		existingKey := filepath.Join(existingDir, "rss-hash-key")
		if err := os.WriteFile(existingKey, []byte("v1 "+rssTestBootA+" "+strings.Repeat("11", rssHashKeySize)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := readRSSBootKeyFile(existingKey, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), swappable) {
			t.Fatalf("readRSSBootKeyFile under swappable ancestor = %v, want errUntrustedRSSBootKeyDir naming %s", err, swappable)
		}
		if err := writeRSSBootKeyFile(existingKey, rssTestBootA, rssTestKey(0x22)); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), swappable) {
			t.Fatalf("writeRSSBootKeyFile under swappable ancestor = %v, want errUntrustedRSSBootKeyDir naming %s", err, swappable)
		}
		got, err := loadOrCreateBootRSSKey(existingKey, bootPath, rssTestRandom(0x81))
		if err != nil || got != rssTestKey(0x81) {
			t.Fatalf("loadOrCreateBootRSSKey under swappable ancestor = (%x, %v), want ephemeral 0x81 and nil err", got, err)
		}

		// Case B: missing child under swappable ancestor must not be created.
		missingChild := filepath.Join(swappable, "new-xpf")
		if err := writeRSSBootKeyFile(filepath.Join(missingChild, "rss-hash-key"), rssTestBootA, rssTestKey(0x82)); !errors.Is(err, errUntrustedRSSBootKeyDir) {
			t.Fatalf("writeRSSBootKeyFile creating under swappable ancestor = %v, want errUntrustedRSSBootKeyDir", err)
		}
		if _, statErr := os.Lstat(missingChild); !os.IsNotExist(statErr) {
			t.Fatalf("write created %s under swappable ancestor (stat err %v)", missingChild, statErr)
		}
	})

	t.Run("accepts sticky world-writable ancestor (tmp pattern)", func(t *testing.T) {
		base, bootPath := rssTestDirRoot(t)
		sticky := filepath.Join(base, "sticky")
		if err := os.Mkdir(sticky, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(sticky, "xpf", "rss-hash-key")
		first, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x83))
		if err != nil || first != rssTestKey(0x83) {
			t.Fatalf("first loadOrCreateBootRSSKey under sticky ancestor = (%x, %v), want 0x83", first, err)
		}
		second, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x84))
		if err != nil || second != first {
			t.Fatalf("second loadOrCreateBootRSSKey under sticky ancestor = (%x, %v), want reused %x", second, err, first)
		}
	})
}

func TestRSSBootKeyHappyPathCreatesDir0750AndAtomicWrite0600_19095(t *testing.T) {
	keyPath, bootPath := rssTestFiles(t, rssTestBootA)
	parentDir := filepath.Dir(keyPath)

	// Missing parent directory reports os.ErrNotExist on read so first boot
	// does not emit a spurious untrusted-store warning.
	if _, err := readRSSBootKeyFile(keyPath, rssTestBootA); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("readRSSBootKeyFile with missing parent = %v, want os.ErrNotExist", err)
	}

	first, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x91))
	if err != nil || first != rssTestKey(0x91) {
		t.Fatalf("first loadOrCreateBootRSSKey = (%x, %v), want 0x91", first, err)
	}

	dirInfo, err := os.Lstat(parentDir)
	if err != nil {
		t.Fatalf("lstat parent dir: %v", err)
	}
	if !dirInfo.IsDir() {
		t.Fatalf("parent %s is not a directory", parentDir)
	}
	if perm := dirInfo.Mode().Perm(); perm&0o027 != 0 {
		t.Fatalf("created parent dir mode = %04o, want <= 0750 (no group-write or world bits)", perm)
	}

	fileInfo, err := os.Lstat(keyPath)
	if err != nil {
		t.Fatalf("lstat key file: %v", err)
	}
	if !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, want regular 0600", fileInfo.Mode())
	}
	rssAssertNoTempFiles(t, parentDir)

	second, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x92))
	if err != nil || second != first {
		t.Fatalf("second loadOrCreateBootRSSKey = (%x, %v), want reused %x", second, err, first)
	}
}
