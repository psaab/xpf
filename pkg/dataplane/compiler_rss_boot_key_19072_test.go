package dataplane

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// #19072: the RSS key is one random key per BOOT. Two xpfd starts in one boot
// must program the same key, and a new boot must draw a new one.

const (
	rssTestBootA = "0f6c2a4e-1b3d-4c5e-8f70-9a1b2c3d4e5f"
	rssTestBootB = "7a8b9c0d-1e2f-4a3b-9c4d-5e6f7a8b9c0d"
)

func rssTestFiles(t *testing.T, bootID string) (keyPath, bootPath string) {
	t.Helper()
	dir := t.TempDir()
	origRoot := rssBootKeyRootDir
	rssBootKeyRootDir = dir
	t.Cleanup(func() { rssBootKeyRootDir = origRoot })
	keyPath = filepath.Join(dir, "run", "xpf", "rss-hash-key")
	bootPath = filepath.Join(dir, "boot_id")
	if err := os.WriteFile(bootPath, []byte(strings.ToUpper(bootID)+"\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	return keyPath, bootPath
}

func rssTestRandom(fill byte) *bytes.Reader {
	return bytes.NewReader(bytes.Repeat([]byte{fill}, rssHashKeySize))
}

func rssTestKey(fill byte) [rssHashKeySize]byte {
	var k [rssHashKeySize]byte
	for i := range k {
		k[i] = fill
	}
	return k
}

// Each loadOrCreateBootRSSKey call is one xpfd process start: a fresh
// process has a fresh sync.Once, and the only state that survives is the
// file. The second start is handed DIFFERENT random bytes, so it can only
// match the first by reading the stored key back.
func TestRSSBootKeySameAcrossProcessStartsInOneBoot19072(t *testing.T) {
	keyPath, bootPath := rssTestFiles(t, rssTestBootA)
	first, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x11))
	if err != nil {
		t.Fatal(err)
	}
	if first != rssTestKey(0x11) {
		t.Fatalf("first start: key %x, want the CSPRNG draw", first)
	}
	second, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x22))
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatalf("second start in the same boot drew a new key %x, want the boot's key %x", second, first)
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file mode %#o, want 0600", perm)
	}
	raw, _ := os.ReadFile(keyPath)
	if !strings.Contains(string(raw), " "+rssTestBootA+" ") {
		t.Fatalf("key file does not name its (lowercased) boot: %q", raw)
	}
}

func TestRSSBootKeyDiffersAcrossBoots19072(t *testing.T) {
	keyPath, bootPath := rssTestFiles(t, rssTestBootA)
	first, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x11))
	if err != nil {
		t.Fatal(err)
	}
	// A reboot: a new boot_id. /run is normally emptied too; the file is
	// kept here to prove the boot_id binding alone forces a new key.
	if err := os.WriteFile(bootPath, []byte(rssTestBootB+"\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x33))
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatalf("a new boot reused the previous boot's key %x", first)
	}
	if second != rssTestKey(0x33) {
		t.Fatalf("new boot: key %x, want the new CSPRNG draw", second)
	}
	third, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x44))
	if err != nil {
		t.Fatal(err)
	}
	if third != second {
		t.Fatalf("restart in the new boot: key %x, want %x", third, second)
	}
}

// A stored key that cannot be trusted or parsed is never used: the start
// draws a fresh key, exactly as a process with no file would.
func TestRSSBootKeyRefusesUntrustedOrMalformedFile19072(t *testing.T) {
	cases := map[string]func(t *testing.T, keyPath string){
		"group/other readable": func(t *testing.T, keyPath string) {
			if err := os.Chmod(keyPath, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, keyPath string) {
			target := keyPath + ".real"
			if err := os.Rename(keyPath, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, keyPath); err != nil {
				t.Fatal(err)
			}
		},
		"short key": func(t *testing.T, keyPath string) {
			if err := os.WriteFile(keyPath, []byte("v1 "+rssTestBootA+" abcd\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"unknown version": func(t *testing.T, keyPath string) {
			raw, _ := os.ReadFile(keyPath)
			if err := os.WriteFile(keyPath, []byte(strings.Replace(string(raw), "v1 ", "v9 ", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		// Whitespace padding keeps the three fields intact, so only the
		// exact-record check can refuse it.
		"padding after the record": func(t *testing.T, keyPath string) {
			raw, _ := os.ReadFile(keyPath)
			if err := os.WriteFile(keyPath, append(raw, []byte("   \n\n")...), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			keyPath, bootPath := rssTestFiles(t, rssTestBootA)
			if _, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x11)); err != nil {
				t.Fatal(err)
			}
			spoil(t, keyPath)
			got, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x55))
			if err != nil {
				t.Fatal(err)
			}
			if got != rssTestKey(0x55) {
				t.Fatalf("%s: key %x, want a fresh draw (the stored key must not be used)", name, got)
			}
		})
	}
}

// The trust checks run on the opened descriptor (#19072 review R1). The
// foreign-owner and FIFO cells are adopted from R7's review of ca81cda7a8
// (R7-1): each pins one predicate no other cell can see.
//   - A file owned by another uid is a known key and must not be used. The
//     cell needs real root to chown, and FAILS rather than skips without it,
//     so it cannot pass vacuously (the package's testguard already requires
//     the runner's root namespace leg).
//   - A FIFO at the path with no writer must not block the apply: the load
//     runs inside CompileConfig before XDP attach, so a block is a bring-up
//     hang. O_NONBLOCK is what this pins.
//   - A FIFO held open by an idle writer: even a non-blocking open then
//     parks the read, so only the regular-file check on the descriptor
//     keeps it from hanging. That pins the regular-file check.
//
// Each FIFO case is bounded at 5 s, so a regression fails instead of hanging
// the package run.
// rssProbeForeignChown19072 reports whether the current namespace supports real
// kernel chown to uid/gid 65534. Real root (make vm-test-root) succeeds; a
// 1-UID user namespace (testguard-run.sh's unshare -Ur) returns EINVAL because
// only uid 0 is mapped.
func rssProbeForeignChown19072(t *testing.T) (bool, error) {
	t.Helper()
	if os.Geteuid() != 0 {
		return false, nil
	}
	probe := filepath.Join(t.TempDir(), "chown-probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatalf("FIXTURE: write chown probe: %v", err)
	}
	if err := os.Chown(probe, 65534, 65534); err != nil {
		return false, err
	}
	return true, nil
}

// rssMakeForeignFile19072 either chowns path to 65534:65534 via the kernel
// (when real multi-UID chown works) or presents that exact inode as uid 65534
// through rssBootKeyFstatFile (in a 1-UID userns / unprivileged run).
func rssMakeForeignFile19072(t *testing.T, path string, canRealChown bool) {
	t.Helper()
	if canRealChown {
		if err := os.Chown(path, 65534, 65534); err != nil {
			t.Fatalf("FIXTURE: chown: %v", err)
		}
		return
	}
	var target unix.Stat_t
	if err := unix.Stat(path, &target); err != nil {
		t.Fatalf("FIXTURE: stat %s: %v", path, err)
	}
	orig := rssBootKeyFstatFile
	t.Cleanup(func() { rssBootKeyFstatFile = orig })
	rssBootKeyFstatFile = func(fd int, st *unix.Stat_t) error {
		if err := orig(fd, st); err != nil {
			return err
		}
		if st.Dev == target.Dev && st.Ino == target.Ino {
			st.Uid = 65534
			st.Gid = 65534
		}
		return nil
	}
}

// rssMakeForeignDir19072 either chowns dir to 65534:65534 via the kernel or
// presents that exact directory inode as uid 65534 through rssBootKeyFstatDir.
func rssMakeForeignDir19072(t *testing.T, dir string, canRealChown bool) {
	t.Helper()
	if canRealChown {
		if err := os.Chown(dir, 65534, 65534); err != nil {
			t.Fatalf("FIXTURE: chown dir %s: %v", dir, err)
		}
		return
	}
	var target unix.Stat_t
	if err := unix.Stat(dir, &target); err != nil {
		t.Fatalf("FIXTURE: stat %s: %v", dir, err)
	}
	orig := rssBootKeyFstatDir
	t.Cleanup(func() { rssBootKeyFstatDir = orig })
	rssBootKeyFstatDir = func(fd int, st *unix.Stat_t) error {
		if err := orig(fd, st); err != nil {
			return err
		}
		if st.Dev == target.Dev && st.Ino == target.Ino {
			st.Uid = 65534
			st.Gid = 65534
		}
		return nil
	}
}

func TestRSSBootKeyRefusesAForeignOwner19072(t *testing.T) {
	canRealChown, chownErr := rssProbeForeignChown19072(t)
	if !canRealChown && os.Getenv("XPF_SACRIFICIAL_HOST") != "" {
		t.Fatalf("FIXTURE: real-root VM leg cannot chown to 65534:65534 (euid %d): %v", os.Geteuid(), chownErr)
	}
	keyPath, bootPath := rssTestFiles(t, rssTestBootA)
	if _, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x11)); err != nil {
		t.Fatal(err)
	}
	rssMakeForeignFile19072(t, keyPath, canRealChown)
	got, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x56))
	if err != nil || got != rssTestKey(0x56) {
		t.Fatalf("key %x err %v: a key file owned by uid 65534 was used, want a fresh draw", got, err)
	}

	// #19095: a foreign-owned parent directory must refuse both read and write
	// and fall back to an ephemeral process key without overwriting the file
	// in the foreign-owned directory.
	keyPath2, bootPath2 := rssTestFiles(t, rssTestBootA)
	if _, err := loadOrCreateBootRSSKey(keyPath2, bootPath2, rssTestRandom(0x12)); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(keyPath2)
	if err != nil {
		t.Fatal(err)
	}
	rssMakeForeignDir19072(t, filepath.Dir(keyPath2), canRealChown)
	if _, err := readRSSBootKeyFile(keyPath2, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) {
		t.Fatalf("readRSSBootKeyFile in real foreign-owned parent = %v, want errUntrustedRSSBootKeyDir", err)
	}
	if err := writeRSSBootKeyFile(keyPath2, rssTestBootA, rssTestKey(0x57)); !errors.Is(err, errUntrustedRSSBootKeyDir) {
		t.Fatalf("writeRSSBootKeyFile in real foreign-owned parent = %v, want errUntrustedRSSBootKeyDir", err)
	}
	got2, err := loadOrCreateBootRSSKey(keyPath2, bootPath2, rssTestRandom(0x58))
	if err != nil || got2 != rssTestKey(0x58) {
		t.Fatalf("key %x err %v: foreign-owned parent was used, want ephemeral draw", got2, err)
	}
	afterBytes, err := os.ReadFile(keyPath2)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("file in real foreign-owned parent was overwritten despite refusal")
	}
	rssAssertNoTempFiles(t, filepath.Dir(keyPath2))

	// #19095: a foreign-owned ANCESTOR directory (both 0755 and sticky 1777)
	// must refuse read and write because on POSIX/Linux the directory owner
	// can rename/unlink children even under 0755 or sticky 1777.
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"0755 foreign ancestor", 0o755},
		{"1777 sticky foreign ancestor", 0o777 | os.ModeSticky},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyPath3, bootPath3 := rssTestFiles(t, rssTestBootA)
			if _, err := loadOrCreateBootRSSKey(keyPath3, bootPath3, rssTestRandom(0x13)); err != nil {
				t.Fatal(err)
			}
			orig3, err := os.ReadFile(keyPath3)
			if err != nil {
				t.Fatal(err)
			}
			ancestor := filepath.Dir(filepath.Dir(keyPath3)) // .../run
			if err := os.Chmod(ancestor, tc.mode); err != nil {
				t.Fatalf("FIXTURE: chmod ancestor: %v", err)
			}
			rssMakeForeignDir19072(t, ancestor, canRealChown)
			if _, err := readRSSBootKeyFile(keyPath3, rssTestBootA); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), ancestor) {
				t.Fatalf("readRSSBootKeyFile under %s = %v, want errUntrustedRSSBootKeyDir naming %s", tc.name, err, ancestor)
			}
			if err := writeRSSBootKeyFile(keyPath3, rssTestBootA, rssTestKey(0x59)); !errors.Is(err, errUntrustedRSSBootKeyDir) || !strings.Contains(err.Error(), ancestor) {
				t.Fatalf("writeRSSBootKeyFile under %s = %v, want errUntrustedRSSBootKeyDir naming %s", tc.name, err, ancestor)
			}
			got3, err := loadOrCreateBootRSSKey(keyPath3, bootPath3, rssTestRandom(0x5a))
			if err != nil || got3 != rssTestKey(0x5a) {
				t.Fatalf("loadOrCreateBootRSSKey under %s = (%x, %v), want ephemeral 0x5a", tc.name, got3, err)
			}
			after3, err := os.ReadFile(keyPath3)
			if err != nil {
				t.Fatal(err)
			}
			if string(after3) != string(orig3) {
				t.Fatalf("file under %s was overwritten despite refusal", tc.name)
			}
			rssAssertNoTempFiles(t, filepath.Dir(keyPath3))
		})
	}

	// #19095: verify the unmodified production "/" top-down walk end-to-end
	// under /tmp. Inside testguard's 1-UID userns, host-root "/" and "/tmp"
	// present as overflowuid 65534; map only those two host-root inodes back
	// to uid 0 so the walk exercises every component from "/" without
	// weakening ownership checks on any test directory.
	t.Run("production root walk from /", func(t *testing.T) {
		origRoot := rssBootKeyRootDir
		rssBootKeyRootDir = "/"
		t.Cleanup(func() { rssBootKeyRootDir = origRoot })

		if !canRealChown && os.Geteuid() == 0 {
			var rootSt, tmpSt unix.Stat_t
			if err := unix.Stat("/", &rootSt); err != nil {
				t.Fatalf("FIXTURE: stat /: %v", err)
			}
			if err := unix.Stat("/tmp", &tmpSt); err != nil {
				t.Fatalf("FIXTURE: stat /tmp: %v", err)
			}
			if rootSt.Uid == 65534 {
				origFstat := rssBootKeyFstatDir
				t.Cleanup(func() { rssBootKeyFstatDir = origFstat })
				rssBootKeyFstatDir = func(fd int, st *unix.Stat_t) error {
					if err := origFstat(fd, st); err != nil {
						return err
					}
					if st.Uid == 65534 &&
						((st.Dev == rootSt.Dev && st.Ino == rootSt.Ino) ||
							(st.Dev == tmpSt.Dev && st.Ino == tmpSt.Ino)) {
						st.Uid = 0
					}
					return nil
				}
			}
		}

		tmpDir, err := os.MkdirTemp("/tmp", "xpf-rss-root-19095-")
		if err != nil {
			t.Fatalf("FIXTURE: mkdirtemp /tmp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
		bootPath4 := filepath.Join(tmpDir, "boot_id")
		if err := os.WriteFile(bootPath4, []byte(rssTestBootA+"\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		keyPath4 := filepath.Join(tmpDir, "run", "xpf", "rss-hash-key")
		first, err := loadOrCreateBootRSSKey(keyPath4, bootPath4, rssTestRandom(0x5b))
		if err != nil || first != rssTestKey(0x5b) {
			t.Fatalf("first load from /: (%x, %v), want 0x5b", first, err)
		}
		second, err := loadOrCreateBootRSSKey(keyPath4, bootPath4, rssTestRandom(0x5c))
		if err != nil || second != first {
			t.Fatalf("second load from /: (%x, %v), want reused %x", second, err, first)
		}
	})
}

// It launches a goroutine (the 5 s bound), so the ./pkg/dataplane/ race leg
// in the Makefile runs it too (race_gate_coverage_9045_test.go).
func TestRSSBootKeyFIFOAtThePathNeverBlocks19072(t *testing.T) {
	fifoCase := func(t *testing.T, holdWriter bool, fill byte) {
		keyPath, bootPath := rssTestFiles(t, rssTestBootA)
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(keyPath, 0o600); err != nil {
			t.Fatalf("FIXTURE: mkfifo: %v", err)
		}
		if holdWriter {
			// O_RDWR opens a FIFO without waiting for a peer (Linux).
			w, err := os.OpenFile(keyPath, os.O_RDWR, 0)
			if err != nil {
				t.Fatalf("FIXTURE: open the FIFO's writer: %v", err)
			}
			defer w.Close()
		}
		type result struct {
			key [rssHashKeySize]byte
			err error
		}
		done := make(chan result, 1)
		go func() {
			k, e := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(fill))
			done <- result{k, e}
		}()
		select {
		case r := <-done:
			if r.err != nil || r.key != rssTestKey(fill) {
				t.Fatalf("key %x err %v, want a fresh draw", r.key, r.err)
			}
			fi, err := os.Lstat(keyPath)
			if err != nil || !fi.Mode().IsRegular() {
				t.Fatalf("the FIFO was not replaced by a regular key file (%v, %v)", fi, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a FIFO at the key path blocked the key load for 5 s (bring-up would hang)")
		}
	}
	t.Run("fifo with no writer", func(t *testing.T) { fifoCase(t, false, 0x57) })
	t.Run("fifo held open by an idle writer", func(t *testing.T) { fifoCase(t, true, 0x58) })
}

// Without a boot_id, or without a writable /run, the key is still a fresh
// CSPRNG key: the pre-#19072 per-process behaviour, never a fixed key.
func TestRSSBootKeyFallsBackToAProcessKey19072(t *testing.T) {
	t.Run("boot_id unreadable", func(t *testing.T) {
		keyPath, _ := rssTestFiles(t, rssTestBootA)
		got, err := loadOrCreateBootRSSKey(keyPath, filepath.Join(t.TempDir(), "missing"), rssTestRandom(0x66))
		if err != nil || got != rssTestKey(0x66) {
			t.Fatalf("key %x err %v, want the CSPRNG draw", got, err)
		}
		if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
			t.Fatalf("a key with no boot to bind it to was stored (stat err %v)", err)
		}
	})
	t.Run("boot_id malformed", func(t *testing.T) {
		keyPath, bootPath := rssTestFiles(t, rssTestBootA)
		if err := os.WriteFile(bootPath, []byte("not-a-uuid\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		got, err := loadOrCreateBootRSSKey(keyPath, bootPath, rssTestRandom(0x67))
		if err != nil || got != rssTestKey(0x67) {
			t.Fatalf("key %x err %v, want the CSPRNG draw", got, err)
		}
	})
	t.Run("store unwritable", func(t *testing.T) {
		_, bootPath := rssTestFiles(t, rssTestBootA)
		blocker := filepath.Join(filepath.Dir(bootPath), "file")
		if err := os.WriteFile(blocker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := loadOrCreateBootRSSKey(filepath.Join(blocker, "rss-hash-key"), bootPath, rssTestRandom(0x77))
		if err != nil || got != rssTestKey(0x77) {
			t.Fatalf("key %x err %v, want the CSPRNG draw", got, err)
		}
	})
	t.Run("CSPRNG failure is an error", func(t *testing.T) {
		keyPath, bootPath := rssTestFiles(t, rssTestBootA)
		if _, err := loadOrCreateBootRSSKey(keyPath, bootPath, bytes.NewReader(nil)); err == nil {
			t.Fatal("an empty random source produced a key")
		}
		if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
			t.Fatalf("a failed draw stored a key (stat err %v)", err)
		}
	})
}

// The production wrapper reads the package paths. TestMain points
// rssBootKeyPath at a private directory, so this proves the wrapper stores
// there and nothing in the package writes /run/xpf.
func TestRSSHashKeyForBootUsesTheBootStore19072(t *testing.T) {
	if strings.HasPrefix(rssBootKeyPath, "/run/") {
		t.Fatalf("test binary would write the live key file %s", rssBootKeyPath)
	}
	key, err := rssHashKeyForBoot()
	if err != nil {
		t.Fatal(err)
	}
	bootID, err := readRSSBootID(rssBootIDPath)
	if err != nil {
		// No kernel boot_id on this host: the wrapper's contract is then the
		// process-key fallback, which binds nothing and so stores nothing
		// (TestRSSBootKeyFallsBackToAProcessKey19072 pins the same with a
		// missing path). Check that instead of skipping, so the cell examines
		// the wrapper on every host (#19104).
		if _, serr := os.Stat(rssBootKeyPath); !os.IsNotExist(serr) {
			t.Fatalf("no kernel boot_id here (%v), yet the wrapper stored a boot key (stat err %v)", err, serr)
		}
		return
	}
	stored, err := readRSSBootKeyFile(rssBootKeyPath, bootID)
	if err != nil {
		t.Fatalf("wrapper did not store this boot's key: %v", err)
	}
	if stored != key {
		t.Fatalf("stored key differs from the programmed key")
	}
}
