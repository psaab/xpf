package factoryreset

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #20388: zeroize must erase leaked or intentionally retained .predbak-*
// predecessor DB-snapshot backups (each holding dbsnap/master.key and the
// full config DB) as well as .dbsnap.prev / .dbsnap.stage-*.partial copies
// via the key-first discipline, leave executable version dirs untouched, and
// fail final verification if any .predbak-* survives.

func TestZeroizeErasesPredbakPredecessorBackupsKeyFirst20388(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	configDir := filepath.Join(root, "etc", "xpf")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Plant executable version dir + current symlink (must survive!) alongside
	// a leaked .predbak-* predecessor backup and a .dbsnap.stage-*.partial copy.
	verDir := filepath.Join(wipeVersionsDir, "1.0.0")
	predbakDir := filepath.Join(wipeVersionsDir, ".predbak-123456")
	predbakSnap := filepath.Join(predbakDir, "dbsnap")
	stageDir := filepath.Join(wipeVersionsDir, ".2.0.0.dbsnap.stage-999.partial")
	stageTree := filepath.Join(stageDir, "tree")
	prevDir := filepath.Join(wipeVersionsDir, ".2.0.0.dbsnap.prev")
	for _, d := range []string{verDir, predbakSnap, stageTree, prevDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(verDir, "xpfd"), []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("1.0.0", filepath.Join(wipeVersionsDir, "current")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{predbakSnap, stageTree, prevDir} {
		if err := os.WriteFile(filepath.Join(d, "master.key"), []byte("secret-key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "active.json"), []byte("ciphertext"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(predbakDir, "recovery.json"), []byte(`{"version":"1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Track key-first durability barrier on predbakSnap.
	origSync := wipeSyncDir
	var syncedPredbakSnap bool
	wipeSyncDir = func(dir string) error {
		if dir == predbakSnap {
			if _, err := os.Stat(filepath.Join(predbakSnap, "master.key")); !os.IsNotExist(err) {
				t.Errorf("master.key still present when wipeSyncDir ran on %s", dir)
			}
			if _, err := os.Stat(filepath.Join(predbakSnap, "active.json")); err != nil {
				t.Errorf("active.json removed BEFORE master.key fsync on %s (err=%v)", dir, err)
			}
			syncedPredbakSnap = true
		}
		return origSync(dir)
	}
	t.Cleanup(func() { wipeSyncDir = origSync })

	if err := PerformZeroizeWipe(configDir, "xpf.conf", ""); err != nil {
		t.Fatalf("PerformZeroizeWipe: %v", err)
	}
	if !syncedPredbakSnap {
		t.Error("key-first fsync barrier did not fire on .predbak-*/dbsnap")
	}
	for _, gone := range []string{predbakDir, stageDir, prevDir} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Errorf("predecessor DB backup %s survived zeroize (err=%v)", gone, err)
		}
	}
	// Executable version directory and current symlink must survive.
	if _, err := os.Stat(filepath.Join(verDir, "xpfd")); err != nil {
		t.Errorf("executable version dir was damaged: %v", err)
	}
	if tgt, err := os.Readlink(filepath.Join(wipeVersionsDir, "current")); err != nil || tgt != "1.0.0" {
		t.Errorf("versions/current = %q (err=%v), want 1.0.0", tgt, err)
	}
}

func TestFinalVerificationCatchesSurvivingPredbak20388(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	predbak := filepath.Join(wipeVersionsDir, ".predbak-leaked")
	if err := os.MkdirAll(filepath.Join(predbak, "dbsnap"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := wipeFinalEraseVerification(Completion{})
	if err == nil || !strings.Contains(err.Error(), ".predbak-leaked") {
		t.Fatalf("wipeFinalEraseVerification = %v, want error naming .predbak-leaked", err)
	}
}
