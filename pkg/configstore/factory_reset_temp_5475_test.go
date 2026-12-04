package configstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// zeroizeSecret5475 is a distinctive cleartext marker standing in for the IKE
// PSK / WireGuard key / SNMP community that a crash-leaked fsatomic temp would
// carry. It must not survive a factory reset.
const zeroizeSecret5475 = "ZEROIZE-SECRET-5475-crash-temp-psk"

// TestFactoryResetConfigDirRemovesFsatomicTemps pins #5475: the top-level sweep
// must also delete fsatomic crash-leaked write temps (".<base>.tmp-<rand>").
// fsatomic (pkg/fsatomic createTemp) names its pre-rename temp
// ".<base>.tmp-<random>"; a daemon killed mid-write leaves one at the top level
// of configDir still holding the FULL cleartext config text (xpf.conf /
// rescue.conf / a numbered rollback slot). Before this fix none of the sweep
// matchers (`.conf` suffix, `rollback` prefix, `.config.journal[.N]`, numbered
// text rollback slot) matched a name ending in "-<rand>", so the temp — and its
// secrets — survived the reset and the completing reboot.
//
// RED on revert: drop the `|| isFsatomicTemp(name)` clause and every temp below
// survives — the assertAbsent checks fail.
func TestFactoryResetConfigDirRemovesFsatomicTemps(t *testing.T) {
	dir := t.TempDir()
	configBase := "xpf.conf"
	marker := []byte(zeroizeSecret5475)

	// Crash-leaked fsatomic temps for every top-level base that fsatomic writes:
	// the live config, rescue.conf, a numbered rollback slot, and the audit
	// journal (whose base is itself ".config.journal", giving a double-dot temp).
	temps := []string{
		filepath.Join(dir, fsatomic.TempPrefix("xpf.conf")+"abc123"),
		filepath.Join(dir, fsatomic.TempPrefix("rescue.conf")+"DEADBEEF"),
		filepath.Join(dir, fsatomic.TempPrefix("xpf.conf.1")+"0f0f"),
		filepath.Join(dir, fsatomic.TempPrefix(".config.journal")+"99"),
	}
	for _, p := range temps {
		if err := os.WriteFile(p, marker, 0o600); err != nil {
			t.Fatalf("seed temp %s: %v", p, err)
		}
	}

	// Normal artifacts handled by the pre-existing rules, to confirm they are
	// still removed alongside the new temp sweep.
	liveConf := filepath.Join(dir, configBase)
	rescue := filepath.Join(dir, "rescue.conf")
	textRollback := filepath.Join(dir, configBase+".1")
	journal := filepath.Join(dir, ".config.journal")
	for _, p := range []string{liveConf, rescue, textRollback, journal} {
		if err := os.WriteFile(p, marker, 0o600); err != nil {
			t.Fatalf("seed %s: %v", p, err)
		}
	}

	// A legitimate non-temp dotfile must NOT be swept — isFsatomicTemp must be
	// narrow enough to leave unrelated dotfiles alone.
	keep := filepath.Join(dir, ".keepme")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatalf("seed keepme: %v", err)
	}
	// And a plain bystander (already guarded by the sibling test, re-asserted).
	bystander := filepath.Join(dir, "node-id")
	if err := os.WriteFile(bystander, []byte("0"), 0o600); err != nil {
		t.Fatalf("seed bystander: %v", err)
	}

	if err := FactoryResetConfigDir(dir, configBase); err != nil {
		t.Fatalf("FactoryResetConfigDir: %v", err)
	}

	// Every crash-leaked temp is gone (the fix; RED on revert).
	for _, p := range temps {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected fsatomic temp %s absent after factory reset, stat err = %v", p, err)
		}
	}
	// The normal artifacts are still removed by their own rules.
	for _, p := range []string{liveConf, rescue, textRollback, journal} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected %s absent after factory reset, stat err = %v", p, err)
		}
	}
	// Scope guards: the non-temp dotfile and the plain bystander survive.
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("factory reset removed a legitimate non-temp dotfile %s: %v", keep, err)
	}
	if _, err := os.Stat(bystander); err != nil {
		t.Errorf("factory reset removed a non-xpf file %s: %v", bystander, err)
	}
}

// TestIsFsatomicTemp pins the crash-leaked-temp recognizer (fsatomic.IsTempName):
// it matches the shape fsatomic writes (any base, including double-dot journal
// temps and numbered rollback-slot temps) without eating legitimate dotfiles or
// the normal config artifacts.
func TestIsFsatomicTemp(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{fsatomic.TempPrefix("xpf.conf") + "abc123", true},      // live config temp
		{fsatomic.TempPrefix("rescue.conf") + "DEADBEEF", true}, // rescue temp
		{fsatomic.TempPrefix("xpf.conf.1") + "0f0f", true},      // rollback-slot temp
		{fsatomic.TempPrefix(".config.journal") + "99", true},   // journal temp (double dot)
		{fsatomic.TempPrefix("xpf.conf"), true},                 // empty random suffix (still a temp)
		{"xpf.conf", false},                                     // live config
		{"xpf.conf.1", false},                                   // text rollback slot
		{".config.journal", false},                              // audit journal
		{".config.journal.1", false},                            // rotated journal segment
		{".keepme", false},                                      // unrelated dotfile
		{"node-id", false},                                      // plain bystander
		{"xpf.conf.tmp-abc", false},                             // no leading dot — not an fsatomic temp
		{".tmp-abc", false},                                     // no base before marker
	}
	for _, tc := range cases {
		if got := fsatomic.IsTempName(tc.name); got != tc.want {
			t.Errorf("fsatomic.IsTempName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// leakRealFsatomicTemp17293 drives a real fsatomic.WriteFileDurable whose
// rename fails (simulating a hard kill between close and rename) and leaves the
// exact fsatomic-created temp file on disk without hardcoding any prefix shape.
func leakRealFsatomicTemp17293(t *testing.T, target string, payload []byte) string {
	t.Helper()
	var leakedPath string
	stash := filepath.Join(t.TempDir(), "stashed-temp")
	restore := fsatomic.SetRenameFileForTesting(func(oldpath, newpath string) error {
		leakedPath = oldpath
		if err := os.Rename(oldpath, stash); err != nil {
			return fmt.Errorf("stash temp: %w", err)
		}
		return errors.New("simulated crash before rename")
	})
	err := fsatomic.WriteFileDurable(target, payload, 0o600)
	restore()
	if err == nil {
		t.Fatalf("expected WriteFileDurable(%s) to fail on injected rename error", target)
	}
	if leakedPath == "" {
		t.Fatalf("rename seam was not invoked for %s", target)
	}
	if err := os.Rename(stash, leakedPath); err != nil {
		t.Fatalf("restore leaked temp %s: %v", leakedPath, err)
	}
	return leakedPath
}

// TestSweepsRemoveRealLeakedFsatomicTemp17293 proves both NewDB and
// FactoryResetConfigDir sweep real fsatomic-created temps (leaked via a failed
// rename or CreateTemp) regardless of fsatomic's internal prefix shape (#17293).
func TestSweepsRemoveRealLeakedFsatomicTemp17293(t *testing.T) {
	t.Run("NewDB sweeps real leaked write temp and master key temp", func(t *testing.T) {
		dbDir := filepath.Join(t.TempDir(), ".configdb")
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			t.Fatal(err)
		}
		leakedActive := leakRealFsatomicTemp17293(t, filepath.Join(dbDir, "active.json"), []byte(`{"secret":"17293"}`))
		keyTmp, err := fsatomic.CreateTemp(dbDir, "master.key")
		if err != nil {
			t.Fatalf("fsatomic.CreateTemp: %v", err)
		}
		leakedKey := keyTmp.Name()
		_ = keyTmp.Close()

		if _, err := NewDB(dbDir); err != nil {
			t.Fatalf("NewDB: %v", err)
		}
		for _, p := range []string{leakedActive, leakedKey} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Errorf("NewDB left real fsatomic temp %s behind: stat err = %v", p, err)
			}
		}
	})

	t.Run("FactoryResetConfigDir sweeps real leaked write temp", func(t *testing.T) {
		dir := t.TempDir()
		leaked := leakRealFsatomicTemp17293(t, filepath.Join(dir, "xpf.conf"), []byte(zeroizeSecret5475))
		keep := filepath.Join(dir, ".keepme")
		if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := FactoryResetConfigDir(dir, "xpf.conf"); err != nil {
			t.Fatalf("FactoryResetConfigDir: %v", err)
		}
		if _, err := os.Lstat(leaked); !os.IsNotExist(err) {
			t.Errorf("FactoryResetConfigDir left real fsatomic temp %s behind: stat err = %v", leaked, err)
		}
		if _, err := os.Lstat(keep); err != nil {
			t.Errorf("FactoryResetConfigDir removed bystander %s: %v", keep, err)
		}
	})
}
