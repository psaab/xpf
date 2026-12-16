package factoryreset

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shared wipe-path redirect must restore every global it moves,
// independently. The two root-SSH paths default to values that made a
// cross-wired restore invisible, so this plants distinct sentinels and
// nests two redirects: each restore must return its own entry values.
func TestRedirectZeroizeWipePathsRestoresIndependently(t *testing.T) {
	origUserDir, origSSHDir := wipeRootSSHUserDir, wipeRootSSHDir
	t.Cleanup(func() { wipeRootSSHUserDir, wipeRootSSHDir = origUserDir, origSSHDir })
	wipeRootSSHUserDir = "/sentinel/userdir"
	wipeRootSSHDir = "/sentinel/rootssh"
	outer := t.TempDir()
	restoreOuter := RedirectWipePathsForTesting(outer)
	if wipeRootSSHUserDir == "/sentinel/userdir" || wipeRootSSHDir == "/sentinel/rootssh" {
		t.Fatal("redirect must move both root-ssh paths")
	}
	outerUser, outerSSH := wipeRootSSHUserDir, wipeRootSSHDir
	inner := t.TempDir()
	restoreInner := RedirectWipePathsForTesting(inner)
	restoreInner()
	if wipeRootSSHUserDir != outerUser || wipeRootSSHDir != outerSSH {
		t.Fatalf("inner restore must return outer values, got %q and %q", wipeRootSSHUserDir, wipeRootSSHDir)
	}
	restoreOuter()
	if wipeRootSSHUserDir != "/sentinel/userdir" || wipeRootSSHDir != "/sentinel/rootssh" {
		t.Fatalf("outer restore must return entry values, got %q and %q", wipeRootSSHUserDir, wipeRootSSHDir)
	}
}

// #20477: RedirectWipePathsForTesting must redirect and restore both
// wipePersistentNatGenerationStatePath and every production managed drop-in
// (including /etc/chrony/conf.d/xpf-acquisition.conf) so cross-package wipe
// tests are completely hermetic.
func TestRedirectWipePathsCoversPersistentNatGenAndAllManagedDropins20477(t *testing.T) {
	beforeNat := wipePersistentNatGenerationStatePath()
	beforeDropins := append([]string(nil), wipeManagedDropins...)

	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)

	gotNat := wipePersistentNatGenerationStatePath()
	wantNat := filepath.Join(root, "var", "lib", "xpf", "persistent-nat-lease-generation.json")
	if gotNat != wantNat {
		restore()
		t.Fatalf("redirected wipePersistentNatGenerationStatePath() = %q, want %q", gotNat, wantNat)
	}

	if len(wipeManagedDropins) != len(defaultWipeManagedDropins) {
		restore()
		t.Fatalf("redirected wipeManagedDropins len = %d, want %d (production defaultWipeManagedDropins)",
			len(wipeManagedDropins), len(defaultWipeManagedDropins))
	}
	foundAcq := false
	for i, prod := range defaultWipeManagedDropins {
		want := filepath.Join(root, strings.TrimPrefix(prod, string(filepath.Separator)))
		if wipeManagedDropins[i] != want {
			restore()
			t.Fatalf("wipeManagedDropins[%d] = %q, want %q", i, wipeManagedDropins[i], want)
		}
		if prod == "/etc/chrony/conf.d/xpf-acquisition.conf" {
			foundAcq = true
		}
	}
	if !foundAcq {
		restore()
		t.Fatal("defaultWipeManagedDropins missing /etc/chrony/conf.d/xpf-acquisition.conf")
	}

	// End-to-end check: ungated wipe erases both redirected paths inside root.
	configDir := filepath.Join(root, "etc", "xpf")
	acqPath := filepath.Join(root, "etc", "chrony", "conf.d", "xpf-acquisition.conf")
	for _, p := range []string{wantNat, acqPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			restore()
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("planted\n"), 0o600); err != nil {
			restore()
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		restore()
		t.Fatal(err)
	}
	if err := PerformZeroizeWipeUngated(configDir, "xpf.conf", "", ZeroizeLogInventory{}, ""); err != nil {
		restore()
		t.Fatalf("PerformZeroizeWipeUngated: %v", err)
	}
	for _, p := range []string{wantNat, acqPath} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			restore()
			t.Errorf("redirected path %s survived ungated zeroize (err=%v)", p, err)
		}
	}

	restore()
	if got := wipePersistentNatGenerationStatePath(); got != beforeNat {
		t.Fatalf("restored wipePersistentNatGenerationStatePath() = %q, want %q", got, beforeNat)
	}
	if len(wipeManagedDropins) != len(beforeDropins) {
		t.Fatalf("restored wipeManagedDropins len = %d, want %d", len(wipeManagedDropins), len(beforeDropins))
	}
}
