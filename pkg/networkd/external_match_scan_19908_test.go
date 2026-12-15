package networkd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFindExternallyManagedIncompleteScanFailsClosed19908 pins #19908:
// directory-read and candidate-file-read failures must mark ExternalMatchSet
// incomplete and fail closed across Matches, MatchesForApply,
// MatchesChildByName, and Manager.Apply, while genuinely empty or absent
// directories preserve normal unmanaged cleanup.
func TestFindExternallyManagedIncompleteScanFailsClosed19908(t *testing.T) {
	t.Run("ReadDir error fails closed via seam and real ENOTDIR", func(t *testing.T) {
		origDir := readExternalNetworkDir
		t.Cleanup(func() { readExternalNetworkDir = origDir })
		injected := errors.New("permission denied")
		readExternalNetworkDir = func(string) ([]os.DirEntry, error) {
			return nil, injected
		}

		set, err := FindExternallyManagedErr(t.TempDir())
		if !errors.Is(err, injected) {
			t.Fatalf("FindExternallyManagedErr err = %v, want wrapped %v", err, injected)
		}
		if !set.Incomplete() || !errors.Is(set.Err(), injected) {
			t.Fatalf("set.Incomplete()=%v err=%v, want true/%v", set.Incomplete(), set.Err(), injected)
		}
		if !set.Matches("eth1", "52:54:00:aa:bb:cc") {
			t.Fatal("Matches must fail closed (true) on incomplete scan")
		}
		if !set.MatchesForApply("eth1", "52:54:00:aa:bb:cc") {
			t.Fatal("MatchesForApply must fail closed (true) on incomplete scan")
		}
		if !set.MatchesChildByName("ge-0-0-1.999", "ge-0-0-1", "52:54:00:aa:bb:cc") {
			t.Fatal("MatchesChildByName must fail closed (true) on incomplete scan")
		}

		// Real OS ENOTDIR (works even as root): passing a regular file as dir.
		readExternalNetworkDir = origDir
		notADir := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(notADir, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		realSet, realErr := FindExternallyManagedErr(notADir)
		if realErr == nil || !realSet.Incomplete() {
			t.Fatalf("ENOTDIR must produce incomplete set with error, got incomplete=%v err=%v", realSet.Incomplete(), realErr)
		}
		if !realSet.Matches("eth1", "") || !realSet.MatchesForApply("eth1", "") || !realSet.MatchesChildByName("eth1.10", "eth1", "") {
			t.Fatal("ENOTDIR incomplete set must fail closed on all match predicates")
		}
	})

	t.Run("ReadFile error on one candidate fails closed and suppresses unmanaged unit", func(t *testing.T) {
		stubNetworkctl9886(t)
		dir := t.TempDir()
		badFile := filepath.Join(dir, "20-operator.network")
		if err := os.WriteFile(badFile, []byte("[Match]\nName=eth1\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		origFile := readExternalNetworkFile
		t.Cleanup(func() { readExternalNetworkFile = origFile })
		injected := errors.New("simulated EIO reading external unit")
		readExternalNetworkFile = func(name string) ([]byte, error) {
			if name == badFile {
				return nil, injected
			}
			return origFile(name)
		}

		set, err := FindExternallyManagedErr(dir)
		if !errors.Is(err, injected) || !set.Incomplete() {
			t.Fatalf("FindExternallyManagedErr = (incomplete=%v, err=%v), want true/%v", set.Incomplete(), err, injected)
		}
		if !set.Matches("eth1", "") || !set.MatchesForApply("eth1", "") || !set.MatchesChildByName("ge-0-0-1.200", "ge-0-0-1", "") {
			t.Fatal("candidate ReadFile error must fail closed across all predicates")
		}

		// Manager.Apply must NOT write an always-down unmanaged unit for eth1,
		// while still writing configured managed units normally.
		err = NewInDir(dir).Apply([]InterfaceConfig{
			{Name: "eth1", MACAddress: "52:54:00:aa:bb:cc", Unmanaged: true},
			{Name: "ge-0-0-0", MACAddress: "52:54:00:11:22:33", Addresses: []string{"192.0.2.1/24"}},
		})
		if err != nil {
			t.Fatalf("Manager.Apply: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, filePrefix+"eth1.network")); !os.IsNotExist(statErr) {
			t.Fatalf("Apply wrote unmanaged always-down unit despite incomplete scan (stat err=%v)", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(dir, filePrefix+"ge-0-0-0.network")); statErr != nil {
			t.Fatalf("Apply must still write configured interface unit (stat err=%v)", statErr)
		}
	})

	t.Run("incomplete scan preserves pre-existing unmanaged always-down unit even when omitted by compiler", func(t *testing.T) {
		stubNetworkctl9886(t)
		dir := t.TempDir()
		badFile := filepath.Join(dir, "20-operator.network")
		if err := os.WriteFile(badFile, []byte("[Match]\nName=eth9\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Pre-create an existing xpf unmanaged always-down unit (eth1) and a
		// deleted configured unit (old0) on disk.
		mgr := NewInDir(dir)
		if err := mgr.Apply([]InterfaceConfig{
			{Name: "eth1", MACAddress: "52:54:00:aa:bb:cc", Unmanaged: true},
			{Name: "old0", MACAddress: "52:54:00:11:22:33", Addresses: []string{"192.0.2.9/24"}},
		}); err != nil {
			t.Fatalf("seed Apply: %v", err)
		}
		eth1Unit := filepath.Join(dir, filePrefix+"eth1.network")
		old0Unit := filepath.Join(dir, filePrefix+"old0.network")
		if _, err := os.Stat(eth1Unit); err != nil {
			t.Fatalf("premise: seed Apply must write %s: %v", eth1Unit, err)
		}

		origFile := readExternalNetworkFile
		t.Cleanup(func() { readExternalNetworkFile = origFile })
		readExternalNetworkFile = func(name string) ([]byte, error) {
			if name == badFile {
				return nil, errors.New("simulated EIO reading external unit")
			}
			return origFile(name)
		}

		// Case A: eth1 passed explicitly as Unmanaged: true while scan is incomplete.
		if err := mgr.Apply([]InterfaceConfig{
			{Name: "eth1", MACAddress: "52:54:00:aa:bb:cc", Unmanaged: true},
		}); err != nil {
			t.Fatalf("Apply (explicit Unmanaged): %v", err)
		}
		if _, err := os.Stat(eth1Unit); err != nil {
			t.Fatalf("pre-existing always-down unit must survive incomplete scan when passed as Unmanaged: %v", err)
		}
		if _, err := os.Stat(old0Unit); !os.IsNotExist(err) {
			t.Fatalf("deleted configured unit old0 should still be swept; stat err=%v", err)
		}

		// Case B: real compiler -> networkd pipeline where stripUnmanagedInterfaces
		// omitted eth1 from interfaces completely on incomplete scan.
		if err := mgr.Apply([]InterfaceConfig{
			{Name: "ge-0-0-0", MACAddress: "52:54:00:44:55:66", Addresses: []string{"192.0.2.1/24"}},
		}); err != nil {
			t.Fatalf("Apply (omitted Unmanaged): %v", err)
		}
		raw, err := os.ReadFile(eth1Unit)
		if err != nil || !strings.Contains(string(raw), "ActivationPolicy=always-down") {
			t.Fatalf("pre-existing always-down unit must survive incomplete scan when omitted from interfaces; raw=%q err=%v", raw, err)
		}
		if _, err := os.Stat(filepath.Join(dir, filePrefix+"ge-0-0-0.network")); err != nil {
			t.Fatalf("configured interface ge-0-0-0 must still be written: %v", err)
		}
	})

	t.Run("real EISDIR via symlink-to-dir candidate fails closed even as root", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "subdir")
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(sub, filepath.Join(dir, "20-dir-link.network")); err != nil {
			t.Fatal(err)
		}
		set, err := FindExternallyManagedErr(dir)
		if err == nil || !set.Incomplete() {
			t.Fatalf("symlink-to-dir candidate must mark scan incomplete, got incomplete=%v err=%v", set.Incomplete(), err)
		}
		if !set.Matches("eth1", "") || !set.MatchesChildByName("ge-0-0-1.100", "ge-0-0-1", "") {
			t.Fatal("symlink-to-dir incomplete scan must fail closed")
		}
	})

	t.Run("genuinely empty and absent directories remain complete and permit normal cleanup", func(t *testing.T) {
		stubNetworkctl9886(t)
		emptyDir := t.TempDir()
		set, err := FindExternallyManagedErr(emptyDir)
		if err != nil || set.Incomplete() {
			t.Fatalf("empty dir must be complete, got incomplete=%v err=%v", set.Incomplete(), err)
		}
		if set.Matches("eth1", "") || set.MatchesForApply("eth1", "") || set.MatchesChildByName("ge-0-0-1.100", "ge-0-0-1", "") {
			t.Fatal("complete empty dir must return false on all predicates")
		}
		if err := NewInDir(emptyDir).Apply([]InterfaceConfig{{Name: "eth1", Unmanaged: true}}); err != nil {
			t.Fatalf("Apply in empty dir: %v", err)
		}
		raw, err := os.ReadFile(filepath.Join(emptyDir, filePrefix+"eth1.network"))
		if err != nil || !strings.Contains(string(raw), "ActivationPolicy=always-down") {
			t.Fatalf("complete empty dir must still write always-down unmanaged unit; raw=%q err=%v", raw, err)
		}

		absentDir := filepath.Join(t.TempDir(), "does-not-exist")
		absentSet, absentErr := FindExternallyManagedErr(absentDir)
		if absentErr != nil || absentSet.Incomplete() {
			t.Fatalf("absent dir must be complete empty set, got incomplete=%v err=%v", absentSet.Incomplete(), absentErr)
		}
		if absentSet.Matches("eth1", "") || absentSet.MatchesForApply("eth1", "") || absentSet.MatchesChildByName("ge-0-0-1.100", "ge-0-0-1", "") {
			t.Fatal("absent dir must return false on all predicates")
		}
	})
}
