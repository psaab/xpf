package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestFactoryResetConfigDirErasesDHCPLeaseStore19263 pins #19263:
// FactoryResetConfigDir must erase durable DHCPv4/DHCPv6 client lease files
// (dhcp-lease-*), their editor backups (~, .bak, .old, .orig), and their
// crash-leaked fsatomic write temps (.dhcp-lease-*.tmp-*), while preserving
// unrelated siblings under the config root (#5768 scoping).
func TestFactoryResetConfigDirErasesDHCPLeaseStore19263(t *testing.T) {
	dir := t.TempDir()
	seed := func(name string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("PRIOR-TENANT-LEASE-19263"), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	erased := []string{
		"dhcp-lease-wan0-v4",
		"dhcp-lease-wan0-v6",
		"dhcp-lease-ge-0-0-0.100-v6",
		"dhcp-lease-wan0-v4~",
		"dhcp-lease-wan0-v4.bak",
		"dhcp-lease-wan0-v6.old",
		"dhcp-lease-wan0-v6.orig",
		fsatomic.TempPrefix("dhcp-lease-wan0-v4") + "123456",
		fsatomic.TempPrefix("dhcp-lease-wan0-v6") + "abcdef",
	}
	for _, name := range erased {
		seed(name)
	}

	preserved := []string{
		"neighbor.conf",
		"dhcp-notes.txt",
		"dhcp-notes.txt.bak",
	}
	for _, name := range preserved {
		seed(name)
	}

	if err := FactoryResetConfigDir(dir, "xpf.conf"); err != nil {
		t.Fatalf("FactoryResetConfigDir: %v", err)
	}

	for _, name := range erased {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("DHCP client lease artifact survived FactoryResetConfigDir: %s (err=%v)", name, err)
		}
	}
	for _, name := range preserved {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			t.Errorf("unowned sibling deleted by FactoryResetConfigDir: %s (%v)", name, err)
		}
	}
}

// TestFactoryResetConfigDirSymlinkAndHardlinkDHCPLease19263 verifies that
// dhcp-lease-* files inherit the fail-closed symlink refusal (#9013) and
// hardlink reporting (#10135) discipline of FactoryResetConfigDir.
func TestFactoryResetConfigDirSymlinkAndHardlinkDHCPLease19263(t *testing.T) {
	outer := t.TempDir()
	dir := filepath.Join(outer, "etc-xpf")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir configDir: %v", err)
	}

	symTarget := filepath.Join(outer, "outside-lease-target")
	if err := os.WriteFile(symTarget, []byte("OUTSIDE-BYTES"), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	symPath := filepath.Join(dir, "dhcp-lease-wan0-v4")
	if err := os.Symlink(symTarget, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	hlSibling := filepath.Join(outer, "hardlink-sibling")
	if err := os.WriteFile(hlSibling, []byte("HARDLINKED-LEASE"), 0o644); err != nil {
		t.Fatalf("write hardlink sibling: %v", err)
	}
	hlPath := filepath.Join(dir, "dhcp-lease-wan0-v6")
	if err := os.Link(hlSibling, hlPath); err != nil {
		t.Fatalf("hardlink: %v", err)
	}

	err := FactoryResetConfigDir(dir, "xpf.conf")
	if err == nil {
		t.Fatal("FactoryResetConfigDir must fail when dhcp-lease-* is a symlink or hardlink")
	}
	var symErr *FactoryResetSymlinkError
	if !errors.As(err, &symErr) || len(symErr.Skipped) != 1 || symErr.Skipped[0].Path != symPath {
		t.Fatalf("expected FactoryResetSymlinkError naming %s, got %v", symPath, err)
	}
	var hlErr *FactoryResetHardlinkError
	if !errors.As(err, &hlErr) || len(hlErr.Paths) != 1 || hlErr.Paths[0].Path != hlPath {
		t.Fatalf("expected FactoryResetHardlinkError naming %s, got %v", hlPath, err)
	}
	if got, rerr := os.ReadFile(symTarget); rerr != nil || string(got) != "OUTSIDE-BYTES" {
		t.Fatalf("symlink target modified or removed: %q err=%v", got, rerr)
	}
}
