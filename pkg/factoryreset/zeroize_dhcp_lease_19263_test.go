package factoryreset

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestPerformZeroizeWipeErasesDHCPLeaseStore19263 pins #19263:
// PerformZeroizeWipe must erase both IPv4 (dhcp-lease-wan0-v4) and IPv6/PD-only
// (dhcp-lease-wan0-v6) persisted lease files, their editor backups, and their
// fsatomic crash temps from the configured config root.
func TestPerformZeroizeWipeErasesDHCPLeaseStore19263(t *testing.T) {
	root := t.TempDir()
	hermeticWipe10100(t, root)
	configDir := filepath.Join(root, "etc-xpf")

	mustWriteFile(t, filepath.Join(configDir, ".configdb", "master.key"), []byte("key"))
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "active.json"), []byte("{}"))
	mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system { host-name fw; }\n"))
	mustWriteFile(t, filepath.Join(configDir, "dhcpv6-duid-wan0"), []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 1})

	leaseArtifacts := []string{
		filepath.Join(configDir, "dhcp-lease-wan0-v4"),
		filepath.Join(configDir, "dhcp-lease-wan0-v6"),
		filepath.Join(configDir, "dhcp-lease-wan0-v4.bak"),
		filepath.Join(configDir, "dhcp-lease-wan0-v6~"),
		filepath.Join(configDir, fsatomic.TempPrefix("dhcp-lease-wan0-v6")+"9999"),
	}
	for _, path := range leaseArtifacts {
		mustWriteFile(t, path, []byte(`{"version":1,"interface":"wan0"}`))
	}

	if err := PerformZeroizeWipe(configDir, "xpf.conf", ""); err != nil {
		t.Fatalf("PerformZeroizeWipe: %v", err)
	}

	for _, path := range append(leaseArtifacts, filepath.Join(configDir, "dhcpv6-duid-wan0")) {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("DHCP client artifact survived PerformZeroizeWipe: %s (err=%v)", path, err)
		}
	}
}

// TestFinalEraseVerificationCatchesSurvivingDHCPLease19263 verifies that
// wipeFinalEraseVerification fails closed if any dhcp-lease-* canonical file,
// backup, or fsatomic crash temp survives in configDir, while ignoring
// unrelated sibling files.
func TestFinalEraseVerificationCatchesSurvivingDHCPLease19263(t *testing.T) {
	cases := []struct {
		name     string
		filename string
	}{
		{name: "v4_canonical", filename: "dhcp-lease-wan0-v4"},
		{name: "v6_pd_canonical", filename: "dhcp-lease-wan0-v6"},
		{name: "editor_backup", filename: "dhcp-lease-wan0-v6.bak"},
		{name: "fsatomic_temp", filename: fsatomic.TempPrefix("dhcp-lease-wan0-v6") + "12345"},
		{name: "v6_duid_canonical", filename: "dhcpv6-duid-wan0"},
		{name: "v6_duid_backup", filename: "dhcpv6-duid-wan0.bak"},
		{name: "v6_duid_fsatomic_temp", filename: fsatomic.TempPrefix("dhcpv6-duid-wan0") + "54321"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			isolateZeroizeSealPaths(t, root)
			configDir := filepath.Join(root, "etc-xpf")
			target := filepath.Join(configDir, tc.filename)
			mustWriteFile(t, target, []byte(`{"version":1,"interface":"wan0"}`))

			err := wipeFinalEraseVerification(Completion{configDir: configDir})
			if err == nil {
				t.Fatalf("wipeFinalEraseVerification succeeded with %s still present", target)
			}
			if !strings.Contains(err.Error(), target) || !strings.Contains(err.Error(), "present at final verification") {
				t.Fatalf("final verification error = %q, want it to name %s", err, target)
			}

			if err := os.Remove(target); err != nil {
				t.Fatalf("remove %s: %v", target, err)
			}
			// Unrelated sibling must not trip final verification.
			mustWriteFile(t, filepath.Join(configDir, "neighbor.txt"), []byte("unowned"))
			if err := wipeFinalEraseVerification(Completion{configDir: configDir}); err != nil {
				t.Fatalf("wipeFinalEraseVerification after cleanup: %v", err)
			}
		})
	}
}

// TestPerformZeroizeWipeFailsClosedWhenDHCPLeaseSurvives19263 verifies end-to-end
// that when a dhcp-lease-* entry cannot be erased (e.g. symlink refused by
// wipeConfigDir), PerformZeroizeWipe fails closed, reports final-verification
// failure, and retains the pending boot gate marker.
func TestPerformZeroizeWipeFailsClosedWhenDHCPLeaseSurvives19263(t *testing.T) {
	root := t.TempDir()
	hermeticWipe10100(t, root)
	configDir := filepath.Join(root, "etc-xpf")
	mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system { host-name fw; }\n"))

	outside := filepath.Join(root, "prior-tenant-lease")
	mustWriteFile(t, outside, []byte(`{"version":1,"interface":"wan0"}`))
	leaseLink := filepath.Join(configDir, "dhcp-lease-wan0-v6")
	if err := os.Symlink(outside, leaseLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	err := PerformZeroizeWipe(configDir, "xpf.conf", "")
	if err == nil {
		t.Fatal("PerformZeroizeWipe succeeded with surviving dhcp-lease-wan0-v6 symlink")
	}
	if !strings.Contains(err.Error(), leaseLink) || !strings.Contains(err.Error(), "present at final verification") {
		t.Fatalf("error = %q, want final-verification failure naming %s", err, leaseLink)
	}
	if pending, perr := configstore.IsFactoryResetPending(configDir); perr != nil || !pending {
		t.Fatalf("pending marker must remain intact on failed wipe: pending=%v err=%v", pending, perr)
	}
}
