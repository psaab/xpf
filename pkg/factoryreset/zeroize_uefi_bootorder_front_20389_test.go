package factoryreset

import (
	"os"
	"path/filepath"
	"testing"
)

// #20389: zeroize preserves /var/lib/xpf/kernel-floor and the promoted ESP
// slot, so it must ALSO preserve /var/lib/xpf/uefi-bootorder-front. Deleting
// uefi-bootorder-front while retaining kernel-floor caused fresh-NVRAM recovery
// (xpf-uefi-slots) before the first post-reset boot to seed superseded xpf-A
// below the surviving floor.

func TestZeroizePreservesUEFIBootOrderFrontPairedWithKernelFloor20389(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	configDir := filepath.Join(root, "etc", "xpf")
	varLibXPF := filepath.Join(root, "var", "lib", "xpf")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(varLibXPF, 0o755); err != nil {
		t.Fatal(err)
	}
	frontPath := filepath.Join(varLibXPF, "uefi-bootorder-front")
	floorPath := filepath.Join(varLibXPF, "kernel-floor")
	snmpPath := filepath.Join(varLibXPF, "snmp-engine-id")
	if err := os.WriteFile(frontPath, []byte("xpf-B\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(floorPath, []byte("6.14.0-10-generic\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snmpPath, []byte("prior-tenant-snmp\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := PerformZeroizeWipe(configDir, "xpf.conf", ""); err != nil {
		t.Fatalf("PerformZeroizeWipe: %v", err)
	}
	// Tenant identity under /var/lib/xpf is still erased...
	if _, err := os.Lstat(snmpPath); !os.IsNotExist(err) {
		t.Errorf("snmp-engine-id should still be erased (err=%v)", err)
	}
	// ...while anti-rollback promoted-slot state survives together with kernel-floor.
	gotFront, err := os.ReadFile(frontPath)
	if err != nil {
		t.Fatalf("uefi-bootorder-front was erased by zeroize: %v", err)
	}
	if string(gotFront) != "xpf-B\n" {
		t.Fatalf("uefi-bootorder-front = %q, want %q", string(gotFront), "xpf-B\n")
	}
	gotFloor, err := os.ReadFile(floorPath)
	if err != nil || string(gotFloor) != "6.14.0-10-generic\n" {
		t.Fatalf("kernel-floor = %q (err=%v), want 6.14.0-10-generic", string(gotFloor), err)
	}
}
