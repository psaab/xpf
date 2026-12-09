package factoryreset

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ddns"
)

func TestPerformZeroizeWipeAbandonDDNSUnblocksUnresolvedOwnership_19369(t *testing.T) {
	root := t.TempDir()
	hermeticWipe10100(t, root)
	configDir := filepath.Join(root, "etc", "xpf")
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "master.key"), []byte("key"))
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "active.json"), []byte("tenant config"))
	mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system { host-name prior-tenant; }\n"))

	leaseState := `{"version":1,"records":[{"family":4,"identity":"client","address":"192.0.2.8","fqdn":"client.example.test","forward_type":"A","ptr_name":"8.2.0.192.in-addr.arpa","ttl":300,"backend_fingerprint":"fp1-test"}]}`
	surfaceAState := `{"version":1,"records":[{"family":4,"identity":"router","fqdn":"wan.example.test","addr_text":"198.51.100.2","forward_type":"A","ttl":300,"backend_fingerprint":"fp2-test","scope":{"Family":4,"Interface":"ge-0/0/0","PolicyID":"gone","FQDN":"wan.example.test"}}]}`
	mustWriteFile(t, wipeDDNSLeaseStatePath, []byte(leaseState))
	mustWriteFile(t, wipeDDNSSurfaceAPath, []byte(surfaceAState))
	surfaceAMarker := wipeDDNSSurfaceAPath + ".degraded"
	surfaceACorrupt := wipeDDNSSurfaceAPath + ".corrupt-20261209T010203Z"
	mustWriteFile(t, surfaceAMarker, []byte("degraded\n"))
	mustWriteFile(t, surfaceACorrupt, []byte("{bad-json"))

	helperPath := filepath.Join(root, "run", "xpf", "userspace-state.json")

	// Default ungated wipe MUST still fail closed and name the in-band remedy.
	err := PerformZeroizeWipeUngated(configDir, "xpf.conf", "", ZeroizeLogInventory{}, helperPath)
	if err == nil {
		t.Fatal("default PerformZeroizeWipeUngated must fail closed while DDNS ownership is unresolved")
	}
	if !errors.Is(err, errWipeDDNSOwnership) {
		t.Fatalf("expected errWipeDDNSOwnership, got %v", err)
	}
	if !strings.Contains(err.Error(), ddns.ZeroizeAbandonCommand) {
		t.Fatalf("default refusal must name %q, got %v", ddns.ZeroizeAbandonCommand, err)
	}
	if _, err := os.Lstat(filepath.Join(configDir, "xpf.conf")); err != nil {
		t.Fatalf("default refusal must preserve config before wipe: %v", err)
	}
	if _, err := os.Lstat(wipeDDNSSurfaceAPath); err != nil {
		t.Fatalf("default refusal must preserve DDNS ownership state: %v", err)
	}

	// Explicit local-only abandon override MUST erase config AND all DDNS state + residue.
	if err := PerformZeroizeWipeUngatedAbandonDDNS(configDir, "xpf.conf", "", ZeroizeLogInventory{}, helperPath); err != nil {
		t.Fatalf("PerformZeroizeWipeUngatedAbandonDDNS: %v", err)
	}
	for _, p := range []string{
		filepath.Join(configDir, ".configdb", "master.key"),
		filepath.Join(configDir, "xpf.conf"),
		wipeDDNSLeaseStatePath,
		wipeDDNSSurfaceAPath,
		surfaceAMarker,
		surfaceACorrupt,
	} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be absent after abandon wipe, lstat err=%v", p, err)
		}
	}
}

func TestPerformZeroizeWipeAbandonDDNSRefusesSymlinkBeforeErasingConfig_19369(t *testing.T) {
	root := t.TempDir()
	hermeticWipe10100(t, root)
	configDir := filepath.Join(root, "etc", "xpf")
	mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system { host-name keep-me; }\n"))

	target := filepath.Join(root, "outside-secret.txt")
	mustWriteFile(t, target, []byte("untouched"))
	if err := os.MkdirAll(filepath.Dir(wipeDDNSSurfaceAPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, wipeDDNSSurfaceAPath); err != nil {
		t.Fatal(err)
	}

	helperPath := filepath.Join(root, "run", "xpf", "userspace-state.json")
	err := PerformZeroizeWipePendingAbandonDDNS(configDir, "xpf.conf", "", ZeroizeLogInventory{}, helperPath)
	if err == nil {
		t.Fatal("abandon wipe must still fail closed on symlinked DDNS state")
	}
	var symErr *configstore.FactoryResetSymlinkError
	if !errors.As(err, &symErr) {
		t.Fatalf("expected FactoryResetSymlinkError, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(configDir, "xpf.conf")); err != nil {
		t.Fatalf("config must survive symlink refusal before wipe: %v", err)
	}
	if _, err := os.Lstat(configstore.FactoryResetPendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending marker must not be written before preflight passes: %v", err)
	}
}

// #19369 fold-1: destructive DDNS abandonment MUST be deferred past the
// early-abort gates (IPsec teardown and Kea stop). If Kea fails to stop
// (errWipeKeaStop), both DDNS ownership stores plus .degraded/.corrupt-*
// must survive untouched on disk for retry on BOTH pending and ungated paths.
func TestPerformZeroizeWipeAbandonDDNSPreservesStateWhenKeaStopFails_19369(t *testing.T) {
	modes := []struct {
		name string
		run  func(configDir, configBase, archiveDir string, inv ZeroizeLogInventory, helperPath string) error
	}{
		{"pending", PerformZeroizeWipePendingAbandonDDNS},
		{"ungated", PerformZeroizeWipeUngatedAbandonDDNS},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			root := t.TempDir()
			hermeticWipe10100(t, root)
			configDir := filepath.Join(root, "etc", "xpf")
			mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system { host-name keep-kea-fail; }\n"))

			leaseState := `{"version":1,"records":[{"family":4,"identity":"client","address":"192.0.2.8","fqdn":"client.example.test","forward_type":"A","ptr_name":"8.2.0.192.in-addr.arpa","ttl":300,"backend_fingerprint":"fp1-test"}]}`
			surfaceAState := `{"version":1,"records":[{"family":4,"identity":"router","fqdn":"wan.example.test","addr_text":"198.51.100.2","forward_type":"A","ttl":300,"backend_fingerprint":"fp2-test","scope":{"Family":4,"Interface":"ge-0/0/0","PolicyID":"gone","FQDN":"wan.example.test"}}]}`
			mustWriteFile(t, wipeDDNSLeaseStatePath, []byte(leaseState))
			mustWriteFile(t, wipeDDNSSurfaceAPath, []byte(surfaceAState))
			surfaceAMarker := wipeDDNSSurfaceAPath + ".degraded"
			surfaceACorrupt := wipeDDNSSurfaceAPath + ".corrupt-20261209T010203Z"
			mustWriteFile(t, surfaceAMarker, []byte("degraded\n"))
			mustWriteFile(t, surfaceACorrupt, []byte("{bad-json"))

			wipeStopKeaUnits = func() error { return errors.New("systemctl stop kea failed") }
			helperPath := filepath.Join(root, "run", "xpf", "userspace-state.json")

			err := m.run(configDir, "xpf.conf", "", ZeroizeLogInventory{}, helperPath)
			if err == nil || !errors.Is(err, errWipeKeaStop) {
				t.Fatalf("expected errWipeKeaStop, got %v", err)
			}
			for path, wantBody := range map[string]string{
				wipeDDNSLeaseStatePath: leaseState,
				wipeDDNSSurfaceAPath:   surfaceAState,
				surfaceAMarker:         "degraded\n",
				surfaceACorrupt:        "{bad-json",
			} {
				got, rerr := os.ReadFile(path)
				if rerr != nil || string(got) != wantBody {
					t.Errorf("DDNS artifact %s must survive Kea-stop abort untouched: body=%q err=%v", path, got, rerr)
				}
			}
		})
	}
}

// #19369 fold-1: wipeAbandonAndEraseDDNSState must re-check BOTH stores before
// unlinking either one, so a TOCTOU symlink on wipeDDNSSurfaceAPath fails
// closed without unlinking wipeDDNSLeaseStatePath.
func TestWipeAbandonAndEraseDDNSStatePreflightsBothStoresBeforeUnlinking_19369(t *testing.T) {
	root := t.TempDir()
	isolateZeroizeSealPaths(t, root)
	leaseState := `{"version":1,"records":[{"family":4,"identity":"client","address":"192.0.2.8","fqdn":"client.example.test","forward_type":"A","ptr_name":"8.2.0.192.in-addr.arpa","ttl":300,"backend_fingerprint":"fp1-test"}]}`
	mustWriteFile(t, wipeDDNSLeaseStatePath, []byte(leaseState))

	target := filepath.Join(root, "outside.txt")
	mustWriteFile(t, target, []byte("keep"))
	if err := os.Symlink(target, wipeDDNSSurfaceAPath); err != nil {
		t.Fatal(err)
	}

	err := wipeAbandonAndEraseDDNSState()
	var symErr *configstore.FactoryResetSymlinkError
	if !errors.Is(err, errWipeDDNSOwnership) || !errors.As(err, &symErr) {
		t.Fatalf("expected errWipeDDNSOwnership wrapping FactoryResetSymlinkError, got %v", err)
	}
	if got, rerr := os.ReadFile(wipeDDNSLeaseStatePath); rerr != nil || string(got) != leaseState {
		t.Fatalf("lease DDNS store must not be unlinked when Surface A store fails preflight: body=%q err=%v", got, rerr)
	}
}
