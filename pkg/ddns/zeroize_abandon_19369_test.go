package ddns

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
)

func captureSlogForTest19369(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

func TestEraseStateAbandonErasesPublishedDegradedAndQuarantined_19369(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "interface-ddns-state.json")
	scope := ScopeKey{Family: FamilyV4, Interface: "ge-0/0/0", Unit: 0, PolicyID: "removed-provider", FQDN: "wan.example.test"}
	owned := ownedRecord{
		Family:             4,
		Identity:           "router",
		FQDN:               "wan.example.test",
		AddrText:           "203.0.113.10",
		ForwardType:        "A",
		TTL:                300,
		ClientID:           "secret-client-id-sentinel-19369",
		BackendFingerprint: "fp-sentinel-should-not-log-19369",
	}.withScope(scope)
	writeResetState10769(t, statePath, owned)

	marker := degradedMarkerPath(statePath)
	if err := os.WriteFile(marker, []byte("corrupt prior state\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	quarantined := statePath + ".corrupt-20261209T010203Z"
	if err := os.WriteFile(quarantined, []byte("{corrupt-raw-sentinel-19369"), 0o600); err != nil {
		t.Fatal(err)
	}
	crashTemp := filepath.Join(dir, fsatomic.TempPrefix(statePath)+"999")
	if err := os.WriteFile(crashTemp, []byte(`{"version":1,"records":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default CheckStateEmpty / EraseStateIfEmpty MUST remain fail-closed.
	if err := CheckStateEmpty(statePath); err == nil {
		t.Fatal("default CheckStateEmpty must fail closed on non-empty/degraded/quarantined store")
	}
	if err := EraseStateIfEmpty(statePath); err == nil {
		t.Fatal("default EraseStateIfEmpty must fail closed on non-empty/degraded/quarantined store")
	}

	logs := captureSlogForTest19369(t)
	report, err := EraseStateAbandon(statePath, "interface")
	if err != nil {
		t.Fatalf("EraseStateAbandon: %v", err)
	}
	if len(report.Records) != 1 || report.Records[0].FQDN != "wan.example.test" || report.Records[0].Provider != "removed-provider" {
		t.Fatalf("unexpected abandoned report records: %+v", report.Records)
	}
	if !report.HadDegradedMarker || len(report.QuarantinedFiles) != 1 {
		t.Fatalf("expected degraded marker and 1 quarantined file in report, got %+v", report)
	}

	for _, p := range []string{statePath, marker, quarantined, crashTemp} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be erased, lstat err=%v", p, err)
		}
	}
	if residue, err := ListStateResidue(statePath); err != nil || len(residue) != 0 {
		t.Fatalf("expected no state residue after abandon, got residue=%v err=%v", residue, err)
	}
	if temps, err := ListCrashTemps(statePath); err != nil || len(temps) != 0 {
		t.Fatalf("expected no crash temps after abandon, got temps=%v err=%v", temps, err)
	}
	if err := CheckStateEmpty(statePath); err != nil {
		t.Fatalf("store must be provably empty after abandon erase: %v", err)
	}

	logged := logs.String()
	for _, want := range []string{"wan.example.test", "203.0.113.10", "removed-provider"} {
		if !strings.Contains(logged, want) {
			t.Errorf("abandon audit log missing %q:\n%s", want, logged)
		}
	}
	for _, secret := range []string{"secret-client-id-sentinel-19369", "fp-sentinel-should-not-log-19369", "corrupt-raw-sentinel-19369"} {
		if strings.Contains(logged, secret) {
			t.Errorf("abandon audit log leaked sensitive/raw token %q:\n%s", secret, logged)
		}
	}
}

func TestEraseStateAbandonCorruptStoreErasesWithoutLoggingRawBytes_19369(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "dhcp-ddns-state.json")
	if err := os.WriteFile(statePath, []byte(`{not-valid-json SECRET-CORRUPT-BYTES-19369`), 0o600); err != nil {
		t.Fatal(err)
	}

	logs := captureSlogForTest19369(t)
	report, err := EraseStateAbandon(statePath, "dhcp")
	if err != nil {
		t.Fatalf("EraseStateAbandon on corrupt store: %v", err)
	}
	if !report.Corrupt {
		t.Fatalf("expected report.Corrupt=true, got %+v", report)
	}
	if _, err := os.Lstat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt state file survived abandon erase: %v", err)
	}
	if strings.Contains(logs.String(), "SECRET-CORRUPT-BYTES-19369") {
		t.Fatalf("corrupt abandon log leaked raw file contents:\n%s", logs.String())
	}
}

func TestEraseStateAbandonRefusesSymlinkAndHardlink_19369(t *testing.T) {
	t.Run("symlink canonical", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "outside.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dir, "interface-ddns-state.json")
		if err := os.Symlink(target, statePath); err != nil {
			t.Fatal(err)
		}
		var symErr *configstore.FactoryResetSymlinkError
		if err := CheckStateErasableForAbandon(statePath); !errors.As(err, &symErr) {
			t.Fatalf("CheckStateErasableForAbandon must refuse symlink with FactoryResetSymlinkError, got %v", err)
		}
		if _, err := EraseStateAbandon(statePath, "interface"); !errors.As(err, &symErr) {
			t.Fatalf("EraseStateAbandon must refuse symlink with FactoryResetSymlinkError, got %v", err)
		}
		if body, err := os.ReadFile(target); err != nil || string(body) != "keep" {
			t.Fatalf("symlink target modified: body=%q err=%v", body, err)
		}
	})

	t.Run("symlink quarantined", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "outside.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dir, "interface-ddns-state.json")
		if err := os.Symlink(target, statePath+".corrupt-20261209T000000Z"); err != nil {
			t.Fatal(err)
		}
		var symErr *configstore.FactoryResetSymlinkError
		if _, err := EraseStateAbandon(statePath, "interface"); !errors.As(err, &symErr) {
			t.Fatalf("EraseStateAbandon must refuse symlinked quarantine file, got %v", err)
		}
	})

	t.Run("hardlink canonical", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "dhcp-ddns-state.json")
		sibling := filepath.Join(dir, "sibling.json")
		if err := os.WriteFile(statePath, []byte(`{"version":1,"records":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(statePath, sibling); err != nil {
			t.Fatal(err)
		}
		var linkErr *configstore.FactoryResetHardlinkError
		if err := CheckStateErasableForAbandon(statePath); !errors.As(err, &linkErr) {
			t.Fatalf("CheckStateErasableForAbandon must refuse hardlink, got %v", err)
		}
		if _, err := EraseStateAbandon(statePath, "dhcp"); !errors.As(err, &linkErr) {
			t.Fatalf("EraseStateAbandon must refuse hardlink, got %v", err)
		}
		if _, err := os.Lstat(statePath); err != nil {
			t.Fatalf("hardlinked canonical must not be unlinked on refusal: %v", err)
		}
	})
}

func TestManagersAbandonForResetClearsStateWithoutWireCalls_19369(t *testing.T) {
	t.Run("surface A orphan and failing provider", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "surface-a.json")
		oldProv := &config.DDNSProvider{Name: "old", Backend: "generic", URLTemplate: "https://ddns.example/upd?p=%p"}
		scope := ScopeKey{Family: FamilyV4, Interface: "ge-0/0/0", PolicyID: "old", FQDN: "edge.example.test"}
		owned := ownedRecord{
			Family: 4, Identity: "router", FQDN: "edge.example.test", AddrText: "198.51.100.7",
			ForwardType: "A", TTL: 300, BackendFingerprint: backendFingerprint(oldProv),
		}.withScope(scope)
		writeResetState10769(t, statePath, owned)

		updater := newFakeUpdater()
		m := newSurfaceAManagerForTesting(statePath, updater, time.Now)
		m.newBackend = func(*config.DDNSProvider, string, int) (DNSUpdater, error) { return updater, nil }

		// Default WithdrawForReset fails closed when provider is absent from catalog.
		if err := m.WithdrawForReset(context.Background(), map[string]*config.DDNSProvider{}); err == nil {
			t.Fatal("default WithdrawForReset must fail closed on removed provider")
		}
		if len(m.state.all()) != 1 {
			t.Fatalf("failed default WithdrawForReset must keep ownership, got %d", len(m.state.all()))
		}

		abandoned := m.AbandonForReset()
		if len(abandoned) != 1 || abandoned[0].FQDN != "edge.example.test" {
			t.Fatalf("AbandonForReset returned %+v, want edge.example.test", abandoned)
		}
		if len(updater.deletes) != 0 {
			t.Fatalf("AbandonForReset must issue zero wire deletes, got %d", len(updater.deletes))
		}
		if len(m.state.all()) != 0 {
			t.Fatalf("AbandonForReset must clear in-memory records, got %d", len(m.state.all()))
		}
		if len(m.WireRRClaims()) != 0 {
			t.Fatalf("AbandonForReset must clear WireRRClaims, got %d", len(m.WireRRClaims()))
		}
	})

	t.Run("surface B failing delete and degraded", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "dhcp-ddns.json")
		cfg := &config.DHCPDynamicDNSConfig{Enabled: true, Backend: "rfc2136", RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "192.0.2.53:53"}}
		owned := ownedRecord{
			Family: 4, Identity: "client", Address: "192.0.2.9", FQDN: "host.example.test",
			ForwardType: "A", PTRName: "9.2.0.192.in-addr.arpa", TTL: 300,
			BackendFingerprint: dhcpBackendFingerprint(policyFromConfig(cfg), cfg),
		}
		writeResetState10769(t, statePath, owned)

		updater := newFakeUpdater()
		updater.failDel["host.example.test"] = true
		m := newManagerForTesting(nil, updater, statePath, "", "", "node0", time.Now)
		m.newUpdater = func(ddnsPolicy, *config.DHCPDynamicDNSConfig) (DNSUpdater, error) { return updater, nil }

		if err := m.WithdrawForReset(context.Background(), &config.DHCPServerConfig{DynamicDNS: cfg}); err == nil {
			t.Fatal("default Surface B WithdrawForReset must fail closed on DeleteLease error")
		}
		m.degraded = true
		m.degradedReason = "simulated degradation"

		abandoned := m.AbandonForReset()
		if len(abandoned) != 1 || abandoned[0].FQDN != "host.example.test" {
			t.Fatalf("AbandonForReset returned %+v, want host.example.test", abandoned)
		}
		if m.degraded || len(m.state.all()) != 0 || len(m.WireRRClaims()) != 0 {
			t.Fatalf("AbandonForReset must clear degraded/records/claims: degraded=%v records=%d claims=%d",
				m.degraded, len(m.state.all()), len(m.WireRRClaims()))
		}
	})
}

// #19369 fold-1: readBoundedStateFile opens with fsatomic.OpenRegularNoFollow
// (O_NOFOLLOW|O_NONBLOCK + fstat) so a TOCTOU swap to a symlink or FIFO fails
// closed immediately without following the symlink or hanging on a FIFO.
func TestReadBoundedStateFileRefusesSymlinkAndFIFO_19369(t *testing.T) {
	t.Run("symlink refused with ELOOP", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.json")
		if err := os.WriteFile(target, []byte(`{"version":1,"records":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "ddns-state.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := readBoundedStateFile(link)
		if !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("readBoundedStateFile(symlink) = %v, want syscall.ELOOP", err)
		}
		if errors.Is(err, errDDNSStateCorrupt) {
			t.Fatalf("symlink refusal must not classify as corrupt/quarantinable: %v", err)
		}
	})

	t.Run("FIFO refused immediately with NotRegularFileError", func(t *testing.T) {
		dir := t.TempDir()
		fifo := filepath.Join(dir, "ddns-state.json")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		_, err := readBoundedStateFile(fifo)
		var notReg *fsatomic.NotRegularFileError
		if !errors.As(err, &notReg) {
			t.Fatalf("readBoundedStateFile(fifo) = %v, want *fsatomic.NotRegularFileError", err)
		}
	})
}
