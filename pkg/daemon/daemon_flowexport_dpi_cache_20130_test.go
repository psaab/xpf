package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

// TestFlowExportDPIAppNameResolvedFromCachedTableWithoutDiskIO20130 pins #20130:
// protocols-file rules are parsed once at config apply / reconcileFlowExporters
// into an immutable atomic table. Subsequent session open/close resolutions
// must not open or re-read the protocols-file from disk under flowStateMu, and
// a new config generation must refresh the table.
func TestFlowExportDPIAppNameResolvedFromCachedTableWithoutDiskIO20130(t *testing.T) {
	dir := t.TempDir()
	protoPath := filepath.Join(dir, "protocols.txt")
	if err := os.WriteFile(protoPath, []byte("tcp:8443@CorpPortal:internal\n"), 0o600); err != nil {
		t.Fatalf("write protocols-file v1: %v", err)
	}
	rulesV1, err := appid.LoadProtocolsFile(protoPath)
	if err != nil || len(rulesV1) != 1 {
		t.Fatalf("LoadProtocolsFile v1 = (%+v, %v)", rulesV1, err)
	}
	corpID := uint16(rulesV1[0].AppID)

	d := newFlowTestDaemon()
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)

	cfgV1 := &config.Config{
		Services: config.ServicesConfig{
			AppID: &config.AppIDConfig{
				ProtocolsFile: protoPath,
			},
		},
	}
	d.reconcileFlowExporters(cfgV1)

	// Remove the file from disk AFTER reconcile: if resolveFlowExportAppName
	// touched the filesystem on the event callback path, resolution would fail.
	if err := os.Remove(protoPath); err != nil {
		t.Fatalf("remove protocols-file v1: %v", err)
	}

	got := d.resolveFlowExportAppName(logging.EventRecord{
		Type:    "SESSION_CLOSE",
		AppID:   corpID,
		AppName: "",
	})
	if got != "CorpPortal" {
		t.Fatalf("resolveFlowExportAppName(empty) = %q, want %q from cached table", got, "CorpPortal")
	}

	gotUnknown := d.resolveFlowExportAppName(logging.EventRecord{
		Type:    "SESSION_OPEN",
		AppID:   corpID,
		AppName: "UNKNOWN",
	})
	if gotUnknown != "CorpPortal" {
		t.Fatalf("resolveFlowExportAppName(UNKNOWN) = %q, want %q from cached table", gotUnknown, "CorpPortal")
	}

	// Already-resolved AppName passes through unchanged.
	gotPreset := d.resolveFlowExportAppName(logging.EventRecord{
		Type:    "SESSION_CLOSE",
		AppID:   corpID,
		AppName: "junos-https",
	})
	if gotPreset != "junos-https" {
		t.Fatalf("resolveFlowExportAppName(preset) = %q, want %q", gotPreset, "junos-https")
	}

	// Generation-change refresh: write v2 protocols-file and reconcile again.
	protoPathV2 := filepath.Join(dir, "protocols-v2.txt")
	if err := os.WriteFile(protoPathV2, []byte("tcp:9443@UpdatedPortal:internal\n"), 0o600); err != nil {
		t.Fatalf("write protocols-file v2: %v", err)
	}
	rulesV2, err := appid.LoadProtocolsFile(protoPathV2)
	if err != nil || len(rulesV2) != 1 {
		t.Fatalf("LoadProtocolsFile v2 = (%+v, %v)", rulesV2, err)
	}
	updatedID := uint16(rulesV2[0].AppID)

	cfgV2 := &config.Config{
		Services: config.ServicesConfig{
			AppID: &config.AppIDConfig{
				ProtocolsFile: protoPathV2,
			},
		},
	}
	d.reconcileFlowExporters(cfgV2)
	if err := os.Remove(protoPathV2); err != nil {
		t.Fatalf("remove protocols-file v2: %v", err)
	}

	if got := d.resolveFlowExportAppName(logging.EventRecord{AppID: updatedID}); got != "UpdatedPortal" {
		t.Fatalf("resolveFlowExportAppName(v2) = %q, want %q", got, "UpdatedPortal")
	}
	if got := d.resolveFlowExportAppName(logging.EventRecord{AppID: corpID}); got != "" {
		t.Fatalf("stale v1 AppID still resolved after v2 generation refresh: got %q, want empty", got)
	}
}
