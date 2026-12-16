package userspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
)

func TestBuildDPIConfigSnapshotProtocolsFile_19812(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "custom-protocols.txt")
	// Includes multi-atom rule for CorpPortal + an ip:<cidr>:<port> rule that MUST
	// fail closed (never stripped to a wildcard port rule!).
	content := "# test protocols file\n" +
		"tcp:8443,tcp:8444-8450@CorpPortal:internal\n" +
		"host:\"*.corp.example\"@CorpWeb:web\n" +
		"ip:10.77.0.0/16:9443@ScopedIpApp:security\n"
	if err := os.WriteFile(pf, []byte(content), 0o600); err != nil {
		t.Fatalf("write protocols file: %v", err)
	}

	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				ProtocolsFile: pf,
			},
		},
	}
	snap := buildDPIConfigSnapshot(cfg)
	if snap == nil || !snap.Enabled {
		t.Fatalf("expected enabled DpiConfigSnapshot, got %+v", snap)
	}
	if len(snap.BuiltinBindings) != len(appid.BuiltinL7Protocols) {
		t.Fatalf("BuiltinBindings=%d want %d", len(snap.BuiltinBindings), len(appid.BuiltinL7Protocols))
	}
	// Multi-atom CorpPortal (2 rules) + CorpWeb (1 rule) = 3; ScopedIpApp MUST NOT be emitted!
	if len(snap.CustomSignatures) != 3 {
		t.Fatalf("CustomSignatures=%d want 3 (%+v)", len(snap.CustomSignatures), snap.CustomSignatures)
	}
	if snap.CustomSignatures[0].Name != "CorpPortal" || snap.CustomSignatures[0].DstPortLow != 8443 || snap.CustomSignatures[0].AppID != 60326 {
		t.Fatalf("unexpected signature[0]: %+v", snap.CustomSignatures[0])
	}
	if snap.CustomSignatures[1].Name != "CorpPortal" || snap.CustomSignatures[1].DstPortLow != 8444 || snap.CustomSignatures[1].DstPortHigh != 8450 {
		t.Fatalf("unexpected signature[1] (multi-atom dropped?): %+v", snap.CustomSignatures[1])
	}
	if snap.CustomSignatures[2].Name != "CorpWeb" || len(snap.CustomSignatures[2].Hostnames) != 1 {
		t.Fatalf("unexpected signature[2]: %+v", snap.CustomSignatures[2])
	}
	for _, s := range snap.CustomSignatures {
		if s.Name == "ScopedIpApp" || s.DstPortLow == 9443 {
			t.Fatalf("ip:<cidr>:<port> rule was broadened to wildcard port on wire: %+v", s)
		}
	}
}

func TestBuildDPIConfigSnapshotRejectsInvalidHostPatterns_20269(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"bad-host-only": {
						Protocol:        "tcp",
						DestinationPort: 80,
						Hostnames:       []string{"**", "*."},
					},
					"bad-sni-only": {
						Protocol:        "tcp",
						DestinationPort: 443,
						SNIs:            []string{"*.*.example.com", "foo*bar.com"},
					},
					"good-host": {
						Protocol:  "tcp",
						Hostnames: []string{"*.valid.example"},
					},
				},
			},
		},
	}
	snap := buildDPIConfigSnapshot(cfg)
	if snap == nil {
		t.Fatalf("expected non-nil snapshot")
	}
	if len(snap.CustomSignatures) != 1 || snap.CustomSignatures[0].Name != "good-host" {
		t.Fatalf("expected only good-host to be emitted, got %+v", snap.CustomSignatures)
	}
}
