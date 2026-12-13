package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

func TestBuildDPIConfigSnapshot19583(t *testing.T) {
	// Disabled AppID emits nil so the wire omits dpi_config and Rust takes
	// the single predicted-not-taken branch.
	if got := buildDPIConfigSnapshot(&config.Config{}); got != nil {
		t.Fatalf("expected nil DpiConfigSnapshot when disabled, got %+v", got)
	}

	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				MaxPackets:    16,
				MaxBytes:      32768,
				PendingAction: "deny",
				CustomApps: map[string]*config.AppIDCustomApp{
					"corp-api": {
						Name:            "corp-api",
						Category:        "internal",
						Protocol:        "tls",
						DestinationPort: 8443,
						SNIs:            []string{"*.corp.example.com"},
						Hostnames:       []string{"api.corp.internal"},
						PayloadPrefix:   "160301",
					},
				},
			},
		},
	}
	snap := buildDPIConfigSnapshot(cfg)
	if snap == nil || !snap.Enabled {
		t.Fatalf("expected enabled DpiConfigSnapshot, got %+v", snap)
	}
	if snap.MaxPackets != 16 || snap.MaxBytes != 32768 || snap.PendingAction != "deny" {
		t.Fatalf("unexpected DPI budget: %+v", snap)
	}
	if len(snap.BuiltinBindings) != len(appid.BuiltinL7Protocols) {
		t.Fatalf("BuiltinBindings=%d want %d", len(snap.BuiltinBindings), len(appid.BuiltinL7Protocols))
	}
	if len(snap.CustomSignatures) != 1 || snap.CustomSignatures[0].Name != "corp-api" {
		t.Fatalf("unexpected CustomSignatures: %+v", snap.CustomSignatures)
	}
	if snap.CustomSignatures[0].AppID < appid.DPICustomAppIDBase || snap.CustomSignatures[0].AppID > appid.DPICustomAppIDMax {
		t.Fatalf("custom signature AppID %d out of [%d..%d]", snap.CustomSignatures[0].AppID, appid.DPICustomAppIDBase, appid.DPICustomAppIDMax)
	}
	if snap.CustomSignatures[0].DstPortLow != 8443 || snap.CustomSignatures[0].DstPortHigh != 8443 {
		t.Fatalf("unexpected custom port range: %+v", snap.CustomSignatures[0])
	}

	// Verify DpiStatusSnapshot.ToAppIDStats preserves HA-sync seed counters.
	st := &DpiStatusSnapshot{
		Enabled:               true,
		Backend:               "pure-rust-zero-alloc",
		FlowsClassified:       12,
		FlowsSeededFromHASync: 5,
		ProtocolFlows:         map[string]uint64{"tls": 9, "quic": 3},
	}
	gotStats := st.ToAppIDStats()
	if gotStats == nil || gotStats.FlowsSeededFromHASync != 5 || gotStats.ProtocolCounts["tls"] != 9 {
		t.Fatalf("unexpected ToAppIDStats output: %+v", gotStats)
	}
}

func TestSessionSyncRequestCarriesAppID19583(t *testing.T) {
	m := &Manager{}
	val4 := dataplane.SessionValue{
		IngressZone: 1,
		EgressZone:  2,
		AppID:       config.AssignedAppID(60004),
	}
	var req4 SessionSyncRequest
	m.fillSessionSyncValue(&sessionSyncView{val4: &val4}, &req4)
	if req4.AppID != 60004 {
		t.Fatalf("v4 SessionSyncRequest.AppID=%d want 60004", req4.AppID)
	}

	val6 := dataplane.SessionValueV6{
		IngressZone: 1,
		EgressZone:  2,
		AppID:       config.AssignedAppID(61001),
	}
	var req6 SessionSyncRequest
	m.fillSessionSyncValue(&sessionSyncView{val6: &val6}, &req6)
	if req6.AppID != 61001 {
		t.Fatalf("v6 SessionSyncRequest.AppID=%d want 61001", req6.AppID)
	}
}
