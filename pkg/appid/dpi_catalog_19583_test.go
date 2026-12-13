package appid

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestDPICatalogResolutionAndCategory19583(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				MaxPackets:    16,
				MaxBytes:      32768,
				PendingAction: "deny",
				CustomApps: map[string]*config.AppIDCustomApp{
					"corp-api": {
						Name:     "corp-api",
						Category: "internal",
						SNIs:     []string{"*.corp.example.com"},
					},
					"alpha-svc": {
						Name:     "alpha-svc",
						Category: "messaging",
					},
				},
			},
		},
	}

	if got := ResolveSessionName(nil, cfg, 6, 50000, 443, 60001); got != "junos:TLS" {
		t.Fatalf("built-in L7 TLS resolve got %q want junos:TLS", got)
	}
	if got := CategoryForApp(cfg, "junos:TLS", 60001); got != "encrypted" {
		t.Fatalf("TLS category got %q want encrypted", got)
	}
	if got := ResolveSessionName(nil, cfg, 17, 50000, 443, 60004); got != "junos:QUIC" {
		t.Fatalf("built-in L7 QUIC resolve got %q want junos:QUIC", got)
	}

	// Custom apps receive hash-stable IDs in [DPICustomAppIDBase..DPICustomAppIDMax]
	// so adding an earlier-sorting custom app does not shift existing IDs.
	assignments := CustomL7Assignments(cfg)
	if len(assignments) != 2 {
		t.Fatalf("CustomL7Assignments len=%d want 2", len(assignments))
	}
	byName := make(map[string]config.AssignedAppID, len(assignments))
	for _, a := range assignments {
		if a.AppID < DPICustomAppIDBase || a.AppID > DPICustomAppIDMax {
			t.Fatalf("custom app %q id %d out of [%d..%d]", a.Name, a.AppID, DPICustomAppIDBase, DPICustomAppIDMax)
		}
		byName[a.Name] = a.AppID
	}
	if byName["alpha-svc"] == byName["corp-api"] {
		t.Fatalf("distinct custom apps collided on id %d", byName["alpha-svc"])
	}
	if got := ResolveSessionName(nil, cfg, 6, 50000, 443, byName["alpha-svc"]); got != "alpha-svc" {
		t.Fatalf("custom L7 app %d got %q want alpha-svc", byName["alpha-svc"], got)
	}
	if got := ResolveSessionName(nil, cfg, 6, 50000, 443, byName["corp-api"]); got != "corp-api" {
		t.Fatalf("custom L7 app %d got %q want corp-api", byName["corp-api"], got)
	}
	if got := CategoryForApp(cfg, "corp-api", byName["corp-api"]); got != "internal" {
		t.Fatalf("corp-api category got %q want internal", got)
	}

	// Adding an earlier-sorting custom app must preserve corp-api's ID.
	cfg.Services.AppID.CustomApps["000-new"] = &config.AppIDCustomApp{
		Name: "000-new",
		SNIs: []string{"new.example.com"},
	}
	var corpIDAfter config.AssignedAppID
	for _, a := range CustomL7Assignments(cfg) {
		if a.Name == "corp-api" {
			corpIDAfter = a.AppID
		}
	}
	if corpIDAfter != byName["corp-api"] {
		t.Fatalf("hash-stability violated: corp-api shifted %d -> %d", byName["corp-api"], corpIDAfter)
	}

	// Unmapped arbitrary ID still returns honest UNKNOWN when enabled.
	if got := ResolveSessionName(nil, cfg, 6, 50000, 443, 9999); got != Unknown {
		t.Fatalf("unmapped app_id got %q want %q", got, Unknown)
	}
}

func TestRenderStatistics19583(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				MaxPackets:    10,
				MaxBytes:      16384,
				PendingAction: "permit",
			},
		},
	}
	stats := &DPIStats{
		Enabled:                 true,
		Backend:                 "pure-rust-zero-alloc",
		MaxPackets:              10,
		MaxBytes:                16384,
		PendingAction:           "permit",
		CustomSignatures:        2,
		PacketsInspected:        420,
		BytesInspected:          128000,
		FlowsClassified:         55,
		FlowsBudgetExhausted:    3,
		FlowsBypassedFinalized:  9900,
		FlowsSeededFromHASync:   7,
		CustomSignatureHits:     12,
		LateBindingPermits:      40,
		LateBindingDenies:       4,
		LateBindingRejects:      1,
		LateBindingCoSOverrides: 9,
		LateBindingPBROverrides: 6,
		ProtocolCounts: map[string]uint64{
			"tls":  30,
			"quic": 15,
			"dns":  10,
		},
	}
	var buf strings.Builder
	RenderStatistics(&buf, cfg, stats)
	out := buf.String()
	for _, want := range []string{
		"Application identification (AppID) L7 DPI statistics:",
		"DPI enabled:                 yes",
		"Packets inspected:           420",
		"Flows classified:            55",
		"Flows bypassed (finalized):  9900",
		"Flows seeded from HA sync:   7",
		"Denies:                      4",
		"CoS forwarding-class steers: 9",
		"PBR routing-instance steers: 6",
		"quic",
		"tls",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in statistics output:\n%s", want, out)
		}
	}
}

func TestRenderAppIDSanitizesControlEscapes19583(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				PendingAction: "permit\x1b[31mINJECT\x1b[0m",
			},
		},
	}
	stats := &DPIStats{
		Enabled:       true,
		Backend:       "rust\x1b[2J\r\nFAKE",
		PendingAction: "deny\x1b]0;pwn\x07",
		ProtocolCounts: map[string]uint64{
			"tls\x1b[31m": 3,
		},
	}
	var statusBuf, statsBuf strings.Builder
	RenderStatus(&statusBuf, cfg)
	RenderStatistics(&statsBuf, cfg, stats)
	for name, out := range map[string]string{"status": statusBuf.String(), "statistics": statsBuf.String()} {
		if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\x07') || strings.ContainsRune(out, '\r') {
			t.Fatalf("%s output leaked raw terminal control byte:\n%q", name, out)
		}
	}
}
