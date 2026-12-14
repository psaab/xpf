package appid

import (
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestCustomL7AppIDStabilityAndCollisionQuarantine19630(t *testing.T) {
	if config.CustomL7CandidateID("service-009") != 60323 || config.CustomL7CandidateID("service-030") != 60323 {
		t.Fatalf("premise drifted: service-009=%d service-030=%d", config.CustomL7CandidateID("service-009"), config.CustomL7CandidateID("service-030"))
	}

	// Find an unrelated name whose natural candidate is 60324 (the linear-probe target of 60323).
	var nextSlotName string
	for i := 0; i < 10000; i++ {
		cand := fmt.Sprintf("probe-neighbor-%d", i)
		if config.CustomL7CandidateID(cand) == 60324 {
			nextSlotName = cand
			break
		}
	}
	if nextSlotName == "" {
		t.Fatal("failed to find neighbor hashing to 60324")
	}

	// Generation 1: service-030 + neighbor(60324) both get their pure natural IDs.
	gen1 := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"service-030": {Name: "service-030", SNIs: []string{"s30.example.com"}},
					nextSlotName:  {Name: nextSlotName, SNIs: []string{"next.example.com"}},
				},
			},
		},
	}
	if got := ResolveDPIAppName(gen1, 60323); got != "service-030" {
		t.Fatalf("gen1 ResolveDPIAppName(60323) = %q, want service-030", got)
	}
	if got := ResolveDPIAppName(gen1, 60324); got != nextSlotName {
		t.Fatalf("gen1 ResolveDPIAppName(60324) = %q, want %q", got, nextSlotName)
	}

	// Generation 2 (non-colliding addition): service-030 retains 60323 and delayed
	// 60323 records continue resolving to service-030 identically across HA peers.
	gen2 := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"service-008": {Name: "service-008", SNIs: []string{"s08.example.com"}},
					"service-030": {Name: "service-030", SNIs: []string{"s30.example.com"}},
					nextSlotName:  {Name: nextSlotName, SNIs: []string{"next.example.com"}},
				},
			},
		},
	}
	if got := ResolveDPIAppName(gen2, 60323); got != "service-030" {
		t.Fatalf("gen2 ResolveDPIAppName(60323) = %q, want service-030", got)
	}

	// Tolerant-load collision with service-009 + service-030 + neighbor(60324):
	// quarantine must NOT linear-probe service-030 onto 60324 and displace neighbor.
	tolColliding := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"service-009": {Name: "service-009", SNIs: []string{"s09.example.com"}},
					"service-030": {Name: "service-030", SNIs: []string{"s30.example.com"}},
					nextSlotName:  {Name: nextSlotName, SNIs: []string{"next.example.com"}},
				},
			},
		},
	}
	if got := ResolveDPIAppName(tolColliding, 60324); got != nextSlotName {
		t.Fatalf("tolerant-load collision displaced unrelated slot 60324: got %q want %q", got, nextSlotName)
	}
	for _, a := range CustomL7Assignments(tolColliding) {
		if a.AppID < DPICustomAppIDBase || a.AppID > DPICustomAppIDMax {
			t.Fatalf("custom app %q id %d out of [%d..%d]", a.Name, a.AppID, DPICustomAppIDBase, DPICustomAppIDMax)
		}
		if a.AppID != config.CustomL7CandidateID(a.Name) {
			t.Fatalf("custom app %q got non-natural id %d (candidate %d)", a.Name, a.AppID, config.CustomL7CandidateID(a.Name))
		}
	}
}

func TestDuplicateNormalizedCustomNameQuarantined19631(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"   ": {Name: "   ", SNIs: []string{"blank.example.com"}},
					"Svc": {Name: "Svc", SNIs: []string{"upper.example.com"}},
					"svc": {Name: "svc", SNIs: []string{"lower.example.com"}},
				},
			},
		},
	}
	assignments := CustomL7Assignments(cfg)
	if len(assignments) != 1 {
		t.Fatalf("expected empty/whitespace and duplicate normalized custom apps to be quarantined, got %+v", assignments)
	}
	if assignments[0].Name != "Svc" {
		t.Fatalf("expected sorted-first survivor Svc, got %q", assignments[0].Name)
	}
}

func TestCategoryForAppUncategorizedCustomDefaultsToCustom19637(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"bare-custom": {
						Name: "bare-custom",
						SNIs: []string{"bare.example.com"},
					},
					"tagged-custom": {
						Name:     "tagged-custom",
						Category: "internal",
						SNIs:     []string{"tagged.example.com"},
					},
				},
			},
		},
	}
	bareID := config.CustomL7CandidateID("bare-custom")
	taggedID := config.CustomL7CandidateID("tagged-custom")

	if got := CategoryForApp(cfg, "bare-custom", bareID); got != DefaultDPICustomCategory {
		t.Fatalf("bare-custom by ID+name = %q, want %q", got, DefaultDPICustomCategory)
	}
	if got := CategoryForApp(cfg, "", bareID); got != DefaultDPICustomCategory {
		t.Fatalf("bare-custom by ID only = %q, want %q", got, DefaultDPICustomCategory)
	}
	if got := CategoryForApp(cfg, "bare-custom", 0); got != DefaultDPICustomCategory {
		t.Fatalf("bare-custom by name only = %q, want %q", got, DefaultDPICustomCategory)
	}
	if got := CategoryForApp(cfg, "BARE-CUSTOM", 0); got != DefaultDPICustomCategory {
		t.Fatalf("bare-custom by case-folded name = %q, want %q", got, DefaultDPICustomCategory)
	}
	if got := CategoryForApp(cfg, "tagged-custom", taggedID); got != "internal" {
		t.Fatalf("tagged-custom = %q, want internal", got)
	}
	if got := CategoryForApp(cfg, "junos:TLS", 60001); got != "encrypted" {
		t.Fatalf("junos:TLS = %q, want encrypted", got)
	}
	// Unknown IDs, L4 IDs sharing a custom L7 name, and non-L7 names must retain empty category.
	if got := CategoryForApp(cfg, "bare-custom", 123); got != "" {
		t.Fatalf("L4 appID sharing custom name = %q, want empty", got)
	}
	if got := CategoryForApp(cfg, "tagged-custom", 123); got != "" {
		t.Fatalf("L4 appID sharing tagged custom name = %q, want empty", got)
	}
	if got := CategoryForApp(cfg, "UNKNOWN", 9999); got != "" {
		t.Fatalf("unknown ID = %q, want empty", got)
	}
	if got := CategoryForApp(cfg, "junos-http", 123); got != "" {
		t.Fatalf("non-L7 app = %q, want empty", got)
	}
	if got := CategoryForApp(nil, "bare-custom", bareID); got != "" {
		t.Fatalf("nil config custom app = %q, want empty", got)
	}
}
