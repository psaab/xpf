package config

import (
	"strings"
	"testing"
)

func TestCustomAppIDCollisionRejectedAtStrictCompile19630(t *testing.T) {
	if CustomL7CandidateID("service-009") != 60323 || CustomL7CandidateID("service-030") != 60323 {
		t.Fatalf("premise drifted: service-009=%d service-030=%d", CustomL7CandidateID("service-009"), CustomL7CandidateID("service-030"))
	}

	// Generation 1: service-030 alone compiles cleanly.
	gen1Tree := buildTree(t, []string{
		"set services application-identification application service-030 sni svc30.example.com",
	})
	if _, err := CompileConfig(gen1Tree); err != nil {
		t.Fatalf("gen1 CompileConfig failed: %v", err)
	}

	// Generation 2: adding colliding earlier-sorting service-009 must be rejected
	// at strict compile so service-030 is never shifted from 60323.
	gen2Tree := buildTree(t, []string{
		"set services application-identification application service-030 sni svc30.example.com",
		"set services application-identification application service-009 sni svc09.example.com",
	})
	if _, err := CompileConfig(gen2Tree); err == nil {
		t.Fatal("expected strict CompileConfig to reject custom L7 AppID collision between service-009 and service-030")
	} else if !strings.Contains(err.Error(), "60323") || !strings.Contains(err.Error(), "service-009") || !strings.Contains(err.Error(), "service-030") {
		t.Fatalf("unexpected collision error: %v", err)
	}

	// Tolerant load must warn rather than silently drop/reassign without notice.
	tolCfg, err := CompileConfigLenient(gen2Tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient unexpected err: %v", err)
	}
	foundWarn := false
	for _, w := range tolCfg.Warnings {
		if strings.Contains(w, "60323") && strings.Contains(w, "service-030") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected tolerant-load collision warning naming 60323 and service-030, got warnings=%v", tolCfg.Warnings)
	}

	// Adding a non-colliding earlier-sorting custom app succeeds.
	gen2NonColliding := buildTree(t, []string{
		"set services application-identification application service-030 sni svc30.example.com",
		"set services application-identification application service-008 sni svc08.example.com",
	})
	if _, err := CompileConfig(gen2NonColliding); err != nil {
		t.Fatalf("non-colliding gen2 CompileConfig failed: %v", err)
	}
}

func TestDuplicateNormalizedCustomAppNamesRejected19631(t *testing.T) {
	tree := buildTree(t, []string{
		"set services application-identification application Svc sni a.example.com",
		"set services application-identification application svc sni b.example.com",
	})
	if _, err := CompileConfig(tree); err == nil {
		t.Fatal("expected strict CompileConfig to reject case-folded duplicate custom apps Svc and svc")
	} else if !strings.Contains(err.Error(), "duplicates") || !strings.Contains(err.Error(), "Svc") || !strings.Contains(err.Error(), "svc") {
		t.Fatalf("unexpected duplicate error: %v", err)
	}

	tolCfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient unexpected err: %v", err)
	}
	foundWarn := false
	for _, w := range tolCfg.Warnings {
		if strings.Contains(w, "duplicates") && strings.Contains(w, "Svc") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected tolerant-load duplicate custom app warning, got %v", tolCfg.Warnings)
	}
}
