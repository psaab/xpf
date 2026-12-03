package api

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/crypto/bcrypt"
)

const dummyVerifierChildEnv19094 = "XPF_TEST_DUMMY_VERIFIER_CHILD_19094"

func assertCost12DummyVerifier19094(t *testing.T, v string) {
	t.Helper()
	if !config.IsAPIAuthSecretHash(v) {
		t.Fatalf("dummyAPIAuthVerifier = %q, want valid $xpf-bcrypt$ hash", v)
	}
	raw := strings.TrimPrefix(v, "$xpf-bcrypt$")
	cost, err := bcrypt.Cost([]byte(raw))
	if err != nil {
		t.Fatalf("bcrypt.Cost(dummy verifier): %v", err)
	}
	if cost != 12 {
		t.Fatalf("dummy verifier bcrypt cost = %d, want 12", cost)
	}
}

// TestDummyAPIAuthVerifierLazyInit19094 pins #19094 in fresh child processes so
// earlier tests in the same binary cannot mask eager init():
//  1. Package init() does NOT compute dummyAPIAuthVerifier.
//  2. Authenticating known credentials or API keys does NOT compute it.
//  3. First unknown-user Basic auth (and first reserved-tag corrupt-verifier
//     auth) lazily computes the real cost-12 bcrypt verifier and executes the
//     constant-time dummy compare while rejecting every presented password
//     (including empty and the dummy secret itself).
func TestDummyAPIAuthVerifierLazyInit19094(t *testing.T) {
	switch mode := os.Getenv(dummyVerifierChildEnv19094); mode {
	case "unknown":
		if dummyAPIAuthVerifierValue != "" {
			t.Fatalf("dummyAPIAuthVerifierValue already computed during package init: %q", dummyAPIAuthVerifierValue)
		}

		cfg := AuthConfig{
			Users:   map[string]string{"admin": "secret123"},
			APIKeys: map[string]bool{"tok-abc-123": true},
		}
		if !checkAuthorization(basicAuth("admin", "secret123"), cfg) {
			t.Fatal("known user Basic auth unexpectedly failed")
		}
		if !checkAuthorization("Bearer tok-abc-123", cfg) {
			t.Fatal("known API key Bearer auth unexpectedly failed")
		}
		if dummyAPIAuthVerifierValue != "" {
			t.Fatalf("dummyAPIAuthVerifierValue computed during known-credential auth: %q", dummyAPIAuthVerifierValue)
		}

		// First unknown-user auth triggers lazy init and must reject even the
		// dummy secret string itself.
		if checkAuthorization(basicAuth("nonexistent-19094", "xpf-internal-dummy-api-auth-value"), cfg) {
			t.Fatal("unknown user authenticated with dummy secret value")
		}
		if dummyAPIAuthVerifierValue == "" {
			t.Fatal("dummyAPIAuthVerifierValue remained empty after unknown-user auth")
		}
		assertCost12DummyVerifier19094(t, dummyAPIAuthVerifierValue)

		// Warmed unknown-user auth must still execute the real cost-12 bcrypt
		// compare (order ~100ms, never a sub-millisecond early return).
		start := time.Now()
		if checkAuthorization(basicAuth("nonexistent-19094", ""), cfg) {
			t.Fatal("unknown user authenticated with empty password")
		}
		if elapsed := time.Since(start); elapsed < 2*time.Millisecond {
			t.Fatalf("warmed unknown-user auth returned in %v (< 2ms), expected real cost-12 bcrypt compare", elapsed)
		}
		return

	case "corrupt":
		if dummyAPIAuthVerifierValue != "" {
			t.Fatalf("dummyAPIAuthVerifierValue already computed during package init: %q", dummyAPIAuthVerifierValue)
		}
		if verifyAuthSecret("$xpf-bcrypt$malformed-verifier", "anything") {
			t.Fatal("malformed $xpf-bcrypt$ verifier unexpectedly authenticated")
		}
		if dummyAPIAuthVerifierValue == "" {
			t.Fatal("dummyAPIAuthVerifierValue remained empty after malformed verifier compare")
		}
		assertCost12DummyVerifier19094(t, dummyAPIAuthVerifierValue)

		start := time.Now()
		if verifyAuthSecret("$xpf-invalid$replayed-verifier", "xpf-internal-dummy-api-auth-value") {
			t.Fatal("$xpf-invalid$ verifier unexpectedly authenticated")
		}
		if elapsed := time.Since(start); elapsed < 2*time.Millisecond {
			t.Fatalf("warmed corrupt-verifier auth returned in %v (< 2ms), expected real cost-12 bcrypt compare", elapsed)
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	for _, mode := range []string{"unknown", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestDummyAPIAuthVerifierLazyInit19094$")
			cmd.Env = append(os.Environ(), dummyVerifierChildEnv19094+"="+mode)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child mode %q failed: %v\n%s", mode, err, string(out))
			}
		})
	}
}

// TestDummyAPIAuthVerifierConcurrentAndCostParity19094 verifies race-free
// concurrent lazy initialization and exact bcrypt cost parity with production
// config.HashAPIAuthSecret verifiers.
func TestDummyAPIAuthVerifierConcurrentAndCostParity19094(t *testing.T) {
	const goroutines = 8
	results := make([]string, goroutines)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		i := i
		go func() {
			defer wg.Done()
			results[i] = dummyAPIAuthVerifier()
		}()
	}
	wg.Wait()

	dummy := results[0]
	assertCost12DummyVerifier19094(t, dummy)
	for i := 1; i < goroutines; i++ {
		if results[i] != dummy {
			t.Fatalf("goroutine %d got different dummy verifier %q != %q", i, results[i], dummy)
		}
	}

	prodVerifier, err := config.HashAPIAuthSecret("production-password-19094")
	if err != nil {
		t.Fatalf("HashAPIAuthSecret: %v", err)
	}
	dummyCost, err := bcrypt.Cost([]byte(strings.TrimPrefix(dummy, "$xpf-bcrypt$")))
	if err != nil {
		t.Fatalf("bcrypt.Cost(dummy): %v", err)
	}
	prodCost, err := bcrypt.Cost([]byte(strings.TrimPrefix(prodVerifier, "$xpf-bcrypt$")))
	if err != nil {
		t.Fatalf("bcrypt.Cost(prod): %v", err)
	}
	if dummyCost != prodCost {
		t.Fatalf("dummy bcrypt cost %d != production bcrypt cost %d", dummyCost, prodCost)
	}

	// Confirm the dummy verifier is a genuine SHA-256-prehashed bcrypt hash
	// exercised by config.VerifyAPIAuthSecret, yet checkAuthorization always
	// rejects unknown users regardless of presented secret.
	if !config.VerifyAPIAuthSecret(dummy, "xpf-internal-dummy-api-auth-value") {
		t.Fatal("config.VerifyAPIAuthSecret rejected the dummy verifier's own secret")
	}
	if config.VerifyAPIAuthSecret(dummy, "arbitrary-password") {
		t.Fatal("config.VerifyAPIAuthSecret unexpectedly accepted wrong password against dummy verifier")
	}

	cfg := AuthConfig{
		Users: map[string]string{"admin": prodVerifier},
	}
	if !checkAuthorization(basicAuth("admin", "production-password-19094"), cfg) {
		t.Fatal("known hashed user failed to authenticate with valid password")
	}
	for _, tc := range []struct {
		name, user, pass string
	}{
		{"known user wrong pass", "admin", "wrong-password"},
		{"unknown user real pass", "ghost", "production-password-19094"},
		{"unknown user dummy secret", "ghost", "xpf-internal-dummy-api-auth-value"},
	} {
		if checkAuthorization(basicAuth(tc.user, tc.pass), cfg) {
			t.Fatalf("%s unexpectedly authenticated", tc.name)
		}
	}
}
