package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAPIAuthSecretFileVerifierCache20336 verifies that repeated compiles of
// unchanged api-auth *-file credentials reuse the cached $xpf-bcrypt$ verifier
// without re-running cost-12 bcrypt, while content rotation produces a fresh
// verifier and permission/security failures are never masked by the cache
// (#20336).
func TestAPIAuthSecretFileVerifierCache20336(t *testing.T) {
	dir := t.TempDir()
	pwPath := filepath.Join(dir, "admin.pass")
	keyPath := filepath.Join(dir, "api.key")
	if err := os.WriteFile(pwPath, []byte("StrongAdminPassword20336!\n"), 0o600); err != nil {
		t.Fatalf("write pw file: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("StrongApiKeyTokenValue20336\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	cfgText := `system {
    services {
        web-management {
            api-auth {
                class super-user;
                expires "2099-01-01";
                user admin {
                    password-file "` + pwPath + `";
                }
                key automation {
                    secret-file "` + keyPath + `";
                }
            }
        }
    }
}
`
	tree := mustParseTree(t, cfgText)

	before := apiAuthFileBcryptCount.Load()
	cfg1, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("first CompileConfig: %v", err)
	}
	afterFirst := apiAuthFileBcryptCount.Load()
	if got := afterFirst - before; got != 2 {
		t.Fatalf("first compile bcrypt count = %d, want 2", got)
	}

	pwHash1 := cfg1.System.Services.WebManagement.APIAuth.Users[0].Password.Reveal()
	keyHash1 := cfg1.System.Services.WebManagement.APIAuth.Keys[0].Secret.Reveal()
	if !VerifyAPIAuthSecret(pwHash1, "StrongAdminPassword20336!") {
		t.Fatal("first compiled password verifier failed verification")
	}
	if !VerifyAPIAuthSecret(keyHash1, "StrongApiKeyTokenValue20336") {
		t.Fatal("first compiled key verifier failed verification")
	}

	// Recompiling unchanged config multiple times must perform zero extra bcrypt
	// hashes and return the exact same verifier strings.
	for i := 0; i < 3; i++ {
		cfgN, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("re-compile %d: %v", i, err)
		}
		if got := cfgN.System.Services.WebManagement.APIAuth.Users[0].Password.Reveal(); got != pwHash1 {
			t.Fatalf("re-compile %d: password verifier changed (%q != %q)", i, got, pwHash1)
		}
		if got := cfgN.System.Services.WebManagement.APIAuth.Keys[0].Secret.Reveal(); got != keyHash1 {
			t.Fatalf("re-compile %d: key verifier changed (%q != %q)", i, got, keyHash1)
		}
	}
	if got := apiAuthFileBcryptCount.Load() - afterFirst; got != 0 {
		t.Fatalf("repeated compiles ran %d extra bcrypt hashes, want 0", got)
	}

	// Rotating the password file must immediately invalidate and re-hash ONLY
	// the rotated file.
	if err := os.WriteFile(pwPath, []byte("RotatedAdminPassword20336!\n"), 0o600); err != nil {
		t.Fatalf("rotate pw file: %v", err)
	}
	beforeRotate := apiAuthFileBcryptCount.Load()
	cfg2, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("post-rotate CompileConfig: %v", err)
	}
	if got := apiAuthFileBcryptCount.Load() - beforeRotate; got != 1 {
		t.Fatalf("post-rotate bcrypt count = %d, want 1 (only rotated password file)", got)
	}
	pwHash2 := cfg2.System.Services.WebManagement.APIAuth.Users[0].Password.Reveal()
	if pwHash2 == pwHash1 {
		t.Fatal("rotated password file returned stale verifier")
	}
	if !VerifyAPIAuthSecret(pwHash2, "RotatedAdminPassword20336!") {
		t.Fatal("rotated password verifier did not match new password")
	}
	if VerifyAPIAuthSecret(pwHash2, "StrongAdminPassword20336!") {
		t.Fatal("rotated password verifier still accepted old password")
	}
	if got := cfg2.System.Services.WebManagement.APIAuth.Keys[0].Secret.Reveal(); got != keyHash1 {
		t.Fatal("unchanged key verifier unexpectedly changed on password rotation")
	}

	// Tight security checks must NEVER be bypassed by the cache: making the file
	// world-readable must fail strict compile immediately and scrub the cache.
	if err := os.Chmod(pwPath, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if _, err := CompileConfig(tree); err == nil {
		t.Fatal("strict compile unexpectedly accepted 0644 password-file via cache")
	}
	if err := os.Chmod(pwPath, 0o600); err != nil {
		t.Fatalf("restore chmod 0600: %v", err)
	}
	beforeRestore := apiAuthFileBcryptCount.Load()
	if _, err := CompileConfig(tree); err != nil {
		t.Fatalf("post-restore CompileConfig: %v", err)
	}
	if got := apiAuthFileBcryptCount.Load() - beforeRestore; got != 1 {
		t.Fatalf("post-restore bcrypt count = %d, want 1 (entry scrubbed on error)", got)
	}

	// Migrating the file to a pre-hashed $xpf-bcrypt$ verifier must scrub the
	// stale plaintext cache entry and avoid running bcrypt.
	if err := os.WriteFile(pwPath, []byte(pwHash2+"\n"), 0o600); err != nil {
		t.Fatalf("write stored verifier: %v", err)
	}
	beforeStored := apiAuthFileBcryptCount.Load()
	if _, err := CompileConfig(tree); err != nil {
		t.Fatalf("stored verifier CompileConfig: %v", err)
	}
	if got := apiAuthFileBcryptCount.Load() - beforeStored; got != 0 {
		t.Fatalf("stored verifier bcrypt count = %d, want 0", got)
	}
	sharedAPIAuthFileVerifierCache.mu.RLock()
	_, stillCached := sharedAPIAuthFileVerifierCache.entries[pwPath]
	sharedAPIAuthFileVerifierCache.mu.RUnlock()
	if stillCached {
		t.Fatal("stale plaintext cache entry was not scrubbed when file migrated to $xpf-bcrypt$")
	}
}
