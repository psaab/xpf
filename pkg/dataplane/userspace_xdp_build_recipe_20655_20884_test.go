package dataplane

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// setupBuildRecipeFixture20655 builds a minimal isolated checkout containing
// the real build-userspace-xdp.sh and its static inputs so #20655 and #20884
// tests exercise the actual shell recipe without touching the live tree.
func setupBuildRecipeFixture20655(t *testing.T) (root, repoRoot, fakeHome, targetDir string) {
	t.Helper()
	sourceRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	root = t.TempDir()
	fakeHome = filepath.Join(root, "home")
	if err := os.MkdirAll(filepath.Join(fakeHome, ".cargo", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoRoot = filepath.Join(root, "checkout")
	crateDir := filepath.Join(repoRoot, "userspace-xdp")
	for _, dir := range []string{
		filepath.Join(repoRoot, "pkg", "dataplane"),
		filepath.Join(repoRoot, "bpf", "headers"),
		filepath.Join(crateDir, ".cargo"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	copyFile := func(src, dst string, mode os.FileMode) {
		t.Helper()
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(filepath.Join(sourceRoot, "pkg", "dataplane", "build-userspace-xdp.sh"),
		filepath.Join(repoRoot, "pkg", "dataplane", "build-userspace-xdp.sh"), 0o755)
	copyFile(filepath.Join(sourceRoot, "bpf", "headers", "xpf_common.h"),
		filepath.Join(repoRoot, "bpf", "headers", "xpf_common.h"), 0o644)
	copyFile(filepath.Join(sourceRoot, "userspace-xdp", "rust-toolchain.toml"),
		filepath.Join(crateDir, "rust-toolchain.toml"), 0o644)
	copyFile(filepath.Join(sourceRoot, "userspace-xdp", ".cargo", "config.toml"),
		filepath.Join(crateDir, ".cargo", "config.toml"), 0o644)
	if err := os.WriteFile(filepath.Join(crateDir, "Cargo.toml"),
		[]byte("[package]\nname = \"recipe-probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	targetDir = filepath.Join(root, "target")
	return root, repoRoot, fakeHome, targetDir
}

func writeFakeBPFLinker20655(t *testing.T, path, version, marker string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/usr/bin/env bash\n" +
		"if [[ \"${1:-}\" == \"--id\" ]]; then echo " + strconv.Quote(marker) + "; exit 0; fi\n" +
		"echo " + strconv.Quote("bpf-linker "+version) + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestBuildRecipeResolvesIdenticalBPFLinkerAcrossCustomPath20655 pins #20655:
// preflight and Cargo's scrubbed env -i build must resolve the exact same
// canonicalized bpf-linker binary, whether it comes from a custom PATH
// directory, a symlink, or ~/.cargo/bin, even when a competing version sits on
// another PATH directory and ambient Cargo/Rust env vars are tainted.
func TestBuildRecipeResolvesIdenticalBPFLinkerAcrossCustomPath20655(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		setup        func(t *testing.T, root, fakeHome string) (callerPath, wantRealLinker, wantMarker string)
		wantExitCode int
		wantErrSub   string
	}{
		{
			name: "custom PATH only pinned linker reaches cargo unchanged",
			setup: func(t *testing.T, root, fakeHome string) (string, string, string) {
				customDir := filepath.Join(root, "custom-tools")
				linker := filepath.Join(customDir, "bpf-linker")
				writeFakeBPFLinker20655(t, linker, ShimPinnedBPFLinkerVersion, "custom-pinned")
				realLinker, err := filepath.EvalSymlinks(linker)
				if err != nil {
					t.Fatal(err)
				}
				return customDir + ":/usr/local/bin:/usr/bin:/bin", realLinker, "custom-pinned"
			},
			wantExitCode: 23,
		},
		{
			name: "competing wrong-version linker later on PATH cannot hijack identity",
			setup: func(t *testing.T, root, fakeHome string) (string, string, string) {
				customDir := filepath.Join(root, "custom-tools")
				competingDir := filepath.Join(root, "competing-tools")
				linker := filepath.Join(customDir, "bpf-linker")
				writeFakeBPFLinker20655(t, linker, ShimPinnedBPFLinkerVersion, "custom-pinned")
				writeFakeBPFLinker20655(t, filepath.Join(competingDir, "bpf-linker"), "0.9.0", "competing-wrong")
				realLinker, err := filepath.EvalSymlinks(linker)
				if err != nil {
					t.Fatal(err)
				}
				return customDir + ":" + competingDir + ":/usr/local/bin:/usr/bin:/bin", realLinker, "custom-pinned"
			},
			wantExitCode: 23,
		},
		{
			name: "symlinked custom linker canonicalizes to target executable",
			setup: func(t *testing.T, root, fakeHome string) (string, string, string) {
				realDir := filepath.Join(root, "real-tools")
				linkDir := filepath.Join(root, "symlink-tools")
				realTarget := filepath.Join(realDir, "bpf-linker-pinned")
				writeFakeBPFLinker20655(t, realTarget, ShimPinnedBPFLinkerVersion, "symlink-target")
				if err := os.MkdirAll(linkDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(realTarget, filepath.Join(linkDir, "bpf-linker")); err != nil {
					t.Fatal(err)
				}
				realLinker, err := filepath.EvalSymlinks(realTarget)
				if err != nil {
					t.Fatal(err)
				}
				return linkDir + ":/usr/local/bin:/usr/bin:/bin", realLinker, "symlink-target"
			},
			wantExitCode: 23,
		},
		{
			name: "home cargo bin install control wins over custom dir",
			setup: func(t *testing.T, root, fakeHome string) (string, string, string) {
				homeLinker := filepath.Join(fakeHome, ".cargo", "bin", "bpf-linker")
				customDir := filepath.Join(root, "custom-tools")
				writeFakeBPFLinker20655(t, homeLinker, ShimPinnedBPFLinkerVersion, "home-pinned")
				writeFakeBPFLinker20655(t, filepath.Join(customDir, "bpf-linker"), "0.9.0", "custom-wrong")
				realLinker, err := filepath.EvalSymlinks(homeLinker)
				if err != nil {
					t.Fatal(err)
				}
				return customDir + ":/usr/local/bin:/usr/bin:/bin", realLinker, "home-pinned"
			},
			wantExitCode: 23,
		},
		{
			name: "wrong-version custom linker still fails preflight",
			setup: func(t *testing.T, root, fakeHome string) (string, string, string) {
				customDir := filepath.Join(root, "custom-tools")
				writeFakeBPFLinker20655(t, filepath.Join(customDir, "bpf-linker"), "0.9.0", "custom-wrong")
				return customDir + ":/usr/local/bin:/usr/bin:/bin", "", ""
			},
			wantExitCode: 1,
			wantErrSub:   "bpf-linker version drift",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, repoRoot, fakeHome, targetDir := setupBuildRecipeFixture20655(t)
			callerPath, wantRealLinker, wantMarker := tc.setup(t, root, fakeHome)

			record := filepath.Join(root, "cargo-linker-record.txt")
			cargo := filepath.Join(root, "fake-cargo.sh")
			cargoScript := "#!/usr/bin/env bash\n" +
				"if [[ \"${1:-}\" == \"+nightly-2026-05-23\" && \"${2:-}\" == \"--version\" ]]; then echo 'cargo 1.98.0'; exit 0; fi\n" +
				"resolved=\"$(command -v bpf-linker || true)\"\n" +
				"real=\"$(readlink -f -- \"$resolved\" 2>/dev/null || true)\"\n" +
				"ver=\"$(\"$resolved\" --version 2>/dev/null || true)\"\n" +
				"id=\"$(\"$resolved\" --id 2>/dev/null || true)\"\n" +
				"{\n" +
				"  printf 'resolved=%s\\n' \"$resolved\"\n" +
				"  printf 'real=%s\\n' \"$real\"\n" +
				"  printf 'ver=%s\\n' \"$ver\"\n" +
				"  printf 'id=%s\\n' \"$id\"\n" +
				"  printf 'path=%s\\n' \"$PATH\"\n" +
				"  printf 'cargo_home=%s\\n' \"${CARGO_HOME:-}\"\n" +
				"  printf 'rustflags=%s\\n' \"${RUSTFLAGS:-}\"\n" +
				"} > " + strconv.Quote(record) + "\n" +
				"exit 23\n"
			if err := os.WriteFile(cargo, []byte(cargoScript), 0o755); err != nil {
				t.Fatal(err)
			}

			goStub := filepath.Join(root, "go-stub.sh")
			if err := os.WriteFile(goStub, []byte("#!/usr/bin/env bash\nprintf '%064d\\n' 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command("bash", filepath.Join(repoRoot, "pkg", "dataplane", "build-userspace-xdp.sh"))
			cmd.Dir = repoRoot
			cmd.Env = []string{
				"HOME=" + fakeHome,
				"PATH=" + callerPath,
				"CARGO=" + cargo,
				"CARGO_TARGET_DIR=" + targetDir,
				"GO=" + goStub,
				"RUSTUP=" + filepath.Join(root, "no-rustup"),
				"TMPDIR=" + root,
				"RUSTFLAGS=-C evil",
				"CARGO_HOME=/tmp/evil-home",
			}
			out, runErr := cmd.CombinedOutput()
			exitErr, ok := runErr.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != tc.wantExitCode {
				t.Fatalf("build-userspace-xdp.sh exit = %v, want %d:\n%s", runErr, tc.wantExitCode, out)
			}
			if tc.wantErrSub != "" {
				if !strings.Contains(string(out), tc.wantErrSub) {
					t.Fatalf("output missing %q:\n%s", tc.wantErrSub, out)
				}
				return
			}

			raw, err := os.ReadFile(record)
			if err != nil {
				t.Fatalf("fake cargo never ran: %v\n%s", err, out)
			}
			kv := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					kv[k] = v
				}
			}
			if kv["real"] != wantRealLinker {
				t.Errorf("#20655: Cargo resolved bpf-linker realpath = %q, want %q (resolved=%q, PATH=%q)",
					kv["real"], wantRealLinker, kv["resolved"], kv["path"])
			}
			if kv["id"] != wantMarker {
				t.Errorf("#20655: Cargo invoked bpf-linker identity = %q, want %q", kv["id"], wantMarker)
			}
			if kv["ver"] != "bpf-linker "+ShimPinnedBPFLinkerVersion {
				t.Errorf("#20655: Cargo invoked bpf-linker version = %q, want %q", kv["ver"], "bpf-linker "+ShimPinnedBPFLinkerVersion)
			}
			if kv["rustflags"] != "" {
				t.Errorf("#20655: ambient RUSTFLAGS leaked into scrubbed Cargo env: %q", kv["rustflags"])
			}
			if !strings.HasPrefix(filepath.Base(kv["cargo_home"]), "xpf-cargo-home.") || kv["cargo_home"] == "/tmp/evil-home" {
				t.Errorf("#20655: scrubbed CARGO_HOME = %q, want fresh xpf-cargo-home.*", kv["cargo_home"])
			}
			wantScrubbedBin := filepath.Join(kv["cargo_home"], "bin")
			pathEntries := strings.Split(kv["path"], ":")
			if len(pathEntries) == 0 || pathEntries[0] != wantScrubbedBin {
				t.Errorf("#20655: Cargo PATH first entry = %q, want scrubbed bin dir %q (full PATH=%q)",
					pathEntries, wantScrubbedBin, kv["path"])
			}
			if kv["resolved"] != filepath.Join(wantScrubbedBin, "bpf-linker") {
				t.Errorf("#20655: Cargo command -v bpf-linker = %q, want %q",
					kv["resolved"], filepath.Join(wantScrubbedBin, "bpf-linker"))
			}
		})
	}
}

// TestBuildRecipeVerifierUnavailableDiagnostic20884 pins #20884:
//   - When the BPF verifier gate is unavailable (rc=99), the diagnostic must
//     direct the operator to re-run the complete verifier-gated recipe and
//     never recommend an object-only install, leaving all three lockstep
//     artifacts untouched.
//   - On the normal verifier-pass path (rc=0), the recipe installs all three
//     lockstep artifacts (object, gate verdict, and freshness manifest).
func TestBuildRecipeVerifierUnavailableDiagnostic20884(t *testing.T) {
	t.Parallel()

	t.Run("verifier unavailable recommends complete three-artifact recipe only", func(t *testing.T) {
		t.Parallel()
		root, repoRoot, fakeHome, targetDir := setupBuildRecipeFixture20655(t)
		writeFakeBPFLinker20655(t, filepath.Join(fakeHome, ".cargo", "bin", "bpf-linker"), ShimPinnedBPFLinkerVersion, "home")

		cargo := filepath.Join(root, "cargo.sh")
		cargoScript := "#!/usr/bin/env bash\n" +
			"if [[ \"${1:-}\" == \"+nightly-2026-05-23\" && \"${2:-}\" == \"--version\" ]]; then echo 'cargo 1.98.0'; exit 0; fi\n" +
			"mkdir -p \"${CARGO_TARGET_DIR}/bpfel-unknown-none/release\"\n" +
			"printf fake-candidate > \"${CARGO_TARGET_DIR}/bpfel-unknown-none/release/libxpf_userspace_xdp.so\"\n"
		if err := os.WriteFile(cargo, []byte(cargoScript), 0o755); err != nil {
			t.Fatal(err)
		}

		shimverifyStub := "#!/usr/bin/env bash\nexit 99\n"
		stubB64 := base64.StdEncoding.EncodeToString([]byte(shimverifyStub))
		goStub := filepath.Join(root, "go-stub.sh")
		goScript := "#!/usr/bin/env bash\n" +
			"if [[ \"$*\" == *print-build-digest* ]]; then printf '%064d\\n' 0; exit 0; fi\n" +
			"if [[ \"${1:-}\" == build ]]; then out=''; prev=''; for a in \"$@\"; do if [[ \"$prev\" == -o ]]; then out=\"$a\"; fi; prev=\"$a\"; done; " +
			"printf '%s' " + strconv.Quote(stubB64) + " | base64 -d > \"$out\"; chmod +x \"$out\"; exit 0; fi\n" +
			"exit 1\n"
		if err := os.WriteFile(goStub, []byte(goScript), 0o755); err != nil {
			t.Fatal(err)
		}

		noSudoDir := filepath.Join(root, "nosudo")
		if err := os.MkdirAll(noSudoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(noSudoDir, "sudo"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("bash", filepath.Join(repoRoot, "pkg", "dataplane", "build-userspace-xdp.sh"))
		cmd.Dir = repoRoot
		cmd.Env = []string{
			"HOME=" + fakeHome,
			"PATH=" + noSudoDir + ":/usr/local/bin:/usr/bin:/bin",
			"CARGO=" + cargo,
			"CARGO_TARGET_DIR=" + targetDir,
			"GO=" + goStub,
			"RUSTUP=" + filepath.Join(root, "no-rustup"),
			"TMPDIR=" + root,
		}
		out, runErr := cmd.CombinedOutput()
		exitErr, ok := runErr.(*exec.ExitError)
		if !ok || exitErr.ExitCode() != 1 {
			t.Fatalf("build-userspace-xdp.sh exit = %v, want 1:\n%s", runErr, out)
		}
		text := string(out)
		for _, want := range []string{
			"cannot run the BPF verifier gate",
			"userspace_xdp_bpfel.o",
			"userspace_xdp_gate_verdict.json",
			"userspace_xdp_manifest.json",
			"make generate-userspace-xdp",
			"TestUserspaceXDPShimObjectMatchesSourceManifest",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("#20884: verifier-unavailable diagnostic missing %q:\n%s", want, text)
			}
		}
		for _, forbidden := range []string{
			"install -m 0644",
			"/tmp/xpf-shimverify",
			"verify+install manually",
		} {
			if strings.Contains(text, forbidden) {
				t.Errorf("#20884: verifier-unavailable diagnostic still recommends partial object-only install (%q):\n%s", forbidden, text)
			}
		}
		for _, rel := range []string{
			"pkg/dataplane/userspace_xdp_bpfel.o",
			"pkg/dataplane/userspace_xdp_gate_verdict.json",
			"pkg/dataplane/userspace_xdp_manifest.json",
		} {
			if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel))); !os.IsNotExist(err) {
				t.Errorf("#20884: artifact %s was touched despite verifier unavailability (stat=%v)", rel, err)
			}
		}
	})

	t.Run("normal verifier pass installs object verdict and manifest in lockstep", func(t *testing.T) {
		t.Parallel()
		root, repoRoot, fakeHome, targetDir := setupBuildRecipeFixture20655(t)
		customDir := filepath.Join(root, "custom-tools")
		writeFakeBPFLinker20655(t, filepath.Join(customDir, "bpf-linker"), ShimPinnedBPFLinkerVersion, "custom")

		cargo := filepath.Join(root, "cargo.sh")
		cargoScript := "#!/usr/bin/env bash\n" +
			"if [[ \"${1:-}\" == \"+nightly-2026-05-23\" && \"${2:-}\" == \"--version\" ]]; then echo 'cargo 1.98.0'; exit 0; fi\n" +
			"mkdir -p \"${CARGO_TARGET_DIR}/bpfel-unknown-none/release\"\n" +
			"printf verified-candidate-bytes > \"${CARGO_TARGET_DIR}/bpfel-unknown-none/release/libxpf_userspace_xdp.so\"\n"
		if err := os.WriteFile(cargo, []byte(cargoScript), 0o755); err != nil {
			t.Fatal(err)
		}

		// Stub shimverify: writes verdict JSON to --gate-verdict and exits 0.
		shimverifyStub := "#!/usr/bin/env bash\n" +
			"att=''; prev=''\n" +
			"for a in \"$@\"; do if [[ \"$prev\" == \"--gate-verdict\" ]]; then att=\"$a\"; fi; prev=\"$a\"; done\n" +
			"printf '{\"bpf_linker\":%q,\"build_digest\":%q}\\n' \"${XPF_SHIM_BPF_LINKER:-}\" \"${XPF_SHIM_BUILD_DIGEST:-}\" > \"$att\"\n" +
			"exit 0\n"
		stubB64 := base64.StdEncoding.EncodeToString([]byte(shimverifyStub))
		goStub := filepath.Join(root, "go-stub.sh")
		goScript := "#!/usr/bin/env bash\n" +
			"if [[ \"$*\" == *print-build-digest* ]]; then printf '%064d\\n' 0; exit 0; fi\n" +
			"if [[ \"${1:-}\" == build ]]; then out=''; prev=''; for a in \"$@\"; do if [[ \"$prev\" == -o ]]; then out=\"$a\"; fi; prev=\"$a\"; done; " +
			"printf '%s' " + strconv.Quote(stubB64) + " | base64 -d > \"$out\"; chmod +x \"$out\"; exit 0; fi\n" +
			"if [[ \"${1:-}\" == run && \"$*\" == *./cmd/shim-manifest* ]]; then\n" +
			"  [[ -f pkg/dataplane/userspace_xdp_bpfel.o && -f pkg/dataplane/userspace_xdp_gate_verdict.json ]] || exit 42\n" +
			"  printf '{\"manifest\":\"refreshed\"}\\n' > pkg/dataplane/userspace_xdp_manifest.json\n" +
			"  exit 0\n" +
			"fi\n" +
			"exit 1\n"
		if err := os.WriteFile(goStub, []byte(goScript), 0o755); err != nil {
			t.Fatal(err)
		}

		// Local sudo pass-through shim so non-root environments also exercise
		// the normal install path without skipping or requiring host sudo.
		sudoDir := filepath.Join(root, "sudo-shim")
		if err := os.MkdirAll(sudoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		sudoShim := "#!/usr/bin/env bash\n" +
			"if [[ \"${1:-}\" == \"-n\" ]]; then shift; fi\n" +
			"exec \"$@\"\n"
		if err := os.WriteFile(filepath.Join(sudoDir, "sudo"), []byte(sudoShim), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("bash", filepath.Join(repoRoot, "pkg", "dataplane", "build-userspace-xdp.sh"))
		cmd.Dir = repoRoot
		cmd.Env = []string{
			"HOME=" + fakeHome,
			"PATH=" + customDir + ":" + sudoDir + ":/usr/local/bin:/usr/bin:/bin",
			"CARGO=" + cargo,
			"CARGO_TARGET_DIR=" + targetDir,
			"GO=" + goStub,
			"RUSTUP=" + filepath.Join(root, "no-rustup"),
			"TMPDIR=" + root,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("normal verifier-pass recipe failed: %v\n%s", err, out)
		}

		objBytes, err := os.ReadFile(filepath.Join(repoRoot, "pkg", "dataplane", "userspace_xdp_bpfel.o"))
		if err != nil || string(objBytes) != "verified-candidate-bytes" {
			t.Fatalf("installed object = %q (err=%v), want %q", string(objBytes), err, "verified-candidate-bytes")
		}
		verdictBytes, err := os.ReadFile(filepath.Join(repoRoot, "pkg", "dataplane", "userspace_xdp_gate_verdict.json"))
		if err != nil || !strings.Contains(string(verdictBytes), ShimPinnedBPFLinkerVersion) {
			t.Fatalf("installed verdict = %q (err=%v), want bpf_linker %q", string(verdictBytes), err, ShimPinnedBPFLinkerVersion)
		}
		manifestBytes, err := os.ReadFile(filepath.Join(repoRoot, "pkg", "dataplane", "userspace_xdp_manifest.json"))
		if err != nil || !strings.Contains(string(manifestBytes), "refreshed") {
			t.Fatalf("installed manifest = %q (err=%v), want refreshed manifest", string(manifestBytes), err)
		}
	})
}
