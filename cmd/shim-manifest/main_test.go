package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

func copyFileForShimTest(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(dst), err)
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy %s -> %s: %v", src, dst, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", dst, err)
	}
}

func seedWritableShimRepo(t *testing.T) (root, manifestPath string, sentinel []byte) {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs repo root: %v", err)
	}
	root = t.TempDir()

	// Copy every file needed by WriteUserspaceXDPManifest into the temp root.
	fixedFiles := []string{
		".cargo/config.toml",
		"bpf/headers/xpf_common.h",
		"pkg/dataplane/build-userspace-xdp.sh",
		"pkg/dataplane/userspace_xdp_bpfel.o",
		"pkg/dataplane/userspace_xdp_gate_verdict.json",
		"userspace-xdp/.cargo/config.toml",
		"userspace-xdp/Cargo.lock",
		"userspace-xdp/Cargo.toml",
		"userspace-xdp/rust-toolchain.toml",
	}
	for _, rel := range fixedFiles {
		src := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if _, err := os.Stat(src); err != nil {
			if rel == "pkg/dataplane/userspace_xdp_gate_verdict.json" && os.IsNotExist(err) {
				continue
			}
			t.Fatalf("stat fixture input %s: %v", rel, err)
		}
		copyFileForShimTest(t, src, filepath.Join(root, filepath.FromSlash(rel)))
	}
	srcRoot := filepath.Join(repoRoot, "userspace-xdp", "src")
	err = filepath.Walk(srcRoot, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() || filepath.Ext(p) != ".rs" {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		copyFileForShimTest(t, p, filepath.Join(root, rel))
		return nil
	})
	if err != nil {
		t.Fatalf("walk userspace-xdp/src: %v", err)
	}

	manifestPath = filepath.Join(root, filepath.FromSlash(dataplane.UserspaceXDPManifestRelPath))
	sentinel = []byte("{\"sentinel\":\"do-not-overwrite-on-rejected-invocation\"}\n")
	if err := os.WriteFile(manifestPath, sentinel, 0o644); err != nil {
		t.Fatalf("write sentinel manifest: %v", err)
	}
	return root, manifestPath, sentinel
}

func TestRunRejectsPositionalArguments_13203(t *testing.T) {
	root, manifestPath, sentinel := seedWritableShimRepo(t)

	// #20890: Pass -repo-root BEFORE the unexpected positional argument so
	// flag.Parse actually applies root, then assert the seeded sentinel
	// manifest bytes are preserved verbatim.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-repo-root", root, "unexpected"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run with positional argument returned %d, want 2; stderr=%q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("rejected invocation wrote output: %q", stdout.String())
	}
	afterReject, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read sentinel manifest after rejection: %v", err)
	}
	if !bytes.Equal(afterReject, sentinel) {
		t.Fatalf("rejected invocation mutated manifest: got %q, want %q", afterReject, sentinel)
	}

	// Control: a valid invocation against the same writable fixture MUST
	// succeed and replace the sentinel with a valid JSON manifest.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-repo-root", root}, &stdout, &stderr); code != 0 {
		t.Fatalf("valid invocation returned %d, want 0; stderr=%q", code, stderr.String())
	}
	afterValid, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest after valid run: %v", err)
	}
	if bytes.Equal(afterValid, sentinel) {
		t.Fatal("valid invocation left sentinel manifest unchanged")
	}
	var parsed map[string]any
	if err := json.Unmarshal(afterValid, &parsed); err != nil {
		t.Fatalf("valid invocation produced invalid JSON manifest: %v", err)
	}
}
