package secretfile

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestLoadValidAndTrailingNewline(t *testing.T) {
	dir := t.TempDir()

	cases := []struct {
		name    string
		mode    os.FileMode
		content string
		want    string
	}{
		{"0600-lf", 0o600, "super-secret-token\n", "super-secret-token"},
		{"0400-crlf", 0o400, "wg-private-key-value\r\n", "wg-private-key-value"},
		{"0600-multi-newline", 0o600, "preshared-secret\n\n", "preshared-secret"},
		{"0600-no-newline", 0o600, "exact-no-newline", "exact-no-newline"},
		{"0600-exact-maxsize", 0o600, strings.Repeat("A", MaxSize), strings.Repeat("A", MaxSize)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name)
			if err := os.WriteFile(p, []byte(tc.content), tc.mode); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			// Explicit chmod to bypass umask differences.
			if err := os.Chmod(p, tc.mode); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			got, err := Load(p)
			if err != nil {
				t.Fatalf("Load(%s) unexpected error: %v", tc.name, err)
			}
			if got != tc.want {
				t.Fatalf("Load(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

func TestLoadRejectsPermissions(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"0644-world-readable", 0o644},
		{"0640-group-readable", 0o640},
		{"0604-other-readable", 0o604},
		{"0660-group-rw", 0o660},
		{"0601-other-exec", 0o601},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name)
			if err := os.WriteFile(p, []byte("secret\n"), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := os.Chmod(p, tc.mode); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			_, err := Load(p)
			if err == nil {
				t.Fatalf("Load accepted insecure mode %04o", tc.mode)
			}
			if !strings.Contains(err.Error(), "insecure permissions") {
				t.Fatalf("unexpected error for %04o: %v", tc.mode, err)
			}
		})
	}
}

func TestLoadRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.secret")
	if err := os.WriteFile(target, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	link := filepath.Join(dir, "link.secret")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := Load(link)
	if err == nil {
		t.Fatal("Load accepted symlink; O_NOFOLLOW must reject it")
	}
	if !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("unexpected symlink error: %v", err)
	}
}

func TestLoadRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "secret.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := os.Chmod(fifo, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	_, err := Load(fifo)
	if err == nil {
		t.Fatal("Load accepted FIFO")
	}
	if !strings.Contains(err.Error(), "named pipe") {
		t.Fatalf("unexpected FIFO error: %v", err)
	}
}

func TestLoadRejectsDirectoryAndCharDevice(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := Load(sub); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected directory rejection, got: %v", err)
	}

	if _, err := Load("/dev/null"); err == nil || !strings.Contains(err.Error(), "/proc and /dev") {
		t.Fatalf("expected /dev rejection for /dev/null, got: %v", err)
	}
	if _, err := Load("/proc/self/environ"); err == nil || !strings.Contains(err.Error(), "/proc and /dev") {
		t.Fatalf("expected /proc rejection for /proc/self/environ, got: %v", err)
	}
}

func TestLoadRejectsRelativeTraversalParentSymlinkAndBaseDirEscape(t *testing.T) {
	rawDir := t.TempDir()
	dir, err := filepath.EvalSymlinks(rawDir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}

	// Relative path rejected.
	if _, err := Load("relative.secret"); err == nil || !strings.Contains(err.Error(), "must be absolute") {
		t.Fatalf("expected relative path rejection, got: %v", err)
	}

	// ".." traversal segment rejected before open(2).
	if _, err := Load(dir + "/../etc/passwd"); err == nil || !strings.Contains(err.Error(), "..") {
		t.Fatalf("expected traversal rejection, got: %v", err)
	}

	// Symlink in parent directory rejected atomically by openat2 RESOLVE_NO_SYMLINKS.
	realSub := filepath.Join(dir, "real-sub")
	if err := os.Mkdir(realSub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	realSecret := filepath.Join(realSub, "cred.secret")
	if err := os.WriteFile(realSecret, []byte("top-secret\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chmod(realSecret, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	symSub := filepath.Join(dir, "sym-sub")
	if err := os.Symlink(realSub, symSub); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Load(filepath.Join(symSub, "cred.secret")); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("expected parent-dir symlink rejection, got: %v", err)
	}

	// BaseDir confinement: allows inside BaseDir, rejects outside BaseDir.
	got, err := LoadBytesWithOptions("confined", realSecret, Options{BaseDir: realSub})
	if err != nil {
		t.Fatalf("LoadBytesWithOptions inside BaseDir: %v", err)
	}
	if string(got) != "top-secret" {
		t.Fatalf("got %q, want top-secret", string(got))
	}
	ZeroBytes(got)

	otherSub := filepath.Join(dir, "other-sub")
	if err := os.Mkdir(otherSub, 0o700); err != nil {
		t.Fatalf("mkdir other: %v", err)
	}
	if _, err := LoadBytesWithOptions("confined", realSecret, Options{BaseDir: otherSub}); err == nil || !strings.Contains(err.Error(), "escapes base directory") {
		t.Fatalf("expected BaseDir escape rejection, got: %v", err)
	}
}

func TestLoadRejectsOversizedAndEmpty(t *testing.T) {
	dir := t.TempDir()

	oversized := filepath.Join(dir, "big.secret")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte("X"), MaxSize+1), 0o600); err != nil {
		t.Fatalf("write oversized: %v", err)
	}
	if err := os.Chmod(oversized, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := Load(oversized); err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Fatalf("expected oversized error, got: %v", err)
	}

	empty := filepath.Join(dir, "empty.secret")
	if err := os.WriteFile(empty, []byte("\r\n\n"), 0o600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	if err := os.Chmod(empty, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := Load(empty); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty error, got: %v", err)
	}

	if _, err := Load(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := Load("/tmp/bad\x00path"); err == nil {
		t.Fatal("expected error for NUL byte in path")
	}
}

func TestLoadRejectsWrongOwner(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "owner.secret")
	if err := os.WriteFile(p, []byte("secret\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	wrongUID := uint32(os.Geteuid()) + 1
	// Note: if test runs as root (uid 0), root ownership is explicitly allowed.
	if os.Geteuid() != 0 {
		_, err := LoadBytesWithOptions("test-secret", p, Options{ExpectedUID: &wrongUID})
		if err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("expected owner mismatch error, got: %v", err)
		}
	}
}

func TestZeroHelpers(t *testing.T) {
	buf := []byte("top-secret-key-material")
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, b)
		}
	}
	s := "sensitive"
	ZeroString(&s)
	if s != "" {
		t.Fatalf("ZeroString did not clear string: %q", s)
	}
}
