package userspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestHelperExecPreservesProcessComm20570 pins #20570:
//   - Executing a validated binary named "xpf-userspace-dp" via
//     prepareHelperBinaryCommand sets /proc/<pid>/comm to "xpf-userspace-d"
//     (Linux 15-char TASK_COMM_LEN-1 truncation), NOT "3", while still
//     executing the validated open inode even if the pathname is replaced
//     before exec (#17881).
//   - Both an ELF executable (copied from /bin/sh or current test binary) and
//     a shebang script preserve the intended comm.
//   - The temporary symlink directory is removed immediately by cleanup.
func TestHelperExecPreservesProcessComm20570(t *testing.T) {
	trustUserNSOverflowAncestors(t)

	dir := tempDir17881(t)
	helperPath := filepath.Join(dir, "xpf-userspace-dp")
	replacementPath := filepath.Join(dir, "replacement")
	if err := os.WriteFile(helperPath, []byte("#!/bin/sh\nIFS= read -r c < /proc/self/comm\nprintf '%s\\n' \"$c\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replacementPath, []byte("#!/bin/sh\necho REPLACEMENT\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	binary, err := openValidatedBinary(helperPath)
	if err != nil {
		t.Fatalf("openValidatedBinary: %v", err)
	}
	defer binary.Close()

	cmd, cleanup := prepareHelperBinaryCommand(binary, dir)
	execDir := filepath.Dir(cmd.Path)
	// Replace the pathname after open to prove #17881 inode pinning still holds.
	if err := os.Rename(replacementPath, helperPath); err != nil {
		cleanup()
		t.Fatalf("rename replacement: %v", err)
	}
	out, err := cmd.Output()
	cleanup()
	if err != nil {
		t.Fatalf("run prepared helper: %v", err)
	}
	gotComm := strings.TrimSpace(string(out))
	if gotComm != HelperProcessCommName {
		t.Fatalf("script helper /proc/self/comm = %q, want %q (not \"3\")", gotComm, HelperProcessCommName)
	}
	if _, statErr := os.Stat(execDir); !os.IsNotExist(statErr) {
		t.Fatalf("exec link dir %q still exists after cleanup (err=%v)", execDir, statErr)
	}

	// Verify ELF binary comm as well by hard-linking or copying /bin/cat
	// under "xpf-userspace-dp" and asking it to read /proc/self/comm.
	catPath, err := exec.LookPath("cat")
	if err != nil {
		t.Fatalf("look up cat: %v", err)
	}
	catBytes, err := os.ReadFile(catPath)
	if err != nil {
		t.Fatalf("read %s: %v", catPath, err)
	}
	elfDir := tempDir17881(t)
	elfPath := filepath.Join(elfDir, "xpf-userspace-dp")
	if err := os.WriteFile(elfPath, catBytes, 0o755); err != nil {
		t.Fatalf("write ELF fixture: %v", err)
	}
	elfBin, err := openValidatedBinary(elfPath)
	if err != nil {
		t.Fatalf("openValidatedBinary(ELF): %v", err)
	}
	defer elfBin.Close()

	elfCmd, elfCleanup := prepareHelperBinaryCommand(elfBin, elfDir, "/proc/self/comm")
	elfOut, err := elfCmd.Output()
	elfCleanup()
	if err != nil {
		t.Fatalf("run ELF fixture: %v", err)
	}
	if got := strings.TrimSpace(string(elfOut)); got != HelperProcessCommName {
		t.Fatalf("ELF helper /proc/self/comm = %q, want %q", got, HelperProcessCommName)
	}
}
