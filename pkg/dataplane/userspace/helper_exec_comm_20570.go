package userspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

const (
	// helperExecTargetFD3 is the child file descriptor path carrying the
	// O_PATH-validated helper binary inode (#17881).
	helperExecTargetFD3 = "/proc/self/fd/3"
	// helperExecDefaultName is used only if binary.Name() has no usable
	// basename.
	helperExecDefaultName = "xpf-userspace-dp"
	// HelperProcessCommName is the 15-byte Linux /proc/<pid>/comm name
	// produced when executing xpf-userspace-dp via a named symlink to
	// /proc/self/fd/3 (TASK_COMM_LEN - 1 = 15, #20570).
	HelperProcessCommName = "xpf-userspace-d"
)

var (
	helperExecSharedDirMu sync.Mutex
	helperExecSharedDir   string
)

// helperExecLinkName returns a safe single-component filename derived from
// binaryPath so Linux sets /proc/<pid>/comm from kbasename(bprm->filename)
// instead of "3" (#20570).
func helperExecLinkName(binaryPath string) string {
	base := filepath.Base(strings.TrimSpace(binaryPath))
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) || strings.ContainsRune(base, filepath.Separator) {
		return helperExecDefaultName
	}
	return base
}

// prepareHelperBinaryCommand builds an exec.Cmd that executes the validated
// open inode on child fd 3 (#17881) through a private 0700 symlink named after
// the helper binary (#20570). Linux sets task comm from the execve pathname's
// basename (so xpf-userspace-dp gets comm "xpf-userspace-d" instead of "3")
// while still resolving the symlink strictly to /proc/self/fd/3 in the child.
// Callers MUST invoke (typically via defer) the returned cleanup function once
// helper bring-up completes or fails so the temp dir never leaks while still
// allowing #! script helpers in tests to open the symlink after execve.
func prepareHelperBinaryCommand(binary *os.File, parentDir string, args ...string) (*exec.Cmd, func()) {
	execPath := helperExecTargetFD3
	cleanup := func() {}
	linkName := helperExecLinkName(binary.Name())

	var tmpDir string
	var err error
	if parentDir != "" {
		tmpDir, err = os.MkdirTemp(parentDir, ".xpf-exec-")
	}
	if tmpDir == "" || err != nil {
		tmpDir, err = os.MkdirTemp("", "xpf-exec-")
	}
	if err == nil && tmpDir != "" {
		_ = os.Chmod(tmpDir, 0o700)
		linkPath := filepath.Join(tmpDir, linkName)
		if symErr := os.Symlink(helperExecTargetFD3, linkPath); symErr == nil {
			execPath = linkPath
			cleanup = func() { _ = os.RemoveAll(tmpDir) }
		} else {
			_ = os.RemoveAll(tmpDir)
		}
	}

	cmd := exec.Command(execPath, args...)
	cmd.Args[0] = binary.Name()
	cmd.ExtraFiles = []*os.File{binary}
	return cmd, cleanup
}

// sharedHelperExecLink returns a symlink path inside a process-scoped 0700
// temp directory pointing to /proc/self/fd/3 so direct helperBinaryCommand
// callers also preserve task comm without leaking unbounded temp dirs.
func sharedHelperExecLink(binaryPath string) string {
	linkName := helperExecLinkName(binaryPath)
	helperExecSharedDirMu.Lock()
	defer helperExecSharedDirMu.Unlock()

	if helperExecSharedDir != "" {
		if info, err := os.Lstat(helperExecSharedDir); err != nil || !info.IsDir() {
			helperExecSharedDir = ""
		}
	}
	if helperExecSharedDir == "" {
		dir, err := os.MkdirTemp("", "xpf-exec-shared-")
		if err != nil {
			return helperExecTargetFD3
		}
		_ = os.Chmod(dir, 0o700)
		helperExecSharedDir = dir
	}
	linkPath := filepath.Join(helperExecSharedDir, linkName)
	if target, err := os.Readlink(linkPath); err == nil && target == helperExecTargetFD3 {
		return linkPath
	}
	_ = os.Remove(linkPath)
	if err := os.Symlink(helperExecTargetFD3, linkPath); err != nil {
		return helperExecTargetFD3
	}
	return linkPath
}
