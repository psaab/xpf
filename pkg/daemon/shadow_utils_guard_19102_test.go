//go:build !functional1944

package daemon

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
)

// shadowUtilsCommands19102 names every shadow-utils account/password binary
// that locks /etc/passwd or /etc/shadow (#19102). Ordinary pkg/daemon tests
// must never invoke the host's real binaries — real shadow-utils execution is
// reserved for the explicitly tagged functional test
// (login_password_functional_test.go, -tags functional1944).
var shadowUtilsCommands19102 = map[string]bool{
	"useradd":   true,
	"usermod":   true,
	"userdel":   true,
	"chpasswd":  true,
	"passwd":    true,
	"groupadd":  true,
	"groupdel":  true,
	"groupmod":  true,
	"gpasswd":   true,
	"chgpasswd": true,
	"newusers":  true,
	"pwck":      true,
	"grpck":     true,
	"vipw":      true,
	"vigr":      true,
	"chage":     true,
	"chfn":      true,
	"chsh":      true,
	"pwconv":    true,
	"pwunconv":  true,
	"grpconv":   true,
	"grpunconv": true,
}

var (
	shadowUtilsGuardMu19102      sync.Mutex
	shadowUtilsViolations19102   []string
	shadowUtilsTestSuppress19102 bool
)

// pathWithinTempDir19102 reports whether resolved (and its symlink target, if
// any) lies strictly inside os.TempDir(). That permits tests that stage a fake
// chpasswd/usermod script in t.TempDir() on PATH while blocking real system
// binaries (e.g. /usr/sbin/chpasswd) and symlinks pointing out to them.
func pathWithinTempDir19102(resolved string) bool {
	if resolved == "" {
		return false
	}
	absResolved, err := filepath.Abs(resolved)
	if err != nil {
		return false
	}
	realResolved, err := filepath.EvalSymlinks(absResolved)
	if err != nil {
		return false
	}
	tmpDir := os.TempDir()
	absTmp, err := filepath.Abs(tmpDir)
	if err != nil {
		return false
	}
	realTmp := absTmp
	if evalTmp, err := filepath.EvalSymlinks(absTmp); err == nil {
		realTmp = evalTmp
	}
	within := func(p, root string) bool {
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return false
		}
		return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
	}
	return (within(absResolved, absTmp) || within(absResolved, realTmp)) &&
		(within(realResolved, absTmp) || within(realResolved, realTmp))
}

func checkShadowUtilsExec19102(name string) error {
	base := filepath.Base(name)
	if !shadowUtilsCommands19102[base] {
		return nil
	}
	var resolved string
	if strings.Contains(name, string(os.PathSeparator)) {
		resolved = filepath.Clean(name)
		if pathWithinTempDir19102(resolved) {
			return nil
		}
	} else {
		p, err := exec.LookPath(name)
		if err == nil && pathWithinTempDir19102(p) {
			return nil
		}
		if err != nil {
			// Even when /usr/sbin is absent from a non-root PATH, an unstubbed
			// shadow-utils call would hit the real system binary on a root run;
			// fail closed here so non-root runs catch the leak too (#19102).
			resolved = "<unresolved on PATH>"
		} else {
			resolved = p
		}
	}
	// Never read or log stdin (may carry password hashes).
	err := fmt.Errorf("shadow-utils guard (#19102): refused real system %q (%s) in ordinary pkg/daemon test; "+
		"stub runCommandTimeout/runCommandStdinTimeout or install a fake under t.TempDir() "+
		"(real shadow-utils belong in -tags functional1944)", name, resolved)
	shadowUtilsGuardMu19102.Lock()
	if !shadowUtilsTestSuppress19102 {
		shadowUtilsViolations19102 = append(shadowUtilsViolations19102,
			fmt.Sprintf("%v\n%s", err, debug.Stack()))
	}
	shadowUtilsGuardMu19102.Unlock()
	return err
}

// installShadowUtilsTestGuard19102 wraps runCommandStdinTimeout (which
// runCommandTimeout also delegates to) in TestMain so no ordinary pkg/daemon
// test can spawn a real shadow-utils binary against /etc/passwd or /etc/shadow.
func installShadowUtilsTestGuard19102() {
	inner := runCommandStdinTimeout
	runCommandStdinTimeout = func(stdin io.Reader, name string, args ...string) ([]byte, error) {
		if err := checkShadowUtilsExec19102(name); err != nil {
			return nil, err
		}
		return inner(stdin, name, args...)
	}
}

func shadowUtilsGuardViolations19102() string {
	shadowUtilsGuardMu19102.Lock()
	defer shadowUtilsGuardMu19102.Unlock()
	if len(shadowUtilsViolations19102) == 0 {
		return ""
	}
	return fmt.Sprintf("%d blocked shadow-utils invocation(s) during ordinary pkg/daemon tests:\n%s",
		len(shadowUtilsViolations19102), strings.Join(shadowUtilsViolations19102, "\n---\n"))
}

// TestShadowUtilsBlockedInOrdinaryTests19102 pins the #19102 non-mutation
// invariant: ordinary pkg/daemon tests must never execute real system
// shadow-utils binaries (leaving /etc/passwd* and /etc/shadow* untouched),
// while temp-dir fake scripts on PATH remain allowed.
func TestShadowUtilsBlockedInOrdinaryTests19102(t *testing.T) {
	shadowUtilsGuardMu19102.Lock()
	prevSuppress := shadowUtilsTestSuppress19102
	shadowUtilsTestSuppress19102 = true
	shadowUtilsGuardMu19102.Unlock()
	t.Cleanup(func() {
		shadowUtilsGuardMu19102.Lock()
		shadowUtilsTestSuppress19102 = prevSuppress
		shadowUtilsGuardMu19102.Unlock()
	})

	// 1. Direct calls to system shadow-utils tools via runCommandTimeout and
	// runCommandStdinTimeout must be refused without spawning the binary.
	for _, tc := range []struct {
		name string
		call func() ([]byte, error)
	}{
		{
			name: "useradd via runCommandTimeout",
			call: func() ([]byte, error) { return runCommandTimeout("useradd", "--help") },
		},
		{
			name: "usermod via runCommandTimeout",
			call: func() ([]byte, error) { return runCommandTimeout("usermod", "--help") },
		},
		{
			name: "chpasswd via runCommandStdinTimeout",
			call: func() ([]byte, error) {
				return runCommandStdinTimeout(strings.NewReader("nobody:!\n"), "chpasswd", "-e")
			},
		},
		{
			name: "absolute /usr/sbin/chpasswd",
			call: func() ([]byte, error) {
				return runCommandStdinTimeout(strings.NewReader("nobody:!\n"), "/usr/sbin/chpasswd", "-e")
			},
		},
		{
			name: "absolute /usr/bin/passwd",
			call: func() ([]byte, error) { return runCommandTimeout("/usr/bin/passwd", "--status", "root") },
		},
		{
			name: "chage via runCommandTimeout",
			call: func() ([]byte, error) { return runCommandTimeout("chage", "-l", "root") },
		},
		{
			name: "pwconv via runCommandTimeout",
			call: func() ([]byte, error) { return runCommandTimeout("pwconv") },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.call(); err == nil || !strings.Contains(err.Error(), "shadow-utils guard (#19102)") {
				t.Fatalf("got err = %v, want refusal mentioning shadow-utils guard (#19102)", err)
			}
		})
	}

	// 2. A symlink in t.TempDir() pointing out to a real system binary must
	// also be refused (symlink escape check).
	t.Run("symlink in temp dir to real binary refused", func(t *testing.T) {
		realPath, err := exec.LookPath("chpasswd")
		if err != nil {
			realPath = "/bin/sh"
		}
		if _, err := os.Stat(realPath); err != nil {
			t.Fatalf("expected system binary at %s for symlink escape check: %v", realPath, err)
		}
		fakeBin := filepath.Join(t.TempDir(), "bin")
		if err := os.MkdirAll(fakeBin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPath, filepath.Join(fakeBin, "chpasswd")); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", fakeBin+":"+os.Getenv("PATH"))
		if _, err := runCommandStdinTimeout(strings.NewReader("nobody:!\n"), "chpasswd", "-e"); err == nil ||
			!strings.Contains(err.Error(), "shadow-utils guard (#19102)") {
			t.Fatalf("symlink to %s got err = %v, want shadow-utils guard refusal", realPath, err)
		}
	})

	// 3. Positive control: a test fake script staged in t.TempDir() on PATH
	// must still run cleanly so existing PATH-shim tests keep working.
	t.Run("fake script in temp dir allowed", func(t *testing.T) {
		dir := t.TempDir()
		fakeBin := filepath.Join(dir, "bin")
		if err := os.MkdirAll(fakeBin, 0o755); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, "ran")
		script := "#!/bin/sh\ncat >/dev/null\ntouch " + marker + "\n"
		if err := os.WriteFile(filepath.Join(fakeBin, "chpasswd"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", fakeBin+":"+os.Getenv("PATH"))
		if _, err := runCommandStdinTimeout(strings.NewReader("op:!\n"), "chpasswd", "-e"); err != nil {
			t.Fatalf("temp-dir fake chpasswd failed: %v", err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("temp-dir fake chpasswd did not run: %v", err)
		}
	})
}
