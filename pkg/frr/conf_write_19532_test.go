// conf_write_19532_test.go — #19532: /etc/frr is owned by uid frr (frr:frr),
// so uid frr can plant or swap symlinks, hardlinks, FIFOs, or sparse files at
// /etc/frr/frr.conf at any time. The FRR apply, strip, plan, and read paths
// must NEVER follow symlinks (neither live nor dangling), open non-regular
// files, operate on hardlinks, or read unbounded sparse files, and must never
// modify, re-mode, re-group, or create an external symlink target.
package frr

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/fsatomic"
	"golang.org/x/sys/unix"
)

// planFRRWrite is a test-only convenience wrapper over statFRRConfNoFollowAt19532
// + planFRRWriteFromStat19532 used by TestFRRWritePlanDecision and
// TestPlanFRRWriteRefusesSymlink19532. Production callers already hold an open
// O_NOFOLLOW FD and call planFRRWriteFromStat19532 directly (#19532).
func planFRRWrite(path string, perm os.FileMode) (frrWritePlan, error) {
	dir, base, err := splitFRRConfPath19532(path)
	if err != nil {
		return frrWritePlan{}, err
	}
	dirfd, err := openFRRConfDir19532(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return planFRRWriteFromStat19532(path, nil, perm)
		}
		return frrWritePlan{}, err
	}
	defer unix.Close(dirfd)

	st, existed, err := statFRRConfNoFollowAt19532(dirfd, path, base)
	if err != nil {
		return frrWritePlan{}, err
	}
	if !existed {
		return planFRRWriteFromStat19532(path, nil, perm)
	}
	return planFRRWriteFromStat19532(path, &st, perm)
}

func TestWriteManagedSectionRefusesLiveSymlink19532(t *testing.T) {
	root := t.TempDir()
	victimDir := filepath.Join(root, "bin")
	frrDir := filepath.Join(root, "frr")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(frrDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Simulate /usr/local/bin/xpfd (0755 executable outside /etc/frr).
	victim := filepath.Join(victimDir, "xpfd")
	victimBody := "#!/bin/sh\n# simulated xpfd binary\n"
	if err := os.WriteFile(victim, []byte(victimBody), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o755); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(frrDir, "frr.conf")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}

	m := &Manager{frrConf: link}
	err := m.writeManagedSection("router bgp 65000\n")
	if err == nil {
		t.Fatal("#19532: writeManagedSection followed a live symlink and succeeded; want fail-closed refusal")
	}
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("#19532: expected syscall.ELOOP refusal, got: %v", err)
	}

	// Victim content and executable mode must be completely untouched.
	got, rerr := os.ReadFile(victim)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(got) != victimBody {
		t.Fatalf("#19532: victim file content modified through symlink:\ngot:  %q\nwant: %q", got, victimBody)
	}
	vfi, serr := os.Stat(victim)
	if serr != nil {
		t.Fatal(serr)
	}
	if vfi.Mode().Perm() != 0o755 {
		t.Fatalf("#19532: victim mode changed to %04o, want untouched 0755", vfi.Mode().Perm())
	}

	// Symlink entry itself remains intact (not silently overwritten on read refusal).
	lfi, lerr := os.Lstat(link)
	if lerr != nil || lfi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("#19532: symlink entry altered: fi=%v err=%v", lfi, lerr)
	}

	// No temp files leaked in either directory.
	for _, d := range []string{victimDir, frrDir} {
		entries, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Fatalf("#19532: unexpected files in %s: %d entries", d, len(entries))
		}
	}
}

func TestWriteManagedSectionRefusesDanglingSymlink19532(t *testing.T) {
	root := t.TempDir()
	victimDir := filepath.Join(root, "cron.d")
	frrDir := filepath.Join(root, "frr")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(frrDir, 0o700); err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(victimDir, "pwn")
	link := filepath.Join(frrDir, "frr.conf")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}

	m := &Manager{frrConf: link}
	err := m.writeManagedSection("router bgp 65000\n")
	if err == nil {
		t.Fatal("#19532: writeManagedSection followed a dangling symlink and succeeded; want fail-closed refusal")
	}
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("#19532: expected syscall.ELOOP refusal for dangling symlink, got: %v", err)
	}

	if _, serr := os.Lstat(victim); !os.IsNotExist(serr) {
		t.Fatalf("#19532: dangling symlink target was created: %v", serr)
	}
}

func TestWriteManagedSectionRefusesNonRegularAndSymlinkDir19532(t *testing.T) {
	t.Run("fifo does not block and is refused", func(t *testing.T) {
		dir := t.TempDir()
		fifo := filepath.Join(dir, "frr.conf")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		m := &Manager{frrConf: fifo}
		done := make(chan error, 1)
		go func() {
			done <- m.writeManagedSection("router bgp 65000\n")
		}()
		select {
		case err := <-done:
			var notReg *fsatomic.NotRegularFileError
			if !errors.As(err, &notReg) {
				t.Fatalf("#19532: writeManagedSection on FIFO err = %v, want *fsatomic.NotRegularFileError", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("#19532: writeManagedSection blocked opening a planted FIFO (missing O_NONBLOCK)")
		}
	})

	t.Run("directory is refused", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "frr.conf")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: sub}
		err := m.writeManagedSection("router bgp 65000\n")
		var notReg *fsatomic.NotRegularFileError
		if !errors.As(err, &notReg) {
			t.Fatalf("#19532: writeManagedSection on directory err = %v, want *fsatomic.NotRegularFileError", err)
		}
	})

	t.Run("symlinked parent directory is refused", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "elsewhere")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(root, "frr")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: filepath.Join(linkDir, "frr.conf")}
		err := m.writeManagedSection("router bgp 65000\n")
		if err == nil {
			t.Fatal("#19532: writeManagedSection wrote through a symlinked parent dir; want refusal")
		}
		// Linux returns ENOTDIR (or POSIX ELOOP) for O_DIRECTORY|O_NOFOLLOW on a symlink.
		if !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("#19532: expected ELOOP or ENOTDIR for symlinked parent dir, got: %v", err)
		}
		if _, serr := os.Lstat(filepath.Join(realDir, "frr.conf")); !os.IsNotExist(serr) {
			t.Fatalf("#19532: file created inside symlinked parent target: %v", serr)
		}
	})
}

func TestStripManagedSectionFileRefusesNonRegularAndDanglingSymlink19532(t *testing.T) {
	t.Run("fifo does not block and is refused", func(t *testing.T) {
		dir := t.TempDir()
		fifo := filepath.Join(dir, "frr.conf")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		done := make(chan error, 1)
		go func() {
			done <- StripManagedSectionFile(fifo)
		}()
		select {
		case err := <-done:
			var notReg *fsatomic.NotRegularFileError
			if !errors.As(err, &notReg) {
				t.Fatalf("#19532: StripManagedSectionFile on FIFO err = %v, want *fsatomic.NotRegularFileError", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("#19532: StripManagedSectionFile blocked opening a planted FIFO")
		}
	})

	t.Run("dangling symlink is refused", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "does-not-exist")
		link := filepath.Join(root, "frr.conf")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		err := StripManagedSectionFile(link)
		if !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("#19532: StripManagedSectionFile on dangling symlink err = %v, want syscall.ELOOP", err)
		}
		if _, serr := os.Lstat(target); !os.IsNotExist(serr) {
			t.Fatalf("#19532: dangling symlink target was created: %v", serr)
		}
	})

	t.Run("symlinked parent dir is refused", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "elsewhere")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(realDir, "frr.conf")
		body := "hostname r1\n" + markerBegin + "\nrouter bgp 65000\n" + markerEnd + "\n"
		if err := os.WriteFile(victim, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(root, "frr")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		err := StripManagedSectionFile(filepath.Join(linkDir, "frr.conf"))
		if !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("#19532: StripManagedSectionFile on symlinked parent dir err = %v, want ELOOP/ENOTDIR", err)
		}
		got, err := os.ReadFile(victim)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != body {
			t.Fatalf("#19532: victim modified through symlinked parent dir: %q", got)
		}
	})
}

func TestWriteManagedSectionAndStripRefuseHardlink19532(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "frr.conf")
	alias := filepath.Join(dir, "alias.conf")
	body := "hostname r1\n" + markerBegin + "\nrouter bgp 65000\n" + markerEnd + "\n"
	if err := os.WriteFile(conf, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(conf, alias); err != nil {
		t.Fatalf("os.Link: %v", err)
	}

	m := &Manager{frrConf: conf}
	if err := m.writeManagedSection("router bgp 65001\n"); err == nil || !strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("#19532: writeManagedSection on hardlinked frr.conf = %v, want hardlink refusal", err)
	}
	if err := StripManagedSectionFile(conf); err == nil || !strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("#19532: StripManagedSectionFile on hardlinked frr.conf = %v, want hardlink refusal", err)
	}
	got, err := os.ReadFile(alias)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Fatalf("#19532: hardlinked alias modified: %q", got)
	}
}

func TestWriteManagedSectionRefusesOversizedOrSparseFile19532(t *testing.T) {
	prevCap := frrConfMaxReadBytes19532
	t.Cleanup(func() { frrConfMaxReadBytes19532 = prevCap })
	frrConfMaxReadBytes19532 = 1024

	t.Run("sparse file above cap is refused without allocating", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		f, err := os.OpenFile(conf, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(4096); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: conf}
		err = m.writeManagedSection("router bgp 65000\n")
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
			t.Fatalf("#19532: sparse oversized frr.conf = %v, want size-cap refusal", err)
		}
	})

	t.Run("regular file 1 byte above cap is refused", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		if err := os.WriteFile(conf, bytes.Repeat([]byte("a"), 1025), 0o640); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: conf}
		err := m.writeManagedSection("router bgp 65000\n")
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
			t.Fatalf("#19532: 1025-byte frr.conf = %v, want size-cap refusal", err)
		}
	})

	t.Run("regular file exactly at cap succeeds", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		body := append(bytes.Repeat([]byte("!"), 1023), '\n')
		if err := os.WriteFile(conf, body, 0o640); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: conf}
		if err := m.writeManagedSection("router bgp 65000\n"); err != nil {
			t.Fatalf("#19532: 1024-byte frr.conf failed at boundary: %v", err)
		}
	})
}

func TestPlanFRRWriteRefusesSymlink19532(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.conf")
	if err := os.WriteFile(realFile, []byte("hostname r1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "frr.conf")
	if err := os.Symlink(realFile, link); err != nil {
		t.Fatal(err)
	}
	if _, err := planFRRWrite(link, 0o640); err == nil {
		t.Fatal("#19532: planFRRWrite followed symlink; want fail-closed refusal")
	} else if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("#19532: planFRRWrite expected ELOOP, got: %v", err)
	}
}

func TestOtherFRRConfReadersRefuseSymlinkAndFIFO19532(t *testing.T) {
	t.Run("symlink refused across secondary readers", func(t *testing.T) {
		root := t.TempDir()
		victim := filepath.Join(root, "secret.conf")
		victimBody := "hostname r1\n" + markerBegin + "\n" +
			"ip route 10.0.0.0/8 192.0.2.1\n" +
			"router bgp 65000\n neighbor 192.0.2.1 password TOPSECRET19532\n" +
			markerEnd + "\n"
		if err := os.WriteFile(victim, []byte(victimBody), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "frr.conf")
		if err := os.Symlink(victim, link); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: link}

		if _, _, err := m.previousQNHMetricSequences11447(); err == nil || !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("previousQNHMetricSequences11447: err = %v, want ELOOP", err)
		}
		if _, err := m.writtenSectionBindsStaticNHT19083(); err == nil || !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("writtenSectionBindsStaticNHT19083: err = %v, want ELOOP", err)
		}
		if _, err := m.writtenStaticLines19050(); err == nil || !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("writtenStaticLines19050: err = %v, want ELOOP", err)
		}
		// Secret scrubbing readers are best-effort and must return empty (not read through symlink).
		if secrets := m.readDiskAuthSecretsLocked(); len(secrets) != 0 {
			t.Fatalf("readDiskAuthSecretsLocked read through symlink: %v", secrets)
		}
		if got := scrubFRROutputForConf("TOPSECRET19532", link); !strings.Contains(got, "TOPSECRET19532") {
			t.Fatalf("scrubFRROutputForConf read through symlink (scrubbed victim secret): %q", got)
		}
	})

	t.Run("fifo does not block and returns refusal across secondary readers", func(t *testing.T) {
		dir := t.TempDir()
		fifo := filepath.Join(dir, "frr.conf")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		m := &Manager{frrConf: fifo}
		type fifoResults struct {
			qnhErr     error
			nhtErr     error
			staticErr  error
			secretsLen int
			scrubbed   string
		}
		done := make(chan fifoResults, 1)
		go func() {
			_, _, qnhErr := m.previousQNHMetricSequences11447()
			_, nhtErr := m.writtenSectionBindsStaticNHT19083()
			_, staticErr := m.writtenStaticLines19050()
			secrets := m.readDiskAuthSecretsLocked()
			scrubbed := scrubFRROutputForConf("err", fifo)
			done <- fifoResults{
				qnhErr:     qnhErr,
				nhtErr:     nhtErr,
				staticErr:  staticErr,
				secretsLen: len(secrets),
				scrubbed:   scrubbed,
			}
		}()
		select {
		case res := <-done:
			var notReg *fsatomic.NotRegularFileError
			if !errors.As(res.qnhErr, &notReg) {
				t.Fatalf("previousQNHMetricSequences11447 FIFO err = %v, want *fsatomic.NotRegularFileError", res.qnhErr)
			}
			if !errors.As(res.nhtErr, &notReg) {
				t.Fatalf("writtenSectionBindsStaticNHT19083 FIFO err = %v, want *fsatomic.NotRegularFileError", res.nhtErr)
			}
			if !errors.As(res.staticErr, &notReg) {
				t.Fatalf("writtenStaticLines19050 FIFO err = %v, want *fsatomic.NotRegularFileError", res.staticErr)
			}
			if res.secretsLen != 0 {
				t.Fatalf("readDiskAuthSecretsLocked FIFO returned %d secrets, want 0", res.secretsLen)
			}
			if res.scrubbed != "err" {
				t.Fatalf("scrubFRROutputForConf FIFO = %q, want %q", res.scrubbed, "err")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("#19532: secondary frr.conf reader blocked on planted FIFO")
		}
	})
}

// TestWriteManagedSectionReadToPublishSymlinkSwapRefused19532 simulates the
// #19532 read/resolve swap attack: uid frr starts with an attacker-controlled
// regular file at frr.conf (so the O_NOFOLLOW read succeeds), then swaps
// frr.conf to a symlink pointing at an external victim executable before
// publication. The pre-rename lstatat guard must refuse fail-closed without
// modifying or re-moding the victim, and without leaking temp files.
func TestWriteManagedSectionReadToPublishSymlinkSwapRefused19532(t *testing.T) {
	root := t.TempDir()
	victimDir := filepath.Join(root, "bin")
	frrDir := filepath.Join(root, "frr")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(frrDir, 0o700); err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(victimDir, "xpfd")
	victimBody := "#!/bin/sh\n# untouched binary\n"
	if err := os.WriteFile(victim, []byte(victimBody), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o755); err != nil {
		t.Fatal(err)
	}

	conf := filepath.Join(frrDir, "frr.conf")
	attackerPayload := "* * * * * root /tmp/pwn\n"
	if err := os.WriteFile(conf, []byte(attackerPayload), 0o640); err != nil {
		t.Fatal(err)
	}

	var hookFired bool
	var hookErr error
	prevHook := frrConfBeforePublishHook19532
	t.Cleanup(func() { frrConfBeforePublishHook19532 = prevHook })
	frrConfBeforePublishHook19532 = func(dir, base, _ string) {
		hookFired = true
		p := filepath.Join(dir, base)
		if err := os.Remove(p); err != nil {
			hookErr = fmt.Errorf("remove %s: %w", p, err)
			return
		}
		if err := os.Symlink(victim, p); err != nil {
			hookErr = fmt.Errorf("symlink %s: %w", p, err)
			return
		}
	}

	m := &Manager{frrConf: conf}
	err := m.writeManagedSection("router bgp 65000\n")
	if !hookFired || hookErr != nil {
		t.Fatalf("#19532: swap hook did not fire cleanly: fired=%v err=%v", hookFired, hookErr)
	}
	if err == nil {
		t.Fatal("#19532: read-to-publish symlink swap succeeded; want refusal")
	}
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("#19532: expected ELOOP on read-to-publish swap, got: %v", err)
	}

	got, rerr := os.ReadFile(victim)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(got) != victimBody {
		t.Fatalf("#19532: arbitrary-content root write reached victim:\ngot:  %q\nwant: %q", got, victimBody)
	}
	vfi, serr := os.Stat(victim)
	if serr != nil {
		t.Fatal(serr)
	}
	if vfi.Mode().Perm() != 0o755 {
		t.Fatalf("#19532: victim mode changed to %04o, want 0755", vfi.Mode().Perm())
	}

	// Staged temp file must have been cleaned up.
	entries, err := os.ReadDir(frrDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "frr.conf" {
		t.Fatalf("#19532: unexpected entries remaining in %s: %v", frrDir, entries)
	}
}

// TestWriteManagedSectionBeforeRenameSymlinkSwapNeverWritesThrough19532
// exercises the sub-microsecond race window AFTER the pre-rename lstatat check
// and immediately BEFORE renameat(dirfd, tmpName, dirfd, base). Even when uid
// frr swaps frr.conf to a symlink right before renameat, renameat atomically
// replaces the symlink entry itself with our regular file and NEVER writes to,
// re-modes, or re-groups the symlink target.
func TestWriteManagedSectionBeforeRenameSymlinkSwapNeverWritesThrough19532(t *testing.T) {
	root := t.TempDir()
	victimDir := filepath.Join(root, "bin")
	frrDir := filepath.Join(root, "frr")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(frrDir, 0o700); err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(victimDir, "xpfd")
	victimBody := "#!/bin/sh\n# untouched binary\n"
	if err := os.WriteFile(victim, []byte(victimBody), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o755); err != nil {
		t.Fatal(err)
	}

	conf := filepath.Join(frrDir, "frr.conf")
	if err := os.WriteFile(conf, []byte("hostname r1\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	var hookFired bool
	var hookErr error
	prevHook := frrConfBeforeRenameHook19532
	t.Cleanup(func() { frrConfBeforeRenameHook19532 = prevHook })
	frrConfBeforeRenameHook19532 = func(dir, base, _ string) {
		hookFired = true
		p := filepath.Join(dir, base)
		if err := os.Remove(p); err != nil {
			hookErr = fmt.Errorf("remove %s: %w", p, err)
			return
		}
		if err := os.Symlink(victim, p); err != nil {
			hookErr = fmt.Errorf("symlink %s: %w", p, err)
			return
		}
		fi, err := os.Lstat(p)
		if err != nil {
			hookErr = fmt.Errorf("lstat planted symlink %s: %w", p, err)
			return
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			hookErr = fmt.Errorf("planted entry %s is not a symlink: %v", p, fi.Mode())
		}
	}

	m := &Manager{frrConf: conf}
	if err := m.writeManagedSection("router bgp 65000\n"); err != nil {
		t.Fatalf("writeManagedSection: %v", err)
	}
	if !hookFired || hookErr != nil {
		t.Fatalf("#19532: pre-rename swap hook did not plant symlink cleanly: fired=%v err=%v", hookFired, hookErr)
	}

	// Victim must be completely untouched (content + 0755 mode).
	got, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != victimBody {
		t.Fatalf("#19532: renameat followed symlink into victim:\ngot:  %q\nwant: %q", got, victimBody)
	}
	vfi, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if vfi.Mode().Perm() != 0o755 {
		t.Fatalf("#19532: victim mode changed to %04o, want 0755", vfi.Mode().Perm())
	}

	// frr.conf must now be a regular 0640 file (the planted symlink was replaced).
	cfi, err := os.Lstat(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !cfi.Mode().IsRegular() {
		t.Fatalf("#19532: frr.conf is not a regular file after renameat: %v", cfi.Mode())
	}
	if cfi.Mode().Perm() != 0o640 {
		t.Fatalf("#19532: frr.conf mode = %04o, want 0640", cfi.Mode().Perm())
	}
}

// TestWriteManagedSectionTempFileSwapRefused19532 verifies that if uid frr
// unlinks our staged temp file in /etc/frr and substitutes a symlink (or
// hardlinks the temp file) before renameat, the open-FD (dev, ino, Nlink==1)
// verification rejects the publish so we never rename an attacker-supplied
// symlink onto frr.conf and never unlink the substituted entry.
func TestWriteManagedSectionTempFileSwapRefused19532(t *testing.T) {
	t.Run("temp replaced by symlink is refused and left un-unlinked", func(t *testing.T) {
		root := t.TempDir()
		victim := filepath.Join(root, "shadow")
		const victimBody = "root:*:0:0:::\n"
		if err := os.WriteFile(victim, []byte(victimBody), 0o600); err != nil {
			t.Fatal(err)
		}
		frrDir := filepath.Join(root, "frr")
		if err := os.MkdirAll(frrDir, 0o700); err != nil {
			t.Fatal(err)
		}
		conf := filepath.Join(frrDir, "frr.conf")
		const initial = "hostname r1\n"
		if err := os.WriteFile(conf, []byte(initial), 0o640); err != nil {
			t.Fatal(err)
		}

		var hookFired bool
		var hookErr error
		var swappedTmpPath string
		prevHook := frrConfBeforePublishHook19532
		t.Cleanup(func() { frrConfBeforePublishHook19532 = prevHook })
		frrConfBeforePublishHook19532 = func(dir, _, tmpName string) {
			hookFired = true
			p := filepath.Join(dir, tmpName)
			swappedTmpPath = p
			if err := os.Remove(p); err != nil {
				hookErr = fmt.Errorf("remove temp %s: %w", p, err)
				return
			}
			if err := os.Symlink(victim, p); err != nil {
				hookErr = fmt.Errorf("symlink temp %s: %w", p, err)
				return
			}
		}

		m := &Manager{frrConf: conf}
		err := m.writeManagedSection("router bgp 65000\n")
		if !hookFired || hookErr != nil {
			t.Fatalf("#19532: temp-swap hook did not fire cleanly: fired=%v err=%v", hookFired, hookErr)
		}
		if err == nil || !strings.Contains(err.Error(), "was replaced before publish") {
			t.Fatalf("#19532: temp-file swap err = %v, want 'was replaced before publish'", err)
		}

		// Attacker-replaced symlink at tmpName must NOT have been unlinked (cleanup=false).
		tfi, terr := os.Lstat(swappedTmpPath)
		if terr != nil || tfi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("#19532: substituted entry at %s should not be unlinked: fi=%v err=%v", swappedTmpPath, tfi, terr)
		}

		// Victim and frr.conf must both be untouched.
		vgot, verr := os.ReadFile(victim)
		if verr != nil || string(vgot) != victimBody {
			t.Fatalf("#19532: victim altered: got=%q err=%v", vgot, verr)
		}
		cfi, err := os.Lstat(conf)
		if err != nil || !cfi.Mode().IsRegular() {
			t.Fatalf("#19532: frr.conf corrupted after temp swap: fi=%v err=%v", cfi, err)
		}
		got, err := os.ReadFile(conf)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != initial {
			t.Fatalf("#19532: frr.conf content changed after refused temp swap: %q", got)
		}
	})

	t.Run("temp hardlinked before publish is refused", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		if err := os.WriteFile(conf, []byte("hostname r1\n"), 0o640); err != nil {
			t.Fatal(err)
		}

		var hookFired bool
		var hookErr error
		prevHook := frrConfBeforePublishHook19532
		t.Cleanup(func() { frrConfBeforePublishHook19532 = prevHook })
		frrConfBeforePublishHook19532 = func(dir, _, tmpName string) {
			hookFired = true
			if err := os.Link(filepath.Join(dir, tmpName), filepath.Join(dir, "stolen-hardlink")); err != nil {
				hookErr = err
			}
		}

		m := &Manager{frrConf: conf}
		err := m.writeManagedSection("router bgp 65000\n")
		if !hookFired || hookErr != nil {
			t.Fatalf("#19532: temp-hardlink hook failed: fired=%v err=%v", hookFired, hookErr)
		}
		if err == nil || !strings.Contains(err.Error(), "was replaced before publish") {
			t.Fatalf("#19532: hardlinked temp err = %v, want replacement refusal", err)
		}
	})

	t.Run("temp unlinked before publish refuses ENOENT without cleanup error", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		if err := os.WriteFile(conf, []byte("hostname r1\n"), 0o640); err != nil {
			t.Fatal(err)
		}

		var hookFired bool
		var hookErr error
		prevHook := frrConfBeforePublishHook19532
		t.Cleanup(func() { frrConfBeforePublishHook19532 = prevHook })
		frrConfBeforePublishHook19532 = func(dir, _, tmpName string) {
			hookFired = true
			if err := os.Remove(filepath.Join(dir, tmpName)); err != nil {
				hookErr = err
			}
		}

		m := &Manager{frrConf: conf}
		err := m.writeManagedSection("router bgp 65000\n")
		if !hookFired || hookErr != nil {
			t.Fatalf("#19532: temp-unlink hook failed: fired=%v err=%v", hookFired, hookErr)
		}
		if !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("#19532: unlinked temp err = %v, want ENOENT", err)
		}
	})
}

// TestStripManagedSectionReadToPublishSymlinkSwapRefused19532 verifies the
// read-to-publish swap refusal on StripManagedSectionFile (#10100/#19532).
func TestStripManagedSectionReadToPublishSymlinkSwapRefused19532(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(root, "victim.conf")
	victimBody := "hostname victim\n" + markerBegin + "\nrouter bgp 65000\n" + markerEnd + "\n"
	if err := os.WriteFile(victim, []byte(victimBody), 0o600); err != nil {
		t.Fatal(err)
	}
	frrDir := filepath.Join(root, "frr")
	if err := os.MkdirAll(frrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(frrDir, "frr.conf")
	marked := "hostname r1\n" + markerBegin + "\nrouter bgp 65000\n" + markerEnd + "\n"
	if err := os.WriteFile(conf, []byte(marked), 0o640); err != nil {
		t.Fatal(err)
	}

	var hookFired bool
	var hookErr error
	prevHook := frrConfBeforePublishHook19532
	t.Cleanup(func() { frrConfBeforePublishHook19532 = prevHook })
	frrConfBeforePublishHook19532 = func(dir, base, _ string) {
		hookFired = true
		p := filepath.Join(dir, base)
		if err := os.Remove(p); err != nil {
			hookErr = fmt.Errorf("remove %s: %w", p, err)
			return
		}
		if err := os.Symlink(victim, p); err != nil {
			hookErr = fmt.Errorf("symlink %s: %w", p, err)
			return
		}
	}

	err := StripManagedSectionFile(conf)
	if !hookFired || hookErr != nil {
		t.Fatalf("#19532: strip swap hook failed: fired=%v err=%v", hookFired, hookErr)
	}
	if err == nil || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("#19532: StripManagedSectionFile swap = %v, want ELOOP refusal", err)
	}
	got, rerr := os.ReadFile(victim)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(got) != victimBody {
		t.Fatalf("#19532: victim modified during strip swap: %q", got)
	}
}

// TestWriteManagedSectionSymlinkErrorClassifiedBy19137 verifies that the
// ELOOP refusal wraps *os.PathError so #19137 reload-failure rate-limiting
// classifies it structurally as fs-error:open:<ELOOP>.
func TestWriteManagedSectionSymlinkErrorClassifiedBy19137(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "frr.conf")
	if err := os.Symlink(filepath.Join(dir, "target"), link); err != nil {
		t.Fatal(err)
	}
	m := &Manager{frrConf: link}
	err := m.writeManagedSection("router bgp 65000\n")
	if err == nil {
		t.Fatal("expected symlink refusal error")
	}
	want := "fs-error:open:" + syscall.ELOOP.Error()
	if got := ClassifyReloadFailure19137(err); got != want {
		t.Fatalf("ClassifyReloadFailure19137 = %q, want %q (err=%v)", got, want, err)
	}
}
