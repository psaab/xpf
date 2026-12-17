package cliterm

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openTestPTY20613(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })

	ptyNum, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("TIOCGPTN: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("TIOCSPTLCK: %v", err)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)
	slave, err = os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open %s: %v", slavePath, err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	return master, slave
}

func setTestRawMode20613(t *testing.T, fd int) *unix.Termios {
	t.Helper()
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		t.Fatalf("TCGETS: %v", err)
	}
	raw := *old
	raw.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG
	raw.Cc[unix.VMIN] = 0
	raw.Cc[unix.VTIME] = 1
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		t.Fatalf("TCSETS raw: %v", err)
	}
	return old
}

// TestMonitorKeyReaderPTYSurvivesIdleIntervals20613 verifies #20613:
// on a real Linux PTY (*os.File) configured with raw VMIN=0/VTIME=1,
// withholding input for multiple VTIME intervals must NOT kill the key reader
// via Go's os.File ZeroReadIsEOF conversion. Sending 'q' afterward must be
// delivered, stop must complete cleanly, and termios restoration must succeed.
func TestMonitorKeyReaderPTYSurvivesIdleIntervals20613(t *testing.T) {
	master, slave := openTestPTY20613(t)
	slaveFD := int(slave.Fd())
	orig := setTestRawMode20613(t, slaveFD)
	defer func() {
		_ = unix.IoctlSetTermios(slaveFD, unix.TCSETS, orig)
	}()

	keyCh, stop := StartMonitorKeyReader(slave)
	defer stop()

	// Wait longer than multiple 100ms VTIME=1 idle intervals.
	select {
	case k, ok := <-keyCh:
		t.Fatalf("unexpected keyCh activity while idle: key=%q ok=%v", k, ok)
	case <-time.After(350 * time.Millisecond):
	}

	// Now send 'q' — must still be delivered.
	if _, err := master.Write([]byte{'q'}); err != nil {
		t.Fatalf("write 'q' to PTY master: %v", err)
	}
	select {
	case k, ok := <-keyCh:
		if !ok {
			t.Fatal("keyCh closed prematurely during idle wait (#20613)")
		}
		if k != 'q' {
			t.Fatalf("received key %q, want 'q'", k)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for 'q' after idle intervals (#20613)")
	}

	// Stop before restoring termios, then verify restored termios matches original.
	stop()
	if err := unix.IoctlSetTermios(slaveFD, unix.TCSETS, orig); err != nil {
		t.Fatalf("restore termios: %v", err)
	}
	restored, err := unix.IoctlGetTermios(slaveFD, unix.TCGETS)
	if err != nil {
		t.Fatalf("TCGETS after restore: %v", err)
	}
	if restored.Lflag != orig.Lflag || restored.Cc[unix.VMIN] != orig.Cc[unix.VMIN] || restored.Cc[unix.VTIME] != orig.Cc[unix.VTIME] {
		t.Fatalf("termios not restored: got Lflag=%#x VMIN=%d VTIME=%d, want Lflag=%#x VMIN=%d VTIME=%d",
			restored.Lflag, restored.Cc[unix.VMIN], restored.Cc[unix.VTIME],
			orig.Lflag, orig.Cc[unix.VMIN], orig.Cc[unix.VTIME])
	}
}

func TestMonitorKeyReaderPTYImmediateStopAndHangup20613(t *testing.T) {
	t.Run("immediate_input", func(t *testing.T) {
		master, slave := openTestPTY20613(t)
		orig := setTestRawMode20613(t, int(slave.Fd()))
		defer func() { _ = unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, orig) }()

		if _, err := master.Write([]byte{'f'}); err != nil {
			t.Fatalf("write 'f': %v", err)
		}
		keyCh, stop := StartMonitorKeyReader(slave)
		defer stop()

		select {
		case k, ok := <-keyCh:
			if !ok || k != 'f' {
				t.Fatalf("got (%q, %v), want ('f', true)", k, ok)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for immediate 'f'")
		}
	})

	t.Run("stop_without_input", func(t *testing.T) {
		_, slave := openTestPTY20613(t)
		orig := setTestRawMode20613(t, int(slave.Fd()))
		defer func() { _ = unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, orig) }()

		keyCh, stop := StartMonitorKeyReader(slave)
		done := make(chan struct{})
		go func() {
			stop()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("stop() hung on idle PTY without input")
		}
		select {
		case _, ok := <-keyCh:
			if ok {
				t.Fatal("expected keyCh closed after stop()")
			}
		case <-time.After(time.Second):
			t.Fatal("keyCh not closed after stop()")
		}
	})

	t.Run("real_hangup_wakes_monitor", func(t *testing.T) {
		master, slave := openTestPTY20613(t)
		orig := setTestRawMode20613(t, int(slave.Fd()))
		defer func() { _ = unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, orig) }()

		keyCh, stop := StartMonitorKeyReader(slave)
		defer stop()

		if err := master.Close(); err != nil {
			t.Fatalf("close PTY master: %v", err)
		}
		select {
		case k, ok := <-keyCh:
			if ok {
				t.Fatalf("expected channel closure on hangup, got key %q", k)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("keyCh did not close after PTY master hangup (#20613)")
		}
	})
}
