package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/configstore"
)

type failAfterNWritesWriter struct {
	allow int
	calls int
	buf   bytes.Buffer
	err   error
}

func (w *failAfterNWritesWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls > w.allow {
		return 0, w.err
	}
	return w.buf.Write(p)
}

func TestCompatProbesPropagateWriteErrors20848(t *testing.T) {
	diskFull := errors.New("write /dev/stdout: no space left on device")

	t.Run("protocol-versions partial write fails nonzero", func(t *testing.T) {
		out := &failAfterNWritesWriter{allow: 1, err: diskFull}
		var errBuf bytes.Buffer
		code := runProtocolVersionsCommand("1.2.3", nil, out, &errBuf)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(errBuf.String(), "no space left on device") {
			t.Fatalf("stderr missing write error diagnostic: %q", errBuf.String())
		}
		if !strings.Contains(out.buf.String(), "xpf-version=1.2.3\n") {
			t.Fatalf("expected first line written before failure, got %q", out.buf.String())
		}
	})

	t.Run("protocol-versions extra operand fails before writing", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runProtocolVersionsCommand("1.2.3", []string{"stray"}, &out, &errBuf)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2 (usage error)", code)
		}
		if out.Len() != 0 {
			t.Fatalf("expected zero stdout bytes on usage error, got %q", out.String())
		}
		if !strings.Contains(errBuf.String(), "unexpected argument") {
			t.Fatalf("stderr missing usage diagnostic: %q", errBuf.String())
		}
	})

	t.Run("protocol-versions healthy output complete", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runProtocolVersionsCommand("9.8.7", nil, &out, &errBuf)
		if code != 0 {
			t.Fatalf("exit code = %d, stderr=%q", code, errBuf.String())
		}
		wantLines := []string{
			"xpf-version=9.8.7",
			"ha-protocol-version=",
			"ha-protocol-min-compat=",
			"session-sync-protocol-version=",
			"configdb-envelope-version=",
			"configdb-min-reader-version=",
		}
		for _, want := range wantLines {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("healthy protocol-versions output missing %q:\n%s", want, out.String())
			}
		}
		if got := strings.Count(out.String(), "\n"); got != 6 {
			t.Fatalf("line count = %d, want 6", got)
		}
	})

	t.Run("capability-check partial write fails nonzero", func(t *testing.T) {
		out := &failAfterNWritesWriter{allow: 1, err: diskFull}
		var errBuf bytes.Buffer
		code := runCapabilityCheckCommand(nil, out, &errBuf)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(errBuf.String(), "no space left on device") {
			t.Fatalf("stderr missing write error diagnostic: %q", errBuf.String())
		}
		if out.calls != 2 {
			t.Fatalf("expected failure on second line write, got %d write calls", out.calls)
		}
	})

	t.Run("capability-check extra operand fails before writing", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCapabilityCheckCommand([]string{"extra"}, &out, &errBuf)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2 (usage error)", code)
		}
		if out.Len() != 0 {
			t.Fatalf("expected zero stdout bytes on usage error, got %q", out.String())
		}
	})

	t.Run("capability-check healthy output complete", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCapabilityCheckCommand(nil, &out, &errBuf)
		if code != 0 {
			t.Fatalf("exit code = %d, stderr=%q", code, errBuf.String())
		}
		_ = cluster.CurrentHAProtocolVersion
		_ = configstore.EnvelopeFormatVersion
		if got := strings.Count(out.String(), "\n"); got != 3 {
			t.Fatalf("line count = %d, want 3:\n%s", got, out.String())
		}
		if !strings.Contains(out.String(), "verify-dataplane-boot=1\n") {
			t.Fatalf("missing verify-dataplane-boot=1:\n%s", out.String())
		}
	})
}
