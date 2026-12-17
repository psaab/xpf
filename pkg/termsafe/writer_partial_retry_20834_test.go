package termsafe

import (
	"bytes"
	"errors"
	"testing"
)

type partialFailWriter struct {
	out         bytes.Buffer
	call        int
	failAt      int
	acceptBytes int
}

func (w *partialFailWriter) Write(p []byte) (int, error) {
	w.call++
	if w.call == w.failAt {
		n := w.acceptBytes
		if n > len(p) {
			n = len(p)
		}
		if n > 0 {
			_, _ = w.out.Write(p[:n])
		}
		return n, errors.New("injected partial write error")
	}
	return w.out.Write(p)
}

func TestSanitizingWriterPartialSinkWriteRetryDoesNotDuplicate20834(t *testing.T) {
	t.Run("two_lines_partial_write_on_second_line", func(t *testing.T) {
		const input = "alpha\nbeta\n"
		dst := &partialFailWriter{failAt: 2, acceptBytes: 2}
		sw := NewSanitizingWriter(dst)

		n, err := sw.Write([]byte(input))
		if err == nil {
			t.Fatal("expected error on partial sink write of line 2")
		}
		// Retry p[n:] per documented contract.
		rem := []byte(input)[n:]
		n2, err := sw.Write(rem)
		if err != nil {
			t.Fatalf("retry Write(p[n:]) failed: %v", err)
		}
		if n2 != len(rem) {
			t.Fatalf("retry consumed %d bytes, want %d", n2, len(rem))
		}
		if err := sw.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if got := dst.out.String(); got != input {
			t.Fatalf("downstream output = %q, want exactly %q (no duplicate prefix)", got, input)
		}
	})

	t.Run("three_lines_partial_write_on_middle_line", func(t *testing.T) {
		const input = "alpha\nbeta\ngamma\n"
		dst := &partialFailWriter{failAt: 2, acceptBytes: 2}
		sw := NewSanitizingWriter(dst)

		n, err := sw.Write([]byte(input))
		if err == nil {
			t.Fatal("expected error on partial sink write of line 2")
		}
		rem := []byte(input)[n:]
		n2, err := sw.Write(rem)
		if err != nil {
			t.Fatalf("retry Write(p[n:]) failed: %v", err)
		}
		if n2 != len(rem) {
			t.Fatalf("retry consumed %d bytes, want %d", n2, len(rem))
		}
		if got := dst.out.String(); got != input {
			t.Fatalf("downstream output = %q, want exactly %q", got, input)
		}
	})

	t.Run("split_input_partial_write_control", func(t *testing.T) {
		dst := &partialFailWriter{failAt: 1, acceptBytes: 2}
		sw := NewSanitizingWriter(dst)

		if n, err := sw.Write([]byte("be")); err != nil || n != 2 {
			t.Fatalf("first split write = (%d, %v), want (2, nil)", n, err)
		}
		second := []byte("ta\ngamma\n")
		n, err := sw.Write(second)
		if err == nil {
			t.Fatal("expected partial write error on split line completion")
		}
		rem := second[n:]
		n2, err := sw.Write(rem)
		if err != nil || n2 != len(rem) {
			t.Fatalf("retry split write = (%d, %v), want (%d, nil)", n2, err, len(rem))
		}
		if got, want := dst.out.String(), "beta\ngamma\n"; got != want {
			t.Fatalf("split-input output = %q, want %q", got, want)
		}
	})

	t.Run("zero_byte_failure_control_unchanged", func(t *testing.T) {
		const input = "alpha\nbeta\n"
		dst := &partialFailWriter{failAt: 2, acceptBytes: 0}
		sw := NewSanitizingWriter(dst)

		n, err := sw.Write([]byte(input))
		if err == nil {
			t.Fatal("expected error on zero-byte write failure")
		}
		if n != len("alpha\n") {
			t.Fatalf("zero-byte failure consumed %d, want %d", n, len("alpha\n"))
		}
		rem := []byte(input)[n:]
		if n2, err := sw.Write(rem); err != nil || n2 != len(rem) {
			t.Fatalf("zero-byte retry = (%d, %v), want (%d, nil)", n2, err, len(rem))
		}
		if got := dst.out.String(); got != input {
			t.Fatalf("zero-byte control output = %q, want %q", got, input)
		}
	})
}
