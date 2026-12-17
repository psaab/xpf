package cliterm

import (
	"bytes"
	"errors"
	"strings"
	"syscall"
	"testing"
)

type failAfterNWritesWriter20629 struct {
	allow  int
	writes int
	err    error
	buf    bytes.Buffer
}

func (w *failAfterNWritesWriter20629) Write(p []byte) (int, error) {
	if w.writes >= w.allow {
		return 0, w.err
	}
	w.writes++
	return w.buf.Write(p)
}

type trackingReader20629 struct {
	r    *strings.Reader
	read int
}

func (tr *trackingReader20629) Read(p []byte) (int, error) {
	n, err := tr.r.Read(p)
	tr.read += n
	return n, err
}

// TestFilterStreamReturnsWriteErrorAndDrainsSource20629 verifies #20629:
// a destination write failure (such as ENOSPC) on count or mid-match output
// must be returned stickily while continuing to drain src to EOF so the
// producer pipe never blocks, and healthy output remains byte-identical.
func TestFilterStreamReturnsWriteErrorAndDrainsSource20629(t *testing.T) {
	t.Run("count_write_failure", func(t *testing.T) {
		input := "alpha\nbeta\ngamma\n"
		src := &trackingReader20629{r: strings.NewReader(input)}
		out := &failAfterNWritesWriter20629{allow: 0, err: syscall.ENOSPC}
		err := FilterStream(src, out, "count", "")
		if !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("FilterStream(count) err = %v, want ENOSPC", err)
		}
		if src.read != len(input) {
			t.Fatalf("count did not drain src: read %d/%d", src.read, len(input))
		}
	})

	t.Run("match_midstream_write_failure_drains_remaining_input", func(t *testing.T) {
		input := "hit 1\nhit 2\nhit 3\nmiss\nhit 4\n"
		src := &trackingReader20629{r: strings.NewReader(input)}
		out := &failAfterNWritesWriter20629{allow: 1, err: syscall.ENOSPC}
		err := FilterStream(src, out, "match", "hit")
		if !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("FilterStream(match) err = %v, want ENOSPC", err)
		}
		if src.read != len(input) {
			t.Fatalf("match stopped draining after write error: read %d/%d", src.read, len(input))
		}
		if out.writes != 1 || out.buf.String() != "hit 1\n" {
			t.Fatalf("expected 1 write before sticky error, got writes=%d buf=%q", out.writes, out.buf.String())
		}
	})

	t.Run("healthy_output_unchanged", func(t *testing.T) {
		input := "hit 1\nmiss\nhit 2\n"
		var matchOut bytes.Buffer
		if err := FilterStream(strings.NewReader(input), &matchOut, "match", "hit"); err != nil {
			t.Fatalf("healthy match err = %v", err)
		}
		if matchOut.String() != "hit 1\nhit 2\n" {
			t.Fatalf("healthy match out = %q", matchOut.String())
		}
		var countOut bytes.Buffer
		if err := FilterStream(strings.NewReader(input), &countOut, "count", ""); err != nil {
			t.Fatalf("healthy count err = %v", err)
		}
		if countOut.String() != "Count: 3 lines\n" {
			t.Fatalf("healthy count out = %q", countOut.String())
		}
	})
}
