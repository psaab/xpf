// Package testlog provides race-free log capture helpers for tests (#17335).
//
// Installing a process-global slog default via slog.SetDefault means any
// background goroutine still logging in the test process writes through the
// active handler concurrently with test assertions (#6446, #7075). The types
// here own their synchronization internally and expose only copied snapshots
// (Records, Messages, String, Bytes) so callers cannot hold an unguarded live
// slice or buffer.
package testlog

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"maps"
	"sync"
	"testing"
)

// SyncBuffer is a mutex-guarded byte buffer safe for concurrent Write calls
// (for example, as the sink for slog.NewTextHandler or a streaming goroutine)
// and concurrent test reads via String, Bytes, Len, or Reset.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write appends p to the buffer under the buffer's mutex.
func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns a snapshot of the accumulated bytes as a string.
func (b *SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Bytes returns a fresh copy of the accumulated bytes so callers cannot race
// against subsequent concurrent writes.
func (b *SyncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

// Len returns the current number of buffered bytes.
func (b *SyncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

// Reset discards all buffered bytes.
func (b *SyncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

// installDefault swaps the process-global slog default logger and registers a
// t.Cleanup hook that restores slog.Default along with the standard log
// package's writer, flags, and prefix. slog.SetDefault redirects log output and
// clears log flags when installing a non-default handler, but intentionally
// skips restoring them when returning to Go's original defaultHandler (#20479).
func installDefault(t testing.TB, logger *slog.Logger) {
	t.Helper()
	prevLogger := slog.Default()
	prevWriter := log.Writer()
	prevFlags := log.Flags()
	prevPrefix := log.Prefix()
	slog.SetDefault(logger)
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
		log.SetPrefix(prevPrefix)
	})
}

// CaptureText installs a mutex-guarded slog.TextHandler at level as the
// process-global slog default and restores the previous default (including the
// standard log writer, flags, and prefix) via t.Cleanup.
func CaptureText(t testing.TB, level slog.Level) *SyncBuffer {
	t.Helper()
	buf := &SyncBuffer{}
	installDefault(t, slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: level})))
	return buf
}

// Record is an immutable snapshot of one captured slog record.
type Record struct {
	Level   slog.Level
	Message string
	Attrs   map[string]string
}

// Recorder collects structured slog records behind an internal mutex and
// returns copied snapshots on read.
type Recorder struct {
	mu       sync.Mutex
	minLevel slog.Level
	recs     []Record
}

// NewRecorder returns a standalone Recorder accepting records at or above
// level without modifying slog.Default.
func NewRecorder(level slog.Level) *Recorder {
	return &Recorder{minLevel: level}
}

// Capture installs a mutex-guarded structured slog.Handler at level as the
// process-global slog default and restores the previous default (including the
// standard log writer, flags, and prefix) via t.Cleanup.
func Capture(t testing.TB, level slog.Level) *Recorder {
	t.Helper()
	rec := NewRecorder(level)
	installDefault(t, slog.New(rec.Handler()))
	return rec
}

// Handler returns a slog.Handler that appends matching records into r.
func (r *Recorder) Handler() slog.Handler {
	return recordHandler{rec: r}
}

// Records returns a deep copy of all captured records.
func (r *Recorder) Records() []Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Record, len(r.recs))
	for i, rec := range r.recs {
		out[i] = Record{
			Level:   rec.Level,
			Message: rec.Message,
			Attrs:   maps.Clone(rec.Attrs),
		}
	}
	return out
}

// Messages returns a fresh slice of the captured record messages in order.
func (r *Recorder) Messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.recs))
	for i, rec := range r.recs {
		out[i] = rec.Message
	}
	return out
}

// Reset discards all captured records.
func (r *Recorder) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs = nil
}

type recordHandler struct {
	rec    *Recorder
	prefix string
	attrs  []slog.Attr
}

func (h recordHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.rec.minLevel
}

func (h recordHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level < h.rec.minLevel {
		return nil
	}
	attrs := make(map[string]string, len(h.attrs)+r.NumAttrs())
	for _, a := range h.attrs {
		if a.Equal(slog.Attr{}) {
			continue
		}
		attrs[a.Key] = a.Value.Resolve().String()
	}
	r.Attrs(func(a slog.Attr) bool {
		if a.Equal(slog.Attr{}) {
			return true
		}
		attrs[h.prefix+a.Key] = a.Value.Resolve().String()
		return true
	})

	h.rec.mu.Lock()
	h.rec.recs = append(h.rec.recs, Record{
		Level:   r.Level,
		Message: r.Message,
		Attrs:   attrs,
	})
	h.rec.mu.Unlock()
	return nil
}

func (h recordHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, len(h.attrs), len(h.attrs)+len(attrs))
	copy(merged, h.attrs)
	for _, a := range attrs {
		if a.Equal(slog.Attr{}) {
			continue
		}
		if h.prefix != "" {
			a.Key = h.prefix + a.Key
		}
		merged = append(merged, a)
	}
	return recordHandler{
		rec:    h.rec,
		prefix: h.prefix,
		attrs:  merged,
	}
}

func (h recordHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return recordHandler{
		rec:    h.rec,
		prefix: h.prefix + name + ".",
		attrs:  h.attrs,
	}
}
