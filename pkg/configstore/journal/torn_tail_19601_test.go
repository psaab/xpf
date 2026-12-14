package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// #19601: after a prior crash leaves a torn partial JSON line, a transient
// failure while inspecting the segment's final byte must NOT fuse the newly
// acknowledged record onto the torn line. Conservatively prepending a newline
// confines loss to the original torn line and preserves the new entry in both
// forward (Tail) and reverse (ScanReverse) history reads.
func TestJournalTransientTailReadFailurePreservesNewEntry_19601(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".config.journal")
	j := New(path)

	if err := j.Log(&Entry{Action: "commit", Detail: "before-crash"}); err != nil {
		t.Fatalf("seed Log: %v", err)
	}

	// Append a partial torn JSON line without trailing newline.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatalf("open for torn append: %v", err)
	}
	if _, err := f.WriteString(`{"action":"commit","detail":"torn`); err != nil {
		f.Close()
		t.Fatalf("write torn line: %v", err)
	}
	f.Close()

	// Inject a transient tail-byte observation failure on the next append.
	j.readTailByte = func(*os.File, int64) (byte, error) {
		return 0, errors.New("transient tail ReadAt EIO")
	}
	if err := j.Log(&Entry{Action: "commit", Detail: "after-crash"}); err != nil {
		t.Fatalf("Log with transient tail-read error: %v", err)
	}
	j.readTailByte = nil

	// Both Tail (forward) and ScanReverse must preserve "before-crash" and
	// "after-crash", confining loss strictly to the torn line.
	entries, err := j.Tail(0)
	if err != nil {
		t.Fatalf("Tail(0): %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("#19601: Tail(0) len = %d, want 2 (got %+v)", len(entries), entries)
	}
	if entries[0].Detail != "before-crash" || entries[1].Detail != "after-crash" {
		t.Fatalf("#19601: Tail(0) details = [%q, %q], want [before-crash, after-crash]",
			entries[0].Detail, entries[1].Detail)
	}

	var rev []string
	if err := j.ScanReverse(func(e *Entry) bool {
		rev = append(rev, e.Detail)
		return true
	}); err != nil {
		t.Fatalf("ScanReverse: %v", err)
	}
	if len(rev) != 2 || rev[0] != "after-crash" || rev[1] != "before-crash" {
		t.Fatalf("#19601: ScanReverse details = %v, want [after-crash before-crash]", rev)
	}
}

// Control: on a healthy trailing-newline segment, a transient tail-read failure
// still yields a clean readable history (the conservative extra blank line is
// ignored by parseLine).
func TestJournalTransientTailReadFailureOnCleanTailStillReadable_19601(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".config.journal")
	j := New(path)

	if err := j.Log(&Entry{Action: "commit", Detail: "first"}); err != nil {
		t.Fatalf("first Log: %v", err)
	}
	j.readTailByte = func(*os.File, int64) (byte, error) {
		return 0, errors.New("transient EIO")
	}
	if err := j.Log(&Entry{Action: "commit", Detail: "second"}); err != nil {
		t.Fatalf("second Log: %v", err)
	}
	j.readTailByte = nil

	entries, err := j.Tail(10)
	if err != nil {
		t.Fatalf("Tail(10): %v", err)
	}
	if len(entries) != 2 || entries[0].Detail != "first" || entries[1].Detail != "second" {
		t.Fatalf("Tail(10) = %+v, want [first second]", entries)
	}
}
