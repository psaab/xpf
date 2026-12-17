package osident

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestReadPasswdRowLinearColonScan20861(t *testing.T) {
	var scannedBytes int64
	orig := countPasswdColons
	countPasswdColons = func(b []byte) int {
		scannedBytes += int64(len(b))
		return bytes.Count(b, passwdColon)
	}
	t.Cleanup(func() { countPasswdColons = orig })

	// 50 chunks of 4096 bytes before the 6th colon (~204,800 bytes).
	// Quadratic rescanning would scan >5,200,000 bytes; linear scans once.
	gecos := strings.Repeat("g", 50*4096)
	row1 := "longuser:x:1001:1001:" + gecos + ":/home/longuser:/bin/sh\n"
	row2 := "nextuser:x:1002:1002:Next:/home/next:/bin/sh\n"

	rd := bufio.NewReaderSize(strings.NewReader(row1+row2), 4096)
	got1, whole1, err := readPasswdRow(rd)
	if err != nil || !whole1 {
		t.Fatalf("row1: whole=%v err=%v", whole1, err)
	}
	if !strings.HasPrefix(got1, "longuser:x:1001:1001:") || !strings.Contains(got1, ":/home/longuser:") {
		t.Fatalf("row1 content unexpected (len=%d)", len(got1))
	}
	if scannedBytes > int64(len(row1)) {
		t.Fatalf("scannedBytes = %d exceeds single-pass row length %d (quadratic rescan)", scannedBytes, len(row1))
	}

	// Next account row remains intact after draining row1.
	got2, whole2, err := readPasswdRow(rd)
	if err != nil || !whole2 || got2 != strings.TrimSuffix(row2, "\n") {
		t.Fatalf("row2 = (%q, %v, %v), want %q", got2, whole2, err, strings.TrimSuffix(row2, "\n"))
	}

	// Early sixth-separator control: long shell tail is drained without scanning.
	scannedBytes = 0
	rowEarly := "short:x:1003:1003:ok:/home/short:" + strings.Repeat("s", 16*4096) + "\n"
	rdEarly := bufio.NewReaderSize(strings.NewReader(rowEarly), 4096)
	gotEarly, wholeEarly, err := readPasswdRow(rdEarly)
	if err != nil || !wholeEarly || !strings.HasPrefix(gotEarly, "short:x:1003:1003:ok:/home/short:") {
		t.Fatalf("early-colon row = (%q, %v, %v)", gotEarly, wholeEarly, err)
	}
	if scannedBytes > 4096 {
		t.Fatalf("early-colon row scanned %d bytes, want <= 4096", scannedBytes)
	}
}
