package configstore

import (
	"strconv"
	"strings"
	"time"
)

type archiveSnapshotKind uint8

const (
	archiveSnapshotForeign archiveSnapshotKind = iota
	archiveSnapshotLegacySeconds
	archiveSnapshotLegacyNano
	archiveSnapshotSequenced
)

const (
	archiveSecondsLayout = "20060102-150405"
	archiveNanoLayout    = "20060102-150405.000000000"
	archiveSeqWidth      = 20
)

func allASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isValidArchiveSecondsStamp enforces the literal YYYYMMDD-HHMMSS writer shape
// before calling time.Parse so Go's comma-fraction acceptance cannot admit
// foreign names like config-20260701-010203,1.conf (#20606).
func isValidArchiveSecondsStamp(s string) bool {
	if len(s) != len(archiveSecondsLayout) || s[8] != '-' {
		return false
	}
	if !allASCIIDigits(s[:8]) || !allASCIIDigits(s[9:]) {
		return false
	}
	_, err := time.Parse(archiveSecondsLayout, s)
	return err == nil
}

// isValidArchiveNanoStamp enforces the literal YYYYMMDD-HHMMSS.NNNNNNNNN writer
// shape (exact dot delimiter and 9 decimal digits) (#20606).
func isValidArchiveNanoStamp(s string) bool {
	if len(s) != len(archiveNanoLayout) || s[len(archiveSecondsLayout)] != '.' {
		return false
	}
	if !isValidArchiveSecondsStamp(s[:len(archiveSecondsLayout)]) {
		return false
	}
	return allASCIIDigits(s[len(archiveSecondsLayout)+1:])
}

// parseXPFConfigArchiveSnapshot is the single decoder shared by archive
// rotation, cleanup, and sequence reseeding (#20606, #20804).
//
// Recognized writer shapes:
//   - legacy seconds-only: config-YYYYMMDD-HHMMSS.conf (#16487)
//   - legacy nanosecond:   config-YYYYMMDD-HHMMSS.NNNNNNNNN.conf
//   - current sequenced:   config-YYYYMMDD-HHMMSS.NNNNNNNNN.<20-digit seq>.conf
//
// Every other filename returns archiveSnapshotForeign.
func parseXPFConfigArchiveSnapshot(name string) (archiveSnapshotKind, uint64) {
	if !strings.HasPrefix(name, "config-") || !strings.HasSuffix(name, ".conf") {
		return archiveSnapshotForeign, 0
	}
	core := name[len("config-") : len(name)-len(".conf")]
	switch len(core) {
	case len(archiveSecondsLayout):
		if isValidArchiveSecondsStamp(core) {
			return archiveSnapshotLegacySeconds, 0
		}
	case len(archiveNanoLayout):
		if isValidArchiveNanoStamp(core) {
			return archiveSnapshotLegacyNano, 0
		}
	case len(archiveNanoLayout) + 1 + archiveSeqWidth:
		if core[len(archiveNanoLayout)] != '.' || !isValidArchiveNanoStamp(core[:len(archiveNanoLayout)]) {
			return archiveSnapshotForeign, 0
		}
		seqPart := core[len(archiveNanoLayout)+1:]
		if !allASCIIDigits(seqPart) {
			return archiveSnapshotForeign, 0
		}
		seq, err := strconv.ParseUint(seqPart, 10, 64)
		if err != nil {
			return archiveSnapshotForeign, 0
		}
		return archiveSnapshotSequenced, seq
	}
	return archiveSnapshotForeign, 0
}
