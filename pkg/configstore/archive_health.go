package configstore

import (
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// defaultMaxInFlightArchives bounds the number of concurrent async auto-archive
// writers (and retained full formatted config texts) allowed while archive
// storage is slow or stalled (#19953). Canonical commits never block behind
// archival; excess best-effort copies are skipped before formatting and
// accounted in ArchiveSkippedCount / ArchiveHealth.
const defaultMaxInFlightArchives = 8

var errArchiveAdmissionFull = errors.New("auto-archive in-flight capacity reached; best-effort copy skipped")

// archiveAdmissionState tracks bounded async auto-archive admission under
// Store.mu (#19953).
type archiveAdmissionState struct {
	inFlight     int
	maxInFlight  int
	skippedCount uint64
}

// ArchiveHealth is an atomic point-in-time snapshot of local auto-archive
// health and accounting sampled under one Store read lock (#19955).
type ArchiveHealth struct {
	Degraded     bool
	FailureCount uint64
	SkippedCount uint64
}

// ArchiveHealth returns the current archive degradation flag, cumulative
// failure count, and cumulative admission-skip count sampled under one Store
// read lock so health and metrics consumers observe one consistent store
// instant (#19955).
func (s *Store) ArchiveHealth() ArchiveHealth {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ArchiveHealth{
		Degraded:     s.archivePersistDegraded,
		FailureCount: s.archiveFailureCount,
		SkippedCount: s.archiveAdmission.skippedCount,
	}
}

// ArchiveSkippedCount returns the cumulative number of best-effort
// auto-archive copies skipped because the in-flight writer cap was reached
// (#19953).
func (s *Store) ArchiveSkippedCount() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.archiveAdmission.skippedCount
}

func (s *Store) archiveInFlightLimitLocked() int {
	if s.archiveAdmission.maxInFlight > 0 {
		return s.archiveAdmission.maxInFlight
	}
	return defaultMaxInFlightArchives
}

func (s *Store) releaseArchiveSlot() {
	s.mu.Lock()
	if s.archiveAdmission.inFlight > 0 {
		s.archiveAdmission.inFlight--
	}
	s.mu.Unlock()
}

func (s *Store) finishArchiveAttempt(attempt uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noteArchiveResultLocked(attempt, err)
	if s.archiveAdmission.inFlight > 0 {
		s.archiveAdmission.inFlight--
	}
}

// enqueueAutoArchiveLocked admits at most archiveInFlightLimitLocked() async
// auto-archive writers for the just-promoted active tree (#19953). Caller holds
// s.mu.Lock. Admission is checked BEFORE formatting s.active or claiming a
// sequence number so a stalled archive filesystem cannot accumulate unbounded
// full config strings or goroutines across continuing commits.
func (s *Store) enqueueAutoArchiveLocked() {
	if s.archiveDir == "" || s.archiveFenced.Load() {
		return
	}
	// Each commit owns one local archive attempt. Completion is async, so
	// the attempt number orders settled health outcomes across writers.
	s.archiveAttempt++
	archiveAttempt := s.archiveAttempt
	// #6404: re-attempt the archive-seq reseed if a prior SetArchiveConfig
	// scan of this dir failed (archiveSeedDir != archiveDir).
	// commitWithDescriptionLocked runs under s.mu.Lock (write), so
	// ensureArchiveSeededLocked may safely store archiveSeedDir. Edge 1: a
	// commit that lands in the window between a failed scan and the next
	// SetArchiveConfig retry re-scans here instead of capturing the still-low
	// seq. When the dir is already seeded the readiness check is a cheap
	// string compare — no per-commit ReadDir.
	if !s.ensureArchiveSeededLocked() {
		// Codex round-2 MAJOR: the commit-time rescan ALSO failed
		// (persistent scan error), so the on-disk max is unknown and the
		// counter is unconfirmed. Writing at the low counter would drop a
		// below-max archive that rotateArchives prunes as stale once the
		// scan recovers, LOSING this config version's archive. Skip this
		// commit's archive entirely — the next commit after the scan
		// recovers archives correctly. Skipping one archive during a
		// scan-failure window is strictly safer than writing a mis-seq'd one.
		s.noteArchiveResultLocked(archiveAttempt, fmt.Errorf("archive sequence reseed scan failed"))
		slog.Warn("archive seq unconfirmed after scan failure; skipping this commit's archive, will archive on the next successful commit",
			"dir", s.archiveDir)
		return
	}

	limit := s.archiveInFlightLimitLocked()
	if s.archiveAdmission.inFlight >= limit {
		s.archiveAdmission.skippedCount++
		s.noteArchiveResultLocked(archiveAttempt, errArchiveAdmissionFull)
		slog.Warn("auto-archive in-flight limit reached; skipping best-effort archive copy for this commit",
			"dir", s.archiveDir,
			"in_flight", s.archiveAdmission.inFlight,
			"limit", limit,
			"skipped_total", s.archiveAdmission.skippedCount)
		return
	}

	dir := s.archiveDir
	max := s.archiveMax
	if max <= 0 {
		max = 10
	}
	data := s.active.Format()
	ts := time.Now()
	seq := s.archiveSeq.Add(1)
	s.archiveAdmission.inFlight++
	s.archiveWG.Add(1)
	go func() {
		slotHeld := true
		defer func() {
			if slotHeld {
				s.releaseArchiveSlot()
			}
			s.archiveWG.Done()
		}()
		// #5869: re-check the fence inside the goroutine. A writer that
		// observes it (a factory reset began after this commit launched the
		// writer, before it reached the write) MUST NOT recreate the archive
		// directory the wipe is about to erase — that would resurrect the
		// prior tenant's config secrets on a re-tenanted device.
		if s.archiveFenced.Load() {
			return
		}
		archiveWriteBarrier()
		err := writeArchive(dir, max, data, ts, seq)
		if err != nil {
			slog.Warn("auto-archive failed", "err", err)
		}
		s.finishArchiveAttempt(archiveAttempt, err)
		slotHeld = false
	}()
}
