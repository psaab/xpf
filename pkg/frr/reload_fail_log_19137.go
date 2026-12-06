package frr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// DefaultReloadFailLogInterval19137 is the steady-state WARN cadence during a
// persistent hard FRR reload failure episode (#19137), matching #19083's
// held-apply cadence (one WARN on the first failure, then at most one WARN per
// minute while the same failure persists, with suppressed attempts counted).
const DefaultReloadFailLogInterval19137 = time.Minute

// ReloadFailLogAction19137 classifies how a caller should log a hard FRR reload
// failure within an active episode (#19137).
type ReloadFailLogAction19137 int

const (
	// ReloadFailLogFirst19137 is the first failure of a new episode (log WARN).
	ReloadFailLogFirst19137 ReloadFailLogAction19137 = iota
	// ReloadFailLogChanged19137 means the failure class changed mid-episode
	// (log WARN immediately so a distinct new failure is never hidden).
	ReloadFailLogChanged19137
	// ReloadFailLogPeriodic19137 means the rate-limit interval elapsed while
	// the same failure persisted (log WARN with failed_attempts + suppressed).
	ReloadFailLogPeriodic19137
	// ReloadFailLogSuppressed19137 means the same failure recurred inside the
	// rate-limit interval (log Debug only).
	ReloadFailLogSuppressed19137
)

// ReloadFailLogEpisode19137 tracks a rate-limited hard FRR reload failure
// episode (#19137). The zero value is idle and ready for use. Callers must
// synchronize access externally (Manager guards it with reloadMu; Daemon
// guards its ip-monitoring episode with applySem).
type ReloadFailLogEpisode19137 struct {
	attempts   int
	suppressed int
	lastLog    time.Time
	lastClass  string
}

// RecordFailure advances the episode for err at timestamp now and returns the
// logging action, total consecutive failures in the episode, and the count of
// suppressed attempts since the prior WARN.
func (e *ReloadFailLogEpisode19137) RecordFailure(
	now time.Time,
	interval time.Duration,
	err error,
) (action ReloadFailLogAction19137, attempts int, suppressed int) {
	if interval <= 0 {
		interval = DefaultReloadFailLogInterval19137
	}
	class := ClassifyReloadFailure19137(err)
	if e.attempts == 0 {
		e.attempts = 1
		e.suppressed = 0
		e.lastLog = now
		e.lastClass = class
		return ReloadFailLogFirst19137, 1, 0
	}
	e.attempts++
	if class != e.lastClass {
		sup := e.suppressed
		e.suppressed = 0
		e.lastLog = now
		e.lastClass = class
		return ReloadFailLogChanged19137, e.attempts, sup
	}
	if now.Sub(e.lastLog) >= interval {
		sup := e.suppressed
		e.suppressed = 0
		e.lastLog = now
		return ReloadFailLogPeriodic19137, e.attempts, sup
	}
	e.suppressed++
	return ReloadFailLogSuppressed19137, e.attempts, e.suppressed
}

// Reset clears an active episode on recovery and returns whether an episode
// was active together with its total failed attempts and trailing suppressed
// count since the last WARN.
func (e *ReloadFailLogEpisode19137) Reset() (hadEpisode bool, attempts int, suppressed int) {
	if e.attempts == 0 {
		return false, 0, 0
	}
	attempts, suppressed = e.attempts, e.suppressed
	*e = ReloadFailLogEpisode19137{}
	return true, attempts, suppressed
}

// vtyshReloadHardError19137 preserves the exact formatted message and dual
// unwrap semantics of reloadLocked's double-failure error while letting
// ClassifyReloadFailure19137 inspect the vtysh error and output structurally
// without being fooled by per-attempt timestamps in frr-reload.py stderr.
type vtyshReloadHardError19137 struct {
	vtyshErr error
	primary  error
	output   string
}

func (e *vtyshReloadHardError19137) Error() string {
	vtyshStr := "<nil>"
	if e.vtyshErr != nil {
		vtyshStr = scrubFRRAuthDirectives(e.vtyshErr.Error())
	}
	primaryStr := "<nil>"
	if e.primary != nil {
		primaryStr = scrubFRRAuthDirectives(e.primary.Error())
	}
	return fmt.Sprintf("vtysh reload: %s (primary frr-reload.py also failed: %s): %s",
		vtyshStr, primaryStr, scrubFRRAuthDirectives(e.output))
}

func (e *vtyshReloadHardError19137) Unwrap() []error {
	return []error{e.vtyshErr, e.primary}
}

// ClassifyReloadFailure19137 maps a hard FRR reload error to a stable failure
// class key so repeated retries of the same failure stay rate-limited even
// when frr-reload.py stderr contains per-attempt timestamps or fsatomic temp
// filenames carry random suffixes, while transitions to a distinct failure
// class (including distinct vtysh errors on hosts without frr-pythontools,
// distinct errno values on disk errors, or combined vtysh+QNH failures) log
// immediately.
func ClassifyReloadFailure19137(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if strings.Contains(msg, "restore static NHT binding") {
		return "static-nht-restore-held"
	}

	// Inspect *vtyshReloadHardError19137 BEFORE generic pytools-missing,
	// filesystem-error, or timeout/cancel checks:
	//   - on hosts without frr-pythontools, every hard reload error wraps
	//     perr = os.ErrNotExist (*os.PathError{Op: "fork/exec"}), so an early
	//     return on pytools-missing or *os.PathError would collapse distinct
	//     vtysh errors (connect vs syntax vs timeout vs cancel vs QNH) into
	//     one class;
	//   - when primary frr-reload.py timed out or was canceled, its context
	//     error must not mask distinct vtysh fallback failures.
	var vh *vtyshReloadHardError19137
	if errors.As(err, &vh) {
		return classifyVtyshHardError19137(vh, msg)
	}

	prefix := ""
	if isFrrReloadPyMissing(err) {
		prefix = "pytools-missing:"
	}

	// Check standalone QNH reconcile before generic *os.PathError / timeout
	// because reloadLocked wraps primary perr (which may be fork/exec ENOENT
	// or DeadlineExceeded) alongside the QNH reconcile failure.
	if hasQNHOverlayReconcile19137(msg) {
		return prefix + "qnh-overlay-reconcile"
	}

	// Classify writeManagedSection / fsatomic filesystem errors structurally
	// by (op, errno) so random temp filenames (.frr.conf.tmp-<random>) stay
	// rate-limited per failure cause while errno changes (e.g. ENOSPC ->
	// EACCES) trigger an immediate class-change WARN.
	if fsClass, ok := fsErrorClass19137(err); ok {
		return fsClass
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return prefix + "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return prefix + "canceled"
	}

	if line := scrubFRRAuthDirectives(normalizeTempSuffix19137(firstNonEmptyLine19137(msg))); line != "" {
		return prefix + line
	}
	if prefix != "" {
		return "pytools-missing"
	}
	return ""
}

func classifyVtyshHardError19137(vh *vtyshReloadHardError19137, msg string) string {
	prefix := ""
	if isFrrReloadPyMissing(vh.primary) {
		prefix = "pytools-missing:"
	}
	suffix := ""
	if hasQNHOverlayReconcile19137(msg) {
		suffix = "+qnh-overlay-reconcile"
	}
	switch {
	case errors.Is(vh.vtyshErr, context.DeadlineExceeded):
		return prefix + "vtysh-reload:timeout" + suffix
	case errors.Is(vh.vtyshErr, context.Canceled):
		return prefix + "vtysh-reload:canceled" + suffix
	}
	vtyshStr := ""
	if vh.vtyshErr != nil {
		if fsClass, ok := fsErrorClass19137(vh.vtyshErr); ok {
			vtyshStr = fsClass
		} else {
			vtyshStr = scrubFRRAuthDirectives(normalizeTempSuffix19137(strings.TrimSpace(vh.vtyshErr.Error())))
		}
	}
	outLine := scrubFRRAuthDirectives(normalizeTempSuffix19137(firstNonEmptyLine19137(vh.output)))
	return prefix + "vtysh-reload:" + vtyshStr + ":" + outLine + suffix
}

func hasQNHOverlayReconcile19137(msg string) bool {
	return strings.Contains(msg, "reconcile QNH metric overlays") ||
		strings.Contains(msg, "reconciling QNH metric overlays")
}

func fsErrorClass19137(err error) (string, bool) {
	var le *os.LinkError
	if errors.As(err, &le) {
		inner := ""
		if le.Err != nil {
			inner = strings.TrimSpace(le.Err.Error())
		}
		return "fs-error:" + le.Op + ":" + inner, true
	}
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Op != "fork/exec" {
		inner := ""
		if pe.Err != nil {
			inner = strings.TrimSpace(pe.Err.Error())
		}
		return "fs-error:" + pe.Op + ":" + inner, true
	}
	return "", false
}

// normalizeTempSuffix19137 replaces per-attempt temp-file random suffixes
// (such as fsatomic's per-attempt suffix after TempPrefix) with a wildcard so
// fallback string classification stays stable across retries (#19137).
func normalizeTempSuffix19137(s string) string {
	_, marker, ok := strings.Cut(fsatomic.TempPrefix("x"), "x")
	if !ok || marker == "" || !strings.Contains(s, marker) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	rest := s
	for {
		idx := strings.Index(rest, marker)
		if idx < 0 {
			b.WriteString(rest)
			break
		}
		after := idx + len(marker)
		end := after
		for end < len(rest) && isASCIIAlnum19137(rest[end]) {
			end++
		}
		if end == after {
			b.WriteString(rest[:after])
			rest = rest[after:]
			continue
		}
		b.WriteString(rest[:after])
		b.WriteByte('*')
		rest = rest[end:]
	}
	return b.String()
}

func isASCIIAlnum19137(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func firstNonEmptyLine19137(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func (m *Manager) now19137() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// logHardReloadFailureLocked19137 emits the rate-limited hard-reload-failure
// log for commitManagedSectionIf (#19137). Caller holds reloadMu.
func (m *Manager) logHardReloadFailureLocked19137(err error) {
	action, attempts, suppressed := m.hardReloadFail19137.RecordFailure(
		m.now19137(), DefaultReloadFailLogInterval19137, err,
	)
	switch action {
	case ReloadFailLogFirst19137:
		slog.Warn("FRR reload failed", "err", err)
	case ReloadFailLogChanged19137:
		slog.Warn("FRR reload failed (failure class changed)",
			"failed_attempts", attempts, "suppressed", suppressed, "err", err)
	case ReloadFailLogPeriodic19137:
		slog.Warn("FRR reload still failing",
			"failed_attempts", attempts, "suppressed", suppressed, "err", err)
	case ReloadFailLogSuppressed19137:
		slog.Debug("FRR reload still failing (suppressed)",
			"failed_attempts", attempts, "suppressed", suppressed, "err", err)
	}
}

// logHardReloadRecoveredLocked19137 ends an active hard-reload-failure episode
// with one INFO when reload converges or drops back to additive fallback
// (#19137). Caller holds reloadMu.
func (m *Manager) logHardReloadRecoveredLocked19137(reason string) {
	if had, attempts, suppressed := m.hardReloadFail19137.Reset(); had {
		slog.Info("FRR reload recovered",
			"reason", reason, "failed_attempts", attempts, "suppressed", suppressed)
	}
}
