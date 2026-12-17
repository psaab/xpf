package feeds

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// maxFeedRetryAfter caps how far into the future an untrusted server's
// Retry-After header may defer the next feed fetch (#20380).
const maxFeedRetryAfter = 24 * time.Hour

type feedFailureClass uint8

const (
	feedFailureNone feedFailureClass = iota
	feedFailureTransient
	feedFailureRateLimited
	feedFailureNonTransient
	feedFailureShrinkRefused
)

func (c feedFailureClass) String() string {
	switch c {
	case feedFailureTransient:
		return "transient"
	case feedFailureRateLimited:
		return "rate-limited"
	case feedFailureNonTransient:
		return "non-transient"
	case feedFailureShrinkRefused:
		return "shrink-refused"
	default:
		return "none"
	}
}

type firstFetchRetryMode uint8

const (
	firstFetchModeSteady firstFetchRetryMode = iota
	firstFetchModeBackoff
	firstFetchModeBackoffWithFloor
)

// feedHTTPStatusError preserves the HTTP status code and any valid Retry-After
// duration from a non-200 response while retaining the historic Error() text
// ("unexpected status <N>") (#20380).
type feedHTTPStatusError struct {
	statusCode    int
	retryAfter    time.Duration
	hasRetryAfter bool
}

func (e *feedHTTPStatusError) Error() string {
	return fmt.Sprintf("unexpected status %d", e.statusCode)
}

// feedNonTransientError marks configuration, destination-refusal, or feed
// content/schema errors that should not trigger indefinite 60-second
// first-fetch polling (#20380).
type feedNonTransientError struct {
	err error
}

func (e *feedNonTransientError) Error() string { return e.err.Error() }
func (e *feedNonTransientError) Unwrap() error { return e.err }

func wrapNonTransientError(err error) error {
	if err == nil {
		return nil
	}
	return &feedNonTransientError{err: err}
}

// parseRetryAfter parses an RFC 9110 §10.2.3 Retry-After header (either
// non-negative delta-seconds or HTTP-date relative to now), clamping to
// maxFeedRetryAfter (#20380).
func parseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(s, 10, 64); err == nil {
		if secs < 0 {
			return 0, false
		}
		if secs > config.MaxDurationSeconds || secs > int64(maxFeedRetryAfter/time.Second) {
			return maxFeedRetryAfter, true
		}
		d := time.Duration(secs) * time.Second
		if d > maxFeedRetryAfter {
			d = maxFeedRetryAfter
		}
		return d, true
	}
	if ts, err := http.ParseTime(s); err == nil {
		d := ts.Sub(now)
		if d < 0 {
			return 0, false
		}
		if d > maxFeedRetryAfter {
			d = maxFeedRetryAfter
		}
		return d, true
	}
	return 0, false
}

// classifyFeedFailure separates transient boot/network/5xx errors from
// rate-limited (429) and non-transient (4xx/config/content) failures (#20380,
// #20835). The third return value preserves whether a syntactically valid
// Retry-After header was present, distinguishing Retry-After: 0 from an absent
// header.
func classifyFeedFailure(err error) (feedFailureClass, time.Duration, bool) {
	if err == nil {
		return feedFailureNone, 0, false
	}
	var statusErr *feedHTTPStatusError
	if errors.As(err, &statusErr) {
		switch {
		case statusErr.statusCode == http.StatusTooManyRequests:
			if statusErr.hasRetryAfter {
				return feedFailureRateLimited, statusErr.retryAfter, true
			}
			return feedFailureRateLimited, 0, false
		case statusErr.statusCode == http.StatusRequestTimeout || statusErr.statusCode >= 500:
			if statusErr.hasRetryAfter {
				return feedFailureTransient, statusErr.retryAfter, true
			}
			return feedFailureTransient, 0, false
		default:
			// 4xx (other than 408/429) and other unexpected non-5xx codes are non-transient.
			return feedFailureNonTransient, 0, false
		}
	}
	var nonTrans *feedNonTransientError
	if errors.As(err, &nonTrans) {
		return feedFailureNonTransient, 0, false
	}
	return feedFailureTransient, 0, false
}

// firstFetchRetryDecision determines how refreshLoop should schedule the next
// fetch for fs (#19281, #20380, #20835). Transient failures before the first
// snapshot installs retain fast exponential backoff (respecting Retry-After as
// a floor on 503); 429 honors a present Retry-After (including literal 0,
// floored by exponential backoff) and falls back to update-interval only when
// the header is absent; non-transient 4xx/parse/config failures and
// acknowledgement-gated shrink refusals return to the normal steady-state
// update-interval.
func (m *Manager) firstFetchRetryDecision(fs *feedState) (firstFetchRetryMode, time.Duration, feedFailureClass) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cur, ok := m.feeds[fs.name]
	if !ok || cur != fs || fs.hasSnapshot || fs.holdDropped {
		return firstFetchModeSteady, 0, feedFailureNone
	}
	if fs.shrinkRefused {
		return firstFetchModeSteady, 0, feedFailureShrinkRefused
	}
	switch fs.lastFailureClass {
	case feedFailureNonTransient:
		return firstFetchModeSteady, 0, feedFailureNonTransient
	case feedFailureRateLimited:
		if fs.lastHasRetryAfter {
			// #20380/#20835: Floor 429 Retry-After (including 0) by the
			// exponential backoff schedule so small/zero server delays cannot
			// hot-loop while large server delays (e.g. Retry-After: 3600) are
			// honored verbatim.
			return firstFetchModeBackoffWithFloor, fs.lastRetryAfter, feedFailureRateLimited
		}
		return firstFetchModeSteady, 0, feedFailureRateLimited
	case feedFailureTransient:
		if fs.lastHasRetryAfter && fs.lastRetryAfter > 0 {
			return firstFetchModeBackoffWithFloor, fs.lastRetryAfter, feedFailureTransient
		}
		return firstFetchModeBackoff, 0, feedFailureTransient
	default:
		return firstFetchModeBackoff, 0, feedFailureTransient
	}
}
