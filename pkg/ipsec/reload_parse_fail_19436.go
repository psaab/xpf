package ipsec

import (
	"fmt"
	"log/slog"
	"strings"
)

// parseFailureReloadError reports a whole-file swanctl config parse or open
// failure (#19436). On strongSwan 6.0.5 `swanctl --load-all` can exit 0 (or
// non-zero on lexer/settings errors) after printing a parser/file diagnostic
// and unloading every loaded connection and pool, emitting no partial-load
// summary line. Callers must neither treat this as success nor route
// applyConfig through probeReload17882 (whose empty loaded set returns
// probeLiveIndeterminate17882 and keeps the broken candidate on disk); they
// must restore and reload the prior config bytes.
type parseFailureReloadError struct {
	reason string
	output string
	err    error
}

func (e *parseFailureReloadError) Error() string {
	if e.err != nil {
		return fmt.Sprintf("swanctl --load-all: config parse failure (%s): %v: %s", e.reason, e.err, e.output)
	}
	return fmt.Sprintf("swanctl --load-all: config parse failure (%s): %s", e.reason, e.output)
}

func (e *parseFailureReloadError) Unwrap() error { return e.err }

// parseConfigFailure19436 detects strongSwan whole-file config parse or open
// failure diagnostics in `swanctl --load-all` output, independent of exit
// status (#19436). Success lines ("loaded ...", "successfully loaded ...")
// are skipped so operator cert/key paths containing diagnostic substrings
// cannot false-positive.
func parseConfigFailure19436(output string) (string, bool) {
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.ToLower(strings.TrimSpace(rawLine))
		if line == "" || strings.HasPrefix(line, "loaded ") || strings.HasPrefix(line, "successfully loaded ") {
			continue
		}
		switch {
		case strings.Contains(line, "syntax error"):
			return "syntax error", true
		case strings.Contains(line, "invalid config file"):
			return "invalid config file", true
		case strings.Contains(line, "failed to open config file"):
			return "failed to open config file", true
		case strings.Contains(line, "too many nested includes"):
			return "too many nested includes", true
		case strings.Contains(line, "settings with ") && strings.Contains(line, " not supported"):
			return "unsupported settings syntax", true
		case strings.Contains(line, "failed to parse settings"):
			return "failed to parse settings", true
		}
	}
	return "", false
}

// parseUnexpectedEmptyLoad19436 detects a `swanctl --load-all` transcript
// (zero or non-zero exit) that explicitly reports zero loaded connections or
// zero loaded pools when the just-written xpf.conf contained them (#19436).
// Empty output (quiet mode or minimal test doubles) returns false so only an
// explicit "no connections found" / "no pools found" line triggers this guard.
// Intentional empty-VPN clears pass expectConns=false, expectPool=false.
func parseUnexpectedEmptyLoad19436(output string, expectConns, expectPool bool) (string, bool) {
	if !expectConns && !expectPool {
		return "", false
	}
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.ToLower(strings.TrimSpace(rawLine))
		if expectConns && strings.HasPrefix(line, "no connections found") {
			return "no connections found despite rendered connections", true
		}
		if expectPool && strings.HasPrefix(line, "no pools found") {
			return "no pools found despite rendered generation marker", true
		}
	}
	return "", false
}

// reloadResultWithExpectation19436 runs `swanctl --load-all` and classifies
// partial loads (#14589), whole-file config parse/open failures (#19436),
// unexpected empty loads when connections or the generation marker pool were
// rendered (whether swanctl exited 0 or non-zero), and other non-zero exit
// failures.
func (m *Manager) reloadResultWithExpectation19436(expectConns, expectPool bool) (partialLoadSummary, error) {
	output, err := m.sc("--load-all")
	outStr := string(output)
	if summary, partial := parsePartialLoad14589(outStr); partial {
		if summary.loaded > 0 {
			return summary, &partialReloadError{summary: summary, output: outStr, err: err}
		}
		if reason, bad := parseConfigFailure19436(outStr); bad {
			return partialLoadSummary{}, &parseFailureReloadError{reason: reason, output: outStr, err: err}
		}
		return summary, &partialReloadError{summary: summary, output: outStr, err: err}
	}
	if reason, bad := parseConfigFailure19436(outStr); bad {
		return partialLoadSummary{}, &parseFailureReloadError{reason: reason, output: outStr, err: err}
	}
	if reason, empty := parseUnexpectedEmptyLoad19436(outStr, expectConns, expectPool); empty {
		return partialLoadSummary{}, &parseFailureReloadError{reason: reason, output: outStr, err: err}
	}
	if err != nil {
		return partialLoadSummary{}, fmt.Errorf("swanctl --load-all: %w: %s", err, outStr)
	}
	slog.Info("swanctl config reloaded")
	return partialLoadSummary{}, nil
}

// rollbackReloadAfterParseFailure19436 restores the prior xpf.conf bytes (or
// removes xpf.conf when there was no prior file) and re-runs `swanctl
// --load-all` so charon reloads the prior generation after a whole-file parse
// failure unloaded its state (#19436). When a malformed foreign conf.d/*.conf
// breaks the rollback reload too, the prior xpf.conf remains restored on disk
// and the reload error is returned to be joined with the original parse error.
func (m *Manager) rollbackReloadAfterParseFailure19436(prior []byte, havePrior bool) error {
	if err := m.restoreConfigAfterFailedReload(prior, havePrior); err != nil {
		return err
	}
	expectConns, expectPool := priorReloadExpectations19436(prior, havePrior)
	if _, err := m.reloadResultWithExpectation19436(expectConns, expectPool); err != nil {
		return fmt.Errorf("rollback reload after config parse failure: %w", err)
	}
	return nil
}

// priorReloadExpectations19436 reports whether the restored prior file is
// expected to load at least one connection and/or a generation marker pool.
func priorReloadExpectations19436(prior []byte, havePrior bool) (expectConns, expectPool bool) {
	if !havePrior {
		return false, false
	}
	text := string(prior)
	expectConns = len(connNamesInConfigText14589(text)) > 0
	expectPool = hasGenerationPoolInConfigText19436(text)
	return expectConns, expectPool
}

// hasGenerationPoolInConfigText19436 reports whether text declares an
// xpf-gen-<token> pool inside a top-level `pools { ... }` block, ignoring
// comment lines and sections outside `pools` (such as VPN names or comments
// mentioning xpf-gen-*).
func hasGenerationPoolInConfigText19436(text string) bool {
	inPools := false
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if !inPools {
			if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && trim == "pools {" {
				inPools = true
			}
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && trim == "}" {
			inPools = false
			continue
		}
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") && strings.HasSuffix(trim, "{") {
			name := strings.TrimSpace(strings.TrimSuffix(trim, "{"))
			raw, ok := strings.CutPrefix(name, generationMarkerPrefix)
			if ok && (raw == UnknownGeneration || generationDigest.MatchString(raw)) {
				return true
			}
		}
	}
	return false
}
