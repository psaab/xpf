// Package envknob provides strict, validated accessors for XPF runtime
// environment knobs so malformed or out-of-range values fail safely back to
// documented defaults with a one-time warning rather than silently truncating
// (e.g. fmt.Sscanf("%d") turning "15m" into 15) or overflowing narrower integer
// types.
package envknob

import (
	"log/slog"
	"os"
	"strconv"
	"sync"
)

type warnKind uint8

const (
	warnInvalid warnKind = iota
	warnDeprecated
)

type warnKey struct {
	kind warnKind
	name string
}

var warnedOnce sync.Map

func warnOnce(kind warnKind, name, msg string, attrs ...any) {
	if _, loaded := warnedOnce.LoadOrStore(warnKey{kind: kind, name: name}, struct{}{}); loaded {
		return
	}
	slog.Warn(msg, attrs...)
}

// PositiveInt reads environment variable name as a strict base-10 integer in
// [1, max] (or >= 1 when max <= 0). Unset or empty values return def without
// warning. Malformed or out-of-range values emit a one-time warning and return
// def.
func PositiveInt(name string, def, max int) int {
	return PositiveIntWithAlias(name, "", def, max)
}

// PositiveIntWithAlias reads environment variable name as a strict base-10
// integer in [1, max] (or >= 1 when max <= 0). When name is unset or empty and
// deprecatedAlias is non-empty, it falls back to deprecatedAlias and logs a
// one-time deprecation warning. When both name and deprecatedAlias are set,
// canonical name takes precedence. Malformed or out-of-range values emit a
// one-time warning and return def.
func PositiveIntWithAlias(name, deprecatedAlias string, def, max int) int {
	activeName := name
	raw := os.Getenv(name)
	if raw == "" && deprecatedAlias != "" {
		if aliasVal := os.Getenv(deprecatedAlias); aliasVal != "" {
			warnOnce(
				warnDeprecated,
				deprecatedAlias,
				"deprecated environment variable set; migrate to canonical name",
				"deprecated_env", deprecatedAlias,
				"canonical_env", name,
			)
			activeName = deprecatedAlias
			raw = aliasVal
		}
	}
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || (max > 0 && n > max) {
		warnOnce(
			warnInvalid,
			activeName,
			"invalid environment variable value; using default",
			"env", activeName,
			"value", raw,
			"default", def,
			"max", max,
		)
		return def
	}
	return n
}
