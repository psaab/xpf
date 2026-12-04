// Package envknob provides strict, validated accessors for XPF runtime
// environment knobs so malformed or out-of-range values fail safely back to
// documented defaults with a one-time warning rather than silently truncating
// (e.g. fmt.Sscanf("%d") turning "15m" into 15) or overflowing narrower integer
// types.
package envknob

import (
	"fmt"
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
// def. Panics on programmer misconfiguration (def < 1 or max > 0 && def > max).
func PositiveInt(name string, def, max int) int {
	return PositiveIntWithAlias(name, "", def, max)
}

// PositiveIntWithAlias reads environment variable name as a strict base-10
// integer in [1, max] (or >= 1 when max <= 0). When name is unset or empty and
// deprecatedAlias is non-empty, it falls back to deprecatedAlias and logs a
// one-time deprecation warning. When both name and deprecatedAlias are set,
// canonical name takes precedence. Malformed or out-of-range values emit a
// one-time warning and return def. Panics on programmer misconfiguration
// (def < 1 or max > 0 && def > max).
func PositiveIntWithAlias(name, deprecatedAlias string, def, max int) int {
	if def < 1 || (max > 0 && def > max) {
		panic(fmt.Sprintf("envknob: invalid default/max contract for %q: def=%d max=%d (require def >= 1 and max <= 0 || def <= max)", name, def, max))
	}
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
		attrs := []any{
			"env", activeName,
			"value", raw,
			"default", def,
		}
		if max > 0 {
			attrs = append(attrs, "max", max)
		}
		warnOnce(
			warnInvalid,
			activeName,
			"invalid environment variable value; using default",
			attrs...,
		)
		return def
	}
	return n
}
