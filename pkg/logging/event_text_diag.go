package logging

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/termsafe"
)

// FormatEventDiagnosticSuffix returns a terminal-safe diagnostic suffix for
// ordinary non-close security-log events in text views (#19942). It surfaces
// IngressIface (when present) and Reason (when present) while leaving
// SESSION_CLOSE's CloseReason contract untouched.
func FormatEventDiagnosticSuffix(rec EventRecord) string {
	var b strings.Builder
	if rec.IngressIface != "" {
		b.WriteString(" iface=")
		b.WriteString(formatDiagToken(rec.IngressIface))
	}
	if rec.Reason != "" {
		b.WriteString(" reason=")
		b.WriteString(quoteSafeEventField(rec.Reason))
	}
	return b.String()
}

// FormatBootstrapEventText formats a non-flow BOOTSTRAP_IMPORT_FAILED event
// for the remote security-log text view without fabricating flow fields
// (#19942).
func FormatBootstrapEventText(ts string, rec EventRecord) string {
	reason := rec.Reason
	if reason == "" {
		reason = "unknown"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %-14s", ts, rec.Type)
	if rec.IngressIface != "" {
		b.WriteString(" iface=")
		b.WriteString(formatDiagToken(rec.IngressIface))
	}
	b.WriteString(" reason=")
	b.WriteString(quoteSafeEventField(reason))
	return b.String()
}

// FormatLocalBootstrapEventText formats a non-flow BOOTSTRAP_IMPORT_FAILED
// event for the local CLI security-log view without fabricating flow fields
// (#19942).
func FormatLocalBootstrapEventText(ts, hostname string, rec EventRecord) string {
	reason := rec.Reason
	if reason == "" {
		reason = "unknown"
	}
	return fmt.Sprintf("%s %s %s [reason=%s]", ts, hostname, rec.Type, quoteSafeEventField(reason))
}

// SanitizeEventFieldForDisplay escapes terminal control bytes in a single-line
// event diagnostic field (#19942).
func SanitizeEventFieldForDisplay(s string) string {
	return termsafe.SanitizeForDisplay(s)
}

func quoteSafeEventField(s string) string {
	return termsafe.SanitizeForDisplay(strconv.Quote(s))
}

func formatDiagToken(s string) string {
	clean := termsafe.SanitizeForDisplay(s)
	if strings.ContainsAny(clean, " \t\"") {
		return termsafe.SanitizeForDisplay(strconv.Quote(s))
	}
	return clean
}
