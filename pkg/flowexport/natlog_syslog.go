package flowexport

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// FormatNATAttributionSyslog formats one CGNAT attribution event as an
// RFC 5424 structured-data syslog message using the `npblock` SD-ID (#19581).
//
// Example:
//
//	<134>1 2026-12-13T16:00:00.000Z router xpf-nat - PBADD [npblock sub="100.64.0.10" ext="203.0.113.10" lo="1024" hi="1087" pool="cgnat" vrf="0"]
func FormatNATAttributionSyslog(hostname string, ev NATAttributionEvent) string {
	host := sanitizeSyslogHeaderField(hostname, 255)
	if host == "" {
		host = "-"
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tsStr := ts.UTC().Format("2006-01-02T15:04:05.000Z")

	// PRI = local0 (16)*8 + severity: notice (5) for lifecycle, warning (4) for refusals.
	pri := 134 // local0.info
	msgID := "PBACT"
	switch ev.Kind {
	case "block-alloc":
		pri = 134
		msgID = "PBADD"
	case "block-free":
		pri = 134
		msgID = "PBDEL"
	case "block-active":
		pri = 134
		msgID = "PBACT"
	case "pool-exhausted":
		pri = 132 // local0.warning
		msgID = "POOLEX"
	case "quota-exceeded":
		pri = 132 // local0.warning
		msgID = "QUOTA"
	}

	var sd strings.Builder
	sd.WriteString("[npblock")
	if ev.SubscriberIP.IsValid() {
		sd.WriteString(` sub="`)
		sd.WriteString(escapeSDParam(ev.SubscriberIP.Unmap().String()))
		sd.WriteByte('"')
	}
	if ev.ExternalIP.IsValid() {
		sd.WriteString(` ext="`)
		sd.WriteString(escapeSDParam(ev.ExternalIP.Unmap().String()))
		sd.WriteByte('"')
	}
	if ev.PortLow > 0 || ev.PortHigh > 0 {
		fmt.Fprintf(&sd, ` lo="%d" hi="%d"`, ev.PortLow, ev.PortHigh)
	}
	if ev.Limit > 0 {
		fmt.Fprintf(&sd, ` limit="%d"`, ev.Limit)
	}
	if ev.PoolName != "" {
		sd.WriteString(` pool="`)
		sd.WriteString(escapeSDParam(ev.PoolName))
		sd.WriteByte('"')
	}
	fmt.Fprintf(&sd, ` vrf="%d"]`, ev.RoutingScope)

	return fmt.Sprintf("<%d>1 %s %s xpf-nat - %s %s", pri, tsStr, host, msgID, sd.String())
}

// sanitizeSyslogHeaderField enforces RFC 5424 §6.2 PRINTUSASCII bounds
// (HOSTNAME <= 255, PROCID <= 128).
func sanitizeSyslogHeaderField(s string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// escapeSDParam escapes `\`, `"`, and `]` per RFC 5424 §6.3.3 while preserving
// valid UTF-8 and replacing ASCII control bytes cleanly without emitting raw
// unescaped backslashes (Seat 2 #12).
func escapeSDParam(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\\' || r == '"' || r == ']':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			b.WriteByte('?')
		case r == utf8.RuneError:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
