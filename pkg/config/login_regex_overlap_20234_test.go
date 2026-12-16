package config

import (
	"regexp"
	"strings"
	"testing"
)

// TestLoginRegexOverlappingLongestMatch20234 verifies that longestMatchLen
// evaluates overlapping candidate start positions so a longer overlapping deny
// alternative cannot be masked by an earlier shorter match and beaten by an
// intermediate-length allow (#20234).
func TestLoginRegexOverlappingLongestMatch20234(t *testing.T) {
	t.Run("overlapping deny beats shorter allow", func(t *testing.T) {
		rules, err := CompileLoginRegexes(
			LoginRegexPlainFamily,
			"show security flow", true,
			"show security|security flow session", true,
		)
		if err != nil {
			t.Fatalf("CompileLoginRegexes: %v", err)
		}
		const cmd = "show security flow session"
		if got := longestMatchLen(rules.deny, cmd); got != len("security flow session") {
			t.Fatalf("deny longestMatchLen(%q) = %d, want %d", cmd, got, len("security flow session"))
		}
		if got := longestMatchLen(rules.allow, cmd); got != len("show security flow") {
			t.Fatalf("allow longestMatchLen(%q) = %d, want %d", cmd, got, len("show security flow"))
		}
		dec := rules.Evaluate(cmd)
		if dec.Allowed || dec.DecidedBy != LoginRegexDeny {
			t.Fatalf("Evaluate(%q) = %+v, want Denied by deny (21 > 18)", cmd, dec)
		}
		if !strings.Contains(dec.Reason, "21 > 18") {
			t.Fatalf("Reason = %q, want mention of 21 > 18", dec.Reason)
		}
	})

	t.Run("start anchor does not falsely match mid-string", func(t *testing.T) {
		rules, err := CompileLoginRegexes(
			LoginRegexPlainFamily,
			"show security", true,
			"^security flow session", true,
		)
		if err != nil {
			t.Fatalf("CompileLoginRegexes: %v", err)
		}
		const cmd = "show security flow session"
		if got := longestMatchLen(rules.deny, cmd); got != -1 {
			t.Fatalf("anchored deny longestMatchLen(%q) = %d, want -1", cmd, got)
		}
		dec := rules.Evaluate(cmd)
		if !dec.Allowed || dec.DecidedBy != LoginRegexAllow {
			t.Fatalf("Evaluate(%q) = %+v, want Allowed because ^security does not match mid-string", cmd, dec)
		}
	})

	t.Run("mixed anchored and unanchored overlapping alternation", func(t *testing.T) {
		rules, err := CompileLoginRegexes(
			LoginRegexPlainFamily,
			"show security flow", true,
			"(^show security)|security flow session", true,
		)
		if err != nil {
			t.Fatalf("CompileLoginRegexes: %v", err)
		}
		const cmd = "show security flow session"
		if got := longestMatchLen(rules.deny, cmd); got != len("security flow session") {
			t.Fatalf("mixed deny longestMatchLen(%q) = %d, want %d", cmd, got, len("security flow session"))
		}
		dec := rules.Evaluate(cmd)
		if dec.Allowed || dec.DecidedBy != LoginRegexDeny {
			t.Fatalf("Evaluate(%q) = %+v, want Denied by unanchored 21-char alternative", cmd, dec)
		}
	})

	t.Run("anchored alternative does not leak into non-start suffix", func(t *testing.T) {
		re := regexp.MustCompilePOSIX("^bar|a")
		if got := longestMatchLen(re, "a bar"); got != 1 {
			t.Fatalf("longestMatchLen(%q, %q) = %d, want 1 (must not match ^bar at offset 2)", re.String(), "a bar", got)
		}
	})

	t.Run("empty pattern and negated class with caret remain exact", func(t *testing.T) {
		empty := regexp.MustCompilePOSIX("")
		if got := longestMatchLen(empty, "show"); got != 0 {
			t.Fatalf("empty regex on non-empty = %d, want 0", got)
		}
		if got := longestMatchLen(empty, ""); got != 0 {
			t.Fatalf("empty regex on empty = %d, want 0", got)
		}
		negClass := regexp.MustCompilePOSIX("a|[^a]+")
		if got := longestMatchLen(negClass, "a bcde"); got != 5 {
			t.Fatalf("negated char class longestMatchLen = %d, want 5", got)
		}
	})

	t.Run("mid-match caret after non-nullable newline in OpConcat is preserved", func(t *testing.T) {
		rules, err := CompileLoginRegexes(
			LoginRegexPlainFamily,
			"ax", true,
			"a|x\n^yyyy", true,
		)
		if err != nil {
			t.Fatalf("CompileLoginRegexes: %v", err)
		}
		const cmd = "ax\nyyyy"
		if got := rules.denyLongestMatchLen(cmd); got != len("x\nyyyy") {
			t.Fatalf("denyLongestMatchLen(%q) = %d, want %d", cmd, got, len("x\nyyyy"))
		}
		dec := rules.Evaluate(cmd)
		if dec.Allowed || dec.DecidedBy != LoginRegexDeny {
			t.Fatalf("Evaluate(%q) = %+v, want Denied by 6-char x\\n^yyyy over 2-char ax", cmd, dec)
		}
	})
}
