package cmdtree

import (
	"testing"
	"unicode/utf8"
)

// TestCommonPrefixRespectsUTF8RuneBoundaries20841 verifies #20841:
// candidates diverging inside a multi-byte UTF-8 rune (e.g. "café" vs "cafè",
// which share lead byte 0xC3) must stop at the last full rune boundary ("caf")
// instead of returning truncated invalid UTF-8 bytes that become U+FFFD.
func TestCommonPrefixRespectsUTF8RuneBoundaries20841(t *testing.T) {
	if got := CommonPrefix([]string{"café", "cafè"}); got != "caf" {
		t.Fatalf("CommonPrefix(café, cafè) = %q (%x), want %q", got, []byte(got), "caf")
	} else if !utf8.ValidString(got) {
		t.Fatalf("CommonPrefix returned invalid UTF-8: %x", []byte(got))
	}

	if got := CommonPrefix([]string{"café1", "café2"}); got != "café" {
		t.Fatalf("CommonPrefix(café1, café2) = %q, want %q", got, "café")
	}

	if got := CommonPrefix([]string{"firewall", "filter"}); got != "fi" {
		t.Fatalf("CommonPrefix(firewall, filter) = %q, want %q", got, "fi")
	}
}
