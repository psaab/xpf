package feeds

import (
	"slices"
	"strings"
	"testing"
)

// TestParseFeedInlineCommentsSpamhausDROP_20143 pins #20143:
// Real Spamhaus DROP-format data lines (`CIDR ; SBL...`) and inline `#` / `//`
// annotations must parse cleanly into canonical prefixes with Degraded=false,
// while non-comment trailing garbage and annotated default routes remain
// rejected and observable.
func TestParseFeedInlineCommentsSpamhausDROP_20143(t *testing.T) {
	body := strings.Join([]string{
		"; Spamhaus DROP List 2026/01/01 - (c) 2026 The Spamhaus Project",
		"; https://www.spamhaus.org/drop/drop.txt",
		"1.10.16.0/20 ; SBL256894",
		"1.19.0.0/16\t; SBL434604",
		"2001:db8:abcd::/48 ; SBL999999",
		"198.51.100.7 # single IP inline hash comment",
		"203.0.113.5/24 // masked CIDR inline slash comment",
	}, "\n")

	res, err := parseFeed(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parseFeed(Spamhaus DROP): %v", err)
	}
	if res.invalidLines != 0 {
		t.Fatalf("invalidLines = %d (sample=%v), want 0", res.invalidLines, res.invalidSample)
	}
	want := []string{
		"1.10.16.0/20",
		"1.19.0.0/16",
		"198.51.100.7/32",
		"2001:db8:abcd::/48",
		"203.0.113.0/24",
	}
	if !slices.Equal(res.prefixes, want) {
		t.Fatalf("prefixes = %v, want %v", res.prefixes, want)
	}

	// Verify Manager installs cleanly with Degraded=false.
	m := New(nil)
	fs := &feedState{name: "spamhaus-drop"}
	m.feeds[fs.name] = fs
	m.installSnapshot(fs, res)
	info := m.AllFeeds()[fs.name]
	if info.Degraded || info.Prefixes != len(want) {
		t.Fatalf("installed Spamhaus feed info = %+v, want Degraded=false Prefixes=%d", info, len(want))
	}

	// Non-comment trailing text and annotated default routes MUST remain rejected.
	mixedBody := strings.Join([]string{
		"1.10.16.0/20 ; SBL256894",
		"192.0.2.0/24 trailing-junk",
		"0.0.0.0/0 ; SBL000000",
		"not-a-cidr ; SBL111111",
	}, "\n")
	mixed, err := parseFeed(strings.NewReader(mixedBody))
	if err != nil {
		t.Fatalf("parseFeed(mixed): %v", err)
	}
	if !slices.Equal(mixed.prefixes, []string{"1.10.16.0/20"}) {
		t.Fatalf("mixed prefixes = %v, want [1.10.16.0/20]", mixed.prefixes)
	}
	if mixed.invalidLines != 3 {
		t.Fatalf("mixed invalidLines = %d, want 3 (trailing-junk, default route, invalid CIDR)", mixed.invalidLines)
	}

	// Zero-prefix body with malformed lines retains malformed-line count in error.
	_, err = parseFeed(strings.NewReader("garbage ; SBL1\nmore-garbage\n"))
	if err == nil || !strings.Contains(err.Error(), "no usable prefixes") || !strings.Contains(err.Error(), "2 malformed line") {
		t.Fatalf("zero-prefix malformed err = %v, want no usable prefixes + 2 malformed line(s)", err)
	}
}
