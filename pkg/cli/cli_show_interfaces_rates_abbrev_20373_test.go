package cli

import (
	"strings"
	"testing"
	"time"
)

// TestConsoleShowInterfacesRatesAbbreviation20373 verifies #20373:
// unambiguous abbreviations of `rates` (e.g. `rat 1m`, `ra 1s`) must select
// the same resolution as `rates 1m` / `rates 1s` instead of failing with a
// misleading interface-name error, while rejecting surplus operands and
// interface selectors.
func TestConsoleShowInterfacesRatesAbbreviation20373(t *testing.T) {
	var gotWindows []time.Duration
	c := &CLI{
		ratesFn: func(window time.Duration, _ string) RatesSnapshot {
			gotWindows = append(gotWindows, window)
			return RatesSnapshot{}
		},
	}

	cases := []struct {
		args       []string
		wantWindow time.Duration
		wantLabel  string
	}{
		{[]string{"rates", "1m"}, 24 * time.Hour, "24h @ 1m"},
		{[]string{"rat", "1m"}, 24 * time.Hour, "24h @ 1m"},
		{[]string{"ra", "1s"}, 10 * time.Minute, "10m @ 1s"},
		{[]string{"rat"}, 10 * time.Minute, "10m @ 1s"},
	}
	for _, tc := range cases {
		before := len(gotWindows)
		out := captureStdout(t, func() {
			if err := c.showInterfaces(tc.args); err != nil {
				t.Fatalf("showInterfaces(%v) error = %v", tc.args, err)
			}
		})
		if len(gotWindows) != before+1 || gotWindows[before] != tc.wantWindow {
			t.Fatalf("showInterfaces(%v) window = %v, want %v", tc.args, gotWindows[before:], tc.wantWindow)
		}
		if !strings.Contains(out, tc.wantLabel) {
			t.Fatalf("showInterfaces(%v) output missing %q:\n%s", tc.args, tc.wantLabel, out)
		}
	}

	for _, bad := range [][]string{
		{"rat", "5m"},
		{"rat", "1m", "extra"},
		{"ge-0/0/0", "rat"},
	} {
		if err := c.showInterfaces(bad); err == nil {
			t.Errorf("showInterfaces(%v) = nil, want rejection", bad)
		}
	}
}
