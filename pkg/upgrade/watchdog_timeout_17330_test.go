package upgrade

import (
	"math"
	"testing"
)

func TestWatchdogTimeoutSecsValidation_17330(t *testing.T) {
	if watchdogTimeoutMaxSecs > math.MaxInt32 {
		t.Fatalf("watchdogTimeoutMaxSecs (%d) must fit in int32", watchdogTimeoutMaxSecs)
	}

	cases := []struct {
		raw  string
		want int32
	}{
		{"900", 900},
		{"1", 1},
		{"3600", 3600},
		{"3601", watchdogTimeoutDefaultSecs},
		{"15m", watchdogTimeoutDefaultSecs},
		{"900s", watchdogTimeoutDefaultSecs},
		{"10 minutes", watchdogTimeoutDefaultSecs},
		{"4294967297", watchdogTimeoutDefaultSecs},
		{"2147483648", watchdogTimeoutDefaultSecs},
		{"-1", watchdogTimeoutDefaultSecs},
		{"0", watchdogTimeoutDefaultSecs},
		{"", watchdogTimeoutDefaultSecs},
	}

	for _, tc := range cases {
		t.Run("raw="+tc.raw, func(t *testing.T) {
			t.Setenv(watchdogTimeoutEnv, tc.raw)
			if got := watchdogTimeoutSecs(); got != tc.want {
				t.Fatalf("watchdogTimeoutSecs() with %s=%q = %d, want %d", watchdogTimeoutEnv, tc.raw, got, tc.want)
			}
		})
	}
}
