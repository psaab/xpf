package config

import (
	"strings"
	"testing"
)

func TestEventOptionsPackedPolicyMatchesBracedStrictGates20124(t *testing.T) {
	cases := []struct {
		name    string
		braced  string
		packed  string
		wantErr string
	}{
		{
			name:    "unknown-event",
			braced:  `event-options { policy p { events no_such_event_xyz; then { change-configuration { commands "set system host-name ok"; } } } }`,
			packed:  `event-options { policy p events no_such_event_xyz then change-configuration commands "set system host-name ok"; }`,
			wantErr: "#14660",
		},
		{
			name:    "within-missing-trigger",
			braced:  `event-options { policy p { events ping_test_completed; within 60; } }`,
			packed:  `event-options { policy p events ping_test_completed within 60; }`,
			wantErr: "missing a `trigger on|until <count>`",
		},
		{
			name:    "within-seconds-out-of-range",
			braced:  `event-options { policy p { events ping_test_completed; within 0; } }`,
			packed:  `event-options { policy p events ping_test_completed within 0; }`,
			wantErr: "time-interval out of range",
		},
		{
			name:    "within-trigger-count-out-of-range",
			braced:  `event-options { policy p { events ping_test_completed; within 60 { trigger on 0; } } }`,
			packed:  `event-options { policy p events ping_test_completed within 60 { trigger on 0; } }`,
			wantErr: "out of range",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, bracedErr := CompileConfig(parseHierText(t, tc.braced))
			if bracedErr == nil {
				t.Fatalf("%s: braced control unexpectedly succeeded", tc.name)
			}
			_, packedErr := CompileConfig(parseHierText(t, tc.packed))
			if packedErr == nil {
				t.Fatalf("%s: packed policy bypassed strict gate (braced err=%v)", tc.name, bracedErr)
			}
			if !strings.Contains(packedErr.Error(), tc.wantErr) {
				t.Fatalf("%s: packed error %q missing %q (braced=%q)", tc.name, packedErr.Error(), tc.wantErr, bracedErr.Error())
			}
			// Lenient must warn rather than brick on packed forms too.
			cfg, lerr := CompileConfigLenient(parseHierText(t, tc.packed))
			if lerr != nil {
				t.Fatalf("%s: lenient compile must not fail: %v", tc.name, lerr)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, tc.wantErr) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s: lenient compile missing warning %q; warnings=%v", tc.name, tc.wantErr, cfg.Warnings)
			}
		})
	}

	// Valid packed controls (including #18414 and packed policy with valid within+trigger) must still compile.
	validCases := []string{
		`event-options { policy p events ping_test_completed then change-configuration commands "set system host-name ok"; }`,
		`event-options { policy p events ping_test_completed within 60 { trigger on 3; } }`,
	}
	for _, src := range validCases {
		cfg, err := CompileConfig(parseHierText(t, src))
		if err != nil {
			t.Fatalf("valid packed policy %q failed strict compile: %v", src, err)
		}
		if len(cfg.EventOptions) != 1 || len(cfg.EventOptions[0].Events) != 1 || cfg.EventOptions[0].Events[0] != "ping_test_completed" {
			t.Fatalf("valid packed policy %q compiled unexpectedly: %+v", src, cfg.EventOptions)
		}
	}
}
