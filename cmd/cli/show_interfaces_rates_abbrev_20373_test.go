package main

import "testing"

// TestRemoteShowInterfacesRatesAbbreviation20373 verifies #20373 on cmd/cli:
// abbreviated `rat 1m` / `ra 1s` dispatch to the same ShowText topics as
// `rates 1m` / `rates 1s`, while invalid resolutions, surplus args, and
// interface selectors are still rejected.
func TestRemoteShowInterfacesRatesAbbreviation20373(t *testing.T) {
	fc := &fakeObservabilityClient19588{}
	c := &ctl{client: fc}

	for _, tc := range []struct {
		args      []string
		wantTopic string
	}{
		{[]string{"rat"}, "interfaces-rates"},
		{[]string{"ra", "1s"}, "interfaces-rates-1s"},
		{[]string{"rat", "1m"}, "interfaces-rates-1m"},
	} {
		fc.lastTopic = ""
		if err := c.showInterfaces(tc.args); err != nil {
			t.Fatalf("showInterfaces(%v) error = %v", tc.args, err)
		}
		if fc.lastTopic != tc.wantTopic {
			t.Errorf("showInterfaces(%v) topic = %q, want %q", tc.args, fc.lastTopic, tc.wantTopic)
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
