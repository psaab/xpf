package pcp

import (
	"bytes"
	"strings"
	"testing"
)

func TestFormatStatsListenerStates20193(t *testing.T) {
	cases := []struct {
		name         string
		st           *Stats
		wantDegraded bool
		wantSubstr   string
	}{
		{
			name:         "zero active sockets retrying",
			st:           &Stats{ListenerStateKnown: true, BindingsDesired: 1, BindingsActive: 0, BindingsFailed: 1, ListenerRetrying: true},
			wantDegraded: true,
			wantSubstr:   "Listener: not listening (0 active sockets, retry active)",
		},
		{
			name:         "zero active unresolved",
			st:           &Stats{ListenerStateKnown: true, BindingsDesired: 1, BindingsActive: 0, BindingsUnresolved: 1},
			wantDegraded: true,
			wantSubstr:   "Listener: not listening (0 active sockets)",
		},
		{
			name:         "partial degraded",
			st:           &Stats{ListenerStateKnown: true, BindingsDesired: 2, BindingsActive: 1, BindingsFailed: 1, ListenerRetrying: true},
			wantDegraded: true,
			wantSubstr:   "Listener: degraded (1/2 sockets active, retry active)",
		},
		{
			name:         "healthy listening",
			st:           &Stats{ListenerStateKnown: true, BindingsDesired: 2, BindingsActive: 2},
			wantDegraded: false,
			wantSubstr:   "Listener: listening (2 active socket(s))",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.st.ListenerDegraded(); got != tc.wantDegraded {
				t.Fatalf("ListenerDegraded() = %v, want %v", got, tc.wantDegraded)
			}
			var buf bytes.Buffer
			FormatStats(&buf, tc.st)
			if !strings.Contains(buf.String(), tc.wantSubstr) {
				t.Fatalf("FormatStats output missing %q:\n%s", tc.wantSubstr, buf.String())
			}
		})
	}
}
