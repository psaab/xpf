package cluster

import (
	"strings"
	"testing"
)

// Forwarding checks for the #17158 nil-predicate refusal on the one-release
// pkg/cluster burst wrappers (#17325). White-box follow-up loop tests live in
// pkg/l2announce/garp_abdicate_test.go.
func TestBurstWrappers_NilPredicateRefused17158(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"SendGratuitousARPBurstGated", func() error {
			return SendGratuitousARPBurstGated("no-such-iface-17158", nil, 3, nil)
		}},
		{"SendGratuitousIPv6BurstGated", func() error {
			return SendGratuitousIPv6BurstGated("no-such-iface-17158", nil, 3, nil)
		}},
		{"SendProxyGratuitousIPv6BurstGated", func() error {
			return SendProxyGratuitousIPv6BurstGated("no-such-iface-17158", nil, 3, nil)
		}},
	} {
		err := tc.call()
		if err == nil {
			t.Fatalf("%s with nil predicate was accepted (#17158)", tc.name)
		}
		if !strings.Contains(err.Error(), "requires a non-nil BurstStillValid predicate") {
			t.Fatalf("%s with nil predicate returned %q, want the BurstStillValid predicate error (#17158)", tc.name, err)
		}
	}
}
