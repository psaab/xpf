package cli

import "testing"

// TestConsoleTestForwardingRejectsDuplicatesAndAcceptsGREESP20372 verifies #20372:
// console `test forwarding` rejects repeated selectors instead of silently
// taking last-wins, and accepts named protocols gre and esp consistently with
// the remote CLI and REST API.
func TestConsoleTestForwardingRejectsDuplicatesAndAcceptsGREESP20372(t *testing.T) {
	c := &CLI{}

	if err := c.testForwarding([]string{
		"interface", "ge-0/0/0.0",
		"source-ip", "10.0.0.1",
		"source-ip", "10.0.0.2",
		"destination-ip", "203.0.113.5",
	}); err == nil {
		t.Fatal("console testForwarding accepted duplicate source-ip; want error")
	}

	for _, proto := range []string{"gre", "esp", "icmpv6"} {
		out := captureStdout(t, func() {
			if err := c.testForwarding([]string{
				"interface", "ge-0/0/0.0",
				"source-ip", "10.0.0.1",
				"destination-ip", "203.0.113.5",
				"protocol", proto,
			}); err != nil {
				t.Fatalf("console testForwarding(protocol=%s) failed: %v", proto, err)
			}
		})
		if out == "" {
			t.Fatalf("console testForwarding(protocol=%s) printed empty output", proto)
		}
	}
}
