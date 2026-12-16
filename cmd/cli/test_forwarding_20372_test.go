package main

import "testing"

// TestRemoteTestForwardingDuplicateAndProtocolParity20372 verifies #20372:
// remote `test forwarding` uses the shared strict parser, rejecting duplicate
// selectors and invalid protocols before issuing an RPC while accepting gre/esp.
func TestRemoteTestForwardingDuplicateAndProtocolParity20372(t *testing.T) {
	rec := &bmpForwardingRecorder19579{}
	c := &ctl{client: rec}

	if err := c.testForwarding([]string{
		"interface", "ge-0/0/0.0",
		"source-ip", "10.0.0.1",
		"source-ip", "10.0.0.2",
		"destination-ip", "203.0.113.5",
	}); err == nil {
		t.Fatal("remote testForwarding accepted duplicate source-ip; want error")
	}
	if len(rec.topics) != 0 {
		t.Fatalf("unexpected RPC on duplicate selector: %v", rec.topics)
	}

	if err := c.testForwarding([]string{
		"interface", "ge-0/0/0.0",
		"source-ip", "10.0.0.1",
		"destination-ip", "203.0.113.5",
		"protocol", "bogus",
	}); err == nil {
		t.Fatal("remote testForwarding accepted invalid protocol; want error")
	}
	if len(rec.topics) != 0 {
		t.Fatalf("unexpected RPC on invalid protocol: %v", rec.topics)
	}

	for _, proto := range []string{"gre", "esp"} {
		before := len(rec.topics)
		if err := c.testForwarding([]string{
			"interface", "ge-0/0/0.0",
			"source-ip", "10.0.0.1",
			"destination-ip", "203.0.113.5",
			"protocol", proto,
		}); err != nil {
			t.Fatalf("remote testForwarding(protocol=%s) failed: %v", proto, err)
		}
		if len(rec.topics) != before+1 {
			t.Fatalf("expected 1 RPC for protocol=%s, got %d", proto, len(rec.topics)-before)
		}
	}
}
