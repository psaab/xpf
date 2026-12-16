package cmdtree

import "testing"

// TestParseTestForwardingArgsAndTopicParity20372 verifies #20372:
// duplicate selectors are rejected uniformly, named protocols including gre and
// esp are accepted with canonical protocol numbers, and ParseTestForwardingArgs
// and ParseTestForwardingTopic agree on every valid and invalid case.
func TestParseTestForwardingArgsAndTopicParity20372(t *testing.T) {
	t.Run("named_protocols_including_gre_and_esp", func(t *testing.T) {
		cases := []struct {
			proto string
			want  uint8
		}{
			{"", 6},
			{"tcp", 6},
			{"TCP", 6},
			{"udp", 17},
			{"icmp", 1},
			{"icmpv6", 58},
			{"icmp6", 58},
			{"gre", 47},
			{"GRE", 47},
			{"esp", 50},
			{"ESP", 50},
			{"132", 132},
		}
		for _, tc := range cases {
			args := []string{"interface", "ge-0/0/0.0", "source-ip", "10.0.0.1", "destination-ip", "203.0.113.5"}
			topic := "interface=ge-0/0/0.0,source-ip=10.0.0.1,destination-ip=203.0.113.5"
			if tc.proto != "" {
				args = append(args, "protocol", tc.proto)
				topic += ",protocol=" + tc.proto
			}
			a, err := ParseTestForwardingArgs(args)
			if err != nil {
				t.Fatalf("ParseTestForwardingArgs(proto=%q) error: %v", tc.proto, err)
			}
			b, err := ParseTestForwardingTopic(topic)
			if err != nil {
				t.Fatalf("ParseTestForwardingTopic(proto=%q) error: %v", tc.proto, err)
			}
			if a.Proto != tc.want || b.Proto != tc.want {
				t.Fatalf("proto=%q: args=%d topic=%d, want %d", tc.proto, a.Proto, b.Proto, tc.want)
			}
		}
	})

	t.Run("duplicate_selectors_rejected", func(t *testing.T) {
		dupArgs := []string{
			"interface", "ge-0/0/0.0",
			"source-ip", "10.0.0.1",
			"source-ip", "10.0.0.2",
			"destination-ip", "203.0.113.5",
		}
		if _, err := ParseTestForwardingArgs(dupArgs); err == nil {
			t.Fatal("ParseTestForwardingArgs accepted duplicate source-ip; want error")
		}
		dupTopic := "interface=ge-0/0/0.0,source-ip=10.0.0.1,source-ip=10.0.0.2,destination-ip=203.0.113.5"
		if _, err := ParseTestForwardingTopic(dupTopic); err == nil {
			t.Fatal("ParseTestForwardingTopic accepted duplicate source-ip; want error")
		}
	})

	t.Run("invalid_protocol_and_reserved_chars_rejected", func(t *testing.T) {
		if _, err := ParseTestForwardingArgs([]string{
			"interface", "ge-0/0/0.0", "source-ip", "10.0.0.1", "destination-ip", "203.0.113.5", "protocol", "bogus",
		}); err == nil {
			t.Fatal("expected error for invalid protocol")
		}
		if _, err := ParseTestForwardingArgs([]string{
			"interface", "ge-0/0/0.0,evil=1", "source-ip", "10.0.0.1", "destination-ip", "203.0.113.5",
		}); err == nil {
			t.Fatal("expected error for reserved comma/equals in selector value")
		}
	})
}
