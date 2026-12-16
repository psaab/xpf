package config

import (
	"strings"
	"testing"
)

func TestForwardingPolicyRejectsUnknownProtocolAndPortAtCompile20042(t *testing.T) {
	base := `
forwarding-options {
    forwarding-group isp-ab {
        member isp-a { next-hop 192.0.2.1; weight 100; }
    }
    forwarding-policy steer {
        attach-interface ge-0/0/1.0;
        term t1 {
            from {
                %s
            }
            then {
                forwarding-group isp-ab;
            }
        }
    }
}
`
	rejects := []struct {
		name string
		from string
		want string
	}{
		{name: "unknown_protocol", from: "protocol bogus;", want: "invalid protocol"},
		{name: "mixed_valid_invalid_protocol", from: "protocol [ tcp bogus ];", want: "invalid protocol"},
		{name: "out_of_range_protocol", from: "protocol 256;", want: "invalid protocol"},
		{name: "non_numeric_dst_port", from: "destination-port https;", want: "invalid port"},
		{name: "non_numeric_src_port", from: "source-port http;", want: "invalid port"},
		{name: "inverted_port_range", from: "destination-port 9000-8000;", want: "invalid port"},
		{name: "port_over_65535", from: "destination-port 70000;", want: "invalid port"},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			tree, parseErrs := NewParser(strings.Replace(base, "%s", tc.from, 1)).Parse()
			if len(parseErrs) > 0 {
				t.Fatalf("Parse failed unexpectedly: %v", parseErrs)
			}
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("expected compile error for %q, got nil", tc.from)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("compile error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}

	// Valid protocols (including sctp and ospf) and port ranges must compile cleanly.
	validCfg := strings.Replace(base, "%s", "protocol [ tcp sctp ospf 47 ]; source-port 1024-65535; destination-port [ 80 443 8000-8080 ];", 1)
	tree, parseErrs := NewParser(validCfg).Parse()
	if len(parseErrs) > 0 {
		t.Fatalf("Parse valid failed: %v", parseErrs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig valid failed: %v", err)
	}
	term := cfg.ForwardingOptions.ForwardingPolicies["steer"].Terms[0]
	if len(term.Protocols) != 4 || len(term.SourcePorts) != 1 || len(term.DestinationPorts) != 3 {
		t.Fatalf("unexpected compiled term criteria: %+v", term)
	}
}
