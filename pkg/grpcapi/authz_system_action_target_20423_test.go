package grpcapi

import (
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestSystemActionTargetArgumentAuthz20423 verifies that argument-scoped
// deny-commands regexes fire on target-bearing SystemAction verbs (dhcp-renew,
// clear-nat-pcp, security-packet-trace-start, dataplane-profile-start), that
// non-matching targets remain allowed, that bare-verb denies still fire, and
// that malformed/unnameable targets fail closed for restricted classes (#20423).
func TestSystemActionTargetArgumentAuthz20423(t *testing.T) {
	cases := []struct {
		name     string
		pattern  string
		req      *pb.SystemActionRequest
		wantDeny bool
	}{
		// dhcp-renew
		{
			name:     "dhcp-renew anchored target denied",
			pattern:  `^request dhcp renew ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "dhcp-renew", Target: "ge-0/0/0"},
			wantDeny: true,
		},
		{
			name:     "dhcp-renew other interface allowed",
			pattern:  `^request dhcp renew ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "dhcp-renew", Target: "ge-0/0/1"},
			wantDeny: false,
		},
		{
			name:     "dhcp-renew bare verb deny still fires",
			pattern:  `^request dhcp renew$`,
			req:      &pb.SystemActionRequest{Action: "dhcp-renew", Target: "ge-0/0/1"},
			wantDeny: true,
		},
		{
			name:     "dhcp-renew empty target fails closed",
			pattern:  `^request dhcp renew ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "dhcp-renew", Target: ""},
			wantDeny: true,
		},
		{
			name:     "dhcp-renew whitespace-smuggled target fails closed",
			pattern:  `^request dhcp renew ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "dhcp-renew", Target: "ge-0/0/0 extra"},
			wantDeny: true,
		},

		// clear-nat-pcp
		{
			name:     "clear-nat-pcp anchored address denied",
			pattern:  `^clear security nat pcp address 100\.64\.1\.2$`,
			req:      &pb.SystemActionRequest{Action: "clear-nat-pcp", Target: "100.64.1.2"},
			wantDeny: true,
		},
		{
			name:     "clear-nat-pcp other address allowed",
			pattern:  `^clear security nat pcp address 100\.64\.1\.2$`,
			req:      &pb.SystemActionRequest{Action: "clear-nat-pcp", Target: "100.64.1.9"},
			wantDeny: false,
		},
		{
			name:     "clear-nat-pcp unfiltered allowed under address-specific deny",
			pattern:  `^clear security nat pcp address 100\.64\.1\.2$`,
			req:      &pb.SystemActionRequest{Action: "clear-nat-pcp"},
			wantDeny: false,
		},
		{
			name:     "clear-nat-pcp bare verb deny still fires with target",
			pattern:  `^clear security nat pcp$`,
			req:      &pb.SystemActionRequest{Action: "clear-nat-pcp", Target: "100.64.1.9"},
			wantDeny: true,
		},
		{
			name:     "clear-nat-pcp malformed IP fails closed",
			pattern:  `^clear security nat pcp address 100\.64\.1\.2$`,
			req:      &pb.SystemActionRequest{Action: "clear-nat-pcp", Target: "not-an-ip"},
			wantDeny: true,
		},

		// security-packet-trace-start
		{
			name:     "packet-trace start anchored interface denied with CLI defaults",
			pattern:  `^request security packet-trace start interface ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "security-packet-trace-start", Target: `{"interface":"ge-0/0/0","max_packets":64,"timeout_secs":60}`},
			wantDeny: true,
		},
		{
			name:     "packet-trace start other interface allowed",
			pattern:  `^request security packet-trace start interface ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "security-packet-trace-start", Target: `{"interface":"ge-0/0/1","max_packets":64,"timeout_secs":60}`},
			wantDeny: false,
		},
		{
			name:     "packet-trace start zone deny fires",
			pattern:  `^request security packet-trace start zone untrust`,
			req:      &pb.SystemActionRequest{Action: "security-packet-trace-start", Target: `{"zone":"untrust","max_packets":100}`},
			wantDeny: true,
		},
		{
			name:     "packet-trace start malformed JSON fails closed",
			pattern:  `^request security packet-trace start interface ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "security-packet-trace-start", Target: `{bad json`},
			wantDeny: true,
		},
		{
			name:     "packet-trace start unknown JSON field fails closed",
			pattern:  `^request security packet-trace start interface ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "security-packet-trace-start", Target: `{"interface":"ge-0/0/1","extra":true}`},
			wantDeny: true,
		},
		{
			name:     "packet-trace start ingress_ifindex bypass fails closed",
			pattern:  `^request security packet-trace start interface ge-0/0/0$`,
			req:      &pb.SystemActionRequest{Action: "security-packet-trace-start", Target: `{"ingress_ifindex":7}`},
			wantDeny: true,
		},

		// dataplane-profile-start
		{
			name:     "dataplane-profile-start reset deny fires",
			pattern:  `^request dataplane profile start reset$`,
			req:      &pb.SystemActionRequest{Action: "dataplane-profile-start", Target: `{"stride":16,"timeout_secs":60,"reset":true}`},
			wantDeny: true,
		},
		{
			name:     "dataplane-profile-start non-reset allowed under reset deny",
			pattern:  `^request dataplane profile start reset$`,
			req:      &pb.SystemActionRequest{Action: "dataplane-profile-start", Target: `{"stride":32,"timeout_secs":60}`},
			wantDeny: false,
		},
		{
			name:     "dataplane-profile-start malformed JSON fails closed",
			pattern:  `^request dataplane profile start reset$`,
			req:      &pb.SystemActionRequest{Action: "dataplane-profile-start", Target: `{oops`},
			wantDeny: true,
		},

		// dynamic-address-shrink-ack
		{
			name:     "dynamic-address-shrink-ack anchored feed denied",
			pattern:  `^request security dynamic-address acknowledge-shrink corp-feed$`,
			req:      &pb.SystemActionRequest{Action: "dynamic-address-shrink-ack", Target: "corp-feed"},
			wantDeny: true,
		},
		{
			name:     "dynamic-address-shrink-ack other feed allowed",
			pattern:  `^request security dynamic-address acknowledge-shrink corp-feed$`,
			req:      &pb.SystemActionRequest{Action: "dynamic-address-shrink-ack", Target: "other-feed"},
			wantDeny: false,
		},
		{
			name:     "dynamic-address-shrink-ack bare verb deny fires with feed",
			pattern:  `^request security dynamic-address acknowledge-shrink$`,
			req:      &pb.SystemActionRequest{Action: "dynamic-address-shrink-ack", Target: "other-feed"},
			wantDeny: true,
		},
		{
			name:     "dynamic-address-shrink-ack whitespace-smuggled target fails closed",
			pattern:  `^request security dynamic-address acknowledge-shrink corp-feed$`,
			req:      &pb.SystemActionRequest{Action: "dynamic-address-shrink-ack", Target: "other-feed extra"},
			wantDeny: true,
		},

		// Unhandled target on target-less action fails closed for restricted class.
		{
			name:     "unexpected target on targetless action fails closed",
			pattern:  `^clear arp$`,
			req:      &pb.SystemActionRequest{Action: "ospf-clear", Target: "unexpected-arg"},
			wantDeny: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cfg16067(t, tc.pattern, "")
			err := gateDecide7172(t, cfg, "SystemAction", tc.req)
			if tc.wantDeny && err == nil {
				t.Errorf("deny %q over SystemAction(%+v) was ALLOWED, want DENIED (#20423)", tc.pattern, tc.req)
			}
			if !tc.wantDeny && err != nil {
				t.Errorf("deny %q over SystemAction(%+v) was DENIED: %v", tc.pattern, tc.req, err)
			}
		})
	}
}
