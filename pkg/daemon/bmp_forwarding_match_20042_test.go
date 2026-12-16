package daemon

import (
	"net/netip"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
)

func TestForwardingPolicyTolerantBuildFailsClosedOnInvalidCriteria20042(t *testing.T) {
	cases := []struct {
		name      string
		protos    []string
		srcPorts  []string
		dstPorts  []string
		wantMatch bool
		wantProto uint8
		wantDPort uint16
	}{
		{
			name:      "invalid_protocol_only_fails_closed",
			protos:    []string{"bogusproto"},
			wantMatch: false,
			wantProto: 6,
			wantDPort: 443,
		},
		{
			name:      "mixed_valid_invalid_protocol_fails_closed",
			protos:    []string{"tcp", "bogusproto"},
			wantMatch: false,
			wantProto: 6,
			wantDPort: 443,
		},
		{
			name:      "textual_dst_port_fails_closed",
			protos:    []string{"tcp"},
			dstPorts:  []string{"https"},
			wantMatch: false,
			wantProto: 6,
			wantDPort: 443,
		},
		{
			name:      "valid_sctp_matches_sctp_only",
			protos:    []string{"sctp"},
			wantMatch: true,
			wantProto: 132,
			wantDPort: 0,
		},
		{
			name:      "valid_sctp_does_not_match_tcp",
			protos:    []string{"sctp"},
			wantMatch: false,
			wantProto: 6,
			wantDPort: 443,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				ForwardingOptions: config.ForwardingOptionsConfig{
					ForwardingGroups: map[string]*config.ForwardingGroupConfig{
						"g1": {
							Name: "g1",
							Members: map[string]*config.ForwardingMemberConfig{
								"m1": {Name: "m1", NextHop: "192.0.2.1", Weight: 100},
							},
						},
					},
					ForwardingPolicies: map[string]*config.ForwardingPolicyConfig{
						"p1": {
							Name:             "p1",
							AttachInterfaces: []string{"ge-0/0/1.0"},
							Terms: []*config.ForwardingPolicyTermConfig{
								{
									Name:             "t1",
									Protocols:        tc.protos,
									SourcePorts:      tc.srcPorts,
									DestinationPorts: tc.dstPorts,
									ForwardingGroup:  "g1",
								},
							},
						},
					},
				},
			}
			prog := buildForwardingProgramConfig(cfg)
			mgr := forwarding.NewManager()
			if err := mgr.ApplyConfig(prog); err != nil {
				t.Fatalf("ApplyConfig: %v", err)
			}
			ex, err := mgr.Explain(forwarding.ExplainRequest{
				Interface:  "ge-0/0/1.0",
				Src:        netip.MustParseAddr("10.0.0.1"),
				Dst:        netip.MustParseAddr("198.51.100.1"),
				Proto:      tc.wantProto,
				SrcPort:    12345,
				SrcPortSet: true,
				DstPort:    tc.wantDPort,
			})
			if err != nil {
				t.Fatalf("Explain: %v", err)
			}
			gotMatch := ex.Decision == "member" && ex.Term == "t1"
			if gotMatch != tc.wantMatch {
				t.Fatalf("gotMatch=%v (decision=%q term=%q), want %v", gotMatch, ex.Decision, ex.Term, tc.wantMatch)
			}
			if !tc.wantMatch && tc.protos[0] != "sctp" {
				// Dataplane spec must carry UnmatchedAppIDSentinel so Rust also fails closed.
				spec := mgr.DataplaneSpec()
				appIDs := spec.Policies[0].Terms[0].AppIDs
				if len(appIDs) != 1 || appIDs[0] != forwarding.UnmatchedAppIDSentinel {
					t.Fatalf("expected UnmatchedAppIDSentinel on invalid term wire spec, got %v", appIDs)
				}
			}
		})
	}
}
