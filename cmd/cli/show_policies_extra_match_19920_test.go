package main

import (
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestRemoteOrdinaryPoliciesRenderExtraMatchSelectors19920(t *testing.T) {
	plainRule := &pb.PolicyRule{
		Name:         "plain",
		Action:       "permit",
		SrcAddresses: []string{"any"},
		DstAddresses: []string{"any"},
		Applications: []string{"any"},
	}
	fake := &fakeBpfrxClient{
		getPoliciesResp: &pb.GetPoliciesResponse{
			Policies: []*pb.PolicyInfo{
				{
					FromZone: "trust",
					ToZone:   "untrust",
					Rules: []*pb.PolicyRule{
						plainRule,
						{
							Name:                  "zp-sc-incl",
							Action:                "permit",
							SrcAddresses:          []string{"any"},
							DstAddresses:          []string{"any"},
							Applications:          []string{"any"},
							DynamicApplications:   []string{"junos:TLS"},
							ApplicationCategories: []string{"web"},
							SourceCountries:       []string{"US"},
							DestinationAsns:       []uint32{13335},
						},
						{
							Name:                   "zp-sc-excl",
							Action:                 "permit",
							SrcAddresses:           []string{"any"},
							DstAddresses:           []string{"any"},
							Applications:           []string{"any"},
							SourceCountries:        []string{"US"},
							SourceCountryExcluded:  true,
							DestinationAsns:        []uint32{13335},
							DestinationAsnExcluded: true,
						},
					},
				},
				{
					FromZone: "*",
					ToZone:   "*",
					Rules: []*pb.PolicyRule{
						{
							Name:                   "gl-sc-excl",
							Action:                 "deny",
							SrcAddresses:           []string{"any"},
							DstAddresses:           []string{"any"},
							Applications:           []string{"any"},
							SourceCountries:        []string{"CA"},
							SourceCountryExcluded:  true,
							DestinationAsns:        []uint32{64512},
							DestinationAsnExcluded: false,
						},
					},
				},
			},
		},
		getZonesResp: &pb.GetZonesResponse{Zones: []*pb.ZoneInfo{
			{Name: "trust"}, {Name: "untrust"},
		}},
	}
	c := &ctl{client: fake}
	out := captureStdout(t, func() {
		if err := c.showPoliciesFiltered("", "", false); err != nil {
			t.Fatalf("showPoliciesFiltered: %v", err)
		}
	})

	// Ordinary rule remains byte-identical without extra selector lines.
	wantPlain := "  Rule: plain\n    Match: src=[any] dst=[any] app=[any]\n    Action: permit\n"
	if !strings.Contains(out, wantPlain) {
		t.Fatalf("ordinary rule changed:\n%s", out)
	}
	for _, want := range []string{
		"    Dynamic applications: junos:TLS\n",
		"    Application categories: web\n",
		"    Source countries: US\n",
		"    Source countries (except): US\n",
		"    Destination ASNs: 13335\n",
		"    Destination ASNs (except): 13335\n",
		"    Source countries (except): CA\n",
		"    Destination ASNs: 64512\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in remote ordinary output:\n%s", want, out)
		}
	}
}
