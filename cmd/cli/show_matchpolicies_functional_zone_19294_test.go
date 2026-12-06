package main

import (
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/policymatch"
)

// TestShowMatchPoliciesFunctionalZone19294 pins #19294 on the remote CLI
// surfaces: MatchPolicies (typed FunctionalZoneTransit + RouteDropNote),
// showZones (ZoneInfo.Functional host-only summary & dead-rule exclusion),
// showPoliciesFiltered, and showPoliciesBriefFiltered.
func TestShowMatchPoliciesFunctionalZone19294(t *testing.T) {
	t.Run("MatchPolicies typed flag and RouteDropNote", func(t *testing.T) {
		fake := &fakeBpfrxClient{matchPoliciesResp: &pb.MatchPoliciesResponse{
			Matched:               false,
			DefaultUsed:           false,
			FunctionalZoneTransit: true,
			Action:                policymatch.FunctionalZoneTransitActionString,
			RouteDropNote:         "route-drop advisory: destination is loopback",
		}}
		c := &ctl{client: fake}
		out := captureStdout(t, func() {
			if err := c.showMatchPolicies([]string{"from-zone", "management", "to-zone", "untrust", "protocol", "tcp", "destination-port", "80"}); err != nil {
				t.Fatalf("showMatchPolicies: %v", err)
			}
		})
		if !strings.Contains(out, "Functional zone transit denied (management -> untrust)") || !strings.Contains(out, policymatch.FunctionalZoneTransitShowLine) {
			t.Fatalf("functional-zone transit must render its dedicated verdict (#19294):\n%s", out)
		}
		if !strings.Contains(out, "route-drop advisory: destination is loopback") {
			t.Fatalf("functional-zone transit dropped RouteDropNote:\n%s", out)
		}
		if strings.Contains(out, "No matching policy found") {
			t.Fatalf("functional-zone transit must not fabricate a default verdict:\n%s", out)
		}
	})

	zonesResp := &pb.GetZonesResponse{Zones: []*pb.ZoneInfo{
		{Name: "management", Id: 753188873, Functional: true, QuarantineState: pb.ZoneQuarantineState_ZONE_QUARANTINE_STATE_NOT_QUARANTINED},
		{Name: "trust", Id: 100, QuarantineState: pb.ZoneQuarantineState_ZONE_QUARANTINE_STATE_NOT_QUARANTINED},
		{Name: "untrust", Id: 200, QuarantineState: pb.ZoneQuarantineState_ZONE_QUARANTINE_STATE_NOT_QUARANTINED},
	}}
	policiesResp := &pb.GetPoliciesResponse{Policies: []*pb.PolicyInfo{
		{
			FromZone: "management", ToZone: "trust",
			Rules: []*pb.PolicyRule{{Name: "lenient-mgmt-trust", Action: "permit"}},
		},
		{
			FromZone: "any", ToZone: "any",
			Rules: []*pb.PolicyRule{{Name: "wild-allow", Action: "permit"}},
		},
		{
			FromZone: "any", ToZone: "junos-host",
			Rules: []*pb.PolicyRule{{Name: "host-any-deny", Action: "deny"}},
		},
		{
			FromZone: "*", ToZone: "*",
			Rules: []*pb.PolicyRule{
				{Name: "g-allow", Action: "permit"},
				{Name: "g-host-deny", Action: "deny", MatchToZones: []string{"junos-host"}},
				{Name: "g-mgmt-only", Action: "permit", MatchFromZones: []string{"management"}, MatchToZones: []string{"trust"}},
			},
		},
		{
			FromZone: "-", ToZone: "-",
			Rules: []*pb.PolicyRule{{Name: "default-policy", Action: "permit"}},
		},
	}}

	t.Run("showZones functional and regular summary", func(t *testing.T) {
		c := &ctl{client: &fakeBpfrxClient{getZonesResp: zonesResp, getPoliciesResp: policiesResp}}
		outMgmt := captureStdout(t, func() {
			if err := c.showZones("management"); err != nil {
				t.Fatalf("showZones(management): %v", err)
			}
		})
		for _, want := range policymatch.FunctionalZonePolicySummaryLines() {
			if !strings.Contains(outMgmt, want) {
				t.Fatalf("showZones(management) missing %q:\n%s", want, outMgmt)
			}
		}
		for _, forbidden := range []string{"wild-allow", "g-allow", "lenient-mgmt-trust", "[default]"} {
			if strings.Contains(outMgmt, forbidden) {
				t.Fatalf("showZones(management) must not list %q:\n%s", forbidden, outMgmt)
			}
		}

		outTrust := captureStdout(t, func() {
			if err := c.showZones("trust"); err != nil {
				t.Fatalf("showZones(trust): %v", err)
			}
		})
		for _, dead := range []string{"lenient-mgmt-trust", "g-mgmt-only"} {
			if strings.Contains(outTrust, dead) {
				t.Fatalf("showZones(trust) must not list dead functional rule %q:\n%s", dead, outTrust)
			}
		}
		if !strings.Contains(outTrust, "wild-allow") || !strings.Contains(outTrust, "g-allow") {
			t.Fatalf("showZones(trust) dropped live rules:\n%s", outTrust)
		}
	})

	t.Run("showPoliciesFiltered and BriefFiltered hide functional rules", func(t *testing.T) {
		c := &ctl{client: &fakeBpfrxClient{getZonesResp: zonesResp, getPoliciesResp: policiesResp}}

		for _, pair := range [][2]string{{"management", "untrust"}, {"management", "junos-host"}} {
			out := captureStdout(t, func() {
				if err := c.showPoliciesFiltered(pair[0], pair[1], false); err != nil {
					t.Fatalf("showPoliciesFiltered(%s,%s): %v", pair[0], pair[1], err)
				}
			})
			for _, forbidden := range []string{"wild-allow", "host-any-deny", "g-allow", "g-host-deny", "lenient-mgmt-trust"} {
				if strings.Contains(out, forbidden) {
					t.Fatalf("showPoliciesFiltered(%s,%s) leaked %q:\n%s", pair[0], pair[1], forbidden, out)
				}
			}

			outBrief := captureStdout(t, func() {
				if err := c.showPoliciesBriefFiltered(pair[0], pair[1]); err != nil {
					t.Fatalf("showPoliciesBriefFiltered(%s,%s): %v", pair[0], pair[1], err)
				}
			})
			for _, forbidden := range []string{"wild-allow", "host-any-deny", "g-allow", "g-host-deny", "lenient-mgmt-trust"} {
				if strings.Contains(outBrief, forbidden) {
					t.Fatalf("showPoliciesBriefFiltered(%s,%s) leaked %q:\n%s", pair[0], pair[1], forbidden, outBrief)
				}
			}
		}

		// Control: trust -> untrust still renders live rules.
		outCtrl := captureStdout(t, func() {
			if err := c.showPoliciesFiltered("trust", "untrust", false); err != nil {
				t.Fatalf("showPoliciesFiltered(trust,untrust): %v", err)
			}
		})
		if !strings.Contains(outCtrl, "wild-allow") || !strings.Contains(outCtrl, "g-allow") {
			t.Fatalf("showPoliciesFiltered(trust,untrust) dropped live rules:\n%s", outCtrl)
		}
	})
}
