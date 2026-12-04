package nftables

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/google/nftables/expr"
)

// #18729: the netlink lo0 builder renders an ordered internal-traffic
// exemption immediately after the #16841 zero-hop-limit DROP and strictly
// BEFORE the first authored operator rule, so explicit `then discard` terms
// never drop loopback IPC (gRPC/REST/FRR), the cluster control link, or the
// fabric (including VRF-enslaved cluster links).

func TestLo0NetlinkInternalExemptOrderStandalone18729(t *testing.T) {
	p := newBuildPlan(t, Lo0TableName, lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{
		V4Terms: []Lo0FilterTerm{
			{Name: "deny-all", Action: "discard"},
		},
		InternalExemptNetdevs:   []string{"lo"},
		InternalRequiredNetdevs: []string{"lo"},
		InternalVRFMasters:      []string{"vrf-mgmt"},
	})
	if p.err != nil {
		t.Fatalf("build: %v", p.err)
	}
	// Rule 0: #16841 zero-hop-limit DROP
	// Rule 1: #18729 `iifname "lo" accept`
	// Rule 2: operator `meta nfproto ipv4 drop`
	if len(p.rules) != 3 {
		t.Fatalf("rules = %d, want 3 (zero-hop, iif lo accept, deny-all):\n%s", len(p.rules), canonRules(p))
	}
	if p.operatorRules() != 1 {
		t.Fatalf("operatorRules = %d, want 1 (zero-hop and internal exemption excluded)", p.operatorRules())
	}
	rExempt := p.rules[1]
	var sawIifLo, sawAccept bool
	for i, e := range rExempt {
		switch x := e.(type) {
		case *expr.Meta:
			if x.Key == expr.MetaKeyIIFNAME && i+1 < len(rExempt) {
				if c, ok := rExempt[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && strings.HasPrefix(string(c.Data), "lo\x00") {
					sawIifLo = true
				}
			}
		case *expr.Verdict:
			sawAccept = x.Kind == expr.VerdictAccept
		}
	}
	if !sawIifLo || !sawAccept {
		t.Fatalf("rule 1 must be `iifname \"lo\" accept`, got: %s", canonRule(p, rExempt))
	}
	// Rule 2 must be the operator drop (strictly AFTER the exemption).
	if !strings.Contains(canonRule(p, p.rules[2]), "verdict(0)") {
		t.Fatalf("rule 2 must be operator drop, got: %s", canonRule(p, p.rules[2]))
	}
}

func TestLo0NetlinkInternalExemptOrderClusterVRF18729(t *testing.T) {
	for _, tc := range []struct {
		name    string
		masters []string
	}{
		{"single-vrf", []string{"vrf-mgmt"}},
		{"multi-vrf", []string{"vrf-blue", "vrf-mgmt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newBuildPlan(t, Lo0TableName, lo0FilterPriority)
			buildLo0FilterNetlink(p, Lo0FilterSpec{
				V4Terms: []Lo0FilterTerm{
					{Name: "deny-all", Action: "discard"},
				},
				V6Terms: []Lo0FilterTerm{
					{Name: "deny-all6", Action: "discard"},
				},
				InternalExemptNetdevs:   []string{"lo", "em0", "fab0", "ge-0-0-0"},
				InternalRequiredNetdevs: []string{"lo", "em0", "fab0", "ge-0-0-0"},
				InternalVRFMasters:      tc.masters,
			})
			if p.err != nil {
				t.Fatalf("build: %v", p.err)
			}
			// Rule 0: zero-hop DROP
			// Rule 1: iifname { lo, em0, fab0, ge-0-0-0 } accept (non-VRF + #16861 NDISC)
			// Rule 2: iifname { vrf masters } meta sdifname { em0, fab0, ge-0-0-0 } accept (VRF slaves)
			// Rule 3: operator v4 deny-all
			// Rule 4: operator v6 deny-all6
			if len(p.rules) != 5 {
				t.Fatalf("rules = %d, want 5:\n%s", len(p.rules), canonRules(p))
			}
			if p.operatorRules() != 2 {
				t.Fatalf("operatorRules = %d, want 2", p.operatorRules())
			}
			r1 := canonRule(p, p.rules[1])
			for _, dev := range []string{"lo", "em0", "fab0", "ge-0-0-0"} {
				if !strings.Contains(r1, hex.EncodeToString(ifname16(dev))) {
					t.Errorf("rule 1 (iifname accept) missing %q: %s", dev, r1)
				}
			}
			if !strings.Contains(r1, "verdict(1)") {
				t.Errorf("rule 1 must accept: %s", r1)
			}
			r2 := canonRule(p, p.rules[2])
			for _, m := range tc.masters {
				if !strings.Contains(r2, hex.EncodeToString(ifname16(m))) {
					t.Errorf("rule 2 (VRF-slave sdifname accept) missing master %q: %s", m, r2)
				}
			}
			for _, dev := range []string{"em0", "fab0", "ge-0-0-0"} {
				if !strings.Contains(r2, hex.EncodeToString(ifname16(dev))) {
					t.Errorf("rule 2 (VRF-slave sdifname accept) missing slave %q: %s", dev, r2)
				}
			}
			if strings.Contains(r2, hex.EncodeToString(ifname16("lo"))) {
				t.Errorf("rule 2 (VRF-slave sdifname accept) must not include loopback \"lo\": %s", r2)
			}
			if strings.Contains(r2, hex.EncodeToString(ifname16("fxp0"))) {
				t.Errorf("rule 2 must never exempt fxp0: %s", r2)
			}
			if !strings.Contains(r2, "verdict(1)") {
				t.Errorf("rule 2 must accept: %s", r2)
			}
			// Rules 3 and 4 must be the operator drops, strictly AFTER rules 1..2.
			if !strings.Contains(canonRule(p, p.rules[3]), "verdict(0)") || !strings.Contains(canonRule(p, p.rules[4]), "verdict(0)") {
				t.Fatalf("rules 3..4 must be operator drops:\n%s", canonRules(p))
			}
		})
	}
}

func TestLo0NetlinkInternalExemptRefusesInvalidAndExcludesOperatorCount18729(t *testing.T) {
	// Fail-closed on missing required control/fabric netdev or empty name.
	for _, tc := range []struct {
		name     string
		exempt   []string
		required []string
	}{
		{"empty name", []string{"lo", ""}, []string{"lo"}},
		{"missing control", []string{"lo", "fab0"}, []string{"lo", "em0", "fab0"}},
		{"empty exempt with required", nil, []string{"lo"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newBuildPlan(t, Lo0TableName, lo0FilterPriority)
			buildLo0FilterNetlink(p, Lo0FilterSpec{
				NoIPv6RejectZeroHopLimit: true,
				V4Terms:                  []Lo0FilterTerm{{Name: "deny-all", Action: "discard"}},
				InternalExemptNetdevs:    tc.exempt,
				InternalRequiredNetdevs:  tc.required,
			})
			if p.err == nil {
				t.Fatalf("expected fail-closed refusal for %s; rules:\n%s", tc.name, canonRules(p))
			}
		})
	}

	// #6529/#18746 guard: a match-nothing spec with InternalExemptNetdevs must
	// still report 0 operator rules so the empty-shell guard cannot be fooled.
	p := newBuildPlan(t, Lo0TableName, lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{
		V4Terms:                 []Lo0FilterTerm{{Name: "match-nothing", Action: "discard", SrcConstrained: true}},
		InternalExemptNetdevs:   []string{"lo"},
		InternalRequiredNetdevs: []string{"lo"},
	})
	if p.err != nil {
		t.Fatalf("build: %v", p.err)
	}
	if got := p.operatorRules(); got != 0 {
		t.Fatalf("match-nothing spec with internal exemption reported %d operator rules, want 0", got)
	}
}
