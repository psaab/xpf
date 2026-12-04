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
	// Rule 2: #18728/#18729 IPv4 VRF-local self-traffic accept (`iifname "vrf-mgmt" meta sdifname "vrf-mgmt" accept`)
	// Rule 3: operator `meta nfproto ipv4 drop`
	if len(p.rules) != 4 {
		t.Fatalf("rules = %d, want 4 (zero-hop, iif lo accept, v4 VRF-local accept, deny-all):\n%s", len(p.rules), canonRules(p))
	}
	if p.operatorRules() != 1 {
		t.Fatalf("operatorRules = %d, want 1 (zero-hop and internal/VRF-local exemptions excluded)", p.operatorRules())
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
	// Rule 2 must be IPv4 VRF-local accept (ahead of explicit deny-all).
	if !strings.Contains(canonRule(p, p.rules[2]), "verdict(1)") {
		t.Fatalf("rule 2 must be IPv4 VRF-local accept, got: %s", canonRule(p, p.rules[2]))
	}
	// Rule 3 must be the operator drop (strictly AFTER all exemptions).
	if !strings.Contains(canonRule(p, p.rules[3]), "verdict(0)") {
		t.Fatalf("rule 3 must be operator drop, got: %s", canonRule(p, p.rules[3]))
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
			// Rule 3: meta nfproto ipv4 iifname { vrf masters } meta sdifname { vrf masters } accept (V4 VRF-local)
			// Rule 4: meta nfproto ipv6 iifname { vrf masters } meta mark & bit == bit accept (V6 VRF-local)
			// Rule 5: operator v4 deny-all
			// Rule 6: operator v6 deny-all6
			// Rule 7 (output chain): meta nfproto ipv6 oifname { vrf masters } meta mark 0x00000000 meta mark set 0x80000000
			if len(p.rules) != 8 {
				t.Fatalf("rules = %d, want 8:\n%s", len(p.rules), canonRules(p))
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
			// Rules 3..4 must be V4 and V6 VRF-local accepts ahead of operator drops.
			if !strings.Contains(canonRule(p, p.rules[3]), "verdict(1)") || !strings.Contains(canonRule(p, p.rules[4]), "verdict(1)") {
				t.Fatalf("rules 3..4 must be V4/V6 VRF-local accepts:\n%s", canonRules(p))
			}
			// Rules 5 and 6 must be the operator drops, strictly AFTER rules 1..4.
			if !strings.Contains(canonRule(p, p.rules[5]), "verdict(0)") || !strings.Contains(canonRule(p, p.rules[6]), "verdict(0)") {
				t.Fatalf("rules 5..6 must be operator drops:\n%s", canonRules(p))
			}
			// Rule 7 must be in the output chain.
			if p.ruleChains[7] != "output" {
				t.Fatalf("rule 7 chain = %q, want output", p.ruleChains[7])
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

	// #6529/#18746 guard: a match-nothing spec with InternalExemptNetdevs and
	// InternalVRFMasters (emitting iif/sdif/V4-local/V6-local + output mark)
	// must still report 0 operator rules so the empty-shell guard cannot be
	// fooled.
	p := newBuildPlan(t, Lo0TableName, lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{
		V4Terms:                 []Lo0FilterTerm{{Name: "match-nothing-v4", Action: "discard", SrcConstrained: true}},
		V6Terms:                 []Lo0FilterTerm{{Name: "match-nothing-v6", Action: "discard", SrcConstrained: true}},
		InternalExemptNetdevs:   []string{"lo", "em0"},
		InternalRequiredNetdevs: []string{"lo", "em0"},
		InternalVRFMasters:      []string{"vrf-mgmt"},
	})
	if p.err != nil {
		t.Fatalf("build: %v", p.err)
	}
	if got := p.operatorRules(); got != 0 {
		t.Fatalf("match-nothing spec with internal/VRF-local exemptions reported %d operator rules, want 0", got)
	}
}
