package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestSpecializePolicyStatementForBGPImport19329(t *testing.T) {
	orig := &PolicyStatement{
		Name:          "MIX",
		DefaultAction: "reject",
		Terms: []*PolicyTerm{
			{
				Name:          "bgp-reject",
				FromProtocols: []string{"BGP"},
				RouteFilters:  []*RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
				Action:        "reject",
			},
			{
				Name:          "mixed-bgp-static",
				FromProtocols: []string{"static", " bgp "},
				PrefixList:    []string{"pl1"},
				Action:        "accept",
			},
			{
				Name:          "static-only",
				FromProtocols: []string{"static"},
				Action:        "accept",
			},
			{
				Name:          "igp-only",
				FromProtocols: []string{"direct", "ospf2", "ospf3", "isis"},
				Action:        "reject",
			},
			{
				Name:               "no-proto",
				PrefixList:         []string{"pl2"},
				LocalPreference:    200,
				HasLocalPreference: true,
			},
			{
				Name:          "poisoned-unknown-deny",
				FromProtocols: []string{"aggregate"},
				Action:        "reject",
			},
			{
				Name:          "unknown-accept-omitted",
				FromProtocols: []string{"aggregate"},
				Action:        "accept",
			},
		},
	}

	if !BGPImportPolicyStatementNeedsSpecialization19329(orig) {
		t.Fatal("expected policy with FromProtocols to need BGP import specialization")
	}

	got := SpecializePolicyStatementForBGPImport19329(orig)
	if got == nil {
		t.Fatal("specialized statement is nil")
	}
	if got.DefaultAction != "reject" {
		t.Fatalf("DefaultAction = %q, want reject", got.DefaultAction)
	}

	wantNames := []string{"bgp-reject", "mixed-bgp-static", "no-proto", "poisoned-unknown-deny"}
	if len(got.Terms) != len(wantNames) {
		names := make([]string, len(got.Terms))
		for i, term := range got.Terms {
			names[i] = term.Name
		}
		t.Fatalf("specialized terms = %v, want %v", names, wantNames)
	}
	for i, want := range wantNames {
		if got.Terms[i].Name != want {
			t.Errorf("term[%d].Name = %q, want %q", i, got.Terms[i].Name, want)
		}
		if len(got.Terms[i].FromProtocols) != 0 {
			t.Errorf("term %q kept FromProtocols = %v, want empty", want, got.Terms[i].FromProtocols)
		}
	}

	// Input statement must never be mutated.
	if len(orig.Terms[0].FromProtocols) != 1 || orig.Terms[0].FromProtocols[0] != "BGP" {
		t.Fatalf("original term[0].FromProtocols mutated: %v", orig.Terms[0].FromProtocols)
	}
	if len(orig.Terms) != 7 {
		t.Fatalf("original term slice mutated: len=%d", len(orig.Terms))
	}

	// Control: policy without FromProtocols needs no specialization.
	plain := &PolicyStatement{
		Name:  "PLAIN",
		Terms: []*PolicyTerm{{Name: "t1", PrefixList: []string{"pl1"}, Action: "accept"}},
	}
	if BGPImportPolicyStatementNeedsSpecialization19329(plain) {
		t.Error("plain policy without FromProtocols must not report needs specialization")
	}
}

// #19329: Dropping `from protocol bgp` from a term carrying two distinct
// multi-member expanded communities promotes it from a regular 2-sequence
// term into a #16835 orphan community-chain term (1 + 2*W1 + 2*W2 sequences).
// Strict commit validation must enforce MaxRouteMapSequences against the
// specialized inbound count for both single and composed BGP import policies.
func TestBGPImportSpecializedSequenceBoundStrict19329(t *testing.T) {
	// Each term with FromProtocols:["bgp"] + FromCommunity:["SH1","SH2"]
	// (each 4 distinct expanded members) counts as 2 sequences unspecialized,
	// but 1 + 2*4 + 2*4 = 17 sequences once FromProtocols is dropped!
	// 386 such terms: unspecialized = 772 (<= 6552), specialized = 6562 (> 6552).
	// 385 such terms: specialized = 6545 (<= 6552).
	mkTerms := func(n int) []*PolicyTerm {
		terms := make([]*PolicyTerm, n)
		for i := 0; i < n; i++ {
			terms[i] = &PolicyTerm{
				Name:          fmt.Sprintf("t%d", i),
				FromProtocols: []string{"bgp"},
				FromCommunity: []string{"SH1", "SH2"},
				Action:        "reject",
			}
		}
		return terms
	}
	mkCfg := func(n int) *Config {
		return &Config{
			PolicyOptions: PolicyOptionsConfig{
				Communities: map[string]*CommunityDef{
					"SH1": {Name: "SH1", Members: []string{"65001:.*", "65002:.*", "65003:.*", "65004:.*"}},
					"SH2": {Name: "SH2", Members: []string{"65011:.*", "65012:.*", "65013:.*", "65014:.*"}},
				},
				PolicyStatements: map[string]*PolicyStatement{
					"IMP": {Name: "IMP", Terms: mkTerms(n)},
				},
			},
			Protocols: ProtocolsConfig{
				BGP: &BGPConfig{
					LocalAS: 65000,
					Neighbors: []*BGPNeighbor{
						{Address: "192.0.2.1", PeerAS: 65001, Import: []string{"IMP"}},
					},
				},
			},
		}
	}

	under := mkCfg(385)
	if err := validatePolicyRouteMapSequenceBoundStrict(under); err != nil {
		t.Fatalf("385 terms (specialized=6545 <= 6552) unexpectedly rejected: %v", err)
	}
	over := mkCfg(386)
	if base := RouteMapSequenceCount(&over.PolicyOptions, over.PolicyOptions.PolicyStatements["IMP"]); base >= MaxRouteMapSequences {
		t.Fatalf("prerequisite: base count=%d must stay below ceiling %d", base, MaxRouteMapSequences)
	}
	if err := validatePolicyRouteMapSequenceBoundStrict(over); err == nil || !strings.Contains(err.Error(), "specialized for BGP import") {
		t.Fatalf("386 terms (specialized=6562 > 6552) must be rejected by strict gate, got: %v", err)
	}

	// Composed chain [A B] with 193 + 193 = 386 terms: each member is under
	// ceiling individually (193*17 = 3281 <= 6552), but composed specialized
	// count is 6562 > 6552.
	composedOver := &Config{
		PolicyOptions: PolicyOptionsConfig{
			Communities: map[string]*CommunityDef{
				"SH1": {Name: "SH1", Members: []string{"65001:.*", "65002:.*", "65003:.*", "65004:.*"}},
				"SH2": {Name: "SH2", Members: []string{"65011:.*", "65012:.*", "65013:.*", "65014:.*"}},
			},
			PolicyStatements: map[string]*PolicyStatement{
				"A": {Name: "A", Terms: mkTerms(193)},
				"B": {Name: "B", Terms: mkTerms(193)},
			},
		},
		Protocols: ProtocolsConfig{
			BGP: &BGPConfig{
				LocalAS: 65000,
				Neighbors: []*BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65001, Import: []string{"A", "B"}},
				},
			},
		},
	}
	if err := validatePolicyRouteMapSequenceBoundStrict(composedOver); err != nil {
		t.Fatalf("individual members (3281 <= 6552) must pass single gate: %v", err)
	}
	if err := validateBGPComposedChainSequenceBoundStrict(composedOver); err == nil || !strings.Contains(err.Error(), "specialized for BGP import") {
		t.Fatalf("composed specialized chain (6562 > 6552) must be rejected by strict chain gate, got: %v", err)
	}
}

// #19329 R1: An import-only composed chain whose members each stay under the
// per-policy ceiling and whose unspecialized sum exceeds MaxRouteMapSequences
// solely via omitted non-BGP terms only renders <chain>-xpf-bgp-in-xpf-chain
// (never <chain>-xpf-chain). Strict validation must admit it on import while
// still rejecting it if the same chain is also exported.
func TestBGPImportComposedChainNonBGPOmissionPassesStrictBound19329(t *testing.T) {
	mkNonBGPTerms := func(proto string, n int) []*PolicyTerm {
		terms := make([]*PolicyTerm, 0, n+1)
		for i := 0; i < n; i++ {
			terms = append(terms, &PolicyTerm{
				Name:          fmt.Sprintf("%s%d", proto, i),
				FromProtocols: []string{proto},
				Action:        "accept",
			})
		}
		terms = append(terms, &PolicyTerm{
			Name:          "bgp-keep",
			FromProtocols: []string{"bgp"},
			Action:        "accept",
		})
		return terms
	}
	mkCfg := func(alsoExport bool) *Config {
		n := &BGPNeighbor{Address: "192.0.2.1", PeerAS: 65001, Import: []string{"A", "B"}}
		if alsoExport {
			n.Export = []string{"A", "B"}
		}
		return &Config{
			PolicyOptions: PolicyOptionsConfig{
				PolicyStatements: map[string]*PolicyStatement{
					"A": {Name: "A", Terms: mkNonBGPTerms("static", 3500)},
					"B": {Name: "B", Terms: mkNonBGPTerms("ospf2", 3500)},
				},
			},
			Protocols: ProtocolsConfig{
				BGP: &BGPConfig{
					LocalAS:   65000,
					Neighbors: []*BGPNeighbor{n},
				},
			},
		}
	}

	importOnly := mkCfg(false)
	if unspec := ComposedChainSequenceCount(&importOnly.PolicyOptions, importOnly.PolicyOptions.PolicyStatements, []string{"A", "B"}); unspec <= MaxRouteMapSequences {
		t.Fatalf("prerequisite: unspecialized composed sum=%d must exceed ceiling %d", unspec, MaxRouteMapSequences)
	}
	if err := validatePolicyRouteMapSequenceBoundStrict(importOnly); err != nil {
		t.Fatalf("individual members (3501 <= 6552) must pass single gate: %v", err)
	}
	if err := validateBGPComposedChainSequenceBoundStrict(importOnly); err != nil {
		t.Fatalf("import-only composed chain (specialized=2 <= 6552) must pass strict gate, got: %v", err)
	}

	// Control: when also exported, A-B-xpf-chain renders unspecialized (7002 > 6552) and must fail.
	dualUse := mkCfg(true)
	if err := validateBGPComposedChainSequenceBoundStrict(dualUse); err == nil {
		t.Fatal("dual-use composed chain exported with 7002 sequences must be rejected by strict gate")
	}
}
