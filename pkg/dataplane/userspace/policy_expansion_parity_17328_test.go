package userspace

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func hasWarningSubstring17328(cfg *config.Config, sub string) bool {
	for _, w := range cfg.Warnings {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

// buildAppSetConfigText17328 constructs a Junos-syntax config defining `appCount`
// applications (`a1..aN`) grouped in application-set `setName`, plus `polCount`
// identical policies in trust->untrust whose match-application list is `apps`.
func buildAppSetConfigText17328(setName string, appCount, polCount int, apps []string) string {
	var b strings.Builder
	b.WriteString("applications {\n")
	for i := 1; i <= appCount; i++ {
		fmt.Fprintf(&b, "    application a%d { protocol tcp; destination-port %d; }\n", i, 10000+i)
	}
	fmt.Fprintf(&b, "    application-set %s {\n", setName)
	for i := 1; i <= appCount; i++ {
		fmt.Fprintf(&b, "        application a%d;\n", i)
	}
	b.WriteString("    }\n}\n")
	b.WriteString("security {\n")
	b.WriteString("    zones {\n        security-zone trust;\n        security-zone untrust;\n    }\n")
	b.WriteString("    policies {\n        from-zone trust to-zone untrust {\n")
	appExpr := "any"
	if len(apps) == 1 {
		appExpr = apps[0]
	} else if len(apps) > 1 {
		appExpr = "[ " + strings.Join(apps, " ") + " ]"
	}
	for i := 0; i < polCount; i++ {
		fmt.Fprintf(&b, "            policy p%d { match { source-address any; destination-address any; application %s; } then { permit; } }\n", i, appExpr)
	}
	b.WriteString("        }\n    }\n}\n")
	return b.String()
}

// #17328 (R4-Q60-04): MaxTotalPolicyRuleExpansion in pkg/dataplane/userspace
// is a compile-time alias of config.MaxTotalPolicyRuleExpansion (not a second
// literal), and both the commit-time #14353 gate and walkPolicyRuleSlots share
// config.PolicyRuleExpansionSpan so every vq60 probe input and gate/walker
// pair agrees bit-for-bit.
func TestPolicyExpansionSpanParity17328(t *testing.T) {
	if MaxTotalPolicyRuleExpansion != config.MaxTotalPolicyRuleExpansion {
		t.Fatalf("MaxTotalPolicyRuleExpansion = %d, config.MaxTotalPolicyRuleExpansion = %d",
			MaxTotalPolicyRuleExpansion, config.MaxTotalPolicyRuleExpansion)
	}

	// Build a config with application-set `big` containing 5 apps (a1..a5).
	cfg := &config.Config{}
	cfg.Applications.Applications = map[string]*config.Application{
		"a1": {Name: "a1", Protocol: "tcp", DestinationPort: "1001"},
		"a2": {Name: "a2", Protocol: "tcp", DestinationPort: "1002"},
		"a3": {Name: "a3", Protocol: "tcp", DestinationPort: "1003"},
		"a4": {Name: "a4", Protocol: "tcp", DestinationPort: "1004"},
		"a5": {Name: "a5", Protocol: "tcp", DestinationPort: "1005"},
	}
	cfg.Applications.ApplicationSets = map[string]*config.ApplicationSet{
		"big":   {Name: "big", Applications: []string{"a1", "a2", "a3", "a4", "a5"}},
		"empty": {Name: "empty"},
	}

	// All 4 vq60 probe inputs plus boundary cases:
	//   [big]      -> 5
	//   [big typo] -> 1 (whole-policy refusal on unresolved name; pre-#17328 config returned 5!)
	//   [typo big] -> 1 (pre-#17328 config returned 5!)
	//   [a1 typo]  -> 1
	cases := []struct {
		name string
		apps []string
		want int
	}{
		{name: "vq60_big", apps: []string{"big"}, want: 5},
		{name: "vq60_big_typo", apps: []string{"big", "typo"}, want: 1},
		{name: "vq60_typo_big", apps: []string{"typo", "big"}, want: 1},
		{name: "vq60_a1_typo", apps: []string{"a1", "typo"}, want: 1},
		{name: "empty_slice", apps: nil, want: 1},
		{name: "empty_token", apps: []string{"big", ""}, want: 1},
		{name: "any_token", apps: []string{"big", "any"}, want: 1},
		{name: "dedup_member", apps: []string{"big", "a1"}, want: 5},
		{name: "empty_appset", apps: []string{"empty"}, want: 1},
		{name: "single_app", apps: []string{"a1"}, want: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg.Security.Policies = []*config.ZonePairPolicies{{
				FromZone: "trust",
				ToZone:   "untrust",
				Policies: []*config.Policy{{
					Name:  "p0",
					Match: config.PolicyMatch{Applications: tc.apps},
				}},
			}}
			cfgSpan := config.PolicyRuleExpansionSpan(cfg, tc.apps)
			var walkerSpan uint32
			var seen int
			if err := walkPolicyRuleSlots(cfg, func(slot policyRuleSlot) error {
				seen++
				walkerSpan = slot.Span
				return nil
			}); err != nil {
				t.Fatalf("walkPolicyRuleSlots err = %v", err)
			}
			if seen != 1 {
				t.Fatalf("walkPolicyRuleSlots visited %d slots, want 1", seen)
			}
			if cfgSpan != tc.want {
				t.Fatalf("config.PolicyRuleExpansionSpan(%v) = %d, want %d", tc.apps, cfgSpan, tc.want)
			}
			if int(walkerSpan) != cfgSpan {
				t.Fatalf("span divergence for %v: config=%d, walker=%d", tc.apps, cfgSpan, walkerSpan)
			}
		})
	}
}

// #17328 (R4-Q60-04): gate/walker parity for the vq60 52x[big typo] pair and
// the MaxTotalPolicyRuleExpansion (65536) overflow pair.
//
// FAIL-ON-REVERT: if config's span counter skips an unresolved name (the
// pre-#17328 `continue` fallthrough) instead of collapsing the policy to 1,
// the 656x[big100 typo] lenient gate computes 656*100 = 65600 > 65536 and
// warns on MaxTotalPolicyRuleExpansion while walkPolicyRuleSlots counts
// 656*1 = 656 and returns nil.
func TestPolicyExpansionGateWalkerAgreement17328(t *testing.T) {
	t.Run("52x_[big typo]_agrees_with_walker", func(t *testing.T) {
		tree, errs := config.NewParser(buildAppSetConfigText17328("big", 5, 52, []string{"big", "typo"})).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient err = %v", err)
		}
		if hasWarningSubstring17328(cfg, "MaxTotalPolicyRuleExpansion") {
			t.Fatalf("52x[big typo] unexpectedly warned on MaxTotalPolicyRuleExpansion: %v", cfg.Warnings)
		}
		var total uint32
		if err := walkPolicyRuleSlots(cfg, func(slot policyRuleSlot) error {
			if slot.Span != 1 {
				t.Errorf("slot %s span = %d, want 1", slot.Policy.Name, slot.Span)
			}
			total += slot.Span
			return nil
		}); err != nil {
			t.Fatalf("walkPolicyRuleSlots err = %v, want nil", err)
		}
		if total != 52 {
			t.Fatalf("52x[big typo] walker total span = %d, want 52", total)
		}
	})

	t.Run("52x_[big]_control_spans_260", func(t *testing.T) {
		tree, errs := config.NewParser(buildAppSetConfigText17328("big", 5, 52, []string{"big"})).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		cfg, err := config.CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig err = %v, want nil", err)
		}
		var total uint32
		if err := walkPolicyRuleSlots(cfg, func(slot policyRuleSlot) error {
			if slot.Span != 5 {
				t.Errorf("slot %s span = %d, want 5", slot.Policy.Name, slot.Span)
			}
			total += slot.Span
			return nil
		}); err != nil {
			t.Fatalf("walkPolicyRuleSlots err = %v, want nil", err)
		}
		if total != 260 {
			t.Fatalf("52x[big] walker total span = %d, want 260", total)
		}
	})

	// Fail-on-revert boundary at MaxTotalPolicyRuleExpansion (65536):
	// big100 has 100 apps; 656 policies * 100 = 65600 > 65536, whereas
	// 656 policies * 1 = 656 <= 65536.
	t.Run("656x_[big100 typo]_no_gate_walker_split", func(t *testing.T) {
		tree, errs := config.NewParser(buildAppSetConfigText17328("big100", 100, 656, []string{"big100", "typo"})).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient err = %v", err)
		}
		if hasWarningSubstring17328(cfg, "MaxTotalPolicyRuleExpansion") {
			t.Fatalf("commit gate diverged from walker on 656x[big100 typo]: emitted MaxTotalPolicyRuleExpansion warning: %v", cfg.Warnings)
		}
		var total uint32
		if err := walkPolicyRuleSlots(cfg, func(slot policyRuleSlot) error {
			total += slot.Span
			return nil
		}); err != nil {
			t.Fatalf("walkPolicyRuleSlots err = %v, want nil", err)
		}
		if total != 656 {
			t.Fatalf("656x[big100 typo] walker total span = %d, want 656", total)
		}
	})

	// Positive control: 656x[big100] (no typo) exceeds 65536 on BOTH commit
	// gate (strict reject + lenient warning) and dataplane walker.
	t.Run("656x_[big100]_control_both_reject", func(t *testing.T) {
		text := buildAppSetConfigText17328("big100", 100, 656, []string{"big100"})
		treeStrict, errs := config.NewParser(text).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse strict: %v", errs)
		}
		if _, err := config.CompileConfig(treeStrict); err == nil || !strings.Contains(err.Error(), "MaxTotalPolicyRuleExpansion") {
			t.Fatalf("CompileConfig(656x[big100]) err = %v, want MaxTotalPolicyRuleExpansion reject", err)
		}
		treeLenient, errs := config.NewParser(text).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse lenient: %v", errs)
		}
		cfg, err := config.CompileConfigLenient(treeLenient)
		if err != nil {
			t.Fatalf("CompileConfigLenient err = %v", err)
		}
		if !hasWarningSubstring17328(cfg, "MaxTotalPolicyRuleExpansion") {
			t.Fatalf("lenient gate missed MaxTotalPolicyRuleExpansion warning on 656x[big100]: %v", cfg.Warnings)
		}
		if err := walkPolicyRuleSlots(cfg, func(policyRuleSlot) error { return nil }); err == nil || !strings.Contains(err.Error(), "MaxTotalPolicyRuleExpansion") {
			t.Fatalf("walkPolicyRuleSlots(656x[big100]) err = %v, want MaxTotalPolicyRuleExpansion reject", err)
		}
	})
}

// #17328: PolicyQuarantineSet is the single source of truth for excluding
// quarantined zones while keeping reserved policy sentinels (junos-global,
// any, junos-host) out of the zone-pair quarantine set (#14329).
func TestPolicyQuarantineSetShared17328(t *testing.T) {
	const survivor, colliding = "zzq17760", "zzq8100"
	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		survivor:                        {},
		colliding:                       {},
		config.JunosGlobalZoneName:      {DroppedEnforcementChild: true},
		config.ReservedWildcardZoneName: {DroppedEnforcementChild: true},
		"junos-host":                    {DroppedEnforcementChild: true},
	}
	cfg.ZoneQuarantineNames = []string{survivor, colliding}

	q := config.PolicyQuarantineSet(cfg)
	if _, ok := q[colliding]; !ok {
		t.Fatalf("PolicyQuarantineSet missing colliding zone %q: %v", colliding, q)
	}
	for _, sentinel := range []string{config.JunosGlobalZoneName, config.ReservedWildcardZoneName, "junos-host"} {
		if _, ok := q[sentinel]; ok {
			t.Fatalf("PolicyQuarantineSet must exclude reserved sentinel %q (#14329): %v", sentinel, q)
		}
	}
}
