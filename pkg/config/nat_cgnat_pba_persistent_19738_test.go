package config

import (
	"strings"
	"testing"
)

func TestSourceNATRulePersistentNATRejectsPBAPoolStrictAndTolerant19738(t *testing.T) {
	// Rule-level persistent-nat referencing a PBA pool MUST be rejected at strict commit.
	ruleLevelLines := []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source pool pba-pool address 203.0.113.10/32",
		"set security nat source pool pba-pool port block-allocation block-size 64",
		"set security nat source pool pba-pool port block-allocation maximum-blocks-per-host 2",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 100.64.0.0/16",
		"set security nat source rule-set rs1 rule r1 then source-nat pool pba-pool persistent-nat permit any-remote-host",
	}
	tree := buildTree(t, ruleLevelLines)
	if _, err := CompileConfig(tree); err == nil {
		t.Fatal("CompileConfig accepted rule-level persistent-nat on PBA pool; want mutual-exclusion error")
	} else if !strings.Contains(err.Error(), "block-allocation") || !strings.Contains(err.Error(), "persistent-nat") {
		t.Fatalf("unexpected strict error: %v", err)
	}

	// Tolerant load MUST NOT allow the conflicting rule-level tail to bypass PBA.
	tolCfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient failed: %v", err)
	}
	rule := tolCfg.Security.NAT.Source[0].Rules[0]
	if eff, ok := rule.EffectivePersistentNAT(tolCfg); ok || eff != nil {
		t.Fatalf("EffectivePersistentNAT on lenient PBA rule = (%+v, %v), want (nil, false)", eff, ok)
	}

	// Pool-level persistent-nat + PBA remains rejected at strict commit.
	poolLevelLines := []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source pool pba-pool address 203.0.113.10/32",
		"set security nat source pool pba-pool port block-allocation block-size 64",
		"set security nat source pool pba-pool port block-allocation maximum-blocks-per-host 2",
		"set security nat source pool pba-pool persistent-nat permit any-remote-host",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 100.64.0.0/16",
		"set security nat source rule-set rs1 rule r1 then source-nat pool pba-pool",
	}
	if _, err := CompileConfig(buildTree(t, poolLevelLines)); err == nil {
		t.Fatal("CompileConfig accepted pool-level persistent-nat on PBA pool; want error")
	}

	// Non-persistent control referencing the PBA pool compiles strictly clean.
	controlLines := []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source pool pba-pool address 203.0.113.10/32",
		"set security nat source pool pba-pool port block-allocation block-size 64",
		"set security nat source pool pba-pool port block-allocation maximum-blocks-per-host 2",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 100.64.0.0/16",
		"set security nat source rule-set rs1 rule r1 then source-nat pool pba-pool",
	}
	ctrlCfg, err := CompileConfig(buildTree(t, controlLines))
	if err != nil {
		t.Fatalf("control PBA config rejected: %v", err)
	}
	if ctrlCfg.Security.NAT.SourcePools["pba-pool"].BlockAllocation == nil {
		t.Fatal("control PBA pool lost BlockAllocation")
	}
}
