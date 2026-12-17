package grpcapi

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

type countingNATVerdictDP20774 struct {
	dataplane.DataPlane
	calls       atomic.Int32
	unavailable bool
}

func (d *countingNATVerdictDP20774) IsLoaded() bool { return false }

func (d *countingNATVerdictDP20774) AppliedNATSnapshotVerdicts() dpuserspace.AppliedNATSnapshotVerdicts {
	n := d.calls.Add(1)
	if d.unavailable {
		return dpuserspace.AppliedNATSnapshotVerdicts{}
	}
	// Alternate generations across consecutive calls so any RPC that reads
	// verdicts per row would produce torn/inconsistent rule or pool verdicts.
	if n%2 == 1 {
		return dpuserspace.AppliedNATSnapshotVerdicts{
			Available: true,
			SourceNATPools: map[string]string{
				"p1": "runtime-pool-quarantine-gen1",
				"p2": "runtime-pool-quarantine-gen1",
			},
			SourceNATRuleVerdicts: map[dpuserspace.SourceNATRuleKey]string{
				{RuleSet: "rs1", Rule: "r1"}: "runtime-rule-disarm-gen1",
				{RuleSet: "rs1", Rule: "r2"}: "runtime-rule-disarm-gen1",
			},
		}
	}
	return dpuserspace.AppliedNATSnapshotVerdicts{
		Available: true,
		SourceNATPools: map[string]string{
			"p1": "runtime-pool-quarantine-gen2",
			"p2": "runtime-pool-quarantine-gen2",
		},
		SourceNATRuleVerdicts: map[dpuserspace.SourceNATRuleKey]string{
			{RuleSet: "rs1", Rule: "r1"}: "runtime-rule-disarm-gen2",
			{RuleSet: "rs1", Rule: "r2"}: "runtime-rule-disarm-gen2",
		},
	}
}

func TestGRPCNATSourceReadsAppliedVerdictsOncePerRPC20774(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"set interfaces lo unit 0",
		"set security zones security-zone trust interfaces lo.0",
		"set security zones security-zone untrust",
		"set security nat source pool p1 address 198.51.100.10/32",
		"set security nat source pool p2 address 198.51.100.11/32",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 10.0.1.0/24",
		"set security nat source rule-set rs1 rule r1 then source-nat pool p1",
		"set security nat source rule-set rs1 rule r2 match source-address 10.0.2.0/24",
		"set security nat source rule-set rs1 rule r2 then source-nat pool p2",
	} {
		if _, err := store.LoadSet(cmd); err != nil {
			t.Fatalf("LoadSet(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	dp := &countingNATVerdictDP20774{}
	srv := &Server{store: store, dp: dp}

	// 1. GetNATSource reads verdicts exactly once across both rules.
	dp.calls.Store(0)
	srcResp, err := srv.GetNATSource(context.Background(), &pb.GetNATSourceRequest{})
	if err != nil {
		t.Fatalf("GetNATSource: %v", err)
	}
	if got := dp.calls.Load(); got != 1 {
		t.Fatalf("GetNATSource called AppliedNATSnapshotVerdicts %d times, want 1", got)
	}
	if len(srcResp.Rules) != 2 {
		t.Fatalf("GetNATSource returned %d rules, want 2", len(srcResp.Rules))
	}
	if srcResp.Rules[0].NotInstalledReason != srcResp.Rules[1].NotInstalledReason || !srcResp.Rules[0].NotInstalled {
		t.Fatalf("GetNATSource rules had inconsistent verdicts: %+v vs %+v", srcResp.Rules[0], srcResp.Rules[1])
	}

	// 2. GetNATPoolStats reads verdicts exactly once across both pools.
	dp.calls.Store(0)
	poolResp, err := srv.GetNATPoolStats(context.Background(), &pb.GetNATPoolStatsRequest{})
	if err != nil {
		t.Fatalf("GetNATPoolStats: %v", err)
	}
	if got := dp.calls.Load(); got != 1 {
		t.Fatalf("GetNATPoolStats called AppliedNATSnapshotVerdicts %d times, want 1", got)
	}
	if len(poolResp.Pools) != 2 {
		t.Fatalf("GetNATPoolStats returned %d pools, want 2", len(poolResp.Pools))
	}
	if poolResp.Pools[0].NotInstalledReason != poolResp.Pools[1].NotInstalledReason || !poolResp.Pools[0].NotInstalled {
		t.Fatalf("GetNATPoolStats pools had inconsistent verdicts: %+v vs %+v", poolResp.Pools[0], poolResp.Pools[1])
	}

	// 3. GetNATRuleStats (source) reads verdicts exactly once across both rules.
	dp.calls.Store(0)
	ruleResp, err := srv.GetNATRuleStats(context.Background(), &pb.GetNATRuleStatsRequest{NatType: "source"})
	if err != nil {
		t.Fatalf("GetNATRuleStats: %v", err)
	}
	if got := dp.calls.Load(); got != 1 {
		t.Fatalf("GetNATRuleStats called AppliedNATSnapshotVerdicts %d times, want 1", got)
	}
	if len(ruleResp.Rules) != 2 {
		t.Fatalf("GetNATRuleStats returned %d rules, want 2", len(ruleResp.Rules))
	}
	if ruleResp.Rules[0].NotInstalledReason != ruleResp.Rules[1].NotInstalledReason || !ruleResp.Rules[0].NotInstalled {
		t.Fatalf("GetNATRuleStats rules had inconsistent verdicts: %+v vs %+v", ruleResp.Rules[0], ruleResp.Rules[1])
	}

	// 4. Control: unavailable runtime verdicts fall back cleanly to config-only verdicts.
	dp.unavailable = true
	dp.calls.Store(0)
	fallbackResp, err := srv.GetNATSource(context.Background(), &pb.GetNATSourceRequest{})
	if err != nil {
		t.Fatalf("GetNATSource fallback: %v", err)
	}
	if got := dp.calls.Load(); got != 1 {
		t.Fatalf("GetNATSource fallback calls = %d, want 1", got)
	}
	for _, r := range fallbackResp.Rules {
		if r.NotInstalled {
			t.Fatalf("config-valid rule marked NotInstalled under unavailable runtime verdicts: %+v", r)
		}
	}
}
