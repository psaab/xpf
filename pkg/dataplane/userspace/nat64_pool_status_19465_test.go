package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19465: buildNAT64Snapshots must stamp PoolName from rs.SourcePool so the
// helper can export each NAT64 prefix's PortAllocator status under that pool
// name, and AppliedNATView must surface those NAT64 pool rows coherently for
// pkg/natpoolalarm.
func TestBuildNAT64SnapshotsStampsPoolName19465(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.NAT.SourcePools = map[string]*config.NATPool{
		"p64": {
			Name:      "p64",
			Addresses: []string{"198.51.100.1/32"},
			PortLow:   2000,
			PortHigh:  3000,
		},
	}
	cfg.Security.NAT.NAT64 = []*config.NAT64RuleSet{
		{Name: "rs64", Prefix: "64:ff9b::/96", SourcePool: "p64"},
		{Name: "rs64-nopool", Prefix: "64:ff9b:1::/96", SourcePool: ""},
	}
	snaps := buildNAT64Snapshots(cfg)
	if len(snaps) != 2 {
		t.Fatalf("expected 2 NAT64 snapshots, got %d", len(snaps))
	}
	if snaps[0].PoolName != "p64" {
		t.Fatalf("snaps[0].PoolName = %q, want %q", snaps[0].PoolName, "p64")
	}
	if snaps[1].PoolName != "" {
		t.Fatalf("snaps[1].PoolName = %q, want empty for rule-set without source-pool", snaps[1].PoolName)
	}
}

// #19465: AppliedNATView surfaces NAT64-only pool status rows published by the
// helper in ProcessStatus.SourceNATPools alongside the applied NAT64 config.
func TestAppliedNATViewSurfacesNAT64PoolStatus19465(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.NAT.PoolUtilizationAlarm = &config.PoolUtilizationAlarmConfig{
		RaiseThreshold: 80,
		ClearThreshold: 70,
	}
	cfg.Security.NAT.SourcePools = map[string]*config.NATPool{
		"p64": {Name: "p64", Addresses: []string{"198.51.100.1/32"}, PortLow: 2000, PortHigh: 2099},
	}
	cfg.Security.NAT.NAT64 = []*config.NAT64RuleSet{
		{Name: "rs64", Prefix: "64:ff9b::/96", SourcePool: "p64"},
	}

	m := New()
	m.proc = selfProc(t)
	m.lastSnapshot = &ConfigSnapshot{Config: cfg, Generation: 7}
	m.markAppliedSnapshotLocked()
	m.lastStatus = ProcessStatus{
		LastSnapshotGeneration: 7,
		SourceNATPools: []SourceNATPoolStatus{
			{
				RuleName:        "rs64",
				PoolName:        "p64",
				AddressCount:    1,
				PortLow:         2000,
				PortHigh:        2099,
				UsedPorts:       85,
				LiveFlows:       85,
				MaxTrackedFlows: 100,
				ExhaustionTotal: 4,
				AllocatorID:     42,
			},
		},
	}
	m.lastStatusSeq = 11
	m.procGen = 3

	v := m.AppliedNATView()
	if !v.Available || !v.HelperCoherent {
		t.Fatalf("expected Available=true HelperCoherent=true, got %+v", v)
	}
	if v.Config != cfg {
		t.Fatal("AppliedNATView.Config did not match applied NAT64 config")
	}
	got, ok := v.Pools["p64"]
	if !ok {
		t.Fatalf("AppliedNATView.Pools missing NAT64 pool p64: %+v", v.Pools)
	}
	if got.AddressCount != 1 || got.PortLow != 2000 || got.PortHigh != 2099 ||
		got.UsedPorts != 85 || got.LiveFlows != 85 || got.MaxTrackedFlows != 100 ||
		got.ExhaustionTotal != 4 || got.AllocatorID != 42 {
		t.Fatalf("unexpected NAT64 AppliedNATPoolStatus: %+v", got)
	}
	if v.StatusSequence != 11 || v.ProcGen != 3 {
		t.Fatalf("unexpected freshness/incarnation metadata: seq=%d procGen=%d", v.StatusSequence, v.ProcGen)
	}
}

// #19465: AppliedNATSnapshotVerdicts folds quarantined NAT64 snapshot rows
// carrying PoolName into SourceNATPools so CLI/REST/gRPC/Prometheus show
// surfaces report quarantined NAT64-only pools as unusable, while a usable
// sibling row keeps the pool armed.
func TestAppliedNATSnapshotVerdictsFoldsNAT64PoolName19465(t *testing.T) {
	snap := &ConfigSnapshot{
		Generation: 5,
		NAT64: []NAT64RuleSnapshot{
			{
				Name:               "rs64-quarantined",
				PoolName:           "p64-bad",
				PoolUnusable:       true,
				PoolUnusableReason: poolUnusableReasonIfaceOverlap,
			},
			{
				Name:               "rs64-mixed-bad",
				PoolName:           "p64-mixed",
				PoolUnusable:       true,
				PoolUnusableReason: poolUnusableReasonIfaceOverlap,
			},
			{
				Name:     "rs64-mixed-good",
				PoolName: "p64-mixed",
			},
			{
				Name:     "rs64-clean",
				PoolName: "p64-clean",
			},
		},
	}
	v := verdictsManager16547(t, snap).AppliedNATSnapshotVerdicts()
	if !v.Available {
		t.Fatal("expected verdicts available")
	}
	if got := v.NAT64Rules["rs64-quarantined"]; got != poolUnusableReasonIfaceOverlap {
		t.Fatalf("NAT64Rules[rs64-quarantined] = %q, want %q", got, poolUnusableReasonIfaceOverlap)
	}
	if got := v.SourceNATPools["p64-bad"]; got != poolUnusableReasonIfaceOverlap {
		t.Fatalf("SourceNATPools[p64-bad] = %q, want %q", got, poolUnusableReasonIfaceOverlap)
	}
	if _, ok := v.SourceNATPools["p64-mixed"]; ok {
		t.Fatal("p64-mixed has a usable NAT64 sibling row and must stay armed")
	}
	if _, ok := v.SourceNATPools["p64-clean"]; ok {
		t.Fatal("clean NAT64 pool must not appear in SourceNATPools")
	}
}
