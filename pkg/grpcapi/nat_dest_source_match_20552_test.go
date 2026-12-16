package grpcapi

import (
	"context"
	"path/filepath"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestGetNATRuleStatsDestinationPopulatesSourceMatch20552 verifies that
// GetNATRuleStats populates SourceMatch via natshow.RuleMatchSource on
// destination NAT rules alongside non-zone scope fields so remote NAT rule
// views show enforced DNAT source-address restrictions (#20552).
func TestGetNATRuleStatsDestinationPopulatesSourceMatch20552(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(`set routing-instances blue instance-type virtual-router
set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24
set security nat destination pool web address 10.1.0.50/32
set security nat destination rule-set rs-dnat from interface ge-0/0/1.0
set security nat destination rule-set rs-dnat rule r-scoped match source-address 198.51.100.0/24
set security nat destination rule-set rs-dnat rule r-scoped match destination-address 203.0.113.10/32
set security nat destination rule-set rs-dnat rule r-scoped then destination-nat pool web
set security nat destination rule-set rs-dnat rule r-any match destination-address 203.0.113.11/32
set security nat destination rule-set rs-dnat rule r-any then destination-nat pool web`); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	s := &Server{store: store}
	resp, err := s.GetNATRuleStats(context.Background(), &pb.GetNATRuleStatsRequest{NatType: "destination"})
	if err != nil {
		t.Fatalf("GetNATRuleStats(destination) error = %v", err)
	}
	if len(resp.Rules) != 2 {
		t.Fatalf("len(Rules) = %d, want 2", len(resp.Rules))
	}

	byName := make(map[string]*pb.NATRuleStats, len(resp.Rules))
	for _, r := range resp.Rules {
		byName[r.RuleName] = r
	}

	scoped := byName["r-scoped"]
	if scoped == nil {
		t.Fatalf("missing r-scoped in response: %+v", resp.Rules)
	}
	if scoped.SourceMatch != "198.51.100.0/24" {
		t.Errorf("r-scoped SourceMatch = %q, want %q", scoped.SourceMatch, "198.51.100.0/24")
	}
	if scoped.FromInterface != "ge-0/0/1.0" {
		t.Errorf("r-scoped FromInterface = %q, want %q", scoped.FromInterface, "ge-0/0/1.0")
	}

	anyRule := byName["r-any"]
	if anyRule == nil {
		t.Fatalf("missing r-any in response: %+v", resp.Rules)
	}
	if anyRule.SourceMatch != "0.0.0.0/0" {
		t.Errorf("r-any SourceMatch = %q, want %q", anyRule.SourceMatch, "0.0.0.0/0")
	}
}
