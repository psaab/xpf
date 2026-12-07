package grpcapi

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

type loadedUserspaceGRPCDP19413 struct {
	*dpuserspace.LegacyDataPlaneAdapter
}

func (d *loadedUserspaceGRPCDP19413) IsLoaded() bool { return true }

type fallbackUserspaceGRPCDP19413 struct {
	*dataplane.Manager
	mgr *dpuserspace.Manager
}

func (d *fallbackUserspaceGRPCDP19413) IsLoaded() bool { return true }

func (d *fallbackUserspaceGRPCDP19413) ReadPolicyCounters(id uint32) (dataplane.CounterValue, error) {
	return d.mgr.ReadPolicyCounters(id)
}

func buildAbove256GRPCServers(t *testing.T) (*Server, *Server) {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
security {
    policy-stats {
        system-wide enable;
    }
    zones {
        security-zone lan;
        security-zone dmz;
        security-zone wan;
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	cfg := store.ActiveConfig()

	first := make([]*config.Policy, 0, 257)
	counters := make([]dpuserspace.PolicyRuleCounterStatus, 0, 257+1+257+1)
	for i := 0; i < 257; i++ {
		name := fmt.Sprintf("rule-%d", i)
		first = append(first, &config.Policy{
			Name:   name,
			Match:  config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}},
			Action: config.PolicyPermit,
		})
		pkts := uint64(i + 1)
		if i == 256 {
			pkts = 256001
		}
		counters = append(counters, dpuserspace.PolicyRuleCounterStatus{
			RuleID:  dpuserspace.StablePolicyRuleID("lan", "wan", name),
			Packets: pkts,
			Bytes:   pkts * 10,
		})
	}
	globals := make([]*config.Policy, 0, 257)
	for i := 0; i < 257; i++ {
		name := fmt.Sprintf("g%d", i)
		globals = append(globals, &config.Policy{
			Name:   name,
			Match:  config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}},
			Action: config.PolicyPermit,
		})
		pkts := uint64(200000 + i + 1)
		if i == 256 {
			pkts = 225601
		}
		counters = append(counters, dpuserspace.PolicyRuleCounterStatus{
			RuleID:  dpuserspace.StablePolicyRuleID("junos-global", "junos-global", name),
			Packets: pkts,
			Bytes:   pkts * 10,
		})
	}
	counters = append(counters,
		dpuserspace.PolicyRuleCounterStatus{
			RuleID:  dpuserspace.StablePolicyRuleID("dmz", "wan", "next-set-rule"),
			Packets: 100001,
			Bytes:   1000010,
		},
		dpuserspace.PolicyRuleCounterStatus{
			RuleID:  dataplane.DefaultPolicyName,
			Packets: 999001,
			Bytes:   9990010,
		},
	)

	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "lan", ToZone: "wan", Policies: first},
		{FromZone: "dmz", ToZone: "wan", Policies: []*config.Policy{{
			Name:   "next-set-rule",
			Match:  config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}},
			Action: config.PolicyPermit,
		}}},
	}
	cfg.Security.GlobalPolicies = globals

	mgr := dpuserspace.New()
	mgr.SeedPolicyCountersStateForTest(cfg, counters)

	bulkSrv := &Server{
		store: store,
		dp:    &loadedUserspaceGRPCDP19413{LegacyDataPlaneAdapter: dpuserspace.NewLegacyDataPlaneAdapter(mgr)},
	}
	fallbackSrv := &Server{
		store: store,
		dp:    &fallbackUserspaceGRPCDP19413{Manager: dataplane.New(), mgr: mgr},
	}
	return bulkSrv, fallbackSrv
}

func grpcPolicyDetailBlock19413(out, policyName string) string {
	lines := strings.Split(out, "\n")
	start := -1
	needle := "  Policy: " + policyName + ","
	for i, line := range lines {
		if strings.HasPrefix(line, needle) {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "  Policy: ") || strings.HasPrefix(lines[i], "Policy: ") || strings.HasPrefix(lines[i], "Global policies:") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// Test19413_GRPCPoliciesNoCounterCollisionAbove256 verifies that gRPC
// ShowText(policies-hit-count), ShowText(policies-detail), and structured
// GetPolicies attribute exact per-rule counters across sets with >256 rules
// (rule-256 vs next-set-rule vs global g0/g256) on both bulk and fallback paths.
//
// Fail-on-revert: restoring policySetID*256+sliceIndex aliases rule-256 onto
// next-set-rule (100001 instead of 256001) and drops g256 on fallback -> RED.
func Test19413_GRPCPoliciesNoCounterCollisionAbove256(t *testing.T) {
	bulkSrv, fallbackSrv := buildAbove256GRPCServers(t)

	for _, tc := range []struct {
		mode string
		srv  *Server
	}{
		{"bulk", bulkSrv},
		{"fallback", fallbackSrv},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			hitResp, err := tc.srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "policies-hit-count"})
			if err != nil {
				t.Fatalf("ShowText(policies-hit-count): %v", err)
			}
			hit := hitResp.GetOutput()
			for _, want := range []struct {
				name  string
				pkts  string
				bytes string
			}{
				{"rule-256", "256001", "2560010"},
				{"next-set-rule", "100001", "1000010"},
				{"g0", "200001", "2000010"},
				{"g256", "225601", "2256010"},
				{dataplane.DefaultPolicyName, "999001", "9990010"},
			} {
				var row string
				for _, line := range strings.Split(hit, "\n") {
					if strings.Contains(line, " "+want.name+" ") {
						row = line
						break
					}
				}
				if row == "" || !strings.Contains(row, want.pkts) || !strings.Contains(row, want.bytes) {
					t.Fatalf("hit-count %s row = %q, want %s/%s", want.name, row, want.pkts, want.bytes)
				}
			}

			detailResp, err := tc.srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "policies-detail"})
			if err != nil {
				t.Fatalf("ShowText(policies-detail): %v", err)
			}
			detail := detailResp.GetOutput()
			for _, want := range []struct {
				name  string
				stats string
			}{
				{"rule-256", "256001 packets, 2560010 bytes"},
				{"next-set-rule", "100001 packets, 1000010 bytes"},
				{"g0", "200001 packets, 2000010 bytes"},
				{"g256", "225601 packets, 2256010 bytes"},
			} {
				block := grpcPolicyDetailBlock19413(detail, want.name)
				if !strings.Contains(block, want.stats) {
					t.Fatalf("detail %s block missing %q:\n%s", want.name, want.stats, block)
				}
			}

			resp, err := tc.srv.GetPolicies(context.Background(), &pb.GetPoliciesRequest{})
			if err != nil {
				t.Fatalf("GetPolicies: %v", err)
			}
			gotByRule := make(map[string]dataplane.CounterValue)
			for _, pi := range resp.GetPolicies() {
				for _, r := range pi.GetRules() {
					gotByRule[r.GetRuleId()] = dataplane.CounterValue{
						Packets: r.GetHitPackets(),
						Bytes:   r.GetHitBytes(),
					}
				}
			}
			for _, want := range []struct {
				ruleID string
				val    dataplane.CounterValue
			}{
				{"lan->wan/rule-256", dataplane.CounterValue{Packets: 256001, Bytes: 2560010}},
				{"dmz->wan/next-set-rule", dataplane.CounterValue{Packets: 100001, Bytes: 1000010}},
				{"junos-global->junos-global/g0", dataplane.CounterValue{Packets: 200001, Bytes: 2000010}},
				{"junos-global->junos-global/g256", dataplane.CounterValue{Packets: 225601, Bytes: 2256010}},
				{dataplane.DefaultPolicyName, dataplane.CounterValue{Packets: 999001, Bytes: 9990010}},
			} {
				if got := gotByRule[want.ruleID]; got != want.val {
					t.Fatalf("GetPolicies[%s] = %+v, want %+v", want.ruleID, got, want.val)
				}
			}
		})
	}
}
