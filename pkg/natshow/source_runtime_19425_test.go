package natshow

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// #19425: when two source-NAT rule-sets share a bare rule name ("r1") and
// only one is quarantined at runtime, RenderSourceRuleDetailWithRuntime must
// annotate and suppress hits ONLY for the quarantined (rule-set, rule) pair.

func twoRuleSetsSameRuleCfg19425() *config.Config {
	cfg := &config.Config{}
	cfg.Security.NAT.SourcePools = map[string]*config.NATPool{
		"p-bad":  {Name: "p-bad", Addresses: []string{"172.16.80.8"}},
		"p-good": {Name: "p-good", Addresses: []string{"198.51.100.7"}},
	}
	cfg.Security.NAT.Source = []*config.NATRuleSet{
		{
			Name: "rs-a", FromZone: "trust", ToZone: "untrust",
			Rules: []*config.NATRule{{
				Name: "r1",
				Then: config.NATThen{PoolName: "p-bad"},
			}},
		},
		{
			Name: "rs-b", FromZone: "dmz", ToZone: "untrust",
			Rules: []*config.NATRule{{
				Name: "r1",
				Then: config.NATThen{PoolName: "p-good"},
			}},
		},
	}
	return cfg
}

func TestRenderSourceRuleDetailRuleSetQualifiedRuntime19425(t *testing.T) {
	cfg := twoRuleSetsSameRuleCfg19425()
	var b strings.Builder
	RenderSourceRuleDetailWithRuntime(context.Background(), &b, cfg, nil, nil, RuntimeVerdicts{
		SourceRuleRuntimeKey("rs-a", "r1"): "iface_snat_egress_overlap",
	})
	out := b.String()
	parts := strings.Split(out, "Rule-set: rs-b")
	if len(parts) != 2 {
		t.Fatalf("expected both rs-a and rs-b sections:\n%s", out)
	}
	rsASection, rsBSection := parts[0], parts[1]
	if !strings.Contains(rsASection, "NOT INSTALLED") || !strings.Contains(rsASection, "interface") {
		t.Errorf("quarantined rs-a/r1 missing NOT INSTALLED banner:\n%s", rsASection)
	}
	if strings.Contains(rsBSection, "NOT INSTALLED") {
		t.Errorf("healthy sibling rs-b/r1 falsely annotated NOT INSTALLED:\n%s", rsBSection)
	}

	// Empty rule-set qualified key must NOT bleed onto rs-b/r1.
	rvEmpty := RuntimeVerdicts{SourceRuleRuntimeKey("", "r1"): "iface_snat_egress_overlap"}
	if got := rvEmpty.SourceRuleReason("", "r1"); got != "iface_snat_egress_overlap" {
		t.Errorf("SourceRuleReason(\"\", r1) = %q, want overlap", got)
	}
	if got := rvEmpty.SourceRuleReason("rs-b", "r1"); got != "" {
		t.Errorf("empty rule-set key bled onto rs-b/r1: %q", got)
	}

	// Mixed map containing BOTH a qualified key and a bare key: presence of
	// any qualified key disables bare fallback so rs-b/r1 stays armed while
	// rs-a/r1 still resolves. Bare-only map keeps legacy fallback.
	rvMixed := RuntimeVerdicts{
		SourceRuleRuntimeKey("rs-a", "r1"): "iface_snat_egress_overlap",
		"r1":                               "iface_snat_egress_overlap",
	}
	if got := rvMixed.SourceRuleReason("rs-a", "r1"); got != "iface_snat_egress_overlap" {
		t.Errorf("mixed SourceRuleReason(rs-a, r1) = %q, want overlap", got)
	}
	if got := rvMixed.SourceRuleReason("rs-b", "r1"); got != "" {
		t.Errorf("mixed map fell back to bare key for rs-b/r1: %q", got)
	}
	rvLegacy := RuntimeVerdicts{"r1": "iface_snat_egress_overlap"}
	if got := rvLegacy.SourceRuleReason("rs-b", "r1"); got != "iface_snat_egress_overlap" {
		t.Errorf("bare-only legacy fallback SourceRuleReason(rs-b, r1) = %q, want overlap", got)
	}

	// Suppresses Translation hits ONLY for rs-a/r1 when dataplane is armed.
	var bHits strings.Builder
	cr := &dataplane.ApplyResult{
		NATCounterIDs: map[string]uint32{
			dataplane.NATCounterKey(dataplane.NATCounterTypeSource, "rs-a", "r1"): 1,
			dataplane.NATCounterKey(dataplane.NATCounterTypeSource, "rs-b", "r1"): 2,
		},
	}
	dp := &stubNATShowReader19425{counters: map[uint32]dataplane.CounterValue{
		1: {Packets: 11, Bytes: 1100},
		2: {Packets: 22, Bytes: 2200},
	}}
	RenderSourceRuleDetailWithRuntime(context.Background(), &bHits, cfg, dp, func() *dataplane.ApplyResult { return cr }, RuntimeVerdicts{
		SourceRuleRuntimeKey("rs-a", "r1"): "iface_snat_egress_overlap",
	})
	hitParts := strings.Split(bHits.String(), "Rule-set: rs-b")
	if len(hitParts) != 2 {
		t.Fatalf("expected both rs-a and rs-b sections:\n%s", bHits.String())
	}
	if strings.Contains(hitParts[0], "Translation hits:") {
		t.Errorf("quarantined rs-a/r1 must suppress Translation hits:\n%s", hitParts[0])
	}
	if !strings.Contains(hitParts[1], "Translation hits:        22 packets  2200 bytes") {
		t.Errorf("healthy sibling rs-b/r1 lost Translation hits:\n%s", hitParts[1])
	}

	// Interface-mode rule (PoolName == "") named "r1" under a bare legacy
	// RuntimeVerdicts{"r1": ...} must still print Translation hits and no
	// NOT INSTALLED banner (runtimeDisarmed requires rule.Then.PoolName != "").
	ifaceCfg := &config.Config{}
	ifaceCfg.Security.NAT.Source = []*config.NATRuleSet{{
		Name: "rs-iface", FromZone: "trust", ToZone: "untrust",
		Rules: []*config.NATRule{{
			Name: "r1",
			Then: config.NATThen{Interface: true},
		}},
	}}
	crIface := &dataplane.ApplyResult{
		NATCounterIDs: map[string]uint32{
			dataplane.NATCounterKey(dataplane.NATCounterTypeSource, "rs-iface", "r1"): 7,
		},
	}
	dpIface := &stubNATShowReader19425{counters: map[uint32]dataplane.CounterValue{
		7: {Packets: 33, Bytes: 3300},
	}}
	var bIface strings.Builder
	RenderSourceRuleDetailWithRuntime(context.Background(), &bIface, ifaceCfg, dpIface,
		func() *dataplane.ApplyResult { return crIface },
		RuntimeVerdicts{"r1": "iface_snat_egress_overlap"})
	if strings.Contains(bIface.String(), "NOT INSTALLED") {
		t.Errorf("interface-mode rule r1 falsely annotated NOT INSTALLED:\n%s", bIface.String())
	}
	if !strings.Contains(bIface.String(), "Translation hits:        33 packets  3300 bytes") {
		t.Errorf("interface-mode rule r1 lost Translation hits under bare runtime map:\n%s", bIface.String())
	}
}

type stubNATShowReader19425 struct {
	counters map[uint32]dataplane.CounterValue
}

func (s *stubNATShowReader19425) IsLoaded() bool { return true }
func (s *stubNATShowReader19425) IterateSessions(func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	return nil
}
func (s *stubNATShowReader19425) IterateSessionsV6(func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	return nil
}
func (s *stubNATShowReader19425) ReadNATRuleCounter(id uint32) (dataplane.CounterValue, error) {
	return s.counters[id], nil
}
func (s *stubNATShowReader19425) GetPersistentNAT() *dataplane.PersistentNATTable { return nil }
