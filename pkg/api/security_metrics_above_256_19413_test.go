package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type loadedUserspaceAPIDP19413 struct {
	*dpuserspace.LegacyDataPlaneAdapter
}

func (d *loadedUserspaceAPIDP19413) IsLoaded() bool { return true }

type fallbackUserspaceAPIDP19413 struct {
	*dataplane.Manager
	mgr *dpuserspace.Manager
}

func (d *fallbackUserspaceAPIDP19413) IsLoaded() bool { return true }

func (d *fallbackUserspaceAPIDP19413) ReadPolicyCounters(id uint32) (dataplane.CounterValue, error) {
	return d.mgr.ReadPolicyCounters(id)
}

func buildAbove256APIFixture(t *testing.T) (*configstore.Store, apiRuntimeDataPlane, apiRuntimeDataPlane) {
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

	bulkDP := &loadedUserspaceAPIDP19413{LegacyDataPlaneAdapter: dpuserspace.NewLegacyDataPlaneAdapter(mgr)}
	fallbackDP := &fallbackUserspaceAPIDP19413{Manager: dataplane.New(), mgr: mgr}
	return store, bulkDP, fallbackDP
}

// Test19413_RESTAndPrometheusNoCounterCollisionAbove256 verifies that both
// REST /api/v1/security/policies and Prometheus xpf_policy_hits_total attribute
// exact per-rule counters across sets with >256 policies (rule-256 vs
// next-set-rule vs global g0/g256) on both bulk and single-read fallback paths.
//
// Fail-on-revert: restoring policySetID*256+sliceIndex aliases rule-256 onto
// next-set-rule (100001 instead of 256001) and drops g256 on fallback -> RED.
func Test19413_RESTAndPrometheusNoCounterCollisionAbove256(t *testing.T) {
	store, bulkDP, fallbackDP := buildAbove256APIFixture(t)

	for _, tc := range []struct {
		mode string
		dp   apiRuntimeDataPlane
	}{
		{"bulk", bulkDP},
		{"fallback", fallbackDP},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			// 1. REST inventory
			s := &Server{store: store, dp: tc.dp}
			rr := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/api/v1/security/policies", nil)
			s.policiesHandler(rr, req)
			if rr.Code != 200 {
				t.Fatalf("GET /api/v1/security/policies status = %d; body: %s", rr.Code, rr.Body.String())
			}
			var resp struct {
				Success bool         `json:"success"`
				Data    []PolicyInfo `json:"data"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal REST response: %v", err)
			}
			gotREST := make(map[string]dataplane.CounterValue)
			for _, pi := range resp.Data {
				for _, r := range pi.Rules {
					gotREST[r.RuleID] = dataplane.CounterValue{Packets: r.HitPackets, Bytes: r.HitBytes}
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
				if got := gotREST[want.ruleID]; got != want.val {
					t.Fatalf("REST[%s] = %+v, want %+v", want.ruleID, got, want.val)
				}
			}

			// 2. Prometheus policy hits
			c := &xpfCollector{deps: collectorDeps{store: store}}
			c.initPolicyDescriptors()
			c.policyHitsTotal = prometheus.NewDesc(
				"xpf_policy_hits_total", "policy hits",
				[]string{"from_zone", "to_zone", "policy_name"}, nil)
			ch := make(chan prometheus.Metric, 600)
			c.collectPolicyCounters(ch, tc.dp)
			close(ch)

			gotProm := make(map[string]float64)
			for m := range ch {
				if descFQName(m.Desc().String()) != "xpf_policy_hits_total" {
					continue
				}
				var pbm dto.Metric
				if err := m.Write(&pbm); err != nil {
					t.Fatalf("metric.Write: %v", err)
				}
				var from, to, name string
				for _, lp := range pbm.Label {
					switch lp.GetName() {
					case "from_zone":
						from = lp.GetValue()
					case "to_zone":
						to = lp.GetValue()
					case "policy_name":
						name = lp.GetValue()
					}
				}
				gotProm[from+"->"+to+"/"+name] = pbm.GetCounter().GetValue()
			}
			for _, want := range []struct {
				key  string
				pkts float64
			}{
				{"lan->wan/rule-256", 256001},
				{"dmz->wan/next-set-rule", 100001},
				{"*->*/g0", 200001},
				{"*->*/g256", 225601},
				{"-->-/" + dataplane.DefaultPolicyName, 999001},
			} {
				got, ok := gotProm[want.key]
				if !ok || got != want.pkts {
					t.Fatalf("Prometheus[%s] = (%v, %v), want (%v, true)", want.key, got, ok, want.pkts)
				}
			}
		})
	}
}
