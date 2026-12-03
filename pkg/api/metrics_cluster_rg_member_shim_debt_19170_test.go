package api

import (
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

func gatherPedantic19170(t *testing.T, c *xpfCollector) []*dto.MetricFamily {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatalf("register collector: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("pedantic Gather() failed: %v", err)
	}
	return mfs
}

func memberShimDebtSamples19170(t *testing.T, mfs []*dto.MetricFamily) map[string]float64 {
	t.Helper()
	out := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "xpf_cluster_rg_member_shim_debt" {
			continue
		}
		if mf.GetType() != dto.MetricType_GAUGE {
			t.Fatalf("xpf_cluster_rg_member_shim_debt type = %v, want GAUGE", mf.GetType())
		}
		for _, m := range mf.GetMetric() {
			var rg string
			for _, l := range m.GetLabel() {
				if l.GetName() == "rg" {
					rg = l.GetValue()
				}
			}
			if rg == "" {
				t.Fatalf("xpf_cluster_rg_member_shim_debt sample missing rg label: %v", m)
			}
			out[rg] = m.GetGauge().GetValue()
		}
	}
	return out
}

func newClusterManager19170() *cluster.Manager {
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(&config.ClusterConfig{
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	return cm
}

// #19170: xpf_cluster_rg_member_shim_debt{rg} exports 0 for every configured RG
// without member-shim debt, 1 for an RG carrying cluster.RethMemberShimMonitorIface
// debt (leaving other RGs at 0 even if they carry unrelated monitor failures
// that lower RG weight), and clears back to 0 when the debt clears. Emitted
// before the dataplane gate (dp == nil).
func TestClusterRGMemberShimDebtMetric19170(t *testing.T) {
	cm := newClusterManager19170()
	srv := NewServer(Config{
		ClusterRGMonitorFailuresFn: cm.MonitorFailuresByGroup,
	})
	if srv.clusterRGMonitorFailuresFn == nil {
		t.Fatal("NewServer dropped Config.ClusterRGMonitorFailuresFn")
	}
	c := newCollector(srv)

	// Clean initial state: all three configured RGs report 0.
	got := memberShimDebtSamples19170(t, gatherPedantic19170(t, c))
	wantClean := map[string]float64{"0": 0, "1": 0, "2": 0}
	if !reflect.DeepEqual(got, wantClean) {
		t.Fatalf("clean state samples = %v, want %v", got, wantClean)
	}

	// Charge member-shim debt on RG 1 (which does not reduce RG weight) and an
	// unrelated interface monitor failure on RG 2 (which does reduce RG weight).
	// The gauge must key on RethMemberShimMonitorIface presence, not weight.
	cm.SetMonitorWeight(1, cluster.RethMemberShimMonitorIface, true, cluster.RethMemberShimMonitorCost)
	cm.SetMonitorWeight(2, "ge-0-0-3", true, 50)

	got = memberShimDebtSamples19170(t, gatherPedantic19170(t, c))
	wantCharged := map[string]float64{"0": 0, "1": 1, "2": 0}
	if !reflect.DeepEqual(got, wantCharged) {
		t.Fatalf("charged state samples = %v, want %v", got, wantCharged)
	}

	// Clearing member-shim debt on RG 1 returns it to 0 while RG 2 remains 0.
	cm.SetMonitorWeight(1, cluster.RethMemberShimMonitorIface, false, cluster.RethMemberShimMonitorCost)

	got = memberShimDebtSamples19170(t, gatherPedantic19170(t, c))
	if !reflect.DeepEqual(got, wantClean) {
		t.Fatalf("cleared state samples = %v, want %v", got, wantClean)
	}
}

// #19170/#19169: scraping xpf_cluster_rg_member_shim_debt must NEVER invoke the
// cluster manager's transfer-readiness callback (GroupStates/GroupState would).
func TestClusterRGMemberShimDebtScrapeNeverRunsReadinessCallback19170(t *testing.T) {
	cm := newClusterManager19170()
	cm.SetMonitorWeight(1, cluster.RethMemberShimMonitorIface, true, cluster.RethMemberShimMonitorCost)

	var calls atomic.Int64
	cm.SetTransferReadinessFunc(func(rg int) (bool, []string) {
		calls.Add(1)
		panic("transfer-readiness callback must not run during /metrics scrape")
	})

	srv := NewServer(Config{
		ClusterRGMonitorFailuresFn: cm.MonitorFailuresByGroup,
	})
	c := newCollector(srv)

	got := memberShimDebtSamples19170(t, gatherPedantic19170(t, c))
	if calls.Load() != 0 {
		t.Fatalf("transfer-readiness callback invoked %d times during scrape, want 0", calls.Load())
	}
	want := map[string]float64{"0": 0, "1": 1, "2": 0}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scrape samples = %v, want %v", got, want)
	}
}

// #19170: unwired hook or empty RG list (standalone node) omits the family
// rather than fabricating phantom RG series.
func TestClusterRGMemberShimDebtOmittedWhenUnwiredOrEmpty19170(t *testing.T) {
	for _, tc := range []struct {
		name string
		srv  *Server
	}{
		{name: "unwired", srv: &Server{}},
		{name: "nil-slice", srv: NewServer(Config{ClusterRGMonitorFailuresFn: func() []cluster.GroupMonitorFailures { return nil }})},
		{name: "empty-slice", srv: NewServer(Config{ClusterRGMonitorFailuresFn: func() []cluster.GroupMonitorFailures { return []cluster.GroupMonitorFailures{} }})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := memberShimDebtSamples19170(t, gatherPedantic19170(t, newCollector(tc.srv)))
			if len(got) != 0 {
				t.Fatalf("%s emitted %v, want family omitted", tc.name, got)
			}
		})
	}
}

// #19170: samples are emitted in deterministic ascending RG order without
// mutating the caller's slice.
func TestClusterRGMemberShimDebtDeterministicOrder19170(t *testing.T) {
	input := []cluster.GroupMonitorFailures{
		{GroupID: 2},
		{GroupID: 0},
		{GroupID: 1, MonitorFails: []string{cluster.RethMemberShimMonitorIface}},
	}
	origOrder := []int{input[0].GroupID, input[1].GroupID, input[2].GroupID}

	c := newCollector(NewServer(Config{
		ClusterRGMonitorFailuresFn: func() []cluster.GroupMonitorFailures { return input },
	}))
	ch := make(chan prometheus.Metric, 8)
	c.collectClusterRGMemberShimDebt(ch)
	close(ch)

	var gotRGs []string
	var gotVals []float64
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		for _, l := range pb.GetLabel() {
			if l.GetName() == "rg" {
				gotRGs = append(gotRGs, l.GetValue())
			}
		}
		gotVals = append(gotVals, pb.GetGauge().GetValue())
	}
	if !reflect.DeepEqual(gotRGs, []string{"0", "1", "2"}) {
		t.Fatalf("emitted RG order = %v, want [0 1 2]", gotRGs)
	}
	if !reflect.DeepEqual(gotVals, []float64{0, 1, 0}) {
		t.Fatalf("emitted values = %v, want [0 1 0]", gotVals)
	}
	afterOrder := []int{input[0].GroupID, input[1].GroupID, input[2].GroupID}
	if !reflect.DeepEqual(afterOrder, origOrder) {
		t.Fatalf("collector mutated caller slice order: got %v, want %v", afterOrder, origOrder)
	}
}
