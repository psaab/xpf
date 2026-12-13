package api

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/psaab/xpf/pkg/pcp"
)

func TestCollectorPCPMetrics19582(t *testing.T) {
	srv := &Server{
		pcpStatsFn: func() *pcp.Stats {
			var st pcp.Stats
			st.Requests = 17 // 2 announce + 10 map + 3 peer + 2 other
			st.Announce = 2
			st.Map = 10
			st.Peer = 3
			st.Responses[pcp.ResultSuccess] = 12
			st.Responses[pcp.ResultCannotProvideExternal] = 2
			st.Responses[pcp.ResultUserExQuota] = 1
			st.DropRateLimited = 4
			st.Created = 8
			st.Refreshed = 2
			st.Deleted = 1
			st.Active = 7
			st.Epoch = 360
			return &st
		},
	}
	c := newCollector(srv)
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}

	byName := make(map[string]*dto.MetricFamily, len(mfs))
	for _, mf := range mfs {
		byName[mf.GetName()] = mf
	}

	for _, name := range []string{
		"xpf_nat_pcp_requests_total",
		"xpf_nat_pcp_responses_total",
		"xpf_nat_pcp_drops_total",
		"xpf_nat_pcp_lease_events_total",
		"xpf_nat_pcp_active_leases",
		"xpf_nat_pcp_epoch_seconds",
	} {
		if _, ok := byName[name]; !ok {
			t.Fatalf("missing PCP metric family %q", name)
		}
	}

	// Assert exact opcode labels (no double-counting "total" label) and sum == Requests.
	reqGot := make(map[string]float64)
	var reqSum float64
	for _, m := range byName["xpf_nat_pcp_requests_total"].GetMetric() {
		lbl := m.GetLabel()[0].GetValue()
		val := m.GetCounter().GetValue()
		reqGot[lbl] = val
		reqSum += val
	}
	if _, bad := reqGot["total"]; bad {
		t.Fatalf("xpf_nat_pcp_requests_total must not emit double-counting opcode=\"total\" label")
	}
	wantReq := map[string]float64{"announce": 2, "map": 10, "peer": 3, "other": 2}
	for k, want := range wantReq {
		if reqGot[k] != want {
			t.Errorf("xpf_nat_pcp_requests_total{opcode=%q} = %v, want %v", k, reqGot[k], want)
		}
	}
	if reqSum != 17 {
		t.Errorf("sum(xpf_nat_pcp_requests_total) = %v, want 17", reqSum)
	}

	// Assert active leases and epoch gauges.
	if got := byName["xpf_nat_pcp_active_leases"].GetMetric()[0].GetGauge().GetValue(); got != 7 {
		t.Errorf("xpf_nat_pcp_active_leases = %v, want 7", got)
	}
	if got := byName["xpf_nat_pcp_epoch_seconds"].GetMetric()[0].GetGauge().GetValue(); got != 360 {
		t.Errorf("xpf_nat_pcp_epoch_seconds = %v, want 360", got)
	}

	// Assert drop and response labels.
	drops := make(map[string]float64)
	for _, m := range byName["xpf_nat_pcp_drops_total"].GetMetric() {
		drops[m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
	}
	if drops["rate_limited"] != 4 {
		t.Errorf("xpf_nat_pcp_drops_total{reason=rate_limited} = %v, want 4", drops["rate_limited"])
	}

	resps := make(map[string]float64)
	for _, m := range byName["xpf_nat_pcp_responses_total"].GetMetric() {
		resps[m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
	}
	if resps["SUCCESS"] != 12 || resps["CANNOT_PROVIDE_EXTERNAL"] != 2 || resps["USER_EX_QUOTA"] != 1 {
		t.Errorf("unexpected response label values: %+v", resps)
	}
}
