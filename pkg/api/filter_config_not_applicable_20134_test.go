package api

import (
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type filterUserspaceNotApplicableDP20134 struct {
	*dataplane.Manager
	apply  *dataplane.ApplyResult
	status dpuserspace.ProcessStatus
}

func (d *filterUserspaceNotApplicableDP20134) IsLoaded() bool { return true }
func (d *filterUserspaceNotApplicableDP20134) LastApplyResult() *dataplane.ApplyResult {
	return d.apply
}
func (d *filterUserspaceNotApplicableDP20134) ReadFilterConfig(uint32) (dataplane.FilterConfig, error) {
	return dataplane.FilterConfig{}, dataplane.ErrFilterConfigNotApplicable
}
func (d *filterUserspaceNotApplicableDP20134) Status() (dpuserspace.ProcessStatus, error) {
	return d.status, nil
}

// TestCollectFilterCountersNoFalseReadErrorOnUserspaceShim20134 pins #20134:
// a healthy userspace shim whose ReadFilterConfig returns
// ErrFilterConfigNotApplicable emits live helper-published term counts while
// leaving xpf_counter_read_errors_total unchanged (0).
func TestCollectFilterCountersNoFalseReadErrorOnUserspaceShim20134(t *testing.T) {
	store := newFilterStore(t, []string{
		"set firewall family inet filter fin term t1 from protocol tcp",
		"set firewall family inet filter fin term t1 then count c1",
		"set firewall family inet filter fin term t1 then accept",
	})
	c := newCollector(&Server{store: store})
	dp := &filterUserspaceNotApplicableDP20134{
		Manager: dataplane.New(),
		apply:   &dataplane.ApplyResult{FilterIDs: map[string]uint32{"inet:fin": 0}},
		status: dpuserspace.ProcessStatus{
			FilterTermCounters: []dpuserspace.FirewallFilterTermCounterStatus{
				{Family: "inet", FilterName: "fin", TermName: "t1", Packets: 777},
			},
		},
	}

	got := filterHitsByTerm(t, c, dp)
	if got["t1"] != 777 {
		t.Fatalf("term t1 hit count = %v, want 777", got["t1"])
	}
	if errs := c.counterReadErrors.Load(); errs != 0 {
		t.Fatalf("counterReadErrors = %d, want 0 when filter_configs is not applicable on userspace runtime", errs)
	}
}
