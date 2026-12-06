package daemon

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

// #19170: production apiServerConfig wires ClusterRGMonitorFailuresFn through
// cluster.Manager.MonitorFailuresByGroup (callback-free, #19169) and serves
// xpf_cluster_rg_member_shim_debt{rg} on /metrics without invoking the
// transfer-readiness probe. On a standalone daemon (d.cluster == nil) the hook
// returns nil and the family is omitted.
func TestDaemonAPIServerConfigExportsMemberShimDebtWithoutReadinessProbe19170(t *testing.T) {
	// Standalone daemon: nil cluster returns nil, omitting the metric family.
	standaloneCfg := (&Daemon{}).apiServerConfig(nil)
	if standaloneCfg.ClusterRGMonitorFailuresFn == nil {
		t.Fatal("apiServerConfig left ClusterRGMonitorFailuresFn nil")
	}
	if got := standaloneCfg.ClusterRGMonitorFailuresFn(); got != nil {
		t.Fatalf("standalone ClusterRGMonitorFailuresFn() = %v, want nil", got)
	}

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(&config.ClusterConfig{
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	cm.SetMonitorWeight(1, cluster.RethMemberShimMonitorIface, true, cluster.RethMemberShimMonitorCost)

	var readinessCalls atomic.Int64
	cm.SetTransferReadinessFunc(func(rg int) (bool, []string) {
		readinessCalls.Add(1)
		panic("transfer-readiness callback must not run during /metrics scrape")
	})

	d := &Daemon{cluster: cm}
	prodCfg := d.apiServerConfig(nil)

	srv := api.NewServer(api.Config{
		Addr:                       "127.0.0.1:0",
		ClusterRGMonitorFailuresFn: prodCfg.ClusterRGMonitorFailuresFn,
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("start API server: %v", err)
	}
	defer func() {
		cancel()
		srv.Wait()
	}()

	handler := srv.HTTPHandlerForTest()
	if handler == nil {
		t.Fatal("API server has no live HTTP handler")
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest("GET", "http://127.0.0.1/metrics", nil))
	if rr.Code != 200 {
		t.Fatalf("/metrics status = %d, want 200; body:\n%s", rr.Code, rr.Body.String())
	}
	if readinessCalls.Load() != 0 {
		t.Fatalf("transfer-readiness callback ran %d times during /metrics scrape, want 0", readinessCalls.Load())
	}
	body := rr.Body.String()
	for _, wantLine := range []string{
		`xpf_cluster_rg_member_shim_debt{rg="0"} 0`,
		`xpf_cluster_rg_member_shim_debt{rg="1"} 1`,
		`xpf_cluster_rg_member_shim_debt{rg="2"} 0`,
	} {
		if !strings.Contains(body, wantLine) {
			t.Errorf("/metrics body missing %q\nbody:\n%s", wantLine, body)
		}
	}
}
