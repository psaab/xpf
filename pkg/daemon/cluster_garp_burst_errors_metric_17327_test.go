package daemon

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/cluster"
)

// #17327 (#2623): production apiServerConfig wires ClusterGARPBurstSendErrorsFn
// to cluster.BurstSendErrors (lock-free atomic read) and serves
// xpf_cluster_garp_burst_send_errors_total on /metrics.
func TestDaemonAPIServerConfigExportsClusterGARPBurstSendErrors17327(t *testing.T) {
	prodCfg := (&Daemon{}).apiServerConfig(nil)
	if prodCfg.ClusterGARPBurstSendErrorsFn == nil {
		t.Fatal("apiServerConfig left ClusterGARPBurstSendErrorsFn nil")
	}
	wantVal := cluster.BurstSendErrors()
	if got := prodCfg.ClusterGARPBurstSendErrorsFn(); got != wantVal {
		t.Fatalf("ClusterGARPBurstSendErrorsFn() = %d, want %d", got, wantVal)
	}

	srv := api.NewServer(api.Config{
		Addr:                         "127.0.0.1:0",
		ClusterGARPBurstSendErrorsFn: prodCfg.ClusterGARPBurstSendErrorsFn,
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
	handler.ServeHTTP(rr, httptest.NewRequest("GET", "/metrics", nil))
	if rr.Code != 200 {
		t.Fatalf("/metrics status = %d, want 200; body:\n%s", rr.Code, rr.Body.String())
	}
	wantLine := fmt.Sprintf("xpf_cluster_garp_burst_send_errors_total %d", wantVal)
	if body := rr.Body.String(); !strings.Contains(body, wantLine) {
		t.Errorf("/metrics body missing %q\nbody:\n%s", wantLine, body)
	}
}
