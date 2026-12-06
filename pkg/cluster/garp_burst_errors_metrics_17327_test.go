package cluster_test

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/cluster"
)

func scrapeGARPBurstErrorsMetric17327(t *testing.T, srv *api.Server) uint64 {
	t.Helper()
	handler := srv.HTTPHandlerForTest()
	if handler == nil {
		t.Fatal("API server has no live HTTP handler")
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest("GET", "http://127.0.0.1/metrics", nil))
	if rr.Code != 200 {
		t.Fatalf("/metrics status = %d, want 200; body:\n%s", rr.Code, rr.Body.String())
	}
	const prefix = "xpf_cluster_garp_burst_send_errors_total "
	for _, line := range strings.Split(rr.Body.String(), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			f, ferr := strconv.ParseFloat(raw, 64)
			if ferr != nil {
				t.Fatalf("parse %q: %v", line, err)
			}
			return uint64(f)
		}
		return v
	}
	t.Fatalf("/metrics response missing %q:\n%s", prefix, rr.Body.String())
	return 0
}

// #17327 (#2623): end-to-end metrics test proving
// xpf_cluster_garp_burst_send_errors_total stays unchanged on healthy bursts
// and increments by the exact failed-frame count under the existing burstSend
// failing seam for both IPv4 GARP and IPv6 NA follow-up loops.
func TestGARPBurstSendErrorsPrometheusMetricUnderBurstSendSeam17327(t *testing.T) {
	srv := api.NewServer(api.Config{
		Addr:                         "127.0.0.1:0",
		ClusterGARPBurstSendErrorsFn: cluster.BurstSendErrors,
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

	baseline := scrapeGARPBurstErrorsMetric17327(t, srv)

	// Healthy IPv4 GARP + IPv6 NA bursts: counter must stay unchanged.
	cluster.ExerciseGARPBurstFollowupsInTest(t, false, 3, 1<<30)
	cluster.ExerciseGARPBurstFollowupsInTest(t, true, 3, 1<<30)
	if got := scrapeGARPBurstErrorsMetric17327(t, srv); got != baseline {
		t.Fatalf("healthy bursts moved xpf_cluster_garp_burst_send_errors_total from %d to %d, want delta 0", baseline, got)
	}

	// Failing IPv4 GARP burst: count=4 => 6 follow-up frames, 1 succeeds, 5 fail.
	cluster.ExerciseGARPBurstFollowupsInTest(t, false, 4, 1)
	if got, want := scrapeGARPBurstErrorsMetric17327(t, srv), baseline+5; got != want {
		t.Fatalf("after failing ARP burst: xpf_cluster_garp_burst_send_errors_total = %d, want %d", got, want)
	}

	// Failing IPv6 NA burst: count=4 => 3 follow-up NAs, 1 succeeds, 2 fail.
	cluster.ExerciseGARPBurstFollowupsInTest(t, true, 4, 1)
	if got, want := scrapeGARPBurstErrorsMetric17327(t, srv), baseline+7; got != want {
		t.Fatalf("after failing NA burst: xpf_cluster_garp_burst_send_errors_total = %d, want %d", got, want)
	}
}
