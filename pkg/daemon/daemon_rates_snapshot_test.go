package daemon

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
)

func TestDaemonRatesSnapshotAdaptersForwardAllMetadata_19772_19776(t *testing.T) {
	srv := api.NewServer(api.Config{})
	h := srv.RateHistory()
	if h == nil {
		t.Fatal("api.Server.RateHistory() = nil")
	}

	t0 := time.Unix(1_730_000_080, 0)
	n := api.MaxRateInterfaces + 2 // 514 interfaces: 2 omitted from detailed series
	rows0 := make([]api.RateCounters, 0, n)
	rows1 := make([]api.RateCounters, 0, n)
	for i := range n {
		name := fmt.Sprintf("vlan.%04d", i)
		src := api.RateSourceNetlink
		if i == 0 {
			src = api.RateSourceUnknown // triggers UnavailableInterfaces + PartialTotal
		}
		r0 := api.RateCounters{Name: name, Source: src, RxBytes: 100}
		r1 := r0
		if i == 1 {
			r1.RxBytes += 1000 // 8000 bps
		}
		rows0 = append(rows0, r0)
		rows1 = append(rows1, r1)
	}
	h.Observe(t0, rows0, 5)
	h.Observe(t0.Add(time.Second), rows1, api.RateActiveSessionsUnavailable)

	d := &Daemon{}
	d.mgmt.Store(&managementReconciler{srv: srv})

	wantAsOf := t0.Add(time.Second).Unix()
	wantUnavail := []string{"vlan.0000"}

	cliSnap := d.cliRatesSnapshot(10*time.Minute, "")
	if !cliSnap.Sampled || cliSnap.AsOf != wantAsOf || !cliSnap.PartialTotal || cliSnap.OmittedInterfaces != 2 {
		t.Fatalf("cliRatesSnapshot metadata mismatch: sampled=%v asOf=%d partial=%v omitted=%d",
			cliSnap.Sampled, cliSnap.AsOf, cliSnap.PartialTotal, cliSnap.OmittedInterfaces)
	}
	if !reflect.DeepEqual(cliSnap.UnavailableInterfaces, wantUnavail) {
		t.Fatalf("cliRatesSnapshot UnavailableInterfaces = %v, want %v", cliSnap.UnavailableInterfaces, wantUnavail)
	}
	if len(cliSnap.Total) != 1 || !cliSnap.Total[0].ActiveSessionsUnavailable || cliSnap.Total[0].ActiveSessions != 0 {
		t.Fatalf("cliRatesSnapshot Total = %+v, want ActiveSessionsUnavailable=true active=0", cliSnap.Total)
	}

	grpcSnap := d.grpcRatesSnapshot(10*time.Minute, "")
	if !grpcSnap.Sampled || grpcSnap.AsOf != wantAsOf || !grpcSnap.PartialTotal || grpcSnap.OmittedInterfaces != 2 {
		t.Fatalf("grpcRatesSnapshot metadata mismatch: sampled=%v asOf=%d partial=%v omitted=%d",
			grpcSnap.Sampled, grpcSnap.AsOf, grpcSnap.PartialTotal, grpcSnap.OmittedInterfaces)
	}
	if !reflect.DeepEqual(grpcSnap.UnavailableInterfaces, wantUnavail) {
		t.Fatalf("grpcRatesSnapshot UnavailableInterfaces = %v, want %v", grpcSnap.UnavailableInterfaces, wantUnavail)
	}
	if len(grpcSnap.Total) != 1 || !grpcSnap.Total[0].ActiveSessionsUnavailable || grpcSnap.Total[0].ActiveSessions != 0 {
		t.Fatalf("grpcRatesSnapshot Total = %+v, want ActiveSessionsUnavailable=true active=0", grpcSnap.Total)
	}
}
