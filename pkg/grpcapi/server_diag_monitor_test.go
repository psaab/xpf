package grpcapi

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/monitoriface"
)

type monitorInterfaceServerTestDP struct {
	dataplane.DataPlane

	loaded     bool
	counters   dataplane.InterfaceCounterValue
	gotIfindex int
}

func (f *monitorInterfaceServerTestDP) IsLoaded() bool {
	return f.loaded
}

func (f *monitorInterfaceServerTestDP) ReadInterfaceCounters(ifindex int) (dataplane.InterfaceCounterValue, error) {
	f.gotIfindex = ifindex
	return f.counters, nil
}

func TestMonitorInterfaceDataplaneProjectsCounters(t *testing.T) {
	dp := &monitorInterfaceServerTestDP{
		loaded: true,
		counters: dataplane.InterfaceCounterValue{
			RxPackets: 100,
			RxBytes:   200,
			TxPackets: 300,
			TxBytes:   400,
		},
	}
	s := &Server{dp: dp}

	accessor := s.monitorInterfaceDataplane()
	if accessor == nil {
		t.Fatal("monitorInterfaceDataplane() returned nil")
	}
	if _, ok := accessor.(monitoriface.RuntimeDataPlane); !ok {
		t.Fatalf("monitorInterfaceDataplane() = %T, want monitoriface.RuntimeDataPlane", accessor)
	}
	if !accessor.IsLoaded() {
		t.Fatal("IsLoaded() = false, want true")
	}

	got, err := accessor.ReadInterfaceCounters(84)
	if err != nil {
		t.Fatalf("ReadInterfaceCounters() error = %v", err)
	}
	if dp.gotIfindex != 84 {
		t.Fatalf("ReadInterfaceCounters ifindex = %d, want 84", dp.gotIfindex)
	}
	if got != (monitoriface.InterfaceCounters{RxPackets: 100, RxBytes: 200, TxPackets: 300, TxBytes: 400}) {
		t.Fatalf("ReadInterfaceCounters() = %+v, want projected monitor counters", got)
	}
	if src, ok := accessor.(interface{ InterfaceCountersIncludeUserspace() bool }); !ok {
		t.Fatal("monitorInterfaceDataplane() does not implement InterfaceCountersIncludeUserspace()")
	} else if src.InterfaceCountersIncludeUserspace() {
		t.Fatal("non-userspace dp unexpectedly reported InterfaceCountersIncludeUserspace() = true")
	}
}

type monitorInterfaceServerUserspaceIndirection19373 struct {
	dataplane.DataPlane
	inner any
}

func (w monitorInterfaceServerUserspaceIndirection19373) IsLoaded() bool { return true }
func (w monitorInterfaceServerUserspaceIndirection19373) Unwrap() any    { return w.inner }

func TestMonitorInterfaceServerDataplaneDetectsUserspaceAndAvoidsDoubleCount19373(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("net.InterfaceByName(lo): %v", err)
	}

	m := dpuserspace.New()
	st := dpuserspace.ProcessStatus{
		PID:             4242,
		Enabled:         true,
		ForwardingArmed: true,
		Bindings: []dpuserspace.BindingStatus{
			{
				Interface:     lo.Name,
				Ifindex:       lo.Index,
				Ready:         true,
				Bound:         true,
				XSKRegistered: true,
				RXPackets:     80,
				RXBytes:       80_000,
				TXPackets:     90,
				TXBytes:       90_000,
			},
		},
	}
	m.SeedInterfaceCountersStateForTest(&st, &dpuserspace.ConfigSnapshot{
		Interfaces: []dpuserspace.InterfaceSnapshot{
			{Name: "ge-0/0/0.0", Zone: "trust", LinuxName: lo.Name, Ifindex: lo.Index},
		},
	})
	adapter := dpuserspace.NewLegacyDataPlaneAdapter(m)
	s := &Server{dp: monitorInterfaceServerUserspaceIndirection19373{DataPlane: adapter, inner: adapter}}

	accessor := s.monitorInterfaceDataplane()
	src, ok := accessor.(interface{ InterfaceCountersIncludeUserspace() bool })
	if !ok || !src.InterfaceCountersIncludeUserspace() {
		t.Fatalf("gRPC userspace adapter via indirection reported InterfaceCountersIncludeUserspace() = (%v, %v), want (true, true)", ok, src.InterfaceCountersIncludeUserspace())
	}

	snap, err := monitoriface.ReadSnapshot(accessor, s.monitorStatusReader(), lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot(%s): %v", lo.Name, err)
	}
	if !snap.DataplaneCountersIncludeUserspace {
		t.Errorf("gRPC ReadSnapshot did not mark DataplaneCountersIncludeUserspace")
	}
	if snap.DataplaneCountersNote != "" {
		t.Errorf("unexpected DataplaneCountersNote: %q", snap.DataplaneCountersNote)
	}
	var buf bytes.Buffer
	monitoriface.RenderSingleInterface(&buf, "fw0", "ge-0/0/0", lo.Name, &snap, nil, nil, time.Now(), "")
	out := buf.String()
	for prefix, wantVal := range map[string]string{
		"Input  bytes:":   "80000",
		"Output bytes:":   "90000",
		"Input  packets:": "80",
		"Output packets:": "90",
	} {
		var matched string
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, prefix) {
				matched = line
				break
			}
		}
		if matched == "" || !strings.Contains(matched, wantVal) {
			t.Errorf("gRPC single-interface render %q = %q, want exact 1x %q:\n%s", prefix, matched, wantVal, out)
		}
	}
	for _, bad := range []string{"160000", "180000", "NOT a measurement"} {
		if strings.Contains(out, bad) {
			t.Errorf("gRPC single-interface render contains doubled/false text %q:\n%s", bad, out)
		}
	}
}
