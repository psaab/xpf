package api

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/nicstats"
)

func TestInterfaceHWDropsMetrics_19588(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(strings.Join([]string{
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		"set security zones security-zone trust interfaces ge-0/0/0.0",
	}, "\n")); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{
		store: store,
		nicStatsFn: func(ifname string) nicstats.HWDrops {
			if ifname == "ge-0-0-0" {
				return nicstats.HWDrops{
					Driver:         "mlx5_core",
					Supported:      true,
					RxOutOfBuffer:  123,
					RxDiscardsPhy:  45,
					RxMissedErrors: 6,
					RxCRCErrors:    7,
					TxDropped:      8,
				}
			}
			return nicstats.HWDrops{}
		},
	}
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(newCollector(srv))

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("pedantic Gather() failed: %v", err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "xpf_interface_hw_drops_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			var iface, drv, ctr string
			for _, lp := range m.GetLabel() {
				switch lp.GetName() {
				case "iface":
					iface = lp.GetValue()
				case "driver":
					drv = lp.GetValue()
				case "counter":
					ctr = lp.GetValue()
				}
			}
			got[iface+"/"+drv+"/"+ctr] = m.GetCounter().GetValue()
		}
	}

	want := map[string]float64{
		"ge-0/0/0/mlx5_core/rx_out_of_buffer": 123,
		"ge-0/0/0/mlx5_core/rx_discards_phy":  45,
		"ge-0/0/0/mlx5_core/rx_missed_errors": 6,
		"ge-0/0/0/mlx5_core/rx_crc_errors":    7,
		"ge-0/0/0/mlx5_core/tx_dropped":       8,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d hw drop series (%v), want %d", len(got), got, len(want))
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("metric %s = %v, want %v", k, got[k], w)
		}
	}
}
