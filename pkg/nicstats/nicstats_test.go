package nicstats

import "testing"

func TestNormalizeStatsDrivers(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		names  []string
		values []uint64
		want   HWDrops
	}{
		{
			name:   "mlx5_core",
			driver: "mlx5_core",
			names:  []string{"rx_packets", "rx_out_of_buffer", "rx_discards_phy", "rx_crc_errors_phy", "tx_discards_phy"},
			values: []uint64{1000, 42, 7, 3, 5},
			want: HWDrops{
				Driver:        "mlx5_core",
				Supported:     true,
				RxOutOfBuffer: 42,
				RxDiscardsPhy: 7,
				RxCRCErrors:   3,
				TxDropped:     5,
			},
		},
		{
			name:   "ice",
			driver: "ice",
			names:  []string{"rx_buf_alloc_fail", "rx_discards", "rx_missed_errors", "rx_crc_errors", "tx_dropped_link_down"},
			values: []uint64{11, 22, 33, 44, 55},
			want: HWDrops{
				Driver:         "ice",
				Supported:      true,
				RxOutOfBuffer:  11,
				RxDiscardsPhy:  22,
				RxMissedErrors: 33,
				RxCRCErrors:    44,
				TxDropped:      55,
			},
		},
		{
			name:   "i40e",
			driver: "i40e",
			names:  []string{"rx_alloc_fail", "port.rx_dropped", "rx_missed_errors", "port.rx_crc_errors", "port.tx_dropped_link_down"},
			values: []uint64{1, 2, 3, 4, 5},
			want: HWDrops{
				Driver:         "i40e",
				Supported:      true,
				RxOutOfBuffer:  1,
				RxDiscardsPhy:  2,
				RxMissedErrors: 3,
				RxCRCErrors:    4,
				TxDropped:      5,
			},
		},
		{
			name:   "ixgbe",
			driver: "ixgbe",
			names:  []string{"alloc_rx_buff_failed", "rx_missed_errors", "rx_crc_errors", "tx_dropped"},
			values: []uint64{10, 20, 30, 40},
			want: HWDrops{
				Driver:         "ixgbe",
				Supported:      true,
				RxOutOfBuffer:  10,
				RxMissedErrors: 20,
				RxCRCErrors:    30,
				TxDropped:      40,
			},
		},
		{
			name:   "ena per-queue fallback",
			driver: "ena",
			names:  []string{"queue_0_rx_drops", "queue_1_rx_drops", "queue_0_tx_drops", "queue_1_tx_drops"},
			values: []uint64{100, 250, 7, 8},
			want: HWDrops{
				Driver:        "ena",
				Supported:     true,
				RxOutOfBuffer: 350,
				TxDropped:     15,
			},
		},
		{
			name:   "virtio_net multi-queue",
			driver: "virtio_net",
			names:  []string{"rx_queue_0_packets", "rx_queue_0_drops", "rx_queue_1_drops", "tx_queue_0_drops", "tx_queue_1_drops"},
			values: []uint64{999, 12, 18, 4, 6},
			want: HWDrops{
				Driver:        "virtio_net",
				Supported:     true,
				RxOutOfBuffer: 30,
				TxDropped:     10,
			},
		},
		{
			name:   "veth / virtual unsupported",
			driver: "veth",
			names:  []string{"peer_ifindex", "rx_queue_0_xdp_packets"},
			values: []uint64{5, 100},
			want:   HWDrops{Supported: false},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeStats(tc.driver, tc.names, tc.values)
			if got != tc.want {
				t.Fatalf("NormalizeStats(%s) = %+v, want %+v", tc.driver, got, tc.want)
			}
			wantRx := tc.want.RxOutOfBuffer + tc.want.RxDiscardsPhy + tc.want.RxMissedErrors + tc.want.RxCRCErrors
			if got.TotalRx() != wantRx {
				t.Errorf("TotalRx() = %d, want %d", got.TotalRx(), wantRx)
			}
			if got.Total() != wantRx+tc.want.TxDropped {
				t.Errorf("Total() = %d, want %d", got.Total(), wantRx+tc.want.TxDropped)
			}
		})
	}
}

func TestReadGracefulNoOpOnVirtualOrAbsent(t *testing.T) {
	ResetCache()
	for _, name := range []string{"", "lo", "nonexistent-nic-19588", "this-interface-name-is-way-too-long"} {
		got := Read(name)
		if got.Supported {
			t.Errorf("Read(%q).Supported = true, want false (got %+v)", name, got)
		}
		if got.Total() != 0 {
			t.Errorf("Read(%q).Total() = %d, want 0", name, got.Total())
		}
		if d := Drops(name); d != 0 {
			t.Errorf("Drops(%q) = %d, want 0", name, d)
		}
	}
}
