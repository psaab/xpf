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

func TestNormalizeStatsKernelDriverNames20060(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		names  []string
		values []uint64
		want   HWDrops
	}{
		{
			name:   "ice upstream linux ethtool names with .nic suffix",
			driver: "ice",
			names: []string{
				"rx_packets", "rx_bytes", "rx_dropped", "rx_discards",
				"rx_alloc_fail", "rx_buf_failed", "rx_page_failed",
				"rx_dropped.nic", "rx_crc_errors.nic", "tx_dropped_link_down.nic",
				"tx_errors.nic",
			},
			values: []uint64{
				100000, 999999, 5, 6,
				17, 3, 2,
				41, 13, 9,
				1,
			},
			want: HWDrops{
				Driver:        "ice",
				Supported:     true,
				RxOutOfBuffer: 17, // rx_alloc_fail (no double-count with rx_buf_failed)
				RxDiscardsPhy: 41, // rx_dropped.nic (PF counter, no double-count with rx_discards/rx_dropped)
				RxCRCErrors:   13, // rx_crc_errors.nic
				TxDropped:     9,  // tx_dropped_link_down.nic
			},
		},
		{
			name:   "i40e upstream linux port.rx_discards",
			driver: "i40e",
			names: []string{
				"rx_packets", "rx_alloc_fail", "rx_buf_failed", "rx_missed_errors",
				"port.rx_discards", "port.rx_crc_errors", "port.tx_dropped_link_down",
			},
			values: []uint64{
				50000, 12, 4, 23,
				77, 8, 19,
			},
			want: HWDrops{
				Driver:         "i40e",
				Supported:      true,
				RxOutOfBuffer:  12,
				RxDiscardsPhy:  77, // port.rx_discards
				RxMissedErrors: 23,
				RxCRCErrors:    8,
				TxDropped:      19,
			},
		},
		{
			name:   "virtio_net upstream linux rxN_drops and txN_hw_drops",
			driver: "virtio_net",
			names: []string{
				"rx0_packets", "rx0_bytes", "rx0_drops", "rx0_xdp_drops", "rx0_hw_drop_overruns",
				"rx1_packets", "rx1_bytes", "rx1_drops", "rx1_xdp_drops", "rx1_hw_drop_overruns",
				"tx0_packets", "tx0_bytes", "tx0_hw_drops", "tx0_xdp_tx_drops",
				"tx1_packets", "tx1_bytes", "tx1_hw_drops",
			},
			values: []uint64{
				1000, 64000, 14, 999, 2,
				2000, 128000, 26, 888, 3,
				3000, 192000, 5, 777,
				4000, 256000, 7,
			},
			want: HWDrops{
				Driver:        "virtio_net",
				Supported:     true,
				RxOutOfBuffer: 40, // rx0_drops + rx1_drops (excludes rx*_xdp_drops)
				RxDiscardsPhy: 5,  // rx0_hw_drop_overruns + rx1_hw_drop_overruns
				TxDropped:     12, // tx0_hw_drops + tx1_hw_drops (excludes tx*_xdp_tx_drops)
			},
		},
		{
			name:   "ena upstream linux queue_N_rx_page_alloc_fail and skb_alloc_fail",
			driver: "ena",
			names: []string{
				"queue_0_rx_cnt", "queue_0_rx_empty_rx_ring", "queue_0_rx_page_alloc_fail", "queue_0_rx_skb_alloc_fail",
				"queue_1_rx_cnt", "queue_1_rx_empty_rx_ring", "queue_1_rx_page_alloc_fail", "queue_1_rx_skb_alloc_fail",
			},
			values: []uint64{
				10000, 31, 4, 1,
				20000, 19, 2, 3,
			},
			want: HWDrops{
				Driver:        "ena",
				Supported:     true,
				RxOutOfBuffer: 10, // page_alloc_fail (4+2) + skb_alloc_fail (1+3), not shadowed by empty_rx_ring
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeStats(tc.driver, tc.names, tc.values)
			if got != tc.want {
				t.Fatalf("NormalizeStats(%s) = %+v, want %+v", tc.driver, got, tc.want)
			}
		})
	}
}
