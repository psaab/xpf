// Package nicstats reads driver-level hardware NIC drop counters via Linux
// ETHTOOL_GSTATS (ethtool -S) and normalizes vendor counter names across
// mlx5_core, ice, i40e, ixgbe, ena, and virtio_net.
//
// At high packet rates, NIC receive-ring exhaustion (rx_out_of_buffer on mlx5,
// rx_missed_errors on Intel NICs, rx_discards_phy) drops packets BEFORE the
// dataplane or AF_XDP socket ever observes them. Polling ETHTOOL_GSTATS from
// the control plane has zero dataplane thread impact and fails gracefully
// (returning Supported=false and zero counters) on virtual/non-ethtool devices.
package nicstats

import "strings"

// HWDrops holds normalized driver/hardware drop counters for one interface.
type HWDrops struct {
	Driver         string `json:"driver,omitempty"`
	Supported      bool   `json:"supported,omitempty"`
	RxOutOfBuffer  uint64 `json:"rx_out_of_buffer"`
	RxDiscardsPhy  uint64 `json:"rx_discards_phy"`
	RxMissedErrors uint64 `json:"rx_missed_errors"`
	RxCRCErrors    uint64 `json:"rx_crc_errors"`
	TxDropped      uint64 `json:"tx_dropped"`
}

// TotalRx returns the sum of normalized RX hardware drop counters.
func (d HWDrops) TotalRx() uint64 {
	return d.RxOutOfBuffer + d.RxDiscardsPhy + d.RxMissedErrors + d.RxCRCErrors
}

// Total returns the sum of all normalized RX and TX hardware drop counters.
func (d HWDrops) Total() uint64 {
	return d.TotalRx() + d.TxDropped
}

// resolvedIndices caches the ethtool -S stat array indices for one interface's
// normalized drop buckets.
type resolvedIndices struct {
	driver         string
	nStats         int
	supported      bool
	rxOutOfBuffer  []int
	rxDiscardsPhy  []int
	rxMissedErrors []int
	rxCRCErrors    []int
	txDropped      []int
}

func (r *resolvedIndices) hasAny() bool {
	return len(r.rxOutOfBuffer) > 0 ||
		len(r.rxDiscardsPhy) > 0 ||
		len(r.rxMissedErrors) > 0 ||
		len(r.rxCRCErrors) > 0 ||
		len(r.txDropped) > 0
}

// resolveDropIndices maps ethtool -S stat names to normalized drop buckets for
// the given kernel driver. Aggregate counters take precedence over per-queue
// sums to avoid double-counting.
func resolveDropIndices(driver string, names []string) *resolvedIndices {
	r := &resolvedIndices{
		driver: driver,
		nStats: len(names),
	}
	if len(names) == 0 {
		return r
	}

	// Build a name -> first index lookup for exact aggregate matches.
	byName := make(map[string]int, len(names))
	for i, name := range names {
		if _, exists := byName[name]; !exists {
			byName[name] = i
		}
	}

	pickFirst := func(candidates ...string) []int {
		for _, c := range candidates {
			if idx, ok := byName[c]; ok {
				return []int{idx}
			}
		}
		return nil
	}

	matchPerQueue := func(prefix, suffix string) []int {
		var out []int
		for i, name := range names {
			if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) && len(name) > len(prefix)+len(suffix) {
				mid := name[len(prefix) : len(name)-len(suffix)]
				allDigits := true
				for j := 0; j < len(mid); j++ {
					if mid[j] < '0' || mid[j] > '9' {
						allDigits = false
						break
					}
				}
				if allDigits {
					out = append(out, i)
				}
			}
		}
		return out
	}

	switch driver {
	case "mlx5_core":
		r.rxOutOfBuffer = pickFirst("rx_out_of_buffer")
		r.rxDiscardsPhy = pickFirst("rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("rx_crc_errors_phy", "rx_crc_errors")
		r.txDropped = pickFirst("tx_discards_phy", "tx_dropped")

	case "ice":
		// Linux ice_ethtool.c exports VSI counters (rx_alloc_fail, rx_buf_failed,
		// rx_discards, rx_dropped) alongside PF hardware counters suffixed with
		// ".nic" (rx_dropped.nic, rx_crc_errors.nic, tx_dropped_link_down.nic).
		// Prefer PF ".nic" counters where present so PF and VSI counters are
		// never double-counted (#20060).
		r.rxOutOfBuffer = pickFirst("rx_alloc_fail", "rx_buf_failed", "rx_buf_alloc_fail", "rx_out_of_buffer")
		r.rxDiscardsPhy = pickFirst("rx_dropped.nic", "rx_discards", "rx_dropped", "rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("rx_crc_errors.nic", "rx_crc_errors")
		r.txDropped = pickFirst("tx_dropped_link_down.nic", "tx_dropped_link_down", "tx_discards", "tx_dropped")

	case "i40e":
		// Linux i40e_ethtool.c exports port.rx_discards (not port.rx_dropped),
		// port.rx_crc_errors, port.tx_dropped_link_down, rx_missed_errors, and
		// rx_alloc_fail/rx_buf_failed (#20060).
		r.rxOutOfBuffer = pickFirst("rx_alloc_fail", "rx_buf_failed", "rx_buff_failed", "rx_out_of_buffer")
		r.rxDiscardsPhy = pickFirst("port.rx_discards", "rx_discards", "port.rx_dropped", "rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("port.rx_crc_errors", "rx_crc_errors")
		r.txDropped = pickFirst("port.tx_dropped_link_down", "tx_dropped_link_down", "tx_discards", "tx_dropped")

	case "ixgbe":
		r.rxOutOfBuffer = pickFirst("alloc_rx_buff_failed", "rx_no_buffer_count", "rx_out_of_buffer")
		r.rxDiscardsPhy = pickFirst("rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("rx_crc_errors")
		r.txDropped = pickFirst("tx_dropped")

	case "ena":
		r.rxOutOfBuffer = pickFirst("rx_drops", "rx_overruns", "rx_out_of_buffer")
		if len(r.rxOutOfBuffer) == 0 {
			r.rxOutOfBuffer = matchPerQueue("queue_", "_rx_drops")
		}
		if len(r.rxOutOfBuffer) == 0 {
			// Upstream Linux ena_ethtool.c exports queue_N_rx_page_alloc_fail
			// and queue_N_rx_skb_alloc_fail alongside queue_N_rx_empty_rx_ring;
			// prefer the actual RX allocation-failure counters so they are not
			// shadowed by empty_rx_ring (#20060).
			allocFail := matchPerQueue("queue_", "_rx_page_alloc_fail")
			allocFail = append(allocFail, matchPerQueue("queue_", "_rx_skb_alloc_fail")...)
			r.rxOutOfBuffer = allocFail
		}
		if len(r.rxOutOfBuffer) == 0 {
			r.rxOutOfBuffer = matchPerQueue("queue_", "_rx_empty_rx_ring")
		}
		r.rxDiscardsPhy = pickFirst("rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("rx_crc_errors")
		r.txDropped = pickFirst("tx_drops", "tx_dropped")
		if len(r.txDropped) == 0 {
			r.txDropped = matchPerQueue("queue_", "_tx_drops")
		}

	case "virtio_net":
		// Linux virtio_net.c formats per-queue stats as rx%u_%s / tx%u_%s
		// (e.g. rx0_drops, tx0_drops) and hardware queue stats as
		// rx%u_hw_drop_overruns / tx%u_hw_drops / tx%u_hw_drop_malformed; keep
		// legacy rx_queue_%u_drops as fallback without matching rx%u_xdp_drops
		// (#20060).
		r.rxOutOfBuffer = matchPerQueue("rx", "_drops")
		if len(r.rxOutOfBuffer) == 0 {
			r.rxOutOfBuffer = matchPerQueue("rx_queue_", "_drops")
		}
		r.rxDiscardsPhy = matchPerQueue("rx", "_hw_drop_overruns")
		r.txDropped = matchPerQueue("tx", "_drops")
		if len(r.txDropped) == 0 {
			hwTx := matchPerQueue("tx", "_hw_drops")
			if len(hwTx) == 0 {
				hwTx = matchPerQueue("tx", "_hw_drop_malformed")
			}
			r.txDropped = hwTx
		}
		if len(r.txDropped) == 0 {
			r.txDropped = matchPerQueue("tx_queue_", "_drops")
		}

	default:
		r.rxOutOfBuffer = pickFirst("rx_out_of_buffer")
		r.rxDiscardsPhy = pickFirst("rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("rx_crc_errors")
		r.txDropped = pickFirst("tx_dropped")
	}

	r.supported = r.hasAny()
	return r
}

// NormalizeStats resolves and sums normalized hardware drop counters from raw
// ethtool -S stat names and values for a given driver.
func NormalizeStats(driver string, names []string, values []uint64) HWDrops {
	r := resolveDropIndices(driver, names)
	return r.apply(values)
}

func (r *resolvedIndices) apply(values []uint64) HWDrops {
	if r == nil || !r.supported {
		return HWDrops{}
	}
	sum := func(indices []int) uint64 {
		var total uint64
		for _, idx := range indices {
			if idx >= 0 && idx < len(values) {
				total += values[idx]
			}
		}
		return total
	}
	return HWDrops{
		Driver:         r.driver,
		Supported:      true,
		RxOutOfBuffer:  sum(r.rxOutOfBuffer),
		RxDiscardsPhy:  sum(r.rxDiscardsPhy),
		RxMissedErrors: sum(r.rxMissedErrors),
		RxCRCErrors:    sum(r.rxCRCErrors),
		TxDropped:      sum(r.txDropped),
	}
}
