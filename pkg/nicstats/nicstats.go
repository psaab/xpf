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
		r.rxOutOfBuffer = pickFirst("rx_buf_alloc_fail", "rx_alloc_fail", "rx_out_of_buffer")
		r.rxDiscardsPhy = pickFirst("rx_discards", "rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("rx_crc_errors")
		r.txDropped = pickFirst("tx_dropped_link_down", "tx_dropped")

	case "i40e":
		r.rxOutOfBuffer = pickFirst("rx_alloc_fail", "rx_buff_failed", "rx_out_of_buffer")
		r.rxDiscardsPhy = pickFirst("port.rx_dropped", "rx_discards", "rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("port.rx_crc_errors", "rx_crc_errors")
		r.txDropped = pickFirst("port.tx_dropped_link_down", "tx_dropped")

	case "ixgbe":
		r.rxOutOfBuffer = pickFirst("alloc_rx_buff_failed", "rx_out_of_buffer")
		r.rxDiscardsPhy = pickFirst("rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("rx_crc_errors")
		r.txDropped = pickFirst("tx_dropped")

	case "ena":
		r.rxOutOfBuffer = pickFirst("rx_drops", "rx_overruns", "rx_out_of_buffer")
		if len(r.rxOutOfBuffer) == 0 {
			r.rxOutOfBuffer = matchPerQueue("queue_", "_rx_drops")
		}
		r.rxDiscardsPhy = pickFirst("rx_discards_phy")
		r.rxMissedErrors = pickFirst("rx_missed_errors")
		r.rxCRCErrors = pickFirst("rx_crc_errors")
		r.txDropped = pickFirst("tx_drops", "tx_dropped")
		if len(r.txDropped) == 0 {
			r.txDropped = matchPerQueue("queue_", "_tx_drops")
		}

	case "virtio_net":
		r.rxOutOfBuffer = matchPerQueue("rx_queue_", "_drops")
		r.txDropped = matchPerQueue("tx_queue_", "_drops")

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
