package trafficgen

import (
	"math/bits"
	"time"
)

// Zero-allocation HDR-style log-linear latency histogram (5 mantissa bits =>
// <= 3.125% bucket width from 1ns to hours in 16 KiB).
const (
	latSubBits  = 5
	latSubCount = 1 << latSubBits
	latLinear   = 2 * latSubCount
	latBuckets  = 2048
)

func latBucket(v uint64) int {
	if v < latLinear {
		return int(v)
	}
	e := bits.Len64(v) - 1
	m := int(v>>(uint(e)-latSubBits)) & (latSubCount - 1)
	i := (e-latSubBits-1)*latSubCount + latLinear + m
	if i >= latBuckets {
		return latBuckets - 1
	}
	return i
}

func latValue(i int) uint64 {
	if i < latLinear {
		return uint64(i)
	}
	e := (i-latLinear)/latSubCount + latSubBits + 1
	m := (i - latLinear) % latSubCount
	return uint64(latSubCount+m) << uint(e-latSubBits)
}

type latHist struct {
	buckets  [latBuckets]uint64
	count    uint64
	negative uint64
	min, max uint64
}

func (h *latHist) add(d int64) {
	if d < 0 {
		h.negative++
		d = 0
	}
	v := uint64(d)
	h.buckets[latBucket(v)]++
	h.count++
	if h.count == 1 || v < h.min {
		h.min = v
	}
	if v > h.max {
		h.max = v
	}
}

func (h *latHist) quantile(q float64) uint64 {
	if h.count == 0 {
		return 0
	}
	want := uint64(q * float64(h.count))
	if want >= h.count {
		want = h.count - 1
	}
	var seen uint64
	for i, n := range h.buckets {
		seen += n
		if seen > want {
			return latValue(i)
		}
	}
	return h.max
}

// LatencyStats summarizes observed one-way packet latency.
type LatencyStats struct {
	Count    uint64        `json:"count"`
	Negative uint64        `json:"negative"`
	Min      time.Duration `json:"-"`
	P50      time.Duration `json:"-"`
	P95      time.Duration `json:"-"`
	P99      time.Duration `json:"-"`
	P999     time.Duration `json:"-"`
	Max      time.Duration `json:"-"`
	MinNs    int64         `json:"minNs"`
	P50Ns    int64         `json:"p50Ns"`
	P95Ns    int64         `json:"p95Ns"`
	P99Ns    int64         `json:"p99Ns"`
	P999Ns   int64         `json:"p999Ns"`
	MaxNs    int64         `json:"maxNs"`
}

func (h *latHist) stats() LatencyStats {
	minV := int64(h.min)
	maxV := int64(h.max)
	clamp := func(v uint64) int64 {
		if h.count > 0 {
			if v < h.min {
				v = h.min
			}
			if v > h.max {
				v = h.max
			}
		}
		return int64(v)
	}
	p50 := clamp(h.quantile(0.50))
	p95 := clamp(h.quantile(0.95))
	p99 := clamp(h.quantile(0.99))
	p999 := clamp(h.quantile(0.999))
	return LatencyStats{
		Count:    h.count,
		Negative: h.negative,
		Min:      time.Duration(minV),
		P50:      time.Duration(p50),
		P95:      time.Duration(p95),
		P99:      time.Duration(p99),
		P999:     time.Duration(p999),
		Max:      time.Duration(maxV),
		MinNs:    minV,
		P50Ns:    p50,
		P95Ns:    p95,
		P99Ns:    p99,
		P999Ns:   p999,
		MaxNs:    maxV,
	}
}

func (l LatencyStats) Measured() bool { return l.Count > 0 }
func (l LatencyStats) Skewed() bool   { return l.Negative > 0 }
