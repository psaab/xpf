package trafficgen

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type flowSeqState struct {
	last        uint32 // highest modular 32-bit sequence number seen (RFC 1982 half-space)
	seenMask    uint64 // bit i corresponds to seq == last - i (mod 2^32, window size 64)
	initialized bool
}

// Sink receives frames, validates integrity (XPFT magic + IEEE CRC32), tracks
// per-flow sequence windows for exact loss/duplication/reordering accounting,
// separates foreign non-XPFT background frames from CRC-corrupt XPFT frames,
// and records one-way latency histograms.
type Sink struct {
	rx RxBackend

	recv    uint64
	valid   uint64
	bytes   uint64
	loss    uint64
	dup     uint64
	reorder uint64
	corrupt uint64
	foreign uint64
	flows   uint64

	activeStart int64 // atomic unix nanos
	activeEnd   int64 // atomic unix nanos

	// Single-goroutine sequence tracking touched only inside Run/HandleFrame.
	flowState []flowSeqState

	latMu sync.Mutex
	lat   latHist
}

func NewSink(rx RxBackend) *Sink {
	return &Sink{rx: rx, flowState: make([]flowSeqState, 1<<16)}
}

func (s *Sink) Received() uint64  { return atomic.LoadUint64(&s.recv) }
func (s *Sink) Valid() uint64     { return atomic.LoadUint64(&s.valid) }
func (s *Sink) Bytes() uint64     { return atomic.LoadUint64(&s.bytes) }
func (s *Sink) Loss() uint64      { return atomic.LoadUint64(&s.loss) }
func (s *Sink) Dup() uint64       { return atomic.LoadUint64(&s.dup) }
func (s *Sink) Reorder() uint64   { return atomic.LoadUint64(&s.reorder) }
func (s *Sink) Corrupt() uint64   { return atomic.LoadUint64(&s.corrupt) }
func (s *Sink) Foreign() uint64   { return atomic.LoadUint64(&s.foreign) }
func (s *Sink) FlowsSeen() uint64 { return atomic.LoadUint64(&s.flows) }

func (s *Sink) Latency() LatencyStats {
	s.latMu.Lock()
	defer s.latMu.Unlock()
	return s.lat.stats()
}

// HandleFrame validates one frame; exported for direct unit testing.
func (s *Sink) HandleFrame(frame []byte, rxNanos int64) {
	atomic.AddUint64(&s.recv, 1)
	atomic.AddUint64(&s.bytes, uint64(len(frame)))
	parsed := ParsePacket(frame)
	if !parsed.IsTrafficgen {
		atomic.AddUint64(&s.foreign, 1)
		return
	}
	if !parsed.Valid {
		atomic.AddUint64(&s.corrupt, 1)
		return
	}
	atomic.AddUint64(&s.valid, 1)

	if parsed.TS != 0 {
		arrived := rxNanos
		if arrived == 0 {
			arrived = time.Now().UnixNano()
		}
		s.latMu.Lock()
		s.lat.add(arrived - int64(parsed.TS))
		s.latMu.Unlock()
	}

	st := &s.flowState[parsed.Flow]
	sq := parsed.Seq
	if !st.initialized {
		atomic.AddUint64(&s.flows, 1)
		if sq > 0 {
			atomic.AddUint64(&s.loss, uint64(sq))
		}
		st.last = sq
		st.seenMask = 1
		st.initialized = true
		return
	}

	// RFC 1982 32-bit modular ordering: forward jumps lie in [1, 2^31-1];
	// older/late packets lie in [-2^31, -1] (ambiguity bound 2^31).
	diff := int32(sq - st.last)
	switch {
	case diff == 1:
		st.seenMask = (st.seenMask << 1) | 1
		st.last = sq
	case diff > 1:
		gap := uint64(diff - 1)
		atomic.AddUint64(&s.loss, gap)
		shift := uint64(diff)
		if shift >= 64 {
			st.seenMask = 1
		} else {
			st.seenMask = (st.seenMask << shift) | 1
		}
		st.last = sq
	case diff == 0:
		atomic.AddUint64(&s.dup, 1)
	default: // diff < 0: older sequence (including wrap-around)
		delta := uint64(st.last - sq)
		if delta < 64 {
			bit := uint64(1) << delta
			if st.seenMask&bit != 0 {
				atomic.AddUint64(&s.dup, 1)
			} else {
				// Late out-of-order arrival fills a prior gap: count as
				// reorder and reconcile the tentative loss counter.
				st.seenMask |= bit
				atomic.AddUint64(&s.reorder, 1)
				decLoss(&s.loss)
			}
		} else {
			atomic.AddUint64(&s.reorder, 1)
		}
	}
}

func decLoss(ptr *uint64) {
	for {
		cur := atomic.LoadUint64(ptr)
		if cur == 0 {
			return
		}
		if atomic.CompareAndSwapUint64(ptr, cur, cur-1) {
			return
		}
	}
}

// Run receives frames until dur elapses or ctx is cancelled.
func (s *Sink) Run(ctx context.Context, dur time.Duration) error {
	if dur > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dur)
		defer cancel()
	}
	var prevValid uint64
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if s.rx.Recv(s.HandleFrame) == 0 {
			runtime.Gosched()
			continue
		}
		if v := s.Valid(); v > prevValid {
			now := time.Now().UnixNano()
			atomic.CompareAndSwapInt64(&s.activeStart, 0, now)
			atomic.StoreInt64(&s.activeEnd, now)
			prevValid = v
		}
	}
}

// ActiveSeconds is the active traffic span between the first and last valid
// frames received. Safe to call concurrently with Run.
func (s *Sink) ActiveSeconds() float64 {
	start := atomic.LoadInt64(&s.activeStart)
	end := atomic.LoadInt64(&s.activeEnd)
	if start == 0 || end <= start {
		return 0
	}
	return float64(end-start) / 1e9
}

// LossPct computes percentage packet loss relative to total expected unique
// packets (excluding duplicates).
func (s *Sink) LossPct() float64 {
	v := s.Valid()
	d := s.Dup()
	unique := uint64(0)
	if v > d {
		unique = v - d
	}
	l := s.Loss()
	if unique+l == 0 {
		return 0
	}
	return 100.0 * float64(l) / float64(unique+l)
}

// ReconcileLoss returns reconciled packet loss and loss percentage for a paired
// run where the generator transmitted sent frames. It accounts for missing tail
// frames and wholly absent flows without double-counting interior sequence gaps
// or duplicates. Corrupted frames are not valid deliveries and therefore count
// toward reconciled loss (consistent with interior sequence-gap accounting and
// separate from the Corrupt diagnostic counter).
func (s *Sink) ReconcileLoss(sent uint64) (uint64, float64) {
	v := s.Valid()
	d := s.Dup()
	unique := uint64(0)
	if v > d {
		unique = v - d
	}
	loss := s.Loss()
	if sent > unique {
		if missing := sent - unique; missing > loss {
			loss = missing
		}
	}
	denom := unique + loss
	if sent > denom {
		denom = sent
	}
	if denom == 0 {
		return 0, 0
	}
	return loss, 100.0 * float64(loss) / float64(denom)
}
