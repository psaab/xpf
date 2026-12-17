package trafficgen

import (
	"context"
	"fmt"
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const (
	seqWindowBits       = 256   // 64 in seenMask + 192 in seenHi (zero-alloc reorder window)
	maxTrackedGaps      = 4096  // bounded per-flow outstanding gap map for deep reordering
	maxTotalTrackedGaps = 65536 // bounded sink-wide total outstanding gaps across all flows
	seqHalfSpace        = uint64(1) << 31
)

type flowSeqState struct {
	last            uint32              // highest modular 32-bit sequence number seen (RFC 1982 half-space)
	seenMask        uint64              // bit i (0..63) corresponds to seq == last - i (mod 2^32)
	seenHi          [3]uint64           // bit i-64 in seenHi[(i-64)/64] corresponds to seq == last - i (64..255)
	span            uint64              // total forward advance from flow start (capped at 2^31)
	gapAge          uint64              // upper bound on age (last - g) of entries in missing; 0 when missing is empty
	missing         map[uint32]struct{} // gaps that aged out of the 256-packet window (lazy, bounded)
	horizonExceeded bool                // true if gap tracking overflowed bounds or ambiguity bound hit
	initialized     bool
}

func (st *flowSeqState) word(i uint64) uint64 {
	if i == 0 {
		return st.seenMask
	}
	return st.seenHi[i-1]
}

func (st *flowSeqState) hasBit(delta uint64) bool {
	if delta < 64 {
		return st.seenMask&(uint64(1)<<delta) != 0
	}
	return st.seenHi[(delta-64)/64]&(uint64(1)<<((delta-64)%64)) != 0
}

func (st *flowSeqState) setBit(delta uint64) {
	if delta < 64 {
		st.seenMask |= uint64(1) << delta
		return
	}
	st.seenHi[(delta-64)/64] |= uint64(1) << ((delta - 64) % 64)
}

func (s *Sink) clearFlowMissing(st *flowSeqState) {
	if n := len(st.missing); n > 0 {
		s.totalMissing -= n
		if s.totalMissing < 0 {
			s.totalMissing = 0
		}
	}
	st.missing = nil
	st.gapAge = 0
}

func (s *Sink) tripHorizon(st *flowSeqState) {
	st.horizonExceeded = true
	s.clearFlowMissing(st)
	atomic.StoreUint32(&s.lossIndeterminate, 1)
}

func (s *Sink) recordMissing(st *flowSeqState, seq uint32, age uint64) bool {
	if st.horizonExceeded {
		return false
	}
	if st.missing != nil {
		if _, exists := st.missing[seq]; exists {
			if age > st.gapAge {
				st.gapAge = age
			}
			return true
		}
	}
	if len(st.missing) >= maxTrackedGaps || s.totalMissing >= maxTotalTrackedGaps {
		s.tripHorizon(st)
		return false
	}
	if st.missing == nil {
		st.missing = make(map[uint32]struct{}, 8)
	}
	st.missing[seq] = struct{}{}
	s.totalMissing++
	if age > st.gapAge {
		st.gapAge = age
	}
	return true
}

func (s *Sink) recordExpiredBits(st *flowSeqState, shift uint64) bool {
	if shift == 0 || st.horizonExceeded {
		return !st.horizonExceeded
	}
	lo := uint64(0)
	if shift < seqWindowBits {
		lo = seqWindowBits - shift
	}
	hi := uint64(seqWindowBits - 1)
	if st.span < hi {
		hi = st.span
	}
	if lo > hi {
		return true
	}
	for wi := lo / 64; wi <= hi/64; wi++ {
		wStart := wi * 64
		bLo := uint64(0)
		if lo > wStart {
			bLo = lo - wStart
		}
		bHi := uint64(63)
		if hi < wStart+63 {
			bHi = hi - wStart
		}
		width := bHi - bLo + 1
		var mask uint64
		if width == 64 {
			mask = ^uint64(0)
		} else {
			mask = ((uint64(1) << width) - 1) << bLo
		}
		missingBits := (^st.word(wi)) & mask
		for missingBits != 0 {
			b := uint64(bits.TrailingZeros64(missingBits))
			missingBits &= missingBits - 1
			d := wStart + b
			if !s.recordMissing(st, st.last-uint32(d), d+shift) {
				return false
			}
		}
	}
	return true
}

func (st *flowSeqState) shiftWindow(shift uint64) {
	if shift >= seqWindowBits {
		st.seenMask = 1
		st.seenHi = [3]uint64{}
		return
	}
	w := [4]uint64{st.seenMask, st.seenHi[0], st.seenHi[1], st.seenHi[2]}
	wordShift := int(shift / 64)
	bitShift := shift % 64
	var nw [4]uint64
	for i := 3; i >= wordShift; i-- {
		src := i - wordShift
		nw[i] = w[src] << bitShift
		if bitShift > 0 && src > 0 {
			nw[i] |= w[src-1] >> (64 - bitShift)
		}
	}
	nw[0] |= 1
	st.seenMask = nw[0]
	st.seenHi[0] = nw[1]
	st.seenHi[1] = nw[2]
	st.seenHi[2] = nw[3]
}

func (s *Sink) advanceSpanAndCheckGapAge(st *flowSeqState, shift uint64) {
	if st.span < seqHalfSpace {
		st.span += shift
		if st.span >= seqHalfSpace {
			st.span = seqHalfSpace
		}
	}
	if len(st.missing) == 0 || st.gapAge < seqHalfSpace {
		return
	}
	// Tightly recheck actual ages of remaining tracked gaps before tripping
	// half-space ambiguity (gapAge is an upper bound that does not shrink
	// when older entries are deleted).
	var maxAge uint64
	for g := range st.missing {
		age := uint64(st.last - g)
		if age >= seqHalfSpace {
			s.tripHorizon(st)
			return
		}
		if age > maxAge {
			maxAge = age
		}
	}
	st.gapAge = maxAge
}

// Sink receives frames, validates integrity (XPFT magic + IEEE CRC32), tracks
// per-flow sequence windows for exact loss/duplication/reordering accounting,
// separates foreign non-XPFT background frames from CRC-corrupt XPFT frames,
// and records one-way latency histograms.
type Sink struct {
	rx RxBackend

	recv              uint64
	valid             uint64
	bytes             uint64
	loss              uint64
	dup               uint64
	reorder           uint64
	corrupt           uint64
	foreign           uint64
	flows             uint64
	rxDrops           uint64 // kernel/socket receive-queue overflow drops reported by RxBackend (#20149)
	lossIndeterminate uint32 // atomic bool: 1 if reorder/gap tracking horizon was exceeded

	activeStart int64 // atomic unix nanos
	activeEnd   int64 // atomic unix nanos

	// Single-goroutine sequence tracking touched only inside Run/HandleFrame.
	flowState    []flowSeqState
	totalMissing int

	latMu sync.Mutex
	lat   latHist
}

func NewSink(rx RxBackend) *Sink {
	return &Sink{rx: rx, flowState: make([]flowSeqState, 1<<16)}
}

func (s *Sink) Received() uint64        { return atomic.LoadUint64(&s.recv) }
func (s *Sink) Valid() uint64           { return atomic.LoadUint64(&s.valid) }
func (s *Sink) Bytes() uint64           { return atomic.LoadUint64(&s.bytes) }
func (s *Sink) Loss() uint64            { return atomic.LoadUint64(&s.loss) }
func (s *Sink) Dup() uint64             { return atomic.LoadUint64(&s.dup) }
func (s *Sink) Reorder() uint64         { return atomic.LoadUint64(&s.reorder) }
func (s *Sink) Corrupt() uint64         { return atomic.LoadUint64(&s.corrupt) }
func (s *Sink) Foreign() uint64         { return atomic.LoadUint64(&s.foreign) }
func (s *Sink) FlowsSeen() uint64       { return atomic.LoadUint64(&s.flows) }
func (s *Sink) RxDrops() uint64         { return atomic.LoadUint64(&s.rxDrops) }
func (s *Sink) LossIndeterminate() bool { return atomic.LoadUint32(&s.lossIndeterminate) != 0 }

// SampleRxDrops drains any newly reported receive-queue overflow drops from
// s.rx (when it implements RxDropReporter) and returns the cumulative total.
func (s *Sink) SampleRxDrops() uint64 {
	drops, _ := s.SampleRxDropsErr()
	return drops
}

// SampleRxDropsErr drains newly reported receive-queue overflow drops from
// s.rx and returns both the cumulative total and any non-recoverable
// statistics read error (when DrainRxDrops failed without positive drops,
// #20614).
func (s *Sink) SampleRxDropsErr() (uint64, error) {
	var sampleErr error
	if rep, ok := s.rx.(RxDropReporter); ok {
		d, err := rep.DrainRxDrops()
		if d > 0 {
			atomic.AddUint64(&s.rxDrops, d)
		}
		if err != nil && d == 0 {
			sampleErr = err
		}
	}
	return atomic.LoadUint64(&s.rxDrops), sampleErr
}

func (s *Sink) Latency() LatencyStats {
	s.latMu.Lock()
	defer s.latMu.Unlock()
	return s.lat.stats()
}

func (s *Sink) recordActive(ts int64) {
	if ts <= 0 {
		return
	}
	start := atomic.LoadInt64(&s.activeStart)
	if start == 0 || ts < start {
		atomic.StoreInt64(&s.activeStart, ts)
	}
	end := atomic.LoadInt64(&s.activeEnd)
	if ts > end {
		atomic.StoreInt64(&s.activeEnd, ts)
	}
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

	arrived := rxNanos
	if arrived == 0 {
		arrived = time.Now().UnixNano()
	}
	s.recordActive(arrived)

	if parsed.TS != 0 {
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
			if uint64(sq) >= seqWindowBits {
				beyond := uint64(sq) - seqWindowBits + 1
				if beyond > maxTrackedGaps || uint64(s.totalMissing)+beyond > maxTotalTrackedGaps {
					s.tripHorizon(st)
				} else {
					for k := uint64(0); k < beyond; k++ {
						if !s.recordMissing(st, uint32(k), uint64(sq)-k) {
							break
						}
					}
				}
			}
		}
		st.last = sq
		st.seenMask = 1
		st.seenHi = [3]uint64{}
		st.span = uint64(sq)
		if st.span >= seqHalfSpace {
			st.span = seqHalfSpace
		}
		st.initialized = true
		return
	}

	// RFC 1982 32-bit modular ordering: forward jumps lie in [1, 2^31-1];
	// older/late packets lie in [-2^31, -1] (ambiguity bound 2^31).
	diff := int32(sq - st.last)
	switch {
	case diff == 1:
		if len(st.missing) > 0 {
			st.gapAge++
		}
		if st.span >= seqWindowBits-1 && (st.seenHi[2]>>63) == 0 {
			s.recordMissing(st, st.last-uint32(seqWindowBits-1), seqWindowBits)
		}
		st.seenHi[2] = (st.seenHi[2] << 1) | (st.seenHi[1] >> 63)
		st.seenHi[1] = (st.seenHi[1] << 1) | (st.seenHi[0] >> 63)
		st.seenHi[0] = (st.seenHi[0] << 1) | (st.seenMask >> 63)
		st.seenMask = (st.seenMask << 1) | 1
		st.last = sq
		s.advanceSpanAndCheckGapAge(st, 1)
	case diff > 1:
		gap := uint64(diff - 1)
		atomic.AddUint64(&s.loss, gap)
		shift := uint64(diff)
		if len(st.missing) > 0 && !st.horizonExceeded {
			st.gapAge += shift
		}
		s.recordExpiredBits(st, shift)
		if shift > seqWindowBits && !st.horizonExceeded {
			beyond := shift - seqWindowBits
			if beyond > maxTrackedGaps ||
				uint64(len(st.missing))+beyond > maxTrackedGaps ||
				uint64(s.totalMissing)+beyond > maxTotalTrackedGaps {
				s.tripHorizon(st)
			} else {
				for k := uint64(1); k <= beyond; k++ {
					if !s.recordMissing(st, st.last+uint32(k), shift-k) {
						break
					}
				}
			}
		}
		st.shiftWindow(shift)
		st.last = sq
		s.advanceSpanAndCheckGapAge(st, shift)
	case diff == 0:
		atomic.AddUint64(&s.dup, 1)
	default: // diff < 0: older sequence (including wrap-around)
		delta := uint64(st.last - sq)
		if delta < seqWindowBits && delta <= st.span {
			if st.hasBit(delta) {
				atomic.AddUint64(&s.dup, 1)
			} else {
				// Late out-of-order arrival fills a prior gap: count as
				// reorder and reconcile the tentative loss counter.
				st.setBit(delta)
				atomic.AddUint64(&s.reorder, 1)
				decLoss(&s.loss)
			}
		} else if _, ok := st.missing[sq]; ok {
			delete(st.missing, sq)
			s.totalMissing--
			if len(st.missing) == 0 {
				st.missing = nil
				st.gapAge = 0
			}
			atomic.AddUint64(&s.reorder, 1)
			decLoss(&s.loss)
		} else if !st.horizonExceeded && delta < seqHalfSpace && delta <= st.span {
			// Sequence is within the flow's tracked history, all aged-out gaps
			// were recorded without overflow, and sq is not missing => duplicate.
			atomic.AddUint64(&s.dup, 1)
		} else {
			s.tripHorizon(st)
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

// Run receives frames until dur elapses, ctx is cancelled, or the receive
// backend returns a permanent error.
func (s *Sink) Run(ctx context.Context, dur time.Duration) (runErr error) {
	// Clear any pre-trial kernel socket drops accumulated before Run begins,
	// and always collect final trial drops on return (#20149, #20614). Fail
	// closed if receive-drop accounting is unavailable at either boundary so
	// missing frames are never misattributed to the DUT as measured zero drops.
	if rep, ok := s.rx.(RxDropReporter); ok {
		if _, err := rep.DrainRxDrops(); err != nil {
			return fmt.Errorf("clear pre-trial rx drops: %w", err)
		}
	}
	defer func() {
		if _, err := s.SampleRxDropsErr(); err != nil && runErr == nil {
			runErr = fmt.Errorf("sample final rx drops: %w", err)
		}
	}()

	if dur > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dur)
		defer cancel()
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, err := s.rx.Recv(s.HandleFrame)
		if err != nil {
			return err
		}
		if n == 0 {
			runtime.Gosched()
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
