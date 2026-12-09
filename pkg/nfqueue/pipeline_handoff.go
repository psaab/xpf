package nfqueue

import "sort"

// defaultProductionMaxFlowInFlight is the per-5-tuple in-flight reinject
// window used by production enforcing capture (#19392). It stays well below
// Rust's IPSEC_INNER_MAX_INFLIGHT_PER_FLOW (128), IPSEC_INNER_QUEUE_DEPTH
// (128), and IPSEC_INNER_SLAB_CAP (512) while allowing high-rate single flows
// to pipeline up to 16 frames per AF_UNIX round trip.
const DefaultProductionMaxFlowInFlight = 16

// nonBlockingReinjectDrainer is implemented by SocketReinjectSubmitter so
// CapturePipeline.Poll never blocks for a read deadline on an idle completion
// stream (#19392).
type nonBlockingReinjectDrainer interface {
	TryDrainReinjectCompletions(max uint32, hasPending bool) ([]ReinjectCompletion, error)
}

// reinjectCompletionReaderControl is implemented by SocketReinjectSubmitter so
// the capture actor can enable event-driven completion wakeup and join the
// reader goroutine cleanly on Stop without closing the submit stream.
type reinjectCompletionReaderControl interface {
	StartCompletionReader() <-chan struct{}
	StopCompletionReader()
}

type reinjectBufferedCompletionChecker interface {
	HasBufferedCompletions() bool
}

type handoffLane struct {
	frames []CaptureFrame
	head   int
	count  int
	active bool
}

func (l *handoffLane) push(frame CaptureFrame) {
	if l.count == len(l.frames) {
		newCap := len(l.frames) * 2
		if newCap < 16 {
			newCap = 16
		}
		next := make([]CaptureFrame, newCap)
		if l.count > 0 {
			first := copy(next, l.frames[l.head:])
			copy(next[first:], l.frames[:l.head])
		}
		l.frames = next
		l.head = 0
	}
	tail := (l.head + l.count) % len(l.frames)
	l.frames[tail] = frame
	l.count++
}

func (l *handoffLane) pop() CaptureFrame {
	frame := l.frames[l.head]
	l.frames[l.head] = CaptureFrame{}
	l.head = (l.head + 1) % len(l.frames)
	l.count--
	if l.count == 0 {
		l.head = 0
	}
	return frame
}

// captureHandoff is a node-wide bounded, per-queue isolated, round-robin
// handoff structure (#19392). Every registered queue is guaranteed a reserved
// share of totalCap so a deny-only flood on one peer/tunnel cannot exhaust
// handoff slots or head-of-line starve unrelated tunnels' legitimate FORWARD
// frames, while idle capacity remains available as a shared burst pool.
type captureHandoff struct {
	cap          int
	laneCount    int
	total        int
	reservedUsed int
	lanes        map[uint16]*handoffLane
	readyQueues  []uint16
}

func newCaptureHandoff(totalCap, registeredQueues int) captureHandoff {
	if totalCap < 1 {
		totalCap = 1
	}
	if registeredQueues < 1 {
		registeredQueues = 1
	}
	return captureHandoff{
		cap:       totalCap,
		laneCount: registeredQueues,
		lanes:     make(map[uint16]*handoffLane, registeredQueues),
	}
}

func (h *captureHandoff) effectiveLaneCount() int {
	n := h.laneCount
	if len(h.lanes) > n {
		n = len(h.lanes)
	}
	if n < 1 {
		return 1
	}
	return n
}

func (h *captureHandoff) reservedPerLane(n int) int {
	if n <= 1 {
		return h.cap
	}
	r := h.cap / (2 * n)
	if r == 0 && h.cap >= n {
		r = 1
	}
	return r
}

func (h *captureHandoff) recomputeReservedUsed(n int) {
	r := h.reservedPerLane(n)
	used := 0
	for _, lane := range h.lanes {
		if lane.count < r {
			used += lane.count
		} else {
			used += r
		}
	}
	h.reservedUsed = used
}

func (h *captureHandoff) push(qid uint16, frame CaptureFrame, registeredQueues int) bool {
	if h.cap <= 0 || h.total >= h.cap {
		return false
	}
	if h.lanes == nil {
		h.lanes = make(map[uint16]*handoffLane)
	}
	recompute := false
	if registeredQueues > h.laneCount {
		h.laneCount = registeredQueues
		recompute = true
	}
	lane := h.lanes[qid]
	if lane == nil {
		lane = &handoffLane{}
		h.lanes[qid] = lane
		if len(h.lanes) > h.laneCount {
			h.laneCount = len(h.lanes)
			recompute = true
		}
	}
	if recompute {
		h.recomputeReservedUsed(h.laneCount)
	}
	n := h.effectiveLaneCount()
	if n <= 1 {
		lane.push(frame)
		h.total++
		h.reservedUsed = h.total
	} else {
		r := h.reservedPerLane(n)
		sharedCap := h.cap - n*r
		maxPerLane := h.cap - (n-1)*r
		if lane.count < r {
			lane.push(frame)
			h.reservedUsed++
			h.total++
		} else {
			sharedUsed := h.total - h.reservedUsed
			if sharedUsed >= sharedCap || lane.count >= maxPerLane {
				return false
			}
			lane.push(frame)
			h.total++
		}
	}
	if !lane.active {
		lane.active = true
		h.readyQueues = append(h.readyQueues, qid)
	}
	return true
}

func (h *captureHandoff) popBatch(dst []CaptureFrame, max int) []CaptureFrame {
	if max <= 0 || h.total == 0 || len(h.readyQueues) == 0 {
		return dst
	}
	n := h.effectiveLaneCount()
	r := h.reservedPerLane(n)
	if len(h.readyQueues) == 1 {
		qid := h.readyQueues[0]
		lane := h.lanes[qid]
		for len(dst) < max && lane.count > 0 {
			frame := lane.pop()
			if lane.count < r {
				h.reservedUsed--
			}
			h.total--
			dst = append(dst, frame)
		}
		if lane.count == 0 {
			lane.active = false
			h.readyQueues = h.readyQueues[:0]
		}
		return dst
	}
	for len(dst) < max && len(h.readyQueues) > 0 {
		qid := h.readyQueues[0]
		copy(h.readyQueues, h.readyQueues[1:])
		h.readyQueues = h.readyQueues[:len(h.readyQueues)-1]
		lane := h.lanes[qid]
		if lane == nil || lane.count == 0 {
			if lane != nil {
				lane.active = false
			}
			continue
		}
		frame := lane.pop()
		if lane.count < r {
			h.reservedUsed--
		}
		h.total--
		dst = append(dst, frame)
		if lane.count > 0 {
			h.readyQueues = append(h.readyQueues, qid)
		} else {
			lane.active = false
		}
	}
	return dst
}

func (h *captureHandoff) popOne() (CaptureFrame, bool) {
	var one [1]CaptureFrame
	got := h.popBatch(one[:0], 1)
	if len(got) == 0 {
		return CaptureFrame{}, false
	}
	return got[0], true
}

func (h *captureHandoff) drainAll() []CaptureFrame {
	if h.total == 0 {
		return nil
	}
	out := make([]CaptureFrame, 0, h.total)
	for _, qid := range h.readyQueues {
		lane := h.lanes[qid]
		if lane == nil {
			continue
		}
		for lane.count > 0 {
			out = append(out, lane.pop())
		}
		lane.active = false
	}
	h.readyQueues = h.readyQueues[:0]
	h.total = 0
	h.reservedUsed = 0
	return out
}

func (f *flowState) inFlightCount() int {
	if len(f.inFlight) > 0 {
		return len(f.inFlight)
	}
	if f.pending != nil {
		return 1
	}
	return 0
}

func (f *flowState) addInFlight(item *pendingReinject) {
	if len(f.inFlight) == 0 && f.pending != nil {
		f.inFlight = append(f.inFlight, f.pending)
	}
	f.inFlight = append(f.inFlight, item)
	f.pending = f.inFlight[0]
}

func (f *flowState) removeInFlight(item *pendingReinject) bool {
	if len(f.inFlight) == 0 {
		if f.pending == item {
			f.pending = nil
			return true
		}
		return false
	}
	for i, cur := range f.inFlight {
		if cur == item {
			copy(f.inFlight[i:], f.inFlight[i+1:])
			f.inFlight[len(f.inFlight)-1] = nil
			f.inFlight = f.inFlight[:len(f.inFlight)-1]
			if len(f.inFlight) > 0 {
				f.pending = f.inFlight[0]
			} else {
				f.pending = nil
			}
			return true
		}
	}
	return false
}

func (f *flowState) removeInFlightByPacket(pkt *Packet) bool {
	if len(f.inFlight) == 0 {
		if f.pending != nil && f.pending.frame.Packet == pkt {
			f.pending = nil
			return true
		}
		return false
	}
	for i, cur := range f.inFlight {
		if cur != nil && cur.frame.Packet == pkt {
			copy(f.inFlight[i:], f.inFlight[i+1:])
			f.inFlight[len(f.inFlight)-1] = nil
			f.inFlight = f.inFlight[:len(f.inFlight)-1]
			if len(f.inFlight) > 0 {
				f.pending = f.inFlight[0]
			} else {
				f.pending = nil
			}
			return true
		}
	}
	return false
}

func (f *flowState) containsInFlight(item *pendingReinject) bool {
	if f.pending == item {
		return true
	}
	for _, cur := range f.inFlight {
		if cur == item {
			return true
		}
	}
	return false
}

func (f *flowState) removeFrameByPacket(pkt *Packet) bool {
	for i, frame := range f.frames {
		if frame.Packet == pkt {
			copy(f.frames[i:], f.frames[i+1:])
			f.frames[len(f.frames)-1] = CaptureFrame{}
			f.frames = f.frames[:len(f.frames)-1]
			return true
		}
	}
	return false
}

func (f *flowState) isIdle() bool {
	return len(f.frames) == 0 && len(f.inFlight) == 0 && f.pending == nil && !f.dispatching && f.finishing == 0 && f.retiring == 0
}

func (p *CapturePipeline) signalWakeup() {
	if p == nil || p.handoffNotify == nil {
		return
	}
	select {
	case p.handoffNotify <- struct{}{}:
	default:
	}
}

// Wakeup returns a 1-buffered channel signaled when new handoff frames or
// verdict retries arrive so the capture actor can wake immediately (#19392).
func (p *CapturePipeline) Wakeup() <-chan struct{} {
	if p == nil {
		return nil
	}
	return p.handoffNotify
}

// StartCompletionReader enables event-driven completion notifications on the
// configured submitter when supported and returns its wakeup channel.
func (p *CapturePipeline) StartCompletionReader() <-chan struct{} {
	if p == nil || p.submitter == nil {
		return nil
	}
	if ctrl, ok := p.submitter.(reinjectCompletionReaderControl); ok {
		return ctrl.StartCompletionReader()
	}
	return nil
}

// StopCompletionReader halts and joins any event-driven completion reader.
func (p *CapturePipeline) StopCompletionReader() {
	if p == nil || p.submitter == nil {
		return
	}
	if ctrl, ok := p.submitter.(reinjectCompletionReaderControl); ok {
		ctrl.StopCompletionReader()
	}
}

// HasHandoff reports whether any frames remain queued in the handoff lanes.
func (p *CapturePipeline) HasHandoff() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	has := p.handoff.total > 0
	p.mu.Unlock()
	return has
}

// HasReadyWork reports whether immediate handoff frames or buffered
// completions/errors are ready to process without waiting for another event.
func (p *CapturePipeline) HasReadyWork() bool {
	if p == nil {
		return false
	}
	if p.HasHandoff() {
		return true
	}
	if chk, ok := p.submitter.(reinjectBufferedCompletionChecker); ok {
		return chk.HasBufferedCompletions()
	}
	return false
}

// HasPendingWork reports whether any in-flight reinject requests, deferred
// verdict retries, or queued handoff frames require active sweeping.
func (p *CapturePipeline) HasPendingWork() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	has := len(p.pending) > 0 || len(p.verdictRetries) > 0 || p.handoff.total > 0
	p.mu.Unlock()
	return has
}

// reserveFinishFrameLocked detaches frame from flow.frames (and optionally
// removes removePending from flow.inFlight) under the caller's existing p.mu
// lock, reserving flow.finishing++ atomically so no concurrent Drain/Poll/
// Cancel can observe a half-removed head or re-submit an in-flight packet
// (#19392).
func (p *CapturePipeline) reserveFinishFrameLocked(
	frame CaptureFrame,
	removePending *pendingReinject,
) (flowKey string, flowInstance *flowState) {
	if frame.Packet == nil {
		return "", nil
	}
	flowKey = frame.FlowKey
	flow := p.flows[flowKey]
	if flow == nil {
		return flowKey, nil
	}
	if removePending != nil {
		flow.removeInFlight(removePending)
	}
	if flow.removeFrameByPacket(frame.Packet) {
		flowInstance = flow
		flow.finishing++
	}
	return flowKey, flowInstance
}

func (p *CapturePipeline) finishReservedFrame(frame CaptureFrame, verdict Verdict, flowKey string, flowInstance *flowState) {
	if frame.Packet == nil {
		return
	}
	err := p.terminalFrame(frame, verdict)
	p.completeFinishFrame(frame, verdict, flowKey, flowInstance, err)
}

func (p *CapturePipeline) releaseClaimedFlowsLocked(frames []CaptureFrame) {
	for _, frame := range frames {
		if flow := p.flows[frame.FlowKey]; flow != nil {
			flow.dispatching = false
			if flow.isIdle() {
				delete(p.flows, frame.FlowKey)
			}
		}
	}
}

func (p *CapturePipeline) eligibleLockedWithWindow(window int) []CaptureFrame {
	if window < 1 {
		window = 1
	}
	type flowCandidate struct {
		flow  *flowState
		owner string
		start int
		limit int
	}
	byOwner := make(map[string][]*flowCandidate)
	for _, flow := range p.flows {
		if flow.dispatching || flow.finishing > 0 || flow.retiring > 0 {
			continue
		}
		inFlight := flow.inFlightCount()
		if len(flow.frames) <= inFlight {
			continue
		}
		first := flow.frames[inFlight]
		avail := 0
		if first.phase != PipelineEnforcing {
			if inFlight > 0 {
				continue
			}
			avail = 1
		} else {
			if inFlight >= window {
				continue
			}
			maxTake := min(window-inFlight, len(flow.frames)-inFlight)
			for k := 0; k < maxTake; k++ {
				f := flow.frames[inFlight+k]
				if f.phase != PipelineEnforcing || f.origin.Owner != first.origin.Owner {
					break
				}
				avail++
			}
		}
		if avail == 0 {
			continue
		}
		byOwner[first.origin.Owner] = append(byOwner[first.origin.Owner], &flowCandidate{
			flow:  flow,
			owner: first.origin.Owner,
			start: inFlight,
			limit: inFlight + avail,
		})
	}
	if len(byOwner) == 0 {
		return nil
	}
	owners := make([]string, 0, len(byOwner))
	for owner := range byOwner {
		owners = append(owners, owner)
	}
	sort.Strings(owners)

	var frames []CaptureFrame
	for _, owner := range owners {
		candidates := byOwner[owner]
		taken := 0
		// Round-robin across flows of the same owner up to p.batchCap so no
		// single flow monopolizes a submit batch while single flows still fill
		// up to their full in-flight window.
		for taken < p.batchCap {
			progressed := false
			for _, cand := range candidates {
				if taken >= p.batchCap {
					break
				}
				if cand.start >= cand.limit {
					continue
				}
				cand.flow.dispatching = true
				frames = append(frames, cand.flow.frames[cand.start])
				cand.start++
				taken++
				progressed = true
			}
			if !progressed {
				break
			}
		}
	}
	return frames
}

// retireFlowLocked detaches non-in-flight queued followers from flow for
// terminal DROP while preserving any still-live sibling entries in
// flow.inFlight (unconditionally, without gating on p.pending) so sibling
// completions/timeouts/failPending never double-DROP and MaxFlowInFlight
// stays enforced until all siblings drain (#19392).
func (p *CapturePipeline) retireFlowLocked(key string, flow *flowState, removePending *pendingReinject) []CaptureFrame {
	if removePending != nil {
		flow.removeInFlight(removePending)
	}
	if flow.inFlightCount() == 0 {
		remaining := append([]CaptureFrame(nil), flow.frames...)
		flow.frames = nil
		delete(p.flows, key)
		return remaining
	}
	owned := make(map[*Packet]struct{}, flow.inFlightCount())
	if len(flow.inFlight) > 0 {
		for _, cur := range flow.inFlight {
			if cur != nil && cur.frame.Packet != nil {
				owned[cur.frame.Packet] = struct{}{}
			}
		}
	} else if flow.pending != nil && flow.pending.frame.Packet != nil {
		owned[flow.pending.frame.Packet] = struct{}{}
	}
	kept := make([]CaptureFrame, 0, len(owned))
	remaining := make([]CaptureFrame, 0, len(flow.frames))
	for _, frame := range flow.frames {
		if _, isInFlight := owned[frame.Packet]; isInFlight {
			kept = append(kept, frame)
		} else {
			remaining = append(remaining, frame)
		}
	}
	flow.frames = kept
	return remaining
}

func (p *CapturePipeline) retireFlow(key string) {
	p.mu.Lock()
	flow := p.flows[key]
	if flow == nil {
		p.mu.Unlock()
		return
	}
	remaining := p.retireFlowLocked(key, flow, nil)
	p.mu.Unlock()
	for _, frame := range remaining {
		p.finishFrame(frame, VerdictDrop)
	}
}

func (p *CapturePipeline) retireFlowIfSame(key string, expected *flowState) {
	if p == nil || expected == nil {
		return
	}
	p.mu.Lock()
	if p.flows[key] != expected {
		p.mu.Unlock()
		return
	}
	remaining := p.retireFlowLocked(key, expected, nil)
	p.mu.Unlock()
	for _, frame := range remaining {
		p.finishFrame(frame, VerdictDrop)
	}
}

// markFlowRetiringLocked raises the per-flow retirement fence under p.mu so
// concurrent Drain/Cancel/Poll cannot dispatch followers (or mis-index
// flow.frames[inFlight] after finishFrame removes the head) across either the
// pre-finishFrame window or the post-finishFrame / pre-retirePendingFlow
// window (#13975, #19392).
func (p *CapturePipeline) markFlowRetiringLocked(pending *pendingReinject) {
	if p == nil || pending == nil || pending.retiringArmed {
		return
	}
	flow := p.flows[pending.frame.FlowKey]
	if flow == nil || !flow.containsInFlight(pending) {
		return
	}
	pending.retiringArmed = true
	flow.retiring++
}

// retirePendingFlow binds deferred retirement to an admitted in-flight entry.
// Keeping that entry in flow.inFlight/flow.pending and holding flow.retiring
// until this transition prevents dispatch of its followers across both the
// pre-finishFrame and post-finishFrame retirement windows; the pointer check
// also prevents a stale callback from deleting a fresh flow with the same key,
// and preserves any sibling in-flight entries so no packet receives a
// duplicate terminal verdict.
func (p *CapturePipeline) retirePendingFlow(pending *pendingReinject) {
	if p == nil || pending == nil {
		return
	}
	p.mu.Lock()
	flow := p.flows[pending.frame.FlowKey]
	if flow == nil || !flow.containsInFlight(pending) {
		pending.retiringArmed = false
		p.mu.Unlock()
		return
	}
	if pending.retiringArmed {
		pending.retiringArmed = false
		if flow.retiring > 0 {
			flow.retiring--
		}
	}
	remaining := p.retireFlowLocked(pending.frame.FlowKey, flow, pending)
	p.mu.Unlock()
	for _, frame := range remaining {
		p.finishFrame(frame, VerdictDrop)
	}
}
