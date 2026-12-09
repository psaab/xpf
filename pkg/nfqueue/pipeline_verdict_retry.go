package nfqueue

import (
	"errors"
	"sort"
)

// verdictRetryCap bounds deferred ErrVerdictTimeout retries per queue (matching
// the kernel's NFQA_CFG_QUEUE_MAXLEN slot limit) so one stalled queue cannot
// starve or evict retries belonging to healthy queues.
const verdictRetryCap = nfqueueQueueMaxLen

type pendingVerdictRetry struct {
	frame        CaptureFrame
	verdict      Verdict
	countStat    bool
	flowKey      string
	flowInstance *flowState
}

func retryQueueID(frame CaptureFrame) uint16 {
	if frame.QueueNumber != 0 {
		return frame.QueueNumber
	}
	if frame.Packet != nil {
		return frame.Packet.QueueID()
	}
	return 0
}

func (p *CapturePipeline) enqueueVerdictRetry(frame CaptureFrame, verdict Verdict, countStat bool, flowKey string, flowInstance *flowState) bool {
	if p == nil || frame.Packet == nil {
		return false
	}
	qid := retryQueueID(frame)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if p.revoked || p.phase == PipelineQuarantine {
		verdict = VerdictDrop
	}
	queued := len(p.verdictRetries[qid]) + p.retryInFlight[qid]
	if queued >= verdictRetryCap {
		return false
	}
	if p.verdictRetries == nil {
		p.verdictRetries = make(map[uint16][]pendingVerdictRetry)
	}
	p.verdictRetries[qid] = append(p.verdictRetries[qid], pendingVerdictRetry{
		frame:        frame,
		verdict:      verdict,
		countStat:    countStat,
		flowKey:      flowKey,
		flowInstance: flowInstance,
	})
	p.signalWakeup()
	return true
}

// downgradeQueuedVerdictRetriesLocked enforces fail-closed DROP on queued
// VerdictAccept retries matching a global or scoped Cancel. Caller must hold
// p.retryFlushMu and p.mu.
func (p *CapturePipeline) downgradeQueuedVerdictRetriesLocked(permitEpoch uint64, queueNumber uint16, queueEpoch uint64) {
	if len(p.verdictRetries) == 0 {
		return
	}
	_ = permitEpoch
	for qid, items := range p.verdictRetries {
		if queueNumber != 0 && qid != queueNumber {
			continue
		}
		for i := range items {
			if items[i].verdict != VerdictAccept {
				continue
			}
			if queueEpoch != 0 && items[i].frame.QueueEpoch != queueEpoch {
				continue
			}
			items[i].verdict = VerdictDrop
		}
	}
}

func (p *CapturePipeline) releaseFlowDispatchLocked(flowKey string, expected *flowState) {
	if expected == nil {
		return
	}
	if p.flows[flowKey] != expected {
		return
	}
	if expected.finishing > 0 {
		expected.finishing--
	}
	if expected.isIdle() {
		delete(p.flows, flowKey)
	}
}

func (p *CapturePipeline) completeFinishFrame(frame CaptureFrame, verdict Verdict, flowKey string, flowInstance *flowState, err error) {
	if err != nil {
		if errors.Is(err, ErrVerdictTimeout) && p.enqueueVerdictRetry(frame, verdict, true, flowKey, flowInstance) {
			return
		}
		p.mu.Lock()
		if flowInstance != nil && p.flows[flowKey] == flowInstance && flowInstance.finishing > 0 {
			flowInstance.finishing--
		}
		p.stats.Uncertain++
		p.mu.Unlock()
		p.uncertain("terminal sink error")
		p.retireFlowIfSame(flowKey, flowInstance)
		return
	}
	p.mu.Lock()
	p.releaseFlowDispatchLocked(flowKey, flowInstance)
	if verdict == VerdictAccept {
		p.stats.Accepted++
	} else {
		p.stats.Dropped++
	}
	p.mu.Unlock()
}

func (p *CapturePipeline) dropRejectedFrame(frame CaptureFrame) {
	err := p.terminalFrame(frame, VerdictDrop)
	if err == nil {
		return
	}
	if errors.Is(err, ErrVerdictTimeout) && p.enqueueVerdictRetry(frame, VerdictDrop, false, "", nil) {
		return
	}
	p.mu.Lock()
	p.stats.Uncertain++
	p.mu.Unlock()
	p.uncertain("terminal sink error")
}

// flushVerdictRetries delivers verdicts deferred after retryable
// ErrVerdictTimeout backpressure. Calls are serialized by p.retryFlushMu
// (ordered strictly outside p.mu: drainMu -> retryFlushMu -> submitGate -> mu)
// so Close drains any in-flight pass before returning and concurrent Poll/Drain
// ticks cannot race. Returns true when at least one fenced flow head resolved.
func (p *CapturePipeline) flushVerdictRetries(final bool) bool {
	if p == nil {
		return false
	}
	p.retryFlushMu.Lock()
	defer p.retryFlushMu.Unlock()

	p.mu.Lock()
	if len(p.verdictRetries) == 0 {
		p.mu.Unlock()
		return false
	}
	queues := p.verdictRetries
	p.verdictRetries = nil
	if p.retryInFlight == nil {
		p.retryInFlight = make(map[uint16]int, len(queues))
	}
	qids := make([]uint16, 0, len(queues))
	for qid, items := range queues {
		if len(items) == 0 {
			continue
		}
		qids = append(qids, qid)
		p.retryInFlight[qid] = len(items)
	}
	p.mu.Unlock()

	sort.Slice(qids, func(i, j int) bool { return qids[i] < qids[j] })
	releasedAny := false

	for _, qid := range qids {
		items := queues[qid]
		var remaining []pendingVerdictRetry
		var failed []pendingVerdictRetry
		paused := false

		for _, item := range items {
			if paused {
				if final {
					failed = append(failed, item)
				} else {
					remaining = append(remaining, item)
				}
				continue
			}
			verdict := item.verdict
			if verdict == VerdictAccept {
				if final {
					verdict = VerdictDrop
				} else {
					p.mu.Lock()
					if p.revoked || p.closed || p.phase == PipelineQuarantine {
						verdict = VerdictDrop
					}
					p.mu.Unlock()
				}
			}
			err := p.terminalFrame(item.frame, verdict)
			if err == nil {
				p.mu.Lock()
				if item.countStat {
					if verdict == VerdictAccept {
						p.stats.Accepted++
					} else {
						p.stats.Dropped++
					}
				}
				if item.flowInstance != nil {
					p.releaseFlowDispatchLocked(item.flowKey, item.flowInstance)
					releasedAny = true
				}
				if p.retryInFlight[qid] > 1 {
					p.retryInFlight[qid]--
				} else {
					delete(p.retryInFlight, qid)
				}
				p.mu.Unlock()
				continue
			}
			if errors.Is(err, ErrVerdictTimeout) {
				paused = true
				item.verdict = verdict
				if final {
					failed = append(failed, item)
				} else {
					remaining = append(remaining, item)
				}
				continue
			}
			failed = append(failed, item)
		}

		p.mu.Lock()
		delete(p.retryInFlight, qid)
		if len(remaining) > 0 {
			if p.closed || final {
				failed = append(failed, remaining...)
			} else {
				newlyQueued := p.verdictRetries[qid]
				combined := make([]pendingVerdictRetry, 0, len(remaining)+len(newlyQueued))
				combined = append(combined, remaining...)
				combined = append(combined, newlyQueued...)
				if len(combined) > verdictRetryCap {
					failed = append(failed, combined[verdictRetryCap:]...)
					combined = combined[:verdictRetryCap]
				}
				if p.verdictRetries == nil {
					p.verdictRetries = make(map[uint16][]pendingVerdictRetry)
				}
				p.verdictRetries[qid] = combined
			}
		} else if len(p.verdictRetries[qid]) == 0 {
			delete(p.verdictRetries, qid)
		}
		for _, item := range failed {
			if item.flowInstance != nil && p.flows[item.flowKey] == item.flowInstance && item.flowInstance.finishing > 0 {
				item.flowInstance.finishing--
			}
		}
		p.stats.Uncertain += uint64(len(failed))
		p.mu.Unlock()

		for _, item := range failed {
			p.uncertain("terminal sink error")
			p.retireFlowIfSame(item.flowKey, item.flowInstance)
		}
	}
	return releasedAny
}
