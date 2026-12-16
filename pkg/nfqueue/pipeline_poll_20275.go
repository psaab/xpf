package nfqueue

// drainReadyCompletions drains all already-buffered terminal completions to
// quiescence (bounded by the completion buffer capacity) before Poll evaluates
// pending deadlines so surplus buffered Written rows beyond a single 256-row
// chunk are never misclassified as ack timeouts (#20275).
func (p *CapturePipeline) drainReadyCompletions(initialHasPending bool) int {
	const (
		nbChunk     = 256
		legacyChunk = 64
	)
	resolved := 0
	if nb, ok := p.submitter.(nonBlockingReinjectDrainer); ok {
		maxIters := (reinjectMaxPendingCompletions / nbChunk) + 2
		hasPending := initialHasPending
		for iter := 0; iter < maxIters; iter++ {
			completions, err := nb.TryDrainReinjectCompletions(nbChunk, hasPending)
			if err != nil {
				resolved += p.failPending("completion drain error")
				break
			}
			for _, completion := range completions {
				if p.resolveCompletion(completion) {
					resolved++
				}
			}
			if len(completions) < nbChunk {
				break
			}
			p.mu.Lock()
			hasPending = len(p.pending) > 0
			p.mu.Unlock()
		}
		return resolved
	}
	maxIters := (reinjectMaxPendingCompletions / legacyChunk) + 2
	for iter := 0; iter < maxIters; iter++ {
		completions, err := p.submitter.DrainReinjectCompletions(legacyChunk)
		if err != nil {
			resolved += p.failPending("completion drain error")
			break
		}
		for _, completion := range completions {
			if p.resolveCompletion(completion) {
				resolved++
			}
		}
		if len(completions) < legacyChunk {
			break
		}
	}
	return resolved
}
