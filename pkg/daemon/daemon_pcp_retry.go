package daemon

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type pcpPendingTupleKey struct {
	proto  uint8
	inAddr netip.Addr
	inPort uint16
	vrf    uint32
	remote netip.AddrPort
}

func pcpPendingTupleKeyFor(
	proto uint8,
	inAddr netip.Addr,
	inPort uint16,
	vrf uint32,
	remote netip.AddrPort,
) pcpPendingTupleKey {
	var normRemote netip.AddrPort
	if remote.IsValid() {
		normRemote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	}
	return pcpPendingTupleKey{
		proto:  proto,
		inAddr: inAddr.Unmap(),
		inPort: inPort,
		vrf:    vrf,
		remote: normRemote,
	}
}

func (b *daemonPCPBackend) wakeUnpinRetry() {
	if b == nil || b.unpinWakeCh == nil {
		return
	}
	select {
	case b.unpinWakeCh <- struct{}{}:
	default:
	}
}

func pcpUnpinBackoff(attempts int) time.Duration {
	if attempts <= 0 {
		return pcpUnpinRetryBaseDelay
	}
	d := pcpUnpinRetryBaseDelay
	for i := 0; i < attempts && d < pcpUnpinRetryMaxDelay; i++ {
		d *= 2
		if d > pcpUnpinRetryMaxDelay {
			return pcpUnpinRetryMaxDelay
		}
	}
	return d
}

func (b *daemonPCPBackend) retryTickInterval() time.Duration {
	if b.retryInterval > 0 {
		return b.retryInterval
	}
	return pcpUnpinRetryBaseDelay
}

func (b *daemonPCPBackend) retryLoopRunning() bool {
	b.retryMu.Lock()
	defer b.retryMu.Unlock()
	return b.retryCancel != nil
}

func (b *daemonPCPBackend) startUnpinRetryLoop(ctx context.Context) {
	b.retryMu.Lock()
	b.draining = false
	if b.retryCancel != nil {
		b.retryMu.Unlock()
		return
	}
	b.launchUnpinRetryLoopLocked(ctx)
	b.retryMu.Unlock()
}

// enterDrainingDisabled keeps the retry worker running while PCP is disabled
// until all generation-fenced pending unpins drain or helper generation loss
// confirms the old helper pins are gone (#19869).
func (b *daemonPCPBackend) enterDrainingDisabled(ctx context.Context) {
	b.retryMu.Lock()
	b.draining = true
	if b.retryCancel == nil {
		b.launchUnpinRetryLoopLocked(ctx)
	}
	b.retryMu.Unlock()
	b.wakeUnpinRetry()
}

func (b *daemonPCPBackend) launchUnpinRetryLoopLocked(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	interval := b.retryTickInterval()
	b.retryCancel = cancel
	b.retryDone = done

	go func() {
		defer close(done)
		defer cancel()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-b.unpinWakeCh:
				if b.stepUnpinRetry(done) {
					return
				}
			case <-ticker.C:
				if b.stepUnpinRetry(done) {
					return
				}
			}
		}
	}()
}

func (b *daemonPCPBackend) stepUnpinRetry(done chan struct{}) bool {
	b.retryMu.Lock()
	draining := b.draining
	b.retryMu.Unlock()
	if draining {
		b.reconcileHelperGeneration(nil, b.now())
	}
	b.flushPendingUnpins(b.now())
	b.retryMu.Lock()
	if !b.draining || b.retryDone != done {
		b.retryMu.Unlock()
		return false
	}
	if b.pendingUnpinCount() > 0 {
		b.retryMu.Unlock()
		return false
	}
	// Drained cleanly while disabled: clear remaining pin metadata and helper
	// generation under retryMu (outer to b.mu) before detaching so a concurrent
	// re-enable cannot race resetPins (#19869).
	b.resetPins()
	b.trackedHelperGen.Store(0)
	b.retryCancel = nil
	b.retryDone = nil
	b.draining = false
	b.retryMu.Unlock()
	return true
}

func (b *daemonPCPBackend) stopUnpinRetryLoop() {
	b.retryMu.Lock()
	cancel := b.retryCancel
	done := b.retryDone
	b.retryCancel = nil
	b.retryDone = nil
	b.draining = false
	b.retryMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (b *daemonPCPBackend) indexPendingUnpinLocked(tok uint32, meta pcpPinMeta) {
	if b.pendingByTuple == nil {
		b.pendingByTuple = make(map[pcpPendingTupleKey]map[uint32]struct{})
	}
	key := pcpPendingTupleKeyFor(meta.proto, meta.inAddr, meta.inPort, meta.vrf, meta.remote)
	if b.pendingByTuple[key] == nil {
		b.pendingByTuple[key] = make(map[uint32]struct{}, 1)
	}
	b.pendingByTuple[key][tok] = struct{}{}
}

func (b *daemonPCPBackend) removePendingIndexLocked(tok uint32, meta pcpPinMeta) {
	if b.pendingByTuple == nil {
		return
	}
	key := pcpPendingTupleKeyFor(meta.proto, meta.inAddr, meta.inPort, meta.vrf, meta.remote)
	if bucket, ok := b.pendingByTuple[key]; ok {
		delete(bucket, tok)
		if len(bucket) == 0 {
			delete(b.pendingByTuple, key)
		}
	}
}

func (b *daemonPCPBackend) deletePendingUnpinLocked(tok uint32) {
	entry, ok := b.pendingUnpins[tok]
	if !ok {
		return
	}
	delete(b.pendingUnpins, tok)
	b.removePendingIndexLocked(tok, entry.meta)
}

func (b *daemonPCPBackend) enqueuePendingUnpinLocked(tok uint32, meta pcpPinMeta, now time.Time) {
	meta.inAddr = meta.inAddr.Unmap()
	if meta.remote.IsValid() {
		meta.remote = netip.AddrPortFrom(meta.remote.Addr().Unmap(), meta.remote.Port())
	}
	if existing, ok := b.pendingUnpins[tok]; ok {
		b.removePendingIndexLocked(tok, existing.meta)
		existing.meta = meta
		existing.attempts++
		existing.nextRetry = now.Add(pcpUnpinBackoff(existing.attempts))
		b.pendingUnpins[tok] = existing
		b.indexPendingUnpinLocked(tok, meta)
		return
	}
	if len(b.pendingUnpins) >= maxPendingPCPUnpins {
		// Evict the oldest queued retry to enforce strict memory bounds.
		var oldestTok uint32
		var oldestTime time.Time
		first := true
		for id, entry := range b.pendingUnpins {
			if first || entry.enqueued.Before(oldestTime) {
				oldestTok = id
				oldestTime = entry.enqueued
				first = false
			}
		}
		if !first {
			b.deletePendingUnpinLocked(oldestTok)
			delete(b.pinMetaByID, oldestTok)
			slog.Warn("pcp: pending unpin retry queue full; evicted oldest entry", "token", oldestTok)
		}
	}
	b.pendingUnpins[tok] = pcpPendingUnpin{
		meta:      meta,
		enqueued:  now,
		nextRetry: now.Add(pcpUnpinBackoff(0)),
		attempts:  1,
	}
	b.indexPendingUnpinLocked(tok, meta)
}

// cancelPendingUnpinsForKeyLocked cancels queued retries matching the given
// normalized tuple (preserving empty-pool wildcard matching) via the
// tuple-keyed pendingByTuple index rather than scanning unrelated tuples (#19872).
func (b *daemonPCPBackend) cancelPendingUnpinsForKeyLocked(
	pool string,
	proto uint8,
	inAddr netip.Addr,
	inPort uint16,
	vrf uint32,
	remote netip.AddrPort,
) {
	if len(b.pendingByTuple) == 0 {
		return
	}
	key := pcpPendingTupleKeyFor(proto, inAddr, inPort, vrf, remote)
	bucket := b.pendingByTuple[key]
	if len(bucket) == 0 {
		return
	}
	for tok := range bucket {
		b.cancelScanOps++
		entry, ok := b.pendingUnpins[tok]
		if !ok {
			delete(bucket, tok)
			continue
		}
		m := entry.meta
		if pool == "" || m.pool == "" || m.pool == pool {
			delete(b.pendingUnpins, tok)
			delete(b.pinMetaByID, tok)
			delete(bucket, tok)
		}
	}
	if len(bucket) == 0 {
		delete(b.pendingByTuple, key)
	}
}

func buildPCPUnpinReq(meta pcpPinMeta) dpuserspace.PCPUnpinControlRequest {
	nonce := dpuserspace.WireFixed12Bytes(meta.nonce)
	var remoteIP string
	var remotePort uint16
	if meta.remote.IsValid() {
		remoteIP = meta.remote.Addr().Unmap().String()
		remotePort = meta.remote.Port()
	}
	var expectedInc *uint64
	if meta.incarnation != 0 {
		inc := meta.incarnation
		expectedInc = &inc
	}
	return dpuserspace.PCPUnpinControlRequest{
		PoolName:            meta.pool,
		Protocol:            meta.proto,
		InternalIP:          meta.inAddr.String(),
		InternalPort:        meta.inPort,
		RoutingScope:        meta.vrf,
		RemoteIP:            remoteIP,
		RemotePort:          remotePort,
		Nonce:               &nonce,
		ExpectedIncarnation: expectedInc,
	}
}

// flushPendingUnpins retries all due failed unpins idempotently without holding
// b.mu across dataplane RPCs (#19735). Returns the number of entries retired.
func (b *daemonPCPBackend) flushPendingUnpins(now time.Time) int {
	type item struct {
		tok  uint32
		meta pcpPinMeta
	}
	b.mu.RLock()
	if len(b.pendingUnpins) == 0 {
		b.mu.RUnlock()
		return 0
	}
	epoch := b.resetEpoch
	gen := b.trackedHelperGen.Load()
	due := make([]item, 0, len(b.pendingUnpins))
	for tok, entry := range b.pendingUnpins {
		if !entry.nextRetry.After(now) {
			due = append(due, item{tok: tok, meta: entry.meta})
		}
	}
	b.mu.RUnlock()
	if len(due) == 0 {
		return 0
	}
	dp := b.dpClientFn()
	if dp == nil {
		b.mu.Lock()
		if b.resetEpoch == epoch && b.trackedHelperGen.Load() == gen {
			for _, it := range due {
				if entry, ok := b.pendingUnpins[it.tok]; ok {
					entry.attempts++
					entry.nextRetry = now.Add(pcpUnpinBackoff(entry.attempts))
					b.pendingUnpins[it.tok] = entry
				}
			}
		}
		b.mu.Unlock()
		return 0
	}
	retired := 0
	for _, it := range due {
		// Both true (unpinned) and false (already absent/expired/replaced) with
		// err == nil are terminal reconciliations.
		_, err := dp.PCPUnpin(buildPCPUnpinReq(it.meta))
		b.mu.Lock()
		if b.resetEpoch != epoch || b.trackedHelperGen.Load() != gen {
			b.mu.Unlock()
			return retired
		}
		if err == nil {
			b.deletePendingUnpinLocked(it.tok)
			delete(b.pinMetaByID, it.tok)
			retired++
		} else if entry, ok := b.pendingUnpins[it.tok]; ok {
			entry.attempts++
			entry.nextRetry = now.Add(pcpUnpinBackoff(entry.attempts))
			b.pendingUnpins[it.tok] = entry
		}
		b.mu.Unlock()
	}
	return retired
}

func (b *daemonPCPBackend) pendingUnpinCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.pendingUnpins)
}
