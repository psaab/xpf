package daemon

import (
	"net/netip"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type stubPCPClient19872 struct {
	extIP   string
	extPort uint16
	pool    string
	inc     uint64
}

func (c *stubPCPClient19872) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	c.inc++
	pool := c.pool
	if pool == "" {
		pool = req.PoolName
	}
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     pool,
		ExternalIP:   c.extIP,
		ExternalPort: c.extPort,
		Created:      c.inc == 1,
		Incarnation:  c.inc,
	}, nil
}

func (c *stubPCPClient19872) PCPUnpin(_ dpuserspace.PCPUnpinControlRequest) (bool, error) {
	return true, nil
}

// #19872: With 4096 unrelated queued pending unpins, Pin and Renew must inspect
// zero unrelated entries (O(1) tuple lookup), while duplicate tokens for the
// same tuple (including empty-pool wildcards) all retire and unrelated records
// survive across enqueue, eviction, cancellation, retry retirement, and reset.
func TestPCPPendingUnpinIndexAvoidsFullScanAndPreservesPoolWildcard19872(t *testing.T) {
	dp := &stubPCPClient19872{extIP: "198.51.100.10", extPort: 40001, pool: "cgn-pool"}
	b := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	now := time.Now()

	// Fill the queue to maxPendingPCPUnpins (4096) with unrelated tuples.
	b.mu.Lock()
	for i := 0; i < maxPendingPCPUnpins; i++ {
		tok := uint32(10000 + i)
		meta := pcpPinMeta{
			pool:   "cgn-pool",
			proto:  17,
			inAddr: netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}),
			inPort: uint16(1000 + (i % 50000)),
			vrf:    0,
		}
		b.pinMetaByID[tok] = meta
		b.enqueuePendingUnpinLocked(tok, meta, now.Add(time.Duration(i)*time.Microsecond))
	}
	if len(b.pendingUnpins) != maxPendingPCPUnpins {
		t.Fatalf("pendingUnpins len = %d, want %d", len(b.pendingUnpins), maxPendingPCPUnpins)
	}
	b.mu.Unlock()

	// 1. Create (Pin) for an unrelated tuple inspects ZERO candidates.
	targetIP := netip.MustParseAddr("100.65.0.1")
	grant, st := b.Pin(pcp.PinReq{
		Proto:       17,
		InAddr:      targetIP,
		InPort:      5555,
		Pool:        "cgn-pool",
		LifetimeSec: 120,
		Opcode:      pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("Pin status = %v, want PinOK", st)
	}
	b.mu.RLock()
	if b.cancelScanOps != 0 {
		t.Fatalf("Pin scanned %d unrelated pending unpins, want 0", b.cancelScanOps)
	}
	b.mu.RUnlock()

	// 2. Renew for that tuple also inspects ZERO unrelated candidates.
	grant, st = b.Renew(pcp.PinRenewReq{
		Grant:       grant,
		Proto:       17,
		InAddr:      targetIP,
		InPort:      5555,
		Pool:        "cgn-pool",
		LifetimeSec: 120,
		Opcode:      pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("Renew status = %v, want PinOK", st)
	}
	b.mu.RLock()
	if b.cancelScanOps != 0 {
		t.Fatalf("Renew scanned %d unrelated pending unpins, want 0", b.cancelScanOps)
	}
	b.mu.RUnlock()

	// 3. Enqueue 3 tokens for the target tuple: one matching pool, one empty-pool
	//    wildcard, and one different pool (plus triggers eviction of oldest unrelated).
	b.mu.Lock()
	m1 := pcpPinMeta{pool: "cgn-pool", proto: 17, inAddr: targetIP, inPort: 5555}
	m2 := pcpPinMeta{pool: "", proto: 17, inAddr: targetIP, inPort: 5555}
	m3 := pcpPinMeta{pool: "other-pool", proto: 17, inAddr: targetIP, inPort: 5555}
	b.pinMetaByID[90001], b.pinMetaByID[90002], b.pinMetaByID[90003] = m1, m2, m3
	b.enqueuePendingUnpinLocked(90001, m1, now.Add(time.Second))
	b.enqueuePendingUnpinLocked(90002, m2, now.Add(2*time.Second))
	b.enqueuePendingUnpinLocked(90003, m3, now.Add(3*time.Second))
	if len(b.pendingUnpins) != maxPendingPCPUnpins {
		t.Fatalf("after eviction pendingUnpins len = %d, want %d", len(b.pendingUnpins), maxPendingPCPUnpins)
	}
	b.mu.Unlock()

	// Renew on "cgn-pool" must inspect ONLY the 3 candidates for this tuple,
	// retire 90001 (exact pool) + 90002 (empty-pool wildcard), and preserve
	// 90003 (different pool) + all 4093 surviving unrelated entries!
	grant, st = b.Renew(pcp.PinRenewReq{
		Grant:       grant,
		Proto:       17,
		InAddr:      targetIP,
		InPort:      5555,
		Pool:        "cgn-pool",
		LifetimeSec: 120,
		Opcode:      pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("Renew with matching pending unpins status = %v, want PinOK", st)
	}
	b.mu.RLock()
	if b.cancelScanOps != 3 {
		t.Fatalf("cancelScanOps = %d, want 3 (only tuple's candidates)", b.cancelScanOps)
	}
	if _, ok := b.pendingUnpins[90001]; ok {
		t.Fatalf("matching pool token 90001 was not cancelled")
	}
	if _, ok := b.pendingUnpins[90002]; ok {
		t.Fatalf("empty-pool wildcard token 90002 was not cancelled")
	}
	if _, ok := b.pendingUnpins[90003]; !ok {
		t.Fatalf("different-pool token 90003 was erroneously cancelled")
	}
	if len(b.pendingUnpins) != maxPendingPCPUnpins-2 {
		t.Fatalf("pendingUnpins len = %d, want %d", len(b.pendingUnpins), maxPendingPCPUnpins-2)
	}
	b.mu.RUnlock()

	// 4. Reset clears both pendingUnpins and pendingByTuple index cleanly.
	b.resetPins()
	b.mu.RLock()
	if len(b.pendingUnpins) != 0 || len(b.pendingByTuple) != 0 {
		t.Fatalf("resetPins did not clear pending index: pending=%d index=%d", len(b.pendingUnpins), len(b.pendingByTuple))
	}
	b.mu.RUnlock()
}
