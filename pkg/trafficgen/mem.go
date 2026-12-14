package trafficgen

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// FaultInjector configures optional deterministic transport impairments on
// MemBackend for testing loss, reordering, duplication, corruption, and latency.
type FaultInjector struct {
	DropEvery      uint64        // drop every Nth frame (0 = disabled)
	DupEvery       uint64        // duplicate every Nth frame (0 = disabled)
	ReorderEvery   uint64        // delay one frame by one slot every Nth frame (0 = disabled)
	CorruptEvery   uint64        // flip a payload bit on every Nth frame (0 = disabled)
	SyntheticDelay time.Duration // added to arrival timestamp (0 = real clock)
}

type memItem struct {
	frame   []byte
	rxNanos int64
}

// MemBackend is an unprivileged in-memory TxBackend + RxBackend pair suitable
// for unit tests and single-process loopback self-validation.
type MemBackend struct {
	ch           chan memItem
	fault        FaultInjector
	mu           sync.Mutex
	closed       bool
	seq          uint64
	held         *memItem
	heldReady    bool
	flushHeld    bool
	hasFlushHeld uint32 // atomic mirror of (flushHeld && held != nil) for lock-free Recv fast path
}

func NewMemBackend(capacity int, fault FaultInjector) *MemBackend {
	if capacity <= 0 {
		capacity = 4096
	}
	return &MemBackend{
		ch:    make(chan memItem, capacity),
		fault: fault,
	}
}

func (m *MemBackend) SendBatch(frames [][]byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, errors.New("trafficgen: mem backend closed")
	}
	if m.flushHeld {
		m.flushHeld = false
		atomic.StoreUint32(&m.hasFlushHeld, 0)
	}
	sent := 0
	for _, f := range frames {
		// If a previously held reorder frame already had its 1-slot delay
		// satisfied by an earlier enqueued frame, emit it before accepting
		// any newer frame so tight channels preserve exact reorder order.
		if m.held != nil && m.heldReady {
			if !m.enqueue(*m.held) {
				return sent, nil
			}
			m.held = nil
			m.heldReady = false
		}
		// Candidate 1-based ordinal for this frame; committed to m.seq only
		// once the frame is actually accepted by the backend so caller retries
		// after transient backpressure never shift deterministic fault positions.
		n := m.seq + 1
		if m.fault.DropEvery > 0 && n%m.fault.DropEvery == 0 {
			m.seq = n
			sent++
			continue
		}
		cp := make([]byte, len(f))
		copy(cp, f)
		if m.fault.CorruptEvery > 0 && n%m.fault.CorruptEvery == 0 && len(cp) > 0 {
			cp[len(cp)-1] ^= 0x01
		}
		ts := time.Now().UnixNano()
		if m.fault.SyntheticDelay > 0 {
			ts += int64(m.fault.SyntheticDelay)
		}
		item := memItem{frame: cp, rxNanos: ts}

		if m.fault.ReorderEvery > 0 && n%m.fault.ReorderEvery == 0 && m.held == nil {
			m.held = &item
			m.heldReady = false
			m.seq = n
			sent++
			continue
		}
		if !m.enqueue(item) {
			return sent, nil
		}
		m.seq = n
		if m.held != nil {
			if m.enqueue(*m.held) {
				m.held = nil
				m.heldReady = false
			} else {
				m.heldReady = true
			}
		}
		if m.fault.DupEvery > 0 && n%m.fault.DupEvery == 0 {
			dup := make([]byte, len(cp))
			copy(dup, cp)
			_ = m.enqueue(memItem{frame: dup, rxNanos: ts})
		}
		sent++
	}
	return sent, nil
}

func (m *MemBackend) enqueue(item memItem) bool {
	select {
	case m.ch <- item:
		return true
	default:
		return false
	}
}

// Flush makes any reorder-held frame observable to Recv without blocking even
// if the channel is currently full.
func (m *MemBackend) Flush() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.flushLocked()
}

func (m *MemBackend) flushLocked() {
	if m.held == nil {
		m.flushHeld = false
		atomic.StoreUint32(&m.hasFlushHeld, 0)
		return
	}
	if m.enqueue(*m.held) {
		m.held = nil
		m.heldReady = false
		m.flushHeld = false
		atomic.StoreUint32(&m.hasFlushHeld, 0)
		return
	}
	// Channel is full; Recv will drain m.ch first and then deliver m.held.
	m.flushHeld = true
	atomic.StoreUint32(&m.hasFlushHeld, 1)
}

func (m *MemBackend) Recv(fn func(frame []byte, rxNanos int64)) int {
	n := 0
	for n < 256 {
		select {
		case item := <-m.ch:
			fn(item.frame, item.rxNanos)
			n++
		default:
			if atomic.LoadUint32(&m.hasFlushHeld) == 0 {
				return n
			}
			m.mu.Lock()
			select {
			case item := <-m.ch:
				m.mu.Unlock()
				fn(item.frame, item.rxNanos)
				n++
				continue
			default:
			}
			if !m.flushHeld || m.held == nil {
				m.flushHeld = false
				atomic.StoreUint32(&m.hasFlushHeld, 0)
				m.mu.Unlock()
				return n
			}
			item := *m.held
			m.held = nil
			m.heldReady = false
			m.flushHeld = false
			atomic.StoreUint32(&m.hasFlushHeld, 0)
			m.mu.Unlock()
			fn(item.frame, item.rxNanos)
			n++
			return n
		}
	}
	return n
}

func (m *MemBackend) Close() error {
	m.mu.Lock()
	m.closed = true
	m.flushLocked()
	m.mu.Unlock()
	return nil
}
