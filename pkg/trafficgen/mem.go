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
	ch         chan memItem
	fault      FaultInjector
	mu         sync.Mutex
	closed     bool
	seq        uint64
	held       *memItem
	pending    []memItem // committed overflow FIFO (satisfied reorder holds, dups, flushed tails)
	hasPending uint32    // atomic mirror of len(pending) > 0 for lock-free Recv fast path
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

func (m *MemBackend) pushPendingLocked(item memItem) {
	m.pending = append(m.pending, item)
	atomic.StoreUint32(&m.hasPending, 1)
}

func (m *MemBackend) drainPendingLocked() bool {
	for len(m.pending) > 0 {
		if !m.enqueue(m.pending[0]) {
			return false
		}
		m.pending[0] = memItem{}
		m.pending = m.pending[1:]
	}
	if m.pending != nil {
		m.pending = nil
	}
	atomic.StoreUint32(&m.hasPending, 0)
	return true
}

func (m *MemBackend) emitOrQueueLocked(item memItem) {
	if len(m.pending) == 0 && m.enqueue(item) {
		return
	}
	m.pushPendingLocked(item)
}

func (m *MemBackend) SendBatch(frames [][]byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, errors.New("trafficgen: mem backend closed")
	}
	if len(frames) == 0 {
		return 0, nil
	}
	sent := 0
	for _, f := range frames {
		// Drain committed overflow frames (satisfied reorder holds, dups, or
		// previously flushed tails) into m.ch before accepting a new frame so
		// tight channels preserve exact FIFO order without shifting m.seq.
		if !m.drainPendingLocked() {
			return sent, nil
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
			m.seq = n
			sent++
			continue
		}
		if !m.enqueue(item) {
			return sent, nil
		}
		m.seq = n
		if m.held != nil {
			h := *m.held
			m.held = nil
			m.emitOrQueueLocked(h)
		}
		if m.fault.DupEvery > 0 && n%m.fault.DupEvery == 0 {
			dup := make([]byte, len(cp))
			copy(dup, cp)
			m.emitOrQueueLocked(memItem{frame: dup, rxNanos: ts})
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
	if m.held != nil {
		m.pushPendingLocked(*m.held)
		m.held = nil
	}
	_ = m.drainPendingLocked()
}

func (m *MemBackend) Recv(fn func(frame []byte, rxNanos int64)) (int, error) {
	n := 0
	for n < 256 {
		select {
		case item := <-m.ch:
			fn(item.frame, item.rxNanos)
			n++
		default:
			if atomic.LoadUint32(&m.hasPending) == 0 {
				return n, nil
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
			if len(m.pending) == 0 {
				atomic.StoreUint32(&m.hasPending, 0)
				m.mu.Unlock()
				return n, nil
			}
			item := m.pending[0]
			m.pending[0] = memItem{}
			m.pending = m.pending[1:]
			if len(m.pending) == 0 {
				m.pending = nil
				atomic.StoreUint32(&m.hasPending, 0)
			}
			m.mu.Unlock()
			fn(item.frame, item.rxNanos)
			n++
		}
	}
	return n, nil
}

func (m *MemBackend) Close() error {
	m.mu.Lock()
	m.closed = true
	m.flushLocked()
	m.mu.Unlock()
	return nil
}
