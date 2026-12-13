package trafficgen

import (
	"errors"
	"sync"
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
	ch     chan memItem
	fault  FaultInjector
	mu     sync.Mutex
	closed bool
	seq    uint64
	held   *memItem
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
	sent := 0
	for _, f := range frames {
		m.seq++
		n := m.seq
		if m.fault.DropEvery > 0 && n%m.fault.DropEvery == 0 {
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
			sent++
			continue
		}
		if !m.enqueue(item) {
			return sent, nil
		}
		if m.held != nil {
			if m.enqueue(*m.held) {
				m.held = nil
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

func (m *MemBackend) Recv(fn func(frame []byte, rxNanos int64)) int {
	n := 0
	for n < 256 {
		select {
		case item := <-m.ch:
			fn(item.frame, item.rxNanos)
			n++
		default:
			return n
		}
	}
	return n
}

func (m *MemBackend) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}
