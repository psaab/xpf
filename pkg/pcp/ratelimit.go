package pcp

import (
	"net/netip"
	"time"
)

type clientBucketKey struct {
	vrf  uint32
	addr netip.Addr
}

type bucket struct {
	key    clientBucketKey
	tokens float64
	last   time.Time
}

func (b *bucket) refill(now time.Time, rate, burst float64) {
	if rate <= 0 {
		return
	}
	if b.last.IsZero() {
		b.tokens = burst
	} else if el := now.Sub(b.last); el > 0 {
		b.tokens += el.Seconds() * rate
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	if now.After(b.last) {
		b.last = now
	}
}

func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if rate <= 0 {
		return true
	}
	b.refill(now, rate, burst)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (b *bucket) isIdleRefilled(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		return true
	}
	el := now.Sub(b.last)
	if el <= 0 {
		return false
	}
	if rate <= 0 {
		return el >= 10*time.Second
	}
	return b.tokens+el.Seconds()*rate >= burst
}

const maxClientBuckets = 4096

// admitLocked checks per-client and global rate limits atomically so a single
// subscriber whose own per-client bucket denies excess requests never consumes
// shared global capacity (#20012).
func (s *Server) admitLocked(vrf uint32, client netip.Addr, now time.Time) bool {
	globalRate := s.cfg.RateGlobal
	globalBurst := 4 * globalRate
	if s.cfg.RatePerClient <= 0 {
		return s.global.take(now, globalRate, globalBurst)
	}

	rate := s.cfg.RatePerClient
	burst := 4 * rate
	ck := clientBucketKey{vrf: vrf, addr: client}

	if elem, ok := s.clients[ck]; ok {
		s.clientLRU.MoveToFront(elem)
		b := elem.Value.(*bucket)
		b.refill(now, rate, burst)
		if b.tokens < 1 {
			return false
		}
		if globalRate > 0 {
			s.global.refill(now, globalRate, globalBurst)
			if s.global.tokens < 1 {
				return false
			}
			s.global.tokens--
		}
		b.tokens--
		return true
	}

	if burst < 1 {
		return false
	}

	// Inline memory bound: never allow unbounded map growth between Expire ticks,
	// and never evict an active throttled bucket (only reclaim idle/refilled tail).
	var evictElem = s.clientLRU.Back()
	needEvict := len(s.clients) >= maxClientBuckets
	if needEvict {
		if evictElem == nil || !evictElem.Value.(*bucket).isIdleRefilled(now, rate, burst) {
			return false
		}
	}

	if globalRate > 0 {
		s.global.refill(now, globalRate, globalBurst)
		if s.global.tokens < 1 {
			return false
		}
		s.global.tokens--
	}

	if needEvict {
		ev := evictElem.Value.(*bucket)
		s.clientLRU.Remove(evictElem)
		delete(s.clients, ev.key)
	}
	b := &bucket{key: ck}
	b.refill(now, rate, burst)
	b.tokens--
	elem := s.clientLRU.PushFront(b)
	s.clients[ck] = elem
	return true
}
