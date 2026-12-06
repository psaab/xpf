package dataplane

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cilium/ebpf"
)

// sessionHtabModel models Linux kernel BPF_MAP_TYPE_HASH iteration semantics
// (kernel/bpf/hashtab.c:htab_map_get_next_key) for deterministic unit tests:
//   - keys are stored in deterministic bucket order;
//   - NextKey(nil, out) returns the first element from bucket 0 (or ErrKeyNotExist);
//   - NextKey(presentKey, out) returns the successor element after presentKey
//     (or ErrKeyNotExist when presentKey is the last element);
//   - NextKey(absentKey, out) falls through to find_first_elem and silently
//     restarts from bucket 0!
//
// Hook callbacks (onNextKey, onLookup) let tests deterministically inject
// concurrent deletions or ABA re-insertions between Lookup and NextKey.
type sessionHtabModel[K comparable, BV any] struct {
	order         []K
	vals          map[K]BV
	nextKeyCalls  int
	lookupCalls   int
	bucket0Wraps  int
	onBeforeNext  func(key *K)
	onBeforeLook  func(key K)
	onAfterLookup func(key K)
}

func newSessionHtabModel[K comparable, BV any]() *sessionHtabModel[K, BV] {
	return &sessionHtabModel[K, BV]{
		vals: make(map[K]BV),
	}
}

func (h *sessionHtabModel[K, BV]) put(k K, v BV) {
	if _, exists := h.vals[k]; !exists {
		h.order = append(h.order, k)
	}
	h.vals[k] = v
}

func (h *sessionHtabModel[K, BV]) del(k K) {
	if _, exists := h.vals[k]; !exists {
		return
	}
	delete(h.vals, k)
	for i, existing := range h.order {
		if existing == k {
			h.order = append(h.order[:i], h.order[i+1:]...)
			break
		}
	}
}

func (h *sessionHtabModel[K, BV]) extractKey(in interface{}) (*K, bool) {
	if in == nil {
		return nil, true
	}
	switch k := in.(type) {
	case *K:
		return k, true
	case K:
		kk := k
		return &kk, true
	default:
		return nil, false
	}
}

func (h *sessionHtabModel[K, BV]) Lookup(key, valueOut interface{}) error {
	h.lookupCalls++
	kp, ok := h.extractKey(key)
	if !ok || kp == nil {
		return errors.New("invalid lookup key")
	}
	if h.onBeforeLook != nil {
		h.onBeforeLook(*kp)
	}
	v, exists := h.vals[*kp]
	if !exists {
		return ebpf.ErrKeyNotExist
	}
	*(valueOut.(*BV)) = v
	if h.onAfterLookup != nil {
		h.onAfterLookup(*kp)
	}
	return nil
}

func (h *sessionHtabModel[K, BV]) NextKey(key, nextKeyOut interface{}) error {
	h.nextKeyCalls++
	kp, ok := h.extractKey(key)
	if !ok {
		return errors.New("invalid NextKey argument")
	}
	if h.onBeforeNext != nil {
		h.onBeforeNext(kp)
	}
	out := nextKeyOut.(*K)
	if kp == nil {
		if len(h.order) == 0 {
			return ebpf.ErrKeyNotExist
		}
		*out = h.order[0]
		return nil
	}
	for i, existing := range h.order {
		if existing == *kp {
			if i+1 < len(h.order) {
				*out = h.order[i+1]
				return nil
			}
			return ebpf.ErrKeyNotExist
		}
	}
	// Key is absent: faithful Linux htab_map_get_next_key fallback to
	// find_first_elem (bucket 0).
	h.bucket0Wraps++
	if len(h.order) == 0 {
		return ebpf.ErrKeyNotExist
	}
	*out = h.order[0]
	return nil
}

func testCursorV4Key(n uint32) SessionKey {
	var k SessionKey
	binary.BigEndian.PutUint32(k.SrcIP[:], 0x0a000000|n)
	k.DstIP = [4]byte{10, 0, 1, 1}
	k.SrcPort = uint16(10000 + n)
	k.DstPort = 443
	k.Protocol = 6
	return k
}

func testCursorV6Key(n uint32) SessionKeyV6 {
	var k SessionKeyV6
	k.SrcIP = [16]byte{0x20, 0x01, 0x0d, 0xb8}
	binary.BigEndian.PutUint32(k.SrcIP[12:], n)
	k.DstIP = [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	k.SrcPort = uint16(20000 + n)
	k.DstPort = 443
	k.Protocol = 6
	return k
}

func TestIterateSessionsFromExpiredCursorFailsClosed19275(t *testing.T) {
	t.Run("v4 expired cursor never restarts from bucket 0", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		k1, k2, k3 := testCursorV4Key(1), testCursorV4Key(2), testCursorV4Key(3)
		h.put(k1, bpfSessionValue{SessionID: 1, Created: 100})
		h.put(k2, bpfSessionValue{SessionID: 2, Created: 100})
		h.put(k3, bpfSessionValue{SessionID: 3, Created: 100})

		// Delete k2 (page 1's cursor) before page 2 resumes.
		h.del(k2)

		var yielded []SessionKey
		err := iterateSessionsFromMap(h, "sessions", &k2, bpfSessionV4Identity, bpfSessionV4Convert, func(k SessionKey, _ SessionValue) bool {
			yielded = append(yielded, k)
			return true
		})
		if !errors.Is(err, ErrSessionCursorExpired) {
			t.Fatalf("err = %v, want ErrSessionCursorExpired", err)
		}
		if len(yielded) != 0 {
			t.Fatalf("yielded %d rows on expired cursor, want 0", len(yielded))
		}
		if h.nextKeyCalls != 0 {
			t.Fatalf("NextKey called %d times on expired cursor, want 0 (pre-Lookup should short-circuit)", h.nextKeyCalls)
		}
		if h.bucket0Wraps != 0 {
			t.Fatalf("bucket0Wraps = %d, want 0", h.bucket0Wraps)
		}
	})

	t.Run("v6 expired cursor never restarts from bucket 0", func(t *testing.T) {
		h := newSessionHtabModel[SessionKeyV6, bpfSessionValueV6]()
		k1, k2, k3 := testCursorV6Key(1), testCursorV6Key(2), testCursorV6Key(3)
		h.put(k1, bpfSessionValueV6{SessionID: 1, Created: 100})
		h.put(k2, bpfSessionValueV6{SessionID: 2, Created: 100})
		h.put(k3, bpfSessionValueV6{SessionID: 3, Created: 100})
		h.del(k2)

		var yielded []SessionKeyV6
		err := iterateSessionsFromMap(h, "sessions_v6", &k2, bpfSessionV6Identity, bpfSessionV6Convert, func(k SessionKeyV6, _ SessionValueV6) bool {
			yielded = append(yielded, k)
			return true
		})
		if !errors.Is(err, ErrSessionCursorExpired) {
			t.Fatalf("err = %v, want ErrSessionCursorExpired", err)
		}
		if len(yielded) != 0 {
			t.Fatalf("yielded %d rows on expired v6 cursor, want 0", len(yielded))
		}
		if h.nextKeyCalls != 0 {
			t.Fatalf("NextKey called %d times on expired v6 cursor, want 0", h.nextKeyCalls)
		}
	})
}

func TestIterateSessionsFromCursorDeletedBetweenLookupAndNextKey19275(t *testing.T) {
	t.Run("concurrent delete before NextKey caught by post-Lookup", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		k1, k2, k3 := testCursorV4Key(1), testCursorV4Key(2), testCursorV4Key(3)
		h.put(k1, bpfSessionValue{SessionID: 1, Created: 100})
		h.put(k2, bpfSessionValue{SessionID: 2, Created: 100})
		h.put(k3, bpfSessionValue{SessionID: 3, Created: 100})

		// Delete k2 right before NextKey(k2) runs so htabModel falls back to
		// bucket 0 (k1). Post-Lookup must catch it before yielding k1.
		h.onBeforeNext = func(k *SessionKey) {
			if k != nil && *k == k2 {
				h.del(k2)
			}
		}

		var yielded []SessionKey
		err := iterateSessionsFromMap(h, "sessions", &k2, bpfSessionV4Identity, bpfSessionV4Convert, func(k SessionKey, _ SessionValue) bool {
			yielded = append(yielded, k)
			return true
		})
		if !errors.Is(err, ErrSessionCursorExpired) {
			t.Fatalf("err = %v, want ErrSessionCursorExpired", err)
		}
		if h.bucket0Wraps != 1 {
			t.Fatalf("fixture sanity: expected 1 kernel bucket-0 wrap during race, got %d", h.bucket0Wraps)
		}
		if len(yielded) != 0 {
			t.Fatalf("yielded %v after concurrent cursor deletion (bucket-0 duplicate), want 0 rows", yielded)
		}
	})

	t.Run("concurrent ABA delete and reinsert with new SessionID caught", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		k1, k2, k3 := testCursorV4Key(1), testCursorV4Key(2), testCursorV4Key(3)
		h.put(k1, bpfSessionValue{SessionID: 1, Created: 100})
		h.put(k2, bpfSessionValue{SessionID: 2, Created: 100})
		h.put(k3, bpfSessionValue{SessionID: 3, Created: 100})

		// Delete k2 right before NextKey(k2) so NextKey wraps to bucket 0, then
		// reinsert k2 with a brand-new SessionID right before the post-Lookup.
		wrapped := false
		h.onBeforeNext = func(k *SessionKey) {
			if k != nil && *k == k2 && !wrapped {
				wrapped = true
				h.del(k2)
			}
		}
		lookupsForK2 := 0
		h.onBeforeLook = func(k SessionKey) {
			if k == k2 {
				lookupsForK2++
				if lookupsForK2 == 2 {
					h.put(k2, bpfSessionValue{SessionID: 999, Created: 200})
				}
			}
		}

		var yielded []SessionKey
		err := iterateSessionsFromMap(h, "sessions", &k2, bpfSessionV4Identity, bpfSessionV4Convert, func(k SessionKey, _ SessionValue) bool {
			yielded = append(yielded, k)
			return true
		})
		if !errors.Is(err, ErrSessionCursorExpired) {
			t.Fatalf("err = %v, want ErrSessionCursorExpired on ABA reinsert", err)
		}
		if len(yielded) != 0 {
			t.Fatalf("yielded %v on ABA reinsert race, want 0 rows", yielded)
		}
	})
}

func TestIterateSessionsFromMidWalkConcurrentDelete19275(t *testing.T) {
	t.Run("Lookup miss skips via live anchor without bucket-0 restart or duplicates", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		k1, k2, k3 := testCursorV4Key(1), testCursorV4Key(2), testCursorV4Key(3)
		h.put(k1, bpfSessionValue{SessionID: 1, Created: 100})
		h.put(k2, bpfSessionValue{SessionID: 2, Created: 100})
		h.put(k3, bpfSessionValue{SessionID: 3, Created: 100})

		// Delete k2 right before Lookup(k2) runs (after NextKey(k1) returned k2).
		// The old code called NextKey(k2) on the known-absent k2, restarting at k1!
		h.onBeforeLook = func(k SessionKey) {
			if k == k2 {
				h.del(k2)
			}
		}

		var yielded []SessionKey
		err := iterateSessionsFromMap(h, "sessions", nil, bpfSessionV4Identity, bpfSessionV4Convert, func(k SessionKey, _ SessionValue) bool {
			yielded = append(yielded, k)
			return true
		})
		if err != nil {
			t.Fatalf("err = %v, want nil (should advance via live anchor k1 to k3)", err)
		}
		if h.bucket0Wraps != 0 {
			t.Fatalf("bucket0Wraps = %d, want 0 (must never call NextKey on absent key)", h.bucket0Wraps)
		}
		if len(yielded) != 2 || yielded[0] != k1 || yielded[1] != k3 {
			t.Fatalf("yielded = %v, want [%v, %v]", yielded, k1, k3)
		}
	})

	t.Run("Lookup miss when anchor also disappeared fails closed with ErrSessionCursorExpired", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		k1, k2, k3 := testCursorV4Key(1), testCursorV4Key(2), testCursorV4Key(3)
		h.put(k1, bpfSessionValue{SessionID: 1, Created: 100})
		h.put(k2, bpfSessionValue{SessionID: 2, Created: 100})
		h.put(k3, bpfSessionValue{SessionID: 3, Created: 100})

		// Delete both k1 (anchor) and k2 (curKey) before Lookup(k2).
		h.onBeforeLook = func(k SessionKey) {
			if k == k2 {
				h.del(k1)
				h.del(k2)
			}
		}

		var yielded []SessionKey
		err := iterateSessionsFromMap(h, "sessions", nil, bpfSessionV4Identity, bpfSessionV4Convert, func(k SessionKey, _ SessionValue) bool {
			yielded = append(yielded, k)
			return true
		})
		if !errors.Is(err, ErrSessionCursorExpired) {
			t.Fatalf("err = %v, want ErrSessionCursorExpired", err)
		}
		if h.bucket0Wraps != 0 {
			t.Fatalf("bucket0Wraps = %d, want 0", h.bucket0Wraps)
		}
		if len(yielded) != 1 || yielded[0] != k1 {
			t.Fatalf("yielded = %v, want [%v] (no duplicate)", yielded, k1)
		}
	})

	t.Run("curKey deleted between Lookup and NextKey does not yield wrapped bucket-0 key", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		k1, k2, k3 := testCursorV4Key(1), testCursorV4Key(2), testCursorV4Key(3)
		h.put(k1, bpfSessionValue{SessionID: 1, Created: 100})
		h.put(k2, bpfSessionValue{SessionID: 2, Created: 100})
		h.put(k3, bpfSessionValue{SessionID: 3, Created: 100})

		// Delete k2 immediately after Lookup(k2) succeeds and before NextKey(k2).
		deletedK2 := false
		h.onAfterLookup = func(k SessionKey) {
			if k == k2 && !deletedK2 {
				deletedK2 = true
				h.del(k2)
			}
		}

		var yielded []SessionKey
		err := iterateSessionsFromMap(h, "sessions", nil, bpfSessionV4Identity, bpfSessionV4Convert, func(k SessionKey, _ SessionValue) bool {
			yielded = append(yielded, k)
			return true
		})
		if !errors.Is(err, ErrSessionCursorExpired) {
			t.Fatalf("err = %v, want ErrSessionCursorExpired", err)
		}
		if len(yielded) != 2 || yielded[0] != k1 || yielded[1] != k2 {
			t.Fatalf("yielded = %v, want [%v, %v] with no duplicate k1", yielded, k1, k2)
		}
	})

	t.Run("first element deleted before Lookup with nil cursor retries safely and caps churn", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		k1, k2 := testCursorV4Key(1), testCursorV4Key(2)
		h.put(k1, bpfSessionValue{SessionID: 1, Created: 100})
		h.put(k2, bpfSessionValue{SessionID: 2, Created: 100})

		h.onBeforeLook = func(k SessionKey) {
			if k == k1 {
				h.del(k1)
			}
		}

		var yielded []SessionKey
		err := iterateSessionsFromMap(h, "sessions", nil, bpfSessionV4Identity, bpfSessionV4Convert, func(k SessionKey, _ SessionValue) bool {
			yielded = append(yielded, k)
			return true
		})
		if err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
		if len(yielded) != 1 || yielded[0] != k2 {
			t.Fatalf("yielded = %v, want [%v]", yielded, k2)
		}
	})

	t.Run("continuous Lookup misses terminate boundedly with ErrSessionCursorExpired", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		for i := uint32(1); i <= maxSessionCursorMissRetries+5; i++ {
			h.put(testCursorV4Key(i), bpfSessionValue{SessionID: uint64(i), Created: 100})
		}
		h.onBeforeLook = func(k SessionKey) {
			h.del(k)
		}

		err := iterateSessionsFromMap(h, "sessions", nil, bpfSessionV4Identity, bpfSessionV4Convert, func(SessionKey, SessionValue) bool {
			t.Fatal("callback should not be invoked when every Lookup misses")
			return true
		})
		if !errors.Is(err, ErrSessionCursorExpired) {
			t.Fatalf("err = %v, want ErrSessionCursorExpired", err)
		}
		if h.lookupCalls > maxSessionCursorMissRetries+2 {
			t.Fatalf("lookupCalls = %d, exceeded bounded retry cap %d", h.lookupCalls, maxSessionCursorMissRetries+2)
		}
	})
}

func TestIterateSessionsFromNormalPaginationBoundaries19275(t *testing.T) {
	t.Run("empty map with nil cursor returns nil", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		called := 0
		err := iterateSessionsFromMap(h, "sessions", nil, bpfSessionV4Identity, bpfSessionV4Convert, func(SessionKey, SessionValue) bool {
			called++
			return true
		})
		if err != nil || called != 0 {
			t.Fatalf("empty map: err=%v called=%d, want nil/0", err, called)
		}
	})

	t.Run("cursor at exact last live key returns nil with 0 rows", func(t *testing.T) {
		h := newSessionHtabModel[SessionKey, bpfSessionValue]()
		k1, k2 := testCursorV4Key(1), testCursorV4Key(2)
		h.put(k1, bpfSessionValue{SessionID: 1})
		h.put(k2, bpfSessionValue{SessionID: 2})

		called := 0
		err := iterateSessionsFromMap(h, "sessions", &k2, bpfSessionV4Identity, bpfSessionV4Convert, func(SessionKey, SessionValue) bool {
			called++
			return true
		})
		if err != nil || called != 0 {
			t.Fatalf("last-key cursor: err=%v called=%d, want nil/0", err, called)
		}
	})

	t.Run("multi-page v4 and v6 cursor walk yields every key exactly once", func(t *testing.T) {
		h4 := newSessionHtabModel[SessionKey, bpfSessionValue]()
		const total = 7
		for i := uint32(1); i <= total; i++ {
			h4.put(testCursorV4Key(i), bpfSessionValue{SessionID: uint64(i)})
		}
		var cursor *SessionKey
		seen := map[SessionKey]int{}
		for pages := 0; pages < 10; pages++ {
			count := 0
			var last SessionKey
			err := iterateSessionsFromMap(h4, "sessions", cursor, bpfSessionV4Identity, bpfSessionV4Convert, func(k SessionKey, _ SessionValue) bool {
				if count >= 2 {
					return false
				}
				seen[k]++
				last = k
				count++
				return true
			})
			if err != nil {
				t.Fatalf("v4 page %d: %v", pages, err)
			}
			if count < 2 {
				break
			}
			c := last
			cursor = &c
		}
		if len(seen) != total {
			t.Fatalf("v4 seen %d unique keys, want %d", len(seen), total)
		}
		for k, n := range seen {
			if n != 1 {
				t.Fatalf("v4 key %v seen %d times, want 1", k, n)
			}
		}

		h6 := newSessionHtabModel[SessionKeyV6, bpfSessionValueV6]()
		for i := uint32(1); i <= total; i++ {
			h6.put(testCursorV6Key(i), bpfSessionValueV6{SessionID: uint64(i)})
		}
		var cursor6 *SessionKeyV6
		seen6 := map[SessionKeyV6]int{}
		for pages := 0; pages < 10; pages++ {
			count := 0
			var last SessionKeyV6
			err := iterateSessionsFromMap(h6, "sessions_v6", cursor6, bpfSessionV6Identity, bpfSessionV6Convert, func(k SessionKeyV6, _ SessionValueV6) bool {
				if count >= 2 {
					return false
				}
				seen6[k]++
				last = k
				count++
				return true
			})
			if err != nil {
				t.Fatalf("v6 page %d: %v", pages, err)
			}
			if count < 2 {
				break
			}
			c := last
			cursor6 = &c
		}
		if len(seen6) != total {
			t.Fatalf("v6 seen %d unique keys, want %d", len(seen6), total)
		}
		for k, n := range seen6 {
			if n != 1 {
				t.Fatalf("v6 key %v seen %d times, want 1", k, n)
			}
		}
	})
}

// TestIterateSessionsFromRealBPFHashMap19275 verifies on real Linux kernel
// BPF_MAP_TYPE_HASH maps (sessions and sessions_v6) that deleting the cursor
// key between pages returns ErrSessionCursorExpired instead of letting
// htab_map_get_next_key silently wrap back to bucket 0 and duplicate rows.
func TestIterateSessionsFromRealBPFHashMap19275(t *testing.T) {
	m := newClearTestManager(t)

	const total = 10
	for i := uint32(1); i <= total; i++ {
		if err := m.SetSessionV4(clearTestV4Key(i, false), SessionValue{SessionID: uint64(i), Created: 100}); err != nil {
			t.Fatalf("SetSessionV4 %d: %v", i, err)
		}
		if err := m.SetSessionV6(clearTestV6Key(i, false), SessionValueV6{SessionID: uint64(i), Created: 100}); err != nil {
			t.Fatalf("SetSessionV6 %d: %v", i, err)
		}
	}

	// Normal v4 cursor walk: page size 3 visits all 10 entries exactly once.
	var cursorV4 *SessionKey
	seenV4 := map[SessionKey]int{}
	var page1LastV4 SessionKey
	for page := 0; page < 10; page++ {
		count := 0
		var last SessionKey
		err := m.IterateSessionsFrom(cursorV4, func(k SessionKey, _ SessionValue) bool {
			if count >= 3 {
				return false
			}
			seenV4[k]++
			last = k
			count++
			return true
		})
		if err != nil {
			t.Fatalf("real BPF v4 page %d: %v", page, err)
		}
		if page == 0 {
			page1LastV4 = last
		}
		if count < 3 {
			break
		}
		c := last
		cursorV4 = &c
	}
	if len(seenV4) != total {
		t.Fatalf("real BPF v4 walked %d unique keys, want %d", len(seenV4), total)
	}
	for k, n := range seenV4 {
		if n != 1 {
			t.Fatalf("real BPF v4 key %v visited %d times, want 1", k, n)
		}
	}

	// Delete page 1's cursor key and resume: must return ErrSessionCursorExpired
	// and yield 0 rows (never silently wrap to bucket 0!).
	if err := m.DeleteSession(page1LastV4); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	v4Dup := 0
	err := m.IterateSessionsFrom(&page1LastV4, func(SessionKey, SessionValue) bool {
		v4Dup++
		return true
	})
	if !errors.Is(err, ErrSessionCursorExpired) {
		t.Fatalf("real BPF v4 expired cursor: err = %v, want ErrSessionCursorExpired", err)
	}
	if v4Dup != 0 {
		t.Fatalf("real BPF v4 expired cursor yielded %d duplicate rows, want 0", v4Dup)
	}

	// Same check for v6.
	var cursorV6 *SessionKeyV6
	seenV6 := map[SessionKeyV6]int{}
	var page1LastV6 SessionKeyV6
	for page := 0; page < 10; page++ {
		count := 0
		var last SessionKeyV6
		err := m.IterateSessionsV6From(cursorV6, func(k SessionKeyV6, _ SessionValueV6) bool {
			if count >= 3 {
				return false
			}
			seenV6[k]++
			last = k
			count++
			return true
		})
		if err != nil {
			t.Fatalf("real BPF v6 page %d: %v", page, err)
		}
		if page == 0 {
			page1LastV6 = last
		}
		if count < 3 {
			break
		}
		c := last
		cursorV6 = &c
	}
	if len(seenV6) != total {
		t.Fatalf("real BPF v6 walked %d unique keys, want %d", len(seenV6), total)
	}

	if err := m.DeleteSessionV6(page1LastV6); err != nil {
		t.Fatalf("DeleteSessionV6: %v", err)
	}
	v6Dup := 0
	err = m.IterateSessionsV6From(&page1LastV6, func(SessionKeyV6, SessionValueV6) bool {
		v6Dup++
		return true
	})
	if !errors.Is(err, ErrSessionCursorExpired) {
		t.Fatalf("real BPF v6 expired cursor: err = %v, want ErrSessionCursorExpired", err)
	}
	if v6Dup != 0 {
		t.Fatalf("real BPF v6 expired cursor yielded %d duplicate rows, want 0", v6Dup)
	}
}
