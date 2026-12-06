package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// IsKeyNotFound reports whether err is a map "key does not exist" error
// from a session/companion delete or lookup. It keeps the
// github.com/cilium/ebpf sentinel behind the dataplane boundary so
// operator packages (pkg/cli, pkg/grpcapi) can classify a delete result
// without importing the BPF-artifact package directly (the
// retirement-boundary canary forbids that import). It treats both
// ebpf.ErrKeyNotExist and unix.ENOENT as not-found.
//
// Used by the session-clear paths (#2468): a NAT'd session's reverse
// companion is keyed on the TRANSLATED tuple, so the naive-swap reverse
// key is frequently absent on an otherwise
// successful clear — a benign idempotent not-found, not a failure.
func IsKeyNotFound(err error) bool {
	return errors.Is(err, ebpf.ErrKeyNotExist) || errors.Is(err, unix.ENOENT)
}

// Conntrack session-table map accessors.
// Same-package split of maps.go (#1686): iterate/batch/get/set/delete for the
// v4 and v6 session maps, session counting, full-table clear (see ClearAllSessions), and the
// node-scoped session-ID counter seed.

// IterateSessions iterates all session entries, calling fn for each.
// fn receives the key and value; return false to stop iteration.
//
// When the userspace dataplane is active, this map contains mirrored
// sessions written by the Rust helper's publish_bpf_conntrack_entry —
// since #6965 that includes ordinary TRANSIT sessions, which previously
// had no row here at all and were therefore invisible to every caller
// of this function.
// The helper periodically refreshes LastSeen (~10s) so callers see
// reasonably accurate idle times.  Session lifetime is owned by the
// helper, not the retired Go conntrack GC (`pkg/conntrack`, deleted in #17155). See #333.
func (m *Manager) IterateSessions(fn func(SessionKey, SessionValue) bool) error {
	sm, present, st := m.lookupMapLocked("sessions")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions map not found")
	}

	var key SessionKey
	var val bpfSessionValue
	iter := sm.Iterate()
	for iter.Next(&key, &val) {
		if !fn(key, val.sessionValue()) {
			break
		}
	}
	return iter.Err()
}

// DeleteSession deletes a session entry by key.
func (m *Manager) DeleteSession(key SessionKey) error {
	sm, present, st := m.lookupMapLocked("sessions")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions map not found")
	}
	return sm.Delete(key)
}

// SetSessionV4 writes a v4 session entry (used by cluster sync to install sessions from peer).
func (m *Manager) SetSessionV4(key SessionKey, val SessionValue) error {
	sm, present, st := m.lookupMapLocked("sessions")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions map not found")
	}
	return sm.Update(key, val.toBPF(), ebpf.UpdateAny)
}

// GetSessionV4 looks up a single v4 session entry by key.
func (m *Manager) GetSessionV4(key SessionKey) (SessionValue, error) {
	sm, present, st := m.lookupMapLocked("sessions")
	if st == registryFresh {
		return SessionValue{}, fmt.Errorf("%w: sessions", ErrDataplaneNotArmed)
	}
	if !present {
		return SessionValue{}, fmt.Errorf("sessions map not found")
	}
	var val bpfSessionValue
	if err := sm.Lookup(key, &val); err != nil {
		return SessionValue{}, err
	}
	return val.sessionValue(), nil
}

// GetSessionV6 looks up a single v6 session entry by key.
func (m *Manager) GetSessionV6(key SessionKeyV6) (SessionValueV6, error) {
	sm, present, st := m.lookupMapLocked("sessions_v6")
	if st == registryFresh {
		return SessionValueV6{}, fmt.Errorf("%w: sessions_v6", ErrDataplaneNotArmed)
	}
	if !present {
		return SessionValueV6{}, fmt.Errorf("sessions_v6 map not found")
	}
	var val bpfSessionValueV6
	if err := sm.Lookup(key, &val); err != nil {
		return SessionValueV6{}, err
	}
	return val.sessionValue(), nil
}

// IterateSessionsV6 iterates all IPv6 session entries, calling fn for each.
func (m *Manager) IterateSessionsV6(fn func(SessionKeyV6, SessionValueV6) bool) error {
	sm, present, st := m.lookupMapLocked("sessions_v6")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions_v6", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions_v6 map not found")
	}

	var key SessionKeyV6
	var val bpfSessionValueV6
	iter := sm.Iterate()
	for iter.Next(&key, &val) {
		if !fn(key, val.sessionValue()) {
			break
		}
	}
	return iter.Err()
}

// ErrSessionCursorExpired is returned by IterateSessionsFrom and
// IterateSessionsV6From when the caller's cursor key (or a live mid-walk
// anchor key) is no longer present in the BPF hash map, or cannot be advanced
// without risking a Linux htab_map_get_next_key restart from bucket 0.
//
// On a BPF_MAP_TYPE_HASH map, BPF_MAP_GET_NEXT_KEY on an absent key falls
// through to find_first_elem and silently restarts iteration from bucket 0,
// duplicating previously yielded rows and potentially preventing paginated
// consumers from ever terminating (#19275). Returning this sentinel lets API
// surfaces fail closed (gRPC FailedPrecondition / REST 410 Gone) and lets
// bounded filtered-clear walkers intentionally delete progress and rescan from
// the start.
var ErrSessionCursorExpired = errors.New("session cursor expired")

// maxSessionCursorMissRetries bounds consecutive Lookup-miss retries from the
// same anchor (or from nil before the first yielded entry) so extreme
// concurrent churn cannot spin unboundedly inside a single cursor walk.
const maxSessionCursorMissRetries = 64

// sessionHashMap is the subset of *ebpf.Map used by IterateSessionsFrom and
// IterateSessionsV6From. Keeping the cursor walk on this interface lets unit
// tests deterministically exercise kernel htab_map_get_next_key bucket-0
// restart races in unprivileged environments while production passes the real
// *ebpf.Map directly.
type sessionHashMap interface {
	Lookup(key, valueOut interface{}) error
	NextKey(key, nextKeyOut interface{}) error
}

// advanceSessionFromAnchor advances strictly after a known-present anchor key
// and re-verifies anchor presence + session identity afterwards so a
// concurrent deletion between Lookup and NextKey cannot silently wrap
// htab_map_get_next_key back to bucket 0.
func advanceSessionFromAnchor[K comparable, BV any](
	sm sessionHashMap,
	mapName string,
	anchor K,
	anchorID, anchorCreated uint64,
	identity func(*BV) (uint64, uint64),
	nextOut *K,
) (bool, error) {
	if err := sm.NextKey(&anchor, nextOut); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil // end of map
		}
		return false, fmt.Errorf("%s NextKey: %w", mapName, err)
	}
	if *nextOut == anchor {
		return false, ErrSessionCursorExpired
	}
	var probe BV
	if err := sm.Lookup(&anchor, &probe); err != nil {
		if IsKeyNotFound(err) {
			return false, ErrSessionCursorExpired
		}
		return false, fmt.Errorf("%s cursor lookup: %w", mapName, err)
	}
	probeID, probeCreated := identity(&probe)
	if probeID != anchorID || probeCreated != anchorCreated {
		return false, ErrSessionCursorExpired
	}
	return true, nil
}

// iterateSessionsFromMap walks a BPF hash session map starting strictly after
// cursorKey (or from the beginning when cursorKey is nil) without ever passing
// a known-absent key to BPF_MAP_GET_NEXT_KEY or allowing an expired cursor /
// vanished mid-walk anchor to silently restart iteration from bucket 0 (#19275).
func iterateSessionsFromMap[K comparable, BV any, V any](
	sm sessionHashMap,
	mapName string,
	cursorKey *K,
	identity func(*BV) (uint64, uint64),
	convert func(*BV) V,
	fn func(K, V) bool,
) error {
	var curKey K
	var anchor K
	var anchorID, anchorCreated uint64
	hasAnchor := false

	if cursorKey != nil {
		// O(1) hash lookup before NextKey: if cursorKey already expired, fail
		// immediately instead of triggering htab_map_get_next_key's
		// find_first_elem scan from bucket 0.
		var cursorVal BV
		if err := sm.Lookup(cursorKey, &cursorVal); err != nil {
			if IsKeyNotFound(err) {
				return ErrSessionCursorExpired
			}
			return fmt.Errorf("%s cursor lookup: %w", mapName, err)
		}
		anchor = *cursorKey
		anchorID, anchorCreated = identity(&cursorVal)
		hasAnchor = true

		hasNext, err := advanceSessionFromAnchor(sm, mapName, anchor, anchorID, anchorCreated, identity, &curKey)
		if err != nil {
			return err
		}
		if !hasNext {
			return nil // cursor is at the end of the map
		}
	} else {
		if err := sm.NextKey(nil, &curKey); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				return nil // empty map
			}
			return fmt.Errorf("%s NextKey: %w", mapName, err)
		}
	}

	missRetries := 0
	for {
		var val BV
		if err := sm.Lookup(&curKey, &val); err != nil {
			if !IsKeyNotFound(err) {
				return fmt.Errorf("%s Lookup: %w", mapName, err)
			}
			// curKey disappeared between NextKey and Lookup. NEVER call
			// sm.NextKey(curKey, ...) on a key that just failed Lookup: on a
			// BPF hash map that is guaranteed to restart from bucket 0.
			missRetries++
			if missRetries > maxSessionCursorMissRetries {
				return ErrSessionCursorExpired
			}
			if !hasAnchor {
				// No cursor was supplied and zero rows have been yielded yet,
				// so retrying from nil yields the new first element with zero
				// duplicates.
				var retry K
				if err := sm.NextKey(nil, &retry); err != nil {
					if errors.Is(err, ebpf.ErrKeyNotExist) {
						return nil
					}
					return fmt.Errorf("%s NextKey: %w", mapName, err)
				}
				curKey = retry
				continue
			}
			// Re-verify our last live anchor and advance from it instead.
			var anchorVal BV
			if err := sm.Lookup(&anchor, &anchorVal); err != nil {
				if IsKeyNotFound(err) {
					return ErrSessionCursorExpired
				}
				return fmt.Errorf("%s cursor lookup: %w", mapName, err)
			}
			id, created := identity(&anchorVal)
			if id != anchorID || created != anchorCreated {
				return ErrSessionCursorExpired
			}
			var retry K
			hasNext, err := advanceSessionFromAnchor(sm, mapName, anchor, anchorID, anchorCreated, identity, &retry)
			if err != nil {
				return err
			}
			if !hasNext {
				return nil
			}
			if retry == curKey {
				return ErrSessionCursorExpired
			}
			curKey = retry
			continue
		}

		missRetries = 0
		curID, curCreated := identity(&val)

		// Advance while curKey is known present (before fn runs enrichment
		// syscalls), minimizing the concurrent-expiry window. Only surface an
		// advance error if fn asks to continue walking.
		var next K
		hasNext, advanceErr := advanceSessionFromAnchor(sm, mapName, curKey, curID, curCreated, identity, &next)

		if !fn(curKey, convert(&val)) {
			return nil
		}
		if advanceErr != nil {
			return advanceErr
		}
		if !hasNext {
			return nil
		}
		anchor = curKey
		anchorID, anchorCreated = curID, curCreated
		hasAnchor = true
		curKey = next
	}
}

func bpfSessionV4Identity(v *bpfSessionValue) (uint64, uint64) {
	return v.SessionID, v.Created
}

func bpfSessionV4Convert(v *bpfSessionValue) SessionValue {
	return v.sessionValue()
}

func bpfSessionV6Identity(v *bpfSessionValueV6) (uint64, uint64) {
	return v.SessionID, v.Created
}

func bpfSessionV6Convert(v *bpfSessionValueV6) SessionValueV6 {
	return v.sessionValue()
}

// IterateSessionsFrom iterates v4 session entries starting strictly after
// cursorKey. If cursorKey is nil, iteration starts from the beginning.
// fn returns false to stop iteration. Returns ErrSessionCursorExpired if
// cursorKey (or a live mid-walk anchor) is no longer present in the map,
// preventing a silent BPF hash-map restart from bucket 0 (#19275).
func (m *Manager) IterateSessionsFrom(cursorKey *SessionKey, fn func(SessionKey, SessionValue) bool) error {
	sm, present, st := m.lookupMapLocked("sessions")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions map not found")
	}
	return iterateSessionsFromMap(sm, "sessions", cursorKey, bpfSessionV4Identity, bpfSessionV4Convert, fn)
}

// IterateSessionsV6From iterates v6 session entries starting strictly after
// cursorKey. If cursorKey is nil, iteration starts from the beginning.
// fn returns false to stop iteration. Returns ErrSessionCursorExpired if
// cursorKey (or a live mid-walk anchor) is no longer present in the map,
// preventing a silent BPF hash-map restart from bucket 0 (#19275).
func (m *Manager) IterateSessionsV6From(cursorKey *SessionKeyV6, fn func(SessionKeyV6, SessionValueV6) bool) error {
	sm, present, st := m.lookupMapLocked("sessions_v6")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions_v6", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions_v6 map not found")
	}
	return iterateSessionsFromMap(sm, "sessions_v6", cursorKey, bpfSessionV6Identity, bpfSessionV6Convert, fn)
}

// BatchIterateSessions iterates sessions using batch lookup for reduced
// kernel lock contention.  Yields between batches so BPF datapath isn't
// starved of hash-table bucket locks.
func (m *Manager) BatchIterateSessions(fn func(SessionKey, SessionValue) bool) error {
	sm, present, st := m.lookupMapLocked("sessions")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions map not found")
	}

	const batchSize = 256
	keys := make([]SessionKey, batchSize)
	vals := make([]bpfSessionValue, batchSize)
	var cursor ebpf.MapBatchCursor

	for {
		n, err := sm.BatchLookup(&cursor, keys, vals, nil)
		for i := 0; i < n; i++ {
			if !fn(keys[i], vals[i].sessionValue()) {
				return nil
			}
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil // done
		}
		if err != nil {
			return fmt.Errorf("batch lookup sessions: %w", err)
		}
		runtime.Gosched() // yield to reduce lock contention with BPF datapath
	}
}

// BatchIterateSessionsV6 is the IPv6 variant of BatchIterateSessions.
func (m *Manager) BatchIterateSessionsV6(fn func(SessionKeyV6, SessionValueV6) bool) error {
	sm, present, st := m.lookupMapLocked("sessions_v6")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions_v6", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions_v6 map not found")
	}

	const batchSize = 256
	keys := make([]SessionKeyV6, batchSize)
	vals := make([]bpfSessionValueV6, batchSize)
	var cursor ebpf.MapBatchCursor

	for {
		n, err := sm.BatchLookup(&cursor, keys, vals, nil)
		for i := 0; i < n; i++ {
			if !fn(keys[i], vals[i].sessionValue()) {
				return nil
			}
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("batch lookup sessions_v6: %w", err)
		}
		runtime.Gosched()
	}
}

// BatchDeleteSessions deletes multiple session entries in a single syscall.
func (m *Manager) BatchDeleteSessions(keys []SessionKey) (int, error) {
	sm, present, st := m.lookupMapLocked("sessions")
	if st == registryFresh {
		return 0, fmt.Errorf("%w: sessions", ErrDataplaneNotArmed)
	}
	if !present {
		return 0, fmt.Errorf("sessions map not found")
	}
	if len(keys) == 0 {
		return 0, nil
	}
	return sm.BatchDelete(keys, nil)
}

// BatchDeleteSessionsV6 deletes multiple IPv6 session entries in a single syscall.
func (m *Manager) BatchDeleteSessionsV6(keys []SessionKeyV6) (int, error) {
	sm, present, st := m.lookupMapLocked("sessions_v6")
	if st == registryFresh {
		return 0, fmt.Errorf("%w: sessions_v6", ErrDataplaneNotArmed)
	}
	if !present {
		return 0, fmt.Errorf("sessions_v6 map not found")
	}
	if len(keys) == 0 {
		return 0, nil
	}
	return sm.BatchDelete(keys, nil)
}

// DeleteSessionV6 deletes an IPv6 session entry by key.
func (m *Manager) DeleteSessionV6(key SessionKeyV6) error {
	sm, present, st := m.lookupMapLocked("sessions_v6")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions_v6", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions_v6 map not found")
	}
	return sm.Delete(key)
}

// SetSessionV6 writes a v6 session entry (used by cluster sync to install sessions from peer).
func (m *Manager) SetSessionV6(key SessionKeyV6, val SessionValueV6) error {
	sm, present, st := m.lookupMapLocked("sessions_v6")
	if st == registryFresh {
		return fmt.Errorf("%w: sessions_v6", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("sessions_v6 map not found")
	}
	return sm.Update(key, val.toBPF(), ebpf.UpdateAny)
}

// SessionCount returns the number of active IPv4 and IPv6 sessions.
// Only forward entries are counted (IsReverse == 0).
func (m *Manager) SessionCount() (v4, v6 int) {
	if sm, present, _ := m.lookupMapLocked("sessions"); present {
		var key SessionKey
		var val bpfSessionValue
		iter := sm.Iterate()
		for iter.Next(&key, &val) {
			if val.IsReverse == 0 {
				v4++
			}
		}
	}
	if sm, present, _ := m.lookupMapLocked("sessions_v6"); present {
		var key SessionKeyV6
		var val bpfSessionValueV6
		iter := sm.Iterate()
		for iter.Next(&key, &val) {
			if val.IsReverse == 0 {
				v6++
			}
		}
	}
	return
}

// SessionCountContext counts forward-only sessions and stops when ctx is
// cancelled. It returns zero counts on cancellation so callers cannot mistake a
// partial walk for a successful total.
func (m *Manager) SessionCountContext(ctx context.Context) (v4, v6 int, err error) {
	if err = ctx.Err(); err != nil {
		return 0, 0, err
	}
	if sm, present, _ := m.lookupMapLocked("sessions"); present {
		var key SessionKey
		var val bpfSessionValue
		iter := sm.Iterate()
		visited := 0
		for iter.Next(&key, &val) {
			visited++
			if visited%1024 == 0 {
				if err = ctx.Err(); err != nil {
					return 0, 0, err
				}
			}
			if val.IsReverse == 0 {
				v4++
			}
		}
		if err = iter.Err(); err != nil {
			return 0, 0, err
		}
	}
	if err = ctx.Err(); err != nil {
		return 0, 0, err
	}
	if sm, present, _ := m.lookupMapLocked("sessions_v6"); present {
		var key SessionKeyV6
		var val bpfSessionValueV6
		iter := sm.Iterate()
		visited := 0
		for iter.Next(&key, &val) {
			visited++
			if visited%1024 == 0 {
				if err = ctx.Err(); err != nil {
					return 0, 0, err
				}
			}
			if val.IsReverse == 0 {
				v6++
			}
		}
		if err = iter.Err(); err != nil {
			return 0, 0, err
		}
	}
	if err = ctx.Err(); err != nil {
		return 0, 0, err
	}
	return v4, v6, nil
}

// sessionClearBatchObserver, when non-nil, is invoked with the number of keys
// passed to each BPF_MAP_DELETE_BATCH syscall issued by the full-table clear
// path (clearSessionsV4/clearSessionsV6). It is a test-only seam that lets a
// unit test assert the batched delete path is taken so a regression back to a
// per-key delete loop (#4719) is detectable. Production leaves it nil (a single
// non-hot-path nil check per chunk).
var sessionClearBatchObserver func(batchKeys int)

// sessionClearSnapshotObserver, when non-nil, is invoked once per collected key
// CHUNK with the number of keys in that chunk (bounded by
// sessionClearSnapshotChunk). It is a test-only seam that lets a unit test
// assert the clear collects keys in bounded chunks instead of snapshotting the
// entire table into one N-sized slice (#5304). A revert to the collect-all
// clear stops invoking it, so a bounded-working-set test goes RED. Production
// leaves it nil.
var sessionClearSnapshotObserver func(chunkKeys int)

// sessionClearSnapshotChunk bounds the working set of the full-table clear. The
// session table can hold up to ~10M entries per family; snapshotting every key
// (v4 + v6) into slices before any delete
// stacks them all in RSS at once — ~1 GB on a max-loaded table, enough for the
// supported-max recovery command (`clear security flow session all`) to stall
// or OOM-kill the daemon (#5304). The clear instead collects at most this many
// keys, deletes that chunk, then re-scans for the next
// chunk, so peak key-slice memory is O(chunk), not O(table). It is a var (not
// const) so a test can shrink it to exercise the multi-chunk path with a small
// table.
var sessionClearSnapshotChunk = 4096

// ClearAllSessions deletes all IPv4 and IPv6 sessions. Returns (v4_deleted, v6_deleted, err).
func (m *Manager) ClearAllSessions() (int, int, error) {
	return m.ClearAllSessionsChunked(nil, nil)
}

// ClearAllSessionsChunked is the bounded-memory implementation of
// ClearAllSessions. onV4Chunk / onV6Chunk, when non-nil, are invoked with each
// deleted key chunk (bounded by sessionClearSnapshotChunk) so a caller — the
// userspace wrapper — can issue its authoritative Rust-helper delete per chunk
// WITHOUT building a second full-table key snapshot of its own (the #5304
// double snapshot). The slices handed to the callbacks are valid only for the
// duration of the call; the backing array is reused across chunks.
//
// The full table can hold up to ~10M sessions, so the clear must neither
// monopolize the controller goroutine — a multi-second synchronous stall can
// starve the HA peer watchdog/heartbeat and trip a spurious failover (#4719) —
// nor spike RSS by snapshotting the whole table at once (#5304). Collection and
// deletion are therefore both cooperative AND bounded: collection uses the
// batch-lookup iterators (BatchIterateSessions{,V6}, which yield via
// runtime.Gosched between batches) but stops at sessionClearSnapshotChunk keys
// and re-scans for the remainder, and deletion uses chunked
// BPF_MAP_DELETE_BATCH syscalls that yield between chunks
// (clearSessionsV4/clearSessionsV6). Semantics are unchanged: every session —
// both the forward and the reverse conntrack entry — present at the start is
// still removed.
func (m *Manager) ClearAllSessionsChunked(onV4Chunk func([]SessionKey), onV6Chunk func([]SessionKeyV6)) (int, int, error) {
	v4Deleted, err := m.clearSessionsChunkedV4(onV4Chunk)
	if err != nil {
		return v4Deleted, 0, err
	}
	v6Deleted, err := m.clearSessionsChunkedV6(onV6Chunk)
	if err != nil {
		return v4Deleted, v6Deleted, err
	}
	return v4Deleted, v6Deleted, nil
}

// clearSessionsChunkedV4 drains the IPv4 session map in bounded chunks: it
// collects up to sessionClearSnapshotChunk keys from a fresh batch scan,
// deletes that chunk, hands
// the chunk to onChunk, then re-scans for the remainder until the map is empty.
// Because every collected key is deleted before the next scan, a fresh scan
// never re-returns it, so the loop converges — every key present at the start
// is removed — while holding only O(chunk) keys in memory (#5304).
func (m *Manager) clearSessionsChunkedV4(onChunk func([]SessionKey)) (int, error) {
	deleted := 0
	keys := make([]SessionKey, 0, sessionClearSnapshotChunk)
	for {
		keys = keys[:0]
		full := false
		if err := m.BatchIterateSessions(func(key SessionKey, val SessionValue) bool {
			keys = append(keys, key)
			if len(keys) >= sessionClearSnapshotChunk {
				full = true
				return false // chunk full — stop and re-scan for the remainder
			}
			return true
		}); err != nil {
			return deleted, fmt.Errorf("iterate sessions: %w", err)
		}
		if len(keys) == 0 {
			break // table drained
		}
		if sessionClearSnapshotObserver != nil {
			sessionClearSnapshotObserver(len(keys))
		}
		before := deleted
		deleted += m.clearSessionsV4(keys)
		if onChunk != nil {
			onChunk(keys)
		}
		if !full {
			break // this scan drained the remaining keys
		}
		if deleted == before {
			// A full chunk that deleted nothing means these keys are
			// un-deletable; a fresh scan would return them forever. Break
			// rather than spin (defensive — a live map always makes progress).
			break
		}
	}
	return deleted, nil
}

// clearSessionsChunkedV6 is the IPv6 variant of clearSessionsChunkedV4.
func (m *Manager) clearSessionsChunkedV6(onChunk func([]SessionKeyV6)) (int, error) {
	deleted := 0
	keys := make([]SessionKeyV6, 0, sessionClearSnapshotChunk)
	for {
		keys = keys[:0]
		full := false
		if err := m.BatchIterateSessionsV6(func(key SessionKeyV6, val SessionValueV6) bool {
			keys = append(keys, key)
			if len(keys) >= sessionClearSnapshotChunk {
				full = true
				return false
			}
			return true
		}); err != nil {
			return deleted, fmt.Errorf("iterate sessions_v6: %w", err)
		}
		if len(keys) == 0 {
			break
		}
		if sessionClearSnapshotObserver != nil {
			sessionClearSnapshotObserver(len(keys))
		}
		before := deleted
		deleted += m.clearSessionsV6(keys)
		if onChunk != nil {
			onChunk(keys)
		}
		if !full {
			break
		}
		if deleted == before {
			break
		}
	}
	return deleted, nil
}

// clearSessionsV4 deletes every key in keys from the v4 session map using
// chunked BPF_MAP_DELETE_BATCH syscalls (sessionDeleteBatchSize keys per
// syscall) instead of one syscall per key, yielding between chunks so a
// full-table clear cannot monopolize the controller goroutine (#4719). It
// returns the number of entries deleted.
//
// A key removed concurrently (GC/datapath) between collection and delete is
// tolerated: the kernel stops the batch at the first missing key, so the chunk
// remainder is retried one key at a time to guarantee every key is attempted
// and the clear stays complete (never a partial clear reported as done). The
// same per-key fallback covers a map that does not support batch delete.
func (m *Manager) clearSessionsV4(keys []SessionKey) int {
	deleted := 0
	for len(keys) > 0 {
		n := sessionDeleteBatchSize
		if len(keys) < n {
			n = len(keys)
		}
		chunk := keys[:n]
		cnt, err := m.BatchDeleteSessions(chunk)
		if cnt < 0 {
			cnt = 0
		} else if cnt > len(chunk) {
			cnt = len(chunk)
		}
		deleted += cnt
		if sessionClearBatchObserver != nil {
			sessionClearBatchObserver(n)
		}
		if err != nil {
			// Batch stopped early (a key vanished, or batch delete is
			// unsupported): finish the chunk remainder per-key so the clear
			// is complete. The first cnt keys were already deleted above.
			for _, k := range chunk[cnt:] {
				if delErr := m.DeleteSession(k); delErr == nil {
					deleted++
				}
			}
		}
		keys = keys[n:]
		runtime.Gosched()
	}
	return deleted
}

// clearSessionsV6 is the IPv6 variant of clearSessionsV4.
func (m *Manager) clearSessionsV6(keys []SessionKeyV6) int {
	deleted := 0
	for len(keys) > 0 {
		n := sessionDeleteBatchSize
		if len(keys) < n {
			n = len(keys)
		}
		chunk := keys[:n]
		cnt, err := m.BatchDeleteSessionsV6(chunk)
		if cnt < 0 {
			cnt = 0
		} else if cnt > len(chunk) {
			cnt = len(chunk)
		}
		deleted += cnt
		if sessionClearBatchObserver != nil {
			sessionClearBatchObserver(n)
		}
		if err != nil {
			for _, k := range chunk[cnt:] {
				if delErr := m.DeleteSessionV6(k); delErr == nil {
					deleted++
				}
			}
		}
		keys = keys[n:]
		runtime.Gosched()
	}
	return deleted
}

// SeedSessionIDCounter seeds the session_id_gen PERCPU map with a
// node-specific base to avoid collisions between cluster nodes.
// Each CPU gets base = (nodeID << 48) | (cpuIndex << 32).
func (m *Manager) SeedSessionIDCounter(nodeID int) {
	zm, present, _ := m.lookupMapLocked("session_id_gen")
	if !present {
		return
	}
	numCPUs, err := ebpf.PossibleCPU()
	if err != nil || numCPUs <= 0 {
		return
	}
	vals := make([]uint64, numCPUs)
	for i := range vals {
		vals[i] = (uint64(nodeID) << 48) | (uint64(i) << 32)
	}
	if err := zm.Update(uint32(0), vals, ebpf.UpdateAny); err != nil {
		slog.Warn("failed to seed session ID counter", "err", err)
		return
	}
	slog.Info("seeded session ID counter", "nodeID", nodeID, "cpus", numCPUs)
}
