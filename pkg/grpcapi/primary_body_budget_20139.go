package grpcapi

// primary_body_budget_20139.go — #20139: bound concurrent in-flight pre-decode
// request bodies on the primary loopback gRPC listener per UID and globally,
// with a root/superuser reserve.
//
// Threat model (#20139):
// primaryInTapHandle (#19374) rejects unauthorized callers at HTTP/2 HEADERS
// time, but an authorized non-superuser UID (e.g. a view-class local account
// calling GetStatus) passes the coarse permission tap. With maxRecvMsgSize =
// 16 MiB, maxConcurrentStreams = 256, and primaryMaxConnsPerUID = 16, a single
// low-privilege UID could open 4,096 concurrent streams and park ~16 MiB of
// partial unary request bytes on each before principalUnaryInterceptor runs
// (~64 GiB theoretical ceiling across the 30s body receive timeout).
//
// Defense:
// primaryBodyGate is acquired inside primaryInTapHandle BEFORE grpc-go
// registers the stream, grants stream WINDOW_UPDATEs, or calls
// recvAndDecompress. The slot is released via primaryBodyTimeoutCtx as soon as
// recvAndDecompress finishes (principalUnaryInterceptor /
// principalStreamInterceptor disarm), primaryBodyReceiveTimeout expires, or
// the stream/connection context cancels. Excess streams are rejected pre-body
// with codes.ResourceExhausted, capping worst-case buffered pre-decode bytes
// per non-root UID to primaryMaxInFlightBodiesPerUID * maxRecvMsgSize (64 MiB)
// and globally across all non-root UIDs to
// (primaryMaxInFlightBodiesTotal - primaryInFlightBodyRootReserve) *
// maxRecvMsgSize (384 MiB), while reserving primaryInFlightBodyRootReserve
// slots exclusively for root/superuser callers (including legitimate 16 MiB
// Load requests).

import (
	"sync"
	"sync/atomic"

	"github.com/psaab/xpf/pkg/authz"
)

// Primary loopback pre-decode in-flight request body limits (#20139). Vars
// ONLY so tests can shrink them; production never writes them.
var (
	// primaryMaxInFlightBodiesTotal caps total concurrent pre-decode streams
	// across all UIDs (32 * 16 MiB = 512 MiB absolute ceiling).
	primaryMaxInFlightBodiesTotal = 32

	// primaryInFlightBodyRootReserve reserves the tail of
	// primaryMaxInFlightBodiesTotal exclusively for UID 0 / superuser callers
	// so non-root UIDs can never starve root CLI or Load operations.
	primaryInFlightBodyRootReserve = 8

	// primaryMaxInFlightBodiesPerUID caps concurrent pre-decode streams for
	// any single non-root UID (4 * 16 MiB = 64 MiB max per UID, vs ~64 GiB
	// unbounded).
	primaryMaxInFlightBodiesPerUID = 4

	// primaryMaxInFlightBodiesUnattributed caps concurrent pre-decode streams
	// for peers without a resolved UID.
	primaryMaxInFlightBodiesUnattributed = 2
)

type primaryBodyGateMapKey struct{}

// primaryBodyGate bounds concurrent in-flight pre-decode streams on the
// primary loopback listener (#20139).
type primaryBodyGate struct {
	totalLimit        int
	rootReserve       int
	perUIDLimit       int
	unattributedLimit int

	mu                 sync.Mutex
	activeCount        int
	nonRootActive      int
	unattributedActive int
	perUID             map[uint32]int

	active   atomic.Int64
	refusals atomic.Uint64
}

func newPrimaryBodyGate(totalLimit, rootReserve, perUIDLimit, unattributedLimit int) *primaryBodyGate {
	if totalLimit <= 0 {
		return nil
	}
	if rootReserve < 0 {
		rootReserve = 0
	}
	if rootReserve > totalLimit {
		rootReserve = totalLimit
	}
	if perUIDLimit < 0 {
		perUIDLimit = 0
	}
	if unattributedLimit < 0 {
		unattributedLimit = 0
	}
	return &primaryBodyGate{
		totalLimit:        totalLimit,
		rootReserve:       rootReserve,
		perUIDLimit:       perUIDLimit,
		unattributedLimit: unattributedLimit,
		perUID:            make(map[uint32]int),
	}
}

func (g *primaryBodyGate) tryAcquire(p authz.Principal) (func(), bool) {
	if g == nil {
		return func() {}, true
	}
	isRoot := p.Superuser || (p.Source == authz.SourcePeerUID && p.UID == 0)
	hasUID := p.Source == authz.SourcePeerUID

	g.mu.Lock()
	if g.activeCount >= g.totalLimit {
		g.mu.Unlock()
		g.refusals.Add(1)
		return nil, false
	}
	if !isRoot {
		nonRootCap := g.totalLimit - g.rootReserve
		if g.nonRootActive >= nonRootCap {
			g.mu.Unlock()
			g.refusals.Add(1)
			return nil, false
		}
		if hasUID {
			if g.perUID[p.UID] >= g.perUIDLimit {
				g.mu.Unlock()
				g.refusals.Add(1)
				return nil, false
			}
			g.perUID[p.UID]++
		} else {
			if g.unattributedActive >= g.unattributedLimit {
				g.mu.Unlock()
				g.refusals.Add(1)
				return nil, false
			}
			g.unattributedActive++
		}
		g.nonRootActive++
	}
	g.activeCount++
	g.active.Add(1)
	g.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			g.mu.Lock()
			if g.activeCount > 0 {
				g.activeCount--
			}
			if !isRoot {
				if g.nonRootActive > 0 {
					g.nonRootActive--
				}
				if hasUID {
					if n := g.perUID[p.UID]; n <= 1 {
						delete(g.perUID, p.UID)
					} else {
						g.perUID[p.UID] = n - 1
					}
				} else if g.unattributedActive > 0 {
					g.unattributedActive--
				}
			}
			g.active.Add(-1)
			g.mu.Unlock()
		})
	}
	return release, true
}

func (s *Server) setPrimaryBodyGate(g *primaryBodyGate) {
	if s == nil {
		return
	}
	if g == nil {
		s.primaryGateStore.Delete(primaryBodyGateMapKey{})
		return
	}
	s.primaryGateStore.Store(primaryBodyGateMapKey{}, g)
}

func (s *Server) primaryBodyGateFor() *primaryBodyGate {
	if s == nil {
		return nil
	}
	if v, ok := s.primaryGateStore.Load(primaryBodyGateMapKey{}); ok {
		if g, ok := v.(*primaryBodyGate); ok && g != nil {
			return g
		}
	}
	g := newPrimaryBodyGate(
		primaryMaxInFlightBodiesTotal,
		primaryInFlightBodyRootReserve,
		primaryMaxInFlightBodiesPerUID,
		primaryMaxInFlightBodiesUnattributed,
	)
	actual, _ := s.primaryGateStore.LoadOrStore(primaryBodyGateMapKey{}, g)
	out, _ := actual.(*primaryBodyGate)
	return out
}

// PrimaryInFlightBodies reports the current number of pre-decode streams
// holding a primary loopback body-receive slot (#20139).
func (s *Server) PrimaryInFlightBodies() int64 {
	if s == nil {
		return 0
	}
	v, ok := s.primaryGateStore.Load(primaryBodyGateMapKey{})
	if !ok {
		return 0
	}
	g, _ := v.(*primaryBodyGate)
	if g == nil {
		return 0
	}
	return g.active.Load()
}

// PrimaryBodyRefusals reports the cumulative count of primary loopback streams
// rejected pre-body by primaryBodyGate (#20139).
func (s *Server) PrimaryBodyRefusals() uint64 {
	if s == nil {
		return 0
	}
	v, ok := s.primaryGateStore.Load(primaryBodyGateMapKey{})
	if !ok {
		return 0
	}
	g, _ := v.(*primaryBodyGate)
	if g == nil {
		return 0
	}
	return g.refusals.Load()
}
