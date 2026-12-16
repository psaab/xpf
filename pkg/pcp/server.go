package pcp

import (
	"container/heap"
	"container/list"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Config holds the resolved `security nat pcp` server configuration.
type Config struct {
	Enabled          bool
	ListenPort       uint16   // UDP port (default 5351)
	ListenInterfaces []string // optional interface allowlist for UDP listener
	ListenVRFs       []string // optional VRF/routing-instance names
	MinLifetime      uint32   // seconds; shorter non-zero requests are raised to this
	MaxLifetime      uint32   // seconds; longer requests are clamped to this
	// MaxMappings is the per-subscriber cap on active PCP leases (default 32).
	// 0 disables the server-side cap (backend quotas still apply).
	MaxMappings int
	// MaxFiltersPerMapping caps the number of FILTER options per MAP lease
	// (default 16). Requests exceeding this return EXCESSIVE_REMOTE_PEERS.
	MaxFiltersPerMapping int
	// AllowThirdParty enables the THIRD_PARTY option (default false).
	// When true, the requester's source IP MUST match ThirdPartyPrefixes
	// (fail-closed if empty) and target must belong to the same NAT rule/VRF.
	AllowThirdParty    bool
	ThirdPartyPrefixes []netip.Prefix
	// AllowPeer enables the PEER opcode (default true).
	AllowPeer bool
	// RatePerClient is the per-client token-bucket budget in req/s (burst 4x);
	// 0 disables the per-client limiter.
	RatePerClient float64
	// RateGlobal is the whole-server token-bucket budget in req/s (burst 4x);
	// 0 disables the global limiter.
	RateGlobal float64
}

// DefaultConfig returns RFC 6887 / xpf defaults for `security nat pcp`.
func DefaultConfig() Config {
	return Config{
		ListenPort:           Port,
		MinLifetime:          120,
		MaxLifetime:          86400,
		MaxMappings:          32,
		MaxFiltersPerMapping: 16,
		AllowThirdParty:      false,
		AllowPeer:            true,
		RatePerClient:        4,
		RateGlobal:           2000,
	}
}

// Subscriber describes an inside subscriber admitted by a NAT rule.
type Subscriber struct {
	Rule    string     // NAT rule name; THIRD_PARTY stays within one rule
	Pool    string     // source NAT pool name (for dataplane pinning)
	VRF     uint32     // routing domain / VRF ID; part of the lease key
	ExtAddr netip.Addr // rule's fixed external address, or invalid when pool chooses
}

// PinReq asks the dataplane backend to atomically reserve or adopt a mapping.
type PinReq struct {
	Proto         uint8
	InAddr        netip.Addr
	InPort        uint16
	VRF           uint32
	InIf          uint16
	Rule          string // originating source-NAT rule selector (#19734)
	Pool          string
	ExtAddr       netip.Addr // rule-fixed external address, if any
	SuggestedIP   netip.Addr // client-suggested external IP, if valid
	PreferPort    uint16     // client-suggested external port, 0 for none
	PreferFailure bool       // atomic PREFER_FAILURE semantics
	LifetimeSec   uint32
	Nonce         Nonce
	Opcode        uint8
	Filters       []Filter       // MAP FILTER options (empty = any remote)
	Remote        netip.AddrPort // PEER remote endpoint
}

// PinRenewReq updates lifetime, opcode, and FILTER constraints on an existing pin.
type PinRenewReq struct {
	Grant       PinGrant
	Proto       uint8
	InAddr      netip.Addr
	InPort      uint16
	VRF         uint32
	Rule        string // originating source-NAT rule selector (#19734)
	Pool        string
	LifetimeSec uint32
	Nonce       Nonce
	Opcode      uint8
	Filters     []Filter
	Remote      netip.AddrPort
}

// PinGrant represents a dataplane-pinned NAT mapping. Token is opaque to the
// PCP server and passed back verbatim to Renew/Unpin.
type PinGrant struct {
	ExtAddr netip.Addr
	ExtPort uint16
	Pool    string
	Created bool
	Token   [2]uint32
}

// PinStatus classifies a backend pin/renew refusal.
type PinStatus uint8

const (
	PinOK PinStatus = iota
	PinQuota
	PinNoResources
	PinBusy
	PinUnavailable
	PinCannotProvideExternal
)

// Backend bridges the PCP server state machine to the NAT dataplane and policy.
type Backend interface {
	IsInside(ifID uint16) bool
	Subscriber(addr netip.Addr, ifID uint16) (Subscriber, bool)
	IsLocal(addr netip.Addr) bool
	Pin(PinReq) (PinGrant, PinStatus)
	Renew(PinRenewReq) (PinGrant, PinStatus)
	Unpin(PinGrant)
	// Filter enforces operator policy over (proto, inside, remote). true permits.
	Filter(proto uint8, inside, remote netip.AddrPort) bool
	// Log records structured lease lifecycle events (RFC 8158 / syslog attribution).
	Log(ev LeaseEvent)
}

// LeaseEventKind identifies a lease lifecycle transition.
type LeaseEventKind uint8

const (
	LeaseCreated LeaseEventKind = iota + 1
	LeaseRefreshed
	LeaseDeleted // client released (lifetime 0)
	LeaseExpired // min-heap expiry
	LeaseCleared // operator clear or store reset
	LeaseSynced  // HA peer import
)

func (k LeaseEventKind) String() string {
	switch k {
	case LeaseCreated:
		return "CREATE"
	case LeaseRefreshed:
		return "RENEW"
	case LeaseDeleted:
		return "DELETE"
	case LeaseExpired:
		return "EXPIRE"
	case LeaseCleared:
		return "CLEAR"
	case LeaseSynced:
		return "SYNC"
	default:
		return "UNKNOWN"
	}
}

// LeaseEvent carries one attribution event for RFC 8158 / syslog logging.
type LeaseEvent struct {
	Kind  LeaseEventKind
	Lease LeaseInfo
}

// FormatAttribution formats an RFC 8158-style structured attribution record for
// syslog/audit emission. The 96-bit mapping nonce is omitted because it
// authorizes renewal and deletion (#20418).
func (e LeaseEvent) FormatAttribution() string {
	l := e.Lease
	return fmt.Sprintf(
		"PCP_NAT_EVENT action=%s opcode=%s proto=%d vrf=%d pool=%s client=%s internal=%s external=%s remote=%s filters=%d lifetime=%ds",
		e.Kind.String(),
		OpcodeName(l.Opcode),
		l.Proto,
		l.VRF,
		l.Pool,
		l.Client.String(),
		l.Internal.String(),
		l.External.String(),
		l.Remote.String(),
		len(l.Filters),
		l.LifetimeSec,
	)
}

// LeaseInfo is an operator-visible snapshot of an active PCP lease.
type LeaseInfo struct {
	Opcode      uint8
	Proto       uint8
	VRF         uint32
	Pool        string
	Nonce       Nonce
	Internal    netip.AddrPort
	External    netip.AddrPort
	Remote      netip.AddrPort // PEER only
	Filters     []Filter       // MAP FILTER options
	Client      netip.Addr
	LifetimeSec uint32
	Created     time.Time
	Expires     time.Time
}

// SyncLease is the HA-replicated form of a PCP lease (carrying remaining
// lifetime rather than node-local monotonic timestamps).
type SyncLease struct {
	Opcode       uint8          `json:"opcode"`
	Proto        uint8          `json:"proto"`
	VRF          uint32         `json:"vrf"`
	Rule         string         `json:"rule,omitempty"`
	Pool         string         `json:"pool,omitempty"`
	Nonce        Nonce          `json:"nonce"`
	Internal     netip.AddrPort `json:"internal"`
	External     netip.AddrPort `json:"external"`
	Remote       netip.AddrPort `json:"remote,omitempty"`
	Filters      []Filter       `json:"filters,omitempty"`
	Client       netip.Addr     `json:"client"`
	RemainingSec uint32         `json:"remaining_sec"`
	Epoch        uint32         `json:"epoch"`
}

// SyncEvent is delivered to the optional HA sync hook on lease mutations.
type SyncEvent struct {
	Kind  LeaseEventKind
	Lease SyncLease
}

// leaseKey uniquely identifies a mapping. For MAP, `remote` is zero; for PEER,
// `remote` carries the remote peer endpoint so distinct PEER mappings from the
// same internal socket do not collide.
type leaseKey struct {
	vrf    uint32
	proto  uint8
	inAddr netip.Addr
	inPort uint16
	remote netip.AddrPort
}

type lease struct {
	key         leaseKey
	opcode      uint8
	rule        string
	pool        string
	nonce       Nonce
	client      netip.Addr
	remote      netip.AddrPort
	filters     []Filter
	grant       PinGrant
	lifetimeSec uint32
	created     time.Time
	expires     time.Time
	heapIdx     int
}

type leaseHeap []*lease

func (h leaseHeap) Len() int           { return len(h) }
func (h leaseHeap) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h leaseHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].heapIdx = i; h[j].heapIdx = j }
func (h *leaseHeap) Push(x any)        { l := x.(*lease); l.heapIdx = len(*h); *h = append(*h, l) }
func (h *leaseHeap) Pop() any {
	old := *h
	n := len(old)
	l := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	l.heapIdx = -1
	return l
}
func (h leaseHeap) peek() *lease     { return h[0] }
func (h *leaseHeap) remove(l *lease) { heap.Remove(h, l.heapIdx) }
func (h *leaseHeap) fix(l *lease)    { heap.Fix(h, l.heapIdx) }

// Stats holds atomic counters and live gauges for CLI and Prometheus export.
type Stats struct {
	Requests  uint64
	Announce  uint64
	Map       uint64
	Peer      uint64
	Responses [ResultExcessiveRemotePeers + 1]uint64

	DropNotInside     uint64
	DropNotSubscriber uint64
	DropRateLimited   uint64
	DropQueueFull     uint64
	DropShort         uint64

	FilterDenied      uint64
	ThirdPartyRefused uint64
	LocalTarget       uint64
	NonceMismatch     uint64
	AddressMismatch   uint64
	BackendBusy       uint64

	Created   uint64
	Adopted   uint64
	Refreshed uint64
	Deleted   uint64
	Expired   uint64
	Cleared   uint64
	Synced    uint64

	Active int
	Epoch  uint32

	// Listener binding status populated by the daemon (#20193).
	ListenerStateKnown bool
	BindingsDesired    int
	BindingsActive     int
	BindingsFailed     int
	BindingsUnresolved int
	ListenerRetrying   bool
}

type subKey struct {
	vrf  uint32
	addr netip.Addr
}

type expiryLoopState struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// Server is one RFC 6887 PCP v2 server state machine.
// All exported methods are safe for concurrent use.
type Server struct {
	mu           sync.Mutex
	cfg          Config
	backend      Backend
	syncHook     func(SyncEvent)
	preCheckHook func(time.Time)
	leases       map[leaseKey]*lease
	inFlight     map[leaseKey]bool
	perSub       map[subKey]int
	expiry       leaseHeap
	clients      map[clientBucketKey]*list.Element
	clientLRU    *list.List
	global       bucket
	epoch        time.Time
	resetGen     uint64
	expiryLoop   expiryLoopState

	stats struct {
		requests, announce, mapN, peer                                                  atomic.Uint64
		responses                                                                       [ResultExcessiveRemotePeers + 1]atomic.Uint64
		notInside, notSubscriber, rateLimited, queueFull, short                         atomic.Uint64
		filterDenied, thirdPartyRefused, localTarget, nonceMismatch, addrMismatch, busy atomic.Uint64
		created, adopted, refreshed, deleted, expired, cleared, synced                  atomic.Uint64
	}
}

// New constructs a PCP Server with epoch base `now`.
func New(cfg Config, backend Backend, now time.Time) *Server {
	if cfg.MaxFiltersPerMapping <= 0 {
		cfg.MaxFiltersPerMapping = 16
	}
	return &Server{
		cfg:       cfg,
		backend:   backend,
		leases:    make(map[leaseKey]*lease),
		inFlight:  make(map[leaseKey]bool),
		perSub:    make(map[subKey]int),
		clients:   make(map[clientBucketKey]*list.Element),
		clientLRU: list.New(),
		epoch:     now,
	}
}

// SetSyncHook installs an optional HA replication callback invoked on lease
// creation, refresh, deletion, expiry, and operator clear.
func (s *Server) SetSyncHook(fn func(SyncEvent)) {
	s.mu.Lock()
	s.syncHook = fn
	s.mu.Unlock()
}

// SetPreCheckHook installs an optional hook invoked outside s.mu before
// handling requests, expiring leases, or reading live epoch/lease/stats views
// (used to fence PCP state to userspace helper generations, #19737).
func (s *Server) SetPreCheckHook(fn func(time.Time)) {
	s.mu.Lock()
	s.preCheckHook = fn
	s.mu.Unlock()
}

func (s *Server) runPreCheck(now time.Time) {
	s.mu.Lock()
	fn := s.preCheckHook
	s.mu.Unlock()
	if fn != nil {
		fn(now)
	}
}

// SetConfig updates the live PCP configuration. Existing leases retain their
// granted lifetimes; new limits apply to subsequent requests.
func (s *Server) SetConfig(cfg Config) {
	if cfg.MaxFiltersPerMapping <= 0 {
		cfg.MaxFiltersPerMapping = 16
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

// Config returns a copy of the active configuration.
func (s *Server) Config() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.cfg
	cfg.ListenInterfaces = slices.Clone(cfg.ListenInterfaces)
	cfg.ListenVRFs = slices.Clone(cfg.ListenVRFs)
	cfg.ThirdPartyPrefixes = slices.Clone(cfg.ThirdPartyPrefixes)
	return cfg
}

// Epoch returns the RFC 6887 monotonic Epoch Time (seconds since last reset).
func (s *Server) Epoch(now time.Time) uint32 {
	s.runPreCheck(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epochLocked(now)
}

func (s *Server) epochLocked(now time.Time) uint32 {
	d := now.Sub(s.epoch)
	if d < 0 {
		return 0
	}
	return uint32(d / time.Second)
}

// Reset forgets every lease WITHOUT unpinning (called on cold state loss or
// dataplane store rebuild) and restarts the epoch to 0 per RFC 6887 §8.5.
func (s *Server) Reset(now time.Time, swap func()) int {
	s.mu.Lock()
	if swap != nil {
		swap()
	}
	s.resetGen++
	var logEvents []LeaseEvent
	n := len(s.leases)
	for k, l := range s.leases {
		logEvents = append(logEvents, LeaseEvent{Kind: LeaseCleared, Lease: l.info()})
		delete(s.leases, k)
	}
	s.expiry = s.expiry[:0]
	s.perSub = make(map[subKey]int)
	s.epoch = now
	s.mu.Unlock()

	s.stats.cleared.Add(uint64(n))
	if s.backend != nil {
		for _, ev := range logEvents {
			s.backend.Log(ev)
		}
	}
	return n
}

// Clear deletes and unpins leases: all leases when inside is invalid or
// unspecified, otherwise only leases for `inside`. Resets the epoch when any
// lease is removed so affected clients detect state loss.
func (s *Server) Clear(inside netip.Addr, now time.Time) int {
	s.runPreCheck(now)
	s.mu.Lock()
	var syncEvents []SyncEvent
	var toUnpin []PinGrant
	var toLog []LeaseEvent
	epoch := s.epochLocked(now)
	n := 0
	for k, l := range s.leases {
		if inside.IsValid() && !inside.IsUnspecified() && l.key.inAddr != inside.Unmap() {
			continue
		}
		if s.syncHook != nil {
			syncEvents = append(syncEvents, SyncEvent{Kind: LeaseCleared, Lease: l.syncRecord(now, epoch)})
		}
		grant, ev := s.unlinkLocked(l, LeaseCleared)
		toUnpin = append(toUnpin, grant)
		toLog = append(toLog, ev)
		delete(s.leases, k)
		n++
	}
	if n > 0 {
		s.epoch = now
		s.resetGen++
	}
	hook := s.syncHook
	s.mu.Unlock()

	if s.backend != nil {
		for _, g := range toUnpin {
			s.backend.Unpin(g)
		}
		for _, ev := range toLog {
			s.backend.Log(ev)
		}
	}
	s.stats.cleared.Add(uint64(n))
	if hook != nil {
		for _, ev := range syncEvents {
			hook(ev)
		}
	}
	return n
}

func (s *Server) unlinkLocked(l *lease, kind LeaseEventKind) (PinGrant, LeaseEvent) {
	if l.heapIdx >= 0 {
		s.expiry.remove(l)
	}
	sk := subKey{l.key.vrf, l.key.inAddr}
	if s.perSub[sk] <= 1 {
		delete(s.perSub, sk)
	} else {
		s.perSub[sk]--
	}
	return l.grant, LeaseEvent{Kind: kind, Lease: l.info()}
}

// Expire releases all leases whose lifetime has elapsed at `now` and trims
// idle/refilled entries from the bounded per-client rate-limiter table.
func (s *Server) Expire(now time.Time) int {
	s.runPreCheck(now)
	s.mu.Lock()
	var syncEvents []SyncEvent
	var toUnpin []PinGrant
	var toLog []LeaseEvent
	epoch := s.epochLocked(now)
	n := 0
	var deferred []*lease
	for len(s.expiry) > 0 && !s.expiry.peek().expires.After(now) {
		l := s.expiry.peek()
		if s.inFlight[l.key] {
			// Per-key retirement handshake (#19870): defer unlinking while an
			// in-flight Renew/Delete/Sync RPC owns this key so expiry cannot
			// race renewal and orphan a refreshed helper incarnation.
			s.expiry.remove(l)
			deferred = append(deferred, l)
			continue
		}
		if s.syncHook != nil {
			syncEvents = append(syncEvents, SyncEvent{Kind: LeaseExpired, Lease: l.syncRecord(now, epoch)})
		}
		grant, ev := s.unlinkLocked(l, LeaseExpired)
		toUnpin = append(toUnpin, grant)
		toLog = append(toLog, ev)
		delete(s.leases, l.key)
		n++
	}
	for _, l := range deferred {
		heap.Push(&s.expiry, l)
	}
	// Evict only idle, fully-refilled buckets from the LRU tail (never reset
	// an actively throttled client's bucket).
	rate := s.cfg.RatePerClient
	burst := 4 * rate
	for s.clientLRU.Len() > 0 {
		back := s.clientLRU.Back()
		b := back.Value.(*bucket)
		if !b.isIdleRefilled(now, rate, burst) {
			break
		}
		s.clientLRU.Remove(back)
		delete(s.clients, b.key)
	}
	hook := s.syncHook
	s.mu.Unlock()

	if s.backend != nil {
		for _, g := range toUnpin {
			s.backend.Unpin(g)
		}
		for _, ev := range toLog {
			s.backend.Log(ev)
		}
	}
	s.stats.expired.Add(uint64(n))
	if hook != nil {
		for _, ev := range syncEvents {
			hook(ev)
		}
	}
	return n
}

// StartExpiry starts a single server-owned expiry ticker that calls Expire on
// the given interval for the lifetime of the Server, independent of UDP
// listener bindings (#19736). Calling StartExpiry while already running is a
// no-op. StopExpiry cancels and joins the goroutine.
func (s *Server) StartExpiry(ctx context.Context, interval time.Duration, nowFn func() time.Time) {
	if interval <= 0 {
		interval = time.Second
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	s.expiryLoop.mu.Lock()
	if s.expiryLoop.cancel != nil {
		s.expiryLoop.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.expiryLoop.cancel = cancel
	s.expiryLoop.done = done
	s.expiryLoop.mu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				s.Expire(nowFn())
			}
		}
	}()
}

// StopExpiry stops the server-owned expiry ticker if running and waits for it
// to exit (#19736).
func (s *Server) StopExpiry() {
	s.expiryLoop.mu.Lock()
	cancel := s.expiryLoop.cancel
	done := s.expiryLoop.done
	s.expiryLoop.cancel = nil
	s.expiryLoop.done = nil
	s.expiryLoop.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (s *Server) hasExpiredDue(now time.Time) bool {
	s.mu.Lock()
	due := len(s.expiry) > 0 && !s.expiry.peek().expires.After(now)
	s.mu.Unlock()
	return due
}

// Leases returns a snapshot of every active PCP lease.
func (s *Server) Leases() []LeaseInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LeaseInfo, 0, len(s.leases))
	for _, l := range s.leases {
		out = append(out, l.info())
	}
	return out
}

// LeasesAt expires any leases due at `now` and returns a snapshot of remaining
// active PCP leases (#19736).
func (s *Server) LeasesAt(now time.Time) []LeaseInfo {
	s.runPreCheck(now)
	if s.hasExpiredDue(now) {
		s.Expire(now)
	}
	return s.Leases()
}

// NoteQueueFull records a datagram dropped before reaching Handle.
func (s *Server) NoteQueueFull() {
	s.stats.requests.Add(1)
	s.stats.queueFull.Add(1)
}

// NoteNotInside records a datagram dropped on an outside interface.
func (s *Server) NoteNotInside() {
	s.stats.requests.Add(1)
	s.stats.notInside.Add(1)
}

func (l *lease) info() LeaseInfo {
	return LeaseInfo{
		Opcode:      l.opcode,
		Proto:       l.key.proto,
		VRF:         l.key.vrf,
		Pool:        l.pool,
		Nonce:       l.nonce,
		Internal:    netip.AddrPortFrom(l.key.inAddr, l.key.inPort),
		External:    netip.AddrPortFrom(l.grant.ExtAddr, l.grant.ExtPort),
		Remote:      l.remote,
		Filters:     slices.Clone(l.filters),
		Client:      l.client,
		LifetimeSec: l.lifetimeSec,
		Created:     l.created,
		Expires:     l.expires,
	}
}

func (l *lease) syncRecord(now time.Time, epoch uint32) SyncLease {
	return SyncLease{
		Opcode:       l.opcode,
		Proto:        l.key.proto,
		VRF:          l.key.vrf,
		Rule:         l.rule,
		Pool:         l.pool,
		Nonce:        l.nonce,
		Internal:     netip.AddrPortFrom(l.key.inAddr, l.key.inPort),
		External:     netip.AddrPortFrom(l.grant.ExtAddr, l.grant.ExtPort),
		Remote:       l.remote,
		Filters:      slices.Clone(l.filters),
		Client:       l.client,
		RemainingSec: l.remaining(now),
		Epoch:        epoch,
	}
}

func (l *lease) remaining(now time.Time) uint32 {
	d := l.expires.Sub(now)
	if d <= 0 {
		return 0
	}
	return uint32((d + time.Second - 1) / time.Second)
}

func isForbiddenPCPAddr(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return true
	}
	if a.Is4() && a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	return false
}

// Handle processes one PCP request datagram and returns the response wire bytes
// or nil when the request must be silently dropped per RFC 6887.
func (s *Server) Handle(now time.Time, pkt []byte, src netip.AddrPort, inIf uint16) []byte {
	s.runPreCheck(now)
	s.stats.requests.Add(1)
	srcAddr := src.Addr().Unmap()
	if !srcAddr.IsValid() {
		s.stats.short.Add(1)
		return nil
	}
	if !s.backend.IsInside(inIf) {
		s.stats.notInside.Add(1)
		return nil
	}
	clientSub, ok := s.backend.Subscriber(srcAddr, inIf)
	if !ok || s.backend.IsLocal(srcAddr) {
		s.stats.notSubscriber.Add(1)
		return nil
	}

	s.mu.Lock()
	if !s.admitLocked(clientSub.VRF, srcAddr, now) {
		s.mu.Unlock()
		s.stats.rateLimited.Add(1)
		return nil
	}
	req, err := DecodeRequest(pkt)
	epoch := s.epochLocked(now)
	switch err {
	case nil:
	case ErrTooShort, ErrIsResponse:
		s.mu.Unlock()
		s.stats.short.Add(1)
		return nil
	case ErrUnsuppVersion:
		resp := s.errorReply(&req, ResultUnsuppVersion, epoch)
		s.mu.Unlock()
		return resp
	case ErrMalformed:
		resp := s.errorReply(&req, ResultMalformedRequest, epoch)
		s.mu.Unlock()
		return resp
	case ErrMalformedOption:
		resp := s.errorReply(&req, ResultMalformedOption, epoch)
		s.mu.Unlock()
		return resp
	default:
		resp := s.errorReply(&req, ResultMalformedRequest, epoch)
		s.mu.Unlock()
		return resp
	}

	if req.ClientIP != srcAddr {
		s.stats.addrMismatch.Add(1)
		resp := s.errorReply(&req, ResultAddressMismatch, epoch)
		s.mu.Unlock()
		return resp
	}

	switch req.Opcode {
	case OpAnnounce:
		s.stats.announce.Add(1)
		for _, o := range req.Options {
			if o.Mandatory() {
				resp := s.errorReply(&req, ResultUnsuppOption, epoch)
				s.mu.Unlock()
				return resp
			}
		}
		resp := s.reply(&req, Response{Epoch: epoch})
		s.mu.Unlock()
		return resp
	case OpMap:
		s.stats.mapN.Add(1)
	case OpPeer:
		s.stats.peer.Add(1)
		if !s.cfg.AllowPeer {
			resp := s.errorReply(&req, ResultUnsuppOpcode, epoch)
			s.mu.Unlock()
			return resp
		}
	default:
		resp := s.errorReply(&req, ResultUnsuppOpcode, epoch)
		s.mu.Unlock()
		return resp
	}

	cfg := s.cfg
	s.mu.Unlock()

	return s.handleMapping(now, &req, srcAddr, clientSub, inIf, epoch, cfg)
}

func thirdPartyClientAllowed(cfg Config, client netip.Addr) bool {
	if len(cfg.ThirdPartyPrefixes) == 0 {
		return false
	}
	for _, pfx := range cfg.ThirdPartyPrefixes {
		if pfx.Contains(client) {
			return true
		}
	}
	return false
}

func (s *Server) reply(req *Request, resp Response) []byte {
	if int(resp.Result) < len(s.stats.responses) {
		s.stats.responses[resp.Result].Add(1)
	}
	return resp.Encode(req)
}

func (s *Server) errorReply(req *Request, result uint8, epoch uint32) []byte {
	lt := uint32(ShortErrorLifetime)
	if LongLifetimeError(result) {
		lt = LongErrorLifetime
	}
	return s.reply(req, Response{Result: result, Lifetime: lt, Epoch: epoch})
}

func (s *Server) errorReplyLifetime(req *Request, result uint8, epoch, lifetime uint32) []byte {
	return s.reply(req, Response{Result: result, Lifetime: lifetime, Epoch: epoch})
}

func mergeFilters(existing, added []Filter) []Filter {
	out := slices.Clone(existing)
	for _, f := range added {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

func (s *Server) handleMapping(now time.Time, req *Request, client netip.Addr, clientSub Subscriber, inIf uint16, epoch uint32, cfg Config) []byte {
	target := client
	sawThirdParty := false
	preferFailure := false
	var parsedFilters []Filter
	sawFilterClear := false
	sawFilterOpt := false
	var echo []Option

	for _, o := range req.Options {
		switch o.Code {
		case OptThirdParty:
			if sawThirdParty || len(o.Data) != 16 {
				return s.errorReply(req, ResultMalformedOption, epoch)
			}
			sawThirdParty = true
			tp := addrFrom16(o.Data)
			if tp == client || isForbiddenPCPAddr(tp) {
				return s.errorReply(req, ResultMalformedRequest, epoch)
			}
			if !cfg.AllowThirdParty {
				s.stats.thirdPartyRefused.Add(1)
				return s.errorReply(req, ResultUnsuppOption, epoch)
			}
			if !thirdPartyClientAllowed(cfg, client) {
				s.stats.thirdPartyRefused.Add(1)
				return s.errorReply(req, ResultNotAuthorized, epoch)
			}
			target = tp
			echo = append(echo, o)
		case OptPreferFailure:
			if req.Opcode != OpMap {
				return s.errorReply(req, ResultUnsuppOption, epoch)
			}
			if preferFailure || len(o.Data) != 0 || req.Lifetime == 0 {
				return s.errorReply(req, ResultMalformedOption, epoch)
			}
			if req.SuggestedPort == 0 && (!req.SuggestedIP.IsValid() || req.SuggestedIP.IsUnspecified()) {
				return s.errorReply(req, ResultMalformedOption, epoch)
			}
			preferFailure = true
			echo = append(echo, o)
		case OptFilter:
			if req.Opcode != OpMap {
				return s.errorReply(req, ResultUnsuppOption, epoch)
			}
			f, err := DecodeFilterOption(o.Data)
			if err != nil {
				return s.errorReply(req, ResultMalformedOption, epoch)
			}
			sawFilterOpt = true
			if f.IsClearAll() {
				// RFC 6887 §13.3: PrefixLen == 0 removes all previous filters;
				// subsequent non-zero FILTER options in the SAME request STILL
				// apply and must NOT be discarded (fail-open bug prevention).
				sawFilterClear = true
				parsedFilters = nil
			} else {
				parsedFilters = append(parsedFilters, f)
			}
			echo = append(echo, o)
		default:
			if o.Mandatory() {
				return s.errorReply(req, ResultUnsuppOption, epoch)
			}
		}
	}

	if len(parsedFilters) > cfg.MaxFiltersPerMapping {
		return s.errorReply(req, ResultExcessiveRemotePeers, epoch)
	}

	// RFC 6887 §12.1: PEER cannot delete mappings (Lifetime == 0 is prohibited).
	if req.Opcode == OpPeer && req.Lifetime == 0 {
		return s.errorReply(req, ResultMalformedRequest, epoch)
	}

	// Protocol and port validation (RFC 6887 §11.3 / §15.1).
	if req.Protocol == 0 && req.InternalPort != 0 {
		return s.errorReply(req, ResultMalformedRequest, epoch)
	}
	// RFC 6887 §15.1 delete-all MAP form: Lifetime == 0 && InternalPort == 0
	// with Protocol == 0 (all protocols) or a supported protocol (TCP/UDP).
	isMapDeleteAll := req.Opcode == OpMap && req.Lifetime == 0 && req.InternalPort == 0
	if !isMapDeleteAll {
		if req.Protocol != 6 && req.Protocol != 17 {
			return s.errorReply(req, ResultUnsuppProtocol, epoch)
		}
		if req.InternalPort == 0 {
			return s.errorReply(req, ResultMalformedRequest, epoch)
		}
	} else if req.Protocol != 0 && req.Protocol != 6 && req.Protocol != 17 {
		return s.errorReply(req, ResultUnsuppProtocol, epoch)
	}
	if !target.Is4() && !target.Is6() {
		s.stats.notSubscriber.Add(1)
		return nil
	}

	var remote netip.AddrPort
	if req.Opcode == OpPeer {
		if isForbiddenPCPAddr(req.RemoteIP) || req.RemotePort == 0 || req.RemoteIP.Is4() != target.Is4() {
			return s.errorReply(req, ResultMalformedRequest, epoch)
		}
		remote = netip.AddrPortFrom(req.RemoteIP, req.RemotePort)
	}

	// Subscriber admission for target.
	sub := clientSub
	if target != client {
		if s.backend.IsLocal(target) {
			s.stats.localTarget.Add(1)
			return s.errorReply(req, ResultNotAuthorized, epoch)
		}
		var ok bool
		sub, ok = s.backend.Subscriber(target, inIf)
		if !ok || clientSub.Rule != sub.Rule || clientSub.VRF != sub.VRF {
			s.stats.thirdPartyRefused.Add(1)
			return s.errorReply(req, ResultNotAuthorized, epoch)
		}
	}

	// #19736: defensively expire due leases before reading s.leases or perSub
	// quota so a request arriving right after listener restore never hits a
	// stale expired lease's nonce or quota before the next expiry tick.
	if s.hasExpiredDue(now) {
		s.Expire(now)
	}

	// --- RFC 6887 §15.1 MAP delete-all (Lifetime == 0 && InternalPort == 0) ---
	if isMapDeleteAll {
		s.mu.Lock()
		var toUnpin []PinGrant
		var toLog []LeaseEvent
		var syncEvents []SyncEvent
		for k, l := range s.leases {
			if l.opcode != OpMap || l.key.vrf != sub.VRF || l.key.inAddr != target {
				continue
			}
			if req.Protocol != 0 && l.key.proto != req.Protocol {
				continue
			}
			if l.nonce != req.Nonce {
				continue
			}
			if s.syncHook != nil {
				syncEvents = append(syncEvents, SyncEvent{Kind: LeaseDeleted, Lease: l.syncRecord(now, epoch)})
			}
			grant, ev := s.unlinkLocked(l, LeaseDeleted)
			toUnpin = append(toUnpin, grant)
			toLog = append(toLog, ev)
			delete(s.leases, k)
		}
		hook := s.syncHook
		s.mu.Unlock()

		for _, g := range toUnpin {
			s.backend.Unpin(g)
		}
		for _, ev := range toLog {
			s.backend.Log(ev)
		}
		s.stats.deleted.Add(uint64(len(toUnpin)))
		if hook != nil {
			for _, ev := range syncEvents {
				hook(ev)
			}
		}
		return s.reply(req, Response{
			Epoch:        epoch,
			ExternalPort: req.SuggestedPort,
			ExternalIP:   req.SuggestedIP,
			Options:      echo,
		})
	}

	var remoteKey netip.AddrPort
	if req.Opcode == OpPeer {
		remoteKey = remote
	}
	key := leaseKey{vrf: sub.VRF, proto: req.Protocol, inAddr: target, inPort: req.InternalPort, remote: remoteKey}
	inside := netip.AddrPortFrom(target, req.InternalPort)

	// --- Single-mapping MAP delete (Lifetime == 0) ---
	if req.Lifetime == 0 {
		s.mu.Lock()
		if s.inFlight[key] {
			s.mu.Unlock()
			s.stats.busy.Add(1)
			return s.errorReply(req, ResultNoResources, epoch)
		}
		existing := s.leases[key]
		if existing == nil {
			s.mu.Unlock()
			return s.reply(req, Response{
				Epoch:        epoch,
				ExternalPort: req.SuggestedPort,
				ExternalIP:   req.SuggestedIP,
				Options:      echo,
			})
		}
		if existing.nonce != req.Nonce {
			rem := existing.remaining(now)
			s.mu.Unlock()
			s.stats.nonceMismatch.Add(1)
			return s.errorReplyLifetime(req, ResultNotAuthorized, epoch, rem)
		}
		if existing.opcode != req.Opcode {
			rem := existing.remaining(now)
			s.mu.Unlock()
			return s.errorReplyLifetime(req, ResultNotAuthorized, epoch, rem)
		}
		var syncEv *SyncEvent
		if s.syncHook != nil {
			ev := SyncEvent{Kind: LeaseDeleted, Lease: existing.syncRecord(now, epoch)}
			syncEv = &ev
		}
		grant, logEv := s.unlinkLocked(existing, LeaseDeleted)
		delete(s.leases, key)
		hook := s.syncHook
		s.mu.Unlock()

		s.backend.Unpin(grant)
		s.backend.Log(logEv)
		s.stats.deleted.Add(1)
		if syncEv != nil && hook != nil {
			hook(*syncEv)
		}
		return s.reply(req, Response{
			Epoch:        epoch,
			ExternalPort: req.SuggestedPort,
			ExternalIP:   req.SuggestedIP,
			Options:      echo,
		})
	}

	// Operator policy check.
	if !s.backend.Filter(req.Protocol, inside, remote) {
		s.stats.filterDenied.Add(1)
		return s.errorReply(req, ResultNotAuthorized, epoch)
	}

	lifetime := req.Lifetime
	if lifetime < cfg.MinLifetime {
		lifetime = cfg.MinLifetime
	}
	if cfg.MaxLifetime > 0 && lifetime > cfg.MaxLifetime {
		lifetime = cfg.MaxLifetime
	}

	suggested := req.SuggestedPort
	askedPCPPort := suggested == ClientPort || suggested == Port
	if askedPCPPort {
		suggested = 0
	}
	var suggestedIP netip.Addr
	if req.SuggestedIP.IsValid() && !req.SuggestedIP.IsUnspecified() {
		suggestedIP = req.SuggestedIP
	}

	// Acquire per-key inFlight latch so `s.mu` is NOT held during backend RPCs.
	s.mu.Lock()
	if s.inFlight[key] {
		s.mu.Unlock()
		s.stats.busy.Add(1)
		return s.errorReply(req, ResultNoResources, epoch)
	}
	s.inFlight[key] = true
	startGen := s.resetGen
	existing := s.leases[key]
	if existing != nil {
		if existing.nonce != req.Nonce {
			rem := existing.remaining(now)
			delete(s.inFlight, key)
			s.mu.Unlock()
			s.stats.nonceMismatch.Add(1)
			return s.errorReplyLifetime(req, ResultNotAuthorized, epoch, rem)
		}
		// #20009: if the subscriber's NAT rule or pool changed under an existing
		// lease, retire the stale lease and fall through to create a compliant
		// replacement under the current NAT authority (respecting PREFER_FAILURE).
		if existing.rule != sub.Rule || existing.pool != sub.Pool {
			var syncEv *SyncEvent
			hook := s.syncHook
			if hook != nil {
				ev := SyncEvent{Kind: LeaseCleared, Lease: existing.syncRecord(now, epoch)}
				syncEv = &ev
			}
			oldGrant, oldLog := s.unlinkLocked(existing, LeaseCleared)
			delete(s.leases, key)
			s.mu.Unlock()

			s.backend.Unpin(oldGrant)
			s.backend.Log(oldLog)
			s.stats.cleared.Add(1)
			if syncEv != nil && hook != nil {
				hook(*syncEv)
			}

			s.mu.Lock()
			if s.resetGen != startGen || s.leases[key] != nil {
				delete(s.inFlight, key)
				s.mu.Unlock()
				return s.errorReply(req, ResultNoResources, epoch)
			}
		} else {
			if preferFailure && (askedPCPPort || (suggested != 0 && suggested != existing.grant.ExtPort) ||
				(suggestedIP.IsValid() && suggestedIP != existing.grant.ExtAddr)) {
				delete(s.inFlight, key)
				s.mu.Unlock()
				return s.errorReply(req, ResultCannotProvideExternal, epoch)
			}

			nextOpcode := existing.opcode
			nextRemote := existing.remote
			nextFilters := existing.filters
			if req.Opcode == OpPeer {
				if existing.opcode == OpPeer {
					nextRemote = remote
				}
			} else {
				if existing.opcode == OpPeer {
					nextOpcode = OpMap
					nextRemote = netip.AddrPort{}
				}
				if sawFilterOpt {
					if sawFilterClear {
						nextFilters = slices.Clone(parsedFilters)
					} else {
						nextFilters = mergeFilters(existing.filters, parsedFilters)
						if len(nextFilters) > cfg.MaxFiltersPerMapping {
							delete(s.inFlight, key)
							s.mu.Unlock()
							return s.errorReply(req, ResultExcessiveRemotePeers, epoch)
						}
					}
				}
			}
			grant := existing.grant
			rule := existing.rule
			pool := existing.pool
			s.mu.Unlock()

			refreshedGrant, st := s.backend.Renew(PinRenewReq{
				Grant:       grant,
				Proto:       req.Protocol,
				InAddr:      target,
				InPort:      req.InternalPort,
				VRF:         sub.VRF,
				Rule:        rule,
				Pool:        pool,
				LifetimeSec: lifetime,
				Nonce:       req.Nonce,
				Opcode:      nextOpcode,
				Filters:     nextFilters,
				Remote:      nextRemote,
			})

			s.mu.Lock()
			if st != PinOK {
				staleSelectorOrTuple := st == PinCannotProvideExternal || st == PinNoResources
				var dropGrant *PinGrant
				var dropLog *LeaseEvent
				var dropSync *SyncEvent
				var dropKind LeaseEventKind
				hook := s.syncHook
				cur := s.leases[key]
				sameGen := s.resetGen == startGen
				if cur != nil && sameGen && (!cur.expires.After(now) || staleSelectorOrTuple) {
					dropKind = LeaseExpired
					if cur.expires.After(now) {
						dropKind = LeaseCleared
					}
					if hook != nil {
						ev := SyncEvent{Kind: dropKind, Lease: cur.syncRecord(now, epoch)}
						dropSync = &ev
					}
					g, ev := s.unlinkLocked(cur, dropKind)
					dropGrant = &g
					dropLog = &ev
					delete(s.leases, key)
				}
				reallocate := staleSelectorOrTuple && !preferFailure && sameGen && dropGrant != nil
				if !reallocate {
					delete(s.inFlight, key)
				}
				s.mu.Unlock()
				if dropGrant != nil {
					s.backend.Unpin(*dropGrant)
					s.backend.Log(*dropLog)
					if dropKind == LeaseExpired {
						s.stats.expired.Add(1)
					} else {
						s.stats.cleared.Add(1)
					}
					if dropSync != nil && hook != nil {
						hook(*dropSync)
					}
				}
				if !reallocate {
					return s.pinErrorReply(req, st, epoch)
				}
				s.mu.Lock()
				if s.resetGen != startGen || s.leases[key] != nil {
					delete(s.inFlight, key)
					s.mu.Unlock()
					return s.errorReply(req, ResultNoResources, epoch)
				}
			} else {
				delete(s.inFlight, key)
				cur := s.leases[key]
				if cur == nil || s.resetGen != startGen {
					s.mu.Unlock()
					// Lease vanished (e.g. cleared or reset) while Renew succeeded on
					// the helper: fenced-release the refreshed incarnation (#19870).
					s.backend.Unpin(refreshedGrant)
					return s.errorReply(req, ResultNoResources, epoch)
				}
				cur.grant = refreshedGrant
				cur.opcode = nextOpcode
				cur.remote = nextRemote
				cur.filters = nextFilters
				cur.lifetimeSec = lifetime
				cur.expires = now.Add(time.Duration(lifetime) * time.Second)
				s.expiry.fix(cur)
				info := cur.info()
				var syncEv *SyncEvent
				if s.syncHook != nil {
					ev := SyncEvent{Kind: LeaseRefreshed, Lease: cur.syncRecord(now, epoch)}
					syncEv = &ev
				}
				hook := s.syncHook
				extPort := cur.grant.ExtPort
				extAddr := cur.grant.ExtAddr
				s.mu.Unlock()

				s.stats.refreshed.Add(1)
				s.backend.Log(LeaseEvent{Kind: LeaseRefreshed, Lease: info})
				if syncEv != nil && hook != nil {
					hook(*syncEv)
				}
				return s.reply(req, Response{
					Lifetime:     lifetime,
					Epoch:        epoch,
					ExternalPort: extPort,
					ExternalIP:   extAddr,
					Options:      echo,
				})
			}
		}
	}

	// Create path pre-checks under lock.
	if preferFailure && askedPCPPort {
		delete(s.inFlight, key)
		s.mu.Unlock()
		return s.errorReply(req, ResultCannotProvideExternal, epoch)
	}
	sk := subKey{sub.VRF, target}
	if cfg.MaxMappings > 0 && s.perSub[sk] >= cfg.MaxMappings {
		delete(s.inFlight, key)
		s.mu.Unlock()
		return s.errorReply(req, ResultUserExQuota, epoch)
	}
	s.mu.Unlock()

	pinFilters := slices.Clone(parsedFilters)
	grant, st := s.backend.Pin(PinReq{
		Proto:         req.Protocol,
		InAddr:        target,
		InPort:        req.InternalPort,
		VRF:           sub.VRF,
		InIf:          inIf,
		Rule:          sub.Rule,
		Pool:          sub.Pool,
		ExtAddr:       sub.ExtAddr,
		SuggestedIP:   suggestedIP,
		PreferPort:    suggested,
		PreferFailure: preferFailure,
		LifetimeSec:   lifetime,
		Nonce:         req.Nonce,
		Opcode:        req.Opcode,
		Filters:       pinFilters,
		Remote:        remote,
	})
	if st != PinOK {
		s.mu.Lock()
		delete(s.inFlight, key)
		s.mu.Unlock()
		return s.pinErrorReply(req, st, epoch)
	}
	if preferFailure && ((suggested != 0 && suggested != grant.ExtPort) ||
		(suggestedIP.IsValid() && suggestedIP != grant.ExtAddr)) {
		s.backend.Unpin(grant)
		s.mu.Lock()
		delete(s.inFlight, key)
		s.mu.Unlock()
		return s.errorReply(req, ResultCannotProvideExternal, epoch)
	}

	s.mu.Lock()
	delete(s.inFlight, key)
	if s.resetGen != startGen || s.leases[key] != nil || (cfg.MaxMappings > 0 && s.perSub[sk] >= cfg.MaxMappings) {
		overQuota := cfg.MaxMappings > 0 && s.perSub[sk] >= cfg.MaxMappings
		s.mu.Unlock()
		s.backend.Unpin(grant)
		if overQuota {
			return s.errorReply(req, ResultUserExQuota, epoch)
		}
		return s.errorReply(req, ResultNoResources, epoch)
	}
	l := &lease{
		key:         key,
		opcode:      req.Opcode,
		rule:        sub.Rule,
		pool:        grant.Pool,
		nonce:       req.Nonce,
		client:      client,
		remote:      remote,
		filters:     pinFilters,
		grant:       grant,
		lifetimeSec: lifetime,
		created:     now,
		expires:     now.Add(time.Duration(lifetime) * time.Second),
		heapIdx:     -1,
	}
	s.leases[key] = l
	s.perSub[sk]++
	heap.Push(&s.expiry, l)
	info := l.info()
	var syncEv *SyncEvent
	if s.syncHook != nil {
		ev := SyncEvent{Kind: LeaseCreated, Lease: l.syncRecord(now, epoch)}
		syncEv = &ev
	}
	hook := s.syncHook
	s.mu.Unlock()

	if grant.Created {
		s.stats.created.Add(1)
	} else {
		s.stats.adopted.Add(1)
	}
	s.backend.Log(LeaseEvent{Kind: LeaseCreated, Lease: info})
	if syncEv != nil && hook != nil {
		hook(*syncEv)
	}
	return s.reply(req, Response{
		Lifetime:     lifetime,
		Epoch:        epoch,
		ExternalPort: grant.ExtPort,
		ExternalIP:   grant.ExtAddr,
		Options:      echo,
	})
}

func (s *Server) pinErrorReply(req *Request, st PinStatus, epoch uint32) []byte {
	switch st {
	case PinQuota:
		return s.errorReply(req, ResultUserExQuota, epoch)
	case PinCannotProvideExternal:
		return s.errorReply(req, ResultCannotProvideExternal, epoch)
	case PinBusy:
		s.stats.busy.Add(1)
		return s.errorReply(req, ResultNoResources, epoch)
	default:
		return s.errorReply(req, ResultNoResources, epoch)
	}
}
