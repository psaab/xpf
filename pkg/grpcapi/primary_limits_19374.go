package grpcapi

// primary_limits_19374.go — #19374: bound connection admission, header/body
// buffering, pre-body #5278 login-class rejection, and idle connection reaping
// on the primary (loopback) gRPC listener while preserving active CLI
// config-lock sessions and streaming RPCs.
//
// Threat model (#5278 / #6552 / #9042 / #19374):
// The primary loopback listener (127.0.0.1:50051) is reachable by every local
// UID on the appliance, including unprivileged service accounts and shell
// accounts with no assigned login class. Before #19374:
//   1. Server.Run passed raw net.Listen("tcp", s.addr) to grpc.Server with no
//      connection cap (total or per-UID) and grpc-go's 120s ConnectionTimeout.
//   2. buildPrimaryServer had no InTapHandle, default 16 MiB MaxHeaderListSize,
//      MaxRecvMsgSize = 16 MiB, MaxConcurrentStreams = 256, and no unary body
//      receive timeout. Because grpc-go runs recvAndDecompress BEFORE unary
//      interceptors, any denied local UID could open unbounded connections and
//      stall 256 × 16 MiB (~4 GiB/conn) in xpfd's heap indefinitely without
//      ever reaching principalUnaryInterceptor or denyaudit.
//   3. buildPrimaryServer had no idle reaping (infinite MaxConnectionIdle),
//      letting preface-only connections sit open forever.
//
// Defense-in-depth layers applied to buildPrimaryServer() and Server.Run():
//   1. Pre-body grpc.InTapHandle (primaryInTapHandle) + MaxHeaderListSize
//      (64 KiB) + disarmable unary body receive timeout (30s): rejects
//      unattributed, class-less, unknown-class, empty-class, and coarse-method-
//      ineligible callers at HTTP/2 HEADERS time BEFORE stream registration,
//      WINDOW_UPDATE grants, or recvAndDecompress allocation, routing denials
//      through the same rate-limited denyaudit/denyRPC path as the interceptors.
//      principalUnaryInterceptor and principalStreamInterceptor remain intact
//      for decoded-request RBAC, command/config regexes, and #9051 stream
//      re-auth, and disarm the pre-body receive timer on entry.
//   2. Per-UID + total connection bound with root reserve (primaryConnGate,
//      primaryBoundedListener, primaryPeerCreds) + ConnectionTimeout (30s):
//      primaryBoundedListener caps raw pre-handshake accepts inside Accept()
//      (absorbing refusals without grpc-go's 5ms->1s temporary-error backoff,
//      mirroring #19277). primaryPeerCreds.ServerHandshake runs on grpc-go's
//      per-connection goroutine BEFORE reading HTTP/2 preface, resolves the
//      peer UID ONCE (batching /proc/net/tcp reads via pkg/authz socketscan and
//      passing the resolved PeerIdentity to peerAuthStatsHandler.TagConn via
//      AuthInfo so lookupPeer still runs exactly once per connection), and
//      enforces per-UID non-root caps and a root-only tail reserve so no
//      unprivileged UID(s) can starve root CLI or other authorized operators.
//   3. Config-lock-aware idle reaping (primaryIdleStatsHandler) + long keepalive
//      backstop (Time=2h, Timeout=20s, #20362): reaps idle connections with zero
//      active RPCs/streams after primaryMaxConnectionIdle (5m) UNLESS the
//      connection currently owns the active config lock in s.store
//      (ConfigHolder() == connSessionID). Using a config-lock-aware reaper
//      instead of grpc-go's blind MaxConnectionIdle or an aggressive 2m
//      keepalive preserves both idle and Ctrl-Z/SIGSTOP-suspended `[edit]`
//      sessions (preventing ConnEnd from wiping staged candidate edits) and
//      active MonitorInterface/Ping/Traceroute streams while still reaping
//      preface-only, dead (immediate loopback FIN/RST), and post-ExitConfigure
//      idle connections.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/optopic"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// primaryMaxHeaderListSize caps inbound HTTP/2 header-list size on the primary
// loopback listener (#19374). grpc-go's default is 16 MiB, which would allow
// pre-tap header buffering in operateHeaders before primaryInTapHandle runs.
// Local CLI / gRPC headers are well under 1 KiB, so 64 KiB gives >64x headroom.
const primaryMaxHeaderListSize = 64 << 10 // 64 KiB

// primaryConnectionTimeout bounds HTTP/2 handshake establishment on the primary
// loopback listener (grpc-go's default is 120s).
const primaryConnectionTimeout = 30 * time.Second

// primaryKeepaliveTime and primaryKeepaliveTimeout configure the loopback
// HTTP/2 PING backstop (#19374, #20362). On loopback, a dead process closes
// its TCP socket immediately via kernel FIN/RST (firing ConnEnd), and idle
// non-config-lock connections are reaped at primaryMaxConnectionIdle (5m).
// Keeping the PING interval at grpc-go's 2h default prevents a Ctrl-Z /
// SIGSTOP-suspended CLI in [edit] from being closed at ~2m20s and having
// ConnEnd silently discard its staged candidate and config lock.
const (
	primaryKeepaliveTime    = 2 * time.Hour
	primaryKeepaliveTimeout = 20 * time.Second
)

// Primary loopback connection and lifetime limits (#19374). Vars ONLY so tests
// can shrink them; production never assigns them (TestPrimaryLimitsDefaults19374
// pins the shipped values).
var (
	// primaryMaxConnsTotal caps total concurrent admitted primary connections
	// across all UIDs. 128 is generous for concurrent operator CLI sessions,
	// monitor streams, and local scripts while capping baseline per-connection
	// transport overhead to ~9 MiB and leaving ample FD headroom.
	primaryMaxConnsTotal = 128

	// primaryRootReserve reserves the tail of primaryMaxConnsTotal exclusively
	// for UID 0 so non-root UIDs combined can hold at most
	// primaryMaxConnsTotal-primaryRootReserve connections and can never starve
	// root CLI / emergency recovery.
	primaryRootReserve = 16

	// primaryMaxConnsPerUID caps concurrent admitted primary connections per
	// non-root UID so one local unprivileged or low-privilege UID cannot
	// exhaust the non-root pool or starve other authorized operator UIDs.
	primaryMaxConnsPerUID = 16

	// primaryMaxConnsUnattributed caps concurrent admitted primary connections
	// whose peer UID could not be attributed from /proc/net/tcp{,6} (e.g. a
	// peer that reset before lookup). Small enough to prevent pool exhaustion
	// while still letting an unattributed caller receive a clean
	// PermissionDenied verdict on an RPC.
	primaryMaxConnsUnattributed = 4

	// primaryHandshakeHeadroom bounds extra in-flight pre-attribution raw TCP
	// accepts above primaryMaxConnsTotal so bursts can batch /proc/net/tcp
	// lookups concurrently in ServerHandshake while still capping raw accept
	// goroutine fan-out.
	primaryHandshakeHeadroom = 128

	// primaryMaxConnectionIdle reaps idle primary connections that have no
	// active RPCs/streams and do not currently own the store's config lock.
	primaryMaxConnectionIdle = 5 * time.Minute

	// primaryBodyReceiveTimeout bounds how long an admitted unary RPC on the
	// primary loopback listener may stall delivering its request body before
	// grpc-go aborts the stream with DeadlineExceeded. Disarmed immediately on
	// entry to principalUnaryInterceptor (after recvAndDecompress completes)
	// and principalStreamInterceptor (streams already use #18768's
	// streamFirstMsgTimeout18768), so legitimate unary handlers (e.g. 46s
	// proxied cluster-failover) and long-lived streams are unaffected.
	primaryBodyReceiveTimeout = 30 * time.Second
)

// Precomputed possible-permission sets for the three request-priced methods in
// authz_methods.go (ShowText, SystemAction, Complete). Built once at init from
// pkg/optopic so primaryInTapHandle can never drift from methodPermission or
// deny a custom class that holds any valid tier for a multiplexed method.
var (
	showTextTapPermissions     = computeShowTextTapPermissions()
	systemActionTapPermissions = computeSystemActionTapPermissions()
	completeTapPermissions     = []config.LoginClassPermission{config.PermView, config.PermConfig}
)

func computeShowTextTapPermissions() []config.LoginClassPermission {
	seen := map[config.LoginClassPermission]bool{unmappedMethodPermission: true}
	for _, e := range optopic.ShowTextEntries() {
		seen[e.Permission] = true
	}
	out := make([]config.LoginClassPermission, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	return out
}

func computeSystemActionTapPermissions() []config.LoginClassPermission {
	seen := map[config.LoginClassPermission]bool{
		config.PermMaint:            true,
		optopic.AttestArmPermission: true,
	}
	for _, e := range optopic.SystemActionEntries() {
		seen[e.Permission] = true
	}
	out := make([]config.LoginClassPermission, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	return out
}

func classHasAnyPermission(cfg *config.Config, class string, perms []config.LoginClassPermission) bool {
	for _, perm := range perms {
		if config.ClassHasPermission(cfg, class, perm) {
			return true
		}
	}
	return false
}

// primaryTapAdmissible reports whether principal p can possibly pass
// authorizeRPCContext for fullMethod under cfg, before the request body is
// decoded. When it returns false, required is the permission to report via
// authz.Authorize + denyRPC. It is sound in the admission direction: any
// (cfg, p, fullMethod, req) that authorizeRPCContext would admit returns true
// here, while every unattributed, class-less, unknown-class, empty-class, and
// coarse-ineligible caller is rejected before body buffering.
func primaryTapAdmissible(cfg *config.Config, p authz.Principal, fullMethod string) (config.LoginClassPermission, bool) {
	if p.Superuser {
		return config.PermView, true
	}
	baseReq, mapped := methodPermission(fullMethod, nil)
	if p.Source == authz.SourceNone || p.Class == "" {
		return baseReq, false
	}
	perms, known := config.ResolveClassPermissions(cfg, p.Class)
	if !known || len(perms) == 0 {
		return baseReq, false
	}
	if !mapped {
		return unmappedMethodPermission, config.ClassHasPermission(cfg, p.Class, unmappedMethodPermission)
	}
	_, shortMethod, _ := splitFullMethod(fullMethod)
	switch shortMethod {
	case showTextMethodName:
		return baseReq, classHasAnyPermission(cfg, p.Class, showTextTapPermissions)
	case systemActionMethodName:
		return baseReq, classHasAnyPermission(cfg, p.Class, systemActionTapPermissions)
	case completeMethodName:
		return baseReq, classHasAnyPermission(cfg, p.Class, completeTapPermissions)
	default:
		return baseReq, config.ClassHasPermission(cfg, p.Class, baseReq)
	}
}

// primaryInTapHandle runs on HTTP/2 HEADERS on the primary loopback listener
// before grpc-go registers the stream, grants stream WINDOW_UPDATEs, or reads
// any unary request body bytes (#19374). peerAuthStatsHandler.TagConn has
// already populated connPeerKey{} on the connection context that ctx derives
// from.
func (s *Server) primaryInTapHandle(ctx context.Context, info *tap.Info) (context.Context, error) {
	method := ""
	if info != nil {
		method = info.FullMethodName
	}
	cfg := s.activeConfig()
	p := principalFromContext(ctx, cfg)
	if required, ok := primaryTapAdmissible(cfg, p, method); !ok {
		err := authz.Authorize(cfg, p, required)
		if err == nil {
			err = fmt.Errorf("permission denied: %s is not authorized for %s", p, method)
		}
		return nil, denyRPC(method, required, p, err)
	}
	if ic, ok := ctx.Value(primaryIdleConnKey{}).(*primaryIdleConn); ok && ic != nil {
		if !ic.onTapStream() {
			return nil, status.Error(codes.Unavailable, "connection closing due to idle timeout")
		}
	}
	// #20139: bound concurrent in-flight pre-decode request bodies per UID and
	// globally (with a root/superuser reserve) BEFORE grpc-go registers the
	// stream, grants WINDOW_UPDATEs, or allocates recvAndDecompress buffers.
	releaseBody, admitted := s.primaryBodyGateFor().tryAcquire(p)
	if !admitted {
		return nil, status.Error(codes.ResourceExhausted, "in-flight request body limit reached; retry shortly")
	}
	return newPrimaryBodyTimeoutCtx(ctx, primaryBodyReceiveTimeout, releaseBody), nil
}

type primaryBodyTimeoutKey struct{}

// primaryBodyTimeoutCtx enforces a disarmable pre-body receive timeout on the
// transport stream context without shortening the parent RPC's Deadline() once
// disarmed, and releases the #20139 primaryBodyGate slot exactly once when the
// pre-decode phase ends (disarm, timeout, or parent cancel). Mirrors
// fabricBodyTimeoutCtx (#19221) while keeping the primary and fabric stacks
// completely decoupled.
type primaryBodyTimeoutCtx struct {
	parent     context.Context
	done       chan struct{}
	mu         sync.Mutex
	err        error
	timer      *time.Timer
	stopParent func() bool
	onRelease  func()
	disarmed   bool
}

func newPrimaryBodyTimeoutCtx(parent context.Context, timeout time.Duration, onRelease func()) context.Context {
	if parent == nil || parent.Err() != nil {
		if onRelease != nil {
			onRelease()
		}
		return parent
	}
	if timeout <= 0 && onRelease == nil {
		return parent
	}
	c := &primaryBodyTimeoutCtx{
		parent:    parent,
		done:      make(chan struct{}),
		onRelease: onRelease,
	}
	c.mu.Lock()
	c.stopParent = context.AfterFunc(parent, func() {
		c.finish(parent.Err())
	})
	if timeout > 0 {
		c.timer = time.AfterFunc(timeout, c.onTimeout)
	}
	c.mu.Unlock()
	return c
}

func (c *primaryBodyTimeoutCtx) Deadline() (time.Time, bool) {
	return c.parent.Deadline()
}

func (c *primaryBodyTimeoutCtx) Done() <-chan struct{} {
	return c.done
}

func (c *primaryBodyTimeoutCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *primaryBodyTimeoutCtx) Value(key any) any {
	if key == (primaryBodyTimeoutKey{}) {
		return c
	}
	return c.parent.Value(key)
}

func (c *primaryBodyTimeoutCtx) disarm() error {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		rel := c.onRelease
		c.onRelease = nil
		c.mu.Unlock()
		if rel != nil {
			rel()
		}
		return err
	}
	if c.disarmed {
		c.mu.Unlock()
		return nil
	}
	c.disarmed = true
	timer := c.timer
	c.timer = nil
	rel := c.onRelease
	c.onRelease = nil
	c.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	if rel != nil {
		rel()
	}
	return nil
}

func (c *primaryBodyTimeoutCtx) onTimeout() {
	c.mu.Lock()
	if c.disarmed || c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = context.DeadlineExceeded
	stopParent := c.stopParent
	c.stopParent = nil
	c.timer = nil
	rel := c.onRelease
	c.onRelease = nil
	close(c.done)
	c.mu.Unlock()
	if stopParent != nil {
		stopParent()
	}
	if rel != nil {
		rel()
	}
}

func (c *primaryBodyTimeoutCtx) finish(err error) {
	if err == nil {
		err = context.Canceled
	}
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	timer := c.timer
	c.timer = nil
	c.stopParent = nil
	rel := c.onRelease
	c.onRelease = nil
	close(c.done)
	c.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	if rel != nil {
		rel()
	}
}

// disarmPrimaryBodyTimeout disarms any pre-body receive timeout attached by
// primaryInTapHandle and returns any terminal context error if the timeout or
// parent cancellation already won the race before disarm ran. Safe to call on
// contexts that did not pass through primaryInTapHandle (returns nil).
func disarmPrimaryBodyTimeout(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if c, ok := ctx.Value(primaryBodyTimeoutKey{}).(*primaryBodyTimeoutCtx); ok && c != nil {
		return c.disarm()
	}
	return nil
}

// primaryPeerSlot identifies the admitted slot claimed in primaryConnGate so
// Close() releases the exact bucket credited at handshake time.
type primaryPeerSlot struct {
	acquired bool
	root     bool
	attrib   bool
	uid      uint32
}

// primaryConnGate bounds concurrent connections on the primary loopback gRPC
// listener globally, per non-root UID, and with a root-only reserve tail
// (#19374). Construct via newPrimaryConnGate.
type primaryConnGate struct {
	limit        int
	rootReserve  int
	perUID       int
	unattributed int
	rawLimit     int

	rawActive      atomic.Int64
	active         atomic.Int64
	refusals       atomic.Uint64
	lastRefusalLog atomic.Pointer[time.Time]

	mu           sync.Mutex
	byUID        map[uint32]int
	unattribHeld int
	rootHeld     int
}

func newPrimaryConnGate(limit, rootReserve, perUID, unattributed, headroom int) *primaryConnGate {
	if limit <= 0 || rootReserve <= 0 || rootReserve > limit || perUID <= 0 || unattributed <= 0 || headroom < 0 {
		panic("grpcapi: invalid primary connection gate limits")
	}
	return &primaryConnGate{
		limit:        limit,
		rootReserve:  rootReserve,
		perUID:       perUID,
		unattributed: unattributed,
		rawLimit:     limit + headroom,
		byUID:        make(map[uint32]int),
	}
}

func (g *primaryConnGate) valid() bool {
	return g.limit > 0 && g.rootReserve > 0 && g.rootReserve <= g.limit &&
		g.perUID > 0 && g.unattributed > 0 && g.rawLimit >= g.limit
}

func (g *primaryConnGate) tryAcquireRaw() bool {
	if !g.valid() {
		return false
	}
	for {
		cur := g.rawActive.Load()
		if cur >= int64(g.rawLimit) {
			return false
		}
		if g.rawActive.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (g *primaryConnGate) releaseRaw() {
	g.rawActive.Add(-1)
}

func (g *primaryConnGate) tryAcquirePeer(id authz.PeerIdentity) (primaryPeerSlot, string, bool) {
	if !g.valid() {
		return primaryPeerSlot{}, "invalid primary connection gate", false
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	total := int(g.active.Load())
	if id.OK && id.UID == 0 {
		if total >= g.limit {
			return primaryPeerSlot{}, "total connection limit reached", false
		}
		g.rootHeld++
		g.active.Add(1)
		return primaryPeerSlot{acquired: true, root: true, attrib: true, uid: 0}, "", true
	}

	nonRootLimit := g.limit - g.rootReserve
	if total >= nonRootLimit {
		return primaryPeerSlot{}, "non-root connection limit reached (root reserve preserved)", false
	}
	if !id.OK {
		if g.unattribHeld >= g.unattributed {
			return primaryPeerSlot{}, "unattributed peer connection limit reached", false
		}
		g.unattribHeld++
		g.active.Add(1)
		return primaryPeerSlot{acquired: true, attrib: false}, "", true
	}
	if g.byUID[id.UID] >= g.perUID {
		return primaryPeerSlot{}, fmt.Sprintf("per-uid connection limit reached for uid %d", id.UID), false
	}
	if g.byUID == nil {
		g.byUID = make(map[uint32]int)
	}
	g.byUID[id.UID]++
	g.active.Add(1)
	return primaryPeerSlot{acquired: true, attrib: true, uid: id.UID}, "", true
}

func (g *primaryConnGate) releasePeer(slot primaryPeerSlot) {
	if !slot.acquired {
		return
	}
	g.mu.Lock()
	switch {
	case slot.root:
		g.rootHeld--
	case slot.attrib:
		if n := g.byUID[slot.uid]; n <= 1 {
			delete(g.byUID, slot.uid)
		} else {
			g.byUID[slot.uid] = n - 1
		}
	default:
		g.unattribHeld--
	}
	g.active.Add(-1)
	g.mu.Unlock()
}

func (g *primaryConnGate) activeCount() int64    { return g.active.Load() }
func (g *primaryConnGate) refusalsCount() uint64 { return g.refusals.Load() }

// allowRefusalLog rate-limits primary connection refusal warnings to ~1/sec
// using Go's monotonic clock reading on *time.Time (#19401).
func (g *primaryConnGate) allowRefusalLog(now time.Time) bool {
	last := g.lastRefusalLog.Load()
	if last != nil {
		elapsed := now.Sub(*last)
		if elapsed >= 0 && elapsed < time.Second {
			return false
		}
	}
	stamped := now
	return g.lastRefusalLog.CompareAndSwap(last, &stamped)
}

func (g *primaryConnGate) noteRefusal(addr net.Addr, id authz.PeerIdentity, reason string) {
	g.refusals.Add(1)
	if !g.allowRefusalLog(time.Now()) {
		return
	}
	peerDesc := "unattributed"
	if id.OK {
		peerDesc = fmt.Sprintf("uid %d", id.UID)
	}
	slog.Warn("grpcapi: primary loopback connection refused at connection bound (#19374)",
		"remote", addrString(addr), "peer", peerDesc, "reason", reason,
		"limit", g.limit, "root_reserve", g.rootReserve, "per_uid_limit", g.perUID,
		"refusals_total", g.refusals.Load())
}

// PrimaryConnRefusals returns cumulative primary loopback connections refused
// at the #19374 connection bound. Nil-safe for bare &Server{} fixtures.
func (s *Server) PrimaryConnRefusals() uint64 {
	g := s.primaryGateFor()
	if g == nil {
		return 0
	}
	return g.refusalsCount()
}

// PrimaryConnActive returns the currently admitted primary loopback connection
// count. Nil-safe for bare &Server{} fixtures.
func (s *Server) PrimaryConnActive() int64 {
	g := s.primaryGateFor()
	if g == nil {
		return 0
	}
	return g.activeCount()
}

type primaryGateMapKey struct{}

func (s *Server) setPrimaryConnGate(g *primaryConnGate) {
	if s == nil {
		return
	}
	if g == nil {
		s.primaryGateStore.Delete(primaryGateMapKey{})
		return
	}
	s.primaryGateStore.Store(primaryGateMapKey{}, g)
}

func (s *Server) primaryGateFor() *primaryConnGate {
	if s == nil {
		return nil
	}
	v, ok := s.primaryGateStore.Load(primaryGateMapKey{})
	if !ok {
		return nil
	}
	g, _ := v.(*primaryConnGate)
	return g
}

// primaryBoundListener wraps ln so every accepted primary loopback connection
// claims a raw accept slot before grpc.Server spawns a per-connection
// goroutine. Nil gate or nil listener passes through unwrapped.
func (s *Server) primaryBoundListener(ln net.Listener) net.Listener {
	g := s.primaryGateFor()
	if g == nil || ln == nil {
		return ln
	}
	return &primaryBoundedListener{Listener: ln, gate: g}
}

type primaryBoundedListener struct {
	net.Listener
	gate *primaryConnGate
}

func (l *primaryBoundedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.gate.tryAcquireRaw() {
			return &primaryGatedConn{Conn: c, gate: l.gate}, nil
		}
		// Absorb raw-cap refusals inside Accept rather than returning a
		// Temporary() net.Error so grpc.Server.Serve does not sleep 5ms->1s
		// on its single accept goroutine and starve other UIDs (#19277).
		l.gate.noteRefusal(c.RemoteAddr(), authz.PeerIdentity{}, "raw connection limit reached")
		_ = c.Close()
	}
}

// primaryGatedConn owns both the raw accept slot (claimed at Accept) and the
// peer UID slot (attached in ServerHandshake), releasing both exactly once on
// Close() — even if HTTP/2 transport setup fails before the transport owns the
// returned conn.
type primaryGatedConn struct {
	net.Conn
	gate        *primaryConnGate
	mu          sync.Mutex
	peerSlot    primaryPeerSlot
	rawReleased bool
	closed      bool
}

func (c *primaryGatedConn) attachPeerSlot(slot primaryPeerSlot) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.peerSlot.acquired {
		return false
	}
	c.peerSlot = slot
	return true
}

func (c *primaryGatedConn) Close() error {
	err := c.Conn.Close()
	c.mu.Lock()
	c.closed = true
	relRaw := !c.rawReleased
	c.rawReleased = true
	slot := c.peerSlot
	c.peerSlot = primaryPeerSlot{}
	c.mu.Unlock()
	if slot.acquired {
		c.gate.releasePeer(slot)
	}
	if relRaw {
		c.gate.releaseRaw()
	}
	return err
}

// primaryPeerAuthInfo carries the server-side peer identity resolved once in
// primaryPeerCreds.ServerHandshake and the connection close handle used by the
// config-lock-aware idle reaper. Wire security remains plaintext loopback
// (credentials.NoSecurity), matching insecure.NewCredentials().
type primaryPeerAuthInfo struct {
	credentials.CommonAuthInfo
	id        authz.PeerIdentity
	closeConn func() error
}

func (primaryPeerAuthInfo) AuthType() string { return "loopback-peer-uid" }

// primaryPeerCreds is the server-only TransportCredentials installed on
// buildPrimaryServer(). It performs no wire I/O: on each connection's
// handleRawConn goroutine, before HTTP/2 framing or preface reads, it resolves
// the peer UID once (batching /proc/net/tcp scans via pkg/authz socketscan),
// enforces primaryConnGate's per-UID + root-reserve bounds on *primaryGatedConn
// connections (attaching the peer slot to the raw-gated conn so Close() always
// releases both slots even if transport setup fails before http2Server takes
// ownership), and hands the resolved PeerIdentity to
// peerAuthStatsHandler.TagConn via AuthInfo.
type primaryPeerCreds struct {
	s *Server
}

func (c *primaryPeerCreds) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("grpcapi: primaryPeerCreds is server-only")
}

func (c *primaryPeerCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	id := c.s.lookupPeer(rawConn.RemoteAddr(), rawConn.LocalAddr())
	if gc, isGated := rawConn.(*primaryGatedConn); isGated {
		if g := c.s.primaryGateFor(); g != nil {
			slot, reason, ok := g.tryAcquirePeer(id)
			if !ok {
				g.noteRefusal(rawConn.RemoteAddr(), id, reason)
				return nil, nil, fmt.Errorf("grpcapi: primary connection refused: %s", reason)
			}
			if !gc.attachPeerSlot(slot) {
				g.releasePeer(slot)
				return nil, nil, net.ErrClosed
			}
		}
	}
	info := primaryPeerAuthInfo{
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.NoSecurity},
		id:             id,
		closeConn:      rawConn.Close,
	}
	return rawConn, info, nil
}

func (c *primaryPeerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "insecure"}
}

func (c *primaryPeerCreds) Clone() credentials.TransportCredentials {
	return &primaryPeerCreds{s: c.s}
}

func (c *primaryPeerCreds) OverrideServerName(string) error { return nil }

// holdsConfigLock reports whether sessionID currently owns the store's active
// configuration lock (shared or exclusive).
func (s *Server) holdsConfigLock(sessionID string) bool {
	if s == nil || s.store == nil || sessionID == "" {
		return false
	}
	holder, locked := s.store.ConfigHolder()
	return locked && holder == sessionID
}

type primaryIdleConnKey struct{}

// primaryIdleConn tracks per-connection RPC activity and reaps idle primary
// connections once idle for idleTimeout with zero active RPCs/streams AND no
// active config lock held by sessionID (#19374). Uses time.AfterFunc so idle
// connections cost zero extra goroutines.
type primaryIdleConn struct {
	s           *Server
	sessionID   string
	closeConn   func() error
	idleTimeout time.Duration

	mu           sync.Mutex
	activeRPCs   int64
	rpcSeq       uint64
	lastActivity time.Time
	timer        *time.Timer
	ended        bool
}

func (ic *primaryIdleConn) onConnBegin() {
	if ic == nil || ic.idleTimeout <= 0 || ic.closeConn == nil {
		return
	}
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.ended {
		return
	}
	ic.lastActivity = time.Now()
	if ic.activeRPCs == 0 {
		ic.armLocked(ic.idleTimeout)
	}
}

func (ic *primaryIdleConn) onConnEnd() {
	if ic == nil {
		return
	}
	ic.mu.Lock()
	ic.ended = true
	timer := ic.timer
	ic.timer = nil
	ic.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
}

// onTapStream synchronizes an arriving authorized HTTP/2 stream (called from
// primaryInTapHandle before stream registration or EnterConfigure) against
// onIdleTick(). If the idle reaper already committed to closing this
// connection (ic.ended == true), it returns false so primaryInTapHandle aborts
// the stream with codes.Unavailable before any handler can acquire a config
// lock. Otherwise it advances rpcSeq and refreshes lastActivity under ic.mu so
// any concurrent onIdleTick() aborts its reap, and re-arms the idle timer when
// activeRPCs == 0 (in case operateHeaders aborts the stream before HandleRPC).
func (ic *primaryIdleConn) onTapStream() bool {
	if ic == nil {
		return true
	}
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.ended {
		return false
	}
	ic.rpcSeq++
	ic.lastActivity = time.Now()
	if ic.activeRPCs == 0 && ic.idleTimeout > 0 && ic.closeConn != nil {
		ic.armLocked(ic.idleTimeout)
	}
	return true
}

func (ic *primaryIdleConn) onRPCBegin() {
	if ic == nil {
		return
	}
	ic.mu.Lock()
	ic.activeRPCs++
	ic.rpcSeq++
	timer := ic.timer
	ic.timer = nil
	ic.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
}

func (ic *primaryIdleConn) onRPCEnd() {
	if ic == nil {
		return
	}
	ic.mu.Lock()
	if ic.activeRPCs > 0 {
		ic.activeRPCs--
	}
	ic.lastActivity = time.Now()
	if ic.activeRPCs == 0 && !ic.ended && ic.idleTimeout > 0 && ic.closeConn != nil {
		ic.armLocked(ic.idleTimeout)
	}
	ic.mu.Unlock()
}

func (ic *primaryIdleConn) armLocked(d time.Duration) {
	if ic.timer != nil {
		ic.timer.Stop()
	}
	ic.timer = time.AfterFunc(d, ic.onIdleTick)
}

func (ic *primaryIdleConn) onIdleTick() {
	ic.mu.Lock()
	if ic.ended || ic.activeRPCs > 0 {
		ic.mu.Unlock()
		return
	}
	if elapsed := time.Since(ic.lastActivity); elapsed < ic.idleTimeout {
		ic.armLocked(ic.idleTimeout - elapsed)
		ic.mu.Unlock()
		return
	}
	seq := ic.rpcSeq
	sessionID := ic.sessionID
	ic.mu.Unlock()

	// Check config-lock ownership outside ic.mu to avoid any lock nesting with
	// configstore.Store.mu.
	holdingLock := ic.s.holdsConfigLock(sessionID)

	ic.mu.Lock()
	if ic.ended || ic.activeRPCs > 0 {
		ic.mu.Unlock()
		return
	}
	if ic.rpcSeq != seq {
		if elapsed := time.Since(ic.lastActivity); elapsed < ic.idleTimeout {
			ic.armLocked(ic.idleTimeout - elapsed)
		} else {
			ic.armLocked(ic.idleTimeout)
		}
		ic.mu.Unlock()
		return
	}
	if holdingLock {
		// Preserve active CLI configure session; re-check after another idle
		// window so once the operator exits configure mode (or another session
		// reclaims the stale lease), the idle connection is still reaped.
		ic.armLocked(ic.idleTimeout)
		ic.mu.Unlock()
		return
	}
	ic.ended = true
	ic.timer = nil
	closeFn := ic.closeConn
	ic.mu.Unlock()

	if closeFn != nil {
		_ = closeFn()
	}
}

// primaryIdleStatsHandler drives per-connection config-lock-aware idle reaping
// on buildPrimaryServer(). Must be registered AFTER configLockStatsHandler so
// connSessionKey is already populated on ctx when TagConn runs.
type primaryIdleStatsHandler struct {
	s *Server
}

func (h *primaryIdleStatsHandler) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	var closeFn func() error
	if p, ok := peer.FromContext(ctx); ok && p != nil {
		if ai, ok := p.AuthInfo.(primaryPeerAuthInfo); ok {
			closeFn = ai.closeConn
		}
	}
	ic := &primaryIdleConn{
		s:           h.s,
		sessionID:   connSessionID(ctx),
		closeConn:   closeFn,
		idleTimeout: primaryMaxConnectionIdle,
	}
	return context.WithValue(ctx, primaryIdleConnKey{}, ic)
}

func (h *primaryIdleStatsHandler) HandleConn(ctx context.Context, cs stats.ConnStats) {
	ic, _ := ctx.Value(primaryIdleConnKey{}).(*primaryIdleConn)
	switch cs.(type) {
	case *stats.ConnBegin:
		ic.onConnBegin()
	case *stats.ConnEnd:
		ic.onConnEnd()
	}
}

func (h *primaryIdleStatsHandler) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (h *primaryIdleStatsHandler) HandleRPC(ctx context.Context, rs stats.RPCStats) {
	ic, _ := ctx.Value(primaryIdleConnKey{}).(*primaryIdleConn)
	switch rs.(type) {
	case *stats.Begin:
		ic.onRPCBegin()
	case *stats.End:
		ic.onRPCEnd()
	}
}
