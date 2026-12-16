package tailscale

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultDERPSendQueueCap      = 256
	defaultDERPRecvQueueCap      = 256
	defaultDERPKeepAliveInterval = 30 * time.Second
	defaultDERPPingInterval      = 45 * time.Second
	defaultDERPPingTimeout       = 15 * time.Second
	defaultDERPReconnectBase     = 200 * time.Millisecond
	defaultDERPReconnectMax      = 30 * time.Second
	defaultDERPDialTimeout       = 10 * time.Second
	maxNonHomeDERPRegions        = 16
	nonHomeDERPIdleTimeout       = 60 * time.Second
)

// DERPClientConfig configures a real network DERP v2 relay client.
type DERPClientConfig struct {
	NodePriv               Key
	NodePub                Key
	Regions                []DERPRegion
	PreferredRegion        uint16
	TLSConfig              *tls.Config
	AllowPlaintextLoopback bool
	SendQueueCap           int
	RecvQueueCap           int
	BulkShed               *bool // defaults to true
	KeepAliveInterval      time.Duration
	PingInterval           time.Duration
	PingTimeout            time.Duration
	ReconnectBase          time.Duration
	ReconnectMax           time.Duration
	DialTimeout            time.Duration
	OnPacket               func(srcPubHex string, payload []byte)
}

// DERPClientStats captures operational counters for a NetworkDERPClient.
type DERPClientStats struct {
	HomeRegion       uint16
	Ready            bool
	TxPackets        uint64
	RxPackets        uint64
	SendShed         uint64
	SendDrops        uint64
	DiscoEvictions   uint64
	KeepAlives       uint64
	PingsSent        uint64
	PongsReceived    uint64
	Reconnects       uint64
	PeerGoneEvents   uint64
	PeerPresentCount uint64
	LastHealth       string
}

type derpOutFrame struct {
	dst     Key
	payload []byte
	isDisco bool
}

type derpCtrlFrame struct {
	frameType byte
	payload   []byte
}

// derpSendQueue is a bounded outbound DERP send queue enforcing DISCO priority
// admission and bulk DERP shedding under congestion.
type derpSendQueue struct {
	mu       sync.Mutex
	capacity int
	bulkShed bool
	items    []derpOutFrame
	notifyCh chan struct{}

	shedPackets    atomic.Uint64
	droppedPackets atomic.Uint64
	discoEvictions atomic.Uint64
}

func newDERPSendQueue(capacity int, bulkShed bool) *derpSendQueue {
	if capacity < 4 {
		capacity = defaultDERPSendQueueCap
	}
	return &derpSendQueue{
		capacity: capacity,
		bulkShed: bulkShed,
		items:    make([]derpOutFrame, 0, capacity),
		notifyCh: make(chan struct{}, 1),
	}
}

func (q *derpSendQueue) enqueue(dst Key, payload []byte) error {
	if len(payload) == 0 || len(payload) > DERPMaxPacketSize {
		return fmt.Errorf("tailscale derp: invalid packet size %d", len(payload))
	}
	isDisco := IsDisco(payload)

	q.mu.Lock()
	// Bulk-shed non-DISCO traffic at >= 75% queue occupancy to protect DISCO liveness.
	if !isDisco && q.bulkShed && len(q.items)*4 >= q.capacity*3 {
		q.mu.Unlock()
		q.shedPackets.Add(1)
		return ErrDERPBulkShed
	}
	if len(q.items) >= q.capacity {
		if isDisco {
			victim := -1
			for i := range q.items {
				if !q.items[i].isDisco {
					victim = i
					break
				}
			}
			if victim < 0 {
				q.mu.Unlock()
				q.droppedPackets.Add(1)
				return errors.New("tailscale derp: send queue full")
			}
			copy(q.items[victim:], q.items[victim+1:])
			q.items[len(q.items)-1] = derpOutFrame{}
			q.items = q.items[:len(q.items)-1]
			q.discoEvictions.Add(1)
		} else {
			q.mu.Unlock()
			q.droppedPackets.Add(1)
			return ErrDERPBulkShed
		}
	}
	// Allocate payload copy only after admission succeeds.
	buf := append([]byte(nil), payload...)
	q.items = append(q.items, derpOutFrame{dst: dst, payload: buf, isDisco: isDisco})
	q.mu.Unlock()

	select {
	case q.notifyCh <- struct{}{}:
	default:
	}
	return nil
}

// pop dequeues the oldest DISCO frame first to prioritize NAT-traversal
// liveness over queued bulk traffic, falling back to FIFO index 0.
func (q *derpSendQueue) pop() (derpOutFrame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return derpOutFrame{}, false
	}
	idx := 0
	for i := range q.items {
		if q.items[i].isDisco {
			idx = i
			break
		}
	}
	item := q.items[idx]
	copy(q.items[idx:], q.items[idx+1:])
	q.items[len(q.items)-1] = derpOutFrame{}
	q.items = q.items[:len(q.items)-1]
	return item, true
}

func (q *derpSendQueue) depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// SelectHomeDERPRegion selects the best usable home DERP region from regions,
// skipping Avoid regions and regions without a reachable DERP endpoint.
func SelectHomeDERPRegion(regions []DERPRegion, preferred uint16) (DERPRegion, bool) {
	candidates := usableDERPRegions(regions)
	if len(candidates) == 0 {
		return DERPRegion{}, false
	}
	if preferred > 0 {
		for _, r := range candidates {
			if r.RegionID == preferred {
				return r, true
			}
		}
	}
	return candidates[0], true
}

func validDERPAddr(raw string, wantV4 bool) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "none") {
		return ""
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	if wantV4 && !ip.Is4() {
		return ""
	}
	if !wantV4 && (!ip.Is6() || ip.Is4In6()) {
		return ""
	}
	return ip.String()
}

func usableDERPRegions(regions []DERPRegion) []DERPRegion {
	out := make([]DERPRegion, 0, len(regions))
	for _, r := range regions {
		if r.Avoid || r.RegionID == 0 || r.DERPPort == 0 {
			continue
		}
		host := strings.TrimSpace(r.HostName)
		if containsCRLF(host) {
			continue
		}
		v4 := validDERPAddr(r.IPv4, true)
		v6 := validDERPAddr(r.IPv6, false)
		if host == "" && v4 == "" && v6 == "" {
			continue
		}
		r.HostName = host
		r.IPv4 = v4
		r.IPv6 = v6
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RegionID < out[j].RegionID })
	return out
}

type derpClientTiming struct {
	keepAliveInterval time.Duration
	pingInterval      time.Duration
	pingTimeout       time.Duration
	reconnectBase     time.Duration
	reconnectMax      time.Duration
	dialTimeout       time.Duration
}

type derpClientCounters struct {
	ready            atomic.Bool
	closed           atomic.Bool
	homeRegionID     atomic.Uint32
	txPackets        atomic.Uint64
	rxPackets        atomic.Uint64
	keepAlives       atomic.Uint64
	pingsSent        atomic.Uint64
	pongsReceived    atomic.Uint64
	reconnects       atomic.Uint64
	peerGoneEvents   atomic.Uint64
	peerPresentCount atomic.Uint64
}

type derpRegionSession struct {
	region   DERPRegion
	sendQ    *derpSendQueue
	cancel   context.CancelFunc
	lastUsed atomic.Int64
	mu       sync.Mutex
	conn     net.Conn
}

func (s *derpRegionSession) closeConn() {
	if s == nil {
		return
	}
	s.mu.Lock()
	conn := s.conn
	s.conn = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

// NetworkDERPClient is a real Tailscale DERP v2 client over TLS/HTTP Upgrade: DERP
// implementing DERPTransport and RegionAwareDERPTransport with home-region
// selection, on-demand per-destination-region relay sessions (#20020), NaCl-box
// authentication, keepalive/ping liveness, bounded bulk-shedding send queue,
// and backoff reconnect.
type NetworkDERPClient struct {
	nodePriv               Key
	nodePub                Key
	tlsCfg                 *tls.Config
	allowPlaintextLoopback bool
	bulkShed               bool
	sendQueueCap           int
	timing                 derpClientTiming
	onPacket               func(srcPubHex string, payload []byte)

	sendQ *derpSendQueue
	recvQ *TransportQueue

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once

	mu              sync.Mutex
	regions         []DERPRegion
	activeRegion    DERPRegion
	regionGen       uint64
	preferredRegion uint16
	activeConn      net.Conn
	peerRegions     map[uint16]*derpRegionSession
	regionChangedCh chan struct{}
	lastHealth      string

	counters derpClientCounters
}

var (
	_ DERPTransport            = (*NetworkDERPClient)(nil)
	_ RegionAwareDERPTransport = (*NetworkDERPClient)(nil)
)

// NewNetworkDERPClient constructs and starts a NetworkDERPClient supervisor loop.
func NewNetworkDERPClient(cfg DERPClientConfig) (*NetworkDERPClient, error) {
	if cfg.NodePriv.IsZero() || cfg.NodePub.IsZero() {
		return nil, errors.New("tailscale derp client: missing node keypair")
	}
	bulkShed := true
	if cfg.BulkShed != nil {
		bulkShed = *cfg.BulkShed
	}
	sendCap := cfg.SendQueueCap
	if sendCap <= 0 {
		sendCap = defaultDERPSendQueueCap
	}
	recvCap := cfg.RecvQueueCap
	if recvCap <= 0 {
		recvCap = defaultDERPRecvQueueCap
	}
	ka := cfg.KeepAliveInterval
	if ka <= 0 {
		ka = defaultDERPKeepAliveInterval
	}
	pi := cfg.PingInterval
	if pi <= 0 {
		pi = defaultDERPPingInterval
	}
	pt := cfg.PingTimeout
	if pt <= 0 {
		pt = defaultDERPPingTimeout
	}
	rb := cfg.ReconnectBase
	if rb <= 0 {
		rb = defaultDERPReconnectBase
	}
	rm := cfg.ReconnectMax
	if rm < rb {
		rm = defaultDERPReconnectMax
		if rm < rb {
			rm = rb
		}
	}
	dt := cfg.DialTimeout
	if dt <= 0 {
		dt = defaultDERPDialTimeout
	}

	var tlsCopy *tls.Config
	if cfg.TLSConfig != nil {
		tlsCopy = cfg.TLSConfig.Clone()
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &NetworkDERPClient{
		nodePriv:               cfg.NodePriv,
		nodePub:                cfg.NodePub,
		tlsCfg:                 tlsCopy,
		allowPlaintextLoopback: cfg.AllowPlaintextLoopback,
		bulkShed:               bulkShed,
		sendQueueCap:           sendCap,
		timing: derpClientTiming{
			keepAliveInterval: ka,
			pingInterval:      pi,
			pingTimeout:       pt,
			reconnectBase:     rb,
			reconnectMax:      rm,
			dialTimeout:       dt,
		},
		onPacket:        cfg.OnPacket,
		sendQ:           newDERPSendQueue(sendCap, bulkShed),
		recvQ:           NewTransportQueue(recvCap, bulkShed),
		ctx:             ctx,
		cancel:          cancel,
		regions:         append([]DERPRegion(nil), cfg.Regions...),
		preferredRegion: cfg.PreferredRegion,
		peerRegions:     make(map[uint16]*derpRegionSession),
		regionChangedCh: make(chan struct{}, 1),
	}

	c.wg.Add(1)
	go c.runSupervisor()
	return c, nil
}

// Ready reports whether the DERP session has completed its handshake and is live.
func (c *NetworkDERPClient) Ready() bool {
	if c == nil || c.counters.closed.Load() {
		return false
	}
	return c.counters.ready.Load()
}

// HomeRegion returns the currently connected home DERP region ID (0 if disconnected).
func (c *NetworkDERPClient) HomeRegion() uint16 {
	if c == nil {
		return 0
	}
	return uint16(c.counters.homeRegionID.Load())
}

// Stats returns operational counters for this DERP client.
func (c *NetworkDERPClient) Stats() DERPClientStats {
	if c == nil {
		return DERPClientStats{}
	}
	c.mu.Lock()
	health := c.lastHealth
	c.mu.Unlock()
	return DERPClientStats{
		HomeRegion:       c.HomeRegion(),
		Ready:            c.Ready(),
		TxPackets:        c.counters.txPackets.Load(),
		RxPackets:        c.counters.rxPackets.Load(),
		SendShed:         c.sendQ.shedPackets.Load(),
		SendDrops:        c.sendQ.droppedPackets.Load(),
		DiscoEvictions:   c.sendQ.discoEvictions.Load(),
		KeepAlives:       c.counters.keepAlives.Load(),
		PingsSent:        c.counters.pingsSent.Load(),
		PongsReceived:    c.counters.pongsReceived.Load(),
		Reconnects:       c.counters.reconnects.Load(),
		PeerGoneEvents:   c.counters.peerGoneEvents.Load(),
		PeerPresentCount: c.counters.peerPresentCount.Load(),
		LastHealth:       health,
	}
}

// UpdateRegions updates the DERPMap regions and triggers failover if the current
// home region was removed, modified, or marked Avoid.
func (c *NetworkDERPClient) UpdateRegions(regions []DERPRegion) {
	if c == nil || c.counters.closed.Load() {
		return
	}
	c.mu.Lock()
	c.regions = append([]DERPRegion(nil), regions...)
	c.regionGen++
	curHome := c.activeRegion.RegionID
	nextHome, hasNext := SelectHomeDERPRegion(c.regions, curHome)
	needSwitch := curHome == 0 || !hasNext || nextHome != c.activeRegion
	var connToClose net.Conn
	if needSwitch && curHome != 0 {
		connToClose = c.activeConn
	}
	usableByID := make(map[uint16]DERPRegion, len(regions))
	for _, r := range usableDERPRegions(c.regions) {
		usableByID[r.RegionID] = r
	}
	var stalePeers []*derpRegionSession
	for rid, sess := range c.peerRegions {
		nextR, ok := usableByID[rid]
		if !ok || nextR != sess.region {
			delete(c.peerRegions, rid)
			stalePeers = append(stalePeers, sess)
		}
	}
	c.mu.Unlock()

	if connToClose != nil {
		_ = connToClose.Close()
	}
	for _, sess := range stalePeers {
		sess.cancel()
		sess.closeConn()
	}
	if needSwitch {
		select {
		case c.regionChangedCh <- struct{}{}:
		default:
		}
	}
}

// Send enqueues a packet to dstPubHex on the active home DERP session,
// enforcing bounded queuing with bulk DERP shedding and DISCO priority admission.
func (c *NetworkDERPClient) Send(ctx context.Context, srcPubHex, dstPubHex string, payload []byte) error {
	return c.SendToRegion(ctx, 0, srcPubHex, dstPubHex, payload)
}

// SendToRegion routes a relayed packet to dstPubHex through regionID's DERP
// server (opening a bounded non-home session on demand when regionID differs
// from this node's home region, #20020).
func (c *NetworkDERPClient) SendToRegion(ctx context.Context, regionID uint16, _, dstPubHex string, payload []byte) error {
	if c == nil || c.counters.closed.Load() {
		return errors.New("tailscale derp: client closed")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	dst, err := ParseKeyHex(dstPubHex)
	if err != nil || dst.IsZero() {
		return fmt.Errorf("tailscale derp: invalid destination key %q", dstPubHex)
	}
	if regionID == 0 || regionID == c.HomeRegion() {
		if !c.Ready() {
			return errors.New("tailscale derp: relay session not connected")
		}
		return c.sendQ.enqueue(dst, payload)
	}
	sess, ok := c.getOrStartPeerRegionSession(regionID)
	if !ok {
		// Region not in current usable DERPMap: fall back to home region if connected.
		if c.Ready() {
			return c.sendQ.enqueue(dst, payload)
		}
		return fmt.Errorf("tailscale derp: region %d unavailable", regionID)
	}
	sess.lastUsed.Store(time.Now().UnixNano())
	return sess.sendQ.enqueue(dst, payload)
}

func (c *NetworkDERPClient) getOrStartPeerRegionSession(regionID uint16) (*derpRegionSession, bool) {
	c.mu.Lock()
	if c.counters.closed.Load() {
		c.mu.Unlock()
		return nil, false
	}
	if existing, ok := c.peerRegions[regionID]; ok {
		c.mu.Unlock()
		return existing, true
	}
	var target DERPRegion
	found := false
	for _, r := range usableDERPRegions(c.regions) {
		if r.RegionID == regionID {
			target = r
			found = true
			break
		}
	}
	if !found {
		c.mu.Unlock()
		return nil, false
	}
	var evicted *derpRegionSession
	if len(c.peerRegions) >= maxNonHomeDERPRegions {
		var oldestID uint16
		var oldestTS int64
		first := true
		for rid, s := range c.peerRegions {
			ts := s.lastUsed.Load()
			if first || ts < oldestTS {
				oldestID, oldestTS, first = rid, ts, false
			}
		}
		if !first {
			evicted = c.peerRegions[oldestID]
			delete(c.peerRegions, oldestID)
		}
	}
	sessCtx, sessCancel := context.WithCancel(c.ctx)
	sess := &derpRegionSession{
		region: target,
		sendQ:  newDERPSendQueue(c.sendQueueCap, c.bulkShed),
		cancel: sessCancel,
	}
	sess.lastUsed.Store(time.Now().UnixNano())
	c.peerRegions[regionID] = sess
	c.wg.Add(1)
	c.mu.Unlock()

	if evicted != nil {
		evicted.cancel()
		evicted.closeConn()
	}
	go c.runPeerRegionSession(sessCtx, sess)
	return sess, true
}

func (c *NetworkDERPClient) runPeerRegionSession(sessCtx context.Context, sess *derpRegionSession) {
	defer c.wg.Done()
	defer func() {
		sess.closeConn()
		sess.cancel()
		c.mu.Lock()
		if c.peerRegions[sess.region.RegionID] == sess {
			delete(c.peerRegions, sess.region.RegionID)
		}
		c.mu.Unlock()
	}()

	dialCtx, dialCancel := context.WithTimeout(sessCtx, c.timing.dialTimeout)
	conn, br, err := c.dialAndHandshake(dialCtx, sess.region, false)
	dialCancel()
	if err != nil {
		return
	}
	sess.mu.Lock()
	if sessCtx.Err() != nil || c.counters.closed.Load() {
		sess.mu.Unlock()
		_ = conn.Close()
		return
	}
	sess.conn = conn
	sess.mu.Unlock()

	_ = c.serveSessionForQueue(sessCtx, conn, br, sess.sendQ, &sess.lastUsed, nonHomeDERPIdleTimeout)
}

// Recv drains up to max received DERP datagrams from the bounded receive queue.
func (c *NetworkDERPClient) Recv(ctx context.Context, _ string, max int) ([]QueuedDatagram, error) {
	if c == nil || c.counters.closed.Load() {
		return nil, errors.New("tailscale derp: client closed")
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if max <= 0 {
		max = 64
	}
	return c.recvQ.Drain(max), nil
}

// Close shuts down the DERP client cleanly, waits for all goroutines to exit,
// and zeroizes the in-memory node private key.
func (c *NetworkDERPClient) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		c.counters.closed.Store(true)
		c.counters.ready.Store(false)
		c.counters.homeRegionID.Store(0)
		c.cancel()
		c.mu.Lock()
		conn := c.activeConn
		c.activeConn = nil
		c.activeRegion = DERPRegion{}
		peerSessions := make([]*derpRegionSession, 0, len(c.peerRegions))
		for k, s := range c.peerRegions {
			peerSessions = append(peerSessions, s)
			delete(c.peerRegions, k)
		}
		c.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		for _, s := range peerSessions {
			s.cancel()
			s.closeConn()
		}
		c.wg.Wait()
		c.nodePriv.Zero()
	})
	return nil
}

func (c *NetworkDERPClient) runSupervisor() {
	defer c.wg.Done()

	backoff := c.timing.reconnectBase
	attemptIdx := 0
	everConnected := false

	for {
		if c.ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		candidates := usableDERPRegions(c.regions)
		preferred := c.preferredRegion
		gen := c.regionGen
		c.mu.Unlock()

		if len(candidates) == 0 {
			c.counters.ready.Store(false)
			c.counters.homeRegionID.Store(0)
			select {
			case <-c.ctx.Done():
				return
			case <-c.regionChangedCh:
				continue
			}
		}

		// Order candidates with preferred/home first, then rotate on repeated failures.
		ordered := orderDERPCandidates(candidates, preferred)
		region := ordered[attemptIdx%len(ordered)]

		dialCtx, dialCancel := context.WithTimeout(c.ctx, c.timing.dialTimeout)
		conn, br, err := c.dialAndHandshake(dialCtx, region, true)
		dialCancel()
		if err != nil {
			attemptIdx++
			if !c.waitBackoff(backoff) {
				return
			}
			backoff *= 2
			if backoff > c.timing.reconnectMax {
				backoff = c.timing.reconnectMax
			}
			continue
		}

		c.mu.Lock()
		if c.counters.closed.Load() || c.regionGen != gen {
			c.mu.Unlock()
			_ = conn.Close()
			continue
		}
		c.activeConn = conn
		c.activeRegion = region
		c.mu.Unlock()

		if everConnected {
			c.counters.reconnects.Add(1)
		}
		everConnected = true
		backoff = c.timing.reconnectBase
		attemptIdx = 0

		c.counters.homeRegionID.Store(uint32(region.RegionID))
		c.counters.ready.Store(true)

		restartDelay := c.serveSession(conn, br)

		c.counters.ready.Store(false)
		c.counters.homeRegionID.Store(0)
		c.mu.Lock()
		if c.activeConn == conn {
			c.activeConn = nil
			c.activeRegion = DERPRegion{}
		}
		c.mu.Unlock()
		_ = conn.Close()

		if c.ctx.Err() != nil {
			return
		}

		waitDur := backoff
		if restartDelay > 0 {
			if restartDelay > c.timing.reconnectMax {
				restartDelay = c.timing.reconnectMax
			}
			waitDur = restartDelay
		}
		if !c.waitBackoff(waitDur) {
			return
		}
		backoff *= 2
		if backoff > c.timing.reconnectMax {
			backoff = c.timing.reconnectMax
		}
	}
}

func (c *NetworkDERPClient) waitBackoff(d time.Duration) bool {
	if d <= 0 {
		return c.ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-c.ctx.Done():
		return false
	case <-c.regionChangedCh:
		return true
	case <-timer.C:
		return true
	}
}

func orderDERPCandidates(candidates []DERPRegion, preferred uint16) []DERPRegion {
	if preferred == 0 || len(candidates) <= 1 {
		return candidates
	}
	out := make([]DERPRegion, 0, len(candidates))
	for _, r := range candidates {
		if r.RegionID == preferred {
			out = append(out, r)
		}
	}
	for _, r := range candidates {
		if r.RegionID != preferred {
			out = append(out, r)
		}
	}
	return out
}

func (c *NetworkDERPClient) dialAndHandshake(ctx context.Context, region DERPRegion, preferred bool) (net.Conn, *bufio.Reader, error) {
	dialHost := validDERPAddr(region.IPv4, true)
	if dialHost == "" {
		dialHost = strings.TrimSpace(region.HostName)
	}
	if dialHost == "" {
		dialHost = validDERPAddr(region.IPv6, false)
	}
	sniHost := strings.TrimSpace(region.HostName)
	if sniHost == "" {
		sniHost = dialHost
	}
	if dialHost == "" || containsCRLF(dialHost) || containsCRLF(sniHost) {
		return nil, nil, errors.New("tailscale derp: invalid region host")
	}
	port := region.DERPPort
	if port == 0 {
		port = 443
	}
	dialAddr := net.JoinHostPort(dialHost, strconv.Itoa(int(port)))

	dialer := &net.Dialer{Timeout: c.timing.dialTimeout, KeepAlive: 30 * time.Second}
	var (
		conn net.Conn
		err  error
	)
	if c.allowPlaintextLoopback && isLoopbackHost(dialHost) && c.tlsCfg == nil {
		conn, err = dialer.DialContext(ctx, "tcp", dialAddr)
	} else {
		tlsCfg := cloneTS2021TLSConfig(c.tlsCfg, sniHost)
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", dialAddr)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("tailscale derp dial %s: %w", dialAddr, err)
	}

	// Abort in-flight handshake immediately when ctx is canceled (Close / HA demotion).
	doneWatch := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-doneWatch:
		}
	}()
	stopWatch := func() {
		close(doneWatch)
		watchWG.Wait()
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(c.timing.dialTimeout))
	}

	// Send HTTP/1.1 Upgrade: DERP request.
	hostHeader := sniHost
	if port != 443 {
		hostHeader = net.JoinHostPort(sniHost, strconv.Itoa(int(port)))
	}
	var reqBuf bytes.Buffer
	reqBuf.WriteString("GET /derp HTTP/1.1\r\n")
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", hostHeader)
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Upgrade: DERP\r\n")
	reqBuf.WriteString("User-Agent: xpf-tailscale-derp/1\r\n\r\n")
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("tailscale derp upgrade response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "DERP") {
		drainAndCloseBody(resp.Body)
		stopWatch()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("tailscale derp upgrade rejected: HTTP %d (Upgrade=%q)", resp.StatusCode, resp.Header.Get("Upgrade"))
	}

	// 1. Read FrameServerKey (0x01).
	ft, payload, err := ReadDERPFrame(br)
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("tailscale derp read FrameServerKey: %w", err)
	}
	if ft != DERPFrameServerKey {
		stopWatch()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("tailscale derp: expected FrameServerKey (0x01), got 0x%02x", ft)
	}
	serverPub, err := ParseDERPServerKey(payload)
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, nil, err
	}

	// 2. Send FrameClientInfo (0x02) encrypted with NaCl box.
	if err := WriteDERPClientInfo(conn, c.nodePriv, c.nodePub, serverPub, DERPClientInfo{
		Version:     DERPProtocolVersion,
		CanAckPings: true,
		AppName:     "xpf",
	}); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("tailscale derp write FrameClientInfo: %w", err)
	}

	// 3. Read FrameServerInfo (0x03) and authenticate server via NaCl box.
	ft, payload, err = ReadDERPFrame(br)
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("tailscale derp read FrameServerInfo: %w", err)
	}
	if ft != DERPFrameServerInfo {
		stopWatch()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("tailscale derp: expected FrameServerInfo (0x03), got 0x%02x", ft)
	}
	if _, err := OpenDERPServerInfo(payload, c.nodePriv, serverPub); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, nil, err
	}

	// 4. Mark home vs non-home via FrameNotePreferred (0x07).
	if err := WriteDERPNotePreferred(conn, preferred); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("tailscale derp write FrameNotePreferred: %w", err)
	}

	stopWatch()
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, nil, ctx.Err()
	}
	// Clear handshake deadline so idle DERP sessions live cleanly across keepalives.
	_ = conn.SetDeadline(time.Time{})
	return conn, br, nil
}

func (c *NetworkDERPClient) serveSession(conn net.Conn, br *bufio.Reader) time.Duration {
	return c.serveSessionForQueue(c.ctx, conn, br, c.sendQ, nil, 0)
}

func (c *NetworkDERPClient) serveSessionForQueue(
	parentCtx context.Context,
	conn net.Conn,
	br *bufio.Reader,
	sendQ *derpSendQueue,
	lastUsed *atomic.Int64,
	idleTimeout time.Duration,
) time.Duration {
	sessCtx, sessCancel := context.WithCancel(parentCtx)
	ctrlCh := make(chan derpCtrlFrame, 16)
	pongCh := make(chan [8]byte, 8)

	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		c.runWriterForQueue(sessCtx, conn, sendQ, ctrlCh, pongCh, lastUsed, idleTimeout)
	}()

	var restartDelay time.Duration
	for {
		ft, payload, err := ReadDERPFrame(br)
		if err != nil {
			break
		}
		switch ft {
		case DERPFrameRecvPacket:
			srcPub, pkt, err := ParseDERPRecvPacket(payload)
			if err != nil {
				continue
			}
			c.counters.rxPackets.Add(1)
			srcHex := srcPub.Hex()
			c.recvQ.EnqueueWithSender(netip.AddrPort{}, srcHex, pkt, true)
			if c.onPacket != nil {
				c.onPacket(srcHex, append([]byte(nil), pkt...))
			}
		case DERPFrameKeepAlive:
			c.counters.keepAlives.Add(1)
		case DERPFramePing:
			if len(payload) == 8 {
				echo := append([]byte(nil), payload...)
				select {
				case ctrlCh <- derpCtrlFrame{frameType: DERPFramePong, payload: echo}:
				default:
				}
			}
		case DERPFramePong:
			if len(payload) == 8 {
				var tok [8]byte
				copy(tok[:], payload)
				c.counters.pongsReceived.Add(1)
				select {
				case pongCh <- tok:
				default:
				}
			}
		case DERPFramePeerGone:
			c.counters.peerGoneEvents.Add(1)
		case DERPFramePeerPresent:
			c.counters.peerPresentCount.Add(1)
		case DERPFrameHealth:
			c.mu.Lock()
			c.lastHealth = SanitizeError(string(payload))
			c.mu.Unlock()
		case DERPFrameRestarting:
			if recIn, _, ok := ParseDERPRestarting(payload); ok {
				restartDelay = recIn
			}
			sessCancel()
			_ = conn.Close()
			writerWG.Wait()
			return restartDelay
		}
	}

	sessCancel()
	_ = conn.Close()
	writerWG.Wait()
	return restartDelay
}

func (c *NetworkDERPClient) runWriterForQueue(
	sessCtx context.Context,
	conn net.Conn,
	sendQ *derpSendQueue,
	ctrlCh <-chan derpCtrlFrame,
	pongCh <-chan [8]byte,
	lastUsed *atomic.Int64,
	idleTimeout time.Duration,
) {
	kaTicker := time.NewTicker(c.timing.keepAliveInterval)
	pingTicker := time.NewTicker(c.timing.pingInterval)
	defer kaTicker.Stop()
	defer pingTicker.Stop()

	var idleTicker *time.Ticker
	var idleCh <-chan time.Time
	if idleTimeout > 0 && lastUsed != nil {
		idleTicker = time.NewTicker(idleTimeout / 2)
		defer idleTicker.Stop()
		idleCh = idleTicker.C
	}

	writeTimeout := c.timing.dialTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultDERPDialTimeout
	}

	var (
		pingPending  bool
		pingToken    [8]byte
		pingWatchdog *time.Timer
		pingWatchCh  <-chan time.Time
	)
	stopWatchdog := func() {
		if pingWatchdog != nil {
			if !pingWatchdog.Stop() {
				select {
				case <-pingWatchdog.C:
				default:
				}
			}
		}
		pingWatchCh = nil
	}
	defer stopWatchdog()

	writeCtrl := func(cf derpCtrlFrame) error {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		return WriteDERPFrame(conn, cf.frameType, cf.payload)
	}

	const maxSendBatch = 16
	drainSendQ := func() error {
		for sent := 0; sent < maxSendBatch; sent++ {
			if sessCtx.Err() != nil {
				return sessCtx.Err()
			}
			// Always service high-priority control frames (Pong/KeepAlive) first.
			select {
			case cf := <-ctrlCh:
				if err := writeCtrl(cf); err != nil {
					return err
				}
				continue
			default:
			}
			item, ok := sendQ.pop()
			if !ok {
				return nil
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := WriteDERPSendPacket(conn, item.dst, item.payload); err != nil {
				return err
			}
			if lastUsed != nil {
				lastUsed.Store(time.Now().UnixNano())
			}
			c.counters.txPackets.Add(1)
		}
		if sendQ.depth() > 0 {
			select {
			case sendQ.notifyCh <- struct{}{}:
			default:
			}
		}
		return nil
	}

	// Drain initial queued items before entering select loop.
	if err := drainSendQ(); err != nil {
		_ = conn.Close()
		return
	}

	for {
		select {
		case <-sessCtx.Done():
			return
		case <-idleCh:
			if lastUsed != nil && time.Since(time.Unix(0, lastUsed.Load())) >= idleTimeout && sendQ.depth() == 0 {
				_ = conn.Close()
				return
			}
		case gotTok := <-pongCh:
			if pingPending && gotTok == pingToken {
				pingPending = false
				stopWatchdog()
			}
		case <-pingWatchCh:
			// Unanswered ping timed out -> tear down stale connection for reconnect.
			_ = conn.Close()
			return
		case cf := <-ctrlCh:
			if err := writeCtrl(cf); err != nil {
				_ = conn.Close()
				return
			}
		case <-sendQ.notifyCh:
			if err := drainSendQ(); err != nil {
				_ = conn.Close()
				return
			}
		case <-kaTicker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := WriteDERPKeepAlive(conn); err != nil {
				_ = conn.Close()
				return
			}
		case <-pingTicker.C:
			if pingPending {
				// Keep existing ping watchdog armed without resetting deadline.
				continue
			}
			var token [8]byte
			if _, err := rand.Read(token[:]); err != nil {
				continue
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := WriteDERPPing(conn, token); err != nil {
				_ = conn.Close()
				return
			}
			pingToken = token
			pingPending = true
			if pingWatchdog == nil {
				pingWatchdog = time.NewTimer(c.timing.pingTimeout)
			} else {
				stopWatchdog()
				pingWatchdog.Reset(c.timing.pingTimeout)
			}
			pingWatchCh = pingWatchdog.C
			c.counters.pingsSent.Add(1)
		}
	}
}
