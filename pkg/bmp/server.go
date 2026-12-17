package bmp

// Hardened RFC 7854 TCP BMP monitoring station.
//
// Security & operational hardening:
//   - Non-loopback listen addresses MUST declare a non-empty source allow-list
//     (enforced in Listen as defense-in-depth, with defensive slice cloning).
//   - Source addresses outside the allow-list are closed unread (Rejected++).
//   - Absolute pre-settle deadline (`connectTime + idle`) never extended by
//     non-settling or malformed frames, closing single-slot starvation.
//   - Bounded per-frame read deadline once any frame header/body starts so a
//     half-frame slowloris sender is dropped both pre- and post-settle.
//   - Immediate disconnect on TypeTermination or excessive consecutive parse errors.
//   - Bounded peer table (`maxPeers = 1024`) that evicts unbound peers in favor
//     of bound target peers and refuses unknown unbound peers on PeerDown.
//   - Provenance sorting runs outside `s.mu` so large tables never block dispatch.

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/forwarding"
)

const (
	maxPeers                  = 1024
	tickInterval              = 250 * time.Millisecond
	frameReadTimeout          = 10 * time.Second
	maxConsecutiveParseErrors = 32
)

// Publish hands a completed eligibility table and freshness state to the consumer.
type Publish func(table *forwarding.EligTable, state forwarding.EligState)

// Config configures one BMP monitoring station receiver.
type Config struct {
	Listen           string
	Table            string
	Settle           time.Duration
	Expiry           time.Duration
	Idle             time.Duration
	MaxRoutesPerPeer int
	Targets          map[netip.Addr]uint32
	Allow            []netip.Prefix
	Adopt            *Snapshot
	Publish          Publish
	Log              *slog.Logger
}

// PeerInfo describes one monitored BGP peer reported over the BMP feed.
type PeerInfo struct {
	Addr     netip.Addr `json:"addr"`
	AS       uint32     `json:"as"`
	Up       bool       `json:"up"`
	Since    time.Time  `json:"since"`
	Stale    bool       `json:"stale"`
	Bound    bool       `json:"bound"`
	Prefixes int        `json:"prefixes"`
	Bit      uint32     `json:"-"`
}

// Stats holds operational counters for one BMP receiver.
type Stats struct {
	Connects       uint64 `json:"connects"`
	Disconnects    uint64 `json:"disconnects"`
	Messages       uint64 `json:"messages"`
	Routes         uint64 `json:"routes"`
	RoutesDropped  uint64 `json:"routes_dropped"`
	PeerUps        uint64 `json:"peer_ups"`
	PeerDowns      uint64 `json:"peer_downs"`
	StatsReports   uint64 `json:"stats_reports"`
	Initiations    uint64 `json:"initiations"`
	Terminations   uint64 `json:"terminations"`
	PrePolicy      uint64 `json:"pre_policy"`
	PrePolicyEmpty uint64 `json:"pre_policy_empty"`
	Unbound        uint64 `json:"unbound"`
	ParseErrors    uint64 `json:"parse_errors"`
	Rejected       uint64 `json:"rejected"`
	IdleDrops      uint64 `json:"idle_drops"`
	PeersDropped   uint64 `json:"peers_dropped"`
	Connected      bool   `json:"connected"`
	LastError      string `json:"last_error,omitempty"`
	LastPeerAddr   string `json:"last_peer_addr,omitempty"`
	SysName        string `json:"sys_name,omitempty"`
	SysDescr       string `json:"sys_descr,omitempty"`
}

// StatusSnapshot is the operator-facing status returned by REST and CLI.
type StatusSnapshot struct {
	Configured  bool              `json:"configured"`
	Listen      string            `json:"listen,omitempty"`
	Table       string            `json:"table,omitempty"`
	State       string            `json:"state"`
	Stats       Stats             `json:"stats"`
	PrefixCount int               `json:"prefix_count"`
	Peers       []PeerInfo        `json:"peers,omitempty"`
	Targets     []string          `json:"targets,omitempty"`
	Allow       []string          `json:"allow,omitempty"`
	Provenance  []ProvenanceEntry `json:"provenance,omitempty"`
	Error       string            `json:"error,omitempty"`
}

// Server accepts BMP TCP feeds and drives one provenance Tracker.
type Server struct {
	cfg  Config
	ln   net.Listener
	log  *slog.Logger
	idle time.Duration

	// pubMu serializes snapshot + delivery so state updates never land out of order.
	pubMu sync.Mutex

	mu      sync.Mutex
	tracker *Tracker
	stats   Stats
	targets map[netip.Addr]uint32
	peers   map[netip.Addr]PeerInfo
	peerGen map[netip.Addr]uint64
	connGen uint64
	conn    net.Conn

	stop      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func isLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// Listen starts a BMP TCP listener. The caller must call Close.
func Listen(cfg Config) (*Server, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Table == "" {
		cfg.Table = forwarding.DefaultTable
	}
	if cfg.Settle <= 0 {
		cfg.Settle = DefaultSettle
	}
	if cfg.Expiry <= 0 {
		cfg.Expiry = DefaultExpiry
	}
	// Defense-in-depth: fail closed if binding non-loopback with no allow-list.
	if len(cfg.Allow) == 0 && !isLoopbackListen(cfg.Listen) {
		return nil, fmt.Errorf("bmp: non-loopback listen address %q requires a non-empty Allow prefix list", cfg.Listen)
	}
	cfg.Allow = append([]netip.Prefix(nil), cfg.Allow...)

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	idle := cfg.Idle
	if idle <= 0 {
		idle = 3 * cfg.Settle
		if idle < time.Minute {
			idle = time.Minute
		}
	}
	if floor := cfg.Settle + 2*tickInterval; idle < floor {
		idle = floor
	}
	targets := copyTargets(cfg.Targets)
	s := &Server{
		cfg:     cfg,
		ln:      ln,
		log:     cfg.Log,
		idle:    idle,
		tracker: NewTracker(cfg.Settle, cfg.Expiry, cfg.MaxRoutesPerPeer),
		stop:    make(chan struct{}),
		targets: targets,
		peers:   make(map[netip.Addr]PeerInfo),
		peerGen: make(map[netip.Addr]uint64),
	}
	// Only adopt a snapshot from the SAME routing table, clearing any bits whose
	// target assignment changed so reused bits can never alias.
	if cfg.Adopt != nil && cfg.Adopt.Table != nil &&
		cfg.Adopt.State != forwarding.EligExpired &&
		(cfg.Adopt.TableName == "" || cfg.Adopt.TableName == cfg.Table) {
		adopted := cfg.Adopt.Table
		if len(cfg.Adopt.Targets) > 0 {
			var removed uint32
			for a, b := range cfg.Adopt.Targets {
				if targets[a] != b {
					removed |= b
				}
			}
			if removed != 0 {
				adopted = adopted.ClearBits(removed)
			}
		}
		staleSince := cfg.Adopt.StaleSince
		if staleSince.IsZero() && cfg.Adopt.State == forwarding.EligFresh {
			staleSince = time.Now()
		}
		s.tracker.AdoptWithStaleSince(adopted, cfg.Adopt.CompletedAt, staleSince)
	}
	s.wg.Add(2)
	go s.accept()
	go s.tick()
	return s, nil
}

// Addr returns the bound listen address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Table returns the routing table name served by this receiver.
func (s *Server) Table() string { return s.cfg.Table }

// Allow returns a copy of the configured source prefix allow-list.
func (s *Server) Allow() []netip.Prefix {
	return append([]netip.Prefix(nil), s.cfg.Allow...)
}

// Snapshot returns the currently published table, routing table name, target
// bit assignments, and completion time for safe Adopt across restarts.
func (s *Server) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.tracker.Snapshot()
	snap.TableName = s.cfg.Table
	snap.Targets = copyTargets(s.targets)
	return snap
}

// State returns the current eligibility freshness state.
func (s *Server) State() forwarding.EligState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tracker.State()
}

// Stats returns a snapshot of operational counters.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.RoutesDropped = s.tracker.RoutesDropped()
	return st
}

// Targets returns a copy of the current peer->bit target bindings.
func (s *Server) Targets() map[netip.Addr]uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return copyTargets(s.targets)
}

// SetTargets updates the peer->bit map. Removed bits are cleared immediately
// in both the tracker and the published table (and republished right away);
// newly bound bits trigger a reconnect so the sender re-dumps their Adj-RIB-In.
func (s *Server) SetTargets(bits map[netip.Addr]uint32) {
	s.mu.Lock()
	removed, added := uint32(0), false
	for a, b := range s.targets {
		if bits[a] != b {
			removed |= b
		}
	}
	for a, b := range bits {
		if s.targets[a] != b {
			added = true
			break
		}
	}
	s.targets = copyTargets(bits)
	pubChanged := s.tracker.Retarget(removed, time.Now())
	c := s.conn
	s.mu.Unlock()

	if pubChanged {
		s.publish()
	}
	if added && c != nil {
		s.log.Info("bmp: forwarding bindings changed, reconnecting feed for full dump",
			"table", s.cfg.Table)
		_ = c.Close()
	}
}

// Peers returns sorted peer session states.
func (s *Server) Peers() []PeerInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peersLocked()
}

func (s *Server) peersLocked() []PeerInfo {
	out := make([]PeerInfo, 0, len(s.peers))
	for _, p := range s.peers {
		p.Stale = !s.stats.Connected || s.peerGen[p.Addr] != s.connGen
		p.Bit = s.targets[p.Addr]
		p.Bound = p.Bit != 0
		p.Prefixes = s.tracker.PeerPrefixCount(p.Bit)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.Less(out[j].Addr) })
	return out
}

// Provenance returns up to limit prefix->peers records from the live table.
// Sorting and string formatting run outside s.mu to avoid blocking dispatch.
func (s *Server) Provenance(limit int) []ProvenanceEntry {
	s.mu.Lock()
	rows := s.tracker.snapshotProvenanceRows()
	bitToAddr := make(map[uint32]netip.Addr, len(s.targets))
	for a, b := range s.targets {
		bitToAddr[b] = a
	}
	s.mu.Unlock()
	return formatProvenanceRows(rows, bitToAddr, limit)
}

// Status returns the complete operator status snapshot (optionally including provenance).
func (s *Server) Status(includeProvenance bool, provenanceLimit int) StatusSnapshot {
	s.mu.Lock()
	st := s.stats
	st.RoutesDropped = s.tracker.RoutesDropped()
	out := StatusSnapshot{
		Configured:  true,
		Listen:      s.ln.Addr().String(),
		Table:       s.cfg.Table,
		State:       s.tracker.State().String(),
		Stats:       st,
		PrefixCount: s.tracker.PrefixCount(),
		Peers:       s.peersLocked(),
	}
	for _, p := range s.cfg.Allow {
		out.Allow = append(out.Allow, p.String())
	}
	addrs := make([]netip.Addr, 0, len(s.targets))
	for a := range s.targets {
		addrs = append(addrs, a)
	}
	var rows []rawProvenanceRow
	var bitToAddr map[uint32]netip.Addr
	if includeProvenance {
		rows = s.tracker.snapshotProvenanceRows()
		bitToAddr = make(map[uint32]netip.Addr, len(s.targets))
		for a, b := range s.targets {
			bitToAddr[b] = a
		}
	}
	s.mu.Unlock()

	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	for _, a := range addrs {
		out.Targets = append(out.Targets, a.String())
	}
	if includeProvenance {
		out.Provenance = formatProvenanceRows(rows, bitToAddr, provenanceLimit)
	}
	return out
}

// CancelNonBlocking initiates non-blocking shutdown (Tier 0): closes the
// listener and any live connection immediately without waiting for goroutines.
func (s *Server) CancelNonBlocking() {
	s.closeOnce.Do(func() {
		close(s.stop)
		_ = s.ln.Close()
	})
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

// Close shuts down the listener, closes any live connection, and joins workers.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.stop)
		err = s.ln.Close()
	})
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.stop:
				return
			default:
			}
			s.log.Warn("bmp: accept error", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.allowed(c.RemoteAddr()) {
			s.mu.Lock()
			s.stats.Rejected++
			s.mu.Unlock()
			s.log.Warn("bmp: rejected connection outside allow-list",
				"from", c.RemoteAddr(), "table", s.cfg.Table)
			_ = c.Close()
			continue
		}
		s.serve(c)
	}
}

func (s *Server) allowed(ra net.Addr) bool {
	if len(s.cfg.Allow) == 0 {
		return true
	}
	ap, ok := ra.(*net.TCPAddr)
	if !ok {
		return false
	}
	a, ok := netip.AddrFromSlice(ap.IP)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, p := range s.cfg.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	now := time.Now()
	s.mu.Lock()
	s.connGen++
	s.stats.Connects++
	s.stats.Connected = true
	s.stats.LastError = ""
	s.tracker.Connected(now)
	s.conn = c
	s.mu.Unlock()

	err := s.readLoop(c, now)

	s.mu.Lock()
	s.conn = nil
	s.stats.Disconnects++
	s.stats.Connected = false
	if err != nil && !errors.Is(err, io.EOF) {
		s.stats.LastError = err.Error()
	}
	// Prune unbound downed peers on disconnect so transient peers cannot hold slots.
	for a, p := range s.peers {
		if !p.Up && s.targets[a] == 0 {
			delete(s.peers, a)
			delete(s.peerGen, a)
		}
	}
	s.tracker.Disconnected(time.Now())
	s.mu.Unlock()
	s.publish()
}

func (s *Server) readLoop(c net.Conn, connectTime time.Time) error {
	var hdr [CommonHeaderLen]byte
	// Absolute pre-settle deadline: non-settling or malformed frames can NEVER
	// extend this deadline and starve the single connection slot.
	preSettleDeadline := connectTime.Add(s.idle)
	settled := false
	consecParseErrs := 0

	for {
		select {
		case <-s.stop:
			return nil
		default:
		}
		if !settled {
			if err := c.SetReadDeadline(preSettleDeadline); err != nil {
				return err
			}
		} else {
			if err := c.SetReadDeadline(time.Time{}); err != nil {
				return err
			}
		}

		// Read the first header byte without a tight frame deadline post-settle
		// (a quiet settled table may legitimately send nothing for hours).
		n1, err := c.Read(hdr[:1])
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() || n1 != 0 {
				return err
			}
			s.mu.Lock()
			fresh := s.tracker.State() == forwarding.EligFresh
			if !fresh {
				s.stats.IdleDrops++
			}
			s.mu.Unlock()
			if !fresh {
				return fmt.Errorf("no complete BMP view within %v", s.idle)
			}
			settled = true
			continue
		}

		// Once byte 0 of a frame arrives, enforce a bounded per-frame deadline
		// for the remaining header and body (kills slowloris byte-dripping both
		// pre- and post-settle!).
		frameDeadline := time.Now().Add(frameReadTimeout)
		if !settled && preSettleDeadline.Before(frameDeadline) {
			frameDeadline = preSettleDeadline
		}
		if err := c.SetReadDeadline(frameDeadline); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, hdr[1:]); err != nil {
			return err
		}

		h, err := ParseHeader(hdr[:])
		if err != nil {
			s.mu.Lock()
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
			s.mu.Unlock()
			return err
		}
		body := make([]byte, int(h.Length)-CommonHeaderLen)
		if _, err := io.ReadFull(c, body); err != nil {
			return err
		}

		terminate, parseErr := s.dispatch(h, body)
		if terminate {
			return io.EOF
		}
		if parseErr {
			consecParseErrs++
			if consecParseErrs >= maxConsecutiveParseErrors {
				return fmt.Errorf("bmp: %d consecutive parse errors; closing feed", consecParseErrs)
			}
		} else {
			consecParseErrs = 0
		}

		if !settled {
			s.mu.Lock()
			settled = s.tracker.State() == forwarding.EligFresh
			s.mu.Unlock()
			if !settled && time.Now().After(preSettleDeadline) {
				s.mu.Lock()
				s.stats.IdleDrops++
				s.mu.Unlock()
				return fmt.Errorf("no complete BMP view within %v", s.idle)
			}
		}
	}
}

func (s *Server) dispatch(h Header, body []byte) (terminate bool, parseErr bool) {
	return s.dispatchAt(h, body, time.Now())
}

func (s *Server) dispatchAt(h Header, body []byte, now time.Time) (terminate bool, parseErr bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Messages++

	switch h.Type {
	case TypeInitiation:
		s.stats.Initiations++
		if im, err := ParseInitiation(body); err == nil {
			if im.SysName != "" {
				s.stats.SysName = im.SysName
			}
			if im.SysDescr != "" {
				s.stats.SysDescr = im.SysDescr
			}
			return false, false
		} else {
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
			return false, true
		}
	case TypeTermination:
		s.stats.Terminations++
		if _, err := ParseTermination(body); err != nil {
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
		}
		return true, false
	}

	pp, err := ParsePerPeer(body)
	if err != nil {
		s.stats.ParseErrors++
		s.stats.LastError = err.Error()
		return false, true
	}
	s.stats.LastPeerAddr = pp.Address.String()
	bit := s.targets[pp.Address]

	switch h.Type {
	case TypeRouteMirroring:
		if err := validateTLVs(body[PerPeerHeaderLen:]); err != nil {
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
			return false, true
		}
		return false, false
	case TypeStatistics:
		s.stats.StatsReports++
		if _, err := ParseStatsReport(body[PerPeerHeaderLen:]); err != nil {
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
			return false, true
		}
		// Never extend settle/dirty timers on statistics noise.
		return false, false
	case TypePeerUp:
		if _, err := ParsePeerUp(body[PerPeerHeaderLen:], pp.IPv6); err != nil {
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
			return false, true
		}
		s.stats.PeerUps++
		s.setPeerLocked(pp.Address, pp.AS, true, now)
		s.tracker.PeerUpBit(bit, now)
		return false, false
	case TypePeerDown:
		if _, err := ParsePeerDown(body[PerPeerHeaderLen:]); err != nil {
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
			return false, true
		}
		s.stats.PeerDowns++
		// Do not insert unknown unbound peers on PeerDown (prevents peer-table DoS).
		if _, exists := s.peers[pp.Address]; exists || bit != 0 {
			s.setPeerLocked(pp.Address, pp.AS, false, now)
		}
		if bit == 0 {
			s.stats.Unbound++
			return false, false
		}
		s.tracker.PeerDown(bit, now)
		return false, false
	case TypeRouteMonitoring:
		res, err := ParseRouteMonitoringDetailed(body[PerPeerHeaderLen:])
		if err != nil {
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
			return false, true
		}
		if !pp.PostPolicy {
			if len(res.Routes) > 0 {
				s.stats.PrePolicy++
			} else if res.EndOfRIB {
				s.stats.PrePolicyEmpty++
			}
			// Never reset initial-dump settle on ignored pre-policy noise (#20044).
			return false, false
		}
		if bit == 0 {
			s.stats.Unbound++
			// Never reset initial-dump settle on ignored unbound-peer noise (#20044).
			return false, false
		}
		for _, ch := range res.Routes {
			s.stats.Routes++
			s.tracker.Route(ch.Prefix, bit, ch.Withdraw, now)
		}
		if res.EndOfRIB {
			// Explicit RFC 4724 End-of-RIB for a supported unicast family (#20044, #20647).
			s.tracker.EndOfRIB(bit, now)
		}
		return false, false
	}
	return false, false
}

func (s *Server) setPeerLocked(a netip.Addr, asn uint32, up bool, now time.Time) {
	if p, ok := s.peers[a]; ok {
		prevGen := s.peerGen[a]
		s.peerGen[a] = s.connGen
		if prevGen == s.connGen && p.Up == up {
			if asn != 0 && p.AS != asn {
				p.AS = asn
				s.peers[a] = p
			}
			return
		}
		if asn == 0 {
			asn = p.AS
		}
		s.peers[a] = PeerInfo{Addr: a, AS: asn, Up: up, Since: now}
		return
	}
	if len(s.peers) >= maxPeers {
		// Evict an unbound peer in favor of a bound target peer so unbound
		// noise cannot starve observability of real forwarding targets.
		if s.targets[a] != 0 {
			evicted := false
			for ua, upInfo := range s.peers {
				if s.targets[ua] == 0 && !upInfo.Up {
					delete(s.peers, ua)
					delete(s.peerGen, ua)
					evicted = true
					break
				}
			}
			if !evicted {
				for ua := range s.peers {
					if s.targets[ua] == 0 {
						delete(s.peers, ua)
						delete(s.peerGen, ua)
						evicted = true
						break
					}
				}
			}
			if !evicted {
				s.stats.PeersDropped++
				return
			}
		} else {
			s.stats.PeersDropped++
			return
		}
	}
	s.peerGen[a] = s.connGen
	s.peers[a] = PeerInfo{Addr: a, AS: asn, Up: up, Since: now}
}

func (s *Server) tick() {
	defer s.wg.Done()
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.mu.Lock()
			wasBuilding := s.tracker.Building()
			changed := s.tracker.Tick(time.Now())
			if wasBuilding && !s.tracker.Building() && s.tracker.State() == forwarding.EligFresh {
				// Replacement dump settled on the current connection: retire
				// any prior-generation peers omitted by the new sender (#19650).
				for a := range s.peers {
					if s.peerGen[a] != s.connGen {
						delete(s.peers, a)
						delete(s.peerGen, a)
					}
				}
			}
			s.mu.Unlock()
			if changed {
				s.publish()
			}
		}
	}
}

func (s *Server) publish() {
	if s.cfg.Publish == nil {
		return
	}
	select {
	case <-s.stop:
		return
	default:
	}
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	select {
	case <-s.stop:
		return
	default:
	}
	s.mu.Lock()
	tab, state := s.tracker.Table(), s.tracker.State()
	s.mu.Unlock()
	s.cfg.Publish(tab, state)
}

func copyTargets(in map[netip.Addr]uint32) map[netip.Addr]uint32 {
	out := make(map[netip.Addr]uint32, len(in))
	for a, b := range in {
		out[a.Unmap()] = b
	}
	return out
}
