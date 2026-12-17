package flowexport

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/logging"
)

const (
	defaultNATLogDialRetryBase = 1 * time.Second
	defaultNATLogDialRetryMax  = 30 * time.Second
)

// NATCollectorTarget identifies one IPFIX or syslog destination for RFC 8158
// NAT attribution export together with its optional local source-address bind
// and (for syslog) minimum severity selector (#20142).
type NATCollectorTarget struct {
	Address       string
	SourceAddress string
	MinSeverity   int
}

func (t NATCollectorTarget) key() string {
	return t.Address + "\x00" + t.SourceAddress
}

// NATAttributionExporter asynchronously exports RFC 8158 CGNAT block lifecycle
// and quota events over IPFIX (UDP, Path-MTU chunked) and RFC 5424 syslog
// (`npblock` SD-ID) via a bounded non-blocking channel so dataplane draining
// never stalls on collector I/O (#19581).
type NATAttributionExporter struct {
	mu               sync.RWMutex
	hostname         string
	obsDomainID      uint32
	ipfixTargets     []NATCollectorTarget
	syslogTargets    []NATCollectorTarget
	ipfixConns       []net.Conn
	syslogConns      []net.Conn
	syslogConnMinSev []int
	ipfixByAddr      map[string]net.Conn
	syslogByAddr     map[string]net.Conn
	syslogHook       func(string)
	dialGen          uint64
	dialInFlight     bool
	closed           bool
	nextRetryAt      time.Time
	retryBackoff     time.Duration
	retryBase        time.Duration
	retryMax         time.Duration
	dialFn           func(network, address string, timeout time.Duration) (net.Conn, error)
	nowFn            func() time.Time
	lastTemplate     time.Time
	seq              atomic.Uint32
	// sendMu serializes IPFIX template decisions, sequence reservation, and
	// ordered template/data writes across concurrent Run() and FlushBatch()
	// callers without holding e.mu across network writes or serializing syslog
	// (#20728). Lock order: sendMu -> e.mu.
	sendMu sync.Mutex

	// admitMu + admitClosed atomically retire Enqueue admission before Run's
	// final drain so an in-flight drain arriving after cancellation is either
	// flushed before Run exits or rejected and counted in dropped (#20736).
	admitMu     sync.RWMutex
	admitClosed bool

	eventsCh chan NATAttributionEvent
	stopOnce sync.Once
	doneCh   chan struct{}

	sentIPFIX        atomic.Uint64
	sentSyslog       atomic.Uint64
	dropped          atomic.Uint64
	sendFailed       atomic.Uint64
	dialFailed       atomic.Uint64
	dataplaneEmitted atomic.Uint64
	dataplaneDropped atomic.Uint64
}

// NATAttributionStats snapshots exporter counters for Prometheus / CLI.
type NATAttributionStats struct {
	SentIPFIX        uint64
	SentSyslog       uint64
	Dropped          uint64
	SendFailed       uint64
	DialFailed       uint64
	DataplaneEmitted uint64
	DataplaneDropped uint64
}

// NewNATAttributionExporter creates a bounded non-blocking RFC 8158 exporter.
func NewNATAttributionExporter(hostname string, obsDomainID uint32, queueSize int) *NATAttributionExporter {
	if obsDomainID == 0 {
		obsDomainID = NATLogDefaultObservationDomainID
	}
	if queueSize <= 0 {
		queueSize = 4096
	}
	return &NATAttributionExporter{
		hostname:     hostname,
		obsDomainID:  obsDomainID,
		ipfixByAddr:  make(map[string]net.Conn),
		syslogByAddr: make(map[string]net.Conn),
		retryBase:    defaultNATLogDialRetryBase,
		retryMax:     defaultNATLogDialRetryMax,
		eventsCh:     make(chan NATAttributionEvent, queueSize),
		doneCh:       make(chan struct{}),
	}
}

func (e *NATAttributionExporter) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func (e *NATAttributionExporter) dial(network, address string, timeout time.Duration) (net.Conn, error) {
	e.mu.RLock()
	fn := e.dialFn
	e.mu.RUnlock()
	if fn != nil {
		return fn(network, address, timeout)
	}
	return net.DialTimeout(network, address, timeout)
}

func (e *NATAttributionExporter) dialTarget(target NATCollectorTarget, timeout time.Duration) (net.Conn, error) {
	if target.SourceAddress == "" {
		return e.dial("udp", target.Address, timeout)
	}
	// #20142: honor explicit per-collector/family/host source-address binding
	// with context-bounded DNS resolution and fail closed on invalid/non-local
	// sources rather than silently falling back to an OS-picked source IP
	// (matching transport.go dialCollector).
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	laddr, err := resolveUDPAddrContext(ctx, "udp", net.JoinHostPort(target.SourceAddress, "0"))
	if err != nil {
		return nil, fmt.Errorf("resolve collector %s source-address %s: %w", target.Address, target.SourceAddress, err)
	}
	raddr, err := resolveUDPAddrContext(ctx, "udp", target.Address)
	if err != nil {
		return nil, fmt.Errorf("resolve collector %s: %w", target.Address, err)
	}
	return dialUDPResolvedContext(ctx, "udp", laddr, raddr)
}

func (e *NATAttributionExporter) retryBoundsLocked() (time.Duration, time.Duration) {
	base := e.retryBase
	if base <= 0 {
		base = defaultNATLogDialRetryBase
	}
	maxD := e.retryMax
	if maxD < base {
		maxD = defaultNATLogDialRetryMax
		if maxD < base {
			maxD = base
		}
	}
	return base, maxD
}

func (e *NATAttributionExporter) missingCollectorsLocked() (missingIPFIX, missingSyslog []NATCollectorTarget) {
	for _, t := range e.ipfixTargets {
		if e.ipfixByAddr[t.key()] == nil {
			missingIPFIX = append(missingIPFIX, t)
		}
	}
	for _, t := range e.syslogTargets {
		if e.syslogByAddr[t.key()] == nil {
			missingSyslog = append(missingSyslog, t)
		}
	}
	return missingIPFIX, missingSyslog
}

func (e *NATAttributionExporter) rebuildConnSlicesLocked() {
	if len(e.ipfixByAddr) == 0 {
		e.ipfixConns = nil
	} else {
		conns := make([]net.Conn, 0, len(e.ipfixByAddr))
		for _, t := range e.ipfixTargets {
			if c := e.ipfixByAddr[t.key()]; c != nil {
				conns = append(conns, c)
			}
		}
		e.ipfixConns = conns
	}
	if len(e.syslogByAddr) == 0 {
		e.syslogConns = nil
		e.syslogConnMinSev = nil
	} else {
		conns := make([]net.Conn, 0, len(e.syslogByAddr))
		minSevs := make([]int, 0, len(e.syslogByAddr))
		for _, t := range e.syslogTargets {
			if c := e.syslogByAddr[t.key()]; c != nil {
				conns = append(conns, c)
				minSevs = append(minSevs, t.MinSeverity)
			}
		}
		e.syslogConns = conns
		e.syslogConnMinSev = minSevs
	}
}

func pruneRemovedConnsLocked(conns map[string]net.Conn, keep []NATCollectorTarget) {
	if len(conns) == 0 {
		return
	}
	keepSet := make(map[string]struct{}, len(keep))
	for _, t := range keep {
		keepSet[t.key()] = struct{}{}
	}
	for k, c := range conns {
		if _, ok := keepSet[k]; !ok {
			if c != nil {
				_ = c.Close()
			}
			delete(conns, k)
		}
	}
}

// SetHostname updates the RFC 5424 HOSTNAME header field used for subsequent
// syslog attribution records without resetting IPFIX sequence state, queued
// events, or unchanged collector sockets (#19873).
func (e *NATAttributionExporter) SetHostname(hostname string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.hostname = hostname
	e.mu.Unlock()
}

// SetSyslogHook registers an optional in-process callback invoked with each
// formatted RFC 5424 `npblock` line (used by tests and explicit diagnostics).
func (e *NATAttributionExporter) SetSyslogHook(fn func(string)) {
	e.mu.Lock()
	e.syslogHook = fn
	e.mu.Unlock()
}

func addrsToTargets(addrs []string) []NATCollectorTarget {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]NATCollectorTarget, 0, len(addrs))
	for _, a := range addrs {
		if a != "" {
			out = append(out, NATCollectorTarget{Address: a})
		}
	}
	return out
}

func normalizeCollectorTargets(targets []NATCollectorTarget, isSyslog bool) []NATCollectorTarget {
	if len(targets) == 0 {
		return nil
	}
	out := make([]NATCollectorTarget, 0, len(targets))
	for _, t := range targets {
		if t.Address == "" {
			continue
		}
		if !isSyslog {
			t.MinSeverity = 0
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		if out[i].SourceAddress != out[j].SourceAddress {
			return out[i].SourceAddress < out[j].SourceAddress
		}
		return out[i].MinSeverity < out[j].MinSeverity
	})
	dedup := out[:0]
	for _, t := range out {
		if len(dedup) > 0 && dedup[len(dedup)-1].Address == t.Address && dedup[len(dedup)-1].SourceAddress == t.SourceAddress {
			// Keep the more permissive threshold when the same destination +
			// source appears twice (e.g. 0 = send-all beats any stricter level).
			if isSyslog && logging.MoreRestrictiveMinSeverity(dedup[len(dedup)-1].MinSeverity, t.MinSeverity) == dedup[len(dedup)-1].MinSeverity {
				dedup[len(dedup)-1].MinSeverity = t.MinSeverity
			}
			continue
		}
		dedup = append(dedup, t)
	}
	return dedup
}

// SetCollectors updates IPFIX and syslog UDP targets with default OS-selected
// source addresses and no syslog severity filtering.
func (e *NATAttributionExporter) SetCollectors(ipfixAddrs, syslogAddrs []string) {
	e.SetCollectorTargets(addrsToTargets(ipfixAddrs), addrsToTargets(syslogAddrs))
}

// SetCollectorTargets updates IPFIX and syslog UDP targets together with their
// source-address bindings and per-host syslog severity selectors (#20142).
// Diffs target sets before closing/re-dialing and performs UDP socket setup
// asynchronously so unrelated config commits never re-dial or stall (Seat 2 #13).
// When the normalized lists are unchanged but one or more configured collectors
// still lack a live socket after a prior dial failure, it retries dialing the
// missing targets (#20170).
func (e *NATAttributionExporter) SetCollectorTargets(ipfixTargets, syslogTargets []NATCollectorTarget) {
	normIPFIX := normalizeCollectorTargets(ipfixTargets, false)
	normSyslog := normalizeCollectorTargets(syslogTargets, true)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	if slices.Equal(e.ipfixTargets, normIPFIX) && slices.Equal(e.syslogTargets, normSyslog) {
		missingIPFIX, missingSyslog := e.missingCollectorsLocked()
		if (len(missingIPFIX) == 0 && len(missingSyslog) == 0) || e.dialInFlight {
			e.mu.Unlock()
			return
		}
		e.nextRetryAt = time.Time{}
		e.dialInFlight = true
		gen := e.dialGen
		e.mu.Unlock()
		go e.dialMissingCollectors(gen, missingIPFIX, missingSyslog)
		return
	}
	e.ipfixTargets = normIPFIX
	e.syslogTargets = normSyslog
	e.dialGen++
	gen := e.dialGen
	e.retryBackoff = 0
	e.nextRetryAt = time.Time{}
	if len(normIPFIX) == 0 && len(normSyslog) == 0 {
		e.dialInFlight = false
		e.closeConnsLocked()
		e.mu.Unlock()
		return
	}
	pruneRemovedConnsLocked(e.ipfixByAddr, normIPFIX)
	pruneRemovedConnsLocked(e.syslogByAddr, normSyslog)
	e.rebuildConnSlicesLocked()
	missingIPFIX, missingSyslog := e.missingCollectorsLocked()
	if len(missingIPFIX) == 0 && len(missingSyslog) == 0 {
		e.dialInFlight = false
		e.mu.Unlock()
		return
	}
	e.dialInFlight = true
	e.mu.Unlock()

	// Dial UDP sockets asynchronously so callers never stall on DNS/network.
	go e.dialMissingCollectors(gen, missingIPFIX, missingSyslog)
}

// SetCollectorsSync synchronously updates UDP collectors (useful for unit tests
// that assert immediate delivery after SetCollectors).
func (e *NATAttributionExporter) SetCollectorsSync(ipfixAddrs, syslogAddrs []string) {
	e.SetCollectorTargetsSync(addrsToTargets(ipfixAddrs), addrsToTargets(syslogAddrs))
}

// SetCollectorTargetsSync synchronously updates source-bound/filtered UDP
// collectors (#20142).
func (e *NATAttributionExporter) SetCollectorTargetsSync(ipfixTargets, syslogTargets []NATCollectorTarget) {
	normIPFIX := normalizeCollectorTargets(ipfixTargets, false)
	normSyslog := normalizeCollectorTargets(syslogTargets, true)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.ipfixTargets = normIPFIX
	e.syslogTargets = normSyslog
	e.dialGen++
	gen := e.dialGen
	e.retryBackoff = 0
	e.nextRetryAt = time.Time{}
	e.closeConnsLocked()
	e.dialInFlight = true
	e.mu.Unlock()

	e.dialMissingCollectors(gen, normIPFIX, normSyslog)
}

func (e *NATAttributionExporter) dialMissingCollectors(gen uint64, ipfixTargets, syslogTargets []NATCollectorTarget) {
	dialedIPFIX := make(map[string]net.Conn, len(ipfixTargets))
	dialedSyslog := make(map[string]net.Conn, len(syslogTargets))
	anyFailed := false
	for _, t := range ipfixTargets {
		c, err := e.dialTarget(t, 2*time.Second)
		if err != nil {
			anyFailed = true
			count := e.dialFailed.Add(1)
			slog.Warn("flowexport: NAT attribution collector dial failed",
				"protocol", "ipfix", "addr", t.Address, "source", t.SourceAddress, "err", err, "dial_failed", count)
			continue
		}
		dialedIPFIX[t.key()] = c
	}
	for _, t := range syslogTargets {
		c, err := e.dialTarget(t, 2*time.Second)
		if err != nil {
			anyFailed = true
			count := e.dialFailed.Add(1)
			slog.Warn("flowexport: NAT attribution collector dial failed",
				"protocol", "syslog", "addr", t.Address, "source", t.SourceAddress, "err", err, "dial_failed", count)
			continue
		}
		dialedSyslog[t.key()] = c
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dialGen != gen || e.closed {
		// Superseded by a newer SetCollectors/Close call; close freshly dialed sockets.
		for _, c := range dialedIPFIX {
			_ = c.Close()
		}
		for _, c := range dialedSyslog {
			_ = c.Close()
		}
		return
	}
	e.dialInFlight = false
	if e.ipfixByAddr == nil {
		e.ipfixByAddr = make(map[string]net.Conn, len(dialedIPFIX))
	}
	if e.syslogByAddr == nil {
		e.syslogByAddr = make(map[string]net.Conn, len(dialedSyslog))
	}
	for addr, c := range dialedIPFIX {
		if prev := e.ipfixByAddr[addr]; prev != nil {
			_ = prev.Close()
		}
		e.ipfixByAddr[addr] = c
	}
	for addr, c := range dialedSyslog {
		if prev := e.syslogByAddr[addr]; prev != nil {
			_ = prev.Close()
		}
		e.syslogByAddr[addr] = c
	}
	e.rebuildConnSlicesLocked()
	if len(dialedIPFIX) > 0 {
		e.lastTemplate = time.Time{}
	}
	missingIPFIX, missingSyslog := e.missingCollectorsLocked()
	if anyFailed || len(missingIPFIX) > 0 || len(missingSyslog) > 0 {
		base, maxD := e.retryBoundsLocked()
		if e.retryBackoff <= 0 {
			e.retryBackoff = base
		} else {
			e.retryBackoff *= 2
			if e.retryBackoff > maxD {
				e.retryBackoff = maxD
			}
		}
		e.nextRetryAt = e.now().Add(e.retryBackoff)
	} else {
		e.retryBackoff = 0
		e.nextRetryAt = time.Time{}
	}
}

func (e *NATAttributionExporter) maybeScheduleRedial() {
	e.mu.Lock()
	if e.closed || e.dialInFlight {
		e.mu.Unlock()
		return
	}
	missingIPFIX, missingSyslog := e.missingCollectorsLocked()
	if len(missingIPFIX) == 0 && len(missingSyslog) == 0 {
		e.mu.Unlock()
		return
	}
	if !e.nextRetryAt.IsZero() && e.now().Before(e.nextRetryAt) {
		e.mu.Unlock()
		return
	}
	e.dialInFlight = true
	gen := e.dialGen
	e.mu.Unlock()

	go e.dialMissingCollectors(gen, missingIPFIX, missingSyslog)
}

// HasCollectors reports whether any IPFIX or syslog collector is configured.
func (e *NATAttributionExporter) HasCollectors() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.ipfixTargets) > 0 || len(e.syslogTargets) > 0 || e.syslogHook != nil
}

func (e *NATAttributionExporter) closeConnsLocked() {
	for addr, c := range e.ipfixByAddr {
		if c != nil {
			_ = c.Close()
		}
		delete(e.ipfixByAddr, addr)
	}
	for addr, c := range e.syslogByAddr {
		if c != nil {
			_ = c.Close()
		}
		delete(e.syslogByAddr, addr)
	}
	e.ipfixConns = nil
	e.syslogConns = nil
	e.syslogConnMinSev = nil
}

// Enqueue submits an event without blocking. Drops and increments Dropped if
// the bounded queue is full or admission has been retired by shutdown (#20736).
func (e *NATAttributionExporter) Enqueue(ev NATAttributionEvent) bool {
	e.admitMu.RLock()
	if e.admitClosed {
		e.admitMu.RUnlock()
		e.dropped.Add(1)
		return false
	}
	select {
	case e.eventsCh <- ev:
		e.admitMu.RUnlock()
		return true
	default:
		e.admitMu.RUnlock()
		e.dropped.Add(1)
		return false
	}
}

// Done returns a channel that is closed after Run finishes draining queued
// events and closing collector sockets (#20417).
func (e *NATAttributionExporter) Done() <-chan struct{} {
	if e == nil {
		return nil
	}
	return e.doneCh
}

// Run drains queued events in batches and delivers them to configured IPFIX and
// syslog sinks until ctx is cancelled.
func (e *NATAttributionExporter) Run(ctx context.Context) {
	defer e.stopOnce.Do(func() { close(e.doneCh) })
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	batch := make([]NATAttributionEvent, 0, 64)
	flush := func(allowRedial bool) {
		if len(batch) == 0 {
			return
		}
		e.flushBatch(batch, allowRedial)
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			// Atomically close admission BEFORE the final drain so every
			// already-admitted event is flushed and every post-retirement
			// Enqueue is rejected and counted in dropped (#20736).
			e.admitMu.Lock()
			e.admitClosed = true
			e.admitMu.Unlock()
			for {
				select {
				case ev := <-e.eventsCh:
					batch = append(batch, ev)
					if len(batch) >= 64 {
						flush(false)
					}
				default:
					flush(false)
					e.mu.Lock()
					e.closed = true
					e.dialGen++
					e.dialInFlight = false
					e.closeConnsLocked()
					e.mu.Unlock()
					return
				}
			}
		case ev := <-e.eventsCh:
			batch = append(batch, ev)
			if len(batch) >= 64 {
				flush(true)
			}
		case <-ticker.C:
			e.maybeScheduleRedial()
			flush(true)
		}
	}
}

// Close releases any open IPFIX and syslog UDP collector connections. Safe to
// call even if Run was never started (#19581).
func (e *NATAttributionExporter) Close() {
	if e == nil {
		return
	}
	e.admitMu.Lock()
	e.admitClosed = true
	e.admitMu.Unlock()
	e.mu.Lock()
	e.closed = true
	e.dialGen++
	e.dialInFlight = false
	e.closeConnsLocked()
	e.mu.Unlock()
}

// FlushBatch synchronously encodes and transmits a batch of attribution events,
// returning `(ipfixDatagramsSent, syslogRecordsSent)`.
func (e *NATAttributionExporter) FlushBatch(events []NATAttributionEvent) (int, int) {
	return e.flushBatch(events, true)
}

func natAttributionEventSeverity(ev NATAttributionEvent) int {
	switch ev.Kind {
	case "pool-exhausted", "quota-exceeded":
		return logging.SyslogWarning
	default:
		return logging.SyslogInfo
	}
}

func syslogTargetAcceptsSeverity(minSeverity, sev int) bool {
	return (&logging.SyslogClient{MinSeverity: minSeverity}).ShouldSend(sev)
}

func (e *NATAttributionExporter) flushBatch(events []NATAttributionEvent, allowRedial bool) (int, int) {
	if len(events) == 0 {
		return 0, 0
	}
	now := e.now().UTC()

	// Serialize IPFIX template decision, sequence reservation, and ordered
	// template/data writes across concurrent Run() and FlushBatch() callers
	// without holding e.mu across network writes or serializing syslog (#20728).
	e.sendMu.Lock()
	e.mu.Lock()
	hostname := e.hostname
	obsDomain := e.obsDomainID
	ipfixConns := append([]net.Conn(nil), e.ipfixConns...)
	syslogConns := append([]net.Conn(nil), e.syslogConns...)
	syslogMinSev := append([]int(nil), e.syslogConnMinSev...)
	missingIPFIX := len(e.ipfixTargets) - len(ipfixConns)
	var missingSyslogMinSev []int
	for _, t := range e.syslogTargets {
		if e.syslogByAddr[t.key()] == nil {
			missingSyslogMinSev = append(missingSyslogMinSev, t.MinSeverity)
		}
	}
	hook := e.syslogHook
	needTemplates := len(ipfixConns) > 0 && (e.lastTemplate.IsZero() || now.Sub(e.lastTemplate) >= 60*time.Second)
	if needTemplates {
		e.lastTemplate = now
	}
	var seqStart uint32
	if len(ipfixConns) > 0 {
		// Reserve a contiguous sequence range under sendMu+e.mu so concurrent
		// Run(), interim, and TestNATLogging() flushes emit ordered,
		// template-first, non-overlapping IPFIX sequences (#20728).
		seqStart = e.seq.Load()
		e.seq.Add(uint32(len(events)))
	}
	e.mu.Unlock()

	ipfixSent := 0
	if len(ipfixConns) > 0 {
		if needTemplates {
			tmplPkt := BuildNATLogIPFIXTemplates(obsDomain, seqStart, now)
			for _, c := range ipfixConns {
				if _, err := c.Write(tmplPkt); err != nil {
					e.sendFailed.Add(1)
				}
			}
		}
		pkts, _ := EncodeNATAttributionPackets(obsDomain, seqStart, events, now)
		for _, pkt := range pkts {
			for _, c := range ipfixConns {
				if _, err := c.Write(pkt); err != nil {
					e.sendFailed.Add(1)
				} else {
					e.sentIPFIX.Add(1)
					ipfixSent++
				}
			}
		}
		if missingIPFIX > 0 {
			nPkts := len(pkts)
			if nPkts == 0 {
				nPkts = len(events)
			}
			e.sendFailed.Add(uint64(missingIPFIX * nPkts))
		}
	} else if missingIPFIX > 0 {
		// Packetize once with the same RFC 8158 encoder used for connected
		// targets so SendFailed uses consistent datagram units regardless of
		// whether a healthy sibling collector is connected (#20849).
		pkts, _ := EncodeNATAttributionPackets(obsDomain, 0, events, now)
		nPkts := len(pkts)
		if nPkts == 0 {
			nPkts = len(events)
		}
		e.sendFailed.Add(uint64(missingIPFIX * nPkts))
	}
	e.sendMu.Unlock()

	if allowRedial && (missingIPFIX > 0 || len(missingSyslogMinSev) > 0) {
		e.maybeScheduleRedial()
	}

	syslogSent := 0
	if len(syslogConns) > 0 || len(missingSyslogMinSev) > 0 || hook != nil {
		for _, ev := range events {
			sev := natAttributionEventSeverity(ev)
			var line string
			lineReady := false
			ensureLine := func() string {
				if !lineReady {
					line = FormatNATAttributionSyslog(hostname, ev)
					lineReady = true
				}
				return line
			}
			if hook != nil {
				hook(ensureLine())
			}
			for i, c := range syslogConns {
				if !syslogTargetAcceptsSeverity(syslogMinSev[i], sev) {
					continue
				}
				if _, err := c.Write([]byte(ensureLine())); err != nil {
					e.sendFailed.Add(1)
				} else {
					e.sentSyslog.Add(1)
					syslogSent++
				}
			}
			for _, minSev := range missingSyslogMinSev {
				if syslogTargetAcceptsSeverity(minSev, sev) {
					e.sendFailed.Add(1)
				}
			}
		}
	}
	return ipfixSent, syslogSent
}

// RecordDataplaneTotals records the cumulative dataplane emitted and ring-drop
// counters returned by DrainNATLogs so residual attribution loss is observable
// through NATAttributionStats and logs (#20019).
func (e *NATAttributionExporter) RecordDataplaneTotals(emitted, dropped uint64) {
	if e == nil {
		return
	}
	e.dataplaneEmitted.Store(emitted)
	prev := e.dataplaneDropped.Swap(dropped)
	if dropped > prev {
		slog.Warn("flowexport: dataplane NAT attribution ring dropped events",
			"dropped_total", dropped, "delta", dropped-prev)
	}
}

// Stats returns a snapshot of exporter delivery and drop counters.
func (e *NATAttributionExporter) Stats() NATAttributionStats {
	if e == nil {
		return NATAttributionStats{}
	}
	return NATAttributionStats{
		SentIPFIX:        e.sentIPFIX.Load(),
		SentSyslog:       e.sentSyslog.Load(),
		Dropped:          e.dropped.Load(),
		SendFailed:       e.sendFailed.Load(),
		DialFailed:       e.dialFailed.Load(),
		DataplaneEmitted: e.dataplaneEmitted.Load(),
		DataplaneDropped: e.dataplaneDropped.Load(),
	}
}
