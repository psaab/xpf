package flowexport

import (
	"context"
	"log/slog"
	"net"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultNATLogDialRetryBase = 1 * time.Second
	defaultNATLogDialRetryMax  = 30 * time.Second
)

// NATAttributionExporter asynchronously exports RFC 8158 CGNAT block lifecycle
// and quota events over IPFIX (UDP, Path-MTU chunked) and RFC 5424 syslog
// (`npblock` SD-ID) via a bounded non-blocking channel so dataplane draining
// never stalls on collector I/O (#19581).
type NATAttributionExporter struct {
	mu           sync.RWMutex
	hostname     string
	obsDomainID  uint32
	ipfixAddrs   []string
	syslogAddrs  []string
	ipfixConns   []net.Conn
	syslogConns  []net.Conn
	ipfixByAddr  map[string]net.Conn
	syslogByAddr map[string]net.Conn
	syslogHook   func(string)
	dialGen      uint64
	dialInFlight bool
	closed       bool
	nextRetryAt  time.Time
	retryBackoff time.Duration
	retryBase    time.Duration
	retryMax     time.Duration
	dialFn       func(network, address string, timeout time.Duration) (net.Conn, error)
	nowFn        func() time.Time
	lastTemplate time.Time
	seq          atomic.Uint32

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

func (e *NATAttributionExporter) missingCollectorsLocked() (missingIPFIX, missingSyslog []string) {
	for _, addr := range e.ipfixAddrs {
		if e.ipfixByAddr[addr] == nil {
			missingIPFIX = append(missingIPFIX, addr)
		}
	}
	for _, addr := range e.syslogAddrs {
		if e.syslogByAddr[addr] == nil {
			missingSyslog = append(missingSyslog, addr)
		}
	}
	return missingIPFIX, missingSyslog
}

func (e *NATAttributionExporter) rebuildConnSlicesLocked() {
	if len(e.ipfixByAddr) == 0 {
		e.ipfixConns = nil
	} else {
		conns := make([]net.Conn, 0, len(e.ipfixByAddr))
		for _, addr := range e.ipfixAddrs {
			if c := e.ipfixByAddr[addr]; c != nil {
				conns = append(conns, c)
			}
		}
		e.ipfixConns = conns
	}
	if len(e.syslogByAddr) == 0 {
		e.syslogConns = nil
	} else {
		conns := make([]net.Conn, 0, len(e.syslogByAddr))
		for _, addr := range e.syslogAddrs {
			if c := e.syslogByAddr[addr]; c != nil {
				conns = append(conns, c)
			}
		}
		e.syslogConns = conns
	}
}

func pruneRemovedConnsLocked(conns map[string]net.Conn, keep []string) {
	if len(conns) == 0 {
		return
	}
	keepSet := make(map[string]struct{}, len(keep))
	for _, a := range keep {
		keepSet[a] = struct{}{}
	}
	for addr, c := range conns {
		if _, ok := keepSet[addr]; !ok {
			if c != nil {
				_ = c.Close()
			}
			delete(conns, addr)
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

func normalizeCollectorList(addrs []string) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a != "" {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// SetCollectors updates IPFIX and syslog UDP targets. Diffs target sets before
// closing/re-dialing and performs UDP socket setup asynchronously so unrelated
// config commits never re-dial or stall (Seat 2 #13). When the normalized lists
// are unchanged but one or more configured collectors still lack a live socket
// after a prior dial failure, it retries dialing the missing targets (#20170).
func (e *NATAttributionExporter) SetCollectors(ipfixAddrs, syslogAddrs []string) {
	normIPFIX := normalizeCollectorList(ipfixAddrs)
	normSyslog := normalizeCollectorList(syslogAddrs)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	if slices.Equal(e.ipfixAddrs, normIPFIX) && slices.Equal(e.syslogAddrs, normSyslog) {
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
	e.ipfixAddrs = normIPFIX
	e.syslogAddrs = normSyslog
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
	normIPFIX := normalizeCollectorList(ipfixAddrs)
	normSyslog := normalizeCollectorList(syslogAddrs)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.ipfixAddrs = normIPFIX
	e.syslogAddrs = normSyslog
	e.dialGen++
	gen := e.dialGen
	e.retryBackoff = 0
	e.nextRetryAt = time.Time{}
	e.closeConnsLocked()
	e.dialInFlight = true
	e.mu.Unlock()

	e.dialMissingCollectors(gen, normIPFIX, normSyslog)
}

func (e *NATAttributionExporter) dialMissingCollectors(gen uint64, ipfixAddrs, syslogAddrs []string) {
	dialedIPFIX := make(map[string]net.Conn, len(ipfixAddrs))
	dialedSyslog := make(map[string]net.Conn, len(syslogAddrs))
	anyFailed := false
	for _, addr := range ipfixAddrs {
		c, err := e.dial("udp", addr, 2*time.Second)
		if err != nil {
			anyFailed = true
			count := e.dialFailed.Add(1)
			slog.Warn("flowexport: NAT attribution collector dial failed",
				"protocol", "ipfix", "addr", addr, "err", err, "dial_failed", count)
			continue
		}
		dialedIPFIX[addr] = c
	}
	for _, addr := range syslogAddrs {
		c, err := e.dial("udp", addr, 2*time.Second)
		if err != nil {
			anyFailed = true
			count := e.dialFailed.Add(1)
			slog.Warn("flowexport: NAT attribution collector dial failed",
				"protocol", "syslog", "addr", addr, "err", err, "dial_failed", count)
			continue
		}
		dialedSyslog[addr] = c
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
	return len(e.ipfixAddrs) > 0 || len(e.syslogAddrs) > 0 || e.syslogHook != nil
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
}

// Enqueue submits an event without blocking. Drops and increments Dropped if
// the bounded queue is full.
func (e *NATAttributionExporter) Enqueue(ev NATAttributionEvent) bool {
	select {
	case e.eventsCh <- ev:
		return true
	default:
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

func (e *NATAttributionExporter) flushBatch(events []NATAttributionEvent, allowRedial bool) (int, int) {
	if len(events) == 0 {
		return 0, 0
	}
	now := e.now().UTC()
	e.mu.Lock()
	hostname := e.hostname
	obsDomain := e.obsDomainID
	ipfixConns := append([]net.Conn(nil), e.ipfixConns...)
	syslogConns := append([]net.Conn(nil), e.syslogConns...)
	missingIPFIX := len(e.ipfixAddrs) - len(ipfixConns)
	missingSyslog := len(e.syslogAddrs) - len(syslogConns)
	hook := e.syslogHook
	needTemplates := len(ipfixConns) > 0 && (e.lastTemplate.IsZero() || now.Sub(e.lastTemplate) >= 60*time.Second)
	if needTemplates {
		e.lastTemplate = now
	}
	var seqStart uint32
	if len(ipfixConns) > 0 {
		// Reserve a contiguous sequence range under e.mu so concurrent Run()
		// and TestNATLogging() flushes never emit overlapping IPFIX seqs.
		seqStart = e.seq.Load()
		e.seq.Add(uint32(len(events)))
	}
	e.mu.Unlock()

	if allowRedial && (missingIPFIX > 0 || missingSyslog > 0) {
		e.maybeScheduleRedial()
	}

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
		e.sendFailed.Add(uint64(missingIPFIX * len(events)))
	}

	syslogSent := 0
	if len(syslogConns) > 0 || hook != nil {
		for _, ev := range events {
			line := FormatNATAttributionSyslog(hostname, ev)
			if hook != nil {
				hook(line)
			}
			for _, c := range syslogConns {
				if _, err := c.Write([]byte(line)); err != nil {
					e.sendFailed.Add(1)
				} else {
					e.sentSyslog.Add(1)
					syslogSent++
				}
			}
		}
	}
	if missingSyslog > 0 {
		e.sendFailed.Add(uint64(missingSyslog * len(events)))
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
