package flowexport

import (
	"context"
	"net"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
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
	syslogHook   func(string)
	dialGen      uint64
	lastTemplate time.Time
	seq          atomic.Uint32

	eventsCh chan NATAttributionEvent
	stopOnce sync.Once
	doneCh   chan struct{}

	sentIPFIX  atomic.Uint64
	sentSyslog atomic.Uint64
	dropped    atomic.Uint64
	sendFailed atomic.Uint64
}

// NATAttributionStats snapshots exporter counters for Prometheus / CLI.
type NATAttributionStats struct {
	SentIPFIX  uint64
	SentSyslog uint64
	Dropped    uint64
	SendFailed uint64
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
		hostname:    hostname,
		obsDomainID: obsDomainID,
		eventsCh:    make(chan NATAttributionEvent, queueSize),
		doneCh:      make(chan struct{}),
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
// config commits never re-dial or stall (Seat 2 #13).
func (e *NATAttributionExporter) SetCollectors(ipfixAddrs, syslogAddrs []string) {
	normIPFIX := normalizeCollectorList(ipfixAddrs)
	normSyslog := normalizeCollectorList(syslogAddrs)

	e.mu.Lock()
	if slices.Equal(e.ipfixAddrs, normIPFIX) && slices.Equal(e.syslogAddrs, normSyslog) {
		e.mu.Unlock()
		return
	}
	e.ipfixAddrs = normIPFIX
	e.syslogAddrs = normSyslog
	e.dialGen++
	gen := e.dialGen
	if len(normIPFIX) == 0 && len(normSyslog) == 0 {
		e.closeConnsLocked()
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	// Dial UDP sockets asynchronously so callers never stall on DNS/network.
	go e.dialCollectorsAsync(gen, normIPFIX, normSyslog)
}

// SetCollectorsSync synchronously updates UDP collectors (useful for unit tests
// that assert immediate delivery after SetCollectors).
func (e *NATAttributionExporter) SetCollectorsSync(ipfixAddrs, syslogAddrs []string) {
	normIPFIX := normalizeCollectorList(ipfixAddrs)
	normSyslog := normalizeCollectorList(syslogAddrs)

	e.mu.Lock()
	e.ipfixAddrs = normIPFIX
	e.syslogAddrs = normSyslog
	e.dialGen++
	gen := e.dialGen
	e.mu.Unlock()

	e.dialCollectorsAsync(gen, normIPFIX, normSyslog)
}

func (e *NATAttributionExporter) dialCollectorsAsync(gen uint64, ipfixAddrs, syslogAddrs []string) {
	var newIPFIX, newSyslog []net.Conn
	for _, addr := range ipfixAddrs {
		c, err := net.DialTimeout("udp", addr, 2*time.Second)
		if err == nil {
			newIPFIX = append(newIPFIX, c)
		}
	}
	for _, addr := range syslogAddrs {
		c, err := net.DialTimeout("udp", addr, 2*time.Second)
		if err == nil {
			newSyslog = append(newSyslog, c)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dialGen != gen {
		// Superseded by a newer SetCollectors call; close freshly dialed sockets.
		for _, c := range newIPFIX {
			_ = c.Close()
		}
		for _, c := range newSyslog {
			_ = c.Close()
		}
		return
	}
	e.closeConnsLocked()
	e.ipfixConns = newIPFIX
	e.syslogConns = newSyslog
	e.lastTemplate = time.Time{}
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
	for _, c := range e.ipfixConns {
		_ = c.Close()
	}
	for _, c := range e.syslogConns {
		_ = c.Close()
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

// Run drains queued events in batches and delivers them to configured IPFIX and
// syslog sinks until ctx is cancelled.
func (e *NATAttributionExporter) Run(ctx context.Context) {
	defer close(e.doneCh)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	batch := make([]NATAttributionEvent, 0, 64)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		e.FlushBatch(batch)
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
						flush()
					}
				default:
					flush()
					e.mu.Lock()
					e.closeConnsLocked()
					e.mu.Unlock()
					return
				}
			}
		case ev := <-e.eventsCh:
			batch = append(batch, ev)
			if len(batch) >= 64 {
				flush()
			}
		case <-ticker.C:
			flush()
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
	e.dialGen++
	e.closeConnsLocked()
	e.mu.Unlock()
}

// FlushBatch synchronously encodes and transmits a batch of attribution events,
// returning `(ipfixDatagramsSent, syslogRecordsSent)`.
func (e *NATAttributionExporter) FlushBatch(events []NATAttributionEvent) (int, int) {
	if len(events) == 0 {
		return 0, 0
	}
	now := time.Now().UTC()
	e.mu.Lock()
	hostname := e.hostname
	obsDomain := e.obsDomainID
	ipfixConns := append([]net.Conn(nil), e.ipfixConns...)
	syslogConns := append([]net.Conn(nil), e.syslogConns...)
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
	return ipfixSent, syslogSent
}

// Stats returns a snapshot of exporter delivery and drop counters.
func (e *NATAttributionExporter) Stats() NATAttributionStats {
	if e == nil {
		return NATAttributionStats{}
	}
	return NATAttributionStats{
		SentIPFIX:  e.sentIPFIX.Load(),
		SentSyslog: e.sentSyslog.Load(),
		Dropped:    e.dropped.Load(),
		SendFailed: e.sendFailed.Load(),
	}
}
