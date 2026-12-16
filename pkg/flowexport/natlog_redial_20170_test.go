package flowexport

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubNATLogConn20170 struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
	closed bool
}

func (c *stubNATLogConn20170) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, errors.New("closed")
	}
	cp := append([]byte(nil), p...)
	c.writes = append(c.writes, cp)
	return len(p), nil
}

func (c *stubNATLogConn20170) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

func (c *stubNATLogConn20170) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.writes)
}

// TestNATAttributionExporterRedialsAfterFailedFirstDial20170 verifies that:
//  1. A failed initial dial increments DialFailed (not silent) and FlushBatch
//     counts undeliverable records in SendFailed rather than discarding them
//     uncounted;
//  2. Calling SetCollectors again with the exact same address list (and/or a
//     backoff-elapsed FlushBatch) re-dials the missing collector without a
//     config edit and delivers subsequent records (#20170).
func TestNATAttributionExporterRedialsAfterFailedFirstDial20170(t *testing.T) {
	exp := NewNATAttributionExporter("fw01", NATLogDefaultObservationDomainID, 32)
	defer exp.Close()

	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	exp.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	exp.retryBase = time.Second
	exp.retryMax = 8 * time.Second

	var ipfixAttempts atomic.Int32
	var syslogAttempts atomic.Int32
	ipfixConn := &stubNATLogConn20170{}
	syslogConn := &stubNATLogConn20170{}
	ipfixDone := make(chan struct{}, 4)
	syslogDone := make(chan struct{}, 4)

	exp.dialFn = func(network, address string, timeout time.Duration) (net.Conn, error) {
		switch address {
		case "192.0.2.10:4739":
			n := ipfixAttempts.Add(1)
			defer func() { ipfixDone <- struct{}{} }()
			if n == 1 {
				return nil, errors.New("connect: network is unreachable")
			}
			return ipfixConn, nil
		case "192.0.2.11:514":
			n := syslogAttempts.Add(1)
			defer func() { syslogDone <- struct{}{} }()
			if n == 1 {
				return nil, errors.New("lookup collector: temporary DNS failure")
			}
			return syslogConn, nil
		default:
			return nil, errors.New("unexpected addr " + address)
		}
	}

	ipfixList := []string{"192.0.2.10:4739"}
	syslogList := []string{"192.0.2.11:514"}

	// First dial fails (e.g., cold boot before FRR installs routes).
	exp.SetCollectors(ipfixList, syslogList)
	<-ipfixDone
	<-syslogDone
	// Wait for dialMissingCollectors to release dialInFlight.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		exp.mu.RLock()
		inFlight := exp.dialInFlight
		exp.mu.RUnlock()
		if !inFlight {
			break
		}
		time.Sleep(time.Millisecond)
	}

	st := exp.Stats()
	if st.DialFailed != 2 {
		t.Fatalf("DialFailed after initial failure = %d, want 2 (#20170)", st.DialFailed)
	}

	ev := NATAttributionEvent{
		Kind:         "block-alloc",
		PoolName:     "cgnat-pool",
		SubscriberIP: netip.MustParseAddr("100.64.0.10"),
		ExternalIP:   netip.MustParseAddr("198.51.100.10"),
		PortLow:      1024,
		PortHigh:     2047,
		Timestamp:    curTime,
	}

	// Flush while sockets are absent must account undelivered records in SendFailed.
	ipfixSent, syslogSent := exp.FlushBatch([]NATAttributionEvent{ev})
	if ipfixSent != 0 || syslogSent != 0 {
		t.Fatalf("expected 0 sent while undialed, got (%d, %d)", ipfixSent, syslogSent)
	}
	st = exp.Stats()
	if st.SendFailed < 2 {
		t.Fatalf("SendFailed while sockets absent = %d, want >= 2 (#20170)", st.SendFailed)
	}

	// Calling SetCollectors again with the IDENTICAL lists must retry the
	// missing collectors and succeed without requiring a config change.
	exp.SetCollectors(ipfixList, syslogList)
	<-ipfixDone
	<-syslogDone
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		exp.mu.RLock()
		connected := len(exp.ipfixConns) == 1 && len(exp.syslogConns) == 1 && !exp.dialInFlight
		exp.mu.RUnlock()
		if connected {
			break
		}
		time.Sleep(time.Millisecond)
	}

	ipfixSent, syslogSent = exp.FlushBatch([]NATAttributionEvent{ev})
	if ipfixSent == 0 || syslogSent != 1 {
		t.Fatalf("post-redial FlushBatch = (%d, %d), want (>0, 1) (#20170)", ipfixSent, syslogSent)
	}
	if ipfixConn.count() == 0 || syslogConn.count() != 1 {
		t.Fatalf("post-redial socket writes = (ipfix=%d, syslog=%d), want (>0, 1)", ipfixConn.count(), syslogConn.count())
	}

	// Backoff-driven FlushBatch redial also recovers when SetCollectors is not re-called.
	exp2 := NewNATAttributionExporter("fw02", NATLogDefaultObservationDomainID, 16)
	defer exp2.Close()
	exp2.nowFn = exp.nowFn
	exp2.retryBase = time.Second
	exp2.retryMax = 4 * time.Second
	var attempts2 atomic.Int32
	conn2 := &stubNATLogConn20170{}
	dialCh2 := make(chan struct{}, 4)
	exp2.dialFn = func(network, address string, timeout time.Duration) (net.Conn, error) {
		defer func() { dialCh2 <- struct{}{} }()
		if attempts2.Add(1) == 1 {
			return nil, errors.New("temporary failure")
		}
		return conn2, nil
	}
	exp2.SetCollectorsSync(nil, []string{"192.0.2.20:514"})
	<-dialCh2
	if exp2.Stats().DialFailed != 1 {
		t.Fatalf("exp2 DialFailed = %d, want 1", exp2.Stats().DialFailed)
	}
	// Before backoff elapses, FlushBatch does not storm-dial.
	exp2.FlushBatch([]NATAttributionEvent{ev})
	if attempts2.Load() != 1 {
		t.Fatalf("expected backoff to suppress immediate redial, got %d attempts", attempts2.Load())
	}
	// Advance clock past backoff -> FlushBatch triggers async redial and recovers.
	nowMu.Lock()
	curTime = curTime.Add(2 * time.Second)
	nowMu.Unlock()
	exp2.FlushBatch([]NATAttributionEvent{ev})
	<-dialCh2
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		exp2.mu.RLock()
		ok := len(exp2.syslogConns) == 1 && !exp2.dialInFlight
		exp2.mu.RUnlock()
		if ok {
			break
		}
		time.Sleep(time.Millisecond)
	}
	_, s2 := exp2.FlushBatch([]NATAttributionEvent{ev})
	if s2 != 1 || conn2.count() != 1 {
		t.Fatalf("backoff-recovered FlushBatch = %d (writes=%d), want 1", s2, conn2.count())
	}
}
