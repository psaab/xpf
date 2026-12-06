package logging

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"
)

// #19538: two live syslog clients targeting the same (sink, addr, protocol)
// — e.g. two security log streams sending to the same collector — used to emit
// duplicate SyslogDropStat rows, attach retired totals only to the last live
// row, and trigger Prometheus duplicate-series Gather errors on every scrape
// (dropping the second live client's counts and all retired history).

type modeConn19538 struct {
	net.Conn
	mu  sync.Mutex
	err error
}

func (c *modeConn19538) setErr(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
}

func (c *modeConn19538) Write([]byte) (int, error) {
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()
	return 0, err
}

func (c *modeConn19538) Close() error                     { return nil }
func (c *modeConn19538) SetWriteDeadline(time.Time) error { return nil }

type timeoutErr19538 struct{}

func (timeoutErr19538) Error() string   { return "i/o timeout" }
func (timeoutErr19538) Timeout() bool   { return true }
func (timeoutErr19538) Temporary() bool { return true }

// fakeStreamClient19538 constructs a deterministic TCP SyslogClient whose
// clock and write/dial failure modes are controllable without sleeps or sockets.
type fakeStreamClient19538 struct {
	client *SyslogClient
	conn   *modeConn19538
	mu     sync.Mutex
	now    time.Time
}

func newFakeStreamClient19538(addr, protocol string) *fakeStreamClient19538 {
	f := &fakeStreamClient19538{
		conn: &modeConn19538{err: timeoutErr19538{}},
		now:  time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
	}
	f.client = &SyslogClient{
		hostname:          "test",
		remoteAddr:        addr,
		protocol:          protocol,
		Facility:          FacilityLocal0,
		writeTimeout:      defaultWriteTimeout,
		reconnectCooldown: 30 * time.Second,
		conn:              f.conn,
		dialFn: func() (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
		nowFn: func() time.Time {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.now
		},
	}
	return f
}

func (f *fakeStreamClient19538) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

// recordDrops drives real Send calls to produce exact Writes, Dials, and
// Cooldown increments on f.client.
func (f *fakeStreamClient19538) recordDrops(t *testing.T, writes, dials, cooldown int) {
	t.Helper()
	w0 := f.client.DroppedWrites()
	d0 := f.client.DroppedDials()
	cd0 := f.client.DroppedCooldown()

	// Timeout errors count into DroppedWrites and arm cooldown.
	f.conn.setErr(timeoutErr19538{})
	for i := 0; i < writes; i++ {
		f.advance(time.Minute)
		_ = f.client.Send(SyslogInfo, "write drop")
	}

	// Non-timeout write errors trigger reconnect(); failing dialFn counts into
	// DroppedDials and arms cooldown.
	f.conn.setErr(errors.New("connection refused"))
	for i := 0; i < dials; i++ {
		f.advance(time.Minute)
		_ = f.client.Send(SyslogInfo, "dial drop")
	}

	// Ensure cooldown is armed if neither writes nor dials ran.
	if cooldown > 0 && writes == 0 && dials == 0 {
		t.Fatal("cooldown drops require at least one prior write or dial failure to arm cooldown")
	}
	// Sends within the active cooldown window count into DroppedCooldown.
	for i := 0; i < cooldown; i++ {
		_ = f.client.Send(SyslogInfo, "cooldown drop")
	}

	if got := f.client.DroppedWrites() - w0; got != uint64(writes) {
		t.Fatalf("Writes delta = %d, want %d", got, writes)
	}
	if got := f.client.DroppedDials() - d0; got != uint64(dials) {
		t.Fatalf("Dials delta = %d, want %d", got, dials)
	}
	if got := f.client.DroppedCooldown() - cd0; got != uint64(cooldown) {
		t.Fatalf("Cooldown delta = %d, want %d", got, cooldown)
	}
}

func TestEventReaderSyslogDropStatsAggregatesSameCollector19538(t *testing.T) {
	const sharedAddr = "10.0.0.9:514"
	const otherAddr = "10.0.0.10:514"

	c1 := newFakeStreamClient19538(sharedAddr, "tcp")
	c2 := newFakeStreamClient19538(sharedAddr, "tcp")
	other := &SyslogClient{
		hostname:     "test",
		remoteAddr:   otherAddr,
		protocol:     "udp",
		Facility:     FacilityLocal0,
		writeTimeout: defaultWriteTimeout,
		conn:         errConn9165{},
	}

	c1.recordDrops(t, 2, 1, 3)
	c2.recordDrops(t, 4, 2, 5)
	_ = other.Send(SyslogInfo, "udp drop")

	er := &EventReader{}
	// Install in reverse addr order to also assert deterministic sorting.
	er.SetSyslogClients([]*SyslogClient{other, c1.client, c2.client})
	t.Cleanup(func() { er.ReplaceSyslogClients(nil) })

	// Phase 1: two live clients to the same collector collapse into one row.
	stats := er.SyslogDropStats()
	if len(stats) != 2 {
		t.Fatalf("phase 1: got %d rows, want 2 (aggregated shared + other): %+v", len(stats), stats)
	}
	// Sorted by (Sink, RemoteAddr, Protocol): "10.0.0.10:514" < "10.0.0.9:514".
	if stats[0].RemoteAddr != otherAddr || stats[1].RemoteAddr != sharedAddr {
		t.Fatalf("phase 1: rows not deterministically sorted by (Sink, RemoteAddr, Protocol): %+v", stats)
	}
	got := stats[1]
	if got.Sink != "security" || got.Protocol != "tcp" || got.Writes != 6 || got.Dials != 3 || got.Cooldown != 8 {
		t.Fatalf("phase 1: shared row = %+v, want {Sink:security RemoteAddr:%s Protocol:tcp Writes:6 Dials:3 Cooldown:8}", got, sharedAddr)
	}

	// Phase 2: retire one of the two shared clients (c1), keep c2, add c3.
	c3 := newFakeStreamClient19538(sharedAddr, "tcp")
	c3.recordDrops(t, 1, 1, 1)
	er.SetSyslogClients([]*SyslogClient{other, c2.client, c3.client})
	_ = c1.client.Close()

	stats = er.SyslogDropStats()
	if len(stats) != 2 {
		t.Fatalf("phase 2 (retire 1 of 2): got %d rows, want 2: %+v", len(stats), stats)
	}
	got = stats[1]
	if got.Writes != 7 || got.Dials != 4 || got.Cooldown != 9 {
		t.Fatalf("phase 2 (retire 1 of 2): shared row = %+v, want Writes=7 Dials=4 Cooldown=9", got)
	}

	// Phase 3: ReplaceSyslogClients retires both live shared clients (c2, c3)
	// and installs two fresh zero-drop clients (c4, c5) to the same collector.
	c4 := newFakeStreamClient19538(sharedAddr, "tcp")
	c5 := newFakeStreamClient19538(sharedAddr, "tcp")
	er.ReplaceSyslogClients([]*SyslogClient{c4.client, c5.client})

	stats = er.SyslogDropStats()
	if len(stats) != 2 {
		t.Fatalf("phase 3 (rebuild both): got %d rows, want 2 (retired other + shared): %+v", len(stats), stats)
	}
	got = stats[1]
	if got.Writes != 7 || got.Dials != 4 || got.Cooldown != 9 {
		t.Fatalf("phase 3 (rebuild both): retired history lost or reset: got %+v, want Writes=7 Dials=4 Cooldown=9", got)
	}

	// Phase 4: new drops on both fresh clients add monotonically onto retired history.
	c4.recordDrops(t, 2, 0, 1)
	c5.recordDrops(t, 0, 1, 2)
	stats = er.SyslogDropStats()
	if len(stats) != 2 {
		t.Fatalf("phase 4 (post-rebuild drops): got %d rows, want 2: %+v", len(stats), stats)
	}
	got = stats[1]
	if got.Writes != 9 || got.Dials != 5 || got.Cooldown != 12 {
		t.Fatalf("phase 4: shared row = %+v, want Writes=9 Dials=5 Cooldown=12", got)
	}

	// Phase 5: full teardown preserves cumulative totals.
	er.ReplaceSyslogClients(nil)
	stats = er.SyslogDropStats()
	if len(stats) != 2 {
		t.Fatalf("phase 5 (teardown): got %d rows, want 2: %+v", len(stats), stats)
	}
	got = stats[1]
	if got.Writes != 9 || got.Dials != 5 || got.Cooldown != 12 {
		t.Fatalf("phase 5 (teardown): shared row = %+v, want Writes=9 Dials=5 Cooldown=12", got)
	}
}

// Healthy dual-stream control: even with ZERO drops and NO retired history,
// two live clients pointing at the same collector must collapse into one row
// rather than emitting duplicate zero-valued series.
func TestEventReaderSyslogDropStatsZeroDropDuplicatesCollapse19538(t *testing.T) {
	c1 := newFakeStreamClient19538("10.0.0.9:514", "udp")
	c2 := newFakeStreamClient19538("10.0.0.9:514", "udp")

	er := &EventReader{}
	er.SetSyslogClients([]*SyslogClient{c1.client, c2.client})
	t.Cleanup(func() { er.ReplaceSyslogClients(nil) })

	stats := er.SyslogDropStats()
	if len(stats) != 1 {
		t.Fatalf("two zero-drop clients to same collector produced %d rows, want 1: %+v", len(stats), stats)
	}
	want := SyslogDropStat{Sink: "security", RemoteAddr: "10.0.0.9:514", Protocol: "udp"}
	if stats[0] != want {
		t.Fatalf("got %+v, want %+v", stats[0], want)
	}
}

func TestSyslogSlogHandlerDropStatsAggregatesSameCollector19538(t *testing.T) {
	const sharedAddr = "10.0.0.9:514"

	c1 := newFakeStreamClient19538(sharedAddr, "tcp")
	c2 := newFakeStreamClient19538(sharedAddr, "tcp")
	c1.recordDrops(t, 3, 1, 2)
	c2.recordDrops(t, 2, 4, 1)

	h := NewSyslogSlogHandler(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(h.Close)
	h.SetClients([]*SyslogClient{c1.client, c2.client})

	// Phase 1: two live system clients collapse into one sink="system" row.
	stats := h.SyslogDropStats()
	if len(stats) != 1 {
		t.Fatalf("phase 1: got %d rows, want 1: %+v", len(stats), stats)
	}
	want := SyslogDropStat{Sink: "system", RemoteAddr: sharedAddr, Protocol: "tcp", Writes: 5, Dials: 5, Cooldown: 3}
	if stats[0] != want {
		t.Fatalf("phase 1: got %+v, want %+v", stats[0], want)
	}

	// Phase 2: retire c1 via SetClientsPreserving, keep c2, add c3.
	c3 := newFakeStreamClient19538(sharedAddr, "tcp")
	c3.recordDrops(t, 1, 0, 2)
	h.SetClientsPreserving([]*SyslogClient{c2.client, c3.client})

	stats = h.SyslogDropStats()
	if len(stats) != 1 {
		t.Fatalf("phase 2: got %d rows, want 1: %+v", len(stats), stats)
	}
	want = SyslogDropStat{Sink: "system", RemoteAddr: sharedAddr, Protocol: "tcp", Writes: 6, Dials: 5, Cooldown: 5}
	if stats[0] != want {
		t.Fatalf("phase 2: got %+v, want %+v", stats[0], want)
	}

	// Phase 3: full rebuild with two fresh clients (c4, c5) preserves history.
	c4 := newFakeStreamClient19538(sharedAddr, "tcp")
	c5 := newFakeStreamClient19538(sharedAddr, "tcp")
	h.SetClients([]*SyslogClient{c4.client, c5.client})

	stats = h.SyslogDropStats()
	if len(stats) != 1 {
		t.Fatalf("phase 3: got %d rows, want 1: %+v", len(stats), stats)
	}
	if stats[0] != want {
		t.Fatalf("phase 3: retired history lost: got %+v, want %+v", stats[0], want)
	}

	// Phase 4: new drops on c4 and c5 add monotonically; Close preserves all.
	c4.recordDrops(t, 2, 1, 0)
	c5.recordDrops(t, 3, 0, 4)
	h.Close()

	stats = h.SyslogDropStats()
	if len(stats) != 1 {
		t.Fatalf("phase 4: got %d rows, want 1: %+v", len(stats), stats)
	}
	want = SyslogDropStat{Sink: "system", RemoteAddr: sharedAddr, Protocol: "tcp", Writes: 11, Dials: 6, Cooldown: 9}
	if stats[0] != want {
		t.Fatalf("phase 4: got %+v, want %+v", stats[0], want)
	}
}

func TestEventReaderSyslogDropStatsCloseDiscardsBothRetiredClients19538(t *testing.T) {
	conn1 := newStalledSyslogEventConn11697()
	conn2 := newStalledSyslogEventConn11697()
	c1 := NewSyslogClientWithConn(conn1, "tcp")
	c2 := NewSyslogClientWithConn(conn2, "tcp")

	er := NewEventReader(nil, nil)
	er.SetSyslogClients([]*SyslogClient{c1, c2})

	const backlog1, backlog2 = 5, 7
	queueBacklog17855(t, c1, conn1, backlog1)
	queueBacklog17855(t, c2, conn2, backlog2)

	// Retire both stalled clients and install two fresh clients to the same
	// destination ("", "tcp").
	c3 := NewSyslogClientWithConn(errConn9165{}, "tcp")
	c4 := NewSyslogClientWithConn(errConn9165{}, "tcp")
	er.ReplaceSyslogClients([]*SyslogClient{c3, c4})
	t.Cleanup(func() { er.ReplaceSyslogClients(nil) })

	stats := er.SyslogDropStats()
	if len(stats) != 1 {
		t.Fatalf("got %d rows after retiring two stalled clients, want 1: %+v", len(stats), stats)
	}
	wantWrites := uint64(backlog1 + backlog2)
	if stats[0].Writes != wantWrites {
		t.Fatalf("Writes = %d, want %d (sum of both retired clients' Close discards)", stats[0].Writes, wantWrites)
	}
}
