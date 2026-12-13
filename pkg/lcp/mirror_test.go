package lcp

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTap struct {
	mu      sync.Mutex
	name    string
	mac     [6]byte
	mtu     int
	up      bool
	carrier bool
	addrs   []netip.Prefix
	vlans   map[uint16][]netip.Prefix
	rxCh    chan []byte
	txLog   [][]byte
	closed  atomic.Bool
	done    chan struct{}
	once    sync.Once
}

func newFakeTap(name string) *fakeTap {
	return &fakeTap{
		name:    name,
		carrier: true,
		vlans:   map[uint16][]netip.Prefix{},
		rxCh:    make(chan []byte, 16),
		done:    make(chan struct{}),
	}
}

func (f *fakeTap) Name() string { return f.name }
func (f *fakeTap) SetMAC(mac [6]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mac = mac
	return nil
}
func (f *fakeTap) SetMTU(mtu int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mtu = mtu
	return nil
}
func (f *fakeTap) AddAddr(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrs = append(f.addrs, p)
	return nil
}
func (f *fakeTap) DelAddr(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	kept := f.addrs[:0]
	for _, a := range f.addrs {
		if a != p {
			kept = append(kept, a)
		}
	}
	f.addrs = kept
	return nil
}
func (f *fakeTap) EnsureVLANSubif(vid uint16, mtu int, addrs []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vlans[vid] = append([]netip.Prefix(nil), addrs...)
	return nil
}
func (f *fakeTap) SetCarrier(up bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.carrier = up
	return nil
}
func (f *fakeTap) Up() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.up = true
	return nil
}
func (f *fakeTap) Read(buf []byte) (int, error) {
	select {
	case <-f.done:
		return 0, ErrShutdown
	case pkt := <-f.rxCh:
		return copy(buf, pkt), nil
	}
}
func (f *fakeTap) Write(frame []byte) (int, error) {
	if f.closed.Load() {
		return 0, ErrShutdown
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := append([]byte(nil), frame...)
	f.txLog = append(f.txLog, cp)
	return len(frame), nil
}
func (f *fakeTap) Shutdown() {
	f.closed.Store(true)
	f.once.Do(func() { close(f.done) })
}
func (f *fakeTap) Close() error {
	f.Shutdown()
	return nil
}

type fakeTxSink struct {
	mu     sync.Mutex
	frames []RawFrame
	notify chan struct{}
}

func (s *fakeTxSink) TxRawBatch(frames []RawFrame) error {
	s.mu.Lock()
	s.frames = append(s.frames, frames...)
	s.mu.Unlock()
	select {
	case s.notify <- struct{}{}:
	default:
	}
	return nil
}

func TestLCPMirrorPuntVLANInjectUnmirrorAndCarrierFailover(t *testing.T) {
	sink := &fakeTxSink{notify: make(chan struct{}, 8)}
	taps := map[string]*fakeTap{}
	opener := func(name string) (TapDevice, error) {
		ft := newFakeTap(name)
		taps[name] = ft
		return ft, nil
	}
	mgr := NewManager(sink, opener)

	mac := [6]byte{0x02, 0xde, 0xad, 0xbe, 0xef, 0x01}
	addr := netip.MustParsePrefix("192.0.2.1/24")
	spec := PortSpec{
		PortID: 0,
		IfID:   10,
		Name:   "dpdk0",
		MAC:    mac,
		MTU:    9000,
		Addrs:  []netip.Prefix{addr},
		Subifs: []VLANSubifSpec{
			{
				IfID:  11,
				VID:   200,
				Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")},
			},
		},
	}
	if err := mgr.MirrorPort(spec); err != nil {
		t.Fatalf("MirrorPort: %v", err)
	}
	// Duplicate PortID / IfID must fail before opening a second TAP.
	if err := mgr.MirrorPort(spec); err == nil {
		t.Fatalf("expected duplicate MirrorPort rejected")
	}

	ft := taps["lcp-dpdk0"]
	if ft == nil {
		t.Fatalf("expected tap lcp-dpdk0 created")
	}

	// Exercise DelAddr via TapDevice interface and default LinuxTAP opener validation.
	var dev TapDevice = ft
	if err := dev.DelAddr(addr); err != nil {
		t.Fatalf("DelAddr: %v", err)
	}
	defaultMgr := NewManager(sink, nil)
	if err := defaultMgr.MirrorPort(PortSpec{PortID: 9, IfID: 90, TapName: "bad%name"}); err == nil {
		t.Fatalf("expected invalid tap name rejected by default LinuxTAP opener")
	}
	_ = defaultMgr.Close()

	// Punt untagged ARP + VLAN subinterface frame.
	arp := make([]byte, 42)
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	if err := mgr.PuntFrame(10, arp); err != nil {
		t.Fatalf("PuntFrame untagged: %v", err)
	}
	bgp := make([]byte, 60)
	binary.BigEndian.PutUint16(bgp[12:14], 0x0800)
	if err := mgr.PuntFrame(11, bgp); err != nil {
		t.Fatalf("PuntFrame vlan subif: %v", err)
	}
	ft.mu.Lock()
	if len(ft.txLog) != 2 || binary.BigEndian.Uint16(ft.txLog[1][12:14]) != 0x8100 || binary.BigEndian.Uint16(ft.txLog[1][14:16]) != 200 {
		t.Fatalf("expected 802.1Q tag 200 inserted on subif punt")
	}
	ft.mu.Unlock()

	// TAP -> wire injection.
	frrFrame := make([]byte, 64)
	binary.BigEndian.PutUint16(frrFrame[12:14], 0x0800)
	ft.rxCh <- frrFrame
	select {
	case <-sink.notify:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for TAP->wire injection")
	}

	// Carrier failover propagation + clean UnmirrorPort (waits for pump exit).
	if err := mgr.SetCarrier(0, false); err != nil {
		t.Fatalf("SetCarrier: %v", err)
	}
	if err := mgr.UnmirrorPort(0); err != nil {
		t.Fatalf("UnmirrorPort: %v", err)
	}
	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// MirrorPort after Close must fail cleanly with ErrShutdown (never panic WaitGroup).
	if err := mgr.MirrorPort(spec); err != ErrShutdown {
		t.Fatalf("expected ErrShutdown after Close, got %v", err)
	}
	st := mgr.Stats()
	if st.PuntedFrames != 2 || st.InjectedFrames != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}
