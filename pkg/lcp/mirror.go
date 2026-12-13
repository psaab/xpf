package lcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
)

// VLANSubifSpec describes an 802.1Q subinterface mirrored onto a port's TAP.
type VLANSubifSpec struct {
	IfID  uint16
	VID   uint16
	MTU   int
	Addrs []netip.Prefix
}

// PortSpec configures a mirrored dataplane port's Linux TAP twin.
type PortSpec struct {
	PortID  uint16
	IfID    uint16
	Name    string
	TapName string
	MAC     [6]byte
	MTU     int
	Addrs   []netip.Prefix
	Subifs  []VLANSubifSpec
}

// RawFrame is a complete L2 Ethernet frame originated by Linux / FRR / BIRD on
// a mirrored TAP, ready for direct raw TX out the paired physical port.
type RawFrame struct {
	PortID uint16
	Data   []byte
}

// RawTxSink injects TAP-originated control-plane Ethernet frames onto the wire.
type RawTxSink interface {
	TxRawBatch(frames []RawFrame) error
}

// TapOpener opens a TapDevice for a given Linux interface name.
type TapOpener func(name string) (TapDevice, error)

// Stats reports LCP punt/inject counters.
type Stats struct {
	PuntedFrames   uint64
	PuntDrops      uint64
	InjectedFrames uint64
	InjectErrors   uint64
}

type mirroredPort struct {
	spec     PortSpec
	tap      TapDevice
	subVIDs  map[uint16]uint16 // subinterface ifID -> VID
	pumpDone chan struct{}
}

// Manager coordinates LCP TAP twins for kernel-bypass ports (DPDK / mlx5).
type Manager struct {
	mu      sync.RWMutex
	opener  TapOpener
	sink    RawTxSink
	ports   map[uint16]*mirroredPort
	ifToTap map[uint16]*mirroredPort
	wg      sync.WaitGroup
	closed  bool

	puntedFrames   atomic.Uint64
	puntDrops      atomic.Uint64
	injectedFrames atomic.Uint64
	injectErrors   atomic.Uint64
}

// NewManager creates an LCP TAP mirror manager.
func NewManager(sink RawTxSink, opener TapOpener) *Manager {
	if opener == nil {
		opener = func(name string) (TapDevice, error) {
			return OpenLinuxTAP(name)
		}
	}
	return &Manager{
		opener:  opener,
		sink:    sink,
		ports:   make(map[uint16]*mirroredPort),
		ifToTap: make(map[uint16]*mirroredPort),
	}
}

// DefaultTapName derives a Linux-safe TAP name (<= 10 chars when VLAN subifs
// like `<tap>.4094` must also fit inside the 15-char IFNAMSIZ ceiling).
func DefaultTapName(portName string) string {
	name := "lcp-" + portName
	if len(name) > 10 {
		name = name[:10]
	}
	return name
}

// MirrorPort validates spec, rejects collisions before opening any TAP,
// creates and configures the Linux TAP twin, and starts its inject pump.
func (m *Manager) MirrorPort(spec PortSpec) error {
	if spec.TapName == "" {
		spec.TapName = DefaultTapName(spec.Name)
	}
	if spec.MTU <= 0 {
		spec.MTU = 1500
	}
	if err := m.validateSpecLockedCheck(spec); err != nil {
		return err
	}

	tap, err := m.opener(spec.TapName)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = tap.Close()
		}
	}()

	subVIDs, err := configureTap(tap, spec)
	if err != nil {
		return err
	}

	mp := &mirroredPort{
		spec:     spec,
		tap:      tap,
		subVIDs:  subVIDs,
		pumpDone: make(chan struct{}),
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrShutdown
	}
	if err := m.checkCollisionsLocked(spec); err != nil {
		m.mu.Unlock()
		return err
	}
	m.ports[spec.PortID] = mp
	m.ifToTap[spec.IfID] = mp
	for _, sub := range spec.Subifs {
		m.ifToTap[sub.IfID] = mp
	}
	m.wg.Add(1)
	m.mu.Unlock()

	cleanup = false
	go m.pumpTAPToWire(mp)
	return nil
}

func (m *Manager) validateSpecLockedCheck(spec PortSpec) error {
	if len(spec.TapName) == 0 || len(spec.TapName) >= 16 {
		return fmt.Errorf("lcp: invalid tap name %q", spec.TapName)
	}
	seenIf := map[uint16]bool{spec.IfID: true}
	seenVID := map[uint16]bool{}
	for _, sub := range spec.Subifs {
		if sub.VID == 0 || sub.VID >= 4095 {
			return fmt.Errorf("lcp: invalid vlan id %d on %s", sub.VID, spec.TapName)
		}
		if len(fmt.Sprintf("%s.%d", spec.TapName, sub.VID)) >= 16 {
			return fmt.Errorf("lcp: vlan subif %s.%d exceeds 15-char IFNAMSIZ", spec.TapName, sub.VID)
		}
		if seenIf[sub.IfID] {
			return fmt.Errorf("lcp: duplicate ifID %d in port spec %s", sub.IfID, spec.TapName)
		}
		if seenVID[sub.VID] {
			return fmt.Errorf("lcp: duplicate vlan %d in port spec %s", sub.VID, spec.TapName)
		}
		seenIf[sub.IfID] = true
		seenVID[sub.VID] = true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return ErrShutdown
	}
	return m.checkCollisionsLocked(spec)
}

func (m *Manager) checkCollisionsLocked(spec PortSpec) error {
	if _, exists := m.ports[spec.PortID]; exists {
		return fmt.Errorf("lcp: port %d already mirrored", spec.PortID)
	}
	if _, exists := m.ifToTap[spec.IfID]; exists {
		return fmt.Errorf("lcp: ifID %d already mirrored", spec.IfID)
	}
	for _, sub := range spec.Subifs {
		if _, exists := m.ifToTap[sub.IfID]; exists {
			return fmt.Errorf("lcp: subif ifID %d already mirrored", sub.IfID)
		}
	}
	return nil
}

func configureTap(tap TapDevice, spec PortSpec) (map[uint16]uint16, error) {
	if spec.MAC != ([6]byte{}) {
		if err := tap.SetMAC(spec.MAC); err != nil {
			return nil, fmt.Errorf("lcp: set mac on %s: %w", spec.TapName, err)
		}
	}
	if err := tap.SetMTU(spec.MTU); err != nil {
		return nil, fmt.Errorf("lcp: set mtu on %s: %w", spec.TapName, err)
	}
	if err := tap.Up(); err != nil {
		return nil, fmt.Errorf("lcp: up %s: %w", spec.TapName, err)
	}
	for _, addr := range spec.Addrs {
		if err := tap.AddAddr(addr); err != nil {
			return nil, fmt.Errorf("lcp: add addr %s on %s: %w", addr, spec.TapName, err)
		}
	}
	subVIDs := make(map[uint16]uint16, len(spec.Subifs))
	for _, sub := range spec.Subifs {
		mtu := sub.MTU
		if mtu <= 0 {
			mtu = spec.MTU
		}
		if err := tap.EnsureVLANSubif(sub.VID, mtu, sub.Addrs); err != nil {
			return nil, err
		}
		subVIDs[sub.IfID] = sub.VID
	}
	return subVIDs, nil
}

// SetCarrier propagates physical port carrier state to the mirrored TAP twin.
func (m *Manager) SetCarrier(portID uint16, up bool) error {
	m.mu.RLock()
	mp, ok := m.ports[portID]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("lcp: port %d not mirrored", portID)
	}
	return mp.tap.SetCarrier(up)
}

// PuntFrame delivers a full Ethernet control-plane frame from dataplane
// logical interface ifID into its mirrored Linux TAP twin.
func (m *Manager) PuntFrame(ifID uint16, frame []byte) error {
	if len(frame) < 14 {
		m.puntDrops.Add(1)
		return errors.New("lcp: punted frame shorter than Ethernet header")
	}
	m.mu.RLock()
	mp, ok := m.ifToTap[ifID]
	m.mu.RUnlock()
	if !ok {
		m.puntDrops.Add(1)
		return fmt.Errorf("lcp: no TAP mirror for ifID %d", ifID)
	}
	wire := frame
	if vid, isSub := mp.subVIDs[ifID]; isSub {
		ethType := binary.BigEndian.Uint16(frame[12:14])
		if ethType != 0x8100 && ethType != 0x88a8 {
			tagged := make([]byte, len(frame)+4)
			copy(tagged[:12], frame[:12])
			binary.BigEndian.PutUint16(tagged[12:14], 0x8100)
			binary.BigEndian.PutUint16(tagged[14:16], vid&0x0fff)
			copy(tagged[16:], frame[12:])
			wire = tagged
		}
	}
	if _, err := mp.tap.Write(wire); err != nil {
		m.puntDrops.Add(1)
		return err
	}
	m.puntedFrames.Add(1)
	return nil
}

// UnmirrorPort detaches one mirrored port, shuts down its TAP, waits for its
// reader goroutine to exit, and only then closes the TAP file descriptors.
func (m *Manager) UnmirrorPort(portID uint16) error {
	m.mu.Lock()
	mp, ok := m.ports[portID]
	if ok {
		delete(m.ports, portID)
		delete(m.ifToTap, mp.spec.IfID)
		for subIf := range mp.subVIDs {
			delete(m.ifToTap, subIf)
		}
	}
	m.mu.Unlock()
	if !ok {
		return nil
	}
	mp.tap.Shutdown()
	<-mp.pumpDone
	return mp.tap.Close()
}

// Close shuts down every TAP mirror and waits for all reader goroutines to exit.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	list := make([]*mirroredPort, 0, len(m.ports))
	for _, mp := range m.ports {
		list = append(list, mp)
	}
	m.ports = make(map[uint16]*mirroredPort)
	m.ifToTap = make(map[uint16]*mirroredPort)
	m.mu.Unlock()

	for _, mp := range list {
		mp.tap.Shutdown()
	}
	m.wg.Wait()
	var errs []error
	for _, mp := range list {
		if err := mp.tap.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Stats returns a snapshot of punt and inject counters.
func (m *Manager) Stats() Stats {
	return Stats{
		PuntedFrames:   m.puntedFrames.Load(),
		PuntDrops:      m.puntDrops.Load(),
		InjectedFrames: m.injectedFrames.Load(),
		InjectErrors:   m.injectErrors.Load(),
	}
}

func (m *Manager) pumpTAPToWire(mp *mirroredPort) {
	defer close(mp.pumpDone)
	defer m.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, err := mp.tap.Read(buf)
		if err != nil {
			if !errors.Is(err, ErrShutdown) {
				m.injectErrors.Add(1)
			}
			// Exit on shutdown or persistent TAP read error (prevents 100% CPU spin).
			return
		}
		if n < 14 {
			continue
		}
		frame := make([]byte, n)
		copy(frame, buf[:n])
		if m.sink != nil {
			if err := m.sink.TxRawBatch([]RawFrame{{PortID: mp.spec.PortID, Data: frame}}); err != nil {
				m.injectErrors.Add(1)
				continue
			}
		}
		m.injectedFrames.Add(1)
	}
}
