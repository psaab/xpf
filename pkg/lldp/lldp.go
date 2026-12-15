// Package lldp implements the Link Layer Discovery Protocol (IEEE 802.1AB).
//
// It provides periodic LLDP frame transmission and reception on configured
// interfaces, maintaining a neighbor table with TTL-based expiry.
package lldp

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/linuxsock"
	"golang.org/x/sys/unix"
)

// LLDP constants.
var (
	// LLDPMulticast is the standard LLDP destination MAC address.
	LLDPMulticast = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
)

const (
	etherTypeLLDP = 0x88cc

	// TLV types per IEEE 802.1AB.
	tlvEnd            = 0
	tlvChassisID      = 1
	tlvPortID         = 2
	tlvTTL            = 3
	tlvPortDesc       = 4
	tlvSystemName     = 5
	tlvSystemDesc     = 6
	tlvSystemCap      = 7
	tlvManagementAddr = 8

	// Chassis ID subtypes (IEEE 802.1AB Table 8-2).
	chassisSubtypeChassisComponent = 1
	chassisSubtypeInterfaceAlias   = 2
	chassisSubtypePortComponent    = 3
	chassisSubtypeMACAddr          = 4
	chassisSubtypeNetworkAddr      = 5
	chassisSubtypeInterfaceName    = 6
	chassisSubtypeLocallyAssigned  = 7

	// Port ID subtypes (IEEE 802.1AB Table 8-3).
	portSubtypeInterfaceAlias  = 1
	portSubtypePortComponent   = 2
	portSubtypeMACAddr         = 3
	portSubtypeNetworkAddr     = 4
	portSubtypeInterfaceName   = 5
	portSubtypeAgentCircuitID  = 6
	portSubtypeLocallyAssigned = 7

	// Default LLDP transmit interval and hold multiplier.
	defaultInterval       = 30 * time.Second
	defaultHoldMultiplier = 4

	// Ethernet header length.
	ethHdrLen = 14
)

// EffectiveTiming returns the effective LLDP timing for cfg: the
// transmit interval and hold multiplier with runtime defaults applied
// (30s and 4 when unset or non-positive, matching Apply), and the hold
// time (TTL) in seconds clamped to the 16-bit wire maximum exactly as
// encodeTTL clamps it (#4596). This is the single source of truth for
// the interval × hold formula: txLoop advertises ttlSeconds and the
// `show lldp` renderers display it, so neither can drift from the wire.
// A nil cfg yields the defaults. Interval conversion goes through
// config.SecondsToDuration so an overflowing seconds value falls back
// to the default rather than wrapping (#8642), as Apply does.
func EffectiveTiming(cfg *LLDPConfig) (interval time.Duration, holdMult, ttlSeconds int) {
	var rawInterval, rawHold int
	if cfg != nil {
		rawInterval = cfg.Interval
		rawHold = cfg.HoldMultiplier
	}
	interval = config.SecondsToDuration(rawInterval, 0)
	if interval <= 0 {
		interval = defaultInterval
	}
	holdMult = rawHold
	if holdMult <= 0 {
		holdMult = defaultHoldMultiplier
	}
	ttlSeconds = int(interval.Seconds()) * holdMult
	if ttlSeconds < 0 {
		ttlSeconds = 0
	}
	if ttlSeconds > 0xffff {
		ttlSeconds = 0xffff
	}
	return interval, holdMult, ttlSeconds
}

// RenderSummary writes the `show lldp` summary for cfg to w: the
// effective transmit interval, hold multiplier and clamped hold time
// (via EffectiveTiming), the configured interfaces, and — when
// neighbours is non-negative — the neighbour count. A nil or disabled
// cfg renders the same not-configured/disabled line both show surfaces
// used before; a negative neighbours count omits the count line (the
// surface has no neighbour source). This is the sole renderer of the
// hold-time line so the CLI and gRPC twins cannot diverge (#17130).
func RenderSummary(w io.Writer, cfg *LLDPConfig, neighbours int) {
	if cfg == nil {
		fmt.Fprintln(w, "LLDP not configured")
		return
	}
	if cfg.Disable {
		fmt.Fprintln(w, "LLDP: disabled")
		return
	}
	interval, holdMult, ttlSeconds := EffectiveTiming(cfg)
	fmt.Fprintln(w, "LLDP:")
	fmt.Fprintf(w, "  Transmit interval: %ds\n", int(interval.Seconds()))
	fmt.Fprintf(w, "  Hold multiplier:   %d\n", holdMult)
	fmt.Fprintf(w, "  Hold time:         %ds\n", ttlSeconds)
	if len(cfg.Interfaces) > 0 {
		var ifNames []string
		for _, iface := range cfg.Interfaces {
			if iface.Disable {
				ifNames = append(ifNames, iface.Name+" (disabled)")
			} else {
				ifNames = append(ifNames, iface.Name)
			}
		}
		fmt.Fprintf(w, "  Interfaces:        %s\n", strings.Join(ifNames, ", "))
	}
	if neighbours >= 0 {
		fmt.Fprintf(w, "  Neighbors:         %d\n", neighbours)
	}
}

// Neighbor represents a discovered LLDP neighbor on an interface.
//
// ChassisID/PortID hold the CANONICAL DISPLAY form of the identifier (see
// decodeChassisID/decodePortID): a MAC renders colon-separated, a network
// address renders as its IP literal (or an iana-<family>:<hex> form for a
// non-IP family), other binary or non-printable identifiers render hex, and
// printable text is stored sanitized verbatim. ChassisSubtype/PortSubtype
// carry the wire subtype byte alongside, and the neighbor TABLE KEY is built
// from the RAW identity bytes, never from these display strings — two
// identifiers that merely LOOK alike (or that lossy sanitization used to fold
// together) are distinct MSAPs (#16673).
type Neighbor struct {
	ChassisID      string // canonical display form of the chassis identifier
	ChassisSubtype int    // wire Chassis ID subtype (IEEE 802.1AB Table 8-2)
	PortID         string // canonical display form of the port identifier
	PortSubtype    int    // wire Port ID subtype (IEEE 802.1AB Table 8-3)
	TTL            int    // advertised hold time in seconds
	SystemName     string
	SystemDesc     string
	PortDesc       string
	LastSeen       time.Time
	ExpiresAt      time.Time
	Interface      string // local interface where neighbor was seen

	// rawChassis/rawPort are the post-subtype wire bytes of the Chassis/Port
	// ID TLVs. They are the identity the neighbor is keyed by; the display
	// strings above are derived from them and must never be keyed on, because
	// distinct raw values can share one display string. Unexported: only
	// ParseTLVs populates them, and only rxLoop turns them into a table key.
	rawChassis []byte
	rawPort    []byte
}

// LLDPInterface holds per-interface LLDP configuration.
type LLDPInterface struct {
	Name    string
	Disable bool // per-interface disable
}

// LLDPConfig holds LLDP protocol configuration.
type LLDPConfig struct {
	Interfaces     []LLDPInterface // interfaces to enable LLDP on
	Interval       int             // transmit interval in seconds (0 = default 30)
	HoldMultiplier int             // hold multiplier (0 = default 4)
	SystemName     string          // system name TLV (defaults to hostname)
	SystemDesc     string          // system description TLV
	Disable        bool            // globally disable LLDP
	// ChassisMAC is the single system-wide Chassis ID (MAC subtype)
	// advertised on EVERY LLDP-enabled port (#14618). The Chassis ID
	// identifies the system (IEEE 802.1AB lldpLocChassisId is a scalar
	// of the local system data), not the transmitting port, so it must
	// not be derived per-port. Empty/invalid: Apply derives the
	// deterministic smallest usable MAC among the resolved interfaces.
	ChassisMAC net.HardwareAddr
}

// dedupInterfaces15776 collapses duplicate same-name entries (#15776).
// A disable on ANY entry wins (fail closed), keyed by kernel name so
// `ge-0/0/0` and `ge-0-0-0` spellings of one device also merge. First
// occurrence order is preserved. Defense-in-depth behind the
// config compiler merge: a hand-built or future-producer config with
// duplicates must not spawn duplicate sessions for one interface.
func dedupInterfaces15776(ifaces []LLDPInterface) []LLDPInterface {
	seen := make(map[string]int, len(ifaces))
	out := make([]LLDPInterface, 0, len(ifaces))
	for _, ifc := range ifaces {
		k := config.LinuxIfName(ifc.Name)
		if i, ok := seen[k]; ok {
			if ifc.Disable {
				out[i].Disable = true
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, ifc)
	}
	return out
}

// neighborKey identifies a learned LLDP neighbor: the MSAP identity of
// IEEE 802.1AB — (chassis ID subtype, chassis ID) + (port ID subtype, port
// ID) — scoped to the local interface the frame arrived on.
//
// It is a STRUCT of the RAW identity components rather than a separator-joined
// string, and that is the whole point (#7176 C179-026). Two of its components
// are peer-controlled TLV bytes taken straight off the wire by ParseTLVs, and
// port IDs legitimately contain "/" (a Junos-style `ge-0/0/1`). A
// "%s/%s/%s"-formatted key therefore cannot represent them unambiguously:
// chassis="a/b" port="c" and chassis="a" port="b/c" format to the same string.
//
// That ambiguity was not cosmetic. A TTL=0 LLDPDU is an explicit withdrawal
// (IEEE 802.1AB) and withdrawNeighbor deletes by key, so a peer able to choose
// its own ChassisID/PortID could forge the key of a DIFFERENT neighbor and
// evict an entry it does not own — remote-input-driven deletion of another
// peer's state.
//
// The key carries the raw post-subtype bytes (as strings, Go's byte-string
// map-key form) and the subtype bytes — NOT the canonical display strings
// (#16673). Before #16673 the display strings WERE the key components, after
// lossy sanitization: binary port/chassis IDs (MAC-address port ID, network-
// address chassis ID) were folded through sanitizeTLVString, which maps
// controls to spaces and invalid UTF-8 to U+FFFD, so genuinely distinct
// neighbours under one chassis (two NICs of one host, say) collapsed onto one
// key, flapped over each other, and either one's TTL=0 withdrawal removed the
// other. Keying the raw bytes plus subtype makes that collision
// unrepresentable while leaving the display form free to be canonical.
//
// A comparable struct makes each collision UNREPRESENTABLE rather than
// escaped: there is no separator to smuggle, so no escaping rule to get wrong
// later and no encoder/decoder pair that can drift apart.
type neighborKey struct {
	Iface          string
	ChassisSubtype int
	ChassisID      string // raw post-subtype wire bytes
	PortSubtype    int
	PortID         string // raw post-subtype wire bytes
}

// neighborKeyFor builds the table key for a neighbor learned on ifaceName.
//
// Split out of the receive loop so the REAL construction is drivable by a test.
// The collisions this key type exists to prevent are created exactly here —
// where peer-controlled TLV bytes become a key — and a test that assembles keys
// by hand cannot observe a regression at this site: it would keep passing while
// the production path went back to keying the display strings.
//
// Neighbor values built by hand (tests, table seeds) carry subtypes and raw
// bytes directly. When raw bytes are absent but a subtype is set — a dormant
// subtype-only key over display text — the display string stands in for the raw
// identity, so same-subtype display-distinct neighbors still key distinctly.
// A zero subtype means the caller holds legacy display-only identity, which
// keys on the display strings exactly as before.
func neighborKeyFor(ifaceName string, n *Neighbor) neighborKey {
	k := neighborKey{
		Iface:          ifaceName,
		ChassisSubtype: n.ChassisSubtype,
		ChassisID:      string(n.rawChassis),
		PortSubtype:    n.PortSubtype,
		PortID:         string(n.rawPort),
	}
	if len(n.rawChassis) == 0 && n.ChassisSubtype != 0 {
		k.ChassisID = n.ChassisID
	}
	if len(n.rawPort) == 0 && n.PortSubtype != 0 {
		k.PortID = n.PortID
	}
	if n.ChassisSubtype == 0 && n.PortSubtype == 0 {
		k.ChassisID = n.ChassisID
		k.PortID = n.PortID
	}
	return k
}

// Manager runs LLDP transmit/receive goroutines and maintains the neighbor table.
type Manager struct {
	// lifecycleMu serializes the Apply/Stop generation transition. Apply (a
	// config commit) and Stop (daemon shutdown) can run concurrently — the
	// shutdown path calls Stop() without the applySem that Apply runs under, so
	// a SIGTERM mid-commit races them. Without this lock that race is real
	// (#5121): Apply's wg.Add(1) races Stop's wg.Wait() (a WaitGroup misuse that
	// can panic or lose a goroutine from the join), the m.cancel write/read is a
	// data race, and Stop can snapshot the session set before Apply finishes
	// publishing later sessions — leaving those interfaces' RX goroutines parked
	// in recv forever (their fds never get closed), which hangs shutdown and
	// leaks sockets/goroutines. Holding lifecycleMu across the whole transition
	// makes each of build (Apply) and teardown (Stop) atomic with respect to the
	// other.
	//
	// It is deliberately NOT m.mu: the TX/RX/expiry goroutines take only m.mu
	// (never lifecycleMu), so holding lifecycleMu across stopLocked's wg.Wait()
	// cannot deadlock against the goroutines being joined. Apply calls the
	// internal stopLocked() (not Stop()) to avoid a self-deadlock on the
	// non-reentrant lock.
	lifecycleMu sync.Mutex

	mu sync.RWMutex
	// neighbors is partitioned by receiving interface name so admitting a new
	// neighbor on one interface never scans unrelated interfaces under the
	// writer lock (#19961). Each inner map is bounded to
	// maxNeighborsPerInterface entries and keyed by the full raw MSAP key.
	neighbors map[string]map[neighborKey]*Neighbor
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	// sessions are the per-interface RX/TX sockets for the current Apply
	// generation. Stop() signals each session's wake eventfd to unblock the
	// RX goroutine parked in ppoll, joins the goroutines, and only then
	// closes the sockets (#16669). Guarded by mu.
	sessions []*ifSession
	// wildcardInventory records the exact sorted non-loopback host-interface
	// inventory (with per-interface disable exclusions applied) that the last
	// Apply expanded over when `interface all` was enabled (#19957). Guarded
	// by mu and cleared by stopLocked.
	wildcardInventory []string

	// applyCount counts Apply() calls. It exists so the daemon's day-2 reconcile
	// diff-guard (#2372) can be regression-tested — an unrelated commit must not
	// re-Apply (which would Stop()/rebuild the generation and wipe the neighbor
	// table). Atomic so a test reading it does not race a concurrent Apply.
	applyCount atomic.Uint64

	// capEvictLastWarn rate-limits the per-interface "neighbor table full"
	// warning. Keyed by interface name and guarded by mu; see #4044.
	capEvictLastWarn map[string]time.Time
}

// ifSession owns the RX and TX AF_PACKET sockets for one interface for the life
// of an Apply() generation (#16669).
//
// Receive wakeup: rxLoop must NOT park in a bare Recvfrom on rxFD. On Linux,
// close(2) — and shutdown(2), which returns ENOTCONN on a connectionless
// AF_PACKET socket — do NOT reliably wake a Recvfrom already parked on that
// fd: the in-flight syscall keeps its reference to the old file description
// and stays blocked until a frame arrives, and the freed fd number can be
// reused by an unrelated socket which the parked recv then reads from. Stop
// therefore wakes recv through the shared linuxsock.PpollRecv primitive
// (#17231): recv ppolls on {RX fd, wake eventfd} and signalStop writes
// the wake eventfd. The sockets themselves are closed only by close,
// which stopLocked calls AFTER wg.Wait() has joined rxLoop
// (signal → wait → close), so no recv can ever be in flight on a
// closed or reused fd.
type ifSession struct {
	iface        *net.Interface
	kernelName   string               // resolved kernel ifname used for interfaceByNameFn (#19958)
	boundIfIndex int                  // numeric ifindex bound at session creation (#19958)
	rx           *linuxsock.PpollRecv // RX AF_PACKET bound to ifindex, ETH_P_LLDP
	txFD         int                  // AF_PACKET for periodic Sendto, opened once and reused (<0 for fd-less stub)
	closeOnce    sync.Once
	stopCh       chan struct{} // optional wake channel for fd-less test stubs
	stopOnce     sync.Once

	// recvFn, when non-nil, replaces the real ppoll/Recvfrom-based recv. It is
	// the test seam for exercising rxLoop's transient-error handling (EINTR /
	// EAGAIN retry vs fatal exit) and the PACKET_OUTGOING self-frame filter
	// deterministically, without a real socket or signal delivery. The middle
	// return value is the AF_PACKET sll_pkttype of the received frame (e.g.
	// unix.PACKET_HOST for an inbound peer frame, unix.PACKET_OUTGOING for the
	// host's own transmitted frame looped back on the socket). Production leaves
	// it nil.
	recvFn func(buf []byte) (int, int, error)
}

// rxFD returns the RX socket fd (tests / diagnostics). Valid until close.
func (s *ifSession) rxFD() int {
	if s.rx == nil {
		return -1
	}
	return s.rx.FD()
}

// txProtocol is the protocol argument for the LLDP TX socket. It is 0, not
// ETH_P_ALL: a non-zero protocol on an unbound AF_PACKET socket registers
// a global packet tap, so every frame on the host would be cloned to each
// LLDP TX socket until its receive buffer fills (#15235 A51-04). Sendto
// supplies the LLDP ethertype and interface explicitly, so TX needs no
// protocol filter and no bind.
const txProtocol = 0

// IsAllInterface reports whether name is the Junos `all` wildcard for
// `protocols lldp interface all` (#14617). Matching is exact and
// case-sensitive: interface names are case-sensitive kernel names, and
// only the documented lower-case wildcard is special.
func IsAllInterface(name string) bool { return name == "all" }

// interfacesFn enumerates kernel interfaces for the `all` expansion.
// It is the same host inventory net.InterfaceByName consults, behind a
// seam so tests can present a managed set without host devices.
var interfacesFn = net.Interfaces

// interfaceByNameFn is the interface-resolution seam. Tests override it to
// assert Apply resolves the kernel (dash-form) device name before the lookup,
// and to avoid depending on a host device being present.
var interfaceByNameFn = net.InterfaceByName

// newIfSessionFn is the construction seam for ifSession. Tests override it to
// inject an AF_PACKET session (in a private netns) or a recvFn stub so the
// Stop-unblocks-recv contract can be exercised; the socketpair seam it
// replaced could not reproduce the AF_PACKET close-does-not-wake defect
// (#16669).
var newIfSessionFn = newIfSession

// newIfSession opens and binds the RX socket, creates the wake eventfd, and
// opens the TX socket for one interface. All fds live for the Apply
// generation and are released by close() after rxLoop has returned.
func newIfSession(iface *net.Interface) (*ifSession, error) {
	rxFD, err := linuxsock.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(etherTypeLLDP)))
	if err != nil {
		return nil, fmt.Errorf("lldp: rx socket: %w", err)
	}
	if err := unix.Bind(rxFD, &unix.SockaddrLinklayer{
		Protocol: htons(etherTypeLLDP),
		Ifindex:  iface.Index,
	}); err != nil {
		unix.Close(rxFD)
		return nil, fmt.Errorf("lldp: rx bind: %w", err)
	}
	// The wake eventfd inside PpollRecv is what makes recv cancellable
	// (#16669/#17231): recv ppolls on {rxFD, wakeFD} instead of parking
	// in Recvfrom, so Stop never needs close/shutdown on rxFD to wake it.
	rx, err := linuxsock.NewPpollRecv(rxFD)
	if err != nil {
		unix.Close(rxFD)
		return nil, fmt.Errorf("lldp: wake eventfd: %w", err)
	}

	txFD, err := linuxsock.Socket(unix.AF_PACKET, unix.SOCK_RAW, txProtocol)
	if err != nil {
		rx.Close()
		return nil, fmt.Errorf("lldp: tx socket: %w", err)
	}

	return &ifSession{
		iface:        iface,
		kernelName:   iface.Name,
		boundIfIndex: iface.Index,
		rx:           rx,
		txFD:         txFD,
	}, nil
}

// errRecvStopped is returned by recv when signalStop has fired. rxLoop maps
// it (via ctx cancellation, checked before the error classification) to a
// clean return; it never reaches the operational-error backoff path while
// the context is live because only Stop signals the wake fd.
var errRecvStopped = linuxsock.ErrWakeStopped

// recv reads one frame from the RX socket via linuxsock.PpollRecv. It
// returns the number of bytes read and
// the AF_PACKET packet type (sll_pkttype) from the returned sockaddr_ll. The
// packet type lets rxLoop distinguish a genuine inbound peer frame
// (PACKET_HOST / PACKET_MULTICAST / PACKET_BROADCAST) from the host's own
// transmitted frame that the kernel loops back on the same AF_PACKET socket
// (PACKET_OUTGOING). Without that distinction the daemon learns its own LLDP
// advertisements as a neighbor (#2992).
//
// If both the socket and the wake are ready the frame wins — the wake
// is level-triggered on the eventfd counter, so no wakeup is lost by
// preferring the frame; rxLoop checks ctx after the successful recv and
// exits before looping.
func (s *ifSession) recv(buf []byte) (int, int, error) {
	if s.recvFn != nil {
		return s.recvFn(buf)
	}
	n, from, err := s.rx.Recv(buf)
	if err != nil {
		return n, 0, err
	}
	pkttype := 0
	if sll, ok := from.(*unix.SockaddrLinklayer); ok {
		pkttype = int(sll.Pkttype)
	}
	return n, pkttype, err
}

// send transmits an LLDP frame to the multicast destination on the bound
// interface over the reused TX socket.
func (s *ifSession) send(frame []byte) error {
	if s.txFD < 0 {
		return nil
	}
	addr := &unix.SockaddrLinklayer{
		Protocol: htons(etherTypeLLDP),
		Ifindex:  s.iface.Index,
		Halen:    6,
	}
	copy(addr.Addr[:6], LLDPMulticast)
	return unix.Sendto(s.txFD, frame, 0, addr)
}

// signalStop wakes a recv parked in ppoll on the wake eventfd. It is
// idempotent: Stop signals once, then joins rxLoop, then closes.
// Sessions built by tests with only a recvFn stub (rx == nil) wake via stopCh
// when provided; production sessions always carry a real PpollRecv.
func (s *ifSession) signalStop() {
	if s.stopCh != nil {
		s.stopOnce.Do(func() { close(s.stopCh) })
	}
	if s.rx == nil {
		return
	}
	s.rx.SignalStop()
}

// close releases the RX socket + wake eventfd (via PpollRecv) and the
// TX socket. It is idempotent
// (closeOnce) so a double-close from a racing Stop cannot panic or
// double-free.
//
// close MUST only run after rxLoop has returned (stopLocked: signalStop →
// wg.Wait() → close, #16669). Closing rxFD while a Recvfrom is parked on it
// does not wake that syscall on Linux and frees the fd number for reuse
// under the parked reader; the ppoll wakeup plus this ordering makes that
// state unreachable. No shutdown() is issued: it is ENOTCONN on AF_PACKET
// and was never the wake mechanism.
func (s *ifSession) close() {
	s.closeOnce.Do(func() {
		if s.rx != nil {
			rxFD := s.rx.FD()
			s.rx.Close()
			if s.txFD != rxFD {
				unix.Close(s.txFD)
			}
		} else if s.txFD > 0 {
			unix.Close(s.txFD)
		}
	})
}

// New creates a new LLDP manager.
func New() *Manager {
	return &Manager{
		neighbors:        make(map[string]map[neighborKey]*Neighbor),
		capEvictLastWarn: make(map[string]time.Time),
	}
}

// Apply starts LLDP on the configured interfaces.
//
// It holds lifecycleMu for the entire generation transition so a concurrent
// Stop() (daemon shutdown) cannot interleave with the teardown-then-rebuild:
// the tear-down of the previous generation, the cancel/session publication of
// the new one, and every wg.Add(1) all happen atomically with respect to a
// racing Stop (#5121). The internal teardown uses stopLocked() (not Stop) to
// avoid re-acquiring the non-reentrant lifecycleMu.
// #6794: Apply is PARTIAL and reports it. Each configured interface is brought
// up independently and a failure skips just that one — so a "successful" call
// can leave part of the generation dark. It returns the interfaces that failed
// NAME RESOLUTION, which is the recoverable half: the NIC is simply not there
// yet (renamed later by a .link file, created later as a VLAN/tunnel, or not
// yet up). A caller that guards on unchanged config MUST consult this, or the
// reconcile that would have recovered those interfaces is skipped forever.
//
// A socket-setup failure (CAP_NET_RAW, bind) is deliberately NOT reported here:
// it is logged and the interface is skipped, but it does not self-heal within a
// process the way an absent NIC does, so surfacing it as retry debt would make
// every later commit rebuild the whole generation — wiping the neighbor table
// on a condition that will not change.
func (m *Manager) Apply(ctx context.Context, cfg *LLDPConfig) (unresolved []string) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.applyCount.Add(1)
	m.stopLocked()

	if cfg == nil || cfg.Disable || len(cfg.Interfaces) == 0 {
		return nil
	}

	lldpCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel

	// #8642: bounded at the conversion. The old `interval <= 0` check below is
	// blind to overflow — past MaxDurationSeconds the multiply wraps to a
	// 512ns-multiple POSITIVE residue, which sails through it and makes txLoop
	// emit an LLDP frame every 512ns on every configured interface.
	interval, _, ttl := EffectiveTiming(cfg)

	sysName := cfg.SystemName
	if sysName == "" {
		sysName = "xpf"
	}

	// #14617: expand the Junos `interface all` wildcard to every managed
	// (kernel-enumerated) interface, minus per-interface `disable` entries
	// and minus interfaces explicitly enabled (started once, below).
	// Without this, "all" was handed to InterfaceByName as a kernel device
	// name, never resolved, and LLDP ran nowhere with only a Warn.
	// #15776: collapse duplicates (disable wins) before expansion so
	// one interface never gets duplicate sessions.
	effective, wildcardNames, allUnresolved := expandAllInterfaces(dedupInterfaces15776(cfg.Interfaces))
	if allUnresolved {
		unresolved = append(unresolved, "all")
	}
	// #19957: record the exact expansion inventory captured during this Apply
	// generation so callers never resample host interfaces post-Apply.
	m.mu.Lock()
	if len(wildcardNames) > 0 {
		m.wildcardInventory = append([]string(nil), wildcardNames...)
	} else {
		m.wildcardInventory = nil
	}
	m.mu.Unlock()

	// #14618: resolve the ONE system chassis ID for this generation
	// before spawning any TX goroutine. Two passes over the effective
	// interfaces: resolve them all first (a socket failure on one port
	// must not change the chassis another port advertises), then open
	// sessions. The fallback is the smallest usable MAC among the
	// resolved interfaces — deterministic and stable for a fixed
	// interface set, regardless of config order.
	type resolvedIface struct {
		cfg        LLDPInterface
		kernelName string
		iface      *net.Interface
	}
	var resolved []resolvedIface
	var resolvedIfaces []*net.Interface
	for _, lldpIf := range effective {
		if lldpIf.Disable {
			continue
		}
		// Config interfaces carry Junos display names (ge-0/0/0, reth0.50);
		// xpfd renames the kernel device to dash form (ge-0-0-0) via .link
		// files, so net.InterfaceByName must be handed the kernel name — a
		// slash never appears in a kernel ifname and the lookup would fail,
		// silently skipping LLDP on exactly the renamed data ports. LinuxIfName
		// is a no-op on a name that is already kernel-form (no slash).
		kernelName := config.LinuxIfName(lldpIf.Name)
		iface, err := interfaceByNameFn(kernelName)
		if err != nil {
			slog.Warn("LLDP: interface not found", "interface", lldpIf.Name,
				"kernel", kernelName, "err", err)
			// #6794: REPORTED, not just logged. This is the recoverable
			// failure — the interface simply is not there yet (renamed later,
			// created later, brought up later) — so the caller needs to know
			// this generation is incomplete, or its unchanged-config guard
			// will skip the reconcile that would have fixed it.
			unresolved = append(unresolved, lldpIf.Name)
			continue
		}
		resolved = append(resolved, resolvedIface{cfg: lldpIf, kernelName: kernelName, iface: iface})
		resolvedIfaces = append(resolvedIfaces, iface)
	}
	chassisMAC := resolveChassisMAC(cfg.ChassisMAC, resolvedIfaces)

	for _, r := range resolved {
		lldpIf := r.cfg
		iface := r.iface
		// Open the RX+TX sockets once for this interface. A CAP_NET_RAW or bind
		// failure now surfaces here (logged, interface skipped) instead of
		// silently per-frame.
		sess, err := newIfSessionFn(iface)
		if err != nil {
			slog.Warn("LLDP: socket setup failed, skipping interface",
				"interface", lldpIf.Name, "err", err)
			continue
		}
		sess.kernelName = r.kernelName
		if sess.boundIfIndex == 0 {
			sess.boundIfIndex = iface.Index
		}
		m.mu.Lock()
		m.sessions = append(m.sessions, sess)
		m.mu.Unlock()

		// Start TX goroutine.
		m.wg.Add(1)
		go func(sess *ifSession) {
			defer m.wg.Done()
			m.txLoop(lldpCtx, sess, interval, ttl, sysName, cfg.SystemDesc, chassisMAC)
		}(sess)

		// Start RX goroutine.
		m.wg.Add(1)
		go func(sess *ifSession) {
			defer m.wg.Done()
			m.rxLoop(lldpCtx, sess)
		}(sess)

		slog.Info("LLDP started", "interface", lldpIf.Name, "interval", interval)
	}

	sort.Strings(unresolved)

	// Start neighbor expiry goroutine.
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.expiryLoop(lldpCtx)
	}()
	return unresolved
}

// expandAllInterfaces returns the effective interface list for Apply.
// Without an enabled `all` entry it returns ifaces unchanged (no host
// enumeration on the common path). With `all`, it enumerates kernel
// interfaces via interfacesFn, drops loopback, drops names disabled by
// a per-interface entry (either spelling), and drops names already
// explicitly enabled (they keep their authored entry and run once).
// Remaining enumerated names are appended in sorted order. If
// enumeration fails, allUnresolved is true so the caller reports "all"
// as #6794 retry debt; a late-appearing interface then triggers
// recovery through InterfaceResolvable.
func expandAllInterfaces(ifaces []LLDPInterface) (effective []LLDPInterface, wildcardNames []string, allUnresolved bool) {
	hasAll := false
	for _, ifc := range ifaces {
		if IsAllInterface(ifc.Name) && !ifc.Disable {
			hasAll = true
			break
		}
	}
	if !hasAll {
		return ifaces, nil, false
	}
	disabled := make(map[string]bool)
	enabled := make(map[string]bool)
	for _, ifc := range ifaces {
		if IsAllInterface(ifc.Name) {
			continue
		}
		k := config.LinuxIfName(ifc.Name)
		if ifc.Disable {
			disabled[k] = true
		} else {
			enabled[k] = true
		}
	}
	hostIfs, err := interfacesFn()
	if err != nil {
		slog.Warn("LLDP: enumerate interfaces for `all` expansion failed", "err", err)
		out := make([]LLDPInterface, 0, len(ifaces))
		for _, ifc := range ifaces {
			if !IsAllInterface(ifc.Name) {
				out = append(out, ifc)
			}
		}
		return out, nil, true
	}
	wildcardNames = filterWildcardHostNames(hostIfs, disabled)
	var extra []string
	for _, name := range wildcardNames {
		if enabled[config.LinuxIfName(name)] {
			continue
		}
		extra = append(extra, name)
	}
	out := make([]LLDPInterface, 0, len(ifaces)+len(extra))
	for _, ifc := range ifaces {
		if !IsAllInterface(ifc.Name) {
			out = append(out, ifc)
		}
	}
	for _, name := range extra {
		out = append(out, LLDPInterface{Name: name})
	}
	return out, wildcardNames, false
}

func filterWildcardHostNames(hostIfs []net.Interface, disabled map[string]bool) []string {
	seen := make(map[string]bool)
	var names []string
	for _, hi := range hostIfs {
		name := hi.Name
		if name == "" || name == "lo" || hi.Flags&net.FlagLoopback != 0 {
			continue
		}
		k := config.LinuxIfName(name)
		if disabled[k] || seen[k] {
			continue
		}
		seen[k] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func disabledIfNames(ifaces []LLDPInterface) map[string]bool {
	deduped := dedupInterfaces15776(ifaces)
	disabled := make(map[string]bool)
	for _, ifc := range deduped {
		if IsAllInterface(ifc.Name) {
			continue
		}
		if ifc.Disable {
			disabled[config.LinuxIfName(ifc.Name)] = true
		}
	}
	return disabled
}

// ManagedInterfaceNamesForConfig returns sorted non-loopback kernel names
// eligible for `interface all` under cfg (applying the same per-interface
// disable exclusions as Apply). ok is false if host enumeration fails so
// callers do not churn on an inconclusive enumeration (#19957).
func ManagedInterfaceNamesForConfig(cfg *LLDPConfig) ([]string, bool) {
	hostIfs, err := interfacesFn()
	if err != nil {
		return nil, false
	}
	var disabled map[string]bool
	if cfg != nil {
		disabled = disabledIfNames(cfg.Interfaces)
	}
	return filterWildcardHostNames(hostIfs, disabled), true
}

// WildcardInventory returns a copy of the exact sorted host-interface
// inventory that the last Apply expanded over when `interface all` was
// enabled (with per-interface disable exclusions applied). Returns nil when
// stopped or when `all` was not enabled (#19957).
func (m *Manager) WildcardInventory() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.wildcardInventory) == 0 {
		return nil
	}
	return append([]string(nil), m.wildcardInventory...)
}

// SessionBinding records one active session's resolved kernel interface name
// and bound numeric ifindex (#19958).
type SessionBinding struct {
	KernelName string
	IfIndex    int
}

// SessionBindings returns a snapshot of active sessions' kernel names and
// bound numeric ifindices (#19958).
func (m *Manager) SessionBindings() []SessionBinding {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.sessions) == 0 {
		return nil
	}
	out := make([]SessionBinding, 0, len(m.sessions))
	for _, s := range m.sessions {
		if s == nil {
			continue
		}
		name := s.kernelName
		idx := s.boundIfIndex
		if s.iface != nil {
			if name == "" {
				name = s.iface.Name
			}
			if idx == 0 {
				idx = s.iface.Index
			}
		}
		out = append(out, SessionBinding{KernelName: name, IfIndex: idx})
	}
	return out
}

// HasReplacedSessionInterface reports whether any active LLDP session's kernel
// interface name now resolves to a confirmed different positive kernel ifindex
// than the one its sockets are bound to (#19958). A transient lookup error or
// non-positive index is treated as inconclusive and does not trigger a rebuild.
func (m *Manager) HasReplacedSessionInterface() bool {
	for _, b := range m.SessionBindings() {
		if b.KernelName == "" || b.IfIndex <= 0 {
			continue
		}
		cur, err := interfaceByNameFn(b.KernelName)
		if err != nil || cur == nil || cur.Index <= 0 {
			continue
		}
		if cur.Index != b.IfIndex {
			return true
		}
	}
	return false
}

// ExpandsAllInterfaces reports whether the enabled set contains the
// `all` wildcard, so the daemon recovery guard can re-apply when the
// host interface inventory grows (#14617, extending #6794).
func ExpandsAllInterfaces(cfg *LLDPConfig) bool {
	if cfg == nil {
		return false
	}
	for _, ifc := range cfg.Interfaces {
		if IsAllInterface(ifc.Name) && !ifc.Disable {
			return true
		}
	}
	return false
}

// AllInterfacesResolvable reports whether at least one non-loopback
// kernel interface exists for the `all` expansion to cover.
func AllInterfacesResolvable() bool {
	hostIfs, err := interfacesFn()
	if err != nil {
		return false
	}
	for _, hi := range hostIfs {
		if hi.Name != "" && hi.Name != "lo" && hi.Flags&net.FlagLoopback == 0 {
			return true
		}
	}
	return false
}

// ManagedInterfaceNames returns sorted non-loopback kernel names.
// Used by the daemon recovery guard to detect inventory growth under
// an `all` config without re-applying on every commit.
func ManagedInterfaceNames() []string {
	hostIfs, err := interfacesFn()
	if err != nil {
		return nil
	}
	var names []string
	for _, hi := range hostIfs {
		if hi.Name == "" || hi.Name == "lo" || hi.Flags&net.FlagLoopback != 0 {
			continue
		}
		names = append(names, hi.Name)
	}
	sort.Strings(names)
	return names
}

// InterfaceResolvable reports whether a configured LLDP interface name resolves
// to a kernel interface right now (#6794). It is the same lookup Apply performs
// — the SAME name conversion and the SAME seam — so a caller deciding whether a
// previously-unresolved interface has appeared cannot disagree with the code
// that will act on that decision.
func InterfaceResolvable(name string) bool {
	if IsAllInterface(name) {
		return AllInterfacesResolvable()
	}
	_, err := interfaceByNameFn(config.LinuxIfName(name))
	return err == nil
}

// Stop halts all LLDP goroutines and clears the neighbor table. It holds
// lifecycleMu so a concurrent Apply() (config commit) cannot interleave its
// build with this teardown (#5121); the actual work is in stopLocked.
func (m *Manager) Stop() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopLocked()
}

// stopLocked performs the generation teardown. The caller MUST hold
// lifecycleMu (Stop acquires it; Apply already holds it), which is what
// serializes the cancel/wg access against a racing Apply/Stop.
//
// Ordering is load-bearing (#16669): cancel the context (stops the
// timer-driven TX and expiry loops), then signalStop every session (wakes
// any RX goroutine parked in ppoll on the wake eventfd), then wg.Wait(),
// and only AFTER the join close the sockets. Closing rxFD before the join
// was the pre-fix design: close does not wake a Recvfrom parked on an
// AF_PACKET socket, so Stop blocked until a frame arrived (forever on a
// silent link), and the freed fd number could be reused under the parked
// reader. Signal → wait → close makes Stop bounded on silent links and
// ensures no recv is ever in flight on a closed or reused fd.
func (m *Manager) stopLocked() {
	m.mu.Lock()
	sessions := m.sessions
	m.sessions = nil
	m.wildcardInventory = nil
	m.mu.Unlock()

	if m.cancel != nil {
		m.cancel()
		// Wake every RX goroutine parked in ppoll, then join, then close.
		for _, s := range sessions {
			s.signalStop()
		}
		m.wg.Wait()
		m.cancel = nil
		for _, s := range sessions {
			s.close()
		}
	} else {
		// Defensive: close any sessions even if cancel was never set (no
		// goroutines should be running, but never leak an fd).
		for _, s := range sessions {
			s.close()
		}
	}

	m.mu.Lock()
	m.neighbors = make(map[string]map[neighborKey]*Neighbor)
	m.capEvictLastWarn = make(map[string]time.Time)
	m.mu.Unlock()
}

// Running reports whether a live LLDP generation is active — i.e. Apply() has
// started the TX/RX/expiry goroutines and Stop() has not since torn them down.
// It lets the daemon's day-2 reconcile (and tests of it) observe the
// start/stop transition without reaching into unexported fields. The result is
// the m.sessions snapshot: Apply appends sessions under mu and Stop nils them
// under mu, so a non-empty session set is the race-free witness that a
// generation is live (cancel is set/cleared by the apply-serialized caller, but
// sessions are the mu-guarded state). A generation with zero usable interfaces
// (all InterfaceByName lookups failed) reports false — there is nothing running
// to reconcile away.
func (m *Manager) Running() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions) > 0
}

// ApplyCount returns the number of times Apply() has been called on this
// manager. It exists for the day-2 reconcile diff-guard regression test
// (#2372): an unrelated commit must leave this unchanged.
func (m *Manager) ApplyCount() uint64 {
	return m.applyCount.Load()
}

// Neighbors returns a sorted snapshot of all discovered neighbors.
func (m *Manager) Neighbors() []*Neighbor {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.neighborsSnapshotLocked()
}

// neighborsSnapshotLocked returns a deterministic sorted copy of all neighbors.
// Caller must hold m.mu (read or write).
func (m *Manager) neighborsSnapshotLocked() []*Neighbor {
	total := 0
	for _, bucket := range m.neighbors {
		total += len(bucket)
	}
	if total == 0 {
		return nil
	}
	type entry struct {
		key neighborKey
		n   *Neighbor
	}
	entries := make([]entry, 0, total)
	for _, bucket := range m.neighbors {
		for k, n := range bucket {
			entries = append(entries, entry{key: k, n: n})
		}
	}
	// Deterministic order, field by field over the full MSAP key (interface,
	// chassis subtype+raw bytes, port subtype+raw bytes). Sorting the fields
	// directly keeps that without reintroducing a separator, and ordering by
	// the raw identity keeps display-equal neighbours in a stable order.
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i].key, entries[j].key
		if a.Iface != b.Iface {
			return a.Iface < b.Iface
		}
		if a.ChassisSubtype != b.ChassisSubtype {
			return a.ChassisSubtype < b.ChassisSubtype
		}
		if a.ChassisID != b.ChassisID {
			return a.ChassisID < b.ChassisID
		}
		if a.PortSubtype != b.PortSubtype {
			return a.PortSubtype < b.PortSubtype
		}
		return a.PortID < b.PortID
	})

	out := make([]*Neighbor, 0, len(entries))
	for _, e := range entries {
		cp := *e.n
		out = append(out, &cp)
	}
	return out
}

// txLoop periodically sends LLDP frames on the session's interface, reusing the
// session's TX socket for every advertisement.
func (m *Manager) txLoop(ctx context.Context, sess *ifSession, interval time.Duration, ttl int, sysName, sysDesc string, chassisMAC net.HardwareAddr) {

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Send first frame immediately.
	m.sendFrame(sess, ttl, sysName, sysDesc, chassisMAC)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.sendFrame(sess, ttl, sysName, sysDesc, chassisMAC)
		}
	}
}

// sendFrame builds and sends a single LLDP frame over the session's reused TX
// socket. The Ethernet source stays the transmitting port's MAC; the
// Chassis ID TLV carries the system-wide chassisMAC (#14618). An empty
// chassisMAC (no usable MAC anywhere) leaves BuildFrame's per-frame
// source as the chassis, preserving the old single-interface behaviour.
func (m *Manager) sendFrame(sess *ifSession, ttl int, sysName, sysDesc string, chassisMAC net.HardwareAddr) {
	iface := sess.iface
	chassis := chassisMAC
	if len(chassis) == 0 {
		chassis = iface.HardwareAddr
	}
	frame, err := buildFrame(iface.HardwareAddr, chassis, iface.Name, ttl, sysName, sysDesc)
	if err != nil {
		// Fail closed: skip this advertisement rather than send a malformed
		// frame with a wrapped TLV length (#2036).
		slog.Warn("LLDP TX: skipping frame with overlength TLV", "interface", iface.Name, "err", err)
		return
	}

	if err := sess.send(frame); err != nil {
		slog.Debug("LLDP TX: send error", "interface", iface.Name, "err", err)
	}
}

// rxErrorBackoff is how long rxLoop waits after an unexpected (non-transient,
// non-shutdown) recv error before retrying. A persistent operational error
// (e.g. an interface flapped down so recv keeps erroring) must not become a
// tight busy-spin, but it also must not permanently kill the receiver — nothing
// restarts rxLoop within a generation. rxLoop lives only for the life of the
// Apply() that started it; the daemon re-Apply()s only on a `protocols lldp`
// change (#2372 diff-guard), which Stop()s the old generation and starts a
// fresh one. So a permanent exit on a transient flap would silently kill
// discovery until the next LLDP config change or a daemon restart. A var so
// tests can shrink it; production keeps the 1s default.
var rxErrorBackoff = 1 * time.Second

// rxLoop receives LLDP frames on the session's interface and updates the
// neighbor table. recv blocks in PpollRecv's ppoll until a frame
// arrives or Stop signals the wake eventfd (#16669). On Stop the wake makes
// recv return errRecvStopped and, because the context is cancelled, the
// loop exits promptly; after every successful recv the loop re-checks ctx
// before processing or looping, so a frame that raced the Stop signal
// cannot keep the loop (or a stale neighbor) alive into the next
// generation. On an UNEXPECTED recv error while the context is still live
// (e.g. a transient interface flap), the loop backs off and retries rather
// than terminating — it survives operational errors for the life of the
// Apply() generation and exits only on shutdown.
func (m *Manager) rxLoop(ctx context.Context, sess *ifSession) {
	iface := sess.iface
	buf := make([]byte, 1600)
	for {
		n, pkttype, err := sess.recv(buf)
		if err != nil {
			// Transient, non-fatal recv errors must not kill neighbor
			// discovery on a long-running daemon. EINTR can be delivered to a
			// goroutine (e.g. a signal forwarded through the Go runtime before
			// it can be masked); EAGAIN/EWOULDBLOCK is the spurious-wakeup case
			// (the RX socket is blocking with no SO_RCVTIMEO, so this should not
			// occur, but retrying is the only safe response if it ever does).
			// Retry immediately rather than terminating the RX loop.
			if err == unix.EINTR || err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				continue
			}
			// recv was unblocked by something other than a transient error. If
			// the context is cancelled, this is the expected wake on Stop():
			// signalStop fired the wake eventfd (errRecvStopped), return now.
			if ctx.Err() != nil {
				return
			}
			// Context is still live, so this is an unexpected operational error
			// (e.g. the interface flapped down — ENETDOWN — or the link is
			// briefly gone). The old timeout-poll loop survived these by
			// continuing; the close-to-unblock redesign must NOT regress to
			// permanently killing discovery, because nothing restarts rxLoop
			// outside a daemon restart. Back off (so a persistent error does not
			// become a tight busy-spin) and retry. The backoff is interruptible:
			// a concurrent Stop() cancels ctx and we return promptly instead of
			// sleeping out the delay.
			slog.Debug("LLDP RX: transient recv error, backing off then retrying",
				"interface", iface.Name, "err", err, "backoff", rxErrorBackoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(rxErrorBackoff):
			}
			continue
		}
		// #16669: a frame that raced signalStop (both fds ready in ppoll, the
		// frame won) must not be learned into a table Stop is tearing down,
		// and must not loop back into recv. Check ctx after every successful
		// recv, before any processing.
		if ctx.Err() != nil {
			return
		}
		if n < ethHdrLen {
			continue
		}

		// Skip the host's own transmitted LLDP frames. The RX AF_PACKET socket
		// is bound to ETH_P_LLDP and also receives this host's own outgoing LLDP
		// advertisements (the kernel loops every transmitted frame of the bound
		// protocol back to AF_PACKET listeners, marked PACKET_OUTGOING). Parsing
		// them would learn the firewall as its own neighbor on every LLDP-enabled
		// link, polluting `show lldp neighbors` (#2992). The EtherType and the
		// well-known multicast destination are already kernel-filtered; the
		// remaining self-frame source is the loopback of our own transmissions,
		// which the kernel marks PACKET_OUTGOING. Genuine inbound peer frames
		// carry PACKET_HOST / PACKET_MULTICAST / PACKET_BROADCAST and are kept.
		if pkttype == unix.PACKET_OUTGOING {
			continue
		}

		// Skip Ethernet header (dst[6] + src[6] + ethertype[2]).
		neighbor := ParseTLVs(buf[ethHdrLen:n])
		if neighbor == nil {
			continue
		}

		key := neighborKeyFor(iface.Name, neighbor)

		// IEEE 802.1AB shutdown semantics: a TTL=0 LLDPDU is an explicit
		// withdrawal, not a neighbor advertisement. Remove any existing entry
		// for this key immediately under the neighbor lock and do NOT cache the
		// frame. Storing it as an ordinary neighbor (as a non-zero TTL frame is)
		// would set ExpiresAt==now and leave the departed peer visible in
		// Neighbors() until the next ~10s expiryLoop tick — a peer that has
		// announced its departure must disappear now, not up to 10s later
		// (#5123).
		if neighbor.TTL == 0 {
			m.withdrawNeighbor(key)
			continue
		}

		neighbor.Interface = iface.Name
		now := time.Now()
		neighbor.LastSeen = now
		neighbor.ExpiresAt = now.Add(time.Duration(neighbor.TTL) * time.Second)
		m.learnNeighbor(key, neighbor)
	}
}

// maxNeighborsPerInterface bounds the number of distinct LLDP neighbors the
// receive path caches per local interface. LLDP is an unauthenticated L2
// protocol: any device on the segment can flood frames carrying arbitrary
// (spoofed) chassis-id / port-id values. The cap prevents a flood from growing
// the table without bound. A real switch port sees one, occasionally a handful
// of LLDP neighbors; 64 is far above any legitimate topology. When the cap is
// full, learnNeighbor replaces the least-recently-seen entry so a transient
// flood cannot squat on every slot until its advertised TTL expires. The legal
// 16-bit wire TTL, including 65535 seconds, is preserved; a new neighbor is
// admitted immediately on receipt even when the interface is full. The
// effective global bound is this cap times the number of LLDP-enabled
// interfaces, so no separate global cap is needed (#4044, #10898).
const maxNeighborsPerInterface = 64

// capEvictWarnInterval rate-limits the per-interface "neighbor table full"
// warning so an ongoing flood does not flood the log.
const capEvictWarnInterval = 60 * time.Second

// learnNeighbor installs or refreshes a received neighbor under the
// per-interface cap. A refresh of an already-known (ifname/chassis/port) key
// updates in place. A new neighbor at the cap replaces the least-recently-seen
// entry on that interface and is admitted; this bounds transient-flood recovery
// to processing the first subsequent advertisement rather than waiting for an
// attacker-controlled TTL to expire (#10898). Received TTL is not clamped, so a
// valid maximum-TTL peer remains represented with its full advertised TTL.
// Returns true if the neighbor was stored.
func (m *Manager) learnNeighbor(key neighborKey, n *Neighbor) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.learnNeighborLocked(key, n, nil)
}

// learnNeighborLocked installs or refreshes a neighbor in its per-interface
// bucket (#19961). When examined != nil it records how many existing bucket
// entries were scanned during eviction selection (0 for refreshes and non-full
// admissions, at most maxNeighborsPerInterface when evicting). Caller must
// hold m.mu.Lock().
func (m *Manager) learnNeighborLocked(key neighborKey, n *Neighbor, examined *int) bool {
	iface := key.Iface
	if iface == "" {
		iface = n.Interface
	}
	bucket := m.neighbors[iface]
	if bucket == nil {
		bucket = make(map[neighborKey]*Neighbor)
		m.neighbors[iface] = bucket
		bucket[key] = n
		return true
	}
	if _, exists := bucket[key]; exists {
		// Refresh of a known neighbor: update in place. Does not grow the bucket.
		bucket[key] = n
		return true
	}

	if len(bucket) >= maxNeighborsPerInterface {
		// Find the least-recently-seen neighbor strictly within this
		// interface's bounded bucket (<= maxNeighborsPerInterface entries).
		var oldestKey neighborKey
		var oldest *Neighbor
		for existingKey, existing := range bucket {
			if examined != nil {
				*examined++
			}
			if oldest == nil || existing.LastSeen.Before(oldest.LastSeen) {
				oldestKey = existingKey
				oldest = existing
			}
		}
		if oldest != nil {
			// Replace atomically under m.mu so another receiver cannot consume
			// the freed slot first.
			delete(bucket, oldestKey)
			m.warnNeighborCapEvictedLocked(iface)
		}
	}
	bucket[key] = n
	return true
}

// withdrawNeighbor removes the neighbor identified by key, if present. It is the
// immediate-withdrawal path for a TTL=0 shutdown LLDPDU (IEEE 802.1AB §"the
// receiving LLDP agent shall delete the associated information"): the neighbor
// is dropped as soon as the shutdown frame is received rather than lingering
// until the periodic expiryLoop tick. A TTL=0 frame for a key that is not in the
// table is a no-op — no error, no spurious insert. It takes the same m.mu the
// learn and expiry paths use, so the delete is serialized against concurrent
// refreshes and reaps. A shutdown is a rare per-neighbor event (not per-packet),
// so the state-transition log mirrors expiryLoop's "expired" line.
func (m *Manager) withdrawNeighbor(key neighborKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	bucket := m.neighbors[key.Iface]
	if bucket == nil {
		return
	}
	n, ok := bucket[key]
	if !ok {
		return
	}
	slog.Info("LLDP neighbor withdrawn (TTL=0 shutdown)",
		"interface", n.Interface,
		"chassis", n.ChassisID,
		"port", n.PortID)
	delete(bucket, key)
	if len(bucket) == 0 {
		delete(m.neighbors, key.Iface)
	}
}

// warnNeighborCapEvictedLocked logs (at most once per capEvictWarnInterval per
// interface) that the neighbor table is full and its oldest entry was evicted.
// The caller must hold m.mu.
func (m *Manager) warnNeighborCapEvictedLocked(iface string) {
	now := time.Now()
	if last, ok := m.capEvictLastWarn[iface]; ok && now.Sub(last) < capEvictWarnInterval {
		return
	}
	m.capEvictLastWarn[iface] = now
	slog.Warn("LLDP: neighbor table full, evicting least-recently-seen neighbor",
		"interface", iface, "cap", maxNeighborsPerInterface)
}

// expiryLoop periodically removes expired neighbors.
func (m *Manager) expiryLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.expireNeighbors(time.Now())
		}
	}
}

func (m *Manager) expireNeighbors(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for iface, bucket := range m.neighbors {
		for key, n := range bucket {
			if now.After(n.ExpiresAt) {
				slog.Info("LLDP neighbor expired",
					"interface", n.Interface,
					"chassis", n.ChassisID,
					"port", n.PortID)
				delete(bucket, key)
			}
		}
		if len(bucket) == 0 {
			delete(m.neighbors, iface)
		}
	}
}

// BuildFrame constructs a complete LLDP Ethernet frame whose Chassis ID
// and Ethernet source are both srcMAC. Kept for callers modelling a
// remote peer (one MAC is both its chassis and its port source). It
// fails closed if any variable-length identity TLV (system
// name/description, port description) exceeds the 9-bit TLV length
// limit, rather than emitting a malformed advertisement (#2036).
func BuildFrame(srcMAC net.HardwareAddr, portName string, ttl int, sysName, sysDesc string) ([]byte, error) {
	return buildFrame(srcMAC, srcMAC, portName, ttl, sysName, sysDesc)
}

// BuildFrameWithChassis constructs a frame with an explicit system
// Chassis ID distinct from the transmitting port's Ethernet source
// (#14618): one box advertises one chassis on every port.
func BuildFrameWithChassis(srcMAC, chassisMAC net.HardwareAddr, portName string, ttl int, sysName, sysDesc string) ([]byte, error) {
	return buildFrame(srcMAC, chassisMAC, portName, ttl, sysName, sysDesc)
}

func buildFrame(srcMAC, chassisMAC net.HardwareAddr, portName string, ttl int, sysName, sysDesc string) ([]byte, error) {
	var tlvs []byte
	// Chassis ID (MAC = 7 bytes) and TTL (2 bytes) are compile-time bounded.
	tlvs = append(tlvs, mustEncodeTLV(tlvChassisID, encodeChassisID(chassisMAC))...)
	// Port ID carries portName which is caller-supplied: propagate error rather
	// than panic so BuildFrame stays consistently fail-closed (#2036).
	portIDEnc, err := EncodeTLV(tlvPortID, encodePortID(portName))
	if err != nil {
		return nil, err
	}
	tlvs = append(tlvs, portIDEnc...)
	tlvs = append(tlvs, mustEncodeTLV(tlvTTL, encodeTTL(ttl))...)
	// Variable-length identity TLVs: fail closed on overlength rather than
	// shipping a frame whose wrapped 9-bit length desynchronizes the receiver.
	optional := []struct {
		typ int
		val []byte
		on  bool
	}{
		{tlvSystemName, []byte(sysName), sysName != ""},
		{tlvSystemDesc, []byte(sysDesc), sysDesc != ""},
		{tlvPortDesc, []byte(portName), portName != ""},
	}
	for _, o := range optional {
		if !o.on {
			continue
		}
		enc, err := EncodeTLV(o.typ, o.val)
		if err != nil {
			return nil, err
		}
		tlvs = append(tlvs, enc...)
	}
	tlvs = append(tlvs, mustEncodeTLV(tlvEnd, nil)...) // End TLV

	// Build Ethernet frame: dst(6) + src(6) + ethertype(2) + payload.
	frame := make([]byte, 0, ethHdrLen+len(tlvs))
	frame = append(frame, LLDPMulticast...)
	if len(srcMAC) >= 6 {
		frame = append(frame, srcMAC[:6]...)
	} else {
		frame = append(frame, 0, 0, 0, 0, 0, 0)
	}
	frame = append(frame, byte(etherTypeLLDP>>8), byte(etherTypeLLDP&0xff))
	frame = append(frame, tlvs...)
	return frame, nil
}

// maxTLVValueLen is the largest value an LLDP TLV can carry: the length field
// is 9 bits, so 511 bytes. A larger value would wrap the header length while
// the full payload stayed in the frame, so a receiver would misparse the
// overflow as following TLVs — a malformed advertisement (#2036).
const maxTLVValueLen = 0x1ff

// EncodeTLV encodes a single LLDP TLV (type-length-value). It FAILS CLOSED on
// an overlength value rather than masking the 9-bit length and emitting a
// malformed frame — advertised identity must not be silently lossy.
// TLV header: 7 bits type + 9 bits length = 2 bytes.
func EncodeTLV(tlvType int, value []byte) ([]byte, error) {
	length := len(value)
	if length > maxTLVValueLen {
		return nil, fmt.Errorf("lldp: TLV type %d value is %d bytes, exceeds the %d-byte (9-bit) length limit",
			tlvType, length, maxTLVValueLen)
	}
	header := uint16(tlvType&0x7f)<<9 | uint16(length&0x1ff)
	out := make([]byte, 2+length)
	binary.BigEndian.PutUint16(out[:2], header)
	copy(out[2:], value)
	return out, nil
}

// mustEncodeTLV is EncodeTLV for callers whose value length is bounded at
// compile time (the End TLV) or by a hard OS/protocol limit (chassis ID = MAC
// = 7 bytes, TTL = 2 bytes) and so can never exceed the 9-bit limit. It panics
// if that invariant is ever violated rather than returning a malformed frame.
// Caller-supplied strings such as port ID must use EncodeTLV directly.
func mustEncodeTLV(tlvType int, value []byte) []byte {
	out, err := EncodeTLV(tlvType, value)
	if err != nil {
		panic(err)
	}
	return out
}

// resolveChassisMAC picks the ONE chassis ID for an Apply generation
// (#14618). A valid explicit MAC (at least 6 bytes, non-zero) wins.
// Otherwise the smallest usable MAC among the resolved interfaces is
// used: deterministic, order-independent, and stable for a fixed
// interface set. Returns nil when no usable MAC exists, in which case
// sendFrame falls back to the transmitting port's own MAC (the old
// behaviour, correct for a MAC-less single-port corner).
func resolveChassisMAC(explicit net.HardwareAddr, ifaces []*net.Interface) net.HardwareAddr {
	if usableMAC(explicit) {
		return append(net.HardwareAddr(nil), explicit[:6]...)
	}
	var best net.HardwareAddr
	for _, iface := range ifaces {
		if iface == nil || !usableMAC(iface.HardwareAddr) {
			continue
		}
		if best == nil || string(iface.HardwareAddr[:6]) < string(best[:6]) {
			best = iface.HardwareAddr
		}
	}
	if best == nil {
		return nil
	}
	return append(net.HardwareAddr(nil), best[:6]...)
}

func usableMAC(mac net.HardwareAddr) bool {
	if len(mac) < 6 {
		return false
	}
	for _, b := range mac[:6] {
		if b != 0 {
			return true
		}
	}
	return false
}

func encodeChassisID(mac net.HardwareAddr) []byte {
	// Subtype (1 byte) + MAC address (6 bytes).
	val := make([]byte, 7)
	val[0] = chassisSubtypeMACAddr
	if len(mac) >= 6 {
		copy(val[1:], mac[:6])
	}
	return val
}

func encodePortID(name string) []byte {
	// Subtype (1 byte) + interface name.
	val := make([]byte, 1+len(name))
	val[0] = portSubtypeInterfaceName
	copy(val[1:], name)
	return val
}

func encodeTTL(seconds int) []byte {
	// The LLDP TTL TLV is a 16-bit unsigned value (IEEE 802.1AB); the wire
	// TTL is msgTxInterval × msgTxHold, which the standard caps at
	// txTTL = min(65535, msgTxInterval × msgTxHold). Clamp to [0, 0xffff]
	// here so a large transmit-interval × hold-multiplier product cannot
	// wrap uint16 back to a small or zero TTL (a TTL of 0 makes every peer
	// IMMEDIATELY expire this neighbor — #4596). The schema validators on
	// transmit-interval / hold-multiplier keep operator input in a sane
	// range; this clamp is the defensive backstop for any in-range-but-large
	// product (e.g. 16384s × 4 = 65536) and for constructed callers.
	if seconds < 0 {
		seconds = 0
	}
	if seconds > 0xffff {
		seconds = 0xffff
	}
	val := make([]byte, 2)
	binary.BigEndian.PutUint16(val, uint16(seconds))
	return val
}

// sanitizeTLVString neutralizes display controls in an LLDP TLV string
// received from the wire before it is stored in the neighbor table — and so
// before expiryLoop logs it or a `show lldp neighbors` renderer displays it.
// LLDP is unauthenticated L2 input: any device on the segment can send a frame
// whose free-text identifier carries ANSI escapes, line breaks, bidi overrides,
// or zero-width format characters. C0/C1 controls, DEL, Unicode format runes
// (Cf), and U+2028/U+2029 are replaced by spaces. A legitimate multi-byte UTF-8
// name otherwise passes through unchanged; invalid UTF-8 bytes become U+FFFD.
//
// The fast path returns s verbatim only when it has none of those display
// controls and is valid UTF-8. A bare 0x9B is NOT a control rune — it decodes to
// U+FFFD — so the utf8.ValidString check ensures an invalid byte cannot reach
// a terminal or log unmodified (#6482, #10899).
func sanitizeTLVString(s string) string {
	if strings.IndexFunc(s, isUnsafeTLVStringRune) < 0 && utf8.ValidString(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isUnsafeTLVStringRune(r) {
			return ' '
		}
		return r
	}, s)
}

func isUnsafeTLVStringRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
		r == '\u2028' || r == '\u2029'
}

// ParseTLVs parses LLDP TLVs from raw payload (after Ethernet header).
// Returns nil if any mandatory TLV (Chassis ID, Port ID, TTL) is missing OR
// truncated: a mandatory TLV is only counted present once its value parsed
// into a valid identifier (non-empty Chassis/Port ID, a 2-byte TTL). A
// truncated mandatory TLV would otherwise be accepted with an empty key and
// poison the neighbor cache as "ifname//" with TTL 0 (#2551).
func ParseTLVs(data []byte) *Neighbor {
	n := &Neighbor{}
	hasChassis, hasPort, hasTTL := false, false, false

	for len(data) >= 2 {
		header := binary.BigEndian.Uint16(data[:2])
		tlvType := int(header >> 9)
		tlvLen := int(header & 0x1ff)
		data = data[2:]

		if tlvLen > len(data) {
			break
		}
		value := data[:tlvLen]
		data = data[tlvLen:]

		switch tlvType {
		case tlvEnd:
			goto done
		case tlvChassisID:
			// Mark the Chassis ID present ONLY when the value is long enough
			// to yield a real identifier for its subtype. A subtype byte alone
			// (len < 2), a MAC-subtype value short of the 6-byte address
			// (len < 7), or a network-address value short of family+address
			// (len < 3) is a truncated TLV: leaving hasChassis false makes the
			// terminal check reject the frame rather than caching it under an
			// empty key (#2551, #16673).
			if len(value) >= 2 {
				if id, raw, ok := decodeChassisID(value[0], value[1:]); ok {
					n.ChassisID, n.ChassisSubtype, n.rawChassis = id, int(value[0]), raw
					hasChassis = true
				}
			}
		case tlvPortID:
			// Same gating as Chassis ID: a subtype byte with no identifier
			// (len < 2), or a subtype-truncated binary identifier, is
			// truncated, so leave hasPort false (#2551, #16673).
			if len(value) >= 2 {
				if id, raw, ok := decodePortID(value[0], value[1:]); ok {
					n.PortID, n.PortSubtype, n.rawPort = id, int(value[0]), raw
					hasPort = true
				}
			}
		case tlvTTL:
			// hasTTL gates on the 2-byte PARSE succeeding, not on a non-zero
			// value: a valid 2-byte TTL of 0 is a legitimate shutdown advert
			// (RFC IEEE 802.1AB) and must be accepted; only a TLV shorter than
			// 2 bytes is truncated and leaves hasTTL false (#2551).
			if len(value) >= 2 {
				n.TTL = int(binary.BigEndian.Uint16(value[:2]))
				hasTTL = true
			}
		case tlvSystemName:
			// Operator-visible free-text TLVs from an untrusted neighbor —
			// sanitize display controls before storing (#4043, #10899).
			n.SystemName = sanitizeTLVString(string(value))
		case tlvSystemDesc:
			n.SystemDesc = sanitizeTLVString(string(value))
		case tlvPortDesc:
			n.PortDesc = sanitizeTLVString(string(value))
		}
	}

done:
	if !hasChassis || !hasPort || !hasTTL {
		return nil
	}
	return n
}

// ianaAFIPv4/ianaAFIPv6 are the IANA address-family numbers that prefix a
// network-address Chassis/Port ID (IEEE 802.1AB: the first octet after the
// subtype is an IANA address family, the rest is the address in that family).
const (
	ianaAFIPv4 = 1
	ianaAFIPv6 = 2
)

// printableTLVText reports whether b reads as display text: valid UTF-8 with
// no unsafe display rune (the same bar sanitizeTLVString enforces). Only such
// values keep their text display form; anything else is binary and renders hex.
func printableTLVText(b []byte) bool {
	s := string(b)
	return utf8.ValidString(s) && strings.IndexFunc(s, isUnsafeTLVStringRune) < 0
}

// canonicalTextOrHex renders an identifier that is not decoded by a
// subtype-specific rule: printable text is stored sanitized verbatim (the
// historic display form, #4043/#10899), anything else renders as lowercase hex
// so no byte is lost to control-folding or U+FFFD replacement (#16673). The
// hex form is display-only; identity never depends on it — the key holds the
// raw bytes.
func canonicalTextOrHex(b []byte) string {
	if printableTLVText(b) {
		return sanitizeTLVString(string(b))
	}
	return hex.EncodeToString(b)
}

// canonicalNetworkAddr renders a network-address identifier body (IANA family
// octet + address bytes). IPv4/IPv6 families with the exact address length
// render as the plain IP literal — the form operators read in
// `show lldp neighbors`. Any other family, or a malformed length for a known
// family, renders iana-<family>:<hex> so the family and every address byte
// survive. ok=false only when the body cannot hold family+address at all.
func canonicalNetworkAddr(body []byte) (string, bool) {
	if len(body) < 2 {
		return "", false
	}
	family, addr := int(body[0]), body[1:]
	switch family {
	case ianaAFIPv4:
		if len(addr) == net.IPv4len {
			return net.IP(addr).String(), true
		}
	case ianaAFIPv6:
		if len(addr) == net.IPv6len {
			return net.IP(addr).String(), true
		}
	}
	return "iana-" + strconv.Itoa(family) + ":" + hex.EncodeToString(addr), true
}

// decodeChassisID converts a Chassis ID TLV body (subtype already split off)
// to its canonical display form plus the raw identity bytes to key on. Binary
// subtypes decode structurally — MAC as colon-separated, network address via
// canonicalNetworkAddr — and every other subtype keeps printable text
// sanitized or falls back to hex, so no identifier byte is silently folded
// away. ok=false means the body is truncated for its subtype (#2551).
// A MAC-subtype body longer than 6 bytes keys on ALL its bytes while the
// display keeps the first 6, the historic parse.
func decodeChassisID(subtype byte, body []byte) (display string, raw []byte, ok bool) {
	raw = append([]byte(nil), body...)
	switch subtype {
	case chassisSubtypeMACAddr:
		if len(body) < 6 {
			return "", nil, false
		}
		return net.HardwareAddr(body[:6]).String(), raw, true
	case chassisSubtypeNetworkAddr:
		display, ok = canonicalNetworkAddr(body)
		if !ok {
			return "", nil, false
		}
		return display, raw, true
	default:
		return canonicalTextOrHex(body), raw, true
	}
}

// decodePortID is decodeChassisID for the Port ID TLV. Port subtype 3 is the
// MAC-address form (the #16673 acceptance case: 52:54:00:aa:bb:01 must render
// as a MAC, not sanitized garbage) and subtype 4 the network-address form.
func decodePortID(subtype byte, body []byte) (display string, raw []byte, ok bool) {
	raw = append([]byte(nil), body...)
	switch subtype {
	case portSubtypeMACAddr:
		if len(body) < 6 {
			return "", nil, false
		}
		return net.HardwareAddr(body[:6]).String(), raw, true
	case portSubtypeNetworkAddr:
		display, ok = canonicalNetworkAddr(body)
		if !ok {
			return "", nil, false
		}
		return display, raw, true
	default:
		return canonicalTextOrHex(body), raw, true
	}
}

func htons(v uint16) uint16 {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return binary.NativeEndian.Uint16(b)
}
