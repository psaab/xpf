package nfqueue

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// CaptureFamily is the normalized netfilter family recorded for a queue.
// AF_INET and AF_INET6 both normalize to inet; AF_BRIDGE remains bridge.
type CaptureFamily string

const (
	CaptureFamilyInet   CaptureFamily = "inet"
	CaptureFamilyBridge CaptureFamily = "bridge"
)

// CaptureHook is the normalized netfilter hook recorded for a queue.
type CaptureHook string

const (
	CaptureHookForward CaptureHook = "forward"
	CaptureHookInput   CaptureHook = "input"
)

// CaptureOrigin is the immutable ownership identity of one NFQUEUE number.
// Queue numbers are never sufficient identity on their own: rotation can
// recycle a number only with a new queue epoch and a new registry instance.
//
// For an unenslaved (main-table) tunnel, MasterIfindex is 0 and Linux
// NFQA_IFINDEX_INDEV carries OwnedIfindex (the tunnel's xfrmi ifindex).
// For a VRF-enslaved tunnel (#19391), Linux vrf_l3_rcv switches skb->dev to
// the VRF master before LOCAL_IN/FORWARD, so NFQA_IFINDEX_INDEV carries
// MasterIfindex while OwnedIfindex retains the tunnel's own xfrmi ifindex for
// zone snapshots, tunnel rows, and deny attribution.
type CaptureOrigin struct {
	Family        CaptureFamily
	Hook          CaptureHook
	Owner         string
	STN           string
	OwnedIfindex  uint32
	MasterIfindex uint32
}

// ExpectedIndevIfindex returns the NFQA_IFINDEX_INDEV the kernel delivers for
// packets captured on this origin: MasterIfindex for VRF-enslaved tunnels and
// OwnedIfindex for unenslaved main-table tunnels (#19391).
func (o CaptureOrigin) ExpectedIndevIfindex() uint32 {
	if o.MasterIfindex != 0 {
		return o.MasterIfindex
	}
	return o.OwnedIfindex
}

// IsVRFEnslaved reports whether this capture origin belongs to a non-default
// VRF routing domain rather than the main routing table.
func (o CaptureOrigin) IsVRFEnslaved() bool {
	return o.MasterIfindex != 0
}

// OriginRegistry maps queue numbers to immutable capture origins. A queue may
// be registered once only; replacement is refused so an old packet cannot be
// reinterpreted as belonging to a newly reused queue identity.
type OriginRegistry struct {
	mu      sync.RWMutex
	origins map[uint16]CaptureOrigin
	count   atomic.Int32
}

var (
	errOriginInvalid = errors.New("nfqueue: invalid capture origin")
	errOriginQueue   = errors.New("nfqueue: queue origin already registered")
)

// Register installs origin for queue exactly once. Queue 0, empty owner/STN,
// unknown family/hook, and a zero ifindex are invalid and fail closed.
func (r *OriginRegistry) Register(queue uint16, origin CaptureOrigin) error {
	if r == nil {
		return fmt.Errorf("%w: nil registry", errOriginInvalid)
	}
	if queue == 0 || !validCaptureOrigin(origin) {
		return fmt.Errorf("%w: queue=%d origin=%+v", errOriginInvalid, queue, origin)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.origins == nil {
		r.origins = make(map[uint16]CaptureOrigin)
	}
	if _, exists := r.origins[queue]; exists {
		return fmt.Errorf("%w: queue=%d", errOriginQueue, queue)
	}
	r.origins[queue] = origin
	r.count.Store(int32(len(r.origins)))
	return nil
}

// Lookup returns a copy of the immutable origin for queue.
func (r *OriginRegistry) Lookup(queue uint16) (CaptureOrigin, bool) {
	if r == nil {
		return CaptureOrigin{}, false
	}
	r.mu.RLock()
	origin, ok := r.origins[queue]
	r.mu.RUnlock()
	return origin, ok
}

// Count returns the number of registered queues.
func (r *OriginRegistry) Count() int {
	if r == nil {
		return 0
	}
	return int(r.count.Load())
}

func validCaptureOrigin(origin CaptureOrigin) bool {
	return (origin.Family == CaptureFamilyInet || origin.Family == CaptureFamilyBridge) &&
		(origin.Hook == CaptureHookForward || origin.Hook == CaptureHookInput) &&
		origin.Owner != "" && origin.STN != "" && origin.OwnedIfindex != 0 &&
		(origin.MasterIfindex == 0 || origin.MasterIfindex != origin.OwnedIfindex)
}

const (
	captureAFInet   = 2
	captureAFInet6  = 10
	captureAFBridge = 7

	captureHookPreRouting = 0
	captureHookLocalIn    = 1
	captureHookForward    = 2
	captureHookLocalOut   = 3
	captureHookPostRoute  = 4
)

// ProvenanceError is a typed fail-closed mismatch. Callers must DROP and
// count it; no mismatch may proceed to a q0 reinject path.
type ProvenanceError struct {
	Queue    uint16
	Expected CaptureOrigin
	Got      CaptureOrigin
	Field    string
	Reason   string
}

func (e *ProvenanceError) Error() string {
	if e == nil {
		return "nfqueue: provenance mismatch"
	}
	if e.Reason != "" {
		return fmt.Sprintf("nfqueue: provenance queue=%d %s: expected=%+v got=%+v", e.Queue, e.Reason, e.Expected, e.Got)
	}
	return fmt.Sprintf("nfqueue: provenance queue=%d field=%s expected=%+v got=%+v", e.Queue, e.Field, e.Expected, e.Got)
}

// normalizeCaptureFamily maps the wire nfgenmsg family to the capture family.
func normalizeCaptureFamily(family uint8) (CaptureFamily, bool) {
	switch int(family) {
	case captureAFInet, captureAFInet6:
		return CaptureFamilyInet, true
	case captureAFBridge:
		return CaptureFamilyBridge, true
	default:
		return "", false
	}
}

func normalizeCaptureHook(hook uint8) (CaptureHook, bool) {
	switch int(hook) {
	case captureHookForward:
		return CaptureHookForward, true
	case captureHookLocalIn:
		return CaptureHookInput, true
	default:
		return "", false
	}
}

// ValidateProvenance compares the packet's kernel provenance with the
// immutable queue-origin registry. Any absent/unknown field is a typed refusal.
func ValidateProvenance(packet *Packet, registry *OriginRegistry) error {
	if packet == nil {
		return &ProvenanceError{Reason: "nil packet"}
	}
	if registry == nil {
		return &ProvenanceError{Queue: packet.queueID, Reason: "nil origin registry"}
	}
	expected, ok := registry.Lookup(packet.queueID)
	if !ok {
		return &ProvenanceError{Queue: packet.queueID, Reason: "queue is not registered"}
	}
	family, ok := normalizeCaptureFamily(packet.nfgenFamily)
	if !ok {
		return &ProvenanceError{Queue: packet.queueID, Expected: expected, Field: "family", Reason: "unknown nfgen family"}
	}
	hook, ok := normalizeCaptureHook(packet.hook)
	if !ok {
		return &ProvenanceError{Queue: packet.queueID, Expected: expected, Field: "hook", Reason: "unsupported hook"}
	}
	expectedIndev := expected.ExpectedIndevIfindex()
	got := CaptureOrigin{Family: family, Hook: hook, Owner: expected.Owner, STN: expected.STN}
	if expected.MasterIfindex != 0 {
		got.OwnedIfindex = expected.OwnedIfindex
		got.MasterIfindex = packet.indevIfindex
	} else {
		got.OwnedIfindex = packet.indevIfindex
	}
	if got.Family != expected.Family {
		return &ProvenanceError{Queue: packet.queueID, Expected: expected, Got: got, Field: "family"}
	}
	if got.Hook != expected.Hook {
		return &ProvenanceError{Queue: packet.queueID, Expected: expected, Got: got, Field: "hook"}
	}
	if packet.indevIfindex == 0 || packet.indevIfindex != expectedIndev {
		return &ProvenanceError{Queue: packet.queueID, Expected: expected, Got: got, Field: "ifindex"}
	}
	return nil
}

// shadowDivergeVRFEnslaved accounts shadow-phase divergence for a VRF-enslaved
// capture origin, which Enforcing terminally drops with ReasonOtherDomain (#19391).
func (p *CapturePipeline) shadowDivergeVRFEnslaved(frame CaptureFrame) bool {
	if p == nil || !frame.origin.IsVRFEnslaved() {
		return false
	}
	p.mu.Lock()
	p.stats.ShadowDivergences++
	p.mu.Unlock()
	return true
}

// dropVRFOtherDomain fails closed on a VRF-enslaved capture origin before
// main-table adjudication/re-entry (#19391). Rust d14_zone_gate and xpf-usp1
// TUN re-entry only support the default main routing table (domain 0 / table
// 254), so VRF frames emit ReasonOtherDomain and drop rather than leaking into
// the main table.
func (p *CapturePipeline) dropVRFOtherDomain(frame CaptureFrame) {
	p.mu.Lock()
	p.stats.OtherDomainDrops++
	p.mu.Unlock()
	if !p.emitDeny(frame, ReasonOtherDomain) {
		p.mu.Lock()
		p.stats.DenyEventUnavailable++
		p.mu.Unlock()
	}
	p.finishFrame(frame, VerdictDrop)
}
