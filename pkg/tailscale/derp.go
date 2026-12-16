package tailscale

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
)

// DERPTransport abstracts bidirectional DERP relay delivery (satisfied by both
// in-process *DERPRelay and coordinator-backed HTTP DERP relays, #19619).
type DERPTransport interface {
	Send(ctx context.Context, srcPubHex, dstPubHex string, payload []byte) error
	Recv(ctx context.Context, pubKeyHex string, max int) ([]QueuedDatagram, error)
	Ready() bool
}

// RegionAwareDERPTransport is optionally implemented by multi-region DERP
// clients (e.g., *NetworkDERPClient) so egress relays are routed directly to
// the destination peer's home DERP region (#20020).
type RegionAwareDERPTransport interface {
	DERPTransport
	SendToRegion(ctx context.Context, regionID uint16, srcPubHex, dstPubHex string, payload []byte) error
}

// DERPFrame is one relayed payload tagged with the sender's public key hex.
type DERPFrame struct {
	FromPubHex string `json:"from_pub_hex"`
	PayloadHex string `json:"payload_hex"`
}

// inProcessDERPTransport adapts an in-process *DERPRelay to DERPTransport.
type inProcessDERPTransport struct {
	relay *DERPRelay
}

func (t inProcessDERPTransport) Send(_ context.Context, srcPubHex, dstPubHex string, payload []byte) error {
	if t.relay == nil {
		return errors.New("tailscale: no DERP relay configured")
	}
	return t.relay.Send(srcPubHex, dstPubHex, payload)
}

func (t inProcessDERPTransport) Recv(_ context.Context, pubKeyHex string, max int) ([]QueuedDatagram, error) {
	if t.relay == nil {
		return nil, errors.New("tailscale: no DERP relay configured")
	}
	return t.relay.Recv(pubKeyHex, max), nil
}

func (t inProcessDERPTransport) Ready() bool {
	return t.relay != nil
}

// DefaultMaxDERPPeers caps total peer mailboxes held by an in-process DERPRelay.
const DefaultMaxDERPPeers = 4096

// DERPRelay is a Tailscale DERP-compatible relay hub with per-peer bounded
// queues that enforce DISCO priority admission and bulk DERP shedding under
// congestion (#19578).
type DERPRelay struct {
	regionID     uint16
	queueCap     int
	maxPeers     int
	derpBulkShed bool

	mu    sync.RWMutex
	peers map[string]*TransportQueue

	relayedPackets atomic.Uint64
	shedPackets    atomic.Uint64
}

// NewDERPRelay constructs an in-process DERP relay for a region.
func NewDERPRelay(regionID uint16, perPeerCap int, bulkShed bool) *DERPRelay {
	if regionID == 0 {
		regionID = 900
	}
	if perPeerCap < 8 {
		perPeerCap = 64
	}
	return &DERPRelay{
		regionID:     regionID,
		queueCap:     perPeerCap,
		maxPeers:     DefaultMaxDERPPeers,
		derpBulkShed: bulkShed,
		peers:        make(map[string]*TransportQueue),
	}
}

// RegionID returns this relay's DERP region ID.
func (r *DERPRelay) RegionID() uint16 { return r.regionID }

// Register ensures a peer mailbox exists on the relay, enforcing maxPeers cap.
func (r *DERPRelay) Register(pubKeyHex string) bool {
	if pubKeyHex == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.peers[pubKeyHex]; ok {
		return true
	}
	if len(r.peers) >= r.maxPeers {
		return false
	}
	r.peers[pubKeyHex] = NewTransportQueue(r.queueCap, r.derpBulkShed)
	return true
}

// Unregister removes a peer mailbox.
func (r *DERPRelay) Unregister(pubKeyHex string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.peers, pubKeyHex)
}

// Send relays a packet from srcPubHex to dstPubHex. DISCO magic packets bypass
// bulk DERP shedding and evict non-DISCO frames if the recipient mailbox is full.
func (r *DERPRelay) Send(srcPubHex, dstPubHex string, payload []byte) error {
	r.mu.RLock()
	q := r.peers[dstPubHex]
	r.mu.RUnlock()
	if q == nil {
		return errors.New("tailscale derp: unknown destination peer")
	}
	admitted, shed := q.EnqueueWithSender(netip.AddrPort{}, srcPubHex, payload, true)
	if shed {
		r.shedPackets.Add(1)
		return ErrDERPBulkShed
	}
	if !admitted {
		return errors.New("tailscale derp: recipient mailbox full")
	}
	r.relayedPackets.Add(1)
	return nil
}

// Recv drains up to max queued frames for peer pubKeyHex.
func (r *DERPRelay) Recv(pubKeyHex string, max int) []QueuedDatagram {
	r.mu.RLock()
	q := r.peers[pubKeyHex]
	r.mu.RUnlock()
	if q == nil {
		return nil
	}
	return q.Drain(max)
}

// Stats returns (relayedPackets, shedPackets).
func (r *DERPRelay) Stats() (uint64, uint64) {
	return r.relayedPackets.Load(), r.shedPackets.Load()
}

// ErrDERPBulkShed is returned when bulk DERP traffic is shed to protect DISCO liveness.
var ErrDERPBulkShed = errors.New("tailscale derp: bulk traffic shed under queue saturation")
