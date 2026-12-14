package tailscale

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
)

// DiscoMagic is Tailscale's 6-byte DISCO magic prefix: "TS💬" (54 53 F0 9F 92 AC).
const DiscoMagic = "TS\xf0\x9f\x92\xac"

const (
	DiscoMsgPing        byte = 0x01
	DiscoMsgPong        byte = 0x02
	DiscoMsgCallMeMaybe byte = 0x03

	// MaxQueuedDatagramBytes caps per-datagram memory in TransportQueue.
	MaxQueuedDatagramBytes = 2048

	stunMagicCookie   uint32 = 0x2112A442
	stunBindingReq    uint16 = 0x0001
	stunBindingResp   uint16 = 0x0101
	stunAttrXORMapped uint16 = 0x0020
)

// IsDisco reports whether payload begins with Tailscale's 6-byte DISCO magic.
func IsDisco(payload []byte) bool {
	return len(payload) >= len(DiscoMagic) && string(payload[:len(DiscoMagic)]) == DiscoMagic
}

// IsSTUN reports whether payload is an RFC 5389 STUN packet.
func IsSTUN(payload []byte) bool {
	return len(payload) >= 20 &&
		(payload[0]&0xc0) == 0 &&
		binary.BigEndian.Uint32(payload[4:8]) == stunMagicCookie
}

// DiscoPacket is a decoded DISCO ping/pong/call-me-maybe control frame.
type DiscoPacket struct {
	SenderKey Key
	Type      byte
	Version   byte
	TxID      [12]byte
	Src       netip.AddrPort
}

// MarshalDiscoPacket encrypts a DISCO control message with XChaCha20-Poly1305
// prefixed by the 6-byte `TS💬` magic, 32-byte sender DISCO public key, and 24-byte nonce.
func MarshalDiscoPacket(senderPub Key, sharedKey Key, msgType byte, txID [12]byte, src netip.AddrPort) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(sharedKey[:])
	if err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSizeX]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	// Plaintext: type(1) | ver(1) | txID(12) | srcAddr(16) | srcPort(2)
	plain := make([]byte, 32)
	plain[0] = msgType
	plain[1] = 0
	copy(plain[2:14], txID[:])
	if src.IsValid() {
		a16 := src.Addr().As16()
		copy(plain[14:30], a16[:])
		binary.BigEndian.PutUint16(plain[30:32], src.Port())
	}

	out := make([]byte, 0, len(DiscoMagic)+32+len(nonce)+len(plain)+aead.Overhead())
	out = append(out, DiscoMagic...)
	out = append(out, senderPub[:]...)
	out = append(out, nonce[:]...)
	out = aead.Seal(out, nonce[:], plain, senderPub[:])
	clear(plain)
	return out, nil
}

// UnmarshalDiscoPacket authenticates and decodes a DISCO packet.
func UnmarshalDiscoPacket(wire []byte, sharedKey Key) (*DiscoPacket, error) {
	const headerLen = len(DiscoMagic) + 32 + chacha20poly1305.NonceSizeX
	if !IsDisco(wire) || len(wire) < headerLen+chacha20poly1305.Overhead {
		return nil, errors.New("tailscale: invalid DISCO packet header")
	}
	var sender Key
	copy(sender[:], wire[len(DiscoMagic):len(DiscoMagic)+32])
	nonce := wire[len(DiscoMagic)+32 : headerLen]
	ct := wire[headerLen:]
	aead, err := chacha20poly1305.NewX(sharedKey[:])
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ct, sender[:])
	if err != nil {
		return nil, fmt.Errorf("tailscale: DISCO auth failed: %w", err)
	}
	defer clear(plain)
	if len(plain) < 32 {
		return nil, errors.New("tailscale: truncated DISCO plaintext")
	}
	var txID [12]byte
	copy(txID[:], plain[2:14])
	var addr16 [16]byte
	copy(addr16[:], plain[14:30])
	port := binary.BigEndian.Uint16(plain[30:32])
	var ap netip.AddrPort
	if port != 0 {
		addr := netip.AddrFrom16(addr16).Unmap()
		ap = netip.AddrPortFrom(addr, port)
	}
	return &DiscoPacket{
		SenderKey: sender,
		Type:      plain[0],
		Version:   plain[1],
		TxID:      txID,
		Src:       ap,
	}, nil
}

// BuildSTUNBindingRequest creates a minimal 20-byte RFC 5389 STUN Binding Request.
func BuildSTUNBindingRequest(txID [12]byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], stunBindingReq)
	binary.BigEndian.PutUint16(b[2:4], 0)
	binary.BigEndian.PutUint32(b[4:8], stunMagicCookie)
	copy(b[8:20], txID[:])
	return b
}

// BuildSTUNBindingResponse creates an RFC 5389 STUN Binding Response carrying
// an XOR-MAPPED-ADDRESS attribute for mapped (IPv4 or IPv6).
func BuildSTUNBindingResponse(txID [12]byte, mapped netip.AddrPort) []byte {
	addr := mapped.Addr().Unmap()
	var attr []byte
	xport := mapped.Port() ^ uint16(stunMagicCookie>>16)
	if addr.Is4() {
		attr = make([]byte, 12)
		binary.BigEndian.PutUint16(attr[0:2], stunAttrXORMapped)
		binary.BigEndian.PutUint16(attr[2:4], 8)
		attr[4] = 0
		attr[5] = 0x01 // IPv4
		binary.BigEndian.PutUint16(attr[6:8], xport)
		ip4 := addr.As4()
		cookie := [4]byte{0x21, 0x12, 0xa4, 0x42}
		for i := range 4 {
			attr[8+i] = ip4[i] ^ cookie[i]
		}
	} else {
		attr = make([]byte, 24)
		binary.BigEndian.PutUint16(attr[0:2], stunAttrXORMapped)
		binary.BigEndian.PutUint16(attr[2:4], 20)
		attr[4] = 0
		attr[5] = 0x02 // IPv6
		binary.BigEndian.PutUint16(attr[6:8], xport)
		ip6 := addr.As16()
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
		copy(mask[4:16], txID[:])
		for i := range 16 {
			attr[8+i] = ip6[i] ^ mask[i]
		}
	}
	out := make([]byte, 20+len(attr))
	binary.BigEndian.PutUint16(out[0:2], stunBindingResp)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(attr)))
	binary.BigEndian.PutUint32(out[4:8], stunMagicCookie)
	copy(out[8:20], txID[:])
	copy(out[20:], attr)
	return out
}

// ParseSTUNBindingResponse extracts txID and XOR-MAPPED-ADDRESS from a STUN Binding Response,
// strictly validating RFC 5389 4-byte message alignment, exact attribute lengths, and non-zero port.
func ParseSTUNBindingResponse(pkt []byte) (txID [12]byte, mapped netip.AddrPort, ok bool) {
	if !IsSTUN(pkt) || binary.BigEndian.Uint16(pkt[0:2]) != stunBindingResp {
		return txID, netip.AddrPort{}, false
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if msgLen%4 != 0 || 20+msgLen > len(pkt) {
		return txID, netip.AddrPort{}, false
	}
	copy(txID[:], pkt[8:20])
	pos := 20
	end := 20 + msgLen
	for pos+4 <= end {
		attrType := binary.BigEndian.Uint16(pkt[pos : pos+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		pos += 4
		if pos+attrLen > end {
			break
		}
		if attrType == stunAttrXORMapped {
			if attrLen < 8 {
				return txID, netip.AddrPort{}, false
			}
			fam := pkt[pos+1]
			port := binary.BigEndian.Uint16(pkt[pos+2:pos+4]) ^ uint16(stunMagicCookie>>16)
			if port == 0 {
				return txID, netip.AddrPort{}, false
			}
			if fam == 0x01 && attrLen == 8 {
				var ip4 [4]byte
				cookie := [4]byte{0x21, 0x12, 0xa4, 0x42}
				for i := range 4 {
					ip4[i] = pkt[pos+4+i] ^ cookie[i]
				}
				return txID, netip.AddrPortFrom(netip.AddrFrom4(ip4), port), true
			}
			if fam == 0x02 && attrLen == 20 {
				var ip6 [16]byte
				var mask [16]byte
				binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
				copy(mask[4:16], txID[:])
				for i := range 16 {
					ip6[i] = pkt[pos+4+i] ^ mask[i]
				}
				return txID, netip.AddrPortFrom(netip.AddrFrom16(ip6), port), true
			}
			return txID, netip.AddrPort{}, false
		}
		pos += (attrLen + 3) &^ 3
	}
	return txID, netip.AddrPort{}, false
}

// QueuedDatagram is one control/DISCO/DERP datagram queued in TransportQueue.
type QueuedDatagram struct {
	From       netip.AddrPort
	FromPubHex string
	Payload    []byte
	IsDisco    bool
	IsDERP     bool
}

// TransportQueue mirrors ../teraplane/internal/tsconn's bounded receive queue
// with DISCO priority eviction-to-admit and DERP bulk shedding under saturation.
type TransportQueue struct {
	mu           sync.Mutex
	capacity     int
	derpBulkShed bool
	items        []QueuedDatagram

	rxTotal        atomic.Uint64
	rxDrops        atomic.Uint64
	discoAdmitted  atomic.Uint64
	discoEvictions atomic.Uint64
	derpShed       atomic.Uint64
}

// NewTransportQueue creates a bounded DISCO-priority transport queue.
func NewTransportQueue(capacity int, derpBulkShed bool) *TransportQueue {
	if capacity < 4 {
		capacity = 4
	}
	return &TransportQueue{
		capacity:     capacity,
		derpBulkShed: derpBulkShed,
		items:        make([]QueuedDatagram, 0, capacity),
	}
}

// Enqueue admits a datagram with DISCO priority eviction and DERP bulk shedding.
// Returns (admitted, derpShed). Oversized payloads (> MaxQueuedDatagramBytes) are rejected.
func (q *TransportQueue) Enqueue(from netip.AddrPort, payload []byte, isDERP bool) (bool, bool) {
	return q.EnqueueWithSender(from, "", payload, isDERP)
}

// EnqueueWithSender admits a datagram tagging its optional sender public key hex.
func (q *TransportQueue) EnqueueWithSender(from netip.AddrPort, fromPubHex string, payload []byte, isDERP bool) (bool, bool) {
	if len(payload) > MaxQueuedDatagramBytes {
		q.rxDrops.Add(1)
		return false, false
	}
	isDisco := IsDisco(payload)
	buf := append([]byte(nil), payload...)

	q.mu.Lock()
	defer q.mu.Unlock()

	// Shed bulk DERP frames at >= 75% fill while always letting DISCO probes through.
	if isDERP && !isDisco && q.derpBulkShed && len(q.items)*4 >= q.capacity*3 {
		q.derpShed.Add(1)
		return false, true
	}

	if len(q.items) >= q.capacity {
		if isDisco {
			victim := -1
			for i := range q.items {
				if !q.items[i].IsDisco {
					victim = i
					break
				}
			}
			if victim < 0 {
				q.rxDrops.Add(1)
				return false, false
			}
			copy(q.items[victim:], q.items[victim+1:])
			q.items[len(q.items)-1] = QueuedDatagram{}
			q.items = q.items[:len(q.items)-1]
			q.discoEvictions.Add(1)
		} else {
			q.rxDrops.Add(1)
			return false, false
		}
	}

	q.items = append(q.items, QueuedDatagram{
		From:       from,
		FromPubHex: fromPubHex,
		Payload:    buf,
		IsDisco:    isDisco,
		IsDERP:     isDERP,
	})
	q.rxTotal.Add(1)
	if isDisco {
		q.discoAdmitted.Add(1)
	}
	return true, false
}

// Drain removes up to max queued datagrams in FIFO order, compacting the backing
// array and zeroing drained slots so payload references cannot leak.
func (q *TransportQueue) Drain(max int) []QueuedDatagram {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return nil
	}
	n := len(q.items)
	if max > 0 && max < n {
		n = max
	}
	out := make([]QueuedDatagram, n)
	copy(out, q.items[:n])
	rem := len(q.items) - n
	copy(q.items, q.items[n:])
	clear(q.items[rem:])
	q.items = q.items[:rem]
	return out
}

// Depth returns the current queue length.
func (q *TransportQueue) Depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// Stats returns (rx, rxDrops, discoAdmitted, discoEvictions, derpShed).
func (q *TransportQueue) Stats() (uint64, uint64, uint64, uint64, uint64) {
	return q.rxTotal.Load(), q.rxDrops.Load(), q.discoAdmitted.Load(), q.discoEvictions.Load(), q.derpShed.Load()
}
