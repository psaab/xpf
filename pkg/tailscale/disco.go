package tailscale

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/nacl/box"
)

// DiscoMagic is Tailscale's 6-byte DISCO magic prefix: "TS💬" (54 53 F0 9F 92 AC).
const DiscoMagic = "TS\xf0\x9f\x92\xac"

const (
	DiscoMsgPing        byte = 0x01
	DiscoMsgPong        byte = 0x02
	DiscoMsgCallMeMaybe byte = 0x03

	discoNonceSize         = 24
	discoPingMinBodyLen    = 12 + 32 // txID(12) + nodeKey(32)
	discoPongBodyLen       = 12 + 16 + 2
	discoEndpointWireLen   = 16 + 2
	maxDiscoCallMeMaybeEPs = 64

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
	NodeKey   Key
	Src       netip.AddrPort
	MyNumber  []netip.AddrPort
	Padding   int
}

// DeriveDiscoShared computes the NaCl-box precomputed shared key
// (X25519 + HSalsa20, matching upstream tailscale/types/key/disco.go
// DiscoPrivate.Shared) while rejecting zero, self-DH, and low-order keys (#19967).
func DeriveDiscoShared(localPriv, peerPub Key) (Key, error) {
	// Validate keys and reject low-order / self-DH points first.
	raw, err := DeriveSharedSecret(localPriv, peerPub)
	if err != nil {
		return Key{}, err
	}
	raw.Zero()

	clamped := ClampPrivateKey(localPriv)
	defer clamped.Zero()
	privArr := [32]byte(clamped)
	pubArr := [32]byte(peerPub)
	defer clear(privArr[:])

	var shared [32]byte
	box.Precompute(&shared, &pubArr, &privArr)
	return Key(shared), nil
}

func sealDiscoPlaintext(senderPub Key, sharedKey Key, plain []byte) ([]byte, error) {
	if senderPub.IsZero() || sharedKey.IsZero() {
		return nil, errors.New("tailscale: zero DISCO key")
	}
	var nonce [discoNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	keyArr := [32]byte(sharedKey)
	defer clear(keyArr[:])

	out := make([]byte, 0, len(DiscoMagic)+32+discoNonceSize+len(plain)+box.Overhead)
	out = append(out, DiscoMagic...)
	out = append(out, senderPub[:]...)
	out = append(out, nonce[:]...)
	out = box.SealAfterPrecomputation(out, plain, &nonce, &keyArr)
	return out, nil
}

// MarshalDiscoPing encrypts an upstream-compatible Tailscale DISCO Ping frame
// using NaCl box (HSalsa20 precomputed key, XSalsa20-Poly1305, no AAD) (#19967).
// Plaintext layout: type(0x01) | ver(0) | txID(12) | nodeKey(32) | padding.
func MarshalDiscoPing(senderPub, sharedKey Key, txID [12]byte, nodeKey Key, padding int) ([]byte, error) {
	if padding < 0 {
		padding = 0
	}
	if padding > MaxQueuedDatagramBytes-128 {
		padding = MaxQueuedDatagramBytes - 128
	}
	plain := make([]byte, 2+discoPingMinBodyLen+padding)
	plain[0] = DiscoMsgPing
	plain[1] = 0
	copy(plain[2:14], txID[:])
	copy(plain[14:46], nodeKey[:])
	defer clear(plain)
	return sealDiscoPlaintext(senderPub, sharedKey, plain)
}

// MarshalDiscoPong encrypts an upstream-compatible Tailscale DISCO Pong frame
// using NaCl box (no AAD) (#19967).
// Plaintext layout: type(0x02) | ver(0) | txID(12) | srcAddr(16) | srcPort(2 BE).
func MarshalDiscoPong(senderPub, sharedKey Key, txID [12]byte, src netip.AddrPort) ([]byte, error) {
	plain := make([]byte, 2+discoPongBodyLen)
	plain[0] = DiscoMsgPong
	plain[1] = 0
	copy(plain[2:14], txID[:])
	if src.IsValid() {
		a16 := src.Addr().As16()
		copy(plain[14:30], a16[:])
		binary.BigEndian.PutUint16(plain[30:32], src.Port())
	}
	defer clear(plain)
	return sealDiscoPlaintext(senderPub, sharedKey, plain)
}

// MarshalDiscoCallMeMaybe encrypts an upstream-compatible Tailscale DISCO
// CallMeMaybe frame carrying candidate endpoints using NaCl box (no AAD) (#19967).
// Plaintext layout: type(0x03) | ver(0) | N * (addr(16) | port(2 BE)).
func MarshalDiscoCallMeMaybe(senderPub, sharedKey Key, endpoints []netip.AddrPort) ([]byte, error) {
	valid := make([]netip.AddrPort, 0, len(endpoints))
	for _, ep := range endpoints {
		if ep.IsValid() && ep.Port() > 0 && !ep.Addr().IsUnspecified() {
			valid = append(valid, ep)
			if len(valid) >= maxDiscoCallMeMaybeEPs {
				break
			}
		}
	}
	plain := make([]byte, 2+len(valid)*discoEndpointWireLen)
	plain[0] = DiscoMsgCallMeMaybe
	plain[1] = 0
	off := 2
	for _, ep := range valid {
		a16 := ep.Addr().As16()
		copy(plain[off:off+16], a16[:])
		binary.BigEndian.PutUint16(plain[off+16:off+18], ep.Port())
		off += discoEndpointWireLen
	}
	defer clear(plain)
	return sealDiscoPlaintext(senderPub, sharedKey, plain)
}

// MarshalDiscoPacket encrypts a DISCO control message with NaCl box
// (XSalsa20-Poly1305 after box.Precompute, no AAD) prefixed by the 6-byte
// `TS💬` magic, 32-byte sender DISCO public key, and 24-byte nonce (#19967).
func MarshalDiscoPacket(senderPub Key, sharedKey Key, msgType byte, txID [12]byte, src netip.AddrPort) ([]byte, error) {
	switch msgType {
	case DiscoMsgPing:
		return MarshalDiscoPing(senderPub, sharedKey, txID, Key{}, 0)
	case DiscoMsgPong:
		return MarshalDiscoPong(senderPub, sharedKey, txID, src)
	case DiscoMsgCallMeMaybe:
		var eps []netip.AddrPort
		if src.IsValid() {
			eps = []netip.AddrPort{src}
		}
		return MarshalDiscoCallMeMaybe(senderPub, sharedKey, eps)
	default:
		return nil, fmt.Errorf("tailscale: unsupported DISCO message type 0x%02x", msgType)
	}
}

// UnmarshalDiscoPacket authenticates and decodes an upstream-compatible NaCl-box
// DISCO packet (Ping, Pong, or CallMeMaybe) (#19967).
func UnmarshalDiscoPacket(wire []byte, sharedKey Key) (*DiscoPacket, error) {
	const headerLen = len(DiscoMagic) + 32 + discoNonceSize
	if !IsDisco(wire) || len(wire) < headerLen+box.Overhead {
		return nil, errors.New("tailscale: invalid DISCO packet header")
	}
	if sharedKey.IsZero() {
		return nil, errors.New("tailscale: zero DISCO shared key")
	}
	var sender Key
	copy(sender[:], wire[len(DiscoMagic):len(DiscoMagic)+32])
	var nonce [discoNonceSize]byte
	copy(nonce[:], wire[len(DiscoMagic)+32:headerLen])
	keyArr := [32]byte(sharedKey)
	defer clear(keyArr[:])

	plain, ok := box.OpenAfterPrecomputation(nil, wire[headerLen:], &nonce, &keyArr)
	if !ok {
		return nil, errors.New("tailscale: DISCO NaCl box auth failed")
	}
	defer clear(plain)
	if len(plain) < 2 {
		return nil, errors.New("tailscale: truncated DISCO plaintext")
	}
	msgType := plain[0]
	ver := plain[1]
	body := plain[2:]

	pkt := &DiscoPacket{
		SenderKey: sender,
		Type:      msgType,
		Version:   ver,
	}
	switch msgType {
	case DiscoMsgPing:
		if len(body) < discoPingMinBodyLen {
			return nil, errors.New("tailscale: truncated DISCO ping")
		}
		copy(pkt.TxID[:], body[0:12])
		copy(pkt.NodeKey[:], body[12:44])
		pkt.Padding = len(body) - discoPingMinBodyLen
	case DiscoMsgPong:
		if len(body) < discoPongBodyLen {
			return nil, errors.New("tailscale: truncated DISCO pong")
		}
		copy(pkt.TxID[:], body[0:12])
		var addr16 [16]byte
		copy(addr16[:], body[12:28])
		port := binary.BigEndian.Uint16(body[28:30])
		if port != 0 {
			addr := netip.AddrFrom16(addr16).Unmap()
			pkt.Src = netip.AddrPortFrom(addr, port)
		}
	case DiscoMsgCallMeMaybe:
		if len(body)%discoEndpointWireLen != 0 {
			return nil, errors.New("tailscale: malformed DISCO call-me-maybe length")
		}
		n := len(body) / discoEndpointWireLen
		if n > maxDiscoCallMeMaybeEPs {
			n = maxDiscoCallMeMaybeEPs
		}
		if n > 0 {
			pkt.MyNumber = make([]netip.AddrPort, 0, n)
			for i := 0; i < n; i++ {
				off := i * discoEndpointWireLen
				var addr16 [16]byte
				copy(addr16[:], body[off:off+16])
				port := binary.BigEndian.Uint16(body[off+16 : off+18])
				if port == 0 {
					continue
				}
				addr := netip.AddrFrom16(addr16).Unmap()
				if addr.IsValid() && !addr.IsUnspecified() {
					pkt.MyNumber = append(pkt.MyNumber, netip.AddrPortFrom(addr, port))
				}
			}
			if len(pkt.MyNumber) > 0 {
				pkt.Src = pkt.MyNumber[0]
			}
		}
	default:
		return nil, fmt.Errorf("tailscale: unknown DISCO message type 0x%02x", msgType)
	}
	return pkt, nil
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
