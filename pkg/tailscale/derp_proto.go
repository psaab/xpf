package tailscale

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const (
	// DERPMagic is the 8-byte greeting prefix in FrameServerKey ("DERP🔑").
	DERPMagic = "DERP\xf0\x9f\x94\x91"

	// DERPProtocolVersion is DERP v2 (FrameRecvPacket carries 32-byte source key).
	DERPProtocolVersion = 2

	// DERPMaxPacketSize caps individual relayed WireGuard/DISCO payloads.
	DERPMaxPacketSize = 64 << 10 // 64 KiB

	// DERPMaxFrameSize caps any single DERP binary frame read from the network.
	DERPMaxFrameSize = 1 << 20 // 1 MiB

	// DERP wire frame types (matches tailscale.com/derp/derp.go).
	DERPFrameServerKey     byte = 0x01 // 8B magic + 32B server pubkey (+ future bytes)
	DERPFrameClientInfo    byte = 0x02 // 32B client pubkey + 24B nonce + NaCl box(JSON)
	DERPFrameServerInfo    byte = 0x03 // 24B nonce + NaCl box(JSON)
	DERPFrameSendPacket    byte = 0x04 // 32B dst pubkey + packet bytes
	DERPFrameRecvPacket    byte = 0x05 // 32B src pubkey + packet bytes (v2)
	DERPFrameKeepAlive     byte = 0x06 // 0B keepalive
	DERPFrameNotePreferred byte = 0x07 // 1B: 0x01 preferred (home), 0x00 non-home
	DERPFramePeerGone      byte = 0x08 // 32B peer pubkey (+ optional 1B reason)
	DERPFramePeerPresent   byte = 0x09 // 32B peer pubkey (+ optional metadata)
	DERPFramePing          byte = 0x12 // 8B opaque ping token
	DERPFramePong          byte = 0x13 // 8B echoed pong token
	DERPFrameHealth        byte = 0x14 // UTF-8 health message
	DERPFrameRestarting    byte = 0x15 // 4B BE reconnectInMs + 4B BE tryForMs
)

// DERPClientInfo is encrypted inside FrameClientInfo via NaCl box.
type DERPClientInfo struct {
	Version     int    `json:"version"`
	MeshKey     string `json:"meshKey,omitempty"`
	CanAckPings bool   `json:"canAckPings,omitempty"`
	IsProber    bool   `json:"isProber,omitempty"`
	AppName     string `json:"appName,omitempty"`
}

// DERPServerInfo is encrypted inside FrameServerInfo via NaCl box.
type DERPServerInfo struct {
	Version                   int `json:"version,omitempty"`
	TokenBucketBytesPerSecond int `json:"tokenBucketBytesPerSecond,omitempty"`
	TokenBucketBytesBurst     int `json:"tokenBucketBytesBurst,omitempty"`
}

// WriteDERPFrame writes a 5-byte framed DERP message: [type 1B][len BE 4B][payload].
func WriteDERPFrame(w io.Writer, frameType byte, payload []byte) error {
	if len(payload) > DERPMaxFrameSize {
		return fmt.Errorf("tailscale derp: frame 0x%02x length %d exceeds max %d", frameType, len(payload), DERPMaxFrameSize)
	}
	var hdr [5]byte
	hdr[0] = frameType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadDERPFrame reads a single bounded 5-byte framed DERP message.
func ReadDERPFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	frameType := hdr[0]
	frameLen := binary.BigEndian.Uint32(hdr[1:5])
	if frameLen > DERPMaxFrameSize {
		return 0, nil, fmt.Errorf("tailscale derp: inbound frame 0x%02x length %d exceeds max %d", frameType, frameLen, DERPMaxFrameSize)
	}
	if frameLen == 0 {
		return frameType, nil, nil
	}
	payload := make([]byte, frameLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return frameType, payload, nil
}

// WriteDERPServerKey writes FrameServerKey (0x01): 8B DERPMagic + 32B serverPub.
func WriteDERPServerKey(w io.Writer, serverPub Key) error {
	payload := make([]byte, len(DERPMagic)+32)
	copy(payload[:len(DERPMagic)], DERPMagic)
	copy(payload[len(DERPMagic):], serverPub[:])
	return WriteDERPFrame(w, DERPFrameServerKey, payload)
}

// ParseDERPServerKey validates FrameServerKey payload and extracts the 32-byte server public key.
func ParseDERPServerKey(payload []byte) (Key, error) {
	if len(payload) < len(DERPMagic)+32 {
		return Key{}, errors.New("tailscale derp: truncated FrameServerKey")
	}
	if string(payload[:len(DERPMagic)]) != DERPMagic {
		return Key{}, errors.New("tailscale derp: invalid FrameServerKey magic")
	}
	var k Key
	copy(k[:], payload[len(DERPMagic):len(DERPMagic)+32])
	if k.IsZero() {
		return Key{}, errors.New("tailscale derp: zero server public key")
	}
	return k, nil
}

// WriteDERPClientInfo writes FrameClientInfo (0x02) encrypted via NaCl box.
func WriteDERPClientInfo(w io.Writer, nodePriv, nodePub, serverPub Key, info DERPClientInfo) error {
	if nodePriv.IsZero() || nodePub.IsZero() || serverPub.IsZero() {
		return errors.New("tailscale derp: missing key for FrameClientInfo")
	}
	rawJSON, err := json.Marshal(info)
	if err != nil {
		return err
	}
	defer clear(rawJSON)

	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	privArr := [32]byte(nodePriv)
	pubArr := [32]byte(serverPub)
	defer clear(privArr[:])

	sealed := box.Seal(nil, rawJSON, &nonce, &pubArr, &privArr)
	payload := make([]byte, 32+24+len(sealed))
	copy(payload[0:32], nodePub[:])
	copy(payload[32:56], nonce[:])
	copy(payload[56:], sealed)
	return WriteDERPFrame(w, DERPFrameClientInfo, payload)
}

// OpenDERPClientInfo authenticates and decodes a FrameClientInfo payload.
func OpenDERPClientInfo(payload []byte, serverPriv Key) (Key, DERPClientInfo, error) {
	if len(payload) < 32+24+box.Overhead {
		return Key{}, DERPClientInfo{}, errors.New("tailscale derp: truncated FrameClientInfo")
	}
	var clientPub Key
	copy(clientPub[:], payload[0:32])
	if clientPub.IsZero() {
		return Key{}, DERPClientInfo{}, errors.New("tailscale derp: zero client public key")
	}
	var nonce [24]byte
	copy(nonce[:], payload[32:56])
	pubArr := [32]byte(clientPub)
	privArr := [32]byte(serverPriv)
	defer clear(privArr[:])

	plain, ok := box.Open(nil, payload[56:], &nonce, &pubArr, &privArr)
	if !ok {
		return Key{}, DERPClientInfo{}, errors.New("tailscale derp: FrameClientInfo NaCl box auth failed")
	}
	defer clear(plain)

	var info DERPClientInfo
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &info); err != nil {
			return Key{}, DERPClientInfo{}, fmt.Errorf("tailscale derp: FrameClientInfo JSON: %w", err)
		}
	}
	return clientPub, info, nil
}

// WriteDERPServerInfo writes FrameServerInfo (0x03) encrypted via NaCl box.
func WriteDERPServerInfo(w io.Writer, serverPriv, clientPub Key, info DERPServerInfo) error {
	rawJSON, err := json.Marshal(info)
	if err != nil {
		return err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	pubArr := [32]byte(clientPub)
	privArr := [32]byte(serverPriv)
	defer clear(privArr[:])

	sealed := box.Seal(nil, rawJSON, &nonce, &pubArr, &privArr)
	payload := make([]byte, 24+len(sealed))
	copy(payload[0:24], nonce[:])
	copy(payload[24:], sealed)
	return WriteDERPFrame(w, DERPFrameServerInfo, payload)
}

// OpenDERPServerInfo authenticates and decodes a FrameServerInfo payload.
func OpenDERPServerInfo(payload []byte, nodePriv, serverPub Key) (DERPServerInfo, error) {
	if len(payload) < 24+box.Overhead {
		return DERPServerInfo{}, errors.New("tailscale derp: truncated FrameServerInfo")
	}
	var nonce [24]byte
	copy(nonce[:], payload[0:24])
	pubArr := [32]byte(serverPub)
	privArr := [32]byte(nodePriv)
	defer clear(privArr[:])

	plain, ok := box.Open(nil, payload[24:], &nonce, &pubArr, &privArr)
	if !ok {
		return DERPServerInfo{}, errors.New("tailscale derp: FrameServerInfo NaCl box auth failed")
	}
	defer clear(plain)

	var info DERPServerInfo
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &info); err != nil {
			return DERPServerInfo{}, fmt.Errorf("tailscale derp: FrameServerInfo JSON: %w", err)
		}
	}
	return info, nil
}

// WriteDERPSendPacket writes FrameSendPacket (0x04): 32B dstPub + packet.
func WriteDERPSendPacket(w io.Writer, dstPub Key, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > DERPMaxPacketSize {
		return fmt.Errorf("tailscale derp: invalid packet size %d", len(pkt))
	}
	payload := make([]byte, 32+len(pkt))
	copy(payload[:32], dstPub[:])
	copy(payload[32:], pkt)
	return WriteDERPFrame(w, DERPFrameSendPacket, payload)
}

// ParseDERPSendPacket splits FrameSendPacket payload into (dstPub, pkt).
func ParseDERPSendPacket(payload []byte) (Key, []byte, error) {
	if len(payload) <= 32 || len(payload)-32 > DERPMaxPacketSize {
		return Key{}, nil, errors.New("tailscale derp: invalid FrameSendPacket length")
	}
	var dst Key
	copy(dst[:], payload[:32])
	if dst.IsZero() {
		return Key{}, nil, errors.New("tailscale derp: zero destination public key in FrameSendPacket")
	}
	return dst, payload[32:], nil
}

// WriteDERPRecvPacket writes FrameRecvPacket (0x05): 32B srcPub + packet.
func WriteDERPRecvPacket(w io.Writer, srcPub Key, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > DERPMaxPacketSize {
		return fmt.Errorf("tailscale derp: invalid recv packet size %d", len(pkt))
	}
	payload := make([]byte, 32+len(pkt))
	copy(payload[:32], srcPub[:])
	copy(payload[32:], pkt)
	return WriteDERPFrame(w, DERPFrameRecvPacket, payload)
}

// ParseDERPRecvPacket splits FrameRecvPacket v2 payload into (srcPub, pkt).
func ParseDERPRecvPacket(payload []byte) (Key, []byte, error) {
	if len(payload) <= 32 || len(payload)-32 > DERPMaxPacketSize {
		return Key{}, nil, errors.New("tailscale derp: invalid FrameRecvPacket length")
	}
	var src Key
	copy(src[:], payload[:32])
	if src.IsZero() {
		return Key{}, nil, errors.New("tailscale derp: zero source public key in FrameRecvPacket")
	}
	return src, payload[32:], nil
}

// WriteDERPNotePreferred writes FrameNotePreferred (0x07).
func WriteDERPNotePreferred(w io.Writer, preferred bool) error {
	b := byte(0x00)
	if preferred {
		b = 0x01
	}
	return WriteDERPFrame(w, DERPFrameNotePreferred, []byte{b})
}

// WriteDERPKeepAlive writes FrameKeepAlive (0x06).
func WriteDERPKeepAlive(w io.Writer) error {
	return WriteDERPFrame(w, DERPFrameKeepAlive, nil)
}

// WriteDERPPing writes FramePing (0x12) with an 8-byte opaque token.
func WriteDERPPing(w io.Writer, token [8]byte) error {
	return WriteDERPFrame(w, DERPFramePing, token[:])
}

// WriteDERPPong writes FramePong (0x13) echoing an 8-byte token.
func WriteDERPPong(w io.Writer, token [8]byte) error {
	return WriteDERPFrame(w, DERPFramePong, token[:])
}

// ParseDERPRestarting decodes FrameRestarting (0x11) reconnect/tryFor durations.
func ParseDERPRestarting(payload []byte) (reconnectIn, tryFor time.Duration, ok bool) {
	if len(payload) < 8 {
		return 0, 0, false
	}
	recMs := binary.BigEndian.Uint32(payload[0:4])
	tryMs := binary.BigEndian.Uint32(payload[4:8])
	return time.Duration(recMs) * time.Millisecond, time.Duration(tryMs) * time.Millisecond, true
}
