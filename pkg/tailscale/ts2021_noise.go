package tailscale

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"
	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// ts2021DefaultCapVer is the Tailscale capability version negotiated with
	// Tailscale SaaS / Headscale control planes (Headscale minimum is 106).
	ts2021DefaultCapVer = 106

	// ts2021UpgradeHeader is the HTTP/1.1 Upgrade protocol token for ts2021.
	ts2021UpgradeHeader = "tailscale-control-protocol"

	// ts2021HandshakeHeader carries the base64-encoded Noise IK initiation in
	// the HTTP Upgrade request to eliminate a handshake RTT.
	ts2021HandshakeHeader = "X-Tailscale-Handshake"

	ts2021MsgInitiation byte = 0x01
	ts2021MsgResponse   byte = 0x02
	ts2021MsgError      byte = 0x03
	ts2021MsgRecord     byte = 0x04

	// Wire limits matching tailscale.com/control/controlbase:
	// total transport frame <= 4096 bytes = 3B header + <= 4093B ciphertext (<= 4077B plaintext + 16B tag).
	ts2021HeaderSize       = 3
	ts2021MaxMessageSize   = 4096
	ts2021MaxCiphertextLen = ts2021MaxMessageSize - ts2021HeaderSize                         // 4093
	ts2021MaxPlaintextSize = ts2021MaxCiphertextLen - chacha20poly1305.Overhead              // 4077
	ts2021HandshakeInitLen = 32 + 32 + chacha20poly1305.Overhead + chacha20poly1305.Overhead // 96
	ts2021HandshakeRespLen = 32 + chacha20poly1305.Overhead                                  // 48

	// ts2021EarlyNoiseMagic precedes optional server EarlyNoise JSON metadata
	// sent immediately after Noise handshake completion before HTTP/2 SETTINGS.
	ts2021EarlyNoiseMagic    = "\xff\xff\xffTS"
	ts2021MaxEarlyNoiseBytes = 1 << 20 // 1 MiB

	// ts2021MaxErrorBytes caps unauthenticated error payloads from the peer.
	ts2021MaxErrorBytes = 4096
)

var ts2021CipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

func ts2021Prologue(capVer uint16) []byte {
	return []byte("Tailscale Control Protocol v" + strconv.Itoa(int(capVer)))
}

// formatTypedKey formats a 32-byte key with Tailscale's typed hex prefix
// (e.g., "mkey:", "nodekey:", "discokey:").
func formatTypedKey(prefix string, k Key) string {
	return prefix + k.Hex()
}

// parseTypedKeyWithPrefix parses a Tailscale typed hex public key enforcing
// expectedPrefix when a prefix is present and always rejecting private keys.
func parseTypedKeyWithPrefix(raw, expectedPrefix string) (Key, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "privkey:") {
		return Key{}, errors.New("tailscale: refusing private key where public key expected")
	}
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		pfx := s[:idx+1]
		if expectedPrefix != "" {
			if pfx != expectedPrefix {
				return Key{}, fmt.Errorf("tailscale: unexpected key prefix %q, want %q", pfx, expectedPrefix)
			}
		} else {
			switch pfx {
			case "mkey:", "nodekey:", "discokey:":
			default:
				return Key{}, fmt.Errorf("tailscale: unsupported key prefix %q", pfx)
			}
		}
		s = s[idx+1:]
	}
	return ParseKeyHex(s)
}

// parseTypedKey parses any valid public key ("mkey:", "nodekey:", "discokey:", or bare hex).
func parseTypedKey(raw string) (Key, error) {
	return parseTypedKeyWithPrefix(raw, "")
}

// ts2021Cipher implements Tailscale controlbase's big-endian ChaCha20-Poly1305
// transport cipher: nonce = [0, 0, 0, 0, BE64(counter)].
type ts2021Cipher struct {
	aead  cipher.AEAD
	nonce uint64
}

func newTS2021CipherFromNoise(cs *noise.CipherState) (*ts2021Cipher, error) {
	if cs == nil {
		return nil, errors.New("tailscale ts2021: nil noise cipher state")
	}
	key := cs.UnsafeKey()
	defer clear(key[:])
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	return &ts2021Cipher{aead: aead, nonce: 0}, nil
}

func (c *ts2021Cipher) seal(dst, plaintext []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("tailscale ts2021: tx cipher closed")
	}
	if c.nonce == math.MaxUint64 {
		return nil, noise.ErrMaxNonce
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], c.nonce)
	out := c.aead.Seal(dst, nonce[:], plaintext, nil)
	c.nonce++
	return out, nil
}

func (c *ts2021Cipher) open(dst, ciphertext []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("tailscale ts2021: rx cipher closed")
	}
	if c.nonce == math.MaxUint64 {
		return nil, noise.ErrMaxNonce
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], c.nonce)
	out, err := c.aead.Open(dst, nonce[:], ciphertext, nil)
	if err != nil {
		return nil, err
	}
	c.nonce++
	return out, nil
}

// ts2021Conn wraps an upgraded TCP/TLS connection with Noise_IK_25519_ChaChaPoly_BLAKE2s
// big-endian-nonce transport record framing, exposing a concurrency-safe net.Conn for HTTP/2.
type ts2021Conn struct {
	conn net.Conn
	br   *bufio.Reader

	peerStatic Key
	capVer     uint16

	readMu   sync.Mutex
	rxCipher *ts2021Cipher
	rxErr    error
	readBuf  []byte

	writeMu  sync.Mutex
	txCipher *ts2021Cipher
	txErr    error
}

var _ net.Conn = (*ts2021Conn)(nil)

func newTS2021ClientHandshake(serverPub Key, privCopy, pubCopy []byte, capVer uint16) (*noise.HandshakeState, error) {
	return noise.NewHandshakeState(noise.Config{
		CipherSuite: ts2021CipherSuite,
		Random:      rand.Reader,
		Pattern:     noise.HandshakeIK,
		Initiator:   true,
		Prologue:    ts2021Prologue(capVer),
		StaticKeypair: noise.DHKey{
			Private: privCopy,
			Public:  pubCopy,
		},
		PeerStatic: serverPub[:],
	})
}

func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

// dialTS2021Noise performs the HTTP/1.1 POST /ts2021 Upgrade and Noise_IK_25519_ChaChaPoly_BLAKE2s
// handshake against baseURL using the node's persistent MachineKey.
func dialTS2021Noise(
	ctx context.Context,
	baseURL string,
	serverPub Key,
	machinePriv Key,
	machinePub Key,
	capVer uint16,
	tlsCfg *tls.Config,
) (*ts2021Conn, error) {
	if err := validateControlBaseURL(baseURL); err != nil {
		return nil, err
	}
	if serverPub.IsZero() || machinePriv.IsZero() || machinePub.IsZero() {
		return nil, errors.New("tailscale ts2021: missing machine or server public key")
	}
	if capVer == 0 {
		capVer = ts2021DefaultCapVer
	}

	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("tailscale ts2021: invalid URL %q", config.RedactURL(baseURL))
	}
	if containsCRLF(u.Host) || containsCRLF(u.EscapedPath()) {
		return nil, errors.New("tailscale ts2021: control URL contains illegal CR/LF")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	dialAddr := net.JoinHostPort(host, port)

	privCopy := append([]byte(nil), machinePriv[:]...)
	pubCopy := append([]byte(nil), machinePub[:]...)
	defer clear(privCopy)

	hs, err := newTS2021ClientHandshake(serverPub, privCopy, pubCopy, capVer)
	if err != nil {
		return nil, fmt.Errorf("tailscale ts2021: init noise handshake: %w", err)
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("tailscale ts2021: write noise init: %w", err)
	}
	if len(msg1) != ts2021HandshakeInitLen {
		return nil, fmt.Errorf("tailscale ts2021: unexpected noise msg1 length %d", len(msg1))
	}

	// Build 5-byte initiation header: [capVer BE 2B][msgType=0x01][len BE 2B][msg1].
	initFrame := make([]byte, 5+len(msg1))
	binary.BigEndian.PutUint16(initFrame[0:2], capVer)
	initFrame[2] = ts2021MsgInitiation
	binary.BigEndian.PutUint16(initFrame[3:5], uint16(len(msg1)))
	copy(initFrame[5:], msg1)

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var conn net.Conn
	if u.Scheme == "https" {
		cfg := cloneTS2021TLSConfig(tlsCfg, host)
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: cfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", dialAddr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", dialAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("tailscale ts2021 dial: %s", SanitizeError(err.Error()))
	}

	// Cancel dial/handshake promptly if ctx is canceled.
	doneWatch := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-doneWatch:
		}
	}()
	stopWatch := func() {
		close(doneWatch)
		watchWG.Wait()
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	reqPath := "/ts2021"
	if p := strings.TrimRight(u.EscapedPath(), "/"); p != "" {
		reqPath = p + "/ts2021"
	}
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "POST %s HTTP/1.1\r\n", reqPath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Upgrade: %s\r\n", ts2021UpgradeHeader)
	fmt.Fprintf(&reqBuf, "%s: %s\r\n", ts2021HandshakeHeader, base64.StdEncoding.EncodeToString(initFrame))
	reqBuf.WriteString("Content-Length: 0\r\n\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021 upgrade write: %s", SanitizeError(err.Error()))
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021 upgrade response: %s", SanitizeError(err.Error()))
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		drainAndCloseBody(resp.Body)
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021 upgrade rejected: HTTP %d", resp.StatusCode)
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), ts2021UpgradeHeader) {
		drainAndCloseBody(resp.Body)
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021: unexpected upgrade header %q", resp.Header.Get("Upgrade"))
	}

	// Read server handshake response frame: [msgType 1B][len BE 2B][payload].
	var hdr [3]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021 read handshake header: %w", err)
	}
	msgType := hdr[0]
	msgLen := int(binary.BigEndian.Uint16(hdr[1:3]))
	if msgType == ts2021MsgError {
		if msgLen > ts2021MaxErrorBytes {
			msgLen = ts2021MaxErrorBytes
		}
		errPayload := make([]byte, msgLen)
		_, _ = io.ReadFull(br, errPayload)
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021 server error: %s", SanitizeError(string(errPayload)))
	}
	if msgType != ts2021MsgResponse {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021: unexpected handshake msg type 0x%02x", msgType)
	}
	if msgLen != ts2021HandshakeRespLen {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021: invalid handshake response length %d, want %d", msgLen, ts2021HandshakeRespLen)
	}
	msg2 := make([]byte, msgLen)
	if _, err := io.ReadFull(br, msg2); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021 read handshake response: %w", err)
	}

	_, csSend, csRecv, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("tailscale ts2021 noise verify failed: %w", err)
	}

	txC, err := newTS2021CipherFromNoise(csSend)
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, err
	}
	rxC, err := newTS2021CipherFromNoise(csRecv)
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, err
	}

	stopWatch()
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	// Clear handshake deadline so long-lived HTTP/2 map streams can idle cleanly.
	_ = conn.SetDeadline(time.Time{})

	return &ts2021Conn{
		conn:       conn,
		br:         br,
		peerStatic: serverPub,
		capVer:     capVer,
		txCipher:   txC,
		rxCipher:   rxC,
	}, nil
}

// acceptTS2021Noise completes the responder side of a ts2021 Noise_IK handshake
// on an already HTTP-upgraded connection (used by loopback test servers and
// protocol verification). earlyInit carries the decoded X-Tailscale-Handshake
// bytes if present; otherwise the initiation is read from conn.
func acceptTS2021Noise(conn net.Conn, earlyInit []byte, serverPriv, serverPub Key) (*ts2021Conn, Key, uint16, error) {
	if serverPriv.IsZero() || serverPub.IsZero() {
		return nil, Key{}, 0, errors.New("tailscale ts2021 server: zero static key")
	}
	var initReader io.Reader
	br := bufio.NewReader(conn)
	if len(earlyInit) > 0 {
		initReader = io.MultiReader(bytes.NewReader(earlyInit), br)
	} else {
		initReader = br
	}

	var hdr [5]byte
	if _, err := io.ReadFull(initReader, hdr[:]); err != nil {
		return nil, Key{}, 0, fmt.Errorf("ts2021 server read init header: %w", err)
	}
	capVer := binary.BigEndian.Uint16(hdr[0:2])
	if hdr[2] != ts2021MsgInitiation {
		return nil, Key{}, 0, fmt.Errorf("ts2021 server: expected init msg 0x01, got 0x%02x", hdr[2])
	}
	msg1Len := int(binary.BigEndian.Uint16(hdr[3:5]))
	if msg1Len != ts2021HandshakeInitLen {
		return nil, Key{}, 0, fmt.Errorf("ts2021 server: invalid init payload length %d, want %d", msg1Len, ts2021HandshakeInitLen)
	}
	msg1 := make([]byte, msg1Len)
	if _, err := io.ReadFull(initReader, msg1); err != nil {
		return nil, Key{}, 0, fmt.Errorf("ts2021 server read init payload: %w", err)
	}

	privCopy := append([]byte(nil), serverPriv[:]...)
	pubCopy := append([]byte(nil), serverPub[:]...)
	defer clear(privCopy)

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: ts2021CipherSuite,
		Random:      rand.Reader,
		Pattern:     noise.HandshakeIK,
		Initiator:   false,
		Prologue:    ts2021Prologue(capVer),
		StaticKeypair: noise.DHKey{
			Private: privCopy,
			Public:  pubCopy,
		},
	})
	if err != nil {
		return nil, Key{}, 0, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, Key{}, 0, fmt.Errorf("ts2021 server noise msg1 failed: %w", err)
	}
	var peerKey Key
	copy(peerKey[:], hs.PeerStatic())

	msg2, csRecv, csSend, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, Key{}, 0, fmt.Errorf("ts2021 server noise msg2 failed: %w", err)
	}
	txC, err := newTS2021CipherFromNoise(csSend)
	if err != nil {
		return nil, Key{}, 0, err
	}
	rxC, err := newTS2021CipherFromNoise(csRecv)
	if err != nil {
		return nil, Key{}, 0, err
	}

	respFrame := make([]byte, 3+len(msg2))
	respFrame[0] = ts2021MsgResponse
	binary.BigEndian.PutUint16(respFrame[1:3], uint16(len(msg2)))
	copy(respFrame[3:], msg2)
	if _, err := conn.Write(respFrame); err != nil {
		return nil, Key{}, 0, fmt.Errorf("ts2021 server write msg2: %w", err)
	}

	return &ts2021Conn{
		conn:       conn,
		br:         br,
		peerStatic: peerKey,
		capVer:     capVer,
		txCipher:   txC,
		rxCipher:   rxC,
	}, peerKey, capVer, nil
}

func cloneTS2021TLSConfig(base *tls.Config, serverName string) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if cfg.ServerName == "" && serverName != "" {
		cfg.ServerName = serverName
	}
	// Force HTTP/1.1 ALPN so TLS servers accept HTTP/1.1 Upgrade.
	cfg.NextProtos = []string{"http/1.1"}
	return cfg
}

// Read decrypts the next Noise transport record into p using big-endian nonces.
// Any framing or AEAD failure permanently poisons the rx cipher.
func (c *ts2021Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.rxErr != nil {
		return 0, c.rxErr
	}
	if c.rxCipher == nil {
		return 0, net.ErrClosed
	}

	for len(c.readBuf) == 0 {
		var hdr [ts2021HeaderSize]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			c.rxErr = err
			c.rxCipher = nil
			return 0, err
		}
		msgType := hdr[0]
		msgLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		if msgType == ts2021MsgError {
			if msgLen > ts2021MaxErrorBytes {
				msgLen = ts2021MaxErrorBytes
			}
			errPayload := make([]byte, msgLen)
			_, _ = io.ReadFull(c.br, errPayload)
			c.rxErr = fmt.Errorf("tailscale ts2021 peer error: %s", SanitizeError(string(errPayload)))
			c.rxCipher = nil
			return 0, c.rxErr
		}
		if msgType != ts2021MsgRecord {
			c.rxErr = fmt.Errorf("tailscale ts2021: unexpected transport record type 0x%02x", msgType)
			c.rxCipher = nil
			return 0, c.rxErr
		}
		if msgLen < chacha20poly1305.Overhead || msgLen > ts2021MaxCiphertextLen {
			c.rxErr = fmt.Errorf("tailscale ts2021: invalid transport ciphertext length %d", msgLen)
			c.rxCipher = nil
			return 0, c.rxErr
		}
		ct := make([]byte, msgLen)
		if _, err := io.ReadFull(c.br, ct); err != nil {
			c.rxErr = err
			c.rxCipher = nil
			return 0, err
		}
		plain, err := c.rxCipher.open(nil, ct)
		if err != nil {
			c.rxErr = fmt.Errorf("tailscale ts2021 decrypt failed: %w", err)
			c.rxCipher = nil
			return 0, c.rxErr
		}
		c.readBuf = plain
	}

	n := copy(p, c.readBuf)
	if n == len(c.readBuf) {
		clear(c.readBuf)
		c.readBuf = nil
	} else {
		c.readBuf = c.readBuf[n:]
	}
	return n, nil
}

// Write encrypts p into <= 4096-byte Noise transport frames (<= 4077B plaintext
// each) using big-endian nonces. Any write error permanently poisons txCipher.
func (c *ts2021Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.txErr != nil {
		return 0, c.txErr
	}
	if c.txCipher == nil {
		return 0, net.ErrClosed
	}

	total := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > ts2021MaxPlaintextSize {
			chunkLen = ts2021MaxPlaintextSize
		}
		chunk := p[:chunkLen]
		p = p[chunkLen:]

		frame := make([]byte, ts2021HeaderSize, ts2021HeaderSize+chunkLen+chacha20poly1305.Overhead)
		frame[0] = ts2021MsgRecord
		ct, err := c.txCipher.seal(frame, chunk)
		if err != nil {
			c.txErr = fmt.Errorf("tailscale ts2021 encrypt failed: %w", err)
			c.txCipher = nil
			return total, c.txErr
		}
		ctLen := len(ct) - ts2021HeaderSize
		binary.BigEndian.PutUint16(ct[1:3], uint16(ctLen))
		if _, err := c.conn.Write(ct); err != nil {
			c.txErr = err
			c.txCipher = nil
			return total, err
		}
		total += chunkLen
	}
	return total, nil
}

// Close closes the underlying transport and scrubs buffered plaintext & cipher references.
func (c *ts2021Conn) Close() error {
	err := c.conn.Close()
	c.readMu.Lock()
	clear(c.readBuf)
	c.readBuf = nil
	c.rxCipher = nil
	c.readMu.Unlock()

	c.writeMu.Lock()
	c.txCipher = nil
	c.writeMu.Unlock()
	return err
}

func (c *ts2021Conn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *ts2021Conn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *ts2021Conn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *ts2021Conn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *ts2021Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// earlyNoiseConn adapts a post-handshake ts2021Conn to transparently consume
// Tailscale/Headscale's optional EarlyNoise preamble ("\xff\xff\xffTS" + 4B BE
// len + JSON) before HTTP/2 SETTINGS frames arrive, while passing plain HTTP/2
// servers through unchanged.
type earlyNoiseConn struct {
	net.Conn
	mu        sync.Mutex
	checked   bool
	pending   []byte
	earlyJSON []byte
}

func newEarlyNoiseConn(inner net.Conn) *earlyNoiseConn {
	return &earlyNoiseConn{Conn: inner}
}

func (c *earlyNoiseConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	if !c.checked {
		c.checked = true
		var hdr [9]byte
		n, err := io.ReadFull(c.Conn, hdr[:])
		if err != nil {
			if n > 0 {
				c.pending = append([]byte(nil), hdr[:n]...)
				copied := copy(p, c.pending)
				c.pending = c.pending[copied:]
				c.mu.Unlock()
				return copied, nil
			}
			c.mu.Unlock()
			return 0, err
		}
		if string(hdr[:5]) == ts2021EarlyNoiseMagic {
			payloadLen := binary.BigEndian.Uint32(hdr[5:9])
			if payloadLen > ts2021MaxEarlyNoiseBytes {
				c.mu.Unlock()
				return 0, fmt.Errorf("tailscale ts2021: EarlyNoise payload %d exceeds max %d", payloadLen, ts2021MaxEarlyNoiseBytes)
			}
			raw := make([]byte, payloadLen)
			if _, err := io.ReadFull(c.Conn, raw); err != nil {
				c.mu.Unlock()
				return 0, fmt.Errorf("tailscale ts2021: read EarlyNoise payload: %w", err)
			}
			var decoded map[string]any
			if len(raw) > 0 && json.Unmarshal(raw, &decoded) != nil {
				c.mu.Unlock()
				return 0, errors.New("tailscale ts2021: malformed EarlyNoise JSON payload")
			}
			c.earlyJSON = raw
		} else {
			c.pending = append([]byte(nil), hdr[:]...)
		}
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

// writeTS2021EarlyNoise writes a Tailscale EarlyNoise preamble before HTTP/2 SETTINGS.
func writeTS2021EarlyNoise(w io.Writer, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	hdr := make([]byte, 9)
	copy(hdr[0:5], ts2021EarlyNoiseMagic)
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(raw)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(raw) > 0 {
		_, err = w.Write(raw)
	}
	return err
}
