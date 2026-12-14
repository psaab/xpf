package tailscale

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"
	"github.com/psaab/xpf/pkg/config"
)

const (
	// ts2021DefaultCapVer is the Tailscale capability version negotiated with
	// Tailscale SaaS / Headscale control planes.
	ts2021DefaultCapVer = 100

	// ts2021UpgradeHeader is the HTTP/1.1 Upgrade protocol token for ts2021.
	ts2021UpgradeHeader = "tailscale-control-protocol"

	// ts2021HandshakeHeader carries the base64-encoded Noise IK initiation in
	// the HTTP Upgrade request to eliminate a handshake RTT.
	ts2021HandshakeHeader = "X-Tailscale-Handshake"

	ts2021MsgInitiation byte = 0x01
	ts2021MsgResponse   byte = 0x02
	ts2021MsgError      byte = 0x03
	ts2021MsgRecord     byte = 0x04

	// ts2021MaxPlaintextSize is the maximum plaintext bytes encrypted per Noise
	// transport record (matches tailscale.com/control/controlbase).
	ts2021MaxPlaintextSize = 4096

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

// parseTypedKey parses a Tailscale typed hex key ("mkey:", "nodekey:",
// "discokey:", "privkey:") or a bare 64-char hex string.
func parseTypedKey(raw string) (Key, error) {
	s := strings.TrimSpace(raw)
	for _, pfx := range []string{"mkey:", "nodekey:", "discokey:", "privkey:"} {
		if strings.HasPrefix(s, pfx) {
			s = strings.TrimPrefix(s, pfx)
			break
		}
	}
	return ParseKeyHex(s)
}

// ts2021Conn wraps an upgraded TCP/TLS connection with Noise_IK_25519_ChaChaPoly_BLAKE2s
// transport record framing, exposing a concurrency-safe net.Conn suitable for HTTP/2.
type ts2021Conn struct {
	conn net.Conn
	br   *bufio.Reader

	peerStatic Key
	capVer     uint16

	readMu  sync.Mutex
	recvCS  *noise.CipherState
	readBuf []byte

	writeMu sync.Mutex
	sendCS  *noise.CipherState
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
	if p := strings.TrimRight(u.Path, "/"); p != "" {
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
		sendCS:     csSend,
		recvCS:     csRecv,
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
		sendCS:     csSend,
		recvCS:     csRecv,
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
	// Force HTTP/1.1 ALPN so TLS servers accept HTTP/1.1 Upgrade: tailscale-control-protocol.
	cfg.NextProtos = []string{"http/1.1"}
	return cfg
}

// Read decrypts the next Noise transport record into p.
func (c *ts2021Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		var hdr [3]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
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
			return 0, fmt.Errorf("tailscale ts2021 peer error: %s", SanitizeError(string(errPayload)))
		}
		if msgType != ts2021MsgRecord {
			return 0, fmt.Errorf("tailscale ts2021: unexpected transport record type 0x%02x", msgType)
		}
		ct := make([]byte, msgLen)
		if _, err := io.ReadFull(c.br, ct); err != nil {
			return 0, err
		}
		plain, err := c.recvCS.Decrypt(nil, nil, ct)
		if err != nil {
			return 0, fmt.Errorf("tailscale ts2021 decrypt failed: %w", err)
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

// Write encrypts p into one or more bounded Noise transport records.
func (c *ts2021Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > ts2021MaxPlaintextSize {
			chunkLen = ts2021MaxPlaintextSize
		}
		chunk := p[:chunkLen]
		p = p[chunkLen:]

		frame := make([]byte, 3, 3+chunkLen+16)
		frame[0] = ts2021MsgRecord
		ct, err := c.sendCS.Encrypt(frame, nil, chunk)
		if err != nil {
			return total, fmt.Errorf("tailscale ts2021 encrypt failed: %w", err)
		}
		ctLen := len(ct) - 3
		if ctLen > 0xffff {
			return total, errors.New("tailscale ts2021: ciphertext exceeds uint16 record length")
		}
		binary.BigEndian.PutUint16(ct[1:3], uint16(ctLen))
		if _, err := c.conn.Write(ct); err != nil {
			return total, err
		}
		total += chunkLen
	}
	return total, nil
}

func (c *ts2021Conn) Close() error                       { return c.conn.Close() }
func (c *ts2021Conn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *ts2021Conn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *ts2021Conn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *ts2021Conn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *ts2021Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
