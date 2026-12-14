package tailscale

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/net/http2"
)

// newLoopbackTLSConfig generates a self-signed ECDSA TLS cert valid for 127.0.0.1 and localhost,
// returning (serverTLSConfig, clientTLSConfig).
func newLoopbackTLSConfig(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test TLS key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create test TLS cert: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test TLS cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	srvCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}
	cliCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		NextProtos: []string{"http/1.1"},
	}
	return srvCfg, cliCfg
}

type mockTS2021Stream struct {
	ch   chan *ts2021MapResponse
	kill chan struct{}
	once sync.Once
}

func (s *mockTS2021Stream) closeKill() {
	s.once.Do(func() { close(s.kill) })
}

type mockTS2021Server struct {
	serverPriv   Key
	serverPub    Key
	requiredAuth string
	useTLS       bool
	srvTLS       *tls.Config
	clientTLS    *tls.Config
	ln           net.Listener
	httpSrv      *http.Server
	url          string
	wg           sync.WaitGroup

	mu              sync.Mutex
	nextNodeID      uint64
	nodes           map[string]*ts2021Node // keyed by nodePub hex
	derpMap         *ts2021DERPMap
	streams         map[*mockTS2021Stream]struct{}
	activeNoiseConn map[*ts2021Conn]struct{}
	lastMachineKey  Key
	lastCapVer      uint16
	lastRoutableIPs []netip.Prefix

	keyCalls        atomic.Uint64
	upgradeCalls    atomic.Uint64
	registerCalls   atomic.Uint64
	deregisterCalls atomic.Uint64
	mapStreamCalls  atomic.Uint64
}

func newMockTS2021Server(t *testing.T, requiredAuth string, useTLS bool) *mockTS2021Server {
	t.Helper()
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("generate mock ts2021 server key: %v", err)
	}
	s := &mockTS2021Server{
		serverPriv:      priv,
		serverPub:       pub,
		requiredAuth:    requiredAuth,
		useTLS:          useTLS,
		nextNodeID:      10,
		nodes:           make(map[string]*ts2021Node),
		streams:         make(map[*mockTS2021Stream]struct{}),
		activeNoiseConn: make(map[*ts2021Conn]struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/key", s.handleKey)
	mux.HandleFunc("/ts2021", s.handleTS2021Upgrade)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ts2021: %v", err)
	}
	if useTLS {
		srvTLS, cliTLS := newLoopbackTLSConfig(t)
		s.srvTLS = srvTLS
		s.clientTLS = cliTLS
		s.ln = tls.NewListener(rawLn, srvTLS)
		s.url = "https://" + rawLn.Addr().String()
	} else {
		s.ln = rawLn
		s.url = "http://" + rawLn.Addr().String()
	}

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = s.httpSrv.Serve(s.ln)
	}()
	return s
}

func (s *mockTS2021Server) Close() {
	s.mu.Lock()
	for st := range s.streams {
		st.closeKill()
	}
	for nc := range s.activeNoiseConn {
		_ = nc.Close()
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = s.httpSrv.Shutdown(ctx)
	cancel()
	s.wg.Wait()
}

func (s *mockTS2021Server) SetDERPMap(dm *ts2021DERPMap) {
	s.mu.Lock()
	s.derpMap = dm
	s.mu.Unlock()
}

func (s *mockTS2021Server) AddPeer(node *ts2021Node) {
	s.mu.Lock()
	if node.ID == 0 {
		s.nextNodeID++
		node.ID = s.nextNodeID
	}
	k, _ := parseTypedKey(node.Key)
	s.nodes[k.Hex()] = node
	s.mu.Unlock()
}

func (s *mockTS2021Server) PushMapDelta(delta *ts2021MapResponse) {
	s.mu.Lock()
	streams := make([]*mockTS2021Stream, 0, len(s.streams))
	for st := range s.streams {
		streams = append(streams, st)
	}
	s.mu.Unlock()
	for _, st := range streams {
		select {
		case st.ch <- delta:
		case <-st.kill:
		}
	}
}

func (s *mockTS2021Server) DropAllStreams() {
	s.mu.Lock()
	for st := range s.streams {
		st.closeKill()
	}
	for nc := range s.activeNoiseConn {
		_ = nc.Close()
	}
	s.mu.Unlock()
}

func (s *mockTS2021Server) handleKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.keyCalls.Add(1)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ts2021KeyResponse{
		PublicKey: formatTypedKey("mkey:", s.serverPub),
	})
}

func (s *mockTS2021Server) handleTS2021Upgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), ts2021UpgradeHeader) {
		http.Error(w, "missing upgrade header", http.StatusBadRequest)
		return
	}
	var earlyInit []byte
	if hdr := r.Header.Get(ts2021HandshakeHeader); hdr != "" {
		dec, err := base64.StdEncoding.DecodeString(hdr)
		if err != nil {
			http.Error(w, "bad handshake header", http.StatusBadRequest)
			return
		}
		earlyInit = dec
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	s.upgradeCalls.Add(1)

	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_, _ = rw.WriteString("Connection: Upgrade\r\n")
	_, _ = rw.WriteString("Upgrade: " + ts2021UpgradeHeader + "\r\n\r\n")
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return
	}

	noiseConn, machineKey, capVer, err := acceptTS2021Noise(conn, earlyInit, s.serverPriv, s.serverPub)
	if err != nil {
		_ = conn.Close()
		return
	}

	s.mu.Lock()
	s.lastMachineKey = machineKey
	s.lastCapVer = capVer
	s.activeNoiseConn[noiseConn] = struct{}{}
	s.mu.Unlock()

	h2Mux := http.NewServeMux()
	h2Mux.HandleFunc("/machine/register", s.handleNoiseRegister)
	h2Mux.HandleFunc("/machine/map", s.handleNoiseMap)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.activeNoiseConn, noiseConn)
			s.mu.Unlock()
			_ = noiseConn.Close()
		}()
		h2Srv := &http2.Server{}
		h2Srv.ServeConn(noiseConn, &http2.ServeConnOpts{Handler: h2Mux})
	}()
}

func (s *mockTS2021Server) handleNoiseRegister(w http.ResponseWriter, r *http.Request) {
	var req ts2021RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	nodePub, err := parseTypedKey(req.NodeKey)
	if err != nil {
		http.Error(w, "invalid NodeKey", http.StatusBadRequest)
		return
	}
	// Logout / deregister via past Expiry.
	if req.Expiry != nil && req.Expiry.Before(time.Now()) {
		s.deregisterCalls.Add(1)
		s.mu.Lock()
		delete(s.nodes, nodePub.Hex())
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ts2021RegisterResponse{NodeKeyExpired: true})
		return
	}
	if s.requiredAuth != "" && (req.Auth == nil || req.Auth.AuthKey != s.requiredAuth) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ts2021RegisterResponse{
			MachineAuthorized: false,
			AuthURL:           "https://login.example.com/a/test-auth",
		})
		return
	}
	s.registerCalls.Add(1)

	s.mu.Lock()
	node, exists := s.nodes[nodePub.Hex()]
	if !exists {
		s.nextNodeID++
		id := s.nextNodeID
		online := true
		ip4 := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, byte(id)}), 32)
		ip6 := netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(id)}), 128)
		node = &ts2021Node{
			ID:         id,
			Key:        formatTypedKey("nodekey:", nodePub),
			Addresses:  []netip.Prefix{ip4, ip6},
			AllowedIPs: []netip.Prefix{ip4, ip6},
			Online:     &online,
		}
		s.nodes[nodePub.Hex()] = node
	}
	if req.Hostinfo != nil {
		node.Name = req.Hostinfo.Hostname + ".tailnet.ts.net."
		node.Hostinfo = req.Hostinfo
		s.lastRoutableIPs = append([]netip.Prefix(nil), req.Hostinfo.RoutableIPs...)
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ts2021RegisterResponse{MachineAuthorized: true})
}

func (s *mockTS2021Server) handleNoiseMap(w http.ResponseWriter, r *http.Request) {
	var req ts2021MapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	nodePub, err := parseTypedKey(req.NodeKey)
	if err != nil {
		http.Error(w, "invalid NodeKey", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	self, ok := s.nodes[nodePub.Hex()]
	if !ok {
		s.mu.Unlock()
		http.Error(w, "unknown node", http.StatusNotFound)
		return
	}
	if req.DiscoKey != "" {
		self.DiscoKey = req.DiscoKey
	}
	if len(req.Endpoints) > 0 {
		self.Endpoints = append([]netip.AddrPort(nil), req.Endpoints...)
	}
	if req.Hostinfo != nil {
		self.Hostinfo = req.Hostinfo
		s.lastRoutableIPs = append([]netip.Prefix(nil), req.Hostinfo.RoutableIPs...)
	}
	peers := make([]*ts2021Node, 0, len(s.nodes))
	for pubHex, n := range s.nodes {
		if pubHex == nodePub.Hex() {
			continue
		}
		cp := *n
		peers = append(peers, &cp)
	}
	selfCopy := *self
	dm := s.derpMap
	s.mu.Unlock()

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)

	initial := &ts2021MapResponse{
		Node:    &selfCopy,
		DERPMap: dm,
	}
	if !req.OmitPeers {
		initial.Peers = peers
	}
	if err := writeTS2021MapFrame(w, initial); err != nil {
		return
	}
	if flusher != nil {
		flusher.Flush()
	}
	if !req.Stream {
		return
	}

	s.mapStreamCalls.Add(1)
	st := &mockTS2021Stream{
		ch:   make(chan *ts2021MapResponse, 16),
		kill: make(chan struct{}),
	}
	s.mu.Lock()
	s.streams[st] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.streams, st)
		s.mu.Unlock()
	}()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-st.kill:
			return
		case delta := <-st.ch:
			if err := writeTS2021MapFrame(w, delta); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func TestTS2021NoiseHandshakeRecordFramingAndTamperRejection(t *testing.T) {
	srvPriv, srvPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cliPriv, cliPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	wrongPriv, wrongPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer srvPriv.Zero()
	defer cliPriv.Zero()
	defer wrongPriv.Zero()

	// Spin up minimal HTTP/1.1 upgrade listener speaking ts2021 Noise directly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErrCh := make(chan error, 1)
	srvPeerKeyCh := make(chan Key, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer raw.Close()
		br := bufio.NewReader(raw)
		req, err := http.ReadRequest(br)
		if err != nil {
			srvErrCh <- err
			return
		}
		early, _ := base64.StdEncoding.DecodeString(req.Header.Get(ts2021HandshakeHeader))
		_, _ = raw.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n"))
		nc, peerKey, capVer, err := acceptTS2021Noise(raw, early, srvPriv, srvPub)
		if err != nil {
			srvErrCh <- err
			return
		}
		if capVer != 107 {
			srvErrCh <- fmt.Errorf("capVer = %d, want 107", capVer)
			return
		}
		srvPeerKeyCh <- peerKey
		// Echo multi-chunk payload back to client.
		buf := make([]byte, 12000)
		if _, err := io.ReadFull(nc, buf); err != nil {
			srvErrCh <- err
			return
		}
		if _, err := nc.Write(buf); err != nil {
			srvErrCh <- err
			return
		}
		srvErrCh <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	baseURL := "http://" + ln.Addr().String()

	nc, err := dialTS2021Noise(ctx, baseURL, srvPub, cliPriv, cliPub, 107, nil)
	if err != nil {
		t.Fatalf("dialTS2021Noise failed: %v", err)
	}
	defer nc.Close()

	// Verify server authenticated exact client MachineKey.
	gotPeerKey := <-srvPeerKeyCh
	if gotPeerKey != cliPub {
		t.Fatalf("server authenticated key %s, want %s", gotPeerKey.Hex(), cliPub.Hex())
	}

	// Verify multi-chunk (> 4096B) encrypted record round-trip.
	payload := make([]byte, 12000)
	for i := range payload {
		payload[i] = byte((i * 31) ^ 0x5a)
	}
	if _, err := nc.Write(payload); err != nil {
		t.Fatalf("write multi-chunk payload: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(nc, echo); err != nil {
		t.Fatalf("read echoed multi-chunk payload: %v", err)
	}
	if string(echo) != string(payload) {
		t.Fatalf("echoed payload mismatch")
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server goroutine error: %v", err)
	}

	// Wrong server static key MUST fail handshake.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		raw, err := ln2.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		br := bufio.NewReader(raw)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		early, _ := base64.StdEncoding.DecodeString(req.Header.Get(ts2021HandshakeHeader))
		_, _ = raw.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n"))
		_, _, _, _ = acceptTS2021Noise(raw, early, srvPriv, srvPub)
	}()
	if _, err := dialTS2021Noise(ctx, "http://"+ln2.Addr().String(), wrongPub, cliPriv, cliPub, 107, nil); err == nil {
		t.Fatal("expected Noise IK handshake failure with wrong server static key")
	}

	// Tampered ciphertext byte inside a transport record MUST fail AEAD decryption.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	var acceptConn *ts2021Conn
	acceptDone := make(chan error, 1)
	go func() {
		br := bufio.NewReader(c2)
		req, err := http.ReadRequest(br)
		if err != nil {
			acceptDone <- err
			return
		}
		early, _ := base64.StdEncoding.DecodeString(req.Header.Get(ts2021HandshakeHeader))
		_, _ = c2.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n"))
		ac, _, _, err := acceptTS2021Noise(c2, early, srvPriv, srvPub)
		acceptConn = ac
		acceptDone <- err
	}()
	// Perform Noise IK client handshake over pipe via a quick helper write.
	hsCli, err := dialTS2021OverPipe(c1, srvPub, cliPriv, cliPub, 100)
	if err != nil {
		t.Fatalf("dialTS2021OverPipe: %v", err)
	}
	if err := <-acceptDone; err != nil {
		t.Fatalf("acceptTS2021Noise over pipe: %v", err)
	}
	// Send a tampered record directly to hsCli.conn by flipping a byte in raw ciphertext.
	tamperDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, rerr := acceptConn.Read(buf)
		tamperDone <- rerr
	}()
	// Encrypt one valid frame, flip a byte in its ciphertext, and write raw bytes.
	rawFrame := make([]byte, 3, 3+5+16)
	rawFrame[0] = ts2021MsgRecord
	ct, err := hsCli.sendCS.Encrypt(rawFrame, nil, []byte("hello"))
	if err != nil {
		t.Fatalf("encrypt for tamper test: %v", err)
	}
	ct[1] = byte((len(ct) - 3) >> 8)
	ct[2] = byte(len(ct) - 3)
	ct[len(ct)-1] ^= 0xff // corrupt Poly1305 tag
	_, _ = hsCli.conn.Write(ct)
	if err := <-tamperDone; err == nil {
		t.Fatal("expected AEAD decryption failure on tampered Noise transport record")
	}
}

func dialTS2021OverPipe(conn net.Conn, srvPub, cliPriv, cliPub Key, capVer uint16) (*ts2021Conn, error) {
	// Start a tiny local listener isn't needed; craft the exact HTTP upgrade + Noise IK init over conn.
	privCopy := append([]byte(nil), cliPriv[:]...)
	pubCopy := append([]byte(nil), cliPub[:]...)
	defer clear(privCopy)
	hs, err := newTS2021ClientHandshake(srvPub, privCopy, pubCopy, capVer)
	if err != nil {
		return nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	initFrame := make([]byte, 5+len(msg1))
	initFrame[0] = byte(capVer >> 8)
	initFrame[1] = byte(capVer)
	initFrame[2] = ts2021MsgInitiation
	initFrame[3] = byte(len(msg1) >> 8)
	initFrame[4] = byte(len(msg1))
	copy(initFrame[5:], msg1)
	req := fmt.Sprintf("POST /ts2021 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %s\r\nContent-Length: 0\r\n\r\n",
		ts2021UpgradeHeader, ts2021HandshakeHeader, base64.StdEncoding.EncodeToString(initFrame))
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("pipe upgrade failed: %v", err)
	}
	var hdr [3]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	msg2Len := int(hdr[1])<<8 | int(hdr[2])
	msg2 := make([]byte, msg2Len)
	if _, err := io.ReadFull(br, msg2); err != nil {
		return nil, err
	}
	_, csSend, csRecv, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, err
	}
	return &ts2021Conn{conn: conn, br: br, peerStatic: srvPub, capVer: capVer, sendCS: csSend, recvCS: csRecv}, nil
}

func TestTS2021ControlClientRegisterStreamDeltasRoutesAndDeregister(t *testing.T) {
	srv := newMockTS2021Server(t, "tskey-real-secret", true)
	defer srv.Close()

	// Seed an initial DERPMap and one existing peer.
	_, peer1Pub, _ := GenerateKeypair()
	_, peer1Disco, _ := GenerateKeypair()
	onlineTrue := true
	srv.SetDERPMap(&ts2021DERPMap{
		Regions: map[int]*ts2021DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "nyc",
				RegionName: "New York",
				Nodes: []*ts2021DERPNode{{
					Name:     "1a",
					RegionID: 1,
					HostName: "derp1.example.com",
					IPv4:     "198.51.100.1",
					DERPPort: 443,
					STUNPort: 3478,
				}},
			},
		},
	})
	srv.AddPeer(&ts2021Node{
		ID:         100,
		Name:       "peer1.tailnet.ts.net.",
		Key:        formatTypedKey("nodekey:", peer1Pub),
		DiscoKey:   formatTypedKey("discokey:", peer1Disco),
		Addresses:  []netip.Prefix{netip.MustParsePrefix("100.64.0.100/32")},
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.100/32"), netip.MustParsePrefix("10.90.0.0/24")},
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("203.0.113.100:41641")},
		DERP:       "127.3.3.40:1",
		Online:     &onlineTrue,
	})

	machPriv, machPub, _ := GenerateKeypair()
	nodePriv, nodePub, _ := GenerateKeypair()
	discoPriv, discoPub, _ := GenerateKeypair()
	defer machPriv.Zero()
	defer nodePriv.Zero()
	defer discoPriv.Zero()

	updates := make(chan struct{}, 16)
	cli := NewTS2021ControlClient(srv.url,
		WithTS2021TLSConfig(srv.clientTLS),
		WithTS2021MachineKey(machPriv, machPub),
		WithTS2021CapabilityVersion(105),
		WithTS2021MapUpdateCallback(func() {
			select {
			case updates <- struct{}{}:
			default:
			}
		}),
	)
	defer cli.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wrong auth key must fail cleanly.
	if _, err := cli.Register(ctx, RegisterRequest{
		Hostname:     "xpf-gw",
		PublicKeyHex: nodePub.Hex(),
		AuthKey:      "wrong-key",
	}); err == nil {
		t.Fatal("expected error with wrong auth key")
	}

	// Valid registration + initial streaming map.
	m, err := cli.Register(ctx, RegisterRequest{
		Hostname:         "xpf-gw",
		PublicKeyHex:     nodePub.Hex(),
		DiscoKeyHex:      discoPub.Hex(),
		AuthKey:          "tskey-real-secret",
		Ephemeral:        true,
		Endpoints:        []netip.AddrPort{netip.MustParseAddrPort("198.51.100.10:41641")},
		AdvertisedRoutes: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")},
	})
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if len(m.Self.TailnetIPs) != 2 {
		t.Fatalf("Self.TailnetIPs = %v, want 2", m.Self.TailnetIPs)
	}
	if len(m.Peers) != 1 || m.Peers[0].PublicKeyHex != peer1Pub.Hex() || m.Peers[0].DERPRegion != 1 {
		t.Fatalf("unexpected initial peers: %+v", m.Peers)
	}
	if len(m.DERPRegions) != 1 || m.DERPRegions[0].RegionID != 1 || m.DERPRegions[0].DERPPort != 443 {
		t.Fatalf("unexpected DERPRegions: %+v", m.DERPRegions)
	}

	srv.mu.Lock()
	gotMachKey := srv.lastMachineKey
	gotCapVer := srv.lastCapVer
	srv.mu.Unlock()
	if gotMachKey != machPub || gotCapVer != 105 {
		t.Fatalf("server observed machineKey=%s capVer=%d, want %s / 105", gotMachKey.Short(), gotCapVer, machPub.Short())
	}

	// Push KeepAlive + PeersChanged + PeersChangedPatch + PeersRemoved deltas!
	srv.PushMapDelta(&ts2021MapResponse{KeepAlive: true})

	_, peer2Pub, _ := GenerateKeypair()
	srv.PushMapDelta(&ts2021MapResponse{
		PeersChanged: []*ts2021Node{{
			ID:         200,
			Name:       "peer2.tailnet.ts.net.",
			Key:        formatTypedKey("nodekey:", peer2Pub),
			Addresses:  []netip.Prefix{netip.MustParsePrefix("100.64.0.200/32")},
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.200/32")},
			HomeDERP:   1,
			Online:     &onlineTrue,
		}},
	})
	select {
	case <-updates:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PeersChanged delta callback")
	}

	m2, err := cli.FetchMap(ctx, nodePub.Hex())
	if err != nil {
		t.Fatalf("FetchMap after PeersChanged: %v", err)
	}
	if len(m2.Peers) != 2 {
		t.Fatalf("Peers len = %d, want 2", len(m2.Peers))
	}

	// Patch peer2 endpoint & remove peer1.
	newEP := netip.MustParseAddrPort("203.0.113.200:41641")
	srv.PushMapDelta(&ts2021MapResponse{
		PeersChangedPatch: []*ts2021PeerChange{{
			NodeID:    200,
			Endpoints: []netip.AddrPort{newEP},
		}},
		PeersRemoved: []uint64{100},
	})
	select {
	case <-updates:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PeersChangedPatch/PeersRemoved callback")
	}

	m3, err := cli.FetchMap(ctx, nodePub.Hex())
	if err != nil {
		t.Fatalf("FetchMap after delta: %v", err)
	}
	if len(m3.Peers) != 1 || m3.Peers[0].NodeID != 200 || m3.Peers[0].ActiveEndpoint != newEP {
		t.Fatalf("unexpected peers after patch+remove: %+v", m3.Peers)
	}

	// UpdateRoutes updates Hostinfo.RoutableIPs without breaking stream.
	newRoute := netip.MustParsePrefix("10.20.0.0/16")
	if _, err := cli.UpdateRoutes(ctx, RouteUpdateRequest{
		PublicKeyHex:     nodePub.Hex(),
		AdvertisedRoutes: []netip.Prefix{newRoute},
	}); err != nil {
		t.Fatalf("UpdateRoutes failed: %v", err)
	}
	srv.mu.Lock()
	gotRoutes := append([]netip.Prefix(nil), srv.lastRoutableIPs...)
	srv.mu.Unlock()
	if len(gotRoutes) != 1 || gotRoutes[0] != newRoute {
		t.Fatalf("server RoutableIPs = %v, want [%s]", gotRoutes, newRoute)
	}

	// Deregister sends past Expiry and closes stream cleanly.
	if err := cli.Deregister(ctx, nodePub.Hex()); err != nil {
		t.Fatalf("Deregister failed: %v", err)
	}
	if srv.deregisterCalls.Load() != 1 {
		t.Fatalf("deregisterCalls = %d, want 1", srv.deregisterCalls.Load())
	}
	if cli.KeepAliveCount() == 0 {
		t.Fatalf("expected KeepAliveCount >= 1, got 0")
	}
}

func TestTS2021ControlClientStreamReconnectAndContextCancel(t *testing.T) {
	srv := newMockTS2021Server(t, "tskey-reconnect", false)
	defer srv.Close()

	_, nodePub, _ := GenerateKeypair()
	updates := make(chan struct{}, 16)
	cli := NewTS2021ControlClient(srv.url,
		WithTS2021ReconnectBackoff(20*time.Millisecond, 60*time.Millisecond),
		WithTS2021MapUpdateCallback(func() {
			select {
			case updates <- struct{}{}:
			default:
			}
		}),
	)
	defer cli.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := cli.Register(ctx, RegisterRequest{
		Hostname:     "reconnect-gw",
		PublicKeyHex: nodePub.Hex(),
		AuthKey:      "tskey-reconnect",
		Ephemeral:    true,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Forcibly kill the active Noise+HTTP/2 map stream from the server side.
	srv.DropAllStreams()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.mapStreamCalls.Load() >= 2 && cli.ReconnectCount() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if srv.mapStreamCalls.Load() < 2 || cli.ReconnectCount() < 1 {
		t.Fatalf("expected automatic stream reconnect: mapStreamCalls=%d reconnects=%d",
			srv.mapStreamCalls.Load(), cli.ReconnectCount())
	}

	// Push a delta after reconnect and prove the recovered stream receives it.
	_, peerPub, _ := GenerateKeypair()
	online := true
	srv.PushMapDelta(&ts2021MapResponse{
		PeersChanged: []*ts2021Node{{
			ID:        501,
			Name:      "post-reconnect-peer",
			Key:       formatTypedKey("nodekey:", peerPub),
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.201/32")},
			Online:    &online,
		}},
	})
	var m *MapResponse
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		m, err = cli.FetchMap(ctx, nodePub.Hex())
		if err != nil {
			t.Fatalf("FetchMap: %v", err)
		}
		if len(m.Peers) == 1 && m.Peers[0].NodeID == 501 {
			break
		}
		select {
		case <-updates:
		case <-time.After(15 * time.Millisecond):
		}
	}
	if m == nil || len(m.Peers) != 1 || m.Peers[0].NodeID != 501 {
		t.Fatalf("unexpected peers after reconnect: %+v", m)
	}

	// Clean context cancellation on a fresh client dialing an unresponsive server.
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer hangSrv.Close()
	cctx, ccancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer ccancel()
	hangCli := NewTS2021ControlClient(hangSrv.URL)
	defer hangCli.CloseIdleConnections()
	if _, err := hangCli.Register(cctx, RegisterRequest{
		Hostname:     "cancel-gw",
		PublicKeyHex: nodePub.Hex(),
	}); err == nil {
		t.Fatal("expected error on canceled context")
	}
}

func TestAutoControlClientProtocolDetectionAndOverrides(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, nodePub, _ := GenerateKeypair()

	// 1. Auto-detect ts2021 server.
	tsSrv := newMockTS2021Server(t, "tskey-auto", false)
	defer tsSrv.Close()

	autoTS := NewAutoControlClient(tsSrv.url)
	defer autoTS.CloseIdleConnections()
	if _, err := autoTS.Register(ctx, RegisterRequest{
		Hostname:     "auto-ts",
		PublicKeyHex: nodePub.Hex(),
		AuthKey:      "tskey-auto",
	}); err != nil {
		t.Fatalf("AutoControlClient against ts2021 failed: %v", err)
	}
	if autoTS.ResolvedProtocol() != "ts2021" || !autoTS.UsesNetworkDERP() {
		t.Fatalf("ResolvedProtocol=%q UsesNetworkDERP=%v, want ts2021/true", autoTS.ResolvedProtocol(), autoTS.UsesNetworkDERP())
	}

	// 2. Auto-detect lab HTTP LocalControlServer.
	labSrv := NewLocalControlServer("lab-secret")
	defer labSrv.Close()

	autoLab := NewAutoControlClient(labSrv.URL())
	defer autoLab.CloseIdleConnections()
	if _, err := autoLab.Register(ctx, RegisterRequest{
		Hostname:     "auto-lab",
		PublicKeyHex: nodePub.Hex(),
		AuthKey:      "lab-secret",
	}); err != nil {
		t.Fatalf("AutoControlClient against lab HTTP failed: %v", err)
	}
	if autoLab.ResolvedProtocol() != "http" || autoLab.UsesNetworkDERP() {
		t.Fatalf("ResolvedProtocol=%q UsesNetworkDERP=%v, want http/false", autoLab.ResolvedProtocol(), autoLab.UsesNetworkDERP())
	}
	if autoLab.DERPTransport() == nil {
		t.Fatal("expected HTTP DERPTransport in lab http mode")
	}

	// 3. Transient HTTP 503 on /key must NOT mis-lock protocol to lab http!
	var failFirst atomic.Bool
	failFirst.Store(true)
	flakyProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failFirst.Swap(false) {
			http.Error(w, "warming up", http.StatusServiceUnavailable)
			return
		}
		// Forward GET /key directly to tsSrv.
		if r.URL.Path == "/key" {
			tsSrv.handleKey(w, r)
			return
		}
		if r.URL.Path == "/ts2021" {
			tsSrv.handleTS2021Upgrade(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	defer flakyProxy.Close()

	autoFlaky := NewAutoControlClient(flakyProxy.URL)
	defer autoFlaky.CloseIdleConnections()
	if _, err := autoFlaky.Register(ctx, RegisterRequest{
		Hostname:     "flaky-ts",
		PublicKeyHex: nodePub.Hex(),
		AuthKey:      "tskey-auto",
	}); err == nil {
		t.Fatal("expected initial 503 error")
	}
	if autoFlaky.ResolvedProtocol() != "" {
		t.Fatalf("protocol locked on transient 503: got %q", autoFlaky.ResolvedProtocol())
	}
	if _, err := autoFlaky.Register(ctx, RegisterRequest{
		Hostname:     "flaky-ts",
		PublicKeyHex: nodePub.Hex(),
		AuthKey:      "tskey-auto",
	}); err != nil {
		t.Fatalf("retry after 503 failed: %v", err)
	}
	if autoFlaky.ResolvedProtocol() != "ts2021" {
		t.Fatalf("expected ts2021 after recovery, got %q", autoFlaky.ResolvedProtocol())
	}

	// 4. Explicit override: "http" against ts2021 server fails instead of speaking ts2021.
	forcedHTTP := NewAutoControlClientWithProtocol(tsSrv.url, "http")
	defer forcedHTTP.CloseIdleConnections()
	if _, err := forcedHTTP.Register(ctx, RegisterRequest{
		Hostname:     "forced-http",
		PublicKeyHex: nodePub.Hex(),
		AuthKey:      "tskey-auto",
	}); err == nil {
		t.Fatal("expected forced http mode to fail against ts2021-only server")
	}
	if forcedHTTP.ResolvedProtocol() != "http" {
		t.Fatalf("forcedHTTP ResolvedProtocol = %q, want http", forcedHTTP.ResolvedProtocol())
	}
}

func TestPersistentMachineKeyAcrossRestartsAndLegacyUpgrade(t *testing.T) {
	ctx := context.Background()
	srv := newMockTS2021Server(t, "tskey-persist", false)
	defer srv.Close()

	stateDir := filepath.Join(t.TempDir(), "ts-state")
	cfg := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "persist-gw",
		LoginServer:     srv.url,
		ControlProtocol: "ts2021",
		AuthKey:         config.NewSecret("tskey-persist"),
		StateDir:        stateDir,
		ListenPort:      41641,
	}

	ctrl1 := NewController()
	if err := ctrl1.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("ctrl1 Reconcile: %v", err)
	}
	mach1 := ctrl1.MachineKey()
	node1, disco1 := ctrl1.IdentityKeys()
	if mach1.IsZero() || node1.IsZero() || disco1.IsZero() {
		t.Fatalf("expected non-zero persistent keys: mach=%v node=%v disco=%v", mach1.IsZero(), node1.IsZero(), disco1.IsZero())
	}
	_ = ctrl1.Stop(ctx)

	// Cold-start second controller with same stateDir -> exact same MachineKey, NodeKey, DiscoKey.
	ctrl2 := NewController()
	defer ctrl2.Stop(ctx)
	if err := ctrl2.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("ctrl2 Reconcile: %v", err)
	}
	mach2 := ctrl2.MachineKey()
	node2, disco2 := ctrl2.IdentityKeys()
	if mach1 != mach2 || node1 != node2 || disco1 != disco2 {
		t.Fatalf("persisted identity changed across restart: mach=%v node=%v disco=%v",
			mach1 == mach2, node1 == node2, disco1 == disco2)
	}

	// Legacy 2-key node-identity.json upgrades cleanly while preserving NodeKey & DiscoKey.
	legacyDir := filepath.Join(t.TempDir(), "legacy-state")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyNodePriv, legacyNodePub, _ := GenerateKeypair()
	legacyDiscoPriv, legacyDiscoPub, _ := GenerateKeypair()
	defer legacyNodePriv.Zero()
	defer legacyDiscoPriv.Zero()
	rawLegacy, _ := json.Marshal(struct {
		NodePrivHex  string `json:"node_priv_hex"`
		DiscoPrivHex string `json:"disco_priv_hex"`
	}{
		NodePrivHex:  legacyNodePriv.Hex(),
		DiscoPrivHex: legacyDiscoPriv.Hex(),
	})
	if err := os.WriteFile(filepath.Join(legacyDir, "node-identity.json"), rawLegacy, 0o600); err != nil {
		t.Fatal(err)
	}

	id, found, err := loadIdentityIfExists(legacyDir)
	if err != nil || !found {
		t.Fatalf("loadIdentityIfExists legacy failed: found=%v err=%v", found, err)
	}
	if id.nodePub != legacyNodePub || id.discoPub != legacyDiscoPub || id.machinePub.IsZero() {
		t.Fatalf("legacy upgrade did not preserve node/disco keys or mint machine key")
	}
	// Reloading must now preserve the minted MachineKey too!
	id2, found2, err2 := loadIdentityIfExists(legacyDir)
	if err2 != nil || !found2 || id2.machinePub != id.machinePub {
		t.Fatalf("reloading upgraded legacy identity lost minted MachineKey: err=%v", err2)
	}

	// Corrupt machine_priv_hex must fail closed and NOT overwrite.
	badDir := filepath.Join(t.TempDir(), "bad-mach")
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badRaw := `{"machine_priv_hex":"not-hex","node_priv_hex":"` + legacyNodePriv.Hex() + `","disco_priv_hex":"` + legacyDiscoPriv.Hex() + `"}`
	if err := os.WriteFile(filepath.Join(badDir, "node-identity.json"), []byte(badRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadIdentityIfExists(badDir); err == nil {
		t.Fatal("corrupt machine_priv_hex must fail closed")
	}
	after, err := os.ReadFile(filepath.Join(badDir, "node-identity.json"))
	if err != nil || string(after) != badRaw {
		t.Fatalf("corrupt identity file was overwritten: err=%v", err)
	}
	_ = errors.New // keep import tidy
}
