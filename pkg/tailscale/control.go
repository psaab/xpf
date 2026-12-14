package tailscale

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

const (
	// maxControlResponseBytes caps coordination server JSON responses.
	maxControlResponseBytes = 4 << 20 // 4 MiB
	// maxControlRequestBytes caps inbound LocalControlServer JSON request bodies.
	maxControlRequestBytes = 1 << 20 // 1 MiB
)

// RegisterRequest registers or refreshes a node with a Tailscale/Headscale control server.
type RegisterRequest struct {
	Hostname         string           `json:"hostname"`
	PublicKeyHex     string           `json:"public_key_hex"`
	DiscoKeyHex      string           `json:"disco_key_hex,omitempty"`
	AuthKey          string           `json:"auth_key,omitempty"`
	Ephemeral        bool             `json:"ephemeral,omitempty"`
	Endpoints        []netip.AddrPort `json:"endpoints,omitempty"`
	AdvertisedRoutes []netip.Prefix   `json:"advertised_routes,omitempty"`
}

// RouteUpdateRequest updates a node's advertised subnet/exit-node routes.
type RouteUpdateRequest struct {
	PublicKeyHex     string         `json:"public_key_hex"`
	AdvertisedRoutes []netip.Prefix `json:"advertised_routes"`
}

// ControlClient abstracts Tailscale SaaS / Headscale / local lab coordination.
type ControlClient interface {
	Register(ctx context.Context, req RegisterRequest) (*MapResponse, error)
	FetchMap(ctx context.Context, pubKeyHex string) (*MapResponse, error)
	UpdateRoutes(ctx context.Context, req RouteUpdateRequest) (*MapResponse, error)
	Deregister(ctx context.Context, pubKeyHex string) error
}

// HTTPControlClient talks to a Headscale / lab coordination server over HTTP(S)+JSON.
type HTTPControlClient struct {
	mu      sync.RWMutex
	baseURL string
	authKey string
	initErr error
	client  *http.Client
}

// NewHTTPControlClient constructs a hardened HTTP(S) coordination client for loginServer:
// - Rejects non-loopback plaintext http:// URLs and embedded URL credentials.
// - Enforces TLS 1.2+ on a cloned http.DefaultTransport.
// - Disables HTTP redirects so AuthKey is never replayed to a redirect target.
func NewHTTPControlClient(loginServer string) *HTTPControlClient {
	base := strings.TrimRight(strings.TrimSpace(loginServer), "/")
	if base == "" {
		base = "https://controlplane.tailscale.com"
	}
	var initErr error
	if err := validateControlBaseURL(base); err != nil {
		initErr = err
	}

	var transport http.RoundTripper
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		cloned := dt.Clone()
		if cloned.TLSClientConfig == nil {
			cloned.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			cloned.TLSClientConfig.MinVersion = tls.VersionTLS12
		}
		transport = cloned
	} else {
		transport = &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}

	return &HTTPControlClient{
		baseURL: base,
		initErr: initErr,
		client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func validateControlBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("tailscale control: invalid login-server URL %q", config.RedactURL(raw))
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("tailscale control: login-server URL %q must not embed userinfo, query, or fragment", config.RedactURL(raw))
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("tailscale control: plaintext http:// login-server %q is only allowed on loopback (use https://)", config.RedactURL(raw))
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func (c *HTTPControlClient) getAuthKey() string {
	c.mu.RLock()
	k := c.authKey
	c.mu.RUnlock()
	return k
}

func (c *HTTPControlClient) Register(ctx context.Context, req RegisterRequest) (*MapResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	if req.AuthKey != "" {
		c.mu.Lock()
		c.authKey = req.AuthKey
		c.mu.Unlock()
	}
	return c.postMap(ctx, "/api/v1/register", req, req.AuthKey)
}

func (c *HTTPControlClient) FetchMap(ctx context.Context, pubKeyHex string) (*MapResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	u := fmt.Sprintf("%s/api/v1/map?node=%s", c.baseURL, url.QueryEscape(pubKeyHex))
	hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("tailscale control map request: %s", SanitizeError(err.Error()))
	}
	if authKey := c.getAuthKey(); authKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+authKey)
	}
	resp, err := c.client.Do(hreq)
	if err != nil {
		return nil, fmt.Errorf("tailscale control map: %s", SanitizeError(err.Error()))
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tailscale control map HTTP %d", resp.StatusCode)
	}
	var m MapResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxControlResponseBytes)).Decode(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (c *HTTPControlClient) UpdateRoutes(ctx context.Context, req RouteUpdateRequest) (*MapResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	return c.postMap(ctx, "/api/v1/routes", req, c.getAuthKey())
}

func (c *HTTPControlClient) Deregister(ctx context.Context, pubKeyHex string) error {
	if c.initErr != nil {
		return c.initErr
	}
	body, err := json.Marshal(map[string]string{"public_key_hex": pubKeyHex})
	if err != nil {
		return err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/deregister", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("tailscale control deregister request: %s", SanitizeError(err.Error()))
	}
	hreq.Header.Set("Content-Type", "application/json")
	if authKey := c.getAuthKey(); authKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+authKey)
	}
	resp, err := c.client.Do(hreq)
	if err != nil {
		return fmt.Errorf("tailscale control deregister: %s", SanitizeError(err.Error()))
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("tailscale control deregister HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *HTTPControlClient) postMap(ctx context.Context, path string, payload any, authKey string) (*MapResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("tailscale control %s request: %s", path, SanitizeError(err.Error()))
	}
	hreq.Header.Set("Content-Type", "application/json")
	if authKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+authKey)
	}
	resp, err := c.client.Do(hreq)
	if err != nil {
		return nil, fmt.Errorf("tailscale control %s: %s", path, SanitizeError(err.Error()))
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tailscale control %s HTTP %d", path, resp.StatusCode)
	}
	var m MapResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxControlResponseBytes)).Decode(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

// CloseIdleConnections releases idle HTTP keep-alive connections held by this client.
func (c *HTTPControlClient) CloseIdleConnections() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

// DERPTransport returns a bidirectional HTTP DERP relay transport bound to this
// coordination server (#19619).
func (c *HTTPControlClient) DERPTransport() DERPTransport {
	return &httpDERPTransport{client: c}
}

// ErrDERPUnsupported indicates the coordination server returned HTTP 404/501
// for DERP relay endpoints so periodic DERP polling disables cleanly (#19619).
var ErrDERPUnsupported = errors.New("tailscale derp: relay endpoints unsupported by control server")

type httpDERPTransport struct {
	client      *HTTPControlClient
	ready       atomic.Bool
	unsupported atomic.Bool
}

func (t *httpDERPTransport) Ready() bool {
	if t == nil || t.client == nil || t.client.initErr != nil || t.unsupported.Load() {
		return false
	}
	return t.ready.Load()
}

func (t *httpDERPTransport) SetReady(v bool) {
	if t != nil {
		if v && t.unsupported.Load() {
			return
		}
		t.ready.Store(v)
	}
}

func (t *httpDERPTransport) Send(ctx context.Context, srcPubHex, dstPubHex string, payload []byte) error {
	if t == nil || t.client == nil {
		return errors.New("tailscale derp: no relay client configured")
	}
	if t.client.initErr != nil {
		return t.client.initErr
	}
	body, err := json.Marshal(struct {
		SrcPubHex  string `json:"src_pub_hex"`
		DstPubHex  string `json:"dst_pub_hex"`
		PayloadHex string `json:"payload_hex"`
	}{
		SrcPubHex:  srcPubHex,
		DstPubHex:  dstPubHex,
		PayloadHex: hex.EncodeToString(payload),
	})
	if err != nil {
		return err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, t.client.baseURL+"/api/v1/derp/send", bytes.NewReader(body))
	if err != nil {
		t.ready.Store(false)
		return fmt.Errorf("tailscale derp send request: %s", SanitizeError(err.Error()))
	}
	hreq.Header.Set("Content-Type", "application/json")
	if authKey := t.client.getAuthKey(); authKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+authKey)
	}
	resp, err := t.client.client.Do(hreq)
	if err != nil {
		t.ready.Store(false)
		return fmt.Errorf("tailscale derp send: %s", SanitizeError(err.Error()))
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented {
			t.unsupported.Store(true)
			t.ready.Store(false)
			return fmt.Errorf("%w (HTTP %d)", ErrDERPUnsupported, resp.StatusCode)
		}
		if resp.StatusCode >= 500 {
			t.ready.Store(false)
		}
		return fmt.Errorf("tailscale derp send HTTP %d", resp.StatusCode)
	}
	t.ready.Store(true)
	return nil
}

func (t *httpDERPTransport) Recv(ctx context.Context, pubKeyHex string, max int) ([]QueuedDatagram, error) {
	if t == nil || t.client == nil {
		return nil, errors.New("tailscale derp: no relay client configured")
	}
	if t.client.initErr != nil {
		return nil, t.client.initErr
	}
	if max <= 0 {
		max = 64
	}
	u := fmt.Sprintf("%s/api/v1/derp/recv?node=%s&max=%d", t.client.baseURL, url.QueryEscape(pubKeyHex), max)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		t.ready.Store(false)
		return nil, fmt.Errorf("tailscale derp recv request: %s", SanitizeError(err.Error()))
	}
	if authKey := t.client.getAuthKey(); authKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+authKey)
	}
	resp, err := t.client.client.Do(hreq)
	if err != nil {
		t.ready.Store(false)
		return nil, fmt.Errorf("tailscale derp recv: %s", SanitizeError(err.Error()))
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented {
			t.unsupported.Store(true)
			t.ready.Store(false)
			return nil, fmt.Errorf("%w (HTTP %d)", ErrDERPUnsupported, resp.StatusCode)
		}
		if resp.StatusCode >= 500 {
			t.ready.Store(false)
		}
		return nil, fmt.Errorf("tailscale derp recv HTTP %d", resp.StatusCode)
	}
	var wire struct {
		Frames []DERPFrame `json:"frames"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxControlResponseBytes)).Decode(&wire); err != nil {
		return nil, err
	}
	t.ready.Store(true)
	out := make([]QueuedDatagram, 0, len(wire.Frames))
	for _, f := range wire.Frames {
		raw, err := hex.DecodeString(f.PayloadHex)
		if err != nil {
			continue
		}
		out = append(out, QueuedDatagram{
			FromPubHex: f.FromPubHex,
			Payload:    raw,
			IsDERP:     true,
		})
	}
	return out, nil
}

func drainAndCloseBody(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	_ = body.Close()
}

// LocalControlServer is an offline Headscale-compatible lab coordination server
// with an embedded DERP relay and optional UDP STUN responder for deterministic
// offline testing and `tsswarm` fleet fairness benchmarks (#19578).
type LocalControlServer struct {
	mu           sync.Mutex
	nextIP       uint32
	nextNodeID   uint64
	mapVersion   uint64
	nodes        map[string]*PeerInfo
	requiredAuth string
	derp         *DERPRelay
	ln           net.Listener
	httpSrv      *http.Server
	url          string
	httpWG       sync.WaitGroup
	stunConn     *net.UDPConn
	stunAddr     netip.AddrPort
	stunWG       sync.WaitGroup

	registerCalls atomic.Uint64
	routeUpdates  atomic.Uint64
}

// NewLocalControlServer starts an offline local Tailscale/Headscale control server
// bound strictly to loopback (127.0.0.1:0) without importing net/http/httptest.
func NewLocalControlServer(requiredAuthKey string) *LocalControlServer {
	s := &LocalControlServer{
		nextIP:       1,
		nextNodeID:   1,
		nodes:        make(map[string]*PeerInfo),
		requiredAuth: strings.TrimSpace(requiredAuthKey),
		derp:         NewDERPRelay(900, 128, true),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/register", s.handleRegister)
	mux.HandleFunc("/api/v1/map", s.handleMap)
	mux.HandleFunc("/api/v1/routes", s.handleRoutes)
	mux.HandleFunc("/api/v1/deregister", s.handleDeregister)
	mux.HandleFunc("/api/v1/derp/send", s.handleDERPSend)
	mux.HandleFunc("/api/v1/derp/recv", s.handleDERPRecv)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		s.ln = ln
		s.url = "http://" + ln.Addr().String()
		s.httpSrv = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		s.httpWG.Add(1)
		go func() {
			defer s.httpWG.Done()
			if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				_ = err
			}
		}()
	}

	if conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}); err == nil {
		s.stunConn = conn
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			if ip, ok := netip.AddrFromSlice(ua.IP); ok {
				s.stunAddr = netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
			}
		}
		s.stunWG.Add(1)
		go func() {
			defer s.stunWG.Done()
			s.serveSTUN(conn)
		}()
	}
	return s
}

// URL returns the HTTP coordination endpoint URL (pass as `login-server`).
func (s *LocalControlServer) URL() string { return s.url }

// STUNAddr returns the embedded local STUN responder address.
func (s *LocalControlServer) STUNAddr() netip.AddrPort { return s.stunAddr }

// DERP returns the embedded local DERP relay.
func (s *LocalControlServer) DERP() *DERPRelay { return s.derp }

// RegisterCount returns total registrations processed (used to prove HA standby never double-logins).
func (s *LocalControlServer) RegisterCount() uint64 { return s.registerCalls.Load() }

// RouteUpdateCount returns total route update calls processed.
func (s *LocalControlServer) RouteUpdateCount() uint64 { return s.routeUpdates.Load() }

// Close shuts down the HTTP control server and STUN responder cleanly and waits
// for their serving goroutines to exit.
func (s *LocalControlServer) Close() {
	if s.stunConn != nil {
		_ = s.stunConn.Close()
		s.stunWG.Wait()
	}
	if s.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.httpSrv.Shutdown(ctx)
		cancel()
		s.httpWG.Wait()
	}
}

func (s *LocalControlServer) serveSTUN(conn *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, raddr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		// Only answer RFC 5389 Binding Requests (0x0001) to prevent reflection loops.
		if n < 20 || !IsSTUN(buf[:n]) || binary.BigEndian.Uint16(buf[0:2]) != stunBindingReq {
			continue
		}
		var txID [12]byte
		copy(txID[:], buf[8:20])
		resp := BuildSTUNBindingResponse(txID, raddr)
		_, _ = conn.WriteToUDPAddrPort(resp, raddr)
	}
}

func (s *LocalControlServer) checkAuth(r *http.Request, bodyAuthKey string) bool {
	if s.requiredAuth == "" {
		return true
	}
	candidate := strings.TrimSpace(bodyAuthKey)
	if candidate == "" {
		hdr := r.Header.Get("Authorization")
		if strings.HasPrefix(hdr, "Bearer ") {
			candidate = strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
		}
	}
	return len(candidate) == len(s.requiredAuth) &&
		subtle.ConstantTimeCompare([]byte(candidate), []byte(s.requiredAuth)) == 1
}

func (s *LocalControlServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxControlRequestBytes)
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.PublicKeyHex == "" {
		http.Error(w, "missing public_key_hex", http.StatusBadRequest)
		return
	}
	if !s.checkAuth(r, req.AuthKey) {
		http.Error(w, "unauthorized auth key", http.StatusUnauthorized)
		return
	}
	s.registerCalls.Add(1)

	s.mu.Lock()
	node, exists := s.nodes[req.PublicKeyHex]
	if !exists {
		id := s.nextNodeID
		s.nextNodeID++
		hostIdx := s.nextIP
		s.nextIP++
		ip4 := netip.AddrFrom4([4]byte{100, 64, byte((hostIdx >> 8) & 0xff), byte(hostIdx & 0xff)})
		ip6 := netip.AddrFrom16([16]byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, byte((hostIdx >> 8) & 0xff), byte(hostIdx & 0xff)})
		node = &PeerInfo{
			NodeID:       id,
			PublicKeyHex: req.PublicKeyHex,
			TailnetIPs:   []netip.Addr{ip4, ip6},
			DERPRegion:   s.derp.RegionID(),
		}
		s.nodes[req.PublicKeyHex] = node
	}
	node.Hostname = req.Hostname
	node.DiscoKeyHex = req.DiscoKeyHex
	node.Ephemeral = req.Ephemeral
	node.Endpoints = append([]netip.AddrPort(nil), req.Endpoints...)
	if len(node.Endpoints) > 0 {
		node.ActiveEndpoint = node.Endpoints[0]
	}
	node.AdvertisedRoutes = normalizePrefixes(req.AdvertisedRoutes)
	node.AllowedIPs = buildAllowedIPs(node.TailnetIPs, node.AdvertisedRoutes)
	node.Online = true
	node.LastSeen = time.Now().UTC()
	s.mapVersion++
	s.derp.Register(req.PublicKeyHex)
	resp := s.buildMapLocked(req.PublicKeyHex)
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *LocalControlServer) handleMap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(r, "") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	pub := r.URL.Query().Get("node")
	s.mu.Lock()
	if _, ok := s.nodes[pub]; !ok {
		s.mu.Unlock()
		http.Error(w, "unknown node", http.StatusNotFound)
		return
	}
	resp := s.buildMapLocked(pub)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *LocalControlServer) handleRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(r, "") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxControlRequestBytes)
	var req RouteUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.routeUpdates.Add(1)
	s.mu.Lock()
	node, ok := s.nodes[req.PublicKeyHex]
	if !ok {
		s.mu.Unlock()
		http.Error(w, "unknown node", http.StatusNotFound)
		return
	}
	node.AdvertisedRoutes = normalizePrefixes(req.AdvertisedRoutes)
	node.AllowedIPs = buildAllowedIPs(node.TailnetIPs, node.AdvertisedRoutes)
	s.mapVersion++
	resp := s.buildMapLocked(req.PublicKeyHex)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *LocalControlServer) handleDeregister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(r, "") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxControlRequestBytes)
	var body struct {
		PublicKeyHex string `json:"public_key_hex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	delete(s.nodes, body.PublicKeyHex)
	s.mapVersion++
	s.derp.Unregister(body.PublicKeyHex)
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *LocalControlServer) handleDERPSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(r, "") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxControlRequestBytes)
	var body struct {
		SrcPubHex  string `json:"src_pub_hex"`
		DstPubHex  string `json:"dst_pub_hex"`
		PayloadHex string `json:"payload_hex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	payload, err := hex.DecodeString(body.PayloadHex)
	if err != nil {
		http.Error(w, "invalid payload_hex", http.StatusBadRequest)
		return
	}
	if err := s.derp.Send(body.SrcPubHex, body.DstPubHex, payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *LocalControlServer) handleDERPRecv(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(r, "") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	pub := r.URL.Query().Get("node")
	if pub == "" {
		http.Error(w, "missing node", http.StatusBadRequest)
		return
	}
	drained := s.derp.Recv(pub, 64)
	frames := make([]DERPFrame, 0, len(drained))
	for _, d := range drained {
		frames = append(frames, DERPFrame{
			FromPubHex: d.FromPubHex,
			PayloadHex: hex.EncodeToString(d.Payload),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Frames []DERPFrame `json:"frames"`
	}{Frames: frames})
}

func (s *LocalControlServer) buildMapLocked(selfPub string) MapResponse {
	self := *s.nodes[selfPub]
	peers := make([]PeerInfo, 0, len(s.nodes)-1)
	for pub, p := range s.nodes {
		if pub == selfPub {
			continue
		}
		peers = append(peers, *p)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].NodeID < peers[j].NodeID })
	return MapResponse{
		Self:       self,
		Peers:      peers,
		MapVersion: s.mapVersion,
		DERPRegions: []DERPRegion{{
			RegionID:   s.derp.RegionID(),
			RegionCode: "lab",
			RegionName: "Local Lab DERP",
			HostName:   "127.0.0.1",
			STUNPort:   s.stunAddr.Port(),
		}},
	}
}

func normalizePrefixes(in []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(in))
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		m := p.Masked()
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

func buildAllowedIPs(ips []netip.Addr, routes []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ips)+len(routes))
	for _, ip := range ips {
		out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
	}
	out = append(out, routes...)
	return normalizePrefixes(out)
}
