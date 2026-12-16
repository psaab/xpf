package tailscale

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	// maxTS2021MapFrameBytes bounds a single length-prefixed MapResponse frame.
	maxTS2021MapFrameBytes = 16 << 20 // 16 MiB

	defaultTS2021ReconnectBase = 200 * time.Millisecond
	defaultTS2021ReconnectMax  = 30 * time.Second

	// maxTS2021SilentStreamErrors bounds how many consecutive non-auth stream
	// failures may be masked by a cached netmap before FetchMap surfaces the error (#19969).
	maxTS2021SilentStreamErrors = 3
)

// ErrControlAuthExpired indicates that the coordination server rejected or
// expired the node's session/key (HTTP 401/403/404/410, NodeKeyExpired, or
// self Node expiry), requiring registration invalidation and re-registration (#19969).
var ErrControlAuthExpired = errors.New("tailscale: control session authorization expired or rejected")

func isTS2021AuthRejectedStatus(code int) bool {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return true
	default:
		return false
	}
}

// ts2021KeyResponse matches tailcfg.OverTLSPublicKeyResponse from GET /key?v=<capver>.
type ts2021KeyResponse struct {
	LegacyPublicKey string `json:"LegacyPublicKey,omitempty"`
	PublicKey       string `json:"PublicKey"`
}

// ts2021RegisterAuth carries an auth key for non-interactive registration.
type ts2021RegisterAuth struct {
	Provider  string `json:"Provider,omitempty"`
	LoginName string `json:"LoginName,omitempty"`
	AuthKey   string `json:"AuthKey,omitempty"`
}

// ts2021NetInfo reports node DERP preference inside Hostinfo.
type ts2021NetInfo struct {
	PreferredDERP int `json:"PreferredDERP,omitempty"`
}

// ts2021Hostinfo carries node identity, preferred DERP, and advertised subnet routes.
type ts2021Hostinfo struct {
	Hostname    string         `json:"Hostname,omitempty"`
	OS          string         `json:"OS,omitempty"`
	OSVersion   string         `json:"OSVersion,omitempty"`
	IPNVersion  string         `json:"IPNVersion,omitempty"`
	RoutableIPs []netip.Prefix `json:"RoutableIPs,omitempty"`
	NetInfo     *ts2021NetInfo `json:"NetInfo,omitempty"`
}

// ts2021RegisterRequest matches tailcfg.RegisterRequest sent to POST /machine/register.
type ts2021RegisterRequest struct {
	Version    int                 `json:"Version"`
	NodeKey    string              `json:"NodeKey"`
	OldNodeKey string              `json:"OldNodeKey,omitempty"`
	Auth       *ts2021RegisterAuth `json:"Auth,omitempty"`
	Expiry     *time.Time          `json:"Expiry,omitempty"`
	Hostinfo   *ts2021Hostinfo     `json:"Hostinfo,omitempty"`
	Ephemeral  bool                `json:"Ephemeral,omitempty"`
}

// ts2021RegisterResponse matches tailcfg.RegisterResponse from POST /machine/register.
type ts2021RegisterResponse struct {
	Error             string `json:"Error,omitempty"`
	AuthURL           string `json:"AuthURL,omitempty"`
	MachineAuthorized bool   `json:"MachineAuthorized"`
	NodeKeyExpired    bool   `json:"NodeKeyExpired,omitempty"`
}

// ts2021MapRequest matches tailcfg.MapRequest sent to POST /machine/map.
type ts2021MapRequest struct {
	Version   int              `json:"Version"`
	Compress  string           `json:"Compress,omitempty"`
	KeepAlive bool             `json:"KeepAlive"`
	NodeKey   string           `json:"NodeKey"`
	DiscoKey  string           `json:"DiscoKey,omitempty"`
	Endpoints []netip.AddrPort `json:"Endpoints,omitempty"`
	Stream    bool             `json:"Stream"`
	Hostinfo  *ts2021Hostinfo  `json:"Hostinfo,omitempty"`
	ReadOnly  bool             `json:"ReadOnly,omitempty"`
	OmitPeers bool             `json:"OmitPeers,omitempty"`
}

// ts2021Node matches tailcfg.Node in MapResponse.
type ts2021Node struct {
	ID         uint64           `json:"ID"`
	Name       string           `json:"Name,omitempty"`
	Key        string           `json:"Key"`
	DiscoKey   string           `json:"DiscoKey,omitempty"`
	Addresses  []netip.Prefix   `json:"Addresses,omitempty"`
	AllowedIPs []netip.Prefix   `json:"AllowedIPs,omitempty"`
	Endpoints  []netip.AddrPort `json:"Endpoints,omitempty"`
	DERP       string           `json:"DERP,omitempty"`
	HomeDERP   int              `json:"HomeDERP,omitempty"`
	Hostinfo   *ts2021Hostinfo  `json:"Hostinfo,omitempty"`
	Online     *bool            `json:"Online,omitempty"`
	LastSeen   *time.Time       `json:"LastSeen,omitempty"`
	KeyExpiry  *time.Time       `json:"KeyExpiry,omitempty"`
	Expired    bool             `json:"Expired,omitempty"`
}

// ts2021PeerChange matches tailcfg.PeerChange in delta MapResponse updates.
type ts2021PeerChange struct {
	NodeID     uint64           `json:"NodeID"`
	Key        string           `json:"Key,omitempty"`
	DiscoKey   string           `json:"DiscoKey,omitempty"`
	Online     *bool            `json:"Online,omitempty"`
	Endpoints  []netip.AddrPort `json:"Endpoints,omitempty"`
	DERPRegion int              `json:"DERPRegion,omitempty"`
	LastSeen   *time.Time       `json:"LastSeen,omitempty"`
	KeyExpiry  *time.Time       `json:"KeyExpiry,omitempty"`
}

// ts2021DERPMap matches tailcfg.DERPMap in MapResponse.
type ts2021DERPMap struct {
	OmitDefaultRegions bool                      `json:"OmitDefaultRegions,omitempty"`
	Regions            map[int]*ts2021DERPRegion `json:"Regions,omitempty"`
}

// ts2021DERPRegion matches tailcfg.DERPRegion.
type ts2021DERPRegion struct {
	RegionID   int               `json:"RegionID"`
	RegionCode string            `json:"RegionCode"`
	RegionName string            `json:"RegionName"`
	Avoid      bool              `json:"Avoid,omitempty"`
	Nodes      []*ts2021DERPNode `json:"Nodes,omitempty"`
}

// ts2021DERPNode matches tailcfg.DERPNode.
type ts2021DERPNode struct {
	Name             string `json:"Name"`
	RegionID         int    `json:"RegionID"`
	HostName         string `json:"HostName"`
	CertName         string `json:"CertName,omitempty"`
	IPv4             string `json:"IPv4,omitempty"`
	IPv6             string `json:"IPv6,omitempty"`
	STUNPort         int    `json:"STUNPort,omitempty"`
	STUNOnly         bool   `json:"STUNOnly,omitempty"`
	DERPPort         int    `json:"DERPPort,omitempty"`
	InsecureForTests bool   `json:"InsecureForTests,omitempty"`
}

// ts2021MapResponse matches tailcfg.MapResponse streamed from POST /machine/map.
type ts2021MapResponse struct {
	KeepAlive         bool                          `json:"KeepAlive,omitempty"`
	Node              *ts2021Node                   `json:"Node,omitempty"`
	DERPMap           *ts2021DERPMap                `json:"DERPMap,omitempty"`
	Peers             []*ts2021Node                 `json:"Peers,omitempty"`
	PeersChanged      []*ts2021Node                 `json:"PeersChanged,omitempty"`
	PeersRemoved      []uint64                      `json:"PeersRemoved,omitempty"`
	PeersChangedPatch []*ts2021PeerChange           `json:"PeersChangedPatch,omitempty"`
	PacketFilter      []ts2021FilterRule            `json:"PacketFilter,omitempty"`
	PacketFilters     map[string][]ts2021FilterRule `json:"PacketFilters,omitempty"`
}

// TS2021Option customizes a TS2021ControlClient.
type TS2021Option func(*TS2021ControlClient)

// WithTS2021TLSConfig sets a custom TLS config (e.g., loopback test CAs).
func WithTS2021TLSConfig(cfg *tls.Config) TS2021Option {
	return func(c *TS2021ControlClient) {
		if cfg != nil {
			c.tlsCfg = cfg.Clone()
		}
	}
}

// WithTS2021CapabilityVersion overrides the advertised Tailscale capability version.
func WithTS2021CapabilityVersion(v uint16) TS2021Option {
	return func(c *TS2021ControlClient) {
		if v > 0 {
			c.capVer = v
		}
	}
}

// WithTS2021ReconnectBackoff configures reconnect backoff bounds for streaming /machine/map.
func WithTS2021ReconnectBackoff(base, max time.Duration) TS2021Option {
	return func(c *TS2021ControlClient) {
		if base > 0 {
			c.reconnectBase = base
		}
		if max >= base && max > 0 {
			c.reconnectMax = max
		}
	}
}

// WithTS2021MachineKey configures the persistent Noise static MachineKey.
func WithTS2021MachineKey(priv, pub Key) TS2021Option {
	return func(c *TS2021ControlClient) {
		c.machinePriv = priv
		c.machinePub = pub
	}
}

// WithTS2021MapUpdateCallback registers a non-blocking notification callback
// invoked whenever a streamed /machine/map delta updates the netmap state.
func WithTS2021MapUpdateCallback(fn func()) TS2021Option {
	return func(c *TS2021ControlClient) {
		c.onMapUpdate = fn
	}
}

type ts2021NetmapState struct {
	initialized     bool
	selfExpired     bool
	self            PeerInfo
	peersByID       map[uint64]PeerInfo
	derpRegions     []DERPRegion
	hasPacketFilter bool
	packetFilter    []FilterRule
	packetFilters   map[string][]FilterRule
	mapVersion      uint64
}

func isTS2021NodeExpired(expired bool, keyExpiry *time.Time, now time.Time) bool {
	if expired {
		return true
	}
	return keyExpiry != nil && !keyExpiry.IsZero() && !keyExpiry.After(now)
}

func (s *ts2021NetmapState) applyDelta(resp *ts2021MapResponse) bool {
	if resp == nil {
		return false
	}
	if resp.KeepAlive &&
		resp.Node == nil &&
		resp.DERPMap == nil &&
		resp.Peers == nil &&
		len(resp.PeersChanged) == 0 &&
		len(resp.PeersRemoved) == 0 &&
		len(resp.PeersChangedPatch) == 0 &&
		resp.PacketFilter == nil &&
		resp.PacketFilters == nil {
		return false
	}
	now := time.Now()
	if s.peersByID == nil {
		s.peersByID = make(map[uint64]PeerInfo)
	}
	if resp.Node != nil {
		s.selfExpired = isTS2021NodeExpired(resp.Node.Expired, resp.Node.KeyExpiry, now)
		s.self = ts2021NodeToPeerInfo(resp.Node)
	}
	if resp.Peers != nil {
		next := make(map[uint64]PeerInfo, len(resp.Peers))
		for _, n := range resp.Peers {
			if n == nil || isTS2021NodeExpired(n.Expired, n.KeyExpiry, now) {
				continue
			}
			p := ts2021NodeToPeerInfo(n)
			if p.PublicKeyHex == "" {
				continue
			}
			next[n.ID] = p
		}
		s.peersByID = next
	}
	for _, n := range resp.PeersChanged {
		if n == nil {
			continue
		}
		if isTS2021NodeExpired(n.Expired, n.KeyExpiry, now) {
			delete(s.peersByID, n.ID)
			continue
		}
		p := ts2021NodeToPeerInfo(n)
		if p.PublicKeyHex == "" {
			continue
		}
		s.peersByID[n.ID] = p
	}
	for _, id := range resp.PeersRemoved {
		delete(s.peersByID, id)
	}
	for _, patch := range resp.PeersChangedPatch {
		if patch == nil {
			continue
		}
		if isTS2021NodeExpired(false, patch.KeyExpiry, now) {
			delete(s.peersByID, patch.NodeID)
			continue
		}
		p, ok := s.peersByID[patch.NodeID]
		if !ok {
			continue
		}
		if patch.Key != "" {
			if k, err := parseTypedKeyWithPrefix(patch.Key, "nodekey:"); err == nil {
				p.PublicKeyHex = k.Hex()
			}
		}
		if patch.DiscoKey != "" {
			if k, err := parseTypedKeyWithPrefix(patch.DiscoKey, "discokey:"); err == nil {
				p.DiscoKeyHex = k.Hex()
			}
		}
		if patch.Online != nil {
			p.Online = *patch.Online
		}
		if patch.Endpoints != nil {
			clean := make([]netip.AddrPort, 0, len(patch.Endpoints))
			for _, ep := range patch.Endpoints {
				if valid, ok := sanitizeEndpoint(ep); ok {
					clean = append(clean, valid)
				}
			}
			p.Endpoints = clean
			if len(p.Endpoints) > 0 {
				p.ActiveEndpoint = p.Endpoints[0]
			} else {
				p.ActiveEndpoint = netip.AddrPort{}
			}
		}
		if patch.DERPRegion > 0 && patch.DERPRegion <= 65535 {
			p.DERPRegion = uint16(patch.DERPRegion)
		}
		if patch.LastSeen != nil {
			p.LastSeen = patch.LastSeen.UTC()
		}
		s.peersByID[patch.NodeID] = p
	}
	if resp.DERPMap != nil {
		s.derpRegions = ts2021DERPMapToRegions(resp.DERPMap)
	}
	if resp.PacketFilter != nil {
		s.hasPacketFilter = true
		s.packetFilter = ts2021FilterRulesToDomain(resp.PacketFilter)
		// Legacy full PacketFilter replaces incremental named PacketFilters.
		s.packetFilters = nil
	}
	if resp.PacketFilters != nil {
		s.hasPacketFilter = true
		s.packetFilter = nil
		if s.packetFilters == nil {
			s.packetFilters = make(map[string][]FilterRule, len(resp.PacketFilters))
		}
		if wildcardRules, hasWildcard := resp.PacketFilters["*"]; hasWildcard {
			clear(s.packetFilters)
			if len(wildcardRules) > 0 {
				s.packetFilters["*"] = ts2021FilterRulesToDomain(wildcardRules)
			}
		}
		for k, rules := range resp.PacketFilters {
			if k == "*" {
				continue
			}
			if len(rules) == 0 {
				delete(s.packetFilters, k)
			} else {
				s.packetFilters[k] = ts2021FilterRulesToDomain(rules)
			}
		}
	}
	s.mapVersion++
	s.initialized = true
	return true
}

func (s *ts2021NetmapState) snapshot() *MapResponse {
	peers := make([]PeerInfo, 0, len(s.peersByID))
	for _, p := range s.peersByID {
		cp := p
		cp.TailnetIPs = append([]netip.Addr(nil), p.TailnetIPs...)
		cp.Endpoints = append([]netip.AddrPort(nil), p.Endpoints...)
		cp.AllowedIPs = append([]netip.Prefix(nil), p.AllowedIPs...)
		cp.AdvertisedRoutes = append([]netip.Prefix(nil), p.AdvertisedRoutes...)
		peers = append(peers, cp)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].NodeID < peers[j].NodeID })

	self := s.self
	self.TailnetIPs = append([]netip.Addr(nil), s.self.TailnetIPs...)
	self.Endpoints = append([]netip.AddrPort(nil), s.self.Endpoints...)
	self.AllowedIPs = append([]netip.Prefix(nil), s.self.AllowedIPs...)
	self.AdvertisedRoutes = append([]netip.Prefix(nil), s.self.AdvertisedRoutes...)

	var pf []FilterRule
	if s.hasPacketFilter {
		pf = combinePacketFilters(s.packetFilter, s.packetFilters)
	}
	return &MapResponse{
		Self:            self,
		Peers:           peers,
		DERPRegions:     append([]DERPRegion(nil), s.derpRegions...),
		HasPacketFilter: s.hasPacketFilter,
		PacketFilter:    pf,
		MapVersion:      s.mapVersion,
	}
}

type ts2021StreamState struct {
	cancel context.CancelFunc
	done   chan struct{}
	gen    uint64
}

// TS2021ControlClient speaks the standard Tailscale/Headscale ts2021 control
// protocol: GET /key?v=<capver>, POST /ts2021 HTTP/1.1 Upgrade to
// Noise_IK_25519_ChaChaPoly_BLAKE2s, and HTTP/2 over Noise for
// /machine/register and streaming length-prefixed /machine/map.
type TS2021ControlClient struct {
	baseURL       string
	initErr       error
	capVer        uint16
	tlsCfg        *tls.Config
	keyClient     *http.Client
	h2Transport   *http2.Transport
	reconnectBase time.Duration
	reconnectMax  time.Duration

	connMu    sync.Mutex
	noiseConn *ts2021Conn
	h2Conn    *http2.ClientConn

	mu                    sync.RWMutex
	machinePriv           Key
	machinePub            Key
	serverPub             Key
	preferredDERP         uint16
	publishedDERP         uint16
	lastReg               RegisterRequest
	netmap                ts2021NetmapState
	onMapUpdate           func()
	stream                ts2021StreamState
	streamLastErr         error
	streamAuthExpired     bool
	streamConsecutiveErrs int
	pubCtx                context.Context
	pubCancel             context.CancelFunc
	pubWG                 sync.WaitGroup
	closed                bool

	reconnects atomic.Uint64
	keepAlives atomic.Uint64
}

func newTS2021KeyHTTPClient(tlsCfg *tls.Config) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if tlsCfg != nil {
		cloned := tlsCfg.Clone()
		if cloned.MinVersion < tls.VersionTLS12 {
			cloned.MinVersion = tls.VersionTLS12
		}
		tr.TLSClientConfig = cloned
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewTS2021ControlClient creates a ts2021 Noise+HTTP/2 control client.
func NewTS2021ControlClient(loginServer string, opts ...TS2021Option) *TS2021ControlClient {
	base := strings.TrimRight(strings.TrimSpace(loginServer), "/")
	if base == "" {
		base = "https://controlplane.tailscale.com"
	}
	initErr := validateControlBaseURL(base)

	pubCtx, pubCancel := context.WithCancel(context.Background())
	c := &TS2021ControlClient{
		baseURL:       base,
		initErr:       initErr,
		capVer:        ts2021DefaultCapVer,
		reconnectBase: defaultTS2021ReconnectBase,
		reconnectMax:  defaultTS2021ReconnectMax,
		pubCtx:        pubCtx,
		pubCancel:     pubCancel,
		h2Transport: &http2.Transport{
			AllowHTTP:       true,
			ReadIdleTimeout: 30 * time.Second,
			PingTimeout:     15 * time.Second,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	c.keyClient = newTS2021KeyHTTPClient(c.tlsCfg)
	return c
}

// SetTLSConfig atomically swaps the TLS config and key-fetch HTTP client without
// mutating any in-use http.Transport.
func (c *TS2021ControlClient) SetTLSConfig(cfg *tls.Config) {
	if c == nil || cfg == nil {
		return
	}
	cloned := cfg.Clone()
	nextKeyClient := newTS2021KeyHTTPClient(cloned)
	c.mu.Lock()
	oldKeyClient := c.keyClient
	c.tlsCfg = cloned
	c.keyClient = nextKeyClient
	c.mu.Unlock()
	if oldKeyClient != nil {
		oldKeyClient.CloseIdleConnections()
	}
}

// SetPreferredDERP sets the preferred home DERP region advertised in
// Hostinfo.NetInfo and prompts an immediate OmitPeers map update when the
// control session is already established and the preference changed (#20020).
func (c *TS2021ControlClient) SetPreferredDERP(regionID uint16) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.preferredDERP = regionID
	needPublish := !c.closed && regionID > 0 && regionID != c.publishedDERP &&
		c.lastReg.PublicKeyHex != "" && c.netmap.initialized && !c.streamAuthExpired
	regSnap := c.lastReg
	parentCtx := c.pubCtx
	if needPublish {
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		c.pubWG.Add(1)
	}
	c.mu.Unlock()
	if needPublish {
		go func() {
			defer c.pubWG.Done()
			pctx, cancel := context.WithTimeout(parentCtx, 3*time.Second)
			defer cancel()
			_, _ = c.fetchMapOneShot(pctx, regSnap, true)
		}()
	}
}

// SetMachineKey binds the node's persistent MachineKey for Noise IK handshakes.
func (c *TS2021ControlClient) SetMachineKey(priv, pub Key) {
	if c == nil || priv.IsZero() || pub.IsZero() {
		return
	}
	c.mu.Lock()
	changed := c.machinePub != pub
	c.machinePriv = priv
	c.machinePub = pub
	c.mu.Unlock()
	if changed {
		c.stopMapStreamAndCloseConn()
	}
}

// SetNodeKey satisfies controlKeyConfigurator (node key is carried per request).
func (c *TS2021ControlClient) SetNodeKey(_, _ Key) {}

// SetMapUpdateCallback installs a callback fired on streamed MapResponse deltas.
func (c *TS2021ControlClient) SetMapUpdateCallback(fn func()) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.onMapUpdate = fn
	c.mu.Unlock()
}

// ReconnectCount returns the number of stream reconnects performed.
func (c *TS2021ControlClient) ReconnectCount() uint64 { return c.reconnects.Load() }

// KeepAliveCount returns the number of map keepalive frames received.
func (c *TS2021ControlClient) KeepAliveCount() uint64 { return c.keepAlives.Load() }

// UsesNetworkDERP indicates this control plane expects real TLS/DERP relays.
func (c *TS2021ControlClient) UsesNetworkDERP() bool { return true }

// fetchServerKey queries GET /key?v=<capver> and returns the server's Noise
// public key alongside the HTTP status code (0 on transport error).
func (c *TS2021ControlClient) fetchServerKey(ctx context.Context) (Key, int, error) {
	if c.initErr != nil {
		return Key{}, 0, c.initErr
	}
	u := fmt.Sprintf("%s/key?v=%d", c.baseURL, c.capVer)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Key{}, 0, fmt.Errorf("tailscale ts2021 key request: %s", SanitizeError(err.Error()))
	}
	c.mu.RLock()
	keyClient := c.keyClient
	c.mu.RUnlock()
	resp, err := keyClient.Do(req)
	if err != nil {
		return Key{}, 0, fmt.Errorf("tailscale ts2021 key fetch: %s", SanitizeError(err.Error()))
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return Key{}, resp.StatusCode, fmt.Errorf("tailscale ts2021 /key HTTP %d", resp.StatusCode)
	}
	var wire ts2021KeyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&wire); err != nil {
		return Key{}, resp.StatusCode, fmt.Errorf("tailscale ts2021 /key decode: %w", err)
	}
	pub, err := parseTypedKeyWithPrefix(wire.PublicKey, "mkey:")
	if err != nil || pub.IsZero() {
		return Key{}, resp.StatusCode, errors.New("tailscale ts2021 /key: invalid server PublicKey")
	}
	c.mu.Lock()
	c.serverPub = pub
	c.mu.Unlock()
	return pub, resp.StatusCode, nil
}

func (c *TS2021ControlClient) ensureMachineKeys() (Key, Key, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.machinePriv.IsZero() && !c.machinePub.IsZero() {
		return c.machinePriv, c.machinePub, nil
	}
	priv, pub, err := GenerateKeypair()
	if err != nil {
		return Key{}, Key{}, err
	}
	c.machinePriv = priv
	c.machinePub = pub
	return priv, pub, nil
}

func (c *TS2021ControlClient) ensureH2Conn(ctx context.Context) (*http2.ClientConn, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	c.connMu.Lock()
	defer c.connMu.Unlock()

	if c.h2Conn != nil && c.h2Conn.CanTakeNewRequest() {
		return c.h2Conn, nil
	}
	c.closeActiveConnLocked()

	mPriv, mPub, err := c.ensureMachineKeys()
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	srvPub := c.serverPub
	var tlsCfg *tls.Config
	if c.tlsCfg != nil {
		tlsCfg = c.tlsCfg.Clone()
	}
	c.mu.RUnlock()
	if srvPub.IsZero() {
		srvPub, _, err = c.fetchServerKey(ctx)
		if err != nil {
			return nil, err
		}
	}

	nc, err := dialTS2021Noise(ctx, c.baseURL, srvPub, mPriv, mPub, c.capVer, tlsCfg)
	if err != nil {
		// Server key may have rotated; clear cached key so next attempt re-fetches /key.
		c.mu.Lock()
		c.serverPub.Zero()
		c.mu.Unlock()
		return nil, err
	}
	cc, err := c.h2Transport.NewClientConn(newEarlyNoiseConn(nc))
	if err != nil {
		_ = nc.Close()
		return nil, fmt.Errorf("tailscale ts2021 http2 init: %w", err)
	}
	c.noiseConn = nc
	c.h2Conn = cc
	return cc, nil
}

func (c *TS2021ControlClient) dropH2Conn(stale *http2.ClientConn) {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if stale == nil || c.h2Conn == stale {
		c.closeActiveConnLocked()
	}
}

func (c *TS2021ControlClient) closeActiveConn() {
	c.connMu.Lock()
	c.closeActiveConnLocked()
	c.connMu.Unlock()
}

func (c *TS2021ControlClient) closeActiveConnLocked() {
	if c.h2Conn != nil {
		_ = c.h2Conn.Close()
		c.h2Conn = nil
	}
	if c.noiseConn != nil {
		_ = c.noiseConn.Close()
		c.noiseConn = nil
	}
}

func (c *TS2021ControlClient) postJSON(ctx context.Context, path string, reqPayload any, respOut any) error {
	body, err := json.Marshal(reqPayload)
	if err != nil {
		return err
	}
	defer clear(body)

	var lastErr error
	for attempt := range 2 {
		cc, err := c.ensureH2Conn(ctx)
		if err != nil {
			return err
		}
		hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unused"+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		hreq.Header.Set("Content-Type", "application/json")
		resp, err := cc.RoundTrip(hreq)
		if err != nil {
			if ctx.Err() == nil || !cc.CanTakeNewRequest() {
				c.dropH2Conn(cc)
			}
			lastErr = fmt.Errorf("tailscale ts2021 %s: %s", path, SanitizeError(err.Error()))
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
			return lastErr
		}
		if resp.StatusCode != http.StatusOK {
			drainAndCloseBody(resp.Body)
			return fmt.Errorf("tailscale ts2021 %s HTTP %d", path, resp.StatusCode)
		}
		if respOut != nil {
			err = json.NewDecoder(io.LimitReader(resp.Body, maxControlResponseBytes)).Decode(respOut)
		}
		drainAndCloseBody(resp.Body)
		return err
	}
	return lastErr
}

// Register authenticates the node via POST /machine/register over ts2021 Noise
// HTTP/2, starts the streaming POST /machine/map session, and waits for the
// initial MapResponse.
func (c *TS2021ControlClient) Register(ctx context.Context, req RegisterRequest) (*MapResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	nodePub, err := ParseKeyHex(req.PublicKeyHex)
	if err != nil {
		return nil, fmt.Errorf("tailscale ts2021 register: invalid node key: %w", err)
	}
	regWire := ts2021RegisterRequest{
		Version:   int(c.capVer),
		NodeKey:   formatTypedKey("nodekey:", nodePub),
		Ephemeral: req.Ephemeral,
		Hostinfo: &ts2021Hostinfo{
			Hostname:    req.Hostname,
			OS:          "linux",
			IPNVersion:  "xpf-ts2021",
			RoutableIPs: normalizePrefixes(req.AdvertisedRoutes),
		},
	}
	if req.AuthKey != "" {
		regWire.Auth = &ts2021RegisterAuth{AuthKey: req.AuthKey}
	}

	var regResp ts2021RegisterResponse
	if err := c.postJSON(ctx, "/machine/register", regWire, &regResp); err != nil {
		return nil, err
	}
	if regResp.NodeKeyExpired {
		return nil, fmt.Errorf("%w: node key expired", ErrControlAuthExpired)
	}
	if regResp.Error != "" {
		return nil, fmt.Errorf("tailscale ts2021 register rejected: %s", SanitizeError(regResp.Error))
	}
	if !regResp.MachineAuthorized {
		if regResp.AuthURL != "" {
			return nil, fmt.Errorf("tailscale ts2021 authorization required: %s", SanitizeError(regResp.AuthURL))
		}
		return nil, errors.New("tailscale ts2021 register: machine not authorized")
	}

	reqCopy := req
	reqCopy.AuthKey = "" // never retain auth key in memory after registration
	reqCopy.Endpoints = append([]netip.AddrPort(nil), req.Endpoints...)
	reqCopy.AdvertisedRoutes = normalizePrefixes(req.AdvertisedRoutes)

	c.mu.Lock()
	c.lastReg = reqCopy
	c.streamLastErr = nil
	c.streamAuthExpired = false
	c.streamConsecutiveErrs = 0
	c.netmap.selfExpired = false
	c.mu.Unlock()

	return c.startMapStreamAndWaitInitial(ctx, reqCopy)
}

type firstMapResult struct {
	snap *MapResponse
	err  error
}

func (c *TS2021ControlClient) startMapStreamAndWaitInitial(ctx context.Context, req RegisterRequest) (*MapResponse, error) {
	c.stopMapStream()

	streamCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	firstCh := make(chan firstMapResult, 1)

	c.mu.Lock()
	c.stream.gen++
	gen := c.stream.gen
	c.stream.cancel = cancel
	c.stream.done = done
	c.mu.Unlock()

	go c.runMapStream(streamCtx, done, gen, req, firstCh)

	select {
	case res := <-firstCh:
		if res.err != nil {
			c.stopMapStreamGen(gen)
			return nil, res.err
		}
		return res.snap, nil
	case <-ctx.Done():
		c.stopMapStreamGen(gen)
		return nil, ctx.Err()
	}
}

func (c *TS2021ControlClient) stopMapStreamGen(gen uint64) {
	c.mu.Lock()
	if c.stream.gen != gen {
		c.mu.Unlock()
		return
	}
	cancel := c.stream.cancel
	done := c.stream.done
	c.stream.cancel = nil
	c.stream.done = nil
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (c *TS2021ControlClient) stopMapStream() {
	c.mu.Lock()
	cancel := c.stream.cancel
	done := c.stream.done
	c.stream.cancel = nil
	c.stream.done = nil
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (c *TS2021ControlClient) stopMapStreamAndCloseConn() {
	c.mu.Lock()
	cancel := c.stream.cancel
	done := c.stream.done
	c.stream.cancel = nil
	c.stream.done = nil
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	// Close the active Noise/HTTP2 connection BEFORE waiting on done so any
	// wedged half-open TCP read aborts immediately.
	c.closeActiveConn()
	if done != nil {
		<-done
	}
}

func (c *TS2021ControlClient) buildMapRequest(req RegisterRequest, stream, omitPeers bool) (ts2021MapRequest, error) {
	nodePub, err := ParseKeyHex(req.PublicKeyHex)
	if err != nil {
		return ts2021MapRequest{}, err
	}
	c.mu.Lock()
	prefDERP := c.preferredDERP
	if prefDERP == 0 && len(c.netmap.derpRegions) > 0 {
		if home, ok := SelectHomeDERPRegion(c.netmap.derpRegions, 0); ok {
			prefDERP = home.RegionID
		}
	}
	c.mu.Unlock()

	hi := &ts2021Hostinfo{
		Hostname:    req.Hostname,
		OS:          "linux",
		IPNVersion:  "xpf-ts2021",
		RoutableIPs: normalizePrefixes(req.AdvertisedRoutes),
	}
	if prefDERP > 0 {
		hi.NetInfo = &ts2021NetInfo{PreferredDERP: int(prefDERP)}
	}
	mr := ts2021MapRequest{
		Version:   int(c.capVer),
		Compress:  "",
		KeepAlive: stream,
		NodeKey:   formatTypedKey("nodekey:", nodePub),
		Endpoints: append([]netip.AddrPort(nil), req.Endpoints...),
		Stream:    stream,
		OmitPeers: omitPeers,
		Hostinfo:  hi,
	}
	if req.DiscoKeyHex != "" {
		if dk, err := ParseKeyHex(req.DiscoKeyHex); err == nil {
			mr.DiscoKey = formatTypedKey("discokey:", dk)
		}
	}
	return mr, nil
}

func (c *TS2021ControlClient) runMapStream(
	streamCtx context.Context,
	done chan struct{},
	gen uint64,
	initialReq RegisterRequest,
	firstCh chan<- firstMapResult,
) {
	defer close(done)

	sentFirst := false
	backoff := c.reconnectBase
	if backoff <= 0 {
		backoff = defaultTS2021ReconnectBase
	}
	maxBackoff := c.reconnectMax
	if maxBackoff < backoff {
		maxBackoff = backoff
	}

	for {
		if streamCtx.Err() != nil {
			if !sentFirst {
				firstCh <- firstMapResult{err: streamCtx.Err()}
			}
			return
		}

		c.mu.RLock()
		curReq := c.lastReg
		if curReq.PublicKeyHex == "" {
			curReq = initialReq
		}
		c.mu.RUnlock()

		err := c.streamMapOnce(streamCtx, curReq, &sentFirst, firstCh, &backoff)
		if streamCtx.Err() != nil {
			if !sentFirst {
				firstCh <- firstMapResult{err: streamCtx.Err()}
			}
			return
		}
		if !sentFirst {
			// Initial map stream failed before receiving first map; surface immediately.
			sentFirst = true
			firstCh <- firstMapResult{err: err}
			return
		}
		if errors.Is(err, ErrControlAuthExpired) {
			// Terminal auth/key expiry (#19969): invalidate cached netmap,
			// surface error to Controller, wake update loop, and stop retrying
			// map streams until re-registration succeeds.
			c.mu.Lock()
			c.streamAuthExpired = true
			c.streamLastErr = err
			c.netmap.initialized = false
			cb := c.onMapUpdate
			c.mu.Unlock()
			if cb != nil {
				cb()
			}
			return
		}
		c.mu.Lock()
		c.streamConsecutiveErrs++
		c.streamLastErr = err
		cb := c.onMapUpdate
		notifyErr := c.streamConsecutiveErrs == maxTS2021SilentStreamErrors
		c.mu.Unlock()
		if notifyErr && cb != nil {
			cb()
		}

		c.reconnects.Add(1)
		timer := time.NewTimer(backoff)
		select {
		case <-streamCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}

		c.mu.RLock()
		stillCurrent := c.stream.gen == gen
		c.mu.RUnlock()
		if !stillCurrent {
			return
		}
	}
}

func (c *TS2021ControlClient) streamMapOnce(
	streamCtx context.Context,
	req RegisterRequest,
	sentFirst *bool,
	firstCh chan<- firstMapResult,
	backoff *time.Duration,
) error {
	mr, err := c.buildMapRequest(req, true, false)
	if err != nil {
		return err
	}
	body, err := json.Marshal(mr)
	if err != nil {
		return err
	}
	cc, err := c.ensureH2Conn(streamCtx)
	if err != nil {
		return err
	}
	hreq, err := http.NewRequestWithContext(streamCtx, http.MethodPost, "http://unused/machine/map", bytes.NewReader(body))
	if err != nil {
		return err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := cc.RoundTrip(hreq)
	if err != nil {
		c.dropH2Conn(cc)
		return fmt.Errorf("tailscale ts2021 /machine/map: %s", SanitizeError(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		drainAndCloseBody(resp.Body)
		if isTS2021AuthRejectedStatus(resp.StatusCode) {
			return fmt.Errorf("%w: /machine/map HTTP %d", ErrControlAuthExpired, resp.StatusCode)
		}
		return fmt.Errorf("tailscale ts2021 /machine/map HTTP %d", resp.StatusCode)
	}
	if mr.Hostinfo != nil && mr.Hostinfo.NetInfo != nil && mr.Hostinfo.NetInfo.PreferredDERP > 0 {
		c.mu.Lock()
		c.publishedDERP = uint16(mr.Hostinfo.NetInfo.PreferredDERP)
		c.mu.Unlock()
	}

	gotFrame := false
	for {
		frame, err := readTS2021MapFrame(resp.Body)
		if err != nil {
			c.dropH2Conn(cc)
			return err
		}
		if !gotFrame {
			gotFrame = true
			// Reset reconnect backoff only after receiving at least one valid frame.
			*backoff = c.reconnectBase
		}
		if frame.KeepAlive && frame.Node == nil && frame.DERPMap == nil &&
			frame.Peers == nil && len(frame.PeersChanged) == 0 &&
			len(frame.PeersRemoved) == 0 && len(frame.PeersChangedPatch) == 0 &&
			frame.PacketFilter == nil && frame.PacketFilters == nil {
			c.keepAlives.Add(1)
			c.mu.Lock()
			c.streamConsecutiveErrs = 0
			c.streamLastErr = nil
			c.mu.Unlock()
			continue
		}

		c.mu.Lock()
		changed := c.netmap.applyDelta(frame)
		selfExpired := c.netmap.selfExpired
		if !selfExpired {
			c.streamConsecutiveErrs = 0
			c.streamLastErr = nil
		}
		var snap *MapResponse
		if !*sentFirst && c.netmap.initialized && !selfExpired {
			snap = c.netmap.snapshot()
		}
		cb := c.onMapUpdate
		c.mu.Unlock()

		if selfExpired {
			c.dropH2Conn(cc)
			return fmt.Errorf("%w: self node key expired in map stream", ErrControlAuthExpired)
		}
		if snap != nil && !*sentFirst {
			*sentFirst = true
			firstCh <- firstMapResult{snap: snap}
		} else if changed && cb != nil {
			cb()
		}
	}
}

// FetchMap returns the latest merged netmap snapshot from the active streaming
// /machine/map session, or performs a one-shot non-streaming map fetch if no
// stream snapshot exists yet.
func (c *TS2021ControlClient) FetchMap(ctx context.Context, pubKeyHex string) (*MapResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	c.mu.RLock()
	if c.streamAuthExpired {
		err := c.streamLastErr
		c.mu.RUnlock()
		if err == nil {
			err = ErrControlAuthExpired
		}
		return nil, err
	}
	if c.streamConsecutiveErrs >= maxTS2021SilentStreamErrors && c.streamLastErr != nil {
		err := c.streamLastErr
		c.mu.RUnlock()
		return nil, err
	}
	if c.netmap.initialized {
		snap := c.netmap.snapshot()
		c.mu.RUnlock()
		return snap, nil
	}
	req := c.lastReg
	c.mu.RUnlock()

	if req.PublicKeyHex == "" {
		req.PublicKeyHex = pubKeyHex
	}
	return c.fetchMapOneShot(ctx, req, false)
}

func (c *TS2021ControlClient) fetchMapOneShot(ctx context.Context, req RegisterRequest, omitPeers bool) (*MapResponse, error) {
	mr, err := c.buildMapRequest(req, false, omitPeers)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(mr)
	if err != nil {
		return nil, err
	}
	cc, err := c.ensureH2Conn(ctx)
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unused/machine/map", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := cc.RoundTrip(hreq)
	if err != nil {
		if ctx.Err() == nil || !cc.CanTakeNewRequest() {
			c.dropH2Conn(cc)
		}
		return nil, fmt.Errorf("tailscale ts2021 /machine/map one-shot: %s", SanitizeError(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		drainAndCloseBody(resp.Body)
		if isTS2021AuthRejectedStatus(resp.StatusCode) {
			authErr := fmt.Errorf("%w: /machine/map HTTP %d", ErrControlAuthExpired, resp.StatusCode)
			c.mu.Lock()
			c.streamAuthExpired = true
			c.streamLastErr = authErr
			c.netmap.initialized = false
			c.mu.Unlock()
			return nil, authErr
		}
		return nil, fmt.Errorf("tailscale ts2021 /machine/map HTTP %d", resp.StatusCode)
	}
	sentDERP := uint16(0)
	if mr.Hostinfo != nil && mr.Hostinfo.NetInfo != nil && mr.Hostinfo.NetInfo.PreferredDERP > 0 {
		sentDERP = uint16(mr.Hostinfo.NetInfo.PreferredDERP)
	}
	frame, err := readTS2021MapFrame(resp.Body)
	if err != nil {
		// Some servers may return empty body for OmitPeers metadata updates.
		if omitPeers && errors.Is(err, io.EOF) {
			c.mu.Lock()
			if sentDERP > 0 {
				c.publishedDERP = sentDERP
			}
			snap := c.netmap.snapshot()
			c.mu.Unlock()
			return snap, nil
		}
		return nil, err
	}
	c.mu.Lock()
	if sentDERP > 0 {
		c.publishedDERP = sentDERP
	}
	c.netmap.applyDelta(frame)
	if c.netmap.selfExpired {
		authErr := fmt.Errorf("%w: node key expired in map response", ErrControlAuthExpired)
		c.streamAuthExpired = true
		c.streamLastErr = authErr
		c.netmap.initialized = false
		c.mu.Unlock()
		return nil, authErr
	}
	snap := c.netmap.snapshot()
	c.mu.Unlock()
	return snap, nil
}

// UpdateRoutes publishes updated Hostinfo.RoutableIPs to /machine/map without
// tearing down the active long-poll map stream.
func (c *TS2021ControlClient) UpdateRoutes(ctx context.Context, req RouteUpdateRequest) (*MapResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	c.mu.Lock()
	if c.lastReg.PublicKeyHex == "" {
		c.lastReg.PublicKeyHex = req.PublicKeyHex
	}
	c.lastReg.AdvertisedRoutes = normalizePrefixes(req.AdvertisedRoutes)
	regSnap := c.lastReg
	c.mu.Unlock()

	return c.fetchMapOneShot(ctx, regSnap, true)
}

// Deregister expires the node key on the control server (standard Tailscale
// logout: POST /machine/register with Expiry in the past) and stops streaming.
func (c *TS2021ControlClient) Deregister(ctx context.Context, pubKeyHex string) error {
	if c.initErr != nil {
		return c.initErr
	}
	c.stopMapStream()

	nodePub, err := ParseKeyHex(pubKeyHex)
	if err != nil {
		return fmt.Errorf("tailscale ts2021 deregister: invalid node key: %w", err)
	}
	past := time.Unix(1, 0).UTC()
	regWire := ts2021RegisterRequest{
		Version: int(c.capVer),
		NodeKey: formatTypedKey("nodekey:", nodePub),
		Expiry:  &past,
	}
	err = c.postJSON(ctx, "/machine/register", regWire, nil)
	c.closeActiveConn()
	return err
}

// CloseIdleConnections stops the streaming map goroutine and closes active
// Noise/HTTP2 and key-fetch connections cleanly while preserving MachineKey
// for subsequent re-promotion or standby cleanup retries.
func (c *TS2021ControlClient) CloseIdleConnections() {
	if c == nil {
		return
	}
	c.stopMapStreamAndCloseConn()
	c.mu.RLock()
	kc := c.keyClient
	c.mu.RUnlock()
	if kc != nil {
		kc.CloseIdleConnections()
	}
}

// Close permanently shuts down the client, closing active streams/connections
// and zeroizing the in-memory MachineKey.
func (c *TS2021ControlClient) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.closed = true
	cancel := c.pubCancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.CloseIdleConnections()
	c.pubWG.Wait()
	c.mu.Lock()
	c.machinePriv.Zero()
	c.mu.Unlock()
	return nil
}

// readTS2021MapFrame reads one 4-byte little-endian length-prefixed JSON
// MapResponse from a /machine/map stream.
func readTS2021MapFrame(r io.Reader) (*ts2021MapResponse, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	frameLen := binary.LittleEndian.Uint32(lenBuf[:])
	if frameLen == 0 || frameLen > maxTS2021MapFrameBytes {
		return nil, fmt.Errorf("tailscale ts2021: invalid map frame length %d", frameLen)
	}
	raw := make([]byte, frameLen)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	var resp ts2021MapResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("tailscale ts2021 map frame decode: %w", err)
	}
	return &resp, nil
}

// writeTS2021MapFrame writes one 4-byte little-endian length-prefixed JSON
// MapResponse frame (used by mock ts2021 servers and tests).
func writeTS2021MapFrame(w io.Writer, resp *ts2021MapResponse) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func ts2021NodeToPeerInfo(n *ts2021Node) PeerInfo {
	if n == nil {
		return PeerInfo{}
	}
	cleanEndpoints := make([]netip.AddrPort, 0, len(n.Endpoints))
	for _, ep := range n.Endpoints {
		if valid, ok := sanitizeEndpoint(ep); ok {
			cleanEndpoints = append(cleanEndpoints, valid)
		}
	}
	p := PeerInfo{
		NodeID:     n.ID,
		Endpoints:  cleanEndpoints,
		AllowedIPs: normalizePrefixes(n.AllowedIPs),
		Online:     true,
	}
	if n.Online != nil {
		p.Online = *n.Online
	}
	if n.LastSeen != nil {
		p.LastSeen = n.LastSeen.UTC()
	}
	if n.Hostinfo != nil && n.Hostinfo.Hostname != "" {
		p.Hostname = n.Hostinfo.Hostname
	} else if n.Name != "" {
		p.Hostname = strings.Split(strings.TrimSuffix(n.Name, "."), ".")[0]
	}
	if k, err := parseTypedKeyWithPrefix(n.Key, "nodekey:"); err == nil {
		p.PublicKeyHex = k.Hex()
	}
	if n.DiscoKey != "" {
		if k, err := parseTypedKeyWithPrefix(n.DiscoKey, "discokey:"); err == nil {
			p.DiscoKeyHex = k.Hex()
		}
	}
	for _, pfx := range n.Addresses {
		if pfx.IsValid() {
			p.TailnetIPs = append(p.TailnetIPs, pfx.Addr().Unmap())
		}
	}
	if len(p.Endpoints) > 0 {
		p.ActiveEndpoint = p.Endpoints[0]
	}
	if n.HomeDERP > 0 && n.HomeDERP <= 65535 {
		p.DERPRegion = uint16(n.HomeDERP)
	} else if n.DERP != "" {
		if ap, err := netip.ParseAddrPort(n.DERP); err == nil && ap.Port() > 0 {
			p.DERPRegion = ap.Port()
		}
	}
	// Approved routes ONLY: derive strictly from control-approved AllowedIPs
	// (never union self-reported Hostinfo.RoutableIPs, #19965).
	var routes []netip.Prefix
	for _, a := range p.AllowedIPs {
		if !TailnetV4.Contains(a.Addr()) && !TailnetV6.Contains(a.Addr()) {
			routes = append(routes, a)
		}
	}
	p.AdvertisedRoutes = normalizePrefixes(routes)
	return p
}

func isTailscaleControlHost(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return host == "controlplane.tailscale.com" || strings.HasSuffix(host, ".tailscale.com")
}
