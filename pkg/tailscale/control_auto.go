package tailscale

import (
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"sync"
)

// controlKeyConfigurator is optionally implemented by ControlClient
// implementations (e.g., TS2021ControlClient, AutoControlClient) to receive
// persistent MachineKey and NodeKey identity from Controller.
type controlKeyConfigurator interface {
	SetMachineKey(priv, pub Key)
	SetNodeKey(priv, pub Key)
}

// controlProtocolConfigurator is optionally implemented by AutoControlClient
// so Controller can apply config.TailscaleConfig.ControlProtocol.
type controlProtocolConfigurator interface {
	SetProtocol(proto string)
}

// mapUpdateRegistrar is optionally implemented by streaming ControlClients to
// wake Controller/Daemon immediately when a streamed MapResponse delta arrives.
type mapUpdateRegistrar interface {
	SetMapUpdateCallback(fn func())
}

// networkDERPIndicator is optionally implemented by ControlClient to report
// whether it uses real TLS/HTTP-Upgrade network DERP relays (ts2021 mode)
// rather than lab HTTP /api/v1/derp endpoints.
type networkDERPIndicator interface {
	UsesNetworkDERP() bool
}

// AutoControlClient automatically selects between standard Tailscale/Headscale
// ts2021 (Noise IK + HTTP/2) and the legacy lab HTTPControlClient
// (/api/v1/{register,map,routes}) based on explicit protocol mode or a
// capability probe of GET /key?v=<capver>.
type AutoControlClient struct {
	baseURL string
	opts    []TS2021Option

	mu            sync.Mutex
	protocol      string // "", "auto", "ts2021", "http"
	resolved      ControlClient
	httpConfirmed bool
	ts2021        *TS2021ControlClient
	httpLab       *HTTPControlClient

	machinePriv Key
	machinePub  Key
	nodePriv    Key
	nodePub     Key
	onMapUpdate func()
	tlsCfg      *tls.Config
}

// NewAutoControlClient constructs an auto-detecting ControlClient for loginServer.
func NewAutoControlClient(loginServer string, opts ...TS2021Option) *AutoControlClient {
	return NewAutoControlClientWithProtocol(loginServer, "auto", opts...)
}

// NewAutoControlClientWithProtocol constructs an AutoControlClient with an
// explicit protocol mode ("auto", "ts2021", or "http").
func NewAutoControlClientWithProtocol(loginServer, protocol string, opts ...TS2021Option) *AutoControlClient {
	c := &AutoControlClient{
		baseURL:  strings.TrimRight(strings.TrimSpace(loginServer), "/"),
		protocol: normalizeControlProtocol(protocol),
		opts:     append([]TS2021Option(nil), opts...),
	}
	return c
}

func normalizeControlProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "ts2021":
		return "ts2021"
	case "http", "lab":
		return "http"
	default:
		return "auto"
	}
}

// SetProtocol updates the desired protocol mode before resolution and stops any
// active ts2021 stream when switching away from ts2021.
func (c *AutoControlClient) SetProtocol(proto string) {
	if c == nil {
		return
	}
	norm := normalizeControlProtocol(proto)
	c.mu.Lock()
	var stopTS *TS2021ControlClient
	if c.protocol != norm {
		if norm == "http" && c.ts2021 != nil {
			stopTS = c.ts2021
		}
		c.protocol = norm
		c.resolved = nil
		c.httpConfirmed = false
	}
	c.mu.Unlock()
	if stopTS != nil {
		stopTS.CloseIdleConnections()
	}
}

// SetTLSConfig configures TLS parameters used for ts2021 key probes and upgrades.
func (c *AutoControlClient) SetTLSConfig(cfg *tls.Config) {
	if c == nil || cfg == nil {
		return
	}
	c.mu.Lock()
	c.tlsCfg = cfg.Clone()
	ts := c.ts2021
	c.mu.Unlock()
	if ts != nil {
		ts.SetTLSConfig(cfg)
	}
}

// SetMachineKey propagates persistent MachineKey identity into the ts2021 client.
func (c *AutoControlClient) SetMachineKey(priv, pub Key) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.machinePriv = priv
	c.machinePub = pub
	ts := c.ts2021
	c.mu.Unlock()
	if ts != nil {
		ts.SetMachineKey(priv, pub)
	}
}

// SetNodeKey propagates node key identity.
func (c *AutoControlClient) SetNodeKey(priv, pub Key) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.nodePriv = priv
	c.nodePub = pub
	c.mu.Unlock()
}

// SetMapUpdateCallback installs a callback invoked on streamed ts2021 map deltas.
func (c *AutoControlClient) SetMapUpdateCallback(fn func()) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.onMapUpdate = fn
	ts := c.ts2021
	c.mu.Unlock()
	if ts != nil {
		ts.SetMapUpdateCallback(fn)
	}
}

// ResolvedProtocol returns "ts2021", "http", or "" if not yet resolved.
func (c *AutoControlClient) ResolvedProtocol() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.resolved.(type) {
	case *TS2021ControlClient:
		return "ts2021"
	case *HTTPControlClient:
		return "http"
	default:
		return ""
	}
}

// UsesNetworkDERP reports whether the resolved control plane uses real network DERP.
func (c *AutoControlClient) UsesNetworkDERP() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.resolved.(*TS2021ControlClient); ok {
		return true
	}
	return c.protocol == "ts2021"
}

// DERPTransport returns the lab HTTP DERP transport when resolved to HTTPControlClient.
func (c *AutoControlClient) DERPTransport() DERPTransport {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	hc := c.httpLab
	res := c.resolved
	c.mu.Unlock()
	if resolvedHTTP, ok := res.(*HTTPControlClient); ok {
		return resolvedHTTP.DERPTransport()
	}
	if hc != nil {
		return hc.DERPTransport()
	}
	return nil
}

func (c *AutoControlClient) ensureTS2021Locked() *TS2021ControlClient {
	if c.ts2021 == nil {
		opts := append([]TS2021Option(nil), c.opts...)
		if c.tlsCfg != nil {
			opts = append(opts, WithTS2021TLSConfig(c.tlsCfg))
		}
		if !c.machinePriv.IsZero() && !c.machinePub.IsZero() {
			opts = append(opts, WithTS2021MachineKey(c.machinePriv, c.machinePub))
		}
		if c.onMapUpdate != nil {
			opts = append(opts, WithTS2021MapUpdateCallback(c.onMapUpdate))
		}
		c.ts2021 = NewTS2021ControlClient(c.baseURL, opts...)
	}
	return c.ts2021
}

func (c *AutoControlClient) ensureHTTPLocked() *HTTPControlClient {
	if c.httpLab == nil {
		c.httpLab = NewHTTPControlClient(c.baseURL)
	}
	return c.httpLab
}

func (c *AutoControlClient) resolve(ctx context.Context) (ControlClient, error) {
	c.mu.Lock()
	if c.resolved != nil {
		r := c.resolved
		c.mu.Unlock()
		return r, nil
	}
	proto := c.protocol
	if proto == "ts2021" || (proto == "auto" && (c.baseURL == "" || isTailscaleControlHost(c.baseURL))) {
		ts := c.ensureTS2021Locked()
		c.resolved = ts
		c.mu.Unlock()
		return ts, nil
	}
	if proto == "http" {
		hc := c.ensureHTTPLocked()
		c.resolved = hc
		c.mu.Unlock()
		return hc, nil
	}
	// Auto mode against a custom/local URL: probe GET /key?v=<capver> unlocked.
	ts := c.ensureTS2021Locked()
	c.mu.Unlock()

	_, status, err := ts.fetchServerKey(ctx)
	if err == nil {
		c.mu.Lock()
		if c.resolved == nil {
			c.resolved = ts
		}
		r := c.resolved
		c.mu.Unlock()
		return r, nil
	}
	if isHTTPProbeUnsupported(status) {
		c.mu.Lock()
		if c.resolved == nil {
			c.resolved = c.ensureHTTPLocked()
			c.httpConfirmed = false
		}
		r := c.resolved
		c.mu.Unlock()
		return r, nil
	}
	// Transient network/5xx error: do not mis-lock protocol so retries re-probe.
	return nil, err
}

func isHTTPProbeUnsupported(status int) bool {
	switch status {
	case http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusNotImplemented:
		return true
	default:
		return false
	}
}

func (c *AutoControlClient) Register(ctx context.Context, req RegisterRequest) (*MapResponse, error) {
	cli, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Register(ctx, req)
	if err != nil {
		// #20217: if auto-mode fell back to the legacy lab HTTP client after a
		// transient 404/405/501 on /key and lab registration fails before HTTP
		// was ever confirmed, clear the latch so the next retry re-probes /key.
		c.mu.Lock()
		if c.protocol == "auto" && c.resolved == c.httpLab && !c.httpConfirmed {
			c.resolved = nil
		}
		c.mu.Unlock()
		return nil, err
	}
	c.mu.Lock()
	if c.resolved == c.httpLab {
		c.httpConfirmed = true
	}
	c.mu.Unlock()
	return resp, nil
}

func (c *AutoControlClient) FetchMap(ctx context.Context, pubKeyHex string) (*MapResponse, error) {
	cli, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	return cli.FetchMap(ctx, pubKeyHex)
}

func (c *AutoControlClient) UpdateRoutes(ctx context.Context, req RouteUpdateRequest) (*MapResponse, error) {
	cli, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	return cli.UpdateRoutes(ctx, req)
}

func (c *AutoControlClient) Deregister(ctx context.Context, pubKeyHex string) error {
	cli, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	return cli.Deregister(ctx, pubKeyHex)
}

// CloseIdleConnections releases active streams and idle connections while
// preserving configured keys for re-promotion or standby cleanup retries.
func (c *AutoControlClient) CloseIdleConnections() {
	if c == nil {
		return
	}
	c.mu.Lock()
	ts := c.ts2021
	hc := c.httpLab
	c.mu.Unlock()
	if ts != nil {
		ts.CloseIdleConnections()
	}
	if hc != nil {
		hc.CloseIdleConnections()
	}
}

// Close permanently shuts down underlying clients and zeroizes retained keys.
func (c *AutoControlClient) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	ts := c.ts2021
	hc := c.httpLab
	c.machinePriv.Zero()
	c.nodePriv.Zero()
	c.mu.Unlock()
	if ts != nil {
		_ = ts.Close()
	}
	if hc != nil {
		hc.CloseIdleConnections()
	}
	return nil
}

// SetPreferredDERP propagates preferred home DERP region to the ts2021 client.
func (c *AutoControlClient) SetPreferredDERP(regionID uint16) {
	if c == nil {
		return
	}
	c.mu.Lock()
	ts := c.ts2021
	c.mu.Unlock()
	if ts != nil {
		ts.SetPreferredDERP(regionID)
	}
}
