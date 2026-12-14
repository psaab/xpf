package tailscale

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const (
	// maxAuthKeyFileBytes caps auth-key-file reads to prevent OOM on special files.
	maxAuthKeyFileBytes = 4096

	// maxIdentityFileBytes caps persisted node-identity.json reads.
	maxIdentityFileBytes = 16384

	// maxPendingSTUNProbes caps tracked in-flight STUN transaction IDs.
	maxPendingSTUNProbes = 256

	// stunProbeTTL bounds how long a pending STUN transaction ID stays valid.
	stunProbeTTL = 30 * time.Second

	// stopDeregisterTimeout bounds control-plane deregistration during shutdown.
	stopDeregisterTimeout = 3 * time.Second
)

// DataplaneClient is the userspace-dp control-socket seam satisfied directly
// by *userspace.Manager and *userspace.LegacyDataPlaneAdapter.
type DataplaneClient interface {
	TailscaleClaim(req dpuserspace.TailscaleClaimRequest) (*dpuserspace.TailscaleStatusWire, error)
	TailscaleSyncPeers(req dpuserspace.TailscalePeerSyncRequest) (*dpuserspace.TailscaleStatusWire, error)
	TailscaleDrainPunt(max uint32) ([]dpuserspace.TailscalePuntPacketWire, *dpuserspace.TailscaleStatusWire, error)
	TailscaleStatus() (*dpuserspace.TailscaleStatusWire, error)
}

// RouteManager installs or withdraws Tailscale tunnel routes into the router RIB/FIB.
type RouteManager interface {
	SyncTailscaleRoutes(iface, routingInstance string, prefixes []netip.Prefix) error
}

// PolicyChecker evaluates zone security policy and exit-node SNAT eligibility
// for packets traversing the native Tailscale interface.
type PolicyChecker interface {
	AllowZoneTransit(fromZone, toZone string, src, dst netip.Addr) bool
}

// DiscoSender sends outbound authenticated DISCO control frames (e.g. pongs).
type DiscoSender func(to netip.AddrPort, payload []byte) error

// Controller manages native Tailscale node coordination, HA standby gating,
// peer WireGuard config sync into xpf-userspace-dp's #19592 lock-free WgEngine
// (for real Noise IK session negotiation), subnet-router route advertisement
// and acceptance, authenticated DISCO/STUN punt processing, and DERP fallback (#19578).
type Controller struct {
	// opMu serializes mutating control/reconcile operations (which perform
	// network/IPC/file I/O unlocked), while mu protects only short in-memory
	// snapshots so Status() and EvaluateForwarding() NEVER block on I/O.
	opMu sync.Mutex
	mu   sync.Mutex

	cfg              *config.TailscaleConfig
	dp               DataplaneClient
	routes           RouteManager
	policy           PolicyChecker
	control          ControlClient
	controlServerURL string
	derp             *DERPRelay
	controlNewFn func(loginServer string) ControlClient
	discoSendFn  DiscoSender
	nowFn        func() time.Time

	nodePriv  Key
	nodePub   Key
	discoPriv Key
	discoPub  Key

	registered      bool
	dataplaneActive bool
	haActive        bool
	lastAuthKeyHash [32]byte
	pendingSTUN     map[[12]byte]time.Time
	reflexiveAddr   netip.AddrPort

	selfIPs        []netip.Addr
	peers          []PeerInfo
	acceptedRoutes []netip.Prefix
	advertised     []netip.Prefix
	lastDPStatus   *dpuserspace.TailscaleStatusWire
	lastErr        string
	discoResponses uint64
	derpFallbacks  uint64
}

// ControllerOption customizes a Controller (for tests or custom control clients).
type ControllerOption func(*Controller)

func WithDataplane(dp DataplaneClient) ControllerOption {
	return func(c *Controller) { c.dp = dp }
}

func WithRouteManager(rm RouteManager) ControllerOption {
	return func(c *Controller) { c.routes = rm }
}

func WithPolicyChecker(pc PolicyChecker) ControllerOption {
	return func(c *Controller) { c.policy = pc }
}

func WithControlFactory(fn func(loginServer string) ControlClient) ControllerOption {
	return func(c *Controller) { c.controlNewFn = fn }
}

func WithDERPRelay(r *DERPRelay) ControllerOption {
	return func(c *Controller) { c.derp = r }
}

func WithDiscoSender(fn DiscoSender) ControllerOption {
	return func(c *Controller) { c.discoSendFn = fn }
}

// NewController constructs a native Tailscale controller.
func NewController(opts ...ControllerOption) *Controller {
	c := &Controller{
		nowFn:       time.Now,
		pendingSTUN: make(map[[12]byte]time.Time),
		controlNewFn: func(loginServer string) ControlClient {
			return NewHTTPControlClient(loginServer)
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// SetDataplane binds or replaces the userspace dataplane client.
func (c *Controller) SetDataplane(dp DataplaneClient) {
	c.mu.Lock()
	c.dp = dp
	c.mu.Unlock()
}

// SetRouteManager binds or replaces the route manager.
func (c *Controller) SetRouteManager(rm RouteManager) {
	c.mu.Lock()
	c.routes = rm
	c.mu.Unlock()
}

// SetPolicyChecker binds or replaces the zone policy checker.
func (c *Controller) SetPolicyChecker(pc PolicyChecker) {
	c.mu.Lock()
	c.policy = pc
	c.mu.Unlock()
}

// IdentityKeys returns the node and DISCO public keys (zero if identity not yet initialized).
func (c *Controller) IdentityKeys() (nodePub Key, discoPub Key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nodePub, c.discoPub
}

// NewSTUNProbe mints a crypto/rand STUN transaction ID, records it in the
// controller's pending table, and returns the 20-byte RFC 5389 Binding Request.
func (c *Controller) NewSTUNProbe() ([12]byte, []byte, error) {
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return txID, nil, err
	}
	now := c.nowFn()
	c.mu.Lock()
	for id, ts := range c.pendingSTUN {
		if now.Sub(ts) > stunProbeTTL {
			delete(c.pendingSTUN, id)
		}
	}
	if len(c.pendingSTUN) >= maxPendingSTUNProbes {
		// Evict oldest pending txID.
		var oldest [12]byte
		var oldestTS time.Time
		first := true
		for id, ts := range c.pendingSTUN {
			if first || ts.Before(oldestTS) {
				oldest, oldestTS, first = id, ts, false
			}
		}
		if !first {
			delete(c.pendingSTUN, oldest)
		}
	}
	c.pendingSTUN[txID] = now
	c.mu.Unlock()
	return txID, BuildSTUNBindingRequest(txID), nil
}

// ReflexiveEndpoint returns the most recent verified STUN reflexive address.
func (c *Controller) ReflexiveEndpoint() netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reflexiveAddr
}

// Reconcile aligns the live Tailscale node, AF_XDP UDP claim, peer WireGuard
// session keys, and subnet routes with cfg and haActive.
//
// HA standby gating:
//   - When haActive is false, the controller MUST NOT touch state-dir, MUST NOT
//     register/double-login with control, MUST NOT advertise active routes, and
//     MUST clear peers + mark the dataplane standby (`ha_active=false`).
//   - When haActive is true, registration MUST succeed BEFORE claiming active
//     AF_XDP forwarding (`HAActive: true`).
func (c *Controller) Reconcile(ctx context.Context, cfg *config.TailscaleConfig, haActive bool) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if cfg == nil {
		return c.stopOp(ctx)
	}
	nextCfg := cloneTailscaleConfig(cfg)

	c.mu.Lock()
	prevCfg := cloneTailscaleConfig(c.cfg)
	dp := c.dp
	routes := c.routes
	ctrl := c.control
	ctrlURL := c.controlServerURL
	wasRegistered := c.registered
	wasDPActive := c.dataplaneActive
	prevAuthKeyHash := c.lastAuthKeyHash
	prevAdvertised := append([]netip.Prefix(nil), c.advertised...)
	nodePriv, nodePub := c.nodePriv, c.nodePub
	discoPriv, discoPub := c.discoPriv, c.discoPub
	controlNewFn := c.controlNewFn
	c.cfg = nextCfg
	c.haActive = haActive
	c.lastErr = ""
	c.mu.Unlock()

	// HA STANDBY GATE: never write state-dir, register, or advertise routes from standby!
	if !haActive {
		var demoteErrs []string
		if wasRegistered && ctrl != nil && !nodePub.IsZero() {
			if len(prevAdvertised) > 0 {
				if _, err := ctrl.UpdateRoutes(ctx, RouteUpdateRequest{
					PublicKeyHex:     nodePub.Hex(),
					AdvertisedRoutes: nil,
				}); err != nil {
					demoteErrs = append(demoteErrs, fmt.Sprintf("withdraw routes: %s", SanitizeError(err.Error())))
				}
			}
			if nextCfg.Ephemeral {
				dctx, dcancel := boundedContext(ctx, stopDeregisterTimeout)
				err := ctrl.Deregister(dctx, nodePub.Hex())
				dcancel()
				if err != nil {
					demoteErrs = append(demoteErrs, fmt.Sprintf("deregister: %s", SanitizeError(err.Error())))
				}
			}
		}
		var dpStatus *dpuserspace.TailscaleStatusWire
		if dp != nil && (wasDPActive || !nodePriv.IsZero()) {
			// Clear active peer sessions on demotion and fence dataplane standby.
			if _, err := dp.TailscaleSyncPeers(dpuserspace.TailscalePeerSyncRequest{
				Interface: nextCfg.Interface,
				Peers:     nil,
			}); err != nil {
				demoteErrs = append(demoteErrs, fmt.Sprintf("clear dataplane peers: %s", SanitizeError(err.Error())))
			}
			if !nodePriv.IsZero() {
				claimReq := buildClaimRequest(nextCfg, false, nodePriv)
				st, err := dp.TailscaleClaim(claimReq)
				if err != nil {
					demoteErrs = append(demoteErrs, fmt.Sprintf("standby claim: %s", SanitizeError(err.Error())))
				} else {
					dpStatus = st
				}
			}
		}
		if routes != nil {
			if err := routes.SyncTailscaleRoutes(nextCfg.Interface, nextCfg.RoutingInstance, nil); err != nil {
				demoteErrs = append(demoteErrs, fmt.Sprintf("withdraw local routes: %s", SanitizeError(err.Error())))
			}
		}
		c.mu.Lock()
		c.registered = false
		c.dataplaneActive = false
		c.advertised = nil
		c.acceptedRoutes = nil
		c.selfIPs = nil
		c.peers = nil
		clear(c.lastAuthKeyHash[:])
		if dpStatus != nil {
			c.lastDPStatus = dpStatus
		}
		if len(demoteErrs) > 0 {
			c.lastErr = SanitizeError(strings.Join(demoteErrs, "; "))
		}
		c.mu.Unlock()
		return nil
	}

	// Active node: load or create identity (hardened against symlinks/corruption).
	if nodePriv.IsZero() || discoPriv.IsZero() {
		np, npub, dpKey, dpub, err := loadOrCreateIdentity(nextCfg)
		if err != nil {
			c.recordError(err)
			return err
		}
		nodePriv, nodePub = np, npub
		discoPriv, discoPub = dpKey, dpub
		c.mu.Lock()
		c.nodePriv, c.nodePub = nodePriv, nodePub
		c.discoPriv, c.discoPub = discoPriv, discoPub
		c.mu.Unlock()
	}

	// Active node: initialize control client if login-server changed or unset.
	// Compare against controlServerURL independently of prevCfg so a Stop/re-enable
	// cycle onto a different server can never reuse the previous client (#19613).
	needReregister := !wasRegistered || prevCfg == nil || registrationConfigChanged(prevCfg, nextCfg)
	if ctrl == nil || ctrlURL != nextCfg.LoginServer {
		ctrl = controlNewFn(nextCfg.LoginServer)
		needReregister = true
		c.mu.Lock()
		c.control = ctrl
		c.controlServerURL = nextCfg.LoginServer
		c.registered = false
		c.mu.Unlock()
	}

	authKey, err := resolveAuthKey(nextCfg)
	if err != nil {
		c.recordError(err)
		return err
	}
	authKeyHash := sha256.Sum256([]byte(authKey))
	if wasRegistered && authKeyHash != prevAuthKeyHash {
		needReregister = true
	}

	advertised := nextCfg.EffectiveAdvertisePrefixes()
	endpoints := configuredEndpoints(nextCfg)

	var mapResp *MapResponse
	if needReregister {
		mapResp, err = ctrl.Register(ctx, RegisterRequest{
			Hostname:         nextCfg.Hostname,
			PublicKeyHex:     nodePub.Hex(),
			DiscoKeyHex:      discoPub.Hex(),
			AuthKey:          authKey,
			Ephemeral:        nextCfg.Ephemeral,
			Endpoints:        endpoints,
			AdvertisedRoutes: advertised,
		})
		if err != nil {
			c.recordError(err)
			return fmt.Errorf("tailscale register: %w", err)
		}
	} else {
		mapResp, err = ctrl.UpdateRoutes(ctx, RouteUpdateRequest{
			PublicKeyHex:     nodePub.Hex(),
			AdvertisedRoutes: advertised,
		})
		if err != nil {
			c.recordError(err)
			return fmt.Errorf("tailscale update routes: %w", err)
		}
	}

	// Registration succeeded: NOW claim active AF_XDP fast path (never before auth!).
	var dpStatus *dpuserspace.TailscaleStatusWire
	if dp != nil {
		claimReq := buildClaimRequest(nextCfg, true, nodePriv)
		st, err := dp.TailscaleClaim(claimReq)
		if err != nil {
			c.recordError(err)
			return fmt.Errorf("tailscale dataplane claim: %w", err)
		}
		dpStatus = st
	}

	c.mu.Lock()
	c.registered = true
	c.dataplaneActive = dp != nil
	c.lastAuthKeyHash = authKeyHash
	c.advertised = advertised
	if dpStatus != nil {
		c.lastDPStatus = dpStatus
	}
	c.mu.Unlock()

	return c.applyMapOp(nextCfg, mapResp)
}

// SyncMap polls the control plane for peer/route updates and syncs them into
// userspace-dp's WireGuard engine (which handles Noise IK handshakes and rekeys).
func (c *Controller) SyncMap(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	cfg := cloneTailscaleConfig(c.cfg)
	haActive := c.haActive
	registered := c.registered
	ctrl := c.control
	nodePub := c.nodePub
	c.mu.Unlock()

	if cfg == nil || !haActive || !registered || ctrl == nil || nodePub.IsZero() {
		return nil
	}
	mapResp, err := ctrl.FetchMap(ctx, nodePub.Hex())
	if err != nil {
		c.recordError(err)
		return err
	}
	return c.applyMapOp(cfg, mapResp)
}

// DrainAndProcessPunts drains punted DISCO/STUN/handshake frames from userspace-dp,
// authenticates DISCO packets with full XChaCha20-Poly1305 AEAD before updating
// peer endpoints + pushing to userspace-dp + replying with DISCO pong, and
// verifies STUN responses against pending crypto/rand transaction IDs.
func (c *Controller) DrainAndProcessPunts(max uint32) (int, error) {
	c.mu.Lock()
	dp := c.dp
	haActive := c.haActive
	cfg := cloneTailscaleConfig(c.cfg)
	discoPriv := c.discoPriv
	discoPub := c.discoPub
	discoSendFn := c.discoSendFn
	c.mu.Unlock()

	if dp == nil || cfg == nil || !haActive {
		return 0, nil
	}
	punted, st, err := dp.TailscaleDrainPunt(max)
	if err != nil {
		return 0, err
	}
	if st != nil {
		c.mu.Lock()
		c.lastDPStatus = st
		c.mu.Unlock()
	}

	processed := 0
	endpointsUpdated := false
	for _, pkt := range punted {
		raw, err := hex.DecodeString(pkt.PayloadHex)
		if err != nil {
			continue
		}
		srcIP, err := netip.ParseAddr(pkt.SrcIP)
		if err != nil {
			continue
		}
		from := netip.AddrPortFrom(srcIP, pkt.SrcPort)
		switch pkt.Kind {
		case "disco":
			updated, pong := c.processAuthenticatedDisco(from, raw, discoPriv, discoPub)
			if updated {
				endpointsUpdated = true
			}
			if len(pong) > 0 && discoSendFn != nil {
				_ = discoSendFn(from, pong)
			}
		case "stun":
			if txID, mapped, ok := ParseSTUNBindingResponse(raw); ok && mapped.IsValid() {
				c.acceptVerifiedSTUN(txID, mapped)
			}
		}
		processed++
	}

	// Push any authenticated DISCO endpoint roaming updates straight into userspace-dp!
	if endpointsUpdated {
		c.opMu.Lock()
		c.mu.Lock()
		curCfg := cloneTailscaleConfig(c.cfg)
		curActive := c.haActive
		peers := append([]PeerInfo(nil), c.peers...)
		selfIPs := append([]netip.Addr(nil), c.selfIPs...)
		c.mu.Unlock()
		if curCfg != nil && curActive {
			_ = c.applyMapOp(curCfg, &MapResponse{
				Self:  PeerInfo{TailnetIPs: selfIPs},
				Peers: peers,
			})
		}
		c.opMu.Unlock()
	}
	return processed, nil
}

// EvaluateForwarding checks zone security policy and whether exit-node SNAT
// applies to an inner packet arriving from a Tailscale peer destined to dst.
func (c *Controller) EvaluateForwarding(src, dst netip.Addr, egressZone string) (permitted bool, exitNodeSNAT bool) {
	c.mu.Lock()
	cfg := cloneTailscaleConfig(c.cfg)
	policy := c.policy
	haActive := c.haActive
	c.mu.Unlock()

	if cfg == nil || !haActive {
		return false, false
	}
	if policy != nil && !policy.AllowZoneTransit(cfg.Zone, egressZone, src, dst) {
		return false, false
	}
	if cfg.AdvertiseExitNode && !TailnetV4.Contains(dst) && !TailnetV6.Contains(dst) {
		inAdvertisedSubnet := false
		for _, r := range cfg.AdvertiseRoutes {
			if p, err := netip.ParsePrefix(r); err == nil && p.Contains(dst) {
				inAdvertisedSubnet = true
				break
			}
		}
		if !inAdvertisedSubnet {
			exitNodeSNAT = true
		}
	}
	return true, exitNodeSNAT
}

// RelayViaDERP sends a payload to peerPubHex through the configured DERP relay
// fallback when direct UDP connectivity is unavailable. Refused on HA standby.
func (c *Controller) RelayViaDERP(peerPubHex string, payload []byte) error {
	c.mu.Lock()
	derp := c.derp
	haActive := c.haActive
	selfPub := c.nodePub.Hex()
	c.mu.Unlock()
	if !haActive {
		return errors.New("tailscale: DERP relay refused on HA standby")
	}
	if derp == nil {
		return errors.New("tailscale: no DERP relay configured")
	}
	err := derp.Send(selfPub, peerPubHex, payload)
	if err == nil {
		c.mu.Lock()
		c.derpFallbacks++
		c.mu.Unlock()
	}
	return err
}

// Stop shuts down the Tailscale controller, releases the AF_XDP UDP claim,
// deregisters ephemeral nodes with a bounded context, and zeroizes key material.
func (c *Controller) Stop(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.stopOp(ctx)
}

func (c *Controller) stopOp(ctx context.Context) error {
	c.mu.Lock()
	cfg := cloneTailscaleConfig(c.cfg)
	ctrl := c.control
	dp := c.dp
	routes := c.routes
	registered := c.registered
	nodePub := c.nodePub
	c.mu.Unlock()

	if registered && ctrl != nil && cfg != nil && cfg.Ephemeral && !nodePub.IsZero() {
		dctx, dcancel := boundedContext(ctx, stopDeregisterTimeout)
		_ = ctrl.Deregister(dctx, nodePub.Hex())
		dcancel()
	}
	if dp != nil && cfg != nil {
		_, _ = dp.TailscaleClaim(dpuserspace.TailscaleClaimRequest{
			Interface: cfg.Interface,
			Release:   true,
		})
	}
	if routes != nil && cfg != nil {
		_ = routes.SyncTailscaleRoutes(cfg.Interface, cfg.RoutingInstance, nil)
	}

	c.mu.Lock()
	c.registered = false
	c.dataplaneActive = false
	c.haActive = false
	c.cfg = nil
	c.control = nil
	c.controlServerURL = ""
	c.peers = nil
	c.selfIPs = nil
	c.advertised = nil
	c.acceptedRoutes = nil
	c.lastDPStatus = nil
	c.reflexiveAddr = netip.AddrPort{}
	c.nodePriv.Zero()
	c.discoPriv.Zero()
	c.nodePub.Zero()
	c.discoPub.Zero()
	clear(c.lastAuthKeyHash[:])
	clear(c.pendingSTUN)
	c.mu.Unlock()
	return nil
}

// Status returns the merged control-plane + AF_XDP dataplane status snapshot.
// Never holds c.mu across dataplane IPC.
func (c *Controller) Status() Status {
	c.mu.Lock()
	cfg := cloneTailscaleConfig(c.cfg)
	dp := c.dp
	registered := c.registered
	haActive := c.haActive
	pubHex := ""
	if !c.nodePub.IsZero() {
		pubHex = c.nodePub.Hex()
	}
	selfIPs := append([]netip.Addr(nil), c.selfIPs...)
	peers := append([]PeerInfo(nil), c.peers...)
	advertised := append([]netip.Prefix(nil), c.advertised...)
	accepted := append([]netip.Prefix(nil), c.acceptedRoutes...)
	lastErr := c.lastErr
	dpStatus := c.lastDPStatus
	c.mu.Unlock()

	if cfg == nil {
		return Status{Enabled: false, State: "unconfigured"}
	}
	if dp != nil {
		if live, err := dp.TailscaleStatus(); err == nil && live != nil {
			dpStatus = live
		}
	}

	state := "stopped"
	if !haActive {
		state = "standby"
	} else if registered {
		state = "running"
	}

	dpPeers := make(map[string]dpuserspace.TailscalePeerStatusWire)
	if dpStatus != nil {
		for _, p := range dpStatus.Peers {
			dpPeers[p.PublicKeyHex] = p
		}
	}

	st := Status{
		Enabled:             true,
		State:               state,
		Interface:           cfg.Interface,
		Hostname:            cfg.Hostname,
		LoginServer:         config.RedactURL(cfg.LoginServer),
		PublicKeyHex:        pubHex,
		ListenPort:          uint16(cfg.ListenPort),
		Zone:                cfg.Zone,
		RoutingInstance:     cfg.RoutingInstance,
		HARGID:              cfg.RedundancyGroup,
		HAActive:            haActive,
		NoTransportChecksum: cfg.NoTransportChecksum,
		AdvertiseExitNode:   cfg.AdvertiseExitNode,
		AcceptRoutes:        cfg.AcceptRoutes,
		DERPBulkShed:        true,
		LastError:           SanitizeError(lastErr),
	}
	for _, ip := range selfIPs {
		st.TailnetIPs = append(st.TailnetIPs, ip.String())
	}
	for _, p := range advertised {
		st.AdvertisedRoutes = append(st.AdvertisedRoutes, p.String())
	}
	for _, p := range accepted {
		st.AcceptedRoutes = append(st.AcceptedRoutes, p.String())
	}
	if dpStatus != nil {
		st.DataplaneClaimed = dpStatus.Claimed
		st.DERPBulkShed = dpStatus.DERPBulkShed
		st.FastPathRxPackets = dpStatus.WgFastPathRxPackets
		st.FastPathRxBytes = dpStatus.WgFastPathRxBytes
		st.FastPathTxPackets = dpStatus.WgFastPathTxPackets
		st.FastPathTxBytes = dpStatus.WgFastPathTxBytes
		st.FastPathDrops = dpStatus.WgFastPathDrops
		st.DiscoAdmitted = dpStatus.DiscoAdmitted
		st.DiscoEvictions = dpStatus.DiscoEvictions
		st.StunPunted = dpStatus.StunPunted
		st.HandshakePunted = dpStatus.HandshakePunted
		st.DERPShed = dpStatus.DERPShed
		st.PuntQueueDepth = dpStatus.PuntQueueDepth
		st.PuntQueueDrops = dpStatus.PuntQueueDrops
		st.HAStandbyDrops = dpStatus.HAStandbyDrops
	}

	for _, p := range peers {
		ps := PeerStatus{
			Hostname:     p.Hostname,
			PublicKeyHex: p.PublicKeyHex,
			DERPRegion:   p.DERPRegion,
			Online:       p.Online,
		}
		for _, ip := range p.TailnetIPs {
			ps.TailnetIPs = append(ps.TailnetIPs, ip.String())
		}
		for _, a := range p.AllowedIPs {
			ps.AllowedIPs = append(ps.AllowedIPs, a.String())
		}
		if p.ActiveEndpoint.IsValid() {
			ps.Endpoint = p.ActiveEndpoint.String()
			ps.Direct = p.Online
		} else if len(p.Endpoints) > 0 {
			ps.Endpoint = p.Endpoints[0].String()
			ps.Direct = p.Online
		}
		if dpP, ok := dpPeers[p.PublicKeyHex]; ok {
			ps.HasSession = dpP.HasSession
			ps.RxPackets = dpP.RxPackets
			ps.TxPackets = dpP.TxPackets
		}
		if !ps.Online {
			st.OfflinePeers++
		} else if ps.Direct {
			st.DirectPeers++
		} else {
			st.DERPPeers++
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}

func (c *Controller) applyMapOp(cfg *config.TailscaleConfig, m *MapResponse) error {
	if m == nil {
		return nil
	}
	accepted := computeAcceptedRoutes(cfg, m.Peers)

	c.mu.Lock()
	dp := c.dp
	routes := c.routes

	// Preserve any authenticated DISCO-learned active endpoints across map refreshes.
	prevActive := make(map[string]netip.AddrPort, len(c.peers))
	for _, old := range c.peers {
		if old.ActiveEndpoint.IsValid() {
			prevActive[old.PublicKeyHex] = old.ActiveEndpoint
		}
	}
	mergedPeers := make([]PeerInfo, len(m.Peers))
	copy(mergedPeers, m.Peers)
	for i := range mergedPeers {
		if !mergedPeers[i].ActiveEndpoint.IsValid() {
			if ep, ok := prevActive[mergedPeers[i].PublicKeyHex]; ok {
				mergedPeers[i].ActiveEndpoint = ep
			}
		}
	}

	// Sync peers with PublicKey, Endpoint, AllowedIPs, and DERPRegion only
	// (leaving raw symmetric key fields empty) so xpf-userspace-dp's WgEngine
	// negotiates real WireGuard Noise IK handshakes with each remote peer.
	wirePeers := make([]dpuserspace.TailscalePeerWire, 0, len(mergedPeers))
	for _, p := range mergedPeers {
		if _, err := ParseKeyHex(p.PublicKeyHex); err != nil {
			continue
		}
		ep := ""
		if p.ActiveEndpoint.IsValid() {
			ep = p.ActiveEndpoint.String()
		} else if len(p.Endpoints) > 0 {
			ep = p.Endpoints[0].String()
		}
		allowed := make([]string, 0, len(p.AllowedIPs))
		for _, a := range p.AllowedIPs {
			allowed = append(allowed, a.String())
		}
		wirePeers = append(wirePeers, dpuserspace.TailscalePeerWire{
			PublicKeyHex: p.PublicKeyHex,
			Endpoint:     ep,
			AllowedIPs:   allowed,
			DERPRegion:   p.DERPRegion,
		})
	}

	c.selfIPs = append([]netip.Addr(nil), m.Self.TailnetIPs...)
	c.peers = mergedPeers
	c.acceptedRoutes = accepted
	c.mu.Unlock()

	if routes != nil {
		tableRoutes := make([]netip.Prefix, 0, 2+len(accepted))
		tableRoutes = append(tableRoutes, TailnetV4, TailnetV6)
		tableRoutes = append(tableRoutes, accepted...)
		if err := routes.SyncTailscaleRoutes(cfg.Interface, cfg.RoutingInstance, tableRoutes); err != nil {
			c.recordError(err)
			return err
		}
	}

	if dp != nil {
		st, err := dp.TailscaleSyncPeers(dpuserspace.TailscalePeerSyncRequest{
			Interface: cfg.Interface,
			Peers:     wirePeers,
		})
		if err != nil {
			c.recordError(err)
			return fmt.Errorf("tailscale sync peers: %w", err)
		}
		c.mu.Lock()
		c.lastDPStatus = st
		c.mu.Unlock()
	}
	return nil
}

// processAuthenticatedDisco verifies an inbound DISCO packet with full
// XChaCha20-Poly1305 AEAD authentication using the peer's registered DISCO key
// before updating ActiveEndpoint or building an authenticated DISCO pong.
func (c *Controller) processAuthenticatedDisco(from netip.AddrPort, raw []byte, localDiscoPriv, localDiscoPub Key) (updated bool, pong []byte) {
	if !IsDisco(raw) || len(raw) < len(DiscoMagic)+32 || localDiscoPriv.IsZero() {
		return false, nil
	}
	var sender Key
	copy(sender[:], raw[len(DiscoMagic):len(DiscoMagic)+32])
	senderHex := sender.Hex()

	c.mu.Lock()
	peerIdx := -1
	var peerDiscoPub Key
	for i := range c.peers {
		if c.peers[i].DiscoKeyHex != "" && c.peers[i].DiscoKeyHex == senderHex {
			k, err := ParseKeyHex(c.peers[i].DiscoKeyHex)
			if err == nil && !k.IsZero() {
				peerIdx = i
				peerDiscoPub = k
				break
			}
		}
	}
	c.mu.Unlock()

	if peerIdx < 0 {
		return false, nil
	}

	// Derive X25519 ECDH shared secret and verify full XChaCha20-Poly1305 AEAD tag!
	shared, err := DeriveSharedSecret(localDiscoPriv, peerDiscoPub)
	if err != nil {
		return false, nil
	}
	defer shared.Zero()

	pkt, err := UnmarshalDiscoPacket(raw, shared)
	if err != nil || pkt.SenderKey != peerDiscoPub {
		// Unauthenticated / forged DISCO frame -> reject without touching peer state.
		return false, nil
	}

	c.mu.Lock()
	for i := range c.peers {
		if c.peers[i].DiscoKeyHex == senderHex {
			if c.peers[i].ActiveEndpoint != from {
				c.peers[i].ActiveEndpoint = from
				updated = true
			}
			c.peers[i].LastSeen = c.nowFn().UTC()
			c.discoResponses++
			break
		}
	}
	c.mu.Unlock()

	if pkt.Type == DiscoMsgPing || pkt.Type == DiscoMsgCallMeMaybe {
		if p, err := MarshalDiscoPacket(localDiscoPub, shared, DiscoMsgPong, pkt.TxID, from); err == nil {
			pong = p
		}
	}
	return updated, pong
}

func (c *Controller) acceptVerifiedSTUN(txID [12]byte, mapped netip.AddrPort) {
	now := c.nowFn()
	c.mu.Lock()
	ts, ok := c.pendingSTUN[txID]
	if ok {
		delete(c.pendingSTUN, txID)
		if now.Sub(ts) <= stunProbeTTL {
			c.reflexiveAddr = mapped
		}
	}
	c.mu.Unlock()
}

func (c *Controller) recordError(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	c.lastErr = SanitizeError(err.Error())
	c.mu.Unlock()
}

func buildClaimRequest(cfg *config.TailscaleConfig, haActive bool, nodePriv Key) dpuserspace.TailscaleClaimRequest {
	logicalIfindex := int32(0)
	if cfg.Interface != "" {
		if iface, err := net.InterfaceByName(cfg.Interface); err == nil && iface != nil && iface.Index > 0 {
			logicalIfindex = int32(iface.Index)
		}
	}
	return dpuserspace.TailscaleClaimRequest{
		Interface:                cfg.Interface,
		ListenPort:               uint16(cfg.ListenPort),
		TransportAddr:            cfg.TransportAddress,
		TransportAddr6:           cfg.TransportAddress6,
		Zone:                     cfg.Zone,
		RoutingInstance:          cfg.RoutingInstance,
		NoTransportChecksum:      cfg.NoTransportChecksum,
		HARGID:                   int32(cfg.RedundancyGroup),
		HAActive:                 haActive,
		DERPBulkShed:             true,
		PuntQueueCapacity:        1024,
		LogicalIfindex:           logicalIfindex,
		TailscaleLocalPrivkeyHex: nodePriv.Hex(),
	}
}

func registrationConfigChanged(prev, next *config.TailscaleConfig) bool {
	if prev == nil || next == nil {
		return true
	}
	return prev.LoginServer != next.LoginServer ||
		prev.Hostname != next.Hostname ||
		prev.ListenPort != next.ListenPort ||
		prev.TransportAddress != next.TransportAddress ||
		prev.TransportAddress6 != next.TransportAddress6 ||
		prev.Ephemeral != next.Ephemeral ||
		prev.AuthKeyFile != next.AuthKeyFile ||
		prev.AuthKey.Reveal() != next.AuthKey.Reveal()
}

func boundedContext(ctx context.Context, maxDur time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil || ctx.Err() != nil {
		return context.WithTimeout(context.Background(), maxDur)
	}
	return context.WithTimeout(ctx, maxDur)
}

type persistedIdentity struct {
	NodePrivHex  string `json:"node_priv_hex"`
	DiscoPrivHex string `json:"disco_priv_hex"`
}

// loadOrCreateIdentity loads a persisted Tailscale identity from state-dir or
// generates a fresh keypair and persists it atomically.
//
// Security hardening:
//   - Rejects symlinks on stateDir and node-identity.json.
//   - Enforces 0700 directory and <= 0600 file permissions.
//   - Fails closed on corrupt node-identity.json (NEVER silently overwrites it!).
//   - Persists atomically via temp file (O_CREATE|O_EXCL|O_NOFOLLOW, 0600) +
//     fsync + rename + directory fsync, zeroizing serialized secret bytes.
func loadOrCreateIdentity(cfg *config.TailscaleConfig) (nodePriv, nodePub, discoPriv, discoPub Key, err error) {
	statePath := ""
	if !cfg.Ephemeral && cfg.StateDir != "" {
		if err := validateStateDir(cfg.StateDir); err != nil {
			return Key{}, Key{}, Key{}, Key{}, err
		}
		statePath = filepath.Join(cfg.StateDir, "node-identity.json")
		fi, statErr := os.Lstat(statePath)
		if statErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return Key{}, Key{}, Key{}, Key{}, fmt.Errorf("tailscale state-dir: %q must be a regular non-symlink file", statePath)
			}
			if fi.Mode().Perm()&0o077 != 0 {
				return Key{}, Key{}, Key{}, Key{}, fmt.Errorf("tailscale state-dir: %q permissions %04o are too permissive (require <= 0600)", statePath, fi.Mode().Perm())
			}
			raw, readErr := readRegularFileBounded(statePath, maxIdentityFileBytes)
			if readErr != nil {
				return Key{}, Key{}, Key{}, Key{}, fmt.Errorf("tailscale state-dir read %q: %w", statePath, readErr)
			}
			defer clear(raw)
			var id persistedIdentity
			if err := json.Unmarshal(raw, &id); err != nil {
				return Key{}, Key{}, Key{}, Key{}, fmt.Errorf("tailscale state-dir corrupt identity %q (refusing to overwrite): %w", statePath, err)
			}
			np, err1 := ParseKeyHex(id.NodePrivHex)
			dp, err2 := ParseKeyHex(id.DiscoPrivHex)
			if err1 != nil || err2 != nil || np.IsZero() || dp.IsZero() {
				return Key{}, Key{}, Key{}, Key{}, fmt.Errorf("tailscale state-dir invalid keys in %q (refusing to overwrite)", statePath)
			}
			np = ClampPrivateKey(np)
			dp = ClampPrivateKey(dp)
			pub, err3 := PublicFromPrivate(np)
			dpub, err4 := PublicFromPrivate(dp)
			if err3 != nil || err4 != nil {
				np.Zero()
				dp.Zero()
				return Key{}, Key{}, Key{}, Key{}, fmt.Errorf("tailscale state-dir key derivation failed for %q", statePath)
			}
			return np, pub, dp, dpub, nil
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return Key{}, Key{}, Key{}, Key{}, fmt.Errorf("tailscale state-dir stat %q: %w", statePath, statErr)
		}
	}

	np, pub, err := GenerateKeypair()
	if err != nil {
		return Key{}, Key{}, Key{}, Key{}, err
	}
	dp, dpub, err := GenerateKeypair()
	if err != nil {
		np.Zero()
		return Key{}, Key{}, Key{}, Key{}, err
	}

	if statePath != "" {
		if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
			np.Zero()
			dp.Zero()
			return Key{}, Key{}, Key{}, Key{}, err
		}
		if err := os.Chmod(cfg.StateDir, 0o700); err != nil {
			np.Zero()
			dp.Zero()
			return Key{}, Key{}, Key{}, Key{}, err
		}
		raw, err := json.Marshal(persistedIdentity{
			NodePrivHex:  np.Hex(),
			DiscoPrivHex: dp.Hex(),
		})
		if err != nil {
			np.Zero()
			dp.Zero()
			return Key{}, Key{}, Key{}, Key{}, fmt.Errorf("tailscale marshal identity: %w", err)
		}
		defer clear(raw)
		if err := writeFileAtomicNoFollow(cfg.StateDir, statePath, raw); err != nil {
			np.Zero()
			dp.Zero()
			return Key{}, Key{}, Key{}, Key{}, err
		}
	}
	return np, pub, dp, dpub, nil
}

func validateStateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("tailscale state-dir %q: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("tailscale state-dir %q must be a real directory (not a symlink)", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("tailscale state-dir %q permissions %04o are too permissive (require 0700)", dir, fi.Mode().Perm())
	}
	return nil
}

func writeFileAtomicNoFollow(dir, target string, data []byte) error {
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".node-identity-%s.tmp", hex.EncodeToString(randBuf[:])))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("tailscale create identity temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("tailscale write identity temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("tailscale fsync identity temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("tailscale close identity temp file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("tailscale rename identity file: %w", err)
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// resolveAuthKey loads the auth key from AuthKeyFile (rejecting symlinks,
// non-regular files like FIFOs/devices, overly permissive modes > 0600, and
// oversized files > 4 KiB) or falls back to inline AuthKey.
func resolveAuthKey(cfg *config.TailscaleConfig) (string, error) {
	if cfg.AuthKeyFile != "" {
		raw, err := readRegularFileBounded(cfg.AuthKeyFile, maxAuthKeyFileBytes)
		if err != nil {
			return "", fmt.Errorf("tailscale auth-key-file %q: %w", cfg.AuthKeyFile, err)
		}
		defer clear(raw)
		return strings.TrimSpace(string(raw)), nil
	}
	return strings.TrimSpace(cfg.AuthKey.Reveal()), nil
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("must be a regular file")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("permissions %04o are too permissive (require <= 0600)", fi.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, fmt.Errorf("file exceeds %d-byte limit", maxBytes)
	}
	return data, nil
}

func configuredEndpoints(cfg *config.TailscaleConfig) []netip.AddrPort {
	var out []netip.AddrPort
	port := uint16(cfg.ListenPort)
	if port == 0 {
		port = config.DefaultTailscaleListenPort
	}
	if cfg.TransportAddress != "" {
		if ip, err := netip.ParseAddr(cfg.TransportAddress); err == nil {
			out = append(out, netip.AddrPortFrom(ip, port))
		}
	}
	if cfg.TransportAddress6 != "" {
		if ip, err := netip.ParseAddr(cfg.TransportAddress6); err == nil {
			out = append(out, netip.AddrPortFrom(ip, port))
		}
	}
	return out
}

// computeAcceptedRoutes returns deduplicated, sorted non-tailnet prefixes
// advertised by peers when accept-routes is enabled (mirroring
// ../teraplane/internal/engine/tailscale_routes.go).
func computeAcceptedRoutes(cfg *config.TailscaleConfig, peers []PeerInfo) []netip.Prefix {
	if cfg == nil || !cfg.AcceptRoutes {
		return nil
	}
	seen := make(map[netip.Prefix]bool)
	var out []netip.Prefix
	for _, p := range peers {
		for _, r := range p.AdvertisedRoutes {
			m := r.Masked()
			if TailnetV4.Contains(m.Addr()) || TailnetV6.Contains(m.Addr()) {
				continue
			}
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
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

func cloneTailscaleConfig(in *config.TailscaleConfig) *config.TailscaleConfig {
	if in == nil {
		return nil
	}
	cp := *in
	cp.AdvertiseRoutes = append([]string(nil), in.AdvertiseRoutes...)
	return &cp
}
