package tailscale

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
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

	// discoEndpointTTL bounds how long an authenticated DISCO-learned roaming
	// endpoint overrides a stale coordinator-advertised endpoint (#19621).
	discoEndpointTTL = 2 * time.Minute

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

type pendingStandbyCleanup struct {
	gen            uint64
	ctrl           ControlClient
	nodePub        Key
	withdrawRoutes bool
	deregister     bool
}

type learnedEndpoint struct {
	ep          netip.AddrPort
	learnedAt   time.Time
	mapBaseline netip.AddrPort
}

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
	controlProto     string
	controlTLSConfig *tls.Config
	derp             *DERPRelay
	derpTransport    DERPTransport
	derpExplicit     bool
	derpTLSConfig    *tls.Config
	derpRecvFn       DERPRecvHandler
	mapUpdateCh      chan struct{}
	controlNewFn     func(loginServer string) ControlClient
	discoSendFn      DiscoSender
	nowFn            func() time.Time

	machinePriv       Key
	machinePub        Key
	nodePriv          Key
	nodePub           Key
	discoPriv         Key
	discoPub          Key
	identityPersisted bool
	identityStateDir  string

	registered        bool
	dataplaneActive   bool
	claimedLogicalIdx int32
	haActive          bool
	haGen             uint64
	pendingCleanup    *pendingStandbyCleanup
	ackedRegCfg       *config.TailscaleConfig
	ackedNodePub      Key
	ackedEndpoints    []netip.AddrPort
	lastAuthKeyHash   [32]byte
	pendingSTUN       map[[12]byte]time.Time
	reflexiveAddr     netip.AddrPort

	selfIPs          []netip.Addr
	peers            []PeerInfo
	derpRegions      []DERPRegion
	learnedEndpoints map[string]learnedEndpoint
	mapEndpoints     map[string]netip.AddrPort
	peerDERPActive   map[string]time.Time
	acceptedRoutes   []netip.Prefix
	advertised       []netip.Prefix
	lastDPStatus     *dpuserspace.TailscaleStatusWire
	lastErr          string
	discoResponses   uint64
	derpFallbacks    uint64
	derpRxPackets    uint64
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
		nowFn:            time.Now,
		pendingSTUN:      make(map[[12]byte]time.Time),
		learnedEndpoints: make(map[string]learnedEndpoint),
		mapEndpoints:     make(map[string]netip.AddrPort),
		peerDERPActive:   make(map[string]time.Time),
		mapUpdateCh:      make(chan struct{}, 1),
		controlNewFn: func(loginServer string) ControlClient {
			return NewAutoControlClient(loginServer)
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

// SetDiscoSender binds or replaces the outbound DISCO/UDP control reply sender (#19617).
func (c *Controller) SetDiscoSender(fn DiscoSender) {
	c.mu.Lock()
	c.discoSendFn = fn
	c.mu.Unlock()
}

// IdentityKeys returns the node and DISCO public keys (zero if identity not yet initialized).
func (c *Controller) IdentityKeys() (nodePub Key, discoPub Key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nodePub, c.discoPub
}

// MachineKey returns the node's persistent ts2021 MachineKey public key.
func (c *Controller) MachineKey() Key {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.machinePub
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
	return c.reconcileOp(ctx, cfg, haActive)
}

// NeedsActiveReconcile reports whether an active configured node still has an
// unfinished registration, dirty same-server registration edit, or dataplane
// claim that should be retried (#19612, #19616).
func (c *Controller) NeedsActiveReconcile() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.needsActiveReconcileLocked()
}

func (c *Controller) needsActiveReconcileLocked() bool {
	if c.cfg == nil || !c.haActive {
		return false
	}
	if !c.registered || (c.dp != nil && !c.dataplaneActive) {
		return true
	}
	return c.ackedRegCfg == nil || registrationConfigChanged(c.ackedRegCfg, c.cfg)
}

// RetryActiveReconcile re-attempts active reconciliation under opMu only if the
// controller is still configured, still HA-active, and still needs registration
// or dataplane reconciliation (#19612, #19616).
func (c *Controller) RetryActiveReconcile(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	if !c.needsActiveReconcileLocked() {
		c.mu.Unlock()
		return nil
	}
	cfg := cloneTailscaleConfig(c.cfg)
	c.mu.Unlock()

	return c.reconcileOp(ctx, cfg, true)
}

func (c *Controller) reconcileOp(ctx context.Context, cfg *config.TailscaleConfig, haActive bool) error {

	if cfg == nil {
		return c.stopOp(ctx)
	}
	nextCfg := cloneTailscaleConfig(cfg)

	c.mu.Lock()
	dp := c.dp
	routes := c.routes
	ctrl := c.control
	ctrlURL := c.controlServerURL
	ctrlProto := c.controlProto
	ctrlTLS := c.controlTLSConfig
	wasRegistered := c.registered
	wasDPActive := c.dataplaneActive
	wasHAActive := c.haActive
	if haActive && (!wasHAActive || c.pendingCleanup != nil) {
		c.haGen++
		c.pendingCleanup = nil
	}
	curHAGen := c.haGen
	var existingPending *pendingStandbyCleanup
	if !haActive && c.pendingCleanup != nil && c.pendingCleanup.gen == curHAGen {
		cp := *c.pendingCleanup
		existingPending = &cp
	}
	ackedRegCfg := cloneTailscaleConfig(c.ackedRegCfg)
	ackedNodePub := c.ackedNodePub
	ackedEndpoints := append([]netip.AddrPort(nil), c.ackedEndpoints...)
	reflexiveAddr := c.reflexiveAddr
	prevAuthKeyHash := c.lastAuthKeyHash
	prevAdvertised := append([]netip.Prefix(nil), c.advertised...)
	curID := nodeIdentity{
		machinePriv: c.machinePriv, machinePub: c.machinePub,
		nodePriv: c.nodePriv, nodePub: c.nodePub,
		discoPriv: c.discoPriv, discoPub: c.discoPub,
	}
	identityPersisted := c.identityPersisted
	identityStateDir := c.identityStateDir
	controlNewFn := c.controlNewFn
	c.cfg = nextCfg
	c.haActive = haActive
	c.lastErr = ""
	c.mu.Unlock()

	// HA STANDBY GATE: never write state-dir, register, or advertise routes from standby!
	if !haActive {
		var demoteErrs []string
		var (
			cleanupCtrl    ControlClient
			cleanupPub     Key
			needWithdraw   bool
			needDeregister bool
		)
		if wasRegistered && ctrl != nil && !curID.nodePub.IsZero() {
			cleanupCtrl = ctrl
			cleanupPub = curID.nodePub
			needWithdraw = len(prevAdvertised) > 0
			needDeregister = nextCfg.Ephemeral || (ackedRegCfg != nil && ackedRegCfg.Ephemeral)
		} else if existingPending != nil && existingPending.ctrl != nil && !existingPending.nodePub.IsZero() {
			cleanupCtrl = existingPending.ctrl
			cleanupPub = existingPending.nodePub
			needWithdraw = existingPending.withdrawRoutes
			needDeregister = existingPending.deregister
		}
		if cleanupCtrl != nil && !cleanupPub.IsZero() {
			if needWithdraw {
				if _, err := cleanupCtrl.UpdateRoutes(ctx, RouteUpdateRequest{
					PublicKeyHex:     cleanupPub.Hex(),
					AdvertisedRoutes: nil,
				}); err != nil {
					demoteErrs = append(demoteErrs, fmt.Sprintf("withdraw routes: %s", SanitizeError(err.Error())))
				} else {
					needWithdraw = false
				}
			}
			if needDeregister {
				dctx, dcancel := boundedContext(ctx, stopDeregisterTimeout)
				err := cleanupCtrl.Deregister(dctx, cleanupPub.Hex())
				dcancel()
				if err != nil {
					demoteErrs = append(demoteErrs, fmt.Sprintf("deregister: %s", SanitizeError(err.Error())))
				} else {
					needDeregister = false
				}
			}
		}
		var dpStatus *dpuserspace.TailscaleStatusWire
		if dp != nil && (wasDPActive || !curID.nodePriv.IsZero()) {
			// Clear active peer sessions on demotion and fence dataplane standby.
			if _, err := dp.TailscaleSyncPeers(dpuserspace.TailscalePeerSyncRequest{
				Interface: nextCfg.Interface,
				Peers:     nil,
			}); err != nil {
				demoteErrs = append(demoteErrs, fmt.Sprintf("clear dataplane peers: %s", SanitizeError(err.Error())))
			}
			if !curID.nodePriv.IsZero() {
				claimReq := buildClaimRequest(nextCfg, false, curID.nodePriv)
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
		c.claimedLogicalIdx = 0
		c.ackedRegCfg = nil
		c.ackedNodePub.Zero()
		c.ackedEndpoints = nil
		c.advertised = nil
		c.acceptedRoutes = nil
		c.selfIPs = nil
		c.peers = nil
		c.derpRegions = nil
		var oldDERP DERPTransport
		if !c.derpExplicit {
			oldDERP = c.derpTransport
			c.derpTransport = nil
		}
		c.reflexiveAddr = netip.AddrPort{}
		clear(c.pendingSTUN)
		clear(c.learnedEndpoints)
		clear(c.mapEndpoints)
		clear(c.peerDERPActive)
		clear(c.lastAuthKeyHash[:])
		if c.haGen == curHAGen {
			if (needWithdraw || needDeregister) && cleanupCtrl != nil && !cleanupPub.IsZero() {
				c.pendingCleanup = &pendingStandbyCleanup{
					gen:            curHAGen,
					ctrl:           cleanupCtrl,
					nodePub:        cleanupPub,
					withdrawRoutes: needWithdraw,
					deregister:     needDeregister,
				}
			} else {
				c.pendingCleanup = nil
			}
		}
		if dpStatus != nil {
			c.lastDPStatus = dpStatus
		}
		if len(demoteErrs) > 0 {
			c.lastErr = SanitizeError(strings.Join(demoteErrs, "; "))
			c.mu.Unlock()
			closeDERPTransport(oldDERP)
			closeIdleControlClient(ctrl)
			return fmt.Errorf("tailscale standby demotion incomplete: %s", strings.Join(demoteErrs, "; "))
		}
		c.mu.Unlock()
		closeDERPTransport(oldDERP)
		closeIdleControlClient(ctrl)
		return nil
	}

	// Active node: reconcile identity storage explicitly across cold start,
	// ephemeral->persistent transitions, and StateDir switches (#19614).
	nextID, nextPersisted, nextStateDir, identityChanged, err := reconcileIdentity(
		nextCfg, curID, identityPersisted, identityStateDir,
	)
	if err != nil {
		c.recordError(err)
		return err
	}
	if identityChanged || nextPersisted != identityPersisted || nextStateDir != identityStateDir {
		c.mu.Lock()
		if identityChanged {
			if c.machinePriv != nextID.machinePriv {
				c.machinePriv.Zero()
			}
			if c.nodePriv != nextID.nodePriv {
				c.nodePriv.Zero()
			}
			if c.discoPriv != nextID.discoPriv {
				c.discoPriv.Zero()
			}
			c.registered = false
			c.ackedRegCfg = nil
			c.ackedNodePub.Zero()
			c.ackedEndpoints = nil
		}
		c.machinePriv, c.machinePub = nextID.machinePriv, nextID.machinePub
		c.nodePriv, c.nodePub = nextID.nodePriv, nextID.nodePub
		c.discoPriv, c.discoPub = nextID.discoPriv, nextID.discoPub
		c.identityPersisted = nextPersisted
		c.identityStateDir = nextStateDir
		c.mu.Unlock()
		curID = nextID
		if identityChanged {
			wasRegistered = false
		}
	}

	// Active node: initialize control client if login-server or protocol changed.
	if ctrl == nil || ctrlURL != nextCfg.LoginServer || ctrlProto != nextCfg.ControlProtocol {
		oldCtrl := ctrl
		ctrl = controlNewFn(nextCfg.LoginServer)
		wasRegistered = false
		ackedRegCfg = nil
		ackedNodePub = Key{}
		ackedEndpoints = nil
		var oldDERP DERPTransport
		c.mu.Lock()
		c.control = ctrl
		c.controlServerURL = nextCfg.LoginServer
		c.controlProto = nextCfg.ControlProtocol
		if !c.derpExplicit {
			oldDERP = c.derpTransport
			c.derpTransport = nil
		}
		c.registered = false
		c.ackedRegCfg = nil
		c.ackedNodePub.Zero()
		c.ackedEndpoints = nil
		c.mu.Unlock()
		closeDERPTransport(oldDERP)
		if oldCtrl != nil && oldCtrl != ctrl {
			closeControlClient(oldCtrl)
		}
	}
	configureControlClient(ctrl, nextCfg.ControlProtocol, curID, ctrlTLS, c.signalMapUpdate)

	authKey, err := resolveAuthKey(nextCfg)
	if err != nil {
		c.recordError(err)
		return err
	}
	authKeyHash := sha256.Sum256([]byte(authKey))

	advertised := nextCfg.EffectiveAdvertisePrefixes()
	endpoints := effectiveEndpoints(nextCfg, reflexiveAddr)

	// Compare desired registration fields against the last ACKNOWLEDGED
	// registration config (not the speculatively stored c.cfg) so a transient
	// same-server Register failure forces Register again on retry (#19616).
	needReregister := !wasRegistered ||
		ackedRegCfg == nil ||
		ackedNodePub != curID.nodePub ||
		registrationConfigChanged(ackedRegCfg, nextCfg) ||
		!endpointsEqual(ackedEndpoints, endpoints) ||
		(wasRegistered && authKeyHash != prevAuthKeyHash)

	var mapResp *MapResponse
	if needReregister {
		mapResp, err = ctrl.Register(ctx, RegisterRequest{
			Hostname:         nextCfg.Hostname,
			PublicKeyHex:     curID.nodePub.Hex(),
			DiscoKeyHex:      curID.discoPub.Hex(),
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
			PublicKeyHex:     curID.nodePub.Hex(),
			AdvertisedRoutes: advertised,
		})
		if err != nil {
			c.recordError(err)
			return fmt.Errorf("tailscale update routes: %w", err)
		}
	}

	// Record remote registration ownership IMMEDIATELY after Register/UpdateRoutes
	// succeeds (before helper claim) so a subsequent dataplane claim failure never
	// forgets remote ownership when Stop or HA demotion runs (#19624).
	c.mu.Lock()
	c.registered = true
	if needReregister {
		c.ackedRegCfg = cloneTailscaleConfig(nextCfg)
		c.ackedNodePub = curID.nodePub
		c.ackedEndpoints = append([]netip.AddrPort(nil), endpoints...)
	}
	c.lastAuthKeyHash = authKeyHash
	c.advertised = advertised
	c.mu.Unlock()

	// Registration succeeded: NOW claim active AF_XDP fast path (never before auth!).
	var dpStatus *dpuserspace.TailscaleStatusWire
	var claimedLogicalIdx int32
	if dp != nil {
		claimReq := buildClaimRequest(nextCfg, true, curID.nodePriv)
		claimedLogicalIdx = claimReq.LogicalIfindex
		st, err := dp.TailscaleClaim(claimReq)
		if err != nil {
			c.recordError(err)
			return fmt.Errorf("tailscale dataplane claim: %w", err)
		}
		dpStatus = st
	}

	c.mu.Lock()
	c.dataplaneActive = dp != nil
	c.claimedLogicalIdx = claimedLogicalIdx
	if dpStatus != nil {
		c.lastDPStatus = dpStatus
	}
	c.mu.Unlock()

	return c.applyMapOp(nextCfg, mapResp, true)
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
	dp := c.dp
	dpActive := c.dataplaneActive
	claimedLogicalIdx := c.claimedLogicalIdx
	nodePriv := c.nodePriv
	nodePub := c.nodePub
	c.mu.Unlock()

	if cfg == nil || !haActive || !registered || ctrl == nil || nodePub.IsZero() {
		return nil
	}
	// If the logical interface was absent during initial claim (logical_ifindex == 0)
	// or was recreated with a new kernel ifindex, re-issue the claim to bind its
	// exact current ifindex (#19611).
	if dp != nil && dpActive && !nodePriv.IsZero() && cfg.Interface != "" {
		if iface, err := net.InterfaceByName(cfg.Interface); err == nil && iface != nil && iface.Index > 0 && int32(iface.Index) != claimedLogicalIdx {
			claimReq := buildClaimRequest(cfg, true, nodePriv)
			if st, err := dp.TailscaleClaim(claimReq); err == nil {
				c.mu.Lock()
				c.claimedLogicalIdx = claimReq.LogicalIfindex
				if st != nil {
					c.lastDPStatus = st
				}
				c.mu.Unlock()
			}
		}
	}
	mapResp, err := ctrl.FetchMap(ctx, nodePub.Hex())
	if err != nil {
		c.recordError(err)
		return err
	}
	return c.applyMapOp(cfg, mapResp, true)
}

// DrainAndProcessPunts drains punted DISCO/STUN/handshake/DERP-egress frames
// from userspace-dp using a background context.
func (c *Controller) DrainAndProcessPunts(max uint32) (int, error) {
	return c.DrainAndProcessPuntsContext(context.Background(), max)
}

// DrainAndProcessPuntsContext drains punted frames from userspace-dp,
// authenticates DISCO packets with full XChaCha20-Poly1305 AEAD, verifies STUN
// responses against pending crypto/rand transaction IDs, and relays internally
// originated `"derp_egress"` frames while honoring ctx cancellation (#19619).
func (c *Controller) DrainAndProcessPuntsContext(ctx context.Context, max uint32) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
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
		// Re-check active ownership so a concurrent HA demotion/Stop cannot have
		// its cleared status overwritten by an in-flight drain (#19620).
		if c.haActive && c.cfg != nil {
			// Preserve cached per-peer rows when drain returns a compact O(1) summary (#19620).
			if len(st.Peers) == 0 && st.PeerCount > 0 && c.lastDPStatus != nil && len(c.lastDPStatus.Peers) > 0 {
				merged := *st
				merged.Peers = c.lastDPStatus.Peers
				c.lastDPStatus = &merged
			} else {
				c.lastDPStatus = st
			}
		}
		c.mu.Unlock()
	}

	processed := 0
	endpointsUpdated := false
	var sendErrs []error
	for _, pkt := range punted {
		if err := ctx.Err(); err != nil {
			sendErrs = append(sendErrs, err)
			break
		}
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
			if len(pong) > 0 {
				if discoSendFn == nil {
					err := errors.New("tailscale disco reply dropped: no DISCO sender configured")
					c.recordError(err)
					sendErrs = append(sendErrs, err)
					continue
				}
				if err := discoSendFn(from, pong); err != nil {
					wrapped := fmt.Errorf("tailscale disco reply to %s: %w", from, err)
					c.recordError(wrapped)
					sendErrs = append(sendErrs, wrapped)
					continue
				}
			}
		case "stun":
			c.HandleInboundSTUN(raw)
		case "derp_egress":
			// ONLY relay internally originated relay-only egress punts; untrusted
			// inbound UDP packets tagged `"derp"` are NEVER re-relayed (#19619).
			if err := c.handlePuntedDERP(ctx, raw); err != nil {
				sendErrs = append(sendErrs, err)
				continue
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
			}, false)
		}
		c.opMu.Unlock()
	}
	return processed, errors.Join(sendErrs...)
}

// HandleInboundSTUN validates an RFC 5389 STUN Binding Response against pending
// transaction IDs and records any verified reflexive endpoint change (#19618).
func (c *Controller) HandleInboundSTUN(raw []byte) bool {
	txID, mapped, ok := ParseSTUNBindingResponse(raw)
	if !ok || !mapped.IsValid() {
		return false
	}
	return c.acceptVerifiedSTUN(txID, mapped)
}

// ProbeSTUN sends bounded RFC 5389 STUN Binding Requests from an active node to
// coordinator-advertised STUN services over the active UDP transport (#19618).
func (c *Controller) ProbeSTUN(ctx context.Context) error {
	c.mu.Lock()
	cfg := cloneTailscaleConfig(c.cfg)
	haActive := c.haActive
	registered := c.registered
	sendFn := c.discoSendFn
	regions := append([]DERPRegion(nil), c.derpRegions...)
	c.mu.Unlock()

	if cfg == nil || !haActive || !registered || sendFn == nil || len(regions) == 0 {
		return nil
	}

	const maxSTUNProbesPerPass = 4
	sent := 0
	var errs []error
	for _, r := range regions {
		if sent >= maxSTUNProbesPerPass {
			break
		}
		if r.HostName == "" || r.STUNPort == 0 {
			continue
		}
		var targetIP netip.Addr
		if parsed, err := netip.ParseAddr(strings.TrimSpace(r.HostName)); err == nil {
			targetIP = parsed.Unmap()
		} else {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", r.HostName)
			if err != nil || len(ips) == 0 {
				continue
			}
			targetIP = ips[0].Unmap()
		}
		_, probeBytes, err := c.NewSTUNProbe()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		target := netip.AddrPortFrom(targetIP, r.STUNPort)
		if err := sendFn(target, probeBytes); err != nil {
			errs = append(errs, fmt.Errorf("tailscale stun probe to %s: %w", target, err))
			continue
		}
		sent++
	}
	return errors.Join(errs...)
}

// RepublishEndpointsIfChanged re-registers with the coordination server when a
// verified STUN reflexive endpoint changed the node's advertised endpoint list (#19618).
func (c *Controller) RepublishEndpointsIfChanged(ctx context.Context) error {
	// Fast-path check under c.mu before taking c.opMu so idle punt ticks never
	// contend with or stall behind slow registration/map ops (#19618/#19620).
	c.mu.Lock()
	if c.cfg == nil || !c.haActive || !c.registered || !c.reflexiveAddr.IsValid() ||
		endpointsEqual(c.ackedEndpoints, effectiveEndpoints(c.cfg, c.reflexiveAddr)) {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	if c.cfg == nil || !c.haActive || !c.registered || !c.reflexiveAddr.IsValid() {
		c.mu.Unlock()
		return nil
	}
	cfg := cloneTailscaleConfig(c.cfg)
	want := effectiveEndpoints(cfg, c.reflexiveAddr)
	if endpointsEqual(c.ackedEndpoints, want) {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	return c.reconcileOp(ctx, cfg, true)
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

// HasPendingStandbyCleanup reports whether an earlier HA demotion left remote
// coordinator route withdrawal or deregistration incomplete (#19625).
func (c *Controller) HasPendingStandbyCleanup() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.haActive && c.pendingCleanup != nil && c.pendingCleanup.gen == c.haGen
}

// RetryPendingStandbyCleanup retries generation-bound remote standby cleanup
// owed from an earlier failed HA demotion, refusing to run if the node has
// since promoted to a newer HA epoch (#19625).
func (c *Controller) RetryPendingStandbyCleanup(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	if c.haActive || c.pendingCleanup == nil || c.pendingCleanup.gen != c.haGen {
		c.mu.Unlock()
		return nil
	}
	pending := *c.pendingCleanup
	c.mu.Unlock()

	var errs []string
	if pending.withdrawRoutes && pending.ctrl != nil && !pending.nodePub.IsZero() {
		if _, err := pending.ctrl.UpdateRoutes(ctx, RouteUpdateRequest{
			PublicKeyHex:     pending.nodePub.Hex(),
			AdvertisedRoutes: nil,
		}); err != nil {
			errs = append(errs, fmt.Sprintf("withdraw routes: %s", SanitizeError(err.Error())))
		} else {
			pending.withdrawRoutes = false
		}
	}
	if pending.deregister && pending.ctrl != nil && !pending.nodePub.IsZero() {
		dctx, dcancel := boundedContext(ctx, stopDeregisterTimeout)
		err := pending.ctrl.Deregister(dctx, pending.nodePub.Hex())
		dcancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("deregister: %s", SanitizeError(err.Error())))
		} else {
			pending.deregister = false
		}
	}
	closeIdleControlClient(pending.ctrl)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.haActive || c.haGen != pending.gen {
		return nil
	}
	if pending.withdrawRoutes || pending.deregister {
		cp := pending
		c.pendingCleanup = &cp
		c.lastErr = SanitizeError(strings.Join(errs, "; "))
		return fmt.Errorf("tailscale standby cleanup retry incomplete: %s", strings.Join(errs, "; "))
	}
	c.pendingCleanup = nil
	c.lastErr = ""
	return nil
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
	advertised := append([]netip.Prefix(nil), c.advertised...)
	var pending *pendingStandbyCleanup
	if c.pendingCleanup != nil {
		cp := *c.pendingCleanup
		pending = &cp
	}
	c.mu.Unlock()

	if registered && ctrl != nil && cfg != nil && !nodePub.IsZero() {
		dctx, dcancel := boundedContext(ctx, stopDeregisterTimeout)
		if cfg.Ephemeral {
			_ = ctrl.Deregister(dctx, nodePub.Hex())
		} else if len(advertised) > 0 || len(cfg.EffectiveAdvertisePrefixes()) > 0 {
			_, _ = ctrl.UpdateRoutes(dctx, RouteUpdateRequest{
				PublicKeyHex:     nodePub.Hex(),
				AdvertisedRoutes: nil,
			})
		}
		dcancel()
	} else if pending != nil && pending.ctrl != nil && !pending.nodePub.IsZero() {
		dctx, dcancel := boundedContext(ctx, stopDeregisterTimeout)
		if pending.withdrawRoutes {
			_, _ = pending.ctrl.UpdateRoutes(dctx, RouteUpdateRequest{
				PublicKeyHex:     pending.nodePub.Hex(),
				AdvertisedRoutes: nil,
			})
		}
		if pending.deregister {
			_ = pending.ctrl.Deregister(dctx, pending.nodePub.Hex())
		}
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
	c.claimedLogicalIdx = 0
	c.haActive = false
	c.haGen++
	c.pendingCleanup = nil
	c.ackedRegCfg = nil
	c.ackedNodePub.Zero()
	c.ackedEndpoints = nil
	c.cfg = nil
	c.control = nil
	c.controlServerURL = ""
	c.controlProto = ""
	var oldDERP DERPTransport
	if !c.derpExplicit {
		oldDERP = c.derpTransport
		c.derpTransport = nil
	}
	c.peers = nil
	c.derpRegions = nil
	clear(c.learnedEndpoints)
	clear(c.mapEndpoints)
	clear(c.peerDERPActive)
	c.selfIPs = nil
	c.advertised = nil
	c.acceptedRoutes = nil
	c.lastDPStatus = nil
	c.reflexiveAddr = netip.AddrPort{}
	c.machinePriv.Zero()
	c.machinePub.Zero()
	c.nodePriv.Zero()
	c.discoPriv.Zero()
	c.nodePub.Zero()
	c.discoPub.Zero()
	c.identityPersisted = false
	c.identityStateDir = ""
	clear(c.lastAuthKeyHash[:])
	clear(c.pendingSTUN)
	c.mu.Unlock()
	closeDERPTransport(oldDERP)
	if ctrl != nil {
		closeControlClient(ctrl)
	}
	return nil
}

func (c *Controller) applyMapOp(cfg *config.TailscaleConfig, m *MapResponse, fromExternalMap bool) error {
	if m == nil {
		return nil
	}
	accepted := computeAcceptedRoutes(cfg, m.Peers)
	now := c.nowFn()

	c.mu.Lock()
	dp := c.dp
	routes := c.routes
	if c.learnedEndpoints == nil {
		c.learnedEndpoints = make(map[string]learnedEndpoint)
	}
	if c.mapEndpoints == nil {
		c.mapEndpoints = make(map[string]netip.AddrPort)
	}

	// Preserve authenticated DISCO-learned roaming endpoints across stale map
	// refreshes until discoEndpointTTL expires or the coordinator publishes a
	// newer authoritative endpoint different from the pre-roam baseline (#19621).
	mergedPeers := make([]PeerInfo, len(m.Peers))
	copy(mergedPeers, m.Peers)
	present := make(map[string]struct{}, len(mergedPeers))
	for i := range mergedPeers {
		pub := mergedPeers[i].PublicKeyHex
		present[pub] = struct{}{}
		mapEP := mergedPeers[i].ActiveEndpoint
		if !mapEP.IsValid() && len(mergedPeers[i].Endpoints) > 0 {
			mapEP = mergedPeers[i].Endpoints[0]
		}
		if fromExternalMap {
			if mapEP.IsValid() {
				c.mapEndpoints[pub] = mapEP
			} else {
				delete(c.mapEndpoints, pub)
			}
		}
		if le, ok := c.learnedEndpoints[pub]; ok {
			if now.Sub(le.learnedAt) > discoEndpointTTL {
				delete(c.learnedEndpoints, pub)
			} else if fromExternalMap && mapEP.IsValid() && mapEP != le.mapBaseline && mapEP != le.ep {
				// Coordinator published a newer authoritative endpoint.
				delete(c.learnedEndpoints, pub)
			} else {
				mergedPeers[i].ActiveEndpoint = le.ep
			}
		}
	}
	for pub := range c.learnedEndpoints {
		if _, ok := present[pub]; !ok {
			delete(c.learnedEndpoints, pub)
		}
	}
	if fromExternalMap {
		for pub := range c.mapEndpoints {
			if _, ok := present[pub]; !ok {
				delete(c.mapEndpoints, pub)
			}
		}
		for pub := range c.peerDERPActive {
			if _, ok := present[pub]; !ok {
				delete(c.peerDERPActive, pub)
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
	var (
		syncDERP    bool
		ctrlForDERP ControlClient
		derpRegions []DERPRegion
	)
	if fromExternalMap && len(m.DERPRegions) > 0 {
		c.derpRegions = append([]DERPRegion(nil), m.DERPRegions...)
		syncDERP = true
		ctrlForDERP = c.control
		derpRegions = append([]DERPRegion(nil), c.derpRegions...)
	}
	c.acceptedRoutes = accepted
	c.mu.Unlock()
	if syncDERP {
		c.syncControlDERP(ctrlForDERP, derpRegions)
	}

	var routeErr error
	if routes != nil {
		tableRoutes := make([]netip.Prefix, 0, 2+len(accepted))
		tableRoutes = append(tableRoutes, TailnetV4, TailnetV6)
		tableRoutes = append(tableRoutes, accepted...)
		if err := routes.SyncTailscaleRoutes(cfg.Interface, cfg.RoutingInstance, tableRoutes); err != nil {
			c.recordError(err)
			routeErr = err
		}
	}

	// Always sync peers to dataplane even if local route installation returned a
	// non-fatal error so active WireGuard peer state never stalls (#19609).
	var dpErr error
	if dp != nil {
		st, err := dp.TailscaleSyncPeers(dpuserspace.TailscalePeerSyncRequest{
			Interface: cfg.Interface,
			Peers:     wirePeers,
		})
		if err != nil {
			c.recordError(err)
			dpErr = fmt.Errorf("tailscale sync peers: %w", err)
		} else {
			c.mu.Lock()
			c.lastDPStatus = st
			c.mu.Unlock()
		}
	}
	return errors.Join(routeErr, dpErr)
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

	now := c.nowFn()
	c.mu.Lock()
	if c.learnedEndpoints == nil {
		c.learnedEndpoints = make(map[string]learnedEndpoint)
	}
	for i := range c.peers {
		if c.peers[i].DiscoKeyHex == senderHex {
			pub := c.peers[i].PublicKeyHex
			if from.IsValid() {
				baseline := c.mapEndpoints[pub]
				if !baseline.IsValid() {
					if c.peers[i].ActiveEndpoint.IsValid() {
						baseline = c.peers[i].ActiveEndpoint
					} else if len(c.peers[i].Endpoints) > 0 {
						baseline = c.peers[i].Endpoints[0]
					}
				}
				c.learnedEndpoints[pub] = learnedEndpoint{
					ep:          from,
					learnedAt:   now,
					mapBaseline: baseline,
				}
				if c.peers[i].ActiveEndpoint != from {
					c.peers[i].ActiveEndpoint = from
					updated = true
				}
			} else {
				c.recordPeerDERPActiveLocked(pub, now)
			}
			c.peers[i].LastSeen = now.UTC()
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

func (c *Controller) acceptVerifiedSTUN(txID [12]byte, mapped netip.AddrPort) bool {
	now := c.nowFn()
	changed := false
	c.mu.Lock()
	ts, ok := c.pendingSTUN[txID]
	if ok {
		delete(c.pendingSTUN, txID)
		if now.Sub(ts) <= stunProbeTTL && c.reflexiveAddr != mapped {
			c.reflexiveAddr = mapped
			changed = true
		}
	}
	c.mu.Unlock()
	return changed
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
	port := uint16(cfg.ListenPort)
	if port == 0 {
		port = config.DefaultTailscaleListenPort
	}
	return dpuserspace.TailscaleClaimRequest{
		Interface:                cfg.Interface,
		ListenPort:               port,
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
		prev.ControlProtocol != next.ControlProtocol ||
		prev.Hostname != next.Hostname ||
		prev.ListenPort != next.ListenPort ||
		prev.TransportAddress != next.TransportAddress ||
		prev.TransportAddress6 != next.TransportAddress6 ||
		prev.Ephemeral != next.Ephemeral ||
		prev.StateDir != next.StateDir ||
		prev.AuthKeyFile != next.AuthKeyFile ||
		prev.AuthKey.Reveal() != next.AuthKey.Reveal()
}

func boundedContext(ctx context.Context, maxDur time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil || ctx.Err() != nil {
		return context.WithTimeout(context.Background(), maxDur)
	}
	return context.WithTimeout(ctx, maxDur)
}

func endpointsEqual(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func effectiveEndpoints(cfg *config.TailscaleConfig, reflexive netip.AddrPort) []netip.AddrPort {
	out := configuredEndpoints(cfg)
	if reflexive.IsValid() {
		exists := false
		for _, ep := range out {
			if ep == reflexive {
				exists = true
				break
			}
		}
		if !exists {
			out = append(out, reflexive)
		}
	}
	return out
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
