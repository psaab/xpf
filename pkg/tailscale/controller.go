package tailscale

import (
	"context"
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
	// snapshots so Status() NEVER blocks on I/O.
	opMu sync.Mutex
	mu   sync.Mutex

	cfg              *config.TailscaleConfig
	dp               DataplaneClient
	routes           RouteManager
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

	registered           bool
	dataplaneActive      bool
	claimedLogicalIdx    int32
	haActive             bool
	haGen                uint64
	standbyTakeoverReady bool
	standbyReadinessErr  string
	pendingCleanup       *pendingStandbyCleanup
	pendingRelease       *pendingDataplaneRelease
	ackedRegCfg          *config.TailscaleConfig
	ackedNodePub         Key
	ackedEndpoints       []netip.AddrPort
	lastAuthKeyHash      [32]byte
	pendingSTUN          map[[12]byte]time.Time
	reflexiveAddr        netip.AddrPort

	selfIPs           []netip.Addr
	peers             []PeerInfo
	derpRegions       []DERPRegion
	hasPacketFilter   bool
	packetFilter      []FilterRule
	learnedEndpoints  map[string]learnedEndpoint
	mapEndpoints      map[string]netip.AddrPort
	peerDERPActive    map[string]time.Time
	acceptedRoutes    []netip.Prefix
	advertised        []netip.Prefix
	lastDPStatus      *dpuserspace.TailscaleStatusWire
	lastErr           string
	discoResponses    uint64
	discoAuthFailures uint64
	derpFallbacks     uint64
	derpRxPackets     uint64
}

// ControllerOption customizes a Controller (for tests or custom control clients).
type ControllerOption func(*Controller)

func WithDataplane(dp DataplaneClient) ControllerOption {
	return func(c *Controller) { c.dp = dp }
}

func WithRouteManager(rm RouteManager) ControllerOption {
	return func(c *Controller) { c.routes = rm }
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
	var existingPendingRelease *pendingDataplaneRelease
	if c.pendingRelease != nil {
		cp := *c.pendingRelease
		existingPendingRelease = &cp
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
		if existingPendingRelease != nil {
			if existingPendingRelease.releaseDP && dp != nil {
				if _, err := dp.TailscaleClaim(dpuserspace.TailscaleClaimRequest{
					Interface: existingPendingRelease.iface,
					Release:   true,
				}); err != nil {
					demoteErrs = append(demoteErrs, fmt.Sprintf("release pending dataplane claim: %s", SanitizeError(err.Error())))
				} else {
					existingPendingRelease.releaseDP = false
				}
			}
			if existingPendingRelease.withdrawRoutes && routes != nil {
				if err := routes.SyncTailscaleRoutes(existingPendingRelease.iface, existingPendingRelease.routingInstance, nil); err != nil {
					demoteErrs = append(demoteErrs, fmt.Sprintf("withdraw pending routes: %s", SanitizeError(err.Error())))
				} else {
					existingPendingRelease.withdrawRoutes = false
				}
			}
			c.mu.Lock()
			if c.pendingRelease != nil && c.pendingRelease.gen == existingPendingRelease.gen {
				if !existingPendingRelease.releaseDP && !existingPendingRelease.withdrawRoutes {
					c.pendingRelease = nil
				} else {
					cp := *existingPendingRelease
					c.pendingRelease = &cp
				}
			}
			c.mu.Unlock()
		}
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
		// Read-only standby takeover readiness check (#20175): validate local
		// identity integrity and auth-key readability without writing state-dir
		// or logging in to control.
		readinessErr := checkStandbyTakeoverReadiness(nextCfg)
		c.mu.Lock()
		c.registered = false
		c.dataplaneActive = false
		c.claimedLogicalIdx = 0
		c.standbyTakeoverReady = readinessErr == nil
		if readinessErr != nil {
			c.standbyReadinessErr = SanitizeError(readinessErr.Error())
		} else {
			c.standbyReadinessErr = ""
		}
		c.ackedRegCfg = nil
		c.ackedNodePub.Zero()
		c.ackedEndpoints = nil
		c.advertised = nil
		c.acceptedRoutes = nil
		c.hasPacketFilter = false
		c.packetFilter = nil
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
		if readinessErr != nil {
			c.lastErr = c.standbyReadinessErr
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
			if errors.Is(err, ErrControlAuthExpired) {
				c.invalidateExpiredSessionOp(nextCfg, err)
			} else {
				c.recordError(err)
			}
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
	c.pendingRelease = nil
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
		if errors.Is(err, ErrControlAuthExpired) {
			c.invalidateExpiredSessionOp(cfg, err)
			return err
		}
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
			// If helper lost our claim (e.g. failed post-respawn replay #20181),
			// mark dataplaneActive false so active reconcile immediately re-claims.
			if !st.Claimed && c.dataplaneActive {
				c.dataplaneActive = false
			}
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
			updated, replies := c.processAuthenticatedDisco(from, raw, discoPriv, discoPub, discoSendFn)
			if updated {
				endpointsUpdated = true
			}
			for _, pong := range replies {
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
	var pendingRel *pendingDataplaneRelease
	if c.pendingRelease != nil {
		cp := *c.pendingRelease
		pendingRel = &cp
	}
	c.mu.Unlock()

	if cfg == nil && pendingRel != nil {
		return c.retryPendingReleaseOp(ctx)
	}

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
	var stopErrs []string
	needReleaseRetry := false
	needRouteRetry := false
	if dp != nil && cfg != nil {
		if _, err := dp.TailscaleClaim(dpuserspace.TailscaleClaimRequest{
			Interface: cfg.Interface,
			Release:   true,
		}); err != nil {
			needReleaseRetry = true
			stopErrs = append(stopErrs, fmt.Sprintf("release dataplane: %s", SanitizeError(err.Error())))
		}
	}
	if routes != nil && cfg != nil {
		if err := routes.SyncTailscaleRoutes(cfg.Interface, cfg.RoutingInstance, nil); err != nil {
			needRouteRetry = true
			stopErrs = append(stopErrs, fmt.Sprintf("withdraw routes: %s", SanitizeError(err.Error())))
		}
	}

	c.mu.Lock()
	c.registered = false
	c.dataplaneActive = false
	c.claimedLogicalIdx = 0
	c.haActive = false
	c.haGen++
	c.standbyTakeoverReady = false
	c.standbyReadinessErr = ""
	c.pendingCleanup = nil
	if (needReleaseRetry || needRouteRetry) && cfg != nil {
		c.pendingRelease = &pendingDataplaneRelease{
			gen:             c.haGen,
			iface:           cfg.Interface,
			routingInstance: cfg.RoutingInstance,
			releaseDP:       needReleaseRetry,
			withdrawRoutes:  needRouteRetry,
		}
		c.lastErr = SanitizeError(strings.Join(stopErrs, "; "))
	} else {
		c.pendingRelease = nil
	}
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
	c.hasPacketFilter = false
	c.packetFilter = nil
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
	if len(stopErrs) > 0 {
		return fmt.Errorf("tailscale stop incomplete: %s", strings.Join(stopErrs, "; "))
	}
	return nil
}

func (c *Controller) applyMapOp(cfg *config.TailscaleConfig, m *MapResponse, fromExternalMap bool) error {
	if m == nil {
		return nil
	}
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

	wirePeers, admittedPeers, refusedPeers := buildWirePeers(mergedPeers)
	// Compute accepted kernel routes ONLY from peers admitted to userspace-dp
	// so a refused oversized/invalid peer never installs blackhole routes (#20163).
	accepted := computeAcceptedRoutes(cfg, admittedPeers)

	c.selfIPs = append([]netip.Addr(nil), m.Self.TailnetIPs...)
	c.peers = mergedPeers
	if fromExternalMap && m.HasPacketFilter {
		c.hasPacketFilter = true
		c.packetFilter = cloneFilterRules(m.PacketFilter)
	}
	pfEnforced := c.hasPacketFilter
	pfWire := filterRulesToWire(c.packetFilter)
	if len(refusedPeers) > 0 {
		c.lastErr = SanitizeError(strings.Join(refusedPeers, "; "))
	}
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
			Interface:            cfg.Interface,
			Peers:                wirePeers,
			PacketFilterEnforced: pfEnforced,
			PacketFilter:         pfWire,
		})
		if err != nil {
			if strings.Contains(err.Error(), "no Tailscale interface claimed") ||
				strings.Contains(err.Error(), "no Tailscale WgEngine") {
				c.mu.Lock()
				c.dataplaneActive = false
				c.mu.Unlock()
			}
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

func (c *Controller) recordError(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	c.lastErr = SanitizeError(err.Error())
	c.mu.Unlock()
}

// RecordLinkError records a logical-interface provisioning error on Status()
// without overwriting a more specific reconciliation error (#19970).
func (c *Controller) RecordLinkError(err error) {
	if c == nil || err == nil {
		return
	}
	c.mu.Lock()
	if c.lastErr == "" {
		c.lastErr = SanitizeError(err.Error())
	}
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

// computeAcceptedRoutes returns deduplicated, sorted non-tailnet, non-default
// prefixes approved by the control plane in peer AllowedIPs when accept-routes
// is enabled (#19965: never installs unapproved Hostinfo.RoutableIPs claims).
func computeAcceptedRoutes(cfg *config.TailscaleConfig, peers []PeerInfo) []netip.Prefix {
	if cfg == nil || !cfg.AcceptRoutes {
		return nil
	}
	seen := make(map[netip.Prefix]bool)
	var out []netip.Prefix
	for _, p := range peers {
		for _, r := range p.AllowedIPs {
			if !r.IsValid() {
				continue
			}
			m := r.Masked()
			// Exclude /0 default routes (exit-node traffic requires explicit selection)
			// and tailnet CGNAT/ULA ranges (installed separately).
			if m.Bits() == 0 || TailnetV4.Contains(m.Addr()) || TailnetV6.Contains(m.Addr()) {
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
