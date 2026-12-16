package tailscale

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const maxPeerDERPActive = 4096

// DERPRecvHandler receives inbound frames delivered over the active DERP relay.
type DERPRecvHandler func(payload []byte)

// derpDataplaneInjector is optionally implemented by DataplaneClient
// (`*dpuserspace.Manager` / `*dpuserspace.LegacyDataPlaneAdapter`) to inject
// inbound DERP-relayed WireGuard handshakes and transport packets into
// `userspace-dp` (#19619).
type derpDataplaneInjector interface {
	TailscaleInjectDERP(req dpuserspace.TailscaleDerpInjectRequest) (*dpuserspace.TailscaleStatusWire, error)
}

// WithDERPTransport configures a bidirectional DERP relay transport on Controller (#19619).
func WithDERPTransport(t DERPTransport) ControllerOption {
	return func(c *Controller) {
		c.derpTransport = t
		c.derpExplicit = t != nil
	}
}

// WithDERPRecvHandler installs an optional callback for inbound relayed DERP payloads (#19619).
func WithDERPRecvHandler(fn DERPRecvHandler) ControllerOption {
	return func(c *Controller) { c.derpRecvFn = fn }
}

// WithControlTLSConfig sets a custom TLS config for ts2021 control-plane connections.
func WithControlTLSConfig(cfg *tls.Config) ControllerOption {
	return func(c *Controller) {
		if cfg != nil {
			c.controlTLSConfig = cfg.Clone()
		}
	}
}

// WithDERPTLSConfig sets a custom TLS config for network DERP client connections.
func WithDERPTLSConfig(cfg *tls.Config) ControllerOption {
	return func(c *Controller) {
		if cfg != nil {
			c.derpTLSConfig = cfg.Clone()
		}
	}
}

// MapUpdateCh returns a channel signaled whenever a streaming ts2021 control
// client delivers an asynchronous netmap delta.
func (c *Controller) MapUpdateCh() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.mapUpdateCh
}

func (c *Controller) signalMapUpdate() {
	if c == nil || c.mapUpdateCh == nil {
		return
	}
	select {
	case c.mapUpdateCh <- struct{}{}:
	default:
	}
}

func configureControlClient(ctrl ControlClient, proto string, id nodeIdentity, tlsCfg *tls.Config, onMapUpdate func()) {
	if ctrl == nil {
		return
	}
	if p, ok := ctrl.(controlProtocolConfigurator); ok {
		p.SetProtocol(proto)
	}
	if tc, ok := ctrl.(interface{ SetTLSConfig(*tls.Config) }); ok && tlsCfg != nil {
		tc.SetTLSConfig(tlsCfg)
	}
	if kc, ok := ctrl.(controlKeyConfigurator); ok {
		kc.SetMachineKey(id.machinePriv, id.machinePub)
		kc.SetNodeKey(id.nodePriv, id.nodePub)
	}
	if mr, ok := ctrl.(mapUpdateRegistrar); ok && onMapUpdate != nil {
		mr.SetMapUpdateCallback(onMapUpdate)
	}
}

func closeDERPTransport(tr DERPTransport) {
	if tr == nil {
		return
	}
	if closer, ok := tr.(io.Closer); ok {
		_ = closer.Close()
	}
}

// SetDERPRecvHandler binds or replaces the inbound DERP payload callback.
func (c *Controller) SetDERPRecvHandler(fn DERPRecvHandler) {
	c.mu.Lock()
	c.derpRecvFn = fn
	c.mu.Unlock()
}

// derpTransportProvider is optionally implemented by ControlClient (e.g., *HTTPControlClient)
// to supply a bidirectional relay transport bound to the coordination server.
type derpTransportProvider interface {
	DERPTransport() DERPTransport
}

// idleConnCloser is optionally implemented by ControlClient (e.g., *HTTPControlClient)
// so idle HTTP keep-alive connections are released when a client is discarded.
type idleConnCloser interface {
	CloseIdleConnections()
}

func closeIdleControlClient(ctrl ControlClient) {
	if ctrl == nil {
		return
	}
	if closer, ok := ctrl.(idleConnCloser); ok {
		closer.CloseIdleConnections()
	}
}

func closeControlClient(ctrl ControlClient) {
	if ctrl == nil {
		return
	}
	if closer, ok := ctrl.(io.Closer); ok {
		_ = closer.Close()
		return
	}
	if closer, ok := ctrl.(idleConnCloser); ok {
		closer.CloseIdleConnections()
	}
}

// activeDERPTransportLocked returns the active DERP transport and whether it is ready.
// Caller holds c.mu.
func (c *Controller) activeDERPTransportLocked() (DERPTransport, bool) {
	if c.derp != nil {
		return inProcessDERPTransport{relay: c.derp}, true
	}
	if c.derpTransport != nil {
		return c.derpTransport, c.derpTransport.Ready()
	}
	return nil, false
}

// syncControlDERP binds or updates a coordinator-provided DERP transport outside
// c.mu (serialized by c.opMu) so NetworkDERPClient lifecycle and control-client
// locks never nest inside c.mu.
func (c *Controller) syncControlDERP(ctrl ControlClient, regions []DERPRegion) {
	c.mu.Lock()
	if c.derp != nil || c.derpExplicit || !c.haActive || c.control != ctrl {
		c.mu.Unlock()
		return
	}
	existingTr := c.derpTransport
	nodePriv := c.nodePriv
	nodePub := c.nodePub
	derpTLS := c.derpTLSConfig
	c.mu.Unlock()

	var (
		nextTr     DERPTransport
		replaceTr  bool
		closeStale DERPTransport
	)

	if len(regions) == 0 || ctrl == nil {
		replaceTr = true
		nextTr = nil
	} else if ind, ok := ctrl.(networkDERPIndicator); ok && ind.UsesNetworkDERP() {
		home, usable := SelectHomeDERPRegion(regions, 0)
		if usable {
			if pd, ok := ctrl.(interface{ SetPreferredDERP(uint16) }); ok {
				pd.SetPreferredDERP(home.RegionID)
			}
			if existing, ok := existingTr.(*NetworkDERPClient); ok && existing != nil && existing.nodePub == nodePub {
				existing.UpdateRegions(regions)
				return
			}
			if !nodePriv.IsZero() && !nodePub.IsZero() {
				nc, err := NewNetworkDERPClient(DERPClientConfig{
					NodePriv:  nodePriv,
					NodePub:   nodePub,
					Regions:   regions,
					TLSConfig: derpTLS,
				})
				if err != nil {
					c.recordError(err)
					return
				}
				replaceTr = true
				nextTr = nc
			}
		} else {
			// All regions avoided or no usable DERP endpoints: tear down network DERP.
			if existing, ok := existingTr.(*NetworkDERPClient); ok && existing != nil {
				existing.UpdateRegions(regions)
			}
			replaceTr = true
			nextTr = nil
		}
	} else if provider, ok := ctrl.(derpTransportProvider); ok {
		if _, isNet := existingTr.(*NetworkDERPClient); isNet || existingTr == nil {
			tr := provider.DERPTransport()
			if ht, ok := tr.(*httpDERPTransport); ok {
				ht.SetReady(true)
			}
			replaceTr = true
			nextTr = tr
		} else if ht, ok := existingTr.(*httpDERPTransport); ok {
			ht.SetReady(true)
		}
	}

	if !replaceTr {
		return
	}
	c.mu.Lock()
	if c.derp != nil || c.derpExplicit || !c.haActive || c.control != ctrl {
		c.mu.Unlock()
		closeDERPTransport(nextTr)
		return
	}
	closeStale = c.derpTransport
	c.derpTransport = nextTr
	c.mu.Unlock()
	if closeStale != nextTr {
		closeDERPTransport(closeStale)
	}
}

// recordPeerDERPActiveLocked stamps recent DERP traffic for peerPubHex while
// enforcing the bounded maxPeerDERPActive map cap. Caller holds c.mu.
func (c *Controller) recordPeerDERPActiveLocked(peerPubHex string, now time.Time) {
	if peerPubHex == "" {
		return
	}
	if c.peerDERPActive == nil {
		c.peerDERPActive = make(map[string]time.Time)
	}
	if _, exists := c.peerDERPActive[peerPubHex]; !exists && len(c.peerDERPActive) >= maxPeerDERPActive {
		var oldestKey string
		var oldestTS time.Time
		first := true
		for k, ts := range c.peerDERPActive {
			if first || ts.Before(oldestTS) {
				oldestKey, oldestTS, first = k, ts, false
			}
		}
		if !first {
			delete(c.peerDERPActive, oldestKey)
		}
	}
	c.peerDERPActive[peerPubHex] = now
}

// RelayViaDERP sends a payload to peerPubHex through the configured DERP relay
// fallback when direct UDP connectivity is unavailable. Refused on HA standby (#19619).
func (c *Controller) RelayViaDERP(peerPubHex string, payload []byte) error {
	return c.RelayViaDERPContext(context.Background(), peerPubHex, payload)
}

// RelayViaDERPContext sends a payload to peerPubHex through the configured DERP
// relay honoring caller context cancellation (bounded by stopDeregisterTimeout)
// so shutdown cancels immediately without stalling (#19619).
func (c *Controller) RelayViaDERPContext(ctx context.Context, peerPubHex string, payload []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	tr, ready := c.activeDERPTransportLocked()
	haActive := c.haActive
	selfPub := c.nodePub.Hex()
	var peerRegion uint16
	for i := range c.peers {
		if c.peers[i].PublicKeyHex == peerPubHex {
			peerRegion = c.peers[i].DERPRegion
			break
		}
	}
	c.mu.Unlock()
	if !haActive {
		return errors.New("tailscale: DERP relay refused on HA standby")
	}
	if tr == nil {
		return errors.New("tailscale: no DERP relay configured")
	}
	if !ready {
		return errors.New("tailscale: DERP relay unavailable")
	}
	rctx, cancel := context.WithTimeout(ctx, stopDeregisterTimeout)
	defer cancel()
	var err error
	if rtr, ok := tr.(RegionAwareDERPTransport); ok && peerRegion > 0 {
		err = rtr.SendToRegion(rctx, peerRegion, selfPub, peerPubHex, payload)
	} else {
		err = tr.Send(rctx, selfPub, peerPubHex, payload)
	}
	if err == nil {
		now := c.nowFn()
		c.mu.Lock()
		c.derpFallbacks++
		c.recordPeerDERPActiveLocked(peerPubHex, now)
		c.mu.Unlock()
	} else if !errors.Is(err, context.Canceled) && !errors.Is(err, ErrDERPUnsupported) {
		c.recordError(fmt.Errorf("tailscale derp relay to %s: %w", peerPubHex, err))
	}
	return err
}

// DrainDERPRelay drains up to max inbound relayed frames from the active DERP
// transport, processing relayed DISCO packets, injecting relayed WireGuard
// handshakes/transport data into userspace-dp, and delivering payloads to any
// registered DERPRecvHandler (#19619).
func (c *Controller) DrainDERPRelay(ctx context.Context, max int) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	c.mu.Lock()
	tr, ready := c.activeDERPTransportLocked()
	haActive := c.haActive
	registered := c.registered
	selfPub := c.nodePub
	discoPriv := c.discoPriv
	discoPub := c.discoPub
	discoSendFn := c.discoSendFn
	recvFn := c.derpRecvFn
	dp := c.dp
	c.mu.Unlock()

	if !haActive || !registered || selfPub.IsZero() || tr == nil || !ready {
		return 0, nil
	}
	if max <= 0 {
		max = 64
	}
	frames, err := tr.Recv(ctx, selfPub.Hex(), max)
	if err != nil {
		if errors.Is(err, ErrDERPUnsupported) {
			// Coordination server does not implement HTTP DERP relay endpoints;
			// transport is now marked unsupported so periodic polling stops cleanly.
			return 0, nil
		}
		if !errors.Is(err, context.Canceled) {
			c.recordError(fmt.Errorf("tailscale derp recv: %w", err))
		}
		return 0, err
	}
	injector, hasInjector := dp.(derpDataplaneInjector)
	processed := 0
	now := c.nowFn()
	for _, f := range frames {
		if ctx.Err() != nil {
			break
		}
		if len(f.Payload) == 0 {
			continue
		}
		if f.FromPubHex != "" && c.isKnownPeer(f.FromPubHex) {
			c.mu.Lock()
			c.recordPeerDERPActiveLocked(f.FromPubHex, now)
			c.mu.Unlock()
		}
		if IsDisco(f.Payload) {
			_, replies := c.processAuthenticatedDisco(netip.AddrPort{}, f.Payload, discoPriv, discoPub, discoSendFn)
			for _, pong := range replies {
				if len(pong) > 0 && len(f.Payload) >= len(DiscoMagic)+32 {
					var senderDisco Key
					copy(senderDisco[:], f.Payload[len(DiscoMagic):len(DiscoMagic)+32])
					if peerPub := c.peerPubByDiscoHex(senderDisco.Hex()); peerPub != "" {
						_ = c.RelayViaDERPContext(ctx, peerPub, pong)
					}
				}
			}
		} else {
			if hasInjector {
				_, _ = injector.TailscaleInjectDERP(dpuserspace.TailscaleDerpInjectRequest{
					FromPubHex: f.FromPubHex,
					PayloadHex: hex.EncodeToString(f.Payload),
				})
			}
			if recvFn != nil {
				recvFn(f.Payload)
			}
		}
		processed++
	}
	if processed > 0 {
		c.mu.Lock()
		c.derpRxPackets += uint64(processed)
		c.mu.Unlock()
	}
	return processed, nil
}

func (c *Controller) peerPubByDiscoHex(discoHex string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.peers {
		if p.DiscoKeyHex == discoHex {
			return p.PublicKeyHex
		}
	}
	return ""
}

func (c *Controller) isKnownPeer(pubKeyHex string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.peers {
		if p.PublicKeyHex == pubKeyHex {
			return true
		}
	}
	return false
}

// handlePuntedDERP handles an internally originated `"derp_egress"` punt from
// userspace-dp: `"DERP" (4B) || dst_peer_pubkey (32B) || encrypted_wg_payload`.
// Verifies dst_peer_pubkey belongs to a known active peer to prevent open relay (#19619).
func (c *Controller) handlePuntedDERP(ctx context.Context, raw []byte) error {
	if len(raw) <= 4+32 || string(raw[:4]) != "DERP" {
		return nil
	}
	dstPubHex := hex.EncodeToString(raw[4 : 4+32])
	if !c.isKnownPeer(dstPubHex) {
		return fmt.Errorf("tailscale derp egress rejected: unknown peer %s", dstPubHex)
	}
	return c.RelayViaDERPContext(ctx, dstPubHex, raw[4+32:])
}
