package tailscale

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// DERPRecvHandler receives inbound frames delivered over the active DERP relay.
type DERPRecvHandler func(payload []byte)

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

// attachControlDERPLocked binds a coordinator-provided DERP transport when no
// explicit DERPRelay/DERPTransport was injected and DERPRegions are advertised.
// Caller holds c.mu.
func (c *Controller) attachControlDERPLocked(ctrl ControlClient, regions []DERPRegion) {
	if c.derp != nil || c.derpExplicit {
		return
	}
	if len(regions) == 0 || ctrl == nil {
		c.derpTransport = nil
		return
	}
	if provider, ok := ctrl.(derpTransportProvider); ok {
		if c.derpTransport == nil {
			tr := provider.DERPTransport()
			if ht, ok := tr.(*httpDERPTransport); ok {
				ht.SetReady(true)
			}
			c.derpTransport = tr
		} else if ht, ok := c.derpTransport.(*httpDERPTransport); ok {
			ht.SetReady(true)
		}
	}
}

// RelayViaDERP sends a payload to peerPubHex through the configured DERP relay
// fallback when direct UDP connectivity is unavailable. Refused on HA standby (#19619).
func (c *Controller) RelayViaDERP(peerPubHex string, payload []byte) error {
	c.mu.Lock()
	tr, ready := c.activeDERPTransportLocked()
	haActive := c.haActive
	selfPub := c.nodePub.Hex()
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
	ctx, cancel := context.WithTimeout(context.Background(), stopDeregisterTimeout)
	defer cancel()
	err := tr.Send(ctx, selfPub, peerPubHex, payload)
	if err == nil {
		now := c.nowFn()
		c.mu.Lock()
		c.derpFallbacks++
		if c.peerDERPActive == nil {
			c.peerDERPActive = make(map[string]time.Time)
		}
		c.peerDERPActive[peerPubHex] = now
		c.mu.Unlock()
	} else {
		c.recordError(fmt.Errorf("tailscale derp relay to %s: %w", peerPubHex, err))
	}
	return err
}

// DrainDERPRelay drains up to max inbound relayed frames from the active DERP
// transport, processing relayed DISCO packets and delivering payloads to the
// registered DERPRecvHandler (#19619).
func (c *Controller) DrainDERPRelay(ctx context.Context, max int) (int, error) {
	c.mu.Lock()
	tr, ready := c.activeDERPTransportLocked()
	haActive := c.haActive
	registered := c.registered
	selfPub := c.nodePub
	discoPriv := c.discoPriv
	discoPub := c.discoPub
	recvFn := c.derpRecvFn
	c.mu.Unlock()

	if !haActive || !registered || selfPub.IsZero() || tr == nil || !ready {
		return 0, nil
	}
	if max <= 0 {
		max = 64
	}
	frames, err := tr.Recv(ctx, selfPub.Hex(), max)
	if err != nil {
		c.recordError(fmt.Errorf("tailscale derp recv: %w", err))
		return 0, err
	}
	processed := 0
	for _, f := range frames {
		if len(f.Payload) == 0 {
			continue
		}
		if IsDisco(f.Payload) {
			_, pong := c.processAuthenticatedDisco(netip.AddrPort{}, f.Payload, discoPriv, discoPub)
			if len(pong) > 0 && len(f.Payload) >= len(DiscoMagic)+32 {
				var senderDisco Key
				copy(senderDisco[:], f.Payload[len(DiscoMagic):len(DiscoMagic)+32])
				if peerPub := c.peerPubByDiscoHex(senderDisco.Hex()); peerPub != "" {
					_ = c.RelayViaDERP(peerPub, pong)
				}
			}
		} else if recvFn != nil {
			recvFn(f.Payload)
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

// handlePuntedDERP handles a `"DERP"`-framed punt from userspace-dp:
// `"DERP" (4B) || dst_peer_pubkey (32B) || encrypted_wg_payload` (#19619).
func (c *Controller) handlePuntedDERP(raw []byte) error {
	if len(raw) <= 4+32 || string(raw[:4]) != "DERP" {
		return nil
	}
	dstPubHex := hex.EncodeToString(raw[4 : 4+32])
	return c.RelayViaDERP(dstPubHex, raw[4+32:])
}
