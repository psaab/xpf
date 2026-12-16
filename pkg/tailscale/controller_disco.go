package tailscale

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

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

// processAuthenticatedDisco verifies an inbound DISCO packet with full NaCl-box
// authentication (XSalsa20-Poly1305 after box.Precompute, no AAD, #19967) using
// the peer's registered DISCO key before updating ActiveEndpoint or replying.
func (c *Controller) processAuthenticatedDisco(from netip.AddrPort, raw []byte, localDiscoPriv, localDiscoPub Key, directSend DiscoSender) (updated bool, replies [][]byte) {
	if !IsDisco(raw) || len(raw) < len(DiscoMagic)+32 || localDiscoPriv.IsZero() {
		return false, nil
	}
	var sender Key
	copy(sender[:], raw[len(DiscoMagic):len(DiscoMagic)+32])
	senderHex := sender.Hex()

	c.mu.Lock()
	peerIdx := -1
	var peerDiscoPub Key
	localNodePub := c.nodePub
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

	// Compute NaCl-box precomputed shared key (X25519 + HSalsa20) and verify tag (#19967).
	shared, err := DeriveDiscoShared(localDiscoPriv, peerDiscoPub)
	if err != nil {
		return false, nil
	}
	defer shared.Zero()

	pkt, err := UnmarshalDiscoPacket(raw, shared)
	if err != nil || pkt.SenderKey != peerDiscoPub {
		// Unauthenticated / forged DISCO frame -> count and reject without touching peer state.
		c.mu.Lock()
		c.discoAuthFailures++
		c.mu.Unlock()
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

	switch pkt.Type {
	case DiscoMsgPing:
		if p, err := MarshalDiscoPong(localDiscoPub, shared, pkt.TxID, from); err == nil {
			replies = append(replies, p)
		}
	case DiscoMsgCallMeMaybe:
		// CallMeMaybe carries candidate peer endpoints for direct hole-punching (#19967).
		if directSend != nil && len(pkt.MyNumber) > 0 {
			const maxProbeEndpoints = 8
			for idx, ep := range pkt.MyNumber {
				if idx >= maxProbeEndpoints {
					break
				}
				if valid, ok := sanitizeEndpoint(ep); ok {
					var txID [12]byte
					if _, err := rand.Read(txID[:]); err == nil {
						if ping, err := MarshalDiscoPing(localDiscoPub, shared, txID, localNodePub, 0); err == nil {
							_ = directSend(valid, ping)
						}
					}
				}
			}
		}
		if from.IsValid() {
			if p, err := MarshalDiscoPong(localDiscoPub, shared, pkt.TxID, from); err == nil {
				replies = append(replies, p)
			}
		}
	}
	return updated, replies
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
