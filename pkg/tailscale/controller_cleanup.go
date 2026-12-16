package tailscale

import (
	"context"
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// maxDataplaneAllowedIPsPerPeer mirrors userspace-dp's MAX_ALLOWED_IPS_PER_PEER (#20163).
const maxDataplaneAllowedIPsPerPeer = 256

// pendingDataplaneRelease tracks an owed dataplane release / route withdrawal
// after a failed Stop/delete RPC so a deleted service never leaves a live
// helper terminating tailnet peers (#20184).
type pendingDataplaneRelease struct {
	gen             uint64
	iface           string
	routingInstance string
	releaseDP       bool
	withdrawRoutes  bool
}

// HasPendingRelease reports whether an earlier Stop/service deletion failed to
// release the userspace dataplane claim or withdraw local routes (#20184).
func (c *Controller) HasPendingRelease() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pendingRelease != nil && (c.cfg == nil || !c.haActive)
}

// RetryPendingRelease retries any owed dataplane release / route withdrawal
// from an earlier failed Stop/service deletion (#20184).
func (c *Controller) RetryPendingRelease(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.retryPendingReleaseOp(ctx)
}

func (c *Controller) retryPendingReleaseOp(_ context.Context) error {
	c.mu.Lock()
	if c.pendingRelease == nil || (c.cfg != nil && c.haActive) {
		c.mu.Unlock()
		return nil
	}
	pending := *c.pendingRelease
	dp := c.dp
	routes := c.routes
	c.mu.Unlock()

	var errs []string
	if pending.releaseDP && dp != nil {
		if _, err := dp.TailscaleClaim(dpuserspace.TailscaleClaimRequest{
			Interface: pending.iface,
			Release:   true,
		}); err != nil {
			errs = append(errs, fmt.Sprintf("release dataplane: %s", SanitizeError(err.Error())))
		} else {
			pending.releaseDP = false
		}
	} else if dp == nil {
		pending.releaseDP = false
	}
	if pending.withdrawRoutes && routes != nil {
		if err := routes.SyncTailscaleRoutes(pending.iface, pending.routingInstance, nil); err != nil {
			errs = append(errs, fmt.Sprintf("withdraw routes: %s", SanitizeError(err.Error())))
		} else {
			pending.withdrawRoutes = false
		}
	} else if routes == nil {
		pending.withdrawRoutes = false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if (c.cfg != nil && c.haActive) || c.pendingRelease == nil || c.pendingRelease.gen != pending.gen {
		return nil
	}
	if pending.releaseDP || pending.withdrawRoutes {
		cp := pending
		c.pendingRelease = &cp
		c.lastErr = SanitizeError(strings.Join(errs, "; "))
		return fmt.Errorf("tailscale release retry incomplete: %s", strings.Join(errs, "; "))
	}
	c.pendingRelease = nil
	c.lastErr = ""
	return nil
}

// invalidateExpiredSessionOp clears registration trust, withdraws local routes,
// and evicts dataplane peers when the control plane rejects/expires the node
// session (#19969). Caller holds c.opMu.
func (c *Controller) invalidateExpiredSessionOp(cfg *config.TailscaleConfig, cause error) {
	c.mu.Lock()
	dp := c.dp
	routes := c.routes
	c.registered = false
	c.ackedRegCfg = nil
	c.ackedNodePub.Zero()
	c.ackedEndpoints = nil
	c.peers = nil
	c.selfIPs = nil
	c.acceptedRoutes = nil
	c.hasPacketFilter = false
	c.packetFilter = nil
	clear(c.learnedEndpoints)
	clear(c.mapEndpoints)
	clear(c.peerDERPActive)
	if cause != nil {
		c.lastErr = SanitizeError(cause.Error())
	}
	c.mu.Unlock()

	if dp != nil && cfg != nil {
		_, _ = dp.TailscaleSyncPeers(dpuserspace.TailscalePeerSyncRequest{
			Interface: cfg.Interface,
			Peers:     nil,
		})
	}
	if routes != nil && cfg != nil {
		_ = routes.SyncTailscaleRoutes(cfg.Interface, cfg.RoutingInstance, nil)
	}
}

// buildWirePeers validates and converts peers for userspace-dp sync (#20163):
// invalid/unspecified/zoned endpoints degrade to DERP-only (""), while peers
// with invalid/zero pubkeys or exceeding maxDataplaneAllowedIPsPerPeer are
// omitted and reported rather than poisoning the whole snapshot or installing
// blackhole routes for un-admitted peers.
func buildWirePeers(peers []PeerInfo) (wirePeers []dpuserspace.TailscalePeerWire, admitted []PeerInfo, refused []string) {
	wirePeers = make([]dpuserspace.TailscalePeerWire, 0, len(peers))
	admitted = make([]PeerInfo, 0, len(peers))
	for _, p := range peers {
		k, err := ParseKeyHex(p.PublicKeyHex)
		if err != nil || k.IsZero() {
			refused = append(refused, fmt.Sprintf("peer %q refused: invalid or zero public key", p.PublicKeyHex))
			continue
		}
		if len(p.AllowedIPs) > maxDataplaneAllowedIPsPerPeer {
			refused = append(refused, fmt.Sprintf("peer %s refused: %d allowed IPs exceeds cap %d",
				p.PublicKeyHex[:min(12, len(p.PublicKeyHex))], len(p.AllowedIPs), maxDataplaneAllowedIPsPerPeer))
			continue
		}
		ep := ""
		if valid, ok := sanitizeEndpoint(p.ActiveEndpoint); ok {
			ep = valid.String()
		} else {
			for _, cand := range p.Endpoints {
				if valid, ok := sanitizeEndpoint(cand); ok {
					ep = valid.String()
					break
				}
			}
		}
		allowed := make([]string, 0, len(p.AllowedIPs))
		for _, a := range p.AllowedIPs {
			if a.IsValid() {
				allowed = append(allowed, a.Masked().String())
			}
		}
		wirePeers = append(wirePeers, dpuserspace.TailscalePeerWire{
			PublicKeyHex: p.PublicKeyHex,
			Endpoint:     ep,
			AllowedIPs:   allowed,
			DERPRegion:   p.DERPRegion,
		})
		admitted = append(admitted, p)
	}
	return wirePeers, admitted, refused
}
