package tailscale

import (
	"net/netip"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// Status returns the merged control-plane + AF_XDP dataplane status snapshot.
// Never holds c.mu across dataplane IPC.
//
// Peer connectivity classification (#19626):
//   - offline:     coordinator reports Online == false
//   - direct:      online with a direct endpoint AND validated transport proof
//     (live dataplane session, or fresh authenticated DISCO when no
//     dataplane row contradicts it)
//   - derp:        online with ready DERP transport AND validated recent relay activity
//   - unconfirmed: online peer with candidate endpoint/region awaiting confirmed
//     direct or relay transport (or after session/path loss)
func (c *Controller) Status() Status {
	now := c.nowFn()

	c.mu.Lock()
	cfg := cloneTailscaleConfig(c.cfg)
	dp := c.dp
	ctrl := c.control
	registered := c.registered
	haActive := c.haActive
	takeoverReady := c.standbyTakeoverReady
	takeoverErr := c.standbyReadinessErr
	hasPF := c.hasPacketFilter
	pfRules := len(c.packetFilter)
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
	_, derpReady := c.activeDERPTransportLocked()
	learned := make(map[string]learnedEndpoint, len(c.learnedEndpoints))
	for k, v := range c.learnedEndpoints {
		learned[k] = v
	}
	derpActive := make(map[string]time.Time, len(c.peerDERPActive))
	for k, v := range c.peerDERPActive {
		derpActive[k] = v
	}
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

	resolvedProto := cfg.ControlProtocol
	if ctrl != nil {
		if rp, ok := ctrl.(interface{ ResolvedProtocol() string }); ok {
			if p := rp.ResolvedProtocol(); p != "" {
				resolvedProto = p
			}
		}
	}

	st := Status{
		Enabled:                true,
		State:                  state,
		Interface:              cfg.Interface,
		Hostname:               cfg.Hostname,
		LoginServer:            config.RedactURL(cfg.LoginServer),
		ControlProtocol:        resolvedProto,
		PublicKeyHex:           pubHex,
		ListenPort:             uint16(cfg.ListenPort),
		Zone:                   cfg.Zone,
		RoutingInstance:        cfg.RoutingInstance,
		HARGID:                 cfg.RedundancyGroup,
		HAActive:               haActive,
		TakeoverReady:          haActive || takeoverReady,
		TakeoverReadinessError: SanitizeError(takeoverErr),
		NoTransportChecksum:    cfg.NoTransportChecksum,
		AdvertiseExitNode:      cfg.AdvertiseExitNode,
		AcceptRoutes:           cfg.AcceptRoutes,
		PacketFilterEnforced:   hasPF,
		PacketFilterRules:      pfRules,
		DERPReady:              derpReady,
		DERPBulkShed:           true,
		LastError:              SanitizeError(lastErr),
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
		} else if len(p.Endpoints) > 0 {
			ps.Endpoint = p.Endpoints[0].String()
		}
		dpP, hasDP := dpPeers[p.PublicKeyHex]
		if hasDP {
			ps.HasSession = dpP.HasSession
			ps.RxPackets = dpP.RxPackets
			ps.TxPackets = dpP.TxPackets
		}

		le, hasLearned := learned[p.PublicKeyHex]
		freshDirectDisco := hasLearned && le.ep.IsValid() && now.Sub(le.learnedAt) <= discoEndpointTTL
		relayTS, hasRelayTS := derpActive[p.PublicKeyHex]
		freshRelay := derpReady && hasRelayTS && now.Sub(relayTS) <= discoEndpointTTL

		switch {
		case !ps.Online:
			ps.ConnectivityState = "offline"
			st.OfflinePeers++
		case ps.Endpoint != "" && (ps.HasSession || (!hasDP && freshDirectDisco)):
			ps.Direct = true
			ps.ConnectivityState = "direct"
			st.DirectPeers++
		case freshRelay:
			ps.ConnectivityState = "derp"
			st.DERPPeers++
		default:
			ps.ConnectivityState = "unconfirmed"
			st.UnconfirmedPeers++
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}
