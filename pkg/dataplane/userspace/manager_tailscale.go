package userspace

import (
	"errors"
	"log/slog"
)

// tailscaleReplayCache retains the desired Tailscale AF_XDP claim and peer
// metadata (WITHOUT raw symmetric session keys!) so helper startup and
// crash-recovery respawns automatically restore active Tailscale termination
// and negotiate fresh Noise IK handshakes instead of reusing nonce 0 (#19578).
type tailscaleReplayCache struct {
	claim      *TailscaleClaimRequest
	peers      *TailscalePeerSyncRequest
	replayHook func()
}

func cloneTailscaleClaim(req TailscaleClaimRequest) *TailscaleClaimRequest {
	cp := req
	return &cp
}

// cloneTailscalePeerSyncForReplay clones peer metadata while stripping raw
// symmetric session keys (TailscaleSendKeyHex/TailscaleRecvKeyHex/LocalIndex/
// PeerIndex/Initiator) so a crash-recovered helper whose TX counter resets to 0
// NEVER replays stale raw keys at nonce 0!
func cloneTailscalePeerSyncForReplay(req TailscalePeerSyncRequest) *TailscalePeerSyncRequest {
	cp := TailscalePeerSyncRequest{
		Interface: req.Interface,
		Peers:     make([]TailscalePeerWire, len(req.Peers)),
	}
	for i, p := range req.Peers {
		cp.Peers[i] = TailscalePeerWire{
			PublicKeyHex: p.PublicKeyHex,
			Endpoint:     p.Endpoint,
			AllowedIPs:   append([]string(nil), p.AllowedIPs...),
			DERPRegion:   p.DERPRegion,
			Remove:       p.Remove,
		}
	}
	return &cp
}

// SetTailscaleReplayHook registers an optional callback invoked asynchronously
// after Tailscale state is replayed to a newly started/respawned helper so the
// controller can trigger a fresh control-plane/peer resync.
func (m *Manager) SetTailscaleReplayHook(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tailscaleReplay == nil {
		m.tailscaleReplay = &tailscaleReplayCache{}
	}
	m.tailscaleReplay.replayHook = fn
}

// replayTailscaleStateLocked replays cached Tailscale claim and key-stripped
// peer metadata to a freshly started or crash-recovered helper process. Caller
// holds m.mu.
func (m *Manager) replayTailscaleStateLocked() {
	if m.tailscaleReplay == nil || m.proc == nil {
		return
	}
	replayed := false
	if m.tailscaleReplay.claim != nil {
		claim := *m.tailscaleReplay.claim
		if _, err := m.requestDetailedLocked(ControlRequest{
			Type:           "tailscale_claim",
			SuppressStatus: true,
			Tailscale: &TailscaleControlRequest{
				Claim: &claim,
			},
		}); err != nil {
			slog.Warn("userspace: failed to replay tailscale claim on helper bring-up",
				"interface", claim.Interface, "err", err)
			return
		}
		replayed = true
	}
	if m.tailscaleReplay.peers != nil {
		peers := *cloneTailscalePeerSyncForReplay(*m.tailscaleReplay.peers)
		if _, err := m.requestDetailedLocked(ControlRequest{
			Type:           "tailscale_sync_peers",
			SuppressStatus: true,
			Tailscale: &TailscaleControlRequest{
				PeerSync: &peers,
			},
		}); err != nil {
			slog.Warn("userspace: failed to replay tailscale peers on helper bring-up",
				"interface", peers.Interface, "peers", len(peers.Peers), "err", err)
		} else {
			replayed = true
		}
	}
	if replayed && m.tailscaleReplay.replayHook != nil {
		hook := m.tailscaleReplay.replayHook
		go hook()
	}
}

// TailscaleClaim claims/updates (or releases) the Tailscale UDP transport port
// and fast-path configuration on `xpf-userspace-dp`, caching the desired claim
// for replay on helper startup and crash-recovery respawns (#19578).
func (m *Manager) TailscaleClaim(req TailscaleClaimRequest) (*TailscaleStatusWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.Release {
		if m.tailscaleReplay != nil {
			m.tailscaleReplay.claim = nil
			m.tailscaleReplay.peers = nil
		}
	} else {
		if m.tailscaleReplay == nil {
			m.tailscaleReplay = &tailscaleReplayCache{}
		}
		m.tailscaleReplay.claim = cloneTailscaleClaim(req)
	}
	if m.proc == nil {
		if req.Release {
			return nil, nil
		}
		return nil, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "tailscale_claim",
		SuppressStatus: true,
		Tailscale: &TailscaleControlRequest{
			Claim: &req,
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Tailscale == nil {
		return nil, nil
	}
	return resp.Tailscale.Status, nil
}

// TailscaleSyncPeers pushes Tailscale peer endpoints, AllowedIPs, and `#19592`
// WireGuard session keys to `xpf-userspace-dp`, caching the desired set for
// replay on helper crash recovery.
func (m *Manager) TailscaleSyncPeers(req TailscalePeerSyncRequest) (*TailscaleStatusWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tailscaleReplay == nil {
		m.tailscaleReplay = &tailscaleReplayCache{}
	}
	m.tailscaleReplay.peers = cloneTailscalePeerSyncForReplay(req)
	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "tailscale_sync_peers",
		SuppressStatus: true,
		Tailscale: &TailscaleControlRequest{
			PeerSync: &req,
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Tailscale == nil {
		return nil, nil
	}
	return resp.Tailscale.Status, nil
}

// TailscaleDrainPunt drains DISCO/STUN/handshake control packets punted from
// the AF_XDP Tailscale UDP port claim without holding m.mu across socket IPC (#19620).
func (m *Manager) TailscaleDrainPunt(max uint32) ([]TailscalePuntPacketWire, *TailscaleStatusWire, error) {
	m.mu.Lock()
	if m.proc == nil && m.controlLockedTransportHook == nil {
		m.mu.Unlock()
		return nil, nil, errors.New("userspace dataplane helper not running")
	}
	sock := m.cfg.ControlSocket
	m.mu.Unlock()

	resp, err := m.requestDetailedAtSocket(ControlRequest{
		Type:           "tailscale_drain_punt",
		SuppressStatus: true,
		Tailscale: &TailscaleControlRequest{
			MaxPuntDrain: max,
		},
	}, sock)
	if err != nil {
		return nil, nil, err
	}
	if resp.Tailscale == nil {
		return nil, nil, nil
	}
	return resp.Tailscale.Punted, resp.Tailscale.Status, nil
}

// TailscaleInjectDERP delivers an inbound DERP-relayed WireGuard handshake or
// encrypted transport payload to `xpf-userspace-dp` off m.mu (#19619).
func (m *Manager) TailscaleInjectDERP(req TailscaleDerpInjectRequest) (*TailscaleStatusWire, error) {
	m.mu.Lock()
	if m.proc == nil && m.controlLockedTransportHook == nil {
		m.mu.Unlock()
		return nil, errors.New("userspace dataplane helper not running")
	}
	sock := m.cfg.ControlSocket
	m.mu.Unlock()

	resp, err := m.requestDetailedAtSocket(ControlRequest{
		Type:           "tailscale_inject_derp",
		SuppressStatus: true,
		Tailscale: &TailscaleControlRequest{
			DERPInject: &req,
		},
	}, sock)
	if err != nil {
		return nil, err
	}
	if resp.Tailscale == nil {
		return nil, nil
	}
	return resp.Tailscale.Status, nil
}

// TailscaleStatus queries live Tailscale AF_XDP fast-path status and counters
// without holding m.mu across socket IPC (#19620).
func (m *Manager) TailscaleStatus() (*TailscaleStatusWire, error) {
	m.mu.Lock()
	if m.proc == nil && m.controlLockedTransportHook == nil {
		m.mu.Unlock()
		return nil, errors.New("userspace dataplane helper not running")
	}
	sock := m.cfg.ControlSocket
	m.mu.Unlock()

	resp, err := m.requestDetailedAtSocket(ControlRequest{
		Type:           "tailscale_status",
		SuppressStatus: true,
	}, sock)
	if err != nil {
		return nil, err
	}
	if resp.Tailscale == nil {
		return nil, nil
	}
	return resp.Tailscale.Status, nil
}

// Adapter pass-throughs for the daemon/CLI surface.

func (a *LegacyDataPlaneAdapter) TailscaleClaim(req TailscaleClaimRequest) (*TailscaleStatusWire, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.TailscaleClaim(req)
}

func (a *LegacyDataPlaneAdapter) TailscaleSyncPeers(req TailscalePeerSyncRequest) (*TailscaleStatusWire, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.TailscaleSyncPeers(req)
}

func (a *LegacyDataPlaneAdapter) TailscaleDrainPunt(max uint32) ([]TailscalePuntPacketWire, *TailscaleStatusWire, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, nil, err
	}
	return m.TailscaleDrainPunt(max)
}

func (a *LegacyDataPlaneAdapter) TailscaleInjectDERP(req TailscaleDerpInjectRequest) (*TailscaleStatusWire, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.TailscaleInjectDERP(req)
}

func (a *LegacyDataPlaneAdapter) TailscaleStatus() (*TailscaleStatusWire, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.TailscaleStatus()
}

func (a *LegacyDataPlaneAdapter) SetTailscaleReplayHook(fn func()) {
	if m, err := a.managerOrErr(); err == nil {
		m.SetTailscaleReplayHook(fn)
	}
}
