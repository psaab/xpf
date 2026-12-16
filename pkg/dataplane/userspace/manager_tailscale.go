package userspace

import (
	"errors"
	"log/slog"
)

// tailscaleReplayCache retains the desired Tailscale AF_XDP claim, peer
// metadata (WITHOUT raw symmetric session keys!), and any owed retry debt
// (claim/peers replay failure #20181 or failed release #20184) so helper
// startup, transient control-socket errors, and crash-recovery respawns
// automatically converge Tailscale termination (#19578).
type tailscaleReplayCache struct {
	claim          *TailscaleClaimRequest
	peers          *TailscalePeerSyncRequest
	claimPending   bool
	peersPending   bool
	releasePending *TailscaleClaimRequest
	replayHook     func()
}

func cloneTailscaleClaim(req TailscaleClaimRequest) *TailscaleClaimRequest {
	cp := req
	return &cp
}

func cloneTailscalePacketFilter(rules []TailscaleFilterRuleWire) []TailscaleFilterRuleWire {
	if rules == nil {
		return nil
	}
	out := make([]TailscaleFilterRuleWire, len(rules))
	for i, r := range rules {
		out[i] = TailscaleFilterRuleWire{
			SrcIPs:   append([]string(nil), r.SrcIPs...),
			DstPorts: append([]TailscaleNetPortRangeWire(nil), r.DstPorts...),
			IPProto:  append([]uint8(nil), r.IPProto...),
		}
	}
	return out
}

// cloneTailscalePeerSyncForReplay clones peer metadata while stripping raw
// symmetric session keys (TailscaleSendKeyHex/TailscaleRecvKeyHex/LocalIndex/
// PeerIndex/Initiator) so a crash-recovered helper whose TX counter resets to 0
// NEVER replays stale raw keys at nonce 0!
func cloneTailscalePeerSyncForReplay(req TailscalePeerSyncRequest) *TailscalePeerSyncRequest {
	cp := TailscalePeerSyncRequest{
		Interface:            req.Interface,
		Peers:                make([]TailscalePeerWire, len(req.Peers)),
		PacketFilterEnforced: req.PacketFilterEnforced,
		PacketFilter:         cloneTailscalePacketFilter(req.PacketFilter),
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
// holds m.mu. On claim or peer failure, retains pending replay debt (#20181)
// and still triggers replayHook so steady-state polls converge automatically.
func (m *Manager) replayTailscaleStateLocked() {
	if m.tailscaleReplay == nil || m.proc == nil {
		return
	}
	if m.tailscaleReplay.releasePending != nil {
		// A fresh helper has no live claim; owed release is satisfied by respawn.
		m.tailscaleReplay.releasePending = nil
	}
	if m.tailscaleReplay.claim != nil {
		m.tailscaleReplay.claimPending = true
	}
	if m.tailscaleReplay.peers != nil {
		m.tailscaleReplay.peersPending = true
	}
	m.flushPendingTailscaleReplayLocked(true)
}

// flushPendingTailscaleReplayLocked retries any owed Tailscale release, claim,
// or peer-sync replay debt on the running helper. Caller holds m.mu.
func (m *Manager) flushPendingTailscaleReplayLocked(fireHook bool) {
	if m.tailscaleReplay == nil || (m.proc == nil && m.controlLockedTransportHook == nil) {
		return
	}
	rc := m.tailscaleReplay
	if rc.releasePending != nil {
		rel := *rc.releasePending
		if _, err := m.requestDetailedLocked(ControlRequest{
			Type:           "tailscale_claim",
			SuppressStatus: true,
			Tailscale: &TailscaleControlRequest{
				Claim: &rel,
			},
		}); err != nil {
			slog.Warn("userspace: failed to flush pending tailscale release",
				"interface", rel.Interface, "err", err)
			return
		}
		rc.releasePending = nil
	}

	hookNeeded := false
	if rc.claimPending && rc.claim != nil {
		claim := *rc.claim
		if _, err := m.requestDetailedLocked(ControlRequest{
			Type:           "tailscale_claim",
			SuppressStatus: true,
			Tailscale: &TailscaleControlRequest{
				Claim: &claim,
			},
		}); err != nil {
			slog.Warn("userspace: failed to replay tailscale claim on helper bring-up",
				"interface", claim.Interface, "err", err)
			if fireHook && rc.replayHook != nil {
				hook := rc.replayHook
				go hook()
			}
			return
		}
		rc.claimPending = false
		hookNeeded = true
	}
	if rc.peersPending && rc.peers != nil && !rc.claimPending {
		peers := *cloneTailscalePeerSyncForReplay(*rc.peers)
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
			rc.peersPending = false
			hookNeeded = true
		}
	}
	if fireHook && hookNeeded && rc.replayHook != nil {
		hook := rc.replayHook
		go hook()
	}
}

func (m *Manager) hasPendingTailscaleReplayLocked() bool {
	if m.tailscaleReplay == nil {
		return false
	}
	return m.tailscaleReplay.claimPending ||
		m.tailscaleReplay.peersPending ||
		m.tailscaleReplay.releasePending != nil
}

// TailscaleClaim claims/updates (or releases) the Tailscale UDP transport port
// and fast-path configuration on `xpf-userspace-dp`, caching the desired claim
// for replay on helper startup and crash-recovery respawns (#19578).
// On release failure while a helper is running, retains releasePending debt so
// subsequent retries release the helper claim (#20184).
func (m *Manager) TailscaleClaim(req TailscaleClaimRequest) (*TailscaleStatusWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tailscaleReplay == nil {
		m.tailscaleReplay = &tailscaleReplayCache{}
	}
	if req.Release {
		m.tailscaleReplay.claim = nil
		m.tailscaleReplay.peers = nil
		m.tailscaleReplay.claimPending = false
		m.tailscaleReplay.peersPending = false
		if m.proc == nil && m.controlLockedTransportHook == nil {
			m.tailscaleReplay.releasePending = nil
			return nil, nil
		}
		resp, err := m.requestDetailedLocked(ControlRequest{
			Type:           "tailscale_claim",
			SuppressStatus: true,
			Tailscale: &TailscaleControlRequest{
				Claim: &req,
			},
		})
		if err != nil {
			m.tailscaleReplay.releasePending = cloneTailscaleClaim(req)
			return nil, err
		}
		m.tailscaleReplay.releasePending = nil
		if resp.Tailscale == nil {
			return nil, nil
		}
		return resp.Tailscale.Status, nil
	}

	m.tailscaleReplay.releasePending = nil
	m.tailscaleReplay.claim = cloneTailscaleClaim(req)
	if m.proc == nil && m.controlLockedTransportHook == nil {
		m.tailscaleReplay.claimPending = true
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
		m.tailscaleReplay.claimPending = true
		return nil, err
	}
	m.tailscaleReplay.claimPending = false
	if resp.Tailscale == nil {
		return nil, nil
	}
	return resp.Tailscale.Status, nil
}

// TailscaleSyncPeers pushes Tailscale peer endpoints, AllowedIPs, PacketFilter,
// and `#19592` WireGuard session keys to `xpf-userspace-dp`, caching the
// accepted peer set for replay on helper crash recovery (#20163).
func (m *Manager) TailscaleSyncPeers(req TailscalePeerSyncRequest) (*TailscaleStatusWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tailscaleReplay == nil {
		m.tailscaleReplay = &tailscaleReplayCache{}
	}
	if m.proc == nil && m.controlLockedTransportHook == nil {
		m.tailscaleReplay.peers = cloneTailscalePeerSyncForReplay(req)
		m.tailscaleReplay.peersPending = true
		return nil, errors.New("userspace dataplane helper not running")
	}
	// If a prior helper-respawn claim replay failed (#20181), flush it before
	// syncing peers so the helper has an active claim ready.
	if m.tailscaleReplay.claimPending && m.tailscaleReplay.claim != nil {
		m.flushPendingTailscaleReplayLocked(false)
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "tailscale_sync_peers",
		SuppressStatus: true,
		Tailscale: &TailscaleControlRequest{
			PeerSync: &req,
		},
	})
	if err != nil {
		// Do not overwrite the last accepted replay snapshot with a rejected request (#20163).
		return nil, err
	}
	m.tailscaleReplay.peers = cloneTailscalePeerSyncForReplay(req)
	m.tailscaleReplay.peersPending = false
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
	if m.hasPendingTailscaleReplayLocked() {
		m.flushPendingTailscaleReplayLocked(true)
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
	if m.hasPendingTailscaleReplayLocked() {
		m.flushPendingTailscaleReplayLocked(true)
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
