package cluster

// PeerAlive returns whether the peer node is reachable.
func (m *Manager) PeerAlive() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.peerAlive
}

// ClearPeerHeartbeatLiveness invalidates the peer-alive bit when an accepted
// comms epoch has no heartbeat path. Peer history and advertised group state
// remain unchanged; a later accepted heartbeat sets liveness again.
func (m *Manager) ClearPeerHeartbeatLiveness() {
	m.mu.Lock()
	m.peerAlive = false
	m.mu.Unlock()
}

// peerHeartbeatFreshLocked reports whether a peer heartbeat is currently within
// the timeout window (NOT stale). It is the truth source for
// handlePeerTimeout's freshness check. Must be called with m.mu held (it
// reads m.peerHeartbeatFreshFn and m.hbReceiver).
//
// The test seam (m.peerHeartbeatFreshFn) takes precedence so tests can inject a
// fresh/stale heartbeat without a real socket. Otherwise it defers to the live
// receiver. A nil receiver (no heartbeat path wired) reports "not fresh" so the
// peer-lost transition proceeds exactly as before this re-check existed.
func (m *Manager) peerHeartbeatFreshLocked() bool {
	if m.peerHeartbeatFreshFn != nil {
		return m.peerHeartbeatFreshFn()
	}
	if m.hbReceiver != nil {
		return m.hbReceiver.peerHeartbeatFresh()
	}
	return false
}

// HeartbeatPeerAuthSeen reports whether the peer has proved it holds the shared
// control-link key, either through an authenticated heartbeat or the
// authenticated session-sync handshake (#4107). The fabric gRPC listener uses
// this process-lifetime signal for its PSK downgrade guard. Session sync also
// arms it in fabric-transport mode, where no control-link heartbeat is running.
//
// Heartbeat admission itself does NOT use this process-lifetime flag. A node
// with a local ControlLinkAuthKey rejects an unsigned heartbeat from the first
// datagram onward; the flag remains exported only for the separate gRPC
// fabric downgrade guard.
//
// #5086: this reads the Manager's process-lifetime auth state, NOT the current
// heartbeatReceiver. The flag must be sticky for the life of the process, and
// reading it off the receiver made it sticky only for the life of a heartbeat:
// StopHeartbeat nils m.hbReceiver and StartHeartbeat installs a fresh one, so
// every RestartHeartbeat (a DHCP-triggered VRF rebind retries the bind for up
// to ~5s) silently disarmed the fabric listener's downgrade-guard and re-armed
// it only after the next authenticated heartbeat landed. The state now outlives
// the socket, so the guard cannot be reset by restarting the heartbeat.
func (m *Manager) HeartbeatPeerAuthSeen() bool {
	return m.heartbeatAuthState().peerAuthenticated()
}

// noteSyncPeerAuthenticated records the process-lifetime proof that the peer
// holds an accepted PSK from an authenticated session-sync handshake (#16859).
// The same sticky signal is used by the fabric gRPC downgrade guard whether
// it arrives on heartbeat or session sync. When supplied, matchedPSK also
// feeds the #6630 rotation observation and #19348 live fabric-sync key ID:
// session sync passes a matched key only where the peer's signing choice is
// identified (the responder role); an initiator-side proof that the peer
// accepts its PSK leaves peerControlKeyID unchanged (#17891) and clears
// syncPeerControlKeyID so an older responder observation from a prior key
// epoch (e.g. connect-responder under A followed by initiator-side in-place
// rekey to B) never traps fabric-transport Step-5 finalization (#19348).
// matchedPSK is the raw PSK (never logged); only the derived controlLinkKeyID
// is stored, exactly as heartbeat admission stores it.
func (m *Manager) noteSyncPeerAuthenticated(matchedPSK ...[]byte) {
	m.heartbeatAuthState().notePeerAuthenticated()
	var matched []byte
	for _, k := range matchedPSK {
		if len(k) > 0 {
			matched = k
			break
		}
	}
	if len(matched) > 0 {
		id := controlLinkKeyID(matched)
		if id != "" {
			m.mu.Lock()
			if m.peerControlKeyID != id {
				m.peerControlKeyID = id
			}
			m.syncPeerControlKeyID = id
			m.mu.Unlock()
		}
		return
	}
	// Initiator-side handshake/upgrade proved the peer accepts our key on the
	// new epoch, not which key the peer signs with (#17891). Clear any prior
	// responder-learned syncPeerControlKeyID so fabric-mode commit preflight
	// does not enforce a stale key from before this rekey or reconnect (#19348).
	m.mu.Lock()
	m.syncPeerControlKeyID = ""
	m.mu.Unlock()
}

// noteSyncPeerDisconnected clears the connection-scoped fabric-sync peer
// signing key observation when all session-sync fabrics disconnect (#19348),
// so a subsequent reconnect (for example as connect-initiator under a new key)
// never inherits a stale responder key ID from the prior connection.
func (m *Manager) noteSyncPeerDisconnected() {
	m.mu.Lock()
	m.syncPeerControlKeyID = ""
	m.mu.Unlock()
}

// PeerNodeID returns the peer's node ID (valid only when PeerAlive is true).
func (m *Manager) PeerNodeID() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.peerNodeID
}

// PeerGroupStates returns a snapshot of the peer's RG states.
func (m *Manager) PeerGroupStates() map[int]PeerGroupState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make(map[int]PeerGroupState, len(m.peerGroups))
	for k, v := range m.peerGroups {
		cp[k] = v
	}
	return cp
}

// PeerGroupPrimary reports the peer's last advertised state for rgID.
// Primary is authoritative only while the retained heartbeat is live: once
// liveness is cleared the entry remains history, not a current fence. For the
// same reason `known` means present while liveness is live; offline history
// must not fence a consumer forever.
func (m *Manager) PeerGroupPrimary(rgID int) (primary bool, known bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.peerAlive {
		return false, false
	}
	pg, ok := m.peerGroups[rgID]
	if !ok {
		return false, false
	}
	return pg.State == StatePrimary, true
}

// ClearPeerGroupStateForTesting removes one retained peer heartbeat entry
// without replacing the whole peer snapshot. It simulates the next heartbeat
// pruning an RG after a config change.
func (m *Manager) ClearPeerGroupStateForTesting(rgID int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.peerGroups, rgID)
}

// SetSoftwareVersion records the local software version advertised to the peer.
func (m *Manager) SetSoftwareVersion(version string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(version) > maxHeartbeatSoftwareVersionSize {
		version = version[:maxHeartbeatSoftwareVersionSize]
	}
	m.localSoftwareVersion = version
}

// SoftwareVersions returns the currently known local and peer software versions.
func (m *Manager) SoftwareVersions() (local, peer string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.localSoftwareVersion, m.peerSoftwareVersion
}

// SetHAProtocolVersion records the local HA compatibility version advertised to
// the peer. Zero falls back to the legacy compatibility version.
func (m *Manager) SetHAProtocolVersion(version uint16) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.localHAProtocolVersion = normalizeHAProtocolVersion(version)
}

// HAProtocolVersions returns the currently known local and peer HA protocol versions.
func (m *Manager) HAProtocolVersions() (local, peer uint16) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.localHAProtocolVersion, m.peerHAProtocolVersion
}

// HAProtocolVersionMismatch reports whether both sides advertised incompatible
// HA/session-transfer versions. When the peer is absent or has not yet
// advertised a version, mismatch stays false so disconnect/readiness logic can
// report the more accurate transport-state reason.
func (m *Manager) HAProtocolVersionMismatch() (bool, uint16, uint16) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	local := normalizeHAProtocolVersion(m.localHAProtocolVersion)
	if !m.peerAlive || m.peerHAProtocolVersion == 0 {
		return false, local, 0
	}
	peer := normalizeHAProtocolVersion(m.peerHAProtocolVersion)
	return local != peer, local, peer
}

// PeerMonitorStatuses returns the peer's interface monitor states from heartbeat.
// Returns nil if peer is not alive or no monitor data received.
func (m *Manager) PeerMonitorStatuses() []InterfaceMonitorInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.peerMonitors) == 0 {
		return nil
	}
	cp := make([]InterfaceMonitorInfo, len(m.peerMonitors))
	copy(cp, m.peerMonitors)
	return cp
}
