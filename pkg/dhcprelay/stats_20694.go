package dhcprelay

// Stats returns per-interface relay statistics for both IPv4 and IPv6 relays,
// exposing consistent per-request RequestsRelayed totals (incremented once per
// input request iff at least one upstream send succeeds) and per-destination
// RequestsSendFailed totals (#20694).
func (m *Manager) Stats() []RelayStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	stats := make([]RelayStats, 0, len(m.relays))
	for _, ir := range m.relays {
		stats = append(stats, RelayStats{
			Interface:                    ir.ifaceName,
			KernelInterface:              ir.kernelName,
			VRFDevice:                    ir.vrfDevice,
			RequestsRelayed:              ir.requestsRelayed.Load(),
			RequestsSendFailed:           ir.requestsSendFailed.Load(),
			RepliesForwarded:             ir.repliesForwarded.Load(),
			RequestsDroppedBackup:        ir.requestsDroppedBackup.Load(),
			RequestsDroppedMaxHops:       ir.requestsDroppedMaxHops.Load(),
			RequestsUntrustedGiaddrReset: ir.requestsUntrustedGiaddrReset.Load(),
			RequestsDroppedRateLimit:     ir.requestsDroppedRateLimit.Load(),
			RepliesDroppedUnknownServer:  ir.repliesDroppedUnknownServer.Load(),
			RepliesDroppedNoRequest:      ir.repliesDroppedNoRequest.Load(),
			RepliesDroppedForceRenew:     ir.repliesDroppedForceRenew.Load(),
			PendingEvicted:               ir.pending.evictions(),
			PendingSize:                  uint64(ir.pending.occupancy()),
			PendingCapacity:              uint64(ir.pending.capacity()),
			RepliesL2Unicast:             ir.repliesL2Unicast.Load(),
			RepliesUnicastCiaddr:         ir.repliesUnicastCiaddr.Load(),
			RepliesBroadcastFlag1:        ir.repliesBroadcastFlag1.Load(),
			RepliesBroadcastForced:       ir.repliesBroadcastForced.Load(),
			RepliesBroadcastNoTarget:     ir.repliesBroadcastNoTarget.Load(),
			RepliesBroadcastL2Fallback:   ir.repliesBroadcastL2Fallback.Load(),
			RepliesBroadcastNak:          ir.repliesBroadcastNak.Load(),
			RepliesDroppedBadCiaddr:      ir.repliesDroppedBadCiaddr.Load(),
		})
	}
	if m.v6 != nil {
		m.v6.mu.Lock()
		dispatcherStats := m.v6.allReplyDispatcherStatsLocked()
		for _, relay := range m.v6.relays {
			stats = append(stats, RelayStats{
				Family:                      "inet6",
				Interface:                   relay.ifaceName,
				KernelInterface:             relay.kernelName,
				VRFDevice:                   relay.vrfDevice,
				RequestsRelayed:             relay.requestsRelayed.Load(),
				RequestsSendFailed:          relay.requestsSendFailed.Load(),
				RepliesForwarded:            relay.repliesForwarded.Load(),
				RequestsDroppedBackup:       relay.requestsDroppedBackup.Load(),
				RequestsDroppedRateLimit:    relay.requestsDroppedRateLimit.Load(),
				RequestsDroppedNested:       relay.requestsDroppedNested.Load(),
				RequestsDroppedParse:        relay.requestsDroppedParse.Load(),
				RequestsDroppedPort:         relay.requestsDroppedPort.Load(),
				RequestsDroppedPeer:         relay.requestsDroppedPeer.Load(),
				RequestsDroppedBuild:        relay.requestsDroppedBuild.Load(),
				RepliesDroppedUnknownServer: relay.repliesDroppedUnknownSrv.Load(),
				RepliesDroppedNoRequest:     relay.repliesDroppedNoRequest.Load(),
				PendingEvicted:              relay.pending.evictions(),
				PendingSize:                 uint64(relay.pending.occupancy()),
				PendingCapacity:             uint64(relay.pending.capacity()),
				RepliesDroppedIID:           relay.repliesDroppedIID.Load(),
				RepliesDroppedParse:         relay.repliesDroppedParse.Load(),
				RepliesDroppedInvalid:       relay.repliesDroppedInvalid.Load(),
				RepliesDroppedNested:        relay.repliesDroppedNested.Load(),
			})
		}
		if dispatcherStats.parse != 0 || dispatcherStats.emptyIID != 0 ||
			dispatcherStats.unknown != 0 || dispatcherStats.ambiguous != 0 || dispatcherStats.local != 0 {
			stats = append(stats, RelayStats{
				Family:                             "inet6",
				Interface:                          "<dhcpv6-reply-dispatcher>",
				RepliesDroppedDispatcherParse:      dispatcherStats.parse,
				RepliesDroppedDispatcherEmptyIID:   dispatcherStats.emptyIID,
				RepliesDroppedDispatcherUnknownIID: dispatcherStats.unknown,
				RepliesDroppedDispatcherAmbiguous:  dispatcherStats.ambiguous,
				RepliesDroppedDispatcherLocal:      dispatcherStats.local,
			})
		}
		m.v6.mu.Unlock()
	}
	return stats
}
