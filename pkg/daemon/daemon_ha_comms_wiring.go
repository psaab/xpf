package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// Cluster-comms construction helpers extracted from Daemon.startClusterComms
// (#6428). Their call sites in daemon_ha_sync.go retain the same startup
// ordering and goroutine spawn points.

// resolveClusterVRFDevice is the warning form of transportVRFBinding for
// heartbeat bind attempts.
func (d *Daemon) resolveClusterVRFDevice(transportIfaces ...string) string {
	return d.transportVRFBinding(true, transportIfaces...)
}

// transportVRFBinding is the single predicate for socket binding and the
// transport restart key. Every selected interface must be both published and
// a kernel member of vrf-mgmt. Desired-only membership after EBUSY must not
// destroy working main-table comms; kernel-only membership after a warm restart
// must not consume the later publication transition while sockets are unbound.
// Empty selections, missing links and failed lookups remain unbound.
func (d *Daemon) transportVRFBinding(warn bool, transportIfaces ...string) string {
	members := d.mgmtVRFIfaceSet()
	vrfIndex := 0
	for _, iface := range transportIfaces {
		if iface == "" {
			continue
		}
		// #15944 H23-02: resolve the authored Junos ref to its kernel
		// ifname before the membership/kernel lookups below — the
		// "/"→"-"-only LinuxIfName handles neither unit/VLAN netdevs
		// nor device-map aliases, so a unit-suffixed control/fabric
		// interface never matched its VRF member entry.
		linuxName := config.LinuxIfName(iface)
		if d.store != nil {
			if active := d.store.ActiveConfig(); active != nil {
				linuxName = active.ResolveKernelIfName(iface)
			}
		}
		if !members[linuxName] {
			if warn && (len(members) > 0 || config.IsManagementIfName(iface)) {
				slog.Warn("cluster transport interface is not a management VRF member; leaving sockets unbound to VRF",
					"interface", linuxName, "vrf", config.ManagementVRFDeviceName)
			}
			return ""
		}
		if vrfIndex == 0 {
			vrf, err := d.fabricLinkByName(config.ManagementVRFDeviceName)
			if err != nil || vrf == nil || vrf.Attrs() == nil || vrf.Attrs().Index == 0 {
				return ""
			}
			vrfIndex = vrf.Attrs().Index
		}
		link, err := d.fabricLinkByName(linuxName)
		if err != nil || link == nil || link.Attrs() == nil {
			return ""
		}
		if link.Attrs().MasterIndex != vrfIndex {
			if warn {
				slog.Warn("cluster transport interface is published but outside the management VRF; leaving sockets unbound to VRF",
					"interface", linuxName,
					"master_index", link.Attrs().MasterIndex,
					"vrf", config.ManagementVRFDeviceName,
					"vrf_index", vrfIndex)
			}
			return ""
		}
	}
	if vrfIndex == 0 {
		return ""
	}
	return config.ManagementVRFDeviceName
}

// resolveClusterSyncVRFDevice scopes session sync, fabric gRPC, peer dials and
// the transport key to the primary selected interface only. It is quiet
// because keys and dials are frequent.
func (d *Daemon) resolveClusterSyncVRFDevice(cc *config.ClusterConfig) string {
	iface := clusterSyncVRFTransportIface(cc)
	return d.transportVRFBinding(false, iface)
}

// clusterPeerVRFDevice is the live resolver installed on the daemon-owned
// CLI and gRPC peer dialers. Read the active config and re-evaluate the same
// published-plus-kernel predicate for each dial.
func (d *Daemon) clusterPeerVRFDevice() string {
	if d.store == nil {
		return ""
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return ""
	}
	return d.resolveClusterSyncVRFDevice(cfg.Chassis.Cluster)
}

// clusterSyncVRFTransportIface returns the selected primary transport
// interface for VRF binding. Dual-fabric socket addresses are configured
// separately and do not participate in VRF selection.
func clusterSyncVRFTransportIface(cc *config.ClusterConfig) string {
	if cc == nil {
		return ""
	}
	syncIface, syncPeerAddr, _ := clusterSyncTransport(cc)
	if syncIface == "" || syncPeerAddr == "" {
		return ""
	}
	return syncIface
}

// startHAWatchdogHeartbeat starts the HA watchdog heartbeat goroutine for the
// cluster comms epoch owned by commsCtx. Extracted verbatim from
// startClusterComms (#6428) — pure code motion, no behaviour change.
//
// Order contract: called after beginClusterCommsEpoch (the goroutine captures
// commsCtx) and at the same point in the constructor sequence as before, so the
// first tick lands at the same offset relative to heartbeat/session-sync start.
// The dataplane gate is still evaluated ONCE here and re-read per tick (#3917).
func (d *Daemon) startHAWatchdogHeartbeat(commsCtx context.Context, cc *config.ClusterConfig) {
	// Start the HA watchdog heartbeat: write the monotonic timestamp to the
	// Go-owned ha_watchdog map every 500ms for each configured RG. No live
	// userspace-XDP shim BPF program reads this map (#10791); no live BPF caller
	// of check_egress_rg_active() remains since #1476, though its header
	// definition is retained. If the daemon is SIGKILL'd while the helper lives,
	// the helper stops receiving update_ha_state IPC and its receipt-anchored
	// 10s forwarding lease expires after the last receipt; its per-packet
	// is_forwarding_active check then reports the RG inactive.
	//
	// #3917: gate on the published dataplane only (not the startup RG count)
	// and re-read the CURRENT redundancy-group set each tick. Comms are only
	// restarted on a transport-field change, so binding cc.RedundancyGroups
	// here would starve a day-2 RG (added by a later commit) of this timestamp
	// refresh; any missing helper update expires the helper's
	// receipt-anchored 10s lease. This mirrors the live-config read the
	// fence path now uses.
	if d.dataplane() != nil {
		go func() {
			ticker := time.NewTicker(500 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-commsCtx.Done():
					return
				case <-ticker.C:
					// #2114: ONE load per tick, shared across the RG loop
					// (plan §5.3 rule 1) — never per-RG, never a lifetime
					// capture.
					rt := d.dataplane()
					if rt == nil {
						continue
					}
					rgs := d.currentRedundancyGroups()
					if len(rgs) == 0 {
						continue
					}
					var ts unix.Timespec
					_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
					now := uint64(ts.Sec)
					for _, rg := range rgs {
						if err := rt.HA().SetHAWatchdog(commsCtx, rg.ID, now); err != nil {
							slog.Warn("ha watchdog write failed", "rg", rg.ID, "err", err)
						}
					}
				}
			}
		}()
		slog.Info("HA watchdog heartbeat started", "rgs", len(cc.RedundancyGroups))
	}
}

// clusterSyncTransport picks the session/config-sync transport: the dedicated
// control link when it is fully configured, else the fabric (legacy).
// Extracted verbatim from startClusterComms (#6428) — pure code motion.
// Returns (interface, peer address, transport label).
func clusterSyncTransport(cc *config.ClusterConfig) (string, string, string) {
	// Start session/config sync on the control link (same interface as
	// heartbeat, port 4785). Consolidates all control-plane traffic onto
	// the dedicated control path. Falls back to fabric if no control
	// interface is configured (legacy compatibility).
	syncIface := cc.ControlInterface
	syncPeerAddr := cc.PeerAddress
	syncTransport := "control-link"
	if syncIface == "" || syncPeerAddr == "" {
		syncIface = cc.FabricInterface
		syncPeerAddr = cc.FabricPeerAddress
		syncTransport = "fabric"
	}
	return syncIface, syncPeerAddr, syncTransport
}

// wireSessionSyncTransportRefs installs the auth provider on the freshly
// published session-sync object and records the transport label plus the peer
// addresses used for gRPC peer dialing. Extracted verbatim from
// startClusterComms (#6428) — pure code motion.
//
// Order contract: MUST run after publishSessionSyncIfCurrent succeeded and
// BEFORE ss.Start opens listeners/dialers — the auth provider has to be in
// place before the first connection is accepted.
func (d *Daemon) wireSessionSyncTransportRefs(ss *cluster.SessionSync, cc *config.ClusterConfig, syncTransport, syncPeerAddr, syncLocal1 string) {
	// #4107 F23: authenticate the session-sync stream with the same
	// control-link PSK the heartbeat + fabric-gRPC use (#4357). The
	// cluster Manager supplies both the key and the heartbeat
	// downgrade-guard signal (HeartbeatPeerAuthSeen). With no key
	// configured the stream stays legacy unauthenticated (dual-accept).
	ss.SetAuthProvider(d.cluster)

	d.cluster.SetSyncTransport(syncTransport)

	// Publish the complete pair atomically. fabricMu also protects the
	// fallback fabric IPs read by fabricPeerAddrs.
	d.fabricMu.Lock()
	d.syncPeerAddr = syncPeerAddr
	d.syncPeerAddr1 = ""
	d.syncPeerAddr1Disabled = syncLocal1 == ""
	if !d.syncPeerAddr1Disabled {
		d.syncPeerAddr1 = cc.Fabric1PeerAddress
	}
	d.fabricMu.Unlock()
}

// fabricPeerAddrs returns a consistent snapshot of configured sync peer
// addresses, falling back to the discovered fabric peer IPs.
func (d *Daemon) fabricPeerAddrs() []string {
	d.fabricMu.RLock()
	defer d.fabricMu.RUnlock()

	var addrs []string
	if d.syncPeerAddr != "" {
		addrs = append(addrs, d.syncPeerAddr)
	} else if d.fabricSlots[0].peerIP != nil {
		addrs = append(addrs, d.fabricSlots[0].peerIP.String())
	}
	if d.syncPeerAddr1 != "" {
		addrs = append(addrs, d.syncPeerAddr1)
	} else if !d.syncPeerAddr1Disabled && d.fabricSlots[1].peerIP != nil {
		addrs = append(addrs, d.fabricSlots[1].peerIP.String())
	}
	return addrs
}

// startFabricGRPCListeners waits for gRPC-server publication, then starts
// the fabric listener(s). Extracted verbatim from startClusterComms (#6428) —
// the goroutine is spawned at the same point in the sequence.
func (d *Daemon) startFabricGRPCListeners(commsCtx context.Context, syncIP, syncLocal1 string, vrfDeviceFn func() string) {
	// Start gRPC fabric listener(s) so peer can proxy monitor requests.
	// Uses the sync interface address (fabric or control-link).
	// When dual-fabric is configured, listen on both fabric IPs.
	go func() {
		srv, ok := d.awaitGRPCSrv(commsCtx)
		if !ok {
			return
		}
		// #8597 (muse-004 K29 siblings): these are LISTEN addresses, and
		// an IPv6 fabric literal formatted as "%s:50051" yields
		// `2001:db8::2:50051` — which is not an address, so the fabric
		// gRPC listener never binds and the peer-proxy path is dark on
		// an IPv6-only fabric. Same class as the dial site in
		// `grpcapi/server_diag.go` and as #4909's `pkg/cli/peer.go`.
		grpcAddr := net.JoinHostPort(syncIP, "50051")
		if syncLocal1 != "" {
			// Extract fab1 local IP (syncLocal1 is "ip:4785").
			fab1Host, _, _ := net.SplitHostPort(syncLocal1)
			grpcAddr1 := net.JoinHostPort(fab1Host, "50051")
			go srv.RunFabricListenerWithVRFDeviceFunc(commsCtx, grpcAddr1, vrfDeviceFn)
			slog.Info("gRPC dual fabric listeners", "fab0", grpcAddr, "fab1", grpcAddr1)
		}
		srv.RunFabricListenerWithVRFDeviceFunc(commsCtx, grpcAddr, vrfDeviceFn)
	}()
}

type configSyncApplyAdmissionContextKey struct{}

// handleConfigSyncWithProvenance binds event-policy super-user attribution to
// the authentication on the config frame that carried it.
func (d *Daemon) handleConfigSyncWithProvenance(
	configText string,
	ancestry []configstore.RenameDescriptor,
	peerAuthenticated bool,
) error {
	if d.cluster != nil {
		if d.cluster.UnkeyedAuthorityExpired() {
			return fmt.Errorf("cluster: refusing config sync after unkeyed-authority grace expired (#16016)")
		}
		if !peerAuthenticated && d.cluster.ControlLinkAuthConfigured() {
			return fmt.Errorf("cluster: refusing unauthenticated config sync after local control-link keying (#16016)")
		}
	}

	quarantined := false
	if !peerAuthenticated {
		tree, errs := config.NewParser(configText).Parse()
		if len(errs) != 0 {
			return fmt.Errorf("sync config parse error: %v", errs[0])
		}
		quarantined = config.QuarantineUntrustedEventPlantClasses(tree)
		configText = tree.Format()
	}
	err := d.handleConfigSyncWithAncestry(configText, ancestry, peerAuthenticated)
	if !quarantined {
		return err
	}
	// #19452: super-user event-policy plant-class markers were stripped from
	// this unauthenticated push. Keep the stripped config active locally so
	// firewall policy and any introduced control-link key take effect, but
	// signal quarantine so configApplyLoop withholds syncMsgConfigApplyAck and
	// pins lastAppliedConfigGen until an authenticated push restores the full
	// authentic tree.
	var pending *cluster.ConfigApplyPendingError
	if errors.As(err, &pending) {
		return &cluster.ConfigApplyPendingError{
			Completion:   pending.Completion,
			PostApplyErr: cluster.ErrConfigSyncQuarantined,
		}
	}
	if err != nil {
		return err
	}
	return cluster.ErrConfigSyncQuarantined
}

// wireSessionSyncConfigCallbacks wires the config-sync receive and
// config-apply-health callbacks. Extracted verbatim from startClusterComms
// (#6428) — pure code motion.
//
// Order contract: every ss.On* callback MUST be installed before ss.Start,
// which spawns the accept/connect goroutines that invoke them.
func (d *Daemon) wireSessionSyncConfigCallbacks(ss *cluster.SessionSync) {
	// #8121: the standby installs the peer's IDLE persistent-NAT leases —
	// the population session sync cannot carry, because a lease with no
	// flows has no session to be derived from.
	d.wirePersistentNatLeaseCallbacks(ss)
	// #19581: the standby installs peer-replicated dynamic PBA block leases
	// asynchronously (never blocking SessionSync.receiveLoop).
	d.wirePBABlockLeaseCallbacks(ss)
	// #18621: the standby installs peer-synced RETH neighbors as bounded hints
	// so failover starts warm without cold ARP/ND misses.
	d.wireRethNeighborSyncCallbacks(ss)
	// #20174: replicate LB health-agent leases and backend drains to the HA peer
	// so failover never resurrects drained/dead backends from static seeds.
	d.wireLBAgentPeerSyncCallbacks(ss)
	// #20144: peer RG-scoped DHCPv6-PD PIO handoff so failover deprecates the
	// predecessor primary's delegated prefix with PreferredLifetime=0.
	d.wirePeerPDPIOSyncCallbacks(ss)
	// #20010: replicate RFC 6887 PCP lease mutations and epoch snapshots over
	// SessionSync asynchronously (never blocking SessionSync.receiveLoop).
	d.wirePCPLeaseSyncCallbacks(ss)

	// #18648: bind this SessionSync's initial CurrentConfigGen() to the
	// currently published store activeGen before ss.Start() can stamp any
	// outbound session. Any subsequent store publication change before the
	// first reconcile therefore fails closed via ReserveConfigGen().
	d.bindInitialConfigSyncWireGen(ss)

	ss.OnConfigReceived = func(configText string) error {
		d.cluster.RecordEvent(cluster.EventConfigSync, -1, fmt.Sprintf("Config received (%d bytes)", len(configText)))
		return d.handleConfigSync(configText)
	}
	ss.OnConfigReceivedWithAncestry = func(configText string, ancestry []configstore.RenameDescriptor) error {
		d.cluster.RecordEvent(cluster.EventConfigSync, -1, fmt.Sprintf("Config received (%d bytes)", len(configText)))
		return d.handleConfigSyncWithAncestry(configText, ancestry)
	}
	ss.OnConfigReceivedWithProvenance = func(
		configText string,
		ancestry []configstore.RenameDescriptor,
		authenticated bool,
	) error {
		d.cluster.RecordEvent(cluster.EventConfigSync, -1, fmt.Sprintf("Config received (%d bytes)", len(configText)))
		return d.handleConfigSyncWithProvenance(configText, ancestry, authenticated)
	}
	ss.LocalConfigDivergedFromPeerApply = d.localConfigDivergedFromPeerApply
	ss.OnPeerCapabilitiesChanged = func() {
		d.invalidateConfigSyncPushedKeepWireGen()
		d.reconcileConfigSyncToPeer("peer capabilities learned")
		if ss.RethNeighborSyncCapable() {
			d.nudgeRethNeighborSyncImmediate()
		} else {
			d.clearStandbyNeighborsCache()
		}
		if ss.PDPIOSyncCapable() {
			d.invalidatePDPIOSyncCache()
		}
		if ss.PCPLeaseSyncCapable() {
			d.nudgePCPLeaseSync()
			if ss.PCPLeaseSnapshotRequestCapable() {
				d.nudgeStandbyPCPLeaseRefresh()
			}
		}
		d.syncLocalLBAgentsToPeer()
	}
	// #19452: when an established unauthenticated stream promotes in place to
	// authenticated (#6628), re-push any unacknowledged config generation over
	// the now-authenticated connection so a standby that quarantined super-user
	// event-policy plant-class markers restores full authority and ACKs promptly.
	ss.OnConnectionAuthUpgraded = func() {
		if d.getSessionSync() != ss {
			return
		}
		d.repushAfterConnectionAuthUpgrade(ss)
	}

	// #6387: surface a persistent config-sync APPLY failure as a
	// node-global CF monitor-failure / degraded health. configApplyLoop
	// fires this on the time-based stale-duration edge (raise) and on
	// the first post-failure success (clear); the cluster manager stores
	// it as a diagnostic-only annotation. This never gates failover —
	// manual failover stays gated solely by ConfigStale(); crash
	// takeover stays ungated.
	ss.OnConfigApplyHealth = func(failing bool, reason string) {
		d.cluster.SetConfigSyncHealth(failing, reason)
	}

	// #7328: the peer refused or failed to apply the generation we pushed.
	// Re-arm the #5863 push marker so the next reconcile tick re-sends it —
	// without this the marker suppresses every further push of that generation
	// on the live connection and the standby stays stranded until a new commit
	// or a reconnect, defeating the re-push eligibility M-2/#4151 preserves.
	ss.OnPeerConfigApplyFailed = func(gen uint64) {
		slog.Warn("cluster: peer did not apply our config generation — re-arming the config-sync push marker",
			"gen", gen)
		d.notePeerConfigApplyFailed(gen)
	}
	// #15212: a positive apply ACK is the only event that clears the #9530
	// unshared mark, and only at or beyond its carrying generation.
	ss.OnPeerConfigApplyAck = func(gen uint64) {
		d.notePeerConfigApplyAck(gen)
	}
}

// wireSessionSyncPeerCallbacks wires the peer-lifecycle callbacks: connect,
// bulk-sync received/acked, forward-session installed, and disconnect.
// Extracted verbatim from startClusterComms (#6428) — pure code motion.
//
// Order contract: installed before ss.Start, whose first connection runs the
// authoritative cold-prime bulk inside handleNewConnection.
func (d *Daemon) wireSessionSyncPeerCallbacks(ss *cluster.SessionSync) {
	// Wire peer connected callback: reconcile config to the returning
	// peer. #5863: the push is level-triggered, not a one-shot connect
	// edge — reconcileConfigSyncToPeer re-evaluates the RG0-authority +
	// stability + config-generation invariant and pushes at most once
	// per connection/generation. A node that is secondary or too young
	// at connect time correctly skips here, and a LATER promotion or
	// stability crossing re-pushes via the promotion hook / reconcile
	// loop, instead of leaving the peer indefinitely divergent.
	ss.OnPeerConnected = func() {
		if d.peerCallbackSuperseded(ss, "OnPeerConnected", false) {
			return
		}
		d.cluster.RecordEvent(cluster.EventFabric, -1, "Peer connected")
		d.onSessionSyncPeerConnected()
		// #2239 Q7: a peer that just (re)connected (e.g. a restarted
		// standby) has an empty in-memory peerDHCPLeases set. Nudge a
		// full lease re-push so it is not briefly empty until the next
		// heartbeat tick. The nudge is RG-MASTER gated inside the push
		// loop (this node pushes only its own owned set), so it is safe
		// regardless of RG0 config authority — done before the
		// RG0-only config-push gating below.
		if cc := d.clusterConfig(); cc != nil && cc.DHCPLeaseSync {
			d.nudgeDHCPLeaseSync()
		}
		// #4385: a peer that just (re)connected may have missed the
		// one-shot empty IPsec SA advertisement during the gap, or (a
		// same-process standby) retained a stale peer set across the
		// blip. Nudge a forced re-advertise of the current set (empty or
		// not) so it converges — gated on primary + IPsecSASync inside
		// advertiseIPsecSAOnce, so it is safe regardless of this branch.
		if cc := d.clusterConfig(); cc != nil && cc.IPsecSASync {
			d.nudgeIPsecSASync()
		}
		// #19581: nudge a full PBA block lease re-push on peer reconnect so
		// failover starts warm with zero block churn.
		d.nudgePBABlockLeaseSync()
		// #20174: nudge a full LB health-agent set re-push (including empty
		// sets) on peer reconnect so standby converges immediately.
		d.syncLocalLBAgentsToPeer()
		// #20144: force a fresh PD PIO handoff push after peer reconnect so a
		// restarted standby learns active RG prefixes before takeover.
		d.invalidatePDPIOSyncCache()
		// #20010/#20628: nudge a full PCP lease+epoch snapshot push on peer
		// reconnect (primary) or re-drive any pending standby refresh request.
		d.nudgePCPLeaseSync()
		d.nudgeStandbyPCPLeaseRefresh()
		d.reconcileConfigSyncToPeer("peer-connect")
	}

	ss.OnBulkSyncReceived = func() {
		if d.peerCallbackSuperseded(ss, "OnBulkSyncReceived", false) {
			return
		}
		if hook := d.peerCallbackAfterSupersededForTest; hook != nil {
			hook("OnBulkSyncReceived")
		}
		// Revalidate under the publication lock and retain it through the
		// daemon-wide mutations; the optimistic check above can race replacement.
		observeIncarnation := false
		func() {
			d.clusterCommsMu.Lock()
			defer d.clusterCommsMu.Unlock()
			if d.sessionSync != ss {
				slog.Info("cluster: ignoring a peer callback from a replaced session-sync instance (#18521)",
					"callback", "OnBulkSyncReceived")
				return
			}
			if hook := d.peerCallbackAfterSupersededForTest; hook != nil {
				hook("OnBulkSyncReceivedLocked")
			}
			d.cluster.RecordEvent(cluster.EventColdSync, -1, "Bulk sync completed")
			slog.Info("cluster: session sync complete, releasing VRRP hold")
			d.onSessionSyncBulkReceived()
			observeIncarnation = true
		}()
		if observeIncarnation {
			// #19489: observe peer boot incarnation outside clusterCommsMu so a
			// rebooted peer can rotate its pinned fabric peer MAC promptly.
			d.observeFabricPeerIncarnation()
		}
	}
	ss.OnSessionInventoryBulkReceived = func(generation, requestToken uint64) {
		if d.getSessionSync() != ss {
			return
		}
		if rt := d.dataplane(); rt != nil {
			if reconciler, ok := rt.(interface {
				MarkSessionInventoryReconciled(uint64, uint64) bool
			}); ok {
				reconciler.MarkSessionInventoryReconciled(generation, requestToken)
			}
		}
	}

	ss.OnSessionInventoryBulkStarted = func(generation, requestToken, windowSerial uint64) {
		if d.getSessionSync() != ss {
			return
		}
		if rt := d.dataplane(); rt != nil {
			if tracker, ok := rt.(interface {
				MarkSessionInventoryBulkStarted(uint64, uint64, uint64) bool
			}); ok {
				tracker.MarkSessionInventoryBulkStarted(generation, requestToken, windowSerial)
			}
		}
	}
	ss.OnSessionInventoryBulkAborted = func(generation, requestToken, windowSerial uint64) {
		if d.getSessionSync() != ss {
			return
		}
		if rt := d.dataplane(); rt != nil {
			if tracker, ok := rt.(interface {
				MarkSessionInventoryBulkAborted(uint64, uint64, uint64) bool
			}); ok {
				tracker.MarkSessionInventoryBulkAborted(generation, requestToken, windowSerial)
			}
		}
	}

	if rt := d.dataplane(); rt != nil {
		if requester, ok := rt.(interface {
			SetSessionInventoryRequester(func(uint64, uint64) bool)
		}); ok {
			requester.SetSessionInventoryRequester(func(generation, requestToken uint64) bool {
				if d.getSessionSync() != ss {
					return false
				}
				return ss.RequestPeerSessionInventory(generation, requestToken)
			})
		}
	}

	ss.OnBulkSyncAckReceived = func() {
		if d.peerCallbackSuperseded(ss, "OnBulkSyncAckReceived", false) {
			return
		}
		if hook := d.peerCallbackAfterSupersededForTest; hook != nil {
			hook("OnBulkSyncAckReceived")
		}
		// The ack controls the daemon-wide prime-retry loop; serialize its
		// acceptance with publication just like the inbound bulk-complete edge.
		d.clusterCommsMu.Lock()
		if d.sessionSync != ss {
			d.clusterCommsMu.Unlock()
			slog.Info("cluster: ignoring a peer callback from a replaced session-sync instance (#18521)",
				"callback", "OnBulkSyncAckReceived")
			return
		}
		defer d.clusterCommsMu.Unlock()
		if hook := d.peerCallbackAfterSupersededForTest; hook != nil {
			hook("OnBulkSyncAckReceivedLocked")
		}
		d.cluster.RecordEvent(cluster.EventColdSync, -1, "Bulk sync acknowledged by peer")
		d.onSessionSyncBulkAckReceived()
	}

	ss.OnForwardSessionInstalled = func() {
		d.scheduleStandbyNeighborRefresh()
	}

	// #5085: do NOT wire the event-stream export as the cold-prime
	// bulk override. That path delivered sessions as async, LOSSY
	// event-stream incrementals (QueueSessionV4/V6 -> non-blocking
	// sendCh) and then sent an EMPTY BulkStart/BulkEnd, so the receiver
	// recorded zero session keys and skipped authoritative stale
	// reconciliation — a stale peer-owned session the standby held
	// survived cold-prime. Cold-prime now uses the lossless BulkSync
	// direct-write window (doBulkSync), which delimits a COMPLETE
	// authoritative snapshot the receiver reconciles against.
	//
	// #6031: that window is now framed from TABLE TRUTH, not from the
	// BPF `sessions`/`sessions_v6` conntrack maps BulkSync walks. Under
	// the userspace dataplane those maps are a best-effort DISPLAY
	// mirror — the helper's transit forward install never publishes a
	// conntrack row — so the walk cannot see the transit sessions that
	// dominate a forwarding node. Combined with #5085's authoritative
	// reconcile (absent from the window => DELETED), framing cold prime
	// from the mirror DELETED the standby's live peer-owned transit
	// sessions. BulkSnapshotSource supplies the owner-RG-filtered live
	// set from the helper's SessionTable via ExportOwnerRGSessions
	// instead, and doBulkSync fails CLOSED if it errors rather than
	// falling back to the destructive mirror walk.
	ss.BulkSnapshotSource = d.userspaceBulkSnapshot

	ss.OnPeerDisconnected = func() {
		if d.peerCallbackSuperseded(ss, "OnPeerDisconnected", true) {
			return
		}
		d.cluster.RecordEvent(cluster.EventFabric, -1, "Peer disconnected (all fabrics)")
		d.onSessionSyncPeerDisconnected()
	}
}

// peerCallbackSuperseded reports whether a daemon-wide peer callback comes
// from a SessionSync that is no longer the published one (#18521 review
// round 4). The callbacks are ordered per instance (dispatchPeerEvent), but
// the state they write — peer connection and prime-retry state, sync-ready
// state, inbound/outbound bulk-primed state, and startup holds/election debt —
// is daemon-wide and belongs to whichever instance is published. An old peer
// disconnect can queue behind its own slow connect and run after the
// successor's connect, marking the live successor disconnected; an old bulk
// ack could stop the successor's retry loop, while an old bulk completion
// could mark it primed and release its startup holds before its own bulk arrives.
//
// A CONNECT from any unpublished instance is dropped, including while nothing
// is published (mid-teardown): the instance is being retired, and applied it
// would mark the peer connected and arm a sync-ready timer the teardown has
// already stopped (review at 5af11e4593). A DISCONNECT from an unpublished
// instance still runs while nothing is published; it is redundant with the
// retirement's own record (noteSessionSyncRetired) and harmless. Dropping a
// stale disconnect is safe because the retirement records it: a successor
// always starts from "disconnected" and re-derives the state from its own
// callbacks. A new instance is published before it is started, so its own
// callbacks are never dropped. Same rule as OnSessionInventoryBulkReceived.
func (d *Daemon) peerCallbackSuperseded(ss *cluster.SessionSync, which string, runWhenUnpublished bool) bool {
	cur := d.getSessionSync()
	if cur == ss || (cur == nil && runWhenUnpublished) {
		return false
	}
	slog.Info("cluster: ignoring a peer callback from a replaced session-sync instance (#18521)",
		"callback", which)
	return true
}

// wireSessionSyncFailoverCallbacks wires the peer-driven remote-failover
// request/commit handlers (single and batch) and the actuation barriers the
// applied-ack waits on. Extracted verbatim from startClusterComms (#6428) —
// pure code motion.
//
// Order contract: installed before ss.Start; a peer failover request that
// arrived on an unwired object would be silently rejected.
func (d *Daemon) wireSessionSyncFailoverCallbacks(ss *cluster.SessionSync) {
	// Wire remote failover: when the peer requests us to transfer an RG
	// out of primary and explicitly acknowledge the result.
	// Guard: only honor the request if we are actually primary for
	// this RG. Stale/delayed sync messages can arrive after we've
	// already transitioned to secondary — blindly calling
	// ManualFailover would cause dual-resign (both nodes secondary)
	// and a 30-second traffic blackhole.
	//
	// #18715: the one exception is an RG that NEITHER node owns, which an
	// aborted transfer leaves behind when this node (the old owner) does not
	// re-promote. acceptOwnerlessTransferOut accepts that request only when
	// the ownerless view is fresh, and acks it only after confirming this
	// node's dataplane inactive for the RG, so the requester can commit. A
	// request for an RG the peer owns is still rejected: that is the stale
	// request the guard above exists for.
	ss.OnRemoteFailover = func(rgID int, reqID uint64) error {
		if !d.cluster.IsLocalPrimary(rgID) {
			return d.acceptOwnerlessTransferOut(rgID, reqID)
		}
		slog.Info("cluster: remote failover request from peer", "rg", rgID, "req_id", reqID)
		// #5640: arm the fence-completion barrier BEFORE ManualFailover
		// enqueues the async demotion event, so watchClusterEvents
		// cannot actuate-and-forget before WaitFailoverApplied observes
		// it. The applied-ack (sync layer) then waits on this barrier.
		barrier := d.armFailoverActuation(rgID, reqID)
		// #19344/#5079: atomically checks for pre-lease abort, demotes, and
		// arms the reqID-bound auto-restore lease under one Manager.mu hold so
		// an AbortRemoteTransferOut arriving before or during the pre-hook can
		// never be dropped as a no-op.
		outcome, err := d.cluster.ManualFailoverForRemoteTransfer(rgID, reqID)
		if err != nil {
			d.disarmFailoverActuation(rgID, reqID, barrier)
			slog.Warn("cluster: remote failover failed", "rg", rgID, "err", err)
			return err
		}
		// #8000: a supersede enqueues NO demotion event, so nothing will ever
		// actuate this barrier. Left armed, the applied-ack below waits the full
		// fence timeout and then reports "timed out waiting for local fence
		// actuation of redundancy group N" — a real error, naming the right RG,
		// and blaming the wrong subsystem: the fencing path is fine, a
		// concurrent reset simply won. Dropping the barrier makes
		// WaitFailoverApplied return immediately (it returns nil when none is
		// armed), so the correct outcome stops being reported as an
		// infrastructure fault.
		if outcome == cluster.FailoverSuperseded {
			// #9036: FAIL the barrier rather than disarming it. Disarming makes
			// waitFailoverActuated return nil, which the ack path cannot tell
			// from a real fence -- so a request that demoted NOTHING was ACKed
			// `applied` and the peer promoted into a two-owner window, which is
			// exactly #5640's invariant.
			d.failFailoverActuation(rgID, reqID, barrier, cluster.ErrFailoverSuperseded)
			slog.Info("cluster: remote failover superseded by reset; no transfer performed",
				"rg", rgID, "req_id", reqID)
		}
		return nil
	}
	ss.OnRemoteFailoverBatch = func(rgIDs []int, reqID uint64) error {
		for _, rgID := range rgIDs {
			if !d.cluster.IsLocalPrimary(rgID) {
				return fmt.Errorf("%w: redundancy group %d", cluster.ErrRemoteFailoverRejected, rgID)
			}
		}
		slog.Info("cluster: remote batch failover request from peer", "rgs", rgIDs, "req_id", reqID)
		// #5640: arm every member's fence barrier before the batch
		// demotion enqueues its per-RG events.
		barriers := make(map[int]*failoverActuation, len(rgIDs))
		for _, rgID := range rgIDs {
			barriers[rgID] = d.armFailoverActuation(rgID, reqID)
		}
		// #19344/#5079: atomically checks for pre-lease abort across the set,
		// demotes applied members, and arms their reqID-bound leases under one
		// Manager.mu hold.
		res, err := d.cluster.ManualFailoverBatchForRemoteTransfer(rgIDs, reqID)
		if err != nil {
			for _, rgID := range rgIDs {
				d.disarmFailoverActuation(rgID, reqID, barriers[rgID])
			}
			slog.Warn("cluster: remote batch failover failed", "rgs", rgIDs, "err", err)
			return err
		}
		// #8000: same as the singular path, per skipped member. Without this a
		// PARTIALLY applied batch reported full success here and then failed the
		// applied-ack with a fence timeout on whichever member the reset won —
		// so the operator was told the wrong thing twice, in two different
		// directions, about the same request.
		for _, rgID := range res.Superseded {
			// #9036: same reasoning as the singular path. A superseded MEMBER
			// must not contribute an applied-ack for the batch.
			d.failFailoverActuation(rgID, reqID, barriers[rgID], cluster.ErrFailoverSuperseded)
		}
		if res.Partial() {
			slog.Warn("cluster: remote batch failover partially applied; members superseded by reset",
				"rgs", rgIDs, "applied", res.Applied, "superseded", res.Superseded, "req_id", reqID)
		}
		return nil
	}
	ss.OnRemoteFailoverCommit = func(rgID int, reqID uint64) error {
		if err := d.cluster.FinalizePeerTransferOut(rgID); err != nil {
			return err
		}
		// #5079: the transfer committed — drop the auto-restore lease so
		// it can never fire on a legitimately completed handoff.
		d.cluster.ClearRemoteTransferOutLease(rgID, reqID)
		return nil
	}
	ss.OnRemoteFailoverCommitBatch = func(rgIDs []int, reqID uint64) error {
		if err := d.cluster.FinalizePeerTransferOutBatch(rgIDs); err != nil {
			return err
		}
		for _, rgID := range rgIDs {
			d.cluster.ClearRemoteTransferOutLease(rgID, reqID)
		}
		return nil
	}
	// #15164/#16592: the transfer was abandoned (also on a failed fence or
	// request-ACK timeout) — restore without waiting for the #5079 lease.
	ss.OnRemoteFailoverAbort = func(rgID int, reqID uint64) error {
		return d.cluster.AbortRemoteTransferOut(rgID, reqID)
	}
	ss.OnRemoteFailoverAbortBatch = func(rgIDs []int, reqID uint64) error {
		return d.cluster.AbortRemoteTransferOutBatch(rgIDs, reqID)
	}
	// #5640: gate the transfer-out applied-ack on the local demotion
	// actually being actuated (VRRP resigned / rg_active cleared),
	// closing the two-owner window where the peer promoted off an ack
	// sent before this node had resigned.
	ss.WaitFailoverApplied = d.waitFailoverActuated
	ss.WaitFailoverAppliedBatch = d.waitFailoverActuatedBatch
	// #18521 review round 3: "applied" only while the hold still stands.
	ss.TransferOutStillHeld = d.cluster.RemoteTransferOutStillHeld
	// #19208: mark the transfer-out lease post-ACK right before sending
	// failoverAckApplied so a subsequent requester-side abort restores a
	// healthy lower-priority incumbent at t=0ms without waiting for UDP
	// !takeoverReady heartbeats.
	ss.OnRemoteFailoverAcked = d.cluster.MarkRemoteTransferOutAcked
}

// wireClusterPeerFailoverHooks points the cluster Manager at the sync
// connection for outbound remote-failover traffic and installs the local
// readiness/lease/timeout hooks. Extracted verbatim from startClusterComms
// (#6428) — pure code motion.
//
// Order contract: installed before ss.Start, and after ss exists (the hooks
// bind ss method values).
func (d *Daemon) wireClusterPeerFailoverHooks(ss *cluster.SessionSync) {
	// Wire peer failover sender so cluster Manager can send remote
	// failover requests via the fabric sync connection.
	d.cluster.SetPeerFailoverFunc(ss.SendFailover)
	d.cluster.SetPeerFailoverCommitFunc(ss.SendFailoverCommit)
	d.cluster.SetPeerFailoverAbortFunc(ss.SendFailoverAbort)
	d.cluster.SetPeerFailoverBatchFunc(ss.SendFailoverBatch)
	d.cluster.SetPeerFailoverCommitBatchFunc(ss.SendFailoverCommitBatch)
	d.cluster.SetPeerFailoverAbortBatchFunc(ss.SendFailoverAbortBatch)
	d.cluster.SetPreManualFailoverHook(d.prepareUserspaceManualFailover)
	d.cluster.SetLocalTransferCommitReadyHook(d.waitLocalFailoverCommitReady)
	// #18559: make-before-break — open local forwarding for the RGs this
	// node requests before the owner is asked to demote.
	d.cluster.SetTransferPreActivateHooks(d.beginTransferPreActivation, d.endTransferPreActivation)
	// #5079: size the owner-side transfer-out lease above the requester's
	// worst-case post-ACK commit latency — the local commit-ready settle
	// window (localFailoverCommitTimeout) plus the commit round-trip — so
	// a legitimate slow commit never trips it. The cluster floors it. The
	// upstream 20s failover-ACK cap (failoverAckTimeout, sync.go) bounds
	// the actuation-barrier contribution: if the owner takes longer than
	// 20s to ack, the requester times out and sends NO commit, so a large
	// registry timeout cannot delay a real commit past this lease.
	d.cluster.SetRemoteTransferOutLeaseDuration(clusterfailover.RemoteTransferOutLease(d.localFailoverCommitTimeout))
	d.cluster.SetTransferReadinessFunc(d.userspaceTransferReadiness)
	// #9569: the untargeted failover and ForceSecondary refuse a peer that did
	// not apply the newest config this node sent.
	d.cluster.SetPeerConfigStaleFunc(d.peerConfigStale)
	// Review of #18625: the last neighbor warm-up pass in
	// `show chassis cluster information`.
	d.cluster.SetInformationExtraFunc(d.neighborWarmInformation)
	// #17056: publish the one sync reference the Manager's suppression and
	// never-seen policies read. This replaces the former timeout-guard,
	// heartbeat-recovered and never-seen-fresh hooks: the policy, its 5s
	// cap stamp and the heartbeat-admission reset now live together in
	// pkg/cluster under Manager.mu (heartbeat_suppress.go). Publishing
	// resets the cap stamp, and SetPeerSyncSource binds the source's
	// per-connection reconnect dispatch to the same reset, so a reconnect
	// on this same SessionSync object also gets a fresh 5s window — the
	// fresh-connection reset the daemon used to do in
	// onSessionSyncPeerConnected. #11682's silence
	// window is preserved inside Manager.peerSyncFreshLocked, which reads
	// PeerRecentlyActiveWithinSilenceWindow off this same source.
	d.cluster.SetPeerSyncSource(ss)
	// #7367: surface the dataplane's view of each RG in the status render.
	d.cluster.SetRGForwardingFunc(d.rgForwardingStatus)
	// #1792: while our heartbeat sockets restart (VRF rebind),
	// keep the peer's suppression guard fed with fresh sync
	// traffic so a >500ms restart does not fire a false
	// peer-timeout/fence on the peer. Bounded by the peer's
	// 5s continuous-suppression cap.
	d.cluster.SetHeartbeatRestartNotifyFunc(ss.SendLivenessKeepalive)
}

// wireClusterFenceCallbacks wires peer fencing in both directions: the
// Manager's outbound fence sender and the inbound fence handler that disables
// every CURRENT redundancy group (#3917). Extracted verbatim from
// startClusterComms (#6428) — pure code motion.
//
// Order contract: installed before ss.Start so an early peer fence cannot
// arrive on an unwired object.
func (d *Daemon) wireClusterFenceCallbacks(commsCtx context.Context, ss *cluster.SessionSync) {
	// Wire peer fencing: on heartbeat timeout, cluster sends
	// fence via sync; on receive, disable all local RGs.
	d.cluster.SetPeerFenceFunc(ss.SendFence)
	// #7147: the CONFIRMED variant of the same outbound fence, used only by
	// `peer-fencing disable-rg-confirmed`. Wired beside the best-effort one
	// because they share a lifecycle; the Manager picks between them off the
	// committed policy, so `disable-rg` still takes the unsequenced path.
	d.cluster.SetPeerFenceConfirmFunc(ss.SendFenceAwait)
	ss.OnFenceReceived = func() cluster.FenceResult {
		slog.Warn("cluster: fence received from peer")
		// #3917: fence the CURRENT redundancy-group set, not the
		// `cfg` snapshot captured in this closure at
		// startClusterComms time. Comms are only restarted on a
		// transport-field change (clusterTransportKey), so a
		// redundancy-group added by a day-2 commit is absent from
		// the startup snapshot. Fencing off the snapshot would
		// leave that RG active on this node while the peer also
		// becomes active for it -> split-brain dual-active. The
		// dp==nil (config-only) and nil-cluster guards live in
		// fenceAllRedundancyGroups.
		return d.fenceAllRedundancyGroups(commsCtx)
	}
}

// wireUserspaceEventStreamForSync installs the userspace event-stream
// callbacks when the published dataplane provides a stream, returning the
// instance the callbacks landed on (nil when none wired). Extracted verbatim
// from startClusterComms (#6428) — pure code motion.
//
// Order contract: MUST run before the ss.Start retry loop — the returned
// stream selects which drain loop that loop launches after a successful Start.
func (d *Daemon) wireUserspaceEventStreamForSync(commsCtx context.Context) *dpuserspace.EventStream {
	// r6-F4: the wiring resolves the provider from the #2114
	// cell per poll, so it never installs callbacks on a backend
	// the daemon has since disowned. wiredStream is the instance
	// the callbacks landed on; the fallback loop re-installs if a
	// rollback + corrected re-arm replaces it.
	var wiredStream *dpuserspace.EventStream
	if _, ok := d.dataplane().(userspaceEventStreamProvider); ok {
		// userspaceEventStreamProvider is a local probe;
		// userspace LegacyDataPlaneAdapter satisfies it via
		// EventStream (legacy_dataplane.go:414). Type-
		// assertion target is the published dataplane directly —
		// the legacyDP() round-trip retired in #1519 added no
		// method-set coverage.
		wireCtx, cancel := context.WithTimeout(commsCtx, 5*time.Second)
		wiredStream = d.wireUserspaceEventStreamCallbacks(wireCtx)
		cancel()
		if wiredStream == nil {
			slog.Warn("userspace: event stream callbacks not ready before session sync start; falling back to polling until stream wires")
		}
	}
	return wiredStream
}

// startClusterSyncAuxLoops starts the comms-scoped auxiliary loops that follow
// the session-sync start attempt: periodic IPsec SA sync, the level-triggered
// config-sync reconcile loop, and the DHCP lease-sync push loop. Extracted
// verbatim from startClusterComms (#6428) — pure code motion.
//
// Order contract: called unconditionally after the ss.Start retry loop, exactly
// as before — these loops still start even when every Start attempt failed.
func (d *Daemon) startClusterSyncAuxLoops(commsCtx context.Context, cc *config.ClusterConfig) {
	// #8967: routed through the idempotent starter so a later
	// `ipsec-sa-synchronization` knob toggle from the apply path shares this
	// same launch/stop path -- the shape the DHCP lease-sync sibling below
	// already uses (#4647). Before this, the knob was read ONCE here at comms
	// start, so enabling it on a running cluster committed successfully and
	// started nothing until an unrelated comms restart.
	d.ensureIPsecSASyncLoop(cc.IPsecSASync)

	// #5863: start the level-triggered config-sync reconcile loop.
	// It is the low-frequency safety net that (a) fires the moment the
	// node crosses the stability threshold and (b) recovers any dropped
	// promotion/connect edge. Started unconditionally (config-sync may
	// be enabled by a later commit without a comms restart); it is a
	// cheap no-op on any node that is not the RG0 config authority or
	// whose current generation is already pushed.
	go d.configSyncReconcileLoop(commsCtx)

	// #2239: start the DHCP-server lease-sync push loop if enabled.
	// The loop is gated on the RG-MASTER node-level gate internally;
	// on the BACKUP it pushes nothing and the standby holds the peer
	// set in SessionSync.peerDHCPLeases{4,6} (read back aged via
	// PeerDHCPLeases* and seeded on takeover by preSeedDHCPLeaseMemfile
	// and seedDHCPLeasesFromPeer) — not via OnDHCPLeasesReceived, which
	// has no non-test assignment as of origin/master 05b99ba80 (the read
	// loop stores first, then notifies only if non-nil). Routed through
	// the idempotent starter (#4647) so a later `dhcp-lease-synchronization`
	// knob toggle from the apply path shares this same launch/stop path
	// (and cannot double-launch).
	d.ensureDHCPLeaseSyncLoop(cc.DHCPLeaseSync)

	// #8121: push idle persistent-NAT leases on a slow tick. Gated on RG
	// master inside the loop, so a standby never echoes back what it
	// imported. Scoped to the comms context like the loops above.
	go d.runPersistentNatLeaseSyncLoop(commsCtx)

	// #18621: push locally-primary RETH neighbors to the standby peer and
	// apply received peer snapshots asynchronously off SessionSync.receiveLoop
	// so takeover starts warm without cold ARP/ND misses or read-loop stalls.
	go d.runRethNeighborSyncLoop(commsCtx)
	go d.runRethNeighborApplyLoop(commsCtx)
}

// startFabricForwardingLoops starts the fabric peer population loops (fab0 and,
// when configured, fab1) plus the netlink fabric-state monitor. Extracted from
// startClusterComms (#6428); populate loops register against their epoch here.
//
// Order contract: called only after publishFabricRefreshChansIfCurrent
// succeeded, and each loop is handed its OWN channel by value (#4038/#4958).
func (d *Daemon) startFabricForwardingLoops(
	commsCtx context.Context,
	commsGen uint64,
	cc *config.ClusterConfig,
	fabRefreshChans [2]chan struct{},
) {
	fabParent := d.resolveFabricParent(cc.FabricInterface)
	fabOverlay := config.LinuxIfName(cc.FabricInterface)
	if fabOverlay == fabParent {
		fabOverlay = ""
	}

	fab1Parent, fab1Overlay := "", ""
	hasFab1 := cc.Fabric1Interface != "" && cc.Fabric1PeerAddress != ""
	if hasFab1 {
		fab1Parent = d.resolveFabricParent(cc.Fabric1Interface)
		fab1Overlay = config.LinuxIfName(cc.Fabric1Interface)
		if fab1Overlay == fab1Parent {
			fab1Overlay = ""
		}
	}

	count := 1
	if hasFab1 {
		count++
	}
	epoch := d.registerFabricPopulateLoops(commsGen, count)
	if epoch == nil {
		return
	}
	d.seedFabricMemberSigs(commsGen, cc)
	go d.populateFabricFwdSlot(commsCtx, epoch, 0,
		fabParent, fabOverlay, cc.FabricPeerAddress, fabRefreshChans[0])
	if hasFab1 {
		go d.populateFabricFwdSlot(commsCtx, epoch, 1,
			fab1Parent, fab1Overlay, cc.Fabric1PeerAddress, fabRefreshChans[1])
	}
	go d.monitorFabricState(commsCtx)
}

func (d *Daemon) registerFabricPopulateLoops(gen uint64, count int) *clusterCommsEpoch {
	d.clusterCommsMu.Lock()
	defer d.clusterCommsMu.Unlock()
	epoch := d.clusterCommsEpoch
	if epoch == nil || epoch.generation != gen || d.clusterCommsGen != gen {
		return nil
	}
	epoch.fabricPopulateWG.Add(count)
	return epoch
}
