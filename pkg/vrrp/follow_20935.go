package vrrp

import (
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

type followerEventSink20935 struct {
	ch      chan VRRPEvent
	onDrop  func()
	stopped bool
}

// vrrpFollowerHub20935 holds silent follower state embedded in Manager (#20935).
// Guarded strictly by followMu — NEVER nested with Manager.mu in either direction
// (deliverFollowerEvents reads followerEventSink lock-free via atomic.Pointer)
// so concurrent UpdateInstances/stop() and leader emitEvent() callbacks are
// mathematically deadlock-free.
type vrrpFollowerHub20935 struct {
	followMu               sync.Mutex
	followerCount          atomic.Int64
	followerTrackingActive atomic.Bool
	followerEventSink      atomic.Pointer[followerEventSink20935]
	followers              map[instanceKey]*vrrpFollower
	followersByLeader      map[instanceKey][]instanceKey
	connectedRoutes        ConnectedRouteHandler
	followerAddVIPs        func(iface string, vips []string) error
	followerRemoveVIPs     func(iface string, vips []string) error
	followerSendGARP       func(inst Instance) error
}

func (m *Manager) syncFollowerEventSinkLocked() {
	m.followerEventSink.Store(&followerEventSink20935{
		ch:      m.eventCh,
		onDrop:  m.onEventDrop,
		stopped: m.stopped,
	})
}

// UpdateInstances diffs the current instances against the desired set and
// adds/removes/updates both regular VRRP elections and silent followers (#20935).
func (m *Manager) UpdateInstances(desired []*Instance) error {
	regularDesired := make([]*Instance, 0, len(desired))
	followerDesired := make(map[instanceKey]*Instance)
	for _, inst := range desired {
		if inst != nil && inst.Follow != nil {
			if err := validateInstanceFamily(inst); err != nil {
				return err
			}
			if inst.GroupID < MinVRID || inst.GroupID > MaxVRID {
				continue
			}
			normalized := *inst
			normalized.VirtualAddresses = config.DedupeVRRPVIPs(inst.VirtualAddresses)
			fk := instanceKey{iface: normalized.Interface, groupID: normalized.GroupID, family: normalized.Family}
			if _, exists := followerDesired[fk]; !exists {
				followerDesired[fk] = &normalized
			}
			continue
		}
		regularDesired = append(regularDesired, inst)
	}
	// Arm follower tracking BEFORE updating regular instances so no concurrent
	// leader BACKUP->MASTER transition during UpdateInstances can bypass
	// notifyLeaderStateChange (#20935).
	if len(followerDesired) > 0 {
		m.followerTrackingActive.Store(true)
	}
	leaderInsts, err := m.updateRegularInstances(regularDesired)
	if err != nil {
		return err
	}
	if len(followerDesired) > 0 || m.followerCount.Load() > 0 || m.followerTrackingActive.Load() {
		m.reconcileFollowers(followerDesired, leaderInsts)
	}
	return nil
}

func (m *Manager) mergeFollowerStates(states map[string]string) {
	if fStates, _ := m.followerStatesSnapshot(); len(fStates) > 0 {
		for k, s := range fStates {
			states[k] = s
		}
	}
}

func (m *Manager) appendFollowerEvents(out []VRRPEvent) []VRRPEvent {
	if _, fEvents := m.followerStatesSnapshot(); len(fEvents) > 0 {
		return append(out, fEvents...)
	}
	return out
}

func (m *Manager) snapshotLeaderInstancesLocked() map[instanceKey]*vrrpInstance {
	if len(m.instances) == 0 {
		return nil
	}
	out := make(map[instanceKey]*vrrpInstance, len(m.instances))
	for k, vi := range m.instances {
		out[k] = vi
	}
	return out
}

// FollowTarget names the leader VRRP instance that a silent follower mirrors (#20935).
type FollowTarget struct {
	Interface string // resolved kernel device name of the leader
	Family    string // leader family ("inet" or "inet6")
	GroupID   int    // leader VRID (1..255)
}

// ConnectedRouteHandler installs and withdraws Active-gated connected subnet
// routes for follower VRRP instances (#20935). Implemented in pkg/routing by
// VRRPFollowRouteManager so BGP `redistribute connected` tracks follower
// Active state.
type ConnectedRouteHandler interface {
	Activate(key, iface string, vips []string) error
	Deactivate(key string) error
}

// vrrpFollower is a silent follower VRRP runtime state machine (#20935).
// It opens NO raw VRRP socket, starts NO election goroutine, and sends NO
// advertisements: its state is MASTER iff its leader instance is MASTER.
type vrrpFollower struct {
	cfg        Instance
	leader     instanceKey
	state      VRRPState
	activeVIPs []string
}

func (vf *vrrpFollower) key() string {
	return StateKey(vf.cfg.Interface, vf.cfg.GroupID, vf.cfg.Family)
}

// SetConnectedRouteHandler registers the Active-gated connected route handler
// invoked when follower VRRP instances enter or leave MASTER state (#20935).
func (m *Manager) SetConnectedRouteHandler(h ConnectedRouteHandler) {
	m.followMu.Lock()
	m.connectedRoutes = h
	m.followMu.Unlock()
}

// configureFollowerSeamsForTesting overrides follower VIP and GARP actuation
// hooks for unit tests without real netlink or raw sockets (#20935).
func (m *Manager) configureFollowerSeamsForTesting(
	addVIPs func(iface string, vips []string) error,
	removeVIPs func(iface string, vips []string) error,
	sendGARP func(inst Instance) error,
) {
	m.followMu.Lock()
	m.followerAddVIPs = addVIPs
	m.followerRemoveVIPs = removeVIPs
	m.followerSendGARP = sendGARP
	m.followMu.Unlock()
}

// notifyLeaderStateChange is invoked by vrrpInstance.emitEvent when a leader
// publishes a state change. When no followers exist (every RETH HA failover
// deployment), the single atomic load returns immediately with zero locks.
func (m *Manager) notifyLeaderStateChange(iface string, groupID int, family string, state VRRPState) {
	if !m.followerTrackingActive.Load() {
		return
	}
	m.syncFollowersForLeader(instanceKey{iface: iface, groupID: groupID, family: family}, state)
}

// SyncFollowersForLeader forces follower reconciliation for the given leader
// key and state. Exported for deterministic unit testing and daemon state sync.
func (m *Manager) SyncFollowersForLeader(leaderIface string, leaderGroupID int, leaderFamily string, leaderState VRRPState) {
	m.syncFollowersForLeader(instanceKey{
		iface:   leaderIface,
		groupID: leaderGroupID,
		family:  leaderFamily,
	}, leaderState)
}

func (m *Manager) syncFollowersForLeader(leaderKey instanceKey, leaderState VRRPState) {
	var pending []VRRPEvent
	m.followMu.Lock()
	keys := m.followersByLeader[leaderKey]
	if len(keys) > 0 {
		wantActive := leaderState == StateMaster
		for _, fk := range keys {
			vf := m.followers[fk]
			if vf == nil {
				continue
			}
			if wantActive {
				m.activateFollowerLocked(vf, &pending)
			} else {
				m.deactivateFollowerLocked(vf, &pending)
			}
		}
	}
	m.followMu.Unlock()
	m.deliverFollowerEvents(pending)
}

func (m *Manager) reconcileFollowers(desired map[instanceKey]*Instance, leaderInsts map[instanceKey]*vrrpInstance) {
	var pending []VRRPEvent
	m.followMu.Lock()

	if m.followers == nil {
		m.followers = make(map[instanceKey]*vrrpFollower)
	}

	// 1. Remove followers no longer desired.
	for fk, vf := range m.followers {
		if _, keep := desired[fk]; !keep {
			m.deactivateFollowerLocked(vf, &pending)
			delete(m.followers, fk)
		}
	}

	// 2. Rebuild leader -> followers index BEFORE reading live leader states
	//    so any concurrent leader transition arriving after followMu unlocks
	//    is guaranteed to see the newly registered followers (zero lost edges).
	m.followersByLeader = make(map[instanceKey][]instanceKey, len(desired))
	keys := make([]instanceKey, 0, len(desired))
	for fk := range desired {
		keys = append(keys, fk)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].iface != keys[j].iface {
			return keys[i].iface < keys[j].iface
		}
		if keys[i].groupID != keys[j].groupID {
			return keys[i].groupID < keys[j].groupID
		}
		return keys[i].family < keys[j].family
	})

	for _, fk := range keys {
		inst := desired[fk]
		if inst == nil || inst.Follow == nil {
			continue
		}
		leaderKey := instanceKey{
			iface:   inst.Follow.Interface,
			groupID: inst.Follow.GroupID,
			family:  inst.Follow.Family,
		}
		vf, exists := m.followers[fk]
		if !exists {
			vf = &vrrpFollower{
				cfg:    *inst,
				leader: leaderKey,
				state:  StateBackup,
			}
			m.followers[fk] = vf
		} else {
			changed := vf.cfg.Interface != inst.Interface || !vipsEqual(vf.cfg.VirtualAddresses, inst.VirtualAddresses)
			if changed && vf.state == StateMaster {
				m.deactivateFollowerLocked(vf, &pending)
			}
			vf.cfg = *inst
			vf.leader = leaderKey
		}
		m.followersByLeader[leaderKey] = append(m.followersByLeader[leaderKey], fk)
	}

	// 3. Read each leader's LIVE state directly via vi.getState() (takes only
	//    vi.mu.RLock, never Manager.mu) while holding followMu. Any transition
	//    before this read is visible in vi.state; any transition after blocks on
	//    followMu until we unlock and then runs immediately.
	for _, fk := range keys {
		vf := m.followers[fk]
		if vf == nil {
			continue
		}
		leaderState := StateBackup
		if leaderVI := leaderInsts[vf.leader]; leaderVI != nil {
			leaderState = leaderVI.getState()
		}
		if leaderState == StateMaster {
			m.activateFollowerLocked(vf, &pending)
		} else {
			m.deactivateFollowerLocked(vf, &pending)
		}
	}

	n := int64(len(m.followers))
	m.followerCount.Store(n)
	m.followerTrackingActive.Store(n > 0)
	m.followMu.Unlock()

	m.deliverFollowerEvents(pending)
}

func (m *Manager) stopAllFollowers() {
	m.followMu.Lock()
	var pending []VRRPEvent
	for fk, vf := range m.followers {
		m.deactivateFollowerLocked(vf, &pending)
		delete(m.followers, fk)
	}
	m.followersByLeader = nil
	m.followerCount.Store(0)
	m.followerTrackingActive.Store(false)
	m.followMu.Unlock()
}

func (m *Manager) activateFollowerLocked(vf *vrrpFollower, pending *[]VRRPEvent) {
	if vf.state == StateMaster {
		return
	}
	addFn := m.followerAddVIPs
	if addFn == nil {
		addFn = defaultFollowerAddVIPs
	}
	if err := addFn(vf.cfg.Interface, vf.cfg.VirtualAddresses); err != nil {
		slog.Error("vrrp: follower VIP actuation failed, staying BACKUP (#20935)",
			"key", vf.key(), "iface", vf.cfg.Interface, "err", err)
		return
	}
	if m.connectedRoutes != nil {
		if err := m.connectedRoutes.Activate(vf.key(), vf.cfg.Interface, vf.cfg.VirtualAddresses); err != nil {
			slog.Error("vrrp: follower connected route activation failed, rolling back VIPs (#20935)",
				"key", vf.key(), "iface", vf.cfg.Interface, "err", err)
			remFn := m.followerRemoveVIPs
			if remFn == nil {
				remFn = defaultFollowerRemoveVIPs
			}
			_ = remFn(vf.cfg.Interface, vf.cfg.VirtualAddresses)
			return
		}
	}
	vf.state = StateMaster
	vf.activeVIPs = append([]string(nil), vf.cfg.VirtualAddresses...)
	slog.Info("vrrp: follower transitioned to MASTER (#20935)",
		"key", vf.key(), "leader", StateKey(vf.leader.iface, vf.leader.groupID, vf.leader.family))
	*pending = append(*pending, followerEventOf(vf))

	sendFn := m.followerSendGARP
	fk := instanceKey{iface: vf.cfg.Interface, groupID: vf.cfg.GroupID, family: vf.cfg.Family}
	instCopy := vf.cfg
	instCopy.VirtualAddresses = append([]string(nil), vf.cfg.VirtualAddresses...)
	go func() {
		var err error
		if sendFn != nil {
			err = sendFn(instCopy)
		} else {
			err = defaultFollowerSendGARP(instCopy, func() bool {
				return m.isFollowerActive(fk)
			})
		}
		if err != nil {
			slog.Debug("vrrp: follower GARP/NA announcement error",
				"key", StateKey(instCopy.Interface, instCopy.GroupID, instCopy.Family), "err", err)
		}
	}()
}

func (m *Manager) deactivateFollowerLocked(vf *vrrpFollower, pending *[]VRRPEvent) {
	if vf.state != StateMaster && len(vf.activeVIPs) == 0 {
		vf.state = StateBackup
		return
	}
	if m.connectedRoutes != nil {
		if err := m.connectedRoutes.Deactivate(vf.key()); err != nil {
			slog.Warn("vrrp: follower connected route withdrawal failed (#20935)",
				"key", vf.key(), "err", err)
		}
	}
	remFn := m.followerRemoveVIPs
	if remFn == nil {
		remFn = defaultFollowerRemoveVIPs
	}
	vipsToRemove := vf.activeVIPs
	if len(vipsToRemove) == 0 {
		vipsToRemove = vf.cfg.VirtualAddresses
	}
	if err := remFn(vf.cfg.Interface, vipsToRemove); err != nil {
		slog.Warn("vrrp: follower VIP removal failed (#20935)",
			"key", vf.key(), "iface", vf.cfg.Interface, "err", err)
	}
	wasMaster := vf.state == StateMaster
	vf.state = StateBackup
	vf.activeVIPs = nil
	if wasMaster {
		slog.Info("vrrp: follower transitioned to BACKUP (#20935)",
			"key", vf.key(), "leader", StateKey(vf.leader.iface, vf.leader.groupID, vf.leader.family))
		*pending = append(*pending, followerEventOf(vf))
	}
}

func followerEventOf(vf *vrrpFollower) VRRPEvent {
	return VRRPEvent{
		Interface: vf.cfg.Interface,
		Family:    vf.cfg.Family,
		GroupID:   vf.cfg.GroupID,
		State:     vf.state,
		VIPs:      append([]string(nil), vf.cfg.VirtualAddresses...),
	}
}

// deliverFollowerEvents publishes prepared follower events OUTSIDE followMu
// and WITHOUT acquiring Manager.mu (lock-free atomic sink read).
func (m *Manager) deliverFollowerEvents(events []VRRPEvent) {
	if len(events) == 0 {
		return
	}
	sink := m.followerEventSink.Load()
	if sink == nil || sink.stopped || sink.ch == nil {
		return
	}
	for _, evt := range events {
		select {
		case sink.ch <- evt:
		default:
			if sink.onDrop != nil {
				sink.onDrop()
			}
		}
	}
}

func (m *Manager) followerStatesSnapshot() (map[string]string, []VRRPEvent) {
	m.followMu.Lock()
	defer m.followMu.Unlock()

	if len(m.followers) == 0 {
		return nil, nil
	}
	states := make(map[string]string, len(m.followers))
	events := make([]VRRPEvent, 0, len(m.followers))
	for _, vf := range m.followers {
		states[vf.key()] = vf.state.String()
		events = append(events, followerEventOf(vf))
	}
	return states, events
}

func defaultFollowerAddVIPs(iface string, vips []string) error {
	if len(vips) == 0 {
		return nil
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("link %q: %w", iface, err)
	}
	for _, raw := range vips {
		addr, err := netlink.ParseAddr(raw)
		if err != nil {
			ip := net.ParseIP(raw)
			if ip == nil {
				return fmt.Errorf("invalid VIP %q", raw)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			addr = &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}}
		}
		if err := netlink.AddrReplace(link, addr); err != nil {
			return fmt.Errorf("addr replace %s on %s: %w", raw, iface, err)
		}
	}
	return nil
}

func defaultFollowerRemoveVIPs(iface string, vips []string) error {
	if len(vips) == 0 {
		return nil
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return nil // link gone -> VIPs already absent
	}
	var firstErr error
	for _, raw := range vips {
		addr, err := netlink.ParseAddr(raw)
		if err != nil {
			ip := net.ParseIP(raw)
			if ip == nil {
				continue
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			addr = &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}}
		}
		if err := netlink.AddrDel(link, addr); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *Manager) isFollowerActive(fk instanceKey) bool {
	m.followMu.Lock()
	defer m.followMu.Unlock()
	vf := m.followers[fk]
	return vf != nil && vf.state == StateMaster
}

func defaultFollowerSendGARP(inst Instance, stillValid l2announce.BurstStillValid) error {
	count := inst.GARPCount
	if count <= 0 {
		count = 3
	}
	if stillValid == nil {
		stillValid = func() bool { return true }
	}
	if inst.IsIRB && len(inst.BridgeMembers) > 0 {
		targets := BuildIRBFloodAnnounceTargets(inst.BridgeMembers, uint8(inst.GroupID), inst.VirtualAddresses, count)
		for _, t := range targets {
			if !stillValid() {
				return nil
			}
			if t.IP.To4() != nil {
				_ = l2announce.SendGratuitousARPBurstGatedWithMAC(t.Iface, t.IP, t.SrcMAC, t.Burst, stillValid)
			} else {
				_ = l2announce.SendGratuitousIPv6BurstGatedWithMAC(t.Iface, t.IP, t.SrcMAC, t.Burst, stillValid)
			}
		}
		return nil
	}
	for _, raw := range inst.VirtualAddresses {
		if !stillValid() {
			return nil
		}
		ip, _, err := net.ParseCIDR(raw)
		if err != nil {
			ip = net.ParseIP(raw)
		}
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			var mac net.HardwareAddr
			if inst.UseVirtualMAC {
				mac = VirtualMAC(false, uint8(inst.GroupID))
			}
			_ = l2announce.SendGratuitousARPBurstGatedWithMAC(inst.Interface, ip4, mac, count, stillValid)
		} else {
			var mac net.HardwareAddr
			if inst.UseVirtualMAC {
				mac = VirtualMAC(true, uint8(inst.GroupID))
			}
			_ = l2announce.SendGratuitousIPv6BurstGatedWithMAC(inst.Interface, ip, mac, count, stillValid)
		}
	}
	return nil
}
