package daemon

import (
	"github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/vrrp"
)

// wireLiveVRRPSnapshotProvider20933 binds userspace-dp snapshot construction
// to live vrrp.Manager MASTER/BACKUP state so InterfaceSnapshot.VRRPVirtualMACs
// and BridgeVrrpGroupSnapshot.Active reflect actual runtime VRRP state (#20933/#20934).
func (d *Daemon) wireLiveVRRPSnapshotProvider20933() {
	if d == nil || d.vrrpMgr == nil {
		return
	}
	mgr := d.vrrpMgr
	userspace.SetLiveActiveVRRPProvider20933(func() map[userspace.VRRPActiveKey]bool {
		return activeVRRPMapFromStates20933(mgr.InstanceStates())
	})
}

func activeVRRPMapFromStates20933(states []vrrp.VRRPEvent) map[userspace.VRRPActiveKey]bool {
	if len(states) == 0 {
		return nil
	}
	out := make(map[userspace.VRRPActiveKey]bool, len(states))
	for _, ev := range states {
		if ev.State != vrrp.StateMaster {
			continue
		}
		out[userspace.VRRPActiveKey{
			LinuxIf: ev.Interface,
			GroupID: ev.GroupID,
			Family:  ev.Family,
		}] = true
	}
	return out
}

// onStandaloneVRRPEvent20933 wakes the coalesced, non-blocking userspace-dp
// snapshot refresh loop whenever a standalone or IRB VRRP instance transitions
// MASTER <-> BACKUP (#20933/#20934). It never blocks watchVRRPEvents or RETH
// HA failover event processing.
func (d *Daemon) onStandaloneVRRPEvent20933(ev vrrp.VRRPEvent) {
	if d == nil {
		return
	}
	if wakePtr := d.interfaceLinkRefreshWake.Load(); wakePtr != nil && *wakePtr != nil {
		if d.interfaceLinkSnapshotManager() != nil {
			d.queueInterfaceLinkSnapshotResync(*wakePtr)
		} else if ev.Interface != "" {
			wakeInterfaceLinkSnapshot(*wakePtr, ev.Interface)
		}
		return
	}
	// Fallback before startTransitGateLinkWatch stores interfaceLinkRefreshWake.
	if d.reconcileNowCh != nil {
		d.triggerReconcile()
	}
}
