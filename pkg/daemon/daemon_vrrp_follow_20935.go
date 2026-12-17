package daemon

import (
	"context"
	"net/netip"
	"sync"

	"github.com/psaab/xpf/pkg/routing"
)

type vrrpFollowRouteState20935 struct {
	mu      sync.Mutex
	mgr     *routing.VRRPFollowRouteManager
	stopCtx func() bool
}

func (s *vrrpFollowRouteState20935) close() {
	s.mu.Lock()
	mgr := s.mgr
	stop := s.stopCtx
	s.mgr = nil
	s.stopCtx = nil
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	if mgr != nil {
		// Manager.Stop() deactivates active followers before shutdown; nothing
		// extra to tear down beyond clearing the callback.
		mgr.SetOnChange(nil)
	}
}

var daemonVRRPFollowRoutes20935 sync.Map // *Daemon -> *vrrpFollowRouteState20935

// wireVRRPFollowRouteManager20935 instantiates routing.VRRPFollowRouteManager,
// binds it to d.vrrpMgr.SetConnectedRouteHandler, and wires onChange to notify
// routing/FIB/dataplane consumers whenever follower Active-gated connected
// routes change (#20935).
func (d *Daemon) wireVRRPFollowRouteManager20935() *routing.VRRPFollowRouteManager {
	if d == nil || d.vrrpMgr == nil {
		return nil
	}
	mgr := routing.NewVRRPFollowRouteManager(0)
	mgr.SetOnChange(func(_ []netip.Prefix) {
		d.markRouteListenerImmediately()
		if wakePtr := d.interfaceLinkRefreshWake.Load(); wakePtr != nil && *wakePtr != nil {
			if d.interfaceLinkSnapshotManager() != nil {
				d.queueInterfaceLinkSnapshotResync(*wakePtr)
			}
		}
	})
	d.vrrpMgr.SetConnectedRouteHandler(mgr)

	st := &vrrpFollowRouteState20935{mgr: mgr}
	if d.daemonCtx != nil {
		st.stopCtx = context.AfterFunc(d.daemonCtx, func() {
			if cur, loaded := daemonVRRPFollowRoutes20935.LoadAndDelete(d); loaded && cur != nil {
				cur.(*vrrpFollowRouteState20935).close()
			}
		})
	}
	if prev, loaded := daemonVRRPFollowRoutes20935.Swap(d, st); loaded && prev != nil {
		prev.(*vrrpFollowRouteState20935).close()
	}
	return mgr
}

// vrrpFollowRouteManager20935 returns the daemon's wired VRRPFollowRouteManager, if any.
func (d *Daemon) vrrpFollowRouteManager20935() *routing.VRRPFollowRouteManager {
	if d == nil {
		return nil
	}
	if cur, ok := daemonVRRPFollowRoutes20935.Load(d); ok && cur != nil {
		st := cur.(*vrrpFollowRouteState20935)
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.mgr
	}
	return nil
}
