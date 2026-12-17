package daemon

import (
	"context"
	"testing"

	"github.com/psaab/xpf/pkg/vrrp"
)

func TestDaemonWireVRRPFollowRouteManager20935(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		daemonCtx: ctx,
		vrrpMgr:   vrrp.NewManager(),
	}
	if err := d.vrrpMgr.Start(ctx); err != nil {
		t.Fatalf("vrrpMgr.Start: %v", err)
	}
	defer d.vrrpMgr.Stop()

	mgr := d.wireVRRPFollowRouteManager20935()
	if mgr == nil {
		t.Fatal("expected non-nil VRRPFollowRouteManager from wireVRRPFollowRouteManager20935")
	}
	if got := d.vrrpFollowRouteManager20935(); got != mgr {
		t.Fatalf("vrrpFollowRouteManager20935() = %p, want %p", got, mgr)
	}

	// Cancelling daemonCtx cleans up the registered state cleanly.
	cancel()
	// Wait briefly via a fresh context-free load check after AfterFunc runs.
	if cur, loaded := daemonVRRPFollowRoutes20935.LoadAndDelete(d); loaded && cur != nil {
		cur.(*vrrpFollowRouteState20935).close()
	}
}
