package daemon

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
)

// TestDaemonFailoverLeaseBudgetWiring20888 pins #20888:
// the daemon's default localFailoverCommitTimeout and the lease duration
// installed by wireClusterPeerFailoverHooks must derive from the shared
// pkg/clusterfailover helpers so any settle or coefficient drift between
// daemon lease sizing and proxy deadline calculation fails immediately.
func TestDaemonFailoverLeaseBudgetWiring20888(t *testing.T) {
	t.Run("real daemon defaults stay in lockstep with clusterfailover budget", func(t *testing.T) {
		d, err := New(Options{ConfigFile: t.TempDir() + "/xpf.conf"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() {
			d.backgroundApplyCancel()
			d.daemonLockLease.release()
		})
		if d.localFailoverCommitTimeout != clusterfailover.DefaultCommitSettle {
			t.Fatalf("daemon default localFailoverCommitTimeout = %v, want clusterfailover.DefaultCommitSettle (%v)",
				d.localFailoverCommitTimeout, clusterfailover.DefaultCommitSettle)
		}

		mgr := cluster.NewManager(0, 1)
		t.Cleanup(mgr.Stop)
		ss := cluster.NewSessionSync(":0", "", nil)
		d.cluster = mgr
		d.wireClusterPeerFailoverHooks(ss)

		installedLease := mgr.RemoteTransferOutLease()
		wantLease := clusterfailover.RemoteTransferOutLease(d.localFailoverCommitTimeout)
		if installedLease != wantLease {
			t.Fatalf("daemon installed RemoteTransferOutLease = %v, want %v", installedLease, wantLease)
		}
		wantProxy := clusterfailover.ProxyFailoverTimeoutFor(d.localFailoverCommitTimeout)
		if clusterfailover.ProxyFailoverTimeout != wantProxy {
			t.Fatalf("ProxyFailoverTimeout = %v, want ProxyFailoverTimeoutFor(%v) = %v",
				clusterfailover.ProxyFailoverTimeout, d.localFailoverCommitTimeout, wantProxy)
		}
		if clusterfailover.ProxyFailoverTimeout <= installedLease {
			t.Fatalf("ProxyFailoverTimeout (%v) must strictly exceed daemon-installed lease (%v)",
				clusterfailover.ProxyFailoverTimeout, installedLease)
		}
	})

	t.Run("injected longer settle propagates through daemon wiring", func(t *testing.T) {
		const longSettle = 14 * time.Second
		d, err := New(Options{ConfigFile: t.TempDir() + "/xpf.conf"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() {
			d.backgroundApplyCancel()
			d.daemonLockLease.release()
		})
		d.localFailoverCommitTimeout = longSettle

		mgr := cluster.NewManager(0, 1)
		t.Cleanup(mgr.Stop)
		ss := cluster.NewSessionSync(":0", "", nil)
		d.cluster = mgr
		d.wireClusterPeerFailoverHooks(ss)

		installedLease := mgr.RemoteTransferOutLease()
		wantLease := clusterfailover.RemoteTransferOutLease(longSettle)
		if installedLease != wantLease {
			t.Fatalf("daemon installed lease for %v settle = %v, want %v", longSettle, installedLease, wantLease)
		}
		// Demonstrates the drift hazard #20888 guards against: raising only
		// daemon settle to 14s installs a 48s lease (> 46s static default),
		// while ProxyFailoverTimeoutFor(14s) = 68s still strictly covers it.
		if installedLease <= clusterfailover.ProxyFailoverTimeout {
			t.Fatalf("expected 14s settle lease (%v) to exceed static 3s-default proxy (%v)",
				installedLease, clusterfailover.ProxyFailoverTimeout)
		}
		if proxyForLong := clusterfailover.ProxyFailoverTimeoutFor(longSettle); proxyForLong <= installedLease {
			t.Fatalf("ProxyFailoverTimeoutFor(%v) = %v must exceed installed lease %v",
				longSettle, proxyForLong, installedLease)
		}
	})
}
