package daemon

import (
	"context"
	"fmt"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// withdrawExtraAbandonedServicesForBootstrap reconciles the six remaining
// daemon-owned service cohorts (SNMP, PCP, BMP, native Tailscale, LLDP, and
// RPM probes) against an empty configuration when a timed-out first `commit
// confirmed` rolls back into bootstrap mode (#20183).
//
// Each owner is driven through its restartable empty-config reconcile rather
// than a latching shutdown method so a subsequent corrected commit restarts
// every service cleanly in the same daemon process. Runs under the caller's
// d.applySem.
func (d *Daemon) withdrawExtraAbandonedServicesForBootstrap() []bootstrapTeardownStep {
	if d == nil {
		return nil
	}
	emptyCfg := &config.Config{}
	var steps []bootstrapTeardownStep

	// 1. SNMP agent (stops listener/traps and clears snmpHash; restartable).
	d.reconcileSNMP(emptyCfg)

	// 2. PCP server and UDP listeners (stops retry loop, closes sockets, clears
	// leases/pins without setting pcpShuttingDown; restartable).
	d.reconcilePCP(emptyCfg)

	// 3. BMP listener and forwarding groups (closes listener and clears
	// eligibility without setting bmpShuttingDown; restartable).
	d.reconcileBMPAndForwarding(emptyCfg)

	// 4. Native Tailscale controller (stops loop/transport/controller without
	// latching tailscaleStopped; report pending resource release as degraded).
	parentCtx := d.daemonCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	tsCtx, cancelTS := context.WithTimeout(parentCtx, 5*time.Second)
	d.reconcileTailscale(tsCtx, emptyCfg)
	cancelTS()
	d.tailscaleMu.Lock()
	tsCtrl := d.tailscale
	d.tailscaleMu.Unlock()
	if tsCtrl != nil && tsCtrl.HasPendingRelease() {
		steps = append(steps, bootstrapTeardownStep{
			name: "stop Tailscale controller",
			err:  fmt.Errorf("tailscale stop left pending resource release"),
		})
	}

	// 5. LLDP manager (stops TX/RX/expiry without discarding d.lldpMgr).
	d.reconcileLLDP(emptyCfg)

	// 6. RPM probes (applies nil config to stop active probes; restartable).
	if d.rpm != nil {
		if d.daemonCtx != nil {
			d.reconcileRPM(emptyCfg)
		} else {
			d.rpmMu.Lock()
			d.rpm.Apply(context.Background(), nil)
			d.rpmMu.Unlock()
		}
	}

	return steps
}
