package daemon

import "fmt"

// clearIPsecForBootstrap removes the abandoned candidate's strongSwan
// configuration, loaded connections, and PSK secrets when a timed-out first
// `commit confirmed` rolls back into bootstrap mode (#20182). Unlike factory
// reset, this does not latch permanent shutdown so a later corrected commit
// reapplies IPsec cleanly in the same daemon process.
func (d *Daemon) clearIPsecForBootstrap() error {
	if d == nil || d.ipsec == nil {
		return nil
	}
	d.disarmIPsecPeerFailoverLoop()
	d.ipsecApplyMu.Lock()
	defer d.ipsecApplyMu.Unlock()
	d.ipsecLastAppliedCfg = nil
	d.ipsecPeerFailover.lastAppliedPrepared = nil
	d.ipsecLastAppliedPassive = nil
	d.ipsecLastAppliedValid = false
	d.ipsecLoadedCfg.Store(nil)
	if err := d.ipsec.Clear(); err != nil {
		return fmt.Errorf("clear IPsec connections for bootstrap rollback: %w", err)
	}
	return nil
}
