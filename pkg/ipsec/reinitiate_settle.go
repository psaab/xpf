package ipsec

import (
	"errors"
	"fmt"

	"github.com/psaab/xpf/pkg/config"
)

// reinitiateChangedConnections re-initiates changed eager connections after a
// successful or candidate-proven reload (#19273, #19884). When deferConns is
// non-nil (peer failover rotation, #20597), eager children belonging to a
// rotated connection are collected into deferredTasks instead of initiated
// serially here so ApplyPeerFailoverDecisionsContext can run them through the
// shared bounded concurrent worker wave.
func (m *Manager) reinitiateChangedConnections(
	ipsecCfg *config.IPsecConfig,
	targetNames map[string]bool,
	changed, terminated, deferred, pendingChildren, failed []string,
	passiveVPNs map[string]bool,
	deferConns map[string]bool,
) reinitiateResult19884 {
	if ipsecCfg == nil || (len(changed) == 0 && len(deferred) == 0 && len(pendingChildren) == 0) {
		return reinitiateResult19884{}
	}
	changedSet := make(map[string]bool, len(changed)+len(deferred))
	for _, name := range changed {
		changedSet[name] = true
	}
	terminatedSet := make(map[string]bool, len(terminated)+len(deferred))
	for _, name := range terminated {
		terminatedSet[name] = true
	}
	failedSet := make(map[string]bool, len(failed))
	for _, name := range failed {
		failedSet[name] = true
	}
	for _, name := range deferred {
		if !failedSet[name] {
			changedSet[name] = true
			terminatedSet[name] = true
		}
	}
	pendingChildSet := make(map[string]bool, len(pendingChildren))
	for _, child := range pendingChildren {
		pendingChildSet[child] = true
	}
	if len(pendingChildSet) == 0 && (len(changedSet) == 0 || len(terminatedSet) == 0) {
		return reinitiateResult19884{}
	}
	// Membership is per-VPN (#15989 fold): a VPN the renderer skipped
	// (e.g. a gateway-less PSK, #10681 invalid bind-interface, or #19271
	// gateway PSK mismatch) must never initiate. A failed membership render
	// falls back to the name-only walk (prior behavior).
	var members map[string]bool
	if _, _, renderedMembers, err := (&Manager{}).renderConfigMembers(ipsecCfg); err == nil {
		members = renderedMembers
	}
	connectionKeys := gatewayKeysFor(ipsecCfg)
	var errs []error
	var succeeded []string
	var failedChildren []string
	var deferredTasks []failoverInitTask
	eligible := make(map[string]bool)
	doneChild := make(map[string]bool)
	for _, name := range sortedVPNNames(ipsecCfg.VPNs) {
		if members != nil && !members[name] {
			continue
		}
		vpn := ipsecCfg.VPNs[name]
		connName := connectionKeys[name]
		if targetNames != nil && !targetNames[connName] {
			continue
		}
		if passiveVPNs[name] || !vpnEagerlyInitiates(ipsecCfg, vpn) {
			continue
		}
		connTriggered := changedSet[connName] && terminatedSet[connName]
		for _, child := range effectiveTrafficSelectors(name, vpn) {
			eligible[child.Name] = true
			childRetry := pendingChildSet[child.Name] && !failedSet[connName]
			if !connTriggered && !childRetry {
				continue
			}
			if doneChild[child.Name] {
				continue
			}
			doneChild[child.Name] = true
			if deferConns[connName] {
				deferredTasks = append(deferredTasks, failoverInitTask{
					connName:    connName,
					child:       child.Name,
					isImmediate: true,
				})
				continue
			}
			if err := m.InitiateConnection(child.Name); err != nil {
				failedChildren = append(failedChildren, child.Name)
				errs = append(errs, fmt.Errorf("reinitiate changed IPsec connection %s child %s: %w",
					connName, child.Name, err))
			} else {
				succeeded = append(succeeded, child.Name)
			}
		}
	}
	return reinitiateResult19884{
		succeeded:     sortedUniqueNames19884(succeeded),
		failed:        sortedUniqueNames19884(failedChildren),
		eligible:      eligible,
		deferredTasks: deferredTasks,
		err:           errors.Join(errs...),
	}
}
