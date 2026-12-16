package ddns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
)

// SetScopeGate installs the live per-RG HA writer gate consulted by
// WithdrawForReset so zeroizing a standby node never deletes shared DHCP-lease
// DDNS records still served by the surviving RG master (#20147). Nil clears it.
func (m *Manager) SetScopeGate(gate ScopeGate) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.resetGate = gate
	m.mu.Unlock()
}

func (m *Manager) effectiveResetGateLocked() ScopeGate {
	if m.resetGate != nil {
		return m.resetGate
	}
	return m.lastGate
}

// WithdrawForReset removes records owned by the DHCP-lease DDNS surface before
// a factory reset can erase its durable cleanup authority. Every delete uses
// only a live backend whose BackendFingerprint matches the stored record; an
// unknown, changed, or unreachable endpoint leaves ownership intact and fails
// the reset closed.
func (m *Manager) WithdrawForReset(ctx context.Context, cfg *config.DHCPServerConfig) error {
	if m == nil {
		return nil
	}
	ddns4, ddns6, _ := cfg.EffectiveDynamicDNS()
	policies := [2]ddnsPolicy{policyFromConfig(ddns4), policyFromConfig(ddns6)}
	configs := [2]*config.DHCPDynamicDNSConfig{ddns4, ddns6}

	m.mu.Lock()
	defer m.mu.Unlock()
	defer m.rebuildWireRRClaimsLocked()
	if m.degraded {
		return fmt.Errorf("ddns: cannot withdraw for factory reset while ownership state is degraded: %s", m.degradedReason)
	}

	resetGate := m.effectiveResetGateLocked()
	var skippedStandby []ownedRecord
	var errs []error
	for _, owned := range m.state.all() {
		if resetGate != nil && !resetGate(owned.scopeOf()) {
			// #20147: this node is not the RG writer for this scope; the HA peer
			// still serves the shared record. Defer releasing local ownership
			// until all owned-RG withdrawals succeed so an aborted reset never
			// prematurely drops standby state.
			skippedStandby = append(skippedStandby, owned)
			continue
		}
		if owned.BackendFingerprint == "" {
			errs = append(errs, fmt.Errorf("ddns: cannot prove the publish backend for %s during factory reset", owned.FQDN))
			continue
		}
		// Surface-B reconstructability guard (#10769 d05-F6): deleteOwnedLocked
		// drops an entry whose address no longer parses WITHOUT issuing a wire
		// delete (manager.go, the wedged-reconcile escape hatch). On the reset
		// path that drop would let the post-withdrawal empty-store check
		// authorize credential erasure for a record that was never deleted.
		// Uncertain cleanup authority must fail the reset closed instead, so
		// validate BEFORE deleting and preserve the entry on any doubt.
		if _, err := buildLeaseRecord(owned.FQDN, owned.Address, owned.TTL); err != nil {
			errs = append(errs, fmt.Errorf("ddns: cannot safely withdraw %s for factory reset: stored ownership has no reconstructable address: %w", owned.FQDN, err))
			continue
		}
		idx := famIdx(owned.Family)
		var updater DNSUpdater
		var newUpdaterErr error
		currentFP := dhcpBackendFingerprint(policies[idx], configs[idx])
		if currentFP != "" && currentFP == owned.BackendFingerprint && m.newUpdater != nil {
			updater, newUpdaterErr = m.newUpdater(policies[idx], configs[idx])
		}
		// The live, in-process anchor is safe only when its saved identity proves
		// it is the endpoint that published this record. This also supports a
		// disabled/changed current config without ever routing a delete to its
		// different endpoint.
		if updater == nil || isNopUpdater(updater) {
			anchor := m.lastLiveUpdater[idx]
			if anchor != nil && !isNopUpdater(anchor) && m.lastLiveFP[idx] == owned.BackendFingerprint {
				updater = anchor
			}
		}
		if updater == nil || isNopUpdater(updater) {
			if newUpdaterErr != nil {
				errs = append(errs, fmt.Errorf("ddns: cannot safely withdraw %s for factory reset: no live backend matches its stored fingerprint (backend construction failed: %v)", owned.FQDN, newUpdaterErr))
			} else {
				errs = append(errs, fmt.Errorf("ddns: cannot safely withdraw %s for factory reset: no live backend matches its stored fingerprint", owned.FQDN))
			}
			continue
		}
		if err := m.deleteOwnedLocked(ctx, updater, owned, false); err != nil {
			errs = append(errs, fmt.Errorf("ddns: factory-reset withdrawal for %s: %w", owned.FQDN, err))
		}
	}
	if len(errs) == 0 {
		for _, owned := range skippedStandby {
			slog.Warn("ddns: skipping factory-reset wire withdrawal for peer-mastered HA scope; releasing local ownership only",
				"fqdn", owned.FQDN,
				"type", owned.ForwardType,
				"address", owned.Address,
				"interface", owned.scopeOf().Interface,
				"rg", owned.scopeOf().RGOwner,
			)
			m.state.delete(owned.scopeOf(), owned.Identity, owned.Address)
		}
	}
	if err := m.state.save(); err != nil {
		errs = append(errs, fmt.Errorf("ddns: persist factory-reset withdrawals: %w", err))
	}
	if remaining := m.state.all(); len(remaining) != 0 && len(errs) == 0 {
		errs = append(errs, fmt.Errorf("ddns: %d published record(s) remain after factory-reset withdrawal", len(remaining)))
	}
	return errors.Join(errs...)
}

// WithdrawForReset removes Surface A records through exactly the provider
// endpoint their stored BackendFingerprint identifies. Changed, missing, or
// unknown providers leave ownership intact and fail reset closed.
func (m *SurfaceAManager) WithdrawForReset(ctx context.Context, catalog map[string]*config.DDNSProvider) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	defer m.rebuildWireRRClaimsLocked()
	if m.degraded {
		return fmt.Errorf("ddns surface-a: cannot withdraw for factory reset while ownership state is degraded: %s", m.degradedReason)
	}

	ctx = withResetWithdraw(ctx)
	siblingIdx, unregisterSibling := m.registerSiblingIndexLocked(catalog)
	defer unregisterSibling()
	resetGate := m.effectiveResetGateLocked()
	var skippedStandby []ownedRecord
	var errs []error
	for _, owned := range m.state.all() {
		sc := owned.scopeOf()
		if resetGate != nil && !resetGate(sc) {
			// #20147: this node is not the RG writer for this scope; the
			// surviving HA peer master still serves the shared record. Never
			// issue a wire delete (which would blackhole the public RR for up
			// to 24h forced-refresh); defer releasing local ownership until all
			// owned-RG withdrawals succeed so an aborted reset retains state.
			skippedStandby = append(skippedStandby, owned)
			continue
		}
		if targets := m.withdrawTargets(owned); len(targets) == 0 {
			errs = append(errs, fmt.Errorf("ddns surface-a: cannot safely withdraw %s for factory reset: no parseable published address is recorded", owned.FQDN))
			continue
		}
		if owned.BackendFingerprint == "" {
			errs = append(errs, fmt.Errorf("ddns surface-a: cannot prove the publish backend for %s during factory reset", owned.FQDN))
			continue
		}
		provider := catalog[owned.scopeOf().PolicyID]
		if provider == nil {
			errs = append(errs, fmt.Errorf("ddns surface-a: cannot safely withdraw %s for factory reset: provider %q is unavailable", owned.FQDN, owned.scopeOf().PolicyID))
			continue
		}
		if currentFP := backendFingerprint(provider); currentFP == "" || currentFP != owned.BackendFingerprint {
			errs = append(errs, fmt.Errorf("ddns surface-a: cannot safely withdraw %s for factory reset: provider fingerprint does not match stored ownership", owned.FQDN))
			continue
		}
		if m.newBackend == nil {
			errs = append(errs, fmt.Errorf("ddns surface-a: cannot safely withdraw %s for factory reset: no provider backend factory", owned.FQDN))
			continue
		}
		resolvedProv, priorIDs, rerr := m.resolveProviderInstallID(provider, &owned, false)
		if rerr != nil {
			errs = append(errs, fmt.Errorf("ddns surface-a: resolve factory-reset install-id for %s: %w", owned.FQDN, rerr))
			continue
		}
		backend, err := m.newBackend(resolvedProv, owned.FQDN, owned.TTL)
		if err != nil || backend == nil || isNopUpdater(backend) {
			if err == nil {
				err = errors.New("provider resolved to no live backend")
			}
			errs = append(errs, fmt.Errorf("ddns surface-a: resolve factory-reset backend for %s: %w", owned.FQDN, err))
			continue
		}
		attachCloudflarePriorInstallIDs(backend, resolvedProv, priorIDs...)
		if err := m.withdrawOwnedLockedCtx(ctx, ctx, owned, backend, siblingIdx); err != nil {
			errs = append(errs, fmt.Errorf("ddns surface-a: factory-reset withdrawal for %s: %w", owned.FQDN, err))
		}
	}
	if len(errs) == 0 {
		for _, owned := range skippedStandby {
			sc := owned.scopeOf()
			rec := abandonedRecordFromOwned("surface-a", owned)
			slog.Warn("ddns surface-a: skipping factory-reset wire withdrawal for peer-mastered HA scope; releasing local ownership only",
				"fqdn", rec.FQDN,
				"type", rec.ForwardType,
				"address", rec.Address,
				"provider", rec.Provider,
				"interface", rec.Interface,
				"unit", rec.Unit,
				"rg", sc.RGOwner,
			)
			m.stateDeleteLocked(sc, owned.Identity, owned.Address)
		}
	}
	if err := m.state.save(); err != nil {
		errs = append(errs, fmt.Errorf("ddns surface-a: persist factory-reset withdrawals: %w", err))
	}
	if remaining := m.state.all(); len(remaining) != 0 && len(errs) == 0 {
		errs = append(errs, fmt.Errorf("ddns surface-a: %d published record(s) remain after factory-reset withdrawal", len(remaining)))
	}
	return errors.Join(errs...)
}

// AbandonForReset clears in-memory DHCP-lease DDNS ownership state for an
// explicit local-only factory reset without issuing any wire deletes (#19369).
// Every abandoned record is logged (credential-free) at Warn before clearing.
// The caller must separately erase the durable state file and residue via
// EraseStateAbandon.
func (m *Manager) AbandonForReset() []AbandonedRecord {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	defer m.rebuildWireRRClaimsLocked()

	var abandoned []AbandonedRecord
	if m.state != nil {
		for _, owned := range m.state.all() {
			rec := abandonedRecordFromOwned("dhcp", owned)
			abandoned = append(abandoned, rec)
			logAbandonedRecord(rec)
		}
		m.state.resetInMemory()
	}
	if m.degraded {
		slog.Warn("ddns: abandoning degraded DHCP dynamic-DNS manager state for factory reset",
			"surface", "dhcp",
			"degraded", true,
		)
		m.degraded = false
		m.degradedReason = ""
	}
	return abandoned
}

// AbandonForReset clears in-memory Surface A DDNS ownership state for an
// explicit local-only factory reset without issuing any wire deletes (#19369).
// Every abandoned record is logged (credential-free) at Warn before clearing.
// The caller must separately erase the durable state file and residue via
// EraseStateAbandon.
func (m *SurfaceAManager) AbandonForReset() []AbandonedRecord {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	defer m.rebuildWireRRClaimsLocked()

	var abandoned []AbandonedRecord
	if m.state != nil {
		for _, owned := range m.state.all() {
			rec := abandonedRecordFromOwned("interface", owned)
			abandoned = append(abandoned, rec)
			logAbandonedRecord(rec)
		}
		m.state.resetInMemory()
	}
	m.clearActiveSiblingIndexesLocked()
	m.runtime = map[string]*surfaceAState{}
	m.orphans = map[string]surfaceAOrphan{}
	if m.degraded {
		slog.Warn("ddns surface-a: abandoning degraded interface dynamic-DNS manager state for factory reset",
			"surface", "interface",
			"degraded", true,
		)
		m.degraded = false
		m.degradedReason = ""
	}
	return abandoned
}
