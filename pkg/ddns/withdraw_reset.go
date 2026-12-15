package ddns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
)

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

	var errs []error
	for _, owned := range m.state.all() {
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
	var errs []error
	for _, owned := range m.state.all() {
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
