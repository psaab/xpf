package daemon

import (
	"log/slog"
	"net/netip"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

func pcpPoolContainsTuple(pool *config.NATPool, extIP netip.Addr, extPort uint16) bool {
	if pool == nil || pool.PortNoTranslation || pool.Deterministic != nil || pool.PortRangeInvalidSpec != "" {
		return false
	}
	extIP = extIP.Unmap()
	if !extIP.IsValid() || extPort == 0 {
		return false
	}
	portLow := pool.PortLow
	if portLow <= 0 {
		portLow = 1024
	}
	portHigh := pool.PortHigh
	if portHigh <= 0 {
		portHigh = 65535
	}
	if int(extPort) < portLow || int(extPort) > portHigh {
		return false
	}
	for _, raw := range pool.Addresses {
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			if pfx.Contains(extIP) {
				return true
			}
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			if addr.Unmap() == extIP {
				return true
			}
		}
	}
	return false
}

func pcpEvaluateSubscriber(cfg *config.Config, meta pcpInsideMeta, addr netip.Addr) (pcp.Subscriber, bool) {
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		if !sourceRuleSetMatchesInside(cfg, rs, meta) {
			continue
		}
		for _, rule := range rs.Rules {
			if rule == nil {
				continue
			}
			if config.SourceNATRuleExcludedReason(rule) != "" {
				continue
			}
			if rule.LenientMatchDropped {
				return pcp.Subscriber{}, false
			}
			matched, poisoned := sourceRuleMatchesAddr(cfg, meta.zone, rule, addr)
			if poisoned {
				if rule.Then.Off {
					return pcp.Subscriber{}, false
				}
				continue
			}
			if !matched {
				continue
			}
			if rule.Then.Off {
				return pcp.Subscriber{}, false
			}
			if rule.Then.Interface || rule.Then.PoolName == "" {
				return pcp.Subscriber{}, false
			}
			pool := cfg.Security.NAT.SourcePools[rule.Then.PoolName]
			if pool == nil || pool.PortNoTranslation || pool.Deterministic != nil {
				return pcp.Subscriber{}, false
			}
			return pcp.Subscriber{
				Rule: rs.Name + "/" + rule.Name,
				Pool: rule.Then.PoolName,
				VRF:  meta.vrfTableID,
			}, true
		}
	}
	return pcp.Subscriber{}, false
}

// leaseValidForConfig reports whether an active PCP lease still satisfies the
// currently committed source-NAT rule and pool configuration (#20009).
func (b *daemonPCPBackend) leaseValidForConfig(v pcp.LeaseValidation) bool {
	b.mu.RLock()
	cfg := b.cfg
	var vrfMetas []pcpInsideMeta
	for _, meta := range b.insideIfs {
		if meta.vrfTableID == v.VRF {
			vrfMetas = append(vrfMetas, meta)
		}
	}
	b.mu.RUnlock()

	if cfg == nil {
		return false
	}
	pool := cfg.Security.NAT.SourcePools[v.Pool]
	if !pcpPoolContainsTuple(pool, v.External.Addr(), v.External.Port()) {
		return false
	}

	inAddr := v.Internal.Addr().Unmap()
	if !inAddr.IsValid() {
		return false
	}

	// When inside interfaces are resolved for this VRF, verify that the
	// subscriber still resolves to the exact same (Rule, Pool) under the
	// current rule order (catching renames, pool retargeting, and new earlier
	// source-nat off exemptions).
	if len(vrfMetas) > 0 {
		for _, meta := range vrfMetas {
			sub, ok := pcpEvaluateSubscriber(cfg, meta, inAddr)
			if ok && sub.Rule == v.Rule && sub.Pool == v.Pool {
				return true
			}
		}
		return false
	}

	// Fallback when inside interfaces are transiently unresolved: validate the
	// rule selector directly in cfg.Security.NAT.Source.
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if rule == nil || rs.Name+"/"+rule.Name != v.Rule {
				continue
			}
			if config.SourceNATRuleExcludedReason(rule) != "" || rule.LenientMatchDropped {
				return false
			}
			if rule.Then.Off || rule.Then.Interface || rule.Then.PoolName != v.Pool {
				return false
			}
			matched, poisoned := sourceRuleMatchesAddr(cfg, rs.FromZone, rule, inAddr)
			return !poisoned && matched
		}
	}
	return false
}

func logPCPRevalidatedLeases(invalidated int) {
	if invalidated > 0 {
		slog.Info("pcp: invalidated leases incompatible with updated NAT pool/rule configuration",
			"count", invalidated)
	}
}
