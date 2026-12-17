package daemon

import (
	"log/slog"
	"net/netip"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

// pcpPoolEntryContainsAddr evaluates one source-NAT pool member or exclusion
// specification (CIDR prefix, bare IP, or "<lo> to <hi>" range) against an
// already-unmapped address. valid is false when raw fails to parse so
// exclusion evaluation can fail closed like userspace-dp's CGNAT loader.
func pcpPoolEntryContainsAddr(raw string, addr netip.Addr) (matched bool, valid bool) {
	s := strings.TrimSpace(raw)
	if loStr, hiStr, ok := strings.Cut(s, " to "); ok {
		lo, e1 := netip.ParseAddr(strings.TrimSpace(loStr))
		hi, e2 := netip.ParseAddr(strings.TrimSpace(hiStr))
		if e1 != nil || e2 != nil {
			return false, false
		}
		lo, hi = lo.Unmap(), hi.Unmap()
		if lo.Is4() != hi.Is4() || lo.Compare(hi) > 0 {
			return false, false
		}
		if addr.Is4() != lo.Is4() {
			return false, true
		}
		return lo.Compare(addr) <= 0 && addr.Compare(hi) <= 0, true
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Contains(addr), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap() == addr, true
	}
	return false, false
}

// pcpPoolContainsAddr reports whether extIP is a member of pool's effective
// address set (contained in pool.Addresses and not excluded by
// pool.ExcludeAddresses) (#20669). Malformed exclusions fail closed.
func pcpPoolContainsAddr(pool *config.NATPool, extIP netip.Addr) bool {
	if pool == nil {
		return false
	}
	extIP = extIP.Unmap()
	if !extIP.IsValid() {
		return false
	}
	included := false
	for _, raw := range pool.Addresses {
		if matched, ok := pcpPoolEntryContainsAddr(raw, extIP); ok && matched {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for _, raw := range pool.ExcludeAddresses {
		matched, ok := pcpPoolEntryContainsAddr(raw, extIP)
		if !ok || matched {
			return false
		}
	}
	return true
}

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
	return pcpPoolContainsAddr(pool, extIP)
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
