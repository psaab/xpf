package cluster

import (
	"net"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

// Forwarding aliases for the leaf failover-announce types and sender engine
// that moved to pkg/l2announce (#17325). Config-reading target builders remain
// here because they take *config.Config.

type (
	AnnounceKind   = l2announce.AnnounceKind
	AnnounceTarget = l2announce.AnnounceTarget
	AnnounceSender = l2announce.AnnounceSender
	AnnounceResult = l2announce.AnnounceResult
)

const (
	AnnounceVIP              = l2announce.AnnounceVIP
	AnnounceRouterLL         = l2announce.AnnounceRouterLL
	AnnouncePoolV4           = l2announce.AnnouncePoolV4
	AnnouncePoolV6           = l2announce.AnnouncePoolV6
	PoolAnnounceMaxAddresses = l2announce.PoolAnnounceMaxAddresses
)

// AnnounceTargetsFromVIPMap forwards to l2announce.AnnounceTargetsFromVIPMap.
func AnnounceTargetsFromVIPMap(vipMap map[string][]string, burst int, derive func(*net.IPNet) (net.IP, bool)) []AnnounceTarget {
	return l2announce.AnnounceTargetsFromVIPMap(vipMap, burst, derive)
}

// SendAnnounceTargets forwards to l2announce.SendAnnounceTargets.
func SendAnnounceTargets(targets []AnnounceTarget, stillValid BurstStillValid, sender AnnounceSender) AnnounceResult {
	return l2announce.SendAnnounceTargets(targets, stillValid, sender)
}

// AnnounceBurstCount resolves the per-RG gratuitous-ARP count (default 3)
// and applies the #5695 runtime clamp for the announce path.
// clamped reports whether the clamp fired so the caller can warn once
// (per-RG in the daemon).
func AnnounceBurstCount(cfg *config.Config, rgID int) (count int, configured int, clamped bool) {
	configured = l2announce.DefaultAnnounceBurstCount
	if cfg != nil {
		if cc := cfg.Chassis.Cluster; cc != nil {
			for _, rg := range cc.RedundancyGroups {
				if rg.ID == rgID && rg.GratuitousARPCount > 0 {
					configured = rg.GratuitousARPCount
					break
				}
			}
		}
	}
	count, clamped = EffectiveAnnounceBurstCount(configured)
	return count, configured, clamped
}

// EffectiveAnnounceBurstCount applies the shared burst count resolution+clamp
// using config.ClampGratuitousARPCount. <=0 yields the default 3.
func EffectiveAnnounceBurstCount(configured int) (count int, clamped bool) {
	return l2announce.EffectiveAnnounceBurstCount(configured, config.ClampGratuitousARPCount)
}

// AnnounceTargets builds the FULL ordered target set for rgID in cfg:
// VIPs (via the #17140 single walk Config.RethVIPsForRG), then bridge-domain
// IRB gateways whose RETH members belong to rgID (#20005), then the
// per-unit router link-locals (#17049 Config.RouterLinkLocalPlacements),
// then the proxy-ARP/NDP pool addresses (RG via Config.RefRG — the
// #17086 SSOT behind daemon's proxyARPRedundancyGroupFor). Order is
// deterministic: interfaces sorted, addresses in walk order, IRB gateways
// sorted by bridge device, router-LL in placement order, pool in configured
// order. Pool breadth is NOT truncated here; SendAnnounceTargets enforces
// PoolAnnounceMaxAddresses with fair-share per-family budgeting (#19475) so a
// parity test sees the identical full set both modes would attempt.
func AnnounceTargets(cfg *config.Config, rgID int, probeDerive func(*net.IPNet) (net.IP, bool)) []AnnounceTarget {
	if cfg == nil || rgID <= 0 {
		return nil
	}
	burst, _, _ := AnnounceBurstCount(cfg, rgID)
	rethVIPs := cfg.RethVIPsForRG(rgID)
	var targets []AnnounceTarget
	targets = append(targets, AnnounceTargetsFromVIPMap(rethVIPs, burst, probeDerive)...)
	targets = append(targets, bridgeIRBAnnounceTargetsDeduped(cfg, rgID, burst, rethVIPs)...)
	for _, p := range cfg.RouterLinkLocalPlacements(rgID) {
		targets = append(targets, AnnounceTarget{Iface: p.Netdev, IP: p.Addr, Kind: AnnounceRouterLL, Burst: burst})
	}
	targets = append(targets, PoolAnnounceTargets(cfg, rgID)...)
	return targets
}

// NonVIPAnnounceTargets returns AnnounceTargets minus the RETH VIP targets
// owned by pkg/vrrp: the set legacy VRRP mode must send from the daemon on RG
// activation (#17052/#20005), comprising bridge-domain IRB gateways over RETH
// members (which pkg/vrrp never announces), router link-locals, and pool
// targets.
func NonVIPAnnounceTargets(cfg *config.Config, rgID int) []AnnounceTarget {
	if cfg == nil || rgID <= 0 {
		return nil
	}
	burst, _, _ := AnnounceBurstCount(cfg, rgID)
	var targets []AnnounceTarget
	targets = append(targets, bridgeIRBAnnounceTargetsDeduped(cfg, rgID, burst, cfg.RethVIPsForRG(rgID))...)
	for _, p := range cfg.RouterLinkLocalPlacements(rgID) {
		targets = append(targets, AnnounceTarget{Iface: p.Netdev, IP: p.Addr, Kind: AnnounceRouterLL, Burst: burst})
	}
	targets = append(targets, PoolAnnounceTargets(cfg, rgID)...)
	return targets
}

// bridgeIRBAnnounceTargetsDeduped builds GARP/NA targets for bridge-domain IRB
// gateways whose RETH members belong to rgID (#20005), skipping any (iface, IP)
// already present in rethVIPs.
func bridgeIRBAnnounceTargetsDeduped(cfg *config.Config, rgID, burst int, rethVIPs map[string][]string) []AnnounceTarget {
	irbMap := cfg.BridgeIRBGatewaysForRG(rgID)
	if len(irbMap) == 0 {
		return nil
	}
	raw := AnnounceTargetsFromVIPMap(irbMap, burst, nil)
	if len(rethVIPs) == 0 || len(raw) == 0 {
		return raw
	}
	type ifaceIP struct {
		iface string
		ip    string
	}
	seen := make(map[ifaceIP]struct{})
	for _, t := range AnnounceTargetsFromVIPMap(rethVIPs, burst, nil) {
		seen[ifaceIP{iface: t.Iface, ip: t.IP.String()}] = struct{}{}
	}
	out := raw[:0]
	for _, t := range raw {
		if _, dup := seen[ifaceIP{iface: t.Iface, ip: t.IP.String()}]; dup {
			continue
		}
		out = append(out, t)
	}
	return out
}

// PoolAnnounceTargets returns the pool targets for rgID (untruncated,
// configured order). Split out so the parity test and the sender share
// one derivation.
func PoolAnnounceTargets(cfg *config.Config, rgID int) []AnnounceTarget {
	if cfg == nil || rgID <= 0 {
		return nil
	}
	var targets []AnnounceTarget
	for _, entry := range cfg.Security.NAT.ProxyARP {
		if cfg.RefRG(entry.Interface) != rgID {
			continue
		}
		ifName := cfg.ResolveKernelIfName(entry.Interface)
		if ifName == "" {
			continue
		}
		for _, cidr := range entry.Addresses {
			ip, _, err := net.ParseCIDR(cidr)
			if err != nil {
				if ip = net.ParseIP(cidr); ip == nil {
					continue
				}
			}
			kind := AnnouncePoolV6
			if ip.To4() != nil {
				kind = AnnouncePoolV4
			}
			targets = append(targets, AnnounceTarget{Iface: ifName, IP: ip, Kind: kind, Burst: 1})
		}
	}
	return targets
}
